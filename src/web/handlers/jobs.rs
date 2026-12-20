use crate::config::{
    detect_job_security_changes, job_config_hash, validate_job, JobConfig, PreExecConfig,
    PreExecMode, SourceConfig, SshConfig,
};
use crate::engine::retention::{
    evaluate_retention_plan_verified, restore_from_trash, run_retention_checked,
};
use crate::engine::transfer::{
    build_source_identity, compute_local_file_sha256, evaluate_dedup, DedupDecision,
};
use crate::security::authz::{
    authorize_backup_browse_path, authorize_backup_job_runtime, authorize_ssh_identity,
    backup_job_allowed_browse_root,
};
use crate::security::backup_crypto::{
    decrypt_backup_file, is_encrypted_backup_file, verify_encrypted_backup_streaming,
    BackupRecoveryKey,
};
use crate::security::checkup::run_recovery_drill;
use crate::ssh::client::{connect_sftp, test_connection};
use crate::ssh::matcher::{
    browse_remote_dir, browse_remote_dir_scoped, discover_remote_files, discover_subdir_scripts,
};
use crate::web::handlers::notify_scheduler_reload;
use crate::web::security::{
    compute_change_digest, err_resp, step_up_required_resp, step_up_required_with_digest_resp,
    AuthenticatedSession,
};
use crate::web::WebState;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path as FsPath, PathBuf};
use tokio_util::sync::CancellationToken;

pub async fn list_jobs(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let states = state.db.list_job_states().unwrap_or_default();
    let mut enriched = Vec::with_capacity(cfg.jobs.len());

    for job in &cfg.jobs {
        let js = states.iter().find(|s| s.job_id == job.id).cloned();
        let active_list = state
            .db
            .list_active_backups_for_job(&job.id)
            .unwrap_or_default();
        let active_backups = active_list.len();
        let active_bytes: i64 = active_list
            .iter()
            .map(|t| if t.local_size > 0 { t.local_size } else { t.remote_size }.max(0))
            .sum();
        let legacy_plaintext_count = if job.destination.encrypt_local {
            active_list.iter().filter(|t| !t.encrypted).count()
        } else {
            0
        };
        let running = state.runner.is_job_running(&job.id);
        let progress = state.runner.get_job_progress(&job.id);
        let enc_key_ref = job
            .destination
            .encryption_key_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let enc_key_bound = enc_key_ref
            .map(|r| {
                crate::security::authz::authorize_secret_ref_for_backup_encryption(&state.db, r)
                    .is_ok()
            })
            .unwrap_or(false);
        enriched.push(serde_json::json!({
            "config": job,
            "config_hash": job_config_hash(job),
            "state": js,
            "running": running,
            "progress": progress,
            "active_backups": active_backups,
            "active_bytes": active_bytes,
            "legacy_plaintext_count": legacy_plaintext_count,
            "effective_encryption": {
                "saved_enabled": job.destination.encrypt_local,
                "key_ref": enc_key_ref,
                "effective_ready": job.destination.encrypt_local && enc_key_bound,
            },
        }));
    }

    Json(enriched).into_response()
}

fn reject_new_web_env_or_file_refs(
    existing_refs: &[Option<&str>],
    candidate_refs: &[Option<&str>],
) -> Result<(), String> {
    for raw in candidate_refs.iter().flatten() {
        let trimmed = raw.trim();
        if trimmed.starts_with("env:") || trimmed.starts_with("file:") {
            let already_approved = existing_refs
                .iter()
                .flatten()
                .any(|e| e.trim() == trimmed);
            if !already_approved {
                return Err(format!(
                    "安全策略已拦截：不允许通过网页 API 新增 env:/file: 凭据引用（'{trimmed}' 仅可在本机配置文件中显式批准）"
                ));
            }
        }
    }
    Ok(())
}

pub async fn upsert_job(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(mut raw_body): Json<serde_json::Value>,
) -> Response {
    let Some(obj) = raw_body.as_object_mut() else {
        return err_resp(StatusCode::BAD_REQUEST, "job payload must be a JSON object");
    };
    let expected_config_hash = obj
        .remove("expected_config_hash")
        .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty());

    // Record which security-sensitive keys were explicitly supplied by the client so legacy clients
    // omitting encryption or policy fields can NEVER silently downgrade an existing job.
    let dest_obj = obj.get("destination").and_then(|v| v.as_object());
    let has_encrypt_local_field = dest_obj.map(|d| d.contains_key("encrypt_local")).unwrap_or(false);
    let has_encryption_key_ref_field = dest_obj
        .map(|d| d.contains_key("encryption_key_ref"))
        .unwrap_or(false);
    let has_require_mount_field = dest_obj
        .map(|d| d.contains_key("require_mount_identity"))
        .unwrap_or(false);
    let has_pre_exec_field = obj.contains_key("pre_exec");
    let has_retention_field = obj.contains_key("retention");
    let has_host_key_policy_field = obj
        .get("ssh")
        .and_then(|v| v.as_object())
        .map(|s| s.contains_key("host_key_policy"))
        .unwrap_or(false);

    let mut job: JobConfig = match serde_json::from_value(raw_body) {
        Ok(j) => j,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("invalid job config: {e}")),
    };

    let expanded_dir = crate::config::expand_tilde(&job.destination.local_dir);
    let dir_trimmed = job.destination.local_dir.to_string_lossy();
    let dir_trimmed = dir_trimmed.trim();
    if expanded_dir.parent().is_none()
        || dir_trimmed == "/"
        || dir_trimmed == "\\"
        || dir_trimmed.eq_ignore_ascii_case("c:\\")
        || dir_trimmed.eq_ignore_ascii_case("c:/")
    {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "local_dir cannot be filesystem root",
        );
    }

    {
        let mut cfg = state.config.write().unwrap();
        let existing_job = cfg.jobs.iter().find(|j| j.id == job.id).cloned();

        if let Some(ref existing) = existing_job {
            let current_hash = job_config_hash(existing);
            if let Some(ref expected) = expected_config_hash {
                if expected != &current_hash {
                    let _ = state.db.record_audit(
                        "admin",
                        &sess.auth_method,
                        "job.save",
                        &job.id,
                        "denied",
                        Some("concurrent config modification conflict"),
                    );
                    return err_resp(
                        StatusCode::CONFLICT,
                        "该任务配置已被其他操作修改，请刷新页面核对最新配置后再保存",
                    );
                }
            }

            // Preserve security-sensitive fields if omitted by legacy or partial clients!
            if !has_encrypt_local_field {
                job.destination.encrypt_local = existing.destination.encrypt_local;
            }
            if !has_encryption_key_ref_field
                && (!has_encrypt_local_field || job.destination.encrypt_local)
            {
                job.destination.encryption_key_ref = existing.destination.encryption_key_ref.clone();
            }
            if !has_require_mount_field {
                job.destination.require_mount_identity = existing.destination.require_mount_identity;
            }
            if !has_pre_exec_field {
                job.pre_exec = existing.pre_exec.clone();
            }
            if !has_retention_field {
                job.retention = existing.retention.clone();
            }
            if !has_host_key_policy_field {
                job.ssh.host_key_policy = existing.ssh.host_key_policy;
            }
        }

        // Normalize & deduplicate multi-tenant ignored folder set
        let mut seen_ex = std::collections::HashSet::new();
        let mut norm_ex = Vec::with_capacity(job.source.exclude_subdirs.len());
        for raw in &job.source.exclude_subdirs {
            match crate::config::normalize_exclude_subdir_entry(raw) {
                Ok(Some(clean)) => {
                    if seen_ex.insert(clean.clone()) {
                        norm_ex.push(clean);
                    }
                }
                Ok(None) => {}
                Err(msg) => {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        format!("无效的忽略文件夹配置 '{raw}'：{msg}"),
                    );
                }
            }
        }
        job.source.exclude_subdirs = norm_ex;

        if let Err(e) = validate_job(&job) {
            return err_resp(StatusCode::BAD_REQUEST, e.to_string());
        }

        // Reject newly introduced env:/file: refs via Web API (local config file only)
        let prev_refs: Vec<Option<&str>> = existing_job
            .as_ref()
            .map(|e| {
                vec![
                    e.ssh.password_ref.as_deref(),
                    e.ssh.passphrase_ref.as_deref(),
                    e.ssh.jump_host.as_deref().and_then(|j| j.password_ref.as_deref()),
                    e.ssh.jump_host.as_deref().and_then(|j| j.passphrase_ref.as_deref()),
                    e.destination.encryption_key_ref.as_deref(),
                ]
            })
            .unwrap_or_default();
        let next_refs = vec![
            job.ssh.password_ref.as_deref(),
            job.ssh.passphrase_ref.as_deref(),
            job.ssh.jump_host.as_deref().and_then(|j| j.password_ref.as_deref()),
            job.ssh.jump_host.as_deref().and_then(|j| j.passphrase_ref.as_deref()),
            job.destination.encryption_key_ref.as_deref(),
        ];
        if let Err(msg) = reject_new_web_env_or_file_refs(&prev_refs, &next_refs) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "job.save",
                &job.id,
                "denied",
                Some(&msg),
            );
            return err_resp(StatusCode::FORBIDDEN, msg);
        }

        if let Err(e) = authorize_backup_job_runtime(&cfg, &state.db, &job) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "job.save",
                &job.id,
                "denied",
                Some(&e.to_string()),
            );
            return err_resp(StatusCode::FORBIDDEN, e.to_string());
        }

        // Unified before-vs-after effective security diff -> content-bound step-up!
        let risk_changes = detect_job_security_changes(existing_job.as_ref(), &job);
        if !risk_changes.is_empty() {
            let prev_hash = existing_job
                .as_ref()
                .map(job_config_hash)
                .unwrap_or_else(|| "new".to_string());
            let next_hash = job_config_hash(&job);
            let change_digest = compute_change_digest(&["job.security_change", &job.id, &prev_hash, &next_hash]);
            let primary_action = if risk_changes.len() == 1
                && (risk_changes[0].contains("抓取前远程脚本"))
            {
                "job.pre_exec"
            } else {
                "job.security_change"
            };
            let check = state.security.consume_step_up_bound(
                &sess.session_id,
                &headers,
                primary_action,
                &job.id,
                Some(&change_digest),
            );
            if let Err(msg) = check {
                let summary = format!("{}（{}）", msg, risk_changes.join("；"));
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    primary_action,
                    &job.id,
                    "denied",
                    Some(&summary),
                );
                return step_up_required_with_digest_resp(
                    primary_action,
                    &job.id,
                    Some(&change_digest),
                    summary,
                );
            }
        }

        let mut updated = cfg.clone();
        if let Some(existing) = updated.jobs.iter_mut().find(|j| j.id == job.id) {
            *existing = job.clone();
        } else {
            updated.jobs.push(job.clone());
        }
        if let Err(e) = crate::config::save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            return err_resp(StatusCode::BAD_REQUEST, e.to_string());
        }
        *cfg = updated;
    }

    notify_scheduler_reload(&state);
    state.invalidate_all_pools().await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "job.save",
        &job.id,
        "success",
        None,
    );
    state.runner.emit_event(
        "info",
        Some(&job.id),
        None,
        "config_updated",
        format!("Saved job '{}' and reloaded scheduler", job.name),
    );
    Json(serde_json::json!({
        "ok": true,
        "id": job.id,
        "config_hash": job_config_hash(&job),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct JobPatchBody {
    keep_days: Option<u32>,
    min_keep_count: Option<usize>,
    retention_enabled: Option<bool>,
    cron: Option<String>,
    every: Option<String>,
    bandwidth_limit_kbps: Option<u64>,
    organize_by_date: Option<bool>,
    expected_config_hash: Option<String>,
}

pub async fn patch_job(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(patch): Json<JobPatchBody>,
) -> Response {
    let snapshot = {
        let mut cfg = state.config.write().unwrap();
        let mut updated = cfg.clone();
        let Some(job) = updated.jobs.iter_mut().find(|j| j.id == id) else {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        };
        let prev_job = job.clone();
        let prev_hash = job_config_hash(&prev_job);
        if let Some(ref exp) = patch.expected_config_hash {
            if !exp.trim().is_empty() && exp.trim() != prev_hash {
                return err_resp(
                    StatusCode::CONFLICT,
                    "任务配置已被并发修改，请刷新后重试",
                );
            }
        }

        if let Some(d) = patch.keep_days {
            job.retention.keep_days = d;
            if d > 0 {
                job.retention.enabled = true;
            }
        }
        if let Some(m) = patch.min_keep_count {
            job.retention.min_keep_count = m;
        }
        if let Some(re) = patch.retention_enabled {
            job.retention.enabled = re;
        }
        if let Some(c) = patch.cron {
            job.schedule.cron = Some(c);
            job.schedule.every = None;
        } else if let Some(ev) = patch.every {
            job.schedule.every = Some(ev);
            job.schedule.cron = None;
        }
        if let Some(bw) = patch.bandwidth_limit_kbps {
            job.destination.bandwidth_limit_kbps = bw;
        }
        if let Some(org) = patch.organize_by_date {
            job.destination.organize_by_date = org;
        }

        if let Err(e) = validate_job(job) {
            return err_resp(StatusCode::BAD_REQUEST, e.to_string());
        }

        let risk_changes = detect_job_security_changes(Some(&prev_job), job);
        if !risk_changes.is_empty() {
            let next_hash = job_config_hash(job);
            let change_digest =
                compute_change_digest(&["job.patch_security", &id, &prev_hash, &next_hash]);
            if let Err(msg) = state.security.consume_step_up_bound(
                &sess.session_id,
                &headers,
                "job.patch_security",
                &id,
                Some(&change_digest),
            ) {
                let summary = format!("{}（{}）", msg, risk_changes.join("；"));
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "job.patch_security",
                    &id,
                    "denied",
                    Some(&summary),
                );
                return step_up_required_with_digest_resp(
                    "job.patch_security",
                    &id,
                    Some(&change_digest),
                    summary,
                );
            }
        }

        let snap = job.clone();
        if let Err(e) = crate::config::save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        *cfg = updated;
        snap
    };

    notify_scheduler_reload(&state);
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "job.patch",
        &id,
        "success",
        None,
    );
    state.runner.emit_event(
        "info",
        Some(&id),
        None,
        "config_updated",
        format!("Updated job '{id}' quick settings"),
    );
    Json(serde_json::json!({
        "ok": true,
        "job": snapshot,
        "config_hash": job_config_hash(&snapshot),
    }))
    .into_response()
}

pub async fn delete_job(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(msg) = state
        .security
        .consume_step_up(&sess.session_id, &headers, "job.delete", &id)
    {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "job.delete",
            &id,
            "denied",
            Some(msg),
        );
        return step_up_required_resp("job.delete", &id, msg);
    }
    {
        let mut cfg = state.config.write().unwrap();
        let mut updated = cfg.clone();
        let before = updated.jobs.len();
        updated.jobs.retain(|j| j.id != id);
        if updated.jobs.len() == before {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        }
        if let Err(e) = crate::config::save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        *cfg = updated;
    }

    notify_scheduler_reload(&state);
    state.invalidate_all_pools().await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "job.delete",
        &id,
        "success",
        None,
    );
    state.runner.emit_event(
        "info",
        Some(&id),
        None,
        "config_updated",
        format!("Deleted job '{id}' from configuration (local backup files kept intact)"),
    );
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn toggle_job(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let mut cfg = state.config.write().unwrap();
    let mut updated = cfg.clone();
    let Some(job) = updated.jobs.iter_mut().find(|j| j.id == id) else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    job.enabled = !job.enabled;
    let enabled = job.enabled;
    if let Err(e) = crate::config::save_web_config(&state.db, &state.config_path, &cfg, &updated) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    *cfg = updated;
    drop(cfg);

    notify_scheduler_reload(&state);
    state.runner.emit_event(
        "info",
        Some(&id),
        None,
        "config_updated",
        format!("Job '{id}' {}", if enabled { "enabled" } else { "disabled" }),
    );
    Json(serde_json::json!({ "ok": true, "enabled": enabled })).into_response()
}

pub async fn run_job(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    let lock_guard = match state.runner.try_acquire_job_lock(&job) {
        Ok(g) => g,
        Err(crate::error::MavltBackupError::JobLocked(detail)) => {
            return err_resp(StatusCode::CONFLICT, format!("job '{detail}' is already running"));
        }
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let runner = state.runner.clone();
    let cancel = state.shutdown.child_token();
    tokio::spawn(async move {
        let _ = runner
            .run_job_with_lock(&cfg, &job, "manual", cancel, lock_guard)
            .await;
    });
    Json(serde_json::json!({ "ok": true, "started": true, "job_id": id })).into_response()
}

pub async fn run_all_jobs(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let mut started = Vec::new();
    let mut skipped = Vec::new();
    for job in cfg.jobs.iter().filter(|j| j.enabled).cloned() {
        let lock_guard = match state.runner.try_acquire_job_lock(&job) {
            Ok(g) => g,
            Err(_) => {
                skipped.push(job.id);
                continue;
            }
        };
        started.push(job.id.clone());
        let runner = state.runner.clone();
        let cfg_clone = cfg.clone();
        let cancel: CancellationToken = state.shutdown.child_token();
        tokio::spawn(async move {
            let _ = runner
                .run_job_with_lock(&cfg_clone, &job, "manual", cancel, lock_guard)
                .await;
        });
    }
    Json(serde_json::json!({ "ok": true, "started": started, "skipped": skipped })).into_response()
}

pub async fn test_ssh(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &job.ssh, "backup", Some(&job.ssh)) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let target_policy = cfg.effective_host_key_policy(&job);
    let jump_policy = job
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    match test_connection(
        &job.ssh,
        target_policy,
        jump_policy,
        &state.verifier,
        &state.secrets,
    )
    .await
    {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

pub async fn test_ssh_draft(State(state): State<WebState>, Json(ssh): Json<SshConfig>) -> Response {
    if ssh.host.trim().is_empty() || ssh.username.trim().is_empty() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "ssh.host and ssh.username are required",
        );
    }
    let cfg = state.config.read().unwrap().clone();
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &ssh, "backup", None) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let target_policy = ssh
        .host_key_policy
        .unwrap_or(cfg.security.default_host_key_policy);
    let jump_policy = ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let draft_verifier = state.verifier.read_only();
    match test_connection(
        &ssh,
        target_policy,
        jump_policy,
        &draft_verifier,
        &state.secrets,
    )
    .await
    {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct DraftPreviewBody {
    ssh: SshConfig,
    source: SourceConfig,
    #[serde(default)]
    pre_exec: Option<PreExecConfig>,
}

pub async fn preview_remote_draft(
    State(state): State<WebState>,
    Json(body): Json<DraftPreviewBody>,
) -> Response {
    if body.ssh.host.trim().is_empty()
        || body.ssh.username.trim().is_empty()
        || body.source.remote_path.trim().is_empty()
    {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "ssh.host, ssh.username and source.remote_path are required",
        );
    }
    let cfg = state.config.read().unwrap().clone();
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &body.ssh, "backup", None) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    if let Some(ref pre) = body.pre_exec {
        if pre.enabled && !cfg.security.allow_remote_exec {
            return err_resp(
                StatusCode::FORBIDDEN,
                "安全策略已拦截：远程脚本默认关闭（allow_remote_exec=false）",
            );
        }
    }
    let target_policy = body
        .ssh
        .host_key_policy
        .unwrap_or(cfg.security.default_host_key_policy);
    let jump_policy = body
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let draft_verifier = state.verifier.read_only();
    let conn = match connect_sftp(
        &body.ssh,
        target_policy,
        jump_policy,
        &draft_verifier,
        &state.secrets,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    let discovered = discover_remote_files(&conn.sftp, &body.source, conn.io_timeout).await;
    let tenant_scripts = if cfg.security.allow_remote_exec {
        if let Some(ref pre) = body.pre_exec {
            if pre.enabled && pre.mode == PreExecMode::PerSubdirScript {
                discover_subdir_scripts(
                    &conn.sftp,
                    pre,
                    Some(&body.source.remote_path),
                    &body.source.exclude_subdirs,
                    conn.io_timeout,
                )
                .await
                .unwrap_or_default()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    conn.close().await;
    match discovered {
        Ok(files) => {
            let out: Vec<_> = files
                .into_iter()
                .map(|f| {
                    serde_json::json!({
                        "remote_path": f.remote_path,
                        "relative_path": f.relative_path,
                        "file_name": f.file_name,
                        "size": f.size,
                        "mtime": f.mtime,
                    })
                })
                .collect();
            Json(serde_json::json!({
                "count": out.len(),
                "files": out,
                "tenant_scripts": tenant_scripts,
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct DraftBrowseBody {
    ssh: SshConfig,
    #[serde(default)]
    path: String,
}

pub async fn browse_remote_draft(
    State(state): State<WebState>,
    Json(body): Json<DraftBrowseBody>,
) -> Response {
    if body.ssh.host.trim().is_empty() || body.ssh.username.trim().is_empty() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "ssh.host and ssh.username are required",
        );
    }
    let cfg = state.config.read().unwrap().clone();
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &body.ssh, "backup", None) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let target_policy = body
        .ssh
        .host_key_policy
        .unwrap_or(cfg.security.default_host_key_policy);
    let jump_policy = body
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let draft_verifier = state.verifier.read_only();
    let conn = match connect_sftp(
        &body.ssh,
        target_policy,
        jump_policy,
        &draft_verifier,
        &state.secrets,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    let browsed = browse_remote_dir(&conn.sftp, &body.path, conn.io_timeout).await;
    conn.close().await;
    match browsed {
        Ok((cwd, entries)) => Json(serde_json::json!({
            "path": cwd,
            "entries": entries,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Deserialize, Default)]
pub struct BrowseJobBody {
    #[serde(default)]
    path: String,
}

pub async fn browse_remote(
    State(state): State<WebState>,
    Path(id): Path<String>,
    body: Option<Json<BrowseJobBody>>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &job.ssh, "backup", Some(&job.ssh)) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let allowed_root = match backup_job_allowed_browse_root(&job) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let req_path = body
        .map(|Json(b)| b.path)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| allowed_root.clone());
    if let Err(e) = authorize_backup_browse_path(&job, &req_path) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let target_policy = cfg.effective_host_key_policy(&job);
    let jump_policy = job
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let conn = match connect_sftp(
        &job.ssh,
        target_policy,
        jump_policy,
        &state.verifier,
        &state.secrets,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    let browsed =
        browse_remote_dir_scoped(&conn.sftp, &req_path, &[allowed_root], conn.io_timeout).await;
    conn.close().await;
    match browsed {
        Ok((cwd, entries)) => Json(serde_json::json!({
            "job_id": id,
            "path": cwd,
            "entries": entries,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

pub async fn preview_remote(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &job.ssh, "backup", Some(&job.ssh)) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let target_policy = cfg.effective_host_key_policy(&job);
    let jump_policy = job
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let conn = match connect_sftp(
        &job.ssh,
        target_policy,
        jump_policy,
        &state.verifier,
        &state.secrets,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    let discovered = discover_remote_files(&conn.sftp, &job.source, conn.io_timeout).await;
    let tenant_scripts = if cfg.security.allow_remote_exec
        && job.pre_exec.enabled
        && job.pre_exec.mode == PreExecMode::PerSubdirScript
    {
        discover_subdir_scripts(
            &conn.sftp,
            &job.pre_exec,
            Some(&job.source.remote_path),
            &job.source.exclude_subdirs,
            conn.io_timeout,
        )
        .await
        .unwrap_or_default()
    } else {
        Vec::new()
    };
    let source_identity = build_source_identity(
        &job.ssh,
        conn.host_key.as_ref().map(|h| h.fingerprint_sha256.as_str()),
    );
    conn.close().await;
    let files = match discovered {
        Ok(f) => f,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    };

    let mut out = Vec::with_capacity(files.len());
    for f in files {
        let (already_synced, sync_reason) =
            match evaluate_dedup(&state.db, &job, &f, &source_identity) {
                Ok(DedupDecision::Skip(_)) => (true, None),
                Ok(DedupDecision::Fetch(reason)) => (false, Some(reason.as_str())),
                Err(e) => {
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("dedup lookup failed: {e}"),
                    );
                }
            };
        out.push(serde_json::json!({
            "remote_path": f.remote_path,
            "relative_path": f.relative_path,
            "file_name": f.file_name,
            "size": f.size,
            "mtime": f.mtime,
            "already_synced": already_synced,
            "sync_reason": sync_reason,
        }));
    }
    Json(serde_json::json!({
        "job_id": id,
        "count": out.len(),
        "files": out,
        "tenant_scripts": tenant_scripts,
    }))
    .into_response()
}

pub async fn job_backups(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    let records = match state.db.list_active_backups_for_job(&id) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let expanded_root = crate::config::expand_tilde(&job.destination.local_dir);
    let now = Utc::now();
    // Share the exact pure verified retention plan (read-only: zero cleanup, zero audit rows!)
    let plan = evaluate_retention_plan_verified(
        &records,
        &job,
        Some(&state.secrets),
        now,
        true,
        false,
    );
    let legacy_plaintext_count = if job.destination.encrypt_local {
        records.iter().filter(|r| !r.encrypted).count()
    } else {
        0
    };
    let mut items = Vec::with_capacity(records.len());
    for rec in records {
        let local_p = FsPath::new(&rec.local_path);
        let exists = local_p.exists();
        let created = DateTime::parse_from_rfc3339(&rec.created_at)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or(now);
        let age_days = (now - created).num_days().max(0);
        let expires_in_days = if job.retention.enabled && job.retention.keep_days > 0 {
            Some(job.retention.keep_days as i64 - age_days)
        } else {
            None
        };
        let decision = plan.by_transfer_id.get(&rec.id);
        let protected = decision.map(|d| d.protected).unwrap_or(false);
        let retention_action = decision.map(|d| d.action);
        let retention_reason = decision.map(|d| d.reason.as_str());
        let tenant_group = decision.and_then(|d| d.tenant_group.as_deref());
        let verified_status = decision.and_then(|d| d.verified_status.as_deref());
        let file_name = local_p
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| rec.local_path.clone());
        let relative_path = local_p
            .strip_prefix(&expanded_root)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| file_name.clone());
        let disk_size = if rec.local_size > 0 {
            rec.local_size
        } else {
            rec.remote_size
        };
        items.push(serde_json::json!({
            "id": rec.id,
            "file_name": file_name,
            "relative_path": relative_path,
            "local_path": rec.local_path,
            "remote_path": rec.remote_path,
            "remote_mtime": rec.remote_mtime,
            "remote_size": rec.remote_size,
            "size": disk_size,
            "sha256": rec.sha256,
            "encrypted": rec.encrypted,
            "encryption_key_ref": rec.encryption_key_ref,
            "encryption_key_version": rec.encryption_key_version,
            "pinned": rec.pinned,
            "verified_status": verified_status,
            "last_verified_at": rec.last_verified_at,
            "verified_remote_checksum": rec.verified_remote_checksum,
            "created_at": rec.created_at,
            "exists": exists,
            "protected": protected,
            "retention_action": retention_action,
            "retention_reason": retention_reason,
            "tenant_group": tenant_group,
            "expires_in_days": expires_in_days,
        }));
    }
    Json(serde_json::json!({
        "job_id": id,
        "local_dir": expanded_root.display().to_string(),
        "retention_warning": plan.warning,
        "plan_digest": plan.plan_digest,
        "anomaly_frozen": plan.anomaly_frozen,
        "legacy_plaintext_count": legacy_plaintext_count,
        "items": items,
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
pub struct OpenDirBody {
    file: Option<String>,
}

pub async fn open_job_dir(
    State(state): State<WebState>,
    Path(id): Path<String>,
    body: Option<Json<OpenDirBody>>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    let root = crate::config::expand_tilde(&job.destination.local_dir);
    if let Err(e) = crate::platform::create_private_dir_all(&root) {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to prepare directory: {e}"),
        );
    }

    let file_opt = body
        .and_then(|Json(b)| b.file)
        .filter(|s| !s.trim().is_empty());
    let target = if let Some(ref f) = file_opt {
        let fp = PathBuf::from(f);
        let canon_root = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        let decrypt_root = cfg.resolved_data_dir().join("decrypted-restores").join(&job.id);
        let canon_decrypt_root = std::fs::canonicalize(&decrypt_root).ok();
        match std::fs::canonicalize(&fp) {
            Ok(canon_file)
                if canon_file.starts_with(&canon_root)
                    || canon_decrypt_root
                        .as_ref()
                        .map(|dr| canon_file.starts_with(dr))
                        .unwrap_or(false) =>
            {
                (canon_file, true)
            }
            _ => return err_resp(StatusCode::BAD_REQUEST, "file is not inside job local_dir"),
        }
    } else {
        (root, false)
    };

    match open_in_file_manager(&target.0, target.1) {
        Ok(()) => Json(serde_json::json!({ "ok": true, "path": target.0.display().to_string() }))
            .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

fn spawn_and_reap(mut cmd: std::process::Command, err_label: &str) -> Result<(), String> {
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{err_label}: {e}"))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

fn open_in_file_manager(path: &FsPath, reveal_file: bool) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("open");
        if reveal_file {
            cmd.arg("-R");
        }
        cmd.arg(path);
        spawn_and_reap(cmd, "failed to open Finder")
    }
    #[cfg(target_os = "windows")]
    {
        let mut cmd = std::process::Command::new("explorer.exe");
        if reveal_file {
            cmd.arg(format!("/select,{}", path.display()));
        } else {
            cmd.arg(path);
        }
        spawn_and_reap(cmd, "failed to open Explorer")
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let dir = if reveal_file {
            path.parent().unwrap_or(path)
        } else {
            path
        };
        let mut cmd = std::process::Command::new("xdg-open");
        cmd.arg(dir);
        spawn_and_reap(cmd, "failed to open file manager")
    }
}

#[derive(Deserialize)]
pub struct RetentionQuery {
    #[serde(default = "default_true_q")]
    dry_run: bool,
    #[serde(default)]
    expected_plan_digest: Option<String>,
    #[serde(default)]
    allow_anomaly_override: bool,
}
fn default_true_q() -> bool {
    true
}

pub async fn run_job_retention(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<RetentionQuery>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    let db = state.db.clone();
    let secrets = state.secrets.clone();
    let stale_hours = cfg.general.stale_part_hours;
    let dry_run = q.dry_run;
    let expected_digest = q
        .expected_plan_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let allow_anomaly = q.allow_anomaly_override;

    let lock_guard = if !dry_run {
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "job.retention.exec",
            &id,
            expected_digest.as_deref(),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "job.retention.exec",
                &id,
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "job.retention.exec",
                &id,
                expected_digest.as_deref(),
                msg,
            );
        }
        match state.runner.try_acquire_job_lock(&job) {
            Ok(g) => Some(g),
            Err(crate::error::MavltBackupError::JobLocked(detail)) => {
                return err_resp(
                    StatusCode::CONFLICT,
                    format!("cannot execute retention while job '{detail}' is running"),
                );
            }
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    } else {
        None
    };
    let res = tokio::task::spawn_blocking(move || {
        let _guard = lock_guard;
        run_retention_checked(
            &db,
            Some(&secrets),
            &job,
            None,
            stale_hours,
            dry_run,
            expected_digest.as_deref(),
            allow_anomaly,
            Utc::now(),
        )
    })
    .await;
    match res {
        Ok(Ok(rep)) => {
            if !dry_run {
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "job.retention.exec",
                    &id,
                    "success",
                    Some(&format!(
                        "deleted={} quarantined={} kept={}",
                        rep.deleted, rep.quarantined, rep.kept
                    )),
                );
            }
            Json(rep).into_response()
        }
        Ok(Err(crate::error::MavltBackupError::Validation(msg))) => {
            err_resp(StatusCode::CONFLICT, msg)
        }
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Serialize)]
struct VerifyItem {
    local_path: String,
    status: String,
    expected_sha256: Option<String>,
    actual_sha256: Option<String>,
    encrypted: bool,
    decrypt_verified: Option<bool>,
}

pub async fn verify_job_backups(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let job = {
        let cfg = state.config.read().unwrap();
        let Some(j) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        };
        j
    };
    let backups = match state.db.list_active_backups_for_job(&id) {
        Ok(b) => b,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let db = state.db.clone();
    let secrets = state.secrets.clone();

    // Offload disk SHA-256 + streaming AES-256-GCM decryption auth to blocking pool (zero plaintext written!)
    let verified = tokio::task::spawn_blocking(move || {
        let mut items = Vec::with_capacity(backups.len());
        let mut ok = 0usize;
        let mut bad = 0usize;
        for b in backups {
            let path = FsPath::new(&b.local_path);
            let is_enc = b.encrypted || is_encrypted_backup_file(path).unwrap_or(false);
            if !path.exists() {
                bad += 1;
                let _ = db.update_transfer_verification(b.id, "missing");
                items.push(VerifyItem {
                    local_path: b.local_path,
                    status: "missing".into(),
                    expected_sha256: b.sha256,
                    actual_sha256: None,
                    encrypted: is_enc,
                    decrypt_verified: None,
                });
                continue;
            }
            match compute_local_file_sha256(path) {
                Ok(actual) => {
                    let sha_ok = match b.sha256.as_deref() {
                        Some(expected) => expected.eq_ignore_ascii_case(&actual),
                        None => false,
                    };
                    if !sha_ok {
                        bad += 1;
                        let st = if b.sha256.is_none() { "no_hash" } else { "corrupt" };
                        let _ = db.update_transfer_verification(b.id, st);
                        items.push(VerifyItem {
                            local_path: b.local_path,
                            status: st.into(),
                            expected_sha256: b.sha256,
                            actual_sha256: Some(actual),
                            encrypted: is_enc,
                            decrypt_verified: if is_enc { Some(false) } else { None },
                        });
                        continue;
                    }
                    if is_enc {
                        let kref = b
                            .encryption_key_ref
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .or(job.destination.encryption_key_ref.as_deref());
                        let dec_ok = kref
                            .and_then(|r| secrets.resolve(r).ok())
                            .and_then(|raw| BackupRecoveryKey::parse(raw.expose()).ok())
                            .and_then(|rk| verify_encrypted_backup_streaming(path, &rk).ok())
                            .is_some();
                        if dec_ok {
                            ok += 1;
                            let _ = db.update_transfer_verification(b.id, "verified_encrypted");
                            items.push(VerifyItem {
                                local_path: b.local_path,
                                status: "ok".into(),
                                expected_sha256: b.sha256,
                                actual_sha256: Some(actual),
                                encrypted: true,
                                decrypt_verified: Some(true),
                            });
                        } else {
                            bad += 1;
                            let _ = db.update_transfer_verification(b.id, "decrypt_verify_failed");
                            items.push(VerifyItem {
                                local_path: b.local_path,
                                status: "decrypt_failed".into(),
                                expected_sha256: b.sha256,
                                actual_sha256: Some(actual),
                                encrypted: true,
                                decrypt_verified: Some(false),
                            });
                        }
                    } else {
                        ok += 1;
                        let _ = db.update_transfer_verification(b.id, "verified_sha256");
                        items.push(VerifyItem {
                            local_path: b.local_path,
                            status: "ok".into(),
                            expected_sha256: b.sha256,
                            actual_sha256: Some(actual),
                            encrypted: false,
                            decrypt_verified: None,
                        });
                    }
                }
                Err(_) => {
                    bad += 1;
                    let _ = db.update_transfer_verification(b.id, "error");
                    items.push(VerifyItem {
                        local_path: b.local_path,
                        status: "error".into(),
                        expected_sha256: b.sha256,
                        actual_sha256: None,
                        encrypted: is_enc,
                        decrypt_verified: None,
                    });
                }
            }
        }
        (items, ok, bad)
    })
    .await;

    match verified {
        Ok((items, ok, bad)) => Json(serde_json::json!({
            "job_id": id,
            "total": items.len(),
            "verified_ok": ok,
            "failed_or_missing": bad,
            "business_usability": "unverified",
            "note": "仅核验本地文件完整性与流式解密认证，不等同于数据库或业务恢复成功。",
            "items": items,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// A2: Controlled read-only preview of legacy plaintext backups remaining after enabling encryption.
/// Never auto-deletes any historical plaintext file.
pub async fn encryption_migration_preview(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Response {
    let job = {
        let cfg = state.config.read().unwrap();
        let Some(j) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        };
        j
    };
    let active = match state.db.list_active_backups_for_job(&id) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let legacy: Vec<_> = active
        .iter()
        .filter(|t| !t.encrypted)
        .map(|t| {
            serde_json::json!({
                "transfer_id": t.id,
                "local_path": t.local_path,
                "size": if t.local_size > 0 { t.local_size } else { t.remote_size },
                "created_at": t.created_at,
                "exists": FsPath::new(&t.local_path).exists(),
            })
        })
        .collect();
    Json(serde_json::json!({
        "job_id": id,
        "encrypt_local": job.destination.encrypt_local,
        "legacy_plaintext_count": legacy.len(),
        "auto_delete_disabled": true,
        "note": "开启加密后旧明文副本不会计入加密策略已满足，也不会被自动删除；请确认新版加密副本可恢复后再人工处理旧明文。",
        "items": legacy,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct PinBackupBody {
    pub pinned: bool,
}

/// A3/B4: Pin or unpin a critical backup copy (unpinning requires step-up verification).
pub async fn pin_job_backup(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path((id, transfer_id)): Path<(String, i64)>,
    Json(body): Json<PinBackupBody>,
) -> Response {
    let target = format!("{id}:{transfer_id}");
    if !body.pinned {
        let digest = compute_change_digest(&["backup.unpin", &target, "false"]);
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "backup.unpin",
            &target,
            Some(&digest),
        ) {
            return step_up_required_with_digest_resp("backup.unpin", &target, Some(&digest), msg);
        }
    }
    match state.db.get_transfer_by_id(transfer_id) {
        Ok(Some(rec)) if rec.job_id == id => match state.db.set_transfer_pinned(transfer_id, body.pinned) {
            Ok(updated) => {
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    if body.pinned { "backup.pin" } else { "backup.unpin" },
                    &target,
                    "success",
                    None,
                );
                Json(serde_json::json!({ "ok": updated, "transfer_id": transfer_id, "pinned": body.pinned }))
                    .into_response()
            }
            Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        Ok(_) => err_resp(StatusCode::NOT_FOUND, "backup record not found for job"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize, Default)]
pub struct DrillBody {
    #[serde(default)]
    pub transfer_id: Option<i64>,
    #[serde(default)]
    pub isolated_dir: Option<String>,
}

/// B3: Runs an isolated, non-overwriting recovery drill (never executes scripts or imports DBs).
pub async fn run_job_drill(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
    body: Option<Json<DrillBody>>,
) -> Response {
    let (cfg, job) = {
        let c = state.config.read().unwrap().clone();
        let Some(j) = c.jobs.iter().find(|j| j.id == id).cloned() else {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        };
        (c, j)
    };
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let drill_root = match req.isolated_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => crate::config::expand_tilde_str(custom),
        None => cfg.resolved_data_dir().join("recovery-drills"),
    };
    let db = state.db.clone();
    let secrets = state.secrets.clone();
    let tid = req.transfer_id;

    let res = tokio::task::spawn_blocking(move || {
        run_recovery_drill(&db, &secrets, &job, tid, &drill_root, None)
    })
    .await;

    match res {
        Ok(Ok(rec)) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "backup.drill",
                &format!("{id}:{}", rec.transfer_id),
                if rec.restore_ok { "success" } else { "failed" },
                Some(&rec.summary),
            );
            Json(rec).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn list_job_drills(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    match state.db.list_recovery_drills(Some(&id), 30) {
        Ok(items) => Json(serde_json::json!({ "job_id": id, "items": items })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// B4: Lists backups currently in the delayed-delete quarantine trash for a job.
pub async fn list_job_trash(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    match state.db.list_trashed_backups_for_job(&id) {
        Ok(items) => {
            let total_bytes: i64 = items
                .iter()
                .map(|t| if t.local_size > 0 { t.local_size } else { t.remote_size }.max(0))
                .sum();
            Json(serde_json::json!({
                "job_id": id,
                "count": items.len(),
                "quarantined_bytes": total_bytes,
                "items": items,
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// B4: Restores a quarantined backup from `.mavltbackup-trash` without overwriting existing files.
pub async fn restore_job_trash_item(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path((id, transfer_id)): Path<(String, i64)>,
) -> Response {
    let job = {
        let cfg = state.config.read().unwrap();
        let Some(j) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        };
        j
    };
    let _lock = match state.runner.try_acquire_job_lock(&job) {
        Ok(g) => g,
        Err(crate::error::MavltBackupError::JobLocked(detail)) => {
            return err_resp(StatusCode::CONFLICT, format!("job '{detail}' is currently locked"));
        }
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    match restore_from_trash(&state.db, &job, transfer_id) {
        Ok(path) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "backup.trash.restore",
                &format!("{id}:{transfer_id}"),
                "success",
                None,
            );
            Json(serde_json::json!({
                "ok": true,
                "transfer_id": transfer_id,
                "restored_path": path.display().to_string(),
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize, Default)]
pub struct DecryptBackupBody {
    #[serde(default)]
    pub output_dir: Option<String>,
    /// Optional one-time offline recovery key (`MVB-RK1-...`); never logged or persisted.
    #[serde(default)]
    pub recovery_key: Option<String>,
}

/// Step-Up protected isolated backup decryption export (streaming AES-256-GCM).
/// Never overwrites existing files, never leaves partial plaintext on failure,
/// and never logs or persists a supplied offline recovery key.
pub async fn decrypt_job_backup(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path((id, transfer_id)): Path<(String, i64)>,
    body: Option<Json<DecryptBackupBody>>,
) -> Response {
    let (cfg, job) = {
        let c = state.config.read().unwrap().clone();
        let Some(j) = c.jobs.iter().find(|j| j.id == id).cloned() else {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        };
        (c, j)
    };
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let rec = match state.db.get_transfer_by_id(transfer_id) {
        Ok(Some(r)) if r.job_id == id => r,
        Ok(_) => return err_resp(StatusCode::NOT_FOUND, "backup record not found for job"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if !rec.encrypted {
        return err_resp(StatusCode::BAD_REQUEST, "该备份文件为明文副本，无需解密");
    }

    let out_base = match req
        .output_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => crate::config::expand_tilde_str(custom),
        None => cfg
            .resolved_data_dir()
            .join("decrypted-restores")
            .join(&job.id),
    };
    let out_base_str = out_base.display().to_string();
    let target = format!("{id}:{transfer_id}");
    let key_source = if req
        .recovery_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some()
    {
        "inline_recovery_key"
    } else {
        "bound_key_ref"
    };
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "backup.decrypt",
        &target,
        &[&out_base_str, key_source],
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "backup.decrypt",
        &target,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "backup.decrypt",
            &target,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp("backup.decrypt", &target, Some(&change_digest), msg);
    }

    let src_path = PathBuf::from(&rec.local_path);
    let job_root = crate::config::expand_tilde(&job.destination.local_dir);
    let canon_job_root = match std::fs::canonicalize(&job_root) {
        Ok(p) => p,
        Err(_) => return err_resp(StatusCode::BAD_REQUEST, "本地备份目录不存在或不可访问"),
    };
    let Ok(src_meta) = std::fs::symlink_metadata(&src_path) else {
        return err_resp(StatusCode::NOT_FOUND, "本地加密备份文件不存在或已被移除");
    };
    if src_meta.file_type().is_symlink() || !src_meta.is_file() {
        return err_resp(StatusCode::BAD_REQUEST, "拒绝解密非普通文件或符号链接");
    }
    let canon_src = match std::fs::canonicalize(&src_path) {
        Ok(p) if p.starts_with(&canon_job_root) => p,
        _ => return err_resp(StatusCode::BAD_REQUEST, "备份文件路径超出当前任务受管目录范围"),
    };

    // Resolve recovery key (either one-time inline MVB-RK1-... or bound backup_encryption secret ref)
    let recovery_key = if let Some(raw_rk) = req
        .recovery_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match BackupRecoveryKey::parse(raw_rk) {
            Ok(k) => k,
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("恢复密钥格式错误：{e}")),
        }
    } else {
        let key_ref = rec
            .encryption_key_ref
            .as_deref()
            .or(job.destination.encryption_key_ref.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(kref) = key_ref else {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "未绑定加密密钥引用，请直接粘贴离线保存的恢复密钥 (MVB-RK1-...)",
            );
        };
        if let Err(e) =
            crate::security::authz::authorize_secret_ref_for_backup_encryption(&state.db, kref)
        {
            return err_resp(StatusCode::FORBIDDEN, e.to_string());
        }
        let secret = match state.secrets.resolve(kref) {
            Ok(s) => s,
            Err(e) => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    format!("无法读取已绑定的恢复密钥引用：{e}"),
                )
            }
        };
        match BackupRecoveryKey::parse(secret.expose()) {
            Ok(k) => k,
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        }
    };

    let raw_name = canon_src
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("restored-backup");
    let plain_name = raw_name
        .strip_suffix(".mvbenc")
        .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\') && *s != "." && *s != "..")
        .unwrap_or("restored-backup.bin")
        .to_string();

    let expected_plain_sha = rec.plaintext_sha256.clone();
    let ts_dir = format!(
        "restore-{}-{}-{}",
        transfer_id,
        Utc::now().format("%Y%m%d-%H%M%S"),
        &uuid::Uuid::new_v4().simple().to_string()[..6]
    );
    let isolated_dir = out_base.join(ts_dir);
    let dst_path = isolated_dir.join(&plain_name);
    let dst_path_str = dst_path.display().to_string();
    let default_decrypt_root = cfg
        .resolved_data_dir()
        .join("decrypted-restores")
        .join(&job.id);
    let can_reveal = out_base == default_decrypt_root;

    let started = std::time::Instant::now();
    let work = tokio::task::spawn_blocking(move || -> crate::error::Result<(u64, String)> {
        crate::platform::create_private_dir_all(&isolated_dir)?;
        let written = decrypt_backup_file(&canon_src, &dst_path, &recovery_key)?;
        let sha = compute_local_file_sha256(&dst_path)?;
        Ok((written, sha))
    })
    .await;

    let duration_ms = started.elapsed().as_millis() as u64;
    match work {
        Ok(Ok((plaintext_bytes, plaintext_sha256))) => {
            let sha_matched = expected_plain_sha
                .as_deref()
                .map(|exp| exp.eq_ignore_ascii_case(&plaintext_sha256));
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "backup.decrypt",
                &target,
                "success",
                Some(&format!("bytes={plaintext_bytes} key_source={key_source}")),
            );
            Json(serde_json::json!({
                "ok": true,
                "transfer_id": transfer_id,
                "restored_file": dst_path_str,
                "plaintext_bytes": plaintext_bytes,
                "plaintext_sha256": plaintext_sha256,
                "plaintext_sha256_matched": sha_matched,
                "can_reveal": can_reveal,
                "duration_ms": duration_ms,
            }))
            .into_response()
        }
        Ok(Err(e)) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "backup.decrypt",
                &target,
                "failed",
                Some(&format!("key_source={key_source}")),
            );
            err_resp(StatusCode::BAD_REQUEST, format!("解密失败：{e}"))
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
