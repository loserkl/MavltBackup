//! Backup job listing, creation/update, partial patching, deletion, toggling, and manual run triggers.

use super::*;

pub async fn list_jobs(State(state): State<WebState>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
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
            .map(|t| {
                if t.local_size > 0 {
                    t.local_size
                } else {
                    t.remote_size
                }
                .max(0)
            })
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
            let already_approved = existing_refs.iter().flatten().any(|e| e.trim() == trimmed);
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
    let has_encrypt_local_field = dest_obj
        .map(|d| d.contains_key("encrypt_local"))
        .unwrap_or(false);
    let has_encryption_key_ref_field = dest_obj
        .map(|d| d.contains_key("encryption_key_ref"))
        .unwrap_or(false);
    let has_require_mount_field = dest_obj
        .map(|d| d.contains_key("require_mount_identity"))
        .unwrap_or(false);
    let has_os_field = obj.contains_key("os");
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
        let mut cfg = state.config.write_unpoisoned();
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
                job.destination.encryption_key_ref =
                    existing.destination.encryption_key_ref.clone();
            }
            if !has_require_mount_field {
                job.destination.require_mount_identity =
                    existing.destination.require_mount_identity;
            }
            if !has_os_field {
                job.os = existing.os;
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
                    e.ssh
                        .jump_host
                        .as_deref()
                        .and_then(|j| j.password_ref.as_deref()),
                    e.ssh
                        .jump_host
                        .as_deref()
                        .and_then(|j| j.passphrase_ref.as_deref()),
                    e.destination.encryption_key_ref.as_deref(),
                ]
            })
            .unwrap_or_default();
        let next_refs = vec![
            job.ssh.password_ref.as_deref(),
            job.ssh.passphrase_ref.as_deref(),
            job.ssh
                .jump_host
                .as_deref()
                .and_then(|j| j.password_ref.as_deref()),
            job.ssh
                .jump_host
                .as_deref()
                .and_then(|j| j.passphrase_ref.as_deref()),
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
            let change_digest =
                compute_change_digest(&["job.security_change", &job.id, &prev_hash, &next_hash]);
            let primary_action =
                if risk_changes.len() == 1 && (risk_changes[0].contains("抓取前远程脚本")) {
                    "job.pre_exec"
                } else {
                    "job.security_change"
                };
            if cfg.security.requires_step_up_for_settings() {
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
        }

        let mut updated = cfg.clone();
        if let Some(existing) = updated.jobs.iter_mut().find(|j| j.id == job.id) {
            *existing = job.clone();
        } else {
            updated.jobs.push(job.clone());
        }
        if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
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
        let mut cfg = state.config.write_unpoisoned();
        let mut updated = cfg.clone();
        let Some(job) = updated.jobs.iter_mut().find(|j| j.id == id) else {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        };
        let prev_job = job.clone();
        let prev_hash = job_config_hash(&prev_job);
        if let Some(ref exp) = patch.expected_config_hash {
            if !exp.trim().is_empty() && exp.trim() != prev_hash {
                return err_resp(StatusCode::CONFLICT, "任务配置已被并发修改，请刷新后重试");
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
        if !risk_changes.is_empty() && cfg.security.requires_step_up_for_settings() {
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
        if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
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
    if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_delete()
    {
        if let Err(msg) =
            state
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
    }
    {
        let mut cfg = state.config.write_unpoisoned();
        let mut updated = cfg.clone();
        let before = updated.jobs.len();
        updated.jobs.retain(|j| j.id != id);
        if updated.jobs.len() == before {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        }
        if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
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
    let mut cfg = state.config.write_unpoisoned();
    let mut updated = cfg.clone();
    let Some(job) = updated.jobs.iter_mut().find(|j| j.id == id) else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    job.enabled = !job.enabled;
    let enabled = job.enabled;
    if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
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
        format!(
            "Job '{id}' {}",
            if enabled { "enabled" } else { "disabled" }
        ),
    );
    Json(serde_json::json!({ "ok": true, "enabled": enabled })).into_response()
}

pub async fn run_job(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    let lock_guard = match state.runner.try_acquire_job_lock(&job) {
        Ok(g) => g,
        Err(crate::error::MavltBackupError::JobLocked(detail)) => {
            return err_resp(
                StatusCode::CONFLICT,
                format!("job '{detail}' is already running"),
            );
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

pub async fn cancel_job(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let exists = state
        .config
        .read_unpoisoned()
        .jobs
        .iter()
        .any(|j| j.id == id);
    if !exists {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    }
    let cancelling = state.runner.cancel_job(&id);
    if cancelling {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "job.cancel",
            &id,
            "success",
            Some("user requested backup cancellation"),
        );
        state.runner.emit_event(
            "warn",
            Some(&id),
            None,
            "job_cancelling",
            format!("已请求取消备份任务 '{id}'"),
        );
    }
    Json(serde_json::json!({
        "ok": true,
        "cancelling": cancelling,
        "job_id": id,
    }))
    .into_response()
}

pub async fn run_all_jobs(State(state): State<WebState>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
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
