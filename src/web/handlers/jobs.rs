use crate::config::{validate_job, JobConfig, PreExecConfig, PreExecMode, SourceConfig, SshConfig};
use crate::engine::retention::run_retention;
use crate::engine::transfer::compute_local_file_sha256;
use crate::ssh::client::{connect_sftp, test_connection};
use crate::ssh::matcher::{browse_remote_dir, discover_remote_files, discover_subdir_scripts};
use crate::web::handlers::notify_scheduler_reload;
use crate::web::security::err_resp;
use crate::web::WebState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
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
        let active_bytes: i64 = active_list.iter().map(|t| t.remote_size.max(0)).sum();
        let running = state.runner.is_job_running(&job.id);
        let progress = state.runner.get_job_progress(&job.id);
        enriched.push(serde_json::json!({
            "config": job,
            "state": js,
            "running": running,
            "progress": progress,
            "active_backups": active_backups,
            "active_bytes": active_bytes,
        }));
    }

    Json(enriched).into_response()
}

pub async fn upsert_job(State(state): State<WebState>, Json(job): Json<JobConfig>) -> Response {
    if let Err(e) = validate_job(&job) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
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

    let mut cfg = state.config.write().unwrap();
    if let Err(e) = crate::security::exec_guard::validate_pre_exec_for_job(
        &job.pre_exec,
        Some(&job.source.remote_path),
        &cfg.security,
    ) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    let mut updated = cfg.clone();
    if let Some(existing) = updated.jobs.iter_mut().find(|j| j.id == job.id) {
        *existing = job.clone();
    } else {
        updated.jobs.push(job.clone());
    }
    if let Err(e) = updated.save_atomic(&state.config_path) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    *cfg = updated;
    drop(cfg);

    notify_scheduler_reload(&state);
    state.runner.emit_event(
        "info",
        Some(&job.id),
        None,
        "config_updated",
        format!("Saved job '{}' and reloaded scheduler", job.name),
    );
    Json(serde_json::json!({ "ok": true, "id": job.id })).into_response()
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
}

pub async fn patch_job(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(patch): Json<JobPatchBody>,
) -> Response {
    let mut cfg = state.config.write().unwrap();
    let mut updated = cfg.clone();
    let Some(job) = updated.jobs.iter_mut().find(|j| j.id == id) else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };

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
    let snapshot = job.clone();
    if let Err(e) = updated.save_atomic(&state.config_path) {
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
        format!("Updated job '{id}' quick settings"),
    );
    Json(serde_json::json!({ "ok": true, "job": snapshot })).into_response()
}

pub async fn delete_job(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let mut cfg = state.config.write().unwrap();
    let mut updated = cfg.clone();
    let before = updated.jobs.len();
    updated.jobs.retain(|j| j.id != id);
    if updated.jobs.len() == before {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    }
    if let Err(e) = updated.save_atomic(&state.config_path) {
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
    if let Err(e) = updated.save_atomic(&state.config_path) {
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
    if state.runner.is_job_running(&id) {
        return err_resp(StatusCode::CONFLICT, format!("job '{id}' is already running"));
    }

    let runner = state.runner.clone();
    let cancel = state.shutdown.child_token();
    tokio::spawn(async move {
        let _ = runner.run_job(&cfg, &job, "manual", cancel).await;
    });
    Json(serde_json::json!({ "ok": true, "started": true, "job_id": id })).into_response()
}

pub async fn run_all_jobs(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let mut started = Vec::new();
    let mut skipped = Vec::new();
    for job in cfg.jobs.iter().filter(|j| j.enabled).cloned() {
        if state.runner.is_job_running(&job.id) {
            skipped.push(job.id);
            continue;
        }
        started.push(job.id.clone());
        let runner = state.runner.clone();
        let cfg_clone = cfg.clone();
        let cancel: CancellationToken = state.shutdown.child_token();
        tokio::spawn(async move {
            let _ = runner.run_job(&cfg_clone, &job, "manual", cancel).await;
        });
    }
    Json(serde_json::json!({ "ok": true, "started": started, "skipped": skipped })).into_response()
}

pub async fn test_ssh(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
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
    let target_policy = ssh
        .host_key_policy
        .unwrap_or(cfg.security.default_host_key_policy);
    let jump_policy = ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    match test_connection(
        &ssh,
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
    let target_policy = body
        .ssh
        .host_key_policy
        .unwrap_or(cfg.security.default_host_key_policy);
    let jump_policy = body
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let conn = match connect_sftp(
        &body.ssh,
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
    let discovered = discover_remote_files(&conn.sftp, &body.source, conn.io_timeout).await;
    let tenant_scripts = if let Some(ref pre) = body.pre_exec {
        if pre.enabled && pre.mode == PreExecMode::PerSubdirScript {
            discover_subdir_scripts(
                &conn.sftp,
                pre,
                Some(&body.source.remote_path),
                conn.io_timeout,
            )
            .await
            .unwrap_or_default()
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
    let target_policy = body
        .ssh
        .host_key_policy
        .unwrap_or(cfg.security.default_host_key_policy);
    let jump_policy = body
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let conn = match connect_sftp(
        &body.ssh,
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
    let target_policy = cfg.effective_host_key_policy(&job);
    let jump_policy = job
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let req_path = body
        .map(|Json(b)| b.path)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| job.source.remote_path.clone());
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
    let browsed = browse_remote_dir(&conn.sftp, &req_path, conn.io_timeout).await;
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
    let tenant_scripts =
        if job.pre_exec.enabled && job.pre_exec.mode == PreExecMode::PerSubdirScript {
            discover_subdir_scripts(
                &conn.sftp,
                &job.pre_exec,
                Some(&job.source.remote_path),
                conn.io_timeout,
            )
            .await
            .unwrap_or_default()
        } else {
            Vec::new()
        };
    conn.close().await;
    let files = match discovered {
        Ok(f) => f,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    };

    let mut out = Vec::with_capacity(files.len());
    for f in files {
        let already_synced = state
            .db
            .find_synced_transfer(&job.id, &f.remote_path, f.size, f.mtime)
            .ok()
            .flatten()
            .map(|prev| FsPath::new(&prev.local_path).exists())
            .unwrap_or(false);
        out.push(serde_json::json!({
            "remote_path": f.remote_path,
            "relative_path": f.relative_path,
            "file_name": f.file_name,
            "size": f.size,
            "mtime": f.mtime,
            "already_synced": already_synced,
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
    let mut items = Vec::with_capacity(records.len());
    for (idx, rec) in records.into_iter().enumerate() {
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
        let protected = job.retention.enabled && idx < job.retention.min_keep_count;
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
        items.push(serde_json::json!({
            "id": rec.id,
            "file_name": file_name,
            "relative_path": relative_path,
            "local_path": rec.local_path,
            "remote_path": rec.remote_path,
            "size": rec.remote_size,
            "sha256": rec.sha256,
            "verified_remote_checksum": rec.verified_remote_checksum,
            "created_at": rec.created_at,
            "exists": exists,
            "protected": protected,
            "expires_in_days": expires_in_days,
        }));
    }
    Json(serde_json::json!({
        "job_id": id,
        "local_dir": expanded_root.display().to_string(),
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
    if let Err(e) = std::fs::create_dir_all(&root) {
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
        match std::fs::canonicalize(&fp) {
            Ok(canon_file) if canon_file.starts_with(&canon_root) => (canon_file, true),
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
}
fn default_true_q() -> bool {
    true
}

pub async fn run_job_retention(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Query(q): Query<RetentionQuery>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    let db = state.db.clone();
    let stale_hours = cfg.general.stale_part_hours;
    let dry_run = q.dry_run;
    let res = tokio::task::spawn_blocking(move || {
        run_retention(&db, &job, None, stale_hours, dry_run, Utc::now())
    })
    .await;
    match res {
        Ok(Ok(rep)) => Json(rep).into_response(),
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
}

pub async fn verify_job_backups(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    {
        let cfg = state.config.read().unwrap();
        if !cfg.jobs.iter().any(|j| j.id == id) {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        }
    }
    let backups = match state.db.list_active_backups_for_job(&id) {
        Ok(b) => b,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    // Offload disk SHA-256 hashing to blocking pool so multi-GB backups never stall Tokio workers.
    let verified = tokio::task::spawn_blocking(move || {
        let mut items = Vec::with_capacity(backups.len());
        let mut ok = 0usize;
        let mut bad = 0usize;
        for b in backups {
            let path = FsPath::new(&b.local_path);
            if !path.exists() {
                bad += 1;
                items.push(VerifyItem {
                    local_path: b.local_path,
                    status: "missing".into(),
                    expected_sha256: b.sha256,
                    actual_sha256: None,
                });
                continue;
            }
            match compute_local_file_sha256(path) {
                Ok(actual) => match b.sha256.as_deref() {
                    Some(expected) if expected.eq_ignore_ascii_case(&actual) => {
                        ok += 1;
                        items.push(VerifyItem {
                            local_path: b.local_path,
                            status: "ok".into(),
                            expected_sha256: b.sha256,
                            actual_sha256: Some(actual),
                        });
                    }
                    Some(_) => {
                        bad += 1;
                        items.push(VerifyItem {
                            local_path: b.local_path,
                            status: "corrupt".into(),
                            expected_sha256: b.sha256,
                            actual_sha256: Some(actual),
                        });
                    }
                    None => {
                        ok += 1;
                        items.push(VerifyItem {
                            local_path: b.local_path,
                            status: "no_hash".into(),
                            expected_sha256: None,
                            actual_sha256: Some(actual),
                        });
                    }
                },
                Err(_) => {
                    bad += 1;
                    items.push(VerifyItem {
                        local_path: b.local_path,
                        status: "error".into(),
                        expected_sha256: b.sha256,
                        actual_sha256: None,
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
            "items": items,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
