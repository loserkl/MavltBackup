//! Local configuration & SQLite snapshot backup API handlers.

use super::*;
use crate::config::{validate_local_backup_config, LocalBackupConfig};
use crate::services::local_backup::{
    delete_local_backup_snapshot, is_safe_local_backup_archive_path, verify_local_backup_snapshot,
};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use std::net::SocketAddr;
use std::path::PathBuf;

/// Returns local config backup status, effective settings, and active snapshot history.
pub async fn list_local_backups(State(state): State<WebState>) -> Response {
    let status = state.local_backup.status();
    let backups = state
        .db
        .list_local_config_backups(50, false)
        .unwrap_or_default();
    let items: Vec<serde_json::Value> = backups
        .into_iter()
        .map(|b| {
            let file_exists = std::path::Path::new(&b.archive_path).is_file();
            let filename = std::path::Path::new(&b.archive_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&b.id)
                .to_string();
            serde_json::json!({
                "id": b.id,
                "trigger": b.trigger,
                "status": b.status,
                "filename": filename,
                "archive_path": b.archive_path,
                "archive_size": b.archive_size,
                "sha256": b.sha256,
                "included_items": b.included_items,
                "schema_version": b.schema_version,
                "app_version": b.app_version,
                "created_at": b.created_at,
                "error_message": b.error_message,
                "file_exists": file_exists,
            })
        })
        .collect();
    Json(serde_json::json!({
        "status": status,
        "backups": items,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct UpdateLocalBackupSettingsBody {
    pub enabled: Option<bool>,
    pub interval_hours: Option<u32>,
    pub keep_count: Option<usize>,
    /// Pass `Some("")` to reset back to `<data_dir>/config-backups`, or a custom directory path.
    pub backup_dir: Option<String>,
}

/// Updates `[local_backup]` settings atomically with step-up verification when weakening or when `step_up_on_settings` is enabled.
pub async fn update_local_backup_settings(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<UpdateLocalBackupSettingsBody>,
) -> Response {
    let (cur_lb, step_up_enabled, step_up_settings, baseline_err) = {
        let cfg = state.config.read_unpoisoned();
        (
            cfg.local_backup.clone(),
            cfg.security.step_up_enabled,
            cfg.security.step_up_on_settings,
            cfg.baseline_alert().map(str::to_string),
        )
    };

    let next_enabled = body.enabled.unwrap_or(cur_lb.enabled);
    let next_interval = body.interval_hours.unwrap_or(cur_lb.interval_hours);
    let next_keep = body.keep_count.unwrap_or(cur_lb.keep_count);
    let next_dir = match body.backup_dir {
        Some(ref raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed))
            }
        }
        None => cur_lb.backup_dir.clone(),
    };

    let candidate = LocalBackupConfig {
        enabled: next_enabled,
        interval_hours: next_interval,
        keep_count: next_keep,
        backup_dir: next_dir,
    };
    if let Err(e) = validate_local_backup_config(&candidate) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }

    let changed = candidate != cur_lb;
    let weakening = (cur_lb.enabled && !candidate.enabled)
        || candidate.keep_count < cur_lb.keep_count
        || candidate.interval_hours > cur_lb.interval_hours
        || candidate.backup_dir != cur_lb.backup_dir;

    if changed && step_up_enabled && (step_up_settings || weakening) {
        if weakening {
            if let Some(alert) = baseline_err {
                return err_code_resp(
                    StatusCode::CONFLICT,
                    "baseline_unavailable",
                    format!("安全基线异常，已阻止修改本地配置备份保护策略：{alert}"),
                );
            }
        }
        let enabled_s = if candidate.enabled { "1" } else { "0" };
        let interval_s = candidate.interval_hours.to_string();
        let keep_s = candidate.keep_count.to_string();
        let dir_s = candidate
            .backup_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let digest = state.security.compute_protected_digest(
            &sess.session_id,
            "settings.local_backup.update",
            "local_backup",
            &[
                "enabled",
                enabled_s,
                "interval_hours",
                &interval_s,
                "keep_count",
                &keep_s,
                "backup_dir",
                &dir_s,
            ],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "settings.local_backup.update",
            "local_backup",
            Some(&digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "settings.local_backup.update",
                "local_backup",
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "settings.local_backup.update",
                "local_backup",
                Some(&digest),
                msg,
            );
        }
    }

    if changed {
        let mut cfg = state.config.write_unpoisoned();
        if !state.security.session_still_active(&sess) {
            return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
        }
        if cfg.local_backup != cur_lb {
            return err_code_resp(
                StatusCode::CONFLICT,
                "config_conflict",
                "本地备份配置已变更，请刷新后重试",
            );
        }
        let mut updated = cfg.clone();
        updated.local_backup = candidate.clone();
        if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        *cfg = updated;
        drop(cfg);

        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "settings.local_backup.update",
            "local_backup",
            "success",
            Some(&format!(
                "enabled={} interval={}h keep={}",
                candidate.enabled, candidate.interval_hours, candidate.keep_count
            )),
        );
        notify_scheduler_reload(&state);
    }

    Json(serde_json::json!({
        "ok": true,
        "status": state.local_backup.status(),
    }))
    .into_response()
}

/// Triggers an immediate manual local configuration & SQLite snapshot backup.
pub async fn run_local_backup_now(
    State(state): State<WebState>,
    Extension(_sess): Extension<AuthenticatedSession>,
) -> Response {
    match state.local_backup.run_now("manual").await {
        Ok(res) => Json(serde_json::json!({
            "ok": true,
            "result": res,
            "status": state.local_backup.status(),
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Verifies archive integrity, manifest per-file SHA-256 checksums, and SQLite snapshot health.
pub async fn verify_local_backup(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let db = state.db.clone();
    let id_clone = id.clone();
    let res =
        tokio::task::spawn_blocking(move || verify_local_backup_snapshot(&db, &id_clone)).await;
    match res {
        Ok(Ok(report)) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "local_backup.verify",
                &id,
                if report.ok { "success" } else { "failed" },
                Some(&format!(
                    "files={} sqlite_ok={}",
                    report.verified_files.len(),
                    report.sqlite_integrity_ok
                )),
            );
            Json(serde_json::json!({ "ok": report.ok, "report": report })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::NOT_FOUND, e.to_string()),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Downloads a local configuration backup `.tar.gz` archive (authenticated + step-up + audited).
pub async fn download_local_backup(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_settings()
    {
        if let Err(msg) =
            state
                .security
                .consume_step_up(&sess.session_id, &headers, "local_backup.download", &id)
        {
            return step_up_required_resp("local_backup.download", &id, msg);
        }
    }
    let rec = match state.db.get_local_config_backup(&id) {
        Ok(Some(r)) if r.pruned_at.is_none() => r,
        Ok(_) => return err_resp(StatusCode::NOT_FOUND, format!("未找到本地备份快照 '{id}'")),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let archive_path = PathBuf::from(&rec.archive_path);
    let is_regular = std::fs::symlink_metadata(&archive_path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false);
    if !is_safe_local_backup_archive_path(&archive_path) || !is_regular {
        return err_resp(StatusCode::NOT_FOUND, "本地备份归档文件不存在或已失效");
    }
    let filename = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        .unwrap_or("markbackup-local-backup.tar.gz")
        .to_string();

    let mut file = match tokio::fs::File::open(&archive_path).await {
        Ok(f) => f,
        Err(e) => {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("无法读取备份文件: {e}"),
            )
        }
    };
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "local_backup.download",
        &id,
        "success",
        Some(&format!("size={}", rec.archive_size)),
    );

    let (tx, rx) = tokio::sync::mpsc::channel::<std::result::Result<Vec<u8>, std::io::Error>>(4);
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match file.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(Ok(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });
    let body = Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx));
    match Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/gzip")
        .header(
            CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .header(CACHE_CONTROL, "no-store")
        .body(body)
    {
        Ok(resp) => resp,
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Deletes a recorded local configuration backup snapshot (step-up gated when `step_up_on_settings` is enabled).
pub async fn delete_local_backup(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    match state.db.get_local_config_backup(&id) {
        Ok(Some(r)) if r.pruned_at.is_none() => {}
        Ok(_) => return err_resp(StatusCode::NOT_FOUND, format!("未找到本地备份快照 '{id}'")),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    let require_step_up = state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_delete();
    if require_step_up {
        let digest = state.security.compute_protected_digest(
            &sess.session_id,
            "local_backup.delete",
            &id,
            &["id", &id],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "local_backup.delete",
            &id,
            Some(&digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "local_backup.delete",
                &id,
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "local_backup.delete",
                &id,
                Some(&digest),
                msg,
            );
        }
    }

    let db = state.db.clone();
    let id_clone = id.clone();
    let res =
        tokio::task::spawn_blocking(move || delete_local_backup_snapshot(&db, &id_clone)).await;
    match res {
        Ok(Ok(_)) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "local_backup.delete",
                &id,
                "success",
                None,
            );
            Json(serde_json::json!({
                "ok": true,
                "status": state.local_backup.status(),
            }))
            .into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::NOT_FOUND, e.to_string()),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Opens the local config backup directory in the native OS file manager (direct local loopback only).
pub async fn open_local_backup_dir(
    State(state): State<WebState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if !state
        .security
        .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0))
    {
        return err_resp(
            StatusCode::FORBIDDEN,
            "仅允许在本机直连管理台中打开本地文件管理器",
        );
    }
    let dir = state.config.read_unpoisoned().resolved_local_backup_dir();
    if let Err(e) = crate::platform::harden_dir_permissions(&dir) {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to prepare local backup dir: {e}"),
        );
    }
    match crate::platform::desktop_ui::open_in_file_manager(&dir, false) {
        Ok(()) => Json(serde_json::json!({ "ok": true, "path": dir.display().to_string() }))
            .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}
