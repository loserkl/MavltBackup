//! Local backup inventory, file-manager reveal, integrity verification, encryption migration preview, and isolated decryption.

use super::*;

use crate::engine::retention::RetentionAction;
use serde::Serialize;

#[derive(Serialize)]
struct BackupListing {
    job_id: String,
    local_dir: String,
    retention_warning: Option<String>,
    plan_digest: String,
    anomaly_frozen: bool,
    legacy_plaintext_count: usize,
    items: Vec<BackupItem>,
}

#[derive(Serialize)]
struct BackupItem {
    id: i64,
    file_name: String,
    relative_path: String,
    local_path: String,
    remote_path: String,
    remote_mtime: i64,
    remote_size: i64,
    size: i64,
    sha256: Option<String>,
    encrypted: bool,
    encryption_key_ref: Option<String>,
    encryption_key_version: Option<String>,
    pinned: bool,
    verified_status: Option<String>,
    last_verified_at: Option<String>,
    verified_remote_checksum: bool,
    created_at: String,
    exists: bool,
    protected: bool,
    retention_action: Option<RetentionAction>,
    retention_reason: Option<String>,
    tenant_group: Option<String>,
    expires_in_days: Option<i64>,
}

pub async fn job_backups(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let job = state
        .config
        .read_unpoisoned()
        .jobs
        .iter()
        .find(|j| j.id == id)
        .cloned();
    let Some(job) = job else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };

    // Keep the DB scan, filesystem probes and JSON serialization off the async worker.
    // Move fields directly into the wire format instead of building a second JSON tree.
    tokio::task::spawn_blocking(move || {
        let records = match state.db.list_active_backups_for_job(&id) {
            Ok(r) => r,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        let expanded_root = crate::config::expand_tilde(&job.destination.local_dir);
        let now = Utc::now();
        let mut plan = retention_for_listing(&records, &job, now);
        let mut legacy_plaintext_count = 0;
        let mut items = Vec::with_capacity(records.len());
        for rec in records {
            if job.destination.encrypt_local && !rec.encrypted {
                legacy_plaintext_count += 1;
            }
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
            let mut decision = plan.by_transfer_id.remove(&rec.id);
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
            items.push(BackupItem {
                id: rec.id,
                file_name,
                relative_path,
                local_path: rec.local_path,
                remote_path: rec.remote_path,
                remote_mtime: rec.remote_mtime,
                remote_size: rec.remote_size,
                size: disk_size,
                sha256: rec.sha256,
                encrypted: rec.encrypted,
                encryption_key_ref: rec.encryption_key_ref,
                encryption_key_version: rec.encryption_key_version,
                pinned: rec.pinned,
                verified_status: decision.as_mut().and_then(|d| d.verified_status.take()),
                last_verified_at: rec.last_verified_at,
                verified_remote_checksum: rec.verified_remote_checksum,
                created_at: rec.created_at,
                exists,
                protected: decision.as_ref().is_some_and(|d| d.protected),
                retention_action: decision.as_ref().map(|d| d.action),
                tenant_group: decision.as_mut().and_then(|d| d.tenant_group.take()),
                retention_reason: decision.map(|d| d.reason),
                expires_in_days,
            });
        }
        drop(plan.by_transfer_id);
        Json(BackupListing {
            job_id: id,
            local_dir: expanded_root.display().to_string(),
            retention_warning: plan.warning,
            plan_digest: plan.plan_digest,
            anomaly_frozen: plan.anomaly_frozen,
            legacy_plaintext_count,
            items,
        })
        .into_response()
    })
    .await
    .unwrap_or_else(|_| {
        err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "backup listing task failed",
        )
    })
}

#[derive(Deserialize, Default)]
pub struct OpenDirBody {
    file: Option<String>,
}

pub async fn open_job_dir(
    State(state): State<WebState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
    body: Option<Json<OpenDirBody>>,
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
    let cfg = state.config.read_unpoisoned().clone();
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
        let decrypt_root = cfg
            .resolved_data_dir()
            .join("decrypted-restores")
            .join(&job.id);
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

    match crate::platform::desktop_ui::open_in_file_manager(&target.0, target.1) {
        Ok(()) => Json(serde_json::json!({ "ok": true, "path": target.0.display().to_string() }))
            .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn verify_job_backups(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let job = {
        let cfg = state.config.read_unpoisoned();
        let Some(j) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        };
        j
    };
    let db = state.db.clone();
    let secrets = state.secrets.clone();
    let job_id = id.clone();

    let verified = tokio::task::spawn_blocking(move || {
        crate::services::backup_ops::verify_job_backups_on_disk(&db, &secrets, &job_id, Some(&job))
    })
    .await;

    match verified {
        Ok(Ok(summary)) => Json(serde_json::json!({
            "job_id": summary.job_id,
            "total": summary.total,
            "verified_ok": summary.verified_ok,
            "failed_or_missing": summary.failed_or_missing,
            "business_usability": "unverified",
            "note": "仅核验本地文件完整性与流式解密认证，不等同于数据库或业务恢复成功。",
            "items": summary.items,
        }))
        .into_response(),
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Controlled read-only preview of legacy plaintext backups remaining after enabling encryption.
/// Never auto-deletes any historical plaintext file.
pub async fn encryption_migration_preview(
    State(state): State<WebState>,
    Path(id): Path<String>,
    // Accept an empty POST or the console's {}. Consume the bounded body before
    // returning a potentially large response over the same HTTP connection.
    _body: axum::body::Bytes,
) -> Response {
    let encrypt_local = {
        let cfg = state.config.read_unpoisoned();
        let Some(j) = cfg.jobs.iter().find(|j| j.id == id) else {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        };
        j.destination.encrypt_local
    };

    #[derive(Serialize)]
    struct Preview<T> {
        job_id: String,
        encrypt_local: bool,
        legacy_plaintext_count: usize,
        auto_delete_disabled: bool,
        note: &'static str,
        items: Vec<T>,
    }

    tokio::task::spawn_blocking(move || {
        let items = match state.db.plaintext_backups(&id) {
            Ok(items) => items,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        Json(Preview {
            job_id: id,
            encrypt_local,
            legacy_plaintext_count: items.len(),
            auto_delete_disabled: true,
            note: "开启加密后旧明文副本不会计入加密策略已满足，也不会被自动删除；请确认新版加密副本可恢复后再人工处理旧明文。",
            items,
        })
        .into_response()
    }).await.unwrap_or_else(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "migration preview task failed"))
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
        let c = state.config.read_unpoisoned().clone();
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
    if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_security_core()
    {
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
            return step_up_required_with_digest_resp(
                "backup.decrypt",
                &target,
                Some(&change_digest),
                msg,
            );
        }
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
        _ => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "备份文件路径超出当前任务受管目录范围",
            )
        }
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
        .filter(|s| {
            !s.is_empty() && !s.contains('/') && !s.contains('\\') && *s != "." && *s != ".."
        })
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
