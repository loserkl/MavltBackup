//! Redacted troubleshooting diagnostic bundle export endpoint.

use super::*;

/// Strictly secret-free, privacy-redacted diagnostic bundle for safe auditing and troubleshooting.
/// Never includes secret values, vault contents, raw webhook URLs, or raw SSH endpoints.
pub async fn export_diagnostic_bundle(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let cfg_for_checkup = cfg.clone();
    let db = state.db.clone();
    let secrets = state.secrets.clone();
    let verifier = state.verifier.clone();
    let checkup = match tokio::task::spawn_blocking(move || {
        run_security_checkup(&cfg_for_checkup, &db, &secrets, &verifier)
    })
    .await
    {
        Ok(report) => report,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let stats = state.db.get_overview_stats().ok();
    let recent_runs = state.db.list_runs(None, 30).unwrap_or_default();

    let (disk_free_bytes, disk_total_bytes) = {
        let probe_path = state
            .config_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        (
            fs2::available_space(probe_path).ok(),
            fs2::total_space(probe_path).ok(),
        )
    };

    let checkup_summary = serde_json::json!({
        "checked_at": checkup.checked_at,
        "destructive_ops_paused": checkup.destructive_ops_paused,
        "secret_posture": {
            "use_os_keyring": checkup.secret_posture.use_os_keyring,
            "effective_backend_type": checkup.secret_posture.effective_backend_type,
            "master_key_source": checkup.secret_posture.master_key_source,
            "vault_exists": checkup.secret_posture.vault_exists,
            "has_risk_note": !checkup.secret_posture.risk_note.is_empty(),
        },
        "global_items": checkup.global_items.iter().map(|i| serde_json::json!({
            "id": i.id,
            "category": i.category,
            "status": i.status,
        })).collect::<Vec<_>>(),
        "jobs_checkup": checkup.jobs.iter().map(|j| serde_json::json!({
            "job_id": j.job_id,
            "enabled": j.enabled,
            "last_success_at": j.last_success_at,
            "last_verified_at": j.last_verified_at,
            "last_drill_at": j.last_drill_at,
            "active_backups": j.active_backups,
            "legacy_plaintext_count": j.legacy_plaintext_count,
            "available_disk_bytes": j.available_disk_bytes,
            "items": j.items.iter().map(|i| serde_json::json!({
                "id": i.id,
                "category": i.category,
                "status": i.status,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "anomaly_count": checkup.anomalies.len(),
        "anomalies": checkup.anomalies.iter().map(|a| serde_json::json!({
            "severity": a.severity,
            "category": a.category,
        })).collect::<Vec<_>>(),
    });

    let jobs_summary: Vec<_> = cfg
        .jobs
        .iter()
        .map(|j| {
            serde_json::json!({
                "id": j.id,
                "enabled": j.enabled,
                "auth_method": j.ssh.auth_method,
                "has_jump_host": j.ssh.jump_host.is_some(),
                "host_key_policy": j.ssh.host_key_policy,
                "source_mode": j.source.mode,
                "latest_per_subdir": j.source.latest_per_subdir,
                "exclude_subdirs_count": j.source.exclude_subdirs.len(),
                "encrypt_local": j.destination.encrypt_local,
                "has_encryption_key_ref": j.destination.encryption_key_ref.as_ref().map(|s| !s.trim().is_empty()).unwrap_or(false),
                "retention_enabled": j.retention.enabled,
                "keep_days": j.retention.keep_days,
                "min_keep_count": j.retention.min_keep_count,
                "pre_exec_enabled": j.pre_exec.enabled,
                "pre_exec_mode": j.pre_exec.mode,
                "schedule_cron": j.schedule.cron,
                "schedule_every": j.schedule.every,
            })
        })
        .collect();

    let servers_summary: Vec<_> = cfg
        .servers
        .iter()
        .map(|s| {
            serde_json::json!({
                "id": s.id,
                "group": s.group,
                "tags": s.tags,
                "auth_method": s.ssh.auth_method,
                "has_jump_host": s.ssh.jump_host.is_some(),
                "host_key_policy": s.ssh.host_key_policy,
                "capabilities": {
                    "allow_diagnostics": s.capabilities.allow_diagnostics,
                    "allow_file_write": s.capabilities.allow_file_write,
                    "allow_file_delete": s.capabilities.allow_file_delete,
                    "allow_remote_exec": s.capabilities.allow_remote_exec,
                    "allowed_paths_count": s.capabilities.allowed_paths.len(),
                },
            })
        })
        .collect();

    let runs_summary: Vec<_> = recent_runs
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id,
                "job_id": r.job_id,
                "trigger": r.trigger,
                "status": r.status,
                "started_at": r.started_at,
                "duration_ms": r.duration_ms,
                "files_scanned": r.files_scanned,
                "files_downloaded": r.files_downloaded,
                "files_skipped": r.files_skipped,
                "files_failed": r.files_failed,
                "bytes_downloaded": r.bytes_downloaded,
                "retention_deleted": r.retention_deleted,
                "has_error": r.error_message.is_some(),
            })
        })
        .collect();

    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "system.diagnostic_bundle",
        "global",
        "success",
        Some(&format!(
            "jobs={} servers={}",
            jobs_summary.len(),
            servers_summary.len()
        )),
    );

    Json(serde_json::json!({
        "schema": "mavltbackup-diagnostic-v1",
        "generated_at": chrono::Utc::now().to_rfc3339(),
        "privacy_redacted": true,
        "version": env!("CARGO_PKG_VERSION"),
        "platform": crate::platform::platform_name(),
        "general": {
            "max_concurrent_jobs": cfg.general.max_concurrent_jobs,
            "min_free_disk_mb": cfg.general.min_free_disk_mb,
            "stale_part_hours": cfg.general.stale_part_hours,
            "desktop_notifications": cfg.general.desktop_notifications,
        },
        "security": {
            "use_os_keyring": cfg.security.use_os_keyring,
            "default_host_key_policy": cfg.security.default_host_key_policy,
            "allow_remote_delete": cfg.security.allow_remote_delete,
            "allow_remote_exec": cfg.security.allow_remote_exec,
            "allow_inline_scripts": cfg.security.allow_inline_scripts,
            "allow_root_ssh": cfg.security.allow_root_ssh,
            "password_protection_enabled": state.security.password_protection_enabled(),
            "idle_timeout_secs": state.security.idle_timeout_secs(),
        },
        "local_disk": {
            "free_bytes": disk_free_bytes,
            "total_bytes": disk_total_bytes,
        },
        "overview_stats": stats,
        "security_checkup": checkup_summary,
        "jobs": jobs_summary,
        "servers": servers_summary,
        "recent_runs": runs_summary,
    }))
    .into_response()
}
