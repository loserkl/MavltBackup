//! Security-baseline persistence and startup/hot-reload quarantine guard.
//!
//! Tracks the last admin-approved `AppConfig` snapshot in SQLite `schema_meta` so local
//! out-of-band edits to `config.toml` cannot silently escalate capabilities or relax policies.

use crate::config::{
    diff_unapproved_config_escalations, redact_config_for_baseline, sanitize_unapproved_hot_reload,
    AppConfig, ConfigRiskDiff, ServerCapabilities,
};
use crate::error::{MavltBackupError, Result};
use crate::storage::db::Database;
use std::path::Path;
use tracing::warn;

fn read_security_baseline(db: &Database) -> Result<Option<AppConfig>> {
    let marker = db.get_schema_meta("approved_config_baseline_initialized")?;
    if marker.as_deref().is_some_and(|v| v != "1") {
        return Err(MavltBackupError::Config("安全基线初始化标记异常".into()));
    }
    let Some(raw) = db.get_schema_meta("approved_config_baseline_json")? else {
        return if marker.is_some() {
            Err(MavltBackupError::Config(
                "已初始化的安全基线记录缺失".into(),
            ))
        } else {
            Ok(None)
        };
    };
    let value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|_| MavltBackupError::Config("安全基线 JSON 损坏".into()))?;
    if [
        "general",
        "web",
        "security",
        "notifications",
        "servers",
        "jobs",
    ]
    .iter()
    .any(|key| value.get(key).is_none())
    {
        return Err(MavltBackupError::Config("安全基线字段缺失".into()));
    }
    serde_json::from_value(value)
        .map(Some)
        .map_err(|_| MavltBackupError::Config("安全基线字段无效".into()))
}

fn persist_approved_config(
    db: &Database,
    cfg: &AppConfig,
    save: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if let Some(alert) = cfg.baseline_alert() {
        return Err(MavltBackupError::Security(alert.to_string()));
    }
    read_security_baseline(db)?;
    let mut sanitized = redact_config_for_baseline(cfg);
    sanitized
        .servers
        .retain(|s| cfg.suspended_server_reason(&s.id).is_none());
    let json = serde_json::to_string(&sanitized)
        .map_err(|e| MavltBackupError::Config(format!("序列化安全基线失败: {e}")))?;
    db.update_security_baseline(&json, save)
}

/// Persists the approved security baseline into SQLite after verifying no baseline corruption.
pub fn save_approved_security_baseline_checked(db: &Database, cfg: &AppConfig) -> Result<()> {
    persist_approved_config(db, cfg, || Ok(()))
}

/// Atomically writes `updated` to `path` and commits the updated approved baseline into SQLite,
/// rolling back the config file if SQLite commit fails.
pub(crate) fn save_web_config(
    db: &Database,
    path: &Path,
    current: &AppConfig,
    updated: &AppConfig,
) -> Result<()> {
    let mut written = false;
    let result = persist_approved_config(db, updated, || {
        updated.save_atomic(path)?;
        written = true;
        Ok(())
    });
    if result.is_err() && written {
        current.save_atomic(path)?;
    }
    result
}

fn quarantine_on_unusable_baseline(
    db: &Database,
    candidate: &AppConfig,
    reason: String,
) -> (AppConfig, Vec<ConfigRiskDiff>) {
    let empty_baseline = AppConfig::default();
    let candidate_redacted = redact_config_for_baseline(candidate);
    let (mut safe, mut diffs) =
        sanitize_unapproved_hot_reload(&empty_baseline, &candidate_redacted);
    for notif in &mut safe.notifications {
        if let Some(orig) = candidate
            .notifications
            .iter()
            .find(|n| n.name == notif.name)
        {
            notif.url = orig.url.clone();
            notif.custom_headers = orig.custom_headers.clone();
        }
    }
    for srv in &mut safe.servers {
        srv.capabilities = ServerCapabilities::default();
    }
    let srv_ids: Vec<String> = safe.servers.iter().map(|s| s.id.clone()).collect();
    for sid in srv_ids {
        safe.suspend_server(
            sid,
            format!("安全基线不可用（{reason}），已阻止新授权并暂停运维主机"),
        );
    }
    let alert = format!(
        "安全基线读取或校验异常（{reason}）：已进入保护模式，阻止未验证的权限提升并暂停受影响运维主机，请修复数据目录/账本数据库后重新确认配置"
    );
    safe.set_baseline_alert(Some(alert.clone()));
    diffs.insert(
        0,
        ConfigRiskDiff {
            scope: "baseline".into(),
            target: "approved_config_baseline_json".into(),
            summary: alert.clone(),
        },
    );
    if let Err(err) = db.record_audit(
        "system",
        "local_config_guard",
        "config.baseline_error",
        "approved_config_baseline_json",
        "denied",
        Some(&alert),
    ) {
        warn!(error = %err, "failed to record baseline error audit entry");
    }
    (safe, diffs)
}

/// Guards daemon startup / local config reload against unapproved edits to `config.toml`.
///
/// - Strictly distinguishes genuine first startup from ledger read failures or corrupted JSON.
/// - Reverts the entire last-approved `ServerConfig` on unapproved edits, or suspends newly
///   injected servers without disrupting compliant backup jobs.
pub fn apply_approved_baseline_guard(
    db: &Database,
    candidate: &AppConfig,
) -> (AppConfig, Vec<ConfigRiskDiff>) {
    let baseline = match read_security_baseline(db) {
        Ok(Some(baseline)) => baseline,
        Ok(None) => {
            if let Err(e) = save_approved_security_baseline_checked(db, candidate) {
                return quarantine_on_unusable_baseline(
                    db,
                    candidate,
                    format!("首次写入安全基线失败: {e}"),
                );
            }
            return (candidate.clone(), Vec::new());
        }
        Err(e) => return quarantine_on_unusable_baseline(db, candidate, e.to_string()),
    };

    let candidate_redacted = redact_config_for_baseline(candidate);
    let diffs = diff_unapproved_config_escalations(&baseline, &candidate_redacted);
    if diffs.is_empty() {
        if let Err(e) = save_approved_security_baseline_checked(db, candidate) {
            return quarantine_on_unusable_baseline(
                db,
                candidate,
                format!("更新安全基线失败: {e}"),
            );
        }
        return (candidate.clone(), Vec::new());
    }
    let (mut safe, _) = sanitize_unapproved_hot_reload(&baseline, &candidate_redacted);
    for notif in &mut safe.notifications {
        if let Some(orig) = candidate
            .notifications
            .iter()
            .find(|n| n.name == notif.name)
        {
            notif.url = orig.url.clone();
            notif.custom_headers = orig.custom_headers.clone();
        }
    }
    for d in &diffs {
        if let Err(err) = db.record_audit(
            "system",
            "local_config_guard",
            "config.local_escalation_blocked",
            &d.target,
            "denied",
            Some(&d.summary),
        ) {
            warn!(target = %d.target, error = %err, "failed to record local escalation audit entry");
        }
    }
    (safe, diffs)
}
