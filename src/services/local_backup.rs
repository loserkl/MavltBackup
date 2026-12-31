//! Automatic & on-demand local configuration and SQLite consistent hot-backup service.
//!
//! Creates self-contained, private (`0600`) `.tar.gz` snapshots under `<data_dir>/config-backups/`
//! (or a user-configured directory) containing:
//! - `config.toml` (when present)
//! - `mavltbackup.db` (transactionally consistent online snapshot via SQLite `VACUUM INTO`)
//! - `known_hosts` (when present)
//! - `manifest.json` (SHA-256 inventory and metadata)
//!
//! Explicitly excludes plaintext keys and secret stores (OS keyring, `secrets.vault`,
//! `.secrets.vault.key`, `admin_auth.json`, `admin_recovery.json`, `admin_pairing.json`).

use crate::common::sync::{MutexExt, RwLockExt};
use crate::config::{AppConfig, LocalBackupConfig};
use crate::engine::runner::JobRunner;
use crate::error::{MavltBackupError, Result};
use crate::platform;
use crate::storage::db::{Database, LocalConfigBackupRecord, NewLocalConfigBackup};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

const ARCHIVE_PREFIX: &str = "mavltbackup-local-";
const ARCHIVE_SUFFIX: &str = ".tar.gz";
const MAX_TAR_ENTRY_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB safety cap
const RETRY_BACKOFF_SECS: u64 = 900; // 15 minutes retry backoff after transient failure
const INITIAL_STARTUP_DELAY_SECS: u64 = 3;

const EXCLUDED_SENSITIVE_FILES: &[&str] = &[
    "secrets.vault",
    ".secrets.vault.key",
    "admin_auth.json",
    "admin_recovery.json",
    "admin_pairing.json",
    "instance_id",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalBackupManifestEntry {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalBackupManifest {
    pub schema: String,
    pub backup_id: String,
    pub created_at: String,
    pub trigger: String,
    pub app_version: String,
    pub schema_version: String,
    pub files: Vec<LocalBackupManifestEntry>,
    pub excluded_sensitive_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalBackupRunResult {
    pub record: LocalConfigBackupRecord,
    pub pruned_count: usize,
    pub pruned_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalBackupVerifyReport {
    pub id: String,
    pub ok: bool,
    pub archive_exists: bool,
    pub archive_size: u64,
    pub archive_sha256: String,
    pub archive_sha256_matches: bool,
    pub sqlite_integrity_ok: bool,
    pub verified_files: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalBackupStatus {
    pub enabled: bool,
    pub interval_hours: u32,
    pub keep_count: usize,
    pub backup_dir: String,
    pub custom_backup_dir: Option<String>,
    pub running: bool,
    pub last_backup_at: Option<String>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub next_backup_at: Option<String>,
    pub active_count: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Default)]
struct LocalBackupRuntimeState {
    running: bool,
    next_backup_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
}

#[derive(Clone)]
pub struct LocalBackupService {
    config_path: PathBuf,
    shared_config: Arc<RwLock<AppConfig>>,
    db: Arc<Database>,
    runner: JobRunner,
    runtime: Arc<Mutex<LocalBackupRuntimeState>>,
    run_mutex: Arc<tokio::sync::Mutex<()>>,
}

impl LocalBackupService {
    pub fn new(
        config_path: PathBuf,
        shared_config: Arc<RwLock<AppConfig>>,
        db: Arc<Database>,
        runner: JobRunner,
    ) -> Self {
        Self {
            config_path,
            shared_config,
            db,
            runner,
            runtime: Arc::new(Mutex::new(LocalBackupRuntimeState::default())),
            run_mutex: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn status(&self) -> LocalBackupStatus {
        let cfg = self.shared_config.read_unpoisoned().clone();
        let active = self
            .db
            .list_active_successful_local_backups()
            .unwrap_or_default();
        let total_bytes: u64 = active.iter().map(|r| r.archive_size.max(0) as u64).sum();
        let latest_any = self
            .db
            .list_local_config_backups(1, false)
            .ok()
            .and_then(|mut v| {
                if v.is_empty() {
                    None
                } else {
                    Some(v.remove(0))
                }
            });
        let latest_ok = active.first();
        let (running, next_from_rt, last_err_rt) = {
            let rt = self.runtime.lock_unpoisoned();
            (rt.running, rt.next_backup_at, rt.last_error.clone())
        };
        let computed_next = if !cfg.local_backup.enabled {
            None
        } else {
            next_from_rt.or_else(|| compute_next_due_at(&cfg.local_backup, latest_ok))
        };

        LocalBackupStatus {
            enabled: cfg.local_backup.enabled,
            interval_hours: cfg.local_backup.interval_hours,
            keep_count: cfg.local_backup.keep_count,
            backup_dir: cfg.resolved_local_backup_dir().display().to_string(),
            custom_backup_dir: cfg
                .local_backup
                .backup_dir
                .as_ref()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.display().to_string()),
            running,
            last_backup_at: latest_ok.map(|r| r.created_at.clone()),
            last_status: latest_any.as_ref().map(|r| r.status.clone()),
            last_error: latest_any.and_then(|r| r.error_message).or(last_err_rt),
            next_backup_at: computed_next.map(|dt| dt.to_rfc3339()),
            active_count: active.len(),
            total_bytes,
        }
    }

    /// Runs a local configuration & SQLite hot backup snapshot immediately.
    pub async fn run_now(&self, trigger: &str) -> Result<LocalBackupRunResult> {
        let _guard = self.run_mutex.lock().await;
        let cfg = self.shared_config.read_unpoisoned().clone();
        let config_path = self.config_path.clone();
        let db = self.db.clone();
        let trigger_owned = trigger.to_string();

        {
            let mut rt = self.runtime.lock_unpoisoned();
            rt.running = true;
        }

        let res = tokio::task::spawn_blocking(move || {
            run_local_backup_once(&cfg, &config_path, &db, &trigger_owned)
        })
        .await
        .map_err(|e| {
            MavltBackupError::Io(io::Error::other(format!("local backup task error: {e}")))
        })?;

        let cfg_after = self.shared_config.read_unpoisoned().clone();
        match &res {
            Ok(out) => {
                let next_at = if cfg_after.local_backup.enabled {
                    Some(
                        Utc::now()
                            + ChronoDuration::hours(cfg_after.local_backup.interval_hours as i64),
                    )
                } else {
                    None
                };
                {
                    let mut rt = self.runtime.lock_unpoisoned();
                    rt.running = false;
                    rt.next_backup_at = next_at;
                    rt.last_error = None;
                }
                self.runner.emit_event(
                    "info",
                    None,
                    None,
                    "local_backup_completed",
                    format!(
                        "Local config backup '{}' completed ({} B, {} pruned)",
                        out.record.id, out.record.archive_size, out.pruned_count
                    ),
                );
                info!(
                    backup_id = %out.record.id,
                    trigger = trigger,
                    size = out.record.archive_size,
                    pruned = out.pruned_count,
                    "local configuration & database snapshot completed"
                );
            }
            Err(e) => {
                {
                    let mut rt = self.runtime.lock_unpoisoned();
                    rt.running = false;
                    rt.last_error = Some(e.to_string());
                    if cfg_after.local_backup.enabled {
                        rt.next_backup_at =
                            Some(Utc::now() + ChronoDuration::seconds(RETRY_BACKOFF_SECS as i64));
                    }
                }
                self.runner.emit_event(
                    "warn",
                    None,
                    None,
                    "local_backup_failed",
                    format!("Local config backup failed: {e}"),
                );
                warn!(trigger = trigger, error = %e, "local configuration backup failed");
            }
        }

        res
    }

    /// Background daemon loop executing default daily (or configured interval) local config backups.
    pub async fn run_loop(self, mut reload_rx: watch::Receiver<u64>, shutdown: CancellationToken) {
        // Brief startup grace window so daemon initialization and Web startup remain instantaneous.
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = sleep(Duration::from_secs(INITIAL_STARTUP_DELAY_SECS)) => {}
        }

        info!("local configuration backup scheduler started");

        loop {
            let cfg = self.shared_config.read_unpoisoned().clone();
            if !cfg.local_backup.enabled {
                {
                    let mut rt = self.runtime.lock_unpoisoned();
                    rt.next_backup_at = None;
                }
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    changed = reload_rx.changed() => {
                        if changed.is_err() { break; }
                    }
                }
                continue;
            }

            let latest_ok = self
                .db
                .latest_successful_local_config_backup()
                .ok()
                .flatten();
            let now = Utc::now();
            let due_at = compute_next_due_at(&cfg.local_backup, latest_ok.as_ref()).unwrap_or(now);

            {
                let mut rt = self.runtime.lock_unpoisoned();
                rt.next_backup_at = Some(due_at);
            }

            if due_at <= now {
                if self.run_now("schedule").await.is_err() {
                    // Back off on transient failure so we do not tight-loop.
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        changed = reload_rx.changed() => {
                            if changed.is_err() { break; }
                        }
                        _ = sleep(Duration::from_secs(RETRY_BACKOFF_SECS)) => {}
                    }
                }
                continue;
            }

            // Cap individual sleep chunks to 5 minutes so laptop sleep/wake clock jumps are caught promptly.
            let remaining = (due_at - now)
                .to_std()
                .unwrap_or_else(|_| Duration::from_secs(1))
                .min(Duration::from_secs(300));

            tokio::select! {
                _ = shutdown.cancelled() => break,
                changed = reload_rx.changed() => {
                    if changed.is_err() { break; }
                }
                _ = sleep(remaining) => {}
            }
        }

        info!("local configuration backup scheduler stopped");
    }
}

fn compute_next_due_at(
    lb: &LocalBackupConfig,
    latest_ok: Option<&LocalConfigBackupRecord>,
) -> Option<DateTime<Utc>> {
    if !lb.enabled {
        return None;
    }
    let Some(last) = latest_ok else {
        return Some(Utc::now());
    };
    let Ok(last_dt) = DateTime::parse_from_rfc3339(&last.created_at).map(|d| d.with_timezone(&Utc))
    else {
        return Some(Utc::now());
    };
    Some(last_dt + ChronoDuration::hours(lb.interval_hours.max(1) as i64))
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn acquire_local_backup_lock(data_dir: &Path) -> Result<File> {
    let locks_dir = data_dir.join("locks");
    platform::harden_dir_permissions(&locks_dir)?;
    let lock_path = locks_dir.join("local-config-backup.lock");
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    file.lock_exclusive().map_err(|e| {
        MavltBackupError::Platform(format!(
            "failed acquiring local config backup lock '{}': {e}",
            lock_path.display()
        ))
    })?;
    Ok(file)
}

/// Synchronously executes one complete local configuration & SQLite snapshot backup,
/// updates the SQLite ledger, records an audit entry, and enforces `keep_count` retention.
pub fn run_local_backup_once(
    cfg: &AppConfig,
    config_path: &Path,
    db: &Database,
    trigger: &str,
) -> Result<LocalBackupRunResult> {
    let data_dir = cfg.resolved_data_dir();
    let _flock = acquire_local_backup_lock(&data_dir)?;

    let backup_dir = cfg.resolved_local_backup_dir();
    platform::create_private_dir_all(&backup_dir)?;

    let now = Utc::now();
    let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let stamp = now.format("%Y%m%dT%H%M%SZ");
    let backup_id = format!("lcb-{stamp}-{short_id}");
    let created_at = now.to_rfc3339();
    let archive_name = format!("{ARCHIVE_PREFIX}{stamp}-{short_id}{ARCHIVE_SUFFIX}");
    let final_archive_path = backup_dir.join(&archive_name);
    let schema_ver = db
        .get_schema_meta("schema_version")
        .ok()
        .flatten()
        .unwrap_or_else(|| "7".to_string());

    let res = build_snapshot_archive(
        cfg,
        config_path,
        db,
        &backup_dir,
        &final_archive_path,
        &backup_id,
        &created_at,
        trigger,
        &schema_ver,
    );

    match res {
        Ok((archive_size, archive_sha256, included_items)) => {
            let archive_path_str = final_archive_path.display().to_string();
            let rec = NewLocalConfigBackup {
                id: &backup_id,
                trigger,
                status: "success",
                archive_path: &archive_path_str,
                archive_size,
                sha256: Some(&archive_sha256),
                included_items: &included_items,
                schema_version: Some(&schema_ver),
                app_version: Some(env!("CARGO_PKG_VERSION")),
                created_at: &created_at,
                error_message: None,
            };
            db.record_local_config_backup(&rec)?;
            let _ = db.record_audit(
                if trigger == "schedule" {
                    "system"
                } else {
                    "admin"
                },
                trigger,
                "local_backup.create",
                &backup_id,
                "success",
                Some(&format!(
                    "size={archive_size} items={}",
                    included_items.join(",")
                )),
            );

            let (pruned_count, pruned_bytes) =
                prune_excess_local_backups(db, cfg.local_backup.keep_count.max(1))?;

            let saved = db.get_local_config_backup(&backup_id)?.ok_or_else(|| {
                MavltBackupError::Config("failed to load saved local backup record".into())
            })?;
            Ok(LocalBackupRunResult {
                record: saved,
                pruned_count,
                pruned_bytes,
            })
        }
        Err(err) => {
            let err_msg = err.to_string();
            let empty: Vec<String> = Vec::new();
            let _ = db.record_local_config_backup(&NewLocalConfigBackup {
                id: &backup_id,
                trigger,
                status: "failed",
                archive_path: &final_archive_path.display().to_string(),
                archive_size: 0,
                sha256: None,
                included_items: &empty,
                schema_version: Some(&schema_ver),
                app_version: Some(env!("CARGO_PKG_VERSION")),
                created_at: &created_at,
                error_message: Some(&err_msg),
            });
            let _ = db.record_audit(
                if trigger == "schedule" {
                    "system"
                } else {
                    "admin"
                },
                trigger,
                "local_backup.create",
                &backup_id,
                "failed",
                Some(&err_msg),
            );
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_snapshot_archive(
    cfg: &AppConfig,
    config_path: &Path,
    db: &Database,
    backup_dir: &Path,
    final_archive_path: &Path,
    backup_id: &str,
    created_at: &str,
    trigger: &str,
    schema_version: &str,
) -> Result<(u64, String, Vec<String>)> {
    let staging_dir = backup_dir.join(format!(".staging-{}", uuid::Uuid::new_v4().simple()));
    platform::harden_dir_permissions(&staging_dir)?;
    let _staging_guard = TempDirGuard(staging_dir.clone());

    let mut manifest_entries: Vec<LocalBackupManifestEntry> = Vec::new();
    let mut tar_inputs: Vec<(String, PathBuf)> = Vec::new();
    let mut included_items: Vec<String> = Vec::new();

    // 1. config.toml (when present on disk — scrub inline webhook URL tokens & plaintext custom_headers)
    if config_path.is_file() {
        let staged_cfg = staging_dir.join("config.toml");
        let mut parsed = AppConfig::load(config_path).map_err(|e| {
            MavltBackupError::Security(format!(
                "无法解析 config.toml 以执行敏感字段脱敏，已拒绝明文打包：{e}"
            ))
        })?;
        for n in &mut parsed.notifications {
            let trimmed = n.url.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with("sha256:")
                && !trimmed.ends_with("/[REDACTED]")
            {
                if let Ok(u) = reqwest::Url::parse(trimmed) {
                    let has_secret_path = u.query().is_some()
                        || u.path().len() > 1
                        || !u.username().is_empty()
                        || u.password().is_some();
                    if has_secret_path {
                        let host = u.host_str().unwrap_or("webhook");
                        let port_part = u.port().map(|p| format!(":{p}")).unwrap_or_default();
                        n.url = format!("{}://{host}{port_part}/[REDACTED]", u.scheme());
                    }
                }
            }
            for val in n.custom_headers.values_mut() {
                let t = val.trim();
                if !t.is_empty() && !t.starts_with("vault:") && !t.starts_with("keyring:") {
                    *val = "[REDACTED]".to_string();
                }
            }
        }
        let serialized = toml::to_string_pretty(&parsed).map_err(|e| {
            MavltBackupError::Security(format!("序列化脱敏后的 config.toml 失败：{e}"))
        })?;
        platform::write_private_atomic(&staged_cfg, serialized.as_bytes())?;
        let (size, sha256) = hash_file_sha256(&staged_cfg)?;
        manifest_entries.push(LocalBackupManifestEntry {
            name: "config.toml".into(),
            size,
            sha256,
        });
        tar_inputs.push(("config.toml".into(), staged_cfg));
        included_items.push("config.toml".into());
    }

    // 2. SQLite online consistent hot snapshot via VACUUM INTO
    let staged_db = staging_dir.join("mavltbackup.db");
    db.hot_backup_to(&staged_db)?;
    verify_sqlite_file_integrity(&staged_db)?;
    let (db_size, db_sha256) = hash_file_sha256(&staged_db)?;
    manifest_entries.push(LocalBackupManifestEntry {
        name: "mavltbackup.db".into(),
        size: db_size,
        sha256: db_sha256,
    });
    tar_inputs.push(("mavltbackup.db".into(), staged_db));
    included_items.push("mavltbackup.db".into());

    // 3. Managed known_hosts (when present on disk)
    let kh_path = cfg.resolved_known_hosts_path();
    if kh_path.is_file() {
        let staged_kh = staging_dir.join("known_hosts");
        copy_private_file(&kh_path, &staged_kh)?;
        let (kh_size, kh_sha256) = hash_file_sha256(&staged_kh)?;
        manifest_entries.push(LocalBackupManifestEntry {
            name: "known_hosts".into(),
            size: kh_size,
            sha256: kh_sha256,
        });
        tar_inputs.push(("known_hosts".into(), staged_kh));
        included_items.push("known_hosts".into());
    }

    // 4. Metadata manifest (placed first in archive for quick inspection)
    let manifest = LocalBackupManifest {
        schema: "mavltbackup-local-backup-v1".into(),
        backup_id: backup_id.to_string(),
        created_at: created_at.to_string(),
        trigger: trigger.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        schema_version: schema_version.to_string(),
        files: manifest_entries,
        excluded_sensitive_files: EXCLUDED_SENSITIVE_FILES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| {
        MavltBackupError::Config(format!("failed serializing backup manifest: {e}"))
    })?;
    let staged_manifest = staging_dir.join("manifest.json");
    platform::write_private_atomic(&staged_manifest, &manifest_bytes)?;
    tar_inputs.insert(0, ("manifest.json".into(), staged_manifest));

    // 5. Write .tar.gz to a private temp file then atomically rename into place
    let tmp_archive = backup_dir.join(format!(
        ".tmp-{}{ARCHIVE_SUFFIX}",
        uuid::Uuid::new_v4().simple()
    ));
    let write_res = write_tar_gz(&tmp_archive, &tar_inputs);
    let (archive_size, archive_sha256) = match write_res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&tmp_archive);
            return Err(e);
        }
    };
    if let Err(e) = fs::rename(&tmp_archive, final_archive_path) {
        let _ = fs::remove_file(&tmp_archive);
        return Err(e.into());
    }
    platform::harden_file_permissions(final_archive_path)?;

    Ok((archive_size, archive_sha256, included_items))
}

fn prune_excess_local_backups(db: &Database, keep_count: usize) -> Result<(usize, u64)> {
    let active = db.list_active_successful_local_backups()?;
    if active.len() <= keep_count {
        return Ok((0, 0));
    }
    let mut pruned_count = 0usize;
    let mut pruned_bytes = 0u64;
    for rec in active.into_iter().skip(keep_count) {
        let path = Path::new(&rec.archive_path);
        if is_safe_local_backup_archive_path(path) && path.is_file() {
            if let Ok(meta) = fs::symlink_metadata(path) {
                if !meta.file_type().is_symlink() {
                    let sz = meta.len();
                    if fs::remove_file(path).is_ok() {
                        pruned_bytes = pruned_bytes.saturating_add(sz);
                    }
                }
            }
        }
        if db.mark_local_config_backup_pruned(&rec.id)? {
            pruned_count += 1;
        }
    }
    Ok((pruned_count, pruned_bytes))
}

/// Safely removes one recorded local config backup snapshot from disk and marks it pruned.
pub fn delete_local_backup_snapshot(db: &Database, id: &str) -> Result<LocalConfigBackupRecord> {
    let rec = db
        .get_local_config_backup(id)?
        .ok_or_else(|| MavltBackupError::Config(format!("local config backup '{id}' not found")))?;
    let path = Path::new(&rec.archive_path);
    if is_safe_local_backup_archive_path(path) {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                fs::remove_file(path)?;
            }
        }
    }
    db.mark_local_config_backup_pruned(id)?;
    Ok(rec)
}

/// Verifies an existing local configuration backup archive:
/// - archive file presence & SHA-256 match against SQLite ledger
/// - gzip/USTAR header checksums & path safety
/// - manifest presence & per-file SHA-256 match (`config.toml`, `mavltbackup.db`, `known_hosts`)
/// - extracted `mavltbackup.db` passes SQLite `PRAGMA quick_check`
pub fn verify_local_backup_snapshot(db: &Database, id: &str) -> Result<LocalBackupVerifyReport> {
    let rec = db
        .get_local_config_backup(id)?
        .ok_or_else(|| MavltBackupError::Config(format!("local config backup '{id}' not found")))?;
    let path = Path::new(&rec.archive_path);
    let is_regular = fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false);
    if !is_safe_local_backup_archive_path(path) || !is_regular {
        return Ok(LocalBackupVerifyReport {
            id: rec.id,
            ok: false,
            archive_exists: false,
            archive_size: 0,
            archive_sha256: String::new(),
            archive_sha256_matches: false,
            sqlite_integrity_ok: false,
            verified_files: Vec::new(),
            errors: vec![format!(
                "备份归档文件不存在或非普通文件: {}",
                path.display()
            )],
        });
    }

    let (archive_size, archive_sha256) = hash_file_sha256(path)?;
    let archive_sha256_matches = rec
        .sha256
        .as_deref()
        .map(|exp| exp.eq_ignore_ascii_case(&archive_sha256))
        .unwrap_or(true);

    let mut errors = Vec::new();
    if !archive_sha256_matches {
        errors.push("归档文件 SHA-256 与账本记录不一致，已中止解压与 SQLite 检验".into());
        return Ok(LocalBackupVerifyReport {
            id: rec.id,
            ok: false,
            archive_exists: true,
            archive_size,
            archive_sha256,
            archive_sha256_matches,
            sqlite_integrity_ok: false,
            verified_files: Vec::new(),
            errors,
        });
    }

    let tmp_parent = path.parent().unwrap_or_else(|| Path::new("."));
    let verify_dir = tmp_parent.join(format!(".verify-{}", uuid::Uuid::new_v4().simple()));
    platform::harden_dir_permissions(&verify_dir)?;
    let _verify_guard = TempDirGuard(verify_dir.clone());

    let extracted = match extract_and_hash_tar_gz(path, &verify_dir) {
        Ok(map) => map,
        Err(e) => {
            errors.push(format!("归档解压或校验失败: {e}"));
            return Ok(LocalBackupVerifyReport {
                id: rec.id,
                ok: false,
                archive_exists: true,
                archive_size,
                archive_sha256,
                archive_sha256_matches,
                sqlite_integrity_ok: false,
                verified_files: Vec::new(),
                errors,
            });
        }
    };

    let mut verified_files = Vec::new();
    let mut sqlite_integrity_ok = false;

    let manifest_path = verify_dir.join("manifest.json");
    if !manifest_path.is_file() {
        errors.push("归档缺少 manifest.json 清单".into());
    } else {
        match fs::read_to_string(&manifest_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<LocalBackupManifest>(&raw).ok())
        {
            None => errors.push("manifest.json 解析失败".into()),
            Some(manifest) => {
                for entry in &manifest.files {
                    if let Some((actual_size, actual_sha)) = extracted.get(&entry.name) {
                        if *actual_size != entry.size {
                            errors.push(format!(
                                "文件 '{}' 大小不一致（期望 {}，实际 {}）",
                                entry.name, entry.size, actual_size
                            ));
                        } else if !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
                            errors.push(format!("文件 '{}' SHA-256 校验失败", entry.name));
                        } else {
                            verified_files.push(entry.name.clone());
                        }
                    } else {
                        errors.push(format!("归档缺少清单声明的文件 '{}'", entry.name));
                    }
                }
            }
        }
    }

    let db_snap = verify_dir.join("mavltbackup.db");
    if db_snap.is_file() {
        match verify_sqlite_file_integrity(&db_snap) {
            Ok(()) => sqlite_integrity_ok = true,
            Err(e) => errors.push(format!("SQLite 快照完整性校验失败: {e}")),
        }
    } else {
        errors.push("归档缺少 mavltbackup.db 数据库快照".into());
    }

    Ok(LocalBackupVerifyReport {
        id: rec.id,
        ok: errors.is_empty() && archive_sha256_matches && sqlite_integrity_ok,
        archive_exists: true,
        archive_size,
        archive_sha256,
        archive_sha256_matches,
        sqlite_integrity_ok,
        verified_files,
        errors,
    })
}

pub fn is_safe_local_backup_archive_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|name| name.starts_with(ARCHIVE_PREFIX) && name.ends_with(ARCHIVE_SUFFIX))
        .unwrap_or(false)
}

fn verify_sqlite_file_integrity(path: &Path) -> Result<()> {
    let conn = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let status: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if !status.eq_ignore_ascii_case("ok") {
        return Err(MavltBackupError::Integrity(format!(
            "SQLite snapshot quick_check returned '{status}'"
        )));
    }
    Ok(())
}

fn copy_private_file(src: &Path, dst: &Path) -> Result<()> {
    let mut reader = File::open(src)?;
    let mut writer = platform::create_private_file(dst)?;
    io::copy(&mut reader, &mut writer)?;
    writer.flush()?;
    Ok(())
}

fn hash_file_sha256(path: &Path) -> Result<(u64, String)> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

// ---- Minimal Pure-Rust POSIX USTAR .tar.gz Writer & Reader ----

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn write_octal(field: &mut [u8], value: u64) -> Result<()> {
    let width = field.len().saturating_sub(1);
    let formatted = format!("{value:0width$o}");
    if formatted.len() > width {
        return Err(MavltBackupError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("value {value} exceeds USTAR octal field width {width}"),
        )));
    }
    field[..width].copy_from_slice(formatted.as_bytes());
    field[width] = 0;
    Ok(())
}

fn build_ustar_header(name: &str, size: u64, mtime: u64) -> Result<[u8; 512]> {
    if name.is_empty()
        || name.len() > 100
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
    {
        return Err(MavltBackupError::Validation(format!(
            "invalid tar archive member name '{name}'"
        )));
    }
    if size > MAX_TAR_ENTRY_BYTES {
        return Err(MavltBackupError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("archive member '{name}' exceeds 4 GiB safety limit"),
        )));
    }

    let mut hdr = [0u8; 512];
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut hdr[100..108], 0o600)?;
    write_octal(&mut hdr[108..116], 0)?;
    write_octal(&mut hdr[116..124], 0)?;
    write_octal(&mut hdr[124..136], size)?;
    write_octal(&mut hdr[136..148], mtime)?;
    hdr[148..156].fill(b' ');
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");

    let checksum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let chk_str = format!("{checksum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk_str.as_bytes());
    Ok(hdr)
}

fn write_tar_gz(archive_path: &Path, entries: &[(String, PathBuf)]) -> Result<(u64, String)> {
    let file = platform::create_private_file(archive_path)?;
    let hashing = HashingWriter::new(BufWriter::new(file));
    let mut gz = GzEncoder::new(hashing, Compression::default());
    let now_unix = Utc::now().timestamp().max(0) as u64;
    let mut copy_buf = [0u8; 64 * 1024];

    for (name, src_path) in entries {
        let meta = fs::metadata(src_path)?;
        let size = meta.len();
        let hdr = build_ustar_header(name, size, now_unix)?;
        gz.write_all(&hdr)?;

        let mut src = File::open(src_path)?;
        let mut written = 0u64;
        loop {
            let n = src.read(&mut copy_buf)?;
            if n == 0 {
                break;
            }
            gz.write_all(&copy_buf[..n])?;
            written += n as u64;
        }
        if written != size {
            return Err(MavltBackupError::Io(io::Error::other(format!(
                "file '{name}' size changed during archival ({written} != {size})"
            ))));
        }
        let rem = (size % 512) as usize;
        if rem != 0 {
            let pad = [0u8; 512];
            gz.write_all(&pad[..(512 - rem)])?;
        }
    }

    // Standard POSIX tar terminator: two 512-byte zero blocks.
    gz.write_all(&[0u8; 1024])?;
    let mut hashing = gz.finish()?;
    hashing.flush()?;
    let bytes = hashing.bytes;
    let sha256 = hex::encode(hashing.hasher.finalize());
    let inner_file = hashing
        .inner
        .into_inner()
        .map_err(|e| MavltBackupError::Io(e.into_error()))?;
    inner_file.sync_all()?;
    Ok((bytes, sha256))
}

fn parse_octal(field: &[u8]) -> Result<u64> {
    let raw = std::str::from_utf8(field)
        .map_err(|_| MavltBackupError::Integrity("invalid UTF-8 in tar octal field".into()))?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if raw.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(raw, 8)
        .map_err(|e| MavltBackupError::Integrity(format!("invalid tar octal '{raw}': {e}")))
}

fn extract_and_hash_tar_gz(
    archive_path: &Path,
    dest_dir: &Path,
) -> Result<BTreeMap<String, (u64, String)>> {
    let f = File::open(archive_path)?;
    let mut dec = GzDecoder::new(BufReader::new(f));
    let mut out = BTreeMap::new();
    let mut hdr = [0u8; 512];
    let mut buf = [0u8; 64 * 1024];
    let mut total_extracted: u64 = 0;
    const MAX_TAR_ENTRIES: usize = 64;
    const MAX_TAR_TOTAL_BYTES: u64 = MAX_TAR_ENTRY_BYTES;

    loop {
        let mut read_so_far = 0usize;
        while read_so_far < 512 {
            let n = dec.read(&mut hdr[read_so_far..])?;
            if n == 0 {
                if read_so_far == 0 {
                    return Ok(out);
                }
                return Err(MavltBackupError::Integrity(
                    "truncated tar header in local backup archive".into(),
                ));
            }
            read_so_far += n;
        }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if out.len() >= MAX_TAR_ENTRIES {
            return Err(MavltBackupError::Integrity(
                "local backup archive exceeds maximum allowed entry count".into(),
            ));
        }

        // Only regular files (typeflag '0' or '\0') are permitted in local backup archives
        let typeflag = hdr[156];
        if typeflag != b'0' && typeflag != 0 {
            return Err(MavltBackupError::Integrity(format!(
                "rejected non-regular tar entry typeflag 0x{typeflag:02x}"
            )));
        }

        // Verify USTAR header checksum
        let recorded_sum = parse_octal(&hdr[148..156])?;
        let mut computed_sum = 0u64;
        for (i, &b) in hdr.iter().enumerate() {
            computed_sum += if (148..156).contains(&i) {
                b' ' as u64
            } else {
                b as u64
            };
        }
        if recorded_sum != computed_sum {
            return Err(MavltBackupError::Integrity(format!(
                "tar header checksum mismatch (recorded={recorded_sum}, computed={computed_sum})"
            )));
        }

        let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&hdr[..name_end])
            .map_err(|_| MavltBackupError::Integrity("invalid UTF-8 tar entry name".into()))?
            .to_string();
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || EXCLUDED_SENSITIVE_FILES.contains(&name.as_str())
        {
            return Err(MavltBackupError::Integrity(format!(
                "rejected unsafe or unexpected tar entry '{name}'"
            )));
        }

        let size = parse_octal(&hdr[124..136])?;
        total_extracted = total_extracted.saturating_add(size);
        if size > MAX_TAR_ENTRY_BYTES || total_extracted > MAX_TAR_TOTAL_BYTES {
            return Err(MavltBackupError::Integrity(format!(
                "tar entry '{name}' exceeds size limit"
            )));
        }

        let dest_path = dest_dir.join(&name);
        let mut out_file = platform::create_private_file(&dest_path)?;
        let mut hasher = Sha256::new();
        let mut remaining = size;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            dec.read_exact(&mut buf[..to_read])?;
            out_file.write_all(&buf[..to_read])?;
            hasher.update(&buf[..to_read]);
            remaining -= to_read as u64;
        }
        out_file.flush()?;
        out.insert(name, (size, hex::encode(hasher.finalize())));

        let rem = (size % 512) as usize;
        if rem != 0 {
            let mut skip = [0u8; 512];
            dec.read_exact(&mut skip[..(512 - rem)])?;
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_local_backup_create_verify_retention_and_secret_exclusion() {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();

        let cfg_path = tmp.path().join("config.toml");
        let mut cfg = AppConfig::default();
        cfg.general.data_dir = Some(data_dir.clone());
        cfg.local_backup.keep_count = 2;
        cfg.save_atomic(&cfg_path).unwrap();

        // Place sensitive files in data_dir that MUST NEVER be bundled
        fs::write(data_dir.join("admin_auth.json"), "SECRET_ADMIN_AUTH").unwrap();
        fs::write(
            data_dir.join(".secrets.vault.key"),
            "SECRET_VAULT_MASTER_KEY",
        )
        .unwrap();
        fs::write(data_dir.join("secrets.vault"), "SECRET_VAULT_DATA").unwrap();
        fs::write(
            data_dir.join("known_hosts"),
            "192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n",
        )
        .unwrap();

        let db = Database::open(&cfg.resolved_db_path()).unwrap();
        db.upsert_user_preference("theme", &serde_json::json!("dark"))
            .unwrap();
        db.upsert_user_preference("fm_pins", &serde_json::json!({ "srv-1": ["/var/log"] }))
            .unwrap();

        // Create 3 snapshots -> keep_count=2 should prune the oldest automatically
        let r1 = run_local_backup_once(&cfg, &cfg_path, &db, "manual").unwrap();
        let r2 = run_local_backup_once(&cfg, &cfg_path, &db, "schedule").unwrap();
        let r3 = run_local_backup_once(&cfg, &cfg_path, &db, "manual").unwrap();

        assert_eq!(r1.record.status, "success");
        assert!(r1
            .record
            .included_items
            .contains(&"config.toml".to_string()));
        assert!(r1
            .record
            .included_items
            .contains(&"mavltbackup.db".to_string()));
        assert!(r1
            .record
            .included_items
            .contains(&"known_hosts".to_string()));

        assert_eq!(r3.pruned_count, 1, "third snapshot should prune oldest");
        assert!(
            !Path::new(&r1.record.archive_path).exists(),
            "pruned oldest archive file should be removed from disk"
        );
        assert!(Path::new(&r2.record.archive_path).exists());
        assert!(Path::new(&r3.record.archive_path).exists());

        // Verify integrity of latest archive (checks gzip, tar, manifest, file SHA-256, and SQLite quick_check)
        let rep = verify_local_backup_snapshot(&db, &r3.record.id).unwrap();
        assert!(rep.ok, "verify failed: {:?}", rep.errors);
        assert!(rep.archive_sha256_matches);
        assert!(rep.sqlite_integrity_ok);
        assert!(rep.verified_files.contains(&"config.toml".to_string()));
        assert!(rep.verified_files.contains(&"mavltbackup.db".to_string()));
        assert!(rep.verified_files.contains(&"known_hosts".to_string()));

        // Double-check no sensitive files leaked into the archive
        let inspect_dir = tmp.path().join("inspect");
        fs::create_dir_all(&inspect_dir).unwrap();
        let entries =
            extract_and_hash_tar_gz(Path::new(&r3.record.archive_path), &inspect_dir).unwrap();
        for forbidden in EXCLUDED_SENSITIVE_FILES {
            assert!(
                !entries.contains_key(*forbidden),
                "sensitive file '{forbidden}' must NEVER be present in local config backup!"
            );
        }

        // Verify extracted DB snapshot contains our user_preferences!
        let snap_db = Database::open(&inspect_dir.join("mavltbackup.db")).unwrap();
        assert_eq!(
            snap_db.get_user_preference("theme").unwrap().unwrap().value,
            serde_json::json!("dark")
        );

        // Tamper test: corrupt archive -> verify MUST detect failure!
        let mut bytes = fs::read(&r2.record.archive_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        fs::write(&r2.record.archive_path, bytes).unwrap();
        let bad_rep = verify_local_backup_snapshot(&db, &r2.record.id).unwrap();
        assert!(!bad_rep.ok);
        assert!(!bad_rep.archive_sha256_matches);

        // Delete snapshot cleans up disk file and marks pruned
        delete_local_backup_snapshot(&db, &r2.record.id).unwrap();
        assert!(!Path::new(&r2.record.archive_path).exists());
    }
}
