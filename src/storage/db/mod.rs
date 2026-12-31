//! Embedded SQLite WAL ledger for runs, transfers, retention, security bindings, and metrics.

mod local_state;
mod metrics;
mod runs;
mod schema;
mod security;
mod transfers;

pub use local_state::{
    validate_preference_key, LocalConfigBackupRecord, NewLocalConfigBackup, UserPreferenceRecord,
    MAX_PREF_KEYS, MAX_PREF_KEY_LEN, MAX_PREF_VALUE_BYTES,
};

use crate::common::sync::MutexExt;
use crate::error::Result;
use crate::platform;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

// An invalid allowlist is not the same as an unrestricted one.
pub(super) fn parse_binding_hosts(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<Vec<String>> {
    let json: String = row.get(index)?;
    serde_json::from_str(&json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(index, rusqlite::types::Type::Text, Box::new(e))
    })
}

pub struct Database {
    pub(super) conn: Mutex<Connection>,
    pub(super) db_path: Option<PathBuf>,
    pub(super) locks_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRecord {
    pub id: String,
    pub job_id: String,
    pub trigger: String,
    pub status: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub duration_ms: i64,
    pub files_scanned: i64,
    pub files_downloaded: i64,
    pub files_skipped: i64,
    pub files_failed: i64,
    pub bytes_downloaded: i64,
    pub retention_deleted: i64,
    pub retention_freed_bytes: i64,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferRecord {
    pub id: i64,
    pub run_id: String,
    pub job_id: String,
    pub remote_path: String,
    pub remote_size: i64,
    pub remote_mtime: i64,
    pub local_path: String,
    pub sha256: Option<String>,
    pub status: String,
    pub bytes_transferred: i64,
    pub duration_ms: i64,
    pub verified_remote_checksum: bool,
    pub created_at: String,
    pub pruned_at: Option<String>,
    pub error_message: Option<String>,
    #[serde(default)]
    pub source_identity: Option<String>,
    #[serde(default)]
    pub local_size: i64,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub encryption_key_ref: Option<String>,
    #[serde(default)]
    pub encryption_key_version: Option<String>,
    #[serde(default)]
    pub plaintext_sha256: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub last_verified_at: Option<String>,
    #[serde(default)]
    pub last_verify_status: Option<String>,
    #[serde(default)]
    pub trash_path: Option<String>,
    #[serde(default)]
    pub trashed_at: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TransferExtraMeta<'a> {
    pub local_size: u64,
    pub encrypted: bool,
    pub encryption_key_ref: Option<&'a str>,
    pub encryption_key_version: Option<&'a str>,
    pub plaintext_sha256: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupKeyVersionRecord {
    pub key_family: String,
    pub version: u32,
    pub secret_name: String,
    pub secret_ref: String,
    pub key_fingerprint: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestinationIdentityRecord {
    pub job_id: String,
    pub canonical_dir: String,
    pub volume_marker: String,
    pub device_id: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryDrillRecord {
    pub id: i64,
    pub job_id: String,
    pub transfer_id: i64,
    pub executed_at: String,
    pub duration_ms: i64,
    pub restored_bytes: i64,
    pub file_integrity_ok: bool,
    pub decrypt_ok: Option<bool>,
    pub restore_ok: bool,
    pub business_usability: String,
    pub isolated_output_path: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerMetricSample {
    pub id: i64,
    pub server_id: String,
    pub sampled_at: String,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub max_disk_pct: f64,
    pub net_rx_bytes: i64,
    pub net_tx_bytes: i64,
    pub tcp_established: i64,
    pub tcp_syn_recv: i64,
    pub ssh_failed_24h: i64,
    pub alert_count: i64,
    pub latency_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobStateRecord {
    pub job_id: String,
    pub last_run_id: Option<String>,
    pub last_run_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_status: Option<String>,
    pub consecutive_failures: i64,
    pub next_run_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownHostRecord {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub public_key_b64: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub id: i64,
    pub timestamp: String,
    pub actor: String,
    pub auth_method: String,
    pub action: String,
    pub target: String,
    pub result: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretBindingRecord {
    pub name: String,
    /// Purpose scope: `"backup"`, `"ops"`, `"webhook"`, or `"backup_encryption"`.
    pub purpose: String,
    /// Optional host allowlist (`host` or `host:port`, lowercased). Empty = unrestricted host within purpose.
    pub allowed_hosts: Vec<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshKeyBindingRecord {
    pub key_path_norm: String,
    pub display_path: String,
    /// Purpose scope: `"backup"` or `"ops"`.
    pub purpose: String,
    /// Optional host allowlist (`host` or `host:port`, lowercased). Empty = unrestricted host within purpose.
    pub allowed_hosts: Vec<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JobActiveBackupSummary {
    pub active_backups: usize,
    pub active_bytes: i64,
    pub legacy_plaintext_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PagedRunsResult {
    pub items: Vec<RunRecord>,
    pub total: usize,
    pub ok_count: usize,
    pub fail_count: usize,
    pub bytes_downloaded: i64,
    pub retention_deleted: i64,
    pub avg_duration_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PagedTransfersResult {
    pub items: Vec<TransferRecord>,
    pub total: usize,
    pub downloaded_count: usize,
    pub failed_count: usize,
    pub encrypted_count: usize,
    pub pinned_count: usize,
    pub total_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverviewStats {
    pub total_runs_24h: i64,
    pub success_runs_24h: i64,
    pub failed_runs_24h: i64,
    pub bytes_downloaded_24h: i64,
    pub active_backups_count: i64,
    pub active_backups_bytes: i64,
    pub total_pruned_files: i64,
    pub total_pruned_bytes: i64,
}

#[derive(Debug, Clone)]
pub struct NewTransfer<'a> {
    pub run_id: &'a str,
    pub job_id: &'a str,
    pub remote_path: &'a str,
    pub remote_size: u64,
    pub remote_mtime: i64,
    pub local_path: &'a str,
    pub sha256: Option<&'a str>,
    pub status: &'a str,
    pub bytes_transferred: u64,
    pub duration_ms: u64,
    pub verified_remote_checksum: bool,
    pub error_message: Option<&'a str>,
    pub source_identity: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct RunFinishStats {
    pub status: String,
    pub duration_ms: i64,
    pub files_scanned: i64,
    pub files_downloaded: i64,
    pub files_skipped: i64,
    pub files_failed: i64,
    pub bytes_downloaded: i64,
    pub retention_deleted: i64,
    pub retention_freed_bytes: i64,
    pub error_message: Option<String>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            platform::harden_dir_permissions(parent)?;
        }
        let conn = Connection::open(path)?;
        platform::harden_file_permissions(path)?;
        let locks_dir = path.parent().map(|p| p.join("locks"));
        let db = Self {
            conn: Mutex::new(conn),
            db_path: Some(path.to_path_buf()),
            locks_dir,
        };
        db.init_schema()?;
        // Also harden SQLite WAL/SHM sidecar files after WAL mode initializes
        for suffix in ["-wal", "-shm"] {
            let mut os = path.as_os_str().to_os_string();
            os.push(suffix);
            let sidecar = PathBuf::from(os);
            if sidecar.exists() {
                let _ = platform::harden_file_permissions(&sidecar);
            }
        }
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn: Mutex::new(conn),
            db_path: None,
            locks_dir: None,
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn locks_dir(&self) -> Option<&Path> {
        self.locks_dir.as_deref()
    }

    /// Runs lightweight SQLite query-planner optimization and truncates the WAL file on clean shutdown.
    pub fn checkpoint_and_optimize(&self) {
        let conn = self.conn.lock_unpoisoned();
        let _ = conn.execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE);");
    }

    /// Bounds historical audit/log/run/retention ledger growth without ever touching active backups.
    /// Keeps recent records and minimum safety floors so diagnostic history stays useful.
    pub fn prune_old_history(&self, retention_days: i64) -> Result<usize> {
        let days = retention_days.max(30);
        let cutoff = (Utc::now() - chrono::Duration::days(days)).to_rfc3339();
        let mut conn = self.conn.lock_unpoisoned();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut total = 0usize;

        total += tx.execute(
            "DELETE FROM audit_logs
             WHERE timestamp < ?1
               AND id <= (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 1 OFFSET 2000)",
            params![cutoff],
        )?;
        total += tx.execute(
            "DELETE FROM retention_events WHERE executed_at < ?1",
            params![cutoff],
        )?;
        total += tx.execute(
            "DELETE FROM runs
             WHERE started_at < ?1 AND status != 'running'
               AND rowid NOT IN (SELECT rowid FROM runs ORDER BY started_at DESC LIMIT 500)",
            params![cutoff],
        )?;
        // Only prune historical non-active transfers (pruned/superseded/failed/skipped) — NEVER active backups!
        total += tx.execute(
            "DELETE FROM transfers
             WHERE created_at < ?1
               AND status != 'downloaded'
               AND status != 'trashed'
               AND pruned_at IS NOT NULL",
            params![cutoff],
        )?;
        tx.commit()?;
        Ok(total)
    }
}

pub use crate::common::redact::sanitize_audit_text;

pub(super) fn row_to_run(r: &rusqlite::Row<'_>) -> rusqlite::Result<RunRecord> {
    Ok(RunRecord {
        id: r.get(0)?,
        job_id: r.get(1)?,
        trigger: r.get(2)?,
        status: r.get(3)?,
        started_at: r.get(4)?,
        finished_at: r.get(5)?,
        duration_ms: r.get(6)?,
        files_scanned: r.get(7)?,
        files_downloaded: r.get(8)?,
        files_skipped: r.get(9)?,
        files_failed: r.get(10)?,
        bytes_downloaded: r.get(11)?,
        retention_deleted: r.get(12)?,
        retention_freed_bytes: r.get(13)?,
        error_message: r.get(14)?,
    })
}

pub(super) fn row_to_transfer(r: &rusqlite::Row<'_>) -> rusqlite::Result<TransferRecord> {
    Ok(TransferRecord {
        id: r.get(0)?,
        run_id: r.get(1)?,
        job_id: r.get(2)?,
        remote_path: r.get(3)?,
        remote_size: r.get(4)?,
        remote_mtime: r.get(5)?,
        local_path: r.get(6)?,
        sha256: r.get(7)?,
        status: r.get(8)?,
        bytes_transferred: r.get(9)?,
        duration_ms: r.get(10)?,
        verified_remote_checksum: r.get::<_, i64>(11)? != 0,
        created_at: r.get(12)?,
        pruned_at: r.get(13)?,
        error_message: r.get(14)?,
        source_identity: r.get(15)?,
        local_size: r.get(16)?,
        encrypted: r.get::<_, i64>(17)? != 0,
        encryption_key_ref: r.get(18)?,
        encryption_key_version: r.get(19)?,
        plaintext_sha256: r.get(20)?,
        pinned: r.get::<_, i64>(21)? != 0,
        last_verified_at: r.get(22)?,
        last_verify_status: r.get(23)?,
        trash_path: r.get(24)?,
        trashed_at: r.get(25)?,
    })
}

pub(super) fn row_to_key_ver(r: &rusqlite::Row<'_>) -> rusqlite::Result<BackupKeyVersionRecord> {
    Ok(BackupKeyVersionRecord {
        key_family: r.get(0)?,
        version: r.get::<_, i64>(1)? as u32,
        secret_name: r.get(2)?,
        secret_ref: r.get(3)?,
        key_fingerprint: r.get(4)?,
        status: r.get(5)?,
        created_at: r.get(6)?,
    })
}

pub(super) fn row_to_drill(r: &rusqlite::Row<'_>) -> rusqlite::Result<RecoveryDrillRecord> {
    let dec: Option<i64> = r.get(7)?;
    Ok(RecoveryDrillRecord {
        id: r.get(0)?,
        job_id: r.get(1)?,
        transfer_id: r.get(2)?,
        executed_at: r.get(3)?,
        duration_ms: r.get(4)?,
        restored_bytes: r.get(5)?,
        file_integrity_ok: r.get::<_, i64>(6)? != 0,
        decrypt_ok: dec.map(|v| v != 0),
        restore_ok: r.get::<_, i64>(8)? != 0,
        business_usability: r.get(9)?,
        isolated_output_path: r.get(10)?,
        summary: r.get(11)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p1_04_record_transfer_and_finish_run_transactions_rollback_atomically() {
        let db = Database::open_in_memory().unwrap();
        let initial_id = db
            .record_transfer(&NewTransfer {
                run_id: "r0",
                job_id: "j1",
                remote_path: "/backups/db.sql.gz",
                remote_size: 100,
                remote_mtime: 1000,
                local_path: "/tmp/local/db.sql.gz",
                sha256: Some("old-hash"),
                status: "downloaded",
                bytes_transferred: 100,
                duration_ms: 10,
                verified_remote_checksum: false,
                error_message: None,
                source_identity: Some("v1|ssh://u@127.0.0.1:22"),
            })
            .unwrap();
        assert!(initial_id > 0);

        // Simulate INSERT failure after supersede UPDATE via SQLite trigger
        {
            let conn = db.conn.lock().unwrap();
            conn.execute_batch(
                "CREATE TRIGGER fail_new_hash BEFORE INSERT ON transfers
                 WHEN NEW.sha256 = 'new-hash'
                 BEGIN SELECT RAISE(ABORT, 'simulated transfer insert failure'); END;",
            )
            .unwrap();
        }

        let err = db.record_transfer(&NewTransfer {
            run_id: "r1",
            job_id: "j1",
            remote_path: "/backups/db.sql.gz",
            remote_size: 100,
            remote_mtime: 2000,
            local_path: "/tmp/local/db.sql.gz",
            sha256: Some("new-hash"),
            status: "downloaded",
            bytes_transferred: 100,
            duration_ms: 10,
            verified_remote_checksum: false,
            error_message: None,
            source_identity: Some("v1|ssh://u@127.0.0.1:22"),
        });
        assert!(err.is_err(), "expected simulated insert failure");

        // Old row MUST NOT be superseded when the new insert fails!
        let active = db.list_active_backups_for_job("j1").unwrap();
        assert_eq!(
            active.len(),
            1,
            "old active record must remain active after failed transfer insert"
        );
        assert_eq!(active[0].id, initial_id);
        assert_eq!(active[0].sha256.as_deref(), Some("old-hash"));

        // Also test finish_run atomicity: if job_state write fails, runs must stay 'running'
        db.start_run("r-atom", "j1", "manual").unwrap();
        {
            let conn = db.conn.lock().unwrap();
            conn.execute_batch(
                "CREATE TRIGGER fail_job_state BEFORE INSERT ON job_state
                 BEGIN SELECT RAISE(ABORT, 'simulated job_state failure'); END;",
            )
            .unwrap();
        }
        let fin_err = db.finish_run(
            "r-atom",
            "j1",
            &RunFinishStats {
                status: "success".into(),
                duration_ms: 50,
                files_scanned: 1,
                files_downloaded: 1,
                files_skipped: 0,
                files_failed: 0,
                bytes_downloaded: 100,
                retention_deleted: 0,
                retention_freed_bytes: 0,
                error_message: None,
            },
        );
        assert!(fin_err.is_err(), "expected simulated job_state failure");
        let runs = db.list_runs(Some("j1"), 10).unwrap();
        let r = runs.iter().find(|x| x.id == "r-atom").unwrap();
        assert_eq!(
            r.status, "running",
            "runs row must roll back to 'running' when job_state upsert fails"
        );
    }

    #[test]
    fn test_server_metric_samples_persistence_and_pruning() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("metrics.db")).unwrap();

        for i in 0..490u64 {
            db.record_server_metric_sample(
                "srv-a",
                (i % 100) as f64,
                55.5,
                72.0,
                10_000 + i * 1024,
                5_000 + i * 512,
                12,
                0,
                3,
                1,
                42,
            )
            .unwrap();
        }
        db.record_server_metric_sample("srv-b", 12.0, 24.0, 30.0, 1000, 2000, 4, 0, 0, 0, 15)
            .unwrap();
        db.record_server_metric_sample("srv-b", 18.0, 25.0, 30.0, 2000, 4000, 5, 0, 0, 0, 16)
            .unwrap();

        let stored_count: i64 = {
            let conn = db.conn.lock().unwrap();
            conn.query_row(
                "SELECT COUNT(*) FROM server_metric_samples WHERE server_id = 'srv-a'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(
            stored_count, 480,
            "per-server SQLite table must cap at 480 rows"
        );

        let a_rows = db.list_server_metric_samples("srv-a", 500).unwrap();
        assert_eq!(
            a_rows.len(),
            200,
            "list query must clamp response to 200 rows"
        );
        assert!((a_rows.last().unwrap().cpu_pct - 89.0).abs() < 0.001);
        assert_eq!(a_rows.last().unwrap().net_rx_bytes, 10_000 + 489 * 1024);

        let a_tail = db.list_server_metric_samples("srv-a", 10).unwrap();
        assert_eq!(a_tail.len(), 10);
        assert!(a_tail.first().unwrap().net_rx_bytes < a_tail.last().unwrap().net_rx_bytes);

        let b_rows = db.list_server_metric_samples("srv-b", 50).unwrap();
        assert_eq!(b_rows.len(), 2);

        db.conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE server_metric_samples SET sampled_at = '2000-01-01' WHERE id = ?1",
                [b_rows[0].id],
            )
            .unwrap();
        db.record_server_metric_sample("srv-b", 25.0, 25.0, 30.0, 3000, 5000, 6, 0, 0, 0, 17)
            .unwrap();
        let recent = db.list_server_metric_samples("srv-b", 50).unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].id, b_rows[1].id);
        assert_eq!(recent[1].net_rx_bytes, 3000);

        db.delete_server_metric_samples("srv-a").unwrap();
        assert!(db
            .list_server_metric_samples("srv-a", 50)
            .unwrap()
            .is_empty());
        assert_eq!(db.list_server_metric_samples("srv-b", 50).unwrap().len(), 2);
    }

    #[test]
    fn test_schema_v6_to_v7_preserves_all_legacy_tables_indexes_and_data() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy_v6.db");

        // 1. Construct a genuine v6 database before v7 tables existed
        let legacy_tables = [
            "schema_meta",
            "runs",
            "transfers",
            "retention_events",
            "job_state",
            "known_hosts",
            "audit_logs",
            "secret_bindings",
            "backup_key_versions",
            "destination_identities",
            "recovery_drills",
            "ssh_key_bindings",
            "server_metric_samples",
        ];

        type ColSpec = (i64, String, String, i64, Option<String>, i64);
        let snapshot_table_info = |conn: &Connection, table: &str| -> Vec<ColSpec> {
            let mut stmt = conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .unwrap();
            stmt.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
        };

        let snapshot_indexes = |conn: &Connection| -> std::collections::BTreeMap<String, String> {
            let mut stmt = conn
                .prepare(
                    "SELECT name, COALESCE(sql, '') FROM sqlite_master
                     WHERE type = 'index' AND name NOT LIKE 'sqlite_autoindex_%'
                     ORDER BY name ASC",
                )
                .unwrap();
            stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };

        let (before_cols, before_indexes) = {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                PRAGMA journal_mode = WAL;
                CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE runs (
                    id TEXT PRIMARY KEY, job_id TEXT NOT NULL, trigger TEXT NOT NULL,
                    status TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT,
                    duration_ms INTEGER NOT NULL DEFAULT 0, files_scanned INTEGER NOT NULL DEFAULT 0,
                    files_downloaded INTEGER NOT NULL DEFAULT 0, files_skipped INTEGER NOT NULL DEFAULT 0,
                    files_failed INTEGER NOT NULL DEFAULT 0, bytes_downloaded INTEGER NOT NULL DEFAULT 0,
                    retention_deleted INTEGER NOT NULL DEFAULT 0, retention_freed_bytes INTEGER NOT NULL DEFAULT 0,
                    error_message TEXT
                );
                CREATE INDEX idx_runs_job_started ON runs(job_id, started_at DESC);
                CREATE INDEX idx_runs_started ON runs(started_at DESC);
                CREATE TABLE transfers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, job_id TEXT NOT NULL,
                    remote_path TEXT NOT NULL, remote_size INTEGER NOT NULL, remote_mtime INTEGER NOT NULL,
                    local_path TEXT NOT NULL, sha256 TEXT, status TEXT NOT NULL,
                    bytes_transferred INTEGER NOT NULL DEFAULT 0, duration_ms INTEGER NOT NULL DEFAULT 0,
                    verified_remote_checksum INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
                    pruned_at TEXT, error_message TEXT, source_identity TEXT,
                    local_size INTEGER NOT NULL DEFAULT 0, encrypted INTEGER NOT NULL DEFAULT 0,
                    encryption_key_ref TEXT, encryption_key_version TEXT, plaintext_sha256 TEXT,
                    pinned INTEGER NOT NULL DEFAULT 0, last_verified_at TEXT, last_verify_status TEXT,
                    trash_path TEXT, trashed_at TEXT
                );
                CREATE INDEX idx_transfers_dedup ON transfers(job_id, remote_path, remote_size, remote_mtime, status);
                CREATE INDEX idx_transfers_job_active ON transfers(job_id, status, pruned_at, created_at DESC);
                CREATE INDEX idx_transfers_run ON transfers(run_id);
                CREATE INDEX idx_transfers_dedup_v2 ON transfers(job_id, remote_path, remote_size, remote_mtime, status, pruned_at);
                CREATE TABLE retention_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, job_id TEXT NOT NULL,
                    local_path TEXT NOT NULL, file_size INTEGER NOT NULL, reason TEXT NOT NULL,
                    dry_run INTEGER NOT NULL DEFAULT 0, executed_at TEXT NOT NULL
                );
                CREATE INDEX idx_retention_job ON retention_events(job_id, executed_at DESC);
                CREATE TABLE job_state (
                    job_id TEXT PRIMARY KEY, last_run_id TEXT, last_run_at TEXT,
                    last_success_at TEXT, last_status TEXT, consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    next_run_at TEXT, updated_at TEXT NOT NULL
                );
                CREATE TABLE known_hosts (
                    host TEXT NOT NULL, port INTEGER NOT NULL, key_type TEXT NOT NULL,
                    fingerprint_sha256 TEXT NOT NULL, public_key_b64 TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
                    PRIMARY KEY (host, port, key_type)
                );
                CREATE TABLE audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, actor TEXT NOT NULL,
                    auth_method TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
                    result TEXT NOT NULL, detail TEXT
                );
                CREATE INDEX idx_audit_logs_ts ON audit_logs(timestamp DESC, id DESC);
                CREATE TABLE secret_bindings (
                    name TEXT PRIMARY KEY, purpose TEXT NOT NULL,
                    allowed_hosts_json TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE backup_key_versions (
                    key_family TEXT NOT NULL, version INTEGER NOT NULL, secret_name TEXT NOT NULL UNIQUE,
                    secret_ref TEXT NOT NULL, key_fingerprint TEXT NOT NULL, status TEXT NOT NULL,
                    created_at TEXT NOT NULL, PRIMARY KEY (key_family, version)
                );
                CREATE INDEX idx_backup_key_versions_family ON backup_key_versions(key_family, version DESC);
                CREATE TABLE destination_identities (
                    job_id TEXT PRIMARY KEY, canonical_dir TEXT NOT NULL,
                    volume_marker TEXT NOT NULL, device_id TEXT, updated_at TEXT NOT NULL
                );
                CREATE TABLE recovery_drills (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL, transfer_id INTEGER NOT NULL,
                    executed_at TEXT NOT NULL, duration_ms INTEGER NOT NULL DEFAULT 0,
                    restored_bytes INTEGER NOT NULL DEFAULT 0, file_integrity_ok INTEGER NOT NULL DEFAULT 0,
                    decrypt_ok INTEGER, restore_ok INTEGER NOT NULL DEFAULT 0,
                    business_usability TEXT NOT NULL DEFAULT 'unverified',
                    isolated_output_path TEXT, summary TEXT NOT NULL
                );
                CREATE INDEX idx_recovery_drills_job ON recovery_drills(job_id, executed_at DESC, id DESC);
                CREATE TABLE ssh_key_bindings (
                    key_path_norm TEXT PRIMARY KEY, display_path TEXT NOT NULL, purpose TEXT NOT NULL,
                    allowed_hosts_json TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE server_metric_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, server_id TEXT NOT NULL, sampled_at TEXT NOT NULL,
                    cpu_pct REAL NOT NULL DEFAULT 0, mem_pct REAL NOT NULL DEFAULT 0,
                    max_disk_pct REAL NOT NULL DEFAULT 0, net_rx_bytes INTEGER NOT NULL DEFAULT 0,
                    net_tx_bytes INTEGER NOT NULL DEFAULT 0, tcp_established INTEGER NOT NULL DEFAULT 0,
                    tcp_syn_recv INTEGER NOT NULL DEFAULT 0, ssh_failed_24h INTEGER NOT NULL DEFAULT 0,
                    alert_count INTEGER NOT NULL DEFAULT 0, latency_ms INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX idx_srv_metrics_sid_id ON server_metric_samples(server_id, id DESC);

                INSERT INTO schema_meta (key, value) VALUES ('schema_version', '6');
                INSERT INTO runs (id, job_id, trigger, status, started_at)
                    VALUES ('legacy-run-1', 'job-legacy', 'schedule', 'success', '2026-01-01T00:00:00Z');
                INSERT INTO transfers (run_id, job_id, remote_path, remote_size, remote_mtime, local_path, status, created_at)
                    VALUES ('legacy-run-1', 'job-legacy', '/var/backups/a.sql.gz', 4096, 1700000000, '/tmp/a.sql.gz', 'downloaded', '2026-01-01T00:00:01Z');
                INSERT INTO known_hosts (host, port, key_type, fingerprint_sha256, public_key_b64, first_seen_at, last_seen_at)
                    VALUES ('192.0.2.10', 22, 'ssh-ed25519', 'SHA256:abc', 'QUFB', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
                INSERT INTO secret_bindings (name, purpose, allowed_hosts_json, updated_at)
                    VALUES ('legacy-sec', 'backup', '["192.0.2.10:22"]', '2026-01-01T00:00:00Z');
                "#,
            )
            .unwrap();

            let mut cols = std::collections::BTreeMap::new();
            for t in legacy_tables {
                cols.insert(t.to_string(), snapshot_table_info(&conn, t));
            }
            let idxs = snapshot_indexes(&conn);
            (cols, idxs)
        };

        // 2. Open with current Database::open() -> upgrades v6 -> v7 additively
        let db = Database::open(&db_path).unwrap();
        assert_eq!(
            db.get_schema_meta("schema_version").unwrap().as_deref(),
            Some("7")
        );

        // 3. Assert every single legacy table's schema AND every legacy index is 100% unchanged
        {
            let conn = db.conn.lock().unwrap();
            for t in legacy_tables {
                let after = snapshot_table_info(&conn, t);
                assert_eq!(
                    after, before_cols[t],
                    "legacy table '{t}' structure was unexpectedly altered during migration!"
                );
            }
            let after_indexes = snapshot_indexes(&conn);
            for (idx_name, idx_sql) in &before_indexes {
                assert_eq!(
                    after_indexes.get(idx_name),
                    Some(idx_sql),
                    "legacy index '{idx_name}' was altered or removed during migration!"
                );
            }
            assert!(
                after_indexes.contains_key("idx_local_cfg_backups_created"),
                "new v7 additive index should be present"
            );
        }

        // 4. Assert legacy data survived intact and existing queries still work
        assert_eq!(db.list_runs(Some("job-legacy"), 10).unwrap().len(), 1);
        assert_eq!(
            db.list_active_backups_for_job("job-legacy").unwrap().len(),
            1
        );
        assert_eq!(db.get_known_hosts("192.0.2.10", 22).unwrap().len(), 1);
        assert!(db.get_secret_binding("legacy-sec").unwrap().is_some());

        // 5. Re-open to verify repeatable idempotency
        drop(db);
        let db2 = Database::open(&db_path).unwrap();
        assert_eq!(
            db2.get_schema_meta("schema_version").unwrap().as_deref(),
            Some("7")
        );
        assert_eq!(db2.list_runs(Some("job-legacy"), 10).unwrap().len(), 1);
    }

    #[test]
    fn test_user_preferences_and_local_backup_hot_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let db = Database::open(&db_path).unwrap();

        // Key validation rejects invalid keys
        assert!(db
            .upsert_user_preference("bad key/path", &serde_json::json!(true))
            .is_err());
        assert!(db
            .upsert_user_preference("", &serde_json::json!(true))
            .is_err());

        // Single upsert & read
        let saved = db
            .upsert_user_preference("theme", &serde_json::json!("dark"))
            .unwrap();
        assert_eq!(saved.key, "theme");
        assert_eq!(saved.value, serde_json::json!("dark"));

        // Batch migrate with only_if_absent preserves existing DB value ("dark") while inserting new ones
        let mut batch = std::collections::BTreeMap::new();
        batch.insert("theme".into(), serde_json::json!("light"));
        batch.insert(
            "fm_pins".into(),
            serde_json::json!({ "srv-1": ["/var/log", "/etc/nginx"] }),
        );
        batch.insert(
            "ops_snippets".into(),
            serde_json::json!([{ "id": "u-1", "name": "disk", "cmd": "df -h" }]),
        );
        let inserted = db.upsert_user_preferences_batch(&batch, true).unwrap();
        assert_eq!(inserted, 2);
        assert_eq!(
            db.get_user_preference("theme").unwrap().unwrap().value,
            serde_json::json!("dark")
        );
        assert_eq!(
            db.get_user_preference("fm_pins").unwrap().unwrap().value["srv-1"][0],
            serde_json::json!("/var/log")
        );

        // Local backup ledger record + WAL online hot backup via VACUUM INTO
        let items = vec!["config.toml".into(), "mavltbackup.db".into()];
        db.record_local_config_backup(&NewLocalConfigBackup {
            id: "lcb-test-1",
            trigger: "schedule",
            status: "success",
            archive_path: "/tmp/test.tar.gz",
            archive_size: 12345,
            sha256: Some("deadbeef"),
            included_items: &items,
            schema_version: Some("7"),
            app_version: Some("0.2.0"),
            created_at: "2026-12-20T00:00:00Z",
            error_message: None,
        })
        .unwrap();
        assert_eq!(
            db.latest_successful_local_config_backup()
                .unwrap()
                .unwrap()
                .id,
            "lcb-test-1"
        );

        // Hot backup into a fresh file must produce a self-contained consistent SQLite DB
        let snap_path = dir.path().join("snap.db");
        db.hot_backup_to(&snap_path).unwrap();
        assert!(snap_path.is_file());

        // Verify snapshot passes integrity check and contains all committed WAL rows
        let snap_conn = Connection::open(&snap_path).unwrap();
        let integrity: String = snap_conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
        let snap_theme: String = snap_conn
            .query_row(
                "SELECT value_json FROM user_preferences WHERE key = 'theme'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(snap_theme, "\"dark\"");
        let snap_lcb_count: i64 = snap_conn
            .query_row("SELECT COUNT(*) FROM local_config_backups", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(snap_lcb_count, 1);

        // Delete preference and prune backup record
        assert!(db.delete_user_preference("ops_snippets").unwrap());
        assert!(db.get_user_preference("ops_snippets").unwrap().is_none());
        assert!(db.mark_local_config_backup_pruned("lcb-test-1").unwrap());
        assert!(db
            .latest_successful_local_config_backup()
            .unwrap()
            .is_none());
    }

    #[test]
    fn checkup_latest_and_plaintext_match_the_active_inventory() {
        let db = Database::open_in_memory().unwrap();
        assert!(db.latest_active_backup("job").unwrap().is_none());
        assert_eq!(db.backup_checkup("job").unwrap().count, 0);
        // The two newest downloads tie on timestamp. The latest verification belongs
        // to an older backup, and the newest download uses the legacy size fallback.
        db.conn
            .lock()
            .unwrap()
            .execute_batch(
                "INSERT INTO transfers
             (run_id, job_id, remote_path, remote_size, remote_mtime, local_path, status,
              created_at, encrypted, local_size, last_verified_at, pruned_at)
             VALUES
             ('r','job','a',10,1,'a','downloaded','2025-01-01',0,13,'2025-01-08',NULL),
             ('r','job','b',20,2,'b','downloaded','2025-01-02',1,23,'2025-01-06',NULL),
             ('r','job','c',30,3,'c','downloaded','2025-01-02',0,0,NULL,NULL),
             ('r','job','d',40,4,'d','failed','2025-01-03',0,40,NULL,NULL),
             ('r','job','e',50,5,'e','downloaded','2025-01-04',0,50,'2025-01-09','2025-01-10'),
             ('r','other','f',60,6,'f','downloaded','2025-01-05',0,60,NULL,NULL);",
            )
            .unwrap();
        let check = db.backup_checkup("job").unwrap();
        assert_eq!((check.count, check.plaintext), (3, 2));
        assert_eq!(check.latest_sizes, Some((30, 23)));
        assert_eq!(check.last_verified_at.as_deref(), Some("2025-01-08"));
        assert!(db.backup_checkup("other").unwrap().latest_sizes.is_none());
        let latest = db.latest_active_backup("job").unwrap().unwrap();
        assert_eq!(latest.local_path, "c");
        let plain = db.plaintext_backups("job").unwrap();
        assert_eq!(plain.len(), 2);
        assert_eq!((plain[0].transfer_id, plain[0].size), (latest.id, 30));
        assert_eq!((plain[1].local_path.as_str(), plain[1].size), ("a", 13));
        db.mark_transfer_pruned(latest.id).unwrap();
        assert_eq!(
            db.backup_checkup("job").unwrap().latest_sizes,
            Some((23, 13))
        );
    }

    #[test]
    fn test_backup_summary_paged_ledger_and_notification_history() {
        let db = Database::open_in_memory().unwrap();

        // Seed runs across two jobs
        db.start_run("r1", "job-a", "schedule").unwrap();
        db.finish_run(
            "r1",
            "job-a",
            &RunFinishStats {
                status: "success".into(),
                duration_ms: 1000,
                files_scanned: 2,
                files_downloaded: 2,
                files_skipped: 0,
                files_failed: 0,
                bytes_downloaded: 500,
                retention_deleted: 1,
                retention_freed_bytes: 100,
                error_message: None,
            },
        )
        .unwrap();
        db.start_run("r2", "job-b", "manual").unwrap();
        db.finish_run(
            "r2",
            "job-b",
            &RunFinishStats {
                status: "failed".into(),
                duration_ms: 3000,
                files_scanned: 1,
                files_downloaded: 0,
                files_skipped: 0,
                files_failed: 1,
                bytes_downloaded: 0,
                retention_deleted: 0,
                retention_freed_bytes: 0,
                error_message: Some("timeout error".into()),
            },
        )
        .unwrap();

        // Seed transfers (one plaintext, one encrypted, one pruned)
        db.record_transfer_with_meta(
            &NewTransfer {
                run_id: "r1",
                job_id: "job-a",
                remote_path: "/a/1.sql.gz",
                remote_size: 200,
                remote_mtime: 100,
                local_path: "/local/a/1.sql.gz",
                sha256: Some("abc123"),
                status: "downloaded",
                bytes_transferred: 200,
                duration_ms: 100,
                verified_remote_checksum: true,
                error_message: None,
                source_identity: None,
            },
            &TransferExtraMeta {
                local_size: 200,
                encrypted: false,
                ..Default::default()
            },
        )
        .unwrap();
        let t2 = db
            .record_transfer_with_meta(
                &NewTransfer {
                    run_id: "r1",
                    job_id: "job-a",
                    remote_path: "/a/2.sql.gz",
                    remote_size: 300,
                    remote_mtime: 200,
                    local_path: "/local/a/2.sql.gz.mvbenc",
                    sha256: Some("def456"),
                    status: "downloaded",
                    bytes_transferred: 300,
                    duration_ms: 150,
                    verified_remote_checksum: false,
                    error_message: None,
                    source_identity: None,
                },
                &TransferExtraMeta {
                    local_size: 320,
                    encrypted: true,
                    encryption_key_ref: Some("vault:k1"),
                    encryption_key_version: Some("v1"),
                    plaintext_sha256: Some("plain456"),
                },
            )
            .unwrap();
        db.set_transfer_pinned(t2, true).unwrap();
        let t3 = db
            .record_transfer(&NewTransfer {
                run_id: "r2",
                job_id: "job-b",
                remote_path: "/b/old.sql.gz",
                remote_size: 50,
                remote_mtime: 50,
                local_path: "/local/b/old.sql.gz",
                sha256: None,
                status: "downloaded",
                bytes_transferred: 50,
                duration_ms: 20,
                verified_remote_checksum: false,
                error_message: None,
                source_identity: None,
            })
            .unwrap();
        db.mark_transfer_pruned(t3).unwrap();

        // 1. summarize_active_backups_by_job
        let summary = db.summarize_active_backups_by_job().unwrap();
        let sa = summary.get("job-a").unwrap();
        assert_eq!(sa.active_backups, 2);
        assert_eq!(sa.active_bytes, 520);
        assert_eq!(sa.legacy_plaintext_count, 1);
        assert!(!summary.contains_key("job-b"));

        // 2. list_runs_paged
        let pr = db
            .list_runs_paged(None, None, None, None, None, 1, 0)
            .unwrap();
        assert_eq!(pr.total, 2);
        assert_eq!(pr.items.len(), 1);
        assert_eq!(pr.ok_count, 1);
        assert_eq!(pr.fail_count, 1);
        assert_eq!(pr.bytes_downloaded, 500);
        assert_eq!(pr.retention_deleted, 1);
        assert_eq!(pr.avg_duration_ms, 2000);
        let pr_search = db
            .list_runs_paged(None, Some("failed"), None, None, Some("timeout"), 10, 0)
            .unwrap();
        assert_eq!(pr_search.total, 1);
        assert_eq!(pr_search.items[0].job_id, "job-b");

        // 3. list_transfers_paged
        let pt = db
            .list_transfers_paged(None, None, None, None, None, None, false, 2, 0)
            .unwrap();
        assert_eq!(pt.total, 3);
        assert_eq!(pt.items.len(), 2);
        assert_eq!(pt.downloaded_count, 2);
        assert_eq!(pt.encrypted_count, 1);
        assert_eq!(pt.pinned_count, 1);
        assert_eq!(pt.total_bytes, 570);
        let pt_enc = db
            .list_transfers_paged(None, None, None, None, None, Some("plain456"), true, 10, 0)
            .unwrap();
        assert_eq!(pt_enc.total, 1);
        assert_eq!(pt_enc.items[0].id, t2);

        // 4. list_notification_history
        db.record_audit("admin", "password", "admin.login", "s1", "success", None)
            .unwrap();
        db.record_audit(
            "system",
            "notify",
            "notify.email",
            "job:abc",
            "success",
            Some("event=Failure attempts=2"),
        )
        .unwrap();
        db.record_audit(
            "system",
            "notify",
            "notify.desktop",
            "job:abc",
            "failed",
            Some("status=failed"),
        )
        .unwrap();
        let nh = db.list_notification_history(10).unwrap();
        assert_eq!(nh.len(), 2);
        assert_eq!(nh[0].action, "notify.desktop");
        assert_eq!(nh[1].action, "notify.email");
    }
}
