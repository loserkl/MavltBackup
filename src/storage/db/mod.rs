//! Embedded SQLite WAL ledger for runs, transfers, retention, security bindings, and metrics.

mod metrics;
mod runs;
mod schema;
mod security;
mod transfers;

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
            locks_dir,
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn: Mutex::new(conn),
            locks_dir: None,
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn locks_dir(&self) -> Option<&Path> {
        self.locks_dir.as_deref()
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

        db.delete_server_metric_samples("srv-a").unwrap();
        assert!(db
            .list_server_metric_samples("srv-a", 50)
            .unwrap()
            .is_empty());
        assert_eq!(db.list_server_metric_samples("srv-b", 50).unwrap().len(), 2);
    }
}
