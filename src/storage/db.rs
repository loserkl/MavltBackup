use crate::error::Result;
use crate::platform;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

// An invalid allowlist is not the same as an unrestricted one.
fn parse_binding_hosts(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Vec<String>> {
    let json: String = row.get(index)?;
    serde_json::from_str(&json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(index, rusqlite::types::Type::Text, Box::new(e))
    })
}

pub struct Database {
    conn: Mutex<Connection>,
    locks_dir: Option<PathBuf>,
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

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 10000;

            CREATE TABLE IF NOT EXISTS schema_meta (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS runs (
                id                    TEXT PRIMARY KEY,
                job_id                TEXT NOT NULL,
                trigger               TEXT NOT NULL,
                status                TEXT NOT NULL,
                started_at            TEXT NOT NULL,
                finished_at           TEXT,
                duration_ms           INTEGER NOT NULL DEFAULT 0,
                files_scanned         INTEGER NOT NULL DEFAULT 0,
                files_downloaded      INTEGER NOT NULL DEFAULT 0,
                files_skipped         INTEGER NOT NULL DEFAULT 0,
                files_failed          INTEGER NOT NULL DEFAULT 0,
                bytes_downloaded      INTEGER NOT NULL DEFAULT 0,
                retention_deleted     INTEGER NOT NULL DEFAULT 0,
                retention_freed_bytes INTEGER NOT NULL DEFAULT 0,
                error_message         TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_runs_job_started ON runs(job_id, started_at DESC);
            CREATE INDEX IF NOT EXISTS idx_runs_started ON runs(started_at DESC);

            CREATE TABLE IF NOT EXISTS transfers (
                id                       INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id                   TEXT NOT NULL,
                job_id                   TEXT NOT NULL,
                remote_path              TEXT NOT NULL,
                remote_size              INTEGER NOT NULL,
                remote_mtime             INTEGER NOT NULL,
                local_path               TEXT NOT NULL,
                sha256                   TEXT,
                status                   TEXT NOT NULL,
                bytes_transferred        INTEGER NOT NULL DEFAULT 0,
                duration_ms              INTEGER NOT NULL DEFAULT 0,
                verified_remote_checksum INTEGER NOT NULL DEFAULT 0,
                created_at               TEXT NOT NULL,
                pruned_at                TEXT,
                error_message            TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_transfers_dedup
                ON transfers(job_id, remote_path, remote_size, remote_mtime, status);
            CREATE INDEX IF NOT EXISTS idx_transfers_job_active
                ON transfers(job_id, status, pruned_at, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_transfers_run
                ON transfers(run_id);

            CREATE TABLE IF NOT EXISTS retention_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id      TEXT,
                job_id      TEXT NOT NULL,
                local_path  TEXT NOT NULL,
                file_size   INTEGER NOT NULL,
                reason      TEXT NOT NULL,
                dry_run     INTEGER NOT NULL DEFAULT 0,
                executed_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_retention_job ON retention_events(job_id, executed_at DESC);

            CREATE TABLE IF NOT EXISTS job_state (
                job_id               TEXT PRIMARY KEY,
                last_run_id          TEXT,
                last_run_at          TEXT,
                last_success_at      TEXT,
                last_status          TEXT,
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                next_run_at          TEXT,
                updated_at           TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS known_hosts (
                host               TEXT NOT NULL,
                port               INTEGER NOT NULL,
                key_type           TEXT NOT NULL,
                fingerprint_sha256 TEXT NOT NULL,
                public_key_b64     TEXT NOT NULL,
                first_seen_at      TEXT NOT NULL,
                last_seen_at       TEXT NOT NULL,
                PRIMARY KEY (host, port, key_type)
            );
            "#,
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('schema_version', '1')",
            [],
        )?;

        // Repeatable incremental migration v1 -> v2: add nullable `source_identity` column
        // without guessing or backfilling legacy records.
        let has_source_identity = {
            let mut stmt = conn.prepare("PRAGMA table_info(transfers)")?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            let mut found = false;
            for c in cols {
                if c? == "source_identity" {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_source_identity {
            conn.execute("ALTER TABLE transfers ADD COLUMN source_identity TEXT", [])?;
        }
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_transfers_dedup_v2 ON transfers(job_id, remote_path, remote_size, remote_mtime, status, pruned_at)",
            [],
        )?;
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_version', '2') ON CONFLICT(key) DO UPDATE SET value = '2'",
            [],
        )?;

        // Repeatable incremental migration v2 -> v3: audit_logs + secret_bindings
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS audit_logs (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT NOT NULL,
                actor       TEXT NOT NULL,
                auth_method TEXT NOT NULL,
                action      TEXT NOT NULL,
                target      TEXT NOT NULL,
                result      TEXT NOT NULL,
                detail      TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(timestamp DESC, id DESC);

            CREATE TABLE IF NOT EXISTS secret_bindings (
                name               TEXT PRIMARY KEY,
                purpose            TEXT NOT NULL,
                allowed_hosts_json TEXT NOT NULL,
                updated_at         TEXT NOT NULL
            );
            "#,
        )?;
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_version', '3') ON CONFLICT(key) DO UPDATE SET value = '3'",
            [],
        )?;

        // Repeatable incremental migration v3 -> v4:
        // - Separate local_size / encryption metadata / pinning / verification / quarantine trash columns on transfers
        // - backup_key_versions, destination_identities, recovery_drills tables
        let existing_cols: std::collections::HashSet<String> = {
            let mut stmt = conn.prepare("PRAGMA table_info(transfers)")?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            let mut set = std::collections::HashSet::new();
            for c in cols {
                set.insert(c?);
            }
            set
        };
        let v4_cols = [
            ("local_size", "INTEGER NOT NULL DEFAULT 0"),
            ("encrypted", "INTEGER NOT NULL DEFAULT 0"),
            ("encryption_key_ref", "TEXT"),
            ("encryption_key_version", "TEXT"),
            ("plaintext_sha256", "TEXT"),
            ("pinned", "INTEGER NOT NULL DEFAULT 0"),
            ("last_verified_at", "TEXT"),
            ("last_verify_status", "TEXT"),
            ("trash_path", "TEXT"),
            ("trashed_at", "TEXT"),
        ];
        for (col, ddl) in v4_cols {
            if !existing_cols.contains(col) {
                conn.execute(&format!("ALTER TABLE transfers ADD COLUMN {col} {ddl}"), [])?;
            }
        }
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS backup_key_versions (
                key_family      TEXT NOT NULL,
                version         INTEGER NOT NULL,
                secret_name     TEXT NOT NULL UNIQUE,
                secret_ref      TEXT NOT NULL,
                key_fingerprint TEXT NOT NULL,
                status          TEXT NOT NULL,
                created_at      TEXT NOT NULL,
                PRIMARY KEY (key_family, version)
            );
            CREATE INDEX IF NOT EXISTS idx_backup_key_versions_family
                ON backup_key_versions(key_family, version DESC);

            CREATE TABLE IF NOT EXISTS destination_identities (
                job_id        TEXT PRIMARY KEY,
                canonical_dir TEXT NOT NULL,
                volume_marker TEXT NOT NULL,
                device_id     TEXT,
                updated_at    TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS recovery_drills (
                id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id               TEXT NOT NULL,
                transfer_id          INTEGER NOT NULL,
                executed_at          TEXT NOT NULL,
                duration_ms          INTEGER NOT NULL DEFAULT 0,
                restored_bytes       INTEGER NOT NULL DEFAULT 0,
                file_integrity_ok    INTEGER NOT NULL DEFAULT 0,
                decrypt_ok           INTEGER,
                restore_ok           INTEGER NOT NULL DEFAULT 0,
                business_usability   TEXT NOT NULL DEFAULT 'unverified',
                isolated_output_path TEXT,
                summary              TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_recovery_drills_job
                ON recovery_drills(job_id, executed_at DESC, id DESC);
            "#,
        )?;
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_version', '4') ON CONFLICT(key) DO UPDATE SET value = '4'",
            [],
        )?;

        // Repeatable incremental migration v4 -> v5: local host-approved SSH private key bindings (B3)
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS ssh_key_bindings (
                key_path_norm      TEXT PRIMARY KEY,
                display_path       TEXT NOT NULL,
                purpose            TEXT NOT NULL,
                allowed_hosts_json TEXT NOT NULL,
                updated_at         TEXT NOT NULL
            );
            "#,
        )?;
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_version', '5') ON CONFLICT(key) DO UPDATE SET value = '5'",
            [],
        )?;

        // Repeatable incremental migration v5 -> v6: lightweight bounded server metric history
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS server_metric_samples (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id       TEXT NOT NULL,
                sampled_at      TEXT NOT NULL,
                cpu_pct         REAL NOT NULL DEFAULT 0,
                mem_pct         REAL NOT NULL DEFAULT 0,
                max_disk_pct    REAL NOT NULL DEFAULT 0,
                net_rx_bytes    INTEGER NOT NULL DEFAULT 0,
                net_tx_bytes    INTEGER NOT NULL DEFAULT 0,
                tcp_established INTEGER NOT NULL DEFAULT 0,
                tcp_syn_recv    INTEGER NOT NULL DEFAULT 0,
                ssh_failed_24h  INTEGER NOT NULL DEFAULT 0,
                alert_count     INTEGER NOT NULL DEFAULT 0,
                latency_ms      INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_srv_metrics_sid_id
                ON server_metric_samples(server_id, id DESC);
            "#,
        )?;
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_version', '6') ON CONFLICT(key) DO UPDATE SET value = '6'",
            [],
        )?;
        Ok(())
    }

    pub fn get_schema_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let val = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn set_schema_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Persist snapshot and initialization marker together, rolling both back if the
    /// accompanying TOML write fails. The caller holds the configuration write lock.
    pub(crate) fn update_security_baseline(
        &self,
        json: &str,
        save: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO schema_meta (key, value) VALUES
             ('approved_config_baseline_json', ?1), ('approved_config_baseline_initialized', '1')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json],
        )?;
        save()?;
        tx.commit()?;
        Ok(())
    }

    /// Persistent safety freeze ("暂停清理和运维写入") that survives daemon restarts.
    pub fn is_destructive_ops_paused(&self) -> bool {
        self.get_schema_meta("pause_destructive_ops")
            .ok()
            .flatten()
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }

    pub fn set_destructive_ops_paused(&self, paused: bool) -> Result<()> {
        self.set_schema_meta("pause_destructive_ops", if paused { "1" } else { "0" })
    }

    pub fn mark_stale_running_runs_interrupted(&self) -> Result<usize> {
        self.mark_stale_running_runs_interrupted_in(self.locks_dir.as_deref())
    }

    /// Marks stale `'running'` rows as `'interrupted'` on startup, skipping any job whose
    /// cross-process lock is still actively held by another live process.
    pub fn mark_stale_running_runs_interrupted_in(&self, locks_dir: Option<&Path>) -> Result<usize> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let running_rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, job_id FROM runs WHERE status = 'running'")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };

        let now = Utc::now().to_rfc3339();
        let mut count = 0usize;
        for (run_id, job_id) in running_rows {
            if let Some(dir) = locks_dir {
                if platform::is_job_locked(dir, &job_id) {
                    continue;
                }
            }
            count += tx.execute(
                "UPDATE runs SET status = 'interrupted', finished_at = ?1, error_message = COALESCE(error_message, 'process restarted before run completed') WHERE id = ?2 AND status = 'running'",
                params![now, run_id],
            )?;
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn start_run(&self, run_id: &str, job_id: &str, trigger: &str) -> Result<DateTime<Utc>> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        conn.execute(
            "INSERT INTO runs (id, job_id, trigger, status, started_at) VALUES (?1, ?2, ?3, 'running', ?4)",
            params![run_id, job_id, trigger, now_str],
        )?;
        Ok(now)
    }

    pub fn finish_run(&self, run_id: &str, job_id: &str, stats: &RunFinishStats) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = Utc::now().to_rfc3339();
        tx.execute(
            r#"
            UPDATE runs SET
                status = ?2,
                finished_at = ?3,
                duration_ms = ?4,
                files_scanned = ?5,
                files_downloaded = ?6,
                files_skipped = ?7,
                files_failed = ?8,
                bytes_downloaded = ?9,
                retention_deleted = ?10,
                retention_freed_bytes = ?11,
                error_message = ?12
            WHERE id = ?1
            "#,
            params![
                run_id,
                stats.status,
                now,
                stats.duration_ms,
                stats.files_scanned,
                stats.files_downloaded,
                stats.files_skipped,
                stats.files_failed,
                stats.bytes_downloaded,
                stats.retention_deleted,
                stats.retention_freed_bytes,
                stats.error_message,
            ],
        )?;

        let prev_failures: i64 = tx
            .query_row(
                "SELECT consecutive_failures FROM job_state WHERE job_id = ?1",
                params![job_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);

        let is_success = stats.status == "success";
        let new_failures = if is_success { 0 } else { prev_failures + 1 };

        tx.execute(
            r#"
            INSERT INTO job_state (job_id, last_run_id, last_run_at, last_success_at, last_status, consecutive_failures, updated_at)
            VALUES (?1, ?2, ?3, CASE WHEN ?4 THEN ?3 ELSE NULL END, ?5, ?6, ?3)
            ON CONFLICT(job_id) DO UPDATE SET
                last_run_id = excluded.last_run_id,
                last_run_at = excluded.last_run_at,
                last_success_at = CASE WHEN ?4 THEN excluded.last_run_at ELSE job_state.last_success_at END,
                last_status = excluded.last_status,
                consecutive_failures = excluded.consecutive_failures,
                updated_at = excluded.updated_at
            "#,
            params![job_id, run_id, now, is_success, stats.status, new_failures],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn update_next_run_at(&self, job_id: &str, next_run_at: Option<&str>) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            r#"
            INSERT INTO job_state (job_id, next_run_at, updated_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(job_id) DO UPDATE SET
                next_run_at = excluded.next_run_at,
                updated_at = excluded.updated_at
            "#,
            params![job_id, next_run_at, now],
        )?;
        Ok(())
    }

    pub fn get_job_state(&self, job_id: &str) -> Result<Option<JobStateRecord>> {
        let conn = self.conn.lock().unwrap();
        let rec = conn
            .query_row(
                "SELECT job_id, last_run_id, last_run_at, last_success_at, last_status, consecutive_failures, next_run_at, updated_at FROM job_state WHERE job_id = ?1",
                params![job_id],
                |r| {
                    Ok(JobStateRecord {
                        job_id: r.get(0)?,
                        last_run_id: r.get(1)?,
                        last_run_at: r.get(2)?,
                        last_success_at: r.get(3)?,
                        last_status: r.get(4)?,
                        consecutive_failures: r.get(5)?,
                        next_run_at: r.get(6)?,
                        updated_at: r.get(7)?,
                    })
                },
            )
            .optional()?;
        Ok(rec)
    }

    pub fn list_job_states(&self) -> Result<Vec<JobStateRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT job_id, last_run_id, last_run_at, last_success_at, last_status, consecutive_failures, next_run_at, updated_at FROM job_state ORDER BY job_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(JobStateRecord {
                job_id: r.get(0)?,
                last_run_id: r.get(1)?,
                last_run_at: r.get(2)?,
                last_success_at: r.get(3)?,
                last_status: r.get(4)?,
                consecutive_failures: r.get(5)?,
                next_run_at: r.get(6)?,
                updated_at: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn record_transfer(&self, t: &NewTransfer<'_>) -> Result<i64> {
        self.record_transfer_with_meta(
            t,
            &TransferExtraMeta {
                local_size: t.remote_size,
                ..Default::default()
            },
        )
    }

    pub fn record_transfer_with_meta(
        &self,
        t: &NewTransfer<'_>,
        extra: &TransferExtraMeta<'_>,
    ) -> Result<i64> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = Utc::now().to_rfc3339();
        // Atomically supersede earlier active rows pointing at the same local_path AND insert the
        // new record within one SQLite transaction so an insert failure never leaves old rows superseded.
        if t.status == "downloaded" && !t.local_path.is_empty() {
            tx.execute(
                "UPDATE transfers SET status = 'superseded', pruned_at = ?3 WHERE job_id = ?1 AND local_path = ?2 AND status = 'downloaded' AND pruned_at IS NULL",
                params![t.job_id, t.local_path, now],
            )?;
        }
        let effective_local_size = if extra.local_size > 0 {
            extra.local_size
        } else if !extra.encrypted {
            t.remote_size
        } else {
            0
        };
        tx.execute(
            r#"
            INSERT INTO transfers (
                run_id, job_id, remote_path, remote_size, remote_mtime,
                local_path, sha256, status, bytes_transferred, duration_ms,
                verified_remote_checksum, created_at, error_message, source_identity,
                local_size, encrypted, encryption_key_ref, encryption_key_version, plaintext_sha256
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
            "#,
            params![
                t.run_id,
                t.job_id,
                t.remote_path,
                t.remote_size as i64,
                t.remote_mtime,
                t.local_path,
                t.sha256,
                t.status,
                t.bytes_transferred as i64,
                t.duration_ms as i64,
                if t.verified_remote_checksum { 1 } else { 0 },
                now,
                t.error_message,
                t.source_identity,
                effective_local_size as i64,
                if extra.encrypted { 1 } else { 0 },
                extra.encryption_key_ref,
                extra.encryption_key_version,
                extra.plaintext_sha256,
            ],
        )?;
        let row_id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(row_id)
    }

    /// Returns all active (downloaded, non-pruned) transfer candidates for this exact remote file version,
    /// ordered newest first (`id DESC`), so shared dedup evaluation can verify source, layout, and checksum.
    pub fn list_synced_transfer_candidates(
        &self,
        job_id: &str,
        remote_path: &str,
        remote_size: u64,
        remote_mtime: i64,
    ) -> Result<Vec<TransferRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, run_id, job_id, remote_path, remote_size, remote_mtime,
                   local_path, sha256, status, bytes_transferred, duration_ms,
                   verified_remote_checksum, created_at, pruned_at, error_message, source_identity,
                   local_size, encrypted, encryption_key_ref, encryption_key_version, plaintext_sha256,
                   pinned, last_verified_at, last_verify_status, trash_path, trashed_at
            FROM transfers
            WHERE job_id = ?1
              AND remote_path = ?2
              AND remote_size = ?3
              AND remote_mtime = ?4
              AND status = 'downloaded'
              AND pruned_at IS NULL
            ORDER BY id DESC
            "#,
        )?;
        let rows = stmt.query_map(
            params![job_id, remote_path, remote_size as i64, remote_mtime],
            row_to_transfer,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Returns all active (non-pruned) successfully downloaded backups for a job, newest first.
    pub fn list_active_backups_for_job(&self, job_id: &str) -> Result<Vec<TransferRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, run_id, job_id, remote_path, remote_size, remote_mtime,
                   local_path, sha256, status, bytes_transferred, duration_ms,
                   verified_remote_checksum, created_at, pruned_at, error_message, source_identity,
                   local_size, encrypted, encryption_key_ref, encryption_key_version, plaintext_sha256,
                   pinned, last_verified_at, last_verify_status, trash_path, trashed_at
            FROM transfers
            WHERE job_id = ?1 AND status = 'downloaded' AND pruned_at IS NULL
            ORDER BY created_at DESC, id DESC
            "#,
        )?;
        let rows = stmt.query_map(params![job_id], row_to_transfer)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn mark_transfer_pruned(&self, transfer_id: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE transfers SET status = 'pruned', pruned_at = ?2 WHERE id = ?1",
            params![transfer_id, now],
        )?;
        Ok(())
    }

    pub fn record_retention_event(
        &self,
        run_id: Option<&str>,
        job_id: &str,
        local_path: &str,
        file_size: u64,
        reason: &str,
        dry_run: bool,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO retention_events (run_id, job_id, local_path, file_size, reason, dry_run, executed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                run_id,
                job_id,
                local_path,
                file_size as i64,
                reason,
                if dry_run { 1 } else { 0 },
                now,
            ],
        )?;
        Ok(())
    }

    pub fn list_runs(&self, job_id: Option<&str>, limit: usize) -> Result<Vec<RunRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Some(jid) = job_id {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, job_id, trigger, status, started_at, finished_at, duration_ms,
                       files_scanned, files_downloaded, files_skipped, files_failed,
                       bytes_downloaded, retention_deleted, retention_freed_bytes, error_message
                FROM runs WHERE job_id = ?1 ORDER BY started_at DESC LIMIT ?2
                "#,
            )?;
            let rows = stmt.query_map(params![jid, limit as i64], row_to_run)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, job_id, trigger, status, started_at, finished_at, duration_ms,
                       files_scanned, files_downloaded, files_skipped, files_failed,
                       bytes_downloaded, retention_deleted, retention_freed_bytes, error_message
                FROM runs ORDER BY started_at DESC LIMIT ?1
                "#,
            )?;
            let rows = stmt.query_map(params![limit as i64], row_to_run)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn list_transfers(
        &self,
        job_id: Option<&str>,
        run_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TransferRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Some(rid) = run_id {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, run_id, job_id, remote_path, remote_size, remote_mtime,
                       local_path, sha256, status, bytes_transferred, duration_ms,
                       verified_remote_checksum, created_at, pruned_at, error_message, source_identity,
                       local_size, encrypted, encryption_key_ref, encryption_key_version, plaintext_sha256,
                       pinned, last_verified_at, last_verify_status, trash_path, trashed_at
                FROM transfers WHERE run_id = ?1 ORDER BY id DESC LIMIT ?2
                "#,
            )?;
            let rows = stmt.query_map(params![rid, limit as i64], row_to_transfer)?;
            for r in rows {
                out.push(r?);
            }
        } else if let Some(jid) = job_id {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, run_id, job_id, remote_path, remote_size, remote_mtime,
                       local_path, sha256, status, bytes_transferred, duration_ms,
                       verified_remote_checksum, created_at, pruned_at, error_message, source_identity,
                       local_size, encrypted, encryption_key_ref, encryption_key_version, plaintext_sha256,
                       pinned, last_verified_at, last_verify_status, trash_path, trashed_at
                FROM transfers WHERE job_id = ?1 ORDER BY id DESC LIMIT ?2
                "#,
            )?;
            let rows = stmt.query_map(params![jid, limit as i64], row_to_transfer)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, run_id, job_id, remote_path, remote_size, remote_mtime,
                       local_path, sha256, status, bytes_transferred, duration_ms,
                       verified_remote_checksum, created_at, pruned_at, error_message, source_identity,
                       local_size, encrypted, encryption_key_ref, encryption_key_version, plaintext_sha256,
                       pinned, last_verified_at, last_verify_status, trash_path, trashed_at
                FROM transfers ORDER BY id DESC LIMIT ?1
                "#,
            )?;
            let rows = stmt.query_map(params![limit as i64], row_to_transfer)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn upsert_known_host(
        &self,
        host: &str,
        port: u16,
        key_type: &str,
        key_b64: &str,
        fingerprint: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            r#"
            INSERT INTO known_hosts (host, port, key_type, fingerprint_sha256, public_key_b64, first_seen_at, last_seen_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
            ON CONFLICT(host, port, key_type) DO UPDATE SET
                fingerprint_sha256 = excluded.fingerprint_sha256,
                public_key_b64 = excluded.public_key_b64,
                last_seen_at = excluded.last_seen_at
            "#,
            params![host, port as i64, key_type, fingerprint, key_b64, now],
        )?;
        Ok(())
    }

    pub fn touch_known_host(
        &self,
        host: &str,
        port: u16,
        key_type: &str,
        key_b64: &str,
        fingerprint: &str,
    ) -> Result<()> {
        self.upsert_known_host(host, port, key_type, key_b64, fingerprint)
    }

    pub fn get_known_hosts(&self, host: &str, port: u16) -> Result<Vec<KnownHostRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT host, port, key_type, fingerprint_sha256, public_key_b64, first_seen_at, last_seen_at FROM known_hosts WHERE host = ?1 AND port = ?2",
        )?;
        let rows = stmt.query_map(params![host, port as i64], |r| {
            Ok(KnownHostRecord {
                host: r.get(0)?,
                port: r.get::<_, i64>(1)? as u16,
                key_type: r.get(2)?,
                fingerprint_sha256: r.get(3)?,
                public_key_b64: r.get(4)?,
                first_seen_at: r.get(5)?,
                last_seen_at: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_known_hosts(&self) -> Result<Vec<KnownHostRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT host, port, key_type, fingerprint_sha256, public_key_b64, first_seen_at, last_seen_at FROM known_hosts ORDER BY host ASC, port ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(KnownHostRecord {
                host: r.get(0)?,
                port: r.get::<_, i64>(1)? as u16,
                key_type: r.get(2)?,
                fingerprint_sha256: r.get(3)?,
                public_key_b64: r.get(4)?,
                first_seen_at: r.get(5)?,
                last_seen_at: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_known_host(&self, host: &str, port: u16) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM known_hosts WHERE host = ?1 AND port = ?2",
            params![host, port as i64],
        )?;
        Ok(n)
    }

    pub fn get_overview_stats(&self) -> Result<OverviewStats> {
        let conn = self.conn.lock().unwrap();
        let since = (Utc::now() - chrono::Duration::hours(24)).to_rfc3339();

        let (total_runs_24h, success_runs_24h, failed_runs_24h, bytes_downloaded_24h): (
            i64,
            i64,
            i64,
            i64,
        ) = conn.query_row(
            r#"
            SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status IN ('failed', 'partial') THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(bytes_downloaded), 0)
            FROM runs WHERE started_at >= ?1
            "#,
            params![since],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;

        let (active_backups_count, active_backups_bytes): (i64, i64) = conn.query_row(
            r#"
            SELECT COUNT(*), COALESCE(SUM(CASE WHEN local_size > 0 THEN local_size ELSE remote_size END), 0)
            FROM transfers
            WHERE status = 'downloaded' AND pruned_at IS NULL
            "#,
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        let (total_pruned_files, total_pruned_bytes): (i64, i64) = conn.query_row(
            r#"
            SELECT COUNT(*), COALESCE(SUM(file_size), 0)
            FROM retention_events
            WHERE dry_run = 0
            "#,
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        Ok(OverviewStats {
            total_runs_24h,
            success_runs_24h,
            failed_runs_24h,
            bytes_downloaded_24h,
            active_backups_count,
            active_backups_bytes,
            total_pruned_files,
            total_pruned_bytes,
        })
    }

    /// Writes a redacted security audit record (actor, timestamp, target, action, result).
    /// Strips credentials, raw command payloads, tokens, and excessive detail automatically.
    pub fn record_audit(
        &self,
        actor: &str,
        auth_method: &str,
        action: &str,
        target: &str,
        result: &str,
        detail: Option<&str>,
    ) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        let safe_target = sanitize_audit_text(target, 160);
        let safe_detail = detail.map(|d| sanitize_audit_text(d, 300));
        conn.execute(
            "INSERT INTO audit_logs (timestamp, actor, auth_method, action, target, result, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![now, actor, auth_method, action, safe_target, result, safe_detail],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditLogRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, actor, auth_method, action, target, result, detail
             FROM audit_logs ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 500) as i64], |r| {
            Ok(AuditLogRecord {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                actor: r.get(2)?,
                auth_method: r.get(3)?,
                action: r.get(4)?,
                target: r.get(5)?,
                result: r.get(6)?,
                detail: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_secret_binding(
        &self,
        name: &str,
        purpose: &str,
        allowed_hosts: &[String],
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        let normalized: Vec<String> = allowed_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let json = serde_json::to_string(&normalized).unwrap_or_else(|_| "[]".into());
        conn.execute(
            "INSERT INTO secret_bindings (name, purpose, allowed_hosts_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET
               purpose = excluded.purpose,
               allowed_hosts_json = excluded.allowed_hosts_json,
               updated_at = excluded.updated_at",
            params![name, purpose, json, now],
        )?;
        Ok(())
    }

    pub fn get_secret_binding(&self, name: &str) -> Result<Option<SecretBindingRecord>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT name, purpose, allowed_hosts_json, updated_at FROM secret_bindings WHERE name = ?1",
                params![name],
                |r| {
                    let allowed_hosts = parse_binding_hosts(r, 2)?;
                    Ok(SecretBindingRecord {
                        name: r.get(0)?,
                        purpose: r.get(1)?,
                        allowed_hosts,
                        updated_at: r.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_secret_bindings(&self) -> Result<Vec<SecretBindingRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT name, purpose, allowed_hosts_json, updated_at FROM secret_bindings ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let allowed_hosts = parse_binding_hosts(r, 2)?;
            Ok(SecretBindingRecord {
                name: r.get(0)?,
                purpose: r.get(1)?,
                allowed_hosts,
                updated_at: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_secret_binding(&self, name: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM secret_bindings WHERE name = ?1", params![name])?;
        Ok(())
    }

    pub fn upsert_ssh_key_binding(
        &self,
        key_path_norm: &str,
        display_path: &str,
        purpose: &str,
        allowed_hosts: &[String],
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        let normalized: Vec<String> = allowed_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let json = serde_json::to_string(&normalized).unwrap_or_else(|_| "[]".into());
        conn.execute(
            "INSERT INTO ssh_key_bindings (key_path_norm, display_path, purpose, allowed_hosts_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(key_path_norm) DO UPDATE SET
               display_path = excluded.display_path,
               purpose = excluded.purpose,
               allowed_hosts_json = excluded.allowed_hosts_json,
               updated_at = excluded.updated_at",
            params![key_path_norm, display_path, purpose, json, now],
        )?;
        Ok(())
    }

    pub fn get_ssh_key_binding(&self, key_path_norm: &str) -> Result<Option<SshKeyBindingRecord>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT key_path_norm, display_path, purpose, allowed_hosts_json, updated_at FROM ssh_key_bindings WHERE key_path_norm = ?1",
                params![key_path_norm],
                |r| {
                    let allowed_hosts = parse_binding_hosts(r, 3)?;
                    Ok(SshKeyBindingRecord {
                        key_path_norm: r.get(0)?,
                        display_path: r.get(1)?,
                        purpose: r.get(2)?,
                        allowed_hosts,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_ssh_key_bindings(&self) -> Result<Vec<SshKeyBindingRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT key_path_norm, display_path, purpose, allowed_hosts_json, updated_at FROM ssh_key_bindings WHERE purpose != 'revoked' ORDER BY display_path ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let allowed_hosts = parse_binding_hosts(r, 3)?;
            Ok(SshKeyBindingRecord {
                key_path_norm: r.get(0)?,
                display_path: r.get(1)?,
                purpose: r.get(2)?,
                allowed_hosts,
                updated_at: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// An explicit revocation must survive restarts, even for a legacy configuration
    /// that previously used this key without an explicit binding.
    pub fn revoke_ssh_key_binding(&self, key_path_norm: &str) -> Result<()> {
        self.upsert_ssh_key_binding(key_path_norm, key_path_norm, "revoked", &[])
    }

    pub fn get_transfer_by_id(&self, transfer_id: i64) -> Result<Option<TransferRecord>> {
        let conn = self.conn.lock().unwrap();
        let rec = conn
            .query_row(
                r#"
                SELECT id, run_id, job_id, remote_path, remote_size, remote_mtime,
                       local_path, sha256, status, bytes_transferred, duration_ms,
                       verified_remote_checksum, created_at, pruned_at, error_message, source_identity,
                       local_size, encrypted, encryption_key_ref, encryption_key_version, plaintext_sha256,
                       pinned, last_verified_at, last_verify_status, trash_path, trashed_at
                FROM transfers WHERE id = ?1
                "#,
                params![transfer_id],
                row_to_transfer,
            )
            .optional()?;
        Ok(rec)
    }

    pub fn set_transfer_pinned(&self, transfer_id: i64, pinned: bool) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE transfers SET pinned = ?2 WHERE id = ?1 AND status = 'downloaded' AND pruned_at IS NULL",
            params![transfer_id, if pinned { 1 } else { 0 }],
        )?;
        Ok(n > 0)
    }

    pub fn update_transfer_verification(&self, transfer_id: i64, status: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE transfers SET last_verified_at = ?2, last_verify_status = ?3 WHERE id = ?1",
            params![transfer_id, now, status],
        )?;
        Ok(())
    }

    pub fn mark_transfer_trashed(&self, transfer_id: i64, trash_path: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE transfers SET status = 'trashed', trash_path = ?2, trashed_at = ?3 WHERE id = ?1",
            params![transfer_id, trash_path, now],
        )?;
        Ok(())
    }

    pub fn restore_trashed_transfer(&self, transfer_id: i64, restored_local_path: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE transfers SET status = 'downloaded', local_path = ?2, trash_path = NULL, trashed_at = NULL, pruned_at = NULL WHERE id = ?1 AND status = 'trashed'",
            params![transfer_id, restored_local_path],
        )?;
        Ok(n > 0)
    }

    pub fn list_trashed_backups_for_job(&self, job_id: &str) -> Result<Vec<TransferRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, run_id, job_id, remote_path, remote_size, remote_mtime,
                   local_path, sha256, status, bytes_transferred, duration_ms,
                   verified_remote_checksum, created_at, pruned_at, error_message, source_identity,
                   local_size, encrypted, encryption_key_ref, encryption_key_version, plaintext_sha256,
                   pinned, last_verified_at, last_verify_status, trash_path, trashed_at
            FROM transfers
            WHERE job_id = ?1 AND status = 'trashed'
            ORDER BY trashed_at ASC, id ASC
            "#,
        )?;
        let rows = stmt.query_map(params![job_id], row_to_transfer)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ---- Backup Encryption Key Versions (A2) ----

    pub fn next_backup_key_version(&self, key_family: &str) -> Result<u32> {
        let conn = self.conn.lock().unwrap();
        let max_v: Option<i64> = conn
            .query_row(
                "SELECT MAX(version) FROM backup_key_versions WHERE key_family = ?1",
                params![key_family],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok((max_v.unwrap_or(0) as u32).saturating_add(1))
    }

    pub fn record_backup_key_version(
        &self,
        key_family: &str,
        version: u32,
        secret_name: &str,
        secret_ref: &str,
        key_fingerprint: &str,
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "UPDATE backup_key_versions SET status = 'retired' WHERE key_family = ?1 AND status = 'active'",
            params![key_family],
        )?;
        tx.execute(
            "INSERT INTO backup_key_versions (key_family, version, secret_name, secret_ref, key_fingerprint, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6)",
            params![key_family, version as i64, secret_name, secret_ref, key_fingerprint, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_backup_key_versions(
        &self,
        key_family: Option<&str>,
    ) -> Result<Vec<BackupKeyVersionRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Some(fam) = key_family {
            let mut stmt = conn.prepare(
                "SELECT key_family, version, secret_name, secret_ref, key_fingerprint, status, created_at
                 FROM backup_key_versions WHERE key_family = ?1 ORDER BY version DESC",
            )?;
            let rows = stmt.query_map(params![fam], row_to_key_ver)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT key_family, version, secret_name, secret_ref, key_fingerprint, status, created_at
                 FROM backup_key_versions ORDER BY key_family ASC, version DESC",
            )?;
            let rows = stmt.query_map([], row_to_key_ver)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn is_backup_key_secret_name(&self, name: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let cnt: i64 = conn.query_row(
            "SELECT COUNT(*) FROM backup_key_versions WHERE secret_name = ?1 OR key_family = ?1",
            params![name],
            |r| r.get(0),
        )?;
        if cnt > 0 {
            return Ok(true);
        }
        let purpose: Option<String> = conn
            .query_row(
                "SELECT purpose FROM secret_bindings WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()?;
        Ok(purpose
            .as_deref()
            .map(|p| p.eq_ignore_ascii_case("backup_encryption"))
            .unwrap_or(false))
    }

    /// Returns how many active or trashed encrypted backups reference this key name/ref/fingerprint,
    /// OR have unknown key provenance (`encrypted = 1 AND encryption_key_version IS NULL`).
    pub fn count_protected_transfers_for_key(&self, secret_name: &str) -> Result<(usize, usize)> {
        let conn = self.conn.lock().unwrap();
        let ver_fp: Option<String> = conn
            .query_row(
                "SELECT key_fingerprint FROM backup_key_versions WHERE secret_name = ?1",
                params![secret_name],
                |r| r.get(0),
            )
            .optional()?;
        let vault_ref = format!("vault:{secret_name}");
        let keyring_ref = format!("keyring:{secret_name}");
        let direct_cnt: i64 = conn.query_row(
            r#"
            SELECT COUNT(*) FROM transfers
            WHERE status IN ('downloaded', 'trashed') AND pruned_at IS NULL AND encrypted = 1
              AND (encryption_key_ref IN (?1, ?2, ?3) OR (?4 IS NOT NULL AND encryption_key_version = ?4))
            "#,
            params![secret_name, vault_ref, keyring_ref, ver_fp],
            |r| r.get(0),
        )?;
        let unknown_cnt: i64 = conn.query_row(
            r#"
            SELECT COUNT(*) FROM transfers
            WHERE status IN ('downloaded', 'trashed') AND pruned_at IS NULL AND encrypted = 1
              AND (encryption_key_version IS NULL OR encryption_key_version = '')
              AND (encryption_key_ref IS NULL OR encryption_key_ref = '')
            "#,
            [],
            |r| r.get(0),
        )?;
        Ok((direct_cnt.max(0) as usize, unknown_cnt.max(0) as usize))
    }

    // ---- Destination Volume Identity Guard (A3) ----

    pub fn get_destination_identity(
        &self,
        job_id: &str,
    ) -> Result<Option<DestinationIdentityRecord>> {
        let conn = self.conn.lock().unwrap();
        let rec = conn
            .query_row(
                "SELECT job_id, canonical_dir, volume_marker, device_id, updated_at FROM destination_identities WHERE job_id = ?1",
                params![job_id],
                |r| {
                    Ok(DestinationIdentityRecord {
                        job_id: r.get(0)?,
                        canonical_dir: r.get(1)?,
                        volume_marker: r.get(2)?,
                        device_id: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(rec)
    }

    pub fn upsert_destination_identity(
        &self,
        job_id: &str,
        canonical_dir: &str,
        volume_marker: &str,
        device_id: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO destination_identities (job_id, canonical_dir, volume_marker, device_id, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(job_id) DO UPDATE SET
               canonical_dir = excluded.canonical_dir,
               volume_marker = excluded.volume_marker,
               device_id = excluded.device_id,
               updated_at = excluded.updated_at",
            params![job_id, canonical_dir, volume_marker, device_id, now],
        )?;
        Ok(())
    }

    // ---- Recovery Drills (B3) ----

    #[allow(clippy::too_many_arguments)]
    pub fn record_recovery_drill(
        &self,
        job_id: &str,
        transfer_id: i64,
        duration_ms: u64,
        restored_bytes: u64,
        file_integrity_ok: bool,
        decrypt_ok: Option<bool>,
        restore_ok: bool,
        isolated_output_path: Option<&str>,
        summary: &str,
    ) -> Result<RecoveryDrillRecord> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        let decrypt_int = decrypt_ok.map(|b| if b { 1i64 } else { 0i64 });
        let safe_summary = sanitize_audit_text(summary, 280);
        conn.execute(
            r#"
            INSERT INTO recovery_drills (
                job_id, transfer_id, executed_at, duration_ms, restored_bytes,
                file_integrity_ok, decrypt_ok, restore_ok, business_usability,
                isolated_output_path, summary
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'unverified', ?9, ?10)
            "#,
            params![
                job_id,
                transfer_id,
                now,
                duration_ms as i64,
                restored_bytes as i64,
                if file_integrity_ok { 1 } else { 0 },
                decrypt_int,
                if restore_ok { 1 } else { 0 },
                isolated_output_path,
                safe_summary,
            ],
        )?;
        let id = conn.last_insert_rowid();
        Ok(RecoveryDrillRecord {
            id,
            job_id: job_id.to_string(),
            transfer_id,
            executed_at: now,
            duration_ms: duration_ms as i64,
            restored_bytes: restored_bytes as i64,
            file_integrity_ok,
            decrypt_ok,
            restore_ok,
            business_usability: "unverified".to_string(),
            isolated_output_path: isolated_output_path.map(str::to_string),
            summary: safe_summary,
        })
    }

    pub fn list_recovery_drills(
        &self,
        job_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RecoveryDrillRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Some(jid) = job_id {
            let mut stmt = conn.prepare(
                "SELECT id, job_id, transfer_id, executed_at, duration_ms, restored_bytes,
                        file_integrity_ok, decrypt_ok, restore_ok, business_usability,
                        isolated_output_path, summary
                 FROM recovery_drills WHERE job_id = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![jid, limit.clamp(1, 200) as i64], row_to_drill)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, job_id, transfer_id, executed_at, duration_ms, restored_bytes,
                        file_integrity_ok, decrypt_ok, restore_ok, business_usability,
                        isolated_output_path, summary
                 FROM recovery_drills ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit.clamp(1, 200) as i64], row_to_drill)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    /// Persists a lightweight numeric server telemetry sample and keeps per-server history
    /// strictly bounded (<= 480 samples and <= 7 days) so SQLite stays tiny.
    #[allow(clippy::too_many_arguments)]
    pub fn record_server_metric_sample(
        &self,
        server_id: &str,
        cpu_pct: f64,
        mem_pct: f64,
        max_disk_pct: f64,
        net_rx_bytes: u64,
        net_tx_bytes: u64,
        tcp_established: u32,
        tcp_syn_recv: u32,
        ssh_failed_24h: u32,
        alert_count: usize,
        latency_ms: u64,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now();
        let now_iso = now.to_rfc3339();
        let cutoff_iso = (now - chrono::Duration::days(7)).to_rfc3339();
        conn.execute(
            r#"
            INSERT INTO server_metric_samples (
                server_id, sampled_at, cpu_pct, mem_pct, max_disk_pct,
                net_rx_bytes, net_tx_bytes, tcp_established, tcp_syn_recv,
                ssh_failed_24h, alert_count, latency_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
            params![
                server_id,
                now_iso,
                cpu_pct,
                mem_pct,
                max_disk_pct,
                net_rx_bytes.min(i64::MAX as u64) as i64,
                net_tx_bytes.min(i64::MAX as u64) as i64,
                tcp_established as i64,
                tcp_syn_recv as i64,
                ssh_failed_24h as i64,
                alert_count as i64,
                latency_ms.min(i64::MAX as u64) as i64,
            ],
        )?;
        conn.execute(
            "DELETE FROM server_metric_samples
             WHERE server_id = ?1
               AND (sampled_at < ?2 OR id NOT IN (
                   SELECT id FROM server_metric_samples WHERE server_id = ?1 ORDER BY id DESC LIMIT 480
               ))",
            params![server_id, cutoff_iso],
        )?;
        Ok(())
    }

    /// Returns recent metric samples for a server in chronological order (oldest -> newest).
    pub fn list_server_metric_samples(
        &self,
        server_id: &str,
        limit: usize,
    ) -> Result<Vec<ServerMetricSample>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, server_id, sampled_at, cpu_pct, mem_pct, max_disk_pct,
                    net_rx_bytes, net_tx_bytes, tcp_established, tcp_syn_recv,
                    ssh_failed_24h, alert_count, latency_ms
             FROM server_metric_samples
             WHERE server_id = ?1
             ORDER BY id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![server_id, limit.clamp(1, 200) as i64], |r| {
            Ok(ServerMetricSample {
                id: r.get(0)?,
                server_id: r.get(1)?,
                sampled_at: r.get(2)?,
                cpu_pct: r.get(3)?,
                mem_pct: r.get(4)?,
                max_disk_pct: r.get(5)?,
                net_rx_bytes: r.get(6)?,
                net_tx_bytes: r.get(7)?,
                tcp_established: r.get(8)?,
                tcp_syn_recv: r.get(9)?,
                ssh_failed_24h: r.get(10)?,
                alert_count: r.get(11)?,
                latency_ms: r.get(12)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out.reverse();
        Ok(out)
    }

    pub fn delete_server_metric_samples(&self, server_id: &str) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM server_metric_samples WHERE server_id = ?1",
            params![server_id],
        )?;
        Ok(n)
    }
}

/// Redacts passwords, tokens, PEM headers, and truncates audit text so secrets/commands/DB rows
/// never enter audit logs or notifications.
pub fn sanitize_audit_text(raw: &str, max_chars: usize) -> String {
    let mut cleaned = crate::security::exec_guard::redact_exec_output(raw);
    for marker in ["Bearer ", "bearer ", "token=", "secret=", "BEGIN OPENSSH PRIVATE KEY", "BEGIN RSA PRIVATE KEY"] {
        if let Some(idx) = cleaned.find(marker) {
            cleaned.truncate(idx);
            cleaned.push_str("[REDACTED]");
            break;
        }
    }
    let single: String = cleaned
        .replace(['\r', '\n', '\t'], " ")
        .trim()
        .to_string();
    if single.chars().count() <= max_chars {
        single
    } else {
        let mut out: String = single.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

fn row_to_run(r: &rusqlite::Row<'_>) -> rusqlite::Result<RunRecord> {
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

fn row_to_transfer(r: &rusqlite::Row<'_>) -> rusqlite::Result<TransferRecord> {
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

fn row_to_key_ver(r: &rusqlite::Row<'_>) -> rusqlite::Result<BackupKeyVersionRecord> {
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

fn row_to_drill(r: &rusqlite::Row<'_>) -> rusqlite::Result<RecoveryDrillRecord> {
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
        assert_eq!(stored_count, 480, "per-server SQLite table must cap at 480 rows");

        let a_rows = db.list_server_metric_samples("srv-a", 500).unwrap();
        assert_eq!(a_rows.len(), 200, "list query must clamp response to 200 rows");
        assert!((a_rows.last().unwrap().cpu_pct - 89.0).abs() < 0.001);
        assert_eq!(a_rows.last().unwrap().net_rx_bytes, 10_000 + 489 * 1024);

        let a_tail = db.list_server_metric_samples("srv-a", 10).unwrap();
        assert_eq!(a_tail.len(), 10);
        assert!(a_tail.first().unwrap().net_rx_bytes < a_tail.last().unwrap().net_rx_bytes);

        let b_rows = db.list_server_metric_samples("srv-b", 50).unwrap();
        assert_eq!(b_rows.len(), 2);

        db.delete_server_metric_samples("srv-a").unwrap();
        assert!(db.list_server_metric_samples("srv-a", 50).unwrap().is_empty());
        assert_eq!(db.list_server_metric_samples("srv-b", 50).unwrap().len(), 2);
    }
}
