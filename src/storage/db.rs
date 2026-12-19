use crate::error::Result;
use crate::platform;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;

pub struct Database {
    conn: Mutex<Connection>,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionEventRecord {
    pub id: i64,
    pub run_id: Option<String>,
    pub job_id: String,
    pub local_path: String,
    pub file_size: i64,
    pub reason: String,
    pub dry_run: bool,
    pub executed_at: String,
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
        let db = Self {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        Ok(db)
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
        Ok(())
    }

    pub fn mark_stale_running_runs_interrupted(&self) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        let count = conn.execute(
            "UPDATE runs SET status = 'interrupted', finished_at = ?1, error_message = COALESCE(error_message, 'process restarted before run completed') WHERE status = 'running'",
            params![now],
        )?;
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
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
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

        let prev_failures: i64 = conn
            .query_row(
                "SELECT consecutive_failures FROM job_state WHERE job_id = ?1",
                params![job_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);

        let is_success = stats.status == "success";
        let new_failures = if is_success { 0 } else { prev_failures + 1 };

        conn.execute(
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
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        // When a newly downloaded backup overwrites an existing local path (e.g. organize_by_date = false),
        // supersede earlier active rows pointing at the same file so retention never deletes the new copy
        // and active backup counts/verify checks stay accurate.
        if t.status == "downloaded" && !t.local_path.is_empty() {
            conn.execute(
                "UPDATE transfers SET status = 'superseded', pruned_at = ?3 WHERE job_id = ?1 AND local_path = ?2 AND status = 'downloaded' AND pruned_at IS NULL",
                params![t.job_id, t.local_path, now],
            )?;
        }
        conn.execute(
            r#"
            INSERT INTO transfers (
                run_id, job_id, remote_path, remote_size, remote_mtime,
                local_path, sha256, status, bytes_transferred, duration_ms,
                verified_remote_checksum, created_at, error_message
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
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
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Checks whether this exact remote file (path + size + mtime) was already downloaded and not pruned.
    pub fn find_synced_transfer(
        &self,
        job_id: &str,
        remote_path: &str,
        remote_size: u64,
        remote_mtime: i64,
    ) -> Result<Option<TransferRecord>> {
        let conn = self.conn.lock().unwrap();
        let rec = conn
            .query_row(
                r#"
                SELECT id, run_id, job_id, remote_path, remote_size, remote_mtime,
                       local_path, sha256, status, bytes_transferred, duration_ms,
                       verified_remote_checksum, created_at, pruned_at, error_message
                FROM transfers
                WHERE job_id = ?1
                  AND remote_path = ?2
                  AND remote_size = ?3
                  AND remote_mtime = ?4
                  AND status = 'downloaded'
                  AND pruned_at IS NULL
                ORDER BY id DESC
                LIMIT 1
                "#,
                params![job_id, remote_path, remote_size as i64, remote_mtime],
                row_to_transfer,
            )
            .optional()?;
        Ok(rec)
    }

    /// Returns all active (non-pruned) successfully downloaded backups for a job, newest first.
    pub fn list_active_backups_for_job(&self, job_id: &str) -> Result<Vec<TransferRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, run_id, job_id, remote_path, remote_size, remote_mtime,
                   local_path, sha256, status, bytes_transferred, duration_ms,
                   verified_remote_checksum, created_at, pruned_at, error_message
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
                       verified_remote_checksum, created_at, pruned_at, error_message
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
                       verified_remote_checksum, created_at, pruned_at, error_message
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
                       verified_remote_checksum, created_at, pruned_at, error_message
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
            SELECT COUNT(*), COALESCE(SUM(remote_size), 0)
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
    })
}
