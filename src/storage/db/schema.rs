//! SQLite schema DDL, incremental migrations, schema_meta, and baseline updates.
//!
//! # Schema Evolution Contract (Additive-Only, Strictly Non-Breaking)
//!
//! Every future feature MUST preserve 100% backward compatibility with all existing
//! SQLite databases on disk:
//! 1. **Never modify, rename, drop, or tighten constraints** on any existing table,
//!    column, primary key, or index created in earlier schema versions (v1..vN).
//! 2. **Prefer independent additive tables** (via `CREATE TABLE IF NOT EXISTS`) or
//!    extension key-value storage (`user_preferences` / `schema_meta`) for new features.
//! 3. If extending an existing table is unavoidable, **only append nullable columns or
//!    columns with an explicit `DEFAULT`**, guarded by an idempotent `PRAGMA table_info`
//!    check so re-running `init_schema()` is always safe and lossless.
//! 4. Every schema bump must keep the legacy-upgrade immutability regression tests in
//!    `storage::db` green without altering previously frozen table snapshots.

use super::*;

impl Database {
    pub(super) fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock_unpoisoned();
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 10000;
            PRAGMA cache_size = -16000;
            PRAGMA journal_size_limit = 67108864;
            PRAGMA temp_store = MEMORY;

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
        let existing_version: u32 = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(1);
        const CURRENT_SCHEMA_VERSION: u32 = 7;
        if existing_version > CURRENT_SCHEMA_VERSION {
            return Err(crate::error::MavltBackupError::Config(format!(
                "数据库 schema 版本（v{existing_version}）高于当前程序支持版本（v{CURRENT_SCHEMA_VERSION}），请升级 MarkBackup 后再启动"
            )));
        }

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
            -- Restrict the supersede lookup to the matching local path, even for
            -- jobs with years of active backups. Keep inactive history out of both indexes.
            CREATE INDEX IF NOT EXISTS idx_transfers_active_path
                ON transfers(job_id, local_path)
                WHERE status = 'downloaded' AND pruned_at IS NULL;
            CREATE INDEX IF NOT EXISTS idx_transfers_active_summary
                ON transfers(job_id, local_size, remote_size, encrypted)
                WHERE status = 'downloaded' AND pruned_at IS NULL;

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

        // Repeatable incremental migration v4 -> v5: local host-approved SSH private key bindings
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

        // Repeatable incremental migration v6 -> v7 (strictly additive — zero modifications to v1..v6 tables):
        // - `user_preferences`: unified SQLite persistence for local console preferences, pins, and snippets
        // - `local_config_backups`: ledger of scheduled & manual local config/DB snapshot archives
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS user_preferences (
                key        TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_config_backups (
                id             TEXT PRIMARY KEY,
                trigger        TEXT NOT NULL,
                status         TEXT NOT NULL,
                archive_path   TEXT NOT NULL,
                archive_size   INTEGER NOT NULL DEFAULT 0,
                sha256         TEXT,
                included_items TEXT NOT NULL DEFAULT '[]',
                schema_version TEXT,
                app_version    TEXT,
                created_at     TEXT NOT NULL,
                pruned_at      TEXT,
                error_message  TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_local_cfg_backups_created
                ON local_config_backups(created_at DESC, id DESC);
            -- Additive covering/partial indexes accelerating notification history & overview freed-space stats
            CREATE INDEX IF NOT EXISTS idx_audit_logs_notify_id
                ON audit_logs(id DESC)
                WHERE action LIKE 'notify.%';
            CREATE INDEX IF NOT EXISTS idx_retention_events_real
                ON retention_events(file_size)
                WHERE dry_run = 0;
            "#,
        )?;
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_version', '7') ON CONFLICT(key) DO UPDATE SET value = '7'",
            [],
        )?;
        Ok(())
    }

    pub fn get_schema_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock_unpoisoned();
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
        let conn = self.conn.lock_unpoisoned();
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
        let mut conn = self.conn.lock_unpoisoned();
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
}
