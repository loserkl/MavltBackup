//! Transfer ledger records, dedup lookups, quarantine trash, retention events, and drills.

use super::*;

#[derive(Default)]
pub(crate) struct BackupCheckup {
    pub count: usize,
    pub plaintext: usize,
    pub last_verified_at: Option<String>,
    pub latest_sizes: Option<(i64, i64)>,
}

#[derive(Serialize)]
pub(crate) struct PlaintextBackup {
    pub transfer_id: i64,
    pub local_path: String,
    pub size: i64,
    pub created_at: String,
    pub exists: bool,
}

impl Database {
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
        let mut conn = self.conn.lock_unpoisoned();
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
        let conn = self.conn.lock_unpoisoned();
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
        self.active_backups(job_id, -1)
    }

    pub(crate) fn latest_active_backup(&self, job_id: &str) -> Result<Option<TransferRecord>> {
        Ok(self.active_backups(job_id, 1)?.pop())
    }

    fn active_backups(&self, job_id: &str, limit: i64) -> Result<Vec<TransferRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, run_id, job_id, remote_path, remote_size, remote_mtime,
                   local_path, sha256, status, bytes_transferred, duration_ms,
                   verified_remote_checksum, created_at, pruned_at, error_message, source_identity,
                   local_size, encrypted, encryption_key_ref, encryption_key_version, plaintext_sha256,
                   pinned, last_verified_at, last_verify_status, trash_path, trashed_at
            FROM transfers
            WHERE job_id = ?1 AND status = 'downloaded' AND pruned_at IS NULL
            ORDER BY created_at DESC, id DESC LIMIT ?2
            "#,
        )?;
        let rows = stmt.query_map(params![job_id, limit], row_to_transfer)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Keep one snapshot of all active counts, the last verification (which can
    /// belong to an older file) and the two sizes used by the anomaly detector.
    pub(crate) fn backup_checkup(&self, job_id: &str) -> Result<BackupCheckup> {
        let conn = self.conn.lock_unpoisoned();
        let mut stmt = conn.prepare_cached(
            "WITH recent AS (
                SELECT created_at, id, CASE WHEN local_size > 0 THEN local_size ELSE remote_size END AS size
                FROM transfers WHERE job_id = ?1 AND status = 'downloaded' AND pruned_at IS NULL
                ORDER BY created_at DESC, id DESC LIMIT 2
             )
             SELECT COUNT(*), COUNT(*) FILTER (WHERE encrypted = 0), MAX(last_verified_at),
                    (SELECT size FROM recent ORDER BY created_at DESC, id DESC LIMIT 1),
                    (SELECT size FROM recent ORDER BY created_at DESC, id DESC LIMIT 1 OFFSET 1)
             FROM transfers WHERE job_id = ?1 AND status = 'downloaded' AND pruned_at IS NULL"
        )?;
        let summary = stmt.query_row([job_id], |r| {
            Ok(BackupCheckup {
                count: r.get::<_, i64>(0)? as usize,
                plaintext: r.get::<_, i64>(1)? as usize,
                last_verified_at: r.get(2)?,
                latest_sizes: r.get::<_, Option<i64>>(3)?.zip(r.get(4)?),
            })
        })?;
        Ok(summary)
    }

    pub(crate) fn plaintext_backups(&self, job_id: &str) -> Result<Vec<PlaintextBackup>> {
        let mut items = {
            let conn = self.conn.lock_unpoisoned();
            let mut stmt = conn.prepare(
                "SELECT id, local_path, CASE WHEN local_size > 0 THEN local_size ELSE remote_size END, created_at
                 FROM transfers WHERE job_id = ?1 AND status = 'downloaded' AND pruned_at IS NULL AND encrypted = 0
                 ORDER BY created_at DESC, id DESC"
            )?;
            let rows = stmt.query_map([job_id], |r| {
                Ok(PlaintextBackup {
                    transfer_id: r.get(0)?,
                    local_path: r.get(1)?,
                    size: r.get(2)?,
                    created_at: r.get(3)?,
                    exists: false,
                })
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        // Filesystem probes can block on external drives. Never hold the ledger mutex here.
        for item in &mut items {
            item.exists = Path::new(&item.local_path).exists();
        }
        Ok(items)
    }

    pub fn mark_transfer_pruned(&self, transfer_id: i64) -> Result<()> {
        let conn = self.conn.lock_unpoisoned();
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
        let conn = self.conn.lock_unpoisoned();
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

    pub fn list_transfers(
        &self,
        job_id: Option<&str>,
        run_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TransferRecord>> {
        let conn = self.conn.lock_unpoisoned();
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

    pub fn get_transfer_by_id(&self, transfer_id: i64) -> Result<Option<TransferRecord>> {
        let conn = self.conn.lock_unpoisoned();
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
        let conn = self.conn.lock_unpoisoned();
        let n = conn.execute(
            "UPDATE transfers SET pinned = ?2 WHERE id = ?1 AND status = 'downloaded' AND pruned_at IS NULL",
            params![transfer_id, if pinned { 1 } else { 0 }],
        )?;
        Ok(n > 0)
    }

    pub fn update_transfer_verification(&self, transfer_id: i64, status: &str) -> Result<()> {
        let conn = self.conn.lock_unpoisoned();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE transfers SET last_verified_at = ?2, last_verify_status = ?3 WHERE id = ?1",
            params![transfer_id, now, status],
        )?;
        Ok(())
    }

    pub fn mark_transfer_trashed(&self, transfer_id: i64, trash_path: &str) -> Result<()> {
        let conn = self.conn.lock_unpoisoned();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE transfers SET status = 'trashed', trash_path = ?2, trashed_at = ?3 WHERE id = ?1",
            params![transfer_id, trash_path, now],
        )?;
        Ok(())
    }

    pub fn restore_trashed_transfer(
        &self,
        transfer_id: i64,
        restored_local_path: &str,
    ) -> Result<bool> {
        let conn = self.conn.lock_unpoisoned();
        let n = conn.execute(
            "UPDATE transfers SET status = 'downloaded', local_path = ?2, trash_path = NULL, trashed_at = NULL, pruned_at = NULL WHERE id = ?1 AND status = 'trashed'",
            params![transfer_id, restored_local_path],
        )?;
        Ok(n > 0)
    }

    pub fn list_trashed_backups_for_job(&self, job_id: &str) -> Result<Vec<TransferRecord>> {
        let conn = self.conn.lock_unpoisoned();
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

    // ---- Backup Encryption Key Versions ----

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
        let conn = self.conn.lock_unpoisoned();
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
        let conn = self.conn.lock_unpoisoned();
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

    /// Aggregates active (non-pruned downloaded) backup counts, bytes, and legacy plaintext counts
    /// for all jobs in a single SQL query (eliminating N+1 queries in `/api/jobs`).
    pub fn summarize_active_backups_by_job(
        &self,
    ) -> Result<std::collections::HashMap<String, JobActiveBackupSummary>> {
        let conn = self.conn.lock_unpoisoned();
        let mut stmt = conn.prepare(
            r#"
            SELECT job_id,
                   COUNT(*),
                   COALESCE(SUM(CASE WHEN local_size > 0 THEN local_size ELSE remote_size END), 0),
                   COALESCE(SUM(CASE WHEN encrypted = 0 THEN 1 ELSE 0 END), 0)
            FROM transfers
            WHERE status = 'downloaded' AND pruned_at IS NULL
            GROUP BY job_id
            "#,
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                JobActiveBackupSummary {
                    active_backups: r.get::<_, i64>(1)?.max(0) as usize,
                    active_bytes: r.get::<_, i64>(2)?.max(0),
                    legacy_plaintext_count: r.get::<_, i64>(3)?.max(0) as usize,
                },
            ))
        })?;
        let mut map = std::collections::HashMap::new();
        for row in rows {
            let (jid, sum) = row?;
            map.insert(jid, sum);
        }
        Ok(map)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list_transfers_paged(
        &self,
        job_id: Option<&str>,
        run_id: Option<&str>,
        status: Option<&str>,
        since: Option<&str>,
        until: Option<&str>,
        search: Option<&str>,
        encrypted_only: bool,
        limit: usize,
        offset: usize,
    ) -> Result<PagedTransfersResult> {
        let conn = self.conn.lock_unpoisoned();
        let mut clauses: Vec<String> = Vec::new();
        let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(jid) = job_id.filter(|s| !s.is_empty()) {
            bind_vals.push(jid.to_string().into());
            clauses.push(format!("job_id = ?{}", bind_vals.len()));
        }
        if let Some(rid) = run_id.filter(|s| !s.is_empty()) {
            bind_vals.push(rid.to_string().into());
            clauses.push(format!("run_id = ?{}", bind_vals.len()));
        }
        if let Some(st) = status.filter(|s| !s.is_empty()) {
            bind_vals.push(st.to_string().into());
            clauses.push(format!("status = ?{}", bind_vals.len()));
        }
        if let Some(s) = since.filter(|s| !s.is_empty()) {
            bind_vals.push(s.to_string().into());
            clauses.push(format!("created_at >= ?{}", bind_vals.len()));
        }
        if let Some(u) = until.filter(|s| !s.is_empty()) {
            bind_vals.push(u.to_string().into());
            clauses.push(format!("created_at <= ?{}", bind_vals.len()));
        }
        if encrypted_only {
            clauses.push("encrypted = 1".to_string());
        }
        if let Some(q) = search.map(str::trim).filter(|s| !s.is_empty()) {
            let pat = format!("%{}%", q.to_ascii_lowercase());
            bind_vals.push(pat.into());
            let idx = bind_vals.len();
            clauses.push(format!(
                "(LOWER(remote_path) LIKE ?{idx} OR LOWER(local_path) LIKE ?{idx} OR LOWER(job_id) LIKE ?{idx} OR LOWER(COALESCE(sha256, '')) LIKE ?{idx} OR LOWER(COALESCE(plaintext_sha256, '')) LIKE ?{idx})"
            ));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };

        let agg_sql = format!(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN status = 'downloaded' AND pruned_at IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN encrypted = 1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN pinned = 1 AND status = 'downloaded' AND pruned_at IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN local_size > 0 THEN local_size ELSE remote_size END), 0)
             FROM transfers{where_sql}"
        );
        let (total, downloaded_count, failed_count, encrypted_count, pinned_count, total_bytes): (
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = conn.query_row(
            &agg_sql,
            rusqlite::params_from_iter(bind_vals.iter()),
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )?;

        let mut page_vals = bind_vals;
        let lim_idx = page_vals.len() + 1;
        let off_idx = page_vals.len() + 2;
        page_vals.push((limit.clamp(1, 500) as i64).into());
        page_vals.push((offset as i64).into());

        let page_sql = format!(
            "SELECT id, run_id, job_id, remote_path, remote_size, remote_mtime,
                    local_path, sha256, status, bytes_transferred, duration_ms,
                    verified_remote_checksum, created_at, pruned_at, error_message, source_identity,
                    local_size, encrypted, encryption_key_ref, encryption_key_version, plaintext_sha256,
                    pinned, last_verified_at, last_verify_status, trash_path, trashed_at
             FROM transfers{where_sql}
             ORDER BY id DESC
             LIMIT ?{lim_idx} OFFSET ?{off_idx}"
        );
        let mut stmt = conn.prepare(&page_sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(page_vals.iter()),
            row_to_transfer,
        )?;
        let mut items = Vec::new();
        for r in rows {
            items.push(r?);
        }

        Ok(PagedTransfersResult {
            items,
            total: total.max(0) as usize,
            downloaded_count: downloaded_count.max(0) as usize,
            failed_count: failed_count.max(0) as usize,
            encrypted_count: encrypted_count.max(0) as usize,
            pinned_count: pinned_count.max(0) as usize,
            total_bytes: total_bytes.max(0),
        })
    }
}
