//! Transfer ledger records, dedup lookups, quarantine trash, retention events, and drills.

use super::*;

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
}
