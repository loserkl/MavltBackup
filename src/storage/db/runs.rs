//! Backup job run history, job state snapshots, and dashboard overview analytics.

use super::*;

impl Database {
    pub fn mark_stale_running_runs_interrupted(&self) -> Result<usize> {
        self.mark_stale_running_runs_interrupted_in(self.locks_dir.as_deref())
    }

    /// Marks stale `'running'` rows as `'interrupted'` on startup, skipping any job whose
    /// cross-process lock is still actively held by another live process.
    pub fn mark_stale_running_runs_interrupted_in(
        &self,
        locks_dir: Option<&Path>,
    ) -> Result<usize> {
        let mut conn = self.conn.lock_unpoisoned();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let running_rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, job_id FROM runs WHERE status = 'running'")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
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
        let conn = self.conn.lock_unpoisoned();
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        conn.execute(
            "INSERT INTO runs (id, job_id, trigger, status, started_at) VALUES (?1, ?2, ?3, 'running', ?4)",
            params![run_id, job_id, trigger, now_str],
        )?;
        Ok(now)
    }

    pub fn finish_run(&self, run_id: &str, job_id: &str, stats: &RunFinishStats) -> Result<()> {
        let mut conn = self.conn.lock_unpoisoned();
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
        let new_failures = match stats.status.as_str() {
            "success" => 0,
            "cancelled" => prev_failures,
            _ => prev_failures + 1,
        };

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
        let conn = self.conn.lock_unpoisoned();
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
        let conn = self.conn.lock_unpoisoned();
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
        let conn = self.conn.lock_unpoisoned();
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

    pub fn list_runs(&self, job_id: Option<&str>, limit: usize) -> Result<Vec<RunRecord>> {
        let conn = self.conn.lock_unpoisoned();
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

    pub fn get_overview_stats(&self) -> Result<OverviewStats> {
        let conn = self.conn.lock_unpoisoned();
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

    #[allow(clippy::too_many_arguments)]
    pub fn list_runs_paged(
        &self,
        job_id: Option<&str>,
        status: Option<&str>,
        since: Option<&str>,
        until: Option<&str>,
        search: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<PagedRunsResult> {
        let conn = self.conn.lock_unpoisoned();
        let mut clauses: Vec<String> = Vec::new();
        let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(jid) = job_id.filter(|s| !s.is_empty()) {
            bind_vals.push(jid.to_string().into());
            clauses.push(format!("job_id = ?{}", bind_vals.len()));
        }
        if let Some(st) = status.filter(|s| !s.is_empty()) {
            bind_vals.push(st.to_string().into());
            clauses.push(format!("status = ?{}", bind_vals.len()));
        }
        if let Some(s) = since.filter(|s| !s.is_empty()) {
            bind_vals.push(s.to_string().into());
            clauses.push(format!("started_at >= ?{}", bind_vals.len()));
        }
        if let Some(u) = until.filter(|s| !s.is_empty()) {
            bind_vals.push(u.to_string().into());
            clauses.push(format!("started_at <= ?{}", bind_vals.len()));
        }
        if let Some(q) = search.map(str::trim).filter(|s| !s.is_empty()) {
            let pat = format!("%{}%", q.to_ascii_lowercase());
            bind_vals.push(pat.into());
            let idx = bind_vals.len();
            clauses.push(format!(
                "(LOWER(job_id) LIKE ?{idx} OR LOWER(trigger) LIKE ?{idx} OR LOWER(COALESCE(error_message, '')) LIKE ?{idx})"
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
                COALESCE(SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status IN ('failed', 'partial') THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(bytes_downloaded), 0),
                COALESCE(SUM(retention_deleted), 0),
                COALESCE(AVG(duration_ms), 0)
             FROM runs{where_sql}"
        );
        let (total, ok_count, fail_count, bytes_downloaded, retention_deleted, avg_duration_f): (
            i64,
            i64,
            i64,
            i64,
            i64,
            f64,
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
            "SELECT id, job_id, trigger, status, started_at, finished_at, duration_ms,
                    files_scanned, files_downloaded, files_skipped, files_failed,
                    bytes_downloaded, retention_deleted, retention_freed_bytes, error_message
             FROM runs{where_sql}
             ORDER BY started_at DESC
             LIMIT ?{lim_idx} OFFSET ?{off_idx}"
        );
        let mut stmt = conn.prepare(&page_sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(page_vals.iter()), row_to_run)?;
        let mut items = Vec::new();
        for r in rows {
            items.push(r?);
        }

        Ok(PagedRunsResult {
            items,
            total: total.max(0) as usize,
            ok_count: ok_count.max(0) as usize,
            fail_count: fail_count.max(0) as usize,
            bytes_downloaded: bytes_downloaded.max(0),
            retention_deleted: retention_deleted.max(0),
            avg_duration_ms: avg_duration_f.round() as i64,
        })
    }
}
