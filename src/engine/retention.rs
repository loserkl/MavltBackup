use crate::config::JobConfig;
use crate::engine::transfer::local_sha256_sidecar_path;
use crate::error::Result;
use crate::storage::db::{Database, TransferRecord};
use chrono::{DateTime, Datelike, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionDecision {
    pub transfer_id: i64,
    pub local_path: String,
    pub file_size: u64,
    pub created_at: String,
    pub action: RetentionAction,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionAction {
    Keep,
    Delete,
    MissingAlready,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionReport {
    pub job_id: String,
    pub dry_run: bool,
    pub evaluated: usize,
    pub kept: usize,
    pub deleted: usize,
    pub missing_already: usize,
    pub freed_bytes: u64,
    pub stale_parts_cleaned: usize,
    pub empty_dirs_removed: usize,
    pub decisions: Vec<RetentionDecision>,
}

/// Evaluates and optionally executes the job's flexible N-day (+ min_keep_count + GFS + size cap) retention policy.
pub fn run_retention(
    db: &Database,
    job: &JobConfig,
    run_id: Option<&str>,
    stale_part_hours: u64,
    dry_run: bool,
    now: DateTime<Utc>,
) -> Result<RetentionReport> {
    let mut report = RetentionReport {
        job_id: job.id.clone(),
        dry_run,
        evaluated: 0,
        kept: 0,
        deleted: 0,
        missing_already: 0,
        freed_bytes: 0,
        stale_parts_cleaned: 0,
        empty_dirs_removed: 0,
        decisions: Vec::new(),
    };

    let local_root = crate::config::expand_tilde(&job.destination.local_dir);

    // Clean abandoned .mavltbackup.part files older than stale_part_hours
    if stale_part_hours > 0 && local_root.exists() {
        report.stale_parts_cleaned =
            cleanup_stale_part_files(&local_root, stale_part_hours, dry_run, now);
    }

    if !job.retention.enabled {
        return Ok(report);
    }

    // Active backups sorted newest first from SQLite ledger
    let records = db.list_active_backups_for_job(&job.id)?;
    report.evaluated = records.len();

    // Separate existing files on disk from files already deleted externally
    let mut existing: Vec<(TransferRecord, u64, DateTime<Utc>)> = Vec::new();
    for rec in records {
        let p = PathBuf::from(&rec.local_path);
        if !p.exists() {
            report.missing_already += 1;
            report.decisions.push(RetentionDecision {
                transfer_id: rec.id,
                local_path: rec.local_path.clone(),
                file_size: rec.remote_size.max(0) as u64,
                created_at: rec.created_at.clone(),
                action: RetentionAction::MissingAlready,
                reason: "file already missing on disk".into(),
            });
            if !dry_run {
                let _ = db.mark_transfer_pruned(rec.id);
            }
            continue;
        }
        let disk_size = fs::metadata(&p)
            .map(|m| m.len())
            .unwrap_or_else(|_| rec.remote_size.max(0) as u64);
        let ts = DateTime::parse_from_rfc3339(&rec.created_at)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or(now);
        existing.push((rec, disk_size, ts));
    }

    let ret = &job.retention;
    let cutoff = if ret.keep_days > 0 {
        Some(now - Duration::days(ret.keep_days as i64))
    } else {
        None
    };

    // Pass 1: Determine protected/kept status per backup (newest first)
    let mut keep_flags = vec![false; existing.len()];
    let mut reasons = vec![String::new(); existing.len()];
    let mut protected_min = vec![false; existing.len()];

    let mut daily_buckets: HashSet<(i32, u32)> = HashSet::new();
    let mut weekly_buckets: HashSet<(i32, u32)> = HashSet::new();
    let mut monthly_buckets: HashSet<(i32, u32)> = HashSet::new();

    for (idx, (_rec, _size, ts)) in existing.iter().enumerate() {
        // Guard 1: min_keep_count safety floor (NEVER evicted even by size cap)
        if idx < ret.min_keep_count {
            keep_flags[idx] = true;
            protected_min[idx] = true;
            reasons[idx] = format!("protected by min_keep_count ({})", ret.min_keep_count);
            // Also register in GFS buckets so older files in same day/week/month aren't double-counted
            daily_buckets.insert((ts.year(), ts.ordinal()));
            let iso = ts.iso_week();
            weekly_buckets.insert((iso.year(), iso.week()));
            monthly_buckets.insert((ts.year(), ts.month()));
            continue;
        }

        // Rule 2: Keep within N days
        if let Some(cut) = cutoff {
            if *ts >= cut {
                keep_flags[idx] = true;
                reasons[idx] = format!("within keep_days ({}d)", ret.keep_days);
                daily_buckets.insert((ts.year(), ts.ordinal()));
                let iso = ts.iso_week();
                weekly_buckets.insert((iso.year(), iso.week()));
                monthly_buckets.insert((ts.year(), ts.month()));
                continue;
            }
        } else {
            // keep_days == 0 means keep unless size cap evicts
            keep_flags[idx] = true;
            reasons[idx] = "keep_days disabled (size-cap only)".into();
            continue;
        }

        // Rule 3: Optional GFS retention buckets beyond keep_days
        let d_key = (ts.year(), ts.ordinal());
        let iso = ts.iso_week();
        let w_key = (iso.year(), iso.week());
        let m_key = (ts.year(), ts.month());

        if ret.keep_daily > 0
            && !daily_buckets.contains(&d_key)
            && daily_buckets.len() < ret.keep_daily
        {
            daily_buckets.insert(d_key);
            keep_flags[idx] = true;
            reasons[idx] = format!("kept by GFS keep_daily ({})", ret.keep_daily);
            continue;
        }
        if ret.keep_weekly > 0
            && !weekly_buckets.contains(&w_key)
            && weekly_buckets.len() < ret.keep_weekly
        {
            weekly_buckets.insert(w_key);
            keep_flags[idx] = true;
            reasons[idx] = format!("kept by GFS keep_weekly ({})", ret.keep_weekly);
            continue;
        }
        if ret.keep_monthly > 0
            && !monthly_buckets.contains(&m_key)
            && monthly_buckets.len() < ret.keep_monthly
        {
            monthly_buckets.insert(m_key);
            keep_flags[idx] = true;
            reasons[idx] = format!("kept by GFS keep_monthly ({})", ret.keep_monthly);
            continue;
        }

        keep_flags[idx] = false;
        reasons[idx] = format!("expired (> {} days old)", ret.keep_days);
    }

    // Pass 2: Optional max_total_size_mb cap (evict oldest non-protected backups first)
    if ret.max_total_size_mb > 0 {
        let cap_bytes = ret.max_total_size_mb.saturating_mul(1024 * 1024);
        let mut total_kept_bytes: u64 = existing
            .iter()
            .enumerate()
            .filter(|(i, _)| keep_flags[*i])
            .map(|(_, (_, sz, _))| *sz)
            .sum();

        for idx in (0..existing.len()).rev() {
            if total_kept_bytes <= cap_bytes {
                break;
            }
            if keep_flags[idx] && !protected_min[idx] {
                keep_flags[idx] = false;
                reasons[idx] = format!(
                    "evicted by max_total_size_mb ({} MiB cap)",
                    ret.max_total_size_mb
                );
                total_kept_bytes = total_kept_bytes.saturating_sub(existing[idx].1);
            }
        }
    }

    let canonical_root = fs::canonicalize(&local_root).unwrap_or_else(|_| local_root.clone());

    // Defense-in-depth: collect all paths protected by a kept record so duplicate/legacy rows
    // pointing at the same local file can never delete an active kept backup on disk.
    let mut kept_paths: HashSet<PathBuf> = HashSet::new();
    for (idx, (rec, _, _)) in existing.iter().enumerate() {
        if keep_flags[idx] {
            let p = PathBuf::from(&rec.local_path);
            if let Ok(canon) = fs::canonicalize(&p) {
                kept_paths.insert(canon);
            }
            kept_paths.insert(p);
        }
    }

    // Pass 3: Execute or report decisions
    for (idx, (rec, disk_size, _ts)) in existing.into_iter().enumerate() {
        let keep = keep_flags[idx];
        let reason = reasons[idx].clone();

        if keep {
            report.kept += 1;
            report.decisions.push(RetentionDecision {
                transfer_id: rec.id,
                local_path: rec.local_path,
                file_size: disk_size,
                created_at: rec.created_at,
                action: RetentionAction::Keep,
                reason,
            });
            continue;
        }

        let target = PathBuf::from(&rec.local_path);
        let canon_target = fs::canonicalize(&target).ok();
        let is_shared_with_kept = kept_paths.contains(&target)
            || canon_target
                .as_ref()
                .map(|c| kept_paths.contains(c))
                .unwrap_or(false);
        if is_shared_with_kept {
            if !dry_run {
                let _ = db.mark_transfer_pruned(rec.id);
            }
            report.kept += 1;
            report.decisions.push(RetentionDecision {
                transfer_id: rec.id,
                local_path: rec.local_path,
                file_size: disk_size,
                created_at: rec.created_at,
                action: RetentionAction::Keep,
                reason: "superseded ledger row; file on disk belongs to a newer kept backup".into(),
            });
            continue;
        }

        // Safety guard: never delete a file outside the job's local_dir!
        if let Some(ref canon_target) = canon_target {
            if !canon_target.starts_with(&canonical_root) {
                warn!(
                    job_id = %job.id,
                    path = %target.display(),
                    root = %canonical_root.display(),
                    "refusing to delete file outside job local_dir"
                );
                report.kept += 1;
                report.decisions.push(RetentionDecision {
                    transfer_id: rec.id,
                    local_path: rec.local_path,
                    file_size: disk_size,
                    created_at: rec.created_at,
                    action: RetentionAction::Keep,
                    reason: "blocked: outside job local_dir".into(),
                });
                continue;
            }
        }

        if !dry_run {
            match fs::remove_file(&target) {
                Ok(()) => {
                    // Remove companion .sha256 sidecar if present
                    let sidecar = local_sha256_sidecar_path(&target);
                    if sidecar.exists() {
                        let _ = fs::remove_file(&sidecar);
                    }
                    let _ = db.mark_transfer_pruned(rec.id);
                    let _ = db.record_retention_event(
                        run_id,
                        &job.id,
                        &rec.local_path,
                        disk_size,
                        &reason,
                        false,
                    );
                    info!(
                        job_id = %job.id,
                        path = %rec.local_path,
                        freed_bytes = disk_size,
                        reason = %reason,
                        "pruned expired backup"
                    );
                }
                Err(e) => {
                    warn!(
                        job_id = %job.id,
                        path = %rec.local_path,
                        error = %e,
                        "failed to remove expired backup file"
                    );
                    continue;
                }
            }
        } else {
            let _ = db.record_retention_event(
                run_id,
                &job.id,
                &rec.local_path,
                disk_size,
                &reason,
                true,
            );
        }

        report.deleted += 1;
        report.freed_bytes += disk_size;
        report.decisions.push(RetentionDecision {
            transfer_id: rec.id,
            local_path: rec.local_path,
            file_size: disk_size,
            created_at: rec.created_at,
            action: RetentionAction::Delete,
            reason,
        });
    }

    if ret.remove_empty_dirs && !dry_run && local_root.exists() {
        report.empty_dirs_removed = remove_empty_subdirs(&local_root, true);
    }

    Ok(report)
}

fn cleanup_stale_part_files(
    dir: &Path,
    stale_part_hours: u64,
    dry_run: bool,
    now: DateTime<Utc>,
) -> usize {
    let mut count = 0usize;
    let cutoff = now - Duration::hours(stale_part_hours as i64);
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            count += cleanup_stale_part_files(&path, stale_part_hours, dry_run, now);
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".mavltbackup.part") || name.ends_with(".mavltbackup.part.meta") {
            if let Ok(meta) = entry.metadata() {
                if let Ok(modified) = meta.modified() {
                    let mod_dt: DateTime<Utc> = modified.into();
                    if mod_dt < cutoff {
                        debug!(path = %path.display(), "cleaning stale partial download file");
                        if !dry_run {
                            if fs::remove_file(&path).is_ok() {
                                count += 1;
                            }
                        } else {
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    count
}

fn remove_empty_subdirs(dir: &Path, is_root: bool) -> usize {
    let mut removed = 0usize;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            removed += remove_empty_subdirs(&path, false);
        }
    }
    if !is_root {
        if let Ok(mut rd) = fs::read_dir(dir) {
            if rd.next().is_none() && fs::remove_dir(dir).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;
    use crate::storage::db::NewTransfer;
    use tempfile::TempDir;

    fn sample_job(local_dir: PathBuf, keep_days: u32, min_keep: usize) -> JobConfig {
        JobConfig {
            id: "test-ret".into(),
            name: "Retention Test".into(),
            enabled: true,
            description: None,
            schedule: ScheduleConfig {
                cron: None,
                every: Some("1h".into()),
                timezone: TimezoneMode::Utc,
                catch_up_missed: false,
                jitter_secs: 0,
            },
            ssh: SshConfig {
                host: "127.0.0.1".into(),
                port: 22,
                username: "u".into(),
                auth_method: AuthMethod::Password,
                private_key_path: None,
                passphrase_ref: None,
                password_ref: Some("env:X".into()),
                host_key_policy: None,
                connect_timeout_secs: 10,
                io_timeout_secs: 30,
                keepalive_interval_secs: 15,
                jump_host: None,
            },
            source: SourceConfig {
                mode: SourceMode::Latest,
                remote_path: "/backups".into(),
                pattern: None,
                exclude: vec![],
                latest_count: 1,
                latest_per_subdir: 0,
                max_age_days: 0,
                max_depth: 1,
                stability_wait_secs: 0,
                min_age_secs: 0,
                verify_remote_checksum: ChecksumVerifyMode::Off,
            },
            destination: DestinationConfig {
                local_dir,
                organize_by_date: false,
                preserve_remote_mtime: false,
                write_local_sha256: true,
                bandwidth_limit_kbps: 0,
                resume_partial: true,
            },
            retry: RetryConfig::default(),
            retention: RetentionConfig {
                enabled: true,
                keep_days,
                min_keep_count: min_keep,
                max_total_size_mb: 0,
                keep_daily: 0,
                keep_weekly: 0,
                keep_monthly: 0,
                cleanup_on_failure: false,
                remove_empty_dirs: true,
            },
            pre_exec: PreExecConfig::default(),
        }
    }

    #[test]
    fn test_retention_respects_n_days_and_min_keep_guard() {
        let dir = TempDir::new().unwrap();
        let db = Database::open_in_memory().unwrap();
        let job = sample_job(dir.path().to_path_buf(), 7, 2);

        // Create 4 backup files with companion .sha256 sidecars
        let mut paths = Vec::new();
        for i in 0..4 {
            let p = dir.path().join(format!("backup_{i}.sql.gz"));
            fs::write(&p, vec![b'x'; 1024]).unwrap();
            fs::write(local_sha256_sidecar_path(&p), "abc").unwrap();
            db.record_transfer(&NewTransfer {
                run_id: "r1",
                job_id: &job.id,
                remote_path: &format!("/backups/backup_{i}.sql.gz"),
                remote_size: 1024,
                remote_mtime: 1000 + i,
                local_path: &p.display().to_string(),
                sha256: Some("abc"),
                status: "downloaded",
                bytes_transferred: 1024,
                duration_ms: 10,
                verified_remote_checksum: false,
                error_message: None,
            })
            .unwrap();
            paths.push(p);
        }

        // Fast-forward "now" by 30 days: ALL 4 backups are > 7 days old,
        // but min_keep_count = 2 MUST protect the 2 newest backups!
        let future = Utc::now() + Duration::days(30);
        let dry = run_retention(&db, &job, None, 24, true, future).unwrap();
        assert_eq!(dry.kept, 2);
        assert_eq!(dry.deleted, 2);
        assert!(paths[0].exists()); // dry-run didn't delete

        let real = run_retention(&db, &job, None, 24, false, future).unwrap();
        assert_eq!(real.kept, 2);
        assert_eq!(real.deleted, 2);
        assert_eq!(real.freed_bytes, 2048);
        assert!(!paths[0].exists());
        assert!(!local_sha256_sidecar_path(&paths[0]).exists());
        assert!(!paths[1].exists());
        assert!(paths[2].exists());
        assert!(paths[3].exists());
    }

    #[test]
    fn test_overwritten_same_local_path_is_superseded_and_never_deleted_by_old_row() {
        let dir = TempDir::new().unwrap();
        let db = Database::open_in_memory().unwrap();
        let job = sample_job(dir.path().to_path_buf(), 7, 1);

        let p = dir.path().join("latest.sql.gz");
        fs::write(&p, b"old-version").unwrap();
        db.record_transfer(&NewTransfer {
            run_id: "r-old",
            job_id: &job.id,
            remote_path: "/backups/latest.sql.gz",
            remote_size: 11,
            remote_mtime: 1000,
            local_path: &p.display().to_string(),
            sha256: Some("oldhash"),
            status: "downloaded",
            bytes_transferred: 11,
            duration_ms: 5,
            verified_remote_checksum: false,
            error_message: None,
        })
        .unwrap();

        // Overwrite the same local path with newer backup
        fs::write(&p, b"brand-new-version").unwrap();
        db.record_transfer(&NewTransfer {
            run_id: "r-new",
            job_id: &job.id,
            remote_path: "/backups/latest.sql.gz",
            remote_size: 17,
            remote_mtime: 2000,
            local_path: &p.display().to_string(),
            sha256: Some("newhash"),
            status: "downloaded",
            bytes_transferred: 17,
            duration_ms: 5,
            verified_remote_checksum: false,
            error_message: None,
        })
        .unwrap();

        // Active ledger must only contain the latest version (earlier row marked superseded)
        let active = db.list_active_backups_for_job(&job.id).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].sha256.as_deref(), Some("newhash"));

        // Running retention 30 days later with min_keep_count=1 must keep the file intact on disk
        let rep = run_retention(&db, &job, None, 24, false, Utc::now() + Duration::days(30)).unwrap();
        assert_eq!(rep.kept, 1);
        assert_eq!(rep.deleted, 0);
        assert_eq!(fs::read(&p).unwrap(), b"brand-new-version");
    }
}
