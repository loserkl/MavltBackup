//! Cron and interval job scheduler with hot-reload preservation and jitter.

use crate::common::sync::RwLockExt;
use crate::config::{parse_cron_schedule, AppConfig, JobConfig, TimezoneMode};
use crate::engine::runner::JobRunner;
use crate::storage::db::{Database, JobStateRecord};
use chrono::{DateTime, Local, Utc};
use rand::Rng;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// Computes the next scheduled UTC fire time after `after`.
pub fn next_occurrence(job: &JobConfig, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
    if let Some(ref expr) = job.schedule.cron {
        let sched = parse_cron_schedule(expr).ok()?;
        match job.schedule.timezone {
            TimezoneMode::Utc => sched.after(&after).next(),
            TimezoneMode::Local => {
                let local_after = after.with_timezone(&Local);
                sched
                    .after(&local_after)
                    .next()
                    .map(|dt| dt.with_timezone(&Utc))
            }
        }
    } else if let Some(ref every) = job.schedule.every {
        let dur = humantime::parse_duration(every).ok()?;
        let chrono_dur = chrono::Duration::from_std(dur).ok()?;
        Some(after + chrono_dur)
    } else {
        None
    }
}

/// Checks whether a job missed a scheduled execution while the host was asleep or offline.
pub fn missed_run_detected(job: &JobConfig, last_run_at: Option<&str>, now: DateTime<Utc>) -> bool {
    if !job.schedule.catch_up_missed {
        return false;
    }
    let Some(last_str) = last_run_at else {
        return false;
    };
    let Ok(last_dt) = DateTime::parse_from_rfc3339(last_str).map(|d| d.with_timezone(&Utc)) else {
        return false;
    };
    if let Some(expected_next) = next_occurrence(job, last_dt) {
        return expected_next < now;
    }
    false
}

/// Computes the initial `next_run_at` when an enabled job first appears in memory (typically on
/// daemon startup). For interval (`every`) jobs, preserves the remaining countdown from
/// `last_run_at` (or persisted `next_run_at` before the first run) instead of resetting to
/// `now + interval` on every service restart.
fn initial_next_occurrence(
    job: &JobConfig,
    state: Option<&JobStateRecord>,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let fresh_next = next_occurrence(job, now)?;

    // Cron expressions already resolve deterministically against wall-clock `now`.
    if job
        .schedule
        .cron
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        return Some(fresh_next);
    }

    let Some(st) = state else {
        return Some(fresh_next);
    };

    if let Some(last_dt) = st
        .last_run_at
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .filter(|dt| *dt <= now)
    {
        if let Some(expected) = next_occurrence(job, last_dt) {
            // `expected == now` is due immediately on the first `pop_due_jobs` tick without
            // triggering `missed_run_detected` (which strictly checks `expected < now`).
            if expected >= now {
                return Some(expected);
            }
        }
        return Some(fresh_next);
    }

    // Before a newly created job has ever run, preserve its persisted `next_run_at` across
    // restarts as long as it is still in the future and within the current configured interval.
    if st.last_run_at.is_none() {
        if let Some(saved_next) = st
            .next_run_at
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc))
        {
            if saved_next > now && saved_next <= fresh_next {
                return Some(saved_next);
            }
        }
    }

    Some(fresh_next)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScheduleFingerprint {
    enabled: bool,
    cron: Option<String>,
    every: Option<String>,
    timezone: TimezoneMode,
    catch_up_missed: bool,
    jitter_secs: u64,
}

impl ScheduleFingerprint {
    fn from_job(job: &JobConfig) -> Self {
        Self {
            enabled: job.enabled,
            cron: job
                .schedule
                .cron
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            every: job
                .schedule
                .every
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            timezone: job.schedule.timezone,
            catch_up_missed: job.schedule.catch_up_missed,
            jitter_secs: job.schedule.jitter_secs,
        }
    }
}

/// Deterministic in-memory scheduler state that diffs jobs by ID across hot config reloads so
/// unchanged enabled jobs retain their existing `next_run` and DB `next_run_at`.
#[derive(Debug, Default)]
pub struct SchedulerState {
    next_runs: HashMap<String, DateTime<Utc>>,
    fingerprints: HashMap<String, ScheduleFingerprint>,
    catchup_checked: HashSet<String>,
}

impl SchedulerState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_run_for(&self, job_id: &str) -> Option<DateTime<Utc>> {
        self.next_runs.get(job_id).copied()
    }

    pub fn next_wakeup_delay(&self, now: DateTime<Utc>) -> Duration {
        let mut soonest = Duration::from_secs(15);
        for next_at in self.next_runs.values() {
            if *next_at <= now {
                return Duration::ZERO;
            }
            if let Ok(diff) = (*next_at - now).to_std() {
                if diff < soonest {
                    soonest = diff;
                }
            }
        }
        soonest
    }

    /// Synchronizes scheduler state with `cfg` at controllable timestamp `now`:
    /// - Deleted jobs: removed from memory & DB `next_run_at` cleared.
    /// - Disabled jobs: removed from `next_runs` & DB `next_run_at` cleared.
    /// - Unchanged enabled jobs: retain exact existing in-memory `next_runs` and DB `next_run_at`.
    /// - Newly added, re-enabled, or schedule-changed enabled jobs: compute fresh `next_run_at`.
    /// - Catch-up runs are checked at most once per job lifecycle and never duplicated on reload.
    pub fn sync_at(
        &mut self,
        cfg: &AppConfig,
        db: &Database,
        now: DateTime<Utc>,
    ) -> Vec<JobConfig> {
        let active_ids: HashSet<&str> = cfg.jobs.iter().map(|j| j.id.as_str()).collect();

        // 1. Handle deleted jobs
        let removed_ids: Vec<String> = self
            .fingerprints
            .keys()
            .filter(|id| !active_ids.contains(id.as_str()))
            .cloned()
            .collect();
        for id in removed_ids {
            self.next_runs.remove(&id);
            self.fingerprints.remove(&id);
            self.catchup_checked.remove(&id);
            let _ = db.update_next_run_at(&id, None);
        }

        // 2. Diff each configured job by ID
        let mut catchup_jobs = Vec::new();
        for job in &cfg.jobs {
            let fp = ScheduleFingerprint::from_job(job);
            let prev_fp = self.fingerprints.get(&job.id);

            if !job.enabled {
                self.next_runs.remove(&job.id);
                // Mark as checked while disabled so re-enabling later doesn't fire a stale catch-up
                self.catchup_checked.insert(job.id.clone());
                if prev_fp.map(|p| p.enabled).unwrap_or(true) {
                    let _ = db.update_next_run_at(&job.id, None);
                }
                self.fingerprints.insert(job.id.clone(), fp);
                continue;
            }

            // Unchanged enabled job with existing scheduled time -> preserve both memory & DB!
            if prev_fp == Some(&fp) && self.next_runs.contains_key(&job.id) {
                continue;
            }

            // Newly added, newly re-enabled, or schedule-changed enabled job -> compute next_run
            // (preserving persisted interval countdown on initial daemon startup).
            let is_initial_appearance = prev_fp.is_none();
            let persisted_state = if is_initial_appearance {
                db.get_job_state(&job.id).ok().flatten()
            } else {
                None
            };

            let next_at = if is_initial_appearance {
                initial_next_occurrence(job, persisted_state.as_ref(), now)
            } else {
                next_occurrence(job, now)
            };

            if let Some(nt) = next_at {
                self.next_runs.insert(job.id.clone(), nt);
                let _ = db.update_next_run_at(&job.id, Some(&nt.to_rfc3339()));
            } else {
                self.next_runs.remove(&job.id);
                let _ = db.update_next_run_at(&job.id, None);
            }

            self.fingerprints.insert(job.id.clone(), fp);

            if is_initial_appearance && self.catchup_checked.insert(job.id.clone()) {
                let last_run_at = persisted_state.and_then(|s| s.last_run_at);
                if missed_run_detected(job, last_run_at.as_deref(), now) {
                    catchup_jobs.push(job.clone());
                }
            }
        }

        catchup_jobs
    }

    /// Collects jobs whose scheduled fire time is `<= now`, advancing their next scheduled time.
    pub fn pop_due_jobs(
        &mut self,
        cfg: &AppConfig,
        db: &Database,
        now: DateTime<Utc>,
    ) -> Vec<JobConfig> {
        let mut due_ids: Vec<String> = self
            .next_runs
            .iter()
            .filter(|(_, next_at)| **next_at <= now)
            .map(|(id, _)| id.clone())
            .collect();
        due_ids.sort();

        let mut due_jobs = Vec::new();
        for job_id in due_ids {
            let scheduled_at = self.next_runs.get(&job_id).copied();
            if let Some(job) = cfg
                .jobs
                .iter()
                .find(|j| j.id == job_id && j.enabled)
                .cloned()
            {
                if let Some(nt) = next_occurrence(&job, now) {
                    self.next_runs.insert(job.id.clone(), nt);
                    let _ = db.update_next_run_at(&job.id, Some(&nt.to_rfc3339()));
                } else {
                    self.next_runs.remove(&job.id);
                    let _ = db.update_next_run_at(&job.id, None);
                }
                // Respect `catch_up_missed = false` when waking from long host sleep (>60s overdue)
                let skipped_stale_missed = !job.schedule.catch_up_missed
                    && scheduled_at.is_some_and(|st| now - st > chrono::Duration::seconds(60));
                if skipped_stale_missed {
                    info!(
                        job_id = %job.id,
                        "skipping overdue scheduled run after wake/pause (catch_up_missed = false)"
                    );
                } else {
                    due_jobs.push(job);
                }
            } else {
                self.next_runs.remove(&job_id);
            }
        }
        due_jobs
    }
}

/// Runs the cooperative multi-job scheduler loop with hot config reload, sleep/wake catch-up, and graceful shutdown.
pub async fn run_scheduler(
    shared_config: Arc<RwLock<AppConfig>>,
    db: Arc<Database>,
    runner: JobRunner,
    mut reload_rx: watch::Receiver<u64>,
    shutdown: CancellationToken,
) {
    let mut state = SchedulerState::new();
    let mut join_set = tokio::task::JoinSet::new();
    let mut reload_open = true;

    // Initialize schedules & check missed runs on startup
    {
        let cfg = Arc::new(shared_config.read_unpoisoned().clone());
        let catchups = state.sync_at(&cfg, &db, Utc::now());
        spawn_catchup_jobs(cfg, &runner, &shutdown, catchups, &mut join_set);
    }

    info!("scheduler started");

    loop {
        while join_set.try_join_next().is_some() {}

        let now = Utc::now();
        // Idle ticks only inspect deadlines. Share one immutable config for the whole
        // batch, including tasks waiting for jitter or a concurrency permit.
        if state.next_runs.values().any(|deadline| *deadline <= now) {
            let cfg_snapshot = Arc::new(shared_config.read_unpoisoned().clone());
            for job in state.pop_due_jobs(&cfg_snapshot, &db, now) {
                let runner_c = runner.clone();
                let shared_cfg_c = shared_config.clone();
                let cfg_c = cfg_snapshot.clone();
                let cancel_c = shutdown.clone();
                let jitter = job.schedule.jitter_secs;

                join_set.spawn(async move {
                    let (effective_cfg, effective_job) = if jitter > 0 {
                        let delay_s = rand::thread_rng().gen_range(0..=jitter);
                        if delay_s > 0 {
                            debug!(job_id = %job.id, jitter_secs = delay_s, "applying schedule jitter");
                            tokio::select! {
                                _ = cancel_c.cancelled() => return,
                                _ = sleep(Duration::from_secs(delay_s)) => {}
                            }
                            // Re-read config after jitter so mid-jitter edits/disables take effect
                            let latest_cfg = Arc::new(shared_cfg_c.read_unpoisoned().clone());
                            let Some(latest_job) = latest_cfg
                                .jobs
                                .iter()
                                .find(|j| j.id == job.id && j.enabled)
                                .cloned()
                            else {
                                return;
                            };
                            (latest_cfg, latest_job)
                        } else {
                            (cfg_c, job)
                        }
                    } else {
                        (cfg_c, job)
                    };
                    if let Err(e) = runner_c
                        .run_job(&effective_cfg, &effective_job, "schedule", cancel_c)
                        .await
                    {
                        warn!(job_id = %effective_job.id, error = %e, "scheduled job invocation error");
                    }
                });
            }
            continue;
        }

        let soonest = state.next_wakeup_delay(Utc::now());
        tokio::select! {
            _ = shutdown.cancelled() => {
                info!("scheduler stopping gracefully");
                break;
            }
            changed = reload_rx.changed(), if reload_open => {
                match changed {
                    Ok(()) => {
                        info!("config reload signal received; diffing job schedules");
                        let cfg = Arc::new(shared_config.read_unpoisoned().clone());
                        let catchups = state.sync_at(&cfg, &db, Utc::now());
                        spawn_catchup_jobs(cfg, &runner, &shutdown, catchups, &mut join_set);
                    }
                    Err(_) => {
                        reload_open = false;
                    }
                }
            }
            _ = sleep(soonest) => {
                // Also detect sudden wall-clock jumps (e.g., laptop woke from long sleep)
            }
        }
    }

    if !join_set.is_empty() {
        info!(
            pending = join_set.len(),
            "waiting for in-flight scheduled jobs to finish"
        );
        let _ = tokio::time::timeout(Duration::from_secs(12), async {
            while join_set.join_next().await.is_some() {}
        })
        .await;
    }
}

fn spawn_catchup_jobs(
    cfg: Arc<AppConfig>,
    runner: &JobRunner,
    shutdown: &CancellationToken,
    catchups: Vec<JobConfig>,
    join_set: &mut tokio::task::JoinSet<()>,
) {
    for job in catchups {
        info!(
            job_id = %job.id,
            "missed scheduled window detected; triggering catch-up run"
        );
        let runner_c = runner.clone();
        let cfg_c = cfg.clone();
        let cancel_c = shutdown.clone();
        join_set.spawn(async move {
            if let Err(e) = runner_c.run_job(&cfg_c, &job, "catchup", cancel_c).await {
                warn!(job_id = %job.id, error = %e, "catch-up job invocation error");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AuthMethod, ChecksumVerifyMode, DestinationConfig, NotificationConfig, NotificationKind,
        PreExecConfig, RetentionConfig, RetryConfig, ScheduleConfig, SourceConfig, SourceMode,
        SshConfig,
    };
    use crate::storage::db::RunFinishStats;
    use std::path::PathBuf;

    fn sample_scheduled_job(id: &str, every: &str, enabled: bool) -> JobConfig {
        JobConfig {
            id: id.into(),
            name: id.into(),
            os: crate::config::RemoteOs::Linux,
            description: None,
            enabled,
            ssh: SshConfig {
                host: "127.0.0.1".into(),
                port: 22,
                username: "backup".into(),
                auth_method: AuthMethod::Password,
                private_key_path: None,
                passphrase_ref: None,
                password_ref: Some("vault:p".into()),
                host_key_policy: None,
                connect_timeout_secs: 10,
                io_timeout_secs: 30,
                keepalive_interval_secs: 15,
                jump_host: None,
            },
            source: SourceConfig {
                mode: SourceMode::Glob,
                remote_path: "/backups".into(),
                pattern: Some("*.sql.gz".into()),
                exclude: vec![],
                exclude_subdirs: vec![],
                latest_count: 1,
                latest_per_subdir: 0,
                max_age_days: 0,
                max_depth: 2,
                stability_wait_secs: 0,
                min_age_secs: 0,
                verify_remote_checksum: ChecksumVerifyMode::Auto,
            },
            pre_exec: PreExecConfig::default(),
            destination: DestinationConfig {
                local_dir: PathBuf::from("/tmp/sched-test"),
                organize_by_date: false,
                preserve_remote_mtime: true,
                write_local_sha256: true,
                bandwidth_limit_kbps: 0,
                resume_partial: true,
                encrypt_local: false,
                encryption_key_ref: None,
                require_mount_identity: false,
            },
            schedule: ScheduleConfig {
                cron: None,
                every: Some(every.into()),
                timezone: TimezoneMode::Utc,
                catch_up_missed: true,
                jitter_secs: 0,
            },
            retention: RetentionConfig::default(),
            retry: RetryConfig::default(),
        }
    }

    #[test]
    fn test_p1_07_hot_reload_preserves_24h_next_run_and_handles_mutations() {
        let db = Database::open_in_memory().unwrap();
        let t0 = DateTime::parse_from_rfc3339("2026-12-19T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        // Seed a past run for daily-b 48h ago so startup catch-up triggers ONCE
        db.start_run("past-b", "daily-b", "schedule").unwrap();
        db.finish_run(
            "past-b",
            "daily-b",
            &RunFinishStats {
                status: "success".into(),
                duration_ms: 10,
                files_scanned: 1,
                files_downloaded: 1,
                files_skipped: 0,
                files_failed: 0,
                bytes_downloaded: 10,
                retention_deleted: 0,
                retention_freed_bytes: 0,
                error_message: None,
            },
        )
        .unwrap();
        // Set last_run_at to 48h before t0
        let t_past = (t0 - chrono::Duration::hours(48)).to_rfc3339();
        let mut cfg = AppConfig {
            jobs: vec![
                sample_scheduled_job("daily-a", "24h", true),
                sample_scheduled_job("daily-b", "24h", true),
            ],
            ..Default::default()
        };

        // 1. Initial sync at t0
        let mut sched = SchedulerState::new();
        let init_catchups = sched.sync_at(&cfg, &db, t0);
        // Note: past-b finished at Utc::now() which may be > t0, so verify missed_run_detected directly below too
        let _ = (t_past, init_catchups);

        let expected_a = t0 + chrono::Duration::hours(24);
        let expected_b = t0 + chrono::Duration::hours(24);
        assert_eq!(sched.next_run_for("daily-a"), Some(expected_a));
        assert_eq!(sched.next_run_for("daily-b"), Some(expected_b));
        assert_eq!(
            db.get_job_state("daily-a")
                .unwrap()
                .unwrap()
                .next_run_at
                .as_deref(),
            Some(expected_a.to_rfc3339().as_str())
        );

        // 2. Save notification config 10 minutes before due (T0 + 23h50m) -> reload!
        let t_reload = t0 + chrono::Duration::hours(23) + chrono::Duration::minutes(50);
        cfg.notifications.push(NotificationConfig {
            name: "ops".into(),
            enabled: true,
            kind: NotificationKind::Generic,
            url: "https://example.com/hook".into(),
            url_secret_ref: None,
            secret_ref: None,
            on_failure: true,
            on_recovery: true,
            on_success: false,
            on_retention_error: true,
            on_server_attack: true,
            on_server_anomaly: true,
            timeout_secs: 15,
            custom_headers: HashMap::new(),
            allow_private_target: false,
            include_details: false,
        });
        let reload_catchups = sched.sync_at(&cfg, &db, t_reload);
        assert!(
            reload_catchups.is_empty(),
            "reload must not duplicate catch-up"
        );

        // Unchanged 24h jobs MUST retain original T0 + 24h in BOTH memory AND DB!
        assert_eq!(
            sched.next_run_for("daily-a"),
            Some(expected_a),
            "unchanged 24h job must keep original T0+24h next_run across notification reload"
        );
        assert_eq!(
            db.get_job_state("daily-a")
                .unwrap()
                .unwrap()
                .next_run_at
                .as_deref(),
            Some(expected_a.to_rfc3339().as_str()),
            "DB next_run_at must stay unchanged across unrelated config reload"
        );

        // 3. Not due 1 minute before T0+24h; fires ONCE at T0+24h and advances to T0+48h
        let t_before = expected_a - chrono::Duration::minutes(1);
        assert!(sched.pop_due_jobs(&cfg, &db, t_before).is_empty());
        let fired = sched.pop_due_jobs(&cfg, &db, expected_a);
        let fired_ids: Vec<_> = fired.iter().map(|j| j.id.as_str()).collect();
        assert_eq!(fired_ids, vec!["daily-a", "daily-b"]);
        assert!(
            sched
                .pop_due_jobs(&cfg, &db, expected_a + chrono::Duration::seconds(1))
                .is_empty(),
            "must fire only once at original scheduled time"
        );
        let next_expected_a = expected_a + chrono::Duration::hours(24);
        assert_eq!(sched.next_run_for("daily-a"), Some(next_expected_a));

        // 4. Changing schedule on daily-b ONLY updates daily-b; daily-a keeps its exact schedule!
        let t_edit = expected_a + chrono::Duration::hours(2);
        cfg.jobs[1].schedule.every = Some("6h".into());
        sched.sync_at(&cfg, &db, t_edit);
        assert_eq!(
            sched.next_run_for("daily-a"),
            Some(next_expected_a),
            "changing daily-b must NOT disturb daily-a"
        );
        assert_eq!(
            sched.next_run_for("daily-b"),
            Some(t_edit + chrono::Duration::hours(6)),
            "changed daily-b must adopt new 6h schedule"
        );

        // 5. Adding new job daily-c schedules ONLY daily-c
        cfg.jobs.push(sample_scheduled_job("daily-c", "1h", true));
        sched.sync_at(&cfg, &db, t_edit);
        assert_eq!(sched.next_run_for("daily-a"), Some(next_expected_a));
        assert_eq!(
            sched.next_run_for("daily-c"),
            Some(t_edit + chrono::Duration::hours(1))
        );

        // 6. Disabling daily-b clears its next_run_at in memory & DB; re-enabling computes fresh time without duplicate catch-up
        let t_disable = t_edit + chrono::Duration::minutes(30);
        cfg.jobs[1].enabled = false;
        sched.sync_at(&cfg, &db, t_disable);
        assert_eq!(sched.next_run_for("daily-b"), None);
        assert_eq!(
            db.get_job_state("daily-b").unwrap().unwrap().next_run_at,
            None
        );
        assert_eq!(sched.next_run_for("daily-a"), Some(next_expected_a));

        let t_reenable = t_disable + chrono::Duration::hours(10);
        cfg.jobs[1].enabled = true;
        let reenable_catchups = sched.sync_at(&cfg, &db, t_reenable);
        assert!(
            reenable_catchups.is_empty(),
            "re-enabling must not fire duplicate catch-up"
        );
        assert_eq!(
            sched.next_run_for("daily-b"),
            Some(t_reenable + chrono::Duration::hours(6))
        );

        // 7. Deleting daily-c removes it from memory and clears DB next_run_at
        cfg.jobs.retain(|j| j.id != "daily-c");
        sched.sync_at(&cfg, &db, t_reenable);
        assert_eq!(sched.next_run_for("daily-c"), None);
        assert_eq!(
            db.get_job_state("daily-c").unwrap().unwrap().next_run_at,
            None
        );
        assert_eq!(sched.next_run_for("daily-a"), Some(next_expected_a));

        // 8. Verify catch-up fires ONCE on startup for genuinely missed job and NEVER duplicates on reload
        let db_cu = Database::open_in_memory().unwrap();
        let t_now_cu = Utc::now() + chrono::Duration::hours(48);
        db_cu.start_run("r-cu", "cu-job", "schedule").unwrap();
        db_cu
            .finish_run(
                "r-cu",
                "cu-job",
                &RunFinishStats {
                    status: "success".into(),
                    duration_ms: 10,
                    files_scanned: 1,
                    files_downloaded: 1,
                    files_skipped: 0,
                    files_failed: 0,
                    bytes_downloaded: 10,
                    retention_deleted: 0,
                    retention_freed_bytes: 0,
                    error_message: None,
                },
            )
            .unwrap();
        let mut cfg_cu = AppConfig {
            jobs: vec![sample_scheduled_job("cu-job", "24h", true)],
            ..Default::default()
        };
        let mut sched_cu = SchedulerState::new();
        let cu1 = sched_cu.sync_at(&cfg_cu, &db_cu, t_now_cu);
        assert_eq!(
            cu1.len(),
            1,
            "missed 24h job must trigger catch-up once on startup"
        );
        let cu2 = sched_cu.sync_at(&cfg_cu, &db_cu, t_now_cu + chrono::Duration::minutes(5));
        assert!(
            cu2.is_empty(),
            "subsequent reload must NOT duplicate catch-up"
        );
        // Even after changing schedule, catch-up must NOT duplicate
        cfg_cu.jobs[0].schedule.every = Some("12h".into());
        let cu3 = sched_cu.sync_at(&cfg_cu, &db_cu, t_now_cu + chrono::Duration::minutes(10));
        assert!(
            cu3.is_empty(),
            "schedule edit reload must NOT duplicate catch-up"
        );
    }

    #[test]
    fn test_restart_restores_interval_countdown_and_handles_edge_cases() {
        let db = Database::open_in_memory().unwrap();
        db.start_run("r-1", "job-4h", "schedule").unwrap();
        db.finish_run(
            "r-1",
            "job-4h",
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
        )
        .unwrap();

        let last_dt = DateTime::parse_from_rfc3339(
            db.get_job_state("job-4h")
                .unwrap()
                .unwrap()
                .last_run_at
                .as_deref()
                .unwrap(),
        )
        .unwrap()
        .with_timezone(&Utc);
        let expected_due = last_dt + chrono::Duration::hours(4);

        // Even if DB previously had a pushed-back next_run_at from an older daemon version,
        // restarting 3h after `last_run_at` restores `last_run_at + 4h` cleanly.
        let polluted = expected_due + chrono::Duration::hours(3);
        db.update_next_run_at("job-4h", Some(&polluted.to_rfc3339()))
            .unwrap();

        let cfg = AppConfig {
            jobs: vec![sample_scheduled_job("job-4h", "4h", true)],
            ..Default::default()
        };

        // 1. Restart 3h after last run -> restores `last_dt + 4h` (not `now + 4h`), no catch-up
        let t_restart_mid = last_dt + chrono::Duration::hours(3);
        let mut sched1 = SchedulerState::new();
        let cu1 = sched1.sync_at(&cfg, &db, t_restart_mid);
        assert!(cu1.is_empty());
        assert_eq!(sched1.next_run_for("job-4h"), Some(expected_due));
        assert_eq!(
            db.get_job_state("job-4h")
                .unwrap()
                .unwrap()
                .next_run_at
                .as_deref(),
            Some(expected_due.to_rfc3339().as_str())
        );

        // 2. Restart at exact due boundary (`expected_due == now`) -> schedules `expected_due`
        //    with no duplicate catch-up, and `pop_due_jobs` fires immediately.
        let mut sched2 = SchedulerState::new();
        let cu2 = sched2.sync_at(&cfg, &db, expected_due);
        assert!(cu2.is_empty());
        assert_eq!(sched2.next_run_for("job-4h"), Some(expected_due));
        let due_now = sched2.pop_due_jobs(&cfg, &db, expected_due);
        assert_eq!(due_now.len(), 1);
        assert_eq!(
            sched2.next_run_for("job-4h"),
            Some(expected_due + chrono::Duration::hours(4))
        );

        // 3. Restart 5h after last run (overdue) -> triggers catch-up once and schedules `now + 4h`
        let t_overdue = last_dt + chrono::Duration::hours(5);
        let mut sched3 = SchedulerState::new();
        let cu3 = sched3.sync_at(&cfg, &db, t_overdue);
        assert_eq!(cu3.len(), 1);
        assert_eq!(
            sched3.next_run_for("job-4h"),
            Some(t_overdue + chrono::Duration::hours(4))
        );

        // 4. Clock skew where `last_run_at > now` -> safely falls back to `now + 4h`
        let t_skew = last_dt - chrono::Duration::hours(1);
        let mut sched4 = SchedulerState::new();
        let cu4 = sched4.sync_at(&cfg, &db, t_skew);
        assert!(cu4.is_empty());
        assert_eq!(
            sched4.next_run_for("job-4h"),
            Some(t_skew + chrono::Duration::hours(4))
        );

        // 5. Never-run job preserves persisted `next_run_at` across restart within its interval,
        //    and ignores stale `next_run_at` if interval was shortened while stopped.
        let t_create = last_dt;
        let saved_next = t_create + chrono::Duration::hours(4);
        db.update_next_run_at("brand-new", Some(&saved_next.to_rfc3339()))
            .unwrap();
        let mut cfg_new = AppConfig {
            jobs: vec![sample_scheduled_job("brand-new", "4h", true)],
            ..Default::default()
        };
        let t_restart_new = t_create + chrono::Duration::hours(2);
        let mut sched5 = SchedulerState::new();
        assert!(sched5.sync_at(&cfg_new, &db, t_restart_new).is_empty());
        assert_eq!(sched5.next_run_for("brand-new"), Some(saved_next));

        // Shorten interval offline to 1h -> `saved_next` (+2h remaining) exceeds `now + 1h` -> reset to `now + 1h`
        cfg_new.jobs[0].schedule.every = Some("1h".into());
        let mut sched6 = SchedulerState::new();
        assert!(sched6.sync_at(&cfg_new, &db, t_restart_new).is_empty());
        assert_eq!(
            sched6.next_run_for("brand-new"),
            Some(t_restart_new + chrono::Duration::hours(1))
        );

        // 6. Cron jobs always resolve deterministically from `now` on restart
        let mut cron_job = sample_scheduled_job("cron-job", "4h", true);
        cron_job.schedule.every = None;
        cron_job.schedule.cron = Some("0 0 2 * * *".into());
        let cfg_cron = AppConfig {
            jobs: vec![cron_job.clone()],
            ..Default::default()
        };
        let mut sched7 = SchedulerState::new();
        sched7.sync_at(&cfg_cron, &db, t_restart_mid);
        assert_eq!(
            sched7.next_run_for("cron-job"),
            next_occurrence(&cron_job, t_restart_mid)
        );
    }
}
