use crate::config::{parse_cron_schedule, AppConfig, JobConfig, TimezoneMode};
use crate::engine::runner::JobRunner;
use crate::storage::db::Database;
use chrono::{DateTime, Local, Utc};
use rand::Rng;
use std::collections::HashMap;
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
pub fn missed_run_detected(
    job: &JobConfig,
    last_run_at: Option<&str>,
    now: DateTime<Utc>,
) -> bool {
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

/// Runs the cooperative multi-job scheduler loop with hot config reload, sleep/wake catch-up, and graceful shutdown.
pub async fn run_scheduler(
    shared_config: Arc<RwLock<AppConfig>>,
    db: Arc<Database>,
    runner: JobRunner,
    mut reload_rx: watch::Receiver<u64>,
    shutdown: CancellationToken,
) {
    let mut next_runs: HashMap<String, DateTime<Utc>> = HashMap::new();
    let mut catchup_checked: HashMap<String, bool> = HashMap::new();

    // Initialize schedules & check missed runs on startup
    sync_schedules(
        &shared_config,
        &db,
        &runner,
        &mut next_runs,
        &mut catchup_checked,
        &shutdown,
    );

    info!("scheduler started");

    loop {
        // Recompute next wakeup deadline (check at least every 2s for responsive sleep/wake recovery)
        let now = Utc::now();
        let mut due_jobs: Vec<String> = Vec::new();
        let mut soonest = Duration::from_secs(2);

        for (job_id, next_at) in &next_runs {
            if *next_at <= now {
                due_jobs.push(job_id.clone());
            } else if let Ok(diff) = (*next_at - now).to_std() {
                if diff < soonest {
                    soonest = diff;
                }
            }
        }

        if !due_jobs.is_empty() {
            let cfg_snapshot = shared_config.read().unwrap().clone();
            for job_id in due_jobs {
                if let Some(job) = cfg_snapshot
                    .jobs
                    .iter()
                    .find(|j| j.id == job_id && j.enabled)
                    .cloned()
                {
                    let next_after = next_occurrence(&job, Utc::now());
                    if let Some(nt) = next_after {
                        next_runs.insert(job.id.clone(), nt);
                        let _ = db.update_next_run_at(&job.id, Some(&nt.to_rfc3339()));
                    } else {
                        next_runs.remove(&job.id);
                    }

                    let runner_c = runner.clone();
                    let cfg_c = cfg_snapshot.clone();
                    let cancel_c = shutdown.clone();
                    let jitter = job.schedule.jitter_secs;

                    tokio::spawn(async move {
                        if jitter > 0 {
                            let delay_s = rand::thread_rng().gen_range(0..=jitter);
                            if delay_s > 0 {
                                debug!(job_id = %job.id, jitter_secs = delay_s, "applying schedule jitter");
                                tokio::select! {
                                    _ = cancel_c.cancelled() => return,
                                    _ = sleep(Duration::from_secs(delay_s)) => {}
                                }
                            }
                        }
                        if let Err(e) = runner_c.run_job(&cfg_c, &job, "schedule", cancel_c).await {
                            warn!(job_id = %job.id, error = %e, "scheduled job invocation error");
                        }
                    });
                } else {
                    next_runs.remove(&job_id);
                }
            }
            continue;
        }

        tokio::select! {
            _ = shutdown.cancelled() => {
                info!("scheduler stopping gracefully");
                break;
            }
            changed = reload_rx.changed() => {
                if changed.is_ok() {
                    info!("config reload signal received; refreshing job schedules");
                    next_runs.clear();
                    sync_schedules(&shared_config, &db, &runner, &mut next_runs, &mut catchup_checked, &shutdown);
                }
            }
            _ = sleep(soonest) => {
                // Also detect sudden wall-clock jumps (e.g., laptop woke from long sleep)
            }
        }
    }
}

fn sync_schedules(
    shared_config: &Arc<RwLock<AppConfig>>,
    db: &Arc<Database>,
    runner: &JobRunner,
    next_runs: &mut HashMap<String, DateTime<Utc>>,
    catchup_checked: &mut HashMap<String, bool>,
    shutdown: &CancellationToken,
) {
    let cfg = shared_config.read().unwrap().clone();
    let now = Utc::now();

    for job in &cfg.jobs {
        if !job.enabled {
            let _ = db.update_next_run_at(&job.id, None);
            continue;
        }

        if let Some(nt) = next_occurrence(job, now) {
            next_runs.insert(job.id.clone(), nt);
            let _ = db.update_next_run_at(&job.id, Some(&nt.to_rfc3339()));
        }

        if !catchup_checked.contains_key(&job.id) {
            catchup_checked.insert(job.id.clone(), true);
            let last_run_at = db
                .get_job_state(&job.id)
                .ok()
                .flatten()
                .and_then(|s| s.last_run_at);

            if missed_run_detected(job, last_run_at.as_deref(), now) {
                info!(
                    job_id = %job.id,
                    last_run_at = ?last_run_at,
                    "missed scheduled window detected; triggering catch-up run"
                );
                let runner_c = runner.clone();
                let cfg_c = cfg.clone();
                let job_c = job.clone();
                let cancel_c = shutdown.clone();
                tokio::spawn(async move {
                    if let Err(e) = runner_c.run_job(&cfg_c, &job_c, "catchup", cancel_c).await {
                        warn!(job_id = %job_c.id, error = %e, "catch-up job invocation error");
                    }
                });
            }
        }
    }
}
