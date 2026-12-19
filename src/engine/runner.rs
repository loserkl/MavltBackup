use crate::config::{AppConfig, JobConfig, PreExecMode, PreExecTrigger};
use crate::engine::retention::{run_retention, RetentionReport};
use crate::engine::transfer::{
    download_file_atomic, ensure_remote_file_stable, resolve_local_path,
};
use crate::error::{Result, MavltBackupError};
use crate::notify::{current_hostname, AlertEventKind, AlertPayload, Notifier};
use crate::security::exec_guard::{
    build_safe_exec_invocation, redact_exec_output, script_fingerprint_sha256,
};
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::SecretStore;
use crate::ssh::client::connect_sftp;
use crate::ssh::matcher::discover_remote_files;
use crate::storage::db::{Database, NewTransfer, RunFinishStats};
use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Semaphore};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveEvent {
    pub timestamp: String,
    pub level: String,
    pub job_id: Option<String>,
    pub run_id: Option<String>,
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRunSummary {
    pub run_id: String,
    pub job_id: String,
    pub status: String,
    pub duration_ms: u64,
    pub files_scanned: usize,
    pub files_downloaded: usize,
    pub files_skipped: usize,
    pub files_failed: usize,
    pub bytes_downloaded: u64,
    pub retention: Option<RetentionReport>,
    pub error_message: Option<String>,
}

/// Coordinates safe, idempotent, lock-guarded, retried execution of backup jobs.
#[derive(Clone)]
pub struct JobRunner {
    db: Arc<Database>,
    secrets: SecretStore,
    verifier: HostKeyVerifier,
    notifier: Notifier,
    global_sem: Arc<Semaphore>,
    job_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    events_tx: broadcast::Sender<LiveEvent>,
}

impl JobRunner {
    pub fn new(
        db: Arc<Database>,
        secrets: SecretStore,
        verifier: HostKeyVerifier,
        notifier: Notifier,
        max_concurrent_jobs: usize,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(512);
        Self {
            db,
            secrets,
            verifier,
            notifier,
            global_sem: Arc::new(Semaphore::new(max_concurrent_jobs.max(1))),
            job_locks: Arc::new(Mutex::new(HashMap::new())),
            events_tx,
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<LiveEvent> {
        self.events_tx.subscribe()
    }

    pub fn emit_event(
        &self,
        level: &str,
        job_id: Option<&str>,
        run_id: Option<&str>,
        kind: &str,
        message: impl Into<String>,
    ) {
        let _ = self.events_tx.send(LiveEvent {
            timestamp: Utc::now().to_rfc3339(),
            level: level.to_string(),
            job_id: job_id.map(str::to_string),
            run_id: run_id.map(str::to_string),
            kind: kind.to_string(),
            message: message.into(),
        });
    }

    pub fn is_job_running(&self, job_id: &str) -> bool {
        let guard = self.job_locks.lock().unwrap();
        if let Some(lock) = guard.get(job_id) {
            lock.try_lock().is_err()
        } else {
            false
        }
    }

    fn acquire_job_lock(&self, job_id: &str) -> Result<tokio::sync::OwnedMutexGuard<()>> {
        let lock = {
            let mut map = self.job_locks.lock().unwrap();
            map.entry(job_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        lock.try_lock_owned()
            .map_err(|_| MavltBackupError::JobLocked(job_id.to_string()))
    }

    pub async fn run_job(
        &self,
        cfg: &AppConfig,
        job: &JobConfig,
        trigger: &str,
        cancel: CancellationToken,
    ) -> Result<JobRunSummary> {
        let _job_guard = self.acquire_job_lock(&job.id)?;
        let _global_permit = tokio::select! {
            _ = cancel.cancelled() => return Err(MavltBackupError::Cancelled),
            p = self.global_sem.clone().acquire_owned() => {
                p.map_err(|_| MavltBackupError::Cancelled)?
            }
        };

        let prev_failures = self
            .db
            .get_job_state(&job.id)
            .ok()
            .flatten()
            .map(|s| s.consecutive_failures)
            .unwrap_or(0);

        let run_id = Uuid::new_v4().to_string();
        let started_instant = Instant::now();
        let run_started_at = self.db.start_run(&run_id, &job.id, trigger)?;

        info!(
            job_id = %job.id,
            run_id = %run_id,
            trigger = trigger,
            host = %job.ssh.host,
            "starting backup job run"
        );
        self.emit_event(
            "info",
            Some(&job.id),
            Some(&run_id),
            "run_started",
            format!(
                "Started job '{}' ({trigger}) -> {}:{}",
                job.name, job.ssh.host, job.ssh.port
            ),
        );

        let attempt_res = self
            .execute_with_retries(cfg, job, trigger, &run_id, run_started_at, &cancel)
            .await;

        let mut files_scanned = 0usize;
        let mut files_downloaded = 0usize;
        let mut files_skipped = 0usize;
        let mut files_failed = 0usize;
        let mut bytes_downloaded = 0u64;
        let status: String;
        let err_msg: Option<String>;

        match attempt_res {
            Ok(outcome) => {
                files_scanned = outcome.files_scanned;
                files_downloaded = outcome.files_downloaded;
                files_skipped = outcome.files_skipped;
                files_failed = outcome.files_failed;
                bytes_downloaded = outcome.bytes_downloaded;
                err_msg = outcome.first_error;
                status = if files_failed == 0 {
                    "success".into()
                } else if files_downloaded > 0 || files_skipped > 0 {
                    "partial".into()
                } else {
                    "failed".into()
                };
            }
            Err(MavltBackupError::Cancelled) => {
                status = "cancelled".into();
                err_msg = Some("run cancelled by shutdown signal".into());
            }
            Err(e) => {
                status = "failed".into();
                err_msg = Some(e.to_string());
            }
        }

        // Execute N-day retention policy (by default ONLY on success to protect old backups during outages!)
        let mut retention_report: Option<RetentionReport> = None;
        let mut retention_error: Option<String> = None;
        let should_prune = job.retention.enabled
            && (status == "success" || (job.retention.cleanup_on_failure && status != "cancelled"));

        if should_prune {
            match run_retention(
                &self.db,
                job,
                Some(&run_id),
                cfg.general.stale_part_hours,
                false,
                Utc::now(),
            ) {
                Ok(rep) => {
                    if rep.deleted > 0 {
                        self.emit_event(
                            "info",
                            Some(&job.id),
                            Some(&run_id),
                            "retention_pruned",
                            format!(
                                "Retention pruned {} expired backup(s), freed {} bytes (kept {})",
                                rep.deleted, rep.freed_bytes, rep.kept
                            ),
                        );
                    }
                    retention_report = Some(rep);
                }
                Err(e) => {
                    warn!(job_id = %job.id, error = %e, "retention cleanup failed");
                    retention_error = Some(e.to_string());
                }
            }
        }

        let duration_ms = started_instant.elapsed().as_millis() as u64;
        let ret_deleted = retention_report.as_ref().map(|r| r.deleted).unwrap_or(0);
        let ret_freed = retention_report
            .as_ref()
            .map(|r| r.freed_bytes)
            .unwrap_or(0);

        self.db.finish_run(
            &run_id,
            &job.id,
            &RunFinishStats {
                status: status.clone(),
                duration_ms: duration_ms as i64,
                files_scanned: files_scanned as i64,
                files_downloaded: files_downloaded as i64,
                files_skipped: files_skipped as i64,
                files_failed: files_failed as i64,
                bytes_downloaded: bytes_downloaded as i64,
                retention_deleted: ret_deleted as i64,
                retention_freed_bytes: ret_freed as i64,
                error_message: err_msg.clone(),
            },
        )?;

        let summary_msg = match status.as_str() {
            "success" => format!(
                "Completed: scanned={files_scanned}, downloaded={files_downloaded} ({bytes_downloaded} B), skipped={files_skipped}, pruned={ret_deleted} in {duration_ms}ms"
            ),
            _ => format!(
                "Finished with status={status}: downloaded={files_downloaded}, skipped={files_skipped}, failed={files_failed}; error={}",
                err_msg.as_deref().unwrap_or("none")
            ),
        };

        let level = if status == "success" { "info" } else { "error" };
        if status == "success" {
            info!(job_id = %job.id, run_id = %run_id, "{summary_msg}");
        } else {
            error!(job_id = %job.id, run_id = %run_id, "{summary_msg}");
        }
        self.emit_event(
            level,
            Some(&job.id),
            Some(&run_id),
            "run_finished",
            &summary_msg,
        );

        // Dispatch alerts
        if !cfg.notifications.is_empty() && status != "cancelled" {
            let event_kind = if status == "success" {
                if prev_failures > 0 {
                    AlertEventKind::Recovery
                } else {
                    AlertEventKind::Success
                }
            } else {
                AlertEventKind::Failure
            };

            let alert = AlertPayload {
                event: event_kind,
                job_id: job.id.clone(),
                job_name: job.name.clone(),
                run_id: run_id.clone(),
                host: format!("{}:{}", job.ssh.host, job.ssh.port),
                status: status.clone(),
                files_downloaded,
                files_skipped,
                files_failed,
                bytes_downloaded,
                duration_ms,
                retention_deleted: ret_deleted,
                message: err_msg.clone().unwrap_or_else(|| summary_msg.clone()),
                timestamp: Utc::now().to_rfc3339(),
                node_hostname: current_hostname(),
            };
            self.notifier.dispatch_all(&cfg.notifications, &alert).await;

            if let Some(ref rerr) = retention_error {
                let ret_alert = AlertPayload {
                    event: AlertEventKind::RetentionError,
                    message: format!("Retention cleanup error: {rerr}"),
                    ..alert
                };
                self.notifier
                    .dispatch_all(&cfg.notifications, &ret_alert)
                    .await;
            }
        }

        Ok(JobRunSummary {
            run_id,
            job_id: job.id.clone(),
            status,
            duration_ms,
            files_scanned,
            files_downloaded,
            files_skipped,
            files_failed,
            bytes_downloaded,
            retention: retention_report,
            error_message: err_msg,
        })
    }

    async fn execute_with_retries(
        &self,
        cfg: &AppConfig,
        job: &JobConfig,
        trigger: &str,
        run_id: &str,
        run_started_at: chrono::DateTime<Utc>,
        cancel: &CancellationToken,
    ) -> Result<AttemptOutcome> {
        let max_attempts = job.retry.max_retries.saturating_add(1);
        let mut last_err: Option<MavltBackupError> = None;
        let mut pre_exec_done = false;

        for attempt in 1..=max_attempts {
            if cancel.is_cancelled() {
                return Err(MavltBackupError::Cancelled);
            }

            match self
                .execute_once(
                    cfg,
                    job,
                    trigger,
                    run_id,
                    run_started_at,
                    &mut pre_exec_done,
                    cancel,
                )
                .await
            {
                Ok(out) if out.files_failed == 0 => return Ok(out),
                Ok(out) => {
                    // Partial file failure: retry if attempts remain (already downloaded files will be idempotently skipped!)
                    if attempt < max_attempts {
                        let wait = compute_backoff(
                            attempt,
                            job.retry.initial_backoff_secs,
                            job.retry.max_backoff_secs,
                        );
                        warn!(
                            job_id = %job.id,
                            attempt = attempt,
                            max_attempts = max_attempts,
                            failed = out.files_failed,
                            retry_in_secs = wait.as_secs(),
                            "partial failure; scheduling retry (completed files will be skipped)"
                        );
                        self.emit_event(
                            "warn",
                            Some(&job.id),
                            Some(run_id),
                            "retry_scheduled",
                            format!(
                                "Attempt {attempt}/{max_attempts} had {} failed file(s); retrying in {}s",
                                out.files_failed,
                                wait.as_secs()
                            ),
                        );
                        tokio::select! {
                            _ = cancel.cancelled() => return Err(MavltBackupError::Cancelled),
                            _ = sleep(wait) => {}
                        }
                    } else {
                        return Ok(out);
                    }
                }
                Err(e) => {
                    if !is_retryable(&e) || attempt >= max_attempts {
                        return Err(e);
                    }
                    let wait = compute_backoff(
                        attempt,
                        job.retry.initial_backoff_secs,
                        job.retry.max_backoff_secs,
                    );
                    warn!(
                        job_id = %job.id,
                        attempt = attempt,
                        max_attempts = max_attempts,
                        error = %e,
                        retry_in_secs = wait.as_secs(),
                        "transient error; backing off before retry"
                    );
                    self.emit_event(
                        "warn",
                        Some(&job.id),
                        Some(run_id),
                        "retry_scheduled",
                        format!(
                            "Attempt {attempt}/{max_attempts} failed ({e}); retrying in {}s",
                            wait.as_secs()
                        ),
                    );
                    last_err = Some(e);
                    tokio::select! {
                        _ = cancel.cancelled() => return Err(MavltBackupError::Cancelled),
                        _ = sleep(wait) => {}
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| MavltBackupError::Ssh("all retry attempts exhausted".into())))
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_once(
        &self,
        cfg: &AppConfig,
        job: &JobConfig,
        trigger: &str,
        run_id: &str,
        run_started_at: chrono::DateTime<Utc>,
        pre_exec_done: &mut bool,
        cancel: &CancellationToken,
    ) -> Result<AttemptOutcome> {
        let target_policy = cfg.effective_host_key_policy(job);
        let jump_policy = job
            .ssh
            .jump_host
            .as_ref()
            .map(|j| cfg.effective_jump_host_key_policy(j));

        let conn = connect_sftp(
            &job.ssh,
            target_policy,
            jump_policy,
            &self.verifier,
            &self.secrets,
        )
        .await?;

        if job.pre_exec.enabled && !*pre_exec_done {
            let should_run_pre_exec = match job.pre_exec.trigger {
                PreExecTrigger::Always => true,
                PreExecTrigger::ManualOnly => trigger == "manual",
            };
            if should_run_pre_exec {
                let (cmd, stdin_bytes) =
                    match build_safe_exec_invocation(&job.pre_exec, &cfg.security) {
                        Ok(pair) => pair,
                        Err(e) => {
                            conn.close().await;
                            return Err(e);
                        }
                    };
                let fingerprint = script_fingerprint_sha256(&job.pre_exec);
                let mode_label = match job.pre_exec.mode {
                    PreExecMode::ScriptPath => job
                        .pre_exec
                        .script_path
                        .as_deref()
                        .unwrap_or("script_path")
                        .to_string(),
                    PreExecMode::InlineScript => "inline_script".to_string(),
                };
                info!(
                    job_id = %job.id,
                    run_id = run_id,
                    trigger = trigger,
                    mode = %mode_label,
                    script_sha256 = %fingerprint,
                    timeout_secs = job.pre_exec.timeout_secs,
                    "executing hardened remote pre_exec script"
                );
                self.emit_event(
                    "info",
                    Some(&job.id),
                    Some(run_id),
                    "pre_exec_started",
                    format!(
                        "Pre-exec started ({mode_label}, sha256={}.., timeout={}s)",
                        &fingerprint[..12.min(fingerprint.len())],
                        job.pre_exec.timeout_secs
                    ),
                );

                let exec_res = conn
                    .exec_remote(
                        &cmd,
                        stdin_bytes.as_deref(),
                        Duration::from_secs(job.pre_exec.timeout_secs.max(5)),
                        cancel,
                    )
                    .await;

                match exec_res {
                    Ok(res) => {
                        let safe_stdout = redact_exec_output(res.stdout.trim());
                        let safe_stderr = redact_exec_output(res.stderr.trim());
                        if res.exit_code != 0 {
                            let detail = if !safe_stderr.is_empty() {
                                truncate_preview(&safe_stderr, 400)
                            } else if !safe_stdout.is_empty() {
                                truncate_preview(&safe_stdout, 400)
                            } else {
                                "no output".to_string()
                            };
                            let msg = format!(
                                "remote pre_exec ({mode_label}) exited with code {} after {}ms: {detail}",
                                res.exit_code, res.duration_ms
                            );
                            error!(
                                job_id = %job.id,
                                run_id = run_id,
                                exit_code = res.exit_code,
                                duration_ms = res.duration_ms,
                                "{msg}"
                            );
                            self.emit_event(
                                "error",
                                Some(&job.id),
                                Some(run_id),
                                "pre_exec_failed",
                                &msg,
                            );
                            conn.close().await;
                            return Err(MavltBackupError::RemoteExec(msg));
                        }
                        *pre_exec_done = true;
                        info!(
                            job_id = %job.id,
                            run_id = run_id,
                            duration_ms = res.duration_ms,
                            stdout_preview = %truncate_preview(&safe_stdout, 200),
                            "remote pre_exec succeeded"
                        );
                        self.emit_event(
                            "info",
                            Some(&job.id),
                            Some(run_id),
                            "pre_exec_finished",
                            format!(
                                "Pre-exec succeeded ({mode_label}) in {}ms{}",
                                res.duration_ms,
                                if safe_stdout.is_empty() {
                                    String::new()
                                } else {
                                    format!(" · {}", truncate_preview(&safe_stdout, 160))
                                }
                            ),
                        );
                        if job.pre_exec.wait_after_secs > 0 {
                            tokio::select! {
                                _ = cancel.cancelled() => {
                                    conn.close().await;
                                    return Err(MavltBackupError::Cancelled);
                                }
                                _ = sleep(Duration::from_secs(job.pre_exec.wait_after_secs)) => {}
                            }
                        }
                    }
                    Err(e) => {
                        self.emit_event(
                            "error",
                            Some(&job.id),
                            Some(run_id),
                            "pre_exec_failed",
                            format!("Pre-exec aborted: {e}"),
                        );
                        conn.close().await;
                        return Err(e);
                    }
                }
            } else {
                self.emit_event(
                    "info",
                    Some(&job.id),
                    Some(run_id),
                    "pre_exec_skipped",
                    format!(
                        "Pre-exec skipped for trigger '{trigger}' (configured as manual_only)"
                    ),
                );
            }
        }

        let discovered = discover_remote_files(&conn.sftp, &job.source, conn.io_timeout).await;
        let files = match discovered {
            Ok(f) => f,
            Err(e) => {
                conn.close().await;
                return Err(e);
            }
        };

        let mut outcome = AttemptOutcome {
            files_scanned: files.len(),
            files_downloaded: 0,
            files_skipped: 0,
            files_failed: 0,
            bytes_downloaded: 0,
            first_error: None,
        };

        for remote in files {
            if cancel.is_cancelled() {
                conn.close().await;
                return Err(MavltBackupError::Cancelled);
            }

            // Idempotent deduplication check against SQLite ledger + on-disk existence
            if let Ok(Some(prev)) = self.db.find_synced_transfer(
                &job.id,
                &remote.remote_path,
                remote.size,
                remote.mtime,
            ) {
                let prev_path = Path::new(&prev.local_path);
                if prev_path.exists() {
                    if let Ok(meta) = std::fs::metadata(prev_path) {
                        if meta.len() == remote.size {
                            outcome.files_skipped += 1;
                            let _ = self.db.record_transfer(&NewTransfer {
                                run_id,
                                job_id: &job.id,
                                remote_path: &remote.remote_path,
                                remote_size: remote.size,
                                remote_mtime: remote.mtime,
                                local_path: &prev.local_path,
                                sha256: prev.sha256.as_deref(),
                                status: "skipped",
                                bytes_transferred: 0,
                                duration_ms: 0,
                                verified_remote_checksum: prev.verified_remote_checksum,
                                error_message: None,
                            });
                            continue;
                        }
                    }
                }
            }

            // Pre-fetch stability guard (prevents grabbing half-written backup files)
            let stable_remote = match ensure_remote_file_stable(
                &conn.sftp,
                &remote,
                &job.source,
                conn.io_timeout,
                cancel,
            )
            .await
            {
                Ok(r) => r,
                Err(MavltBackupError::Cancelled) => {
                    conn.close().await;
                    return Err(MavltBackupError::Cancelled);
                }
                Err(e) => {
                    outcome.files_failed += 1;
                    let msg = e.to_string();
                    if outcome.first_error.is_none() {
                        outcome.first_error = Some(msg.clone());
                    }
                    let _ = self.db.record_transfer(&NewTransfer {
                        run_id,
                        job_id: &job.id,
                        remote_path: &remote.remote_path,
                        remote_size: remote.size,
                        remote_mtime: remote.mtime,
                        local_path: "",
                        sha256: None,
                        status: "failed",
                        bytes_transferred: 0,
                        duration_ms: 0,
                        verified_remote_checksum: false,
                        error_message: Some(&msg),
                    });
                    continue;
                }
            };

            let local_path = match resolve_local_path(&job.destination, &stable_remote, run_started_at) {
                Ok(p) => p,
                Err(e) => {
                    outcome.files_failed += 1;
                    let msg = e.to_string();
                    if outcome.first_error.is_none() {
                        outcome.first_error = Some(msg.clone());
                    }
                    continue;
                }
            };

            match download_file_atomic(
                &conn.sftp,
                &stable_remote,
                &local_path,
                &job.source,
                &job.destination,
                conn.io_timeout,
                cancel,
            )
            .await
            {
                Ok(tr) => {
                    outcome.files_downloaded += 1;
                    outcome.bytes_downloaded += tr.bytes_transferred;
                    self.emit_event(
                        "info",
                        Some(&job.id),
                        Some(run_id),
                        "file_downloaded",
                        format!(
                            "Fetched '{}' ({} bytes, sha256={}..)",
                            stable_remote.file_name,
                            stable_remote.size,
                            &tr.sha256[..12.min(tr.sha256.len())]
                        ),
                    );
                    let _ = self.db.record_transfer(&NewTransfer {
                        run_id,
                        job_id: &job.id,
                        remote_path: &stable_remote.remote_path,
                        remote_size: stable_remote.size,
                        remote_mtime: stable_remote.mtime,
                        local_path: &tr.local_path.display().to_string(),
                        sha256: Some(&tr.sha256),
                        status: "downloaded",
                        bytes_transferred: tr.bytes_transferred,
                        duration_ms: tr.duration_ms,
                        verified_remote_checksum: tr.verified_remote_checksum,
                        error_message: None,
                    });
                }
                Err(MavltBackupError::Cancelled) => {
                    conn.close().await;
                    return Err(MavltBackupError::Cancelled);
                }
                Err(e) => {
                    outcome.files_failed += 1;
                    let msg = e.to_string();
                    if outcome.first_error.is_none() {
                        outcome.first_error = Some(msg.clone());
                    }
                    let _ = self.db.record_transfer(&NewTransfer {
                        run_id,
                        job_id: &job.id,
                        remote_path: &stable_remote.remote_path,
                        remote_size: stable_remote.size,
                        remote_mtime: stable_remote.mtime,
                        local_path: &local_path.display().to_string(),
                        sha256: None,
                        status: "failed",
                        bytes_transferred: 0,
                        duration_ms: 0,
                        verified_remote_checksum: false,
                        error_message: Some(&msg),
                    });
                }
            }
        }

        conn.close().await;
        Ok(outcome)
    }
}

struct AttemptOutcome {
    files_scanned: usize,
    files_downloaded: usize,
    files_skipped: usize,
    files_failed: usize,
    bytes_downloaded: u64,
    first_error: Option<String>,
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let single_line = s.replace(['\r', '\n'], " ");
    let trimmed = single_line.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

fn is_retryable(err: &MavltBackupError) -> bool {
    matches!(
        err,
        MavltBackupError::Ssh(_)
            | MavltBackupError::Sftp(_)
            | MavltBackupError::FileUnstable(_)
            | MavltBackupError::Integrity(_)
            | MavltBackupError::Io(_)
    )
}

fn compute_backoff(attempt: u32, initial_secs: u64, max_secs: u64) -> Duration {
    let base = initial_secs
        .max(1)
        .saturating_mul(1u64.checked_shl(attempt.saturating_sub(1).min(10)).unwrap_or(1024));
    let capped = base.min(max_secs.max(initial_secs).max(1));
    let jitter_max = (capped / 5).max(1);
    let jitter: u64 = rand::thread_rng().gen_range(0..=jitter_max);
    Duration::from_secs(capped + jitter)
}
