use crate::config::{AppConfig, JobConfig, PreExecMode, PreExecTrigger};
use crate::engine::retention::{run_retention, RetentionReport};
use crate::engine::transfer::{
    download_file_atomic_with_progress, ensure_remote_file_stable, resolve_local_path,
};
use crate::error::{Result, MavltBackupError};
use crate::notify::{
    current_hostname, format_bytes, send_desktop_notification, AlertEventKind, AlertPayload,
    Notifier,
};
use crate::security::exec_guard::{
    build_safe_exec_invocation, build_safe_subdir_exec_invocation, redact_exec_output,
    script_fingerprint_sha256,
};
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::SecretStore;
use crate::ssh::client::connect_sftp_with_idle_timeout;
use crate::ssh::matcher::{discover_remote_files, discover_subdir_scripts};
use crate::storage::db::{Database, NewTransfer, RunFinishStats};
use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Semaphore};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobProgress {
    pub job_id: String,
    pub run_id: String,
    pub phase: String,
    pub phase_label: String,
    pub percent: u8,
    pub files_total: usize,
    pub files_done: usize,
    pub current_file: Option<String>,
    pub current_file_bytes: u64,
    pub current_file_total: u64,
    pub bytes_total: u64,
    pub bytes_done: u64,
    pub speed_bps: u64,
    pub pre_exec_total: usize,
    pub pre_exec_done: usize,
    pub pre_exec_current: Option<String>,
    pub started_at: String,
    pub updated_at: String,
}

impl JobProgress {
    fn new(job_id: &str, run_id: &str, started_at: &str) -> Self {
        Self {
            job_id: job_id.to_string(),
            run_id: run_id.to_string(),
            phase: "connecting".into(),
            phase_label: "正在连接服务器…".into(),
            percent: 3,
            files_total: 0,
            files_done: 0,
            current_file: None,
            current_file_bytes: 0,
            current_file_total: 0,
            bytes_total: 0,
            bytes_done: 0,
            speed_bps: 0,
            pre_exec_total: 0,
            pre_exec_done: 0,
            pre_exec_current: None,
            started_at: started_at.to_string(),
            updated_at: Utc::now().to_rfc3339(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveEvent {
    pub timestamp: String,
    pub level: String,
    pub job_id: Option<String>,
    pub run_id: Option<String>,
    pub kind: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<JobProgress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<JobRunSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRunSummary {
    pub run_id: String,
    pub job_id: String,
    pub job_name: String,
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

struct ProgressGuard {
    map: Arc<Mutex<HashMap<String, JobProgress>>>,
    job_id: String,
}

impl Drop for ProgressGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.job_id);
        }
    }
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
    active_progress: Arc<Mutex<HashMap<String, JobProgress>>>,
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
            active_progress: Arc::new(Mutex::new(HashMap::new())),
            events_tx,
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<LiveEvent> {
        self.events_tx.subscribe()
    }

    pub fn get_job_progress(&self, job_id: &str) -> Option<JobProgress> {
        self.active_progress.lock().ok()?.get(job_id).cloned()
    }

    pub fn list_active_progress(&self) -> HashMap<String, JobProgress> {
        self.active_progress
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn update_progress(&self, mut prog: JobProgress) {
        prog.updated_at = Utc::now().to_rfc3339();
        if let Ok(mut guard) = self.active_progress.lock() {
            guard.insert(prog.job_id.clone(), prog.clone());
        }
        let _ = self.events_tx.send(LiveEvent {
            timestamp: Utc::now().to_rfc3339(),
            level: "info".to_string(),
            job_id: Some(prog.job_id.clone()),
            run_id: Some(prog.run_id.clone()),
            kind: "run_progress".to_string(),
            message: prog.phase_label.clone(),
            progress: Some(prog),
            summary: None,
        });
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
            progress: None,
            summary: None,
        });
    }

    fn emit_finished_event(&self, level: &str, summary: &JobRunSummary, message: impl Into<String>) {
        let _ = self.events_tx.send(LiveEvent {
            timestamp: Utc::now().to_rfc3339(),
            level: level.to_string(),
            job_id: Some(summary.job_id.clone()),
            run_id: Some(summary.run_id.clone()),
            kind: "run_finished".to_string(),
            message: message.into(),
            progress: None,
            summary: Some(summary.clone()),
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
        let _progress_guard = ProgressGuard {
            map: self.active_progress.clone(),
            job_id: job.id.clone(),
        };
        let started_iso = run_started_at.to_rfc3339();
        self.update_progress(JobProgress::new(&job.id, &run_id, &started_iso));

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
            let mut rp = self
                .get_job_progress(&job.id)
                .unwrap_or_else(|| JobProgress::new(&job.id, &run_id, &started_iso));
            rp.phase = "retention".into();
            rp.phase_label = "正在执行过期备份清理…".into();
            rp.percent = 97;
            rp.speed_bps = 0;
            self.update_progress(rp);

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

        let summary = JobRunSummary {
            run_id: run_id.clone(),
            job_id: job.id.clone(),
            job_name: job.name.clone(),
            status: status.clone(),
            duration_ms,
            files_scanned,
            files_downloaded,
            files_skipped,
            files_failed,
            bytes_downloaded,
            retention: retention_report,
            error_message: err_msg.clone(),
        };

        let level = if status == "success" { "info" } else { "error" };
        if status == "success" {
            info!(job_id = %job.id, run_id = %run_id, "{summary_msg}");
        } else {
            error!(job_id = %job.id, run_id = %run_id, "{summary_msg}");
        }
        // Drop live progress before broadcasting run_finished so clients see running=false cleanly
        if let Ok(mut guard) = self.active_progress.lock() {
            guard.remove(&job.id);
        }
        self.emit_finished_event(level, &summary, &summary_msg);

        // Native OS desktop completion notification (when enabled in general settings)
        if cfg.general.desktop_notifications && status != "cancelled" {
            let want_desktop = (status == "success" && cfg.general.desktop_notify_on_success)
                || (status != "success" && cfg.general.desktop_notify_on_failure);
            if want_desktop {
                let (title, body) = if status == "success" {
                    (
                        format!("备份完成 · {}", job.name),
                        format!(
                            "新增 {} 份（{}），跳过 {} 份，耗时 {:.1}s",
                            files_downloaded,
                            format_bytes(bytes_downloaded),
                            files_skipped,
                            duration_ms as f64 / 1000.0
                        ),
                    )
                } else {
                    (
                        format!("备份异常 · {}", job.name),
                        err_msg
                            .clone()
                            .map(|e| truncate_preview(&e, 140))
                            .unwrap_or_else(|| {
                                format!("新增 {} 份，失败 {} 份", files_downloaded, files_failed)
                            }),
                    )
                };
                if let Err(e) = send_desktop_notification(&title, &job.ssh.host, &body) {
                    warn!(error = %e, "failed to display OS desktop notification");
                }
            }
        }

        // Dispatch webhook alerts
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

        Ok(summary)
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
        let mut downloaded_in_run: HashSet<String> = HashSet::new();
        let mut cumulative_downloaded: usize = 0;
        let mut cumulative_bytes: u64 = 0;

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
                    &mut downloaded_in_run,
                    cancel,
                )
                .await
            {
                Ok(mut out) if out.files_failed == 0 => {
                    out.files_downloaded += cumulative_downloaded;
                    out.bytes_downloaded += cumulative_bytes;
                    out.files_failed += out.pre_exec_failed;
                    return Ok(out);
                }
                Ok(mut out) => {
                    cumulative_downloaded += out.files_downloaded;
                    cumulative_bytes += out.bytes_downloaded;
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
                        out.files_downloaded = cumulative_downloaded;
                        out.bytes_downloaded = cumulative_bytes;
                        out.files_failed += out.pre_exec_failed;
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
        downloaded_in_run: &mut HashSet<String>,
        cancel: &CancellationToken,
    ) -> Result<AttemptOutcome> {
        let target_policy = cfg.effective_host_key_policy(job);
        let jump_policy = job
            .ssh
            .jump_host
            .as_ref()
            .map(|j| cfg.effective_jump_host_key_policy(j));
        let min_idle_secs = if job.pre_exec.enabled && !*pre_exec_done {
            job.pre_exec.timeout_secs.saturating_add(60)
        } else {
            0
        };

        let started_iso = run_started_at.to_rfc3339();
        let mut prog = self
            .get_job_progress(&job.id)
            .unwrap_or_else(|| JobProgress::new(&job.id, run_id, &started_iso));
        prog.phase = "connecting".into();
        prog.phase_label = format!("正在连接 {}:{}…", job.ssh.host, job.ssh.port);
        prog.percent = 3;
        self.update_progress(prog.clone());

        let conn = connect_sftp_with_idle_timeout(
            &job.ssh,
            target_policy,
            jump_policy,
            min_idle_secs,
            &self.verifier,
            &self.secrets,
        )
        .await?;

        let mut pre_exec_soft_failures: usize = 0;
        let mut pre_exec_first_error: Option<String> = None;
        let mut ran_pre_exec = false;

        if job.pre_exec.enabled && !*pre_exec_done {
            let should_run_pre_exec = match job.pre_exec.trigger {
                PreExecTrigger::Always => true,
                PreExecTrigger::ManualOnly => trigger == "manual",
            };
            if should_run_pre_exec {
                ran_pre_exec = true;
                match job.pre_exec.mode {
                    PreExecMode::PerSubdirScript => {
                        prog.phase = "pre_exec".into();
                        prog.phase_label = "正在扫描多租户目录脚本…".into();
                        prog.percent = 6;
                        self.update_progress(prog.clone());

                        let scripts = match discover_subdir_scripts(
                            &conn.sftp,
                            &job.pre_exec,
                            Some(&job.source.remote_path),
                            conn.io_timeout,
                        )
                        .await
                        {
                            Ok(list) => list,
                            Err(e) => {
                                conn.close().await;
                                return Err(e);
                            }
                        };

                        if scripts.is_empty() {
                            *pre_exec_done = true;
                            self.emit_event(
                                "warn",
                                Some(&job.id),
                                Some(run_id),
                                "pre_exec_skipped",
                                "多租户目录下未发现匹配的 .sh 脚本，跳过前置执行直接扫描备份文件",
                            );
                        } else {
                            let total_scripts = scripts.len();
                            prog.pre_exec_total = total_scripts;
                            prog.pre_exec_done = 0;
                            self.emit_event(
                                "info",
                                Some(&job.id),
                                Some(run_id),
                                "pre_exec_started",
                                format!("发现 {total_scripts} 个租户脚本，开始逐目录执行"),
                            );

                            for (idx, sc) in scripts.iter().enumerate() {
                                if cancel.is_cancelled() {
                                    conn.close().await;
                                    return Err(MavltBackupError::Cancelled);
                                }
                                let tenant_label = format!("{}/{}", sc.subdir_name, sc.script_name);
                                prog.phase = "pre_exec".into();
                                prog.pre_exec_done = idx;
                                prog.pre_exec_current = Some(tenant_label.clone());
                                prog.phase_label = format!(
                                    "正在执行租户脚本 ({}/{}): {}",
                                    idx + 1,
                                    total_scripts,
                                    tenant_label
                                );
                                prog.percent = (6 + ((idx * 19) / total_scripts.max(1))) as u8;
                                self.update_progress(prog.clone());

                                let cmd = match build_safe_subdir_exec_invocation(
                                    &sc.subdir_path,
                                    &sc.script_path,
                                    &job.pre_exec.args,
                                    job.pre_exec.run_in_script_dir,
                                    &cfg.security,
                                ) {
                                    Ok(c) => c,
                                    Err(e) => {
                                        conn.close().await;
                                        return Err(e);
                                    }
                                };

                                self.emit_event(
                                    "info",
                                    Some(&job.id),
                                    Some(run_id),
                                    "pre_exec_tenant_started",
                                    format!(
                                        "开始执行租户脚本 ({}/{}): {}",
                                        idx + 1,
                                        total_scripts,
                                        sc.script_path
                                    ),
                                );

                                let exec_res = conn
                                    .exec_remote(
                                        &cmd,
                                        None,
                                        Duration::from_secs(job.pre_exec.timeout_secs.max(5)),
                                        cancel,
                                    )
                                    .await;

                                match exec_res {
                                    Ok(res) if res.exit_code == 0 => {
                                        let safe_stdout = redact_exec_output(res.stdout.trim());
                                        info!(
                                            job_id = %job.id,
                                            run_id = run_id,
                                            tenant = %sc.subdir_name,
                                            script = %sc.script_path,
                                            duration_ms = res.duration_ms,
                                            "tenant pre_exec succeeded"
                                        );
                                        self.emit_event(
                                            "info",
                                            Some(&job.id),
                                            Some(run_id),
                                            "pre_exec_tenant_finished",
                                            format!(
                                                "租户 [{}] 脚本完成 ({}ms){}",
                                                sc.subdir_name,
                                                res.duration_ms,
                                                if safe_stdout.is_empty() {
                                                    String::new()
                                                } else {
                                                    format!(" · {}", truncate_preview(&safe_stdout, 120))
                                                }
                                            ),
                                        );
                                    }
                                    Ok(res) => {
                                        let safe_stdout = redact_exec_output(res.stdout.trim());
                                        let safe_stderr = redact_exec_output(res.stderr.trim());
                                        let detail = if !safe_stderr.is_empty() {
                                            truncate_preview(&safe_stderr, 320)
                                        } else if !safe_stdout.is_empty() {
                                            truncate_preview(&safe_stdout, 320)
                                        } else {
                                            "no output".to_string()
                                        };
                                        let msg = format!(
                                            "tenant pre_exec ({}) exited with code {} after {}ms: {detail}",
                                            tenant_label, res.exit_code, res.duration_ms
                                        );
                                        error!(
                                            job_id = %job.id,
                                            run_id = run_id,
                                            tenant = %sc.subdir_name,
                                            exit_code = res.exit_code,
                                            "{msg}"
                                        );
                                        self.emit_event(
                                            "error",
                                            Some(&job.id),
                                            Some(run_id),
                                            "pre_exec_tenant_failed",
                                            &msg,
                                        );
                                        if job.pre_exec.continue_on_error {
                                            pre_exec_soft_failures += 1;
                                            if pre_exec_first_error.is_none() {
                                                pre_exec_first_error = Some(msg);
                                            }
                                        } else {
                                            conn.close().await;
                                            return Err(MavltBackupError::RemoteExec(msg));
                                        }
                                    }
                                    Err(MavltBackupError::Cancelled) => {
                                        conn.close().await;
                                        return Err(MavltBackupError::Cancelled);
                                    }
                                    Err(e) => {
                                        let msg = format!("tenant pre_exec ({tenant_label}) failed: {e}");
                                        self.emit_event(
                                            "error",
                                            Some(&job.id),
                                            Some(run_id),
                                            "pre_exec_tenant_failed",
                                            &msg,
                                        );
                                        if job.pre_exec.continue_on_error {
                                            pre_exec_soft_failures += 1;
                                            if pre_exec_first_error.is_none() {
                                                pre_exec_first_error = Some(msg);
                                            }
                                        } else {
                                            conn.close().await;
                                            return Err(e);
                                        }
                                    }
                                }
                                prog.pre_exec_done = idx + 1;
                            }

                            *pre_exec_done = true;
                            prog.pre_exec_current = None;
                            prog.percent = 25;
                            self.update_progress(prog.clone());

                            self.emit_event(
                                if pre_exec_soft_failures == 0 { "info" } else { "warn" },
                                Some(&job.id),
                                Some(run_id),
                                "pre_exec_finished",
                                format!(
                                    "多租户脚本执行完成：成功 {} / {} 个{}",
                                    total_scripts.saturating_sub(pre_exec_soft_failures),
                                    total_scripts,
                                    if pre_exec_soft_failures > 0 {
                                        format!("（失败 {pre_exec_soft_failures} 个）")
                                    } else {
                                        String::new()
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
                    }
                    PreExecMode::ScriptPath | PreExecMode::InlineScript => {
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
                            PreExecMode::PerSubdirScript => unreachable!(),
                        };
                        prog.phase = "pre_exec".into();
                        prog.phase_label = format!("正在执行远程脚本：{mode_label}");
                        prog.pre_exec_total = 1;
                        prog.pre_exec_done = 0;
                        prog.pre_exec_current = Some(mode_label.clone());
                        prog.percent = 12;
                        self.update_progress(prog.clone());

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
                                prog.pre_exec_done = 1;
                                prog.pre_exec_current = None;
                                prog.percent = 25;
                                self.update_progress(prog.clone());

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
                    }
                }
            } else {
                *pre_exec_done = true;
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

        let dl_base_pct: u8 = if ran_pre_exec { 25 } else { 10 };
        prog.phase = "scanning".into();
        prog.phase_label = "正在扫描服务器备份文件…".into();
        prog.percent = dl_base_pct;
        self.update_progress(prog.clone());

        let discovered = discover_remote_files(&conn.sftp, &job.source, conn.io_timeout).await;
        let files = match discovered {
            Ok(f) => f,
            Err(e) => {
                conn.close().await;
                return Err(e);
            }
        };

        let total_files = files.len();
        let total_bytes: u64 = files.iter().map(|f| f.size).sum();
        prog.phase = "downloading".into();
        prog.files_total = total_files;
        prog.files_done = 0;
        prog.bytes_total = total_bytes;
        prog.bytes_done = 0;
        prog.phase_label = if total_files == 0 {
            "未发现新的备份文件".into()
        } else {
            format!("已发现 {total_files} 个文件（共 {}），准备抓取…", format_bytes(total_bytes))
        };
        prog.percent = if total_files == 0 { 95 } else { dl_base_pct };
        self.update_progress(prog.clone());

        let mut outcome = AttemptOutcome {
            files_scanned: total_files,
            files_downloaded: 0,
            files_skipped: 0,
            files_failed: 0,
            pre_exec_failed: pre_exec_soft_failures,
            bytes_downloaded: 0,
            first_error: pre_exec_first_error,
        };

        let mut completed_bytes: u64 = 0;
        let dl_span = (95u8).saturating_sub(dl_base_pct) as f64;
        let compute_dl_pct = |done_files: usize, done_bytes: u64| -> u8 {
            let ratio = if total_bytes > 0 {
                (done_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0)
            } else if total_files > 0 {
                (done_files as f64 / total_files as f64).clamp(0.0, 1.0)
            } else {
                1.0
            };
            (dl_base_pct as f64 + ratio * dl_span).round().clamp(0.0, 95.0) as u8
        };

        for (file_idx, remote) in files.into_iter().enumerate() {
            if cancel.is_cancelled() {
                conn.close().await;
                return Err(MavltBackupError::Cancelled);
            }

            // Skip files already downloaded in an earlier retry attempt of this same run
            if downloaded_in_run.contains(&remote.remote_path) {
                completed_bytes = completed_bytes.saturating_add(remote.size);
                prog.files_done = file_idx + 1;
                prog.bytes_done = completed_bytes;
                prog.percent = compute_dl_pct(prog.files_done, prog.bytes_done);
                self.update_progress(prog.clone());
                continue;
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
                            completed_bytes = completed_bytes.saturating_add(remote.size);
                            prog.files_done = file_idx + 1;
                            prog.bytes_done = completed_bytes;
                            prog.current_file = Some(remote.relative_path.clone());
                            prog.phase_label = format!(
                                "已跳过未变化文件 ({}/{}): {}",
                                file_idx + 1,
                                total_files,
                                remote.relative_path
                            );
                            prog.speed_bps = 0;
                            prog.percent = compute_dl_pct(prog.files_done, prog.bytes_done);
                            self.update_progress(prog.clone());
                            continue;
                        }
                    }
                }
            }

            prog.phase = "downloading".into();
            prog.current_file = Some(remote.relative_path.clone());
            prog.current_file_bytes = 0;
            prog.current_file_total = remote.size;
            prog.phase_label = format!(
                "正在检查文件稳定性 ({}/{}): {}",
                file_idx + 1,
                total_files,
                remote.relative_path
            );
            prog.speed_bps = 0;
            self.update_progress(prog.clone());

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
                    completed_bytes = completed_bytes.saturating_add(remote.size);
                    prog.files_done = file_idx + 1;
                    prog.bytes_done = completed_bytes;
                    prog.percent = compute_dl_pct(prog.files_done, prog.bytes_done);
                    self.update_progress(prog.clone());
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
                    completed_bytes = completed_bytes.saturating_add(stable_remote.size);
                    prog.files_done = file_idx + 1;
                    prog.bytes_done = completed_bytes;
                    prog.percent = compute_dl_pct(prog.files_done, prog.bytes_done);
                    self.update_progress(prog.clone());
                    continue;
                }
            };

            let runner_ref = self;
            let base_bytes = completed_bytes;
            let file_label = stable_remote.relative_path.clone();
            let mut file_prog = prog.clone();
            match download_file_atomic_with_progress(
                &conn.sftp,
                &stable_remote,
                &local_path,
                &job.source,
                &job.destination,
                conn.io_timeout,
                cancel,
                |file_done, file_total, speed_bps| {
                    let cur_total_done = base_bytes.saturating_add(file_done);
                    file_prog.phase = "downloading".into();
                    file_prog.files_done = file_idx;
                    file_prog.current_file = Some(file_label.clone());
                    file_prog.current_file_bytes = file_done;
                    file_prog.current_file_total = file_total;
                    file_prog.bytes_done = cur_total_done.min(total_bytes.max(cur_total_done));
                    file_prog.speed_bps = speed_bps;
                    file_prog.percent = compute_dl_pct(file_idx, cur_total_done);
                    file_prog.phase_label = format!(
                        "正在抓取 ({}/{}): {}",
                        file_idx + 1,
                        total_files,
                        file_label
                    );
                    runner_ref.update_progress(file_prog.clone());
                },
            )
            .await
            {
                Ok(tr) => {
                    downloaded_in_run.insert(stable_remote.remote_path.clone());
                    outcome.files_downloaded += 1;
                    outcome.bytes_downloaded += tr.bytes_transferred;
                    completed_bytes = completed_bytes.saturating_add(stable_remote.size);
                    prog.files_done = file_idx + 1;
                    prog.bytes_done = completed_bytes;
                    prog.current_file_bytes = stable_remote.size;
                    prog.current_file_total = stable_remote.size;
                    prog.speed_bps = 0;
                    prog.percent = compute_dl_pct(prog.files_done, prog.bytes_done);
                    self.update_progress(prog.clone());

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
                    completed_bytes = completed_bytes.saturating_add(stable_remote.size);
                    prog.files_done = file_idx + 1;
                    prog.bytes_done = completed_bytes;
                    prog.speed_bps = 0;
                    prog.percent = compute_dl_pct(prog.files_done, prog.bytes_done);
                    self.update_progress(prog.clone());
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
    pre_exec_failed: usize,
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
