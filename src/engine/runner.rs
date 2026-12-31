use crate::config::{AppConfig, JobConfig, PreExecMode, PreExecTrigger};
use crate::engine::retention::{run_retention_checked, RetentionReport};
use crate::engine::transfer::{
    build_source_identity, check_available_disk_space, download_file_atomic_with_crypto,
    ensure_remote_file_stable, evaluate_dedup, reconcile_pending_transfers,
    remove_pending_ledger_record, resolve_local_path, verify_or_init_destination_identity,
    write_pending_ledger_record, BackupEncryptionRuntime, DedupDecision, PendingLedgerRecord,
    ReconcileReport,
};
use crate::error::{MavltBackupError, Result};
use crate::notify::{
    anonymize_job_id, current_hostname, format_bytes, send_desktop_notification, AlertEventKind,
    AlertPayload, Notifier,
};
use crate::platform::{is_job_locked, JobExecutionLock};
use crate::security::authz::{
    authorize_backup_job_runtime, authorize_secret_ref_for_backup_encryption,
};
use crate::security::backup_crypto::BackupRecoveryKey;
use crate::security::exec_guard::{
    build_safe_exec_invocation_for_os, build_safe_subdir_exec_invocation_for_os,
    redact_exec_output, script_fingerprint_sha256,
};
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::SecretStore;
use crate::ssh::client::connect_sftp_with_idle_timeout;
use crate::ssh::matcher::{discover_remote_files_for_os, discover_subdir_scripts_for_os};
use crate::storage::db::{Database, NewTransfer, RunFinishStats, TransferExtraMeta};
use chrono::Utc;
use futures::stream::{self, StreamExt};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Semaphore};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;

const NO_MATCHES_REASON: &str = "no_matches";
const NO_MATCHES_USER_MSG: &str = "未匹配到备份文件，已暂停自动清理";
const CONNECTING_LABEL: &str = "正在连接服务器…";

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
            phase_label: CONNECTING_LABEL.into(),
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

impl JobRunSummary {
    // Native notifications can appear on a locked screen. Use only a short
    // reference and counters, since even the job name may be an SSH address.
    fn desktop_notification(&self) -> (&'static str, String, String) {
        let job_ref = anonymize_job_id(&self.job_id);
        let seconds = self.duration_ms as f64 / 1000.0;
        if self.status == "success" {
            let body = format!(
                "新增 {} 份（{}），跳过 {} 份，耗时 {seconds:.1} 秒",
                self.files_downloaded,
                format_bytes(self.bytes_downloaded),
                self.files_skipped,
            );
            return ("备份完成", job_ref, body);
        }
        let stats = if self.files_failed > 0 {
            format!(
                "新增 {} 份，失败 {} 份",
                self.files_downloaded, self.files_failed
            )
        } else {
            format!("耗时 {seconds:.1} 秒")
        };
        (
            "备份异常",
            job_ref,
            format!("{stats}。请在工作台查看抓取记录。"),
        )
    }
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

struct CancelGuard {
    map: Arc<Mutex<HashMap<String, CancellationToken>>>,
    job_id: String,
}

impl Drop for CancelGuard {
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
    locks_dir: PathBuf,
    active_progress: Arc<Mutex<HashMap<String, JobProgress>>>,
    active_cancels: Arc<Mutex<HashMap<String, CancellationToken>>>,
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
        let locks_dir = db.locks_dir().map(|p| p.to_path_buf()).unwrap_or_else(|| {
            std::env::temp_dir().join(format!("mavltbackup-locks-{}", Uuid::new_v4().simple()))
        });
        Self::new_with_locks_dir(
            db,
            secrets,
            verifier,
            notifier,
            max_concurrent_jobs,
            locks_dir,
        )
    }

    pub fn new_with_locks_dir(
        db: Arc<Database>,
        secrets: SecretStore,
        verifier: HostKeyVerifier,
        notifier: Notifier,
        max_concurrent_jobs: usize,
        locks_dir: PathBuf,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(512);
        Self {
            db,
            secrets,
            verifier,
            notifier,
            global_sem: Arc::new(Semaphore::new(max_concurrent_jobs.max(1))),
            locks_dir,
            active_progress: Arc::new(Mutex::new(HashMap::new())),
            active_cancels: Arc::new(Mutex::new(HashMap::new())),
            events_tx,
        }
    }

    /// Requests cooperative cancellation of a currently running or queued job by ID.
    /// Returns `true` if a live execution handle was found and signalled.
    pub fn cancel_job(&self, job_id: &str) -> bool {
        let token = self
            .active_cancels
            .lock()
            .ok()
            .and_then(|g| g.get(job_id).cloned());
        if let Some(tok) = token {
            tok.cancel();
            true
        } else {
            false
        }
    }

    pub fn locks_dir(&self) -> &Path {
        &self.locks_dir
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

    fn emit_finished_event(
        &self,
        level: &str,
        summary: &JobRunSummary,
        message: impl Into<String>,
    ) {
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
        is_job_locked(&self.locks_dir, job_id)
    }

    pub fn try_acquire_job_lock(&self, job: &JobConfig) -> Result<JobExecutionLock> {
        JobExecutionLock::acquire(&self.locks_dir, &job.id, &job.destination.local_dir)
    }

    pub fn reconcile_job_ledger(&self, job: &JobConfig) -> ReconcileReport {
        reconcile_pending_transfers(&self.db, job)
    }

    async fn record_transfer_with_retry(&self, t: &NewTransfer<'_>) -> Result<i64> {
        self.record_transfer_with_meta_retry(
            t,
            &TransferExtraMeta {
                local_size: t.remote_size,
                ..Default::default()
            },
        )
        .await
    }

    async fn record_transfer_with_meta_retry(
        &self,
        t: &NewTransfer<'_>,
        extra: &TransferExtraMeta<'_>,
    ) -> Result<i64> {
        let mut last_err = None;
        for attempt in 0..3u8 {
            match self.db.record_transfer_with_meta(t, extra) {
                Ok(id) => return Ok(id),
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 2 {
                        sleep(Duration::from_millis(120 * (attempt as u64 + 1))).await;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            MavltBackupError::Database("failed to record transfer after retries".into())
        }))
    }

    pub async fn run_job(
        &self,
        cfg: &AppConfig,
        job: &JobConfig,
        trigger: &str,
        cancel: CancellationToken,
    ) -> Result<JobRunSummary> {
        let job_guard = self.try_acquire_job_lock(job)?;
        self.run_job_with_lock(cfg, job, trigger, cancel, job_guard)
            .await
    }

    pub async fn run_job_with_lock(
        &self,
        cfg: &AppConfig,
        job: &JobConfig,
        trigger: &str,
        cancel: CancellationToken,
        _job_guard: JobExecutionLock,
    ) -> Result<JobRunSummary> {
        let job_cancel = cancel.child_token();
        if let Ok(mut guard) = self.active_cancels.lock() {
            guard.insert(job.id.clone(), job_cancel.clone());
        }
        let _cancel_guard = CancelGuard {
            map: self.active_cancels.clone(),
            job_id: job.id.clone(),
        };

        let _global_permit = tokio::select! {
            _ = job_cancel.cancelled() => return Err(MavltBackupError::Cancelled),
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

        let job_ref = anonymize_job_id(&job.id);
        info!(
            job_ref = %job_ref,
            run_id = %run_id,
            trigger = trigger,
            "starting backup job run"
        );
        self.emit_event(
            "info",
            Some(&job.id),
            Some(&run_id),
            "run_started",
            format!("开始备份 {job_ref}（{trigger}）"),
        );

        // Reconcile any previously landed files whose SQLite ledger commit failed earlier (offloaded from Tokio worker)
        let rec_report = {
            let runner_c = self.clone();
            let job_c = job.clone();
            tokio::task::spawn_blocking(move || runner_c.reconcile_job_ledger(&job_c))
                .await
                .unwrap_or_default()
        };
        let mut reconcile_had_failure = false;
        if rec_report.reconciled > 0 {
            info!(
                job_id = %job.id,
                run_id = %run_id,
                reconciled = rec_report.reconciled,
                "reconciled pending disk-to-ledger transfer record(s)"
            );
            self.emit_event(
                "info",
                Some(&job.id),
                Some(&run_id),
                "ledger_reconciled",
                format!(
                    "对账补录了 {} 条此前已落盘但未入账的备份记录",
                    rec_report.reconciled
                ),
            );
        }
        if rec_report.failed > 0 {
            reconcile_had_failure = true;
            let detail = rec_report.errors.join("; ");
            warn!(
                job_id = %job.id,
                run_id = %run_id,
                failed = rec_report.failed,
                error = %detail,
                "pending ledger reconciliation had errors; auto-retention will be blocked"
            );
            self.emit_event(
                "error",
                Some(&job.id),
                Some(&run_id),
                "ledger_reconcile_failed",
                format!("待对账备份记录校验或入账失败：{detail}"),
            );
        }

        let attempt_res = self
            .execute_with_retries(cfg, job, trigger, &run_id, run_started_at, &job_cancel)
            .await;

        let mut files_scanned = 0usize;
        let mut files_downloaded = 0usize;
        let mut files_skipped = 0usize;
        let mut files_failed = 0usize;
        let mut bytes_downloaded = 0u64;
        let mut is_no_matches = false;
        let mut ledger_write_failed = reconcile_had_failure;
        let mut security_or_crypto_failed = false;
        let status: String;
        let err_msg: Option<String>;

        match attempt_res {
            Ok(outcome) => {
                files_scanned = outcome.files_scanned;
                files_downloaded = outcome.files_downloaded;
                files_skipped = outcome.files_skipped;
                files_failed = outcome.files_failed;
                bytes_downloaded = outcome.bytes_downloaded;
                is_no_matches = outcome.stop_reason == Some(NO_MATCHES_REASON);
                ledger_write_failed |= outcome.ledger_write_failed;
                err_msg = outcome.first_error;
                status = if is_no_matches {
                    if files_downloaded > 0 || files_skipped > 0 {
                        "partial".into()
                    } else {
                        "failed".into()
                    }
                } else if files_failed == 0 {
                    "success".into()
                } else if files_downloaded > 0 || files_skipped > 0 {
                    "partial".into()
                } else {
                    "failed".into()
                };
            }
            Err(MavltBackupError::Cancelled) => {
                status = "cancelled".into();
                err_msg = Some(if cancel.is_cancelled() {
                    "run cancelled by shutdown signal".into()
                } else {
                    "run cancelled by user".into()
                });
            }
            Err(e) => {
                if matches!(
                    e,
                    MavltBackupError::Security(_) | MavltBackupError::Secret(_)
                ) {
                    security_or_crypto_failed = true;
                }
                status = "failed".into();
                err_msg = Some(e.to_string());
            }
        }

        // Execute N-day retention policy (strictly forbidden on no_matches, ledger write failure,
        // security/encryption/mountpoint failures, or when destructive ops pause is enabled!)
        let mut retention_report: Option<RetentionReport> = None;
        let mut retention_error: Option<String> = None;
        let destructive_paused = self.db.is_destructive_ops_paused();
        let should_prune = job.retention.enabled
            && !destructive_paused
            && !is_no_matches
            && !ledger_write_failed
            && !security_or_crypto_failed
            && !(job.destination.encrypt_local && status != "success")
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

            let retention_res = {
                let db_c = self.db.clone();
                let secrets_c = self.secrets.clone();
                let job_c = job.clone();
                let run_id_c = run_id.clone();
                let stale_hours = cfg.general.stale_part_hours;
                tokio::task::spawn_blocking(move || {
                    run_retention_checked(
                        &db_c,
                        Some(&secrets_c),
                        &job_c,
                        Some(&run_id_c),
                        stale_hours,
                        false,
                        None,
                        false,
                        Utc::now(),
                    )
                })
                .await
                .map_err(|e| {
                    MavltBackupError::Io(std::io::Error::other(format!(
                        "retention task error: {e}"
                    )))
                })
                .and_then(|r| r)
            };
            match retention_res {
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
                    if rep.anomaly_frozen {
                        let msg = rep.warning.clone().unwrap_or_else(|| {
                            "大批量删除保护触发：本次自动清理已冻结，请人工预演核对后确认执行"
                                .into()
                        });
                        self.emit_event(
                            "warn",
                            Some(&job.id),
                            Some(&run_id),
                            "retention_frozen",
                            msg.clone(),
                        );
                        retention_error = Some(msg);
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
        // Drop live progress, cancel entry, global concurrency permit, and job file lock
        // BEFORE slow network/desktop notification dispatch so alerts never starve backup slots.
        if let Ok(mut guard) = self.active_progress.lock() {
            guard.remove(&job.id);
        }
        self.emit_finished_event(level, &summary, &summary_msg);
        drop(_progress_guard);
        drop(_cancel_guard);
        drop(_global_permit);
        drop(_job_guard);

        // Native OS desktop completion notification (when enabled in general settings)
        if cfg.general.desktop_notifications && status != "cancelled" {
            let want_desktop = (status == "success" && cfg.general.desktop_notify_on_success)
                || (status != "success" && cfg.general.desktop_notify_on_failure);
            if want_desktop {
                let (title, subtitle, body) = summary.desktop_notification();
                match send_desktop_notification(title, &subtitle, &body).await {
                    Ok(()) => {
                        let _ = self.db.record_audit(
                            "system",
                            "notify",
                            "notify.desktop",
                            &subtitle,
                            "success",
                            Some(&format!("status={status}")),
                        );
                    }
                    Err(e) => {
                        let _ = self.db.record_audit(
                            "system",
                            "notify",
                            "notify.desktop",
                            &subtitle,
                            "failed",
                            Some(&format!("status={status} error={e}")),
                        );
                        warn!(error = %e, "failed to display OS desktop notification");
                    }
                }
            }
        }

        // Dispatch webhook & SMTP email alerts
        if (!cfg.notifications.is_empty() || cfg.email.enabled) && status != "cancelled" {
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
                findings: Vec::new(),
            };
            self.notifier
                .dispatch_all_with_email(&cfg.notifications, &cfg.email, &alert)
                .await;

            if let Some(ref rerr) = retention_error {
                let ret_alert = AlertPayload {
                    event: AlertEventKind::RetentionError,
                    message: format!("Retention cleanup error: {rerr}"),
                    ..alert
                };
                self.notifier
                    .dispatch_all_with_email(&cfg.notifications, &cfg.email, &ret_alert)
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
        let mut downloaded_in_run: HashSet<(String, u64, i64, String)> = HashSet::new();
        let mut cumulative_scanned: usize = 0;
        let mut cumulative_downloaded: usize = 0;
        let mut prior_skipped: usize = 0;
        let mut prior_failed_files: usize = 0;
        let mut prior_first_error: Option<String> = None;
        let mut pre_exec_failed_total: usize = 0;
        let mut cumulative_bytes: u64 = 0;
        let mut ledger_write_failed_any = false;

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
                Ok(mut out) if out.stop_reason == Some(NO_MATCHES_REASON) => {
                    warn!(
                        job_id = %job.id,
                        run_id = run_id,
                        reason = NO_MATCHES_REASON,
                        attempt = attempt,
                        "remote scan succeeded with zero matching files; halting without pruning"
                    );
                    if cumulative_downloaded > 0 || prior_skipped > 0 {
                        return Ok(AttemptOutcome {
                            files_scanned: cumulative_scanned.max(out.files_scanned),
                            files_downloaded: cumulative_downloaded,
                            files_skipped: prior_skipped,
                            files_failed: prior_failed_files.max(1)
                                + pre_exec_failed_total
                                + out.pre_exec_failed,
                            pre_exec_failed: 0,
                            bytes_downloaded: cumulative_bytes,
                            first_error: prior_first_error.or(out.first_error),
                            stop_reason: Some(NO_MATCHES_REASON),
                            ledger_write_failed: ledger_write_failed_any || out.ledger_write_failed,
                        });
                    }
                    out.files_failed += out.pre_exec_failed + pre_exec_failed_total;
                    out.ledger_write_failed |= ledger_write_failed_any;
                    if out.first_error.is_none() {
                        out.first_error =
                            prior_first_error.or_else(|| Some(NO_MATCHES_USER_MSG.into()));
                    }
                    return Ok(out);
                }
                Ok(mut out) if out.files_failed == 0 => {
                    out.files_downloaded += cumulative_downloaded;
                    out.bytes_downloaded += cumulative_bytes;
                    out.files_failed += out.pre_exec_failed + pre_exec_failed_total;
                    out.ledger_write_failed |= ledger_write_failed_any;
                    if out.first_error.is_none() && out.files_failed > 0 {
                        out.first_error = prior_first_error;
                    }
                    return Ok(out);
                }
                Ok(mut out) => {
                    cumulative_scanned = cumulative_scanned.max(out.files_scanned);
                    cumulative_downloaded += out.files_downloaded;
                    prior_skipped = out.files_skipped;
                    prior_failed_files = out.files_failed;
                    pre_exec_failed_total += out.pre_exec_failed;
                    cumulative_bytes += out.bytes_downloaded;
                    ledger_write_failed_any |= out.ledger_write_failed;
                    if prior_first_error.is_none() {
                        prior_first_error = out.first_error.clone();
                    }
                    // Partial file failure: retry if attempts remain (already downloaded files will be idempotently skipped!)
                    if attempt < max_attempts {
                        // Also try reconciling any pending ledger entries before the next retry
                        let _ = self.reconcile_job_ledger(job);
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
                        out.files_failed += pre_exec_failed_total;
                        out.ledger_write_failed |= ledger_write_failed_any;
                        if out.first_error.is_none() {
                            out.first_error = prior_first_error;
                        }
                        return Ok(out);
                    }
                }
                Err(e) => {
                    if !is_retryable(&e) || attempt >= max_attempts {
                        if cumulative_downloaded > 0 || prior_skipped > 0 {
                            return Ok(AttemptOutcome {
                                files_scanned: cumulative_scanned.max(
                                    cumulative_downloaded + prior_skipped + prior_failed_files,
                                ),
                                files_downloaded: cumulative_downloaded,
                                files_skipped: prior_skipped,
                                files_failed: prior_failed_files.max(1) + pre_exec_failed_total,
                                pre_exec_failed: 0,
                                bytes_downloaded: cumulative_bytes,
                                first_error: prior_first_error.or_else(|| Some(e.to_string())),
                                stop_reason: None,
                                ledger_write_failed: ledger_write_failed_any,
                            });
                        }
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

        Err(last_err
            .unwrap_or_else(|| MavltBackupError::Ssh("all retry attempts exhausted".into())))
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
        downloaded_in_run: &mut HashSet<(String, u64, i64, String)>,
        cancel: &CancellationToken,
    ) -> Result<AttemptOutcome> {
        // Enforce S4 backup identity security posture (read-only default, no root by default,
        // secret purpose+host binding, explicit pre_exec authorization) BEFORE opening SSH!
        authorize_backup_job_runtime(cfg, &self.db, job)?;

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
        // Verify mountpoint / external volume identity BEFORE connecting or writing!
        verify_or_init_destination_identity(&self.db, job, true)?;

        // For encrypted jobs, validate binding & resolve/parse recovery key BEFORE downloading
        // a single byte! On failure, zero plaintext touches disk and auto-retention is suspended.
        let resolved_encryption: Option<(BackupRecoveryKey, String, String)> =
            if job.destination.encrypt_local {
                let key_ref = job
                    .destination
                    .encryption_key_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        MavltBackupError::Security(
                            "encrypt_local=true requires destination.encryption_key_ref".into(),
                        )
                    })?;
                authorize_secret_ref_for_backup_encryption(&self.db, key_ref)?;
                let raw_key = self.secrets.resolve(key_ref)?;
                let rk = BackupRecoveryKey::parse(raw_key.expose())?;
                let key_ver = rk.key_fingerprint();
                Some((rk, key_ref.to_string(), key_ver))
            } else {
                None
            };

        let mut prog = self
            .get_job_progress(&job.id)
            .unwrap_or_else(|| JobProgress::new(&job.id, run_id, &started_iso));
        prog.phase = "connecting".into();
        prog.phase_label = CONNECTING_LABEL.into();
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
        let source_identity = build_source_identity(
            &job.ssh,
            conn.host_key
                .as_ref()
                .map(|h| h.fingerprint_sha256.as_str()),
        );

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

                        let scripts = match discover_subdir_scripts_for_os(
                            &conn.sftp,
                            job.os,
                            &job.pre_exec,
                            Some(&job.source.remote_path),
                            &job.source.exclude_subdirs,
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
                            let ext_hint = if job.os.is_windows() {
                                ".ps1 / .bat"
                            } else {
                                ".sh"
                            };
                            self.emit_event(
                                "warn",
                                Some(&job.id),
                                Some(run_id),
                                "pre_exec_skipped",
                                format!(
                                    "多租户目录下未发现匹配的 {ext_hint} 脚本，跳过前置执行直接扫描备份文件"
                                ),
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

                            let max_parallel = job.pre_exec.max_parallel.clamp(1, 8);
                            if max_parallel <= 1 {
                                for (idx, sc) in scripts.iter().enumerate() {
                                    if cancel.is_cancelled() {
                                        conn.close().await;
                                        return Err(MavltBackupError::Cancelled);
                                    }
                                    let tenant_label =
                                        format!("{}/{}", sc.subdir_name, sc.script_name);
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

                                    let (cmd, stdin_bytes) =
                                        match build_safe_subdir_exec_invocation_for_os(
                                            job.os,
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
                                            stdin_bytes.as_deref(),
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
                                                        format!(
                                                            " · {}",
                                                            truncate_preview(&safe_stdout, 120)
                                                        )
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
                                            let msg = format!(
                                                "tenant pre_exec ({tenant_label}) failed: {e}"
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
                                                return Err(e);
                                            }
                                        }
                                    }
                                    prog.pre_exec_done = idx + 1;
                                }
                            } else {
                                let mut prepared = Vec::with_capacity(total_scripts);
                                for (idx, sc) in scripts.into_iter().enumerate() {
                                    let (cmd, stdin_bytes) =
                                        match build_safe_subdir_exec_invocation_for_os(
                                            job.os,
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
                                    prepared.push((idx, sc, cmd, stdin_bytes));
                                }

                                let child_cancel = cancel.child_token();
                                let exec_timeout =
                                    Duration::from_secs(job.pre_exec.timeout_secs.max(5));
                                let conn_ref = &conn;
                                let runner_ref = self;
                                let job_id_ref = job.id.as_str();
                                let mut completed = 0usize;
                                let mut fatal_err: Option<MavltBackupError> = None;

                                prog.phase = "pre_exec".into();
                                prog.pre_exec_done = 0;
                                prog.pre_exec_current =
                                    Some(format!("并发 {max_parallel} 通道执行中"));
                                prog.phase_label = format!(
                                    "正在并发执行租户脚本 (0/{total_scripts}, 并发 {max_parallel})"
                                );
                                prog.percent = 6;
                                self.update_progress(prog.clone());

                                let mut futs = stream::iter(prepared)
                                    .map(|(idx, sc, cmd, stdin_bytes)| {
                                        let cancel_c = child_cancel.clone();
                                        async move {
                                            if cancel_c.is_cancelled() {
                                                return (idx, sc, Err(MavltBackupError::Cancelled));
                                            }
                                            runner_ref.emit_event(
                                                "info",
                                                Some(job_id_ref),
                                                Some(run_id),
                                                "pre_exec_tenant_started",
                                                format!(
                                                    "开始执行租户脚本 ({}/{}): {}",
                                                    idx + 1,
                                                    total_scripts,
                                                    sc.script_path
                                                ),
                                            );
                                            let res = conn_ref
                                                .exec_remote(
                                                    &cmd,
                                                    stdin_bytes.as_deref(),
                                                    exec_timeout,
                                                    &cancel_c,
                                                )
                                                .await;
                                            (idx, sc, res)
                                        }
                                    })
                                    .buffer_unordered(max_parallel);

                                while let Some((_idx, sc, exec_res)) = futs.next().await {
                                    let tenant_label =
                                        format!("{}/{}", sc.subdir_name, sc.script_name);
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
                                                        format!(
                                                            " · {}",
                                                            truncate_preview(&safe_stdout, 120)
                                                        )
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
                                            } else if fatal_err.is_none() {
                                                fatal_err = Some(MavltBackupError::RemoteExec(msg));
                                                child_cancel.cancel();
                                            }
                                        }
                                        Err(MavltBackupError::Cancelled) => {
                                            if fatal_err.is_none() {
                                                fatal_err = Some(MavltBackupError::Cancelled);
                                            }
                                        }
                                        Err(e) => {
                                            let msg = format!(
                                                "tenant pre_exec ({tenant_label}) failed: {e}"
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
                                            } else if fatal_err.is_none() {
                                                fatal_err = Some(e);
                                                child_cancel.cancel();
                                            }
                                        }
                                    }
                                    completed += 1;
                                    prog.pre_exec_done = completed;
                                    prog.phase_label = format!(
                                        "正在并发执行租户脚本 ({completed}/{total_scripts}, 并发 {max_parallel})"
                                    );
                                    prog.percent =
                                        (6 + ((completed * 19) / total_scripts.max(1))) as u8;
                                    self.update_progress(prog.clone());
                                }
                                drop(futs);
                                if let Some(err) = fatal_err {
                                    conn.close().await;
                                    return Err(err);
                                }
                            }

                            *pre_exec_done = true;
                            prog.pre_exec_current = None;
                            prog.percent = 25;
                            self.update_progress(prog.clone());

                            self.emit_event(
                                if pre_exec_soft_failures == 0 {
                                    "info"
                                } else {
                                    "warn"
                                },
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
                        let (cmd, stdin_bytes) = match build_safe_exec_invocation_for_os(
                            job.os,
                            &job.pre_exec,
                            &cfg.security,
                        ) {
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
                            PreExecMode::PerSubdirScript => "per_subdir_script".to_string(),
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
                    format!("Pre-exec skipped for trigger '{trigger}' (configured as manual_only)"),
                );
            }
        }

        let dl_base_pct: u8 = if ran_pre_exec { 25 } else { 10 };
        prog.phase = "scanning".into();
        prog.phase_label = "正在扫描服务器备份文件…".into();
        prog.percent = dl_base_pct;
        self.update_progress(prog.clone());

        let discovered =
            discover_remote_files_for_os(&conn.sftp, job.os, &job.source, conn.io_timeout).await;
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
            NO_MATCHES_USER_MSG.into()
        } else {
            format!(
                "已发现 {total_files} 个文件（共 {}），准备抓取…",
                format_bytes(total_bytes)
            )
        };
        prog.percent = if total_files == 0 { 95 } else { dl_base_pct };
        self.update_progress(prog.clone());

        if total_files == 0 {
            conn.close().await;
            let no_match_err = match pre_exec_first_error {
                Some(pe) => format!("{NO_MATCHES_USER_MSG}（前置脚本异常：{pe}）"),
                None => NO_MATCHES_USER_MSG.to_string(),
            };
            return Ok(AttemptOutcome {
                files_scanned: 0,
                files_downloaded: 0,
                files_skipped: 0,
                files_failed: 0,
                pre_exec_failed: pre_exec_soft_failures,
                bytes_downloaded: 0,
                first_error: Some(no_match_err),
                stop_reason: Some(NO_MATCHES_REASON),
                ledger_write_failed: false,
            });
        }

        let mut outcome = AttemptOutcome {
            files_scanned: total_files,
            files_downloaded: 0,
            files_skipped: 0,
            files_failed: 0,
            pre_exec_failed: pre_exec_soft_failures,
            bytes_downloaded: 0,
            first_error: pre_exec_first_error,
            stop_reason: None,
            ledger_write_failed: false,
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
            (dl_base_pct as f64 + ratio * dl_span)
                .round()
                .clamp(0.0, 95.0) as u8
        };

        for (file_idx, remote) in files.into_iter().enumerate() {
            if cancel.is_cancelled() {
                conn.close().await;
                return Err(MavltBackupError::Cancelled);
            }

            // Skip files whose exact version+source already succeeded in an earlier retry of this run
            let run_file_key = (
                remote.remote_path.clone(),
                remote.size,
                remote.mtime,
                source_identity.clone(),
            );
            if downloaded_in_run.contains(&run_file_key) {
                completed_bytes = completed_bytes.saturating_add(remote.size);
                prog.files_done = file_idx + 1;
                prog.bytes_done = completed_bytes;
                prog.percent = compute_dl_pct(prog.files_done, prog.bytes_done);
                self.update_progress(prog.clone());
                continue;
            }

            // Shared config-aware deduplication check (source identity + current root/layout + size + checksum)
            match evaluate_dedup(&self.db, job, &remote, &source_identity) {
                Ok(DedupDecision::Skip(prev)) => {
                    if let Err(e) = self
                        .record_transfer_with_retry(&NewTransfer {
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
                            source_identity: Some(&source_identity),
                        })
                        .await
                    {
                        outcome.files_failed += 1;
                        outcome.ledger_write_failed = true;
                        let msg = format!(
                            "failed recording skipped transfer ledger for '{}': {e}",
                            prev.local_path
                        );
                        error!(job_id = %job.id, run_id = run_id, "{msg}");
                        if outcome.first_error.is_none() {
                            outcome.first_error = Some(msg);
                        }
                    } else {
                        outcome.files_skipped += 1;
                    }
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
                Ok(DedupDecision::Fetch(_miss_reason)) => {}
                Err(e) => {
                    outcome.files_failed += 1;
                    let msg = format!("dedup ledger query failed: {e}");
                    if outcome.first_error.is_none() {
                        outcome.first_error = Some(msg.clone());
                    }
                    completed_bytes = completed_bytes.saturating_add(remote.size);
                    prog.files_done = file_idx + 1;
                    prog.bytes_done = completed_bytes;
                    prog.percent = compute_dl_pct(prog.files_done, prog.bytes_done);
                    self.update_progress(prog.clone());
                    continue;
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
                    if let Err(db_err) = self
                        .record_transfer_with_retry(&NewTransfer {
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
                            source_identity: Some(&source_identity),
                        })
                        .await
                    {
                        outcome.ledger_write_failed = true;
                        error!(
                            job_id = %job.id,
                            run_id = run_id,
                            error = %db_err,
                            "failed writing stability failure transfer row to ledger"
                        );
                    }
                    completed_bytes = completed_bytes.saturating_add(remote.size);
                    prog.files_done = file_idx + 1;
                    prog.bytes_done = completed_bytes;
                    prog.percent = compute_dl_pct(prog.files_done, prog.bytes_done);
                    self.update_progress(prog.clone());
                    continue;
                }
            };

            let local_path =
                match resolve_local_path(&job.destination, &stable_remote, run_started_at) {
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

            // Check available disk space before starting download (plus optional min_free_disk_mb reserve)
            let reserve_bytes = cfg.general.min_free_disk_mb.saturating_mul(1024 * 1024);
            let est_required = stable_remote
                .size
                .saturating_add(if job.destination.encrypt_local {
                    // Chunk headers + GCM tags overhead (~21 bytes per 64 KiB + header)
                    (stable_remote.size / 65536).saturating_add(2) * 32 + 4096
                } else {
                    4096
                })
                .saturating_add(reserve_bytes);
            if let Err(space_err) = check_available_disk_space(
                &crate::config::expand_tilde(&job.destination.local_dir),
                est_required,
            ) {
                outcome.files_failed += 1;
                let msg = space_err.to_string();
                if outcome.first_error.is_none() {
                    outcome.first_error = Some(msg.clone());
                }
                self.emit_event("error", Some(&job.id), Some(run_id), "disk_space_low", msg);
                completed_bytes = completed_bytes.saturating_add(stable_remote.size);
                prog.files_done = file_idx + 1;
                prog.bytes_done = completed_bytes;
                prog.percent = compute_dl_pct(prog.files_done, prog.bytes_done);
                self.update_progress(prog.clone());
                continue;
            }

            let enc_runtime =
                resolved_encryption
                    .as_ref()
                    .map(|(rk, kref, kver)| BackupEncryptionRuntime {
                        key: rk,
                        key_ref: kref.as_str(),
                        key_version: kver.clone(),
                    });

            let runner_ref = self;
            let base_bytes = completed_bytes;
            let file_label = stable_remote.relative_path.clone();
            let mut file_prog = prog.clone();
            match download_file_atomic_with_crypto(
                &conn.sftp,
                &stable_remote,
                &local_path,
                &job.source,
                &job.destination,
                &source_identity,
                enc_runtime.as_ref(),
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
                    let local_path_str = tr.local_path.display().to_string();
                    let new_transfer = NewTransfer {
                        run_id,
                        job_id: &job.id,
                        remote_path: &stable_remote.remote_path,
                        remote_size: stable_remote.size,
                        remote_mtime: stable_remote.mtime,
                        local_path: &local_path_str,
                        sha256: Some(&tr.sha256),
                        status: "downloaded",
                        bytes_transferred: tr.bytes_transferred,
                        duration_ms: tr.duration_ms,
                        verified_remote_checksum: tr.verified_remote_checksum,
                        error_message: None,
                        source_identity: Some(&source_identity),
                    };
                    let extra_meta = TransferExtraMeta {
                        local_size: tr.local_size,
                        encrypted: tr.encrypted,
                        encryption_key_ref: tr.encryption_key_ref.as_deref(),
                        encryption_key_version: tr.encryption_key_version.as_deref(),
                        plaintext_sha256: Some(&tr.plaintext_sha256),
                    };

                    match self
                        .record_transfer_with_meta_retry(&new_transfer, &extra_meta)
                        .await
                    {
                        Ok(_) => {
                            remove_pending_ledger_record(&tr.local_path);
                            downloaded_in_run.insert((
                                stable_remote.remote_path.clone(),
                                stable_remote.size,
                                stable_remote.mtime,
                                source_identity.clone(),
                            ));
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
                                    "Fetched '{}' ({} bytes{}, sha256={}..)",
                                    stable_remote.file_name,
                                    stable_remote.size,
                                    if tr.encrypted { ", encrypted" } else { "" },
                                    &tr.sha256[..12.min(tr.sha256.len())]
                                ),
                            );
                        }
                        Err(db_err) => {
                            let pending = PendingLedgerRecord {
                                run_id: run_id.to_string(),
                                job_id: job.id.clone(),
                                source_identity: source_identity.clone(),
                                remote_path: stable_remote.remote_path.clone(),
                                remote_size: stable_remote.size,
                                remote_mtime: stable_remote.mtime,
                                local_path: local_path_str.clone(),
                                local_size: tr.local_size,
                                sha256: tr.sha256.clone(),
                                plaintext_sha256: Some(tr.plaintext_sha256.clone()),
                                encrypted: tr.encrypted,
                                encryption_key_ref: tr.encryption_key_ref.clone(),
                                encryption_key_version: tr.encryption_key_version.clone(),
                                bytes_transferred: tr.bytes_transferred,
                                duration_ms: tr.duration_ms,
                                verified_remote_checksum: tr.verified_remote_checksum,
                            };
                            let reconcile_note =
                                match write_pending_ledger_record(&tr.local_path, &pending) {
                                    Ok(mp) => format!("已写入待对账记录 {}", mp.display()),
                                    Err(me) => format!("待对账记录写入失败: {me}"),
                                };
                            let msg = format!(
                                "文件已落盘但写入账本失败 ({local_path_str})：{db_err}；已阻止自动清理（{reconcile_note}）"
                            );
                            error!(
                                job_id = %job.id,
                                run_id = run_id,
                                local_path = %local_path_str,
                                error = %db_err,
                                "downloaded file landed on disk but SQLite ledger commit failed"
                            );
                            outcome.files_failed += 1;
                            outcome.ledger_write_failed = true;
                            if outcome.first_error.is_none() {
                                outcome.first_error = Some(msg.clone());
                            }
                            completed_bytes = completed_bytes.saturating_add(stable_remote.size);
                            prog.files_done = file_idx + 1;
                            prog.bytes_done = completed_bytes;
                            prog.speed_bps = 0;
                            prog.percent = compute_dl_pct(prog.files_done, prog.bytes_done);
                            self.update_progress(prog.clone());
                            self.emit_event(
                                "error",
                                Some(&job.id),
                                Some(run_id),
                                "ledger_write_failed",
                                msg,
                            );
                        }
                    }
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
                    if let Err(db_err) = self
                        .record_transfer_with_retry(&NewTransfer {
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
                            source_identity: Some(&source_identity),
                        })
                        .await
                    {
                        outcome.ledger_write_failed = true;
                        error!(
                            job_id = %job.id,
                            run_id = run_id,
                            error = %db_err,
                            "failed writing transfer failure row to ledger"
                        );
                    }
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
    stop_reason: Option<&'static str>,
    ledger_write_failed: bool,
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
    let base = initial_secs.max(1).saturating_mul(
        1u64.checked_shl(attempt.saturating_sub(1).min(10))
            .unwrap_or(1024),
    );
    let capped = base.min(max_secs.max(initial_secs).max(1));
    let jitter_max = (capped / 5).max(1);
    let jitter: u64 = rand::thread_rng().gen_range(0..=jitter_max);
    Duration::from_secs(capped + jitter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_notification_omits_addresses_names_and_error_details() {
        let mut summary = JobRunSummary {
            run_id: "sensitive-run".into(),
            job_id: "archive.example".into(),
            job_name: "reader@192.0.2.81:49221".into(),
            status: "success".into(),
            duration_ms: 1500,
            files_scanned: 3,
            files_downloaded: 2,
            files_skipped: 1,
            files_failed: 0,
            bytes_downloaded: 1024,
            retention: None,
            error_message: None,
        };
        for (status, failed) in [("success", 0), ("partial", 1), ("failed", 0)] {
            summary.status = status.into();
            summary.files_failed = failed;
            summary.error_message = (status != "success")
                .then(|| "连接 [2001:db8::42]:49222 失败，路径 /private/backups".into());
            let (title, subtitle, body) = summary.desktop_notification();
            assert_eq!(subtitle, anonymize_job_id(&summary.job_id));
            let text = format!("{title} {subtitle} {body}");
            for value in [
                "sensitive-run",
                "archive.example",
                "reader",
                "192.0.2.81",
                "49221",
                "2001:db8",
                "49222",
                "/private/backups",
            ] {
                assert!(!text.contains(value));
            }
            if status == "success" {
                assert!(body.contains("新增 2 份") && body.contains("跳过 1 份"));
            } else {
                assert!(body.contains("抓取记录"));
                assert_eq!(body.contains("失败 1 份"), failed == 1);
            }
        }
    }

    #[test]
    fn cancel_job_signals_registered_token_and_ignores_unknown_jobs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Arc::new(Database::open(&dir.path().join("state.db")).expect("db"));
        let secrets = SecretStore::new_vault_only(dir.path().join("vault.enc"));
        let verifier = HostKeyVerifier::new(dir.path().join("known_hosts"), Some(db.clone()));
        let notifier = Notifier::with_db(secrets.clone(), db.clone()).expect("notifier");
        let runner = JobRunner::new_with_locks_dir(
            db,
            secrets,
            verifier,
            notifier,
            2,
            dir.path().join("locks"),
        );

        assert!(!runner.cancel_job("missing-job"));

        let tok = CancellationToken::new();
        {
            let mut guard = runner.active_cancels.lock().expect("lock");
            guard.insert("demo-job".into(), tok.clone());
        }
        assert!(!tok.is_cancelled());
        assert!(runner.cancel_job("demo-job"));
        assert!(tok.is_cancelled());
    }
}
