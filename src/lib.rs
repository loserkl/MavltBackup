//! # MarkBackup
//!
//! Lightweight, security-hardened pure-Rust SSH/SFTP scheduled backup daemon, CLI,
//! and embedded local Web console for macOS, Windows, and Linux.
//!
//! ## Layered Architecture
//!
//! - **Layer 0 (Leaf)**: [`mod@error`], [`common`] — zero internal dependencies.
//! - **Layer 1 (Platform & Schema)**: [`platform`], [`config`].
//! - **Layer 2 (Primitives & Transport)**: [`storage`], [`security`], [`ssh`], [`notify`].
//! - **Layer 3 (Engine & Services)**: [`engine`], [`services`], [`scheduler`].
//! - **Layer 4 (Delivery)**: [`web`], [`cli`].

pub mod cli;
pub mod common;
pub mod config;
pub mod engine;
pub mod error;
pub mod notify;
pub mod platform;
pub mod rdp;
pub mod scheduler;
pub mod security;
pub mod services;
pub mod ssh;
pub mod storage;
pub mod web;

use crate::config::{AppConfig, LogFormat};
use crate::engine::runner::JobRunner;
use crate::error::Result;
use crate::notify::Notifier;
use crate::platform::InstanceLock;
use crate::security::admin_auth::AdminAuthStore;
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::SecretStore;
use crate::storage::db::Database;
use crate::web::security::WebSecurity;
use crate::web::WebState;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

pub struct RuntimeContext {
    pub config: AppConfig,
    pub db: Arc<Database>,
    pub secrets: SecretStore,
    pub verifier: HostKeyVerifier,
    pub notifier: Notifier,
    pub runner: JobRunner,
    pub admin_auth: AdminAuthStore,
}

impl RuntimeContext {
    pub fn build(cfg: AppConfig) -> Result<Self> {
        let data_dir = cfg.resolved_data_dir();
        platform::harden_dir_permissions(&data_dir)?;

        let db = Arc::new(Database::open(&cfg.resolved_db_path())?);
        let secrets = SecretStore::from_config(&cfg.security, cfg.resolved_vault_path());
        let verifier = HostKeyVerifier::new(cfg.resolved_known_hosts_path(), Some(db.clone()));
        let notifier = Notifier::with_db(secrets.clone(), db.clone())?;
        let admin_auth = AdminAuthStore::in_data_dir(&data_dir);
        let runner = JobRunner::new(
            db.clone(),
            secrets.clone(),
            verifier.clone(),
            notifier.clone(),
            cfg.general.max_concurrent_jobs,
        );

        Ok(Self {
            config: cfg,
            db,
            secrets,
            verifier,
            notifier,
            runner,
            admin_auth,
        })
    }
}

pub fn init_logging(cfg: Option<&AppConfig>) -> Option<WorkerGuard> {
    let level = cfg.map(|c| c.general.log_level.as_str()).unwrap_or("info");
    let format = cfg
        .map(|c| c.general.log_format)
        .unwrap_or(LogFormat::Pretty);

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("{level},russh=warn,hyper=warn,reqwest=warn")));

    let stdout_layer = match format {
        LogFormat::Json => tracing_subscriber::fmt::layer()
            .json()
            .with_target(false)
            .boxed(),
        LogFormat::Pretty => tracing_subscriber::fmt::layer()
            .with_target(false)
            .compact()
            .boxed(),
    };

    if let Some(c) = cfg {
        let log_dir = c.resolved_log_dir();
        if platform::harden_dir_permissions(&log_dir).is_ok() {
            if let Ok(entries) = std::fs::read_dir(&log_dir) {
                for ent in entries.flatten() {
                    if ent.path().is_file() {
                        let _ = platform::harden_file_permissions(&ent.path());
                    }
                }
            }
            let file_appender = tracing_appender::rolling::daily(&log_dir, "mavltbackup.log");
            let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);
            let file_layer = tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(non_blocking)
                .json()
                .boxed();

            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stdout_layer)
                .with(file_layer)
                .try_init();
            return Some(guard);
        }
    }

    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(stdout_layer)
        .try_init();
    None
}

/// Live handles exposed to an embedding native desktop shell once the local Web server is bound.
#[derive(Clone)]
pub struct EmbeddedDaemonHandles {
    pub hot_update: crate::services::hot_update::HotUpdateService,
}

/// Runs the MarkBackup daemon (single-instance lock + scheduler + optional local Web console)
/// until `shutdown` is cancelled.
pub async fn run_daemon_with_token(
    config_path: PathBuf,
    shutdown: CancellationToken,
) -> Result<()> {
    run_daemon_inner(config_path, false, shutdown).await
}

/// Runs the MarkBackup daemon for the native desktop shell, reporting readiness (or bind/config
/// startup failure) immediately over `ready_tx` alongside live handles such as `HotUpdateService`.
pub async fn run_daemon_for_desktop(
    config_path: PathBuf,
    shutdown: CancellationToken,
    ready_tx: tokio::sync::oneshot::Sender<Result<EmbeddedDaemonHandles>>,
) -> Result<()> {
    run_daemon_inner_with_hooks(config_path, false, shutdown, Some(ready_tx)).await
}

pub async fn run_daemon_inner(
    config_path: PathBuf,
    force_no_web: bool,
    shutdown: CancellationToken,
) -> Result<()> {
    run_daemon_inner_with_hooks(config_path, force_no_web, shutdown, None).await
}

async fn run_daemon_inner_with_hooks(
    config_path: PathBuf,
    force_no_web: bool,
    shutdown: CancellationToken,
    mut ready_tx: Option<tokio::sync::oneshot::Sender<Result<EmbeddedDaemonHandles>>>,
) -> Result<()> {
    let cfg = match AppConfig::load(&config_path) {
        Ok(c) => c,
        Err(e) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(crate::error::MavltBackupError::Config(e.to_string())));
            }
            return Err(e);
        }
    };
    if ready_tx.is_some() && (!cfg.web.enabled || force_no_web) {
        let msg = "配置文件中 web.enabled = false，桌面控制台无法启动本地界面服务".to_string();
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(crate::error::MavltBackupError::Config(msg.clone())));
        }
        return Err(crate::error::MavltBackupError::Config(msg));
    }
    let _log_guard = init_logging(Some(&cfg));

    let data_dir = cfg.resolved_data_dir();
    let _instance_lock = match InstanceLock::acquire(&data_dir) {
        Ok(l) => l,
        Err(e) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(crate::error::MavltBackupError::Config(e.to_string())));
            }
            return Err(e);
        }
    };

    let ctx = RuntimeContext::build(cfg.clone())?;
    let (cfg, reload_escalation_diffs) =
        crate::services::baseline::apply_approved_baseline_guard(&ctx.db, &cfg);
    for d in &reload_escalation_diffs {
        warn!(scope = %d.scope, target = %d.target, "{}", d.summary);
    }
    for w in cfg.collect_compatibility_warnings() {
        warn!("{w}");
    }
    let interrupted = ctx.db.mark_stale_running_runs_interrupted()?;
    if interrupted > 0 {
        warn!(
            count = interrupted,
            "marked stale running runs from previous process as interrupted"
        );
    }

    info!(
        version = env!("CARGO_PKG_VERSION"),
        platform = platform::platform_name(),
        config = %config_path.display(),
        jobs = cfg.jobs.len(),
        "MarkBackup daemon starting"
    );

    let shared_config = Arc::new(RwLock::new(cfg.clone()));
    let (reload_tx, reload_rx) = watch::channel(0u64);
    let monitor_reload_rx = reload_tx.subscribe();
    let local_backup_reload_rx = reload_tx.subscribe();
    let monitor = crate::services::monitor::ServerMonitor::new(
        shared_config.clone(),
        ctx.db.clone(),
        ctx.secrets.clone(),
        ctx.verifier.clone(),
        ctx.notifier.clone(),
        ctx.runner.clone(),
    );
    let local_backup = crate::services::local_backup::LocalBackupService::new(
        config_path.clone(),
        shared_config.clone(),
        ctx.db.clone(),
        ctx.runner.clone(),
    );

    let monitor_handle = {
        let mon_c = monitor.clone();
        let mon_shutdown = shutdown.clone();
        tokio::spawn(async move {
            mon_c.run_loop(monitor_reload_rx, mon_shutdown).await;
        })
    };

    let local_backup_handle = {
        let lb_c = local_backup.clone();
        let lb_shutdown = shutdown.clone();
        tokio::spawn(async move {
            lb_c.run_loop(local_backup_reload_rx, lb_shutdown).await;
        })
    };

    let hot_update = crate::services::hot_update::HotUpdateService::new(cfg.resolved_data_dir());

    let web_handle = if cfg.web.enabled && !force_no_web {
        let security = WebSecurity::from_config(&cfg.web, ctx.admin_auth.clone());
        let state = WebState {
            config_path: config_path.clone(),
            config: shared_config.clone(),
            db: ctx.db.clone(),
            runner: ctx.runner.clone(),
            secrets: ctx.secrets.clone(),
            verifier: ctx.verifier.clone(),
            notifier: ctx.notifier.clone(),
            monitor: monitor.clone(),
            local_backup: local_backup.clone(),
            hot_update: hot_update.clone(),
            reload_tx,
            shutdown: shutdown.clone(),
            admin_auth: ctx.admin_auth.clone(),
            security,
            ssh_pool: crate::ssh::pool::SshSessionPool::new(),
            rdp_tunnels: crate::ssh::rdp_tunnel::RdpTunnelManager::new(),
            rdp_sessions: crate::rdp::RdpSessionManager::new(),
        };
        let bind = cfg.web.bind.clone();
        let web_shutdown = shutdown.clone();
        let handles_for_ready = EmbeddedDaemonHandles {
            hot_update: hot_update.clone(),
        };
        let (bind_tx, bind_rx) = tokio::sync::oneshot::channel();
        let desktop_ready_tx = ready_tx.take();
        if let Some(dtx) = desktop_ready_tx {
            let shutdown_on_bind_err = shutdown.clone();
            tokio::spawn(async move {
                match bind_rx.await {
                    Ok(Ok(())) => {
                        let _ = dtx.send(Ok(handles_for_ready));
                    }
                    Ok(Err(e)) => {
                        shutdown_on_bind_err.cancel();
                        let _ = dtx.send(Err(e));
                    }
                    Err(_) => {
                        shutdown_on_bind_err.cancel();
                        let _ = dtx.send(Err(crate::error::MavltBackupError::Io(
                            std::io::Error::other("本地控制台服务启动中断"),
                        )));
                    }
                }
            });
        }
        Some(tokio::spawn(async move {
            if let Err(e) =
                web::start_web_server_with_ready(&bind, state, web_shutdown, Some(bind_tx)).await
            {
                error!(error = %e, "embedded Web console exited with error");
            }
        }))
    } else {
        None
    };

    scheduler::run_scheduler(
        shared_config,
        ctx.db.clone(),
        ctx.runner.clone(),
        reload_rx,
        shutdown.clone(),
    )
    .await;

    let _ = monitor_handle.await;
    let _ = local_backup_handle.await;
    if let Some(h) = web_handle {
        let _ = h.await;
    }

    // Best-effort periodic ledger pruning + SQLite WAL truncate checkpoint on clean exit
    let _ = ctx.db.prune_old_history(180);
    ctx.db.checkpoint_and_optimize();

    info!("MarkBackup daemon exited cleanly");
    Ok(())
}

pub fn resolve_config_path(explicit: Option<PathBuf>) -> PathBuf {
    explicit.unwrap_or_else(platform::default_config_path)
}

pub fn write_starter_config(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        return Err(crate::error::MavltBackupError::Config(format!(
            "config file '{}' already exists (use --force to overwrite)",
            path.display()
        )));
    }
    if let Some(parent) = path.parent() {
        platform::harden_dir_permissions(parent)?;
    }
    platform::write_private_atomic(path, AppConfig::sample_toml().as_bytes())?;
    Ok(())
}
