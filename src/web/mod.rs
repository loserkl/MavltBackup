//! Embedded zero-dependency local Axum Web console, static assets, SSE event stream, and security middleware.

pub mod assets;
pub mod handlers;
pub mod security;

use crate::common::sync::RwLockExt;
use crate::config::AppConfig;
use crate::engine::runner::JobRunner;
use crate::notify::Notifier;
use crate::rdp::RdpSessionManager;
use crate::security::admin_auth::AdminAuthStore;
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::SecretStore;
use crate::services::hot_update::HotUpdateService;
use crate::services::local_backup::LocalBackupService;
use crate::services::monitor::ServerMonitor;
use crate::ssh::pool::SshSessionPool;
use crate::ssh::rdp_tunnel::RdpTunnelManager;
use crate::storage::db::Database;
use crate::web::handlers::{auth, jobs, preferences, security_ops, servers, system, telemetry};
use crate::web::security::{api_guard, security_headers_and_host_guard, WebSecurity};
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{delete, get, post, put};
use axum::Router;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::info;

/// Maximum JSON request body size accepted by standard API endpoints (256 KiB).
const MAX_BODY_BYTES: usize = 256 * 1024;
/// Maximum JSON request body size for online remote text file saves (3 MiB, supporting up to 2 MiB UTF-8 text + JSON escaping).
const MAX_FILE_WRITE_BODY_BYTES: usize = 3 * 1024 * 1024;

#[derive(Clone)]
pub struct WebState {
    pub config_path: PathBuf,
    pub config: Arc<RwLock<AppConfig>>,
    pub db: Arc<Database>,
    pub runner: JobRunner,
    pub secrets: SecretStore,
    pub verifier: HostKeyVerifier,
    pub notifier: Notifier,
    pub monitor: ServerMonitor,
    pub local_backup: LocalBackupService,
    pub hot_update: HotUpdateService,
    pub reload_tx: watch::Sender<u64>,
    pub shutdown: CancellationToken,
    pub admin_auth: AdminAuthStore,
    pub security: WebSecurity,
    /// Dedicated SSH/SFTP pool for explicitly configured Ops hosts (physically isolated from backup jobs).
    pub ssh_pool: SshSessionPool,
    /// Session-bound encrypted SSH-to-RDP local loopback tunnel manager for Windows Ops hosts.
    pub rdp_tunnels: RdpTunnelManager,
    /// Built-in browser Web RDP session & single-use WebSocket ticket manager.
    pub rdp_sessions: RdpSessionManager,
}

impl WebState {
    /// Invalidates all pooled Ops SSH/SFTP sessions and tears down active RDP tunnels & Web RDP sessions
    /// (called on server, secret, policy, or host-key mutation).
    pub async fn invalidate_all_pools(&self) {
        self.ssh_pool.invalidate_all().await;
        self.rdp_tunnels.close_all().await;
        self.rdp_sessions.close_all().await;
    }
}

/// Composes the modular Axum router with strict S1–S4 layered security middleware:
/// - Static HTML shell (zero business data) + static CSS/JS assets
/// - Minimal public auth endpoints (`/api/auth/status`, `/challenge`, `/setup`, `/login`)
/// - ALL other `/api/*` routes require verified per-page session token + page_id + CSRF + exact Origin/Host
pub fn build_router(state: WebState) -> Router {
    let sec = state.security.clone();

    let standard_api = Router::new()
        // Minimal public & protected authentication endpoints
        .route("/desktop/handshake", get(auth::desktop_handshake))
        .route("/auth/status", get(auth::auth_status))
        .route("/auth/ping", get(auth::auth_ping))
        .route("/auth/challenge", post(auth::auth_challenge))
        .route("/auth/setup", post(auth::auth_setup))
        .route("/auth/login", post(auth::auth_login))
        .route("/auth/local-session", post(auth::auth_local_session))
        .route("/auth/logout", post(auth::auth_logout))
        .route("/auth/change-password", post(auth::auth_change_password))
        .route("/auth/step-up", post(auth::auth_step_up))
        .route("/audit", get(auth::list_audit_logs))
        // Protected backup & console APIs
        .route("/overview", get(telemetry::overview))
        .route("/jobs", get(jobs::list_jobs).post(jobs::upsert_job))
        .route("/jobs/run-all", post(jobs::run_all_jobs))
        .route("/jobs/{id}", delete(jobs::delete_job))
        .route("/jobs/{id}/patch", post(jobs::patch_job))
        .route("/jobs/{id}/toggle", post(jobs::toggle_job))
        .route("/jobs/{id}/run", post(jobs::run_job))
        .route("/jobs/{id}/cancel", post(jobs::cancel_job))
        .route("/jobs/{id}/test-ssh", post(jobs::test_ssh))
        .route("/jobs/{id}/preview-remote", post(jobs::preview_remote))
        .route("/jobs/{id}/browse-remote", post(jobs::browse_remote))
        .route("/jobs/{id}/backups", get(jobs::job_backups))
        .route(
            "/jobs/{id}/backups/{transfer_id}/pin",
            post(jobs::pin_job_backup),
        )
        .route(
            "/jobs/{id}/backups/{transfer_id}/decrypt",
            post(jobs::decrypt_job_backup),
        )
        .route(
            "/jobs/{id}/encryption-migration-preview",
            post(jobs::encryption_migration_preview),
        )
        .route("/jobs/{id}/drill", post(jobs::run_job_drill))
        .route("/jobs/{id}/drills", get(jobs::list_job_drills))
        .route("/jobs/{id}/trash", get(jobs::list_job_trash))
        .route(
            "/jobs/{id}/trash/{transfer_id}/restore",
            post(jobs::restore_job_trash_item),
        )
        .route("/jobs/{id}/open-dir", post(jobs::open_job_dir))
        .route("/jobs/{id}/retention", post(jobs::run_job_retention))
        .route("/jobs/{id}/verify", post(jobs::verify_job_backups))
        .route("/test-ssh-draft", post(jobs::test_ssh_draft))
        .route("/preview-remote-draft", post(jobs::preview_remote_draft))
        .route("/browse-remote-draft", post(jobs::browse_remote_draft))
        // Server Operations & Management (strictly isolated from backup jobs)
        .route(
            "/servers",
            get(servers::list_servers).post(servers::upsert_server),
        )
        .route("/servers/test-ssh-draft", post(servers::test_server_draft))
        .route(
            "/servers/test-rdp-draft",
            post(servers::test_server_rdp_draft),
        )
        .route(
            "/servers/browse-remote-draft",
            post(servers::browse_server_draft),
        )
        .route(
            "/servers/windows-setup-script",
            post(servers::windows_setup_script),
        )
        .route("/servers/{id}", delete(servers::delete_server))
        .route("/servers/{id}/test", post(servers::test_server))
        .route("/servers/{id}/drives", post(servers::server_windows_drives))
        .route(
            "/servers/{id}/rdp-tunnel",
            get(servers::server_rdp_status)
                .post(servers::server_rdp_open)
                .delete(servers::server_rdp_close),
        )
        .route(
            "/servers/{id}/rdp-session",
            post(servers::server_rdp_session_create),
        )
        .route("/servers/{id}/rdp-file", get(servers::server_rdp_file))
        .route(
            "/servers/{id}/rdp-direct-file",
            get(servers::server_rdp_direct_file),
        )
        .route("/servers/{id}/metrics", post(servers::server_metrics))
        .route(
            "/servers/{id}/metrics-history",
            get(servers::server_metrics_history),
        )
        .route("/servers/{id}/diagnose", post(servers::server_diagnose))
        .route(
            "/servers/{id}/docker-logs",
            post(servers::server_docker_logs),
        )
        .route(
            "/servers/{id}/docker-action",
            post(servers::server_docker_action),
        )
        .route("/servers/{id}/services", post(servers::server_services))
        .route(
            "/servers/{id}/service-action",
            post(servers::server_service_action),
        )
        .route("/servers/{id}/java-apps", post(servers::server_java_apps))
        .route(
            "/servers/{id}/java-inspect",
            post(servers::server_java_inspect),
        )
        .route(
            "/servers/{id}/config-files",
            post(servers::server_config_files),
        )
        .route(
            "/servers/{id}/config-validate",
            post(servers::server_config_validate),
        )
        .route(
            "/servers/{id}/log-sources",
            post(servers::server_log_sources),
        )
        .route("/servers/{id}/logs", post(servers::server_read_log))
        .route(
            "/servers/{id}/logs/download",
            post(servers::server_download_log),
        )
        .route(
            "/servers/{id}/logs/scan-dir",
            post(servers::server_scan_log_dir),
        )
        // Visual Remote SFTP File Manager
        .route("/files/list", post(servers::files_list))
        .route("/files/read", post(servers::files_read))
        .route("/files/backups", post(servers::files_list_backups))
        .route("/files/stat", post(servers::files_stat))
        .route("/files/tail", post(servers::files_tail))
        .route("/files/find", post(servers::files_find))
        .route("/files/grep", post(servers::files_grep))
        .route("/files/mkdir", post(servers::files_mkdir))
        .route("/files/rename", post(servers::files_rename))
        .route("/files/copy", post(servers::files_copy))
        .route("/files/move", post(servers::files_move))
        .route("/files/delete", post(servers::files_delete))
        .route("/files/batch-delete", post(servers::files_batch_delete))
        .route("/files/chmod", post(servers::files_chmod))
        .route("/files/batch-chmod", post(servers::files_batch_chmod))
        .route("/files/archive", post(servers::files_archive))
        .route("/files/extract", post(servers::files_extract))
        .route("/files/download", post(servers::files_download))
        .route(
            "/files/download-archive",
            post(servers::files_download_archive),
        )
        .route("/files/run-script", post(servers::files_run_script))
        .route("/files/exec", post(servers::files_exec))
        .route("/system/ssh-keys", get(system::list_local_ssh_keys))
        .route(
            "/system/ssh-keys/bind",
            post(system::bind_local_ssh_key).delete(system::revoke_local_ssh_key),
        )
        .route("/system/pick-path", post(system::pick_local_path))
        .route(
            "/system/diagnostic-bundle",
            get(security_ops::export_diagnostic_bundle),
        )
        .route(
            "/settings/general",
            get(security_ops::get_general_settings).post(security_ops::update_general_settings),
        )
        .route(
            "/settings/autostart",
            post(security_ops::update_autostart_setting),
        )
        .route(
            "/preferences",
            get(preferences::list_preferences).put(preferences::upsert_preferences_batch),
        )
        .route(
            "/preferences/{key}",
            put(preferences::set_preference).delete(preferences::delete_preference),
        )
        .route("/local-backups", get(security_ops::list_local_backups))
        .route(
            "/local-backups/settings",
            post(security_ops::update_local_backup_settings),
        )
        .route(
            "/local-backups/run",
            post(security_ops::run_local_backup_now),
        )
        .route(
            "/local-backups/open-dir",
            post(security_ops::open_local_backup_dir),
        )
        .route(
            "/local-backups/{id}/verify",
            post(security_ops::verify_local_backup),
        )
        .route(
            "/local-backups/{id}/download",
            get(security_ops::download_local_backup),
        )
        .route(
            "/local-backups/{id}",
            delete(security_ops::delete_local_backup),
        )
        .route(
            "/hot-update/status",
            get(security_ops::get_hot_update_status),
        )
        .route(
            "/hot-update/settings",
            post(security_ops::update_hot_update_settings),
        )
        .route("/hot-update/check", post(security_ops::check_hot_update))
        .route("/hot-update/apply", post(security_ops::apply_hot_update))
        .route(
            "/hot-update/rollback",
            post(security_ops::rollback_hot_update),
        )
        .route(
            "/settings/notifications",
            get(security_ops::get_notify_settings).post(security_ops::update_notify_settings),
        )
        .route(
            "/settings/email",
            get(security_ops::get_email_settings).post(security_ops::update_email_settings),
        )
        .route(
            "/settings/email/test",
            post(security_ops::test_email_settings),
        )
        .route(
            "/settings/email/test-draft",
            post(security_ops::test_email_draft),
        )
        .route(
            "/monitor/settings",
            get(security_ops::get_monitor_settings).post(security_ops::update_monitor_settings),
        )
        .route("/monitor/status", get(security_ops::get_monitor_status))
        .route("/monitor/run-now", post(security_ops::run_monitor_now))
        .route(
            "/settings/desktop-notify-status",
            get(security_ops::desktop_notify_status),
        )
        .route(
            "/settings/authorize-desktop-notify",
            post(security_ops::authorize_desktop_notify),
        )
        .route(
            "/settings/test-desktop-notify",
            post(security_ops::test_desktop_notify),
        )
        .route(
            "/settings/security",
            get(security_ops::get_security_settings).post(security_ops::update_security_settings),
        )
        .route("/security/checkup", get(security_ops::security_checkup))
        .route("/security/lock-all", post(security_ops::lock_all_sessions))
        .route(
            "/security/pause-ops",
            post(security_ops::set_pause_destructive_ops),
        )
        .route("/runs", get(telemetry::list_runs))
        .route("/transfers", get(telemetry::list_transfers))
        .route("/host-keys", get(security_ops::list_host_keys))
        .route("/host-keys/probe", post(security_ops::probe_host_key_info))
        .route("/host-keys/trust", post(security_ops::trust_host_key))
        .route(
            "/host-keys/{host}/{port}",
            delete(security_ops::delete_host_key),
        )
        .route(
            "/secrets",
            get(security_ops::list_secrets).post(security_ops::set_secret),
        )
        .route("/secrets/{name}", delete(security_ops::delete_secret))
        .route(
            "/notifications",
            get(security_ops::list_notifications).post(security_ops::upsert_notification),
        )
        .route(
            "/notifications/history",
            get(security_ops::list_notification_history),
        )
        .route(
            "/notifications/{name}",
            delete(security_ops::delete_notification),
        )
        .route(
            "/notifications/{name}/test",
            post(security_ops::test_notification),
        )
        .route("/files/uploads", get(servers::files_list_uploads))
        .route(
            "/files/uploads/{id}/cancel",
            post(servers::files_cancel_upload),
        )
        .route("/files/uploads/{id}", delete(servers::files_dismiss_upload))
        .route("/events", get(telemetry::sse_events))
        .route("/logs/export", post(telemetry::export_local_logs))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));

    let write_api = Router::new()
        .route("/files/write", post(servers::files_write))
        .layer(DefaultBodyLimit::max(MAX_FILE_WRITE_BODY_BYTES));

    let upload_api = Router::new()
        .route("/files/upload", post(servers::files_upload))
        .layer(DefaultBodyLimit::disable());

    let wallpaper_api = Router::new()
        .route(
            "/ui/wallpaper",
            get(handlers::wallpaper::get_custom_wallpaper)
                .post(handlers::wallpaper::upload_custom_wallpaper)
                .delete(handlers::wallpaper::delete_custom_wallpaper),
        )
        .layer(DefaultBodyLimit::max(
            handlers::wallpaper::MAX_WALLPAPER_BYTES + 4096,
        ));

    let ws_api = Router::new()
        .route("/servers/{id}/rdp-ws", get(servers::server_rdp_ws))
        .with_state(state.clone());

    let api_routes = standard_api
        .merge(write_api)
        .merge(upload_api)
        .merge(wallpaper_api)
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(sec.clone(), api_guard))
        .merge(ws_api);

    let static_routes = Router::new()
        .route("/", get(assets::serve_index))
        .route("/assets/css/{*path}", get(assets::serve_css))
        .route("/assets/js/{*path}", get(assets::serve_js))
        .with_state(state)
        .route("/assets/wallpapers/{*path}", get(assets::serve_wallpaper))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));

    Router::new()
        .merge(static_routes)
        .nest("/api", api_routes)
        .layer(middleware::from_fn_with_state(
            sec,
            security_headers_and_host_guard,
        ))
}

pub async fn start_web_server(
    bind: &str,
    state: WebState,
    shutdown: CancellationToken,
) -> crate::error::Result<()> {
    start_web_server_with_ready(bind, state, shutdown, None).await
}

pub async fn start_web_server_with_ready(
    bind: &str,
    state: WebState,
    shutdown: CancellationToken,
    ready_tx: Option<tokio::sync::oneshot::Sender<crate::error::Result<()>>>,
) -> crate::error::Result<()> {
    let addr: SocketAddr = match bind.parse() {
        Ok(a) => a,
        Err(e) => {
            let err =
                crate::error::MavltBackupError::Config(format!("invalid web.bind '{bind}': {e}"));
            if let Some(tx) = ready_tx {
                let _ = tx.send(Err(crate::error::MavltBackupError::Config(err.to_string())));
            }
            return Err(err);
        }
    };
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            let msg = format!("无法监听本地控制台端口 {addr}: {e}");
            if let Some(tx) = ready_tx {
                let _ = tx.send(Err(crate::error::MavltBackupError::Io(
                    std::io::Error::other(msg),
                )));
            }
            return Err(e.into());
        }
    };
    let data_dir_for_handshake = state.config.read_unpoisoned().resolved_data_dir();
    let _desktop_handshake_guard = state
        .security
        .publish_desktop_handshake(&data_dir_for_handshake, bind);
    if let Some(tx) = ready_tx {
        let _ = tx.send(Ok(()));
    }
    info!(address = %addr, "embedded local Web console listening at http://{addr} (mandatory admin auth active)");
    let pool_for_shutdown = state.ssh_pool.clone();
    let rdp_for_shutdown = state.rdp_tunnels.clone();
    let rdp_for_os_lock = state.rdp_tunnels.clone();
    let rdp_sess_for_shutdown = state.rdp_sessions.clone();
    let rdp_sess_for_os_lock = state.rdp_sessions.clone();
    let rt_handle_for_lock = tokio::runtime::Handle::current();
    let sec_for_shutdown = state.security.clone();
    let sec_for_os_lock = state.security.clone();
    let secrets_for_os_lock = state.secrets.clone();
    let secrets_for_watchdog = state.secrets.clone();
    let db_for_os_lock = state.db.clone();

    // Start native OS screen-lock / sleep / fast-user-switch monitor (macOS NSDistributedNotificationCenter + NSWorkspace;
    // Linux best-effort logind; conservative fallback on unsupported platforms).
    // Revokes Web sessions & terminates open SSE/RDP tunnels immediately without disturbing background scheduled backups!
    let os_lock_monitor =
        crate::platform::session_lock::start_system_lock_monitor(std::sync::Arc::new(move |ev| {
            let enforce = sec_for_os_lock.should_enforce_system_lock(ev);
            let revoked = sec_for_os_lock.handle_system_lock_event(ev);
            if !enforce {
                // Non-locking events (e.g., monitor DisplaySleep dim or auto_lock disabled) must not
                // evict cached credentials or drop active RDP sessions.
                return;
            }
            secrets_for_os_lock.clear_keyring_cache();
            let rdp_clone = rdp_for_os_lock.clone();
            let rdp_sess_clone = rdp_sess_for_os_lock.clone();
            rt_handle_for_lock.spawn(async move {
                let closed = rdp_clone.close_all().await;
                let closed_ws = rdp_sess_clone.close_all().await;
                if closed > 0 || closed_ws > 0 {
                    tracing::info!(
                        closed,
                        closed_ws,
                        "OS lock/sleep closed active SSH-RDP tunnels and Web RDP sessions"
                    );
                }
            });
            let _ = db_for_os_lock.record_audit(
                "system",
                "os_event",
                "session.lock_revoke",
                ev.as_str(),
                "success",
                Some(&format!("revoked_sessions={revoked}")),
            );
            tracing::info!(
                event = ev.as_str(),
                revoked_sessions = revoked,
                "OS lock/sleep/user-switch revoked all active Web sessions"
            );
        }));
    state.security.set_native_lock_monitor_status(
        os_lock_monitor.native_active(),
        os_lock_monitor.description(),
    );

    // Sweep any orphaned upload spool temp files left behind by a previous unexpected crash/SIGKILL.
    {
        let spool_dir = state
            .config
            .read_unpoisoned()
            .resolved_data_dir()
            .join(".upload-spool");
        if let Ok(entries) = std::fs::read_dir(&spool_dir) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.starts_with("upload-") && name.ends_with(".tmp") {
                    let _ = std::fs::remove_file(ent.path());
                }
            }
        }
    }

    // 1-second watchdog sweeps idle expiry, sleep-skew, and out-of-process CLI password resets (auth_epoch bump)
    // and immediately tears down any SSH-RDP tunnels / Web RDP sessions belonging to revoked sessions.
    let watchdog_sec = state.security.clone();
    let watchdog_rdp = state.rdp_tunnels.clone();
    let watchdog_rdp_sessions = state.rdp_sessions.clone();
    let watchdog_cancel = shutdown.child_token();
    let watchdog_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = watchdog_cancel.cancelled() => break,
                _ = tick.tick() => {
                    let (revoked_all, revoked_ids) = watchdog_sec.sweep_stale_and_epoch_sessions();
                    if revoked_all {
                        secrets_for_watchdog.clear_keyring_cache();
                        let _ = watchdog_rdp.close_all().await;
                        let _ = watchdog_rdp_sessions.close_all().await;
                    } else {
                        for sid in revoked_ids {
                            let _ = watchdog_rdp.close_for_session(&sid).await;
                            let _ = watchdog_rdp_sessions.close_for_session(&sid).await;
                        }
                    }
                }
            }
        }
    });

    let router = build_router(state.clone());
    let secrets_for_shutdown = state.secrets.clone();
    let rdp_for_graceful = rdp_for_shutdown.clone();
    let rdp_sess_for_graceful = rdp_sess_for_shutdown.clone();
    let serve_res = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown.cancelled().await;
        sec_for_shutdown.revoke_all_sessions_with_reason("daemon_shutdown");
        secrets_for_shutdown.clear_keyring_cache();
        rdp_for_graceful.close_all().await;
        rdp_sess_for_graceful.close_all().await;
        info!("embedded Web console shutting down");
    })
    .await;
    watchdog_task.abort();
    drop(os_lock_monitor);
    rdp_for_shutdown.close_all().await;
    rdp_sess_for_shutdown.close_all().await;
    pool_for_shutdown.invalidate_all().await;
    serve_res.map_err(|e| crate::error::MavltBackupError::Io(std::io::Error::other(e)))?;
    Ok(())
}
