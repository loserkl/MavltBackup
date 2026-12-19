pub mod assets;
pub mod handlers;
pub mod security;

use crate::config::AppConfig;
use crate::engine::runner::JobRunner;
use crate::notify::Notifier;
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::{SecretStore, SecretString};
use crate::storage::db::Database;
use crate::web::handlers::{jobs, security_ops, system, telemetry};
use crate::web::security::{api_guard, security_headers_and_host_guard, WebSecurity};
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{delete, get, post};
use axum::Router;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::info;

/// Maximum JSON request body size accepted by the local Web Console (256 KiB).
const MAX_BODY_BYTES: usize = 256 * 1024;

#[derive(Clone)]
pub struct WebState {
    pub config_path: PathBuf,
    pub config: Arc<RwLock<AppConfig>>,
    pub db: Arc<Database>,
    pub runner: JobRunner,
    pub secrets: SecretStore,
    pub verifier: HostKeyVerifier,
    pub notifier: Notifier,
    pub reload_tx: watch::Sender<u64>,
    pub shutdown: CancellationToken,
    pub auth_token: Option<SecretString>,
}

/// Composes the modular Axum router with layered security middleware:
/// - Static assets & CSRF-injected HTML entrypoint
/// - API routes guarded by Origin/Sec-Fetch-Site check, Bearer auth, per-session CSRF token, and rate limiting
/// - Global DNS-Rebinding Host header guard, strict CSP (script-src 'self'), and 256 KiB body limit
pub fn build_router(state: WebState) -> Router {
    let sec = WebSecurity::new(state.auth_token.clone());

    let api_routes = Router::new()
        .route("/overview", get(telemetry::overview))
        .route("/jobs", get(jobs::list_jobs).post(jobs::upsert_job))
        .route("/jobs/run-all", post(jobs::run_all_jobs))
        .route("/jobs/{id}", delete(jobs::delete_job))
        .route("/jobs/{id}/patch", post(jobs::patch_job))
        .route("/jobs/{id}/toggle", post(jobs::toggle_job))
        .route("/jobs/{id}/run", post(jobs::run_job))
        .route("/jobs/{id}/test-ssh", post(jobs::test_ssh))
        .route("/jobs/{id}/preview-remote", post(jobs::preview_remote))
        .route("/jobs/{id}/backups", get(jobs::job_backups))
        .route("/jobs/{id}/open-dir", post(jobs::open_job_dir))
        .route("/jobs/{id}/retention", post(jobs::run_job_retention))
        .route("/jobs/{id}/verify", post(jobs::verify_job_backups))
        .route("/test-ssh-draft", post(jobs::test_ssh_draft))
        .route("/preview-remote-draft", post(jobs::preview_remote_draft))
        .route("/system/ssh-keys", get(system::list_local_ssh_keys))
        .route("/system/pick-path", post(system::pick_local_path))
        .route("/runs", get(telemetry::list_runs))
        .route("/transfers", get(telemetry::list_transfers))
        .route("/host-keys", get(security_ops::list_host_keys))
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
            "/notifications/{name}",
            delete(security_ops::delete_notification),
        )
        .route(
            "/notifications/{name}/test",
            post(security_ops::test_notification),
        )
        .route("/events", get(telemetry::sse_events))
        .with_state(state)
        .layer(middleware::from_fn_with_state(sec.clone(), api_guard));

    let static_routes = Router::new()
        .route("/", get(assets::serve_index))
        .with_state(sec.clone())
        .route("/assets/css/{name}", get(assets::serve_css))
        .route("/assets/js/{*path}", get(assets::serve_js));

    Router::new()
        .merge(static_routes)
        .nest("/api", api_routes)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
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
    let addr: SocketAddr = bind.parse().map_err(|e| {
        crate::error::MavltBackupError::Config(format!("invalid web.bind '{bind}': {e}"))
    })?;
    let listener = TcpListener::bind(addr).await?;
    info!(address = %addr, "embedded local Web console listening at http://{addr}");
    let router = build_router(state);
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown.cancelled().await;
            info!("embedded Web console shutting down");
        })
        .await
        .map_err(|e| crate::error::MavltBackupError::Io(std::io::Error::other(e)))?;
    Ok(())
}
