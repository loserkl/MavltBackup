use crate::common::sync::RwLockExt;
use crate::platform;
use crate::web::security::{err_resp, AuthenticatedSession};
use crate::web::WebState;
use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::stream::Stream;
use serde::Deserialize;
use std::convert::Infallible;

pub async fn overview(State(state): State<WebState>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let stats = match state.db.get_overview_stats() {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let running_jobs: Vec<String> = cfg
        .jobs
        .iter()
        .filter(|j| state.runner.is_job_running(&j.id))
        .map(|j| j.id.clone())
        .collect();
    let active_progress = state.runner.list_active_progress();
    let ssh_pool_active = state.ssh_pool.active_count().await;
    let data_dir_path = cfg.resolved_data_dir();
    let probe_dir = if data_dir_path.exists() {
        data_dir_path.clone()
    } else {
        data_dir_path
            .ancestors()
            .find(|a| a.exists())
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| data_dir_path.clone())
    };
    let local_disk_free_bytes = fs2::available_space(&probe_dir).ok();
    let local_disk_total_bytes = fs2::total_space(&probe_dir).ok();

    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "platform": platform::platform_name(),
        "config_path": state.config_path.display().to_string(),
        "data_dir": data_dir_path.display().to_string(),
        "total_jobs": cfg.jobs.len(),
        "enabled_jobs": cfg.jobs.iter().filter(|j| j.enabled).count(),
        "running_jobs": running_jobs,
        "active_progress": active_progress,
        "ssh_pool_active": ssh_pool_active,
        "max_concurrent_jobs": cfg.general.max_concurrent_jobs,
        "min_free_disk_mb": cfg.general.min_free_disk_mb,
        "local_disk_free_bytes": local_disk_free_bytes,
        "local_disk_total_bytes": local_disk_total_bytes,
        "notifications_count": cfg.notifications.len(),
        "desktop_notifications": cfg.general.desktop_notifications,
        "use_os_keyring": cfg.security.use_os_keyring,
        "default_host_key_policy": cfg.security.default_host_key_policy,
        "allow_remote_delete": cfg.security.allow_remote_delete,
        "allow_remote_exec": cfg.security.allow_remote_exec,
        "allow_root_ssh": cfg.security.allow_root_ssh,
        "auth_enabled": true,
        "compatibility_warnings": cfg.collect_compatibility_warnings(),
        "stats": stats,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct RunsQuery {
    job_id: Option<String>,
    #[serde(default = "default_limit")]
    limit: usize,
}
fn default_limit() -> usize {
    50
}

pub async fn list_runs(State(state): State<WebState>, Query(q): Query<RunsQuery>) -> Response {
    let job_filter = q.job_id.as_deref().filter(|s| !s.is_empty());
    match state.db.list_runs(job_filter, q.limit.clamp(1, 500)) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct TransfersQuery {
    job_id: Option<String>,
    run_id: Option<String>,
    #[serde(default = "default_limit")]
    limit: usize,
}

pub async fn list_transfers(
    State(state): State<WebState>,
    Query(q): Query<TransfersQuery>,
) -> Response {
    let job_filter = q.job_id.as_deref().filter(|s| !s.is_empty());
    let run_filter = q.run_id.as_deref().filter(|s| !s.is_empty());
    match state
        .db
        .list_transfers(job_filter, run_filter, q.limit.clamp(1, 500))
    {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn sse_events(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let mut rx = state.runner.subscribe_events();
    let shutdown = state.shutdown.clone();
    let session_cancel = sess.cancel_token;
    let sec = state.security.clone();
    let (tx, mpsc_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(32);

    tokio::spawn(async move {
        // Self-sweep every 1s so an SSE-only connection with ZERO subsequent HTTP requests
        // still terminates promptly on idle timeout, max lifetime, epoch change, or sleep skew.
        let mut sweep_tick = tokio::time::interval(std::time::Duration::from_secs(1));
        sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    let payload = serde_json::json!({
                        "kind": "session_locked",
                        "reason": "daemon_shutdown",
                    }).to_string();
                    let _ = tx.send(Ok(Event::default().event("session_locked").data(payload))).await;
                    break;
                }
                _ = session_cancel.cancelled() => {
                    let reason = sec.last_lock_reason();
                    let payload = serde_json::json!({
                        "kind": "session_locked",
                        "reason": reason,
                    }).to_string();
                    let _ = tx.send(Ok(Event::default().event("session_locked").data(payload))).await;
                    break;
                }
                _ = sweep_tick.tick() => {
                    sec.sweep_stale_and_epoch();
                }
                msg = rx.recv() => {
                    match msg {
                        Ok(ev) => {
                            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                            if tx.send(Ok(Event::default().event("mavltbackup").data(data))).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let stream = tokio_stream::wrappers::ReceiverStream::new(mpsc_rx);
    Sse::new(stream).keep_alive(KeepAlive::default())
}
