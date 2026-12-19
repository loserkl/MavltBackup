use crate::platform;
use crate::web::security::err_resp;
use crate::web::WebState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::stream::Stream;
use serde::Deserialize;
use std::convert::Infallible;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

pub async fn overview(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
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

    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "platform": platform::platform_name(),
        "config_path": state.config_path.display().to_string(),
        "data_dir": cfg.resolved_data_dir().display().to_string(),
        "total_jobs": cfg.jobs.len(),
        "enabled_jobs": cfg.jobs.iter().filter(|j| j.enabled).count(),
        "running_jobs": running_jobs,
        "active_progress": active_progress,
        "notifications_count": cfg.notifications.len(),
        "desktop_notifications": cfg.general.desktop_notifications,
        "use_os_keyring": cfg.security.use_os_keyring,
        "default_host_key_policy": cfg.security.default_host_key_policy,
        "auth_enabled": state.auth_token.is_some(),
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
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.runner.subscribe_events();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
            Some(Ok(Event::default().event("mavltbackup").data(data)))
        }
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}
