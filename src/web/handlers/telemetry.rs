use crate::common::sync::RwLockExt;
use crate::platform;
use crate::security::exec_guard::redact_exec_output;
use crate::ssh::ops::{parse_log_time_range, LogTimeRange, MAX_LOG_EXPORT_BYTES};
use crate::web::security::{err_resp, AuthenticatedSession};
use crate::web::WebState;
use axum::body::Body;
use axum::extract::{Extension, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, NaiveDate, Utc};
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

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

    let patrol = state.monitor.status_snapshot();
    let notifications_count = cfg.notifications.len() + usize::from(cfg.email.enabled);

    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "platform": platform::platform_name(),
        "config_path": state.config_path.display().to_string(),
        "data_dir": data_dir_path.display().to_string(),
        "total_jobs": cfg.jobs.len(),
        "total_servers": cfg.servers.len(),
        "enabled_jobs": cfg.jobs.iter().filter(|j| j.enabled).count(),
        "running_jobs": running_jobs,
        "active_progress": active_progress,
        "ssh_pool_active": ssh_pool_active,
        "max_concurrent_jobs": cfg.general.max_concurrent_jobs,
        "min_free_disk_mb": cfg.general.min_free_disk_mb,
        "local_disk_free_bytes": local_disk_free_bytes,
        "local_disk_total_bytes": local_disk_total_bytes,
        "notifications_count": notifications_count,
        "email_enabled": cfg.email.enabled,
        "monitor_enabled": cfg.monitor.enabled,
        "monitor_interval_secs": cfg.monitor.interval_secs,
        "patrol_status": {
            "enabled": patrol.enabled,
            "running": patrol.running,
            "last_cycle_at": patrol.last_cycle_at,
            "next_cycle_at": patrol.next_cycle_at,
            "eligible_servers": patrol.eligible_servers,
            "attack_count": patrol.attack_count,
            "anomaly_count": patrol.anomaly_count,
            "unreachable_count": patrol.unreachable_count,
        },
        "desktop_notifications": cfg.general.desktop_notifications,
        "use_os_keyring": cfg.security.use_os_keyring,
        "default_host_key_policy": cfg.security.default_host_key_policy,
        "allow_remote_delete": cfg.security.allow_remote_delete,
        "allow_remote_exec": cfg.security.allow_remote_exec,
        "allow_root_ssh": cfg.security.allow_root_ssh,
        "auth_enabled": state.security.effective_password_protection(),
        "password_protection_enabled": state.security.password_protection_enabled(),
        "compatibility_warnings": cfg.collect_compatibility_warnings(),
        "stats": stats,
    }))
    .into_response()
}

// Serialize the typed rows directly. A page can contain 500 records with long
// paths and checksums, so converting it to serde_json::Value first is costly.
#[derive(Serialize)]
struct LedgerPage<T> {
    items: Vec<T>,
    total: usize,
    limit: usize,
    offset: usize,
    summary: serde_json::Value,
}

#[derive(Deserialize)]
pub struct RunsQuery {
    job_id: Option<String>,
    status: Option<String>,
    since: Option<String>,
    until: Option<String>,
    search: Option<String>,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    paged: Option<bool>,
}
fn default_limit() -> usize {
    50
}

pub async fn list_runs(State(state): State<WebState>, Query(q): Query<RunsQuery>) -> Response {
    let job_filter = q.job_id.as_deref().filter(|s| !s.is_empty());
    let limit = q.limit.clamp(1, 500);
    if q.paged == Some(true) {
        let status_filter = q.status.as_deref().filter(|s| !s.is_empty());
        let since_filter = q.since.as_deref().filter(|s| !s.is_empty());
        let until_filter = q.until.as_deref().filter(|s| !s.is_empty());
        let search_filter = q.search.as_deref().filter(|s| !s.trim().is_empty());
        return match state.db.list_runs_paged(
            job_filter,
            status_filter,
            since_filter,
            until_filter,
            search_filter,
            limit,
            q.offset,
        ) {
            Ok(res) => Json(LedgerPage {
                items: res.items,
                total: res.total,
                limit,
                offset: q.offset,
                summary: serde_json::json!({
                    "ok_count": res.ok_count,
                    "fail_count": res.fail_count,
                    "bytes_downloaded": res.bytes_downloaded,
                    "retention_deleted": res.retention_deleted,
                    "avg_duration_ms": res.avg_duration_ms,
                }),
            })
            .into_response(),
            Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
    }
    match state.db.list_runs(job_filter, limit) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct TransfersQuery {
    job_id: Option<String>,
    run_id: Option<String>,
    status: Option<String>,
    since: Option<String>,
    until: Option<String>,
    search: Option<String>,
    #[serde(default)]
    encrypted_only: bool,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    paged: Option<bool>,
}

pub async fn list_transfers(
    State(state): State<WebState>,
    Query(q): Query<TransfersQuery>,
) -> Response {
    let job_filter = q.job_id.as_deref().filter(|s| !s.is_empty());
    let run_filter = q.run_id.as_deref().filter(|s| !s.is_empty());
    let limit = q.limit.clamp(1, 500);
    if q.paged == Some(true) {
        let status_filter = q.status.as_deref().filter(|s| !s.is_empty());
        let since_filter = q.since.as_deref().filter(|s| !s.is_empty());
        let until_filter = q.until.as_deref().filter(|s| !s.is_empty());
        let search_filter = q.search.as_deref().filter(|s| !s.trim().is_empty());
        return match state.db.list_transfers_paged(
            job_filter,
            run_filter,
            status_filter,
            since_filter,
            until_filter,
            search_filter,
            q.encrypted_only,
            limit,
            q.offset,
        ) {
            Ok(res) => Json(LedgerPage {
                items: res.items,
                total: res.total,
                limit,
                offset: q.offset,
                summary: serde_json::json!({
                    "downloaded_count": res.downloaded_count,
                    "failed_count": res.failed_count,
                    "encrypted_count": res.encrypted_count,
                    "pinned_count": res.pinned_count,
                    "total_bytes": res.total_bytes,
                }),
            })
            .into_response(),
            Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
    }
    match state.db.list_transfers(job_filter, run_filter, limit) {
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
                _ = tx.closed() => {
                    break;
                }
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
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            let payload = serde_json::json!({ "kind": "resync" }).to_string();
                            if tx.send(Ok(Event::default().event("mavltbackup").data(payload))).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let stream = tokio_stream::wrappers::ReceiverStream::new(mpsc_rx);
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[derive(Deserialize)]
pub struct LocalLogExportBody {
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub keyword: Option<String>,
}

fn parse_log_file_date_suffix(file_name: &str) -> Option<NaiveDate> {
    let suffix = file_name.strip_prefix("mavltbackup.log.")?;
    NaiveDate::parse_from_str(suffix, "%Y-%m-%d").ok()
}

/// Reads rotated `mavltbackup.log*` files in chronological order and extracts lines within `range`,
/// carrying multi-line continuations and enforcing `MAX_LOG_EXPORT_BYTES` plus credential redaction.
pub fn export_local_daemon_logs_from_dir(
    logs_dir: &Path,
    range: &LogTimeRange,
    level: Option<&str>,
    job_id: Option<&str>,
    keyword: Option<&str>,
) -> std::io::Result<(String, usize, bool)> {
    if !logs_dir.is_dir() {
        return Ok((String::new(), 0, false));
    }

    let mut files = Vec::new();
    for entry in fs::read_dir(logs_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("mavltbackup.log") {
            continue;
        }
        let path = entry.path();
        if !fs::symlink_metadata(&path)
            .map(|m| m.is_file())
            .unwrap_or(false)
        {
            continue;
        }
        if let Some(file_date) = parse_log_file_date_suffix(&name) {
            if let Some(su) = range.since_utc {
                if file_date < su.date_naive() - chrono::Duration::days(1) {
                    continue;
                }
            }
            if let Some(uu) = range.until_utc {
                if file_date > uu.date_naive() + chrono::Duration::days(1) {
                    continue;
                }
            }
        }
        files.push((name, path));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let level_needle = level
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty() && s != "ALL");
    let job_needle = job_id.map(str::trim).filter(|s| !s.is_empty());
    let kw_lower = keyword
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut out = String::new();
    let mut matched_lines = 0usize;
    let mut truncated = false;

    'outer: for (_, path) in files {
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let reader = BufReader::new(file);
        let mut in_range = !range.is_active();
        let mut in_meta_match = true;

        for line_res in reader.lines() {
            let line = match line_res {
                Ok(l) => l,
                Err(_) => continue,
            };
            let first_tok = line.split_whitespace().next().unwrap_or("");
            if let Ok(dt) = DateTime::parse_from_rfc3339(first_tok) {
                let dt_utc = dt.with_timezone(&Utc);
                let mut ok = true;
                if let Some(su) = range.since_utc {
                    if dt_utc < su {
                        ok = false;
                    }
                }
                if let Some(uu) = range.until_utc {
                    if dt_utc > uu {
                        ok = false;
                    }
                }
                in_range = ok;

                let mut meta_ok = true;
                if let Some(ref lv) = level_needle {
                    let has_lv = line
                        .split_whitespace()
                        .nth(1)
                        .map(|tok| tok.eq_ignore_ascii_case(lv))
                        .unwrap_or(false)
                        || line.to_ascii_uppercase().contains(&format!(" {lv} "));
                    if !has_lv {
                        meta_ok = false;
                    }
                }
                if let Some(jid) = job_needle {
                    if !line.contains(&format!("job_id={jid}"))
                        && !line.contains(&format!("[{jid}]"))
                    {
                        meta_ok = false;
                    }
                }
                in_meta_match = meta_ok;
            }

            if !in_range || !in_meta_match {
                continue;
            }
            if let Some(ref kw) = kw_lower {
                if !line.to_ascii_lowercase().contains(kw) {
                    continue;
                }
            }
            if out.len() + line.len() + 1 > MAX_LOG_EXPORT_BYTES {
                truncated = true;
                break 'outer;
            }
            out.push_str(&line);
            out.push('\n');
            matched_lines += 1;
        }
    }

    Ok((redact_exec_output(&out), matched_lines, truncated))
}

pub async fn export_local_logs(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<LocalLogExportBody>,
) -> Response {
    let range = match parse_log_time_range(body.since.as_deref(), body.until.as_deref()) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if let Some(ref kw) = body.keyword {
        if kw.len() > 120 || kw.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "日志过滤关键词长度需 <= 120 且不能包含换行",
            );
        }
    }
    let logs_dir = state
        .config
        .read_unpoisoned()
        .resolved_data_dir()
        .join("logs");
    let level = body.level.clone();
    let job_id = body.job_id.clone();
    let keyword = body.keyword.clone();
    let range_for_task = range.clone();

    let res = tokio::task::spawn_blocking(move || {
        export_local_daemon_logs_from_dir(
            &logs_dir,
            &range_for_task,
            level.as_deref(),
            job_id.as_deref(),
            keyword.as_deref(),
        )
    })
    .await;

    match res {
        Ok(Ok((content, line_count, truncated))) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "logs.local.export",
                "daemon",
                "success",
                Some(&format!(
                    "lines={} since={} until={} truncated={}",
                    line_count,
                    range.since.as_deref().unwrap_or("-"),
                    range.until.as_deref().unwrap_or("-"),
                    truncated,
                )),
            );
            let range_suffix = match (&range.since, &range.until) {
                (Some(s), Some(u)) => format!(
                    "_{}_{}",
                    s.replace(['-', ':'], "").replace(' ', "-"),
                    u.replace(['-', ':'], "").replace(' ', "-")
                ),
                (Some(s), None) => format!("_from-{}", s.replace(['-', ':'], "").replace(' ', "-")),
                (None, Some(u)) => format!("_to-{}", u.replace(['-', ':'], "").replace(' ', "-")),
                (None, None) => String::new(),
            };
            let fname = format!("mavltbackup-daemon{range_suffix}.log");
            let mut resp = Response::new(Body::from(content));
            let hdrs = resp.headers_mut();
            hdrs.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{fname}\"")) {
                hdrs.insert(header::CONTENT_DISPOSITION, v);
            }
            if let Ok(v) = HeaderValue::from_str(&line_count.to_string()) {
                hdrs.insert("x-mavltbackup-lines", v);
            }
            hdrs.insert(
                "x-mavltbackup-truncated",
                HeaderValue::from_static(if truncated { "true" } else { "false" }),
            );
            resp
        }
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_export_local_daemon_logs_time_range_level_and_redaction() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("mavltbackup.log.2026-12-19"),
            "2026-12-19T23:59:50Z  INFO old-day-entry\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("mavltbackup.log.2026-12-20"),
            concat!(
                "2026-12-20T05:00:00Z  INFO before-range job_id=alpha\n",
                "2026-12-20T05:15:00Z  ERROR inside-range job_id=alpha --password=TopSecret123\n",
                "  detail continuation line\n",
                "2026-12-20T05:20:00Z  INFO inside-info job_id=beta\n",
                "2026-12-20T06:05:00Z  ERROR after-range job_id=alpha\n",
            ),
        )
        .unwrap();

        let range =
            parse_log_time_range(Some("2026-12-20T05:10:00Z"), Some("2026-12-20T05:30:00Z"))
                .unwrap();

        let (text, lines, truncated) = export_local_daemon_logs_from_dir(
            dir.path(),
            &range,
            Some("error"),
            Some("alpha"),
            None,
        )
        .unwrap();
        assert!(!truncated);
        assert_eq!(lines, 2);
        assert!(text.contains("inside-range"));
        assert!(text.contains("detail continuation line"));
        assert!(text.contains("[REDACTED]"));
        assert!(!text.contains("TopSecret123"));
        assert!(!text.contains("before-range"));
        assert!(!text.contains("inside-info"));
        assert!(!text.contains("after-range"));
        assert!(!text.contains("old-day-entry"));
    }
}
