//! Daemon-owned background SFTP upload task queue with real-time byte progress,
//! smoothed EWMA speed (bytes/sec), exact ETA, cancellation, and browser-close persistence.

use super::*;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize)]
pub struct UploadTaskSnapshot {
    pub id: String,
    pub server_id: String,
    pub server_name: String,
    pub dir: String,
    pub filename: String,
    pub target_path: String,
    pub status: String,
    pub bytes_sent: u64,
    pub total_bytes: u64,
    pub pct: f64,
    pub speed_bps: u64,
    pub eta_secs: Option<u64>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
    pub result_path: Option<String>,
}

struct UploadTaskInner {
    snapshot: UploadTaskSnapshot,
    started_inst: Instant,
    last_sample_inst: Instant,
    last_sample_bytes: u64,
    ewma_bps: f64,
    finished_inst: Option<Instant>,
}

pub(super) struct UploadTaskTracker {
    inner: Mutex<UploadTaskInner>,
    pub(super) cancel: CancellationToken,
    runner: crate::engine::runner::JobRunner,
}

impl UploadTaskTracker {
    fn emit_update(&self, msg: &str) {
        self.runner
            .emit_event("info", None, None, "upload_progress", msg.to_string());
    }

    pub(super) fn snapshot(&self) -> UploadTaskSnapshot {
        self.inner.lock_unpoisoned().snapshot.clone()
    }

    pub(super) fn is_active(&self) -> bool {
        let s = &self.inner.lock_unpoisoned().snapshot.status;
        s == "uploading" || s == "committing"
    }

    fn finished_age(&self) -> Option<Duration> {
        self.inner
            .lock_unpoisoned()
            .finished_inst
            .map(|t| t.elapsed())
    }

    pub(super) fn record_progress(&self, bytes_sent: u64) {
        let mut g = self.inner.lock_unpoisoned();
        if g.snapshot.status != "uploading" {
            return;
        }
        let now = Instant::now();
        let clamped = if g.snapshot.total_bytes > 0 {
            bytes_sent.min(g.snapshot.total_bytes)
        } else {
            bytes_sent
        };
        g.snapshot.bytes_sent = clamped;

        let dt = now.duration_since(g.last_sample_inst).as_secs_f64();
        if dt >= 0.25 {
            let delta = clamped.saturating_sub(g.last_sample_bytes) as f64;
            let inst_bps = delta / dt;
            g.ewma_bps = if g.ewma_bps <= 1.0 {
                inst_bps
            } else {
                g.ewma_bps * 0.65 + inst_bps * 0.35
            };
            g.last_sample_inst = now;
            g.last_sample_bytes = clamped;
        } else if g.ewma_bps <= 1.0 && clamped > 0 {
            let total_dt = now.duration_since(g.started_inst).as_secs_f64().max(0.05);
            g.ewma_bps = clamped as f64 / total_dt;
        }

        let speed_bps = g.ewma_bps.max(0.0).round() as u64;
        g.snapshot.speed_bps = speed_bps;
        g.snapshot.pct = if g.snapshot.total_bytes > 0 {
            ((clamped as f64 / g.snapshot.total_bytes as f64) * 100.0).min(100.0)
        } else {
            100.0
        };
        g.snapshot.eta_secs = if clamped >= g.snapshot.total_bytes {
            Some(0)
        } else if speed_bps > 0 {
            let rem = g.snapshot.total_bytes.saturating_sub(clamped);
            Some(rem.div_ceil(speed_bps))
        } else {
            None
        };
    }

    pub(super) fn mark_committing(&self) {
        let mut changed = false;
        {
            let mut g = self.inner.lock_unpoisoned();
            if g.snapshot.status == "uploading" {
                g.snapshot.status = "committing".into();
                g.snapshot.bytes_sent = g.snapshot.total_bytes;
                g.snapshot.pct = 100.0;
                g.snapshot.eta_secs = Some(0);
                changed = true;
            }
        }
        if changed {
            self.emit_update("upload committing");
        }
    }

    pub(super) fn mark_completed(&self, result_path: String, size: u64) {
        let mut changed = false;
        {
            let mut g = self.inner.lock_unpoisoned();
            if g.snapshot.status != "cancelled" {
                g.snapshot.status = "completed".into();
                g.snapshot.bytes_sent = size;
                g.snapshot.total_bytes = size;
                g.snapshot.pct = 100.0;
                g.snapshot.eta_secs = Some(0);
                g.snapshot.result_path = Some(result_path);
                g.snapshot.finished_at = Some(Utc::now());
                g.finished_inst = Some(Instant::now());
                changed = true;
            }
        }
        if changed {
            self.emit_update("upload completed");
        }
    }

    pub(super) fn mark_cancelled(&self) {
        {
            let mut g = self.inner.lock_unpoisoned();
            g.snapshot.status = "cancelled".into();
            g.snapshot.speed_bps = 0;
            g.snapshot.eta_secs = None;
            g.snapshot.error = Some("已取消上传".into());
            g.snapshot.finished_at = Some(Utc::now());
            g.finished_inst = Some(Instant::now());
        }
        self.emit_update("upload cancelled");
    }

    pub(super) fn mark_failed(&self, err: impl Into<String>) {
        let mut changed = false;
        {
            let mut g = self.inner.lock_unpoisoned();
            if g.snapshot.status != "cancelled" {
                g.snapshot.status = "failed".into();
                g.snapshot.speed_bps = 0;
                g.snapshot.eta_secs = None;
                g.snapshot.error = Some(err.into());
                g.snapshot.finished_at = Some(Utc::now());
                g.finished_inst = Some(Instant::now());
                changed = true;
            }
        }
        if changed {
            self.emit_update("upload failed");
        }
    }
}

fn registry() -> &'static Mutex<HashMap<PathBuf, Vec<Arc<UploadTaskTracker>>>> {
    static REG: OnceLock<Mutex<HashMap<PathBuf, Vec<Arc<UploadTaskTracker>>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn prune_entries(list: &mut Vec<Arc<UploadTaskTracker>>) {
    const KEEP_FINISHED: Duration = Duration::from_secs(15 * 60);
    const MAX_RETAINED: usize = 30;
    list.retain(|t| t.is_active() || t.finished_age().is_none_or(|age| age < KEEP_FINISHED));
    if list.len() > MAX_RETAINED {
        let mut kept_finished = 0usize;
        let mut keep = vec![false; list.len()];
        for (i, t) in list.iter().enumerate().rev() {
            if t.is_active() {
                keep[i] = true;
            } else if kept_finished < MAX_RETAINED {
                keep[i] = true;
                kept_finished += 1;
            }
        }
        let mut idx = 0;
        list.retain(|_| {
            let k = keep[idx];
            idx += 1;
            k
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn register_upload_task(
    config_path: &FsPath,
    server_id: String,
    server_name: String,
    dir: String,
    filename: String,
    target_path: String,
    total_bytes: u64,
    shutdown: &CancellationToken,
    runner: crate::engine::runner::JobRunner,
) -> Arc<UploadTaskTracker> {
    let now = Instant::now();
    let tracker = Arc::new(UploadTaskTracker {
        inner: Mutex::new(UploadTaskInner {
            snapshot: UploadTaskSnapshot {
                id: uuid::Uuid::new_v4().simple().to_string(),
                server_id,
                server_name,
                dir,
                filename,
                target_path,
                status: "uploading".into(),
                bytes_sent: 0,
                total_bytes,
                pct: 0.0,
                speed_bps: 0,
                eta_secs: None,
                started_at: Utc::now(),
                finished_at: None,
                error: None,
                result_path: None,
            },
            started_inst: now,
            last_sample_inst: now,
            last_sample_bytes: 0,
            ewma_bps: 0.0,
            finished_inst: None,
        }),
        cancel: shutdown.child_token(),
        runner,
    });
    {
        let mut map = registry().lock_unpoisoned();
        let list = map.entry(config_path.to_path_buf()).or_default();
        prune_entries(list);
        list.push(tracker.clone());
    }
    tracker.emit_update("upload started");
    tracker
}

pub async fn files_list_uploads(State(state): State<WebState>) -> Response {
    let mut map = registry().lock_unpoisoned();
    let tasks = if let Some(list) = map.get_mut(&state.config_path) {
        prune_entries(list);
        let mut snaps: Vec<UploadTaskSnapshot> = list.iter().map(|t| t.snapshot()).collect();
        // Active tasks first, then newest first
        snaps.sort_by(|a, b| {
            let a_act = a.status == "uploading" || a.status == "committing";
            let b_act = b.status == "uploading" || b.status == "committing";
            b_act
                .cmp(&a_act)
                .then_with(|| b.started_at.cmp(&a.started_at))
        });
        snaps
    } else {
        Vec::new()
    };
    Json(serde_json::json!({ "tasks": tasks })).into_response()
}

pub async fn files_cancel_upload(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Response {
    let target = {
        let map = registry().lock_unpoisoned();
        map.get(&state.config_path)
            .and_then(|list| list.iter().find(|t| t.snapshot().id == id).cloned())
    };
    let Some(tracker) = target else {
        return err_resp(StatusCode::NOT_FOUND, "未找到对应的后台上传任务");
    };
    tracker.cancel.cancel();
    if tracker.is_active() {
        tracker.mark_cancelled();
    }
    Json(serde_json::json!({ "ok": true, "task": tracker.snapshot() })).into_response()
}

pub async fn files_dismiss_upload(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Response {
    let mut map = registry().lock_unpoisoned();
    if let Some(list) = map.get_mut(&state.config_path) {
        list.retain(|t| t.snapshot().id != id || t.is_active());
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}
