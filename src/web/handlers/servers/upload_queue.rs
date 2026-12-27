//! Daemon-owned background SFTP upload task queue with real-time byte progress,
//! smoothed EWMA speed (bytes/sec), exact ETA, cancellation, and browser-close persistence.

use super::*;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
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
}

impl UploadTaskTracker {
    pub(super) fn snapshot(&self) -> UploadTaskSnapshot {
        self.inner.lock_unpoisoned().snapshot.clone()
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

    fn request_cancel(&self, state: &WebState) {
        {
            // Serialize cancellation with the last check before atomic rename.
            // Once committing, only the worker can report the remote outcome.
            let g = self.inner.lock_unpoisoned();
            if g.snapshot.status != "uploading" {
                return;
            }
            self.cancel.cancel();
        }
        self.mark_cancelled(state);
    }

    pub(super) fn mark_committing(&self, state: &WebState) {
        {
            let mut g = self.inner.lock_unpoisoned();
            if g.snapshot.status != "uploading" || self.cancel.is_cancelled() {
                return;
            }
            g.snapshot.status = "committing".into();
            g.snapshot.bytes_sent = g.snapshot.total_bytes;
            g.snapshot.pct = 100.0;
            g.snapshot.eta_secs = Some(0);
        }
        emit_update(state, "upload committing");
    }

    fn finish(
        &self,
        state: &WebState,
        message: &str,
        update: impl FnOnce(&mut UploadTaskSnapshot),
    ) {
        {
            let mut g = self.inner.lock_unpoisoned();
            // HTTP cancellation and the worker may both report the same terminal state.
            if g.finished_inst.is_some() {
                return;
            }
            update(&mut g.snapshot);
            g.snapshot.finished_at = Some(Utc::now());
            g.finished_inst = Some(Instant::now());
        }
        // A closed browser stops polling. Bound history even if a large queue
        // completes without another request. Never acquire the registry under a task lock.
        if let Some(list) = registry().lock_unpoisoned().get_mut(&state.config_path) {
            if list.len() > MAX_RETAINED {
                prune_entries(list);
            }
        }
        emit_update(state, message);
    }

    pub(super) fn mark_completed(&self, state: &WebState, result_path: String, size: u64) {
        self.finish(state, "upload completed", |s| {
            s.status = "completed".into();
            s.bytes_sent = size;
            s.total_bytes = size;
            s.pct = 100.0;
            s.eta_secs = Some(0);
            s.result_path = Some(result_path);
        });
    }

    pub(super) fn mark_cancelled(&self, state: &WebState) {
        self.finish(state, "upload cancelled", |s| {
            s.status = "cancelled".into();
            s.speed_bps = 0;
            s.eta_secs = None;
            s.error = Some("已取消上传".into());
        });
    }

    pub(super) fn mark_failed(&self, state: &WebState, err: impl Into<String>) {
        self.finish(state, "upload failed", |s| {
            s.status = "failed".into();
            s.speed_bps = 0;
            s.eta_secs = None;
            s.error = Some(err.into());
        });
    }
}

fn emit_update(state: &WebState, msg: &str) {
    state
        .runner
        .emit_event("info", None, None, "upload_progress", msg);
}

const MAX_RETAINED: usize = 30;
type UploadList = VecDeque<Arc<UploadTaskTracker>>;

fn registry() -> &'static Mutex<HashMap<PathBuf, UploadList>> {
    static REG: OnceLock<Mutex<HashMap<PathBuf, UploadList>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn prune_entries(list: &mut UploadList) {
    const KEEP_FINISHED: Duration = Duration::from_secs(15 * 60);
    let mut kept_finished = 0;
    // Newest first. Active tasks never count against the history limit.
    list.retain(|t| {
        let Some(finished) = t.inner.lock_unpoisoned().finished_inst else {
            return true;
        };
        if finished.elapsed() >= KEEP_FINISHED || kept_finished >= MAX_RETAINED {
            return false;
        }
        kept_finished += 1;
        true
    });
}

pub(super) fn register_upload_task(
    state: &WebState,
    server_id: String,
    server_name: String,
    dir: String,
    filename: String,
    target_path: String,
    total_bytes: u64,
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
        cancel: state.shutdown.child_token(),
    });
    {
        let mut map = registry().lock_unpoisoned();
        let list = map.entry(state.config_path.clone()).or_default();
        prune_entries(list);
        list.push_front(tracker.clone());
    }
    emit_update(state, "upload started");
    tracker
}

pub async fn files_list_uploads(State(state): State<WebState>) -> Response {
    #[derive(Serialize)]
    struct Uploads {
        tasks: Vec<UploadTaskSnapshot>,
    }
    let mut tasks = {
        let mut map = registry().lock_unpoisoned();
        if let Some(list) = map.get_mut(&state.config_path) {
            prune_entries(list);
            list.iter().map(|t| t.snapshot()).collect::<Vec<_>>()
        } else {
            Vec::new()
        }
    };
    // Sort and encode after releasing the registry lock.
    tasks.sort_by(|a, b| {
        a.finished_at
            .is_some()
            .cmp(&b.finished_at.is_some())
            .then_with(|| b.started_at.cmp(&a.started_at))
    });
    Json(Uploads { tasks }).into_response()
}

pub async fn files_cancel_upload(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Response {
    let target = {
        let map = registry().lock_unpoisoned();
        map.get(&state.config_path).and_then(|list| {
            list.iter()
                .find(|t| t.inner.lock_unpoisoned().snapshot.id == id)
                .cloned()
        })
    };
    let Some(tracker) = target else {
        return err_resp(StatusCode::NOT_FOUND, "未找到对应的后台上传任务");
    };
    tracker.request_cancel(&state);
    Json(serde_json::json!({ "ok": true, "task": tracker.snapshot() })).into_response()
}

pub async fn files_dismiss_upload(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Response {
    let mut map = registry().lock_unpoisoned();
    if let Some(list) = map.get_mut(&state.config_path) {
        list.retain(|t| {
            let g = t.inner.lock_unpoisoned();
            g.snapshot.id != id || g.finished_inst.is_none()
        });
        if list.is_empty() {
            map.remove(&state.config_path);
        }
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}
