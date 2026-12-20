//! Retention dry-run/execution, backup pinning, recovery drills, and quarantine trash restoration.

use super::*;

#[derive(Deserialize)]
pub struct RetentionQuery {
    #[serde(default = "default_true_q")]
    dry_run: bool,
    #[serde(default)]
    expected_plan_digest: Option<String>,
    #[serde(default)]
    allow_anomaly_override: bool,
}
fn default_true_q() -> bool {
    true
}

pub async fn run_job_retention(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<RetentionQuery>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    let db = state.db.clone();
    let secrets = state.secrets.clone();
    let stale_hours = cfg.general.stale_part_hours;
    let dry_run = q.dry_run;
    let expected_digest = q
        .expected_plan_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let allow_anomaly = q.allow_anomaly_override;

    let lock_guard = if !dry_run {
        if state
            .config
            .read_unpoisoned()
            .security
            .requires_step_up_for_delete()
        {
            if let Err(msg) = state.security.consume_step_up_bound(
                &sess.session_id,
                &headers,
                "job.retention.exec",
                &id,
                expected_digest.as_deref(),
            ) {
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "job.retention.exec",
                    &id,
                    "denied",
                    Some(msg),
                );
                return step_up_required_with_digest_resp(
                    "job.retention.exec",
                    &id,
                    expected_digest.as_deref(),
                    msg,
                );
            }
        }
        match state.runner.try_acquire_job_lock(&job) {
            Ok(g) => Some(g),
            Err(crate::error::MavltBackupError::JobLocked(detail)) => {
                return err_resp(
                    StatusCode::CONFLICT,
                    format!("cannot execute retention while job '{detail}' is running"),
                );
            }
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    } else {
        None
    };
    let res = tokio::task::spawn_blocking(move || {
        let _guard = lock_guard;
        run_retention_checked(
            &db,
            Some(&secrets),
            &job,
            None,
            stale_hours,
            dry_run,
            expected_digest.as_deref(),
            allow_anomaly,
            Utc::now(),
        )
    })
    .await;
    match res {
        Ok(Ok(rep)) => {
            if !dry_run {
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "job.retention.exec",
                    &id,
                    "success",
                    Some(&format!(
                        "deleted={} quarantined={} kept={}",
                        rep.deleted, rep.quarantined, rep.kept
                    )),
                );
            }
            Json(rep).into_response()
        }
        Ok(Err(crate::error::MavltBackupError::Validation(msg))) => {
            err_resp(StatusCode::CONFLICT, msg)
        }
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct PinBackupBody {
    pub pinned: bool,
}

/// Pin or unpin a critical backup copy (unpinning requires step-up verification).
pub async fn pin_job_backup(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path((id, transfer_id)): Path<(String, i64)>,
    Json(body): Json<PinBackupBody>,
) -> Response {
    let target = format!("{id}:{transfer_id}");
    if !body.pinned
        && state
            .config
            .read_unpoisoned()
            .security
            .requires_step_up_for_delete()
    {
        let digest = compute_change_digest(&["backup.unpin", &target, "false"]);
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "backup.unpin",
            &target,
            Some(&digest),
        ) {
            return step_up_required_with_digest_resp("backup.unpin", &target, Some(&digest), msg);
        }
    }
    match state.db.get_transfer_by_id(transfer_id) {
        Ok(Some(rec)) if rec.job_id == id => {
            match state.db.set_transfer_pinned(transfer_id, body.pinned) {
                Ok(updated) => {
                    let _ = state.db.record_audit(
                        "admin",
                        &sess.auth_method,
                        if body.pinned {
                            "backup.pin"
                        } else {
                            "backup.unpin"
                        },
                        &target,
                        "success",
                        None,
                    );
                    Json(serde_json::json!({ "ok": updated, "transfer_id": transfer_id, "pinned": body.pinned }))
                    .into_response()
                }
                Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            }
        }
        Ok(_) => err_resp(StatusCode::NOT_FOUND, "backup record not found for job"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize, Default)]
pub struct DrillBody {
    #[serde(default)]
    pub transfer_id: Option<i64>,
    #[serde(default)]
    pub isolated_dir: Option<String>,
}

/// Runs an isolated, non-overwriting recovery drill (never executes scripts or imports DBs).
pub async fn run_job_drill(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
    body: Option<Json<DrillBody>>,
) -> Response {
    let (cfg, job) = {
        let c = state.config.read_unpoisoned().clone();
        let Some(j) = c.jobs.iter().find(|j| j.id == id).cloned() else {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        };
        (c, j)
    };
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let drill_root = match req
        .isolated_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => crate::config::expand_tilde_str(custom),
        None => cfg.resolved_data_dir().join("recovery-drills"),
    };
    let db = state.db.clone();
    let secrets = state.secrets.clone();
    let tid = req.transfer_id;

    let res = tokio::task::spawn_blocking(move || {
        run_recovery_drill(&db, &secrets, &job, tid, &drill_root, None)
    })
    .await;

    match res {
        Ok(Ok(rec)) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "backup.drill",
                &format!("{id}:{}", rec.transfer_id),
                if rec.restore_ok { "success" } else { "failed" },
                Some(&rec.summary),
            );
            Json(rec).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn list_job_drills(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    match state.db.list_recovery_drills(Some(&id), 30) {
        Ok(items) => Json(serde_json::json!({ "job_id": id, "items": items })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Lists backups currently in the delayed-delete quarantine trash for a job.
pub async fn list_job_trash(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    match state.db.list_trashed_backups_for_job(&id) {
        Ok(items) => {
            let total_bytes: i64 = items
                .iter()
                .map(|t| {
                    if t.local_size > 0 {
                        t.local_size
                    } else {
                        t.remote_size
                    }
                    .max(0)
                })
                .sum();
            Json(serde_json::json!({
                "job_id": id,
                "count": items.len(),
                "quarantined_bytes": total_bytes,
                "items": items,
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Restores a quarantined backup from `.mavltbackup-trash` without overwriting existing files.
pub async fn restore_job_trash_item(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path((id, transfer_id)): Path<(String, i64)>,
) -> Response {
    let job = {
        let cfg = state.config.read_unpoisoned();
        let Some(j) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
            return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
        };
        j
    };
    let _lock = match state.runner.try_acquire_job_lock(&job) {
        Ok(g) => g,
        Err(crate::error::MavltBackupError::JobLocked(detail)) => {
            return err_resp(
                StatusCode::CONFLICT,
                format!("job '{detail}' is currently locked"),
            );
        }
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    match restore_from_trash(&state.db, &job, transfer_id) {
        Ok(path) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "backup.trash.restore",
                &format!("{id}:{transfer_id}"),
                "success",
                None,
            );
            Json(serde_json::json!({
                "ok": true,
                "transfer_id": transfer_id,
                "restored_path": path.display().to_string(),
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    }
}
