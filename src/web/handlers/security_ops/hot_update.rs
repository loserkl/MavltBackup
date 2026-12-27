//! Protected Web API handlers for online UI hot-update configuration, checking, applying, and rollback.

use super::*;
use crate::config::{validate_hot_update_config, HotUpdateConfig};
use crate::web::security::compute_change_digest;

pub async fn get_hot_update_status(State(state): State<WebState>) -> Response {
    let hu_cfg = state.config.read_unpoisoned().hot_update.clone();
    Json(state.hot_update.status(&hu_cfg)).into_response()
}

#[derive(Deserialize)]
pub struct UpdateHotUpdateSettingsBody {
    pub release_url: Option<String>,
    pub auto_check: Option<bool>,
}

pub async fn update_hot_update_settings(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<UpdateHotUpdateSettingsBody>,
) -> Response {
    let (cur_hu, step_up_settings) = {
        let cfg = state.config.read_unpoisoned();
        (
            cfg.hot_update.clone(),
            cfg.security.requires_step_up_for_settings(),
        )
    };

    let next_url = body
        .release_url
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| cur_hu.release_url.clone());
    let next_auto = body.auto_check.unwrap_or(cur_hu.auto_check);

    let candidate = HotUpdateConfig {
        release_url: next_url.clone(),
        auto_check: next_auto,
    };
    if let Err(e) = validate_hot_update_config(&candidate) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }

    let changed = candidate != cur_hu;
    if changed && step_up_settings {
        let auto_str = next_auto.to_string();
        let digest = compute_change_digest(&["hot_update.settings", &next_url, &auto_str]);
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "hot_update.settings",
            "hot_update",
            Some(&digest),
        ) {
            return step_up_required_with_digest_resp(
                "hot_update.settings",
                "hot_update",
                Some(&digest),
                msg,
            );
        }
    }

    if changed {
        let mut cfg = state.config.write_unpoisoned();
        if !state.security.session_still_active(&sess) {
            return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
        }
        let mut updated = cfg.clone();
        updated.hot_update = candidate.clone();
        if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        *cfg = updated;
        drop(cfg);
        notify_scheduler_reload(&state);
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "hot_update.settings",
            "hot_update",
            "success",
            Some(&format!(
                "configured={}, auto_check={}",
                !candidate.release_url.is_empty(),
                candidate.auto_check
            )),
        );
    }

    Json(state.hot_update.status(&candidate)).into_response()
}

#[derive(Deserialize, Default)]
pub struct HotUpdateCheckBody {
    #[serde(default)]
    pub release_url: Option<String>,
}

pub async fn check_hot_update(
    State(state): State<WebState>,
    Json(body): Json<HotUpdateCheckBody>,
) -> Response {
    let target_url = body
        .release_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            state
                .config
                .read_unpoisoned()
                .hot_update
                .release_url
                .clone()
        });

    if target_url.is_empty() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "请先粘贴 Release 更新源链接后再检查更新",
        );
    }

    match state.hot_update.check(&target_url).await {
        Ok(res) => Json(res).into_response(),
        Err(msg) => err_resp(StatusCode::BAD_REQUEST, msg),
    }
}

#[derive(Deserialize, Default)]
pub struct HotUpdateApplyBody {
    #[serde(default)]
    pub release_url: Option<String>,
    #[serde(default)]
    pub expected_version: Option<String>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

pub async fn apply_hot_update(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<HotUpdateApplyBody>,
) -> Response {
    let (saved_cfg, step_up_settings) = {
        let cfg = state.config.read_unpoisoned();
        (
            cfg.hot_update.clone(),
            cfg.security.requires_step_up_for_settings(),
        )
    };
    let target_url = body
        .release_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| saved_cfg.release_url.clone());

    if target_url.is_empty() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "请先填写 Release 更新源链接后再执行热更新",
        );
    }
    if let Err(e) = validate_hot_update_config(&HotUpdateConfig {
        release_url: target_url.clone(),
        auto_check: saved_cfg.auto_check,
    }) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }

    if step_up_settings {
        let ver_part = body.expected_version.as_deref().unwrap_or("").trim();
        let sha_part = body.expected_sha256.as_deref().unwrap_or("").trim();
        let digest = compute_change_digest(&["hot_update.apply", &target_url, ver_part, sha_part]);
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "hot_update.apply",
            "hot_update",
            Some(&digest),
        ) {
            return step_up_required_with_digest_resp(
                "hot_update.apply",
                "hot_update",
                Some(&digest),
                msg,
            );
        }
    }

    match state
        .hot_update
        .apply(
            &target_url,
            body.expected_version.as_deref(),
            body.expected_sha256.as_deref(),
        )
        .await
    {
        Ok(_) => {
            let hu_cfg = state.config.read_unpoisoned().hot_update.clone();
            let status = state.hot_update.status(&hu_cfg);
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "hot_update.apply",
                status.active_version.as_deref().unwrap_or("unknown"),
                "success",
                Some(&format!("files={}", status.active_file_count.unwrap_or(0))),
            );
            Json(status).into_response()
        }
        Err(msg) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "hot_update.apply",
                "hot_update",
                "failed",
                Some(&msg),
            );
            err_resp(StatusCode::BAD_REQUEST, msg)
        }
    }
}

pub async fn rollback_hot_update(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
) -> Response {
    let step_up_settings = state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_settings();
    if step_up_settings {
        if let Err(msg) = state.security.consume_step_up(
            &sess.session_id,
            &headers,
            "hot_update.rollback",
            "hot_update",
        ) {
            return step_up_required_resp("hot_update.rollback", "hot_update", msg);
        }
    }

    match state.hot_update.rollback() {
        Ok(()) => {
            let hu_cfg = state.config.read_unpoisoned().hot_update.clone();
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "hot_update.rollback",
                "hot_update",
                "success",
                Some("restored built-in web console assets"),
            );
            Json(state.hot_update.status(&hu_cfg)).into_response()
        }
        Err(msg) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}
