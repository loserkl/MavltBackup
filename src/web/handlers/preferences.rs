//! SQLite-backed unified local preferences & workbench state API.
//!
//! Centralizes console UI preferences, pinned remote directories, pinned server logs/configs,
//! and custom ops command snippets inside `mavltbackup.db` (`user_preferences` table) instead of
//! browser-local `localStorage`.

use crate::storage::db::validate_preference_key;
use crate::web::security::err_resp;
use crate::web::WebState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::collections::BTreeMap;

/// Returns all locally persisted user preferences and workbench state from SQLite.
pub async fn list_preferences(State(state): State<WebState>) -> Response {
    match state.db.list_user_preferences() {
        Ok(map) => {
            let mut preferences = BTreeMap::new();
            let mut updated_at = BTreeMap::new();
            for (k, rec) in map {
                preferences.insert(k.clone(), rec.value);
                updated_at.insert(k, rec.updated_at);
            }
            Json(serde_json::json!({
                "preferences": preferences,
                "updated_at": updated_at,
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct BatchPreferencesBody {
    pub preferences: BTreeMap<String, serde_json::Value>,
    /// When true, existing database entries are preserved (used for one-time migration from legacy browser localStorage).
    #[serde(default)]
    pub only_if_absent: bool,
}

/// Atomically persists a batch of preference entries into SQLite.
pub async fn upsert_preferences_batch(
    State(state): State<WebState>,
    Json(body): Json<BatchPreferencesBody>,
) -> Response {
    if body.preferences.len() > 100 {
        return err_resp(StatusCode::BAD_REQUEST, "单次批量写入偏好项不能超过 100 项");
    }
    for k in body.preferences.keys() {
        if let Err(e) = validate_preference_key(k) {
            return err_resp(StatusCode::BAD_REQUEST, e.to_string());
        }
    }
    match state
        .db
        .upsert_user_preferences_batch(&body.preferences, body.only_if_absent)
    {
        Ok(written) => Json(serde_json::json!({
            "ok": true,
            "written": written,
        }))
        .into_response(),
        Err(e) => {
            let status = match e {
                crate::error::MavltBackupError::Validation(_) => StatusCode::BAD_REQUEST,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            err_resp(status, e.to_string())
        }
    }
}

#[derive(Deserialize)]
pub struct SetPreferenceBody {
    pub value: serde_json::Value,
}

/// Upserts a single preference key into SQLite.
pub async fn set_preference(
    State(state): State<WebState>,
    Path(key): Path<String>,
    Json(body): Json<SetPreferenceBody>,
) -> Response {
    if let Err(e) = validate_preference_key(&key) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    match state.db.upsert_user_preference(&key, &body.value) {
        Ok(rec) => Json(serde_json::json!({
            "ok": true,
            "key": rec.key,
            "value": rec.value,
            "updated_at": rec.updated_at,
        }))
        .into_response(),
        Err(e) => {
            let status = match e {
                crate::error::MavltBackupError::Validation(_) => StatusCode::BAD_REQUEST,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            err_resp(status, e.to_string())
        }
    }
}

/// Removes a single preference key from SQLite.
pub async fn delete_preference(State(state): State<WebState>, Path(key): Path<String>) -> Response {
    if let Err(e) = validate_preference_key(&key) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    match state.db.delete_user_preference(&key) {
        Ok(deleted) => Json(serde_json::json!({
            "ok": true,
            "deleted": deleted,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
