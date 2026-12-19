use crate::config::NotificationConfig;
use crate::notify::AlertPayload;
use crate::security::secrets::{SecretBackend, SecretString};
use crate::ssh::client::probe_host_key;
use crate::web::handlers::notify_scheduler_reload;
use crate::web::security::{err_resp, validate_webhook_url};
use crate::web::WebState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

pub async fn list_host_keys(State(state): State<WebState>) -> Response {
    match state.verifier.list_known() {
        Ok(keys) => Json(keys).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct TrustHostBody {
    host: String,
    #[serde(default = "default_port")]
    port: u16,
}
fn default_port() -> u16 {
    22
}

pub async fn trust_host_key(
    State(state): State<WebState>,
    Json(body): Json<TrustHostBody>,
) -> Response {
    if body.host.trim().is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "host is required");
    }
    match probe_host_key(body.host.trim(), body.port, 15, &state.verifier).await {
        Ok(info) => {
            if let Err(e) = state.verifier.record_trusted(
                &info.host,
                info.port,
                &info.key_type,
                &info.public_key_b64,
                &info.fingerprint_sha256,
            ) {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            state.runner.emit_event(
                "info",
                None,
                None,
                "host_key_pinned",
                format!(
                    "Pinned SSH host key {}:{} ({} {})",
                    info.host, info.port, info.key_type, info.fingerprint_sha256
                ),
            );
            Json(info).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

pub async fn delete_host_key(
    State(state): State<WebState>,
    Path((host, port)): Path<(String, u16)>,
) -> Response {
    match state.verifier.remove_host(&host, port) {
        Ok(removed) => Json(serde_json::json!({ "ok": true, "removed": removed })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn list_secrets(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    match state.secrets.list_vault_keys() {
        Ok(vault_keys) => Json(serde_json::json!({
            "use_os_keyring": cfg.security.use_os_keyring,
            "vault_path": cfg.resolved_vault_path().display().to_string(),
            "vault_keys": vault_keys,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct SetSecretBody {
    name: String,
    value: String,
    #[serde(default)]
    prefer_vault: bool,
}

pub async fn set_secret(
    State(state): State<WebState>,
    Json(body): Json<SetSecretBody>,
) -> Response {
    match state
        .secrets
        .set(&body.name, &SecretString::new(body.value), body.prefer_vault)
    {
        Ok(backend) => {
            let prefix = match backend {
                SecretBackend::Keyring => "keyring",
                SecretBackend::Vault => "vault",
            };
            Json(serde_json::json!({
                "ok": true,
                "backend": backend,
                "reference": format!("{prefix}:{}", body.name)
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn delete_secret(State(state): State<WebState>, Path(name): Path<String>) -> Response {
    match state.secrets.delete(&name) {
        Ok(deleted) => Json(serde_json::json!({ "ok": true, "deleted": deleted })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn list_notifications(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let redacted: Vec<_> = cfg
        .notifications
        .iter()
        .map(|n| {
            serde_json::json!({
                "name": n.name,
                "enabled": n.enabled,
                "kind": n.kind,
                "url_masked": mask_webhook_url(&n.url),
                "secret_ref": n.secret_ref,
                "on_failure": n.on_failure,
                "on_recovery": n.on_recovery,
                "on_success": n.on_success,
                "on_retention_error": n.on_retention_error,
                "timeout_secs": n.timeout_secs,
                "has_secret": n.secret_ref.as_deref().map(|s| !s.is_empty()).unwrap_or(false),
            })
        })
        .collect();
    Json(redacted).into_response()
}

fn mask_webhook_url(url: &str) -> String {
    if url.len() <= 36 {
        return url.to_string();
    }
    let prefix: String = url.chars().take(28).collect();
    let suffix: String = url
        .chars()
        .rev()
        .take(6)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    format!("{prefix}…{suffix}")
}

pub async fn upsert_notification(
    State(state): State<WebState>,
    Json(mut ch): Json<NotificationConfig>,
) -> Response {
    let mut cfg = state.config.write().unwrap();
    let mut updated = cfg.clone();

    if let Some(existing) = updated.notifications.iter_mut().find(|n| n.name == ch.name) {
        if ch.url.trim().is_empty() {
            ch.url = existing.url.clone();
        } else if let Err(msg) = validate_webhook_url(&ch.url) {
            return err_resp(StatusCode::BAD_REQUEST, msg);
        }
        *existing = ch.clone();
    } else {
        if let Err(msg) = validate_webhook_url(&ch.url) {
            return err_resp(StatusCode::BAD_REQUEST, msg);
        }
        updated.notifications.push(ch.clone());
    }

    if let Err(e) = updated.save_atomic(&state.config_path) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    *cfg = updated;
    drop(cfg);

    notify_scheduler_reload(&state);
    state.runner.emit_event(
        "info",
        None,
        None,
        "config_updated",
        format!("Saved webhook notification channel '{}'", ch.name),
    );
    Json(serde_json::json!({ "ok": true, "name": ch.name })).into_response()
}

pub async fn delete_notification(
    State(state): State<WebState>,
    Path(name): Path<String>,
) -> Response {
    let mut cfg = state.config.write().unwrap();
    let mut updated = cfg.clone();
    let before = updated.notifications.len();
    updated.notifications.retain(|n| n.name != name);
    if updated.notifications.len() == before {
        return err_resp(
            StatusCode::NOT_FOUND,
            format!("notification '{name}' not found"),
        );
    }
    if let Err(e) = updated.save_atomic(&state.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    *cfg = updated;
    drop(cfg);

    notify_scheduler_reload(&state);
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn test_notification(
    State(state): State<WebState>,
    Path(name): Path<String>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let Some(ch) = cfg.notifications.iter().find(|n| n.name == name).cloned() else {
        return err_resp(
            StatusCode::NOT_FOUND,
            format!("notification '{name}' not found"),
        );
    };
    let sample = AlertPayload::test_sample();
    match state.notifier.send_one(&ch, &sample).await {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

pub async fn get_notify_settings(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    Json(serde_json::json!({
        "desktop_notifications": cfg.general.desktop_notifications,
        "desktop_notify_on_success": cfg.general.desktop_notify_on_success,
        "desktop_notify_on_failure": cfg.general.desktop_notify_on_failure,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct UpdateNotifySettingsBody {
    desktop_notifications: Option<bool>,
    desktop_notify_on_success: Option<bool>,
    desktop_notify_on_failure: Option<bool>,
}

pub async fn update_notify_settings(
    State(state): State<WebState>,
    Json(body): Json<UpdateNotifySettingsBody>,
) -> Response {
    let mut cfg = state.config.write().unwrap();
    let mut updated = cfg.clone();
    if let Some(v) = body.desktop_notifications {
        updated.general.desktop_notifications = v;
    }
    if let Some(v) = body.desktop_notify_on_success {
        updated.general.desktop_notify_on_success = v;
    }
    if let Some(v) = body.desktop_notify_on_failure {
        updated.general.desktop_notify_on_failure = v;
    }
    if let Err(e) = updated.save_atomic(&state.config_path) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    *cfg = updated.clone();
    drop(cfg);
    notify_scheduler_reload(&state);
    Json(serde_json::json!({
        "ok": true,
        "desktop_notifications": updated.general.desktop_notifications,
        "desktop_notify_on_success": updated.general.desktop_notify_on_success,
        "desktop_notify_on_failure": updated.general.desktop_notify_on_failure,
    }))
    .into_response()
}

pub async fn test_desktop_notify() -> Response {
    match crate::notify::send_desktop_notification(
        "MavltBackup 桌面通知测试",
        "本机后台守护进程",
        "备份抓取完成或异常时，您将第一时间在这里收到系统横幅提醒。",
    ) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
