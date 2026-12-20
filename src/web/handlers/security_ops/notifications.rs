//! Outbound webhook channel CRUD and test-delivery endpoints.

use super::*;

pub async fn list_notifications(State(state): State<WebState>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let redacted: Vec<_> = cfg
        .notifications
        .iter()
        .map(|n| {
            serde_json::json!({
                "name": n.name,
                "enabled": n.enabled,
                "kind": n.kind,
                "url_masked": display_webhook_domain_only(&n.url),
                "url_secret_stored": n.url_secret_ref.as_deref().map(|s| !s.is_empty()).unwrap_or(false),
                "secret_ref": n.secret_ref,
                "on_failure": n.on_failure,
                "on_recovery": n.on_recovery,
                "on_success": n.on_success,
                "on_retention_error": n.on_retention_error,
                "timeout_secs": n.timeout_secs,
                "allow_private_target": n.allow_private_target,
                "include_details": n.include_details,
                "has_secret": n.secret_ref.as_deref().map(|s| !s.is_empty()).unwrap_or(false),
            })
        })
        .collect();
    Json(redacted).into_response()
}

pub async fn upsert_notification(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(mut ch): Json<NotificationConfig>,
) -> Response {
    let clean_name = ch.name.trim().to_string();
    if clean_name.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "notification name is required");
    }
    ch.name = clean_name.clone();

    // Block new env:/file: refs via Web API and enforce webhook purpose isolation on all refs
    for raw_ref in [ch.secret_ref.as_deref(), ch.url_secret_ref.as_deref()]
        .into_iter()
        .flatten()
    {
        let t = raw_ref.trim();
        if t.starts_with("env:") || t.starts_with("file:") {
            return err_resp(
                StatusCode::FORBIDDEN,
                "安全策略已拦截：不允许通过网页 API 为通知渠道指定 env:/file: 凭据引用",
            );
        }
        if !t.is_empty() {
            if let Err(e) = authorize_secret_ref_for_webhook(&state.db, t) {
                return err_resp(StatusCode::FORBIDDEN, e.to_string());
            }
        }
    }
    for (hdr_key, hdr_val) in &ch.custom_headers {
        let t = hdr_val.trim();
        if t.starts_with("env:") || t.starts_with("file:") {
            return err_resp(
                StatusCode::FORBIDDEN,
                format!("安全策略已拦截：自定义请求头 '{hdr_key}' 不允许引用 env:/file: 凭据"),
            );
        }
        if t.starts_with("vault:") || t.starts_with("keyring:") {
            if let Err(e) = authorize_secret_ref_for_webhook(&state.db, t) {
                return err_resp(StatusCode::FORBIDDEN, e.to_string());
            }
        }
    }

    let raw_submitted_url = ch.url.trim().to_string();
    if !raw_submitted_url.is_empty() {
        if !ch.allow_private_target {
            if let Err(msg) = validate_webhook_url(&raw_submitted_url) {
                return err_resp(StatusCode::BAD_REQUEST, msg);
            }
        } else {
            let parsed = reqwest::Url::parse(&raw_submitted_url).ok();
            let valid_scheme = parsed
                .as_ref()
                .map(|u| matches!(u.scheme(), "https" | "http") && u.host_str().is_some())
                .unwrap_or(false);
            if !valid_scheme {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "webhook url must be a valid http:// or https:// URL",
                );
            }
        }
    }

    let canonical_headers = {
        let mut pairs: Vec<String> = ch
            .custom_headers
            .iter()
            .map(|(k, v)| format!("{}={}", k.trim(), v.trim()))
            .collect();
        pairs.sort();
        pairs.join("\n")
    };

    // Modifying outbound notification target requires server-HMAC content-bound step-up!
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "notification.modify",
        &clean_name,
        &[
            &raw_submitted_url,
            ch.url_secret_ref.as_deref().unwrap_or(""),
            ch.secret_ref.as_deref().unwrap_or(""),
            &canonical_headers,
            if ch.enabled { "1" } else { "0" },
            if ch.allow_private_target { "1" } else { "0" },
            if ch.include_details { "1" } else { "0" },
        ],
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "notification.modify",
        &clean_name,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "notification.modify",
            &clean_name,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp(
            "notification.modify",
            &clean_name,
            Some(&change_digest),
            msg,
        );
    }

    if !raw_submitted_url.is_empty() {
        // Store tokenized webhook URL in SecretStore (purpose="webhook") and keep only domain in config!
        let slug: String = clean_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .take(36)
            .collect();
        let url_secret_name = format!("hook-url-{slug}");
        let prefer_vault = !state.config.read_unpoisoned().security.use_os_keyring;
        match state.secrets.set(
            &url_secret_name,
            &SecretString::new(raw_submitted_url.clone()),
            prefer_vault,
        ) {
            Ok(backend) => {
                if let Err(db_err) =
                    state
                        .db
                        .upsert_secret_binding(&url_secret_name, "webhook", &[])
                {
                    let _ = state.secrets.delete(&url_secret_name);
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("通知 URL 机密绑定失败并已回滚：{db_err}"),
                    );
                }
                let prefix = match backend {
                    SecretBackend::Keyring => "keyring",
                    SecretBackend::Vault => "vault",
                };
                ch.url_secret_ref = Some(format!("{prefix}:{url_secret_name}"));
                ch.url = display_webhook_domain_only(&raw_submitted_url);
            }
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }

    {
        let mut cfg = state.config.write_unpoisoned();
        let mut updated = cfg.clone();

        if let Some(existing) = updated.notifications.iter_mut().find(|n| n.name == ch.name) {
            if raw_submitted_url.is_empty() {
                ch.url = existing.url.clone();
                if ch.url_secret_ref.is_none() {
                    ch.url_secret_ref = existing.url_secret_ref.clone();
                }
            }
            *existing = ch.clone();
        } else {
            if raw_submitted_url.is_empty() && ch.url_secret_ref.is_none() {
                return err_resp(StatusCode::BAD_REQUEST, "webhook URL is required");
            }
            updated.notifications.push(ch.clone());
        }

        if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            return err_resp(StatusCode::BAD_REQUEST, e.to_string());
        }
        *cfg = updated;
    }

    notify_scheduler_reload(&state);
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "notification.save",
        &ch.name,
        "success",
        Some(&format!("domain={}", display_webhook_domain_only(&ch.url))),
    );
    state.runner.emit_event(
        "info",
        None,
        None,
        "config_updated",
        format!("Saved webhook notification channel '{}'", ch.name),
    );
    Json(serde_json::json!({
        "ok": true,
        "name": ch.name,
        "url_masked": display_webhook_domain_only(&ch.url),
    }))
    .into_response()
}

pub async fn delete_notification(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if let Err(msg) = state.security.consume_step_up(
        &sess.session_id,
        &headers,
        "notification.delete",
        name.trim(),
    ) {
        return step_up_required_resp("notification.delete", name.trim(), msg);
    }
    let mut cfg = state.config.write_unpoisoned();
    let mut updated = cfg.clone();
    let before = updated.notifications.len();
    updated.notifications.retain(|n| n.name != name);
    if updated.notifications.len() == before {
        return err_resp(
            StatusCode::NOT_FOUND,
            format!("notification '{name}' not found"),
        );
    }
    if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    *cfg = updated;
    drop(cfg);

    notify_scheduler_reload(&state);
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "notification.delete",
        &name,
        "success",
        None,
    );
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn test_notification(
    State(state): State<WebState>,
    Path(name): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let Some(ch) = cfg.notifications.iter().find(|n| n.name == name).cloned() else {
        return err_resp(
            StatusCode::NOT_FOUND,
            format!("notification '{name}' not found"),
        );
    };
    if let Some(ref r) = ch.url_secret_ref {
        if let Err(e) = authorize_secret_ref_for_webhook(&state.db, r) {
            return err_resp(StatusCode::FORBIDDEN, e.to_string());
        }
    }
    if let Some(ref r) = ch.secret_ref {
        if let Err(e) = authorize_secret_ref_for_webhook(&state.db, r) {
            return err_resp(StatusCode::FORBIDDEN, e.to_string());
        }
    }
    for (hdr_key, hdr_val) in &ch.custom_headers {
        let t = hdr_val.trim();
        if t.starts_with("env:") || t.starts_with("file:") {
            return err_resp(
                StatusCode::FORBIDDEN,
                format!("安全策略已拦截：自定义请求头 '{hdr_key}' 不允许引用 env:/file: 凭据"),
            );
        }
        if t.starts_with("vault:") || t.starts_with("keyring:") {
            if let Err(e) = authorize_secret_ref_for_webhook(&state.db, t) {
                return err_resp(StatusCode::FORBIDDEN, e.to_string());
            }
        }
    }
    let sample = AlertPayload::test_sample();
    match state.notifier.send_one(&ch, &sample).await {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(crate::error::MavltBackupError::Security(msg)) => err_resp(StatusCode::FORBIDDEN, msg),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}
