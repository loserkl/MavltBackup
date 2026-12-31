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
                "on_server_attack": n.on_server_attack,
                "on_server_anomaly": n.on_server_anomaly,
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
    if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_settings()
    {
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
    }

    let _sec_guard = state.security.secret_mutation.lock().await;
    let mut url_secret_rollback: Option<(String, Option<(SecretBackend, SecretString)>)> = None;
    if !raw_submitted_url.is_empty() {
        // Store tokenized webhook URL in SecretStore (purpose="webhook") and keep only domain in config!
        // Reuse existing url_secret_ref name on update; append a deterministic hash suffix for new
        // channels so distinct non-ASCII (e.g. Chinese) names never collide onto the same slug.
        let existing_key = state
            .config
            .read_unpoisoned()
            .notifications
            .iter()
            .find(|n| n.name == clean_name)
            .and_then(|n| n.url_secret_ref.as_deref())
            .and_then(|r| r.split_once(':').map(|(_, k)| k.to_string()));
        let url_secret_name = existing_key.unwrap_or_else(|| {
            let slug: String = clean_name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '-'
                    }
                })
                .take(28)
                .collect();
            let hash = crate::common::crypto::sha256_bytes(clean_name.as_bytes());
            let hash_hex = hex::encode(hash);
            format!("hook-url-{slug}-{}", &hash_hex[..10])
        });
        let prefer_vault = !state.config.read_unpoisoned().security.use_os_keyring;
        let prev_snap = state
            .secrets
            .try_get_snapshot(&url_secret_name, prefer_vault);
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
                    match prev_snap {
                        Some((pb, pv)) => {
                            let _ = state.secrets.set(
                                &url_secret_name,
                                &pv,
                                pb == SecretBackend::Vault,
                            );
                        }
                        None => {
                            let _ = state.secrets.delete(&url_secret_name);
                        }
                    }
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("通知 URL 机密绑定失败并已回滚：{db_err}"),
                    );
                }
                url_secret_rollback = Some((url_secret_name.clone(), prev_snap));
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
            if let Some((sec_name, prev_snap)) = url_secret_rollback {
                match prev_snap {
                    Some((pb, pv)) => {
                        let _ = state
                            .secrets
                            .set(&sec_name, &pv, pb == SecretBackend::Vault);
                    }
                    None => {
                        let _ = state.secrets.delete(&sec_name);
                        let _ = state.db.delete_secret_binding(&sec_name);
                    }
                }
            }
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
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
    if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_delete()
    {
        if let Err(msg) = state.security.consume_step_up(
            &sess.session_id,
            &headers,
            "notification.delete",
            name.trim(),
        ) {
            return step_up_required_resp("notification.delete", name.trim(), msg);
        }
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

// ---------------------------------------------------------------------------
// SMTP Email Alert Configuration & Connectivity Test
// ---------------------------------------------------------------------------

fn email_settings_json(e: &EmailConfig) -> serde_json::Value {
    serde_json::json!({
        "enabled": e.enabled,
        "smtp_host": e.smtp_host,
        "smtp_port": e.smtp_port,
        "security": e.security,
        "username": e.username,
        "password_ref": e.password_ref,
        "has_password": e.password_ref.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
        "from": e.from,
        "from_name": e.from_name,
        "to": e.to,
        "on_backup_failure": e.on_backup_failure,
        "on_backup_recovery": e.on_backup_recovery,
        "on_backup_success": e.on_backup_success,
        "on_retention_error": e.on_retention_error,
        "on_server_attack": e.on_server_attack,
        "on_server_anomaly": e.on_server_anomaly,
        "on_server_recovery": e.on_server_recovery,
        "timeout_secs": e.timeout_secs,
        "allow_private_target": e.allow_private_target,
        "include_details": e.include_details,
    })
}

pub async fn get_email_settings(State(state): State<WebState>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    Json(email_settings_json(&cfg.email)).into_response()
}

#[derive(Deserialize)]
pub struct UpdateEmailSettingsBody {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default = "default_web_smtp_port")]
    pub smtp_port: u16,
    #[serde(default)]
    pub security: SmtpSecurity,
    #[serde(default)]
    pub username: String,
    /// Optional plaintext SMTP password / auth code submitted once; encrypted into SecretStore.
    #[serde(default)]
    pub inline_password: Option<String>,
    /// Explicitly clear any stored SMTP password reference.
    #[serde(default)]
    pub clear_password: bool,
    #[serde(default)]
    pub password_ref: Option<String>,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub from_name: String,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default = "default_web_true")]
    pub on_backup_failure: bool,
    #[serde(default = "default_web_true")]
    pub on_backup_recovery: bool,
    #[serde(default)]
    pub on_backup_success: bool,
    #[serde(default = "default_web_true")]
    pub on_retention_error: bool,
    #[serde(default = "default_web_true")]
    pub on_server_attack: bool,
    #[serde(default = "default_web_true")]
    pub on_server_anomaly: bool,
    #[serde(default = "default_web_true")]
    pub on_server_recovery: bool,
    #[serde(default = "default_web_email_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub allow_private_target: bool,
    #[serde(default = "default_web_true")]
    pub include_details: bool,
}

fn default_web_smtp_port() -> u16 {
    465
}
fn default_web_true() -> bool {
    true
}
fn default_web_email_timeout() -> u64 {
    20
}

fn build_email_config_from_body(
    state: &WebState,
    existing: &EmailConfig,
    body: &UpdateEmailSettingsBody,
    force_enabled_for_test: bool,
) -> std::result::Result<(EmailConfig, Option<String>), Response> {
    let clean_to: Vec<String> = body
        .to
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let inline_pw = body
        .inline_password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Block env:/file: references via Web API and verify explicit password_ref binding
    let explicit_ref = body
        .password_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref r) = explicit_ref {
        if r.starts_with("env:") || r.starts_with("file:") {
            return Err(err_resp(
                StatusCode::FORBIDDEN,
                "安全策略已拦截：不允许通过网页 API 为邮箱通知指定 env:/file: 凭据引用",
            ));
        }
        if let Err(e) = crate::security::authz::authorize_secret_ref_for_email_host(
            &state.db,
            r,
            body.smtp_host.trim(),
            body.smtp_port,
        ) {
            return Err(err_resp(StatusCode::FORBIDDEN, e.to_string()));
        }
    }

    let smtp_target_changed = !body
        .smtp_host
        .trim()
        .eq_ignore_ascii_case(existing.smtp_host.trim())
        || body.smtp_port != existing.smtp_port
        || body.security != existing.security;
    if smtp_target_changed
        && inline_pw.is_none()
        && explicit_ref.is_none()
        && !body.clear_password
        && existing.password_ref.is_some()
        && !existing.smtp_host.trim().is_empty()
    {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "安全策略已拦截：修改了 SMTP 主机、端口或加密模式，禁止跨目标复用已保存的邮箱密码，请重新输入新目标的密码/授权码或勾选清除旧密码",
        ));
    }

    let next_password_ref = if body.clear_password {
        None
    } else if inline_pw.is_some() {
        if force_enabled_for_test {
            None
        } else {
            existing.password_ref.clone()
        }
    } else if explicit_ref.is_some() {
        explicit_ref
    } else {
        existing.password_ref.clone()
    };

    let cfg = EmailConfig {
        enabled: if force_enabled_for_test {
            true
        } else {
            body.enabled
        },
        smtp_host: body.smtp_host.trim().to_string(),
        smtp_port: body.smtp_port,
        security: body.security,
        username: body.username.trim().to_string(),
        password_ref: next_password_ref,
        from: body.from.trim().to_string(),
        from_name: if body.from_name.trim().is_empty() {
            "MarkBackup 告警中心".into()
        } else {
            body.from_name.trim().to_string()
        },
        to: clean_to,
        on_backup_failure: body.on_backup_failure,
        on_backup_recovery: body.on_backup_recovery,
        on_backup_success: body.on_backup_success,
        on_retention_error: body.on_retention_error,
        on_server_attack: body.on_server_attack,
        on_server_anomaly: body.on_server_anomaly,
        on_server_recovery: body.on_server_recovery,
        timeout_secs: body.timeout_secs.clamp(5, 120),
        allow_private_target: body.allow_private_target,
        include_details: body.include_details,
    };

    if let Err(e) = validate_email_config(&cfg) {
        return Err(err_resp(StatusCode::BAD_REQUEST, e.to_string()));
    }
    Ok((cfg, inline_pw))
}

pub async fn update_email_settings(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<UpdateEmailSettingsBody>,
) -> Response {
    let existing = state.config.read_unpoisoned().email.clone();
    let (mut next_email, inline_pw) =
        match build_email_config_from_body(&state, &existing, &body, false) {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };

    // Content-bound step-up verification for modifying outbound SMTP settings
    let port_s = next_email.smtp_port.to_string();
    let sec_s = format!("{:?}", next_email.security);
    let to_s = next_email.to.join(",");
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "email.modify",
        "smtp",
        &[
            if next_email.enabled { "1" } else { "0" },
            &next_email.smtp_host,
            &port_s,
            &sec_s,
            &next_email.username,
            &next_email.from,
            &next_email.from_name,
            &to_s,
            next_email.password_ref.as_deref().unwrap_or(""),
            inline_pw.as_deref().unwrap_or(""),
            if body.clear_password { "1" } else { "0" },
            if next_email.allow_private_target {
                "1"
            } else {
                "0"
            },
            if next_email.include_details { "1" } else { "0" },
        ],
    );
    if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_settings()
    {
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "email.modify",
            "smtp",
            Some(&change_digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "email.modify",
                "smtp",
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "email.modify",
                "smtp",
                Some(&change_digest),
                msg,
            );
        }
    }

    let _sec_guard = state.security.secret_mutation.lock().await;
    let mut email_secret_rollback: Option<(&'static str, Option<(SecretBackend, SecretString)>)> =
        None;
    if let Some(raw_pw) = inline_pw {
        let secret_name = "smtp-email-password";
        let prefer_vault = !state.config.read_unpoisoned().security.use_os_keyring;
        let prev_snapshot = state.secrets.try_get_snapshot(secret_name, prefer_vault);
        match state
            .secrets
            .set(secret_name, &SecretString::new(raw_pw), prefer_vault)
        {
            Ok(backend) => {
                let email_hosts = if next_email.smtp_host.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![format!(
                        "{}:{}",
                        next_email.smtp_host.trim(),
                        next_email.smtp_port
                    )]
                };
                if let Err(db_err) =
                    state
                        .db
                        .upsert_secret_binding(secret_name, "email", &email_hosts)
                {
                    match prev_snapshot {
                        Some((pb, pv)) => {
                            let _ = state
                                .secrets
                                .set(secret_name, &pv, pb == SecretBackend::Vault);
                        }
                        None => {
                            let _ = state.secrets.delete(secret_name);
                        }
                    }
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("SMTP 邮箱密码绑定落库失败并已回滚：{db_err}"),
                    );
                }
                email_secret_rollback = Some((secret_name, prev_snapshot));
                let prefix = match backend {
                    SecretBackend::Keyring => "keyring",
                    SecretBackend::Vault => "vault",
                };
                next_email.password_ref = Some(format!("{prefix}:{secret_name}"));
            }
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }

    {
        let mut cfg = state.config.write_unpoisoned();
        if !state.security.session_still_active(&sess) {
            if let Some((sec_name, prev_snap)) = email_secret_rollback {
                match prev_snap {
                    Some((pb, pv)) => {
                        let _ = state.secrets.set(sec_name, &pv, pb == SecretBackend::Vault);
                    }
                    None => {
                        let _ = state.secrets.delete(sec_name);
                        let _ = state.db.delete_secret_binding(sec_name);
                    }
                }
            }
            return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
        }
        let mut updated = cfg.clone();
        updated.email = next_email.clone();
        if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            if let Some((sec_name, prev_snap)) = email_secret_rollback {
                match prev_snap {
                    Some((pb, pv)) => {
                        let _ = state.secrets.set(sec_name, &pv, pb == SecretBackend::Vault);
                    }
                    None => {
                        let _ = state.secrets.delete(sec_name);
                        let _ = state.db.delete_secret_binding(sec_name);
                    }
                }
            }
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        *cfg = updated;
    }

    notify_scheduler_reload(&state);
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "email.save",
        "smtp",
        "success",
        Some(&format!(
            "enabled={} host={}:{} recipients={}",
            next_email.enabled,
            next_email.smtp_host,
            next_email.smtp_port,
            next_email.to.len()
        )),
    );
    state.runner.emit_event(
        "info",
        None,
        None,
        "config_updated",
        format!(
            "已保存邮箱通知配置（{}，{} 个收件人）",
            if next_email.enabled {
                "已启用"
            } else {
                "未启用"
            },
            next_email.to.len()
        ),
    );

    let mut out = email_settings_json(&next_email);
    if let Some(obj) = out.as_object_mut() {
        obj.insert("ok".into(), serde_json::Value::Bool(true));
    }
    Json(out).into_response()
}

pub async fn test_email_settings(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    if cfg.email.smtp_host.trim().is_empty() || cfg.email.to.is_empty() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "请先填写并保存 SMTP 服务器与收件人邮箱后再发送测试邮件",
        );
    }
    if let Some(ref r) = cfg.email.password_ref {
        if let Err(e) = crate::security::authz::authorize_secret_ref_for_email_host(
            &state.db,
            r,
            &cfg.email.smtp_host,
            cfg.email.smtp_port,
        ) {
            return err_resp(StatusCode::FORBIDDEN, e.to_string());
        }
    }
    let sample = AlertPayload::test_email_sample();
    match state.notifier.send_email(&cfg.email, &sample).await {
        Ok(()) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "email.test",
                "smtp",
                "success",
                Some(&format!("recipients={}", cfg.email.to.len())),
            );
            Json(serde_json::json!({
                "ok": true,
                "message": format!("测试邮件已成功发送至 {} 个收件邮箱", cfg.email.to.len()),
            }))
            .into_response()
        }
        Err(crate::error::MavltBackupError::Security(msg)) => err_resp(StatusCode::FORBIDDEN, msg),
        Err(crate::error::MavltBackupError::Validation(msg)) => {
            err_resp(StatusCode::BAD_REQUEST, msg)
        }
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

/// Tests an unsaved SMTP email configuration draft without writing credentials or config to disk.
pub async fn test_email_draft(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<UpdateEmailSettingsBody>,
) -> Response {
    let (existing, step_up_settings) = {
        let cfg = state.config.read_unpoisoned();
        (
            cfg.email.clone(),
            cfg.security.requires_step_up_for_settings(),
        )
    };
    let (draft_email, inline_pw) =
        match build_email_config_from_body(&state, &existing, &body, true) {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };
    if let Some(ref r) = draft_email.password_ref {
        if let Err(e) = crate::security::authz::authorize_secret_ref_for_email_host(
            &state.db,
            r,
            &draft_email.smtp_host,
            draft_email.smtp_port,
        ) {
            return err_resp(StatusCode::FORBIDDEN, e.to_string());
        }
    }

    if draft_email.allow_private_target && step_up_settings {
        let port_s = draft_email.smtp_port.to_string();
        let sec_s = format!("{:?}", draft_email.security);
        let digest = state.security.compute_protected_digest(
            &sess.session_id,
            "email.test_draft",
            "smtp",
            &[&draft_email.smtp_host, &port_s, &sec_s, "private=1"],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "email.test_draft",
            "smtp",
            Some(&digest),
        ) {
            return step_up_required_with_digest_resp(
                "email.test_draft",
                "smtp",
                Some(&digest),
                msg,
            );
        }
    }

    let sample = AlertPayload::test_email_sample();
    match state
        .notifier
        .send_email_with_password(&draft_email, inline_pw.map(SecretString::new), &sample)
        .await
    {
        Ok(()) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "email.test_draft",
                "smtp",
                "success",
                Some(&format!("recipients={}", draft_email.to.len())),
            );
            Json(serde_json::json!({
                "ok": true,
                "message": format!("草稿测试邮件已成功发送至 {} 个收件邮箱（尚未保存配置）", draft_email.to.len()),
            }))
            .into_response()
        }
        Err(crate::error::MavltBackupError::Security(msg)) => err_resp(StatusCode::FORBIDDEN, msg),
        Err(crate::error::MavltBackupError::Validation(msg)) => {
            err_resp(StatusCode::BAD_REQUEST, msg)
        }
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Periodic Server Status & Anti-Attack Patrol Configuration & Manual Run
// ---------------------------------------------------------------------------

pub async fn get_monitor_settings(State(state): State<WebState>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let status = state.monitor.status_snapshot();
    Json(serde_json::json!({
        "config": cfg.monitor,
        "status": status,
    }))
    .into_response()
}

pub async fn get_monitor_status(State(state): State<WebState>) -> Response {
    Json(state.monitor.status_snapshot()).into_response()
}

pub async fn update_monitor_settings(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(mut body): Json<ServerMonitorConfig>,
) -> Response {
    body.server_ids = body
        .server_ids
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if let Err(e) = validate_monitor_config(&body) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }

    let payload_str = serde_json::to_string(&body).unwrap_or_default();
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "monitor.modify",
        "global",
        &[&payload_str],
    );
    if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_settings()
    {
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "monitor.modify",
            "global",
            Some(&change_digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "monitor.modify",
                "global",
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "monitor.modify",
                "global",
                Some(&change_digest),
                msg,
            );
        }
    }

    {
        let mut cfg = state.config.write_unpoisoned();
        if !state.security.session_still_active(&sess) {
            return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
        }
        let mut updated = cfg.clone();
        updated.monitor = body.clone();
        if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        *cfg = updated;
    }

    notify_scheduler_reload(&state);
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "monitor.save",
        "global",
        "success",
        Some(&format!(
            "enabled={} interval={}s cooldown={}s",
            body.enabled, body.interval_secs, body.cooldown_secs
        )),
    );
    state.runner.emit_event(
        "info",
        None,
        None,
        "config_updated",
        format!(
            "已保存服务器定时巡检设置（{}，间隔 {} 秒）",
            if body.enabled {
                "已开启"
            } else {
                "已关闭"
            },
            body.interval_secs
        ),
    );
    let status = state.monitor.status_snapshot();
    Json(serde_json::json!({
        "ok": true,
        "config": body,
        "status": status,
    }))
    .into_response()
}

pub async fn run_monitor_now(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
) -> Response {
    let report = state
        .monitor
        .run_patrol_cycle("manual", state.shutdown.child_token())
        .await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "monitor.run_now",
        "global",
        "success",
        Some(&format!(
            "checked={} skipped={} attacks={} anomalies={}",
            report.checked,
            report.skipped,
            report.snapshot.attack_count,
            report.snapshot.anomaly_count
        )),
    );
    Json(report).into_response()
}

#[derive(Deserialize)]
pub struct NotifyHistoryQuery {
    #[serde(default = "default_notify_history_limit")]
    limit: usize,
}
fn default_notify_history_limit() -> usize {
    30
}

pub async fn list_notification_history(
    State(state): State<WebState>,
    axum::extract::Query(q): axum::extract::Query<NotifyHistoryQuery>,
) -> Response {
    match state.db.list_notification_history(q.limit.clamp(1, 100)) {
        Ok(items) => Json(serde_json::json!({ "items": items })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
