use crate::config::NotificationConfig;
use crate::notify::{display_webhook_domain_only, AlertPayload};
use crate::security::authz::authorize_secret_ref_for_webhook;
use crate::security::checkup::run_security_checkup;
use crate::security::secrets::{SecretBackend, SecretString};
use crate::ssh::client::probe_host_key;
use crate::web::handlers::notify_scheduler_reload;
use crate::web::security::{
    err_code_resp, err_resp, step_up_required_resp, step_up_required_with_digest_resp,
    validate_webhook_url, AuthenticatedSession,
};
use crate::web::WebState;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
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
    /// Optional verified SHA-256 fingerprint matched against the probed server key before pinning.
    #[serde(default)]
    expected_fingerprint: Option<String>,
    via: Option<super::servers::ServerDraft>,
    approve_save: Option<super::servers::ServerDraft>,
}
fn default_port() -> u16 {
    22
}

async fn inspect_host_key(
    state: &WebState,
    sess: &AuthenticatedSession,
    host: &str,
    port: u16,
    via: Option<super::servers::ServerDraft>,
) -> Result<crate::ssh::client::HostKeyInfo, Response> {
    if host.is_empty() || port == 0 || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请检查主机地址和端口"));
    }
    let probe = async {
        if let Some(draft) = via {
            super::servers::probe_draft_target(state, host, port, draft).await
        } else {
            probe_host_key(host, port, 15, &state.verifier).await
                .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e.to_string()))
        }
    };
    tokio::select! {
        biased;
        _ = sess.cancel_token.cancelled() => Err(err_resp(StatusCode::UNAUTHORIZED, "管理会话已锁定")),
        result = tokio::time::timeout(std::time::Duration::from_secs(45), probe) =>
            result.unwrap_or_else(|_| Err(err_resp(StatusCode::GATEWAY_TIMEOUT, "指纹探测超时"))),
    }
}

/// Read-only SSH host key fingerprint probe so admins can inspect and verify SHA-256 BEFORE trusting.
pub async fn probe_host_key_info(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<TrustHostBody>,
) -> Response {
    match inspect_host_key(&state, &sess, body.host.trim(), body.port, body.via).await {
        Ok(info) => Json(info).into_response(),
        Err(response) => response,
    }
}

pub async fn trust_host_key(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<TrustHostBody>,
) -> Response {
    let host = body.host.trim();
    if host.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "host is required");
    }
    let target = format!("{host}:{}", body.port);
    let expected_fp = body
        .expected_fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(expected) = expected_fp else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "安全策略要求先探测并确认预期主机 SHA-256 指纹（expected_fingerprint）后再信任",
        );
    };
    let approval = match body.approve_save {
        Some(draft) => match super::servers::prepare_trust_save(
            &state, &sess, host, body.port, body.via.as_ref(), draft,
        ) {
            Ok(approval) => Some(approval),
            Err(response) => return response,
        },
        None => None,
    };
    let mut parts = vec![expected];
    if let Some(save) = &approval {
        parts.extend(["approve_save", save.id.as_str(), save.digest.as_str()]);
    }
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "host_key.trust",
        &target,
        &parts,
    );
    let (verified_epoch, generation) = match state.security.consume_step_up_context(
        &sess.session_id,
        &headers,
        "host_key.trust",
        &target,
        Some(&change_digest),
    ) {
        Ok(context) => context,
        Err(msg) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "host_key.trust",
                &target,
                "denied",
                Some(msg),
            );
            let prompt = match &approval {
                Some(save) => format!("{msg}。{}", save.summary),
                None => msg.to_owned(),
            };
            return step_up_required_with_digest_resp(
                "host_key.trust",
                &target,
                Some(&change_digest),
                prompt,
            );
        }
    };
    match inspect_host_key(&state, &sess, host, body.port, body.via).await {
        Ok(info) => {
            if expected != info.fingerprint_sha256 {
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "host_key.trust",
                    &target,
                    "denied",
                    Some("fingerprint mismatch against admin-confirmed expected_fingerprint"),
                );
                return err_resp(
                    StatusCode::CONFLICT,
                    format!(
                        "主机指纹核对不一致：远端返回 {}，与确认值 {} 不符，已中止信任",
                        info.fingerprint_sha256, expected
                    ),
                );
            }
            let save_digest = {
                let _pins = state.security.host_key_mutation.lock().unwrap();
                if !state.security.session_still_active(&sess) {
                    return err_resp(StatusCode::UNAUTHORIZED, "确认期间会话已失效，请重新登录");
                }
                if let Some(save) = &approval {
                    if !save.jump_unchanged(&state) {
                        return err_code_resp(StatusCode::CONFLICT, "host_key_changed", "跳板机信任记录已变化，请重新核对");
                    }
                    if state.config.read().unwrap().servers.iter().any(|s| s.id == save.id) {
                        return err_code_resp(StatusCode::CONFLICT, "config_conflict", "服务器编号已被占用，请重新确认");
                    }
                }
                if state.verifier.has_pinned_key(host, body.port) {
                    use base64::Engine;
                    let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(&info.public_key_b64) else {
                        return err_resp(StatusCode::BAD_GATEWAY, "主机公钥格式无效");
                    };
                    if state.verifier.read_only().verify(host, body.port, &info.key_type, &blob,
                        crate::config::HostKeyPolicy::Strict).is_err()
                    {
                        return err_code_resp(StatusCode::CONFLICT, "host_key_changed",
                            "已固定的主机指纹不匹配，已停止信任，请通过独立渠道核查换钥情况");
                    }
                }
                if let Err(e) = state.verifier.record_trusted(
                    &info.host,
                    info.port,
                    &info.key_type,
                    &info.public_key_b64,
                    &info.fingerprint_sha256,
                ) {
                    return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
                }
                approval.as_ref().map(|a| a.pinned_digest(&state, &sess, host, body.port, true))
            };
            state.invalidate_all_pools().await;
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "host_key.trust",
                &target,
                "success",
                Some(&info.fingerprint_sha256),
            );
            state.runner.emit_event(
                "info",
                None,
                None,
                "host_key_pinned",
                format!(
                    "Pinned SSH host key ({} {})",
                    info.key_type, info.fingerprint_sha256
                ),
            );
            if let (Some(save), Some(digest)) = (approval, save_digest) {
                let Ok(digest) = digest else {
                    return err_resp(StatusCode::CONFLICT, "已信任指纹，但信任记录不可用，请另行验证保存");
                };
                let (token, ttl) = match state.security.issue_step_up_verified(
                    &sess, verified_epoch, generation, "server.capabilities", &save.id, Some(digest),
                ) {
                    Ok(issued) => issued,
                    Err(msg) => return err_code_resp(StatusCode::UNAUTHORIZED, "session_invalidated", msg),
                };
                let mut result = serde_json::json!(info);
                result["save_step_up_token"] = token.into();
                result["save_expires_in_secs"] = ttl.into();
                Json(result).into_response()
            } else {
                Json(info).into_response()
            }
        }
        Err(response) => response,
    }
}

pub async fn delete_host_key(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path((host, port)): Path<(String, u16)>,
) -> Response {
    let target = format!("{}:{port}", host.trim());
    if let Err(msg) = state
        .security
        .consume_step_up(&sess.session_id, &headers, "host_key.delete", &target)
    {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "host_key.delete",
            &target,
            "denied",
            Some(msg),
        );
        return step_up_required_resp("host_key.delete", &target, msg);
    }
    let removal = {
        let _pins = state.security.host_key_mutation.lock().unwrap();
        state.verifier.remove_host(&host, port)
    };
    match removal {
        Ok(removed) => {
            state.invalidate_all_pools().await;
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "host_key.delete",
                &target,
                "success",
                None,
            );
            Json(serde_json::json!({ "ok": true, "removed": removed })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn list_secrets(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let bindings = state.db.list_secret_bindings().unwrap_or_default();
    let key_versions = state.db.list_backup_key_versions(None).unwrap_or_default();
    let posture = state.secrets.inspect_storage_posture();
    match state.secrets.list_vault_keys() {
        Ok(vault_keys) => Json(serde_json::json!({
            "use_os_keyring": cfg.security.use_os_keyring,
            "vault_path": cfg.resolved_vault_path().display().to_string(),
            "vault_keys": vault_keys,
            "bindings": bindings,
            "backup_key_versions": key_versions,
            "storage_posture": posture,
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
    #[serde(default = "default_secret_purpose")]
    purpose: String,
    #[serde(default)]
    allowed_hosts: Vec<String>,
}

fn default_secret_purpose() -> String {
    "backup".into()
}

fn secret_revision(state: &WebState, name: &str) -> crate::error::Result<String> {
    // Read the binding metadata only. A challenge must never fetch a keychain value.
    let binding = state.db.get_secret_binding(name)?;
    Ok(serde_json::to_string(&binding).expect("binding metadata is serializable"))
}

pub async fn set_secret(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<SetSecretBody>,
) -> Response {
    let name = body.name.trim();
    let clean_purpose = body.purpose.trim().to_ascii_lowercase();
    if !matches!(
        clean_purpose.as_str(),
        "backup" | "ops" | "webhook" | "backup_encryption"
    ) {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "purpose must be one of: backup, ops, webhook, backup_encryption",
        );
    }

    // A2: Never allow overwriting an existing backup_encryption recovery key in place (must rotate)!
    let _write = state.security.secret_mutation.lock().await;
    let Ok(version) = secret_revision(&state, name) else {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "凭据绑定版本不可用，已停止保存");
    };
    let Ok(is_existing_enc_key) = state.db.is_backup_key_secret_name(name) else {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "无法核对恢复密钥状态，已停止保存");
    };
    if is_existing_enc_key
        || (clean_purpose == "backup_encryption" && state.secrets.exists(name))
    {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "secret.set",
            name,
            "denied",
            Some("blocked in-place overwrite of backup_encryption key; use key rotation"),
        );
        return err_resp(
            StatusCode::CONFLICT,
            format!(
                "安全保护已拦截：禁止同名覆盖备份恢复密钥 '{name}'（可能导致历史加密备份无法解密），请使用 `mavltbackup backup-key rotate {name}` 创建新版本"
            ),
        );
    }

    if body.value.trim().is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "凭据值不能为空");
    }
    let mut norm_hosts: Vec<String> = body
        .allowed_hosts
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    norm_hosts.sort();
    norm_hosts.dedup();
    let hosts_digest = serde_json::to_string(&norm_hosts).expect("host list is serializable");
    let backend_label = if body.prefer_vault { "vault" } else { "keyring" };
    // B6: Bind exact secret value, storage backend, purpose, and allowed hosts with server-only HMAC key.
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "secret.set",
        name,
        &[&version, &clean_purpose, backend_label, &hosts_digest, &body.value],
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "secret.set",
        name,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "secret.set",
            name,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp("secret.set", name, Some(&change_digest), msg);
    }

    // A4: Atomic secret + DB binding save! Snapshot previous secret so if SQLite binding write
    // fails we roll back the secret store and preserve old binding cleanly.
    let prev_snapshot = state.secrets.try_get_snapshot(name, body.prefer_vault);
    if !state.security.session_still_active(&sess) {
        return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
    }
    match state
        .secrets
        .set(name, &SecretString::new(body.value), body.prefer_vault)
    {
        Ok(backend) => {
            if let Err(db_err) = state
                .db
                .upsert_secret_binding(name, &clean_purpose, &body.allowed_hosts)
            {
                // Roll back secret store so no half-written unbound secret becomes usable!
                match prev_snapshot {
                    Some((prev_backend, prev_val)) => {
                        let _ = state.secrets.set(
                            name,
                            &prev_val,
                            prev_backend == SecretBackend::Vault,
                        );
                    }
                    None => {
                        let _ = state.secrets.delete(name);
                    }
                }
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "secret.set",
                    name,
                    "failed",
                    Some("database binding commit failed; rolled back secret store"),
                );
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("凭据用途/主机绑定落库失败，已自动回滚凭据写入并保留旧绑定：{db_err}"),
                );
            }
            state.invalidate_all_pools().await;
            let prefix = match backend {
                SecretBackend::Keyring => "keyring",
                SecretBackend::Vault => "vault",
            };
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "secret.set",
                name,
                "success",
                Some(&format!("purpose={clean_purpose} backend={prefix}")),
            );
            Json(serde_json::json!({
                "ok": true,
                "backend": backend,
                "purpose": clean_purpose,
                "allowed_hosts": body.allowed_hosts,
                "reference": format!("{prefix}:{name}")
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn delete_secret(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let clean_name = name.trim();
    let _write = state.security.secret_mutation.lock().await;
    let Ok(version) = secret_revision(&state, clean_name) else {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "凭据绑定版本不可用，已停止删除");
    };
    let digest = state.security.compute_protected_digest(
        &sess.session_id, "secret.delete", clean_name, &[&version],
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id, &headers, "secret.delete", clean_name, Some(&digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "secret.delete",
            clean_name,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp("secret.delete", clean_name, Some(&digest), msg);
    }

    // A2: Protect backup_encryption keys if still referenced by jobs, active/trashed encrypted backups,
    // or encrypted backups with unknown key provenance!
    let Ok(is_recovery_key) = state.db.is_backup_key_secret_name(clean_name) else {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "无法核对恢复密钥状态，已停止删除");
    };
    if is_recovery_key {
        let vault_ref = format!("vault:{clean_name}");
        let keyring_ref = format!("keyring:{clean_name}");
        let referenced_by_job = {
            let cfg = state.config.read().unwrap();
            cfg.jobs.iter().any(|j| {
                j.destination
                    .encryption_key_ref
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|r| r == clean_name || r == vault_ref || r == keyring_ref)
            })
        };
        let (direct_cnt, unknown_cnt) = state
            .db
            .count_protected_transfers_for_key(clean_name)
            .unwrap_or((1, 1));
        if referenced_by_job || direct_cnt > 0 || unknown_cnt > 0 {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "secret.delete",
                clean_name,
                "denied",
                Some("blocked deletion of in-use or historically referenced backup encryption key"),
            );
            return err_resp(
                StatusCode::CONFLICT,
                format!(
                    "安全保护已拦截：备份恢复密钥 '{clean_name}' 仍被任务配置引用（{referenced_by_job}）或关联 {direct_cnt} 份历史加密备份（另含 {unknown_cnt} 份归属不明密文），拒绝删除"
                ),
            );
        }
    }

    if !state.security.session_still_active(&sess) {
        return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
    }
    match state.secrets.delete(clean_name) {
        Ok(deleted) => {
            let _ = state.db.delete_secret_binding(clean_name);
            state.invalidate_all_pools().await;
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "secret.delete",
                clean_name,
                "success",
                None,
            );
            Json(serde_json::json!({ "ok": true, "deleted": deleted })).into_response()
        }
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

    // Block new env:/file: refs via Web API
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

    // A1/B6: Modifying outbound notification target requires server-HMAC content-bound step-up!
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "notification.modify",
        &clean_name,
        &[
            &raw_submitted_url,
            ch.url_secret_ref.as_deref().unwrap_or(""),
            ch.secret_ref.as_deref().unwrap_or(""),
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
        // A4: Store tokenized webhook URL in SecretStore (purpose="webhook") and keep only domain in config!
        let slug: String = clean_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
            .take(36)
            .collect();
        let url_secret_name = format!("hook-url-{slug}");
        let prefer_vault = !state.config.read().unwrap().security.use_os_keyring;
        match state
            .secrets
            .set(&url_secret_name, &SecretString::new(raw_submitted_url.clone()), prefer_vault)
        {
            Ok(backend) => {
                if let Err(db_err) = state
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
        let mut cfg = state.config.write().unwrap();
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

        if let Err(e) = crate::config::save_web_config(&state.db, &state.config_path, &cfg, &updated) {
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
    if let Err(msg) = state
        .security
        .consume_step_up(&sess.session_id, &headers, "notification.delete", name.trim())
    {
        return step_up_required_resp("notification.delete", name.trim(), msg);
    }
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
    if let Err(e) = crate::config::save_web_config(&state.db, &state.config_path, &cfg, &updated) {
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
    let cfg = state.config.read().unwrap().clone();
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
    let sample = AlertPayload::test_sample();
    match state.notifier.send_one(&ch, &sample).await {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(crate::error::MavltBackupError::Security(msg)) => {
            err_resp(StatusCode::FORBIDDEN, msg)
        }
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

/// B1: Strictly read-only security checkup (never connects to hosts or modifies permissions).
pub async fn security_checkup(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let db = state.db.clone();
    let secrets = state.secrets.clone();
    let verifier = state.verifier.clone();
    let res = tokio::task::spawn_blocking(move || {
        run_security_checkup(&cfg, &db, &secrets, &verifier)
    })
    .await;
    match res {
        Ok(report) => Json(report).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// B2: One-click lock ALL management sessions, clear pending challenges & step-up tokens,
/// close SSE streams & Ops SSH pools, and report already-started in-flight jobs that cannot be undone.
pub async fn lock_all_sessions(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
) -> Response {
    let active_runs: Vec<String> = state
        .runner
        .list_active_progress()
        .keys()
        .cloned()
        .collect();
    let revoked_sessions = state.security.active_session_count();
    state
        .security
        .revoke_all_sessions_with_reason("manual_lock_all");
    state.invalidate_all_pools().await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "security.lock_all",
        "all_sessions",
        "success",
        Some(&format!(
            "revoked_sessions={revoked_sessions} in_flight_jobs={}",
            active_runs.len()
        )),
    );
    Json(serde_json::json!({
        "ok": true,
        "revoked_sessions": revoked_sessions,
        "ops_pools_closed": true,
        "in_flight_cannot_undo": active_runs,
        "note": "已撤销全部管理会话、未完成登录挑战、二次验证令牌、SSE 事件流与运维连接；已授权的后台只读备份可继续运行。",
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct PauseDestructiveBody {
    pub paused: bool,
}

/// B2: Persistent "暂停清理和运维写入" toggle (survives restarts; disabling requires step-up).
pub async fn set_pause_destructive_ops(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<PauseDestructiveBody>,
) -> Response {
    if !body.paused {
        let digest = state.security.compute_protected_digest(
            &sess.session_id,
            "security.unpause_ops",
            "global",
            &["false"],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "security.unpause_ops",
            "global",
            Some(&digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "security.unpause_ops",
                "global",
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "security.unpause_ops",
                "global",
                Some(&digest),
                msg,
            );
        }
    }
    if let Err(e) = state.db.set_destructive_ops_paused(body.paused) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if body.paused {
        state.invalidate_all_pools().await;
    }
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "security.pause_destructive_ops",
        "global",
        "success",
        Some(if body.paused { "paused=true" } else { "paused=false" }),
    );
    Json(serde_json::json!({
        "ok": true,
        "destructive_ops_paused": body.paused,
        "persisted_across_restart": true,
    }))
    .into_response()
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
    if let Err(e) = crate::config::save_web_config(&state.db, &state.config_path, &cfg, &updated) {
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

pub async fn desktop_notify_status() -> Response {
    let status = crate::notify::desktop::permission_status().await;
    Json(serde_json::json!({ "ok": true, "status": status })).into_response()
}

pub async fn authorize_desktop_notify() -> Response {
    desktop_notify_response(true).await
}

pub async fn test_desktop_notify() -> Response {
    desktop_notify_response(false).await
}

async fn desktop_notify_response(authorize_only: bool) -> Response {
    use crate::notify::desktop::{interactive, DesktopError};
    match interactive(authorize_only).await {
        Ok(receipt) => Json(serde_json::json!({
            "ok": true,
            "status": receipt,
            "message": receipt.message(authorize_only),
        }))
        .into_response(),
        Err(error) => {
            let status = match error {
                DesktopError::Busy => StatusCode::TOO_MANY_REQUESTS,
                #[cfg(target_os = "macos")]
                DesktopError::Denied | DesktopError::NotDetermined => StatusCode::FORBIDDEN,
                DesktopError::Timeout => StatusCode::GATEWAY_TIMEOUT,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            err_code_resp(status, error.code(), error.to_string())
        }
    }
}

pub async fn get_security_settings(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    Json(serde_json::json!({
        "allow_remote_delete": cfg.security.allow_remote_delete,
        "allow_remote_exec": cfg.security.allow_remote_exec,
        "allow_inline_scripts": cfg.security.allow_inline_scripts,
        "allow_root_ssh": cfg.security.allow_root_ssh,
        "default_host_key_policy": cfg.security.default_host_key_policy,
        "idle_timeout_secs": state.security.idle_timeout_secs(),
        "session_max_lifetime_secs": state.security.max_lifetime_secs(),
        "lock_on_refresh": state.security.lock_on_refresh(),
        "auto_lock_enabled": state.security.auto_lock_enabled(),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct UpdateSecuritySettingsBody {
    pub allow_remote_delete: Option<bool>,
    pub allow_remote_exec: Option<bool>,
    pub allow_inline_scripts: Option<bool>,
    pub allow_root_ssh: Option<bool>,
    pub idle_timeout_secs: Option<u64>,
    pub lock_on_refresh: Option<bool>,
    pub auto_lock_enabled: Option<bool>,
}

pub async fn update_security_settings(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<UpdateSecuritySettingsBody>,
) -> Response {
    if let Some(secs) = body.idle_timeout_secs {
        if !(60..=86_400).contains(&secs) {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "空闲自动锁定时间必须在 60 秒（1 分钟）至 86400 秒（24 小时）之间",
            );
        }
    }
    let (cur_sec, cur_idle, cur_lock_refresh, cur_auto_lock, baseline_err) = {
        let cfg = state.config.read().unwrap();
        (
            cfg.security.clone(),
            state.security.idle_timeout_secs(),
            state.security.lock_on_refresh(),
            state.security.auto_lock_enabled(),
            cfg.baseline_alert().map(str::to_string),
        )
    };
    let next_del = body.allow_remote_delete.unwrap_or(cur_sec.allow_remote_delete);
    let next_exec = body.allow_remote_exec.unwrap_or(cur_sec.allow_remote_exec);
    let next_inline = body.allow_inline_scripts.unwrap_or(cur_sec.allow_inline_scripts);
    let next_root = body.allow_root_ssh.unwrap_or(cur_sec.allow_root_ssh);
    let next_idle = body.idle_timeout_secs.unwrap_or(cur_idle);
    let next_lock_refresh = body.lock_on_refresh.unwrap_or(cur_lock_refresh);
    let next_auto_lock = body.auto_lock_enabled.unwrap_or(cur_auto_lock);
    let lengthening_idle = next_idle > cur_idle;
    let relaxing_lock = (cur_lock_refresh && !next_lock_refresh)
        || (cur_auto_lock && !next_auto_lock);
    let flags_changed = next_del != cur_sec.allow_remote_delete
        || next_exec != cur_sec.allow_remote_exec
        || next_inline != cur_sec.allow_inline_scripts
        || next_root != cur_sec.allow_root_ssh;
    let enabling_risky = (!cur_sec.allow_remote_delete && next_del)
        || (!cur_sec.allow_remote_exec && next_exec)
        || (!cur_sec.allow_inline_scripts && next_inline)
        || (!cur_sec.allow_root_ssh && next_root)
        || body.allow_remote_delete == Some(true)
        || body.allow_remote_exec == Some(true)
        || body.allow_inline_scripts == Some(true)
        || body.allow_root_ssh == Some(true)
        || lengthening_idle
        || relaxing_lock;
    if enabling_risky {
        if let Some(alert) = baseline_err {
            return err_code_resp(
                StatusCode::CONFLICT,
                "baseline_unavailable",
                format!("安全基线异常，已阻止开启新的高危全局策略：{alert}"),
            );
        }
        let idle_part = format!("idle={next_idle}");
        let lock_part = format!(
            "lock_refresh={},auto_lock={}",
            u8::from(next_lock_refresh),
            u8::from(next_auto_lock)
        );
        let change_digest = state.security.compute_protected_digest(
            &sess.session_id,
            "security.policy",
            "global",
            &[
                &serde_json::to_string(&cur_sec).expect("policy is serializable"),
                if next_del { "delete=1" } else { "delete=0" },
                if next_exec { "exec=1" } else { "exec=0" },
                if next_inline { "inline=1" } else { "inline=0" },
                if next_root { "root=1" } else { "root=0" },
                &idle_part,
                &lock_part,
            ],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "security.policy",
            "global",
            Some(&change_digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "security.policy.update",
                "global",
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "security.policy",
                "global",
                Some(&change_digest),
                msg,
            );
        }
    }
    let (snapshot, applied_idle, applied_lock_refresh, applied_auto_lock) = {
        let mut cfg = state.config.write().unwrap();
        if cfg.security != cur_sec {
            return err_code_resp(StatusCode::CONFLICT, "config_conflict", "安全策略已变更，请刷新后重试");
        }
        if !state.security.session_still_active(&sess) {
            return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
        }
        let mut updated = cfg.clone();
        updated.security.allow_remote_delete = next_del;
        updated.security.allow_remote_exec = next_exec;
        updated.security.allow_inline_scripts = next_inline;
        updated.security.allow_root_ssh = next_root;
        if body.idle_timeout_secs.is_some() {
            updated.web.idle_timeout_secs = next_idle;
            if updated.web.session_max_lifetime_secs < next_idle {
                updated.web.session_max_lifetime_secs = next_idle;
            }
        }
        if body.lock_on_refresh.is_some() {
            updated.web.lock_on_refresh = next_lock_refresh;
        }
        if body.auto_lock_enabled.is_some() {
            updated.web.auto_lock_enabled = next_auto_lock;
        }
        if let Err(e) = crate::config::save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        let sec = updated.security.clone();
        *cfg = updated;
        let eff_idle = if body.idle_timeout_secs.is_some() {
            state.security.set_idle_timeout_secs(next_idle)
        } else {
            state.security.idle_timeout_secs()
        };
        let eff_lock_refresh = if body.lock_on_refresh.is_some() {
            state.security.set_lock_on_refresh(next_lock_refresh)
        } else {
            state.security.lock_on_refresh()
        };
        let eff_auto_lock = if body.auto_lock_enabled.is_some() {
            state.security.set_auto_lock_enabled(next_auto_lock)
        } else {
            state.security.auto_lock_enabled()
        };
        (sec, eff_idle, eff_lock_refresh, eff_auto_lock)
    };
    if flags_changed {
        state.invalidate_all_pools().await;
    }
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "security.policy.update",
        "global",
        "success",
        Some(&format!(
            "delete={} exec={} inline={} root={} idle={}s lock_refresh={} auto_lock={}",
            snapshot.allow_remote_delete,
            snapshot.allow_remote_exec,
            snapshot.allow_inline_scripts,
            snapshot.allow_root_ssh,
            applied_idle,
            applied_lock_refresh,
            applied_auto_lock,
        )),
    );
    state.runner.emit_event(
        if enabling_risky { "warn" } else { "info" },
        None,
        None,
        "security_policy_updated",
        format!(
            "Security policy updated (delete={}, exec={}, inline={}, root={}, idle={}s, lock_refresh={}, auto_lock={})",
            snapshot.allow_remote_delete,
            snapshot.allow_remote_exec,
            snapshot.allow_inline_scripts,
            snapshot.allow_root_ssh,
            applied_idle,
            applied_lock_refresh,
            applied_auto_lock,
        ),
    );
    Json(serde_json::json!({
        "ok": true,
        "allow_remote_delete": snapshot.allow_remote_delete,
        "allow_remote_exec": snapshot.allow_remote_exec,
        "allow_inline_scripts": snapshot.allow_inline_scripts,
        "allow_root_ssh": snapshot.allow_root_ssh,
        "idle_timeout_secs": applied_idle,
        "session_max_lifetime_secs": state.security.max_lifetime_secs(),
        "lock_on_refresh": applied_lock_refresh,
        "auto_lock_enabled": applied_auto_lock,
    }))
    .into_response()
}

pub async fn get_general_settings(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let data_dir = cfg.resolved_data_dir();
    let probe = if data_dir.exists() {
        data_dir.clone()
    } else {
        data_dir
            .ancestors()
            .find(|a| a.exists())
            .map(std::path::Path::to_path_buf)
            .unwrap_or(data_dir)
    };
    Json(serde_json::json!({
        "max_concurrent_jobs": cfg.general.max_concurrent_jobs,
        "min_free_disk_mb": cfg.general.min_free_disk_mb,
        "stale_part_hours": cfg.general.stale_part_hours,
        "local_disk_free_bytes": fs2::available_space(&probe).ok(),
        "local_disk_total_bytes": fs2::total_space(&probe).ok(),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct GeneralSettingsBody {
    #[serde(default)]
    pub max_concurrent_jobs: Option<usize>,
    #[serde(default)]
    pub min_free_disk_mb: Option<u64>,
}

pub async fn update_general_settings(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<GeneralSettingsBody>,
) -> Response {
    let (cur_conc, cur_disk) = {
        let cfg = state.config.read().unwrap();
        (cfg.general.max_concurrent_jobs, cfg.general.min_free_disk_mb)
    };
    let next_conc = body.max_concurrent_jobs.unwrap_or(cur_conc).clamp(1, 16);
    let next_disk = body.min_free_disk_mb.unwrap_or(cur_disk).min(1024 * 1024);

    if next_conc != cur_conc || next_disk != cur_disk {
        let conc_s = next_conc.to_string();
        let disk_s = next_disk.to_string();
        let change_digest = state.security.compute_protected_digest(
            &sess.session_id,
            "settings.general.update",
            "global",
            &["max_concurrent_jobs", &conc_s, "min_free_disk_mb", &disk_s],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "settings.general.update",
            "global",
            Some(&change_digest),
        ) {
            return step_up_required_with_digest_resp(
                "settings.general.update",
                "global",
                Some(&change_digest),
                msg,
            );
        }
    }

    let (saved_conc, saved_disk) = {
        let mut cfg = state.config.write().unwrap();
        if !state.security.session_still_active(&sess) {
            return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
        }
        let mut updated = cfg.clone();
        updated.general.max_concurrent_jobs = next_conc;
        updated.general.min_free_disk_mb = next_disk;
        if let Err(e) = crate::config::save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        *cfg = updated;
        (next_conc, next_disk)
    };

    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "settings.general.update",
        "global",
        "success",
        Some(&format!(
            "max_concurrent_jobs={saved_conc} min_free_disk_mb={saved_disk}"
        )),
    );
    notify_scheduler_reload(&state);

    Json(serde_json::json!({
        "ok": true,
        "max_concurrent_jobs": saved_conc,
        "min_free_disk_mb": saved_disk,
        "restart_note": if saved_conc != cur_conc {
            "磁盘水位线已立即生效；全局最大并发上限将在下次重启后台服务后生效。"
        } else {
            "磁盘剩余空间水位线保护已立即生效。"
        },
    }))
    .into_response()
}

/// Strictly secret-free, privacy-redacted diagnostic bundle for safe auditing and troubleshooting.
/// Never includes secret values, vault contents, raw webhook URLs, or raw SSH endpoints.
pub async fn export_diagnostic_bundle(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let cfg_for_checkup = cfg.clone();
    let db = state.db.clone();
    let secrets = state.secrets.clone();
    let verifier = state.verifier.clone();
    let checkup = match tokio::task::spawn_blocking(move || {
        run_security_checkup(&cfg_for_checkup, &db, &secrets, &verifier)
    })
    .await
    {
        Ok(report) => report,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let stats = state.db.get_overview_stats().ok();
    let recent_runs = state.db.list_runs(None, 30).unwrap_or_default();

    let (disk_free_bytes, disk_total_bytes) = {
        let probe_path = state
            .config_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        (
            fs2::available_space(probe_path).ok(),
            fs2::total_space(probe_path).ok(),
        )
    };

    let checkup_summary = serde_json::json!({
        "checked_at": checkup.checked_at,
        "destructive_ops_paused": checkup.destructive_ops_paused,
        "secret_posture": {
            "use_os_keyring": checkup.secret_posture.use_os_keyring,
            "effective_backend_type": checkup.secret_posture.effective_backend_type,
            "master_key_source": checkup.secret_posture.master_key_source,
            "vault_exists": checkup.secret_posture.vault_exists,
            "has_risk_note": !checkup.secret_posture.risk_note.is_empty(),
        },
        "global_items": checkup.global_items.iter().map(|i| serde_json::json!({
            "id": i.id,
            "category": i.category,
            "status": i.status,
        })).collect::<Vec<_>>(),
        "jobs_checkup": checkup.jobs.iter().map(|j| serde_json::json!({
            "job_id": j.job_id,
            "enabled": j.enabled,
            "last_success_at": j.last_success_at,
            "last_verified_at": j.last_verified_at,
            "last_drill_at": j.last_drill_at,
            "active_backups": j.active_backups,
            "legacy_plaintext_count": j.legacy_plaintext_count,
            "available_disk_bytes": j.available_disk_bytes,
            "items": j.items.iter().map(|i| serde_json::json!({
                "id": i.id,
                "category": i.category,
                "status": i.status,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "anomaly_count": checkup.anomalies.len(),
        "anomalies": checkup.anomalies.iter().map(|a| serde_json::json!({
            "severity": a.severity,
            "category": a.category,
        })).collect::<Vec<_>>(),
    });

    let jobs_summary: Vec<_> = cfg
        .jobs
        .iter()
        .map(|j| {
            serde_json::json!({
                "id": j.id,
                "enabled": j.enabled,
                "auth_method": j.ssh.auth_method,
                "has_jump_host": j.ssh.jump_host.is_some(),
                "host_key_policy": j.ssh.host_key_policy,
                "source_mode": j.source.mode,
                "latest_per_subdir": j.source.latest_per_subdir,
                "exclude_subdirs_count": j.source.exclude_subdirs.len(),
                "encrypt_local": j.destination.encrypt_local,
                "has_encryption_key_ref": j.destination.encryption_key_ref.as_ref().map(|s| !s.trim().is_empty()).unwrap_or(false),
                "retention_enabled": j.retention.enabled,
                "keep_days": j.retention.keep_days,
                "min_keep_count": j.retention.min_keep_count,
                "pre_exec_enabled": j.pre_exec.enabled,
                "pre_exec_mode": j.pre_exec.mode,
                "schedule_cron": j.schedule.cron,
                "schedule_every": j.schedule.every,
            })
        })
        .collect();

    let servers_summary: Vec<_> = cfg
        .servers
        .iter()
        .map(|s| {
            serde_json::json!({
                "id": s.id,
                "group": s.group,
                "tags": s.tags,
                "auth_method": s.ssh.auth_method,
                "has_jump_host": s.ssh.jump_host.is_some(),
                "host_key_policy": s.ssh.host_key_policy,
                "capabilities": {
                    "allow_diagnostics": s.capabilities.allow_diagnostics,
                    "allow_file_write": s.capabilities.allow_file_write,
                    "allow_file_delete": s.capabilities.allow_file_delete,
                    "allow_remote_exec": s.capabilities.allow_remote_exec,
                    "allowed_paths_count": s.capabilities.allowed_paths.len(),
                },
            })
        })
        .collect();

    let runs_summary: Vec<_> = recent_runs
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id,
                "job_id": r.job_id,
                "trigger": r.trigger,
                "status": r.status,
                "started_at": r.started_at,
                "duration_ms": r.duration_ms,
                "files_scanned": r.files_scanned,
                "files_downloaded": r.files_downloaded,
                "files_skipped": r.files_skipped,
                "files_failed": r.files_failed,
                "bytes_downloaded": r.bytes_downloaded,
                "retention_deleted": r.retention_deleted,
                "has_error": r.error_message.is_some(),
            })
        })
        .collect();

    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "system.diagnostic_bundle",
        "global",
        "success",
        Some(&format!("jobs={} servers={}", jobs_summary.len(), servers_summary.len())),
    );

    Json(serde_json::json!({
        "schema": "mavltbackup-diagnostic-v1",
        "generated_at": chrono::Utc::now().to_rfc3339(),
        "privacy_redacted": true,
        "version": env!("CARGO_PKG_VERSION"),
        "platform": crate::platform::platform_name(),
        "general": {
            "max_concurrent_jobs": cfg.general.max_concurrent_jobs,
            "min_free_disk_mb": cfg.general.min_free_disk_mb,
            "stale_part_hours": cfg.general.stale_part_hours,
            "desktop_notifications": cfg.general.desktop_notifications,
        },
        "security": {
            "use_os_keyring": cfg.security.use_os_keyring,
            "default_host_key_policy": cfg.security.default_host_key_policy,
            "allow_remote_delete": cfg.security.allow_remote_delete,
            "allow_remote_exec": cfg.security.allow_remote_exec,
            "allow_inline_scripts": cfg.security.allow_inline_scripts,
            "allow_root_ssh": cfg.security.allow_root_ssh,
            "idle_timeout_secs": state.security.idle_timeout_secs(),
        },
        "local_disk": {
            "free_bytes": disk_free_bytes,
            "total_bytes": disk_total_bytes,
        },
        "overview_stats": stats,
        "security_checkup": checkup_summary,
        "jobs": jobs_summary,
        "servers": servers_summary,
        "recent_runs": runs_summary,
    }))
    .into_response()
}
