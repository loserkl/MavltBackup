use crate::security::admin_auth::AdminAuthState;
use crate::security::biometric::{
    build_biometric_signing_payload, BiometricAvailability, BiometricError,
};
use crate::web::security::{err_resp, AuthenticatedSession};
use crate::web::WebState;
use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::net::SocketAddr;

fn validate_page_id(raw: &str) -> Result<String, Response> {
    let trimmed = raw.trim();
    if trimmed.len() < 8
        || trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(err_resp(StatusCode::BAD_REQUEST, "invalid page_id"));
    }
    Ok(trimmed.to_string())
}

/// Public minimal status endpoint (ZERO business data, jobs, servers, paths, or secrets).
pub async fn auth_status(
    State(state): State<WebState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let auth_state = state.admin_auth.state();
    let cfg = state.config.read().unwrap().clone();
    let is_local = state
        .security
        .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0));
    let touch_id_hw = matches!(
        state.biometric.availability(),
        BiometricAvailability::AvailableTouchId
    );
    let (initialized, state_label, biometric_enabled, notice) = match &auth_state {
        AdminAuthState::Uninitialized => (
            false,
            "uninitialized",
            false,
            Some("首次使用或升级后尚未设置独立管理密码，请先在本机终端运行 `mavltbackup admin init` 或 `mavltbackup admin init --pairing-code`。".to_string()),
        ),
        AdminAuthState::Ready {
            biometric_enabled, ..
        } => (true, "ready", *biometric_enabled, None),
        AdminAuthState::Corrupted(reason) => (
            false,
            "corrupted",
            false,
            Some(format!(
                "管理员认证资料不可用（{reason}）。管理台已安全锁定，不会开放注册，请通过本机 `mavltbackup admin reset-password` 恢复。"
            )),
        ),
    };

    Json(serde_json::json!({
        "initialized": initialized,
        "auth_state": state_label,
        "has_pairing_code": state.admin_auth.has_active_pairing_code(),
        "legacy_token_migrated": cfg.has_legacy_auth_token_ref(),
        "touch_id_available": is_local && touch_id_hw,
        "biometric_enabled": is_local && touch_id_hw && biometric_enabled,
        "biometric_simulated": state.biometric.is_simulated(),
        "idle_timeout_secs": state.security.idle_timeout_secs(),
        "session_max_lifetime_secs": state.security.max_lifetime_secs(),
        "is_local_client": is_local,
        "native_lock_monitor": state.security.native_lock_monitor_active(),
        "lock_monitor_driver": state.security.lock_monitor_driver(),
        "notice": notice,
    }))
    .into_response()
}

/// Lightweight authenticated session health check (use with `X-MavltBackup-Background: 1` so it never extends idle timeout).
pub async fn auth_ping(Extension(sess): Extension<AuthenticatedSession>) -> Response {
    Json(serde_json::json!({
        "ok": true,
        "session_id": sess.session_id,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct ChallengeBody {
    pub purpose: String,
    pub page_id: String,
}

/// Public endpoint issuing a short-lived, single-use cryptographic challenge bound to (purpose, origin, page_id).
pub async fn auth_challenge(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<ChallengeBody>,
) -> Response {
    let page_id = match validate_page_id(&body.page_id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let purpose = body.purpose.trim();
    if !matches!(purpose, "login" | "biometric_login" | "step_up") {
        return err_resp(StatusCode::BAD_REQUEST, "invalid challenge purpose");
    }
    let origin = match state.security.resolve_and_validate_origin(&headers) {
        Ok(o) => o,
        Err(msg) => return err_resp(StatusCode::FORBIDDEN, msg),
    };
    let (challenge_id, challenge_b64, expires_in_secs) =
        state.security.issue_challenge(purpose, &origin, &page_id);
    Json(serde_json::json!({
        "challenge_id": challenge_id,
        "challenge_b64": challenge_b64,
        "expires_in_secs": expires_in_secs,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct SetupBody {
    pub pairing_code: String,
    pub password: String,
}

/// Public setup endpoint: STRICTLY requires a short-lived single-use local pairing code created on the host.
/// Never permits open self-registration when auth file is missing, empty, or corrupted.
pub async fn auth_setup(
    State(state): State<WebState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<SetupBody>,
) -> Response {
    if !state
        .security
        .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0))
    {
        let _ = state.db.record_audit(
            "anonymous",
            "pairing",
            "admin.setup",
            "admin_auth",
            "denied",
            Some("rejected non-local setup request"),
        );
        return err_resp(
            StatusCode::FORBIDDEN,
            "初始化管理密码仅允许在本机回环地址配合本机一次性配对码执行",
        );
    }

    match state
        .admin_auth
        .complete_setup_with_pairing_code(&body.pairing_code, &body.password)
    {
        Ok(init_out) => {
            state.security.revoke_all_sessions();
            let _ = state.db.record_audit(
                "admin",
                "pairing",
                "admin.setup",
                "admin_auth",
                "success",
                Some("initialized independent Argon2id admin password via single-use local pairing code"),
            );
            Json(serde_json::json!({
                "ok": true,
                "requires_login": true,
                "admin_recovery_code": init_out.recovery_code,
            }))
            .into_response()
        }
        Err(e) => {
            let _ = state.db.record_audit(
                "anonymous",
                "pairing",
                "admin.setup",
                "admin_auth",
                "failed",
                Some(&e.to_string()),
            );
            let status = if e.to_string().contains("临时锁定") {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::FORBIDDEN
            };
            err_resp(status, e.to_string())
        }
    }
}

#[derive(Deserialize)]
pub struct LoginBody {
    pub password: String,
    pub page_id: String,
    pub challenge_id: String,
}

/// Public password login endpoint: consumes single-use challenge, verifies Argon2id password,
/// and issues a memory-only per-page session credential.
pub async fn auth_login(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Response {
    let page_id = match validate_page_id(&body.page_id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let origin = match state.security.resolve_and_validate_origin(&headers) {
        Ok(o) => o,
        Err(msg) => return err_resp(StatusCode::FORBIDDEN, msg),
    };
    if let Err(msg) = state
        .security
        .consume_challenge(&body.challenge_id, "login", &origin, &page_id)
    {
        let _ = state.db.record_audit(
            "anonymous",
            "password",
            "admin.login",
            &page_id,
            "denied",
            Some(msg),
        );
        return err_resp(StatusCode::UNAUTHORIZED, msg);
    }

    match state.admin_auth.verify_password_async(&body.password).await {
        Ok(epoch) => {
            let (session_token, session_id, expires_at) =
                state
                    .security
                    .create_session(&page_id, &origin, "password", epoch);
            let _ = state.db.record_audit(
                "admin",
                "password",
                "admin.login",
                &session_id,
                "success",
                Some("unlocked console with admin password"),
            );
            Json(serde_json::json!({
                "ok": true,
                "session_token": session_token,
                "session_id": session_id,
                "page_id": page_id,
                "auth_method": "password",
                "expires_at": expires_at,
                "idle_timeout_secs": state.security.idle_timeout_secs(),
            }))
            .into_response()
        }
        Err(e) => {
            let msg = e.to_string();
            let _ = state.db.record_audit(
                "anonymous",
                "password",
                "admin.login",
                &page_id,
                "failed",
                Some(&msg),
            );
            let status = if msg.contains("临时锁定") {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::UNAUTHORIZED
            };
            err_resp(status, msg)
        }
    }
}

#[derive(Deserialize)]
pub struct BiometricLoginBody {
    pub page_id: String,
    pub challenge_id: String,
}

/// Public macOS Touch ID login endpoint: strictly local-loopback only, consumes single-use challenge
/// bound to exact (origin, page_id), triggers fresh native Touch ID + Keychain ECDSA signature,
/// and verifies signature server-side before issuing a per-page session.
pub async fn auth_biometric_login(
    State(state): State<WebState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<BiometricLoginBody>,
) -> Response {
    if !state
        .security
        .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0))
    {
        let _ = state.db.record_audit(
            "anonymous",
            "touch_id",
            "admin.login",
            "remote_client",
            "denied",
            Some("blocked remote browser attempt to invoke host Touch ID"),
        );
        return err_resp(
            StatusCode::FORBIDDEN,
            "不能使用服务端本机指纹弹窗为远程浏览器授权，请使用管理密码登录",
        );
    }

    let page_id = match validate_page_id(&body.page_id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let origin = match state.security.resolve_and_validate_origin(&headers) {
        Ok(o) => o,
        Err(msg) => return err_resp(StatusCode::FORBIDDEN, msg),
    };
    let challenge_b64 = match state.security.consume_challenge(
        &body.challenge_id,
        "biometric_login",
        &origin,
        &page_id,
    ) {
        Ok(c) => c,
        Err(msg) => {
            let _ = state.db.record_audit(
                "anonymous",
                "touch_id",
                "admin.login",
                &page_id,
                "denied",
                Some(msg),
            );
            return err_resp(StatusCode::UNAUTHORIZED, msg);
        }
    };

    let payload =
        build_biometric_signing_payload("biometric_login", &origin, &page_id, &challenge_b64);
    let reason = format!("验证 Touch ID 以解锁 MavltBackup 管理台 ({origin})");

    match state
        .admin_auth
        .verify_biometric_challenge(state.biometric.clone(), reason, payload)
        .await
    {
        Ok(epoch) => {
            let (session_token, session_id, expires_at) =
                state
                    .security
                    .create_session(&page_id, &origin, "touch_id", epoch);
            let _ = state.db.record_audit(
                "admin",
                "touch_id",
                "admin.login",
                &session_id,
                "success",
                Some("unlocked console with verified Touch ID signature"),
            );
            Json(serde_json::json!({
                "ok": true,
                "session_token": session_token,
                "session_id": session_id,
                "page_id": page_id,
                "auth_method": "touch_id",
                "expires_at": expires_at,
                "idle_timeout_secs": state.security.idle_timeout_secs(),
            }))
            .into_response()
        }
        Err(err) => {
            let msg = match err {
                BiometricError::Cancelled => "已取消指纹验证，管理台保持锁定，可改用管理密码登录".into(),
                BiometricError::Unavailable(m) => format!("当前设备不可用 Touch ID（{m}），请使用管理密码登录"),
                BiometricError::Failed(m) => format!("指纹验证未通过（{m}），管理台保持锁定"),
            };
            let _ = state.db.record_audit(
                "anonymous",
                "touch_id",
                "admin.login",
                &page_id,
                "failed",
                Some(&msg),
            );
            err_resp(StatusCode::UNAUTHORIZED, msg)
        }
    }
}

/// Protected logout endpoint: immediately revokes session and terminates any open SSE stream.
pub async fn auth_logout(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
) -> Response {
    state.security.revoke_session_by_hash(&sess.token_hash);
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "admin.logout",
        &sess.session_id,
        "success",
        Some("session revoked and SSE terminated"),
    );
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct ChangePasswordBody {
    pub current_password: String,
    pub new_password: String,
}

/// Protected password change endpoint: requires re-verifying current password & revokes ALL sessions.
pub async fn auth_change_password(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<ChangePasswordBody>,
) -> Response {
    match state
        .admin_auth
        .change_password(&body.current_password, &body.new_password)
        .await
    {
        Ok(_new_epoch) => {
            state.security.revoke_all_sessions();
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "admin.change_password",
                "admin_auth",
                "success",
                Some("admin password changed; all sessions revoked"),
            );
            Json(serde_json::json!({ "ok": true, "relogin_required": true })).into_response()
        }
        Err(e) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "admin.change_password",
                "admin_auth",
                "failed",
                Some(&e.to_string()),
            );
            let status = if e.to_string().contains("长度") || e.to_string().contains("相同") {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::UNAUTHORIZED
            };
            err_resp(status, e.to_string())
        }
    }
}

#[derive(Deserialize)]
pub struct PasswordReauthBody {
    pub current_password: String,
}

/// Protected Touch ID enrollment endpoint: loopback only + requires re-verifying admin password.
pub async fn auth_biometric_enroll(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<PasswordReauthBody>,
) -> Response {
    if !state
        .security
        .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0))
    {
        return err_resp(
            StatusCode::FORBIDDEN,
            "仅允许在本机直接访问管理台时绑定本机 Touch ID",
        );
    }
    match state
        .admin_auth
        .enroll_biometric(&body.current_password, state.biometric.as_ref())
        .await
    {
        Ok(binding) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "admin.biometric.enroll",
                "touch_id",
                "success",
                Some("enrolled biometry-gated Touch ID key"),
            );
            Json(serde_json::json!({
                "ok": true,
                "biometric_enabled": binding.enabled,
                "enrolled_at": binding.enrolled_at,
            }))
            .into_response()
        }
        Err(e) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "admin.biometric.enroll",
                "touch_id",
                "failed",
                Some(&e.to_string()),
            );
            err_resp(StatusCode::UNAUTHORIZED, e.to_string())
        }
    }
}

/// Protected Touch ID revocation endpoint: requires re-verifying admin password & revokes all sessions.
pub async fn auth_biometric_revoke(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<PasswordReauthBody>,
) -> Response {
    match state
        .admin_auth
        .revoke_biometric(&body.current_password, state.biometric.as_ref())
        .await
    {
        Ok(_) => {
            state.security.revoke_all_sessions();
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "admin.biometric.revoke",
                "touch_id",
                "success",
                Some("revoked Touch ID binding and all active sessions"),
            );
            Json(serde_json::json!({ "ok": true, "relogin_required": true })).into_response()
        }
        Err(e) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "admin.biometric.revoke",
                "touch_id",
                "failed",
                Some(&e.to_string()),
            );
            err_resp(StatusCode::UNAUTHORIZED, e.to_string())
        }
    }
}

#[derive(Deserialize)]
pub struct StepUpBody {
    pub action: String,
    pub target: String,
    #[serde(default)]
    pub change_digest: Option<String>,
    #[serde(default = "default_stepup_method")]
    pub method: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub challenge_id: Option<String>,
}

fn default_stepup_method() -> String {
    "password".into()
}

/// Protected step-up verification endpoint (S4): re-verifies admin via password or local Touch ID
/// and issues a single-use token bound to `(session_id, action, target)`.
pub async fn auth_step_up(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<StepUpBody>,
) -> Response {
    let action = body.action.trim();
    let target = body.target.trim();
    if action.is_empty() || action.len() > 80 || target.is_empty() || target.len() > 512 {
        return err_resp(StatusCode::BAD_REQUEST, "invalid step-up action or target");
    }

    let method = body.method.trim();
    let verified = match method {
        "password" => {
            let pwd = body.password.as_deref().unwrap_or("");
            state.admin_auth.verify_password_async(pwd).await.map(|_| ()).map_err(|e| e.to_string())
        }
        "touch_id" => {
            if !state
                .security
                .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0))
            {
                Err("远程浏览器不支持本机 Touch ID 二次验证，请使用管理密码".into())
            } else {
                let cid = body.challenge_id.as_deref().unwrap_or("");
                match state
                    .security
                    .consume_challenge(cid, "step_up", &sess.origin, &sess.page_id)
                {
                    Err(m) => Err(m.to_string()),
                    Ok(ch_b64) => {
                        let dig = body
                            .change_digest
                            .as_deref()
                            .map(str::trim)
                            .unwrap_or("");
                        let purpose = if dig.is_empty() {
                            format!("step_up:{action}:{target}")
                        } else {
                            format!("step_up:{action}:{target}:{dig}")
                        };
                        let payload = build_biometric_signing_payload(
                            &purpose,
                            &sess.origin,
                            &sess.page_id,
                            &ch_b64,
                        );
                        let reason = format!("验证 Touch ID 以确认高风险操作 ({action})");
                        state
                            .admin_auth
                            .verify_biometric_challenge(state.biometric.clone(), reason, payload)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    }
                }
            }
        }
        _ => Err("unsupported step-up method (expected password or touch_id)".into()),
    };

    match verified {
        Ok(()) => {
            let clean_digest = body
                .change_digest
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let (token, expires_in_secs) = state.security.issue_step_up_bound(
                &sess.session_id,
                action,
                target,
                clean_digest.clone(),
            );
            let _ = state.db.record_audit(
                "admin",
                method,
                "admin.step_up",
                &format!("{action}:{target}"),
                "success",
                Some("issued single-use content-bound step-up token"),
            );
            Json(serde_json::json!({
                "ok": true,
                "step_up_token": token,
                "action": action,
                "target": target,
                "change_digest": clean_digest,
                "expires_in_secs": expires_in_secs,
            }))
            .into_response()
        }
        Err(msg) => {
            let _ = state.db.record_audit(
                "admin",
                method,
                "admin.step_up",
                &format!("{action}:{target}"),
                "failed",
                Some(&msg),
            );
            err_resp(StatusCode::UNAUTHORIZED, msg)
        }
    }
}

#[derive(Deserialize)]
pub struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    limit: usize,
}
fn default_audit_limit() -> usize {
    100
}

pub async fn list_audit_logs(
    State(state): State<WebState>,
    Query(q): Query<AuditQuery>,
) -> Response {
    let warnings = state
        .config
        .read()
        .unwrap()
        .collect_compatibility_warnings();
    match state.db.list_audit_logs(q.limit) {
        Ok(items) => Json(serde_json::json!({
            "items": items,
            "compatibility_warnings": warnings,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
