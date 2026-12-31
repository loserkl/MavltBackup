use crate::common::sync::RwLockExt;
use crate::error::MavltBackupError;
use crate::security::admin_auth::AdminAuthState;
use crate::web::security::{
    err_code_resp, err_resp, AuthenticatedSession, StepUpError, StepUpVerification,
};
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

#[derive(Deserialize)]
pub struct DesktopHandshakeQuery {
    pub nonce: String,
}

/// Loopback-only challenge-response endpoint proving to the native desktop shell that
/// this listening port belongs to our MarkBackup daemon (prevents local port-squatting hijack).
pub async fn desktop_handshake(
    State(state): State<WebState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(q): Query<DesktopHandshakeQuery>,
) -> Response {
    if !state
        .security
        .is_direct_loopback_peer(&headers, peer.map(|Extension(c)| c.0))
    {
        return err_resp(StatusCode::FORBIDDEN, "desktop handshake is loopback-only");
    }
    let Some(proof) = state.security.desktop_handshake_proof(&q.nonce) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid handshake nonce");
    };
    Json(serde_json::json!({
        "app": "mavltbackup",
        "pid": std::process::id(),
        "proof": proof,
    }))
    .into_response()
}

/// Public minimal status endpoint (ZERO business data, jobs, servers, paths, or secrets).
pub async fn auth_status(
    State(state): State<WebState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let auth_state = state.admin_auth.state();
    let cfg = state.config.read_unpoisoned().clone();
    let is_local = state
        .security
        .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0));
    let (initialized, state_label, notice) = match &auth_state {
        AdminAuthState::Uninitialized => (
            false,
            "uninitialized",
            Some("首次使用或升级后尚未设置独立管理密码，请先在本机终端运行 `mavltbackup admin init` 或 `mavltbackup admin init --pairing-code`。".to_string()),
        ),
        AdminAuthState::Ready { .. } => (true, "ready", None),
        AdminAuthState::Corrupted(reason) => (
            false,
            "corrupted",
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
        "idle_timeout_secs": state.security.idle_timeout_secs(),
        "session_max_lifetime_secs": state.security.max_lifetime_secs(),
        "password_protection_enabled": state.security.password_protection_enabled(),
        "password_protection_effective": state.security.effective_password_protection(),
        "can_disable_password_protection": state.security.is_loopback_bind() && is_local,
        "lock_on_refresh": state.security.lock_on_refresh(),
        "auto_lock_enabled": state.security.auto_lock_enabled(),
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
    if purpose != "login" {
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

    let setup_res = tokio::task::spawn_blocking({
        let auth = state.admin_auth.clone();
        let code = zeroize::Zeroizing::new(body.pairing_code);
        let pwd = zeroize::Zeroizing::new(body.password);
        move || auth.complete_setup_with_pairing_code(&code, &pwd)
    })
    .await
    .map_err(|e| MavltBackupError::Security(format!("admin setup task error: {e}")))
    .and_then(|r| r);

    match setup_res {
        Ok(init_out) => {
            state.security.revoke_all_sessions();
            state.secrets.clear_keyring_cache();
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
    let generation = state.security.lock_generation();
    if let Err(msg) =
        state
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
            let (session_token, session_id, expires_at) = match state
                .security
                .create_session(&page_id, &origin, "password", epoch, generation)
            {
                Ok(session) => session,
                Err(msg) => return err_resp(StatusCode::UNAUTHORIZED, msg),
            };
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
                "password_protection_enabled": state.security.password_protection_enabled(),
                "password_protection_effective": state.security.effective_password_protection(),
                "lock_on_refresh": state.security.lock_on_refresh(),
                "auto_lock_enabled": state.security.auto_lock_enabled(),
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
pub struct LocalSessionBody {
    pub page_id: String,
}

/// Public loopback-only endpoint that issues a per-page session ONLY when the administrator
/// has explicitly disabled `web.password_protection_enabled` on a direct local loopback console.
/// Still protected by Host allowlist, exact Origin, Sec-Fetch-Site, and CSRF headers.
pub async fn auth_local_session(
    State(state): State<WebState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<LocalSessionBody>,
) -> Response {
    let page_id = match validate_page_id(&body.page_id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !state.security.is_loopback_bind() || state.security.effective_password_protection() {
        return err_code_resp(
            StatusCode::FORBIDDEN,
            "password_protection_active",
            "当前已开启管理密码保护，请使用管理密码登录",
        );
    }
    if !state
        .security
        .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0))
    {
        let _ = state.db.record_audit(
            "anonymous",
            "local_bypass",
            "admin.local_session",
            &page_id,
            "denied",
            Some("rejected non-local or proxied local-session request"),
        );
        return err_resp(
            StatusCode::FORBIDDEN,
            "免密码会话仅允许本机回环地址直连访问",
        );
    }
    let origin = match state.security.resolve_and_validate_origin(&headers) {
        Ok(o) => o,
        Err(msg) => return err_resp(StatusCode::FORBIDDEN, msg),
    };
    let epoch = match state.admin_auth.state() {
        AdminAuthState::Ready { auth_epoch } => auth_epoch,
        AdminAuthState::Uninitialized => 0,
        AdminAuthState::Corrupted(reason) => {
            return err_code_resp(
                StatusCode::FORBIDDEN,
                "auth_corrupted",
                format!("管理员认证资料损坏，管理台已安全锁定：{reason}"),
            );
        }
    };
    let generation = state.security.lock_generation();
    let (session_token, session_id, expires_at) =
        match state
            .security
            .create_session(&page_id, &origin, "local_bypass", epoch, generation)
        {
            Ok(session) => session,
            Err(msg) => return err_resp(StatusCode::UNAUTHORIZED, msg),
        };
    let _ = state.db.record_audit(
        "admin",
        "local_bypass",
        "admin.local_session",
        &session_id,
        "success",
        Some("entered console without password (loopback password protection disabled)"),
    );
    Json(serde_json::json!({
        "ok": true,
        "session_token": session_token,
        "session_id": session_id,
        "page_id": page_id,
        "auth_method": "local_bypass",
        "expires_at": expires_at,
        "idle_timeout_secs": state.security.idle_timeout_secs(),
        "password_protection_enabled": false,
        "password_protection_effective": false,
        "lock_on_refresh": false,
        "auto_lock_enabled": false,
    }))
    .into_response()
}

/// Protected logout endpoint: immediately revokes session and terminates any open SSE stream.
pub async fn auth_logout(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
) -> Response {
    state.security.revoke_session_by_hash(&sess.token_hash);
    state.rdp_tunnels.close_for_session(&sess.session_id).await;
    state.rdp_sessions.close_for_session(&sess.session_id).await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "admin.logout",
        &sess.session_id,
        "success",
        Some("session revoked, SSE & RDP tunnels terminated"),
    );
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct ChangePasswordBody {
    pub current_password: String,
    pub new_password: String,
}

fn session_invalidated() -> Response {
    err_code_resp(
        StatusCode::UNAUTHORIZED,
        "session_invalidated",
        "当前会话已失效，请重新登录",
    )
}

// Only a wrong password on a still-valid page permits an in-place retry.
// Revocation during password verification takes precedence over its result.
fn reauth_error(
    state: &WebState,
    sess: &AuthenticatedSession,
    error: MavltBackupError,
) -> Response {
    if !state.security.session_still_active(sess) {
        return session_invalidated();
    }
    match error {
        MavltBackupError::Security(msg) if msg == "管理密码不正确" => {
            err_code_resp(StatusCode::UNAUTHORIZED, "password_invalid", msg)
        }
        MavltBackupError::Security(msg) if msg.starts_with("认证失败次数过多，已临时锁定") => {
            err_code_resp(StatusCode::TOO_MANY_REQUESTS, "rate_limited", msg)
        }
        MavltBackupError::Validation(msg) => {
            err_code_resp(StatusCode::BAD_REQUEST, "new_password_invalid", msg)
        }
        _ => err_code_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "reauth_failed",
            "暂时无法完成密码验证，请稍后重试",
        ),
    }
}

/// Protected password change endpoint: requires re-verifying current password & revokes ALL sessions.
pub async fn auth_change_password(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<ChangePasswordBody>,
) -> Response {
    if !state.security.session_still_active(&sess) {
        return session_invalidated();
    }
    match state
        .admin_auth
        .change_password(&body.current_password, &body.new_password)
        .await
    {
        Ok(_new_epoch) => {
            state.security.revoke_all_sessions();
            state.secrets.clear_keyring_cache();
            let _ = state.rdp_tunnels.close_all().await;
            let _ = state.rdp_sessions.close_all().await;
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
            reauth_error(&state, &sess, e)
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
    pub remember_session: bool,
    #[serde(default)]
    pub session_proof: Option<String>,
}

fn default_stepup_method() -> String {
    "password".into()
}

/// Verify a password or this page's remembered proof before issuing a new
/// single-use token bound to the session, action, target and change digest.
pub async fn auth_step_up(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<StepUpBody>,
) -> Response {
    if !state.security.session_still_active(&sess) {
        return session_invalidated();
    }
    let action = body.action.trim();
    let target = body.target.trim();
    if action.is_empty() || action.len() > 80 || target.is_empty() || target.len() > 512 {
        return err_resp(StatusCode::BAD_REQUEST, "invalid step-up action or target");
    }

    let expected_generation = state.security.lock_generation();
    let method = body.method.trim();
    let verification = match method {
        "password" => {
            let Some(password) = body.password.as_deref().filter(|p| !p.is_empty()) else {
                return err_code_resp(
                    StatusCode::BAD_REQUEST,
                    "password_required",
                    "请输入独立管理密码",
                );
            };
            state
                .admin_auth
                .verify_password_async(password)
                .await
                .map(|epoch| StepUpVerification::VerifiedEpoch {
                    epoch,
                    remember_session: body.remember_session,
                })
        }
        // Respect an active password lockout without resetting password failure counters.
        // Password-mandatory critical actions never accept remembered session proofs on the backend.
        "session" => {
            if matches!(
                action,
                "ops.exec.rm_wildcard"
                    | "hot_update.apply"
                    | "rdp.shared_dir"
                    | "local_backup.download"
            ) {
                return err_code_resp(
                    StatusCode::FORBIDDEN,
                    "password_required",
                    "此高危操作要求重新输入独立管理密码确认，不支持免密复用",
                );
            }
            state.admin_auth.check_rate_limit().map(|()| {
                StepUpVerification::Session(body.session_proof.as_deref().unwrap_or_default())
            })
        }
        _ => {
            return err_code_resp(
                StatusCode::BAD_REQUEST,
                "invalid_method",
                "expected password or session",
            )
        }
    };
    let audit = |result: &str, detail: &str| {
        let _ = state.db.record_audit(
            "admin",
            method,
            "admin.step_up",
            &format!("{action}:{target}"),
            result,
            Some(detail),
        );
    };
    let verification = match verification {
        Ok(v) => v,
        Err(e) => {
            audit("failed", &e.to_string());
            return reauth_error(&state, &sess, e);
        }
    };
    let digest = body
        .change_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let grant = match state.security.issue_step_up(
        &sess,
        verification,
        expected_generation,
        action,
        target,
        digest.map(str::to_string),
    ) {
        Ok(grant) => grant,
        Err(e) => {
            audit("denied", e.message());
            let (status, code) = match e {
                StepUpError::SessionInvalidated(_) => {
                    (StatusCode::UNAUTHORIZED, "session_invalidated")
                }
                StepUpError::InvalidProof => (StatusCode::FORBIDDEN, "session_proof_invalid"),
            };
            return err_code_resp(status, code, e.message());
        }
    };
    audit("success", "issued single-use content-bound step-up token");
    let mut response = serde_json::json!({
        "ok": true,
        "step_up_token": grant.token,
        "action": action,
        "target": target,
        "change_digest": digest,
        "expires_in_secs": grant.expires_in_secs,
    });
    if let Some(proof) = grant.session_proof {
        response["session_proof"] = proof.into();
    }
    Json(response).into_response()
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
        .read_unpoisoned()
        .collect_compatibility_warnings();
    match state.db.list_audit_logs(q.limit.clamp(1, 500)) {
        Ok(items) => Json(serde_json::json!({
            "items": items,
            "compatibility_warnings": warnings,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
