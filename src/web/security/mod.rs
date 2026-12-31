//! Web console security core: per-page sessions, single-use challenges, content-bound step-up, and HTTP guards.

mod middleware;
mod store;

pub use middleware::*;
use store::*;
pub use store::{StepUpError, StepUpGrant, StepUpVerification};

use crate::common::sync::MutexExt;
use crate::config::{validate_exact_origin, WebConfig};
use crate::platform::session_lock::SystemLockEvent;
use crate::security::admin_auth::{AdminAuthState, AdminAuthStore};
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

pub const CSRF_HEADER: &str = "x-mavltbackup-token";
pub const PAGE_ID_HEADER: &str = "x-mavltbackup-page-id";
pub const STEP_UP_HEADER: &str = "x-mavltbackup-stepup";
pub const BACKGROUND_HEADER: &str = "x-mavltbackup-background";

pub(super) const CHALLENGE_TTL_SECS: u64 = 60;
pub(super) const STEP_UP_TTL_SECS: u64 = 60;
pub(super) const SLEEP_SKEW_THRESHOLD_SECS: i64 = 15;

#[derive(Serialize)]
pub struct ApiError {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_up_required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_permanent_disable: Option<bool>,
}

pub fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        Json(ApiError {
            error: msg.into(),
            code: None,
            step_up_required: None,
            action: None,
            target: None,
            change_digest: None,
            allow_permanent_disable: None,
        }),
    )
        .into_response()
}

pub fn err_code_resp(status: StatusCode, code: &str, msg: impl Into<String>) -> Response {
    (
        status,
        Json(ApiError {
            error: msg.into(),
            code: Some(code.to_string()),
            step_up_required: None,
            action: None,
            target: None,
            change_digest: None,
            allow_permanent_disable: None,
        }),
    )
        .into_response()
}

pub fn step_up_required_resp(action: &str, target: &str, msg: impl Into<String>) -> Response {
    step_up_required_with_digest_resp(action, target, None, msg)
}

pub fn step_up_required_with_digest_resp(
    action: &str,
    target: &str,
    change_digest: Option<&str>,
    msg: impl Into<String>,
) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(ApiError {
            error: msg.into(),
            code: Some("step_up_required".to_string()),
            step_up_required: Some(true),
            action: Some(action.to_string()),
            target: Some(target.to_string()),
            change_digest: change_digest.map(str::to_string),
            allow_permanent_disable: None,
        }),
    )
        .into_response()
}

/// Interactive override challenge when `block_rm_wildcard_or_relative` intercepts a script/command:
/// always asks the user for their admin password and offers an optional permanent disable toggle.
pub fn rm_wildcard_step_up_resp(
    target: &str,
    change_digest: &str,
    msg: impl Into<String>,
) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(ApiError {
            error: msg.into(),
            code: Some("rm_wildcard_blocked".to_string()),
            step_up_required: Some(true),
            action: Some("ops.exec.rm_wildcard".to_string()),
            target: Some(target.to_string()),
            change_digest: Some(change_digest.to_string()),
            allow_permanent_disable: Some(true),
        }),
    )
        .into_response()
}

/// Computes a deterministic SHA-256 content-binding digest for non-secret structural summaries.
pub fn compute_change_digest(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p.as_bytes());
    }
    hex::encode(h.finalize())
}

/// Verified per-page admin session injected into request extensions by `api_guard`.
#[derive(Clone, Debug)]
pub struct AuthenticatedSession {
    pub session_id: String,
    pub page_id: String,
    pub origin: String,
    pub auth_method: String,
    pub token_hash: [u8; 32],
    pub cancel_token: CancellationToken,
}

/// Shared security engine for the embedded Web Console (S1–S4 defense-in-depth).
#[derive(Clone)]
pub struct WebSecurity {
    pub(super) csrf_token: Arc<String>,
    pub(super) digest_hmac_key: Arc<[u8; 32]>,
    pub(super) desktop_handshake_key: Arc<[u8; 32]>,
    /// Serialize Web secret version checks and writes, including same-name deletions.
    pub(super) secret_mutation: Arc<tokio::sync::Mutex<()>>,
    /// Serialize Web host key changes with the pin check and commit of a server draft.
    pub(super) host_key_mutation: Arc<Mutex<()>>,
    pub(super) admin_auth: AdminAuthStore,
    pub(super) is_loopback_bind: bool,
    pub(super) is_wildcard_bind: bool,
    pub(super) behind_trusted_https_proxy: bool,
    pub(super) trusted_origins: Arc<Vec<(String, String, u16)>>,
    pub(super) idle_timeout_ms: Arc<AtomicU64>,
    pub(super) max_lifetime_ms: Arc<AtomicU64>,
    pub(super) password_protection_enabled: Arc<AtomicBool>,
    pub(super) lock_on_refresh: Arc<AtomicBool>,
    pub(super) auto_lock_enabled: Arc<AtomicBool>,
    sessions: Arc<Mutex<SessionStore>>,
    challenges: Arc<Mutex<HashMap<String, IssuedChallenge>>>,
    step_ups: Arc<Mutex<HashMap<[u8; 32], IssuedStepUp>>>,
    limiter: Arc<Mutex<RateLimiter>>,
    pub(super) last_lock_reason: Arc<Mutex<String>>,
    pub(super) native_lock_monitor: Arc<AtomicBool>,
    pub(super) lock_monitor_driver: Arc<Mutex<String>>,
}

impl WebSecurity {
    pub fn from_config(web_cfg: &WebConfig, admin_auth: AdminAuthStore) -> Self {
        let is_loopback_bind = web_cfg
            .bind
            .parse::<SocketAddr>()
            .map(|a| a.ip().is_loopback())
            .unwrap_or(true);
        let is_wildcard_bind = web_cfg
            .bind
            .parse::<SocketAddr>()
            .map(|a| a.ip().is_unspecified())
            .unwrap_or(false);
        let trusted_origins: Vec<(String, String, u16)> = web_cfg
            .trusted_origins
            .iter()
            .filter_map(|o| validate_exact_origin(o).ok())
            .collect();
        let idle_secs = web_cfg.idle_timeout_secs.clamp(30, 86_400);
        let max_secs = web_cfg.session_max_lifetime_secs.max(idle_secs);

        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let mut hmac_key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut hmac_key);
        let mut handshake_key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut handshake_key);
        Self {
            csrf_token: Arc::new(hex::encode(raw)),
            digest_hmac_key: Arc::new(hmac_key),
            desktop_handshake_key: Arc::new(handshake_key),
            secret_mutation: Arc::new(tokio::sync::Mutex::new(())),
            host_key_mutation: Arc::new(Mutex::new(())),
            admin_auth,
            is_loopback_bind,
            is_wildcard_bind,
            behind_trusted_https_proxy: web_cfg.behind_trusted_https_proxy,
            trusted_origins: Arc::new(trusted_origins),
            idle_timeout_ms: Arc::new(AtomicU64::new(idle_secs.saturating_mul(1000))),
            max_lifetime_ms: Arc::new(AtomicU64::new(max_secs.saturating_mul(1000))),
            password_protection_enabled: Arc::new(AtomicBool::new(
                web_cfg.password_protection_enabled,
            )),
            lock_on_refresh: Arc::new(AtomicBool::new(web_cfg.lock_on_refresh)),
            auto_lock_enabled: Arc::new(AtomicBool::new(web_cfg.auto_lock_enabled)),
            sessions: Arc::new(Mutex::new(SessionStore::new())),
            challenges: Arc::new(Mutex::new(HashMap::new())),
            step_ups: Arc::new(Mutex::new(HashMap::new())),
            limiter: Arc::new(Mutex::new(RateLimiter::new())),
            last_lock_reason: Arc::new(Mutex::new("session_revoked".into())),
            native_lock_monitor: Arc::new(AtomicBool::new(false)),
            lock_monitor_driver: Arc::new(Mutex::new("not_started".into())),
        }
    }

    pub fn set_native_lock_monitor_status(&self, active: bool, driver: &str) {
        self.native_lock_monitor.store(active, Ordering::SeqCst);
        *self.lock_monitor_driver.lock_unpoisoned() = driver.to_string();
    }

    pub fn native_lock_monitor_active(&self) -> bool {
        self.native_lock_monitor.load(Ordering::SeqCst)
    }

    pub fn lock_monitor_driver(&self) -> String {
        self.lock_monitor_driver.lock_unpoisoned().clone()
    }

    pub fn last_lock_reason(&self) -> String {
        self.last_lock_reason.lock_unpoisoned().clone()
    }

    /// Overrides session timeouts for deterministic expiry tests.
    pub fn with_timeouts(self, idle: Duration, max_lifetime: Duration) -> Self {
        self.idle_timeout_ms
            .store(idle.as_millis().max(1) as u64, Ordering::SeqCst);
        self.max_lifetime_ms
            .store(max_lifetime.as_millis().max(1) as u64, Ordering::SeqCst);
        self
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_millis(self.idle_timeout_ms.load(Ordering::SeqCst))
    }

    pub fn max_lifetime(&self) -> Duration {
        Duration::from_millis(self.max_lifetime_ms.load(Ordering::SeqCst))
    }

    pub fn set_idle_timeout_secs(&self, secs: u64) -> u64 {
        let clamped = secs.clamp(30, 86_400);
        let idle_ms = clamped.saturating_mul(1000);
        self.idle_timeout_ms.store(idle_ms, Ordering::SeqCst);
        let min_max_ms = idle_ms.max(28_800_000);
        let cur_max = self.max_lifetime_ms.load(Ordering::SeqCst);
        if cur_max < min_max_ms {
            self.max_lifetime_ms.store(min_max_ms, Ordering::SeqCst);
        }
        clamped
    }

    pub fn csrf_token(&self) -> &str {
        &self.csrf_token
    }

    pub fn is_loopback_bind(&self) -> bool {
        self.is_loopback_bind
    }

    pub fn is_wildcard_bind(&self) -> bool {
        self.is_wildcard_bind
    }

    pub fn idle_timeout_secs(&self) -> u64 {
        self.idle_timeout().as_secs()
    }

    pub fn max_lifetime_secs(&self) -> u64 {
        self.max_lifetime().as_secs()
    }

    pub fn password_protection_enabled(&self) -> bool {
        self.password_protection_enabled.load(Ordering::SeqCst)
    }

    pub fn set_password_protection_enabled(&self, enabled: bool) -> bool {
        self.password_protection_enabled
            .store(enabled, Ordering::SeqCst);
        enabled
    }

    /// Password protection is always enforced on non-loopback binds regardless of stored toggle.
    pub fn effective_password_protection(&self) -> bool {
        !self.is_loopback_bind || self.password_protection_enabled()
    }

    pub fn lock_on_refresh(&self) -> bool {
        self.lock_on_refresh.load(Ordering::SeqCst)
    }

    pub fn set_lock_on_refresh(&self, enabled: bool) -> bool {
        self.lock_on_refresh.store(enabled, Ordering::SeqCst);
        enabled
    }

    pub fn auto_lock_enabled(&self) -> bool {
        self.auto_lock_enabled.load(Ordering::SeqCst)
    }

    pub fn effective_auto_lock(&self) -> bool {
        self.effective_password_protection() && self.auto_lock_enabled()
    }

    fn current_session_epoch(&self) -> Option<u64> {
        match self.admin_auth.state() {
            AdminAuthState::Ready { auth_epoch } => Some(auth_epoch),
            AdminAuthState::Uninitialized if !self.effective_password_protection() => Some(0),
            AdminAuthState::Uninitialized | AdminAuthState::Corrupted(_) => None,
        }
    }

    pub fn set_auto_lock_enabled(&self, enabled: bool) -> bool {
        let prev = self.auto_lock_enabled.swap(enabled, Ordering::SeqCst);
        if !prev && enabled {
            // Reset sleep-skew baseline and refresh active session activity timestamps so re-enabling
            // auto-lock never causes an instant surprise logout.
            let mut store = self.sessions.lock_unpoisoned();
            let now_mono = Instant::now();
            store.last_monotonic = now_mono;
            store.last_wall = Utc::now();
            for s in store.sessions.values_mut() {
                s.last_user_activity = now_mono;
            }
        }
        enabled
    }

    pub fn verify_csrf(&self, headers: &HeaderMap) -> bool {
        let provided = headers
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        constant_time_eq(provided.as_bytes(), self.csrf_token.as_bytes())
    }

    /// Computes an HMAC-SHA256 challenge-response proof so the native desktop shell can
    /// verify that a loopback port actually belongs to our own MarkBackup daemon before
    /// attaching its privileged WebView to it.
    pub fn desktop_handshake_proof(&self, nonce_hex: &str) -> Option<String> {
        let trimmed = nonce_hex.trim();
        if trimmed.len() < 32
            || trimmed.len() > 128
            || !trimmed.chars().all(|c| c.is_ascii_hexdigit())
        {
            return None;
        }
        Some(compute_desktop_handshake_mac(
            &self.desktop_handshake_key[..],
            trimmed,
        ))
    }

    /// Writes the private (`0600`) desktop handshake descriptor for this daemon instance and
    /// returns an RAII guard that removes it on shutdown (only if it still matches this PID).
    pub fn publish_desktop_handshake(
        &self,
        data_dir: &std::path::Path,
        bind: &str,
    ) -> Option<DesktopHandshakeGuard> {
        let path = data_dir.join(DESKTOP_HANDSHAKE_FILENAME);
        let pid = std::process::id();
        let payload = DesktopHandshakeFile {
            pid,
            bind: bind.to_string(),
            key_hex: hex::encode(*self.desktop_handshake_key),
        };
        let bytes = serde_json::to_vec(&payload).ok()?;
        if crate::platform::write_private_atomic(&path, &bytes).is_err() {
            return None;
        }
        Some(DesktopHandshakeGuard { path, pid })
    }

    /// Issues a short-lived, single-use cryptographic challenge bound to exact (purpose, origin, page_id).
    pub fn issue_challenge(
        &self,
        purpose: &str,
        origin: &str,
        page_id: &str,
    ) -> (String, String, u64) {
        let mut id_raw = [0u8; 16];
        let mut chal_raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut id_raw);
        rand::rngs::OsRng.fill_bytes(&mut chal_raw);
        let challenge_id = hex::encode(id_raw);
        let challenge_b64 = B64URL.encode(chal_raw);

        let mut map = self.challenges.lock_unpoisoned();
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        // Evict only the single oldest/soonest-expiring entry instead of clearing all legitimate logins.
        if map.len() >= 256 {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(
            challenge_id.clone(),
            IssuedChallenge {
                purpose: purpose.to_string(),
                origin: origin.to_string(),
                page_id: page_id.to_string(),
                challenge_b64: challenge_b64.clone(),
                expires_at: now + Duration::from_secs(CHALLENGE_TTL_SECS),
            },
        );
        (challenge_id, challenge_b64, CHALLENGE_TTL_SECS)
    }

    /// Atomically consumes a single-use challenge, rejecting replay, expiry, or origin/page mismatch.
    pub fn consume_challenge(
        &self,
        challenge_id: &str,
        expected_purpose: &str,
        expected_origin: &str,
        expected_page_id: &str,
    ) -> std::result::Result<String, &'static str> {
        let mut map = self.challenges.lock_unpoisoned();
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        let Some(ch) = map.remove(challenge_id.trim()) else {
            return Err("登录挑战无效、已使用或已过期，请重试");
        };
        if ch.expires_at <= now {
            return Err("登录挑战已过期，请重试");
        }
        if ch.purpose != expected_purpose
            || ch.origin != expected_origin
            || ch.page_id != expected_page_id
        {
            return Err("登录挑战与当前页面或来源不匹配，已拒绝复用");
        }
        Ok(ch.challenge_b64)
    }

    pub fn lock_generation(&self) -> u64 {
        self.sessions.lock_unpoisoned().lock_generation
    }

    /// Issues a session only if no lock or credential change occurred during verification.
    pub fn create_session(
        &self,
        page_id: &str,
        origin: &str,
        auth_method: &str,
        auth_epoch: u64,
        lock_generation: u64,
    ) -> std::result::Result<(String, String, String), &'static str> {
        let (raw_token, token_hash) = random_token_and_hash();
        let session_id = uuid::Uuid::new_v4().to_string();
        let now = Instant::now();
        let abs_expires = Utc::now() + ChronoDuration::seconds(self.max_lifetime_secs() as i64);

        let auto_lock = self.effective_auto_lock();
        let mut store = self.sessions.lock_unpoisoned();
        let epoch_ok = self.current_session_epoch() == Some(auth_epoch);
        if store.check_sleep_skew(auto_lock)
            || store.lock_generation != lock_generation
            || !epoch_ok
        {
            return Err("验证期间管理台已锁定或身份已变更，请重新登录");
        }
        store.prune_expired(
            auth_epoch,
            self.idle_timeout(),
            self.max_lifetime(),
            auto_lock,
        );
        store.sessions.insert(
            token_hash,
            StoredSession {
                session_id: session_id.clone(),
                page_id: page_id.to_string(),
                origin: origin.to_string(),
                auth_method: auth_method.to_string(),
                auth_epoch,
                step_up_proof_hash: None,
                created_at: now,
                last_user_activity: now,
                cancel_token: CancellationToken::new(),
            },
        );
        Ok((raw_token, session_id, abs_expires.to_rfc3339()))
    }

    /// Validates a per-page session token, checking sleep skew, epoch, page_id, origin,
    /// idle timeout (NOT extended by background polls/SSE), and absolute lifetime.
    pub fn validate_session(
        &self,
        raw_token: &str,
        page_id: &str,
        origin: &str,
        is_background: bool,
    ) -> std::result::Result<AuthenticatedSession, &'static str> {
        let Some(auth_epoch) = self.current_session_epoch() else {
            self.revoke_all_sessions();
            return Err("管理员认证资料未就绪或已损坏，控制台已锁定");
        };

        let token_hash = sha256_bytes(raw_token.as_bytes());
        let auto_lock = self.effective_auto_lock();
        let mut store = self.sessions.lock_unpoisoned();
        if store.check_sleep_skew(auto_lock) {
            return Err("检测到设备休眠或时钟跳变，会话已自动锁定，请重新验证");
        }
        store.prune_expired(
            auth_epoch,
            self.idle_timeout(),
            self.max_lifetime(),
            auto_lock,
        );

        let Some(sess) = store.sessions.get_mut(&token_hash) else {
            return Err("会话无效、已过期或已锁定，请重新验证");
        };
        if sess.page_id != page_id {
            return Err("会话与当前页面不匹配，新标签或刷新后需重新验证");
        }
        if sess.origin != origin {
            return Err("会话与当前来源不匹配，请重新验证");
        }
        if !is_background {
            sess.last_user_activity = Instant::now();
        }
        Ok(AuthenticatedSession {
            session_id: sess.session_id.clone(),
            page_id: sess.page_id.clone(),
            origin: sess.origin.clone(),
            auth_method: sess.auth_method.clone(),
            token_hash,
            cancel_token: sess.cancel_token.clone(),
        })
    }

    /// Refreshes `last_user_activity` for an active session receiving direct interactive input
    /// over a long-lived WebSocket (e.g. Web RDP mouse/keyboard frames). Never called by background polls.
    pub fn touch_session_activity(&self, session_id: &str) {
        let mut store = self.sessions.lock_unpoisoned();
        let now = Instant::now();
        for sess in store.sessions.values_mut() {
            if sess.session_id == session_id && !sess.cancel_token.is_cancelled() {
                sess.last_user_activity = now;
                break;
            }
        }
    }

    pub fn revoke_session_by_hash(&self, token_hash: &[u8; 32]) -> bool {
        let mut store = self.sessions.lock_unpoisoned();
        if let Some(sess) = store.sessions.remove(token_hash) {
            sess.cancel_token.cancel();
            let mut su = self.step_ups.lock_unpoisoned();
            su.retain(|_, v| v.session_id != sess.session_id);
            true
        } else {
            false
        }
    }

    pub fn revoke_all_sessions(&self) {
        self.revoke_all_sessions_with_reason("session_revoked");
    }

    pub fn revoke_all_sessions_with_reason(&self, reason: &str) {
        self.lock_all(reason);
    }

    /// Handles a native OS lock-screen, sleep, wake, screensaver, or fast-user-switch event:
    /// when `auto_lock_enabled` is true (default), immediately revokes ALL active Web sessions.
    /// Monitor-only display dimming (`DisplaySleep`) does not revoke sessions because macOS fires
    /// `ScreenLocked` / `SystemWillSleep` separately whenever actual screen lock or sleep occurs.
    /// Does NOT interrupt background scheduled backup jobs.
    pub fn should_enforce_system_lock(&self, event: SystemLockEvent) -> bool {
        !matches!(event, SystemLockEvent::DisplaySleep) && self.effective_auto_lock()
    }

    pub fn handle_system_lock_event(&self, event: SystemLockEvent) -> usize {
        if matches!(event, SystemLockEvent::DisplaySleep) {
            return 0;
        }
        if !self.effective_auto_lock() {
            let mut store = self.sessions.lock_unpoisoned();
            let _ = store.check_sleep_skew(false);
            return 0;
        }
        self.lock_all(event.as_str())
    }

    fn lock_all(&self, reason: &str) -> usize {
        let mut store = self.sessions.lock_unpoisoned();
        *self.last_lock_reason.lock_unpoisoned() = reason.to_string();
        let revoked = store.lock_all();
        self.challenges.lock_unpoisoned().clear();
        self.step_ups.lock_unpoisoned().clear();
        revoked
    }

    fn sweep_stale_and_epoch_internal(&self) -> (bool, Vec<String>, usize) {
        let auto_lock = self.effective_auto_lock();
        match self.current_session_epoch() {
            Some(auth_epoch) => {
                let mut store = self.sessions.lock_unpoisoned();
                let before = store.sessions.len();
                if store.check_sleep_skew(auto_lock) {
                    *self.last_lock_reason.lock_unpoisoned() = "system_sleep".to_string();
                    self.challenges.lock_unpoisoned().clear();
                    self.step_ups.lock_unpoisoned().clear();
                    return (true, Vec::new(), before);
                }
                let epoch_mismatch = store.sessions.values().any(|s| s.auth_epoch != auth_epoch);
                let idle_ttl = self.idle_timeout();
                let max_ttl = self.max_lifetime();
                let idle_or_max_expired = auto_lock && {
                    let now = Instant::now();
                    store.sessions.values().any(|s| {
                        now.duration_since(s.created_at) > max_ttl
                            || now.duration_since(s.last_user_activity) > idle_ttl
                    })
                };
                if epoch_mismatch {
                    *self.last_lock_reason.lock_unpoisoned() = "password_changed".to_string();
                    self.challenges.lock_unpoisoned().clear();
                    self.step_ups.lock_unpoisoned().clear();
                } else if idle_or_max_expired {
                    *self.last_lock_reason.lock_unpoisoned() = "idle".to_string();
                }
                let removed = store.prune_expired(
                    auth_epoch,
                    self.idle_timeout(),
                    self.max_lifetime(),
                    auto_lock,
                );
                let count = removed.len();
                (epoch_mismatch, removed, count)
            }
            None => {
                let before = self.sessions.lock_unpoisoned().sessions.len();
                if before > 0 {
                    self.revoke_all_sessions_with_reason("auth_unavailable");
                }
                (before > 0, Vec::new(), before)
            }
        }
    }

    /// Periodic watchdog check (for out-of-process CLI password reset / epoch change, auth file
    /// corruption, idle/absolute expiry, and monotonic-vs-wall sleep skew).
    /// Returns `(revoked_all, revoked_session_ids)` so callers can tear down session-bound RDP resources.
    pub fn sweep_stale_and_epoch_sessions(&self) -> (bool, Vec<String>) {
        let (all, ids, _) = self.sweep_stale_and_epoch_internal();
        (all, ids)
    }

    pub fn sweep_stale_and_epoch(&self) -> usize {
        self.sweep_stale_and_epoch_internal().2
    }

    /// Recheck a session after an asynchronous operation without refreshing its idle clock.
    pub(crate) fn session_still_active(&self, sess: &AuthenticatedSession) -> bool {
        let Some(auth_epoch) = self.current_session_epoch() else {
            return false;
        };
        let auto_lock = self.effective_auto_lock();
        let mut store = self.sessions.lock_unpoisoned();
        store.check_sleep_skew(auto_lock);
        store.prune_expired(
            auth_epoch,
            self.idle_timeout(),
            self.max_lifetime(),
            auto_lock,
        );
        store
            .sessions
            .get(&sess.token_hash)
            .is_some_and(|s| s.session_id == sess.session_id && !s.cancel_token.is_cancelled())
    }

    pub fn active_session_count(&self) -> usize {
        let Some(auth_epoch) = self.current_session_epoch() else {
            return 0;
        };
        let auto_lock = self.effective_auto_lock();
        let mut store = self.sessions.lock_unpoisoned();
        store.check_sleep_skew(auto_lock);
        store.prune_expired(
            auth_epoch,
            self.idle_timeout(),
            self.max_lifetime(),
            auto_lock,
        );
        store.sessions.len()
    }

    /// Computes a server-protected HMAC-SHA256 digest bound to the server's in-memory CSPRNG key,
    /// session, action, target, and exact mutation parameters (safe to include secret values without
    /// exposing raw secrets or offline-crackable hashes to clients).
    pub fn compute_protected_digest(
        &self,
        session_id: &str,
        action: &str,
        target: &str,
        parts: &[&str],
    ) -> String {
        use hmac::{Hmac, Mac};
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(self.digest_hmac_key.as_ref())
            .expect("32-byte HMAC key is valid");
        for field in [session_id, action, target] {
            mac.update((field.len() as u64).to_be_bytes().as_slice());
            mac.update(field.as_bytes());
        }
        mac.update((parts.len() as u64).to_be_bytes().as_slice());
        for p in parts {
            mac.update((p.len() as u64).to_be_bytes().as_slice());
            mac.update(p.as_bytes());
        }
        hex::encode(mac.finalize().into_bytes())
    }

    /// Re-verifies that the requesting session is still active, uncancelled, on the verified `auth_epoch`,
    /// and in the exact `lock_generation` before issuing a single-use step-up token.
    pub fn issue_step_up_verified(
        &self,
        sess: &AuthenticatedSession,
        verified_epoch: u64,
        expected_generation: u64,
        action: &str,
        target: &str,
        change_digest: Option<String>,
    ) -> std::result::Result<(String, u64), &'static str> {
        // A follow-up grant (e.g. host trust + save) never creates or rotates a page proof.
        self.issue_step_up(
            sess,
            StepUpVerification::VerifiedEpoch {
                epoch: verified_epoch,
                remember_session: false,
            },
            expected_generation,
            action,
            target,
            change_digest,
        )
        .map(|grant| (grant.token, grant.expires_in_secs))
        .map_err(|e| e.message())
    }

    pub(super) fn issue_step_up(
        &self,
        sess: &AuthenticatedSession,
        verification: StepUpVerification<'_>,
        expected_generation: u64,
        action: &str,
        target: &str,
        change_digest: Option<String>,
    ) -> Result<StepUpGrant, StepUpError> {
        use StepUpError::SessionInvalidated;
        if sess.cancel_token.is_cancelled() {
            return Err(SessionInvalidated(
                "二次验证期间当前会话已锁定或退出，请重新登录",
            ));
        }
        let Some(auth_epoch) = self.current_session_epoch() else {
            self.revoke_all_sessions();
            return Err(SessionInvalidated(
                "管理员认证资料未就绪或已变更，管理台已锁定",
            ));
        };
        if matches!(&verification, StepUpVerification::VerifiedEpoch { epoch, .. } if *epoch != auth_epoch)
        {
            return Err(SessionInvalidated(
                "二次验证期间管理密码或认证世代已变更，请重新登录",
            ));
        }
        // Keep the session lock through issuance, in the same lock order as
        // lock_all/revoke_session_by_hash, so revocation cannot race insertion.
        let auto_lock = self.effective_auto_lock();
        let mut store = self.sessions.lock_unpoisoned();
        if store.check_sleep_skew(auto_lock) || store.lock_generation != expected_generation {
            return Err(SessionInvalidated(
                "二次验证期间管理台已触发锁定，请重新登录后再试",
            ));
        }
        store.prune_expired(
            auth_epoch,
            self.idle_timeout(),
            self.max_lifetime(),
            auto_lock,
        );
        let Some(active) = store.sessions.get_mut(&sess.token_hash) else {
            return Err(SessionInvalidated(
                "当前会话已失效或超时锁定，拒绝签发二次验证授权",
            ));
        };
        if active.session_id != sess.session_id
            || active.page_id != sess.page_id
            || active.origin != sess.origin
            || active.auth_epoch != auth_epoch
            || active.cancel_token.is_cancelled()
        {
            return Err(SessionInvalidated(
                "当前页面会话状态已变化，拒绝签发二次验证授权",
            ));
        }

        // Check/rotate the proof under the session lock. Only the separate one-time
        // token enters the action-bound map consumed by protected endpoints.
        let session_proof = match verification {
            StepUpVerification::VerifiedEpoch {
                remember_session, ..
            } => remember_session.then(|| {
                let (proof, hash) = random_token_and_hash();
                active.step_up_proof_hash = Some(hash);
                proof
            }),
            StepUpVerification::Session(proof) => {
                if proof.len() != 64
                    || !active.step_up_proof_hash.as_ref().is_some_and(|expected| {
                        constant_time_eq(expected, &sha256_bytes(proof.as_bytes()))
                    })
                {
                    return Err(StepUpError::InvalidProof);
                }
                None
            }
        };
        let (token, hash) = random_token_and_hash();

        let mut map = self.step_ups.lock_unpoisoned();
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        map.insert(
            hash,
            IssuedStepUp {
                session_id: sess.session_id.clone(),
                auth_epoch,
                lock_generation: expected_generation,
                action: action.to_string(),
                target: target.to_string(),
                change_digest: change_digest.and_then(|s| {
                    let t = s.trim().to_string();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t)
                    }
                }),
                expires_at: now + Duration::from_secs(STEP_UP_TTL_SECS),
            },
        );
        Ok(StepUpGrant {
            token,
            expires_in_secs: STEP_UP_TTL_SECS,
            session_proof,
        })
    }

    /// Atomically consumes a single-use step-up token, verifying exact `(session_id, action, target)`.
    pub fn consume_step_up(
        &self,
        session_id: &str,
        headers: &HeaderMap,
        expected_action: &str,
        expected_target: &str,
    ) -> std::result::Result<(), &'static str> {
        self.consume_step_up_bound(session_id, headers, expected_action, expected_target, None)
    }

    /// Atomically consumes a single-use step-up token, verifying exact `(session_id, action, target, change_digest)`
    /// as well as current `auth_epoch`, `lock_generation`, and active session liveness.
    pub fn consume_step_up_bound(
        &self,
        session_id: &str,
        headers: &HeaderMap,
        expected_action: &str,
        expected_target: &str,
        expected_digest: Option<&str>,
    ) -> std::result::Result<(), &'static str> {
        self.consume_step_up_context(
            session_id,
            headers,
            expected_action,
            expected_target,
            expected_digest,
        )
        .map(|_| ())
    }

    /// Return the original verification epoch and lock generation, never a fresh
    /// snapshot taken after an asynchronous operation such as an SSH key probe.
    pub(super) fn consume_step_up_context(
        &self,
        session_id: &str,
        headers: &HeaderMap,
        expected_action: &str,
        expected_target: &str,
        expected_digest: Option<&str>,
    ) -> std::result::Result<(u64, u64), &'static str> {
        let bypass_step_up =
            !self.effective_password_protection() && expected_action != "ops.exec.rm_wildcard";
        let raw = headers
            .get(STEP_UP_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        if !bypass_step_up && raw.is_empty() {
            return Err("该高风险操作需要二次身份验证");
        }
        let Some(auth_epoch) = self.current_session_epoch() else {
            self.revoke_all_sessions();
            return Err("管理员认证资料不可用，管理台已锁定");
        };
        let auto_lock = self.effective_auto_lock();
        let mut store = self.sessions.lock_unpoisoned();
        let (current_gen, session_alive) = {
            if store.check_sleep_skew(auto_lock) {
                return Err("检测到设备休眠，会话已自动锁定，请重新验证");
            }
            store.prune_expired(
                auth_epoch,
                self.idle_timeout(),
                self.max_lifetime(),
                auto_lock,
            );
            let alive = store.sessions.values().any(|s| {
                s.session_id == session_id
                    && s.auth_epoch == auth_epoch
                    && !s.cancel_token.is_cancelled()
            });
            (store.lock_generation, alive)
        };
        if !session_alive {
            return Err("当前会话已失效或锁定，临时授权已作废");
        }
        if bypass_step_up {
            return Ok((auth_epoch, current_gen));
        }

        let hash = sha256_bytes(raw.as_bytes());
        let mut map = self.step_ups.lock_unpoisoned();
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        let Some(item) = map.remove(&hash) else {
            return Err("二次验证凭据无效、已使用或已过期，请重新验证");
        };
        if item.expires_at <= now {
            return Err("二次验证凭据已过期，请重新验证");
        }
        if item.auth_epoch != auth_epoch || item.lock_generation != current_gen {
            return Err("认证状态或锁定世代已变更，临时授权已失效");
        }
        if item.session_id != session_id
            || item.action != expected_action
            || item.target != expected_target
        {
            return Err("二次验证凭据与当前目标或动作不匹配，已拒绝复用");
        }
        if let Some(exp) = expected_digest {
            let Some(ref actual) = item.change_digest else {
                return Err("本次高风险操作要求绑定具体变更内容，请重新核对并确认");
            };
            if !constant_time_eq(actual.as_bytes(), exp.as_bytes()) {
                return Err("配置或变更内容已变化，本次二次验证已过期，请重新核对并确认");
            }
        }
        Ok((item.auth_epoch, item.lock_generation))
    }

    /// Checks whether the request originates directly from a loopback peer with no proxy headers
    /// and a loopback Host header. Unlike `is_direct_local_request`, also succeeds when the server
    /// binds on wildcard (`0.0.0.0` / `::`) so the native desktop shell can complete its local
    /// anti-hijack handshake even when remote management is enabled.
    pub fn is_direct_loopback_peer(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> bool {
        if !(self.is_loopback_bind || self.is_wildcard_bind)
            || !peer.is_some_and(|addr| addr.ip().is_loopback())
        {
            return false;
        }
        for hdr in [
            "x-forwarded-for",
            "forwarded",
            "x-real-ip",
            "cf-connecting-ip",
            "via",
        ] {
            if headers.contains_key(hdr) {
                return false;
            }
        }
        let Some(host_val) = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        let Some((host_only, _)) = parse_validated_host_header(host_val) else {
            return false;
        };
        is_loopback_host(&host_only)
    }

    /// Checks whether the request originates directly from the local machine (no proxy headers,
    /// loopback bind + loopback Host/Origin + verified loopback peer address).
    pub fn is_direct_local_request(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> bool {
        if !self.is_loopback_bind || !self.is_direct_loopback_peer(headers, peer) {
            return false;
        }
        if let Some(origin_val) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let Ok((scheme, host, _)) = validate_exact_origin(origin_val) else {
                return false;
            };
            if scheme != "http" || !is_loopback_host(&host) {
                return false;
            }
        }
        true
    }

    /// Derives and validates the exact canonical origin `(scheme://host:port)` for a request.
    pub fn resolve_and_validate_origin(
        &self,
        headers: &HeaderMap,
    ) -> std::result::Result<String, &'static str> {
        let host_raw = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("missing or invalid Host header")?;
        let default_scheme = if !self.is_loopback_bind && self.behind_trusted_https_proxy {
            "https"
        } else {
            "http"
        };
        let host_origin = validate_exact_origin(&format!("{default_scheme}://{host_raw}"))
            .map_err(|_| "invalid Host header")?;

        if let Some(origin_raw) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let parsed = validate_exact_origin(origin_raw).map_err(|_| "invalid Origin header")?;
            let exact_match_host = parsed == host_origin;
            let exact_match_trusted = self.trusted_origins.contains(&parsed);
            if !exact_match_host && !exact_match_trusted {
                return Err("cross-origin API request blocked (scheme/host/port mismatch)");
            }
            return Ok(format!("{}://{}:{}", parsed.0, parsed.1, parsed.2));
        }

        Ok(format!(
            "{}://{}:{}",
            host_origin.0, host_origin.1, host_origin.2
        ))
    }
}

pub use crate::common::crypto::constant_time_eq;
use crate::common::crypto::sha256_bytes;

pub const DESKTOP_HANDSHAKE_FILENAME: &str = "desktop-handshake.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct DesktopHandshakeFile {
    pid: u32,
    bind: String,
    key_hex: String,
}

pub struct DesktopHandshakeGuard {
    path: std::path::PathBuf,
    pid: u32,
}

impl Drop for DesktopHandshakeGuard {
    fn drop(&mut self) {
        if let Ok(raw) = std::fs::read(&self.path) {
            if let Ok(parsed) = serde_json::from_slice::<DesktopHandshakeFile>(&raw) {
                if parsed.pid == self.pid {
                    let _ = std::fs::remove_file(&self.path);
                }
            }
        }
    }
}

fn compute_desktop_handshake_mac(key: &[u8], nonce_hex: &str) -> String {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(b"mavltbackup-desktop-handshake-v1:");
    mac.update(nonce_hex.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Performs an authenticated challenge-response check against a listening loopback address
/// using the private (`0600`) handshake file in `data_dir`. Prevents a rogue local process
/// squatting on `127.0.0.1:18790` from hijacking the native desktop shell window.
pub fn verify_desktop_handshake(
    addr: SocketAddr,
    data_dir: &std::path::Path,
) -> std::result::Result<u32, String> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    if !addr.ip().is_loopback() {
        return Err("refusing desktop handshake against non-loopback address".into());
    }
    let path = data_dir.join(DESKTOP_HANDSHAKE_FILENAME);
    let raw = std::fs::read(&path).map_err(|_| {
        "未找到有效的 MarkBackup 本地握手凭证（目标端口可能已被其他程序占用）".to_string()
    })?;
    let file: DesktopHandshakeFile = serde_json::from_slice(&raw)
        .map_err(|_| "本地握手凭证格式无效（拒绝连接未知进程）".to_string())?;
    let key_bytes = hex::decode(file.key_hex.trim())
        .ok()
        .filter(|b| b.len() == 32)
        .ok_or_else(|| "本地握手密钥无效（拒绝连接未知进程）".to_string())?;

    let mut nonce_raw = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce_raw);
    let nonce_hex = hex::encode(nonce_raw);
    let expected_proof = compute_desktop_handshake_mac(&key_bytes, &nonce_hex);

    let host_hdr = match addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    };
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))
        .map_err(|e| format!("无法连接本地端口 {host_hdr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

    let req = format!(
        "GET /api/desktop/handshake?nonce={nonce_hex} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("发送本地握手请求失败: {e}"))?;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remain = 8192usize.saturating_sub(buf.len());
                buf.extend_from_slice(&chunk[..n.min(remain)]);
                if buf.len() >= 8192 {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "目标端口未返回有效的 MarkBackup HTTP 握手响应".to_string())?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err("目标端口拒绝了 MarkBackup 握手验证（可能已被其他程序占用）".to_string());
    }
    let parsed: serde_json::Value =
        serde_json::from_str(body.trim()).map_err(|_| "目标端口握手响应 JSON 无效".to_string())?;
    let app = parsed.get("app").and_then(|v| v.as_str()).unwrap_or("");
    let pid = parsed
        .get("pid")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let proof = parsed.get("proof").and_then(|v| v.as_str()).unwrap_or("");
    if app != "mavltbackup"
        || pid == 0
        || pid != file.pid
        || !constant_time_eq(proof.as_bytes(), expected_proof.as_bytes())
    {
        return Err(
            "本地端口握手签名校验失败（目标端口可能已被伪造或其他进程占用），已拒绝连接".into(),
        );
    }
    Ok(pid)
}

fn random_token_and_hash() -> (String, [u8; 32]) {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let token = hex::encode(raw);
    let hash = crate::common::crypto::sha256_bytes(token.as_bytes());
    (token, hash)
}

/// Strictly parses an HTTP `Host` header, returning `(lowercase_host, optional_port)`.
/// Rejects whitespace, control chars, semicolons, invalid ports, and any trailing garbage
/// after an IPv6 bracketed literal.
pub(super) fn parse_validated_host_header(host_hdr: &str) -> Option<(String, Option<u16>)> {
    let trimmed = host_hdr.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b';' | b',' | b'/' | b'\\' | b'@' | b'?' | b'#' | b'"' | b'\''
                )
        })
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        if inner.is_empty() || inner.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else {
            let p_str = after.strip_prefix(':')?;
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(p_str.parse::<u16>().ok()?)
        };
        return Some((format!("[{inner}]"), port));
    }
    if lower.contains('[') || lower.contains(']') {
        return None;
    }
    match lower.rsplit_once(':') {
        Some((h, port_str)) => {
            if h.is_empty()
                || h.contains(':')
                || port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            Some((h.to_string(), Some(port)))
        }
        None => Some((lower, None)),
    }
}

pub(super) fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn local_test_origin() -> String {
        format!("{}://{}", "http", "127.0.0.1:18080")
    }

    fn make_test_security(
        dir: &std::path::Path,
        idle: Duration,
    ) -> (WebSecurity, AdminAuthStore, u64) {
        let store = AdminAuthStore::in_data_dir(dir);
        let init = store.init_password_local("AdminSecret#2026").unwrap();
        let web_cfg = WebConfig::default();
        let sec = WebSecurity::from_config(&web_cfg, store.clone())
            .with_timeouts(idle, Duration::from_secs(3600));
        (sec, store, init.auth_epoch)
    }

    #[test]
    fn test_direct_local_guard_blocks_proxy_and_remote_peers() {
        let dir = TempDir::new().unwrap();
        let (sec, _, _) = make_test_security(dir.path(), Duration::from_secs(60));
        let origin = local_test_origin();
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("127.0.0.1:18080"));
        h.insert(header::ORIGIN, HeaderValue::from_str(&origin).unwrap());

        let local_peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let remote_peer: SocketAddr = "192.168.1.50:54321".parse().unwrap();

        assert!(sec.is_direct_local_request(&h, Some(local_peer)));
        assert!(!sec.is_direct_local_request(&h, Some(remote_peer)));
        assert!(!sec.is_direct_local_request(&h, None));

        for proxy_hdr in ["x-forwarded-for", "forwarded", "x-real-ip", "via"] {
            let mut proxied = h.clone();
            proxied.insert(
                HeaderName::from_static(proxy_hdr),
                HeaderValue::from_static("203.0.113.9"),
            );
            assert!(
                !sec.is_direct_local_request(&proxied, Some(local_peer)),
                "proxy header {proxy_hdr} must prevent direct-local classification"
            );
        }

        // Missing Host header fails closed on both direct-local check and origin resolution
        let empty_headers = HeaderMap::new();
        assert!(!sec.is_direct_local_request(&empty_headers, Some(local_peer)));
        assert!(sec.resolve_and_validate_origin(&empty_headers).is_err());
    }

    #[test]
    fn test_b6_and_b8_protected_digest_and_step_up_session_epoch_lock_reverification() {
        let dir = TempDir::new().unwrap();
        let (sec, store, epoch1) = make_test_security(dir.path(), Duration::from_secs(60));
        let (sec_other, _, _) =
            make_test_security(&dir.path().join("other"), Duration::from_secs(60));
        let origin = local_test_origin();

        // Protected digest uses per-server CSPRNG HMAC key and binds exact secret value + backend
        let d_vault = sec.compute_protected_digest(
            "sess-1",
            "secret.set",
            "db-pass",
            &["backup", "10.0.0.1:22", "1", "SuperSecretValue!1"],
        );
        let d_keyring = sec.compute_protected_digest(
            "sess-1",
            "secret.set",
            "db-pass",
            &["backup", "10.0.0.1:22", "0", "SuperSecretValue!1"],
        );
        let d_val2 = sec.compute_protected_digest(
            "sess-1",
            "secret.set",
            "db-pass",
            &["backup", "10.0.0.1:22", "1", "SuperSecretValue!2"],
        );
        let d_other_srv = sec_other.compute_protected_digest(
            "sess-1",
            "secret.set",
            "db-pass",
            &["backup", "10.0.0.1:22", "1", "SuperSecretValue!1"],
        );
        assert_ne!(d_vault, d_keyring, "storage backend must be bound");
        assert_ne!(d_vault, d_val2, "secret value must be bound");
        assert_ne!(
            d_vault, d_other_srv,
            "digest must depend on server HMAC key"
        );
        assert!(!d_vault.contains("SuperSecretValue"));

        // Create active session
        let gen0 = sec.lock_generation();
        let (raw_tok, _, _) = sec
            .create_session("page-1", &origin, "password", epoch1, gen0)
            .unwrap();
        let sess = sec
            .validate_session(&raw_tok, "page-1", &origin, false)
            .unwrap();

        let digest_ok = sec.compute_protected_digest(
            &sess.session_id,
            "security.settings",
            "global",
            &["root=1", "del=0", "exec=0", "priv=0"],
        );
        let digest_tampered = sec.compute_protected_digest(
            &sess.session_id,
            "security.settings",
            "global",
            &["root=1", "del=1", "exec=0", "priv=0"],
        );

        let (su_tok, _) = sec
            .issue_step_up_verified(
                &sess,
                epoch1,
                gen0,
                "security.settings",
                "global",
                Some(digest_ok.clone()),
            )
            .unwrap();
        let mut h = HeaderMap::new();
        h.insert(STEP_UP_HEADER, HeaderValue::from_str(&su_tok).unwrap());

        // Submitting tampered flag combination fails AND consumes/invalidates the token
        assert!(sec
            .consume_step_up_bound(
                &sess.session_id,
                &h,
                "security.settings",
                "global",
                Some(&digest_tampered),
            )
            .is_err());
        assert!(sec
            .consume_step_up_bound(
                &sess.session_id,
                &h,
                "security.settings",
                "global",
                Some(&digest_ok),
            )
            .is_err());

        // Valid single-use consumption succeeds once, replay fails
        let (su_tok2, _) = sec
            .issue_step_up_verified(
                &sess,
                epoch1,
                gen0,
                "security.settings",
                "global",
                Some(digest_ok.clone()),
            )
            .unwrap();
        let mut h2 = HeaderMap::new();
        h2.insert(STEP_UP_HEADER, HeaderValue::from_str(&su_tok2).unwrap());
        assert!(sec
            .consume_step_up_bound(
                &sess.session_id,
                &h2,
                "security.settings",
                "global",
                Some(&digest_ok),
            )
            .is_ok());
        assert!(sec
            .consume_step_up_bound(
                &sess.session_id,
                &h2,
                "security.settings",
                "global",
                Some(&digest_ok),
            )
            .is_err());

        // If lock_all or auth_epoch change occurs while step-up is pending or after issuance, reject!
        let (su_tok3, _) = sec
            .issue_step_up_verified(
                &sess,
                epoch1,
                gen0,
                "security.settings",
                "global",
                Some(digest_ok.clone()),
            )
            .unwrap();
        let mut h3 = HeaderMap::new();
        h3.insert(STEP_UP_HEADER, HeaderValue::from_str(&su_tok3).unwrap());
        sec.revoke_all_sessions();
        assert!(sec
            .issue_step_up_verified(
                &sess,
                epoch1,
                gen0,
                "security.settings",
                "global",
                Some(digest_ok.clone()),
            )
            .is_err());
        assert!(sec
            .consume_step_up_bound(
                &sess.session_id,
                &h3,
                "security.settings",
                "global",
                Some(&digest_ok),
            )
            .is_err());

        // New session invalidated by auth_epoch bump
        let gen1 = sec.lock_generation();
        let (raw_tok2, _, _) = sec
            .create_session("page-2", &origin, "password", epoch1, gen1)
            .unwrap();
        let sess2 = sec
            .validate_session(&raw_tok2, "page-2", &origin, false)
            .unwrap();
        let (su_tok4, _) = sec
            .issue_step_up_verified(&sess2, epoch1, gen1, "secret.delete", "k1", None)
            .unwrap();
        let mut h4 = HeaderMap::new();
        h4.insert(STEP_UP_HEADER, HeaderValue::from_str(&su_tok4).unwrap());
        let epoch2 = store.bump_auth_epoch_verified().unwrap();
        assert!(epoch2 > epoch1);
        assert!(sec
            .issue_step_up_verified(&sess2, epoch1, gen1, "secret.delete", "k1", None)
            .is_err());
        assert!(sec
            .consume_step_up_bound(&sess2.session_id, &h4, "secret.delete", "k1", None)
            .is_err());
    }

    #[test]
    fn test_b9_background_polling_does_not_extend_idle_timeout() {
        let dir = TempDir::new().unwrap();
        let (sec, _, epoch) = make_test_security(dir.path(), Duration::from_millis(140));
        let origin = local_test_origin();
        let gen0 = sec.lock_generation();
        let (raw_tok, _, _) = sec
            .create_session("page-bg", &origin, "password", epoch, gen0)
            .unwrap();

        // Repeated background traffic (metrics/logs/tail/SSE) must NOT reset last_user_activity
        for _ in 0..4 {
            std::thread::sleep(Duration::from_millis(45));
            let _ = sec.validate_session(&raw_tok, "page-bg", &origin, true);
        }
        assert!(
            sec.validate_session(&raw_tok, "page-bg", &origin, false)
                .is_err(),
            "session with only background traffic must still expire at idle_timeout"
        );
    }

    #[test]
    fn test_set_idle_timeout_secs_dynamic_hot_update() {
        let dir = TempDir::new().unwrap();
        let (sec, _, _) = make_test_security(dir.path(), Duration::from_secs(300));
        assert_eq!(sec.idle_timeout_secs(), 300);
        assert_eq!(sec.set_idle_timeout_secs(1800), 1800);
        assert_eq!(sec.idle_timeout_secs(), 1800);
        assert!(sec.max_lifetime_secs() >= 1800);
        assert_eq!(sec.set_idle_timeout_secs(5), 30);
        assert_eq!(sec.set_idle_timeout_secs(200_000), 86_400);
    }

    #[test]
    fn test_auto_lock_and_lock_on_refresh_toggles() {
        let dir = TempDir::new().unwrap();
        let (sec, _, epoch) = make_test_security(dir.path(), Duration::from_millis(150));
        let origin = local_test_origin();
        // Defaults are ON (true)
        assert!(sec.lock_on_refresh());
        assert!(sec.auto_lock_enabled());

        // Turn auto-lock & lock-on-refresh OFF: idle expiry & OS lock events must NOT revoke the session
        sec.set_auto_lock_enabled(false);
        sec.set_lock_on_refresh(false);
        assert!(!sec.auto_lock_enabled());
        assert!(!sec.lock_on_refresh());
        let gen = sec.lock_generation();
        let (tok, _, _) = sec
            .create_session("page-1", &origin, "password", epoch, gen)
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            sec.handle_system_lock_event(SystemLockEvent::ScreenLocked),
            0
        );
        assert_eq!(sec.sweep_stale_and_epoch(), 0);
        assert!(sec.validate_session(&tok, "page-1", &origin, true).is_ok());

        // Re-enable auto-lock: refreshes activity timestamp so no surprise instant lock,
        // display dimming alone does not lock, while actual screen lock immediately revokes.
        sec.set_auto_lock_enabled(true);
        assert!(sec.validate_session(&tok, "page-1", &origin, true).is_ok());
        assert_eq!(
            sec.handle_system_lock_event(SystemLockEvent::DisplaySleep),
            0
        );
        assert!(sec.validate_session(&tok, "page-1", &origin, true).is_ok());
        assert_eq!(
            sec.handle_system_lock_event(SystemLockEvent::ScreenLocked),
            1
        );
        assert!(sec.validate_session(&tok, "page-1", &origin, true).is_err());
    }

    #[test]
    fn test_touch_session_activity_keeps_active_ws_session_alive() {
        let dir = TempDir::new().unwrap();
        let (sec, _, epoch) = make_test_security(dir.path(), Duration::from_secs(5));
        let origin = local_test_origin();
        let gen = sec.lock_generation();
        let (tok, sid, _) = sec
            .create_session("page-rdp", &origin, "password", epoch, gen)
            .unwrap();
        let before_touch = Instant::now()
            .checked_sub(Duration::from_secs(10))
            .unwrap_or_else(Instant::now);
        {
            let mut store = sec.sessions.lock_unpoisoned();
            for s in store.sessions.values_mut() {
                if s.session_id == sid {
                    s.last_user_activity = before_touch;
                }
            }
        }
        // Active WebSocket input refreshes `last_user_activity`, preventing idle expiry.
        sec.touch_session_activity(&sid);
        {
            let store = sec.sessions.lock_unpoisoned();
            let updated = store
                .sessions
                .values()
                .find(|s| s.session_id == sid)
                .map(|s| s.last_user_activity)
                .unwrap();
            assert!(updated >= before_touch);
        }
        assert!(sec
            .validate_session(&tok, "page-rdp", &origin, true)
            .is_ok());
        // Touching an unknown session ID is a harmless no-op.
        sec.touch_session_activity("nonexistent-session");
    }
}
