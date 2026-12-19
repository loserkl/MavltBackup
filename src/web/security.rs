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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

pub const CSRF_HEADER: &str = "x-mavltbackup-token";
pub const PAGE_ID_HEADER: &str = "x-mavltbackup-page-id";
pub const STEP_UP_HEADER: &str = "x-mavltbackup-stepup";
pub const BACKGROUND_HEADER: &str = "x-mavltbackup-background";

const CHALLENGE_TTL_SECS: u64 = 60;
const STEP_UP_TTL_SECS: u64 = 60;
const SLEEP_SKEW_THRESHOLD_SECS: i64 = 15;

#[derive(Serialize)]
pub struct ApiError {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_up_required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_digest: Option<String>,
}

pub fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        Json(ApiError {
            error: msg.into(),
            step_up_required: None,
            action: None,
            target: None,
            change_digest: None,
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
            step_up_required: Some(true),
            action: Some(action.to_string()),
            target: Some(target.to_string()),
            change_digest: change_digest.map(str::to_string),
        }),
    )
        .into_response()
}

/// Computes a deterministic SHA-256 content-binding digest for step-up re-authentication.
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

struct StoredSession {
    session_id: String,
    page_id: String,
    origin: String,
    auth_method: String,
    auth_epoch: u64,
    created_at: Instant,
    last_user_activity: Instant,
    cancel_token: CancellationToken,
}

struct SessionStore {
    sessions: HashMap<[u8; 32], StoredSession>,
    last_monotonic: Instant,
    last_wall: DateTime<Utc>,
}

impl SessionStore {
    fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            last_monotonic: Instant::now(),
            last_wall: Utc::now(),
        }
    }

    /// Detects OS sleep/hibernate via monotonic-vs-wall-clock skew and revokes all sessions immediately.
    fn check_sleep_skew(&mut self) -> bool {
        let now_mono = Instant::now();
        let now_wall = Utc::now();
        let mono_elapsed = now_mono.duration_since(self.last_monotonic).as_secs() as i64;
        let wall_elapsed = (now_wall - self.last_wall).num_seconds();
        self.last_monotonic = now_mono;
        self.last_wall = now_wall;

        if wall_elapsed - mono_elapsed > SLEEP_SKEW_THRESHOLD_SECS {
            for (_, s) in self.sessions.drain() {
                s.cancel_token.cancel();
            }
            return true;
        }
        false
    }

    fn prune_expired(&mut self, current_epoch: u64, idle_ttl: Duration, max_ttl: Duration) {
        let now = Instant::now();
        let expired: Vec<[u8; 32]> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                s.auth_epoch != current_epoch
                    || now.duration_since(s.created_at) > max_ttl
                    || now.duration_since(s.last_user_activity) > idle_ttl
            })
            .map(|(k, _)| *k)
            .collect();
        for k in expired {
            if let Some(s) = self.sessions.remove(&k) {
                s.cancel_token.cancel();
            }
        }
    }
}

struct IssuedChallenge {
    purpose: String,
    origin: String,
    page_id: String,
    challenge_b64: String,
    expires_at: Instant,
}

struct IssuedStepUp {
    session_id: String,
    action: String,
    target: String,
    change_digest: Option<String>,
    expires_at: Instant,
}

struct RateLimiter {
    sensitive_ops: VecDeque<Instant>,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            sensitive_ops: VecDeque::new(),
        }
    }

    fn check_and_record_sensitive(&mut self, max_per_min: usize) -> bool {
        let now = Instant::now();
        while let Some(&ts) = self.sensitive_ops.front() {
            if now.duration_since(ts) > Duration::from_secs(60) {
                self.sensitive_ops.pop_front();
            } else {
                break;
            }
        }
        if self.sensitive_ops.len() >= max_per_min {
            return false;
        }
        self.sensitive_ops.push_back(now);
        true
    }
}

/// Shared security engine for the embedded Web Console (S1–S4 defense-in-depth).
#[derive(Clone)]
pub struct WebSecurity {
    csrf_token: Arc<String>,
    admin_auth: AdminAuthStore,
    is_loopback_bind: bool,
    behind_trusted_https_proxy: bool,
    trusted_origins: Arc<Vec<(String, String, u16)>>,
    idle_timeout: Duration,
    max_lifetime: Duration,
    sessions: Arc<Mutex<SessionStore>>,
    challenges: Arc<Mutex<HashMap<String, IssuedChallenge>>>,
    step_ups: Arc<Mutex<HashMap<[u8; 32], IssuedStepUp>>>,
    limiter: Arc<Mutex<RateLimiter>>,
    last_lock_reason: Arc<Mutex<String>>,
    native_lock_monitor: Arc<AtomicBool>,
    lock_monitor_driver: Arc<Mutex<String>>,
}

impl WebSecurity {
    pub fn from_config(web_cfg: &WebConfig, admin_auth: AdminAuthStore) -> Self {
        let is_loopback_bind = web_cfg
            .bind
            .parse::<SocketAddr>()
            .map(|a| a.ip().is_loopback())
            .unwrap_or(true);
        let trusted_origins: Vec<(String, String, u16)> = web_cfg
            .trusted_origins
            .iter()
            .filter_map(|o| validate_exact_origin(o).ok())
            .collect();
        let idle_secs = web_cfg.idle_timeout_secs.clamp(30, 86_400);
        let max_secs = web_cfg.session_max_lifetime_secs.max(idle_secs);

        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        Self {
            csrf_token: Arc::new(hex::encode(raw)),
            admin_auth,
            is_loopback_bind,
            behind_trusted_https_proxy: web_cfg.behind_trusted_https_proxy,
            trusted_origins: Arc::new(trusted_origins),
            idle_timeout: Duration::from_secs(idle_secs),
            max_lifetime: Duration::from_secs(max_secs),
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
        *self.lock_monitor_driver.lock().unwrap() = driver.to_string();
    }

    pub fn native_lock_monitor_active(&self) -> bool {
        self.native_lock_monitor.load(Ordering::SeqCst)
    }

    pub fn lock_monitor_driver(&self) -> String {
        self.lock_monitor_driver.lock().unwrap().clone()
    }

    pub fn last_lock_reason(&self) -> String {
        self.last_lock_reason.lock().unwrap().clone()
    }

    /// Overrides session timeouts for deterministic expiry tests.
    pub fn with_timeouts(mut self, idle: Duration, max_lifetime: Duration) -> Self {
        self.idle_timeout = idle;
        self.max_lifetime = max_lifetime;
        self
    }

    pub fn csrf_token(&self) -> &str {
        &self.csrf_token
    }

    pub fn is_loopback_bind(&self) -> bool {
        self.is_loopback_bind
    }

    pub fn idle_timeout_secs(&self) -> u64 {
        self.idle_timeout.as_secs()
    }

    pub fn max_lifetime_secs(&self) -> u64 {
        self.max_lifetime.as_secs()
    }

    pub fn verify_csrf(&self, headers: &HeaderMap) -> bool {
        let provided = headers
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        constant_time_eq(provided.as_bytes(), self.csrf_token.as_bytes())
    }

    /// Issues a short-lived, single-use cryptographic challenge bound to exact (purpose, origin, page_id).
    pub fn issue_challenge(&self, purpose: &str, origin: &str, page_id: &str) -> (String, String, u64) {
        let mut id_raw = [0u8; 16];
        let mut chal_raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut id_raw);
        rand::rngs::OsRng.fill_bytes(&mut chal_raw);
        let challenge_id = hex::encode(id_raw);
        let challenge_b64 = B64URL.encode(chal_raw);

        let mut map = self.challenges.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        if map.len() >= 256 {
            map.clear();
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
        let mut map = self.challenges.lock().unwrap();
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

    /// Issues an ephemeral, memory-only per-page admin session bound to exact `(page_id, origin)`.
    pub fn create_session(
        &self,
        page_id: &str,
        origin: &str,
        auth_method: &str,
        auth_epoch: u64,
    ) -> (String, String, String) {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let raw_token = hex::encode(raw);
        let token_hash = sha256_bytes(raw_token.as_bytes());
        let session_id = uuid::Uuid::new_v4().to_string();
        let now = Instant::now();
        let abs_expires = Utc::now() + ChronoDuration::seconds(self.max_lifetime.as_secs() as i64);

        let mut store = self.sessions.lock().unwrap();
        store.check_sleep_skew();
        store.prune_expired(auth_epoch, self.idle_timeout, self.max_lifetime);
        store.sessions.insert(
            token_hash,
            StoredSession {
                session_id: session_id.clone(),
                page_id: page_id.to_string(),
                origin: origin.to_string(),
                auth_method: auth_method.to_string(),
                auth_epoch,
                created_at: now,
                last_user_activity: now,
                cancel_token: CancellationToken::new(),
            },
        );
        (raw_token, session_id, abs_expires.to_rfc3339())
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
        let AdminAuthState::Ready { auth_epoch, .. } = self.admin_auth.state() else {
            self.revoke_all_sessions();
            return Err("管理员认证资料未就绪或已损坏，控制台已锁定");
        };

        let token_hash = sha256_bytes(raw_token.as_bytes());
        let mut store = self.sessions.lock().unwrap();
        if store.check_sleep_skew() {
            return Err("检测到设备休眠或时钟跳变，会话已自动锁定，请重新验证");
        }
        store.prune_expired(auth_epoch, self.idle_timeout, self.max_lifetime);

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

    pub fn revoke_session_by_hash(&self, token_hash: &[u8; 32]) -> bool {
        let mut store = self.sessions.lock().unwrap();
        if let Some(sess) = store.sessions.remove(token_hash) {
            sess.cancel_token.cancel();
            let mut su = self.step_ups.lock().unwrap();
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
        *self.last_lock_reason.lock().unwrap() = reason.to_string();
        let mut store = self.sessions.lock().unwrap();
        for (_, sess) in store.sessions.drain() {
            sess.cancel_token.cancel();
        }
        self.challenges.lock().unwrap().clear();
        self.step_ups.lock().unwrap().clear();
    }

    /// Handles a native OS lock-screen, sleep, wake, screensaver, or fast-user-switch event:
    /// immediately revokes ALL active Web sessions, clears all pending challenges and step-up tokens
    /// (even during an in-flight Touch ID prompt!), and terminates all open SSE streams with a
    /// `session_locked` control frame. Does NOT interrupt background scheduled backup jobs.
    pub fn handle_system_lock_event(&self, event: SystemLockEvent) -> usize {
        let reason = event.as_str();
        *self.last_lock_reason.lock().unwrap() = reason.to_string();
        let revoked = {
            let mut store = self.sessions.lock().unwrap();
            let n = store.sessions.len();
            for (_, sess) in store.sessions.drain() {
                sess.cancel_token.cancel();
            }
            n
        };
        self.challenges.lock().unwrap().clear();
        self.step_ups.lock().unwrap().clear();
        revoked
    }

    /// Periodic watchdog check (for out-of-process CLI password reset / epoch change, auth file
    /// corruption, idle/absolute expiry, and monotonic-vs-wall sleep skew).
    pub fn sweep_stale_and_epoch(&self) -> usize {
        match self.admin_auth.state() {
            AdminAuthState::Ready { auth_epoch, .. } => {
                let mut store = self.sessions.lock().unwrap();
                let before = store.sessions.len();
                if store.check_sleep_skew() {
                    *self.last_lock_reason.lock().unwrap() = "system_sleep".to_string();
                    self.challenges.lock().unwrap().clear();
                    self.step_ups.lock().unwrap().clear();
                    return before;
                }
                let epoch_mismatch = store.sessions.values().any(|s| s.auth_epoch != auth_epoch);
                let idle_or_max_expired = {
                    let now = Instant::now();
                    store.sessions.values().any(|s| {
                        now.duration_since(s.created_at) > self.max_lifetime
                            || now.duration_since(s.last_user_activity) > self.idle_timeout
                    })
                };
                if epoch_mismatch {
                    *self.last_lock_reason.lock().unwrap() = "password_changed".to_string();
                    self.challenges.lock().unwrap().clear();
                    self.step_ups.lock().unwrap().clear();
                } else if idle_or_max_expired {
                    *self.last_lock_reason.lock().unwrap() = "idle".to_string();
                }
                store.prune_expired(auth_epoch, self.idle_timeout, self.max_lifetime);
                before.saturating_sub(store.sessions.len())
            }
            AdminAuthState::Uninitialized | AdminAuthState::Corrupted(_) => {
                let before = self.sessions.lock().unwrap().sessions.len();
                if before > 0 {
                    self.revoke_all_sessions_with_reason("auth_unavailable");
                }
                before
            }
        }
    }

    pub fn active_session_count(&self) -> usize {
        let AdminAuthState::Ready { auth_epoch, .. } = self.admin_auth.state() else {
            return 0;
        };
        let mut store = self.sessions.lock().unwrap();
        store.check_sleep_skew();
        store.prune_expired(auth_epoch, self.idle_timeout, self.max_lifetime);
        store.sessions.len()
    }

    /// Issues a single-use step-up verification token bound to `(session_id, action, target)`
    /// and optionally an exact `change_digest`.
    pub fn issue_step_up(&self, session_id: &str, action: &str, target: &str) -> (String, u64) {
        self.issue_step_up_bound(session_id, action, target, None)
    }

    pub fn issue_step_up_bound(
        &self,
        session_id: &str,
        action: &str,
        target: &str,
        change_digest: Option<String>,
    ) -> (String, u64) {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = hex::encode(raw);
        let hash = sha256_bytes(token.as_bytes());

        let mut map = self.step_ups.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        map.insert(
            hash,
            IssuedStepUp {
                session_id: session_id.to_string(),
                action: action.to_string(),
                target: target.to_string(),
                change_digest: change_digest.and_then(|s| {
                    let t = s.trim().to_string();
                    if t.is_empty() { None } else { Some(t) }
                }),
                expires_at: now + Duration::from_secs(STEP_UP_TTL_SECS),
            },
        );
        (token, STEP_UP_TTL_SECS)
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

    /// Atomically consumes a single-use step-up token, verifying exact `(session_id, action, target, change_digest)`.
    /// When `expected_digest` is `Some(d)`, the token MUST have been issued for that exact `change_digest`
    /// (preventing concurrent-edit / stale-confirmation reuse).
    pub fn consume_step_up_bound(
        &self,
        session_id: &str,
        headers: &HeaderMap,
        expected_action: &str,
        expected_target: &str,
        expected_digest: Option<&str>,
    ) -> std::result::Result<(), &'static str> {
        let raw = headers
            .get(STEP_UP_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        if raw.is_empty() {
            return Err("该高风险操作需要二次身份验证");
        }
        let hash = sha256_bytes(raw.as_bytes());
        let mut map = self.step_ups.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        let Some(item) = map.remove(&hash) else {
            return Err("二次验证凭据无效、已使用或已过期，请重新验证");
        };
        if item.expires_at <= now {
            return Err("二次验证凭据已过期，请重新验证");
        }
        if item.session_id != session_id
            || item.action != expected_action
            || item.target != expected_target
        {
            return Err("二次验证凭据与当前目标或动作不匹配，已拒绝复用");
        }
        if let Some(exp) = expected_digest {
            if item.change_digest.as_deref() != Some(exp) {
                return Err("配置或变更内容已变化，本次二次验证已过期，请重新核对并确认");
            }
        }
        Ok(())
    }

    /// Checks whether the request originates directly from the local machine (no proxy headers,
    /// loopback bind + loopback Host/Origin + loopback peer address if present).
    pub fn is_direct_local_request(
        &self,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
    ) -> bool {
        if !self.is_loopback_bind {
            return false;
        }
        if let Some(addr) = peer {
            if !addr.ip().is_loopback() {
                return false;
            }
        }
        for hdr in ["x-forwarded-for", "forwarded", "x-real-ip", "cf-connecting-ip", "via"] {
            if headers.contains_key(hdr) {
                return false;
            }
        }
        if let Some(host_val) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
            let host_only = extract_host_without_port(host_val);
            if !is_loopback_host(&host_only) {
                return false;
            }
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
    pub fn resolve_and_validate_origin(&self, headers: &HeaderMap) -> std::result::Result<String, &'static str> {
        let host_raw = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        let default_scheme = if !self.is_loopback_bind && self.behind_trusted_https_proxy {
            "https"
        } else {
            "http"
        };
        let host_origin = if !host_raw.is_empty() {
            validate_exact_origin(&format!("{default_scheme}://{host_raw}"))
                .map_err(|_| "invalid Host header")?
        } else {
            ("http".to_string(), "127.0.0.1".to_string(), 80u16)
        };

        if let Some(origin_raw) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let parsed = validate_exact_origin(origin_raw)
                .map_err(|_| "invalid Origin header")?;
            let exact_match_host = parsed == host_origin;
            let exact_match_trusted = self.trusted_origins.contains(&parsed);
            if !exact_match_host && !exact_match_trusted {
                return Err("cross-origin API request blocked (scheme/host/port mismatch)");
            }
            return Ok(format!("{}://{}:{}", parsed.0, parsed.1, parsed.2));
        }

        Ok(format!("{}://{}:{}", host_origin.0, host_origin.1, host_origin.2))
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn extract_host_without_port(host_hdr: &str) -> String {
    let trimmed = host_hdr.trim().to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return format!("[{}]", &rest[..end]);
        }
    }
    match trimmed.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => trimmed,
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

fn is_public_auth_route(path: &str, method: &Method) -> bool {
    let norm = path.strip_prefix("/api").unwrap_or(path);
    matches!(
        (method, norm),
        (&Method::GET, "/auth/status")
            | (&Method::POST, "/auth/challenge")
            | (&Method::POST, "/auth/setup")
            | (&Method::POST, "/auth/login")
            | (&Method::POST, "/auth/biometric/login")
    )
}

fn is_sensitive_path(path: &str) -> bool {
    let norm = path.strip_prefix("/api").unwrap_or(path);
    norm == "/test-ssh-draft"
        || norm == "/preview-remote-draft"
        || norm == "/browse-remote-draft"
        || norm == "/system/pick-path"
        || norm == "/host-keys/trust"
        || norm == "/files/run-script"
        || norm == "/files/delete"
        || norm == "/files/batch-delete"
        || norm == "/files/batch-chmod"
        || norm == "/files/extract"
        || norm == "/files/archive"
        || norm == "/files/download-archive"
        || norm == "/files/grep"
        || norm.ends_with("/test-ssh")
        || norm.ends_with("/preview-remote")
        || norm.ends_with("/browse-remote")
        || norm.ends_with("/test")
        || norm.ends_with("/diagnose")
        || norm.ends_with("/docker-logs")
        || norm.ends_with("/log-sources")
        || norm.ends_with("/logs")
}

/// Global middleware:
/// 1. Unconditional Host allowlist / DNS Rebinding defense.
/// 2. Strict CSP (script-src 'self'), clickjacking, MIME-sniffing, and zero-cache headers on HTML & APIs.
pub async fn security_headers_and_host_guard(
    State(sec): State<WebSecurity>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if let Some(host_val) = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()) {
        let host_only = extract_host_without_port(host_val);
        if sec.is_loopback_bind() {
            if !is_loopback_host(&host_only) {
                return err_resp(
                    StatusCode::FORBIDDEN,
                    "blocked non-loopback Host header (DNS rebinding protection)",
                );
            }
        } else {
            let allowed = sec
                .trusted_origins
                .iter()
                .any(|(_, h, _)| h == &host_only);
            if !allowed {
                return err_resp(
                    StatusCode::FORBIDDEN,
                    "blocked untrusted Host header",
                );
            }
        }
    }

    let path = req.uri().path().to_string();
    let disable_cache = path == "/" || path.starts_with("/api/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();

    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if disable_cache {
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
        );
        h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        h.insert(header::EXPIRES, HeaderValue::from_static("0"));
    }

    resp
}

/// API middleware:
/// 1. Cross-site & exact Origin (scheme+host+port) defense.
/// 2. Mandatory per-page session authentication on ALL APIs except minimal public `/api/auth/*` endpoints.
/// 3. Per-session CSRF header verification on mutating calls.
/// 4. Sliding-window rate limiting on sensitive SSH/SFTP/system endpoints.
pub async fn api_guard(
    State(sec): State<WebSecurity>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    // 1. Block cross-site browser requests outright
    if let Some(sfs) = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
    {
        if sfs.eq_ignore_ascii_case("cross-site") {
            return err_resp(StatusCode::FORBIDDEN, "cross-site API request blocked");
        }
    }

    // Exact scheme + host + port Origin check
    let origin = match sec.resolve_and_validate_origin(req.headers()) {
        Ok(o) => o,
        Err(msg) => return err_resp(StatusCode::FORBIDDEN, msg),
    };

    // 2. CSRF token required on mutating calls
    let is_mutating = matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if is_mutating && !sec.verify_csrf(req.headers()) {
        return err_resp(
            StatusCode::FORBIDDEN,
            "missing or invalid X-MavltBackup-Token session header",
        );
    }

    // 3. Minimal public auth endpoints bypass session check (still protected by Host/Origin/CSRF!)
    if is_public_auth_route(&path, &method) {
        let _ = req.extensions().get::<ConnectInfo<SocketAddr>>();
        return next.run(req).await;
    }

    // 4. Mandatory per-page session check on ALL protected routes (including loopback!)
    let provided_token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    let page_id = req
        .headers()
        .get(PAGE_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if provided_token.is_empty() || page_id.is_empty() {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "管理台已锁定，请先使用管理密码或指纹验证",
        );
    }

    let norm_path = path.strip_prefix("/api").unwrap_or(&path);
    let is_background = norm_path == "/events"
        || req
            .headers()
            .get(BACKGROUND_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

    let session = match sec.validate_session(provided_token, page_id, &origin, is_background) {
        Ok(s) => s,
        Err(msg) => return err_resp(StatusCode::UNAUTHORIZED, msg),
    };
    req.extensions_mut().insert(session);

    // 5. Rate limit expensive SSH / SFTP / OS picker endpoints
    if is_mutating && is_sensitive_path(&path) {
        let ok = sec.limiter.lock().unwrap().check_and_record_sensitive(30);
        if !ok {
            return err_resp(
                StatusCode::TOO_MANY_REQUESTS,
                "rate limit exceeded for sensitive probe/system endpoint",
            );
        }
    }

    next.run(req).await
}

/// Validates webhook destination URLs to prevent SSRF to cloud metadata or non-HTTP schemes.
pub fn validate_webhook_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("webhook url cannot be empty".into());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| "invalid webhook url format".to_string())?;
    if parsed.scheme() != "https" {
        return Err(
            "安全策略已拦截：外部通知仅允许 https:// 目标（如需内网/本机调试接收方请显式勾选允许私有目标）".into(),
        );
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase())
        .unwrap_or_default();

    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host == "169.254.169.254"
        || host == "100.100.100.200"
        || host == "metadata.google.internal"
        || host.starts_with("169.254.")
    {
        return Err("安全策略已拦截：未显式授权禁止指向本机、内网或云元数据地址".into());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if crate::notify::is_forbidden_ip(ip) {
            return Err("安全策略已拦截：未显式授权禁止指向私有/回环/链路本地 IP 地址".into());
        }
    }

    Ok(())
}
