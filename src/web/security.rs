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

const CHALLENGE_TTL_SECS: u64 = 60;
const STEP_UP_TTL_SECS: u64 = 60;
const SLEEP_SKEW_THRESHOLD_SECS: i64 = 15;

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

struct StoredSession {
    session_id: String,
    page_id: String,
    origin: String,
    auth_method: String,
    auth_epoch: u64,
    // The plaintext proof is returned only to this page after password verification.
    step_up_proof_hash: Option<[u8; 32]>,
    created_at: Instant,
    last_user_activity: Instant,
    cancel_token: CancellationToken,
}

struct SessionStore {
    sessions: HashMap<[u8; 32], StoredSession>,
    lock_generation: u64,
    last_monotonic: Instant,
    last_wall: DateTime<Utc>,
}

impl SessionStore {
    fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            lock_generation: 0,
            last_monotonic: Instant::now(),
            last_wall: Utc::now(),
        }
    }

    /// Detects OS sleep/hibernate via monotonic-vs-wall-clock skew. Always advances the baseline;
    /// revokes sessions only when `enforce_auto_lock` is true.
    fn check_sleep_skew(&mut self, enforce_auto_lock: bool) -> bool {
        let now_mono = Instant::now();
        let now_wall = Utc::now();
        let mono_elapsed = now_mono.duration_since(self.last_monotonic).as_secs() as i64;
        let wall_elapsed = (now_wall - self.last_wall).num_seconds();
        self.last_monotonic = now_mono;
        self.last_wall = now_wall;

        if enforce_auto_lock && wall_elapsed - mono_elapsed > SLEEP_SKEW_THRESHOLD_SECS {
            self.lock_all();
            return true;
        }
        false
    }

    fn lock_all(&mut self) -> usize {
        self.lock_generation = self.lock_generation.wrapping_add(1);
        let count = self.sessions.len();
        for (_, session) in self.sessions.drain() {
            session.cancel_token.cancel();
        }
        count
    }

    fn prune_expired(
        &mut self,
        current_epoch: u64,
        idle_ttl: Duration,
        max_ttl: Duration,
        enforce_timeout: bool,
    ) {
        let now = Instant::now();
        let expired: Vec<[u8; 32]> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                s.auth_epoch != current_epoch
                    || (enforce_timeout
                        && (now.duration_since(s.created_at) > max_ttl
                            || now.duration_since(s.last_user_activity) > idle_ttl))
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
    auth_epoch: u64,
    lock_generation: u64,
    action: String,
    target: String,
    change_digest: Option<String>,
    expires_at: Instant,
}

pub(super) enum StepUpVerification<'a> {
    VerifiedEpoch { epoch: u64, remember_session: bool },
    Session(&'a str),
}

pub(super) struct StepUpGrant {
    pub token: String,
    pub expires_in_secs: u64,
    pub session_proof: Option<String>,
}

pub(super) enum StepUpError {
    SessionInvalidated(&'static str),
    InvalidProof,
}

impl StepUpError {
    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::SessionInvalidated(msg) => msg,
            Self::InvalidProof => "本页面的二次验证凭据无效，请重新输入管理密码",
        }
    }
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
    digest_hmac_key: Arc<[u8; 32]>,
    /// Serialize Web secret version checks and writes, including same-name deletions.
    pub(super) secret_mutation: Arc<tokio::sync::Mutex<()>>,
    /// Serialize Web host key changes with the pin check and commit of a server draft.
    pub(super) host_key_mutation: Arc<Mutex<()>>,
    admin_auth: AdminAuthStore,
    is_loopback_bind: bool,
    behind_trusted_https_proxy: bool,
    trusted_origins: Arc<Vec<(String, String, u16)>>,
    idle_timeout_ms: Arc<AtomicU64>,
    max_lifetime_ms: Arc<AtomicU64>,
    lock_on_refresh: Arc<AtomicBool>,
    auto_lock_enabled: Arc<AtomicBool>,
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
        let mut hmac_key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut hmac_key);
        Self {
            csrf_token: Arc::new(hex::encode(raw)),
            digest_hmac_key: Arc::new(hmac_key),
            secret_mutation: Arc::new(tokio::sync::Mutex::new(())),
            host_key_mutation: Arc::new(Mutex::new(())),
            admin_auth,
            is_loopback_bind,
            behind_trusted_https_proxy: web_cfg.behind_trusted_https_proxy,
            trusted_origins: Arc::new(trusted_origins),
            idle_timeout_ms: Arc::new(AtomicU64::new(idle_secs.saturating_mul(1000))),
            max_lifetime_ms: Arc::new(AtomicU64::new(max_secs.saturating_mul(1000))),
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
        let cur_max = self.max_lifetime_ms.load(Ordering::SeqCst);
        if cur_max < idle_ms {
            self.max_lifetime_ms.store(idle_ms, Ordering::SeqCst);
        }
        clamped
    }

    pub fn csrf_token(&self) -> &str {
        &self.csrf_token
    }

    pub fn is_loopback_bind(&self) -> bool {
        self.is_loopback_bind
    }

    pub fn idle_timeout_secs(&self) -> u64 {
        self.idle_timeout().as_secs()
    }

    pub fn max_lifetime_secs(&self) -> u64 {
        self.max_lifetime().as_secs()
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

    pub fn set_auto_lock_enabled(&self, enabled: bool) -> bool {
        let prev = self.auto_lock_enabled.swap(enabled, Ordering::SeqCst);
        if !prev && enabled {
            // Reset sleep-skew baseline and refresh active session activity timestamps so re-enabling
            // auto-lock never causes an instant surprise logout.
            let mut store = self.sessions.lock().unwrap();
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

    pub fn lock_generation(&self) -> u64 {
        self.sessions.lock().unwrap().lock_generation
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

        let auto_lock = self.auto_lock_enabled();
        let mut store = self.sessions.lock().unwrap();
        if store.check_sleep_skew(auto_lock)
            || store.lock_generation != lock_generation
            || !matches!(self.admin_auth.state(), AdminAuthState::Ready { auth_epoch: current } if current == auth_epoch)
        {
            return Err("验证期间管理台已锁定或身份已变更，请重新登录");
        }
        store.prune_expired(auth_epoch, self.idle_timeout(), self.max_lifetime(), auto_lock);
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
        let AdminAuthState::Ready { auth_epoch } = self.admin_auth.state() else {
            self.revoke_all_sessions();
            return Err("管理员认证资料未就绪或已损坏，控制台已锁定");
        };

        let token_hash = sha256_bytes(raw_token.as_bytes());
        let auto_lock = self.auto_lock_enabled();
        let mut store = self.sessions.lock().unwrap();
        if store.check_sleep_skew(auto_lock) {
            return Err("检测到设备休眠或时钟跳变，会话已自动锁定，请重新验证");
        }
        store.prune_expired(auth_epoch, self.idle_timeout(), self.max_lifetime(), auto_lock);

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
        self.lock_all(reason);
    }

    /// Handles a native OS lock-screen, sleep, wake, screensaver, or fast-user-switch event:
    /// when `auto_lock_enabled` is true (default), immediately revokes ALL active Web sessions.
    /// Does NOT interrupt background scheduled backup jobs.
    pub fn handle_system_lock_event(&self, event: SystemLockEvent) -> usize {
        if !self.auto_lock_enabled() {
            let mut store = self.sessions.lock().unwrap();
            let _ = store.check_sleep_skew(false);
            return 0;
        }
        self.lock_all(event.as_str())
    }

    fn lock_all(&self, reason: &str) -> usize {
        let mut store = self.sessions.lock().unwrap();
        *self.last_lock_reason.lock().unwrap() = reason.to_string();
        let revoked = store.lock_all();
        self.challenges.lock().unwrap().clear();
        self.step_ups.lock().unwrap().clear();
        revoked
    }

    /// Periodic watchdog check (for out-of-process CLI password reset / epoch change, auth file
    /// corruption, idle/absolute expiry, and monotonic-vs-wall sleep skew).
    pub fn sweep_stale_and_epoch(&self) -> usize {
        let auto_lock = self.auto_lock_enabled();
        match self.admin_auth.state() {
            AdminAuthState::Ready { auth_epoch } => {
                let mut store = self.sessions.lock().unwrap();
                let before = store.sessions.len();
                if store.check_sleep_skew(auto_lock) {
                    *self.last_lock_reason.lock().unwrap() = "system_sleep".to_string();
                    self.challenges.lock().unwrap().clear();
                    self.step_ups.lock().unwrap().clear();
                    return before;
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
                    *self.last_lock_reason.lock().unwrap() = "password_changed".to_string();
                    self.challenges.lock().unwrap().clear();
                    self.step_ups.lock().unwrap().clear();
                } else if idle_or_max_expired {
                    *self.last_lock_reason.lock().unwrap() = "idle".to_string();
                }
                store.prune_expired(auth_epoch, self.idle_timeout(), self.max_lifetime(), auto_lock);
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

    /// Recheck a session after an asynchronous operation without refreshing its idle clock.
    pub(crate) fn session_still_active(&self, sess: &AuthenticatedSession) -> bool {
        let AdminAuthState::Ready { auth_epoch } = self.admin_auth.state() else {
            return false;
        };
        let auto_lock = self.auto_lock_enabled();
        let mut store = self.sessions.lock().unwrap();
        store.check_sleep_skew(auto_lock);
        store.prune_expired(auth_epoch, self.idle_timeout(), self.max_lifetime(), auto_lock);
        store.sessions.get(&sess.token_hash).is_some_and(|s| {
            s.session_id == sess.session_id && !s.cancel_token.is_cancelled()
        })
    }

    pub fn active_session_count(&self) -> usize {
        let AdminAuthState::Ready { auth_epoch } = self.admin_auth.state() else {
            return 0;
        };
        let auto_lock = self.auto_lock_enabled();
        let mut store = self.sessions.lock().unwrap();
        store.check_sleep_skew(auto_lock);
        store.prune_expired(auth_epoch, self.idle_timeout(), self.max_lifetime(), auto_lock);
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
    /// and in the exact `lock_generation` before issuing a single-use step-up token (B8).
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
        let AdminAuthState::Ready { auth_epoch } = self.admin_auth.state() else {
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
        let auto_lock = self.auto_lock_enabled();
        let mut store = self.sessions.lock().unwrap();
        if store.check_sleep_skew(auto_lock) || store.lock_generation != expected_generation {
            return Err(SessionInvalidated(
                "二次验证期间管理台已触发锁定，请重新登录后再试",
            ));
        }
        store.prune_expired(auth_epoch, self.idle_timeout(), self.max_lifetime(), auto_lock);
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

        let mut map = self.step_ups.lock().unwrap();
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
        self.consume_step_up_context(session_id, headers, expected_action, expected_target, expected_digest)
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
        let raw = headers
            .get(STEP_UP_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        if raw.is_empty() {
            return Err("该高风险操作需要二次身份验证");
        }
        let AdminAuthState::Ready { auth_epoch } = self.admin_auth.state() else {
            self.revoke_all_sessions();
            return Err("管理员认证资料不可用，管理台已锁定");
        };
        let auto_lock = self.auto_lock_enabled();
        let mut store = self.sessions.lock().unwrap();
        let (current_gen, session_alive) = {
            if store.check_sleep_skew(auto_lock) {
                return Err("检测到设备休眠，会话已自动锁定，请重新验证");
            }
            store.prune_expired(auth_epoch, self.idle_timeout(), self.max_lifetime(), auto_lock);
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

    /// Checks whether the request originates directly from the local machine (no proxy headers,
    /// loopback bind + loopback Host/Origin + verified loopback peer address).
    pub fn is_direct_local_request(
        &self,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
    ) -> bool {
        if !self.is_loopback_bind || !peer.is_some_and(|addr| addr.ip().is_loopback()) {
            return false;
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

fn random_token_and_hash() -> (String, [u8; 32]) {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let token = hex::encode(raw);
    let hash = sha256_bytes(token.as_bytes());
    (token, hash)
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
    )
}

fn is_sensitive_path(path: &str) -> bool {
    let norm = path.strip_prefix("/api").unwrap_or(path);
    norm == "/test-ssh-draft"
        || norm == "/servers/test-ssh-draft"
        || norm == "/servers/browse-remote-draft"
        || norm == "/preview-remote-draft"
        || norm == "/browse-remote-draft"
        || norm == "/system/pick-path"
        || norm == "/system/ssh-keys/bind"
        || norm == "/settings/authorize-desktop-notify"
        || norm == "/settings/test-desktop-notify"
        || norm == "/host-keys/probe"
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
        || norm.ends_with("/docker-action")
        || norm.ends_with("/services")
        || norm.ends_with("/service-action")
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
    let disable_cache = path == "/" || path.starts_with("/api/") || path.starts_with("/assets/");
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
        return err_code_resp(
            StatusCode::UNAUTHORIZED,
            "session_invalidated",
            "管理台已锁定，请先使用管理密码登录",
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
        Err(msg) => return err_code_resp(StatusCode::UNAUTHORIZED, "session_invalidated", msg),
    };
    req.extensions_mut().insert(session);

    // 5. Rate limit expensive interactive SSH / SFTP / OS picker endpoints (120/min; background log/metrics follow excluded)
    if is_mutating && !is_background && is_sensitive_path(&path) {
        let ok = sec.limiter.lock().unwrap().check_and_record_sensitive(120);
        if !ok {
            return err_resp(
                StatusCode::TOO_MANY_REQUESTS,
                "操作过于频繁，请稍后再试",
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn local_test_origin() -> String {
        format!("{}://{}", "http", "127.0.0.1:18080")
    }

    fn make_test_security(dir: &std::path::Path, idle: Duration) -> (WebSecurity, AdminAuthStore, u64) {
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
    }

    #[test]
    fn test_b6_and_b8_protected_digest_and_step_up_session_epoch_lock_reverification() {
        let dir = TempDir::new().unwrap();
        let (sec, store, epoch1) = make_test_security(dir.path(), Duration::from_secs(60));
        let (sec_other, _, _) = make_test_security(&dir.path().join("other"), Duration::from_secs(60));
        let origin = local_test_origin();

        // B6: Protected digest uses per-server CSPRNG HMAC key and binds exact secret value + backend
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
        assert_ne!(d_vault, d_other_srv, "digest must depend on server HMAC key");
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

        // B8: If lock_all or auth_epoch change occurs while step-up is pending or after issuance, reject!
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
        let (sec, _, epoch) = make_test_security(dir.path(), Duration::from_millis(30));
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
        std::thread::sleep(Duration::from_millis(70));
        assert_eq!(sec.handle_system_lock_event(SystemLockEvent::ScreenLocked), 0);
        assert_eq!(sec.sweep_stale_and_epoch(), 0);
        assert!(sec.validate_session(&tok, "page-1", &origin, true).is_ok());

        // Re-enable auto-lock: refreshes activity timestamp so no surprise instant lock,
        // then subsequent OS lock event immediately revokes the session.
        sec.set_auto_lock_enabled(true);
        assert!(sec.validate_session(&tok, "page-1", &origin, true).is_ok());
        assert_eq!(sec.handle_system_lock_event(SystemLockEvent::ScreenLocked), 1);
        assert!(sec.validate_session(&tok, "page-1", &origin, true).is_err());
    }
}
