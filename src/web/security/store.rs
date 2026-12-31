//! In-memory session store, single-use login challenges, step-up tokens, and sliding-window rate limiter.

use super::*;

pub(super) struct StoredSession {
    pub(super) session_id: String,
    pub(super) page_id: String,
    pub(super) origin: String,
    pub(super) auth_method: String,
    pub(super) auth_epoch: u64,
    // The plaintext proof is returned only to this page after password verification.
    pub(super) step_up_proof_hash: Option<[u8; 32]>,
    pub(super) created_at: Instant,
    pub(super) last_user_activity: Instant,
    pub(super) cancel_token: CancellationToken,
}

pub(super) struct SessionStore {
    pub(super) sessions: HashMap<[u8; 32], StoredSession>,
    pub(super) lock_generation: u64,
    pub(super) last_monotonic: Instant,
    pub(super) last_wall: DateTime<Utc>,
}

impl SessionStore {
    pub(super) fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            lock_generation: 0,
            last_monotonic: Instant::now(),
            last_wall: Utc::now(),
        }
    }

    /// Detects OS sleep/hibernate via monotonic-vs-wall-clock skew. Always advances the baseline;
    /// revokes sessions only when `enforce_auto_lock` is true.
    pub(super) fn check_sleep_skew(&mut self, enforce_auto_lock: bool) -> bool {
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

    pub(super) fn lock_all(&mut self) -> usize {
        self.lock_generation = self.lock_generation.wrapping_add(1);
        let count = self.sessions.len();
        for (_, session) in self.sessions.drain() {
            session.cancel_token.cancel();
        }
        count
    }

    pub(super) fn prune_expired(
        &mut self,
        current_epoch: u64,
        idle_ttl: Duration,
        max_ttl: Duration,
        enforce_timeout: bool,
    ) -> Vec<String> {
        let now = Instant::now();
        // Even when auto-lock is disabled, enforce a hard 24h absolute ceiling so no session is eternal.
        let hard_abs_ttl = max_ttl.max(Duration::from_secs(24 * 3600));
        let expired: Vec<[u8; 32]> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                s.auth_epoch != current_epoch
                    || now.duration_since(s.created_at) > hard_abs_ttl
                    || (enforce_timeout
                        && (now.duration_since(s.created_at) > max_ttl
                            || now.duration_since(s.last_user_activity) > idle_ttl))
            })
            .map(|(k, _)| *k)
            .collect();
        let mut removed_ids = Vec::with_capacity(expired.len());
        for k in expired {
            if let Some(s) = self.sessions.remove(&k) {
                s.cancel_token.cancel();
                removed_ids.push(s.session_id);
            }
        }
        removed_ids
    }
}

pub(super) struct IssuedChallenge {
    pub(super) purpose: String,
    pub(super) origin: String,
    pub(super) page_id: String,
    pub(super) challenge_b64: String,
    pub(super) expires_at: Instant,
}

pub(super) struct IssuedStepUp {
    pub(super) session_id: String,
    pub(super) auth_epoch: u64,
    pub(super) lock_generation: u64,
    pub(super) action: String,
    pub(super) target: String,
    pub(super) change_digest: Option<String>,
    pub(super) expires_at: Instant,
}

pub enum StepUpVerification<'a> {
    VerifiedEpoch { epoch: u64, remember_session: bool },
    Session(&'a str),
}

pub struct StepUpGrant {
    pub token: String,
    pub expires_in_secs: u64,
    pub session_proof: Option<String>,
}

pub enum StepUpError {
    SessionInvalidated(&'static str),
    InvalidProof,
}

impl StepUpError {
    pub fn message(&self) -> &'static str {
        match self {
            Self::SessionInvalidated(msg) => msg,
            Self::InvalidProof => "本页面的二次验证凭据无效，请重新输入管理密码",
        }
    }
}

pub(super) struct RateLimiter {
    pub(super) sensitive_ops: VecDeque<Instant>,
    pub(super) public_auth_global: VecDeque<Instant>,
    pub(super) public_auth_by_ip: HashMap<String, VecDeque<Instant>>,
}

impl RateLimiter {
    pub(super) fn new() -> Self {
        Self {
            sensitive_ops: VecDeque::new(),
            public_auth_global: VecDeque::new(),
            public_auth_by_ip: HashMap::new(),
        }
    }

    pub(super) fn check_and_record_sensitive(&mut self, max_per_min: usize) -> bool {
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

    /// Per-IP sliding-window limiter with a higher global ceiling so a single remote client
    /// cannot DoS admin login on `allow_remote_management = true` deployments.
    pub(super) fn check_and_record_public_auth(
        &mut self,
        ip_key: &str,
        per_ip_max: usize,
        global_max: usize,
    ) -> bool {
        let now = Instant::now();
        while let Some(&ts) = self.public_auth_global.front() {
            if now.duration_since(ts) > Duration::from_secs(60) {
                self.public_auth_global.pop_front();
            } else {
                break;
            }
        }
        if self.public_auth_global.len() >= global_max {
            return false;
        }
        if self.public_auth_by_ip.len() >= 256 && !self.public_auth_by_ip.contains_key(ip_key) {
            self.public_auth_by_ip.retain(|_, q| {
                while let Some(&ts) = q.front() {
                    if now.duration_since(ts) > Duration::from_secs(60) {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if self.public_auth_by_ip.len() >= 256 {
                return false;
            }
        }
        let bucket = self
            .public_auth_by_ip
            .entry(ip_key.to_string())
            .or_default();
        while let Some(&ts) = bucket.front() {
            if now.duration_since(ts) > Duration::from_secs(60) {
                bucket.pop_front();
            } else {
                break;
            }
        }
        if bucket.len() >= per_ip_max {
            return false;
        }
        bucket.push_back(now);
        self.public_auth_global.push_back(now);
        true
    }
}
