use crate::common::sync::MutexExt;
use crate::error::{MavltBackupError, Result};
use crate::platform;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const ADMIN_AUTH_VERSION: u32 = 1;
const ADMIN_RECOVERY_VERSION: u32 = 1;
pub const MIN_ADMIN_PASSWORD_LEN: usize = 10;
pub const ADMIN_RECOVERY_PREFIX: &str = "MVB-ADMIN-RK1-";
const PAIRING_TTL_SECS: i64 = 300; // 5 minutes single-use local pairing code
const MAX_AUTH_FAILURES_PER_WINDOW: usize = 5;
const AUTH_FAILURE_WINDOW_SECS: u64 = 60;
const AUTH_LOCKOUT_BACKOFF_SECS: &[u64] = &[120, 300, 900, 1800];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedLockoutFile {
    locked_until_unix: i64,
    strikes: u32,
}

// Keep the v1 file format. Serde ignores obsolete fields on read, and only an
// explicit password, recovery or epoch change writes the current fields back.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdminAuthFile {
    version: u32,
    password_hash: String,
    password_updated_at: String,
    #[serde(default)]
    auth_epoch: u64,
    /// Argon2id hash of the single-use offline Admin Recovery Code (distinct from backup decryption keys!).
    #[serde(default)]
    recovery_code_hash: Option<String>,
    #[serde(default)]
    recovery_code_issued_at: Option<String>,
}

/// Independent verifier file (`0600`) for single-use offline recovery when
/// `admin_auth.json` is missing or corrupted. Its presence blocks re-initialization.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdminRecoveryFile {
    version: u32,
    recovery_code_hash: String,
    issued_at: String,
    auth_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PairingFile {
    code_hash: String,
    created_at: String,
    expires_at: String,
}

#[derive(Debug, Clone)]
pub struct AdminInitOutput {
    pub auth_epoch: u64,
    /// Single-use offline Admin Recovery Code (`MVB-ADMIN-RK1-...`), shown ONCE at init/recovery.
    pub recovery_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminAuthState {
    /// Neither `admin_auth.json` nor `admin_recovery.json` exists — fresh installation.
    Uninitialized,
    /// Valid admin password hash present.
    Ready { auth_epoch: u64 },
    /// Auth file is missing while recovery metadata exists, or file is empty/unreadable/corrupt — fail closed!
    Corrupted(String),
}

struct FailureTracker {
    recent_failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
    lockout_strikes: u32,
    lockout_path: PathBuf,
}

impl FailureTracker {
    fn new(lockout_path: PathBuf) -> Self {
        let mut tracker = Self {
            recent_failures: VecDeque::new(),
            locked_until: None,
            lockout_strikes: 0,
            lockout_path,
        };
        tracker.restore_persisted();
        tracker
    }

    fn restore_persisted(&mut self) {
        let Ok(raw) = fs::read_to_string(&self.lockout_path) else {
            return;
        };
        let Ok(pf) = serde_json::from_str::<PersistedLockoutFile>(&raw) else {
            return;
        };
        let now_unix = Utc::now().timestamp();
        self.lockout_strikes = pf.strikes.min(16);
        if pf.locked_until_unix > now_unix {
            let remain = (pf.locked_until_unix - now_unix).clamp(1, 3600) as u64;
            self.locked_until = Some(Instant::now() + Duration::from_secs(remain));
        }
    }

    fn persist_lockout(&self, secs: u64) {
        let pf = PersistedLockoutFile {
            locked_until_unix: Utc::now().timestamp().saturating_add(secs as i64),
            strikes: self.lockout_strikes,
        };
        if let Ok(bytes) = serde_json::to_vec(&pf) {
            let _ = write_atomic_0600(&self.lockout_path, &bytes);
        }
    }

    fn next_lockout_secs(&mut self) -> u64 {
        let idx = (self.lockout_strikes as usize).min(AUTH_LOCKOUT_BACKOFF_SECS.len() - 1);
        let secs = AUTH_LOCKOUT_BACKOFF_SECS[idx];
        self.lockout_strikes = self.lockout_strikes.saturating_add(1).min(16);
        secs
    }

    fn check_allowed(&mut self) -> std::result::Result<(), u64> {
        let now = Instant::now();
        if let Some(until) = self.locked_until {
            if now < until {
                return Err(until.duration_since(now).as_secs().max(1));
            }
            self.locked_until = None;
        }
        while let Some(&ts) = self.recent_failures.front() {
            if now.duration_since(ts) > Duration::from_secs(AUTH_FAILURE_WINDOW_SECS) {
                self.recent_failures.pop_front();
            } else {
                break;
            }
        }
        if self.recent_failures.len() >= MAX_AUTH_FAILURES_PER_WINDOW {
            let secs = self.next_lockout_secs();
            self.locked_until = Some(now + Duration::from_secs(secs));
            self.recent_failures.clear();
            self.persist_lockout(secs);
            return Err(secs);
        }
        Ok(())
    }

    fn record_failure(&mut self) {
        let now = Instant::now();
        self.recent_failures.push_back(now);
        while let Some(&ts) = self.recent_failures.front() {
            if now.duration_since(ts) > Duration::from_secs(AUTH_FAILURE_WINDOW_SECS) {
                self.recent_failures.pop_front();
            } else {
                break;
            }
        }
        if self.recent_failures.len() >= MAX_AUTH_FAILURES_PER_WINDOW {
            let secs = self.next_lockout_secs();
            self.locked_until = Some(now + Duration::from_secs(secs));
            self.recent_failures.clear();
            self.persist_lockout(secs);
        }
    }

    fn clear_on_success(&mut self) {
        self.recent_failures.clear();
        self.locked_until = None;
        self.lockout_strikes = 0;
        let _ = fs::remove_file(&self.lockout_path);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthFileStatKey {
    auth_sig: Option<FileStatSig>,
    recovery_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStatSig {
    len: u64,
    modified_secs: i64,
    modified_nanos: u32,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

fn stat_sig(path: &Path) -> Option<FileStatSig> {
    let meta = fs::metadata(path).ok()?;
    let dur = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    Some(FileStatSig {
        len: meta.len(),
        modified_secs: dur.map(|d| d.as_secs() as i64).unwrap_or(0),
        modified_nanos: dur.map(|d| d.subsec_nanos()).unwrap_or(0),
        #[cfg(unix)]
        dev: std::os::unix::fs::MetadataExt::dev(&meta),
        #[cfg(unix)]
        ino: std::os::unix::fs::MetadataExt::ino(&meta),
    })
}

fn serialize_json_pretty<T: Serialize>(value: &T, label: &str) -> Result<Vec<u8>> {
    serde_json::to_vec_pretty(value)
        .map_err(|e| MavltBackupError::Security(format!("failed serializing {label}: {e}")))
}

/// Manages independent Argon2id admin password credentials, single-use offline admin recovery codes
/// (strictly separated from backup encryption keys), short-lived single-use local pairing codes,
/// brute-force rate limiting and bounded password verification.
#[derive(Clone)]
pub struct AdminAuthStore {
    auth_path: PathBuf,
    recovery_path: PathBuf,
    pairing_path: PathBuf,
    file_lock: Arc<Mutex<()>>,
    state_cache: Arc<Mutex<Option<(AuthFileStatKey, AdminAuthState)>>>,
    failures: Arc<Mutex<FailureTracker>>,
    verify_sem: Arc<Semaphore>,
}

impl AdminAuthStore {
    pub fn in_data_dir(data_dir: &Path) -> Self {
        Self {
            auth_path: data_dir.join("admin_auth.json"),
            recovery_path: data_dir.join("admin_recovery.json"),
            pairing_path: data_dir.join("admin_pairing.json"),
            file_lock: Arc::new(Mutex::new(())),
            state_cache: Arc::new(Mutex::new(None)),
            failures: Arc::new(Mutex::new(FailureTracker::new(
                data_dir.join("admin_lockout.json"),
            ))),
            verify_sem: Arc::new(Semaphore::new(2)),
        }
    }

    fn invalidate_state_cache(&self) {
        *self.state_cache.lock_unpoisoned() = None;
    }

    pub fn auth_path(&self) -> &Path {
        &self.auth_path
    }

    pub fn recovery_path(&self) -> &Path {
        &self.recovery_path
    }

    pub fn pairing_path(&self) -> &Path {
        &self.pairing_path
    }

    /// Inspects credential health (strictly fail-closed on missing-while-initialized, empty, or corrupt files).
    /// Uses a stat-keyed (`dev`, `ino`, `mtime`, `len`) cache so steady-state API/watchdog checks avoid
    /// re-reading and re-parsing `admin_auth.json` on every request while immediately observing external edits.
    pub fn state(&self) -> AdminAuthState {
        let key = AuthFileStatKey {
            auth_sig: stat_sig(&self.auth_path),
            recovery_exists: self.recovery_path.exists(),
        };
        if let Some((cached_key, cached_state)) = self.state_cache.lock_unpoisoned().as_ref() {
            if cached_key == &key {
                return cached_state.clone();
            }
        }
        let _g = self.file_lock.lock_unpoisoned();
        let fresh_key = AuthFileStatKey {
            auth_sig: stat_sig(&self.auth_path),
            recovery_exists: self.recovery_path.exists(),
        };
        let computed = match self.load_auth_file_locked() {
            Ok(None) => {
                if self.recovery_path.exists() {
                    AdminAuthState::Corrupted(
                        "管理员认证文件缺失但存在既有恢复校验资料，已拒绝重新初始化；请使用离线管理恢复码执行 `mavltbackup admin reset-password`".into(),
                    )
                } else {
                    AdminAuthState::Uninitialized
                }
            }
            Ok(Some(f)) => AdminAuthState::Ready {
                auth_epoch: f.auth_epoch,
            },
            Err(e) => AdminAuthState::Corrupted(e.to_string()),
        };
        *self.state_cache.lock_unpoisoned() = Some((fresh_key, computed.clone()));
        computed
    }

    pub fn has_active_pairing_code(&self) -> bool {
        let _g = self.file_lock.lock_unpoisoned();
        let Ok(raw) = fs::read_to_string(&self.pairing_path) else {
            return false;
        };
        let Ok(pf) = serde_json::from_str::<PairingFile>(&raw) else {
            return false;
        };
        DateTime::parse_from_rfc3339(&pf.expires_at)
            .map(|dt| dt.with_timezone(&Utc) > Utc::now())
            .unwrap_or(false)
    }

    /// Generates a short-lived (5 min), single-use local pairing code stored with 0600 permissions.
    /// STRICTLY refuses if admin auth is already initialized or corrupted (prevents silent takeover!).
    pub fn create_pairing_code(&self) -> Result<(String, DateTime<Utc>)> {
        let _g = self.file_lock.lock_unpoisoned();
        self.ensure_fresh_uninitialized_locked()?;
        if let Some(parent) = self.pairing_path.parent() {
            platform::harden_dir_permissions(parent)?;
        }
        let mut raw = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let hex_code = hex::encode_upper(raw);
        let formatted = format!(
            "{}-{}-{}-{}",
            &hex_code[0..8],
            &hex_code[8..16],
            &hex_code[16..24],
            &hex_code[24..32]
        );
        let normalized = normalize_pairing_code(&formatted);
        let now = Utc::now();
        let expires = now + ChronoDuration::seconds(PAIRING_TTL_SECS);
        let pf = PairingFile {
            code_hash: sha256_hex(normalized.as_bytes()),
            created_at: now.to_rfc3339(),
            expires_at: expires.to_rfc3339(),
        };
        write_atomic_0600(
            &self.pairing_path,
            &serialize_json_pretty(&pf, "admin_pairing.json")?,
        )?;
        Ok((formatted, expires))
    }

    /// First-time-only local CLI password initialization.
    /// NEVER overwrites existing, corrupted, or previously initialized installations (zero silent reset!).
    /// Returns the initial auth epoch and a single-use offline Admin Recovery Code (`MVB-ADMIN-RK1-...`).
    pub fn init_password_local(&self, password: &str) -> Result<AdminInitOutput> {
        validate_password_strength(password)?;
        let recovery_code = generate_admin_recovery_code();
        let pass_hash = hash_secret_argon2id(password)?;
        let rec_hash = hash_secret_argon2id(&normalize_recovery_code(&recovery_code))?;

        let _g = self.file_lock.lock_unpoisoned();
        self.ensure_fresh_uninitialized_locked()?;

        let now = Utc::now().to_rfc3339();
        let epoch = 1u64;

        let auth_file = AdminAuthFile {
            version: ADMIN_AUTH_VERSION,
            password_hash: pass_hash,
            password_updated_at: now.clone(),
            auth_epoch: epoch,
            recovery_code_hash: Some(rec_hash.clone()),
            recovery_code_issued_at: Some(now.clone()),
        };
        let rec_file = AdminRecoveryFile {
            version: ADMIN_RECOVERY_VERSION,
            recovery_code_hash: rec_hash,
            issued_at: now,
            auth_epoch: epoch,
        };
        write_atomic_0600(
            &self.recovery_path,
            &serialize_json_pretty(&rec_file, "admin_recovery.json")?,
        )?;
        write_atomic_0600(
            &self.auth_path,
            &serialize_json_pretty(&auth_file, "admin_auth.json")?,
        )?;
        let _ = fs::remove_file(&self.pairing_path);
        self.failures.lock_unpoisoned().clear_on_success();
        self.invalidate_state_cache();
        Ok(AdminInitOutput {
            auth_epoch: epoch,
            recovery_code,
        })
    }

    /// Completes first-time Web setup ONLY with a valid, unexpired, single-use local pairing code.
    /// Never permits open registration when auth file is present, corrupted, or recovery metadata exists.
    pub fn complete_setup_with_pairing_code(
        &self,
        pairing_code: &str,
        new_password: &str,
    ) -> Result<AdminInitOutput> {
        self.check_rate_limit()?;
        validate_password_strength(new_password)?;

        // Phase 1: verify and consume the single-use pairing code under file_lock (fast, no Argon2id).
        {
            let _g = self.file_lock.lock_unpoisoned();
            self.ensure_fresh_uninitialized_locked()?;
            if !self.pairing_path.exists() {
                self.failures.lock_unpoisoned().record_failure();
                return Err(MavltBackupError::Security(
                    "未检测到有效的本机一次性配对码，请先在本机终端运行 `mavltbackup admin init` 或 `mavltbackup admin init --pairing-code`".into(),
                ));
            }
            let raw = fs::read_to_string(&self.pairing_path).map_err(|_| {
                MavltBackupError::Security("本机配对文件不可读，请重新生成配对码".into())
            })?;
            let pf: PairingFile = serde_json::from_str(&raw).map_err(|_| {
                let _ = fs::remove_file(&self.pairing_path);
                MavltBackupError::Security("本机配对文件已损坏并已销毁，请重新生成".into())
            })?;
            let expires = DateTime::parse_from_rfc3339(&pf.expires_at)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|_| MavltBackupError::Security("配对码有效期无效".into()))?;
            if Utc::now() > expires {
                let _ = fs::remove_file(&self.pairing_path);
                self.failures.lock_unpoisoned().record_failure();
                return Err(MavltBackupError::Security(
                    "一次性配对码已过期，请在本机重新生成".into(),
                ));
            }

            let norm = normalize_pairing_code(pairing_code);
            let provided_hash = sha256_hex(norm.as_bytes());
            if !crate::common::crypto::constant_time_eq(
                provided_hash.as_bytes(),
                pf.code_hash.as_bytes(),
            ) {
                self.failures.lock_unpoisoned().record_failure();
                return Err(MavltBackupError::Security("一次性配对码不正确".into()));
            }

            // Consume pairing file IMMEDIATELY so it can never be reused
            let _ = fs::remove_file(&self.pairing_path);
        }

        // Phase 2: compute Argon2id hashes OUTSIDE file_lock so concurrent API state checks never stall.
        let recovery_code = generate_admin_recovery_code();
        let pass_hash = hash_secret_argon2id(new_password)?;
        let rec_hash = hash_secret_argon2id(&normalize_recovery_code(&recovery_code))?;

        // Phase 3: re-verify uninitialized invariant and commit atomically under file_lock.
        let _g = self.file_lock.lock_unpoisoned();
        self.ensure_fresh_uninitialized_locked()?;
        let now = Utc::now().to_rfc3339();
        let epoch = 1u64;

        let auth_file = AdminAuthFile {
            version: ADMIN_AUTH_VERSION,
            password_hash: pass_hash,
            password_updated_at: now.clone(),
            auth_epoch: epoch,
            recovery_code_hash: Some(rec_hash.clone()),
            recovery_code_issued_at: Some(now.clone()),
        };
        let rec_file = AdminRecoveryFile {
            version: ADMIN_RECOVERY_VERSION,
            recovery_code_hash: rec_hash,
            issued_at: now,
            auth_epoch: epoch,
        };
        write_atomic_0600(
            &self.recovery_path,
            &serialize_json_pretty(&rec_file, "admin_recovery.json")?,
        )?;
        write_atomic_0600(
            &self.auth_path,
            &serialize_json_pretty(&auth_file, "admin_auth.json")?,
        )?;
        self.failures.lock_unpoisoned().clear_on_success();
        self.invalidate_state_cache();
        Ok(AdminInitOutput {
            auth_epoch: epoch,
            recovery_code,
        })
    }

    /// Recovers/resets admin password after actively verifying the **current admin password**.
    /// Rejects if `admin_auth.json` is missing/corrupted or password is wrong.
    /// Bumps `auth_epoch` and rotates the offline recovery code.
    pub fn recover_password_with_current_password(
        &self,
        current_password: &str,
        new_password: &str,
    ) -> Result<AdminInitOutput> {
        let verified_epoch = self.verify_password_sync(current_password)?;
        validate_password_strength(new_password)?;
        if current_password == new_password {
            return Err(MavltBackupError::Validation(
                "新密码不能与当前密码相同".into(),
            ));
        }
        let _g = self.file_lock.lock_unpoisoned();
        let auth = self.load_verified_auth_locked(verified_epoch)?;
        self.commit_verified_recovery_locked(new_password, Some(auth.auth_epoch))
    }

    /// Recovers/resets admin password after actively verifying the **single-use offline Admin Recovery Code**
    /// (`MVB-ADMIN-RK1-...`, strictly separated from backup decryption keys `MVB-RK1-...`).
    /// Works even when `admin_auth.json` is missing or corrupted (using sibling `admin_recovery.json`).
    /// Strictly refuses when no valid recovery hash exists on disk (never silently resets!).
    pub fn recover_password_with_recovery_code(
        &self,
        recovery_code: &str,
        new_password: &str,
    ) -> Result<AdminInitOutput> {
        self.check_rate_limit()?;
        let trimmed = recovery_code.trim();
        if trimmed.starts_with("MVB-RK1-") {
            self.failures.lock_unpoisoned().record_failure();
            return Err(MavltBackupError::Security(
                "输入的是备份文件解密恢复密钥（MVB-RK1-），不能用于管理密码恢复；管理密码恢复需要独立的离线管理恢复码（MVB-ADMIN-RK1-）".into(),
            ));
        }
        validate_password_strength(new_password)?;

        let _g = self.file_lock.lock_unpoisoned();
        let rec_hash_str = self.find_usable_recovery_hash_locked().ok_or_else(|| {
            MavltBackupError::Security(
                "无可用的管理恢复校验资料（认证文件与恢复校验文件均缺失或已损坏），已拒绝无凭据静默重置；请核对备份恢复资料或按文档执行显式全新重建".into(),
            )
        })?;
        let parsed = PasswordHash::new(&rec_hash_str).map_err(|_| {
            MavltBackupError::Security(
                "管理恢复校验哈希已损坏，无法完成身份验证，已拒绝静默重置".into(),
            )
        })?;
        let normalized = normalize_recovery_code(trimmed);
        if default_argon2()
            .verify_password(normalized.as_bytes(), &parsed)
            .is_err()
        {
            self.failures.lock_unpoisoned().record_failure();
            return Err(MavltBackupError::Security(
                "离线管理恢复码不正确或已被消费（一次性有效）".into(),
            ));
        }
        self.failures.lock_unpoisoned().clear_on_success();
        let previous_epoch = self
            .load_auth_file_locked()
            .ok()
            .flatten()
            .map(|f| f.auth_epoch);
        self.commit_verified_recovery_locked(new_password, previous_epoch)
    }

    /// Rotates the offline single-use Admin Recovery Code after actively verifying the current password.
    pub fn rotate_recovery_code_with_password(&self, current_password: &str) -> Result<String> {
        let verified_epoch = self.verify_password_sync(current_password)?;
        let _g = self.file_lock.lock_unpoisoned();
        let mut auth_file = self.load_verified_auth_locked(verified_epoch)?;
        let new_code = generate_admin_recovery_code();
        let rec_hash = hash_secret_argon2id(&normalize_recovery_code(&new_code))?;
        let now = Utc::now().to_rfc3339();
        auth_file.recovery_code_hash = Some(rec_hash.clone());
        auth_file.recovery_code_issued_at = Some(now.clone());

        let rec_file = AdminRecoveryFile {
            version: ADMIN_RECOVERY_VERSION,
            recovery_code_hash: rec_hash,
            issued_at: now,
            auth_epoch: auth_file.auth_epoch,
        };
        write_atomic_0600(
            &self.recovery_path,
            &serialize_json_pretty(&rec_file, "admin_recovery.json")?,
        )?;
        write_atomic_0600(
            &self.auth_path,
            &serialize_json_pretty(&auth_file, "admin_auth.json")?,
        )?;
        self.invalidate_state_cache();
        Ok(new_code)
    }

    fn commit_verified_recovery_locked(
        &self,
        new_password: &str,
        previous_epoch: Option<u64>,
    ) -> Result<AdminInitOutput> {
        let prev_rec = self.load_recovery_file_locked().ok().flatten();

        let prev_epoch = previous_epoch
            .unwrap_or(0)
            .max(prev_rec.map(|r| r.auth_epoch).unwrap_or(0));
        let next_epoch = prev_epoch.saturating_add(1).max(2);

        let new_recovery_code = generate_admin_recovery_code();
        let pass_hash = hash_secret_argon2id(new_password)?;
        let rec_hash = hash_secret_argon2id(&normalize_recovery_code(&new_recovery_code))?;
        let now = Utc::now().to_rfc3339();

        let auth_file = AdminAuthFile {
            version: ADMIN_AUTH_VERSION,
            password_hash: pass_hash,
            password_updated_at: now.clone(),
            auth_epoch: next_epoch,
            recovery_code_hash: Some(rec_hash.clone()),
            recovery_code_issued_at: Some(now.clone()),
        };
        let rec_file = AdminRecoveryFile {
            version: ADMIN_RECOVERY_VERSION,
            recovery_code_hash: rec_hash,
            issued_at: now,
            auth_epoch: next_epoch,
        };
        write_atomic_0600(
            &self.recovery_path,
            &serialize_json_pretty(&rec_file, "admin_recovery.json")?,
        )?;
        write_atomic_0600(
            &self.auth_path,
            &serialize_json_pretty(&auth_file, "admin_auth.json")?,
        )?;
        let _ = fs::remove_file(&self.pairing_path);
        self.failures.lock_unpoisoned().clear_on_success();
        self.invalidate_state_cache();
        Ok(AdminInitOutput {
            auth_epoch: next_epoch,
            recovery_code: new_recovery_code,
        })
    }

    /// Bumps `auth_epoch` after the caller has already verified admin credentials (used by CLI `admin lock-all`)
    /// so all active Web sessions and open SSE streams are immediately revoked on the next epoch sweep.
    pub fn bump_auth_epoch_verified(&self) -> Result<u64> {
        let _g = self.file_lock.lock_unpoisoned();
        let Some(mut auth_file) = self.load_auth_file_locked()? else {
            return Err(MavltBackupError::Security(
                "管理员认证文件尚未初始化或缺失".into(),
            ));
        };
        auth_file.auth_epoch = auth_file.auth_epoch.saturating_add(1).max(2);
        write_atomic_0600(
            &self.auth_path,
            &serialize_json_pretty(&auth_file, "admin_auth.json")?,
        )?;
        if let Ok(Some(mut rec_file)) = self.load_recovery_file_locked() {
            rec_file.auth_epoch = auth_file.auth_epoch;
            match serde_json::to_vec_pretty(&rec_file) {
                Ok(bytes) => {
                    if let Err(err) = write_atomic_0600(&self.recovery_path, &bytes) {
                        tracing::warn!(error = %err, "failed to sync bumped auth_epoch to admin_recovery.json");
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to serialize admin_recovery.json during auth_epoch bump");
                }
            }
        }
        self.invalidate_state_cache();
        Ok(auth_file.auth_epoch)
    }

    /// Verifies the independent admin password (async with bounded concurrency + rate limit).
    pub async fn verify_password_async(&self, password: &str) -> Result<u64> {
        self.check_rate_limit()?;
        let _permit = self
            .verify_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| MavltBackupError::Security("auth verifier unavailable".into()))?;
        let store = self.clone();
        let pwd = zeroize::Zeroizing::new(password.to_string());
        tokio::task::spawn_blocking(move || store.verify_password_sync_inner(&pwd))
            .await
            .map_err(|e| MavltBackupError::Security(format!("auth verification task error: {e}")))?
    }

    /// Synchronous password verification (for CLI interactive authorization).
    pub fn verify_password_sync(&self, password: &str) -> Result<u64> {
        self.verify_password_sync_inner(password)
    }

    fn verify_password_sync_inner(&self, password: &str) -> Result<u64> {
        // Re-check lockout AFTER acquiring `verify_sem` to close concurrent brute-force TOCTOU windows.
        self.check_rate_limit()?;
        let auth_file = {
            let _g = self.file_lock.lock_unpoisoned();
            match self.load_auth_file_locked()? {
                Some(f) => f,
                None => {
                    if self.recovery_path.exists() {
                        return Err(MavltBackupError::Security(
                            "管理员认证文件丢失，请使用离线管理恢复码运行 `mavltbackup admin reset-password`".into(),
                        ));
                    }
                    return Err(MavltBackupError::Security(
                        "管理员密码尚未初始化，请先在本机运行 `mavltbackup admin init`".into(),
                    ));
                }
            }
        };

        let parsed = PasswordHash::new(&auth_file.password_hash).map_err(|_| {
            MavltBackupError::Security("管理员认证资料格式损坏，请通过本机恢复流程重置".into())
        })?;
        let argon = default_argon2();
        if argon.verify_password(password.as_bytes(), &parsed).is_ok() {
            self.failures.lock_unpoisoned().clear_on_success();
            Ok(auth_file.auth_epoch)
        } else {
            self.failures.lock_unpoisoned().record_failure();
            Err(MavltBackupError::Security("管理密码不正确".into()))
        }
    }

    /// Changes admin password after strictly re-verifying the current password.
    pub async fn change_password(&self, current_password: &str, new_password: &str) -> Result<u64> {
        let verified_epoch = self.verify_password_async(current_password).await?;
        validate_password_strength(new_password)?;
        if current_password == new_password {
            return Err(MavltBackupError::Validation(
                "新密码不能与当前密码相同".into(),
            ));
        }

        let new_hash = tokio::task::spawn_blocking({
            let np = new_password.to_string();
            move || hash_secret_argon2id(&np)
        })
        .await
        .map_err(|e| MavltBackupError::Security(format!("password hash task error: {e}")))??;

        let _g = self.file_lock.lock_unpoisoned();
        let mut auth_file = self.load_verified_auth_locked(verified_epoch)?;
        auth_file.password_hash = new_hash;
        auth_file.password_updated_at = Utc::now().to_rfc3339();
        auth_file.auth_epoch = auth_file.auth_epoch.saturating_add(1);
        write_atomic_0600(
            &self.auth_path,
            &serialize_json_pretty(&auth_file, "admin_auth.json")?,
        )?;
        self.sync_recovery_metadata_locked(&auth_file)?;
        self.invalidate_state_cache();
        Ok(auth_file.auth_epoch)
    }

    // Password verification runs outside file_lock. Reject stale results if the
    // password was changed or the administrator revoked sessions in the meantime.
    fn load_verified_auth_locked(&self, verified_epoch: u64) -> Result<AdminAuthFile> {
        let auth_file = self
            .load_auth_file_locked()?
            .ok_or_else(|| MavltBackupError::Security("管理员认证资料不可用".into()))?;
        if auth_file.auth_epoch != verified_epoch {
            return Err(MavltBackupError::Security(
                "认证资料已变更，请重新登录".into(),
            ));
        }
        Ok(auth_file)
    }

    pub(crate) fn check_rate_limit(&self) -> Result<()> {
        match self.failures.lock_unpoisoned().check_allowed() {
            Ok(()) => Ok(()),
            Err(wait) => Err(MavltBackupError::Security(format!(
                "认证失败次数过多，已临时锁定 {wait} 秒"
            ))),
        }
    }

    fn ensure_fresh_uninitialized_locked(&self) -> Result<()> {
        if self.auth_path.exists() {
            return Err(MavltBackupError::Security(
                "管理员认证文件已存在（可能处于就绪或损坏状态），禁止重新初始化；请改用带身份重验的 `mavltbackup admin reset-password`".into(),
            ));
        }
        if self.recovery_path.exists() {
            return Err(MavltBackupError::Security(
                "检测到既有管理恢复校验资料，禁止免验证重新初始化；请使用离线管理恢复码运行 `mavltbackup admin reset-password`".into(),
            ));
        }
        Ok(())
    }

    fn sync_recovery_metadata_locked(&self, auth_file: &AdminAuthFile) -> Result<()> {
        let Some(rec_hash) = auth_file.recovery_code_hash.as_ref().cloned().or_else(|| {
            self.load_recovery_file_locked()
                .ok()
                .flatten()
                .map(|r| r.recovery_code_hash)
        }) else {
            return Ok(());
        };
        let issued_at = auth_file
            .recovery_code_issued_at
            .clone()
            .unwrap_or_else(|| Utc::now().to_rfc3339());
        let rec_file = AdminRecoveryFile {
            version: ADMIN_RECOVERY_VERSION,
            recovery_code_hash: rec_hash,
            issued_at,
            auth_epoch: auth_file.auth_epoch,
        };
        write_atomic_0600(
            &self.recovery_path,
            &serialize_json_pretty(&rec_file, "admin_recovery.json")?,
        )
    }

    fn find_usable_recovery_hash_locked(&self) -> Option<String> {
        if let Ok(Some(auth)) = self.load_auth_file_locked() {
            if let Some(h) = auth
                .recovery_code_hash
                .filter(|s| !s.trim().is_empty() && PasswordHash::new(s).is_ok())
            {
                return Some(h);
            }
        }
        if let Ok(Some(rec)) = self.load_recovery_file_locked() {
            if !rec.recovery_code_hash.trim().is_empty()
                && PasswordHash::new(&rec.recovery_code_hash).is_ok()
            {
                return Some(rec.recovery_code_hash);
            }
        }
        None
    }

    fn load_auth_file_locked(&self) -> Result<Option<AdminAuthFile>> {
        if !self.auth_path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&self.auth_path)
            .map_err(|e| MavltBackupError::Security(format!("管理员认证资料不可读取: {e}")))?;
        if raw.trim().is_empty() {
            return Err(MavltBackupError::Security(
                "管理员认证资料为空，已进入锁定状态（不会开放注册）".into(),
            ));
        }
        let parsed: AdminAuthFile = serde_json::from_str(&raw).map_err(|_| {
            MavltBackupError::Security(
                "管理员认证资料已损坏，已进入锁定状态（请通过带身份重验的本机恢复流程重置）".into(),
            )
        })?;
        if parsed.version != ADMIN_AUTH_VERSION || parsed.password_hash.trim().is_empty() {
            return Err(MavltBackupError::Security(
                "管理员认证资料版本或哈希无效，已进入锁定状态".into(),
            ));
        }
        if PasswordHash::new(&parsed.password_hash).is_err() {
            return Err(MavltBackupError::Security(
                "管理员密码哈希已损坏，已进入锁定状态".into(),
            ));
        }
        Ok(Some(parsed))
    }

    fn load_recovery_file_locked(&self) -> Result<Option<AdminRecoveryFile>> {
        if !self.recovery_path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&self.recovery_path)
            .map_err(|e| MavltBackupError::Security(format!("管理恢复校验文件不可读取: {e}")))?;
        if raw.trim().is_empty() {
            return Err(MavltBackupError::Security("管理恢复校验文件为空".into()));
        }
        let parsed: AdminRecoveryFile = serde_json::from_str(&raw)
            .map_err(|_| MavltBackupError::Security("管理恢复校验文件已损坏".into()))?;
        if parsed.version != ADMIN_RECOVERY_VERSION || parsed.recovery_code_hash.trim().is_empty() {
            return Err(MavltBackupError::Security("管理恢复校验资料无效".into()));
        }
        if PasswordHash::new(&parsed.recovery_code_hash).is_err() {
            return Err(MavltBackupError::Security("管理恢复校验哈希无效".into()));
        }
        Ok(Some(parsed))
    }
}

pub fn validate_password_strength(password: &str) -> Result<()> {
    if password.chars().count() < MIN_ADMIN_PASSWORD_LEN {
        return Err(MavltBackupError::Validation(format!(
            "管理密码长度至少需要 {MIN_ADMIN_PASSWORD_LEN} 个字符"
        )));
    }
    if password.trim().is_empty() {
        return Err(MavltBackupError::Validation(
            "管理密码不能全为空白字符".into(),
        ));
    }
    Ok(())
}

fn generate_admin_recovery_code() -> String {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    format!("{ADMIN_RECOVERY_PREFIX}{}", B64URL.encode(raw))
}

fn normalize_recovery_code(raw: &str) -> String {
    raw.trim().to_string()
}

fn default_argon2() -> Argon2<'static> {
    let params = Params::new(65_536, 3, 1, Some(32)).expect("valid Argon2id params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn hash_secret_argon2id(secret: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon = default_argon2();
    let hash = argon
        .hash_password(secret.as_bytes(), &salt)
        .map_err(|e| MavltBackupError::Security(format!("Argon2id hashing failed: {e}")))?;
    Ok(hash.to_string())
}

fn normalize_pairing_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        platform::harden_dir_permissions(parent)?;
    }
    platform::write_private_atomic(path, bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_s1_admin_auth_argon2id_pairing_corrupt_fail_closed_and_rate_limit() {
        let dir = TempDir::new().unwrap();
        let store = AdminAuthStore::in_data_dir(dir.path());

        // 1. Uninitialized state rejects open setup without pairing code
        assert_eq!(store.state(), AdminAuthState::Uninitialized);
        assert!(store
            .complete_setup_with_pairing_code("NO-PAIRING-CODE", "StrongPass!2026")
            .is_err());

        // 2. Corrupted or empty auth file fails closed (never opens registration!)
        fs::write(store.auth_path(), b"").unwrap();
        assert!(matches!(store.state(), AdminAuthState::Corrupted(_)));
        assert!(store.create_pairing_code().is_err());
        fs::write(store.auth_path(), b"{not-valid-json").unwrap();
        assert!(matches!(store.state(), AdminAuthState::Corrupted(_)));
        assert!(store.init_password_local("TakeoverPass#2026").is_err());
        fs::remove_file(store.auth_path()).unwrap();

        // 3. Single-use local pairing code initializes Argon2id hash & returns single-use offline recovery code
        let (code, _exp) = store.create_pairing_code().unwrap();
        assert!(store.has_active_pairing_code());
        let init_out = store
            .complete_setup_with_pairing_code(&code, "StrongAdminPass!2026")
            .unwrap();
        assert_eq!(init_out.auth_epoch, 1);
        assert!(init_out.recovery_code.starts_with(ADMIN_RECOVERY_PREFIX));
        assert!(!store.has_active_pairing_code());
        assert!(store
            .complete_setup_with_pairing_code(&code, "AnotherPass!2026")
            .is_err());

        // Stored files contain Argon2id PHC hashes, NEVER plaintext password or plaintext recovery code
        let raw_file = fs::read_to_string(store.auth_path()).unwrap();
        let raw_rec = fs::read_to_string(store.recovery_path()).unwrap();
        assert!(raw_file.contains("$argon2id$"));
        assert!(!raw_file.contains("StrongAdminPass!2026"));
        assert!(!raw_file.contains(&init_out.recovery_code));
        assert!(!raw_rec.contains(&init_out.recovery_code));

        // 4. Verify correct password succeeds; wrong password fails & triggers rate limit
        assert_eq!(
            store
                .verify_password_async("StrongAdminPass!2026")
                .await
                .unwrap(),
            1
        );
        for _ in 0..5 {
            assert!(store
                .verify_password_async("WrongPassword123")
                .await
                .is_err());
        }
        let throttled = store.verify_password_async("StrongAdminPass!2026").await;
        assert!(
            throttled.is_err() && throttled.unwrap_err().to_string().contains("临时锁定"),
            "brute-force attempts must trigger temporary lockout"
        );
    }

    #[test]
    fn test_s1_verified_admin_recovery_methods_corruption_replay_and_unavailable_refusal() {
        let dir = TempDir::new().unwrap();
        let store = AdminAuthStore::in_data_dir(dir.path());

        // Neither recovery method can initialize an empty installation.
        assert!(store
            .recover_password_with_recovery_code("MVB-ADMIN-RK1-fake", "NewPass#2026!")
            .is_err());
        assert!(store
            .recover_password_with_current_password("any", "NewPass#2026!")
            .is_err());
        let init = store.init_password_local("FirstAdmin#2026!").unwrap();
        assert_eq!(init.auth_epoch, 1);
        assert!(init.recovery_code.starts_with(ADMIN_RECOVERY_PREFIX));
        assert!(store.init_password_local("SilentTakeover#2026!").is_err());

        let backup_key = crate::security::backup_crypto::BackupRecoveryKey::generate();
        let wrong_kind = store
            .recover_password_with_recovery_code(&backup_key.to_recovery_string(), "NewAdmin#2026!")
            .unwrap_err();
        assert!(wrong_kind.to_string().contains("备份文件解密恢复密钥"));

        // A missing password file still blocks registration and password-based reset.
        fs::remove_file(store.auth_path()).unwrap();
        assert!(matches!(store.state(), AdminAuthState::Corrupted(_)));
        assert!(store
            .init_password_local("HijackAfterDelete#2026!")
            .is_err());
        assert!(store.create_pairing_code().is_err());
        assert!(store
            .recover_password_with_current_password("FirstAdmin#2026!", "SecondAdmin#2026!")
            .is_err());
        let recovered = store
            .recover_password_with_recovery_code(&init.recovery_code, "SecondAdmin#2026!")
            .unwrap();
        assert_eq!(recovered.auth_epoch, 2);
        assert!(store
            .recover_password_with_recovery_code(&init.recovery_code, "ReplayPass#2026!")
            .is_err());

        // A corrupted password file can also be recovered, once, with the latest code.
        fs::write(store.auth_path(), b"{corrupted").unwrap();
        assert!(matches!(store.state(), AdminAuthState::Corrupted(_)));
        let latest = store
            .recover_password_with_recovery_code(&recovered.recovery_code, "ThirdAdmin#2026!")
            .unwrap();
        assert_eq!(latest.auth_epoch, 3);
        assert_eq!(store.verify_password_sync("ThirdAdmin#2026!").unwrap(), 3);
        assert!(store
            .recover_password_with_recovery_code(&recovered.recovery_code, "FourthAdmin#2026!")
            .is_err());

        fs::write(store.auth_path(), b"{broken").unwrap();
        fs::write(store.recovery_path(), b"{broken").unwrap();
        assert!(store
            .recover_password_with_recovery_code(&latest.recovery_code, "NoSilentReset#2026!")
            .is_err());
        assert!(store.create_pairing_code().is_err());
    }

    #[test]
    fn test_legacy_admin_files_ignore_retired_bindings_without_startup_migration() {
        let dir = TempDir::new().unwrap();
        let store = AdminAuthStore::in_data_dir(dir.path());
        let init = store.init_password_local("LegacyAdmin#2026!").unwrap();
        let legacy = serde_json::json!({
            "enabled": true,
            "key_tag": "unused-legacy-key",
            "pubkey_b64": "dGVzdA==",
            "enrolled_at": "2025-01-01T00:00:00Z"
        });
        for (path, field) in [
            (store.auth_path(), "biometric"),
            (store.recovery_path(), "biometric_backup"),
        ] {
            let mut file: serde_json::Value =
                serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            assert!(file.get(field).is_none());
            file[field] = legacy.clone();
            fs::write(path, serde_json::to_vec(&file).unwrap()).unwrap();
        }
        let auth = fs::read(store.auth_path()).unwrap();
        let recovery = fs::read(store.recovery_path()).unwrap();

        let reopened = AdminAuthStore::in_data_dir(dir.path());
        assert_eq!(reopened.state(), AdminAuthState::Ready { auth_epoch: 1 });
        assert_eq!(
            reopened.verify_password_sync("LegacyAdmin#2026!").unwrap(),
            1
        );
        assert!(reopened.verify_password_sync("unused-legacy-key").is_err());
        assert_eq!(fs::read(reopened.auth_path()).unwrap(), auth);
        assert_eq!(fs::read(reopened.recovery_path()).unwrap(), recovery);

        // Exercise the legacy recovery file independently of the primary verifier.
        fs::remove_file(reopened.auth_path()).unwrap();
        assert!(reopened
            .recover_password_with_recovery_code("unused-legacy-key", "UpdatedAdmin#2026!")
            .is_err());
        assert_eq!(fs::read(reopened.recovery_path()).unwrap(), recovery);
        let reset = reopened
            .recover_password_with_recovery_code(&init.recovery_code, "UpdatedAdmin#2026!")
            .unwrap();
        assert_eq!(reset.auth_epoch, 2);
        assert_eq!(
            reopened.verify_password_sync("UpdatedAdmin#2026!").unwrap(),
            2
        );
        for path in [reopened.auth_path(), reopened.recovery_path()] {
            let file = fs::read_to_string(path).unwrap();
            assert!(!file.contains("biometric"));
            assert!(!file.contains("unused-legacy-key"));
        }
    }

    #[tokio::test]
    async fn test_password_reverification_and_recovery_rotation() {
        let dir = TempDir::new().unwrap();
        let store = AdminAuthStore::in_data_dir(dir.path());
        let original = "InitialPass#2026!";
        let changed = "ChangedPass#2026!";
        let reset = "NewAdminPass#2026!";
        let init = store.init_password_local(original).unwrap();
        let auth = fs::read(store.auth_path()).unwrap();
        let recovery = fs::read(store.recovery_path()).unwrap();

        assert!(store.change_password("wrong", changed).await.is_err());
        assert!(store.rotate_recovery_code_with_password("wrong").is_err());
        assert!(store
            .recover_password_with_current_password("wrong", reset)
            .is_err());
        assert!(store.change_password(original, original).await.is_err());
        assert_eq!(fs::read(store.auth_path()).unwrap(), auth);
        assert_eq!(fs::read(store.recovery_path()).unwrap(), recovery);

        assert_eq!(store.change_password(original, changed).await.unwrap(), 2);
        {
            let _guard = store.file_lock.lock().unwrap();
            assert!(store.load_verified_auth_locked(init.auth_epoch).is_err());
        }
        assert!(store.verify_password_async(original).await.is_err());
        assert_eq!(store.verify_password_async(changed).await.unwrap(), 2);
        let rotated = store.rotate_recovery_code_with_password(changed).unwrap();
        assert_ne!(rotated, init.recovery_code);
        assert!(store
            .recover_password_with_recovery_code(&init.recovery_code, reset)
            .is_err());

        let result = store
            .recover_password_with_current_password(changed, reset)
            .unwrap();
        assert_eq!(result.auth_epoch, 3);
        assert_ne!(result.recovery_code, rotated);
        assert!(store
            .recover_password_with_recovery_code(&rotated, changed)
            .is_err());
        assert!(store.verify_password_async(changed).await.is_err());
        assert_eq!(store.verify_password_async(reset).await.unwrap(), 3);
    }
}
