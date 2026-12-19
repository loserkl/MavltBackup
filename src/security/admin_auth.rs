use crate::error::{MavltBackupError, Result};
use crate::platform;
use crate::security::biometric::{
    build_biometric_signing_payload, BiometricAvailability, BiometricError, BiometricProvider,
};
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
const AUTH_LOCKOUT_SECS: u64 = 120;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BiometricBinding {
    pub enabled: bool,
    pub key_tag: Option<String>,
    pub pubkey_b64: Option<String>,
    pub enrolled_at: Option<String>,
}

impl BiometricBinding {
    pub fn is_usable(&self) -> bool {
        self.enabled && self.key_tag.is_some() && self.pubkey_b64.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdminAuthFile {
    version: u32,
    password_hash: String,
    password_updated_at: String,
    #[serde(default)]
    auth_epoch: u64,
    #[serde(default)]
    biometric: BiometricBinding,
    /// Argon2id hash of the single-use offline Admin Recovery Code (distinct from backup decryption keys!).
    #[serde(default)]
    recovery_code_hash: Option<String>,
    #[serde(default)]
    recovery_code_issued_at: Option<String>,
}

/// Independent sibling verifier file (`0600`) so that even if `admin_auth.json` is deleted or
/// corrupted, recovery STILL demands active owner verification (single-use offline recovery code
/// or previously enrolled Touch ID key) and NEVER falls back to credential-less silent reset or open init.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdminRecoveryFile {
    version: u32,
    recovery_code_hash: String,
    issued_at: String,
    auth_epoch: u64,
    #[serde(default)]
    biometric_backup: BiometricBinding,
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
    Ready {
        auth_epoch: u64,
        biometric_enabled: bool,
    },
    /// Auth file is missing while recovery metadata exists, or file is empty/unreadable/corrupt — fail closed!
    Corrupted(String),
}

struct FailureTracker {
    recent_failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

impl FailureTracker {
    fn new() -> Self {
        Self {
            recent_failures: VecDeque::new(),
            locked_until: None,
        }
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
            self.locked_until = Some(now + Duration::from_secs(AUTH_LOCKOUT_SECS));
            return Err(AUTH_LOCKOUT_SECS);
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
            self.locked_until = Some(now + Duration::from_secs(AUTH_LOCKOUT_SECS));
        }
    }

    fn clear_on_success(&mut self) {
        self.recent_failures.clear();
        self.locked_until = None;
    }
}

/// Manages independent Argon2id admin password credentials, single-use offline admin recovery codes
/// (strictly separated from backup encryption keys), short-lived single-use local pairing codes,
/// brute-force rate limiting, concurrency bounding, and macOS Touch ID public-key bindings.
#[derive(Clone)]
pub struct AdminAuthStore {
    auth_path: PathBuf,
    recovery_path: PathBuf,
    pairing_path: PathBuf,
    file_lock: Arc<Mutex<()>>,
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
            failures: Arc::new(Mutex::new(FailureTracker::new())),
            verify_sem: Arc::new(Semaphore::new(2)),
        }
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
    pub fn state(&self) -> AdminAuthState {
        let _g = self.file_lock.lock().unwrap();
        match self.load_auth_file_locked() {
            Ok(None) => {
                if self.recovery_path.exists() {
                    AdminAuthState::Corrupted(
                        "管理员认证文件缺失但存在既有恢复校验资料，已拒绝重新初始化；请使用离线恢复码或已绑定 Touch ID 执行 `mavltbackup admin reset-password`".into(),
                    )
                } else {
                    AdminAuthState::Uninitialized
                }
            }
            Ok(Some(f)) => AdminAuthState::Ready {
                auth_epoch: f.auth_epoch,
                biometric_enabled: f.biometric.is_usable(),
            },
            Err(e) => AdminAuthState::Corrupted(e.to_string()),
        }
    }

    pub fn has_active_pairing_code(&self) -> bool {
        let _g = self.file_lock.lock().unwrap();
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

    pub fn biometric_binding(&self) -> Option<BiometricBinding> {
        let _g = self.file_lock.lock().unwrap();
        self.load_auth_file_locked()
            .ok()
            .flatten()
            .map(|f| f.biometric)
    }

    /// Generates a short-lived (5 min), single-use local pairing code stored with 0600 permissions.
    /// STRICTLY refuses if admin auth is already initialized or corrupted (prevents silent takeover!).
    pub fn create_pairing_code(&self) -> Result<(String, DateTime<Utc>)> {
        let _g = self.file_lock.lock().unwrap();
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
        write_atomic_0600(&self.pairing_path, &serde_json::to_vec_pretty(&pf).unwrap())?;
        Ok((formatted, expires))
    }

    /// First-time-only local CLI password initialization.
    /// NEVER overwrites existing, corrupted, or previously initialized installations (zero silent reset!).
    /// Returns the initial auth epoch and a single-use offline Admin Recovery Code (`MVB-ADMIN-RK1-...`).
    pub fn init_password_local(&self, password: &str) -> Result<AdminInitOutput> {
        validate_password_strength(password)?;
        let _g = self.file_lock.lock().unwrap();
        self.ensure_fresh_uninitialized_locked()?;

        let recovery_code = generate_admin_recovery_code();
        let pass_hash = hash_secret_argon2id(password)?;
        let rec_hash = hash_secret_argon2id(&normalize_recovery_code(&recovery_code))?;
        let now = Utc::now().to_rfc3339();
        let epoch = 1u64;

        let auth_file = AdminAuthFile {
            version: ADMIN_AUTH_VERSION,
            password_hash: pass_hash,
            password_updated_at: now.clone(),
            auth_epoch: epoch,
            biometric: BiometricBinding::default(),
            recovery_code_hash: Some(rec_hash.clone()),
            recovery_code_issued_at: Some(now.clone()),
        };
        let rec_file = AdminRecoveryFile {
            version: ADMIN_RECOVERY_VERSION,
            recovery_code_hash: rec_hash,
            issued_at: now,
            auth_epoch: epoch,
            biometric_backup: BiometricBinding::default(),
        };
        write_atomic_0600(
            &self.recovery_path,
            &serde_json::to_vec_pretty(&rec_file).unwrap(),
        )?;
        write_atomic_0600(
            &self.auth_path,
            &serde_json::to_vec_pretty(&auth_file).unwrap(),
        )?;
        let _ = fs::remove_file(&self.pairing_path);
        self.failures.lock().unwrap().clear_on_success();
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

        let _g = self.file_lock.lock().unwrap();
        self.ensure_fresh_uninitialized_locked()?;
        if !self.pairing_path.exists() {
            self.failures.lock().unwrap().record_failure();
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
            self.failures.lock().unwrap().record_failure();
            return Err(MavltBackupError::Security(
                "一次性配对码已过期，请在本机重新生成".into(),
            ));
        }

        let norm = normalize_pairing_code(pairing_code);
        let provided_hash = sha256_hex(norm.as_bytes());
        if !crate::web::security::constant_time_eq(
            provided_hash.as_bytes(),
            pf.code_hash.as_bytes(),
        ) {
            self.failures.lock().unwrap().record_failure();
            return Err(MavltBackupError::Security("一次性配对码不正确".into()));
        }

        // Consume pairing file IMMEDIATELY so it can never be reused
        let _ = fs::remove_file(&self.pairing_path);

        let recovery_code = generate_admin_recovery_code();
        let pass_hash = hash_secret_argon2id(new_password)?;
        let rec_hash = hash_secret_argon2id(&normalize_recovery_code(&recovery_code))?;
        let now = Utc::now().to_rfc3339();
        let epoch = 1u64;

        let auth_file = AdminAuthFile {
            version: ADMIN_AUTH_VERSION,
            password_hash: pass_hash,
            password_updated_at: now.clone(),
            auth_epoch: epoch,
            biometric: BiometricBinding::default(),
            recovery_code_hash: Some(rec_hash.clone()),
            recovery_code_issued_at: Some(now.clone()),
        };
        let rec_file = AdminRecoveryFile {
            version: ADMIN_RECOVERY_VERSION,
            recovery_code_hash: rec_hash,
            issued_at: now,
            auth_epoch: epoch,
            biometric_backup: BiometricBinding::default(),
        };
        write_atomic_0600(
            &self.recovery_path,
            &serde_json::to_vec_pretty(&rec_file).unwrap(),
        )?;
        write_atomic_0600(
            &self.auth_path,
            &serde_json::to_vec_pretty(&auth_file).unwrap(),
        )?;
        self.failures.lock().unwrap().clear_on_success();
        Ok(AdminInitOutput {
            auth_epoch: epoch,
            recovery_code,
        })
    }

    /// Recovers/resets admin password after actively verifying the **current admin password**.
    /// Rejects if `admin_auth.json` is missing/corrupted or password is wrong.
    /// Revokes previous Touch ID key binding, bumps `auth_epoch`, and rotates the offline recovery code.
    pub fn recover_password_with_current_password(
        &self,
        current_password: &str,
        new_password: &str,
        biometric_provider: &dyn BiometricProvider,
    ) -> Result<AdminInitOutput> {
        self.verify_password_sync(current_password)?;
        validate_password_strength(new_password)?;
        if current_password == new_password {
            return Err(MavltBackupError::Validation(
                "新密码不能与当前密码相同".into(),
            ));
        }
        let _g = self.file_lock.lock().unwrap();
        self.commit_verified_recovery_locked(new_password, biometric_provider)
    }

    /// Recovers/resets admin password after actively verifying the **single-use offline Admin Recovery Code**
    /// (`MVB-ADMIN-RK1-...`, strictly separated from backup decryption keys `MVB-RK1-...`).
    /// Works even when `admin_auth.json` is missing or corrupted (using sibling `admin_recovery.json`).
    /// Strictly refuses when no valid recovery hash exists on disk (never silently resets!).
    pub fn recover_password_with_recovery_code(
        &self,
        recovery_code: &str,
        new_password: &str,
        biometric_provider: &dyn BiometricProvider,
    ) -> Result<AdminInitOutput> {
        self.check_rate_limit()?;
        let trimmed = recovery_code.trim();
        if trimmed.starts_with("MVB-RK1-") {
            self.failures.lock().unwrap().record_failure();
            return Err(MavltBackupError::Security(
                "输入的是备份文件解密恢复密钥（MVB-RK1-），不能用于管理密码恢复；管理密码恢复需要独立的离线管理恢复码（MVB-ADMIN-RK1-）".into(),
            ));
        }
        validate_password_strength(new_password)?;

        let _g = self.file_lock.lock().unwrap();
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
            self.failures.lock().unwrap().record_failure();
            return Err(MavltBackupError::Security(
                "离线管理恢复码不正确或已被消费（一次性有效）".into(),
            ));
        }
        self.failures.lock().unwrap().clear_on_success();
        self.commit_verified_recovery_locked(new_password, biometric_provider)
    }

    /// Recovers/resets admin password after actively verifying the **enrolled macOS Touch ID key**
    /// over a fresh single-use cryptographic challenge.
    /// Rejects on non-macOS, when Touch ID is unavailable/not enrolled/cancelled/fails, or if
    /// no enrolled biometric public key exists in `admin_auth.json` / `admin_recovery.json`.
    pub fn recover_password_with_biometric(
        &self,
        provider: &dyn BiometricProvider,
        new_password: &str,
    ) -> Result<AdminInitOutput> {
        self.check_rate_limit()?;
        validate_password_strength(new_password)?;
        if !matches!(
            provider.availability(),
            BiometricAvailability::AvailableTouchId
        ) {
            return Err(MavltBackupError::Security(
                "当前平台或设备不可用本机 Touch ID，已拒绝指纹恢复，请改用当前管理密码或独立离线管理恢复码".into(),
            ));
        }

        let binding = {
            let _g = self.file_lock.lock().unwrap();
            self.find_usable_biometric_binding_locked().ok_or_else(|| {
                MavltBackupError::Security(
                    "未找到已绑定的 Touch ID 恢复公钥，无法执行指纹恢复，请改用离线管理恢复码或当前管理密码".into(),
                )
            })?
        };
        let key_tag = binding
            .key_tag
            .as_deref()
            .ok_or_else(|| MavltBackupError::Security("指纹密钥标识缺失".into()))?;
        let pubkey_b64 = binding
            .pubkey_b64
            .as_deref()
            .ok_or_else(|| MavltBackupError::Security("指纹公钥缺失".into()))?;

        // Fresh 256-bit single-use recovery challenge
        let mut chal = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut chal);
        let chal_b64 = B64URL.encode(chal);
        let payload = build_biometric_signing_payload(
            "admin_recovery",
            "local-cli",
            "admin-reset-password",
            &chal_b64,
        );
        let sig_b64 = provider
            .authenticate_and_sign(
                key_tag,
                "验证本机 Touch ID 以授权重置 MavltBackup 管理密码",
                &payload,
            )
            .map_err(|e| {
                if !matches!(e, BiometricError::Cancelled) {
                    self.failures.lock().unwrap().record_failure();
                }
                MavltBackupError::Security(format!("Touch ID 恢复校验未通过：{e}"))
            })?;
        provider
            .verify_signature(pubkey_b64, &payload, &sig_b64)
            .map_err(|e| {
                self.failures.lock().unwrap().record_failure();
                MavltBackupError::Security(format!("Touch ID 恢复签名验签失败：{e}"))
            })?;

        self.failures.lock().unwrap().clear_on_success();
        let _g = self.file_lock.lock().unwrap();
        self.commit_verified_recovery_locked(new_password, provider)
    }

    /// Rotates the offline single-use Admin Recovery Code after actively verifying the current password.
    pub fn rotate_recovery_code_with_password(&self, current_password: &str) -> Result<String> {
        self.verify_password_sync(current_password)?;
        let _g = self.file_lock.lock().unwrap();
        let mut auth_file = self.load_auth_file_locked()?.ok_or_else(|| {
            MavltBackupError::Security("管理员认证资料不可用".into())
        })?;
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
            biometric_backup: auth_file.biometric.clone(),
        };
        write_atomic_0600(
            &self.recovery_path,
            &serde_json::to_vec_pretty(&rec_file).unwrap(),
        )?;
        write_atomic_0600(
            &self.auth_path,
            &serde_json::to_vec_pretty(&auth_file).unwrap(),
        )?;
        Ok(new_code)
    }

    fn commit_verified_recovery_locked(
        &self,
        new_password: &str,
        biometric_provider: &dyn BiometricProvider,
    ) -> Result<AdminInitOutput> {
        let prev_auth = self.load_auth_file_locked().ok().flatten();
        let prev_rec = self.load_recovery_file_locked().ok().flatten();

        // Revoke any old Touch ID Keychain key so old biometric bindings cannot survive recovery
        if let Some(tag) = prev_auth
            .as_ref()
            .and_then(|f| f.biometric.key_tag.as_deref())
        {
            let _ = biometric_provider.revoke(tag);
        }
        if let Some(tag) = prev_rec
            .as_ref()
            .and_then(|f| f.biometric_backup.key_tag.as_deref())
        {
            let _ = biometric_provider.revoke(tag);
        }

        let prev_epoch = prev_auth
            .as_ref()
            .map(|f| f.auth_epoch)
            .unwrap_or(0)
            .max(prev_rec.as_ref().map(|r| r.auth_epoch).unwrap_or(0));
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
            biometric: BiometricBinding::default(),
            recovery_code_hash: Some(rec_hash.clone()),
            recovery_code_issued_at: Some(now.clone()),
        };
        let rec_file = AdminRecoveryFile {
            version: ADMIN_RECOVERY_VERSION,
            recovery_code_hash: rec_hash,
            issued_at: now,
            auth_epoch: next_epoch,
            biometric_backup: BiometricBinding::default(),
        };
        write_atomic_0600(
            &self.recovery_path,
            &serde_json::to_vec_pretty(&rec_file).unwrap(),
        )?;
        write_atomic_0600(
            &self.auth_path,
            &serde_json::to_vec_pretty(&auth_file).unwrap(),
        )?;
        let _ = fs::remove_file(&self.pairing_path);
        self.failures.lock().unwrap().clear_on_success();
        Ok(AdminInitOutput {
            auth_epoch: next_epoch,
            recovery_code: new_recovery_code,
        })
    }

    /// Bumps `auth_epoch` after the caller has already verified admin credentials (used by CLI `admin lock-all`)
    /// so all active Web sessions and open SSE streams are immediately revoked on the next epoch sweep.
    pub fn bump_auth_epoch_verified(&self) -> Result<u64> {
        let _g = self.file_lock.lock().unwrap();
        let Some(mut auth_file) = self.load_auth_file_locked()? else {
            return Err(MavltBackupError::Security(
                "管理员认证文件尚未初始化或缺失".into(),
            ));
        };
        auth_file.auth_epoch = auth_file.auth_epoch.saturating_add(1).max(2);
        write_atomic_0600(
            &self.auth_path,
            &serde_json::to_vec_pretty(&auth_file).unwrap(),
        )?;
        if let Ok(Some(mut rec_file)) = self.load_recovery_file_locked() {
            rec_file.auth_epoch = auth_file.auth_epoch;
            let _ = write_atomic_0600(
                &self.recovery_path,
                &serde_json::to_vec_pretty(&rec_file).unwrap(),
            );
        }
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
        let pwd = password.to_string();
        tokio::task::spawn_blocking(move || store.verify_password_sync_inner(&pwd))
            .await
            .map_err(|e| MavltBackupError::Security(format!("auth verification task error: {e}")))?
    }

    /// Synchronous password verification (for CLI interactive authorization).
    pub fn verify_password_sync(&self, password: &str) -> Result<u64> {
        self.check_rate_limit()?;
        self.verify_password_sync_inner(password)
    }

    fn verify_password_sync_inner(&self, password: &str) -> Result<u64> {
        let auth_file = {
            let _g = self.file_lock.lock().unwrap();
            match self.load_auth_file_locked()? {
                Some(f) => f,
                None => {
                    if self.recovery_path.exists() {
                        return Err(MavltBackupError::Security(
                            "管理员认证文件丢失，请使用离线管理恢复码或已绑定 Touch ID 运行 `mavltbackup admin reset-password`".into(),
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
            self.failures.lock().unwrap().clear_on_success();
            Ok(auth_file.auth_epoch)
        } else {
            self.failures.lock().unwrap().record_failure();
            Err(MavltBackupError::Security("管理密码不正确".into()))
        }
    }

    /// Changes admin password after strictly re-verifying the current password.
    pub async fn change_password(
        &self,
        current_password: &str,
        new_password: &str,
    ) -> Result<u64> {
        self.verify_password_async(current_password).await?;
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

        let _g = self.file_lock.lock().unwrap();
        let mut auth_file = self.load_auth_file_locked()?.ok_or_else(|| {
            MavltBackupError::Security("管理员认证资料不可用".into())
        })?;
        auth_file.password_hash = new_hash;
        auth_file.password_updated_at = Utc::now().to_rfc3339();
        auth_file.auth_epoch = auth_file.auth_epoch.saturating_add(1);
        write_atomic_0600(
            &self.auth_path,
            &serde_json::to_vec_pretty(&auth_file).unwrap(),
        )?;
        self.sync_recovery_metadata_locked(&auth_file)?;
        Ok(auth_file.auth_epoch)
    }

    /// Enrolls macOS Touch ID key after re-verifying the current admin password.
    pub async fn enroll_biometric(
        &self,
        current_password: &str,
        provider: &dyn BiometricProvider,
    ) -> Result<BiometricBinding> {
        self.verify_password_async(current_password).await?;
        let key_tag = format!("io.mavltbackup.admin.touchid.{}", uuid::Uuid::new_v4().simple());
        let pubkey_b64 = provider
            .enroll(&key_tag)
            .map_err(|e| MavltBackupError::Security(e.to_string()))?;

        let _g = self.file_lock.lock().unwrap();
        let mut auth_file = self.load_auth_file_locked()?.ok_or_else(|| {
            MavltBackupError::Security("管理员认证资料不可用".into())
        })?;
        if let Some(old_tag) = auth_file.biometric.key_tag.as_deref() {
            let _ = provider.revoke(old_tag);
        }
        let binding = BiometricBinding {
            enabled: true,
            key_tag: Some(key_tag),
            pubkey_b64: Some(pubkey_b64),
            enrolled_at: Some(Utc::now().to_rfc3339()),
        };
        auth_file.biometric = binding.clone();
        write_atomic_0600(
            &self.auth_path,
            &serde_json::to_vec_pretty(&auth_file).unwrap(),
        )?;
        self.sync_recovery_metadata_locked(&auth_file)?;
        Ok(binding)
    }

    /// Revokes biometric binding after re-verifying current admin password.
    pub async fn revoke_biometric(
        &self,
        current_password: &str,
        provider: &dyn BiometricProvider,
    ) -> Result<u64> {
        self.verify_password_async(current_password).await?;
        let _g = self.file_lock.lock().unwrap();
        let mut auth_file = self.load_auth_file_locked()?.ok_or_else(|| {
            MavltBackupError::Security("管理员认证资料不可用".into())
        })?;
        if let Some(old_tag) = auth_file.biometric.key_tag.as_deref() {
            let _ = provider.revoke(old_tag);
        }
        auth_file.biometric = BiometricBinding::default();
        auth_file.auth_epoch = auth_file.auth_epoch.saturating_add(1);
        write_atomic_0600(
            &self.auth_path,
            &serde_json::to_vec_pretty(&auth_file).unwrap(),
        )?;
        self.sync_recovery_metadata_locked(&auth_file)?;
        Ok(auth_file.auth_epoch)
    }

    /// Authenticates via platform Touch ID (cryptographic signature over challenge+origin+page+purpose).
    pub async fn verify_biometric_challenge(
        &self,
        provider: Arc<dyn BiometricProvider>,
        reason: String,
        payload: Vec<u8>,
    ) -> std::result::Result<u64, BiometricError> {
        if let Err(wait) = self.failures.lock().unwrap().check_allowed() {
            return Err(BiometricError::Failed(format!(
                "尝试过于频繁，请在 {wait} 秒后重试"
            )));
        }
        let (key_tag, pubkey_b64, epoch) = {
            let _g = self.file_lock.lock().unwrap();
            let auth_file = self
                .load_auth_file_locked()
                .map_err(|e| BiometricError::Failed(e.to_string()))?
                .ok_or_else(|| BiometricError::Failed("管理员认证资料尚未初始化".into()))?;
            if !auth_file.biometric.is_usable() {
                return Err(BiometricError::Unavailable(
                    "尚未绑定指纹验证，请先使用管理密码登录并在安全中心绑定".into(),
                ));
            }
            let tag = auth_file
                .biometric
                .key_tag
                .ok_or_else(|| BiometricError::Failed("指纹密钥标识缺失".into()))?;
            let pk = auth_file
                .biometric
                .pubkey_b64
                .ok_or_else(|| BiometricError::Failed("指纹公钥缺失".into()))?;
            (tag, pk, auth_file.auth_epoch)
        };

        let verify_result = tokio::task::spawn_blocking(move || {
            let sig_b64 = provider.authenticate_and_sign(&key_tag, &reason, &payload)?;
            provider.verify_signature(&pubkey_b64, &payload, &sig_b64)?;
            Ok::<(), BiometricError>(())
        })
        .await
        .map_err(|e| BiometricError::Failed(format!("biometric worker error: {e}")))?;

        match verify_result {
            Ok(()) => {
                self.failures.lock().unwrap().clear_on_success();
                Ok(epoch)
            }
            Err(e) => {
                if !matches!(e, BiometricError::Cancelled) {
                    self.failures.lock().unwrap().record_failure();
                }
                Err(e)
            }
        }
    }

    fn check_rate_limit(&self) -> Result<()> {
        match self.failures.lock().unwrap().check_allowed() {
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
                "检测到既有管理恢复校验资料，禁止免验证重新初始化；请使用离线管理恢复码或已绑定 Touch ID 运行 `mavltbackup admin reset-password`".into(),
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
            biometric_backup: auth_file.biometric.clone(),
        };
        write_atomic_0600(
            &self.recovery_path,
            &serde_json::to_vec_pretty(&rec_file).unwrap(),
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

    fn find_usable_biometric_binding_locked(&self) -> Option<BiometricBinding> {
        if let Ok(Some(auth)) = self.load_auth_file_locked() {
            if auth.biometric.is_usable() {
                return Some(auth.biometric);
            }
        }
        if let Ok(Some(rec)) = self.load_recovery_file_locked() {
            if rec.biometric_backup.is_usable() {
                return Some(rec.biometric_backup);
            }
        }
        None
    }

    fn load_auth_file_locked(&self) -> Result<Option<AdminAuthFile>> {
        if !self.auth_path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&self.auth_path).map_err(|e| {
            MavltBackupError::Security(format!("管理员认证资料不可读取: {e}"))
        })?;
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
        let raw = fs::read_to_string(&self.recovery_path).map_err(|e| {
            MavltBackupError::Security(format!("管理恢复校验文件不可读取: {e}"))
        })?;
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
    let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4().simple()));
    fs::write(&tmp, bytes)?;
    platform::harden_file_permissions(&tmp)?;
    fs::rename(&tmp, path)?;
    platform::harden_file_permissions(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::biometric::{
        build_biometric_signing_payload, SimulatedBiometricBehavior, SimulatedBiometricProvider,
    };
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
            assert!(store.verify_password_async("WrongPassword123").await.is_err());
        }
        let throttled = store.verify_password_async("StrongAdminPass!2026").await;
        assert!(
            throttled.is_err() && throttled.unwrap_err().to_string().contains("临时锁定"),
            "brute-force attempts must trigger temporary lockout"
        );
    }

    #[tokio::test]
    async fn test_s1_verified_admin_recovery_methods_corruption_replay_and_unavailable_refusal() {
        let dir = TempDir::new().unwrap();
        let store = AdminAuthStore::in_data_dir(dir.path());
        let no_bio = SimulatedBiometricProvider::new(false);
        let sim_bio = Arc::new(SimulatedBiometricProvider::new(true));

        // 1. Fresh uninitialized: recovery MUST refuse when no auth/recovery material exists
        assert!(store
            .recover_password_with_recovery_code("MVB-ADMIN-RK1-fake", "NewPass#2026!", &no_bio)
            .is_err());
        assert!(store
            .recover_password_with_current_password("any", "NewPass#2026!", &no_bio)
            .is_err());
        assert!(store
            .recover_password_with_biometric(sim_bio.as_ref(), "NewPass#2026!")
            .is_err());

        // 2. First-time init succeeds ONCE and issues single-use offline Admin Recovery Code
        let init = store.init_password_local("FirstAdmin#2026!").unwrap();
        assert_eq!(init.auth_epoch, 1);
        assert!(init.recovery_code.starts_with(ADMIN_RECOVERY_PREFIX));
        // Second init MUST fail (no silent overwrite!)
        assert!(store.init_password_local("SilentTakeover#2026!").is_err());

        // Backup decryption key (`MVB-RK1-...`) MUST be explicitly rejected for admin recovery
        let backup_key = crate::security::backup_crypto::BackupRecoveryKey::generate();
        let wrong_kind = store.recover_password_with_recovery_code(
            &backup_key.to_recovery_string(),
            "NewAdmin#2026!",
            &no_bio,
        );
        assert!(
            wrong_kind.is_err()
                && wrong_kind.unwrap_err().to_string().contains("备份文件解密恢复密钥")
        );

        // 3. Enroll simulated Touch ID -> delete `admin_auth.json` to simulate auth file deletion/corruption!
        store
            .enroll_biometric("FirstAdmin#2026!", sim_bio.as_ref())
            .await
            .unwrap();
        fs::remove_file(store.auth_path()).unwrap();
        // Missing `admin_auth.json` while `admin_recovery.json` exists MUST report Corrupted (NOT Uninitialized!)
        assert!(matches!(store.state(), AdminAuthState::Corrupted(_)));
        assert!(store.init_password_local("HijackAfterDelete#2026!").is_err());

        // 4. Touch ID recovery fails when device has no Touch ID or user cancels, succeeds when verified!
        assert!(store
            .recover_password_with_biometric(&no_bio, "SecondAdmin#2026!")
            .is_err());
        sim_bio.set_behavior(SimulatedBiometricBehavior::Cancel);
        assert!(store
            .recover_password_with_biometric(sim_bio.as_ref(), "SecondAdmin#2026!")
            .is_err());
        sim_bio.set_behavior(SimulatedBiometricBehavior::Approve);
        let rec_via_bio = store
            .recover_password_with_biometric(sim_bio.as_ref(), "SecondAdmin#2026!")
            .unwrap();
        assert_eq!(rec_via_bio.auth_epoch, 2);
        // Old recovery code was rotated & old Touch ID binding was revoked!
        assert!(store
            .recover_password_with_recovery_code(&init.recovery_code, "ReplayPass#2026!", &no_bio)
            .is_err());
        assert!(store
            .recover_password_with_biometric(sim_bio.as_ref(), "ReplayBio#2026!")
            .is_err());

        // 5. Corrupt `admin_auth.json` -> recover via single-use offline recovery code -> succeeds ONCE & cannot replay!
        fs::write(store.auth_path(), b"{corrupted").unwrap();
        assert!(matches!(store.state(), AdminAuthState::Corrupted(_)));
        let rec_via_code = store
            .recover_password_with_recovery_code(
                &rec_via_bio.recovery_code,
                "ThirdAdmin#2026!",
                &no_bio,
            )
            .unwrap();
        assert_eq!(rec_via_code.auth_epoch, 3);
        assert_eq!(
            store.verify_password_sync("ThirdAdmin#2026!").unwrap(),
            3
        );
        // Replaying consumed recovery code MUST fail
        assert!(store
            .recover_password_with_recovery_code(
                &rec_via_bio.recovery_code,
                "FourthAdmin#2026!",
                &no_bio,
            )
            .is_err());

        // 6. Corrupt BOTH `admin_auth.json` AND `admin_recovery.json` -> verification unavailable -> MUST refuse!
        fs::write(store.auth_path(), b"{broken").unwrap();
        fs::write(store.recovery_path(), b"{broken").unwrap();
        assert!(store
            .recover_password_with_recovery_code(
                &rec_via_code.recovery_code,
                "NoSilentReset#2026!",
                &no_bio,
            )
            .is_err());
    }

    #[tokio::test]
    async fn test_s3_biometric_enroll_sign_cancel_and_revoke_require_reauth() {
        let dir = TempDir::new().unwrap();
        let store = AdminAuthStore::in_data_dir(dir.path());
        store.init_password_local("AdminSecret#2026").unwrap();

        let mock = Arc::new(SimulatedBiometricProvider::new(true));
        // Wrong password cannot enroll
        assert!(store
            .enroll_biometric("WrongPass#9999", mock.as_ref())
            .await
            .is_err());
        // Valid password enrolls
        let binding = store
            .enroll_biometric("AdminSecret#2026", mock.as_ref())
            .await
            .unwrap();
        assert!(binding.enabled);

        let payload = build_biometric_signing_payload(
            "login",
            "http://127.0.0.1:18790",
            "page-1",
            "chal-abc",
        );
        // Success path
        assert!(store
            .verify_biometric_challenge(mock.clone(), "Unlock".into(), payload.clone())
            .await
            .is_ok());

        // Cancel stays locked
        mock.set_behavior(SimulatedBiometricBehavior::Cancel);
        assert_eq!(
            store
                .verify_biometric_challenge(mock.clone(), "Unlock".into(), payload.clone())
                .await,
            Err(BiometricError::Cancelled)
        );

        // Failure stays locked
        mock.set_behavior(SimulatedBiometricBehavior::Fail);
        assert!(matches!(
            store
                .verify_biometric_challenge(mock.clone(), "Unlock".into(), payload.clone())
                .await,
            Err(BiometricError::Failed(_))
        ));

        // Revoke requires password re-auth and disables biometric
        assert!(store
            .revoke_biometric("WrongPass#9999", mock.as_ref())
            .await
            .is_err());
        let epoch2 = store
            .revoke_biometric("AdminSecret#2026", mock.as_ref())
            .await
            .unwrap();
        assert_eq!(epoch2, 2);
        mock.set_behavior(SimulatedBiometricBehavior::Approve);
        assert!(matches!(
            store
                .verify_biometric_challenge(mock.clone(), "Unlock".into(), payload)
                .await,
            Err(BiometricError::Unavailable(_))
        ));
    }
}
