use crate::common::sync::MutexExt;
use crate::config::SecurityConfig;
use crate::error::{MavltBackupError, Result};
use crate::platform;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tracing::{debug, warn};
use zeroize::{Zeroize, ZeroizeOnDrop};

const KEYRING_SERVICE: &str = "io.mavltbackup.secrets";
const VAULT_VERSION: u32 = 1;
const INSTANCE_ID_FILE: &str = "instance_id";

/// Pluggable keyring backend trait (defaults to real OS keyring; allows deterministic isolation
/// and access-denial testing without touching the developer's real macOS Keychain).
pub trait KeyringBackend: Send + Sync {
    fn get_password(&self, service: &str, account: &str) -> Result<String>;
    fn set_password(&self, service: &str, account: &str, secret: &str) -> Result<()>;
    fn delete_credential(&self, service: &str, account: &str) -> Result<()>;
}

pub struct OsKeyringBackend;

impl KeyringBackend for OsKeyringBackend {
    fn get_password(&self, service: &str, account: &str) -> Result<String> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| MavltBackupError::Secret(format!("keyring init failed: {e}")))?;
        entry
            .get_password()
            .map_err(|e| MavltBackupError::Secret(format!("keyring lookup failed: {e}")))
    }

    fn set_password(&self, service: &str, account: &str, secret: &str) -> Result<()> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| MavltBackupError::Secret(format!("keyring init failed: {e}")))?;
        entry
            .set_password(secret)
            .map_err(|e| MavltBackupError::Secret(format!("keyring save failed: {e}")))
    }

    fn delete_credential(&self, service: &str, account: &str) -> Result<()> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| MavltBackupError::Secret(format!("keyring init failed: {e}")))?;
        entry
            .delete_credential()
            .map_err(|e| MavltBackupError::Secret(format!("keyring delete failed: {e}")))
    }
}

/// Deterministic in-memory keyring backend for multi-instance & access-denial isolation tests.
#[derive(Clone, Default)]
pub struct SimulatedKeyringBackend {
    entries: Arc<Mutex<BTreeMap<(String, String), String>>>,
    deny_all: Arc<AtomicBool>,
}

impl SimulatedKeyringBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_denied(&self, denied: bool) {
        self.deny_all.store(denied, Ordering::SeqCst);
    }

    pub fn all_accounts(&self) -> Vec<String> {
        self.entries
            .lock_unpoisoned()
            .keys()
            .map(|(_, a)| a.clone())
            .collect()
    }
}

impl KeyringBackend for SimulatedKeyringBackend {
    fn get_password(&self, service: &str, account: &str) -> Result<String> {
        if self.deny_all.load(Ordering::SeqCst) {
            return Err(MavltBackupError::Secret(
                "OS keyring access denied by system policy".into(),
            ));
        }
        self.entries
            .lock_unpoisoned()
            .get(&(service.to_string(), account.to_string()))
            .cloned()
            .ok_or_else(|| MavltBackupError::Secret("keyring entry not found".into()))
    }

    fn set_password(&self, service: &str, account: &str, secret: &str) -> Result<()> {
        if self.deny_all.load(Ordering::SeqCst) {
            return Err(MavltBackupError::Secret(
                "OS keyring access denied by system policy".into(),
            ));
        }
        self.entries.lock_unpoisoned().insert(
            (service.to_string(), account.to_string()),
            secret.to_string(),
        );
        Ok(())
    }

    fn delete_credential(&self, service: &str, account: &str) -> Result<()> {
        if self.deny_all.load(Ordering::SeqCst) {
            return Err(MavltBackupError::Secret(
                "OS keyring access denied by system policy".into(),
            ));
        }
        self.entries
            .lock_unpoisoned()
            .remove(&(service.to_string(), account.to_string()));
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretStoragePosture {
    pub instance_id: String,
    pub use_os_keyring: bool,
    pub effective_backend_type: String,
    pub master_key_source: String,
    pub vault_exists: bool,
    pub risk_note: String,
}

/// Wrapper for sensitive secret material that is automatically zeroized on drop
/// and never prints raw secret text in logs or debug output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(val: impl Into<String>) -> Self {
        Self(val.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretBackend {
    Keyring,
    Vault,
}

#[derive(Serialize, Deserialize)]
struct EncryptedVaultFile {
    version: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Default, Serialize, Deserialize)]
struct VaultPayload {
    entries: BTreeMap<String, String>,
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        for v in self.entries.values_mut() {
            v.zeroize();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VaultFileStat {
    len: u64,
    modified_secs: i64,
    modified_nanos: u32,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VaultCacheKey {
    vault_stat: VaultFileStat,
    key_file_stat: Option<VaultFileStat>,
    env_key_digest: Option<[u8; 32]>,
}

fn file_stat_for_cache(path: &Path) -> Option<VaultFileStat> {
    let meta = fs::metadata(path).ok()?;
    let dur = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    Some(VaultFileStat {
        len: meta.len(),
        modified_secs: dur.map(|d| d.as_secs() as i64).unwrap_or(0),
        modified_nanos: dur.map(|d| d.subsec_nanos()).unwrap_or(0),
        #[cfg(unix)]
        dev: std::os::unix::fs::MetadataExt::dev(&meta),
        #[cfg(unix)]
        ino: std::os::unix::fs::MetadataExt::ino(&meta),
    })
}

type VaultCacheEntry = (VaultCacheKey, BTreeMap<String, SecretString>);

/// Instance-isolated three-tier secret resolver:
/// 1. `keyring:<name>` -> Native OS Keyring namespaced by per-data-dir `instance_id` (NEVER silently falls back to vault!)
/// 2. `vault:<name>`   -> AES-256-GCM + Argon2id local encrypted vault (0600)
/// 3. `env:<VAR>`      -> Environment variable (local config only; rejected on Web API)
/// 4. `file:<path>`    -> Secret file on disk (local config only; rejected on Web API)
#[derive(Clone)]
pub struct SecretStore {
    use_os_keyring: bool,
    vault_path: PathBuf,
    master_key_env: String,
    instance_id: String,
    keyring_backend: Arc<dyn KeyringBackend>,
    // Process-scoped ZeroizeOnDrop read-through cache to avoid hammering OS Keychain on every patrol/run.
    keyring_cache: Arc<Mutex<BTreeMap<String, SecretString>>>,
    // Stat-keyed ZeroizeOnDrop cache for decrypted vault entries (avoids repeated Argon2id on Tokio threads).
    vault_cache: Arc<Mutex<Option<VaultCacheEntry>>>,
    // Present only on the short-lived clone used by a single SSH draft test.
    draft_secrets: BTreeMap<String, SecretString>,
}

fn load_or_create_instance_id(vault_path: &Path) -> String {
    let dir = vault_path.parent().unwrap_or_else(|| Path::new("."));
    let id_file = dir.join(INSTANCE_ID_FILE);
    if let Ok(raw) = fs::read_to_string(&id_file) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.len() <= 64 {
            return trimmed.to_string();
        }
    }
    let fresh = uuid::Uuid::new_v4().simple().to_string();
    let _ = platform::harden_dir_permissions(dir);
    match platform::create_private_file(&id_file) {
        Ok(mut f) => {
            let _ = std::io::Write::write_all(&mut f, format!("{fresh}\n").as_bytes());
            fresh
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Ok(raw) = fs::read_to_string(&id_file) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() && trimmed.len() <= 64 {
                    return trimmed.to_string();
                }
            }
            fresh
        }
        Err(_) => fresh,
    }
}

impl SecretStore {
    pub fn from_config(sec: &SecurityConfig, vault_path: PathBuf) -> Self {
        let instance_id = load_or_create_instance_id(&vault_path);
        Self {
            use_os_keyring: sec.use_os_keyring,
            vault_path,
            master_key_env: sec
                .vault_master_key_env
                .clone()
                .unwrap_or_else(|| "MAVLTBACKUP_VAULT_KEY".to_string()),
            instance_id,
            keyring_backend: Arc::new(OsKeyringBackend),
            keyring_cache: Arc::new(Mutex::new(BTreeMap::new())),
            vault_cache: Arc::new(Mutex::new(None)),
            draft_secrets: BTreeMap::new(),
        }
    }

    pub fn new_vault_only(vault_path: PathBuf) -> Self {
        let instance_id = load_or_create_instance_id(&vault_path);
        Self {
            use_os_keyring: false,
            vault_path,
            master_key_env: "MAVLTBACKUP_VAULT_KEY".to_string(),
            instance_id,
            keyring_backend: Arc::new(OsKeyringBackend),
            keyring_cache: Arc::new(Mutex::new(BTreeMap::new())),
            vault_cache: Arc::new(Mutex::new(None)),
            draft_secrets: BTreeMap::new(),
        }
    }

    /// Creates a `SecretStore` backed by an injectable `KeyringBackend` (for isolated tests).
    pub fn with_keyring_backend(
        vault_path: PathBuf,
        use_os_keyring: bool,
        backend: Arc<dyn KeyringBackend>,
    ) -> Self {
        let instance_id = load_or_create_instance_id(&vault_path);
        Self {
            use_os_keyring,
            vault_path,
            master_key_env: "MAVLTBACKUP_VAULT_KEY".to_string(),
            instance_id,
            keyring_backend: backend,
            keyring_cache: Arc::new(Mutex::new(BTreeMap::new())),
            vault_cache: Arc::new(Mutex::new(None)),
            draft_secrets: BTreeMap::new(),
        }
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Request-local references use a separate namespace, never shadowing stored credentials.
    pub(crate) fn with_draft_secrets(&self, draft_secrets: BTreeMap<String, SecretString>) -> Self {
        Self {
            draft_secrets,
            ..self.clone()
        }
    }

    fn scoped_keyring_account(&self, name: &str) -> String {
        format!("inst:{}:{name}", self.instance_id)
    }

    pub fn inspect_storage_posture(&self) -> SecretStoragePosture {
        let env_set = std::env::var(&self.master_key_env)
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let vault_exists = self.vault_path.exists();
        let (effective_backend_type, master_key_source, risk_note) = if self.use_os_keyring {
            (
                "os_keyring_primary".to_string(),
                if env_set {
                    format!("os_keyring + env:{}", self.master_key_env)
                } else {
                    "os_keyring (instance-namespaced)".to_string()
                },
                "优先使用本机系统钥匙串并按数据目录实例隔离，钥匙串不可用时拒绝静默回退落盘"
                    .to_string(),
            )
        } else if env_set {
            (
                "vault_external_master_key".to_string(),
                format!("env:{}", self.master_key_env),
                "本地 AES-256-GCM 加密库由外部环境变量主密钥保护（不落盘主密钥文件）".to_string(),
            )
        } else {
            (
                "vault_local_key_file".to_string(),
                "local_0600_key_file".to_string(),
                format!(
                    "本地加密库使用同目录 0600 随机主密钥文件（同一 OS 用户具备解封风险）；建议启用系统钥匙串或配置独立 {}",
                    self.master_key_env
                ),
            )
        };
        SecretStoragePosture {
            instance_id: self.instance_id.clone(),
            use_os_keyring: self.use_os_keyring,
            effective_backend_type,
            master_key_source,
            vault_exists,
            risk_note,
        }
    }

    /// Resolves a secret reference string (`keyring:<name>`, `vault:<name>`, `env:<VAR>`, `file:<path>`).
    /// Strict no-silent-fallback: `keyring:` NEVER silently falls back to `vault:` or another instance!
    pub fn resolve(&self, reference: &str) -> Result<SecretString> {
        let trimmed = reference.trim();
        if trimmed.is_empty() {
            return Err(MavltBackupError::Secret("empty secret reference".into()));
        }

        if let Some(slot) = trimmed.strip_prefix("draft:") {
            return self.draft_secrets.get(slot).cloned().ok_or_else(|| {
                MavltBackupError::Secret("temporary SSH credential is unavailable".into())
            });
        }

        if let Some(var) = trimmed.strip_prefix("env:") {
            let val = std::env::var(var).map_err(|_| {
                MavltBackupError::Secret(format!(
                    "environment variable '{var}' referenced by '{trimmed}' is not set"
                ))
            })?;
            return Ok(SecretString::new(val));
        }

        if let Some(path_str) = trimmed.strip_prefix("file:") {
            let path = crate::config::expand_tilde_str(path_str);
            if let Some(w) = platform::check_private_key_permissions(&path) {
                warn!("secret file permission warning: {w}");
            }
            let content = fs::read_to_string(&path).map_err(|e| {
                MavltBackupError::Secret(format!(
                    "failed to read secret file '{}': {e}",
                    path.display()
                ))
            })?;
            return Ok(SecretString::new(
                content.trim_end_matches(&['\r', '\n'][..]).to_string(),
            ));
        }

        if let Some(name) = trimmed.strip_prefix("keyring:") {
            if !self.use_os_keyring {
                return Err(MavltBackupError::Secret(format!(
                    "secret '{trimmed}' requires OS keyring, which is disabled (refusing silent fallback to local vault)"
                )));
            }
            return self.get_from_keyring(name);
        }

        if let Some(name) = trimmed.strip_prefix("vault:") {
            return self.get_from_vault(name);
        }

        // Bare key name: honor configured backend strictly without cross-backend silent fallback
        if self.use_os_keyring {
            return self.get_from_keyring(trimmed);
        }
        self.get_from_vault(trimmed)
    }

    /// Checks whether a secret name currently exists in the target backend (used to prevent silent overwrite).
    pub fn exists(&self, name: &str) -> bool {
        if self.use_os_keyring && self.get_from_keyring(name).is_ok() {
            return true;
        }
        self.get_from_vault(name).is_ok()
    }

    /// Reads an existing raw secret value for rollback snapshot (if present).
    pub fn try_get_snapshot(
        &self,
        name: &str,
        prefer_vault: bool,
    ) -> Option<(SecretBackend, SecretString)> {
        if !prefer_vault && self.use_os_keyring {
            if let Ok(s) = self.get_from_keyring(name) {
                return Some((SecretBackend::Keyring, s));
            }
        }
        if let Ok(s) = self.get_from_vault(name) {
            return Some((SecretBackend::Vault, s));
        }
        None
    }

    /// Stores a secret in the requested backend.
    /// strict isolation: when OS keyring is enabled & `prefer_vault == false`, a keyring failure
    /// returns an error instead of silently writing secrets to local disk!
    pub fn set(
        &self,
        name: &str,
        value: &SecretString,
        prefer_vault: bool,
    ) -> Result<SecretBackend> {
        validate_secret_name(name)?;
        if !prefer_vault && self.use_os_keyring {
            self.set_in_keyring(name, value).map_err(|e| {
                MavltBackupError::Secret(format!(
                    "系统钥匙串不可用或拒绝访问（{e}），已拒绝静默回退写入本地文件；如确认使用本地加密库，请显式勾选本地加密库并配置独立主密钥"
                ))
            })?;
            debug!(instance_id = %self.instance_id, "stored secret '{name}' in instance-isolated OS keyring");
            return Ok(SecretBackend::Keyring);
        }
        self.set_in_vault(name, value)?;
        Ok(SecretBackend::Vault)
    }

    pub fn delete(&self, name: &str) -> Result<bool> {
        let mut deleted = false;
        if self.use_os_keyring {
            let acct = self.scoped_keyring_account(name);
            let existed_in_cache = self.keyring_cache.lock_unpoisoned().remove(&acct).is_some();
            if existed_in_cache
                || self
                    .keyring_backend
                    .get_password(KEYRING_SERVICE, &acct)
                    .is_ok()
            {
                self.keyring_backend
                    .delete_credential(KEYRING_SERVICE, &acct)?;
                deleted = true;
            }
        }
        if self.vault_path.exists() {
            let _vlock = self.lock_vault_exclusive()?;
            let mut payload = self.load_vault_payload()?;
            if payload.entries.remove(name).is_some() {
                self.save_vault_payload(&payload)?;
                *self.vault_cache.lock_unpoisoned() = None;
                deleted = true;
            }
        }
        Ok(deleted)
    }

    pub fn list_vault_keys(&self) -> Result<Vec<String>> {
        if !self.vault_path.exists() {
            *self.vault_cache.lock_unpoisoned() = None;
            return Ok(Vec::new());
        }
        let entries = self.load_vault_entries_cached()?;
        Ok(entries.keys().cloned().collect())
    }

    /// Evicts all in-memory OS Keyring and encrypted-vault cached secrets (each `SecretString` zeroizes on drop).
    /// Called on manual lock-all, OS screen-lock/sleep, password rotation, and shutdown.
    pub fn clear_keyring_cache(&self) {
        self.keyring_cache.lock_unpoisoned().clear();
        *self.vault_cache.lock_unpoisoned() = None;
    }

    fn get_from_keyring(&self, name: &str) -> Result<SecretString> {
        let acct = self.scoped_keyring_account(name);
        if let Some(cached) = self.keyring_cache.lock_unpoisoned().get(&acct) {
            return Ok(cached.clone());
        }
        let val = self.keyring_backend.get_password(KEYRING_SERVICE, &acct)?;
        let secret = SecretString::new(val);
        self.keyring_cache
            .lock_unpoisoned()
            .insert(acct, secret.clone());
        Ok(secret)
    }

    fn set_in_keyring(&self, name: &str, value: &SecretString) -> Result<()> {
        let acct = self.scoped_keyring_account(name);
        self.keyring_backend
            .set_password(KEYRING_SERVICE, &acct, value.expose())?;
        self.keyring_cache
            .lock_unpoisoned()
            .insert(acct, value.clone());
        Ok(())
    }

    fn current_vault_cache_key(&self) -> Option<VaultCacheKey> {
        let vault_stat = file_stat_for_cache(&self.vault_path)?;
        let key_file_stat = file_stat_for_cache(&vault_key_path(&self.vault_path));
        let env_key_digest = std::env::var(&self.master_key_env)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|mut v| {
                use sha2::{Digest, Sha256};
                let d: [u8; 32] = Sha256::digest(v.as_bytes()).into();
                v.zeroize();
                d
            });
        Some(VaultCacheKey {
            vault_stat,
            key_file_stat,
            env_key_digest,
        })
    }

    fn load_vault_entries_cached(&self) -> Result<BTreeMap<String, SecretString>> {
        if let Some(cache_key) = self.current_vault_cache_key() {
            if let Some((cached_key, cached_map)) = self.vault_cache.lock_unpoisoned().as_ref() {
                if cached_key == &cache_key {
                    return Ok(cached_map.clone());
                }
            }
        }
        let _vlock = self.lock_vault_shared()?;
        let cache_key = self.current_vault_cache_key();
        let payload = self.load_vault_payload()?;
        let map: BTreeMap<String, SecretString> = payload
            .entries
            .iter()
            .map(|(k, v)| (k.clone(), SecretString::new(v.clone())))
            .collect();
        if let Some(k) = cache_key {
            *self.vault_cache.lock_unpoisoned() = Some((k, map.clone()));
        }
        Ok(map)
    }

    fn get_from_vault(&self, name: &str) -> Result<SecretString> {
        let entries = self.load_vault_entries_cached()?;
        entries.get(name).cloned().ok_or_else(|| {
            MavltBackupError::Secret(format!(
                "secret '{name}' not found in encrypted vault '{}'",
                self.vault_path.display()
            ))
        })
    }

    fn set_in_vault(&self, name: &str, value: &SecretString) -> Result<()> {
        let _vlock = self.lock_vault_exclusive()?;
        let mut payload = if self.vault_path.exists() {
            self.load_vault_payload()?
        } else {
            VaultPayload::default()
        };
        payload
            .entries
            .insert(name.to_string(), value.expose().to_string());
        let res = self.save_vault_payload(&payload);
        *self.vault_cache.lock_unpoisoned() = None;
        res
    }

    fn lock_vault_shared(&self) -> Result<fs::File> {
        if let Some(parent) = self.vault_path.parent() {
            platform::harden_dir_permissions(parent)?;
        }
        let lock_path = vault_lock_path(&self.vault_path);
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| {
                MavltBackupError::Secret(format!(
                    "failed opening vault lock '{}': {e}",
                    lock_path.display()
                ))
            })?;
        file.lock_shared().map_err(|e| {
            MavltBackupError::Secret(format!(
                "failed shared-locking vault '{}': {e}",
                lock_path.display()
            ))
        })?;
        Ok(file)
    }

    fn lock_vault_exclusive(&self) -> Result<fs::File> {
        use fs2::FileExt;
        if let Some(parent) = self.vault_path.parent() {
            platform::harden_dir_permissions(parent)?;
        }
        let lock_path = vault_lock_path(&self.vault_path);
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| {
                MavltBackupError::Secret(format!(
                    "failed opening vault lock '{}': {e}",
                    lock_path.display()
                ))
            })?;
        file.lock_exclusive().map_err(|e| {
            MavltBackupError::Secret(format!(
                "failed locking vault '{}': {e}",
                lock_path.display()
            ))
        })?;
        Ok(file)
    }

    fn master_material(&self, create_if_missing: bool) -> Result<SecretString> {
        // 1. Explicit master key from environment variable (ideal for headless systemd/Docker)
        if let Ok(env_key) = std::env::var(&self.master_key_env) {
            if !env_key.trim().is_empty() {
                return Ok(SecretString::new(env_key));
            }
        }

        // 2. Machine-local 0600 random key file next to the vault
        let key_file = vault_key_path(&self.vault_path);
        if key_file.exists() {
            let raw = zeroize::Zeroizing::new(fs::read_to_string(&key_file).map_err(|e| {
                MavltBackupError::Secret(format!(
                    "failed to read vault key '{}': {e}",
                    key_file.display()
                ))
            })?);
            return Ok(SecretString::new(raw.trim().to_string()));
        }
        if !create_if_missing {
            return Err(MavltBackupError::Secret(format!(
                "missing vault master key: restore '{}' or export {}",
                key_file.display(),
                self.master_key_env
            )));
        }

        if let Some(parent) = key_file.parent() {
            platform::harden_dir_permissions(parent)?;
        }
        let mut raw_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw_bytes);
        let encoded = B64.encode(raw_bytes);
        raw_bytes.zeroize();
        std::io::Write::write_all(
            &mut platform::create_private_file(&key_file)?,
            encoded.as_bytes(),
        )?;
        Ok(SecretString::new(encoded))
    }

    fn derive_aes_key(master: &SecretString, salt: &[u8]) -> Result<[u8; 32]> {
        let mut key = [0u8; 32];
        Argon2::default()
            .hash_password_into(master.expose().as_bytes(), salt, &mut key)
            .map_err(|e| MavltBackupError::Secret(format!("argon2 key derivation failed: {e}")))?;
        Ok(key)
    }

    fn load_vault_payload(&self) -> Result<VaultPayload> {
        let raw = fs::read_to_string(&self.vault_path).map_err(|e| {
            MavltBackupError::Secret(format!(
                "failed to open encrypted vault '{}': {e}",
                self.vault_path.display()
            ))
        })?;
        let env: EncryptedVaultFile = serde_json::from_str(&raw)
            .map_err(|e| MavltBackupError::Secret(format!("corrupted vault header: {e}")))?;
        if env.version != VAULT_VERSION {
            return Err(MavltBackupError::Secret(format!(
                "unsupported vault version {}",
                env.version
            )));
        }

        let salt = B64
            .decode(&env.salt_b64)
            .map_err(|e| MavltBackupError::Secret(format!("invalid vault salt: {e}")))?;
        if salt.len() < 8 || salt.len() > 64 {
            return Err(MavltBackupError::Secret(format!(
                "invalid vault salt length: {} bytes",
                salt.len()
            )));
        }
        let nonce_bytes = B64
            .decode(&env.nonce_b64)
            .map_err(|e| MavltBackupError::Secret(format!("invalid vault nonce: {e}")))?;
        if nonce_bytes.len() != 12 {
            return Err(MavltBackupError::Secret(format!(
                "invalid vault AES-GCM nonce length: {} bytes (expected 12)",
                nonce_bytes.len()
            )));
        }
        let ciphertext = B64
            .decode(&env.ciphertext_b64)
            .map_err(|e| MavltBackupError::Secret(format!("invalid vault ciphertext: {e}")))?;

        let master = self.master_material(false)?;
        let mut key = Self::derive_aes_key(&master, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| MavltBackupError::Secret(format!("cipher init error: {e}")))?;
        key.zeroize();

        let mut plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|_| {
                MavltBackupError::Secret(
                    "failed to decrypt vault (wrong master key or tampered vault file)".into(),
                )
            })?;

        let payload_res = serde_json::from_slice::<VaultPayload>(&plaintext)
            .map_err(|e| MavltBackupError::Secret(format!("invalid vault JSON payload: {e}")));
        plaintext.zeroize();
        payload_res
    }

    fn save_vault_payload(&self, payload: &VaultPayload) -> Result<()> {
        if let Some(parent) = self.vault_path.parent() {
            platform::harden_dir_permissions(parent)?;
        }
        let master = self.master_material(true)?;
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

        let mut key = Self::derive_aes_key(&master, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| MavltBackupError::Secret(format!("cipher init error: {e}")))?;
        key.zeroize();

        let mut plaintext = serde_json::to_vec(payload)
            .map_err(|e| MavltBackupError::Secret(format!("failed to serialize vault: {e}")))?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .map_err(|e| MavltBackupError::Secret(format!("vault encryption failed: {e}")))?;
        plaintext.zeroize();

        let file_obj = EncryptedVaultFile {
            version: VAULT_VERSION,
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(ciphertext),
        };
        let encoded = serde_json::to_string_pretty(&file_obj)
            .map_err(|e| MavltBackupError::Secret(format!("failed to encode vault file: {e}")))?;

        platform::write_private_atomic(&self.vault_path, encoded.as_bytes())?;
        Ok(())
    }
}

fn vault_key_path(vault_path: &Path) -> PathBuf {
    let mut name = vault_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "secrets.vault".to_string());
    name.push_str(".key");
    vault_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".{name}"))
}

fn vault_lock_path(vault_path: &Path) -> PathBuf {
    let mut name = vault_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "secrets.vault".to_string());
    name.push_str(".lock");
    vault_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".{name}"))
}

fn validate_secret_name(name: &str) -> Result<()> {
    if name.trim().is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(MavltBackupError::Validation(format!(
            "secret name '{name}' must contain only [a-zA-Z0-9._-]"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn draft_secrets_are_scoped_and_never_replace_saved_credentials() {
        let tmp = TempDir::new().unwrap();
        let keyring = Arc::new(SimulatedKeyringBackend::new());
        let store =
            SecretStore::with_keyring_backend(tmp.path().join("vault"), true, keyring.clone());
        store
            .set("password", &SecretString::new("saved"), false)
            .unwrap();
        let draft = store.with_draft_secrets(BTreeMap::from([(
            "password".to_owned(),
            SecretString::new("temporary"),
        )]));
        assert_eq!(
            draft.resolve("draft:password").unwrap().expose(),
            "temporary"
        );
        assert_eq!(draft.resolve("keyring:password").unwrap().expose(), "saved");
        assert!(store.resolve("draft:password").is_err());
        assert!(draft.resolve("draft:other").is_err());
        assert_eq!(keyring.all_accounts().len(), 1);
        assert!(!tmp.path().join("vault").exists());
    }

    #[test]
    fn test_secret_string_redaction() {
        let s = SecretString::new("super-secret-password");
        assert_eq!(format!("{s}"), "[REDACTED]");
        assert_eq!(format!("{s:?}"), "SecretString([REDACTED])");
        assert_eq!(s.expose(), "super-secret-password");
    }

    #[test]
    fn test_encrypted_vault_roundtrip() {
        let dir = TempDir::new().unwrap();
        let store = SecretStore::new_vault_only(dir.path().join("secrets.vault"));
        let backend = store
            .set("prod-db", &SecretString::new("P@ssw0rd!"), true)
            .unwrap();
        assert_eq!(backend, SecretBackend::Vault);

        let resolved = store.resolve("vault:prod-db").unwrap();
        assert_eq!(resolved.expose(), "P@ssw0rd!");

        // Raw file must NOT contain plaintext secret
        let raw = fs::read_to_string(dir.path().join("secrets.vault")).unwrap();
        assert!(!raw.contains("P@ssw0rd!"));

        assert_eq!(store.list_vault_keys().unwrap(), vec!["prod-db"]);
        assert!(store.delete("prod-db").unwrap());
        assert!(store.resolve("vault:prod-db").is_err());
    }

    #[test]
    fn test_phase2_a4_instance_keyring_isolation_and_no_silent_vault_fallback() {
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();
        let shared_keyring = Arc::new(SimulatedKeyringBackend::new());

        let store_a = SecretStore::with_keyring_backend(
            dir_a.path().join("secrets.vault"),
            true,
            shared_keyring.clone(),
        );
        let store_b = SecretStore::with_keyring_backend(
            dir_b.path().join("secrets.vault"),
            true,
            shared_keyring.clone(),
        );
        assert_ne!(
            store_a.instance_id(),
            store_b.instance_id(),
            "two data directories must receive distinct instance IDs"
        );

        // Both instances store the EXACT same secret name in the shared OS keyring
        assert_eq!(
            store_a
                .set("shared-ssh", &SecretString::new("secret-from-A"), false)
                .unwrap(),
            SecretBackend::Keyring
        );
        assert_eq!(
            store_b
                .set("shared-ssh", &SecretString::new("secret-from-B"), false)
                .unwrap(),
            SecretBackend::Keyring
        );

        // Reads are strictly isolated by instance_id
        assert_eq!(
            store_a.resolve("keyring:shared-ssh").unwrap().expose(),
            "secret-from-A"
        );
        assert_eq!(
            store_b.resolve("keyring:shared-ssh").unwrap().expose(),
            "secret-from-B"
        );
        assert_eq!(shared_keyring.all_accounts().len(), 2);

        // Deleting from A MUST NOT touch B's identically named secret
        assert!(store_a.delete("shared-ssh").unwrap());
        assert!(store_a.resolve("keyring:shared-ssh").is_err());
        assert_eq!(
            store_b.resolve("keyring:shared-ssh").unwrap().expose(),
            "secret-from-B"
        );

        // Also seed a vault secret of the same name in A to verify keyring denial NEVER falls back to vault!
        assert_eq!(
            store_a
                .set("no-fallback", &SecretString::new("vault-only-val"), true)
                .unwrap(),
            SecretBackend::Vault
        );
        shared_keyring.set_denied(true);

        // Keyring denied -> set(prefer_vault=false) MUST fail (no silent fallback to vault!)
        assert!(
            store_a
                .set("new-kr-key", &SecretString::new("should-fail"), false)
                .is_err(),
            "keyring denial must NOT silently write to local vault"
        );
        assert!(!store_a
            .list_vault_keys()
            .unwrap()
            .contains(&"new-kr-key".to_string()));

        // Keyring denied -> resolve("keyring:no-fallback") MUST fail (no silent read from vault!)
        assert!(
            store_a.resolve("keyring:no-fallback").is_err(),
            "keyring resolution failure must NOT silently fall back to vault"
        );
        // Explicit vault ref still works
        assert_eq!(
            store_a.resolve("vault:no-fallback").unwrap().expose(),
            "vault-only-val"
        );

        // Posture inspection reports accurate backend type
        let posture_kr = store_a.inspect_storage_posture();
        assert_eq!(posture_kr.effective_backend_type, "os_keyring_primary");
        assert_eq!(posture_kr.instance_id, store_a.instance_id());
    }
}
