use crate::config::SecurityConfig;
use crate::error::{Result, MavltBackupError};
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
use tracing::{debug, warn};
use zeroize::{Zeroize, ZeroizeOnDrop};

const KEYRING_SERVICE: &str = "io.mavltbackup.secrets";
const VAULT_VERSION: u32 = 1;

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

/// Three-tier secret resolver:
/// 1. `keyring:<name>` -> Native OS Keyring (macOS Keychain / Windows Credential Manager / Linux Secret Service)
/// 2. `vault:<name>`   -> AES-256-GCM + Argon2id local encrypted vault (0600) for headless servers
/// 3. `env:<VAR>`      -> Environment variable
/// 4. `file:<path>`    -> Secret file on disk (warns if Unix permissions are loose)
#[derive(Clone)]
pub struct SecretStore {
    use_os_keyring: bool,
    vault_path: PathBuf,
    master_key_env: String,
}

impl SecretStore {
    pub fn from_config(sec: &SecurityConfig, vault_path: PathBuf) -> Self {
        Self {
            use_os_keyring: sec.use_os_keyring,
            vault_path,
            master_key_env: sec
                .vault_master_key_env
                .clone()
                .unwrap_or_else(|| "MAVLTBACKUP_VAULT_KEY".to_string()),
        }
    }

    pub fn new_vault_only(vault_path: PathBuf) -> Self {
        Self {
            use_os_keyring: false,
            vault_path,
            master_key_env: "MAVLTBACKUP_VAULT_KEY".to_string(),
        }
    }

    /// Resolves a secret reference string (e.g. `keyring:db-pass`, `vault:db-pass`, `env:DB_PASS`, `file:/run/secrets/db`).
    pub fn resolve(&self, reference: &str) -> Result<SecretString> {
        let trimmed = reference.trim();
        if trimmed.is_empty() {
            return Err(MavltBackupError::Secret("empty secret reference".into()));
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
            return self.get_from_keyring_or_fallback(name);
        }

        if let Some(name) = trimmed.strip_prefix("vault:") {
            return self.get_from_vault(name);
        }

        // Bare key name: try OS keyring first (if enabled), then local encrypted vault
        if self.use_os_keyring {
            if let Ok(secret) = self.get_from_keyring(trimmed) {
                return Ok(secret);
            }
        }
        if let Ok(secret) = self.get_from_vault(trimmed) {
            return Ok(secret);
        }

        Err(MavltBackupError::Secret(format!(
            "secret '{trimmed}' not found (use prefix keyring:, vault:, env:, or file:, or store it with `mavltbackup secret set {trimmed}`)"
        )))
    }

    pub fn set(&self, name: &str, value: &SecretString, prefer_vault: bool) -> Result<SecretBackend> {
        validate_secret_name(name)?;
        if !prefer_vault && self.use_os_keyring {
            match self.set_in_keyring(name, value) {
                Ok(()) => {
                    debug!("stored secret '{name}' in OS native keyring");
                    return Ok(SecretBackend::Keyring);
                }
                Err(e) => {
                    warn!(
                        "OS keyring unavailable ({e}); falling back to AES-256-GCM encrypted vault at '{}'",
                        self.vault_path.display()
                    );
                }
            }
        }
        self.set_in_vault(name, value)?;
        Ok(SecretBackend::Vault)
    }

    pub fn delete(&self, name: &str) -> Result<bool> {
        let mut deleted = false;
        if self.use_os_keyring {
            if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, name) {
                if entry.delete_credential().is_ok() {
                    deleted = true;
                }
            }
        }
        if self.vault_path.exists() {
            let mut payload = self.load_vault_payload()?;
            if payload.entries.remove(name).is_some() {
                self.save_vault_payload(&payload)?;
                deleted = true;
            }
        }
        Ok(deleted)
    }

    pub fn list_vault_keys(&self) -> Result<Vec<String>> {
        if !self.vault_path.exists() {
            return Ok(Vec::new());
        }
        let payload = self.load_vault_payload()?;
        Ok(payload.entries.keys().cloned().collect())
    }

    fn get_from_keyring(&self, name: &str) -> Result<SecretString> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, name)
            .map_err(|e| MavltBackupError::Secret(format!("keyring init failed: {e}")))?;
        let val = entry
            .get_password()
            .map_err(|e| MavltBackupError::Secret(format!("keyring lookup '{name}' failed: {e}")))?;
        Ok(SecretString::new(val))
    }

    fn get_from_keyring_or_fallback(&self, name: &str) -> Result<SecretString> {
        if self.use_os_keyring {
            match self.get_from_keyring(name) {
                Ok(s) => return Ok(s),
                Err(e) => {
                    if let Ok(s) = self.get_from_vault(name) {
                        debug!("keyring lookup failed ({e}), resolved '{name}' from encrypted vault");
                        return Ok(s);
                    }
                    return Err(e);
                }
            }
        }
        self.get_from_vault(name)
    }

    fn set_in_keyring(&self, name: &str, value: &SecretString) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, name)
            .map_err(|e| MavltBackupError::Secret(format!("keyring init failed: {e}")))?;
        entry
            .set_password(value.expose())
            .map_err(|e| MavltBackupError::Secret(format!("keyring save failed: {e}")))?;
        Ok(())
    }

    fn get_from_vault(&self, name: &str) -> Result<SecretString> {
        let payload = self.load_vault_payload()?;
        payload
            .entries
            .get(name)
            .cloned()
            .map(SecretString::new)
            .ok_or_else(|| {
                MavltBackupError::Secret(format!(
                    "secret '{name}' not found in encrypted vault '{}'",
                    self.vault_path.display()
                ))
            })
    }

    fn set_in_vault(&self, name: &str, value: &SecretString) -> Result<()> {
        let mut payload = if self.vault_path.exists() {
            self.load_vault_payload()?
        } else {
            VaultPayload::default()
        };
        payload
            .entries
            .insert(name.to_string(), value.expose().to_string());
        self.save_vault_payload(&payload)
    }

    fn master_material(&self) -> Result<SecretString> {
        // 1. Explicit master key from environment variable (ideal for headless systemd/Docker)
        if let Ok(env_key) = std::env::var(&self.master_key_env) {
            if !env_key.trim().is_empty() {
                return Ok(SecretString::new(env_key));
            }
        }

        // 2. Machine-local 0600 random key file next to the vault
        let key_file = vault_key_path(&self.vault_path);
        if key_file.exists() {
            let raw = fs::read_to_string(&key_file).map_err(|e| {
                MavltBackupError::Secret(format!(
                    "failed to read vault key '{}': {e}",
                    key_file.display()
                ))
            })?;
            return Ok(SecretString::new(raw.trim().to_string()));
        }

        if let Some(parent) = key_file.parent() {
            platform::harden_dir_permissions(parent)?;
        }
        let mut raw_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw_bytes);
        let encoded = B64.encode(raw_bytes);
        fs::write(&key_file, encoded.as_bytes())?;
        platform::harden_file_permissions(&key_file)?;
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
        let nonce_bytes = B64
            .decode(&env.nonce_b64)
            .map_err(|e| MavltBackupError::Secret(format!("invalid vault nonce: {e}")))?;
        let ciphertext = B64
            .decode(&env.ciphertext_b64)
            .map_err(|e| MavltBackupError::Secret(format!("invalid vault ciphertext: {e}")))?;

        let master = self.master_material()?;
        let mut key = Self::derive_aes_key(&master, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| MavltBackupError::Secret(format!("cipher init error: {e}")))?;
        key.zeroize();

        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|_| {
                MavltBackupError::Secret(
                    "failed to decrypt vault (wrong master key or tampered vault file)".into(),
                )
            })?;

        let payload: VaultPayload = serde_json::from_slice(&plaintext)
            .map_err(|e| MavltBackupError::Secret(format!("invalid vault JSON payload: {e}")))?;
        Ok(payload)
    }

    fn save_vault_payload(&self, payload: &VaultPayload) -> Result<()> {
        if let Some(parent) = self.vault_path.parent() {
            platform::harden_dir_permissions(parent)?;
        }
        let master = self.master_material()?;
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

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

        let tmp = self.vault_path.with_extension("vault.tmp");
        fs::write(&tmp, encoded.as_bytes())?;
        platform::harden_file_permissions(&tmp)?;
        fs::rename(&tmp, &self.vault_path)?;
        platform::harden_file_permissions(&self.vault_path)?;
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
}
