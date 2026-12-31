use crate::config::HostKeyPolicy;
use crate::error::{MavltBackupError, Result};
use crate::platform;
use crate::storage::db::{Database, KnownHostRecord};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};

/// Manages SSH host key verification using OpenSSH `known_hosts` format + SQLite audit ledger.
#[derive(Clone)]
pub struct HostKeyVerifier {
    managed_known_hosts: PathBuf,
    db: Option<Arc<Database>>,
    read_only: bool,
    write_lock: Arc<std::sync::Mutex<()>>,
}

impl HostKeyVerifier {
    pub fn new(managed_known_hosts: PathBuf, db: Option<Arc<Database>>) -> Self {
        Self {
            managed_known_hosts,
            db,
            read_only: false,
            write_lock: Arc::new(std::sync::Mutex::new(())),
        }
    }

    /// Use the same trust sources for draft tests without pinning or updating keys.
    pub fn read_only(&self) -> Self {
        Self {
            read_only: true,
            ..self.clone()
        }
    }

    fn trust_user_known_hosts() -> bool {
        std::env::var("MAVLTBACKUP_TRUST_USER_KNOWN_HOSTS")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }

    /// Web saves cannot enable first-use trust for an unknown endpoint, even
    /// when the policy was inherited from the daemon configuration.
    pub fn has_pinned_key(&self, host: &str, port: u16) -> bool {
        !self
            .lookup_file(&self.managed_known_hosts, host, port)
            .is_empty()
            || self.db.as_ref().is_some_and(|db| {
                db.get_known_hosts(host, port)
                    .is_ok_and(|keys| !keys.is_empty())
            })
            || (Self::trust_user_known_hosts()
                && dirs::home_dir().is_some_and(|dir| {
                    !self
                        .lookup_file(&dir.join(".ssh/known_hosts"), host, port)
                        .is_empty()
                }))
    }

    /// Stable across ordinary SSH use. A changed key, deletion, or re-enrollment
    /// changes the approval context. last_seen_at is deliberately excluded.
    pub(crate) fn pin_revision(&self, host: &str, port: u16) -> Result<Option<String>> {
        let mut managed = self.lookup_file(&self.managed_known_hosts, host, port);
        let mut ledger = match &self.db {
            Some(db) => db.get_known_hosts(host, port)?,
            None => Vec::new(),
        };
        let mut user = if Self::trust_user_known_hosts() {
            dirs::home_dir()
                .map(|dir| self.lookup_file(&dir.join(".ssh/known_hosts"), host, port))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if managed.is_empty() && user.is_empty() && ledger.is_empty() {
            return Ok(None);
        }
        managed.sort();
        user.sort();
        ledger.sort_by(|a, b| a.key_type.cmp(&b.key_type));
        for record in &mut ledger {
            record.last_seen_at.clear();
        }
        let bytes = serde_json::to_vec(&(managed, user, ledger))
            .map_err(|e| MavltBackupError::Security(e.to_string()))?;
        Ok(Some(hex::encode(Sha256::digest(bytes))))
    }

    /// Computes OpenSSH-style `SHA256:<base64-no-pad>` fingerprint from raw SSH key wire bytes.
    pub fn fingerprint_sha256(key_blob: &[u8]) -> String {
        let hash = Sha256::digest(key_blob);
        let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash);
        format!("SHA256:{b64}")
    }

    pub fn host_pattern(host: &str, port: u16) -> String {
        if port == 22 {
            host.to_string()
        } else {
            format!("[{host}]:{port}")
        }
    }

    /// Verifies a server host key (algorithm name + raw OpenSSH wire blob) against policy.
    /// In `read_only` (interactive draft) mode, unknown or mismatched host keys are ALWAYS rejected
    /// prior to user authentication—even under `Tofu` or `AcceptAny`—so drafts never transmit
    /// credentials to unverified hosts or silently accept unpinned fingerprints.
    pub fn verify(
        &self,
        host: &str,
        port: u16,
        key_type: &str,
        key_blob: &[u8],
        policy: HostKeyPolicy,
    ) -> Result<String> {
        let fingerprint = Self::fingerprint_sha256(key_blob);
        let key_b64 = B64.encode(key_blob);

        if !self.read_only && policy == HostKeyPolicy::AcceptAny {
            warn!(
                host = host,
                port = port,
                fingerprint = %fingerprint,
                "accepting SSH host key without verification (host_key_policy = accept_any)"
            );
            return Ok(fingerprint);
        }

        // Enforce OpenSSH `@revoked` entries first (fail-closed regardless of other trust stores!)
        let mut revoked_entries = self.lookup_revoked_file(&self.managed_known_hosts, host, port);
        if Self::trust_user_known_hosts() {
            if let Some(ssh_kh) = dirs::home_dir().map(|h| h.join(".ssh/known_hosts")) {
                revoked_entries.extend(self.lookup_revoked_file(&ssh_kh, host, port));
            }
        }
        if revoked_entries
            .iter()
            .any(|(kt, kb)| kt == key_type && kb == &key_b64)
        {
            return Err(MavltBackupError::HostKeyRejected {
                host: host.to_string(),
                port,
                reason: format!(
                    "host key {key_type} {fingerprint} is explicitly @revoked in known_hosts; connection rejected"
                ),
            });
        }

        // Gather existing trusted keys solely from MarkBackup's managed authority (managed known_hosts + SQLite).
        // External `~/.ssh/known_hosts` is NOT implicitly unioned unless explicitly opted in.
        let mut known_entries = self.lookup_file(&self.managed_known_hosts, host, port);
        if Self::trust_user_known_hosts() {
            if let Some(ssh_kh) = dirs::home_dir().map(|h| h.join(".ssh/known_hosts")) {
                known_entries.extend(self.lookup_file(&ssh_kh, host, port));
            }
        }
        if let Some(ref db) = self.db {
            if let Ok(records) = db.get_known_hosts(host, port) {
                for r in records {
                    known_entries.push((r.key_type, r.public_key_b64));
                }
            }
        }

        if known_entries.is_empty() {
            if self.read_only {
                return Err(MavltBackupError::HostKeyRejected {
                    host: host.to_string(),
                    port,
                    reason: format!(
                        "unknown host key ({key_type} {fingerprint}) in interactive draft; probe and confirm host fingerprint before authenticating"
                    ),
                });
            }
            match policy {
                HostKeyPolicy::Strict => {
                    return Err(MavltBackupError::HostKeyRejected {
                        host: host.to_string(),
                        port,
                        reason: format!(
                            "unknown host key ({key_type} {fingerprint}) under strict policy; trust it first via `mavltbackup host-key trust {host} --port {port}`"
                        ),
                    });
                }
                HostKeyPolicy::Tofu => {
                    info!(
                        host = host,
                        port = port,
                        key_type = key_type,
                        fingerprint = %fingerprint,
                        "TOFU: trusting and pinning SSH host key on first connection"
                    );
                    self.record_trusted(host, port, key_type, &key_b64, &fingerprint)?;
                    return Ok(fingerprint);
                }
                HostKeyPolicy::AcceptAny => {
                    return Ok(fingerprint);
                }
            }
        }

        // Exact match on both key_type and key_b64
        if known_entries
            .iter()
            .any(|(kt, kb)| kt == key_type && kb == &key_b64)
        {
            if let Some(db) = self.db.as_ref().filter(|_| !self.read_only) {
                let _ = db.touch_known_host(host, port, key_type, &key_b64, &fingerprint);
            }
            return Ok(fingerprint);
        }

        // Same key type present with a DIFFERENT key -> potential MITM attack!
        if known_entries.iter().any(|(kt, _)| kt == key_type) {
            return Err(MavltBackupError::HostKeyRejected {
                host: host.to_string(),
                port,
                reason: format!(
                    "REMOTE HOST IDENTIFICATION HAS CHANGED! Offered {key_type} {fingerprint} does not match pinned key. Possible MITM attack. If legitimate key rotation occurred, run `mavltbackup host-key remove {host} --port {port}`."
                ),
            });
        }

        // Different algorithm than previously recorded
        match policy {
            HostKeyPolicy::Strict | HostKeyPolicy::AcceptAny => {
                Err(MavltBackupError::HostKeyRejected {
                    host: host.to_string(),
                    port,
                    reason: format!(
                        "host key algorithm '{key_type}' ({fingerprint}) is not pinned under strict/draft policy"
                    ),
                })
            }
            HostKeyPolicy::Tofu => {
                Err(MavltBackupError::HostKeyRejected {
                    host: host.to_string(),
                    port,
                    reason: format!(
                        "host already has a pinned key with another algorithm; refusing unexpected key {key_type} {fingerprint}. Run `mavltbackup host-key trust {host} --port {port}` to explicitly pin."
                    ),
                })
            }
        }
    }

    pub fn record_trusted(
        &self,
        host: &str,
        port: u16,
        key_type: &str,
        key_b64: &str,
        fingerprint: &str,
    ) -> Result<()> {
        let host_lc = host.trim().to_ascii_lowercase();
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.managed_known_hosts.parent() {
            platform::harden_dir_permissions(parent)?;
        }
        let pattern = Self::host_pattern(&host_lc, port);
        let line = format!("{pattern} {key_type} {key_b64}\n");

        let existing = fs::read_to_string(&self.managed_known_hosts).unwrap_or_default();
        if !existing.lines().any(|l| l.trim() == line.trim()) {
            let mut next = existing;
            if !next.is_empty() && !next.ends_with('\n') {
                next.push('\n');
            }
            next.push_str(&line);
            platform::write_private_atomic(&self.managed_known_hosts, next.as_bytes())?;
        }

        if let Some(ref db) = self.db {
            db.upsert_known_host(&host_lc, port, key_type, key_b64, fingerprint)?;
        }
        Ok(())
    }

    pub fn remove_host(&self, host: &str, port: u16) -> Result<usize> {
        let host_lc = host.trim().to_ascii_lowercase();
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut removed = 0usize;
        if self.managed_known_hosts.exists() {
            let content = fs::read_to_string(&self.managed_known_hosts)?;
            let target_pattern = Self::host_pattern(&host_lc, port);
            let mut kept = Vec::new();
            for line in content.lines() {
                if line_matches_host(line, &host_lc, port, &target_pattern) {
                    removed += 1;
                } else {
                    kept.push(line);
                }
            }
            let new_content = if kept.is_empty() {
                String::new()
            } else {
                format!("{}\n", kept.join("\n"))
            };
            platform::write_private_atomic(&self.managed_known_hosts, new_content.as_bytes())?;
        }
        if let Some(ref db) = self.db {
            removed = removed.max(db.delete_known_host(&host_lc, port)?);
        }
        Ok(removed)
    }

    pub fn list_known(&self) -> Result<Vec<KnownHostRecord>> {
        if let Some(ref db) = self.db {
            return db.list_known_hosts();
        }
        Ok(Vec::new())
    }

    fn lookup_file(&self, path: &Path, host: &str, port: u16) -> Vec<(String, String)> {
        let Ok(content) = fs::read_to_string(path) else {
            return Vec::new();
        };
        let target_pattern = Self::host_pattern(host, port);
        let mut out = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('@') {
                continue;
            }
            if !line_matches_host(trimmed, host, port, &target_pattern) {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                out.push((parts[1].to_string(), parts[2].to_string()));
            }
        }
        out
    }

    fn lookup_revoked_file(&self, path: &Path, host: &str, port: u16) -> Vec<(String, String)> {
        let Ok(content) = fs::read_to_string(path) else {
            return Vec::new();
        };
        let target_pattern = Self::host_pattern(host, port);
        let mut out = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            let Some(rest) = trimmed.strip_prefix("@revoked") else {
                continue;
            };
            let rest = rest.trim_start();
            if rest.is_empty() || !line_matches_host_or_wildcard(rest, host, port, &target_pattern)
            {
                continue;
            }
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 3 {
                out.push((parts[1].to_string(), parts[2].to_string()));
            }
        }
        out
    }
}

fn wildcard_pattern_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn line_matches_host(line: &str, host: &str, port: u16, target_pattern: &str) -> bool {
    let Some(hosts_field) = line.split_whitespace().next() else {
        return false;
    };
    let host_lc = host.trim().to_ascii_lowercase();
    let target_lc = target_pattern.to_ascii_lowercase();
    for token in hosts_field.split(',') {
        let tok_lc = token.to_ascii_lowercase();
        if tok_lc == target_lc {
            return true;
        }
        if port == 22 && tok_lc == format!("[{host_lc}]:22") {
            return true;
        }
    }
    false
}

/// Matches `@revoked` OpenSSH host patterns including global `*` and wildcard patterns (e.g., `*.example.com`).
fn line_matches_host_or_wildcard(line: &str, host: &str, port: u16, target_pattern: &str) -> bool {
    if line_matches_host(line, host, port, target_pattern) {
        return true;
    }
    let Some(hosts_field) = line.split_whitespace().next() else {
        return false;
    };
    let host_lc = host.trim().to_ascii_lowercase();
    let target_lc = target_pattern.to_ascii_lowercase();
    let bracketed_22 = format!("[{host_lc}]:22");
    for token in hosts_field.split(',') {
        let tok_lc = token.to_ascii_lowercase();
        if tok_lc.starts_with('!') {
            continue;
        }
        if tok_lc == "*" {
            return true;
        }
        if (tok_lc.contains('*') || tok_lc.contains('?'))
            && (wildcard_pattern_matches(&tok_lc, &target_lc)
                || wildcard_pattern_matches(&tok_lc, &host_lc)
                || (port == 22 && wildcard_pattern_matches(&tok_lc, &bracketed_22)))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_tofu_and_mitm_rejection() {
        let dir = TempDir::new().unwrap();
        let kh = dir.path().join("known_hosts");
        let verifier = HostKeyVerifier::new(kh, None);

        let key1 = b"fake-ed25519-key-blob-1";
        let key2 = b"fake-ed25519-key-blob-MITM";

        // Strict rejects unknown
        assert!(verifier
            .verify("10.0.0.1", 22, "ssh-ed25519", key1, HostKeyPolicy::Strict)
            .is_err());

        // TOFU trusts first time
        let fp = verifier
            .verify("10.0.0.1", 22, "ssh-ed25519", key1, HostKeyPolicy::Tofu)
            .unwrap();
        assert!(fp.starts_with("SHA256:"));

        // Subsequent strict check passes
        assert!(verifier
            .verify("10.0.0.1", 22, "ssh-ed25519", key1, HostKeyPolicy::Strict)
            .is_ok());

        // MITM key change rejected even under TOFU!
        assert!(verifier
            .verify("10.0.0.1", 22, "ssh-ed25519", key2, HostKeyPolicy::Tofu)
            .is_err());

        // Removal allows re-trust
        assert_eq!(verifier.remove_host("10.0.0.1", 22).unwrap(), 1);
        assert!(verifier
            .verify("10.0.0.1", 22, "ssh-ed25519", key2, HostKeyPolicy::Tofu)
            .is_ok());
    }

    #[test]
    fn test_read_only_verifier_rejects_unknown_even_under_tofu_and_accept_any() {
        let dir = TempDir::new().unwrap();
        let kh = dir.path().join("known_hosts");
        let primary = HostKeyVerifier::new(kh.clone(), None);
        let ro = primary.read_only();

        let key1 = b"draft-ed25519-key-blob-1";
        let key2 = b"draft-ed25519-key-blob-2";

        // Interactive draft read_only verifier MUST reject unknown host even under Tofu or AcceptAny,
        // and must NEVER create or mutate known_hosts.
        for policy in [
            HostKeyPolicy::Strict,
            HostKeyPolicy::Tofu,
            HostKeyPolicy::AcceptAny,
        ] {
            assert!(
                ro.verify("10.0.9.9", 2222, "ssh-ed25519", key1, policy)
                    .is_err(),
                "read_only verifier must reject unknown host under {policy:?}"
            );
        }
        assert!(
            !kh.exists(),
            "read_only draft check must not create known_hosts"
        );

        // Once explicitly trusted via primary verifier, read_only accepts matching key and rejects mismatch.
        let fp1 = HostKeyVerifier::fingerprint_sha256(key1);
        primary
            .record_trusted("10.0.9.9", 2222, "ssh-ed25519", &B64.encode(key1), &fp1)
            .unwrap();
        assert!(ro
            .verify("10.0.9.9", 2222, "ssh-ed25519", key1, HostKeyPolicy::Tofu)
            .is_ok());
        assert!(ro
            .verify(
                "10.0.9.9",
                2222,
                "ssh-ed25519",
                key2,
                HostKeyPolicy::AcceptAny
            )
            .is_err());
    }
}
