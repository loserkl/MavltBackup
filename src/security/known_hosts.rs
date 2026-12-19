use crate::config::HostKeyPolicy;
use crate::error::{Result, MavltBackupError};
use crate::platform;
use crate::storage::db::{Database, KnownHostRecord};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};

/// Manages SSH host key verification using OpenSSH `known_hosts` format + SQLite audit ledger.
#[derive(Clone)]
pub struct HostKeyVerifier {
    managed_known_hosts: PathBuf,
    db: Option<Arc<Database>>,
}

impl HostKeyVerifier {
    pub fn new(managed_known_hosts: PathBuf, db: Option<Arc<Database>>) -> Self {
        Self {
            managed_known_hosts,
            db,
        }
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

        if policy == HostKeyPolicy::AcceptAny {
            warn!(
                host = host,
                port = port,
                fingerprint = %fingerprint,
                "accepting SSH host key without verification (host_key_policy = accept_any)"
            );
            return Ok(fingerprint);
        }

        // Gather existing trusted keys from managed known_hosts, SQLite, and ~/.ssh/known_hosts
        let mut known_entries = self.lookup_file(&self.managed_known_hosts, host, port);
        if let Some(ssh_kh) = dirs::home_dir().map(|h| h.join(".ssh/known_hosts")) {
            known_entries.extend(self.lookup_file(&ssh_kh, host, port));
        }
        if let Some(ref db) = self.db {
            if let Ok(records) = db.get_known_hosts(host, port) {
                for r in records {
                    known_entries.push((r.key_type, r.public_key_b64));
                }
            }
        }

        if known_entries.is_empty() {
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
                HostKeyPolicy::AcceptAny => unreachable!(),
            }
        }

        // Exact match on both key_type and key_b64
        if known_entries
            .iter()
            .any(|(kt, kb)| kt == key_type && kb == &key_b64)
        {
            if let Some(ref db) = self.db {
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
            HostKeyPolicy::Strict => Err(MavltBackupError::HostKeyRejected {
                host: host.to_string(),
                port,
                reason: format!(
                    "host key algorithm '{key_type}' ({fingerprint}) is not pinned under strict policy"
                ),
            }),
            HostKeyPolicy::Tofu => {
                // Even under TOFU, reject unexpected algorithm switch if host already has a pinned key
                Err(MavltBackupError::HostKeyRejected {
                    host: host.to_string(),
                    port,
                    reason: format!(
                        "host already has a pinned key with another algorithm; refusing unexpected key {key_type} {fingerprint}. Run `mavltbackup host-key trust {host} --port {port}` to explicitly pin."
                    ),
                })
            }
            HostKeyPolicy::AcceptAny => unreachable!(),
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
        if let Some(parent) = self.managed_known_hosts.parent() {
            platform::harden_dir_permissions(parent)?;
        }
        let pattern = Self::host_pattern(host, port);
        let line = format!("{pattern} {key_type} {key_b64}\n");

        let existing = fs::read_to_string(&self.managed_known_hosts).unwrap_or_default();
        if !existing.lines().any(|l| l.trim() == line.trim()) {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.managed_known_hosts)?;
            file.write_all(line.as_bytes())?;
            platform::harden_file_permissions(&self.managed_known_hosts)?;
        }

        if let Some(ref db) = self.db {
            db.upsert_known_host(host, port, key_type, key_b64, fingerprint)?;
        }
        Ok(())
    }

    pub fn remove_host(&self, host: &str, port: u16) -> Result<usize> {
        let mut removed = 0usize;
        if self.managed_known_hosts.exists() {
            let content = fs::read_to_string(&self.managed_known_hosts)?;
            let target_pattern = Self::host_pattern(host, port);
            let mut kept = Vec::new();
            for line in content.lines() {
                if line_matches_host(line, host, port, &target_pattern) {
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
            fs::write(&self.managed_known_hosts, new_content)?;
            platform::harden_file_permissions(&self.managed_known_hosts)?;
        }
        if let Some(ref db) = self.db {
            removed = removed.max(db.delete_known_host(host, port)?);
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
}

fn line_matches_host(line: &str, host: &str, port: u16, target_pattern: &str) -> bool {
    let Some(hosts_field) = line.split_whitespace().next() else {
        return false;
    };
    for token in hosts_field.split(',') {
        if token == target_pattern {
            return true;
        }
        if port == 22 && token == format!("[{host}]:22") {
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
}
