use crate::config::{HostKeyPolicy, SshConfig};
use crate::error::{MavltBackupError, Result};
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::SecretStore;
use crate::ssh::client::{connect_sftp, ConnectedSftp};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OwnedMutexGuard};
use tracing::debug;

const MAX_POOLED_SERVERS: usize = 8;
const IDLE_TTL: Duration = Duration::from_secs(300);

pub struct PooledSlot {
    conn: Option<ConnectedSftp>,
    last_used: Instant,
}

/// Exclusive lease on a per-host pooled SSH/SFTP connection.
/// Holding the lease serializes concurrent requests to the same server while different servers run in parallel.
pub struct PooledSessionLease {
    guard: OwnedMutexGuard<PooledSlot>,
}

impl PooledSessionLease {
    pub fn conn(&self) -> &ConnectedSftp {
        self.guard
            .conn
            .as_ref()
            .expect("PooledSessionLease always holds an active ConnectedSftp")
    }

    pub fn touch(&mut self) {
        self.guard.last_used = Instant::now();
    }

    /// Closes and discards a broken/stale pooled connection so the next acquire reconnects cleanly.
    pub async fn discard(mut self) {
        if let Some(old) = self.guard.conn.take() {
            old.close().await;
        }
    }
}

/// Bounded, idle-evicting per-host SSH/SFTP session pool for low-latency interactive
/// remote File Manager and Server Ops requests.
///
/// Security invariants:
/// - Keyed by a SHA-256 fingerprint of all endpoint, auth ref, jump-host, and host-key policy fields.
/// - Immediately invalidated when server config, credentials, or trusted host keys are mutated.
/// - Heavy streaming downloads, uploads, and long-running scripts bypass the pool with dedicated sessions.
#[derive(Clone, Default)]
pub struct SshSessionPool {
    slots: Arc<Mutex<HashMap<String, Arc<Mutex<PooledSlot>>>>>,
}

impl SshSessionPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes a deterministic fingerprint over identity scope + all security-relevant SSH target attributes.
    /// Including `scope` (e.g. `"ops:<server_id>"`) physically isolates connection pools between
    /// backup jobs and Ops hosts (and across distinct Ops server entries).
    pub fn fingerprint_key(
        scope: &str,
        ssh: &SshConfig,
        target_policy: HostKeyPolicy,
        jump_policy: Option<HostKeyPolicy>,
    ) -> String {
        let mut h = Sha256::new();
        let feed = |h: &mut Sha256, v: &str| {
            h.update(v.as_bytes());
            h.update(b"\0");
        };
        feed(&mut h, scope.trim());
        feed(&mut h, &ssh.host.trim().to_ascii_lowercase());
        feed(&mut h, &ssh.port.to_string());
        feed(&mut h, ssh.username.trim());
        feed(&mut h, &format!("{:?}", ssh.auth_method));
        feed(&mut h, ssh.private_key_path.as_deref().unwrap_or(""));
        feed(&mut h, ssh.passphrase_ref.as_deref().unwrap_or(""));
        feed(&mut h, ssh.password_ref.as_deref().unwrap_or(""));
        feed(&mut h, &format!("{target_policy:?}"));
        if let Some(ref j) = ssh.jump_host {
            feed(&mut h, "jump");
            feed(&mut h, &j.host.trim().to_ascii_lowercase());
            feed(&mut h, &j.port.to_string());
            feed(&mut h, j.username.trim());
            feed(&mut h, &format!("{:?}", j.auth_method));
            feed(&mut h, j.private_key_path.as_deref().unwrap_or(""));
            feed(&mut h, j.passphrase_ref.as_deref().unwrap_or(""));
            feed(&mut h, j.password_ref.as_deref().unwrap_or(""));
            feed(&mut h, &format!("{jump_policy:?}"));
        }
        hex::encode(h.finalize())
    }

    /// Acquires an active per-scope+host session lease, reconnecting transparently if idle/expired.
    pub async fn acquire(
        &self,
        scope: &str,
        ssh: &SshConfig,
        target_policy: HostKeyPolicy,
        jump_policy: Option<HostKeyPolicy>,
        verifier: &HostKeyVerifier,
        secrets: &SecretStore,
    ) -> Result<PooledSessionLease> {
        let key = Self::fingerprint_key(scope, ssh, target_policy, jump_policy);
        let slot = self.acquire_slot(&key).await;
        let mut guard = slot.lock_owned().await;

        let expired_or_closed = guard
            .conn
            .as_ref()
            .is_some_and(|c| guard.last_used.elapsed() > IDLE_TTL || c.is_closed());
        if expired_or_closed {
            if let Some(old) = guard.conn.take() {
                debug!(host = %ssh.host, "closing expired or closed pooled SSH session");
                old.close().await;
            }
        }

        if guard.conn.is_none() {
            let fresh = connect_sftp(ssh, target_policy, jump_policy, verifier, secrets).await?;
            guard.conn = Some(fresh);
        }
        guard.last_used = Instant::now();
        Ok(PooledSessionLease { guard })
    }

    async fn acquire_slot(&self, key: &str) -> Arc<Mutex<PooledSlot>> {
        let mut evicted: Vec<ConnectedSftp> = Vec::new();
        let slot = {
            let mut map = self.slots.lock().await;

            let mut expired_keys = Vec::new();
            for (k, v) in map.iter() {
                if k == key {
                    continue;
                }
                if let Ok(mut g) = v.try_lock() {
                    if g.last_used.elapsed() > IDLE_TTL {
                        if let Some(conn) = g.conn.take() {
                            evicted.push(conn);
                        }
                        expired_keys.push(k.clone());
                    }
                }
            }
            for k in expired_keys {
                map.remove(&k);
            }

            if let Some(existing) = map.get(key) {
                existing.clone()
            } else {
                while map.len() >= MAX_POOLED_SERVERS {
                    let oldest = map
                        .iter()
                        .filter_map(|(k, v)| v.try_lock().ok().map(|g| (k.clone(), g.last_used)))
                        .min_by_key(|(_, ts)| *ts)
                        .map(|(k, _)| k);
                    let Some(evict_k) = oldest else {
                        break;
                    };
                    if let Some(slot_arc) = map.remove(&evict_k) {
                        if let Ok(mut g) = slot_arc.try_lock() {
                            if let Some(conn) = g.conn.take() {
                                evicted.push(conn);
                            }
                        }
                    }
                }
                let created = Arc::new(Mutex::new(PooledSlot {
                    conn: None,
                    last_used: Instant::now(),
                }));
                map.insert(key.to_string(), created.clone());
                created
            }
        };

        for conn in evicted {
            conn.close().await;
        }
        slot
    }

    /// Gracefully closes and clears all pooled sessions (called on config/secret/host-key mutation or shutdown).
    pub async fn invalidate_all(&self) {
        let drained: Vec<Arc<Mutex<PooledSlot>>> = {
            let mut map = self.slots.lock().await;
            map.drain().map(|(_, v)| v).collect()
        };
        for slot in drained {
            let mut g = slot.lock().await;
            if let Some(conn) = g.conn.take() {
                conn.close().await;
            }
        }
    }

    /// Returns the number of currently active pooled SSH/SFTP sessions (including leased slots).
    pub async fn active_count(&self) -> usize {
        let slots: Vec<Arc<Mutex<PooledSlot>>> = {
            let map = self.slots.lock().await;
            map.values().cloned().collect()
        };
        let mut count = 0usize;
        for s in slots {
            match s.try_lock() {
                Ok(g) => {
                    if g.conn.is_some() {
                        count += 1;
                    }
                }
                Err(_) => {
                    // Currently leased by an active in-flight operation.
                    count += 1;
                }
            }
        }
        count
    }
}

/// Returns true when an error indicates a dropped/stale SSH transport that warrants a single reconnect retry.
pub fn is_retriable_transport_err(err: &MavltBackupError) -> bool {
    match err {
        MavltBackupError::Ssh(_) | MavltBackupError::Io(_) => true,
        MavltBackupError::Sftp(msg) | MavltBackupError::RemoteExec(msg) => {
            let l = msg.to_ascii_lowercase();
            l.contains("broken pipe")
                || l.contains("connection reset")
                || l.contains("unexpected eof")
                || l.contains("eof")
                || l.contains("channel closed")
                || l.contains("channel send")
                || l.contains("disconnect")
                || l.contains("transport")
                || l.contains("session closed")
                || l.contains("timed out opening ssh")
                || l.contains("连接已断开")
                || l.contains("连接被重置")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthMethod;

    fn sample_ssh(pass_ref: &str) -> SshConfig {
        SshConfig {
            host: "10.0.0.5".into(),
            port: 22,
            username: "ops".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some(pass_ref.into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 20,
            io_timeout_secs: 60,
            keepalive_interval_secs: 15,
            jump_host: None,
        }
    }

    #[test]
    fn test_pool_fingerprint_changes_on_auth_or_policy_change() {
        let a = sample_ssh("vault:p1");
        let b = sample_ssh("vault:p2");
        let k1 = SshSessionPool::fingerprint_key("ops:srv1", &a, HostKeyPolicy::Strict, None);
        let k2 = SshSessionPool::fingerprint_key("ops:srv1", &b, HostKeyPolicy::Strict, None);
        let k3 = SshSessionPool::fingerprint_key("ops:srv1", &a, HostKeyPolicy::Tofu, None);
        let k4 = SshSessionPool::fingerprint_key("backup:job1", &a, HostKeyPolicy::Strict, None);
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(
            k1, k4,
            "backup and ops identities must never share a pooled connection"
        );
        assert_eq!(
            k1,
            SshSessionPool::fingerprint_key(
                "ops:srv1",
                &sample_ssh("vault:p1"),
                HostKeyPolicy::Strict,
                None
            )
        );
    }
}
