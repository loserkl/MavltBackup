//! Session-bound encrypted SSH-to-RDP local loopback tunnel manager (`127.0.0.1:<ephemeral>`).
//!
//! Security invariants:
//! - Binds strictly to `127.0.0.1:0` (never exposed to LAN/WAN).
//! - Uses a dedicated `SshTunnelHandle` (strict host-key verification, supports jump hosts),
//!   completely isolated from the SFTP `SshSessionPool`.
//! - Every tunnel is bound to the creating Web `session_id` and automatically torn down on
//!   session logout, idle lock, OS screen-lock/sleep, server config change, or daemon shutdown.

use crate::config::{HostKeyPolicy, SshConfig};
use crate::error::{MavltBackupError, Result};
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::SecretStore;
use crate::ssh::client::{connect_ssh_tunnel_handle, SshTunnelHandle};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const MAX_ACTIVE_RDP_TUNNELS: usize = 6;
const RDP_TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Serialize)]
pub struct RdpTunnelInfo {
    pub tunnel_id: String,
    pub server_id: String,
    pub local_bind: String,
    pub local_port: u16,
    pub remote_target: String,
    pub username: String,
    pub via_jump_host: Option<String>,
    pub created_at: DateTime<Utc>,
    pub active_connections: usize,
    pub total_connections: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

struct TunnelStats {
    active_connections: AtomicUsize,
    total_connections: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    last_activity_secs: AtomicU64,
}

struct ActiveTunnel {
    tunnel_id: String,
    session_id: String,
    server_id: String,
    local_port: u16,
    remote_target: String,
    username: String,
    via_jump_host: Option<String>,
    created_at: DateTime<Utc>,
    stats: Arc<TunnelStats>,
    cancel: CancellationToken,
}

impl ActiveTunnel {
    fn info(&self) -> RdpTunnelInfo {
        RdpTunnelInfo {
            tunnel_id: self.tunnel_id.clone(),
            server_id: self.server_id.clone(),
            local_bind: format!("127.0.0.1:{}", self.local_port),
            local_port: self.local_port,
            remote_target: self.remote_target.clone(),
            username: self.username.clone(),
            via_jump_host: self.via_jump_host.clone(),
            created_at: self.created_at,
            active_connections: self.stats.active_connections.load(Ordering::Relaxed),
            total_connections: self.stats.total_connections.load(Ordering::Relaxed),
            bytes_tx: self.stats.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.stats.bytes_rx.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Default)]
pub struct RdpTunnelManager {
    tunnels: Arc<Mutex<HashMap<String, ActiveTunnel>>>,
}

impl RdpTunnelManager {
    pub fn new() -> Self {
        Self::default()
    }

    fn key(session_id: &str, server_id: &str) -> String {
        format!("{session_id}::{server_id}")
    }

    /// Returns active tunnel info for `(session_id, server_id)` if still alive.
    pub async fn status(&self, session_id: &str, server_id: &str) -> Option<RdpTunnelInfo> {
        let mut map = self.tunnels.lock().await;
        let k = Self::key(session_id, server_id);
        if let Some(t) = map.get(&k) {
            if t.cancel.is_cancelled() {
                map.remove(&k);
                return None;
            }
            return Some(t.info());
        }
        None
    }

    /// Lists all active tunnels owned by `session_id`.
    pub async fn list_for_session(&self, session_id: &str) -> Vec<RdpTunnelInfo> {
        let mut map = self.tunnels.lock().await;
        map.retain(|_, t| !t.cancel.is_cancelled());
        map.values()
            .filter(|t| t.session_id == session_id)
            .map(ActiveTunnel::info)
            .collect()
    }

    /// Opens (or reuses an active) session-bound SSH-RDP loopback tunnel to `rdp_target_host:rdp_port`.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_tunnel(
        &self,
        session_id: &str,
        server_id: &str,
        ssh: &SshConfig,
        rdp_target_host: &str,
        rdp_port: u16,
        target_policy: HostKeyPolicy,
        jump_policy: Option<HostKeyPolicy>,
        verifier: &HostKeyVerifier,
        secrets: &SecretStore,
    ) -> Result<RdpTunnelInfo> {
        self.open_tunnel_with_options(
            session_id,
            server_id,
            ssh,
            rdp_target_host,
            rdp_port,
            None,
            target_policy,
            jump_policy,
            verifier,
            secrets,
            CancellationToken::new(),
        )
        .await
    }

    /// Opens (or reuses an active) session-bound SSH-RDP loopback tunnel with explicit RDP username
    /// and a parent session cancellation token so locking the console closes the tunnel immediately.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_tunnel_with_options(
        &self,
        session_id: &str,
        server_id: &str,
        ssh: &SshConfig,
        rdp_target_host: &str,
        rdp_port: u16,
        rdp_username: Option<&str>,
        target_policy: HostKeyPolicy,
        jump_policy: Option<HostKeyPolicy>,
        verifier: &HostKeyVerifier,
        secrets: &SecretStore,
        parent_cancel: CancellationToken,
    ) -> Result<RdpTunnelInfo> {
        let k = Self::key(session_id, server_id);
        {
            let mut map = self.tunnels.lock().await;
            map.retain(|_, t| !t.cancel.is_cancelled());
            if let Some(existing) = map.get(&k) {
                return Ok(existing.info());
            }
            if map.len() >= MAX_ACTIVE_RDP_TUNNELS {
                return Err(MavltBackupError::Validation(format!(
                    "当前同时开启的远程桌面隧道已达上限（{MAX_ACTIVE_RDP_TUNNELS} 条），请先关闭不再使用的隧道"
                )));
            }
        }

        let handle =
            connect_ssh_tunnel_handle(ssh, target_policy, jump_policy, verifier, secrets).await?;

        // Probe one direct-tcpip channel immediately to verify RDP port reachability & AllowTcpForwarding
        // before reporting success to the user!
        let probe_ch = handle.open_direct_tcpip(rdp_target_host, rdp_port).await;
        match probe_ch {
            Ok(ch) => {
                let _ = ch.close().await;
            }
            Err(e) => {
                handle.close().await;
                return Err(MavltBackupError::Ssh(format!(
                    "无法经 SSH 隧道连通远端 RDP 服务 ({rdp_target_host}:{rdp_port})，请确认目标 Windows 已启用远程桌面且 sshd 允许 AllowTcpForwarding：{e}"
                )));
            }
        }

        let listener = match TcpListener::bind(("127.0.0.1", 0)).await {
            Ok(l) => l,
            Err(e) => {
                handle.close().await;
                return Err(MavltBackupError::Io(std::io::Error::other(format!(
                    "无法在本机回环地址绑定 RDP 隧道端口：{e}"
                ))));
            }
        };
        let local_port = match listener.local_addr() {
            Ok(addr) => addr.port(),
            Err(e) => {
                handle.close().await;
                return Err(MavltBackupError::Io(e));
            }
        };
        let tunnel_id = format!("rdp-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let cancel = parent_cancel.child_token();
        let stats = Arc::new(TunnelStats {
            active_connections: AtomicUsize::new(0),
            total_connections: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            last_activity_secs: AtomicU64::new(0),
        });
        let created_at = Utc::now();
        let remote_target = format!("{rdp_target_host}:{rdp_port}");
        let via_jump_host = ssh
            .jump_host
            .as_ref()
            .map(|j| format!("{}:{}", j.host, j.port));

        let active = ActiveTunnel {
            tunnel_id: tunnel_id.clone(),
            session_id: session_id.to_string(),
            server_id: server_id.to_string(),
            local_port,
            remote_target: remote_target.clone(),
            username: rdp_username
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&ssh.username)
                .to_string(),
            via_jump_host,
            created_at,
            stats: stats.clone(),
            cancel: cancel.clone(),
        };
        let info = active.info();

        {
            let mut map = self.tunnels.lock().await;
            map.retain(|_, t| !t.cancel.is_cancelled());
            if let Some(existing) = map.get(&k) {
                let existing_info = existing.info();
                drop(map);
                drop(listener);
                handle.close().await;
                return Ok(existing_info);
            }
            if map.len() >= MAX_ACTIVE_RDP_TUNNELS {
                drop(map);
                drop(listener);
                handle.close().await;
                return Err(MavltBackupError::Validation(format!(
                    "当前同时开启的远程桌面隧道已达上限（{MAX_ACTIVE_RDP_TUNNELS} 条），请先关闭不再使用的隧道"
                )));
            }
            map.insert(k.clone(), active);
        }

        let dest_host = rdp_target_host.to_string();
        let tunnels_map = self.tunnels.clone();
        let cleanup_tunnel_id = tunnel_id.clone();
        tokio::spawn(async move {
            run_tunnel_accept_loop(
                tunnel_id, listener, handle, dest_host, rdp_port, stats, cancel,
            )
            .await;
            let mut map = tunnels_map.lock().await;
            if map
                .get(&k)
                .is_some_and(|t| t.tunnel_id == cleanup_tunnel_id)
            {
                map.remove(&k);
            }
        });

        info!(
            server_id,
            local_port,
            remote_target = %remote_target,
            "opened session-bound SSH-RDP loopback tunnel"
        );
        Ok(info)
    }

    /// Closes a specific tunnel for `(session_id, server_id)`.
    pub async fn close_tunnel(&self, session_id: &str, server_id: &str) -> bool {
        let mut map = self.tunnels.lock().await;
        let k = Self::key(session_id, server_id);
        if let Some(t) = map.remove(&k) {
            t.cancel.cancel();
            true
        } else {
            false
        }
    }

    /// Closes all tunnels bound to a specific Web session (called on logout / idle expire).
    pub async fn close_for_session(&self, session_id: &str) -> usize {
        let mut map = self.tunnels.lock().await;
        let keys: Vec<String> = map
            .iter()
            .filter(|(_, t)| t.session_id == session_id)
            .map(|(k, _)| k.clone())
            .collect();
        let count = keys.len();
        for k in keys {
            if let Some(t) = map.remove(&k) {
                t.cancel.cancel();
            }
        }
        count
    }

    /// Closes all active tunnels immediately (called on OS screen-lock, config/secret mutation, or shutdown).
    pub async fn close_all(&self) -> usize {
        let mut map = self.tunnels.lock().await;
        let count = map.len();
        for (_, t) in map.drain() {
            t.cancel.cancel();
        }
        count
    }
}

async fn run_tunnel_accept_loop(
    tunnel_id: String,
    listener: TcpListener,
    handle: SshTunnelHandle,
    dest_host: String,
    dest_port: u16,
    stats: Arc<TunnelStats>,
    cancel: CancellationToken,
) {
    let start = Instant::now();
    let handle = Arc::new(handle);
    let mut idle_tick = tokio::time::interval(Duration::from_secs(30));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                debug!(tunnel_id = %tunnel_id, "RDP tunnel cancelled");
                break;
            }
            _ = idle_tick.tick() => {
                let active = stats.active_connections.load(Ordering::Relaxed);
                let elapsed = start.elapsed().as_secs();
                let last = stats.last_activity_secs.load(Ordering::Relaxed);
                if active == 0 && elapsed.saturating_sub(last) >= RDP_TUNNEL_IDLE_TIMEOUT.as_secs() {
                    info!(tunnel_id = %tunnel_id, "auto-closing idle RDP tunnel after 30m");
                    cancel.cancel();
                    break;
                }
            }
            accepted = listener.accept() => {
                let (mut tcp, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(tunnel_id = %tunnel_id, error = %e, "RDP tunnel accept failed");
                        break;
                    }
                };
                if !peer.ip().is_loopback() {
                    warn!(tunnel_id = %tunnel_id, peer = %peer, "rejected non-loopback peer on RDP tunnel");
                    continue;
                }
                let _ = tcp.set_nodelay(true);
                let ch = tokio::select! {
                    _ = cancel.cancelled() => {
                        debug!(tunnel_id = %tunnel_id, "RDP tunnel cancelled while opening direct-tcpip");
                        break;
                    }
                    r = handle.open_direct_tcpip(&dest_host, dest_port) => match r {
                        Ok(c) => c,
                        Err(e) => {
                            warn!(tunnel_id = %tunnel_id, error = %e, "failed opening SSH direct-tcpip for RDP client");
                            continue;
                        }
                    }
                };
                stats.active_connections.fetch_add(1, Ordering::Relaxed);
                stats.total_connections.fetch_add(1, Ordering::Relaxed);
                stats.last_activity_secs.store(start.elapsed().as_secs(), Ordering::Relaxed);

                let stats_c = stats.clone();
                let cancel_c = cancel.clone();
                tokio::spawn(async move {
                    let mut ssh_stream = ch.into_stream();
                    tokio::select! {
                        _ = cancel_c.cancelled() => {}
                        res = tokio::io::copy_bidirectional(&mut tcp, &mut ssh_stream) => {
                            if let Ok((tx, rx)) = res {
                                stats_c.bytes_tx.fetch_add(tx, Ordering::Relaxed);
                                stats_c.bytes_rx.fetch_add(rx, Ordering::Relaxed);
                            }
                        }
                    }
                    stats_c.active_connections.fetch_sub(1, Ordering::Relaxed);
                    stats_c.last_activity_secs.store(start.elapsed().as_secs(), Ordering::Relaxed);
                });
            }
        }
    }

    if let Ok(owned) = Arc::try_unwrap(handle) {
        owned.close().await;
    }
}

/// Generates a password-free standard `.rdp` connection file pointing strictly at the local loopback tunnel.
pub fn build_rdp_connection_file(local_port: u16, username: &str) -> String {
    let safe_user: String = username
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect();
    format!(
        "full address:s:127.0.0.1:{local_port}\r\n\
         username:s:{safe_user}\r\n\
         prompt for credentials:i:1\r\n\
         authentication level:i:2\r\n\
         negotiate security layer:i:1\r\n\
         enablecredsspsupport:i:1\r\n\
         screen mode id:i:1\r\n\
         smart sizing:i:1\r\n\
         redirectclipboard:i:1\r\n\
         redirectprinters:i:0\r\n\
         redirectcomports:i:0\r\n\
         redirectsmartcards:i:0\r\n\
         drivestoredirect:s:\r\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_rdp_connection_file_is_loopback_and_sanitized() {
        let content = build_rdp_connection_file(54321, "mvb-ops\r\npassword:s:evil");
        assert!(content.contains("full address:s:127.0.0.1:54321"));
        assert!(content.contains("prompt for credentials:i:1"));
        assert!(content.contains("username:s:mvb-opspassword:s:evil\r\n"));
        assert!(!content.contains("\r\npassword:s:evil"));
    }
}
