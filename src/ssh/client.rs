use crate::config::{AuthMethod, HostKeyPolicy, JumpHostConfig, SshConfig};
use crate::error::{Result, MavltBackupError};
use crate::platform;
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::SecretStore;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use russh::client;
use russh::keys::{load_secret_key, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::SftpSession;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::timeout;
use tracing::{debug, info, warn};

#[derive(Debug, Clone, serde::Serialize)]
pub struct HostKeyInfo {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub public_key_b64: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnectionTestResult {
    pub host: String,
    pub port: u16,
    pub via_jump_host: Option<String>,
    pub host_key: Option<HostKeyInfo>,
    pub remote_cwd: String,
    pub latency_ms: u64,
}

struct MavltBackupSshHandler {
    host: String,
    port: u16,
    policy: HostKeyPolicy,
    verifier: HostKeyVerifier,
    captured_key: Arc<Mutex<Option<HostKeyInfo>>>,
    capture_only: bool,
}

impl client::Handler for MavltBackupSshHandler {
    type Error = MavltBackupError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let pubkey = server_public_key.public_key();
        let openssh = pubkey
            .to_openssh()
            .map_err(|e| MavltBackupError::Ssh(format!("failed to encode server public key: {e}")))?;
        let mut parts = openssh.split_whitespace();
        let key_type = parts.next().unwrap_or("unknown").to_string();
        let key_b64 = parts.next().unwrap_or("").to_string();
        let key_blob = B64
            .decode(&key_b64)
            .map_err(|e| MavltBackupError::Ssh(format!("failed to decode server key blob: {e}")))?;

        let fingerprint = HostKeyVerifier::fingerprint_sha256(&key_blob);
        if let Ok(mut guard) = self.captured_key.lock() {
            *guard = Some(HostKeyInfo {
                host: self.host.clone(),
                port: self.port,
                key_type: key_type.clone(),
                public_key_b64: key_b64.clone(),
                fingerprint_sha256: fingerprint.clone(),
            });
        }

        if self.capture_only {
            return Ok(true);
        }

        self.verifier
            .verify(&self.host, self.port, &key_type, &key_blob, self.policy)?;
        Ok(true)
    }
}

pub struct ConnectedSftp {
    pub sftp: SftpSession,
    pub host_key: Option<HostKeyInfo>,
    pub io_timeout: Duration,
    _target_handle: client::Handle<MavltBackupSshHandler>,
    _jump_handle: Option<client::Handle<MavltBackupSshHandler>>,
}

impl ConnectedSftp {
    pub async fn close(self) {
        let _ = self.sftp.close().await;
        let _ = self
            ._target_handle
            .disconnect(russh::Disconnect::ByApplication, "done", "en")
            .await;
        if let Some(jump) = self._jump_handle {
            let _ = jump
                .disconnect(russh::Disconnect::ByApplication, "done", "en")
                .await;
        }
    }
}

fn build_russh_config(keepalive_secs: u64, io_timeout_secs: u64) -> Arc<client::Config> {
    let mut cfg = client::Config::default();
    if keepalive_secs > 0 {
        cfg.keepalive_interval = Some(Duration::from_secs(keepalive_secs));
        cfg.keepalive_max = 3;
    }
    cfg.inactivity_timeout = Some(Duration::from_secs(io_timeout_secs.max(60) * 2));
    Arc::new(cfg)
}

#[allow(clippy::too_many_arguments)]
async fn authenticate_handle(
    handle: &mut client::Handle<MavltBackupSshHandler>,
    host_label: &str,
    username: &str,
    method: AuthMethod,
    private_key_path: Option<&str>,
    passphrase_ref: Option<&str>,
    password_ref: Option<&str>,
    secrets: &SecretStore,
) -> Result<()> {
    let try_key = matches!(method, AuthMethod::PrivateKey | AuthMethod::KeyThenPassword);
    let try_pass = matches!(method, AuthMethod::Password | AuthMethod::KeyThenPassword);

    let mut last_err: Option<String> = None;

    if try_key {
        if let Some(key_path_raw) = private_key_path.filter(|s| !s.trim().is_empty()) {
            let key_path = crate::config::expand_tilde_str(key_path_raw);
            if let Some(warning) = platform::check_private_key_permissions(&key_path) {
                warn!("{warning}");
            }
            let passphrase = match passphrase_ref.filter(|s| !s.trim().is_empty()) {
                Some(r) => Some(secrets.resolve(r)?),
                None => None,
            };

            let key_pair = load_secret_key(
                &key_path,
                passphrase.as_ref().map(|s| s.expose()),
            )
            .map_err(|e| {
                MavltBackupError::Ssh(format!(
                    "failed to load SSH private key '{}' for {host_label}: {e}",
                    key_path.display()
                ))
            })?;

            // Negotiate RSA hash algorithm for OpenSSH 8.8+ compatibility
            let hash_alg = if key_pair.algorithm().is_rsa() {
                handle
                    .best_supported_rsa_hash()
                    .await
                    .ok()
                    .flatten()
                    .flatten()
            } else {
                None
            };

            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key_pair), hash_alg);
            let res = handle
                .authenticate_publickey(username, key_with_alg)
                .await
                .map_err(|e| {
                    MavltBackupError::Ssh(format!(
                        "publickey authentication error on {host_label}: {e}"
                    ))
                })?;

            if res.success() {
                debug!(host = host_label, user = username, "authenticated via SSH public key");
                return Ok(());
            }
            last_err = Some(format!(
                "SSH public key '{}' rejected by {host_label} for user '{username}'",
                key_path.display()
            ));
        } else if method == AuthMethod::PrivateKey {
            return Err(MavltBackupError::Ssh(format!(
                "private_key_path is missing for {host_label}"
            )));
        }
    }

    if try_pass {
        if let Some(pass_ref) = password_ref.filter(|s| !s.trim().is_empty()) {
            let password = secrets.resolve(pass_ref)?;
            let res = handle
                .authenticate_password(username, password.expose())
                .await
                .map_err(|e| {
                    MavltBackupError::Ssh(format!(
                        "password authentication error on {host_label}: {e}"
                    ))
                })?;
            if res.success() {
                debug!(host = host_label, user = username, "authenticated via SSH password");
                return Ok(());
            }
            last_err = Some(format!(
                "SSH password rejected by {host_label} for user '{username}'"
            ));
        } else if method == AuthMethod::Password {
            return Err(MavltBackupError::Ssh(format!(
                "password_ref is missing for {host_label}"
            )));
        }
    }

    Err(MavltBackupError::Ssh(last_err.unwrap_or_else(|| {
        format!("SSH authentication failed for {username}@{host_label}")
    })))
}

async fn connect_jump_host(
    jump: &JumpHostConfig,
    policy: HostKeyPolicy,
    verifier: &HostKeyVerifier,
    secrets: &SecretStore,
) -> Result<client::Handle<MavltBackupSshHandler>> {
    let connect_dur = Duration::from_secs(jump.connect_timeout_secs.max(5));
    let captured = Arc::new(Mutex::new(None));
    let handler = MavltBackupSshHandler {
        host: jump.host.clone(),
        port: jump.port,
        policy,
        verifier: verifier.clone(),
        captured_key: captured,
        capture_only: false,
    };

    let cfg = build_russh_config(15, 60);
    let mut handle = timeout(
        connect_dur,
        client::connect(cfg, (jump.host.as_str(), jump.port), handler),
    )
    .await
    .map_err(|_| {
        MavltBackupError::Ssh(format!(
            "timed out connecting to jump host {}:{} after {}s",
            jump.host, jump.port, jump.connect_timeout_secs
        ))
    })??;

    let label = format!("{}:{}", jump.host, jump.port);
    authenticate_handle(
        &mut handle,
        &label,
        &jump.username,
        jump.auth_method,
        jump.private_key_path.as_deref(),
        jump.passphrase_ref.as_deref(),
        jump.password_ref.as_deref(),
        secrets,
    )
    .await?;

    info!(jump_host = %label, "connected to SSH jump host");
    Ok(handle)
}

/// Connects to the target SSH server (optionally tunneling through a jump host) and starts an SFTP session.
pub async fn connect_sftp(
    ssh: &SshConfig,
    target_policy: HostKeyPolicy,
    jump_policy: Option<HostKeyPolicy>,
    verifier: &HostKeyVerifier,
    secrets: &SecretStore,
) -> Result<ConnectedSftp> {
    let connect_dur = Duration::from_secs(ssh.connect_timeout_secs.max(5));
    let io_dur = Duration::from_secs(ssh.io_timeout_secs.max(10));
    let russh_cfg = build_russh_config(ssh.keepalive_interval_secs, ssh.io_timeout_secs);

    let captured_key = Arc::new(Mutex::new(None));
    let handler = MavltBackupSshHandler {
        host: ssh.host.clone(),
        port: ssh.port,
        policy: target_policy,
        verifier: verifier.clone(),
        captured_key: captured_key.clone(),
        capture_only: false,
    };

    let (mut target_handle, jump_handle) = if let Some(ref jump) = ssh.jump_host {
        let j_policy = jump_policy.unwrap_or(target_policy);
        let jh = connect_jump_host(jump, j_policy, verifier, secrets).await?;
        let tunnel = timeout(
            connect_dur,
            jh.channel_open_direct_tcpip(ssh.host.clone(), ssh.port as u32, "127.0.0.1", 0),
        )
        .await
        .map_err(|_| {
            MavltBackupError::Ssh(format!(
                "timed out opening direct-tcpip tunnel to {}:{} via jump host {}:{}",
                ssh.host, ssh.port, jump.host, jump.port
            ))
        })?
        .map_err(|e| {
            MavltBackupError::Ssh(format!(
                "failed to open direct-tcpip tunnel to {}:{} via jump host: {e}",
                ssh.host, ssh.port
            ))
        })?;

        let stream = tunnel.into_stream();
        let th = timeout(
            connect_dur,
            client::connect_stream(russh_cfg, stream, handler),
        )
        .await
        .map_err(|_| {
            MavltBackupError::Ssh(format!(
                "timed out handshaking with {}:{} over jump host tunnel",
                ssh.host, ssh.port
            ))
        })??;
        (th, Some(jh))
    } else {
        let th = timeout(
            connect_dur,
            client::connect(russh_cfg, (ssh.host.as_str(), ssh.port), handler),
        )
        .await
        .map_err(|_| {
            MavltBackupError::Ssh(format!(
                "timed out connecting to {}:{} after {}s",
                ssh.host, ssh.port, ssh.connect_timeout_secs
            ))
        })??;
        (th, None)
    };

    let host_label = format!("{}:{}", ssh.host, ssh.port);
    authenticate_handle(
        &mut target_handle,
        &host_label,
        &ssh.username,
        ssh.auth_method,
        ssh.private_key_path.as_deref(),
        ssh.passphrase_ref.as_deref(),
        ssh.password_ref.as_deref(),
        secrets,
    )
    .await?;

    let channel = timeout(io_dur, target_handle.channel_open_session())
        .await
        .map_err(|_| MavltBackupError::Sftp("timed out opening SSH session channel".into()))?
        .map_err(|e| MavltBackupError::Sftp(format!("failed to open SSH session channel: {e}")))?;

    timeout(io_dur, channel.request_subsystem(true, "sftp"))
        .await
        .map_err(|_| MavltBackupError::Sftp("timed out requesting sftp subsystem".into()))?
        .map_err(|e| MavltBackupError::Sftp(format!("failed to start sftp subsystem: {e}")))?;

    let sftp = timeout(io_dur, SftpSession::new(channel.into_stream()))
        .await
        .map_err(|_| MavltBackupError::Sftp("timed out initializing SFTP session".into()))?
        .map_err(|e| MavltBackupError::Sftp(format!("SFTP session init failed: {e}")))?;

    let host_key = captured_key.lock().ok().and_then(|g| g.clone());

    Ok(ConnectedSftp {
        sftp,
        host_key,
        io_timeout: io_dur,
        _target_handle: target_handle,
        _jump_handle: jump_handle,
    })
}

/// Tests full SSH + SFTP connectivity and returns latency, host key fingerprint, and remote cwd.
pub async fn test_connection(
    ssh: &SshConfig,
    target_policy: HostKeyPolicy,
    jump_policy: Option<HostKeyPolicy>,
    verifier: &HostKeyVerifier,
    secrets: &SecretStore,
) -> Result<ConnectionTestResult> {
    let start = std::time::Instant::now();
    let conn = connect_sftp(ssh, target_policy, jump_policy, verifier, secrets).await?;
    let cwd = timeout(conn.io_timeout, conn.sftp.canonicalize("."))
        .await
        .map_err(|_| MavltBackupError::Sftp("timed out querying remote cwd".into()))?
        .map_err(|e| MavltBackupError::Sftp(format!("SFTP canonicalize failed: {e}")))?;
    let latency_ms = start.elapsed().as_millis() as u64;
    let host_key = conn.host_key.clone();
    conn.close().await;

    Ok(ConnectionTestResult {
        host: ssh.host.clone(),
        port: ssh.port,
        via_jump_host: ssh
            .jump_host
            .as_ref()
            .map(|j| format!("{}:{}", j.host, j.port)),
        host_key,
        remote_cwd: cwd,
        latency_ms,
    })
}

/// Connects to an SSH server solely to fetch its host public key (for `mavltbackup host-key trust`).
pub async fn probe_host_key(
    host: &str,
    port: u16,
    timeout_secs: u64,
    verifier: &HostKeyVerifier,
) -> Result<HostKeyInfo> {
    let captured = Arc::new(Mutex::new(None));
    let handler = MavltBackupSshHandler {
        host: host.to_string(),
        port,
        policy: HostKeyPolicy::AcceptAny,
        verifier: verifier.clone(),
        captured_key: captured.clone(),
        capture_only: true,
    };

    let cfg = build_russh_config(0, timeout_secs);
    let handle = timeout(
        Duration::from_secs(timeout_secs.max(5)),
        client::connect(cfg, (host, port), handler),
    )
    .await
    .map_err(|_| {
        MavltBackupError::Ssh(format!(
            "timed out probing host key on {host}:{port} after {timeout_secs}s"
        ))
    })??;

    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "probe complete", "en")
        .await;

    captured
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or_else(|| {
            MavltBackupError::Ssh(format!("server {host}:{port} did not present a host key"))
        })
}
