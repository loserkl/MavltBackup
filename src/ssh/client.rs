use crate::common::remote_path::RemoteOs;
use crate::common::windows_path::{build_powershell_invocation, looks_like_windows_path};
use crate::config::{AuthMethod, HostKeyPolicy, JumpHostConfig, SshConfig};
use crate::error::{MavltBackupError, Result};
use crate::platform;
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::SecretStore;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use russh::client;
use russh::keys::{load_secret_key, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::{RawSftpSession, SftpSession};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const MAX_EXEC_CAPTURE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, serde::Serialize)]
pub struct RemoteExecResult {
    pub exit_code: u32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stdout_truncated: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stderr_truncated: bool,
}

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
    pub detected_os: RemoteOs,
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
        let openssh = pubkey.to_openssh().map_err(|e| {
            MavltBackupError::Ssh(format!("failed to encode server public key: {e}"))
        })?;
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
    target_handle: client::Handle<MavltBackupSshHandler>,
    _jump_handle: Option<client::Handle<MavltBackupSshHandler>>,
}

fn append_capped(buf: &mut Vec<u8>, chunk: &[u8], cap: usize) -> bool {
    if buf.len() >= cap {
        return !chunk.is_empty();
    }
    let remain = cap - buf.len();
    let take = chunk.len().min(remain);
    buf.extend_from_slice(&chunk[..take]);
    chunk.len() > remain
}

impl ConnectedSftp {
    /// Returns true if the underlying target SSH session handle has already closed.
    pub fn is_closed(&self) -> bool {
        self.target_handle.is_closed()
    }

    /// Executes a remote command on a fresh SSH session channel over the already verified connection.
    /// Captures stdout/stderr up to 256 KiB each, enforces a hard timeout, and honors cancellation.
    pub async fn exec_remote(
        &self,
        command: &str,
        stdin_bytes: Option<&[u8]>,
        exec_timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<RemoteExecResult> {
        self.exec_remote_with_cap(
            command,
            stdin_bytes,
            exec_timeout,
            MAX_EXEC_CAPTURE_BYTES,
            cancel,
        )
        .await
    }

    /// Executes a remote command with an explicit per-stream stdout/stderr capture limit in bytes
    /// and reports whether either stream exceeded the cap (`stdout_truncated` / `stderr_truncated`).
    pub async fn exec_remote_with_cap(
        &self,
        command: &str,
        stdin_bytes: Option<&[u8]>,
        exec_timeout: Duration,
        max_capture_bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<RemoteExecResult> {
        let cap = max_capture_bytes.max(1024);
        let start = std::time::Instant::now();
        let deadline = tokio::time::Instant::now() + exec_timeout;

        let mut channel = timeout(self.io_timeout, self.target_handle.channel_open_session())
            .await
            .map_err(|_| {
                MavltBackupError::RemoteExec("timed out opening SSH exec session channel".into())
            })?
            .map_err(|e| {
                MavltBackupError::RemoteExec(format!(
                    "failed to open SSH exec session channel: {e}"
                ))
            })?;

        timeout(self.io_timeout, channel.exec(true, command))
            .await
            .map_err(|_| MavltBackupError::RemoteExec("timed out sending SSH exec request".into()))?
            .map_err(|e| {
                MavltBackupError::RemoteExec(format!("SSH exec request rejected by server: {e}"))
            })?;

        if let Some(payload) = stdin_bytes {
            timeout(self.io_timeout, channel.data(payload))
                .await
                .map_err(|_| {
                    MavltBackupError::RemoteExec(
                        "timed out sending script payload over SSH stdin".into(),
                    )
                })?
                .map_err(|e| {
                    MavltBackupError::RemoteExec(format!(
                        "failed writing script payload to SSH stdin: {e}"
                    ))
                })?;
        }
        // Always close stdin so remote scripts never block waiting for interactive prompts.
        let _ = timeout(self.io_timeout, channel.eof()).await;

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let mut stdout_truncated = false;
        let mut stderr_truncated = false;
        let mut exit_code: Option<u32> = None;
        let mut signal_err: Option<String> = None;

        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                let _ = channel.close().await;
                return Err(MavltBackupError::RemoteExec(format!(
                    "remote pre-exec timed out after {}s",
                    exec_timeout.as_secs()
                )));
            }

            let msg = tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = timeout(Duration::from_secs(2), channel.close()).await;
                    return Err(MavltBackupError::Cancelled);
                }
                res = timeout(remaining, channel.wait()) => {
                    match res {
                        Ok(m) => m,
                        Err(_) => {
                            let _ = timeout(Duration::from_secs(2), channel.close()).await;
                            return Err(MavltBackupError::RemoteExec(format!(
                                "remote command timed out after {}s",
                                exec_timeout.as_secs()
                            )));
                        }
                    }
                }
            };

            match msg {
                Some(russh::ChannelMsg::Data { data }) => {
                    if append_capped(&mut stdout_buf, data.as_ref(), cap) {
                        stdout_truncated = true;
                    }
                }
                Some(russh::ChannelMsg::ExtendedData { data, ext }) => {
                    if ext == 1 && append_capped(&mut stderr_buf, data.as_ref(), cap) {
                        stderr_truncated = true;
                    }
                }
                Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                    exit_code = Some(exit_status);
                }
                Some(russh::ChannelMsg::ExitSignal {
                    signal_name,
                    error_message,
                    ..
                }) => {
                    signal_err = Some(format!("{signal_name:?}: {error_message}"));
                }
                Some(russh::ChannelMsg::Eof) => {}
                Some(russh::ChannelMsg::Close) | None => break,
                _ => {}
            }
        }

        if let Some(sig) = signal_err {
            return Err(MavltBackupError::RemoteExec(format!(
                "remote command terminated by signal: {sig}"
            )));
        }

        let Some(code) = exit_code else {
            return Err(MavltBackupError::RemoteExec(
                "remote command channel closed without exit status".into(),
            ));
        };

        Ok(RemoteExecResult {
            exit_code: code,
            stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
            duration_ms: start.elapsed().as_millis() as u64,
            stdout_truncated,
            stderr_truncated,
        })
    }

    /// Executes a PowerShell script on a Windows OpenSSH server using UTF-8 output encoding
    /// and `-EncodedCommand` (UTF-16LE Base64, immune to cmd.exe quoting and GBK garbling).
    pub async fn exec_powershell(
        &self,
        script: &str,
        exec_timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<RemoteExecResult> {
        self.exec_powershell_with_cap(script, exec_timeout, MAX_EXEC_CAPTURE_BYTES, cancel)
            .await
    }

    /// Executes a PowerShell script on Windows with an explicit stdout/stderr capture cap.
    pub async fn exec_powershell_with_cap(
        &self,
        script: &str,
        exec_timeout: Duration,
        max_capture_bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<RemoteExecResult> {
        let (cmd, stdin_bytes) = build_powershell_invocation(script);
        self.exec_remote_with_cap(
            &cmd,
            stdin_bytes.as_deref(),
            exec_timeout,
            max_capture_bytes,
            cancel,
        )
        .await
    }

    /// Opens an encrypted SSH `direct-tcpip` forwarding channel from the target host.
    pub async fn open_direct_tcpip(
        &self,
        dest_host: &str,
        dest_port: u16,
    ) -> Result<russh::Channel<client::Msg>> {
        timeout(
            self.io_timeout,
            self.target_handle.channel_open_direct_tcpip(
                dest_host.to_string(),
                dest_port as u32,
                "127.0.0.1",
                0,
            ),
        )
        .await
        .map_err(|_| {
            MavltBackupError::Ssh(format!(
                "timed out opening SSH tunnel channel to {dest_host}:{dest_port}"
            ))
        })?
        .map_err(|e| {
            MavltBackupError::Ssh(format!(
                "SSH 服务器拒绝端口转发到 {dest_host}:{dest_port}（请确认 sshd_config 中 AllowTcpForwarding 未被关闭）：{e}"
            ))
        })
    }

    /// Streams raw stdout chunks of a remote command directly into an `mpsc` channel (e.g. `tar -czf -`),
    /// avoiding temporary files on the remote host and keeping peak RAM bounded.
    pub async fn exec_remote_stdout_stream_with_stdin(
        &self,
        command: &str,
        stdin_bytes: Option<&[u8]>,
        tx: tokio::sync::mpsc::Sender<std::result::Result<axum::body::Bytes, std::io::Error>>,
    ) {
        let open_res = timeout(self.io_timeout, self.target_handle.channel_open_session()).await;
        let mut channel = match open_res {
            Ok(Ok(ch)) => ch,
            Ok(Err(e)) => {
                let _ = tx
                    .send(Err(std::io::Error::other(format!(
                        "SSH session error: {e}"
                    ))))
                    .await;
                return;
            }
            Err(_) => {
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timed out opening SSH channel",
                    )))
                    .await;
                return;
            }
        };

        if let Err(e) = timeout(self.io_timeout, channel.exec(true, command))
            .await
            .map_err(|_| "timed out starting remote stream".to_string())
            .and_then(|r| r.map_err(|err| err.to_string()))
        {
            let _ = tx.send(Err(std::io::Error::other(e))).await;
            let _ = channel.close().await;
            return;
        }
        if let Some(input) = stdin_bytes {
            if !input.is_empty() {
                if let Err(e) = timeout(self.io_timeout, channel.data(input))
                    .await
                    .map_err(|_| "timed out writing remote stream stdin".to_string())
                    .and_then(|r| r.map_err(|err| err.to_string()))
                {
                    let _ = tx.send(Err(std::io::Error::other(e))).await;
                    let _ = channel.close().await;
                    return;
                }
            }
        }
        let _ = timeout(self.io_timeout, channel.eof()).await;

        let mut stderr_buf = Vec::new();
        let mut exit_code: Option<u32> = None;
        loop {
            match timeout(Duration::from_secs(120), channel.wait()).await {
                Ok(Some(russh::ChannelMsg::Data { data })) => {
                    if tx
                        .send(Ok(axum::body::Bytes::copy_from_slice(data.as_ref())))
                        .await
                        .is_err()
                    {
                        let _ = channel.close().await;
                        break;
                    }
                }
                Ok(Some(russh::ChannelMsg::ExtendedData { data, ext })) => {
                    if ext == 1 {
                        append_capped(&mut stderr_buf, data.as_ref(), 4096);
                    }
                }
                Ok(Some(russh::ChannelMsg::ExitStatus { exit_status })) => {
                    exit_code = Some(exit_status);
                }
                Ok(Some(russh::ChannelMsg::Close)) | Ok(None) => break,
                Ok(_) => {}
                Err(_) => {
                    let _ = tx
                        .send(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "remote stream timed out",
                        )))
                        .await;
                    let _ = channel.close().await;
                    break;
                }
            }
        }

        match exit_code {
            Some(0) => {}
            Some(code) => {
                let err_msg = String::from_utf8_lossy(&stderr_buf);
                let _ = tx
                    .send(Err(std::io::Error::other(format!(
                        "remote archive stream exited {code}: {}",
                        err_msg.trim()
                    ))))
                    .await;
            }
            None => {
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "remote archive stream closed without exit status",
                    )))
                    .await;
            }
        }
    }

    pub async fn close(self) {
        let _ = self.sftp.close().await;
        let _ = self
            .target_handle
            .disconnect(russh::Disconnect::ByApplication, "done", "en")
            .await;
        if let Some(jump) = self._jump_handle {
            let _ = jump
                .disconnect(russh::Disconnect::ByApplication, "done", "en")
                .await;
        }
    }
}

fn build_russh_config(
    keepalive_secs: u64,
    io_timeout_secs: u64,
    min_inactivity_secs: u64,
) -> Arc<client::Config> {
    let mut cfg = client::Config::default();
    if keepalive_secs > 0 {
        cfg.keepalive_interval = Some(Duration::from_secs(keepalive_secs));
        cfg.keepalive_max = 3;
    }
    let inactivity = io_timeout_secs
        .max(60)
        .saturating_mul(2)
        .max(min_inactivity_secs);
    cfg.inactivity_timeout = Some(Duration::from_secs(inactivity));
    // Match russh-sftp's 16x concurrent read pipeline so WAN transfers don't stall on flow control.
    cfg.window_size = 4 * 1024 * 1024;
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

            let key_pair = load_secret_key(&key_path, passphrase.as_ref().map(|s| s.expose()))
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
                debug!(
                    host = host_label,
                    user = username,
                    "authenticated via SSH public key"
                );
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
                debug!(
                    host = host_label,
                    user = username,
                    "authenticated via SSH password"
                );
                return Ok(());
            }
            // Fallback to SSH `keyboard-interactive` authentication when servers (e.g. PAM/OpenSSH configs)
            // disable plain `password` auth in favor of challenge-response password prompts.
            if let Ok(mut kbd_resp) = handle
                .authenticate_keyboard_interactive_start(username, None)
                .await
            {
                let mut rounds = 0u8;
                loop {
                    match kbd_resp {
                        client::KeyboardInteractiveAuthResponse::Success => {
                            debug!(
                                host = host_label,
                                user = username,
                                "authenticated via SSH keyboard-interactive"
                            );
                            return Ok(());
                        }
                        client::KeyboardInteractiveAuthResponse::Failure { .. } => break,
                        client::KeyboardInteractiveAuthResponse::InfoRequest {
                            prompts, ..
                        } => {
                            rounds = rounds.saturating_add(1);
                            if rounds > 4 {
                                break;
                            }
                            let answers: Vec<String> = prompts
                                .iter()
                                .map(|_| password.expose().to_string())
                                .collect();
                            match handle
                                .authenticate_keyboard_interactive_respond(answers)
                                .await
                            {
                                Ok(next) => kbd_resp = next,
                                Err(_) => break,
                            }
                        }
                    }
                }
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
    min_inactivity_secs: u64,
    verifier: &HostKeyVerifier,
    secrets: &SecretStore,
    trace: &mut DraftTrace,
) -> Result<client::Handle<MavltBackupSshHandler>> {
    let connect_dur = Duration::from_secs(jump.connect_timeout_secs.max(5));
    let captured = Arc::new(Mutex::new(None));
    let handler = MavltBackupSshHandler {
        host: jump.host.clone(),
        port: jump.port,
        policy,
        verifier: verifier.clone(),
        captured_key: captured.clone(),
        capture_only: false,
    };

    let cfg = build_russh_config(15, 60, min_inactivity_secs);
    let stream = timeout(
        connect_dur,
        tokio::net::TcpStream::connect((jump.host.as_str(), jump.port)),
    )
    .await
    .map_err(|_| MavltBackupError::Ssh("timed out connecting to jump host".into()))??;
    trace.next(Some(captured));
    let mut handle = timeout(connect_dur, client::connect_stream(cfg, stream, handler))
        .await
        .map_err(|_| {
            MavltBackupError::Ssh(format!(
                "timed out connecting to jump host {}:{} after {}s",
                jump.host, jump.port, jump.connect_timeout_secs
            ))
        })??;

    trace.next(None);
    let label = format!("{}:{}", jump.host, jump.port);
    timeout(
        connect_dur,
        authenticate_handle(
            &mut handle,
            &label,
            &jump.username,
            jump.auth_method,
            jump.private_key_path.as_deref(),
            jump.passphrase_ref.as_deref(),
            jump.password_ref.as_deref(),
            secrets,
        ),
    )
    .await
    .map_err(|_| MavltBackupError::Ssh("跳板机 SSH 认证超时".into()))??;

    info!(jump_host = %label, "connected to SSH jump host");
    Ok(handle)
}

/// Shared by full SFTP sessions and key-only inspection. Never fall back to a direct connection.
async fn handshake_via_jump(
    jh: &client::Handle<MavltBackupSshHandler>,
    jump: &JumpHostConfig,
    ssh: &SshConfig,
    russh_cfg: Arc<client::Config>,
    handler: MavltBackupSshHandler,
    trace: &mut DraftTrace,
) -> Result<client::Handle<MavltBackupSshHandler>> {
    let connect_dur = Duration::from_secs(ssh.connect_timeout_secs.max(5));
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

    trace.next(Some(handler.captured_key.clone()));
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
    Ok(th)
}

/// Authenticate only the bastion. The target receives no password or client key during inspection.
pub async fn probe_host_key_via_jump(
    ssh: &SshConfig,
    jump_policy: HostKeyPolicy,
    verifier: &HostKeyVerifier,
    secrets: &SecretStore,
) -> Result<HostKeyInfo> {
    let jump = ssh
        .jump_host
        .as_deref()
        .ok_or_else(|| MavltBackupError::Validation("经跳板机核验指纹需要跳板机配置".into()))?;
    let mut trace = DraftTrace::default();
    let jh = connect_jump_host(jump, jump_policy, 0, verifier, secrets, &mut trace).await?;
    let captured = Arc::new(Mutex::new(None));
    let handler = MavltBackupSshHandler {
        host: ssh.host.clone(),
        port: ssh.port,
        policy: HostKeyPolicy::Strict,
        verifier: verifier.clone(),
        captured_key: captured.clone(),
        capture_only: true,
    };
    let cfg = build_russh_config(0, ssh.io_timeout_secs, 0);
    let handle = handshake_via_jump(&jh, jump, ssh, cfg, handler, &mut trace).await?;
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "probe complete", "en")
        .await;
    let _ = jh
        .disconnect(russh::Disconnect::ByApplication, "probe complete", "en")
        .await;
    captured
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or_else(|| MavltBackupError::Ssh("目标主机未提供 SSH 主机密钥".into()))
}

/// Connects to the target SSH server (optionally tunneling through a jump host) and starts an SFTP session.
pub async fn connect_sftp(
    ssh: &SshConfig,
    target_policy: HostKeyPolicy,
    jump_policy: Option<HostKeyPolicy>,
    verifier: &HostKeyVerifier,
    secrets: &SecretStore,
) -> Result<ConnectedSftp> {
    connect_sftp_with_idle_timeout(ssh, target_policy, jump_policy, 0, verifier, secrets).await
}

/// Same as `connect_sftp`, allowing callers (e.g. long-running `pre_exec`) to raise SSH inactivity timeout.
pub async fn connect_sftp_with_idle_timeout(
    ssh: &SshConfig,
    target_policy: HostKeyPolicy,
    jump_policy: Option<HostKeyPolicy>,
    min_inactivity_secs: u64,
    verifier: &HostKeyVerifier,
    secrets: &SecretStore,
) -> Result<ConnectedSftp> {
    let SftpChannel {
        channel,
        target_handle,
        jump_handle,
        host_key,
        io_dur,
    } = open_sftp_channel(
        ssh,
        target_policy,
        jump_policy,
        min_inactivity_secs,
        verifier,
        secrets,
        &mut DraftTrace::default(),
    )
    .await?;
    let sftp_cfg = russh_sftp::client::Config {
        request_timeout_secs: io_dur.as_secs().max(10),
        ..Default::default()
    };
    let sftp = timeout(
        io_dur,
        SftpSession::new_with_config(channel.into_stream(), sftp_cfg),
    )
    .await
    .map_err(|_| MavltBackupError::Sftp("timed out initializing SFTP session".into()))?
    .map_err(|e| MavltBackupError::Sftp(format!("SFTP session init failed: {e}")))?;

    Ok(ConnectedSftp {
        sftp,
        host_key,
        io_timeout: io_dur,
        target_handle,
        _jump_handle: jump_handle,
    })
}

struct SftpChannel {
    channel: russh::Channel<client::Msg>,
    target_handle: client::Handle<MavltBackupSshHandler>,
    jump_handle: Option<client::Handle<MavltBackupSshHandler>>,
    host_key: Option<HostKeyInfo>,
    io_dur: Duration,
}

/// Scheduled jobs, dedicated sessions and interactive drafts use the same wire sequence.
async fn open_sftp_channel(
    ssh: &SshConfig,
    target_policy: HostKeyPolicy,
    jump_policy: Option<HostKeyPolicy>,
    min_inactivity_secs: u64,
    verifier: &HostKeyVerifier,
    secrets: &SecretStore,
    trace: &mut DraftTrace,
) -> Result<SftpChannel> {
    let connect_dur = Duration::from_secs(ssh.connect_timeout_secs.max(5));
    let io_dur = Duration::from_secs(ssh.io_timeout_secs.max(10));
    let russh_cfg = build_russh_config(
        ssh.keepalive_interval_secs,
        ssh.io_timeout_secs,
        min_inactivity_secs,
    );

    let captured_key = Arc::new(Mutex::new(None));
    let handler = MavltBackupSshHandler {
        host: ssh.host.clone(),
        port: ssh.port,
        policy: target_policy,
        verifier: verifier.clone(),
        captured_key: captured_key.clone(),
        capture_only: false,
    };

    trace.next(None);
    let (mut target_handle, jump_handle) = if let Some(ref jump) = ssh.jump_host {
        let policy = jump_policy.unwrap_or(target_policy);
        let jh =
            connect_jump_host(jump, policy, min_inactivity_secs, verifier, secrets, trace).await?;
        trace.next(None);
        let th = handshake_via_jump(&jh, jump, ssh, russh_cfg, handler, trace).await?;
        (th, Some(jh))
    } else {
        let stream = timeout(
            connect_dur,
            tokio::net::TcpStream::connect((ssh.host.as_str(), ssh.port)),
        )
        .await
        .map_err(|_| MavltBackupError::Ssh("timed out connecting to target".into()))??;
        trace.next(Some(captured_key.clone()));
        let th = timeout(
            connect_dur,
            client::connect_stream(russh_cfg, stream, handler),
        )
        .await
        .map_err(|_| {
            if ssh.port == 3389 {
                MavltBackupError::Ssh(format!(
                    "连接 {}:{} SSH 握手超时（{}s）：3389 通常是 Windows 远程桌面 (RDP) 端口而非 SSH；请改用「远程桌面直连 (RDP)」模式，或填写真实的 OpenSSH 端口",
                    ssh.host, ssh.port, ssh.connect_timeout_secs
                ))
            } else {
                MavltBackupError::Ssh(format!(
                    "timed out connecting to {}:{} after {}s (目标端口未返回 SSH 握手标识，若该端口运行的是 Windows RDP 远程桌面，请使用「远程桌面直连 (RDP)」模式)",
                    ssh.host, ssh.port, ssh.connect_timeout_secs
                ))
            }
        })??;
        (th, None)
    };

    trace.next(None);
    let host_label = format!("{}:{}", ssh.host, ssh.port);
    timeout(
        connect_dur,
        authenticate_handle(
            &mut target_handle,
            &host_label,
            &ssh.username,
            ssh.auth_method,
            ssh.private_key_path.as_deref(),
            ssh.passphrase_ref.as_deref(),
            ssh.password_ref.as_deref(),
            secrets,
        ),
    )
    .await
    .map_err(|_| MavltBackupError::Ssh("目标主机 SSH 认证超时".into()))??;

    trace.next(None);
    let channel = timeout(io_dur, target_handle.channel_open_session())
        .await
        .map_err(|_| MavltBackupError::Sftp("timed out opening SSH session channel".into()))?
        .map_err(|e| MavltBackupError::Sftp(format!("failed to open SSH session channel: {e}")))?;

    timeout(io_dur, channel.request_subsystem(true, "sftp"))
        .await
        .map_err(|_| MavltBackupError::Sftp("timed out requesting sftp subsystem".into()))?
        .map_err(|e| MavltBackupError::Sftp(format!("failed to start sftp subsystem: {e}")))?;

    let host_key = captured_key.lock().ok().and_then(|g| g.clone());
    Ok(SftpChannel {
        channel,
        target_handle,
        jump_handle,
        host_key,
        io_dur,
    })
}

/// Dedicated SSH handle for encrypted `direct-tcpip` port-forwarding tunnels (e.g. Windows RDP),
/// isolated from the SFTP session pool so long-lived desktop sessions never block file/ops calls.
pub struct SshTunnelHandle {
    pub host_key: Option<HostKeyInfo>,
    pub io_timeout: Duration,
    target_handle: client::Handle<MavltBackupSshHandler>,
    jump_handle: Option<client::Handle<MavltBackupSshHandler>>,
}

impl SshTunnelHandle {
    pub async fn open_direct_tcpip(
        &self,
        dest_host: &str,
        dest_port: u16,
    ) -> Result<russh::Channel<client::Msg>> {
        timeout(
            self.io_timeout,
            self.target_handle.channel_open_direct_tcpip(
                dest_host.to_string(),
                dest_port as u32,
                "127.0.0.1",
                0,
            ),
        )
        .await
        .map_err(|_| {
            MavltBackupError::Ssh(format!(
                "打开加密隧道到 {dest_host}:{dest_port} 超时"
            ))
        })?
        .map_err(|e| {
            MavltBackupError::Ssh(format!(
                "SSH 服务器拒绝转发到 {dest_host}:{dest_port}（请确认远端 sshd_config 允许 AllowTcpForwarding）：{e}"
            ))
        })
    }

    pub async fn close(self) {
        let _ = self
            .target_handle
            .disconnect(russh::Disconnect::ByApplication, "tunnel closed", "en")
            .await;
        if let Some(jump) = self.jump_handle {
            let _ = jump
                .disconnect(russh::Disconnect::ByApplication, "tunnel closed", "en")
                .await;
        }
    }
}

/// Connects and authenticates an SSH transport handle solely for `direct-tcpip` tunneling (no SFTP).
pub async fn connect_ssh_tunnel_handle(
    ssh: &SshConfig,
    target_policy: HostKeyPolicy,
    jump_policy: Option<HostKeyPolicy>,
    verifier: &HostKeyVerifier,
    secrets: &SecretStore,
) -> Result<SshTunnelHandle> {
    let connect_dur = Duration::from_secs(ssh.connect_timeout_secs.max(5));
    let io_dur = Duration::from_secs(ssh.io_timeout_secs.max(15));
    // Keepalive every 15s and 30-min inactivity cap for interactive RDP tunnels
    let russh_cfg = build_russh_config(
        ssh.keepalive_interval_secs.max(15),
        ssh.io_timeout_secs,
        1800,
    );

    let captured_key = Arc::new(Mutex::new(None));
    let handler = MavltBackupSshHandler {
        host: ssh.host.clone(),
        port: ssh.port,
        policy: target_policy,
        verifier: verifier.clone(),
        captured_key: captured_key.clone(),
        capture_only: false,
    };

    let mut trace = DraftTrace::default();
    let (mut target_handle, jump_handle) = if let Some(ref jump) = ssh.jump_host {
        let policy = jump_policy.unwrap_or(target_policy);
        let jh = connect_jump_host(jump, policy, 1800, verifier, secrets, &mut trace).await?;
        let th = handshake_via_jump(&jh, jump, ssh, russh_cfg, handler, &mut trace).await?;
        (th, Some(jh))
    } else {
        let stream = timeout(
            connect_dur,
            tokio::net::TcpStream::connect((ssh.host.as_str(), ssh.port)),
        )
        .await
        .map_err(|_| MavltBackupError::Ssh("timed out connecting to target".into()))??;
        let th = timeout(
            connect_dur,
            client::connect_stream(russh_cfg, stream, handler),
        )
        .await
        .map_err(|_| {
            if ssh.port == 3389 {
                MavltBackupError::Ssh(format!(
                    "连接 {}:{} SSH 握手超时（{}s）：3389 通常是 Windows 远程桌面 (RDP) 端口而非 SSH；请改用「远程桌面直连 (RDP)」模式，或填写真实的 OpenSSH 端口",
                    ssh.host, ssh.port, ssh.connect_timeout_secs
                ))
            } else {
                MavltBackupError::Ssh(format!(
                    "timed out connecting to {}:{} after {}s (目标端口未返回 SSH 握手标识，若该端口运行的是 Windows RDP 远程桌面，请使用「远程桌面直连 (RDP)」模式)",
                    ssh.host, ssh.port, ssh.connect_timeout_secs
                ))
            }
        })??;
        (th, None)
    };

    let host_label = format!("{}:{}", ssh.host, ssh.port);
    timeout(
        connect_dur,
        authenticate_handle(
            &mut target_handle,
            &host_label,
            &ssh.username,
            ssh.auth_method,
            ssh.private_key_path.as_deref(),
            ssh.passphrase_ref.as_deref(),
            ssh.password_ref.as_deref(),
            secrets,
        ),
    )
    .await
    .map_err(|_| MavltBackupError::Ssh("目标主机 SSH 认证超时".into()))??;

    let host_key = captured_key.lock().ok().and_then(|g| g.clone());
    Ok(SshTunnelHandle {
        host_key,
        io_timeout: io_dur,
        target_handle,
        jump_handle,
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
    let detected_os = if looks_like_windows_path(&cwd) {
        RemoteOs::Windows
    } else {
        RemoteOs::Linux
    };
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
        detected_os,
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

    let cfg = build_russh_config(0, timeout_secs, 0);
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

    captured.lock().ok().and_then(|g| g.clone()).ok_or_else(|| {
        MavltBackupError::Ssh(format!("server {host}:{port} did not present a host key"))
    })
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DraftTestStep {
    pub stage: String,
    pub label: String,
    /// One of: "pending_confirm", "success", "failed", "skipped", "not_run"
    pub status: String,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_key: Option<HostKeyInfo>,
}

impl DraftTestStep {
    fn new(stage: &str, label: &str) -> Self {
        Self {
            stage: stage.to_string(),
            label: label.to_string(),
            status: "not_run".to_string(),
            duration_ms: 0,
            error_code: None,
            suggestion: None,
            host_key: None,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DetailedDraftTestOutcome {
    pub ok: bool,
    pub pending_confirm: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub host: String,
    pub port: u16,
    pub via_jump_host: Option<String>,
    pub host_key: Option<HostKeyInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub untrusted_host_key: Option<HostKeyInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub untrusted_role: Option<String>,
    pub remote_cwd: String,
    pub detected_os: RemoteOs,
    pub latency_ms: u64,
    pub steps: Vec<DraftTestStep>,
}

fn classify_auth_failure(prefix: &str, role_cn: &str, err: &MavltBackupError) -> (String, String) {
    let raw = err.to_string().to_ascii_lowercase();
    if raw.contains("超时") || raw.contains("timed out") {
        (
            format!("{prefix}_auth_timeout"),
            format!("{role_cn}认证响应超时，请检查网络质量或适当调大连接超时秒数"),
        )
    } else if raw.contains("load ssh private key") || raw.contains("passphrase") {
        (
            format!("{prefix}_key_load_failed"),
            format!("{role_cn}私钥读取或口令校验失败，请检查私钥文件权限与私钥口令"),
        )
    } else if raw.contains("publickey") || raw.contains("public key") {
        (
            format!("{prefix}_pubkey_rejected"),
            format!(
                "{role_cn}拒绝了当前公钥，请确认远端 authorized_keys 已写入对应公钥且账号名正确"
            ),
        )
    } else {
        (
            format!("{prefix}_auth_rejected"),
            format!("{role_cn}拒绝了当前账号或密码，请核对登录用户名与凭据内容"),
        )
    }
}

/// Records only completed work. A default trace is inert for ordinary connections.
#[derive(Default)]
pub(crate) struct DraftTrace {
    steps: Vec<DraftTestStep>,
    index: usize,
    started: Option<std::time::Instant>,
    stage_start: Option<std::time::Instant>,
    captured: Option<Arc<Mutex<Option<HostKeyInfo>>>>,
    pub remote_cwd: String,
}

impl DraftTrace {
    pub fn new(ssh: &SshConfig) -> Self {
        let mut steps = vec![
            DraftTestStep::new("config", "配置与身份授权"),
            DraftTestStep::new("jump_tcp", "跳板机网络连通"),
            DraftTestStep::new("jump_host_key", "跳板机指纹核验"),
            DraftTestStep::new("jump_auth", "跳板机身份认证"),
            DraftTestStep::new("target_tcp", "目标主机连接 / 隧道"),
            DraftTestStep::new("target_host_key", "目标主机指纹核验"),
            DraftTestStep::new("target_auth", "目标主机身份认证"),
            DraftTestStep::new("sftp_init", "SFTP 初始化"),
            DraftTestStep::new("default_path_check", "默认目录可读性"),
        ];
        if ssh.jump_host.is_none() {
            for s in &mut steps[1..4] {
                s.status = "skipped".into();
            }
        }
        let now = std::time::Instant::now();
        Self {
            steps,
            started: Some(now),
            stage_start: Some(now),
            ..Default::default()
        }
    }

    fn stop_clock(&mut self) {
        let Some(step) = self.steps.get_mut(self.index) else {
            return;
        };
        if let Some(start) = self.stage_start.take() {
            step.duration_ms = start.elapsed().as_millis() as u64;
        }
        if let Some(key) = self.captured.take() {
            step.host_key = key.lock().ok().and_then(|g| g.clone());
        }
    }

    fn next(&mut self, capture: Option<Arc<Mutex<Option<HostKeyInfo>>>>) {
        if self.index >= self.steps.len() {
            return;
        }
        self.stop_clock();
        self.steps[self.index].status = "success".into();
        self.index += 1;
        while self
            .steps
            .get(self.index)
            .is_some_and(|s| s.status == "skipped")
        {
            self.index += 1;
        }
        self.stage_start = Some(std::time::Instant::now());
        self.captured = capture;
    }

    pub fn finish(
        mut self,
        ssh: &SshConfig,
        failure: Option<&MavltBackupError>,
    ) -> DetailedDraftTestOutcome {
        self.stop_clock();
        let active_idx = self.index.min(self.steps.len().saturating_sub(1));
        let failed = &mut self.steps[active_idx];
        let pending = matches!(failure, Some(MavltBackupError::HostKeyRejected { reason, .. }) if reason.starts_with("unknown host key"));
        let mut untrusted_role = None;
        if let Some(err) = failure {
            let jump = failed.stage.starts_with("jump_");
            let (role, label) = if jump {
                ("jump", "跳板机")
            } else {
                ("target", "目标主机")
            };
            let (code, advice) = match failed.stage.as_str() {
                "config" => (
                    "draft_invalid".to_string(),
                    "请检查服务器参数、账号、目录和凭据授权范围".to_string(),
                ),
                "target_auth" | "jump_auth" => classify_auth_failure(role, label, err),
                "jump_tcp" | "target_tcp" => (
                    format!("{role}_tcp_unreachable"),
                    format!("请检查{label}地址、端口、网络和跳板转发权限"),
                ),
                "jump_host_key" | "target_host_key" => {
                    if matches!(err, MavltBackupError::HostKeyRejected { .. }) {
                        untrusted_role = Some(role.to_owned());
                        if pending {
                            (
                                format!("{role}_host_key_untrusted"),
                                format!("请核对并信任{label}的指纹，尚未尝试登录"),
                            )
                        } else {
                            (
                                format!("{role}_host_key_mismatch"),
                                format!("{label}的指纹已变化，已阻断登录，请联系管理员核实"),
                            )
                        }
                    } else {
                        (
                            format!("{role}_handshake_failed"),
                            format!("请确认{label}端口提供 SSH 服务"),
                        )
                    }
                }
                "sftp_init" => (
                    "sftp_init_failed".to_string(),
                    "请确认远端账号可使用 SFTP 子系统".to_string(),
                ),
                _ => (
                    "default_path_invalid".to_string(),
                    "目录不存在、无法读取或超出允许范围，请选择其他已获准目录".to_string(),
                ),
            };
            failed.status = if pending { "pending_confirm" } else { "failed" }.into();
            failed.error_code = Some(code);
            failed.suggestion = Some(advice);
        } else {
            failed.status = "success".into();
        }
        let untrusted_host_key = untrusted_role.as_ref().and(failed.host_key.clone());
        let code = failed.error_code.clone();
        let error = failed.suggestion.clone();
        let host_key = self
            .steps
            .iter()
            .find(|s| s.stage == "target_host_key" && s.status == "success")
            .and_then(|s| s.host_key.clone());
        let detected_os = if looks_like_windows_path(&self.remote_cwd) {
            RemoteOs::Windows
        } else {
            RemoteOs::Linux
        };
        DetailedDraftTestOutcome {
            ok: failure.is_none(),
            pending_confirm: pending,
            error,
            code,
            host: ssh.host.clone(),
            port: ssh.port,
            via_jump_host: ssh
                .jump_host
                .as_ref()
                .map(|j| format!("{}:{}", j.host, j.port)),
            host_key,
            untrusted_host_key,
            untrusted_role,
            remote_cwd: self.remote_cwd,
            detected_os,
            latency_ms: self
                .started
                .map(|s| s.elapsed().as_millis() as u64)
                .unwrap_or(0),
            steps: self.steps,
        }
    }
}

/// An unpooled raw session lets a draft stop after a bounded number of READDIR packets.
/// Dropping these handles also tears down a cancelled request and any bastion tunnel.
pub(crate) struct DraftSftp {
    pub sftp: RawSftpSession,
    _target: client::Handle<MavltBackupSshHandler>,
    _jump: Option<client::Handle<MavltBackupSshHandler>>,
}

pub(crate) async fn open_draft_sftp(
    ssh: &SshConfig,
    verifier: &HostKeyVerifier,
    secrets: &SecretStore,
    trace: &mut DraftTrace,
) -> Result<DraftSftp> {
    // Interactive drafts never opt into a configured first-use trust policy.
    let SftpChannel {
        channel,
        target_handle,
        jump_handle,
        io_dur,
        ..
    } = open_sftp_channel(
        ssh,
        HostKeyPolicy::Strict,
        Some(HostKeyPolicy::Strict),
        0,
        &verifier.read_only(),
        secrets,
        trace,
    )
    .await?;
    let sftp = RawSftpSession::new_with_config(
        channel.into_stream(),
        russh_sftp::client::Config {
            request_timeout_secs: io_dur.as_secs().min(20),
            max_packet_len: 256 * 1024,
            ..Default::default()
        },
    );
    sftp.init()
        .await
        .map_err(|_| MavltBackupError::Sftp("SFTP 初始化失败".into()))?;
    trace.next(None);
    Ok(DraftSftp {
        sftp,
        _target: target_handle,
        _jump: jump_handle,
    })
}
