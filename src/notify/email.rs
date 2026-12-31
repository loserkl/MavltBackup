//! Pure-Rust async SMTP email notification client (SMTPS TLS / STARTTLS / opt-in private plaintext)
//! with DNS/IP anti-SSRF pinning, AUTH PLAIN & LOGIN, RFC 2047 UTF-8 headers, and HTML/plain MIME alerts.

use crate::config::{validate_email_config, EmailConfig, SmtpSecurity};
use crate::error::{MavltBackupError, Result};
use crate::notify::{
    anonymize_job_id, format_bytes, is_forbidden_ip, AlertEventKind, AlertFinding, AlertPayload,
};
use crate::security::authz::authorize_secret_ref_for_email_host;
use crate::security::secrets::{SecretStore, SecretString};
use crate::storage::db::Database;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rustls_pki_types::ServerName;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

const MAX_SMTP_LINE_BYTES: usize = 4096;
const MAX_SMTP_REPLY_LINES: usize = 64;

/// Validates SMTP host/port/TLS policy, resolves DNS, rejects unapproved private/loopback/metadata IPs,
/// and returns `(lowercase_host, pinned_socket_addr)`.
pub async fn validate_and_resolve_smtp_target(
    raw_host: &str,
    port: u16,
    security: SmtpSecurity,
    allow_private_target: bool,
) -> Result<(String, Vec<SocketAddr>)> {
    let host = raw_host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err(MavltBackupError::Validation(
            "SMTP 服务器地址不能为空".into(),
        ));
    }
    if port == 0 {
        return Err(MavltBackupError::Validation(
            "SMTP 端口必须在 1–65535 之间".into(),
        ));
    }
    if host.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || host.contains('/')
        || host.contains('@')
        || host.starts_with('-')
    {
        return Err(MavltBackupError::Validation(
            "SMTP 服务器主机名格式无效".into(),
        ));
    }
    if security == SmtpSecurity::None && !allow_private_target {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：外部 SMTP 通知必须使用 TLS 或 STARTTLS 加密（内网明文中继须显式开启 allow_private_target）".into(),
        ));
    }
    if !allow_private_target
        && (host == "localhost"
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".internal"))
    {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：禁止向未单独授权的本机或内网 SMTP 主机发送邮件".into(),
        ));
    }

    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        timeout(
            Duration::from_secs(10),
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        .map_err(|_| MavltBackupError::Notification("SMTP 服务器域名 DNS 解析超时".into()))?
        .map_err(|_| {
            MavltBackupError::Notification("无法解析 SMTP 服务器域名（DNS 解析失败）".into())
        })?
        .collect()
    };

    if addrs.is_empty() {
        return Err(MavltBackupError::Notification(
            "SMTP 服务器域名未解析到可用 IP 地址".into(),
        ));
    }
    for addr in &addrs {
        if !allow_private_target && is_forbidden_ip(addr.ip()) {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：SMTP 目标解析到未授权的回环、私网或云元数据 IP 地址".into(),
            ));
        }
    }

    Ok((host, addrs))
}

/// Checks whether a configured `EmailConfig` should fire for a given `AlertEventKind`.
pub fn email_should_send(cfg: &EmailConfig, event: AlertEventKind) -> bool {
    if !cfg.enabled {
        return false;
    }
    match event {
        AlertEventKind::Failure => cfg.on_backup_failure,
        AlertEventKind::Recovery => cfg.on_backup_recovery,
        AlertEventKind::Success => cfg.on_backup_success,
        AlertEventKind::RetentionError => cfg.on_retention_error,
        AlertEventKind::ServerAttack => cfg.on_server_attack,
        AlertEventKind::ServerAnomaly => cfg.on_server_anomaly,
        AlertEventKind::ServerRecovery => cfg.on_server_recovery,
        AlertEventKind::Test => true,
    }
}

/// Sends one email alert over SMTP (TLS / STARTTLS / opt-in private plaintext).
pub async fn send_email_alert(
    cfg: &EmailConfig,
    secrets: &SecretStore,
    db: Option<&Database>,
    payload: &AlertPayload,
) -> Result<()> {
    send_email_alert_with_password_override(cfg, secrets, db, None, payload).await
}

/// Sends one email alert over SMTP, optionally using an ephemeral in-memory password override
/// (used for testing unsaved SMTP form drafts without writing credentials to disk or keyring).
pub async fn send_email_alert_with_password_override(
    cfg: &EmailConfig,
    secrets: &SecretStore,
    db: Option<&Database>,
    override_password: Option<SecretString>,
    payload: &AlertPayload,
) -> Result<()> {
    // Allow testing even when `cfg.enabled == false` if the caller invokes `send_email` directly,
    // while still validating required host/sender/recipient fields.
    let mut check_cfg = cfg.clone();
    check_cfg.enabled = true;
    validate_email_config(&check_cfg)?;

    let password_secret = if let Some(pw) = override_password {
        Some(pw)
    } else {
        match cfg
            .password_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(r) => {
                if let Some(db) = db {
                    authorize_secret_ref_for_email_host(db, r, &cfg.smtp_host, cfg.smtp_port)?;
                }
                Some(secrets.resolve(r)?)
            }
            None => None,
        }
    };

    let (host, resolved_addrs) = validate_and_resolve_smtp_target(
        &cfg.smtp_host,
        cfg.smtp_port,
        cfg.security,
        cfg.allow_private_target,
    )
    .await?;

    let effective_from = if !cfg.from.trim().is_empty() {
        cfg.from.trim().to_string()
    } else {
        cfg.username.trim().to_string()
    };
    let mut recipients: Vec<String> = Vec::new();
    for raw in &cfg.to {
        let r = raw.trim();
        if !r.is_empty() && !recipients.iter().any(|x| x.eq_ignore_ascii_case(r)) {
            recipients.push(r.to_string());
        }
    }
    if recipients.is_empty() {
        return Err(MavltBackupError::Validation(
            "收件人邮箱列表不能为空".into(),
        ));
    }

    let ehlo_domain = sanitize_ehlo_domain(&payload.node_hostname);
    let mime_message = build_mime_email_message(
        &effective_from,
        cfg.from_name.trim(),
        &recipients,
        &ehlo_domain,
        payload,
        cfg.include_details,
    );

    let total_timeout = Duration::from_secs(cfg.timeout_secs.clamp(5, 120));
    let deadline = Instant::now() + total_timeout;

    let mut conn = SmtpConn::connect(&host, &resolved_addrs, cfg.security, deadline).await?;

    // Expect 220 server greeting
    let (code, _) = conn.read_reply(deadline).await?;
    if code != 220 {
        return Err(MavltBackupError::Notification(format!(
            "SMTP 服务器握手异常（状态码 {code}）"
        )));
    }

    // Initial EHLO
    let (mut ehlo_code, mut ehlo_lines) = conn
        .send_cmd(&format!("EHLO {ehlo_domain}"), deadline)
        .await?;
    if ehlo_code != 250 {
        // Fallback to HELO if server doesn't support EHLO (rare legacy relays)
        let (helo_code, helo_lines) = conn
            .send_cmd(&format!("HELO {ehlo_domain}"), deadline)
            .await?;
        if helo_code != 250 {
            return Err(MavltBackupError::Notification(format!(
                "SMTP EHLO/HELO 被拒绝（状态码 {helo_code}）"
            )));
        }
        ehlo_code = helo_code;
        ehlo_lines = helo_lines;
    }

    // Upgrade via STARTTLS when configured
    if cfg.security == SmtpSecurity::StartTls {
        let supports_starttls = ehlo_lines
            .iter()
            .any(|l| l.trim().eq_ignore_ascii_case("STARTTLS"));
        if !supports_starttls {
            return Err(MavltBackupError::Security(
                "SMTP 服务器未声明支持 STARTTLS，已拒绝明文回退（如使用 465 端口请选择 TLS/SSL 模式）"
                    .into(),
            ));
        }
        let (st_code, _) = conn.send_cmd("STARTTLS", deadline).await?;
        if st_code != 220 {
            return Err(MavltBackupError::Notification(format!(
                "SMTP STARTTLS 协商失败（状态码 {st_code}）"
            )));
        }
        conn.upgrade_starttls(&host, deadline).await?;
        // Re-issue EHLO over TLS per RFC 3207 §4.2
        let (c2, l2) = conn
            .send_cmd(&format!("EHLO {ehlo_domain}"), deadline)
            .await?;
        if c2 != 250 {
            return Err(MavltBackupError::Notification(format!(
                "SMTP STARTTLS 加密后 EHLO 失败（状态码 {c2}）"
            )));
        }
        ehlo_code = c2;
        ehlo_lines = l2;
    }
    let _ = ehlo_code;

    // Authenticate when username is configured
    let username = cfg.username.trim();
    if !username.is_empty() {
        let pass = password_secret
            .as_ref()
            .map(|s| s.expose())
            .unwrap_or_default();
        if pass.is_empty() {
            return Err(MavltBackupError::Validation(
                "已填写 SMTP 发件账号，但尚未配置授权码/密码".into(),
            ));
        }
        authenticate_smtp(&mut conn, &ehlo_lines, username, pass, deadline).await?;
    }

    // MAIL FROM
    let (mf_code, _) = conn
        .send_cmd(&format!("MAIL FROM:<{effective_from}>"), deadline)
        .await?;
    if mf_code != 250 {
        return Err(MavltBackupError::Notification(format!(
            "SMTP 发件人地址被服务器拒绝（状态码 {mf_code}，请确认发件人邮箱与登录账号一致）"
        )));
    }

    // RCPT TO for each recipient
    for rcpt in &recipients {
        let (rc_code, _) = conn
            .send_cmd(&format!("RCPT TO:<{rcpt}>"), deadline)
            .await?;
        if rc_code != 250 && rc_code != 251 {
            return Err(MavltBackupError::Notification(format!(
                "SMTP 收件人地址被服务器拒绝（状态码 {rc_code}）"
            )));
        }
    }

    // DATA
    let (data_code, _) = conn.send_cmd("DATA", deadline).await?;
    if data_code != 354 {
        return Err(MavltBackupError::Notification(format!(
            "SMTP DATA 阶段被服务器拒绝（状态码 {data_code}）"
        )));
    }

    let stuffed = dot_stuff_smtp_body(&mime_message);
    conn.write_all_bytes(stuffed.as_bytes(), deadline).await?;
    conn.write_all_bytes(b"\r\n.\r\n", deadline).await?;
    let (end_code, _) = conn.read_reply(deadline).await?;
    if end_code != 250 {
        return Err(MavltBackupError::Notification(format!(
            "SMTP 邮件提交失败（状态码 {end_code}）"
        )));
    }

    // Best-effort QUIT
    let _ = conn.send_cmd("QUIT", deadline).await;
    Ok(())
}

async fn authenticate_smtp(
    conn: &mut SmtpConn,
    ehlo_lines: &[String],
    username: &str,
    password: &str,
    deadline: Instant,
) -> Result<()> {
    let mut supports_plain = false;
    let mut supports_login = false;
    for line in ehlo_lines {
        let upper = line.trim().to_ascii_uppercase();
        if let Some(rest) = upper
            .strip_prefix("AUTH ")
            .or_else(|| upper.strip_prefix("AUTH="))
        {
            for mech in rest.split_whitespace() {
                if mech == "PLAIN" {
                    supports_plain = true;
                } else if mech == "LOGIN" {
                    supports_login = true;
                }
            }
        }
    }

    // Try AUTH PLAIN first when advertised (or when server didn't explicitly restrict to LOGIN)
    if supports_plain || !supports_login {
        let mut raw_plain = Zeroizing::new(Vec::with_capacity(username.len() + password.len() + 2));
        raw_plain.push(0);
        raw_plain.extend_from_slice(username.as_bytes());
        raw_plain.push(0);
        raw_plain.extend_from_slice(password.as_bytes());
        let encoded = Zeroizing::new(B64.encode(&*raw_plain));
        let cmd = Zeroizing::new(format!("AUTH PLAIN {}", *encoded));
        let (code, _) = conn.send_cmd(&cmd, deadline).await?;
        if code == 235 {
            return Ok(());
        }
        // If server doesn't recognize PLAIN (504/500/502), fall through to AUTH LOGIN
        if !matches!(code, 500 | 502 | 504) {
            return Err(MavltBackupError::Notification(format!(
                "SMTP 认证失败（状态码 {code}）：请检查发件邮箱账号及授权码/密码"
            )));
        }
    }

    // AUTH LOGIN two-step exchange (widely used by QQ / 163 / Exmail / Office365)
    let (c1, _) = conn.send_cmd("AUTH LOGIN", deadline).await?;
    if c1 != 334 {
        return Err(MavltBackupError::Notification(format!(
            "SMTP AUTH LOGIN 阶段失败（状态码 {c1}）"
        )));
    }
    let user_b64 = Zeroizing::new(B64.encode(username.as_bytes()));
    let (c2, _) = conn.send_cmd(&user_b64, deadline).await?;
    if c2 != 334 {
        return Err(MavltBackupError::Notification(format!(
            "SMTP 用户名验证被拒绝（状态码 {c2}）"
        )));
    }
    let pass_b64 = Zeroizing::new(B64.encode(password.as_bytes()));
    let (c3, _) = conn.send_cmd(&pass_b64, deadline).await?;
    if c3 != 235 {
        return Err(MavltBackupError::Notification(format!(
            "SMTP 认证失败（状态码 {c3}）：请检查发件邮箱账号及授权码/密码"
        )));
    }
    Ok(())
}

enum SmtpStream {
    Plain(BufReader<TcpStream>),
    Tls(Box<BufReader<TlsStream<TcpStream>>>),
}

struct SmtpConn {
    stream: Option<SmtpStream>,
}

impl SmtpConn {
    async fn connect(
        host: &str,
        addrs: &[SocketAddr],
        security: SmtpSecurity,
        deadline: Instant,
    ) -> Result<Self> {
        let mut last_err = None;
        let mut tcp_opt = None;
        let total_addrs = addrs.len().max(1);
        for (idx, &addr) in addrs.iter().enumerate() {
            let now = Instant::now();
            let rem = deadline.saturating_duration_since(now);
            if rem.is_zero() {
                return Err(MavltBackupError::Notification("SMTP 连接超时".into()));
            }
            let remaining_addrs = (total_addrs - idx) as u32;
            let share = if remaining_addrs <= 1 {
                rem
            } else {
                (rem / remaining_addrs).clamp(Duration::from_secs(2).min(rem), rem)
            };
            let per_addr = deadline.min(now + share);
            match run_with_deadline(per_addr, "SMTP 连接超时", TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    tcp_opt = Some(stream);
                    break;
                }
                Ok(Err(e)) => last_err = Some(e.to_string()),
                Err(e) => last_err = Some(e.to_string()),
            }
        }
        let Some(tcp) = tcp_opt else {
            let _ = last_err;
            return Err(MavltBackupError::Notification(
                "无法连接到 SMTP 服务器（网络连接被拒绝或不可达）".into(),
            ));
        };
        let _ = tcp.set_nodelay(true);

        let stream = match security {
            SmtpSecurity::Tls => {
                let tls = tls_handshake(host, tcp, deadline).await?;
                SmtpStream::Tls(Box::new(BufReader::new(tls)))
            }
            SmtpSecurity::StartTls | SmtpSecurity::None => SmtpStream::Plain(BufReader::new(tcp)),
        };
        Ok(Self {
            stream: Some(stream),
        })
    }

    async fn upgrade_starttls(&mut self, host: &str, deadline: Instant) -> Result<()> {
        let current = self
            .stream
            .take()
            .ok_or_else(|| MavltBackupError::Notification("SMTP 连接已关闭".into()))?;
        match current {
            SmtpStream::Plain(reader) => {
                // RFC 3207 / STARTTLS injection defense: refuse any pre-buffered plaintext bytes
                if !reader.buffer().is_empty() {
                    return Err(MavltBackupError::Security(
                        "安全策略已拦截：STARTTLS 协商前存在未消费明文缓冲数据".into(),
                    ));
                }
                let tcp = reader.into_inner();
                let tls = tls_handshake(host, tcp, deadline).await?;
                self.stream = Some(SmtpStream::Tls(Box::new(BufReader::new(tls))));
                Ok(())
            }
            SmtpStream::Tls(reader) => {
                self.stream = Some(SmtpStream::Tls(reader));
                Ok(())
            }
        }
    }

    async fn send_cmd(&mut self, cmd: &str, deadline: Instant) -> Result<(u16, Vec<String>)> {
        let mut wire = Zeroizing::new(Vec::with_capacity(cmd.len() + 2));
        wire.extend_from_slice(cmd.as_bytes());
        wire.extend_from_slice(b"\r\n");
        self.write_all_bytes(&wire, deadline).await?;
        self.read_reply(deadline).await
    }

    async fn write_all_bytes(&mut self, data: &[u8], deadline: Instant) -> Result<()> {
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| MavltBackupError::Notification("SMTP 连接已关闭".into()))?;
        match stream {
            SmtpStream::Plain(r) => {
                run_with_deadline(deadline, "SMTP 发送超时", r.get_mut().write_all(data))
                    .await?
                    .map_err(|_| MavltBackupError::Notification("SMTP 数据写入失败".into()))?;
                run_with_deadline(deadline, "SMTP 发送超时", r.get_mut().flush())
                    .await?
                    .map_err(|_| MavltBackupError::Notification("SMTP 缓冲刷新失败".into()))?;
            }
            SmtpStream::Tls(r) => {
                run_with_deadline(deadline, "SMTP TLS 发送超时", r.get_mut().write_all(data))
                    .await?
                    .map_err(|_| MavltBackupError::Notification("SMTP TLS 数据写入失败".into()))?;
                run_with_deadline(deadline, "SMTP TLS 发送超时", r.get_mut().flush())
                    .await?
                    .map_err(|_| MavltBackupError::Notification("SMTP TLS 缓冲刷新失败".into()))?;
            }
        }
        Ok(())
    }

    async fn read_reply(&mut self, deadline: Instant) -> Result<(u16, Vec<String>)> {
        let mut lines = Vec::new();

        for _ in 0..MAX_SMTP_REPLY_LINES {
            let line = self.read_line_bounded(deadline).await?;
            let trimmed = line.trim_end_matches(['\r', '\n']);
            let bytes = trimmed.as_bytes();
            if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) {
                return Err(MavltBackupError::Notification(
                    "SMTP 服务器返回了格式无效或非数字的状态码".into(),
                ));
            }
            let code: u16 = std::str::from_utf8(&bytes[..3])
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| {
                    MavltBackupError::Notification("SMTP 服务器返回了非数字状态码".into())
                })?;
            let sep = bytes.get(3).copied();
            match sep {
                Some(b'-') => {
                    lines.push(trimmed.get(4..).unwrap_or("").to_string());
                    continue;
                }
                Some(b' ') | None => {
                    lines.push(trimmed.get(4..).unwrap_or("").to_string());
                    return Ok((code, lines));
                }
                _ => {
                    return Err(MavltBackupError::Notification(
                        "SMTP 服务器返回了非法多行分隔符".into(),
                    ))
                }
            }
        }

        Err(MavltBackupError::Notification(
            "SMTP 服务器响应行数超过安全上限".into(),
        ))
    }

    async fn read_line_bounded(&mut self, deadline: Instant) -> Result<String> {
        let mut buf = Vec::with_capacity(128);
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| MavltBackupError::Notification("SMTP 连接已关闭".into()))?;
        let n = match stream {
            SmtpStream::Plain(r) => {
                run_with_deadline(deadline, "SMTP 响应超时", read_until_bounded(r, &mut buf))
                    .await??
            }
            SmtpStream::Tls(r) => {
                run_with_deadline(
                    deadline,
                    "SMTP TLS 响应超时",
                    read_until_bounded(r, &mut buf),
                )
                .await??
            }
        };
        if n == 0 {
            return Err(MavltBackupError::Notification(
                "SMTP 服务器意外关闭了连接".into(),
            ));
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

async fn read_until_bounded<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
) -> Result<usize> {
    let mut total = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|_| MavltBackupError::Notification("读取 SMTP 响应失败".into()))?;
        if available.is_empty() {
            return Ok(total);
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let take = match newline_pos {
            Some(pos) => pos + 1,
            None => available.len(),
        };
        if total + take > MAX_SMTP_LINE_BYTES {
            return Err(MavltBackupError::Notification(
                "SMTP 响应单行超过安全上限".into(),
            ));
        }
        out.extend_from_slice(&available[..take]);
        reader.consume(take);
        total += take;
        if newline_pos.is_some() {
            return Ok(total);
        }
    }
}

async fn run_with_deadline<F, T>(deadline: Instant, msg: &str, fut: F) -> Result<T>
where
    F: std::future::Future<Output = T>,
{
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(MavltBackupError::Notification(msg.to_string()));
    }
    timeout(remaining, fut)
        .await
        .map_err(|_| MavltBackupError::Notification(msg.to_string()))
}

fn build_rustls_client_config() -> Result<Arc<rustls::ClientConfig>> {
    static CACHED_TLS: std::sync::OnceLock<std::result::Result<Arc<rustls::ClientConfig>, String>> =
        std::sync::OnceLock::new();
    CACHED_TLS
        .get_or_init(|| {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            // Intentionally use `ring` (already shared by `russh` & `reqwest`) to avoid C/CMake OpenSSL/aws-lc deps.
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|_| "初始化 TLS 协议版本失败".to_string())?
                .with_root_certificates(root_store)
                .with_no_client_auth();
            Ok(Arc::new(cfg))
        })
        .clone()
        .map_err(MavltBackupError::Notification)
}

async fn tls_handshake(
    host: &str,
    tcp: TcpStream,
    deadline: Instant,
) -> Result<TlsStream<TcpStream>> {
    let tls_cfg = build_rustls_client_config()?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| MavltBackupError::Validation("SMTP 主机名无法用于 TLS SNI 证书校验".into()))?;
    let connector = TlsConnector::from(tls_cfg);
    run_with_deadline(
        deadline,
        "SMTP TLS 握手超时",
        connector.connect(server_name, tcp),
    )
    .await?
    .map_err(|_| {
        MavltBackupError::Notification(
            "SMTP TLS 握手或证书校验失败（请核对端口与 TLS/STARTTLS 模式是否匹配）".into(),
        )
    })
}

fn sanitize_ehlo_domain(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.')
        .take(63)
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '-');
    if trimmed.is_empty() {
        "mavltbackup.local".to_string()
    } else if !trimmed.contains('.') {
        format!("{trimmed}.local")
    } else {
        trimmed.to_ascii_lowercase()
    }
}

fn dot_stuff_smtp_body(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len() + 64);
    for (i, raw_line) in msg.split('\n').enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line);
    }
    out
}

fn encode_rfc2047_utf8(text: &str) -> String {
    let clean: String = text
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect();
    if clean.is_ascii()
        && !clean.bytes().any(|b| {
            b < 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b'=' | b'?'
                        | b','
                        | b':'
                        | b'.'
                        | b'('
                        | b')'
                        | b'"'
                        | b';'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b'['
                        | b']'
                        | b'\\'
                )
        })
    {
        return clean;
    }
    // RFC 2047 §2: split encoded-words at UTF-8 char boundaries (<= 36 raw bytes => <= 60 chars total)
    let mut parts = Vec::new();
    let mut chunk = String::new();
    for ch in clean.chars() {
        if !chunk.is_empty() && chunk.len() + ch.len_utf8() > 36 {
            parts.push(format!("=?UTF-8?B?{}?=", B64.encode(chunk.as_bytes())));
            chunk.clear();
        }
        chunk.push(ch);
    }
    if !chunk.is_empty() {
        parts.push(format!("=?UTF-8?B?{}?=", B64.encode(chunk.as_bytes())));
    }
    if parts.is_empty() {
        String::new()
    } else {
        parts.join("\r\n ")
    }
}

fn wrap_base64_76(bytes: &[u8]) -> String {
    let encoded = B64.encode(bytes);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 38 + 4);
    for chunk in encoded.as_bytes().chunks(76) {
        if !out.is_empty() {
            out.push_str("\r\n");
        }
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    out
}

fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn redact_email_detail(raw: &str, max_chars: usize) -> String {
    let mut s = crate::storage::db::sanitize_audit_text(raw, max_chars);
    for pat in [
        "vault:",
        "keyring:",
        "MVB-RK1-",
        "MVB-ADMIN-RK1-",
        "BEGIN PRIVATE KEY",
        "BEGIN OPENSSH PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
    ] {
        if let Some(idx) = s.find(pat) {
            s.truncate(idx);
            s.push_str("[REDACTED]");
        }
    }
    s
}

fn event_email_meta(event: AlertEventKind) -> (&'static str, &'static str, &'static str) {
    match event {
        AlertEventKind::Failure => ("备份失败告警", "#dc2626", "#fef2f2"),
        AlertEventKind::Recovery => ("备份已恢复正常", "#059669", "#ecfdf5"),
        AlertEventKind::Success => ("备份执行成功", "#2563eb", "#eff6ff"),
        AlertEventKind::RetentionError => ("过期清理异常告警", "#d97706", "#fffbeb"),
        AlertEventKind::ServerAttack => ("服务器安全告警 · 疑似遭受攻击", "#b91c1c", "#fef2f2"),
        AlertEventKind::ServerAnomaly => ("服务器状态异常告警", "#d97706", "#fffbeb"),
        AlertEventKind::ServerRecovery => ("服务器状态已恢复正常", "#059669", "#ecfdf5"),
        AlertEventKind::Test => ("邮箱通知连通性测试", "#4f46e5", "#eef2ff"),
    }
}

pub fn build_mime_email_message(
    from_addr: &str,
    from_name: &str,
    recipients: &[String],
    ehlo_domain: &str,
    payload: &AlertPayload,
    include_details: bool,
) -> String {
    let (label, accent_color, bg_color) = event_email_meta(payload.event);
    let target_display = if include_details {
        let name = if !payload.job_name.trim().is_empty() {
            payload.job_name.trim()
        } else {
            payload.job_id.trim()
        };
        redact_email_detail(name, 80)
    } else {
        anonymize_job_id(&payload.job_id)
    };
    let subject = format!("[MarkBackup {label}] {target_display}");

    let host_display = if include_details {
        redact_email_detail(&payload.host, 120)
    } else {
        "[已脱敏]".to_string()
    };
    let node_display = if include_details {
        redact_email_detail(&payload.node_hostname, 80)
    } else {
        "[已脱敏]".to_string()
    };
    let msg_display = if include_details {
        redact_email_detail(&payload.message, 600)
    } else {
        format!(
            "事件类型={:?}（已开启脱敏摘要模式，请登录 MarkBackup 控制台查看详情）",
            payload.event
        )
    };

    let safe_findings: Vec<AlertFinding> = if include_details {
        payload
            .findings
            .iter()
            .take(12)
            .map(|f| AlertFinding {
                level: f.level.clone(),
                code: f.code.clone(),
                title: redact_email_detail(&f.title, 160),
                detail: redact_email_detail(&f.detail, 260),
                suggestion: redact_email_detail(&f.suggestion, 260),
            })
            .collect()
    } else {
        Vec::new()
    };

    let is_server_event = matches!(
        payload.event,
        AlertEventKind::ServerAttack
            | AlertEventKind::ServerAnomaly
            | AlertEventKind::ServerRecovery
    );

    // 1. Plain-text body
    let mut plain = String::new();
    plain.push_str(&format!("MarkBackup 告警通知 — {label}\n"));
    plain.push_str("==================================================\n");
    plain.push_str(&format!(
        "{}：{target_display}\n",
        if is_server_event {
            "目标服务器"
        } else {
            "备份任务"
        }
    ));
    plain.push_str(&format!("主机地址：{host_display}\n"));
    plain.push_str(&format!("当前状态：{}\n", payload.status));
    plain.push_str(&format!("发生时间：{}\n", payload.timestamp));
    plain.push_str(&format!("监控节点：{node_display}\n"));
    if !is_server_event && include_details && payload.event != AlertEventKind::Test {
        plain.push_str(&format!(
            "传输统计：新增 {} 份（{}），跳过 {} 份，失败 {} 份，耗时 {:.1}s\n",
            payload.files_downloaded,
            format_bytes(payload.bytes_downloaded),
            payload.files_skipped,
            payload.files_failed,
            payload.duration_ms as f64 / 1000.0
        ));
    }
    plain.push_str(&format!("\n摘要详情：\n{msg_display}\n"));
    if !safe_findings.is_empty() {
        plain.push_str("\n检测到的异常 / 攻击明细：\n");
        for (idx, f) in safe_findings.iter().enumerate() {
            let sev = if f.level == "err" { "高危" } else { "警告" };
            plain.push_str(&format!(
                "{}. [{sev}] {}\n   详情：{}\n   建议：{}\n",
                idx + 1,
                f.title,
                f.detail,
                f.suggestion
            ));
        }
    }
    plain.push_str("\n— MarkBackup 自动巡检与备份守护服务\n");

    // 2. HTML body
    let findings_html = if safe_findings.is_empty() {
        String::new()
    } else {
        let mut cards = String::from(
            "<div style=\"margin-top:16px\"><div style=\"font-size:13px;font-weight:700;color:#111827;margin-bottom:8px\">检测到的攻击与异常明细</div>",
        );
        for f in &safe_findings {
            let is_err = f.level == "err";
            let bd = if is_err { "#fecaca" } else { "#fde68a" };
            let bg = if is_err { "#fef2f2" } else { "#fffbeb" };
            let tag_bg = if is_err { "#dc2626" } else { "#d97706" };
            let sev_label = if is_err { "高危" } else { "警告" };
            cards.push_str(&format!(
                "<div style=\"border:1px solid {bd};background:{bg};border-radius:8px;padding:10px 12px;margin-bottom:8px\">\
                  <div style=\"font-size:13px;font-weight:700;color:#111827\">\
                    <span style=\"display:inline-block;background:{tag_bg};color:#fff;font-size:11px;padding:1px 6px;border-radius:4px;margin-right:6px\">{sev_label}</span>{}\
                  </div>\
                  <div style=\"font-size:12.5px;color:#374151;margin-top:4px\">{}</div>\
                  <div style=\"font-size:12px;color:#4b5563;margin-top:4px\"><strong>处置建议：</strong>{}</div>\
                </div>",
                html_escape(&f.title),
                html_escape(&f.detail),
                html_escape(&f.suggestion),
            ));
        }
        cards.push_str("</div>");
        cards
    };

    let backup_stats_row = if !is_server_event
        && include_details
        && payload.event != AlertEventKind::Test
    {
        format!(
            "<tr><td style=\"padding:6px 10px;color:#6b7280;width:110px\">传输统计</td>\
             <td style=\"padding:6px 10px;color:#111827\">新增 {} 份（{}） · 跳过 {} 份 · 失败 {} 份 · 耗时 {:.1}s</td></tr>",
            payload.files_downloaded,
            html_escape(&format_bytes(payload.bytes_downloaded)),
            payload.files_skipped,
            payload.files_failed,
            payload.duration_ms as f64 / 1000.0
        )
    } else {
        String::new()
    };

    let target_label = if is_server_event {
        "目标服务器"
    } else {
        "备份任务"
    };
    let html = format!(
        "<!doctype html><html><body style=\"margin:0;padding:20px;background:#f3f4f6;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif\">\
          <div style=\"max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;border-radius:12px;overflow:hidden\">\
            <div style=\"background:{bg_color};border-bottom:2px solid {accent_color};padding:16px 20px\">\
              <div style=\"font-size:12px;font-weight:700;color:{accent_color};letter-spacing:.4px\">MARKBACKUP ALERT</div>\
              <div style=\"font-size:18px;font-weight:700;color:#111827;margin-top:4px\">{label} · {}</div>\
            </div>\
            <div style=\"padding:18px 20px\">\
              <table style=\"width:100%;border-collapse:collapse;font-size:13px\">\
                <tr><td style=\"padding:6px 10px;color:#6b7280;width:110px\">{target_label}</td><td style=\"padding:6px 10px;color:#111827;font-weight:600\">{}</td></tr>\
                <tr><td style=\"padding:6px 10px;color:#6b7280\">主机地址</td><td style=\"padding:6px 10px;color:#111827;font-family:ui-monospace,SFMono-Regular,Menlo,monospace\">{}</td></tr>\
                <tr><td style=\"padding:6px 10px;color:#6b7280\">当前状态</td><td style=\"padding:6px 10px;color:{accent_color};font-weight:700\">{}</td></tr>\
                {backup_stats_row}\
                <tr><td style=\"padding:6px 10px;color:#6b7280\">发生时间</td><td style=\"padding:6px 10px;color:#111827\">{}</td></tr>\
                <tr><td style=\"padding:6px 10px;color:#6b7280\">监控节点</td><td style=\"padding:6px 10px;color:#111827\">{}</td></tr>\
              </table>\
              <div style=\"margin-top:14px;padding:12px 14px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;font-size:13px;color:#1f2937;line-height:1.6;white-space:pre-wrap\">{}</div>\
              {findings_html}\
            </div>\
            <div style=\"padding:12px 20px;background:#f9fafb;border-top:1px solid #e5e7eb;font-size:11.5px;color:#6b7280\">\
              此邮件由 MarkBackup 自动发送，请登录本机控制台核查详细日志与备份记录。\
            </div>\
          </div>\
        </body></html>",
        html_escape(&target_display),
        html_escape(&target_display),
        html_escape(&host_display),
        html_escape(&payload.status),
        html_escape(&payload.timestamp),
        html_escape(&node_display),
        html_escape(&msg_display),
    );

    let boundary = format!("----=_MarkBackup_{}", uuid::Uuid::new_v4().simple());
    let msg_id = format!("<{}@{ehlo_domain}>", uuid::Uuid::new_v4().simple());
    let date_hdr = Utc::now().to_rfc2822();
    let from_hdr = if from_name.is_empty() {
        format!("<{from_addr}>")
    } else {
        format!("{} <{from_addr}>", encode_rfc2047_utf8(from_name))
    };
    let to_hdr = recipients
        .iter()
        .map(|r| format!("<{r}>"))
        .collect::<Vec<_>>()
        .join(", ");

    let mut mime = String::with_capacity(plain.len() * 2 + html.len() * 2 + 512);
    mime.push_str(&format!("Date: {date_hdr}\r\n"));
    mime.push_str(&format!("From: {from_hdr}\r\n"));
    mime.push_str(&format!("To: {to_hdr}\r\n"));
    mime.push_str(&format!("Subject: {}\r\n", encode_rfc2047_utf8(&subject)));
    mime.push_str(&format!("Message-ID: {msg_id}\r\n"));
    mime.push_str("MIME-Version: 1.0\r\n");
    mime.push_str(concat!(
        "X-Mailer: MarkBackup/",
        env!("CARGO_PKG_VERSION"),
        "\r\n"
    ));
    mime.push_str(&format!(
        "Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n"
    ));
    mime.push_str(&format!("--{boundary}\r\n"));
    mime.push_str("Content-Type: text/plain; charset=UTF-8\r\n");
    mime.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
    mime.push_str(&wrap_base64_76(plain.as_bytes()));
    mime.push_str(&format!("\r\n--{boundary}\r\n"));
    mime.push_str("Content-Type: text/html; charset=UTF-8\r\n");
    mime.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
    mime.push_str(&wrap_base64_76(html.as_bytes()));
    mime.push_str(&format!("\r\n--{boundary}--\r\n"));
    mime
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecurityConfig;
    use std::sync::Mutex as StdMutex;
    use tokio::net::TcpListener;

    #[derive(Debug, Default, Clone)]
    struct CapturedMail {
        auth_lines: Vec<String>,
        mail_from: String,
        rcpt_to: Vec<String>,
        data: String,
    }

    async fn spawn_mock_smtp(
        auth_capability: &'static str,
        reject_auth: bool,
    ) -> (
        u16,
        Arc<StdMutex<Vec<CapturedMail>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(StdMutex::new(Vec::<CapturedMail>::new()));
        let cap_c = captured.clone();

        let handle = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let store = cap_c.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(socket);
                    let _ = reader
                        .get_mut()
                        .write_all(b"220 mock.smtp.local ESMTP ready\r\n")
                        .await;
                    let mut mail = CapturedMail::default();
                    let mut in_auth_login_step = 0u8;
                    let mut line = String::new();

                    loop {
                        line.clear();
                        let Ok(n) = reader.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim_end_matches(['\r', '\n']);

                        if in_auth_login_step == 1 {
                            mail.auth_lines.push(trimmed.to_string());
                            in_auth_login_step = 2;
                            let _ = reader.get_mut().write_all(b"334 UGFzc3dvcmQ6\r\n").await;
                            continue;
                        }
                        if in_auth_login_step == 2 {
                            mail.auth_lines.push(trimmed.to_string());
                            in_auth_login_step = 0;
                            if reject_auth {
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"535 5.7.8 Authentication failed\r\n")
                                    .await;
                            } else {
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"235 2.7.0 Authentication successful\r\n")
                                    .await;
                            }
                            continue;
                        }

                        let upper = trimmed.to_ascii_uppercase();
                        if upper.starts_with("EHLO ") {
                            let resp = format!(
                                "250-mock.smtp.local\r\n250-{auth_capability}\r\n250 OK\r\n"
                            );
                            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                        } else if upper.starts_with("AUTH PLAIN ") {
                            mail.auth_lines.push(trimmed.to_string());
                            if !auth_capability.contains("PLAIN") {
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"504 Unrecognized authentication type\r\n")
                                    .await;
                            } else if reject_auth {
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"535 5.7.8 Authentication failed\r\n")
                                    .await;
                            } else {
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"235 2.7.0 Authentication successful\r\n")
                                    .await;
                            }
                        } else if upper == "AUTH LOGIN" {
                            in_auth_login_step = 1;
                            let _ = reader.get_mut().write_all(b"334 VXNlcm5hbWU6\r\n").await;
                        } else if upper.starts_with("MAIL FROM:") {
                            mail.mail_from = trimmed[10..].trim().to_string();
                            let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
                        } else if upper.starts_with("RCPT TO:") {
                            mail.rcpt_to.push(trimmed[8..].trim().to_string());
                            let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
                        } else if upper == "DATA" {
                            let _ = reader
                                .get_mut()
                                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                                .await;
                            let mut body = String::new();
                            loop {
                                line.clear();
                                let Ok(dn) = reader.read_line(&mut line).await else {
                                    break;
                                };
                                if dn == 0 {
                                    break;
                                }
                                if line == ".\r\n" || line == ".\n" {
                                    break;
                                }
                                body.push_str(&line);
                            }
                            mail.data = body;
                            store.lock().unwrap().push(mail.clone());
                            let _ = reader.get_mut().write_all(b"250 Queued\r\n").await;
                        } else if upper == "QUIT" {
                            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                            break;
                        } else {
                            let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
                        }
                    }
                });
            }
        });

        (port, captured, handle)
    }

    #[tokio::test]
    async fn test_smtp_ssrf_and_plaintext_policy_guards() {
        // Plaintext refused when allow_private_target = false
        assert!(validate_and_resolve_smtp_target(
            "smtp.example.com",
            25,
            SmtpSecurity::None,
            false
        )
        .await
        .is_err());
        // Loopback & cloud metadata refused when allow_private_target = false
        assert!(
            validate_and_resolve_smtp_target("127.0.0.1", 465, SmtpSecurity::Tls, false)
                .await
                .is_err()
        );
        assert!(
            validate_and_resolve_smtp_target("169.254.169.254", 465, SmtpSecurity::Tls, false)
                .await
                .is_err()
        );
        assert!(
            validate_and_resolve_smtp_target("localhost", 465, SmtpSecurity::Tls, false)
                .await
                .is_err()
        );
        // Explicitly approved private loopback relay allowed
        let (h, addr) =
            validate_and_resolve_smtp_target("127.0.0.1", 2525, SmtpSecurity::None, true)
                .await
                .unwrap();
        assert_eq!(h, "127.0.0.1");
        assert_eq!(addr[0].port(), 2525);
    }

    #[tokio::test]
    async fn test_smtp_auth_plain_login_fallback_and_secret_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("mail.db")).unwrap();
        let sec_cfg = SecurityConfig {
            use_os_keyring: false,
            ..Default::default()
        };
        let secrets = SecretStore::from_config(&sec_cfg, dir.path().join("vault"));
        let canary_pw = "CANARY_SMTP_SECRET_8899";
        secrets
            .set(
                "smtp-pw",
                &crate::security::secrets::SecretString::new(canary_pw),
                true,
            )
            .unwrap();
        db.upsert_secret_binding("smtp-pw", "email", &[]).unwrap();

        // 1. AUTH PLAIN delivery
        let (port1, cap1, h1) = spawn_mock_smtp("AUTH PLAIN LOGIN", false).await;
        let cfg1 = EmailConfig {
            enabled: true,
            smtp_host: "127.0.0.1".into(),
            smtp_port: port1,
            security: SmtpSecurity::None,
            username: "alerts@example.com".into(),
            password_ref: Some("vault:smtp-pw".into()),
            from: "alerts@example.com".into(),
            from_name: "MarkBackup 告警".into(),
            to: vec!["ops1@example.com".into(), "ops2@example.com".into()],
            allow_private_target: true,
            include_details: true,
            ..Default::default()
        };
        let mut payload = AlertPayload::test_email_sample();
        payload.event = AlertEventKind::ServerAttack;
        payload.job_name = "prod-edge-01".into();
        payload.host = "203.0.113.10:22".into();
        payload.findings.push(AlertFinding {
            level: "err".into(),
            code: "ssh_bruteforce".into(),
            title: "疑似 SSH 暴力破解攻击".into(),
            detail: "来源 198.51.100.77 失败 180 次".into(),
            suggestion: "封禁来源 IP".into(),
        });
        send_email_alert(&cfg1, &secrets, Some(&db), &payload)
            .await
            .unwrap();
        let mails1 = cap1.lock().unwrap().clone();
        assert_eq!(mails1.len(), 1);
        assert_eq!(mails1[0].mail_from, "<alerts@example.com>");
        assert_eq!(
            mails1[0].rcpt_to,
            vec!["<ops1@example.com>", "<ops2@example.com>"]
        );
        assert!(mails1[0].data.contains("multipart/alternative"));
        assert!(mails1[0].data.contains("Subject: =?UTF-8?B?"));
        assert!(!mails1[0].data.contains(canary_pw));
        h1.abort();

        // 2. AUTH LOGIN fallback when server advertises ONLY LOGIN (like legacy 163/QQ relays)
        let (port2, cap2, h2) = spawn_mock_smtp("AUTH LOGIN", false).await;
        let mut cfg2 = cfg1.clone();
        cfg2.smtp_port = port2;
        send_email_alert(&cfg2, &secrets, Some(&db), &payload)
            .await
            .unwrap();
        let mails2 = cap2.lock().unwrap().clone();
        assert_eq!(mails2.len(), 1);
        assert_eq!(mails2[0].auth_lines.len(), 2);
        h2.abort();

        // 3. Auth failure must NOT leak password in returned error
        let (port3, _cap3, h3) = spawn_mock_smtp("AUTH PLAIN", true).await;
        let mut cfg3 = cfg1.clone();
        cfg3.smtp_port = port3;
        let err_msg = send_email_alert(&cfg3, &secrets, Some(&db), &payload)
            .await
            .unwrap_err()
            .to_string();
        assert!(err_msg.contains("535"));
        assert!(!err_msg.contains(canary_pw));
        h3.abort();
    }

    #[test]
    fn test_dot_stuffing_and_header_encoding() {
        assert_eq!(
            dot_stuff_smtp_body("hello\n.dot\n..two"),
            "hello\r\n..dot\r\n...two"
        );
        let enc = encode_rfc2047_utf8("MarkBackup 告警中心\r\nInjected: bad");
        assert!(enc.starts_with("=?UTF-8?B?"));
        assert!(!enc.contains("Injected:"));
        for seg in enc.split("\r\n ") {
            assert!(seg.len() <= 75, "RFC 2047 segment too long: {seg}");
            assert!(!seg.contains('\r') && !seg.contains('\n'));
        }
        let specials = encode_rfc2047_utf8("Ops, Inc. (Prod)");
        assert!(
            specials.starts_with("=?UTF-8?B?"),
            "ASCII RFC 5322 specials must be RFC 2047 encoded: {specials}"
        );
        assert_eq!(encode_rfc2047_utf8("MarkBackup Ops"), "MarkBackup Ops");
    }
}
