//! Outbound SSRF-guarded webhook notifications (Feishu, DingTalk, WeCom, Generic),
//! pure-Rust SMTP email alerts, and native OS desktop alerts.

use crate::config::{EmailConfig, NotificationConfig, NotificationKind};
use crate::error::{MavltBackupError, Result};
use crate::security::authz::authorize_secret_ref_for_webhook;
use crate::security::secrets::SecretStore;
use crate::storage::db::Database;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use reqwest::{redirect, Client};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

pub mod email;
pub use email::{email_should_send, send_email_alert, validate_and_resolve_smtp_target};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertEventKind {
    Failure,
    Recovery,
    Success,
    RetentionError,
    ServerAttack,
    ServerAnomaly,
    ServerRecovery,
    Test,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertFinding {
    pub level: String,
    pub code: String,
    pub title: String,
    pub detail: String,
    pub suggestion: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertPayload {
    pub event: AlertEventKind,
    pub job_id: String,
    pub job_name: String,
    pub run_id: String,
    pub host: String,
    pub status: String,
    pub files_downloaded: usize,
    pub files_skipped: usize,
    pub files_failed: usize,
    pub bytes_downloaded: u64,
    pub duration_ms: u64,
    pub retention_deleted: usize,
    pub message: String,
    pub timestamp: String,
    pub node_hostname: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<AlertFinding>,
}

impl AlertPayload {
    pub fn test_sample() -> Self {
        Self {
            event: AlertEventKind::Test,
            job_id: "test".into(),
            job_name: "MavltBackup Connectivity Check".into(),
            run_id: "test-notification".into(),
            host: "localhost".into(),
            status: "test".into(),
            files_downloaded: 1,
            files_skipped: 0,
            files_failed: 0,
            bytes_downloaded: 1024 * 1024,
            duration_ms: 420,
            retention_deleted: 0,
            message: "MavltBackup webhook alert channel verified successfully.".into(),
            timestamp: Utc::now().to_rfc3339(),
            node_hostname: current_hostname(),
            findings: Vec::new(),
        }
    }

    pub fn test_email_sample() -> Self {
        Self {
            event: AlertEventKind::Test,
            job_id: "email-test".into(),
            job_name: "邮箱告警通道连通性测试".into(),
            run_id: "test-email".into(),
            host: "localhost".into(),
            status: "test".into(),
            files_downloaded: 0,
            files_skipped: 0,
            files_failed: 0,
            bytes_downloaded: 0,
            duration_ms: 0,
            retention_deleted: 0,
            message: "如果您收到此邮件，说明 MavltBackup 的 SMTP 邮箱通知已配置成功。当发生备份失败、服务器疑似遭受攻击或服务器状态异常时，系统将自动发送邮件告警。".into(),
            timestamp: Utc::now().to_rfc3339(),
            node_hostname: current_hostname(),
            findings: Vec::new(),
        }
    }
}

pub fn current_hostname() -> String {
    hostname::get()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|_| "unknown-host".to_string())
}

#[derive(Clone)]
pub struct Notifier {
    client: Client,
    secrets: SecretStore,
    db: Option<Arc<Database>>,
}

impl Notifier {
    pub fn new(secrets: SecretStore) -> Result<Self> {
        let client = Client::builder()
            .user_agent(concat!("mavltbackup/", env!("CARGO_PKG_VERSION")))
            .redirect(redirect::Policy::none())
            .build()
            .map_err(|e| MavltBackupError::Notification(format!("HTTP client init failed: {e}")))?;
        Ok(Self {
            client,
            secrets,
            db: None,
        })
    }

    pub fn with_db(secrets: SecretStore, db: Arc<Database>) -> Result<Self> {
        let mut n = Self::new(secrets)?;
        n.db = Some(db);
        Ok(n)
    }

    pub async fn dispatch_all(&self, channels: &[NotificationConfig], payload: &AlertPayload) {
        for ch in channels {
            if !ch.enabled {
                continue;
            }
            let should_send = match payload.event {
                AlertEventKind::Failure => ch.on_failure,
                AlertEventKind::Recovery => ch.on_recovery,
                AlertEventKind::Success => ch.on_success,
                AlertEventKind::RetentionError => ch.on_retention_error,
                AlertEventKind::ServerAttack => ch.on_server_attack,
                AlertEventKind::ServerAnomaly => ch.on_server_anomaly,
                AlertEventKind::ServerRecovery => ch.on_recovery,
                AlertEventKind::Test => true,
            };
            if !should_send {
                continue;
            }
            if let Err(e) = self.send_one(ch, payload).await {
                warn!(
                    channel = %ch.name,
                    kind = ?ch.kind,
                    error = %e,
                    "failed to send webhook notification"
                );
            } else {
                info!(
                    channel = %ch.name,
                    event = ?payload.event,
                    job_ref = %anonymize_job_id(&payload.job_id),
                    "webhook notification delivered"
                );
            }
        }
    }

    /// Sends an email alert directly through the configured SMTP channel.
    pub async fn send_email(&self, email_cfg: &EmailConfig, payload: &AlertPayload) -> Result<()> {
        send_email_alert(email_cfg, &self.secrets, self.db.as_deref(), payload).await
    }

    /// Sends an email alert using an optional in-memory password override (for unsaved draft testing).
    pub async fn send_email_with_password(
        &self,
        email_cfg: &EmailConfig,
        override_password: Option<crate::security::secrets::SecretString>,
        payload: &AlertPayload,
    ) -> Result<()> {
        email::send_email_alert_with_password_override(
            email_cfg,
            &self.secrets,
            self.db.as_deref(),
            override_password,
            payload,
        )
        .await
    }

    /// Dispatches an alert to all matching webhooks AND the configured SMTP email channel (if enabled).
    pub async fn dispatch_all_with_email(
        &self,
        channels: &[NotificationConfig],
        email_cfg: &EmailConfig,
        payload: &AlertPayload,
    ) {
        self.dispatch_all(channels, payload).await;
        if email_should_send(email_cfg, payload.event) {
            if let Err(e) = self.send_email(email_cfg, payload).await {
                warn!(
                    event = ?payload.event,
                    error = %e,
                    "failed to send SMTP email notification"
                );
            } else {
                info!(
                    event = ?payload.event,
                    job_ref = %anonymize_job_id(&payload.job_id),
                    recipients = email_cfg.to.len(),
                    "SMTP email notification delivered"
                );
            }
        }
    }

    pub async fn send_one(&self, ch: &NotificationConfig, payload: &AlertPayload) -> Result<()> {
        let _ = &self.client;
        // Enforce webhook secret purpose authorization when DB ledger is attached
        if let Some(ref db) = self.db {
            if let Some(r) = ch
                .url_secret_ref
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                authorize_secret_ref_for_webhook(db, r)?;
            }
            if let Some(r) = ch
                .secret_ref
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                authorize_secret_ref_for_webhook(db, r)?;
            }
        }

        // Resolve tokenized webhook URL from SecretStore if `url_secret_ref` is configured
        let target_url_secret = match ch
            .url_secret_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(r) => self.secrets.resolve(r)?,
            None => crate::security::secrets::SecretString::new(ch.url.clone()),
        };
        let raw_url = target_url_secret.expose().trim();

        // Enforce HTTPS + DNS/IP anti-SSRF check + pin actual resolved SocketAddr + zero redirects!
        let (host, resolved_addr) =
            validate_and_resolve_webhook_target(raw_url, ch.allow_private_target).await?;

        let secret = match ch.secret_ref.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(r) => Some(self.secrets.resolve(r)?),
            None => None,
        };
        let timeout = Duration::from_secs(ch.timeout_secs.max(5));

        let safe_payload = sanitize_alert_payload(payload, ch.include_details);

        let (url, body, extra_sig_header) = match ch.kind {
            NotificationKind::Feishu => {
                let b = build_feishu_body(&safe_payload, secret.as_ref().map(|s| s.expose()))?;
                (raw_url.to_string(), b, None)
            }
            NotificationKind::Dingtalk => {
                let u = sign_dingtalk_url(raw_url, secret.as_ref().map(|s| s.expose()))?;
                let b = build_dingtalk_body(&safe_payload);
                (u, b, None)
            }
            NotificationKind::Wecom => {
                let b = build_wecom_body(&safe_payload);
                (raw_url.to_string(), b, None)
            }
            NotificationKind::Generic => {
                let b = if ch.include_details {
                    serde_json::to_value(&safe_payload)
                } else {
                    Ok(serde_json::json!({
                        "event": safe_payload.event,
                        "job_ref": safe_payload.job_id,
                        "status": safe_payload.status,
                        "timestamp": safe_payload.timestamp,
                    }))
                }
                .map_err(|e| {
                    MavltBackupError::Notification(format!("failed to serialize alert: {e}"))
                })?;
                let sig = if let Some(ref sec) = secret {
                    let bytes = serde_json::to_vec(&b).unwrap_or_default();
                    let mut mac = HmacSha256::new_from_slice(sec.expose().as_bytes())
                        .map_err(|e| MavltBackupError::Notification(e.to_string()))?;
                    mac.update(&bytes);
                    Some(format!(
                        "sha256={}",
                        hex::encode(mac.finalize().into_bytes())
                    ))
                } else {
                    None
                };
                (raw_url.to_string(), b, sig)
            }
        };

        // Pin exact validated IP address on a strict no-redirect TLS-verifying client
        let pinned_client = Client::builder()
            .user_agent(concat!("mavltbackup/", env!("CARGO_PKG_VERSION")))
            .redirect(redirect::Policy::none())
            .resolve(&host, resolved_addr)
            .build()
            .map_err(|_| {
                MavltBackupError::Notification(format!(
                    "failed to initialize webhook HTTP client for '{}'",
                    ch.name
                ))
            })?;

        let mut req = pinned_client.post(&url).timeout(timeout).json(&body);
        if let Some(sig) = extra_sig_header {
            req = req.header("X-MavltBackup-Signature-256", sig);
        }
        for (k, v) in &ch.custom_headers {
            let trimmed = v.trim();
            // Support storing sensitive auth headers as webhook-authorized secret refs (`vault:...` / `keyring:...`)
            let header_val = if trimmed.starts_with("vault:") || trimmed.starts_with("keyring:") {
                if let Some(ref db) = self.db {
                    authorize_secret_ref_for_webhook(db, trimmed)?;
                }
                self.secrets.resolve(trimmed)?.expose().to_string()
            } else {
                v.clone()
            };
            req = req.header(k, header_val);
        }

        // Never leak raw URL, query tokens, headers, or upstream response body in errors!
        let resp = req.send().await.map_err(|_| {
            MavltBackupError::Notification(format!(
                "webhook '{}' request failed (network/TLS error; details redacted)",
                ch.name
            ))
        })?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(MavltBackupError::Notification(format!(
                "webhook '{}' attempted HTTP redirect ({}), which is forbidden by security policy",
                ch.name,
                status.as_u16()
            )));
        }
        if !status.is_success() {
            return Err(MavltBackupError::Notification(format!(
                "webhook '{}' returned HTTP {} (response body redacted)",
                ch.name,
                status.as_u16()
            )));
        }
        Ok(())
    }
}

/// Extracts ONLY `scheme://host[:port]` for UI display (strips path tokens and query parameters).
pub fn display_webhook_domain_only(url: &str) -> String {
    let trimmed = url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "[hidden-target]".into();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        return "[hidden-target]".into();
    }
    format!("{}://{}", scheme.to_ascii_lowercase(), host_port)
}

/// Anonymizes a job identifier into a stable opaque short reference (`job:<10-hex>`).
pub fn anonymize_job_id(job_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"mavltbackup-notify-job:");
    h.update(job_id.as_bytes());
    let hex_str = hex::encode(h.finalize());
    format!("job:{}", &hex_str[..10])
}

/// Sanitizes an alert payload before outbound dispatch:
/// - Default (`include_details == false`): keeps ONLY event category, timestamp, and anonymized job ref.
///   Strips host, filenames, paths, error details, response bodies, URLs, and secrets!
fn sanitize_alert_payload(p: &AlertPayload, include_details: bool) -> AlertPayload {
    let anon_job = anonymize_job_id(&p.job_id);
    if !include_details {
        return AlertPayload {
            event: p.event,
            job_id: anon_job.clone(),
            job_name: anon_job,
            run_id: "[redacted]".into(),
            host: "[redacted]".into(),
            status: p.status.clone(),
            files_downloaded: 0,
            files_skipped: 0,
            files_failed: 0,
            bytes_downloaded: 0,
            duration_ms: 0,
            retention_deleted: 0,
            message: format!("event={:?}", p.event),
            timestamp: p.timestamp.clone(),
            node_hostname: "[redacted]".into(),
            findings: Vec::new(),
        };
    }
    AlertPayload {
        event: p.event,
        job_id: anon_job.clone(),
        job_name: anon_job,
        run_id: "[redacted]".into(),
        host: "[redacted]".into(),
        status: p.status.clone(),
        files_downloaded: p.files_downloaded,
        files_skipped: p.files_skipped,
        files_failed: p.files_failed,
        bytes_downloaded: p.bytes_downloaded,
        duration_ms: p.duration_ms,
        retention_deleted: p.retention_deleted,
        message: redact_notification_text(&p.message),
        timestamp: p.timestamp.clone(),
        node_hostname: "[redacted]".into(),
        findings: p
            .findings
            .iter()
            .take(8)
            .map(|f| AlertFinding {
                level: f.level.clone(),
                code: f.code.clone(),
                title: redact_notification_text(&f.title),
                detail: redact_notification_text(&f.detail),
                suggestion: redact_notification_text(&f.suggestion),
            })
            .collect(),
    }
}

/// Redacts secrets, URLs/query strings, paths, and raw error details from outbound messages.
pub fn redact_notification_text(raw: &str) -> String {
    let mut s = crate::storage::db::sanitize_audit_text(raw, 120);
    for pat in [
        "http://",
        "https://",
        "ssh://",
        "vault:",
        "keyring:",
        "MVB-RK1-",
        "MVB-ADMIN-RK1-",
    ] {
        if let Some(idx) = s.find(pat) {
            s.truncate(idx);
            s.push_str("[REDACTED]");
        }
    }
    s
}

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_documentation()
        || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
        || o[0] == 0
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
}

/// Parses and validates webhook URL, performs DNS resolution, rejects unapproved private/loopback/metadata
/// IPs and non-HTTPS schemes, and returns `(host, validated_socket_addr)` to pin on the HTTP client.
pub async fn validate_and_resolve_webhook_target(
    raw_url: &str,
    allow_private_target: bool,
) -> Result<(String, SocketAddr)> {
    let trimmed = raw_url.trim();
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        if !allow_private_target {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：外部通知仅允许使用 HTTPS 目标（内网接收方须显式单独授权 allow_private_target）".into(),
            ));
        }
        (false, r)
    } else {
        return Err(MavltBackupError::Security(
            "通知目标 URL 必须使用 https:// 协议".into(),
        ));
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(MavltBackupError::Security(
            "通知目标 URL 格式无效或包含禁止的内联认证信息".into(),
        ));
    }

    let default_port: u16 = if is_https { 443 } else { 80 };
    let (host, port) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(MavltBackupError::Security(
                "无效的 IPv6 通知目标地址".into(),
            ));
        };
        let h = &authority[1..end];
        let p = match authority[end + 1..].strip_prefix(':') {
            Some(ps) => ps
                .parse::<u16>()
                .map_err(|_| MavltBackupError::Security("通知目标端口无效".into()))?,
            None => default_port,
        };
        (h.to_ascii_lowercase(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps
            .parse::<u16>()
            .map_err(|_| MavltBackupError::Security("通知目标端口无效".into()))?;
        (h.to_ascii_lowercase(), p)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };

    if host.is_empty() {
        return Err(MavltBackupError::Security("通知目标主机不能为空".into()));
    }
    if !allow_private_target
        && (host == "localhost"
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".internal"))
    {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：禁止向未单独授权的本机或内网域名发送通知".into(),
        ));
    }

    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|_| {
                MavltBackupError::Notification("无法解析通知目标域名（DNS 解析失败）".into())
            })?
            .collect()
    };

    if addrs.is_empty() {
        return Err(MavltBackupError::Notification(
            "通知目标域名未解析到可用地址".into(),
        ));
    }

    for addr in &addrs {
        if !allow_private_target && is_forbidden_ip(addr.ip()) {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：通知目标解析到未授权的回环、私网或元数据 IP 地址".into(),
            ));
        }
    }

    Ok((host, addrs[0]))
}

fn event_badge(event: AlertEventKind) -> (&'static str, &'static str) {
    match event {
        AlertEventKind::Failure => ("FAILED", "red"),
        AlertEventKind::Recovery => ("RECOVERED", "green"),
        AlertEventKind::Success => ("SUCCESS", "blue"),
        AlertEventKind::RetentionError => ("RETENTION WARN", "orange"),
        AlertEventKind::ServerAttack => ("SERVER ATTACK", "red"),
        AlertEventKind::ServerAnomaly => ("SERVER ANOMALY", "orange"),
        AlertEventKind::ServerRecovery => ("SERVER RECOVERED", "green"),
        AlertEventKind::Test => ("TEST", "turquoise"),
    }
}

pub fn format_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let f = b as f64;
    if f >= GB {
        format!("{:.2} GiB", f / GB)
    } else if f >= MB {
        format!("{:.2} MiB", f / MB)
    } else if f >= KB {
        format!("{:.1} KiB", f / KB)
    } else {
        format!("{b} B")
    }
}

pub(crate) mod desktop;
pub use desktop::send_desktop_notification;

fn format_findings_markdown(p: &AlertPayload) -> String {
    if p.findings.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for f in p.findings.iter().take(5) {
        out.push_str(&format!("\n- [{}] {} ({})", f.level, f.title, f.detail));
    }
    out
}

fn build_feishu_body(p: &AlertPayload, secret: Option<&str>) -> Result<serde_json::Value> {
    let (badge, color) = event_badge(p.event);
    let extra = format_findings_markdown(p);
    let md = format!(
        "**Event**: `{badge}`\n**Job Ref**: `{}`\n**Status**: `{}`\n**Time**: `{}`{extra}",
        p.job_id, p.status, p.timestamp,
    );

    let mut body = serde_json::json!({
        "msg_type": "interactive",
        "card": {
            "header": {
                "title": {
                    "tag": "plain_text",
                    "content": format!("[MavltBackup {badge}] {}", p.job_id)
                },
                "template": color
            },
            "elements": [
                {
                    "tag": "markdown",
                    "content": md
                }
            ]
        }
    });

    if let Some(sec) = secret {
        let ts = Utc::now().timestamp().to_string();
        let string_to_sign = format!("{ts}\n{sec}");
        let mac = HmacSha256::new_from_slice(string_to_sign.as_bytes())
            .map_err(|e| MavltBackupError::Notification(e.to_string()))?;
        let sign = B64.encode(mac.finalize().into_bytes());
        body["timestamp"] = serde_json::Value::String(ts);
        body["sign"] = serde_json::Value::String(sign);
    }

    Ok(body)
}

fn sign_dingtalk_url(base_url: &str, secret: Option<&str>) -> Result<String> {
    let Some(sec) = secret else {
        return Ok(base_url.to_string());
    };
    let ts_ms = Utc::now().timestamp_millis();
    let string_to_sign = format!("{ts_ms}\n{sec}");
    let mut mac = HmacSha256::new_from_slice(sec.as_bytes())
        .map_err(|e| MavltBackupError::Notification(e.to_string()))?;
    mac.update(string_to_sign.as_bytes());
    let sign_b64 = B64.encode(mac.finalize().into_bytes());
    let encoded: String = sign_b64
        .bytes()
        .map(|b| match b {
            b'+' => "%2B".to_string(),
            b'/' => "%2F".to_string(),
            b'=' => "%3D".to_string(),
            other => (other as char).to_string(),
        })
        .collect();
    let sep = if base_url.contains('?') { '&' } else { '?' };
    Ok(format!("{base_url}{sep}timestamp={ts_ms}&sign={encoded}"))
}

fn build_dingtalk_body(p: &AlertPayload) -> serde_json::Value {
    let (badge, _) = event_badge(p.event);
    let title = format!("[MavltBackup {badge}] {}", p.job_id);
    let extra = format_findings_markdown(p);
    let text = format!(
        "### {title}\n\n- **Event**: `{badge}`\n- **Job Ref**: `{}`\n- **Status**: `{}`\n- **Time**: `{}`{extra}\n",
        p.job_id,
        p.status,
        p.timestamp,
    );
    serde_json::json!({
        "msgtype": "markdown",
        "markdown": {
            "title": title,
            "text": text
        }
    })
}

fn build_wecom_body(p: &AlertPayload) -> serde_json::Value {
    let (badge, _) = event_badge(p.event);
    let extra = format_findings_markdown(p);
    let content = format!(
        "### [MavltBackup {badge}] {}\n> Job Ref: `{}`\n> Status: `{}`\n> Time: `{}`{extra}",
        p.job_id, p.job_id, p.status, p.timestamp,
    );
    serde_json::json!({
        "msgtype": "markdown",
        "markdown": {
            "content": content
        }
    })
}

/// Validates webhook destination URLs to prevent SSRF to cloud metadata, loopback, or non-HTTPS schemes.
pub fn validate_webhook_url(url: &str) -> std::result::Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("webhook url cannot be empty".into());
    }
    let parsed =
        reqwest::Url::parse(trimmed).map_err(|_| "invalid webhook url format".to_string())?;
    if parsed.scheme() != "https" {
        return Err(
            "安全策略已拦截：外部通知仅允许 https:// 目标（如需内网/本机调试接收方请显式勾选允许私有目标）".into(),
        );
    }
    let host = parsed
        .host_str()
        .map(|h| {
            h.trim_matches(|c| c == '[' || c == ']')
                .to_ascii_lowercase()
        })
        .unwrap_or_default();

    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host == "169.254.169.254"
        || host == "100.100.100.200"
        || host == "metadata.google.internal"
        || host.starts_with("169.254.")
    {
        return Err("安全策略已拦截：未显式授权禁止指向本机、内网或云元数据地址".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err("安全策略已拦截：未显式授权禁止指向私有/回环/链路本地 IP 地址".into());
        }
    }

    Ok(())
}
