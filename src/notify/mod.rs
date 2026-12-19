use crate::config::{NotificationConfig, NotificationKind};
use crate::error::{Result, MavltBackupError};
use crate::security::secrets::SecretStore;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use reqwest::Client;
use serde::Serialize;
use sha2::Sha256;
use std::time::Duration;
use tracing::{info, warn};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertEventKind {
    Failure,
    Recovery,
    Success,
    RetentionError,
    Test,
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
}

impl Notifier {
    pub fn new(secrets: SecretStore) -> Result<Self> {
        let client = Client::builder()
            .user_agent(concat!("mavltbackup/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| MavltBackupError::Notification(format!("HTTP client init failed: {e}")))?;
        Ok(Self { client, secrets })
    }

    pub async fn dispatch_all(
        &self,
        channels: &[NotificationConfig],
        payload: &AlertPayload,
    ) {
        for ch in channels {
            if !ch.enabled {
                continue;
            }
            let should_send = match payload.event {
                AlertEventKind::Failure => ch.on_failure,
                AlertEventKind::Recovery => ch.on_recovery,
                AlertEventKind::Success => ch.on_success,
                AlertEventKind::RetentionError => ch.on_retention_error,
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
                    job_id = %payload.job_id,
                    "webhook notification delivered"
                );
            }
        }
    }

    pub async fn send_one(
        &self,
        ch: &NotificationConfig,
        payload: &AlertPayload,
    ) -> Result<()> {
        let secret = match ch.secret_ref.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(r) => Some(self.secrets.resolve(r)?),
            None => None,
        };
        let timeout = Duration::from_secs(ch.timeout_secs.max(5));

        let (url, body, extra_sig_header) = match ch.kind {
            NotificationKind::Feishu => {
                let b = build_feishu_body(payload, secret.as_ref().map(|s| s.expose()))?;
                (ch.url.clone(), b, None)
            }
            NotificationKind::Dingtalk => {
                let u = sign_dingtalk_url(&ch.url, secret.as_ref().map(|s| s.expose()))?;
                let b = build_dingtalk_body(payload);
                (u, b, None)
            }
            NotificationKind::Wecom => {
                let b = build_wecom_body(payload);
                (ch.url.clone(), b, None)
            }
            NotificationKind::Generic => {
                let b = serde_json::to_value(payload).map_err(|e| {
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
                (ch.url.clone(), b, sig)
            }
        };

        let mut req = self.client.post(&url).timeout(timeout).json(&body);
        if let Some(sig) = extra_sig_header {
            req = req.header("X-MavltBackup-Signature-256", sig);
        }
        for (k, v) in &ch.custom_headers {
            req = req.header(k, v);
        }

        let resp = req.send().await.map_err(|e| {
            MavltBackupError::Notification(format!("HTTP request to '{}' failed: {e}", ch.name))
        })?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(MavltBackupError::Notification(format!(
                "webhook '{}' returned HTTP {}: {}",
                ch.name, status, text
            )));
        }
        Ok(())
    }
}

fn event_badge(event: AlertEventKind) -> (&'static str, &'static str) {
    match event {
        AlertEventKind::Failure => ("FAILED", "red"),
        AlertEventKind::Recovery => ("RECOVERED", "green"),
        AlertEventKind::Success => ("SUCCESS", "blue"),
        AlertEventKind::RetentionError => ("RETENTION WARN", "orange"),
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

/// Sends a best-effort native OS desktop notification (macOS / Linux / Windows).
/// Uses argv passing / strict sanitization to guarantee zero shell/AppleScript injection.
pub fn send_desktop_notification(title: &str, subtitle: &str, body: &str) -> Result<()> {
    if cfg!(test) || std::env::var("MAVLTBACKUP_NO_DESKTOP_NOTIFY").is_ok() {
        return Ok(());
    }
    let clean = |s: &str, max_chars: usize| -> String {
        s.chars()
            .filter(|c| !c.is_control())
            .take(max_chars)
            .collect()
    };
    let t = clean(title, 80);
    let sub = clean(subtitle, 100);
    let b = clean(body, 220);

    #[cfg(target_os = "macos")]
    {
        let mut child = std::process::Command::new("osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "display notification (item 1 of argv) with title (item 2 of argv) subtitle (item 3 of argv)",
                "-e",
                "end run",
                "--",
                &b,
                &t,
                &sub,
            ])
            .spawn()
            .map_err(|e| MavltBackupError::Notification(format!("macOS desktop notify failed: {e}")))?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let full_body = if sub.is_empty() { b } else { format!("{sub}\n{b}") };
        let mut child = std::process::Command::new("notify-send")
            .args(["-a", "MavltBackup", &t, &full_body])
            .spawn()
            .map_err(|e| MavltBackupError::Notification(format!("notify-send failed: {e}")))?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let safe_ps = |s: &str| s.replace('\'', "''");
        let full_body = if sub.is_empty() { b } else { format!("{sub} - {b}") };
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; $n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Information; $n.Visible = $true; $n.ShowBalloonTip(4500, '{}', '{}', [System.Windows.Forms.ToolTipIcon]::Info); Start-Sleep -Seconds 5; $n.Dispose()",
            safe_ps(&t),
            safe_ps(&full_body)
        );
        let mut child = std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
            .spawn()
            .map_err(|e| MavltBackupError::Notification(format!("Windows desktop notify failed: {e}")))?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (t, sub, b);
        Ok(())
    }
}

fn build_feishu_body(
    p: &AlertPayload,
    secret: Option<&str>,
) -> Result<serde_json::Value> {
    let (badge, color) = event_badge(p.event);
    let md = format!(
        "**Job**: `{}` ({})\n**Host**: `{}`\n**Downloaded**: {} ({}) | **Skipped**: {} | **Failed**: {}\n**Retention Pruned**: {} | **Duration**: {} ms\n**Node**: `{}`\n**Detail**: {}",
        p.job_id,
        p.job_name,
        p.host,
        p.files_downloaded,
        format_bytes(p.bytes_downloaded),
        p.files_skipped,
        p.files_failed,
        p.retention_deleted,
        p.duration_ms,
        p.node_hostname,
        p.message
    );

    let mut body = serde_json::json!({
        "msg_type": "interactive",
        "card": {
            "header": {
                "title": {
                    "tag": "plain_text",
                    "content": format!("[MavltBackup {badge}] {}", p.job_name)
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
    let title = format!("[MavltBackup {badge}] {}", p.job_name);
    let text = format!(
        "### {title}\n\n- **Job**: `{}`\n- **Host**: `{}`\n- **Downloaded**: {} ({})\n- **Skipped / Failed**: {} / {}\n- **Retention Pruned**: {}\n- **Duration**: {} ms\n- **Node**: `{}`\n- **Detail**: {}\n",
        p.job_id,
        p.host,
        p.files_downloaded,
        format_bytes(p.bytes_downloaded),
        p.files_skipped,
        p.files_failed,
        p.retention_deleted,
        p.duration_ms,
        p.node_hostname,
        p.message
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
    let content = format!(
        "### [MavltBackup {badge}] {}\n> Job: `{}`\n> Host: `{}`\n> Downloaded: {} ({}) | Skipped: {} | Failed: {}\n> Retention Pruned: {} | Duration: {} ms\n> Node: `{}`\n> Detail: {}",
        p.job_name,
        p.job_id,
        p.host,
        p.files_downloaded,
        format_bytes(p.bytes_downloaded),
        p.files_skipped,
        p.files_failed,
        p.retention_deleted,
        p.duration_ms,
        p.node_hostname,
        p.message
    );
    serde_json::json!({
        "msgtype": "markdown",
        "markdown": {
            "content": content
        }
    })
}
