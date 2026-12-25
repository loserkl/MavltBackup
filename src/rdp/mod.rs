//! Pure-Rust Windows Remote Desktop (RDP) engine powered by IronRDP.
//!
//! Supports:
//! - Direct native Windows RDP connections (`TCP host:rdp_port` -> X.224 -> TLS -> CredSSP/NLA)
//!   requiring ZERO installation on target Windows servers.
//! - SSH-tunneled RDP connections (`direct-tcpip` over verified SSH) for firewalled Windows servers.
//! - Strict SHA-256 TLS certificate fingerprinting / pinning to prevent MITM attacks before credentials are sent.
//! - Single-use short-lived WebSocket tickets and live session tracking bound strictly to Web sessions
//!   (forcibly terminated on logout, idle lock, OS screen-lock/sleep, config mutation, or daemon shutdown).
//! - Bidirectional clipboard text sync (`CLIPRDR`), dynamic desktop resize (`MS-RDPEDISP`),
//!   and optional sandboxed local directory mapping into Windows File Explorer (`RDPDR`).

pub mod client;
pub mod clipboard;
pub mod session;

use crate::error::{MavltBackupError, Result};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

/// Maximum concurrent in-browser RDP sessions to keep memory and CPU bounded.
const MAX_ACTIVE_WEB_RDP_SESSIONS: usize = 4;
/// Lifetime of a single-use WebSocket upgrade ticket.
const WS_TICKET_TTL: Duration = Duration::from_secs(20);
/// Default / clamped desktop bounds for in-browser RDP sessions.
pub const MIN_DESKTOP_WIDTH: u16 = 640;
pub const MIN_DESKTOP_HEIGHT: u16 = 480;
pub const MAX_DESKTOP_WIDTH: u16 = 3840;
pub const MAX_DESKTOP_HEIGHT: u16 = 2160;

/// Computes canonical `SHA256:<64 lowercase hex>` fingerprint of a DER-encoded X.509 certificate.
pub fn rdp_cert_sha256(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    format!("SHA256:{}", hex::encode(digest))
}

/// Normalizes an RDP TLS fingerprint to `SHA256:<lowercase hex>`.
pub fn normalize_rdp_fingerprint(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("SHA256:")
        .or_else(|| trimmed.strip_prefix("sha256:"))?;
    if hex_part.len() == 64 && hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("SHA256:{}", hex_part.to_ascii_lowercase()))
    } else {
        None
    }
}

/// Clamps requested desktop width/height to valid MS-RDPEDISP even bounds.
pub fn clamp_desktop_size(width: u16, height: u16) -> (u16, u16) {
    let w = width.clamp(MIN_DESKTOP_WIDTH, MAX_DESKTOP_WIDTH) & !1;
    let h = height.clamp(MIN_DESKTOP_HEIGHT, MAX_DESKTOP_HEIGHT) & !1;
    (w.max(MIN_DESKTOP_WIDTH), h.max(MIN_DESKTOP_HEIGHT))
}

#[derive(Debug, Clone, Serialize)]
pub struct RdpCertInfo {
    pub fingerprint_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub self_signed_or_untrusted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RdpTestResult {
    pub ok: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub mode: String,
    pub latency_ms: u64,
    pub desktop_width: u16,
    pub desktop_height: u16,
    pub certificate: Option<RdpCertInfo>,
    pub negotiated_protocol: String,
}

/// Parameters required to establish a direct or SSH-tunneled RDP connection.
pub struct RdpConnectParams {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub domain: Option<String>,
    pub width: u16,
    pub height: u16,
    pub connect_timeout: Duration,
    /// When `Some`, the server's leaf TLS certificate SHA-256 MUST match this fingerprint
    /// (verified BEFORE CredSSP sends credentials).
    pub expected_tls_fingerprint: Option<String>,
    /// Optional local directory mounted into Windows File Explorer via RDPDR.
    pub shared_dir: Option<PathBuf>,
}

impl Drop for RdpConnectParams {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// Single-use ticket authorizing one WebSocket upgrade to `/api/servers/{id}/rdp-ws`.
pub struct RdpWsTicket {
    pub ticket_id: String,
    pub session_id: String,
    pub page_id: String,
    pub origin: String,
    pub server_id: String,
    pub width: u16,
    pub height: u16,
    pub enable_shared_dir: bool,
    pub transport_mode: String,
    /// Optional one-time RDP password (used ONLY when an SSH-key server has no saved password ref).
    pub one_time_password: Option<crate::security::secrets::SecretString>,
    pub created_at: Instant,
    pub parent_cancel: CancellationToken,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveWebRdpInfo {
    pub rdp_session_id: String,
    pub server_id: String,
    pub mode: String,
    pub width: u16,
    pub height: u16,
    pub shared_dir_active: bool,
    pub created_at: DateTime<Utc>,
}

struct ActiveWebRdpEntry {
    info: ActiveWebRdpInfo,
    web_session_id: String,
    cancel: CancellationToken,
}

/// Manages single-use WebSocket upgrade tickets and live in-browser RDP sessions.
#[derive(Clone, Default)]
pub struct RdpSessionManager {
    tickets: Arc<Mutex<HashMap<String, RdpWsTicket>>>,
    active: Arc<Mutex<HashMap<String, ActiveWebRdpEntry>>>,
}

impl RdpSessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issues a cryptographically random, single-use WebSocket ticket bound to `(session_id, page_id, origin, server_id)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn issue_ticket(
        &self,
        session_id: &str,
        page_id: &str,
        origin: &str,
        server_id: &str,
        width: u16,
        height: u16,
        enable_shared_dir: bool,
        transport_mode: String,
        one_time_password: Option<crate::security::secrets::SecretString>,
        parent_cancel: CancellationToken,
    ) -> Result<String> {
        let mut active = self.active.lock().await;
        active.retain(|_, e| !e.cancel.is_cancelled());
        let mut map = self.tickets.lock().await;
        map.retain(|_, t| {
            t.created_at.elapsed() < WS_TICKET_TTL && !t.parent_cancel.is_cancelled()
        });
        if active.len() + map.len() >= MAX_ACTIVE_WEB_RDP_SESSIONS {
            return Err(MavltBackupError::Validation(format!(
                "当前同时开启的网页远程桌面会话已达上限（{MAX_ACTIVE_WEB_RDP_SESSIONS} 个），请先断开不再使用的桌面窗口"
            )));
        }

        let mut raw = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = hex::encode(raw);
        let (w, h) = clamp_desktop_size(width, height);

        let ticket = RdpWsTicket {
            ticket_id: token.clone(),
            session_id: session_id.to_string(),
            page_id: page_id.to_string(),
            origin: origin.to_string(),
            server_id: server_id.to_string(),
            width: w,
            height: h,
            enable_shared_dir,
            transport_mode,
            one_time_password,
            created_at: Instant::now(),
            parent_cancel,
        };

        map.insert(token.clone(), ticket);
        Ok(token)
    }

    /// Atomically consumes a single-use WebSocket ticket, verifying exact `server_id`, `origin`, TTL, and live parent session.
    pub async fn consume_ticket(
        &self,
        token: &str,
        expected_server_id: &str,
        expected_origin: &str,
    ) -> Option<RdpWsTicket> {
        let mut map = self.tickets.lock().await;
        map.retain(|_, t| {
            t.created_at.elapsed() < WS_TICKET_TTL && !t.parent_cancel.is_cancelled()
        });
        let ticket = map.remove(token)?;
        if ticket.server_id != expected_server_id || ticket.origin != expected_origin {
            return None;
        }
        if ticket.parent_cancel.is_cancelled() || ticket.created_at.elapsed() >= WS_TICKET_TTL {
            return None;
        }
        Some(ticket)
    }

    /// Registers a live Web RDP session so logout/lock/config-change/shutdown can sever it immediately.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_active(
        &self,
        web_session_id: &str,
        server_id: &str,
        mode: &str,
        width: u16,
        height: u16,
        shared_dir_active: bool,
        cancel: CancellationToken,
    ) -> String {
        let id = format!("wrdp-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let entry = ActiveWebRdpEntry {
            info: ActiveWebRdpInfo {
                rdp_session_id: id.clone(),
                server_id: server_id.to_string(),
                mode: mode.to_string(),
                width,
                height,
                shared_dir_active,
                created_at: Utc::now(),
            },
            web_session_id: web_session_id.to_string(),
            cancel,
        };
        let mut active = self.active.lock().await;
        active.retain(|_, e| !e.cancel.is_cancelled());
        active.insert(id.clone(), entry);
        id
    }

    pub async fn unregister_active(&self, rdp_session_id: &str) {
        let mut active = self.active.lock().await;
        active.remove(rdp_session_id);
    }

    pub async fn list_for_session(&self, web_session_id: &str) -> Vec<ActiveWebRdpInfo> {
        let mut active = self.active.lock().await;
        active.retain(|_, e| !e.cancel.is_cancelled());
        active
            .values()
            .filter(|e| e.web_session_id == web_session_id)
            .map(|e| e.info.clone())
            .collect()
    }

    pub async fn close_for_session(&self, web_session_id: &str) -> usize {
        {
            let mut tickets = self.tickets.lock().await;
            tickets.retain(|_, t| t.session_id != web_session_id);
        }
        let mut active = self.active.lock().await;
        let keys: Vec<String> = active
            .iter()
            .filter(|(_, e)| e.web_session_id == web_session_id)
            .map(|(k, _)| k.clone())
            .collect();
        let count = keys.len();
        for k in keys {
            if let Some(e) = active.remove(&k) {
                e.cancel.cancel();
            }
        }
        count
    }

    pub async fn close_all(&self) -> usize {
        {
            let mut tickets = self.tickets.lock().await;
            tickets.clear();
        }
        let mut active = self.active.lock().await;
        let count = active.len();
        for (_, e) in active.drain() {
            e.cancel.cancel();
        }
        count
    }
}

/// Generates a password-free standard `.rdp` file for native clients (macOS Windows App / Windows mstsc).
/// Works for both direct RDP (`host:port`) and SSH-tunneled RDP (`127.0.0.1:local_port`).
pub fn build_direct_rdp_file(
    host: &str,
    port: u16,
    username: &str,
    domain: Option<&str>,
    shared_dir: Option<&std::path::Path>,
) -> String {
    let sanitize = |s: &str| -> String {
        s.chars()
            .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
            .collect()
    };
    let safe_host = sanitize(host.trim());
    let safe_user = sanitize(username.trim());
    let safe_domain = domain.map(sanitize).unwrap_or_default();
    let user_line = if safe_domain.is_empty() {
        safe_user
    } else {
        format!("{safe_domain}\\{safe_user}")
    };
    // Do not emit `drivestoredirect:s:*` (which exposes ALL local host drives to the remote
    // Windows host); native `.rdp` files cannot portably sandbox a single shared subdirectory.
    let _ = shared_dir;
    let drive_line = "drivestoredirect:s:\r\n";
    format!(
        "full address:s:{safe_host}:{port}\r\n\
         username:s:{user_line}\r\n\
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
         {drive_line}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rdp_fingerprint_normalization_and_validation() {
        let fp = rdp_cert_sha256(b"test-cert-der");
        assert!(fp.starts_with("SHA256:"));
        assert_eq!(fp.len(), 7 + 64);
        assert_eq!(
            normalize_rdp_fingerprint(&fp.to_ascii_uppercase()),
            Some(fp.clone())
        );
        assert!(normalize_rdp_fingerprint("SHA256:short").is_none());
        assert!(normalize_rdp_fingerprint("MD5:1234").is_none());
    }

    #[test]
    fn test_clamp_desktop_size_even_and_bounded() {
        assert_eq!(clamp_desktop_size(1281, 721), (1280, 720));
        assert_eq!(clamp_desktop_size(100, 100), (640, 480));
        assert_eq!(clamp_desktop_size(9999, 9999), (3840, 2160));
    }

    #[test]
    fn test_direct_rdp_file_sanitizes_newlines_and_has_no_password() {
        let rdp = build_direct_rdp_file(
            "192.0.2.10\r\nevil:i:1",
            3389,
            "Administrator\npassword:s:secret",
            Some("CORP"),
            None,
        );
        assert!(rdp.contains("full address:s:192.0.2.10evil:i:1:3389\r\n"));
        assert!(rdp.contains("username:s:CORP\\Administratorpassword:s:secret\r\n"));
        assert!(!rdp.contains("\r\npassword:s:"));
        assert!(rdp.contains("prompt for credentials:i:1\r\n"));
    }

    #[tokio::test]
    async fn test_ws_ticket_single_use_and_origin_bound() {
        let mgr = RdpSessionManager::new();
        let parent = CancellationToken::new();
        let tok = mgr
            .issue_ticket(
                "sess-1",
                "page-1",
                "http://127.0.0.1:18790",
                "win-1",
                1280,
                800,
                false,
                "direct".into(),
                None,
                parent.clone(),
            )
            .await
            .unwrap();

        // Wrong server_id or wrong origin rejected (and ticket consumed on attempt)
        let tok2 = mgr
            .issue_ticket(
                "sess-1",
                "page-1",
                "http://127.0.0.1:18790",
                "win-1",
                1280,
                800,
                false,
                "direct".into(),
                None,
                parent.clone(),
            )
            .await
            .unwrap();
        assert!(mgr
            .consume_ticket(&tok2, "win-other", "http://127.0.0.1:18790")
            .await
            .is_none());

        let consumed = mgr
            .consume_ticket(&tok, "win-1", "http://127.0.0.1:18790")
            .await;
        assert!(consumed.is_some());
        // Replay must fail!
        assert!(mgr
            .consume_ticket(&tok, "win-1", "http://127.0.0.1:18790")
            .await
            .is_none());

        // Parent cancel invalidates newly issued tickets
        let tok3 = mgr
            .issue_ticket(
                "sess-1",
                "page-1",
                "http://127.0.0.1:18790",
                "win-1",
                1280,
                800,
                false,
                "direct".into(),
                None,
                parent.clone(),
            )
            .await
            .unwrap();
        parent.cancel();
        assert!(mgr
            .consume_ticket(&tok3, "win-1", "http://127.0.0.1:18790")
            .await
            .is_none());
    }
}
