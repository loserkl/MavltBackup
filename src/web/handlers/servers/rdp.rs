//! Windows-specific server endpoints:
//! - Direct RDP connectivity & CredSSP/NLA password verification (`POST /api/servers/test-rdp-draft`)
//! - Built-in Web Remote Desktop ticket & WebSocket session (`POST /api/servers/{id}/rdp-session`, `GET /api/servers/{id}/rdp-ws`)
//! - Session-bound SSH-RDP loopback tunnel (`GET/POST/DELETE /api/servers/{id}/rdp-tunnel`)
//! - Password-free `.rdp` file downloads (both SSH-tunneled and direct native)
//! - Windows logical drive enumeration and tailored OpenSSH setup script generation.

use super::*;
use crate::rdp::client::{
    connect_rdp_direct, connect_rdp_with_opener, test_rdp_direct, BoxedRdpTransport,
};
use crate::rdp::session::run_ws_rdp_session;
use crate::rdp::{
    build_direct_rdp_file, clamp_desktop_size, normalize_rdp_fingerprint, RdpConnectParams,
};
use crate::ssh::client::connect_ssh_tunnel_handle;
use crate::ssh::rdp_tunnel::build_rdp_connection_file;
use crate::ssh::sftp_ops::{
    list_windows_drives, probe_windows_drive_entries_sftp, WindowsDriveInfo,
};
use crate::ssh::win_setup_script::{generate_windows_setup_script, WindowsSetupScriptOptions};
use axum::extract::ws::{Message, WebSocketUpgrade};
use futures::{SinkExt, StreamExt};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

/// Generates a copy-paste PowerShell administrator script to initialize OpenSSH Server on a Windows target.
pub async fn windows_setup_script(Json(opts): Json<WindowsSetupScriptOptions>) -> Response {
    match generate_windows_setup_script(&opts) {
        Ok(script) => Json(serde_json::json!({ "script": script })).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

/// Lists Windows logical drives (`C:`, `D:`, ...) for a managed Windows server.
/// Enriches with volume label and free/total capacity via PowerShell when `allow_diagnostics = true`;
/// otherwise probes accessible drive letters over pure read-only SFTP.
pub async fn server_windows_drives(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::SftpRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !srv.os.is_windows() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "仅 Windows 服务器支持磁盘盘符列表查询",
        );
    }
    let scope = format!("ops:{}", srv.id);
    let allow_diag = srv.capabilities.allow_diagnostics;
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let cancel = state.shutdown.child_token();

    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            let mut drives = if allow_diag {
                match list_windows_drives(conn, &cancel).await {
                    Ok(list) if !list.is_empty() => list,
                    _ => probe_windows_drive_entries_sftp(&conn.sftp, conn.io_timeout)
                        .await
                        .into_iter()
                        .map(|e| WindowsDriveInfo {
                            letter: e.name.chars().next().unwrap_or('C').to_string(),
                            path: e.path,
                            display_path: e.name,
                            label: String::new(),
                            drive_type: "Local".into(),
                            total_bytes: 0,
                            free_bytes: 0,
                            used_bytes: 0,
                            use_pct: 0,
                        })
                        .collect(),
                }
            } else {
                probe_windows_drive_entries_sftp(&conn.sftp, conn.io_timeout)
                    .await
                    .into_iter()
                    .map(|e| WindowsDriveInfo {
                        letter: e.name.chars().next().unwrap_or('C').to_string(),
                        path: e.path,
                        display_path: e.name,
                        label: String::new(),
                        drive_type: "Local".into(),
                        total_bytes: 0,
                        free_bytes: 0,
                        used_bytes: 0,
                        use_pct: 0,
                    })
                    .collect()
            };

            let allow_all_drives = allowed_paths.is_empty()
                || allowed_paths.iter().any(|p| {
                    crate::common::windows_path::normalize_windows_path(p)
                        .ok()
                        .as_deref()
                        == Some("/")
                });
            if !allow_all_drives {
                let allowed_drives: Vec<String> = allowed_paths
                    .iter()
                    .filter_map(|p| crate::common::windows_path::normalize_windows_path(p).ok())
                    .filter_map(|p| p.get(1..2).map(|c| c.to_ascii_uppercase()))
                    .collect();
                drives.retain(|d| {
                    allowed_drives
                        .iter()
                        .any(|l| l.eq_ignore_ascii_case(&d.letter))
                });
            }
            Ok::<_, crate::error::MavltBackupError>(drives)
        }
        .await
    });

    match res {
        Ok(drives) => Json(serde_json::json!({ "drives": drives })).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

/// Tests direct native Windows RDP connectivity, captures the server TLS certificate SHA-256 fingerprint,
/// and performs a real CredSSP/NLA authentication check (confirming username + password work!) without
/// mutating saved config or secrets.
pub async fn test_server_rdp_draft(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(draft): Json<ServerDraft>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let previous = cfg.servers.iter().find(|s| s.id == draft.server.id);
    let version = previous.map(server_config_hash);
    let expected = draft.config_hash.as_deref().unwrap_or("new");
    if version.as_deref().unwrap_or("new") != expected {
        return err_code_resp(
            StatusCode::CONFLICT,
            "config_conflict",
            "服务器配置版本已过期，请刷新后重试",
        );
    }

    let prev_fp = draft
        .server
        .rdp_tls_fingerprint
        .as_deref()
        .and_then(normalize_rdp_fingerprint)
        .or_else(|| {
            previous
                .and_then(|p| p.rdp_tls_fingerprint.as_deref())
                .and_then(normalize_rdp_fingerprint)
        });

    let (srv, values) = match draft.prepare(&cfg, &state.db, previous) {
        Ok(pair) => pair,
        Err(e) => return map_sftp_err(e),
    };

    if !srv.os.is_windows() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "仅 Windows 服务器支持 RDP 远程桌面测试",
        );
    }

    let secrets = state.secrets.with_draft_secrets(values);
    let Some(pw_ref) = srv.effective_rdp_password_ref() else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "请填写 Windows 远程桌面登录密码后再测试连接",
        );
    };
    let password = match secrets.resolve(pw_ref) {
        Ok(p) => p,
        Err(e) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                format!("无法读取 RDP 密码凭据：{e}"),
            )
        }
    };

    let connect_timeout = Duration::from_secs(srv.ssh.connect_timeout_secs.clamp(5, 60));

    // Phase 1: Credential-free TLS probe BEFORE CredSSP so we never transmit passwords to an
    // unverified/changed certificate (prevents MITM NTLM/password capture during draft tests).
    let probed_cert = match crate::rdp::client::probe_rdp_tls_certificate(
        &srv.ssh.host,
        srv.rdp_port,
        connect_timeout,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "rdp_draft.test",
                &srv.id,
                "failed",
                Some(&e.to_string()),
            );
            return map_sftp_err(e);
        }
    };
    let probed_fp = probed_cert.as_ref().map(|c| c.fingerprint_sha256.clone());

    // If a fingerprint was previously pinned and has changed, abort BEFORE sending CredSSP credentials!
    if let Some(ref old_fp) = prev_fp {
        let changed = match probed_fp.as_deref() {
            Some(cur) => !old_fp.eq_ignore_ascii_case(cur),
            None => true,
        };
        if changed {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "rdp_draft.test",
                &srv.id,
                "denied",
                Some("rdp TLS certificate fingerprint changed; blocked before CredSSP"),
            );
            return Json(serde_json::json!({
                "ok": false,
                "error": format!(
                    "Windows RDP 服务器 TLS 证书指纹发生变化（原指纹 {}，当前探测 {}）。为防止凭据被中间人截获，已在发送密码前中断；如确认服务器已更换证书，请先清除旧指纹后重新测试固定。",
                    old_fp,
                    probed_fp.as_deref().unwrap_or("无")
                ),
                "host": srv.ssh.host,
                "port": srv.rdp_port,
                "certificate": probed_cert,
                "fingerprint_changed": true,
                "previous_fingerprint": prev_fp,
            }))
            .into_response();
        }
    }

    let params = RdpConnectParams {
        host: srv.ssh.host.clone(),
        port: srv.rdp_port,
        username: srv.effective_rdp_username().to_string(),
        password: password.expose().to_string(),
        domain: srv.rdp_domain.clone(),
        width: 1280,
        height: 720,
        connect_timeout,
        // Pin the already-verified / freshly-probed certificate so CredSSP binds to that exact TLS cert.
        expected_tls_fingerprint: prev_fp.clone().or(probed_fp),
        shared_dir: None,
    };

    match test_rdp_direct(params).await {
        Ok(res) => {
            let new_fp = res
                .certificate
                .as_ref()
                .map(|c| c.fingerprint_sha256.as_str());
            let fingerprint_changed = match (prev_fp.as_deref(), new_fp) {
                (Some(old), Some(cur)) => !old.eq_ignore_ascii_case(cur),
                (Some(_), None) => true,
                _ => false,
            };
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "rdp_draft.test",
                &srv.id,
                "success",
                Some(&format!(
                    "port={} latency_ms={} fp_changed={}",
                    srv.rdp_port, res.latency_ms, fingerprint_changed
                )),
            );
            Json(serde_json::json!({
                "ok": true,
                "host": res.host,
                "port": res.port,
                "username": res.username,
                "mode": res.mode,
                "latency_ms": res.latency_ms,
                "desktop_width": res.desktop_width,
                "desktop_height": res.desktop_height,
                "certificate": res.certificate,
                "negotiated_protocol": res.negotiated_protocol,
                "fingerprint_changed": fingerprint_changed,
                "previous_fingerprint": prev_fp,
            }))
            .into_response()
        }
        Err(e) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "rdp_draft.test",
                &srv.id,
                "failed",
                Some(&e.to_string()),
            );
            map_sftp_err(e)
        }
    }
}

/// Returns RDP configuration, active SSH-RDP loopback tunnel info, and active Web RDP sessions for `id`.
pub async fn server_rdp_status(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let is_rdp_only = cfg
        .servers
        .iter()
        .find(|s| s.id == id)
        .is_some_and(|s| !s.uses_ssh());
    let action = if is_rdp_only {
        OpsAction::RdpTunnel
    } else {
        OpsAction::SftpRead
    };
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, action, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let active_tunnel = state.rdp_tunnels.status(&sess.session_id, &srv.id).await;
    let active_web_sessions: Vec<_> = state
        .rdp_sessions
        .list_for_session(&sess.session_id)
        .await
        .into_iter()
        .filter(|s| s.server_id == srv.id)
        .collect();
    Json(serde_json::json!({
        "server_id": srv.id,
        "os": srv.os,
        "access_mode": srv.access_mode,
        "uses_ssh": srv.uses_ssh(),
        "uses_direct_rdp": srv.uses_direct_rdp(),
        "allow_rdp": srv.capabilities.allow_rdp || srv.uses_direct_rdp(),
        "rdp_port": srv.rdp_port,
        "rdp_target_host": srv.rdp_target_host.as_deref().unwrap_or("127.0.0.1"),
        "rdp_domain": srv.rdp_domain,
        "rdp_username": srv.effective_rdp_username(),
        "has_rdp_password": srv.effective_rdp_password_ref().is_some(),
        "rdp_tls_fingerprint": srv.rdp_tls_fingerprint,
        "rdp_shared_dir": srv.rdp_shared_dir,
        "active": active_tunnel.is_some(),
        "tunnel": active_tunnel,
        "active_web_sessions": active_web_sessions,
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
pub struct CreateWebRdpSessionBody {
    #[serde(default)]
    pub width: u16,
    #[serde(default)]
    pub height: u16,
    #[serde(default)]
    pub enable_shared_dir: bool,
    /// Optional explicit transport override: `"auto"` (default) | `"direct"` | `"ssh_tunnel"`.
    #[serde(default)]
    pub transport: String,
    /// Optional one-time Windows password (used only when an SSH-key host has no stored password ref).
    #[serde(default)]
    pub inline_rdp_password: Option<String>,
}

/// Issues a single-use short-lived WebSocket upgrade ticket for launching built-in Web Remote Desktop.
pub async fn server_rdp_session_create(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<CreateWebRdpSessionBody>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RdpTunnel, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let transport_mode = match body.transport.trim() {
        "direct" => {
            if !srv.uses_direct_rdp() {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "当前主机未配置原生 RDP 直连，请使用 SSH 加密隧道模式或在服务器设置中开启直连",
                );
            }
            "direct".to_string()
        }
        "ssh_tunnel" => {
            if !srv.uses_ssh() {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "当前主机为纯 RDP 直连模式，未配置 OpenSSH 隧道",
                );
            }
            "ssh_tunnel".to_string()
        }
        _ => {
            if srv.uses_direct_rdp() {
                "direct".to_string()
            } else {
                "ssh_tunnel".to_string()
            }
        }
    };

    let inline_pw = body
        .inline_rdp_password
        .filter(|s| !s.is_empty())
        .map(SecretString::new);
    if srv.effective_rdp_password_ref().is_none() && inline_pw.is_none() {
        return err_code_resp(
            StatusCode::BAD_REQUEST,
            "rdp_password_required",
            "当前主机使用 SSH 私钥认证且未保存 Windows 登录密码，请输入本次远程桌面登录密码（不会落盘）",
        );
    }

    let enable_shared_dir = body.enable_shared_dir && srv.rdp_shared_dir.is_some();
    if enable_shared_dir {
        if let Some(ref sd) = srv.rdp_shared_dir {
            if let Err(e) = crate::config::validate_safe_rdp_shared_dir_with_config(sd, Some(&cfg))
            {
                return err_resp(StatusCode::FORBIDDEN, e.to_string());
            }
        }
        if cfg.security.requires_step_up_for_settings() {
            let sd_str = srv
                .rdp_shared_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let digest = state.security.compute_protected_digest(
                &sess.session_id,
                "rdp.shared_dir",
                &srv.id,
                &[&sd_str],
            );
            if let Err(msg) = state.security.consume_step_up_bound(
                &sess.session_id,
                &headers,
                "rdp.shared_dir",
                &srv.id,
                Some(&digest),
            ) {
                return step_up_required_with_digest_resp(
                    "rdp.shared_dir",
                    &srv.id,
                    Some(&digest),
                    msg,
                );
            }
        }
    }

    let (w, h) = clamp_desktop_size(
        if body.width == 0 { 1280 } else { body.width },
        if body.height == 0 { 800 } else { body.height },
    );
    let ticket = match state
        .rdp_sessions
        .issue_ticket(
            &sess.session_id,
            &sess.page_id,
            &sess.origin,
            &srv.id,
            w,
            h,
            enable_shared_dir,
            transport_mode.clone(),
            inline_pw,
            sess.cancel_token.child_token(),
        )
        .await
    {
        Ok(t) => t,
        Err(e) => return map_sftp_err(e),
    };

    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "rdp_web.open",
        &srv.id,
        "success",
        Some(&format!(
            "mode={transport_mode} size={w}x{h} shared_dir={enable_shared_dir}"
        )),
    );

    Json(serde_json::json!({
        "ok": true,
        "ticket": ticket,
        "ws_path": format!("/api/servers/{}/rdp-ws?ticket={}", srv.id, ticket),
        "mode": transport_mode,
        "width": w,
        "height": h,
        "shared_dir_active": enable_shared_dir,
        "shared_dir_path": if enable_shared_dir { srv.rdp_shared_dir.as_ref().map(|p| p.display().to_string()) } else { None },
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct RdpWsQuery {
    pub ticket: String,
}

/// Ticket-authenticated, Origin-verified WebSocket endpoint bridging browser HTML5 Canvas <-> IronRDP.
pub async fn server_rdp_ws(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<RdpWsQuery>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if sfs.eq_ignore_ascii_case("cross-site") {
            return err_resp(
                StatusCode::FORBIDDEN,
                "cross-site WebSocket upgrade blocked",
            );
        }
    }
    if headers.get(axum::http::header::ORIGIN).is_none() {
        return err_resp(
            StatusCode::FORBIDDEN,
            "missing Origin header on WebSocket upgrade",
        );
    }
    let origin = match state.security.resolve_and_validate_origin(&headers) {
        Ok(o) => o,
        Err(msg) => return err_resp(StatusCode::FORBIDDEN, msg),
    };

    let Some(ticket) = state
        .rdp_sessions
        .consume_ticket(q.ticket.trim(), &id, &origin)
        .await
    else {
        return err_code_resp(
            StatusCode::UNAUTHORIZED,
            "rdp_ticket_invalid",
            "远程桌面连接票据无效、已过期或已被使用，请重新点击「远程操作桌面」",
        );
    };

    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(&state, &cfg, None, &id, OpsAction::RdpTunnel, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let ws = match ws {
        Ok(upgrade) => upgrade,
        Err(rej) => return rej.into_response(),
    };

    ws.max_message_size(4 * 1024 * 1024)
        .on_upgrade(move |socket| async move {
            let (mut ws_tx, mut ws_rx) = socket.split();
            // Bound outbound frame buffer to 24 frames to prevent multi-hundred-MB queueing on slow clients.
            let (out_tx, mut out_rx) = mpsc::channel::<Message>(24);
            let (in_tx, in_rx) = mpsc::channel::<Message>(128);
            let cancel_bridge = ticket.parent_cancel.child_token();
            let cancel_for_pump = cancel_bridge.clone();
            let session_id_for_in = ticket.session_id.clone();
            let security_for_in = state.security.clone();

            let spawn_res = std::thread::Builder::new()
                .name(format!("mavlt-rdp-{}", srv.id))
                .spawn(move || {
                    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        rt.block_on(handle_upgraded_rdp_ws(
                            out_tx,
                            in_rx,
                            state,
                            cfg,
                            srv,
                            ticket,
                            cancel_bridge,
                        ));
                    }
                });
            if spawn_res.is_err() {
                let _ = ws_tx
                    .send(Message::Text(
                        serde_json::json!({
                            "type": "error",
                            "message": "无法启动远程桌面工作线程",
                        })
                        .to_string()
                        .into(),
                    ))
                    .await;
                let _ = ws_tx.close().await;
                return;
            }

            // Split WebSocket pump into independent inbound and outbound tasks so simultaneous
            // mouse/input bursts and dirty-rect bursts can never AB-BA deadlock the mpsc channels.
            // (ws_tx / ws_rx are already split from the upgraded WebSocket above.)
            let cancel_out = cancel_for_pump.clone();
            let out_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_out.cancelled() => break,
                        maybe_out = out_rx.recv() => {
                            match maybe_out {
                                Some(msg) => {
                                    if ws_tx.send(msg).await.is_err() {
                                        cancel_out.cancel();
                                        break;
                                    }
                                }
                                None => break,
                            }
                        }
                    }
                }
                let _ = ws_tx.close().await;
            });
            let cancel_in = cancel_for_pump.clone();
            let in_task = tokio::spawn(async move {
                let mut last_activity_touch =
                    std::time::Instant::now().checked_sub(Duration::from_secs(60));
                loop {
                    tokio::select! {
                        _ = cancel_in.cancelled() => break,
                        maybe_in = ws_rx.next() => {
                            match maybe_in {
                                Some(Ok(msg)) => {
                                    let is_close = matches!(msg, Message::Close(_));
                                    if let Message::Text(ref txt) = msg {
                                        // Only real user input frames (keyboard/mouse/clipboard) should extend
                                        // idle timeout; ignore periodic 25s `ping` and initial `hello` control frames.
                                        let is_keepalive_ctrl = serde_json::from_str::<serde_json::Value>(txt)
                                            .ok()
                                            .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(str::to_string))
                                            .is_some_and(|t| t == "ping" || t == "hello");
                                        if !is_keepalive_ctrl {
                                            let should_touch = last_activity_touch
                                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(15));
                                            if should_touch {
                                                security_for_in.touch_session_activity(&session_id_for_in);
                                                last_activity_touch = Some(std::time::Instant::now());
                                            }
                                        }
                                    }
                                    if in_tx.send(msg).await.is_err() || is_close {
                                        cancel_in.cancel();
                                        break;
                                    }
                                }
                                Some(Err(_)) | None => {
                                    cancel_in.cancel();
                                    break;
                                }
                            }
                        }
                    }
                }
                drop(in_tx);
            });
            let _ = tokio::join!(out_task, in_task);
        })
}

async fn send_ws_error(ws_tx: &mpsc::Sender<Message>, msg: &str) {
    let payload = serde_json::json!({
        "type": "error",
        "message": msg,
    })
    .to_string();
    let _ = ws_tx.send(Message::Text(payload.into())).await;
}

async fn handle_upgraded_rdp_ws(
    ws_tx: mpsc::Sender<Message>,
    ws_rx: mpsc::Receiver<Message>,
    state: WebState,
    cfg: AppConfig,
    srv: ServerConfig,
    ticket: crate::rdp::RdpWsTicket,
    bridge_cancel: tokio_util::sync::CancellationToken,
) {
    // Reserve the active Web RDP slot BEFORE running the TCP/TLS/CredSSP handshake so
    // concurrent handshakes cannot bypass MAX_ACTIVE_WEB_RDP_SESSIONS and logout/lock/shutdown
    // cancels in-flight handshakes immediately.
    let session_cancel = bridge_cancel.child_token();
    let rdp_session_id = state
        .rdp_sessions
        .register_active(
            &ticket.session_id,
            &srv.id,
            &ticket.transport_mode,
            ticket.width,
            ticket.height,
            ticket.enable_shared_dir,
            session_cancel.clone(),
        )
        .await;
    let shutdown_cancel = state.shutdown.clone();
    let cancel_for_bridge = session_cancel.clone();
    let shutdown_watcher = tokio::spawn(async move {
        tokio::select! {
            _ = shutdown_cancel.cancelled() => cancel_for_bridge.cancel(),
            _ = cancel_for_bridge.cancelled() => {}
        }
    });

    handle_upgraded_rdp_ws_inner(ws_tx, ws_rx, &state, &cfg, &srv, ticket, session_cancel).await;

    shutdown_watcher.abort();
    state.rdp_sessions.unregister_active(&rdp_session_id).await;
}

async fn handle_upgraded_rdp_ws_inner(
    ws_tx: mpsc::Sender<Message>,
    ws_rx: mpsc::Receiver<Message>,
    state: &WebState,
    cfg: &AppConfig,
    srv: &ServerConfig,
    ticket: crate::rdp::RdpWsTicket,
    session_cancel: tokio_util::sync::CancellationToken,
) {
    let _ = ws_tx
        .send(Message::Text(
            serde_json::json!({
                "type": "status",
                "message": if ticket.transport_mode == "ssh_tunnel" {
                    "正在建立加密 SSH 通道并连接 Windows 远程桌面…"
                } else {
                    "正在连接 Windows 远程桌面并验证身份…"
                }
            })
            .to_string()
            .into(),
        ))
        .await;

    let password = if let Some(ref otp) = ticket.one_time_password {
        otp.expose().to_string()
    } else if let Some(pw_ref) = srv.effective_rdp_password_ref() {
        match state.secrets.resolve(pw_ref) {
            Ok(p) => p.expose().to_string(),
            Err(e) => {
                send_ws_error(&ws_tx, &format!("读取 Windows 登录密码失败：{e}")).await;
                return;
            }
        }
    } else {
        send_ws_error(&ws_tx, "缺少 Windows 登录密码凭据").await;
        return;
    };

    let shared_dir = if ticket.enable_shared_dir {
        srv.rdp_shared_dir
            .as_ref()
            .map(|p| crate::config::expand_tilde(p))
    } else {
        None
    };

    let params = RdpConnectParams {
        host: srv.ssh.host.clone(),
        port: srv.rdp_port,
        username: srv.effective_rdp_username().to_string(),
        password,
        domain: srv.rdp_domain.clone(),
        width: ticket.width,
        height: ticket.height,
        connect_timeout: Duration::from_secs(srv.ssh.connect_timeout_secs.clamp(5, 60)),
        expected_tls_fingerprint: srv.rdp_tls_fingerprint.clone(),
        shared_dir,
    };

    // Connect either directly over TCP or piped through a verified SSH `direct-tcpip` tunnel!
    // Race against `session_cancel` so closing/locking/shutting down immediately aborts slow dials.
    let mut ssh_tunnel_guard = None;
    let established = if ticket.transport_mode == "ssh_tunnel" {
        let rdp_target_host = srv
            .rdp_target_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1");
        let target_policy = cfg.effective_ssh_host_key_policy(&srv.ssh);
        let jump_policy = srv
            .ssh
            .jump_host
            .as_ref()
            .map(|j| cfg.effective_jump_host_key_policy(j));
        let handle = tokio::select! {
            _ = session_cancel.cancelled() => return,
            res = connect_ssh_tunnel_handle(
                &srv.ssh,
                target_policy,
                jump_policy,
                &state.verifier,
                &state.secrets,
            ) => match res {
                Ok(h) => h,
                Err(e) => {
                    send_ws_error(&ws_tx, &format!("SSH 隧道连接失败：{e}")).await;
                    return;
                }
            }
        };
        let rdp_port = srv.rdp_port;
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let established_res = tokio::select! {
            _ = session_cancel.cancelled() => {
                handle.close().await;
                return;
            }
            res = connect_rdp_with_opener(
                || async {
                    let ch = handle
                        .open_direct_tcpip(rdp_target_host, rdp_port)
                        .await
                        .map_err(|e| {
                            crate::error::MavltBackupError::Rdp(format!(
                                "SSH 转发到远端 RDP 端口失败：{e}"
                            ))
                        })?;
                    Ok((Box::new(ch.into_stream()) as BoxedRdpTransport, client_addr))
                },
                &params,
                true,
            ) => res
        };
        ssh_tunnel_guard = Some(handle);
        match established_res {
            Ok(est) => est,
            Err(e) => {
                if let Some(h) = ssh_tunnel_guard.take() {
                    h.close().await;
                }
                send_ws_error(&ws_tx, &e.to_string()).await;
                return;
            }
        }
    } else {
        tokio::select! {
            _ = session_cancel.cancelled() => return,
            res = connect_rdp_direct(&params, true) => match res {
                Ok(est) => est,
                Err(e) => {
                    send_ws_error(&ws_tx, &e.to_string()).await;
                    return;
                }
            }
        }
    };

    run_ws_rdp_session(
        ws_tx,
        ws_rx,
        established,
        &ticket.transport_mode,
        &srv.id,
        session_cancel,
    )
    .await;

    if let Some(h) = ssh_tunnel_guard {
        h.close().await;
    }
}

/// Opens a session-bound encrypted SSH-to-RDP local loopback tunnel (`127.0.0.1:<ephemeral>`).
pub async fn server_rdp_open(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RdpTunnel, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !srv.uses_ssh() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "当前主机为原生 RDP 直连模式，无需开启 SSH 隧道，请直接使用「网页远程操作」或下载直连 .rdp 文件",
        );
    }

    let rdp_target_host = srv
        .rdp_target_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1");
    let target_policy = cfg.effective_ssh_host_key_policy(&srv.ssh);
    let jump_policy = srv
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));

    let effective_rdp_user = match srv
        .rdp_domain
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
    {
        Some(dom) => format!("{dom}\\{}", srv.effective_rdp_username()),
        None => srv.effective_rdp_username().to_string(),
    };
    match state
        .rdp_tunnels
        .open_tunnel_with_options(
            &sess.session_id,
            &srv.id,
            &srv.ssh,
            rdp_target_host,
            srv.rdp_port,
            Some(&effective_rdp_user),
            target_policy,
            jump_policy,
            &state.verifier,
            &state.secrets,
            sess.cancel_token.child_token(),
        )
        .await
    {
        Ok(info) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "rdp_tunnel.open",
                &srv.id,
                "success",
                Some(&format!(
                    "local={} remote={}",
                    info.local_bind, info.remote_target
                )),
            );
            let rdp_file = build_rdp_connection_file(info.local_port, &info.username);
            Json(serde_json::json!({
                "ok": true,
                "tunnel": info,
                "rdp_file_content": rdp_file,
                "rdp_file_name": format!("{}-rdp.rdp", srv.id),
            }))
            .into_response()
        }
        Err(e) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "rdp_tunnel.open",
                &srv.id,
                "failed",
                Some(&e.to_string()),
            );
            map_sftp_err(e)
        }
    }
}

/// Closes the active session-bound SSH-RDP loopback tunnel for `id`.
pub async fn server_rdp_close(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let closed = state.rdp_tunnels.close_tunnel(&sess.session_id, &id).await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "rdp_tunnel.close",
        &id,
        "success",
        Some(if closed { "closed" } else { "not_active" }),
    );
    Json(serde_json::json!({ "ok": true, "closed": closed })).into_response()
}

/// Downloads a ready-to-launch password-free `.rdp` file pointing at the active local loopback tunnel.
pub async fn server_rdp_file(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let Some(info) = state.rdp_tunnels.status(&sess.session_id, &id).await else {
        return err_resp(
            StatusCode::NOT_FOUND,
            "当前服务器尚未开启安全远程桌面隧道，请先点击「开启安全 RDP 隧道」",
        );
    };
    let content = build_rdp_connection_file(info.local_port, &info.username);
    rdp_download_response(&id, content)
}

/// Downloads a password-free `.rdp` file pointing directly at `host:rdp_port` for native clients
/// (macOS Microsoft Windows App / Windows mstsc).
pub async fn server_rdp_direct_file(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RdpTunnel, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !srv.uses_direct_rdp() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "当前主机未开启原生 RDP 直连，请先开启 SSH-RDP 隧道后下载隧道版 .rdp 文件",
        );
    }
    let content = build_direct_rdp_file(
        &srv.ssh.host,
        srv.rdp_port,
        srv.effective_rdp_username(),
        srv.rdp_domain.as_deref(),
        srv.rdp_shared_dir.as_deref(),
    );
    rdp_download_response(&srv.id, content)
}

fn rdp_download_response(id: &str, content: String) -> Response {
    let safe_id: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let disposition = format!(r#"attachment; filename="{safe_id}-rdp.rdp""#);
    let mut resp = Response::new(Body::from(content));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-rdp; charset=utf-8"),
    );
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    resp
}
