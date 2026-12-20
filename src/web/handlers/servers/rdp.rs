//! Windows-specific server endpoints: drive enumeration, session-bound SSH-RDP loopback tunnel,
//! `.rdp` file generation, and tailored Windows OpenSSH setup script generation.

use super::*;
use crate::ssh::rdp_tunnel::build_rdp_connection_file;
use crate::ssh::sftp_ops::{
    list_windows_drives, probe_windows_drive_entries_sftp, WindowsDriveInfo,
};
use crate::ssh::win_setup_script::{generate_windows_setup_script, WindowsSetupScriptOptions};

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

            if !allowed_paths.is_empty() {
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

/// Returns active session-bound SSH-RDP loopback tunnel info (if open) for `id`.
pub async fn server_rdp_status(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::SftpRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let active = state.rdp_tunnels.status(&sess.session_id, &srv.id).await;
    Json(serde_json::json!({
        "server_id": srv.id,
        "os": srv.os,
        "allow_rdp": srv.capabilities.allow_rdp,
        "rdp_port": srv.rdp_port,
        "rdp_target_host": srv.rdp_target_host.as_deref().unwrap_or("127.0.0.1"),
        "active": active.is_some(),
        "tunnel": active,
    }))
    .into_response()
}

/// Opens a session-bound encrypted SSH-to-RDP local loopback tunnel (`127.0.0.1:<ephemeral>`).
pub async fn server_rdp_open(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RdpTunnel, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    if cfg.security.step_up_on_remote_exec {
        let srv_hash = server_config_hash(&srv);
        let rdp_host = srv
            .rdp_target_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1");
        let port_str = srv.rdp_port.to_string();
        let change_digest = state.security.compute_protected_digest(
            &sess.session_id,
            "ops.rdp_tunnel",
            &srv.id,
            &[&srv_hash, rdp_host, &port_str],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "ops.rdp_tunnel",
            &srv.id,
            Some(&change_digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "ops.rdp_tunnel",
                &srv.id,
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "ops.rdp_tunnel",
                &srv.id,
                Some(&change_digest),
                msg,
            );
        }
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

    match state
        .rdp_tunnels
        .open_tunnel(
            &sess.session_id,
            &srv.id,
            &srv.ssh,
            rdp_target_host,
            srv.rdp_port,
            target_policy,
            jump_policy,
            &state.verifier,
            &state.secrets,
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
