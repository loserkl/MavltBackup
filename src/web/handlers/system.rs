use crate::security::authz::normalize_ssh_key_path;
use crate::web::security::{
    err_resp, step_up_required_with_digest_resp, AuthenticatedSession,
};
use crate::web::WebState;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::net::SocketAddr;

/// Lists detected SSH private key files in ~/.ssh (metadata, path & local authorization scope only — never key content).
pub async fn list_local_ssh_keys(State(state): State<WebState>) -> Response {
    let bindings = state.db.list_ssh_key_bindings().unwrap_or_default();
    let mut keys = Vec::new();
    let mut seen_norms = std::collections::HashSet::new();
    if let Some(home) = dirs::home_dir() {
        let ssh_dir = home.join(".ssh");
        if let Ok(entries) = std::fs::read_dir(&ssh_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.ends_with(".pub")
                    || name.starts_with("known_hosts")
                    || matches!(name, "config" | "authorized_keys" | "environment")
                {
                    continue;
                }
                if let Ok(mut f) = std::fs::File::open(&path) {
                    use std::io::Read;
                    let mut buf = [0u8; 128];
                    if let Ok(n) = f.read(&mut buf) {
                        let head = String::from_utf8_lossy(&buf[..n]);
                        if head.contains("PRIVATE KEY") {
                            let full_str = path.display().to_string();
                            let norm = normalize_ssh_key_path(&full_str);
                            seen_norms.insert(norm.clone());
                            let binding = bindings.iter().find(|b| b.key_path_norm == norm);
                            keys.push(serde_json::json!({
                                "name": name,
                                "path": full_str,
                                "display_path": format!("~/.ssh/{name}"),
                                "bound": binding.is_some(),
                                "purpose": binding.map(|b| b.purpose.as_str()),
                                "allowed_hosts": binding.map(|b| &b.allowed_hosts).cloned().unwrap_or_default(),
                            }));
                        }
                    }
                }
            }
        }
    }
    // Also surface already-bound custom-path private keys outside ~/.ssh so admins can inspect/revoke them in UI
    for b in &bindings {
        if seen_norms.contains(&b.key_path_norm) {
            continue;
        }
        let name = std::path::Path::new(&b.display_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&b.display_path)
            .to_string();
        keys.push(serde_json::json!({
            "name": name,
            "path": b.key_path_norm,
            "display_path": b.display_path,
            "bound": true,
            "purpose": b.purpose,
            "allowed_hosts": b.allowed_hosts,
        }));
    }
    keys.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Json(serde_json::json!({ "keys": keys })).into_response()
}

#[derive(Deserialize)]
pub struct BindSshKeyBody {
    pub key_path: String,
    pub purpose: String,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

/// Explicitly authorizes a local SSH private key for `ops` or `backup` use directly from the local Web console.
/// Preserves B3 isolation: requires direct local access + existing private key file + content-bound step-up.
pub async fn bind_local_ssh_key(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<BindSshKeyBody>,
) -> Response {
    if !state
        .security
        .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0))
    {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "ssh_key.bind",
            "local_only",
            "denied",
            Some("rejected non-local ssh_key.bind request"),
        );
        return err_resp(
            StatusCode::FORBIDDEN,
            "私钥授权仅允许在本机回环控制台执行",
        );
    }

    let raw_path = body.key_path.trim();
    if raw_path.is_empty() || raw_path.len() > 512 || raw_path.bytes().any(|b| b == 0) {
        return err_resp(StatusCode::BAD_REQUEST, "请提供有效的本机私钥路径");
    }
    let purpose = body.purpose.trim().to_ascii_lowercase();
    if !matches!(purpose.as_str(), "ops" | "backup") {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "私钥用途仅支持 ops（运维主机）或 backup（备份任务）",
        );
    }

    let expanded = crate::config::expand_tilde_str(raw_path);
    if !expanded.is_file() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "找不到该本机私钥文件，请核对路径",
        );
    }
    let looks_like_key = std::fs::File::open(&expanded)
        .ok()
        .and_then(|mut f| {
            use std::io::Read;
            let mut buf = [0u8; 256];
            f.read(&mut buf).ok().map(|n| {
                String::from_utf8_lossy(&buf[..n]).contains("PRIVATE KEY")
            })
        })
        .unwrap_or(false);
    if !looks_like_key {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "所选文件不是有效的 SSH 私钥格式（未检测到 PRIVATE KEY 头）",
        );
    }

    let norm_path = normalize_ssh_key_path(raw_path);
    let mut norm_hosts: Vec<String> = body
        .allowed_hosts
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    norm_hosts.sort();
    norm_hosts.dedup();
    let hosts_json = serde_json::to_string(&norm_hosts).unwrap_or_else(|_| "[]".into());
    let key_name = std::path::Path::new(&norm_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ssh-key")
        .to_string();

    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "ssh_key.bind",
        &key_name,
        &[&norm_path, &purpose, &hosts_json],
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "ssh_key.bind",
        &key_name,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "ssh_key.bind",
            &key_name,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp(
            "ssh_key.bind",
            &key_name,
            Some(&change_digest),
            msg,
        );
    }

    let display_path = abbreviate_home(&norm_path);
    if let Err(e) = state
        .db
        .upsert_ssh_key_binding(&norm_path, &display_path, &purpose, &norm_hosts)
    {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("保存私钥授权失败：{e}"),
        );
    }
    state.invalidate_all_pools().await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "ssh_key.bind",
        &key_name,
        "success",
        Some(&format!("purpose={purpose} hosts={}", norm_hosts.len())),
    );
    Json(serde_json::json!({
        "ok": true,
        "display_path": display_path,
        "purpose": purpose,
        "allowed_hosts": norm_hosts,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct RevokeSshKeyBody {
    pub key_path: String,
}

/// Revokes a local SSH private key authorization from the local Web console (requires step-up).
pub async fn revoke_local_ssh_key(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<RevokeSshKeyBody>,
) -> Response {
    if !state
        .security
        .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0))
    {
        return err_resp(
            StatusCode::FORBIDDEN,
            "撤销私钥授权仅允许在本机回环控制台执行",
        );
    }
    let raw_path = body.key_path.trim();
    if raw_path.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "key_path is required");
    }
    let norm_path = normalize_ssh_key_path(raw_path);
    let key_name = std::path::Path::new(&norm_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ssh-key")
        .to_string();
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "ssh_key.revoke",
        &key_name,
        &[&norm_path],
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "ssh_key.revoke",
        &key_name,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "ssh_key.revoke",
            &key_name,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp(
            "ssh_key.revoke",
            &key_name,
            Some(&change_digest),
            msg,
        );
    }
    if let Err(e) = state.db.revoke_ssh_key_binding(&norm_path) {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("撤销私钥授权失败：{e}"),
        );
    }
    state.invalidate_all_pools().await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "ssh_key.revoke",
        &key_name,
        "success",
        None,
    );
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct PickPathBody {
    #[serde(default = "default_pick_kind")]
    kind: String,
    prompt: Option<String>,
}
fn default_pick_kind() -> String {
    "directory".into()
}

/// Opens the native OS folder/file chooser dialog (Finder / Explorer / Zenity).
pub async fn pick_local_path(Json(body): Json<PickPathBody>) -> Response {
    let is_dir = body.kind != "file";
    let prompt: String = body
        .prompt
        .unwrap_or_else(|| {
            if is_dir {
                "选择备份保存文件夹".into()
            } else {
                "选择 SSH 私钥文件".into()
            }
        })
        .chars()
        .filter(|c| !matches!(c, '"' | '\'' | '\\' | '\n' | '\r' | '$' | '`'))
        .take(60)
        .collect();

    let res = tokio::task::spawn_blocking(move || pick_native_path(is_dir, &prompt)).await;
    match res {
        Ok(Ok(Some(raw))) => {
            let trimmed = raw.trim().trim_end_matches('/').to_string();
            let display = abbreviate_home(&trimmed);
            Json(serde_json::json!({ "cancelled": false, "path": display, "full_path": trimmed }))
                .into_response()
        }
        Ok(Ok(None)) => Json(serde_json::json!({ "cancelled": true, "path": null })).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

fn abbreviate_home(p: &str) -> String {
    if let Some(home) = dirs::home_dir() {
        let hs = home.display().to_string();
        if let Some(rest) = p.strip_prefix(&hs) {
            if rest.is_empty() {
                return "~".into();
            }
            if rest.starts_with('/') || rest.starts_with('\\') {
                return format!("~{rest}");
            }
        }
    }
    p.to_string()
}

fn pick_native_path(is_dir: bool, prompt: &str) -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let script = if is_dir {
            format!(r#"POSIX path of (choose folder with prompt "{prompt}")"#)
        } else {
            format!(r#"POSIX path of (choose file with prompt "{prompt}" with invisibles)"#)
        };
        let out = std::process::Command::new("osascript")
            .arg("-e")
            .arg(&script)
            .output()
            .map_err(|e| format!("无法唤起系统文件选择器: {e}"))?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok((!s.is_empty()).then_some(s));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("-128") || stderr.to_lowercase().contains("cancel") {
            return Ok(None);
        }
        Err(stderr.trim().to_string())
    }
    #[cfg(target_os = "windows")]
    {
        let ps = if is_dir {
            format!(
                "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = '{prompt}'; if($d.ShowDialog() -eq 'OK'){{ Write-Output $d.SelectedPath }}"
            )
        } else {
            format!(
                "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = '{prompt}'; if($d.ShowDialog() -eq 'OK'){{ Write-Output $d.FileName }}"
            )
        };
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .output()
            .map_err(|e| format!("无法唤起系统文件选择器: {e}"))?;
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((!s.is_empty()).then_some(s))
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let mut cmd = std::process::Command::new("zenity");
        cmd.arg("--file-selection").arg(format!("--title={prompt}"));
        if is_dir {
            cmd.arg("--directory");
        }
        let out = cmd
            .output()
            .map_err(|e| format!("当前系统未安装 zenity 文件选择器: {e}"))?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok((!s.is_empty()).then_some(s));
        }
        Ok(None)
    }
}
