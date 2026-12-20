use crate::security::authz::normalize_ssh_key_path;
use crate::web::security::err_resp;
use crate::web::WebState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

/// Lists detected SSH private key files in ~/.ssh (metadata, path & local authorization scope only — never key content).
pub async fn list_local_ssh_keys(State(state): State<WebState>) -> Response {
    let bindings = state.db.list_ssh_key_bindings().unwrap_or_default();
    let mut keys = Vec::new();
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
    keys.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Json(serde_json::json!({ "keys": keys })).into_response()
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
