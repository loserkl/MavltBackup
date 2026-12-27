use crate::error::{MavltBackupError, Result};
use crate::platform::{AutostartStatus, ServiceStatus};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const LABEL: &str = "io.mavltbackup.daemon";

fn plist_path(system_wide: bool) -> Result<PathBuf> {
    if system_wide {
        Ok(PathBuf::from(format!(
            "/Library/LaunchDaemons/{LABEL}.plist"
        )))
    } else {
        let home = dirs::home_dir()
            .ok_or_else(|| MavltBackupError::Platform("cannot determine home directory".into()))?;
        Ok(home.join(format!("Library/LaunchAgents/{LABEL}.plist")))
    }
}

fn current_uid() -> Result<String> {
    let out = Command::new("id").arg("-u").output()?;
    if !out.status.success() {
        return Err(MavltBackupError::Platform("failed to determine uid".into()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn launchd_domain(system_wide: bool) -> Result<String> {
    if system_wide {
        Ok("system".to_string())
    } else {
        Ok(format!("gui/{}", current_uid()?))
    }
}

pub fn render_plist(exe: &Path, config_path: &Path, log_dir: &Path) -> String {
    let is_app_bundle = exe.to_string_lossy().contains(".app/Contents/MacOS/");
    let process_type = if is_app_bundle {
        "Interactive"
    } else {
        "Background"
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>--config</string>
        <string>{cfg}</string>
        <string>daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>StandardOutPath</key>
    <string>{stdout}</string>
    <key>StandardErrorPath</key>
    <string>{stderr}</string>
    <key>ProcessType</key>
    <string>{process_type}</string>
</dict>
</plist>
"#,
        exe = xml_escape(&exe.display().to_string()),
        cfg = xml_escape(&config_path.display().to_string()),
        stdout = xml_escape(&log_dir.join("launchd.stdout.log").display().to_string()),
        stderr = xml_escape(&log_dir.join("launchd.stderr.log").display().to_string()),
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn install(exe: &Path, config_path: &Path, system_wide: bool) -> Result<String> {
    let plist = plist_path(system_wide)?;
    if let Some(parent) = plist.parent() {
        fs::create_dir_all(parent)?;
    }
    let log_dir = crate::platform::default_data_dir().join("logs");
    crate::platform::create_private_dir_all(&log_dir)?;

    let content = render_plist(exe, config_path, &log_dir);
    crate::platform::write_private_atomic(&plist, content.as_bytes())?;

    let domain = launchd_domain(system_wide)?;
    let target = format!("{domain}/{LABEL}");

    // Ignore error if not previously loaded
    let _ = Command::new("launchctl")
        .args(["bootout", &target])
        .output();

    let out = Command::new("launchctl")
        .args(["bootstrap", &domain, &plist.display().to_string()])
        .output()?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(MavltBackupError::Platform(format!(
            "launchctl bootstrap failed: {stderr}"
        )));
    }

    let _ = Command::new("launchctl")
        .args(["kickstart", "-k", &target])
        .output();

    Ok(format!(
        "Installed and started macOS launchd service at {}",
        plist.display()
    ))
}

pub fn uninstall(system_wide: bool) -> Result<String> {
    let plist = plist_path(system_wide)?;
    let domain = launchd_domain(system_wide)?;
    let target = format!("{domain}/{LABEL}");

    let _ = Command::new("launchctl")
        .args(["bootout", &target])
        .output();

    if plist.exists() {
        fs::remove_file(&plist)?;
    }
    Ok(format!(
        "Uninstalled macOS launchd service ({})",
        plist.display()
    ))
}

pub fn status(system_wide: bool) -> Result<ServiceStatus> {
    let plist = plist_path(system_wide)?;
    let installed = plist.exists();
    let domain = launchd_domain(system_wide)?;
    let target = format!("{domain}/{LABEL}");

    let out = Command::new("launchctl")
        .args(["print", &target])
        .output()?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let running = out.status.success() && stdout.contains("state = running");
    let detail = if running {
        "launchd service is active and running".into()
    } else if installed {
        "plist installed, service not currently running".into()
    } else {
        "service is not installed".into()
    };

    Ok(ServiceStatus {
        platform: "macos (launchd)",
        installed,
        running,
        unit_path: plist.display().to_string(),
        detail,
    })
}

pub(crate) fn is_label_disabled_in_launchd(stdout: &str, label: &str) -> bool {
    let needle = format!("\"{label}\"");
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(&needle) {
            if let Some((_, rhs)) = trimmed.split_once("=>") {
                let v = rhs.trim().trim_end_matches(';');
                return v.eq_ignore_ascii_case("disabled") || v.eq_ignore_ascii_case("true");
            }
        }
    }
    false
}

fn query_launchd_disabled(domain: &str) -> bool {
    let Ok(out) = Command::new("launchctl")
        .args(["print-disabled", domain])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    is_label_disabled_in_launchd(&stdout, LABEL)
}

pub fn autostart_status() -> AutostartStatus {
    let user_plist = match plist_path(false) {
        Ok(p) => p,
        Err(e) => {
            return AutostartStatus {
                supported: false,
                enabled: false,
                platform: "macos (launchd)",
                mechanism: "macOS LaunchAgent",
                unit_path: String::new(),
                detail: format!("无法定位 LaunchAgents 目录：{e}"),
            };
        }
    };
    let sys_plist = PathBuf::from(format!("/Library/LaunchDaemons/{LABEL}.plist"));
    let user_exists = user_plist.exists();
    let sys_exists = sys_plist.exists();

    let user_disabled = if user_exists {
        launchd_domain(false)
            .map(|d| query_launchd_disabled(&d))
            .unwrap_or(false)
    } else {
        true
    };
    if user_exists && !user_disabled {
        return AutostartStatus {
            supported: true,
            enabled: true,
            platform: "macos (launchd)",
            mechanism: "macOS LaunchAgent",
            unit_path: user_plist.display().to_string(),
            detail: "已开启登录开机自启（macOS LaunchAgent）".into(),
        };
    }

    if sys_exists {
        let disabled = query_launchd_disabled("system");
        if !disabled || !user_exists {
            return AutostartStatus {
                supported: true,
                enabled: !disabled,
                platform: "macos (launchd)",
                mechanism: "macOS LaunchDaemon (系统级)",
                unit_path: sys_plist.display().to_string(),
                detail: if disabled {
                    "系统级 LaunchDaemon 已被禁用".into()
                } else {
                    "已通过系统级 LaunchDaemon 开启开机自启".into()
                },
            };
        }
    }

    if user_exists {
        return AutostartStatus {
            supported: true,
            enabled: false,
            platform: "macos (launchd)",
            mechanism: "macOS LaunchAgent",
            unit_path: user_plist.display().to_string(),
            detail: "LaunchAgent 配置文件存在，但已被系统 launchd 禁用".into(),
        };
    }

    AutostartStatus {
        supported: true,
        enabled: false,
        platform: "macos (launchd)",
        mechanism: "macOS LaunchAgent",
        unit_path: user_plist.display().to_string(),
        detail: "未开启开机自启（重启电脑后需手动启动）".into(),
    }
}

/// Writes/removes the user LaunchAgent and toggles its launchd enabled state WITHOUT
/// calling `bootstrap`/`kickstart`/`bootout`, so the currently running daemon is never
/// duplicated or killed mid-request.
pub fn set_autostart(enabled: bool, exe: &Path, config_path: &Path) -> Result<AutostartStatus> {
    let plist = plist_path(false)?;
    let domain = launchd_domain(false)?;
    let target = format!("{domain}/{LABEL}");

    if enabled {
        if let Some(parent) = plist.parent() {
            fs::create_dir_all(parent)?;
        }
        let log_dir = crate::platform::default_data_dir().join("logs");
        crate::platform::create_private_dir_all(&log_dir)?;

        let content = render_plist(exe, config_path, &log_dir);
        crate::platform::write_private_atomic(&plist, content.as_bytes())?;

        // Clear any prior launchd disabled override without spawning a duplicate daemon now.
        let _ = Command::new("launchctl").args(["enable", &target]).output();
    } else {
        if plist.exists() {
            fs::remove_file(&plist)?;
        }
        let _ = Command::new("launchctl")
            .args(["disable", &target])
            .output();

        let sys_plist = PathBuf::from(format!("/Library/LaunchDaemons/{LABEL}.plist"));
        if sys_plist.exists() && !query_launchd_disabled("system") {
            return Err(MavltBackupError::Platform(
                "已移除当前用户的 LaunchAgent，但检测到系统级 /Library/LaunchDaemons 配置，请使用管理员权限执行 `sudo mavltbackup service uninstall --system` 关闭。".into(),
            ));
        }
    }

    Ok(autostart_status())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_launchd_disabled_entries_across_macos_versions() {
        let modern = r#"
            disabled services = {
                "com.example.foo" => enabled
                "io.mavltbackup.daemon" => disabled
            }
        "#;
        assert!(is_label_disabled_in_launchd(modern, LABEL));
        assert!(!is_label_disabled_in_launchd(modern, "com.example.foo"));

        let enabled_out = r#"
            disabled services = {
                "io.mavltbackup.daemon" => enabled
            }
        "#;
        assert!(!is_label_disabled_in_launchd(enabled_out, LABEL));

        let legacy = r#"
            disabled services = {
                "io.mavltbackup.daemon" => true
            }
        "#;
        assert!(is_label_disabled_in_launchd(legacy, LABEL));
    }

    #[test]
    fn renders_valid_run_at_load_plist() {
        let xml = render_plist(
            Path::new("/usr/local/bin/mavltbackup"),
            Path::new("/Users/test/Library/Application Support/mavltbackup/config.toml"),
            Path::new("/Users/test/Library/Application Support/mavltbackup/logs"),
        );
        assert!(xml.contains("<key>RunAtLoad</key>"));
        assert!(xml.contains("<true/>"));
        assert!(xml.contains("<string>io.mavltbackup.daemon</string>"));
        assert!(xml.contains("/usr/local/bin/mavltbackup"));
        assert!(xml.contains("<string>Background</string>"));

        let app_xml = render_plist(
            Path::new("/Applications/MavltBackup.app/Contents/MacOS/MavltBackup"),
            Path::new("/Users/test/Library/Application Support/mavltbackup/config.toml"),
            Path::new("/Users/test/Library/Application Support/mavltbackup/logs"),
        );
        assert!(app_xml.contains("<string>Interactive</string>"));
    }
}
