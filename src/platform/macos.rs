use crate::error::{MavltBackupError, Result};
use crate::platform::ServiceStatus;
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
    <string>Background</string>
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
