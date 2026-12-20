use crate::error::{MavltBackupError, Result};
use crate::platform::{AutostartStatus, ServiceStatus};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const UNIT_NAME: &str = "mavltbackup.service";

fn unit_path(system_wide: bool) -> Result<PathBuf> {
    if system_wide {
        Ok(PathBuf::from(format!("/etc/systemd/system/{UNIT_NAME}")))
    } else {
        let base = dirs::config_dir()
            .ok_or_else(|| MavltBackupError::Platform("cannot determine XDG_CONFIG_HOME".into()))?;
        Ok(base.join("systemd/user").join(UNIT_NAME))
    }
}

pub fn render_unit(exe: &Path, config_path: &Path) -> String {
    format!(
        r#"[Unit]
Description=MavltBackup Scheduled Backup Fetcher Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart="{exe}" --config "{cfg}" daemon
Restart=on-failure
RestartSec=10
TimeoutStopSec=30
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=default.target
"#,
        exe = exe.display(),
        cfg = config_path.display(),
    )
}

fn systemctl_args(system_wide: bool, args: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    if !system_wide {
        out.push("--user".to_string());
    }
    out.extend(args.iter().map(|s| s.to_string()));
    out
}

pub fn install(exe: &Path, config_path: &Path, system_wide: bool) -> Result<String> {
    let unit = unit_path(system_wide)?;
    if let Some(parent) = unit.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&unit, render_unit(exe, config_path))?;

    for step in [vec!["daemon-reload"], vec!["enable", "--now", UNIT_NAME]] {
        let args = systemctl_args(system_wide, &step);
        let out = Command::new("systemctl").args(&args).output()?;
        if !out.status.success() {
            return Err(MavltBackupError::Platform(format!(
                "systemctl {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr)
            )));
        }
    }

    Ok(format!(
        "Installed and enabled Linux systemd service at {}",
        unit.display()
    ))
}

pub fn uninstall(system_wide: bool) -> Result<String> {
    let unit = unit_path(system_wide)?;
    let _ = Command::new("systemctl")
        .args(systemctl_args(
            system_wide,
            &["disable", "--now", UNIT_NAME],
        ))
        .output();
    if unit.exists() {
        fs::remove_file(&unit)?;
    }
    let _ = Command::new("systemctl")
        .args(systemctl_args(system_wide, &["daemon-reload"]))
        .output();
    Ok(format!(
        "Uninstalled Linux systemd service ({})",
        unit.display()
    ))
}

pub fn status(system_wide: bool) -> Result<ServiceStatus> {
    let unit = unit_path(system_wide)?;
    let installed = unit.exists();
    let out = Command::new("systemctl")
        .args(systemctl_args(system_wide, &["is-active", UNIT_NAME]))
        .output()?;
    let active_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let running = out.status.success() && active_str == "active";

    Ok(ServiceStatus {
        platform: "linux (systemd)",
        installed,
        running,
        unit_path: unit.display().to_string(),
        detail: if running {
            "systemd service is active".into()
        } else if installed {
            format!("unit installed (state: {active_str})")
        } else {
            "service is not installed".into()
        },
    })
}

pub fn autostart_status() -> AutostartStatus {
    let user_unit = match unit_path(false) {
        Ok(p) => p,
        Err(e) => {
            return AutostartStatus {
                supported: false,
                enabled: false,
                platform: "linux (systemd)",
                mechanism: "Linux systemd (user)",
                unit_path: String::new(),
                detail: format!("无法定位 systemd 用户配置目录：{e}"),
            };
        }
    };
    let sys_unit = PathBuf::from(format!("/etc/systemd/system/{UNIT_NAME}"));
    let user_enabled = user_unit.exists()
        && Command::new("systemctl")
            .args(["--user", "is-enabled", UNIT_NAME])
            .output()
            .map_or(true, |o| {
                o.status.success()
                    && String::from_utf8_lossy(&o.stdout)
                        .trim()
                        .starts_with("enabled")
            });
    if user_enabled {
        return AutostartStatus {
            supported: true,
            enabled: true,
            platform: "linux (systemd)",
            mechanism: "Linux systemd (user)",
            unit_path: user_unit.display().to_string(),
            detail: "已开启开机自启（systemd --user）".into(),
        };
    }
    if sys_unit.exists() {
        let enabled = Command::new("systemctl")
            .args(["is-enabled", UNIT_NAME])
            .output()
            .map_or(true, |o| {
                o.status.success()
                    && String::from_utf8_lossy(&o.stdout)
                        .trim()
                        .starts_with("enabled")
            });
        if enabled || !user_unit.exists() {
            return AutostartStatus {
                supported: true,
                enabled,
                platform: "linux (systemd)",
                mechanism: "Linux systemd (系统级)",
                unit_path: sys_unit.display().to_string(),
                detail: if enabled {
                    "已通过系统级 systemd 服务开启开机自启".into()
                } else {
                    "系统级 systemd 服务未启用自启".into()
                },
            };
        }
    }
    if user_unit.exists() {
        return AutostartStatus {
            supported: true,
            enabled: false,
            platform: "linux (systemd)",
            mechanism: "Linux systemd (user)",
            unit_path: user_unit.display().to_string(),
            detail: "已安装 systemd 单元，但当前未启用自启".into(),
        };
    }
    AutostartStatus {
        supported: true,
        enabled: false,
        platform: "linux (systemd)",
        mechanism: "Linux systemd (user)",
        unit_path: user_unit.display().to_string(),
        detail: "未开启开机自启（重启后需手动启动）".into(),
    }
}

pub fn set_autostart(enabled: bool, exe: &Path, config_path: &Path) -> Result<AutostartStatus> {
    let unit = unit_path(false)?;
    if enabled {
        if let Some(parent) = unit.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&unit, render_unit(exe, config_path))?;
        for step in [vec!["daemon-reload"], vec!["enable", UNIT_NAME]] {
            let args = systemctl_args(false, &step);
            let out = Command::new("systemctl").args(&args).output()?;
            if !out.status.success() {
                return Err(MavltBackupError::Platform(format!(
                    "systemctl {} failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
        }
    } else {
        let _ = Command::new("systemctl")
            .args(systemctl_args(false, &["disable", UNIT_NAME]))
            .output();
        if unit.exists() {
            fs::remove_file(&unit)?;
        }
        let _ = Command::new("systemctl")
            .args(systemctl_args(false, &["daemon-reload"]))
            .output();
        let st = autostart_status();
        if st.enabled {
            return Err(MavltBackupError::Platform(
                "已移除当前用户的 systemd 自启，但检测到系统级 /etc/systemd/system/mavltbackup.service 仍启用，请使用 sudo mavltbackup service uninstall --system 关闭。".into(),
            ));
        }
        return Ok(st);
    }
    Ok(autostart_status())
}
