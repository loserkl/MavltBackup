use crate::error::{MavltBackupError, Result};
use crate::platform::{AutostartStatus, ServiceStatus};
use std::ffi::OsString;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
    ServiceStatus as WinServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "MavltBackup";
const TASK_NAME: &str = "MavltBackupDaemon";

/// Registers MavltBackup natively on Windows:
/// - `system_wide = true`: registers a native Windows Service via `sc.exe` (requires Administrator)
/// - `system_wide = false`: registers a native per-user Scheduled Task via `schtasks.exe` (no admin needed)
pub fn install(exe: &Path, config_path: &Path, system_wide: bool) -> Result<String> {
    if system_wide {
        let bin_path = format!(
            "\"{}\" --config \"{}\" service run-win-service",
            exe.display(),
            config_path.display()
        );
        let _ = Command::new("sc.exe").args(["stop", SERVICE_NAME]).output();
        let _ = Command::new("sc.exe")
            .args(["delete", SERVICE_NAME])
            .output();

        let out = Command::new("sc.exe")
            .args([
                "create",
                SERVICE_NAME,
                &format!("binPath= {bin_path}"),
                "start= auto",
                "DisplayName= MavltBackup Backup Fetcher",
            ])
            .output()?;
        if !out.status.success() {
            return Err(MavltBackupError::Platform(format!(
                "sc.exe create failed (run as Administrator or omit --system): {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }

        let _ = Command::new("sc.exe")
            .args([
                "failure",
                SERVICE_NAME,
                "reset= 86400",
                "actions= restart/10000/restart/30000/restart/60000",
            ])
            .output();

        let _ = Command::new("sc.exe")
            .args(["start", SERVICE_NAME])
            .output();

        Ok(format!(
            "Installed and started native Windows Service '{SERVICE_NAME}'"
        ))
    } else {
        let tr = format!(
            "\"{}\" --config \"{}\" daemon",
            exe.display(),
            config_path.display()
        );
        let out = Command::new("schtasks.exe")
            .args([
                "/Create", "/F", "/TN", TASK_NAME, "/SC", "ONLOGON", "/TR", &tr, "/RL", "LIMITED",
            ])
            .output()?;
        if !out.status.success() {
            return Err(MavltBackupError::Platform(format!(
                "schtasks /Create failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        let _ = Command::new("schtasks.exe")
            .args(["/Run", "/TN", TASK_NAME])
            .output();
        Ok(format!(
            "Installed and started Windows Task Scheduler job '{TASK_NAME}'"
        ))
    }
}

pub fn uninstall(system_wide: bool) -> Result<String> {
    if system_wide {
        let _ = Command::new("sc.exe").args(["stop", SERVICE_NAME]).output();
        let out = Command::new("sc.exe")
            .args(["delete", SERVICE_NAME])
            .output()?;
        if !out.status.success() {
            return Err(MavltBackupError::Platform(format!(
                "sc.exe delete failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        Ok(format!("Uninstalled Windows Service '{SERVICE_NAME}'"))
    } else {
        let _ = Command::new("schtasks.exe")
            .args(["/End", "/TN", TASK_NAME])
            .output();
        let out = Command::new("schtasks.exe")
            .args(["/Delete", "/F", "/TN", TASK_NAME])
            .output()?;
        if !out.status.success() {
            return Err(MavltBackupError::Platform(format!(
                "schtasks /Delete failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        Ok(format!("Uninstalled Windows Scheduled Task '{TASK_NAME}'"))
    }
}

pub fn status(system_wide: bool) -> Result<ServiceStatus> {
    if system_wide {
        let out = Command::new("sc.exe")
            .args(["query", SERVICE_NAME])
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let installed = out.status.success();
        let running = installed && stdout.contains("RUNNING");
        Ok(ServiceStatus {
            platform: "windows (service)",
            installed,
            running,
            unit_path: format!("Windows Service: {SERVICE_NAME}"),
            detail: if running {
                "Windows Service is RUNNING".into()
            } else if installed {
                "Windows Service is installed but stopped".into()
            } else {
                "Windows Service is not installed".into()
            },
        })
    } else {
        let out = Command::new("schtasks.exe")
            .args(["/Query", "/TN", TASK_NAME, "/FO", "LIST"])
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let installed = out.status.success();
        let running = installed && stdout.contains("Running");
        Ok(ServiceStatus {
            platform: "windows (task scheduler)",
            installed,
            running,
            unit_path: format!("Task Scheduler: \\{TASK_NAME}"),
            detail: if running {
                "Scheduled Task is Running".into()
            } else if installed {
                "Scheduled Task is installed (Ready)".into()
            } else {
                "Scheduled Task is not installed".into()
            },
        })
    }
}

pub fn autostart_status() -> AutostartStatus {
    if let Ok(out) = Command::new("schtasks.exe")
        .args(["/Query", "/TN", TASK_NAME, "/FO", "LIST"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let disabled = text.lines().any(|l| {
                let lower = l.to_ascii_lowercase();
                (lower.contains("status:") || l.contains("状态"))
                    && (lower.contains("disabled") || l.contains("已禁用"))
            });
            if !disabled {
                return AutostartStatus {
                    supported: true,
                    enabled: true,
                    platform: "windows",
                    mechanism: "Windows 计划任务",
                    unit_path: format!("Task Scheduler: \\{TASK_NAME}"),
                    detail: "已开启登录开机自启（Windows 计划任务）".into(),
                };
            }
        }
    }
    if let Ok(out) = Command::new("sc.exe").args(["qc", SERVICE_NAME]).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_uppercase();
            let auto_start = text.contains("AUTO_START");
            if auto_start {
                return AutostartStatus {
                    supported: true,
                    enabled: true,
                    platform: "windows",
                    mechanism: "Windows 服务 (系统级)",
                    unit_path: format!("Windows Service: {SERVICE_NAME}"),
                    detail: "已通过系统级 Windows 服务开启开机自启".into(),
                };
            }
        }
    }
    AutostartStatus {
        supported: true,
        enabled: false,
        platform: "windows",
        mechanism: "Windows 计划任务",
        unit_path: format!("Task Scheduler: \\{TASK_NAME}"),
        detail: "未开启开机自启（重启电脑后需手动启动）".into(),
    }
}

pub fn set_autostart(enabled: bool, exe: &Path, config_path: &Path) -> Result<AutostartStatus> {
    if enabled {
        let tr = format!(
            "\"{}\" --config \"{}\" daemon",
            exe.display(),
            config_path.display()
        );
        let out = Command::new("schtasks.exe")
            .args([
                "/Create", "/F", "/TN", TASK_NAME, "/SC", "ONLOGON", "/TR", &tr, "/RL", "LIMITED",
            ])
            .output()?;
        if !out.status.success() {
            return Err(MavltBackupError::Platform(format!(
                "schtasks /Create failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
    } else {
        let _ = Command::new("schtasks.exe")
            .args(["/Delete", "/F", "/TN", TASK_NAME])
            .output();
        let st = autostart_status();
        if st.enabled {
            return Err(MavltBackupError::Platform(
                "已移除当前用户计划任务，但检测到系统级 Windows 服务仍开启自启，请以管理员身份运行 `mavltbackup service uninstall --system` 关闭。".into(),
            ));
        }
        return Ok(st);
    }
    Ok(autostart_status())
}

pub type DaemonRunnerFn =
    fn(
        std::path::PathBuf,
        tokio_util::sync::CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>;

static WIN_SERVICE_CONFIG_PATH: std::sync::OnceLock<std::path::PathBuf> =
    std::sync::OnceLock::new();
static WIN_SERVICE_RUNNER: std::sync::OnceLock<DaemonRunnerFn> = std::sync::OnceLock::new();

define_windows_service!(ffi_service_main, windows_service_main);

pub fn run_as_windows_service(
    config_path: std::path::PathBuf,
    runner: DaemonRunnerFn,
) -> Result<()> {
    let _ = WIN_SERVICE_CONFIG_PATH.set(config_path);
    let _ = WIN_SERVICE_RUNNER.set(runner);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| {
        MavltBackupError::Platform(format!("failed to start Windows Service dispatcher: {e}"))
    })
}

fn windows_service_main(_arguments: Vec<OsString>) {
    let shutdown = tokio_util::sync::CancellationToken::new();
    let shutdown_handler = shutdown.clone();

    let status_handle =
        match service_control_handler::register(SERVICE_NAME, move |control_event| {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    shutdown_handler.cancel();
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        }) {
            Ok(h) => h,
            Err(_) => return,
        };

    let _ = status_handle.set_service_status(WinServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    let cfg_path = WIN_SERVICE_CONFIG_PATH
        .get()
        .cloned()
        .unwrap_or_else(crate::platform::default_config_path);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build();

    let exit_code = match (rt, WIN_SERVICE_RUNNER.get().copied()) {
        (Ok(runtime), Some(runner)) => match runtime.block_on(runner(cfg_path, shutdown)) {
            Ok(()) => 0,
            Err(_) => 1,
        },
        _ => 1,
    };

    let _ = status_handle.set_service_status(WinServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}
