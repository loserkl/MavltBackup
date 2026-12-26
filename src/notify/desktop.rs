//! Local notifications only. Interactive permission requests must never run
//! from the scheduler, a settings refresh, or a background poll.
use crate::error::{MavltBackupError, Result};
use serde::Serialize;
use std::time::Duration;
use tokio::process::Command;

#[cfg(target_os = "macos")]
mod macos;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Receipt {
    #[cfg(target_os = "macos")]
    Authorized,
    #[cfg(not(target_os = "macos"))]
    Unknown,
    Accepted,
    #[cfg(target_os = "macos")]
    Delivered,
    #[cfg(target_os = "macos")]
    Quiet,
}

impl Receipt {
    pub(crate) fn message(self, _authorize_only: bool) -> &'static str {
        match self {
            #[cfg(target_os = "macos")]
            Self::Authorized => "已获系统通知权限。",
            #[cfg(not(target_os = "macos"))]
            Self::Unknown => "此系统无法预先检查权限，请测试系统通知。",
            Self::Accepted => "系统已接受通知请求，尚未确认显示。未见横幅时请检查通知设置和专注模式。",
            #[cfg(target_os = "macos")]
            Self::Delivered => "已在 macOS 通知中心确认这条测试通知。若没有横幅，请检查专注模式和横幅样式。",
            #[cfg(target_os = "macos")]
            Self::Quiet if _authorize_only => "已获授权。若要显示横幅，请在「系统设置 → 通知 → MavltBackup」中启用横幅或提醒。",
            #[cfg(target_os = "macos")]
            Self::Quiet => "系统已接受请求，但未开启横幅。请在「系统设置 → 通知 → MavltBackup」中选择横幅或提醒。",
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum DesktopError {
    #[error("正在等待系统通知结果，请稍后再试。")]
    Busy,
    #[error("当前服务已禁用系统通知，未发送。请检查 MAVLTBACKUP_NO_DESKTOP_NOTIFY。")]
    Disabled,
    #[cfg(target_os = "macos")]
    #[error("未获系统通知权限。请在「系统设置 → 通知 → MavltBackup」开启允许通知。")]
    Denied,
    #[cfg(target_os = "macos")]
    #[error("尚未授权。请点「测试系统通知」，在运行备份服务的 Mac 上选择「允许」。")]
    NotDetermined,
    #[error("等待系统通知超时。请确认已处理系统权限提示后重试。")]
    Timeout,
    #[error("系统通知组件不可用。请确认服务正在已登录用户的桌面会话中运行。")]
    Unavailable,
    #[error("系统未能提交通知。请检查通知权限后重试。")]
    Failed,
}

impl DesktopError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Busy => "desktop_busy",
            Self::Disabled => "desktop_disabled",
            #[cfg(target_os = "macos")]
            Self::Denied => "desktop_denied",
            #[cfg(target_os = "macos")]
            Self::NotDetermined => "desktop_permission_required",
            Self::Timeout => "desktop_timeout",
            Self::Unavailable => "desktop_unavailable",
            Self::Failed => "desktop_failed",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    #[cfg(target_os = "macos")]
    Status,
    Authorize,
    Test,
    Send,
}

type Outcome = std::result::Result<Receipt, DesktopError>;

fn disabled() -> bool {
    cfg!(test) || std::env::var_os("MAVLTBACKUP_NO_DESKTOP_NOTIFY").is_some()
}

/// A read-only check for the notification settings screen. Never prompt or post.
pub(crate) async fn permission_status() -> &'static str {
    if disabled() {
        return "disabled";
    }
    #[cfg(not(target_os = "macos"))]
    {
        "unknown"
    }
    #[cfg(target_os = "macos")]
    {
        // Repeated page visits must not start multiple simultaneous app probes.
        static PROBE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let Ok(_guard) = PROBE.try_lock() else {
            return "unknown";
        };
        match macos::send(Action::Status, "", "", "").await {
            Ok(Receipt::Authorized) => "authorized",
            Ok(Receipt::Quiet) => "quiet",
            Err(DesktopError::Denied) => "denied",
            Err(DesktopError::NotDetermined) => "not_determined",
            _ => "unavailable",
        }
    }
}

pub(crate) async fn interactive(authorize_only: bool) -> Outcome {
    static IN_PROGRESS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = IN_PROGRESS.try_lock().map_err(|_| DesktopError::Busy)?;
    if authorize_only {
        dispatch(Action::Authorize, "", "", "").await
    } else {
        dispatch(
            Action::Test,
            "MavltBackup 通知测试",
            "本机后台服务",
            "系统通知已接通。关闭网页后，后台服务仍可发送备份结果。",
        )
        .await
    }
}

pub async fn send_desktop_notification(title: &str, subtitle: &str, body: &str) -> Result<()> {
    let receipt = dispatch(Action::Send, title, subtitle, body)
        .await
        .map_err(|e| MavltBackupError::Notification(e.to_string()))?;
    #[cfg(target_os = "macos")]
    if receipt == Receipt::Quiet {
        tracing::warn!(
            "OS desktop notification accepted silently (banners are disabled in macOS Notification Settings)"
        );
    }
    #[cfg(not(target_os = "macos"))]
    let _ = receipt;
    Ok(())
}

fn clean(value: &str, limit: usize) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(limit)
        .collect()
}

async fn dispatch(action: Action, title: &str, subtitle: &str, body: &str) -> Outcome {
    if disabled() {
        return Err(DesktopError::Disabled);
    }
    let title = clean(title, 80);
    let subtitle = clean(subtitle, 100);
    let body = clean(body, 220);
    #[cfg(target_os = "macos")]
    {
        macos::send(action, &title, &subtitle, &body).await
    }
    #[cfg(not(target_os = "macos"))]
    {
        if action == Action::Authorize {
            return Ok(Receipt::Unknown);
        }
        let full = if subtitle.is_empty() {
            body
        } else {
            format!("{subtitle}\n{body}")
        };
        #[cfg(target_os = "linux")]
        let mut command = {
            let mut cmd = Command::new("notify-send");
            cmd.args(["-a", "MavltBackup", "--", &title, &full]);
            cmd
        };
        #[cfg(target_os = "windows")]
        let mut command = {
            // Pass notification strings as data, never as script source.
            use std::os::windows::process::CommandExt;
            let mut cmd = Command::new("powershell");
            cmd.creation_flags(0x0800_0000);
            cmd.env("MAVLT_TITLE", title).env("MAVLT_BODY", full).args([
                "-NoProfile", "-WindowStyle", "Hidden", "-Command",
                "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Windows.Forms; $n=New-Object System.Windows.Forms.NotifyIcon; $n.Icon=[System.Drawing.SystemIcons]::Information; $n.Visible=$true; $n.ShowBalloonTip(4500,$env:MAVLT_TITLE,$env:MAVLT_BODY,[System.Windows.Forms.ToolTipIcon]::Info); Start-Sleep -Seconds 5; $n.Dispose()",
            ]);
            cmd
        };
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            wait_for_command(
                &mut command,
                if cfg!(target_os = "windows") { 15 } else { 10 },
            )
            .await?;
            Ok(Receipt::Accepted)
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = (title, full);
            Err(DesktopError::Unavailable)
        }
    }
}

async fn wait_for_command(
    cmd: &mut Command,
    seconds: u64,
) -> std::result::Result<(), DesktopError> {
    use std::process::Stdio;
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| DesktopError::Unavailable)?;
    match tokio::time::timeout(Duration::from_secs(seconds), child.wait_with_output()).await {
        Err(_) => Err(DesktopError::Timeout),
        Ok(Ok(output)) if output.status.success() => Ok(()),
        _ => Err(DesktopError::Failed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_notifications_do_not_claim_delivery() {
        assert_eq!(permission_status().await, "disabled");
        for authorize in [true, false] {
            assert_eq!(interactive(authorize).await, Err(DesktopError::Disabled));
        }
        assert_eq!(clean("通知\n\0测试", 3), "通知测");
    }
}
