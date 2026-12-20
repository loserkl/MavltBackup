//! Windows Services inspection and lifecycle management (`Get-Service` / `Start-Service` / `Stop-Service` / `Restart-Service`).

use crate::common::windows_path::powershell_single_quote;
use crate::error::{MavltBackupError, Result};
use crate::security::exec_guard::redact_exec_output;
use crate::ssh::client::ConnectedSftp;
use crate::ssh::ops::{DiagnosticResult, SystemdServiceInfo};
use chrono::Utc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Validates a Windows service name strictly before passing to PowerShell service cmdlets.
pub fn validate_windows_service_name(raw: &str) -> Result<String> {
    let svc = raw.trim();
    if svc.is_empty()
        || svc.len() > 128
        || svc.starts_with('-')
        || !svc
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '$' | ' '))
    {
        return Err(MavltBackupError::Validation(
            "非法的 Windows 服务名称".into(),
        ));
    }
    Ok(svc.to_string())
}

/// Lists Windows services mapped onto the shared `SystemdServiceInfo` UI contract:
/// - `name`: service short name (e.g. `MSSQLSERVER`, `W3SVC`, `sshd`)
/// - `load_state`: start mode (`Auto`, `Manual`, `Disabled`)
/// - `active_state`: normalized state (`failed` for stopped Auto services, `active` for Running, `inactive` otherwise)
/// - `sub_state`: raw Windows status (`Running`, `Stopped`, `StartPending`, etc.)
/// - `description`: Windows service DisplayName
pub async fn list_windows_services(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<Vec<SystemdServiceInfo>> {
    let ps = r#"
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Select-Object -First 220 | ForEach-Object {
    $n = ($_.Name -replace '\|', '_').Trim()
    $sm = if ($_.StartMode) { $_.StartMode } else { 'Manual' }
    $st = if ($_.State) { $_.State } else { 'Stopped' }
    $dn = if ($_.DisplayName) { ($_.DisplayName -replace '[\r\n\|]', ' ').Trim() } else { $n }
    Write-Output "$n|$sm|$st|$dn"
}
"#;
    let res = conn
        .exec_powershell(ps, Duration::from_secs(18), cancel)
        .await?;
    let mut list = Vec::new();
    for line in res.stdout.lines() {
        let p: Vec<&str> = line.splitn(4, '|').collect();
        if p.len() < 4 {
            continue;
        }
        let name = p[0].trim();
        if name.is_empty() {
            continue;
        }
        let start_mode = p[1].trim();
        let raw_state = p[2].trim();
        let display_name = p[3].trim();
        let active_state = if raw_state.eq_ignore_ascii_case("Running") {
            "active"
        } else if start_mode.eq_ignore_ascii_case("Auto")
            && raw_state.eq_ignore_ascii_case("Stopped")
        {
            "failed"
        } else {
            "inactive"
        };
        list.push(SystemdServiceInfo {
            name: name.to_string(),
            load_state: start_mode.to_string(),
            active_state: active_state.to_string(),
            sub_state: raw_state.to_string(),
            description: display_name.to_string(),
        });
    }
    list.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "failed" => 0,
            "active" => 1,
            _ => 2,
        };
        rank(&a.active_state)
            .cmp(&rank(&b.active_state))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
    });
    Ok(list)
}

/// Executes a validated Windows service operation (`status`, `start`, `stop`, `restart`).
/// Blocks stopping `sshd` so the admin cannot lock themselves out.
pub async fn run_windows_service_action(
    conn: &ConnectedSftp,
    service_name: &str,
    action: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let clean = validate_windows_service_name(service_name)?;
    if clean.eq_ignore_ascii_case("sshd") && action == "stop" {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：禁止通过控制台停止 `sshd` 服务，以免断开远程管理连接".into(),
        ));
    }
    let q = powershell_single_quote(&clean);
    let (title, ps) = match action {
        "status" => (
            format!("Windows 服务状态 · {clean}"),
            format!(
                "$svcName = {q}; \
                 Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object Name -eq $svcName | \
                 Select-Object Name, DisplayName, State, StartMode, ProcessId, StartName, PathName | Format-List | Out-String; \
                 Get-Service -Name $svcName -ErrorAction Stop | Format-Table -AutoSize | Out-String"
            ),
        ),
        "start" => (
            format!("启动 Windows 服务 · {clean}"),
            format!(
                "Start-Service -Name {q} -ErrorAction Stop; \
                 (Get-Service -Name {q}).Status"
            ),
        ),
        "stop" => (
            format!("停止 Windows 服务 · {clean}"),
            format!(
                "Stop-Service -Name {q} -ErrorAction Stop; \
                 (Get-Service -Name {q}).Status"
            ),
        ),
        "restart" | "reload" => (
            format!("重启 Windows 服务 · {clean}"),
            format!(
                "Restart-Service -Name {q} -ErrorAction Stop; \
                 (Get-Service -Name {q}).Status"
            ),
        ),
        _ => {
            return Err(MavltBackupError::Validation(
                "unsupported service action (must be status, start, stop, restart, or reload)"
                    .into(),
            ));
        }
    };
    let res = conn
        .exec_powershell(&ps, Duration::from_secs(30), cancel)
        .await?;
    Ok(DiagnosticResult {
        action: format!("service_{action}"),
        title,
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}
