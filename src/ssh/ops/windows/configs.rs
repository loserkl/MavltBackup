//! Windows configuration file discovery, validation, and JVM discovery.

use crate::common::windows_path::{
    format_windows_display_path, guard_windows_sensitive_read_path,
    is_canonical_windows_path_within_roots, normalize_windows_path, powershell_single_quote,
    to_windows_native_path,
};
use crate::error::{MavltBackupError, Result};
use crate::security::exec_guard::redact_exec_output;
use crate::ssh::client::ConnectedSftp;
use crate::ssh::ops::{DiagnosticResult, DiscoveredConfigFile, JavaAppInfo, ServerConfigCatalog};
use chrono::Utc;
use std::collections::HashSet;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub async fn discover_windows_config_files(
    conn: &ConnectedSftp,
    default_path: Option<&str>,
    allowed_paths: &[String],
    cancel: &CancellationToken,
) -> Result<ServerConfigCatalog> {
    let mut scan_dirs = Vec::new();
    if let Some(dp) = default_path.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(nat) = to_windows_native_path(dp) {
            scan_dirs.push(nat);
        }
    }
    for ap in allowed_paths {
        if let Ok(nat) = to_windows_native_path(ap) {
            if !scan_dirs.iter().any(|x| x.eq_ignore_ascii_case(&nat)) {
                scan_dirs.push(nat);
            }
        }
    }
    let restricted = !allowed_paths.is_empty();
    let extra_arr = scan_dirs
        .iter()
        .map(|d| powershell_single_quote(d))
        .collect::<Vec<_>>()
        .join(", ");

    let ps = format!(
        "$ErrorActionPreference = 'SilentlyContinue'; \
         $restricted = {restricted}; \
         function Emit-Cfg([string]$cat, [string]$p) {{ \
             if (Test-Path -LiteralPath $p -PathType Leaf) {{ \
                 $fi = Get-Item -LiteralPath $p; \
                 if ($fi.Length -le 2097152) {{ \
                     $w = if ($fi.IsReadOnly) {{ '0' }} else {{ '1' }}; \
                     Write-Output \"CFG|$cat|$($fi.FullName)|$($fi.Length)|$w\" \
                 }} \
             }} \
         }}; \
         if (-not $restricted) {{ \
             Emit-Cfg 'system' 'C:\\Windows\\System32\\drivers\\etc\\hosts'; \
             Emit-Cfg 'system' 'C:\\ProgramData\\ssh\\sshd_config'; \
             Emit-Cfg 'web' 'C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config'; \
             if (Test-Path -LiteralPath 'C:\\inetpub\\wwwroot') {{ \
                 Get-ChildItem -LiteralPath 'C:\\inetpub\\wwwroot' -Recurse -Depth 2 -File -Include 'web.config','appsettings*.json' | Select-Object -First 16 | ForEach-Object {{ Emit-Cfg 'web' $_.FullName }} \
             }} \
         }}; \
         foreach ($d in @({extra_arr})) {{ \
             if ($d -and (Test-Path -LiteralPath $d -PathType Container)) {{ \
                 Get-ChildItem -LiteralPath $d -Recurse -Depth 3 -File -Include '*.json','*.yml','*.yaml','*.toml','*.ini','*.conf','*.config','*.properties' | \
                 Where-Object {{ $_.FullName -notmatch '\\\\(node_modules|\\.git|target|dist)\\\\' }} | \
                 Select-Object -First 24 | ForEach-Object {{ Emit-Cfg 'app' $_.FullName }} \
             }} \
         }}",
        restricted = if restricted { "$true" } else { "$false" },
    );

    let res = conn
        .exec_powershell(&ps, Duration::from_secs(18), cancel)
        .await?;

    let norm_roots: Vec<String> = allowed_paths
        .iter()
        .filter_map(|p| normalize_windows_path(p).ok())
        .collect();
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    for line in res.stdout.lines() {
        let Some(rest) = line.trim().strip_prefix("CFG|") else {
            continue;
        };
        let p: Vec<&str> = rest.splitn(4, '|').collect();
        if p.len() < 4 {
            continue;
        }
        let Ok(canon) = normalize_windows_path(p[1].trim()) else {
            continue;
        };
        if guard_windows_sensitive_read_path(&canon).is_err() {
            continue;
        }
        let lower = canon.to_ascii_lowercase();
        if lower.contains(".mavlt.bak.") || lower.ends_with(".bak") {
            continue;
        }
        if !norm_roots.is_empty() && !is_canonical_windows_path_within_roots(&canon, &norm_roots) {
            continue;
        }
        if !seen.insert(lower.clone()) {
            continue;
        }
        let validator = if lower.ends_with("/sshd_config") {
            Some("sshd".into())
        } else {
            None
        };
        let risk = if lower.ends_with("/sshd_config") || lower.ends_with("/hosts") {
            "high"
        } else {
            "normal"
        };
        items.push(DiscoveredConfigFile {
            label: format_windows_display_path(&canon),
            path: canon,
            category: p[0].trim().to_string(),
            size_bytes: p[2].trim().parse::<u64>().unwrap_or(0),
            writable: p[3].trim() == "1",
            validator,
            risk: risk.to_string(),
        });
        if items.len() >= 100 {
            break;
        }
    }

    Ok(ServerConfigCatalog { items })
}

pub async fn validate_windows_server_config(
    conn: &ConnectedSftp,
    validator: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let (title, ps) = match validator.trim() {
        "sshd" => (
            "Windows OpenSSH 配置校验 (sshd.exe -t)",
            "& \"$env:SystemRoot\\System32\\OpenSSH\\sshd.exe\" -t -f 'C:\\ProgramData\\ssh\\sshd_config' 2>&1; if ($LASTEXITCODE -eq 0) { Write-Output 'sshd_config 语法校验通过 (OK)' } exit $LASTEXITCODE",
        ),
        other => {
            return Err(MavltBackupError::Validation(format!(
                "Windows 端暂不支持 `{other}` 配置校验器（目前支持 sshd）"
            )));
        }
    };
    let res = conn
        .exec_powershell(ps, Duration::from_secs(15), cancel)
        .await?;
    Ok(DiagnosticResult {
        action: format!("config_validate_{validator}"),
        title: title.to_string(),
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}

pub async fn discover_windows_java_apps(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<Vec<JavaAppInfo>> {
    let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
$portMap = @{}
Get-NetTCPConnection -State Listen | ForEach-Object {
    $pidKey = [int]$_.OwningProcess
    if (-not $portMap.ContainsKey($pidKey)) { $portMap[$pidKey] = New-Object System.Collections.Generic.List[int] }
    if (-not $portMap[$pidKey].Contains([int]$_.LocalPort)) { $portMap[$pidKey].Add([int]$_.LocalPort) }
}
Get-CimInstance Win32_Process -Filter "Name='java.exe' OR Name='javaw.exe'" | Select-Object -First 20 | ForEach-Object {
    $p = $_
    $pidInt = [int]$p.ProcessId
    $rssMb = [uint64]([math]::Round([double]$p.WorkingSetSize / 1MB))
    $ports = if ($portMap.ContainsKey($pidInt)) { ($portMap[$pidInt] -join ',') } else { '' }
    $cmd = if ($p.CommandLine) { ($p.CommandLine -replace '[\r\n\|]', ' ').Trim() } else { $p.Name }
    Write-Output "JPROC|$pidInt|$rssMb|$ports|$cmd"
}
"#;
    let res = conn
        .exec_powershell(ps, Duration::from_secs(15), cancel)
        .await?;
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        let Some(rest) = line.trim().strip_prefix("JPROC|") else {
            continue;
        };
        let p: Vec<&str> = rest.splitn(4, '|').collect();
        if p.len() < 4 {
            continue;
        }
        let Ok(pid) = p[0].trim().parse::<u32>() else {
            continue;
        };
        let rss_mb = p[1].trim().parse::<u64>().unwrap_or(0);
        let mut ports: Vec<u16> = p[2]
            .split(',')
            .filter_map(|s| s.trim().parse::<u16>().ok())
            .collect();
        ports.sort();
        let cmd = redact_exec_output(p[3].trim());
        let name = cmd
            .split_whitespace()
            .skip_while(|t| *t != "-jar")
            .nth(1)
            .and_then(|j| j.rsplit(['\\', '/']).next())
            .unwrap_or("java.exe")
            .to_string();
        let heap_args: String = cmd
            .split_whitespace()
            .filter(|t| t.starts_with("-Xms") || t.starts_with("-Xmx") || t.starts_with("-XX:"))
            .take(5)
            .collect::<Vec<_>>()
            .join(" ");
        out.push(JavaAppInfo {
            pid,
            name,
            user: "Windows".into(),
            cpu_pct: 0.0,
            mem_pct: 0.0,
            rss_mb,
            uptime: "—".into(),
            heap_args,
            cwd: String::new(),
            ports,
            systemd_unit: None,
            log_files: Vec::new(),
            command_brief: cmd.chars().take(160).collect(),
        });
    }
    Ok(out)
}
