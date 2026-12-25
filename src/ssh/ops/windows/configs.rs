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
             }}; \
             foreach ($ng in @('C:\\nginx\\conf\\nginx.conf','D:\\nginx\\conf\\nginx.conf')) {{ Emit-Cfg 'web' $ng }}; \
             foreach ($dbRoot in @('C:\\ProgramData\\MySQL','C:\\Program Files\\PostgreSQL')) {{ \
                 if (Test-Path -LiteralPath $dbRoot -PathType Container) {{ \
                     Get-ChildItem -LiteralPath $dbRoot -Recurse -Depth 2 -File -Include 'my.ini','postgresql.conf','pg_hba.conf' | Select-Object -First 8 | ForEach-Object {{ Emit-Cfg 'database' $_.FullName }} \
                 }} \
             }}; \
             foreach ($rd in @('C:\\Program Files\\Redis\\redis.windows.conf','C:\\Program Files\\Redis\\redis.windows-service.conf')) {{ Emit-Cfg 'database' $rd }} \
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
        } else if lower.ends_with(".config") || lower.ends_with(".xml") {
            Some("xml".into())
        } else if lower.ends_with(".json") {
            Some("json".into())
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
    path: Option<&str>,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let (title, ps): (String, String) = match validator.trim() {
        "sshd" => (
            "Windows OpenSSH 配置校验 (sshd.exe -t)".into(),
            "$sshdExe = \"$env:SystemRoot\\System32\\OpenSSH\\sshd.exe\"; if (-not (Test-Path -LiteralPath $sshdExe)) { $cmd = Get-Command sshd.exe -ErrorAction SilentlyContinue; if ($cmd) { $sshdExe = $cmd.Source } }; & $sshdExe -t -f 'C:\\ProgramData\\ssh\\sshd_config' 2>&1; if ($LASTEXITCODE -eq 0) { Write-Output 'sshd_config 语法校验通过 (OK)' } exit $LASTEXITCODE".into(),
        ),
        "xml" => {
            let raw = path.map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
                MavltBackupError::Validation("XML / .config 语法校验需要指定文件路径".into())
            })?;
            let canon = normalize_windows_path(raw)?;
            guard_windows_sensitive_read_path(&canon)?;
            let native = to_windows_native_path(&canon)?;
            let q = powershell_single_quote(&native);
            (
                format!("XML / IIS 配置语法校验 · {}", format_windows_display_path(&canon)),
                format!(
                    "$p = {q}; try {{ [xml]$null = Get-Content -LiteralPath $p -Raw -ErrorAction Stop; Write-Output \"XML 语法校验通过 (OK): $p\"; exit 0 }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"
                ),
            )
        }
        "json" => {
            let raw = path.map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
                MavltBackupError::Validation("JSON 配置语法校验需要指定文件路径".into())
            })?;
            let canon = normalize_windows_path(raw)?;
            guard_windows_sensitive_read_path(&canon)?;
            let native = to_windows_native_path(&canon)?;
            let q = powershell_single_quote(&native);
            (
                format!("JSON 配置语法校验 · {}", format_windows_display_path(&canon)),
                format!(
                    "$p = {q}; try {{ $null = Get-Content -LiteralPath $p -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop; Write-Output \"JSON 语法校验通过 (OK): $p\"; exit 0 }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"
                ),
            )
        }
        other => {
            return Err(MavltBackupError::Validation(format!(
                "Windows 端暂不支持 `{other}` 配置校验器（目前支持 sshd / xml / json）"
            )));
        }
    };
    let res = conn
        .exec_powershell(&ps, Duration::from_secs(15), cancel)
        .await?;
    Ok(DiagnosticResult {
        action: format!("config_validate_{validator}"),
        title,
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
$os = Get-CimInstance Win32_OperatingSystem
$totalMemMb = if ($os.TotalVisibleMemorySize) { [double]$os.TotalVisibleMemorySize / 1024.0 } else { 0.0 }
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
    $memPct = if ($totalMemMb -gt 0) { [math]::Round(($rssMb * 100.0) / $totalMemMb, 1) } else { 0.0 }
    $upSec = if ($p.CreationDate) { [int64]((Get-Date) - $p.CreationDate).TotalSeconds } else { 0 }
    if ($upSec -lt 0) { $upSec = 0 }
    $owner = 'Windows'
    try { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner; if ($o.User) { $owner = $o.User } } catch {}
    $ports = if ($portMap.ContainsKey($pidInt)) { ($portMap[$pidInt] -join ',') } else { '' }
    $cmd = if ($p.CommandLine) { ($p.CommandLine -replace '[\r\n\|]', ' ').Trim() } else { $p.Name }
    $jarDir = ''
    if ($cmd -match '-jar\s+"?([^"\s]+\.jar)"?') {
        try { $jarDir = Split-Path -Path $Matches[1] -Parent } catch {}
    }
    if (-not $jarDir -and $p.ExecutablePath) {
        try { $jarDir = Split-Path -Path $p.ExecutablePath -Parent } catch {}
    }
    $logsJoined = ''
    if ($jarDir -and (Test-Path -LiteralPath $jarDir -PathType Container)) {
        $lf = Get-ChildItem -LiteralPath $jarDir -Recurse -Depth 2 -File -Include '*.log' | Sort-Object LastWriteTime -Descending | Select-Object -First 4 | ForEach-Object { "$($_.FullName)::$($_.Length)" }
        if ($lf) { $logsJoined = ($lf -join ';;') }
    }
    Write-Output ([string]::Format([System.Globalization.CultureInfo]::InvariantCulture, 'JPROC|{0}|{1}|{2:F1}|{3}|{4}|{5}|{6}|{7}|{8}', $pidInt, $rssMb, $memPct, $upSec, ($owner -replace '\|','_'), $ports, ($jarDir -replace '\|','_'), ($logsJoined -replace '\|','_'), $cmd))
}
"#;
    let res = conn
        .exec_powershell(ps, Duration::from_secs(18), cancel)
        .await?;
    let mut out = Vec::new();
    for line in res.stdout.lines() {
        let Some(rest) = line.trim().strip_prefix("JPROC|") else {
            continue;
        };
        let p: Vec<&str> = rest.splitn(9, '|').collect();
        if p.len() < 9 {
            continue;
        }
        let Ok(pid) = p[0].trim().parse::<u32>() else {
            continue;
        };
        let rss_mb = p[1].trim().parse::<u64>().unwrap_or(0);
        let mem_pct = p[2].trim().parse::<f64>().unwrap_or(0.0);
        let up_secs = p[3].trim().parse::<u64>().unwrap_or(0);
        let uptime = if up_secs >= 86400 {
            format!("{}天{}小时", up_secs / 86400, (up_secs % 86400) / 3600)
        } else if up_secs >= 3600 {
            format!("{}小时{}分", up_secs / 3600, (up_secs % 3600) / 60)
        } else if up_secs > 0 {
            format!("{}分钟", (up_secs / 60).max(1))
        } else {
            "—".into()
        };
        let user = p[4].trim();
        let mut ports: Vec<u16> = p[5]
            .split(',')
            .filter_map(|s| s.trim().parse::<u16>().ok())
            .collect();
        ports.sort();
        let raw_dir = p[6].trim();
        let cwd = normalize_windows_path(raw_dir).unwrap_or_default();
        let mut log_files = Vec::new();
        for entry in p[7].trim().split(";;").filter(|s| !s.is_empty()) {
            if let Some((lp, sz_s)) = entry.rsplit_once("::") {
                if let Ok(canon) = normalize_windows_path(lp.trim()) {
                    if guard_windows_sensitive_read_path(&canon).is_ok() {
                        log_files.push(crate::ssh::ops::DiscoveredLogFile {
                            label: format_windows_display_path(&canon),
                            path: canon,
                            size_bytes: sz_s.trim().parse::<u64>().unwrap_or(0),
                        });
                    }
                }
            }
        }
        let cmd = redact_exec_output(p[8].trim());
        let name = cmd
            .split_whitespace()
            .skip_while(|t| *t != "-jar")
            .nth(1)
            .and_then(|j| j.trim_matches('"').rsplit(['\\', '/']).next())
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
            user: if user.is_empty() {
                "Windows".into()
            } else {
                user.to_string()
            },
            cpu_pct: 0.0,
            mem_pct,
            rss_mb,
            uptime,
            heap_args,
            cwd,
            ports,
            systemd_unit: None,
            log_files,
            command_brief: cmd.chars().take(160).collect(),
        });
    }
    Ok(out)
}
