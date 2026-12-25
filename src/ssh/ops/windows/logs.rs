//! Windows Event Log & file log discovery, directory scanning, bounded reading, and time-range export.

use crate::common::redact::truncate_chars;
use crate::common::windows_path::{
    format_windows_display_path, guard_windows_sensitive_read_path, normalize_windows_path,
    powershell_single_quote, to_windows_native_path,
};
use crate::error::{MavltBackupError, Result};
use crate::security::exec_guard::redact_exec_output;
use crate::ssh::client::ConnectedSftp;
use crate::ssh::ops::{
    validate_docker_container_name, DiscoveredDockerLog, DiscoveredLogFile, DiscoveredService,
    LogTimeRange, ServerLogResponse, ServerLogSources, MAX_LOG_EXPORT_BYTES, MAX_LOG_EXPORT_LINES,
};
use std::collections::HashSet;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const WINDOWS_LOG_SOURCES_PROBE: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
Write-Output '===MVB_SVCS==='
Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' } |
    Select-Object -First 8 | ForEach-Object { Write-Output "$($_.Name)|failed" }
Get-CimInstance Win32_Service | Where-Object { $_.State -eq 'Running' -and $_.Name -in @('sshd','W3SVC','MSSQLSERVER','SQLSERVERAGENT','MySQL','MySQL80','postgresql-x64-16','postgresql-x64-15','TermService','MpsSvc','WinDefend','EventLog','Schedule','Docker','com.docker.service') } |
    Select-Object -First 20 | ForEach-Object { Write-Output "$($_.Name)|active" }

Write-Output '===MVB_FILES==='
$candidates = @(
    'C:\ProgramData\ssh\logs\sshd.log',
    'C:\Windows\WindowsUpdate.log',
    'C:\Windows\Logs\CBS\CBS.log'
)
foreach ($p in $candidates) {
    if (Test-Path -LiteralPath $p -PathType Leaf) {
        $fi = Get-Item -LiteralPath $p
        Write-Output "$($fi.FullName)|$($fi.Length)"
    }
}
foreach ($root in @('C:\inetpub\logs\LogFiles', 'C:\Program Files\Microsoft SQL Server', 'C:\ProgramData\MySQL', 'C:\nginx\logs', 'C:\Logs', 'D:\Logs')) {
    if (Test-Path -LiteralPath $root -PathType Container) {
        Get-ChildItem -LiteralPath $root -Recurse -Depth 3 -File -Include '*.log','ERRORLOG*' |
            Sort-Object LastWriteTime -Descending | Select-Object -First 12 | ForEach-Object {
                Write-Output "$($_.FullName)|$($_.Length)"
            }
    }
}

Write-Output '===MVB_DOCKER==='
if (Get-Command docker -ErrorAction SilentlyContinue) {
    docker ps -a --format '{{.Names}}|{{.State}}' 2>$null | Select-Object -First 25
}
"#;

pub async fn discover_windows_log_sources(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<ServerLogSources> {
    let res = conn
        .exec_powershell(WINDOWS_LOG_SOURCES_PROBE, Duration::from_secs(18), cancel)
        .await?;
    let mut section = "";
    let mut services = Vec::new();
    let mut seen_svcs = HashSet::new();
    let mut files = Vec::new();
    let mut seen_files = HashSet::new();
    let mut docker_containers = Vec::new();

    for line in res.stdout.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("===MVB_") && t.ends_with("===") {
            section = t.trim_start_matches("===MVB_").trim_end_matches("===");
            continue;
        }
        match section {
            "SVCS" => {
                if let Some((name, st)) = t.split_once('|') {
                    let clean = name.trim();
                    if !clean.is_empty() && seen_svcs.insert(clean.to_ascii_lowercase()) {
                        services.push(DiscoveredService {
                            name: clean.to_string(),
                            state: st.trim().to_string(),
                        });
                    }
                }
            }
            "FILES" => {
                if let Some((raw_p, sz_s)) = t.split_once('|') {
                    let Ok(canon) = normalize_windows_path(raw_p.trim()) else {
                        continue;
                    };
                    if guard_windows_sensitive_read_path(&canon).is_ok()
                        && seen_files.insert(canon.to_ascii_lowercase())
                    {
                        files.push(DiscoveredLogFile {
                            label: format_windows_display_path(&canon),
                            path: canon,
                            size_bytes: sz_s.trim().parse::<u64>().unwrap_or(0),
                        });
                    }
                }
            }
            "DOCKER" => {
                if let Some((name, st)) = t.split_once('|') {
                    let clean = name.trim();
                    if !clean.is_empty() {
                        docker_containers.push(DiscoveredDockerLog {
                            name: clean.to_string(),
                            state: st.trim().to_string(),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    Ok(ServerLogSources {
        has_journalctl: true,
        services,
        app_logs: Vec::new(),
        files,
        docker_containers,
    })
}

pub async fn scan_windows_log_dir(
    conn: &ConnectedSftp,
    dir: &str,
    cancel: &CancellationToken,
) -> Result<Vec<DiscoveredLogFile>> {
    let clean = normalize_windows_path(dir)?;
    guard_windows_sensitive_read_path(&clean)?;
    let native = to_windows_native_path(&clean)?;
    let ps = format!(
        "$d = {q}; \
         if (-not (Test-Path -LiteralPath $d -PathType Container)) {{ Write-Output '__NOT_DIR__'; exit 0 }} \
         Get-ChildItem -LiteralPath $d -Recurse -Depth 3 -File -ErrorAction SilentlyContinue | \
         Where-Object {{ $_.Name -match '\\.(log|out|txt|err)$|^ERRORLOG' }} | \
         Sort-Object LastWriteTime -Descending | Select-Object -First 40 | \
         ForEach-Object {{ Write-Output \"$($_.Length)|$($_.FullName)\" }}",
        q = powershell_single_quote(&native)
    );
    let res = conn
        .exec_powershell(&ps, Duration::from_secs(18), cancel)
        .await?;
    if res.stdout.trim() == "__NOT_DIR__" {
        return Err(MavltBackupError::Validation(format!(
            "目录不存在或不可访问：{}",
            format_windows_display_path(&clean)
        )));
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in res.stdout.lines() {
        let Some((sz_s, raw_p)) = line.trim().split_once('|') else {
            continue;
        };
        let Ok(canon) = normalize_windows_path(raw_p.trim()) else {
            continue;
        };
        if guard_windows_sensitive_read_path(&canon).is_err()
            || !seen.insert(canon.to_ascii_lowercase())
        {
            continue;
        }
        out.push(DiscoveredLogFile {
            label: format_windows_display_path(&canon),
            path: canon,
            size_bytes: sz_s.trim().parse::<u64>().unwrap_or(0),
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_windows_log_script(
    kind: &str,
    target: &str,
    lines: usize,
    keyword: Option<&str>,
    level: Option<&str>,
    range: &LogTimeRange,
    export_mode: bool,
) -> Result<(String, String, String, usize)> {
    let n = if export_mode {
        lines.clamp(20, MAX_LOG_EXPORT_LINES)
    } else {
        lines.clamp(20, 1000)
    };
    let kw = keyword.map(str::trim).filter(|s| !s.is_empty());
    if let Some(k) = kw {
        if k.len() > 120 || k.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
            return Err(MavltBackupError::Validation(
                "日志过滤关键词长度需 <= 120 且不能包含换行".into(),
            ));
        }
    }
    let lv = level
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");

    let kw_ps = kw
        .map(powershell_single_quote)
        .unwrap_or_else(|| "''".into());
    let lv_regex = match lv.as_deref() {
        Some("error") => "'(error|fatal|critical|exception|failed|错误|严重)'",
        Some("warn") => "'(warn|warning|error|fatal|critical|exception|警告|错误)'",
        Some("stack") => "'(exception|error|caused by|^[[:space:]]+at )'",
        _ => "''",
    };

    let mut time_filter_ht = String::new();
    if let Some(ref s) = range.since {
        time_filter_ht.push_str(&format!(
            "; StartTime = [datetime]::ParseExact({}, 'yyyy-MM-dd HH:mm:ss', $null)",
            powershell_single_quote(s)
        ));
    }
    if let Some(ref u) = range.until {
        time_filter_ht.push_str(&format!(
            "; EndTime = [datetime]::ParseExact({}, 'yyyy-MM-dd HH:mm:ss', $null)",
            powershell_single_quote(u)
        ));
    }

    match kind {
        "journal" => {
            let t = target.trim();
            let (title, log_names, extra_ht, svc_filter, clean_target): (
                String,
                String,
                String,
                Option<String>,
                String,
            ) = match t {
                "" | "system" => (
                    "Windows 系统事件日志 (System)".into(),
                    "'System'".into(),
                    String::new(),
                    None,
                    "system".into(),
                ),
                "errors" => (
                    "Windows 近期错误事件 (Critical / Error)".into(),
                    "@('System','Application')".into(),
                    "; Level = @(1,2)".into(),
                    None,
                    "errors".into(),
                ),
                "application" => (
                    "Windows 应用程序事件日志 (Application)".into(),
                    "'Application'".into(),
                    String::new(),
                    None,
                    "application".into(),
                ),
                "ssh" | "security" => (
                    "Windows 登录与安全事件日志 (Security / OpenSSH)".into(),
                    "@('OpenSSH/Operational','Security')".into(),
                    String::new(),
                    None,
                    t.to_string(),
                ),
                "openssh" => (
                    "Windows OpenSSH 专用登录日志".into(),
                    "'OpenSSH/Operational'".into(),
                    String::new(),
                    None,
                    "openssh".into(),
                ),
                "rdp" => (
                    "Windows RDP 远程桌面登录与会话日志".into(),
                    "@('Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational','Microsoft-Windows-TerminalServices-LocalSessionManager/Operational')".into(),
                    String::new(),
                    None,
                    "rdp".into(),
                ),
                "task_scheduler" => (
                    "Windows 计划任务执行日志 (TaskScheduler)".into(),
                    "'Microsoft-Windows-TaskScheduler/Operational'".into(),
                    String::new(),
                    None,
                    "task_scheduler".into(),
                ),
                other => {
                    let svc = other.strip_prefix("service:").unwrap_or(other).trim();
                    let valid = super::validate_windows_service_name(svc)?;
                    (
                        format!("Windows 服务相关事件 · {valid}"),
                        "@('System','Application')".into(),
                        String::new(),
                        Some(valid.clone()),
                        format!("service:{valid}"),
                    )
                }
            };
            let max_ev = if export_mode {
                n.min(8000)
            } else {
                (n * 3).min(3000)
            };
            let svc_clause = match svc_filter {
                Some(s) => format!(
                    " | Where-Object {{ $_.ProviderName -like {} -or $_.Message -like {} }}",
                    powershell_single_quote(&format!("*{s}*")),
                    powershell_single_quote(&format!("*{s}*")),
                ),
                None => String::new(),
            };
            let ps = format!(
                "$kw = {kw_ps}; $lv = {lv_regex}; \
                 $logList = @({log_names}); \
                 $evs = @(); \
                 foreach ($ln in $logList) {{ \
                     try {{ \
                         $ht = @{{ LogName = $ln{extra_ht}{time_filter_ht} }}; \
                         $got = Get-WinEvent -FilterHashtable $ht -MaxEvents {max_ev} -ErrorAction Stop{svc_clause}; \
                         if ($got) {{ $evs += $got }} \
                     }} catch {{}} \
                 }} \
                 if ($evs.Count -gt 1) {{ $evs = $evs | Sort-Object TimeCreated -Descending }} \
                 if (-not $evs -or $evs.Count -eq 0) {{ Write-Output '(在指定条件下未检索到 Windows 事件日志，或当前账号无权限读取该日志通道)'; exit 0 }} \
                 $lines = foreach ($e in $evs) {{ \
                     $msg = if ($e.Message) {{ ($e.Message -replace '[\\r\\n]+', ' ').Trim() }} else {{ '' }}; \
                     if ($msg.Length -gt 320) {{ $msg = $msg.Substring(0, 320) + '...' }} \
                     \"$($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) [$($e.LevelDisplayName)] [$($e.LogName)/$($e.Id)] $($e.ProviderName): $msg\" \
                 }}; \
                 if ($kw) {{ $lines = $lines | Where-Object {{ $_.IndexOf($kw, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }} }} \
                 if ($lv) {{ $lines = $lines | Where-Object {{ $_ -imatch $lv }} }} \
                 $lines | Select-Object -First {n} | ForEach-Object {{ Write-Output $_ }}"
            );
            Ok((title, ps, clean_target, n))
        }
        "file" => {
            let clean = normalize_windows_path(target)?;
            guard_windows_sensitive_read_path(&clean)?;
            let native = to_windows_native_path(&clean)?;
            let tail_count = if export_mode {
                n
            } else if kw.is_some() || lv.is_some() || range.is_active() {
                (n * 8).min(8000)
            } else {
                n
            };
            let since_ps = range
                .since
                .as_deref()
                .map(powershell_single_quote)
                .unwrap_or_else(|| "''".into());
            let until_ps = range
                .until
                .as_deref()
                .map(powershell_single_quote)
                .unwrap_or_else(|| "''".into());
            let read_cmd = if range.is_active() {
                "Get-Content -LiteralPath $p -ErrorAction Stop".to_string()
            } else {
                format!("Get-Content -LiteralPath $p -Tail {tail_count} -ErrorAction Stop")
            };
            let ps = format!(
                "$p = {p}; $kw = {kw_ps}; $lv = {lv_regex}; $since = {since_ps}; $until = {until_ps}; \
                 if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {{ [Console]::Error.WriteLine('日志文件不存在'); exit 1 }} \
                 $lines = {read_cmd}; \
                 if ($since -or $until) {{ \
                     $inRange = $false; \
                     $filtered = New-Object System.Collections.Generic.List[string]; \
                     foreach ($l in $lines) {{ \
                         if ($l -match '(\\d{{4}}[-/]\\d{{2}}[-/]\\d{{2}}[T ]\\d{{2}}:\\d{{2}}:\\d{{2}})') {{ \
                             $ts = $Matches[1].Replace('/', '-').Replace('T', ' '); \
                             $ok = $true; \
                             if ($since -and $ts -lt $since) {{ $ok = $false }} \
                             if ($until -and $ts -gt $until) {{ $ok = $false }} \
                             $inRange = $ok; \
                         }} \
                         if ($inRange) {{ $filtered.Add($l) }} \
                     }} \
                     $lines = $filtered; \
                 }} \
                 if ($kw) {{ $lines = $lines | Where-Object {{ $_.IndexOf($kw, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }} }} \
                 if ($lv) {{ $lines = $lines | Where-Object {{ $_ -imatch $lv }} }} \
                 $lines | Select-Object -Last {n} | ForEach-Object {{ Write-Output $_ }}",
                p = powershell_single_quote(&native)
            );
            let title = format!("日志文件 · {}", format_windows_display_path(&clean));
            Ok((title, ps, clean, n))
        }
        "docker" => {
            let cname = validate_docker_container_name(target)?;
            let ps = format!(
                "$kw = {kw_ps}; $lv = {lv_regex}; \
                 $lines = docker logs --tail {n} -- {} 2>&1; \
                 if ($kw) {{ $lines = $lines | Where-Object {{ $_.ToString().IndexOf($kw, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }} }} \
                 if ($lv) {{ $lines = $lines | Where-Object {{ $_.ToString() -imatch $lv }} }} \
                 $lines | Select-Object -Last {n} | ForEach-Object {{ Write-Output $_ }}",
                powershell_single_quote(&cname)
            );
            Ok((format!("容器日志 · {cname}"), ps, cname, n))
        }
        other => Err(MavltBackupError::Validation(format!(
            "unsupported log source kind '{other}'"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn read_windows_server_log(
    conn: &ConnectedSftp,
    kind: &str,
    target: &str,
    lines: usize,
    keyword: Option<&str>,
    level: Option<&str>,
    _before_lines: usize,
    _after_lines: usize,
    range: &LogTimeRange,
    cancel: &CancellationToken,
) -> Result<ServerLogResponse> {
    let (title, ps, clean_target, n) =
        build_windows_log_script(kind, target, lines, keyword, level, range, false)?;
    let res = conn
        .exec_powershell_with_cap(&ps, Duration::from_secs(25), 768 * 1024, cancel)
        .await?;
    let combined = if res.stdout.is_empty() && !res.stderr.is_empty() {
        redact_exec_output(&res.stderr)
    } else {
        redact_exec_output(&res.stdout)
    };
    let line_count = combined.lines().count();
    Ok(ServerLogResponse {
        kind: kind.to_string(),
        target: truncate_chars(&clean_target, 256),
        title,
        lines_requested: n,
        line_count,
        content: combined,
        exit_code: res.exit_code,
        duration_ms: res.duration_ms,
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn export_windows_server_log(
    conn: &ConnectedSftp,
    kind: &str,
    target: &str,
    lines: usize,
    keyword: Option<&str>,
    level: Option<&str>,
    _before_lines: usize,
    _after_lines: usize,
    range: &LogTimeRange,
    cancel: &CancellationToken,
) -> Result<ServerLogResponse> {
    let (title, ps, clean_target, n) =
        build_windows_log_script(kind, target, lines, keyword, level, range, true)?;
    let res = conn
        .exec_powershell_with_cap(&ps, Duration::from_secs(45), MAX_LOG_EXPORT_BYTES, cancel)
        .await?;
    let body = if res.stdout.is_empty() && !res.stderr.is_empty() {
        redact_exec_output(&res.stderr)
    } else {
        redact_exec_output(&res.stdout)
    };
    let line_count = body.lines().count();
    Ok(ServerLogResponse {
        kind: kind.to_string(),
        target: truncate_chars(&clean_target, 256),
        title,
        lines_requested: n,
        line_count,
        content: body,
        exit_code: res.exit_code,
        duration_ms: res.duration_ms,
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}
