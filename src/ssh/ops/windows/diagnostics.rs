//! Allowlisted read-only Windows Server diagnostics, TCP net-probe, and audited PowerShell exec.

use crate::common::windows_path::{
    normalize_windows_path, powershell_single_quote, to_windows_native_path,
};
use crate::config::SecurityConfig;
use crate::error::{MavltBackupError, Result};
use crate::security::exec_guard::redact_exec_output;
use crate::security::windows_exec_guard::audit_dangerous_windows_ops_command_with_options;
use crate::ssh::client::ConnectedSftp;
use crate::ssh::ops::{validate_net_probe_target, DiagnosticResult};
use chrono::Utc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Runs a predefined safe read-only Windows diagnostic or an audited custom PowerShell command.
pub async fn run_windows_diagnostic(
    conn: &ConnectedSftp,
    action: &str,
    path: Option<&str>,
    custom_cmd: Option<&str>,
    sec: &SecurityConfig,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let (title, ps): (&str, String) = match action {
        "disk_hogs" => {
            let norm = normalize_windows_path(path.unwrap_or("C:/"))?;
            let native = to_windows_native_path(&norm)?;
            (
                "目录空间占用排行 (Top 25)",
                format!(
                    "$p = {}; \
                     Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue | ForEach-Object {{ \
                         $sz = if ($_.PSIsContainer) {{ (Get-ChildItem -LiteralPath $_.FullName -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum }} else {{ $_.Length }}; \
                         if ($null -eq $sz) {{ $sz = 0 }} \
                         [PSCustomObject]@{{ SizeMB = [math]::Round($sz / 1MB, 2); Type = if ($_.PSIsContainer) {{ 'DIR' }} else {{ 'FILE' }}; Path = $_.FullName }} \
                     }} | Sort-Object SizeMB -Descending | Select-Object -First 25 | Format-Table -AutoSize | Out-String",
                    powershell_single_quote(&native)
                ),
            )
        }
        "listening_ports" => (
            "本机监听端口与进程",
            "$pm = @{}; Get-Process | ForEach-Object { $pm[[int]$_.Id] = $_.ProcessName }; \
             Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort | Select-Object -First 60 | \
             Select-Object LocalAddress, LocalPort, OwningProcess, @{N='Process';E={ $pm[[int]$_.OwningProcess] }} | Format-Table -AutoSize | Out-String"
                .into(),
        ),
        "docker_ps" => (
            "Docker 容器运行状态",
            "if (Get-Command docker -ErrorAction SilentlyContinue) { docker ps -a --format 'table {{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}' 2>&1 } else { Write-Output '此 Windows 服务器未安装 Docker 或无权限访问 Docker Engine' }"
                .into(),
        ),
        "systemd_failed" => (
            "异常自动启动服务检查",
            "$stopped = Get-CimInstance Win32_Service -Filter \"StartMode='Auto' AND State!='Running'\" -ErrorAction SilentlyContinue | \
             Select-Object Name, DisplayName, State, StartMode; \
             if ($stopped) { $stopped | Format-Table -AutoSize | Out-String } else { Write-Output '全部自动启动服务运行正常 (0 个异常停止)' }"
                .into(),
        ),
        "crontab_list" => (
            "Windows 计划任务 (Scheduled Tasks)",
            "Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | \
             Select-Object TaskName, TaskPath, State | Sort-Object TaskPath, TaskName | Select-Object -First 50 | Format-Table -AutoSize | Out-String"
                .into(),
        ),
        "memory_detail" => (
            "内存与高占用进程",
            "$os = Get-CimInstance Win32_OperatingSystem; \
             Write-Output (\"总物理内存: {0:N1} GB | 可用内存: {1:N1} GB\" -f ($os.TotalVisibleMemorySize/1MB), ($os.FreePhysicalMemory/1MB)); \
             Write-Output ''; Write-Output '=== 内存占用 Top 15 ==='; \
             Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 15 \
             Id, ProcessName, @{N='MemMB';E={[math]::Round($_.WorkingSet64/1MB,1)}}, @{N='CPU(s)';E={[math]::Round($_.CPU,1)}} | Format-Table -AutoSize | Out-String"
                .into(),
        ),
        "network_ifaces" => (
            "网络接口与路由",
            "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, IPAddress, PrefixLength | Format-Table -AutoSize | Out-String; \
             Write-Output '=== 默认路由 ==='; \
             Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 20 DestinationPrefix, NextHop, InterfaceAlias, RouteMetric | Format-Table -AutoSize | Out-String"
                .into(),
        ),
        "recent_logs" => (
            "近期系统事件日志 (最近 60 条)",
            "Get-WinEvent -FilterHashtable @{ LogName = @('System','Application') } -MaxEvents 60 -ErrorAction SilentlyContinue | \
             ForEach-Object { $m = ($_.Message -replace '[\\r\\n]+',' ').Trim(); if ($m.Length -gt 200) { $m = $m.Substring(0,200)+'...' }; \"$($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) [$($_.LevelDisplayName)] $($_.ProviderName): $m\" }"
                .into(),
        ),
        "df_h" | "disk_inodes" => (
            "磁盘分区空间概览",
            "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | \
             Select-Object DeviceID, VolumeName, FileSystem, \
             @{N='SizeGB';E={[math]::Round($_.Size/1GB,2)}}, \
             @{N='UsedGB';E={[math]::Round(($_.Size-$_.FreeSpace)/1GB,2)}}, \
             @{N='FreeGB';E={[math]::Round($_.FreeSpace/1GB,2)}}, \
             @{N='Use%';E={ if($_.Size){[math]::Round((($_.Size-$_.FreeSpace)*100.0)/$_.Size,1)}else{0} }} | Format-Table -AutoSize | Out-String"
                .into(),
        ),
        "sys_info" => (
            "系统信息与运行时间",
            "$os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem; \
             Write-Output \"主机名: $($cs.Name)\"; \
             Write-Output \"系统: $($os.Caption) (Build $($os.BuildNumber), $($os.OSArchitecture))\"; \
             Write-Output \"上次启动: $($os.LastBootUpTime)\"; \
             Write-Output \"当前用户: $(whoami)\"; \
             Write-Output \"服务器时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')\""
                .into(),
        ),
        "ps_list" => (
            "进程状态总览 (Top 50)",
            "Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 50 \
             Id, ProcessName, @{N='MemMB';E={[math]::Round($_.WorkingSet64/1MB,1)}}, @{N='CPU(s)';E={[math]::Round($_.CPU,1)}}, Threads | Format-Table -AutoSize | Out-String"
                .into(),
        ),
        "recent_logins" => (
            "近期成功登录记录 (Event 4624 Top 25)",
            "Write-Output '=== 当前在线会话 ==='; (query user 2>$null | Out-String); \
             Write-Output '=== 近 24h 登录成功记录 (Event 4624) ==='; \
             Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624; StartTime=(Get-Date).AddHours(-24) } -MaxEvents 25 -ErrorAction SilentlyContinue | \
             ForEach-Object { $u = if ($_.Properties.Count -gt 5) { $_.Properties[5].Value } else { '-' }; $t = if ($_.Properties.Count -gt 8) { $_.Properties[8].Value } else { '-' }; $ip = if ($_.Properties.Count -gt 18) { $_.Properties[18].Value } else { '-' }; \"$($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) User=$u Type=$t SrcIP=$ip\" }"
                .into(),
        ),
        "socket_summary" => (
            "网络连接状态统计",
            "Get-NetTCPConnection -ErrorAction SilentlyContinue | Group-Object State | Sort-Object Count -Descending | Select-Object Name, Count | Format-Table -AutoSize | Out-String"
                .into(),
        ),
        "common_services" => (
            "核心服务运行巡检",
            "foreach ($s in @('sshd','TermService','W3SVC','MSSQLSERVER','SQLSERVERAGENT','MySQL','MySQL80','MpsSvc','WinDefend','Schedule','EventLog','Docker')) { \
                $svc = Get-Service -Name $s -ErrorAction SilentlyContinue; \
                if ($svc) { Write-Output (\"{0,-18} {1,-10} {2}\" -f $svc.Name, $svc.Status, $svc.DisplayName) } \
             }"
                .into(),
        ),
        "large_files" => {
            let norm = normalize_windows_path(path.unwrap_or("C:/"))?;
            let native = to_windows_native_path(&norm)?;
            (
                "大文件排查 (>100MB Top 30)",
                format!(
                    "Get-ChildItem -LiteralPath {} -Recurse -File -ErrorAction SilentlyContinue | \
                     Where-Object {{ $_.Length -ge 104857600 }} | Sort-Object Length -Descending | Select-Object -First 30 \
                     @{{N='SizeMB';E={{[math]::Round($_.Length/1MB,1)}}}}, LastWriteTime, FullName | Format-Table -AutoSize | Out-String",
                    powershell_single_quote(&native)
                ),
            )
        }
        "nginx_test" | "iis_sites" => (
            "IIS 站点与应用池 / Web 服务巡检",
            "if (Get-Module -ListAvailable WebAdministration) { \
                 Import-Module WebAdministration -ErrorAction SilentlyContinue; \
                 Write-Output '=== IIS 站点与绑定 ==='; \
                 Get-Website | Select-Object Name, State, PhysicalPath, @{N='Bindings';E={ ($_.Bindings.Collection | ForEach-Object { \"$($_.protocol):$($_.bindingInformation)\" }) -join ', ' }} | Format-Table -AutoSize | Out-String; \
                 Write-Output '=== IIS 应用池 ==='; \
                 Get-ChildItem IIS:\\AppPools | Select-Object Name, State, ManagedRuntimeVersion, ManagedPipelineMode | Format-Table -AutoSize | Out-String; \
             } elseif (Get-Command nginx -ErrorAction SilentlyContinue) { nginx -t 2>&1 } \
             else { Write-Output '未检测到 IIS WebAdministration 模块或 Nginx' }"
                .into(),
        ),
        "sql_server" => (
            "SQL Server 实例与数据库状态巡检",
            "$svcs = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'MSSQL*' -or $_.Name -like 'SQLSERVER*' -or $_.Name -eq 'SQLBrowser' }; \
             if (-not $svcs) { Write-Output '未检测到本机安装的 SQL Server 服务'; exit 0 } \
             Write-Output '=== SQL Server 相关服务 ==='; \
             $svcs | Select-Object Name, DisplayName, State, StartMode, ProcessId | Format-Table -AutoSize | Out-String; \
             Write-Output '=== SQL 监听端口 ==='; \
             $pids = $svcs | Where-Object { $_.ProcessId -gt 0 } | Select-Object -ExpandProperty ProcessId; \
             if ($pids) { Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $pids -contains $_.OwningProcess } | Select-Object LocalAddress, LocalPort, OwningProcess | Format-Table -AutoSize | Out-String } \
             if (Get-Command sqlcmd -ErrorAction SilentlyContinue) { \
                 Write-Output '=== 数据库在线状态与最近备份（本地信任只读查询） ==='; \
                 $q = \"SET NOCOUNT ON; SELECT TOP 25 d.name AS DatabaseName, d.state_desc AS State, d.recovery_model_desc AS Recovery, ISNULL(CONVERT(varchar(19), MAX(b.backup_finish_date), 120), 'NEVER') AS LastFullBackup FROM sys.databases d LEFT JOIN msdb.dbo.backupset b ON d.name = b.database_name AND b.type = 'D' GROUP BY d.name, d.state_desc, d.recovery_model_desc ORDER BY d.name;\"; \
                 sqlcmd -S localhost -E -W -s ' | ' -Q $q 2>&1 | Out-String \
             } else { Write-Output '(提示：未检测到 sqlcmd，仅展示服务与监听端口状态)' }"
                .into(),
        ),
        "rdp_sessions" => (
            "RDP 在线会话、端口配置与近 24h 登录来源",
            "Write-Output '=== 1. RDP 服务与安全配置 ==='; \
             $ts = Get-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -ErrorAction SilentlyContinue; \
             $rdp = Get-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -ErrorAction SilentlyContinue; \
             $svc = Get-Service -Name TermService -ErrorAction SilentlyContinue; \
             Write-Output \"TermService 状态: $($svc.Status) | 允许远程桌面: $(if ($ts.fDenyTSConnections -eq 0) { '已启用' } else { '已关闭' }) | 监听端口: $($rdp.PortNumber) | NLA 认证: $(if ($rdp.UserAuthentication -eq 1) { '已开启' } else { '未开启' })\"; \
             Write-Output ''; Write-Output '=== 2. 当前在线桌面会话 ==='; \
             $qu = query user 2>&1 | Out-String; if ($qu.Trim()) { Write-Output $qu.Trim() } else { Write-Output '(当前无在线 RDP 会话)' }; \
             Write-Output ''; Write-Output '=== 3. 近 24h 远程桌面连接认证 (Event 1149 Top 15) ==='; \
             $since = (Get-Date).AddHours(-24); \
             $evs = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id=1149; StartTime=$since } -MaxEvents 40 -ErrorAction SilentlyContinue; \
             if ($evs) { \
                 $evs | Select-Object -First 15 | ForEach-Object { \
                     $u = if ($_.Properties.Count -ge 1) { $_.Properties[0].Value } else { '' }; \
                     $ip = if ($_.Properties.Count -ge 3) { $_.Properties[2].Value } else { '' }; \
                     Write-Output \"$($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))  User=$u  SrcIP=$ip\" \
                 } \
             } else { Write-Output '(近 24h 无 Event 1149 记录或通道未启用)' }"
                .into(),
        ),
        "win_updates" => (
            "Windows 系统补丁与待重启检查",
            "$pending = @(); \
             if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') { $pending += 'CBS RebootPending' } \
             if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') { $pending += 'WindowsUpdate RebootRequired' } \
             $pfro = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations; \
             if ($pfro) { $pending += 'PendingFileRenameOperations' } \
             Write-Output ('待重启状态: ' + $(if ($pending.Count -gt 0) { '需要重启 (' + ($pending -join ', ') + ')' } else { '无需重启 (正常)' })); \
             Write-Output ''; Write-Output '=== 最近安装的 20 个系统补丁 (HotFix) ==='; \
             Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 20 HotFixID, Description, InstalledOn, InstalledBy | Format-Table -AutoSize | Out-String"
                .into(),
        ),
        "shared_folders" => (
            "SMB 共享目录与活跃连接会话",
            "Write-Output '=== SMB 共享列表 ==='; \
             if (Get-Command Get-SmbShare -ErrorAction SilentlyContinue) { \
                 Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name, Path, Description, CurrentUsers | Format-Table -AutoSize | Out-String; \
                 Write-Output '=== 当前活跃 SMB 会话 ==='; \
                 $sess = Get-SmbSession -ErrorAction SilentlyContinue | Select-Object ClientComputerName, ClientUserName, NumOpens, Dialect; \
                 if ($sess) { $sess | Format-Table -AutoSize | Out-String } else { Write-Output '(当前无外部 SMB 会话)' } \
             } else { net share 2>&1 | Out-String }"
                .into(),
        ),
        "startup_items" => (
            "开机自启项与非系统计划任务巡检",
            "Write-Output '=== 注册表 Run 启动项 (HKLM / HKCU) ==='; \
             foreach ($rk in @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run','HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run')) { \
                 if (Test-Path $rk) { \
                     $props = (Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }; \
                     foreach ($pr in $props) { Write-Output \"[$rk] $($pr.Name) = $($pr.Value)\" } \
                 } \
             }; \
             Write-Output ''; Write-Output '=== 非微软计划任务 (Top 30) ==='; \
             Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | Select-Object -First 30 TaskName, TaskPath, State | Format-Table -AutoSize | Out-String"
                .into(),
        ),
        "ssl_certs" => (
            "本机 SSL 证书有效期巡检 (Cert:\\LocalMachine\\My)",
            "Get-ChildItem Cert:\\LocalMachine\\My -ErrorAction SilentlyContinue | Sort-Object NotAfter | Select-Object -First 30 \
             Subject, NotAfter, @{N='DaysLeft';E={ [int]($_.NotAfter - (Get-Date)).TotalDays }}, Thumbprint | Format-Table -AutoSize | Out-String"
                .into(),
        ),
        "firewall_status" => (
            "Windows 防火墙与 Defender 状态",
            "Write-Output '=== Windows 防火墙配置 ==='; \
             Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize | Out-String; \
             Write-Output '=== Windows Defender ==='; \
             if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { \
                 Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated | Format-List | Out-String \
             } else { Write-Output '未检测到 Defender 状态命令' }"
                .into(),
        ),
        "recent_modified" => {
            let norm = normalize_windows_path(path.unwrap_or("C:/ProgramData/ssh"))?;
            let native = to_windows_native_path(&norm)?;
            (
                "近 7 天修改的文件 (Top 40)",
                format!(
                    "$cut = (Get-Date).AddDays(-7); \
                     Get-ChildItem -LiteralPath {} -Recurse -Depth 3 -File -ErrorAction SilentlyContinue | \
                     Where-Object {{ $_.LastWriteTime -ge $cut }} | Sort-Object LastWriteTime -Descending | Select-Object -First 40 \
                     LastWriteTime, Length, FullName | Format-Table -AutoSize | Out-String",
                    powershell_single_quote(&native)
                ),
            )
        }
        "security_audit" => (
            "Windows 安全异常与防攻击深度巡检",
            "Write-Output '=== 1. 当前在线登录会话 ==='; (query user 2>$null | Out-String); \
             Write-Output '=== 2. 近 24h 登录失败来源 IP Top 12 (Event 4625) ==='; \
             $since = (Get-Date).AddHours(-24); \
             $hits = @{}; \
             Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4625; StartTime=$since } -MaxEvents 1500 -ErrorAction SilentlyContinue | ForEach-Object { \
                 if ($_.Properties.Count -ge 20) { $ip = [string]$_.Properties[19].Value; if ($ip -match '^\\d') { $hits[$ip] = [int]$hits[$ip] + 1 } } \
             }; \
             if ($hits.Count -gt 0) { $hits.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 12 | ForEach-Object { Write-Output (\"{0,6}  {1}\" -f $_.Value, $_.Key) } } else { Write-Output '(近 24h 无 Event 4625 失败记录或无 Security 日志权限)' }; \
             Write-Output ''; Write-Output '=== 3. 当前外部 TCP 并发连接 Top 12 ==='; \
             Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notin @('127.0.0.1','::1','0.0.0.0','::') } | \
                 Group-Object RemoteAddress | Sort-Object Count -Descending | Select-Object -First 12 | ForEach-Object { Write-Output (\"{0,6}  {1}\" -f $_.Count, $_.Name) }; \
             Write-Output ''; Write-Output '=== 4. 对外监听端口 (0.0.0.0 / ::) ==='; \
             Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in @('0.0.0.0','::') } | Sort-Object LocalPort | Select-Object -First 30 LocalAddress, LocalPort, OwningProcess | Format-Table -AutoSize | Out-String; \
             Write-Output '=== 5. 本地 Administrators 组成员 ==='; \
             Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Select-Object Name, ObjectClass, PrincipalSource | Format-Table -AutoSize | Out-String; \
             Write-Output '=== 6. 防火墙状态 ==='; \
             Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled, DefaultInboundAction | Format-Table -AutoSize | Out-String"
                .into(),
        ),
        "java_ps" => (
            "Java 进程与监听端口总览",
            "$procs = Get-CimInstance Win32_Process -Filter \"Name='java.exe' OR Name='javaw.exe'\" -ErrorAction SilentlyContinue; \
             if (-not $procs) { Write-Output '(当前无运行中的 Java 进程)' } else { \
                 foreach ($p in $procs) { \
                     $mb = [math]::Round($p.WorkingSetSize / 1MB, 1); \
                     Write-Output \"PID=$($p.ProcessId) RSS=${mb}MB CMD=$($p.CommandLine)\" \
                 } \
             }"
                .into(),
        ),
        "net_probe" => {
            let (host, port) = validate_net_probe_target(path.unwrap_or(""))?;
            (
                "远端网络连通性拨测 (TCP)",
                format!(
                    "$h = {}; $pt = {port}; \
                     Write-Output \"目标: $h`:$pt\"; \
                     $c = New-Object System.Net.Sockets.TcpClient; \
                     try {{ \
                         $ar = $c.BeginConnect($h, $pt, $null, $null); \
                         if ($ar.AsyncWaitHandle.WaitOne(4000, $false) -and $c.Connected) {{ \
                             $c.EndConnect($ar); Write-Output '结果: 连通正常 (TCP handshake OK)'; exit 0 \
                         }} else {{ Write-Output '结果: 无法连通 (超时或被拒绝)'; exit 1 }} \
                     }} catch {{ Write-Output \"结果: 无法连通 ($($_.Exception.Message))\"; exit 1 }} finally {{ $c.Close() }}",
                    powershell_single_quote(&host)
                ),
            )
        }
        "custom" => {
            if !sec.allow_remote_exec || !sec.allow_inline_scripts {
                return Err(MavltBackupError::Security(
                    "自定义运维命令已被安全策略禁用（security.allow_remote_exec / allow_inline_scripts = false）"
                        .into(),
                ));
            }
            let raw = custom_cmd.unwrap_or("").trim();
            if raw.is_empty() {
                return Err(MavltBackupError::Validation("请输入要执行的 PowerShell 运维命令".into()));
            }
            if raw.len() > 2048 {
                return Err(MavltBackupError::Validation("自定义命令长度不能超过 2048 字节".into()));
            }
            if raw.bytes().any(|b| b == 0) {
                return Err(MavltBackupError::Security("命令不能包含 NUL 字节".into()));
            }
            audit_dangerous_windows_ops_command_with_options(raw, sec.block_rm_wildcard_or_relative)?;
            ("安全 PowerShell 运维命令执行", format!("{raw}\n; if (-not $?) {{ if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }} else {{ exit 1 }} }} elseif ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}"))
        }
        other => {
            return Err(MavltBackupError::Validation(format!(
                "unsupported diagnostic action '{other}'"
            )));
        }
    };

    let res = conn
        .exec_powershell(&ps, Duration::from_secs(30), cancel)
        .await?;

    Ok(DiagnosticResult {
        action: action.to_string(),
        title: title.to_string(),
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}
