//! Live Windows Server telemetry collection and Event 4625 / OpenSSH security-pulse radar.
//!
//! Emits the exact same `===MVB_*===` wire protocol consumed by `parse_server_metrics` so
//! charts, SQLite metric trends, and `ServerMonitor` anti-attack patrol work seamlessly
//! across mixed Linux + Windows fleets.

use crate::error::Result;
use crate::ssh::client::ConnectedSftp;
use crate::ssh::ops::{parse_server_metrics, ServerMetrics};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const WINDOWS_METRICS_PROBE_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem

Write-Output '===MVB_HOST==='
if ($cs.Name) { Write-Output $cs.Name } else { Write-Output $env:COMPUTERNAME }

Write-Output '===MVB_OS==='
if ($os.Caption) {
    $cap = ($os.Caption -replace 'Microsoft\s+', '').Trim()
    if ($os.BuildNumber) { Write-Output "$cap (Build $($os.BuildNumber))" } else { Write-Output $cap }
} else {
    Write-Output 'Windows Server'
}

Write-Output '===MVB_KERNEL==='
if ($os.Version) { Write-Output "NT $($os.Version)" } else { Write-Output 'Windows NT' }

Write-Output '===MVB_ARCH==='
if ($os.OSArchitecture) { Write-Output $os.OSArchitecture } else { Write-Output $env:PROCESSOR_ARCHITECTURE }

Write-Output '===MVB_IP==='
Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
    $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.PrefixOrigin -ne 'WellKnown'
} | Select-Object -ExpandProperty IPAddress -Unique | Select-Object -First 6 | ForEach-Object { Write-Output $_ }

Write-Output '===MVB_UPTIME==='
if ($os.LastBootUpTime) {
    $up = [int64]((Get-Date) - $os.LastBootUpTime).TotalSeconds
    if ($up -lt 0) { $up = 0 }
    Write-Output $up
}

Write-Output '===MVB_LOAD==='
Write-Output '0.00 0.00 0.00'

Write-Output '===MVB_CORES==='
$cores = if ($cs.NumberOfLogicalProcessors) { [int]$cs.NumberOfLogicalProcessors } else { [int]$env:NUMBER_OF_PROCESSORS }
if ($cores -lt 1) { $cores = 1 }
Write-Output $cores

Write-Output '===MVB_CPU==='
$cpuPct = $null
try {
    $pPerf = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
    if ($null -ne $pPerf.PercentProcessorTime) { $cpuPct = [math]::Round([double]$pPerf.PercentProcessorTime, 1) }
} catch {}
if ($null -eq $cpuPct) {
    $lp = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
    if ($null -ne $lp) { $cpuPct = [math]::Round([double]$lp, 1) }
}
if ($null -ne $cpuPct) {
    if ($cpuPct -lt 0) { $cpuPct = 0.0 }
    if ($cpuPct -gt 100) { $cpuPct = 100.0 }
    Write-Output ([string]::Format([System.Globalization.CultureInfo]::InvariantCulture, '{0:F1}', $cpuPct))
    $idle = [math]::Max(0.0, 100.0 - $cpuPct)
    Write-Output ([string]::Format([System.Globalization.CultureInfo]::InvariantCulture, 'DETAIL|{0:F1}|0.0|0.0|0.0|{1:F1}', $cpuPct, $idle))
}

Write-Output '===MVB_MEM==='
$memTotal = if ($os.TotalVisibleMemorySize) { [uint64]$os.TotalVisibleMemorySize } else { 0 }
$memFree = if ($os.FreePhysicalMemory) { [uint64]$os.FreePhysicalMemory } else { 0 }
$pf = Get-CimInstance Win32_PageFileUsage
$swapTotal = 0
$swapUsed = 0
foreach ($p in $pf) {
    $swapTotal += ([uint64]$p.AllocatedBaseSize * 1024)
    $swapUsed += ([uint64]$p.CurrentUsage * 1024)
}
$swapFree = if ($swapTotal -ge $swapUsed) { $swapTotal - $swapUsed } else { 0 }
Write-Output "MemTotal: $memTotal"
Write-Output "MemAvailable: $memFree"
Write-Output "MemFree: $memFree"
Write-Output "Buffers: 0"
Write-Output "Cached: 0"
Write-Output "SwapTotal: $swapTotal"
Write-Output "SwapFree: $swapFree"

Write-Output '===MVB_DISK==='
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
    $totKb = [uint64]([math]::Floor([double]$_.Size / 1024))
    $freeKb = [uint64]([math]::Floor([double]$_.FreeSpace / 1024))
    if ($totKb -gt 0) {
        $usedKb = if ($totKb -ge $freeKb) { $totKb - $freeKb } else { 0 }
        $pct = [int][math]::Round(($usedKb * 100.0) / $totKb)
        $fs = if ($_.FileSystem) { $_.FileSystem } else { 'NTFS' }
        Write-Output "$fs $totKb $usedKb $freeKb $pct% $($_.DeviceID)\"
    }
}

Write-Output '===MVB_DISKIO==='
$perf = Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
if ($perf) {
    $rSec = [uint64]([math]::Floor([double]$perf.DiskReadBytesPersec / 512))
    $wSec = [uint64]([math]::Floor([double]$perf.DiskWriteBytesPersec / 512))
    Write-Output "TOTAL|$rSec|$wSec"
}

Write-Output '===MVB_PROCS==='
$memTotalBytes = [double]$memTotal * 1024.0
if ($memTotalBytes -le 0) { $memTotalBytes = 1.0 }
$procCpuMap = @{}
try {
    Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -ErrorAction Stop | ForEach-Object {
        if ($_.IDProcess -gt 0 -and $_.Name -notin @('_Total','Idle')) {
            $procCpuMap[[int]$_.IDProcess] = [math]::Min(99.9, [math]::Round(([double]$_.PercentProcessorTime / $cores), 1))
        }
    }
} catch {}
$allProcs = Get-Process | Where-Object { $_.Id -gt 0 } | ForEach-Object {
    $cv = if ($procCpuMap.ContainsKey($_.Id)) { [double]$procCpuMap[$_.Id] } else { 0.0 }
    [PSCustomObject]@{ Id = $_.Id; ProcessName = $_.ProcessName; WorkingSet64 = $_.WorkingSet64; CpuPct = $cv }
}
$allProcs | Sort-Object CpuPct -Descending | Select-Object -First 10 | ForEach-Object {
    $mp = [math]::Round(([double]$_.WorkingSet64 * 100.0) / $memTotalBytes, 1)
    Write-Output ([string]::Format([System.Globalization.CultureInfo]::InvariantCulture, '{0} SYSTEM {1:F1} {2:F1} {3}', $_.Id, $_.CpuPct, $mp, $_.ProcessName))
}

Write-Output '===MVB_PROCS_MEM==='
$allProcs | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 | ForEach-Object {
    $mp = [math]::Round(([double]$_.WorkingSet64 * 100.0) / $memTotalBytes, 1)
    Write-Output ([string]::Format([System.Globalization.CultureInfo]::InvariantCulture, '{0} SYSTEM {1:F1} {2:F1} {3}', $_.Id, $_.CpuPct, $mp, $_.ProcessName))
}

Write-Output '===MVB_DOCKER==='
if (Get-Command docker -ErrorAction SilentlyContinue) {
    docker ps -a --format '{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}' 2>$null | Select-Object -First 30
} else {
    Write-Output 'NO_DOCKER'
}

Write-Output '===MVB_SYSTEMD==='
$stoppedAuto = (Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State!='Running'" | Where-Object {
    $_.Name -notin @('sppsvc','MapsBroker','edgeupdate','gupdate','WbioSrvc','RemoteRegistry','CDPSvc','DoSvc','BITS')
} | Measure-Object).Count
Write-Output $stoppedAuto

Write-Output '===MVB_NET==='
Get-NetAdapterStatistics | Select-Object -First 16 | ForEach-Object {
    $n = ($_.Name -replace '\|', '_').Trim()
    $rxb = [uint64]$_.ReceivedBytes
    $rxp = [uint64]$_.ReceivedUnicastPackets
    $rxe = [uint64]$_.InboundPacketErrors
    $rxd = [uint64]$_.InboundDiscardedPackets
    $txb = [uint64]$_.SentBytes
    $txp = [uint64]$_.SentUnicastPackets
    $txe = [uint64]$_.OutboundPacketErrors
    $txd = [uint64]$_.OutboundDiscardedPackets
    Write-Output "$n|$rxb|$rxp|$rxe|$rxd|$txb|$txp|$txe|$txd"
}

Write-Output '===MVB_TCP==='
$conns = Get-NetTCPConnection
$est = ($conns | Where-Object State -eq 'Established' | Measure-Object).Count
$syn = ($conns | Where-Object State -eq 'SynReceived' | Measure-Object).Count
$tw  = ($conns | Where-Object State -eq 'TimeWait' | Measure-Object).Count
$lst = ($conns | Where-Object State -eq 'Listen' | Measure-Object).Count
$cw  = ($conns | Where-Object State -eq 'CloseWait' | Measure-Object).Count
Write-Output "COUNTS|$est|$syn|$tw|$lst|$cw"
$conns | Where-Object { $_.State -eq 'Established' -and $_.RemoteAddress -notin @('127.0.0.1','::1','0.0.0.0','::') } |
    Group-Object RemoteAddress | Sort-Object Count -Descending | Select-Object -First 8 |
    ForEach-Object { Write-Output "$($_.Count)|$($_.Name)" }

Write-Output '===MVB_PORTS==='
$pidMap = @{}
foreach ($pr in $allProcs) { $pidMap[[int]$pr.Id] = $pr.ProcessName }
$conns | Where-Object State -eq 'Listen' | Select-Object -First 32 | ForEach-Object {
    $addr = $_.LocalAddress
    if ($addr -match ':') { $addr = "[$addr]" }
    $pname = $pidMap[[int]$_.OwningProcess]
    if (-not $pname) { $pname = "pid:$($_.OwningProcess)" }
    Write-Output "tcp|${addr}:$($_.LocalPort)|users:((""$pname"",pid=$($_.OwningProcess)))"
}

Write-Output '===MVB_SEC==='
$since = (Get-Date).AddHours(-24)
$failCount = 0
$ipHits = @{}
try {
    $ev4625 = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4625; StartTime=$since } -MaxEvents 1500 -ErrorAction SilentlyContinue
    foreach ($e in $ev4625) {
        $failCount++
        if ($e.Properties.Count -ge 20) {
            $ip = [string]$e.Properties[19].Value
            if ($ip -match '^\d{1,3}(\.\d{1,3}){3}$' -and $ip -ne '127.0.0.1') {
                $ipHits[$ip] = [int]$ipHits[$ip] + 1
            }
        }
    }
} catch {}
try {
    $evSsh = Get-WinEvent -FilterHashtable @{ LogName='OpenSSH/Operational'; StartTime=$since } -MaxEvents 1000 -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'Failed password|Invalid user|Failed publickey' }
    foreach ($e in $evSsh) {
        $failCount++
        if ($e.Message -match '(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})') {
            $ip = $Matches[1]
            if ($ip -ne '127.0.0.1') { $ipHits[$ip] = [int]$ipHits[$ip] + 1 }
        }
    }
} catch {}
Write-Output "SSH_FAIL_24H|$failCount"
$ipHits.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 8 | ForEach-Object {
    Write-Output "SSH_IP|$($_.Key)|$($_.Value)"
}
try {
    $qu = query user 2>$null
    $qu | Select-Object -Skip 1 -First 8 | ForEach-Object {
        $l = ($_ -replace '\s+', ' ').Trim()
        if ($l) { Write-Output "WHO|$l" }
    }
} catch {}
$fwOn = (Get-NetFirewallProfile | Where-Object Enabled -eq $true | Measure-Object).Count
if ($fwOn -ge 3) {
    Write-Output 'FAIL2BAN|active'
} elseif ($fwOn -gt 0) {
    Write-Output 'FAIL2BAN|partial'
} else {
    Write-Output 'FAIL2BAN|inactive'
}
"#;

/// Executes the read-only Windows PowerShell telemetry probe over SSH and parses structured metrics.
pub async fn collect_windows_server_metrics(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<ServerMetrics> {
    let start = Instant::now();
    let res = conn
        .exec_powershell(
            WINDOWS_METRICS_PROBE_SCRIPT,
            Duration::from_secs(25),
            cancel,
        )
        .await?;
    let latency_ms = start.elapsed().as_millis() as u64;
    let mut metrics = parse_server_metrics(&res.stdout);
    if metrics.os_pretty == "Linux / Unix" {
        metrics.os_pretty = "Windows Server".into();
    }
    metrics.latency_ms = latency_ms;
    metrics.host_key = conn.host_key.clone();
    Ok(metrics)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_windows_metrics_fixture() {
        let sample = r#"
===MVB_HOST===
WIN-ERP-01
===MVB_OS===
Windows Server 2022 Standard (Build 20348)
===MVB_KERNEL===
NT 10.0.20348
===MVB_ARCH===
64-bit
===MVB_IP===
192.0.2.50
===MVB_UPTIME===
86400
===MVB_LOAD===
0.00 0.00 0.00
===MVB_CORES===
8
===MVB_CPU===
24.5
DETAIL|24.5|0.0|0.0|0.0|75.5
===MVB_MEM===
MemTotal: 16777216
MemAvailable: 8388608
MemFree: 8388608
Buffers: 0
Cached: 0
SwapTotal: 4194304
SwapFree: 3145728
===MVB_DISK===
NTFS 104857600 52428800 52428800 50% C:\
NTFS 524288000 419430400 104857600 80% D:\
===MVB_DISKIO===
TOTAL|1000|2000
===MVB_PROCS===
1204 SYSTEM 12.5 18.2 sqlservr
===MVB_PROCS_MEM===
1204 SYSTEM 12.5 18.2 sqlservr
===MVB_DOCKER===
NO_DOCKER
===MVB_SYSTEMD===
1
===MVB_NET===
Ethernet0|1048576|1000|0|0|2097152|2000|0|0
===MVB_TCP===
COUNTS|42|2|15|18|0
25|198.51.100.7
===MVB_PORTS===
tcp|0.0.0.0:3389|users:(("svchost",pid=912))
tcp|0.0.0.0:1433|users:(("sqlservr",pid=1204))
===MVB_SEC===
SSH_FAIL_24H|260
SSH_IP|203.0.113.99|195
WHO|Administrator rdp-tcp#1 2 Active
FAIL2BAN|active
"#;
        let m = parse_server_metrics(sample);
        assert_eq!(m.hostname, "WIN-ERP-01");
        assert!(m.os_pretty.contains("Windows Server 2022"));
        assert_eq!(m.cpu_cores, 8);
        assert_eq!(m.cpu_usage_pct, Some(24.5));
        assert_eq!(m.mem_total_mb, 16384);
        assert_eq!(m.disks.len(), 2);
        assert_eq!(m.disks[0].mount, "D:\\");
        assert_eq!(m.systemd_failed, Some(1));
        assert_eq!(m.security_pulse.ssh_failed_24h, 260);
        assert_eq!(m.security_pulse.ssh_fail_top_ips[0].ip, "203.0.113.99");
        assert_eq!(m.listening_ports.len(), 2);
        assert_eq!(m.listening_ports[0].port, 1433);
        assert_eq!(m.listening_ports[0].process, "sqlservr");
        assert!(m.alerts.iter().any(|a| a.code == "ssh_bruteforce"));
    }
}
