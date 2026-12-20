use crate::config::SecurityConfig;
use crate::error::{MavltBackupError, Result};
use crate::security::exec_guard::{audit_dangerous_ops_command, redact_exec_output};
use crate::ssh::client::{ConnectedSftp, HostKeyInfo};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize)]
pub struct DiskUsage {
    pub filesystem: String,
    pub mount: String,
    pub total_kb: u64,
    pub used_kb: u64,
    pub avail_kb: u64,
    pub use_pct: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessInfo {
    pub pid: String,
    pub user: String,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub command: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DockerContainerInfo {
    pub name: String,
    pub image: String,
    pub status: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetIfaceMetric {
    pub iface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_drop: u64,
    pub tx_drop: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpHit {
    pub ip: String,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerAnomalyAlert {
    pub level: String, // "err" | "warn"
    pub code: String,
    pub title: String,
    pub detail: String,
    pub suggestion: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ServerSecurityPulse {
    pub ssh_failed_24h: u32,
    pub ssh_fail_top_ips: Vec<IpHit>,
    pub conn_top_ips: Vec<IpHit>,
    pub active_sessions: Vec<String>,
    pub fail2ban_status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemdServiceInfo {
    pub name: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerMetrics {
    pub hostname: String,
    pub os_pretty: String,
    pub kernel: String,
    pub arch: String,
    pub ip_addrs: Vec<String>,
    pub uptime_secs: Option<u64>,
    pub uptime_human: String,
    pub load_avg: [f64; 3],
    pub cpu_cores: u32,
    pub cpu_usage_pct: Option<f64>,
    pub mem_total_mb: u64,
    pub mem_used_mb: u64,
    pub mem_avail_mb: u64,
    pub mem_usage_pct: f64,
    pub swap_total_mb: u64,
    pub swap_used_mb: u64,
    pub disks: Vec<DiskUsage>,
    pub top_processes: Vec<ProcessInfo>,
    pub docker_running: Option<usize>,
    pub docker_total: Option<usize>,
    pub docker_containers: Vec<DockerContainerInfo>,
    pub systemd_failed: Option<usize>,
    pub net_ifaces: Vec<NetIfaceMetric>,
    pub net_total_rx_bytes: u64,
    pub net_total_tx_bytes: u64,
    pub tcp_established: u32,
    pub tcp_syn_recv: u32,
    pub tcp_time_wait: u32,
    pub security_pulse: ServerSecurityPulse,
    pub alerts: Vec<ServerAnomalyAlert>,
    pub collected_at: DateTime<Utc>,
    pub latency_ms: u64,
    pub host_key: Option<HostKeyInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticResult {
    pub action: String,
    pub title: String,
    pub exit_code: u32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub executed_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredLogFile {
    pub path: String,
    pub label: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct JavaAppInfo {
    pub pid: u32,
    pub name: String,
    pub user: String,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub rss_mb: u64,
    pub uptime: String,
    pub heap_args: String,
    pub cwd: String,
    pub ports: Vec<u16>,
    pub systemd_unit: Option<String>,
    pub log_files: Vec<DiscoveredLogFile>,
    pub command_brief: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredService {
    pub name: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredDockerLog {
    pub name: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerLogSources {
    pub has_journalctl: bool,
    pub services: Vec<DiscoveredService>,
    pub app_logs: Vec<DiscoveredLogFile>,
    pub files: Vec<DiscoveredLogFile>,
    pub docker_containers: Vec<DiscoveredDockerLog>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerLogResponse {
    pub kind: String,
    pub target: String,
    pub title: String,
    pub lines_requested: usize,
    pub line_count: usize,
    pub content: String,
    pub exit_code: u32,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

const LOG_SOURCES_PROBE_SCRIPT: &str = r#"
echo "===MVB_JCTL==="
if command -v journalctl >/dev/null 2>&1; then echo "1"; else echo "0"; fi
echo "===MVB_SVCS==="
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-units --type=service --state=failed --no-legend --no-pager 2>/dev/null | awk '{sub(/\.service$/, "", $1); if ($1 != "") print $1 "|failed"}' | head -n 10
  systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{sub(/\.service$/, "", $1); if ($1 != "") print $1 "|active"}' | head -n 24
fi
echo "===MVB_APP_FILES==="
ps -eo pid=,comm=,args= 2>/dev/null | awk '
  $2 ~ /^(java|node|python|python3|gunicorn|uvicorn|dotnet|php-fpm)$/ || $3 ~ /\/java$/ { print $1 }
' | head -n 16 | while IFS= read -r pid; do
  [ -n "$pid" ] || continue
  [ -d "/proc/$pid/fd" ] || continue
  for fd in /proc/"$pid"/fd/*; do
    [ -e "$fd" ] || continue
    bn="${fd##*/}"
    tgt=$(readlink -f "$fd" 2>/dev/null || true)
    [ -n "$tgt" ] || continue
    case "$tgt" in
      /dev/*|/proc/*|/sys/*|*\(deleted\)) continue ;;
    esac
    if [ -f "$tgt" ] && [ -r "$tgt" ]; then
      case "$tgt" in
        *.log|*.out|*/catalina.out|*/nohup.out)
          sz=$(wc -c < "$tgt" 2>/dev/null | tr -d ' ')
          printf '%s|%s\n' "$tgt" "${sz:-0}"
          ;;
        *)
          if [ "$bn" = "1" ] || [ "$bn" = "2" ]; then
            sz=$(wc -c < "$tgt" 2>/dev/null | tr -d ' ')
            printf '%s|%s\n' "$tgt" "${sz:-0}"
          fi
          ;;
      esac
    fi
  done
  cwd=$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)
  if [ -n "$cwd" ] && [ -d "$cwd/logs" ]; then
    find "$cwd/logs" -maxdepth 2 -type f \( -name '*.log' -o -name '*.out' \) -readable 2>/dev/null | head -n 6 | while IFS= read -r fp; do
      sz=$(wc -c < "$fp" 2>/dev/null | tr -d ' ')
      printf '%s|%s\n' "$fp" "${sz:-0}"
    done
  fi
done
for root in /opt /srv /data /home /www/wwwlogs; do
  [ -d "$root" ] || continue
  find "$root" -maxdepth 3 -type f \( -name '*.log' -o -name 'catalina.out' -o -name 'nohup.out' \) -readable -mtime -14 2>/dev/null | head -n 12 | while IFS= read -r fp; do
    sz=$(wc -c < "$fp" 2>/dev/null | tr -d ' ')
    printf '%s|%s\n' "$fp" "${sz:-0}"
  done
done
echo "===MVB_FILES==="
for p in /var/log/syslog /var/log/messages /var/log/auth.log /var/log/secure /var/log/kern.log /var/log/cron /var/log/dmesg /var/log/nginx/error.log /var/log/nginx/access.log /var/log/mysql/error.log /var/log/mysqld.log /var/log/mariadb/mariadb.log /var/log/postgresql/postgresql.log /var/log/redis/redis-server.log /var/log/ufw.log /var/log/dpkg.log /var/log/yum.log; do
  if [ -f "$p" ] && [ -r "$p" ]; then
    sz=$(wc -c < "$p" 2>/dev/null | tr -d ' ')
    printf '%s|%s\n' "$p" "${sz:-0}"
  fi
done
if [ -d /var/log ]; then
  find /var/log -maxdepth 2 -type f -name '*.log' -readable 2>/dev/null | head -n 20 | while IFS= read -r fp; do
    sz=$(wc -c < "$fp" 2>/dev/null | tr -d ' ')
    printf '%s|%s\n' "$fp" "${sz:-0}"
  done
fi
echo "===MVB_DOCKER==="
if command -v docker >/dev/null 2>&1; then
  docker ps -a --format '{{.Names}}|{{.State}}' 2>/dev/null | head -n 25
fi
"#;

/// Probes available systemd services, readable `/var/log` files, and Docker containers on the host.
pub async fn discover_server_log_sources(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<ServerLogSources> {
    let res = conn
        .exec_remote(
            "sh -s",
            Some(LOG_SOURCES_PROBE_SCRIPT.as_bytes()),
            Duration::from_secs(15),
            cancel,
        )
        .await?;
    Ok(parse_log_sources(&res.stdout))
}

pub fn parse_log_sources(raw: &str) -> ServerLogSources {
    let mut section = "";
    let mut has_journalctl = false;
    let mut services = Vec::new();
    let mut seen_svcs = std::collections::HashSet::new();
    let mut app_logs = Vec::new();
    let mut seen_app_files = std::collections::HashSet::new();
    let mut files = Vec::new();
    let mut seen_files = std::collections::HashSet::new();
    let mut docker_containers = Vec::new();

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("===MVB_") && t.ends_with("===") {
            section = t.trim_start_matches("===MVB_").trim_end_matches("===");
            continue;
        }
        match section {
            "JCTL" => {
                if t == "1" {
                    has_journalctl = true;
                }
            }
            "SVCS" => {
                if let Some((name, st)) = t.split_once('|') {
                    let clean = name.trim();
                    if !clean.is_empty()
                        && clean
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':'))
                        && seen_svcs.insert(clean.to_string())
                    {
                        services.push(DiscoveredService {
                            name: clean.to_string(),
                            state: st.trim().to_string(),
                        });
                    }
                }
            }
            "APP_FILES" => {
                if let Some((path, sz_s)) = t.split_once('|') {
                    let p = path.trim();
                    if p.starts_with('/')
                        && !p.starts_with("/var/log/")
                        && crate::ssh::sftp_ops::guard_sensitive_read_path(p).is_ok()
                        && seen_app_files.insert(p.to_string())
                    {
                        app_logs.push(DiscoveredLogFile {
                            path: p.to_string(),
                            label: compact_log_label(p),
                            size_bytes: sz_s.trim().parse::<u64>().unwrap_or(0),
                        });
                    }
                }
            }
            "FILES" => {
                if let Some((path, sz_s)) = t.split_once('|') {
                    let p = path.trim();
                    if p.starts_with('/')
                        && crate::ssh::sftp_ops::guard_sensitive_read_path(p).is_ok()
                        && seen_files.insert(p.to_string())
                    {
                        let label = p
                            .strip_prefix("/var/log/")
                            .unwrap_or(p)
                            .to_string();
                        files.push(DiscoveredLogFile {
                            path: p.to_string(),
                            label,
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

    ServerLogSources {
        has_journalctl,
        services,
        app_logs,
        files,
        docker_containers,
    }
}

fn compact_log_label(path: &str) -> String {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match segs.len() {
        0 => path.to_string(),
        1 => segs[0].to_string(),
        2 => format!("{}/{}", segs[0], segs[1]),
        n => {
            if matches!(segs[n - 2], "logs" | "log") && n >= 3 {
                format!("{}/{}", segs[n - 3], segs[n - 1])
            } else {
                format!("{}/{}", segs[n - 2], segs[n - 1])
            }
        }
    }
}

/// Scans a remote directory (bounded maxdepth 3) for readable log/archive files sorted by most recently modified.
pub async fn scan_remote_log_dir(
    conn: &ConnectedSftp,
    dir: &str,
    cancel: &CancellationToken,
) -> Result<Vec<DiscoveredLogFile>> {
    let clean = crate::ssh::sftp_ops::normalize_remote_path(dir)?;
    crate::ssh::sftp_ops::guard_sensitive_read_path(&clean)?;
    let q = shell_single_quote(&clean);
    let cmd = format!(
        "if [ ! -d {q} ]; then echo '__NOT_DIR__'; exit 0; fi; \
         find {q} -maxdepth 3 -type f \\( -name '*.log' -o -name '*.out' -o -name '*.log.*' -o -name '*.gz' \\) -readable -printf '%T@|%s|%p\\n' 2>/dev/null | sort -t'|' -k1,1nr | head -n 40 | cut -d'|' -f2- \
         || find {q} -maxdepth 3 -type f \\( -name '*.log' -o -name '*.out' -o -name '*.gz' \\) -readable 2>/dev/null | head -n 40 | while IFS= read -r fp; do sz=$(wc -c < \"$fp\" 2>/dev/null | tr -d ' '); printf '%s|%s\\n' \"${{sz:-0}}\" \"$fp\"; done"
    );
    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(15), cancel)
        .await?;
    if res.stdout.trim() == "__NOT_DIR__" {
        return Err(MavltBackupError::Validation(format!(
            "目录不存在或不可访问：{clean}"
        )));
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let prefix = if clean.ends_with('/') {
        clean.clone()
    } else {
        format!("{clean}/")
    };
    for line in res.stdout.lines() {
        let Some((sz_s, p)) = line.trim().split_once('|') else {
            continue;
        };
        let p = p.trim();
        if !p.starts_with('/')
            || crate::ssh::sftp_ops::guard_sensitive_read_path(p).is_err()
            || !seen.insert(p.to_string())
        {
            continue;
        }
        let label = p
            .strip_prefix(&prefix)
            .map(str::to_string)
            .unwrap_or_else(|| compact_log_label(p));
        out.push(DiscoveredLogFile {
            path: p.to_string(),
            label,
            size_bytes: sz_s.trim().parse::<u64>().unwrap_or(0),
        });
    }
    Ok(out)
}

/// Validates and reads a remote server log from `journal`, `file` (including `.gz` rotated logs), `docker`, or `dmesg`.
/// Applies strict path/identifier validation, bounded line limits, optional safe grep filter with stack-trace context,
/// and inline credential redaction.
#[allow(clippy::too_many_arguments)]
pub async fn read_server_log(
    conn: &ConnectedSftp,
    kind: &str,
    target: &str,
    lines: usize,
    keyword: Option<&str>,
    level: Option<&str>,
    before_lines: usize,
    after_lines: usize,
    cancel: &CancellationToken,
) -> Result<ServerLogResponse> {
    let n = lines.clamp(20, 1000);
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
    let before = before_lines.min(20);
    let after = after_lines.min(50);
    let has_filter = kw.is_some() || lv.is_some();

    let (title, base_cmd, clean_target): (String, String, String) = match kind {
        "journal" => {
            let t = target.trim();
            match t {
                "" | "system" => (
                    "系统日志 (journalctl)".into(),
                    if has_filter {
                        "journalctl --no-pager -n 4000 2>&1".into()
                    } else {
                        format!("journalctl --no-pager -n {n} 2>&1")
                    },
                    "system".into(),
                ),
                "errors" => (
                    "系统错误日志 (priority >= err)".into(),
                    if kw.is_some() {
                        "journalctl --no-pager -p err -n 4000 2>&1".into()
                    } else {
                        format!("journalctl --no-pager -p err -n {n} 2>&1")
                    },
                    "errors".into(),
                ),
                "kernel" => (
                    "内核日志 (journalctl -k)".into(),
                    if has_filter {
                        "journalctl --no-pager -k -n 4000 2>&1".into()
                    } else {
                        format!("journalctl --no-pager -k -n {n} 2>&1")
                    },
                    "kernel".into(),
                ),
                unit => {
                    if unit.len() > 128
                        || unit.starts_with('-')
                        || !unit
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':'))
                    {
                        return Err(MavltBackupError::Validation("非法的 systemd 服务名".into()));
                    }
                    let fetch_n = if has_filter { 4000 } else { n };
                    (
                        format!("服务日志 · {unit}"),
                        format!("journalctl --no-pager -u {} -n {fetch_n} 2>&1", shell_single_quote(unit)),
                        unit.to_string(),
                    )
                }
            }
        }
        "file" => {
            let path = crate::ssh::sftp_ops::normalize_remote_path(target)?;
            if path == "/" || path == "." {
                return Err(MavltBackupError::Validation("请指定具体的日志文件路径".into()));
            }
            crate::ssh::sftp_ops::guard_sensitive_read_path(&path)?;
            let q = shell_single_quote(&path);
            let is_gz = path.to_ascii_lowercase().ends_with(".gz");
            let fetch_n = if has_filter { 8000 } else { n };
            let cmd = if is_gz {
                format!("(gzip -dc -- {q} 2>&1 || zcat -- {q} 2>&1) | tail -n {fetch_n}")
            } else {
                format!("tail -n {fetch_n} -- {q} 2>&1")
            };
            let prefix = if is_gz { "归档日志(gz)" } else { "文件" };
            (format!("{prefix} · {path}"), cmd, path)
        }
        "docker" => {
            let cname = target.trim();
            if cname.is_empty()
                || cname.len() > 128
                || cname.starts_with('-')
                || !cname
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                return Err(MavltBackupError::Validation("非法的 Docker 容器名称".into()));
            }
            let fetch_n = if has_filter { 4000 } else { n };
            (
                format!("容器 · {cname}"),
                format!("docker logs --tail {fetch_n} -- {} 2>&1", shell_single_quote(cname)),
                cname.to_string(),
            )
        }
        "dmesg" => (
            "内核消息 (dmesg)".into(),
            if has_filter {
                "(dmesg -T 2>/dev/null || dmesg 2>&1) | tail -n 4000".into()
            } else {
                format!("(dmesg -T 2>/dev/null || dmesg 2>&1) | tail -n {n}")
            },
            "dmesg".into(),
        ),
        other => {
            return Err(MavltBackupError::Validation(format!(
                "不支持的日志来源类型 '{other}'"
            )));
        }
    };

    let mut pipeline = base_cmd;
    if let Some(ref level_str) = lv {
        let (pat, eff_b, eff_a) = match level_str.as_str() {
            "stack" => (
                "exception|outofmemoryerror|stackoverflowerror|caused by:|\\[error\\]| error |fatal|panic|traceback",
                if before == 0 && after == 0 { 3 } else { before },
                if before == 0 && after == 0 { 25 } else { after },
            ),
            "error" => (
                "error|err|fatal|crit|emerg|panic|exception|failed|caused by:|outofmemoryerror",
                before,
                after,
            ),
            "warn" => ("warn|warning|notice", before, after),
            _ => ("", 0, 0),
        };
        if !pat.is_empty() {
            let ctx = format_grep_ctx_flags(eff_b, eff_a);
            pipeline = format!("({pipeline}) | grep -iE {ctx}-- {} || true", shell_single_quote(pat));
        }
    }
    if let Some(k) = kw {
        // Apply context lines on keyword search when no level filter already applied them, or always if requested
        let ctx = format_grep_ctx_flags(before, after);
        pipeline = format!("({pipeline}) | grep -iF {ctx}-- {} || true", shell_single_quote(k));
    }
    if has_filter {
        pipeline = format!("({pipeline}) | tail -n {n}");
    }

    let res = conn
        .exec_remote_with_cap(&pipeline, None, Duration::from_secs(20), 512 * 1024, cancel)
        .await?;
    let redacted = redact_exec_output(&res.stdout);
    let line_count = redacted.lines().count();

    Ok(ServerLogResponse {
        kind: kind.to_string(),
        target: clean_target,
        title,
        lines_requested: n,
        line_count,
        content: redacted,
        exit_code: res.exit_code,
        duration_ms: res.duration_ms,
        truncated: res.stdout_truncated,
    })
}

/// Read-only portable POSIX telemetry probe (Linux primary + macOS/BSD fallback).
const METRICS_PROBE_SCRIPT: &str = r#"
echo "===MVB_HOST==="
hostname 2>/dev/null || uname -n
echo "===MVB_OS==="
if [ -r /etc/os-release ]; then . /etc/os-release 2>/dev/null; printf "%s\n" "${PRETTY_NAME:-${NAME:-Linux}}"; else uname -s; fi
echo "===MVB_KERNEL==="
uname -r 2>/dev/null
echo "===MVB_ARCH==="
uname -m 2>/dev/null
echo "===MVB_IP==="
(hostname -I 2>/dev/null || ip -o -4 addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || ifconfig 2>/dev/null | awk '/inet / && $2 != "127.0.0.1" {print $2}') | tr ' ' '\n' | head -n 6
echo "===MVB_UPTIME==="
if [ -r /proc/uptime ]; then awk '{print int($1)}' /proc/uptime; else uptime 2>/dev/null; fi
echo "===MVB_LOAD==="
if [ -r /proc/loadavg ]; then awk '{print $1, $2, $3}' /proc/loadavg; else uptime 2>/dev/null | sed 's/.*load average[s]*: *//;s/,/ /g'; fi
echo "===MVB_CORES==="
nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1
echo "===MVB_CPU==="
if [ -r /proc/stat ]; then
  read _ a1 b1 c1 d1 e1 f1 g1 h1 _ < /proc/stat
  sleep 0.25 2>/dev/null || sleep 1
  read _ a2 b2 c2 d2 e2 f2 g2 h2 _ < /proc/stat
  t1=$((a1+b1+c1+d1+e1+f1+g1+h1))
  t2=$((a2+b2+c2+d2+e2+f2+g2+h2))
  i1=$((d1+e1))
  i2=$((d2+e2))
  dt=$((t2-t1))
  di=$((i2-i1))
  if [ "$dt" -gt 0 ]; then awk -v dt="$dt" -v di="$di" 'BEGIN {printf "%.1f\n", (dt - di) * 100.0 / dt}'; fi
fi
echo "===MVB_MEM==="
if [ -r /proc/meminfo ]; then
  awk '/^(MemTotal|MemAvailable|MemFree|Buffers|Cached|SwapTotal|SwapFree):/ {print $1, $2}' /proc/meminfo
fi
echo "===MVB_DISK==="
df -P -k 2>/dev/null | tail -n +2
echo "===MVB_PROCS==="
(ps -eo pid=,user=,%cpu=,%mem=,args= --sort=-%cpu 2>/dev/null || ps -eo pid=,user=,%cpu=,%mem=,comm= 2>/dev/null) | head -n 10
echo "===MVB_DOCKER==="
if command -v docker >/dev/null 2>&1; then
  docker ps -a --format '{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}' 2>/dev/null | head -n 30
else
  echo "NO_DOCKER"
fi
echo "===MVB_SYSTEMD==="
if command -v systemctl >/dev/null 2>&1; then
  systemctl --failed --no-legend --no-pager 2>/dev/null | wc -l
else
  echo "NO_SYSTEMD"
fi
echo "===MVB_NET==="
if [ -r /proc/net/dev ]; then
  awk -F'[: ]+' 'NR>2 {
    iface=$1; if (iface=="") { iface=$2; off=1 } else { off=0 }
    if (iface != "" && iface != "lo") {
      printf "%s|%s|%s|%s|%s|%s|%s|%s|%s\n", iface, $(2+off), $(3+off), $(4+off), $(5+off), $(10+off), $(11+off), $(12+off), $(13+off)
    }
  }' /proc/net/dev 2>/dev/null | head -n 16
fi
echo "===MVB_TCP==="
if command -v ss >/dev/null 2>&1; then
  est=$(ss -Htan state established 2>/dev/null | wc -l | tr -d ' ')
  syn=$(ss -Htan state syn-recv 2>/dev/null | wc -l | tr -d ' ')
  tw=$(ss -Htan state time-wait 2>/dev/null | wc -l | tr -d ' ')
  printf "COUNTS|%s|%s|%s\n" "${est:-0}" "${syn:-0}" "${tw:-0}"
  ss -Htan state established 2>/dev/null | awk '{
    ip=$4; sub(/^\[/, "", ip); sub(/\]:[0-9]+$/, "", ip); sub(/:[0-9]+$/, "", ip); sub(/^::ffff:/, "", ip);
    if (ip != "" && ip != "127.0.0.1" && ip != "::1" && ip != "*") c[ip]++
  } END { for (k in c) printf "%d|%s\n", c[k], k }' | sort -rn | head -n 8
fi
echo "===MVB_SEC==="
ssh_log=""
if command -v journalctl >/dev/null 2>&1; then
  ssh_log=$(journalctl -u ssh -u sshd --since "24 hours ago" --no-pager 2>/dev/null | grep -E "Failed password|Invalid user|authentication failure" | tail -n 2000)
fi
if [ -z "$ssh_log" ]; then
  for lf in /var/log/auth.log /var/log/secure; do
    if [ -r "$lf" ]; then
      ssh_log=$(tail -n 3000 "$lf" 2>/dev/null | grep -E "Failed password|Invalid user|authentication failure")
      break
    fi
  done
fi
if [ -n "$ssh_log" ]; then
  cnt=$(printf '%s\n' "$ssh_log" | wc -l | tr -d ' ')
  printf "SSH_FAIL_24H|%s\n" "${cnt:-0}"
  printf '%s\n' "$ssh_log" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -n 8 | awk '{printf "SSH_IP|%s|%s\n", $2, $1}'
else
  echo "SSH_FAIL_24H|0"
fi
who 2>/dev/null | head -n 8 | while IFS= read -r wl; do [ -n "$wl" ] && printf "WHO|%s\n" "$wl"; done
if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files fail2ban.service 2>/dev/null | grep -q fail2ban; then
  printf "FAIL2BAN|%s\n" "$(systemctl is-active fail2ban 2>/dev/null || echo inactive)"
else
  echo "FAIL2BAN|not_installed"
fi
"#;

/// Executes the read-only telemetry probe over an established SSH session and parses structured metrics.
pub async fn collect_server_metrics(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<ServerMetrics> {
    let start = Instant::now();
    let res = conn
        .exec_remote(
            "sh -s",
            Some(METRICS_PROBE_SCRIPT.as_bytes()),
            Duration::from_secs(20),
            cancel,
        )
        .await?;
    let latency_ms = start.elapsed().as_millis() as u64;
    let mut metrics = parse_server_metrics(&res.stdout);
    metrics.latency_ms = latency_ms;
    metrics.host_key = conn.host_key.clone();
    Ok(metrics)
}

pub fn parse_server_metrics(raw: &str) -> ServerMetrics {
    let mut sections: HashMap<String, Vec<String>> = HashMap::new();
    let mut current: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("===MVB_") && trimmed.ends_with("===") {
            let key = trimmed
                .trim_start_matches("===MVB_")
                .trim_end_matches("===")
                .to_string();
            current = Some(key);
            continue;
        }
        if let Some(ref key) = current {
            sections.entry(key.clone()).or_default().push(line.to_string());
        }
    }

    let first_non_empty = |key: &str| -> String {
        sections
            .get(key)
            .and_then(|v| v.iter().find(|s| !s.trim().is_empty()))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };

    let hostname = {
        let h = first_non_empty("HOST");
        if h.is_empty() { "unknown".into() } else { h }
    };
    let os_pretty = {
        let o = first_non_empty("OS");
        if o.is_empty() { "Linux / Unix".into() } else { o }
    };
    let kernel = first_non_empty("KERNEL");
    let arch = first_non_empty("ARCH");

    let ip_addrs: Vec<String> = sections
        .get("IP")
        .map(|lines| {
            lines
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty() && !s.starts_with("127."))
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();

    let uptime_raw = first_non_empty("UPTIME");
    let (uptime_secs, uptime_human) = if let Ok(secs) = uptime_raw.parse::<u64>() {
        (Some(secs), format_uptime_secs(secs))
    } else if !uptime_raw.is_empty() {
        (None, uptime_raw)
    } else {
        (None, "—".into())
    };

    let load_avg = {
        let l = first_non_empty("LOAD");
        let nums: Vec<f64> = l
            .split_whitespace()
            .filter_map(|t| t.trim_matches(',').parse::<f64>().ok())
            .collect();
        [
            nums.first().copied().unwrap_or(0.0),
            nums.get(1).copied().unwrap_or(0.0),
            nums.get(2).copied().unwrap_or(0.0),
        ]
    };

    let cpu_cores = first_non_empty("CORES")
        .parse::<u32>()
        .ok()
        .filter(|&c| c > 0)
        .unwrap_or(1);

    let cpu_usage_pct = first_non_empty("CPU")
        .parse::<f64>()
        .ok()
        .map(|v| (v.clamp(0.0, 100.0) * 10.0).round() / 10.0);

    // Parse /proc/meminfo (in KiB)
    let mut mem_kv: HashMap<String, u64> = HashMap::new();
    if let Some(lines) = sections.get("MEM") {
        for line in lines {
            let mut it = line.split_whitespace();
            if let (Some(k), Some(v)) = (it.next(), it.next()) {
                if let Ok(kb) = v.parse::<u64>() {
                    mem_kv.insert(k.trim_end_matches(':').to_string(), kb);
                }
            }
        }
    }
    let mem_total_kb = mem_kv.get("MemTotal").copied().unwrap_or(0);
    let mem_avail_kb = mem_kv.get("MemAvailable").copied().unwrap_or_else(|| {
        mem_kv.get("MemFree").copied().unwrap_or(0)
            + mem_kv.get("Buffers").copied().unwrap_or(0)
            + mem_kv.get("Cached").copied().unwrap_or(0)
    });
    let mem_used_kb = mem_total_kb.saturating_sub(mem_avail_kb);
    let mem_total_mb = mem_total_kb / 1024;
    let mem_used_mb = mem_used_kb / 1024;
    let mem_avail_mb = mem_avail_kb / 1024;
    let mem_usage_pct = if mem_total_kb > 0 {
        ((mem_used_kb as f64 * 100.0 / mem_total_kb as f64) * 10.0).round() / 10.0
    } else {
        0.0
    };

    let swap_total_kb = mem_kv.get("SwapTotal").copied().unwrap_or(0);
    let swap_free_kb = mem_kv.get("SwapFree").copied().unwrap_or(0);
    let swap_total_mb = swap_total_kb / 1024;
    let swap_used_mb = swap_total_kb.saturating_sub(swap_free_kb) / 1024;

    // Parse `df -P -k` (POSIX guaranteed 6 columns: Filesystem 1024-blocks Used Available Capacity Mounted on)
    let mut disks = Vec::new();
    if let Some(lines) = sections.get("DISK") {
        for line in lines {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 6 {
                continue;
            }
            let fs = parts[0];
            let mount = parts[5..].join(" ");
            // Filter pseudo / tiny virtual mounts to keep disk list clean
            if matches!(
                fs,
                "tmpfs" | "devtmpfs" | "udev" | "overlay" | "shm" | "devfs" | "map"
            ) || fs.starts_with("tmpfs")
                || mount.starts_with("/dev")
                || mount.starts_with("/run")
                || mount.starts_with("/sys")
                || mount.starts_with("/proc")
                || mount.starts_with("/snap")
                || mount.starts_with("/System/Volumes/VM")
            {
                continue;
            }
            let Ok(total_kb) = parts[1].parse::<u64>() else {
                continue;
            };
            if total_kb == 0 {
                continue;
            }
            let used_kb = parts[2].parse::<u64>().unwrap_or(0);
            let avail_kb = parts[3].parse::<u64>().unwrap_or(0);
            let use_pct = parts[4]
                .trim_end_matches('%')
                .parse::<u32>()
                .unwrap_or_else(|_| ((used_kb as f64 * 100.0) / total_kb as f64).round() as u32);
            disks.push(DiskUsage {
                filesystem: fs.to_string(),
                mount,
                total_kb,
                used_kb,
                avail_kb,
                use_pct: use_pct.min(100),
            });
        }
    }
    disks.sort_by(|a, b| b.use_pct.cmp(&a.use_pct).then_with(|| a.mount.cmp(&b.mount)));

    // Parse top processes
    let mut top_processes = Vec::new();
    if let Some(lines) = sections.get("PROCS") {
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.splitn(5, char::is_whitespace).collect();
            // split_whitespace handles multiple consecutive spaces better
            let mut toks = trimmed.split_whitespace();
            let (Some(pid), Some(user), Some(cpu_s), Some(mem_s)) =
                (toks.next(), toks.next(), toks.next(), toks.next())
            else {
                continue;
            };
            let cmd_rest: Vec<&str> = toks.collect();
            let command = if cmd_rest.is_empty() {
                parts.get(4).copied().unwrap_or("").trim().to_string()
            } else {
                cmd_rest.join(" ")
            };
            if pid.chars().all(|c| c.is_ascii_digit()) {
                top_processes.push(ProcessInfo {
                    pid: pid.to_string(),
                    user: user.to_string(),
                    cpu_pct: cpu_s.parse::<f64>().unwrap_or(0.0),
                    mem_pct: mem_s.parse::<f64>().unwrap_or(0.0),
                    command: truncate_str(&command, 120),
                });
            }
        }
    }

    // Parse Docker containers
    let mut docker_containers = Vec::new();
    let mut docker_available = false;
    if let Some(lines) = sections.get("DOCKER") {
        let has_no_docker = lines.iter().any(|l| l.trim() == "NO_DOCKER");
        if !has_no_docker {
            docker_available = true;
            for line in lines {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                let p: Vec<&str> = t.splitn(4, '|').collect();
                if p.len() == 4 {
                    docker_containers.push(DockerContainerInfo {
                        name: p[0].to_string(),
                        image: p[1].to_string(),
                        state: p[2].to_string(),
                        status: p[3].to_string(),
                    });
                }
            }
        }
    }
    let (docker_running, docker_total) = if docker_available {
        let running = docker_containers
            .iter()
            .filter(|c| c.state.eq_ignore_ascii_case("running"))
            .count();
        (Some(running), Some(docker_containers.len()))
    } else {
        (None, None)
    };

    let systemd_failed = sections
        .get("SYSTEMD")
        .and_then(|lines| lines.iter().find(|l| !l.trim().is_empty()))
        .and_then(|s| s.trim().parse::<usize>().ok());

    // Parse network interface byte/packet/drop counters from /proc/net/dev
    let mut net_ifaces = Vec::new();
    let mut net_total_rx_bytes = 0u64;
    let mut net_total_tx_bytes = 0u64;
    let mut total_net_drops = 0u64;
    if let Some(lines) = sections.get("NET") {
        for line in lines {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() < 9 {
                continue;
            }
            let iface = p[0].trim();
            if iface.is_empty() || iface == "lo" {
                continue;
            }
            let rx_bytes = p[1].trim().parse::<u64>().unwrap_or(0);
            let rx_packets = p[2].trim().parse::<u64>().unwrap_or(0);
            let rx_errors = p[3].trim().parse::<u64>().unwrap_or(0);
            let rx_drop = p[4].trim().parse::<u64>().unwrap_or(0);
            let tx_bytes = p[5].trim().parse::<u64>().unwrap_or(0);
            let tx_packets = p[6].trim().parse::<u64>().unwrap_or(0);
            let tx_errors = p[7].trim().parse::<u64>().unwrap_or(0);
            let tx_drop = p[8].trim().parse::<u64>().unwrap_or(0);
            // Skip inactive virtual docker/veth bridges with 0 traffic when summing display list
            if rx_bytes == 0 && tx_bytes == 0 && (iface.starts_with("veth") || iface.starts_with("br-")) {
                continue;
            }
            // Avoid double-counting container veth/docker0 traffic in host totals
            if !iface.starts_with("veth") && !iface.starts_with("docker") && !iface.starts_with("br-") {
                net_total_rx_bytes = net_total_rx_bytes.saturating_add(rx_bytes);
                net_total_tx_bytes = net_total_tx_bytes.saturating_add(tx_bytes);
            }
            total_net_drops = total_net_drops.saturating_add(rx_drop).saturating_add(tx_drop);
            net_ifaces.push(NetIfaceMetric {
                iface: iface.to_string(),
                rx_bytes,
                tx_bytes,
                rx_packets,
                tx_packets,
                rx_errors,
                tx_errors,
                rx_drop,
                tx_drop,
            });
        }
    }
    if net_total_rx_bytes == 0 && net_total_tx_bytes == 0 {
        for ni in &net_ifaces {
            net_total_rx_bytes = net_total_rx_bytes.saturating_add(ni.rx_bytes);
            net_total_tx_bytes = net_total_tx_bytes.saturating_add(ni.tx_bytes);
        }
    }
    net_ifaces.sort_by_key(|a| std::cmp::Reverse(a.rx_bytes + a.tx_bytes));

    // Parse TCP state counts & top active remote connection IPs
    let mut tcp_established = 0u32;
    let mut tcp_syn_recv = 0u32;
    let mut tcp_time_wait = 0u32;
    let mut conn_top_ips = Vec::new();
    if let Some(lines) = sections.get("TCP") {
        for line in lines {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("COUNTS|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 3 {
                    tcp_established = p[0].trim().parse::<u32>().unwrap_or(0);
                    tcp_syn_recv = p[1].trim().parse::<u32>().unwrap_or(0);
                    tcp_time_wait = p[2].trim().parse::<u32>().unwrap_or(0);
                }
            } else if let Some((cnt_s, ip)) = t.split_once('|') {
                if let Ok(count) = cnt_s.trim().parse::<u32>() {
                    let clean_ip = ip.trim();
                    if !clean_ip.is_empty() && count > 0 {
                        conn_top_ips.push(IpHit {
                            ip: clean_ip.to_string(),
                            count,
                        });
                    }
                }
            }
        }
    }

    // Parse lightweight intrusion / SSH brute-force / active session security pulse
    let mut security_pulse = ServerSecurityPulse {
        conn_top_ips,
        fail2ban_status: "unknown".into(),
        ..Default::default()
    };
    if let Some(lines) = sections.get("SEC") {
        for line in lines {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("SSH_FAIL_24H|") {
                security_pulse.ssh_failed_24h = v.trim().parse::<u32>().unwrap_or(0);
            } else if let Some(rest) = t.strip_prefix("SSH_IP|") {
                if let Some((ip, cnt_s)) = rest.split_once('|') {
                    if let Ok(count) = cnt_s.trim().parse::<u32>() {
                        if !ip.trim().is_empty() && count > 0 {
                            security_pulse.ssh_fail_top_ips.push(IpHit {
                                ip: ip.trim().to_string(),
                                count,
                            });
                        }
                    }
                }
            } else if let Some(who_line) = t.strip_prefix("WHO|") {
                let clean = who_line.trim();
                if !clean.is_empty() {
                    security_pulse.active_sessions.push(truncate_str(clean, 100));
                }
            } else if let Some(f2b) = t.strip_prefix("FAIL2BAN|") {
                security_pulse.fail2ban_status = f2b.trim().to_string();
            }
        }
    }

    // Synthesize actionable server anomaly & anti-attack alerts
    let mut alerts = Vec::new();
    let max_ssh_ip = security_pulse.ssh_fail_top_ips.first();
    if security_pulse.ssh_failed_24h >= 200 || max_ssh_ip.map(|x| x.count >= 60).unwrap_or(false) {
        alerts.push(ServerAnomalyAlert {
            level: "err".into(),
            code: "ssh_bruteforce".into(),
            title: format!("疑似 SSH 暴力破解攻击（24h 失败 {} 次）", security_pulse.ssh_failed_24h),
            detail: max_ssh_ip
                .map(|x| format!("最高频来源 {} 尝试失败 {} 次", x.ip, x.count))
                .unwrap_or_else(|| "近 24 小时出现高频 SSH 认证失败".into()),
            suggestion: "建议立即开启 Fail2Ban、禁用 SSH 密码登录仅用私钥，并在防火墙封禁高频异常来源 IP".into(),
        });
    } else if security_pulse.ssh_failed_24h >= 40 || max_ssh_ip.map(|x| x.count >= 15).unwrap_or(false) {
        alerts.push(ServerAnomalyAlert {
            level: "warn".into(),
            code: "ssh_bruteforce".into(),
            title: format!("检测到 SSH 异常登录尝试（24h 失败 {} 次）", security_pulse.ssh_failed_24h),
            detail: max_ssh_ip
                .map(|x| format!("主要来源 {} 失败 {} 次", x.ip, x.count))
                .unwrap_or_else(|| "存在持续 SSH 扫描或爆破探测".into()),
            suggestion: "建议检查防火墙放行策略、启用 Fail2Ban 或更改默认 SSH 端口".into(),
        });
    }
    if tcp_syn_recv >= 300 {
        alerts.push(ServerAnomalyAlert {
            level: "err".into(),
            code: "syn_flood".into(),
            title: format!("疑似 SYN Flood 攻击（SYN_RECV 半连接 {tcp_syn_recv}）"),
            detail: format!("当前半连接队列严重堆积（ESTABLISHED {tcp_established} / SYN_RECV {tcp_syn_recv}）"),
            suggestion: "建议立即确认 net.ipv4.tcp_syncookies=1，检查云安全组/高防清洗状态并排查入站攻击流量".into(),
        });
    } else if tcp_syn_recv >= 80 {
        alerts.push(ServerAnomalyAlert {
            level: "warn".into(),
            code: "syn_flood".into(),
            title: format!("TCP 半连接数偏高（SYN_RECV {tcp_syn_recv}）"),
            detail: "半连接数高于常态，可能存在端口扫描或低速 SYN 洪泛".into(),
            suggestion: "建议关注网络连接统计并核查入站端口暴露范围".into(),
        });
    }
    if let Some(top_conn) = security_pulse.conn_top_ips.first() {
        if top_conn.count >= 200 {
            alerts.push(ServerAnomalyAlert {
                level: "err".into(),
                code: "conn_flood".into(),
                title: format!("单 IP 并发连接激增（{} 条连接）", top_conn.count),
                detail: format!("来源 {} 当前保持 {} 条并发 TCP 连接，疑似 CC 攻击或异常爬虫", top_conn.ip, top_conn.count),
                suggestion: "建议核查 Web 访问日志，并在 Nginx/防火墙对该来源实施限流或临时封禁".into(),
            });
        } else if top_conn.count >= 80 {
            alerts.push(ServerAnomalyAlert {
                level: "warn".into(),
                code: "conn_flood".into(),
                title: format!("单 IP 并发连接偏高（{} 条连接）", top_conn.count),
                detail: format!("来源 {} 当前保持 {} 条并发连接", top_conn.ip, top_conn.count),
                suggestion: "若非内部代理/负载均衡节点，建议检查访问日志确认是否存在异常抓取".into(),
            });
        }
    }
    if let Some(max_d) = disks.first() {
        if max_d.use_pct >= 92 {
            alerts.push(ServerAnomalyAlert {
                level: "err".into(),
                code: "disk_critical".into(),
                title: format!("磁盘空间严重告急：{} 已用 {}%", max_d.mount, max_d.use_pct),
                detail: format!("分区 {} 剩余空间不足，可能导致数据库写入失败或服务崩溃", max_d.mount),
                suggestion: "立即使用「运维快检 → 大文件 >100M / 目录占用」定位膨胀日志或临时文件".into(),
            });
        } else if max_d.use_pct >= 85 {
            alerts.push(ServerAnomalyAlert {
                level: "warn".into(),
                code: "disk_warn".into(),
                title: format!("磁盘占用偏高：{} 已用 {}%", max_d.mount, max_d.use_pct),
                detail: "建议提前清理归档日志或扩容磁盘".into(),
                suggestion: "可在文件管理或运维快检中排查大文件占用".into(),
            });
        }
    }
    if let Some(cpu) = cpu_usage_pct {
        if cpu >= 90.0 {
            alerts.push(ServerAnomalyAlert {
                level: "err".into(),
                code: "cpu_high".into(),
                title: format!("CPU 使用率持续告警（{cpu:.1}%）"),
                detail: format!("1/5/15 分钟负载 {:.2} / {:.2} / {:.2}", load_avg[0], load_avg[1], load_avg[2]),
                suggestion: "检查下方 Top 进程列表，排除异常高耗能进程或恶意挖矿程序".into(),
            });
        }
    }
    if mem_usage_pct >= 92.0 {
        alerts.push(ServerAnomalyAlert {
            level: "err".into(),
            code: "mem_high".into(),
            title: format!("内存占用严重告警（{mem_usage_pct:.1}%）"),
            detail: format!("已用 {mem_used_mb} MB / 共 {mem_total_mb} MB，存在 OOM 风险"),
            suggestion: "点击「运维快检 → 内存排行」定位内存泄漏进程".into(),
        });
    }
    if let Some(failed) = systemd_failed {
        if failed > 0 {
            alerts.push(ServerAnomalyAlert {
                level: "warn".into(),
                code: "systemd_failed".into(),
                title: format!("存在 {failed} 个异常失败的系统服务"),
                detail: "部分 systemd 服务当前处于 failed 状态".into(),
                suggestion: "前往「服务与容器」标签页查看失败服务日志并按需重启".into(),
            });
        }
    }
    if total_net_drops >= 1000 {
        alerts.push(ServerAnomalyAlert {
            level: "warn".into(),
            code: "net_drops".into(),
            title: format!("网卡累计丢包较多（{total_net_drops} 包）"),
            detail: "网卡接口存在累计 RX/TX 丢包记录，可能受突发带宽打满或软中断瓶颈影响".into(),
            suggestion: "建议结合实时流量曲线排查是否存在突发大流量或 DDoS 冲击".into(),
        });
    }

    ServerMetrics {
        hostname,
        os_pretty,
        kernel,
        arch,
        ip_addrs,
        uptime_secs,
        uptime_human,
        load_avg,
        cpu_cores,
        cpu_usage_pct,
        mem_total_mb,
        mem_used_mb,
        mem_avail_mb,
        mem_usage_pct,
        swap_total_mb,
        swap_used_mb,
        disks,
        top_processes,
        docker_running,
        docker_total,
        docker_containers,
        systemd_failed,
        net_ifaces,
        net_total_rx_bytes,
        net_total_tx_bytes,
        tcp_established,
        tcp_syn_recv,
        tcp_time_wait,
        security_pulse,
        alerts,
        collected_at: Utc::now(),
        latency_ms: 0,
        host_key: None,
    }
}

pub fn format_uptime_secs(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{days} 天 {hours} 小时 {mins} 分")
    } else if hours > 0 {
        format!("{hours} 小时 {mins} 分")
    } else {
        format!("{mins} 分钟")
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max_chars).collect();
        format!("{prefix}…")
    }
}

/// Runs a predefined safe read-only ops diagnostic or an audited custom command (guarded by `exec_guard`).
pub async fn run_server_diagnostic(
    conn: &ConnectedSftp,
    action: &str,
    path: Option<&str>,
    custom_cmd: Option<&str>,
    sec: &SecurityConfig,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let (title, cmd, stdin_payload): (&str, String, Option<Vec<u8>>) = match action {
        "disk_hogs" => {
            let clean = crate::ssh::sftp_ops::normalize_remote_path(path.unwrap_or("/"))?;
            let quoted = shell_single_quote(&clean);
            (
                "目录空间占用排行 (Top 25)",
                format!(
                    "(du -h --max-depth=1 {quoted} 2>/dev/null || du -h -d 1 {quoted} 2>/dev/null) | sort -hr 2>/dev/null | head -n 25"
                ),
                None,
            )
        }
        "listening_ports" => (
            "本机监听端口",
            "ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null || lsof -iTCP -sTCP:LISTEN -P -n 2>/dev/null | head -n 60".into(),
            None,
        ),
        "docker_ps" => (
            "Docker 容器运行状态",
            "if command -v docker >/dev/null 2>&1; then docker ps -a --format 'table {{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}' 2>&1; else echo '此服务器未安装 Docker 或当前用户无权限访问 docker.sock'; fi".into(),
            None,
        ),
        "systemd_failed" => (
            "异常系统服务检查",
            "if command -v systemctl >/dev/null 2>&1; then systemctl --failed --no-pager 2>&1; else echo '此服务器未使用 systemd'; fi".into(),
            None,
        ),
        "crontab_list" => (
            "定时任务 (Crontab)",
            "echo '=== 当前用户 Crontab ==='; crontab -l 2>&1 || true; echo ''; echo '=== /etc/cron.d ==='; ls -la /etc/cron.d 2>/dev/null || true".into(),
            None,
        ),
        "memory_detail" => (
            "内存与高占用进程",
            "(free -h 2>/dev/null || vm_stat 2>/dev/null); echo ''; echo '=== 内存占用 Top 15 ==='; (ps -eo pid,user,%mem,%cpu,rss,args --sort=-%mem 2>/dev/null || ps aux -m 2>/dev/null) | head -n 16".into(),
            None,
        ),
        "network_ifaces" => (
            "网络接口与路由",
            "(ip -br addr 2>/dev/null || ifconfig 2>/dev/null | head -n 50); echo ''; (ip route 2>/dev/null | head -n 20 || netstat -rn 2>/dev/null | head -n 20)".into(),
            None,
        ),
        "recent_logs" => (
            "近期系统日志 (最近 80 行)",
            "if command -v journalctl >/dev/null 2>&1; then journalctl -n 80 --no-pager 2>&1; elif [ -r /var/log/syslog ]; then tail -n 80 /var/log/syslog; elif [ -r /var/log/messages ]; then tail -n 80 /var/log/messages; else echo '无法读取系统日志（可能需要更高权限）'; fi".into(),
            None,
        ),
        "disk_inodes" => (
            "磁盘 Inode 使用情况 (df -ih)",
            "df -ih 2>/dev/null || df -i 2>/dev/null".into(),
            None,
        ),
        "recent_logins" => (
            "近期 SSH 登录记录 (last -n 20)",
            "(last -n 20 2>/dev/null || who -a 2>/dev/null | head -n 30)".into(),
            None,
        ),
        "socket_summary" => (
            "网络连接统计 (ss -s)",
            "ss -s 2>/dev/null || netstat -an 2>/dev/null | awk '/^tcp/ {s[$6]++} END {for (k in s) print k, s[k]}'".into(),
            None,
        ),
        "common_services" => (
            "核心服务运行巡检",
            "for svc in sshd ssh nginx mysql mysqld mariadb postgresql redis redis-server docker cron crond; do if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files \"${svc}.service\" 2>/dev/null | grep -q \"^${svc}.service\"; then st=$(systemctl is-active \"${svc}\" 2>/dev/null || true); printf '%-16s %s\\n' \"$svc\" \"$st\"; fi; done".into(),
            None,
        ),
        "large_files" => {
            let clean = crate::ssh::sftp_ops::normalize_remote_path(path.unwrap_or("/"))?;
            let quoted = shell_single_quote(&clean);
            (
                "大文件排查 (>100MB Top 30)",
                format!(
                    "find {quoted} -xdev -type f -size +100M -exec ls -lh {{}} + 2>/dev/null | sort -k5 -hr | head -n 30 || true"
                ),
                None,
            )
        }
        "nginx_test" => (
            "Nginx / Caddy 配置校验",
            "if command -v nginx >/dev/null 2>&1; then nginx -t 2>&1; elif command -v caddy >/dev/null 2>&1; then caddy version 2>&1; else echo '未检测到 nginx 或 caddy'; fi".into(),
            None,
        ),
        "ssl_certs" => (
            "本机 SSL 证书有效期巡检",
            "if command -v openssl >/dev/null 2>&1; then found=0; for f in /etc/letsencrypt/live/*/fullchain.pem /etc/nginx/ssl/*.pem /etc/nginx/ssl/*.crt /etc/ssl/certs/local-*.crt; do [ -r \"$f\" ] || continue; found=1; printf '=== %s ===\\n' \"$f\"; openssl x509 -in \"$f\" -noout -subject -dates 2>&1; done; [ \"$found\" = 0 ] && echo '未在默认路径（/etc/letsencrypt/live、/etc/nginx/ssl）找到可读证书'; else echo '服务器未安装 openssl'; fi".into(),
            None,
        ),
        "firewall_status" => (
            "防火墙规则状态",
            "if command -v ufw >/dev/null 2>&1; then ufw status verbose 2>&1; elif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --list-all 2>&1; elif command -v nft >/dev/null 2>&1; then nft list ruleset 2>&1 | head -n 80; else iptables -S 2>&1 | head -n 80; fi".into(),
            None,
        ),
        "recent_modified" => {
            let clean = crate::ssh::sftp_ops::normalize_remote_path(path.unwrap_or("/etc"))?;
            let quoted = shell_single_quote(&clean);
            (
                "近 7 天修改的文件 (Top 40)",
                format!(
                    "find {quoted} -maxdepth 3 -type f -mtime -7 -printf '%TY-%Tm-%Td %TH:%TM  %s  %p\\n' 2>/dev/null | sort -r | head -n 40 || find {quoted} -maxdepth 3 -type f -mtime -7 -exec ls -lt {{}} + 2>/dev/null | head -n 40"
                ),
                None,
            )
        }
        "security_audit" => (
            "安全异常与防攻击深度巡检",
            "echo '=== 1. 当前在线登录会话 (who) ==='; \
             (who 2>/dev/null | grep . || echo '(当前无活跃交互登录会话)'); \
             echo ''; echo '=== 2. 近期失败 SSH 登录来源 Top 12 ==='; \
             ssh_fail=$((journalctl -u ssh -u sshd --since '24 hours ago' --no-pager 2>/dev/null || tail -n 3000 /var/log/auth.log /var/log/secure 2>/dev/null) | grep -E 'Failed password|Invalid user|authentication failure' | grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -n 12 || true); \
             if [ -n \"$ssh_fail\" ]; then printf '%s\\n' \"$ssh_fail\"; else echo '(近 24 小时无 SSH 认证失败记录或无日志读取权限)'; fi; \
             echo ''; echo '=== 3. 当前 TCP 并发连接来源 Top 12 ==='; \
             tcp_top=$(ss -Htan state established 2>/dev/null | awk '{ip=$4; sub(/^\\[/,\"\",ip); sub(/\\]:[0-9]+$/,\"\",ip); sub(/:[0-9]+$/,\"\",ip); sub(/^::ffff:/,\"\",ip); if(ip!=\"\" && ip!=\"127.0.0.1\" && ip!=\"::1\") c[ip]++} END{for(k in c) printf \"%6d  %s\\n\", c[k], k}' | sort -rn | head -n 12 || true); \
             if [ -n \"$tcp_top\" ]; then printf '%s\\n' \"$tcp_top\"; else echo '(当前无外部 ESTABLISHED 连接)'; fi; \
             echo ''; echo '=== 4. 对外监听端口 (0.0.0.0 / :: / 非回环网卡，已排除 127.0.0.1 / ::1) ==='; \
             pub_ports=$(((ss -Htulpn 2>/dev/null || ss -tulpn 2>/dev/null) | awk '$1 ~ /^(tcp|udp)/ && $5 !~ /^(\\[?::1(%[^]:]*)?\\]?:|\\[?(::ffff:)?127\\.[0-9]+\\.[0-9]+\\.[0-9]+(%[^]:]*)?\\]?:)/ {print}' | head -n 40) || true); \
             if [ -n \"$pub_ports\" ]; then printf '%s\\n' \"$pub_ports\"; else echo '(未检测到对外或非回环监听端口)'; fi; \
             echo ''; echo '=== 5. 防火墙与 Fail2Ban ==='; \
             if command -v fail2ban-client >/dev/null 2>&1; then \
               f2b=$(fail2ban-client status 2>&1 || true); \
               printf 'Fail2Ban:\\n%s\\n' \"$f2b\"; \
               jails=$(printf '%s\\n' \"$f2b\" | awk -F'Jail list:' '/Jail list:/ {gsub(/^[ \\t]+|[ \\t]+$/,\"\",$2); gsub(/,/,\" \",$2); print $2}'); \
               for j in $jails; do \
                 printf '  [jail: %s]\\n' \"$j\"; \
                 fail2ban-client status \"$j\" 2>&1 | grep -E 'Currently failed|Total failed|Currently banned|Total banned|Banned IP list' | sed 's/^/  /' || true; \
               done; \
             else echo 'Fail2Ban: 未安装或无权限'; fi; \
             echo ''; \
             if command -v ufw >/dev/null 2>&1; then echo 'UFW 防火墙:'; ufw status 2>&1 || true; \
             elif command -v firewall-cmd >/dev/null 2>&1; then \
               fw=$(firewall-cmd --state 2>&1 || true); \
               echo \"firewalld 防火墙: $fw\"; \
               if [ \"$fw\" = 'running' ]; then firewall-cmd --list-ports --list-services 2>&1 | sed 's/^/  /' || true; fi; \
             else echo '系统防火墙: 未检测到 ufw 或 firewalld'; fi; \
             if command -v iptables >/dev/null 2>&1; then \
               if ipt=$(iptables -S INPUT 2>/dev/null); then \
                 echo \"iptables INPUT 规则数: $(printf '%s\\n' \"$ipt\" | grep -c '^-' || true)\"; \
               else echo 'iptables INPUT: 无权限查看'; fi; \
             fi".into(),
            None,
        ),
        "java_ps" => (
            "Java 进程与堆内存配置总览",
            "echo '=== 运行中的 Java 进程 ==='; \
             ps -eo pid=,user=,%cpu=,%mem=,rss=,etime=,args= --sort=-rss 2>/dev/null | awk '$7 ~ /(^|\\/)java$/ {printf \"PID=%-6s USER=%-10s CPU=%5s%% MEM=%5s%% RSS=%6dMB UP=%-12s \", $1, $2, $3, $4, int($5/1024), $6; for(i=7;i<=NF;i++) printf \"%s \", $i; printf \"\\n\"}' | head -n 20 || true; \
             echo ''; echo '=== Java 进程监听端口 ==='; \
             (ss -Htulpn 2>/dev/null || ss -tulpn 2>/dev/null) | grep '\"java\"' | head -n 30 || echo '(未检测到 Java 监听端口)'".into(),
            None,
        ),
        "net_probe" => {
            let (host, port) = validate_net_probe_target(path.unwrap_or(""))?;
            let qh = shell_single_quote(&host);
            (
                "远端网络连通性拨测 (TCP)",
                format!(
                    "echo \"目标: {host}:{port}\"; \
                     if command -v nc >/dev/null 2>&1; then nc -zv -w 4 -- {qh} {port} 2>&1; rc=$?; \
                     elif command -v timeout >/dev/null 2>&1 && command -v bash >/dev/null 2>&1; then timeout 4 bash -c \"exec 3<>/dev/tcp/{host}/{port}\" 2>&1; rc=$?; \
                     elif command -v curl >/dev/null 2>&1; then curl -sS --connect-timeout 4 telnet://{host}:{port} </dev/null >/dev/null 2>&1; rc=$?; \
                     else echo '服务器缺少 nc/bash/curl 检测工具'; exit 1; fi; \
                     if [ \"$rc\" -eq 0 ]; then echo '结果: 连通正常 (TCP handshake OK)'; else echo \"结果: 无法连通 (exit $rc)\"; fi; exit $rc"
                ),
                None,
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
                return Err(MavltBackupError::Validation("请输入要执行的运维命令".into()));
            }
            if raw.len() > 2048 {
                return Err(MavltBackupError::Validation("自定义命令长度不能超过 2048 字节".into()));
            }
            if raw.bytes().any(|b| b == 0) {
                return Err(MavltBackupError::Security("命令不能包含 NUL 字节".into()));
            }
            audit_dangerous_ops_command(raw)?;
            let mut script_bytes = raw.as_bytes().to_vec();
            if !script_bytes.ends_with(b"\n") {
                script_bytes.push(b'\n');
            }
            (
                "安全运维命令执行",
                "if command -v bash >/dev/null 2>&1; then exec bash -s; else exec sh -s; fi".into(),
                Some(script_bytes),
            )
        }
        other => {
            return Err(MavltBackupError::Validation(format!(
                "unsupported diagnostic action '{other}'"
            )));
        }
    };

    let res = conn
        .exec_remote(
            &cmd,
            stdin_payload.as_deref(),
            Duration::from_secs(30),
            cancel,
        )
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

/// Validates a `host:port` target for remote TCP reachability probing (strict character allowlist, zero shell injection).
pub fn validate_net_probe_target(raw: &str) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 260 {
        return Err(MavltBackupError::Validation(
            "请输入目标地址与端口，例如 127.0.0.1:3306 或 redis.internal:6379".into(),
        ));
    }
    let (host_part, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, p)) = rest.split_once("]:") else {
            return Err(MavltBackupError::Validation("IPv6 格式需为 [host]:port".into()));
        };
        (h.trim(), p.trim())
    } else {
        let Some((h, p)) = trimmed.rsplit_once(':') else {
            return Err(MavltBackupError::Validation(
                "请以 主机:端口 格式填写，例如 10.0.0.5:3306".into(),
            ));
        };
        (h.trim(), p.trim())
    };
    if host_part.is_empty()
        || host_part.starts_with('-')
        || !host_part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(MavltBackupError::Validation("非法的拨测目标主机名或 IP".into()));
    }
    let port: u16 = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| MavltBackupError::Validation("端口必须为 1–65535 的整数".into()))?;
    Ok((host_part.to_string(), port))
}

/// Validates a systemd unit name strictly before passing it to `systemctl`.
pub fn validate_systemd_unit_name(raw: &str) -> Result<String> {
    let unit = raw.trim().trim_end_matches(".service");
    if unit.is_empty()
        || unit.len() > 128
        || unit.starts_with('-')
        || !unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':'))
    {
        return Err(MavltBackupError::Validation("非法的 systemd 服务名称".into()));
    }
    Ok(unit.to_string())
}

/// Lists systemd services (failed + running + exited/inactive common units) read-only.
pub async fn list_systemd_services(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<Vec<SystemdServiceInfo>> {
    let cmd = "if command -v systemctl >/dev/null 2>&1; then \
        systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null | \
        awk '{u=$1; sub(/\\.service$/,\"\",u); l=$2; a=$3; s=$4; d=\"\"; for(i=5;i<=NF;i++) d=(d==\"\"?$i:d\" \"$i); if(u!=\"\") printf \"%s|%s|%s|%s|%s\\n\", u, l, a, s, d}' | head -n 160; \
        fi";
    let res = conn
        .exec_remote(cmd, None, Duration::from_secs(15), cancel)
        .await?;
    let mut list = Vec::new();
    for line in res.stdout.lines() {
        let p: Vec<&str> = line.splitn(5, '|').collect();
        if p.len() < 4 {
            continue;
        }
        let name = p[0].trim();
        if name.is_empty() || name.starts_with('●') {
            continue;
        }
        list.push(SystemdServiceInfo {
            name: name.to_string(),
            load_state: p[1].trim().to_string(),
            active_state: p[2].trim().to_string(),
            sub_state: p[3].trim().to_string(),
            description: p.get(4).copied().unwrap_or("").trim().to_string(),
        });
    }
    list.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "failed" => 0,
            "active" => 1,
            "activating" | "reloading" => 2,
            _ => 3,
        };
        rank(&a.active_state)
            .cmp(&rank(&b.active_state))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(list)
}

/// Executes a validated systemd service operation (`status`, `start`, `stop`, `restart`, `reload`).
pub async fn run_systemd_service_action(
    conn: &ConnectedSftp,
    unit: &str,
    action: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let clean = validate_systemd_unit_name(unit)?;
    let q = shell_single_quote(&format!("{clean}.service"));
    let (title, cmd) = match action {
        "status" => (
            format!("服务状态 · {clean}"),
            format!("systemctl status --no-pager -- {q} 2>&1"),
        ),
        "start" => (
            format!("启动服务 · {clean}"),
            format!("systemctl start -- {q} 2>&1 && systemctl is-active -- {q} 2>&1"),
        ),
        "stop" => (
            format!("停止服务 · {clean}"),
            format!("systemctl stop -- {q} 2>&1 && (systemctl is-active -- {q} 2>&1 || true)"),
        ),
        "restart" => (
            format!("重启服务 · {clean}"),
            format!("systemctl restart -- {q} 2>&1 && systemctl is-active -- {q} 2>&1"),
        ),
        "reload" => (
            format!("重载配置 · {clean}"),
            format!("systemctl reload -- {q} 2>&1 && systemctl is-active -- {q} 2>&1"),
        ),
        _ => {
            return Err(MavltBackupError::Validation(
                "unsupported service action (must be status, start, stop, restart, or reload)".into(),
            ));
        }
    };
    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(30), cancel)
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

/// Validates a Docker container name strictly before passing it to any remote command.
pub fn validate_docker_container_name(raw: &str) -> Result<String> {
    let cname = raw.trim();
    if cname.is_empty()
        || cname.len() > 128
        || cname.starts_with('-')
        || !cname
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(MavltBackupError::Validation(
            "invalid Docker container name".into(),
        ));
    }
    Ok(cname.to_string())
}

/// Read-only inspection of a Docker container (status, ports, mounts, networks, restart policy — omits env secret values).
pub async fn inspect_docker_container(
    conn: &ConnectedSftp,
    container: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let cname = validate_docker_container_name(container)?;
    let q = shell_single_quote(&cname);
    let fmt = r#"容器名称: {{.Name}}
镜像: {{.Config.Image}}
状态: {{.State.Status}} (PID={{.State.Pid}}, RestartCount={{.RestartCount}})
启动时间: {{.State.StartedAt}}
重启策略: {{.HostConfig.RestartPolicy.Name}}
挂载卷:
{{range .Mounts}}  - {{.Type}}: {{.Source}} -> {{.Destination}} ({{if .RW}}rw{{else}}ro{{end}})
{{end}}网络与端口:
{{range $k, $v := .NetworkSettings.Networks}}  - 网络 {{$k}}: {{$v.IPAddress}}
{{end}}{{range $p, $b := .NetworkSettings.Ports}}  - 端口 {{$p}} -> {{if $b}}{{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{else}}未映射{{end}}
{{end}}"#;
    let cmd = format!(
        "docker inspect --format {} -- {} 2>&1",
        shell_single_quote(fmt),
        q
    );
    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(15), cancel)
        .await?;
    Ok(DiagnosticResult {
        action: "docker_inspect".into(),
        title: format!("容器详情 · {cname}"),
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}

/// Runs a lifecycle command (`start`, `stop`, `restart`) on a Docker container (caller MUST enforce `OpsAction::RemoteExec` and step-up auth).
pub async fn run_docker_lifecycle_action(
    conn: &ConnectedSftp,
    container: &str,
    action: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let cname = validate_docker_container_name(container)?;
    let (verb, label) = match action {
        "start" => ("start", "启动容器"),
        "stop" => ("stop", "停止容器"),
        "restart" => ("restart", "重启容器"),
        _ => {
            return Err(MavltBackupError::Validation(
                "action must be start, stop, or restart".into(),
            ));
        }
    };
    let q = shell_single_quote(&cname);
    let cmd = format!("docker {verb} -- {q} 2>&1");
    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(45), cancel)
        .await?;
    Ok(DiagnosticResult {
        action: format!("docker_{verb}"),
        title: format!("{label} · {cname}"),
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}

fn format_grep_ctx_flags(before: usize, after: usize) -> String {
    let mut s = String::new();
    if before > 0 {
        s.push_str(&format!("-B {before} "));
    }
    if after > 0 {
        s.push_str(&format!("-A {after} "));
    }
    s
}

const JAVA_APPS_PROBE_SCRIPT: &str = r#"
echo "===MVB_PORTS==="
(ss -Htlnp 2>/dev/null || ss -tlnp 2>/dev/null) | awk '
  /users:\(/ {
    loc=$4
    if ($1 == "tcp" || $1 == "tcp6") loc=$5
    sub(/^.*:/, "", loc)
    if (loc ~ /^[0-9]+$/) {
      s=$0
      while (match(s, /pid=[0-9]+/)) {
        p=substr(s, RSTART+4, RLENGTH-4)
        print p "|" loc
        s=substr(s, RSTART+RLENGTH)
      }
    }
  }
' | sort -u | head -n 200
echo "===MVB_JAVA==="
ps -eo pid=,user=,%cpu=,%mem=,rss=,etime=,args= --sort=-rss 2>/dev/null | awk '
  {
    exe=$7
    if (exe == "java" || exe ~ /\/java$/) {
      cmd=""
      for(i=7;i<=NF;i++) cmd=(cmd==""?$i:cmd" "$i)
      printf "%s|%s|%s|%s|%s|%s|%s\n", $1, $2, $3, $4, $5, $6, cmd
    }
  }
' | head -n 20 | while IFS= read -r row; do
  pid=$(printf '%s' "$row" | cut -d'|' -f1)
  [ -n "$pid" ] || continue
  cwd=$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)
  unit=$(awk -F/ '/\.service/ {for(i=1;i<=NF;i++) if($i ~ /\.service$/) {sub(/\.service$/,"",$i); print $i; exit}}' "/proc/$pid/cgroup" 2>/dev/null || true)
  printf 'PROC|%s|%s|%s\n' "$cwd" "$unit" "$row"
  if [ -d "/proc/$pid/fd" ]; then
    for fd in /proc/"$pid"/fd/*; do
      [ -e "$fd" ] || continue
      bn="${fd##*/}"
      tgt=$(readlink -f "$fd" 2>/dev/null || true)
      [ -n "$tgt" ] || continue
      case "$tgt" in
        /dev/*|/proc/*|/sys/*|*\(deleted\)|*.jar|*.war|*.class|*.so|*.so.*) continue ;;
      esac
      if [ -f "$tgt" ] && [ -r "$tgt" ]; then
        case "$tgt" in
          *.log|*.out|*/catalina.out|*/nohup.out)
            sz=$(wc -c < "$tgt" 2>/dev/null | tr -d ' ')
            printf 'JLOG|%s|%s|%s\n' "$pid" "$tgt" "${sz:-0}"
            ;;
          *)
            if [ "$bn" = "1" ] || [ "$bn" = "2" ]; then
              sz=$(wc -c < "$tgt" 2>/dev/null | tr -d ' ')
              printf 'JLOG|%s|%s|%s\n' "$pid" "$tgt" "${sz:-0}"
            fi
            ;;
        esac
      fi
    done
  fi
  jbase=$(printf '%s' "$row" | awk -F'|' '{
    n=split($7, a, /[ \t]+/)
    for(i=1;i<=n;i++) {
      if(a[i]=="-jar" && i<n && a[i+1] ~ /^\//) { d=a[i+1]; sub(/\/[^\/]+$/, "", d); print d }
      if(a[i] ~ /^-Dcatalina\.base=\//) { d=substr(a[i], 17); print d }
      if(a[i] ~ /^-Dlogging\.file\.path=\//) { d=substr(a[i], 21); print d }
    }
  }' | head -n 3)
  for base in "$cwd" $jbase; do
    [ -n "$base" ] && [ "$base" != "/" ] || continue
    for ldir in "$base" "$base/logs" "$base/log"; do
      [ -d "$ldir" ] || continue
      if [ "$ldir" = "$base" ]; then md=1; else md=2; fi
      find "$ldir" -maxdepth "$md" -type f \( -name '*.log' -o -name '*.out' \) -readable 2>/dev/null | head -n 6 | while IFS= read -r fp; do
        sz=$(wc -c < "$fp" 2>/dev/null | tr -d ' ')
        printf 'JLOG|%s|%s|%s\n' "$pid" "$fp" "${sz:-0}"
      done
    done
  done
done
"#;

/// Discovers running Java applications, their listening TCP ports, JVM heap args, systemd unit, and active log files.
pub async fn discover_java_apps(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<Vec<JavaAppInfo>> {
    let res = conn
        .exec_remote(
            "sh -s",
            Some(JAVA_APPS_PROBE_SCRIPT.as_bytes()),
            Duration::from_secs(15),
            cancel,
        )
        .await?;
    Ok(parse_java_apps(&res.stdout))
}

fn extract_java_app_name(cmd: &str, cwd: &str) -> String {
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    for tok in &tokens {
        if let Some(v) = tok
            .strip_prefix("--spring.application.name=")
            .or_else(|| tok.strip_prefix("-Dspring.application.name="))
            .or_else(|| tok.strip_prefix("-Dapp.name="))
            .or_else(|| tok.strip_prefix("-Dproject.name="))
        {
            let clean = v.trim_matches(|c| c == '"' || c == '\'');
            if !clean.is_empty() {
                return truncate_str(clean, 48);
            }
        }
    }
    for (i, tok) in tokens.iter().enumerate() {
        if *tok == "-jar" {
            if let Some(jar_path) = tokens.get(i + 1) {
                let base = jar_path.rsplit('/').next().unwrap_or(jar_path);
                if !base.is_empty() {
                    return truncate_str(base, 48);
                }
            }
        }
    }
    for tok in &tokens {
        if let Some(cb) = tok.strip_prefix("-Dcatalina.base=") {
            let base = cb.trim_end_matches('/').rsplit('/').next().unwrap_or("tomcat");
            return format!("Tomcat ({})", truncate_str(base, 36));
        }
    }
    // Fallback: look for a main class token (skip flags & classpath arguments)
    let mut skip_next = false;
    for tok in tokens.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(*tok, "-cp" | "-classpath" | "-p" | "--module-path" | "-m" | "--module") {
            skip_next = true;
            continue;
        }
        if tok.starts_with('-') {
            continue;
        }
        if tok.contains('.') && !tok.starts_with('/') {
            let short = tok.rsplit('.').next().unwrap_or(tok);
            return truncate_str(short, 48);
        }
    }
    let dir_name = cwd.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    if !dir_name.is_empty() {
        format!("java ({})", truncate_str(dir_name, 36))
    } else {
        "Java 应用".into()
    }
}

fn extract_java_heap_args(cmd: &str) -> String {
    let mut parts = Vec::new();
    for tok in cmd.split_whitespace() {
        if tok.starts_with("-Xms")
            || tok.starts_with("-Xmx")
            || tok.starts_with("-Xmn")
            || tok.starts_with("-XX:MaxMetaspaceSize=")
            || tok.starts_with("-XX:+UseG1GC")
            || tok.starts_with("-XX:+UseZGC")
        {
            parts.push(tok);
        }
    }
    parts.join(" ")
}

pub fn parse_java_apps(raw: &str) -> Vec<JavaAppInfo> {
    let mut section = "";
    let mut ports_by_pid: HashMap<u32, Vec<u16>> = HashMap::new();
    let mut logs_by_pid: HashMap<u32, Vec<DiscoveredLogFile>> = HashMap::new();
    let mut apps: Vec<JavaAppInfo> = Vec::new();

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("===MVB_") && t.ends_with("===") {
            section = t.trim_start_matches("===MVB_").trim_end_matches("===");
            continue;
        }
        match section {
            "PORTS" => {
                if let Some((pid_s, port_s)) = t.split_once('|') {
                    if let (Ok(pid), Ok(port)) = (pid_s.trim().parse::<u32>(), port_s.trim().parse::<u16>()) {
                        let entry = ports_by_pid.entry(pid).or_default();
                        if !entry.contains(&port) {
                            entry.push(port);
                        }
                    }
                }
            }
            "JAVA" => {
                if let Some(rest) = t.strip_prefix("PROC|") {
                    let p: Vec<&str> = rest.splitn(9, '|').collect();
                    if p.len() < 9 {
                        continue;
                    }
                    let Ok(pid) = p[2].trim().parse::<u32>() else {
                        continue;
                    };
                    let cwd = p[0].trim().to_string();
                    let unit_raw = p[1].trim();
                    let systemd_unit = if !unit_raw.is_empty()
                        && unit_raw
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':'))
                    {
                        Some(unit_raw.to_string())
                    } else {
                        None
                    };
                    let cmd_raw = p[8].trim();
                    let cmd_safe = redact_exec_output(cmd_raw);
                    let name = extract_java_app_name(&cmd_safe, &cwd);
                    let heap_args = extract_java_heap_args(&cmd_safe);
                    let rss_kb = p[6].trim().parse::<u64>().unwrap_or(0);
                    apps.push(JavaAppInfo {
                        pid,
                        name,
                        user: p[3].trim().to_string(),
                        cpu_pct: p[4].trim().parse::<f64>().unwrap_or(0.0),
                        mem_pct: p[5].trim().parse::<f64>().unwrap_or(0.0),
                        rss_mb: rss_kb / 1024,
                        uptime: p[7].trim().to_string(),
                        heap_args,
                        cwd,
                        ports: Vec::new(),
                        systemd_unit,
                        log_files: Vec::new(),
                        command_brief: truncate_str(&cmd_safe, 200),
                    });
                } else if let Some(rest) = t.strip_prefix("JLOG|") {
                    let p: Vec<&str> = rest.splitn(3, '|').collect();
                    if p.len() == 3 {
                        if let Ok(pid) = p[0].trim().parse::<u32>() {
                            let path = p[1].trim();
                            if path.starts_with('/')
                                && crate::ssh::sftp_ops::guard_sensitive_read_path(path).is_ok()
                            {
                                let entry = logs_by_pid.entry(pid).or_default();
                                if !entry.iter().any(|x| x.path == path) {
                                    entry.push(DiscoveredLogFile {
                                        path: path.to_string(),
                                        label: compact_log_label(path),
                                        size_bytes: p[2].trim().parse::<u64>().unwrap_or(0),
                                    });
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for app in &mut apps {
        if let Some(mut ports) = ports_by_pid.remove(&app.pid) {
            ports.sort_unstable();
            app.ports = ports;
        }
        if let Some(logs) = logs_by_pid.remove(&app.pid) {
            app.log_files = logs;
        }
    }
    apps
}

/// Safe read-only JVM diagnostics (`summary`, `top_threads`, `gc`, `vm_flags`) — never triggers STW Full GC or heap dumps.
pub async fn inspect_java_process(
    conn: &ConnectedSftp,
    pid: u32,
    action: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    if pid == 0 {
        return Err(MavltBackupError::Validation("无效的 Java 进程 PID".into()));
    }
    let jbin_setup = format!(
        "PID={pid}; \
         if [ ! -d \"/proc/$PID\" ]; then echo \"进程 PID=$PID 不存在或已退出\"; exit 1; fi; \
         JEXE=$(readlink -f \"/proc/$PID/exe\" 2>/dev/null || true); \
         JBIN=$(dirname \"$JEXE\" 2>/dev/null || true); \
         find_tool() {{ if [ -x \"$JBIN/$1\" ]; then echo \"$JBIN/$1\"; elif command -v \"$1\" >/dev/null 2>&1; then command -v \"$1\"; fi; }}; "
    );
    let (title, body) = match action {
        "summary" => (
            format!("JVM 综合体检 · PID {pid}"),
            "echo '=== 1. 进程资源与文件句柄 ==='; \
             ps -p \"$PID\" -o pid,user,%cpu,%mem,rss,vsz,nlwp,etime,comm 2>&1 || true; \
             fds=$(ls -1 \"/proc/$PID/fd\" 2>/dev/null | wc -l | tr -d ' '); \
             lim=$(awk '/Max open files/ {print $4 \" (hard \" $5 \")\"}' \"/proc/$PID/limits\" 2>/dev/null || true); \
             echo \"已打开文件句柄(FD): ${fds:-?} / 上限: ${lim:-未知}\"; \
             echo \"工作目录(cwd): $(readlink -f /proc/$PID/cwd 2>/dev/null || echo 未知)\"; \
             echo ''; echo '=== 2. 监听端口 ==='; \
             (ss -Htulpn 2>/dev/null || ss -tulpn 2>/dev/null) | grep \"pid=$PID,\" || echo '(无监听端口或无权限查看)'; \
             echo ''; echo '=== 3. JVM 堆与 GC 概况 (jstat -gcutil) ==='; \
             JSTAT=$(find_tool jstat); \
             if [ -n \"$JSTAT\" ]; then \"$JSTAT\" -gcutil \"$PID\" 1 1 2>&1 || true; else echo '(未找到 jstat 工具，可能仅安装了 JRE)'; fi; \
             echo ''; echo '=== 4. Top 8 高 CPU 线程 ==='; \
             ps -L -p \"$PID\" -o tid=,pcpu=,stat=,comm= --sort=-pcpu 2>/dev/null | head -n 8 || true"
        ),
        "top_threads" => (
            format!("高 CPU 线程堆栈与死锁排查 · PID {pid}"),
            "echo '=== Top 6 高 CPU 线程 (TID / 十六进制 nid) ==='; \
             TOPS=$(ps -L -p \"$PID\" -o tid=,pcpu=,stat= --sort=-pcpu 2>/dev/null | head -n 6 || true); \
             printf '%s\\n' \"$TOPS\" | awk '{if($1!=\"\") printf \"  TID=%-7s (nid=0x%x)  CPU=%s%%  STAT=%s\\n\", $1, $1, $2, $3}'; \
             JSTACK=$(find_tool jstack); JCMD=$(find_tool jcmd); \
             DUMP=''; \
             if [ -n \"$JSTACK\" ]; then DUMP=$(\"$JSTACK\" \"$PID\" 2>&1 || true); \
             elif [ -n \"$JCMD\" ]; then DUMP=$(\"$JCMD\" \"$PID\" Thread.print 2>&1 || true); \
             else echo ''; echo '(未找到 jstack / jcmd，无法导出线程堆栈，请确认服务器已安装 JDK)'; exit 0; fi; \
             echo ''; echo '=== 线程状态分布 ==='; \
             printf '%s\\n' \"$DUMP\" | awk '/java\\.lang\\.Thread\\.State:/ {c[$2]++} END {for(k in c) printf \"  %-16s %d\\n\", k, c[k]}' | sort -k2 -rn; \
             echo ''; echo '=== 死锁检测 ==='; \
             DL=$(printf '%s\\n' \"$DUMP\" | awk '/Found one Java-level deadlock/,0' | head -n 40); \
             if [ -n \"$DL\" ]; then printf '%s\\n' \"$DL\"; else echo '未检测到 Java 级死锁'; fi; \
             echo ''; echo '=== Top CPU 线程堆栈详情 ==='; \
             NIDS=$(printf '%s\\n' \"$TOPS\" | awk '{if($1!=\"\") printf \"0x%x \", $1}'); \
             for nid in $NIDS; do \
               echo \"--- nid=$nid ---\"; \
               printf '%s\\n' \"$DUMP\" | awk -v pat=\"nid=$nid \" 'index($0, pat) {p=1; n=0} p {print; n++; if(n>=22 || /^$/) p=0}' | head -n 25; \
             done"
        ),
        "gc" => (
            format!("JVM 堆内存与 GC 实时采样 · PID {pid}"),
            "JSTAT=$(find_tool jstat); JCMD=$(find_tool jcmd); \
             if [ -n \"$JSTAT\" ]; then \
               echo '=== jstat -gcutil (连续 3 秒采样) ==='; \
               \"$JSTAT\" -gcutil \"$PID\" 1000 3 2>&1 || true; \
               echo ''; echo '=== jstat -gccause (最近 GC 原因) ==='; \
               \"$JSTAT\" -gccause \"$PID\" 1 1 2>&1 || true; \
             else echo '(未找到 jstat 工具)'; fi; \
             if [ -n \"$JCMD\" ]; then \
               echo ''; echo '=== jcmd GC.heap_info ==='; \
               \"$JCMD\" \"$PID\" GC.heap_info 2>&1 | head -n 35 || true; \
             fi"
        ),
        "vm_flags" => (
            format!("JVM 启动参数与版本信息 · PID {pid}"),
            "echo '=== Java 进程命令行参数 ==='; \
             tr '\\0' '\\n' < \"/proc/$PID/cmdline\" 2>/dev/null | head -n 120 || true; \
             JCMD=$(find_tool jcmd); \
             if [ -n \"$JCMD\" ]; then \
               echo ''; echo '=== JVM 版本与运行时间 ==='; \
               \"$JCMD\" \"$PID\" VM.version 2>&1 || true; \
               \"$JCMD\" \"$PID\" VM.uptime 2>&1 || true; \
               echo ''; echo '=== 生效 VM Flags ==='; \
               \"$JCMD\" \"$PID\" VM.flags 2>&1 || true; \
             fi"
        ),
        _ => {
            return Err(MavltBackupError::Validation(
                "不支持的 JVM 诊断类型（仅支持 summary / top_threads / gc / vm_flags）".into(),
            ));
        }
    };
    let full_cmd = format!("{jbin_setup}{body}");
    let res = conn
        .exec_remote_with_cap(&full_cmd, None, Duration::from_secs(25), 512 * 1024, cancel)
        .await?;
    Ok(DiagnosticResult {
        action: format!("java_{action}"),
        title,
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredConfigFile {
    pub path: String,
    pub label: String,
    pub category: String,
    pub size_bytes: u64,
    pub writable: bool,
    pub validator: Option<String>,
    pub risk: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerConfigCatalog {
    pub items: Vec<DiscoveredConfigFile>,
}

const CONFIG_FILES_PROBE_SCRIPT: &str = r#"
emit_cfg() {
  cat="$1"; p="$2"
  [ -f "$p" ] && [ -r "$p" ] || return
  sz=$(stat -c '%s' "$p" 2>/dev/null || wc -c < "$p" 2>/dev/null || echo 0)
  [ "${sz:-0}" -le 2097152 ] || return
  w=0; [ -w "$p" ] && w=1
  printf 'CFG|%s|%s|%s|%s\n' "$cat" "$p" "${sz:-0}" "$w"
}

# 1. Web & Reverse Proxy
for p in /etc/nginx/nginx.conf /etc/caddy/Caddyfile /etc/haproxy/haproxy.cfg /etc/httpd/conf/httpd.conf /etc/apache2/apache2.conf; do
  emit_cfg web "$p"
done
for dir in /etc/nginx/conf.d /etc/nginx/sites-enabled /etc/nginx/vhosts /usr/local/nginx/conf /usr/local/openresty/nginx/conf; do
  if [ -d "$dir" ]; then
    find "$dir" -maxdepth 2 -type f \( -name '*.conf' -o -name '*.cfg' \) 2>/dev/null | head -n 30 | while IFS= read -r f; do
      emit_cfg web "$f"
    done
  fi
done

# 2. Database & Cache
for p in /etc/my.cnf /etc/mysql/my.cnf /etc/mysql/mysql.conf.d/mysqld.cnf /etc/redis/redis.conf /etc/redis.conf /etc/mongod.conf; do
  emit_cfg database "$p"
done
for dir in /etc/my.cnf.d /etc/mysql/conf.d /etc/postgresql; do
  if [ -d "$dir" ]; then
    find "$dir" -maxdepth 3 -type f \( -name '*.cnf' -o -name 'postgresql.conf' -o -name 'pg_hba.conf' \) 2>/dev/null | head -n 16 | while IFS= read -r f; do
      emit_cfg database "$f"
    done
  fi
done

# 3. System, Network & Security
for p in /etc/hosts /etc/sysctl.conf /etc/security/limits.conf /etc/crontab /etc/fail2ban/jail.local /etc/ssh/sshd_config /etc/systemd/journald.conf; do
  emit_cfg system "$p"
done

# 4. Running Java / App directories + Extra Roots passed via MV_EXTRA_DIRS
SCAN_DIRS=""
for pid_dir in /proc/[0-9]*; do
  [ -r "$pid_dir/cmdline" ] || continue
  comm=$(cat "$pid_dir/comm" 2>/dev/null || true)
  case "$comm" in
    java|node|python*|gunicorn|uwsgi|nginx|supervisord)
      cwd=$(readlink -f "$pid_dir/cwd" 2>/dev/null || true)
      if [ -n "$cwd" ] && [ "$cwd" != "/" ] && [ -d "$cwd" ]; then
        SCAN_DIRS="$SCAN_DIRS
$cwd"
      fi
      ;;
  esac
done
if [ -n "${MV_EXTRA_DIRS:-}" ]; then
  SCAN_DIRS="$SCAN_DIRS
$MV_EXTRA_DIRS"
fi

printf '%s\n' "$SCAN_DIRS" | awk 'NF && !seen[$0]++' | head -n 12 | while IFS= read -r d; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 3 -type f \
    ! -path '*/node_modules/*' ! -path '*/.git/*' ! -path '*/target/*' ! -path '*/dist/*' ! -path '*/venv/*' \
    \( -name 'application*.yml' -o -name 'application*.yaml' -o -name 'application*.properties' \
       -o -name 'bootstrap*.yml' -o -name 'bootstrap*.yaml' -o -name 'logback*.xml' \
       -o -name 'docker-compose*.yml' -o -name 'docker-compose*.yaml' -o -name 'compose*.yml' \
       -o -name '*.conf' -o -name '*.toml' -o -name '*.ini' -o -name 'config.json' -o -name 'settings.json' \) \
    2>/dev/null | head -n 24 | while IFS= read -r f; do
      emit_cfg app "$f"
    done
done
"#;

pub async fn discover_server_config_files(
    conn: &ConnectedSftp,
    default_path: Option<&str>,
    allowed_paths: &[String],
    cancel: &CancellationToken,
) -> Result<ServerConfigCatalog> {
    let mut extra_dirs = Vec::new();
    if let Some(dp) = default_path
        .map(str::trim)
        .filter(|s| s.starts_with('/') && *s != "/")
    {
        extra_dirs.push(dp.to_string());
    }
    for ap in allowed_paths {
        let t = ap.trim();
        if t.starts_with('/') && t != "/" && !extra_dirs.iter().any(|x| x == t) {
            extra_dirs.push(t.to_string());
        }
    }
    let extra_env = if extra_dirs.is_empty() {
        String::new()
    } else {
        format!(
            "MV_EXTRA_DIRS={}\n",
            shell_single_quote(&extra_dirs.join("\n"))
        )
    };
    let script = format!("{extra_env}{CONFIG_FILES_PROBE_SCRIPT}");
    let res = conn
        .exec_remote("sh -s", Some(script.as_bytes()), Duration::from_secs(15), cancel)
        .await?;
    Ok(parse_config_files(&res.stdout, allowed_paths))
}

fn is_forbidden_config_candidate(path: &str) -> bool {
    if crate::ssh::sftp_ops::guard_sensitive_read_path(path).is_err() {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    base.contains(".mavlt.bak.")
        || base.ends_with(".bak")
        || base.ends_with(".key")
        || base.ends_with(".pem")
        || base.ends_with(".p12")
        || base.ends_with(".pfx")
        || base.ends_with(".jks")
        || base.starts_with("id_rsa")
        || base.starts_with("id_ed25519")
        || base == "authorized_keys"
        || base == "known_hosts"
        || lower.contains("/.ssh/")
}

fn infer_config_validator(path: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    if lower.contains("/nginx/") || lower.ends_with("nginx.conf") {
        Some("nginx".into())
    } else if lower == "/etc/ssh/sshd_config" || lower.starts_with("/etc/ssh/sshd_config.d/") {
        Some("sshd".into())
    } else if lower.contains("haproxy") && lower.ends_with(".cfg") {
        Some("haproxy".into())
    } else if lower.ends_with("caddyfile") {
        Some("caddy".into())
    } else if lower.ends_with(".service") || lower.ends_with(".timer") {
        Some("systemd".into())
    } else {
        None
    }
}

fn infer_config_risk(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower == "/etc/ssh/sshd_config"
        || lower.starts_with("/etc/ssh/")
        || lower == "/etc/fstab"
        || lower == "/etc/sysctl.conf"
        || lower == "/etc/security/limits.conf"
    {
        "high"
    } else {
        "normal"
    }
}

fn path_allowed_by_roots(path: &str, allowed_paths: &[String]) -> bool {
    if allowed_paths.is_empty() {
        return true;
    }
    allowed_paths.iter().any(|root| {
        let r = root.trim().trim_end_matches('/');
        if r.is_empty() || r == "/" {
            return true;
        }
        path == r || path.starts_with(&format!("{r}/"))
    })
}

pub fn parse_config_files(raw: &str, allowed_paths: &[String]) -> ServerConfigCatalog {
    let mut items = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in raw.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix("CFG|") else {
            continue;
        };
        let parts: Vec<&str> = rest.splitn(4, '|').collect();
        if parts.len() < 4 {
            continue;
        }
        let category = parts[0].trim();
        let path = parts[1].trim();
        if !path.starts_with('/')
            || path.contains("..")
            || is_forbidden_config_candidate(path)
            || !path_allowed_by_roots(path, allowed_paths)
            || !seen.insert(path.to_string())
        {
            continue;
        }
        let size_bytes = parts[2].trim().parse::<u64>().unwrap_or(0);
        let writable = parts[3].trim() == "1";
        let label = path.rsplit('/').next().unwrap_or(path).to_string();
        items.push(DiscoveredConfigFile {
            path: path.to_string(),
            label,
            category: category.to_string(),
            size_bytes,
            writable,
            validator: infer_config_validator(path),
            risk: infer_config_risk(path).to_string(),
        });
        if items.len() >= 120 {
            break;
        }
    }
    ServerConfigCatalog { items }
}

/// Strictly allowlisted read-only configuration syntax validator (no arbitrary shell execution).
pub async fn validate_server_config(
    conn: &ConnectedSftp,
    validator: &str,
    path: Option<&str>,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let (title, cmd) = match validator.trim() {
        "nginx" => (
            "Nginx 配置语法校验 (nginx -t)".to_string(),
            "(nginx -t 2>&1 || /usr/sbin/nginx -t 2>&1 || /usr/local/nginx/sbin/nginx -t 2>&1)"
                .to_string(),
        ),
        "sshd" => (
            "SSH 服务配置校验 (sshd -t)".to_string(),
            "(sshd -t 2>&1 || /usr/sbin/sshd -t 2>&1)".to_string(),
        ),
        "haproxy" => {
            let p = crate::ssh::sftp_ops::normalize_remote_path(
                path.unwrap_or("/etc/haproxy/haproxy.cfg"),
            )?;
            (
                "HAProxy 配置校验 (haproxy -c)".to_string(),
                format!("haproxy -c -f {} 2>&1", shell_single_quote(&p)),
            )
        }
        "caddy" => {
            let p = crate::ssh::sftp_ops::normalize_remote_path(
                path.unwrap_or("/etc/caddy/Caddyfile"),
            )?;
            (
                "Caddy 配置校验 (caddy validate)".to_string(),
                format!("caddy validate --config {} 2>&1", shell_single_quote(&p)),
            )
        }
        "systemd" => {
            let p = crate::ssh::sftp_ops::normalize_remote_path(path.unwrap_or(""))?;
            if p == "." {
                return Err(MavltBackupError::Validation("缺少 systemd unit 路径".into()));
            }
            (
                "Systemd Unit 校验 (systemd-analyze verify)".to_string(),
                format!("systemd-analyze verify {} 2>&1", shell_single_quote(&p)),
            )
        }
        other => {
            return Err(MavltBackupError::Validation(format!(
                "不支持的配置校验器：{other}（仅支持 nginx / sshd / haproxy / caddy / systemd）"
            )));
        }
    };
    let res = conn
        .exec_remote_with_cap(&cmd, None, Duration::from_secs(15), 256 * 1024, cancel)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_config_files_filters_secrets_and_assigns_validators() {
        let raw = "\
CFG|web|/etc/nginx/nginx.conf|2048|1
CFG|web|/etc/nginx/conf.d/app.conf|1024|1
CFG|system|/etc/shadow|999|0
CFG|system|/etc/ssh/sshd_config|3300|1
CFG|app|/opt/app/id_rsa|1675|0
CFG|app|/opt/app/application-prod.yml|4096|1
CFG|app|/opt/app/application-prod.yml.mavlt.bak.20261220-120000|4096|1
";
        let cat = parse_config_files(raw, &[]);
        assert_eq!(cat.items.len(), 4);
        assert!(cat.items.iter().all(|i| !i.path.contains("shadow") && !i.path.contains("id_rsa") && !i.path.contains(".mavlt.bak.")));
        let ng = cat.items.iter().find(|i| i.path == "/etc/nginx/nginx.conf").unwrap();
        assert_eq!(ng.validator.as_deref(), Some("nginx"));
        assert_eq!(ng.risk, "normal");
        let sshd = cat.items.iter().find(|i| i.path == "/etc/ssh/sshd_config").unwrap();
        assert_eq!(sshd.validator.as_deref(), Some("sshd"));
        assert_eq!(sshd.risk, "high");

        // Allowed roots filter
        let scoped = parse_config_files(raw, &["/opt/app".into()]);
        assert_eq!(scoped.items.len(), 1);
        assert_eq!(scoped.items[0].path, "/opt/app/application-prod.yml");
    }

    #[test]
    fn test_parse_server_metrics_linux_sample() {
        let sample = r#"
===MVB_HOST===
prod-db-01
===MVB_OS===
Ubuntu 22.04.4 LTS
===MVB_KERNEL===
5.15.0-112-generic
===MVB_ARCH===
x86_64
===MVB_IP===
10.0.1.25
127.0.0.1
===MVB_UPTIME===
1234567
===MVB_LOAD===
0.42 0.38 0.31
===MVB_CORES===
8
===MVB_CPU===
14.6
===MVB_MEM===
MemTotal: 16384000
MemFree: 2048000
MemAvailable: 10240000
SwapTotal: 2097152
SwapFree: 1572864
===MVB_DISK===
/dev/vda1 104857600 41943040 62914560 40% /
tmpfs 8192000 1024 8190976 1% /run
/dev/vdb1 524288000 471859200 52428800 90% /home/data
===MVB_PROCS===
1234 mysql 12.5 28.4 /usr/sbin/mysqld --daemonize
2345 root 2.1 1.2 /usr/bin/dockerd
===MVB_DOCKER===
mysql-prod|mysql:8.0|running|Up 14 days
redis-cache|redis:7|exited|Exited (0) 2 days ago
===MVB_SYSTEMD===
0
"#;
        let m = parse_server_metrics(sample);
        assert_eq!(m.hostname, "prod-db-01");
        assert_eq!(m.os_pretty, "Ubuntu 22.04.4 LTS");
        assert_eq!(m.cpu_cores, 8);
        assert_eq!(m.cpu_usage_pct, Some(14.6));
        assert_eq!(m.ip_addrs, vec!["10.0.1.25"]);
        assert_eq!(m.uptime_secs, Some(1234567));
        assert!(m.uptime_human.contains("14 天"));
        assert_eq!(m.mem_total_mb, 16000);
        assert_eq!(m.mem_avail_mb, 10000);
        assert_eq!(m.mem_used_mb, 6000);
        assert!((m.mem_usage_pct - 37.5).abs() < 0.2);
        assert_eq!(m.swap_total_mb, 2048);
        assert_eq!(m.swap_used_mb, 512);
        assert_eq!(m.disks.len(), 2); // tmpfs filtered out
        assert_eq!(m.disks[0].mount, "/home/data"); // sorted by highest usage pct
        assert_eq!(m.disks[0].use_pct, 90);
        assert_eq!(m.top_processes.len(), 2);
        assert_eq!(m.top_processes[0].pid, "1234");
        assert_eq!(m.docker_running, Some(1));
        assert_eq!(m.docker_total, Some(2));
        assert_eq!(m.systemd_failed, Some(0));
    }

    #[test]
    fn test_parse_log_sources_filters_sensitive_paths_and_dedups() {
        let sample = r#"
===MVB_JCTL===
1
===MVB_SVCS===
nginx|failed
mysql|active
nginx|active
===MVB_FILES===
/var/log/syslog|4096
/var/log/nginx/error.log|1024
/var/log/nginx/error.log|1024
/etc/shadow|512
===MVB_DOCKER===
app-web|running
"#;
        let s = parse_log_sources(sample);
        assert!(s.has_journalctl);
        assert_eq!(s.services.len(), 2);
        assert_eq!(s.services[0].name, "nginx");
        assert_eq!(s.services[0].state, "failed");
        assert_eq!(s.files.len(), 2); // /etc/shadow blocked + duplicate deduped
        assert_eq!(s.files[0].label, "syslog");
        assert_eq!(s.files[1].label, "nginx/error.log");
        assert_eq!(s.docker_containers.len(), 1);
        assert_eq!(s.docker_containers[0].name, "app-web");
    }

    #[test]
    fn test_validate_docker_container_name() {
        assert_eq!(validate_docker_container_name("nginx_prod-1.2").unwrap(), "nginx_prod-1.2");
        assert!(validate_docker_container_name("").is_err());
        assert!(validate_docker_container_name("-all").is_err());
        assert!(validate_docker_container_name("web;rm -rf /").is_err());
        assert!(validate_docker_container_name("a/b").is_err());
        assert!(validate_docker_container_name(&"a".repeat(129)).is_err());
    }

    #[test]
    fn test_validate_systemd_unit_name_and_net_probe_target() {
        assert_eq!(validate_systemd_unit_name("nginx.service").unwrap(), "nginx");
        assert_eq!(validate_systemd_unit_name("postgresql@15-main").unwrap(), "postgresql@15-main");
        assert!(validate_systemd_unit_name("-bad").is_err());
        assert!(validate_systemd_unit_name("nginx;id").is_err());

        assert_eq!(validate_net_probe_target("10.0.0.5:3306").unwrap(), ("10.0.0.5".into(), 3306));
        assert_eq!(validate_net_probe_target("[2001:db8::1]:443").unwrap(), ("2001:db8::1".into(), 443));
        assert!(validate_net_probe_target("10.0.0.5").is_err());
        assert!(validate_net_probe_target("10.0.0.5:0").is_err());
        assert!(validate_net_probe_target("10.0.0.5;id:80").is_err());
    }

    #[test]
    fn test_parse_server_metrics_network_and_attack_alerts() {
        let sample = r#"
===MVB_HOST===
edge-gw-01
===MVB_CORES===
4
===MVB_CPU===
94.2
===MVB_MEM===
MemTotal: 8192000
MemAvailable: 500000
===MVB_DISK===
/dev/vda1 100000 95000 5000 95% /
===MVB_SYSTEMD===
2
===MVB_NET===
eth0|104857600|80000|0|1200|209715200|90000|0|50
docker0|5000|10|0|0|5000|10|0|0
===MVB_TCP===
COUNTS|412|350|120
245|203.0.113.55
12|198.51.100.7
===MVB_SEC===
SSH_FAIL_24H|280
SSH_IP|198.51.100.99|110
WHO|ops pts/0 2026-12-20 11:00 (198.51.100.2)
FAIL2BAN|active
"#;
        let m = parse_server_metrics(sample);
        assert_eq!(m.net_ifaces.len(), 2);
        // Host totals exclude docker0 when physical eth0 is present
        assert_eq!(m.net_total_rx_bytes, 104_857_600);
        assert_eq!(m.net_total_tx_bytes, 209_715_200);
        assert_eq!(m.tcp_established, 412);
        assert_eq!(m.tcp_syn_recv, 350);
        assert_eq!(m.tcp_time_wait, 120);
        assert_eq!(m.security_pulse.ssh_failed_24h, 280);
        assert_eq!(m.security_pulse.ssh_fail_top_ips[0].ip, "198.51.100.99");
        assert_eq!(m.security_pulse.conn_top_ips[0].count, 245);
        assert_eq!(m.security_pulse.fail2ban_status, "active");
        assert_eq!(m.security_pulse.active_sessions.len(), 1);

        let codes: Vec<&str> = m.alerts.iter().map(|a| a.code.as_str()).collect();
        assert!(codes.contains(&"ssh_bruteforce"));
        assert!(codes.contains(&"syn_flood"));
        assert!(codes.contains(&"conn_flood"));
        assert!(codes.contains(&"disk_critical"));
        assert!(codes.contains(&"cpu_high"));
        assert!(codes.contains(&"mem_high"));
        assert!(codes.contains(&"systemd_failed"));
        assert!(codes.contains(&"net_drops"));
    }

    #[test]
    fn test_parse_java_apps_and_redaction() {
        let sample = r#"
===MVB_PORTS===
11760|8080
11760|9090
16643|8081
===MVB_JAVA===
PROC|/data/order-svc|order-api|11760|appuser|12.4|18.2|1048576|3-04:12:00|/usr/bin/java -Xms512m -Xmx2g -Dspring.datasource.password=SuperSecret99 -jar /data/order-svc/order-service.jar --spring.profiles.active=prod
JLOG|11760|/data/order-svc/logs/order.log|2048000
JLOG|11760|/etc/shadow|512
PROC|/opt/tomcat| |16643|tomcat|3.1|9.5|524288|02:15:10|/usr/local/jdk17/bin/java -Xmx1g -Dcatalina.base=/opt/tomcat-pay org.apache.catalina.startup.Bootstrap start
JLOG|16643|/opt/tomcat-pay/logs/catalina.out|512000
"#;
        let apps = parse_java_apps(sample);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].pid, 11760);
        assert_eq!(apps[0].name, "order-service.jar");
        assert_eq!(apps[0].rss_mb, 1024);
        assert_eq!(apps[0].heap_args, "-Xms512m -Xmx2g");
        assert_eq!(apps[0].ports, vec![8080, 9090]);
        assert_eq!(apps[0].systemd_unit.as_deref(), Some("order-api"));
        assert_eq!(apps[0].log_files.len(), 1); // /etc/shadow filtered out
        assert_eq!(apps[0].log_files[0].label, "order-svc/order.log");
        assert!(!apps[0].command_brief.contains("SuperSecret99"));

        assert_eq!(apps[1].pid, 16643);
        assert_eq!(apps[1].name, "Tomcat (tomcat-pay)");
        assert_eq!(apps[1].ports, vec![8081]);
        assert_eq!(apps[1].systemd_unit, None);
        assert_eq!(apps[1].log_files[0].label, "tomcat-pay/catalina.out");
    }

    #[test]
    fn test_parse_log_sources_includes_app_logs() {
        let sample = r#"
===MVB_JCTL===
1
===MVB_APP_FILES===
/data/order/logs/spring.log|102400
/var/log/syslog|4096
/etc/shadow|512
===MVB_FILES===
/var/log/syslog|4096
"#;
        let s = parse_log_sources(sample);
        assert_eq!(s.app_logs.len(), 1);
        assert_eq!(s.app_logs[0].path, "/data/order/logs/spring.log");
        assert_eq!(s.app_logs[0].label, "order/spring.log");
        assert_eq!(s.files.len(), 1);
    }
}
