use crate::config::SecurityConfig;
use crate::error::{MavltBackupError, Result};
use crate::security::exec_guard::{audit_dangerous_script, redact_exec_output};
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
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredLogFile {
    pub path: String,
    pub label: String,
    pub size_bytes: u64,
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
}

const LOG_SOURCES_PROBE_SCRIPT: &str = r#"
echo "===MVB_JCTL==="
if command -v journalctl >/dev/null 2>&1; then echo "1"; else echo "0"; fi
echo "===MVB_SVCS==="
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-units --type=service --state=failed --no-legend --no-pager 2>/dev/null | awk '{sub(/\.service$/, "", $1); if ($1 != "") print $1 "|failed"}' | head -n 10
  systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{sub(/\.service$/, "", $1); if ($1 != "") print $1 "|active"}' | head -n 24
fi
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
        files,
        docker_containers,
    }
}

/// Validates and reads a remote server log from `journal`, `file`, `docker`, or `dmesg`.
/// Applies strict path/identifier validation, bounded line limits, optional safe grep filter,
/// and inline credential redaction.
pub async fn read_server_log(
    conn: &ConnectedSftp,
    kind: &str,
    target: &str,
    lines: usize,
    keyword: Option<&str>,
    level: Option<&str>,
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

    let (title, base_cmd, clean_target): (String, String, String) = match kind {
        "journal" => {
            let t = target.trim();
            match t {
                "" | "system" => (
                    "系统日志 (journalctl)".into(),
                    if kw.is_some() || lv.is_some() {
                        "journalctl --no-pager -n 3000 2>&1".into()
                    } else {
                        format!("journalctl --no-pager -n {n} 2>&1")
                    },
                    "system".into(),
                ),
                "errors" => (
                    "系统错误日志 (priority >= err)".into(),
                    if kw.is_some() {
                        "journalctl --no-pager -p err -n 3000 2>&1".into()
                    } else {
                        format!("journalctl --no-pager -p err -n {n} 2>&1")
                    },
                    "errors".into(),
                ),
                "kernel" => (
                    "内核日志 (journalctl -k)".into(),
                    if kw.is_some() || lv.is_some() {
                        "journalctl --no-pager -k -n 3000 2>&1".into()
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
                    let fetch_n = if kw.is_some() || lv.is_some() { 3000 } else { n };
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
            let cmd = if kw.is_some() || lv.is_some() {
                format!("tail -n 5000 -- {q} 2>&1")
            } else {
                format!("tail -n {n} -- {q} 2>&1")
            };
            (format!("文件 · {path}"), cmd, path)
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
            let fetch_n = if kw.is_some() || lv.is_some() { 3000 } else { n };
            (
                format!("容器 · {cname}"),
                format!("docker logs --tail {fetch_n} -- {} 2>&1", shell_single_quote(cname)),
                cname.to_string(),
            )
        }
        "dmesg" => (
            "内核消息 (dmesg)".into(),
            if kw.is_some() || lv.is_some() {
                "(dmesg -T 2>/dev/null || dmesg 2>&1) | tail -n 3000".into()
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
        let pat = match level_str.as_str() {
            "error" => "error|err|fatal|crit|emerg|panic|exception|failed",
            "warn" => "warn|warning|notice",
            _ => "",
        };
        if !pat.is_empty() {
            pipeline = format!("({pipeline}) | grep -iE -- {} || true", shell_single_quote(pat));
        }
    }
    if let Some(k) = kw {
        pipeline = format!("({pipeline}) | grep -iF -- {} || true", shell_single_quote(k));
    }
    if kw.is_some() || lv.is_some() {
        pipeline = format!("({pipeline}) | tail -n {n}");
    }

    let res = conn
        .exec_remote(&pipeline, None, Duration::from_secs(20), cancel)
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
            audit_dangerous_script(raw)?;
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
    })
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
