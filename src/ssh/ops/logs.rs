//! Remote log source discovery, directory scanning, bounded log reading, and time-range export.

use super::*;
use chrono::{Local, NaiveDate, NaiveDateTime, SecondsFormat, TimeZone};

/// Maximum bytes exported for a single time-range log download (16 MiB).
pub const MAX_LOG_EXPORT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum lines exported when downloading without a time-range filter.
pub const MAX_LOG_EXPORT_LINES: usize = 50_000;

/// Validated, shell-safe time window for server and local log queries/exports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogTimeRange {
    /// Canonical wall-clock start time (`YYYY-MM-DD HH:MM:SS`).
    pub since: Option<String>,
    /// Canonical wall-clock end time (`YYYY-MM-DD HH:MM:SS`).
    pub until: Option<String>,
    /// Resolved UTC start timestamp (used by UTC-aware sources such as Docker and local tracing logs).
    pub since_utc: Option<DateTime<Utc>>,
    /// Resolved UTC end timestamp.
    pub until_utc: Option<DateTime<Utc>>,
}

impl LogTimeRange {
    pub fn is_active(&self) -> bool {
        self.since.is_some() || self.until.is_some()
    }
}

fn parse_single_timestamp(raw: &str, is_end: bool) -> Result<(String, Option<DateTime<Utc>>)> {
    let s = raw.trim();
    if s.len() > 40
        || s.bytes().any(|b| {
            !(b.is_ascii_digit() || matches!(b, b'-' | b':' | b' ' | b'T' | b'Z' | b'+' | b'.'))
        })
    {
        return Err(MavltBackupError::Validation(
            "时间格式无效，请使用 YYYY-MM-DD HH:MM:SS 或 ISO-8601 格式".into(),
        ));
    }

    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        let wall = dt.naive_local().format("%Y-%m-%d %H:%M:%S").to_string();
        return Ok((wall, Some(dt.with_timezone(&Utc))));
    }

    for fmt in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            let utc = Local
                .from_local_datetime(&ndt)
                .earliest()
                .map(|d| d.with_timezone(&Utc));
            return Ok((ndt.format("%Y-%m-%d %H:%M:%S").to_string(), utc));
        }
    }

    for fmt in ["%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            let adjusted = if is_end {
                ndt + chrono::Duration::seconds(59)
            } else {
                ndt
            };
            let utc = Local
                .from_local_datetime(&adjusted)
                .earliest()
                .map(|d| d.with_timezone(&Utc));
            return Ok((adjusted.format("%Y-%m-%d %H:%M:%S").to_string(), utc));
        }
    }

    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        let ndt = if is_end {
            d.and_hms_opt(23, 59, 59)
        } else {
            d.and_hms_opt(0, 0, 0)
        }
        .ok_or_else(|| MavltBackupError::Validation("无效的日期值".into()))?;
        let utc = Local
            .from_local_datetime(&ndt)
            .earliest()
            .map(|dt| dt.with_timezone(&Utc));
        return Ok((ndt.format("%Y-%m-%d %H:%M:%S").to_string(), utc));
    }

    Err(MavltBackupError::Validation(
        "时间格式无效，请使用 YYYY-MM-DD HH:MM:SS 或 ISO-8601 格式".into(),
    ))
}

/// Strictly validates optional `since` / `until` bounds and ensures `since <= until`.
pub fn parse_log_time_range(since: Option<&str>, until: Option<&str>) -> Result<LogTimeRange> {
    let since_clean = since.map(str::trim).filter(|s| !s.is_empty());
    let until_clean = until.map(str::trim).filter(|s| !s.is_empty());

    let (since_wall, since_utc) = match since_clean {
        Some(v) => {
            let (w, u) = parse_single_timestamp(v, false)?;
            (Some(w), u)
        }
        None => (None, None),
    };
    let (until_wall, until_utc) = match until_clean {
        Some(v) => {
            let (w, u) = parse_single_timestamp(v, true)?;
            (Some(w), u)
        }
        None => (None, None),
    };

    if let (Some(s), Some(u)) = (&since_wall, &until_wall) {
        if s > u {
            return Err(MavltBackupError::Validation(
                "开始时间不能晚于结束时间".into(),
            ));
        }
    }
    if let (Some(su), Some(uu)) = (since_utc, until_utc) {
        if su > uu {
            return Err(MavltBackupError::Validation(
                "开始时间不能晚于结束时间".into(),
            ));
        }
    }

    Ok(LogTimeRange {
        since: since_wall,
        until: until_wall,
        since_utc,
        until_utc,
    })
}

/// POSIX `awk` program that filters multi-format logs (ISO/Java/Spring/MySQL/JSON,
/// Nginx/Apache CLF, `dmesg -T`, and Syslog) by `[since, until]` while preserving
/// multi-line continuation entries such as Java stack traces.
const AWK_TIME_RANGE_PROGRAM: &str = r#"BEGIN{mon["Jan"]="01";mon["Feb"]="02";mon["Mar"]="03";mon["Apr"]="04";mon["May"]="05";mon["Jun"]="06";mon["Jul"]="07";mon["Aug"]="08";mon["Sep"]="09";mon["Oct"]="10";mon["Nov"]="11";mon["Dec"]="12";in_range=0;}
{ts="";if(match($0,/[0-9][0-9][0-9][0-9][-\/][0-9][0-9][-\/][0-9][0-9][T ][0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)){r=substr($0,RSTART,19);ts=substr(r,1,4) "-" substr(r,6,2) "-" substr(r,9,2) " " substr(r,12,8);}else if(match($0,/[0-9][0-9]\/[A-Z][a-z][a-z]\/[0-9][0-9][0-9][0-9]:[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)){r=substr($0,RSTART,20);m=mon[substr(r,4,3)];if(m!="")ts=substr(r,8,4) "-" m "-" substr(r,1,2) " " substr(r,13,8);}else if(match($0,/[A-Z][a-z][a-z] +[0-9][0-9]? [0-9][0-9]:[0-9][0-9]:[0-9][0-9] [0-9][0-9][0-9][0-9]/)){r=substr($0,RSTART,RLENGTH);n=split(r,p,/ +/);m=mon[p[1]];if(m!=""&&n==4)ts=sprintf("%s-%s-%02d %s",p[4],m,p[2]+0,p[3]);}else if(match($0,/^[A-Z][a-z][a-z] +[0-9][0-9]? [0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)){r=substr($0,RSTART,RLENGTH);n=split(r,p,/ +/);m=mon[p[1]];if(m!=""&&n==3){yr=def_year+0;if(until!=""&&substr(until,6,2)=="01"&&m=="12")yr=yr-1;ts=sprintf("%04d-%s-%02d %s",yr,m,p[2]+0,p[3]);}}
if(ts!=""){ok=1;if(since!=""&&ts<since)ok=0;if(until!=""&&ts>until)ok=0;in_range=ok;}
if(in_range)print $0;}"#;

fn build_awk_time_range_filter(range: &LogTimeRange) -> String {
    let since_val = range.since.as_deref().unwrap_or("");
    let until_val = range.until.as_deref().unwrap_or("");
    let def_year = range
        .until
        .as_deref()
        .or(range.since.as_deref())
        .and_then(|s| s.get(0..4))
        .map(str::to_string)
        .unwrap_or_else(|| Utc::now().format("%Y").to_string());
    format!(
        "awk -v since={} -v until={} -v def_year={} {}",
        shell_single_quote(since_val),
        shell_single_quote(until_val),
        shell_single_quote(&def_year),
        shell_single_quote(AWK_TIME_RANGE_PROGRAM),
    )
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
          sz=$(stat -c '%s' "$tgt" 2>/dev/null || stat -f '%z' "$tgt" 2>/dev/null || echo 0)
          printf '%s|%s\n' "$tgt" "${sz:-0}"
          ;;
        *)
          if [ "$bn" = "1" ] || [ "$bn" = "2" ]; then
            sz=$(stat -c '%s' "$tgt" 2>/dev/null || stat -f '%z' "$tgt" 2>/dev/null || echo 0)
            printf '%s|%s\n' "$tgt" "${sz:-0}"
          fi
          ;;
      esac
    fi
  done
  cwd=$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)
  if [ -n "$cwd" ] && [ -d "$cwd/logs" ]; then
    find "$cwd/logs" -maxdepth 2 -type f \( -name '*.log' -o -name '*.out' \) -readable 2>/dev/null | head -n 6 | while IFS= read -r fp; do
      sz=$(stat -c '%s' "$fp" 2>/dev/null || stat -f '%z' "$fp" 2>/dev/null || echo 0)
      printf '%s|%s\n' "$fp" "${sz:-0}"
    done
  fi
done
for root in /opt /srv /data /home /www/wwwlogs; do
  [ -d "$root" ] || continue
  find "$root" -maxdepth 3 -type f \( -name '*.log' -o -name 'catalina.out' -o -name 'nohup.out' \) -readable -mtime -14 2>/dev/null | head -n 12 | while IFS= read -r fp; do
    sz=$(stat -c '%s' "$fp" 2>/dev/null || stat -f '%z' "$fp" 2>/dev/null || echo 0)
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
    sz=$(stat -c '%s' "$fp" 2>/dev/null || stat -f '%z' "$fp" 2>/dev/null || echo 0)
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
                        && clean.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':')
                        })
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
                        let label = p.strip_prefix("/var/log/").unwrap_or(p).to_string();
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

pub(super) fn compact_log_label(path: &str) -> String {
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

#[allow(clippy::too_many_arguments)]
fn build_server_log_pipeline(
    kind: &str,
    target: &str,
    lines: usize,
    keyword: Option<&str>,
    level: Option<&str>,
    before_lines: usize,
    after_lines: usize,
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
    let before = before_lines.min(20);
    let after = after_lines.min(50);
    let has_filter = kw.is_some() || lv.is_some();
    let has_range = range.is_active();

    let (title, base_cmd, clean_target): (String, String, String) = match kind {
        "journal" => {
            let t = target.trim();
            let mut time_flags = String::new();
            if let Some(ref s) = range.since {
                time_flags.push_str(&format!(" --since {}", shell_single_quote(s)));
            }
            if let Some(ref u) = range.until {
                time_flags.push_str(&format!(" --until {}", shell_single_quote(u)));
            }
            let limit_flag = if has_range {
                if export_mode {
                    String::new()
                } else {
                    " -n 20000".into()
                }
            } else if export_mode {
                format!(" -n {n}")
            } else if has_filter {
                " -n 4000".into()
            } else {
                format!(" -n {n}")
            };
            match t {
                "" | "system" => (
                    "系统日志 (journalctl)".into(),
                    format!("journalctl --no-pager{time_flags}{limit_flag} 2>&1"),
                    "system".into(),
                ),
                "errors" => {
                    let err_limit = if has_range {
                        limit_flag
                    } else if export_mode {
                        format!(" -n {n}")
                    } else if kw.is_some() {
                        " -n 4000".into()
                    } else {
                        format!(" -n {n}")
                    };
                    (
                        "系统错误日志 (priority >= err)".into(),
                        format!("journalctl --no-pager -p err{time_flags}{err_limit} 2>&1"),
                        "errors".into(),
                    )
                }
                "kernel" => (
                    "内核日志 (journalctl -k)".into(),
                    format!("journalctl --no-pager -k{time_flags}{limit_flag} 2>&1"),
                    "kernel".into(),
                ),
                unit => {
                    if unit.len() > 128
                        || unit.starts_with('-')
                        || !unit.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':')
                        })
                    {
                        return Err(MavltBackupError::Validation("非法的 systemd 服务名".into()));
                    }
                    (
                        format!("服务日志 · {unit}"),
                        format!(
                            "journalctl --no-pager -u {}{time_flags}{limit_flag} 2>&1",
                            shell_single_quote(unit)
                        ),
                        unit.to_string(),
                    )
                }
            }
        }
        "file" => {
            let path = crate::ssh::sftp_ops::normalize_remote_path(target)?;
            if path == "/" || path == "." {
                return Err(MavltBackupError::Validation(
                    "请指定具体的日志文件路径".into(),
                ));
            }
            crate::ssh::sftp_ops::guard_sensitive_read_path(&path)?;
            let q = shell_single_quote(&path);
            let is_gz = path.to_ascii_lowercase().ends_with(".gz");
            let cmd = if has_range {
                let awk = build_awk_time_range_filter(range);
                let reader = if is_gz {
                    format!("(gzip -dc -- {q} 2>/dev/null || zcat -- {q})")
                } else {
                    format!("cat -- {q}")
                };
                format!(
                    "if [ ! -f {q} ] || [ ! -r {q} ]; then echo '日志文件不存在或无读取权限' >&2; exit 1; fi; {reader} | {awk}"
                )
            } else {
                let fetch_n = if export_mode {
                    n
                } else if has_filter {
                    8000
                } else {
                    n
                };
                if is_gz {
                    format!("(gzip -dc -- {q} 2>&1 || zcat -- {q} 2>&1) | tail -n {fetch_n}")
                } else {
                    format!("tail -n {fetch_n} -- {q} 2>&1")
                }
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
                return Err(MavltBackupError::Validation(
                    "非法的 Docker 容器名称".into(),
                ));
            }
            let mut flags = String::new();
            if let Some(su) = range.since_utc {
                flags.push_str(&format!(
                    " --since {}",
                    shell_single_quote(&su.to_rfc3339_opts(SecondsFormat::Secs, true))
                ));
            } else if let Some(ref s) = range.since {
                flags.push_str(&format!(
                    " --since {}",
                    shell_single_quote(&s.replace(' ', "T"))
                ));
            }
            if let Some(uu) = range.until_utc {
                flags.push_str(&format!(
                    " --until {}",
                    shell_single_quote(&uu.to_rfc3339_opts(SecondsFormat::Secs, true))
                ));
            } else if let Some(ref u) = range.until {
                flags.push_str(&format!(
                    " --until {}",
                    shell_single_quote(&u.replace(' ', "T"))
                ));
            }
            if !(export_mode && has_range) {
                let fetch_n = if export_mode {
                    n
                } else if has_filter || has_range {
                    4000
                } else {
                    n
                };
                flags.push_str(&format!(" --tail {fetch_n}"));
            }
            (
                format!("容器 · {cname}"),
                format!("docker logs{flags} -- {} 2>&1", shell_single_quote(cname)),
                cname.to_string(),
            )
        }
        "dmesg" => {
            let cmd = if has_range {
                let awk = build_awk_time_range_filter(range);
                format!("(dmesg -T 2>/dev/null || dmesg 2>&1) | {awk}")
            } else {
                let fetch_n = if export_mode {
                    n
                } else if has_filter {
                    4000
                } else {
                    n
                };
                format!("(dmesg -T 2>/dev/null || dmesg 2>&1) | tail -n {fetch_n}")
            };
            ("内核消息 (dmesg)".into(), cmd, "dmesg".into())
        }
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
            pipeline = format!(
                "({pipeline}) | grep -iE {ctx}-- {} || true",
                shell_single_quote(pat)
            );
        }
    }
    if let Some(k) = kw {
        let ctx = format_grep_ctx_flags(before, after);
        pipeline = format!(
            "({pipeline}) | grep -iF {ctx}-- {} || true",
            shell_single_quote(k)
        );
    }
    if !export_mode && (has_filter || has_range) {
        pipeline = format!("({pipeline}) | tail -n {n}");
    }

    Ok((title, pipeline, clean_target, n))
}

/// Validates and reads a remote server log from `journal`, `file` (including `.gz` rotated logs), `docker`, or `dmesg`.
/// Supports optional time-range filtering (`since` / `until`), bounded preview limits, safe grep filters with stack-trace
/// context, and inline credential redaction.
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
    since: Option<&str>,
    until: Option<&str>,
    cancel: &CancellationToken,
) -> Result<ServerLogResponse> {
    let range = parse_log_time_range(since, until)?;
    let (title, pipeline, clean_target, n) = build_server_log_pipeline(
        kind,
        target,
        lines,
        keyword,
        level,
        before_lines,
        after_lines,
        &range,
        false,
    )?;

    let res = conn
        .exec_remote_with_cap(&pipeline, None, Duration::from_secs(25), 512 * 1024, cancel)
        .await?;
    if res.exit_code != 0 && res.stdout.is_empty() && !res.stderr.trim().is_empty() {
        return Err(MavltBackupError::Validation(redact_exec_output(
            res.stderr.trim(),
        )));
    }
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

/// Exports a remote server log for an optional time range (`since`..`until`) with a generous 16 MiB cap
/// and mandatory inline credential redaction.
#[allow(clippy::too_many_arguments)]
pub async fn export_server_log(
    conn: &ConnectedSftp,
    kind: &str,
    target: &str,
    lines: usize,
    keyword: Option<&str>,
    level: Option<&str>,
    before_lines: usize,
    after_lines: usize,
    since: Option<&str>,
    until: Option<&str>,
    cancel: &CancellationToken,
) -> Result<ServerLogResponse> {
    let range = parse_log_time_range(since, until)?;
    let (title, pipeline, clean_target, n) = build_server_log_pipeline(
        kind,
        target,
        lines,
        keyword,
        level,
        before_lines,
        after_lines,
        &range,
        true,
    )?;

    let res = conn
        .exec_remote_with_cap(
            &pipeline,
            None,
            Duration::from_secs(60),
            MAX_LOG_EXPORT_BYTES,
            cancel,
        )
        .await?;
    if res.exit_code != 0 && res.stdout.is_empty() && !res.stderr.trim().is_empty() {
        return Err(MavltBackupError::Validation(redact_exec_output(
            res.stderr.trim(),
        )));
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_log_time_range_formats_and_validation() {
        let r = parse_log_time_range(
            Some("2026-12-20T13:00:00+08:00"),
            Some("2026-12-20T14:30:00+08:00"),
        )
        .unwrap();
        assert!(r.is_active());
        assert_eq!(r.since.as_deref(), Some("2026-12-20 13:00:00"));
        assert_eq!(r.until.as_deref(), Some("2026-12-20 14:30:00"));
        assert!(r.since_utc.is_some());
        assert!(r.until_utc.is_some());

        // Minute-only until expands to :59; date-only expands to full day
        let r2 = parse_log_time_range(Some("2026-12-20T13:00"), Some("2026-12-20T13:30")).unwrap();
        assert_eq!(r2.since.as_deref(), Some("2026-12-20 13:00:00"));
        assert_eq!(r2.until.as_deref(), Some("2026-12-20 13:30:59"));

        let r3 = parse_log_time_range(Some("2026-12-19"), Some("2026-12-19")).unwrap();
        assert_eq!(r3.since.as_deref(), Some("2026-12-19 00:00:00"));
        assert_eq!(r3.until.as_deref(), Some("2026-12-19 23:59:59"));

        // Reversed range rejected
        assert!(
            parse_log_time_range(Some("2026-12-20 15:00:00"), Some("2026-12-20 14:00:00")).is_err()
        );
        // Shell metacharacters rejected
        assert!(parse_log_time_range(Some("2026-12-20 13:00:00; rm -rf /"), None).is_err());
        assert!(parse_log_time_range(Some("$(id)"), None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_awk_time_range_filter_multi_format_and_java_stacktrace() {
        let range =
            parse_log_time_range(Some("2026-12-20 13:00:00"), Some("2026-12-20 13:30:00")).unwrap();
        let sample = "\
2026-12-20 12:59:59.001 INFO before-window
    at com.example.ShouldNotAppear(Old.java:10)
2026-12-20 13:05:12.456 ERROR java-exception-in-window
java.lang.NullPointerException: boom
    at com.example.OrderService.pay(OrderService.java:42)
127.0.0.1 - - [20/Dec/2026:13:10:00 +0800] \"GET /health HTTP/1.1\" 200 2
2026/12/20 13:15:30 [error] 123#0: nginx-err-in-window
Dec 20 13:20:01 host sshd[10]: syslog-in-window
[Sun Dec 20 13:25:00 2026] dmesg-in-window
{\"ts\":\"2026-12-20T13:29:59Z\",\"msg\":\"json-in-window\"}
2026-12-20 13:30:01.000 INFO after-window
    at com.example.ShouldNotAppear(New.java:20)
";
        let awk_cmd = build_awk_time_range_filter(&range);
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(&awk_cmd)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh for awk test");
        {
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(sample.as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "awk failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains("before-window"), "got:\n{text}");
        assert!(!text.contains("Old.java"), "got:\n{text}");
        assert!(text.contains("java-exception-in-window"), "got:\n{text}");
        assert!(text.contains("NullPointerException"), "got:\n{text}");
        assert!(text.contains("OrderService.java:42"), "got:\n{text}");
        assert!(text.contains("/health"), "got:\n{text}");
        assert!(text.contains("nginx-err-in-window"), "got:\n{text}");
        assert!(text.contains("syslog-in-window"), "got:\n{text}");
        assert!(text.contains("dmesg-in-window"), "got:\n{text}");
        assert!(text.contains("json-in-window"), "got:\n{text}");
        assert!(!text.contains("after-window"), "got:\n{text}");
        assert!(!text.contains("New.java"), "got:\n{text}");
    }
}
