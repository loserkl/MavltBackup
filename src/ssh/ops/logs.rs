//! Remote log source discovery, directory scanning, and bounded log reading.

use super::*;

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
                        || !unit.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':')
                        })
                    {
                        return Err(MavltBackupError::Validation("非法的 systemd 服务名".into()));
                    }
                    let fetch_n = if has_filter { 4000 } else { n };
                    (
                        format!("服务日志 · {unit}"),
                        format!(
                            "journalctl --no-pager -u {} -n {fetch_n} 2>&1",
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
                return Err(MavltBackupError::Validation(
                    "非法的 Docker 容器名称".into(),
                ));
            }
            let fetch_n = if has_filter { 4000 } else { n };
            (
                format!("容器 · {cname}"),
                format!(
                    "docker logs --tail {fetch_n} -- {} 2>&1",
                    shell_single_quote(cname)
                ),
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
            pipeline = format!(
                "({pipeline}) | grep -iE {ctx}-- {} || true",
                shell_single_quote(pat)
            );
        }
    }
    if let Some(k) = kw {
        // Apply context lines on keyword search when no level filter already applied them, or always if requested
        let ctx = format_grep_ctx_flags(before, after);
        pipeline = format!(
            "({pipeline}) | grep -iF {ctx}-- {} || true",
            shell_single_quote(k)
        );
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
