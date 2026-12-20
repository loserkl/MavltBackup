//! Remote configuration file catalog discovery and allowlisted syntax validation.

use super::*;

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

# 1-4. Only probe global /etc & /proc app roots when allowed_paths is unrestricted (`MV_RESTRICTED != 1`)
SCAN_DIRS=""
if [ "${MV_RESTRICTED:-0}" != "1" ]; then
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

  # 4. Running Java / App directories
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
fi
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
    let restricted_env = if allowed_paths.is_empty() {
        "MV_RESTRICTED=0\n"
    } else {
        "MV_RESTRICTED=1\n"
    };
    let script = format!("{restricted_env}{extra_env}{CONFIG_FILES_PROBE_SCRIPT}");
    let res = conn
        .exec_remote(
            "sh -s",
            Some(script.as_bytes()),
            Duration::from_secs(15),
            cancel,
        )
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
            if is_forbidden_config_candidate(&p) {
                return Err(MavltBackupError::Security(format!(
                    "安全策略已拦截：禁止对敏感文件 `{p}` 执行配置校验"
                )));
            }
            (
                "HAProxy 配置校验 (haproxy -c)".to_string(),
                format!("haproxy -c -f {} 2>&1", shell_single_quote(&p)),
            )
        }
        "caddy" => {
            let p = crate::ssh::sftp_ops::normalize_remote_path(
                path.unwrap_or("/etc/caddy/Caddyfile"),
            )?;
            if is_forbidden_config_candidate(&p) {
                return Err(MavltBackupError::Security(format!(
                    "安全策略已拦截：禁止对敏感文件 `{p}` 执行配置校验"
                )));
            }
            (
                "Caddy 配置校验 (caddy validate)".to_string(),
                format!("caddy validate --config {} 2>&1", shell_single_quote(&p)),
            )
        }
        "systemd" => {
            let p = crate::ssh::sftp_ops::normalize_remote_path(path.unwrap_or(""))?;
            if p == "." {
                return Err(MavltBackupError::Validation(
                    "缺少 systemd unit 路径".into(),
                ));
            }
            if is_forbidden_config_candidate(&p) {
                return Err(MavltBackupError::Security(format!(
                    "安全策略已拦截：禁止对敏感文件 `{p}` 执行配置校验"
                )));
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
