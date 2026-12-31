//! Semantic validation for jobs, servers, SSH auth, origins, cron schedules, and subdir globs.

use super::schema::*;
use crate::error::{MavltBackupError, Result};
use cron::Schedule;
use std::str::FromStr;
use std::time::Duration;

/// Validates an exact origin string (`scheme://host` or `scheme://host:port`) with no path, query, or wildcard.
pub fn validate_exact_origin(raw: &str) -> std::result::Result<(String, String, u16), String> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        return Err("origin must start with http:// or https://".into());
    };
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.contains('*')
        || rest.chars().any(char::is_whitespace)
    {
        return Err(
            "origin must be an exact scheme://host[:port] with no path or wildcards".into(),
        );
    }
    let default_port = if scheme == "https" { 443u16 } else { 80u16 };
    let (host, port) = if let Some(after_l) = rest.strip_prefix('[') {
        let Some((ipv6, tail)) = after_l.split_once(']') else {
            return Err("invalid IPv6 bracket in origin".into());
        };
        let port = if tail.is_empty() {
            default_port
        } else if let Some(pstr) = tail.strip_prefix(':') {
            pstr.parse::<u16>()
                .map_err(|_| "invalid port number in origin".to_string())?
        } else {
            return Err("unexpected characters after IPv6 host in origin".into());
        };
        (format!("[{}]", ipv6.to_ascii_lowercase()), port)
    } else if let Some((h, pstr)) = rest.rsplit_once(':') {
        let port = pstr
            .parse::<u16>()
            .map_err(|_| "invalid port number in origin".to_string())?;
        (h.to_ascii_lowercase(), port)
    } else {
        (rest.to_ascii_lowercase(), default_port)
    };
    if host.is_empty() {
        return Err("origin host cannot be empty".into());
    }
    Ok((scheme, host, port))
}

pub fn validate_server(srv: &ServerConfig) -> Result<()> {
    if srv.id.trim().is_empty()
        || !srv
            .id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(MavltBackupError::Validation(format!(
            "server id '{}' must be non-empty and contain only [a-zA-Z0-9_-]",
            srv.id
        )));
    }
    if srv.name.trim().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "server '{}' name cannot be empty",
            srv.id
        )));
    }
    if !srv.os.is_windows() && srv.access_mode != ServerAccessMode::Ssh {
        return Err(MavltBackupError::Validation(format!(
            "server '{}' access_mode '{}' is only supported for Windows servers",
            srv.id,
            srv.access_mode.as_str()
        )));
    }
    if srv.rdp_port == 0 {
        return Err(MavltBackupError::Validation(format!(
            "server '{}' rdp_port must be > 0",
            srv.id
        )));
    }
    if let Some(ref rdp_host) = srv.rdp_target_host {
        let trimmed = rdp_host.trim();
        if !trimmed.is_empty()
            && (trimmed.chars().any(char::is_whitespace)
                || trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed.contains('@')
                || trimmed.starts_with('-'))
        {
            return Err(MavltBackupError::Validation(format!(
                "server '{}' invalid rdp_target_host '{}'",
                srv.id, trimmed
            )));
        }
    }
    if let Some(ref domain) = srv.rdp_domain {
        let trimmed = domain.trim();
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(MavltBackupError::Validation(format!(
                "server '{}' invalid rdp_domain",
                srv.id
            )));
        }
    }
    if let Some(ref rdp_user) = srv.rdp_username {
        let trimmed = rdp_user.trim();
        if !trimmed.is_empty() && trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(MavltBackupError::Validation(format!(
                "server '{}' invalid rdp_username",
                srv.id
            )));
        }
    }
    if let Some(ref fp) = srv.rdp_tls_fingerprint {
        let trimmed = fp.trim();
        if !trimmed.is_empty() && !is_valid_rdp_tls_fingerprint(trimmed) {
            return Err(MavltBackupError::Validation(format!(
                "server '{}' invalid rdp_tls_fingerprint (expected SHA256:<64 hex chars>)",
                srv.id
            )));
        }
    }
    if let Some(ref shared) = srv.rdp_shared_dir {
        validate_safe_rdp_shared_dir(shared).map_err(|e| {
            MavltBackupError::Validation(format!("server '{}' invalid rdp_shared_dir: {e}", srv.id))
        })?;
    }
    for raw_allowed in &srv.capabilities.allowed_paths {
        let trimmed = raw_allowed.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = crate::common::remote_path::normalize_remote_path_for_os(srv.os, trimmed)?;
        if !crate::common::remote_path::is_absolute_remote_path_for_os(srv.os, &norm) {
            return Err(MavltBackupError::Validation(format!(
                "server '{}' allowed_paths entry '{}' must be an absolute path",
                srv.id, trimmed
            )));
        }
    }
    if srv.access_mode == ServerAccessMode::RdpDirect {
        if srv.ssh.host.trim().is_empty() {
            return Err(MavltBackupError::Validation(format!(
                "server '{}' host cannot be empty",
                srv.id
            )));
        }
        if srv.effective_rdp_username().is_empty() {
            return Err(MavltBackupError::Validation(format!(
                "server '{}' RDP username cannot be empty",
                srv.id
            )));
        }
        if srv.effective_rdp_password_ref().is_none() {
            return Err(MavltBackupError::Validation(format!(
                "server '{}' direct RDP mode requires a password secret reference",
                srv.id
            )));
        }
    } else {
        validate_ssh_auth(
            &format!("server.{}", srv.id),
            &srv.ssh.host,
            srv.ssh.port,
            &srv.ssh.username,
            srv.ssh.auth_method,
            srv.ssh.private_key_path.as_deref(),
            srv.ssh.password_ref.as_deref(),
        )?;
        if let Some(ref jump) = srv.ssh.jump_host {
            validate_ssh_auth(
                &format!("server.{}.jump_host", srv.id),
                &jump.host,
                jump.port,
                &jump.username,
                jump.auth_method,
                jump.private_key_path.as_deref(),
                jump.password_ref.as_deref(),
            )?;
        }
    }
    Ok(())
}

/// Validates a pinned RDP TLS certificate fingerprint (`SHA256:<64 hex chars>`).
pub fn is_valid_rdp_tls_fingerprint(raw: &str) -> bool {
    let Some(hex_part) = raw
        .strip_prefix("SHA256:")
        .or_else(|| raw.strip_prefix("sha256:"))
    else {
        return false;
    };
    hex_part.len() == 64 && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate_job(job: &JobConfig) -> Result<()> {
    if job.id.trim().is_empty()
        || !job
            .id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(MavltBackupError::Validation(format!(
            "job id '{}' must be non-empty and contain only [a-zA-Z0-9_-]",
            job.id
        )));
    }
    if job.name.trim().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' name cannot be empty",
            job.id
        )));
    }

    // Validate schedule
    match (&job.schedule.cron, &job.schedule.every) {
        (Some(expr), None) => {
            parse_cron_schedule(expr).map_err(|e| {
                MavltBackupError::Validation(format!(
                    "job '{}' invalid cron '{}': {e}",
                    job.id, expr
                ))
            })?;
        }
        (None, Some(every)) => {
            let dur = humantime::parse_duration(every).map_err(|e| {
                MavltBackupError::Validation(format!(
                    "job '{}' invalid interval '{}': {e}",
                    job.id, every
                ))
            })?;
            if dur < Duration::from_secs(10) {
                return Err(MavltBackupError::Validation(format!(
                    "job '{}' schedule.every must be >= 10s",
                    job.id
                )));
            }
        }
        (Some(_), Some(_)) => {
            return Err(MavltBackupError::Validation(format!(
                "job '{}' cannot set both schedule.cron and schedule.every",
                job.id
            )));
        }
        (None, None) => {
            return Err(MavltBackupError::Validation(format!(
                "job '{}' must set either schedule.cron or schedule.every",
                job.id
            )));
        }
    }

    // Validate SSH
    validate_ssh_auth(
        &job.id,
        &job.ssh.host,
        job.ssh.port,
        &job.ssh.username,
        job.ssh.auth_method,
        job.ssh.private_key_path.as_deref(),
        job.ssh.password_ref.as_deref(),
    )?;

    if let Some(ref jump) = job.ssh.jump_host {
        validate_ssh_auth(
            &format!("{}.jump_host", job.id),
            &jump.host,
            jump.port,
            &jump.username,
            jump.auth_method,
            jump.private_key_path.as_deref(),
            jump.password_ref.as_deref(),
        )?;
    }

    // Validate source
    if job.source.remote_path.trim().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' source.remote_path cannot be empty",
            job.id
        )));
    }
    if job.os.is_windows() {
        let norm = crate::common::windows_path::normalize_windows_path(&job.source.remote_path)?;
        if norm == "." || norm == "/" {
            return Err(MavltBackupError::Validation(format!(
                "job '{}' Windows source.remote_path '{}' must be a concrete drive path (e.g. D:/Backups)",
                job.id, job.source.remote_path
            )));
        }
    }
    if job.source.mode == SourceMode::Latest && job.source.latest_count == 0 {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' source.latest_count must be >= 1",
            job.id
        )));
    }
    for raw in &job.source.exclude_subdirs {
        if let Some(norm) = normalize_exclude_subdir_entry(raw).map_err(|msg| {
            MavltBackupError::Validation(format!(
                "job '{}' invalid source.exclude_subdirs entry '{}': {msg}",
                job.id, raw
            ))
        })? {
            if norm.contains('*') || norm.contains('?') || norm.contains('[') {
                globset::Glob::new(&norm).map_err(|e| {
                    MavltBackupError::Validation(format!(
                        "job '{}' invalid glob in source.exclude_subdirs '{}': {e}",
                        job.id, norm
                    ))
                })?;
            }
        }
    }

    // Validate pre_exec syntax & baseline injection/traversal rules (policy toggle allow_remote_exec
    // is enforced at runtime and in upsert_job so legacy configs load cleanly with explicit warnings!)
    if !(1..=8).contains(&job.pre_exec.max_parallel) {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' pre_exec.max_parallel must be between 1 and 8 (got {})",
            job.id, job.pre_exec.max_parallel
        )));
    }
    if job.pre_exec.enabled {
        let syntax_sec = SecurityConfig {
            allow_remote_exec: true,
            allow_inline_scripts: true,
            ..SecurityConfig::default()
        };
        crate::security::exec_guard::validate_pre_exec_for_job_os(
            job.os,
            &job.pre_exec,
            Some(&job.source.remote_path),
            &syntax_sec,
        )?;
    }

    // Validate destination
    if job.destination.local_dir.as_os_str().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' destination.local_dir cannot be empty",
            job.id
        )));
    }
    if job.destination.encrypt_local
        && job
            .destination
            .encryption_key_ref
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' destination.encrypt_local=true requires non-empty destination.encryption_key_ref",
            job.id
        )));
    }

    // Validate retention
    if job.retention.enabled && job.retention.keep_days == 0 && job.retention.max_total_size_mb == 0
    {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' retention.enabled=true requires keep_days > 0 or max_total_size_mb > 0",
            job.id
        )));
    }

    Ok(())
}

/// Normalizes and validates one `source.exclude_subdirs` entry (folder name, relative folder path,
/// or glob pattern). Rejects traversal (`..`), backslashes, and control characters.
pub fn normalize_exclude_subdir_entry(raw: &str) -> std::result::Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        return Err("contains illegal control characters".into());
    }
    if trimmed.contains('\\') {
        return Err("use POSIX '/' instead of '\\'".into());
    }
    let cleaned = trimmed.trim_matches('/');
    if cleaned.is_empty() {
        return Err("cannot ignore root '/'".into());
    }
    for seg in cleaned.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("contains invalid path segment '.' or '..'".into());
        }
    }
    Ok(Some(cleaned.to_string()))
}

pub(super) fn validate_ssh_auth(
    label: &str,
    host: &str,
    port: u16,
    username: &str,
    method: AuthMethod,
    key_path: Option<&str>,
    pass_ref: Option<&str>,
) -> Result<()> {
    if host.trim().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "'{label}' ssh host cannot be empty"
        )));
    }
    if port == 0 {
        return Err(MavltBackupError::Validation(format!(
            "'{label}' ssh port must be > 0"
        )));
    }
    if username.trim().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "'{label}' ssh username cannot be empty"
        )));
    }

    let has_key = key_path.map(|s| !s.trim().is_empty()).unwrap_or(false);
    let has_pass = pass_ref.map(|s| !s.trim().is_empty()).unwrap_or(false);

    match method {
        AuthMethod::PrivateKey if !has_key => {
            return Err(MavltBackupError::Validation(format!(
                "'{label}' auth_method=private_key requires private_key_path"
            )));
        }
        AuthMethod::Password if !has_pass => {
            return Err(MavltBackupError::Validation(format!(
                "'{label}' auth_method=password requires password_ref (e.g. keyring:my-pass, vault:my-pass, or env:MY_PASS)"
            )));
        }
        AuthMethod::KeyThenPassword if !has_key && !has_pass => {
            return Err(MavltBackupError::Validation(format!(
                "'{label}' auth_method=key_then_password requires private_key_path or password_ref"
            )));
        }
        _ => {}
    }

    Ok(())
}

/// Accepts both standard 5-field Unix cron ("30 3 * * *") and 6/7-field cron ("0 30 3 * * *").
pub fn parse_cron_schedule(expr: &str) -> std::result::Result<Schedule, String> {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    let normalized = match parts.len() {
        5 => format!("0 {}", expr.trim()),
        6 | 7 => expr.trim().to_string(),
        _ => {
            return Err(format!(
                "expected 5, 6, or 7 whitespace-separated fields, got {}",
                parts.len()
            ));
        }
    };
    Schedule::from_str(&normalized).map_err(|e| e.to_string())
}

/// Strict email address format validator that blocks CRLF header injection and malformed addresses.
pub fn validate_email_address(raw: &str) -> std::result::Result<(), String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 254 {
        return Err("邮箱地址不能为空且长度不能超过 254 字符".into());
    }
    if s.bytes().any(|b| b < 0x21 || b == 0x7f)
        || s.contains('<')
        || s.contains('>')
        || s.contains(',')
        || s.contains(';')
    {
        return Err("邮箱地址包含非法空格、换行或特殊控制字符".into());
    }
    let Some((local, domain)) = s.split_once('@') else {
        return Err("邮箱地址必须包含 '@'".into());
    };
    if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.contains('@') {
        return Err("邮箱地址格式不正确".into());
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return Err("邮箱域名格式不正确".into());
    }
    if !domain.contains('.') {
        return Err("邮箱域名必须包含有效后缀（例如 example.com）".into());
    }
    if !domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err("邮箱域名包含非法字符".into());
    }
    Ok(())
}

pub fn validate_email_config(email: &EmailConfig) -> Result<()> {
    let has_any_field = email.enabled
        || !email.smtp_host.trim().is_empty()
        || !email.username.trim().is_empty()
        || !email.from.trim().is_empty()
        || !email.to.is_empty();
    if !has_any_field {
        return Ok(());
    }

    let check_no_ctl = |label: &str, v: &str| -> Result<()> {
        if v.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(MavltBackupError::Validation(format!(
                "email.{label} 不能包含换行或控制字符"
            )));
        }
        Ok(())
    };
    check_no_ctl("smtp_host", &email.smtp_host)?;
    check_no_ctl("username", &email.username)?;
    check_no_ctl("from", &email.from)?;
    check_no_ctl("from_name", &email.from_name)?;

    if email.smtp_port == 0 {
        return Err(MavltBackupError::Validation(
            "email.smtp_port 必须在 1–65535 之间".into(),
        ));
    }

    if email.security == SmtpSecurity::None && !email.allow_private_target {
        return Err(MavltBackupError::Validation(
            "安全策略已拦截：外部 SMTP 邮箱通知必须使用 TLS 或 STARTTLS 加密（仅内网自建中继在勾选允许内网目标后可使用明文）".into(),
        ));
    }

    let host = email.smtp_host.trim();
    if !host.is_empty()
        && (host.chars().any(char::is_whitespace)
            || host.contains('/')
            || host.contains('@')
            || host.starts_with('-'))
    {
        return Err(MavltBackupError::Validation(
            "email.smtp_host 格式不正确，请仅填写主机名或 IP（例如 smtp.qq.com）".into(),
        ));
    }

    let effective_from = if !email.from.trim().is_empty() {
        email.from.trim()
    } else {
        email.username.trim()
    };
    if !effective_from.is_empty() {
        validate_email_address(effective_from).map_err(|msg| {
            MavltBackupError::Validation(format!("发件人邮箱 '{effective_from}' 无效：{msg}"))
        })?;
    }
    for rcpt in &email.to {
        let trimmed = rcpt.trim();
        if trimmed.is_empty() {
            continue;
        }
        validate_email_address(trimmed).map_err(|msg| {
            MavltBackupError::Validation(format!("收件人邮箱 '{trimmed}' 无效：{msg}"))
        })?;
    }

    if email.enabled {
        if host.is_empty() {
            return Err(MavltBackupError::Validation(
                "启用邮箱通知时必须填写 SMTP 服务器地址 (email.smtp_host)".into(),
            ));
        }
        if effective_from.is_empty() {
            return Err(MavltBackupError::Validation(
                "启用邮箱通知时必须填写发件邮箱 (email.from 或 email.username)".into(),
            ));
        }
        if !email.to.iter().any(|r| !r.trim().is_empty()) {
            return Err(MavltBackupError::Validation(
                "启用邮箱通知时至少需要填写一个收件邮箱 (email.to)".into(),
            ));
        }
    }

    Ok(())
}

pub fn validate_monitor_config(monitor: &ServerMonitorConfig) -> Result<()> {
    if !(60..=86_400).contains(&monitor.interval_secs) {
        return Err(MavltBackupError::Validation(
            "monitor.interval_secs 必须在 60 秒（1 分钟）至 86400 秒（24 小时）之间".into(),
        ));
    }
    if !(60..=86_400).contains(&monitor.cooldown_secs) {
        return Err(MavltBackupError::Validation(
            "monitor.cooldown_secs 必须在 60 秒至 86400 秒之间".into(),
        ));
    }
    if !(10.0..=100.0).contains(&monitor.cpu_threshold_pct) {
        return Err(MavltBackupError::Validation(
            "monitor.cpu_threshold_pct 必须在 10–100 之间".into(),
        ));
    }
    if !(10.0..=100.0).contains(&monitor.mem_threshold_pct) {
        return Err(MavltBackupError::Validation(
            "monitor.mem_threshold_pct 必须在 10–100 之间".into(),
        ));
    }
    if !(10..=100).contains(&monitor.disk_threshold_pct) {
        return Err(MavltBackupError::Validation(
            "monitor.disk_threshold_pct 必须在 10–100 之间".into(),
        ));
    }
    Ok(())
}

pub fn validate_local_backup_config(lb: &LocalBackupConfig) -> Result<()> {
    if !(1..=168).contains(&lb.interval_hours) {
        return Err(MavltBackupError::Validation(
            "local_backup.interval_hours 必须在 1 至 168 小时（7 天）之间".into(),
        ));
    }
    if !(1..=365).contains(&lb.keep_count) {
        return Err(MavltBackupError::Validation(
            "local_backup.keep_count 必须在 1 至 365 份之间".into(),
        ));
    }
    if let Some(ref dir) = lb.backup_dir {
        let s = dir.to_string_lossy();
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(MavltBackupError::Validation(
                "local_backup.backup_dir 包含非法控制字符".into(),
            ));
        }
        if trimmed == "/" || trimmed == "\\" {
            return Err(MavltBackupError::Validation(
                "local_backup.backup_dir 不能直接指向系统根目录".into(),
            ));
        }
    }
    Ok(())
}

fn normalize_path_for_guard(p: &std::path::Path) -> String {
    let mut norm = p
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    // Strip Windows canonicalize() verbatim prefixes (`\\?\C:\...` -> `C:/...`, `\\?\UNC\...` -> `//...`)
    if let Some(rest) = norm
        .strip_prefix("//?/UNC/")
        .or_else(|| norm.strip_prefix("//?/unc/"))
    {
        norm = format!("//{rest}");
    } else if let Some(rest) = norm.strip_prefix("//?/") {
        norm = rest.to_string();
    }
    norm.trim_end_matches('/').to_ascii_lowercase()
}

/// Validates that an RDP shared folder does not expose root, user home, credential directories,
/// OS system folders, or MarkBackup's own data directory to a remote Windows host.
pub fn validate_safe_rdp_shared_dir(raw: &std::path::Path) -> Result<()> {
    validate_safe_rdp_shared_dir_with_config(raw, None)
}

/// Same as `validate_safe_rdp_shared_dir`, also blocking the active config's custom `data_dir`
/// and `vault_path` directory when provided.
pub fn validate_safe_rdp_shared_dir_with_config(
    raw: &std::path::Path,
    cfg: Option<&AppConfig>,
) -> Result<()> {
    let s = raw.to_string_lossy();
    let trimmed = s.trim();
    if trimmed.is_empty() || s.contains('\0') || s.contains('\r') || s.contains('\n') {
        return Err(MavltBackupError::Validation("共享目录路径无效".into()));
    }
    let expanded = crate::config::expand_tilde(raw);
    let check_path = std::fs::canonicalize(&expanded).unwrap_or(expanded);
    let lower = normalize_path_for_guard(&check_path);

    // Block filesystem roots (`/` or Windows `C:`)
    if lower.is_empty() || (lower.len() == 2 && lower.ends_with(':')) {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：禁止将磁盘根目录共享给远端 Windows 主机".into(),
        ));
    }

    // Exact-only container roots (dedicated subdirectories such as `/Users/<me>/rdp-share`
    // or macOS `/private/var/folders/...` remain permitted).
    for forbidden_exact in ["/users", "/home", "/var", "/private/var", "c:/users"] {
        if lower == forbidden_exact {
            return Err(MavltBackupError::Security(format!(
                "安全策略已拦截：禁止将系统敏感目录 '{}' 共享给远端 Windows 主机",
                check_path.display()
            )));
        }
    }

    // Prefix-blocked OS system & sensitive subtrees (reject directory and all descendants)
    for forbidden_tree in [
        "/etc",
        "/private/etc",
        "/system",
        "/library",
        "/root",
        "/usr",
        "/bin",
        "/sbin",
        "/proc",
        "/sys",
        "/dev",
        "/boot",
        "/var/run",
        "/private/var/run",
        "/var/db",
        "/private/var/db",
        "/var/root",
        "/private/var/root",
        "/var/log",
        "/private/var/log",
        "c:/windows",
        "c:/programdata",
        "c:/program files",
        "c:/program files (x86)",
    ] {
        if lower == forbidden_tree || lower.starts_with(&format!("{forbidden_tree}/")) {
            return Err(MavltBackupError::Security(format!(
                "安全策略已拦截：禁止将系统敏感目录 '{}' 共享给远端 Windows 主机",
                check_path.display()
            )));
        }
    }

    // Block user home directory itself and sensitive credential subdirectories
    if let Some(home) = dirs::home_dir() {
        let home_canon = std::fs::canonicalize(&home).unwrap_or(home);
        let home_norm = normalize_path_for_guard(&home_canon);
        if lower == home_norm {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：禁止直接将整个用户主目录共享给远端 Windows 主机，请指定专用子目录"
                    .into(),
            ));
        }
        for sub in [
            ".ssh",
            ".gnupg",
            ".aws",
            ".kube",
            ".config",
            "library/keychains",
            "library/application support/mavltbackup",
            "appdata/roaming/mavltbackup",
            "appdata/local/mavltbackup",
        ] {
            let blocked = format!("{home_norm}/{sub}");
            if lower == blocked || lower.starts_with(&format!("{blocked}/")) {
                return Err(MavltBackupError::Security(format!(
                    "安全策略已拦截：禁止将敏感凭据或数据目录 '{}' 共享给远端 Windows 主机",
                    check_path.display()
                )));
            }
        }
    }

    // Block MarkBackup's own default & configured data / vault directories
    let mut protected_dirs = vec![crate::platform::default_data_dir()];
    if let Some(c) = cfg {
        protected_dirs.push(c.resolved_data_dir());
        if let Some(vp) = c.resolved_vault_path().parent() {
            protected_dirs.push(vp.to_path_buf());
        }
    }
    for dir in protected_dirs {
        let dir_canon = std::fs::canonicalize(&dir).unwrap_or(dir);
        let dir_norm = normalize_path_for_guard(&dir_canon);
        if !dir_norm.is_empty() && (lower == dir_norm || lower.starts_with(&format!("{dir_norm}/")))
        {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：禁止将 MarkBackup 本地数据目录共享给远端 Windows 主机".into(),
            ));
        }
    }

    Ok(())
}

pub fn validate_hot_update_config(hu: &HotUpdateConfig) -> Result<()> {
    let trimmed = hu.release_url.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > 1024 {
        return Err(MavltBackupError::Validation(
            "热更新 Release 链接过长（上限 1024 字符）".into(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err(MavltBackupError::Validation(
            "热更新 Release 链接不能包含空白或控制字符".into(),
        ));
    }
    crate::notify::validate_webhook_url(trimmed).map_err(|_| {
        MavltBackupError::Validation(
            "热更新链接仅允许合法公网 https:// 地址（禁止 http://、本机或内网地址）".into(),
        )
    })?;
    crate::services::hot_update::resolve_release_source(trimmed)
        .map(|_| ())
        .map_err(MavltBackupError::Validation)
}
