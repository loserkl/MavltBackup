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
    Ok(())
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
    if job.pre_exec.enabled {
        let syntax_sec = SecurityConfig {
            allow_remote_exec: true,
            allow_inline_scripts: true,
            ..SecurityConfig::default()
        };
        crate::security::exec_guard::validate_pre_exec_for_job(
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
