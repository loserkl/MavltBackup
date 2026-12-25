//! Pure POSIX path normalization, shell single-quoting, sensitive path guards,
//! archive Zip-Slip / symlink inspection, and directory boundary checks.
//!
//! Kept free of SSH/SFTP runtime dependencies so `config`, `security`, and `ssh` can share
//! one canonical implementation without circular imports.

use crate::error::{MavltBackupError, Result};

/// Wraps a string in POSIX single quotes with internal single quotes safely escaped.
pub fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Normalizes and validates a remote POSIX path, blocking NUL bytes and `..` traversal segments.
pub fn normalize_remote_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(".".into());
    }
    if trimmed.bytes().any(|b| b == 0) {
        return Err(MavltBackupError::Security(
            "remote path cannot contain NUL bytes".into(),
        ));
    }
    if trimmed == "~" {
        return Ok(".".into());
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return Err(MavltBackupError::Security(
            "remote path cannot contain '..' traversal segments".into(),
        ));
    }
    if !trimmed.starts_with('/') {
        return Err(MavltBackupError::Validation(format!(
            "remote path '{trimmed}' must be an absolute POSIX path starting with '/'"
        )));
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_slash = false;
    for ch in trimmed.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    if out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    Ok(out)
}

/// Validates a single filename or folder name (no slashes, NULs, `.` or `..`).
pub fn validate_entry_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(MavltBackupError::Validation(
            "name must be 1..=255 bytes".into(),
        ));
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains('/') || trimmed.contains('\0') {
        return Err(MavltBackupError::Security(format!(
            "invalid file or folder name '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Joins a normalized remote base path and a validated child segment.
pub fn join_remote_path(base: &str, name: &str) -> String {
    if base == "/" {
        format!("/{name}")
    } else {
        format!("{}/{}", base.trim_end_matches('/'), name)
    }
}

/// Returns the parent directory of an absolute remote POSIX path, or `None` for `/`.
pub fn parent_remote_path(path: &str) -> Option<String> {
    let clean = path.trim_end_matches('/');
    if clean.is_empty() || clean == "/" {
        return None;
    }
    match clean.rfind('/') {
        Some(0) => Some("/".into()),
        Some(idx) => Some(clean[..idx].to_string()),
        None => None,
    }
}

/// Full-segment POSIX directory boundary check.
/// Ensures `/srv/app` matches `/srv/app` and `/srv/app/sub`, never `/srv/app2` or unresolved `.`.
pub fn is_canonical_path_within_roots(canonical_path: &str, canonical_roots: &[String]) -> bool {
    let Ok(clean_path) = normalize_remote_path(canonical_path) else {
        return false;
    };
    if !clean_path.starts_with('/') {
        return false;
    }
    let path_segs: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
    for root in canonical_roots {
        let Ok(clean_root) = normalize_remote_path(root) else {
            continue;
        };
        if !clean_root.starts_with('/') {
            continue;
        }
        let root_segs: Vec<&str> = clean_root.split('/').filter(|s| !s.is_empty()).collect();
        if root_segs.is_empty() {
            return true;
        }
        if path_segs.len() >= root_segs.len() && path_segs[..root_segs.len()] == root_segs[..] {
            return true;
        }
    }
    false
}

/// Blocks direct reading/downloading of highly sensitive OS credential files and key material.
pub fn guard_sensitive_read_path(path: &str) -> Result<()> {
    let clean = normalize_remote_path(path)?;
    let lower = clean.to_ascii_lowercase();
    let is_proc_sensitive = lower.starts_with("/proc/")
        && (lower.contains("/root/")
            || lower.ends_with("/environ")
            || lower.ends_with("/mem")
            || lower.ends_with("/maps"));
    let is_ssh_key_material = lower.ends_with("/.ssh")
        || (lower.contains("/.ssh/")
            && (lower.ends_with("/authorized_keys")
                || lower.contains("/.ssh/id_")
                || lower.ends_with(".pem")
                || lower.ends_with(".key")));
    if matches!(
        clean.as_str(),
        "/etc/shadow"
            | "/etc/shadow-"
            | "/etc/gshadow"
            | "/etc/gshadow-"
            | "/etc/sudoers"
            | "/etc/sudoers.d"
            | "/proc/kcore"
    ) || clean.starts_with("/etc/sudoers.d/")
        || is_proc_sensitive
        || is_ssh_key_material
    {
        return Err(MavltBackupError::Security(format!(
            "安全策略已拦截：禁止直接读取高危系统凭据或私钥文件 `{clean}`"
        )));
    }
    Ok(())
}

/// Blocks destructive mutations (`delete`, `rename`, `chmod`) on `/` and critical OS top-level directories.
pub fn guard_destructive_path(path: &str) -> Result<()> {
    let clean = normalize_remote_path(path)?;
    if clean == "." || clean == "/" {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：禁止对根目录 `/` 执行删除、重命名或权限修改".into(),
        ));
    }
    const PROTECTED: &[&str] = &[
        "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root",
        "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
    ];
    if PROTECTED.contains(&clean.as_str()) {
        return Err(MavltBackupError::Security(format!(
            "安全策略已拦截：禁止对关键系统目录 `{clean}` 执行删除、重命名或权限修改"
        )));
    }
    Ok(())
}

/// Validates archive member paths from `tar -t` / `unzip -Z1` to prevent Zip-Slip / Tar-Slip escapes.
pub fn validate_archive_members(listing: &str) -> Result<usize> {
    let mut count = 0usize;
    for raw in listing.lines() {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        count += 1;
        if count > 10_000 {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：压缩包内条目超过 10,000 个安全上限，请通过 SSH 手动解压".into(),
            ));
        }
        if entry.starts_with('/') || entry.starts_with('\\') {
            return Err(MavltBackupError::Security(format!(
                "安全策略已拦截（Zip-Slip 防护）：压缩包包含绝对路径 `{entry}`"
            )));
        }
        if entry.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(MavltBackupError::Security(format!(
                "安全策略已拦截（Zip-Slip 防护）：压缩包包含越权相对路径 `{entry}`"
            )));
        }
    }
    Ok(count)
}

/// Validates verbose archive listings (`tar -tvf` / `unzip -Z -s`) to block Zip-Slip / Tar-Slip
/// AND dangerous non-regular entry types (symlinks, hardlinks, device nodes, FIFOs).
pub fn validate_archive_verbose_listing(listing: &str, is_zip: bool) -> Result<usize> {
    let mut count = 0usize;
    for raw in listing.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_zip
            && (trimmed.starts_with("Archive:")
                || trimmed.starts_with("Zip file size:")
                || trimmed.ends_with("uncompressed"))
        {
            continue;
        }
        let first_char = trimmed.chars().next().unwrap_or('?');
        if matches!(first_char, 'l' | 'h' | 'b' | 'c' | 'p' | 's') {
            return Err(MavltBackupError::Security(format!(
                "安全策略已拦截：压缩包包含符号链接/硬链接或特殊设备条目（类型 `{first_char}`），禁止在线解压"
            )));
        }
        if !matches!(first_char, '-' | 'd') {
            return Err(MavltBackupError::Security(format!(
                "安全策略已拦截：无法识别的压缩包条目格式 `{trimmed}`"
            )));
        }
        if trimmed.contains(" -> ") || trimmed.contains(" link to ") {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：压缩包包含链接目标条目，禁止在线解压".into(),
            ));
        }
        count += 1;
        if count > 10_000 {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：压缩包内条目超过 10,000 个安全上限，请通过 SSH 手动解压".into(),
            ));
        }
        let entry = trimmed.split_whitespace().last().unwrap_or("").trim();
        if entry.starts_with('/') || entry.starts_with('\\') {
            return Err(MavltBackupError::Security(format!(
                "安全策略已拦截（Zip-Slip 防护）：压缩包包含绝对路径 `{entry}`"
            )));
        }
        if entry.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(MavltBackupError::Security(format!(
                "安全策略已拦截（Zip-Slip 防护）：压缩包包含越权相对路径 `{entry}`"
            )));
        }
    }
    Ok(count)
}
