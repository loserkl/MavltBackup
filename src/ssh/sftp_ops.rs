use crate::config::SecurityConfig;
use crate::error::{MavltBackupError, Result};
use crate::security::exec_guard::{build_safe_subdir_exec_invocation, redact_exec_output};
use crate::ssh::client::{ConnectedSftp, RemoteExecResult};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

/// Maximum size for online text viewing/editing (512 KiB).
pub const MAX_TEXT_EDIT_BYTES: usize = 512 * 1024;
/// Maximum upload size handled via the visual SFTP manager (64 MiB).
pub const MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;
const SFTP_CHUNK_SIZE: usize = 64 * 1024;
const MAX_RECURSIVE_DELETE_DEPTH: usize = 12;
const MAX_RECURSIVE_DELETE_ENTRIES: usize = 1000;

#[derive(Debug, Clone, Serialize)]
pub struct RemoteFileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
    pub is_script: bool,
    pub is_text_like: bool,
    pub size: u64,
    pub mtime: i64,
    pub permissions: Option<u32>,
    pub mode_octal: String,
    pub mode_rwx: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteDirListing {
    pub path: String,
    pub parent: Option<String>,
    pub entries: Vec<RemoteFileEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteTextFile {
    pub path: String,
    pub file_name: String,
    pub content: String,
    pub size: u64,
    pub mtime: i64,
    pub permissions: Option<u32>,
    pub mode_octal: String,
    pub is_binary: bool,
    pub too_large: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteWriteResult {
    pub path: String,
    pub size: usize,
    pub mode_octal: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeleteResult {
    pub path: String,
    pub deleted_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct UploadResult {
    pub path: String,
    pub file_name: String,
    pub size: usize,
    pub sha256: String,
}

/// Normalizes and validates a remote POSIX path, blocking NUL bytes and `..` traversal segments.
pub fn normalize_remote_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(".".into());
    }
    if trimmed.bytes().any(|b| b == 0) {
        return Err(MavltBackupError::Security("remote path cannot contain NUL bytes".into()));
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
    // Collapse redundant slashes while preserving "/"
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

pub fn join_remote_path(base: &str, name: &str) -> String {
    if base == "/" {
        format!("/{name}")
    } else {
        format!("{}/{}", base.trim_end_matches('/'), name)
    }
}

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

pub fn format_mode_octal(perms: Option<u32>) -> String {
    match perms {
        Some(p) => format!("{:04o}", p & 0o7777),
        None => "—".into(),
    }
}

pub fn format_mode_rwx(perms: Option<u32>) -> String {
    let Some(p) = perms else {
        return "---------".into();
    };
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    bits.iter()
        .map(|&(mask, ch)| if p & mask != 0 { ch } else { '-' })
        .collect()
}

pub fn is_text_like_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "dockerfile" | "makefile" | "caddyfile" | "vagrantfile" | ".env" | ".gitignore"
    ) {
        return true;
    }
    const EXTS: &[&str] = &[
        ".sh", ".bash", ".zsh", ".txt", ".log", ".conf", ".cfg", ".ini", ".cnf", ".toml", ".yaml",
        ".yml", ".json", ".xml", ".env", ".sql", ".md", ".py", ".js", ".ts", ".rs", ".go", ".rb",
        ".php", ".java", ".html", ".css", ".csv", ".service", ".timer", ".cron", ".properties",
        ".list", ".rules", ".nginx", ".htaccess",
    ];
    EXTS.iter().any(|ext| lower.ends_with(ext))
}

pub async fn list_directory(
    sftp: &SftpSession,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<RemoteDirListing> {
    let target = normalize_remote_path(raw_path)?;
    let mut canonical = timeout(io_timeout, sftp.canonicalize(&target))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out resolving path '{target}'")))?
        .unwrap_or_else(|_| {
            if target == "." {
                "/".into()
            } else {
                target.clone()
            }
        });

    // If caller passed a file path (e.g. from a single_file backup job), open its parent folder seamlessly.
    if let Ok(Ok(meta)) = timeout(io_timeout, sftp.metadata(&canonical)).await {
        if !meta.file_type().is_dir() {
            if let Some(parent) = parent_remote_path(&canonical) {
                canonical = parent;
            }
        }
    }

    let read_dir = timeout(io_timeout, sftp.read_dir(&canonical))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out listing directory '{canonical}'")))?
        .map_err(|e| {
            MavltBackupError::Sftp(format!("failed to list directory '{canonical}': {e}"))
        })?;

    let mut entries = Vec::new();
    for entry in read_dir {
        let name = entry.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let meta = entry.metadata();
        let ft = meta.file_type();
        let is_dir = ft.is_dir();
        let is_file = ft.is_file();
        let is_symlink = ft.is_symlink();
        let full = join_remote_path(&canonical, &name);
        let is_script = is_file && name.ends_with(".sh");
        let is_text_like = is_file && is_text_like_filename(&name);
        let perms = meta.permissions;
        entries.push(RemoteFileEntry {
            name,
            path: full,
            is_dir,
            is_file,
            is_symlink,
            is_script,
            is_text_like,
            size: meta.len(),
            mtime: meta.mtime.unwrap_or(0) as i64,
            permissions: perms,
            mode_octal: format_mode_octal(perms),
            mode_rwx: format_mode_rwx(perms),
            uid: meta.uid,
            gid: meta.gid,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });

    Ok(RemoteDirListing {
        parent: parent_remote_path(&canonical),
        path: canonical,
        entries,
    })
}

pub async fn read_text_file(
    sftp: &SftpSession,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<RemoteTextFile> {
    let path = normalize_remote_path(raw_path)?;
    if path == "." || path == "/" {
        return Err(MavltBackupError::Validation("cannot read directory as file".into()));
    }
    let meta = timeout(io_timeout, sftp.metadata(&path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out stating '{path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("cannot stat '{path}': {e}")))?;

    if meta.file_type().is_dir() {
        return Err(MavltBackupError::Validation(format!("'{path}' is a directory")));
    }

    let file_name = path.rsplit('/').next().unwrap_or(&path).to_string();
    let size = meta.len();
    let mtime = meta.mtime.unwrap_or(0) as i64;
    let permissions = meta.permissions;
    let mode_octal = format_mode_octal(permissions);

    if size as usize > MAX_TEXT_EDIT_BYTES {
        return Ok(RemoteTextFile {
            path,
            file_name,
            content: String::new(),
            size,
            mtime,
            permissions,
            mode_octal,
            is_binary: false,
            too_large: true,
        });
    }

    let mut file = timeout(io_timeout, sftp.open(&path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out opening '{path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("cannot open '{path}': {e}")))?;

    let mut buf = Vec::with_capacity(size.min(MAX_TEXT_EDIT_BYTES as u64) as usize);
    let mut chunk = vec![0u8; 32 * 1024];
    loop {
        let n = timeout(io_timeout, file.read(&mut chunk))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out reading '{path}'")))?
            .map_err(|e| MavltBackupError::Sftp(format!("failed reading '{path}': {e}")))?;
        if n == 0 {
            break;
        }
        if buf.len() + n > MAX_TEXT_EDIT_BYTES {
            return Ok(RemoteTextFile {
                path,
                file_name,
                content: String::new(),
                size: (buf.len() + n) as u64,
                mtime,
                permissions,
                mode_octal,
                is_binary: false,
                too_large: true,
            });
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    // Detect binary content via NUL byte check in the leading window
    let probe_len = buf.len().min(8192);
    if buf[..probe_len].contains(&0) {
        return Ok(RemoteTextFile {
            path,
            file_name,
            content: String::new(),
            size,
            mtime,
            permissions,
            mode_octal,
            is_binary: true,
            too_large: false,
        });
    }

    let content = String::from_utf8_lossy(&buf).into_owned();
    Ok(RemoteTextFile {
        path,
        file_name,
        content,
        size: buf.len() as u64,
        mtime,
        permissions,
        mode_octal,
        is_binary: false,
        too_large: false,
    })
}

pub async fn write_text_file(
    sftp: &SftpSession,
    raw_path: &str,
    content: &str,
    make_executable: bool,
    io_timeout: Duration,
) -> Result<RemoteWriteResult> {
    let path = normalize_remote_path(raw_path)?;
    if path == "." || path == "/" {
        return Err(MavltBackupError::Validation("invalid file path".into()));
    }
    if content.len() > MAX_TEXT_EDIT_BYTES {
        return Err(MavltBackupError::Validation(format!(
            "file content exceeds max editable size ({} KiB)",
            MAX_TEXT_EDIT_BYTES / 1024
        )));
    }

    // Preserve existing permissions when overwriting an existing file
    let existing_perms = timeout(io_timeout, sftp.metadata(&path))
        .await
        .ok()
        .and_then(|r| r.ok())
        .and_then(|m| m.permissions);

    let mut file = timeout(
        io_timeout,
        sftp.open_with_flags(
            &path,
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
        ),
    )
    .await
    .map_err(|_| MavltBackupError::Sftp(format!("timed out opening '{path}' for write")))?
    .map_err(|e| MavltBackupError::Sftp(format!("cannot open '{path}' for write: {e}")))?;

    let bytes = content.as_bytes();
    for chunk in bytes.chunks(SFTP_CHUNK_SIZE) {
        timeout(io_timeout, file.write_all(chunk))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out writing '{path}'")))?
            .map_err(|e| MavltBackupError::Sftp(format!("failed writing '{path}': {e}")))?;
    }
    let _ = timeout(io_timeout, file.flush()).await;
    drop(file);

    let desired_mode: Option<u32> = if make_executable {
        Some(existing_perms.map(|p| (p & 0o7777) | 0o111).unwrap_or(0o755))
    } else if existing_perms.is_none() && path.ends_with(".sh") {
        Some(0o755)
    } else {
        existing_perms.map(|p| p & 0o7777)
    };

    let mut applied_octal = None;
    if let Some(mode) = desired_mode {
        let mut attrs = FileAttributes::empty();
        attrs.permissions = Some(mode);
        if timeout(io_timeout, sftp.set_metadata(&path, attrs))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some()
        {
            applied_octal = Some(format!("{:04o}", mode));
        }
    }

    Ok(RemoteWriteResult {
        path,
        size: bytes.len(),
        mode_octal: applied_octal,
    })
}

pub async fn create_directory(
    sftp: &SftpSession,
    parent_path: &str,
    name: &str,
    io_timeout: Duration,
) -> Result<String> {
    let parent = normalize_remote_path(parent_path)?;
    let valid_name = validate_entry_name(name)?;
    let base = if parent == "." {
        timeout(io_timeout, sftp.canonicalize("."))
            .await
            .map_err(|_| MavltBackupError::Sftp("timed out resolving current dir".into()))?
            .unwrap_or_else(|_| "/".into())
    } else {
        parent
    };
    let full = join_remote_path(&base, &valid_name);
    timeout(io_timeout, sftp.create_dir(&full))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out creating directory '{full}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("failed creating directory '{full}': {e}")))?;
    Ok(full)
}

pub async fn rename_entry(
    sftp: &SftpSession,
    old_raw: &str,
    new_raw: &str,
    io_timeout: Duration,
) -> Result<String> {
    let old_path = normalize_remote_path(old_raw)?;
    let new_path = normalize_remote_path(new_raw)?;
    guard_destructive_path(&old_path)?;
    guard_destructive_path(&new_path)?;
    if old_path == new_path {
        return Ok(new_path);
    }
    timeout(io_timeout, sftp.rename(&old_path, &new_path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out renaming '{old_path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("failed renaming '{old_path}': {e}")))?;
    Ok(new_path)
}

pub async fn chmod_entry(
    sftp: &SftpSession,
    raw_path: &str,
    mode: u32,
    io_timeout: Duration,
) -> Result<String> {
    let path = normalize_remote_path(raw_path)?;
    guard_destructive_path(&path)?;
    let clean_mode = mode & 0o7777;
    if clean_mode == 0 {
        return Err(MavltBackupError::Validation(
            "invalid chmod mode (cannot be 0000)".into(),
        ));
    }
    let mut attrs = FileAttributes::empty();
    attrs.permissions = Some(clean_mode);
    timeout(io_timeout, sftp.set_metadata(&path, attrs))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out setting permissions on '{path}'")))?
        .map_err(|e| {
            MavltBackupError::Sftp(format!("failed setting permissions on '{path}': {e}"))
        })?;
    Ok(format!("{:04o}", clean_mode))
}

pub async fn delete_entry(
    sftp: &SftpSession,
    raw_path: &str,
    recursive: bool,
    io_timeout: Duration,
) -> Result<DeleteResult> {
    let path = normalize_remote_path(raw_path)?;
    guard_destructive_path(&path)?;

    let meta = timeout(io_timeout, sftp.symlink_metadata(&path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out stating '{path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("cannot stat '{path}': {e}")))?;

    if !meta.file_type().is_dir() {
        timeout(io_timeout, sftp.remove_file(&path))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out deleting '{path}'")))?
            .map_err(|e| MavltBackupError::Sftp(format!("failed deleting '{path}': {e}")))?;
        return Ok(DeleteResult {
            path,
            deleted_count: 1,
        });
    }

    if !recursive {
        timeout(io_timeout, sftp.remove_dir(&path))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out removing directory '{path}'")))?
            .map_err(|e| {
                MavltBackupError::Sftp(format!(
                    "failed removing directory '{path}' (if non-empty, confirm recursive delete): {e}"
                ))
            })?;
        return Ok(DeleteResult {
            path,
            deleted_count: 1,
        });
    }

    // Bounded BFS discovery, then bottom-up removal (files first, deepest dirs first)
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut files_to_delete: Vec<String> = Vec::new();
    let mut dirs_to_delete: Vec<(String, usize)> = Vec::new();
    queue.push_back((path.clone(), 0));
    dirs_to_delete.push((path.clone(), 0));

    while let Some((dir, depth)) = queue.pop_front() {
        if depth > MAX_RECURSIVE_DELETE_DEPTH {
            return Err(MavltBackupError::Security(format!(
                "recursive delete aborted: directory nesting exceeds safety limit ({MAX_RECURSIVE_DELETE_DEPTH})"
            )));
        }
        let entries = timeout(io_timeout, sftp.read_dir(&dir))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out listing '{dir}'")))?
            .map_err(|e| MavltBackupError::Sftp(format!("failed listing '{dir}': {e}")))?;
        for e in entries {
            let name = e.file_name();
            if name == "." || name == ".." {
                continue;
            }
            if files_to_delete.len() + dirs_to_delete.len() >= MAX_RECURSIVE_DELETE_ENTRIES {
                return Err(MavltBackupError::Security(format!(
                    "recursive delete aborted: directory contains > {MAX_RECURSIVE_DELETE_ENTRIES} entries (delete manually via SSH for safety)"
                )));
            }
            let child = join_remote_path(&dir, &name);
            let ft = e.metadata().file_type();
            if ft.is_dir() && !ft.is_symlink() {
                queue.push_back((child.clone(), depth + 1));
                dirs_to_delete.push((child, depth + 1));
            } else {
                files_to_delete.push(child);
            }
        }
    }

    let mut deleted_count = 0usize;
    for f in &files_to_delete {
        timeout(io_timeout, sftp.remove_file(f))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out deleting '{f}'")))?
            .map_err(|e| MavltBackupError::Sftp(format!("failed deleting '{f}': {e}")))?;
        deleted_count += 1;
    }

    dirs_to_delete.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (d, _) in &dirs_to_delete {
        timeout(io_timeout, sftp.remove_dir(d))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out removing dir '{d}'")))?
            .map_err(|e| MavltBackupError::Sftp(format!("failed removing dir '{d}': {e}")))?;
        deleted_count += 1;
    }

    Ok(DeleteResult {
        path,
        deleted_count,
    })
}

pub async fn upload_file_bytes(
    sftp: &SftpSession,
    dest_dir: &str,
    file_name: &str,
    bytes: &[u8],
    io_timeout: Duration,
) -> Result<UploadResult> {
    if bytes.len() > MAX_UPLOAD_BYTES {
        return Err(MavltBackupError::Validation(format!(
            "upload exceeds maximum size of {} MiB",
            MAX_UPLOAD_BYTES / (1024 * 1024)
        )));
    }
    let dir = normalize_remote_path(dest_dir)?;
    let valid_name = validate_entry_name(file_name)?;
    let base = if dir == "." {
        timeout(io_timeout, sftp.canonicalize("."))
            .await
            .map_err(|_| MavltBackupError::Sftp("timed out resolving upload dir".into()))?
            .unwrap_or_else(|_| "/".into())
    } else {
        dir
    };
    let full = join_remote_path(&base, &valid_name);

    let mut file = timeout(
        io_timeout,
        sftp.open_with_flags(
            &full,
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
        ),
    )
    .await
    .map_err(|_| MavltBackupError::Sftp(format!("timed out creating '{full}'")))?
    .map_err(|e| MavltBackupError::Sftp(format!("failed creating '{full}': {e}")))?;

    let mut hasher = Sha256::new();
    for chunk in bytes.chunks(SFTP_CHUNK_SIZE) {
        hasher.update(chunk);
        timeout(io_timeout, file.write_all(chunk))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out uploading '{full}'")))?
            .map_err(|e| MavltBackupError::Sftp(format!("failed uploading '{full}': {e}")))?;
    }
    let _ = timeout(io_timeout, file.flush()).await;
    drop(file);

    // Automatically mark uploaded `.sh` scripts executable for convenience
    if valid_name.ends_with(".sh") {
        let mut attrs = FileAttributes::empty();
        attrs.permissions = Some(0o755);
        let _ = timeout(io_timeout, sftp.set_metadata(&full, attrs)).await;
    }

    Ok(UploadResult {
        path: full,
        file_name: valid_name,
        size: bytes.len(),
        sha256: hex::encode(hasher.finalize()),
    })
}

/// Validates and executes a remote `.sh` script in its parent directory via `exec_guard`.
pub async fn run_remote_script(
    conn: &ConnectedSftp,
    raw_script_path: &str,
    args: &[String],
    timeout_secs: u64,
    sec: &SecurityConfig,
    cancel: &CancellationToken,
) -> Result<RemoteExecResult> {
    let script_path = normalize_remote_path(raw_script_path)?;
    let subdir = parent_remote_path(&script_path).unwrap_or_else(|| "/".into());
    let cmd = build_safe_subdir_exec_invocation(&subdir, &script_path, args, true, sec)?;
    let mut res = conn
        .exec_remote(
            &cmd,
            None,
            Duration::from_secs(timeout_secs.clamp(5, 600)),
            cancel,
        )
        .await?;
    res.stdout = redact_exec_output(&res.stdout);
    res.stderr = redact_exec_output(&res.stderr);
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_and_validate_paths() {
        assert_eq!(normalize_remote_path("/").unwrap(), "/");
        assert_eq!(normalize_remote_path("/home/data//backup/").unwrap(), "/home/data/backup");
        assert_eq!(normalize_remote_path("").unwrap(), ".");
        assert!(normalize_remote_path("/home/../etc/passwd").is_err());
        assert!(normalize_remote_path("relative/path").is_err());
        assert!(normalize_remote_path("/tmp/a\0b").is_err());

        assert_eq!(validate_entry_name("backup.sh").unwrap(), "backup.sh");
        assert!(validate_entry_name("..").is_err());
        assert!(validate_entry_name("a/b").is_err());
        assert!(validate_entry_name("").is_err());
    }

    #[test]
    fn test_guard_destructive_blocks_critical_os_dirs() {
        for critical in ["/", "/etc", "/etc/", "/usr", "/var", "/home", "/root", "/bin"] {
            assert!(
                guard_destructive_path(critical).is_err(),
                "must block critical path: {critical}"
            );
        }
        assert!(guard_destructive_path("/home/data/backup/old.sql.gz").is_ok());
        assert!(guard_destructive_path("/tmp/test-folder").is_ok());
    }

    #[test]
    fn test_mode_formatters() {
        assert_eq!(format_mode_octal(Some(0o100755)), "0755");
        assert_eq!(format_mode_rwx(Some(0o100755)), "rwxr-xr-x");
        assert_eq!(format_mode_octal(Some(0o100644)), "0644");
        assert_eq!(format_mode_rwx(Some(0o100644)), "rw-r--r--");
    }
}
