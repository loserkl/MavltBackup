use crate::config::SecurityConfig;
use crate::error::{MavltBackupError, Result};
use crate::security::exec_guard::{
    audit_dangerous_script, build_safe_subdir_exec_invocation, redact_exec_output,
};
use crate::ssh::client::{ConnectedSftp, RemoteExecResult};
use russh_sftp::client::error::Error as SftpClientError;
use russh_sftp::client::fs::File as SftpFile;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Maximum size for online text viewing/editing (2 MiB).
pub const MAX_TEXT_EDIT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum upload size handled via the visual SFTP manager (64 MiB).
pub const MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;
/// Maximum stdout capture size when inspecting archive member listings (2 MiB).
const MAX_ARCHIVE_INSPECT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum stdout capture size for remote file tailing (512 KiB).
const MAX_TAIL_CAPTURE_BYTES: usize = 512 * 1024;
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

#[derive(Debug, Clone, Serialize)]
pub struct RemoteStatDetail {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub size: u64,
    pub dir_size_human: Option<String>,
    pub sha256: Option<String>,
    pub mtime: i64,
    pub atime: i64,
    pub permissions: Option<u32>,
    pub mode_octal: String,
    pub mode_rwx: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteTailResult {
    pub path: String,
    pub lines_requested: usize,
    pub content: String,
    pub size: u64,
    pub mtime: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteFindItem {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteGrepMatch {
    pub path: String,
    pub line_num: usize,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchOpResult {
    pub succeeded: Vec<String>,
    pub failed: Vec<BatchOpError>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchOpError {
    pub path: String,
    pub error: String,
}

/// Blocks direct reading/downloading of highly sensitive OS credential files.
pub fn guard_sensitive_read_path(path: &str) -> Result<()> {
    let clean = normalize_remote_path(path)?;
    if matches!(
        clean.as_str(),
        "/etc/shadow"
            | "/etc/shadow-"
            | "/etc/gshadow"
            | "/etc/gshadow-"
            | "/etc/sudoers"
            | "/proc/kcore"
    ) || clean.starts_with("/etc/sudoers.d/")
    {
        return Err(MavltBackupError::Security(format!(
            "安全策略已拦截：禁止直接读取高危系统凭据文件 `{clean}`"
        )));
    }
    Ok(())
}

pub fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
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

/// Full-segment POSIX directory boundary check (`B4`).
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

/// Shared REALPATH + STAT checks for file manager, backup browser and bounded draft
/// previews. The high-level client buffers an entire directory, so drafts use raw SFTP.
pub(crate) enum DirectoryReader<'a> {
    Session(&'a SftpSession),
    Draft(&'a russh_sftp::client::RawSftpSession),
}

impl DirectoryReader<'_> {
    pub async fn canonical(&self, path: &str) -> Result<String> {
        let result = match self {
            Self::Session(s) => s.canonicalize(path).await.ok(),
            Self::Draft(s) => s.realpath(path).await.ok()
                .and_then(|r| r.files.into_iter().next().map(|f| f.filename)),
        };
        let raw = result.ok_or_else(|| MavltBackupError::Security(
            "无法解析远端目录，请检查路径与访问权限".into()
        ))?;
        let norm = normalize_remote_path(&raw)?;
        if !norm.starts_with('/') || raw.trim() != raw || norm.len() > 4096
            || norm.split('/').any(|seg| seg == ".")
        {
            return Err(MavltBackupError::Security("目录解析结果不是有效的规范绝对路径".into()));
        }
        Ok(norm)
    }

    async fn is_dir(&self, path: &str) -> Result<bool> {
        let meta = match self {
            Self::Session(s) => s.metadata(path).await,
            Self::Draft(s) => s.stat(path).await.map(|f| f.attrs),
        }.map_err(|_| MavltBackupError::Security("无法核实远端目录属性，已拒绝访问".into()))?;
        Ok(meta.file_type().is_dir())
    }

    pub async fn roots(&self, configured: &[String]) -> Result<Vec<String>> {
        let mut roots = Vec::with_capacity(configured.len());
        for raw in configured {
            let norm = normalize_remote_path(raw)?;
            if !norm.starts_with('/') {
                return Err(MavltBackupError::Validation("限定目录必须为绝对路径".into()));
            }
            let real = self.canonical(&norm).await?;
            if !self.is_dir(&real).await? {
                return Err(MavltBackupError::Security("限定目录不是有效目录".into()));
            }
            if !roots.contains(&real) {
                roots.push(real);
            }
        }
        Ok(roots)
    }

    pub async fn verify(
        &self,
        raw: &str,
        roots: &[String],
        allow_file_parent_when_unrestricted: bool,
    ) -> Result<(String, Option<String>)> {
        let mut canonical = self.canonical(&normalize_remote_path(raw)?).await?;
        let within = |path: &str| roots.is_empty() || is_canonical_path_within_roots(path, roots);
        if !within(&canonical) {
            return Err(MavltBackupError::Security("路径越界：真实路径不在允许目录范围内".into()));
        }
        if !self.is_dir(&canonical).await? {
            if !roots.is_empty() || !allow_file_parent_when_unrestricted {
                return Err(MavltBackupError::Security("目标不是目录，已拒绝访问".into()));
            }
            canonical = parent_remote_path(&canonical)
                .ok_or_else(|| MavltBackupError::Validation("目录无效".into()))?;
        }
        let parent = parent_remote_path(&canonical).filter(|p| within(p));
        Ok((canonical, parent))
    }
}

pub async fn resolve_and_verify_directory(
    sftp: &SftpSession,
    raw_path: &str,
    allowed_paths: &[String],
    allow_file_parent_when_unrestricted: bool,
    io_timeout: Duration,
) -> Result<(String, Option<String>)> {
    timeout(io_timeout, async {
        let reader = DirectoryReader::Session(sftp);
        let roots = reader.roots(allowed_paths).await?;
        reader.verify(raw_path, &roots, allow_file_parent_when_unrestricted).await
    }).await.map_err(|_| MavltBackupError::Sftp("远端目录校验超时".into()))?
}

/// Resolves `"."` safely without ever silently falling back to filesystem root `"/"`.
async fn resolve_dot_path(sftp: &SftpSession, raw_path: &str, io_timeout: Duration) -> Result<String> {
    let norm = normalize_remote_path(raw_path)?;
    if norm == "." {
        let resolved = timeout(io_timeout, sftp.canonicalize("."))
            .await
            .map_err(|_| MavltBackupError::Sftp("timed out resolving remote home directory".into()))?
            .map_err(|e| MavltBackupError::Sftp(format!("无法解析远端当前目录，已中止操作：{e}")))?;
        let clean = normalize_remote_path(&resolved)?;
        if !clean.starts_with('/') {
            return Err(MavltBackupError::Security("远端当前目录解析结果不是有效的绝对路径".into()));
        }
        Ok(clean)
    } else {
        Ok(norm)
    }
}

/// Enforces canonical remote `allowed_paths` boundaries against symlink escapes for any file or
/// directory operation (read, write, upload, delete, rename, move, chmod, tail, find, grep, archive).
///
/// - When `allowed_paths` is empty, returns `Ok(())` with zero extra round trips.
/// - When `for_link_removal` is true and the path is a symlink, verifies the symlink's parent
///   directory (since SFTP `remove_file` unlinks the symlink itself without dereferencing it).
/// - Otherwise resolves the canonical realpath of the existing path, or walks up to the nearest
///   existing ancestor directory (for newly created files/dirs) and enforces full-segment containment.
pub async fn verify_remote_path_within_allowed_roots(
    sftp: &SftpSession,
    raw_path: &str,
    allowed_paths: &[String],
    for_link_removal: bool,
    io_timeout: Duration,
) -> Result<()> {
    if allowed_paths.is_empty() {
        return Ok(());
    }
    timeout(io_timeout, async {
        let reader = DirectoryReader::Session(sftp);
        let roots = reader.roots(allowed_paths).await?;
        let norm = normalize_remote_path(raw_path)?;
        if !norm.starts_with('/') {
            return Err(MavltBackupError::Security(
                "目录范围受限：已启用限定目录时必须使用允许范围内的绝对路径".into(),
            ));
        }

        // First verify the syntactic path itself is within allowed roots.
        if !is_canonical_path_within_roots(&norm, &roots) {
            return Err(MavltBackupError::Security(format!(
                "路径越界：'{norm}' 不在允许目录范围内"
            )));
        }

        // If unlinking a symlink itself, verify its parent directory's canonical path.
        if for_link_removal {
            if let Ok(lmeta) = sftp.symlink_metadata(&norm).await {
                if lmeta.file_type().is_symlink() {
                    let parent = parent_remote_path(&norm).ok_or_else(|| {
                        MavltBackupError::Security("无法核实符号链接父目录".into())
                    })?;
                    let canon_parent = reader.canonical(&parent).await?;
                    if !is_canonical_path_within_roots(&canon_parent, &roots) {
                        return Err(MavltBackupError::Security(
                            "路径越界：符号链接父目录真实路径不在允许目录范围内".into(),
                        ));
                    }
                    return Ok(());
                }
            }
        }

        // Try resolving the exact path first; if it doesn't exist yet (new file / mkdir / move dst),
        // walk up to the nearest existing ancestor directory and verify its realpath.
        if let Ok(canon) = reader.canonical(&norm).await {
            if !is_canonical_path_within_roots(&canon, &roots) {
                return Err(MavltBackupError::Security(
                    "路径越界：真实路径（含符号链接目标）不在允许目录范围内".into(),
                ));
            }
            return Ok(());
        }

        let mut cursor = parent_remote_path(&norm);
        while let Some(anc) = cursor {
            if let Ok(canon_anc) = reader.canonical(&anc).await {
                if !is_canonical_path_within_roots(&canon_anc, &roots) {
                    return Err(MavltBackupError::Security(
                        "路径越界：目标上级目录真实路径不在允许目录范围内".into(),
                    ));
                }
                return Ok(());
            }
            cursor = parent_remote_path(&anc);
        }

        Err(MavltBackupError::Security(
            "无法核实目标路径是否在允许目录范围内，已拒绝操作".into(),
        ))
    })
    .await
    .map_err(|_| MavltBackupError::Sftp("远端路径边界校验超时".into()))?
}

pub async fn list_directory(
    sftp: &SftpSession,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<RemoteDirListing> {
    list_directory_scoped(sftp, raw_path, &[], io_timeout).await
}

pub async fn list_directory_scoped(
    sftp: &SftpSession,
    raw_path: &str,
    allowed_paths: &[String],
    io_timeout: Duration,
) -> Result<RemoteDirListing> {
    let (canonical, parent) =
        resolve_and_verify_directory(sftp, raw_path, allowed_paths, true, io_timeout).await?;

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
        parent,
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
    guard_sensitive_read_path(&path)?;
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

#[derive(Debug, Clone)]
pub enum AtomicWriteOutcome<T> {
    Committed(T),
    CommitUncertain {
        target_path: String,
        tmp_path: String,
        expected_size: usize,
        expected_sha256: String,
        desired_mode: Option<u32>,
        cause: String,
    },
}

fn is_clean_sftp_rejection(err: &SftpClientError) -> bool {
    matches!(err, SftpClientError::Status(_))
}

fn build_unique_temp_path(parent_dir: &str, file_name: &str) -> String {
    let tmp_name = format!(".{file_name}.mavltbackup.tmp.{}", Uuid::new_v4().simple());
    join_remote_path(parent_dir, &tmp_name)
}

async fn flush_sync_and_close_temp(
    mut file: SftpFile,
    tmp_path: &str,
    io_timeout: Duration,
) -> Result<()> {
    timeout(io_timeout, file.flush())
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out flushing '{tmp_path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("failed flushing '{tmp_path}': {e}")))?;

    timeout(io_timeout, file.sync_all())
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out syncing '{tmp_path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("failed syncing '{tmp_path}': {e}")))?;

    timeout(io_timeout, file.close())
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out closing '{tmp_path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("failed closing '{tmp_path}': {e}")))?;
    Ok(())
}

async fn verify_temp_size_and_perms(
    sftp: &SftpSession,
    tmp_path: &str,
    expected_size: usize,
    desired_mode: Option<u32>,
    io_timeout: Duration,
) -> Result<Option<String>> {
    let tmp_meta = timeout(io_timeout, sftp.metadata(tmp_path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out stating temp file '{tmp_path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("failed stating temp file '{tmp_path}': {e}")))?;
    if tmp_meta.len() != expected_size as u64 {
        return Err(MavltBackupError::Integrity(format!(
            "remote temp file '{tmp_path}' size mismatch: expected {expected_size}, got {}",
            tmp_meta.len()
        )));
    }

    let mut applied_octal = None;
    if let Some(mode) = desired_mode {
        let clean_mode = mode & 0o7777;
        let mut attrs = FileAttributes::empty();
        attrs.permissions = Some(clean_mode);
        timeout(io_timeout, sftp.set_metadata(tmp_path, attrs))
            .await
            .map_err(|_| {
                MavltBackupError::Sftp(format!(
                    "timed out setting permissions {:04o} on '{tmp_path}'",
                    clean_mode
                ))
            })?
            .map_err(|e| {
                MavltBackupError::Sftp(format!(
                    "failed setting permissions {:04o} on '{tmp_path}': {e}",
                    clean_mode
                ))
            })?;
        // Verify permissions took effect when server reports Unix mode bits
        if let Ok(Ok(check_meta)) = timeout(io_timeout, sftp.metadata(tmp_path)).await {
            if let Some(actual_p) = check_meta.permissions {
                if (actual_p & 0o7777) != clean_mode {
                    return Err(MavltBackupError::Sftp(format!(
                        "remote permissions mismatch on '{tmp_path}': expected {:04o}, got {:04o}",
                        clean_mode,
                        actual_p & 0o7777
                    )));
                }
            }
        }
        applied_octal = Some(format!("{:04o}", clean_mode));
    }

    Ok(applied_octal)
}

enum CommitStatus {
    Committed,
    Uncertain(String),
}

async fn atomic_rename_commit(
    sftp: &SftpSession,
    tmp_path: &str,
    target_path: &str,
    target_existed: bool,
    io_timeout: Duration,
) -> Result<CommitStatus> {
    // 1. Prefer OpenSSH atomic overwrite extension `posix-rename@openssh.com`
    match timeout(io_timeout, sftp.posix_rename(tmp_path, target_path)).await {
        Ok(Ok(true)) => Ok(CommitStatus::Committed),
        Ok(Ok(false)) => {
            // Server does not advertise posix-rename@openssh.com; try standard SFTP rename.
            // If target already exists and server rejects overwrite, NEVER unlink original first.
            match timeout(io_timeout, sftp.rename(tmp_path, target_path)).await {
                Ok(Ok(())) => Ok(CommitStatus::Committed),
                Ok(Err(e)) if is_clean_sftp_rejection(&e) => {
                    let _ = timeout(io_timeout, sftp.remove_file(tmp_path)).await;
                    let hint = if target_existed {
                        "服务端不支持安全原子覆盖重命名，已保留原文件未修改"
                    } else {
                        "服务端拒绝重命名提交"
                    };
                    Err(MavltBackupError::Sftp(format!(
                        "{hint} ('{target_path}'): {e}"
                    )))
                }
                Ok(Err(e)) => Ok(CommitStatus::Uncertain(format!(
                    "rename commit transport error: {e}"
                ))),
                Err(_) => Ok(CommitStatus::Uncertain(
                    "timed out waiting for rename commit reply".into(),
                )),
            }
        }
        Ok(Err(e)) if is_clean_sftp_rejection(&e) => {
            let _ = timeout(io_timeout, sftp.remove_file(tmp_path)).await;
            Err(MavltBackupError::Sftp(format!(
                "服务端拒绝原子重命名提交，已保留原文件未修改 ('{target_path}'): {e}"
            )))
        }
        Ok(Err(e)) => Ok(CommitStatus::Uncertain(format!(
            "posix-rename commit transport error: {e}"
        ))),
        Err(_) => Ok(CommitStatus::Uncertain(
            "timed out waiting for posix-rename commit reply".into(),
        )),
    }
}

/// Inspects remote state on a fresh connection when an atomic rename commit experienced a
/// transport drop / timeout (unknown outcome). Never blindly replays a write!
///
/// Returns:
/// - `Ok(true)`: confirmed temp file is gone and target file matches expected size + SHA-256.
/// - `Ok(false)`: confirmed temp file still exists (rename did not commit); temp file cleaned up.
/// - `Err(_)`: remote state could not be verified unambiguously.
pub async fn reconcile_uncertain_remote_write(
    conn: &ConnectedSftp,
    target_path: &str,
    tmp_path: &str,
    expected_size: usize,
    expected_sha256: &str,
    cancel: &CancellationToken,
) -> Result<bool> {
    let io_timeout = conn.io_timeout;
    // If temp file still exists, the atomic rename did NOT take effect -> clean up temp and report failure!
    if let Ok(Ok(_)) = timeout(io_timeout, conn.sftp.metadata(tmp_path)).await {
        let _ = timeout(io_timeout, conn.sftp.remove_file(tmp_path)).await;
        return Ok(false);
    }

    // Temp file is gone; inspect target file to confirm whether commit succeeded
    let meta = timeout(io_timeout, conn.sftp.metadata(target_path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out inspecting '{target_path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("cannot inspect '{target_path}': {e}")))?;

    if meta.len() != expected_size as u64 {
        return Err(MavltBackupError::Sftp(format!(
            "提交中断后核对远端失败：'{target_path}' 当前大小 {} 与预期 {expected_size} 不符，未盲目重放写操作",
            meta.len()
        )));
    }

    let remote_sha = if expected_size <= MAX_TEXT_EDIT_BYTES {
        let mut f = timeout(io_timeout, conn.sftp.open(target_path))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out reading '{target_path}'")))?
            .map_err(|e| MavltBackupError::Sftp(format!("cannot read '{target_path}': {e}")))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = timeout(io_timeout, f.read(&mut buf))
                .await
                .map_err(|_| MavltBackupError::Sftp(format!("timed out hashing '{target_path}'")))?
                .map_err(|e| MavltBackupError::Sftp(format!("failed hashing '{target_path}': {e}")))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Some(hex::encode(hasher.finalize()))
    } else {
        let q = shell_single_quote(target_path);
        let cmd = format!(
            "(sha256sum -- {q} 2>/dev/null || shasum -a 256 -- {q} 2>/dev/null) | awk '{{print $1}}'"
        );
        conn.exec_remote(&cmd, None, Duration::from_secs(20), cancel)
            .await
            .ok()
            .map(|r| r.stdout.trim().to_ascii_lowercase())
            .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
    };

    match remote_sha {
        Some(actual) if actual.eq_ignore_ascii_case(expected_sha256) => Ok(true),
        Some(actual) => Err(MavltBackupError::Sftp(format!(
            "提交中断后核对远端失败：'{target_path}' SHA-256 ({actual}) 与预期 ({expected_sha256}) 不一致，未盲目重放写操作"
        ))),
        None => Err(MavltBackupError::Sftp(format!(
            "提交中断后无法验证远端 '{target_path}' 校验和，未盲目重放写操作，请手动刷新核对"
        ))),
    }
}

pub async fn write_text_file_checked(
    sftp: &SftpSession,
    raw_path: &str,
    content: &str,
    make_executable: bool,
    io_timeout: Duration,
) -> Result<AtomicWriteOutcome<RemoteWriteResult>> {
    write_text_file_guarded(sftp, raw_path, content, make_executable, io_timeout, || Ok(())).await
}

pub(crate) async fn write_text_file_guarded(
    sftp: &SftpSession,
    raw_path: &str,
    content: &str,
    make_executable: bool,
    io_timeout: Duration,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<AtomicWriteOutcome<RemoteWriteResult>> {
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
    let parent = parent_remote_path(&path).unwrap_or_else(|| "/".into());
    let file_name = path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MavltBackupError::Validation("invalid file path".into()))?;

    // Inspect target first (preserve permissions when overwriting; refuse directories)
    let existing_meta = match timeout(io_timeout, sftp.metadata(&path)).await {
        Ok(Ok(m)) => {
            if m.file_type().is_dir() {
                return Err(MavltBackupError::Validation(format!(
                    "'{path}' is a directory"
                )));
            }
            Some(m)
        }
        Ok(Err(SftpClientError::Status(_))) => None,
        Ok(Err(e)) => {
            return Err(MavltBackupError::Sftp(format!(
                "cannot stat target '{path}': {e}"
            )));
        }
        Err(_) => {
            return Err(MavltBackupError::Sftp(format!(
                "timed out stating target '{path}'"
            )));
        }
    };
    let target_existed = existing_meta.is_some();
    let existing_perms = existing_meta.and_then(|m| m.permissions);

    let desired_mode: Option<u32> = if make_executable {
        Some(existing_perms.map(|p| (p & 0o7777) | 0o111).unwrap_or(0o755))
    } else if !target_existed && path.ends_with(".sh") {
        Some(0o755)
    } else {
        existing_perms.map(|p| p & 0o7777)
    };

    let tmp_path = build_unique_temp_path(&parent, file_name);
    let mut file = timeout(
        io_timeout,
        sftp.open_with_flags(
            &tmp_path,
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
        ),
    )
    .await
    .map_err(|_| MavltBackupError::Sftp(format!("timed out creating temp file '{tmp_path}'")))?
    .map_err(|e| MavltBackupError::Sftp(format!("cannot create temp file '{tmp_path}': {e}")))?;

    let bytes = content.as_bytes();
    let expected_sha256 = hex::encode(Sha256::digest(bytes));
    for chunk in bytes.chunks(SFTP_CHUNK_SIZE) {
        if let Err(e) = timeout(io_timeout, file.write_all(chunk))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out writing '{tmp_path}'")))
            .and_then(|r| {
                r.map_err(|e| MavltBackupError::Sftp(format!("failed writing '{tmp_path}': {e}")))
            })
        {
            drop(file);
            let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
            return Err(e);
        }
    }

    if let Err(e) = flush_sync_and_close_temp(file, &tmp_path, io_timeout).await {
        let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
        return Err(e);
    }

    let applied_octal =
        match verify_temp_size_and_perms(sftp, &tmp_path, bytes.len(), desired_mode, io_timeout)
            .await
        {
            Ok(octal) => octal,
            Err(e) => {
                let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
                return Err(e);
            }
        };

    if let Err(e) = before_commit() {
        let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
        return Err(e);
    }
    match atomic_rename_commit(sftp, &tmp_path, &path, target_existed, io_timeout).await? {
        CommitStatus::Committed => Ok(AtomicWriteOutcome::Committed(RemoteWriteResult {
            path,
            size: bytes.len(),
            mode_octal: applied_octal,
        })),
        CommitStatus::Uncertain(cause) => Ok(AtomicWriteOutcome::CommitUncertain {
            target_path: path,
            tmp_path,
            expected_size: bytes.len(),
            expected_sha256,
            desired_mode,
            cause,
        }),
    }
}

pub async fn write_text_file(
    sftp: &SftpSession,
    raw_path: &str,
    content: &str,
    make_executable: bool,
    io_timeout: Duration,
) -> Result<RemoteWriteResult> {
    match write_text_file_checked(sftp, raw_path, content, make_executable, io_timeout).await? {
        AtomicWriteOutcome::Committed(res) => Ok(res),
        AtomicWriteOutcome::CommitUncertain {
            target_path, cause, ..
        } => Err(MavltBackupError::Sftp(format!(
            "atomic commit outcome uncertain for '{target_path}': {cause}"
        ))),
    }
}

pub async fn create_directory(
    sftp: &SftpSession,
    parent_path: &str,
    name: &str,
    io_timeout: Duration,
) -> Result<String> {
    let base = resolve_dot_path(sftp, parent_path, io_timeout).await?;
    let valid_name = validate_entry_name(name)?;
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
    // Never silently clobber an existing file or folder when renaming!
    if timeout(io_timeout, sftp.symlink_metadata(&new_path))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some()
    {
        return Err(MavltBackupError::Validation(format!(
            "目标名称 '{new_path}' 已存在，为防止误覆盖已拒绝重命名"
        )));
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

/// Ensures nested remote directories exist (for folder uploads), creating missing segments safely.
pub async fn ensure_remote_dir_chain(
    sftp: &SftpSession,
    base_dir: &str,
    rel_subdirs: &[String],
    io_timeout: Duration,
) -> Result<String> {
    let mut cur = resolve_dot_path(sftp, base_dir, io_timeout).await?;
    for seg in rel_subdirs {
        let valid = validate_entry_name(seg)?;
        let next = join_remote_path(&cur, &valid);
        match timeout(io_timeout, sftp.metadata(&next)).await {
            Ok(Ok(m)) if m.file_type().is_dir() => {}
            _ => {
                let _ = timeout(io_timeout, sftp.create_dir(&next)).await;
            }
        }
        cur = next;
    }
    Ok(cur)
}

/// Streams uploaded bytes directly from an async chunk stream into a unique same-directory
/// temp file (~64 KiB peak RAM), checks write/flush/close/size/permissions, and commits via
/// atomic rename so the original file is never corrupted on failure.
pub async fn upload_file_stream_checked<S, E>(
    sftp: &SftpSession,
    dest_dir: &str,
    rel_path: &str,
    stream: S,
    io_timeout: Duration,
) -> Result<AtomicWriteOutcome<UploadResult>>
where
    S: futures::Stream<Item = std::result::Result<axum::body::Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    upload_file_stream_guarded(sftp, dest_dir, rel_path, stream, io_timeout, || Ok(())).await
}

/// Run the caller's final authorization check after all writes and before replacing the target.
pub(crate) async fn upload_file_stream_guarded<S, E>(
    sftp: &SftpSession,
    dest_dir: &str,
    rel_path: &str,
    mut stream: S,
    io_timeout: Duration,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<AtomicWriteOutcome<UploadResult>>
where
    S: futures::Stream<Item = std::result::Result<axum::body::Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    let raw_rel = rel_path.trim().replace('\\', "/");
    let segs: Vec<String> = raw_rel
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    if segs.is_empty() {
        return Err(MavltBackupError::Validation("filename cannot be empty".into()));
    }
    if segs.len() > 16 {
        return Err(MavltBackupError::Security("upload folder nesting depth exceeds limit (16)".into()));
    }
    let file_name = validate_entry_name(segs.last().unwrap())?;
    let subdirs = &segs[..segs.len() - 1];
    let target_dir = ensure_remote_dir_chain(sftp, dest_dir, subdirs, io_timeout).await?;
    let full = join_remote_path(&target_dir, &file_name);

    // Inspect target first to preserve existing permissions & block directory overwrite
    let existing_meta = match timeout(io_timeout, sftp.metadata(&full)).await {
        Ok(Ok(m)) => {
            if m.file_type().is_dir() {
                return Err(MavltBackupError::Validation(format!(
                    "cannot overwrite directory '{full}' with uploaded file"
                )));
            }
            Some(m)
        }
        Ok(Err(SftpClientError::Status(_))) => None,
        Ok(Err(e)) => {
            return Err(MavltBackupError::Sftp(format!(
                "cannot stat upload target '{full}': {e}"
            )));
        }
        Err(_) => {
            return Err(MavltBackupError::Sftp(format!(
                "timed out stating upload target '{full}'"
            )));
        }
    };
    let target_existed = existing_meta.is_some();
    let existing_perms = existing_meta.and_then(|m| m.permissions);
    let desired_mode: Option<u32> = if file_name.ends_with(".sh") {
        Some(existing_perms.map(|p| (p & 0o7777) | 0o111).unwrap_or(0o755))
    } else {
        existing_perms.map(|p| p & 0o7777)
    };

    let tmp_path = build_unique_temp_path(&target_dir, &file_name);
    let mut file = timeout(
        io_timeout,
        sftp.open_with_flags(
            &tmp_path,
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
        ),
    )
    .await
    .map_err(|_| MavltBackupError::Sftp(format!("timed out creating temp file '{tmp_path}'")))?
    .map_err(|e| MavltBackupError::Sftp(format!("failed creating temp file '{tmp_path}': {e}")))?;

    let mut hasher = Sha256::new();
    let mut total: usize = 0;

    use futures::StreamExt;
    while let Some(chunk_res) = stream.next().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                drop(file);
                let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
                return Err(MavltBackupError::Io(std::io::Error::other(format!(
                    "upload stream error: {e}"
                ))));
            }
        };
        if chunk.is_empty() {
            continue;
        }
        total = total.saturating_add(chunk.len());
        if total > MAX_UPLOAD_BYTES {
            drop(file);
            let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
            return Err(MavltBackupError::Validation(format!(
                "upload exceeds maximum size of {} MiB",
                MAX_UPLOAD_BYTES / (1024 * 1024)
            )));
        }
        hasher.update(&chunk);
        for slice in chunk.chunks(SFTP_CHUNK_SIZE) {
            if let Err(e) = timeout(io_timeout, file.write_all(slice))
                .await
                .map_err(|_| MavltBackupError::Sftp(format!("timed out uploading '{tmp_path}'")))
                .and_then(|r| {
                    r.map_err(|e| {
                        MavltBackupError::Sftp(format!("failed uploading '{tmp_path}': {e}"))
                    })
                })
            {
                drop(file);
                let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
                return Err(e);
            }
        }
    }

    if let Err(e) = flush_sync_and_close_temp(file, &tmp_path, io_timeout).await {
        let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
        return Err(e);
    }

    if let Err(e) =
        verify_temp_size_and_perms(sftp, &tmp_path, total, desired_mode, io_timeout).await
    {
        let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
        return Err(e);
    }

    let sha256 = hex::encode(hasher.finalize());
    if let Err(e) = before_commit() {
        let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
        return Err(e);
    }
    match atomic_rename_commit(sftp, &tmp_path, &full, target_existed, io_timeout).await? {
        CommitStatus::Committed => Ok(AtomicWriteOutcome::Committed(UploadResult {
            path: full,
            file_name,
            size: total,
            sha256,
        })),
        CommitStatus::Uncertain(cause) => Ok(AtomicWriteOutcome::CommitUncertain {
            target_path: full,
            tmp_path,
            expected_size: total,
            expected_sha256: sha256,
            desired_mode,
            cause,
        }),
    }
}

/// Streams uploaded bytes directly from an async chunk stream to SFTP with ~64 KiB peak RAM.
pub async fn upload_file_stream<S, E>(
    sftp: &SftpSession,
    dest_dir: &str,
    rel_path: &str,
    stream: S,
    io_timeout: Duration,
) -> Result<UploadResult>
where
    S: futures::Stream<Item = std::result::Result<axum::body::Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    match upload_file_stream_checked(sftp, dest_dir, rel_path, stream, io_timeout).await? {
        AtomicWriteOutcome::Committed(res) => Ok(res),
        AtomicWriteOutcome::CommitUncertain {
            target_path, cause, ..
        } => Err(MavltBackupError::Sftp(format!(
            "atomic upload commit outcome uncertain for '{target_path}': {cause}"
        ))),
    }
}

/// Returns rich Windows-style Properties metadata for a remote file/folder, with optional SHA-256 or `du -sh`.
pub async fn stat_entry_detail(
    conn: &ConnectedSftp,
    raw_path: &str,
    compute_extra: bool,
    cancel: &CancellationToken,
) -> Result<RemoteStatDetail> {
    let canonical = resolve_dot_path(&conn.sftp, raw_path, conn.io_timeout).await?;
    let lmeta = timeout(conn.io_timeout, conn.sftp.symlink_metadata(&canonical))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out stating '{canonical}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("cannot stat '{canonical}': {e}")))?;
    let ft = lmeta.file_type();
    let is_symlink = ft.is_symlink();
    let symlink_target = if is_symlink {
        timeout(conn.io_timeout, conn.sftp.read_link(&canonical))
            .await
            .ok()
            .and_then(|r| r.ok())
    } else {
        None
    };

    let meta = if is_symlink {
        timeout(conn.io_timeout, conn.sftp.metadata(&canonical))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(lmeta)
    } else {
        lmeta
    };
    let is_dir = meta.file_type().is_dir();
    let is_file = meta.file_type().is_file();
    let name = if canonical == "/" {
        "/".into()
    } else {
        canonical.rsplit('/').next().unwrap_or(&canonical).to_string()
    };

    let mut sha256 = None;
    let mut dir_size_human = None;
    if compute_extra {
        let q = shell_single_quote(&canonical);
        if is_file && guard_sensitive_read_path(&canonical).is_ok() {
            let cmd = format!(
                "(sha256sum -- {q} 2>/dev/null || shasum -a 256 -- {q} 2>/dev/null) | awk '{{print $1}}'"
            );
            if let Ok(r) = conn
                .exec_remote(&cmd, None, Duration::from_secs(20), cancel)
                .await
            {
                let h = r.stdout.trim();
                if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) {
                    sha256 = Some(h.to_ascii_lowercase());
                }
            }
        } else if is_dir {
            let cmd = format!("du -sh -- {q} 2>/dev/null | awk '{{print $1}}'");
            if let Ok(r) = conn
                .exec_remote(&cmd, None, Duration::from_secs(20), cancel)
                .await
            {
                let sz = r.stdout.trim();
                if !sz.is_empty() {
                    dir_size_human = Some(sz.to_string());
                }
            }
        }
    }

    Ok(RemoteStatDetail {
        name,
        path: canonical,
        is_dir,
        is_file,
        is_symlink,
        symlink_target,
        size: meta.len(),
        dir_size_human,
        sha256,
        mtime: meta.mtime.unwrap_or(0) as i64,
        atime: meta.atime.unwrap_or(0) as i64,
        permissions: meta.permissions,
        mode_octal: format_mode_octal(meta.permissions),
        mode_rwx: format_mode_rwx(meta.permissions),
        uid: meta.uid,
        gid: meta.gid,
    })
}

/// Safely reads the last N lines of a large remote log/text file without downloading the whole file.
pub async fn tail_remote_file(
    conn: &ConnectedSftp,
    raw_path: &str,
    lines: usize,
    cancel: &CancellationToken,
) -> Result<RemoteTailResult> {
    let path = normalize_remote_path(raw_path)?;
    if path == "." || path == "/" {
        return Err(MavltBackupError::Validation("cannot tail a directory".into()));
    }
    guard_sensitive_read_path(&path)?;
    let meta = timeout(conn.io_timeout, conn.sftp.metadata(&path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out stating '{path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("cannot stat '{path}': {e}")))?;
    if meta.file_type().is_dir() {
        return Err(MavltBackupError::Validation(format!("'{path}' is a directory")));
    }
    let n = lines.clamp(10, 1000);
    let q = shell_single_quote(&path);
    let cmd = format!("tail -n {n} -- {q}");
    let res = conn
        .exec_remote_with_cap(&cmd, None, Duration::from_secs(15), MAX_TAIL_CAPTURE_BYTES, cancel)
        .await?;
    if res.exit_code != 0 && res.stdout.is_empty() {
        return Err(MavltBackupError::RemoteExec(format!(
            "tail failed (exit {}): {}",
            res.exit_code,
            redact_exec_output(res.stderr.trim())
        )));
    }
    Ok(RemoteTailResult {
        path,
        lines_requested: n,
        content: redact_exec_output(&res.stdout),
        size: meta.len(),
        mtime: meta.mtime.unwrap_or(0) as i64,
    })
}

/// Recursively searches for files/folders matching `query` under `base_path` (bounded depth & count).
pub async fn find_remote_files(
    conn: &ConnectedSftp,
    raw_base: &str,
    query: &str,
    max_depth: usize,
    cancel: &CancellationToken,
) -> Result<Vec<RemoteFindItem>> {
    let canonical = resolve_dot_path(&conn.sftp, raw_base, conn.io_timeout).await?;
    let q_clean = query.trim();
    if q_clean.is_empty() || q_clean.len() > 120 {
        return Err(MavltBackupError::Validation(
            "search query must be 1..=120 chars".into(),
        ));
    }
    if q_clean.bytes().any(|b| b == 0 || b == b'/') {
        return Err(MavltBackupError::Security(
            "search query cannot contain '/' or NUL bytes".into(),
        ));
    }
    let depth = max_depth.clamp(1, 6);
    let base_q = shell_single_quote(&canonical);
    let pat_q = shell_single_quote(&format!("*{q_clean}*"));
    // Portable GNU/BSD find output: type (d/f) + size (if available) + path
    let cmd = format!(
        "find {base_q} -maxdepth {depth} -iname {pat_q} 2>/dev/null | head -n 120 | while IFS= read -r p; do [ \"$p\" = {base_q} ] && continue; if [ -d \"$p\" ]; then printf 'D\\t0\\t%s\\n' \"$p\"; elif [ -f \"$p\" ]; then sz=$(wc -c < \"$p\" 2>/dev/null | tr -d ' '); printf 'F\\t%s\\t%s\\n' \"${{sz:-0}}\" \"$p\"; fi; done"
    );
    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(15), cancel)
        .await?;
    let mut items = Vec::new();
    for line in res.stdout.lines() {
        let parts: Vec<&str> = line.splitn(3, '\t').collect();
        if parts.len() != 3 {
            continue;
        }
        let is_dir = parts[0] == "D";
        let size = parts[1].trim().parse::<u64>().unwrap_or(0);
        let p = parts[2].to_string();
        let name = p.rsplit('/').next().unwrap_or(&p).to_string();
        items.push(RemoteFindItem {
            path: p,
            name,
            is_dir,
            size,
        });
    }
    items.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.path.cmp(&b.path)));
    Ok(items)
}

async fn resolve_non_conflicting_dest(
    sftp: &SftpSession,
    dest_dir: &str,
    orig_name: &str,
    io_timeout: Duration,
) -> String {
    let direct = join_remote_path(dest_dir, orig_name);
    if timeout(io_timeout, sftp.symlink_metadata(&direct))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        return direct;
    }
    let (stem, ext) = match orig_name.rfind('.') {
        Some(idx) if idx > 0 => (&orig_name[..idx], &orig_name[idx..]),
        _ => (orig_name, ""),
    };
    for i in 1..=50 {
        let suffix = if i == 1 {
            format!("{stem}_copy{ext}")
        } else {
            format!("{stem}_copy_{i}{ext}")
        };
        let cand = join_remote_path(dest_dir, &suffix);
        if timeout(io_timeout, sftp.symlink_metadata(&cand))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return cand;
        }
    }
    direct
}

/// Server-side batch Copy (`cp -Rp --`) with auto-conflict renaming when pasting into the same folder.
pub async fn copy_entries(
    conn: &ConnectedSftp,
    sources: &[String],
    dest_dir_raw: &str,
    cancel: &CancellationToken,
) -> Result<BatchOpResult> {
    if sources.is_empty() || sources.len() > 50 {
        return Err(MavltBackupError::Validation("copy requires 1..=50 source paths".into()));
    }
    let dest_canonical = resolve_dot_path(&conn.sftp, dest_dir_raw, conn.io_timeout).await?;

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for raw_src in sources {
        let src = match normalize_remote_path(raw_src) {
            Ok(p) => p,
            Err(e) => {
                failed.push(BatchOpError { path: raw_src.clone(), error: e.to_string() });
                continue;
            }
        };
        if let Err(e) = guard_sensitive_read_path(&src) {
            failed.push(BatchOpError { path: src, error: e.to_string() });
            continue;
        }
        if dest_canonical == src || dest_canonical.starts_with(&format!("{src}/")) {
            failed.push(BatchOpError {
                path: src,
                error: "不能将文件夹复制到其自身子目录内".into(),
            });
            continue;
        }
        let name = src.rsplit('/').next().unwrap_or("item");
        let dst = resolve_non_conflicting_dest(&conn.sftp, &dest_canonical, name, conn.io_timeout).await;
        let cmd = format!(
            "cp -Rp -- {} {}",
            shell_single_quote(&src),
            shell_single_quote(&dst)
        );
        match conn
            .exec_remote(&cmd, None, Duration::from_secs(60), cancel)
            .await
        {
            Ok(r) if r.exit_code == 0 => succeeded.push(dst),
            Ok(r) => failed.push(BatchOpError {
                path: src,
                error: format!("cp exited {}: {}", r.exit_code, r.stderr.trim()),
            }),
            Err(e) => failed.push(BatchOpError {
                path: src,
                error: e.to_string(),
            }),
        }
    }
    Ok(BatchOpResult { succeeded, failed })
}

/// Server-side batch Move (fast SFTP `rename`, guarding critical OS directories & self-containment).
pub async fn move_entries(
    conn: &ConnectedSftp,
    sources: &[String],
    dest_dir_raw: &str,
) -> Result<BatchOpResult> {
    if sources.is_empty() || sources.len() > 50 {
        return Err(MavltBackupError::Validation("move requires 1..=50 source paths".into()));
    }
    let dest_canonical = resolve_dot_path(&conn.sftp, dest_dir_raw, conn.io_timeout).await?;

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for raw_src in sources {
        let src = match normalize_remote_path(raw_src) {
            Ok(p) => p,
            Err(e) => {
                failed.push(BatchOpError { path: raw_src.clone(), error: e.to_string() });
                continue;
            }
        };
        if let Err(e) = guard_destructive_path(&src) {
            failed.push(BatchOpError { path: src, error: e.to_string() });
            continue;
        }
        if dest_canonical == src || dest_canonical.starts_with(&format!("{src}/")) {
            failed.push(BatchOpError {
                path: src,
                error: "不能将文件夹移动到其自身子目录内".into(),
            });
            continue;
        }
        let name = src.rsplit('/').next().unwrap_or("item").to_string();
        let dst = join_remote_path(&dest_canonical, &name);
        if dst == src {
            succeeded.push(dst);
            continue;
        }
        if timeout(conn.io_timeout, conn.sftp.symlink_metadata(&dst))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some()
        {
            failed.push(BatchOpError {
                path: src,
                error: format!("目标目录已存在同名项 '{name}'，为防止覆盖已跳过"),
            });
            continue;
        }
        match timeout(conn.io_timeout, conn.sftp.rename(&src, &dst)).await {
            Ok(Ok(())) => succeeded.push(dst),
            Ok(Err(e)) => failed.push(BatchOpError {
                path: src,
                error: format!("rename failed: {e}"),
            }),
            Err(_) => failed.push(BatchOpError {
                path: src,
                error: "timed out moving entry".into(),
            }),
        }
    }
    Ok(BatchOpResult { succeeded, failed })
}

/// Creates a `.tar.gz` archive on the remote server from 1..=50 selected entries in `parent_dir`.
pub async fn archive_entries(
    conn: &ConnectedSftp,
    parent_dir_raw: &str,
    names: &[String],
    archive_name_raw: &str,
    cancel: &CancellationToken,
) -> Result<String> {
    if names.is_empty() || names.len() > 50 {
        return Err(MavltBackupError::Validation("archive requires 1..=50 entries".into()));
    }
    let parent_dir = resolve_dot_path(&conn.sftp, parent_dir_raw, conn.io_timeout).await?;
    let mut arch_name = validate_entry_name(archive_name_raw)?;
    if !arch_name.ends_with(".tar.gz") && !arch_name.ends_with(".tgz") {
        arch_name.push_str(".tar.gz");
    }
    let out_path = join_remote_path(&parent_dir, &arch_name);
    if timeout(conn.io_timeout, conn.sftp.symlink_metadata(&out_path))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some()
    {
        return Err(MavltBackupError::Validation(format!(
            "归档文件 '{arch_name}' 已存在，请换一个名称以避免覆盖原文件"
        )));
    }
    let mut clean_names = Vec::with_capacity(names.len());
    for n in names {
        clean_names.push(validate_entry_name(n)?);
    }

    let mut cmd = format!(
        "cd {} && tar -czf {} --",
        shell_single_quote(&parent_dir),
        shell_single_quote(&arch_name)
    );
    for n in &clean_names {
        cmd.push(' ');
        cmd.push_str(&shell_single_quote(n));
    }

    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(120), cancel)
        .await?;
    if res.exit_code != 0 {
        return Err(MavltBackupError::RemoteExec(format!(
            "tar archive failed (exit {}): {}",
            res.exit_code,
            redact_exec_output(res.stderr.trim())
        )));
    }
    Ok(out_path)
}

/// Extracts a remote `.tar.gz` / `.tgz` / `.tar` / `.zip` archive after strict Zip-Slip / Tar-Slip inspection.
pub async fn extract_archive(
    conn: &ConnectedSftp,
    raw_archive_path: &str,
    dest_dir_raw: Option<&str>,
    cancel: &CancellationToken,
) -> Result<(String, usize)> {
    let arch_path = normalize_remote_path(raw_archive_path)?;
    guard_sensitive_read_path(&arch_path)?;
    let lower = arch_path.to_ascii_lowercase();
    let kind = if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        "targz"
    } else if lower.ends_with(".tar") {
        "tar"
    } else if lower.ends_with(".zip") {
        "zip"
    } else {
        return Err(MavltBackupError::Validation(
            "目前仅支持在线解压 .tar.gz / .tgz / .tar / .zip 格式".into(),
        ));
    };

    let dest_dir = match dest_dir_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => normalize_remote_path(d)?,
        None => {
            let parent = parent_remote_path(&arch_path).unwrap_or_else(|| "/".into());
            let fname = arch_path.rsplit('/').next().unwrap_or("extracted");
            let stem = fname
                .strip_suffix(".tar.gz")
                .or_else(|| fname.strip_suffix(".tgz"))
                .or_else(|| fname.strip_suffix(".tar"))
                .or_else(|| fname.strip_suffix(".zip"))
                .unwrap_or("extracted");
            // Never silently overwrite an existing live folder of the same name!
            resolve_non_conflicting_dest(&conn.sftp, &parent, stem, conn.io_timeout).await
        }
    };
    guard_destructive_path(&dest_dir)?;

    // Step 1: Inspect FULL archive listing BEFORE extracting to block Zip-Slip / Tar-Slip escapes!
    let q_arch = shell_single_quote(&arch_path);
    let inspect_cmd = match kind {
        "targz" => format!("tar -tzf {q_arch}"),
        "tar" => format!("tar -tf {q_arch}"),
        "zip" => format!("unzip -Z1 {q_arch}"),
        _ => unreachable!(),
    };
    let list_res = conn
        .exec_remote_with_cap(
            &inspect_cmd,
            None,
            Duration::from_secs(20),
            MAX_ARCHIVE_INSPECT_BYTES,
            cancel,
        )
        .await?;
    if list_res.exit_code != 0 {
        return Err(MavltBackupError::RemoteExec(format!(
            "failed inspecting archive before extract: {}",
            redact_exec_output(list_res.stderr.trim())
        )));
    }
    if list_res.stdout_truncated {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：压缩包文件列表超过 2 MiB 校验上限，无法完成完整 Zip-Slip 检查，请通过 SSH 手动解压".into(),
        ));
    }
    let member_count = validate_archive_members(&list_res.stdout)?;

    // Step 2: Safe extraction into target directory
    let q_dest = shell_single_quote(&dest_dir);
    let extract_cmd = match kind {
        "targz" => format!("mkdir -p -- {q_dest} && tar -xzf {q_arch} -C {q_dest}"),
        "tar" => format!("mkdir -p -- {q_dest} && tar -xf {q_arch} -C {q_dest}"),
        "zip" => format!("mkdir -p -- {q_dest} && unzip -q -o {q_arch} -d {q_dest}"),
        _ => unreachable!(),
    };
    let ex_res = conn
        .exec_remote(&extract_cmd, None, Duration::from_secs(120), cancel)
        .await?;
    if ex_res.exit_code != 0 {
        return Err(MavltBackupError::RemoteExec(format!(
            "extract failed (exit {}): {}",
            ex_res.exit_code,
            redact_exec_output(ex_res.stderr.trim())
        )));
    }
    Ok((dest_dir, member_count))
}

/// Parses a single `grep -rnIFi` output line (`/path/to/file:line_num:content`),
/// tolerating colons inside filenames (e.g. `app-12:30.log:42:matched`).
fn parse_grep_output_line(line: &str) -> Option<(&str, usize, &str)> {
    let bytes = line.as_bytes();
    let mut pos = 0;
    while let Some(rel_idx) = line[pos..].find(':') {
        let idx = pos + rel_idx;
        let rest = &line[idx + 1..];
        if let Some(next_colon) = rest.find(':') {
            let num_part = &rest[..next_colon];
            if !num_part.is_empty() && num_part.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(line_num) = num_part.parse::<usize>() {
                    let path = &line[..idx];
                    let content = &rest[next_colon + 1..];
                    if path.starts_with('/') {
                        return Some((path, line_num, content));
                    }
                }
            }
        }
        if idx + 1 >= bytes.len() {
            break;
        }
        pos = idx + 1;
    }
    None
}

/// Searches text content across files under `base_path` using fixed-string `grep -rnIF`,
/// skipping binaries and sensitive OS directories, bounded to 100 matches, and redacting passwords.
pub async fn grep_remote_files(
    conn: &ConnectedSftp,
    raw_base: &str,
    query: &str,
    cancel: &CancellationToken,
) -> Result<Vec<RemoteGrepMatch>> {
    let canonical = resolve_dot_path(&conn.sftp, raw_base, conn.io_timeout).await?;
    if matches!(canonical.as_str(), "/" | "/proc" | "/sys" | "/dev") {
        return Err(MavltBackupError::Validation(
            "请先进入具体业务目录再执行全文内容检索（不支持直接对根目录 `/` 全盘 grep）".into(),
        ));
    }
    guard_sensitive_read_path(&canonical)?;
    let q_clean = query.trim();
    if q_clean.is_empty() || q_clean.len() > 120 {
        return Err(MavltBackupError::Validation(
            "search query must be 1..=120 chars".into(),
        ));
    }
    if q_clean.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(MavltBackupError::Security(
            "grep query cannot contain NUL or newline characters".into(),
        ));
    }
    let base_q = shell_single_quote(&canonical);
    let q_escaped = shell_single_quote(q_clean);
    let cmd = format!(
        "grep -rnIFi -m 5 --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=target -- {q_escaped} {base_q} 2>/dev/null | head -n 100"
    );
    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(15), cancel)
        .await?;

    let mut matches = Vec::new();
    for line in res.stdout.lines() {
        let Some((path, line_num, content)) = parse_grep_output_line(line) else {
            continue;
        };
        if guard_sensitive_read_path(path).is_err() {
            continue;
        }
        let redacted = redact_exec_output(content.trim());
        let snippet: String = redacted.chars().take(180).collect();
        matches.push(RemoteGrepMatch {
            path: path.to_string(),
            line_num,
            snippet,
        });
    }
    Ok(matches)
}

/// Builds a shell-safe streaming `tar -czf -` command for downloading folders or multi-selected items
/// without creating temporary files on the remote server.
pub fn build_streaming_tar_cmd(parent_dir_raw: &str, names: &[String]) -> Result<(String, String)> {
    if names.is_empty() || names.len() > 50 {
        return Err(MavltBackupError::Validation(
            "archive download requires 1..=50 entries".into(),
        ));
    }
    let parent_dir = normalize_remote_path(parent_dir_raw)?;
    let mut clean_names = Vec::with_capacity(names.len());
    for n in names {
        let valid = validate_entry_name(n)?;
        let joined = join_remote_path(&parent_dir, &valid);
        guard_sensitive_read_path(&joined)?;
        clean_names.push(valid);
    }
    let mut cmd = format!("cd {} && tar -czf - --", shell_single_quote(&parent_dir));
    for n in &clean_names {
        cmd.push(' ');
        cmd.push_str(&shell_single_quote(n));
    }
    let dl_name = if clean_names.len() == 1 {
        format!("{}.tar.gz", clean_names[0])
    } else {
        let dir_label = parent_dir
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("archive");
        format!("{dir_label}-{}-items.tar.gz", clean_names.len())
    };
    Ok((cmd, dl_name))
}

/// Validates and executes a remote `.sh` script in its parent directory via `exec_guard`.
/// Creates a timestamped sibling backup (`<file>.mavlt.bak.<YYYYMMDD-HHMMSS>`) of an existing
/// text file via pure SFTP before overwriting it. Returns `Ok(None)` if the file does not exist yet.
pub async fn backup_remote_text_file(
    sftp: &SftpSession,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<Option<String>> {
    let path = normalize_remote_path(raw_path)?;
    guard_sensitive_read_path(&path)?;
    let meta = match timeout(io_timeout, sftp.metadata(&path)).await {
        Ok(Ok(m)) => m,
        _ => return Ok(None),
    };
    if !meta.is_regular() || meta.len() as usize > MAX_TEXT_EDIT_BYTES {
        return Ok(None);
    }
    let mut src = timeout(io_timeout, sftp.open(&path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out reading '{path}' for backup")))?
        .map_err(|e| MavltBackupError::Sftp(format!("failed opening '{path}' for backup: {e}")))?;
    let mut data = Vec::with_capacity((meta.len() as usize).min(MAX_TEXT_EDIT_BYTES));
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = timeout(io_timeout, src.read(&mut buf))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out reading '{path}' for backup")))?
            .map_err(|e| MavltBackupError::Sftp(format!("failed reading '{path}' for backup: {e}")))?;
        if n == 0 {
            break;
        }
        if data.len() + n > MAX_TEXT_EDIT_BYTES {
            return Ok(None);
        }
        data.extend_from_slice(&buf[..n]);
    }
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let bak_path = format!("{path}.mavlt.bak.{stamp}");
    let mut dst = timeout(
        io_timeout,
        sftp.open_with_flags(
            &bak_path,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        ),
    )
    .await
    .map_err(|_| MavltBackupError::Sftp(format!("timed out creating backup '{bak_path}'")))?
    .map_err(|e| MavltBackupError::Sftp(format!("failed creating backup '{bak_path}': {e}")))?;
    for chunk in data.chunks(SFTP_CHUNK_SIZE) {
        timeout(io_timeout, dst.write_all(chunk))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out writing backup '{bak_path}'")))?
            .map_err(|e| MavltBackupError::Sftp(format!("failed writing backup '{bak_path}': {e}")))?;
    }
    flush_sync_and_close_temp(dst, &bak_path, io_timeout).await?;
    if let Some(perms) = meta.permissions {
        let mut attrs = FileAttributes::empty();
        attrs.permissions = Some(perms & 0o7777);
        let _ = timeout(io_timeout, sftp.set_metadata(&bak_path, attrs)).await;
    }
    Ok(Some(bak_path))
}

/// Lists sibling `.mavlt.bak.*` backup files created for `raw_path`, newest first (up to 15).
pub async fn list_config_backups(
    sftp: &SftpSession,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<Vec<RemoteFileEntry>> {
    let path = normalize_remote_path(raw_path)?;
    guard_sensitive_read_path(&path)?;
    let parent = parent_remote_path(&path).unwrap_or_else(|| "/".into());
    let base_name = path.rsplit('/').next().unwrap_or("");
    if base_name.is_empty() {
        return Ok(Vec::new());
    }
    let prefix = format!("{base_name}.mavlt.bak.");
    let listing = list_directory_scoped(sftp, &parent, &[], io_timeout).await?;
    let mut matches: Vec<RemoteFileEntry> = listing
        .entries
        .into_iter()
        .filter(|e| e.is_file && e.name.starts_with(&prefix))
        .collect();
    matches.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| b.name.cmp(&a.name)));
    matches.truncate(15);
    Ok(matches)
}

pub async fn run_remote_script(
    conn: &ConnectedSftp,
    raw_script_path: &str,
    args: &[String],
    timeout_secs: u64,
    sec: &SecurityConfig,
    cancel: &CancellationToken,
) -> Result<RemoteExecResult> {
    let script_path = normalize_remote_path(raw_script_path)?;
    // Static safety pre-audit of remote script content before execution (blocks rm -rf /, batch deletes, wipes, etc.)
    if let Ok(preview) = read_text_file(&conn.sftp, &script_path, Duration::from_secs(10)).await {
        if !preview.is_binary && !preview.too_large {
            audit_dangerous_script(&preview.content)?;
        }
    }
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

    #[test]
    fn test_sensitive_read_and_zip_slip_guards() {
        assert!(guard_sensitive_read_path("/etc/shadow").is_err());
        assert!(guard_sensitive_read_path("/etc/sudoers").is_err());
        assert!(guard_sensitive_read_path("/etc/sudoers.d/ops").is_err());
        assert!(guard_sensitive_read_path("/etc/nginx/nginx.conf").is_ok());

        assert_eq!(validate_archive_members("app/index.js\napp/sub/db.sql\n").unwrap(), 2);
        assert!(validate_archive_members("../evil.sh\n").is_err());
        assert!(validate_archive_members("ok/../../etc/cron.d/pwn\n").is_err());
        assert!(validate_archive_members("/etc/passwd\n").is_err());
    }

    #[test]
    fn test_build_streaming_tar_cmd() {
        let (cmd, dl_name) =
            build_streaming_tar_cmd("/home/data/backup", &["tenant_a".into()]).unwrap();
        assert!(cmd.contains("cd '/home/data/backup' && tar -czf - -- 'tenant_a'"));
        assert_eq!(dl_name, "tenant_a.tar.gz");

        let (cmd2, dl_name2) = build_streaming_tar_cmd(
            "/home/data/backup",
            &["tenant_a".into(), "tenant_b".into()],
        )
        .unwrap();
        assert!(cmd2.contains("'tenant_a' 'tenant_b'"));
        assert_eq!(dl_name2, "backup-2-items.tar.gz");

        // Rejects path traversal, empty list, and sensitive OS credential files
        assert!(build_streaming_tar_cmd("/home/data/backup", &[]).is_err());
        assert!(build_streaming_tar_cmd("/home/data/backup", &["..".into()]).is_err());
        assert!(build_streaming_tar_cmd("/etc", &["shadow".into()]).is_err());
    }

    #[test]
    fn test_b4_canonical_directory_boundary_full_segments_and_multi_roots() {
        let roots = vec!["/srv/app".to_string(), "/var/log/nginx".to_string()];

        // Allowed roots and nested subdirectories
        assert!(is_canonical_path_within_roots("/srv/app", &roots));
        assert!(is_canonical_path_within_roots("/srv/app/releases/2026", &roots));
        assert!(is_canonical_path_within_roots("/var/log/nginx", &roots));
        assert!(is_canonical_path_within_roots("/var/log/nginx/access", &roots));

        // Rejects sibling prefix collision (/srv/app2 vs /srv/app), parent dirs, root, and home dir
        assert!(!is_canonical_path_within_roots("/srv/app2", &roots));
        assert!(!is_canonical_path_within_roots("/srv/app_backup", &roots));
        assert!(!is_canonical_path_within_roots("/srv", &roots));
        assert!(!is_canonical_path_within_roots("/", &roots));
        assert!(!is_canonical_path_within_roots("/home/ops", &roots));
        assert!(!is_canonical_path_within_roots("/var/log/apache2", &roots));
        assert!(!is_canonical_path_within_roots(".", &roots));

        // Explicit root "/" permits full filesystem when explicitly authorized
        let full_root = vec!["/".to_string()];
        assert!(is_canonical_path_within_roots("/", &full_root));
        assert!(is_canonical_path_within_roots("/srv/app", &full_root));
    }

    #[test]
    fn test_parse_grep_output_line_handles_colons_in_filename() {
        let normal = parse_grep_output_line("/var/log/app.log:42:error: timeout").unwrap();
        assert_eq!(normal, ("/var/log/app.log", 42, "error: timeout"));

        let with_colon = parse_grep_output_line("/var/log/backup-12:30.log:108:matched line").unwrap();
        assert_eq!(with_colon, ("/var/log/backup-12:30.log", 108, "matched line"));

        assert!(parse_grep_output_line("relative/path.log:10:foo").is_none());
        assert!(parse_grep_output_line("/var/log/no_line_num").is_none());
    }
}
