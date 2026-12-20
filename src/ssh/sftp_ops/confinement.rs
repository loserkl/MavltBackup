//! Canonical remote directory resolution and symlink-safe allowed_paths confinement
//! across both POSIX (Linux/Unix) and Windows (Win32-OpenSSH) targets.

use super::*;
use crate::common::remote_path::{
    is_absolute_remote_path_for_os, is_canonical_path_within_roots_for_os,
    normalize_remote_path_for_os, parent_remote_path_for_os, RemoteOs,
};

/// Shared REALPATH + STAT checks for file manager, backup browser and bounded draft
/// previews. The high-level client buffers an entire directory, so drafts use raw SFTP.
pub(crate) enum DirectoryReader<'a> {
    Session(&'a SftpSession, RemoteOs),
    Draft(&'a russh_sftp::client::RawSftpSession, RemoteOs),
}

impl<'a> DirectoryReader<'a> {
    pub fn session(s: &'a SftpSession, os: RemoteOs) -> Self {
        Self::Session(s, os)
    }

    pub fn draft(s: &'a russh_sftp::client::RawSftpSession, os: RemoteOs) -> Self {
        Self::Draft(s, os)
    }

    fn os(&self) -> RemoteOs {
        match self {
            Self::Session(_, os) | Self::Draft(_, os) => *os,
        }
    }

    pub async fn canonical(&self, path: &str) -> Result<String> {
        let os = self.os();
        // On Windows, "/" is the virtual drive-list root; do not send "/" to Win32-OpenSSH REALPATH
        // (which would map it to the default drive's root instead of listing all drives).
        if os.is_windows() && path == "/" {
            return Ok("/".into());
        }
        let result = match self {
            Self::Session(s, _) => s.canonicalize(path).await.ok(),
            Self::Draft(s, _) => s
                .realpath(path)
                .await
                .ok()
                .and_then(|r| r.files.into_iter().next().map(|f| f.filename)),
        };
        let raw = result.ok_or_else(|| {
            MavltBackupError::Security("无法解析远端目录，请检查路径与访问权限".into())
        })?;
        let norm = normalize_remote_path_for_os(os, &raw)?;
        if !is_absolute_remote_path_for_os(os, &norm)
            || raw.trim() != raw
            || norm.len() > 4096
            || norm.split('/').any(|seg| seg == ".")
        {
            return Err(MavltBackupError::Security(
                "目录解析结果不是有效的规范绝对路径".into(),
            ));
        }
        Ok(norm)
    }

    async fn is_dir(&self, path: &str) -> Result<bool> {
        if self.os().is_windows() && path == "/" {
            return Ok(true);
        }
        let meta = match self {
            Self::Session(s, _) => s.metadata(path).await,
            Self::Draft(s, _) => s.stat(path).await.map(|f| f.attrs),
        }
        .map_err(|_| MavltBackupError::Security("无法核实远端目录属性，已拒绝访问".into()))?;
        Ok(meta.file_type().is_dir())
    }

    pub async fn roots(&self, configured: &[String]) -> Result<Vec<String>> {
        let os = self.os();
        let mut roots = Vec::with_capacity(configured.len());
        for raw in configured {
            let norm = normalize_remote_path_for_os(os, raw)?;
            if !is_absolute_remote_path_for_os(os, &norm) {
                return Err(MavltBackupError::Validation(
                    "限定目录必须为绝对路径".into(),
                ));
            }
            let real = self.canonical(&norm).await?;
            if !self.is_dir(&real).await? {
                return Err(MavltBackupError::Security("限定目录不是有效目录".into()));
            }
            let already = if os.is_windows() {
                roots.iter().any(|r: &String| r.eq_ignore_ascii_case(&real))
            } else {
                roots.contains(&real)
            };
            if !already {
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
        let os = self.os();
        let norm_input = normalize_remote_path_for_os(os, raw)?;
        let mut canonical = self.canonical(&norm_input).await?;
        let within =
            |path: &str| roots.is_empty() || is_canonical_path_within_roots_for_os(os, path, roots);
        if !within(&canonical) {
            return Err(MavltBackupError::Security(
                "路径越界：真实路径不在允许目录范围内".into(),
            ));
        }
        if !self.is_dir(&canonical).await? {
            if !roots.is_empty() || !allow_file_parent_when_unrestricted {
                return Err(MavltBackupError::Security(
                    "目标不是目录，已拒绝访问".into(),
                ));
            }
            canonical = parent_remote_path_for_os(os, &canonical)
                .ok_or_else(|| MavltBackupError::Validation("目录无效".into()))?;
        }
        let parent = parent_remote_path_for_os(os, &canonical).filter(|p| within(p));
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
    resolve_and_verify_directory_for_os(
        sftp,
        RemoteOs::Linux,
        raw_path,
        allowed_paths,
        allow_file_parent_when_unrestricted,
        io_timeout,
    )
    .await
}

pub async fn resolve_and_verify_directory_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    raw_path: &str,
    allowed_paths: &[String],
    allow_file_parent_when_unrestricted: bool,
    io_timeout: Duration,
) -> Result<(String, Option<String>)> {
    timeout(io_timeout, async {
        let reader = DirectoryReader::session(sftp, os);
        let roots = reader.roots(allowed_paths).await?;
        reader
            .verify(raw_path, &roots, allow_file_parent_when_unrestricted)
            .await
    })
    .await
    .map_err(|_| MavltBackupError::Sftp("远端目录校验超时".into()))?
}

/// Resolves `"."` safely without ever silently falling back to filesystem root `"/"`.
pub(super) async fn resolve_dot_path(
    sftp: &SftpSession,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<String> {
    resolve_dot_path_for_os(sftp, RemoteOs::Linux, raw_path, io_timeout).await
}

pub(super) async fn resolve_dot_path_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<String> {
    let norm = normalize_remote_path_for_os(os, raw_path)?;
    if norm == "." {
        let resolved = timeout(io_timeout, sftp.canonicalize("."))
            .await
            .map_err(|_| {
                MavltBackupError::Sftp("timed out resolving remote home directory".into())
            })?
            .map_err(|e| {
                MavltBackupError::Sftp(format!("无法解析远端当前目录，已中止操作：{e}"))
            })?;
        let clean = normalize_remote_path_for_os(os, &resolved)?;
        if !is_absolute_remote_path_for_os(os, &clean) {
            return Err(MavltBackupError::Security(
                "远端当前目录解析结果不是有效的绝对路径".into(),
            ));
        }
        Ok(clean)
    } else {
        Ok(norm)
    }
}

/// Enforces canonical remote `allowed_paths` boundaries against symlink escapes (Linux default).
pub async fn verify_remote_path_within_allowed_roots(
    sftp: &SftpSession,
    raw_path: &str,
    allowed_paths: &[String],
    for_link_removal: bool,
    io_timeout: Duration,
) -> Result<()> {
    verify_remote_path_within_allowed_roots_for_os(
        sftp,
        RemoteOs::Linux,
        raw_path,
        allowed_paths,
        for_link_removal,
        io_timeout,
    )
    .await
}

/// OS-aware canonical remote `allowed_paths` confinement (case-insensitive on Windows).
pub async fn verify_remote_path_within_allowed_roots_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    raw_path: &str,
    allowed_paths: &[String],
    for_link_removal: bool,
    io_timeout: Duration,
) -> Result<()> {
    if allowed_paths.is_empty() {
        return Ok(());
    }
    timeout(io_timeout, async {
        let reader = DirectoryReader::session(sftp, os);
        let roots = reader.roots(allowed_paths).await?;
        let norm = normalize_remote_path_for_os(os, raw_path)?;
        if !is_absolute_remote_path_for_os(os, &norm) {
            return Err(MavltBackupError::Security(
                "目录范围受限：已启用限定目录时必须使用允许范围内的绝对路径".into(),
            ));
        }

        if !is_canonical_path_within_roots_for_os(os, &norm, &roots) {
            return Err(MavltBackupError::Security(format!(
                "路径越界：'{norm}' 不在允许目录范围内"
            )));
        }

        if for_link_removal {
            if let Ok(lmeta) = sftp.symlink_metadata(&norm).await {
                if lmeta.file_type().is_symlink() {
                    let parent = parent_remote_path_for_os(os, &norm).ok_or_else(|| {
                        MavltBackupError::Security("无法核实符号链接父目录".into())
                    })?;
                    let canon_parent = reader.canonical(&parent).await?;
                    if !is_canonical_path_within_roots_for_os(os, &canon_parent, &roots) {
                        return Err(MavltBackupError::Security(
                            "路径越界：符号链接父目录真实路径不在允许目录范围内".into(),
                        ));
                    }
                    return Ok(());
                }
            }
        }

        if let Ok(canon) = reader.canonical(&norm).await {
            if !is_canonical_path_within_roots_for_os(os, &canon, &roots) {
                return Err(MavltBackupError::Security(
                    "路径越界：真实路径（含符号链接目标）不在允许目录范围内".into(),
                ));
            }
            return Ok(());
        }

        let mut cursor = parent_remote_path_for_os(os, &norm);
        while let Some(anc) = cursor {
            if os.is_windows() && anc == "/" {
                break;
            }
            if let Ok(canon_anc) = reader.canonical(&anc).await {
                if !is_canonical_path_within_roots_for_os(os, &canon_anc, &roots) {
                    return Err(MavltBackupError::Security(
                        "路径越界：目标上级目录真实路径不在允许目录范围内".into(),
                    ));
                }
                return Ok(());
            }
            cursor = parent_remote_path_for_os(os, &anc);
        }

        Err(MavltBackupError::Security(
            "无法核实目标路径是否在允许目录范围内，已拒绝操作".into(),
        ))
    })
    .await
    .map_err(|_| MavltBackupError::Sftp("远端路径边界校验超时".into()))?
}
