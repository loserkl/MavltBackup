//! Canonical remote directory resolution and symlink-safe allowed_paths confinement.

use super::*;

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
            Self::Draft(s) => s
                .realpath(path)
                .await
                .ok()
                .and_then(|r| r.files.into_iter().next().map(|f| f.filename)),
        };
        let raw = result.ok_or_else(|| {
            MavltBackupError::Security("无法解析远端目录，请检查路径与访问权限".into())
        })?;
        let norm = normalize_remote_path(&raw)?;
        if !norm.starts_with('/')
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
        let meta = match self {
            Self::Session(s) => s.metadata(path).await,
            Self::Draft(s) => s.stat(path).await.map(|f| f.attrs),
        }
        .map_err(|_| MavltBackupError::Security("无法核实远端目录属性，已拒绝访问".into()))?;
        Ok(meta.file_type().is_dir())
    }

    pub async fn roots(&self, configured: &[String]) -> Result<Vec<String>> {
        let mut roots = Vec::with_capacity(configured.len());
        for raw in configured {
            let norm = normalize_remote_path(raw)?;
            if !norm.starts_with('/') {
                return Err(MavltBackupError::Validation(
                    "限定目录必须为绝对路径".into(),
                ));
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
    let norm = normalize_remote_path(raw_path)?;
    if norm == "." {
        let resolved = timeout(io_timeout, sftp.canonicalize("."))
            .await
            .map_err(|_| {
                MavltBackupError::Sftp("timed out resolving remote home directory".into())
            })?
            .map_err(|e| {
                MavltBackupError::Sftp(format!("无法解析远端当前目录，已中止操作：{e}"))
            })?;
        let clean = normalize_remote_path(&resolved)?;
        if !clean.starts_with('/') {
            return Err(MavltBackupError::Security(
                "远端当前目录解析结果不是有效的绝对路径".into(),
            ));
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
