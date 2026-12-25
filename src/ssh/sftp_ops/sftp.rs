//! Pure SFTP protocol operations (listing, reading, atomic writes, streaming uploads, backups).

use super::*;
use crate::common::remote_path::{
    guard_destructive_path_for_os, guard_sensitive_read_path_for_os, join_remote_path_for_os,
    normalize_remote_path_for_os, parent_remote_path_for_os, remote_path_basename_for_os,
    validate_entry_name_for_os, RemoteOs,
};

fn is_script_for_os(os: RemoteOs, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    match os {
        RemoteOs::Linux => lower.ends_with(".sh"),
        RemoteOs::Windows => {
            lower.ends_with(".ps1") || lower.ends_with(".bat") || lower.ends_with(".cmd")
        }
    }
}

/// Probes accessible Windows drive roots (`C:/`..`Z:/`) over pure read-only SFTP in parallel (~1 RTT).
pub async fn probe_windows_drive_entries_sftp(
    sftp: &SftpSession,
    io_timeout: Duration,
) -> Vec<RemoteFileEntry> {
    let probe_timeout = io_timeout.min(Duration::from_secs(5));
    let futs = ('C'..='Z').map(|letter| async move {
        let drive_path = format!("/{letter}:/");
        let ok = timeout(probe_timeout, sftp.metadata(&drive_path))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some_and(|m| m.file_type().is_dir());
        if ok {
            Some(RemoteFileEntry {
                name: format!("{letter}:\\"),
                path: drive_path,
                is_dir: true,
                is_file: false,
                is_symlink: false,
                is_script: false,
                is_text_like: false,
                size: 0,
                mtime: 0,
                permissions: None,
                mode_octal: "—".into(),
                mode_rwx: "---------".into(),
                uid: None,
                gid: None,
            })
        } else {
            None
        }
    });
    futures::future::join_all(futs)
        .await
        .into_iter()
        .flatten()
        .collect()
}

pub async fn list_directory(
    sftp: &SftpSession,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<RemoteDirListing> {
    list_directory_scoped_for_os(sftp, RemoteOs::Linux, raw_path, &[], io_timeout).await
}

pub async fn list_directory_scoped(
    sftp: &SftpSession,
    raw_path: &str,
    allowed_paths: &[String],
    io_timeout: Duration,
) -> Result<RemoteDirListing> {
    list_directory_scoped_for_os(sftp, RemoteOs::Linux, raw_path, allowed_paths, io_timeout).await
}

pub async fn list_directory_scoped_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    raw_path: &str,
    allowed_paths: &[String],
    io_timeout: Duration,
) -> Result<RemoteDirListing> {
    let (canonical, parent) =
        resolve_and_verify_directory_for_os(sftp, os, raw_path, allowed_paths, true, io_timeout)
            .await?;

    if os.is_windows() && canonical == "/" {
        let entries = probe_windows_drive_entries_sftp(sftp, io_timeout).await;
        return Ok(RemoteDirListing {
            parent: None,
            path: "/".into(),
            entries,
        });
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
        let full = join_remote_path_for_os(os, &canonical, &name);
        let is_script = is_file && is_script_for_os(os, &name);
        let is_text_like = is_file && is_text_like_filename(&name);
        let perms = if os.is_windows() {
            None
        } else {
            meta.permissions
        };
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
            uid: if os.is_windows() { None } else { meta.uid },
            gid: if os.is_windows() { None } else { meta.gid },
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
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
    read_text_file_for_os(sftp, RemoteOs::Linux, raw_path, io_timeout).await
}

pub async fn read_text_file_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<RemoteTextFile> {
    let path = normalize_remote_path_for_os(os, raw_path)?;
    if path == "." || path == "/" {
        return Err(MavltBackupError::Validation(
            "cannot read directory as file".into(),
        ));
    }
    guard_sensitive_read_path_for_os(os, &path)?;
    let meta = timeout(io_timeout, sftp.metadata(&path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out stating '{path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("cannot stat '{path}': {e}")))?;

    if meta.file_type().is_dir() {
        return Err(MavltBackupError::Validation(format!(
            "'{path}' is a directory"
        )));
    }

    let file_name = remote_path_basename_for_os(os, &path);
    let size = meta.len();
    let mtime = meta.mtime.unwrap_or(0) as i64;
    let permissions = if os.is_windows() {
        None
    } else {
        meta.permissions
    };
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
        expected_size: u64,
        expected_sha256: String,
        desired_mode: Option<u32>,
        cause: String,
    },
}

fn is_clean_sftp_rejection(err: &SftpClientError) -> bool {
    matches!(err, SftpClientError::Status(_))
}

fn build_unique_temp_path(os: RemoteOs, parent_dir: &str, file_name: &str) -> String {
    let tmp_name = format!(".{file_name}.mavltbackup.tmp.{}", Uuid::new_v4().simple());
    join_remote_path_for_os(os, parent_dir, &tmp_name)
}

pub(super) async fn flush_sync_and_close_temp(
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
    expected_size: u64,
    desired_mode: Option<u32>,
    io_timeout: Duration,
) -> Result<Option<String>> {
    let tmp_meta = timeout(io_timeout, sftp.metadata(tmp_path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out stating temp file '{tmp_path}'")))?
        .map_err(|e| {
            MavltBackupError::Sftp(format!("failed stating temp file '{tmp_path}': {e}"))
        })?;
    if tmp_meta.len() != expected_size {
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
        // Verify permissions took effect when server reports Unix mode bits (compare 0o0777 so
        // mount-enforced SGID/SUID stripping on CIFS/NFS/FUSE does not falsely fail writes).
        if let Ok(Ok(check_meta)) = timeout(io_timeout, sftp.metadata(tmp_path)).await {
            if let Some(actual_p) = check_meta.permissions {
                if (actual_p & 0o0777) != (clean_mode & 0o0777) {
                    return Err(MavltBackupError::Sftp(format!(
                        "remote permissions mismatch on '{tmp_path}': expected {:04o}, got {:04o}",
                        clean_mode,
                        actual_p & 0o7777
                    )));
                } else if (actual_p & 0o7000) != (clean_mode & 0o7000) {
                    tracing::warn!(
                        path = %tmp_path,
                        expected = %format!("{:04o}", clean_mode),
                        actual = %format!("{:04o}", actual_p & 0o7777),
                        "remote filesystem altered special permission bits; proceeding with matching rwx mode"
                    );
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
    expected_size: u64,
    expected_sha256: &str,
    cancel: &CancellationToken,
) -> Result<bool> {
    reconcile_uncertain_remote_write_for_os(
        conn,
        RemoteOs::Linux,
        target_path,
        tmp_path,
        expected_size,
        expected_sha256,
        cancel,
    )
    .await
}

pub async fn reconcile_uncertain_remote_write_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    target_path: &str,
    tmp_path: &str,
    expected_size: u64,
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

    if meta.len() != expected_size {
        return Err(MavltBackupError::Sftp(format!(
            "提交中断后核对远端失败：'{target_path}' 当前大小 {} 与预期 {expected_size} 不符，未盲目重放写操作",
            meta.len()
        )));
    }

    let remote_sha = if expected_size <= MAX_TEXT_EDIT_BYTES as u64 {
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
                .map_err(|e| {
                    MavltBackupError::Sftp(format!("failed hashing '{target_path}': {e}"))
                })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Some(hex::encode(hasher.finalize()))
    } else if os.is_windows() {
        if let Ok(native) = crate::common::windows_path::to_windows_native_path(target_path) {
            let ps = format!(
                "(Get-FileHash -LiteralPath {} -Algorithm SHA256).Hash",
                crate::common::windows_path::powershell_single_quote(&native)
            );
            conn.exec_powershell(&ps, Duration::from_secs(20), cancel)
                .await
                .ok()
                .map(|r| r.stdout.trim().to_ascii_lowercase())
                .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
        } else {
            None
        }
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
    write_text_file_guarded(sftp, raw_path, content, make_executable, io_timeout, || {
        Ok(())
    })
    .await
}

pub(crate) async fn write_text_file_guarded(
    sftp: &SftpSession,
    raw_path: &str,
    content: &str,
    make_executable: bool,
    io_timeout: Duration,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<AtomicWriteOutcome<RemoteWriteResult>> {
    write_text_file_guarded_for_os(
        sftp,
        RemoteOs::Linux,
        raw_path,
        content,
        make_executable,
        io_timeout,
        before_commit,
    )
    .await
}

pub(crate) async fn write_text_file_guarded_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    raw_path: &str,
    content: &str,
    make_executable: bool,
    io_timeout: Duration,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<AtomicWriteOutcome<RemoteWriteResult>> {
    let path = normalize_remote_path_for_os(os, raw_path)?;
    if path == "." || path == "/" {
        return Err(MavltBackupError::Validation("invalid file path".into()));
    }
    if content.len() > MAX_TEXT_EDIT_BYTES {
        return Err(MavltBackupError::Validation(format!(
            "file content exceeds max editable size ({} KiB)",
            MAX_TEXT_EDIT_BYTES / 1024
        )));
    }
    let parent = parent_remote_path_for_os(os, &path).unwrap_or_else(|| "/".into());
    let file_name = remote_path_basename_for_os(os, &path);
    if file_name.is_empty() || file_name == "/" {
        return Err(MavltBackupError::Validation("invalid file path".into()));
    }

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

    // Windows NTFS does not support POSIX octal permissions; skip mode enforcement on Windows.
    let desired_mode: Option<u32> = if os.is_windows() {
        None
    } else if make_executable {
        Some(
            existing_perms
                .map(|p| (p & 0o7777) | 0o111)
                .unwrap_or(0o755),
        )
    } else if !target_existed && path.ends_with(".sh") {
        Some(0o755)
    } else {
        existing_perms.map(|p| p & 0o7777)
    };

    let tmp_path = build_unique_temp_path(os, &parent, &file_name);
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

    let applied_octal = match verify_temp_size_and_perms(
        sftp,
        &tmp_path,
        bytes.len() as u64,
        desired_mode,
        io_timeout,
    )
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
            expected_size: bytes.len() as u64,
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
    create_directory_for_os(sftp, RemoteOs::Linux, parent_path, name, io_timeout).await
}

pub async fn create_directory_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    parent_path: &str,
    name: &str,
    io_timeout: Duration,
) -> Result<String> {
    let base = resolve_dot_path_for_os(sftp, os, parent_path, io_timeout).await?;
    if os.is_windows() && base == "/" {
        return Err(MavltBackupError::Validation(
            "不能在 Windows 虚拟磁盘根目录 `/` 下创建文件夹，请先进入具体盘符（如 C:\\ 或 D:\\）"
                .into(),
        ));
    }
    let valid_name = validate_entry_name_for_os(os, name)?;
    let full = join_remote_path_for_os(os, &base, &valid_name);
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
    rename_entry_for_os(sftp, RemoteOs::Linux, old_raw, new_raw, io_timeout).await
}

pub async fn rename_entry_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    old_raw: &str,
    new_raw: &str,
    io_timeout: Duration,
) -> Result<String> {
    let old_path = normalize_remote_path_for_os(os, old_raw)?;
    let new_path = normalize_remote_path_for_os(os, new_raw)?;
    guard_destructive_path_for_os(os, &old_path)?;
    guard_destructive_path_for_os(os, &new_path)?;
    if old_path == new_path {
        return Ok(new_path);
    }
    // Never silently clobber an existing file or folder when renaming!
    // On case-insensitive Windows NTFS, allow case-only renames of the same file.
    let is_case_only_win_rename = os.is_windows() && old_path.eq_ignore_ascii_case(&new_path);
    if !is_case_only_win_rename
        && timeout(io_timeout, sftp.symlink_metadata(&new_path))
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
    delete_entry_for_os(sftp, RemoteOs::Linux, raw_path, recursive, io_timeout).await
}

pub async fn delete_entry_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    raw_path: &str,
    recursive: bool,
    io_timeout: Duration,
) -> Result<DeleteResult> {
    let path = normalize_remote_path_for_os(os, raw_path)?;
    guard_destructive_path_for_os(os, &path)?;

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
            let child = join_remote_path_for_os(os, &dir, &name);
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
    ensure_remote_dir_chain_for_os(sftp, RemoteOs::Linux, base_dir, rel_subdirs, io_timeout).await
}

pub async fn ensure_remote_dir_chain_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    base_dir: &str,
    rel_subdirs: &[String],
    io_timeout: Duration,
) -> Result<String> {
    let mut cur = resolve_dot_path_for_os(sftp, os, base_dir, io_timeout).await?;
    if os.is_windows() && cur == "/" {
        return Err(MavltBackupError::Validation(
            "不能直接上传到 Windows 虚拟磁盘根目录 `/`，请先进入具体盘符目录".into(),
        ));
    }
    for seg in rel_subdirs {
        let valid = validate_entry_name_for_os(os, seg)?;
        let next = join_remote_path_for_os(os, &cur, &valid);
        match timeout(io_timeout, sftp.symlink_metadata(&next)).await {
            Ok(Ok(m)) => {
                if m.file_type().is_symlink() {
                    return Err(MavltBackupError::Security(format!(
                        "安全策略已拦截：上传路径包含符号链接目录 `{next}`"
                    )));
                }
                if !m.file_type().is_dir() {
                    return Err(MavltBackupError::Validation(format!(
                        "上传中间路径 `{next}` 不是目录"
                    )));
                }
            }
            Ok(Err(SftpClientError::Status(_))) => {
                let create_res =
                    timeout(io_timeout, sftp.create_dir(&next))
                        .await
                        .map_err(|_| {
                            MavltBackupError::Sftp(format!("timed out creating dir '{next}'"))
                        })?;
                if let Err(e) = create_res {
                    // Concurrent uploads into a newly created folder can race on create_dir (EEXIST).
                    // Re-check symlink_metadata: accept if another task just created the directory.
                    match timeout(io_timeout, sftp.symlink_metadata(&next)).await {
                        Ok(Ok(m)) if !m.file_type().is_symlink() && m.file_type().is_dir() => {}
                        Ok(Ok(m)) if m.file_type().is_symlink() => {
                            return Err(MavltBackupError::Security(format!(
                                "安全策略已拦截：上传路径包含符号链接目录 `{next}`"
                            )));
                        }
                        _ => {
                            return Err(MavltBackupError::Sftp(format!(
                                "failed creating dir '{next}': {e}"
                            )));
                        }
                    }
                }
            }
            Ok(Err(e)) => {
                return Err(MavltBackupError::Sftp(format!(
                    "failed inspecting upload dir '{next}': {e}"
                )));
            }
            Err(_) => {
                return Err(MavltBackupError::Sftp(format!(
                    "timed out inspecting upload dir '{next}'"
                )));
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
    upload_file_stream_guarded(sftp, dest_dir, rel_path, &[], stream, io_timeout, || Ok(())).await
}

/// Run the caller's final authorization check after all writes and before replacing the target.
pub(crate) async fn upload_file_stream_guarded<S, E>(
    sftp: &SftpSession,
    dest_dir: &str,
    rel_path: &str,
    allowed_paths: &[String],
    stream: S,
    io_timeout: Duration,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<AtomicWriteOutcome<UploadResult>>
where
    S: futures::Stream<Item = std::result::Result<axum::body::Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    upload_file_stream_guarded_with_limit(
        sftp,
        dest_dir,
        rel_path,
        allowed_paths,
        stream,
        io_timeout,
        Some(MAX_UPLOAD_BYTES as u64),
        before_commit,
    )
    .await
}

/// Streaming SFTP upload with configurable maximum size (`None` = unlimited) and atomic rename commit.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_file_stream_guarded_with_limit<S, E>(
    sftp: &SftpSession,
    dest_dir: &str,
    rel_path: &str,
    allowed_paths: &[String],
    stream: S,
    io_timeout: Duration,
    max_bytes: Option<u64>,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<AtomicWriteOutcome<UploadResult>>
where
    S: futures::Stream<Item = std::result::Result<axum::body::Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    let cancel = tokio_util::sync::CancellationToken::new();
    upload_file_stream_guarded_with_progress(
        sftp,
        dest_dir,
        rel_path,
        allowed_paths,
        stream,
        io_timeout,
        max_bytes,
        &cancel,
        |_| {},
        before_commit,
    )
    .await
}

/// Streaming SFTP upload with configurable maximum size (`None` = unlimited), live byte progress
/// callback, cooperative cancellation, and atomic rename commit.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_file_stream_guarded_with_progress<S, E, P>(
    sftp: &SftpSession,
    dest_dir: &str,
    rel_path: &str,
    allowed_paths: &[String],
    stream: S,
    io_timeout: Duration,
    max_bytes: Option<u64>,
    cancel: &tokio_util::sync::CancellationToken,
    on_progress: P,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<AtomicWriteOutcome<UploadResult>>
where
    S: futures::Stream<Item = std::result::Result<axum::body::Bytes, E>> + Unpin,
    E: std::fmt::Display,
    P: FnMut(u64),
{
    upload_file_stream_guarded_with_progress_for_os(
        sftp,
        RemoteOs::Linux,
        dest_dir,
        rel_path,
        allowed_paths,
        stream,
        io_timeout,
        max_bytes,
        cancel,
        on_progress,
        before_commit,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_file_stream_guarded_with_progress_for_os<S, E, P>(
    sftp: &SftpSession,
    os: RemoteOs,
    dest_dir: &str,
    rel_path: &str,
    allowed_paths: &[String],
    mut stream: S,
    io_timeout: Duration,
    max_bytes: Option<u64>,
    cancel: &tokio_util::sync::CancellationToken,
    mut on_progress: P,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<AtomicWriteOutcome<UploadResult>>
where
    S: futures::Stream<Item = std::result::Result<axum::body::Bytes, E>> + Unpin,
    E: std::fmt::Display,
    P: FnMut(u64),
{
    let raw_rel = rel_path.trim().replace('\\', "/");
    let segs: Vec<String> = raw_rel
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    if segs.is_empty() {
        return Err(MavltBackupError::Validation(
            "filename cannot be empty".into(),
        ));
    }
    if segs.len() > 16 {
        return Err(MavltBackupError::Security(
            "upload folder nesting depth exceeds limit (16)".into(),
        ));
    }
    let last_seg = segs
        .last()
        .ok_or_else(|| MavltBackupError::Validation("filename cannot be empty".into()))?;
    let file_name = validate_entry_name_for_os(os, last_seg)?;
    let subdirs = &segs[..segs.len() - 1];
    let target_dir =
        ensure_remote_dir_chain_for_os(sftp, os, dest_dir, subdirs, io_timeout).await?;
    verify_remote_path_within_allowed_roots_for_os(
        sftp,
        os,
        &target_dir,
        allowed_paths,
        false,
        io_timeout,
    )
    .await?;
    let full = join_remote_path_for_os(os, &target_dir, &file_name);

    // Inspect target with symlink_metadata first to refuse overwriting symlinks or directories
    let existing_meta = match timeout(io_timeout, sftp.symlink_metadata(&full)).await {
        Ok(Ok(m)) => {
            if m.file_type().is_symlink() {
                return Err(MavltBackupError::Security(format!(
                    "安全策略已拦截：禁止通过上传覆盖符号链接目标 `{full}`"
                )));
            }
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
    let desired_mode: Option<u32> = if os.is_windows() {
        None
    } else if file_name.ends_with(".sh") {
        Some(
            existing_perms
                .map(|p| (p & 0o7777) | 0o111)
                .unwrap_or(0o755),
        )
    } else {
        existing_perms.map(|p| p & 0o7777)
    };

    let tmp_path = build_unique_temp_path(os, &target_dir, &file_name);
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
    let mut total: u64 = 0;
    let mut written: u64 = 0;

    use futures::StreamExt;
    while let Some(chunk_res) = stream.next().await {
        if cancel.is_cancelled() {
            drop(file);
            let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
            return Err(MavltBackupError::Cancelled);
        }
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
        total = total.saturating_add(chunk.len() as u64);
        if let Some(limit) = max_bytes {
            if total > limit {
                drop(file);
                let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
                return Err(MavltBackupError::Validation(format!(
                    "upload exceeds maximum size of {} MiB",
                    limit / (1024 * 1024)
                )));
            }
        }
        hasher.update(&chunk);
        for slice in chunk.chunks(SFTP_CHUNK_SIZE) {
            if cancel.is_cancelled() {
                drop(file);
                let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
                return Err(MavltBackupError::Cancelled);
            }
            let write_fut = async {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => Err(MavltBackupError::Cancelled),
                    res = timeout(io_timeout, file.write_all(slice)) => {
                        res.map_err(|_| MavltBackupError::Sftp(format!("timed out uploading '{tmp_path}'")))
                            .and_then(|r| {
                                r.map_err(|e| {
                                    MavltBackupError::Sftp(format!("failed uploading '{tmp_path}': {e}"))
                                })
                            })
                    }
                }
            };
            if let Err(e) = write_fut.await {
                drop(file);
                let _ = timeout(io_timeout, sftp.remove_file(&tmp_path)).await;
                return Err(e);
            }
            written = written.saturating_add(slice.len() as u64);
            on_progress(written);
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

/// Validates and executes a remote `.sh` script in its parent directory via `exec_guard`.
/// Creates a timestamped sibling backup (`<file>.mavlt.bak.<YYYYMMDD-HHMMSS>`) of an existing
/// text file via pure SFTP before overwriting it. Returns `Ok(None)` if the file does not exist yet.
pub async fn backup_remote_text_file(
    sftp: &SftpSession,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<Option<String>> {
    backup_remote_text_file_for_os(sftp, RemoteOs::Linux, raw_path, io_timeout).await
}

pub async fn backup_remote_text_file_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<Option<String>> {
    let path = normalize_remote_path_for_os(os, raw_path)?;
    guard_sensitive_read_path_for_os(os, &path)?;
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
            .map_err(|e| {
                MavltBackupError::Sftp(format!("failed reading '{path}' for backup: {e}"))
            })?;
        if n == 0 {
            break;
        }
        if data.len() + n > MAX_TEXT_EDIT_BYTES {
            return Ok(None);
        }
        data.extend_from_slice(&buf[..n]);
    }
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let nonce = &uuid::Uuid::new_v4().simple().to_string()[..6];
    let bak_path = format!("{path}.mavlt.bak.{stamp}.{nonce}");
    // Use EXCLUDE so a pre-planted symlink in a shared writable directory cannot be followed/overwritten.
    let mut dst = timeout(
        io_timeout,
        sftp.open_with_flags(
            &bak_path,
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
        ),
    )
    .await
    .map_err(|_| MavltBackupError::Sftp(format!("timed out creating backup '{bak_path}'")))?
    .map_err(|e| MavltBackupError::Sftp(format!("failed creating backup '{bak_path}': {e}")))?;
    for chunk in data.chunks(SFTP_CHUNK_SIZE) {
        if let Err(e) = timeout(io_timeout, dst.write_all(chunk))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out writing backup '{bak_path}'")))
            .and_then(|r| {
                r.map_err(|e| {
                    MavltBackupError::Sftp(format!("failed writing backup '{bak_path}': {e}"))
                })
            })
        {
            let _ = timeout(io_timeout, sftp.remove_file(&bak_path)).await;
            return Err(e);
        }
    }
    if let Err(e) = flush_sync_and_close_temp(dst, &bak_path, io_timeout).await {
        let _ = timeout(io_timeout, sftp.remove_file(&bak_path)).await;
        return Err(e);
    }
    if !os.is_windows() {
        if let Some(perms) = meta.permissions {
            let mut attrs = FileAttributes::empty();
            attrs.permissions = Some(perms & 0o7777);
            let _ = timeout(io_timeout, sftp.set_metadata(&bak_path, attrs)).await;
        }
    }
    Ok(Some(bak_path))
}

/// Lists sibling `.mavlt.bak.*` backup files created for `raw_path`, newest first (up to 15).
pub async fn list_config_backups(
    sftp: &SftpSession,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<Vec<RemoteFileEntry>> {
    list_config_backups_for_os(sftp, RemoteOs::Linux, raw_path, io_timeout).await
}

pub async fn list_config_backups_for_os(
    sftp: &SftpSession,
    os: RemoteOs,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<Vec<RemoteFileEntry>> {
    let path = normalize_remote_path_for_os(os, raw_path)?;
    guard_sensitive_read_path_for_os(os, &path)?;
    let parent = parent_remote_path_for_os(os, &path).unwrap_or_else(|| "/".into());
    let base_name = remote_path_basename_for_os(os, &path);
    if base_name.is_empty() || base_name == "/" {
        return Ok(Vec::new());
    }
    let prefix = format!("{base_name}.mavlt.bak.");
    let listing = list_directory_scoped_for_os(sftp, os, &parent, &[], io_timeout).await?;
    let mut matches: Vec<RemoteFileEntry> = listing
        .entries
        .into_iter()
        .filter(|e| {
            e.is_file
                && if os.is_windows() {
                    e.name
                        .to_ascii_lowercase()
                        .starts_with(&prefix.to_ascii_lowercase())
                } else {
                    e.name.starts_with(&prefix)
                }
        })
        .collect();
    matches.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| b.name.cmp(&a.name)));
    matches.truncate(15);
    Ok(matches)
}
