use crate::config::{ChecksumVerifyMode, DestinationConfig, SourceConfig};
use crate::error::{Result, MavltBackupError};
use crate::platform;
use crate::ssh::matcher::RemoteFile;
use chrono::{DateTime, Local, Utc};
use md5::Md5;
use russh_sftp::client::SftpSession;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PartMeta {
    remote_path: String,
    remote_size: u64,
    remote_mtime: i64,
}

#[derive(Debug, Clone)]
pub struct TransferOutcome {
    pub local_path: PathBuf,
    pub sha256: String,
    pub bytes_transferred: u64,
    pub resumed_from_bytes: u64,
    pub duration_ms: u64,
    pub verified_remote_checksum: bool,
}

/// Resolves safe local target path and prevents any directory traversal from remote filenames.
pub fn resolve_local_path(
    dest: &DestinationConfig,
    remote: &RemoteFile,
    now: DateTime<Utc>,
) -> Result<PathBuf> {
    let base = crate::config::expand_tilde(&dest.local_dir);
    let dated_base = if dest.organize_by_date {
        let date_folder = now.with_timezone(&Local).format("%Y-%m-%d").to_string();
        base.join(date_folder)
    } else {
        base
    };

    let rel = Path::new(&remote.relative_path);
    let mut safe_rel = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => safe_rel.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MavltBackupError::Validation(format!(
                    "unsafe remote relative path '{}' blocked (path traversal guard)",
                    remote.relative_path
                )));
            }
        }
    }
    if safe_rel.as_os_str().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "empty safe filename for remote path '{}'",
            remote.remote_path
        )));
    }
    Ok(dated_base.join(safe_rel))
}

fn part_paths(final_path: &Path) -> (PathBuf, PathBuf) {
    let file_name = final_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "backup".to_string());
    let parent = final_path.parent().unwrap_or_else(|| Path::new("."));
    let part = parent.join(format!(".{file_name}.mavltbackup.part"));
    let meta = parent.join(format!(".{file_name}.mavltbackup.part.meta"));
    (part, meta)
}

pub fn local_sha256_sidecar_path(final_path: &Path) -> PathBuf {
    let mut os = final_path.as_os_str().to_os_string();
    os.push(".sha256");
    PathBuf::from(os)
}

/// Ensures remote file is not actively being written by checking min_age and double-stat stability.
pub async fn ensure_remote_file_stable(
    sftp: &SftpSession,
    remote: &RemoteFile,
    source: &SourceConfig,
    io_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<RemoteFile> {
    let now_unix = Utc::now().timestamp();
    if source.min_age_secs > 0 && remote.mtime > 0 {
        let age = now_unix - remote.mtime;
        if age < source.min_age_secs as i64 {
            let wait_secs = (source.min_age_secs as i64 - age).clamp(1, 30) as u64;
            debug!(
                remote = %remote.remote_path,
                age_secs = age,
                wait_secs = wait_secs,
                "remote file is younger than min_age_secs; waiting before stability check"
            );
            tokio::select! {
                _ = cancel.cancelled() => return Err(MavltBackupError::Cancelled),
                _ = sleep(Duration::from_secs(wait_secs)) => {}
            }
        }
    }

    let first = timeout(io_timeout, sftp.metadata(&remote.remote_path))
        .await
        .map_err(|_| {
            MavltBackupError::Sftp(format!(
                "timed out stating '{}' (stability check 1)",
                remote.remote_path
            ))
        })?
        .map_err(|e| {
            MavltBackupError::Sftp(format!(
                "failed stating '{}' (stability check 1): {e}",
                remote.remote_path
            ))
        })?;

    let first_size = first.len();
    let first_mtime = first.mtime.unwrap_or(0) as i64;

    if source.stability_wait_secs > 0 {
        tokio::select! {
            _ = cancel.cancelled() => return Err(MavltBackupError::Cancelled),
            _ = sleep(Duration::from_secs(source.stability_wait_secs)) => {}
        }

        let second = timeout(io_timeout, sftp.metadata(&remote.remote_path))
            .await
            .map_err(|_| {
                MavltBackupError::Sftp(format!(
                    "timed out stating '{}' (stability check 2)",
                    remote.remote_path
                ))
            })?
            .map_err(|e| {
                MavltBackupError::Sftp(format!(
                    "failed stating '{}' (stability check 2): {e}",
                    remote.remote_path
                ))
            })?;

        let second_size = second.len();
        let second_mtime = second.mtime.unwrap_or(0) as i64;

        if first_size != second_size || first_mtime != second_mtime {
            return Err(MavltBackupError::FileUnstable(format!(
                "'{}' changed during stability window (size: {first_size}->{second_size}, mtime: {first_mtime}->{second_mtime})",
                remote.remote_path
            )));
        }
    }

    Ok(RemoteFile {
        remote_path: remote.remote_path.clone(),
        relative_path: remote.relative_path.clone(),
        file_name: remote.file_name.clone(),
        size: first_size,
        mtime: first_mtime,
    })
}

/// Downloads a remote file atomically with optional resume, rate limiting, streaming SHA-256/MD5,
/// mid-transfer mutation guard, optional remote sidecar checksum verification, and fsync+rename.
pub async fn download_file_atomic(
    sftp: &SftpSession,
    remote: &RemoteFile,
    final_path: &Path,
    source: &SourceConfig,
    dest: &DestinationConfig,
    io_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<TransferOutcome> {
    download_file_atomic_with_progress(
        sftp,
        remote,
        final_path,
        source,
        dest,
        io_timeout,
        cancel,
        |_, _, _| {},
    )
    .await
}

/// Same as `download_file_atomic`, reporting throttled `(bytes_done, total_bytes, speed_bps)` progress.
#[allow(clippy::too_many_arguments)]
pub async fn download_file_atomic_with_progress<F>(
    sftp: &SftpSession,
    remote: &RemoteFile,
    final_path: &Path,
    source: &SourceConfig,
    dest: &DestinationConfig,
    io_timeout: Duration,
    cancel: &CancellationToken,
    mut on_progress: F,
) -> Result<TransferOutcome>
where
    F: FnMut(u64, u64, u64),
{
    let started = Instant::now();
    if let Some(parent) = final_path.parent() {
        fs::create_dir_all(parent).await?;
    }

    let (part_path, meta_path) = part_paths(final_path);
    let mut sha256_hasher = Sha256::new();
    let mut md5_hasher = Md5::new();

    // Check whether an existing .part file can be safely resumed
    let mut resume_offset: u64 = 0;
    if dest.resume_partial && part_path.exists() && meta_path.exists() {
        if let Ok(raw_meta) = fs::read_to_string(&meta_path).await {
            if let Ok(pm) = serde_json::from_str::<PartMeta>(&raw_meta) {
                if pm.remote_path == remote.remote_path
                    && pm.remote_size == remote.size
                    && pm.remote_mtime == remote.mtime
                {
                    if let Ok(fmeta) = fs::metadata(&part_path).await {
                        let existing_len = fmeta.len();
                        if existing_len > 0 && existing_len <= remote.size {
                            // Hash existing prefix so final checksum is exact
                            hash_existing_file(
                                &part_path,
                                &mut sha256_hasher,
                                &mut md5_hasher,
                            )
                            .await?;
                            resume_offset = existing_len;
                            info!(
                                remote = %remote.remote_path,
                                resume_offset = resume_offset,
                                total = remote.size,
                                "resuming partial backup download"
                            );
                        }
                    }
                }
            }
        }
    }

    // Write/refresh .part.meta
    let pm = PartMeta {
        remote_path: remote.remote_path.clone(),
        remote_size: remote.size,
        remote_mtime: remote.mtime,
    };
    let pm_json = serde_json::to_vec(&pm)
        .map_err(|e| MavltBackupError::Io(std::io::Error::other(e)))?;
    fs::write(&meta_path, &pm_json).await?;

    let mut local_file = if resume_offset > 0 {
        let mut f = OpenOptions::new().write(true).open(&part_path).await?;
        f.seek(SeekFrom::Start(resume_offset)).await?;
        f
    } else {
        OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&part_path)
            .await?
    };

    let mut remote_file = timeout(io_timeout, sftp.open(&remote.remote_path))
        .await
        .map_err(|_| {
            MavltBackupError::Sftp(format!("timed out opening '{}'", remote.remote_path))
        })?
        .map_err(|e| {
            MavltBackupError::Sftp(format!("failed to open '{}': {e}", remote.remote_path))
        })?;

    if resume_offset > 0 {
        timeout(io_timeout, remote_file.seek(SeekFrom::Start(resume_offset)))
            .await
            .map_err(|_| {
                MavltBackupError::Sftp(format!("timed out seeking '{}'", remote.remote_path))
            })?
            .map_err(|e| {
                MavltBackupError::Sftp(format!("failed to seek '{}': {e}", remote.remote_path))
            })?;
    }

    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut bytes_transferred_now: u64 = 0;
    let mut total_size: u64 = resume_offset;
    let rate_limit_bps: u64 = dest.bandwidth_limit_kbps.saturating_mul(1024);
    let transfer_clock = Instant::now();
    let mut last_progress_emit = Instant::now();
    on_progress(total_size, remote.size, 0);

    loop {
        if cancel.is_cancelled() {
            let _ = local_file.flush().await;
            return Err(MavltBackupError::Cancelled);
        }

        let read_fut = timeout(io_timeout, remote_file.read(&mut buf));
        let n = tokio::select! {
            _ = cancel.cancelled() => {
                let _ = local_file.flush().await;
                return Err(MavltBackupError::Cancelled);
            }
            res = read_fut => {
                res.map_err(|_| {
                    MavltBackupError::Sftp(format!(
                        "timed out reading chunk from '{}'",
                        remote.remote_path
                    ))
                })?
                .map_err(|e| {
                    MavltBackupError::Sftp(format!(
                        "read error on '{}': {e}",
                        remote.remote_path
                    ))
                })?
            }
        };

        if n == 0 {
            break;
        }

        let chunk = &buf[..n];
        local_file.write_all(chunk).await?;
        sha256_hasher.update(chunk);
        md5_hasher.update(chunk);
        bytes_transferred_now += n as u64;
        total_size += n as u64;

        if last_progress_emit.elapsed() >= Duration::from_millis(200) || total_size >= remote.size {
            let elapsed = transfer_clock.elapsed().as_secs_f64().max(0.05);
            let speed_bps = (bytes_transferred_now as f64 / elapsed) as u64;
            on_progress(total_size, remote.size, speed_bps);
            last_progress_emit = Instant::now();
        }

        // Smooth bandwidth pacing
        if rate_limit_bps > 0 {
            let expected_secs = bytes_transferred_now as f64 / rate_limit_bps as f64;
            let elapsed_secs = transfer_clock.elapsed().as_secs_f64();
            if expected_secs > elapsed_secs {
                let delay = Duration::from_secs_f64(expected_secs - elapsed_secs);
                tokio::select! {
                    _ = cancel.cancelled() => {
                        let _ = local_file.flush().await;
                        return Err(MavltBackupError::Cancelled);
                    }
                    _ = sleep(delay) => {}
                }
            }
        }
    }

    local_file.flush().await?;
    local_file.sync_all().await?;
    drop(local_file);
    drop(remote_file);

    // Integrity check 1: Exact byte count
    if total_size != remote.size {
        let _ = fs::remove_file(&part_path).await;
        let _ = fs::remove_file(&meta_path).await;
        return Err(MavltBackupError::Integrity(format!(
            "size mismatch for '{}': expected {} bytes, got {} bytes",
            remote.remote_path, remote.size, total_size
        )));
    }

    // Integrity check 2: Re-stat remote file to verify it did not mutate mid-transfer
    let post_meta = timeout(io_timeout, sftp.metadata(&remote.remote_path))
        .await
        .map_err(|_| {
            MavltBackupError::Sftp(format!(
                "timed out post-transfer stating '{}'",
                remote.remote_path
            ))
        })?
        .map_err(|e| {
            MavltBackupError::Sftp(format!(
                "post-transfer stat failed for '{}': {e}",
                remote.remote_path
            ))
        })?;
    let post_mtime = post_meta.mtime.unwrap_or(0) as i64;
    if post_meta.len() != remote.size || post_mtime != remote.mtime {
        let _ = fs::remove_file(&part_path).await;
        let _ = fs::remove_file(&meta_path).await;
        return Err(MavltBackupError::Integrity(format!(
            "remote file '{}' mutated during transfer (size {}->{}, mtime {}->{})",
            remote.remote_path,
            remote.size,
            post_meta.len(),
            remote.mtime,
            post_mtime
        )));
    }

    let computed_sha256 = hex::encode(sha256_hasher.finalize());
    let computed_md5 = hex::encode(md5_hasher.finalize());

    // Integrity check 3: Optional remote checksum sidecar (.sha256 / .md5)
    let verified_remote = match source.verify_remote_checksum {
        ChecksumVerifyMode::Off => false,
        ChecksumVerifyMode::Auto | ChecksumVerifyMode::Required => {
            match verify_remote_sidecar(
                sftp,
                &remote.remote_path,
                &computed_sha256,
                &computed_md5,
                io_timeout,
            )
            .await
            {
                Ok(Some(alg)) => {
                    info!(
                        remote = %remote.remote_path,
                        algorithm = alg,
                        "verified backup against remote checksum sidecar"
                    );
                    true
                }
                Ok(None) => {
                    if source.verify_remote_checksum == ChecksumVerifyMode::Required {
                        let _ = fs::remove_file(&part_path).await;
                        let _ = fs::remove_file(&meta_path).await;
                        return Err(MavltBackupError::Integrity(format!(
                            "verify_remote_checksum=required, but no .sha256/.md5 sidecar found for '{}'",
                            remote.remote_path
                        )));
                    }
                    false
                }
                Err(e) => {
                    // Remove corrupted .part/.meta so subsequent retries re-download cleanly instead of
                    // resuming from the exact same corrupted bytes.
                    let _ = fs::remove_file(&part_path).await;
                    let _ = fs::remove_file(&meta_path).await;
                    return Err(e);
                }
            }
        }
    };

    // Atomic rename into final destination (same filesystem)
    fs::rename(&part_path, final_path).await?;
    let _ = fs::remove_file(&meta_path).await;

    if dest.preserve_remote_mtime && remote.mtime > 0 {
        if let Err(e) = platform::set_file_mtime(final_path, remote.mtime) {
            warn!(path = %final_path.display(), error = %e, "failed to preserve remote mtime");
        }
    }

    if dest.write_local_sha256 {
        let sidecar = local_sha256_sidecar_path(final_path);
        let name = final_path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| remote.file_name.clone());
        let line = format!("{computed_sha256}  {name}\n");
        let tmp_sidecar = sidecar.with_extension("sha256.tmp");
        fs::write(&tmp_sidecar, line.as_bytes()).await?;
        fs::rename(&tmp_sidecar, &sidecar).await?;
    }

    Ok(TransferOutcome {
        local_path: final_path.to_path_buf(),
        sha256: computed_sha256,
        bytes_transferred: bytes_transferred_now,
        resumed_from_bytes: resume_offset,
        duration_ms: started.elapsed().as_millis() as u64,
        verified_remote_checksum: verified_remote,
    })
}

async fn hash_existing_file(
    path: &Path,
    sha256: &mut Sha256,
    md5: &mut Md5,
) -> Result<()> {
    let mut f = File::open(path).await?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        sha256.update(&buf[..n]);
        md5.update(&buf[..n]);
    }
    Ok(())
}

/// Attempts to locate and verify `<remote>.sha256`, `<remote>.sha256sum`, `<remote>.md5`, or `<remote>.md5sum`.
async fn verify_remote_sidecar(
    sftp: &SftpSession,
    remote_path: &str,
    computed_sha256: &str,
    computed_md5: &str,
    io_timeout: Duration,
) -> Result<Option<&'static str>> {
    let candidates: [(&str, &'static str, &str); 4] = [
        (".sha256", "sha256", computed_sha256),
        (".sha256sum", "sha256", computed_sha256),
        (".md5", "md5", computed_md5),
        (".md5sum", "md5", computed_md5),
    ];

    for (suffix, alg, expected_local) in candidates {
        let sidecar_remote = format!("{remote_path}{suffix}");
        let opened = match timeout(io_timeout, sftp.open(&sidecar_remote)).await {
            Ok(Ok(f)) => f,
            _ => continue,
        };

        let reader = opened;
        let mut raw = Vec::new();
        // Limit sidecar read to 4 KiB
        let mut limited = reader.take(4096);
        if timeout(io_timeout, limited.read_to_end(&mut raw))
            .await
            .is_err()
        {
            continue;
        }
        let text = String::from_utf8_lossy(&raw);
        let expected_len = if alg == "sha256" { 64 } else { 32 };
        if let Some(remote_hash) = parse_checksum_text(&text, expected_len) {
            if remote_hash.eq_ignore_ascii_case(expected_local) {
                return Ok(Some(alg));
            } else {
                return Err(MavltBackupError::Integrity(format!(
                    "remote {alg} checksum mismatch for '{remote_path}': expected {remote_hash}, got {expected_local}"
                )));
            }
        }
    }
    Ok(None)
}

/// Parses GNU (`<hex>  filename`), BSD (`SHA256 (file) = <hex>`), or bare hex checksum files.
pub fn parse_checksum_text(text: &str, expected_hex_len: usize) -> Option<String> {
    let line = text.lines().find(|l| !l.trim().is_empty())?.trim();
    // BSD format: SHA256 (foo) = <hex>
    if let Some((_, rhs)) = line.rsplit_once('=') {
        let token = rhs.trim();
        if token.len() == expected_hex_len && token.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(token.to_ascii_lowercase());
        }
    }
    // GNU or raw hex format: first whitespace-separated token
    let first = line.split_whitespace().next()?;
    if first.len() == expected_hex_len && first.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(first.to_ascii_lowercase());
    }
    None
}

/// Computes SHA-256 of a local file on disk (used for backup verification).
pub fn compute_local_file_sha256(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_checksum_formats() {
        let hex64 = "a".repeat(64);
        assert_eq!(
            parse_checksum_text(&format!("{hex64}  backup.sql.gz\n"), 64).as_deref(),
            Some(hex64.as_str())
        );
        assert_eq!(
            parse_checksum_text(&format!("SHA256 (backup.sql.gz) = {hex64}\n"), 64).as_deref(),
            Some(hex64.as_str())
        );
        assert_eq!(
            parse_checksum_text(&hex64, 64).as_deref(),
            Some(hex64.as_str())
        );
        assert_eq!(parse_checksum_text("not-a-hash", 64), None);
    }

    #[test]
    fn test_path_traversal_blocked() {
        let dest = DestinationConfig {
            local_dir: PathBuf::from("/tmp/backups"),
            organize_by_date: false,
            preserve_remote_mtime: true,
            write_local_sha256: true,
            bandwidth_limit_kbps: 0,
            resume_partial: true,
        };
        let evil = RemoteFile {
            remote_path: "/var/backups/../../etc/passwd".into(),
            relative_path: "../../etc/passwd".into(),
            file_name: "passwd".into(),
            size: 10,
            mtime: 1000,
        };
        assert!(resolve_local_path(&dest, &evil, Utc::now()).is_err());
    }
}
