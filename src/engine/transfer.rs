use crate::config::{ChecksumVerifyMode, DestinationConfig, JobConfig, SourceConfig, SshConfig};
use crate::error::{MavltBackupError, Result};
use crate::platform;
use crate::security::backup_crypto::{BackupRecoveryKey, StreamingBackupEncryptor};
use crate::ssh::matcher::RemoteFile;
use crate::storage::db::{Database, NewTransfer, TransferExtraMeta, TransferRecord};
use chrono::{DateTime, Local, NaiveDate, Utc};
use md5::Md5;
use russh_sftp::client::SftpSession;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufWriter};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const CHUNK_SIZE: usize = 256 * 1024;
const WRITE_BUF_SIZE: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PartMeta {
    #[serde(default)]
    source_identity: Option<String>,
    remote_path: String,
    remote_size: u64,
    remote_mtime: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupMissReason {
    NoLedgerRecord,
    MissingSourceIdentity,
    SourceIdentityMismatch,
    OutsideDestinationRoot,
    LayoutMismatch,
    LocalFileMissing,
    NotRegularFile,
    LocalSizeMismatch,
    PendingLedgerReconcile,
    LocalChecksumMismatch,
    RemoteChecksumUnverified,
    EncryptionPolicyMismatch,
}

impl DedupMissReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoLedgerRecord => "no_ledger_record",
            Self::MissingSourceIdentity => "missing_source_identity",
            Self::SourceIdentityMismatch => "source_identity_mismatch",
            Self::OutsideDestinationRoot => "outside_destination_root",
            Self::LayoutMismatch => "layout_mismatch",
            Self::LocalFileMissing => "local_file_missing",
            Self::NotRegularFile => "not_regular_file",
            Self::LocalSizeMismatch => "local_size_mismatch",
            Self::PendingLedgerReconcile => "pending_ledger_reconcile",
            Self::LocalChecksumMismatch => "local_checksum_mismatch",
            Self::RemoteChecksumUnverified => "remote_checksum_unverified",
            Self::EncryptionPolicyMismatch => "encryption_policy_mismatch",
        }
    }
}

/// Strips optional non-clobbering version suffix `.v<digits>-<hex>` from a backup filename stem
/// (handling optional `.mvbenc` suffix) so dedup recognizes independent versioned copies of the
/// same remote file.
pub fn normalize_versioned_backup_name(name: &str, expect_encrypted: bool) -> Option<String> {
    let base = if expect_encrypted {
        name.strip_suffix(".mvbenc")?
    } else {
        if name.ends_with(".mvbenc") {
            return None;
        }
        name
    };
    if let Some((prefix, ver)) = base.rsplit_once(".v") {
        if let Some((ts_part, rand_part)) = ver.split_once('-') {
            if !prefix.is_empty()
                && !ts_part.is_empty()
                && ts_part.chars().all(|c| c.is_ascii_digit())
                && rand_part.len() == 6
                && rand_part.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Some(prefix.to_string());
            }
        }
    }
    Some(base.to_string())
}

fn components_match_backup_rel(
    actual_comps: &[Component<'_>],
    expected_rel_comps: &[Component<'_>],
    expect_encrypted: bool,
) -> bool {
    if actual_comps.len() != expected_rel_comps.len() || actual_comps.is_empty() {
        return false;
    }
    let last = actual_comps.len() - 1;
    if actual_comps[..last] != expected_rel_comps[..last] {
        return false;
    }
    match (actual_comps[last], expected_rel_comps[last]) {
        (Component::Normal(act), Component::Normal(exp)) => {
            let act_s = act.to_string_lossy();
            let exp_s = exp.to_string_lossy();
            normalize_versioned_backup_name(&act_s, expect_encrypted)
                .map(|norm| norm == exp_s)
                .unwrap_or(false)
        }
        _ => false,
    }
}

#[derive(Debug, Clone)]
pub enum DedupDecision {
    Skip(Box<TransferRecord>),
    Fetch(DedupMissReason),
}

/// Builds a secret-free, normalized identity string for an SSH source (host, port, username,
/// optional jump-host chain, and optional verified target host key fingerprint).
pub fn build_source_identity(ssh: &SshConfig, host_key_fingerprint: Option<&str>) -> String {
    let host = ssh.host.trim().to_ascii_lowercase();
    let user = ssh.username.trim();
    let mut parts = vec![format!("v1|ssh://{user}@{host}:{}", ssh.port)];
    if let Some(ref jh) = ssh.jump_host {
        let jhost = jh.host.trim().to_ascii_lowercase();
        let juser = jh.username.trim();
        parts.push(format!("via={juser}@{jhost}:{}", jh.port));
    }
    if let Some(fp) = host_key_fingerprint
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push(format!("fp={fp}"));
    }
    parts.join("|")
}

/// Validates and converts a remote relative path into safe normalized relative path components.
pub fn safe_relative_path(relative_path: &str) -> Result<PathBuf> {
    let rel = Path::new(relative_path);
    let mut safe_rel = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => safe_rel.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MavltBackupError::Validation(format!(
                    "unsafe remote relative path '{relative_path}' blocked (path traversal guard)"
                )));
            }
        }
    }
    if safe_rel.as_os_str().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "empty safe filename for remote relative path '{relative_path}'"
        )));
    }
    Ok(safe_rel)
}

/// Creates `target_dir` step-by-step under `root` without ever traversing symlinked components
/// and verifies the final canonical path stays strictly inside `canonicalize(root)`.
pub(crate) fn ensure_private_dir_within_root(root: &Path, target_dir: &Path) -> Result<PathBuf> {
    let root_expanded = crate::config::expand_tilde(root);
    platform::create_private_dir_all(&root_expanded)?;
    let canon_root = std::fs::canonicalize(&root_expanded).map_err(|e| {
        MavltBackupError::Security(format!(
            "无法校验本地备份根目录 '{}': {e}",
            root_expanded.display()
        ))
    })?;

    // Derive the relative path from root to target_dir (handles both expanded and pre-canonical forms)
    let rel = target_dir
        .strip_prefix(&root_expanded)
        .or_else(|_| target_dir.strip_prefix(&canon_root))
        .or_else(|_| target_dir.strip_prefix(root))
        .map_err(|_| {
            MavltBackupError::Security(format!(
                "安全策略已拦截：本地目录 '{}' 不在备份根目录 '{}' 内",
                target_dir.display(),
                canon_root.display()
            ))
        })?;

    let mut cur = canon_root.clone();
    for comp in rel.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(MavltBackupError::Security(format!(
                                "安全策略已拦截：本地路径组件 '{}' 为符号链接或非目录，拒绝越界写入",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        std::fs::create_dir(&cur)?;
                        platform::harden_dir_permissions(&cur)?;
                    }
                    Err(e) => return Err(MavltBackupError::Io(e)),
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MavltBackupError::Security(format!(
                    "安全策略已拦截：目标路径 '{}' 包含非法目录穿越组件",
                    target_dir.display()
                )));
            }
        }
    }

    let canon_target = std::fs::canonicalize(&cur)?;
    if !canon_target.starts_with(&canon_root) {
        return Err(MavltBackupError::Security(format!(
            "安全策略已拦截：规范化后的目标目录 '{}' 越出了备份根目录 '{}'",
            canon_target.display(),
            canon_root.display()
        )));
    }
    Ok(canon_target)
}

fn is_valid_date_folder(name: &str) -> bool {
    name.len() == 10
        && name.as_bytes()[4] == b'-'
        && name.as_bytes()[7] == b'-'
        && NaiveDate::parse_from_str(name, "%Y-%m-%d").is_ok()
}

/// Evaluates whether `remote` is already safely satisfied on disk under the job's CURRENT
/// destination root, archive layout (`organize_by_date`), source identity, and checksum policy.
/// Shared by both `JobRunner` and Web `preview_remote`. Database errors are propagated cleanly.
pub fn evaluate_dedup(
    db: &Database,
    job: &JobConfig,
    remote: &RemoteFile,
    source_identity: &str,
) -> Result<DedupDecision> {
    let candidates = db.list_synced_transfer_candidates(
        &job.id,
        &remote.remote_path,
        remote.size,
        remote.mtime,
    )?;
    if candidates.is_empty() {
        return Ok(DedupDecision::Fetch(DedupMissReason::NoLedgerRecord));
    }

    let safe_rel = safe_relative_path(&remote.relative_path)?;
    let expected_rel_comps: Vec<_> = safe_rel.components().collect();
    let expanded_root = crate::config::expand_tilde(&job.destination.local_dir);
    let canon_root = std::fs::canonicalize(&expanded_root).ok();

    let mut best_miss: Option<DedupMissReason> = None;
    let mut record_miss = |r: DedupMissReason| {
        if best_miss.is_none() {
            best_miss = Some(r);
        }
    };

    for rec in candidates {
        // 1. Source identity must be present and match exactly (legacy NULL rows miss safely)
        match rec.source_identity.as_deref() {
            None | Some("") => {
                record_miss(DedupMissReason::MissingSourceIdentity);
                continue;
            }
            Some(src) if src != source_identity => {
                record_miss(DedupMissReason::SourceIdentityMismatch);
                continue;
            }
            Some(_) => {}
        }

        // 1b. Encryption policy must match: legacy plaintext NEVER satisfies an encrypted job!
        if job.destination.encrypt_local != rec.encrypted {
            record_miss(DedupMissReason::EncryptionPolicyMismatch);
            continue;
        }

        // 2. Local file must exist and be a regular file (not symlink or directory)
        let local_p = Path::new(&rec.local_path);
        let sym_meta = match std::fs::symlink_metadata(local_p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                record_miss(DedupMissReason::LocalFileMissing);
                continue;
            }
            Err(_) => {
                record_miss(DedupMissReason::LocalFileMissing);
                continue;
            }
        };
        if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
            record_miss(DedupMissReason::NotRegularFile);
            continue;
        }
        // Compare disk size against recorded on-disk `local_size` (ciphertext size for encrypted
        // backups, plaintext size for legacy unencrypted rows) — NEVER compare ciphertext to remote plaintext!
        let expected_local_size = if rec.local_size > 0 {
            rec.local_size as u64
        } else if rec.encrypted {
            record_miss(DedupMissReason::LocalSizeMismatch);
            continue;
        } else {
            remote.size
        };
        if sym_meta.len() != expected_local_size {
            record_miss(DedupMissReason::LocalSizeMismatch);
            continue;
        }
        // Detect disk-vs-ledger drift from failed ledger commits or modified sidecars:
        // never falsely skip under an older ledger hash after restart.
        if reconcile_meta_path(local_p).exists() {
            record_miss(DedupMissReason::PendingLedgerReconcile);
            continue;
        }
        if let Some(expected_sha) = rec.sha256.as_deref() {
            let sidecar_p = local_sha256_sidecar_path(local_p);
            if let Ok(sidecar_text) = std::fs::read_to_string(&sidecar_p) {
                if let Some(sidecar_sha) = parse_checksum_text(&sidecar_text, 64) {
                    if !sidecar_sha.eq_ignore_ascii_case(expected_sha) {
                        record_miss(DedupMissReason::LocalChecksumMismatch);
                        continue;
                    }
                }
            }
        }

        // 3. Component-level boundary check inside current destination root + layout check
        let Some(ref root_c) = canon_root else {
            record_miss(DedupMissReason::OutsideDestinationRoot);
            continue;
        };
        let Ok(file_c) = std::fs::canonicalize(local_p) else {
            record_miss(DedupMissReason::OutsideDestinationRoot);
            continue;
        };
        let Ok(rel_under_root) = file_c.strip_prefix(root_c) else {
            record_miss(DedupMissReason::OutsideDestinationRoot);
            continue;
        };
        let actual_comps: Vec<_> = rel_under_root.components().collect();
        let layout_ok = if job.destination.organize_by_date {
            if actual_comps.len() == expected_rel_comps.len() + 1 {
                let first_ok = match actual_comps[0] {
                    Component::Normal(os) => os.to_str().map(is_valid_date_folder).unwrap_or(false),
                    _ => false,
                };
                first_ok
                    && components_match_backup_rel(
                        &actual_comps[1..],
                        &expected_rel_comps,
                        job.destination.encrypt_local,
                    )
            } else {
                false
            }
        } else {
            components_match_backup_rel(
                &actual_comps,
                &expected_rel_comps,
                job.destination.encrypt_local,
            )
        };
        if !layout_ok {
            record_miss(DedupMissReason::LayoutMismatch);
            continue;
        }

        // 4. Remote checksum policy enforcement
        if job.source.verify_remote_checksum == ChecksumVerifyMode::Required
            && !rec.verified_remote_checksum
        {
            record_miss(DedupMissReason::RemoteChecksumUnverified);
            continue;
        }

        return Ok(DedupDecision::Skip(Box::new(rec)));
    }

    Ok(DedupDecision::Fetch(
        best_miss.unwrap_or(DedupMissReason::NoLedgerRecord),
    ))
}

#[derive(Debug, Clone)]
pub struct BackupEncryptionRuntime<'a> {
    pub key: &'a BackupRecoveryKey,
    pub key_ref: &'a str,
    pub key_version: String,
}

#[derive(Debug, Clone)]
pub struct TransferOutcome {
    pub local_path: PathBuf,
    pub local_size: u64,
    pub sha256: String,
    pub plaintext_sha256: String,
    pub bytes_transferred: u64,
    pub resumed_from_bytes: u64,
    pub duration_ms: u64,
    pub verified_remote_checksum: bool,
    pub encrypted: bool,
    pub encryption_key_ref: Option<String>,
    pub encryption_key_version: Option<String>,
}

pub fn append_mvbenc_ext(path: &Path) -> PathBuf {
    if path.to_string_lossy().ends_with(".mvbenc") {
        return path.to_path_buf();
    }
    let mut os = path.as_os_str().to_os_string();
    os.push(".mvbenc");
    PathBuf::from(os)
}

/// Allocates a non-clobbering target path when a previous backup with the same filename already
/// exists on disk: writes the new version to an independent sibling file so the existing
/// intact copy is never overwritten before download, verification, and ledger commit succeed.
pub fn allocate_non_clobbering_target_path(
    base_target: &Path,
    remote_mtime: i64,
    encrypted: bool,
) -> PathBuf {
    let desired = if encrypted {
        append_mvbenc_ext(base_target)
    } else {
        base_target.to_path_buf()
    };
    if !desired.exists() {
        return desired;
    }
    let parent = desired.parent().unwrap_or_else(|| Path::new("."));
    let fname = desired
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "backup".to_string());
    let stem_without_enc = if encrypted {
        fname.strip_suffix(".mvbenc").unwrap_or(&fname)
    } else {
        &fname
    };
    let ts = remote_mtime.max(0);
    for _ in 0..16 {
        let short = &uuid::Uuid::new_v4().simple().to_string()[..6];
        let cand_name = if encrypted {
            format!("{stem_without_enc}.v{ts}-{short}.mvbenc")
        } else {
            format!("{stem_without_enc}.v{ts}-{short}")
        };
        let cand = parent.join(cand_name);
        if !cand.exists() {
            return cand;
        }
    }
    desired
}

pub const DEST_VOLUME_MARKER_FILE: &str = ".mavltbackup-dest-id";

fn is_external_mount_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.starts_with("/Volumes/")
        || s.starts_with("/mnt/")
        || s.starts_with("/media/")
        || s.starts_with("/run/media/")
}

fn current_device_id(meta: &std::fs::Metadata) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(meta.dev().to_string())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// Checks external volume mountpoint & stored destination identity:
/// refuses to read/write/prune into an unmounted stub directory, symlink escape, or swapped volume.
pub fn verify_or_init_destination_identity(
    db: &Database,
    job: &JobConfig,
    allow_init: bool,
) -> Result<()> {
    let root = crate::config::expand_tilde(&job.destination.local_dir);
    if let Ok(sym) = std::fs::symlink_metadata(&root) {
        if sym.file_type().is_symlink() {
            // Verify symlink target actually resolves to an existing directory
            let Ok(target_meta) = std::fs::metadata(&root) else {
                return Err(MavltBackupError::Security(format!(
                    "目标目录 '{}' 为失效符号链接，已暂停读写与清理",
                    root.display()
                )));
            };
            if !target_meta.is_dir() {
                return Err(MavltBackupError::Security(format!(
                    "目标目录 '{}' 指向非目录目标，已暂停读写与清理",
                    root.display()
                )));
            }
        }
    }

    let existing_id = db.get_destination_identity(&job.id)?;
    let external = is_external_mount_path(&root) || job.destination.require_mount_identity;

    if !root.exists() {
        if existing_id.is_some() || external {
            return Err(MavltBackupError::Security(format!(
                "目标备份目录或外置存储卷 '{}' 当前不可用/未挂载，已暂停读写与清理（不会在空挂载点重建同名目录）",
                root.display()
            )));
        }
        if allow_init {
            platform::create_private_dir_all(&root)?;
        } else {
            return Ok(());
        }
    }

    let canon_root = std::fs::canonicalize(&root).map_err(|e| {
        MavltBackupError::Security(format!(
            "无法确认目标备份目录 '{}' 归属与挂载状态：{e}",
            root.display()
        ))
    })?;
    let root_meta = std::fs::metadata(&canon_root)?;
    if !root_meta.is_dir() {
        return Err(MavltBackupError::Security(format!(
            "目标备份路径 '{}' 不是目录",
            canon_root.display()
        )));
    }

    // On macOS/Linux real external mounts (`/Volumes/<vol>`, `/mnt/<vol>`, `/media/<user>/<vol>`,
    // `/run/media/<user>/<vol>`), verify the destination sits on a different device than the
    // mount prefix root itself (catches unmounted directories sitting directly on rootfs/tmpfs).
    #[cfg(unix)]
    if is_external_mount_path(&canon_root) {
        let s = canon_root.to_string_lossy();
        let prefix_root = if s.starts_with("/run/media/") {
            Path::new("/run/media")
        } else if s.starts_with("/media/") {
            Path::new("/media")
        } else if s.starts_with("/Volumes/") {
            Path::new("/Volumes")
        } else {
            Path::new("/mnt")
        };
        if let Ok(pm) = std::fs::metadata(prefix_root) {
            use std::os::unix::fs::MetadataExt;
            if pm.dev() == root_meta.dev() {
                return Err(MavltBackupError::Security(format!(
                    "检测到外置卷 '{}' 未实际挂载（与 {} 位于同一设备），已暂停读写与清理",
                    canon_root.display(),
                    prefix_root.display()
                )));
            }
        }
    }

    let canon_str = canon_root.display().to_string();
    let cur_dev = current_device_id(&root_meta);
    let marker_path = canon_root.join(DEST_VOLUME_MARKER_FILE);

    if let Some(rec) = existing_id {
        if rec.canonical_dir == canon_str {
            if !marker_path.is_file() {
                return Err(MavltBackupError::Security(format!(
                    "目标备份卷 '{}' 缺少预期标识文件（可能未挂载或卷被替换），已暂停读写与清理",
                    canon_root.display()
                )));
            }
            let actual_marker = std::fs::read_to_string(&marker_path)
                .unwrap_or_default()
                .trim()
                .to_string();
            if actual_marker != rec.volume_marker {
                return Err(MavltBackupError::Security(format!(
                    "目标备份卷 '{}' 身份标识不匹配（可能被替换为其他磁盘），已暂停读写与清理",
                    canon_root.display()
                )));
            }
            if let (Some(exp_dev), Some(act_dev)) = (rec.device_id.as_deref(), cur_dev.as_deref()) {
                if exp_dev != act_dev {
                    warn!(
                        job_id = %job.id,
                        dir = %canon_root.display(),
                        old_dev = %exp_dev,
                        new_dev = %act_dev,
                        "destination volume st_dev changed while marker matched; refreshing recorded device_id"
                    );
                    let _ = db.upsert_destination_identity(
                        &job.id,
                        &canon_str,
                        &rec.volume_marker,
                        cur_dev.as_deref(),
                    );
                }
            }
            return Ok(());
        }
    }

    if allow_init {
        let marker = if marker_path.is_file() {
            std::fs::read_to_string(&marker_path)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
        } else {
            let m = uuid::Uuid::new_v4().to_string();
            std::io::Write::write_all(
                &mut platform::create_private_file(&marker_path)?,
                format!("{m}\n").as_bytes(),
            )?;
            m
        };
        db.upsert_destination_identity(&job.id, &canon_str, &marker, cur_dev.as_deref())?;
    }

    Ok(())
}

/// Checks available disk space at `dir` (cross-platform via `fs2::available_space`).
/// Returns available bytes or errors if insufficient for `required_bytes`.
pub fn check_available_disk_space(dir: &Path, required_bytes: u64) -> Result<u64> {
    let probe = if dir.exists() {
        dir.to_path_buf()
    } else {
        dir.ancestors()
            .find(|a| a.exists())
            .unwrap_or(dir)
            .to_path_buf()
    };
    let avail = fs2::available_space(&probe).map_err(|e| {
        MavltBackupError::Io(std::io::Error::other(format!(
            "failed checking available disk space for '{}': {e}",
            probe.display()
        )))
    })?;
    if required_bytes > 0 && avail < required_bytes {
        return Err(MavltBackupError::Io(std::io::Error::other(format!(
            "本地目标磁盘可用空间不足（剩余 {} bytes，本次备份预计至少需要 {} bytes），已暂停新增抓取并保护已有保底副本",
            avail, required_bytes
        ))));
    }
    Ok(avail)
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

    let safe_rel = safe_relative_path(&remote.relative_path)?;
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

fn write_sha256_sidecar(path: &Path, digest: &str) -> Result<()> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let line = format!("{digest}  {name}\n");
    platform::write_private_atomic(&local_sha256_sidecar_path(path), line.as_bytes())?;
    Ok(())
}

pub const RECONCILE_META_SUFFIX: &str = ".mavltbackup.reconcile.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingLedgerRecord {
    pub run_id: String,
    pub job_id: String,
    pub source_identity: String,
    pub remote_path: String,
    pub remote_size: u64,
    pub remote_mtime: i64,
    pub local_path: String,
    #[serde(default)]
    pub local_size: u64,
    pub sha256: String,
    #[serde(default)]
    pub plaintext_sha256: Option<String>,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub encryption_key_ref: Option<String>,
    #[serde(default)]
    pub encryption_key_version: Option<String>,
    pub bytes_transferred: u64,
    pub duration_ms: u64,
    pub verified_remote_checksum: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ReconcileReport {
    pub reconciled: usize,
    pub failed: usize,
    pub errors: Vec<String>,
}

pub fn reconcile_meta_path(final_path: &Path) -> PathBuf {
    let file_name = final_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "backup".to_string());
    let parent = final_path.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!(".{file_name}{RECONCILE_META_SUFFIX}"))
}

pub fn write_pending_ledger_record(
    final_path: &Path,
    rec: &PendingLedgerRecord,
) -> Result<PathBuf> {
    let meta_path = reconcile_meta_path(final_path);
    let json = serde_json::to_vec_pretty(rec)
        .map_err(|e| MavltBackupError::Io(std::io::Error::other(e.to_string())))?;
    platform::write_private_atomic(&meta_path, &json)?;
    Ok(meta_path)
}

pub fn remove_pending_ledger_record(final_path: &Path) {
    let meta_path = reconcile_meta_path(final_path);
    let _ = std::fs::remove_file(meta_path);
}

/// Scans `job.destination.local_dir` (never following symlinks) for pending ledger reconciliation
/// markers left when a downloaded file landed on disk but SQLite failed to record it.
/// Re-verifies the on-disk file size and SHA-256 before atomically committing the transfer row.
pub fn reconcile_pending_transfers(db: &Database, job: &JobConfig) -> ReconcileReport {
    let mut report = ReconcileReport::default();
    let root = crate::config::expand_tilde(&job.destination.local_dir);
    let Ok(canon_root) = std::fs::canonicalize(&root) else {
        return report;
    };

    let mut pending_files = Vec::new();
    collect_reconcile_markers(&canon_root, &mut pending_files);

    for marker_path in pending_files {
        let raw = match std::fs::read_to_string(&marker_path) {
            Ok(s) => s,
            Err(e) => {
                report.failed += 1;
                report.errors.push(format!(
                    "failed reading pending ledger marker '{}': {e}",
                    marker_path.display()
                ));
                continue;
            }
        };
        let pending: PendingLedgerRecord = match serde_json::from_str(&raw) {
            Ok(p) => p,
            Err(e) => {
                report.failed += 1;
                report.errors.push(format!(
                    "corrupt pending ledger marker '{}': {e}",
                    marker_path.display()
                ));
                continue;
            }
        };
        if pending.job_id != job.id {
            continue;
        }
        let local_p = Path::new(&pending.local_path);
        let sym_meta = match std::fs::symlink_metadata(local_p) {
            Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() => m,
            _ => {
                report.failed += 1;
                report.errors.push(format!(
                    "reconcile mismatch: landed file '{}' is missing or not a regular file",
                    pending.local_path
                ));
                continue;
            }
        };
        let Ok(canon_file) = std::fs::canonicalize(local_p) else {
            report.failed += 1;
            report.errors.push(format!(
                "reconcile mismatch: cannot canonicalize '{}'",
                pending.local_path
            ));
            continue;
        };
        if canon_file.strip_prefix(&canon_root).is_err() {
            report.failed += 1;
            report.errors.push(format!(
                "reconcile mismatch: '{}' is outside job local_dir",
                pending.local_path
            ));
            continue;
        }
        let expected_disk_len = if pending.local_size > 0 {
            pending.local_size
        } else {
            pending.remote_size
        };
        if sym_meta.len() != expected_disk_len {
            report.failed += 1;
            report.errors.push(format!(
                "reconcile size mismatch for '{}': disk={} expected={}",
                pending.local_path,
                sym_meta.len(),
                expected_disk_len
            ));
            continue;
        }
        let actual_sha = match compute_local_file_sha256(local_p) {
            Ok(h) => h,
            Err(e) => {
                report.failed += 1;
                report.errors.push(format!(
                    "reconcile hash read failed for '{}': {e}",
                    pending.local_path
                ));
                continue;
            }
        };
        if !actual_sha.eq_ignore_ascii_case(&pending.sha256) {
            report.failed += 1;
            report.errors.push(format!(
                "reconcile SHA-256 mismatch for '{}': disk={} expected={}",
                pending.local_path, actual_sha, pending.sha256
            ));
            continue;
        }

        match db.record_transfer_with_meta(
            &NewTransfer {
                run_id: &pending.run_id,
                job_id: &pending.job_id,
                remote_path: &pending.remote_path,
                remote_size: pending.remote_size,
                remote_mtime: pending.remote_mtime,
                local_path: &pending.local_path,
                sha256: Some(&actual_sha),
                status: "downloaded",
                bytes_transferred: pending.bytes_transferred,
                duration_ms: pending.duration_ms,
                verified_remote_checksum: pending.verified_remote_checksum,
                error_message: None,
                source_identity: Some(&pending.source_identity),
            },
            &TransferExtraMeta {
                local_size: expected_disk_len,
                encrypted: pending.encrypted,
                encryption_key_ref: pending.encryption_key_ref.as_deref(),
                encryption_key_version: pending.encryption_key_version.as_deref(),
                plaintext_sha256: pending.plaintext_sha256.as_deref(),
            },
        ) {
            Ok(_) => {
                let _ = std::fs::remove_file(&marker_path);
                report.reconciled += 1;
            }
            Err(e) => {
                report.failed += 1;
                report.errors.push(format!(
                    "reconcile DB commit failed for '{}': {e}",
                    pending.local_path
                ));
            }
        }
    }

    report
}

fn collect_reconcile_markers(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            collect_reconcile_markers(&p, out);
        } else if ft.is_file() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(RECONCILE_META_SUFFIX) {
                out.push(p);
            }
        }
    }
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
#[allow(clippy::too_many_arguments)]
pub async fn download_file_atomic(
    sftp: &SftpSession,
    remote: &RemoteFile,
    final_path: &Path,
    source: &SourceConfig,
    dest: &DestinationConfig,
    source_identity: &str,
    io_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<TransferOutcome> {
    download_file_atomic_with_progress(
        sftp,
        remote,
        final_path,
        source,
        dest,
        source_identity,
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
    source_identity: &str,
    io_timeout: Duration,
    cancel: &CancellationToken,
    on_progress: F,
) -> Result<TransferOutcome>
where
    F: FnMut(u64, u64, u64),
{
    download_file_atomic_with_crypto(
        sftp,
        remote,
        final_path,
        source,
        dest,
        source_identity,
        None,
        io_timeout,
        cancel,
        on_progress,
    )
    .await
}

/// Zero-plaintext-capable atomic downloader:
/// - When `encryption` is `Some(...)`, streams downloaded bytes directly through AES-256-GCM into a
///   protected `0600` ciphertext temp file (NEVER writes plaintext `.part`, plaintext final file, or
///   recoverable plaintext temp copies). Always retries from byte 0 in encrypted mode.
/// - Never clobbers an existing backup copy with the same filename in place: allocates an independent
///   versioned target filename so the previous intact copy remains recoverable until the new version
///   is written, verified, and committed to SQLite.
#[allow(clippy::too_many_arguments)]
pub async fn download_file_atomic_with_crypto<F>(
    sftp: &SftpSession,
    remote: &RemoteFile,
    final_path: &Path,
    source: &SourceConfig,
    dest: &DestinationConfig,
    source_identity: &str,
    encryption: Option<&BackupEncryptionRuntime<'_>>,
    io_timeout: Duration,
    cancel: &CancellationToken,
    mut on_progress: F,
) -> Result<TransferOutcome>
where
    F: FnMut(u64, u64, u64),
{
    let started = Instant::now();
    let encrypted = encryption.is_some();
    let target_final_path =
        allocate_non_clobbering_target_path(final_path, remote.mtime, encrypted);
    if let Some(parent) = target_final_path.parent() {
        ensure_private_dir_within_root(&dest.local_dir, parent)?;
    }

    // Encrypted streaming branch: ZERO plaintext written to disk at any stage!
    if let Some(enc) = encryption {
        if dest.resume_partial {
            info!(
                remote = %remote.remote_path,
                "encrypted backup mode streams directly to ciphertext without plaintext .part resume; retries start from byte 0"
            );
        }
        let fname = target_final_path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "backup.mvbenc".to_string());
        let parent = target_final_path.parent().unwrap_or_else(|| Path::new("."));
        let enc_tmp_path = parent.join(format!(
            ".{fname}.mavltbackup.enc.tmp.{}",
            uuid::Uuid::new_v4().simple()
        ));

        let mut encryptor = StreamingBackupEncryptor::create(enc_tmp_path.clone(), enc.key)?;
        let mut sha256_hasher = Sha256::new();
        let mut md5_hasher =
            (source.verify_remote_checksum != ChecksumVerifyMode::Off).then(Md5::new);

        let mut remote_file = match timeout(io_timeout, sftp.open(&remote.remote_path)).await {
            Ok(Ok(f)) => f,
            Ok(Err(e)) => {
                encryptor.abort();
                return Err(MavltBackupError::Sftp(format!(
                    "failed to open '{}': {e}",
                    remote.remote_path
                )));
            }
            Err(_) => {
                encryptor.abort();
                return Err(MavltBackupError::Sftp(format!(
                    "timed out opening '{}'",
                    remote.remote_path
                )));
            }
        };

        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut bytes_transferred_now: u64 = 0;
        let rate_limit_bps: u64 = dest.bandwidth_limit_kbps.saturating_mul(1024);
        let transfer_clock = Instant::now();
        let mut last_progress_emit = Instant::now();
        on_progress(0, remote.size, 0);

        loop {
            if cancel.is_cancelled() {
                encryptor.abort();
                return Err(MavltBackupError::Cancelled);
            }
            let read_fut = timeout(io_timeout, remote_file.read(&mut buf));
            let n = tokio::select! {
                _ = cancel.cancelled() => {
                    encryptor.abort();
                    return Err(MavltBackupError::Cancelled);
                }
                res = read_fut => {
                    match res {
                        Ok(Ok(n)) => n,
                        Ok(Err(e)) => {
                            encryptor.abort();
                            return Err(MavltBackupError::Sftp(format!(
                                "read error on '{}': {e}",
                                remote.remote_path
                            )));
                        }
                        Err(_) => {
                            encryptor.abort();
                            return Err(MavltBackupError::Sftp(format!(
                                "timed out reading chunk from '{}'",
                                remote.remote_path
                            )));
                        }
                    }
                }
            };
            if n == 0 {
                break;
            }
            if bytes_transferred_now.saturating_add(n as u64) > remote.size {
                encryptor.abort();
                drop(remote_file);
                return Err(MavltBackupError::Integrity(format!(
                    "remote SFTP server exceeded declared size for '{}': declared {} bytes, received >{} bytes (aborted to protect local disk)",
                    remote.remote_path,
                    remote.size,
                    bytes_transferred_now.saturating_add(n as u64)
                )));
            }
            let chunk = &buf[..n];
            sha256_hasher.update(chunk);
            if let Some(ref mut md5) = md5_hasher {
                md5.update(chunk);
            }
            if let Err(e) = encryptor.write_plaintext(chunk) {
                encryptor.abort();
                return Err(e);
            }
            bytes_transferred_now += n as u64;

            if last_progress_emit.elapsed() >= Duration::from_millis(200)
                || bytes_transferred_now >= remote.size
            {
                let elapsed = transfer_clock.elapsed().as_secs_f64().max(0.05);
                let speed_bps = (bytes_transferred_now as f64 / elapsed) as u64;
                on_progress(bytes_transferred_now, remote.size, speed_bps);
                last_progress_emit = Instant::now();
            }

            if rate_limit_bps > 0 {
                let expected_secs = bytes_transferred_now as f64 / rate_limit_bps as f64;
                let elapsed_secs = transfer_clock.elapsed().as_secs_f64();
                if expected_secs > elapsed_secs {
                    let delay = Duration::from_secs_f64(expected_secs - elapsed_secs);
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            encryptor.abort();
                            return Err(MavltBackupError::Cancelled);
                        }
                        _ = sleep(delay) => {}
                    }
                }
            }
        }
        drop(remote_file);

        if bytes_transferred_now != remote.size {
            encryptor.abort();
            return Err(MavltBackupError::Integrity(format!(
                "size mismatch for '{}': expected {} bytes, got {} bytes",
                remote.remote_path, remote.size, bytes_transferred_now
            )));
        }

        let post_meta = match timeout(io_timeout, sftp.metadata(&remote.remote_path)).await {
            Ok(Ok(m)) => m,
            Ok(Err(e)) => {
                encryptor.abort();
                return Err(MavltBackupError::Sftp(format!(
                    "post-transfer stat failed for '{}': {e}",
                    remote.remote_path
                )));
            }
            Err(_) => {
                encryptor.abort();
                return Err(MavltBackupError::Sftp(format!(
                    "timed out post-transfer stating '{}'",
                    remote.remote_path
                )));
            }
        };
        let post_mtime = post_meta.mtime.unwrap_or(0) as i64;
        if post_meta.len() != remote.size || post_mtime != remote.mtime {
            encryptor.abort();
            return Err(MavltBackupError::Integrity(format!(
                "remote file '{}' mutated during transfer (size {}->{}, mtime {}->{})",
                remote.remote_path,
                remote.size,
                post_meta.len(),
                remote.mtime,
                post_mtime
            )));
        }

        let computed_plain_sha256 = hex::encode(sha256_hasher.finalize());
        let computed_plain_md5 = md5_hasher
            .map(|h| hex::encode(h.finalize()))
            .unwrap_or_default();

        let verified_remote = match source.verify_remote_checksum {
            ChecksumVerifyMode::Off => false,
            ChecksumVerifyMode::Auto | ChecksumVerifyMode::Required => match verify_remote_sidecar(
                sftp,
                &remote.remote_path,
                &computed_plain_sha256,
                &computed_plain_md5,
                io_timeout,
            )
            .await
            {
                Ok(Some(alg)) => {
                    info!(
                        remote = %remote.remote_path,
                        algorithm = alg,
                        "verified encrypted backup plaintext against remote checksum sidecar"
                    );
                    true
                }
                Ok(None) => {
                    if source.verify_remote_checksum == ChecksumVerifyMode::Required {
                        encryptor.abort();
                        return Err(MavltBackupError::Integrity(format!(
                                "verify_remote_checksum=required, but no .sha256/.md5 sidecar found for '{}'",
                                remote.remote_path
                            )));
                    }
                    false
                }
                Err(e) => {
                    encryptor.abort();
                    return Err(e);
                }
            },
        };

        let enc_res = encryptor.finish()?;
        fs::rename(&enc_res.tmp_path, &target_final_path).await?;
        if dest.preserve_remote_mtime && remote.mtime > 0 {
            if let Err(e) = platform::set_file_mtime(&target_final_path, remote.mtime) {
                warn!(path = %target_final_path.display(), error = %e, "failed to preserve remote mtime");
            }
        }
        if dest.write_local_sha256 {
            write_sha256_sidecar(&target_final_path, &enc_res.ciphertext_sha256)?;
        }

        return Ok(TransferOutcome {
            local_path: target_final_path,
            local_size: enc_res.ciphertext_bytes,
            sha256: enc_res.ciphertext_sha256,
            plaintext_sha256: computed_plain_sha256,
            bytes_transferred: bytes_transferred_now,
            resumed_from_bytes: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            verified_remote_checksum: verified_remote,
            encrypted: true,
            encryption_key_ref: Some(enc.key_ref.to_string()),
            encryption_key_version: Some(enc.key_version.clone()),
        });
    }

    // Plaintext branch (resumable .part with source_identity isolation + non-clobbering target)
    let (part_path, meta_path) = part_paths(final_path);
    let mut sha256_hasher = Sha256::new();
    let mut md5_hasher = (source.verify_remote_checksum != ChecksumVerifyMode::Off).then(Md5::new);

    // Verify and resume through the same handle. Never follow a symlink or chmod a hard link.
    let mut resume_offset = 0;
    let mut resumable = None;
    if dest.resume_partial && part_path.exists() && meta_path.exists() {
        let meta = open_backup_fragment(&meta_path, false).await?;
        let mut raw = Vec::new();
        meta.take(64 * 1024).read_to_end(&mut raw).await?;
        if let Ok(pm) = serde_json::from_slice::<PartMeta>(&raw) {
            if pm.source_identity.as_deref() == Some(source_identity)
                && pm.remote_path == remote.remote_path
                && pm.remote_size == remote.size
                && pm.remote_mtime == remote.mtime
            {
                let mut f = open_backup_fragment(&part_path, true).await?;
                let len = f.metadata().await?.len();
                if len > 0 && len <= remote.size {
                    hash_existing_file(&mut f, &mut sha256_hasher, md5_hasher.as_mut()).await?;
                    resume_offset = len;
                    resumable = Some(f);
                    info!(remote = %remote.remote_path, resume_offset, "resuming partial backup");
                }
            }
        }
    }

    let local_file = if let Some(file) = resumable {
        file
    } else {
        // Remove stale metadata first, so a crash cannot pair old bytes with new metadata.
        let _ = fs::remove_file(&meta_path).await;
        let _ = fs::remove_file(&part_path).await;
        File::from_std(platform::create_private_file(&part_path)?)
    };
    let mut local_writer = BufWriter::with_capacity(WRITE_BUF_SIZE, local_file);

    // Write/refresh .part.meta with canonical source_identity
    let pm = PartMeta {
        source_identity: Some(source_identity.to_string()),
        remote_path: remote.remote_path.clone(),
        remote_size: remote.size,
        remote_mtime: remote.mtime,
    };
    let pm_json =
        serde_json::to_vec(&pm).map_err(|e| MavltBackupError::Io(std::io::Error::other(e)))?;
    platform::write_private_atomic(&meta_path, &pm_json)?;

    let mut remote_file = timeout(io_timeout, sftp.open(&remote.remote_path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out opening '{}'", remote.remote_path)))?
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
            let _ = local_writer.flush().await;
            return Err(MavltBackupError::Cancelled);
        }

        let read_fut = timeout(io_timeout, remote_file.read(&mut buf));
        let n = tokio::select! {
            _ = cancel.cancelled() => {
                let _ = local_writer.flush().await;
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
        if total_size.saturating_add(n as u64) > remote.size {
            drop(local_writer);
            drop(remote_file);
            let _ = fs::remove_file(&part_path).await;
            let _ = fs::remove_file(&meta_path).await;
            return Err(MavltBackupError::Integrity(format!(
                "remote SFTP server exceeded declared size for '{}': declared {} bytes, received >{} bytes (aborted to protect local disk)",
                remote.remote_path,
                remote.size,
                total_size.saturating_add(n as u64)
            )));
        }

        let chunk = &buf[..n];
        local_writer.write_all(chunk).await?;
        sha256_hasher.update(chunk);
        if let Some(ref mut md5) = md5_hasher {
            md5.update(chunk);
        }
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
                        let _ = local_writer.flush().await;
                        return Err(MavltBackupError::Cancelled);
                    }
                    _ = sleep(delay) => {}
                }
            }
        }
    }

    local_writer.flush().await?;
    let local_file = local_writer.into_inner();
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
    let computed_md5 = md5_hasher
        .map(|h| hex::encode(h.finalize()))
        .unwrap_or_default();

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

    // Atomic rename into final destination (non-clobbering versioned target when original exists)
    fs::rename(&part_path, &target_final_path).await?;
    let _ = fs::remove_file(&meta_path).await;

    if dest.preserve_remote_mtime && remote.mtime > 0 {
        if let Err(e) = platform::set_file_mtime(&target_final_path, remote.mtime) {
            warn!(path = %target_final_path.display(), error = %e, "failed to preserve remote mtime");
        }
    }

    if dest.write_local_sha256 {
        write_sha256_sidecar(&target_final_path, &computed_sha256)?;
    }

    Ok(TransferOutcome {
        local_path: target_final_path,
        local_size: total_size,
        sha256: computed_sha256.clone(),
        plaintext_sha256: computed_sha256,
        bytes_transferred: bytes_transferred_now,
        resumed_from_bytes: resume_offset,
        duration_ms: started.elapsed().as_millis() as u64,
        verified_remote_checksum: verified_remote,
        encrypted: false,
        encryption_key_ref: None,
        encryption_key_version: None,
    })
}

async fn open_backup_fragment(path: &Path, writable: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(writable);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(not(unix))]
    if fs::symlink_metadata(path).await?.file_type().is_symlink() {
        return Err(MavltBackupError::Security("拒绝通过符号链接续传".into()));
    }
    let file = options.open(path).await?;
    let metadata = file.metadata().await?;
    if !metadata.is_file() {
        return Err(MavltBackupError::Security("续传分片必须是普通文件".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.nlink() != 1 {
            return Err(MavltBackupError::Security("拒绝通过硬链接续传".into()));
        }
        if writable {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .await?;
        }
    }
    Ok(file)
}

async fn hash_existing_file(
    f: &mut File,
    sha256: &mut Sha256,
    mut md5: Option<&mut Md5>,
) -> Result<()> {
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        sha256.update(&buf[..n]);
        if let Some(ref mut h) = md5 {
            h.update(&buf[..n]);
        }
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
        let text = decode_checksum_bytes(&raw);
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

/// Decodes checksum sidecar bytes supporting UTF-8 (with or without BOM) and Windows PowerShell UTF-16LE/BE BOM.
pub fn decode_checksum_bytes(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_be_bytes(pair))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let stripped = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    String::from_utf8_lossy(stripped).into_owned()
}

/// Parses GNU (`<hex>  filename`), BSD (`SHA256 (file) = <hex>`), PowerShell `Get-FileHash`
/// (`SHA256   <HEX>   D:\path`), or bare hex checksum files (ignoring leading UTF-8 BOM).
pub fn parse_checksum_text(text: &str, expected_hex_len: usize) -> Option<String> {
    let is_hex_digest =
        |tok: &str| tok.len() == expected_hex_len && tok.chars().all(|c| c.is_ascii_hexdigit());
    let cleaned = text.trim_start_matches('\u{feff}');
    for raw_line in cleaned.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        // BSD format: SHA256 (foo) = <hex>
        if let Some((_, rhs)) = line.rsplit_once('=') {
            let token = rhs.trim();
            if is_hex_digest(token) {
                return Some(token.to_ascii_lowercase());
            }
        }
        // PowerShell `Get-FileHash | Format-List` line: `Hash      : <HEX>`
        if let Some((lhs, rhs)) = line.split_once(':') {
            if lhs.trim().eq_ignore_ascii_case("hash") {
                let token = rhs.trim();
                if is_hex_digest(token) {
                    return Some(token.to_ascii_lowercase());
                }
            }
        }
        let mut toks = line.split_whitespace();
        let Some(first) = toks.next() else {
            continue;
        };
        // GNU or bare hex format: first token is the digest
        if is_hex_digest(first) {
            return Some(first.to_ascii_lowercase());
        }
        // PowerShell `Get-FileHash` table line: `SHA256   <HEX>   C:\path\file`
        if first.eq_ignore_ascii_case("sha256") || first.eq_ignore_ascii_case("md5") {
            if let Some(second) = toks.next() {
                if is_hex_digest(second) {
                    return Some(second.to_ascii_lowercase());
                }
            }
        }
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

    #[tokio::test]
    #[cfg(unix)]
    async fn private_fragments_refuse_links_and_preserve_existing_parent_permissions() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let before = mode(root.path());
        let nested = root.path().join("new/backup");
        platform::create_private_dir_all(&nested).unwrap();
        assert_eq!(mode(root.path()), before);
        assert_eq!(mode(&nested), 0o700);
        assert_eq!(mode(nested.parent().unwrap()), 0o700);

        let (part, meta) = part_paths(&nested.join("data.sql"));
        platform::create_private_file(&part).unwrap();
        platform::write_private_atomic(&meta, b"{}").unwrap();
        assert_eq!(mode(&part), 0o600);
        assert_eq!(mode(&meta), 0o600);

        let link = nested.join("link");
        symlink(&part, &link).unwrap();
        assert!(platform::create_private_file(&link).is_err());
        assert!(open_backup_fragment(&link, true).await.is_err());
        std::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o644)).unwrap();
        let hard_link = nested.join("hard-link");
        std::fs::hard_link(&part, &hard_link).unwrap();
        assert!(open_backup_fragment(&hard_link, true).await.is_err());
        assert_eq!(mode(&part), 0o644);
        std::fs::remove_file(&hard_link).unwrap();
        open_backup_fragment(&part, true).await.unwrap();
        assert_eq!(mode(&part), 0o600);
    }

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
            encrypt_local: false,
            encryption_key_ref: None,
            require_mount_identity: false,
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
