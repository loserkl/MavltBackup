//! Cross-platform OS adapters: private file/dir permissions, cross-process `fs2` locks, native service management, session-lock monitoring, and desktop UI helpers.

use crate::common::crypto::sha256_hex;
use crate::common::sync::MutexExt;
use crate::error::{MavltBackupError, Result};
use fs2::FileExt;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub mod desktop_ui;
pub mod session_lock;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "windows")]
pub mod windows;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ServiceStatus {
    pub platform: &'static str,
    pub installed: bool,
    pub running: bool,
    pub unit_path: String,
    pub detail: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AutostartStatus {
    pub supported: bool,
    pub enabled: bool,
    pub platform: &'static str,
    pub mechanism: &'static str,
    pub unit_path: String,
    pub detail: String,
}

pub fn platform_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "macos (launchd)"
    }
    #[cfg(target_os = "linux")]
    {
        "linux (systemd)"
    }
    #[cfg(target_os = "windows")]
    {
        "windows (native service)"
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        std::env::consts::OS
    }
}

pub fn default_config_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        dirs::home_dir()
            .map(|h| h.join("Library/Application Support/mavltbackup/config.toml"))
            .unwrap_or_else(|| PathBuf::from("./config.toml"))
    }
    #[cfg(target_os = "windows")]
    {
        dirs::config_dir()
            .map(|d| d.join("mavltbackup").join("config.toml"))
            .unwrap_or_else(|| PathBuf::from("./config.toml"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        dirs::config_dir()
            .map(|d| d.join("mavltbackup").join("config.toml"))
            .unwrap_or_else(|| PathBuf::from("./config.toml"))
    }
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        dirs::home_dir()
            .map(|h| h.join("Library/Application Support/mavltbackup"))
            .unwrap_or_else(|| PathBuf::from("./.mavltbackup"))
    }
    #[cfg(target_os = "windows")]
    {
        dirs::data_local_dir()
            .or_else(dirs::config_dir)
            .map(|d| d.join("mavltbackup"))
            .unwrap_or_else(|| PathBuf::from("./.mavltbackup"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        dirs::data_local_dir()
            .map(|d| d.join("mavltbackup"))
            .unwrap_or_else(|| PathBuf::from("./.mavltbackup"))
    }
}

/// Restrict only directories we create, leaving existing parents and mount points alone.
pub fn create_private_dir_all(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(path)
}

/// Create exclusively, so even the first write is private and cannot follow a stale symlink.
pub fn create_private_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.write(true).create_new(true).open(path)
}

pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4().simple()));
    let mut out = create_private_file(&tmp)?;
    let result = out.write_all(bytes).and_then(|_| out.sync_all());
    drop(out);
    result
        .and_then(|_| fs::rename(&tmp, path))
        .inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })
}

pub fn harden_file_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_symlink() {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    #[cfg(windows)]
    {
        harden_windows_owner_acl(path, false);
    }
    Ok(())
}

pub fn harden_dir_permissions(path: &Path) -> Result<()> {
    create_private_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_symlink() {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            }
        }
    }
    #[cfg(windows)]
    {
        harden_windows_owner_acl(path, true);
    }
    Ok(())
}

#[cfg(windows)]
fn harden_windows_owner_acl(path: &Path, is_dir: bool) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    // Restrict NTFS DACL to the current user + Administrators + SYSTEM, removing inherited Users/Everyone access.
    let username = match std::env::var("USERNAME") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => return,
    };
    let grant_user = if is_dir {
        format!("{username}:(OI)(CI)F")
    } else {
        format!("{username}:F")
    };
    let grant_system = if is_dir {
        "SYSTEM:(OI)(CI)F"
    } else {
        "SYSTEM:F"
    };
    let grant_admins = if is_dir {
        "Administrators:(OI)(CI)F"
    } else {
        "Administrators:F"
    };
    let _ = std::process::Command::new("icacls")
        .arg(path)
        .args([
            "/inheritance:r",
            "/grant:r",
            &grant_user,
            "/grant:r",
            grant_system,
            "/grant:r",
            grant_admins,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// Checks if a sensitive file (like an SSH private key) has overly permissive Unix permissions.
pub fn check_private_key_permissions(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Some(format!(
                    "private key '{}' has loose permissions {:04o} (recommend chmod 0600)",
                    path.display(),
                    mode
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    None
}

/// Sets file modification time (best-effort across platforms).
pub fn set_file_mtime(path: &Path, unix_secs: i64) -> Result<()> {
    let f = OpenOptions::new().write(true).open(path)?;
    let st = if unix_secs >= 0 {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(unix_secs as u64)
    } else {
        std::time::UNIX_EPOCH
    };
    let times = fs::FileTimes::new().set_modified(st);
    f.set_times(times)?;
    Ok(())
}

/// Advisory single-instance lock to prevent two daemons fighting over the same data_dir.
pub struct InstanceLock {
    _file: File,
    path: PathBuf,
}

impl InstanceLock {
    pub fn acquire(data_dir: &Path) -> Result<Self> {
        harden_dir_permissions(data_dir)?;
        let path = data_dir.join("mavltbackup.lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;
        file.try_lock_exclusive().map_err(|_| {
            MavltBackupError::Platform(format!(
                "another mavltbackup daemon instance is already running (lock held on '{}')",
                path.display()
            ))
        })?;
        // Write current PID for diagnostics
        let pid = std::process::id().to_string();
        let _ = fs::write(&path, pid.as_bytes());
        Ok(Self { _file: file, path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self._file);
    }
}

fn in_process_locks() -> &'static Mutex<HashSet<PathBuf>> {
    static LOCKS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn sha256_prefix(input: &str) -> String {
    let full = sha256_hex(input.as_bytes());
    full[..24].to_string()
}

/// Expands a leading `~` or `~/` / `~\` against the current user's home directory.
pub fn expand_tilde(path: &Path) -> PathBuf {
    if let Some(s) = path.to_str() {
        if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
            if let Some(home) = dirs::home_dir() {
                return home.join(rest);
            }
        } else if s == "~" {
            if let Some(home) = dirs::home_dir() {
                return home;
            }
        }
    }
    path.to_path_buf()
}

/// Convenience wrapper around [`expand_tilde`] for `&str`.
pub fn expand_tilde_str(s: &str) -> PathBuf {
    expand_tilde(Path::new(s))
}

fn sanitize_lock_label(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(24)
        .collect();
    if clean.is_empty() {
        "job".into()
    } else {
        clean
    }
}

/// Normalizes a local destination directory path into a canonical absolute key suitable for
/// cross-process directory mutual exclusion, even when the leaf directory does not yet exist.
pub fn normalize_lock_dir(raw: &Path) -> PathBuf {
    let expanded = expand_tilde(raw);
    let abs = if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(expanded)
    };

    // Collapse `.` and `..` lexically first
    let mut lexical = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                lexical.pop();
            }
            other => lexical.push(other.as_os_str()),
        }
    }

    // Resolve symlinks via canonicalize on the deepest existing ancestor
    if let Ok(canon) = fs::canonicalize(&lexical) {
        return canon;
    }
    let mut existing = lexical.as_path();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent;
    }
    let mut resolved = fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
    for seg in suffix.into_iter().rev() {
        resolved.push(seg);
    }
    resolved
}

pub fn job_lock_file_path(locks_dir: &Path, job_id: &str) -> PathBuf {
    let label = sanitize_lock_label(job_id);
    let hash = sha256_prefix(job_id);
    locks_dir.join(format!("job-{label}-{hash}.lock"))
}

pub fn dir_lock_file_path(locks_dir: &Path, local_dir: &Path) -> PathBuf {
    let norm = normalize_lock_dir(local_dir);
    let norm_str = norm.to_string_lossy();
    #[cfg(windows)]
    let key_str = norm_str.to_ascii_lowercase();
    #[cfg(not(windows))]
    let key_str = norm_str.into_owned();
    let hash = sha256_prefix(&key_str);
    locks_dir.join(format!("dir-{hash}.lock"))
}

/// Unified cross-process + intra-process advisory lock protecting both a job ID and its
/// normalized destination directory in deterministic canonical lock order (deadlock-free).
pub struct JobExecutionLock {
    held: Vec<(PathBuf, File)>,
}

impl JobExecutionLock {
    pub fn acquire(locks_dir: &Path, job_id: &str, local_dir: &Path) -> Result<Self> {
        harden_dir_permissions(locks_dir)?;
        let canon_locks_dir =
            fs::canonicalize(locks_dir).unwrap_or_else(|_| locks_dir.to_path_buf());
        let job_path = job_lock_file_path(&canon_locks_dir, job_id);
        let dir_path = dir_lock_file_path(&canon_locks_dir, local_dir);
        let norm_dir = normalize_lock_dir(local_dir);

        // Fixed deterministic ordering across all callers prevents A/B lock-order deadlocks
        let mut targets: Vec<(PathBuf, String)> = vec![
            (job_path, job_id.to_string()),
            (
                dir_path,
                format!("{job_id} (target dir '{}')", norm_dir.display()),
            ),
        ];
        targets.sort_by(|a, b| a.0.cmp(&b.0));
        targets.dedup_by(|a, b| a.0 == b.0);

        let mut guard = Self { held: Vec::new() };
        let pid_meta = format!(
            "pid={} job={} dir={}\n",
            std::process::id(),
            job_id,
            norm_dir.display()
        );

        for (lock_path, reason_label) in targets {
            // 1. In-process exclusion check (covers platforms/same-process handles uniformly)
            {
                let mut set = in_process_locks().lock_unpoisoned();
                if !set.insert(lock_path.clone()) {
                    return Err(MavltBackupError::JobLocked(reason_label));
                }
            }

            // 2. Cross-process OS exclusive lock via fs2
            let open_res = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&lock_path);
            let mut file = match open_res {
                Ok(f) => f,
                Err(e) => {
                    in_process_locks().lock_unpoisoned().remove(&lock_path);
                    return Err(e.into());
                }
            };
            if file.try_lock_exclusive().is_err() {
                in_process_locks().lock_unpoisoned().remove(&lock_path);
                return Err(MavltBackupError::JobLocked(reason_label));
            }
            // Write diagnostic PID/job info through the already-locked handle (Windows-safe)
            let _ = file.set_len(0);
            let _ = file.seek(SeekFrom::Start(0));
            let _ = file.write_all(pid_meta.as_bytes());
            let _ = file.flush();
            guard.held.push((lock_path, file));
        }

        Ok(guard)
    }
}

impl Drop for JobExecutionLock {
    fn drop(&mut self) {
        let mut set = in_process_locks().lock_unpoisoned();
        for (path, file) in self.held.drain(..).rev() {
            let _ = FileExt::unlock(&file);
            set.remove(&path);
        }
    }
}

/// Checks whether a job currently holds an active in-process or cross-process lock.
pub fn is_job_locked(locks_dir: &Path, job_id: &str) -> bool {
    let canon_locks_dir = fs::canonicalize(locks_dir).unwrap_or_else(|_| locks_dir.to_path_buf());
    let path = job_lock_file_path(&canon_locks_dir, job_id);
    {
        let set = in_process_locks().lock_unpoisoned();
        if set.contains(&path) {
            return true;
        }
    }
    if !path.exists() {
        return false;
    }
    let Ok(file) = OpenOptions::new().read(true).write(true).open(&path) else {
        return false;
    };
    match file.try_lock_exclusive() {
        Ok(()) => {
            let _ = FileExt::unlock(&file);
            false
        }
        Err(_) => true,
    }
}

pub fn install_service(config_path: &Path, system_wide: bool) -> Result<String> {
    let exe = std::env::current_exe()
        .map_err(|e| MavltBackupError::Platform(format!("failed to locate current binary: {e}")))?;

    #[cfg(target_os = "macos")]
    {
        macos::install(&exe, config_path, system_wide)
    }
    #[cfg(target_os = "linux")]
    {
        linux::install(&exe, config_path, system_wide)
    }
    #[cfg(target_os = "windows")]
    {
        windows::install(&exe, config_path, system_wide)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (exe, config_path, system_wide);
        Err(MavltBackupError::Platform(
            "native OS service installation is supported on macOS, Linux, and Windows".into(),
        ))
    }
}

pub fn uninstall_service(system_wide: bool) -> Result<String> {
    #[cfg(target_os = "macos")]
    {
        macos::uninstall(system_wide)
    }
    #[cfg(target_os = "linux")]
    {
        linux::uninstall(system_wide)
    }
    #[cfg(target_os = "windows")]
    {
        windows::uninstall(system_wide)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = system_wide;
        Err(MavltBackupError::Platform("unsupported OS".into()))
    }
}

pub fn service_status(system_wide: bool) -> Result<ServiceStatus> {
    #[cfg(target_os = "macos")]
    {
        macos::status(system_wide)
    }
    #[cfg(target_os = "linux")]
    {
        linux::status(system_wide)
    }
    #[cfg(target_os = "windows")]
    {
        windows::status(system_wide)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = system_wide;
        Err(MavltBackupError::Platform("unsupported OS".into()))
    }
}

/// Inspects whether native login/boot autostart is currently enabled for MavltBackup.
/// Never fails hard on missing service manager binaries so Web Console settings stay responsive.
pub fn autostart_status() -> AutostartStatus {
    #[cfg(target_os = "macos")]
    {
        macos::autostart_status()
    }
    #[cfg(target_os = "linux")]
    {
        linux::autostart_status()
    }
    #[cfg(target_os = "windows")]
    {
        windows::autostart_status()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        AutostartStatus {
            supported: false,
            enabled: false,
            platform: std::env::consts::OS,
            mechanism: "unsupported",
            unit_path: String::new(),
            detail: "当前操作系统暂不支持一键配置开机自启".into(),
        }
    }
}

/// Enables or disables native login/boot autostart WITHOUT killing or duplicating the live daemon.
pub fn set_autostart(enabled: bool, config_path: &Path) -> Result<AutostartStatus> {
    let abs_cfg = fs::canonicalize(config_path).unwrap_or_else(|_| {
        if config_path.is_absolute() {
            config_path.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(config_path)
        }
    });
    let exe = std::env::current_exe()
        .map_err(|e| MavltBackupError::Platform(format!("failed to locate current binary: {e}")))?;

    #[cfg(target_os = "macos")]
    {
        macos::set_autostart(enabled, &exe, &abs_cfg)
    }
    #[cfg(target_os = "linux")]
    {
        linux::set_autostart(enabled, &exe, &abs_cfg)
    }
    #[cfg(target_os = "windows")]
    {
        windows::set_autostart(enabled, &exe, &abs_cfg)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (enabled, exe, abs_cfg);
        Err(MavltBackupError::Platform(
            "当前操作系统暂不支持开机自启配置".into(),
        ))
    }
}
