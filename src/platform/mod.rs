use crate::error::{Result, MavltBackupError};
use fs2::FileExt;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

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

pub fn harden_file_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn harden_dir_permissions(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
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
