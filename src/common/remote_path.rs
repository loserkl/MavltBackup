//! OS-aware remote path abstraction uniting POSIX (Linux/Unix) and Windows (Win32-OpenSSH) paths.
//!
//! Kept in Layer 0 (`common/`) so `config`, `security`, `ssh`, `engine`, and `web` share one
//! authoritative `RemoteOs` enum and path policy without introducing cyclic dependencies.

use crate::common::posix_path;
use crate::common::windows_path;
use crate::error::Result;
use serde::{Deserialize, Serialize};

/// Target operating system of a managed server or backup source host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteOs {
    /// Default to Linux/POSIX so existing configurations and baselines have zero behavioral drift.
    #[default]
    Linux,
    /// Windows Server / Windows Desktop accessed via OpenSSH + PowerShell (+ optional SSH-RDP tunnel).
    Windows,
}

impl RemoteOs {
    pub const fn is_windows(self) -> bool {
        matches!(self, Self::Windows)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

/// Normalizes a remote path according to the target OS.
pub fn normalize_remote_path_for_os(os: RemoteOs, raw: &str) -> Result<String> {
    match os {
        RemoteOs::Linux => posix_path::normalize_remote_path(raw),
        RemoteOs::Windows => windows_path::normalize_windows_path(raw),
    }
}

/// Validates a single remote file or directory name according to the target OS.
pub fn validate_entry_name_for_os(os: RemoteOs, name: &str) -> Result<String> {
    match os {
        RemoteOs::Linux => posix_path::validate_entry_name(name),
        RemoteOs::Windows => windows_path::validate_windows_entry_name(name),
    }
}

/// Joins a normalized remote directory and validated child segment.
pub fn join_remote_path_for_os(os: RemoteOs, base: &str, name: &str) -> String {
    match os {
        RemoteOs::Linux => posix_path::join_remote_path(base, name),
        RemoteOs::Windows => windows_path::join_windows_path(base, name),
    }
}

/// Returns the parent directory of an absolute normalized remote path.
pub fn parent_remote_path_for_os(os: RemoteOs, path: &str) -> Option<String> {
    match os {
        RemoteOs::Linux => posix_path::parent_remote_path(path),
        RemoteOs::Windows => windows_path::parent_windows_path(path),
    }
}

/// Returns the basename of a normalized remote path.
pub fn remote_path_basename_for_os(os: RemoteOs, path: &str) -> String {
    match os {
        RemoteOs::Linux => {
            if path == "/" {
                "/".into()
            } else {
                path.rsplit('/').next().unwrap_or(path).to_string()
            }
        }
        RemoteOs::Windows => windows_path::windows_path_basename(path),
    }
}

/// Full-segment directory containment check (case-sensitive on Linux, case-insensitive on Windows).
pub fn is_canonical_path_within_roots_for_os(
    os: RemoteOs,
    canonical_path: &str,
    canonical_roots: &[String],
) -> bool {
    match os {
        RemoteOs::Linux => {
            posix_path::is_canonical_path_within_roots(canonical_path, canonical_roots)
        }
        RemoteOs::Windows => {
            windows_path::is_canonical_windows_path_within_roots(canonical_path, canonical_roots)
        }
    }
}

/// Blocks reading sensitive OS credential files and private key material.
pub fn guard_sensitive_read_path_for_os(os: RemoteOs, path: &str) -> Result<()> {
    match os {
        RemoteOs::Linux => posix_path::guard_sensitive_read_path(path),
        RemoteOs::Windows => windows_path::guard_windows_sensitive_read_path(path),
    }
}

/// Blocks destructive filesystem mutations on root or critical OS directories.
pub fn guard_destructive_path_for_os(os: RemoteOs, path: &str) -> Result<()> {
    match os {
        RemoteOs::Linux => posix_path::guard_destructive_path(path),
        RemoteOs::Windows => windows_path::guard_windows_destructive_path(path),
    }
}

/// Returns true if a normalized path is an absolute remote path for the target OS.
pub fn is_absolute_remote_path_for_os(os: RemoteOs, normalized: &str) -> bool {
    match os {
        RemoteOs::Linux => normalized.starts_with('/'),
        RemoteOs::Windows => normalized == "/" || windows_path::looks_like_windows_path(normalized),
    }
}

/// Formats a remote path for user-facing display (`C:\Backups` on Windows, `/var/backups` on Linux).
pub fn display_remote_path_for_os(os: RemoteOs, path: &str) -> String {
    match os {
        RemoteOs::Linux => path.to_string(),
        RemoteOs::Windows => windows_path::format_windows_display_path(path),
    }
}
