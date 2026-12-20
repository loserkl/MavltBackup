//! Remote SFTP filesystem operations, canonical root confinement, and SSH-shell file helpers.

mod confinement;
mod remote_shell;
mod sftp;
mod windows_shell;

pub use confinement::*;
pub use remote_shell::*;
pub use sftp::*;
pub use windows_shell::*;

use crate::config::SecurityConfig;
use crate::error::{MavltBackupError, Result};
use crate::security::exec_guard::{
    audit_dangerous_ops_command_with_options, audit_dangerous_script_with_options,
    build_safe_subdir_exec_invocation, redact_exec_output,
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
pub(super) const MAX_ARCHIVE_INSPECT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum stdout capture size for remote file tailing (512 KiB).
pub(super) const MAX_TAIL_CAPTURE_BYTES: usize = 512 * 1024;
pub(super) const SFTP_CHUNK_SIZE: usize = 64 * 1024;
pub(super) const MAX_RECURSIVE_DELETE_DEPTH: usize = 12;
pub(super) const MAX_RECURSIVE_DELETE_ENTRIES: usize = 1000;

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
    pub size: u64,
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

#[derive(Debug, Clone, Serialize)]
pub struct RemoteTerminalExecResult {
    pub cwd: String,
    pub exit_code: u32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stdout_truncated: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stderr_truncated: bool,
}

pub use crate::common::posix_path::{
    guard_destructive_path, guard_sensitive_read_path, is_canonical_path_within_roots,
    join_remote_path, normalize_remote_path, parent_remote_path, shell_single_quote,
    validate_archive_members, validate_archive_verbose_listing, validate_entry_name,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ArchiveKind {
    TarGz,
    Tar,
    Zip,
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
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".psm1",
        ".psd1",
        ".bat",
        ".cmd",
        ".config",
        ".txt",
        ".log",
        ".conf",
        ".cfg",
        ".ini",
        ".cnf",
        ".toml",
        ".yaml",
        ".yml",
        ".json",
        ".xml",
        ".env",
        ".sql",
        ".md",
        ".py",
        ".js",
        ".ts",
        ".rs",
        ".go",
        ".rb",
        ".php",
        ".java",
        ".html",
        ".css",
        ".csv",
        ".service",
        ".timer",
        ".cron",
        ".properties",
        ".list",
        ".rules",
        ".nginx",
        ".htaccess",
    ];
    EXTS.iter().any(|ext| lower.ends_with(ext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_and_validate_paths() {
        assert_eq!(normalize_remote_path("/").unwrap(), "/");
        assert_eq!(
            normalize_remote_path("/var/backups//tenants/").unwrap(),
            "/var/backups/tenants"
        );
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
        for critical in [
            "/", "/etc", "/etc/", "/usr", "/var", "/home", "/root", "/bin",
        ] {
            assert!(
                guard_destructive_path(critical).is_err(),
                "must block critical path: {critical}"
            );
        }
        assert!(guard_destructive_path("/var/backups/tenants/old.sql.gz").is_ok());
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

        assert_eq!(
            validate_archive_members("app/index.js\napp/sub/db.sql\n").unwrap(),
            2
        );
        assert!(validate_archive_members("../evil.sh\n").is_err());
        assert!(validate_archive_members("ok/../../etc/cron.d/pwn\n").is_err());
        assert!(validate_archive_members("/etc/passwd\n").is_err());
    }

    #[test]
    fn test_build_streaming_tar_cmd() {
        let (cmd, dl_name) =
            build_streaming_tar_cmd("/var/backups/tenants", &["tenant_a".into()]).unwrap();
        assert!(cmd.contains("cd '/var/backups/tenants' && tar -czf - -- 'tenant_a'"));
        assert_eq!(dl_name, "tenant_a.tar.gz");

        let (cmd2, dl_name2) = build_streaming_tar_cmd(
            "/var/backups/tenants",
            &["tenant_a".into(), "tenant_b".into()],
        )
        .unwrap();
        assert!(cmd2.contains("'tenant_a' 'tenant_b'"));
        assert_eq!(dl_name2, "tenants-2-items.tar.gz");

        // Rejects path traversal, empty list, and sensitive OS credential files
        assert!(build_streaming_tar_cmd("/var/backups/tenants", &[]).is_err());
        assert!(build_streaming_tar_cmd("/var/backups/tenants", &["..".into()]).is_err());
        assert!(build_streaming_tar_cmd("/etc", &["shadow".into()]).is_err());
    }

    #[test]
    fn test_b4_canonical_directory_boundary_full_segments_and_multi_roots() {
        let roots = vec!["/srv/app".to_string(), "/var/log/nginx".to_string()];

        // Allowed roots and nested subdirectories
        assert!(is_canonical_path_within_roots("/srv/app", &roots));
        assert!(is_canonical_path_within_roots(
            "/srv/app/releases/2026",
            &roots
        ));
        assert!(is_canonical_path_within_roots("/var/log/nginx", &roots));
        assert!(is_canonical_path_within_roots(
            "/var/log/nginx/access",
            &roots
        ));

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

        let with_colon =
            parse_grep_output_line("/var/log/backup-12:30.log:108:matched line").unwrap();
        assert_eq!(
            with_colon,
            ("/var/log/backup-12:30.log", 108, "matched line")
        );

        assert!(parse_grep_output_line("relative/path.log:10:foo").is_none());
        assert!(parse_grep_output_line("/var/log/no_line_num").is_none());
    }

    #[test]
    fn test_sensitive_read_and_verbose_archive_symlink_guards() {
        assert!(guard_sensitive_read_path("/proc/1/root/etc/shadow").is_err());
        assert!(guard_sensitive_read_path("/proc/42/environ").is_err());
        assert!(guard_sensitive_read_path("/home/ops/.ssh/id_ed25519").is_err());
        assert!(guard_sensitive_read_path("/home/ops/.ssh/authorized_keys").is_err());

        let clean_tar = "drwxr-xr-x 0/0 0 2026-12-20 00:00 app/\n-rw-r--r-- 0/0 12 2026-12-20 00:00 app/index.txt\n";
        assert_eq!(
            validate_archive_verbose_listing(clean_tar, false).unwrap(),
            2
        );

        let symlink_tar = "lrwxrwxrwx 0/0 0 2026-12-20 00:00 escape -> /etc/cron.d\n";
        assert!(validate_archive_verbose_listing(symlink_tar, false).is_err());

        let hardlink_tar = "hrw-r--r-- 0/0 0 2026-12-20 00:00 h link to /etc/passwd\n";
        assert!(validate_archive_verbose_listing(hardlink_tar, false).is_err());
    }
}
