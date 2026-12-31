//! Clap CLI argument definitions and subcommand structures.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "mavltbackup",
    version,
    about = "Lightweight native Rust daemon & CLI for scheduled, verified SSH/SFTP backup fetching (macOS / Windows / Linux)"
)]
pub struct Cli {
    /// Path to configuration file (defaults to OS-native config path)
    #[arg(short, long, global = true, env = "MAVLTBACKUP_CONFIG")]
    pub config: Option<PathBuf>,

    /// Read admin password from the first line of stdin instead of an interactive TTY prompt (single-use per invocation)
    #[arg(long, global = true)]
    pub admin_password_stdin: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Generate a starter config.toml at the target config path
    Init {
        /// Overwrite existing config file if present
        #[arg(long)]
        force: bool,
    },

    /// Validate configuration syntax, cron schedules, SSH auth references, and retention rules
    Validate,

    /// Start the background scheduler daemon + embedded zero-dependency local Web console
    Daemon {
        /// Disable embedded local Web console regardless of config
        #[arg(long)]
        no_web: bool,
    },

    /// Run one specific job (or --all enabled jobs) immediately
    Run {
        /// Job ID to run
        job_id: Option<String>,
        /// Run all enabled jobs
        #[arg(long)]
        all: bool,
    },

    /// Test SSH/SFTP connectivity, authentication, jump host tunnel, and host key fingerprint
    TestSsh {
        /// Job ID to test
        job_id: String,
    },

    /// Show status summary of all configured jobs, next run times, and active backups
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Show recent run history and transfer SHA-256 ledger
    History {
        /// Filter by job ID
        #[arg(long)]
        job: Option<String>,
        /// Maximum records to display
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Show individual file transfers instead of run summaries
        #[arg(long)]
        transfers: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Evaluate or execute N-day retention cleanup (use --dry-run to preview safely)
    Retention {
        /// Specific job ID (defaults to all jobs)
        job_id: Option<String>,
        /// Preview decisions without deleting any files
        #[arg(long)]
        dry_run: bool,
    },

    /// Re-hash local backup files on disk and verify integrity against SQLite SHA-256 ledger
    Verify {
        /// Job ID to verify
        job_id: String,
    },

    /// Manage encrypted credentials in OS native Keyring or AES-256-GCM local vault
    Secret {
        #[command(subcommand)]
        action: SecretCommands,
    },

    /// Manage pinned SSH host keys (known_hosts)
    HostKey {
        #[command(subcommand)]
        action: HostKeyCommands,
    },

    /// Send a test alert to configured webhook channel(s)
    NotifyTest {
        /// Specific notification channel name (defaults to all enabled channels)
        name: Option<String>,
    },

    /// Initialize, inspect, or recover the independent local admin password
    Admin {
        #[command(subcommand)]
        action: AdminCommands,
    },

    /// Inspect or offline-rollback Web UI hot-update overlays
    HotUpdate {
        #[command(subcommand)]
        action: HotUpdateCommands,
    },

    /// Generate an independent 256-bit recovery key for optional local backup file encryption
    BackupKey {
        #[command(subcommand)]
        action: BackupKeyCommands,
    },

    /// Decrypt an encrypted (.mvbenc) local backup file using the independent recovery key
    Decrypt {
        /// Path to encrypted backup file (.mvbenc)
        input: PathBuf,
        /// Output path for decrypted plaintext backup
        #[arg(short, long)]
        output: PathBuf,
        /// Optional secret reference holding the recovery key (e.g. keyring:backup-recovery-key or vault:...)
        #[arg(long)]
        key_ref: Option<String>,
        /// Read raw MVB-RK1-... recovery key from stdin (no admin password needed if using offline recovery key!)
        #[arg(long)]
        key_stdin: bool,
    },

    /// Run a strictly read-only security checkup across global settings and all backup jobs
    SecurityCheckup {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Run an isolated, non-overwriting backup recovery drill (verify + optional decrypt + isolated restore)
    Drill {
        /// Job ID to drill
        job_id: String,
        /// Optional specific transfer ID (defaults to latest active backup)
        #[arg(long)]
        transfer_id: Option<i64>,
        /// Isolated target parent directory (must not overwrite existing files)
        #[arg(short, long)]
        output_dir: Option<PathBuf>,
    },

    /// Generate a ready-to-run PowerShell administrator script to initialize OpenSSH Server on a Windows target
    InitWinScript {
        /// SSH listening port on Windows (default 22)
        #[arg(long, default_value_t = 22)]
        port: u16,
        /// Optional firewall source IP/CIDR allowlist (e.g. 192.168.1.50)
        #[arg(long)]
        allowed_ip: Option<String>,
        /// Target Windows account name (e.g. mvb-backup or Administrator)
        #[arg(long)]
        user: Option<String>,
        /// Create a dedicated local Windows account if it does not exist
        #[arg(long)]
        create_user: bool,
        /// Optional SSH public key string (`ssh-ed25519 AAAA...`) to install with strict NTFS ACLs
        #[arg(long)]
        public_key: Option<String>,
        /// Optional backup directory path (`D:\Backups`) to grant read-only NTFS ACL to `--user`
        #[arg(long)]
        backup_dir: Option<String>,
        /// Enable SSH TCP forwarding & local RDP service for secure SSH-RDP tunneling
        #[arg(long)]
        enable_rdp_tunnel: bool,
    },

    /// Manage automatic & on-demand local configuration and SQLite database snapshots
    LocalBackup {
        #[command(subcommand)]
        action: LocalBackupCommands,
    },

    /// Install, uninstall, or inspect native OS background service (launchd / systemd / Windows Service)
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum AdminRecoveryMethod {
    /// Verify via the single-use offline Admin Recovery Code (MVB-ADMIN-RK1-...)
    RecoveryCode,
    /// Verify via the current independent admin password
    CurrentPassword,
}

#[derive(Debug, Subcommand)]
pub enum AdminCommands {
    /// Initialize the independent Argon2id admin password locally (first-time only; issues a single-use offline Admin Recovery Code)
    Init {
        /// Generate a 5-minute single-use local pairing code instead of prompting for the password in terminal
        #[arg(long)]
        pairing_code: bool,
    },
    /// Reset the admin password with a recovery code or current password and revoke all sessions
    ResetPassword {
        /// Owner re-verification method required to authorize recovery (never resets without proof)
        #[arg(long, value_enum, default_value_t = AdminRecoveryMethod::RecoveryCode)]
        method: AdminRecoveryMethod,
    },
    /// Rotate the single-use offline Admin Recovery Code (requires current admin password)
    RotateRecoveryCode,
    /// Emergency lock: revoke all active management sessions (bumps auth_epoch)
    LockAll,
    /// Toggle persistent "暂停清理和运维写入" safety freeze (survives restarts)
    PauseOps {
        /// Enable or disable the destructive ops pause
        #[arg(long)]
        enable: bool,
        #[arg(long)]
        disable: bool,
    },
    /// Show non-sensitive admin authentication initialization status
    Status,
}

#[derive(Debug, Subcommand)]
pub enum BackupKeyCommands {
    /// Generate a new independent 256-bit backup encryption/recovery key (refuses to overwrite existing key!)
    Generate {
        /// Secret name to store the key under
        #[arg(long, default_value = "backup-recovery-key")]
        name: String,
        /// Store in AES-256-GCM local vault instead of OS Keyring
        #[arg(long)]
        vault: bool,
    },
    /// Rotate a backup recovery key family by creating a new version while preserving ALL old keys for historical decryption
    Rotate {
        /// Key family / base secret name to rotate
        #[arg(long, default_value = "backup-recovery-key")]
        name: String,
        /// Store in AES-256-GCM local vault instead of OS Keyring
        #[arg(long)]
        vault: bool,
    },
    /// List versioned backup encryption keys and fingerprints (never prints raw keys)
    List,
}

#[derive(Debug, Subcommand)]
pub enum SecretCommands {
    /// Store a secret securely (prompts silently if --value is omitted)
    Set {
        /// Secret key name (e.g. prod-mysql-ssh-pass)
        name: String,
        /// Store in AES-256-GCM local vault instead of OS Keyring
        #[arg(long)]
        vault: bool,
        /// Pass value non-interactively (prefer interactive prompt or stdin in production)
        #[arg(long)]
        value: Option<String>,
        /// Credential purpose scope: backup, ops, webhook, email, or backup_encryption
        #[arg(long, default_value = "backup")]
        purpose: String,
        /// Optional allowed host(s) (repeatable, e.g. --host 192.0.2.10:22)
        #[arg(long = "host")]
        allowed_hosts: Vec<String>,
    },
    /// Delete a secret from OS Keyring and local encrypted vault
    Delete { name: String },
    /// List secret names stored in the local encrypted vault
    List,
    /// Approve an SSH private key file for a dedicated purpose (`backup` or `ops`) and host allowlist
    BindKey {
        /// Path to the local SSH private key file (e.g. ~/.ssh/id_ed25519_backup)
        path: String,
        /// Authorized identity purpose: backup or ops
        #[arg(long)]
        purpose: String,
        /// Allowed target/jump host(s), repeatable (e.g. --host 192.0.2.10:22)
        #[arg(long = "host")]
        allowed_hosts: Vec<String>,
    },
    /// Revoke local usage authorization for an SSH private key file
    UnbindKey { path: String },
    /// List locally approved SSH private key bindings
    ListKeys,
}

#[derive(Debug, Subcommand)]
pub enum HostKeyCommands {
    /// Connect to an SSH host, display its SHA-256 fingerprint, and pin it in known_hosts
    Trust {
        host: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
    },
    /// List all pinned SSH host keys
    List,
    /// Remove a pinned SSH host key (e.g. after legitimate server key rotation)
    Remove {
        host: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
    },
}

#[derive(Debug, Subcommand)]
pub enum LocalBackupCommands {
    /// Run a local configuration + SQLite consistent hot snapshot immediately
    Run,
    /// List recorded local configuration & database snapshots
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Verify archive checksums, manifest entries, and SQLite snapshot integrity
    Verify {
        /// Snapshot ID (e.g. lcb-20261220T000000Z-1a2b3c4d)
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum HotUpdateCommands {
    /// Inspect current core version and active Web UI hot-update overlay
    Status,
    /// Roll back any active Web UI hot-update overlay to the built-in compiled assets (works offline)
    Rollback,
}

#[derive(Debug, Subcommand)]
pub enum ServiceCommands {
    /// Install & start MarkBackup as a native OS background service
    Install {
        /// Install system-wide (requires root/Administrator); omit for per-user service
        #[arg(long)]
        system: bool,
    },
    /// Stop & uninstall native OS background service
    Uninstall {
        #[arg(long)]
        system: bool,
    },
    /// Check native OS background service installation and runtime status
    Status {
        #[arg(long)]
        system: bool,
    },
    /// Internal entrypoint used by Windows Service Control Manager
    #[cfg(target_os = "windows")]
    #[command(hide = true)]
    RunWinService,
}
