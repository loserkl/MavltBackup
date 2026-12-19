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

    /// Install, uninstall, or inspect native OS background service (launchd / systemd / Windows Service)
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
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
    },
    /// Delete a secret from OS Keyring and local encrypted vault
    Delete {
        name: String,
    },
    /// List secret names stored in the local encrypted vault
    List,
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
pub enum ServiceCommands {
    /// Install & start MavltBackup as a native OS background service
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
