use crate::error::{Result, MavltBackupError};
use crate::platform;
use cron::Schedule;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub web: WebConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub notifications: Vec<NotificationConfig>,
    #[serde(default)]
    pub servers: Vec<ServerConfig>,
    #[serde(default)]
    pub jobs: Vec<JobConfig>,
}

/// Explicit, least-privilege operational capabilities granted to a managed Ops server.
/// Defaults to read-only SFTP (all mutating/command capabilities OFF by default).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCapabilities {
    /// Allow read-only remote telemetry/diagnostics/logs/find/grep/tail commands.
    #[serde(default)]
    pub allow_diagnostics: bool,
    /// Allow SFTP file/folder write, upload, mkdir, rename, copy, move, chmod, archive, extract.
    #[serde(default)]
    pub allow_file_write: bool,
    /// Allow remote file/folder deletion (ALSO requires global security.allow_remote_delete = true).
    #[serde(default)]
    pub allow_file_delete: bool,
    /// Allow remote script execution & custom diagnostic commands (ALSO requires security.allow_remote_exec = true).
    #[serde(default)]
    pub allow_remote_exec: bool,
    /// Optional POSIX path prefixes restricting SFTP access on this Ops host (empty = host account permissions).
    #[serde(default)]
    pub allowed_paths: Vec<String>,
}

/// A managed SSH server entry for operations telemetry, diagnostics, and visual SFTP file management.
/// Strictly separated from backup jobs: backup jobs never auto-promote into Ops servers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub default_path: Option<String>,
    pub ssh: SshConfig,
    #[serde(default)]
    pub capabilities: ServerCapabilities,
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeQuarantineState {
    pub suspended_servers: std::collections::BTreeMap<String, String>,
    pub baseline_alert: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
    #[serde(default)]
    pub log_dir: Option<PathBuf>,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_log_format")]
    pub log_format: LogFormat,
    #[serde(default = "default_max_concurrent_jobs")]
    pub max_concurrent_jobs: usize,
    /// Minimum local free disk space safety reserve in MiB (0 = only check current file size).
    #[serde(default)]
    pub min_free_disk_mb: u64,
    #[serde(default = "default_stale_part_hours")]
    pub stale_part_hours: u64,
    /// Send native OS desktop notifications when a backup finishes (macOS / Linux / Windows).
    #[serde(default)]
    pub desktop_notifications: bool,
    #[serde(default = "default_true")]
    pub desktop_notify_on_success: bool,
    #[serde(default = "default_true")]
    pub desktop_notify_on_failure: bool,
    #[serde(skip)]
    pub runtime_quarantine: RuntimeQuarantineState,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            log_dir: None,
            log_level: default_log_level(),
            log_format: default_log_format(),
            max_concurrent_jobs: default_max_concurrent_jobs(),
            min_free_disk_mb: 0,
            stale_part_hours: default_stale_part_hours(),
            desktop_notifications: false,
            desktop_notify_on_success: true,
            desktop_notify_on_failure: true,
            runtime_quarantine: RuntimeQuarantineState::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    Pretty,
    Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_web_bind")]
    pub bind: String,
    /// Deprecated legacy static token reference. Kept ONLY for backward-compatible parsing &
    /// migration notices; NEVER authorizes Web console access under S1.
    #[serde(default)]
    pub auth_token_ref: Option<String>,
    /// Explicitly opt in to non-loopback remote management (requires HTTPS + trusted_origins).
    #[serde(default)]
    pub allow_remote_management: bool,
    /// Exact trusted origins (`scheme://host:port`, e.g. `https://backup.example.com:443`).
    #[serde(default)]
    pub trusted_origins: Vec<String>,
    /// Indicates deployment behind a verified local HTTPS reverse proxy (requires https:// trusted_origins).
    #[serde(default)]
    pub behind_trusted_https_proxy: bool,
    /// Idle auto-lock timeout in seconds (default 300s = 5 minutes). Background polling/SSE never extends it.
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    /// Hard absolute session lifetime in seconds (default 3600s = 60 minutes).
    #[serde(default = "default_session_max_lifetime_secs")]
    pub session_max_lifetime_secs: u64,
    /// Lock the Web console on page refresh/unload (default: true). Can be disabled by admin in Security Center.
    #[serde(default = "default_true")]
    pub lock_on_refresh: bool,
    /// Enable automatic idle / OS screen-lock / sleep session locking (default: true). Can be disabled by admin.
    #[serde(default = "default_true")]
    pub auto_lock_enabled: bool,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: default_web_bind(),
            auth_token_ref: None,
            allow_remote_management: false,
            trusted_origins: Vec::new(),
            behind_trusted_https_proxy: false,
            idle_timeout_secs: default_idle_timeout_secs(),
            session_max_lifetime_secs: default_session_max_lifetime_secs(),
            lock_on_refresh: true,
            auto_lock_enabled: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default = "default_host_key_policy")]
    pub default_host_key_policy: HostKeyPolicy,
    #[serde(default)]
    pub known_hosts_path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub use_os_keyring: bool,
    #[serde(default)]
    pub vault_path: Option<PathBuf>,
    #[serde(default)]
    pub vault_master_key_env: Option<String>,
    /// Global switch for remote SSH pre_exec scripts & Ops remote commands (default: false -> read-only SFTP).
    #[serde(default)]
    pub allow_remote_exec: bool,
    /// Allow dynamic inline scripts (default: false; requires explicit admin opt-in).
    #[serde(default)]
    pub allow_inline_scripts: bool,
    /// Optional directory allowlist for script_path (e.g. ["/home/data/backup/"]).
    #[serde(default)]
    pub allowed_script_prefixes: Vec<String>,
    /// Master safety switch for remote SFTP file/folder deletion via Web Console (default: false).
    #[serde(default)]
    pub allow_remote_delete: bool,
    /// Allow configuring `root` as SSH username (default: false; strongly discouraged).
    #[serde(default)]
    pub allow_root_ssh: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            default_host_key_policy: default_host_key_policy(),
            known_hosts_path: None,
            use_os_keyring: true,
            vault_path: None,
            vault_master_key_env: None,
            allow_remote_exec: false,
            allow_inline_scripts: false,
            allowed_script_prefixes: Vec::new(),
            allow_remote_delete: false,
            allow_root_ssh: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyPolicy {
    Strict,
    Tofu,
    AcceptAny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationConfig {
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    pub kind: NotificationKind,
    pub url: String,
    /// Optional secret ref storing the full tokenized webhook URL (keeps raw token out of config/UI).
    #[serde(default)]
    pub url_secret_ref: Option<String>,
    #[serde(default)]
    pub secret_ref: Option<String>,
    #[serde(default = "default_true")]
    pub on_failure: bool,
    #[serde(default = "default_true")]
    pub on_recovery: bool,
    #[serde(default)]
    pub on_success: bool,
    #[serde(default = "default_true")]
    pub on_retention_error: bool,
    #[serde(default = "default_notify_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub custom_headers: std::collections::HashMap<String, String>,
    /// Explicit per-channel opt-in for an approved private/loopback receiver target (default: false).
    #[serde(default)]
    pub allow_private_target: bool,
    /// When false (default), outbound alerts contain only event kind, timestamp, and anonymized job ID.
    #[serde(default)]
    pub include_details: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationKind {
    Feishu,
    Dingtalk,
    Wecom,
    Generic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobConfig {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: Option<String>,
    pub schedule: ScheduleConfig,
    pub ssh: SshConfig,
    pub source: SourceConfig,
    pub destination: DestinationConfig,
    #[serde(default)]
    pub retry: RetryConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub pre_exec: PreExecConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PreExecMode {
    #[default]
    ScriptPath,
    /// Multi-tenant mode: automatically discovers and runs a `.sh` script inside each immediate subdirectory.
    PerSubdirScript,
    InlineScript,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PreExecTrigger {
    #[default]
    ManualOnly,
    Always,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreExecConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: PreExecMode,
    #[serde(default)]
    pub trigger: PreExecTrigger,
    #[serde(default)]
    pub script_path: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub inline_script: Option<String>,
    /// Root directory containing per-tenant subdirectories (defaults to `source.remote_path` when empty).
    #[serde(default)]
    pub subdir_base_path: Option<String>,
    /// Script filename or wildcard inside each tenant subdirectory (e.g. `backup.sh` or `*.sh`).
    #[serde(default)]
    pub script_name: Option<String>,
    /// Optional allowlist of tenant subdirectory names (empty = all subdirectories containing a matching script).
    #[serde(default)]
    pub include_subdirs: Vec<String>,
    /// Optional denylist of tenant subdirectory names to skip (e.g. `["tmp", "archive"]`).
    #[serde(default)]
    pub exclude_subdirs: Vec<String>,
    /// When true in `per_subdir_script` mode, a single tenant script failure logs an error and continues remaining tenants.
    #[serde(default)]
    pub continue_on_error: bool,
    /// Run the script with its containing directory as the working directory (`cd <dir>`).
    #[serde(default = "default_true")]
    pub run_in_script_dir: bool,
    #[serde(default = "default_pre_exec_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_pre_exec_wait_after_secs")]
    pub wait_after_secs: u64,
}

impl Default for PreExecConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: PreExecMode::ScriptPath,
            trigger: PreExecTrigger::ManualOnly,
            script_path: None,
            args: Vec::new(),
            inline_script: None,
            subdir_base_path: None,
            script_name: None,
            include_subdirs: Vec::new(),
            exclude_subdirs: Vec::new(),
            continue_on_error: false,
            run_in_script_dir: true,
            timeout_secs: default_pre_exec_timeout_secs(),
            wait_after_secs: default_pre_exec_wait_after_secs(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleConfig {
    #[serde(default)]
    pub cron: Option<String>,
    #[serde(default)]
    pub every: Option<String>,
    #[serde(default = "default_timezone_mode")]
    pub timezone: TimezoneMode,
    #[serde(default = "default_true")]
    pub catch_up_missed: bool,
    #[serde(default)]
    pub jitter_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimezoneMode {
    Local,
    Utc,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshConfig {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub username: String,
    #[serde(default = "default_auth_method")]
    pub auth_method: AuthMethod,
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default)]
    pub passphrase_ref: Option<String>,
    #[serde(default)]
    pub password_ref: Option<String>,
    #[serde(default)]
    pub host_key_policy: Option<HostKeyPolicy>,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_io_timeout_secs")]
    pub io_timeout_secs: u64,
    #[serde(default = "default_keepalive_secs")]
    pub keepalive_interval_secs: u64,
    #[serde(default)]
    pub jump_host: Option<Box<JumpHostConfig>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpHostConfig {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub username: String,
    #[serde(default = "default_auth_method")]
    pub auth_method: AuthMethod,
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default)]
    pub passphrase_ref: Option<String>,
    #[serde(default)]
    pub password_ref: Option<String>,
    #[serde(default)]
    pub host_key_policy: Option<HostKeyPolicy>,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    PrivateKey,
    Password,
    KeyThenPassword,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceConfig {
    #[serde(default = "default_source_mode")]
    pub mode: SourceMode,
    pub remote_path: String,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default = "default_exclude_patterns")]
    pub exclude: Vec<String>,
    /// In `directory` (multi-tenant) mode: set of subdirectory names, relative folder paths,
    /// or folder glob patterns to skip during backup discovery (and matching per-subdir `.sh` runs).
    #[serde(default)]
    pub exclude_subdirs: Vec<String>,
    #[serde(default = "default_latest_count")]
    pub latest_count: usize,
    /// In `directory` mode: if > 0, keep only the newest N matching files per subdirectory (multi-tenant).
    #[serde(default)]
    pub latest_per_subdir: usize,
    /// Optional age filter: if > 0, skip remote files older than N days.
    #[serde(default)]
    pub max_age_days: u32,
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_stability_wait_secs")]
    pub stability_wait_secs: u64,
    #[serde(default = "default_min_age_secs")]
    pub min_age_secs: u64,
    #[serde(default = "default_checksum_mode")]
    pub verify_remote_checksum: ChecksumVerifyMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceMode {
    SingleFile,
    Glob,
    Latest,
    Directory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumVerifyMode {
    Auto,
    Required,
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestinationConfig {
    pub local_dir: PathBuf,
    #[serde(default)]
    pub organize_by_date: bool,
    #[serde(default = "default_true")]
    pub preserve_remote_mtime: bool,
    #[serde(default = "default_true")]
    pub write_local_sha256: bool,
    #[serde(default)]
    pub bandwidth_limit_kbps: u64,
    #[serde(default = "default_true")]
    pub resume_partial: bool,
    /// Optional local at-rest AES-256-GCM encryption using an independent recovery key (default: false).
    #[serde(default)]
    pub encrypt_local: bool,
    /// Secret reference to the independent backup recovery key (e.g. `keyring:backup-recovery-key` or `vault:...`).
    #[serde(default)]
    pub encryption_key_ref: Option<String>,
    /// Optional explicit volume/mountpoint identity guard (also auto-checked for external volumes).
    #[serde(default)]
    pub require_mount_identity: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryConfig {
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_initial_backoff_secs")]
    pub initial_backoff_secs: u64,
    #[serde(default = "default_max_backoff_secs")]
    pub max_backoff_secs: u64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: default_max_retries(),
            initial_backoff_secs: default_initial_backoff_secs(),
            max_backoff_secs: default_max_backoff_secs(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_keep_days")]
    pub keep_days: u32,
    #[serde(default = "default_min_keep_count")]
    pub min_keep_count: usize,
    #[serde(default)]
    pub max_total_size_mb: u64,
    #[serde(default)]
    pub keep_daily: usize,
    #[serde(default)]
    pub keep_weekly: usize,
    #[serde(default)]
    pub keep_monthly: usize,
    #[serde(default)]
    pub cleanup_on_failure: bool,
    #[serde(default = "default_true")]
    pub remove_empty_dirs: bool,
    /// Optional delayed-delete quarantine retention in days (0 = immediate delete; >0 = move to `.mavltbackup-trash`).
    #[serde(default)]
    pub trash_keep_days: u32,
    /// Optional size budget (MB) for the delayed-delete quarantine area (0 = unlimited).
    #[serde(default)]
    pub trash_max_mb: u64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            keep_days: default_keep_days(),
            min_keep_count: default_min_keep_count(),
            max_total_size_mb: 0,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
            cleanup_on_failure: false,
            remove_empty_dirs: true,
            trash_keep_days: 0,
            trash_max_mb: 0,
        }
    }
}

// Defaults
fn default_true() -> bool {
    true
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_log_format() -> LogFormat {
    LogFormat::Pretty
}
fn default_max_concurrent_jobs() -> usize {
    3
}
fn default_stale_part_hours() -> u64 {
    24
}
fn default_web_bind() -> String {
    "127.0.0.1:18790".to_string()
}
fn default_idle_timeout_secs() -> u64 {
    300
}
fn default_session_max_lifetime_secs() -> u64 {
    3600
}
fn default_host_key_policy() -> HostKeyPolicy {
    HostKeyPolicy::Strict
}
fn default_notify_timeout_secs() -> u64 {
    15
}
fn default_timezone_mode() -> TimezoneMode {
    TimezoneMode::Local
}
fn default_ssh_port() -> u16 {
    22
}
fn default_auth_method() -> AuthMethod {
    AuthMethod::PrivateKey
}
fn default_connect_timeout_secs() -> u64 {
    20
}
fn default_io_timeout_secs() -> u64 {
    60
}
fn default_keepalive_secs() -> u64 {
    15
}
fn default_source_mode() -> SourceMode {
    SourceMode::Latest
}
fn default_exclude_patterns() -> Vec<String> {
    vec![
        "*.tmp".into(),
        "*.part".into(),
        "*.writing".into(),
        "*.lock".into(),
        "*.uploading".into(),
        ".*".into(),
    ]
}
fn default_latest_count() -> usize {
    1
}
fn default_max_depth() -> usize {
    8
}
fn default_stability_wait_secs() -> u64 {
    3
}
fn default_min_age_secs() -> u64 {
    5
}
fn default_checksum_mode() -> ChecksumVerifyMode {
    ChecksumVerifyMode::Auto
}
fn default_max_retries() -> u32 {
    3
}
fn default_initial_backoff_secs() -> u64 {
    10
}
fn default_max_backoff_secs() -> u64 {
    300
}
fn default_keep_days() -> u32 {
    14
}
fn default_min_keep_count() -> usize {
    2
}
fn default_pre_exec_timeout_secs() -> u64 {
    300
}
fn default_pre_exec_wait_after_secs() -> u64 {
    2
}

impl AppConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|e| {
            MavltBackupError::Config(format!("failed to read config '{}': {e}", path.display()))
        })?;
        let cfg: AppConfig = toml::from_str(&content).map_err(|e| {
            MavltBackupError::Config(format!("failed to parse TOML '{}': {e}", path.display()))
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            platform::create_private_dir_all(parent)?;
        }
        let serialized = toml::to_string_pretty(self)
            .map_err(|e| MavltBackupError::Config(format!("failed to serialize config: {e}")))?;
        platform::write_private_atomic(path, serialized.as_bytes())?;
        Ok(())
    }

    pub fn resolved_data_dir(&self) -> PathBuf {
        self.general
            .data_dir
            .as_ref()
            .map(|p| expand_tilde(p))
            .unwrap_or_else(platform::default_data_dir)
    }

    pub fn resolved_log_dir(&self) -> PathBuf {
        self.general
            .log_dir
            .as_ref()
            .map(|p| expand_tilde(p))
            .unwrap_or_else(|| self.resolved_data_dir().join("logs"))
    }

    pub fn resolved_db_path(&self) -> PathBuf {
        self.resolved_data_dir().join("mavltbackup.db")
    }

    pub fn resolved_known_hosts_path(&self) -> PathBuf {
        self.security
            .known_hosts_path
            .as_ref()
            .map(|p| expand_tilde(p))
            .unwrap_or_else(|| self.resolved_data_dir().join("known_hosts"))
    }

    pub fn resolved_vault_path(&self) -> PathBuf {
        self.security
            .vault_path
            .as_ref()
            .map(|p| expand_tilde(p))
            .unwrap_or_else(|| self.resolved_data_dir().join("secrets.vault"))
    }

    pub fn validate(&self) -> Result<()> {
        if self.general.max_concurrent_jobs == 0 {
            return Err(MavltBackupError::Validation(
                "general.max_concurrent_jobs must be >= 1".into(),
            ));
        }

        if self.web.enabled {
            let addr: SocketAddr = self.web.bind.parse().map_err(|e| {
                MavltBackupError::Validation(format!(
                    "web.bind '{}' is not a valid socket address: {e}",
                    self.web.bind
                ))
            })?;
            for origin in &self.web.trusted_origins {
                validate_exact_origin(origin).map_err(|msg| {
                    MavltBackupError::Validation(format!(
                        "invalid web.trusted_origins entry '{origin}': {msg}"
                    ))
                })?;
            }
            if !addr.ip().is_loopback() {
                if !self.web.allow_remote_management {
                    return Err(MavltBackupError::Validation(
                        "non-loopback web.bind is rejected by default; set web.allow_remote_management = true with HTTPS and exact https:// web.trusted_origins".into(),
                    ));
                }
                if !self.web.behind_trusted_https_proxy {
                    return Err(MavltBackupError::Validation(
                        "remote management requires HTTPS termination (configure a trusted HTTPS reverse proxy with web.behind_trusted_https_proxy = true and https:// web.trusted_origins)".into(),
                    ));
                }
                if self.web.trusted_origins.is_empty()
                    || !self
                        .web
                        .trusted_origins
                        .iter()
                        .all(|o| o.to_ascii_lowercase().starts_with("https://"))
                {
                    return Err(MavltBackupError::Validation(
                        "remote management requires at least one exact https:// origin in web.trusted_origins".into(),
                    ));
                }
            }
            if self.web.idle_timeout_secs < 30 || self.web.idle_timeout_secs > 86_400 {
                return Err(MavltBackupError::Validation(
                    "web.idle_timeout_secs must be between 30 and 86400 seconds".into(),
                ));
            }
            if self.web.session_max_lifetime_secs < self.web.idle_timeout_secs {
                return Err(MavltBackupError::Validation(
                    "web.session_max_lifetime_secs must be >= web.idle_timeout_secs".into(),
                ));
            }
        }

        let mut seen_server_ids = HashSet::new();
        for srv in &self.servers {
            validate_server(srv)?;
            if !seen_server_ids.insert(srv.id.clone()) {
                return Err(MavltBackupError::Validation(format!(
                    "duplicate server id '{}'",
                    srv.id
                )));
            }
        }

        let mut seen_ids = HashSet::new();
        for job in &self.jobs {
            validate_job(job)?;
            // Note: Do NOT fail whole-config load when a legacy job has pre_exec.enabled = true
            // while security.allow_remote_exec = false; collect_compatibility_warnings() flags it
            // and JobRunner/Scheduler pauses ONLY that incompatible job without stopping other schedules!
            if job.pre_exec.enabled && self.security.allow_remote_exec {
                crate::security::exec_guard::validate_pre_exec_for_job(
                    &job.pre_exec,
                    Some(&job.source.remote_path),
                    &self.security,
                )?;
            }
            if !seen_ids.insert(job.id.clone()) {
                return Err(MavltBackupError::Validation(format!(
                    "duplicate job id '{}'",
                    job.id
                )));
            }
        }

        let mut seen_notifiers = HashSet::new();
        for n in &self.notifications {
            if n.name.trim().is_empty() {
                return Err(MavltBackupError::Validation(
                    "notification.name cannot be empty".into(),
                ));
            }
            if !seen_notifiers.insert(n.name.clone()) {
                return Err(MavltBackupError::Validation(format!(
                    "duplicate notification name '{}'",
                    n.name
                )));
            }
            if !n.url.starts_with("https://") && !n.url.starts_with("http://") {
                return Err(MavltBackupError::Validation(format!(
                    "notification '{}' url must start with http:// or https://",
                    n.name
                )));
            }
        }

        Ok(())
    }

    pub fn effective_host_key_policy(&self, job: &JobConfig) -> HostKeyPolicy {
        self.effective_ssh_host_key_policy(&job.ssh)
    }

    pub fn effective_ssh_host_key_policy(&self, ssh: &SshConfig) -> HostKeyPolicy {
        ssh.host_key_policy
            .unwrap_or(self.security.default_host_key_policy)
    }

    pub fn effective_jump_host_key_policy(&self, jump: &JumpHostConfig) -> HostKeyPolicy {
        jump.host_key_policy
            .unwrap_or(self.security.default_host_key_policy)
    }

    pub fn has_legacy_auth_token_ref(&self) -> bool {
        self.web
            .auth_token_ref
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    }

    /// Returns explicit non-fatal migration/security compatibility warnings for existing configs
    /// (e.g. legacy static `auth_token_ref`, legacy `pre_exec` jobs paused under read-only default,
    /// or `root` SSH accounts). Compliant read-only jobs continue running unaffected.
    pub fn suspended_server_reason(&self, server_id: &str) -> Option<&str> {
        self.general
            .runtime_quarantine
            .suspended_servers
            .get(server_id)
            .map(String::as_str)
    }

    pub fn suspend_server(&mut self, server_id: impl Into<String>, reason: impl Into<String>) {
        self.general
            .runtime_quarantine
            .suspended_servers
            .insert(server_id.into(), reason.into());
    }

    pub fn clear_server_suspension(&mut self, server_id: &str) {
        self.general
            .runtime_quarantine
            .suspended_servers
            .remove(server_id);
    }

    pub fn baseline_alert(&self) -> Option<&str> {
        self.general
            .runtime_quarantine
            .baseline_alert
            .as_deref()
    }

    pub fn set_baseline_alert(&mut self, alert: Option<String>) {
        self.general.runtime_quarantine.baseline_alert = alert;
    }

    pub fn collect_compatibility_warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if let Some(alert) = self.baseline_alert() {
            warnings.push(alert.to_string());
        }
        for (sid, reason) in &self.general.runtime_quarantine.suspended_servers {
            warnings.push(format!("运维主机 '{sid}' 已暂停：{reason}"));
        }
        if self.has_legacy_auth_token_ref() {
            warnings.push(
                "检测到旧版 web.auth_token_ref 配置：静态令牌已废弃且不再授权管理访问，请使用独立管理员密码登录并在迁移完成后移除该配置项。".into(),
            );
        }
        for job in &self.jobs {
            if job.pre_exec.enabled && !self.security.allow_remote_exec {
                warnings.push(format!(
                    "备份任务 '{}' 配置了抓取前远程脚本，但当前安全策略默认关闭远程脚本执行（allow_remote_exec=false）；该任务将暂停执行并告警，其他只读备份计划不受影响。",
                    job.id
                ));
            }
            if job.ssh.username.trim().eq_ignore_ascii_case("root") && !self.security.allow_root_ssh {
                warnings.push(format!(
                    "备份任务 '{}' 使用 root 账号登录（当前默认禁止 root）；建议改用专用只读 SFTP 账号，或在复核风险后开启 security.allow_root_ssh。",
                    job.id
                ));
            }
        }
        for srv in &self.servers {
            if srv.ssh.username.trim().eq_ignore_ascii_case("root") && !self.security.allow_root_ssh {
                warnings.push(format!(
                    "运维主机 '{}' 使用 root 账号登录；建议改用最小权限专用账号。",
                    srv.id
                ));
            }
        }
        warnings
    }

    pub fn sample_toml() -> String {
        include_str!("../config.example.toml").to_string()
    }
}

/// Validates an exact origin string (`scheme://host` or `scheme://host:port`) with no path, query, or wildcard.
pub fn validate_exact_origin(raw: &str) -> std::result::Result<(String, String, u16), String> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        return Err("origin must start with http:// or https://".into());
    };
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.contains('*')
        || rest.chars().any(char::is_whitespace)
    {
        return Err("origin must be an exact scheme://host[:port] with no path or wildcards".into());
    }
    let default_port = if scheme == "https" { 443u16 } else { 80u16 };
    let (host, port) = if let Some(after_l) = rest.strip_prefix('[') {
        let Some((ipv6, tail)) = after_l.split_once(']') else {
            return Err("invalid IPv6 bracket in origin".into());
        };
        let port = if tail.is_empty() {
            default_port
        } else if let Some(pstr) = tail.strip_prefix(':') {
            pstr.parse::<u16>()
                .map_err(|_| "invalid port number in origin".to_string())?
        } else {
            return Err("unexpected characters after IPv6 host in origin".into());
        };
        (format!("[{}]", ipv6.to_ascii_lowercase()), port)
    } else if let Some((h, pstr)) = rest.rsplit_once(':') {
        let port = pstr
            .parse::<u16>()
            .map_err(|_| "invalid port number in origin".to_string())?;
        (h.to_ascii_lowercase(), port)
    } else {
        (rest.to_ascii_lowercase(), default_port)
    };
    if host.is_empty() {
        return Err("origin host cannot be empty".into());
    }
    Ok((scheme, host, port))
}

pub fn validate_server(srv: &ServerConfig) -> Result<()> {
    if srv.id.trim().is_empty()
        || !srv
            .id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(MavltBackupError::Validation(format!(
            "server id '{}' must be non-empty and contain only [a-zA-Z0-9_-]",
            srv.id
        )));
    }
    if srv.name.trim().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "server '{}' name cannot be empty",
            srv.id
        )));
    }
    validate_ssh_auth(
        &format!("server.{}", srv.id),
        &srv.ssh.host,
        srv.ssh.port,
        &srv.ssh.username,
        srv.ssh.auth_method,
        srv.ssh.private_key_path.as_deref(),
        srv.ssh.password_ref.as_deref(),
    )?;
    if let Some(ref jump) = srv.ssh.jump_host {
        validate_ssh_auth(
            &format!("server.{}.jump_host", srv.id),
            &jump.host,
            jump.port,
            &jump.username,
            jump.auth_method,
            jump.private_key_path.as_deref(),
            jump.password_ref.as_deref(),
        )?;
    }
    Ok(())
}

pub fn validate_job(job: &JobConfig) -> Result<()> {
    if job.id.trim().is_empty()
        || !job
            .id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(MavltBackupError::Validation(format!(
            "job id '{}' must be non-empty and contain only [a-zA-Z0-9_-]",
            job.id
        )));
    }
    if job.name.trim().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' name cannot be empty",
            job.id
        )));
    }

    // Validate schedule
    match (&job.schedule.cron, &job.schedule.every) {
        (Some(expr), None) => {
            parse_cron_schedule(expr).map_err(|e| {
                MavltBackupError::Validation(format!(
                    "job '{}' invalid cron '{}': {e}",
                    job.id, expr
                ))
            })?;
        }
        (None, Some(every)) => {
            let dur = humantime::parse_duration(every).map_err(|e| {
                MavltBackupError::Validation(format!(
                    "job '{}' invalid interval '{}': {e}",
                    job.id, every
                ))
            })?;
            if dur < Duration::from_secs(10) {
                return Err(MavltBackupError::Validation(format!(
                    "job '{}' schedule.every must be >= 10s",
                    job.id
                )));
            }
        }
        (Some(_), Some(_)) => {
            return Err(MavltBackupError::Validation(format!(
                "job '{}' cannot set both schedule.cron and schedule.every",
                job.id
            )));
        }
        (None, None) => {
            return Err(MavltBackupError::Validation(format!(
                "job '{}' must set either schedule.cron or schedule.every",
                job.id
            )));
        }
    }

    // Validate SSH
    validate_ssh_auth(
        &job.id,
        &job.ssh.host,
        job.ssh.port,
        &job.ssh.username,
        job.ssh.auth_method,
        job.ssh.private_key_path.as_deref(),
        job.ssh.password_ref.as_deref(),
    )?;

    if let Some(ref jump) = job.ssh.jump_host {
        validate_ssh_auth(
            &format!("{}.jump_host", job.id),
            &jump.host,
            jump.port,
            &jump.username,
            jump.auth_method,
            jump.private_key_path.as_deref(),
            jump.password_ref.as_deref(),
        )?;
    }

    // Validate source
    if job.source.remote_path.trim().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' source.remote_path cannot be empty",
            job.id
        )));
    }
    if job.source.mode == SourceMode::Latest && job.source.latest_count == 0 {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' source.latest_count must be >= 1",
            job.id
        )));
    }
    for raw in &job.source.exclude_subdirs {
        if let Some(norm) = normalize_exclude_subdir_entry(raw).map_err(|msg| {
            MavltBackupError::Validation(format!(
                "job '{}' invalid source.exclude_subdirs entry '{}': {msg}",
                job.id, raw
            ))
        })? {
            if norm.contains('*') || norm.contains('?') || norm.contains('[') {
                globset::Glob::new(&norm).map_err(|e| {
                    MavltBackupError::Validation(format!(
                        "job '{}' invalid glob in source.exclude_subdirs '{}': {e}",
                        job.id, norm
                    ))
                })?;
            }
        }
    }

    // Validate pre_exec syntax & baseline injection/traversal rules (policy toggle allow_remote_exec
    // is enforced at runtime and in upsert_job so legacy configs load cleanly with explicit warnings!)
    if job.pre_exec.enabled {
        let syntax_sec = SecurityConfig {
            allow_remote_exec: true,
            allow_inline_scripts: true,
            ..SecurityConfig::default()
        };
        crate::security::exec_guard::validate_pre_exec_for_job(
            &job.pre_exec,
            Some(&job.source.remote_path),
            &syntax_sec,
        )?;
    }

    // Validate destination
    if job.destination.local_dir.as_os_str().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' destination.local_dir cannot be empty",
            job.id
        )));
    }
    if job.destination.encrypt_local
        && job
            .destination
            .encryption_key_ref
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' destination.encrypt_local=true requires non-empty destination.encryption_key_ref",
            job.id
        )));
    }

    // Validate retention
    if job.retention.enabled && job.retention.keep_days == 0 && job.retention.max_total_size_mb == 0
    {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' retention.enabled=true requires keep_days > 0 or max_total_size_mb > 0",
            job.id
        )));
    }

    Ok(())
}

/// Normalizes and validates one `source.exclude_subdirs` entry (folder name, relative folder path,
/// or glob pattern). Rejects traversal (`..`), backslashes, and control characters.
pub fn normalize_exclude_subdir_entry(raw: &str) -> std::result::Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        return Err("contains illegal control characters".into());
    }
    if trimmed.contains('\\') {
        return Err("use POSIX '/' instead of '\\'".into());
    }
    let cleaned = trimmed.trim_matches('/');
    if cleaned.is_empty() {
        return Err("cannot ignore root '/'".into());
    }
    for seg in cleaned.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("contains invalid path segment '.' or '..'".into());
        }
    }
    Ok(Some(cleaned.to_string()))
}

/// Canonical SHA-256 digest of a job's serialized configuration (used for optimistic concurrency
/// checks and content-bound step-up verification).
pub fn job_config_hash(job: &JobConfig) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(job).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(&bytes);
    hex::encode(h.finalize())
}

/// Canonical SHA-256 digest of a managed Ops server's serialized configuration.
pub fn server_config_hash(srv: &ServerConfig) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(srv).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(&bytes);
    hex::encode(h.finalize())
}

fn host_key_policy_strength(p: Option<HostKeyPolicy>) -> u8 {
    match p.unwrap_or(HostKeyPolicy::Strict) {
        HostKeyPolicy::Strict => 3,
        HostKeyPolicy::Tofu => 2,
        HostKeyPolicy::AcceptAny => 1,
    }
}

fn checksum_mode_strength(m: ChecksumVerifyMode) -> u8 {
    match m {
        ChecksumVerifyMode::Required => 3,
        ChecksumVerifyMode::Auto => 2,
        ChecksumVerifyMode::Off => 1,
    }
}

fn norm_opt_str(s: Option<&str>) -> &str {
    s.map(str::trim).unwrap_or("")
}

fn jump_host_tuple(j: Option<&JumpHostConfig>) -> Option<(String, u16, String, u8, String, String, String)> {
    j.map(|jh| {
        (
            jh.host.trim().to_ascii_lowercase(),
            jh.port,
            jh.username.trim().to_string(),
            host_key_policy_strength(jh.host_key_policy),
            norm_opt_str(jh.private_key_path.as_deref()).to_string(),
            norm_opt_str(jh.password_ref.as_deref()).to_string(),
            norm_opt_str(jh.passphrase_ref.as_deref()).to_string(),
        )
    })
}

fn pre_exec_fingerprint(p: &PreExecConfig) -> serde_json::Value {
    serde_json::json!({
        "enabled": p.enabled,
        "mode": p.mode,
        "trigger": p.trigger,
        "script_path": norm_opt_str(p.script_path.as_deref()),
        "args": p.args,
        "inline_script": p.inline_script.as_deref().unwrap_or(""),
        "subdir_base_path": norm_opt_str(p.subdir_base_path.as_deref()),
        "script_name": norm_opt_str(p.script_name.as_deref()),
        "include_subdirs": p.include_subdirs,
        "exclude_subdirs": p.exclude_subdirs,
        "continue_on_error": p.continue_on_error,
        "run_in_script_dir": p.run_in_script_dir,
        "timeout_secs": p.timeout_secs,
        "wait_after_secs": p.wait_after_secs,
    })
}

fn retention_limit_reduced(prev: u64, next: u64) -> bool {
    // 0 means unlimited; moving from unlimited (0) to finite (>0), or decreasing finite >0, reduces protection.
    (prev == 0 && next > 0) || (prev > 0 && next > 0 && next < prev)
}

/// Compares before-vs-after effective job configuration and returns human-readable reasons for any
/// security-lowering or high-risk changes that require single-use content-bound step-up confirmation.
/// Pure non-risk edits (e.g., renaming `job.name`, changing `description`, increasing retention, or
/// enabling encryption) return an empty list.
pub fn detect_job_security_changes(prev: Option<&JobConfig>, next: &JobConfig) -> Vec<String> {
    let mut reasons = Vec::new();
    let Some(prev) = prev else {
        if next.pre_exec.enabled {
            reasons.push("新建任务即启用抓取前远程脚本".into());
        }
        if next.ssh.username.trim().eq_ignore_ascii_case("root") {
            reasons.push("新建任务使用 root SSH 账号".into());
        }
        if host_key_policy_strength(next.ssh.host_key_policy) < 3 {
            reasons.push("新建任务采用非 strict 主机密钥校验策略".into());
        }
        return reasons;
    };

    // 1. Encryption weakening or key swap
    if prev.destination.encrypt_local && !next.destination.encrypt_local {
        reasons.push("关闭本地备份加密".into());
    }
    let prev_key = norm_opt_str(prev.destination.encryption_key_ref.as_deref());
    let next_key = norm_opt_str(next.destination.encryption_key_ref.as_deref());
    if !prev_key.is_empty() && prev_key != next_key {
        reasons.push("更换或移除本地备份加密密钥引用".into());
    }

    // 2. Source / SSH endpoint / credential / host key policy changes
    let prev_host = prev.ssh.host.trim().to_ascii_lowercase();
    let next_host = next.ssh.host.trim().to_ascii_lowercase();
    if prev_host != next_host
        || prev.ssh.port != next.ssh.port
        || prev.ssh.username.trim() != next.ssh.username.trim()
        || jump_host_tuple(prev.ssh.jump_host.as_deref())
            != jump_host_tuple(next.ssh.jump_host.as_deref())
    {
        reasons.push("变更远端 SSH 来源主机、端口、账号或跳板机".into());
    }
    if norm_opt_str(prev.ssh.password_ref.as_deref()) != norm_opt_str(next.ssh.password_ref.as_deref())
        || norm_opt_str(prev.ssh.passphrase_ref.as_deref())
            != norm_opt_str(next.ssh.passphrase_ref.as_deref())
        || norm_opt_str(prev.ssh.private_key_path.as_deref())
            != norm_opt_str(next.ssh.private_key_path.as_deref())
    {
        reasons.push("变更任务 SSH 认证凭据或私钥路径".into());
    }
    if host_key_policy_strength(next.ssh.host_key_policy)
        < host_key_policy_strength(prev.ssh.host_key_policy)
    {
        reasons.push("放宽 SSH 主机密钥校验策略".into());
    }
    if prev.source.remote_path.trim() != next.source.remote_path.trim()
        || prev.source.mode != next.source.mode
    {
        reasons.push("变更远端抓取目录或抓取模式".into());
    }
    if checksum_mode_strength(next.source.verify_remote_checksum)
        < checksum_mode_strength(prev.source.verify_remote_checksum)
    {
        reasons.push("降低远端校验码强制核验级别".into());
    }

    // 3. Destination local_dir mutation
    let prev_dir = crate::platform::normalize_lock_dir(&expand_tilde(&prev.destination.local_dir));
    let next_dir = crate::platform::normalize_lock_dir(&expand_tilde(&next.destination.local_dir));
    if prev_dir != next_dir {
        reasons.push("修改本地备份目标目录".into());
    }

    // 4. Retention weakening / enabling cleanup
    if !prev.retention.enabled && next.retention.enabled {
        reasons.push("开启本地过期自动清理".into());
    }
    if !prev.retention.cleanup_on_failure && next.retention.cleanup_on_failure {
        reasons.push("开启失败后继续自动清理".into());
    }
    if next.retention.enabled {
        if retention_limit_reduced(prev.retention.keep_days as u64, next.retention.keep_days as u64)
        {
            reasons.push("缩短本地保留天数".into());
        }
        if next.retention.min_keep_count < prev.retention.min_keep_count {
            reasons.push("降低保底保留份数".into());
        }
        if retention_limit_reduced(
            prev.retention.max_total_size_mb,
            next.retention.max_total_size_mb,
        ) {
            reasons.push("收紧本地总容量上限（可能触发更多清理）".into());
        }
        if next.retention.keep_daily < prev.retention.keep_daily
            || next.retention.keep_weekly < prev.retention.keep_weekly
            || next.retention.keep_monthly < prev.retention.keep_monthly
        {
            reasons.push("减少日/周/月长期归档保留份数".into());
        }
    }

    // 5. Enabling OR modifying an already-enabled pre_exec script!
    if next.pre_exec.enabled {
        if !prev.pre_exec.enabled {
            reasons.push("启用抓取前远程脚本".into());
        } else if pre_exec_fingerprint(&prev.pre_exec) != pre_exec_fingerprint(&next.pre_exec) {
            reasons.push("修改已启用的抓取前远程脚本配置".into());
        }
    }

    reasons
}

fn jump_security_equal(a: Option<&JumpHostConfig>, b: Option<&JumpHostConfig>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(ja), Some(jb)) => {
            ja.host.trim().eq_ignore_ascii_case(jb.host.trim())
                && ja.port == jb.port
                && ja.username.trim() == jb.username.trim()
                && ja.auth_method == jb.auth_method
                && norm_opt_str(ja.private_key_path.as_deref())
                    == norm_opt_str(jb.private_key_path.as_deref())
                && norm_opt_str(ja.password_ref.as_deref())
                    == norm_opt_str(jb.password_ref.as_deref())
                && norm_opt_str(ja.passphrase_ref.as_deref())
                    == norm_opt_str(jb.passphrase_ref.as_deref())
                && ja.host_key_policy == jb.host_key_policy
        }
        _ => false,
    }
}

fn normalized_allowed_roots(paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .filter_map(|p| crate::ssh::sftp_ops::normalize_remote_path(p).ok())
        .filter(|p| p.starts_with('/'))
        .collect()
}

/// Unified server risk comparison shared by Web save (`upsert_server`) and startup/reload baseline guard (`B5`).
/// Covers capabilities, allowed directory boundaries, effective target & jump host key policies,
/// target endpoint, jump host, auth method, private key path, and secret bindings.
pub fn detect_server_security_changes_with_defaults(
    prev: Option<(&ServerConfig, HostKeyPolicy)>,
    next: &ServerConfig,
    next_default_policy: HostKeyPolicy,
) -> Vec<String> {
    let mut reasons = Vec::new();
    let next_eff_target = next.ssh.host_key_policy.unwrap_or(next_default_policy);
    let next_eff_jump = next
        .ssh
        .jump_host
        .as_deref()
        .map(|j| j.host_key_policy.unwrap_or(next_default_policy));

    let Some((prev, prev_default_policy)) = prev else {
        if next.capabilities.allow_diagnostics
            || next.capabilities.allow_file_write
            || next.capabilities.allow_file_delete
            || next.capabilities.allow_remote_exec
        {
            reasons.push("新建运维主机即授予非只读能力".into());
        }
        if next.ssh.jump_host.is_some()
            || next_eff_target != HostKeyPolicy::Strict
            || next_eff_jump.is_some_and(|p| p != HostKeyPolicy::Strict)
        {
            reasons.push("新建运维主机包含跳板机或非严格主机密钥策略".into());
        }
        if matches!(next.ssh.auth_method, AuthMethod::PrivateKey | AuthMethod::KeyThenPassword)
            && !norm_opt_str(next.ssh.private_key_path.as_deref()).is_empty()
        {
            reasons.push("新建运维主机使用本机私钥认证".into());
        }
        return reasons;
    };

    if (!prev.capabilities.allow_diagnostics && next.capabilities.allow_diagnostics)
        || (!prev.capabilities.allow_file_write && next.capabilities.allow_file_write)
        || (!prev.capabilities.allow_file_delete && next.capabilities.allow_file_delete)
        || (!prev.capabilities.allow_remote_exec && next.capabilities.allow_remote_exec)
    {
        reasons.push("扩大运维主机能力授权".into());
    }

    let prev_roots = normalized_allowed_roots(&prev.capabilities.allowed_paths);
    let next_roots = normalized_allowed_roots(&next.capabilities.allowed_paths);
    // No SFTP connection is required for offline saves or reloads. A new root
    // inside an old one might be a symlink to a different tree, so only the
    // removal of some (but not all) existing roots is provably restrictive.
    if !prev_roots.is_empty()
        && (next_roots.is_empty() || next_roots.iter().any(|root| !prev_roots.contains(root)))
    {
        reasons.push("变更运维主机授权根目录，需核对真实访问范围".into());
    }

    let prev_eff_target = prev.ssh.host_key_policy.unwrap_or(prev_default_policy);
    let prev_eff_jump = prev
        .ssh
        .jump_host
        .as_deref()
        .map(|j| j.host_key_policy.unwrap_or(prev_default_policy));
    if host_key_policy_strength(Some(next_eff_target))
        < host_key_policy_strength(Some(prev_eff_target))
        || match (prev_eff_jump, next_eff_jump) {
            (Some(pj), Some(nj)) => {
                host_key_policy_strength(Some(nj)) < host_key_policy_strength(Some(pj))
            }
            (None, Some(nj)) => nj != HostKeyPolicy::Strict,
            _ => false,
        }
    {
        reasons.push("放宽运维主机或跳板机实际 SSH 主机密钥策略".into());
    }

    if !prev.ssh.host.trim().eq_ignore_ascii_case(next.ssh.host.trim())
        || prev.ssh.port != next.ssh.port
        || prev.ssh.username.trim() != next.ssh.username.trim()
        || prev.ssh.auth_method != next.ssh.auth_method
        || norm_opt_str(prev.ssh.private_key_path.as_deref())
            != norm_opt_str(next.ssh.private_key_path.as_deref())
        || norm_opt_str(prev.ssh.password_ref.as_deref())
            != norm_opt_str(next.ssh.password_ref.as_deref())
        || norm_opt_str(prev.ssh.passphrase_ref.as_deref())
            != norm_opt_str(next.ssh.passphrase_ref.as_deref())
    {
        reasons.push("变更运维主机目标地址、认证方式、私钥或凭据绑定".into());
    }

    if !jump_security_equal(prev.ssh.jump_host.as_deref(), next.ssh.jump_host.as_deref()) {
        reasons.push("变更运维主机跳板机目标或认证配置".into());
    }
    reasons
}

/// Compares before-vs-after managed Ops server config for privilege or directory widening.
pub fn detect_server_security_changes(
    prev: Option<&ServerConfig>,
    next: &ServerConfig,
) -> Vec<String> {
    detect_server_security_changes_with_defaults(
        prev.map(|p| (p, HostKeyPolicy::Strict)),
        next,
        HostKeyPolicy::Strict,
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigRiskDiff {
    pub scope: String,
    pub target: String,
    pub summary: String,
}

/// Compares a locally edited TOML candidate against the previously approved runtime baseline.
/// Returns unapproved privilege escalations so upgrade pre-checks display them and automatic
/// hot-reload never silently activates newly escalated permissions.
pub fn diff_unapproved_config_escalations(
    baseline: &AppConfig,
    candidate: &AppConfig,
) -> Vec<ConfigRiskDiff> {
    let mut diffs = Vec::new();
    if !baseline.security.allow_remote_exec && candidate.security.allow_remote_exec {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "security.allow_remote_exec".into(),
            summary: "本地配置文件尝试开启全局远程脚本执行（allow_remote_exec），未经管理员确认已阻止自动生效".into(),
        });
    }
    if !baseline.security.allow_inline_scripts && candidate.security.allow_inline_scripts {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "security.allow_inline_scripts".into(),
            summary: "本地配置文件尝试开启内联脚本执行（allow_inline_scripts），未经管理员确认已阻止自动生效".into(),
        });
    }
    if !baseline.security.allow_remote_delete && candidate.security.allow_remote_delete {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "security.allow_remote_delete".into(),
            summary: "本地配置文件尝试开启远端删除总开关（allow_remote_delete），未经管理员确认已阻止自动生效".into(),
        });
    }
    if !baseline.security.allow_root_ssh && candidate.security.allow_root_ssh {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "security.allow_root_ssh".into(),
            summary: "本地配置文件尝试允许 root SSH（allow_root_ssh），未经管理员确认已阻止自动生效".into(),
        });
    }
    if host_key_policy_strength(Some(candidate.security.default_host_key_policy))
        < host_key_policy_strength(Some(baseline.security.default_host_key_policy))
    {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "security.default_host_key_policy".into(),
            summary: "本地配置文件尝试放宽全局主机密钥校验策略，未经管理员确认已保持原严格策略".into(),
        });
    }

    for job in &candidate.jobs {
        let prev = baseline.jobs.iter().find(|j| j.id == job.id);
        let changes = detect_job_security_changes(prev, job);
        if !changes.is_empty() {
            diffs.push(ConfigRiskDiff {
                scope: "job".into(),
                target: job.id.clone(),
                summary: format!(
                    "任务 '{}' 通过本地文件引入未经批准的高风险变更（{}），已暂停该任务并保留其他合规任务运行",
                    job.id,
                    changes.join("；")
                ),
            });
        }
    }

    for srv in &candidate.servers {
        let prev = baseline.servers.iter().find(|s| s.id == srv.id);
        let mut changes = detect_server_security_changes_with_defaults(
            prev.map(|p| (p, baseline.security.default_host_key_policy)),
            srv,
            candidate.security.default_host_key_policy,
        );
        if prev.is_none() && changes.is_empty() {
            changes.push("通过本地配置文件新增未经确认的运维主机".into());
        }
        if !changes.is_empty() {
            let action_note = if prev.is_some() {
                "已恢复整份上次获批主机配置（拒绝将旧权限套用在新目标或新凭据上）"
            } else {
                "已暂停该新增主机并收回高危能力，待管理员核对确认"
            };
            diffs.push(ConfigRiskDiff {
                scope: "server".into(),
                target: srv.id.clone(),
                summary: format!(
                    "运维主机 '{}' 检测到未经批准的本地配置变更（{}），{}",
                    srv.id,
                    changes.join("；"),
                    action_note
                ),
            });
        }
    }

    for notif in &candidate.notifications {
        let prev = baseline.notifications.iter().find(|n| n.name == notif.name);
        let escalated = match prev {
            None => notif.enabled,
            Some(p) => {
                (!p.enabled && notif.enabled)
                    || p.url != notif.url
                    || p.url_secret_ref != notif.url_secret_ref
                    || (!p.allow_private_target && notif.allow_private_target)
            }
        };
        if escalated {
            diffs.push(ConfigRiskDiff {
                scope: "notification".into(),
                target: notif.name.clone(),
                summary: format!(
                    "通知渠道 '{}' 通过本地文件新增或修改了外发目标，未经批准已暂保持关闭",
                    notif.name
                ),
            });
        }
    }

    diffs
}

/// Applies safe hot-reload policy: retains stricter baseline security flags and isolates only
/// unapproved escalated jobs/servers/notifications without disrupting compliant jobs.
pub fn sanitize_unapproved_hot_reload(
    baseline: &AppConfig,
    candidate: &AppConfig,
) -> (AppConfig, Vec<ConfigRiskDiff>) {
    let diffs = diff_unapproved_config_escalations(baseline, candidate);
    if diffs.is_empty() {
        return (candidate.clone(), diffs);
    }
    let mut safe = candidate.clone();
    if !baseline.security.allow_remote_exec {
        safe.security.allow_remote_exec = false;
    }
    if !baseline.security.allow_inline_scripts {
        safe.security.allow_inline_scripts = false;
    }
    if !baseline.security.allow_remote_delete {
        safe.security.allow_remote_delete = false;
    }
    if !baseline.security.allow_root_ssh {
        safe.security.allow_root_ssh = false;
    }
    if host_key_policy_strength(Some(safe.security.default_host_key_policy))
        < host_key_policy_strength(Some(baseline.security.default_host_key_policy))
    {
        safe.security.default_host_key_policy = baseline.security.default_host_key_policy;
    }

    let blocked_jobs: HashSet<String> = diffs
        .iter()
        .filter(|d| d.scope == "job")
        .map(|d| d.target.clone())
        .collect();
    for job in &mut safe.jobs {
        if blocked_jobs.contains(&job.id) {
            if let Some(prev) = baseline.jobs.iter().find(|j| j.id == job.id) {
                // Preserve previous stricter encryption settings and pause the unapproved job
                if prev.destination.encrypt_local && !job.destination.encrypt_local {
                    job.destination.encrypt_local = true;
                    job.destination.encryption_key_ref = prev.destination.encryption_key_ref.clone();
                }
            }
            job.enabled = false;
        }
    }

    let blocked_srvs: HashSet<String> = diffs
        .iter()
        .filter(|d| d.scope == "server")
        .map(|d| d.target.clone())
        .collect();
    let mut newly_suspended = Vec::new();
    for srv in &mut safe.servers {
        if blocked_srvs.contains(&srv.id) {
            if let Some(prev) = baseline.servers.iter().find(|s| s.id == srv.id) {
                *srv = prev.clone();
            } else {
                srv.capabilities = ServerCapabilities::default();
                newly_suspended.push((
                    srv.id.clone(),
                    "通过本地配置文件新增的运维主机未经管理员确认，已暂停访问".to_string(),
                ));
            }
        }
    }
    for (sid, reason) in newly_suspended {
        safe.suspend_server(sid, reason);
    }

    let blocked_notifs: HashSet<String> = diffs
        .iter()
        .filter(|d| d.scope == "notification")
        .map(|d| d.target.clone())
        .collect();
    for notif in &mut safe.notifications {
        if blocked_notifs.contains(&notif.name) {
            notif.enabled = false;
        }
    }

    (safe, diffs)
}

/// Produces a sanitized copy of `AppConfig` safe to persist as a security-baseline snapshot in
/// SQLite `schema_meta`: replaces raw webhook URLs with their SHA-256 digests so no embedded URL
/// tokens are ever duplicated into the ledger while still detecting any URL tampering.
pub fn redact_config_for_baseline(cfg: &AppConfig) -> AppConfig {
    use sha2::{Digest, Sha256};
    let mut out = cfg.clone();
    for n in &mut out.notifications {
        let digest = hex::encode(Sha256::digest(n.url.trim().as_bytes()));
        n.url = format!("sha256:{digest}");
    }
    out
}

fn read_security_baseline(db: &crate::storage::db::Database) -> Result<Option<AppConfig>> {
    let marker = db.get_schema_meta("approved_config_baseline_initialized")?;
    if marker.as_deref().is_some_and(|v| v != "1") {
        return Err(MavltBackupError::Config("安全基线初始化标记异常".into()));
    }
    let Some(raw) = db.get_schema_meta("approved_config_baseline_json")? else {
        return if marker.is_some() {
            Err(MavltBackupError::Config("已初始化的安全基线记录缺失".into()))
        } else {
            Ok(None)
        };
    };
    // AppConfig has defaults for TOML compatibility. A partial snapshot (including {})
    // must not silently acquire those defaults and lose the previous approvals.
    let value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|_| MavltBackupError::Config("安全基线 JSON 损坏".into()))?;
    if ["general", "web", "security", "notifications", "servers", "jobs"]
        .iter()
        .any(|key| value.get(key).is_none())
    {
        return Err(MavltBackupError::Config("安全基线字段缺失".into()));
    }
    serde_json::from_value(value)
        .map(Some)
        .map_err(|_| MavltBackupError::Config("安全基线字段无效".into()))
}

fn persist_approved_config(
    db: &crate::storage::db::Database,
    cfg: &AppConfig,
    save: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if let Some(alert) = cfg.baseline_alert() {
        return Err(MavltBackupError::Security(alert.to_string()));
    }
    // Refuse to overwrite a damaged snapshot even if it broke after startup.
    read_security_baseline(db)?;
    let mut sanitized = redact_config_for_baseline(cfg);
    // Runtime quarantine is not serialized. Never turn an unrelated save into
    // approval of an injected host on the next restart.
    sanitized.servers.retain(|s| cfg.suspended_server_reason(&s.id).is_none());
    let json = serde_json::to_string(&sanitized)
        .map_err(|e| MavltBackupError::Config(format!("序列化安全基线失败: {e}")))?;
    db.update_security_baseline(&json, save)
}

pub fn save_approved_security_baseline_checked(
    db: &crate::storage::db::Database,
    cfg: &AppConfig,
) -> Result<()> {
    persist_approved_config(db, cfg, || Ok(()))
}

pub(crate) fn save_web_config(
    db: &crate::storage::db::Database,
    path: &Path,
    current: &AppConfig,
    updated: &AppConfig,
) -> Result<()> {
    let mut written = false;
    let result = persist_approved_config(db, updated, || {
        updated.save_atomic(path)?;
        written = true;
        Ok(())
    });
    if result.is_err() && written {
        // SQLite COMMIT failed after the atomic file replacement.
        current.save_atomic(path)?;
    }
    result
}

fn quarantine_on_unusable_baseline(
    db: &crate::storage::db::Database,
    candidate: &AppConfig,
    reason: String,
) -> (AppConfig, Vec<ConfigRiskDiff>) {
    let empty_baseline = AppConfig::default();
    let candidate_redacted = redact_config_for_baseline(candidate);
    let (mut safe, mut diffs) = sanitize_unapproved_hot_reload(&empty_baseline, &candidate_redacted);
    for notif in &mut safe.notifications {
        if let Some(orig) = candidate.notifications.iter().find(|n| n.name == notif.name) {
            notif.url = orig.url.clone();
        }
    }
    for srv in &mut safe.servers {
        srv.capabilities = ServerCapabilities::default();
    }
    let srv_ids: Vec<String> = safe.servers.iter().map(|s| s.id.clone()).collect();
    for sid in srv_ids {
        safe.suspend_server(
            sid,
            format!("安全基线不可用（{reason}），已阻止新授权并暂停运维主机"),
        );
    }
    let alert = format!(
        "安全基线读取或校验异常（{reason}）：已进入保护模式，阻止未验证的权限提升并暂停受影响运维主机，请修复数据目录/账本数据库后重新确认配置"
    );
    safe.set_baseline_alert(Some(alert.clone()));
    diffs.insert(
        0,
        ConfigRiskDiff {
            scope: "baseline".into(),
            target: "approved_config_baseline_json".into(),
            summary: alert.clone(),
        },
    );
    let _ = db.record_audit(
        "system",
        "local_config_guard",
        "config.baseline_error",
        "approved_config_baseline_json",
        "denied",
        Some(&alert),
    );
    (safe, diffs)
}

/// Guards daemon startup / local config reload against unapproved edits to `config.toml` (`B5`).
/// - Strictly distinguishes genuine first startup from ledger read failures or corrupted JSON.
/// - Reverts the ENTIRE last-approved `ServerConfig` on unapproved edits, or suspends newly injected servers.
pub fn apply_approved_baseline_guard(
    db: &crate::storage::db::Database,
    candidate: &AppConfig,
) -> (AppConfig, Vec<ConfigRiskDiff>) {
    let baseline = match read_security_baseline(db) {
        Ok(Some(baseline)) => baseline,
        Ok(None) => {
            if let Err(e) = save_approved_security_baseline_checked(db, candidate) {
                return quarantine_on_unusable_baseline(db, candidate, format!("首次写入安全基线失败: {e}"));
            }
            return (candidate.clone(), Vec::new());
        }
        Err(e) => return quarantine_on_unusable_baseline(db, candidate, e.to_string()),
    };

    let candidate_redacted = redact_config_for_baseline(candidate);
    let diffs = diff_unapproved_config_escalations(&baseline, &candidate_redacted);
    if diffs.is_empty() {
        if let Err(e) = save_approved_security_baseline_checked(db, candidate) {
            return quarantine_on_unusable_baseline(db, candidate, format!("更新安全基线失败: {e}"));
        }
        return (candidate.clone(), Vec::new());
    }
    // Apply exact sanitization to the real candidate (preserving real URLs on unchanged channels)
    let (mut safe, _) = sanitize_unapproved_hot_reload(&baseline, &candidate_redacted);
    for notif in &mut safe.notifications {
        if let Some(orig) = candidate.notifications.iter().find(|n| n.name == notif.name) {
            notif.url = orig.url.clone();
        }
    }
    for d in &diffs {
        let _ = db.record_audit(
            "system",
            "local_config_guard",
            "config.local_escalation_blocked",
            &d.target,
            "denied",
            Some(&d.summary),
        );
    }
    (safe, diffs)
}

fn validate_ssh_auth(
    label: &str,
    host: &str,
    port: u16,
    username: &str,
    method: AuthMethod,
    key_path: Option<&str>,
    pass_ref: Option<&str>,
) -> Result<()> {
    if host.trim().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "'{label}' ssh host cannot be empty"
        )));
    }
    if port == 0 {
        return Err(MavltBackupError::Validation(format!(
            "'{label}' ssh port must be > 0"
        )));
    }
    if username.trim().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "'{label}' ssh username cannot be empty"
        )));
    }

    let has_key = key_path.map(|s| !s.trim().is_empty()).unwrap_or(false);
    let has_pass = pass_ref.map(|s| !s.trim().is_empty()).unwrap_or(false);

    match method {
        AuthMethod::PrivateKey if !has_key => {
            return Err(MavltBackupError::Validation(format!(
                "'{label}' auth_method=private_key requires private_key_path"
            )));
        }
        AuthMethod::Password if !has_pass => {
            return Err(MavltBackupError::Validation(format!(
                "'{label}' auth_method=password requires password_ref (e.g. keyring:my-pass, vault:my-pass, or env:MY_PASS)"
            )));
        }
        AuthMethod::KeyThenPassword if !has_key && !has_pass => {
            return Err(MavltBackupError::Validation(format!(
                "'{label}' auth_method=key_then_password requires private_key_path or password_ref"
            )));
        }
        _ => {}
    }

    Ok(())
}

/// Accepts both standard 5-field Unix cron ("30 3 * * *") and 6/7-field cron ("0 30 3 * * *").
pub fn parse_cron_schedule(expr: &str) -> std::result::Result<Schedule, String> {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    let normalized = match parts.len() {
        5 => format!("0 {}", expr.trim()),
        6 | 7 => expr.trim().to_string(),
        _ => {
            return Err(format!(
                "expected 5, 6, or 7 whitespace-separated fields, got {}",
                parts.len()
            ));
        }
    };
    Schedule::from_str(&normalized).map_err(|e| e.to_string())
}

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

pub fn expand_tilde_str(s: &str) -> PathBuf {
    expand_tilde(Path::new(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cron_5_and_6_fields() {
        assert!(parse_cron_schedule("30 3 * * *").is_ok());
        assert!(parse_cron_schedule("0 30 3 * * *").is_ok());
        assert!(parse_cron_schedule("*/15 * * * *").is_ok());
        assert!(parse_cron_schedule("invalid").is_err());
    }

    #[test]
    fn test_non_loopback_web_requires_https_and_trusted_origins() {
        let mut cfg = AppConfig::default();
        cfg.web.bind = "0.0.0.0:18790".into();
        assert!(cfg.validate().is_err());

        // Legacy static auth_token_ref ALONE must no longer unlock remote management
        cfg.web.auth_token_ref = Some("env:MAVLTBACKUP_TOKEN".into());
        assert!(cfg.validate().is_err());

        // Remote management requires explicit opt-in + HTTPS proxy + exact https:// trusted_origins
        cfg.web.allow_remote_management = true;
        assert!(cfg.validate().is_err());
        cfg.web.behind_trusted_https_proxy = true;
        cfg.web.trusted_origins = vec!["http://insecure.example.com:80".into()];
        assert!(cfg.validate().is_err());
        cfg.web.trusted_origins = vec!["https://backup.example.com:443".into()];
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_managed_server_validation() {
        let mut cfg = AppConfig::default();
        let valid_srv = ServerConfig {
            id: "prod-db-01".into(),
            name: "Production DB".into(),
            group: Some("Prod".into()),
            tags: vec!["mysql".into()],
            notes: None,
            default_path: Some("/var/backups".into()),
            ssh: SshConfig {
                host: "10.0.0.10".into(),
                port: 22,
                username: "ops".into(),
                auth_method: AuthMethod::Password,
                private_key_path: None,
                passphrase_ref: None,
                password_ref: Some("vault:srv-pass".into()),
                host_key_policy: Some(HostKeyPolicy::Strict),
                connect_timeout_secs: 20,
                io_timeout_secs: 60,
                keepalive_interval_secs: 15,
                jump_host: None,
            },
            capabilities: ServerCapabilities::default(),
        };
        cfg.servers.push(valid_srv.clone());
        assert!(cfg.validate().is_ok());

        // Duplicate ID must fail validation
        cfg.servers.push(valid_srv);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_phase2_a1_security_change_detection_and_unapproved_local_reload_guard() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = crate::storage::db::Database::open(&dir.path().join("guard.db")).unwrap();

        let make_job = |id: &str, encrypt: bool| JobConfig {
            id: id.into(),
            name: format!("Job {id}"),
            enabled: true,
            description: None,
            schedule: ScheduleConfig {
                cron: None,
                every: Some("1h".into()),
                timezone: TimezoneMode::Utc,
                catch_up_missed: false,
                jitter_secs: 0,
            },
            ssh: SshConfig {
                host: "10.0.0.1".into(),
                port: 22,
                username: "backup-ro".into(),
                auth_method: AuthMethod::Password,
                private_key_path: None,
                passphrase_ref: None,
                password_ref: Some("vault:p1".into()),
                host_key_policy: Some(HostKeyPolicy::Strict),
                connect_timeout_secs: 20,
                io_timeout_secs: 60,
                keepalive_interval_secs: 15,
                jump_host: None,
            },
            source: SourceConfig {
                mode: SourceMode::Glob,
                remote_path: "/backups".into(),
                pattern: Some("*.sql.gz".into()),
                exclude: vec![],
                exclude_subdirs: vec![],
                latest_count: 1,
                latest_per_subdir: 0,
                max_age_days: 0,
                max_depth: 5,
                stability_wait_secs: 0,
                min_age_secs: 0,
                verify_remote_checksum: ChecksumVerifyMode::Auto,
            },
            destination: DestinationConfig {
                local_dir: dir.path().join(id),
                organize_by_date: false,
                preserve_remote_mtime: true,
                write_local_sha256: true,
                bandwidth_limit_kbps: 0,
                resume_partial: true,
                encrypt_local: encrypt,
                encryption_key_ref: if encrypt { Some("vault:bk1".into()) } else { None },
                require_mount_identity: false,
            },
            retry: RetryConfig::default(),
            retention: RetentionConfig {
                enabled: true,
                keep_days: 14,
                min_keep_count: 3,
                ..Default::default()
            },
            pre_exec: PreExecConfig::default(),
        };

        let job_a = make_job("job-a", true);
        // Rename-only MUST NOT trigger security changes
        let mut renamed = job_a.clone();
        renamed.name = "Job A Renamed".into();
        assert!(detect_job_security_changes(Some(&job_a), &renamed).is_empty());

        // Disabling encryption, lowering min_keep_count, changing local_dir, changing pre_exec MUST trigger!
        let mut weakened = job_a.clone();
        weakened.destination.encrypt_local = false;
        weakened.retention.min_keep_count = 1;
        weakened.destination.local_dir = dir.path().join("other");
        let diffs = detect_job_security_changes(Some(&job_a), &weakened);
        assert!(diffs.len() >= 3, "expected >= 3 security diffs, got {diffs:?}");

        // Baseline guard: first call initializes baseline; webhook URL token is redacted to sha256!
        let mut baseline = AppConfig::default();
        baseline.jobs.push(job_a.clone());
        baseline.jobs.push(make_job("job-b", false));
        baseline.notifications.push(NotificationConfig {
            name: "n1".into(),
            enabled: false,
            kind: NotificationKind::Generic,
            url: "https://hooks.example.com/secret/CANARY_URL_TOKEN_777".into(),
            url_secret_ref: None,
            secret_ref: None,
            on_failure: true,
            on_recovery: true,
            on_success: false,
            on_retention_error: true,
            timeout_secs: 5,
            custom_headers: Default::default(),
            allow_private_target: false,
            include_details: false,
        });
        let (safe0, diffs0) = apply_approved_baseline_guard(&db, &baseline);
        assert!(diffs0.is_empty());
        assert_eq!(safe0.jobs.len(), 2);
        let stored_meta = db
            .get_schema_meta("approved_config_baseline_json")
            .unwrap()
            .unwrap();
        assert!(
            !stored_meta.contains("CANARY_URL_TOKEN_777"),
            "baseline snapshot must never store raw webhook URL token"
        );

        // Unapproved local TOML edit: tries to enable remote_exec, disable encryption on job-a, enable n1
        let mut tampered = baseline.clone();
        tampered.security.allow_remote_exec = true;
        tampered.security.allow_remote_delete = true;
        tampered.jobs[0].destination.encrypt_local = false;
        tampered.notifications[0].enabled = true;

        let (guarded, escalations) = apply_approved_baseline_guard(&db, &tampered);
        assert!(!escalations.is_empty());
        assert!(!guarded.security.allow_remote_exec, "must refuse auto-opening allow_remote_exec");
        assert!(!guarded.security.allow_remote_delete, "must refuse auto-opening allow_remote_delete");
        assert!(guarded.jobs[0].destination.encrypt_local, "must preserve encryption on tampered job");
        assert!(!guarded.jobs[0].enabled, "must pause unapproved tampered job");
        assert!(guarded.jobs[1].enabled, "compliant job-b must keep running unaffected");
        assert!(!guarded.notifications[0].enabled, "unapproved notification escalation stays disabled");

        let audits = db.list_audit_logs(20).unwrap();
        assert!(
            audits.iter().any(|a| a.action == "config.local_escalation_blocked"),
            "must audit blocked local config escalations"
        );
    }

    #[test]
    fn test_b5_unapproved_server_edit_reverts_entire_server_and_corrupted_baseline_quarantines() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = crate::storage::db::Database::open(&dir.path().join("state.db")).unwrap();

        let approved_srv = ServerConfig {
            id: "ops-prod".into(),
            name: "Prod App".into(),
            group: Some("prod".into()),
            tags: Vec::new(),
            ssh: SshConfig {
                host: "10.0.10.5".into(),
                port: 22,
                username: "ops_reader".into(),
                auth_method: AuthMethod::Password,
                private_key_path: None,
                passphrase_ref: None,
                password_ref: Some("vault:ops-prod-pw".into()),
                connect_timeout_secs: 10,
                io_timeout_secs: 30,
                keepalive_interval_secs: 15,
                host_key_policy: Some(HostKeyPolicy::Strict),
                jump_host: None,
            },
            default_path: Some("/srv/app".into()),
            notes: None,
            capabilities: ServerCapabilities {
                allow_diagnostics: true,
                allow_file_write: true,
                allow_file_delete: false,
                allow_remote_exec: false,
                allowed_paths: vec!["/srv/app".into()],
            },
        };

        let mut baseline = AppConfig::default();
        baseline.servers.push(approved_srv.clone());

        // 1. Genuine first startup (no baseline record yet) is NOT quarantined
        let (first_boot, first_diffs) = apply_approved_baseline_guard(&db, &baseline);
        assert!(first_diffs.is_empty());
        assert!(first_boot.baseline_alert().is_none());
        save_approved_security_baseline_checked(&db, &baseline).unwrap();

        // An apparent child may resolve outside its old root. Offline edits must not
        // silently replace the approved root with a previously unseen path.
        let mut child = baseline.clone();
        child.servers[0].capabilities.allowed_paths = vec!["/srv/app/link".into()];
        child.servers[0].default_path = Some("/srv/app/link".into());
        let (guarded, diffs) = apply_approved_baseline_guard(&db, &child);
        assert!(!diffs.is_empty());
        assert_eq!(guarded.servers[0].capabilities, approved_srv.capabilities);
        assert_eq!(guarded.servers[0].default_path, approved_srv.default_path);

        // 2. Unapproved target/auth/jump/policy edit on local TOML must revert the ENTIRE ServerConfig,
        // never applying old allow_file_write/allow_diagnostics onto a new target host or credential!
        let mut tampered = baseline.clone();
        tampered.servers[0].ssh.host = "10.0.99.99".into();
        tampered.servers[0].ssh.username = "attacker_ops".into();
        tampered.servers[0].ssh.password_ref = Some("vault:other-pw".into());
        tampered.servers[0].ssh.host_key_policy = Some(HostKeyPolicy::Tofu);
        tampered.servers.push(ServerConfig {
            id: "ops-injected".into(),
            name: "Injected".into(),
            group: None,
            tags: Vec::new(),
            ssh: tampered.servers[0].ssh.clone(),
            default_path: None,
            notes: None,
            capabilities: ServerCapabilities {
                allow_diagnostics: true,
                allow_file_write: true,
                allow_file_delete: true,
                allow_remote_exec: true,
                allowed_paths: Vec::new(),
            },
        });

        let (guarded, diffs) = apply_approved_baseline_guard(&db, &tampered);
        assert!(!diffs.is_empty());
        assert_eq!(guarded.servers[0].ssh.host, "10.0.10.5");
        assert_eq!(guarded.servers[0].ssh.username, "ops_reader");
        assert_eq!(
            guarded.servers[0].ssh.password_ref.as_deref(),
            Some("vault:ops-prod-pw")
        );
        assert_eq!(
            guarded.servers[0].ssh.host_key_policy,
            Some(HostKeyPolicy::Strict)
        );
        assert!(guarded.servers[0].capabilities.allow_file_write);

        // Injected unapproved server is stripped of elevated capabilities AND suspended
        assert_eq!(
            guarded.servers[1].capabilities,
            ServerCapabilities::default()
        );
        assert!(guarded.suspended_server_reason("ops-injected").is_some());

        // 3. Corrupted baseline JSON must be distinguished from first startup: quarantine & block new saves!
        db.set_schema_meta("approved_config_baseline_json", "{corrupted-json")
            .unwrap();
        let (quarantined, q_diffs) = apply_approved_baseline_guard(&db, &baseline);
        assert!(!q_diffs.is_empty());
        assert!(quarantined.baseline_alert().is_some());
        assert!(quarantined.suspended_server_reason("ops-prod").is_some());
        assert_eq!(
            quarantined.servers[0].capabilities,
            ServerCapabilities::default()
        );
        assert!(
            save_approved_security_baseline_checked(&db, &baseline).is_err(),
            "must block overwriting corrupted baseline without recovery"
        );
    }

    #[test]
    fn test_min_free_disk_mb_default_and_roundtrip() {
        let cfg: AppConfig = toml::from_str(
            r#"
            [general]
            max_concurrent_jobs = 4
            "#,
        )
        .unwrap();
        assert_eq!(cfg.general.max_concurrent_jobs, 4);
        assert_eq!(cfg.general.min_free_disk_mb, 0);

        let cfg2: AppConfig = toml::from_str(
            r#"
            [general]
            max_concurrent_jobs = 2
            min_free_disk_mb = 4096
            "#,
        )
        .unwrap();
        assert_eq!(cfg2.general.max_concurrent_jobs, 2);
        assert_eq!(cfg2.general.min_free_disk_mb, 4096);

        let dir = tempfile::tempdir().unwrap();
        let err = crate::engine::transfer::check_available_disk_space(dir.path(), u64::MAX / 2);
        assert!(err.is_err(), "watermark exceeding available disk space must fail cleanly");
    }
}
