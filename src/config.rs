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

/// A managed SSH server entry for operations telemetry, diagnostics, visual SFTP file management,
/// and 1-click credential reuse across backup jobs.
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
    #[serde(default = "default_stale_part_hours")]
    pub stale_part_hours: u64,
    /// Send native OS desktop notifications when a backup finishes (macOS / Linux / Windows).
    #[serde(default)]
    pub desktop_notifications: bool,
    #[serde(default = "default_true")]
    pub desktop_notify_on_success: bool,
    #[serde(default = "default_true")]
    pub desktop_notify_on_failure: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            log_dir: None,
            log_level: default_log_level(),
            log_format: default_log_format(),
            max_concurrent_jobs: default_max_concurrent_jobs(),
            stale_part_hours: default_stale_part_hours(),
            desktop_notifications: false,
            desktop_notify_on_success: true,
            desktop_notify_on_failure: true,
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
    #[serde(default)]
    pub auth_token_ref: Option<String>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: default_web_bind(),
            auth_token_ref: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    /// Global switch for remote SSH pre_exec scripts (set false to enforce strict read-only SFTP).
    #[serde(default = "default_true")]
    pub allow_remote_exec: bool,
    /// Allow dynamic inline scripts (set false to only permit existing server script_path allowlists).
    #[serde(default = "default_true")]
    pub allow_inline_scripts: bool,
    /// Optional directory allowlist for script_path (e.g. ["/home/data/backup/"]).
    #[serde(default)]
    pub allowed_script_prefixes: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            default_host_key_policy: default_host_key_policy(),
            known_hosts_path: None,
            use_os_keyring: true,
            vault_path: None,
            vault_master_key_env: None,
            allow_remote_exec: true,
            allow_inline_scripts: true,
            allowed_script_prefixes: Vec::new(),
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
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub kind: NotificationKind,
    pub url: String,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
fn default_host_key_policy() -> HostKeyPolicy {
    HostKeyPolicy::Tofu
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
            fs::create_dir_all(parent)?;
        }
        let serialized = toml::to_string_pretty(self)
            .map_err(|e| MavltBackupError::Config(format!("failed to serialize config: {e}")))?;
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, serialized.as_bytes())?;
        platform::harden_file_permissions(&tmp)?;
        fs::rename(&tmp, path)?;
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
            if !addr.ip().is_loopback()
                && self
                    .web
                    .auth_token_ref
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
            {
                return Err(MavltBackupError::Validation(
                    "web.auth_token_ref is REQUIRED when web.bind is not a loopback address (127.0.0.1 / ::1)"
                        .into(),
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
            crate::security::exec_guard::validate_pre_exec_for_job(
                &job.pre_exec,
                Some(&job.source.remote_path),
                &self.security,
            )?;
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

    pub fn sample_toml() -> String {
        include_str!("../config.example.toml").to_string()
    }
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

    // Validate pre_exec syntax & baseline safety rules
    crate::security::exec_guard::validate_pre_exec_for_job(
        &job.pre_exec,
        Some(&job.source.remote_path),
        &SecurityConfig::default(),
    )?;

    // Validate destination
    if job.destination.local_dir.as_os_str().is_empty() {
        return Err(MavltBackupError::Validation(format!(
            "job '{}' destination.local_dir cannot be empty",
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
    fn test_non_loopback_web_requires_auth_token() {
        let mut cfg = AppConfig::default();
        cfg.web.bind = "0.0.0.0:18790".into();
        assert!(cfg.validate().is_err());
        cfg.web.auth_token_ref = Some("env:MAVLTBACKUP_TOKEN".into());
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
                host_key_policy: Some(HostKeyPolicy::Tofu),
                connect_timeout_secs: 20,
                io_timeout_secs: 60,
                keepalive_interval_secs: 15,
                jump_host: None,
            },
        };
        cfg.servers.push(valid_srv.clone());
        assert!(cfg.validate().is_ok());

        // Duplicate ID must fail validation
        cfg.servers.push(valid_srv);
        assert!(cfg.validate().is_err());
    }
}
