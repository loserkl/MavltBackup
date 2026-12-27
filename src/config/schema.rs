//! Configuration schema types, enums, and serde default values.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub use crate::common::remote_path::RemoteOs;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub web: WebConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub local_backup: LocalBackupConfig,
    #[serde(default)]
    pub hot_update: HotUpdateConfig,
    #[serde(default)]
    pub notifications: Vec<NotificationConfig>,
    #[serde(default)]
    pub email: EmailConfig,
    #[serde(default)]
    pub monitor: ServerMonitorConfig,
    #[serde(default)]
    pub servers: Vec<ServerConfig>,
    #[serde(default)]
    pub jobs: Vec<JobConfig>,
}

/// Default-enabled automatic scheduled backup of local configuration, consistent SQLite snapshot,
/// and `known_hosts` into a private (`0700`/`0600`) local snapshot directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalBackupConfig {
    /// Enable automatic scheduled local configuration & database snapshots (default: true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Backup interval in hours (1..=168; default: 24 = once per day).
    #[serde(default = "default_local_backup_interval_hours")]
    pub interval_hours: u32,
    /// Maximum number of recent snapshots to retain (1..=365; default: 14).
    #[serde(default = "default_local_backup_keep_count")]
    pub keep_count: usize,
    /// Optional custom backup directory (defaults to `<data_dir>/config-backups`).
    #[serde(default)]
    pub backup_dir: Option<PathBuf>,
}

impl Default for LocalBackupConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_hours: default_local_backup_interval_hours(),
            keep_count: default_local_backup_keep_count(),
            backup_dir: None,
        }
    }
}

/// Optional HTTPS online UI hot-update configuration.
/// Empty `release_url` disables all outbound update checks by default (zero unexpected egress).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HotUpdateConfig {
    /// GitHub / Gitee Releases page URL, tag URL, or direct `mavltbackup-update.json` HTTPS URL.
    #[serde(default)]
    pub release_url: String,
    /// Automatically check for updates silently after console unlock (default: false).
    #[serde(default)]
    pub auto_check: bool,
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
    /// Allow opening a session-bound local loopback SSH-RDP tunnel (Windows remote desktop access).
    #[serde(default)]
    pub allow_rdp: bool,
    /// Optional path prefixes restricting SFTP access on this Ops host (empty = host account permissions).
    #[serde(default)]
    pub allowed_paths: Vec<String>,
}

/// Connection mode for a managed server.
/// - `Ssh` (default): OpenSSH/SFTP (Linux or Windows with OpenSSH; Windows RDP tunnels over SSH).
/// - `RdpDirect`: Direct native Windows RDP (TCP 3389 / custom port, zero OpenSSH required on target!).
/// - `SshAndRdp`: Both OpenSSH/SFTP (scheduled backups, file browser, monitoring) AND direct RDP desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerAccessMode {
    #[default]
    Ssh,
    RdpDirect,
    SshAndRdp,
}

impl ServerAccessMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::RdpDirect => "rdp_direct",
            Self::SshAndRdp => "ssh_and_rdp",
        }
    }

    pub const fn uses_ssh(self) -> bool {
        !matches!(self, Self::RdpDirect)
    }

    pub const fn uses_direct_rdp(self) -> bool {
        matches!(self, Self::RdpDirect | Self::SshAndRdp)
    }
}

/// A managed server entry for operations telemetry, diagnostics, visual SFTP file management,
/// and/or direct Windows Remote Desktop (RDP) interactive control.
/// Strictly separated from backup jobs: backup jobs never auto-promote into Ops servers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub os: RemoteOs,
    #[serde(default)]
    pub access_mode: ServerAccessMode,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub default_path: Option<String>,
    /// Remote RDP port (defaults to 3389, Windows only — used for direct RDP and SSH-RDP tunnel).
    #[serde(default = "default_rdp_port")]
    pub rdp_port: u16,
    /// Optional RDP target host from the SSH server's perspective in SSH-tunnel mode (defaults to `127.0.0.1`).
    #[serde(default)]
    pub rdp_target_host: Option<String>,
    /// Optional Windows domain or computer name for RDP NLA/CredSSP login (blank for local account).
    #[serde(default)]
    pub rdp_domain: Option<String>,
    /// Optional dedicated Windows username for RDP login (defaults to `ssh.username` when omitted).
    #[serde(default)]
    pub rdp_username: Option<String>,
    /// Optional dedicated secret ref (`keyring:...` or `vault:...`) for RDP password
    /// (falls back to `ssh.password_ref` when omitted).
    #[serde(default)]
    pub rdp_password_ref: Option<String>,
    /// Pinned SHA-256 fingerprint (`SHA256:<64 hex>`) of the remote Windows RDP TLS certificate.
    #[serde(default)]
    pub rdp_tls_fingerprint: Option<String>,
    /// Optional local host directory mapped into the remote Windows desktop via RDPDR drive redirection.
    #[serde(default)]
    pub rdp_shared_dir: Option<PathBuf>,
    pub ssh: SshConfig,
    #[serde(default)]
    pub capabilities: ServerCapabilities,
}

impl ServerConfig {
    /// Returns true when this server has OpenSSH/SFTP configured (`ssh` or `ssh_and_rdp`).
    pub const fn uses_ssh(&self) -> bool {
        self.access_mode.uses_ssh()
    }

    /// Returns true when this Windows server connects directly to TCP `ssh.host:rdp_port` for RDP.
    pub const fn uses_direct_rdp(&self) -> bool {
        self.os.is_windows() && self.access_mode.uses_direct_rdp()
    }

    /// Effective Windows username for RDP authentication (`rdp_username` if set, otherwise `ssh.username`).
    pub fn effective_rdp_username(&self) -> &str {
        self.rdp_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.ssh.username.trim())
    }

    /// Effective SecretStore reference for RDP password (`rdp_password_ref` if set, otherwise `ssh.password_ref`).
    pub fn effective_rdp_password_ref(&self) -> Option<&str> {
        self.rdp_password_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.ssh
                    .password_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }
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
    /// Maximum single-file upload size in MiB for the Web SFTP file manager (0 = unlimited).
    #[serde(default)]
    pub max_upload_mb: u64,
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
            max_upload_mb: 0,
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
    /// Hard absolute session lifetime in seconds (default 28800s = 8 hours).
    #[serde(default = "default_session_max_lifetime_secs")]
    pub session_max_lifetime_secs: u64,
    /// Require admin password login to unlock the embedded Web console (default: true).
    /// May only be disabled for direct loopback (`127.0.0.1`/`::1`) local-only consoles.
    #[serde(default = "default_true")]
    pub password_protection_enabled: bool,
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
            password_protection_enabled: true,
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
    /// Optional directory allowlist for script_path (e.g. ["/var/backups/tenants/"]).
    #[serde(default)]
    pub allowed_script_prefixes: Vec<String>,
    /// Master safety switch for remote SFTP file/folder deletion via Web Console (default: false).
    #[serde(default)]
    pub allow_remote_delete: bool,
    /// Allow configuring `root` as SSH username (default: false; strongly discouraged).
    #[serde(default)]
    pub allow_root_ssh: bool,
    /// Master toggle for secondary password (step-up) confirmation on high-risk operations (default: true).
    /// When set to `false` by the administrator, all secondary password prompts across the console are uniformly disabled
    /// (changing the admin login password itself still requires the current password, and critical root deletes stay blocked).
    #[serde(default = "default_true")]
    pub step_up_enabled: bool,
    /// Require step-up admin password verification when uploading files via Web SFTP (default: false).
    #[serde(default)]
    pub step_up_on_file_upload: bool,
    /// Require step-up verification for routine remote file writes, chmod, and archive extract (default: false).
    #[serde(default)]
    pub step_up_on_file_write: bool,
    /// Require step-up verification when deleting remote files or directories (default: true).
    #[serde(default = "default_true")]
    pub step_up_on_file_delete: bool,
    /// Require step-up verification for remote scripts, terminal shell, and systemd/Docker control (default: true).
    #[serde(default = "default_true")]
    pub step_up_on_remote_exec: bool,
    /// Require step-up verification when changing system, job, server, or notification settings (default: true).
    #[serde(default = "default_true")]
    pub step_up_on_settings: bool,
    /// Block `rm` with wildcards or relative paths (`rm *` / `rm -rf .`) in remote scripts/commands (default: true).
    /// Critical root/system directories (`rm -rf /`, `/etc`, etc.) remain permanently blocked regardless.
    #[serde(default = "default_true")]
    pub block_rm_wildcard_or_relative: bool,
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
            step_up_enabled: true,
            step_up_on_file_upload: false,
            step_up_on_file_write: false,
            step_up_on_file_delete: true,
            step_up_on_remote_exec: true,
            step_up_on_settings: true,
            block_rm_wildcard_or_relative: true,
        }
    }
}

impl SecurityConfig {
    /// Core security mutations (credentials, host keys, SSH key bindings, backup decrypt, unpause).
    pub const fn requires_step_up_for_security_core(&self) -> bool {
        self.step_up_enabled
    }

    pub const fn requires_step_up_for_file_upload(&self) -> bool {
        self.step_up_enabled && self.step_up_on_file_upload
    }

    pub const fn requires_step_up_for_file_write(&self) -> bool {
        self.step_up_enabled && self.step_up_on_file_write
    }

    /// All destructive delete operations (remote files, jobs, servers, retention pruning, webhooks, local snapshots).
    pub const fn requires_step_up_for_delete(&self) -> bool {
        self.step_up_enabled && self.step_up_on_file_delete
    }

    pub const fn requires_step_up_for_remote_exec(&self) -> bool {
        self.step_up_enabled && self.step_up_on_remote_exec
    }

    pub const fn requires_step_up_for_settings(&self) -> bool {
        self.step_up_enabled && self.step_up_on_settings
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
    #[serde(default = "default_true")]
    pub on_server_attack: bool,
    #[serde(default = "default_true")]
    pub on_server_anomaly: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpSecurity {
    /// Implicit TLS (SMTPS, typically port 465). Recommended default.
    #[default]
    Tls,
    /// Explicit TLS upgrade via STARTTLS (typically port 587).
    StartTls,
    /// Plaintext SMTP (allowed ONLY when `allow_private_target = true`).
    None,
}

/// Outbound SMTP email notification configuration for backup failures and server attack/anomaly alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    #[serde(default)]
    pub security: SmtpSecurity,
    #[serde(default)]
    pub username: String,
    /// SecretStore reference for SMTP password / auth code (`keyring:...` or `vault:...`, purpose="email").
    #[serde(default)]
    pub password_ref: Option<String>,
    /// Sender email address (defaults to `username` when empty).
    #[serde(default)]
    pub from: String,
    #[serde(default = "default_email_from_name")]
    pub from_name: String,
    /// Recipient email addresses.
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default = "default_true")]
    pub on_backup_failure: bool,
    #[serde(default = "default_true")]
    pub on_backup_recovery: bool,
    #[serde(default)]
    pub on_backup_success: bool,
    #[serde(default = "default_true")]
    pub on_retention_error: bool,
    #[serde(default = "default_true")]
    pub on_server_attack: bool,
    #[serde(default = "default_true")]
    pub on_server_anomaly: bool,
    #[serde(default = "default_true")]
    pub on_server_recovery: bool,
    #[serde(default = "default_email_timeout_secs")]
    pub timeout_secs: u64,
    /// Explicit opt-in to connect to a private/loopback SMTP relay (default: false, anti-SSRF).
    #[serde(default)]
    pub allow_private_target: bool,
    /// Include job/server details and attack indicators in email body (default: true; secrets are still redacted).
    #[serde(default = "default_true")]
    pub include_details: bool,
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            smtp_host: String::new(),
            smtp_port: default_smtp_port(),
            security: SmtpSecurity::Tls,
            username: String::new(),
            password_ref: None,
            from: String::new(),
            from_name: default_email_from_name(),
            to: Vec::new(),
            on_backup_failure: true,
            on_backup_recovery: true,
            on_backup_success: false,
            on_retention_error: true,
            on_server_attack: true,
            on_server_anomaly: true,
            on_server_recovery: true,
            timeout_secs: default_email_timeout_secs(),
            allow_private_target: false,
            include_details: true,
        }
    }
}

/// Periodic background server status & anti-attack patrol configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerMonitorConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Polling interval in seconds (60..=86400; default 300s = 5 min; supports minutes or hours in UI).
    #[serde(default = "default_monitor_interval_secs")]
    pub interval_secs: u64,
    /// Anti-spam cooldown per `(server_id, alert_code)` in seconds (default 1800s = 30 min).
    #[serde(default = "default_monitor_cooldown_secs")]
    pub cooldown_secs: u64,
    #[serde(default = "default_true")]
    pub notify_on_attack: bool,
    #[serde(default = "default_true")]
    pub notify_on_anomaly: bool,
    #[serde(default = "default_true")]
    pub notify_on_unreachable: bool,
    #[serde(default = "default_true")]
    pub notify_on_recovery: bool,
    /// When true, also notify on `warn`-level alerts; default false notifies on `err` (high-confidence attacks/critical issues).
    #[serde(default)]
    pub include_warn_alerts: bool,
    /// Optional explicit subset of managed server IDs to patrol (empty = all servers with `capabilities.allow_diagnostics = true`).
    #[serde(default)]
    pub server_ids: Vec<String>,
    #[serde(default = "default_ssh_fail_24h_threshold")]
    pub ssh_fail_24h_threshold: u32,
    #[serde(default = "default_ssh_fail_ip_threshold")]
    pub ssh_fail_ip_threshold: u32,
    #[serde(default = "default_ssh_fail_delta_threshold")]
    pub ssh_fail_delta_threshold: u32,
    #[serde(default = "default_syn_recv_threshold")]
    pub syn_recv_threshold: u32,
    #[serde(default = "default_conn_per_ip_threshold")]
    pub conn_per_ip_threshold: u32,
    #[serde(default = "default_cpu_threshold_pct")]
    pub cpu_threshold_pct: f64,
    #[serde(default = "default_mem_threshold_pct")]
    pub mem_threshold_pct: f64,
    #[serde(default = "default_disk_threshold_pct")]
    pub disk_threshold_pct: u32,
}

impl Default for ServerMonitorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: default_monitor_interval_secs(),
            cooldown_secs: default_monitor_cooldown_secs(),
            notify_on_attack: true,
            notify_on_anomaly: true,
            notify_on_unreachable: true,
            notify_on_recovery: true,
            include_warn_alerts: false,
            server_ids: Vec::new(),
            ssh_fail_24h_threshold: default_ssh_fail_24h_threshold(),
            ssh_fail_ip_threshold: default_ssh_fail_ip_threshold(),
            ssh_fail_delta_threshold: default_ssh_fail_delta_threshold(),
            syn_recv_threshold: default_syn_recv_threshold(),
            conn_per_ip_threshold: default_conn_per_ip_threshold(),
            cpu_threshold_pct: default_cpu_threshold_pct(),
            mem_threshold_pct: default_mem_threshold_pct(),
            disk_threshold_pct: default_disk_threshold_pct(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub os: RemoteOs,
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
    /// Maximum concurrent tenant scripts in `per_subdir_script` mode (1 = sequential default, max 8).
    #[serde(default = "default_pre_exec_max_parallel")]
    pub max_parallel: usize,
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
            max_parallel: default_pre_exec_max_parallel(),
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
fn default_local_backup_interval_hours() -> u32 {
    24
}
fn default_local_backup_keep_count() -> usize {
    14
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
    28_800
}
fn default_host_key_policy() -> HostKeyPolicy {
    HostKeyPolicy::Strict
}
fn default_notify_timeout_secs() -> u64 {
    15
}
fn default_smtp_port() -> u16 {
    465
}
fn default_email_from_name() -> String {
    "MavltBackup 告警中心".to_string()
}
fn default_email_timeout_secs() -> u64 {
    20
}
fn default_monitor_interval_secs() -> u64 {
    300
}
fn default_monitor_cooldown_secs() -> u64 {
    1800
}
fn default_ssh_fail_24h_threshold() -> u32 {
    200
}
fn default_ssh_fail_ip_threshold() -> u32 {
    60
}
fn default_ssh_fail_delta_threshold() -> u32 {
    30
}
fn default_syn_recv_threshold() -> u32 {
    300
}
fn default_conn_per_ip_threshold() -> u32 {
    200
}
fn default_cpu_threshold_pct() -> f64 {
    90.0
}
fn default_mem_threshold_pct() -> f64 {
    92.0
}
fn default_disk_threshold_pct() -> u32 {
    92
}
fn default_timezone_mode() -> TimezoneMode {
    TimezoneMode::Local
}
fn default_ssh_port() -> u16 {
    22
}
fn default_rdp_port() -> u16 {
    3389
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
fn default_pre_exec_max_parallel() -> usize {
    1
}
