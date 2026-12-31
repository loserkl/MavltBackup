//! Application configuration schema, persistence, semantic validation, and security-change diffing.

mod schema;
mod security_diff;
mod validate;

pub use crate::platform::{expand_tilde, expand_tilde_str};
pub use schema::*;
pub use security_diff::*;
pub use validate::*;

use crate::error::{MavltBackupError, Result};
use crate::platform;
use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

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

    pub fn resolved_local_backup_dir(&self) -> PathBuf {
        self.local_backup
            .backup_dir
            .as_ref()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| expand_tilde(p))
            .unwrap_or_else(|| self.resolved_data_dir().join("config-backups"))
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
                if !self.web.password_protection_enabled {
                    return Err(MavltBackupError::Validation(
                        "web.password_protection_enabled = false is only allowed when web.bind is a loopback address (127.0.0.1 / ::1)".into(),
                    ));
                }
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
            if let Some(ref shared) = srv.rdp_shared_dir {
                validate_safe_rdp_shared_dir_with_config(shared, Some(self)).map_err(|e| {
                    MavltBackupError::Validation(format!(
                        "server '{}' invalid rdp_shared_dir: {e}",
                        srv.id
                    ))
                })?;
            }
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
                crate::security::exec_guard::validate_pre_exec_for_job_os(
                    job.os,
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

        validate_email_config(&self.email)?;
        validate_monitor_config(&self.monitor)?;
        validate_local_backup_config(&self.local_backup)?;
        validate_hot_update_config(&self.hot_update)?;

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
        self.general.runtime_quarantine.baseline_alert.as_deref()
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
            if job.ssh.username.trim().eq_ignore_ascii_case("root") && !self.security.allow_root_ssh
            {
                warnings.push(format!(
                    "备份任务 '{}' 使用 root 账号登录（当前默认禁止 root）；建议改用专用只读 SFTP 账号，或在复核风险后开启 security.allow_root_ssh。",
                    job.id
                ));
            }
        }
        for srv in &self.servers {
            if srv.uses_ssh()
                && srv.ssh.username.trim().eq_ignore_ascii_case("root")
                && !self.security.allow_root_ssh
            {
                warnings.push(format!(
                    "运维主机 '{}' 使用 root 账号登录；建议改用最小权限专用账号。",
                    srv.id
                ));
            }
        }
        warnings
    }

    pub fn sample_toml() -> String {
        include_str!("../../config.example.toml").to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::baseline::{
        apply_approved_baseline_guard, save_approved_security_baseline_checked,
    };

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
            os: RemoteOs::Linux,
            access_mode: ServerAccessMode::Ssh,
            group: Some("Prod".into()),
            tags: vec!["mysql".into()],
            notes: None,
            default_path: Some("/var/backups".into()),
            rdp_port: 3389,
            rdp_target_host: None,
            rdp_domain: None,
            rdp_username: None,
            rdp_password_ref: None,
            rdp_tls_fingerprint: None,
            rdp_shared_dir: None,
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
            os: RemoteOs::Linux,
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
                encryption_key_ref: if encrypt {
                    Some("vault:bk1".into())
                } else {
                    None
                },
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
        assert!(
            diffs.len() >= 3,
            "expected >= 3 security diffs, got {diffs:?}"
        );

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
            on_server_attack: true,
            on_server_anomaly: true,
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
        assert!(
            !guarded.security.allow_remote_exec,
            "must refuse auto-opening allow_remote_exec"
        );
        assert!(
            !guarded.security.allow_remote_delete,
            "must refuse auto-opening allow_remote_delete"
        );
        assert!(
            guarded.jobs[0].destination.encrypt_local,
            "must preserve encryption on tampered job"
        );
        assert!(
            !guarded.jobs[0].enabled,
            "must pause unapproved tampered job"
        );
        assert!(
            guarded.jobs[1].enabled,
            "compliant job-b must keep running unaffected"
        );
        assert!(
            !guarded.notifications[0].enabled,
            "unapproved notification escalation stays disabled"
        );

        let audits = db.list_audit_logs(20).unwrap();
        assert!(
            audits
                .iter()
                .any(|a| a.action == "config.local_escalation_blocked"),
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
            os: RemoteOs::Linux,
            access_mode: ServerAccessMode::Ssh,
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
            rdp_port: 3389,
            rdp_target_host: None,
            rdp_domain: None,
            rdp_username: None,
            rdp_password_ref: None,
            rdp_tls_fingerprint: None,
            rdp_shared_dir: None,
            notes: None,
            capabilities: ServerCapabilities {
                allow_diagnostics: true,
                allow_file_write: true,
                allow_file_delete: false,
                allow_remote_exec: false,
                allow_rdp: false,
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
            os: RemoteOs::Linux,
            access_mode: ServerAccessMode::Ssh,
            group: None,
            tags: Vec::new(),
            ssh: tampered.servers[0].ssh.clone(),
            default_path: None,
            rdp_port: 3389,
            rdp_target_host: None,
            rdp_domain: None,
            rdp_username: None,
            rdp_password_ref: None,
            rdp_tls_fingerprint: None,
            rdp_shared_dir: None,
            notes: None,
            capabilities: ServerCapabilities {
                allow_diagnostics: true,
                allow_file_write: true,
                allow_file_delete: true,
                allow_remote_exec: true,
                allow_rdp: false,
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
        assert!(
            err.is_err(),
            "watermark exceeding available disk space must fail cleanly"
        );
    }

    #[test]
    fn test_email_and_monitor_validation_and_baseline_guard() {
        let mut cfg = AppConfig::default();
        assert!(cfg.validate().is_ok());

        // Plaintext SMTP without allow_private_target is rejected
        cfg.email.enabled = true;
        cfg.email.smtp_host = "smtp.example.com".into();
        cfg.email.security = SmtpSecurity::None;
        cfg.email.from = "a@example.com".into();
        cfg.email.to = vec!["b@example.com".into()];
        assert!(cfg.validate().is_err());

        // CRLF header injection in email rejected
        cfg.email.security = SmtpSecurity::Tls;
        cfg.email.to = vec!["b@example.com\r\nBcc: evil@example.com".into()];
        assert!(cfg.validate().is_err());

        // Valid TLS email & monitor config passes
        cfg.email.to = vec!["b@example.com".into()];
        cfg.monitor.enabled = true;
        cfg.monitor.interval_secs = 3600;
        assert!(cfg.validate().is_ok());

        // Out-of-range monitor interval rejected
        cfg.monitor.interval_secs = 10;
        assert!(cfg.validate().is_err());
        cfg.monitor.interval_secs = 3600;

        // Baseline guard blocks unapproved local TOML enabling/modifying email
        let dir = tempfile::TempDir::new().unwrap();
        let db = crate::storage::db::Database::open(&dir.path().join("email-guard.db")).unwrap();
        let base = AppConfig::default();
        let (_, d0) = apply_approved_baseline_guard(&db, &base);
        assert!(d0.is_empty());

        let (guarded, diffs) = apply_approved_baseline_guard(&db, &cfg);
        assert!(diffs.iter().any(|d| d.scope == "email"));
        assert!(
            !guarded.email.enabled,
            "unapproved local TOML email edit must stay disabled"
        );
    }

    #[test]
    fn test_local_backup_defaults_validation_and_baseline_guard() {
        // Legacy config TOML omitting [local_backup] defaults to daily enabled + keep 14
        let cfg: AppConfig = toml::from_str("[general]\nmax_concurrent_jobs = 2\n").unwrap();
        assert!(cfg.local_backup.enabled);
        assert_eq!(cfg.local_backup.interval_hours, 24);
        assert_eq!(cfg.local_backup.keep_count, 14);
        assert!(cfg.validate().is_ok());

        let mut bad = cfg.clone();
        bad.local_backup.interval_hours = 0;
        assert!(bad.validate().is_err());
        bad.local_backup.interval_hours = 24;
        bad.local_backup.keep_count = 0;
        assert!(bad.validate().is_err());
        bad.local_backup.keep_count = 14;
        bad.local_backup.backup_dir = Some(PathBuf::from("/"));
        assert!(bad.validate().is_err());

        // Baseline guard rejects unapproved local TOML disabling local_backup
        let dir = tempfile::TempDir::new().unwrap();
        let db = crate::storage::db::Database::open(&dir.path().join("lb-guard.db")).unwrap();
        let base = AppConfig::default();
        let (_, d0) = apply_approved_baseline_guard(&db, &base);
        assert!(d0.is_empty());

        let mut tampered = base.clone();
        tampered.local_backup.enabled = false;
        tampered.local_backup.keep_count = 1;
        let (guarded, diffs) = apply_approved_baseline_guard(&db, &tampered);
        assert!(diffs.iter().any(|d| d.scope == "local_backup"));
        assert!(guarded.local_backup.enabled);
        assert_eq!(guarded.local_backup.keep_count, 14);

        // Legacy baseline JSON written before `local_backup` existed MUST load without quarantine
        let mut legacy_val = serde_json::to_value(&base).unwrap();
        legacy_val.as_object_mut().unwrap().remove("local_backup");
        db.set_schema_meta(
            "approved_config_baseline_json",
            &serde_json::to_string(&legacy_val).unwrap(),
        )
        .unwrap();
        let (upgraded, u_diffs) = apply_approved_baseline_guard(&db, &base);
        assert!(u_diffs.is_empty());
        assert!(upgraded.baseline_alert().is_none());
    }

    #[test]
    fn test_pre_exec_max_parallel_default_and_validation() {
        let parsed: PreExecConfig = toml::from_str(
            r#"
            enabled = true
            mode = "per_subdir_script"
            script_name = "backup.sh"
            "#,
        )
        .unwrap();
        assert_eq!(parsed.max_parallel, 1);

        let dir = tempfile::TempDir::new().unwrap();
        let make_job = |max_parallel: usize| JobConfig {
            id: "parallel-job".into(),
            name: "Parallel Job".into(),
            os: RemoteOs::Linux,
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
                host: "10.0.0.2".into(),
                port: 22,
                username: "backup".into(),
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
                mode: SourceMode::Latest,
                remote_path: "/backups".into(),
                pattern: Some("*.sql.gz".into()),
                exclude: vec![],
                exclude_subdirs: vec![],
                latest_count: 1,
                latest_per_subdir: 1,
                max_age_days: 0,
                max_depth: 5,
                stability_wait_secs: 0,
                min_age_secs: 0,
                verify_remote_checksum: ChecksumVerifyMode::Auto,
            },
            destination: DestinationConfig {
                local_dir: dir.path().join("parallel-job"),
                organize_by_date: false,
                preserve_remote_mtime: true,
                write_local_sha256: true,
                bandwidth_limit_kbps: 0,
                resume_partial: true,
                encrypt_local: false,
                encryption_key_ref: None,
                require_mount_identity: false,
            },
            retry: RetryConfig::default(),
            retention: RetentionConfig::default(),
            pre_exec: PreExecConfig {
                enabled: true,
                mode: PreExecMode::PerSubdirScript,
                script_name: Some("backup.sh".into()),
                max_parallel,
                ..Default::default()
            },
        };

        assert!(validate::validate_job(&make_job(1)).is_ok());
        assert!(validate::validate_job(&make_job(8)).is_ok());
        assert!(validate::validate_job(&make_job(0)).is_err());
        assert!(validate::validate_job(&make_job(9)).is_err());
    }
}
