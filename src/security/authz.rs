use crate::config::{AppConfig, JobConfig, ServerConfig, SshConfig};
use crate::error::{MavltBackupError, Result};
use crate::ssh::sftp_ops::normalize_remote_path;
use crate::storage::db::Database;

/// Logical action categories enforced uniformly across all Ops/SFTP endpoints on the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpsAction {
    /// Pure read-only SFTP operations (list, read, stat metadata only, download single file).
    SftpRead,
    /// Read-only remote command execution (metrics, log discovery/read, docker logs, preset diagnose, tail, find, grep, stat extra, streaming tar download).
    RemoteCommandRead,
    /// Remote filesystem write/mutation without deletion (write, upload, mkdir, rename, copy, move, chmod, archive, extract).
    SftpWrite,
    /// Remote filesystem deletion (delete, batch-delete).
    SftpDelete,
    /// Arbitrary script execution or custom diagnostic commands.
    RemoteExec,
}

/// Authorizes an Ops action against an explicitly configured `ServerConfig`, global `SecurityConfig`,
/// and optional `allowed_paths` prefix restrictions. Never trusts frontend UI state.
pub fn authorize_ops_action(
    cfg: &AppConfig,
    srv: &ServerConfig,
    action: OpsAction,
    target_paths: &[&str],
) -> Result<()> {
    if srv.ssh.username.trim().eq_ignore_ascii_case("root") && !cfg.security.allow_root_ssh {
        return Err(MavltBackupError::Security(format!(
            "安全策略已拦截：默认禁止运维主机 '{}' 使用 root 账号连接（请改用最小权限专用账号，或在复核风险后开启 security.allow_root_ssh）",
            srv.id
        )));
    }
    if let Some(ref jh) = srv.ssh.jump_host {
        if jh.username.trim().eq_ignore_ascii_case("root") && !cfg.security.allow_root_ssh {
            return Err(MavltBackupError::Security(format!(
                "安全策略已拦截：默认禁止运维主机 '{}' 跳板机使用 root 账号连接",
                srv.id
            )));
        }
    }

    match action {
        OpsAction::SftpRead => {}
        OpsAction::RemoteCommandRead => {
            if !srv.capabilities.allow_diagnostics {
                return Err(MavltBackupError::Security(format!(
                    "权限不足：运维主机 '{}' 默认处于只读 SFTP 模式，未开启远程诊断/日志/命令查询权限（capabilities.allow_diagnostics = false）",
                    srv.id
                )));
            }
        }
        OpsAction::SftpWrite => {
            if !srv.capabilities.allow_file_write {
                return Err(MavltBackupError::Security(format!(
                    "权限不足：运维主机 '{}' 默认只读，未开启远端文件写入/上传/修改权限（capabilities.allow_file_write = false）",
                    srv.id
                )));
            }
        }
        OpsAction::SftpDelete => {
            if !cfg.security.allow_remote_delete {
                return Err(MavltBackupError::Security(
                    "远端删除总开关未开启：当前处于防误删保护状态，请先在安全中心经二次验证后开启「允许远端删除」总开关".into(),
                ));
            }
            if !srv.capabilities.allow_file_delete {
                return Err(MavltBackupError::Security(format!(
                    "权限不足：运维主机 '{}' 未开启远端删除权限（capabilities.allow_file_delete = false）",
                    srv.id
                )));
            }
        }
        OpsAction::RemoteExec => {
            if !cfg.security.allow_remote_exec {
                return Err(MavltBackupError::Security(
                    "安全策略已拦截：全局远程脚本与命令执行默认关闭（security.allow_remote_exec = false）".into(),
                ));
            }
            if !srv.capabilities.allow_remote_exec {
                return Err(MavltBackupError::Security(format!(
                    "权限不足：运维主机 '{}' 未开启远程脚本/自定义命令执行权限（capabilities.allow_remote_exec = false）",
                    srv.id
                )));
            }
        }
    }

    if !srv.capabilities.allowed_paths.is_empty() && !target_paths.is_empty() {
        let prefixes: Vec<String> = srv
            .capabilities
            .allowed_paths
            .iter()
            .filter_map(|p| normalize_remote_path(p).ok())
            .collect();
        for raw_p in target_paths {
            let trimmed = raw_p.trim();
            if trimmed.is_empty() || trimmed == "." {
                continue;
            }
            let norm = normalize_remote_path(trimmed)?;
            if !is_path_under_any_prefix(&norm, &prefixes) {
                return Err(MavltBackupError::Security(format!(
                    "路径越界：运维主机 '{}' 仅允许访问限定目录范围，已拒绝路径 '{norm}'",
                    srv.id
                )));
            }
        }
    }

    Ok(())
}

/// Ensures backup job remote browsing remains strictly within the job's declared `source.remote_path`.
pub fn authorize_backup_browse_path(job: &JobConfig, requested_path: &str) -> Result<()> {
    let base = normalize_remote_path(&job.source.remote_path)?;
    let req = normalize_remote_path(requested_path)?;
    if req == "." {
        return Ok(());
    }
    if !is_path_under_any_prefix(&req, std::slice::from_ref(&base)) {
        return Err(MavltBackupError::Security(format!(
            "备份身份目录隔离：任务 '{}' 仅允许在声明来源目录 '{base}' 内只读浏览，已拒绝 '{req}'",
            job.id
        )));
    }
    Ok(())
}

/// Enforces secret-reference purpose and host bindings for an SSH connection.
/// Prevents a backup credential from being reused on Ops hosts (or wrong target hosts) and vice versa.
pub fn authorize_secret_ref_for_ssh(
    db: &Database,
    ssh: &SshConfig,
    expected_purpose: &str,
) -> Result<()> {
    let target_host = ssh.host.trim().to_ascii_lowercase();
    let target_host_port = format!("{target_host}:{}", ssh.port);

    for opt_ref in [ssh.password_ref.as_deref(), ssh.passphrase_ref.as_deref()] {
        if let Some(raw_ref) = opt_ref.map(str::trim).filter(|s| !s.is_empty()) {
            verify_single_secret_binding(
                db,
                raw_ref,
                expected_purpose,
                &target_host,
                &target_host_port,
            )?;
        }
    }

    if let Some(ref jh) = ssh.jump_host {
        let jhost = jh.host.trim().to_ascii_lowercase();
        let jhost_port = format!("{jhost}:{}", jh.port);
        for opt_ref in [jh.password_ref.as_deref(), jh.passphrase_ref.as_deref()] {
            if let Some(raw_ref) = opt_ref.map(str::trim).filter(|s| !s.is_empty()) {
                verify_single_secret_binding(
                    db,
                    raw_ref,
                    expected_purpose,
                    &jhost,
                    &jhost_port,
                )?;
            }
        }
    }

    Ok(())
}

/// Authorizes a secret reference intended for local backup encryption / decryption (`purpose = "backup_encryption"`).
pub fn authorize_secret_ref_for_backup_encryption(db: &Database, secret_ref: &str) -> Result<()> {
    let trimmed = secret_ref.trim();
    if trimmed.is_empty() {
        return Err(MavltBackupError::Security(
            "本地备份加密密钥引用不能为空".into(),
        ));
    }
    verify_single_secret_binding(db, trimmed, "backup_encryption", "", "")
}

/// Authorizes a secret reference intended for outbound webhook URL or signing (`purpose = "webhook"`).
pub fn authorize_secret_ref_for_webhook(db: &Database, secret_ref: &str) -> Result<()> {
    let trimmed = secret_ref.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    verify_single_secret_binding(db, trimmed, "webhook", "", "")
}

fn verify_single_secret_binding(
    db: &Database,
    secret_ref: &str,
    expected_purpose: &str,
    host: &str,
    host_port: &str,
) -> Result<()> {
    let name = secret_ref
        .strip_prefix("vault:")
        .or_else(|| secret_ref.strip_prefix("keyring:"))
        .unwrap_or(secret_ref)
        .trim();
    if secret_ref.starts_with("env:") || secret_ref.starts_with("file:") {
        return Ok(());
    }
    let Some(binding) = db.get_secret_binding(name)? else {
        return Err(MavltBackupError::Security(format!(
            "凭据授权校验失败：凭据 '{name}' 尚未完成用途绑定（需要 purpose='{expected_purpose}'），已按默认拒绝策略拦截"
        )));
    };
    if !binding.purpose.eq_ignore_ascii_case(expected_purpose) {
        return Err(MavltBackupError::Security(format!(
            "凭据用途隔离：凭据 '{name}' 绑定用途为 '{}'，禁止用于 '{}' 身份",
            binding.purpose, expected_purpose
        )));
    }
    if !host.is_empty()
        && !binding.allowed_hosts.is_empty()
        && !binding
            .allowed_hosts
            .iter()
            .any(|h| h == host || h == host_port)
    {
        return Err(MavltBackupError::Security(format!(
            "凭据主机隔离：凭据 '{name}' 未授权连接到主机 '{host_port}'"
        )));
    }
    Ok(())
}

/// Validates a backup job's runtime security posture before connecting over SSH/SFTP.
pub fn authorize_backup_job_runtime(
    cfg: &AppConfig,
    db: &Database,
    job: &JobConfig,
) -> Result<()> {
    if job.ssh.username.trim().eq_ignore_ascii_case("root") && !cfg.security.allow_root_ssh {
        return Err(MavltBackupError::Security(format!(
            "安全策略已暂停任务 '{}'：默认禁止使用 root 账号执行备份，请改用专用只读 SFTP 账号或在复核风险后开启 security.allow_root_ssh",
            job.id
        )));
    }
    if let Some(ref jh) = job.ssh.jump_host {
        if jh.username.trim().eq_ignore_ascii_case("root") && !cfg.security.allow_root_ssh {
            return Err(MavltBackupError::Security(format!(
                "安全策略已暂停任务 '{}'：默认禁止跳板机使用 root 账号",
                job.id
            )));
        }
    }
    if job.pre_exec.enabled && !cfg.security.allow_remote_exec {
        return Err(MavltBackupError::Security(format!(
            "安全策略已暂停任务 '{}'：该任务启用了抓取前远程脚本，但当前默认关闭远程脚本执行（allow_remote_exec=false）；请由管理员复核后显式授权启用，或改由服务端 cron 生成备份",
            job.id
        )));
    }
    if job.pre_exec.enabled {
        crate::security::exec_guard::validate_pre_exec_for_job(
            &job.pre_exec,
            Some(&job.source.remote_path),
            &cfg.security,
        )?;
    }
    authorize_secret_ref_for_ssh(db, &job.ssh, "backup")?;
    if job.destination.encrypt_local {
        let key_ref = job
            .destination
            .encryption_key_ref
            .as_deref()
            .map(str::trim)
            .unwrap_or("");
        authorize_secret_ref_for_backup_encryption(db, key_ref)?;
    }
    Ok(())
}

fn is_path_under_any_prefix(path: &str, prefixes: &[String]) -> bool {
    for p in prefixes {
        if p == "/" {
            return true;
        }
        let clean = p.trim_end_matches('/');
        if path == clean || path.starts_with(&format!("{clean}/")) {
            return true;
        }
    }
    false
}
