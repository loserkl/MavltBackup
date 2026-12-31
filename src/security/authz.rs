use crate::common::posix_path::shell_single_quote;
use crate::common::remote_path::{
    is_absolute_remote_path_for_os, is_canonical_path_within_roots_for_os,
    normalize_remote_path_for_os, parent_remote_path_for_os,
};
use crate::config::{AppConfig, AuthMethod, JobConfig, ServerConfig, SourceMode, SshConfig};
use crate::error::{MavltBackupError, Result};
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
    /// Opening a session-bound local loopback SSH-RDP tunnel (Windows remote desktop).
    RdpTunnel,
}

/// Normalizes a local SSH private key path (`~` expansion + canonicalization if present on disk)
/// so symlinked or `~`-abbreviated paths resolve to the exact same local authorization record.
pub fn normalize_ssh_key_path(raw: &str) -> String {
    let expanded = crate::config::expand_tilde_str(raw.trim());
    if let Ok(canon) = std::fs::canonicalize(&expanded) {
        canon.to_string_lossy().into_owned()
    } else {
        expanded.to_string_lossy().into_owned()
    }
}

fn check_root_ssh_policy(cfg: &AppConfig, ssh: &SshConfig) -> Result<()> {
    if cfg.security.allow_root_ssh {
        return Ok(());
    }
    let role = if ssh.username.trim().eq_ignore_ascii_case("root") {
        "目标服务器"
    } else if ssh
        .jump_host
        .as_deref()
        .is_some_and(|j| j.username.trim().eq_ignore_ascii_case("root"))
    {
        "跳板机"
    } else {
        return Ok(());
    };
    Err(MavltBackupError::Security(format!(
        "安全策略已拦截：{role}的 root 登录已关闭。请使用专用账号，或到「安全中心 → 高风险能力总开关」开启「允许使用 root 连接远端服务器」。"
    )))
}

/// Authorizes an Ops action against an explicitly configured `ServerConfig`, global `SecurityConfig`,
/// and optional `allowed_paths` prefix restrictions. Never trusts frontend UI state.
pub fn authorize_ops_action(
    cfg: &AppConfig,
    srv: &ServerConfig,
    action: OpsAction,
    target_paths: &[&str],
) -> Result<()> {
    if let Some(reason) = cfg.suspended_server_reason(&srv.id) {
        return Err(MavltBackupError::Security(format!(
            "运维主机 '{}' 存在未经批准的本地配置变更或基线异常（{reason}），已暂停使用；请核对后重新保存确认",
            srv.id
        )));
    }
    if srv.uses_ssh() {
        check_root_ssh_policy(cfg, &srv.ssh)?;
    }

    if !srv.uses_ssh() && action != OpsAction::RdpTunnel {
        return Err(MavltBackupError::Validation(format!(
            "主机 '{}' 当前为「远程桌面直连 (RDP)」模式，未配置 OpenSSH；如需文件管理、监控或定时备份，请先在 Windows 安装 OpenSSH 并将主机切换为「SSH + RDP 双模」",
            srv.id
        )));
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
        OpsAction::RdpTunnel => {
            if !srv.os.is_windows() {
                return Err(MavltBackupError::Validation(format!(
                    "运维主机 '{}' 当前类型为 Linux，仅 Windows 服务器支持远程桌面（RDP）",
                    srv.id
                )));
            }
            if !srv.capabilities.allow_rdp && !srv.uses_direct_rdp() {
                return Err(MavltBackupError::Security(format!(
                    "权限不足：运维主机 '{}' 未开启远程桌面（RDP）权限（capabilities.allow_rdp = false）",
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
            .filter_map(|p| normalize_remote_path_for_os(srv.os, p).ok())
            .filter(|p| is_absolute_remote_path_for_os(srv.os, p))
            .collect();
        for raw_p in target_paths {
            let trimmed = raw_p.trim();
            if trimmed.is_empty() || trimmed == "." || trimmed == "~" {
                return Err(MavltBackupError::Security(format!(
                    "目录范围受限：运维主机 '{}' 已启用限定目录，不能直接访问未指定的远端主目录，请指定允许范围内的绝对路径",
                    srv.id
                )));
            }
            let norm = normalize_remote_path_for_os(srv.os, trimmed)?;
            if !is_canonical_path_within_roots_for_os(srv.os, &norm, &prefixes) {
                return Err(MavltBackupError::Security(format!(
                    "路径越界：运维主机 '{}' 仅允许访问限定目录范围，已拒绝路径 '{norm}'",
                    srv.id
                )));
            }
        }
    }

    Ok(())
}

/// Computes the effective allowed root directory for read-only browsing on a saved backup job.
pub fn backup_job_allowed_browse_root(job: &JobConfig) -> Result<String> {
    let base = normalize_remote_path_for_os(job.os, &job.source.remote_path)?;
    if !is_absolute_remote_path_for_os(job.os, &base) {
        return Err(MavltBackupError::Validation(format!(
            "备份任务 '{}' 的远端路径必须为绝对路径",
            job.id
        )));
    }
    if job.source.mode == SourceMode::SingleFile {
        Ok(parent_remote_path_for_os(job.os, &base).unwrap_or_else(|| "/".into()))
    } else {
        Ok(base)
    }
}

/// Ensures backup job remote browsing remains strictly within the job's declared `source.remote_path`.
pub fn authorize_backup_browse_path(job: &JobConfig, requested_path: &str) -> Result<()> {
    let base = backup_job_allowed_browse_root(job)?;
    let req = normalize_remote_path_for_os(job.os, requested_path)?;
    if !is_absolute_remote_path_for_os(job.os, &req) {
        return Err(MavltBackupError::Security(format!(
            "备份身份目录隔离：任务 '{}' 仅允许在声明来源目录 '{base}' 内只读浏览，已拒绝相对或主目录路径",
            job.id
        )));
    }
    if !is_canonical_path_within_roots_for_os(job.os, &req, std::slice::from_ref(&base)) {
        return Err(MavltBackupError::Security(format!(
            "备份身份目录隔离：任务 '{}' 仅允许在声明来源目录 '{base}' 内只读浏览，已拒绝 '{req}'",
            job.id
        )));
    }
    Ok(())
}

fn active_key_for_method(method: AuthMethod, key_path: Option<&str>) -> Option<&str> {
    if matches!(method, AuthMethod::PrivateKey | AuthMethod::KeyThenPassword) {
        key_path.map(str::trim).filter(|s| !s.is_empty())
    } else {
        None
    }
}

fn same_endpoint_and_key(
    (host, port, username): (&str, u16, &str),
    norm_key: &str,
    (prev_host, prev_port, prev_user): (&str, u16, &str),
    prev_method: AuthMethod,
    prev_key: Option<&str>,
) -> bool {
    let Some(pk) = active_key_for_method(prev_method, prev_key) else {
        return false;
    };
    host.trim().eq_ignore_ascii_case(prev_host.trim())
        && port == prev_port
        && username.trim() == prev_user.trim()
        && normalize_ssh_key_path(pk) == norm_key
}

fn config_other_purpose_uses_key(cfg: &AppConfig, norm_key: &str, expected_purpose: &str) -> bool {
    if expected_purpose.eq_ignore_ascii_case("ops") {
        cfg.jobs.iter().any(|j| {
            active_key_for_method(j.ssh.auth_method, j.ssh.private_key_path.as_deref())
                .is_some_and(|k| normalize_ssh_key_path(k) == norm_key)
                || j.ssh.jump_host.as_deref().is_some_and(|jh| {
                    active_key_for_method(jh.auth_method, jh.private_key_path.as_deref())
                        .is_some_and(|k| normalize_ssh_key_path(k) == norm_key)
                })
        })
    } else {
        cfg.servers.iter().any(|s| {
            active_key_for_method(s.ssh.auth_method, s.ssh.private_key_path.as_deref())
                .is_some_and(|k| normalize_ssh_key_path(k) == norm_key)
                || s.ssh.jump_host.as_deref().is_some_and(|jh| {
                    active_key_for_method(jh.auth_method, jh.private_key_path.as_deref())
                        .is_some_and(|k| normalize_ssh_key_path(k) == norm_key)
                })
        })
    }
}

/// Validate references before adding any request-local aliases. A local-only reference can
/// survive an edit only in the same field, for the same endpoint and login.
fn check_local_ssh_refs(
    refs: [&Option<String>; 2],
    previous: Option<[&Option<String>; 2]>,
) -> crate::error::Result<()> {
    for (index, current) in refs.iter().enumerate() {
        let Some(raw) = current.as_deref().map(str::trim) else {
            continue;
        };
        if raw.starts_with("draft:")
            || ((raw.starts_with("env:") || raw.starts_with("file:"))
                && previous.and_then(|old| old[index].as_deref()) != Some(raw))
        {
            return Err(crate::error::MavltBackupError::Security(
                "网页不能新增或转移本机专用凭据引用，请使用独立授权的凭据".into(),
            ));
        }
    }
    Ok(())
}

/// Unified SSH identity & credential/private-key authorization across target and jump host.
/// - Always checks root-SSH policy, secret-reference bindings, and private-key purpose/host bindings.
/// - Never lets a Web-submitted private key path self-authorize (`previous_approved` is `None` for all
///   drafts/new items, and even when editing an existing item, any new key or changed `(host, port, username)`
///   requires an explicit local `ssh_key_bindings` record).
/// - Blocks any cross-purpose reuse (`backup` <-> `ops`) even for legacy unbound keys.
pub fn authorize_ssh_identity(
    cfg: &AppConfig,
    db: &Database,
    ssh: &SshConfig,
    expected_purpose: &str,
    previous_approved: Option<&SshConfig>,
) -> Result<()> {
    check_root_ssh_policy(cfg, ssh)?;

    let old = previous_approved;
    check_local_ssh_refs(
        [&ssh.password_ref, &ssh.passphrase_ref],
        old.filter(|p| p.host == ssh.host && p.port == ssh.port && p.username == ssh.username)
            .map(|p| [&p.password_ref, &p.passphrase_ref]),
    )?;
    if let Some(j) = ssh.jump_host.as_deref() {
        check_local_ssh_refs(
            [&j.password_ref, &j.passphrase_ref],
            old.and_then(|s| s.jump_host.as_deref())
                .filter(|p| p.host == j.host && p.port == j.port && p.username == j.username)
                .map(|p| [&p.password_ref, &p.passphrase_ref]),
        )?;
    }
    authorize_secret_ref_for_ssh(db, ssh, expected_purpose)?;

    if let Some(raw_key) = active_key_for_method(ssh.auth_method, ssh.private_key_path.as_deref()) {
        let preserved_legacy = previous_approved.is_some_and(|prev| {
            same_endpoint_and_key(
                (&ssh.host, ssh.port, &ssh.username),
                &normalize_ssh_key_path(raw_key),
                (&prev.host, prev.port, &prev.username),
                prev.auth_method,
                prev.private_key_path.as_deref(),
            )
        });
        verify_single_ssh_key_binding(
            cfg,
            db,
            raw_key,
            expected_purpose,
            &ssh.host,
            ssh.port,
            preserved_legacy,
        )?;
    }

    if let Some(ref jh) = ssh.jump_host {
        if let Some(raw_jkey) =
            active_key_for_method(jh.auth_method, jh.private_key_path.as_deref())
        {
            let preserved_legacy = previous_approved
                .and_then(|p| p.jump_host.as_deref())
                .is_some_and(|prev_j| {
                    same_endpoint_and_key(
                        (&jh.host, jh.port, &jh.username),
                        &normalize_ssh_key_path(raw_jkey),
                        (&prev_j.host, prev_j.port, &prev_j.username),
                        prev_j.auth_method,
                        prev_j.private_key_path.as_deref(),
                    )
                });
            verify_single_ssh_key_binding(
                cfg,
                db,
                raw_jkey,
                expected_purpose,
                &jh.host,
                jh.port,
                preserved_legacy,
            )?;
        }
    }

    Ok(())
}

fn verify_single_ssh_key_binding(
    cfg: &AppConfig,
    db: &Database,
    raw_key_path: &str,
    expected_purpose: &str,
    raw_host: &str,
    port: u16,
    allow_unshared_legacy_if_unbound: bool,
) -> Result<()> {
    let norm_key = normalize_ssh_key_path(raw_key_path);
    let host = raw_host.trim().to_ascii_lowercase();
    let host_port = format!("{host}:{port}");

    if let Some(binding) = db.get_ssh_key_binding(&norm_key)? {
        if binding.purpose == "revoked" {
            return Err(MavltBackupError::Security(
                "本机已撤销此私钥授权，请重新选择并批准密钥".into(),
            ));
        }
        if !binding.purpose.eq_ignore_ascii_case(expected_purpose) {
            return Err(MavltBackupError::Security(format!(
                "私钥用途隔离：私钥 '{raw_key_path}' 已绑定为 '{}' 用途，禁止用于 '{}' 身份",
                binding.purpose, expected_purpose
            )));
        }
        if !host.is_empty()
            && !binding.allowed_hosts.is_empty()
            && !binding
                .allowed_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&host) || h.eq_ignore_ascii_case(&host_port))
        {
            return Err(MavltBackupError::Security(format!(
                "私钥主机隔离：私钥 '{raw_key_path}' 未授权用于主机 '{host_port}'"
            )));
        }
        return Ok(());
    }

    if config_other_purpose_uses_key(cfg, &norm_key, expected_purpose) {
        return Err(MavltBackupError::Security(format!(
            "私钥身份隔离：私钥 '{raw_key_path}' 同时出现在备份与运维配置中且缺少明确授权绑定，禁止自动扩大用途；请使用独立密钥并在本机执行 `mavltbackup secret bind-key` 明确授权"
        )));
    }

    if allow_unshared_legacy_if_unbound {
        return Ok(());
    }

    let command = key_approval_command(raw_key_path, expected_purpose, &host_port);
    Err(MavltBackupError::Security(format!(
        "新私钥或变更目标尚未获本机授权，请核对私钥和主机后在本机终端执行 `{command}`"
    )))
}

fn key_approval_command(key: &str, purpose: &str, host: &str) -> String {
    format!(
        "mavltbackup secret bind-key {} --purpose {purpose} --host {}",
        shell_single_quote(key),
        shell_single_quote(host),
    )
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PendingKeyAuthorization {
    pub scope: String,
    pub item_id: String,
    pub role: String,
    pub key_path: String,
    pub host_port: String,
    pub cross_purpose_conflict: bool,
    pub suggested_command: String,
}

/// Scans `AppConfig` for legacy SSH private keys lacking explicit `ssh_key_bindings` records,
/// surfacing them as pending confirmation items without silently expanding their scope.
pub fn collect_pending_ssh_key_authorizations(
    cfg: &AppConfig,
    db: &Database,
) -> Vec<PendingKeyAuthorization> {
    let mut out = Vec::new();
    let jobs = cfg.jobs.iter().map(|job| ("backup", &job.id, &job.ssh));
    let servers = cfg
        .servers
        .iter()
        .filter(|srv| srv.uses_ssh())
        .map(|srv| ("ops", &srv.id, &srv.ssh));
    for (purpose, id, ssh) in jobs.chain(servers) {
        let mut inspect = |role: &str, method, path: Option<&str>, host: &str, port| {
            let Some(key) = active_key_for_method(method, path) else {
                return;
            };
            let norm = normalize_ssh_key_path(key);
            if db.get_ssh_key_binding(&norm).ok().flatten().is_some() {
                return;
            }
            let host_port = format!("{}:{port}", host.trim().to_ascii_lowercase());
            out.push(PendingKeyAuthorization {
                scope: purpose.to_string(),
                item_id: id.clone(),
                role: role.to_string(),
                key_path: key.to_string(),
                suggested_command: key_approval_command(key, purpose, &host_port),
                host_port,
                cross_purpose_conflict: config_other_purpose_uses_key(cfg, &norm, purpose),
            });
        };
        inspect(
            "target",
            ssh.auth_method,
            ssh.private_key_path.as_deref(),
            &ssh.host,
            ssh.port,
        );
        if let Some(jump) = ssh.jump_host.as_deref() {
            inspect(
                "jump_host",
                jump.auth_method,
                jump.private_key_path.as_deref(),
                &jump.host,
                jump.port,
            );
        }
    }
    out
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
                verify_single_secret_binding(db, raw_ref, expected_purpose, &jhost, &jhost_port)?;
            }
        }
    }

    Ok(())
}

/// Authorizes an optional dedicated RDP password secret reference on a managed Ops server.
pub fn authorize_secret_ref_for_rdp(db: &Database, srv: &ServerConfig) -> Result<()> {
    let Some(raw_ref) = srv.effective_rdp_password_ref() else {
        return Ok(());
    };
    let host = srv.ssh.host.trim().to_ascii_lowercase();
    let host_port = format!("{host}:{}", srv.rdp_port);
    verify_single_secret_binding(db, raw_ref, "ops", &host, &host_port)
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

/// Authorizes a secret reference intended for outbound SMTP email authentication (`purpose = "email"`).
pub fn authorize_secret_ref_for_email(db: &Database, secret_ref: &str) -> Result<()> {
    let trimmed = secret_ref.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    verify_single_secret_binding(db, trimmed, "email", "", "")
}

/// Authorizes an SMTP email secret reference with optional host:port binding enforcement.
pub fn authorize_secret_ref_for_email_host(
    db: &Database,
    secret_ref: &str,
    smtp_host: &str,
    smtp_port: u16,
) -> Result<()> {
    let trimmed = secret_ref.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let host = smtp_host.trim();
    let host_port = if host.is_empty() {
        String::new()
    } else {
        format!("{host}:{smtp_port}")
    };
    verify_single_secret_binding(db, trimmed, "email", host, &host_port)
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
            .any(|h| h.eq_ignore_ascii_case(host) || h.eq_ignore_ascii_case(host_port))
    {
        return Err(MavltBackupError::Security(format!(
            "凭据主机隔离：凭据 '{name}' 未授权连接到主机 '{host_port}'"
        )));
    }
    Ok(())
}

/// Validates a backup job's runtime security posture before connecting over SSH/SFTP.
pub fn authorize_backup_job_runtime(cfg: &AppConfig, db: &Database, job: &JobConfig) -> Result<()> {
    let prev_saved = cfg.jobs.iter().find(|j| j.id == job.id).map(|j| &j.ssh);
    authorize_ssh_identity(cfg, db, &job.ssh, "backup", prev_saved)?;
    if job.pre_exec.enabled && !cfg.security.allow_remote_exec {
        return Err(MavltBackupError::Security(format!(
            "安全策略已暂停任务 '{}'：该任务启用了抓取前远程脚本，但当前默认关闭远程脚本执行（allow_remote_exec=false）；请由管理员复核后显式授权启用，或改由服务端 cron 生成备份",
            job.id
        )));
    }
    if job.pre_exec.enabled {
        crate::security::exec_guard::validate_pre_exec_for_job_os(
            job.os,
            &job.pre_exec,
            Some(&job.source.remote_path),
            &cfg.security,
        )?;
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{JumpHostConfig, ServerCapabilities};
    use tempfile::TempDir;

    fn sample_ssh(host: &str, port: u16, user: &str, key_path: &str) -> SshConfig {
        SshConfig {
            host: host.to_string(),
            port,
            username: user.to_string(),
            auth_method: AuthMethod::PrivateKey,
            private_key_path: Some(key_path.to_string()),
            passphrase_ref: None,
            password_ref: None,
            connect_timeout_secs: 10,
            io_timeout_secs: 30,
            keepalive_interval_secs: 15,
            host_key_policy: None,
            jump_host: None,
        }
    }

    #[test]
    fn test_b3_private_key_purpose_and_host_isolation_target_and_jump() {
        let dir = TempDir::new().unwrap();
        let db = Database::open(&dir.path().join("state.db")).unwrap();
        let backup_key = dir.path().join("id_ed25519_backup");
        let ops_key = dir.path().join("id_ed25519_ops");
        let jump_key = dir.path().join("id_ed25519_jump");
        std::fs::write(&backup_key, "fake-backup-key").unwrap();
        std::fs::write(&ops_key, "fake-ops-key").unwrap();
        std::fs::write(&jump_key, "fake-jump-key").unwrap();

        let cfg = AppConfig::default();
        let ssh_backup = sample_ssh("10.0.1.10", 22, "bk_reader", &backup_key.to_string_lossy());

        // 1. Unbound private key submitted from Web cannot self-authorize for backup or ops
        assert!(authorize_ssh_identity(&cfg, &db, &ssh_backup, "backup", None).is_err());
        assert!(authorize_ssh_identity(&cfg, &db, &ssh_backup, "ops", None).is_err());

        // 2. Bind backup_key locally for purpose="backup" and host="10.0.1.10:22"
        let norm_bk = normalize_ssh_key_path(&backup_key.to_string_lossy());
        db.upsert_ssh_key_binding(
            &norm_bk,
            &backup_key.to_string_lossy(),
            "backup",
            &["10.0.1.10:22".to_string()],
        )
        .unwrap();

        assert!(authorize_ssh_identity(&cfg, &db, &ssh_backup, "backup", None).is_ok());
        // Cross-purpose (backup key used for ops) MUST fail
        assert!(authorize_ssh_identity(&cfg, &db, &ssh_backup, "ops", None).is_err());
        // Host outside allowed_hosts MUST fail
        let wrong_host = sample_ssh("10.0.1.99", 22, "bk_reader", &backup_key.to_string_lossy());
        assert!(authorize_ssh_identity(&cfg, &db, &wrong_host, "backup", None).is_err());

        // 3. Jump host private key must also carry matching purpose & host binding
        let norm_ops = normalize_ssh_key_path(&ops_key.to_string_lossy());
        db.upsert_ssh_key_binding(
            &norm_ops,
            &ops_key.to_string_lossy(),
            "ops",
            &["10.0.2.20:22".to_string()],
        )
        .unwrap();
        let mut ssh_ops_with_jump =
            sample_ssh("10.0.2.20", 22, "ops_user", &ops_key.to_string_lossy());
        ssh_ops_with_jump.jump_host = Some(Box::new(JumpHostConfig {
            host: "10.0.0.1".into(),
            port: 2222,
            username: "bastion_ops".into(),
            auth_method: AuthMethod::PrivateKey,
            private_key_path: Some(jump_key.to_string_lossy().into_owned()),
            passphrase_ref: None,
            password_ref: None,
            connect_timeout_secs: 10,
            host_key_policy: None,
        }));
        // Unbound jump key rejected
        assert!(authorize_ssh_identity(&cfg, &db, &ssh_ops_with_jump, "ops", None).is_err());

        // Bind jump_key to "backup" -> still rejected for "ops" jump host
        let norm_jump = normalize_ssh_key_path(&jump_key.to_string_lossy());
        db.upsert_ssh_key_binding(
            &norm_jump,
            &jump_key.to_string_lossy(),
            "backup",
            &["10.0.0.1:2222".to_string()],
        )
        .unwrap();
        assert!(authorize_ssh_identity(&cfg, &db, &ssh_ops_with_jump, "ops", None).is_err());

        // Re-bind jump_key to "ops" on "10.0.0.1:2222" -> authorized
        db.upsert_ssh_key_binding(
            &norm_jump,
            &jump_key.to_string_lossy(),
            "ops",
            &["10.0.0.1:2222".to_string()],
        )
        .unwrap();
        assert!(authorize_ssh_identity(&cfg, &db, &ssh_ops_with_jump, "ops", None).is_ok());

        // Removing an approval must not silently turn a saved key into a legacy grant.
        db.revoke_ssh_key_binding(&norm_jump).unwrap();
        assert!(authorize_ssh_identity(
            &cfg,
            &db,
            &ssh_ops_with_jump,
            "ops",
            Some(&ssh_ops_with_jump)
        )
        .is_err());
        assert!(!db
            .list_ssh_key_bindings()
            .unwrap()
            .iter()
            .any(|b| b.key_path_norm == norm_jump));
        db.upsert_ssh_key_binding(&norm_jump, &norm_jump, "ops", &["10.0.0.1:2222".into()])
            .unwrap();
        assert!(authorize_ssh_identity(&cfg, &db, &ssh_ops_with_jump, "ops", None).is_ok());

        let mut local = ssh_backup.clone();
        local.passphrase_ref = Some("env:FIXTURE_ONLY".into());
        assert!(authorize_ssh_identity(&cfg, &db, &local, "backup", None).is_err());
        assert!(authorize_ssh_identity(&cfg, &db, &local, "backup", Some(&local)).is_ok());
        let mut moved = local.clone();
        moved.username = "different".into();
        assert!(authorize_ssh_identity(&cfg, &db, &moved, "backup", Some(&local)).is_err());

        // 4. Legacy unbound key in saved config is surfaced as pending confirmation without auto-expanding
        let legacy_key = dir.path().join("id_legacy_unbound");
        std::fs::write(&legacy_key, "legacy").unwrap();
        let mut legacy_cfg = AppConfig::default();
        legacy_cfg.servers.push(ServerConfig {
            id: "legacy-srv".into(),
            name: "Legacy".into(),
            os: crate::config::RemoteOs::Linux,
            access_mode: crate::config::ServerAccessMode::Ssh,
            group: None,
            tags: Vec::new(),
            ssh: sample_ssh("10.0.3.30", 22, "ops_legacy", &legacy_key.to_string_lossy()),
            default_path: Some("/var/log".into()),
            rdp_port: 3389,
            rdp_target_host: None,
            rdp_domain: None,
            rdp_username: None,
            rdp_password_ref: None,
            rdp_tls_fingerprint: None,
            rdp_shared_dir: None,
            notes: None,
            capabilities: ServerCapabilities::default(),
        });
        let pending = collect_pending_ssh_key_authorizations(&legacy_cfg, &db);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].scope, "ops");
        assert_eq!(pending[0].item_id, "legacy-srv");
        // Cannot reuse legacy unbound ops key on a new host or for backup
        let moved_host = sample_ssh("10.0.3.99", 22, "ops_legacy", &legacy_key.to_string_lossy());
        assert!(authorize_ssh_identity(
            &legacy_cfg,
            &db,
            &moved_host,
            "ops",
            Some(&legacy_cfg.servers[0].ssh),
        )
        .is_err());
    }
}
