//! Security change detection, unapproved local-edit escalation diffing, and baseline redaction.

use super::schema::*;
use crate::platform::expand_tilde;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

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

fn jump_host_tuple(
    j: Option<&JumpHostConfig>,
) -> Option<(String, u16, String, u8, String, String, String)> {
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
    if prev.os != next.os {
        reasons.push("变更任务目标服务器操作系统类型".into());
    }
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
    if norm_opt_str(prev.ssh.password_ref.as_deref())
        != norm_opt_str(next.ssh.password_ref.as_deref())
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

    // 3. Destination local_dir or mount-identity guard weakening
    let prev_dir = crate::platform::normalize_lock_dir(&expand_tilde(&prev.destination.local_dir));
    let next_dir = crate::platform::normalize_lock_dir(&expand_tilde(&next.destination.local_dir));
    if prev_dir != next_dir {
        reasons.push("修改本地备份目标目录".into());
    }
    if prev.destination.require_mount_identity && !next.destination.require_mount_identity {
        reasons.push("关闭本地目标目录挂载标识校验（require_mount_identity）".into());
    }

    // 4. Retention weakening / enabling cleanup
    if !prev.retention.enabled && next.retention.enabled {
        reasons.push("开启本地过期自动清理".into());
    }
    if !prev.retention.cleanup_on_failure && next.retention.cleanup_on_failure {
        reasons.push("开启失败后继续自动清理".into());
    }
    if prev.retention.trash_keep_days > 0
        && next.retention.trash_keep_days < prev.retention.trash_keep_days
    {
        reasons.push("缩减或关闭回收站延迟删除保护天数（trash_keep_days）".into());
    }
    if next.retention.enabled {
        if retention_limit_reduced(
            prev.retention.keep_days as u64,
            next.retention.keep_days as u64,
        ) {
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

fn normalized_allowed_roots(os: RemoteOs, paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .filter_map(|p| crate::common::remote_path::normalize_remote_path_for_os(os, p).ok())
        .filter(|p| crate::common::remote_path::is_absolute_remote_path_for_os(os, p))
        .map(|p| {
            if os.is_windows() {
                p.to_ascii_lowercase()
            } else {
                p
            }
        })
        .collect()
}

/// Unified server risk comparison shared by Web save (`upsert_server`) and startup/reload baseline guard.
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
            || next.capabilities.allow_rdp
        {
            reasons.push("新建运维主机即授予非只读能力".into());
        }
        if next.rdp_shared_dir.is_some() {
            reasons.push("新建运维主机启用远程桌面本机共享目录映射".into());
        }
        if next.uses_ssh() {
            if next.ssh.jump_host.is_some()
                || next_eff_target != HostKeyPolicy::Strict
                || next_eff_jump.is_some_and(|p| p != HostKeyPolicy::Strict)
            {
                reasons.push("新建运维主机包含跳板机或非严格主机密钥策略".into());
            }
            if matches!(
                next.ssh.auth_method,
                AuthMethod::PrivateKey | AuthMethod::KeyThenPassword
            ) && !norm_opt_str(next.ssh.private_key_path.as_deref()).is_empty()
            {
                reasons.push("新建运维主机使用本机私钥认证".into());
            }
        }
        return reasons;
    };

    if (!prev.capabilities.allow_diagnostics && next.capabilities.allow_diagnostics)
        || (!prev.capabilities.allow_file_write && next.capabilities.allow_file_write)
        || (!prev.capabilities.allow_file_delete && next.capabilities.allow_file_delete)
        || (!prev.capabilities.allow_remote_exec && next.capabilities.allow_remote_exec)
        || (!prev.capabilities.allow_rdp && next.capabilities.allow_rdp)
    {
        reasons.push("扩大运维主机能力授权".into());
    }

    if prev.os != next.os {
        reasons.push("变更运维主机目标操作系统类型".into());
    }
    if prev.access_mode != next.access_mode {
        reasons.push("变更运维主机接入模式（SSH / RDP 直连）".into());
    }
    if (next.capabilities.allow_rdp || next.uses_direct_rdp())
        && (prev.rdp_port != next.rdp_port
            || !norm_opt_str(prev.rdp_target_host.as_deref())
                .eq_ignore_ascii_case(norm_opt_str(next.rdp_target_host.as_deref()))
            || !norm_opt_str(prev.rdp_domain.as_deref())
                .eq_ignore_ascii_case(norm_opt_str(next.rdp_domain.as_deref()))
            || norm_opt_str(prev.rdp_username.as_deref())
                != norm_opt_str(next.rdp_username.as_deref())
            || norm_opt_str(prev.rdp_password_ref.as_deref())
                != norm_opt_str(next.rdp_password_ref.as_deref())
            || !norm_opt_str(prev.rdp_tls_fingerprint.as_deref())
                .eq_ignore_ascii_case(norm_opt_str(next.rdp_tls_fingerprint.as_deref())))
    {
        reasons.push("变更运维主机远程桌面（RDP）端口、凭据或 TLS 证书指纹".into());
    }
    let prev_shared = prev
        .rdp_shared_dir
        .as_ref()
        .map(|p| crate::platform::normalize_lock_dir(&expand_tilde(p)));
    let next_shared = next
        .rdp_shared_dir
        .as_ref()
        .map(|p| crate::platform::normalize_lock_dir(&expand_tilde(p)));
    if prev_shared != next_shared && next_shared.is_some() {
        reasons.push("配置或变更远程桌面（RDP）映射的本机共享目录".into());
    }

    let prev_roots = normalized_allowed_roots(prev.os, &prev.capabilities.allowed_paths);
    let next_roots = normalized_allowed_roots(next.os, &next.capabilities.allowed_paths);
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

    if !prev
        .ssh
        .host
        .trim()
        .eq_ignore_ascii_case(next.ssh.host.trim())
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
            summary:
                "本地配置文件尝试允许 root SSH（allow_root_ssh），未经管理员确认已阻止自动生效"
                    .into(),
        });
    }
    if baseline.web.password_protection_enabled && !candidate.web.password_protection_enabled {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "web.password_protection_enabled".into(),
            summary: "本地配置文件尝试关闭管理台登录密码保护（web.password_protection_enabled），未经管理员确认已阻止自动生效".into(),
        });
    }
    if baseline.web.bind.trim() != candidate.web.bind.trim() {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "web.bind".into(),
            summary: format!(
                "本地配置文件尝试变更 Web 监听地址（{} -> {}），未经管理员确认已保持原监听地址",
                baseline.web.bind, candidate.web.bind
            ),
        });
    }
    if !baseline.web.allow_remote_management && candidate.web.allow_remote_management {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "web.allow_remote_management".into(),
            summary: "本地配置文件尝试开启远程管理暴露（web.allow_remote_management），未经管理员确认已阻止自动生效".into(),
        });
    }
    if baseline.web.trusted_origins != candidate.web.trusted_origins {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "web.trusted_origins".into(),
            summary: "本地配置文件尝试变更受信任 Origin 列表（web.trusted_origins），未经管理员确认已保持上次获批列表".into(),
        });
    }
    if baseline.web.auto_lock_enabled && !candidate.web.auto_lock_enabled {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "web.auto_lock_enabled".into(),
            summary: "本地配置文件尝试关闭空闲/锁屏自动锁定（web.auto_lock_enabled），未经管理员确认已阻止自动生效".into(),
        });
    }
    if baseline.web.lock_on_refresh && !candidate.web.lock_on_refresh {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "web.lock_on_refresh".into(),
            summary:
                "本地配置文件尝试关闭刷新即锁（web.lock_on_refresh），未经管理员确认已阻止自动生效"
                    .into(),
        });
    }
    if candidate.web.idle_timeout_secs > baseline.web.idle_timeout_secs {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "web.idle_timeout_secs".into(),
            summary: format!(
                "本地配置文件尝试延长空闲锁屏超时（{}s -> {}s），未经管理员确认已保持原值",
                baseline.web.idle_timeout_secs, candidate.web.idle_timeout_secs
            ),
        });
    }
    if candidate.web.session_max_lifetime_secs > baseline.web.session_max_lifetime_secs {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "web.session_max_lifetime_secs".into(),
            summary: format!(
                "本地配置文件尝试延长会话绝对寿命（{}s -> {}s），未经管理员确认已保持原值",
                baseline.web.session_max_lifetime_secs, candidate.web.session_max_lifetime_secs
            ),
        });
    }
    if baseline.security.use_os_keyring && !candidate.security.use_os_keyring {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "security.use_os_keyring".into(),
            summary: "本地配置文件尝试关闭系统钥匙串隔离（security.use_os_keyring），未经管理员确认已阻止自动生效".into(),
        });
    }
    if baseline.security.vault_path != candidate.security.vault_path {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "security.vault_path".into(),
            summary: "本地配置文件尝试修改本地加密凭据库路径（security.vault_path），未经管理员确认已保持原路径".into(),
        });
    }
    if baseline.security.known_hosts_path != candidate.security.known_hosts_path {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "security.known_hosts_path".into(),
            summary: "本地配置文件尝试修改受信任 SSH 指纹文件路径（security.known_hosts_path），未经管理员确认已保持原路径".into(),
        });
    }
    if baseline.security.allowed_script_prefixes != candidate.security.allowed_script_prefixes {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "security.allowed_script_prefixes".into(),
            summary: "本地配置文件尝试修改允许执行的脚本白名单前缀（security.allowed_script_prefixes），未经管理员确认已保持原白名单".into(),
        });
    }
    if baseline.security.vault_master_key_env != candidate.security.vault_master_key_env {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "security.vault_master_key_env".into(),
            summary: "本地配置文件尝试修改凭据库主密钥环境变量名（security.vault_master_key_env），未经管理员确认已保持原值".into(),
        });
    }
    if !baseline.web.behind_trusted_https_proxy && candidate.web.behind_trusted_https_proxy {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "web.behind_trusted_https_proxy".into(),
            summary: "本地配置文件尝试启用反代信任开关（web.behind_trusted_https_proxy），未经管理员确认已阻止自动生效".into(),
        });
    }
    if baseline.general.data_dir != candidate.general.data_dir {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "general.data_dir".into(),
            summary:
                "本地配置文件尝试修改运行数据目录（general.data_dir），未经管理员确认已保持原路径"
                    .into(),
        });
    }
    if baseline.hot_update.release_url.trim() != candidate.hot_update.release_url.trim() {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "hot_update.release_url".into(),
            summary: "本地配置文件尝试修改在线热更新源（hot_update.release_url），未经管理员确认已恢复原更新源".into(),
        });
    }
    for (target, label, prev, next) in [
        (
            "security.step_up_enabled",
            "高危操作二次密码校验总开关",
            baseline.security.step_up_enabled,
            candidate.security.step_up_enabled,
        ),
        (
            "security.step_up_on_file_upload",
            "上传文件二次校验",
            baseline.security.step_up_on_file_upload,
            candidate.security.step_up_on_file_upload,
        ),
        (
            "security.step_up_on_file_write",
            "文件编辑/改权限/解压二次校验",
            baseline.security.step_up_on_file_write,
            candidate.security.step_up_on_file_write,
        ),
        (
            "security.step_up_on_file_delete",
            "远端删除二次校验",
            baseline.security.step_up_on_file_delete,
            candidate.security.step_up_on_file_delete,
        ),
        (
            "security.step_up_on_remote_exec",
            "远程脚本/命令/服务控制二次校验",
            baseline.security.step_up_on_remote_exec,
            candidate.security.step_up_on_remote_exec,
        ),
        (
            "security.step_up_on_settings",
            "系统与配置变更二次校验",
            baseline.security.step_up_on_settings,
            candidate.security.step_up_on_settings,
        ),
        (
            "security.block_rm_wildcard_or_relative",
            "禁止通配符/相对路径批量删除 (rm * / rm -rf .)",
            baseline.security.block_rm_wildcard_or_relative,
            candidate.security.block_rm_wildcard_or_relative,
        ),
    ] {
        if prev && !next {
            diffs.push(ConfigRiskDiff {
                scope: "global_security".into(),
                target: target.into(),
                summary: format!(
                    "本地配置文件尝试关闭「{label}」（{target}），未经管理员确认已阻止自动生效"
                ),
            });
        }
    }
    if host_key_policy_strength(Some(candidate.security.default_host_key_policy))
        < host_key_policy_strength(Some(baseline.security.default_host_key_policy))
    {
        diffs.push(ConfigRiskDiff {
            scope: "global_security".into(),
            target: "security.default_host_key_policy".into(),
            summary: "本地配置文件尝试放宽全局主机密钥校验策略，未经管理员确认已保持原严格策略"
                .into(),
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
                    || p.secret_ref != notif.secret_ref
                    || p.custom_headers != notif.custom_headers
                    || (!p.allow_private_target && notif.allow_private_target)
                    || (!p.include_details && notif.include_details)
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

    let email_escalated = (!baseline.email.enabled && candidate.email.enabled)
        || (candidate.email.enabled
            && (baseline.email.smtp_host != candidate.email.smtp_host
                || baseline.email.smtp_port != candidate.email.smtp_port
                || baseline.email.security != candidate.email.security
                || baseline.email.username != candidate.email.username
                || baseline.email.password_ref != candidate.email.password_ref
                || baseline.email.from != candidate.email.from
                || baseline.email.to != candidate.email.to
                || (!baseline.email.allow_private_target && candidate.email.allow_private_target)
                || (!baseline.email.include_details && candidate.email.include_details)));
    if email_escalated {
        diffs.push(ConfigRiskDiff {
            scope: "email".into(),
            target: "smtp".into(),
            summary:
                "邮箱通知配置通过本地文件新增或修改了外发 SMTP 目标/收件人，未经批准已暂保持关闭"
                    .into(),
        });
    }

    let base_lb_dir = baseline
        .local_backup
        .backup_dir
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| crate::platform::normalize_lock_dir(&expand_tilde(p)));
    let cand_lb_dir = candidate
        .local_backup
        .backup_dir
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| crate::platform::normalize_lock_dir(&expand_tilde(p)));
    let local_backup_weakened = (baseline.local_backup.enabled && !candidate.local_backup.enabled)
        || candidate.local_backup.keep_count < baseline.local_backup.keep_count
        || candidate.local_backup.interval_hours > baseline.local_backup.interval_hours
        || base_lb_dir != cand_lb_dir;
    if local_backup_weakened {
        diffs.push(ConfigRiskDiff {
            scope: "local_backup".into(),
            target: "local_backup".into(),
            summary:
                "本地配置文件尝试关闭或弱化本地配置定时备份策略（或修改备份目录），未经管理员确认已保持上次获批策略"
                    .into(),
        });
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
    if baseline.web.password_protection_enabled {
        safe.web.password_protection_enabled = true;
    }
    if baseline.web.bind.trim() != safe.web.bind.trim() {
        safe.web.bind = baseline.web.bind.clone();
    }
    if !baseline.web.allow_remote_management {
        safe.web.allow_remote_management = false;
    }
    if baseline.web.trusted_origins != safe.web.trusted_origins {
        safe.web.trusted_origins = baseline.web.trusted_origins.clone();
    }
    if baseline.web.auto_lock_enabled {
        safe.web.auto_lock_enabled = true;
    }
    if baseline.web.lock_on_refresh {
        safe.web.lock_on_refresh = true;
    }
    if safe.web.idle_timeout_secs > baseline.web.idle_timeout_secs {
        safe.web.idle_timeout_secs = baseline.web.idle_timeout_secs;
    }
    if safe.web.session_max_lifetime_secs > baseline.web.session_max_lifetime_secs {
        safe.web.session_max_lifetime_secs = baseline.web.session_max_lifetime_secs;
    }
    if baseline.security.use_os_keyring {
        safe.security.use_os_keyring = true;
    }
    if baseline.security.vault_path != safe.security.vault_path {
        safe.security.vault_path = baseline.security.vault_path.clone();
    }
    if baseline.security.known_hosts_path != safe.security.known_hosts_path {
        safe.security.known_hosts_path = baseline.security.known_hosts_path.clone();
    }
    if baseline.security.allowed_script_prefixes != safe.security.allowed_script_prefixes {
        safe.security.allowed_script_prefixes = baseline.security.allowed_script_prefixes.clone();
    }
    if baseline.security.vault_master_key_env != safe.security.vault_master_key_env {
        safe.security.vault_master_key_env = baseline.security.vault_master_key_env.clone();
    }
    if !baseline.web.behind_trusted_https_proxy {
        safe.web.behind_trusted_https_proxy = false;
    }
    if baseline.general.data_dir != safe.general.data_dir {
        safe.general.data_dir = baseline.general.data_dir.clone();
    }
    if baseline.hot_update.release_url.trim() != safe.hot_update.release_url.trim() {
        safe.hot_update.release_url = baseline.hot_update.release_url.clone();
    }
    if baseline.security.step_up_enabled {
        safe.security.step_up_enabled = true;
    }
    if baseline.security.step_up_on_file_upload {
        safe.security.step_up_on_file_upload = true;
    }
    if baseline.security.step_up_on_file_write {
        safe.security.step_up_on_file_write = true;
    }
    if baseline.security.step_up_on_file_delete {
        safe.security.step_up_on_file_delete = true;
    }
    if baseline.security.step_up_on_remote_exec {
        safe.security.step_up_on_remote_exec = true;
    }
    if baseline.security.step_up_on_settings {
        safe.security.step_up_on_settings = true;
    }
    if baseline.security.block_rm_wildcard_or_relative {
        safe.security.block_rm_wildcard_or_relative = true;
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
                // Revert tampered existing job to last approved baseline and pause it.
                *job = prev.clone();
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

    if diffs.iter().any(|d| d.scope == "email") {
        safe.email.enabled = false;
    }

    if diffs.iter().any(|d| d.scope == "local_backup") {
        safe.local_backup = baseline.local_backup.clone();
    }

    (safe, diffs)
}

/// Produces a sanitized copy of `AppConfig` safe to persist as a security-baseline snapshot in
/// SQLite `schema_meta`: replaces raw webhook URLs and custom header values with their SHA-256
/// digests so no embedded tokens or static auth headers are duplicated into the ledger while
/// still detecting any tampering.
pub fn redact_config_for_baseline(cfg: &AppConfig) -> AppConfig {
    use sha2::{Digest, Sha256};
    let mut out = cfg.clone();
    for n in &mut out.notifications {
        let digest = hex::encode(Sha256::digest(n.url.trim().as_bytes()));
        n.url = format!("sha256:{digest}");
        for val in n.custom_headers.values_mut() {
            let trimmed = val.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with("vault:")
                && !trimmed.starts_with("keyring:")
                && !trimmed.starts_with("sha256:")
            {
                let hdigest = hex::encode(Sha256::digest(trimmed.as_bytes()));
                *val = format!("sha256:{hdigest}");
            }
        }
    }
    out
}
