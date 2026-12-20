use crate::config::{AppConfig, HostKeyPolicy, JobConfig};
use crate::engine::transfer::{
    check_available_disk_space, compute_local_file_sha256, verify_or_init_destination_identity,
};
use crate::error::{MavltBackupError, Result};
use crate::security::backup_crypto::{
    decrypt_backup_file, is_encrypted_backup_file, verify_encrypted_backup_streaming,
    BackupRecoveryKey,
};
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::{SecretStoragePosture, SecretStore};
use crate::storage::db::{Database, RecoveryDrillRecord};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Blocking,
    Warning,
    Pass,
    Unverified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckupItem {
    pub id: String,
    pub category: String,
    pub title: String,
    pub status: CheckStatus,
    pub impact: String,
    pub suggestion: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobCheckupSummary {
    pub job_id: String,
    pub job_name: String,
    pub enabled: bool,
    pub last_success_at: Option<String>,
    pub last_verified_at: Option<String>,
    pub last_drill_at: Option<String>,
    pub active_backups: usize,
    pub legacy_plaintext_count: usize,
    pub available_disk_bytes: Option<u64>,
    pub items: Vec<CheckupItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyAlert {
    pub severity: String,
    pub category: String,
    pub target: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityCheckupReport {
    pub checked_at: String,
    pub read_only_note: String,
    pub destructive_ops_paused: bool,
    pub secret_posture: SecretStoragePosture,
    pub global_items: Vec<CheckupItem>,
    pub jobs: Vec<JobCheckupSummary>,
    pub anomalies: Vec<AnomalyAlert>,
}

/// Strictly read-only security checkup:
/// NEVER connects to any remote host and NEVER modifies system permissions or files.
/// Never invents a misleading numeric security score; explicitly marks unprovable items `unverified`.
pub fn run_security_checkup(
    cfg: &AppConfig,
    db: &Database,
    secrets: &SecretStore,
    verifier: &HostKeyVerifier,
) -> SecurityCheckupReport {
    let now = Utc::now();
    let checked_at = now.to_rfc3339();
    let secret_posture = secrets.inspect_storage_posture();
    let destructive_ops_paused = db.is_destructive_ops_paused();
    let known_hosts = verifier.list_known().unwrap_or_default();
    let bindings = db.list_secret_bindings().unwrap_or_default();
    let vault_keys = secrets.list_vault_keys().unwrap_or_default();
    let job_states = db.list_job_states().unwrap_or_default();

    let mut global_items = Vec::new();
    let mut anomalies = Vec::new();

    // 1. Global root SSH policy
    global_items.push(CheckupItem {
        id: "global.root_ssh".into(),
        category: "identity".into(),
        title: "全局禁止 root SSH 策略".into(),
        status: if cfg.security.allow_root_ssh {
            CheckStatus::Warning
        } else {
            CheckStatus::Pass
        },
        impact: if cfg.security.allow_root_ssh {
            "允许配置 root SSH 账号，一旦凭据泄露可能直接危及目标主机全部权限".into()
        } else {
            "默认禁止备份任务和运维主机使用 root 账号".into()
        },
        suggestion: if cfg.security.allow_root_ssh {
            "建议改为专用最小权限只读账号，并在安全中心关闭 allow_root_ssh".into()
        } else {
            "保持关闭状态".into()
        },
        checked_at: checked_at.clone(),
    });

    // 2. Default host key verification policy
    global_items.push(CheckupItem {
        id: "global.host_key_policy".into(),
        category: "transport".into(),
        title: "默认 SSH 主机指纹校验策略".into(),
        status: match cfg.security.default_host_key_policy {
            HostKeyPolicy::Strict => CheckStatus::Pass,
            HostKeyPolicy::Tofu => CheckStatus::Warning,
            HostKeyPolicy::AcceptAny => CheckStatus::Blocking,
        },
        impact: match cfg.security.default_host_key_policy {
            HostKeyPolicy::Strict => "强制核对已固定指纹，可防中间人攻击".into(),
            HostKeyPolicy::Tofu => "首次连接自动信任，存在首次连接被劫持风险".into(),
            HostKeyPolicy::AcceptAny => "完全跳过主机密钥核对，极易遭受中间人窃取凭据与备份".into(),
        },
        suggestion: "生产环境请固定为 strict，并离线核对 ssh-keygen -lf 指纹后录入".into(),
        checked_at: checked_at.clone(),
    });

    // 3. Remote scripts & destructive switches
    global_items.push(CheckupItem {
        id: "global.remote_exec".into(),
        category: "least_privilege".into(),
        title: "全局远程脚本与远端删除开关".into(),
        status: if cfg.security.allow_inline_scripts
            || cfg.security.allow_remote_delete
            || cfg.security.allow_remote_exec
        {
            CheckStatus::Warning
        } else {
            CheckStatus::Pass
        },
        impact: format!(
            "allow_remote_exec={}, allow_inline_scripts={}, allow_remote_delete={}",
            cfg.security.allow_remote_exec,
            cfg.security.allow_inline_scripts,
            cfg.security.allow_remote_delete
        ),
        suggestion: "优先由远端服务器自身 cron 定时导出备份，MavltBackup 仅做只读 SFTP 拉取".into(),
        checked_at: checked_at.clone(),
    });

    // 4. Secret storage backend & unbound vault keys
    let unbound_vault: Vec<&String> = vault_keys
        .iter()
        .filter(|k| !bindings.iter().any(|b| b.name == **k))
        .collect();
    let backend_status = if !unbound_vault.is_empty() {
        CheckStatus::Blocking
    } else if secret_posture.effective_backend_type == "vault_local_key_file" {
        CheckStatus::Warning
    } else {
        CheckStatus::Pass
    };
    global_items.push(CheckupItem {
        id: "global.secret_backend".into(),
        category: "secrets".into(),
        title: format!("凭据存储后端（{}）", secret_posture.effective_backend_type),
        status: backend_status,
        impact: if !unbound_vault.is_empty() {
            format!(
                "{}；检测到 {} 个未绑定用途的本地凭据（默认拒绝使用）",
                secret_posture.risk_note,
                unbound_vault.len()
            )
        } else {
            secret_posture.risk_note.clone()
        },
        suggestion: "优先使用本机系统钥匙串或外部环境变量主密钥，并为每条凭据绑定用途与目标主机"
            .into(),
        checked_at: checked_at.clone(),
    });

    // 4b. Security baseline health & pending SSH private key scope confirmations
    if let Some(alert) = cfg.baseline_alert() {
        global_items.push(CheckupItem {
            id: "global.baseline_health".into(),
            category: "integrity".into(),
            title: "安全基线完整性与读写状态".into(),
            status: CheckStatus::Blocking,
            impact: alert.to_string(),
            suggestion: "请检查数据目录权限与 SQLite 账本完整性，修复后在安全中心或运维主机配置页重新确认配置".into(),
            checked_at: checked_at.clone(),
        });
        anomalies.push(AnomalyAlert {
            severity: "blocking".into(),
            category: "baseline".into(),
            target: "approved_config_baseline_json".into(),
            summary: alert.to_string(),
        });
    }

    let pending_keys = crate::security::authz::collect_pending_ssh_key_authorizations(cfg, db);
    if !pending_keys.is_empty() {
        let has_conflict = pending_keys.iter().any(|p| p.cross_purpose_conflict);
        global_items.push(CheckupItem {
            id: "global.ssh_key_bindings".into(),
            category: "identity".into(),
            title: "SSH 私钥本机用途授权待确认项".into(),
            status: if has_conflict {
                CheckStatus::Blocking
            } else {
                CheckStatus::Warning
            },
            impact: format!(
                "检测到 {} 处配置中的 SSH 私钥尚未在本机登记明确用途范围（禁止自动扩大用途）",
                pending_keys.len()
            ),
            suggestion: pending_keys
                .iter()
                .map(|p| p.suggested_command.as_str())
                .collect::<Vec<_>>()
                .join(" ； "),
            checked_at: checked_at.clone(),
        });
        for p in &pending_keys {
            anomalies.push(AnomalyAlert {
                severity: if p.cross_purpose_conflict {
                    "blocking".into()
                } else {
                    "warning".into()
                },
                category: "ssh_key_authorization".into(),
                target: format!("{}:{}:{}", p.scope, p.item_id, p.role),
                summary: format!(
                    "私钥 '{}' ({}) 尚未在本机明确绑定用途；请执行 `{}`",
                    p.key_path, p.host_port, p.suggested_command
                ),
            });
        }
    }

    // 5. Honest UNVERIFIED boundary items (never faked as pass!)
    global_items.push(CheckupItem {
        id: "global.remote_sftp_perms".into(),
        category: "remote_boundary".into(),
        title: "远端服务器只读 SFTP 账号权限".into(),
        status: CheckStatus::Unverified,
        impact: "客户端无法证明远端 sshd_config 的 ChrootDirectory / internal-sftp -R / 禁转发实际生效情况".into(),
        suggestion: "请由服务器管理员在目标主机执行 `sshd -T -C user=...` 与反向写/越权验收".into(),
        checked_at: checked_at.clone(),
    });
    global_items.push(CheckupItem {
        id: "global.offline_copies".into(),
        category: "recovery".into(),
        title: "离线副本与独立恢复密钥保管".into(),
        status: CheckStatus::Unverified,
        impact: "本机无法自动核实离线加密副本、独立介质及纸质/独立密码库中的恢复密钥是否完好可用"
            .into(),
        suggestion: "定期将加密备份同步至离线或只读独立存储，并在空数据目录演练离线解密".into(),
        checked_at: checked_at.clone(),
    });

    // Per-job checks
    let mut jobs_out = Vec::with_capacity(cfg.jobs.len());
    for job in &cfg.jobs {
        let mut items = Vec::new();
        let st = job_states.iter().find(|s| s.job_id == job.id);
        let active = db.list_active_backups_for_job(&job.id).unwrap_or_default();
        let drills = db
            .list_recovery_drills(Some(&job.id), 1)
            .unwrap_or_default();
        let legacy_plaintext_count = if job.destination.encrypt_local {
            active.iter().filter(|t| !t.encrypted).count()
        } else {
            0
        };
        let last_verified_at = active
            .iter()
            .filter_map(|t| t.last_verified_at.as_deref())
            .max()
            .map(str::to_string);
        let last_drill_at = drills.first().map(|d| d.executed_at.clone());
        let last_success_at = st.and_then(|s| s.last_success_at.clone());

        // Root / Windows Administrator SSH check
        let uses_root = job.ssh.username.trim().eq_ignore_ascii_case("root")
            || job
                .ssh
                .jump_host
                .as_ref()
                .map(|j| j.username.trim().eq_ignore_ascii_case("root"))
                .unwrap_or(false);
        let uses_win_admin = job.os.is_windows()
            && job
                .ssh
                .username
                .trim()
                .eq_ignore_ascii_case("administrator");
        items.push(CheckupItem {
            id: format!("job.{}.root", job.id),
            category: "identity".into(),
            title: "SSH 登录账号最小权限".into(),
            status: if uses_root {
                if cfg.security.allow_root_ssh {
                    CheckStatus::Warning
                } else {
                    CheckStatus::Blocking
                }
            } else if uses_win_admin {
                CheckStatus::Warning
            } else {
                CheckStatus::Pass
            },
            impact: if uses_root {
                "使用 root 账号抓取备份，权限过大".into()
            } else {
                "使用非 root 专用账号".into()
            },
            suggestion: "为每个信任范围配置独立只读 SFTP 账号（如 backup-ro-<scope>）".into(),
            checked_at: checked_at.clone(),
        });

        // Host fingerprint pinned check
        let eff_policy = cfg.effective_host_key_policy(job);
        let pinned = known_hosts
            .iter()
            .any(|k| k.host.eq_ignore_ascii_case(&job.ssh.host) && k.port == job.ssh.port);
        let hk_status = match (eff_policy, pinned) {
            (HostKeyPolicy::AcceptAny, _) => CheckStatus::Blocking,
            (HostKeyPolicy::Strict, false) => CheckStatus::Blocking,
            (HostKeyPolicy::Strict, true) => CheckStatus::Pass,
            (HostKeyPolicy::Tofu, _) => CheckStatus::Warning,
        };
        if eff_policy == HostKeyPolicy::Strict && !pinned {
            anomalies.push(AnomalyAlert {
                severity: "high".into(),
                category: "host_key".into(),
                target: job.id.clone(),
                summary: format!("任务 '{}' 处于 strict 策略但尚未固定主机指纹", job.id),
            });
        }
        items.push(CheckupItem {
            id: format!("job.{}.host_key", job.id),
            category: "transport".into(),
            title: "主机指纹校验与固定状态".into(),
            status: hk_status,
            impact: format!("策略={eff_policy:?}，已固定指纹={pinned}"),
            suggestion: "在安全中心或 CLI 执行 `host-key trust` 离线核对后固定指纹".into(),
            checked_at: checked_at.clone(),
        });

        // Pre-exec script check
        if job.pre_exec.enabled {
            items.push(CheckupItem {
                id: format!("job.{}.pre_exec", job.id),
                category: "scripts".into(),
                title: "抓取前远程脚本".into(),
                status: if !cfg.security.allow_remote_exec {
                    CheckStatus::Blocking
                } else {
                    CheckStatus::Warning
                },
                impact: if !cfg.security.allow_remote_exec {
                    "任务启用了远程脚本但全局 allow_remote_exec=false，该任务已安全暂停".into()
                } else {
                    "启用了远程脚本执行，扩大了备份凭据所需的远端权限".into()
                },
                suggestion: "建议改为服务端 cron 定时导出并关闭 pre_exec".into(),
                checked_at: checked_at.clone(),
            });
        }

        // Encryption & legacy plaintext count
        let enc_status = if job.destination.encrypt_local {
            let key_ok = job
                .destination
                .encryption_key_ref
                .as_deref()
                .map(|r| {
                    crate::security::authz::authorize_secret_ref_for_backup_encryption(db, r)
                        .is_ok()
                })
                .unwrap_or(false);
            if !key_ok {
                CheckStatus::Blocking
            } else if legacy_plaintext_count > 0 {
                CheckStatus::Warning
            } else {
                CheckStatus::Pass
            }
        } else {
            CheckStatus::Warning
        };
        items.push(CheckupItem {
            id: format!("job.{}.encryption", job.id),
            category: "encryption".into(),
            title: "本地备份加密与旧明文副本".into(),
            status: enc_status,
            impact: if !job.destination.encrypt_local {
                "当前以明文落盘，同系统用户或磁盘泄露可直接读取备份内容".into()
            } else if legacy_plaintext_count > 0 {
                format!("已开启流式加密，但本地仍留存 {legacy_plaintext_count} 份历史明文副本（未自动删除）")
            } else {
                "已开启流式 AES-256-GCM 加密，所有新副本均无明文落盘".into()
            },
            suggestion: if job.destination.encrypt_local && legacy_plaintext_count > 0 {
                "请通过迁移预演核对旧明文副本后再受控清理或归档".into()
            } else if !job.destination.encrypt_local {
                "建议用 `backup-key generate` 生成独立恢复密钥并开启本地加密".into()
            } else {
                "确保独立恢复密钥已离线妥善备份".into()
            },
            checked_at: checked_at.clone(),
        });

        // External volume / mountpoint identity check (read-only allow_init=false)
        let mount_res = verify_or_init_destination_identity(db, job, false);
        items.push(CheckupItem {
            id: format!("job.{}.mount", job.id),
            category: "storage".into(),
            title: "目标目录与外置卷挂载身份".into(),
            status: if mount_res.is_ok() {
                CheckStatus::Pass
            } else {
                CheckStatus::Blocking
            },
            impact: mount_res
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "目标目录归属与卷标识正常".into()),
            suggestion: "若使用外置盘，请先确认卷已正确挂载再恢复抓取与清理".into(),
            checked_at: checked_at.clone(),
        });

        // Available disk space check
        let root_path = crate::config::expand_tilde(&job.destination.local_dir);
        let avail_bytes = check_available_disk_space(&root_path, 0).ok();
        let disk_status = match avail_bytes {
            Some(b) if b < 64 * 1024 * 1024 => CheckStatus::Blocking,
            Some(b) if b < 512 * 1024 * 1024 => CheckStatus::Warning,
            Some(_) => CheckStatus::Pass,
            None => CheckStatus::Unverified,
        };
        items.push(CheckupItem {
            id: format!("job.{}.disk_space", job.id),
            category: "storage".into(),
            title: "目标磁盘剩余可用空间".into(),
            status: disk_status,
            impact: match avail_bytes {
                Some(b) => format!("当前可用空间 {} MiB", b / (1024 * 1024)),
                None => "无法读取目标目录剩余容量".into(),
            },
            suggestion: "保持足够余量以避免新备份因空间不足暂停，切勿降低保底份数".into(),
            checked_at: checked_at.clone(),
        });

        // Last success & verification/drill freshness + anomaly aggregation
        let success_overdue = job.enabled
            && last_success_at
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| now - dt.with_timezone(&Utc) > Duration::hours(48))
                .unwrap_or(true);
        if success_overdue {
            anomalies.push(AnomalyAlert {
                severity: "medium".into(),
                category: "backup_overdue".into(),
                target: job.id.clone(),
                summary: format!(
                    "任务 '{}' 超过 48 小时无成功抓取记录（或尚未成功执行）",
                    job.id
                ),
            });
        }
        if let Some(s) = st {
            if s.consecutive_failures >= 2 {
                anomalies.push(AnomalyAlert {
                    severity: "high".into(),
                    category: "repeated_failure".into(),
                    target: job.id.clone(),
                    summary: format!(
                        "任务 '{}' 已连续失败 {} 次，请尽快核查原因",
                        job.id, s.consecutive_failures
                    ),
                });
            }
        }
        // Sudden large size swing between two newest active backups (>50% jump/drop)
        if active.len() >= 2 {
            let s0 = (if active[0].local_size > 0 {
                active[0].local_size
            } else {
                active[0].remote_size
            })
            .max(1) as u64;
            let s1 = (if active[1].local_size > 0 {
                active[1].local_size
            } else {
                active[1].remote_size
            })
            .max(1) as u64;
            let diff = s0.abs_diff(s1);
            if diff * 2 > s1 && diff > 1024 {
                anomalies.push(AnomalyAlert {
                    severity: "medium".into(),
                    category: "size_swing".into(),
                    target: job.id.clone(),
                    summary: format!(
                        "任务 '{}' 最近两份备份体积波动超过 50%（{} -> {} 字节），建议核对来源数据完整性",
                        job.id, s1, s0
                    ),
                });
            }
        }

        let drill_overdue = last_drill_at
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| now - dt.with_timezone(&Utc) > Duration::days(30))
            .unwrap_or(true);
        items.push(CheckupItem {
            id: format!("job.{}.recovery_drill", job.id),
            category: "recovery".into(),
            title: "定期完整性验证与恢复演练".into(),
            status: if active.is_empty() {
                CheckStatus::Unverified
            } else if drill_overdue {
                CheckStatus::Warning
            } else {
                CheckStatus::Pass
            },
            impact: match (&last_drill_at, &last_verified_at) {
                (Some(d), _) => {
                    format!("最近恢复演练：{d}（仅验证文件完整/可解密/试恢复，业务可用性仍未核验）")
                }
                (None, Some(v)) => format!("最近文件校验：{v}，尚未执行隔离目录恢复演练"),
                (None, None) => "尚未执行完整性核验或隔离恢复演练".into(),
            },
            suggestion: "建议至少每 30 天执行一次隔离目录恢复演练，并在业务测试库验证可导入性"
                .into(),
            checked_at: checked_at.clone(),
        });

        items.push(CheckupItem {
            id: format!("job.{}.remote_ro_unverified", job.id),
            category: "remote_boundary".into(),
            title: "远端账号只读权限状态".into(),
            status: CheckStatus::Unverified,
            impact: "客户端无法证明远端 SSH/SFTP 账号是否严格受限于只读 Chroot".into(),
            suggestion: "由远端管理员按 README 只读 SFTP 指南核对 `sshd -T` 与反向写验收".into(),
            checked_at: checked_at.clone(),
        });

        jobs_out.push(JobCheckupSummary {
            job_id: job.id.clone(),
            job_name: job.name.clone(),
            enabled: job.enabled,
            last_success_at,
            last_verified_at,
            last_drill_at,
            active_backups: active.len(),
            legacy_plaintext_count,
            available_disk_bytes: avail_bytes,
            items,
        });
    }

    // Surface any recent unapproved local TOML escalation blocks recorded at startup/reload
    if let Ok(recent_audits) = db.list_audit_logs(50) {
        let blocked_local: Vec<_> = recent_audits
            .iter()
            .filter(|a| a.action == "config.local_escalation_blocked")
            .collect();
        if !blocked_local.is_empty() {
            anomalies.push(AnomalyAlert {
                severity: "high".into(),
                category: "local_config_escalation".into(),
                target: "config.toml".into(),
                summary: format!(
                    "检测到 {} 条通过本地配置文件引入的未经批准高风险权限变更已被自动拦截",
                    blocked_local.len()
                ),
            });
        }
    }

    SecurityCheckupReport {
        checked_at,
        read_only_note: "本次体检严格只读，未连接任何远端主机，未修改系统或文件权限，且对客户端不可证明项保持「未核实」。".into(),
        destructive_ops_paused,
        secret_posture,
        global_items,
        jobs: jobs_out,
        anomalies,
    }
}

/// Runs a safe, isolated backup recovery drill:
/// - Verifies on-disk SHA-256 against ledger
/// - If encrypted, runs streaming decryption check AND decrypts into a brand-new isolated directory
/// - Never overwrites existing files, never executes scripts, never imports into any database
/// - Explicitly distinguishes: file_integrity_ok, decrypt_ok, restore_ok, business_usability="unverified"
pub fn run_recovery_drill(
    db: &Database,
    secrets: &SecretStore,
    job: &JobConfig,
    transfer_id: Option<i64>,
    isolated_parent_dir: &Path,
    override_recovery_key: Option<&BackupRecoveryKey>,
) -> Result<RecoveryDrillRecord> {
    let started = Instant::now();
    let rec = match transfer_id {
        Some(tid) => db
            .get_transfer_by_id(tid)?
            .filter(|t| t.job_id == job.id)
            .ok_or_else(|| {
                MavltBackupError::Validation(format!(
                    "transfer {tid} not found for job '{}'",
                    job.id
                ))
            })?,
        None => db
            .list_active_backups_for_job(&job.id)?
            .into_iter()
            .next()
            .ok_or_else(|| {
                MavltBackupError::Validation(format!(
                    "no active backups found for job '{}'",
                    job.id
                ))
            })?,
    };

    let src_path = Path::new(&rec.local_path);
    // Reject symlinks and verify backup file stays canonically within job.destination.local_dir
    if let Ok(lmeta) = fs::symlink_metadata(src_path) {
        if lmeta.file_type().is_symlink() {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：拒绝将符号链接作为恢复演练源文件".into(),
            ));
        }
    }
    if !src_path.is_file() {
        let drill = db.record_recovery_drill(
            &job.id,
            rec.id,
            started.elapsed().as_millis() as u64,
            0,
            false,
            None,
            false,
            None,
            "恢复演练失败：本地备份文件不存在",
        )?;
        let _ = db.update_transfer_verification(rec.id, "missing");
        return Ok(drill);
    }
    let job_root = crate::config::expand_tilde(&job.destination.local_dir);
    if let (Ok(canon_root), Ok(canon_src)) =
        (fs::canonicalize(&job_root), fs::canonicalize(src_path))
    {
        if !canon_src.starts_with(&canon_root) {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：恢复演练源文件真实路径超出任务本地备份目录边界".into(),
            ));
        }
    }
    if let Ok(parent_meta) = fs::symlink_metadata(isolated_parent_dir) {
        if parent_meta.file_type().is_symlink() {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：恢复演练隔离父目录不能为符号链接".into(),
            ));
        }
    }

    // 1. File SHA-256 integrity check against ledger
    let actual_sha = compute_local_file_sha256(src_path)?;
    let file_integrity_ok = rec
        .sha256
        .as_deref()
        .map(|exp| exp.eq_ignore_ascii_case(&actual_sha))
        .unwrap_or(false);

    // 2. Prepare brand-new private (0700) isolated drill directory (never overwrites existing files!)
    let drill_dir = isolated_parent_dir.join(format!(
        "drill-{}-{}-{}",
        job.id,
        rec.id,
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    crate::platform::create_private_dir_all(&drill_dir)?;

    let raw_name = src_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| format!("backup_{}", rec.id));
    let encrypted = rec.encrypted || is_encrypted_backup_file(src_path).unwrap_or(false);

    let (decrypt_ok, restore_ok, restored_bytes, out_path, summary) = if encrypted {
        let key_res: Result<BackupRecoveryKey> = match override_recovery_key {
            Some(k) => Ok(k.clone()),
            None => {
                let kref = rec
                    .encryption_key_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        job.destination
                            .encryption_key_ref
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .ok_or_else(|| {
                        MavltBackupError::Security("缺少加密备份对应的恢复密钥引用".into())
                    });
                kref.and_then(|r| {
                    let raw = secrets.resolve(r)?;
                    BackupRecoveryKey::parse(raw.expose())
                })
            }
        };
        match key_res {
            Err(e) => (
                Some(false),
                false,
                0u64,
                None,
                format!("无法获取恢复密钥，解密演练失败：{e}"),
            ),
            Ok(key) => match verify_encrypted_backup_streaming(src_path, &key) {
                Err(e) => (
                    Some(false),
                    false,
                    0u64,
                    None,
                    format!("密文分块认证失败（密钥错误或文件损坏）：{e}"),
                ),
                Ok(vinfo) => {
                    let out_name = raw_name.strip_suffix(".mvbenc").unwrap_or(&raw_name);
                    let dst = drill_dir.join(out_name);
                    match decrypt_backup_file(src_path, &dst, &key) {
                        Ok(n) => {
                            let pt_match = rec
                                .plaintext_sha256
                                .as_deref()
                                .map(|exp| exp.eq_ignore_ascii_case(&vinfo.plaintext_sha256))
                                .unwrap_or(true);
                            let ok = file_integrity_ok && pt_match;
                            let note = if ok {
                                "文件完整、可解密、已试恢复到隔离目录（未执行脚本/未导入生产库；业务可用性未核验）".to_string()
                            } else {
                                "密文可解密，但与账本登记摘要不一致，请人工核对".to_string()
                            };
                            (Some(true), ok, n, Some(dst), note)
                        }
                        Err(e) => (
                            Some(false),
                            false,
                            0u64,
                            None,
                            format!("隔离目录解密写入失败：{e}"),
                        ),
                    }
                }
            },
        }
    } else {
        let dst = drill_dir.join(&raw_name);
        if dst.exists() {
            return Err(MavltBackupError::Validation(
                "refusing to overwrite existing drill output file".into(),
            ));
        }
        let copied = fs::copy(src_path, &dst)?;
        let copied_sha = compute_local_file_sha256(&dst)?;
        let ok = file_integrity_ok && copied_sha.eq_ignore_ascii_case(&actual_sha);
        let note = if ok {
            "明文文件完整并已复制到隔离目录试恢复（未执行脚本/未导入生产库；业务可用性未核验）"
                .to_string()
        } else {
            "文件与账本 SHA-256 校验不一致（已损坏或未登记摘要）".to_string()
        };
        (None, ok, copied, Some(dst), note)
    };

    let verify_tag = if restore_ok {
        if encrypted {
            "verified_encrypted"
        } else {
            "verified_sha256"
        }
    } else {
        "drill_failed"
    };
    let _ = db.update_transfer_verification(rec.id, verify_tag);

    let out_str = out_path.as_ref().map(|p: &PathBuf| p.display().to_string());
    db.record_recovery_drill(
        &job.id,
        rec.id,
        started.elapsed().as_millis() as u64,
        restored_bytes,
        file_integrity_ok,
        decrypt_ok,
        restore_ok,
        out_str.as_deref(),
        &summary,
    )
}
