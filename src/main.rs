use clap::Parser;
use mavltbackup::cli::{
    AdminCommands, AdminRecoveryMethod, BackupKeyCommands, Cli, Commands, HostKeyCommands,
    HotUpdateCommands, LocalBackupCommands, SecretCommands, ServiceCommands,
};
use mavltbackup::config::AppConfig;
use mavltbackup::engine::retention::run_retention_checked;
use mavltbackup::error::{MavltBackupError, Result};
use mavltbackup::notify::AlertPayload;
use mavltbackup::platform;
use mavltbackup::security::admin_auth::{AdminAuthState, AdminAuthStore};
use mavltbackup::security::authz::{
    authorize_secret_ref_for_backup_encryption, authorize_secret_ref_for_ssh,
    authorize_secret_ref_for_webhook,
};
use mavltbackup::security::backup_crypto::{decrypt_backup_file, BackupRecoveryKey};
use mavltbackup::security::secrets::{SecretBackend, SecretString};
use mavltbackup::services::checkup::{run_recovery_drill, run_security_checkup};
use mavltbackup::ssh::client::{probe_host_key, test_connection};
use mavltbackup::{
    init_logging, resolve_config_path, run_daemon_inner, write_starter_config, RuntimeContext,
};
use std::io::BufRead;
use std::path::Path;
use std::process::ExitCode;
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let config_path = resolve_config_path(cli.config);

    match dispatch(cli.command, &config_path, cli.admin_password_stdin).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn read_secret_lines_from_stdin(count: usize) -> Result<Vec<String>> {
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let mut line = String::new();
        let n = lock.read_line(&mut line).map_err(|e| {
            MavltBackupError::Security(format!(
                "failed reading secret line {} from stdin: {e}",
                idx + 1
            ))
        })?;
        if n == 0 {
            return Err(MavltBackupError::Security(format!(
                "stdin 缺少第 {} 行凭据输入（拒绝静默回退）",
                idx + 1
            )));
        }
        out.push(line.trim_end_matches(&['\r', '\n'][..]).to_string());
    }
    Ok(out)
}

fn read_secret_line(prompt: &str, from_stdin: bool) -> Result<String> {
    if from_stdin {
        let mut line = String::new();
        let stdin = std::io::stdin();
        let mut lock = stdin.lock();
        lock.read_line(&mut line).map_err(|e| {
            MavltBackupError::Security(format!("failed reading password from stdin: {e}"))
        })?;
        Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
    } else {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            return Err(MavltBackupError::Security(
                "非交互终端执行管理命令时未提供管理员密码（请使用 --admin-password-stdin 或在交互终端运行）".into(),
            ));
        }
        rpassword::prompt_password(prompt).map_err(|e| {
            MavltBackupError::Security(format!("interactive password prompt failed: {e}"))
        })
    }
}

/// Authorizes every human management CLI invocation once via the independent Argon2id admin password.
/// Never reads cached tokens or bypasses authentication.
fn authorize_cli_admin(
    ctx: &RuntimeContext,
    password_stdin: bool,
    action: &str,
    target: &str,
) -> Result<()> {
    match ctx.admin_auth.state() {
        AdminAuthState::Uninitialized => {
            return Err(MavltBackupError::Security(
                "尚未初始化独立管理员密码，请先运行 `mavltbackup admin init` 完成本机初始化".into(),
            ));
        }
        AdminAuthState::Corrupted(reason) => {
            return Err(MavltBackupError::Security(format!(
                "管理员认证资料不可用（{reason}），已拒绝执行管理命令，请运行 `mavltbackup admin reset-password` 恢复"
            )));
        }
        AdminAuthState::Ready { .. } => {}
    }

    let pwd = read_secret_line("MarkBackup 管理员密码: ", password_stdin)?;
    match ctx.admin_auth.verify_password_sync(&pwd) {
        Ok(_) => {
            let _ = ctx
                .db
                .record_audit("cli", "password", action, target, "success", None);
            Ok(())
        }
        Err(e) => {
            let _ = ctx.db.record_audit(
                "cli",
                "password",
                action,
                target,
                "denied",
                Some(&e.to_string()),
            );
            Err(e)
        }
    }
}

fn verify_local_data_dir_owner(data_dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if data_dir.exists() {
            let meta = std::fs::metadata(data_dir)?;
            let dir_uid = meta.uid();
            // Direct POSIX syscall (zero subprocess / PATH dependency, strictly fail-closed)
            let cur_uid = unsafe { libc::geteuid() };
            if cur_uid != dir_uid {
                return Err(MavltBackupError::Security(format!(
                    "本地所有权校验失败：数据目录所有者 UID={dir_uid} 与当前用户 UID={cur_uid} 不一致"
                )));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = data_dir;
    }
    Ok(())
}

async fn dispatch(command: Commands, config_path: &Path, admin_password_stdin: bool) -> Result<()> {
    match command {
        Commands::Init { force } => {
            write_starter_config(config_path, force)?;
            println!(
                "Created starter configuration at: {}",
                config_path.display()
            );
            println!("Next steps:");
            println!("  1. Initialize independent admin password: mavltbackup admin init");
            println!("  2. Store SSH credentials securely: mavltbackup secret set <name> --purpose backup");
            println!("  3. Pin SSH host key fingerprint: mavltbackup host-key trust <host>");
            println!("  4. Edit {} and enable your jobs", config_path.display());
            println!("  5. Validate: mavltbackup validate");
            println!("  6. Run daemon: mavltbackup daemon");
            Ok(())
        }

        Commands::InitWinScript {
            port,
            allowed_ip,
            user,
            create_user,
            public_key,
            backup_dir,
            enable_rdp_tunnel,
        } => {
            let script = mavltbackup::ssh::win_setup_script::generate_windows_setup_script(
                &mavltbackup::ssh::win_setup_script::WindowsSetupScriptOptions {
                    ssh_port: port,
                    allowed_client_ip: allowed_ip,
                    username: user,
                    create_user,
                    public_key,
                    backup_dir,
                    enable_rdp_tunnel,
                    set_powershell_default: true,
                },
            )?;
            print!("{script}");
            Ok(())
        }

        Commands::HotUpdate { action } => {
            let cfg = AppConfig::load(config_path).unwrap_or_default();
            let data_dir = cfg.resolved_data_dir();
            let svc = mavltbackup::services::hot_update::HotUpdateService::new(data_dir);
            match action {
                HotUpdateCommands::Status => {
                    let st = svc.status(&cfg.hot_update);
                    println!("Core version:       v{}", st.core_version);
                    println!("Effective version:  v{}", st.effective_version);
                    println!("Hot overlay active: {}", st.hot_active);
                    println!("Ed25519 enforced:   {}", st.signature_enforced);
                    if let Some(ver) = st.active_version {
                        println!("Overlay version:    v{ver}");
                    }
                    if let Some(sha) = st.active_sha256 {
                        println!("Overlay SHA-256:    {sha}");
                    }
                    Ok(())
                }
                HotUpdateCommands::Rollback => {
                    svc.rollback().map_err(MavltBackupError::Config)?;
                    println!("已离线回滚 Web UI 热更新覆盖层，恢复为内置编译界面（如后台服务运行中，重启服务或刷新页面生效）。");
                    Ok(())
                }
            }
        }

        Commands::Admin { action } => {
            let cfg = AppConfig::load(config_path).unwrap_or_default();
            let data_dir = cfg.resolved_data_dir();
            platform::harden_dir_permissions(&data_dir)?;
            let store = AdminAuthStore::in_data_dir(&data_dir);
            match action {
                AdminCommands::Init { pairing_code } => {
                    verify_local_data_dir_owner(&data_dir)?;
                    if pairing_code {
                        let (code, expires) = store.create_pairing_code()?;
                        println!(
                            "已生成一次性本机初始化配对码（仅本机回环有效，使用后立即作废）："
                        );
                        println!("  配对码: {code}");
                        println!("  有效期至: {}", expires.to_rfc3339());
                        println!("请在浏览器打开本地管理台输入配对码并设置独立管理密码。");
                        return Ok(());
                    }
                    let pwd = read_secret_line(
                        "请设置独立管理密码（至少 10 位，独立于系统/SSH/凭据库密码）: ",
                        admin_password_stdin,
                    )?;
                    if !admin_password_stdin {
                        let confirm = read_secret_line("请再次输入管理密码以确认: ", false)?;
                        if pwd != confirm {
                            return Err(MavltBackupError::Validation(
                                "两次输入的管理密码不一致".into(),
                            ));
                        }
                    }
                    let init_out = store.init_password_local(&pwd)?;
                    if let Ok(db) =
                        mavltbackup::storage::db::Database::open(&cfg.resolved_db_path())
                    {
                        let _ = db.record_audit(
                            "local_owner",
                            "cli_init",
                            "admin.init",
                            "admin_auth",
                            "success",
                            Some("initialized independent Argon2id admin password and single-use offline recovery code"),
                        );
                    }
                    println!(
                        "独立管理员密码初始化完成（已使用 Argon2id 加盐哈希并设为 0600 权限）。"
                    );
                    println!();
                    println!("================================================================");
                    println!("  一次性离线管理恢复码（仅显示此一次，请立即离线抄录妥善保存）：");
                    println!("  {}", init_out.recovery_code);
                    println!("================================================================");
                    println!("注意：此恢复码仅用于恢复管理台密码（与备份文件解密密钥 MVB-RK1-... 完全分离），使用一次后自动轮换作废。");
                    Ok(())
                }
                AdminCommands::ResetPassword { method } => {
                    verify_local_data_dir_owner(&data_dir)?;
                    let method_label = match method {
                        AdminRecoveryMethod::RecoveryCode => "recovery_code",
                        AdminRecoveryMethod::CurrentPassword => "current_password",
                    };
                    let res = match method {
                        AdminRecoveryMethod::RecoveryCode => {
                            let (rec_code, new_pwd) = if admin_password_stdin {
                                let lines = read_secret_lines_from_stdin(2)?;
                                (lines[0].clone(), lines[1].clone())
                            } else {
                                let code = read_secret_line(
                                    "请输入一次性离线管理恢复码 (MVB-ADMIN-RK1-...): ",
                                    false,
                                )?;
                                let np = read_secret_line(
                                    "请输入新的独立管理密码（至少 10 位）: ",
                                    false,
                                )?;
                                let np2 = read_secret_line("请再次输入新管理密码以确认: ", false)?;
                                if np != np2 {
                                    return Err(MavltBackupError::Validation(
                                        "两次输入的新密码不一致".into(),
                                    ));
                                }
                                (code, np)
                            };
                            store.recover_password_with_recovery_code(&rec_code, &new_pwd)
                        }
                        AdminRecoveryMethod::CurrentPassword => {
                            let (cur_pwd, new_pwd) = if admin_password_stdin {
                                let lines = read_secret_lines_from_stdin(2)?;
                                (lines[0].clone(), lines[1].clone())
                            } else {
                                let cur = read_secret_line("请输入当前管理密码: ", false)?;
                                let np = read_secret_line(
                                    "请输入新的独立管理密码（至少 10 位）: ",
                                    false,
                                )?;
                                let np2 = read_secret_line("请再次输入新管理密码以确认: ", false)?;
                                if np != np2 {
                                    return Err(MavltBackupError::Validation(
                                        "两次输入的新密码不一致".into(),
                                    ));
                                }
                                (cur, np)
                            };
                            store.recover_password_with_current_password(&cur_pwd, &new_pwd)
                        }
                    };
                    match res {
                        Ok(out) => {
                            if let Ok(db) =
                                mavltbackup::storage::db::Database::open(&cfg.resolved_db_path())
                            {
                                let _ = db.record_audit(
                                    "local_owner",
                                    method_label,
                                    "admin.reset_password",
                                    "admin_auth",
                                    "success",
                                    Some(&format!(
                                        "verified recovery via {method_label}, epoch={}, old sessions revoked",
                                        out.auth_epoch
                                    )),
                                );
                            }
                            println!(
                                "管理员密码已通过主动身份验证完成重置（epoch={}），全部旧会话已失效。",
                                out.auth_epoch
                            );
                            println!();
                            println!(
                                "================================================================"
                            );
                            println!("  新一次性离线管理恢复码（旧恢复码已作废，仅显示此一次）：");
                            println!("  {}", out.recovery_code);
                            println!(
                                "================================================================"
                            );
                            println!("提示：独立的备份文件解密密钥（MVB-RK1-...）不受本次管理密码重置影响。");
                            Ok(())
                        }
                        Err(e) => {
                            if let Ok(db) =
                                mavltbackup::storage::db::Database::open(&cfg.resolved_db_path())
                            {
                                let _ = db.record_audit(
                                    "local_owner",
                                    method_label,
                                    "admin.reset_password",
                                    "admin_auth",
                                    "denied",
                                    Some(&e.to_string()),
                                );
                            }
                            Err(e)
                        }
                    }
                }
                AdminCommands::RotateRecoveryCode => {
                    verify_local_data_dir_owner(&data_dir)?;
                    let cur = read_secret_line(
                        "请输入当前管理密码以轮换离线管理恢复码: ",
                        admin_password_stdin,
                    )?;
                    let new_code = store.rotate_recovery_code_with_password(&cur)?;
                    if let Ok(db) =
                        mavltbackup::storage::db::Database::open(&cfg.resolved_db_path())
                    {
                        let _ = db.record_audit(
                            "local_owner",
                            "password",
                            "admin.rotate_recovery_code",
                            "admin_auth",
                            "success",
                            Some("rotated single-use offline admin recovery code"),
                        );
                    }
                    println!("已轮换一次性离线管理恢复码（旧码立即作废，仅显示此一次）：");
                    println!("  {new_code}");
                    Ok(())
                }
                AdminCommands::LockAll => {
                    let ctx = RuntimeContext::build(cfg)?;
                    authorize_cli_admin(&ctx, admin_password_stdin, "cli.admin.lock_all", "all")?;
                    // Bump auth_epoch via password-verified recovery code rotation or epoch bump?
                    // Note: rotate_recovery_code_with_password keeps recovery code fresh; here we bump
                    // auth_epoch cleanly by re-saving with current password if desired, or notify admin.
                    let epoch = store.bump_auth_epoch_verified()?;
                    let _ = ctx.db.record_audit(
                        "admin",
                        "cli_password",
                        "admin.lock_all",
                        "all_sessions",
                        "success",
                        Some(&format!(
                            "bumped auth_epoch={epoch}; all Web sessions will be revoked"
                        )),
                    );
                    println!(
                        "已触发全部管理会话锁定（auth_epoch={epoch}）：运行中的 Web 控制台会话、未完成挑战与事件流将立即撤销；已授权的后台定时只读备份将继续运行。"
                    );
                    Ok(())
                }
                AdminCommands::PauseOps { enable, disable } => {
                    let ctx = RuntimeContext::build(cfg)?;
                    if enable == disable {
                        return Err(MavltBackupError::Validation(
                            "specify exactly one of --enable or --disable".into(),
                        ));
                    }
                    authorize_cli_admin(
                        &ctx,
                        admin_password_stdin,
                        if enable {
                            "cli.admin.pause_ops.enable"
                        } else {
                            "cli.admin.pause_ops.disable"
                        },
                        "global",
                    )?;
                    ctx.db.set_destructive_ops_paused(enable)?;
                    println!(
                        "已{}「暂停清理和运维写入」保护（重启后保持生效；已授权只读备份不受影响）。",
                        if enable { "开启" } else { "解除" }
                    );
                    Ok(())
                }
                AdminCommands::Status => {
                    match store.state() {
                        AdminAuthState::Uninitialized => {
                            println!("Admin Auth: UNINITIALIZED (run `mavltbackup admin init`)");
                        }
                        AdminAuthState::Ready { auth_epoch } => {
                            println!("Admin Auth: READY (epoch={auth_epoch})");
                        }
                        AdminAuthState::Corrupted(reason) => {
                            println!("Admin Auth: CORRUPTED ({reason})");
                        }
                    }
                    println!("Auth File : {}", store.auth_path().display());
                    Ok(())
                }
            }
        }

        Commands::BackupKey { action } => {
            let cfg = AppConfig::load(config_path).unwrap_or_default();
            let ctx = RuntimeContext::build(cfg)?;
            match action {
                BackupKeyCommands::Generate { name, vault } => {
                    authorize_cli_admin(
                        &ctx,
                        admin_password_stdin,
                        "cli.backup_key.generate",
                        &name,
                    )?;
                    // NEVER silently overwrite an existing secret or key family!
                    if ctx.secrets.exists(&name) || ctx.db.is_backup_key_secret_name(&name)? {
                        return Err(MavltBackupError::Security(format!(
                            "拒绝覆盖已存在的备份恢复密钥 '{name}'（覆盖可能导致历史加密备份永久无法解密）；如需轮换请运行 `mavltbackup backup-key rotate --name {name}`"
                        )));
                    }
                    let key = BackupRecoveryKey::generate();
                    let key_fp = key.key_fingerprint();
                    let recovery_str = key.to_recovery_string();
                    let backend =
                        ctx.secrets
                            .set(&name, &SecretString::new(recovery_str.clone()), vault)?;
                    let prefix = match backend {
                        SecretBackend::Keyring => "keyring",
                        SecretBackend::Vault => "vault",
                    };
                    let secret_ref = format!("{prefix}:{name}");
                    if let Err(e) = ctx
                        .db
                        .upsert_secret_binding(&name, "backup_encryption", &[])
                    {
                        let _ = ctx.secrets.delete(&name);
                        return Err(e);
                    }
                    if let Err(e) =
                        ctx.db
                            .record_backup_key_version(&name, 1, &name, &secret_ref, &key_fp)
                    {
                        let _ = ctx.secrets.delete(&name);
                        let _ = ctx.db.delete_secret_binding(&name);
                        return Err(e);
                    }
                    println!("已生成独立备份恢复密钥 v1（与管理登录密码及管理恢复码完全分离）：");
                    println!("  密钥引用: {secret_ref}");
                    println!("  密钥指纹: {key_fp}");
                    println!(
                        "  离线恢复密钥（请抄录并安全离线保管，不会再次显示）: {recovery_str}"
                    );
                    Ok(())
                }
                BackupKeyCommands::Rotate { name, vault } => {
                    authorize_cli_admin(
                        &ctx,
                        admin_password_stdin,
                        "cli.backup_key.rotate",
                        &name,
                    )?;
                    let mut next_ver = ctx.db.next_backup_key_version(&name)?;
                    if next_ver == 1 && ctx.secrets.exists(&name) {
                        // Legacy v1 key existed without version table row -> preserve it and start rotated version at v2!
                        next_ver = 2;
                    }
                    let versioned_name = format!("{name}-v{next_ver}");
                    if ctx.secrets.exists(&versioned_name) {
                        return Err(MavltBackupError::Security(format!(
                            "目标轮换密钥名 '{versioned_name}' 已存在，已拒绝覆盖"
                        )));
                    }
                    let key = BackupRecoveryKey::generate();
                    let key_fp = key.key_fingerprint();
                    let recovery_str = key.to_recovery_string();
                    let backend = ctx.secrets.set(
                        &versioned_name,
                        &SecretString::new(recovery_str.clone()),
                        vault,
                    )?;
                    let prefix = match backend {
                        SecretBackend::Keyring => "keyring",
                        SecretBackend::Vault => "vault",
                    };
                    let secret_ref = format!("{prefix}:{versioned_name}");
                    if let Err(e) =
                        ctx.db
                            .upsert_secret_binding(&versioned_name, "backup_encryption", &[])
                    {
                        let _ = ctx.secrets.delete(&versioned_name);
                        return Err(e);
                    }
                    if let Err(e) = ctx.db.record_backup_key_version(
                        &name,
                        next_ver,
                        &versioned_name,
                        &secret_ref,
                        &key_fp,
                    ) {
                        let _ = ctx.secrets.delete(&versioned_name);
                        let _ = ctx.db.delete_secret_binding(&versioned_name);
                        return Err(e);
                    }
                    println!("已轮换备份恢复密钥至 v{next_ver}（旧版本密钥已完整保留，历史加密副本可继续恢复）：");
                    println!("  新密钥引用: {secret_ref}");
                    println!("  新密钥指纹: {key_fp}");
                    println!(
                        "  离线恢复密钥（请抄录并安全离线保管，不会再次显示）: {recovery_str}"
                    );
                    Ok(())
                }
                BackupKeyCommands::List => {
                    authorize_cli_admin(&ctx, admin_password_stdin, "cli.backup_key.list", "all")?;
                    let versions = ctx.db.list_backup_key_versions(None)?;
                    if versions.is_empty() {
                        println!("尚未登记任何版本化备份恢复密钥。");
                    } else {
                        for v in versions {
                            println!(
                                "family={} v{} ref={} fp={} status={} created={}",
                                v.key_family,
                                v.version,
                                v.secret_ref,
                                v.key_fingerprint,
                                v.status,
                                v.created_at
                            );
                        }
                    }
                    Ok(())
                }
            }
        }

        Commands::Decrypt {
            input,
            output,
            key_ref,
            key_stdin,
        } => {
            let key = if let Some(ref kr) = key_ref {
                let cfg = AppConfig::load(config_path).unwrap_or_default();
                let ctx = RuntimeContext::build(cfg)?;
                authorize_cli_admin(
                    &ctx,
                    admin_password_stdin,
                    "cli.backup.decrypt",
                    &input.display().to_string(),
                )?;
                authorize_secret_ref_for_backup_encryption(&ctx.db, kr)?;
                let raw = ctx.secrets.resolve(kr)?;
                BackupRecoveryKey::parse(raw.expose())?
            } else {
                // Offline recovery with independent recovery key works even in an empty data dir or after admin password reset!
                let raw = read_secret_line("请输入独立备份恢复密钥 (MVB-RK1-...): ", key_stdin)?;
                BackupRecoveryKey::parse(&raw)?
            };
            let bytes = decrypt_backup_file(&input, &output, &key)?;
            println!(
                "解密并完整性校验通过：{} -> {} ({bytes} bytes；业务可用性未核验)",
                input.display(),
                output.display()
            );
            Ok(())
        }

        Commands::SecurityCheckup { json } => {
            let cfg = AppConfig::load(config_path)?;
            let ctx = RuntimeContext::build(cfg.clone())?;
            authorize_cli_admin(&ctx, admin_password_stdin, "cli.security_checkup", "all")?;
            let rep = run_security_checkup(&cfg, &ctx.db, &ctx.secrets, &ctx.verifier);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                return Ok(());
            }
            println!("MarkBackup 安全体检（{}）", rep.checked_at);
            println!("  {}", rep.read_only_note);
            println!(
                "  凭据后端: {} | 应急冻结清理与写入: {}",
                rep.secret_posture.effective_backend_type, rep.destructive_ops_paused
            );
            for item in &rep.global_items {
                println!("  [{:?}] {} — {}", item.status, item.title, item.impact);
            }
            for j in &rep.jobs {
                println!(
                    "  Job '{}' (backups={}, legacy_plaintext={}):",
                    j.job_id, j.active_backups, j.legacy_plaintext_count
                );
                for it in &j.items {
                    println!("    [{:?}] {} — {}", it.status, it.title, it.impact);
                }
            }
            Ok(())
        }

        Commands::Drill {
            job_id,
            transfer_id,
            output_dir,
        } => {
            let cfg = AppConfig::load(config_path)?;
            let ctx = RuntimeContext::build(cfg.clone())?;
            authorize_cli_admin(&ctx, admin_password_stdin, "cli.drill", &job_id)?;
            let job = cfg
                .jobs
                .iter()
                .find(|j| j.id == job_id)
                .ok_or_else(|| MavltBackupError::Config(format!("job '{job_id}' not found")))?;
            let drill_parent =
                output_dir.unwrap_or_else(|| cfg.resolved_data_dir().join("recovery-drills"));
            let rec =
                run_recovery_drill(&ctx.db, &ctx.secrets, job, transfer_id, &drill_parent, None)?;
            println!(
                "恢复演练完成：job={} transfer={} file_integrity={} decrypt={:?} restore_ok={} bytes={} duration={}ms business_usability={}",
                rec.job_id, rec.transfer_id, rec.file_integrity_ok, rec.decrypt_ok, rec.restore_ok, rec.restored_bytes, rec.duration_ms, rec.business_usability
            );
            if let Some(ref p) = rec.isolated_output_path {
                println!("  隔离输出路径: {p}");
            }
            println!("  结论: {}", rec.summary);
            if !rec.restore_ok {
                return Err(MavltBackupError::Integrity(rec.summary));
            }
            Ok(())
        }

        Commands::Validate => {
            let cfg = AppConfig::load(config_path)?;
            println!("Configuration valid: {}", config_path.display());
            println!(
                "  Jobs: {} total ({} enabled)",
                cfg.jobs.len(),
                cfg.jobs.iter().filter(|j| j.enabled).count()
            );
            println!(
                "  Notifications: {} webhook(s) configured",
                cfg.notifications.len()
            );
            println!(
                "  Email Alerts : {}",
                if cfg.email.enabled {
                    format!(
                        "enabled ({}:{}, {} recipient(s))",
                        cfg.email.smtp_host,
                        cfg.email.smtp_port,
                        cfg.email.to.len()
                    )
                } else {
                    "disabled".into()
                }
            );
            println!(
                "  Server Patrol: {}",
                if cfg.monitor.enabled {
                    format!("enabled (every {}s)", cfg.monitor.interval_secs)
                } else {
                    "disabled".into()
                }
            );
            println!(
                "  Local Backup : {}",
                if cfg.local_backup.enabled {
                    format!(
                        "enabled (every {}h, keep {}, dir={})",
                        cfg.local_backup.interval_hours,
                        cfg.local_backup.keep_count,
                        cfg.resolved_local_backup_dir().display()
                    )
                } else {
                    "disabled".into()
                }
            );
            println!(
                "  Web Console: {}",
                if cfg.web.enabled {
                    format!("enabled (http://{}, mandatory admin auth)", cfg.web.bind)
                } else {
                    "disabled".into()
                }
            );
            println!("  Data Dir: {}", cfg.resolved_data_dir().display());
            for w in cfg.collect_compatibility_warnings() {
                println!("  WARNING: {w}");
            }
            Ok(())
        }

        Commands::Daemon { no_web } => {
            let shutdown = CancellationToken::new();
            let sig_token = shutdown.clone();
            tokio::spawn(async move {
                wait_for_shutdown_signal().await;
                tracing::info!("received shutdown signal; stopping gracefully...");
                sig_token.cancel();
            });
            run_daemon_inner(config_path.to_path_buf(), no_web, shutdown).await
        }

        Commands::Run { job_id, all } => {
            let cfg = AppConfig::load(config_path)?;
            let _guard = init_logging(Some(&cfg));
            let ctx = RuntimeContext::build(cfg.clone())?;
            let target_lbl = job_id.as_deref().unwrap_or(if all { "--all" } else { "" });
            authorize_cli_admin(&ctx, admin_password_stdin, "cli.job.run", target_lbl)?;

            let targets: Vec<_> = if all {
                cfg.jobs.iter().filter(|j| j.enabled).cloned().collect()
            } else if let Some(id) = job_id {
                let job = cfg
                    .jobs
                    .iter()
                    .find(|j| j.id == id)
                    .cloned()
                    .ok_or_else(|| MavltBackupError::Config(format!("job '{id}' not found")))?;
                vec![job]
            } else {
                return Err(MavltBackupError::Validation(
                    "specify a <job-id> or pass --all".into(),
                ));
            };

            if targets.is_empty() {
                println!("No enabled jobs to run.");
                return Ok(());
            }

            let cancel = CancellationToken::new();
            let c2 = cancel.clone();
            tokio::spawn(async move {
                wait_for_shutdown_signal().await;
                c2.cancel();
            });

            let mut any_failed = false;
            for job in targets {
                let summary = ctx
                    .runner
                    .run_job(&cfg, &job, "manual", cancel.clone())
                    .await?;
                println!(
                    "[{}] status={} scanned={} downloaded={} ({} B) skipped={} failed={} pruned={} duration={}ms",
                    summary.job_id,
                    summary.status,
                    summary.files_scanned,
                    summary.files_downloaded,
                    summary.bytes_downloaded,
                    summary.files_skipped,
                    summary.files_failed,
                    summary.retention.as_ref().map(|r| r.deleted).unwrap_or(0),
                    summary.duration_ms
                );
                if summary.status != "success" {
                    any_failed = true;
                    if let Some(ref e) = summary.error_message {
                        eprintln!("  detail: {e}");
                    }
                }
            }

            if any_failed {
                return Err(MavltBackupError::Ssh(
                    "one or more backup jobs failed".into(),
                ));
            }
            Ok(())
        }

        Commands::TestSsh { job_id } => {
            let cfg = AppConfig::load(config_path)?;
            let _guard = init_logging(Some(&cfg));
            let ctx = RuntimeContext::build(cfg.clone())?;
            authorize_cli_admin(&ctx, admin_password_stdin, "cli.job.test_ssh", &job_id)?;
            let job = cfg
                .jobs
                .iter()
                .find(|j| j.id == job_id)
                .ok_or_else(|| MavltBackupError::Config(format!("job '{job_id}' not found")))?;
            authorize_secret_ref_for_ssh(&ctx.db, &job.ssh, "backup")?;

            let target_policy = cfg.effective_host_key_policy(job);
            let jump_policy = job
                .ssh
                .jump_host
                .as_ref()
                .map(|j| cfg.effective_jump_host_key_policy(j));

            let res = test_connection(
                &job.ssh,
                target_policy,
                jump_policy,
                &ctx.verifier,
                &ctx.secrets,
            )
            .await?;

            println!("SSH/SFTP connection SUCCEEDED for job '{}':", job.id);
            println!("  Target: {}:{}", res.host, res.port);
            if let Some(ref jh) = res.via_jump_host {
                println!("  Jump Host: {jh}");
            }
            if let Some(ref hk) = res.host_key {
                println!("  Host Key: {} {}", hk.key_type, hk.fingerprint_sha256);
            }
            println!("  Remote CWD: {}", res.remote_cwd);
            println!("  Latency: {} ms", res.latency_ms);
            Ok(())
        }

        Commands::Status { json } => {
            let cfg = AppConfig::load(config_path)?;
            let ctx = RuntimeContext::build(cfg.clone())?;
            authorize_cli_admin(&ctx, admin_password_stdin, "cli.status", "all")?;
            let states: std::collections::HashMap<_, _> = ctx
                .db
                .list_job_states()?
                .into_iter()
                .map(|s| (s.job_id.clone(), s))
                .collect();
            let overview = ctx.db.get_overview_stats()?;
            let summaries = ctx.db.summarize_active_backups_by_job().unwrap_or_default();

            if json {
                let payload = serde_json::json!({
                    "platform": platform::platform_name(),
                    "config_path": config_path.display().to_string(),
                    "overview": overview,
                    "jobs": cfg.jobs.iter().map(|j| {
                        let st = states.get(&j.id);
                        let active = summaries.get(&j.id).map_or(0, |s| s.active_backups);
                        serde_json::json!({
                            "id": j.id,
                            "name": j.name,
                            "enabled": j.enabled,
                            "host": format!("{}:{}", j.ssh.host, j.ssh.port),
                            "keep_days": j.retention.keep_days,
                            "active_backups": active,
                            "state": st,
                        })
                    }).collect::<Vec<_>>()
                });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
                return Ok(());
            }

            println!(
                "MarkBackup v{} ({}) — {}",
                env!("CARGO_PKG_VERSION"),
                platform::platform_name(),
                config_path.display()
            );
            println!(
                "24h runs: {} (ok: {}, failed: {}) | Active backups: {} ({} bytes) | Pruned: {} ({} bytes)",
                overview.total_runs_24h,
                overview.success_runs_24h,
                overview.failed_runs_24h,
                overview.active_backups_count,
                overview.active_backups_bytes,
                overview.total_pruned_files,
                overview.total_pruned_bytes
            );
            println!("{:-<98}", "");
            println!(
                "{:<22} {:<8} {:<10} {:<6} {:<8} {:<24} {:<16}",
                "JOB ID", "ENABLED", "LAST", "FAILS", "BACKUPS", "NEXT RUN", "RETENTION"
            );
            for j in &cfg.jobs {
                let st = states.get(&j.id);
                let active = summaries.get(&j.id).map_or(0, |s| s.active_backups);
                println!(
                    "{:<22} {:<8} {:<10} {:<6} {:<8} {:<24} {}d (min {})",
                    j.id,
                    if j.enabled { "yes" } else { "no" },
                    st.and_then(|s| s.last_status.as_deref()).unwrap_or("-"),
                    st.map(|s| s.consecutive_failures).unwrap_or(0),
                    active,
                    st.and_then(|s| s.next_run_at.as_deref()).unwrap_or("-"),
                    j.retention.keep_days,
                    j.retention.min_keep_count,
                );
            }
            Ok(())
        }

        Commands::History {
            job,
            limit,
            transfers,
            json,
        } => {
            let cfg = AppConfig::load(config_path)?;
            let ctx = RuntimeContext::build(cfg)?;
            authorize_cli_admin(
                &ctx,
                admin_password_stdin,
                "cli.history",
                job.as_deref().unwrap_or("all"),
            )?;

            if transfers {
                let rows = ctx.db.list_transfers(job.as_deref(), None, limit)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rows).unwrap());
                    return Ok(());
                }
                for t in rows {
                    println!(
                        "{} | {:<18} | {:<10} | {:>10} B | {} | {}",
                        t.created_at,
                        t.job_id,
                        t.status,
                        t.remote_size,
                        t.sha256
                            .as_deref()
                            .map(|s| &s[..12.min(s.len())])
                            .unwrap_or("-"),
                        t.local_path
                    );
                }
            } else {
                let rows = ctx.db.list_runs(job.as_deref(), limit)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rows).unwrap());
                    return Ok(());
                }
                for r in rows {
                    println!(
                        "{} | {:<18} | {:<8} | {:<9} | dl={} skip={} fail={} | {:>10} B | pruned={} | {}ms",
                        r.started_at,
                        r.job_id,
                        r.trigger,
                        r.status,
                        r.files_downloaded,
                        r.files_skipped,
                        r.files_failed,
                        r.bytes_downloaded,
                        r.retention_deleted,
                        r.duration_ms
                    );
                }
            }
            Ok(())
        }

        Commands::Retention { job_id, dry_run } => {
            let cfg = AppConfig::load(config_path)?;
            let ctx = RuntimeContext::build(cfg.clone())?;
            authorize_cli_admin(
                &ctx,
                admin_password_stdin,
                if dry_run {
                    "cli.retention.dry_run"
                } else {
                    "cli.retention.exec"
                },
                job_id.as_deref().unwrap_or("all"),
            )?;
            let jobs: Vec<_> = match job_id {
                Some(id) => vec![cfg
                    .jobs
                    .iter()
                    .find(|j| j.id == id)
                    .cloned()
                    .ok_or_else(|| MavltBackupError::Config(format!("job '{id}' not found")))?],
                None => cfg.jobs.clone(),
            };

            let now = chrono::Utc::now();
            for j in jobs {
                let _lock_guard = if !dry_run {
                    Some(ctx.runner.try_acquire_job_lock(&j)?)
                } else {
                    None
                };
                let rep = run_retention_checked(
                    &ctx.db,
                    Some(&ctx.secrets),
                    &j,
                    None,
                    cfg.general.stale_part_hours,
                    dry_run,
                    None,
                    false,
                    now,
                )?;
                println!(
                    "[{}] dry_run={} evaluated={} kept={} deleted={} freed={} B stale_parts={} empty_dirs={}",
                    rep.job_id,
                    rep.dry_run,
                    rep.evaluated,
                    rep.kept,
                    rep.deleted,
                    rep.freed_bytes,
                    rep.stale_parts_cleaned,
                    rep.empty_dirs_removed
                );
                for d in &rep.decisions {
                    println!("  {:?}: {} ({})", d.action, d.local_path, d.reason);
                }
            }
            Ok(())
        }

        Commands::Verify { job_id } => {
            let cfg = AppConfig::load(config_path)?;
            let ctx = RuntimeContext::build(cfg.clone())?;
            authorize_cli_admin(&ctx, admin_password_stdin, "cli.verify", &job_id)?;
            let job = cfg.jobs.iter().find(|j| j.id == job_id);
            let summary = mavltbackup::services::backup_ops::verify_job_backups_on_disk(
                &ctx.db,
                &ctx.secrets,
                &job_id,
                job,
            )?;
            if summary.total == 0 {
                println!("No active backups recorded for job '{job_id}'.");
                return Ok(());
            }
            for item in &summary.items {
                let sha_preview = item
                    .actual_sha256
                    .as_deref()
                    .map(|s| &s[..s.len().min(16)])
                    .unwrap_or("n/a");
                match item.status.as_str() {
                    "ok" if item.encrypted => {
                        println!("OK(ENC) : {} (sha256={}..)", item.local_path, sha_preview);
                    }
                    "ok" => {
                        println!("OK      : {} (sha256={}..)", item.local_path, sha_preview);
                    }
                    "missing" => println!("MISSING : {}", item.local_path),
                    "decrypt_failed" => println!(
                        "DECFAIL : {} (encrypted streaming auth or key lookup failed)",
                        item.local_path
                    ),
                    _ => println!("CORRUPT : {} (actual={}..)", item.local_path, sha_preview),
                }
            }
            println!(
                "Summary: verified_ok={}, failed_or_missing={} (note: file verification only; business recoverability unverified)",
                summary.verified_ok, summary.failed_or_missing
            );
            if summary.failed_or_missing > 0 {
                return Err(MavltBackupError::Integrity(format!(
                    "{} backup file(s) failed integrity verification",
                    summary.failed_or_missing
                )));
            }
            Ok(())
        }

        Commands::Secret { action } => {
            let cfg = AppConfig::load(config_path).unwrap_or_default();
            let ctx = RuntimeContext::build(cfg.clone())?;
            match action {
                SecretCommands::Set {
                    name,
                    vault,
                    value,
                    purpose,
                    allowed_hosts,
                } => {
                    authorize_cli_admin(&ctx, admin_password_stdin, "cli.secret.set", &name)?;
                    let clean_purpose = purpose.trim().to_ascii_lowercase();
                    if !matches!(
                        clean_purpose.as_str(),
                        "backup" | "ops" | "webhook" | "email" | "backup_encryption"
                    ) {
                        return Err(MavltBackupError::Validation(
                            "purpose must be one of: backup, ops, webhook, email, backup_encryption"
                                .into(),
                        ));
                    }
                    if ctx.db.is_backup_key_secret_name(&name)?
                        || (clean_purpose == "backup_encryption" && ctx.secrets.exists(&name))
                    {
                        return Err(MavltBackupError::Security(format!(
                            "安全保护已拦截：禁止覆盖备份恢复密钥 '{name}'，请使用 `mavltbackup backup-key rotate --name {name}`"
                        )));
                    }
                    let raw =
                        match value {
                            Some(v) => v,
                            None => rpassword::prompt_password(format!(
                                "Enter secret value for '{name}': "
                            ))
                            .map_err(|e| MavltBackupError::Secret(format!("prompt failed: {e}")))?,
                        };
                    let prev_snapshot = ctx.secrets.try_get_snapshot(&name, vault);
                    let backend = ctx.secrets.set(&name, &SecretString::new(raw), vault)?;
                    if let Err(db_err) =
                        ctx.db
                            .upsert_secret_binding(&name, &clean_purpose, &allowed_hosts)
                    {
                        match prev_snapshot {
                            Some((pb, pv)) => {
                                let _ = ctx.secrets.set(&name, &pv, pb == SecretBackend::Vault);
                            }
                            None => {
                                let _ = ctx.secrets.delete(&name);
                            }
                        }
                        return Err(db_err);
                    }
                    let prefix = match backend {
                        SecretBackend::Keyring => "keyring",
                        SecretBackend::Vault => "vault",
                    };
                    println!("Stored secret '{name}' in {backend:?} (purpose={clean_purpose}).");
                    println!("Reference in config.toml as: \"{prefix}:{name}\"");
                    Ok(())
                }
                SecretCommands::Delete { name } => {
                    authorize_cli_admin(&ctx, admin_password_stdin, "cli.secret.delete", &name)?;
                    if ctx.db.is_backup_key_secret_name(&name)? {
                        let vr = format!("vault:{name}");
                        let kr = format!("keyring:{name}");
                        let in_cfg = cfg.jobs.iter().any(|j| {
                            j.destination
                                .encryption_key_ref
                                .as_deref()
                                .map(str::trim)
                                .is_some_and(|r| r == name || r == vr || r == kr)
                        });
                        let (direct, unknown) = ctx.db.count_protected_transfers_for_key(&name)?;
                        if in_cfg || direct > 0 || unknown > 0 {
                            return Err(MavltBackupError::Security(format!(
                                "拒绝删除备份恢复密钥 '{name}'：仍被配置引用或关联 {direct} 份历史加密备份（另含 {unknown} 份归属不明密文）"
                            )));
                        }
                    }
                    if ctx.secrets.delete(&name)? {
                        let _ = ctx.db.delete_secret_binding(&name);
                        println!("Deleted secret '{name}'.");
                    } else {
                        println!("Secret '{name}' was not found.");
                    }
                    Ok(())
                }
                SecretCommands::List => {
                    authorize_cli_admin(&ctx, admin_password_stdin, "cli.secret.list", "vault")?;
                    let keys = ctx.secrets.list_vault_keys()?;
                    let bindings = ctx.db.list_secret_bindings().unwrap_or_default();
                    if keys.is_empty() {
                        println!("No keys in local encrypted vault (note: OS Keyring does not enumerate entries).");
                    } else {
                        println!("Encrypted vault keys:");
                        for k in keys {
                            let b = bindings.iter().find(|x| x.name == k);
                            let scope = b.map(|x| x.purpose.as_str()).unwrap_or("unbound");
                            println!("  vault:{k}  [purpose={scope}]");
                        }
                    }
                    Ok(())
                }
                SecretCommands::BindKey {
                    path,
                    purpose,
                    allowed_hosts,
                } => {
                    let norm_path = mavltbackup::security::authz::normalize_ssh_key_path(&path);
                    authorize_cli_admin(
                        &ctx,
                        admin_password_stdin,
                        "cli.secret.bind_key",
                        &norm_path,
                    )?;
                    let clean_purpose = purpose.trim().to_ascii_lowercase();
                    if !matches!(clean_purpose.as_str(), "backup" | "ops") {
                        return Err(MavltBackupError::Validation(
                            "SSH private key purpose must be 'backup' or 'ops'".into(),
                        ));
                    }
                    let clean_hosts: Vec<String> = allowed_hosts
                        .iter()
                        .map(|h| h.trim().to_ascii_lowercase())
                        .filter(|h| !h.is_empty())
                        .collect();
                    ctx.db.upsert_ssh_key_binding(
                        &norm_path,
                        &path,
                        &clean_purpose,
                        &clean_hosts,
                    )?;
                    println!(
                        "Approved SSH private key '{norm_path}' for purpose='{clean_purpose}' (hosts={:?}).",
                        clean_hosts
                    );
                    Ok(())
                }
                SecretCommands::UnbindKey { path } => {
                    let norm_path = mavltbackup::security::authz::normalize_ssh_key_path(&path);
                    authorize_cli_admin(
                        &ctx,
                        admin_password_stdin,
                        "cli.secret.unbind_key",
                        &norm_path,
                    )?;
                    ctx.db.revoke_ssh_key_binding(&norm_path)?;
                    println!("Revoked SSH private key authorization for '{norm_path}'.");
                    Ok(())
                }
                SecretCommands::ListKeys => {
                    authorize_cli_admin(
                        &ctx,
                        admin_password_stdin,
                        "cli.secret.list_keys",
                        "ssh_keys",
                    )?;
                    let bindings = ctx.db.list_ssh_key_bindings()?;
                    if bindings.is_empty() {
                        println!("No approved SSH private key bindings.");
                    } else {
                        println!("Approved SSH private key bindings:");
                        for b in bindings {
                            println!(
                                "  {}  [purpose={}, hosts={:?}]",
                                b.key_path_norm, b.purpose, b.allowed_hosts
                            );
                        }
                    }
                    Ok(())
                }
            }
        }

        Commands::HostKey { action } => {
            let cfg = AppConfig::load(config_path).unwrap_or_default();
            let ctx = RuntimeContext::build(cfg)?;
            match action {
                HostKeyCommands::Trust { host, port } => {
                    authorize_cli_admin(
                        &ctx,
                        admin_password_stdin,
                        "cli.host_key.trust",
                        &format!("{host}:{port}"),
                    )?;
                    let info = probe_host_key(&host, port, 15, &ctx.verifier).await?;
                    ctx.verifier.record_trusted(
                        &info.host,
                        info.port,
                        &info.key_type,
                        &info.public_key_b64,
                        &info.fingerprint_sha256,
                    )?;
                    println!(
                        "Pinned SSH host key for {}:{} -> {} {}",
                        info.host, info.port, info.key_type, info.fingerprint_sha256
                    );
                    Ok(())
                }
                HostKeyCommands::List => {
                    authorize_cli_admin(&ctx, admin_password_stdin, "cli.host_key.list", "all")?;
                    let keys = ctx.verifier.list_known()?;
                    if keys.is_empty() {
                        println!("No pinned SSH host keys in database.");
                    } else {
                        for k in keys {
                            println!(
                                "{}:{} | {} | {} | seen={}",
                                k.host, k.port, k.key_type, k.fingerprint_sha256, k.last_seen_at
                            );
                        }
                    }
                    Ok(())
                }
                HostKeyCommands::Remove { host, port } => {
                    authorize_cli_admin(
                        &ctx,
                        admin_password_stdin,
                        "cli.host_key.remove",
                        &format!("{host}:{port}"),
                    )?;
                    let n = ctx.verifier.remove_host(&host, port)?;
                    println!("Removed {n} pinned host key entry(ies) for {host}:{port}.");
                    Ok(())
                }
            }
        }

        Commands::NotifyTest { name } => {
            let cfg = AppConfig::load(config_path)?;
            let ctx = RuntimeContext::build(cfg.clone())?;
            authorize_cli_admin(
                &ctx,
                admin_password_stdin,
                "cli.notify.test",
                name.as_deref().unwrap_or("all"),
            )?;
            let want_email_only = name.as_deref() == Some("email");
            let targets: Vec<_> = if want_email_only {
                Vec::new()
            } else {
                match name {
                    Some(ref n) => vec![cfg
                        .notifications
                        .iter()
                        .find(|c| c.name == *n)
                        .cloned()
                        .ok_or_else(|| {
                        MavltBackupError::Config(format!("notification '{n}' not found"))
                    })?],
                    None => cfg
                        .notifications
                        .iter()
                        .filter(|c| c.enabled)
                        .cloned()
                        .collect(),
                }
            };
            let send_email = want_email_only || (name.is_none() && cfg.email.enabled);
            if targets.is_empty() && !send_email {
                println!("No enabled webhook or email notification channels configured.");
                return Ok(());
            }
            let sample = AlertPayload::test_sample();
            for ch in targets {
                if let Some(ref r) = ch.url_secret_ref {
                    authorize_secret_ref_for_webhook(&ctx.db, r)?;
                }
                if let Some(ref r) = ch.secret_ref {
                    authorize_secret_ref_for_webhook(&ctx.db, r)?;
                }
                ctx.notifier.send_one(&ch, &sample).await?;
                println!("Delivered test alert to '{}' ({:?})", ch.name, ch.kind);
            }
            if send_email {
                let email_sample = AlertPayload::test_email_sample();
                ctx.notifier.send_email(&cfg.email, &email_sample).await?;
                println!(
                    "Delivered test email via {}:{} to {} recipient(s)",
                    cfg.email.smtp_host,
                    cfg.email.smtp_port,
                    cfg.email.to.len()
                );
            }
            Ok(())
        }

        Commands::LocalBackup { action } => {
            let cfg = AppConfig::load(config_path)?;
            let ctx = RuntimeContext::build(cfg.clone())?;
            match action {
                LocalBackupCommands::Run => {
                    authorize_cli_admin(
                        &ctx,
                        admin_password_stdin,
                        "cli.local_backup.run",
                        "local",
                    )?;
                    let res = mavltbackup::services::local_backup::run_local_backup_once(
                        &cfg,
                        config_path,
                        &ctx.db,
                        "manual",
                    )?;
                    println!(
                        "本地配置快照完成：id={} size={} B items={} pruned={}",
                        res.record.id,
                        res.record.archive_size,
                        res.record.included_items.join(","),
                        res.pruned_count
                    );
                    println!("  archive: {}", res.record.archive_path);
                    if let Some(ref sha) = res.record.sha256 {
                        println!("  sha256 : {sha}");
                    }
                    Ok(())
                }
                LocalBackupCommands::List { json } => {
                    authorize_cli_admin(
                        &ctx,
                        admin_password_stdin,
                        "cli.local_backup.list",
                        "local",
                    )?;
                    let items = ctx.db.list_local_config_backups(50, false)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&items).unwrap());
                    } else if items.is_empty() {
                        println!("暂无本地配置备份快照。");
                    } else {
                        for b in items {
                            println!(
                                "{} [{}] {} {} B items=[{}] {}",
                                b.id,
                                b.status,
                                b.created_at,
                                b.archive_size,
                                b.included_items.join(","),
                                b.archive_path
                            );
                        }
                    }
                    Ok(())
                }
                LocalBackupCommands::Verify { id } => {
                    authorize_cli_admin(
                        &ctx,
                        admin_password_stdin,
                        "cli.local_backup.verify",
                        &id,
                    )?;
                    let rep = mavltbackup::services::local_backup::verify_local_backup_snapshot(
                        &ctx.db, &id,
                    )?;
                    println!(
                        "校验结果：id={} ok={} archive_sha256_ok={} sqlite_ok={} files=[{}]",
                        rep.id,
                        rep.ok,
                        rep.archive_sha256_matches,
                        rep.sqlite_integrity_ok,
                        rep.verified_files.join(",")
                    );
                    if !rep.ok {
                        return Err(MavltBackupError::Integrity(rep.errors.join("; ")));
                    }
                    Ok(())
                }
            }
        }

        Commands::Service { action } => match action {
            ServiceCommands::Install { system } => {
                let cfg = AppConfig::load(config_path)?;
                let ctx = RuntimeContext::build(cfg)?;
                authorize_cli_admin(
                    &ctx,
                    admin_password_stdin,
                    "cli.service.install",
                    if system { "system" } else { "user" },
                )?;
                let msg = platform::install_service(config_path, system)?;
                println!("{msg}");
                Ok(())
            }
            ServiceCommands::Uninstall { system } => {
                let cfg = AppConfig::load(config_path).unwrap_or_default();
                let ctx = RuntimeContext::build(cfg)?;
                authorize_cli_admin(
                    &ctx,
                    admin_password_stdin,
                    "cli.service.uninstall",
                    if system { "system" } else { "user" },
                )?;
                let msg = platform::uninstall_service(system)?;
                println!("{msg}");
                Ok(())
            }
            ServiceCommands::Status { system } => {
                let st = platform::service_status(system)?;
                println!("Platform : {}", st.platform);
                println!("Installed: {}", st.installed);
                println!("Running  : {}", st.running);
                println!("Unit     : {}", st.unit_path);
                println!("Detail   : {}", st.detail);
                Ok(())
            }
            #[cfg(target_os = "windows")]
            ServiceCommands::RunWinService => platform::windows::run_as_windows_service(
                config_path.to_path_buf(),
                |cfg, token| Box::pin(mavltbackup::run_daemon_with_token(cfg, token)),
            ),
        },
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
