use clap::Parser;
use std::path::Path;
use std::process::ExitCode;
use tokio_util::sync::CancellationToken;
use mavltbackup::cli::{Cli, Commands, HostKeyCommands, SecretCommands, ServiceCommands};
use mavltbackup::config::AppConfig;
use mavltbackup::engine::retention::run_retention;
use mavltbackup::engine::transfer::compute_local_file_sha256;
use mavltbackup::error::{Result, MavltBackupError};
use mavltbackup::notify::AlertPayload;
use mavltbackup::platform;
use mavltbackup::security::secrets::{SecretBackend, SecretString};
use mavltbackup::ssh::client::{probe_host_key, test_connection};
use mavltbackup::{
    init_logging, resolve_config_path, run_daemon_inner, write_starter_config, RuntimeContext,
};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let config_path = resolve_config_path(cli.config);

    match dispatch(cli.command, &config_path).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(command: Commands, config_path: &Path) -> Result<()> {
    match command {
        Commands::Init { force } => {
            write_starter_config(config_path, force)?;
            println!("Created starter configuration at: {}", config_path.display());
            println!("Next steps:");
            println!("  1. Store SSH credentials securely: mavltbackup secret set <name>");
            println!("  2. Edit {} and enable your jobs", config_path.display());
            println!("  3. Validate: mavltbackup validate");
            println!("  4. Test SSH: mavltbackup test-ssh <job-id>");
            println!("  5. Run daemon: mavltbackup daemon");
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
            println!("  Notifications: {} configured", cfg.notifications.len());
            println!(
                "  Web Console: {}",
                if cfg.web.enabled {
                    format!("enabled (http://{})", cfg.web.bind)
                } else {
                    "disabled".into()
                }
            );
            println!("  Data Dir: {}", cfg.resolved_data_dir().display());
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
                return Err(MavltBackupError::Ssh("one or more backup jobs failed".into()));
            }
            Ok(())
        }

        Commands::TestSsh { job_id } => {
            let cfg = AppConfig::load(config_path)?;
            let _guard = init_logging(Some(&cfg));
            let ctx = RuntimeContext::build(cfg.clone())?;
            let job = cfg
                .jobs
                .iter()
                .find(|j| j.id == job_id)
                .ok_or_else(|| MavltBackupError::Config(format!("job '{job_id}' not found")))?;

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
            let states = ctx.db.list_job_states()?;
            let overview = ctx.db.get_overview_stats()?;

            if json {
                let payload = serde_json::json!({
                    "platform": platform::platform_name(),
                    "config_path": config_path.display().to_string(),
                    "overview": overview,
                    "jobs": cfg.jobs.iter().map(|j| {
                        let st = states.iter().find(|s| s.job_id == j.id);
                        let active = ctx.db.list_active_backups_for_job(&j.id).map(|v| v.len()).unwrap_or(0);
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
                "MavltBackup v{} ({}) — {}",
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
                let st = states.iter().find(|s| s.job_id == j.id);
                let active = ctx
                    .db
                    .list_active_backups_for_job(&j.id)
                    .map(|v| v.len())
                    .unwrap_or(0);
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
                let rep = run_retention(
                    &ctx.db,
                    &j,
                    None,
                    cfg.general.stale_part_hours,
                    dry_run,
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
            let ctx = RuntimeContext::build(cfg)?;
            let backups = ctx.db.list_active_backups_for_job(&job_id)?;
            if backups.is_empty() {
                println!("No active backups recorded for job '{job_id}'.");
                return Ok(());
            }
            let mut ok = 0usize;
            let mut failed = 0usize;
            for b in backups {
                let p = Path::new(&b.local_path);
                if !p.exists() {
                    println!("MISSING : {}", b.local_path);
                    failed += 1;
                    continue;
                }
                let actual = compute_local_file_sha256(p)?;
                match b.sha256.as_deref() {
                    Some(expected) if expected.eq_ignore_ascii_case(&actual) => {
                        println!("OK      : {} (sha256={}..)", b.local_path, &actual[..16]);
                        ok += 1;
                    }
                    Some(expected) => {
                        println!(
                            "CORRUPT : {} (expected={}.., actual={}..)",
                            b.local_path,
                            &expected[..16.min(expected.len())],
                            &actual[..16]
                        );
                        failed += 1;
                    }
                    None => {
                        println!("NO_HASH : {} (computed={}..)", b.local_path, &actual[..16]);
                        ok += 1;
                    }
                }
            }
            println!("Summary: verified_ok={ok}, failed_or_missing={failed}");
            if failed > 0 {
                return Err(MavltBackupError::Integrity(format!(
                    "{failed} backup file(s) failed integrity verification"
                )));
            }
            Ok(())
        }

        Commands::Secret { action } => {
            let cfg = AppConfig::load(config_path).unwrap_or_default();
            let secrets = mavltbackup::security::secrets::SecretStore::from_config(
                &cfg.security,
                cfg.resolved_vault_path(),
            );
            match action {
                SecretCommands::Set { name, vault, value } => {
                    let raw = match value {
                        Some(v) => v,
                        None => rpassword::prompt_password(format!("Enter secret value for '{name}': "))
                            .map_err(|e| MavltBackupError::Secret(format!("prompt failed: {e}")))?,
                    };
                    let backend = secrets.set(&name, &SecretString::new(raw), vault)?;
                    let prefix = match backend {
                        SecretBackend::Keyring => "keyring",
                        SecretBackend::Vault => "vault",
                    };
                    println!("Stored secret '{name}' in {backend:?}.");
                    println!("Reference in config.toml as: \"{prefix}:{name}\"");
                    Ok(())
                }
                SecretCommands::Delete { name } => {
                    if secrets.delete(&name)? {
                        println!("Deleted secret '{name}'.");
                    } else {
                        println!("Secret '{name}' was not found.");
                    }
                    Ok(())
                }
                SecretCommands::List => {
                    let keys = secrets.list_vault_keys()?;
                    if keys.is_empty() {
                        println!("No keys in local encrypted vault (note: OS Keyring does not enumerate entries).");
                    } else {
                        println!("Encrypted vault keys:");
                        for k in keys {
                            println!("  vault:{k}");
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
                    let n = ctx.verifier.remove_host(&host, port)?;
                    println!("Removed {n} pinned host key entry(ies) for {host}:{port}.");
                    Ok(())
                }
            }
        }

        Commands::NotifyTest { name } => {
            let cfg = AppConfig::load(config_path)?;
            let ctx = RuntimeContext::build(cfg.clone())?;
            let targets: Vec<_> = match name {
                Some(n) => vec![cfg
                    .notifications
                    .iter()
                    .find(|c| c.name == n)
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
            };
            if targets.is_empty() {
                println!("No enabled notification channels configured.");
                return Ok(());
            }
            let sample = AlertPayload::test_sample();
            for ch in targets {
                ctx.notifier.send_one(&ch, &sample).await?;
                println!("Delivered test alert to '{}' ({:?})", ch.name, ch.kind);
            }
            Ok(())
        }

        Commands::Service { action } => match action {
            ServiceCommands::Install { system } => {
                // Ensure config exists and validates before installing service
                let _ = AppConfig::load(config_path)?;
                let msg = platform::install_service(config_path, system)?;
                println!("{msg}");
                Ok(())
            }
            ServiceCommands::Uninstall { system } => {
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
            ServiceCommands::RunWinService => {
                platform::windows::run_as_windows_service(config_path.to_path_buf())
            }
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
