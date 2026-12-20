//! Managed server inventory, onboarding draft wizard, remote ops, and visual SFTP file manager.

use crate::common::remote_path::{
    guard_destructive_path_for_os, guard_sensitive_read_path_for_os,
    is_absolute_remote_path_for_os, is_canonical_path_within_roots_for_os, join_remote_path_for_os,
    normalize_remote_path_for_os, remote_path_basename_for_os, validate_entry_name_for_os,
    RemoteOs,
};
use crate::common::sync::{MutexExt, RwLockExt};
use crate::config::{
    detect_server_security_changes_with_defaults, server_config_hash, validate_server, AppConfig,
    AuthMethod, HostKeyPolicy, ServerAccessMode, ServerConfig, SshConfig,
};
use crate::security::authz::{
    authorize_ops_action, authorize_secret_ref_for_rdp, authorize_secret_ref_for_ssh,
    authorize_ssh_identity, OpsAction,
};
use crate::security::secrets::{SecretBackend, SecretString};
use crate::ssh::client::{
    connect_sftp, connect_sftp_with_idle_timeout, test_connection, ConnectedSftp,
};
use crate::ssh::ops::{
    collect_server_metrics_for_os, discover_java_apps_for_os, discover_server_config_files_for_os,
    discover_server_log_sources_for_os, export_server_log_for_os, inspect_docker_container_for_os,
    inspect_java_process_for_os, list_services_for_os, parse_log_time_range,
    read_server_log_for_os, run_docker_lifecycle_action_for_os, run_server_diagnostic_for_os,
    run_service_action_for_os, scan_remote_log_dir_for_os, validate_docker_container_name,
    validate_server_config_for_os, validate_systemd_unit_name,
};
use crate::ssh::sftp_ops::{
    self, archive_entries_for_os, backup_remote_text_file_for_os, build_streaming_tar_cmd_for_os,
    chmod_entry, copy_entries_for_os, create_directory_for_os, delete_entry_for_os,
    extract_archive_for_os, find_remote_files_for_os, grep_remote_files_for_os,
    list_config_backups_for_os, list_directory_scoped_for_os, move_entries_for_os,
    read_text_file_for_os, reconcile_uncertain_remote_write_for_os, rename_entry_for_os,
    run_remote_script_with_override_for_os, run_terminal_command_with_override_for_os,
    shell_single_quote, stat_entry_detail_for_os, tail_remote_file_for_os,
    upload_file_stream_guarded_with_progress_for_os,
    verify_remote_path_within_allowed_roots_for_os, write_text_file_guarded_for_os,
    AtomicWriteOutcome, BatchOpError, BatchOpResult, RemoteWriteResult, UploadResult,
};
use crate::storage::db::Database;
use crate::web::security::{
    err_code_resp, err_resp, rm_wildcard_step_up_resp, step_up_required_with_digest_resp,
    AuthenticatedSession,
};
use crate::web::WebState;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::collections::BTreeMap;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_stream::wrappers::ReceiverStream;

/// Resolves an explicitly managed Ops server ONLY.
/// Backup jobs NEVER auto-promote into operable Ops hosts (S4 identity isolation).
#[allow(clippy::result_large_err)]
pub(super) fn resolve_ops_server(
    state: &WebState,
    cfg: &AppConfig,
    sess: Option<&AuthenticatedSession>,
    target_id: &str,
    action: OpsAction,
    target_paths: &[&str],
) -> Result<ServerConfig, Response> {
    let tid = target_id.trim();
    if tid.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "server_id is required"));
    }
    if tid.starts_with("job:") {
        let _ = state.db.record_audit(
            "admin",
            sess.map(|s| s.auth_method.as_str()).unwrap_or("session"),
            "ops.access",
            tid,
            "denied",
            Some("blocked backup job identity used as Ops host"),
        );
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "身份隔离已拦截：备份任务不得自动成为可操作的运维主机，请在「服务器」中单独配置最小权限运维主机与凭据",
        ));
    }
    let Some(srv) = cfg.servers.iter().find(|s| s.id == tid).cloned() else {
        if cfg.jobs.iter().any(|j| j.id == tid) {
            let _ = state.db.record_audit(
                "admin",
                sess.map(|s| s.auth_method.as_str()).unwrap_or("session"),
                "ops.access",
                tid,
                "denied",
                Some("blocked backup job ID used as Ops host"),
            );
            return Err(err_resp(
                StatusCode::FORBIDDEN,
                "身份隔离已拦截：备份任务身份不能直接作为运维主机操作",
            ));
        }
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            format!("managed server '{tid}' not found"),
        ));
    };
    if matches!(
        action,
        OpsAction::SftpWrite | OpsAction::SftpDelete | OpsAction::RemoteExec
    ) && state.db.is_destructive_ops_paused()
    {
        let _ = state.db.record_audit(
            "admin",
            sess.map(|s| s.auth_method.as_str()).unwrap_or("session"),
            &format!("ops.{action:?}"),
            &srv.id,
            "denied",
            Some("blocked while persistent pause_destructive_ops is enabled"),
        );
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "已启用「暂停清理和运维写入」应急冻结，禁止一切远端运维写入/删除/执行（请先在安全中心经二次验证后解除）",
        ));
    }
    if let Err(e) = authorize_ops_action(cfg, &srv, action, target_paths) {
        let _ = state.db.record_audit(
            "admin",
            sess.map(|s| s.auth_method.as_str()).unwrap_or("session"),
            &format!("ops.{action:?}"),
            &srv.id,
            "denied",
            Some(&e.to_string()),
        );
        return Err(err_resp(StatusCode::FORBIDDEN, e.to_string()));
    }
    if srv.uses_ssh() {
        if let Err(e) = authorize_ssh_identity(cfg, &state.db, &srv.ssh, "ops", Some(&srv.ssh)) {
            let _ = state.db.record_audit(
                "admin",
                sess.map(|s| s.auth_method.as_str()).unwrap_or("session"),
                &format!("ops.{action:?}"),
                &srv.id,
                "denied",
                Some(&e.to_string()),
            );
            return Err(err_resp(StatusCode::FORBIDDEN, e.to_string()));
        }
    }
    if srv.uses_direct_rdp() || srv.capabilities.allow_rdp {
        if let Err(e) = authorize_secret_ref_for_rdp(&state.db, &srv) {
            let _ = state.db.record_audit(
                "admin",
                sess.map(|s| s.auth_method.as_str()).unwrap_or("session"),
                &format!("ops.{action:?}"),
                &srv.id,
                "denied",
                Some(&e.to_string()),
            );
            return Err(err_resp(StatusCode::FORBIDDEN, e.to_string()));
        }
    }
    Ok(srv)
}

/// Dedicated (non-pooled) SSH/SFTP connection for heavy streaming downloads, uploads, or long scripts.
pub(super) async fn connect_dedicated_raw(
    state: &WebState,
    cfg: &AppConfig,
    ssh: &SshConfig,
    min_inactivity_secs: u64,
) -> crate::error::Result<ConnectedSftp> {
    let target_policy = cfg.effective_ssh_host_key_policy(ssh);
    let jump_policy = ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    if min_inactivity_secs > 0 {
        connect_sftp_with_idle_timeout(
            ssh,
            target_policy,
            jump_policy,
            min_inactivity_secs,
            &state.verifier,
            &state.secrets,
        )
        .await
    } else {
        connect_sftp(
            ssh,
            target_policy,
            jump_policy,
            &state.verifier,
            &state.secrets,
        )
        .await
    }
}

pub(super) async fn connect_dedicated(
    state: &WebState,
    cfg: &AppConfig,
    ssh: &SshConfig,
    min_inactivity_secs: u64,
) -> Result<ConnectedSftp, Response> {
    connect_dedicated_raw(state, cfg, ssh, min_inactivity_secs)
        .await
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e.to_string()))
}

pub(super) fn map_sftp_err(e: crate::error::MavltBackupError) -> Response {
    use crate::error::MavltBackupError;
    let status = match &e {
        MavltBackupError::Validation(_) => StatusCode::BAD_REQUEST,
        MavltBackupError::Security(_) => StatusCode::FORBIDDEN,
        MavltBackupError::Cancelled => StatusCode::REQUEST_TIMEOUT,
        _ => StatusCode::BAD_GATEWAY,
    };
    err_resp(status, e.to_string())
}

/// Pooled helper for PURE READ-ONLY Ops operations: safely reconnects once if a stale idle session drops.
macro_rules! run_pooled {
    ($state:expr, $cfg:expr, $scope:expr, $ssh:expr, |$conn:ident| $body:expr) => {{
        let target_policy = $cfg.effective_ssh_host_key_policy($ssh);
        let jump_policy = $ssh
            .jump_host
            .as_ref()
            .map(|j| $cfg.effective_jump_host_key_policy(j));
        let mut attempt = 0u8;
        loop {
            match $state
                .ssh_pool
                .acquire(
                    $scope,
                    $ssh,
                    target_policy,
                    jump_policy,
                    &$state.verifier,
                    &$state.secrets,
                )
                .await
            {
                Err(e) => break Err(e),
                Ok(mut lease) => {
                    let res = {
                        let $conn = lease.conn();
                        $body
                    };
                    match res {
                        Ok(val) => {
                            lease.touch();
                            break Ok(val);
                        }
                        Err(e)
                            if attempt == 0 && crate::ssh::pool::is_retriable_transport_err(&e) =>
                        {
                            attempt = 1;
                            lease.discard().await;
                            continue;
                        }
                        Err(e) => {
                            if crate::ssh::pool::is_retriable_transport_err(&e) {
                                lease.discard().await;
                            } else {
                                lease.touch();
                            }
                            break Err(e);
                        }
                    }
                }
            }
        }
    }};
}

/// Revalidate after waiting for SSH and immediately before atomic replacement.
/// A matching server hash preserves the exact paths and capabilities checked at
/// authorization. Local SSH grants can be revoked separately through the CLI.
pub(super) fn verify_ops_commit(
    state: &WebState,
    sess: &AuthenticatedSession,
    cfg: &AppConfig,
    srv: &ServerConfig,
    action: OpsAction,
) -> crate::error::Result<()> {
    if !state.security.session_still_active(sess) || state.shutdown.is_cancelled() {
        return Err(crate::error::MavltBackupError::Cancelled);
    }
    let current = state.config.read_unpoisoned();
    let latest = current.servers.iter().find(|s| s.id == srv.id);
    if !latest.is_some_and(|s| server_config_hash(s) == server_config_hash(srv))
        || current.security != cfg.security
        || (action != OpsAction::RemoteCommandRead && state.db.is_destructive_ops_paused())
    {
        return Err(crate::error::MavltBackupError::Security(
            "操作期间服务器配置或安全策略已变化，请重新确认".into(),
        ));
    }
    authorize_ops_action(&current, srv, action, &[])?;
    if srv.uses_ssh() {
        authorize_ssh_identity(&current, &state.db, &srv.ssh, "ops", Some(&srv.ssh))?;
    }
    if srv.uses_direct_rdp() || srv.capabilities.allow_rdp {
        authorize_secret_ref_for_rdp(&state.db, srv)?;
    }
    Ok(())
}

/// Pooled helper for MUTATING / WRITE Ops operations: NEVER blindly replays a write whose outcome may
/// be unknown after a transport drop; discards broken leases cleanly and returns the error.
macro_rules! run_pooled_write {
    ($state:expr, $sess:expr, $cfg:expr, $scope:expr, $srv:expr, $action:expr, |$conn:ident| $body:expr) => {{
        let ssh = &$srv.ssh;
        let target_policy = $cfg.effective_ssh_host_key_policy(ssh);
        let jump_policy = ssh
            .jump_host
            .as_ref()
            .map(|j| $cfg.effective_jump_host_key_policy(j));
        match $state
            .ssh_pool
            .acquire(
                $scope,
                ssh,
                target_policy,
                jump_policy,
                &$state.verifier,
                &$state.secrets,
            )
            .await
        {
            Err(e) => Err(e),
            Ok(mut lease) => {
                if let Err(e) = verify_ops_commit($state, $sess, $cfg, $srv, $action) {
                    return map_sftp_err(e);
                }
                let res = {
                    let $conn = lease.conn();
                    $body
                };
                match res {
                    Ok(val) => {
                        lease.touch();
                        Ok(val)
                    }
                    Err(e) => {
                        if crate::ssh::pool::is_retriable_transport_err(&e) {
                            lease.discard().await;
                        } else {
                            lease.touch();
                        }
                        Err(e)
                    }
                }
            }
        }
    }};
}

// ---------------------------------------------------------------------------
// Server Inventory & Operations Management
// ---------------------------------------------------------------------------

mod draft;
mod files_read;
mod files_write;
mod inventory;
mod ops;
mod rdp;
mod upload_queue;

pub use draft::*;
pub(crate) use draft::{prepare_trust_save, probe_draft_target};
pub use files_read::*;
pub use files_write::*;
pub use inventory::*;
pub use ops::*;
pub use rdp::*;
pub use upload_queue::*;
