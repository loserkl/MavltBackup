use crate::config::{
    detect_server_security_changes, server_config_hash, validate_server, AppConfig, ServerConfig,
    SshConfig,
};
use crate::security::authz::{
    authorize_ops_action, authorize_secret_ref_for_ssh, OpsAction,
};
use crate::ssh::client::{connect_sftp, connect_sftp_with_idle_timeout, test_connection, ConnectedSftp};
use crate::ssh::ops::{
    collect_server_metrics, discover_server_log_sources, read_server_log, run_server_diagnostic,
};
use crate::ssh::sftp_ops::{
    self, archive_entries, build_streaming_tar_cmd, chmod_entry, copy_entries, create_directory,
    delete_entry, extract_archive, find_remote_files, grep_remote_files, guard_destructive_path,
    guard_sensitive_read_path, list_directory, move_entries, normalize_remote_path, read_text_file,
    reconcile_uncertain_remote_write, rename_entry, run_remote_script, shell_single_quote,
    stat_entry_detail, tail_remote_file, upload_file_stream_checked, write_text_file_checked,
    AtomicWriteOutcome, BatchOpError, BatchOpResult, RemoteWriteResult, UploadResult,
};
use crate::web::security::{
    compute_change_digest, err_resp, step_up_required_resp, step_up_required_with_digest_resp,
    AuthenticatedSession,
};
use crate::web::WebState;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_stream::wrappers::ReceiverStream;

/// Resolves an explicitly managed Ops server ONLY.
/// Backup jobs NEVER auto-promote into operable Ops hosts (S4 identity isolation).
#[allow(clippy::result_large_err)]
fn resolve_ops_server(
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
    if let Err(e) = authorize_secret_ref_for_ssh(&state.db, &srv.ssh, "ops") {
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
    Ok(srv)
}

/// Dedicated (non-pooled) SSH/SFTP connection for heavy streaming downloads, uploads, or long scripts.
async fn connect_dedicated(
    state: &WebState,
    cfg: &AppConfig,
    ssh: &SshConfig,
    min_inactivity_secs: u64,
) -> Result<ConnectedSftp, Response> {
    let target_policy = cfg.effective_ssh_host_key_policy(ssh);
    let jump_policy = ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let res = if min_inactivity_secs > 0 {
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
        connect_sftp(ssh, target_policy, jump_policy, &state.verifier, &state.secrets).await
    };
    res.map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e.to_string()))
}

fn map_sftp_err(e: crate::error::MavltBackupError) -> Response {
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
                .acquire($scope, $ssh, target_policy, jump_policy, &$state.verifier, &$state.secrets)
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
                            if attempt == 0
                                && crate::ssh::pool::is_retriable_transport_err(&e) =>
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

/// Pooled helper for MUTATING / WRITE Ops operations: NEVER blindly replays a write whose outcome may
/// be unknown after a transport drop; discards broken leases cleanly and returns the error.
macro_rules! run_pooled_write {
    ($state:expr, $cfg:expr, $scope:expr, $ssh:expr, |$conn:ident| $body:expr) => {{
        let target_policy = $cfg.effective_ssh_host_key_policy($ssh);
        let jump_policy = $ssh
            .jump_host
            .as_ref()
            .map(|j| $cfg.effective_jump_host_key_policy(j));
        match $state
            .ssh_pool
            .acquire($scope, $ssh, target_policy, jump_policy, &$state.verifier, &$state.secrets)
            .await
        {
            Err(e) => Err(e),
            Ok(mut lease) => {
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

/// Lists ONLY explicitly configured Ops servers (backup jobs NEVER auto-promote into Ops hosts).
pub async fn list_servers(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let mut out = Vec::with_capacity(cfg.servers.len());

    for srv in &cfg.servers {
        out.push(serde_json::json!({
            "id": srv.id,
            "source": "managed",
            "name": srv.name,
            "group": srv.group,
            "tags": srv.tags,
            "notes": srv.notes,
            "default_path": srv.default_path,
            "ssh": srv.ssh,
            "capabilities": srv.capabilities,
            "config_hash": server_config_hash(srv),
            "linked_jobs": [],
        }));
    }

    Json(out).into_response()
}

pub async fn upsert_server(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(server): Json<ServerConfig>,
) -> Response {
    if let Err(e) = validate_server(&server) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }

    {
        let mut cfg = state.config.write().unwrap();
        if server.ssh.username.trim().eq_ignore_ascii_case("root") && !cfg.security.allow_root_ssh {
            return err_resp(
                StatusCode::FORBIDDEN,
                "安全策略已拦截：默认禁止配置 root 运维主机账号（请改用最小权限账号或在安全中心显式开启 allow_root_ssh）",
            );
        }
        if let Err(e) = authorize_secret_ref_for_ssh(&state.db, &server.ssh, "ops") {
            return err_resp(StatusCode::FORBIDDEN, e.to_string());
        }
        let prev_srv = cfg.servers.iter().find(|s| s.id == server.id).cloned();
        // Block newly introduced env:/file: refs via Web API
        for raw in [
            server.ssh.password_ref.as_deref(),
            server.ssh.passphrase_ref.as_deref(),
            server.ssh.jump_host.as_deref().and_then(|j| j.password_ref.as_deref()),
            server.ssh.jump_host.as_deref().and_then(|j| j.passphrase_ref.as_deref()),
        ]
        .into_iter()
        .flatten()
        {
            let t = raw.trim();
            if t.starts_with("env:") || t.starts_with("file:") {
                let existed = prev_srv
                    .as_ref()
                    .map(|p| {
                        [
                            p.ssh.password_ref.as_deref(),
                            p.ssh.passphrase_ref.as_deref(),
                            p.ssh.jump_host.as_deref().and_then(|j| j.password_ref.as_deref()),
                            p.ssh.jump_host.as_deref().and_then(|j| j.passphrase_ref.as_deref()),
                        ]
                        .into_iter()
                        .flatten()
                        .any(|x| x.trim() == t)
                    })
                    .unwrap_or(false);
                if !existed {
                    return err_resp(
                        StatusCode::FORBIDDEN,
                        format!("安全策略已拦截：不允许通过网页 API 新增 env:/file: 凭据引用（'{t}'）"),
                    );
                }
            }
        }
        let risk_changes = detect_server_security_changes(prev_srv.as_ref(), &server);
        if !risk_changes.is_empty() {
            let prev_hash = prev_srv
                .as_ref()
                .map(server_config_hash)
                .unwrap_or_else(|| "new".to_string());
            let next_hash = server_config_hash(&server);
            let change_digest = compute_change_digest(&[
                "server.capabilities",
                &server.id,
                &prev_hash,
                &next_hash,
            ]);
            if let Err(msg) = state.security.consume_step_up_bound(
                &sess.session_id,
                &headers,
                "server.capabilities",
                &server.id,
                Some(&change_digest),
            ) {
                let summary = format!("{}（{}）", msg, risk_changes.join("；"));
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "server.capabilities",
                    &server.id,
                    "denied",
                    Some(&summary),
                );
                return step_up_required_with_digest_resp(
                    "server.capabilities",
                    &server.id,
                    Some(&change_digest),
                    summary,
                );
            }
        }

        let mut updated = cfg.clone();
        if let Some(existing) = updated.servers.iter_mut().find(|s| s.id == server.id) {
            *existing = server.clone();
        } else {
            updated.servers.push(server.clone());
        }
        if let Err(e) = updated.save_atomic(&state.config_path) {
            return err_resp(StatusCode::BAD_REQUEST, e.to_string());
        }
        *cfg = updated;
    }

    state.invalidate_all_pools().await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "server.save",
        &server.id,
        "success",
        Some(&format!(
            "diag={} write={} delete={} exec={}",
            server.capabilities.allow_diagnostics,
            server.capabilities.allow_file_write,
            server.capabilities.allow_file_delete,
            server.capabilities.allow_remote_exec
        )),
    );
    state.runner.emit_event(
        "info",
        None,
        None,
        "config_updated",
        format!(
            "Saved managed server '{}' ({}@{}:{})",
            server.name, server.ssh.username, server.ssh.host, server.ssh.port
        ),
    );
    Json(serde_json::json!({ "ok": true, "id": server.id })).into_response()
}

pub async fn delete_server(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(msg) = state
        .security
        .consume_step_up(&sess.session_id, &headers, "server.delete", &id)
    {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "server.delete",
            &id,
            "denied",
            Some(msg),
        );
        return step_up_required_resp("server.delete", &id, msg);
    }
    {
        let mut cfg = state.config.write().unwrap();
        let mut updated = cfg.clone();
        let before = updated.servers.len();
        updated.servers.retain(|s| s.id != id);
        if updated.servers.len() == before {
            return err_resp(StatusCode::NOT_FOUND, format!("managed server '{id}' not found"));
        }
        if let Err(e) = updated.save_atomic(&state.config_path) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        *cfg = updated;
    }

    state.invalidate_all_pools().await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "server.delete",
        &id,
        "success",
        None,
    );
    state.runner.emit_event(
        "info",
        None,
        None,
        "config_updated",
        format!("Removed managed server '{id}'"),
    );
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn test_server(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::SftpRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let target_policy = cfg.effective_ssh_host_key_policy(&srv.ssh);
    let jump_policy = srv
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    match test_connection(&srv.ssh, target_policy, jump_policy, &state.verifier, &state.secrets).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

pub async fn server_metrics(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RemoteCommandRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let cancel = state.shutdown.child_token();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        collect_server_metrics(conn, &cancel).await
    });
    match res {
        Ok(metrics) => Json(metrics).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct DiagnoseBody {
    pub action: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub custom_cmd: Option<String>,
}

pub async fn server_diagnose(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<DiagnoseBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let action = body.action.trim().to_string();
    let ops_action = if action == "custom" {
        OpsAction::RemoteExec
    } else {
        OpsAction::RemoteCommandRead
    };
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, ops_action, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if action == "custom" {
        let su_target = format!("{}:custom", srv.id);
        if let Err(msg) = state
            .security
            .consume_step_up(&sess.session_id, &headers, "ops.exec", &su_target)
        {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "ops.diagnose.custom",
                &srv.id,
                "denied",
                Some(msg),
            );
            return step_up_required_resp("ops.exec", &su_target, msg);
        }
    }
    let cancel = state.shutdown.child_token();
    let eff_path = body
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(srv.default_path.as_deref())
        .map(|s| s.to_string());
    let custom_cmd = body.custom_cmd.clone();
    let sec = cfg.security.clone();
    let scope = format!("ops:{}", srv.id);

    let res = run_pooled_write!(&state, &cfg, &scope, &srv.ssh, |conn| {
        run_server_diagnostic(
            conn,
            &action,
            eff_path.as_deref(),
            custom_cmd.as_deref(),
            &sec,
            &cancel,
        )
        .await
    });

    match res {
        Ok(diag) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "ops.diagnose",
                &srv.id,
                "success",
                Some(&format!("action={} exit={}", diag.action, diag.exit_code)),
            );
            state.runner.emit_event(
                "info",
                None,
                None,
                "server_ops",
                format!(
                    "Server '{}' diagnostic '{}' exited {} ({}ms)",
                    srv.name, diag.action, diag.exit_code, diag.duration_ms
                ),
            );
            Json(diag).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct DockerLogsBody {
    pub container: String,
    #[serde(default = "default_docker_log_lines")]
    pub lines: usize,
}

fn default_docker_log_lines() -> usize {
    120
}

pub async fn server_docker_logs(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
    Json(body): Json<DockerLogsBody>,
) -> Response {
    let cname = body.container.trim();
    if cname.is_empty()
        || cname.len() > 128
        || cname.starts_with('-')
        || !cname
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return err_resp(StatusCode::BAD_REQUEST, "invalid Docker container name");
    }
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RemoteCommandRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let n = body.lines.clamp(10, 500);
    let cmd = format!("docker logs --tail {n} -- {} 2>&1", shell_single_quote(cname));
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        conn.exec_remote(&cmd, None, std::time::Duration::from_secs(20), &cancel)
            .await
    });
    match res {
        Ok(r) => Json(serde_json::json!({
            "container": cname,
            "lines": n,
            "exit_code": r.exit_code,
            "duration_ms": r.duration_ms,
            "output": crate::security::exec_guard::redact_exec_output(&r.stdout),
        }))
        .into_response(),
        Err(e) => map_sftp_err(e),
    }
}

pub async fn server_log_sources(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RemoteCommandRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        discover_server_log_sources(conn, &cancel).await
    });
    match res {
        Ok(sources) => Json(sources).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct ServerLogQueryBody {
    pub kind: String,
    #[serde(default)]
    pub target: String,
    #[serde(default = "default_server_log_lines")]
    pub lines: usize,
    #[serde(default)]
    pub keyword: Option<String>,
    #[serde(default)]
    pub level: Option<String>,
}

fn default_server_log_lines() -> usize {
    200
}

pub async fn server_read_log(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
    Json(body): Json<ServerLogQueryBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RemoteCommandRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let kind = body.kind.clone();
    let target = body.target.clone();
    let lines = body.lines;
    let keyword = body.keyword.clone();
    let level = body.level.clone();
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        read_server_log(
            conn,
            &kind,
            &target,
            lines,
            keyword.as_deref(),
            level.as_deref(),
            &cancel,
        )
        .await
    });
    match res {
        Ok(out) => Json(out).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

// ---------------------------------------------------------------------------
// Visual Remote SFTP File Manager APIs (Pooled for Instant Windows-like UX)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct FileListBody {
    pub server_id: String,
    #[serde(default)]
    pub path: String,
}

pub async fn files_list(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileListBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let requested_path = body.path.trim();
    let effective_path = if requested_path.is_empty() {
        cfg.servers
            .iter()
            .find(|s| s.id == body.server_id.trim())
            .and_then(|s| {
                s.default_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_string)
                    .or_else(|| s.capabilities.allowed_paths.first().cloned())
            })
            .unwrap_or_default()
    } else {
        requested_path.to_string()
    };
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpRead,
        &[&effective_path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let path = effective_path;
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        list_directory(&conn.sftp, &path, conn.io_timeout).await
    });
    match res {
        Ok(listing) => Json(listing).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FilePathBody {
    pub server_id: String,
    pub path: String,
}

pub async fn files_read(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FilePathBody>,
) -> Response {
    if let Err(e) = guard_sensitive_read_path(&body.path) {
        return map_sftp_err(e);
    }
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpRead,
        &[&body.path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        read_text_file(&conn.sftp, &path, conn.io_timeout).await
    });
    match res {
        Ok(file) => Json(file).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileStatBody {
    pub server_id: String,
    pub path: String,
    #[serde(default)]
    pub compute_extra: bool,
}

pub async fn files_stat(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileStatBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let action = if body.compute_extra {
        OpsAction::RemoteCommandRead
    } else {
        OpsAction::SftpRead
    };
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        action,
        &[&body.path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let compute_extra = body.compute_extra;
    let cancel = state.shutdown.child_token();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        stat_entry_detail(conn, &path, compute_extra, &cancel).await
    });
    match res {
        Ok(detail) => Json(detail).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileTailBody {
    pub server_id: String,
    pub path: String,
    #[serde(default = "default_tail_lines")]
    pub lines: usize,
}

fn default_tail_lines() -> usize {
    200
}

pub async fn files_tail(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileTailBody>,
) -> Response {
    if let Err(e) = guard_sensitive_read_path(&body.path) {
        return map_sftp_err(e);
    }
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::RemoteCommandRead,
        &[&body.path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let lines = body.lines;
    let cancel = state.shutdown.child_token();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        tail_remote_file(conn, &path, lines, &cancel).await
    });
    match res {
        Ok(tail) => Json(tail).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileFindBody {
    pub server_id: String,
    pub base_path: String,
    pub query: String,
    #[serde(default = "default_find_depth")]
    pub max_depth: usize,
}

fn default_find_depth() -> usize {
    5
}

pub async fn files_find(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileFindBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::RemoteCommandRead,
        &[&body.base_path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let base_path = body.base_path.clone();
    let query = body.query.clone();
    let max_depth = body.max_depth;
    let cancel = state.shutdown.child_token();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        find_remote_files(conn, &base_path, &query, max_depth, &cancel).await
    });
    match res {
        Ok(items) => Json(serde_json::json!({ "count": items.len(), "items": items })).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileGrepBody {
    pub server_id: String,
    pub base_path: String,
    pub query: String,
}

pub async fn files_grep(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileGrepBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::RemoteCommandRead,
        &[&body.base_path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let base_path = body.base_path.clone();
    let query = body.query.clone();
    let cancel = state.shutdown.child_token();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        grep_remote_files(conn, &base_path, &query, &cancel).await
    });
    match res {
        Ok(matches) => {
            Json(serde_json::json!({ "count": matches.len(), "matches": matches })).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileWriteBody {
    pub server_id: String,
    pub path: String,
    pub content: String,
    #[serde(default)]
    pub make_executable: bool,
}

pub async fn files_write(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<FileWriteBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpWrite,
        &[&body.path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let step_target = format!("{}:{}", srv.id, body.path);
    if let Err(msg) = state.security.consume_step_up(
        &sess.session_id,
        &headers,
        "files.write",
        &step_target,
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.write",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_resp("files.write", &step_target, msg);
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let content = body.content.clone();
    let make_executable = body.make_executable;
    let target_policy = cfg.effective_ssh_host_key_policy(&srv.ssh);
    let jump_policy = srv
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let outcome = match state
        .ssh_pool
        .acquire(
            &scope,
            &srv.ssh,
            target_policy,
            jump_policy,
            &state.verifier,
            &state.secrets,
        )
        .await
    {
        Err(e) => return map_sftp_err(e),
        Ok(mut lease) => {
            let res = {
                let conn = lease.conn();
                write_text_file_checked(
                    &conn.sftp,
                    &path,
                    &content,
                    make_executable,
                    conn.io_timeout,
                )
                .await
            };
            match res {
                Ok(AtomicWriteOutcome::Committed(out)) => {
                    lease.touch();
                    Ok(AtomicWriteOutcome::Committed(out))
                }
                Ok(uncertain @ AtomicWriteOutcome::CommitUncertain { .. }) => {
                    // Connection broke during atomic commit: discard broken lease, DO NOT replay write!
                    lease.discard().await;
                    Ok(uncertain)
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
    };

    match outcome {
        Ok(AtomicWriteOutcome::Committed(out)) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.write",
                &srv.id,
                "success",
                Some(&format!("bytes={}", out.size)),
            );
            state.runner.emit_event(
                "info",
                None,
                None,
                "sftp_file_op",
                format!("Saved remote file on '{}' ({} bytes)", srv.name, out.size),
            );
            Json(out).into_response()
        }
        Ok(AtomicWriteOutcome::CommitUncertain {
            target_path,
            tmp_path,
            expected_size,
            expected_sha256,
            desired_mode,
            cause,
        }) => {
            // Inspect remote state on a fresh connection BEFORE deciding outcome (never blindly replay!)
            let fresh_conn = match connect_dedicated(&state, &cfg, &srv.ssh, 0).await {
                Ok(c) => c,
                Err(_) => {
                    return err_resp(
                        StatusCode::BAD_GATEWAY,
                        format!(
                            "提交时连接中断且无法重连核对远端状态（未盲目重放写操作）：{cause}"
                        ),
                    );
                }
            };
            let cancel = state.shutdown.child_token();
            let check = reconcile_uncertain_remote_write(
                &fresh_conn,
                &target_path,
                &tmp_path,
                expected_size,
                &expected_sha256,
                &cancel,
            )
            .await;
            fresh_conn.close().await;
            match check {
                Ok(true) => {
                    let out = RemoteWriteResult {
                        path: target_path,
                        size: expected_size,
                        mode_octal: desired_mode.map(|m| format!("{:04o}", m & 0o7777)),
                    };
                    let _ = state.db.record_audit(
                        "admin",
                        &sess.auth_method,
                        "files.write",
                        &srv.id,
                        "success",
                        Some(&format!("reconciled bytes={}", out.size)),
                    );
                    state.runner.emit_event(
                        "info",
                        None,
                        None,
                        "sftp_file_op",
                        format!(
                            "Verified committed remote file on '{}' ({} bytes) after disconnect",
                            srv.name, out.size
                        ),
                    );
                    Json(out).into_response()
                }
                Ok(false) => {
                    let _ = state.db.record_audit(
                        "admin",
                        &sess.auth_method,
                        "files.write",
                        &srv.id,
                        "error",
                        Some("commit interrupted; original preserved"),
                    );
                    err_resp(
                        StatusCode::BAD_GATEWAY,
                        format!(
                            "提交时连接中断，已核对远端状态：原文件保持未修改，已清理临时文件（原因：{cause}）"
                        ),
                    )
                }
                Err(e) => map_sftp_err(e),
            }
        }
        Err(e) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.write",
                &srv.id,
                "error",
                Some(&e.to_string()),
            );
            map_sftp_err(e)
        }
    }
}

#[derive(Deserialize)]
pub struct FileMkdirBody {
    pub server_id: String,
    pub parent_path: String,
    pub name: String,
}

pub async fn files_mkdir(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileMkdirBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpWrite,
        &[&body.parent_path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let parent_path = body.parent_path.clone();
    let dir_name = body.name.clone();
    let res = run_pooled_write!(&state, &cfg, &scope, &srv.ssh, |conn| {
        create_directory(&conn.sftp, &parent_path, &dir_name, conn.io_timeout).await
    });
    match res {
        Ok(path) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.mkdir",
                &srv.id,
                "success",
                None,
            );
            Json(serde_json::json!({ "ok": true, "path": path })).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileRenameBody {
    pub server_id: String,
    pub old_path: String,
    pub new_path: String,
}

pub async fn files_rename(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileRenameBody>,
) -> Response {
    if let Err(e) = guard_destructive_path(&body.old_path) {
        return map_sftp_err(e);
    }
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpWrite,
        &[&body.old_path, &body.new_path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let old_path = body.old_path.clone();
    let new_path = body.new_path.clone();
    let res = run_pooled_write!(&state, &cfg, &scope, &srv.ssh, |conn| {
        rename_entry(&conn.sftp, &old_path, &new_path, conn.io_timeout).await
    });
    match res {
        Ok(path) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.rename",
                &srv.id,
                "success",
                None,
            );
            Json(serde_json::json!({ "ok": true, "path": path })).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileTransferBatchBody {
    pub server_id: String,
    pub sources: Vec<String>,
    pub dest_dir: String,
}

pub async fn files_copy(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileTransferBatchBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let mut check_paths: Vec<&str> = body.sources.iter().map(String::as_str).collect();
    check_paths.push(body.dest_dir.as_str());
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpWrite,
        &check_paths,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let sources = body.sources.clone();
    let dest_dir = body.dest_dir.clone();
    let cancel = state.shutdown.child_token();
    let res = run_pooled_write!(&state, &cfg, &scope, &srv.ssh, |conn| {
        copy_entries(conn, &sources, &dest_dir, &cancel).await
    });
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.copy",
                &srv.id,
                "success",
                Some(&format!("count={}", out.succeeded.len())),
            );
            state.runner.emit_event(
                "info",
                None,
                None,
                "sftp_file_op",
                format!("Copied {} item(s) on '{}'", out.succeeded.len(), srv.name),
            );
            Json(out).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

pub async fn files_move(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileTransferBatchBody>,
) -> Response {
    for src in &body.sources {
        if let Err(e) = guard_destructive_path(src) {
            return map_sftp_err(e);
        }
    }
    let cfg = state.config.read().unwrap().clone();
    let mut check_paths: Vec<&str> = body.sources.iter().map(String::as_str).collect();
    check_paths.push(body.dest_dir.as_str());
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpWrite,
        &check_paths,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let sources = body.sources.clone();
    let dest_dir = body.dest_dir.clone();
    let res = run_pooled_write!(&state, &cfg, &scope, &srv.ssh, |conn| {
        move_entries(conn, &sources, &dest_dir).await
    });
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.move",
                &srv.id,
                "success",
                Some(&format!("count={}", out.succeeded.len())),
            );
            state.runner.emit_event(
                "info",
                None,
                None,
                "sftp_file_op",
                format!("Moved {} item(s) on '{}'", out.succeeded.len(), srv.name),
            );
            Json(out).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileDeleteBody {
    pub server_id: String,
    pub path: String,
    #[serde(default)]
    pub recursive: bool,
}

pub async fn files_delete(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<FileDeleteBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    if let Err(e) = sftp_ops::guard_destructive_path(&body.path) {
        return map_sftp_err(e);
    }
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpDelete,
        &[&body.path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let step_target = format!("{}:{}", srv.id, body.path);
    if let Err(msg) = state.security.consume_step_up(
        &sess.session_id,
        &headers,
        "files.delete",
        &step_target,
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.delete",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_resp("files.delete", &step_target, msg);
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let recursive = body.recursive;
    let res = run_pooled_write!(&state, &cfg, &scope, &srv.ssh, |conn| {
        delete_entry(&conn.sftp, &path, recursive, conn.io_timeout).await
    });
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.delete",
                &srv.id,
                "success",
                Some(&format!("deleted={}", out.deleted_count)),
            );
            state.runner.emit_event(
                "warn",
                None,
                None,
                "sftp_file_op",
                format!("Deleted remote item(s) on '{}' ({} item(s))", srv.name, out.deleted_count),
            );
            Json(out).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileBatchDeleteBody {
    pub server_id: String,
    pub paths: Vec<String>,
    #[serde(default = "default_true")]
    pub recursive: bool,
}

fn default_true() -> bool {
    true
}

pub async fn files_batch_delete(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<FileBatchDeleteBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    if body.paths.is_empty() || body.paths.len() > 50 {
        return err_resp(StatusCode::BAD_REQUEST, "batch delete requires 1..=50 paths");
    }
    for p in &body.paths {
        if let Err(e) = guard_destructive_path(p) {
            return map_sftp_err(e);
        }
    }
    let check_paths: Vec<&str> = body.paths.iter().map(String::as_str).collect();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpDelete,
        &check_paths,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let step_target = format!("{}:{}", srv.id, body.paths.join(","));
    if let Err(msg) = state.security.consume_step_up(
        &sess.session_id,
        &headers,
        "files.delete",
        &step_target,
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.delete",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_resp("files.delete", &step_target, msg);
    }

    let scope = format!("ops:{}", srv.id);
    let paths = body.paths.clone();
    let recursive = body.recursive;
    let res = run_pooled_write!(&state, &cfg, &scope, &srv.ssh, |conn| {
        let mut succeeded = Vec::new();
        let mut failed = Vec::new();
        for p in &paths {
            match delete_entry(&conn.sftp, p, recursive, conn.io_timeout).await {
                Ok(_) => succeeded.push(p.clone()),
                Err(e) => failed.push(BatchOpError {
                    path: p.clone(),
                    error: e.to_string(),
                }),
            }
        }
        Ok(BatchOpResult { succeeded, failed })
    });
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.batch_delete",
                &srv.id,
                "success",
                Some(&format!("succeeded={} failed={}", out.succeeded.len(), out.failed.len())),
            );
            state.runner.emit_event(
                "warn",
                None,
                None,
                "sftp_file_op",
                format!(
                    "Batch deleted {} item(s) on '{}' ({} failed)",
                    out.succeeded.len(),
                    srv.name,
                    out.failed.len()
                ),
            );
            Json(out).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileChmodBody {
    pub server_id: String,
    pub path: String,
    pub mode: String,
}

pub async fn files_chmod(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<FileChmodBody>,
) -> Response {
    let clean_mode_str = body.mode.trim().trim_start_matches("0o");
    if clean_mode_str.is_empty()
        || clean_mode_str.len() > 4
        || !clean_mode_str.chars().all(|c| matches!(c, '0'..='7'))
    {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "mode must be a valid octal permission string such as 0644 or 0755",
        );
    }
    let Ok(mode) = u32::from_str_radix(clean_mode_str, 8) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid octal permission mode");
    };
    if let Err(e) = sftp_ops::guard_destructive_path(&body.path) {
        return map_sftp_err(e);
    }

    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpWrite,
        &[&body.path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let step_target = format!("{}:{}", srv.id, body.path);
    if let Err(msg) = state.security.consume_step_up(
        &sess.session_id,
        &headers,
        "files.chmod",
        &step_target,
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.chmod",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_resp("files.chmod", &step_target, msg);
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let res = run_pooled_write!(&state, &cfg, &scope, &srv.ssh, |conn| {
        chmod_entry(&conn.sftp, &path, mode, conn.io_timeout).await
    });
    match res {
        Ok(octal) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.chmod",
                &srv.id,
                "success",
                Some(&format!("mode={octal}")),
            );
            Json(serde_json::json!({ "ok": true, "mode_octal": octal })).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileBatchChmodBody {
    pub server_id: String,
    pub paths: Vec<String>,
    pub mode: String,
}

pub async fn files_batch_chmod(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<FileBatchChmodBody>,
) -> Response {
    if body.paths.is_empty() || body.paths.len() > 50 {
        return err_resp(StatusCode::BAD_REQUEST, "batch chmod requires 1..=50 paths");
    }
    let clean_mode_str = body.mode.trim().trim_start_matches("0o");
    if clean_mode_str.is_empty()
        || clean_mode_str.len() > 4
        || !clean_mode_str.chars().all(|c| matches!(c, '0'..='7'))
    {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "mode must be a valid octal permission string such as 0644 or 0755",
        );
    }
    let Ok(mode) = u32::from_str_radix(clean_mode_str, 8) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid octal permission mode");
    };
    for p in &body.paths {
        if let Err(e) = guard_destructive_path(p) {
            return map_sftp_err(e);
        }
    }
    let cfg = state.config.read().unwrap().clone();
    let check_paths: Vec<&str> = body.paths.iter().map(String::as_str).collect();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpWrite,
        &check_paths,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let step_target = format!("{}:{}", srv.id, body.paths.join(","));
    if let Err(msg) = state.security.consume_step_up(
        &sess.session_id,
        &headers,
        "files.chmod",
        &step_target,
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.chmod",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_resp("files.chmod", &step_target, msg);
    }

    let scope = format!("ops:{}", srv.id);
    let paths = body.paths.clone();
    let res = run_pooled_write!(&state, &cfg, &scope, &srv.ssh, |conn| {
        let mut succeeded = Vec::new();
        let mut failed = Vec::new();
        for p in &paths {
            match chmod_entry(&conn.sftp, p, mode, conn.io_timeout).await {
                Ok(_) => succeeded.push(p.clone()),
                Err(e) => failed.push(BatchOpError {
                    path: p.clone(),
                    error: e.to_string(),
                }),
            }
        }
        Ok(BatchOpResult { succeeded, failed })
    });
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.batch_chmod",
                &srv.id,
                "success",
                Some(&format!("succeeded={} failed={}", out.succeeded.len(), out.failed.len())),
            );
            Json(out).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileDownloadArchiveBody {
    pub server_id: String,
    pub parent_dir: String,
    pub names: Vec<String>,
}

/// Streams `tar -czf -` directly over SSH stdout to the browser (zero remote temp files, bounded RAM).
pub async fn files_download_archive(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileDownloadArchiveBody>,
) -> Response {
    let (cmd, dl_name) = match build_streaming_tar_cmd(&body.parent_dir, &body.names) {
        Ok(v) => v,
        Err(e) => return map_sftp_err(e),
    };
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::RemoteCommandRead,
        &[&body.parent_dir],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_dedicated(&state, &cfg, &srv.ssh, 180).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(4);
    tokio::spawn(async move {
        conn.exec_remote_stdout_stream(&cmd, tx).await;
    });

    let safe_ascii_name: String = dl_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let disposition = format!(r#"attachment; filename="{safe_ascii_name}""#);

    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/gzip"),
    );
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    resp
}

#[derive(Deserialize)]
pub struct FileArchiveBody {
    pub server_id: String,
    pub parent_dir: String,
    pub names: Vec<String>,
    pub archive_name: String,
}

pub async fn files_archive(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileArchiveBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpWrite,
        &[&body.parent_dir],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let parent_dir = body.parent_dir.clone();
    let names = body.names.clone();
    let archive_name = body.archive_name.clone();
    let cancel = state.shutdown.child_token();
    let res = run_pooled_write!(&state, &cfg, &scope, &srv.ssh, |conn| {
        archive_entries(conn, &parent_dir, &names, &archive_name, &cancel).await
    });
    match res {
        Ok(path) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.archive",
                &srv.id,
                "success",
                None,
            );
            state.runner.emit_event(
                "info",
                None,
                None,
                "sftp_file_op",
                format!("Created archive on '{}'", srv.name),
            );
            Json(serde_json::json!({ "ok": true, "path": path })).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileExtractBody {
    pub server_id: String,
    pub path: String,
    #[serde(default)]
    pub dest_dir: Option<String>,
}

pub async fn files_extract(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<FileExtractBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let mut check_paths = vec![body.path.as_str()];
    if let Some(ref d) = body.dest_dir {
        check_paths.push(d.as_str());
    }
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpWrite,
        &check_paths,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let step_target = format!("{}:{}", srv.id, body.path);
    if let Err(msg) = state.security.consume_step_up(
        &sess.session_id,
        &headers,
        "files.extract",
        &step_target,
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.extract",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_resp("files.extract", &step_target, msg);
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let dest_dir = body.dest_dir.clone();
    let cancel = state.shutdown.child_token();
    let res = run_pooled_write!(&state, &cfg, &scope, &srv.ssh, |conn| {
        extract_archive(conn, &path, dest_dir.as_deref(), &cancel).await
    });
    match res {
        Ok((dest, count)) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.extract",
                &srv.id,
                "success",
                Some(&format!("entries={count}")),
            );
            state.runner.emit_event(
                "info",
                None,
                None,
                "sftp_file_op",
                format!("Extracted archive ({} entries) on '{}'", count, srv.name),
            );
            Json(serde_json::json!({ "ok": true, "dest_dir": dest, "entries": count }))
                .into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileUploadQuery {
    pub server_id: String,
    pub dir: String,
    pub filename: String,
}

/// Streaming upload: writes incoming HTTP body chunks directly to SFTP (~64 KiB peak RAM)
/// on a dedicated session so large uploads never stall directory browsing.
pub async fn files_upload(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Query(q): Query<FileUploadQuery>,
    body: Body,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let target_full = format!(
        "{}/{}",
        q.dir.trim_end_matches('/'),
        q.filename.trim_start_matches('/')
    );
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &q.server_id,
        OpsAction::SftpWrite,
        &[&q.dir, &target_full],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let step_target = format!("{}:{}", srv.id, target_full);
    if let Err(msg) = state.security.consume_step_up(
        &sess.session_id,
        &headers,
        "files.write",
        &step_target,
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.upload",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_resp("files.write", &step_target, msg);
    }

    let conn = match connect_dedicated(&state, &cfg, &srv.ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let stream = body.into_data_stream();
    let res = upload_file_stream_checked(&conn.sftp, &q.dir, &q.filename, stream, conn.io_timeout)
        .await;
    conn.close().await;
    match res {
        Ok(AtomicWriteOutcome::Committed(out)) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.upload",
                &srv.id,
                "success",
                Some(&format!("bytes={}", out.size)),
            );
            state.runner.emit_event(
                "info",
                None,
                None,
                "sftp_file_op",
                format!("Uploaded file to '{}' ({} bytes)", srv.name, out.size),
            );
            Json(out).into_response()
        }
        Ok(AtomicWriteOutcome::CommitUncertain {
            target_path,
            tmp_path,
            expected_size,
            expected_sha256,
            cause,
            ..
        }) => {
            let fresh_conn = match connect_dedicated(&state, &cfg, &srv.ssh, 0).await {
                Ok(c) => c,
                Err(_) => {
                    return err_resp(
                        StatusCode::BAD_GATEWAY,
                        format!(
                            "上传提交时连接中断且无法重连核对远端状态（未盲目重放）：{cause}"
                        ),
                    );
                }
            };
            let cancel = state.shutdown.child_token();
            let check = reconcile_uncertain_remote_write(
                &fresh_conn,
                &target_path,
                &tmp_path,
                expected_size,
                &expected_sha256,
                &cancel,
            )
            .await;
            fresh_conn.close().await;
            match check {
                Ok(true) => {
                    let file_name = target_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&q.filename)
                        .to_string();
                    let out = UploadResult {
                        path: target_path,
                        file_name,
                        size: expected_size,
                        sha256: expected_sha256,
                    };
                    let _ = state.db.record_audit(
                        "admin",
                        &sess.auth_method,
                        "files.upload",
                        &srv.id,
                        "success",
                        Some(&format!("reconciled bytes={}", out.size)),
                    );
                    state.runner.emit_event(
                        "info",
                        None,
                        None,
                        "sftp_file_op",
                        format!(
                            "Verified committed upload to '{}' ({} bytes) after disconnect",
                            srv.name, out.size
                        ),
                    );
                    Json(out).into_response()
                }
                Ok(false) => err_resp(
                    StatusCode::BAD_GATEWAY,
                    format!(
                        "上传提交时连接中断，已核对远端状态：原文件保持未修改，已清理临时文件（原因：{cause}）"
                    ),
                ),
                Err(e) => map_sftp_err(e),
            }
        }
        Err(e) => map_sftp_err(e),
    }
}

pub async fn files_download(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FilePathBody>,
) -> Response {
    let path = match normalize_remote_path(&body.path) {
        Ok(p) if p != "." && p != "/" => p,
        Ok(_) => return err_resp(StatusCode::BAD_REQUEST, "cannot download a directory"),
        Err(e) => return map_sftp_err(e),
    };
    if let Err(e) = guard_sensitive_read_path(&path) {
        return map_sftp_err(e);
    }
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::SftpRead,
        &[&path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_dedicated(&state, &cfg, &srv.ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let meta = match timeout(conn.io_timeout, conn.sftp.metadata(&path)).await {
        Ok(Ok(m)) => m,
        Ok(Err(e)) => {
            conn.close().await;
            return err_resp(StatusCode::NOT_FOUND, format!("cannot stat '{path}': {e}"));
        }
        Err(_) => {
            conn.close().await;
            return err_resp(StatusCode::GATEWAY_TIMEOUT, "timed out stating remote file");
        }
    };
    if meta.file_type().is_dir() {
        conn.close().await;
        return err_resp(StatusCode::BAD_REQUEST, "cannot download a directory directly");
    }
    let size = meta.len();
    let file_name = path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("download.bin")
        .to_string();

    let mut remote_file = match timeout(conn.io_timeout, conn.sftp.open(&path)).await {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => {
            conn.close().await;
            return err_resp(StatusCode::BAD_GATEWAY, format!("failed opening '{path}': {e}"));
        }
        Err(_) => {
            conn.close().await;
            return err_resp(StatusCode::GATEWAY_TIMEOUT, "timed out opening remote file");
        }
    };

    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(4);
    let io_timeout = conn.io_timeout;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match timeout(io_timeout, remote_file.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if tx.send(Ok(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                        break;
                    }
                }
                Ok(Err(e)) => {
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    break;
                }
                Err(_) => {
                    let _ = tx
                        .send(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "SFTP read timed out",
                        )))
                        .await;
                    break;
                }
            }
        }
        drop(remote_file);
        conn.close().await;
    });

    let safe_ascii_name: String = file_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let disposition = format!(r#"attachment; filename="{safe_ascii_name}""#);

    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    if let Ok(len_val) = HeaderValue::from_str(&size.to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
    }
    resp
}

#[derive(Deserialize)]
pub struct FileRunScriptBody {
    pub server_id: String,
    pub path: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default = "default_script_timeout")]
    pub timeout_secs: u64,
}

fn default_script_timeout() -> u64 {
    120
}

pub async fn files_run_script(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<FileRunScriptBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::RemoteExec,
        &[&body.path],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let step_target = format!("{}:{}", srv.id, body.path);
    if let Err(msg) = state.security.consume_step_up(
        &sess.session_id,
        &headers,
        "ops.exec",
        &step_target,
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "ops.exec",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_resp("ops.exec", &step_target, msg);
    }

    let timeout_secs = body.timeout_secs.clamp(5, 600);
    let conn = match connect_dedicated(&state, &cfg, &srv.ssh, timeout_secs.saturating_add(60)).await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let cancel = state.shutdown.child_token();
    let res = run_remote_script(
        &conn,
        &body.path,
        &body.args,
        timeout_secs,
        &cfg.security,
        &cancel,
    )
    .await;
    conn.close().await;

    match res {
        Ok(exec_res) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "ops.exec",
                &srv.id,
                if exec_res.exit_code == 0 { "success" } else { "error" },
                Some(&format!("exit={} ms={}", exec_res.exit_code, exec_res.duration_ms)),
            );
            state.runner.emit_event(
                if exec_res.exit_code == 0 { "info" } else { "warn" },
                None,
                None,
                "sftp_script_exec",
                format!(
                    "Executed remote script on '{}' (exit={}, {}ms)",
                    srv.name, exec_res.exit_code, exec_res.duration_ms
                ),
            );
            Json(exec_res).into_response()
        }
        Err(e) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "ops.exec",
                &srv.id,
                "error",
                Some(&e.to_string()),
            );
            map_sftp_err(e)
        }
    }
}
