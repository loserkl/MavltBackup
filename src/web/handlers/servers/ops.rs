//! Managed server telemetry, diagnostics, systemd/Docker lifecycle, JVM, configs, and log center.

use super::*;
use crate::error::MavltBackupError;

pub async fn server_metrics(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &[],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let scope = format!("ops:{}", srv.id);
    let cancel = state.shutdown.child_token();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        collect_server_metrics_for_os(conn, srv.os, &cancel).await
    });
    match res {
        Ok(metrics) => {
            let cpu_pct = metrics.cpu_usage_pct.unwrap_or_else(|| {
                let load = metrics.load_avg.first().copied().unwrap_or(0.0);
                ((load / metrics.cpu_cores.max(1) as f64) * 100.0).min(100.0)
            });
            let max_disk = metrics
                .disks
                .iter()
                .map(|d| d.use_pct as f64)
                .fold(0.0_f64, f64::max);
            let _ = state.db.record_server_metric_sample(
                &srv.id,
                cpu_pct,
                metrics.mem_usage_pct,
                max_disk,
                metrics.net_total_rx_bytes,
                metrics.net_total_tx_bytes,
                metrics.tcp_established,
                metrics.tcp_syn_recv,
                metrics.security_pulse.ssh_failed_24h,
                metrics.alerts.len(),
                metrics.latency_ms,
            );
            Json(metrics).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct MetricsHistoryQuery {
    #[serde(default = "default_metrics_history_limit")]
    pub limit: usize,
}

fn default_metrics_history_limit() -> usize {
    48
}

pub async fn server_metrics_history(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
    Query(q): Query<MetricsHistoryQuery>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &[],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match state
        .db
        .list_server_metric_samples(&srv.id, q.limit.clamp(1, 2000))
    {
        Ok(samples) => Json(serde_json::json!({
            "server_id": srv.id,
            "samples": samples,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct DiagnoseBody {
    pub action: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub custom_cmd: Option<String>,
    #[serde(default)]
    pub allow_rm_wildcard: bool,
}

pub async fn server_diagnose(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<DiagnoseBody>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let action = body.action.trim().to_string();
    let ops_action = if action == "custom" {
        OpsAction::RemoteExec
    } else {
        OpsAction::RemoteCommandRead
    };
    let eff_path_candidate = body
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            body.path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    let path_scoped_action = matches!(
        action.as_str(),
        "disk_hogs" | "large_files" | "recent_modified"
    );
    let srv_ref = cfg.servers.iter().find(|s| s.id == id.trim());
    let pre_default_path = srv_ref
        .and_then(|s| s.default_path.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let check_paths: Vec<&str> = if path_scoped_action {
        let srv_is_win = srv_ref.is_some_and(|s| s.os.is_windows());
        let default_p = if srv_is_win {
            if action == "recent_modified" {
                "C:/ProgramData/ssh"
            } else {
                "C:/"
            }
        } else if action == "recent_modified" {
            "/etc"
        } else {
            "/"
        };
        let p = eff_path_candidate.or(pre_default_path).unwrap_or(default_p);
        vec![p]
    } else {
        vec![]
    };
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, ops_action, &check_paths) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let eff_path = eff_path_candidate
        .or(srv.default_path.as_deref())
        .map(|s| s.to_string());
    let custom_cmd = body.custom_cmd.clone();
    let mut rm_wildcard_overridden = false;
    if action == "custom" {
        let raw_custom = custom_cmd.as_deref().unwrap_or("").trim();
        let enforce_rm_wild_policy =
            cfg.security.block_rm_wildcard_or_relative && cfg.security.step_up_enabled;
        let enforce_rm_wild = enforce_rm_wild_policy && !body.allow_rm_wildcard;
        if let Err(e) = crate::security::exec_guard::audit_dangerous_ops_command_for_os(
            srv.os,
            raw_custom,
            enforce_rm_wild,
        ) {
            if enforce_rm_wild_policy
                && !body.allow_rm_wildcard
                && crate::security::exec_guard::is_rm_wildcard_block_err(&e)
            {
                let su_target = format!("{}:custom", srv.id);
                let srv_hash = server_config_hash(&srv);
                let change_digest = state.security.compute_protected_digest(
                    &sess.session_id,
                    "ops.exec.rm_wildcard",
                    &su_target,
                    &[&srv_hash, eff_path.as_deref().unwrap_or(""), raw_custom],
                );
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "ops.exec.rm_wildcard",
                    &srv.id,
                    "denied",
                    Some("rm_wildcard_blocked"),
                );
                return rm_wildcard_step_up_resp(
                    &su_target,
                    &change_digest,
                    format!("{e}。输入管理密码可放行本次执行，或勾选下方选项永久关闭此限制。"),
                );
            }
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "ops.exec.blocked",
                &format!("{}:custom", srv.id),
                "denied",
                Some(&e.to_string()),
            );
            return err_resp(StatusCode::FORBIDDEN, e.to_string());
        }
        if body.allow_rm_wildcard && cfg.security.step_up_enabled {
            let su_target = format!("{}:custom", srv.id);
            let srv_hash = server_config_hash(&srv);
            let change_digest = state.security.compute_protected_digest(
                &sess.session_id,
                "ops.exec.rm_wildcard",
                &su_target,
                &[&srv_hash, eff_path.as_deref().unwrap_or(""), raw_custom],
            );
            if let Err(msg) = state.security.consume_step_up_bound(
                &sess.session_id,
                &headers,
                "ops.exec.rm_wildcard",
                &su_target,
                Some(&change_digest),
            ) {
                if enforce_rm_wild_policy {
                    return rm_wildcard_step_up_resp(
                        &su_target,
                        &change_digest,
                        format!(
                            "{}（{}）",
                            crate::security::exec_guard::RM_WILDCARD_BLOCK_MSG,
                            msg
                        ),
                    );
                }
                if cfg.security.requires_step_up_for_remote_exec() {
                    let exec_digest = state.security.compute_protected_digest(
                        &sess.session_id,
                        "ops.exec",
                        &su_target,
                        &[&srv_hash, eff_path.as_deref().unwrap_or(""), raw_custom],
                    );
                    if let Err(msg2) = state.security.consume_step_up_bound(
                        &sess.session_id,
                        &headers,
                        "ops.exec",
                        &su_target,
                        Some(&exec_digest),
                    ) {
                        let _ = state.db.record_audit(
                            "admin",
                            &sess.auth_method,
                            "ops.diagnose.custom",
                            &srv.id,
                            "denied",
                            Some(msg2),
                        );
                        return step_up_required_with_digest_resp(
                            "ops.exec",
                            &su_target,
                            Some(&exec_digest),
                            msg2,
                        );
                    }
                }
            }
            rm_wildcard_overridden = true;
        } else if !cfg.security.step_up_enabled {
            rm_wildcard_overridden = true;
        } else if cfg.security.requires_step_up_for_remote_exec() {
            let su_target = format!("{}:custom", srv.id);
            let srv_hash = server_config_hash(&srv);
            let change_digest = state.security.compute_protected_digest(
                &sess.session_id,
                "ops.exec",
                &su_target,
                &[
                    &srv_hash,
                    eff_path.as_deref().unwrap_or(""),
                    custom_cmd.as_deref().unwrap_or("").trim(),
                ],
            );
            if let Err(msg) = state.security.consume_step_up_bound(
                &sess.session_id,
                &headers,
                "ops.exec",
                &su_target,
                Some(&change_digest),
            ) {
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "ops.diagnose.custom",
                    &srv.id,
                    "denied",
                    Some(msg),
                );
                return step_up_required_with_digest_resp(
                    "ops.exec",
                    &su_target,
                    Some(&change_digest),
                    msg,
                );
            }
        }
    }
    let cancel = state.shutdown.child_token();
    let mut sec = cfg.security.clone();
    if rm_wildcard_overridden {
        sec.block_rm_wildcard_or_relative = false;
    }
    let scope = format!("ops:{}", srv.id);
    let allowed_paths = srv.capabilities.allowed_paths.clone();

    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, ops_action, |conn| {
        async {
            if path_scoped_action {
                let default_scoped = if srv.os.is_windows() {
                    if action == "recent_modified" {
                        "C:/ProgramData/ssh"
                    } else {
                        "C:/"
                    }
                } else if action == "recent_modified" {
                    "/etc"
                } else {
                    "/"
                };
                let scoped_path = eff_path.as_deref().unwrap_or(default_scoped);
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    scoped_path,
                    &allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await?;
            }
            run_server_diagnostic_for_os(
                conn,
                srv.os,
                &action,
                eff_path.as_deref(),
                custom_cmd.as_deref(),
                &sec,
                &cancel,
            )
            .await
        }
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
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &[],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let n = body.lines.clamp(10, 500);
    let (cmd, stdin_bytes) = if srv.os.is_windows() {
        let ps = format!(
            "& docker logs --tail {n} -- {} 2>&1; exit $LASTEXITCODE",
            crate::common::windows_path::powershell_single_quote(cname)
        );
        crate::common::windows_path::build_powershell_invocation(&ps)
    } else {
        (
            format!(
                "docker logs --tail {n} -- {} 2>&1",
                shell_single_quote(cname)
            ),
            None,
        )
    };
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        conn.exec_remote(
            &cmd,
            stdin_bytes.as_deref(),
            std::time::Duration::from_secs(20),
            &cancel,
        )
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

#[derive(Deserialize)]
pub struct DockerActionBody {
    pub container: String,
    pub action: String,
}

/// Inspects (read-only) or starts/stops/restarts (requires `RemoteExec` + step-up) a Docker container.
pub async fn server_docker_action(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<DockerActionBody>,
) -> Response {
    let cname = match validate_docker_container_name(&body.container) {
        Ok(v) => v,
        Err(e) => return map_sftp_err(e),
    };
    let action = body.action.trim().to_ascii_lowercase();
    let ops_action = match action.as_str() {
        "inspect" => OpsAction::RemoteCommandRead,
        "start" | "stop" | "restart" => OpsAction::RemoteExec,
        _ => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "action must be 'inspect', 'start', 'stop', or 'restart'",
            );
        }
    };
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, ops_action, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let audit_action = format!("ops.docker.{action}");
    if action != "inspect" && cfg.security.requires_step_up_for_remote_exec() {
        let su_target = format!("{}:docker:{action}:{cname}", srv.id);
        let srv_hash = server_config_hash(&srv);
        let change_digest = state.security.compute_protected_digest(
            &sess.session_id,
            &audit_action,
            &su_target,
            &[&srv_hash, &action, &cname],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            &audit_action,
            &su_target,
            Some(&change_digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                &audit_action,
                &srv.id,
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                &audit_action,
                &su_target,
                Some(&change_digest),
                msg,
            );
        }
    }
    let scope = format!("ops:{}", srv.id);
    let cancel = state.shutdown.child_token();
    let res = if action == "inspect" {
        run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
            inspect_docker_container_for_os(conn, srv.os, &cname, &cancel).await
        })
    } else {
        let act = action.clone();
        run_pooled_write!(
            &state,
            &sess,
            &cfg,
            &scope,
            &srv,
            OpsAction::RemoteExec,
            |conn| run_docker_lifecycle_action_for_os(conn, srv.os, &cname, &act, &cancel).await
        )
    };
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                &audit_action,
                &srv.id,
                if out.exit_code == 0 {
                    "success"
                } else {
                    "error"
                },
                Some(&format!("container={cname} exit={}", out.exit_code)),
            );
            Json(out).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

pub async fn server_services(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &[],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        list_services_for_os(conn, srv.os, &cancel).await
    });
    match res {
        Ok(services) => Json(serde_json::json!({ "services": services })).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct ServiceActionBody {
    pub unit: String,
    pub action: String,
}

/// Views `status` (read-only) or executes `start`/`stop`/`restart`/`reload` (requires `RemoteExec` + step-up) on a systemd unit.
pub async fn server_service_action(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<ServiceActionBody>,
) -> Response {
    let action = body.action.trim().to_ascii_lowercase();
    let ops_action = match action.as_str() {
        "status" => OpsAction::RemoteCommandRead,
        "start" | "stop" | "restart" | "reload" => OpsAction::RemoteExec,
        _ => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "action must be 'status', 'start', 'stop', 'restart', or 'reload'",
            );
        }
    };
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, ops_action, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let unit = match if srv.os.is_windows() {
        crate::ssh::ops::windows::validate_windows_service_name(&body.unit)
    } else {
        validate_systemd_unit_name(&body.unit)
    } {
        Ok(v) => v,
        Err(e) => return map_sftp_err(e),
    };
    let audit_action = format!("ops.service.{action}");
    if action != "status" && cfg.security.requires_step_up_for_remote_exec() {
        let su_target = format!("{}:service:{action}:{unit}", srv.id);
        let srv_hash = server_config_hash(&srv);
        let change_digest = state.security.compute_protected_digest(
            &sess.session_id,
            &audit_action,
            &su_target,
            &[&srv_hash, &action, &unit],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            &audit_action,
            &su_target,
            Some(&change_digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                &audit_action,
                &srv.id,
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                &audit_action,
                &su_target,
                Some(&change_digest),
                msg,
            );
        }
    }
    let scope = format!("ops:{}", srv.id);
    let cancel = state.shutdown.child_token();
    let res = if action == "status" {
        run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
            run_service_action_for_os(conn, srv.os, &unit, "status", &cancel).await
        })
    } else {
        let act = action.clone();
        run_pooled_write!(
            &state,
            &sess,
            &cfg,
            &scope,
            &srv,
            OpsAction::RemoteExec,
            |conn| run_service_action_for_os(conn, srv.os, &unit, &act, &cancel).await
        )
    };
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                &audit_action,
                &srv.id,
                if out.exit_code == 0 {
                    "success"
                } else {
                    "error"
                },
                Some(&format!("unit={unit} exit={}", out.exit_code)),
            );
            Json(out).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

pub async fn server_log_sources(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &[],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        discover_server_log_sources_for_os(conn, srv.os, &cancel).await
    });
    match res {
        Ok(sources) => Json(sources).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

/// Discovers common editable server config files (Nginx/MySQL/Redis/System/App) safely in read-only mode.
pub async fn server_config_files(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &[],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let default_path = srv.default_path.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        discover_server_config_files_for_os(
            conn,
            srv.os,
            default_path.as_deref(),
            &allowed_paths,
            &cancel,
        )
        .await
    });
    match res {
        Ok(catalog) => Json(catalog).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct ConfigValidateBody {
    pub validator: String,
    #[serde(default)]
    pub path: Option<String>,
}

/// Read-only allowlisted configuration syntax test (e.g. `nginx -t`, `sshd -t`, `haproxy -c`, `caddy validate`).
pub async fn server_config_validate(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
    Json(body): Json<ConfigValidateBody>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let validator = body.validator.trim().to_string();
    let effective_path: Option<String> = match validator.as_str() {
        "haproxy" => Some(
            body.path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/etc/haproxy/haproxy.cfg")
                .to_string(),
        ),
        "caddy" => Some(
            body.path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/etc/caddy/Caddyfile")
                .to_string(),
        ),
        "systemd" => body
            .path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        _ => body
            .path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
    };
    let check_paths: Vec<&str> = effective_path.as_deref().into_iter().collect();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &check_paths,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let path = effective_path.clone();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            if let Some(ref p) = path {
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    p,
                    &allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await?;
                let canon =
                    match tokio::time::timeout(conn.io_timeout, conn.sftp.canonicalize(p)).await {
                        Ok(Ok(c)) => c,
                        Ok(Err(e)) => {
                            return Err(MavltBackupError::Sftp(format!(
                                "无法解析配置文件真实路径 '{p}': {e}"
                            )));
                        }
                        Err(_) => {
                            return Err(MavltBackupError::Sftp("解析配置文件真实路径超时".into()));
                        }
                    };
                guard_sensitive_read_path_for_os(srv.os, &canon)?;
            }
            validate_server_config_for_os(conn, srv.os, &validator, path.as_deref(), &cancel).await
        }
        .await
    });
    match res {
        Ok(out) => Json(out).into_response(),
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
    #[serde(default)]
    pub before_lines: usize,
    #[serde(default)]
    pub after_lines: usize,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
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
    let cfg = state.config.read_unpoisoned().clone();
    let check_paths: Vec<&str> = if body.kind.trim() == "file" {
        let t = body.target.trim();
        if t.is_empty() {
            vec![]
        } else {
            vec![t]
        }
    } else {
        vec![]
    };
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &check_paths,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let kind = body.kind.clone();
    let target = body.target.clone();
    let lines = body.lines;
    let keyword = body.keyword.clone();
    let level = body.level.clone();
    let before_lines = body.before_lines;
    let after_lines = body.after_lines;
    let since = body.since.clone();
    let until = body.until.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            if kind.trim() == "file" {
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    &target,
                    &allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await?;
                let canon = match tokio::time::timeout(
                    conn.io_timeout,
                    conn.sftp.canonicalize(target.trim()),
                )
                .await
                {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => {
                        return Err(MavltBackupError::Sftp(format!(
                            "无法解析日志文件真实路径 '{}': {e}",
                            target.trim()
                        )));
                    }
                    Err(_) => {
                        return Err(MavltBackupError::Sftp("解析日志文件真实路径超时".into()));
                    }
                };
                guard_sensitive_read_path_for_os(srv.os, &canon)?;
            }
            read_server_log_for_os(
                conn,
                srv.os,
                &kind,
                &target,
                lines,
                keyword.as_deref(),
                level.as_deref(),
                before_lines,
                after_lines,
                since.as_deref(),
                until.as_deref(),
                &cancel,
            )
            .await
        }
        .await
    });
    match res {
        Ok(out) => Json(out).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

fn sanitize_download_filename_part(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    cleaned.trim_matches('_').chars().take(64).collect()
}

pub async fn server_download_log(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
    Json(body): Json<ServerLogQueryBody>,
) -> Response {
    let range = match parse_log_time_range(body.since.as_deref(), body.until.as_deref()) {
        Ok(v) => v,
        Err(e) => return map_sftp_err(e),
    };
    let cfg = state.config.read_unpoisoned().clone();
    let check_paths: Vec<&str> = if body.kind.trim() == "file" {
        let t = body.target.trim();
        if t.is_empty() {
            vec![]
        } else {
            vec![t]
        }
    } else {
        vec![]
    };
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &check_paths,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let kind = body.kind.clone();
    let target = body.target.clone();
    let lines = body.lines;
    let keyword = body.keyword.clone();
    let level = body.level.clone();
    let before_lines = body.before_lines;
    let after_lines = body.after_lines;
    let since = body.since.clone();
    let until = body.until.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            if kind.trim() == "file" {
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    &target,
                    &allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await?;
                if let Ok(canon) = conn.sftp.canonicalize(target.trim()).await {
                    guard_sensitive_read_path_for_os(srv.os, &canon)?;
                }
            }
            export_server_log_for_os(
                conn,
                srv.os,
                &kind,
                &target,
                lines,
                keyword.as_deref(),
                level.as_deref(),
                before_lines,
                after_lines,
                since.as_deref(),
                until.as_deref(),
                &cancel,
            )
            .await
        }
        .await
    });
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "ops.logs.export",
                &format!("{}:{}", srv.id, out.target),
                "success",
                Some(&format!(
                    "kind={} lines={} since={} until={} truncated={}",
                    out.kind,
                    out.line_count,
                    range.since.as_deref().unwrap_or("-"),
                    range.until.as_deref().unwrap_or("-"),
                    out.truncated,
                )),
            );
            let base = {
                let target_leaf = remote_path_basename_for_os(srv.os, &out.target);
                let s = sanitize_download_filename_part(&target_leaf);
                if s.is_empty() {
                    "server".to_string()
                } else {
                    s
                }
            };
            let range_suffix = match (&range.since, &range.until) {
                (Some(s), Some(u)) => format!(
                    "_{}_{}",
                    s.replace(['-', ':'], "").replace(' ', "-"),
                    u.replace(['-', ':'], "").replace(' ', "-")
                ),
                (Some(s), None) => format!("_from-{}", s.replace(['-', ':'], "").replace(' ', "-")),
                (None, Some(u)) => format!("_to-{}", u.replace(['-', ':'], "").replace(' ', "-")),
                (None, None) => String::new(),
            };
            let fname = format!("{base}{range_suffix}.log");
            let mut resp = Response::new(Body::from(out.content));
            let hdrs = resp.headers_mut();
            hdrs.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{fname}\"")) {
                hdrs.insert(header::CONTENT_DISPOSITION, v);
            }
            if let Ok(v) = HeaderValue::from_str(&out.line_count.to_string()) {
                hdrs.insert("x-mavltbackup-lines", v);
            }
            hdrs.insert(
                "x-mavltbackup-truncated",
                HeaderValue::from_static(if out.truncated { "true" } else { "false" }),
            );
            if let Ok(v) = HeaderValue::from_str(&out.duration_ms.to_string()) {
                hdrs.insert("x-mavltbackup-duration-ms", v);
            }
            resp
        }
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct ScanLogDirBody {
    pub dir: String,
}

pub async fn server_scan_log_dir(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
    Json(body): Json<ScanLogDirBody>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let dir = body.dir.trim().to_string();
    let check_paths: Vec<&str> = if dir.is_empty() {
        vec![]
    } else {
        vec![dir.as_str()]
    };
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &check_paths,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            verify_remote_path_within_allowed_roots_for_os(
                &conn.sftp,
                srv.os,
                &dir,
                &allowed_paths,
                false,
                conn.io_timeout,
            )
            .await?;
            if let Ok(canon) = conn.sftp.canonicalize(&dir).await {
                guard_sensitive_read_path_for_os(srv.os, &canon)?;
            }
            scan_remote_log_dir_for_os(conn, srv.os, &dir, &cancel).await
        }
        .await
    });
    match res {
        Ok(files) => Json(serde_json::json!({ "dir": dir, "files": files })).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

pub async fn server_java_apps(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &[],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        discover_java_apps_for_os(conn, srv.os, &cancel).await
    });
    match res {
        Ok(apps) => Json(apps).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct JavaInspectBody {
    pub pid: u32,
    #[serde(default = "default_java_inspect_action")]
    pub action: String,
}

fn default_java_inspect_action() -> String {
    "summary".into()
}

pub async fn server_java_inspect(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Path(id): Path<String>,
    Json(body): Json<JavaInspectBody>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &id,
        OpsAction::RemoteCommandRead,
        &[],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let pid = body.pid;
    let action = body.action.trim().to_string();
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        inspect_java_process_for_os(conn, srv.os, pid, &action, &cancel).await
    });
    match res {
        Ok(out) => Json(out).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

// ---------------------------------------------------------------------------
// Visual Remote SFTP File Manager APIs (Pooled for Instant Windows-like UX)
// ---------------------------------------------------------------------------
