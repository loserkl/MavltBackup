//! Managed server CRUD inventory and connectivity test endpoints.

use super::*;

/// Lists ONLY explicitly configured Ops servers (backup jobs NEVER auto-promote into Ops hosts).
pub async fn list_servers(State(state): State<WebState>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let mut out = Vec::with_capacity(cfg.servers.len());

    for srv in &cfg.servers {
        out.push(serde_json::json!({
            "id": srv.id,
            "source": "managed",
            "name": srv.name,
            "os": srv.os,
            "access_mode": srv.access_mode,
            "group": srv.group,
            "tags": srv.tags,
            "notes": srv.notes,
            "default_path": srv.default_path,
            "rdp_port": srv.rdp_port,
            "rdp_target_host": srv.rdp_target_host,
            "rdp_domain": srv.rdp_domain,
            "rdp_username": srv.rdp_username,
            "rdp_password_ref": srv.rdp_password_ref,
            "rdp_tls_fingerprint": srv.rdp_tls_fingerprint,
            "rdp_shared_dir": srv.rdp_shared_dir,
            "ssh": srv.ssh,
            "capabilities": srv.capabilities,
            "config_hash": server_config_hash(srv),
            "suspended_reason": cfg.suspended_server_reason(&srv.id),
            // Kept as an empty array for API compatibility (backup jobs never auto-link to Ops servers).
            "linked_jobs": [],
        }));
    }

    Json(out).into_response()
}

pub async fn upsert_server(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(draft): Json<ServerDraft>,
) -> Response {
    let server;
    {
        let _pins = state.security.host_key_mutation.lock_unpoisoned();
        let mut cfg = state.config.write_unpoisoned();
        let prev_srv = cfg.servers.iter().find(|s| s.id == draft.server.id);
        let prev_hash = prev_srv
            .map(server_config_hash)
            .unwrap_or_else(|| "new".to_string());
        let provided_hash = draft
            .config_hash
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if provided_hash != Some(prev_hash.as_str()) {
            return err_code_resp(
                StatusCode::CONFLICT,
                "config_conflict",
                "服务器配置版本缺失或已过期（可能已被其他会话修改或编号已占用），请重新加载确认后再保存",
            );
        }
        // A suspended injected host may only be approved through a brand-new identity
        // check and a content-bound confirmation. Preview and execution stay blocked.
        let suspended = cfg.suspended_server_reason(&draft.server.id).is_some();
        let mut review_cfg = cfg.clone();
        review_cfg.clear_server_suspension(&draft.server.id);
        let approved = prev_srv.filter(|_| !suspended);
        let (mut candidate, values) = match draft.prepare(&review_cfg, &state.db, approved) {
            Ok(v) => v,
            Err(e) => return map_sftp_err(e),
        };
        let ssh = &candidate.ssh;
        if candidate.uses_ssh()
            && ((cfg.effective_ssh_host_key_policy(ssh) != HostKeyPolicy::Strict
                && !state.verifier.has_pinned_key(&ssh.host, ssh.port))
                || ssh.jump_host.as_deref().is_some_and(|j| {
                    cfg.effective_jump_host_key_policy(j) != HostKeyPolicy::Strict
                        && !state.verifier.has_pinned_key(&j.host, j.port)
                }))
        {
            return err_code_resp(
                StatusCode::FORBIDDEN,
                "strict_required",
                "未核对指纹的目标和跳板机只允许以严格校验离线保存，请先确认指纹或调整策略",
            );
        }
        let mut risk_changes = detect_server_security_changes_with_defaults(
            approved.map(|p| (p, cfg.security.default_host_key_policy)),
            &candidate,
            cfg.security.default_host_key_policy,
        );
        if suspended {
            risk_changes.push("确认并恢复暂停的运维主机".into());
        }
        if !values.is_empty() {
            risk_changes.push("新建并绑定运维凭据".into());
        }
        if !risk_changes.is_empty() {
            if let Some(alert) = cfg.baseline_alert() {
                return err_code_resp(
                    StatusCode::CONFLICT,
                    "baseline_unavailable",
                    format!("安全基线存在读写或损坏告警，已阻止新增运维授权：{alert}"),
                );
            }
            let server = &candidate;
            let change_digest =
                match ServerSaveApproval::new(&state, &sess, &cfg, &prev_hash, server, &values)
                    .and_then(|approval| {
                        approval.pinned_digest(&state, &sess, &ssh.host, ssh.port, false)
                    }) {
                    Ok(digest) => digest,
                    Err(e) => return map_sftp_err(e),
                };
            if cfg.security.requires_step_up_for_settings() {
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
        }

        let mut created = Vec::new();
        let save = (|| -> crate::error::Result<()> {
            persist_server_secrets(&state, &mut candidate, values, &mut created)?;
            if candidate.uses_ssh() {
                authorize_secret_ref_for_ssh(&state.db, &candidate.ssh, "ops")?;
            }
            if candidate.uses_direct_rdp() || candidate.capabilities.allow_rdp {
                authorize_secret_ref_for_rdp(&state.db, &candidate)?;
            }
            let mut updated = cfg.clone();
            updated.clear_server_suspension(&candidate.id);
            if let Some(existing) = updated.servers.iter_mut().find(|s| s.id == candidate.id) {
                *existing = candidate.clone();
            } else {
                updated.servers.push(candidate.clone());
            }
            if !state.security.session_still_active(&sess) {
                return Err(crate::error::MavltBackupError::Cancelled);
            }
            crate::services::baseline::save_web_config(
                &state.db,
                &state.config_path,
                &cfg,
                &updated,
            )?;
            *cfg = updated;
            Ok(())
        })();
        if let Err(e) = save {
            for name in created {
                let _ = state.db.delete_secret_binding(&name);
                let _ = state.secrets.delete(&name);
            }
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        server = candidate;
    }

    state.invalidate_all_pools().await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "server.save",
        &server.id,
        "success",
        Some(&format!(
            "os={} diag={} write={} delete={} exec={} rdp={}",
            server.os.as_str(),
            server.capabilities.allow_diagnostics,
            server.capabilities.allow_file_write,
            server.capabilities.allow_file_delete,
            server.capabilities.allow_remote_exec,
            server.capabilities.allow_rdp
        )),
    );
    state
        .runner
        .emit_event("info", None, None, "config_updated", "Saved managed server");
    Json(serde_json::json!({ "ok": true, "id": server.id })).into_response()
}

#[derive(Deserialize, Default)]
pub struct DeleteServerQuery {
    #[serde(default)]
    pub config_hash: Option<String>,
}

pub async fn delete_server(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<DeleteServerQuery>,
) -> Response {
    let provided_hash = q
        .config_hash
        .as_deref()
        .or_else(|| {
            headers
                .get("x-mavltbackup-config-hash")
                .and_then(|v| v.to_str().ok())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let current_hash = {
        let cfg = state.config.read_unpoisoned();
        let Some(srv) = cfg.servers.iter().find(|s| s.id == id) else {
            return err_resp(
                StatusCode::NOT_FOUND,
                format!("managed server '{id}' not found"),
            );
        };
        server_config_hash(srv)
    };
    if provided_hash.as_deref() != Some(current_hash.as_str()) {
        return err_code_resp(
            StatusCode::CONFLICT,
            "config_conflict",
            "删除服务器需携带当前配置版本（config_hash），或配置已被修改，请刷新后重新确认",
        );
    }
    if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_delete()
    {
        let change_digest = state.security.compute_protected_digest(
            &sess.session_id,
            "server.delete",
            &id,
            &[&current_hash],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "server.delete",
            &id,
            Some(&change_digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "server.delete",
                &id,
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "server.delete",
                &id,
                Some(&change_digest),
                msg,
            );
        }
    }
    {
        let mut cfg = state.config.write_unpoisoned();
        let Some(existing) = cfg.servers.iter().find(|s| s.id == id) else {
            return err_resp(
                StatusCode::NOT_FOUND,
                format!("managed server '{id}' not found"),
            );
        };
        if server_config_hash(existing) != current_hash {
            return err_code_resp(
                StatusCode::CONFLICT,
                "config_conflict",
                "服务器配置在确认期间已发生变更，已取消删除，请重新加载确认",
            );
        }
        let mut updated = cfg.clone();
        updated.clear_server_suspension(&id);
        updated.servers.retain(|s| s.id != id);
        if !state.security.session_still_active(&sess) {
            return err_resp(StatusCode::UNAUTHORIZED, "当前会话已失效");
        }
        if let Err(e) = crate::services::baseline::save_web_config(
            &state.db,
            &state.config_path,
            &cfg,
            &updated,
        ) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        *cfg = updated;
    }

    state.invalidate_all_pools().await;
    let _ = state.db.delete_server_metric_samples(&id);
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
    let cfg = state.config.read_unpoisoned().clone();
    let is_rdp_only = cfg
        .servers
        .iter()
        .find(|s| s.id == id)
        .is_some_and(|s| !s.uses_ssh());
    let action = if is_rdp_only {
        OpsAction::RdpTunnel
    } else {
        OpsAction::SftpRead
    };
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, action, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !srv.uses_ssh() {
        let Some(pw_ref) = srv.effective_rdp_password_ref() else {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "当前 Windows RDP 主机缺少已保存密码凭据",
            );
        };
        let password = match state.secrets.resolve(pw_ref) {
            Ok(p) => p,
            Err(e) => {
                return err_resp(
                    StatusCode::BAD_GATEWAY,
                    format!("读取 RDP 密码凭据失败：{e}"),
                )
            }
        };
        let params = crate::rdp::RdpConnectParams {
            host: srv.ssh.host.clone(),
            port: srv.rdp_port,
            username: srv.effective_rdp_username().to_string(),
            password: password.expose().to_string(),
            domain: srv.rdp_domain.clone(),
            width: 1280,
            height: 720,
            connect_timeout: std::time::Duration::from_secs(srv.ssh.connect_timeout_secs.max(10)),
            expected_tls_fingerprint: srv.rdp_tls_fingerprint.clone(),
            shared_dir: None,
        };
        return match crate::rdp::client::test_rdp_direct(params).await {
            Ok(res) => Json(res).into_response(),
            Err(e) => map_sftp_err(e),
        };
    }
    let target_policy = cfg.effective_ssh_host_key_policy(&srv.ssh);
    let jump_policy = srv
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    match test_connection(
        &srv.ssh,
        target_policy,
        jump_policy,
        &state.verifier,
        &state.secrets,
    )
    .await
    {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}
