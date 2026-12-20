//! SSH host key probing, strict trust pinning, and revocation endpoints.

use super::*;

pub async fn list_host_keys(State(state): State<WebState>) -> Response {
    match state.verifier.list_known() {
        Ok(keys) => Json(keys).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct TrustHostBody {
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    /// Optional verified SHA-256 fingerprint matched against the probed server key before pinning.
    #[serde(default)]
    expected_fingerprint: Option<String>,
    via: Option<crate::web::handlers::servers::ServerDraft>,
    approve_save: Option<crate::web::handlers::servers::ServerDraft>,
}
fn default_port() -> u16 {
    22
}

async fn inspect_host_key(
    state: &WebState,
    sess: &AuthenticatedSession,
    host: &str,
    port: u16,
    via: Option<crate::web::handlers::servers::ServerDraft>,
) -> Result<crate::ssh::client::HostKeyInfo, Response> {
    if host.is_empty() || port == 0 || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请检查主机地址和端口"));
    }
    let probe = async {
        if let Some(draft) = via {
            crate::web::handlers::servers::probe_draft_target(state, host, port, draft).await
        } else {
            probe_host_key(host, port, 15, &state.verifier)
                .await
                .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e.to_string()))
        }
    };
    tokio::select! {
        biased;
        _ = sess.cancel_token.cancelled() => Err(err_resp(StatusCode::UNAUTHORIZED, "管理会话已锁定")),
        result = tokio::time::timeout(std::time::Duration::from_secs(45), probe) =>
            result.unwrap_or_else(|_| Err(err_resp(StatusCode::GATEWAY_TIMEOUT, "指纹探测超时"))),
    }
}

/// Read-only SSH host key fingerprint probe so admins can inspect and verify SHA-256 BEFORE trusting.
pub async fn probe_host_key_info(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<TrustHostBody>,
) -> Response {
    match inspect_host_key(&state, &sess, body.host.trim(), body.port, body.via).await {
        Ok(info) => Json(info).into_response(),
        Err(response) => response,
    }
}

pub async fn trust_host_key(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<TrustHostBody>,
) -> Response {
    let host = body.host.trim();
    if host.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "host is required");
    }
    let target = format!("{host}:{}", body.port);
    let expected_fp = body
        .expected_fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(expected) = expected_fp else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "安全策略要求先探测并确认预期主机 SHA-256 指纹（expected_fingerprint）后再信任",
        );
    };
    let approval = match body.approve_save {
        Some(draft) => match crate::web::handlers::servers::prepare_trust_save(
            &state,
            &sess,
            host,
            body.port,
            body.via.as_ref(),
            draft,
        ) {
            Ok(approval) => Some(approval),
            Err(response) => return response,
        },
        None => None,
    };
    let mut parts = vec![expected];
    if let Some(save) = &approval {
        parts.extend(["approve_save", save.id.as_str(), save.digest.as_str()]);
    }
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "host_key.trust",
        &target,
        &parts,
    );
    let step_ctx = if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_security_core()
    {
        match state.security.consume_step_up_context(
            &sess.session_id,
            &headers,
            "host_key.trust",
            &target,
            Some(&change_digest),
        ) {
            Ok(context) => Some(context),
            Err(msg) => {
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "host_key.trust",
                    &target,
                    "denied",
                    Some(msg),
                );
                let prompt = match &approval {
                    Some(save) => format!("{msg}。{}", save.summary),
                    None => msg.to_owned(),
                };
                return step_up_required_with_digest_resp(
                    "host_key.trust",
                    &target,
                    Some(&change_digest),
                    prompt,
                );
            }
        }
    } else {
        None
    };
    match inspect_host_key(&state, &sess, host, body.port, body.via).await {
        Ok(info) => {
            if expected != info.fingerprint_sha256 {
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "host_key.trust",
                    &target,
                    "denied",
                    Some("fingerprint mismatch against admin-confirmed expected_fingerprint"),
                );
                return err_resp(
                    StatusCode::CONFLICT,
                    format!(
                        "主机指纹核对不一致：远端返回 {}，与确认值 {} 不符，已中止信任",
                        info.fingerprint_sha256, expected
                    ),
                );
            }
            let save_digest = {
                let _pins = state.security.host_key_mutation.lock_unpoisoned();
                if !state.security.session_still_active(&sess) {
                    return err_resp(StatusCode::UNAUTHORIZED, "确认期间会话已失效，请重新登录");
                }
                if let Some(save) = &approval {
                    if !save.jump_unchanged(&state) {
                        return err_code_resp(
                            StatusCode::CONFLICT,
                            "host_key_changed",
                            "跳板机信任记录已变化，请重新核对",
                        );
                    }
                    if state
                        .config
                        .read_unpoisoned()
                        .servers
                        .iter()
                        .any(|s| s.id == save.id)
                    {
                        return err_code_resp(
                            StatusCode::CONFLICT,
                            "config_conflict",
                            "服务器编号已被占用，请重新确认",
                        );
                    }
                }
                if state.verifier.has_pinned_key(host, body.port) {
                    use base64::Engine;
                    let Ok(blob) =
                        base64::engine::general_purpose::STANDARD.decode(&info.public_key_b64)
                    else {
                        return err_resp(StatusCode::BAD_GATEWAY, "主机公钥格式无效");
                    };
                    if state
                        .verifier
                        .read_only()
                        .verify(
                            host,
                            body.port,
                            &info.key_type,
                            &blob,
                            crate::config::HostKeyPolicy::Strict,
                        )
                        .is_err()
                    {
                        return err_code_resp(
                            StatusCode::CONFLICT,
                            "host_key_changed",
                            "已固定的主机指纹不匹配，已停止信任，请通过独立渠道核查换钥情况",
                        );
                    }
                }
                if let Err(e) = state.verifier.record_trusted(
                    &info.host,
                    info.port,
                    &info.key_type,
                    &info.public_key_b64,
                    &info.fingerprint_sha256,
                ) {
                    return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
                }
                approval
                    .as_ref()
                    .map(|a| a.pinned_digest(&state, &sess, host, body.port, true))
            };
            state.invalidate_all_pools().await;
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "host_key.trust",
                &target,
                "success",
                Some(&info.fingerprint_sha256),
            );
            state.runner.emit_event(
                "info",
                None,
                None,
                "host_key_pinned",
                format!(
                    "Pinned SSH host key ({} {})",
                    info.key_type, info.fingerprint_sha256
                ),
            );
            if let (Some(save), Some(digest), Some((verified_epoch, generation))) =
                (approval, save_digest, step_ctx)
            {
                let Ok(digest) = digest else {
                    return err_resp(
                        StatusCode::CONFLICT,
                        "已信任指纹，但信任记录不可用，请另行验证保存",
                    );
                };
                let (token, ttl) = match state.security.issue_step_up_verified(
                    &sess,
                    verified_epoch,
                    generation,
                    "server.capabilities",
                    &save.id,
                    Some(digest),
                ) {
                    Ok(issued) => issued,
                    Err(msg) => {
                        return err_code_resp(StatusCode::UNAUTHORIZED, "session_invalidated", msg)
                    }
                };
                let mut result = serde_json::json!(info);
                result["save_step_up_token"] = token.into();
                result["save_expires_in_secs"] = ttl.into();
                Json(result).into_response()
            } else {
                Json(info).into_response()
            }
        }
        Err(response) => response,
    }
}

pub async fn delete_host_key(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path((host, port)): Path<(String, u16)>,
) -> Response {
    let target = format!("{}:{port}", host.trim());
    if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_security_core()
    {
        if let Err(msg) =
            state
                .security
                .consume_step_up(&sess.session_id, &headers, "host_key.delete", &target)
        {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "host_key.delete",
                &target,
                "denied",
                Some(msg),
            );
            return step_up_required_resp("host_key.delete", &target, msg);
        }
    }
    let removal = {
        let _pins = state.security.host_key_mutation.lock_unpoisoned();
        state.verifier.remove_host(&host, port)
    };
    match removal {
        Ok(removed) => {
            state.invalidate_all_pools().await;
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "host_key.delete",
                &target,
                "success",
                None,
            );
            Json(serde_json::json!({ "ok": true, "removed": removed })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
