//! Instance-isolated write-only secret storage and purpose/host binding endpoints.

use super::*;

pub async fn list_secrets(State(state): State<WebState>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let bindings = state.db.list_secret_bindings().unwrap_or_default();
    let key_versions = state.db.list_backup_key_versions(None).unwrap_or_default();
    let posture = state.secrets.inspect_storage_posture();
    match state.secrets.list_vault_keys() {
        Ok(vault_keys) => Json(serde_json::json!({
            "use_os_keyring": cfg.security.use_os_keyring,
            "vault_path": cfg.resolved_vault_path().display().to_string(),
            "vault_keys": vault_keys,
            "bindings": bindings,
            "backup_key_versions": key_versions,
            "storage_posture": posture,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct SetSecretBody {
    name: String,
    value: String,
    #[serde(default)]
    prefer_vault: bool,
    #[serde(default = "default_secret_purpose")]
    purpose: String,
    #[serde(default)]
    allowed_hosts: Vec<String>,
}

fn default_secret_purpose() -> String {
    "backup".into()
}

fn secret_revision(state: &WebState, name: &str) -> crate::error::Result<String> {
    // Read the binding metadata only. A challenge must never fetch a keychain value.
    let binding = state.db.get_secret_binding(name)?;
    Ok(serde_json::to_string(&binding).expect("binding metadata is serializable"))
}

pub async fn set_secret(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<SetSecretBody>,
) -> Response {
    let name = body.name.trim();
    let clean_purpose = body.purpose.trim().to_ascii_lowercase();
    if !matches!(
        clean_purpose.as_str(),
        "backup" | "ops" | "webhook" | "email" | "backup_encryption"
    ) {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "purpose must be one of: backup, ops, webhook, email, backup_encryption",
        );
    }

    // Never allow overwriting an existing backup_encryption recovery key in place (must rotate)!
    let _write = state.security.secret_mutation.lock().await;
    let Ok(version) = secret_revision(&state, name) else {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "凭据绑定版本不可用，已停止保存",
        );
    };
    let Ok(is_existing_enc_key) = state.db.is_backup_key_secret_name(name) else {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "无法核对恢复密钥状态，已停止保存",
        );
    };
    if is_existing_enc_key || (clean_purpose == "backup_encryption" && state.secrets.exists(name)) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "secret.set",
            name,
            "denied",
            Some("blocked in-place overwrite of backup_encryption key; use key rotation"),
        );
        return err_resp(
            StatusCode::CONFLICT,
            format!(
                "安全保护已拦截：禁止同名覆盖备份恢复密钥 '{name}'（可能导致历史加密备份无法解密），请使用 `mavltbackup backup-key rotate {name}` 创建新版本"
            ),
        );
    }

    if body.value.trim().is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "凭据值不能为空");
    }
    let mut norm_hosts: Vec<String> = body
        .allowed_hosts
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    norm_hosts.sort();
    norm_hosts.dedup();
    let hosts_digest = serde_json::to_string(&norm_hosts).expect("host list is serializable");
    let backend_label = if body.prefer_vault {
        "vault"
    } else {
        "keyring"
    };
    // Bind exact secret value, storage backend, purpose, and allowed hosts with server-only HMAC key.
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "secret.set",
        name,
        &[
            &version,
            &clean_purpose,
            backend_label,
            &hosts_digest,
            &body.value,
        ],
    );
    if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_security_core()
    {
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "secret.set",
            name,
            Some(&change_digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "secret.set",
                name,
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "secret.set",
                name,
                Some(&change_digest),
                msg,
            );
        }
    }

    // Atomic secret + DB binding save! Snapshot previous secret so if SQLite binding write
    // fails we roll back the secret store and preserve old binding cleanly.
    let prev_snapshot = state.secrets.try_get_snapshot(name, body.prefer_vault);
    if !state.security.session_still_active(&sess) {
        return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
    }
    match state
        .secrets
        .set(name, &SecretString::new(body.value), body.prefer_vault)
    {
        Ok(backend) => {
            if let Err(db_err) =
                state
                    .db
                    .upsert_secret_binding(name, &clean_purpose, &body.allowed_hosts)
            {
                // Roll back secret store so no half-written unbound secret becomes usable!
                match prev_snapshot {
                    Some((prev_backend, prev_val)) => {
                        let _ = state.secrets.set(
                            name,
                            &prev_val,
                            prev_backend == SecretBackend::Vault,
                        );
                    }
                    None => {
                        let _ = state.secrets.delete(name);
                    }
                }
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "secret.set",
                    name,
                    "failed",
                    Some("database binding commit failed; rolled back secret store"),
                );
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("凭据用途/主机绑定落库失败，已自动回滚凭据写入并保留旧绑定：{db_err}"),
                );
            }
            state.invalidate_all_pools().await;
            let prefix = match backend {
                SecretBackend::Keyring => "keyring",
                SecretBackend::Vault => "vault",
            };
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "secret.set",
                name,
                "success",
                Some(&format!("purpose={clean_purpose} backend={prefix}")),
            );
            Json(serde_json::json!({
                "ok": true,
                "backend": backend,
                "purpose": clean_purpose,
                "allowed_hosts": body.allowed_hosts,
                "reference": format!("{prefix}:{name}")
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn delete_secret(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let clean_name = name.trim();
    let _write = state.security.secret_mutation.lock().await;
    let Ok(version) = secret_revision(&state, clean_name) else {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "凭据绑定版本不可用，已停止删除",
        );
    };
    let digest = state.security.compute_protected_digest(
        &sess.session_id,
        "secret.delete",
        clean_name,
        &[&version],
    );
    if state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_security_core()
    {
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "secret.delete",
            clean_name,
            Some(&digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "secret.delete",
                clean_name,
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "secret.delete",
                clean_name,
                Some(&digest),
                msg,
            );
        }
    }

    // Protect backup_encryption keys if still referenced by jobs, active/trashed encrypted backups,
    // or encrypted backups with unknown key provenance!
    let Ok(is_recovery_key) = state.db.is_backup_key_secret_name(clean_name) else {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "无法核对恢复密钥状态，已停止删除",
        );
    };
    if is_recovery_key {
        let vault_ref = format!("vault:{clean_name}");
        let keyring_ref = format!("keyring:{clean_name}");
        let referenced_by_job = {
            let cfg = state.config.read_unpoisoned();
            cfg.jobs.iter().any(|j| {
                j.destination
                    .encryption_key_ref
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|r| r == clean_name || r == vault_ref || r == keyring_ref)
            })
        };
        let (direct_cnt, unknown_cnt) = state
            .db
            .count_protected_transfers_for_key(clean_name)
            .unwrap_or((1, 1));
        if referenced_by_job || direct_cnt > 0 || unknown_cnt > 0 {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "secret.delete",
                clean_name,
                "denied",
                Some("blocked deletion of in-use or historically referenced backup encryption key"),
            );
            return err_resp(
                StatusCode::CONFLICT,
                format!(
                    "安全保护已拦截：备份恢复密钥 '{clean_name}' 仍被任务配置引用（{referenced_by_job}）或关联 {direct_cnt} 份历史加密备份（另含 {unknown_cnt} 份归属不明密文），拒绝删除"
                ),
            );
        }
    }

    if !state.security.session_still_active(&sess) {
        return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
    }
    match state.secrets.delete(clean_name) {
        Ok(deleted) => {
            let _ = state.db.delete_secret_binding(clean_name);
            state.invalidate_all_pools().await;
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "secret.delete",
                clean_name,
                "success",
                None,
            );
            Json(serde_json::json!({ "ok": true, "deleted": deleted })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
