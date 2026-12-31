//! Security checkup, lock-all, pause-destructive, desktop notify, security, and general settings.

use super::*;

/// Strictly read-only security checkup (never connects to hosts or modifies permissions).
pub async fn security_checkup(State(state): State<WebState>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let db = state.db.clone();
    let secrets = state.secrets.clone();
    let verifier = state.verifier.clone();
    let res =
        tokio::task::spawn_blocking(move || run_security_checkup(&cfg, &db, &secrets, &verifier))
            .await;
    match res {
        Ok(report) => Json(report).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// One-click lock ALL management sessions, clear pending challenges & step-up tokens,
/// close SSE streams & Ops SSH pools, and report already-started in-flight jobs that cannot be undone.
pub async fn lock_all_sessions(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
) -> Response {
    let active_runs: Vec<String> = state
        .runner
        .list_active_progress()
        .keys()
        .cloned()
        .collect();
    let revoked_sessions = state.security.active_session_count();
    state
        .security
        .revoke_all_sessions_with_reason("manual_lock_all");
    state.secrets.clear_keyring_cache();
    state.invalidate_all_pools().await;
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "security.lock_all",
        "all_sessions",
        "success",
        Some(&format!(
            "revoked_sessions={revoked_sessions} in_flight_jobs={}",
            active_runs.len()
        )),
    );
    Json(serde_json::json!({
        "ok": true,
        "revoked_sessions": revoked_sessions,
        "ops_pools_closed": true,
        "in_flight_cannot_undo": active_runs,
        "note": "已撤销全部管理会话、未完成登录挑战、二次验证令牌、SSE 事件流与运维连接；已授权的后台只读备份可继续运行。",
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct PauseDestructiveBody {
    pub paused: bool,
}

/// Persistent "暂停清理和运维写入" toggle (survives restarts; disabling requires step-up).
pub async fn set_pause_destructive_ops(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<PauseDestructiveBody>,
) -> Response {
    if !body.paused
        && state
            .config
            .read_unpoisoned()
            .security
            .requires_step_up_for_security_core()
    {
        let digest = state.security.compute_protected_digest(
            &sess.session_id,
            "security.unpause_ops",
            "global",
            &["false"],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "security.unpause_ops",
            "global",
            Some(&digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "security.unpause_ops",
                "global",
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "security.unpause_ops",
                "global",
                Some(&digest),
                msg,
            );
        }
    }
    if let Err(e) = state.db.set_destructive_ops_paused(body.paused) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if body.paused {
        state.invalidate_all_pools().await;
    }
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "security.pause_destructive_ops",
        "global",
        "success",
        Some(if body.paused {
            "paused=true"
        } else {
            "paused=false"
        }),
    );
    Json(serde_json::json!({
        "ok": true,
        "destructive_ops_paused": body.paused,
        "persisted_across_restart": true,
    }))
    .into_response()
}

pub async fn get_notify_settings(State(state): State<WebState>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    Json(serde_json::json!({
        "desktop_notifications": cfg.general.desktop_notifications,
        "desktop_notify_on_success": cfg.general.desktop_notify_on_success,
        "desktop_notify_on_failure": cfg.general.desktop_notify_on_failure,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct UpdateNotifySettingsBody {
    desktop_notifications: Option<bool>,
    desktop_notify_on_success: Option<bool>,
    desktop_notify_on_failure: Option<bool>,
}

pub async fn update_notify_settings(
    State(state): State<WebState>,
    Json(body): Json<UpdateNotifySettingsBody>,
) -> Response {
    let mut cfg = state.config.write_unpoisoned();
    let mut updated = cfg.clone();
    if let Some(v) = body.desktop_notifications {
        updated.general.desktop_notifications = v;
    }
    if let Some(v) = body.desktop_notify_on_success {
        updated.general.desktop_notify_on_success = v;
    }
    if let Some(v) = body.desktop_notify_on_failure {
        updated.general.desktop_notify_on_failure = v;
    }
    if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    *cfg = updated.clone();
    drop(cfg);
    notify_scheduler_reload(&state);
    Json(serde_json::json!({
        "ok": true,
        "desktop_notifications": updated.general.desktop_notifications,
        "desktop_notify_on_success": updated.general.desktop_notify_on_success,
        "desktop_notify_on_failure": updated.general.desktop_notify_on_failure,
    }))
    .into_response()
}

pub async fn desktop_notify_status() -> Response {
    let status = crate::notify::desktop::permission_status().await;
    Json(serde_json::json!({ "ok": true, "status": status })).into_response()
}

pub async fn authorize_desktop_notify() -> Response {
    desktop_notify_response(true).await
}

pub async fn test_desktop_notify() -> Response {
    desktop_notify_response(false).await
}

async fn desktop_notify_response(authorize_only: bool) -> Response {
    use crate::notify::desktop::{interactive, DesktopError};
    match interactive(authorize_only).await {
        Ok(receipt) => Json(serde_json::json!({
            "ok": true,
            "status": receipt,
            "message": receipt.message(authorize_only),
        }))
        .into_response(),
        Err(error) => {
            let status = match error {
                DesktopError::Busy => StatusCode::TOO_MANY_REQUESTS,
                #[cfg(target_os = "macos")]
                DesktopError::Denied | DesktopError::NotDetermined => StatusCode::FORBIDDEN,
                DesktopError::Timeout => StatusCode::GATEWAY_TIMEOUT,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            err_code_resp(status, error.code(), error.to_string())
        }
    }
}

pub async fn get_security_settings(
    State(state): State<WebState>,
    headers: HeaderMap,
    peer: Option<Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let is_local = state
        .security
        .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0));
    Json(serde_json::json!({
        "allow_remote_delete": cfg.security.allow_remote_delete,
        "allow_remote_exec": cfg.security.allow_remote_exec,
        "allow_inline_scripts": cfg.security.allow_inline_scripts,
        "allow_root_ssh": cfg.security.allow_root_ssh,
        "step_up_enabled": cfg.security.step_up_enabled,
        "step_up_on_file_upload": cfg.security.step_up_on_file_upload,
        "step_up_on_file_write": cfg.security.step_up_on_file_write,
        "step_up_on_file_delete": cfg.security.step_up_on_file_delete,
        "step_up_on_remote_exec": cfg.security.step_up_on_remote_exec,
        "step_up_on_settings": cfg.security.step_up_on_settings,
        "block_rm_wildcard_or_relative": cfg.security.block_rm_wildcard_or_relative,
        "default_host_key_policy": cfg.security.default_host_key_policy,
        "idle_timeout_secs": state.security.idle_timeout_secs(),
        "session_max_lifetime_secs": state.security.max_lifetime_secs(),
        "password_protection_enabled": state.security.password_protection_enabled(),
        "password_protection_effective": state.security.effective_password_protection(),
        "can_disable_password_protection": state.security.is_loopback_bind() && is_local,
        "lock_on_refresh": state.security.lock_on_refresh(),
        "auto_lock_enabled": state.security.auto_lock_enabled(),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct UpdateSecuritySettingsBody {
    pub allow_remote_delete: Option<bool>,
    pub allow_remote_exec: Option<bool>,
    pub allow_inline_scripts: Option<bool>,
    pub allow_root_ssh: Option<bool>,
    pub step_up_enabled: Option<bool>,
    pub step_up_on_file_upload: Option<bool>,
    pub step_up_on_file_write: Option<bool>,
    pub step_up_on_file_delete: Option<bool>,
    pub step_up_on_remote_exec: Option<bool>,
    pub step_up_on_settings: Option<bool>,
    pub block_rm_wildcard_or_relative: Option<bool>,
    pub idle_timeout_secs: Option<u64>,
    pub password_protection_enabled: Option<bool>,
    pub lock_on_refresh: Option<bool>,
    pub auto_lock_enabled: Option<bool>,
}

pub async fn update_security_settings(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    peer: Option<Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    Json(body): Json<UpdateSecuritySettingsBody>,
) -> Response {
    if let Some(secs) = body.idle_timeout_secs {
        if !(60..=86_400).contains(&secs) {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "空闲自动锁定时间必须在 60 秒（1 分钟）至 86400 秒（24 小时）之间",
            );
        }
    }
    let is_local = state
        .security
        .is_direct_local_request(&headers, peer.map(|Extension(c)| c.0));
    let (cur_sec, cur_idle, cur_pw_prot, cur_lock_refresh, cur_auto_lock, baseline_err) = {
        let cfg = state.config.read_unpoisoned();
        (
            cfg.security.clone(),
            state.security.idle_timeout_secs(),
            state.security.password_protection_enabled(),
            state.security.lock_on_refresh(),
            state.security.auto_lock_enabled(),
            cfg.baseline_alert().map(str::to_string),
        )
    };
    let next_del = body
        .allow_remote_delete
        .unwrap_or(cur_sec.allow_remote_delete);
    let next_exec = body.allow_remote_exec.unwrap_or(cur_sec.allow_remote_exec);
    let next_inline = body
        .allow_inline_scripts
        .unwrap_or(cur_sec.allow_inline_scripts);
    let next_root = body.allow_root_ssh.unwrap_or(cur_sec.allow_root_ssh);
    let next_su_enabled = body.step_up_enabled.unwrap_or(cur_sec.step_up_enabled);
    let next_su_upload = body
        .step_up_on_file_upload
        .unwrap_or(cur_sec.step_up_on_file_upload);
    let next_su_write = body
        .step_up_on_file_write
        .unwrap_or(cur_sec.step_up_on_file_write);
    let next_su_delete = body
        .step_up_on_file_delete
        .unwrap_or(cur_sec.step_up_on_file_delete);
    let next_su_exec = body
        .step_up_on_remote_exec
        .unwrap_or(cur_sec.step_up_on_remote_exec);
    let next_su_settings = body
        .step_up_on_settings
        .unwrap_or(cur_sec.step_up_on_settings);
    let next_block_rm_wild = body
        .block_rm_wildcard_or_relative
        .unwrap_or(cur_sec.block_rm_wildcard_or_relative);
    let next_idle = body.idle_timeout_secs.unwrap_or(cur_idle);
    let next_pw_prot = body.password_protection_enabled.unwrap_or(cur_pw_prot);
    let next_lock_refresh = body.lock_on_refresh.unwrap_or(cur_lock_refresh);
    let next_auto_lock = body.auto_lock_enabled.unwrap_or(cur_auto_lock);
    let disabling_password_protection = cur_pw_prot && !next_pw_prot;
    let enabling_password_protection = !cur_pw_prot && next_pw_prot;
    if disabling_password_protection && (!state.security.is_loopback_bind() || !is_local) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "security.policy.update",
            "global",
            "denied",
            Some("rejected disabling password protection on non-local or proxied access"),
        );
        return err_resp(
            StatusCode::FORBIDDEN,
            "仅本机回环地址直连模式允许关闭密码保护，远程或代理访问模式下禁止关闭",
        );
    }
    if enabling_password_protection
        && !matches!(
            state.admin_auth.state(),
            crate::security::admin_auth::AdminAuthState::Ready { .. }
        )
    {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "尚未初始化管理密码，请先在本机终端运行 `mavltbackup admin init` 后再开启密码保护",
        );
    }
    let lengthening_idle = next_idle > cur_idle;
    let relaxing_lock = (cur_lock_refresh && !next_lock_refresh)
        || (cur_auto_lock && !next_auto_lock)
        || disabling_password_protection;
    let relaxing_step_up = (cur_sec.step_up_enabled && !next_su_enabled)
        || (cur_sec.step_up_on_file_upload && !next_su_upload)
        || (cur_sec.step_up_on_file_write && !next_su_write)
        || (cur_sec.step_up_on_file_delete && !next_su_delete)
        || (cur_sec.step_up_on_remote_exec && !next_su_exec)
        || (cur_sec.step_up_on_settings && !next_su_settings)
        || (cur_sec.block_rm_wildcard_or_relative && !next_block_rm_wild);
    let flags_changed = next_del != cur_sec.allow_remote_delete
        || next_exec != cur_sec.allow_remote_exec
        || next_inline != cur_sec.allow_inline_scripts
        || next_root != cur_sec.allow_root_ssh;
    let enabling_risky = (!cur_sec.allow_remote_delete && next_del)
        || (!cur_sec.allow_remote_exec && next_exec)
        || (!cur_sec.allow_inline_scripts && next_inline)
        || (!cur_sec.allow_root_ssh && next_root)
        || lengthening_idle
        || relaxing_lock
        || relaxing_step_up;
    if enabling_risky {
        if let Some(alert) = baseline_err {
            return err_code_resp(
                StatusCode::CONFLICT,
                "baseline_unavailable",
                format!("安全基线异常，已阻止开启新的高危全局策略：{alert}"),
            );
        }
        // Disabling login password protection always requires verifying the current admin password,
        // even if secondary step-up prompts were previously turned off.
        if cur_sec.step_up_enabled || disabling_password_protection {
            let idle_part = format!("idle={next_idle}");
            let lock_part = format!(
                "pw_prot={},lock_refresh={},auto_lock={}",
                u8::from(next_pw_prot),
                u8::from(next_lock_refresh),
                u8::from(next_auto_lock)
            );
            let step_up_part = format!(
                "su_all={},su_up={},su_wr={},su_del={},su_ex={},su_set={},rm_wild={}",
                u8::from(next_su_enabled),
                u8::from(next_su_upload),
                u8::from(next_su_write),
                u8::from(next_su_delete),
                u8::from(next_su_exec),
                u8::from(next_su_settings),
                u8::from(next_block_rm_wild),
            );
            let change_digest = state.security.compute_protected_digest(
                &sess.session_id,
                "security.policy",
                "global",
                &[
                    &serde_json::to_string(&cur_sec).expect("policy is serializable"),
                    if next_del { "delete=1" } else { "delete=0" },
                    if next_exec { "exec=1" } else { "exec=0" },
                    if next_inline { "inline=1" } else { "inline=0" },
                    if next_root { "root=1" } else { "root=0" },
                    &idle_part,
                    &lock_part,
                    &step_up_part,
                ],
            );
            if let Err(msg) = state.security.consume_step_up_bound(
                &sess.session_id,
                &headers,
                "security.policy",
                "global",
                Some(&change_digest),
            ) {
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "security.policy.update",
                    "global",
                    "denied",
                    Some(msg),
                );
                return step_up_required_with_digest_resp(
                    "security.policy",
                    "global",
                    Some(&change_digest),
                    msg,
                );
            }
        }
    }
    let (snapshot, applied_idle, applied_pw_prot, applied_lock_refresh, applied_auto_lock) = {
        let mut cfg = state.config.write_unpoisoned();
        if cfg.security != cur_sec
            || cfg.web.idle_timeout_secs != cur_idle
            || cfg.web.password_protection_enabled != cur_pw_prot
            || cfg.web.lock_on_refresh != cur_lock_refresh
            || cfg.web.auto_lock_enabled != cur_auto_lock
        {
            return err_code_resp(
                StatusCode::CONFLICT,
                "config_conflict",
                "安全策略已变更，请刷新后重试",
            );
        }
        if !state.security.session_still_active(&sess) {
            return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
        }
        let mut updated = cfg.clone();
        updated.security.allow_remote_delete = next_del;
        updated.security.allow_remote_exec = next_exec;
        updated.security.allow_inline_scripts = next_inline;
        updated.security.allow_root_ssh = next_root;
        updated.security.step_up_enabled = next_su_enabled;
        updated.security.step_up_on_file_upload = next_su_upload;
        updated.security.step_up_on_file_write = next_su_write;
        updated.security.step_up_on_file_delete = next_su_delete;
        updated.security.step_up_on_remote_exec = next_su_exec;
        updated.security.step_up_on_settings = next_su_settings;
        updated.security.block_rm_wildcard_or_relative = next_block_rm_wild;
        if body.idle_timeout_secs.is_some() {
            updated.web.idle_timeout_secs = next_idle;
            let min_max_lifetime = next_idle.max(28_800);
            if updated.web.session_max_lifetime_secs < min_max_lifetime {
                updated.web.session_max_lifetime_secs = min_max_lifetime;
            }
        }
        if body.password_protection_enabled.is_some() {
            updated.web.password_protection_enabled = next_pw_prot;
        }
        if body.lock_on_refresh.is_some() {
            updated.web.lock_on_refresh = next_lock_refresh;
        }
        if body.auto_lock_enabled.is_some() {
            updated.web.auto_lock_enabled = next_auto_lock;
        }
        if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        let sec = updated.security.clone();
        *cfg = updated;
        let eff_idle = if body.idle_timeout_secs.is_some() {
            state.security.set_idle_timeout_secs(next_idle)
        } else {
            state.security.idle_timeout_secs()
        };
        let eff_pw_prot = if body.password_protection_enabled.is_some() {
            state.security.set_password_protection_enabled(next_pw_prot)
        } else {
            state.security.password_protection_enabled()
        };
        let eff_lock_refresh = if body.lock_on_refresh.is_some() {
            state.security.set_lock_on_refresh(next_lock_refresh)
        } else {
            state.security.lock_on_refresh()
        };
        let eff_auto_lock = if body.auto_lock_enabled.is_some() {
            state.security.set_auto_lock_enabled(next_auto_lock)
        } else {
            state.security.auto_lock_enabled()
        };
        (sec, eff_idle, eff_pw_prot, eff_lock_refresh, eff_auto_lock)
    };
    if flags_changed {
        state.invalidate_all_pools().await;
    }
    if enabling_password_protection {
        state
            .security
            .revoke_all_sessions_with_reason("password_protection_enabled");
        let _ = state.rdp_tunnels.close_all().await;
        let _ = state.rdp_sessions.close_all().await;
    }
    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "security.policy.update",
        "global",
        "success",
        Some(&format!(
            "delete={} exec={} inline={} root={} idle={}s pw_prot={} lock_refresh={} auto_lock={}",
            snapshot.allow_remote_delete,
            snapshot.allow_remote_exec,
            snapshot.allow_inline_scripts,
            snapshot.allow_root_ssh,
            applied_idle,
            applied_pw_prot,
            applied_lock_refresh,
            applied_auto_lock,
        )),
    );
    state.runner.emit_event(
        if enabling_risky { "warn" } else { "info" },
        None,
        None,
        "security_policy_updated",
        format!(
            "Security policy updated (delete={}, exec={}, inline={}, root={}, idle={}s, pw_prot={}, lock_refresh={}, auto_lock={})",
            snapshot.allow_remote_delete,
            snapshot.allow_remote_exec,
            snapshot.allow_inline_scripts,
            snapshot.allow_root_ssh,
            applied_idle,
            applied_pw_prot,
            applied_lock_refresh,
            applied_auto_lock,
        ),
    );
    Json(serde_json::json!({
        "ok": true,
        "allow_remote_delete": snapshot.allow_remote_delete,
        "allow_remote_exec": snapshot.allow_remote_exec,
        "allow_inline_scripts": snapshot.allow_inline_scripts,
        "allow_root_ssh": snapshot.allow_root_ssh,
        "step_up_enabled": snapshot.step_up_enabled,
        "step_up_on_file_upload": snapshot.step_up_on_file_upload,
        "step_up_on_file_write": snapshot.step_up_on_file_write,
        "step_up_on_file_delete": snapshot.step_up_on_file_delete,
        "step_up_on_remote_exec": snapshot.step_up_on_remote_exec,
        "step_up_on_settings": snapshot.step_up_on_settings,
        "block_rm_wildcard_or_relative": snapshot.block_rm_wildcard_or_relative,
        "idle_timeout_secs": applied_idle,
        "session_max_lifetime_secs": state.security.max_lifetime_secs(),
        "password_protection_enabled": applied_pw_prot,
        "password_protection_effective": state.security.effective_password_protection(),
        "can_disable_password_protection": state.security.is_loopback_bind() && is_local,
        "lock_on_refresh": applied_lock_refresh,
        "auto_lock_enabled": applied_auto_lock,
        "relogin_required": enabling_password_protection,
    }))
    .into_response()
}

pub async fn get_general_settings(State(state): State<WebState>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let data_dir = cfg.resolved_data_dir();
    let probe = if data_dir.exists() {
        data_dir.clone()
    } else {
        data_dir
            .ancestors()
            .find(|a| a.exists())
            .map(std::path::Path::to_path_buf)
            .unwrap_or(data_dir)
    };
    let autostart = tokio::task::spawn_blocking(crate::platform::autostart_status)
        .await
        .unwrap_or_else(|_| crate::platform::AutostartStatus {
            supported: false,
            enabled: false,
            platform: crate::platform::platform_name(),
            mechanism: "unknown",
            unit_path: String::new(),
            detail: "暂时无法读取本机开机自启状态".into(),
        });
    Json(serde_json::json!({
        "max_concurrent_jobs": cfg.general.max_concurrent_jobs,
        "min_free_disk_mb": cfg.general.min_free_disk_mb,
        "max_upload_mb": cfg.general.max_upload_mb,
        "stale_part_hours": cfg.general.stale_part_hours,
        "local_disk_free_bytes": fs2::available_space(&probe).ok(),
        "local_disk_total_bytes": fs2::total_space(&probe).ok(),
        "autostart": autostart,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct GeneralSettingsBody {
    #[serde(default)]
    pub max_concurrent_jobs: Option<usize>,
    #[serde(default)]
    pub min_free_disk_mb: Option<u64>,
    #[serde(default)]
    pub max_upload_mb: Option<u64>,
}

pub async fn update_general_settings(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<GeneralSettingsBody>,
) -> Response {
    let (cur_conc, cur_disk, cur_upload, require_step_up) = {
        let cfg = state.config.read_unpoisoned();
        (
            cfg.general.max_concurrent_jobs,
            cfg.general.min_free_disk_mb,
            cfg.general.max_upload_mb,
            cfg.security.requires_step_up_for_settings(),
        )
    };
    let next_conc = body.max_concurrent_jobs.unwrap_or(cur_conc).clamp(1, 16);
    let next_disk = body.min_free_disk_mb.unwrap_or(cur_disk).min(1024 * 1024);
    let next_upload = body.max_upload_mb.unwrap_or(cur_upload).min(1024 * 1024);

    if require_step_up
        && (next_conc != cur_conc || next_disk != cur_disk || next_upload != cur_upload)
    {
        let conc_s = next_conc.to_string();
        let disk_s = next_disk.to_string();
        let upload_s = next_upload.to_string();
        let change_digest = state.security.compute_protected_digest(
            &sess.session_id,
            "settings.general.update",
            "global",
            &[
                "max_concurrent_jobs",
                &conc_s,
                "min_free_disk_mb",
                &disk_s,
                "max_upload_mb",
                &upload_s,
            ],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "settings.general.update",
            "global",
            Some(&change_digest),
        ) {
            return step_up_required_with_digest_resp(
                "settings.general.update",
                "global",
                Some(&change_digest),
                msg,
            );
        }
    }

    let (saved_conc, saved_disk, saved_upload) = {
        let mut cfg = state.config.write_unpoisoned();
        if !state.security.session_still_active(&sess) {
            return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
        }
        let mut updated = cfg.clone();
        updated.general.max_concurrent_jobs = next_conc;
        updated.general.min_free_disk_mb = next_disk;
        updated.general.max_upload_mb = next_upload;
        if let Err(e) = save_web_config(&state.db, &state.config_path, &cfg, &updated) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        *cfg = updated;
        (next_conc, next_disk, next_upload)
    };

    let _ = state.db.record_audit(
        "admin",
        &sess.auth_method,
        "settings.general.update",
        "global",
        "success",
        Some(&format!(
            "max_concurrent_jobs={saved_conc} min_free_disk_mb={saved_disk} max_upload_mb={saved_upload}"
        )),
    );
    notify_scheduler_reload(&state);

    Json(serde_json::json!({
        "ok": true,
        "max_concurrent_jobs": saved_conc,
        "min_free_disk_mb": saved_disk,
        "max_upload_mb": saved_upload,
        "restart_note": if saved_conc != cur_conc {
            "磁盘水位线与单文件上传上限已立即生效；全局最大并发上限将在下次重启后台服务后生效。"
        } else {
            "磁盘水位线与单文件上传上限已立即生效。"
        },
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct UpdateAutostartBody {
    pub enabled: bool,
}

/// Enables or disables native OS login/boot autostart without interrupting the running daemon.
pub async fn update_autostart_setting(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<UpdateAutostartBody>,
) -> Response {
    let require_step_up = state
        .config
        .read_unpoisoned()
        .security
        .requires_step_up_for_settings();
    if require_step_up {
        let flag_s = if body.enabled { "true" } else { "false" };
        let digest = state.security.compute_protected_digest(
            &sess.session_id,
            "settings.autostart.update",
            "global",
            &["enabled", flag_s],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "settings.autostart.update",
            "global",
            Some(&digest),
        ) {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "settings.autostart.update",
                "global",
                "denied",
                Some(msg),
            );
            return step_up_required_with_digest_resp(
                "settings.autostart.update",
                "global",
                Some(&digest),
                msg,
            );
        }
    }
    if !state.security.session_still_active(&sess) {
        return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
    }
    let cfg_path = state.config_path.clone();
    let enabled = body.enabled;
    let res =
        tokio::task::spawn_blocking(move || crate::platform::set_autostart(enabled, &cfg_path))
            .await;
    match res {
        Ok(Ok(status)) => {
            if enabled != status.enabled {
                let err_msg = if status.enabled {
                    format!(
                        "未能关闭开机自启：当前系统级服务（{}）仍处于启用状态，请使用管理员/root 权限移除系统服务。",
                        status.mechanism
                    )
                } else {
                    format!(
                        "未能开启开机自启（{}）：{}",
                        status.mechanism, status.detail
                    )
                };
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "settings.autostart.update",
                    "global",
                    "failed",
                    Some(&err_msg),
                );
                return err_resp(StatusCode::CONFLICT, err_msg);
            }
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "settings.autostart.update",
                "global",
                "success",
                Some(if enabled {
                    "enabled=true"
                } else {
                    "enabled=false"
                }),
            );
            let message = if status.enabled {
                format!(
                    "已开启开机自启（{}），下次登录/开机时自动在后台运行。",
                    status.mechanism
                )
            } else {
                format!(
                    "已关闭开机自启（{}），当前正在运行的控制台不受影响。",
                    status.mechanism
                )
            };
            Json(serde_json::json!({
                "ok": true,
                "autostart": status,
                "message": message,
            }))
            .into_response()
        }
        Ok(Err(e)) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "settings.autostart.update",
                "global",
                "error",
                Some(&e.to_string()),
            );
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
