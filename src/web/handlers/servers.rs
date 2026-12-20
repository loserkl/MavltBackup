use crate::config::{
    detect_server_security_changes_with_defaults, server_config_hash, validate_server, AppConfig,
    AuthMethod, HostKeyPolicy, ServerConfig, SshConfig,
};
use crate::security::authz::{
    authorize_ops_action, authorize_secret_ref_for_ssh, authorize_ssh_identity, OpsAction,
};
use crate::security::secrets::{SecretBackend, SecretString};
use crate::ssh::client::{connect_sftp, connect_sftp_with_idle_timeout, test_connection, ConnectedSftp};
use crate::ssh::ops::{
    collect_server_metrics, discover_java_apps, discover_server_config_files,
    discover_server_log_sources, inspect_docker_container, inspect_java_process,
    list_systemd_services, read_server_log, run_docker_lifecycle_action, run_server_diagnostic,
    run_systemd_service_action, scan_remote_log_dir, validate_docker_container_name,
    validate_server_config, validate_systemd_unit_name,
};
use crate::ssh::sftp_ops::{
    self, archive_entries, backup_remote_text_file, build_streaming_tar_cmd, chmod_entry,
    copy_entries, create_directory, delete_entry, extract_archive, find_remote_files,
    grep_remote_files, guard_destructive_path, guard_sensitive_read_path, list_config_backups,
    list_directory_scoped, move_entries, normalize_remote_path, read_text_file,
    reconcile_uncertain_remote_write, rename_entry, run_remote_script, shell_single_quote,
    stat_entry_detail, tail_remote_file, upload_file_stream_guarded,
    verify_remote_path_within_allowed_roots, write_text_file_guarded, AtomicWriteOutcome,
    BatchOpError, BatchOpResult, RemoteWriteResult, UploadResult,
};
use crate::storage::db::Database;
use crate::web::security::{
    err_code_resp, err_resp, step_up_required_with_digest_resp, AuthenticatedSession,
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

/// Revalidate after waiting for SSH and immediately before atomic replacement.
/// A matching server hash preserves the exact paths and capabilities checked at
/// authorization. Local SSH grants can be revoked separately through the CLI.
fn verify_ops_commit(
    state: &WebState,
    sess: &AuthenticatedSession,
    cfg: &AppConfig,
    srv: &ServerConfig,
    action: OpsAction,
) -> crate::error::Result<()> {
    if !state.security.session_still_active(sess) || state.shutdown.is_cancelled() {
        return Err(crate::error::MavltBackupError::Cancelled);
    }
    let current = state.config.read().unwrap();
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
    authorize_ssh_identity(&current, &state.db, &srv.ssh, "ops", Some(&srv.ssh))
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
            .acquire($scope, ssh, target_policy, jump_policy, &$state.verifier, &$state.secrets)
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
            "suspended_reason": cfg.suspended_server_reason(&srv.id),
            // Kept as an empty array for API compatibility (backup jobs never auto-link to Ops servers).
            "linked_jobs": [],
        }));
    }

    Json(out).into_response()
}

/// Inline credentials are accepted only in the request, never in ServerConfig or a response.
#[derive(Deserialize)]
pub struct ServerDraft {
    #[serde(flatten)]
    server: ServerConfig,
    config_hash: Option<String>,
    inline_password: Option<String>,
    inline_passphrase: Option<String>,
    jump_inline_password: Option<String>,
    jump_inline_passphrase: Option<String>,
}

type DraftSecrets = BTreeMap<String, SecretString>;

fn check_draft_endpoint(
    label: &str,
    host: &str,
    username: &str,
    connect_timeout_secs: u64,
) -> crate::error::Result<()> {
    use crate::error::MavltBackupError;
    if host.is_empty()
        || host.starts_with('-')
        || host.contains(['@', '/', '\\', '?', '#', '[', ']'])
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
        || (host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err())
    {
        return Err(MavltBackupError::Validation(format!(
            "{label}地址应为 IP 或域名，请单独填写端口、账号和密码"
        )));
    }
    if username.is_empty()
        || username
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MavltBackupError::Validation(format!("{label}登录账号无效")));
    }
    if !(5..=3600).contains(&connect_timeout_secs) {
        return Err(MavltBackupError::Validation(format!(
            "{label}连接超时必须为 5–3600 秒"
        )));
    }
    Ok(())
}

fn stage_server_secret(
    values: &mut DraftSecrets,
    slot: &str,
    field: &mut Option<String>,
    input: Option<String>,
    allowed: bool,
) -> crate::error::Result<()> {
    if let Some(value) = input.filter(|v| !v.is_empty()).map(SecretString::new) {
        if !allowed || field.is_some() {
            return Err(crate::error::MavltBackupError::Validation(
                "认证方式与凭据不匹配，请勿同时指定新密码与旧引用".into(),
            ));
        }
        *field = Some(format!("draft:{slot}"));
        values.insert(slot.to_string(), value);
    }
    Ok(())
}

impl ServerDraft {
    fn prepare(
        self,
        cfg: &AppConfig,
        db: &Database,
        previous: Option<&ServerConfig>,
    ) -> crate::error::Result<(ServerConfig, DraftSecrets)> {
        use crate::error::MavltBackupError;
        let mut server = self.server;
        let old = previous.map(|s| &s.ssh);
        let ssh = &server.ssh;
        check_draft_endpoint(
            "目标主机",
            &ssh.host,
            &ssh.username,
            ssh.connect_timeout_secs,
        )?;
        if !(10..=86400).contains(&ssh.io_timeout_secs) {
            return Err(MavltBackupError::Validation(
                "读写超时必须为 10–86400 秒".into(),
            ));
        }
        if cfg.effective_ssh_host_key_policy(ssh) == HostKeyPolicy::AcceptAny
            || ssh.jump_host.as_deref().is_some_and(|jump| {
                cfg.effective_jump_host_key_policy(jump) == HostKeyPolicy::AcceptAny
            })
        {
            return Err(MavltBackupError::Security(
                "运维连接必须校验目标与跳板机指纹，请选择严格校验或首次信任".into(),
            ));
        }
        if let Some(j) = ssh.jump_host.as_deref() {
            check_draft_endpoint("跳板机", &j.host, &j.username, j.connect_timeout_secs)?;
        } else if self.jump_inline_password.is_some() || self.jump_inline_passphrase.is_some() {
            return Err(MavltBackupError::Validation(
                "未启用跳板机，不能提交跳板机凭据".into(),
            ));
        }
        for path in &server.capabilities.allowed_paths {
            if !path.trim().starts_with('/') {
                return Err(MavltBackupError::Validation("限定目录需要绝对路径".into()));
            }
            normalize_remote_path(path)?;
        }
        let start = server
            .default_path
            .as_deref()
            .map(normalize_remote_path)
            .transpose()?;
        if !server.capabilities.allowed_paths.is_empty() && start.as_deref() == Some(".") {
            return Err(MavltBackupError::Validation(
                "请在限定目录范围内指定默认目录".into(),
            ));
        }
        let paths: Vec<_> = start.as_deref().into_iter().collect();
        authorize_ops_action(cfg, &server, OpsAction::SftpRead, &paths)?;
        authorize_ssh_identity(cfg, db, ssh, "ops", old)?;

        let mut values = DraftSecrets::new();
        let ssh = &mut server.ssh;
        stage_server_secret(
            &mut values,
            "password",
            &mut ssh.password_ref,
            self.inline_password,
            ssh.auth_method != AuthMethod::PrivateKey,
        )?;
        stage_server_secret(
            &mut values,
            "passphrase",
            &mut ssh.passphrase_ref,
            self.inline_passphrase,
            ssh.auth_method != AuthMethod::Password,
        )?;
        if let Some(j) = ssh.jump_host.as_mut() {
            stage_server_secret(
                &mut values,
                "jump-password",
                &mut j.password_ref,
                self.jump_inline_password,
                j.auth_method != AuthMethod::PrivateKey,
            )?;
            stage_server_secret(
                &mut values,
                "jump-passphrase",
                &mut j.passphrase_ref,
                self.jump_inline_passphrase,
                j.auth_method != AuthMethod::Password,
            )?;
        }
        validate_server(&server)?;
        Ok((server, values))
    }
}

/// Only a protected digest survives the request. No SSH credentials are cached
/// between the host key confirmation and the independent save request.
pub(super) struct ServerSaveApproval {
    pub id: String,
    pub digest: String,
    pub summary: String,
    jump: Option<(String, u16, String)>,
}

impl ServerSaveApproval {
    fn new(
        state: &WebState,
        sess: &AuthenticatedSession,
        cfg: &AppConfig,
        previous: &str,
        server: &ServerConfig,
        values: &DraftSecrets,
    ) -> crate::error::Result<Self> {
        let next = server_config_hash(server);
        let policy = format!("{:?}", cfg.security.default_host_key_policy);
        let jump = match server.ssh.jump_host.as_deref() {
            Some(j) => Some((
                j.host.clone(),
                j.port,
                state.verifier.pin_revision(&j.host, j.port)?.unwrap_or_default(),
            )),
            None => None,
        };
        let jump_revision = jump.as_ref().map(|j| j.2.as_str()).unwrap_or("");
        let mut parts = vec![previous, next.as_str(), policy.as_str(), jump_revision];
        for (slot, value) in values {
            parts.push(slot.as_str());
            parts.push(value.expose());
        }
        let digest = state.security.compute_protected_digest(
            &sess.session_id, "server.capabilities", &server.id, &parts,
        );
        let caps = &server.capabilities;
        let mut permissions = vec!["读取"];
        if caps.allow_diagnostics { permissions.push("诊断"); }
        if caps.allow_file_write { permissions.push("写入"); }
        if caps.allow_file_delete { permissions.push("删除"); }
        if caps.allow_remote_exec { permissions.push("执行"); }
        let summary = format!(
            "本次验证将信任目标指纹，并预授权在 60 秒内保存一次当前新增服务器草稿「{}」（{}）。修改配置或凭据后，原保存授权失效。",
            server.id, permissions.join("、")
        );
        Ok(Self { id: server.id.clone(), digest, summary, jump })
    }

    /// Bind the already approved draft to the pin actually persisted by trust.
    /// A normal upsert computes this same value from the current trust records.
    pub(super) fn pinned_digest(
        &self,
        state: &WebState,
        sess: &AuthenticatedSession,
        host: &str,
        port: u16,
        require_pin: bool,
    ) -> crate::error::Result<String> {
        let revision = state.verifier.pin_revision(host, port)?;
        if require_pin && revision.is_none() {
            return Err(crate::error::MavltBackupError::Security("目标信任记录已移除".into()));
        }
        Ok(state.security.compute_protected_digest(
            &sess.session_id, "server.capabilities", &self.id, &[&self.digest, revision.as_deref().unwrap_or("")],
        ))
    }

    pub(super) fn jump_unchanged(&self, state: &WebState) -> bool {
        self.jump.as_ref().is_none_or(|(host, port, revision)| {
            state.verifier.pin_revision(host, *port).ok().flatten().as_ref() == Some(revision)
        })
    }
}

#[allow(clippy::result_large_err)]
pub(super) fn prepare_trust_save(
    state: &WebState,
    sess: &AuthenticatedSession,
    host: &str,
    port: u16,
    via: Option<&ServerDraft>,
    draft: ServerDraft,
) -> Result<ServerSaveApproval, Response> {
    let cfg = state.config.read().unwrap();
    let id = &draft.server.id;
    if draft.config_hash.as_deref() != Some("new") || cfg.servers.iter().any(|s| s.id == *id) {
        return Err(err_code_resp(StatusCode::CONFLICT, "config_conflict", "仅可预授权尚未保存的新增服务器"));
    }
    if cfg.baseline_alert().is_some() {
        return Err(err_code_resp(StatusCode::CONFLICT, "baseline_unavailable", "安全基线异常，无法预授权新增服务器"));
    }
    let ssh = &draft.server.ssh;
    if ssh.host != host || ssh.port != port || ssh.jump_host.is_some() != via.is_some() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "预授权目标及跳板路线必须与本次信任一致"));
    }
    if ssh.password_ref.is_some() || ssh.passphrase_ref.is_some()
        || ssh.jump_host.as_deref().is_some_and(|j| j.password_ref.is_some() || j.passphrase_ref.is_some())
    {
        return Err(err_resp(StatusCode::FORBIDDEN, "预授权新增服务器不可引用已保存的凭据"));
    }
    if let Some(via) = via {
        let route = &via.server.ssh;
        if route.host != host || route.port != port || route.jump_host != ssh.jump_host
            || via.jump_inline_password != draft.jump_inline_password
            || via.jump_inline_passphrase != draft.jump_inline_passphrase
        {
            return Err(err_resp(StatusCode::BAD_REQUEST, "指纹探测与预授权草稿的跳板机配置不一致"));
        }
    }
    let (candidate, values) = draft.prepare(&cfg, &state.db, None).map_err(map_sftp_err)?;
    let approval = ServerSaveApproval::new(state, sess, &cfg, "new", &candidate, &values)
        .map_err(map_sftp_err)?;
    if approval.jump.as_ref().is_some_and(|(h, p, revision)| {
        revision.is_empty() || (h == host && *p == port)
    }) {
        return Err(err_resp(StatusCode::FORBIDDEN, "请先单独核对并信任跳板机指纹"));
    }
    Ok(approval)
}

/// Only called after the step-up check. Use fresh names so a rejected save or a test
/// can never replace a credential still used by the original server or by another job.
fn persist_server_secrets(
    state: &WebState,
    server: &mut ServerConfig,
    values: DraftSecrets,
    created: &mut Vec<String>,
) -> crate::error::Result<()> {
    let ssh = &mut server.ssh;
    for (slot, value) in values {
        let (field, host, port) = match slot.as_str() {
            "password" => (&mut ssh.password_ref, &ssh.host, ssh.port),
            "passphrase" => (&mut ssh.passphrase_ref, &ssh.host, ssh.port),
            _ => {
                let jump = ssh.jump_host.as_mut().ok_or_else(|| {
                    crate::error::MavltBackupError::Validation("缺少跳板机配置".into())
                })?;
                let field = if slot == "jump-password" {
                    &mut jump.password_ref
                } else {
                    &mut jump.passphrase_ref
                };
                (field, &jump.host, jump.port)
            }
        };
        let name = format!("srv-{}-{slot}-{}", server.id, uuid::Uuid::new_v4().simple());
        let prefix = match state.secrets.set(&name, &value, false)? {
            SecretBackend::Keyring => "keyring",
            SecretBackend::Vault => "vault",
        };
        created.push(name.clone());
        let endpoint = format!("{}:{port}", host.trim().to_ascii_lowercase());
        state.db.upsert_secret_binding(&name, "ops", &[endpoint])?;
        *field = Some(format!("{prefix}:{name}"));
    }
    Ok(())
}

/// A target key probe only authenticates the jump host. Keep the target credentials
/// out of the request-local secret store even if a client submitted a full draft.
pub(super) async fn probe_draft_target(
    state: &WebState,
    host: &str,
    port: u16,
    mut draft: ServerDraft,
) -> Result<crate::ssh::client::HostKeyInfo, Response> {
    let ssh = &mut draft.server.ssh;
    if ssh.host != host || ssh.port != port || ssh.jump_host.is_none() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "探测目标与服务器地址不一致或未配置跳板机",
        ));
    }
    // Satisfy the shared ServerConfig auth validator with an ephemeral placeholder, then purge
    // all target credentials before handing the unauthenticated target to the SSH client.
    ssh.username = "probe".into();
    ssh.auth_method = AuthMethod::Password;
    ssh.private_key_path = None;
    ssh.password_ref = None;
    ssh.passphrase_ref = None;
    draft.inline_password = Some("probe-placeholder-never-sent".into());
    draft.inline_passphrase = None;

    let cfg = state.config.read().unwrap().clone();
    let previous = cfg.servers.iter().find(|s| s.id == draft.server.id);
    let (mut srv, mut values) = draft.prepare(&cfg, &state.db, previous).map_err(map_sftp_err)?;
    srv.ssh.password_ref = None;
    values.remove("password");
    let jump = srv.ssh.jump_host.as_deref().ok_or_else(|| {
        err_resp(StatusCode::BAD_REQUEST, "缺少跳板机配置")
    })?;
    let secrets = state.secrets.with_draft_secrets(values);
    let verifier = state.verifier.read_only();
    crate::ssh::client::probe_host_key_via_jump(
        &srv.ssh,
        cfg.effective_jump_host_key_policy(jump),
        &verifier,
        &secrets,
    )
    .await
    .map_err(map_sftp_err)
}

#[allow(clippy::result_large_err)]
fn compute_draft_preview_allowed_paths(
    prev_srv: Option<&ServerConfig>,
    draft_srv: &ServerConfig,
) -> Result<Vec<String>, Response> {
    let normalize_list = |items: &[String]| -> Result<Vec<String>, Response> {
        if items.len() > 64 || items.iter().map(String::len).sum::<usize>() > 64 * 1024 {
            return Err(err_resp(StatusCode::BAD_REQUEST, "预览最多支持 64 个允许目录，路径合计不超过 64 KiB"));
        }
        let mut out = Vec::new();
        for raw in items {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !trimmed.starts_with('/') {
                return Err(err_resp(StatusCode::BAD_REQUEST, "限定目录必须为以 / 开头的绝对路径"));
            }
            let norm = normalize_remote_path(trimmed).map_err(map_sftp_err)?;
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
        Ok(out)
    };

    let draft_roots = normalize_list(&draft_srv.capabilities.allowed_paths)?;
    let Some(prev) = prev_srv else {
        return Ok(draft_roots);
    };
    let prev_roots = normalize_list(&prev.capabilities.allowed_paths)?;
    if prev_roots.is_empty() {
        return Ok(draft_roots);
    }
    if draft_roots.is_empty() {
        // Unsaved draft removing allowed_paths must NOT widen preview scope before save + step-up!
        return Ok(prev_roots);
    }

    let mut intersection = Vec::new();
    for p in &prev_roots {
        for d in &draft_roots {
            if sftp_ops::is_canonical_path_within_roots(p, std::slice::from_ref(d)) {
                if !intersection.contains(p) {
                    intersection.push(p.clone());
                }
            } else if sftp_ops::is_canonical_path_within_roots(d, std::slice::from_ref(p))
                && !intersection.contains(d)
            {
                intersection.push(d.clone());
            }
        }
    }
    if intersection.is_empty() {
        return Err(err_code_resp(
            StatusCode::FORBIDDEN,
            "allowed_paths_disjoint",
            "编辑态目录预览仅允许在「已获批限定目录」与「当前草稿限定目录」的交集范围内浏览；扩大或更换目录范围请先保存并完成二次验证",
        ));
    }
    Ok(intersection)
}

pub async fn test_server_draft(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(draft): Json<ServerDraft>,
) -> Response {
    run_server_draft(&state, &sess, draft, None).await
}

#[derive(Deserialize)]
pub struct BrowseServerDraftBody {
    #[serde(flatten)]
    draft: ServerDraft,
    #[serde(default)]
    path: String,
}

pub async fn browse_server_draft(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(mut body): Json<BrowseServerDraftBody>,
) -> Response {
    // The picker must remain usable when the proposed default is missing or invalid.
    body.draft.server.default_path = None;
    run_server_draft(&state, &sess, body.draft, Some(body.path)).await
}

fn same_draft_identity(a: &SshConfig, b: &SshConfig) -> bool {
    a.host == b.host && a.port == b.port && a.username == b.username
        && a.auth_method == b.auth_method && a.password_ref == b.password_ref
        && a.passphrase_ref == b.passphrase_ref && a.private_key_path == b.private_key_path
        && match (a.jump_host.as_ref(), b.jump_host.as_ref()) {
            (Some(a), Some(b)) => a.host == b.host && a.port == b.port && a.username == b.username
                && a.auth_method == b.auth_method && a.password_ref == b.password_ref
                && a.passphrase_ref == b.passphrase_ref && a.private_key_path == b.private_key_path,
            (None, None) => true,
            _ => false,
        }
}

async fn run_server_draft(
    state: &WebState,
    sess: &AuthenticatedSession,
    draft: ServerDraft,
    browse: Option<String>,
) -> Response {
    use crate::error::MavltBackupError;
    use crate::ssh::client::{open_draft_sftp, DraftTrace};
    let mut trace = DraftTrace::new(&draft.server.ssh);
    let cfg = state.config.read().unwrap().clone();
    let previous = cfg.servers.iter().find(|s| s.id == draft.server.id);
    let version = previous.map(server_config_hash);
    let ssh = draft.server.ssh.clone();
    let config_failure = |trace: DraftTrace, status: StatusCode, code: &str, hint: &str| {
        let mut report = trace.finish(&ssh, Some(&MavltBackupError::Validation(hint.to_owned())));
        report.steps[0].error_code = Some(code.to_owned());
        report.steps[0].suggestion = Some(hint.to_owned());
        report.code = Some(code.to_owned());
        report.error = Some(hint.to_owned());
        (status, Json(report)).into_response()
    };
    let expected = draft.config_hash.as_deref().unwrap_or("new");
    if version.as_deref().unwrap_or("new") != expected {
        return config_failure(trace, StatusCode::CONFLICT, "config_conflict", "服务器版本已变化，请刷新后重试");
    }
    let effective_allowed = match compute_draft_preview_allowed_paths(previous, &draft.server) {
        Ok(v) => v,
        Err(resp) if resp.status() == StatusCode::FORBIDDEN => return config_failure(
            trace, resp.status(), "allowed_paths_disjoint", "请先保存并授权新的目录范围，当前草稿与原允许目录无交集"),
        Err(resp) => return config_failure(trace, resp.status(), "invalid_allowed_paths",
            "请检查允许目录，应为绝对路径，预览最多支持 64 个根目录"),
    };
    let (srv, values) = match draft.prepare(&cfg, &state.db, previous) {
        Ok(v) => v,
        Err(e) => {
            let outcome = trace.finish(&ssh, Some(&e));
            return (map_sftp_err(e).status(), Json(outcome)).into_response();
        }
    };
    if previous.is_some_and(|s| !same_draft_identity(&s.ssh, &srv.ssh)) {
        return config_failure(trace, StatusCode::FORBIDDEN, "identity_changed",
            "身份或跳板机已修改，请先严格校验保存并完成授权，再测试或浏览目录");
    }
    let secrets = state.secrets.with_draft_secrets(values);
    let inspection = async {
        let conn = open_draft_sftp(&srv.ssh, &state.verifier, &secrets, &mut trace).await?;
        let reader = sftp_ops::DirectoryReader::Draft(&conn.sftp);
        let roots = reader.roots(&effective_allowed).await?;
        // A syntactically narrower draft root can itself be a symlink outside
        // the approved tree. Recheck the intersection on the same connection.
        if let Some(old) = previous.filter(|s| !s.capabilities.allowed_paths.is_empty()) {
            let approved = reader.roots(&old.capabilities.allowed_paths).await?;
            if roots.is_empty() || roots.iter().any(|r| !sftp_ops::is_canonical_path_within_roots(r, &approved)) {
                return Err(MavltBackupError::Security("真实目录超出已批准的访问范围".into()));
            }
        }
        if let Some(path) = browse.as_deref() {
            preview_directories(&conn.sftp, &roots, path).await.map(Some)
        } else {
            trace.remote_cwd = reader.canonical(".").await?;
            let path = srv.default_path.as_deref().filter(|s| !s.trim().is_empty())
                .or_else(|| roots.first().map(String::as_str)).unwrap_or(".");
            let (canonical, _) = reader.verify(path, &roots, false).await?;
            // REALPATH and STAT alone do not prove that the server permits READDIR.
            read_draft_directories(&conn.sftp, &canonical, true).await?;
            Ok(None)
        }
    };
    let result = tokio::select! {
        biased;
        _ = sess.cancel_token.cancelled() => return err_resp(StatusCode::UNAUTHORIZED, "管理会话已锁定"),
        r = timeout(std::time::Duration::from_secs(45), inspection) => r
            .unwrap_or_else(|_| Err(MavltBackupError::Sftp("检测超时".into()))),
    };
    if !state.security.session_still_active(sess) {
        return err_resp(StatusCode::UNAUTHORIZED, "管理会话已失效");
    }
    let current = state.config.read().unwrap();
    if current.servers.iter().find(|s| s.id == srv.id).map(server_config_hash) != version {
        return err_code_resp(StatusCode::CONFLICT, "config_conflict", "服务器配置已更新，本次结果已丢弃");
    }
    let outcome = trace.finish(&srv.ssh, result.as_ref().err());
    let (status, audit) = if outcome.ok {
        (StatusCode::OK, "success")
    } else if outcome.pending_confirm {
        (StatusCode::CONFLICT, "pending_confirm")
    } else if browse.is_some() && matches!(result, Err(MavltBackupError::Security(_))) {
        (StatusCode::FORBIDDEN, "denied")
    } else if browse.is_some() && matches!(result, Err(MavltBackupError::Validation(_))) {
        (StatusCode::BAD_REQUEST, "failed")
    } else {
        (StatusCode::BAD_GATEWAY, "failed")
    };
    let _ = state.db.record_audit(
        "admin", &sess.auth_method,
        if browse.is_some() { "server.browse_draft" } else { "server.test_draft" },
        &srv.id, audit, outcome.code.as_deref(),
    );
    if let Ok(Some(payload)) = result {
        Json(payload).into_response()
    } else {
        (status, Json(outcome)).into_response()
    }
}

#[derive(serde::Serialize)]
struct DraftPreviewDirItem {
    name: String,
    path: String,
}

async fn preview_directories(
    sftp: &russh_sftp::client::RawSftpSession,
    roots: &[String],
    path: &str,
) -> crate::error::Result<serde_json::Value> {
    let requested = path.trim();
    let at_start = requested.is_empty() || requested == "@roots";
    let virtual_roots = at_start && roots.len() > 1;
    let (current_path, parent, directories, truncated) = if virtual_roots {
        let dirs = roots.iter().map(|r| DraftPreviewDirItem { name: r.clone(), path: r.clone() }).collect();
        ("@roots".to_string(), None, dirs, false)
    } else {
        let path = if at_start { roots.first().map_or(".", String::as_str) } else { requested };
        let reader = sftp_ops::DirectoryReader::Draft(sftp);
        let (canonical, parent) = reader.verify(path, roots, false).await?;
        let (dirs, truncated) = read_draft_directories(sftp, &canonical, false).await?;
        (canonical, parent, dirs, truncated)
    };
    Ok(serde_json::json!({
        "current_path": current_path,
        "parent": parent,
        "virtual_roots": virtual_roots,
        "allowed_roots": roots,
        "total_dirs": directories.len(),
        "truncated": truncated,
        "directories": directories,
    }))
}

/// Bound wire traffic as well as output. The SFTP client caps each packet at
/// 256 KiB. Stop after 16 packets, 2,000 inspected names, 200 directories or
/// 64 KiB of names/paths. Tests need only one successful read (including EOF).
async fn read_draft_directories(
    sftp: &russh_sftp::client::RawSftpSession,
    canonical: &str,
    check_only: bool,
) -> crate::error::Result<(Vec<DraftPreviewDirItem>, bool)> {
    use crate::error::MavltBackupError;
    use russh_sftp::{client::error::Error, protocol::StatusCode as SftpStatus};
    let denied = |_| MavltBackupError::Security("目录不可读，请检查远端账号权限或选择其他目录".into());
    let handle = sftp.opendir(canonical).await.map_err(denied)?.handle;
    let mut directories = Vec::new();
    let mut scanned = 0;
    let mut bytes = 0;
    let mut truncated = true;
    'read: for _ in 0..16 {
        let packet = match sftp.readdir(handle.clone()).await {
            Ok(data) => data,
            Err(Error::Status(s)) if s.status_code == SftpStatus::Eof => {
                truncated = false;
                break;
            }
            Err(e) => return Err(denied(e)),
        };
        if check_only {
            break;
        }
        for file in packet.files {
            scanned += 1;
            if scanned > 2000 {
                break 'read;
            }
            let name = file.filename;
            if !file.attrs.file_type().is_dir() || name == "." || name == ".." {
                continue;
            }
            if sftp_ops::validate_entry_name(&name)? != name {
                return Err(MavltBackupError::Security("目录名包含无法安全显示的字符".into()));
            }
            let path = sftp_ops::join_remote_path(canonical, &name);
            bytes += path.len() + name.len();
            if directories.len() == 200 || bytes > 64 * 1024 {
                break 'read;
            }
            directories.push(DraftPreviewDirItem { name, path });
        }
    }
    let _ = sftp.close(handle).await;
    directories.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((directories, truncated))
}

pub async fn upsert_server(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(draft): Json<ServerDraft>,
) -> Response {
    let server;
    {
        let _pins = state.security.host_key_mutation.lock().unwrap();
        let mut cfg = state.config.write().unwrap();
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
        if (cfg.effective_ssh_host_key_policy(ssh) != HostKeyPolicy::Strict
            && !state.verifier.has_pinned_key(&ssh.host, ssh.port))
            || ssh.jump_host.as_deref().is_some_and(|j| {
                cfg.effective_jump_host_key_policy(j) != HostKeyPolicy::Strict
                    && !state.verifier.has_pinned_key(&j.host, j.port)
            })
        {
            return err_code_resp(StatusCode::FORBIDDEN, "strict_required",
                "未核对指纹的目标和跳板机只允许以严格校验离线保存，请先确认指纹或调整策略");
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
            let change_digest = match ServerSaveApproval::new(
                &state, &sess, &cfg, &prev_hash, server, &values,
            ).and_then(|approval| approval.pinned_digest(&state, &sess, &ssh.host, ssh.port, false)) {
                Ok(digest) => digest,
                Err(e) => return map_sftp_err(e),
            };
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

        let mut created = Vec::new();
        let save = (|| -> crate::error::Result<()> {
            persist_server_secrets(&state, &mut candidate, values, &mut created)?;
            authorize_secret_ref_for_ssh(&state.db, &candidate.ssh, "ops")?;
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
            crate::config::save_web_config(&state.db, &state.config_path, &cfg, &updated)?;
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
        "Saved managed server",
    );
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
        let cfg = state.config.read().unwrap();
        let Some(srv) = cfg.servers.iter().find(|s| s.id == id) else {
            return err_resp(StatusCode::NOT_FOUND, format!("managed server '{id}' not found"));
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
    {
        let mut cfg = state.config.write().unwrap();
        let Some(existing) = cfg.servers.iter().find(|s| s.id == id) else {
            return err_resp(StatusCode::NOT_FOUND, format!("managed server '{id}' not found"));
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
        if let Err(e) = crate::config::save_web_config(&state.db, &state.config_path, &cfg, &updated) {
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
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RemoteCommandRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match state.db.list_server_metric_samples(&srv.id, q.limit) {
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
    let eff_path = body
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| body.path.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .or(srv.default_path.as_deref())
        .map(|s| s.to_string());
    let custom_cmd = body.custom_cmd.clone();
    if action == "custom" {
        let raw_custom = custom_cmd.as_deref().unwrap_or("").trim();
        if let Err(e) = crate::security::exec_guard::audit_dangerous_ops_command(raw_custom) {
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
    let cancel = state.shutdown.child_token();
    let sec = cfg.security.clone();
    let scope = format!("ops:{}", srv.id);

    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, ops_action, |conn| {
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
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, ops_action, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let audit_action = format!("ops.docker.{action}");
    if action != "inspect" {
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
            inspect_docker_container(conn, &cname, &cancel).await
        })
    } else {
        let act = action.clone();
        run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::RemoteExec, |conn| {
            run_docker_lifecycle_action(conn, &cname, &act, &cancel).await
        })
    };
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                &audit_action,
                &srv.id,
                if out.exit_code == 0 { "success" } else { "error" },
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
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RemoteCommandRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        list_systemd_services(conn, &cancel).await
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
    let unit = match validate_systemd_unit_name(&body.unit) {
        Ok(v) => v,
        Err(e) => return map_sftp_err(e),
    };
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
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, ops_action, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let audit_action = format!("ops.service.{action}");
    if action != "status" {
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
            run_systemd_service_action(conn, &unit, "status", &cancel).await
        })
    } else {
        let act = action.clone();
        run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::RemoteExec, |conn| {
            run_systemd_service_action(conn, &unit, &act, &cancel).await
        })
    };
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                &audit_action,
                &srv.id,
                if out.exit_code == 0 { "success" } else { "error" },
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

/// Discovers common editable server config files (Nginx/MySQL/Redis/System/App) safely in read-only mode.
pub async fn server_config_files(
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
    let default_path = srv.default_path.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        discover_server_config_files(conn, default_path.as_deref(), &allowed_paths, &cancel).await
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
    let cfg = state.config.read().unwrap().clone();
    let check_paths: Vec<&str> = body
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .into_iter()
        .collect();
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
    let validator = body.validator.clone();
    let path = body.path.clone();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        validate_server_config(conn, &validator, path.as_deref(), &cancel).await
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
    let before_lines = body.before_lines;
    let after_lines = body.after_lines;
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
            before_lines,
            after_lines,
            &cancel,
        )
        .await
    });
    match res {
        Ok(out) => Json(out).into_response(),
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
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RemoteCommandRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let dir = body.dir.trim().to_string();
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        scan_remote_log_dir(conn, &dir, &cancel).await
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
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RemoteCommandRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        discover_java_apps(conn, &cancel).await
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
    let cfg = state.config.read().unwrap().clone();
    let srv = match resolve_ops_server(&state, &cfg, Some(&sess), &id, OpsAction::RemoteCommandRead, &[]) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let pid = body.pid;
    let action = body.action.trim().to_string();
    let cancel = state.shutdown.child_token();
    let scope = format!("ops:{}", srv.id);
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        inspect_java_process(conn, pid, &action, &cancel).await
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
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        list_directory_scoped(&conn.sftp, &path, &allowed_paths, conn.io_timeout).await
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
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &path, &allowed_paths, false, conn.io_timeout).await?;
            read_text_file(&conn.sftp, &path, conn.io_timeout).await
        }.await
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
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let compute_extra = body.compute_extra;
    let cancel = state.shutdown.child_token();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &path, &allowed_paths, false, conn.io_timeout).await?;
            stat_entry_detail(conn, &path, compute_extra, &cancel).await
        }.await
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
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let lines = body.lines;
    let cancel = state.shutdown.child_token();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &path, &allowed_paths, false, conn.io_timeout).await?;
            tail_remote_file(conn, &path, lines, &cancel).await
        }.await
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
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let query = body.query.clone();
    let max_depth = body.max_depth;
    let cancel = state.shutdown.child_token();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &base_path, &allowed_paths, false, conn.io_timeout).await?;
            find_remote_files(conn, &base_path, &query, max_depth, &cancel).await
        }.await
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
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let query = body.query.clone();
    let cancel = state.shutdown.child_token();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &base_path, &allowed_paths, false, conn.io_timeout).await?;
            grep_remote_files(conn, &base_path, &query, &cancel).await
        }.await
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
    /// When true, saves a sibling timestamped backup (`<file>.mavlt.bak.<ts>`) via SFTP before overwriting.
    #[serde(default)]
    pub create_backup: bool,
}

#[derive(Deserialize)]
pub struct FileBackupsBody {
    pub server_id: String,
    pub path: String,
}

pub async fn files_list_backups(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FileBackupsBody>,
) -> Response {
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
    let allowed = srv.capabilities.allowed_paths.clone();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &path, &allowed, false, conn.io_timeout).await?;
            list_config_backups(&conn.sftp, &path, conn.io_timeout).await
        }.await
    });
    match res {
        Ok(items) => Json(serde_json::json!({ "items": items })).into_response(),
        Err(e) => map_sftp_err(e),
    }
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
    let srv_hash = server_config_hash(&srv);
    let exec_flag = if body.make_executable { "exec=1" } else { "exec=0" };
    let bak_flag = if body.create_backup { "bak=1" } else { "bak=0" };
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "files.write",
        &step_target,
        &[&srv_hash, &body.path, exec_flag, bak_flag, &body.content],
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "files.write",
        &step_target,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.write",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp(
            "files.write",
            &step_target,
            Some(&change_digest),
            msg,
        );
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let content = body.content.clone();
    let make_executable = body.make_executable;
    let create_backup = body.create_backup;
    let target_policy = cfg.effective_ssh_host_key_policy(&srv.ssh);
    let jump_policy = srv
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let mut created_backup_path: Option<String> = None;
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
                let check_commit = || verify_ops_commit(&state, &sess, &cfg, &srv, OpsAction::SftpWrite);
                if let Err(e) = check_commit() {
                    return map_sftp_err(e);
                }
                if let Err(e) = verify_remote_path_within_allowed_roots(
                    &conn.sftp,
                    &path,
                    &srv.capabilities.allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await
                {
                    return map_sftp_err(e);
                }
                if create_backup {
                    match backup_remote_text_file(&conn.sftp, &path, conn.io_timeout).await {
                        Ok(bp) => created_backup_path = bp,
                        Err(e) => return map_sftp_err(e),
                    }
                }
                write_text_file_guarded(
                    &conn.sftp,
                    &path,
                    &content,
                    make_executable,
                    conn.io_timeout,
                    check_commit,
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
            Json(serde_json::json!({
                "path": out.path,
                "size": out.size,
                "mode_octal": out.mode_octal,
                "backup_path": created_backup_path,
            }))
            .into_response()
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
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::SftpWrite, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &parent_path, &allowed_paths, false, conn.io_timeout).await?;
            create_directory(&conn.sftp, &parent_path, &dir_name, conn.io_timeout).await
        }.await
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
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::SftpWrite, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &old_path, &allowed_paths, true, conn.io_timeout).await?;
            verify_remote_path_within_allowed_roots(&conn.sftp, &new_path, &allowed_paths, false, conn.io_timeout).await?;
            rename_entry(&conn.sftp, &old_path, &new_path, conn.io_timeout).await
        }.await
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
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let cancel = state.shutdown.child_token();
    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::SftpWrite, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &dest_dir, &allowed_paths, false, conn.io_timeout).await?;
            for src in &sources {
                verify_remote_path_within_allowed_roots(&conn.sftp, src, &allowed_paths, false, conn.io_timeout).await?;
            }
            copy_entries(conn, &sources, &dest_dir, &cancel).await
        }.await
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
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::SftpWrite, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &dest_dir, &allowed_paths, false, conn.io_timeout).await?;
            for src in &sources {
                verify_remote_path_within_allowed_roots(&conn.sftp, src, &allowed_paths, true, conn.io_timeout).await?;
            }
            move_entries(conn, &sources, &dest_dir).await
        }.await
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
    let srv_hash = server_config_hash(&srv);
    let rec_flag = if body.recursive { "recursive=1" } else { "recursive=0" };
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "files.delete",
        &step_target,
        &[&srv_hash, rec_flag, &body.path],
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "files.delete",
        &step_target,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.delete",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp(
            "files.delete",
            &step_target,
            Some(&change_digest),
            msg,
        );
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let recursive = body.recursive;
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::SftpDelete, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &path, &allowed_paths, true, conn.io_timeout).await?;
            delete_entry(&conn.sftp, &path, recursive, conn.io_timeout).await
        }.await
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
    let srv_hash = server_config_hash(&srv);
    let rec_flag = if body.recursive { "recursive=1" } else { "recursive=0" };
    let mut digest_parts = Vec::with_capacity(body.paths.len() + 2);
    digest_parts.push(srv_hash.as_str());
    digest_parts.push(rec_flag);
    digest_parts.extend(body.paths.iter().map(String::as_str));
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "files.delete",
        &step_target,
        &digest_parts,
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "files.delete",
        &step_target,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.delete",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp(
            "files.delete",
            &step_target,
            Some(&change_digest),
            msg,
        );
    }

    let scope = format!("ops:{}", srv.id);
    let paths = body.paths.clone();
    let recursive = body.recursive;
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::SftpDelete, |conn| {
        let mut succeeded = Vec::new();
        let mut failed = Vec::new();
        for p in &paths {
            if let Err(e) = verify_remote_path_within_allowed_roots(&conn.sftp, p, &allowed_paths, true, conn.io_timeout).await {
                failed.push(BatchOpError {
                    path: p.clone(),
                    error: e.to_string(),
                });
                continue;
            }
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
    let srv_hash = server_config_hash(&srv);
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "files.chmod",
        &step_target,
        &[&srv_hash, clean_mode_str, &body.path],
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "files.chmod",
        &step_target,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.chmod",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp(
            "files.chmod",
            &step_target,
            Some(&change_digest),
            msg,
        );
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::SftpWrite, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &path, &allowed_paths, false, conn.io_timeout).await?;
            chmod_entry(&conn.sftp, &path, mode, conn.io_timeout).await
        }.await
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
    let srv_hash = server_config_hash(&srv);
    let mut digest_parts = Vec::with_capacity(body.paths.len() + 2);
    digest_parts.push(srv_hash.as_str());
    digest_parts.push(clean_mode_str);
    digest_parts.extend(body.paths.iter().map(String::as_str));
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "files.chmod",
        &step_target,
        &digest_parts,
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "files.chmod",
        &step_target,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.chmod",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp(
            "files.chmod",
            &step_target,
            Some(&change_digest),
            msg,
        );
    }

    let scope = format!("ops:{}", srv.id);
    let paths = body.paths.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::SftpWrite, |conn| {
        let mut succeeded = Vec::new();
        let mut failed = Vec::new();
        for p in &paths {
            if let Err(e) = verify_remote_path_within_allowed_roots(&conn.sftp, p, &allowed_paths, false, conn.io_timeout).await {
                failed.push(BatchOpError {
                    path: p.clone(),
                    error: e.to_string(),
                });
                continue;
            }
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
    if let Err(e) = verify_remote_path_within_allowed_roots(
        &conn.sftp,
        &body.parent_dir,
        &srv.capabilities.allowed_paths,
        false,
        conn.io_timeout,
    )
    .await
    {
        conn.close().await;
        return map_sftp_err(e);
    }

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
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let cancel = state.shutdown.child_token();
    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::SftpWrite, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &parent_dir, &allowed_paths, false, conn.io_timeout).await?;
            archive_entries(conn, &parent_dir, &names, &archive_name, &cancel).await
        }.await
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
    let srv_hash = server_config_hash(&srv);
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "files.extract",
        &step_target,
        &[
            &srv_hash,
            &body.path,
            body.dest_dir.as_deref().unwrap_or(""),
        ],
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "files.extract",
        &step_target,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.extract",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp(
            "files.extract",
            &step_target,
            Some(&change_digest),
            msg,
        );
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let dest_dir = body.dest_dir.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let cancel = state.shutdown.child_token();
    let res = run_pooled_write!(&state, &sess, &cfg, &scope, &srv, OpsAction::SftpWrite, |conn| {
        async {
            verify_remote_path_within_allowed_roots(&conn.sftp, &path, &allowed_paths, false, conn.io_timeout).await?;
            if let Some(ref d) = dest_dir {
                verify_remote_path_within_allowed_roots(&conn.sftp, d, &allowed_paths, false, conn.io_timeout).await?;
            }
            extract_archive(conn, &path, dest_dir.as_deref(), &cancel).await
        }.await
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
    #[serde(default)]
    pub size: Option<u64>,
}

/// Stream the challenge into a hash. Only the authenticated retry needs a bounded
/// memory buffer, to reject changed bytes before creating even a remote directory.
/// No upload content or unkeyed digest is persisted or echoed in the challenge.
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
    use crate::web::security::STEP_UP_HEADER;
    use futures::StreamExt;
    use sha2::{Digest, Sha256};
    use std::time::Duration;

    static RETRIES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let retry = headers.contains_key(STEP_UP_HEADER);
    let _permit = if retry {
        match RETRIES.try_acquire() {
            Ok(p) => Some(p),
            Err(_) => return err_resp(StatusCode::TOO_MANY_REQUESTS, "已有上传进行中，请稍后再试"),
        }
    } else {
        None
    };
    let mut stream = body.into_data_stream();
    let mut hash = Sha256::new();
    let mut bytes = Vec::new();
    let mut total = 0usize;
    loop {
        let chunk = tokio::select! {
            biased;
            _ = sess.cancel_token.cancelled() => return err_resp(StatusCode::UNAUTHORIZED, "会话已失效"),
            part = timeout(Duration::from_secs(30), stream.next()) => match part {
                Ok(Some(Ok(chunk))) => chunk,
                Ok(None) => break,
                Ok(Some(Err(_))) => return err_resp(StatusCode::BAD_REQUEST, "上传数据不完整"),
                Err(_) => return err_resp(StatusCode::REQUEST_TIMEOUT, "等待上传数据超时"),
            }
        };
        total = total.saturating_add(chunk.len());
        if total > sftp_ops::MAX_UPLOAD_BYTES {
            return err_resp(StatusCode::PAYLOAD_TOO_LARGE, "上传文件过大");
        }
        hash.update(&chunk);
        if retry {
            bytes.extend_from_slice(&chunk);
        }
    }
    if q.size.is_some_and(|n| n != total as u64) {
        return err_resp(StatusCode::BAD_REQUEST, "实际上传长度与声明不一致");
    }
    let size_binding = total.to_string();
    let content_binding = hex::encode(hash.finalize());
    let srv_hash = server_config_hash(&srv);
    let step_target = format!("{}:{}", srv.id, target_full);
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "files.upload",
        &step_target,
        &[&srv_hash, &q.dir, &q.filename, &size_binding, &content_binding],
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "files.upload",
        &step_target,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.upload",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp(
            "files.upload",
            &step_target,
            Some(&change_digest),
            msg,
        );
    }

    let check_commit = || verify_ops_commit(&state, &sess, &cfg, &srv, OpsAction::SftpWrite);
    if let Err(e) = check_commit() {
        return map_sftp_err(e);
    }
    let conn = match connect_dedicated(&state, &cfg, &srv.ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(e) = check_commit() {
        conn.close().await;
        return map_sftp_err(e);
    }
    if let Err(e) = verify_remote_path_within_allowed_roots(
        &conn.sftp,
        &q.dir,
        &srv.capabilities.allowed_paths,
        false,
        conn.io_timeout,
    )
    .await
    {
        conn.close().await;
        return map_sftp_err(e);
    }
    let stream = futures::stream::iter([Ok::<_, std::convert::Infallible>(Bytes::from(bytes))]);
    let res = upload_file_stream_guarded(
        &conn.sftp,
        &q.dir,
        &q.filename,
        stream,
        conn.io_timeout,
        check_commit,
    )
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
    if let Err(e) = verify_remote_path_within_allowed_roots(
        &conn.sftp,
        &path,
        &srv.capabilities.allowed_paths,
        false,
        conn.io_timeout,
    )
    .await
    {
        conn.close().await;
        return map_sftp_err(e);
    }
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
    let timeout_secs = body.timeout_secs.clamp(5, 600);
    let timeout_str = timeout_secs.to_string();
    let srv_hash = server_config_hash(&srv);
    let step_target = format!("{}:{}", srv.id, body.path);
    let mut digest_parts = Vec::with_capacity(body.args.len() + 3);
    digest_parts.push(srv_hash.as_str());
    digest_parts.push(body.path.as_str());
    digest_parts.push(timeout_str.as_str());
    digest_parts.extend(body.args.iter().map(String::as_str));
    let change_digest = state.security.compute_protected_digest(
        &sess.session_id,
        "ops.exec",
        &step_target,
        &digest_parts,
    );
    if let Err(msg) = state.security.consume_step_up_bound(
        &sess.session_id,
        &headers,
        "ops.exec",
        &step_target,
        Some(&change_digest),
    ) {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "ops.exec",
            &srv.id,
            "denied",
            Some(msg),
        );
        return step_up_required_with_digest_resp(
            "ops.exec",
            &step_target,
            Some(&change_digest),
            msg,
        );
    }
    let conn = match connect_dedicated(&state, &cfg, &srv.ssh, timeout_secs.saturating_add(60)).await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(e) = verify_ops_commit(&state, &sess, &cfg, &srv, OpsAction::RemoteExec) {
        conn.close().await;
        return map_sftp_err(e);
    }
    if let Err(e) = verify_remote_path_within_allowed_roots(
        &conn.sftp,
        &body.path,
        &srv.capabilities.allowed_paths,
        false,
        conn.io_timeout,
    )
    .await
    {
        conn.close().await;
        return map_sftp_err(e);
    }
    let cancel = sess.cancel_token.child_token();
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

#[cfg(test)]
mod server_draft_tests {
    use super::*;

    fn draft() -> ServerDraft {
        serde_json::from_value(serde_json::json!({
            "id": "unit-server",
            "name": "Unit server",
            "ssh": {
                "host": "node.example",
                "username": "deploy",
                "auth_method": "password",
                "connect_timeout_secs": 5,
                "io_timeout_secs": 86400,
                "keepalive_interval_secs": 0,
                "jump_host": {
                    "host": "bastion.example",
                    "username": "proxy",
                    "auth_method": "private_key",
                    "private_key_path": "/unused/example",
                    "connect_timeout_secs": 3600
                }
            },
            "inline_password": "sample-password",
            "jump_inline_passphrase": "sample-phrase"
        }))
        .unwrap()
    }

    fn authorized_ops_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        let norm_key = crate::security::authz::normalize_ssh_key_path("/unused/example");
        db.upsert_ssh_key_binding(
            &norm_key,
            "/unused/example",
            "ops",
            &["bastion.example:22".into()],
        )
        .unwrap();
        db
    }

    #[test]
    fn draft_keeps_hop_credentials_separate_and_defaults_to_read_only() {
        let db = authorized_ops_db();
        let (server, values) = draft().prepare(&AppConfig::default(), &db, None).unwrap();
        assert_eq!(
            server.capabilities,
            crate::config::ServerCapabilities::default()
        );
        assert_eq!(server.ssh.keepalive_interval_secs, 0);
        assert_eq!(server.ssh.password_ref.as_deref(), Some("draft:password"));
        let jump = server.ssh.jump_host.as_ref().unwrap();
        assert_eq!(
            jump.passphrase_ref.as_deref(),
            Some("draft:jump-passphrase")
        );
        assert_eq!(values["password"].expose(), "sample-password");
        assert_eq!(values["jump-passphrase"].expose(), "sample-phrase");
        assert!(!serde_json::to_string(&server).unwrap().contains("sample-"));
    }

    #[test]
    fn draft_rejects_unbound_or_cross_purpose_private_keys() {
        let cfg = AppConfig::default();
        let unbound_db = Database::open_in_memory().unwrap();
        assert!(draft().prepare(&cfg, &unbound_db, None).is_err());

        let wrong_purpose_db = Database::open_in_memory().unwrap();
        let norm_key = crate::security::authz::normalize_ssh_key_path("/unused/example");
        wrong_purpose_db
            .upsert_ssh_key_binding(
                &norm_key,
                "/unused/example",
                "backup",
                &["bastion.example:22".into()],
            )
            .unwrap();
        assert!(draft().prepare(&cfg, &wrong_purpose_db, None).is_err());

        let wrong_host_db = Database::open_in_memory().unwrap();
        wrong_host_db
            .upsert_ssh_key_binding(
                &norm_key,
                "/unused/example",
                "ops",
                &["other.example:22".into()],
            )
            .unwrap();
        assert!(draft().prepare(&cfg, &wrong_host_db, None).is_err());
    }

    #[test]
    fn draft_rejects_invalid_timeouts_on_both_hops() {
        let cfg = AppConfig::default();
        let db = authorized_ops_db();
        for invalid in [4, 3601] {
            let mut d = draft();
            d.server.ssh.connect_timeout_secs = invalid;
            assert!(d.prepare(&cfg, &db, None).is_err());
            let mut d = draft();
            d.server
                .ssh
                .jump_host
                .as_mut()
                .unwrap()
                .connect_timeout_secs = invalid;
            assert!(d.prepare(&cfg, &db, None).is_err());
        }
        for invalid in [9, 86401] {
            let mut d = draft();
            d.server.ssh.io_timeout_secs = invalid;
            assert!(d.prepare(&cfg, &db, None).is_err());
        }
    }

    #[test]
    fn draft_enforces_both_hops_policies_and_rejects_supplied_local_references() {
        let cfg = AppConfig::default();
        let db = authorized_ops_db();
        assert!(!cfg.security.allow_root_ssh);
        let mut allowed = cfg.clone();
        allowed.security.allow_root_ssh = true;
        for jump in [false, true] {
            let root_draft = || {
                let mut d = draft();
                if jump {
                    d.server.ssh.jump_host.as_mut().unwrap().username = "root".into();
                } else {
                    d.server.ssh.username = "root".into();
                }
                d
            };
            let error = root_draft().prepare(&cfg, &db, None).unwrap_err().to_string();
            assert!(error.contains("安全中心 → 高风险能力总开关"));
            assert!(root_draft().prepare(&allowed, &db, None).is_ok());
        }
        let mut d = draft();
        d.server.ssh.host_key_policy = Some(HostKeyPolicy::AcceptAny);
        assert!(d.prepare(&cfg, &db, None).is_err());
        let mut d = draft();
        d.server.ssh.jump_host.as_mut().unwrap().host_key_policy = Some(HostKeyPolicy::AcceptAny);
        assert!(d.prepare(&cfg, &db, None).is_err());
        for reference in ["draft:password", "file:/unused/example", "env:EXAMPLE"] {
            let mut d = draft();
            d.inline_password = None;
            d.server.ssh.password_ref = Some(reference.into());
            assert!(d.prepare(&cfg, &db, None).is_err());
        }
    }

    #[test]
    fn test_c4_edit_mode_allowed_paths_intersection() {
        let mut prev = draft().server;
        prev.capabilities.allowed_paths = vec!["/srv/app".into(), "/var/log/nginx".into()];

        // 1. Draft narrowing to /srv/app/releases -> intersection is ["/srv/app/releases"]
        let mut narrowed = prev.clone();
        narrowed.capabilities.allowed_paths = vec!["/srv/app/releases".into()];
        assert_eq!(
            compute_draft_preview_allowed_paths(Some(&prev), &narrowed).unwrap(),
            vec!["/srv/app/releases".to_string()]
        );

        // 2. Draft attempting to clear allowed_paths before save+step-up -> still constrained to prev!
        let mut cleared = prev.clone();
        cleared.capabilities.allowed_paths.clear();
        assert_eq!(
            compute_draft_preview_allowed_paths(Some(&prev), &cleared).unwrap(),
            vec!["/srv/app".to_string(), "/var/log/nginx".to_string()]
        );

        // 3. Draft attempting to widen to /srv -> constrained to intersection ["/srv/app"]
        let mut widened = prev.clone();
        widened.capabilities.allowed_paths = vec!["/srv".into()];
        assert_eq!(
            compute_draft_preview_allowed_paths(Some(&prev), &widened).unwrap(),
            vec!["/srv/app".to_string()]
        );

        // 4. Disjoint draft path (/opt/other) -> rejected with 403 before save+step-up
        let mut disjoint = prev.clone();
        disjoint.capabilities.allowed_paths = vec!["/opt/other".into()];
        let err_resp = compute_draft_preview_allowed_paths(Some(&prev), &disjoint).unwrap_err();
        assert_eq!(err_resp.status(), StatusCode::FORBIDDEN);
    }
}
