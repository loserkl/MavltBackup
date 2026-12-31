//! Onboarding server draft staging, isolated probing, and bounded read-only directory preview.

use super::*;

/// Inline credentials are accepted only in the request, never in ServerConfig or a response.
#[derive(Deserialize)]
pub struct ServerDraft {
    #[serde(flatten)]
    pub(super) server: ServerConfig,
    pub(super) config_hash: Option<String>,
    pub(super) inline_password: Option<String>,
    pub(super) inline_passphrase: Option<String>,
    #[serde(default)]
    pub(super) inline_rdp_password: Option<String>,
    pub(super) jump_inline_password: Option<String>,
    pub(super) jump_inline_passphrase: Option<String>,
}

type DraftSecrets = BTreeMap<String, SecretString>;

pub(super) fn check_draft_endpoint(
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

pub(super) fn stage_server_secret(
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
    pub(super) fn prepare(
        self,
        cfg: &AppConfig,
        db: &Database,
        previous: Option<&ServerConfig>,
    ) -> crate::error::Result<(ServerConfig, DraftSecrets)> {
        use crate::error::MavltBackupError;
        let mut server = self.server;

        // Normalize optional RDP TLS fingerprint & shared dir
        if let Some(ref fp) = server.rdp_tls_fingerprint.clone() {
            let trimmed = fp.trim();
            if trimmed.is_empty() {
                server.rdp_tls_fingerprint = None;
            } else {
                server.rdp_tls_fingerprint = Some(
                    crate::rdp::normalize_rdp_fingerprint(trimmed).ok_or_else(|| {
                        MavltBackupError::Validation(
                            "RDP TLS 证书指纹格式无效，应为 SHA256:<64位十六进制>".into(),
                        )
                    })?,
                );
            }
        }
        if let Some(ref dir) = server.rdp_shared_dir.clone() {
            if dir.as_os_str().to_string_lossy().trim().is_empty() {
                server.rdp_shared_dir = None;
            }
        }
        if let Some(ref dom) = server.rdp_domain.clone() {
            if dom.trim().is_empty() {
                server.rdp_domain = None;
            }
        }
        if let Some(ref ru) = server.rdp_username.clone() {
            if ru.trim().is_empty() {
                server.rdp_username = None;
            }
        }

        if server.access_mode == ServerAccessMode::RdpDirect {
            if !server.os.is_windows() {
                return Err(MavltBackupError::Validation(
                    "仅 Windows 服务器支持「远程桌面直连 (RDP)」模式".into(),
                ));
            }
            let effective_user = server.effective_rdp_username().to_string();
            check_draft_endpoint(
                "目标 Windows 主机",
                &server.ssh.host,
                &effective_user,
                server.ssh.connect_timeout_secs,
            )?;
            if server.ssh.username.trim().is_empty() {
                server.ssh.username = effective_user;
            }
            server.ssh.auth_method = AuthMethod::Password;
            server.ssh.private_key_path = None;
            server.ssh.passphrase_ref = None;
            server.ssh.jump_host = None;
            server.capabilities.allow_rdp = true;
            server.capabilities.allow_diagnostics = false;
            server.capabilities.allow_file_write = false;
            server.capabilities.allow_file_delete = false;
            server.capabilities.allow_remote_exec = false;

            if let Some(ref rdp_ref) = server.rdp_password_ref {
                let raw = rdp_ref.trim();
                let same_prev = previous.is_some_and(|p| {
                    p.ssh.host.eq_ignore_ascii_case(&server.ssh.host)
                        && p.rdp_port == server.rdp_port
                        && p.effective_rdp_username() == server.effective_rdp_username()
                        && p.rdp_password_ref.as_deref() == Some(raw)
                });
                if raw.starts_with("draft:")
                    || ((raw.starts_with("env:") || raw.starts_with("file:")) && !same_prev)
                {
                    return Err(MavltBackupError::Security(
                        "网页不能新增或转移本机专用凭据引用，请重新输入密码".into(),
                    ));
                }
            }
            if let Some(ref pw_ref) = server.ssh.password_ref {
                let raw = pw_ref.trim();
                let same_prev = previous.is_some_and(|p| {
                    p.ssh.host.eq_ignore_ascii_case(&server.ssh.host)
                        && p.ssh.username == server.ssh.username
                        && p.ssh.password_ref.as_deref() == Some(raw)
                });
                if raw.starts_with("draft:")
                    || ((raw.starts_with("env:") || raw.starts_with("file:")) && !same_prev)
                {
                    return Err(MavltBackupError::Security(
                        "网页不能新增或转移本机专用凭据引用，请重新输入密码".into(),
                    ));
                }
            }
            authorize_secret_ref_for_rdp(db, &server)?;

            let mut values = DraftSecrets::new();
            let chosen_inline = self
                .inline_rdp_password
                .filter(|v| !v.is_empty())
                .or_else(|| self.inline_password.filter(|v| !v.is_empty()));
            if let Some(pw) = chosen_inline {
                // Replace any previous password reference cleanly when user enters a new password.
                server.rdp_password_ref = None;
                server.ssh.password_ref = Some("draft:password".into());
                values.insert("password".to_string(), SecretString::new(pw));
            }
            validate_server(&server)?;
            return Ok((server, values));
        }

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
            let norm = normalize_remote_path_for_os(server.os, path)?;
            if !is_absolute_remote_path_for_os(server.os, &norm) {
                return Err(MavltBackupError::Validation("限定目录需要绝对路径".into()));
            }
        }
        let start = server
            .default_path
            .as_deref()
            .map(|p| normalize_remote_path_for_os(server.os, p))
            .transpose()?;
        if !server.capabilities.allowed_paths.is_empty() && start.as_deref() == Some(".") {
            return Err(MavltBackupError::Validation(
                "请在限定目录范围内指定默认目录".into(),
            ));
        }
        let paths: Vec<_> = start.as_deref().into_iter().collect();
        authorize_ops_action(cfg, &server, OpsAction::SftpRead, &paths)?;
        authorize_ssh_identity(cfg, db, ssh, "ops", old)?;
        if server.uses_direct_rdp() || server.capabilities.allow_rdp {
            authorize_secret_ref_for_rdp(db, &server)?;
        }

        let mut values = DraftSecrets::new();
        {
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
        }
        if let Some(rdp_pw) = self.inline_rdp_password.filter(|v| !v.is_empty()) {
            server.rdp_password_ref = Some("draft:rdp-password".into());
            values.insert("rdp-password".to_string(), SecretString::new(rdp_pw));
        }
        validate_server(&server)?;
        Ok((server, values))
    }
}

/// Only a protected digest survives the request. No SSH credentials are cached
/// between the host key confirmation and the independent save request.
pub(crate) struct ServerSaveApproval {
    pub id: String,
    pub digest: String,
    pub summary: String,
    jump: Option<(String, u16, String)>,
}

impl ServerSaveApproval {
    pub(super) fn new(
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
                state
                    .verifier
                    .pin_revision(&j.host, j.port)?
                    .unwrap_or_default(),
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
            &sess.session_id,
            "server.capabilities",
            &server.id,
            &parts,
        );
        let caps = &server.capabilities;
        let mut permissions = vec!["读取"];
        if caps.allow_diagnostics {
            permissions.push("诊断");
        }
        if caps.allow_file_write {
            permissions.push("写入");
        }
        if caps.allow_file_delete {
            permissions.push("删除");
        }
        if caps.allow_remote_exec {
            permissions.push("执行");
        }
        if caps.allow_rdp {
            permissions.push("远程桌面");
        }
        let summary = format!(
            "本次验证将信任目标指纹，并预授权在 60 秒内保存一次当前新增服务器草稿「{}」（{}）。修改配置或凭据后，原保存授权失效。",
            server.id, permissions.join("、")
        );
        Ok(Self {
            id: server.id.clone(),
            digest,
            summary,
            jump,
        })
    }

    /// Bind the already approved draft to the pin actually persisted by trust.
    /// A normal upsert computes this same value from the current trust records.
    pub(crate) fn pinned_digest(
        &self,
        state: &WebState,
        sess: &AuthenticatedSession,
        host: &str,
        port: u16,
        require_pin: bool,
    ) -> crate::error::Result<String> {
        let revision = state.verifier.pin_revision(host, port)?;
        if require_pin && revision.is_none() {
            return Err(crate::error::MavltBackupError::Security(
                "目标信任记录已移除".into(),
            ));
        }
        Ok(state.security.compute_protected_digest(
            &sess.session_id,
            "server.capabilities",
            &self.id,
            &[&self.digest, revision.as_deref().unwrap_or("")],
        ))
    }

    pub(crate) fn jump_unchanged(&self, state: &WebState) -> bool {
        self.jump.as_ref().is_none_or(|(host, port, revision)| {
            state
                .verifier
                .pin_revision(host, *port)
                .ok()
                .flatten()
                .as_ref()
                == Some(revision)
        })
    }
}

#[allow(clippy::result_large_err)]
pub(crate) fn prepare_trust_save(
    state: &WebState,
    sess: &AuthenticatedSession,
    host: &str,
    port: u16,
    via: Option<&ServerDraft>,
    draft: ServerDraft,
) -> Result<ServerSaveApproval, Response> {
    let cfg = state.config.read_unpoisoned();
    let id = &draft.server.id;
    if draft.config_hash.as_deref() != Some("new") || cfg.servers.iter().any(|s| s.id == *id) {
        return Err(err_code_resp(
            StatusCode::CONFLICT,
            "config_conflict",
            "仅可预授权尚未保存的新增服务器",
        ));
    }
    if cfg.baseline_alert().is_some() {
        return Err(err_code_resp(
            StatusCode::CONFLICT,
            "baseline_unavailable",
            "安全基线异常，无法预授权新增服务器",
        ));
    }
    let ssh = &draft.server.ssh;
    if ssh.host != host || ssh.port != port || ssh.jump_host.is_some() != via.is_some() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "预授权目标及跳板路线必须与本次信任一致",
        ));
    }
    if ssh.password_ref.is_some()
        || ssh.passphrase_ref.is_some()
        || ssh
            .jump_host
            .as_deref()
            .is_some_and(|j| j.password_ref.is_some() || j.passphrase_ref.is_some())
    {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "预授权新增服务器不可引用已保存的凭据",
        ));
    }
    if let Some(via) = via {
        let route = &via.server.ssh;
        if route.host != host
            || route.port != port
            || route.jump_host != ssh.jump_host
            || via.jump_inline_password != draft.jump_inline_password
            || via.jump_inline_passphrase != draft.jump_inline_passphrase
        {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "指纹探测与预授权草稿的跳板机配置不一致",
            ));
        }
    }
    let (candidate, values) = draft.prepare(&cfg, &state.db, None).map_err(map_sftp_err)?;
    let approval = ServerSaveApproval::new(state, sess, &cfg, "new", &candidate, &values)
        .map_err(map_sftp_err)?;
    if approval
        .jump
        .as_ref()
        .is_some_and(|(h, p, revision)| revision.is_empty() || (h == host && *p == port))
    {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "请先单独核对并信任跳板机指纹",
        ));
    }
    Ok(approval)
}

/// Only called after the step-up check. Use fresh names so a rejected save or a test
/// can never replace a credential still used by the original server or by another job.
pub(super) fn persist_server_secrets(
    state: &WebState,
    server: &mut ServerConfig,
    values: DraftSecrets,
    created: &mut Vec<String>,
) -> crate::error::Result<()> {
    let is_windows = server.os.is_windows();
    let rdp_port = server.rdp_port;
    let host_lc = server.ssh.host.trim().to_ascii_lowercase();
    for (slot, value) in values {
        let (field, endpoints): (&mut Option<String>, Vec<String>) = match slot.as_str() {
            "rdp-password" => (
                &mut server.rdp_password_ref,
                vec![format!("{host_lc}:{rdp_port}")],
            ),
            "password" => {
                let mut eps = vec![format!("{host_lc}:{}", server.ssh.port)];
                if is_windows && rdp_port != server.ssh.port {
                    eps.push(format!("{host_lc}:{rdp_port}"));
                }
                (&mut server.ssh.password_ref, eps)
            }
            "passphrase" => (
                &mut server.ssh.passphrase_ref,
                vec![format!("{host_lc}:{}", server.ssh.port)],
            ),
            _ => {
                let jump = server.ssh.jump_host.as_mut().ok_or_else(|| {
                    crate::error::MavltBackupError::Validation("缺少跳板机配置".into())
                })?;
                let jep = format!("{}:{}", jump.host.trim().to_ascii_lowercase(), jump.port);
                let field = if slot == "jump-password" {
                    &mut jump.password_ref
                } else {
                    &mut jump.passphrase_ref
                };
                (field, vec![jep])
            }
        };
        let name = format!("srv-{}-{slot}-{}", server.id, uuid::Uuid::new_v4().simple());
        let prefix = match state.secrets.set(&name, &value, false)? {
            SecretBackend::Keyring => "keyring",
            SecretBackend::Vault => "vault",
        };
        created.push(name.clone());
        state.db.upsert_secret_binding(&name, "ops", &endpoints)?;
        *field = Some(format!("{prefix}:{name}"));
    }
    Ok(())
}

/// A target key probe only authenticates the jump host. Keep the target credentials
/// out of the request-local secret store even if a client submitted a full draft.
pub(crate) async fn probe_draft_target(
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

    let cfg = state.config.read_unpoisoned().clone();
    let previous = cfg.servers.iter().find(|s| s.id == draft.server.id);
    let (mut srv, mut values) = draft
        .prepare(&cfg, &state.db, previous)
        .map_err(map_sftp_err)?;
    srv.ssh.password_ref = None;
    values.remove("password");
    let jump = srv
        .ssh
        .jump_host
        .as_deref()
        .ok_or_else(|| err_resp(StatusCode::BAD_REQUEST, "缺少跳板机配置"))?;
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
pub(super) fn compute_draft_preview_allowed_paths(
    prev_srv: Option<&ServerConfig>,
    draft_srv: &ServerConfig,
) -> Result<Vec<String>, Response> {
    let normalize_list = |os: RemoteOs, items: &[String]| -> Result<Vec<String>, Response> {
        if items.len() > 64 || items.iter().map(String::len).sum::<usize>() > 64 * 1024 {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "预览最多支持 64 个允许目录，路径合计不超过 64 KiB",
            ));
        }
        let mut out = Vec::new();
        for raw in items {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = normalize_remote_path_for_os(os, trimmed).map_err(map_sftp_err)?;
            if !is_absolute_remote_path_for_os(os, &norm) {
                return Err(err_resp(StatusCode::BAD_REQUEST, "限定目录必须为绝对路径"));
            }
            let exists = if os.is_windows() {
                out.iter().any(|x: &String| x.eq_ignore_ascii_case(&norm))
            } else {
                out.contains(&norm)
            };
            if !exists {
                out.push(norm);
            }
        }
        Ok(out)
    };

    let draft_roots = normalize_list(draft_srv.os, &draft_srv.capabilities.allowed_paths)?;
    let Some(prev) = prev_srv else {
        return Ok(draft_roots);
    };
    let prev_roots = normalize_list(prev.os, &prev.capabilities.allowed_paths)?;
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
            if is_canonical_path_within_roots_for_os(draft_srv.os, p, std::slice::from_ref(d)) {
                if !intersection.contains(p) {
                    intersection.push(p.clone());
                }
            } else if is_canonical_path_within_roots_for_os(
                draft_srv.os,
                d,
                std::slice::from_ref(p),
            ) && !intersection.contains(d)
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

pub(super) fn same_draft_identity(a: &SshConfig, b: &SshConfig) -> bool {
    a.host == b.host
        && a.port == b.port
        && a.username == b.username
        && a.auth_method == b.auth_method
        && a.password_ref == b.password_ref
        && a.passphrase_ref == b.passphrase_ref
        && a.private_key_path == b.private_key_path
        && match (a.jump_host.as_ref(), b.jump_host.as_ref()) {
            (Some(a), Some(b)) => {
                a.host == b.host
                    && a.port == b.port
                    && a.username == b.username
                    && a.auth_method == b.auth_method
                    && a.password_ref == b.password_ref
                    && a.passphrase_ref == b.passphrase_ref
                    && a.private_key_path == b.private_key_path
            }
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
    let cfg = state.config.read_unpoisoned().clone();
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
        return config_failure(
            trace,
            StatusCode::CONFLICT,
            "config_conflict",
            "服务器版本已变化，请刷新后重试",
        );
    }
    let effective_allowed = match compute_draft_preview_allowed_paths(previous, &draft.server) {
        Ok(v) => v,
        Err(resp) if resp.status() == StatusCode::FORBIDDEN => {
            return config_failure(
                trace,
                resp.status(),
                "allowed_paths_disjoint",
                "请先保存并授权新的目录范围，当前草稿与原允许目录无交集",
            )
        }
        Err(resp) => {
            return config_failure(
                trace,
                resp.status(),
                "invalid_allowed_paths",
                "请检查允许目录，应为绝对路径，预览最多支持 64 个根目录",
            )
        }
    };
    let (srv, values) = match draft.prepare(&cfg, &state.db, previous) {
        Ok(v) => v,
        Err(e) => {
            let outcome = trace.finish(&ssh, Some(&e));
            return (map_sftp_err(e).status(), Json(outcome)).into_response();
        }
    };
    if previous.is_some_and(|s| !same_draft_identity(&s.ssh, &srv.ssh)) {
        return config_failure(
            trace,
            StatusCode::FORBIDDEN,
            "identity_changed",
            "身份或跳板机已修改，请先严格校验保存并完成授权，再测试或浏览目录",
        );
    }
    let secrets = state.secrets.with_draft_secrets(values);
    let inspection = async {
        let conn = open_draft_sftp(&srv.ssh, &state.verifier, &secrets, &mut trace).await?;
        let reader = sftp_ops::DirectoryReader::draft(&conn.sftp, srv.os);
        let roots = reader.roots(&effective_allowed).await?;
        // A syntactically narrower draft root can itself be a symlink outside
        // the approved tree. Recheck the intersection on the same connection.
        if let Some(old) = previous.filter(|s| !s.capabilities.allowed_paths.is_empty()) {
            let approved = reader.roots(&old.capabilities.allowed_paths).await?;
            if roots.is_empty()
                || roots
                    .iter()
                    .any(|r| !is_canonical_path_within_roots_for_os(srv.os, r, &approved))
            {
                return Err(MavltBackupError::Security(
                    "真实目录超出已批准的访问范围".into(),
                ));
            }
        }
        if let Some(path) = browse.as_deref() {
            preview_directories(&conn.sftp, srv.os, &roots, path)
                .await
                .map(Some)
        } else {
            trace.remote_cwd = reader.canonical(".").await?;
            let path = srv
                .default_path
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| roots.first().map(String::as_str))
                .unwrap_or(".");
            let (canonical, _) = reader.verify(path, &roots, false).await?;
            // REALPATH and STAT alone do not prove that the server permits READDIR.
            read_draft_directories(&conn.sftp, srv.os, &canonical, true).await?;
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
    let current = state.config.read_unpoisoned();
    if current
        .servers
        .iter()
        .find(|s| s.id == srv.id)
        .map(server_config_hash)
        != version
    {
        return err_code_resp(
            StatusCode::CONFLICT,
            "config_conflict",
            "服务器配置已更新，本次结果已丢弃",
        );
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
        "admin",
        &sess.auth_method,
        if browse.is_some() {
            "server.browse_draft"
        } else {
            "server.test_draft"
        },
        &srv.id,
        audit,
        outcome.code.as_deref(),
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
    os: RemoteOs,
    roots: &[String],
    path: &str,
) -> crate::error::Result<serde_json::Value> {
    let requested = path.trim();
    let at_start = requested.is_empty() || requested == "@roots";
    let virtual_roots = at_start && roots.len() > 1;
    let (current_path, parent, directories, truncated) = if virtual_roots {
        let dirs = roots
            .iter()
            .map(|r| DraftPreviewDirItem {
                name: r.clone(),
                path: r.clone(),
            })
            .collect();
        ("@roots".to_string(), None, dirs, false)
    } else {
        let path = if at_start {
            roots.first().map_or(".", String::as_str)
        } else {
            requested
        };
        let reader = sftp_ops::DirectoryReader::draft(sftp, os);
        let (canonical, parent) = reader.verify(path, roots, false).await?;
        let (dirs, truncated) = read_draft_directories(sftp, os, &canonical, false).await?;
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
    os: RemoteOs,
    canonical: &str,
    check_only: bool,
) -> crate::error::Result<(Vec<DraftPreviewDirItem>, bool)> {
    use crate::error::MavltBackupError;
    use russh_sftp::{client::error::Error, protocol::StatusCode as SftpStatus};
    if os.is_windows() && canonical == "/" {
        let mut dirs = Vec::new();
        for letter in 'C'..='Z' {
            let dp = format!("/{letter}:/");
            if sftp
                .stat(&dp)
                .await
                .is_ok_and(|f| f.attrs.file_type().is_dir())
            {
                dirs.push(DraftPreviewDirItem {
                    name: format!("{letter}:\\"),
                    path: dp,
                });
                if check_only {
                    break;
                }
            }
        }
        return Ok((dirs, false));
    }
    let denied =
        |_| MavltBackupError::Security("目录不可读，请检查远端账号权限或选择其他目录".into());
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
            if validate_entry_name_for_os(os, &name)? != name {
                return Err(MavltBackupError::Security(
                    "目录名包含无法安全显示的字符".into(),
                ));
            }
            let path = join_remote_path_for_os(os, canonical, &name);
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
            let error = root_draft()
                .prepare(&cfg, &db, None)
                .unwrap_err()
                .to_string();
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
