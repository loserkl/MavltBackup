//! Remote SSH connectivity testing, directory browsing, and dry-run file matching previews.

use super::*;

pub async fn test_ssh(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &job.ssh, "backup", Some(&job.ssh)) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let target_policy = cfg.effective_host_key_policy(&job);
    let jump_policy = job
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    match test_connection(
        &job.ssh,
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

pub async fn test_ssh_draft(State(state): State<WebState>, Json(ssh): Json<SshConfig>) -> Response {
    if ssh.host.trim().is_empty() || ssh.username.trim().is_empty() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "ssh.host and ssh.username are required",
        );
    }
    let cfg = state.config.read_unpoisoned().clone();
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &ssh, "backup", None) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let target_policy = ssh
        .host_key_policy
        .unwrap_or(cfg.security.default_host_key_policy);
    let jump_policy = ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let draft_verifier = state.verifier.read_only();
    match test_connection(
        &ssh,
        target_policy,
        jump_policy,
        &draft_verifier,
        &state.secrets,
    )
    .await
    {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct DraftPreviewBody {
    #[serde(default)]
    os: crate::config::RemoteOs,
    ssh: SshConfig,
    source: SourceConfig,
    #[serde(default)]
    pre_exec: Option<PreExecConfig>,
}

pub async fn preview_remote_draft(
    State(state): State<WebState>,
    Json(body): Json<DraftPreviewBody>,
) -> Response {
    if body.ssh.host.trim().is_empty()
        || body.ssh.username.trim().is_empty()
        || body.source.remote_path.trim().is_empty()
    {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "ssh.host, ssh.username and source.remote_path are required",
        );
    }
    let cfg = state.config.read_unpoisoned().clone();
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &body.ssh, "backup", None) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    if let Some(ref pre) = body.pre_exec {
        if pre.enabled && !cfg.security.allow_remote_exec {
            return err_resp(
                StatusCode::FORBIDDEN,
                "安全策略已拦截：远程脚本默认关闭（allow_remote_exec=false）",
            );
        }
    }
    let target_policy = body
        .ssh
        .host_key_policy
        .unwrap_or(cfg.security.default_host_key_policy);
    let jump_policy = body
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let draft_verifier = state.verifier.read_only();
    let conn = match connect_sftp(
        &body.ssh,
        target_policy,
        jump_policy,
        &draft_verifier,
        &state.secrets,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    let discovered =
        discover_remote_files_for_os(&conn.sftp, body.os, &body.source, conn.io_timeout).await;
    let tenant_scripts = if cfg.security.allow_remote_exec {
        if let Some(ref pre) = body.pre_exec {
            if pre.enabled && pre.mode == PreExecMode::PerSubdirScript {
                discover_subdir_scripts_for_os(
                    &conn.sftp,
                    body.os,
                    pre,
                    Some(&body.source.remote_path),
                    &body.source.exclude_subdirs,
                    conn.io_timeout,
                )
                .await
                .unwrap_or_default()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    conn.close().await;
    match discovered {
        Ok(files) => {
            let out: Vec<_> = files
                .into_iter()
                .map(|f| {
                    serde_json::json!({
                        "remote_path": f.remote_path,
                        "relative_path": f.relative_path,
                        "file_name": f.file_name,
                        "size": f.size,
                        "mtime": f.mtime,
                    })
                })
                .collect();
            Json(serde_json::json!({
                "count": out.len(),
                "files": out,
                "tenant_scripts": tenant_scripts,
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct DraftBrowseBody {
    #[serde(default)]
    os: crate::config::RemoteOs,
    ssh: SshConfig,
    #[serde(default)]
    path: String,
}

pub async fn browse_remote_draft(
    State(state): State<WebState>,
    Json(body): Json<DraftBrowseBody>,
) -> Response {
    if body.ssh.host.trim().is_empty() || body.ssh.username.trim().is_empty() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "ssh.host and ssh.username are required",
        );
    }
    let cfg = state.config.read_unpoisoned().clone();
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &body.ssh, "backup", None) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let target_policy = body
        .ssh
        .host_key_policy
        .unwrap_or(cfg.security.default_host_key_policy);
    let jump_policy = body
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let draft_verifier = state.verifier.read_only();
    let conn = match connect_sftp(
        &body.ssh,
        target_policy,
        jump_policy,
        &draft_verifier,
        &state.secrets,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    let browsed =
        browse_remote_dir_scoped_for_os(&conn.sftp, body.os, &body.path, &[], conn.io_timeout)
            .await;
    conn.close().await;
    match browsed {
        Ok((cwd, entries)) => Json(serde_json::json!({
            "path": cwd,
            "entries": entries,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Deserialize, Default)]
pub struct BrowseJobBody {
    #[serde(default)]
    path: String,
}

pub async fn browse_remote(
    State(state): State<WebState>,
    Path(id): Path<String>,
    body: Option<Json<BrowseJobBody>>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &job.ssh, "backup", Some(&job.ssh)) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let allowed_root = match backup_job_allowed_browse_root(&job) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let req_path = body
        .map(|Json(b)| b.path)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| allowed_root.clone());
    if let Err(e) = authorize_backup_browse_path(&job, &req_path) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let target_policy = cfg.effective_host_key_policy(&job);
    let jump_policy = job
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let conn = match connect_sftp(
        &job.ssh,
        target_policy,
        jump_policy,
        &state.verifier,
        &state.secrets,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    let browsed = browse_remote_dir_scoped_for_os(
        &conn.sftp,
        job.os,
        &req_path,
        &[allowed_root],
        conn.io_timeout,
    )
    .await;
    conn.close().await;
    match browsed {
        Ok((cwd, entries)) => Json(serde_json::json!({
            "job_id": id,
            "path": cwd,
            "entries": entries,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

pub async fn preview_remote(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let Some(job) = cfg.jobs.iter().find(|j| j.id == id).cloned() else {
        return err_resp(StatusCode::NOT_FOUND, format!("job '{id}' not found"));
    };
    if let Err(e) = authorize_ssh_identity(&cfg, &state.db, &job.ssh, "backup", Some(&job.ssh)) {
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }
    let target_policy = cfg.effective_host_key_policy(&job);
    let jump_policy = job
        .ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    let conn = match connect_sftp(
        &job.ssh,
        target_policy,
        jump_policy,
        &state.verifier,
        &state.secrets,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    let discovered =
        discover_remote_files_for_os(&conn.sftp, job.os, &job.source, conn.io_timeout).await;
    let tenant_scripts = if cfg.security.allow_remote_exec
        && job.pre_exec.enabled
        && job.pre_exec.mode == PreExecMode::PerSubdirScript
    {
        discover_subdir_scripts_for_os(
            &conn.sftp,
            job.os,
            &job.pre_exec,
            Some(&job.source.remote_path),
            &job.source.exclude_subdirs,
            conn.io_timeout,
        )
        .await
        .unwrap_or_default()
    } else {
        Vec::new()
    };
    let source_identity = build_source_identity(
        &job.ssh,
        conn.host_key
            .as_ref()
            .map(|h| h.fingerprint_sha256.as_str()),
    );
    conn.close().await;
    let files = match discovered {
        Ok(f) => f,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    };

    let mut out = Vec::with_capacity(files.len());
    for f in files {
        let (already_synced, sync_reason) =
            match evaluate_dedup(&state.db, &job, &f, &source_identity) {
                Ok(DedupDecision::Skip(_)) => (true, None),
                Ok(DedupDecision::Fetch(reason)) => (false, Some(reason.as_str())),
                Err(e) => {
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("dedup lookup failed: {e}"),
                    );
                }
            };
        out.push(serde_json::json!({
            "remote_path": f.remote_path,
            "relative_path": f.relative_path,
            "file_name": f.file_name,
            "size": f.size,
            "mtime": f.mtime,
            "already_synced": already_synced,
            "sync_reason": sync_reason,
        }));
    }
    Json(serde_json::json!({
        "job_id": id,
        "count": out.len(),
        "files": out,
        "tenant_scripts": tenant_scripts,
    }))
    .into_response()
}
