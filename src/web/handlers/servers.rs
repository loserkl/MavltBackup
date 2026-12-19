use crate::config::{validate_server, AppConfig, ServerConfig, SshConfig};
use crate::ssh::client::{connect_sftp, connect_sftp_with_idle_timeout, test_connection, ConnectedSftp};
use crate::ssh::ops::{collect_server_metrics, run_server_diagnostic};
use crate::ssh::sftp_ops::{
    self, chmod_entry, create_directory, delete_entry, list_directory, normalize_remote_path,
    read_text_file, rename_entry, run_remote_script, upload_file_bytes, write_text_file,
};
use crate::web::security::err_resp;
use crate::web::WebState;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::collections::HashSet;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_stream::wrappers::ReceiverStream;

type EndpointKey = (String, String, u16);

fn endpoint_key(ssh: &SshConfig) -> EndpointKey {
    (
        ssh.username.trim().to_string(),
        ssh.host.trim().to_ascii_lowercase(),
        ssh.port,
    )
}

fn resolve_target_ssh(
    cfg: &AppConfig,
    target_id: &str,
) -> Result<(String, SshConfig, Option<String>), Response> {
    let tid = target_id.trim();
    if tid.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "server_id is required"));
    }
    if let Some(srv) = cfg.servers.iter().find(|s| s.id == tid) {
        return Ok((srv.name.clone(), srv.ssh.clone(), srv.default_path.clone()));
    }
    let job_id = tid.strip_prefix("job:").unwrap_or(tid);
    if let Some(job) = cfg.jobs.iter().find(|j| j.id == job_id) {
        return Ok((
            job.name.clone(),
            job.ssh.clone(),
            Some(job.source.remote_path.clone()),
        ));
    }
    Err(err_resp(
        StatusCode::NOT_FOUND,
        format!("server '{tid}' not found"),
    ))
}

async fn connect_target(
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

// ---------------------------------------------------------------------------
// Server Inventory & Operations Management
// ---------------------------------------------------------------------------

pub async fn list_servers(State(state): State<WebState>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let mut out = Vec::new();
    let mut covered: HashSet<EndpointKey> = HashSet::new();

    for srv in &cfg.servers {
        let ep = endpoint_key(&srv.ssh);
        covered.insert(ep.clone());
        let linked_jobs: Vec<_> = cfg
            .jobs
            .iter()
            .filter(|j| endpoint_key(&j.ssh) == ep)
            .map(|j| {
                serde_json::json!({
                    "id": j.id,
                    "name": j.name,
                    "remote_path": j.source.remote_path,
                    "enabled": j.enabled,
                })
            })
            .collect();
        out.push(serde_json::json!({
            "id": srv.id,
            "source": "managed",
            "name": srv.name,
            "group": srv.group,
            "tags": srv.tags,
            "notes": srv.notes,
            "default_path": srv.default_path,
            "ssh": srv.ssh,
            "linked_jobs": linked_jobs,
        }));
    }

    // Auto-surface unique SSH servers configured inside backup jobs so users get instant ops & file access
    for job in &cfg.jobs {
        let ep = endpoint_key(&job.ssh);
        if !covered.insert(ep.clone()) {
            continue;
        }
        let linked_jobs: Vec<_> = cfg
            .jobs
            .iter()
            .filter(|j| endpoint_key(&j.ssh) == ep)
            .map(|j| {
                serde_json::json!({
                    "id": j.id,
                    "name": j.name,
                    "remote_path": j.source.remote_path,
                    "enabled": j.enabled,
                })
            })
            .collect();
        out.push(serde_json::json!({
            "id": format!("job:{}", job.id),
            "source": "job",
            "job_id": job.id,
            "name": job.name,
            "group": "来自备份任务",
            "tags": [],
            "notes": job.description,
            "default_path": job.source.remote_path,
            "ssh": job.ssh,
            "linked_jobs": linked_jobs,
        }));
    }

    Json(out).into_response()
}

pub async fn upsert_server(
    State(state): State<WebState>,
    Json(server): Json<ServerConfig>,
) -> Response {
    if let Err(e) = validate_server(&server) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }

    let mut cfg = state.config.write().unwrap();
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
    drop(cfg);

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

pub async fn delete_server(State(state): State<WebState>, Path(id): Path<String>) -> Response {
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
    drop(cfg);

    state.runner.emit_event(
        "info",
        None,
        None,
        "config_updated",
        format!("Removed managed server '{id}'"),
    );
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn test_server(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let (_name, ssh, _def_path) = match resolve_target_ssh(&cfg, &id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let target_policy = cfg.effective_ssh_host_key_policy(&ssh);
    let jump_policy = ssh
        .jump_host
        .as_ref()
        .map(|j| cfg.effective_jump_host_key_policy(j));
    match test_connection(&ssh, target_policy, jump_policy, &state.verifier, &state.secrets).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

pub async fn server_metrics(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let (_name, ssh, _def_path) = match resolve_target_ssh(&cfg, &id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_target(&state, &cfg, &ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let cancel = state.shutdown.child_token();
    let res = collect_server_metrics(&conn, &cancel).await;
    conn.close().await;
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
    Path(id): Path<String>,
    Json(body): Json<DiagnoseBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let (name, ssh, def_path) = match resolve_target_ssh(&cfg, &id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_target(&state, &cfg, &ssh, 45).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let cancel = state.shutdown.child_token();
    let eff_path = body
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(def_path.as_deref());
    let res = run_server_diagnostic(
        &conn,
        body.action.trim(),
        eff_path,
        body.custom_cmd.as_deref(),
        &cfg.security,
        &cancel,
    )
    .await;
    conn.close().await;

    match res {
        Ok(diag) => {
            state.runner.emit_event(
                "info",
                None,
                None,
                "server_ops",
                format!(
                    "Server '{}' diagnostic '{}' exited {} ({}ms)",
                    name, diag.action, diag.exit_code, diag.duration_ms
                ),
            );
            Json(diag).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

// ---------------------------------------------------------------------------
// Visual Remote SFTP File Manager APIs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct FileListBody {
    pub server_id: String,
    #[serde(default)]
    pub path: String,
}

pub async fn files_list(State(state): State<WebState>, Json(body): Json<FileListBody>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let (_name, ssh, _def_path) = match resolve_target_ssh(&cfg, &body.server_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_target(&state, &cfg, &ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let res = list_directory(&conn.sftp, &body.path, conn.io_timeout).await;
    conn.close().await;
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

pub async fn files_read(State(state): State<WebState>, Json(body): Json<FilePathBody>) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let (_name, ssh, _def_path) = match resolve_target_ssh(&cfg, &body.server_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_target(&state, &cfg, &ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let res = read_text_file(&conn.sftp, &body.path, conn.io_timeout).await;
    conn.close().await;
    match res {
        Ok(file) => Json(file).into_response(),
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
    Json(body): Json<FileWriteBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let (name, ssh, _def_path) = match resolve_target_ssh(&cfg, &body.server_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_target(&state, &cfg, &ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let res = write_text_file(
        &conn.sftp,
        &body.path,
        &body.content,
        body.make_executable,
        conn.io_timeout,
    )
    .await;
    conn.close().await;
    match res {
        Ok(out) => {
            state.runner.emit_event(
                "info",
                None,
                None,
                "sftp_file_op",
                format!("Saved remote file '{}' on '{}' ({} bytes)", out.path, name, out.size),
            );
            Json(out).into_response()
        }
        Err(e) => map_sftp_err(e),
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
    Json(body): Json<FileMkdirBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let (_name, ssh, _def_path) = match resolve_target_ssh(&cfg, &body.server_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_target(&state, &cfg, &ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let res = create_directory(&conn.sftp, &body.parent_path, &body.name, conn.io_timeout).await;
    conn.close().await;
    match res {
        Ok(path) => Json(serde_json::json!({ "ok": true, "path": path })).into_response(),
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
    Json(body): Json<FileRenameBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let (_name, ssh, _def_path) = match resolve_target_ssh(&cfg, &body.server_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_target(&state, &cfg, &ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let res = rename_entry(&conn.sftp, &body.old_path, &body.new_path, conn.io_timeout).await;
    conn.close().await;
    match res {
        Ok(path) => Json(serde_json::json!({ "ok": true, "path": path })).into_response(),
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
    Json(body): Json<FileDeleteBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let (name, ssh, _def_path) = match resolve_target_ssh(&cfg, &body.server_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    // Guard early before opening an SSH connection
    if let Err(e) = sftp_ops::guard_destructive_path(&body.path) {
        return map_sftp_err(e);
    }
    let conn = match connect_target(&state, &cfg, &ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let res = delete_entry(&conn.sftp, &body.path, body.recursive, conn.io_timeout).await;
    conn.close().await;
    match res {
        Ok(out) => {
            state.runner.emit_event(
                "warn",
                None,
                None,
                "sftp_file_op",
                format!(
                    "Deleted remote path '{}' on '{}' ({} item(s))",
                    out.path, name, out.deleted_count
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
    /// Octal mode string, e.g. "0755" or "644"
    pub mode: String,
}

pub async fn files_chmod(
    State(state): State<WebState>,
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
    let (_name, ssh, _def_path) = match resolve_target_ssh(&cfg, &body.server_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_target(&state, &cfg, &ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let res = chmod_entry(&conn.sftp, &body.path, mode, conn.io_timeout).await;
    conn.close().await;
    match res {
        Ok(octal) => Json(serde_json::json!({ "ok": true, "mode_octal": octal })).into_response(),
        Err(e) => map_sftp_err(e),
    }
}

#[derive(Deserialize)]
pub struct FileUploadQuery {
    pub server_id: String,
    pub dir: String,
    pub filename: String,
}

pub async fn files_upload(
    State(state): State<WebState>,
    Query(q): Query<FileUploadQuery>,
    body: Bytes,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let (name, ssh, _def_path) = match resolve_target_ssh(&cfg, &q.server_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_target(&state, &cfg, &ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let res = upload_file_bytes(&conn.sftp, &q.dir, &q.filename, &body, conn.io_timeout).await;
    conn.close().await;
    match res {
        Ok(out) => {
            state.runner.emit_event(
                "info",
                None,
                None,
                "sftp_file_op",
                format!("Uploaded '{}' to '{}' ({} bytes)", out.path, name, out.size),
            );
            Json(out).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}

pub async fn files_download(
    State(state): State<WebState>,
    Json(body): Json<FilePathBody>,
) -> Response {
    let path = match normalize_remote_path(&body.path) {
        Ok(p) if p != "." && p != "/" => p,
        Ok(_) => return err_resp(StatusCode::BAD_REQUEST, "cannot download a directory"),
        Err(e) => return map_sftp_err(e),
    };
    let cfg = state.config.read().unwrap().clone();
    let (_name, ssh, _def_path) = match resolve_target_ssh(&cfg, &body.server_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let conn = match connect_target(&state, &cfg, &ssh, 0).await {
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

    // Stream file in 64 KiB chunks with bounded channel backpressure so large files never OOM.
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
    Json(body): Json<FileRunScriptBody>,
) -> Response {
    let cfg = state.config.read().unwrap().clone();
    let (name, ssh, _def_path) = match resolve_target_ssh(&cfg, &body.server_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let timeout_secs = body.timeout_secs.clamp(5, 600);
    let conn = match connect_target(&state, &cfg, &ssh, timeout_secs.saturating_add(60)).await {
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
            state.runner.emit_event(
                if exec_res.exit_code == 0 { "info" } else { "warn" },
                None,
                None,
                "sftp_script_exec",
                format!(
                    "Executed '{}' on '{}' (exit={}, {}ms)",
                    body.path, name, exec_res.exit_code, exec_res.duration_ms
                ),
            );
            Json(exec_res).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
}
