//! Read-only SFTP file manager endpoints (listing, reading, stat, tail, find, grep, downloads).

use super::*;
use crate::error::MavltBackupError;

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
    let cfg = state.config.read_unpoisoned().clone();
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
        list_directory_scoped_for_os(&conn.sftp, srv.os, &path, &allowed_paths, conn.io_timeout)
            .await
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
    let cfg = state.config.read_unpoisoned().clone();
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
    if let Err(e) = guard_sensitive_read_path_for_os(srv.os, &body.path) {
        return map_sftp_err(e);
    }
    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            let canon = match timeout(conn.io_timeout, conn.sftp.canonicalize(&path)).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    return Err(MavltBackupError::Sftp(format!(
                        "无法解析远端文件真实路径 '{path}': {e}"
                    )));
                }
                Err(_) => {
                    return Err(MavltBackupError::Sftp("解析远端文件真实路径超时".into()));
                }
            };
            guard_sensitive_read_path_for_os(srv.os, &canon)?;
            verify_remote_path_within_allowed_roots_for_os(
                &conn.sftp,
                srv.os,
                &path,
                &allowed_paths,
                false,
                conn.io_timeout,
            )
            .await?;
            read_text_file_for_os(&conn.sftp, srv.os, &canon, conn.io_timeout).await
        }
        .await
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
    let cfg = state.config.read_unpoisoned().clone();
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
            verify_remote_path_within_allowed_roots_for_os(
                &conn.sftp,
                srv.os,
                &path,
                &allowed_paths,
                false,
                conn.io_timeout,
            )
            .await?;
            stat_entry_detail_for_os(conn, srv.os, &path, compute_extra, &cancel).await
        }
        .await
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
    let cfg = state.config.read_unpoisoned().clone();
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
    if let Err(e) = guard_sensitive_read_path_for_os(srv.os, &body.path) {
        return map_sftp_err(e);
    }
    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let lines = body.lines;
    let cancel = state.shutdown.child_token();
    let res = run_pooled!(&state, &cfg, &scope, &srv.ssh, |conn| {
        async {
            let canon = match timeout(conn.io_timeout, conn.sftp.canonicalize(&path)).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    return Err(MavltBackupError::Sftp(format!(
                        "无法解析远端文件真实路径 '{path}': {e}"
                    )));
                }
                Err(_) => {
                    return Err(MavltBackupError::Sftp("解析远端文件真实路径超时".into()));
                }
            };
            guard_sensitive_read_path_for_os(srv.os, &canon)?;
            verify_remote_path_within_allowed_roots_for_os(
                &conn.sftp,
                srv.os,
                &path,
                &allowed_paths,
                false,
                conn.io_timeout,
            )
            .await?;
            tail_remote_file_for_os(conn, srv.os, &path, lines, &cancel).await
        }
        .await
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
    let cfg = state.config.read_unpoisoned().clone();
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
            verify_remote_path_within_allowed_roots_for_os(
                &conn.sftp,
                srv.os,
                &base_path,
                &allowed_paths,
                false,
                conn.io_timeout,
            )
            .await?;
            find_remote_files_for_os(conn, srv.os, &base_path, &query, max_depth, &cancel).await
        }
        .await
    });
    match res {
        Ok(items) => {
            Json(serde_json::json!({ "count": items.len(), "items": items })).into_response()
        }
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
    let cfg = state.config.read_unpoisoned().clone();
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
            verify_remote_path_within_allowed_roots_for_os(
                &conn.sftp,
                srv.os,
                &base_path,
                &allowed_paths,
                false,
                conn.io_timeout,
            )
            .await?;
            grep_remote_files_for_os(conn, srv.os, &base_path, &query, &cancel).await
        }
        .await
    });
    match res {
        Ok(matches) => {
            Json(serde_json::json!({ "count": matches.len(), "matches": matches })).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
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
    let cfg = state.config.read_unpoisoned().clone();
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
            verify_remote_path_within_allowed_roots_for_os(
                &conn.sftp,
                srv.os,
                &path,
                &allowed,
                false,
                conn.io_timeout,
            )
            .await?;
            list_config_backups_for_os(&conn.sftp, srv.os, &path, conn.io_timeout).await
        }
        .await
    });
    match res {
        Ok(items) => Json(serde_json::json!({ "items": items })).into_response(),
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
    let cfg = state.config.read_unpoisoned().clone();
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
    let (cmd, stdin_bytes, dl_name) =
        match build_streaming_tar_cmd_for_os(srv.os, &body.parent_dir, &body.names) {
            Ok(v) => v,
            Err(e) => return map_sftp_err(e),
        };
    let conn = match connect_dedicated(&state, &cfg, &srv.ssh, 180).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(e) = verify_remote_path_within_allowed_roots_for_os(
        &conn.sftp,
        srv.os,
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
    // Fail-closed per-entry confinement & symlink/sensitive-path verification matching `files_archive`.
    for entry_name in &body.names {
        let clean_entry = match validate_entry_name_for_os(srv.os, entry_name) {
            Ok(v) => v,
            Err(e) => {
                conn.close().await;
                return map_sftp_err(e);
            }
        };
        let entry_full = join_remote_path_for_os(srv.os, &body.parent_dir, &clean_entry);
        if let Err(e) = verify_remote_path_within_allowed_roots_for_os(
            &conn.sftp,
            srv.os,
            &entry_full,
            &srv.capabilities.allowed_paths,
            false,
            conn.io_timeout,
        )
        .await
        {
            conn.close().await;
            return map_sftp_err(e);
        }
        let real = match timeout(conn.io_timeout, conn.sftp.canonicalize(&entry_full)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                conn.close().await;
                return err_resp(
                    StatusCode::NOT_FOUND,
                    format!("无法解析待打包条目真实路径 '{entry_full}': {e}"),
                );
            }
            Err(_) => {
                conn.close().await;
                return err_resp(StatusCode::GATEWAY_TIMEOUT, "解析待打包条目真实路径超时");
            }
        };
        let norm_real = match normalize_remote_path_for_os(srv.os, &real) {
            Ok(n) => n,
            Err(e) => {
                conn.close().await;
                return map_sftp_err(e);
            }
        };
        if let Err(e) = guard_sensitive_read_path_for_os(srv.os, &norm_real) {
            conn.close().await;
            return map_sftp_err(e);
        }
    }

    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(4);
    let sess_cancel = sess.cancel_token.clone();
    let shutdown_cancel = state.shutdown.child_token();
    tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = sess_cancel.cancelled() => {}
            _ = shutdown_cancel.cancelled() => {}
            _ = conn.exec_remote_stdout_stream_with_stdin(&cmd, stdin_bytes.as_deref(), tx) => {}
        }
        conn.close().await;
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

pub async fn files_download(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    Json(body): Json<FilePathBody>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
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
    let path = match normalize_remote_path_for_os(srv.os, &body.path) {
        Ok(p) if p != "." && p != "/" => p,
        Ok(_) => return err_resp(StatusCode::BAD_REQUEST, "cannot download a directory"),
        Err(e) => return map_sftp_err(e),
    };
    if let Err(e) = guard_sensitive_read_path_for_os(srv.os, &path) {
        return map_sftp_err(e);
    }
    let conn = match connect_dedicated(&state, &cfg, &srv.ssh, 0).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(e) = verify_remote_path_within_allowed_roots_for_os(
        &conn.sftp,
        srv.os,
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
    // Resolve symlinks via SFTP REALPATH and re-check sensitive path guard on the real target (fail-closed)
    let canonical_target = match timeout(conn.io_timeout, conn.sftp.canonicalize(&path)).await {
        Ok(Ok(real)) => match normalize_remote_path_for_os(srv.os, &real) {
            Ok(norm) => norm,
            Err(e) => {
                conn.close().await;
                return map_sftp_err(e);
            }
        },
        Ok(Err(e)) => {
            conn.close().await;
            return err_resp(
                StatusCode::NOT_FOUND,
                format!("cannot resolve real path for '{path}': {e}"),
            );
        }
        Err(_) => {
            conn.close().await;
            return err_resp(
                StatusCode::GATEWAY_TIMEOUT,
                "timed out resolving real path for remote file",
            );
        }
    };
    if let Err(e) = guard_sensitive_read_path_for_os(srv.os, &canonical_target) {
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
        return err_resp(
            StatusCode::BAD_REQUEST,
            "cannot download a directory directly",
        );
    }
    let size = meta.len();
    let file_name = {
        let bn = remote_path_basename_for_os(srv.os, &path);
        if bn.is_empty() || bn == "/" {
            "download.bin".to_string()
        } else {
            bn
        }
    };

    let mut remote_file = match timeout(conn.io_timeout, conn.sftp.open(&canonical_target)).await {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => {
            conn.close().await;
            return err_resp(
                StatusCode::BAD_GATEWAY,
                format!("failed opening '{path}': {e}"),
            );
        }
        Err(_) => {
            conn.close().await;
            return err_resp(StatusCode::GATEWAY_TIMEOUT, "timed out opening remote file");
        }
    };

    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(4);
    let io_timeout = conn.io_timeout;
    let sess_cancel = sess.cancel_token.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            tokio::select! {
                biased;
                _ = sess_cancel.cancelled() => break,
                _ = tx.closed() => break,
                read_res = timeout(io_timeout, remote_file.read(&mut buf)) => {
                    match read_res {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            if tx
                                .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                                .await
                                .is_err()
                            {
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
    let _ = size;
    resp
}
