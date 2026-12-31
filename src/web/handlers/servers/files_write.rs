//! Mutating SFTP file manager endpoints (atomic writes, uploads, rename, move, delete, chmod, archives, scripts).

use super::*;
use crate::error::MavltBackupError;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Semaphore, SemaphorePermit};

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

pub async fn files_write(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<FileWriteBody>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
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
    let exec_flag = if body.make_executable {
        "exec=1"
    } else {
        "exec=0"
    };
    let bak_flag = if body.create_backup { "bak=1" } else { "bak=0" };
    if cfg.security.requires_step_up_for_file_write() {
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
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path;
    let content = body.content;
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
            let res = async {
                let conn = lease.conn();
                let check_commit =
                    || verify_ops_commit(&state, &sess, &cfg, &srv, OpsAction::SftpWrite);
                check_commit()?;
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    &path,
                    &srv.capabilities.allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await?;
                if create_backup {
                    created_backup_path =
                        backup_remote_text_file_for_os(&conn.sftp, srv.os, &path, conn.io_timeout)
                            .await?;
                }
                write_text_file_guarded_for_os(
                    &conn.sftp,
                    srv.os,
                    &path,
                    &content,
                    make_executable,
                    conn.io_timeout,
                    check_commit,
                )
                .await
            }
            .await;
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
            let check = reconcile_uncertain_remote_write_for_os(
                &fresh_conn,
                srv.os,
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
                        size: expected_size as usize,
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
                    Json(serde_json::json!({
                        "path": out.path,
                        "size": out.size,
                        "mode_octal": out.mode_octal,
                        "backup_path": created_backup_path,
                    }))
                    .into_response()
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
    let cfg = state.config.read_unpoisoned().clone();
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
    let res = run_pooled_write!(
        &state,
        &sess,
        &cfg,
        &scope,
        &srv,
        OpsAction::SftpWrite,
        |conn| {
            async {
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    &parent_path,
                    &allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await?;
                create_directory_for_os(
                    &conn.sftp,
                    srv.os,
                    &parent_path,
                    &dir_name,
                    conn.io_timeout,
                )
                .await
            }
            .await
        }
    );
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
    let cfg = state.config.read_unpoisoned().clone();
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
    if let Err(e) = guard_destructive_path_for_os(srv.os, &body.old_path) {
        return map_sftp_err(e);
    }
    let scope = format!("ops:{}", srv.id);
    let old_path = body.old_path.clone();
    let new_path = body.new_path.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(
        &state,
        &sess,
        &cfg,
        &scope,
        &srv,
        OpsAction::SftpWrite,
        |conn| {
            async {
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    &old_path,
                    &allowed_paths,
                    true,
                    conn.io_timeout,
                )
                .await?;
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    &new_path,
                    &allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await?;
                rename_entry_for_os(&conn.sftp, srv.os, &old_path, &new_path, conn.io_timeout).await
            }
            .await
        }
    );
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
    let cfg = state.config.read_unpoisoned().clone();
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
    let res = run_pooled_write!(
        &state,
        &sess,
        &cfg,
        &scope,
        &srv,
        OpsAction::SftpWrite,
        |conn| {
            async {
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    &dest_dir,
                    &allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await?;
                for src in &sources {
                    verify_remote_path_within_allowed_roots_for_os(
                        &conn.sftp,
                        srv.os,
                        src,
                        &allowed_paths,
                        false,
                        conn.io_timeout,
                    )
                    .await?;
                }
                copy_entries_for_os(conn, srv.os, &sources, &dest_dir, &cancel).await
            }
            .await
        }
    );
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
    let cfg = state.config.read_unpoisoned().clone();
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
    for src in &body.sources {
        if let Err(e) = guard_destructive_path_for_os(srv.os, src) {
            return map_sftp_err(e);
        }
    }
    let scope = format!("ops:{}", srv.id);
    let sources = body.sources.clone();
    let dest_dir = body.dest_dir.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let cancel = state.shutdown.child_token();
    let res = run_pooled_write!(
        &state,
        &sess,
        &cfg,
        &scope,
        &srv,
        OpsAction::SftpWrite,
        |conn| {
            async {
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    &dest_dir,
                    &allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await?;
                for src in &sources {
                    verify_remote_path_within_allowed_roots_for_os(
                        &conn.sftp,
                        srv.os,
                        src,
                        &allowed_paths,
                        true,
                        conn.io_timeout,
                    )
                    .await?;
                }
                move_entries_for_os(conn, srv.os, &sources, &dest_dir, &cancel).await
            }
            .await
        }
    );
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
    let cfg = state.config.read_unpoisoned().clone();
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
    if let Err(e) = guard_destructive_path_for_os(srv.os, &body.path) {
        return map_sftp_err(e);
    }
    let step_target = format!("{}:{}", srv.id, body.path);
    let srv_hash = server_config_hash(&srv);
    let rec_flag = if body.recursive {
        "recursive=1"
    } else {
        "recursive=0"
    };
    if cfg.security.requires_step_up_for_delete() {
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
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let recursive = body.recursive;
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(
        &state,
        &sess,
        &cfg,
        &scope,
        &srv,
        OpsAction::SftpDelete,
        |conn| {
            async {
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    &path,
                    &allowed_paths,
                    true,
                    conn.io_timeout,
                )
                .await?;
                delete_entry_for_os(&conn.sftp, srv.os, &path, recursive, conn.io_timeout).await
            }
            .await
        }
    );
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
                format!(
                    "Deleted remote item(s) on '{}' ({} item(s))",
                    srv.name, out.deleted_count
                ),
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
    let cfg = state.config.read_unpoisoned().clone();
    if body.paths.is_empty() || body.paths.len() > 50 {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "batch delete requires 1..=50 paths",
        );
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
    for p in &body.paths {
        if let Err(e) = guard_destructive_path_for_os(srv.os, p) {
            return map_sftp_err(e);
        }
    }
    let step_target = format!("{}:batch({})", srv.id, body.paths.len());
    let srv_hash = server_config_hash(&srv);
    let rec_flag = if body.recursive {
        "recursive=1"
    } else {
        "recursive=0"
    };
    if cfg.security.requires_step_up_for_delete() {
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
    }

    let scope = format!("ops:{}", srv.id);
    let paths = body.paths.clone();
    let recursive = body.recursive;
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(
        &state,
        &sess,
        &cfg,
        &scope,
        &srv,
        OpsAction::SftpDelete,
        |conn| {
            let mut succeeded = Vec::new();
            let mut failed = Vec::new();
            for p in &paths {
                if let Err(e) = verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    p,
                    &allowed_paths,
                    true,
                    conn.io_timeout,
                )
                .await
                {
                    failed.push(BatchOpError {
                        path: p.clone(),
                        error: e.to_string(),
                    });
                    continue;
                }
                match delete_entry_for_os(&conn.sftp, srv.os, p, recursive, conn.io_timeout).await {
                    Ok(_) => succeeded.push(p.clone()),
                    Err(e) => failed.push(BatchOpError {
                        path: p.clone(),
                        error: e.to_string(),
                    }),
                }
            }
            Ok(BatchOpResult { succeeded, failed })
        }
    );
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.batch_delete",
                &srv.id,
                "success",
                Some(&format!(
                    "succeeded={} failed={}",
                    out.succeeded.len(),
                    out.failed.len()
                )),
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
    let cfg = state.config.read_unpoisoned().clone();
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
    if srv.os.is_windows() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "Windows NTFS 不支持 POSIX chmod 八进制权限修改",
        );
    }
    if let Err(e) = guard_destructive_path_for_os(srv.os, &body.path) {
        return map_sftp_err(e);
    }
    let step_target = format!("{}:{}", srv.id, body.path);
    let srv_hash = server_config_hash(&srv);
    if cfg.security.requires_step_up_for_file_write() {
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
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(
        &state,
        &sess,
        &cfg,
        &scope,
        &srv,
        OpsAction::SftpWrite,
        |conn| {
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
                chmod_entry(&conn.sftp, &path, mode, conn.io_timeout).await
            }
            .await
        }
    );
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
    let cfg = state.config.read_unpoisoned().clone();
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
    if srv.os.is_windows() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "Windows NTFS 不支持 POSIX chmod 八进制权限修改",
        );
    }
    for p in &body.paths {
        if let Err(e) = guard_destructive_path_for_os(srv.os, p) {
            return map_sftp_err(e);
        }
    }
    let step_target = format!("{}:batch({})", srv.id, body.paths.len());
    let srv_hash = server_config_hash(&srv);
    if cfg.security.requires_step_up_for_file_write() {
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
    }

    let scope = format!("ops:{}", srv.id);
    let paths = body.paths.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let res = run_pooled_write!(
        &state,
        &sess,
        &cfg,
        &scope,
        &srv,
        OpsAction::SftpWrite,
        |conn| {
            let mut succeeded = Vec::new();
            let mut failed = Vec::new();
            for p in &paths {
                if let Err(e) = verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    p,
                    &allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await
                {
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
        }
    );
    match res {
        Ok(out) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.batch_chmod",
                &srv.id,
                "success",
                Some(&format!(
                    "succeeded={} failed={}",
                    out.succeeded.len(),
                    out.failed.len()
                )),
            );
            Json(out).into_response()
        }
        Err(e) => map_sftp_err(e),
    }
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
    let cfg = state.config.read_unpoisoned().clone();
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
    let res = run_pooled_write!(
        &state,
        &sess,
        &cfg,
        &scope,
        &srv,
        OpsAction::SftpWrite,
        |conn| {
            async {
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    &parent_dir,
                    &allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await?;
                // Verify each entry's canonical real path stays within allowed_paths and is not sensitive
                for entry_name in &names {
                    let clean_entry = validate_entry_name_for_os(srv.os, entry_name)?;
                    let entry_full = join_remote_path_for_os(srv.os, &parent_dir, &clean_entry);
                    verify_remote_path_within_allowed_roots_for_os(
                        &conn.sftp,
                        srv.os,
                        &entry_full,
                        &allowed_paths,
                        false,
                        conn.io_timeout,
                    )
                    .await?;
                    let real = match tokio::time::timeout(
                        conn.io_timeout,
                        conn.sftp.canonicalize(&entry_full),
                    )
                    .await
                    {
                        Ok(Ok(r)) => r,
                        Ok(Err(e)) => {
                            return Err(MavltBackupError::Sftp(format!(
                                "无法解析待归档条目真实路径 '{entry_full}': {e}"
                            )));
                        }
                        Err(_) => {
                            return Err(MavltBackupError::Sftp(
                                "解析待归档条目真实路径超时".into(),
                            ));
                        }
                    };
                    let norm_real = normalize_remote_path_for_os(srv.os, &real)?;
                    guard_sensitive_read_path_for_os(srv.os, &norm_real)?;
                }
                archive_entries_for_os(conn, srv.os, &parent_dir, &names, &archive_name, &cancel)
                    .await
            }
            .await
        }
    );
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
    let cfg = state.config.read_unpoisoned().clone();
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
    if cfg.security.requires_step_up_for_file_write() {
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
    }

    let scope = format!("ops:{}", srv.id);
    let path = body.path.clone();
    let dest_dir = body.dest_dir.clone();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let cancel = state.shutdown.child_token();
    let res = run_pooled_write!(
        &state,
        &sess,
        &cfg,
        &scope,
        &srv,
        OpsAction::SftpWrite,
        |conn| {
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
                if let Some(ref d) = dest_dir {
                    verify_remote_path_within_allowed_roots_for_os(
                        &conn.sftp,
                        srv.os,
                        d,
                        &allowed_paths,
                        false,
                        conn.io_timeout,
                    )
                    .await?;
                }
                extract_archive_for_os(conn, srv.os, &path, dest_dir.as_deref(), &cancel).await
            }
            .await
        }
    );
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

fn deserialize_query_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolOrStr {
        Bool(bool),
        Int(u8),
        Str(String),
    }

    match BoolOrStr::deserialize(deserializer)? {
        BoolOrStr::Bool(b) => Ok(b),
        BoolOrStr::Int(n) => match n {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(serde::de::Error::custom(format!(
                "invalid boolean flag: {other}"
            ))),
        },
        BoolOrStr::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "" | "0" | "false" | "no" | "off" => Ok(false),
            other => Err(serde::de::Error::custom(format!(
                "invalid boolean flag: {other}"
            ))),
        },
    }
}

#[derive(Deserialize)]
pub struct FileUploadQuery {
    pub server_id: String,
    pub dir: String,
    pub filename: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_query_bool")]
    pub background: bool,
}

const IN_MEM_SPOOL_LIMIT: usize = 4 * 1024 * 1024;
const BG_UPLOAD_CONCURRENCY: usize = 3;
const MAX_QUEUED_BG_UPLOADS: usize = 24;
static BG_UPLOAD_SFTP: Semaphore = Semaphore::const_new(BG_UPLOAD_CONCURRENCY);
static BG_UPLOAD_QUEUED: Semaphore = Semaphore::const_new(MAX_QUEUED_BG_UPLOADS);
// The request semaphore is released on HTTP 202. Account for retained payloads
// separately so a slow SFTP server cannot accumulate unlimited in-memory files.
static BG_UPLOAD_MEMORY: Semaphore =
    Semaphore::const_new(BG_UPLOAD_CONCURRENCY * IN_MEM_SPOOL_LIMIT);

#[derive(Default)]
struct UploadSpool<'a> {
    bytes: Vec<u8>,
    writer: Option<tokio::fs::File>,
    path: Option<std::path::PathBuf>,
    reservation: Option<SemaphorePermit<'a>>,
}

impl<'a> UploadSpool<'a> {
    async fn spill(&mut self, cfg: &AppConfig) -> Result<(), Response> {
        let dir = cfg.resolved_data_dir().join(".upload-spool");
        crate::platform::create_private_dir_all(&dir).map_err(|e| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("无法创建本机上传临时缓冲目录：{e}"),
            )
        })?;
        // Guard against exhausting the partition holding mavltbackup.db with huge upload spools.
        let min_reserve_mb = cfg.general.min_free_disk_mb.max(256);
        if let Ok(avail) = fs2::available_space(&dir) {
            if avail < min_reserve_mb.saturating_mul(1024 * 1024) {
                return Err(err_resp(
                    StatusCode::INSUFFICIENT_STORAGE,
                    format!(
                        "本机磁盘剩余空间不足（需至少保留 {min_reserve_mb} MB），已中止大文件临时缓冲落盘"
                    ),
                ));
            }
        }
        let path = dir.join(format!("upload-{}.tmp", uuid::Uuid::new_v4().simple()));
        let file = crate::platform::create_private_file(&path).map_err(|e| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("无法创建本机上传临时文件：{e}"),
            )
        })?;
        self.path = Some(path);
        let mut writer = tokio::fs::File::from_std(file);
        writer
            .write_all(&self.bytes)
            .await
            .map_err(spool_write_error)?;
        self.bytes = Vec::new();
        self.writer = Some(writer);
        Ok(())
    }

    async fn append(&mut self, cfg: &AppConfig, chunk: &[u8]) -> Result<(), Response> {
        if self.writer.is_none()
            && self.bytes.len().saturating_add(chunk.len()) > IN_MEM_SPOOL_LIMIT
        {
            self.spill(cfg).await?;
        }
        if let Some(writer) = &mut self.writer {
            writer.write_all(chunk).await.map_err(spool_write_error)?;
        } else {
            // Vec normally doubles on growth. Cap that last growth instead of
            // retaining almost 8 MiB for a file just below the 4 MiB threshold.
            let capacity = self.bytes.capacity();
            if capacity > IN_MEM_SPOOL_LIMIT / 2 && self.bytes.len() + chunk.len() > capacity {
                self.bytes
                    .reserve_exact(IN_MEM_SPOOL_LIMIT - self.bytes.len());
            }
            self.bytes.extend_from_slice(chunk);
        }
        Ok(())
    }

    async fn finish(
        &mut self,
        cfg: &AppConfig,
        budget: Option<&'a Semaphore>,
    ) -> Result<(), Response> {
        if let Some(budget) = budget.filter(|_| !self.bytes.is_empty()) {
            // Charge allocation capacity, including any spare space from Vec growth.
            self.reservation = u32::try_from(self.bytes.capacity())
                .ok()
                .and_then(|n| budget.try_acquire_many(n).ok());
            if self.reservation.is_none() {
                self.spill(cfg).await?;
            }
        }
        if let Some(mut writer) = self.writer.take() {
            writer.flush().await.map_err(|e| {
                err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("刷新本机上传缓冲失败：{e}"),
                )
            })?;
        }
        Ok(())
    }

    async fn stream(
        &mut self,
    ) -> std::io::Result<impl futures::Stream<Item = std::io::Result<Bytes>> + Unpin + '_> {
        use futures::StreamExt;
        if let Some(path) = &self.path {
            let reader = tokio::fs::File::open(path).await?;
            let stream = futures::stream::try_unfold(
                (reader, vec![0u8; 64 * 1024]),
                |(mut file, mut buf)| async move {
                    match file.read(&mut buf).await {
                        Ok(0) => Ok(None),
                        Ok(n) => Ok(Some((Bytes::copy_from_slice(&buf[..n]), (file, buf)))),
                        Err(e) => Err(e),
                    }
                },
            );
            Ok(Box::pin(stream).left_stream())
        } else {
            let bytes = Bytes::from(std::mem::take(&mut self.bytes));
            Ok(futures::stream::iter([Ok(bytes)]).right_stream())
        }
    }
}

fn spool_write_error(e: std::io::Error) -> Response {
    err_resp(
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("写入本机上传缓冲失败（请检查本机磁盘空间）：{e}"),
    )
}

impl Drop for UploadSpool<'_> {
    fn drop(&mut self) {
        drop(self.writer.take());
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Checks whether a background SFTP upload may still commit (independent of browser tab
/// lifecycle so closing the browser does NOT interrupt authorized uploads, while emergency
/// pause, daemon shutdown, task cancellation, and server revocation still abort cleanly).
fn verify_background_upload_commit(
    state: &WebState,
    expected_srv: &ServerConfig,
    cancel: &tokio_util::sync::CancellationToken,
) -> crate::error::Result<()> {
    if cancel.is_cancelled() || state.shutdown.is_cancelled() {
        return Err(crate::error::MavltBackupError::Cancelled);
    }
    if state.db.is_destructive_ops_paused() {
        return Err(crate::error::MavltBackupError::Security(
            "应急安全模式已开启：写入操作已暂停".into(),
        ));
    }
    let live_cfg = state.config.read_unpoisoned();
    let Some(live_srv) = live_cfg.servers.iter().find(|s| s.id == expected_srv.id) else {
        return Err(crate::error::MavltBackupError::Security(
            "目标运维主机已被移除，已中止上传提交".into(),
        ));
    };
    if !live_srv.capabilities.allow_file_write
        || server_config_hash(live_srv) != server_config_hash(expected_srv)
    {
        return Err(crate::error::MavltBackupError::Security(
            "目标主机权限或配置已变更，已中止上传提交".into(),
        ));
    }
    Ok(())
}

/// Rejects an oversized upload with HTTP `413` after discarding a bounded tail of the request
/// stream so clients on Windows Winsock receive the JSON error cleanly instead of a TCP RST.
async fn upload_too_large_resp(
    mut stream: axum::body::BodyDataStream,
    cancel: &tokio_util::sync::CancellationToken,
    max_upload_mb: u64,
) -> Response {
    use axum::http::header;
    use futures::StreamExt;
    use std::time::Duration;

    const MAX_DRAIN_BYTES: usize = 4 * 1024 * 1024;
    let mut drained: usize = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while drained < MAX_DRAIN_BYTES {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline - now;
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            part = timeout(rem, stream.next()) => match part {
                Ok(Some(Ok(chunk))) => {
                    drained = drained.saturating_add(chunk.len());
                }
                _ => break,
            }
        }
    }
    let mut resp = err_resp(
        StatusCode::PAYLOAD_TOO_LARGE,
        format!(
            "上传文件超过单文件 {max_upload_mb} MB 上限（可在安全中心 → 服务与存储中调大或设为 0 不限）"
        ),
    );
    resp.headers_mut().insert(
        header::CONNECTION,
        axum::http::HeaderValue::from_static("close"),
    );
    resp
}

/// Small uploads (<= 4 MiB) may stay in RAM. Larger uploads and background queue overflow
/// use a private `0600` local spool file under `<data_dir>/.upload-spool/`.
/// Respects `cfg.security.step_up_on_file_upload` (default: false -> single-pass upload with zero
/// password prompt). When `background=true`, detaches the SFTP transfer into `upload_queue` so
/// closing the browser never interrupts large uploads and real SFTP speed/ETA can be observed.
pub async fn files_upload(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Query(q): Query<FileUploadQuery>,
    body: Body,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let max_upload_mb = cfg.general.max_upload_mb;
    let max_upload_bytes: Option<u64> = if max_upload_mb == 0 {
        None
    } else {
        Some(max_upload_mb.saturating_mul(1024 * 1024))
    };
    if let (Some(declared), Some(limit)) = (q.size, max_upload_bytes) {
        if declared > limit {
            return upload_too_large_resp(
                body.into_data_stream(),
                &sess.cancel_token,
                max_upload_mb,
            )
            .await;
        }
    }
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

    static RETRIES: Semaphore = Semaphore::const_new(4);
    let require_step_up = cfg.security.requires_step_up_for_file_upload();
    let retry = headers.contains_key(STEP_UP_HEADER);
    let capture_payload = !require_step_up || retry;
    let _permit = if capture_payload {
        match RETRIES.try_acquire() {
            Ok(p) => Some(p),
            Err(_) => return err_resp(StatusCode::TOO_MANY_REQUESTS, "已有上传进行中，请稍后再试"),
        }
    } else {
        None
    };

    let mut stream = body.into_data_stream();
    let mut hash = Sha256::new();
    let mut spool = UploadSpool::default();
    let mut total: u64 = 0;

    loop {
        let chunk = tokio::select! {
            biased;
            _ = sess.cancel_token.cancelled() => return err_resp(StatusCode::UNAUTHORIZED, "会话已失效"),
            part = timeout(Duration::from_secs(60), stream.next()) => match part {
                Ok(Some(Ok(chunk))) => chunk,
                Ok(None) => break,
                Ok(Some(Err(_))) => return err_resp(StatusCode::BAD_REQUEST, "上传数据不完整"),
                Err(_) => return err_resp(StatusCode::REQUEST_TIMEOUT, "等待上传数据超时"),
            }
        };
        total = total.saturating_add(chunk.len() as u64);
        if let Some(limit) = max_upload_bytes {
            if total > limit {
                return upload_too_large_resp(stream, &sess.cancel_token, max_upload_mb).await;
            }
        }
        if require_step_up {
            hash.update(&chunk);
        }
        if capture_payload {
            if let Err(resp) = spool.append(&cfg, &chunk).await {
                return resp;
            }
        }
    }
    if q.size.is_some_and(|n| n != total) {
        return err_resp(StatusCode::BAD_REQUEST, "实际上传长度与声明不一致");
    }
    if require_step_up {
        let size_binding = total.to_string();
        let content_binding = hex::encode(hash.finalize());
        let srv_hash = server_config_hash(&srv);
        let step_target = format!("{}:{}", srv.id, target_full);
        let change_digest = state.security.compute_protected_digest(
            &sess.session_id,
            "files.upload",
            &step_target,
            &[
                &srv_hash,
                &q.dir,
                &q.filename,
                &size_binding,
                &content_binding,
            ],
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
    }

    let check_commit = || verify_ops_commit(&state, &sess, &cfg, &srv, OpsAction::SftpWrite);
    if let Err(e) = check_commit() {
        return map_sftp_err(e);
    }

    if let Err(resp) = spool
        .finish(&cfg, q.background.then_some(&BG_UPLOAD_MEMORY))
        .await
    {
        return resp;
    }

    // Background mode: detach SFTP transfer into daemon-owned UploadTaskTracker so closing
    // the browser never interrupts large uploads and the UI shows real SFTP speed (KB/s) & ETA!
    if q.background {
        let Ok(queue_slot) = BG_UPLOAD_QUEUED.try_acquire() else {
            return err_resp(
                StatusCode::TOO_MANY_REQUESTS,
                format!("后台上传队列已满（最多排队 {MAX_QUEUED_BG_UPLOADS} 个任务），请等待当前上传完成后再试"),
            );
        };
        drop(_permit);
        let tracker = register_upload_task(
            &state,
            srv.id.clone(),
            srv.name.clone(),
            q.dir.clone(),
            q.filename.clone(),
            target_full,
            total,
        );
        let initial_snap = tracker.snapshot();
        // Freeze the two effective policies without retaining the entire job/server inventory.
        let target_policy = cfg.effective_ssh_host_key_policy(&srv.ssh);
        let jump_policy = srv
            .ssh
            .jump_host
            .as_ref()
            .map(|j| cfg.effective_jump_host_key_policy(j));
        let bg_state = state;
        let bg_srv = srv;
        let bg_dir = q.dir;
        let bg_filename = q.filename;
        let bg_auth = sess.auth_method;

        tokio::spawn(async move {
            let _queue_slot = queue_slot;
            let cancel = tracker.cancel.clone();
            let _bg_permit = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    tracker.mark_cancelled(&bg_state);
                    return;
                }
                p = BG_UPLOAD_SFTP.acquire() => match p {
                    Ok(p) => p,
                    Err(_) => {
                        tracker.mark_failed(&bg_state, "后台上传队列不可用");
                        return;
                    }
                }
            };
            if let Err(e) = verify_background_upload_commit(&bg_state, &bg_srv, &cancel) {
                if matches!(e, crate::error::MavltBackupError::Cancelled) {
                    tracker.mark_cancelled(&bg_state);
                } else {
                    tracker.mark_failed(&bg_state, e.to_string());
                }
                return;
            }
            let conn = match connect_sftp_with_idle_timeout(
                &bg_srv.ssh,
                target_policy,
                jump_policy,
                300,
                &bg_state.verifier,
                &bg_state.secrets,
            )
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    let msg = format!("连接目标服务器失败：{e}");
                    tracker.mark_failed(&bg_state, &msg);
                    let _ = bg_state.db.record_audit(
                        "admin",
                        &bg_auth,
                        "files.upload",
                        &bg_srv.id,
                        "error",
                        Some(&msg),
                    );
                    return;
                }
            };
            if let Err(e) = verify_remote_path_within_allowed_roots_for_os(
                &conn.sftp,
                bg_srv.os,
                &bg_dir,
                &bg_srv.capabilities.allowed_paths,
                false,
                conn.io_timeout,
            )
            .await
            {
                conn.close().await;
                tracker.mark_failed(&bg_state, e.to_string());
                return;
            }

            let stream = match spool.stream().await {
                Ok(stream) => stream,
                Err(e) => {
                    conn.close().await;
                    tracker.mark_failed(&bg_state, format!("读取本机上传缓冲失败：{e}"));
                    return;
                }
            };
            let res = upload_file_stream_guarded_with_progress_for_os(
                &conn.sftp,
                bg_srv.os,
                &bg_dir,
                &bg_filename,
                &bg_srv.capabilities.allowed_paths,
                stream,
                conn.io_timeout,
                max_upload_bytes,
                &cancel,
                |sent| tracker.record_progress(sent),
                || {
                    tracker.mark_committing(&bg_state);
                    verify_background_upload_commit(&bg_state, &bg_srv, &cancel)
                },
            )
            .await;
            drop(spool);
            conn.close().await;

            match res {
                Ok(AtomicWriteOutcome::Committed(out)) => {
                    tracker.mark_completed(&bg_state, out.path, out.size);
                    let _ = bg_state.db.record_audit(
                        "admin",
                        &bg_auth,
                        "files.upload",
                        &bg_srv.id,
                        "success",
                        Some(&format!("background bytes={}", out.size)),
                    );
                    bg_state.runner.emit_event(
                        "info",
                        None,
                        None,
                        "sftp_file_op",
                        format!(
                            "Background upload completed on '{}' ({} bytes)",
                            bg_srv.name, out.size
                        ),
                    );
                }
                Ok(AtomicWriteOutcome::CommitUncertain {
                    target_path,
                    tmp_path,
                    expected_size,
                    expected_sha256,
                    cause,
                    ..
                }) => {
                    if let Ok(fresh_conn) = connect_sftp(
                        &bg_srv.ssh,
                        target_policy,
                        jump_policy,
                        &bg_state.verifier,
                        &bg_state.secrets,
                    )
                    .await
                    {
                        let rec_cancel = bg_state.shutdown.child_token();
                        let check = reconcile_uncertain_remote_write_for_os(
                            &fresh_conn,
                            bg_srv.os,
                            &target_path,
                            &tmp_path,
                            expected_size,
                            &expected_sha256,
                            &rec_cancel,
                        )
                        .await;
                        fresh_conn.close().await;
                        if matches!(check, Ok(true)) {
                            tracker.mark_completed(&bg_state, target_path, expected_size);
                            let _ = bg_state.db.record_audit(
                                "admin",
                                &bg_auth,
                                "files.upload",
                                &bg_srv.id,
                                "success",
                                Some(&format!("background reconciled bytes={expected_size}")),
                            );
                            return;
                        }
                    }
                    tracker.mark_failed(&bg_state, format!("上传提交时连接中断：{cause}"));
                }
                Err(crate::error::MavltBackupError::Cancelled) => {
                    tracker.mark_cancelled(&bg_state);
                    let _ = bg_state.db.record_audit(
                        "admin",
                        &bg_auth,
                        "files.upload",
                        &bg_srv.id,
                        "cancelled",
                        Some("background upload cancelled"),
                    );
                }
                Err(e) => {
                    let msg = e.to_string();
                    tracker.mark_failed(&bg_state, &msg);
                    let _ = bg_state.db.record_audit(
                        "admin",
                        &bg_auth,
                        "files.upload",
                        &bg_srv.id,
                        "error",
                        Some(&msg),
                    );
                }
            }
        });

        return (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "ok": true,
                "async": true,
                "task": initial_snap,
            })),
        )
            .into_response();
    }

    let conn = match connect_dedicated(&state, &cfg, &srv.ssh, 300).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(e) = check_commit() {
        conn.close().await;
        return map_sftp_err(e);
    }
    if let Err(e) = verify_remote_path_within_allowed_roots_for_os(
        &conn.sftp,
        srv.os,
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

    let stream = match spool.stream().await {
        Ok(stream) => stream,
        Err(e) => {
            conn.close().await;
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("读取本机上传缓冲失败：{e}"),
            );
        }
    };
    let sync_cancel = sess.cancel_token.child_token();
    // End the shutdown listener on success, failure, or HTTP client disconnect.
    let _cancel_on_drop = sync_cancel.clone().drop_guard();
    let sc = sync_cancel.clone();
    let sh = state.shutdown.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = sh.cancelled() => sc.cancel(),
            _ = sc.cancelled() => {}
        }
    });
    let res = upload_file_stream_guarded_with_progress_for_os(
        &conn.sftp,
        srv.os,
        &q.dir,
        &q.filename,
        &srv.capabilities.allowed_paths,
        stream,
        conn.io_timeout,
        max_upload_bytes,
        &sync_cancel,
        |_| {},
        check_commit,
    )
    .await;
    drop(spool);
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
                        format!("上传提交时连接中断且无法重连核对远端状态（未盲目重放）：{cause}"),
                    );
                }
            };
            let cancel = state.shutdown.child_token();
            let check = reconcile_uncertain_remote_write_for_os(
                &fresh_conn,
                srv.os,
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

#[derive(Deserialize)]
pub struct FileRunScriptBody {
    pub server_id: String,
    pub path: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default = "default_script_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub allow_rm_wildcard: bool,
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
    let cfg = state.config.read_unpoisoned().clone();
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

    let enforce_rm_wild_policy =
        cfg.security.block_rm_wildcard_or_relative && cfg.security.step_up_enabled;
    let rm_wildcard_override = if body.allow_rm_wildcard && cfg.security.step_up_enabled {
        let rm_digest = state.security.compute_protected_digest(
            &sess.session_id,
            "ops.exec.rm_wildcard",
            &step_target,
            &digest_parts,
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "ops.exec.rm_wildcard",
            &step_target,
            Some(&rm_digest),
        ) {
            if enforce_rm_wild_policy {
                let _ = state.db.record_audit(
                    "admin",
                    &sess.auth_method,
                    "ops.exec.rm_wildcard",
                    &srv.id,
                    "denied",
                    Some(msg),
                );
                return rm_wildcard_step_up_resp(
                    &step_target,
                    &rm_digest,
                    format!(
                        "{}（{}）",
                        crate::security::exec_guard::RM_WILDCARD_BLOCK_MSG,
                        msg
                    ),
                );
            }
            if cfg.security.requires_step_up_for_remote_exec() {
                let change_digest = state.security.compute_protected_digest(
                    &sess.session_id,
                    "ops.exec",
                    &step_target,
                    &digest_parts,
                );
                if let Err(msg2) = state.security.consume_step_up_bound(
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
                        Some(msg2),
                    );
                    return step_up_required_with_digest_resp(
                        "ops.exec",
                        &step_target,
                        Some(&change_digest),
                        msg2,
                    );
                }
            }
        }
        true
    } else if !cfg.security.step_up_enabled {
        true
    } else {
        if cfg.security.requires_step_up_for_remote_exec() {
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
        }
        false
    };
    let conn =
        match connect_dedicated(&state, &cfg, &srv.ssh, timeout_secs.saturating_add(60)).await {
            Ok(c) => c,
            Err(resp) => return resp,
        };
    if let Err(e) = verify_ops_commit(&state, &sess, &cfg, &srv, OpsAction::RemoteExec) {
        conn.close().await;
        return map_sftp_err(e);
    }
    if let Err(e) = verify_remote_path_within_allowed_roots_for_os(
        &conn.sftp,
        srv.os,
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
    let res = run_remote_script_with_override_for_os(
        &conn,
        srv.os,
        &body.path,
        &body.args,
        timeout_secs,
        &cfg.security,
        rm_wildcard_override,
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
                if exec_res.exit_code == 0 {
                    "success"
                } else {
                    "error"
                },
                Some(&format!(
                    "exit={} ms={}",
                    exec_res.exit_code, exec_res.duration_ms
                )),
            );
            state.runner.emit_event(
                if exec_res.exit_code == 0 {
                    "info"
                } else {
                    "warn"
                },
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
            if enforce_rm_wild_policy
                && !rm_wildcard_override
                && crate::security::exec_guard::is_rm_wildcard_block_err(&e)
            {
                let rm_digest = state.security.compute_protected_digest(
                    &sess.session_id,
                    "ops.exec.rm_wildcard",
                    &step_target,
                    &digest_parts,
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
                    &step_target,
                    &rm_digest,
                    format!("{e}。输入管理密码可放行本次执行，或勾选下方选项永久关闭此限制。"),
                );
            }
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

#[derive(Deserialize)]
pub struct FileTerminalExecBody {
    pub server_id: String,
    #[serde(default)]
    pub cwd: String,
    pub command: String,
    #[serde(default = "default_term_exec_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub allow_rm_wildcard: bool,
}

fn default_term_exec_timeout() -> u64 {
    30
}

pub async fn files_exec(
    State(state): State<WebState>,
    Extension(sess): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    Json(body): Json<FileTerminalExecBody>,
) -> Response {
    let cfg = state.config.read_unpoisoned().clone();
    let requested_cwd = body.cwd.trim();
    let effective_cwd = if requested_cwd.is_empty() {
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
            .unwrap_or_else(|| ".".to_string())
    } else {
        requested_cwd.to_string()
    };

    let srv = match resolve_ops_server(
        &state,
        &cfg,
        Some(&sess),
        &body.server_id,
        OpsAction::RemoteExec,
        &[&effective_cwd],
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    if !cfg.security.allow_inline_scripts {
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "files.exec",
            &srv.id,
            "denied",
            Some("allow_inline_scripts=false"),
        );
        return err_resp(
            StatusCode::FORBIDDEN,
            "远端 Shell 自由命令已被安全策略禁用（security.allow_inline_scripts = false）；请使用内置 SFTP 文件命令（输入 help 查看）",
        );
    }

    let raw_cmd = body.command.trim();
    if raw_cmd.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "请输入要执行的命令");
    }
    if raw_cmd.len() > 2048 {
        return err_resp(StatusCode::BAD_REQUEST, "终端命令长度不能超过 2048 字节");
    }
    if raw_cmd.bytes().any(|b| b == 0) {
        return err_resp(StatusCode::FORBIDDEN, "命令不能包含 NUL 字节");
    }
    let timeout_secs = body.timeout_secs.clamp(5, 120);
    let timeout_str = timeout_secs.to_string();
    let srv_hash = server_config_hash(&srv);
    let step_target = format!("{}:terminal", srv.id);

    let enforce_rm_wild_policy =
        cfg.security.block_rm_wildcard_or_relative && cfg.security.step_up_enabled;
    let enforce_rm_wild = enforce_rm_wild_policy && !body.allow_rm_wildcard;
    if let Err(e) = crate::security::exec_guard::audit_dangerous_ops_command_for_os(
        srv.os,
        raw_cmd,
        enforce_rm_wild,
    ) {
        if enforce_rm_wild_policy
            && !body.allow_rm_wildcard
            && crate::security::exec_guard::is_rm_wildcard_block_err(&e)
        {
            let rm_digest = state.security.compute_protected_digest(
                &sess.session_id,
                "ops.exec.rm_wildcard",
                &step_target,
                &[&srv_hash, &effective_cwd, raw_cmd, &timeout_str],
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
                &step_target,
                &rm_digest,
                format!("{e}。输入管理密码可放行本次执行，或勾选下方选项永久关闭此限制。"),
            );
        }
        let _ = state.db.record_audit(
            "admin",
            &sess.auth_method,
            "ops.exec.blocked",
            &format!("{}:terminal", srv.id),
            "denied",
            Some(&e.to_string()),
        );
        return err_resp(StatusCode::FORBIDDEN, e.to_string());
    }

    let rm_wildcard_override = if body.allow_rm_wildcard && cfg.security.step_up_enabled {
        let rm_digest = state.security.compute_protected_digest(
            &sess.session_id,
            "ops.exec.rm_wildcard",
            &step_target,
            &[&srv_hash, &effective_cwd, raw_cmd, &timeout_str],
        );
        if let Err(msg) = state.security.consume_step_up_bound(
            &sess.session_id,
            &headers,
            "ops.exec.rm_wildcard",
            &step_target,
            Some(&rm_digest),
        ) {
            if enforce_rm_wild_policy {
                return rm_wildcard_step_up_resp(
                    &step_target,
                    &rm_digest,
                    format!(
                        "{}（{}）",
                        crate::security::exec_guard::RM_WILDCARD_BLOCK_MSG,
                        msg
                    ),
                );
            }
            if cfg.security.requires_step_up_for_remote_exec() {
                let change_digest = state.security.compute_protected_digest(
                    &sess.session_id,
                    "ops.exec",
                    &step_target,
                    &[&srv_hash, &effective_cwd, raw_cmd, &timeout_str],
                );
                if let Err(msg2) = state.security.consume_step_up_bound(
                    &sess.session_id,
                    &headers,
                    "ops.exec",
                    &step_target,
                    Some(&change_digest),
                ) {
                    let _ = state.db.record_audit(
                        "admin",
                        &sess.auth_method,
                        "files.exec",
                        &srv.id,
                        "denied",
                        Some(msg2),
                    );
                    return step_up_required_with_digest_resp(
                        "ops.exec",
                        &step_target,
                        Some(&change_digest),
                        msg2,
                    );
                }
            }
        }
        true
    } else if !cfg.security.step_up_enabled {
        true
    } else {
        if cfg.security.requires_step_up_for_remote_exec() {
            let change_digest = state.security.compute_protected_digest(
                &sess.session_id,
                "ops.exec",
                &step_target,
                &[&srv_hash, &effective_cwd, raw_cmd, &timeout_str],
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
                    "files.exec",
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
        }
        false
    };

    let scope = format!("ops:{}", srv.id);
    let cwd = effective_cwd.clone();
    let cmd_owned = raw_cmd.to_string();
    let allowed_paths = srv.capabilities.allowed_paths.clone();
    let sec = cfg.security.clone();
    let cancel = sess.cancel_token.child_token();

    let res = run_pooled_write!(
        &state,
        &sess,
        &cfg,
        &scope,
        &srv,
        OpsAction::RemoteExec,
        |conn| {
            async {
                verify_remote_path_within_allowed_roots_for_os(
                    &conn.sftp,
                    srv.os,
                    &cwd,
                    &allowed_paths,
                    false,
                    conn.io_timeout,
                )
                .await?;
                run_terminal_command_with_override_for_os(
                    conn,
                    srv.os,
                    &cwd,
                    &cmd_owned,
                    timeout_secs,
                    &sec,
                    rm_wildcard_override,
                    &cancel,
                )
                .await
            }
            .await
        }
    );

    match res {
        Ok(exec_res) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.exec",
                &srv.id,
                if exec_res.exit_code == 0 {
                    "success"
                } else {
                    "error"
                },
                Some(&format!(
                    "exit={} ms={}",
                    exec_res.exit_code, exec_res.duration_ms
                )),
            );
            state.runner.emit_event(
                if exec_res.exit_code == 0 {
                    "info"
                } else {
                    "warn"
                },
                None,
                None,
                "sftp_file_op",
                format!(
                    "Executed terminal command on '{}' (exit={}, {}ms)",
                    srv.name, exec_res.exit_code, exec_res.duration_ms
                ),
            );
            Json(exec_res).into_response()
        }
        Err(e) => {
            let _ = state.db.record_audit(
                "admin",
                &sess.auth_method,
                "files.exec",
                &srv.id,
                "error",
                Some(&e.to_string()),
            );
            map_sftp_err(e)
        }
    }
}
