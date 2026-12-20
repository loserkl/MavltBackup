//! Backup job CRUD, remote SSH/SFTP preview/browse, local backup verification/decryption, and retention/trash.

use crate::common::sync::RwLockExt;
use crate::config::{
    detect_job_security_changes, job_config_hash, validate_job, JobConfig, PreExecConfig,
    PreExecMode, SourceConfig, SshConfig,
};
use crate::engine::retention::{
    evaluate_retention_plan_verified, restore_from_trash, run_retention_checked,
};
use crate::engine::transfer::{
    build_source_identity, compute_local_file_sha256, evaluate_dedup, DedupDecision,
};
use crate::security::authz::{
    authorize_backup_browse_path, authorize_backup_job_runtime, authorize_ssh_identity,
    backup_job_allowed_browse_root,
};
use crate::security::backup_crypto::{decrypt_backup_file, BackupRecoveryKey};
use crate::services::baseline::save_web_config;
use crate::services::checkup::run_recovery_drill;
use crate::ssh::client::{connect_sftp, test_connection};
use crate::ssh::matcher::{
    browse_remote_dir_scoped_for_os, discover_remote_files_for_os, discover_subdir_scripts_for_os,
};
use crate::web::handlers::notify_scheduler_reload;
use crate::web::security::{
    compute_change_digest, err_resp, step_up_required_resp, step_up_required_with_digest_resp,
    AuthenticatedSession,
};
use crate::web::WebState;
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use tokio_util::sync::CancellationToken;

mod backups;
mod crud;
mod remote;
mod retention;

pub use backups::*;
pub use crud::*;
pub use remote::*;
pub use retention::*;
