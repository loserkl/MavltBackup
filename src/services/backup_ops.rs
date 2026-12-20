//! Shared backup verification service used by both the embedded Web console and the CLI.
//!
//! Guarantees identical SHA-256 + zero-plaintext streaming AES-256-GCM verification semantics
//! across Web and CLI entrypoints without code duplication.

use crate::config::JobConfig;
use crate::engine::transfer::compute_local_file_sha256;
use crate::error::Result;
use crate::security::backup_crypto::{
    is_encrypted_backup_file, verify_encrypted_backup_streaming, BackupRecoveryKey,
};
use crate::security::secrets::SecretStore;
use crate::storage::db::{Database, TransferRecord};
use serde::Serialize;
use std::path::Path;

/// Verification outcome for a single recorded local backup file.
#[derive(Debug, Clone, Serialize)]
pub struct BackupVerifyItem {
    pub local_path: String,
    pub status: String,
    pub expected_sha256: Option<String>,
    pub actual_sha256: Option<String>,
    pub encrypted: bool,
    pub decrypt_verified: Option<bool>,
}

/// Aggregate summary returned by [`verify_job_backups_on_disk`].
#[derive(Debug, Clone, Serialize)]
pub struct BackupVerifySummary {
    pub job_id: String,
    pub total: usize,
    pub verified_ok: usize,
    pub failed_or_missing: usize,
    pub items: Vec<BackupVerifyItem>,
}

/// Verifies every active backup file for `job_id` on disk against its SQLite ledger SHA-256
/// digest and (when encrypted) performs streaming AES-256-GCM chunk authentication with zero
/// plaintext written to disk.
pub fn verify_job_backups_on_disk(
    db: &Database,
    secrets: &SecretStore,
    job_id: &str,
    job: Option<&JobConfig>,
) -> Result<BackupVerifySummary> {
    let backups = db.list_active_backups_for_job(job_id)?;
    let mut items = Vec::with_capacity(backups.len());
    let mut verified_ok = 0usize;
    let mut failed_or_missing = 0usize;

    for b in backups {
        let item = verify_single_backup(db, secrets, job, b);
        if item.status == "ok" {
            verified_ok += 1;
        } else {
            failed_or_missing += 1;
        }
        items.push(item);
    }

    Ok(BackupVerifySummary {
        job_id: job_id.to_string(),
        total: items.len(),
        verified_ok,
        failed_or_missing,
        items,
    })
}

fn verify_single_backup(
    db: &Database,
    secrets: &SecretStore,
    job: Option<&JobConfig>,
    b: TransferRecord,
) -> BackupVerifyItem {
    let path = Path::new(&b.local_path);
    let is_enc = b.encrypted || is_encrypted_backup_file(path).unwrap_or(false);
    if !path.exists() {
        let _ = db.update_transfer_verification(b.id, "missing");
        return BackupVerifyItem {
            local_path: b.local_path,
            status: "missing".into(),
            expected_sha256: b.sha256,
            actual_sha256: None,
            encrypted: is_enc,
            decrypt_verified: None,
        };
    }

    match compute_local_file_sha256(path) {
        Ok(actual) => {
            let sha_ok = match b.sha256.as_deref() {
                Some(expected) => expected.eq_ignore_ascii_case(&actual),
                None => false,
            };
            if !sha_ok {
                let st = if b.sha256.is_none() {
                    "no_hash"
                } else {
                    "corrupt"
                };
                let _ = db.update_transfer_verification(b.id, st);
                return BackupVerifyItem {
                    local_path: b.local_path,
                    status: st.into(),
                    expected_sha256: b.sha256,
                    actual_sha256: Some(actual),
                    encrypted: is_enc,
                    decrypt_verified: if is_enc { Some(false) } else { None },
                };
            }
            if is_enc {
                let kref = b
                    .encryption_key_ref
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| job.and_then(|j| j.destination.encryption_key_ref.as_deref()));
                let dec_ok = kref
                    .and_then(|r| secrets.resolve(r).ok())
                    .and_then(|raw| BackupRecoveryKey::parse(raw.expose()).ok())
                    .and_then(|rk| verify_encrypted_backup_streaming(path, &rk).ok())
                    .is_some();
                if dec_ok {
                    let _ = db.update_transfer_verification(b.id, "verified_encrypted");
                    BackupVerifyItem {
                        local_path: b.local_path,
                        status: "ok".into(),
                        expected_sha256: b.sha256,
                        actual_sha256: Some(actual),
                        encrypted: true,
                        decrypt_verified: Some(true),
                    }
                } else {
                    let _ = db.update_transfer_verification(b.id, "decrypt_verify_failed");
                    BackupVerifyItem {
                        local_path: b.local_path,
                        status: "decrypt_failed".into(),
                        expected_sha256: b.sha256,
                        actual_sha256: Some(actual),
                        encrypted: true,
                        decrypt_verified: Some(false),
                    }
                }
            } else {
                let _ = db.update_transfer_verification(b.id, "verified_sha256");
                BackupVerifyItem {
                    local_path: b.local_path,
                    status: "ok".into(),
                    expected_sha256: b.sha256,
                    actual_sha256: Some(actual),
                    encrypted: false,
                    decrypt_verified: None,
                }
            }
        }
        Err(_) => {
            let _ = db.update_transfer_verification(b.id, "error");
            BackupVerifyItem {
                local_path: b.local_path,
                status: "error".into(),
                expected_sha256: b.sha256,
                actual_sha256: None,
                encrypted: is_enc,
                decrypt_verified: None,
            }
        }
    }
}
