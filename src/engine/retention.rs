use crate::config::{JobConfig, SourceMode};
use crate::engine::transfer::{
    compute_local_file_sha256, local_sha256_sidecar_path, reconcile_meta_path,
    verify_or_init_destination_identity,
};
use crate::error::{MavltBackupError, Result};
use crate::security::backup_crypto::{
    is_encrypted_backup_file, verify_encrypted_backup_streaming, BackupRecoveryKey,
};
use crate::security::secrets::SecretStore;
use crate::storage::db::{Database, TransferRecord};
use chrono::{DateTime, Datelike, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use tracing::{debug, info, warn};

pub const TRASH_DIR_NAME: &str = ".mavltbackup-trash";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionDecision {
    pub transfer_id: i64,
    pub local_path: String,
    pub file_size: u64,
    pub created_at: String,
    pub action: RetentionAction,
    pub reason: String,
    #[serde(default)]
    pub protected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_group: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verified_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionAction {
    Keep,
    Delete,
    MissingAlready,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionReport {
    pub job_id: String,
    pub dry_run: bool,
    pub evaluated: usize,
    pub kept: usize,
    pub deleted: usize,
    pub missing_already: usize,
    pub freed_bytes: u64,
    #[serde(default)]
    pub quarantined: usize,
    #[serde(default)]
    pub quarantined_bytes: u64,
    pub stale_parts_cleaned: usize,
    pub empty_dirs_removed: usize,
    #[serde(default)]
    pub anomaly_frozen: bool,
    #[serde(default)]
    pub plan_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub decisions: Vec<RetentionDecision>,
}

/// Pure, read-only evaluation result shared by Web backup listing, dry-run preview, and execution.
#[derive(Debug, Clone)]
pub struct EvaluatedRetentionPlan {
    pub decisions: Vec<RetentionDecision>,
    pub by_transfer_id: HashMap<i64, RetentionDecision>,
    pub duplicate_ledger_ids: HashSet<i64>,
    pub missing_ledger_ids: HashSet<i64>,
    pub verified_updates: Vec<(i64, String)>,
    pub kept: usize,
    pub deleted: usize,
    pub missing_already: usize,
    pub freed_bytes: u64,
    pub anomaly_frozen: bool,
    pub plan_digest: String,
    pub warning: Option<String>,
}

#[derive(Debug, Clone)]
enum InspectedKind {
    ValidInRoot {
        canon_path: PathBuf,
        disk_size: u64,
        integrity_ok: bool,
        verify_status: String,
    },
    Missing,
    NotRegularFile,
    OutsideRoot,
    UnverifiablePath,
}

#[derive(Debug, Clone)]
struct InspectedRecord<'a> {
    rec: &'a TransferRecord,
    created_at: DateTime<Utc>,
    newness_ts: i64,
    kind: InspectedKind,
}

fn is_valid_date_segment(seg: &str) -> bool {
    seg.len() == 10
        && seg.as_bytes()[4] == b'-'
        && seg.as_bytes()[7] == b'-'
        && NaiveDate::parse_from_str(seg, "%Y-%m-%d").is_ok()
}

fn parent_posix_dir(rel: &str) -> String {
    let trimmed = rel.trim_matches('/');
    match trimmed.rfind('/') {
        Some(idx) => trimmed[..idx].to_string(),
        None => String::new(),
    }
}

/// Computes the remote relative parent directory grouping key matching `ssh::matcher::parent_subdir`
/// for multi-tenant `directory` jobs (`latest_per_subdir > 0`).
fn compute_tenant_group(
    rec: &TransferRecord,
    job: &JobConfig,
    canon_root: Option<&Path>,
    canon_file: Option<&Path>,
) -> String {
    let norm_root = crate::common::remote_path::normalize_remote_path_for_os(
        job.os,
        job.source.remote_path.trim(),
    )
    .unwrap_or_else(|_| job.source.remote_path.trim().to_string());
    let norm_remote =
        crate::common::remote_path::normalize_remote_path_for_os(job.os, rec.remote_path.trim())
            .unwrap_or_else(|_| rec.remote_path.trim().to_string());
    let src_root = norm_root.trim_end_matches('/');
    let cmp_root = if job.os.is_windows() {
        src_root.to_ascii_lowercase()
    } else {
        src_root.to_string()
    };
    let cmp_remote = if job.os.is_windows() {
        norm_remote.to_ascii_lowercase()
    } else {
        norm_remote.clone()
    };
    if cmp_root.is_empty() || cmp_root == "/" {
        if let Some(stripped) = norm_remote.strip_prefix('/') {
            let grp = parent_posix_dir(stripped);
            return if job.os.is_windows() {
                grp.to_ascii_lowercase()
            } else {
                grp
            };
        }
    } else if cmp_remote.starts_with(&cmp_root) && norm_remote.len() >= src_root.len() {
        let rest = &norm_remote[src_root.len()..];
        if let Some(after_slash) = rest.strip_prefix('/') {
            let grp = parent_posix_dir(after_slash);
            return if job.os.is_windows() {
                grp.to_ascii_lowercase()
            } else {
                grp
            };
        }
    }

    // Fallback when historical records came from a different source.remote_path:
    // derive relative parent directory from local path under current root (stripping YYYY-MM-DD if dated).
    if let (Some(root), Some(file)) = (canon_root, canon_file) {
        if let Ok(rel) = file.strip_prefix(root) {
            let comps: Vec<String> = rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                    _ => None,
                })
                .collect();
            let slice = if job.destination.organize_by_date
                && comps.len() >= 2
                && is_valid_date_segment(&comps[0])
            {
                &comps[1..]
            } else {
                &comps[..]
            };
            if slice.len() >= 2 {
                return slice[..slice.len() - 1].join("/");
            }
            return String::new();
        }
    }

    parent_posix_dir(norm_remote.trim_start_matches('/'))
}

/// Verifies on-disk integrity for a regular in-root backup file without writing any plaintext:
/// - Rejects pending reconcile markers
/// - Requires recorded 64-hex SHA-256 to match actual file bytes
/// - For encrypted `.mvbenc` backups, streams and authenticates every AES-256-GCM chunk in RAM
fn verify_backup_copy_integrity(
    rec: &TransferRecord,
    canon_path: &Path,
    job: &JobConfig,
    secrets: Option<&SecretStore>,
) -> (bool, String) {
    if reconcile_meta_path(canon_path).exists() {
        return (false, "pending_reconcile".into());
    }
    let Some(expected_sha) = rec
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
    else {
        return (false, "unknown_hash".into());
    };
    let file_is_encrypted = rec.encrypted || is_encrypted_backup_file(canon_path).unwrap_or(false);
    if file_is_encrypted {
        let Some(store) = secrets else {
            return (false, "missing_key_store".into());
        };
        let key_ref = rec
            .encryption_key_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                job.destination
                    .encryption_key_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let Some(kr) = key_ref else {
            return (false, "missing_key_ref".into());
        };
        let Ok(raw_key) = store.resolve(kr) else {
            return (false, "key_unavailable".into());
        };
        let Ok(rk) = BackupRecoveryKey::parse(raw_key.expose()) else {
            return (false, "invalid_key".into());
        };
        // Single-pass streaming verify computes both ciphertext SHA-256 and decrypted plaintext SHA-256,
        // avoiding a redundant full-file hash read over large encrypted backups.
        return match verify_encrypted_backup_streaming(canon_path, &rk) {
            Ok(info) => {
                if !info.ciphertext_sha256.eq_ignore_ascii_case(expected_sha) {
                    (false, "corrupt_ciphertext".into())
                } else if let Some(ref exp_pt) = rec.plaintext_sha256 {
                    if !exp_pt.is_empty() && !info.plaintext_sha256.eq_ignore_ascii_case(exp_pt) {
                        (false, "corrupt_plaintext_hash".into())
                    } else {
                        (true, "verified_encrypted".into())
                    }
                } else {
                    (true, "verified_encrypted".into())
                }
            }
            Err(_) => (false, "decrypt_verify_failed".into()),
        };
    }

    let actual_sha = match compute_local_file_sha256(canon_path) {
        Ok(h) => h,
        Err(_) => return (false, "unreadable".into()),
    };
    if !actual_sha.eq_ignore_ascii_case(expected_sha) {
        return (false, "corrupt_sha256".into());
    }

    (true, "verified_sha256".into())
}

/// Stage 1: Inspect on-disk state (and optionally content/decrypt integrity) without mutating files or DB.
fn inspect_active_records<'a>(
    records: &'a [TransferRecord],
    job: &JobConfig,
    local_root: &Path,
    secrets: Option<&SecretStore>,
    verify_content: bool,
    now: DateTime<Utc>,
) -> (Option<PathBuf>, Vec<InspectedRecord<'a>>) {
    let canon_root = if local_root.exists() {
        fs::canonicalize(local_root).ok()
    } else {
        None
    };

    let mut inspected = Vec::with_capacity(records.len());
    for rec in records {
        let created_at = DateTime::parse_from_rfc3339(&rec.created_at)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or(now);
        // Use valid remote_mtime to rank backup recency; fallback to created_at when missing/invalid.
        let newness_ts = if rec.remote_mtime > 0 {
            rec.remote_mtime
        } else {
            created_at.timestamp()
        };

        let p = Path::new(&rec.local_path);
        let kind = match fs::symlink_metadata(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => InspectedKind::Missing,
            Err(_) => InspectedKind::UnverifiablePath,
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    InspectedKind::NotRegularFile
                } else {
                    match (&canon_root, fs::canonicalize(p)) {
                        (Some(root_c), Ok(file_c)) => {
                            if file_c.starts_with(root_c) {
                                let (integrity_ok, verify_status) = if verify_content {
                                    verify_backup_copy_integrity(rec, &file_c, job, secrets)
                                } else {
                                    (
                                        true,
                                        rec.last_verify_status
                                            .clone()
                                            .unwrap_or_else(|| "unverified".into()),
                                    )
                                };
                                InspectedKind::ValidInRoot {
                                    canon_path: file_c,
                                    disk_size: meta.len(),
                                    integrity_ok,
                                    verify_status,
                                }
                            } else {
                                InspectedKind::OutsideRoot
                            }
                        }
                        _ => InspectedKind::UnverifiablePath,
                    }
                }
            }
        };

        inspected.push(InspectedRecord {
            rec,
            created_at,
            newness_ts,
            kind,
        });
    }

    (canon_root, inspected)
}

/// Computes canonical SHA-256 plan digest over sorted decisions so manual retention confirmation
/// binds strictly to the exact previewed batch and rejects if files/state changed before execution.
fn compute_retention_plan_digest(job_id: &str, decisions: &[RetentionDecision]) -> String {
    let mut rows: Vec<(i64, &str, &str, u64)> = decisions
        .iter()
        .map(|d| {
            let act = match d.action {
                RetentionAction::Keep => "keep",
                RetentionAction::Delete => "delete",
                RetentionAction::MissingAlready => "missing",
            };
            (d.transfer_id, d.local_path.as_str(), act, d.file_size)
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    let mut h = Sha256::new();
    h.update(b"mavltbackup-ret-plan-v1:");
    h.update(job_id.as_bytes());
    for (id, path, act, sz) in rows {
        h.update(id.to_be_bytes());
        h.update(act.as_bytes());
        h.update(sz.to_be_bytes());
        h.update(path.as_bytes());
    }
    hex::encode(h.finalize())
}

/// Stage 2: Pure, side-effect-free retention calculation receiving a fixed `now`.
pub fn evaluate_retention_plan(
    records: &[TransferRecord],
    job: &JobConfig,
    now: DateTime<Utc>,
) -> EvaluatedRetentionPlan {
    evaluate_retention_plan_verified(records, job, None, now, false, false)
}

/// Full A3 verified retention evaluation:
/// - Only intact, checksum-verified (and streaming-decrypt-verified for encrypted copies) backups
///   count toward `min_keep_count` (per tenant subdir or per job).
/// - If verified intact copies < `min_keep_count` in a scope, ALL deletions in that scope are frozen!
/// - Manually pinned copies (`rec.pinned`) are always protected.
/// - Mass-delete anomaly guard freezes automatic sweeps that would delete >=5 files AND >50% of copies.
pub fn evaluate_retention_plan_verified(
    records: &[TransferRecord],
    job: &JobConfig,
    secrets: Option<&SecretStore>,
    now: DateTime<Utc>,
    verify_content: bool,
    allow_anomaly_override: bool,
) -> EvaluatedRetentionPlan {
    let mut plan = evaluate_retention_plan_with_mode(
        records,
        job,
        secrets,
        now,
        verify_content,
        allow_anomaly_override,
        true,
    );
    // Preserve both views for the public API. Execution only needs the ordered
    // decisions and the Web inventory only needs the lookup table.
    plan.by_transfer_id = plan
        .decisions
        .iter()
        .map(|d| (d.transfer_id, d.clone()))
        .collect();
    plan
}

pub(crate) struct ListingRetention {
    pub by_transfer_id: HashMap<i64, RetentionDecision>,
    pub anomaly_frozen: bool,
    pub plan_digest: String,
    pub warning: Option<String>,
}

pub(crate) fn retention_for_listing(
    records: &[TransferRecord],
    job: &JobConfig,
    now: DateTime<Utc>,
) -> ListingRetention {
    // Listings use the cached verification status. Only an explicit verification
    // or a cleanup needs to read file contents or use the secret store.
    let plan = evaluate_retention_plan_with_mode(records, job, None, now, false, false, true);
    ListingRetention {
        by_transfer_id: plan
            .decisions
            .into_iter()
            .map(|d| (d.transfer_id, d))
            .collect(),
        anomaly_frozen: plan.anomaly_frozen,
        plan_digest: plan.plan_digest,
        warning: plan.warning,
    }
}

fn evaluate_retention_plan_with_mode(
    records: &[TransferRecord],
    job: &JobConfig,
    secrets: Option<&SecretStore>,
    now: DateTime<Utc>,
    verify_content: bool,
    allow_anomaly_override: bool,
    freeze_anomaly_deletes: bool,
) -> EvaluatedRetentionPlan {
    let local_root = crate::config::expand_tilde(&job.destination.local_dir);
    let (canon_root, inspected) =
        inspect_active_records(records, job, &local_root, secrets, verify_content, now);

    // Deduplicate active ledger rows pointing at the exact same canonical file on disk:
    // the latest ingested row (`(created_at, id)`) owns the disk copy; older duplicates
    // cannot consume min_keep_count slots and must never delete the live file.
    let mut best_owner_by_path: HashMap<PathBuf, (DateTime<Utc>, i64)> = HashMap::new();
    for item in &inspected {
        if let InspectedKind::ValidInRoot { ref canon_path, .. } = item.kind {
            let key = (item.created_at, item.rec.id);
            match best_owner_by_path.get(canon_path) {
                Some(&existing) if existing >= key => {}
                _ => {
                    best_owner_by_path.insert(canon_path.clone(), key);
                }
            }
        }
    }

    struct Eligible<'a> {
        rec: &'a TransferRecord,
        created_at: DateTime<Utc>,
        newness_ts: i64,
        disk_size: u64,
        tenant_group: Option<String>,
        integrity_ok: bool,
        verify_status: String,
    }

    let per_subdir_mode =
        job.source.mode == SourceMode::Directory && job.source.latest_per_subdir > 0;

    let mut eligible: Vec<Eligible> = Vec::new();
    let mut non_eligible_decisions: Vec<RetentionDecision> = Vec::new();
    let mut duplicate_ledger_ids: HashSet<i64> = HashSet::new();
    let mut missing_ledger_ids: HashSet<i64> = HashSet::new();
    let mut verified_updates: Vec<(i64, String)> = Vec::new();

    for item in inspected {
        match item.kind {
            InspectedKind::ValidInRoot {
                canon_path,
                disk_size,
                integrity_ok,
                verify_status,
            } => {
                let owner = best_owner_by_path.get(&canon_path).copied();
                if owner != Some((item.created_at, item.rec.id)) {
                    duplicate_ledger_ids.insert(item.rec.id);
                    non_eligible_decisions.push(RetentionDecision {
                        transfer_id: item.rec.id,
                        local_path: item.rec.local_path.clone(),
                        file_size: disk_size,
                        created_at: item.rec.created_at.clone(),
                        action: RetentionAction::Keep,
                        reason: "superseded duplicate ledger row pointing to active file".into(),
                        protected: false,
                        tenant_group: None,
                        pinned: item.rec.pinned,
                        verified_status: Some(verify_status),
                        last_verified_at: item.rec.last_verified_at.clone(),
                    });
                    continue;
                }
                if verify_content {
                    verified_updates.push((item.rec.id, verify_status.clone()));
                }
                let tenant_group = if per_subdir_mode {
                    Some(compute_tenant_group(
                        item.rec,
                        job,
                        canon_root.as_deref(),
                        Some(&canon_path),
                    ))
                } else {
                    None
                };
                eligible.push(Eligible {
                    rec: item.rec,
                    created_at: item.created_at,
                    newness_ts: item.newness_ts,
                    disk_size,
                    tenant_group,
                    integrity_ok,
                    verify_status,
                });
            }
            InspectedKind::Missing => {
                missing_ledger_ids.insert(item.rec.id);
                non_eligible_decisions.push(RetentionDecision {
                    transfer_id: item.rec.id,
                    local_path: item.rec.local_path.clone(),
                    file_size: if item.rec.local_size > 0 {
                        item.rec.local_size as u64
                    } else {
                        item.rec.remote_size.max(0) as u64
                    },
                    created_at: item.rec.created_at.clone(),
                    action: RetentionAction::MissingAlready,
                    reason: "file already missing on disk".into(),
                    protected: false,
                    tenant_group: None,
                    pinned: item.rec.pinned,
                    verified_status: Some("missing".into()),
                    last_verified_at: item.rec.last_verified_at.clone(),
                });
            }
            InspectedKind::OutsideRoot => {
                let file_size = fs::metadata(&item.rec.local_path)
                    .map(|m| m.len())
                    .unwrap_or_else(|_| item.rec.remote_size.max(0) as u64);
                non_eligible_decisions.push(RetentionDecision {
                    transfer_id: item.rec.id,
                    local_path: item.rec.local_path.clone(),
                    file_size,
                    created_at: item.rec.created_at.clone(),
                    action: RetentionAction::Keep,
                    reason: "preserved: outside current job local_dir".into(),
                    protected: false,
                    tenant_group: None,
                    pinned: item.rec.pinned,
                    verified_status: item.rec.last_verify_status.clone(),
                    last_verified_at: item.rec.last_verified_at.clone(),
                });
            }
            InspectedKind::UnverifiablePath => {
                non_eligible_decisions.push(RetentionDecision {
                    transfer_id: item.rec.id,
                    local_path: item.rec.local_path.clone(),
                    file_size: item.rec.remote_size.max(0) as u64,
                    created_at: item.rec.created_at.clone(),
                    action: RetentionAction::Keep,
                    reason: "preserved: unable to verify path containment under local_dir".into(),
                    protected: false,
                    tenant_group: None,
                    pinned: item.rec.pinned,
                    verified_status: Some("unverifiable".into()),
                    last_verified_at: item.rec.last_verified_at.clone(),
                });
            }
            InspectedKind::NotRegularFile => {
                non_eligible_decisions.push(RetentionDecision {
                    transfer_id: item.rec.id,
                    local_path: item.rec.local_path.clone(),
                    file_size: item.rec.remote_size.max(0) as u64,
                    created_at: item.rec.created_at.clone(),
                    action: RetentionAction::Keep,
                    reason: "preserved: path is not a regular file".into(),
                    protected: false,
                    tenant_group: None,
                    pinned: item.rec.pinned,
                    verified_status: Some("not_regular_file".into()),
                    last_verified_at: item.rec.last_verified_at.clone(),
                });
            }
        }
    }

    drop(best_owner_by_path);

    // Rank eligible valid in-root backups by newest backup version first:
    // effective remote_mtime DESC -> local created_at DESC -> transfer id DESC.
    eligible.sort_by(|a, b| {
        b.newness_ts
            .cmp(&a.newness_ts)
            .then_with(|| b.created_at.cmp(&a.created_at))
            .then_with(|| b.rec.id.cmp(&a.rec.id))
    });

    let mut decisions: Vec<RetentionDecision> = Vec::with_capacity(records.len());
    let mut warnings: Vec<String> = Vec::new();
    let mut anomaly_frozen = false;

    if !job.retention.enabled {
        for e in eligible {
            decisions.push(RetentionDecision {
                transfer_id: e.rec.id,
                local_path: e.rec.local_path.clone(),
                file_size: e.disk_size,
                created_at: e.rec.created_at.clone(),
                action: RetentionAction::Keep,
                reason: if e.rec.pinned {
                    "已手动锁定保护（且自动清理已关闭）".into()
                } else {
                    "retention disabled".into()
                },
                protected: e.rec.pinned,
                tenant_group: e.tenant_group,
                pinned: e.rec.pinned,
                verified_status: Some(e.verify_status),
                last_verified_at: e.rec.last_verified_at.clone(),
            });
        }
    } else {
        let ret = &job.retention;
        let cutoff = if ret.keep_days > 0 {
            Some(now - Duration::days(ret.keep_days as i64))
        } else {
            None
        };

        let mut keep_flags = vec![false; eligible.len()];
        let mut reasons = vec![String::new(); eligible.len()];
        let mut protected_flags = vec![false; eligible.len()];
        let mut frozen_groups: HashSet<String> = HashSet::new();

        // Pass 1a: Manual pin lock protects copies unconditionally.
        for (idx, e) in eligible.iter().enumerate() {
            if e.rec.pinned {
                keep_flags[idx] = true;
                protected_flags[idx] = true;
                reasons[idx] = "已手动锁定保护（防误删）".into();
            }
        }

        // Pass 1b: Assign min_keep_count floor ONLY to verified-intact copies!
        // Corrupted / missing-key / pending-reconcile copies NEVER count toward min_keep_count.
        if ret.min_keep_count > 0 {
            if per_subdir_mode {
                let mut group_intact_counts: BTreeMap<String, usize> = BTreeMap::new();
                let mut all_groups: BTreeMap<String, usize> = BTreeMap::new();
                for e in &eligible {
                    let gkey = e.tenant_group.clone().unwrap_or_default();
                    *all_groups.entry(gkey).or_insert(0) += 1;
                }
                for (idx, e) in eligible.iter().enumerate() {
                    if !e.integrity_ok {
                        continue;
                    }
                    let gkey = e.tenant_group.clone().unwrap_or_default();
                    let cnt = group_intact_counts.entry(gkey.clone()).or_insert(0);
                    if *cnt < ret.min_keep_count {
                        *cnt += 1;
                        keep_flags[idx] = true;
                        protected_flags[idx] = true;
                        let glabel = if gkey.is_empty() { "/" } else { gkey.as_str() };
                        if !e.rec.pinned {
                            reasons[idx] = format!(
                                "protected by verified min_keep_count ({}) [group: {}]",
                                ret.min_keep_count, glabel
                            );
                        }
                    }
                }
                for (gkey, total_in_group) in all_groups {
                    let intact = group_intact_counts.get(&gkey).copied().unwrap_or(0);
                    if intact < ret.min_keep_count && total_in_group > 0 {
                        frozen_groups.insert(gkey.clone());
                        let glabel = if gkey.is_empty() { "/" } else { gkey.as_str() };
                        warnings.push(format!(
                            "分组 '{glabel}' 可用完好副本不足保底数（已验证完好 {intact} 份，要求 {} 份），已停止该分组清理",
                            ret.min_keep_count
                        ));
                    }
                }
            } else {
                let mut intact_protected = 0usize;
                for (idx, e) in eligible.iter().enumerate() {
                    if !e.integrity_ok {
                        continue;
                    }
                    if intact_protected < ret.min_keep_count {
                        intact_protected += 1;
                        keep_flags[idx] = true;
                        protected_flags[idx] = true;
                        if !e.rec.pinned {
                            reasons[idx] = format!(
                                "protected by verified min_keep_count ({})",
                                ret.min_keep_count
                            );
                        }
                    }
                }
                if intact_protected < ret.min_keep_count && !eligible.is_empty() {
                    frozen_groups.insert(String::new());
                    warnings.push(format!(
                        "可用完好副本不足保底数（已验证完好 {intact_protected} 份，要求 {} 份），已停止本次清理以保护历史副本",
                        ret.min_keep_count
                    ));
                }
            }
        }

        // Pass 1c: Evaluate keep_days and GFS buckets using local ingest `created_at`
        // so newly imported historical files do not immediately expire. In multi-tenant mode,
        // GFS buckets are scoped per tenant group so tenants never cannibalize each other.
        let mut daily_buckets: HashMap<String, HashSet<(i32, u32)>> = HashMap::new();
        let mut weekly_buckets: HashMap<String, HashSet<(i32, u32)>> = HashMap::new();
        let mut monthly_buckets: HashMap<String, HashSet<(i32, u32)>> = HashMap::new();

        for (idx, e) in eligible.iter().enumerate() {
            if protected_flags[idx] && e.integrity_ok {
                let gkey = if per_subdir_mode {
                    e.tenant_group.clone().unwrap_or_default()
                } else {
                    String::new()
                };
                let ts = e.created_at;
                daily_buckets
                    .entry(gkey.clone())
                    .or_default()
                    .insert((ts.year(), ts.ordinal()));
                let iso = ts.iso_week();
                weekly_buckets
                    .entry(gkey.clone())
                    .or_default()
                    .insert((iso.year(), iso.week()));
                monthly_buckets
                    .entry(gkey)
                    .or_default()
                    .insert((ts.year(), ts.month()));
            }
        }

        for (idx, e) in eligible.iter().enumerate() {
            if protected_flags[idx] {
                continue;
            }
            let gkey = if per_subdir_mode {
                e.tenant_group.clone().unwrap_or_default()
            } else {
                String::new()
            };
            if frozen_groups.contains(&gkey) {
                keep_flags[idx] = true;
                protected_flags[idx] = true;
                reasons[idx] = format!(
                    "已暂停清理：所在范围完好副本不足保底要求（当前副本状态：{}）",
                    e.verify_status
                );
                continue;
            }
            if !e.integrity_ok {
                // Corrupt/unverified copies do not count as protected copies, and if not expired
                // are preserved for manual inspection unless expired or over cap.
                let ts = e.created_at;
                if let Some(cut) = cutoff {
                    if ts >= cut {
                        keep_flags[idx] = true;
                        reasons[idx] = format!(
                            "within keep_days ({}d) [注意：未通过校验({})，不计入保底]",
                            ret.keep_days, e.verify_status
                        );
                    } else {
                        keep_flags[idx] = false;
                        reasons[idx] = format!(
                            "expired (> {} days old) & unverified ({})",
                            ret.keep_days, e.verify_status
                        );
                    }
                } else {
                    keep_flags[idx] = true;
                    reasons[idx] = format!(
                        "keep_days disabled [注意：未通过校验({})，不计入保底]",
                        e.verify_status
                    );
                }
                continue;
            }

            let ts = e.created_at;
            if let Some(cut) = cutoff {
                if ts >= cut {
                    keep_flags[idx] = true;
                    reasons[idx] = format!("within keep_days ({}d)", ret.keep_days);
                    daily_buckets
                        .entry(gkey.clone())
                        .or_default()
                        .insert((ts.year(), ts.ordinal()));
                    let iso = ts.iso_week();
                    weekly_buckets
                        .entry(gkey.clone())
                        .or_default()
                        .insert((iso.year(), iso.week()));
                    monthly_buckets
                        .entry(gkey)
                        .or_default()
                        .insert((ts.year(), ts.month()));
                    continue;
                }
            } else {
                keep_flags[idx] = true;
                reasons[idx] = "keep_days disabled (size-cap only)".into();
                continue;
            }

            let d_key = (ts.year(), ts.ordinal());
            let iso = ts.iso_week();
            let w_key = (iso.year(), iso.week());
            let m_key = (ts.year(), ts.month());

            let d_set = daily_buckets.entry(gkey.clone()).or_default();
            if ret.keep_daily > 0 && !d_set.contains(&d_key) && d_set.len() < ret.keep_daily {
                d_set.insert(d_key);
                keep_flags[idx] = true;
                reasons[idx] = format!("kept by GFS keep_daily ({})", ret.keep_daily);
                continue;
            }
            let w_set = weekly_buckets.entry(gkey.clone()).or_default();
            if ret.keep_weekly > 0 && !w_set.contains(&w_key) && w_set.len() < ret.keep_weekly {
                w_set.insert(w_key);
                keep_flags[idx] = true;
                reasons[idx] = format!("kept by GFS keep_weekly ({})", ret.keep_weekly);
                continue;
            }
            let m_set = monthly_buckets.entry(gkey).or_default();
            if ret.keep_monthly > 0 && !m_set.contains(&m_key) && m_set.len() < ret.keep_monthly {
                m_set.insert(m_key);
                keep_flags[idx] = true;
                reasons[idx] = format!("kept by GFS keep_monthly ({})", ret.keep_monthly);
                continue;
            }

            keep_flags[idx] = false;
            reasons[idx] = format!("expired (> {} days old)", ret.keep_days);
        }

        // Pass 2: Job-wide max_total_size_mb cap (evict oldest non-protected copies first; protected priority).
        if ret.max_total_size_mb > 0 {
            let cap_bytes = ret.max_total_size_mb.saturating_mul(1024 * 1024);
            let mut total_kept_bytes: u64 = eligible
                .iter()
                .enumerate()
                .filter(|(i, _)| keep_flags[*i])
                .map(|(_, e)| e.disk_size)
                .sum();

            for idx in (0..eligible.len()).rev() {
                if total_kept_bytes <= cap_bytes {
                    break;
                }
                if keep_flags[idx] && !protected_flags[idx] {
                    keep_flags[idx] = false;
                    reasons[idx] = format!(
                        "evicted by max_total_size_mb ({} MiB cap)",
                        ret.max_total_size_mb
                    );
                    total_kept_bytes = total_kept_bytes.saturating_sub(eligible[idx].disk_size);
                }
            }

            if total_kept_bytes > cap_bytes {
                warnings.push(format!(
                    "保底副本总大小（{} 字节）已超过容量上限（{} MiB），已优先保留保底副本",
                    total_kept_bytes, ret.max_total_size_mb
                ));
            }
        }

        // Pass 3: Mass-delete anomaly freeze: if an automated sweep would delete >= 5 files
        // AND > 50% of active copies at once, freeze automated deletion until human previews
        // and confirms. During `dry_run` preview, keep the planned `Delete` decisions and digest
        // intact so confirming with `allow_anomaly_override = true` matches the preview digest.
        let planned_deletes = keep_flags.iter().filter(|k| !**k).count();
        if !allow_anomaly_override
            && planned_deletes >= 5
            && planned_deletes.saturating_mul(2) > eligible.len()
        {
            anomaly_frozen = true;
            warnings.push(format!(
                "大批量删除保护触发：本次预计清理 {planned_deletes}/{} 份备份，已自动冻结清理；请人工预演核对后确认执行",
                eligible.len()
            ));
            if freeze_anomaly_deletes {
                for (idx, keep) in keep_flags.iter_mut().enumerate() {
                    if !*keep {
                        *keep = true;
                        reasons[idx] = format!(
                            "已冻结（原计划：{}；大批量清理需人工预演确认）",
                            reasons[idx]
                        );
                    }
                }
            }
        }

        for (idx, e) in eligible.into_iter().enumerate() {
            decisions.push(RetentionDecision {
                transfer_id: e.rec.id,
                local_path: e.rec.local_path.clone(),
                file_size: e.disk_size,
                created_at: e.rec.created_at.clone(),
                action: if keep_flags[idx] {
                    RetentionAction::Keep
                } else {
                    RetentionAction::Delete
                },
                reason: std::mem::take(&mut reasons[idx]),
                protected: protected_flags[idx],
                tenant_group: e.tenant_group,
                pinned: e.rec.pinned,
                verified_status: Some(e.verify_status),
                last_verified_at: e.rec.last_verified_at.clone(),
            });
        }
    }

    decisions.extend(non_eligible_decisions);
    let plan_digest = compute_retention_plan_digest(&job.id, &decisions);
    let warning = if warnings.is_empty() {
        None
    } else {
        Some(warnings.join("；"))
    };

    let mut kept = 0usize;
    let mut deleted = 0usize;
    let mut missing_already = 0usize;
    let mut freed_bytes = 0u64;

    for d in &decisions {
        match d.action {
            RetentionAction::Keep => kept += 1,
            RetentionAction::Delete => {
                deleted += 1;
                freed_bytes = freed_bytes.saturating_add(d.file_size);
            }
            RetentionAction::MissingAlready => missing_already += 1,
        }
    }

    EvaluatedRetentionPlan {
        decisions,
        by_transfer_id: HashMap::new(),
        duplicate_ledger_ids,
        missing_ledger_ids,
        verified_updates,
        kept,
        deleted,
        missing_already,
        freed_bytes,
        anomaly_frozen,
        plan_digest,
        warning,
    }
}

/// Stage 3: Evaluates and optionally executes the job's retention policy.
/// Dry-run never mutates backup files or active `transfers` ledger rows.
pub fn run_retention(
    db: &Database,
    job: &JobConfig,
    run_id: Option<&str>,
    stale_part_hours: u64,
    dry_run: bool,
    now: DateTime<Utc>,
) -> Result<RetentionReport> {
    run_retention_checked(
        db,
        None,
        job,
        run_id,
        stale_part_hours,
        dry_run,
        None,
        false,
        now,
    )
}

/// Full verified retention runner supporting encrypted copy streaming verification, volume identity
/// guards, destructive-ops freeze, snapshot-locked preview confirmation, and delayed-delete trash.
#[allow(clippy::too_many_arguments)]
pub fn run_retention_checked(
    db: &Database,
    secrets: Option<&SecretStore>,
    job: &JobConfig,
    run_id: Option<&str>,
    stale_part_hours: u64,
    dry_run: bool,
    expected_plan_digest: Option<&str>,
    allow_anomaly_override: bool,
    now: DateTime<Utc>,
) -> Result<RetentionReport> {
    // Verify mountpoint / volume identity BEFORE inspecting or deleting!
    verify_or_init_destination_identity(db, job, false)?;

    let mut report = RetentionReport {
        job_id: job.id.clone(),
        dry_run,
        evaluated: 0,
        kept: 0,
        deleted: 0,
        missing_already: 0,
        freed_bytes: 0,
        quarantined: 0,
        quarantined_bytes: 0,
        stale_parts_cleaned: 0,
        empty_dirs_removed: 0,
        anomaly_frozen: false,
        plan_digest: String::new(),
        warning: None,
        decisions: Vec::new(),
    };

    let local_root = crate::config::expand_tilde(&job.destination.local_dir);

    // Respect persistent "暂停清理和运维写入" safety freeze
    if !dry_run && db.is_destructive_ops_paused() {
        report.warning =
            Some("已启用「暂停清理和运维写入」，已跳过本次清理（解除需二次验证）".into());
        return Ok(report);
    }

    // Clean abandoned .mavltbackup.part files older than stale_part_hours (never following symlinks!)
    if stale_part_hours > 0 && local_root.exists() {
        report.stale_parts_cleaned =
            cleanup_stale_part_files(&local_root, stale_part_hours, dry_run, now);
    }

    if !job.retention.enabled {
        return Ok(report);
    }

    let records = db.list_active_backups_for_job(&job.id)?;
    report.evaluated = records.len();

    let plan = evaluate_retention_plan_with_mode(
        &records,
        job,
        secrets,
        now,
        true,
        allow_anomaly_override,
        !dry_run && !allow_anomaly_override,
    );
    drop(records);
    report.warning = plan.warning;
    report.anomaly_frozen = plan.anomaly_frozen;
    report.plan_digest = plan.plan_digest;

    if let Some(exp) = expected_plan_digest
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if exp != report.plan_digest {
            return Err(MavltBackupError::Validation(
                "清理预演后本地备份状态已变化，已中止本次清理；请重新预演确认后再执行".into(),
            ));
        }
    }

    if dry_run {
        // Pure preview: never delete files, never mark transfers pruned/superseded.
        report.kept = plan.kept;
        report.deleted = plan.deleted;
        report.missing_already = plan.missing_already;
        report.freed_bytes = plan.freed_bytes;
        report.decisions = plan.decisions;
        return Ok(report);
    }

    // Persist verification timestamps/statuses discovered during real retention
    for (tid, st) in &plan.verified_updates {
        let _ = db.update_transfer_verification(*tid, st);
    }

    let use_trash = job.retention.trash_keep_days > 0;
    let trash_dir = local_root.join(TRASH_DIR_NAME);

    // Real execution: apply evaluated decisions safely
    for d in plan.decisions {
        match d.action {
            RetentionAction::MissingAlready => {
                let _ = db.mark_transfer_pruned(d.transfer_id);
                report.missing_already += 1;
                report.decisions.push(d);
            }
            RetentionAction::Keep => {
                if plan.duplicate_ledger_ids.contains(&d.transfer_id) {
                    let _ = db.mark_transfer_pruned(d.transfer_id);
                }
                report.kept += 1;
                report.decisions.push(d);
            }
            RetentionAction::Delete => {
                let target = PathBuf::from(&d.local_path);
                if use_trash {
                    let fname = target
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| format!("backup_{}", d.transfer_id));
                    crate::platform::create_private_dir_all(&trash_dir)?;
                    let trash_target = trash_dir.join(format!("{}_{fname}", d.transfer_id));
                    match fs::rename(&target, &trash_target) {
                        Ok(()) => {
                            let sidecar = local_sha256_sidecar_path(&target);
                            if sidecar.exists() {
                                let _ =
                                    fs::rename(&sidecar, local_sha256_sidecar_path(&trash_target));
                            }
                            let _ = db.mark_transfer_trashed(
                                d.transfer_id,
                                &trash_target.display().to_string(),
                            );
                            let _ = db.record_retention_event(
                                run_id,
                                &job.id,
                                &d.local_path,
                                d.file_size,
                                &format!("quarantined to trash: {}", d.reason),
                                false,
                            );
                            report.quarantined += 1;
                            report.quarantined_bytes =
                                report.quarantined_bytes.saturating_add(d.file_size);
                            report.decisions.push(d);
                        }
                        Err(e) => {
                            warn!(job_id = %job.id, path = %d.local_path, error = %e, "failed to move expired backup to quarantine trash");
                            report.kept += 1;
                            report.decisions.push(RetentionDecision {
                                action: RetentionAction::Keep,
                                reason: format!("failed to quarantine file: {e}"),
                                ..d
                            });
                        }
                    }
                } else {
                    match fs::remove_file(&target) {
                        Ok(()) => {
                            let sidecar = local_sha256_sidecar_path(&target);
                            if sidecar.exists() {
                                let _ = fs::remove_file(&sidecar);
                            }
                            let _ = db.mark_transfer_pruned(d.transfer_id);
                            let _ = db.record_retention_event(
                                run_id,
                                &job.id,
                                &d.local_path,
                                d.file_size,
                                &d.reason,
                                false,
                            );
                            info!(
                                job_id = %job.id,
                                path = %d.local_path,
                                freed_bytes = d.file_size,
                                reason = %d.reason,
                                "pruned expired backup"
                            );
                            report.deleted += 1;
                            report.freed_bytes = report.freed_bytes.saturating_add(d.file_size);
                            report.decisions.push(d);
                        }
                        Err(e) => {
                            warn!(
                                job_id = %job.id,
                                path = %d.local_path,
                                error = %e,
                                "failed to remove expired backup file"
                            );
                            report.kept += 1;
                            report.decisions.push(RetentionDecision {
                                action: RetentionAction::Keep,
                                reason: format!("failed to remove file: {e}"),
                                ..d
                            });
                        }
                    }
                }
            }
        }
    }

    // Purge expired or over-budget items from quarantine trash even if `trash_keep_days` was later
    // lowered to 0, so previously quarantined files never strand on disk.
    let (purged_n, purged_bytes) = purge_expired_trash(db, job, now);
    if purged_n > 0 {
        report.deleted += purged_n;
        report.freed_bytes = report.freed_bytes.saturating_add(purged_bytes);
    }

    if job.retention.remove_empty_dirs && local_root.exists() {
        report.empty_dirs_removed = remove_empty_subdirs(&local_root, true);
    }

    Ok(report)
}

/// Permanently removes expired or over-budget files from the `.mavltbackup-trash` quarantine area.
pub fn purge_expired_trash(db: &Database, job: &JobConfig, now: DateTime<Utc>) -> (usize, u64) {
    let Ok(trashed) = db.list_trashed_backups_for_job(&job.id) else {
        return (0, 0);
    };
    if trashed.is_empty() {
        return (0, 0);
    }
    let local_root = crate::config::expand_tilde(&job.destination.local_dir);
    let trash_root = local_root.join(".mavltbackup-trash");
    let Ok(canon_trash_root) = fs::canonicalize(&trash_root) else {
        return (0, 0);
    };
    if fs::symlink_metadata(&trash_root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
    {
        tracing::warn!(
            job_id = %job.id,
            path = %trash_root.display(),
            "refusing to purge symlinked trash directory"
        );
        return (0, 0);
    }
    let cutoff = if job.retention.trash_keep_days == 0 {
        now
    } else {
        now - Duration::days(job.retention.trash_keep_days as i64)
    };
    let max_bytes = job.retention.trash_max_mb.saturating_mul(1024 * 1024);

    let mut total_trash_bytes: u64 = trashed
        .iter()
        .map(|t| {
            t.trash_path
                .as_deref()
                .and_then(|p| {
                    fs::symlink_metadata(p)
                        .ok()
                        .filter(|m| !m.file_type().is_symlink())
                        .map(|m| m.len())
                })
                .unwrap_or(0)
        })
        .sum();

    let mut purged = 0usize;
    let mut freed = 0u64;
    for item in trashed {
        let sz = item
            .trash_path
            .as_deref()
            .and_then(|p| {
                fs::symlink_metadata(p)
                    .ok()
                    .filter(|m| !m.file_type().is_symlink())
                    .map(|m| m.len())
            })
            .unwrap_or(0);
        let expired = item
            .trashed_at
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc) < cutoff)
            .unwrap_or(true);
        let over_budget = max_bytes > 0 && total_trash_bytes > max_bytes;
        if expired || over_budget {
            let mut removed_ok = true;
            if let Some(ref tp) = item.trash_path {
                let p = Path::new(tp);
                let path_present = fs::symlink_metadata(p).is_ok();
                let safe_trash_file = fs::symlink_metadata(p)
                    .map(|m| !m.file_type().is_symlink() && m.is_file())
                    .unwrap_or(false)
                    && fs::canonicalize(p)
                        .map(|c| c.starts_with(&canon_trash_root))
                        .unwrap_or(false);
                if path_present && !safe_trash_file {
                    tracing::warn!(
                        job_id = %job.id,
                        transfer_id = item.id,
                        path = %p.display(),
                        "refusing to delete trash entry outside .mavltbackup-trash or via symlink"
                    );
                    continue;
                }
                match fs::remove_file(p) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        tracing::warn!(
                            job_id = %job.id,
                            transfer_id = item.id,
                            path = %p.display(),
                            error = %e,
                            "failed to remove expired trash file; will retry next retention run"
                        );
                        removed_ok = false;
                    }
                }
                if removed_ok {
                    let sidecar = local_sha256_sidecar_path(p);
                    if fs::symlink_metadata(&sidecar)
                        .map(|m| !m.file_type().is_symlink() && m.is_file())
                        .unwrap_or(false)
                        && fs::canonicalize(&sidecar)
                            .map(|c| c.starts_with(&canon_trash_root))
                            .unwrap_or(false)
                    {
                        let _ = fs::remove_file(&sidecar);
                    }
                }
            }
            if removed_ok {
                let _ = db.mark_transfer_pruned(item.id);
                purged += 1;
                freed = freed.saturating_add(sz);
                total_trash_bytes = total_trash_bytes.saturating_sub(sz);
            }
        }
    }
    (purged, freed)
}

/// Restores a quarantined backup from `.mavltbackup-trash` back into the job's target directory
/// without overwriting any existing file.
pub fn restore_from_trash(db: &Database, job: &JobConfig, transfer_id: i64) -> Result<PathBuf> {
    let rec = db
        .get_transfer_by_id(transfer_id)?
        .ok_or_else(|| MavltBackupError::Validation(format!("transfer {transfer_id} not found")))?;
    if rec.job_id != job.id || rec.status != "trashed" {
        return Err(MavltBackupError::Validation(
            "该记录不在回收区中，无法还原".into(),
        ));
    }
    let trash_str = rec
        .trash_path
        .as_deref()
        .ok_or_else(|| MavltBackupError::Validation("缺少回收区文件路径".into()))?;
    let trash_p = Path::new(trash_str);
    let trash_meta = fs::symlink_metadata(trash_p)
        .map_err(|_| MavltBackupError::Validation("回收区中的备份文件已不存在".into()))?;
    if trash_meta.file_type().is_symlink() || !trash_meta.is_file() {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：回收区条目为符号链接或非常规文件，拒绝还原".into(),
        ));
    }
    let local_root = crate::config::expand_tilde(&job.destination.local_dir);
    let canon_local_root = fs::canonicalize(&local_root)
        .map_err(|e| MavltBackupError::Security(format!("无法校验任务本地备份根目录边界: {e}")))?;
    let canon_trash_root = fs::canonicalize(local_root.join(".mavltbackup-trash"))
        .map_err(|e| MavltBackupError::Security(format!("无法校验回收区目录边界: {e}")))?;
    let canon_trash_file = fs::canonicalize(trash_p)
        .map_err(|e| MavltBackupError::Security(format!("无法规范化回收区文件路径: {e}")))?;
    if !canon_trash_file.starts_with(&canon_trash_root) {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：回收区文件路径越界，已拒绝还原".into(),
        ));
    }

    let dest_p = PathBuf::from(&rec.local_path);
    if fs::symlink_metadata(&dest_p).is_ok() {
        return Err(MavltBackupError::Validation(format!(
            "原路径 '{}' 已存在同名文件或符号链接，拒绝覆盖还原",
            dest_p.display()
        )));
    }
    if let Some(parent) = dest_p.parent() {
        crate::engine::transfer::ensure_private_dir_within_root(
            &job.destination.local_dir,
            parent,
        )?;
        let canon_dest_parent = fs::canonicalize(parent)?;
        if !canon_dest_parent.starts_with(&canon_local_root) {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：还原目标目录越出任务本地备份根路径，已拒绝还原".into(),
            ));
        }
    }
    fs::rename(&canon_trash_file, &dest_p)?;
    let trash_sidecar = local_sha256_sidecar_path(&canon_trash_file);
    if fs::symlink_metadata(&trash_sidecar)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
    {
        let _ = fs::rename(&trash_sidecar, local_sha256_sidecar_path(&dest_p));
    }
    db.restore_trashed_transfer(transfer_id, &dest_p.display().to_string())?;
    Ok(dest_p)
}

/// Recursively cleans abandoned `.mavltbackup.part` files without EVER following symlinks.
fn cleanup_stale_part_files(
    dir: &Path,
    stale_part_hours: u64,
    dry_run: bool,
    now: DateTime<Utc>,
) -> usize {
    let mut count = 0usize;
    let cutoff = now - Duration::hours(stale_part_hours as i64);
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            count += cleanup_stale_part_files(&path, stale_part_hours, dry_run, now);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".mavltbackup.part") || name.ends_with(".mavltbackup.part.meta") {
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if let Ok(modified) = meta.modified() {
                    let mod_dt: DateTime<Utc> = modified.into();
                    if mod_dt < cutoff {
                        debug!(path = %path.display(), "cleaning stale partial download file");
                        if !dry_run {
                            if fs::remove_file(&path).is_ok() {
                                count += 1;
                            }
                        } else {
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    count
}

/// Recursively removes empty subdirectories under `dir` without EVER following symlinks.
fn remove_empty_subdirs(dir: &Path, is_root: bool) -> usize {
    let mut removed = 0usize;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name == TRASH_DIR_NAME {
            continue;
        }
        if ft.is_dir() {
            removed += remove_empty_subdirs(&entry.path(), false);
        }
    }
    if !is_root {
        if let Ok(mut rd) = fs::read_dir(dir) {
            if rd.next().is_none() && fs::remove_dir(dir).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;
    use crate::storage::db::NewTransfer;
    use tempfile::TempDir;

    fn sample_job(local_dir: PathBuf, keep_days: u32, min_keep: usize) -> JobConfig {
        JobConfig {
            id: "test-ret".into(),
            name: "Retention Test".into(),
            os: RemoteOs::Linux,
            enabled: true,
            description: None,
            schedule: ScheduleConfig {
                cron: None,
                every: Some("1h".into()),
                timezone: TimezoneMode::Utc,
                catch_up_missed: false,
                jitter_secs: 0,
            },
            ssh: SshConfig {
                host: "127.0.0.1".into(),
                port: 22,
                username: "u".into(),
                auth_method: AuthMethod::Password,
                private_key_path: None,
                passphrase_ref: None,
                password_ref: Some("env:X".into()),
                host_key_policy: None,
                connect_timeout_secs: 10,
                io_timeout_secs: 30,
                keepalive_interval_secs: 15,
                jump_host: None,
            },
            source: SourceConfig {
                mode: SourceMode::Latest,
                remote_path: "/backups".into(),
                pattern: None,
                exclude: vec![],
                exclude_subdirs: vec![],
                latest_count: 1,
                latest_per_subdir: 0,
                max_age_days: 0,
                max_depth: 1,
                stability_wait_secs: 0,
                min_age_secs: 0,
                verify_remote_checksum: ChecksumVerifyMode::Off,
            },
            destination: DestinationConfig {
                local_dir,
                organize_by_date: false,
                preserve_remote_mtime: false,
                write_local_sha256: true,
                bandwidth_limit_kbps: 0,
                resume_partial: true,
                encrypt_local: false,
                encryption_key_ref: None,
                require_mount_identity: false,
            },
            retry: RetryConfig::default(),
            retention: RetentionConfig {
                enabled: true,
                keep_days,
                min_keep_count: min_keep,
                max_total_size_mb: 0,
                keep_daily: 0,
                keep_weekly: 0,
                keep_monthly: 0,
                cleanup_on_failure: false,
                remove_empty_dirs: true,
                trash_keep_days: 0,
                trash_max_mb: 0,
            },
            pre_exec: PreExecConfig::default(),
        }
    }

    #[test]
    fn test_retention_respects_n_days_and_min_keep_guard() {
        let dir = TempDir::new().unwrap();
        let db = Database::open_in_memory().unwrap();
        let job = sample_job(dir.path().to_path_buf(), 7, 2);

        // Create 4 backup files with companion .sha256 sidecars
        let mut paths = Vec::new();
        for i in 0..4 {
            let p = dir.path().join(format!("backup_{i}.sql.gz"));
            fs::write(&p, vec![b'x'; 1024]).unwrap();
            let sha = compute_local_file_sha256(&p).unwrap();
            fs::write(local_sha256_sidecar_path(&p), &sha).unwrap();
            db.record_transfer(&NewTransfer {
                run_id: "r1",
                job_id: &job.id,
                remote_path: &format!("/backups/backup_{i}.sql.gz"),
                remote_size: 1024,
                remote_mtime: 1000 + i,
                local_path: &p.display().to_string(),
                sha256: Some(&sha),
                status: "downloaded",
                bytes_transferred: 1024,
                duration_ms: 10,
                verified_remote_checksum: false,
                error_message: None,
                source_identity: None,
            })
            .unwrap();
            paths.push(p);
        }

        // Fast-forward "now" by 30 days: ALL 4 backups are > 7 days old,
        // but min_keep_count = 2 MUST protect the 2 newest backups!
        let future = Utc::now() + Duration::days(30);
        let dry = run_retention(&db, &job, None, 24, true, future).unwrap();
        assert_eq!(dry.kept, 2);
        assert_eq!(dry.deleted, 2);
        assert!(paths[0].exists()); // dry-run didn't delete
        assert_eq!(
            db.list_active_backups_for_job(&job.id).unwrap().len(),
            4,
            "dry-run must NOT mutate active ledger rows"
        );

        let real = run_retention(&db, &job, None, 24, false, future).unwrap();
        assert_eq!(real.kept, 2);
        assert_eq!(real.deleted, 2);
        assert_eq!(real.freed_bytes, 2048);
        assert!(!paths[0].exists());
        assert!(!local_sha256_sidecar_path(&paths[0]).exists());
        assert!(!paths[1].exists());
        assert!(paths[2].exists());
        assert!(paths[3].exists());
    }

    #[test]
    fn test_overwritten_same_local_path_is_superseded_and_never_deleted_by_old_row() {
        let dir = TempDir::new().unwrap();
        let db = Database::open_in_memory().unwrap();
        let job = sample_job(dir.path().to_path_buf(), 7, 1);

        let p = dir.path().join("latest.sql.gz");
        fs::write(&p, b"old-version").unwrap();
        let old_sha = compute_local_file_sha256(&p).unwrap();
        db.record_transfer(&NewTransfer {
            run_id: "r-old",
            job_id: &job.id,
            remote_path: "/backups/latest.sql.gz",
            remote_size: 11,
            remote_mtime: 1000,
            local_path: &p.display().to_string(),
            sha256: Some(&old_sha),
            status: "downloaded",
            bytes_transferred: 11,
            duration_ms: 5,
            verified_remote_checksum: false,
            error_message: None,
            source_identity: None,
        })
        .unwrap();

        // Overwrite the same local path with newer backup
        fs::write(&p, b"brand-new-version").unwrap();
        let new_sha = compute_local_file_sha256(&p).unwrap();
        db.record_transfer(&NewTransfer {
            run_id: "r-new",
            job_id: &job.id,
            remote_path: "/backups/latest.sql.gz",
            remote_size: 17,
            remote_mtime: 2000,
            local_path: &p.display().to_string(),
            sha256: Some(&new_sha),
            status: "downloaded",
            bytes_transferred: 17,
            duration_ms: 5,
            verified_remote_checksum: false,
            error_message: None,
            source_identity: None,
        })
        .unwrap();

        // Active ledger must only contain the latest version (earlier row marked superseded)
        let active = db.list_active_backups_for_job(&job.id).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].sha256.as_deref(), Some(new_sha.as_str()));

        // Running retention 30 days later with min_keep_count=1 must keep the file intact on disk
        let rep =
            run_retention(&db, &job, None, 24, false, Utc::now() + Duration::days(30)).unwrap();
        assert_eq!(rep.kept, 1);
        assert_eq!(rep.deleted, 0);
        assert_eq!(fs::read(&p).unwrap(), b"brand-new-version");
    }

    #[test]
    fn test_p0_03_reverse_ingest_keeps_newest_remote_mtime_and_equal_or_missing_mtime() {
        let dir = TempDir::new().unwrap();
        let db = Database::open_in_memory().unwrap();
        let job = sample_job(dir.path().to_path_buf(), 7, 1);

        // Insert newest remote_mtime FIRST, oldest LAST (reverse ingest order, like batch download!)
        let files = [
            ("c.sql.gz", b"newest-C".as_slice(), 3000i64),
            ("b.sql.gz", b"middle-B".as_slice(), 2000i64),
            ("a.sql.gz", b"oldest-A".as_slice(), 1000i64),
        ];
        for (name, bytes, mtime) in files {
            let p = dir.path().join(name);
            fs::write(&p, bytes).unwrap();
            let sha = compute_local_file_sha256(&p).unwrap();
            fs::write(local_sha256_sidecar_path(&p), &sha).unwrap();
            db.record_transfer(&NewTransfer {
                run_id: "r1",
                job_id: &job.id,
                remote_path: &format!("/backups/{name}"),
                remote_size: bytes.len() as u64,
                remote_mtime: mtime,
                local_path: &p.display().to_string(),
                sha256: Some(&sha),
                status: "downloaded",
                bytes_transferred: bytes.len() as u64,
                duration_ms: 1,
                verified_remote_checksum: false,
                error_message: None,
                source_identity: None,
            })
            .unwrap();
        }

        let future = Utc::now() + Duration::days(30);
        let rep = run_retention(&db, &job, None, 24, false, future).unwrap();
        assert_eq!(rep.kept, 1);
        assert_eq!(rep.deleted, 2);
        assert!(
            dir.path().join("c.sql.gz").exists(),
            "c.sql.gz (mtime 3000) must survive"
        );
        assert!(
            !dir.path().join("a.sql.gz").exists(),
            "a.sql.gz (mtime 1000) must be deleted"
        );
        assert!(
            !dir.path().join("b.sql.gz").exists(),
            "b.sql.gz (mtime 2000) must be deleted"
        );

        // Equal / missing remote_mtime (0) falls back to created_at + id DESC stably
        let dir2 = TempDir::new().unwrap();
        let mut job2 = sample_job(dir2.path().to_path_buf(), 7, 1);
        job2.id = "j2".into();
        for name in ["first.sql.gz", "second.sql.gz"] {
            let p = dir2.path().join(name);
            fs::write(&p, b"data").unwrap();
            let sha = compute_local_file_sha256(&p).unwrap();
            db.record_transfer(&NewTransfer {
                run_id: "r2",
                job_id: &job2.id,
                remote_path: &format!("/backups/{name}"),
                remote_size: 4,
                remote_mtime: 0, // missing remote_mtime!
                local_path: &p.display().to_string(),
                sha256: Some(&sha),
                status: "downloaded",
                bytes_transferred: 4,
                duration_ms: 1,
                verified_remote_checksum: false,
                error_message: None,
                source_identity: None,
            })
            .unwrap();
        }
        let rep2 = run_retention(&db, &job2, None, 24, false, future).unwrap();
        assert_eq!(rep2.kept, 1);
        assert_eq!(rep2.deleted, 1);
        assert!(
            dir2.path().join("second.sql.gz").exists(),
            "higher id must win when mtime missing"
        );
        assert!(!dir2.path().join("first.sql.gz").exists());
    }

    #[test]
    fn test_p0_03_multi_tenant_per_subdir_min_keep_and_size_cap_eviction() {
        let dir = TempDir::new().unwrap();
        let db = Database::open_in_memory().unwrap();
        let mut job = sample_job(dir.path().to_path_buf(), 7, 1);
        job.source.mode = SourceMode::Directory;
        job.source.remote_path = "/var/backups/tenants".into();
        job.source.latest_per_subdir = 1;

        let specs = [
            (
                "tenant_a/new.sql.gz",
                "/var/backups/tenants/tenant_a/new.sql.gz",
                5000i64,
            ),
            (
                "tenant_a/old.sql.gz",
                "/var/backups/tenants/tenant_a/old.sql.gz",
                4000i64,
            ),
            (
                "tenant_b/new.sql.gz",
                "/var/backups/tenants/tenant_b/new.sql.gz",
                2000i64,
            ),
            (
                "tenant_b/old.sql.gz",
                "/var/backups/tenants/tenant_b/old.sql.gz",
                1000i64,
            ),
            ("root.sql.gz", "/var/backups/tenants/root.sql.gz", 1500i64),
            (
                "region/c/new.sql.gz",
                "/var/backups/tenants/region/c/new.sql.gz",
                1200i64,
            ),
        ];
        for (rel, rpath, mtime) in specs {
            let p = dir.path().join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, vec![b'z'; 600_000]).unwrap();
            let sha = compute_local_file_sha256(&p).unwrap();
            db.record_transfer(&NewTransfer {
                run_id: "rmt",
                job_id: &job.id,
                remote_path: rpath,
                remote_size: 600_000,
                remote_mtime: mtime,
                local_path: &p.display().to_string(),
                sha256: Some(&sha),
                status: "downloaded",
                bytes_transferred: 600_000,
                duration_ms: 1,
                verified_remote_checksum: false,
                error_message: None,
                source_identity: None,
            })
            .unwrap();
        }

        // max_total_size_mb=1 MiB: 4 protected copies total ~2.4 MB > 1 MiB cap ->
        // protected copies survive AND warning is surfaced!
        job.retention.max_total_size_mb = 1;
        let future = Utc::now() + Duration::days(30);
        let rep = run_retention(&db, &job, None, 24, false, future).unwrap();
        assert_eq!(
            rep.kept, 4,
            "each subdir group must protect its newest 1 copy"
        );
        assert_eq!(
            rep.deleted, 2,
            "only the 2 older copies in tenant_a and tenant_b deleted"
        );
        assert!(
            rep.warning.is_some(),
            "cap overrun by protected copies must emit warning"
        );
        assert!(dir.path().join("tenant_a/new.sql.gz").exists());
        assert!(!dir.path().join("tenant_a/old.sql.gz").exists());
        assert!(dir.path().join("tenant_b/new.sql.gz").exists());
        assert!(!dir.path().join("tenant_b/old.sql.gz").exists());
        assert!(dir.path().join("root.sql.gz").exists());
        assert!(dir.path().join("region/c/new.sql.gz").exists());
    }

    #[test]
    fn test_p0_03_outside_root_missing_duplicate_and_symlink_safety() {
        let dir = TempDir::new().unwrap();
        let old_root = TempDir::new().unwrap();
        let outside_dir = TempDir::new().unwrap();
        let db = Database::open_in_memory().unwrap();
        let job = sample_job(dir.path().to_path_buf(), 7, 1);

        let old_root_file = old_root.path().join("old_dir.sql.gz");
        fs::write(&old_root_file, b"old-dir").unwrap();
        db.record_transfer(&NewTransfer {
            run_id: "r-old-dir",
            job_id: &job.id,
            remote_path: "/backups/old_dir.sql.gz",
            remote_size: 7,
            remote_mtime: 9000,
            local_path: &old_root_file.display().to_string(),
            sha256: Some("h"),
            status: "downloaded",
            bytes_transferred: 7,
            duration_ms: 1,
            verified_remote_checksum: false,
            error_message: None,
            source_identity: None,
        })
        .unwrap();

        let missing_path = dir.path().join("gone.sql.gz");
        db.record_transfer(&NewTransfer {
            run_id: "r-miss",
            job_id: &job.id,
            remote_path: "/backups/gone.sql.gz",
            remote_size: 10,
            remote_mtime: 8000,
            local_path: &missing_path.display().to_string(),
            sha256: Some("h"),
            status: "downloaded",
            bytes_transferred: 10,
            duration_ms: 1,
            verified_remote_checksum: false,
            error_message: None,
            source_identity: None,
        })
        .unwrap();

        let valid_file = dir.path().join("valid.sql.gz");
        fs::write(&valid_file, b"valid-in-root").unwrap();
        let valid_sha = compute_local_file_sha256(&valid_file).unwrap();
        db.record_transfer(&NewTransfer {
            run_id: "r-valid",
            job_id: &job.id,
            remote_path: "/backups/valid.sql.gz",
            remote_size: 13,
            remote_mtime: 5000,
            local_path: &valid_file.display().to_string(),
            sha256: Some(&valid_sha),
            status: "downloaded",
            bytes_transferred: 13,
            duration_ms: 1,
            verified_remote_checksum: false,
            error_message: None,
            source_identity: None,
        })
        .unwrap();

        let outside_part = outside_dir.path().join(".victim.mavltbackup.part");
        fs::write(&outside_part, b"do-not-touch").unwrap();
        let outside_empty = outside_dir.path().join("empty_outside");
        fs::create_dir_all(&outside_empty).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside_dir.path(), dir.path().join("escape_link")).unwrap();
        }

        let future = Utc::now() + Duration::days(30);
        let rep = run_retention(&db, &job, None, 1, false, future).unwrap();
        assert!(
            valid_file.exists(),
            "valid in-root file must NOT lose min_keep slot to missing/outside rows"
        );
        assert!(
            old_root_file.exists(),
            "file in old local_dir must NEVER be deleted"
        );
        assert!(
            outside_part.exists(),
            "stale part cleanup must NEVER follow symlinks outside local_dir"
        );
        assert!(
            outside_empty.exists(),
            "empty dir cleanup must NEVER follow symlinks outside local_dir"
        );
        assert_eq!(rep.deleted, 0);
    }

    #[test]
    fn test_p0_03_duplicate_path_rows_disabled_retention_and_size_eviction_order() {
        let dir = TempDir::new().unwrap();
        let db_file = dir.path().join("dup.db");
        let db = Database::open(&db_file).unwrap();
        let mut job = sample_job(dir.path().to_path_buf(), 7, 2);

        // Create two real files: f1 (newest mtime 3000) and f2 (older mtime 1000)
        let f1 = dir.path().join("f1.sql.gz");
        let f2 = dir.path().join("f2.sql.gz");
        fs::write(&f1, vec![b'a'; 700_000]).unwrap();
        fs::write(&f2, vec![b'b'; 700_000]).unwrap();
        let h1 = compute_local_file_sha256(&f1).unwrap();
        let h2 = compute_local_file_sha256(&f2).unwrap();

        // Inject TWO active rows pointing to the SAME canonical path f1 (via unnormalized `./f1.sql.gz`)
        let raw_conn = rusqlite::Connection::open(&db_file).unwrap();
        let ts = Utc::now().to_rfc3339();
        raw_conn.execute(
            "INSERT INTO transfers (run_id, job_id, remote_path, remote_size, remote_mtime, local_path, sha256, status, created_at) VALUES ('r1', ?1, '/backups/f1.sql.gz', 700000, 3000, ?2, ?3, 'downloaded', ?4)",
            rusqlite::params![&job.id, f1.display().to_string(), &h1, &ts],
        ).unwrap();
        raw_conn.execute(
            "INSERT INTO transfers (run_id, job_id, remote_path, remote_size, remote_mtime, local_path, sha256, status, created_at) VALUES ('r2', ?1, '/backups/f1.sql.gz', 700000, 3000, ?2, ?3, 'downloaded', ?4)",
            rusqlite::params![&job.id, dir.path().join(".").join("f1.sql.gz").display().to_string(), &h1, &ts],
        ).unwrap();
        raw_conn.execute(
            "INSERT INTO transfers (run_id, job_id, remote_path, remote_size, remote_mtime, local_path, sha256, status, created_at) VALUES ('r3', ?1, '/backups/f2.sql.gz', 700000, 1000, ?2, ?3, 'downloaded', ?4)",
            rusqlite::params![&job.id, f2.display().to_string(), &h2, &ts],
        ).unwrap();

        // Duplicate row for f1 must NOT consume both min_keep_count=2 slots: f2 must ALSO be protected!
        let future = Utc::now() + Duration::days(30);
        let records = db.list_active_backups_for_job(&job.id).unwrap();
        let plan = evaluate_retention_plan(&records, &job, future);
        let listing = retention_for_listing(&records, &job, future);
        assert_eq!(listing.plan_digest, plan.plan_digest);
        assert_eq!(listing.anomaly_frozen, plan.anomaly_frozen);
        assert_eq!(listing.warning, plan.warning);
        assert_eq!(plan.by_transfer_id.len(), records.len());
        assert_eq!(
            serde_json::to_value(&listing.by_transfer_id).unwrap(),
            serde_json::to_value(&plan.by_transfer_id).unwrap()
        );
        let protected_count = plan.decisions.iter().filter(|d| d.protected).count();
        assert_eq!(
            protected_count, 2,
            "both unique files f1 and f2 must be protected"
        );
        assert_eq!(plan.deleted, 0);

        // Disabled retention keeps everything with protected=false
        job.retention.enabled = false;
        let disabled_plan = evaluate_retention_plan(
            &db.list_active_backups_for_job(&job.id).unwrap(),
            &job,
            future,
        );
        assert_eq!(disabled_plan.deleted, 0);
        assert!(disabled_plan.decisions.iter().all(|d| !d.protected));
        let disabled_rep = run_retention(&db, &job, None, 24, false, future).unwrap();
        assert_eq!(disabled_rep.deleted, 0);

        // Size-cap eviction (within keep_days, min_keep_count=1, cap=1 MiB): evicts older mtime f2 first!
        job.retention.enabled = true;
        job.retention.keep_days = 30;
        job.retention.min_keep_count = 1;
        job.retention.max_total_size_mb = 1;
        let rep_cap = run_retention(&db, &job, None, 24, false, Utc::now()).unwrap();
        assert_eq!(rep_cap.deleted, 1);
        assert!(f1.exists(), "newer mtime f1 must be kept under size cap");
        assert!(
            !f2.exists(),
            "older mtime f2 must be evicted under size cap"
        );
    }
}
