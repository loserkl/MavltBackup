//! Unified SQLite persistence for local user preferences/state and local config backup ledger.
//!
//! Added strictly as independent tables in schema v7 without modifying any v1..v6 schema objects.

use super::*;
use crate::error::MavltBackupError;
use std::collections::BTreeMap;

pub const MAX_PREF_KEY_LEN: usize = 64;
pub const MAX_PREF_VALUE_BYTES: usize = 128 * 1024;
pub const MAX_PREF_KEYS: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPreferenceRecord {
    pub key: String,
    pub value: serde_json::Value,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalConfigBackupRecord {
    pub id: String,
    pub trigger: String,
    pub status: String,
    pub archive_path: String,
    pub archive_size: i64,
    pub sha256: Option<String>,
    pub included_items: Vec<String>,
    pub schema_version: Option<String>,
    pub app_version: Option<String>,
    pub created_at: String,
    pub pruned_at: Option<String>,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewLocalConfigBackup<'a> {
    pub id: &'a str,
    pub trigger: &'a str,
    pub status: &'a str,
    pub archive_path: &'a str,
    pub archive_size: u64,
    pub sha256: Option<&'a str>,
    pub included_items: &'a [String],
    pub schema_version: Option<&'a str>,
    pub app_version: Option<&'a str>,
    pub created_at: &'a str,
    pub error_message: Option<&'a str>,
}

pub fn validate_preference_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > MAX_PREF_KEY_LEN
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(MavltBackupError::Validation(format!(
            "preference key '{key}' must be 1..={MAX_PREF_KEY_LEN} ASCII chars matching [a-zA-Z0-9._-]"
        )));
    }
    Ok(())
}

fn serialize_and_validate_pref_value(key: &str, value: &serde_json::Value) -> Result<String> {
    let encoded = serde_json::to_string(value).map_err(|e| {
        MavltBackupError::Validation(format!("failed to encode preference '{key}': {e}"))
    })?;
    if encoded.len() > MAX_PREF_VALUE_BYTES {
        return Err(MavltBackupError::Validation(format!(
            "preference '{key}' exceeds maximum size of {MAX_PREF_VALUE_BYTES} bytes"
        )));
    }
    Ok(encoded)
}

fn row_to_local_backup(r: &rusqlite::Row<'_>) -> rusqlite::Result<LocalConfigBackupRecord> {
    let items_json: String = r.get(6)?;
    let included_items: Vec<String> = serde_json::from_str(&items_json).unwrap_or_default();
    Ok(LocalConfigBackupRecord {
        id: r.get(0)?,
        trigger: r.get(1)?,
        status: r.get(2)?,
        archive_path: r.get(3)?,
        archive_size: r.get(4)?,
        sha256: r.get(5)?,
        included_items,
        schema_version: r.get(7)?,
        app_version: r.get(8)?,
        created_at: r.get(9)?,
        pruned_at: r.get(10)?,
        error_message: r.get(11)?,
    })
}

impl Database {
    // ---- Unified Local User Preferences & Workbench State ----

    pub fn list_user_preferences(&self) -> Result<BTreeMap<String, UserPreferenceRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let mut stmt = conn
            .prepare("SELECT key, value_json, updated_at FROM user_preferences ORDER BY key ASC")?;
        let rows = stmt.query_map([], |r| {
            let key: String = r.get(0)?;
            let raw: String = r.get(1)?;
            let updated_at: String = r.get(2)?;
            let value = serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null);
            Ok(UserPreferenceRecord {
                key,
                value,
                updated_at,
            })
        })?;
        let mut out = BTreeMap::new();
        for row in rows {
            let rec = row?;
            out.insert(rec.key.clone(), rec);
        }
        Ok(out)
    }

    pub fn get_user_preference(&self, key: &str) -> Result<Option<UserPreferenceRecord>> {
        validate_preference_key(key)?;
        let conn = self.conn.lock_unpoisoned();
        let rec = conn
            .query_row(
                "SELECT key, value_json, updated_at FROM user_preferences WHERE key = ?1",
                params![key],
                |r| {
                    let k: String = r.get(0)?;
                    let raw: String = r.get(1)?;
                    let updated_at: String = r.get(2)?;
                    let value = serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null);
                    Ok(UserPreferenceRecord {
                        key: k,
                        value,
                        updated_at,
                    })
                },
            )
            .optional()?;
        Ok(rec)
    }

    pub fn upsert_user_preference(
        &self,
        key: &str,
        value: &serde_json::Value,
    ) -> Result<UserPreferenceRecord> {
        validate_preference_key(key)?;
        let encoded = serialize_and_validate_pref_value(key, value)?;
        let mut conn = self.conn.lock_unpoisoned();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM user_preferences WHERE key = ?1",
                params![key],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !exists {
            let total: i64 =
                tx.query_row("SELECT COUNT(*) FROM user_preferences", [], |r| r.get(0))?;
            if total as usize >= MAX_PREF_KEYS {
                return Err(MavltBackupError::Validation(format!(
                    "maximum preference key limit ({MAX_PREF_KEYS}) reached"
                )));
            }
        }
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO user_preferences (key, value_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET
               value_json = excluded.value_json,
               updated_at = excluded.updated_at",
            params![key, encoded, now],
        )?;
        tx.commit()?;
        Ok(UserPreferenceRecord {
            key: key.to_string(),
            value: value.clone(),
            updated_at: now,
        })
    }

    /// Atomically upserts multiple preference entries in one SQLite transaction.
    /// If `only_if_absent` is true, existing database entries are preserved (used for one-time
    /// migration from legacy browser `localStorage` without clobbering newer DB values).
    pub fn upsert_user_preferences_batch(
        &self,
        entries: &BTreeMap<String, serde_json::Value>,
        only_if_absent: bool,
    ) -> Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut prepared = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            validate_preference_key(k)?;
            let encoded = serialize_and_validate_pref_value(k, v)?;
            prepared.push((k.as_str(), encoded));
        }

        let mut conn = self.conn.lock_unpoisoned();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing_keys: std::collections::HashSet<String> = {
            let mut stmt = tx.prepare("SELECT key FROM user_preferences")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut set = std::collections::HashSet::new();
            for r in rows {
                set.insert(r?);
            }
            set
        };

        let new_keys_count = prepared
            .iter()
            .filter(|(k, _)| !existing_keys.contains(*k))
            .count();
        if existing_keys.len() + new_keys_count > MAX_PREF_KEYS {
            return Err(MavltBackupError::Validation(format!(
                "preference batch would exceed maximum key limit ({MAX_PREF_KEYS})"
            )));
        }

        let now = Utc::now().to_rfc3339();
        let mut written = 0usize;
        for (k, encoded) in prepared {
            if only_if_absent && existing_keys.contains(k) {
                continue;
            }
            tx.execute(
                "INSERT INTO user_preferences (key, value_json, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                   value_json = excluded.value_json,
                   updated_at = excluded.updated_at",
                params![k, encoded, now],
            )?;
            written += 1;
        }
        tx.commit()?;
        Ok(written)
    }

    pub fn delete_user_preference(&self, key: &str) -> Result<bool> {
        validate_preference_key(key)?;
        let conn = self.conn.lock_unpoisoned();
        let n = conn.execute("DELETE FROM user_preferences WHERE key = ?1", params![key])?;
        Ok(n > 0)
    }

    // ---- Local Config Backup Ledger ----

    pub fn record_local_config_backup(&self, rec: &NewLocalConfigBackup<'_>) -> Result<()> {
        let conn = self.conn.lock_unpoisoned();
        let items_json =
            serde_json::to_string(rec.included_items).unwrap_or_else(|_| "[]".to_string());
        let safe_err = rec.error_message.map(|e| sanitize_audit_text(e, 400));
        conn.execute(
            r#"
            INSERT INTO local_config_backups (
                id, trigger, status, archive_path, archive_size, sha256,
                included_items, schema_version, app_version, created_at, error_message
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
            params![
                rec.id,
                rec.trigger,
                rec.status,
                rec.archive_path,
                rec.archive_size.min(i64::MAX as u64) as i64,
                rec.sha256,
                items_json,
                rec.schema_version,
                rec.app_version,
                rec.created_at,
                safe_err,
            ],
        )?;
        Ok(())
    }

    pub fn list_local_config_backups(
        &self,
        limit: usize,
        include_pruned: bool,
    ) -> Result<Vec<LocalConfigBackupRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let sql = if include_pruned {
            "SELECT id, trigger, status, archive_path, archive_size, sha256,
                    included_items, schema_version, app_version, created_at, pruned_at, error_message
             FROM local_config_backups
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?1"
        } else {
            "SELECT id, trigger, status, archive_path, archive_size, sha256,
                    included_items, schema_version, app_version, created_at, pruned_at, error_message
             FROM local_config_backups
             WHERE pruned_at IS NULL
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?1"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params![limit.clamp(1, 500) as i64], row_to_local_backup)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_active_successful_local_backups(&self) -> Result<Vec<LocalConfigBackupRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let mut stmt = conn.prepare(
            "SELECT id, trigger, status, archive_path, archive_size, sha256,
                    included_items, schema_version, app_version, created_at, pruned_at, error_message
             FROM local_config_backups
             WHERE status = 'success' AND pruned_at IS NULL
             ORDER BY created_at DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], row_to_local_backup)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_local_config_backup(&self, id: &str) -> Result<Option<LocalConfigBackupRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let rec = conn
            .query_row(
                "SELECT id, trigger, status, archive_path, archive_size, sha256,
                        included_items, schema_version, app_version, created_at, pruned_at, error_message
                 FROM local_config_backups
                 WHERE id = ?1",
                params![id],
                row_to_local_backup,
            )
            .optional()?;
        Ok(rec)
    }

    pub fn latest_successful_local_config_backup(&self) -> Result<Option<LocalConfigBackupRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let rec = conn
            .query_row(
                "SELECT id, trigger, status, archive_path, archive_size, sha256,
                        included_items, schema_version, app_version, created_at, pruned_at, error_message
                 FROM local_config_backups
                 WHERE status = 'success' AND pruned_at IS NULL
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT 1",
                [],
                row_to_local_backup,
            )
            .optional()?;
        Ok(rec)
    }

    pub fn mark_local_config_backup_pruned(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock_unpoisoned();
        let now = Utc::now().to_rfc3339();
        let n = conn.execute(
            "UPDATE local_config_backups SET pruned_at = ?2 WHERE id = ?1 AND pruned_at IS NULL",
            params![id, now],
        )?;
        Ok(n > 0)
    }

    /// Creates a self-contained, transactionally consistent SQLite snapshot using `VACUUM INTO`.
    /// Safe to run against an active WAL database without copying uncheckpointed `-wal`/`-shm` files.
    pub fn hot_backup_to(&self, dest: &Path) -> Result<()> {
        if dest.exists() {
            return Err(MavltBackupError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "SQLite hot backup target already exists: {}",
                    dest.display()
                ),
            )));
        }
        if let Some(parent) = dest.parent() {
            platform::harden_dir_permissions(parent)?;
        }
        let dest_str = dest.to_str().ok_or_else(|| {
            MavltBackupError::Config(format!(
                "non-UTF8 SQLite backup target path: {}",
                dest.display()
            ))
        })?;
        // Execute `VACUUM INTO` via a dedicated short-lived WAL connection on disk databases so
        // large snapshots never hold `self.conn` and freeze concurrent API/scheduler operations.
        if let Some(ref src_path) = self.db_path {
            let snap_conn = Connection::open(src_path)?;
            snap_conn.busy_timeout(std::time::Duration::from_secs(10))?;
            snap_conn.execute("VACUUM INTO ?1", params![dest_str])?;
        } else {
            let conn = self.conn.lock_unpoisoned();
            conn.execute("VACUUM INTO ?1", params![dest_str])?;
        }
        platform::harden_file_permissions(dest)?;
        Ok(())
    }
}
