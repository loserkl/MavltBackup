//! Known-hosts ledger, audit log, secret/SSH-key bindings, key versions, and mount identities.

use super::*;

impl Database {
    pub fn upsert_known_host(
        &self,
        host: &str,
        port: u16,
        key_type: &str,
        key_b64: &str,
        fingerprint: &str,
    ) -> Result<()> {
        let conn = self.conn.lock_unpoisoned();
        let host_lc = host.trim().to_ascii_lowercase();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            r#"
            INSERT INTO known_hosts (host, port, key_type, fingerprint_sha256, public_key_b64, first_seen_at, last_seen_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
            ON CONFLICT(host, port, key_type) DO UPDATE SET
                fingerprint_sha256 = excluded.fingerprint_sha256,
                public_key_b64 = excluded.public_key_b64,
                last_seen_at = excluded.last_seen_at
            "#,
            params![host_lc, port as i64, key_type, fingerprint, key_b64, now],
        )?;
        Ok(())
    }

    pub fn touch_known_host(
        &self,
        host: &str,
        port: u16,
        key_type: &str,
        key_b64: &str,
        fingerprint: &str,
    ) -> Result<()> {
        self.upsert_known_host(host, port, key_type, key_b64, fingerprint)
    }

    pub fn get_known_hosts(&self, host: &str, port: u16) -> Result<Vec<KnownHostRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let host_lc = host.trim().to_ascii_lowercase();
        let mut stmt = conn.prepare(
            "SELECT host, port, key_type, fingerprint_sha256, public_key_b64, first_seen_at, last_seen_at FROM known_hosts WHERE lower(host) = ?1 AND port = ?2",
        )?;
        let rows = stmt.query_map(params![host_lc, port as i64], |r| {
            Ok(KnownHostRecord {
                host: r.get(0)?,
                port: r.get::<_, i64>(1)? as u16,
                key_type: r.get(2)?,
                fingerprint_sha256: r.get(3)?,
                public_key_b64: r.get(4)?,
                first_seen_at: r.get(5)?,
                last_seen_at: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_known_hosts(&self) -> Result<Vec<KnownHostRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let mut stmt = conn.prepare(
            "SELECT host, port, key_type, fingerprint_sha256, public_key_b64, first_seen_at, last_seen_at FROM known_hosts ORDER BY host ASC, port ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(KnownHostRecord {
                host: r.get(0)?,
                port: r.get::<_, i64>(1)? as u16,
                key_type: r.get(2)?,
                fingerprint_sha256: r.get(3)?,
                public_key_b64: r.get(4)?,
                first_seen_at: r.get(5)?,
                last_seen_at: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_known_host(&self, host: &str, port: u16) -> Result<usize> {
        let conn = self.conn.lock_unpoisoned();
        let host_lc = host.trim().to_ascii_lowercase();
        let n = conn.execute(
            "DELETE FROM known_hosts WHERE lower(host) = ?1 AND port = ?2",
            params![host_lc, port as i64],
        )?;
        Ok(n)
    }

    /// Writes a redacted security audit record (actor, timestamp, target, action, result).
    /// Strips credentials, raw command payloads, tokens, and excessive detail automatically.
    pub fn record_audit(
        &self,
        actor: &str,
        auth_method: &str,
        action: &str,
        target: &str,
        result: &str,
        detail: Option<&str>,
    ) -> Result<i64> {
        let conn = self.conn.lock_unpoisoned();
        let now = Utc::now().to_rfc3339();
        let safe_target = sanitize_audit_text(target, 160);
        let safe_detail = detail.map(|d| sanitize_audit_text(d, 300));
        conn.execute(
            "INSERT INTO audit_logs (timestamp, actor, auth_method, action, target, result, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                now,
                actor,
                auth_method,
                action,
                safe_target,
                result,
                safe_detail
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditLogRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, actor, auth_method, action, target, result, detail
             FROM audit_logs ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 500) as i64], |r| {
            Ok(AuditLogRecord {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                actor: r.get(2)?,
                auth_method: r.get(3)?,
                action: r.get(4)?,
                target: r.get(5)?,
                result: r.get(6)?,
                detail: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_notification_history(&self, limit: usize) -> Result<Vec<AuditLogRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, actor, auth_method, action, target, result, detail
             FROM audit_logs
             WHERE action LIKE 'notify.%'
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 100) as i64], |r| {
            Ok(AuditLogRecord {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                actor: r.get(2)?,
                auth_method: r.get(3)?,
                action: r.get(4)?,
                target: r.get(5)?,
                result: r.get(6)?,
                detail: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_secret_binding(
        &self,
        name: &str,
        purpose: &str,
        allowed_hosts: &[String],
    ) -> Result<()> {
        let conn = self.conn.lock_unpoisoned();
        let now = Utc::now().to_rfc3339();
        let normalized: Vec<String> = allowed_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let json = serde_json::to_string(&normalized).unwrap_or_else(|_| "[]".into());
        conn.execute(
            "INSERT INTO secret_bindings (name, purpose, allowed_hosts_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET
               purpose = excluded.purpose,
               allowed_hosts_json = excluded.allowed_hosts_json,
               updated_at = excluded.updated_at",
            params![name, purpose, json, now],
        )?;
        Ok(())
    }

    pub fn get_secret_binding(&self, name: &str) -> Result<Option<SecretBindingRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let row = conn
            .query_row(
                "SELECT name, purpose, allowed_hosts_json, updated_at FROM secret_bindings WHERE name = ?1",
                params![name],
                |r| {
                    let allowed_hosts = parse_binding_hosts(r, 2)?;
                    Ok(SecretBindingRecord {
                        name: r.get(0)?,
                        purpose: r.get(1)?,
                        allowed_hosts,
                        updated_at: r.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_secret_bindings(&self) -> Result<Vec<SecretBindingRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let mut stmt = conn.prepare(
            "SELECT name, purpose, allowed_hosts_json, updated_at FROM secret_bindings ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let allowed_hosts = parse_binding_hosts(r, 2)?;
            Ok(SecretBindingRecord {
                name: r.get(0)?,
                purpose: r.get(1)?,
                allowed_hosts,
                updated_at: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_secret_binding(&self, name: &str) -> Result<()> {
        let conn = self.conn.lock_unpoisoned();
        conn.execute("DELETE FROM secret_bindings WHERE name = ?1", params![name])?;
        Ok(())
    }

    pub fn upsert_ssh_key_binding(
        &self,
        key_path_norm: &str,
        display_path: &str,
        purpose: &str,
        allowed_hosts: &[String],
    ) -> Result<()> {
        let conn = self.conn.lock_unpoisoned();
        let now = Utc::now().to_rfc3339();
        let normalized: Vec<String> = allowed_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let json = serde_json::to_string(&normalized).unwrap_or_else(|_| "[]".into());
        conn.execute(
            "INSERT INTO ssh_key_bindings (key_path_norm, display_path, purpose, allowed_hosts_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(key_path_norm) DO UPDATE SET
               display_path = excluded.display_path,
               purpose = excluded.purpose,
               allowed_hosts_json = excluded.allowed_hosts_json,
               updated_at = excluded.updated_at",
            params![key_path_norm, display_path, purpose, json, now],
        )?;
        Ok(())
    }

    pub fn get_ssh_key_binding(&self, key_path_norm: &str) -> Result<Option<SshKeyBindingRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let row = conn
            .query_row(
                "SELECT key_path_norm, display_path, purpose, allowed_hosts_json, updated_at FROM ssh_key_bindings WHERE key_path_norm = ?1",
                params![key_path_norm],
                |r| {
                    let allowed_hosts = parse_binding_hosts(r, 3)?;
                    Ok(SshKeyBindingRecord {
                        key_path_norm: r.get(0)?,
                        display_path: r.get(1)?,
                        purpose: r.get(2)?,
                        allowed_hosts,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_ssh_key_bindings(&self) -> Result<Vec<SshKeyBindingRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let mut stmt = conn.prepare(
            "SELECT key_path_norm, display_path, purpose, allowed_hosts_json, updated_at FROM ssh_key_bindings WHERE purpose != 'revoked' ORDER BY display_path ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let allowed_hosts = parse_binding_hosts(r, 3)?;
            Ok(SshKeyBindingRecord {
                key_path_norm: r.get(0)?,
                display_path: r.get(1)?,
                purpose: r.get(2)?,
                allowed_hosts,
                updated_at: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// An explicit revocation must survive restarts, even for a legacy configuration
    /// that previously used this key without an explicit binding.
    pub fn revoke_ssh_key_binding(&self, key_path_norm: &str) -> Result<()> {
        self.upsert_ssh_key_binding(key_path_norm, key_path_norm, "revoked", &[])
    }

    pub fn next_backup_key_version(&self, key_family: &str) -> Result<u32> {
        let conn = self.conn.lock_unpoisoned();
        let max_v: Option<i64> = conn
            .query_row(
                "SELECT MAX(version) FROM backup_key_versions WHERE key_family = ?1",
                params![key_family],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok((max_v.unwrap_or(0) as u32).saturating_add(1))
    }

    pub fn record_backup_key_version(
        &self,
        key_family: &str,
        version: u32,
        secret_name: &str,
        secret_ref: &str,
        key_fingerprint: &str,
    ) -> Result<()> {
        let mut conn = self.conn.lock_unpoisoned();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "UPDATE backup_key_versions SET status = 'retired' WHERE key_family = ?1 AND status = 'active'",
            params![key_family],
        )?;
        tx.execute(
            "INSERT INTO backup_key_versions (key_family, version, secret_name, secret_ref, key_fingerprint, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6)",
            params![key_family, version as i64, secret_name, secret_ref, key_fingerprint, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_backup_key_versions(
        &self,
        key_family: Option<&str>,
    ) -> Result<Vec<BackupKeyVersionRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let mut out = Vec::new();
        if let Some(fam) = key_family {
            let mut stmt = conn.prepare(
                "SELECT key_family, version, secret_name, secret_ref, key_fingerprint, status, created_at
                 FROM backup_key_versions WHERE key_family = ?1 ORDER BY version DESC",
            )?;
            let rows = stmt.query_map(params![fam], row_to_key_ver)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT key_family, version, secret_name, secret_ref, key_fingerprint, status, created_at
                 FROM backup_key_versions ORDER BY key_family ASC, version DESC",
            )?;
            let rows = stmt.query_map([], row_to_key_ver)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn is_backup_key_secret_name(&self, name: &str) -> Result<bool> {
        let conn = self.conn.lock_unpoisoned();
        let cnt: i64 = conn.query_row(
            "SELECT COUNT(*) FROM backup_key_versions WHERE secret_name = ?1 OR key_family = ?1",
            params![name],
            |r| r.get(0),
        )?;
        if cnt > 0 {
            return Ok(true);
        }
        let purpose: Option<String> = conn
            .query_row(
                "SELECT purpose FROM secret_bindings WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()?;
        Ok(purpose
            .as_deref()
            .map(|p| p.eq_ignore_ascii_case("backup_encryption"))
            .unwrap_or(false))
    }

    /// Returns how many active or trashed encrypted backups reference this key name/ref/fingerprint,
    /// OR have unknown key provenance (`encrypted = 1 AND encryption_key_version IS NULL`).
    pub fn count_protected_transfers_for_key(&self, secret_name: &str) -> Result<(usize, usize)> {
        let conn = self.conn.lock_unpoisoned();
        let ver_fp: Option<String> = conn
            .query_row(
                "SELECT key_fingerprint FROM backup_key_versions WHERE secret_name = ?1",
                params![secret_name],
                |r| r.get(0),
            )
            .optional()?;
        let vault_ref = format!("vault:{secret_name}");
        let keyring_ref = format!("keyring:{secret_name}");
        let direct_cnt: i64 = conn.query_row(
            r#"
            SELECT COUNT(*) FROM transfers
            WHERE status IN ('downloaded', 'trashed') AND pruned_at IS NULL AND encrypted = 1
              AND (encryption_key_ref IN (?1, ?2, ?3) OR (?4 IS NOT NULL AND encryption_key_version = ?4))
            "#,
            params![secret_name, vault_ref, keyring_ref, ver_fp],
            |r| r.get(0),
        )?;
        let unknown_cnt: i64 = conn.query_row(
            r#"
            SELECT COUNT(*) FROM transfers
            WHERE status IN ('downloaded', 'trashed') AND pruned_at IS NULL AND encrypted = 1
              AND (encryption_key_version IS NULL OR encryption_key_version = '')
              AND (encryption_key_ref IS NULL OR encryption_key_ref = '')
            "#,
            [],
            |r| r.get(0),
        )?;
        Ok((direct_cnt.max(0) as usize, unknown_cnt.max(0) as usize))
    }

    // ---- Destination Volume Identity Guard ----

    pub fn get_destination_identity(
        &self,
        job_id: &str,
    ) -> Result<Option<DestinationIdentityRecord>> {
        let conn = self.conn.lock_unpoisoned();
        let rec = conn
            .query_row(
                "SELECT job_id, canonical_dir, volume_marker, device_id, updated_at FROM destination_identities WHERE job_id = ?1",
                params![job_id],
                |r| {
                    Ok(DestinationIdentityRecord {
                        job_id: r.get(0)?,
                        canonical_dir: r.get(1)?,
                        volume_marker: r.get(2)?,
                        device_id: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(rec)
    }

    pub fn upsert_destination_identity(
        &self,
        job_id: &str,
        canonical_dir: &str,
        volume_marker: &str,
        device_id: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock_unpoisoned();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO destination_identities (job_id, canonical_dir, volume_marker, device_id, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(job_id) DO UPDATE SET
               canonical_dir = excluded.canonical_dir,
               volume_marker = excluded.volume_marker,
               device_id = excluded.device_id,
               updated_at = excluded.updated_at",
            params![job_id, canonical_dir, volume_marker, device_id, now],
        )?;
        Ok(())
    }

    // ---- Recovery Drills ----
}
