//! Integration test suite: `encryption_crypto`.

mod common;
use common::*;

// ===========================================================================
// Phase 2 Security Acceptance Suite (A1-A5 + Group B)
// ===========================================================================

#[tokio::test]
async fn test_preserve_encryption_content_bound_stepup_concurrency_and_reload_guard() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let payload = b"PHASE2-A1-SECRET-SQL-DUMP-PLAINTEXT-CANARY";
    let now = Utc::now().timestamp() as u64;
    write_file_with_mtime(&remote_root.join("backups/db.sql.gz"), payload, now - 10);

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(111),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();

    // Generate and bind backup encryption recovery key
    let rk = mavltbackup::security::backup_crypto::BackupRecoveryKey::generate();
    secrets
        .set("bk-a1", &SecretString::new(rk.to_recovery_string()), true)
        .unwrap();
    db.upsert_secret_binding("bk-a1", "backup_encryption", &[])
        .unwrap();
    db.record_backup_key_version("bk-a1", 1, "bk-a1", "vault:bk-a1", &rk.key_fingerprint())
        .unwrap();

    let mut job = base_job("a1-enc-job", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.destination.encrypt_local = true;
    job.destination.encryption_key_ref = Some("vault:bk-a1".into());
    job.retention.enabled = true;
    job.retention.keep_days = 14;
    job.retention.min_keep_count = 3;
    cfg.jobs.push(job.clone());
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, shared_cfg, _admin_auth, _security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-phase2-a1", TEST_ADMIN_PWD).await;

    // 1. Inspect GET /api/jobs: exposes config_hash & encryption status, NEVER exposes raw key material!
    let jobs_list: serde_json::Value = sess
        .get("/api/jobs")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let jobs_text = jobs_list.to_string();
    assert!(
        !jobs_text.contains(&rk.to_recovery_string()),
        "API must never leak recovery key material"
    );
    assert_eq!(jobs_list[0]["effective_encryption"]["saved_enabled"], true);
    assert_eq!(
        jobs_list[0]["effective_encryption"]["effective_ready"],
        true
    );
    let hash_v1 = jobs_list[0]["config_hash"].as_str().unwrap().to_string();

    // 2. Rename-only save via Web API: requires NO extra step-up and preserves encryption!
    let mut rename_payload = serde_json::to_value(&job).unwrap();
    rename_payload["name"] = serde_json::json!("A1 Renamed Encrypted Job");
    rename_payload["expected_config_hash"] = serde_json::json!(hash_v1);
    let rename_resp = sess
        .post("/api/jobs")
        .json(&rename_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(rename_resp.status(), reqwest::StatusCode::OK);
    let hash_v2 = rename_resp.json::<serde_json::Value>().await.unwrap()["config_hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(hash_v1, hash_v2);

    // 3. Legacy-client request OMITTING encrypt_local & encryption_key_ref: MUST preserve encryption!
    let mut legacy_payload = serde_json::to_value(&job).unwrap();
    legacy_payload["name"] = serde_json::json!("A1 Legacy Client Save");
    legacy_payload["expected_config_hash"] = serde_json::json!(hash_v2);
    legacy_payload["destination"]
        .as_object_mut()
        .unwrap()
        .remove("encrypt_local");
    legacy_payload["destination"]
        .as_object_mut()
        .unwrap()
        .remove("encryption_key_ref");
    let legacy_resp = sess
        .post("/api/jobs")
        .json(&legacy_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_resp.status(), reqwest::StatusCode::OK);
    let hash_v3 = legacy_resp.json::<serde_json::Value>().await.unwrap()["config_hash"]
        .as_str()
        .unwrap()
        .to_string();
    {
        let cur = shared_cfg.read().unwrap();
        assert!(
            cur.jobs[0].destination.encrypt_local,
            "omitted encrypt_local must preserve true"
        );
        assert_eq!(
            cur.jobs[0].destination.encryption_key_ref.as_deref(),
            Some("vault:bk-a1")
        );
    }

    // 4. Optimistic concurrency conflict: stale expected_config_hash MUST return 409 Conflict!
    let mut stale_payload = serde_json::to_value(&job).unwrap();
    stale_payload["name"] = serde_json::json!("Stale Overwrite Attempt");
    stale_payload["expected_config_hash"] = serde_json::json!(hash_v1);
    let conflict_resp = sess
        .post("/api/jobs")
        .json(&stale_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), reqwest::StatusCode::CONFLICT);
    assert_eq!(
        shared_cfg.read().unwrap().jobs[0].name,
        "A1 Legacy Client Save"
    );

    // 5. Quick PATCH lowering min_keep_count requires content-bound step-up!
    let patch_403 = sess
        .post("/api/jobs/a1-enc-job/patch")
        .json(&serde_json::json!({ "min_keep_count": 1, "expected_config_hash": hash_v3 }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_403.status(), reqwest::StatusCode::FORBIDDEN);
    let step_tok_patch = sess.step_up_from_403(TEST_ADMIN_PWD, patch_403).await;
    // Replay that step-up token with DIFFERENT content (min_keep_count=0 instead of 1) -> MUST BE REJECTED!
    let replay_diff_resp = sess
        .post("/api/jobs/a1-enc-job/patch")
        .header("X-MavltBackup-StepUp", &step_tok_patch)
        .json(&serde_json::json!({ "min_keep_count": 0, "expected_config_hash": hash_v3 }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        replay_diff_resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "content-bound step-up must reject modified change payload"
    );
    // Config remained untouched on refusal!
    assert_eq!(
        shared_cfg.read().unwrap().jobs[0].retention.min_keep_count,
        3
    );

    // 6. Attempting to disable encryption via full POST requires content-bound step-up; refused leaves config unchanged!
    let mut disable_enc = serde_json::to_value(&shared_cfg.read().unwrap().jobs[0]).unwrap();
    disable_enc["destination"]["encrypt_local"] = serde_json::json!(false);
    disable_enc["expected_config_hash"] = serde_json::json!(hash_v3);
    let disable_403 = sess
        .post("/api/jobs")
        .json(&disable_enc)
        .send()
        .await
        .unwrap();
    assert_eq!(disable_403.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(shared_cfg.read().unwrap().jobs[0].destination.encrypt_local);

    // 7. Distinct action separation: secret.set step-up token MUST NOT authorize secret.delete!
    let set_tok = sess.step_up(TEST_ADMIN_PWD, "secret.set", "bk-a1").await;
    let del_attempt = sess
        .delete("/api/secrets/bk-a1")
        .header("X-MavltBackup-StepUp", &set_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(del_attempt.status(), reqwest::StatusCode::FORBIDDEN);

    // 8. Reload from saved config.toml (simulating restart) and run job -> ONLY ciphertext produced!
    web_srv.abort();
    let reloaded_cfg = AppConfig::load(&cfg_path).unwrap();
    assert!(reloaded_cfg.jobs[0].destination.encrypt_local);
    let run_res = runner
        .run_job(
            &reloaded_cfg,
            &reloaded_cfg.jobs[0],
            "manual",
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(run_res.status, "success");
    assert_eq!(run_res.files_downloaded, 1);

    let files: Vec<PathBuf> = fs::read_dir(&local_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file() && !p.file_name().unwrap().to_string_lossy().starts_with('.'))
        .collect();
    let enc_file = files
        .iter()
        .find(|p| p.to_string_lossy().ends_with(".mvbenc"))
        .expect("encrypted .mvbenc output must exist");
    assert!(
        !local_dir.join("db.sql.gz").exists(),
        "plaintext db.sql.gz must never exist for encrypted job"
    );
    let enc_bytes = fs::read(enc_file).unwrap();
    assert!(!enc_bytes.windows(payload.len()).any(|w| w == payload));

    ssh_srv.abort();
}

#[tokio::test]
async fn test_zero_plaintext_streaming_crypto_dedup_key_rotation_and_protection() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let payload_v1: Vec<u8> = (0..(96 * 1024 + 13))
        .map(|i| ((i * 37 + 11) % 251) as u8)
        .collect();
    let payload_v2: Vec<u8> = (0..(96 * 1024 + 29))
        .map(|i| ((i * 53 + 7) % 251) as u8)
        .collect();
    let now = Utc::now().timestamp() as u64;
    write_file_with_mtime(
        &remote_root.join("backups/app-v1.sql.gz"),
        &payload_v1,
        now - 60,
    );

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(112),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();
    cfg.save_atomic(&cfg_path).unwrap();

    // Initialize admin auth via CLI for CLI backup-key tests
    let bin = env!("CARGO_BIN_EXE_mavltbackup");
    let run_cli = |args: &[&str], stdin_data: &str| {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.arg("--admin-password-stdin")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().expect("spawn cli");
        let body = stdin_data.to_string();
        if let Some(mut stdin) = child.stdin.take() {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(body.as_bytes()).await;
                let _ = stdin.shutdown().await;
            });
        }
        child
    };
    let init_out = run_cli(
        &["--config", cfg_path.to_str().unwrap(), "admin", "init"],
        &format!("{TEST_ADMIN_PWD}\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(init_out.status.success());

    // 1. CLI `backup-key generate --name bk-main` succeeds; SECOND generate with SAME name REFUSES overwrite!
    let gen1 = run_cli(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "backup-key",
            "generate",
            "--name",
            "bk-main",
            "--vault",
        ],
        &format!("{TEST_ADMIN_PWD}\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        gen1.status.success(),
        "gen1 stderr: {}",
        String::from_utf8_lossy(&gen1.stderr)
    );
    let key_v1_str = String::from_utf8_lossy(&gen1.stdout)
        .lines()
        .find_map(|l| {
            l.split("MVB-RK1-")
                .nth(1)
                .map(|r| format!("MVB-RK1-{}", r.split_whitespace().next().unwrap_or("")))
        })
        .expect("must output MVB-RK1 key");

    let gen1_dup = run_cli(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "backup-key",
            "generate",
            "--name",
            "bk-main",
            "--vault",
        ],
        &format!("{TEST_ADMIN_PWD}\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        !gen1_dup.status.success(),
        "duplicate backup-key generate must refuse overwrite!"
    );

    // Helper: assert ZERO plaintext backup files or leftover .part files exist in local_dir
    let assert_no_plaintext = |dir: &Path, needle: &[u8]| {
        if !dir.exists() {
            return;
        }
        for ent in fs::read_dir(dir).unwrap().flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if name.starts_with(".mavltbackup-")
                || name.ends_with(".sha256")
                || name.ends_with(".mvbenc")
                || name.ends_with(".mavltbackup.reconcile.json")
            {
                let raw = fs::read(&p).unwrap();
                assert!(
                    !raw.windows(64).any(|w| w == &needle[..64]),
                    "file leaked plaintext: {name}"
                );
                continue;
            }
            panic!(
                "unexpected plaintext or temp file left on disk: {}",
                p.display()
            );
        }
    };

    let mut job = base_job("a2-stream", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.destination.encrypt_local = true;
    job.destination.encryption_key_ref = Some("vault:nonexistent-key".into());
    job.retry.max_retries = 0;
    job.retention.enabled = true;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 0;

    // 2. Missing / unavailable encryption key: fails BEFORE touching disk, ZERO plaintext created!
    let miss_key_run = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(miss_key_run.status, "failed");
    assert!(
        miss_key_run.retention.is_none(),
        "retention must be suspended on key error"
    );
    assert_no_plaintext(&local_dir, &payload_v1);

    // 3. Pre-cancelled token: fails/cancels with ZERO plaintext left behind!
    job.destination.encryption_key_ref = Some("vault:bk-main".into());
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    let cancel_run = runner.run_job(&cfg, &job, "manual", pre_cancel).await;
    assert!(
        matches!(
            cancel_run,
            Err(mavltbackup::error::MavltBackupError::Cancelled)
        ) || matches!(cancel_run, Ok(ref r) if r.status == "cancelled"),
        "expected cancellation result, got {cancel_run:?}"
    );
    assert_no_plaintext(&local_dir, &payload_v1);

    // 4. Ledger failure during encrypted run: NO plaintext on disk, retention blocked!
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TRIGGER fail_a2_insert BEFORE INSERT ON transfers BEGIN SELECT RAISE(ABORT, 'simulated ledger failure'); END;",
            )
            .unwrap();
    }
    let ledger_fail = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_ne!(ledger_fail.status, "success");
    assert!(
        ledger_fail.retention.is_none(),
        "ledger failure must suspend retention"
    );
    assert_no_plaintext(&local_dir, &payload_v1);
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        raw_conn
            .execute_batch("DROP TRIGGER fail_a2_insert;")
            .unwrap();
    }
    // Clean only the unrecorded landed .mvbenc/.sha256/.reconcile.json from the simulated crash
    // while keeping the `.mavltbackup-dest-id` volume marker intact!
    if let Ok(rd) = fs::read_dir(&local_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.file_name().and_then(|n| n.to_str())
                != Some(mavltbackup::engine::transfer::DEST_VOLUME_MARKER_FILE)
            {
                let _ = fs::remove_file(&p);
            }
        }
    }

    // 5. Normal encrypted run with v1 key: produces ONLY .mvbenc, records distinct local_size & key version!
    let r1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r1.status, "success", "err={:?}", r1.error_message);
    assert_eq!(r1.files_downloaded, 1);
    assert_no_plaintext(&local_dir, &payload_v1);

    let active_v1 = db.list_active_backups_for_job(&job.id).unwrap();
    assert_eq!(active_v1.len(), 1);
    assert!(active_v1[0].encrypted);
    assert_ne!(active_v1[0].local_size, active_v1[0].remote_size);
    assert_eq!(active_v1[0].remote_size, payload_v1.len() as i64);
    assert_eq!(
        active_v1[0].encryption_key_ref.as_deref(),
        Some("vault:bk-main")
    );
    let enc_v1_path = PathBuf::from(&active_v1[0].local_path);
    assert!(mavltbackup::security::backup_crypto::is_encrypted_backup_file(&enc_v1_path).unwrap());

    // 6. Second consecutive run on SAME remote source -> MUST SKIP (files_downloaded=0, files_skipped=1)!
    let r1_skip = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r1_skip.status, "success");
    assert_eq!(r1_skip.files_downloaded, 0);
    assert_eq!(r1_skip.files_skipped, 1);

    // 7. Legacy plaintext file recorded in ledger MUST NOT satisfy encrypted policy & migration preview reports it without deleting!
    let legacy_plain_path = local_dir.join("legacy-plain.sql.gz");
    fs::write(&legacy_plain_path, b"legacy-plaintext-data").unwrap();
    let leg_sha = hex::encode(Sha256::digest(b"legacy-plaintext-data"));
    db.record_transfer(&mavltbackup::storage::db::NewTransfer {
        run_id: "seed-legacy-plain",
        job_id: &job.id,
        remote_path: "/backups/legacy-plain.sql.gz",
        remote_size: 21,
        remote_mtime: (now - 120) as i64,
        local_path: &legacy_plain_path.display().to_string(),
        sha256: Some(&leg_sha),
        status: "downloaded",
        bytes_transferred: 21,
        duration_ms: 1,
        verified_remote_checksum: false,
        error_message: None,
        source_identity: active_v1[0].source_identity.as_deref(),
    })
    .unwrap();
    cfg.jobs.push(job.clone());
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, _shared_cfg, _admin_auth, _security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        None, // already initialized via CLI!
    )
    .await;
    let sess = TestWebSession::login(&base, "page-phase2-a2", TEST_ADMIN_PWD).await;

    let mig_prev: serde_json::Value = sess
        .post("/api/jobs/a2-stream/encryption-migration-preview")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mig_prev["legacy_plaintext_count"], 1);
    assert_eq!(mig_prev["auto_delete_disabled"], true);
    assert_eq!(mig_prev["items"][0]["size"], 21);
    assert_eq!(mig_prev["items"][0]["exists"], true);
    assert_eq!(
        mig_prev["items"][0]["local_path"],
        legacy_plain_path.display().to_string()
    );
    let console_preview: serde_json::Value = sess
        .post("/api/jobs/a2-stream/encryption-migration-preview")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(console_preview, mig_prev);
    assert!(
        legacy_plain_path.exists(),
        "migration preview must NEVER delete legacy plaintext"
    );

    // 8. CLI `backup-key rotate --name bk-main`: creates new versioned key without overwriting bk-main!
    let rot = run_cli(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "backup-key",
            "rotate",
            "--name",
            "bk-main",
            "--vault",
        ],
        &format!("{TEST_ADMIN_PWD}\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        rot.status.success(),
        "rotate stderr: {}",
        String::from_utf8_lossy(&rot.stderr)
    );
    let rot_out = String::from_utf8_lossy(&rot.stdout);
    let key_v2_str = rot_out
        .lines()
        .find_map(|l| {
            l.split("MVB-RK1-")
                .nth(1)
                .map(|r| format!("MVB-RK1-{}", r.split_whitespace().next().unwrap_or("")))
        })
        .expect("rotate must output new MVB-RK1 key");
    assert_ne!(key_v1_str, key_v2_str);
    assert!(
        rot_out.contains("bk-main-v2"),
        "rotated key name should be bk-main-v2: {rot_out}"
    );

    // 9. Deleting OR overwriting bk-main via Web API MUST BE BLOCKED while v1 ciphertext exists!
    let del_403 = sess.delete("/api/secrets/bk-main").send().await.unwrap();
    let del_tok = sess.step_up_from_403(TEST_ADMIN_PWD, del_403).await;
    let del_blocked = sess
        .delete("/api/secrets/bk-main")
        .header("X-MavltBackup-StepUp", &del_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(
        del_blocked.status(),
        reqwest::StatusCode::CONFLICT,
        "must block deleting backup key still referenced by historical ciphertext"
    );

    let set_attempt = sess
        .post("/api/secrets")
        .json(&serde_json::json!({
            "name": "bk-main",
            "value": "overwrite-attempt",
            "prefer_vault": true,
            "purpose": "backup_encryption"
        }))
        .send()
        .await
        .unwrap();
    let set_blocked = if set_attempt.status() == reqwest::StatusCode::FORBIDDEN {
        let set_tok = sess.step_up_from_403(TEST_ADMIN_PWD, set_attempt).await;
        sess.post("/api/secrets")
            .header("X-MavltBackup-StepUp", &set_tok)
            .json(&serde_json::json!({
                "name": "bk-main",
                "value": "overwrite-attempt",
                "prefer_vault": true,
                "purpose": "backup_encryption"
            }))
            .send()
            .await
            .unwrap()
    } else {
        set_attempt
    };
    assert_eq!(
        set_blocked.status(),
        reqwest::StatusCode::CONFLICT,
        "must block overwriting backup key via generic secret set"
    );

    // 10. Download v2 file using rotated key bk-main-v2
    write_file_with_mtime(
        &remote_root.join("backups/app-v2.sql.gz"),
        &payload_v2,
        now - 5,
    );
    job.destination.encryption_key_ref = Some("vault:bk-main-v2".into());
    let r2 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r2.status, "success", "err={:?}", r2.error_message);
    assert_eq!(r2.files_downloaded, 1);
    let active_all = db.list_active_backups_for_job(&job.id).unwrap();
    let enc_v2_path = PathBuf::from(
        &active_all
            .iter()
            .find(|t| t.remote_path.ends_with("app-v2.sql.gz"))
            .unwrap()
            .local_path,
    );

    // 11. Offline recovery in a BRAND-NEW EMPTY temp directory: BOTH v1 and v2 decrypt bit-for-bit!
    let empty_recovery_dir = TempDir::new().unwrap();
    let rk1 = mavltbackup::security::backup_crypto::BackupRecoveryKey::parse(&key_v1_str).unwrap();
    let rk2 = mavltbackup::security::backup_crypto::BackupRecoveryKey::parse(&key_v2_str).unwrap();

    let out_v1 = empty_recovery_dir.path().join("restored-v1.sql.gz");
    let out_v2 = empty_recovery_dir.path().join("restored-v2.sql.gz");
    mavltbackup::security::backup_crypto::decrypt_backup_file(&enc_v1_path, &out_v1, &rk1).unwrap();
    mavltbackup::security::backup_crypto::decrypt_backup_file(&enc_v2_path, &out_v2, &rk2).unwrap();
    assert_eq!(fs::read(&out_v1).unwrap(), payload_v1);
    assert_eq!(fs::read(&out_v2).unwrap(), payload_v2);

    // Wrong key & existing-target overwrite protection in offline recovery
    let wrong_out = empty_recovery_dir.path().join("wrong.out");
    assert!(mavltbackup::security::backup_crypto::decrypt_backup_file(
        &enc_v1_path,
        &wrong_out,
        &rk2
    )
    .is_err());
    assert!(!wrong_out.exists());
    assert!(
        mavltbackup::security::backup_crypto::decrypt_backup_file(&enc_v1_path, &out_v1, &rk1)
            .is_err()
    );

    web_srv.abort();
    ssh_srv.abort();
}
