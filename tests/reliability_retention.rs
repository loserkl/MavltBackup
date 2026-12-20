//! Integration test suite: `reliability_retention`.

mod common;
use common::*;

// ---------------------------------------------------------------------------
// P0-01: Zero-Match Guard Preserves Historical Backups, Sidecars, Stale Parts & Alerts
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_zero_match_preserves_history_and_notifications() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(remote_root.join("empty_dir")).unwrap();
    fs::create_dir_all(&local_dir).unwrap();

    let now = Utc::now().timestamp() as u64;
    let payload_ok = b"valid-current-backup-data";
    write_file_with_mtime(
        &remote_root.join("backups/valid.sql.gz"),
        payload_ok,
        now - 60,
    );
    write_file_with_mtime(
        &remote_root.join("old_only/ancient.sql.gz"),
        b"too-old-data",
        now - 20 * 86_400,
    );

    // Local webhook capture
    type CapturedHooks = Arc<StdMutex<Vec<String>>>;
    let hooks: CapturedHooks = Arc::new(StdMutex::new(Vec::new()));
    let hooks_c = hooks.clone();
    let hook_app = Router::new()
        .route(
            "/hook",
            post(
                |AxumState(store): AxumState<CapturedHooks>, body: String| async move {
                    store.lock().unwrap().push(body);
                    "ok"
                },
            ),
        )
        .with_state(hooks_c);
    let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_port = hook_listener.local_addr().unwrap().port();
    let hook_srv = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, hook_app).await;
    });

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(21),
        0,
    )
    .await;

    let (mut cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();
    cfg.notifications.push(NotificationConfig {
        name: "p01-hook".into(),
        enabled: true,
        kind: NotificationKind::Generic,
        url: format!("http://127.0.0.1:{hook_port}/hook"),
        url_secret_ref: None,
        secret_ref: None,
        on_failure: true,
        on_recovery: true,
        on_success: false,
        on_retention_error: true,
        on_server_attack: true,
        on_server_anomaly: true,
        timeout_secs: 5,
        custom_headers: Default::default(),
        allow_private_target: true,
        include_details: true,
    });

    let mut job = base_job("p01-zero-match", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.retention.enabled = true;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 0; // aggressive so retention WOULD delete expired files if triggered!
    job.retry.max_retries = 0;

    // Seed initial successful backup so last_success_at is recorded
    let init = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(init.status, "success");
    let orig_last_success = db
        .get_job_state(&job.id)
        .unwrap()
        .unwrap()
        .last_success_at
        .clone();
    assert!(orig_last_success.is_some());

    // Pre-seed expired backup + .sha256 + expired .part/.part.meta
    let old_file = local_dir.join("expired.sql.gz");
    let old_sha = local_dir.join("expired.sql.gz.sha256");
    let stale_part = local_dir.join(".stale.sql.gz.mavltbackup.part");
    let stale_meta = local_dir.join(".stale.sql.gz.mavltbackup.part.meta");
    write_file_with_mtime(&old_file, b"expired-backup", now - 30 * 86_400);
    write_file_with_mtime(&old_sha, b"deadbeef  expired.sql.gz\n", now - 30 * 86_400);
    write_file_with_mtime(&stale_part, b"partial-bytes", now - 48 * 3600);
    write_file_with_mtime(&stale_meta, b"{}", now - 48 * 3600);

    db.record_transfer(&mavltbackup::storage::db::NewTransfer {
        run_id: "seed-old",
        job_id: &job.id,
        remote_path: "/backups/expired.sql.gz",
        remote_size: 14,
        remote_mtime: (now - 30 * 86_400) as i64,
        local_path: &old_file.display().to_string(),
        sha256: Some("deadbeef"),
        status: "downloaded",
        bytes_transferred: 14,
        duration_ms: 1,
        verified_remote_checksum: false,
        error_message: None,
        source_identity: None,
    })
    .unwrap();
    // Backdate created_at in SQLite so expired.sql.gz is strictly > keep_days old
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        let old_ts = (Utc::now() - ChronoDuration::days(30)).to_rfc3339();
        raw_conn
            .execute(
                "UPDATE transfers SET created_at = ?1 WHERE run_id = 'seed-old'",
                rusqlite::params![old_ts],
            )
            .unwrap();
    }

    let mut ev_rx = runner.subscribe_events();

    // Test all 3 zero-match triggers x both cleanup_on_failure=false and true
    for cleanup_on_failure in [false, true] {
        job.retention.cleanup_on_failure = cleanup_on_failure;

        // Case 1: Empty directory
        let mut j_empty = job.clone();
        j_empty.source.remote_path = "/empty_dir".into();
        j_empty.source.pattern = Some("*.sql.gz".into());
        j_empty.source.max_age_days = 0;
        let r1 = runner
            .run_job(&cfg, &j_empty, "schedule", CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(
            r1.status, "failed",
            "empty dir must fail (cleanup_on_failure={cleanup_on_failure})"
        );
        assert!(
            r1.error_message
                .as_deref()
                .unwrap_or("")
                .contains("未匹配到备份文件，已暂停自动清理"),
            "unexpected error_message: {:?}",
            r1.error_message
        );
        assert!(r1.retention.is_none());

        // Case 2: Glob pattern mismatch
        let mut j_glob = job.clone();
        j_glob.source.remote_path = "/backups".into();
        j_glob.source.pattern = Some("*.nonexistent".into());
        j_glob.source.max_age_days = 0;
        let r2 = runner
            .run_job(&cfg, &j_glob, "schedule", CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(
            r2.status, "failed",
            "glob mismatch must fail (cleanup_on_failure={cleanup_on_failure})"
        );
        assert!(r2
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("未匹配到备份文件，已暂停自动清理"));
        assert!(r2.retention.is_none());

        // Case 3: All files filtered by max_age_days
        let mut j_age = job.clone();
        j_age.source.remote_path = "/old_only".into();
        j_age.source.pattern = Some("*.sql.gz".into());
        j_age.source.max_age_days = 5;
        let r3 = runner
            .run_job(&cfg, &j_age, "schedule", CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(
            r3.status, "failed",
            "max_age_days zero-match must fail (cleanup_on_failure={cleanup_on_failure})"
        );
        assert!(r3
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("未匹配到备份文件，已暂停自动清理"));
        assert!(r3.retention.is_none());

        // All historical files, sidecars, and stale parts MUST still exist untouched!
        assert!(
            old_file.exists(),
            "expired backup must not be pruned on zero-match"
        );
        assert!(
            old_sha.exists(),
            "expired .sha256 must not be pruned on zero-match"
        );
        assert!(
            stale_part.exists(),
            "stale .part must not be cleaned on zero-match"
        );
        assert!(
            stale_meta.exists(),
            "stale .part.meta must not be cleaned on zero-match"
        );

        // last_success_at MUST remain unchanged
        let st_after = db.get_job_state(&job.id).unwrap().unwrap();
        assert_eq!(st_after.last_success_at, orig_last_success);
    }

    // Verify run_finished events were emitted for zero-match failures
    let mut saw_finished_fail = false;
    while let Ok(ev) = ev_rx.try_recv() {
        if ev.kind == "run_finished"
            && ev.summary.as_ref().map(|s| s.status.as_str()) == Some("failed")
        {
            saw_finished_fail = true;
        }
    }
    assert!(
        saw_finished_fail,
        "run_finished event must be emitted on zero-match failure"
    );

    // Verify failure webhooks fired with specific reason and NO recovery alert yet
    {
        let sent = hooks.lock().unwrap();
        assert_eq!(sent.len(), 6);
        assert!(sent
            .iter()
            .all(|b| b.contains("\"event\":\"failure\"") && b.contains("未匹配到备份文件")));
    }

    // Now restore matching config: valid.sql.gz is already synced -> ALL SKIPPED must be `success`,
    // triggers retention (cleaning expired.sql.gz + stale part), and sends Recovery alert ONCE!
    job.retention.cleanup_on_failure = false;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.max_age_days = 0;

    let skip_ok = runner
        .run_job(&cfg, &job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(skip_ok.status, "success");
    assert_eq!(skip_ok.files_downloaded, 0);
    assert_eq!(skip_ok.files_skipped, 1);
    assert!(
        !old_file.exists(),
        "retention should run once job matches & succeeds"
    );
    assert!(!stale_part.exists(), "stale .part cleaned on real success");

    // Second all-skipped run must succeed and NOT emit a duplicate recovery alert
    let skip_ok2 = runner
        .run_job(&cfg, &job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(skip_ok2.status, "success");
    assert_eq!(skip_ok2.files_skipped, 1);

    {
        let sent = hooks.lock().unwrap();
        let recoveries = sent
            .iter()
            .filter(|b| b.contains("\"event\":\"recovery\""))
            .count();
        assert_eq!(
            recoveries, 1,
            "recovery notification must fire exactly once"
        );
    }

    hook_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_partial_then_retry_zero_match_is_partial_and_no_repeat_pre_exec() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(remote_root.join("backups")).unwrap();
    let now = Utc::now().timestamp() as u64;

    // Seed file A with valid .sha256, and file B WITHOUT .sha256 while verify_remote_checksum=Required!
    let data_a = b"tenant-a-good";
    let sha_a = hex::encode(Sha256::digest(data_a));
    write_file_with_mtime(&remote_root.join("backups/a.sql.gz"), data_a, now - 120);
    write_file_with_mtime(
        &remote_root.join("backups/a.sql.gz.sha256"),
        format!("{sha_a}  a.sql.gz\n").as_bytes(),
        now - 120,
    );
    write_file_with_mtime(
        &remote_root.join("backups/b.sql.gz"),
        b"missing-sidecar",
        now - 60,
    );

    let exec_counter = Arc::new(AtomicUsize::new(0));
    let (port, srv) = spawn_test_ssh_server_with_counter(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(22),
        0,
        exec_counter.clone(),
    )
    .await;

    let (mut cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    cfg.security.allow_remote_exec = true;
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();

    // Seed an expired local backup that MUST NOT be deleted when run ends in partial+no_matches
    let old_file = local_dir.join("old.sql.gz");
    write_file_with_mtime(&old_file, b"old-keep", now - 30 * 86_400);
    db.record_transfer(&mavltbackup::storage::db::NewTransfer {
        run_id: "old-r",
        job_id: "p01-partial-retry",
        remote_path: "/backups/old.sql.gz",
        remote_size: 8,
        remote_mtime: (now - 30 * 86_400) as i64,
        local_path: &old_file.display().to_string(),
        sha256: Some("1111"),
        status: "downloaded",
        bytes_transferred: 8,
        duration_ms: 1,
        verified_remote_checksum: false,
        error_message: None,
        source_identity: None,
    })
    .unwrap();
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        let old_ts = (Utc::now() - ChronoDuration::days(30)).to_rfc3339();
        raw_conn
            .execute(
                "UPDATE transfers SET created_at = ?1 WHERE run_id = 'old-r'",
                rusqlite::params![old_ts],
            )
            .unwrap();
    }

    let mut job = base_job("p01-partial-retry", port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.verify_remote_checksum = ChecksumVerifyMode::Required;
    job.retry.max_retries = 1;
    job.retry.initial_backoff_secs = 1;
    job.retry.max_backoff_secs = 1;
    job.retention.enabled = true;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 0;
    job.retention.cleanup_on_failure = true;
    job.pre_exec = PreExecConfig {
        enabled: true,
        mode: PreExecMode::ScriptPath,
        trigger: PreExecTrigger::Always,
        script_path: Some("/var/backups/tenants/tenant-a/run_backup.sh".into()),
        timeout_secs: 15,
        wait_after_secs: 0,
        ..Default::default()
    };

    // Wait for retry_scheduled event after attempt 1, then remove all remote .sql.gz so attempt 2 gets 0 matches!
    let mut ev_rx = runner.subscribe_events();
    let rr_clone = remote_root.clone();
    let wiper = tokio::spawn(async move {
        while let Ok(ev) = ev_rx.recv().await {
            if ev.kind == "retry_scheduled" {
                let _ = fs::remove_file(rr_clone.join("backups/a.sql.gz"));
                let _ = fs::remove_file(rr_clone.join("backups/b.sql.gz"));
                break;
            }
        }
    });

    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    let _ = wiper.await;

    assert_eq!(
        exec_counter.load(Ordering::SeqCst),
        1,
        "pre_exec must NOT repeat on retry"
    );
    assert_eq!(
        summary.status, "partial",
        "partial attempt 1 + zero-match retry must end partial"
    );
    assert_eq!(
        summary.files_downloaded, 1,
        "cumulative downloaded file from attempt 1 must be preserved"
    );
    assert!(
        summary
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("verify_remote_checksum=required"),
        "original error must be preserved, got: {:?}",
        summary.error_message
    );
    assert!(
        summary.retention.is_none(),
        "retention must be forbidden on zero-match retry"
    );
    assert!(
        old_file.exists(),
        "expired historical backup must remain intact"
    );

    srv.abort();
}

// ---------------------------------------------------------------------------
// P0-03: Same-snapshot consistency between Web backups list, dry-run, and execution
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_web_backups_dry_run_and_exec_consistency() {
    let tmp = TempDir::new().unwrap();
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let mut job = base_job("web-ret-consistency", 2222, local_dir.clone());
    job.source.mode = SourceMode::Directory;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.latest_per_subdir = 1;
    job.retention = RetentionConfig {
        enabled: true,
        keep_days: 7,
        min_keep_count: 1,
        max_total_size_mb: 1, // 1 MiB cap; 2 protected tenants (2 * 600 KiB) exceed cap -> triggers warning
        ..Default::default()
    };
    cfg.jobs = vec![job.clone()];

    // Seed two tenants with reverse-ingested remote_mtime so newest remote_mtime was ingested FIRST
    let old_created = (Utc::now() - chrono::Duration::days(30)).to_rfc3339();
    let newer_created = (Utc::now() - chrono::Duration::days(20)).to_rfc3339();
    let big_t1_new = vec![b'A'; 600_000];
    let big_t1_old = vec![b'B'; 600_000];
    let big_t2_new = vec![b'C'; 600_000];
    let big_t2_old = vec![b'D'; 600_000];
    for (tenant, fname, remote_mtime, created_at, data) in [
        (
            "t1",
            "t1_new.sql.gz",
            3000i64,
            old_created.as_str(),
            big_t1_new.as_slice(),
        ),
        (
            "t1",
            "t1_old.sql.gz",
            1000i64,
            newer_created.as_str(),
            big_t1_old.as_slice(),
        ),
        (
            "t2",
            "t2_new.sql.gz",
            4000i64,
            old_created.as_str(),
            big_t2_new.as_slice(),
        ),
        (
            "t2",
            "t2_old.sql.gz",
            2000i64,
            newer_created.as_str(),
            big_t2_old.as_slice(),
        ),
    ] {
        let p = local_dir.join(tenant).join(fname);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        fs::write(
            format!("{}.sha256", p.display()),
            format!("{}  {}\n", hex::encode(Sha256::digest(data)), fname),
        )
        .unwrap();
        let tid = db
            .record_transfer(&mavltbackup::storage::db::NewTransfer {
                run_id: "seed-run",
                job_id: &job.id,
                source_identity: Some("v1|ssh://u@127.0.0.1:2222"),
                remote_path: &format!("/backups/{tenant}/{fname}"),
                remote_size: data.len() as u64,
                remote_mtime,
                local_path: &p.display().to_string(),
                sha256: Some(&hex::encode(Sha256::digest(data))),
                status: "downloaded",
                bytes_transferred: data.len() as u64,
                duration_ms: 1,
                verified_remote_checksum: false,
                error_message: None,
            })
            .unwrap();
        let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
        conn.execute(
            "UPDATE transfers SET created_at = ?1 WHERE id = ?2",
            rusqlite::params![created_at, tid],
        )
        .unwrap();
    }

    let cfg_path = tmp.path().join("cfg_p03.toml");
    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web_srv, _, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db.clone(),
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-p03", TEST_ADMIN_PWD).await;

    // 1. GET /api/jobs/{id}/backups must compute exact plan WITHOUT deleting files or writing retention_events
    let backups_resp: serde_json::Value = sess
        .get(&format!("/api/jobs/{}/backups", job.id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = backups_resp["items"].as_array().unwrap();
    assert_eq!(items.len(), 4);
    assert!(
        backups_resp["retention_warning"]
            .as_str()
            .unwrap_or("")
            .contains("超过容量上限"),
        "expected cap overrun warning when protected floor exceeds cap: {backups_resp}"
    );

    // Check 0 retention_events written by GET /backups!
    let ev_count_after_list: i64 = {
        let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
        conn.query_row("SELECT COUNT(*) FROM retention_events", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(
        ev_count_after_list, 0,
        "GET /backups must NEVER write retention_events audit rows"
    );

    let mut web_actions: std::collections::BTreeMap<String, (bool, String)> = Default::default();
    for item in items {
        web_actions.insert(
            item["local_path"].as_str().unwrap().to_string(),
            (
                item["protected"].as_bool().unwrap(),
                item["retention_action"].as_str().unwrap().to_string(),
            ),
        );
    }
    let t1_new = local_dir
        .join("t1")
        .join("t1_new.sql.gz")
        .display()
        .to_string();
    let t1_old = local_dir
        .join("t1")
        .join("t1_old.sql.gz")
        .display()
        .to_string();
    let t2_new = local_dir
        .join("t2")
        .join("t2_new.sql.gz")
        .display()
        .to_string();
    let t2_old = local_dir
        .join("t2")
        .join("t2_old.sql.gz")
        .display()
        .to_string();
    assert_eq!(web_actions[&t1_new], (true, "keep".to_string()));
    assert_eq!(web_actions[&t2_new], (true, "keep".to_string()));
    assert_eq!(web_actions[&t1_old], (false, "delete".to_string()));
    assert_eq!(web_actions[&t2_old], (false, "delete".to_string()));

    // 2. Dry-run via Web API must match Web list exactly AND mutate neither disk nor active ledger rows
    let dry_resp: serde_json::Value = sess
        .post(&format!("/api/jobs/{}/retention?dry_run=true", job.id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry_resp["dry_run"], true);
    assert_eq!(dry_resp["kept"], 2);
    assert_eq!(dry_resp["deleted"], 2);
    let mut dry_actions: std::collections::BTreeMap<String, (bool, String)> = Default::default();
    for d in dry_resp["decisions"].as_array().unwrap() {
        dry_actions.insert(
            d["local_path"].as_str().unwrap().to_string(),
            (
                d["protected"].as_bool().unwrap(),
                d["action"].as_str().unwrap().to_string(),
            ),
        );
    }
    assert_eq!(
        web_actions, dry_actions,
        "Web list and dry-run decisions must match"
    );
    assert_eq!(
        db.list_active_backups_for_job(&job.id).unwrap().len(),
        4,
        "dry-run must NOT mutate active ledger rows"
    );
    assert!(
        local_dir.join("t1/t1_old.sql.gz").exists(),
        "dry-run must NOT delete disk files"
    );
    assert!(
        local_dir.join("t2/t2_old.sql.gz").exists(),
        "dry-run must NOT delete disk files"
    );

    // 3. Real retention execution requires step-up and matches dry-run & Web list decisions
    let step_ret = sess
        .step_up(TEST_ADMIN_PWD, "job.retention.exec", &job.id)
        .await;
    let exec_resp: serde_json::Value = sess
        .post(&format!("/api/jobs/{}/retention?dry_run=false", job.id))
        .header("X-MavltBackup-StepUp", step_ret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_resp["dry_run"], false);
    assert_eq!(exec_resp["kept"], 2);
    assert_eq!(exec_resp["deleted"], 2);
    let mut exec_actions: std::collections::BTreeMap<String, (bool, String)> = Default::default();
    for d in exec_resp["decisions"].as_array().unwrap() {
        exec_actions.insert(
            d["local_path"].as_str().unwrap().to_string(),
            (
                d["protected"].as_bool().unwrap(),
                d["action"].as_str().unwrap().to_string(),
            ),
        );
    }
    assert_eq!(
        dry_actions, exec_actions,
        "dry-run and real execution decisions must match"
    );

    assert!(local_dir.join("t1/t1_new.sql.gz").exists());
    assert!(local_dir.join("t2/t2_new.sql.gz").exists());
    assert!(!local_dir.join("t1/t1_old.sql.gz").exists());
    assert!(!local_dir.join("t1/t1_old.sql.gz.sha256").exists());
    assert!(!local_dir.join("t2/t2_old.sql.gz").exists());
    assert!(!local_dir.join("t2/t2_old.sql.gz.sha256").exists());
    assert_eq!(db.list_active_backups_for_job(&job.id).unwrap().len(), 2);

    web_srv.abort();
}

// ---------------------------------------------------------------------------
// P1-04: Ledger atomicity, landed-file DB write failure, restart drift detection & reconcile
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_landed_file_ledger_failure_blocks_retention_detects_drift_and_reconciles() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();

    let v1_bytes = b"version-1-data"; // 14 bytes
    let v2_bytes = b"version-2-DATA"; // 14 bytes (same size!)
    let t1 = 1_700_010_000u64;
    let t2 = 1_700_020_000u64;
    write_file_with_mtime(&remote_root.join("backups/db.sql.gz"), v1_bytes, t1);

    let (port, srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(41),
        0,
    )
    .await;

    let (cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();

    let mut job = base_job("ledger-consistency", port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.destination.organize_by_date = false;
    job.destination.write_local_sha256 = true;
    job.retry.max_retries = 0;
    job.retention = RetentionConfig {
        enabled: true,
        keep_days: 1,
        min_keep_count: 1,
        cleanup_on_failure: true, // even with cleanup_on_failure=true, ledger error must block retention!
        ..Default::default()
    };

    // 1. Seed an expired historical backup so we can verify auto-retention is blocked on ledger failure
    let expired_path = local_dir.join("expired.sql.gz");
    fs::write(&expired_path, b"expired-backup").unwrap();
    let expired_tid = db
        .record_transfer(&mavltbackup::storage::db::NewTransfer {
            run_id: "r-old",
            job_id: &job.id,
            source_identity: Some("v1|ssh://backup-ro@127.0.0.1:22"),
            remote_path: "/backups/expired.sql.gz",
            remote_size: 14,
            remote_mtime: 1_600_000_000,
            local_path: &expired_path.display().to_string(),
            sha256: Some(&hex::encode(Sha256::digest(b"expired-backup"))),
            status: "downloaded",
            bytes_transferred: 14,
            duration_ms: 1,
            verified_remote_checksum: false,
            error_message: None,
        })
        .unwrap();
    {
        let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
        let old_ts = (Utc::now() - chrono::Duration::days(30)).to_rfc3339();
        conn.execute(
            "UPDATE transfers SET created_at = ?1 WHERE id = ?2",
            rusqlite::params![old_ts, expired_tid],
        )
        .unwrap();
    }

    // 2. First normal run downloads v1 cleanly
    let mut job_no_ret = job.clone();
    job_no_ret.retention.enabled = false;
    let r1 = runner
        .run_job(&cfg, &job_no_ret, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r1.status, "success");
    assert_eq!(r1.files_downloaded, 1);
    let h1 = hex::encode(Sha256::digest(v1_bytes));
    let h2 = hex::encode(Sha256::digest(v2_bytes));
    assert_eq!(fs::read(local_dir.join("db.sql.gz")).unwrap(), v1_bytes);

    // 3. Replace remote file with v2 AND inject SQLite BEFORE INSERT failure on transfers
    write_file_with_mtime(&remote_root.join("backups/db.sql.gz"), v2_bytes, t2);
    {
        let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_dl_insert BEFORE INSERT ON transfers
             WHEN NEW.status = 'downloaded'
             BEGIN SELECT RAISE(ABORT, 'simulated disk-landed ledger insert failure'); END;",
        )
        .unwrap();
    }

    let r2 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_ne!(
        r2.status, "success",
        "run must NOT report success when ledger write fails after file lands on disk"
    );
    assert!(r2.files_failed >= 1);
    let local_db_str = local_dir.join("db.sql.gz").display().to_string();
    // A3: v2 must land at an independent versioned filename without clobbering intact v1 on disk!
    assert_eq!(
        fs::read(local_dir.join("db.sql.gz")).unwrap(),
        v1_bytes,
        "existing intact v1 backup must remain untouched before v2 is committed to ledger"
    );
    let v2_landed_path = fs::read_dir(&local_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .map(|n| {
                    let s = n.to_string_lossy();
                    s.starts_with("db.sql.gz.v") && !s.ends_with(".sha256")
                })
                .unwrap_or(false)
        })
        .expect("v2 must have landed at an independent versioned path");
    let v2_landed_str = v2_landed_path.display().to_string();
    assert!(
        r2.error_message
            .as_deref()
            .unwrap_or("")
            .contains(&v2_landed_str),
        "error message must report landed local path {v2_landed_str}: {:?}",
        r2.error_message
    );
    assert_eq!(fs::read(&v2_landed_path).unwrap(), v2_bytes);
    // Auto-retention must be BLOCKED even with cleanup_on_failure=true
    assert!(
        expired_path.exists(),
        "expired backup must NOT be pruned when ledger write failed"
    );
    // Old v1 ledger row must NOT have been superseded!
    let active_after_fail = db.list_active_backups_for_job(&job.id).unwrap();
    let db_row = active_after_fail
        .iter()
        .find(|t| t.local_path == local_db_str)
        .expect("old active ledger row must survive failed insert transaction");
    assert_eq!(db_row.sha256.as_deref(), Some(h1.as_str()));

    // 4. Simulate process RESTART: drop trigger, reopen fresh DB & JobRunner
    drop(runner);
    drop(db);
    {
        let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
        conn.execute_batch("DROP TRIGGER fail_dl_insert;").unwrap();
    }
    let db2 = Arc::new(Database::open(&tmp.path().join("mavltbackup.db")).unwrap());
    let verifier2 = HostKeyVerifier::new(tmp.path().join("known_hosts"), Some(db2.clone()));
    let notifier2 = Notifier::new(secrets.clone()).unwrap();
    let runner2 = JobRunner::new(db2.clone(), secrets.clone(), verifier2, notifier2, 2);

    // Before reconciliation, remote v2 is NOT in ledger -> evaluate_dedup returns Fetch (never skips under old H1)!
    let src_id = db_row.source_identity.clone().unwrap();
    let remote_v2 = mavltbackup::ssh::matcher::RemoteFile {
        remote_path: "/backups/db.sql.gz".into(),
        relative_path: "db.sql.gz".into(),
        file_name: "db.sql.gz".into(),
        size: v2_bytes.len() as u64,
        mtime: t2 as i64,
    };
    let dedup_after_restart =
        mavltbackup::engine::transfer::evaluate_dedup(&db2, &job, &remote_v2, &src_id).unwrap();
    assert!(
        matches!(
            dedup_after_restart,
            mavltbackup::engine::transfer::DedupDecision::Fetch(_)
        ),
        "after restart, evaluate_dedup must detect missing v2 ledger record instead of skipping: {dedup_after_restart:?}"
    );

    // Landed v2 SHA-256 matches h2 while v1 stays h1
    let actual_v2_sha =
        mavltbackup::engine::transfer::compute_local_file_sha256(&v2_landed_path).unwrap();
    assert_eq!(actual_v2_sha, h2);
    assert_ne!(actual_v2_sha, h1);

    // 5. Re-run after restart reconciles disk & ledger cleanly -> active row now holds H2
    let r3 = runner2
        .run_job(&cfg, &job_no_ret, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r3.status, "success");
    let active_after_reconcile = db2.list_active_backups_for_job(&job.id).unwrap();
    let reconciled_row = active_after_reconcile
        .iter()
        .find(|t| t.local_path == v2_landed_str)
        .expect("reconciled active row must exist for v2");
    assert_eq!(reconciled_row.sha256.as_deref(), Some(h2.as_str()));

    // 6. Next run skips cleanly using the reconciled H2 record
    let r4 = runner2
        .run_job(&cfg, &job_no_ret, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r4.status, "success");
    assert_eq!(r4.files_downloaded, 0);
    assert_eq!(r4.files_skipped, 1);

    srv.abort();
}

// ---------------------------------------------------------------------------
// P1-06: Unified cross-process fs2 locking (CLI, Web 409, same-dir conflict, parallel diff dirs, startup recovery)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_cross_process_locks_web_409_cli_exit_and_parallel_dirs() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let remote_root = tmp.path().join("remote");
    let shared_dir = tmp.path().join("local_shared");
    let shared_dir_alias = tmp.path().join("local_shared").join("sub").join("..");
    let other_dir = tmp.path().join("local_other");
    fs::create_dir_all(&shared_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();

    let now_u = Utc::now().timestamp().max(1_700_000_000) as u64;
    write_file_with_mtime(
        &remote_root.join("backups/a.sql.gz"),
        b"payload-a",
        now_u - 60,
    );
    write_file_with_mtime(
        &remote_root.join("backups/c.sql.gz"),
        b"payload-c",
        now_u - 60,
    );

    let (hold_gate, entered_rx) = SftpHoldGate::new("a.sql.gz", Duration::from_secs(90));
    let _hold_guard = SftpHoldGateGuard(hold_gate.clone());
    let sftp_faults = SftpFaultConfig {
        read_open_gate: Some(hold_gate.clone()),
        ..Default::default()
    };

    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_faults(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(61),
        0,
        Arc::new(AtomicUsize::new(0)),
        sftp_faults,
    )
    .await;

    let mut cfg = AppConfig::default();
    cfg.general.data_dir = Some(data_dir.clone());
    cfg.security.use_os_keyring = false;
    cfg.web.enabled = false;

    // Seed vault secret in data_dir so child CLI processes can authenticate
    let secrets = SecretStore::new_vault_only(cfg.resolved_vault_path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();

    // job-a pauses deterministically inside SFTP open(a.sql.gz) via hold_gate until all contention assertions finish
    let mut job_a = base_job("job-a", ssh_port, shared_dir.clone());
    job_a.source.mode = SourceMode::SingleFile;
    job_a.source.remote_path = "/backups/a.sql.gz".into();
    job_a.source.pattern = None;
    job_a.source.stability_wait_secs = 0;
    job_a.ssh.io_timeout_secs = 120;
    job_a.retry.max_retries = 0;
    job_a.retention.enabled = true;
    job_a.retention.keep_days = 30;
    job_a.retention.min_keep_count = 1;

    // job-b is a DIFFERENT job targeting the SAME normalized directory (with `/sub/..`)
    let mut job_b = base_job("job-b", ssh_port, shared_dir_alias);
    job_b.source.mode = SourceMode::SingleFile;
    job_b.source.remote_path = "/backups/a.sql.gz".into();
    job_b.source.pattern = None;
    job_b.source.stability_wait_secs = 0;

    // job-c is a DIFFERENT job targeting a DIFFERENT directory (must run in parallel!)
    let mut job_c = base_job("job-c", ssh_port, other_dir.clone());
    job_c.source.mode = SourceMode::SingleFile;
    job_c.source.remote_path = "/backups/c.sql.gz".into();
    job_c.source.pattern = None;
    job_c.source.stability_wait_secs = 0;

    cfg.jobs = vec![job_a.clone(), job_b.clone(), job_c.clone()];
    let cfg_path = tmp.path().join("p106.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    // Start Web console sharing the same data_dir / DB / locks
    let ctx = mavltbackup::RuntimeContext::build(cfg.clone()).unwrap();
    ctx.db
        .upsert_secret_binding("ssh-pass", "backup", &[])
        .unwrap();
    let (base, web_srv, _, _, _) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        ctx.db.clone(),
        ctx.secrets.clone(),
        ctx.verifier.clone(),
        ctx.runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-p106", TEST_ADMIN_PWD).await;

    let bin = env!("CARGO_BIN_EXE_mavltbackup");

    let run_cli_with_pwd = |args: &[&str]| {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.arg("--admin-password-stdin")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().expect("spawn authenticated mavltbackup cli");
        if let Some(mut stdin) = child.stdin.take() {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = stdin
                    .write_all(format!("{TEST_ADMIN_PWD}\n").as_bytes())
                    .await;
                let _ = stdin.shutdown().await;
            });
        }
        child
    };

    // 1. Spawn independent OS process #1 running job-a and wait for explicit SFTP enter signal
    let proc1 = run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "run", "job-a"]);

    tokio::time::timeout(Duration::from_secs(30), entered_rx)
        .await
        .expect("timed out waiting for proc1 to enter SFTP read gate while holding locks")
        .expect("SFTP hold gate sender dropped before proc1 entered");

    // Verify proc1 also recorded its 'running' row in SQLite before checking lock contention
    let runs = ctx.db.list_runs(Some("job-a"), 5).unwrap_or_default();
    assert!(
        runs.iter().any(|r| r.status == "running"),
        "proc1 must have recorded 'running' row in SQLite before SFTP read"
    );

    // 2. While proc1 holds the lock:
    //    (a) Competing CLI process #2 on SAME job MUST exit non-zero with JobLocked!
    let proc2 = run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "run", "job-a"])
        .wait_with_output()
        .await
        .expect("run competing CLI same job");
    let stderr2 = String::from_utf8_lossy(&proc2.stderr);
    assert!(
        !proc2.status.success() && stderr2.contains("already running"),
        "second process running same job-a must exit non-zero with JobLocked, got stdout={} stderr={stderr2}",
        String::from_utf8_lossy(&proc2.stdout),
    );

    //    (b) Competing CLI process #3 on DIFFERENT job with SAME normalized target dir MUST exit non-zero with JobLocked!
    let proc3 = run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "run", "job-b"])
        .wait_with_output()
        .await
        .expect("run competing CLI same dir");
    let stderr3 = String::from_utf8_lossy(&proc3.stderr);
    assert!(
        !proc3.status.success() && stderr3.contains("already running"),
        "second process targeting same normalized local_dir via job-b must exit non-zero with JobLocked, got stderr={stderr3}"
    );

    //    (c) Competing manual CLI retention (non-dry-run) on job-a MUST exit non-zero with JobLocked!
    let proc_ret =
        run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "retention", "job-a"])
            .wait_with_output()
            .await
            .expect("run competing CLI retention");
    let stderr_ret = String::from_utf8_lossy(&proc_ret.stderr);
    assert!(
        !proc_ret.status.success() && stderr_ret.contains("already running"),
        "manual CLI retention on locked job-a must exit non-zero with JobLocked, got stderr={stderr_ret}"
    );

    //    (d) Web POST /api/jobs/job-a/run, /job-b/run, and /job-a/retention?dry_run=false MUST return 409 Conflict!
    let web_a = sess.post("/api/jobs/job-a/run").send().await.unwrap();
    assert_eq!(
        web_a.status(),
        reqwest::StatusCode::CONFLICT,
        "Web API must verify cross-process lock and return 409 for job-a"
    );

    let web_b = sess.post("/api/jobs/job-b/run").send().await.unwrap();
    assert_eq!(
        web_b.status(),
        reqwest::StatusCode::CONFLICT,
        "Web API must verify directory lock and return 409 for job-b sharing local_dir"
    );

    let step_ret = sess
        .step_up(TEST_ADMIN_PWD, "job.retention.exec", "job-a")
        .await;
    let web_ret = sess
        .post("/api/jobs/job-a/retention?dry_run=false")
        .header("X-MavltBackup-StepUp", step_ret)
        .send()
        .await
        .unwrap();
    assert_eq!(
        web_ret.status(),
        reqwest::StatusCode::CONFLICT,
        "Web manual retention (dry_run=false) must return 409 while job-a is locked"
    );

    //    (e) Different job targeting a DIFFERENT directory (job-c) MUST run in parallel!
    let proc_c = run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "run", "job-c"])
        .wait_with_output()
        .await
        .expect("run parallel job-c");
    assert!(
        proc_c.status.success(),
        "independent job-c with distinct local_dir must succeed in parallel: {}",
        String::from_utf8_lossy(&proc_c.stderr)
    );
    assert!(other_dir.join("c.sql.gz").exists());

    //    (f) Startup recovery MUST NOT mark proc1's active running row as interrupted!
    let stale_marked = ctx.db.mark_stale_running_runs_interrupted().unwrap();
    assert_eq!(
        stale_marked, 0,
        "startup recovery must NOT mark actively locked job-a run as interrupted"
    );

    // 3. Release explicit SFTP gate so proc1 finishes cleanly (including auto-retention reusing its held lock!)
    hold_gate.release();
    let out1 = proc1.wait_with_output().await.unwrap();
    assert!(
        out1.status.success(),
        "process 1 must finish cleanly (including auto-retention): stdout={} stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(shared_dir.join("a.sql.gz").exists());

    // 4. After proc1 exits, lock is released -> CLI & Web now succeed cleanly!
    let proc_after = run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "run", "job-a"])
        .wait_with_output()
        .await
        .expect("run job-a after release");
    assert!(
        proc_after.status.success(),
        "job-a must acquire lock cleanly after process 1 exited: {}",
        String::from_utf8_lossy(&proc_after.stderr)
    );

    // Also verify orphaned running row (no live lock holder) IS marked interrupted by startup recovery
    ctx.db.start_run("orphan-run-1", "job-a", "manual").unwrap();
    let orphan_marked = ctx.db.mark_stale_running_runs_interrupted().unwrap();
    assert_eq!(
        orphan_marked, 1,
        "genuinely orphaned running row without active lock must be marked interrupted"
    );

    web_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_verified_intact_min_keep_same_name_versioning_mount_guard_and_snapshot_preview() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let payload_1 = b"A3-VERSION-1-GOOD-BACKUP-PAYLOAD-0001";
    let payload_2 = b"A3-VERSION-2-WILL-BE-CORRUPTED-00002";
    let now = Utc::now().timestamp() as u64;
    write_file_with_mtime(
        &remote_root.join("backups/latest.sql.gz"),
        payload_1,
        now - 30 * 86_400,
    );

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(113),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();
    let rk = mavltbackup::security::backup_crypto::BackupRecoveryKey::generate();
    secrets
        .set("bk-a3", &SecretString::new(rk.to_recovery_string()), true)
        .unwrap();
    db.upsert_secret_binding("bk-a3", "backup_encryption", &[])
        .unwrap();

    let mut job = base_job("a3-protect", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.destination.encrypt_local = true;
    job.destination.encryption_key_ref = Some("vault:bk-a3".into());
    job.destination.require_mount_identity = true;
    job.retention.enabled = false;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 1;
    job.retention.trash_keep_days = 0;

    // Need pre-existing dir when require_mount_identity=true
    fs::create_dir_all(&local_dir).unwrap();

    // 1. Download v1 of `latest.sql.gz`
    let r1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r1.status, "success", "err={:?}", r1.error_message);
    let v1_rec = db.list_active_backups_for_job(&job.id).unwrap()[0].clone();
    let v1_path = PathBuf::from(&v1_rec.local_path);

    // 2. Overwrite SAME remote filename `latest.sql.gz` with new bytes & newer mtime -> MUST NOT clobber v1!
    write_file_with_mtime(
        &remote_root.join("backups/latest.sql.gz"),
        payload_2,
        now - 10,
    );
    let r2 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r2.status, "success", "err={:?}", r2.error_message);
    assert_eq!(r2.files_downloaded, 1);

    let active_two = db.list_active_backups_for_job(&job.id).unwrap();
    assert_eq!(
        active_two.len(),
        2,
        "same-filename update must create an independent versioned copy"
    );
    let v2_rec = active_two
        .iter()
        .find(|t| t.id != v1_rec.id)
        .unwrap()
        .clone();
    let v2_path = PathBuf::from(&v2_rec.local_path);
    assert_ne!(
        v1_path, v2_path,
        "v2 must have distinct non-clobbering filename"
    );
    assert!(v1_path.exists() && v2_path.exists());

    // 3. Backdate v1 so it is EXPIRED (> keep_days=7), then CORRUPT v2 (newest!) on disk!
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        let old_ts = (Utc::now() - ChronoDuration::days(30)).to_rfc3339();
        raw_conn
            .execute(
                "UPDATE transfers SET created_at = ?1 WHERE id = ?2",
                rusqlite::params![old_ts, v1_rec.id],
            )
            .unwrap();
    }
    let mut bad_bytes = fs::read(&v2_path).unwrap();
    let last = bad_bytes.len() - 1;
    bad_bytes[last] ^= 0xFF;
    fs::write(&v2_path, &bad_bytes).unwrap();

    // 4. Enable retention (min_keep_count=1): corrupted v2 MUST NOT satisfy min_keep_count -> expired intact v1 SURVIVES!
    job.retention.enabled = true;
    let ret_rep = mavltbackup::engine::retention::run_retention_checked(
        &db,
        Some(&secrets),
        &job,
        None,
        24,
        false,
        None,
        false,
        Utc::now(),
    )
    .unwrap();
    assert!(
        v1_path.exists(),
        "expired but verified-intact v1 MUST survive when latest v2 is corrupted!"
    );
    assert_eq!(ret_rep.deleted, 0);
    // Verify v1 still decrypts bit-for-bit!
    let verify_dec = tmp.path().join("v1-recovered.sql.gz");
    mavltbackup::security::backup_crypto::decrypt_backup_file(&v1_path, &verify_dec, &rk).unwrap();
    assert_eq!(fs::read(&verify_dec).unwrap(), payload_1);

    // 5. External mount/volume identity guard: removing .mavltbackup-volume-id simulates unmount -> BOTH run & retention refuse!
    let marker = local_dir.join(mavltbackup::engine::transfer::DEST_VOLUME_MARKER_FILE);
    assert!(marker.exists());
    let saved_marker = fs::read_to_string(&marker).unwrap();
    fs::remove_file(&marker).unwrap();

    let unmounted_run = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(unmounted_run.status, "failed");
    assert!(
        unmounted_run
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("标识"),
        "expected volume identity error, got {:?}",
        unmounted_run.error_message
    );
    assert!(
        mavltbackup::engine::retention::run_retention_checked(
            &db,
            Some(&secrets),
            &job,
            None,
            24,
            false,
            None,
            false,
            Utc::now(),
        )
        .is_err(),
        "retention must refuse when volume marker is missing"
    );
    // Restore marker for snapshot preview test
    fs::write(&marker, &saved_marker).unwrap();

    // 6. Snapshot-locked preview (`expected_plan_digest`): mutating backup after preview returns 409 Conflict!
    // Restore v2 integrity first so dry-run plans to delete expired v1, then corrupt v2 before exec!
    let mut restored_v2 = fs::read(&v2_path).unwrap();
    let idx = restored_v2.len() - 1;
    restored_v2[idx] ^= 0xFF;
    fs::write(&v2_path, &restored_v2).unwrap();

    cfg.jobs.push(job.clone());
    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web_srv, _shared_cfg, _admin_auth, _security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-phase2-a3", TEST_ADMIN_PWD).await;

    let dry: serde_json::Value = sess
        .post("/api/jobs/a3-protect/retention?dry_run=true")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let digest = dry["plan_digest"].as_str().unwrap().to_string();
    assert!(!digest.is_empty());

    // Now corrupt v2 AFTER preview so actual state diverges from snapshot!
    let mut tamper2 = fs::read(&v2_path).unwrap();
    let last2 = tamper2.len() - 1;
    tamper2[last2] ^= 0x0F;
    fs::write(&v2_path, &tamper2).unwrap();

    let step_tok = sess
        .step_up_bound(
            TEST_ADMIN_PWD,
            "job.retention.exec",
            "a3-protect",
            Some(&digest),
        )
        .await;
    let exec_stale = sess
        .post(&format!(
            "/api/jobs/a3-protect/retention?dry_run=false&expected_plan_digest={digest}"
        ))
        .header("X-MavltBackup-StepUp", &step_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(
        exec_stale.status(),
        reqwest::StatusCode::CONFLICT,
        "stale expected_plan_digest after disk change MUST return 409 Conflict"
    );
    assert!(
        v1_path.exists(),
        "v1 must not be deleted on digest mismatch"
    );

    // 7. Mass-delete anomaly freeze (>=5 files AND >50% of active copies)
    let mass_dir = tmp.path().join("mass");
    fs::create_dir_all(&mass_dir).unwrap();
    let mut mass_job = base_job("a3-mass", ssh_port, mass_dir.clone());
    mass_job.retention.enabled = true;
    mass_job.retention.keep_days = 1;
    mass_job.retention.min_keep_count = 1;
    mass_job.retention.trash_keep_days = 0;
    for i in 0..8usize {
        let p = mass_dir.join(format!("m-{i}.sql.gz"));
        let data = format!("mass-data-{i}");
        fs::write(&p, data.as_bytes()).unwrap();
        let sha = hex::encode(Sha256::digest(data.as_bytes()));
        let tid = db
            .record_transfer(&mavltbackup::storage::db::NewTransfer {
                run_id: &format!("r-mass-{i}"),
                job_id: "a3-mass",
                remote_path: &format!("/backups/m-{i}.sql.gz"),
                remote_size: data.len() as u64,
                remote_mtime: (now - (20 - i as u64) * 86_400) as i64,
                local_path: &p.display().to_string(),
                sha256: Some(&sha),
                status: "downloaded",
                bytes_transferred: data.len() as u64,
                duration_ms: 1,
                verified_remote_checksum: false,
                error_message: None,
                source_identity: None,
            })
            .unwrap();
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        let old_ts = (Utc::now() - ChronoDuration::days(15)).to_rfc3339();
        raw_conn
            .execute(
                "UPDATE transfers SET created_at = ?1 WHERE id = ?2",
                rusqlite::params![old_ts, tid],
            )
            .unwrap();
    }
    let mass_rep = mavltbackup::engine::retention::run_retention_checked(
        &db,
        Some(&secrets),
        &mass_job,
        None,
        24,
        false,
        None,
        false,
        Utc::now(),
    )
    .unwrap();
    assert!(
        mass_rep.anomaly_frozen,
        "deleting 7/8 copies must trigger mass-delete anomaly freeze"
    );
    assert_eq!(mass_rep.deleted, 0);
    assert_eq!(db.list_active_backups_for_job("a3-mass").unwrap().len(), 8);

    web_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_checkup_lock_all_pause_ops_drill_pin_and_trash() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let payload_old = b"GROUP-B-OLD-PAYLOAD-FOR-PIN-AND-TRASH";
    let payload_new = b"GROUP-B-NEW-ENCRYPTED-PAYLOAD-FOR-DRILL";
    let now = Utc::now().timestamp() as u64;
    write_file_with_mtime(
        &remote_root.join("backups/b-old.sql.gz"),
        payload_old,
        now - 20 * 86_400,
    );
    write_file_with_mtime(
        &remote_root.join("backups/b-new.sql.gz"),
        payload_new,
        now - 10,
    );

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(116),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();
    let rk = mavltbackup::security::backup_crypto::BackupRecoveryKey::generate();
    secrets
        .set(
            "bk-grp-b",
            &SecretString::new(rk.to_recovery_string()),
            true,
        )
        .unwrap();
    db.upsert_secret_binding("bk-grp-b", "backup_encryption", &[])
        .unwrap();

    let mut job = base_job("grpb-job", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.destination.encrypt_local = true;
    job.destination.encryption_key_ref = Some("vault:bk-grp-b".into());
    job.retention.enabled = false;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 1;
    job.retention.trash_keep_days = 7;
    job.retention.trash_max_mb = 50;

    // Seed an ops server too so we can verify pause_destructive_ops blocks Ops writes!
    secrets
        .set("ops-b-pass", &SecretString::new("pass"), true)
        .unwrap();
    db.upsert_secret_binding("ops-b-pass", "ops", &[]).unwrap();
    cfg.servers.push(ServerConfig {
        id: "ops-b".into(),
        name: "Ops B".into(),
        os: mavltbackup::config::RemoteOs::Linux,
        access_mode: mavltbackup::config::ServerAccessMode::Ssh,
        group: None,
        tags: vec![],
        notes: None,
        default_path: Some("/backups".into()),
        rdp_port: 3389,
        rdp_target_host: None,
        rdp_domain: None,
        rdp_username: None,
        rdp_password_ref: None,
        rdp_tls_fingerprint: None,
        rdp_shared_dir: None,
        ssh: SshConfig {
            host: "127.0.0.1".into(),
            port: ssh_port,
            username: "backup-ro".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some("vault:ops-b-pass".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 20,
            io_timeout_secs: 60,
            keepalive_interval_secs: 15,
            jump_host: None,
        },
        capabilities: ServerCapabilities {
            allow_file_write: true,
            allow_file_delete: true,
            allow_remote_exec: false,
            allow_diagnostics: false,
            allow_rdp: false,
            allowed_paths: vec!["/backups".into()],
        },
    });
    cfg.jobs.push(job.clone());
    cfg.save_atomic(&cfg_path).unwrap();

    // Run initial download (gets both b-old and b-new encrypted)
    let r_init = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_init.status, "success");
    assert_eq!(r_init.files_downloaded, 2);

    let active = db.list_active_backups_for_job(&job.id).unwrap();
    let old_rec = active
        .iter()
        .find(|t| t.remote_path.ends_with("b-old.sql.gz"))
        .unwrap()
        .clone();
    let new_rec = active
        .iter()
        .find(|t| t.remote_path.ends_with("b-new.sql.gz"))
        .unwrap()
        .clone();
    // Backdate old_rec so it is eligible for retention
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        let old_ts = (Utc::now() - ChronoDuration::days(20)).to_rfc3339();
        raw_conn
            .execute(
                "UPDATE transfers SET created_at = ?1 WHERE id = ?2",
                rusqlite::params![old_ts, old_rec.id],
            )
            .unwrap();
    }

    let (base, web_srv, shared_cfg, _admin_auth, security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-grpb", TEST_ADMIN_PWD).await;

    // B1: Strictly read-only Security Checkup (explicit statuses, honest unverified, NO fake numeric score!)
    let checkup: serde_json::Value = sess
        .get("/api/security/checkup")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        checkup.get("score").is_none(),
        "must never display a fake numeric security score"
    );
    let global_items = checkup["global_items"].as_array().unwrap();
    assert!(global_items
        .iter()
        .any(|i| i["id"] == "global.remote_sftp_perms" && i["status"] == "unverified"));
    assert!(global_items
        .iter()
        .any(|i| i["id"] == "global.offline_copies" && i["status"] == "unverified"));
    assert_eq!(checkup["jobs"][0]["job_id"], "grpb-job");
    assert!(
        checkup["jobs"][0]["available_disk_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // B3: Isolated non-overwriting Backup Recovery Drill!
    let drill_parent = tmp.path().join("isolated-drills");
    let drill: serde_json::Value = sess
        .post("/api/jobs/grpb-job/drill")
        .json(&serde_json::json!({
            "transfer_id": new_rec.id,
            "isolated_dir": drill_parent.display().to_string()
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(drill["file_integrity_ok"], true);
    assert_eq!(drill["decrypt_ok"], true);
    assert_eq!(drill["restore_ok"], true);
    assert_eq!(
        drill["business_usability"], "unverified",
        "recovery drill must NEVER claim database/business recovery verified"
    );
    let restored_out = PathBuf::from(drill["isolated_output_path"].as_str().unwrap());
    assert!(restored_out.starts_with(&drill_parent));
    assert_eq!(fs::read(&restored_out).unwrap(), payload_new);

    // B4: Manual pin protects expired copy; unpinning requires step-up; retention moves to quarantine trash & distinguishes quarantined vs freed bytes!
    let pin_resp = sess
        .post(&format!("/api/jobs/grpb-job/backups/{}/pin", old_rec.id))
        .json(&serde_json::json!({ "pinned": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(pin_resp.status(), reqwest::StatusCode::OK);

    // Enable retention in runtime config
    {
        let mut w = shared_cfg.write().unwrap();
        w.jobs[0].retention.enabled = true;
    }
    let dry_pinned: serde_json::Value = sess
        .post("/api/jobs/grpb-job/retention?dry_run=true")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry_pinned["deleted"], 0);
    assert_eq!(dry_pinned["quarantined"], 0);

    // Unpin requires step-up
    let unpin_403 = sess
        .post(&format!("/api/jobs/grpb-job/backups/{}/pin", old_rec.id))
        .json(&serde_json::json!({ "pinned": false }))
        .send()
        .await
        .unwrap();
    let unpin_tok = sess.step_up_from_403(TEST_ADMIN_PWD, unpin_403).await;
    let unpin_ok = sess
        .post(&format!("/api/jobs/grpb-job/backups/{}/pin", old_rec.id))
        .header("X-MavltBackup-StepUp", &unpin_tok)
        .json(&serde_json::json!({ "pinned": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(unpin_ok.status(), reqwest::StatusCode::OK);

    // Execute retention -> old_rec moved to .mavltbackup-trash/ (quarantined_bytes > 0, freed_bytes == 0!)
    let dry_unpinned: serde_json::Value = sess
        .post("/api/jobs/grpb-job/retention?dry_run=true")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let plan_digest = dry_unpinned["plan_digest"].as_str().unwrap().to_string();
    let ret_tok = sess
        .step_up_bound(
            TEST_ADMIN_PWD,
            "job.retention.exec",
            "grpb-job",
            Some(&plan_digest),
        )
        .await;
    let ret_exec: serde_json::Value = sess
        .post(&format!(
            "/api/jobs/grpb-job/retention?dry_run=false&expected_plan_digest={plan_digest}"
        ))
        .header("X-MavltBackup-StepUp", &ret_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ret_exec["quarantined"], 1);
    assert!(ret_exec["quarantined_bytes"].as_u64().unwrap() > 0);
    assert_eq!(
        ret_exec["freed_bytes"], 0,
        "quarantined move must NOT be reported as permanently freed bytes"
    );

    let trash_list: serde_json::Value = sess
        .get("/api/jobs/grpb-job/trash")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trash_list["count"], 1);

    // Restore quarantined copy from trash!
    let rest_resp = sess
        .post(&format!("/api/jobs/grpb-job/trash/{}/restore", old_rec.id))
        .send()
        .await
        .unwrap();
    assert_eq!(rest_resp.status(), reqwest::StatusCode::OK);
    assert!(Path::new(&old_rec.local_path).exists());

    // B2: Persistent `pause_destructive_ops` survives DB reopen, blocks Ops write & retention while read-only backup STILL works!
    let pause_ok = sess
        .post("/api/security/pause-ops")
        .json(&serde_json::json!({ "paused": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(pause_ok.status(), reqwest::StatusCode::OK);

    // Survives reopening SQLite database!
    let db_reopened = Database::open(&cfg.resolved_db_path()).unwrap();
    assert!(db_reopened.is_destructive_ops_paused());

    // Ops mkdir write MUST be blocked while paused!
    let mkdir_blocked = sess
        .post("/api/files/mkdir")
        .json(&serde_json::json!({ "server_id": "ops-b", "parent_path": "/backups", "name": "blocked-dir" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mkdir_blocked.status(), reqwest::StatusCode::FORBIDDEN);

    // Retention is skipped while paused, yet read-only scheduled backup STILL SUCCEEDS!
    write_file_with_mtime(
        &remote_root.join("backups/b-third.sql.gz"),
        b"GROUP-B-THIRD-READONLY",
        now,
    );
    let mut paused_job = shared_cfg.read().unwrap().jobs[0].clone();
    paused_job.retention.enabled = true;
    let paused_run = runner
        .run_job(&cfg, &paused_job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(paused_run.status, "success");
    assert_eq!(paused_run.files_downloaded, 1);
    assert!(
        paused_run.retention.is_none(),
        "retention must be skipped while destructive ops are paused"
    );

    // Unpausing requires step-up verification!
    let unpause_403 = sess
        .post("/api/security/pause-ops")
        .json(&serde_json::json!({ "paused": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(unpause_403.status(), reqwest::StatusCode::FORBIDDEN);
    let unpause_tok = sess.step_up_from_403(TEST_ADMIN_PWD, unpause_403).await;
    let unpause_ok = sess
        .post("/api/security/pause-ops")
        .header("X-MavltBackup-StepUp", &unpause_tok)
        .json(&serde_json::json!({ "paused": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(unpause_ok.status(), reqwest::StatusCode::OK);
    assert!(!db.is_destructive_ops_paused());

    // B2: One-click Lock All Sessions immediately revokes ALL sessions and closes SSE streams!
    let sess2 = TestWebSession::login(&base, "page-grpb-2", TEST_ADMIN_PWD).await;
    let sse2 = sess2
        .get("/api/events")
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse2.status(), reqwest::StatusCode::OK);

    let lock_all_resp = sess.post("/api/security/lock-all").send().await.unwrap();
    assert_eq!(lock_all_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(security.active_session_count(), 0);

    let sse2_body = tokio::time::timeout(Duration::from_secs(5), sse2.text())
        .await
        .expect("lock-all must close all SSE streams")
        .unwrap();
    assert!(sse2_body.contains("session_locked"));
    assert_eq!(
        sess.get("/api/overview").send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sess2.get("/api/overview").send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    web_srv.abort();
    ssh_srv.abort();
}
