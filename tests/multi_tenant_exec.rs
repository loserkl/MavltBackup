//! Integration test suite: `multi_tenant_exec`.

mod common;
use common::*;

// ---------------------------------------------------------------------------
// Test 9: Multi-Tenant Directory Latest-Per-Subdir + Max-Age Cutoff
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_directory_latest_per_subdir_and_max_age_multi_tenant() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    let now = Utc::now().timestamp() as u64;

    for tenant in ["tenant-c", "tenant-a", "tenant-b"] {
        let dir = remote_root.join("var/backups/tenants").join(tenant);
        write_file_with_mtime(&dir.join("backup.sh"), b"#!/bin/bash\n", now - 60);
        write_file_with_mtime(&dir.join("log.txt"), b"ok\n", now - 60);
        write_file_with_mtime(
            &dir.join(format!("tenant_db_{tenant}-old.sql.gz")),
            b"ancient",
            now - 10 * 86_400,
        );
        write_file_with_mtime(
            &dir.join(format!("tenant_db_{tenant}-prev.sql.gz")),
            b"previous",
            now - 3600,
        );
        write_file_with_mtime(
            &dir.join(format!("tenant_db_{tenant}-latest.sql.gz")),
            format!("newest-{tenant}").as_bytes(),
            now - 120,
        );
    }
    // Also add an expired-only tenant whose only dump is 20 days old -> excluded by max_age_days=5
    let stale_dir = remote_root.join("var/backups/tenants/stale_tenant");
    write_file_with_mtime(
        &stale_dir.join("tenant_db_stale-old.sql.gz"),
        b"too-old",
        now - 20 * 86_400,
    );

    let (port, srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(13),
        0,
    )
    .await;

    let (cfg, _db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();

    let mut job = base_job("multi-tenant-job", port, local_dir.clone());
    job.source.mode = SourceMode::Directory;
    job.source.remote_path = "/var/backups/tenants".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.latest_per_subdir = 1;
    job.source.max_age_days = 5;

    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(summary.status, "success");
    assert_eq!(summary.files_scanned, 3);
    assert_eq!(summary.files_downloaded, 3);

    for tenant in ["tenant-c", "tenant-a", "tenant-b"] {
        assert_eq!(
            fs::read(
                local_dir
                    .join(tenant)
                    .join(format!("tenant_db_{tenant}-latest.sql.gz"))
            )
            .unwrap(),
            format!("newest-{tenant}").as_bytes()
        );
        assert!(!local_dir
            .join(tenant)
            .join(format!("tenant_db_{tenant}-prev.sql.gz"))
            .exists());
        assert!(!local_dir.join(tenant).join("backup.sh").exists());
        assert!(!local_dir.join(tenant).join("log.txt").exists());
    }
    assert!(!local_dir.join("stale_tenant").exists());

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 10: Hardened Remote Pre-Exec (ScriptPath, ManualOnly, InlineScript, Fail Abort & Redaction)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_hardened_pre_exec_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(remote_root.join("backups")).unwrap();

    let exec_counter = Arc::new(AtomicUsize::new(0));
    let (port, srv) = spawn_test_ssh_server_with_counter(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(14),
        0,
        exec_counter.clone(),
    )
    .await;

    let (mut cfg, _db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    cfg.security.allow_remote_exec = true;
    cfg.security.allow_inline_scripts = true;
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();

    let mut job = base_job("pre-exec-job", port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.pre_exec = PreExecConfig {
        enabled: true,
        mode: PreExecMode::ScriptPath,
        trigger: PreExecTrigger::ManualOnly,
        script_path: Some("/var/backups/tenants/tenant-a/backup.sh".into()),
        args: vec!["--tenant=tenant-a".into()],
        inline_script: None,
        timeout_secs: 30,
        wait_after_secs: 0,
        ..Default::default()
    };

    // 1. Scheduled trigger must SKIP manual_only pre_exec (and empty /backups fails safely with no_matches)
    let sched_run = runner
        .run_job(&cfg, &job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(sched_run.status, "failed");
    assert!(sched_run
        .error_message
        .as_deref()
        .unwrap_or("")
        .contains("未匹配到备份文件，已暂停自动清理"));
    assert_eq!(exec_counter.load(Ordering::SeqCst), 0);
    assert_eq!(sched_run.files_downloaded, 0);

    // 2. Manual trigger EXECUTES script_path and immediately pulls newly generated dump
    let manual_run = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(manual_run.status, "success");
    assert_eq!(exec_counter.load(Ordering::SeqCst), 1);
    assert_eq!(manual_run.files_downloaded, 1);
    assert!(local_dir.join("script_dump_1.sql.gz").exists());

    // 3. InlineScript + Trigger::Always runs over SSH stdin during scheduled trigger
    job.pre_exec.mode = PreExecMode::InlineScript;
    job.pre_exec.trigger = PreExecTrigger::Always;
    job.pre_exec.inline_script = Some("#!/bin/bash\necho INLINE_MARKER\n".into());
    let inline_run = runner
        .run_job(&cfg, &job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(inline_run.status, "success");
    assert_eq!(exec_counter.load(Ordering::SeqCst), 2);
    assert!(local_dir.join("inline_dump_2.sql.gz").exists());

    // 4. Non-zero exit aborts job as failed, redacts password in stderr, and never prunes existing backups
    job.pre_exec.mode = PreExecMode::ScriptPath;
    job.pre_exec.script_path = Some("/var/backups/tenants/tenant-a/fail.sh".into());
    job.pre_exec.inline_script = None;
    let fail_run = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(fail_run.status, "failed");
    let err = fail_run.error_message.unwrap_or_default();
    assert!(
        err.contains("-p[REDACTED]"),
        "stderr password must be redacted: {err}"
    );
    assert!(
        !err.contains("TopSecret999"),
        "raw password leaked in error: {err}"
    );
    assert!(local_dir.join("script_dump_1.sql.gz").exists());

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 11: Multi-Tenant Per-Subdir .sh Exec + Live Progress Events + Remote Browse & Notify API
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_multi_tenant_per_subdir_sh_exec_progress_and_browse() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    let now = Utc::now().timestamp() as u64;

    // Multi-tenant layout: every tenant folder contains its own .sh script
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/tenant-c/backup.sh"),
        b"#!/bin/bash\n",
        now - 60,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/tenant-a/backup.sh"),
        b"#!/bin/bash\n",
        now - 60,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/tenant-b/dump_tenant_b.sh"),
        b"#!/bin/bash\n",
        now - 60,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/skip_me/backup.sh"),
        b"#!/bin/bash\n",
        now - 60,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/broken_tenant/backup.sh"),
        b"#!/bin/bash\n",
        now - 60,
    );

    let exec_counter = Arc::new(AtomicUsize::new(0));
    let (port, srv) = spawn_test_ssh_server_with_counter(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(15),
        0,
        exec_counter.clone(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.security.allow_remote_exec = true;
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();

    let mut job = base_job("multi-tenant-sh", port, local_dir.clone());
    job.source.mode = SourceMode::Directory;
    job.source.remote_path = "/var/backups/tenants".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.latest_per_subdir = 1;
    job.pre_exec = PreExecConfig {
        enabled: true,
        mode: PreExecMode::PerSubdirScript,
        trigger: PreExecTrigger::ManualOnly,
        script_name: Some("*.sh".into()),
        exclude_subdirs: vec!["skip_me".into()],
        continue_on_error: true,
        run_in_script_dir: true,
        timeout_secs: 30,
        wait_after_secs: 0,
        ..Default::default()
    };

    let mut rx = runner.subscribe_events();
    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();

    // 4 non-excluded tenants executed (broken_tenant, tenant-c, tenant-a, tenant-b); skip_me skipped
    assert_eq!(exec_counter.load(Ordering::SeqCst), 4);
    assert_eq!(summary.files_downloaded, 3);
    assert_eq!(summary.files_failed, 1); // broken_tenant script failure counted
    assert_eq!(summary.status, "partial");

    // Verify all 3 healthy tenants exported and downloaded into their own subdirs
    for tenant in ["tenant-c", "tenant-a", "tenant-b"] {
        let dir = local_dir.join(tenant);
        let files: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".sql.gz"))
            .collect();
        assert_eq!(files.len(), 1, "expected 1 fresh dump for tenant {tenant}");
    }
    assert!(!local_dir.join("skip_me").exists());

    // Verify live progress events & rich run_finished summary event were emitted
    let mut saw_pre_exec_progress = false;
    let mut saw_dl_progress = false;
    let mut saw_finished_summary = false;
    while let Ok(ev) = rx.try_recv() {
        if ev.kind == "run_progress" {
            if let Some(p) = ev.progress {
                if p.phase == "pre_exec" && p.pre_exec_total == 4 {
                    saw_pre_exec_progress = true;
                }
                if p.phase == "downloading" && p.files_total == 3 {
                    saw_dl_progress = true;
                }
            }
        }
        if ev.kind == "run_finished" {
            if let Some(sum) = ev.summary {
                assert_eq!(sum.files_downloaded, 3);
                assert_eq!(sum.job_id, "multi-tenant-sh");
                saw_finished_summary = true;
            }
        }
    }
    assert!(saw_pre_exec_progress, "expected pre_exec progress events");
    assert!(saw_dl_progress, "expected downloading progress events");
    assert!(
        saw_finished_summary,
        "expected run_finished event with summary"
    );
    assert!(
        runner.get_job_progress("multi-tenant-sh").is_none(),
        "progress must clear after run"
    );

    // Verify embedded Web API: browse-remote-draft detects tenant .sh scripts + notify settings persist
    let cfg_path = tmp.path().join("web_cfg.toml");
    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web_srv, _, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-test-11", TEST_ADMIN_PWD).await;

    let browse_resp: serde_json::Value = sess
        .post("/api/browse-remote-draft")
        .json(&serde_json::json!({
            "ssh": job.ssh,
            "path": "/var/backups/tenants"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = browse_resp["entries"].as_array().unwrap();
    let tenant_b_entry = entries.iter().find(|e| e["name"] == "tenant-b").unwrap();
    assert_eq!(
        tenant_b_entry["scripts"],
        serde_json::json!(["dump_tenant_b.sh"])
    );

    let ns_upd: serde_json::Value = sess
        .post("/api/settings/notifications")
        .json(&serde_json::json!({
            "desktop_notifications": true,
            "desktop_notify_on_success": true,
            "desktop_notify_on_failure": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ns_upd["desktop_notifications"], true);

    web_srv.abort();
    srv.abort();
}

#[tokio::test]
async fn test_multi_tenant_exclude_subdirs_skips_backup_scripts_and_preview() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let now = Utc::now().timestamp() as u64;
    // Active tenants that MUST be backed up (and run .sh)
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/tenant_a/a.sql.gz"),
        b"TENANT-A-DATA",
        now - 30,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/tenant_a/backup.sh"),
        b"#!/bin/sh\necho ok\n",
        now - 30,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/tenant_b/b.sql.gz"),
        b"TENANT-B-DATA",
        now - 20,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/tenant_b/backup.sh"),
        b"#!/bin/sh\necho ok\n",
        now - 20,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/region_cn/prod/prod.sql.gz"),
        b"CN-PROD-DATA",
        now - 10,
    );

    // Ignored folders (exact name, glob, and nested relative path) that MUST be skipped for BOTH files & .sh scripts!
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/demo/demo.sql.gz"),
        b"IGNORED-DEMO",
        now - 5,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/demo/sub/deep.sql.gz"),
        b"IGNORED-DEMO-DEEP",
        now - 5,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/demo/backup.sh"),
        b"#!/bin/sh\necho demo\n",
        now - 5,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/tmp_sandbox/tmp.sql.gz"),
        b"IGNORED-TMP",
        now - 5,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/tmp_sandbox/backup.sh"),
        b"#!/bin/sh\necho tmp\n",
        now - 5,
    );
    write_file_with_mtime(
        &remote_root.join("var/backups/tenants/region_cn/staging/stg.sql.gz"),
        b"IGNORED-STG",
        now - 5,
    );

    let exec_counter = Arc::new(AtomicUsize::new(0));
    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_counter(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(117),
        0,
        exec_counter.clone(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();
    cfg.security.allow_remote_exec = true;
    cfg.security.allowed_script_prefixes = vec!["/var/backups/tenants".into()];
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
    let sess = TestWebSession::login(&base, "page-mt-exdir", TEST_ADMIN_PWD).await;

    let mut job = base_job("mt-exdir-job", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Directory;
    job.source.remote_path = "/var/backups/tenants".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.latest_per_subdir = 1;
    job.source.max_depth = 4;
    job.pre_exec = PreExecConfig {
        enabled: true,
        mode: PreExecMode::PerSubdirScript,
        trigger: PreExecTrigger::Always,
        script_path: None,
        args: vec![],
        inline_script: None,
        subdir_base_path: None,
        script_name: Some("backup.sh".into()),
        include_subdirs: vec![],
        exclude_subdirs: vec![],
        continue_on_error: true,
        run_in_script_dir: true,
        timeout_secs: 60,
        wait_after_secs: 0,
        max_parallel: 1,
    };

    // 1. Traversal entry in exclude_subdirs MUST be rejected with 400
    let mut bad_job = job.clone();
    bad_job.source.exclude_subdirs = vec!["../etc".into()];
    let bad_resp = sess
        .post("/api/jobs")
        .json(&serde_json::to_value(&bad_job).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // 2. Valid multi-tenant exclude_subdirs (with duplicate & extra slashes) saves normalized & deduplicated!
    job.source.exclude_subdirs = vec![
        " /demo/ ".into(),
        "demo".into(),
        "tmp_*".into(),
        "region_cn/staging".into(),
    ];
    let save_403 = sess
        .post("/api/jobs")
        .json(&serde_json::to_value(&job).unwrap())
        .send()
        .await
        .unwrap();
    let save_tok = sess.step_up_from_403(TEST_ADMIN_PWD, save_403).await;
    let save_ok = sess
        .post("/api/jobs")
        .header("X-MavltBackup-StepUp", &save_tok)
        .json(&serde_json::to_value(&job).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(save_ok.status(), reqwest::StatusCode::OK);
    {
        let cur = shared_cfg.read().unwrap();
        assert_eq!(
            cur.jobs[0].source.exclude_subdirs,
            vec!["demo", "tmp_*", "region_cn/staging"]
        );
    }

    // 3. Web remote preview excludes BOTH ignored folders' files AND their per-subdir .sh scripts!
    let preview: serde_json::Value = sess
        .post("/api/jobs/mt-exdir-job/preview-remote")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut prev_files: Vec<String> = preview["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["relative_path"].as_str().unwrap().to_string())
        .collect();
    prev_files.sort();
    assert_eq!(
        prev_files,
        vec![
            "region_cn/prod/prod.sql.gz",
            "tenant_a/a.sql.gz",
            "tenant_b/b.sql.gz",
        ]
    );
    let mut prev_scripts: Vec<String> = preview["tenant_scripts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["subdir_name"].as_str().unwrap().to_string())
        .collect();
    prev_scripts.sort();
    assert_eq!(prev_scripts, vec!["tenant_a", "tenant_b"]);

    // 4. Actual run downloads ONLY non-ignored folders and executes ONLY the 2 non-ignored tenant scripts!
    let saved_cfg = shared_cfg.read().unwrap().clone();
    let saved_job = saved_cfg.jobs[0].clone();
    let res = runner
        .run_job(&saved_cfg, &saved_job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(res.status, "success", "err={:?}", res.error_message);
    assert_eq!(res.files_downloaded, 3);
    assert_eq!(
        exec_counter.load(Ordering::SeqCst),
        2,
        "ignored tenant folders must NOT execute their .sh scripts"
    );

    assert_eq!(
        fs::read(local_dir.join("tenant_a/tenant_tenant_a_fresh_1.sql.gz")).unwrap(),
        b"fresh-tenant_a-1"
    );
    assert_eq!(
        fs::read(local_dir.join("tenant_b/tenant_tenant_b_fresh_2.sql.gz")).unwrap(),
        b"fresh-tenant_b-2"
    );
    assert_eq!(
        fs::read(local_dir.join("region_cn/prod/prod.sql.gz")).unwrap(),
        b"CN-PROD-DATA"
    );
    assert!(!local_dir.join("demo").exists());
    assert!(!local_dir.join("tmp_sandbox").exists());
    assert!(!local_dir.join("region_cn/staging").exists());
    // Confirm ignored remote tenant folders had ZERO fresh script dumps generated
    assert_eq!(
        fs::read_dir(remote_root.join("var/backups/tenants/demo"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("_fresh_"))
            .count(),
        0
    );
    assert_eq!(
        fs::read_dir(remote_root.join("var/backups/tenants/tmp_sandbox"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("_fresh_"))
            .count(),
        0
    );

    web_srv.abort();
    ssh_srv.abort();
}
