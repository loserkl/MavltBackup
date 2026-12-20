//! Integration test suite: `notifications`.

mod common;
use common::*;

// ---------------------------------------------------------------------------
// Test 6: Webhook Failure -> Recovery Alerts (HMAC Verified) + N-Day Retention
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_webhook_failure_recovery_and_retention() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    write_file_with_mtime(
        &remote_root.join("backups/a.sql.gz"),
        b"dump-A",
        1_700_000_100,
    );
    write_file_with_mtime(
        &remote_root.join("backups/b.sql.gz"),
        b"dump-B",
        1_700_000_200,
    );
    write_file_with_mtime(
        &remote_root.join("backups/c.sql.gz"),
        b"dump-C",
        1_700_000_300,
    );

    // Start local Axum webhook receiver capturing bodies + HMAC headers
    type CapturedWebhooks = Arc<StdMutex<Vec<(String, String)>>>;
    let received: CapturedWebhooks = Arc::new(StdMutex::new(Vec::new()));
    let rec_clone = received.clone();
    let webhook_app = Router::new()
        .route(
            "/hook",
            post(
                |AxumState(store): AxumState<CapturedWebhooks>,
                 headers: HeaderMap,
                 body: String| async move {
                    let sig = headers
                        .get("X-MavltBackup-Signature-256")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    store.lock().unwrap().push((sig, body));
                    "ok"
                },
            ),
        )
        .with_state(rec_clone);

    let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_port = hook_listener.local_addr().unwrap().port();
    let hook_srv = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, webhook_app).await;
    });

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("correct-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(6),
        0,
    )
    .await;

    let (mut cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    let hmac_secret = "webhook-hmac-key";
    secrets
        .set("hook-sec", &SecretString::new(hmac_secret), true)
        .unwrap();
    db.upsert_secret_binding("hook-sec", "webhook", &[])
        .unwrap();
    cfg.notifications.push(NotificationConfig {
        name: "local-test".into(),
        enabled: true,
        kind: NotificationKind::Generic,
        url: format!("http://127.0.0.1:{hook_port}/hook"),
        url_secret_ref: None,
        secret_ref: Some("vault:hook-sec".into()),
        on_failure: true,
        on_recovery: true,
        on_success: false,
        on_retention_error: true,
        timeout_secs: 5,
        custom_headers: Default::default(),
        allow_private_target: true,
        include_details: false,
    });

    let mut job = base_job("alert-ret", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 1;

    // 1. Trigger a failure (wrong password) -> Failure webhook MUST fire with valid HMAC!
    secrets
        .set("ssh-pass", &SecretString::new("WRONG-PASS"), true)
        .unwrap();
    let fail_res = runner
        .run_job(&cfg, &job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(fail_res.status, "failed");

    // 2. Fix password and run -> Recovery webhook MUST fire!
    secrets
        .set("ssh-pass", &SecretString::new("correct-pass"), true)
        .unwrap();
    let ok_res = runner
        .run_job(&cfg, &job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(ok_res.status, "success");
    assert_eq!(ok_res.files_downloaded, 3);

    // Verify both webhooks arrived with valid HMAC-SHA256 signatures
    let events = received.lock().unwrap().clone();
    assert_eq!(events.len(), 2);
    for (sig, body) in &events {
        let mut mac = HmacSha256::new_from_slice(hmac_secret.as_bytes()).unwrap();
        mac.update(body.as_bytes());
        let expected_sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        assert_eq!(sig, &expected_sig);
    }
    assert!(events[0].1.contains("\"event\":\"failure\""));
    assert!(events[1].1.contains("\"event\":\"recovery\""));

    // 3. Fast-forward 10 days -> retention keeps min_keep_count=1: MUST keep newest `c.sql.gz` + sidecar,
    //    and prune older `a.sql.gz` & `b.sql.gz` + their sidecars!
    let rep = run_retention(
        &db,
        &job,
        None,
        24,
        false,
        Utc::now() + ChronoDuration::days(10),
    )
    .unwrap();
    assert_eq!(rep.kept, 1);
    assert_eq!(rep.deleted, 2);
    assert!(
        local_dir.join("c.sql.gz").exists(),
        "newest backup c.sql.gz must be kept"
    );
    assert!(
        local_dir.join("c.sql.gz.sha256").exists(),
        "newest sidecar c.sql.gz.sha256 must be kept"
    );
    assert_eq!(fs::read(local_dir.join("c.sql.gz")).unwrap(), b"dump-C");
    assert!(
        !local_dir.join("a.sql.gz").exists(),
        "older a.sql.gz must be pruned"
    );
    assert!(
        !local_dir.join("a.sql.gz.sha256").exists(),
        "older a.sql.gz.sha256 must be pruned"
    );
    assert!(
        !local_dir.join("b.sql.gz").exists(),
        "older b.sql.gz must be pruned"
    );
    assert!(
        !local_dir.join("b.sql.gz.sha256").exists(),
        "older b.sql.gz.sha256 must be pruned"
    );

    hook_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_instance_keyring_isolation_atomic_binding_host_fp_and_redacted_webhooks() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    // 1. Spawn local redirector & target receivers for webhook SSRF/redirect/anonymization checks
    let received_payloads: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
    let redirect_second_hop_hits = Arc::new(AtomicUsize::new(0));
    let rp_c = received_payloads.clone();
    let hop_c = redirect_second_hop_hits.clone();
    let hook_app = Router::new()
        .route(
            "/ok/{token}",
            post(move |body: String| {
                let rp = rp_c.clone();
                async move {
                    rp.lock().unwrap().push(body);
                    axum::http::StatusCode::OK
                }
            }),
        )
        .route(
            "/fail/{token}",
            post(|| async {
                (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "CANARY_ERR_BODY_LEAK_555",
                )
            }),
        )
        .route(
            "/hop2",
            post(move || {
                let h = hop_c.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    axum::http::StatusCode::OK
                }
            }),
        )
        .route(
            "/redir",
            post(|| async {
                (
                    axum::http::StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "/hop2")],
                    "redirecting",
                )
            }),
        );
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
        deterministic_ed25519(114),
        0,
    )
    .await;

    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();
    secrets
        .set("ops-only-pass", &SecretString::new("pass"), true)
        .unwrap();
    db.upsert_secret_binding("ops-only-pass", "ops", &[])
        .unwrap();
    secrets
        .set("unbound-pass", &SecretString::new("pass"), true)
        .unwrap();
    // Deliberately leave `unbound-pass` with NO entry in secret_bindings!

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
    let sess = TestWebSession::login(&base, "page-phase2-a4", TEST_ADMIN_PWD).await;

    // 2. Atomic secret + DB binding rollback on SQLite write failure!
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TRIGGER fail_bind_insert BEFORE INSERT ON secret_bindings BEGIN SELECT RAISE(ABORT, 'binding write failed'); END;",
            )
            .unwrap();
    }
    let set_body = serde_json::json!({
        "name": "atomic-sec",
        "value": "super-atomic-secret",
        "prefer_vault": true,
        "purpose": "backup",
        "allowed_hosts": ["127.0.0.1"]
    });
    let s403 = sess
        .post("/api/secrets")
        .json(&set_body)
        .send()
        .await
        .unwrap();
    let stok = sess.step_up_from_403(TEST_ADMIN_PWD, s403).await;
    let s500 = sess
        .post("/api/secrets")
        .header("X-MavltBackup-StepUp", &stok)
        .json(&set_body)
        .send()
        .await
        .unwrap();
    assert_eq!(s500.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        secrets.resolve("vault:atomic-sec").is_err(),
        "failed DB binding MUST roll back secret store so no orphan secret remains!"
    );
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        raw_conn
            .execute_batch("DROP TRIGGER fail_bind_insert;")
            .unwrap();
    }

    // 3. Unbound secret AND wrong-purpose secret (`ops` used in `backup`) MUST be blocked at runtime!
    let mut bad_unbound_job = base_job("a4-unbound", ssh_port, local_dir.clone());
    bad_unbound_job.ssh.password_ref = Some("vault:unbound-pass".into());
    bad_unbound_job.retry.max_retries = 0;
    let r_unb = runner
        .run_job(&cfg, &bad_unbound_job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_unb.status, "failed");

    let mut bad_purpose_job = base_job("a4-wrong-purpose", ssh_port, local_dir.clone());
    bad_purpose_job.ssh.password_ref = Some("vault:ops-only-pass".into());
    bad_purpose_job.retry.max_retries = 0;
    let r_purp = runner
        .run_job(&cfg, &bad_purpose_job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_purp.status, "failed");

    // 4. Web API blocks introducing new env:/file: secret references!
    let mut env_job = base_job("a4-env-block", ssh_port, local_dir.clone());
    env_job.ssh.password_ref = Some("env:SSH_PASS_SECRET".into());
    let env_resp = sess
        .post("/api/jobs")
        .json(&serde_json::to_value(&env_job).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(env_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // 5. Host key trust REQUIRES expected_fingerprint and rejects mismatch!
    let trust_missing_fp = sess
        .post("/api/host-keys/trust")
        .json(&serde_json::json!({ "host": "127.0.0.1", "port": ssh_port }))
        .send()
        .await
        .unwrap();
    assert_eq!(trust_missing_fp.status(), reqwest::StatusCode::BAD_REQUEST);

    let trust_wrong_body = serde_json::json!({
        "host": "127.0.0.1",
        "port": ssh_port,
        "expected_fingerprint": "SHA256:WRONGFINGERPRINT000000000000000000000000000"
    });
    let t403 = sess
        .post("/api/host-keys/trust")
        .json(&trust_wrong_body)
        .send()
        .await
        .unwrap();
    let ttok = sess.step_up_from_403(TEST_ADMIN_PWD, t403).await;
    let t_mismatch = sess
        .post("/api/host-keys/trust")
        .header("X-MavltBackup-StepUp", &ttok)
        .json(&trust_wrong_body)
        .send()
        .await
        .unwrap();
    assert_eq!(t_mismatch.status(), reqwest::StatusCode::CONFLICT);

    // 6. Webhook URL hardening + synthetic canary redaction scan
    let canary_url_tok = "CANARY_SECRET_TOKEN_9988";
    let canary_job_id = "CANARY_JOB_ID_SECRET_7766";
    let canary_err_msg = "CANARY_FILE_SECRET_PATH=/etc/shadow/secret.sql";

    // (a) Unapproved private IP URL blocked with 400
    let priv_block = sess
        .post("/api/notifications")
        .json(&serde_json::json!({
            "name": "priv-blocked",
            "enabled": true,
            "kind": "generic",
            "url": format!("http://127.0.0.1:{hook_port}/ok/{canary_url_tok}"),
            "allow_private_target": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(priv_block.status(), reqwest::StatusCode::BAD_REQUEST);

    // (b) Approved local webhook saves tokenized URL into SecretStore and masks GET /api/notifications to domain-only!
    let hook_ok_body = serde_json::json!({
        "name": "a4-local-hook",
        "enabled": true,
        "kind": "generic",
        "url": format!("http://127.0.0.1:{hook_port}/ok/{canary_url_tok}"),
        "allow_private_target": true,
        "include_details": false,
        "on_failure": true,
        "on_recovery": true
    });
    let n403 = sess
        .post("/api/notifications")
        .json(&hook_ok_body)
        .send()
        .await
        .unwrap();
    let ntok = sess.step_up_from_403(TEST_ADMIN_PWD, n403).await;
    let n_ok = sess
        .post("/api/notifications")
        .header("X-MavltBackup-StepUp", &ntok)
        .json(&hook_ok_body)
        .send()
        .await
        .unwrap();
    assert_eq!(n_ok.status(), reqwest::StatusCode::OK);

    // Domain-only display: GET /api/notifications MUST NOT contain token or path!
    let list_text = sess
        .get("/api/notifications")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !list_text.contains(canary_url_tok),
        "notification list leaked URL token!"
    );
    assert!(
        !list_text.contains("/ok/"),
        "notification list leaked URL path!"
    );

    // (c) Send failure alert via Notifier directly: default include_details=false MUST anonymize job_id and strip error/path!
    let notifier = Notifier::new(secrets.clone()).unwrap();
    let saved_ch = {
        let c = AppConfig::load(&cfg_path).unwrap();
        c.notifications
            .into_iter()
            .find(|n| n.name == "a4-local-hook")
            .unwrap()
    };
    let fake_payload = mavltbackup::notify::AlertPayload {
        event: mavltbackup::notify::AlertEventKind::Failure,
        job_id: canary_job_id.into(),
        job_name: canary_job_id.into(),
        run_id: "r-canary".into(),
        host: "10.9.8.7".into(),
        status: "failed".into(),
        files_downloaded: 0,
        files_skipped: 0,
        files_failed: 1,
        bytes_downloaded: 0,
        duration_ms: 10,
        retention_deleted: 0,
        message: canary_err_msg.into(),
        timestamp: Utc::now().to_rfc3339(),
        node_hostname: "test-node".into(),
    };
    notifier.send_one(&saved_ch, &fake_payload).await.unwrap();
    let sent = received_payloads.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].contains("\"event\":\"failure\""));
    assert!(sent[0].contains("\"job_ref\":\"job:"));
    assert!(
        !sent[0].contains(canary_job_id),
        "default webhook leaked real job_id!"
    );
    assert!(
        !sent[0].contains(canary_err_msg),
        "default webhook leaked error/path!"
    );
    assert!(
        !sent[0].contains(canary_url_tok),
        "default webhook leaked URL token!"
    );

    // (d) Redirecting webhook MUST fail (no auto-follow!) and second hop gets 0 hits!
    let redir_ch = NotificationConfig {
        name: "redir-test".into(),
        enabled: true,
        kind: NotificationKind::Generic,
        url: format!("http://127.0.0.1:{hook_port}/redir"),
        url_secret_ref: None,
        secret_ref: None,
        on_failure: true,
        on_recovery: true,
        on_success: false,
        on_retention_error: true,
        timeout_secs: 5,
        custom_headers: Default::default(),
        allow_private_target: true,
        include_details: false,
    };
    assert!(
        notifier
            .send_one(&redir_ch, &mavltbackup::notify::AlertPayload::test_sample())
            .await
            .is_err(),
        "HTTP 302 redirect must be rejected"
    );
    assert_eq!(
        redirect_second_hop_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be contacted"
    );

    // (e) Failing webhook error MUST redact upstream response body & URL token!
    let fail_ch = NotificationConfig {
        name: "fail-redact".into(),
        enabled: true,
        kind: NotificationKind::Generic,
        url: format!("http://127.0.0.1:{hook_port}/fail/{canary_url_tok}"),
        url_secret_ref: None,
        secret_ref: None,
        on_failure: true,
        on_recovery: true,
        on_success: false,
        on_retention_error: true,
        timeout_secs: 5,
        custom_headers: Default::default(),
        allow_private_target: true,
        include_details: false,
    };
    let fail_err = notifier
        .send_one(&fail_ch, &mavltbackup::notify::AlertPayload::test_sample())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !fail_err.contains("CANARY_ERR_BODY_LEAK_555"),
        "webhook error leaked response body: {fail_err}"
    );
    assert!(
        !fail_err.contains(canary_url_tok),
        "webhook error leaked URL token: {fail_err}"
    );

    // Audit logs must also contain ZERO synthetic secret canaries!
    let audits_json = serde_json::to_string(&db.list_audit_logs(100).unwrap()).unwrap();
    assert!(!audits_json.contains(canary_url_tok));
    assert!(!audits_json.contains("super-atomic-secret"));

    web_srv.abort();
    ssh_srv.abort();
    hook_srv.abort();
}
