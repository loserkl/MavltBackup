//! Integration test suite: `web_auth_security`.

mod common;
use common::*;

// ---------------------------------------------------------------------------
// Test 8: Embedded Local Web Console REST API + Bearer Auth Enforcement
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_embedded_web_console_api_and_auth() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, srv, _, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;

    let raw_client = reqwest::Client::new();

    // Embedded HTML UI loads cleanly offline (zero-flash auth gate)
    let html = raw_client
        .get(&base)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains("MarkBackup"));
    assert!(html.contains(r#"id="auth-gate""#));
    assert!(html.contains(r#"class="app-frame hidden""#));

    // API rejects unauthenticated request even on loopback
    let unauth = raw_client
        .get(format!("{base}/api/overview"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Login via real Argon2id challenge + per-page session
    let sess = TestWebSession::login(&base, "page-test-08", TEST_ADMIN_PWD).await;

    // API accepts valid per-page session
    let ok = sess.get("/api/overview").send().await.unwrap();
    assert_eq!(ok.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = ok.json().await.unwrap();
    assert_eq!(body["auth_enabled"], true);

    // Store secret via write-only API requires step-up, then succeeds
    let no_step = sess
        .post("/api/secrets")
        .json(&serde_json::json!({
            "name": "web-stored-pass",
            "value": "PassFromWeb!",
            "prefer_vault": true,
            "purpose": "backup"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_step.status(), reqwest::StatusCode::FORBIDDEN);

    let step_save = sess.step_up_from_403(TEST_ADMIN_PWD, no_step).await;
    let sec_resp = sess
        .post("/api/secrets")
        .header("X-MavltBackup-StepUp", step_save)
        .json(&serde_json::json!({
            "name": "web-stored-pass",
            "value": "PassFromWeb!",
            "prefer_vault": true,
            "purpose": "backup"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sec_resp.status(), reqwest::StatusCode::OK);
    let sec_json: serde_json::Value = sec_resp.json().await.unwrap();
    assert_eq!(sec_json["reference"], "vault:web-stored-pass");

    // List vault secrets (returns key names only, never values!)
    let list_sec: serde_json::Value = sess
        .get("/api/secrets")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        list_sec["vault_keys"],
        serde_json::json!(["web-stored-pass"])
    );
    assert!(!list_sec.to_string().contains("PassFromWeb!"));

    // Upsert & delete webhook notification channel via API (requires step-up!)
    let hook_payload = serde_json::json!({
        "name": "ops-feishu",
        "enabled": true,
        "kind": "feishu",
        "url": "https://open.feishu.cn/open-apis/bot/v2/hook/example-id",
        "secret_ref": null,
        "on_failure": true,
        "on_recovery": true,
        "on_success": false,
        "on_retention_error": true,
        "timeout_secs": 15,
        "custom_headers": {}
    });
    let hook_challenge = sess
        .post("/api/notifications")
        .json(&hook_payload)
        .send()
        .await
        .unwrap();
    let step_hook = sess.step_up_from_403(TEST_ADMIN_PWD, hook_challenge).await;
    let hook_upsert = sess
        .post("/api/notifications")
        .header("X-MavltBackup-StepUp", step_hook)
        .json(&hook_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(hook_upsert.status(), reqwest::StatusCode::OK);

    let hooks: serde_json::Value = sess
        .get("/api/notifications")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hooks.as_array().unwrap().len(), 1);
    assert_eq!(hooks[0]["url_masked"], "https://open.feishu.cn");

    let step_del_hook = sess
        .step_up(TEST_ADMIN_PWD, "notification.delete", "ops-feishu")
        .await;
    let del_hook = sess
        .delete("/api/notifications/ops-feishu")
        .header("X-MavltBackup-StepUp", step_del_hook)
        .send()
        .await
        .unwrap();
    assert_eq!(del_hook.status(), reqwest::StatusCode::OK);

    let del_sec = sess
        .confirmed(sess.delete("/api/secrets/web-stored-pass"))
        .await;
    assert_eq!(del_sec.status(), reqwest::StatusCode::OK);

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 9: Web Console Security Hardening (DNS Rebinding, CSRF, CSP, SSRF, Modular Assets)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_web_console_security_hardening() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, srv, _, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let port: u16 = base.rsplit(':').next().unwrap().parse().unwrap();

    let client = reqwest::Client::new();

    // 1. Verify strict CSP, Cache-Control: no-store & security headers + CSRF meta injection on index.html
    let home = client.get(&base).send().await.unwrap();
    assert_eq!(home.status(), reqwest::StatusCode::OK);
    let csp = home
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(
        home.headers()
            .get("x-frame-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "DENY"
    );
    assert_eq!(
        home.headers()
            .get("x-content-type-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    assert!(home
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));

    let html = home.text().await.unwrap();
    let marker = r#"<meta name="vp-csrf" content=""#;
    let start = html.find(marker).expect("CSRF meta tag missing") + marker.len();
    let end = start + html[start..].find('"').unwrap();
    let csrf_token = &html[start..end];
    assert_eq!(csrf_token.len(), 64);

    // 2. Modular CSS & nested ES Module JS assets serve cleanly
    for asset in [
        "/assets/css/tokens.css",
        "/assets/css/views/jobs.css",
        "/assets/css/views/overview.css",
        "/assets/css/views/servers.css",
        "/assets/css/views/files.css",
        "/assets/css/views/auth.css",
        "/assets/css/views/server_wizard.css",
        "/assets/js/main.js",
        "/assets/js/privacy.js",
        "/assets/js/lib/escape.js",
        "/assets/js/lib/ssh_endpoint.js",
        "/assets/js/lib/diff.js",
        "/assets/js/ui/dropdown.js",
        "/assets/js/ui/primitives.js",
        "/assets/js/core/dispatcher.js",
        "/assets/js/data/templates.js",
        "/assets/js/views/editor.js",
        "/assets/js/views/overview.js",
        "/assets/js/views/ledger.js",
        "/assets/js/views/security_view.js",
        "/assets/js/views/alerts_logs.js",
    ] {
        let r = client.get(format!("{base}{asset}")).send().await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK, "asset failed: {asset}");
    }

    let sess = TestWebSession::login(&base, "page-hardening", TEST_ADMIN_PWD).await;

    let probe = client
        .get(format!("{base}/api/settings/desktop-notify-status"))
        .send()
        .await
        .unwrap();
    assert_eq!(probe.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Neither native action may start a GUI process from an anonymous page,
    // or from a page with a session but no CSRF protection.
    for action in ["authorize-desktop-notify", "test-desktop-notify"] {
        let url = format!("{base}/api/settings/{action}");
        let anonymous = client
            .post(&url)
            .header("Origin", &base)
            .header("X-MavltBackup-Token", csrf_token)
            .send()
            .await
            .unwrap();
        assert_eq!(anonymous.status(), reqwest::StatusCode::UNAUTHORIZED);
        let no_csrf = client
            .post(&url)
            .header("Origin", &base)
            .header("X-MavltBackup-Page-Id", &sess.page_id)
            .bearer_auth(&sess.token)
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);
    }

    // 3. DNS Rebinding defense: reject forged external Host header even with valid session
    let dns_rebind = client
        .get(format!("{base}/api/overview"))
        .header("Host", format!("evil.attacker.com:{port}"))
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .bearer_auth(&sess.token)
        .send()
        .await
        .unwrap();
    assert_eq!(dns_rebind.status(), reqwest::StatusCode::FORBIDDEN);

    // 4. Cross-site browser defense: reject Sec-Fetch-Site: cross-site and bad Origin
    let xsite = sess
        .get("/api/overview")
        .header("Sec-Fetch-Site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(xsite.status(), reqwest::StatusCode::FORBIDDEN);

    let bad_origin = client
        .post(format!("{base}/api/secrets"))
        .header("Origin", "https://evil.example")
        .header("X-MavltBackup-Token", csrf_token)
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .bearer_auth(&sess.token)
        .json(&serde_json::json!({ "name": "x", "value": "y", "prefer_vault": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // 5. CSRF defense: mutating request WITHOUT X-MavltBackup-Token must be blocked
    let no_csrf = client
        .post(format!("{base}/api/secrets"))
        .header("Origin", &base)
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .bearer_auth(&sess.token)
        .json(&serde_json::json!({ "name": "no-csrf", "value": "val", "prefer_vault": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);

    // 6. Valid CSRF + Session + content-bound Step-Up succeeds
    let pre_sec = sess
        .post("/api/secrets")
        .json(&serde_json::json!({ "name": "with-csrf", "value": "val", "prefer_vault": true }))
        .send()
        .await
        .unwrap();
    let step_sec = sess.step_up_from_403(TEST_ADMIN_PWD, pre_sec).await;
    let with_csrf = sess
        .post("/api/secrets")
        .header("X-MavltBackup-StepUp", step_sec)
        .json(&serde_json::json!({ "name": "with-csrf", "value": "val", "prefer_vault": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(with_csrf.status(), reqwest::StatusCode::OK);

    // 7. SSRF defense: block cloud metadata IP & non-HTTPS schemes in webhook URL
    for bad_url in [
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "http://example.com/hook",
    ] {
        let r = sess
            .post("/api/notifications")
            .json(&serde_json::json!({
                "name": "bad-hook",
                "enabled": true,
                "kind": "generic",
                "url": bad_url,
                "secret_ref": null,
                "on_failure": true,
                "on_recovery": true,
                "on_success": false,
                "on_retention_error": true,
                "timeout_secs": 15,
                "custom_headers": {}
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "SSRF URL should be rejected: {bad_url}"
        );
    }

    srv.abort();
}

// ---------------------------------------------------------------------------
// S1: Auth Boundary, Uninitialized/Empty/Corrupt Fail-Closed, Legacy Token Rejection,
//     Single-Use Local Pairing Code, Exact Origin & Cache-Control: no-store
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_auth_boundary_setup_corruption_legacy_token_and_origin_enforcement() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("s1.toml");
    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    // Simulate legacy v0.x config that had static `web.auth_token_ref`
    secrets
        .set(
            "legacy-console-tok",
            &SecretString::new("old-static-token-xyz"),
            true,
        )
        .unwrap();
    cfg.web.auth_token_ref = Some("vault:legacy-console-tok".into());
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, _, admin_auth, _) = spawn_test_web_server(
        cfg_path, cfg, db, secrets, verifier, runner, None, // Uninitialized!
    )
    .await;

    let client = reqwest::Client::new();
    let csrf = TestWebSession::fetch_csrf(&client, &base).await;

    // 1. Public /api/auth/status shows uninitialized + legacy_token_migrated=true + Cache-Control: no-store
    let st_resp = client
        .get(format!("{base}/api/auth/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(st_resp.status(), reqwest::StatusCode::OK);
    assert!(st_resp
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    let st_json: serde_json::Value = st_resp.json().await.unwrap();
    assert_eq!(st_json["initialized"], false);
    assert_eq!(st_json["auth_state"], "uninitialized");
    assert_eq!(st_json["has_pairing_code"], false);
    assert_eq!(st_json["legacy_token_migrated"], true);

    // 2. Open self-registration MUST be rejected (403) when uninitialized without valid pairing code
    let bad_setup = client
        .post(format!("{base}/api/auth/setup"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &csrf)
        .json(&serde_json::json!({
            "pairing_code": "guessed-code",
            "password": "AttackerPassword#1234"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_setup.status(), reqwest::StatusCode::FORBIDDEN);

    // 3. ALL protected endpoints MUST return 401 unauthenticated (even on loopback AND even with legacy static token!)
    let protected_gets = [
        "/api/overview",
        "/api/jobs",
        "/api/runs",
        "/api/transfers",
        "/api/secrets",
        "/api/host-keys",
        "/api/servers",
        "/api/events",
        "/api/audit",
        "/api/system/ssh-keys",
        "/api/settings/security",
        "/api/notifications",
    ];
    for ep in protected_gets {
        let r_anon = client.get(format!("{base}{ep}")).send().await.unwrap();
        assert_eq!(
            r_anon.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "unauthenticated GET {ep} must return 401"
        );
        let r_legacy = client
            .get(format!("{base}{ep}"))
            .bearer_auth("old-static-token-xyz")
            .header("X-MavltBackup-Page-Id", "page-legacy-attempt")
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_legacy.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "legacy static token must NEVER authorize GET {ep}"
        );
    }
    for (ep, body) in [
        ("/api/secrets", serde_json::json!({"name":"x","value":"y"})),
        (
            "/api/files/list",
            serde_json::json!({"server_id":"s1","path":"/"}),
        ),
        ("/api/system/pick-path", serde_json::json!({"kind":"dir"})),
        (
            "/api/host-keys/probe",
            serde_json::json!({"host":"127.0.0.1","port":22}),
        ),
    ] {
        let r = client
            .post(format!("{base}{ep}"))
            .header("Origin", &base)
            .header("X-MavltBackup-Token", &csrf)
            .bearer_auth("old-static-token-xyz")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "legacy static token must NEVER authorize POST {ep}"
        );
    }

    // 4. Empty or corrupted admin_auth.json MUST fail closed (auth_state="corrupted", NO open setup!)
    let auth_file = tmp.path().join("admin_auth.json");
    fs::write(&auth_file, b"").unwrap();
    let st_empty: serde_json::Value = client
        .get(format!("{base}/api/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_empty["auth_state"], "corrupted");
    fs::write(&auth_file, b"{corrupt json").unwrap();
    let st_corrupt: serde_json::Value = client
        .get(format!("{base}/api/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_corrupt["auth_state"], "corrupted");
    assert_eq!(
        client
            .post(format!("{base}/api/auth/setup"))
            .header("Origin", &base)
            .header("X-MavltBackup-Token", &csrf)
            .json(&serde_json::json!({ "pairing_code": "any", "password": "TakeoverPassword#123" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    fs::remove_file(&auth_file).unwrap();

    // 5. Short-lived single-use local pairing code succeeds ONCE and rejects replay
    let (pairing_code, _exp) = admin_auth.create_pairing_code().unwrap();
    let st_pair: serde_json::Value = client
        .get(format!("{base}/api/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_pair["has_pairing_code"], true);

    let ok_setup = client
        .post(format!("{base}/api/auth/setup"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &csrf)
        .json(&serde_json::json!({
            "pairing_code": &pairing_code,
            "password": TEST_ADMIN_PWD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_setup.status(), reqwest::StatusCode::OK);

    let replay_setup = client
        .post(format!("{base}/api/auth/setup"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &csrf)
        .json(&serde_json::json!({
            "pairing_code": &pairing_code,
            "password": "ReplayPassword#999"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_setup.status(), reqwest::StatusCode::FORBIDDEN);

    // 6. Exact (scheme, host, port) Origin check: wrong port or scheme MUST be rejected (403)
    let sess = TestWebSession::login(&base, "page-s1-origin", TEST_ADMIN_PWD).await;
    let wrong_port_origin = client
        .post(format!("{base}/api/auth/challenge"))
        .header("Origin", "http://127.0.0.1:9")
        .header("X-MavltBackup-Token", &csrf)
        .json(&serde_json::json!({ "purpose": "login", "page_id": "page-s1-badport" }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_port_origin.status(), reqwest::StatusCode::FORBIDDEN);

    let wrong_scheme_origin = client
        .get(format!("{base}/api/overview"))
        .header("Origin", base.replace("http://", "https://"))
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .bearer_auth(&sess.token)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_scheme_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // Authenticated /api/overview carries Cache-Control: no-store
    let ov_resp = sess.get("/api/overview").send().await.unwrap();
    assert_eq!(ov_resp.status(), reqwest::StatusCode::OK);
    assert!(ov_resp
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));

    web_srv.abort();
}

// ---------------------------------------------------------------------------
// S2: Per-Page Session Isolation, Non-Extending Background Poll Idle Timeout,
//     SSE Stream Revocation on Logout/Password-Change, Locked Background Backup, CLI Auth
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_per_page_session_idle_sse_revocation_password_change_and_cli_auth() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    write_file_with_mtime(
        &remote_root.join("backups/nightly.sql.gz"),
        b"scheduled-while-locked",
        1_700_000_500,
    );

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(61),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();
    let job = base_job("s2-sched-job", ssh_port, local_dir.clone());
    cfg.jobs = vec![job.clone()];
    // Short idle timeout (30s minimum in config validation, so test idle expiry directly on SessionStore + live 2s override)
    cfg.web.idle_timeout_secs = 30;
    let cfg_path = tmp.path().join("s2.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, _, admin_auth_s2, _) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets,
        verifier,
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;

    // 1. Dual-tab isolation: Tab A's session token CANNOT unlock Tab B (different page_id)!
    let tab_a = TestWebSession::login(&base, "tab-alpha-1111", TEST_ADMIN_PWD).await;
    assert_eq!(
        tab_a.get("/api/overview").send().await.unwrap().status(),
        reqwest::StatusCode::OK
    );

    let tab_b_hijack = tab_a
        .client
        .get(format!("{base}/api/overview"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &tab_a.csrf)
        .header("X-MavltBackup-Page-Id", "tab-beta-2222")
        .bearer_auth(&tab_a.token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        tab_b_hijack.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "Tab A session token MUST NOT unlock Tab B"
    );

    // 2. Open SSE stream terminates immediately upon POST /api/auth/logout!
    let mut sse_resp = tab_a
        .get("/api/events")
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    // Revoke Tab A via logout
    assert_eq!(
        tab_a
            .post("/api/auth/logout")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    // Existing SSE stream MUST finish cleanly within 2 seconds once session is revoked
    let sse_ended = tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(Some(_chunk)) = sse_resp.chunk().await {}
    })
    .await;
    assert!(
        sse_ended.is_ok(),
        "open SSE stream must terminate promptly when session is revoked"
    );

    // Subsequent API call with revoked Tab A token MUST return 401
    assert_eq!(
        tab_a.get("/api/overview").send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // 3. Background polling (X-MavltBackup-Background: 1) MUST NOT extend idle timeout
    {
        let short_web_cfg = WebConfig::default();
        let short_sec = mavltbackup::web::security::WebSecurity::from_config(
            &short_web_cfg,
            admin_auth_s2.clone(),
        )
        .with_timeouts(Duration::from_secs(1), Duration::from_secs(60));
        let previous = short_sec.lock_generation();
        short_sec.handle_system_lock_event(
            mavltbackup::platform::session_lock::SystemLockEvent::ScreenLocked,
        );
        assert!(short_sec
            .create_session("page-idle-test", &base, "password", 1, previous)
            .is_err());
        assert_eq!(short_sec.active_session_count(), 0);
        let (tok, _sid, _) = short_sec
            .create_session(
                "page-idle-test",
                &base,
                "password",
                1,
                short_sec.lock_generation(),
            )
            .unwrap();
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(450)).await;
            // Background poll (is_background = true) does NOT extend idle timer
            let _ = short_sec.validate_session(&tok, "page-idle-test", &base, true);
        }
        assert!(
            short_sec
                .validate_session(&tok, "page-idle-test", &base, false)
                .is_err(),
            "background polling must NEVER extend idle timeout"
        );
    }

    // 4. Password change requires current password, revokes all active sessions, and old password stops working
    let tab_c = TestWebSession::login(&base, "tab-gamma-3333", TEST_ADMIN_PWD).await;
    let bad_chg = tab_c
        .post("/api/auth/change-password")
        .json(&serde_json::json!({
            "current_password": "WrongOldPassword!",
            "new_password": "NewAdminPassword#2026"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_chg.status(), reqwest::StatusCode::UNAUTHORIZED);

    let ok_chg = tab_c
        .post("/api/auth/change-password")
        .json(&serde_json::json!({
            "current_password": TEST_ADMIN_PWD,
            "new_password": "NewAdminPassword#2026"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_chg.status(), reqwest::StatusCode::OK);

    // Tab C session immediately revoked!
    assert_eq!(
        tab_c.get("/api/overview").send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // 5. While console is completely locked (0 active sessions), scheduled backup continues cleanly!
    let sched_summary = runner
        .run_job(&cfg, &job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(sched_summary.status, "success");
    assert_eq!(sched_summary.files_downloaded, 1);
    assert_eq!(
        fs::read(local_dir.join("nightly.sql.gz")).unwrap(),
        b"scheduled-while-locked"
    );

    // 6. Human management CLI requires admin password per invocation (rejects missing/wrong password, accepts new password!)
    let bin = env!("CARGO_BIN_EXE_mavltbackup");
    let cli_unauth = tokio::process::Command::new(bin)
        .args(["--config", cfg_path.to_str().unwrap(), "status"])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(
        !cli_unauth.status.success(),
        "human CLI command without admin password MUST fail closed"
    );

    let mut cli_bad = tokio::process::Command::new(bin)
        .args([
            "--admin-password-stdin",
            "--config",
            cfg_path.to_str().unwrap(),
            "status",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use tokio::io::AsyncWriteExt;
        let mut stdin = cli_bad.stdin.take().unwrap();
        stdin
            .write_all(format!("{TEST_ADMIN_PWD}\n").as_bytes())
            .await
            .unwrap();
    }
    let bad_out = cli_bad.wait_with_output().await.unwrap();
    assert!(
        !bad_out.status.success(),
        "CLI with revoked old password must fail"
    );

    let mut cli_ok = tokio::process::Command::new(bin)
        .args([
            "--admin-password-stdin",
            "--config",
            cfg_path.to_str().unwrap(),
            "status",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use tokio::io::AsyncWriteExt;
        let mut stdin = cli_ok.stdin.take().unwrap();
        stdin.write_all(b"NewAdminPassword#2026\n").await.unwrap();
    }
    let ok_out = cli_ok.wait_with_output().await.unwrap();
    assert!(
        ok_out.status.success(),
        "CLI with valid admin password must succeed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    web_srv.abort();
    ssh_srv.abort();
}

// ---------------------------------------------------------------------------
// S3: the only supported login and initial step-up method is the admin password.
#[tokio::test]
async fn test_password_only_rejects_retired_routes_and_replayed_challenges() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("s3.toml");
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.save_atomic(&path).unwrap();
    let (base, web, _, store, security) = spawn_test_web_server(
        path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "password-tab", TEST_ADMIN_PWD).await;
    let before = fs::read(store.auth_path()).unwrap();
    let status: Value = sess
        .get("/api/auth/status")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["auth_state"], "ready");
    assert!(!status
        .as_object()
        .unwrap()
        .keys()
        .any(|k| k.starts_with("biometric") || k.starts_with("touch_id")));
    assert_eq!(
        sess.get("/api/auth/biometric/status")
            .send()
            .await
            .unwrap()
            .status(),
        Http::NOT_FOUND
    );
    for op in ["enroll", "login", "revoke"] {
        let response = sess
            .post(&format!("/api/auth/biometric/{op}"))
            .json(&json!({"current_password":TEST_ADMIN_PWD}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), Http::NOT_FOUND);
    }
    for purpose in ["biometric_login", "step_up"] {
        let response = sess
            .post("/api/auth/challenge")
            .json(&json!({"purpose":purpose, "page_id":sess.page_id}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), Http::BAD_REQUEST);
    }
    let response = sess.post("/api/auth/step-up")
        .json(&json!({"method":"touch_id", "password":TEST_ADMIN_PWD, "action":"security.policy", "target":"global"}))
        .send().await.unwrap();
    assert_eq!(response.status(), Http::BAD_REQUEST);
    let rejected: Value = response.json().await.unwrap();
    assert_eq!(rejected["code"], "invalid_method");
    assert!(rejected.get("step_up_token").is_none());
    assert_eq!(fs::read(store.auth_path()).unwrap(), before);
    assert_eq!(security.active_session_count(), 1);

    let request = |cid: &str, page: &str| {
        sess.post("/api/auth/login")
            .json(&json!({"page_id":page, "challenge_id":cid, "password":TEST_ADMIN_PWD}))
    };
    for (first_page, expected) in [("other-page", Http::UNAUTHORIZED), ("login-page", Http::OK)] {
        let challenge: Value = sess
            .post("/api/auth/challenge")
            .json(&json!({"purpose":"login", "page_id":"login-page"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let cid = challenge["challenge_id"].as_str().unwrap();
        assert_eq!(
            request(cid, first_page).send().await.unwrap().status(),
            expected
        );
        assert_eq!(
            request(cid, "login-page").send().await.unwrap().status(),
            Http::UNAUTHORIZED
        );
    }
    assert_eq!(security.active_session_count(), 2);
    web.abort();
}

// ---------------------------------------------------------------------------
// S4: Backup vs Ops Identity Isolation, Secret Purpose/Host Binding, Step-Up Single-Use,
//     Redacted Audit Log, Legacy Upgrade Compatibility, Independent Backup Recovery Key
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_backup_ops_isolation_step_up_secret_binding_audit_and_legacy_migration() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local_ro");
    let enc_dir = tmp.path().join("local_enc");
    let backup_payload = b"production-db-dump-confidential-bytes-2026";
    let backup_sha = hex::encode(Sha256::digest(backup_payload));
    write_file_with_mtime(
        &remote_root.join("backups/prod.sql.gz"),
        backup_payload,
        1_700_000_800,
    );
    write_file_with_mtime(
        &remote_root.join("backups/prod.sql.gz.sha256"),
        format!("{backup_sha}  prod.sql.gz\n").as_bytes(),
        1_700_000_800,
    );
    write_file_with_mtime(
        &remote_root.join("other/secret.txt"),
        b"outside-backup-scope",
        1_700_000_800,
    );
    write_file_with_mtime(&remote_root.join("ops/a.txt"), b"ops-orig-a", 1_700_000_800);

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("ro-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(62),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    // Keep S4 secure defaults: allow_remote_exec=false, allow_remote_delete=false, allow_root_ssh=false!
    cfg.security.allow_remote_exec = false;
    cfg.security.allow_remote_delete = false;
    cfg.security.allow_root_ssh = false;
    // Enable file-write step-up explicitly so section 7 tests single-use target/action/content-bound grants.
    cfg.security.step_up_on_file_write = true;

    secrets
        .set("backup-cred", &SecretString::new("ro-pass"), true)
        .unwrap();
    db.upsert_secret_binding("backup-cred", "backup", &["127.0.0.1".into()])
        .unwrap();
    secrets
        .set("ops-cred", &SecretString::new("ro-pass"), true)
        .unwrap();
    db.upsert_secret_binding("ops-cred", "ops", &["127.0.0.1".into()])
        .unwrap();
    secrets
        .set("wrong-host-cred", &SecretString::new("ro-pass"), true)
        .unwrap();
    db.upsert_secret_binding("wrong-host-cred", "ops", &["10.99.99.99".into()])
        .unwrap();

    // Independent local backup recovery key
    let recovery_key = mavltbackup::security::backup_crypto::BackupRecoveryKey::generate();
    secrets
        .set(
            "backup-enc-key",
            &SecretString::new(recovery_key.to_recovery_string()),
            true,
        )
        .unwrap();
    db.upsert_secret_binding("backup-enc-key", "backup_encryption", &[])
        .unwrap();

    // Job 1: Compliant read-only SFTP backup job (with remote checksum verification)
    let mut ro_job = base_job("ro-backup", ssh_port, local_dir.clone());
    ro_job.ssh.password_ref = Some("vault:backup-cred".into());
    ro_job.source.verify_remote_checksum = ChecksumVerifyMode::Required;

    // Job 2: Legacy pre_exec job (must NOT block config load or compliant Job 1; pauses with explicit warning!)
    let mut legacy_pre_job = base_job("legacy-pre-exec", ssh_port, tmp.path().join("legacy_local"));
    legacy_pre_job.ssh.password_ref = Some("vault:backup-cred".into());
    legacy_pre_job.pre_exec = PreExecConfig {
        enabled: true,
        mode: PreExecMode::ScriptPath,
        trigger: PreExecTrigger::Always,
        script_path: Some("/backups/dump.sh".into()),
        ..Default::default()
    };

    // Job 3: Encrypted local backup job using independent recovery key
    let mut enc_job = base_job("enc-backup", ssh_port, enc_dir.clone());
    enc_job.ssh.password_ref = Some("vault:backup-cred".into());
    enc_job.destination.encrypt_local = true;
    enc_job.destination.encryption_key_ref = Some("vault:backup-enc-key".into());

    // Managed Ops Server 1: default read-only SFTP capabilities!
    let ops_ro_srv = ServerConfig {
        id: "ops-ro-node".into(),
        name: "Ops Read-Only".into(),
        os: mavltbackup::config::RemoteOs::Linux,
        access_mode: mavltbackup::config::ServerAccessMode::Ssh,
        group: None,
        tags: vec![],
        notes: None,
        default_path: Some("/ops".into()),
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
            password_ref: Some("vault:ops-cred".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 10,
            io_timeout_secs: 10,
            keepalive_interval_secs: 15,
            jump_host: None,
        },
        capabilities: ServerCapabilities::default(), // ALL false = read-only SFTP only!
    };

    // Managed Ops Server 2: write-enabled for step-up replay test
    let mut ops_wr_srv = ops_ro_srv.clone();
    ops_wr_srv.id = "ops-wr-node".into();
    ops_wr_srv.capabilities.allow_file_write = true;

    cfg.jobs = vec![ro_job.clone(), legacy_pre_job.clone(), enc_job.clone()];
    cfg.servers = vec![ops_ro_srv, ops_wr_srv];
    // Legacy config with incompatible pre_exec MUST still validate cleanly AND emit warning!
    cfg.validate()
        .expect("legacy pre_exec config must load cleanly without aborting compliant jobs");
    let warnings = cfg.collect_compatibility_warnings();
    assert!(
        warnings.iter().any(|w| w.contains("legacy-pre-exec")),
        "expected explicit compatibility warning for legacy pre_exec job: {warnings:?}"
    );

    let cfg_path = tmp.path().join("s4.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    // 1. Compliant read-only job runs cleanly; legacy pre_exec job pauses safely with security error!
    let r_ro = runner
        .run_job(&cfg, &ro_job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_ro.status, "success");
    assert_eq!(r_ro.files_downloaded, 1);
    assert_eq!(
        fs::read(local_dir.join("prod.sql.gz")).unwrap(),
        backup_payload
    );

    let r_legacy = runner
        .run_job(&cfg, &legacy_pre_job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_legacy.status, "failed");
    assert!(r_legacy
        .error_message
        .as_deref()
        .unwrap_or("")
        .contains("allow_remote_exec=false"));

    // 2. Encrypted local backup succeeds, and survives complete admin login password reset!
    let r_enc = runner
        .run_job(&cfg, &enc_job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_enc.status, "success");
    let enc_file = enc_dir.join("prod.sql.gz.mvbenc");
    assert!(enc_file.exists(), "expected encrypted backup artifact");
    assert_ne!(
        fs::read(&enc_file).unwrap(),
        backup_payload,
        "on-disk artifact must be encrypted"
    );

    let init_admin =
        mavltbackup::security::admin_auth::AdminAuthStore::in_data_dir(&cfg.resolved_data_dir())
            .init_password_local(TEST_ADMIN_PWD)
            .unwrap();
    let (base, web_srv, _, admin_auth, _) =
        spawn_test_web_server(cfg_path, cfg, db.clone(), secrets, verifier, runner, None).await;

    // Reset admin login password via verified offline admin recovery code -> independent backup recovery key STILL decrypts backup!
    admin_auth
        .recover_password_with_recovery_code(&init_admin.recovery_code, "TotallyNewAdminPwd#999")
        .unwrap();
    let dec_out = tmp.path().join("recovered.sql.gz");
    mavltbackup::security::backup_crypto::decrypt_backup_file(&enc_file, &dec_out, &recovery_key)
        .unwrap();
    assert_eq!(fs::read(&dec_out).unwrap(), backup_payload);

    let sess = TestWebSession::login(&base, "page-s4-test", "TotallyNewAdminPwd#999").await;

    // 3. Backup job CANNOT auto-promote into Ops host (403 on job:<id> AND raw <job_id>)
    for forbidden_id in ["job:ro-backup", "ro-backup"] {
        assert_eq!(
            sess.post("/api/files/list")
                .json(&serde_json::json!({ "server_id": forbidden_id, "path": "/backups" }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN,
            "backup job identity '{forbidden_id}' must never work as Ops host"
        );
        assert_eq!(
            sess.post(&format!("/api/servers/{forbidden_id}/metrics"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
    }

    // 4. Backup job browse-remote stays strictly within declared source.remote_path (/backups)
    assert_eq!(
        sess.post("/api/jobs/ro-backup/browse-remote")
            .json(&serde_json::json!({ "path": "/backups" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        sess.post("/api/jobs/ro-backup/browse-remote")
            .json(&serde_json::json!({ "path": "/other" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 5. Default read-only Ops server allows SFTP list/read, blocks diagnostics/write/delete/chmod/exec (403)!
    assert_eq!(
        sess.post("/api/files/list")
            .json(&serde_json::json!({ "server_id": "ops-ro-node", "path": "/ops" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        sess.post("/api/servers/ops-ro-node/metrics")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        sess.post("/api/files/write")
            .json(&serde_json::json!({ "server_id": "ops-ro-node", "path": "/ops/a.txt", "content": "x" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        sess.post("/api/files/run-script")
            .json(&serde_json::json!({ "server_id": "ops-ro-node", "path": "/ops/a.sh" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 6. Secret purpose & host isolation: Ops server cannot use `backup-cred` or `wrong-host-cred` (403)!
    for bad_ref in ["vault:backup-cred", "vault:wrong-host-cred"] {
        let resp = sess
            .post("/api/servers")
            .json(&serde_json::json!({
                "id": "ops-bad-cred",
                "config_hash": "new",
                "name": "Bad Cred",
                "ssh": {
                    "host": "127.0.0.1",
                    "port": ssh_port,
                    "username": "backup-ro",
                    "auth_method": "password",
                    "password_ref": bad_ref,
                    "host_key_policy": "tofu"
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::FORBIDDEN,
            "expected 403 for {bad_ref}"
        );
    }

    // 7. Single-use target+action-bound step-up: wrong target fails (& burns token), wrong action fails, valid succeeds ONCE, replay fails!
    let write_payload = serde_json::json!({ "server_id": "ops-wr-node", "path": "/ops/a.txt", "content": "updated-a" });
    let request_proof = || async {
        let challenge = sess
            .post("/api/files/write")
            .json(&write_payload)
            .send()
            .await
            .unwrap();
        sess.step_up_from_403("TotallyNewAdminPwd#999", challenge)
            .await
    };
    let step_wrong_target = request_proof().await;
    // Wrong target -> 403
    assert_eq!(
        sess.post("/api/files/write")
            .header("X-MavltBackup-StepUp", &step_wrong_target)
            .json(&serde_json::json!({ "server_id": "ops-wr-node", "path": "/ops/b.txt", "content": "nope" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    // Wrong action -> 403
    let step_wrong_action = request_proof().await;
    assert_eq!(
        sess.post("/api/files/chmod")
            .header("X-MavltBackup-StepUp", &step_wrong_action)
            .json(&serde_json::json!({ "server_id": "ops-wr-node", "path": "/ops/a.txt", "mode": "0600" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    let mut altered = write_payload.clone();
    altered["content"] = "modified-a".into();
    let step_wrong_content = request_proof().await;
    let altered_resp = sess
        .post("/api/files/write")
        .header("X-MavltBackup-StepUp", step_wrong_content)
        .json(&altered)
        .send()
        .await
        .unwrap();
    assert_eq!(altered_resp.status(), reqwest::StatusCode::FORBIDDEN);
    // Exact (action, target, content) succeeds ONCE
    let step_tok = request_proof().await;
    assert_eq!(
        sess.post("/api/files/write")
            .header("X-MavltBackup-StepUp", &step_tok)
            .json(&serde_json::json!({ "server_id": "ops-wr-node", "path": "/ops/a.txt", "content": "updated-a" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    // Replay of SAME single-use token -> 403!
    assert_eq!(
        sess.post("/api/files/write")
            .header("X-MavltBackup-StepUp", &step_tok)
            .json(&serde_json::json!({ "server_id": "ops-wr-node", "path": "/ops/a.txt", "content": "updated-a" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 8. Audit log records actions & redacts secrets/passwords
    let audit_resp: serde_json::Value = sess
        .get("/api/audit?limit=50")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let audit_str = audit_resp.to_string();
    assert!(!audit_resp["items"].as_array().unwrap().is_empty());
    assert!(
        !audit_str.contains("TotallyNewAdminPwd#999"),
        "audit log must never leak admin password"
    );
    assert!(
        !audit_str.contains("ro-pass"),
        "audit log must never leak SSH password"
    );

    web_srv.abort();
    ssh_srv.abort();
}

// ===========================================================================
// Security Review Round 1 Follow-Up:
// Item 1 — Verified Admin Password Recovery (CLI + Corrupt Auth + Epoch Revocation)
// ===========================================================================
#[tokio::test]
async fn test_verified_admin_recovery_cli_and_epoch_revocation() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let mut cfg = AppConfig::default();
    cfg.general.data_dir = Some(data_dir.clone());
    cfg.security.use_os_keyring = false;
    cfg.web.enabled = false;
    let cfg_path = tmp.path().join("r1_01.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    let bin = env!("CARGO_BIN_EXE_mavltbackup");
    let run_cli_stdin = |args: &[&str], stdin_payload: &str| {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.arg("--admin-password-stdin")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().expect("spawn mavltbackup cli");
        let payload = stdin_payload.to_string();
        if let Some(mut stdin) = child.stdin.take() {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(payload.as_bytes()).await;
                let _ = stdin.shutdown().await;
            });
        }
        child
    };

    // 1. First-time `admin init` succeeds and outputs a single-use MVB-ADMIN-RK1-... code
    let init_out = run_cli_stdin(
        &["--config", cfg_path.to_str().unwrap(), "admin", "init"],
        &format!("{TEST_ADMIN_PWD}\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        init_out.status.success(),
        "first admin init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    let recovery_code_1 = init_stdout
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("MVB-ADMIN-RK1-"))
        .expect("admin init must print MVB-ADMIN-RK1-... recovery code")
        .to_string();

    // 2. Second `admin init` is strictly refused (no silent re-init)
    let second_init = run_cli_stdin(
        &["--config", cfg_path.to_str().unwrap(), "admin", "init"],
        "AnotherPassword#888\n",
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        !second_init.status.success(),
        "second admin init must be refused"
    );

    // 3. Start Web console + login + open SSE stream
    let ctx = mavltbackup::RuntimeContext::build(cfg.clone()).unwrap();
    let (base, web_srv, _, admin_auth, security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        ctx.db.clone(),
        ctx.secrets.clone(),
        ctx.verifier.clone(),
        ctx.runner.clone(),
        None,
    )
    .await;
    let sess = TestWebSession::login(&base, "page-r1-01", TEST_ADMIN_PWD).await;

    // Open SSE stream before recovery reset
    let sse_resp = sess
        .get("/api/events")
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    // 4. Delete admin_auth.json while sibling admin_recovery.json remains -> MUST report corrupted, NOT uninitialized!
    fs::remove_file(data_dir.join("admin_auth.json")).unwrap();
    let status_corrupt: serde_json::Value = reqwest::Client::new()
        .get(format!("{base}/api/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        status_corrupt["auth_state"], "corrupted",
        "deleting admin_auth.json while recovery anchor exists must fail closed as corrupted"
    );

    // 5. Reject backup decryption key (MVB-RK1-...) for admin recovery!
    let backup_key =
        mavltbackup::security::backup_crypto::BackupRecoveryKey::generate().to_recovery_string();
    let wrong_kind_out = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "recovery-code",
        ],
        &format!("{backup_key}\nNewRecoveredPass#2026\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        !wrong_kind_out.status.success(),
        "backup decryption key MVB-RK1-... must never unlock admin recovery"
    );

    // 6. Reject wrong recovery code and the retired recovery method
    let wrong_code_out = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "recovery-code",
        ],
        "MVB-ADMIN-RK1-WRONG-WRONG-WRONG-WRONG\nNewRecoveredPass#2026\n",
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        !wrong_code_out.status.success(),
        "wrong admin recovery code must fail"
    );

    let no_bio_out = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "touch-id",
        ],
        "NewRecoveredPass#2026\n",
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        no_bio_out.status.code() == Some(2),
        "removed recovery method must be rejected by the CLI"
    );

    // 7. Valid single-use MVB-ADMIN-RK1-... recovers even after admin_auth.json deletion & rotates code!
    let reset_ok = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "recovery-code",
        ],
        &format!("{recovery_code_1}\nNewRecoveredPass#2026\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        reset_ok.status.success(),
        "valid offline admin recovery code should rebuild auth file: {}",
        String::from_utf8_lossy(&reset_ok.stderr)
    );
    let reset_stdout = String::from_utf8_lossy(&reset_ok.stdout);
    let recovery_code_2 = reset_stdout
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("MVB-ADMIN-RK1-"))
        .expect("reset-password must output rotated MVB-ADMIN-RK1-... code")
        .to_string();
    assert_ne!(
        recovery_code_1, recovery_code_2,
        "recovery code must rotate on use"
    );

    // 8. Replaying old recovery_code_1 MUST fail!
    let replay_out = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "recovery-code",
        ],
        &format!("{recovery_code_1}\nReplayAttempt#999\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        !replay_out.status.success(),
        "used recovery code must not replay"
    );

    // 9. Running daemon epoch sweep (or A5 proactive SSE self-sweep) revokes old Web session + pushes session_locked on SSE!
    let _ = security.sweep_stale_and_epoch();
    assert_eq!(
        security.active_session_count(),
        0,
        "epoch bump from CLI recovery must revoke active web session"
    );

    let sse_text = tokio::time::timeout(Duration::from_secs(5), sse_resp.text())
        .await
        .expect("SSE stream must close promptly after epoch revocation")
        .unwrap();
    assert!(
        sse_text.contains("session_locked"),
        "SSE stream must deliver session_locked control event on revocation, got: {sse_text}"
    );
    assert_eq!(
        sess.get("/api/overview").send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // 10. New password logs in cleanly
    let sess_new = TestWebSession::login(&base, "page-r1-01-new", "NewRecoveredPass#2026").await;
    assert_eq!(
        sess_new
            .get("/api/auth/ping")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    // 11. Corrupting BOTH admin_auth.json AND admin_recovery.json -> fail-closed refusal (no unverified reset)
    fs::write(data_dir.join("admin_auth.json"), b"{corrupt").unwrap();
    fs::write(data_dir.join("admin_recovery.json"), b"{corrupt").unwrap();
    assert!(matches!(
        admin_auth.state(),
        mavltbackup::security::admin_auth::AdminAuthState::Corrupted(_)
    ));
    let both_corrupt = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "recovery-code",
        ],
        &format!("{recovery_code_2}\nCannotBypass#2026\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        !both_corrupt.status.success(),
        "when both auth & recovery files are corrupted, reset-password must refuse instead of silently resetting"
    );

    web_srv.abort();
}

// ===========================================================================
// Security Review Round 1 Follow-Up:
// Item 2 — Native OS Lock / Sleep / User-Switch Revocation, Zero-Flash SSE,
//          In-Flight Prompt Cancellation, and Uninterrupted Background Backups
// ===========================================================================
#[tokio::test]
async fn test_native_lock_events_revoke_sse_challenges_and_keep_backups_running() {
    use mavltbackup::platform::session_lock::SystemLockEvent;

    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    let now = Utc::now().timestamp() as u64;
    let payload = b"background-backup-must-continue-while-screen-locked";
    write_file_with_mtime(&remote_root.join("backups/prod.sql.gz"), payload, now - 60);

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("ro-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(77),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("ro-pass"), true)
        .unwrap();
    let mut ro_job = base_job("bg-job", ssh_port, local_dir.clone());
    ro_job.source.mode = SourceMode::SingleFile;
    ro_job.source.remote_path = "/backups/prod.sql.gz".into();
    ro_job.source.pattern = None;
    cfg.jobs = vec![ro_job.clone()];
    let cfg_path = tmp.path().join("r1_02.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, _, _, security) = spawn_test_web_server(
        cfg_path,
        cfg.clone(),
        db,
        secrets,
        verifier,
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    for (lock_event, expected_reason) in [
        (SystemLockEvent::ScreenLocked, "screen_locked"),
        (SystemLockEvent::SystemWillSleep, "system_sleep"),
        (SystemLockEvent::UserSessionSwitched, "user_switched"),
    ] {
        let sess =
            TestWebSession::login(&base, &format!("page-{expected_reason}"), TEST_ADMIN_PWD).await;

        // Open SSE stream
        let sse_resp = sess
            .get("/api/events")
            .header("Accept", "text/event-stream")
            .send()
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

        // Simulate in-flight password login challenge and step-up token created right before OS lock
        let pending_login_ch: serde_json::Value = reqwest::Client::new()
            .post(format!("{base}/api/auth/challenge"))
            .header("Origin", &base)
            .header("X-MavltBackup-Token", &sess.csrf)
            .header("X-MavltBackup-Page-Id", "page-inflight")
            .json(&serde_json::json!({ "purpose": "login", "page_id": "page-inflight" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let pending_ch_id = pending_login_ch["challenge_id"]
            .as_str()
            .unwrap()
            .to_string();
        let _pending_stepup = sess
            .step_up(TEST_ADMIN_PWD, "job.retention.exec", "bg-job")
            .await;

        // Trigger native OS lock / sleep / user-switch event
        let revoked = security.handle_system_lock_event(lock_event);
        assert!(
            revoked >= 1,
            "expected >=1 session revoked on {expected_reason}"
        );

        // 1. Open SSE stream immediately emits `session_locked` with exact reason and closes
        let sse_body = tokio::time::timeout(Duration::from_secs(5), sse_resp.text())
            .await
            .expect("SSE stream must close promptly on OS lock event")
            .unwrap();
        assert!(
            sse_body.contains("session_locked") && sse_body.contains(expected_reason),
            "expected SSE session_locked ({expected_reason}), got: {sse_body}"
        );

        // 2. Active session is immediately rejected (401) on ping and business APIs
        assert_eq!(
            sess.get("/api/auth/ping").send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            sess.get("/api/overview").send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // 3. In-flight password challenge issued BEFORE OS lock cannot finish login after lock!
        let stale_login_resp = reqwest::Client::new()
            .post(format!("{base}/api/auth/login"))
            .header("Origin", &base)
            .header("X-MavltBackup-Token", &sess.csrf)
            .header("X-MavltBackup-Page-Id", "page-inflight")
            .json(&serde_json::json!({ "page_id": "page-inflight", "challenge_id": pending_ch_id, "password": TEST_ADMIN_PWD }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            stale_login_resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "in-flight password challenge created before OS lock must be purged"
        );
    }

    // 4. While console is locked (zero active sessions), authorized background scheduled backup STILL runs cleanly!
    let bg_res = runner
        .run_job(&cfg, &ro_job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(bg_res.status, "success");
    assert_eq!(bg_res.files_downloaded, 1);
    assert_eq!(fs::read(local_dir.join("prod.sql.gz")).unwrap(), payload);

    web_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_sse_only_idle_timeout_and_screen_lock_mid_backup() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let payload = b"A5-MID-BACKUP-SCREEN-LOCK-PAYLOAD";
    let now = Utc::now().timestamp() as u64;
    write_file_with_mtime(&remote_root.join("backups/live.sql.gz"), payload, now - 5);

    let (gate, entered_rx) = SftpHoldGate::new("live.sql.gz", Duration::from_secs(30));
    let faults = SftpFaultConfig {
        read_open_gate: Some(gate.clone()),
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
        deterministic_ed25519(115),
        0,
        Arc::new(AtomicUsize::new(0)),
        faults,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();
    // Valid 30s config on disk, with a live 2-second idle timeout on WebSecurity to verify
    // proactive SSE-only termination with ZERO other HTTP calls!
    cfg.web.idle_timeout_secs = 30;

    let mut job = base_job("a5-bg-job", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    cfg.jobs.push(job.clone());
    cfg.save_atomic(&cfg_path).unwrap();

    let admin_auth =
        mavltbackup::security::admin_auth::AdminAuthStore::in_data_dir(&cfg.resolved_data_dir());
    admin_auth.init_password_local(TEST_ADMIN_PWD).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_port = listener.local_addr().unwrap().port();
    let mut cfg_bound = cfg.clone();
    cfg_bound.web.bind = format!("127.0.0.1:{web_port}");
    let security =
        mavltbackup::web::security::WebSecurity::from_config(&cfg_bound.web, admin_auth.clone())
            .with_timeouts(Duration::from_secs(2), Duration::from_secs(60));
    let notifier = Notifier::with_db(secrets.clone(), db.clone()).unwrap();
    let (reload_tx, _reload_rx) = tokio::sync::watch::channel(0u64);
    let shared_cfg = Arc::new(std::sync::RwLock::new(cfg_bound));
    let monitor = mavltbackup::services::monitor::ServerMonitor::new(
        shared_cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        notifier.clone(),
        runner.clone(),
    );
    let local_backup = mavltbackup::services::local_backup::LocalBackupService::new(
        cfg_path.clone(),
        shared_cfg.clone(),
        db.clone(),
        runner.clone(),
    );
    let hot_update =
        mavltbackup::services::hot_update::HotUpdateService::new(cfg.resolved_data_dir());
    let web_state = mavltbackup::web::WebState {
        config_path: cfg_path.clone(),
        config: shared_cfg,
        db: db.clone(),
        runner: runner.clone(),
        secrets: secrets.clone(),
        verifier: verifier.clone(),
        notifier,
        monitor,
        local_backup,
        hot_update,
        reload_tx,
        shutdown: CancellationToken::new(),
        admin_auth,
        security: security.clone(),
        ssh_pool: mavltbackup::ssh::pool::SshSessionPool::new(),
        rdp_tunnels: mavltbackup::ssh::rdp_tunnel::RdpTunnelManager::new(),
        rdp_sessions: mavltbackup::rdp::RdpSessionManager::new(),
    };
    let router = mavltbackup::web::build_router(web_state);
    let web_srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let base = format!("http://127.0.0.1:{web_port}");

    // 1. Open ONLY SSE stream and send ZERO subsequent HTTP requests -> server MUST self-terminate on idle timeout!
    let sess_idle = TestWebSession::login(&base, "page-a5-sse-only", TEST_ADMIN_PWD).await;
    let sse_resp = sess_idle
        .get("/api/events")
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    let sse_body = tokio::time::timeout(Duration::from_secs(8), sse_resp.text())
        .await
        .expect("SSE-only stream must proactively self-terminate on idle timeout without any other HTTP requests")
        .unwrap();
    assert!(
        sse_body.contains("session_locked") && sse_body.contains("idle"),
        "expected session_locked(idle) on SSE-only expiry, got: {sse_body}"
    );
    assert_eq!(security.active_session_count(), 0);

    // Only the SSE idle test needs a two-second clock. With several password
    // checks running in parallel, reauthentication itself can outlast that
    // clock, so use normal timeouts for the explicit logout and backup tests.
    web_srv.abort();
    let (base, web_srv, _, _, security) = spawn_test_web_server(
        cfg_path,
        cfg.clone(),
        db,
        secrets,
        verifier,
        runner.clone(),
        None,
    )
    .await;

    // 2. Password logout invalidates the authenticated page immediately.
    let sess_tmp = TestWebSession::login(&base, "page-a5-logout", TEST_ADMIN_PWD).await;
    assert_eq!(security.active_session_count(), 1);
    assert_eq!(
        sess_tmp
            .post("/api/auth/logout")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        sess_tmp
            .get("/api/auth/ping")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(security.active_session_count(), 0);

    // 3. Screen lock MID-BACKUP: console locks & SSE terminates while authorized backup finishes cleanly!
    let sess_mid = TestWebSession::login(&base, "page-a5-mid", TEST_ADMIN_PWD).await;
    let sse_mid = sess_mid
        .get("/api/events")
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_mid.status(), reqwest::StatusCode::OK);

    let r_cfg = cfg.clone();
    let r_job = job.clone();
    let r_runner = runner.clone();
    let bg_task = tokio::spawn(async move {
        r_runner
            .run_job(&r_cfg, &r_job, "schedule", CancellationToken::new())
            .await
            .unwrap()
    });

    // Wait until backup is actively mid-SFTP download, THEN fire native screen lock event!
    tokio::time::timeout(Duration::from_secs(15), entered_rx)
        .await
        .expect("backup must reach SFTP hold gate")
        .unwrap();

    let revoked = security.handle_system_lock_event(
        mavltbackup::platform::session_lock::SystemLockEvent::ScreenLocked,
    );
    assert!(revoked >= 1);
    let mid_sse_text = tokio::time::timeout(Duration::from_secs(5), sse_mid.text())
        .await
        .unwrap()
        .unwrap();
    assert!(mid_sse_text.contains("session_locked"));
    assert_eq!(
        sess_mid.get("/api/overview").send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // Release SFTP hold -> background backup completes cleanly even while console is locked!
    gate.release();
    let bg_res = tokio::time::timeout(Duration::from_secs(15), bg_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bg_res.status, "success");
    assert_eq!(bg_res.files_downloaded, 1);
    assert_eq!(fs::read(local_dir.join("live.sql.gz")).unwrap(), payload);

    web_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_step_up_proof_is_page_scoped_and_only_issues_single_use_grants() {
    use mavltbackup::platform::session_lock::SystemLockEvent;
    use mavltbackup::web::security::STEP_UP_HEADER;
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    async fn denied(request: reqwest::RequestBuilder, status: Http, code: &str) {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), status);
        let reply: Value = response.json().await.unwrap();
        assert_eq!(reply["code"], code);
        for field in ["session_proof", "step_up_token", "step_up_required"] {
            assert!(reply.get(field).is_none());
        }
    }

    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let path = tmp.path().join("proof.toml");
    cfg.save_atomic(&path).unwrap();
    let (base, web, _, store, security) = spawn_test_web_server(
        path,
        cfg,
        db.clone(),
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let first = TestWebSession::login(&base, "proof-tab-a", TEST_ADMIN_PWD).await;
    let other = TestWebSession::login(&base, "proof-tab-b", TEST_ADMIN_PWD).await;
    let before = fs::read(store.auth_path()).unwrap();
    let password = |page: &TestWebSession, pwd: &str| {
        page.post("/api/auth/step-up").json(&json!({
            "method":"password", "password":pwd, "remember_session":true,
            "action":"security.policy", "target":"global"
        }))
    };
    let reuse = |page: &TestWebSession, proof: &str| {
        page.post("/api/auth/step-up").json(&json!({
            "method":"session", "session_proof":proof, "action":"files.upload",
            "target":"demo:/inbox/a", "change_digest":"exact-bytes"
        }))
    };
    denied(
        password(&first, "wrong"),
        Http::UNAUTHORIZED,
        "password_invalid",
    )
    .await;
    let missing = first.post("/api/auth/step-up").json(&json!({
        "method":"session", "action":"files.upload", "target":"demo:/inbox/a"
    }));
    denied(missing, Http::FORBIDDEN, "session_proof_invalid").await;
    denied(
        reuse(&first, &first.token),
        Http::FORBIDDEN,
        "session_proof_invalid",
    )
    .await;
    let initial: Value = password(&first, TEST_ADMIN_PWD)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proof = initial["session_proof"].as_str().unwrap();
    let token = initial["step_up_token"].as_str().unwrap();
    assert_eq!(proof.len(), 64);
    assert_ne!(proof, token);
    assert_ne!(proof, first.token);
    for request in [
        reuse(&other, proof),
        reuse(&first, token),
        reuse(&first, ""),
    ] {
        denied(request, Http::FORBIDDEN, "session_proof_invalid").await;
    }

    let ping: Value = first
        .get("/api/auth/ping")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = ping["session_id"].as_str().unwrap();
    let consume = |token: &str, action: &str, target: &str, digest: Option<&str>| {
        let mut headers = HeaderMap::new();
        headers.insert(STEP_UP_HEADER, token.parse().unwrap());
        security.consume_step_up_bound(sid, &headers, action, target, digest)
    };
    assert!(consume(proof, "security.policy", "global", None).is_err());
    assert!(consume(token, "security.policy", "global", None).is_ok());
    assert!(consume(token, "security.policy", "global", None).is_err());
    for (action, target, digest, valid) in [
        ("files.delete", "demo:/inbox/a", "exact-bytes", false),
        ("files.upload", "demo:/inbox/b", "exact-bytes", false),
        ("files.upload", "demo:/inbox/a", "changed", false),
        ("files.upload", "demo:/inbox/a", "exact-bytes", true),
    ] {
        let grant: Value = reuse(&first, proof)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(grant.get("session_proof").is_none());
        let next = grant["step_up_token"].as_str().unwrap();
        assert_ne!(next, token);
        assert_eq!(consume(next, action, target, Some(digest)).is_ok(), valid);
        assert!(consume(next, "files.upload", "demo:/inbox/a", Some("exact-bytes")).is_err());
    }
    assert_eq!(
        first
            .post("/api/auth/logout")
            .send()
            .await
            .unwrap()
            .status(),
        Http::OK
    );
    denied(
        reuse(&first, proof),
        Http::UNAUTHORIZED,
        "session_invalidated",
    )
    .await;
    let fresh = TestWebSession::login(&base, "proof-tab-a", TEST_ADMIN_PWD).await;
    denied(
        reuse(&fresh, proof),
        Http::FORBIDDEN,
        "session_proof_invalid",
    )
    .await;
    let renewed: Value = password(&fresh, TEST_ADMIN_PWD)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let renewed_proof = renewed["session_proof"].as_str().unwrap();
    assert_ne!(proof, renewed_proof);
    assert_eq!(
        security.handle_system_lock_event(SystemLockEvent::ScreenLocked),
        2
    );
    denied(
        reuse(&fresh, renewed_proof),
        Http::UNAUTHORIZED,
        "session_invalidated",
    )
    .await;
    assert_eq!(fs::read(store.auth_path()).unwrap(), before);
    let audit = db.list_audit_logs(100).unwrap();
    for outcome in ["success", "denied"] {
        assert!(audit.iter().any(|r| r.auth_method == "session"
            && r.action == "admin.step_up"
            && r.result == outcome));
    }
    let audit = serde_json::to_string(&audit).unwrap();
    for secret in [proof, renewed_proof, token, TEST_ADMIN_PWD] {
        assert!(!audit.contains(secret));
    }
    web.abort();
}

#[tokio::test]
async fn test_reauth_errors_distinguish_wrong_password_throttling_and_revoked_session() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let path = tmp.path().join("reauth.toml");
    cfg.save_atomic(&path).unwrap();
    let (base, web, _, store, security) = spawn_test_web_server(
        path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "reauth-page", TEST_ADMIN_PWD).await;
    let before = fs::read(store.auth_path()).unwrap();
    let change = |current: &str, new: &str| {
        sess.post("/api/auth/change-password")
            .json(&json!({"current_password": current, "new_password": new}))
    };
    let verify = |password: &str| {
        sess.post("/api/auth/step-up").json(&json!({
            "action": "security.policy", "target": "global", "password": password
        }))
    };
    let ping = || {
        sess.get("/api/auth/ping")
            .header("X-MavltBackup-Background", "1")
    };
    let first: Value = ping().send().await.unwrap().json().await.unwrap();
    assert!(first["session_id"].is_string());

    for request in [change("wrong", "NewPassword#2026"), verify("wrong")] {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), Http::UNAUTHORIZED);
        let error: Value = response.json().await.unwrap();
        assert_eq!(error["code"], "password_invalid");
        assert!(error.get("step_up_token").is_none());
        let still_active: Value = ping().send().await.unwrap().json().await.unwrap();
        assert_eq!(still_active, first);
    }
    let legacy = verify(TEST_ADMIN_PWD).send().await.unwrap();
    assert_eq!(legacy.status(), Http::OK);
    assert!(legacy
        .json::<Value>()
        .await
        .unwrap()
        .get("session_proof")
        .is_none());
    for invalid in ["short", TEST_ADMIN_PWD] {
        let response = change(TEST_ADMIN_PWD, invalid).send().await.unwrap();
        assert_eq!(response.status(), Http::BAD_REQUEST);
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "new_password_invalid"
        );
    }

    // Reusing an approved proof must not reset failures or bypass an active lockout.
    let approval: Value = sess
        .post("/api/auth/step-up")
        .json(&json!({
            "action":"security.policy", "target":"global", "method":"password",
            "password":TEST_ADMIN_PWD, "remember_session":true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reuse = || {
        sess.post("/api/auth/step-up").json(&json!({
            "action":"security.policy", "target":"global", "method":"session",
            "session_proof":approval["session_proof"]
        }))
    };
    for failure in 1..=5 {
        assert_eq!(
            verify("wrong").send().await.unwrap().status(),
            Http::UNAUTHORIZED
        );
        if failure == 4 {
            assert_eq!(reuse().send().await.unwrap().status(), Http::OK);
        }
    }
    let attempts = || {
        [
            verify(TEST_ADMIN_PWD),
            change(TEST_ADMIN_PWD, "NewPassword#2026"),
            reuse(),
        ]
    };
    for request in attempts() {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), Http::TOO_MANY_REQUESTS);
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "rate_limited"
        );
    }
    assert_eq!(security.active_session_count(), 1);
    assert_eq!(
        sess.post("/api/auth/logout").send().await.unwrap().status(),
        Http::OK
    );
    for request in attempts() {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), Http::UNAUTHORIZED);
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "session_invalidated"
        );
    }
    assert_eq!(security.active_session_count(), 0);
    assert_eq!(fs::read(store.auth_path()).unwrap(), before);
    web.abort();
}

#[tokio::test]
async fn test_screen_lock_during_password_step_up_rejects_late_approval() {
    use mavltbackup::platform::session_lock::SystemLockEvent;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let path = tmp.path().join("lock-test.toml");
    cfg.save_atomic(&path).unwrap();
    let (base, web, _, _, security) = spawn_test_web_server(
        path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "locked-tab", TEST_ADMIN_PWD).await;
    // The handler reads JSON only after the session middleware accepts headers.
    // Pause at that point without relying on how long a password check takes.
    let addr = base.strip_prefix("http://").unwrap();
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    let body = serde_json::json!({
        "method":"password", "password":TEST_ADMIN_PWD, "remember_session":true,
        "action":"security.policy", "target":"global"
    })
    .to_string();
    let headers = format!(
        "POST /api/auth/step-up HTTP/1.1\r\nHost: {addr}\r\nOrigin: {base}\r\n\
         Authorization: Bearer {}\r\nX-MavltBackup-Token: {}\r\nX-MavltBackup-Page-Id: {}\r\n\
         Expect: 100-continue\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        sess.token, sess.csrf, sess.page_id, body.len()
    );
    socket.write_all(headers.as_bytes()).await.unwrap();
    let mut interim = [0u8; 25];
    tokio::time::timeout(Duration::from_secs(5), socket.read_exact(&mut interim))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    assert_eq!(
        security.handle_system_lock_event(SystemLockEvent::ScreenLocked),
        1
    );
    socket.write_all(body.as_bytes()).await.unwrap();
    let mut reply = String::new();
    tokio::time::timeout(Duration::from_secs(10), socket.read_to_string(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.starts_with("HTTP/1.1 401 "));
    assert!(reply.contains("session_invalidated"));
    assert!(!reply.contains("step_up_token"));
    assert!(!reply.contains("session_proof"));
    assert_eq!(security.active_session_count(), 0);
    web.abort();
}

#[tokio::test]
async fn test_humane_security_controls_ssh_key_bind_and_idle_timeout() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let cfg_path = tmp.path().join("humane.toml");
    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web, _, _, security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg,
        db.clone(),
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "humane-page", TEST_ADMIN_PWD).await;

    // 1. Dynamic idle timeout: GET exposes current value; lengthening requires step-up, shortening succeeds directly
    let cur: Value = sess
        .get("/api/settings/security")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(cur["idle_timeout_secs"].as_u64().unwrap() >= 60);

    let r_unauth = sess
        .post("/api/settings/security")
        .json(&json!({ "idle_timeout_secs": 3600 }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_unauth.status(),
        Http::FORBIDDEN,
        "lengthening idle timeout must require step-up"
    );

    let r_len = sess
        .confirmed(
            sess.post("/api/settings/security")
                .json(&json!({ "idle_timeout_secs": 3600 })),
        )
        .await;
    assert_eq!(r_len.status(), Http::OK);
    let len_body: Value = r_len.json().await.unwrap();
    assert_eq!(len_body["idle_timeout_secs"], 3600);
    assert_eq!(security.idle_timeout_secs(), 3600);

    let r_short = sess
        .post("/api/settings/security")
        .json(&json!({ "idle_timeout_secs": 600 }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_short.status(),
        Http::OK,
        "tightening idle timeout should not require step-up"
    );
    assert_eq!(security.idle_timeout_secs(), 600);

    // 2. Web SSH key binding & revocation
    let key_file = tmp.path().join("test_ops_ed25519");
    fs::write(
        &key_file,
        b"-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .unwrap();
    let missing_file = tmp.path().join("does_not_exist");

    let r_missing = sess
        .post("/api/system/ssh-keys/bind")
        .json(&json!({ "key_path": missing_file.to_str().unwrap(), "purpose": "ops" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_missing.status(), Http::BAD_REQUEST);

    let r_need_su = sess
        .post("/api/system/ssh-keys/bind")
        .json(&json!({ "key_path": key_file.to_str().unwrap(), "purpose": "ops" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_need_su.status(),
        Http::FORBIDDEN,
        "binding SSH key from Web must require step-up"
    );

    let r_bound = sess
        .confirmed(
            sess.post("/api/system/ssh-keys/bind")
                .json(&json!({ "key_path": key_file.to_str().unwrap(), "purpose": "ops" })),
        )
        .await;
    assert_eq!(r_bound.status(), Http::OK);
    let listed: Value = sess
        .get("/api/system/ssh-keys")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let keys = listed["keys"].as_array().unwrap();
    assert!(
        keys.iter().any(|k| k["name"] == "test_ops_ed25519"
            && k["bound"] == true
            && k["purpose"] == "ops"),
        "bound custom SSH key should appear in /api/system/ssh-keys"
    );

    let r_revoke = sess
        .confirmed(
            sess.delete("/api/system/ssh-keys/bind")
                .json(&json!({ "key_path": key_file.to_str().unwrap() })),
        )
        .await;
    assert_eq!(r_revoke.status(), Http::OK);
    assert!(db.list_ssh_key_bindings().unwrap().is_empty());

    web.abort();
}

#[tokio::test]
async fn test_unified_sqlite_preferences_and_local_config_backups_api() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web, _, _, _) = spawn_test_web_server(
        cfg_path.clone(),
        cfg,
        db.clone(),
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;

    // 1. Unauthenticated access MUST be rejected
    let raw = reqwest::Client::new();
    assert_eq!(
        raw.get(format!("{base}/api/preferences"))
            .send()
            .await
            .unwrap()
            .status(),
        Http::UNAUTHORIZED
    );
    assert_eq!(
        raw.get(format!("{base}/api/local-backups"))
            .send()
            .await
            .unwrap()
            .status(),
        Http::UNAUTHORIZED
    );

    let sess = TestWebSession::login(&base, "page-prefs-lcb", TEST_ADMIN_PWD).await;

    // 2. Unified SQLite preferences API: set single, batch migrate (only_if_absent), list, delete
    let r_set = sess
        .put("/api/preferences/theme")
        .json(&json!({ "value": "dark" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_set.status(), Http::OK);

    let r_batch = sess
        .put("/api/preferences")
        .json(&json!({
            "only_if_absent": true,
            "preferences": {
                "theme": "light",
                "fm_pins": { "srv-1": ["/var/log"] },
                "ops_snippets": [{ "id": "u-1", "name": "mem", "cmd": "free -h" }]
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_batch.status(), Http::OK);
    let batch_json: Value = r_batch.json().await.unwrap();
    assert_eq!(batch_json["written"], 2);

    let listed_prefs: Value = sess
        .get("/api/preferences")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed_prefs["preferences"]["theme"], "dark");
    assert_eq!(
        listed_prefs["preferences"]["fm_pins"]["srv-1"][0],
        "/var/log"
    );

    let r_bad_key = sess
        .put("/api/preferences/bad%20key")
        .json(&json!({ "value": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_key.status(), Http::BAD_REQUEST);

    // 3. Local config backup API: defaults enabled daily (24h, keep 14), manual run, verify, download
    let initial: Value = sess
        .get("/api/local-backups")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(initial["status"]["enabled"], true);
    assert_eq!(initial["status"]["interval_hours"], 24);
    assert_eq!(initial["status"]["keep_count"], 14);

    let run_resp: Value = sess
        .post("/api/local-backups/run")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(run_resp["ok"], true);
    let backup_id = run_resp["result"]["record"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let archive_path = run_resp["result"]["record"]["archive_path"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(Path::new(&archive_path).is_file());

    // Verify snapshot integrity (SHA-256 + tar/gzip + manifest + SQLite quick_check)
    let verify_resp: Value = sess
        .post(&format!("/api/local-backups/{backup_id}/verify"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify_resp["ok"], true);
    assert_eq!(verify_resp["report"]["sqlite_integrity_ok"], true);
    assert_eq!(verify_resp["report"]["archive_sha256_matches"], true);

    // Download archive requires step-up and returns gzip payload with attachment header
    let dl_no_su = sess
        .get(&format!("/api/local-backups/{backup_id}/download"))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_no_su.status(), Http::FORBIDDEN);
    let dl = sess
        .confirmed(sess.get(&format!("/api/local-backups/{backup_id}/download")))
        .await;
    assert_eq!(dl.status(), Http::OK);
    let bytes = dl.bytes().await.unwrap();
    assert!(bytes.len() > 100);
    assert_eq!(&bytes[0..2], &[0x1f, 0x8b], "download must be valid gzip");

    // Weakening local backup settings requires step-up
    let r_need_su = sess
        .post("/api/local-backups/settings")
        .json(&json!({ "enabled": false, "interval_hours": 48, "keep_count": 7 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_need_su.status(), Http::FORBIDDEN);

    let r_saved = sess
        .confirmed(
            sess.post("/api/local-backups/settings")
                .json(&json!({ "enabled": true, "interval_hours": 12, "keep_count": 20 })),
        )
        .await;
    assert_eq!(r_saved.status(), Http::OK);
    let saved_json: Value = r_saved.json().await.unwrap();
    assert_eq!(saved_json["status"]["interval_hours"], 12);
    assert_eq!(saved_json["status"]["keep_count"], 20);

    // Deleting a local backup snapshot requires step-up and removes file on disk
    let r_del_no_su = sess
        .delete(&format!("/api/local-backups/{backup_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_del_no_su.status(), Http::FORBIDDEN);

    let r_del = sess
        .confirmed(sess.delete(&format!("/api/local-backups/{backup_id}")))
        .await;
    assert_eq!(r_del.status(), Http::OK);
    assert!(!Path::new(&archive_path).exists());

    // Delete preference
    let r_del_pref = sess
        .delete("/api/preferences/ops_snippets")
        .send()
        .await
        .unwrap();
    assert_eq!(r_del_pref.status(), Http::OK);
    assert!(db.get_user_preference("ops_snippets").unwrap().is_none());

    web.abort();
}

#[tokio::test]
async fn test_unified_step_up_master_switch_and_hot_reload_guard() {
    use mavltbackup::config::{diff_unapproved_config_escalations, sanitize_unapproved_hot_reload};
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("stepup_master.toml");
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.save_atomic(&cfg_path).unwrap();

    // Hot-reload tamper guard must detect & revert external tampering turning step_up_enabled off
    let baseline = cfg.clone();
    let mut tampered = cfg.clone();
    tampered.security.step_up_enabled = false;
    let alerts = diff_unapproved_config_escalations(&baseline, &tampered);
    assert!(
        alerts
            .iter()
            .any(|a| a.target == "security.step_up_enabled"),
        "hot-reload diff must flag unapproved step_up_enabled=false"
    );
    let (sanitized, reverted) = sanitize_unapproved_hot_reload(&baseline, &tampered);
    assert!(
        sanitized.security.step_up_enabled,
        "sanitized config must keep step_up_enabled=true"
    );
    assert!(
        reverted
            .iter()
            .any(|a| a.target == "security.step_up_enabled"),
        "sanitized diffs must record reverted security.step_up_enabled"
    );

    let (base, web, _, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "stepup-master-page", TEST_ADMIN_PWD).await;

    // 1. Default state: step_up_enabled = true
    let sec0: Value = sess
        .get("/api/settings/security")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sec0["step_up_enabled"], true);

    // Turning step_up_enabled OFF requires one final step-up confirmation
    let r_block = sess
        .post("/api/settings/security")
        .json(&json!({ "step_up_enabled": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_block.status(), Http::FORBIDDEN);

    let r_off = sess
        .confirmed(
            sess.post("/api/settings/security")
                .json(&json!({ "step_up_enabled": false })),
        )
        .await;
    assert_eq!(r_off.status(), Http::OK);
    assert_eq!(
        r_off.json::<Value>().await.unwrap()["step_up_enabled"],
        false
    );

    // 2. Once step_up_enabled = false, ALL secondary password prompts are uniformly bypassed
    let r_sec_set = sess
        .post("/api/secrets")
        .json(&json!({
            "name": "master-off-secret",
            "value": "MyTestSecret#99",
            "purpose": "backup",
            "allowed_hosts": []
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_sec_set.status(), Http::OK);

    let r_sec_del = sess
        .delete("/api/secrets/master-off-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r_sec_del.status(), Http::OK);

    let key_file = tmp.path().join("master_off_ed25519");
    fs::write(
        &key_file,
        b"-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .unwrap();
    let r_bind = sess
        .post("/api/system/ssh-keys/bind")
        .json(&json!({ "key_path": key_file.to_str().unwrap(), "purpose": "ops" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bind.status(), Http::OK);
    let r_revoke = sess
        .delete("/api/system/ssh-keys/bind")
        .json(&json!({ "key_path": key_file.to_str().unwrap() }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_revoke.status(), Http::OK);

    let r_gen = sess
        .post("/api/settings/general")
        .json(&json!({ "max_upload_mb": 256 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_gen.status(), Http::OK);

    let r_run_lb: Value = sess
        .post("/api/local-backups/run")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lb_id = r_run_lb["result"]["record"]["id"].as_str().unwrap();
    let r_del_lb = sess
        .delete(&format!("/api/local-backups/{lb_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_del_lb.status(), Http::OK);

    let r_pause = sess
        .post("/api/security/pause-ops")
        .json(&json!({ "paused": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_pause.status(), Http::OK);
    let r_unpause = sess
        .post("/api/security/pause-ops")
        .json(&json!({ "paused": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unpause.status(), Http::OK);

    // 3. Changing login password itself STILL requires current password even when step_up_enabled = false
    let r_bad_pw = sess
        .post("/api/auth/change-password")
        .json(&json!({
            "current_password": "WrongPassword!",
            "new_password": "BrandNewPassword#2026"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_pw.status(), Http::UNAUTHORIZED);

    web.abort();
}

#[tokio::test]
async fn test_password_protection_disable_loopback_only_and_reenable() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("pw_prot.toml");
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.save_atomic(&cfg_path).unwrap();

    // 1. Config validation rejects password_protection_enabled = false on non-loopback binds
    let mut remote_cfg = cfg.clone();
    remote_cfg.web.bind = "0.0.0.0:8080".into();
    remote_cfg.web.allow_remote_management = true;
    remote_cfg.web.behind_trusted_https_proxy = true;
    remote_cfg.web.trusted_origins = vec!["https://console.example.com".into()];
    remote_cfg.web.password_protection_enabled = false;
    assert!(
        remote_cfg.validate().is_err(),
        "password_protection_enabled=false must be rejected on non-loopback bind"
    );

    // 2. Unapproved hot-reload downgrade must be blocked by security_diff
    let mut downgraded = cfg.clone();
    downgraded.web.password_protection_enabled = false;
    let (sanitized, diffs) = mavltbackup::config::sanitize_unapproved_hot_reload(&cfg, &downgraded);
    assert!(sanitized.web.password_protection_enabled);
    assert!(diffs
        .iter()
        .any(|d| d.target == "web.password_protection_enabled"));

    let (base, web, _, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;

    let raw = reqwest::Client::new();
    let csrf = TestWebSession::fetch_csrf(&raw, &base).await;

    // Static asset check for right-side section navigator module
    let nav_asset = raw
        .get(format!("{base}/assets/js/ui/section_nav.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(nav_asset.status(), Http::OK);

    // 3. Default state: password protection ON; local-session endpoint is rejected
    let st_on: Value = raw
        .get(format!("{base}/api/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_on["password_protection_enabled"], true);
    assert_eq!(st_on["password_protection_effective"], true);
    assert_eq!(st_on["can_disable_password_protection"], true);

    let denied_bypass = raw
        .post(format!("{base}/api/auth/local-session"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &csrf)
        .json(&json!({ "page_id": "page-bypass-denied" }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_bypass.status(), Http::FORBIDDEN);

    let sess = TestWebSession::login(&base, "page-pw-prot-test", TEST_ADMIN_PWD).await;

    // 4. First disable secondary step_up_enabled, then verify disabling login password protection
    //    STILL requires verifying the current admin password AND rejects proxied requests!
    let ch_su = sess
        .post("/api/settings/security")
        .json(&json!({ "step_up_enabled": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(ch_su.status(), Http::FORBIDDEN);
    let tok_su = sess.step_up_from_403(TEST_ADMIN_PWD, ch_su).await;
    assert_eq!(
        sess.post("/api/settings/security")
            .header("X-MavltBackup-StepUp", tok_su)
            .json(&json!({ "step_up_enabled": false }))
            .send()
            .await
            .unwrap()
            .status(),
        Http::OK
    );

    let proxied_disable = sess
        .post("/api/settings/security")
        .header("X-Forwarded-For", "203.0.113.10")
        .json(&json!({ "password_protection_enabled": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(proxied_disable.status(), Http::FORBIDDEN);

    let ch_pw_off = sess
        .post("/api/settings/security")
        .json(&json!({ "password_protection_enabled": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(ch_pw_off.status(), Http::FORBIDDEN);
    let tok_pw_off = sess.step_up_from_403(TEST_ADMIN_PWD, ch_pw_off).await;
    let ok_pw_off = sess
        .post("/api/settings/security")
        .header("X-MavltBackup-StepUp", tok_pw_off)
        .json(&json!({ "password_protection_enabled": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_pw_off.status(), Http::OK);
    let off_json: Value = ok_pw_off.json().await.unwrap();
    assert_eq!(off_json["password_protection_enabled"], false);
    assert_eq!(off_json["password_protection_effective"], false);

    // 5. While OFF: auth status reflects disabled; proxied local-session is still denied;
    //    direct loopback local-session succeeds and accesses console APIs without step-up prompts.
    let st_off: Value = raw
        .get(format!("{base}/api/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_off["password_protection_enabled"], false);
    assert_eq!(st_off["password_protection_effective"], false);

    let proxied_bypass = raw
        .post(format!("{base}/api/auth/local-session"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &csrf)
        .header("X-Forwarded-For", "203.0.113.10")
        .json(&json!({ "page_id": "page-bypass-proxy" }))
        .send()
        .await
        .unwrap();
    assert_eq!(proxied_bypass.status(), Http::FORBIDDEN);

    let local_resp: Value = raw
        .post(format!("{base}/api/auth/local-session"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &csrf)
        .json(&json!({ "page_id": "page-bypass-ok" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(local_resp["ok"], true);
    assert_eq!(local_resp["auth_method"], "local_bypass");
    let bypass_tok = local_resp["session_token"].as_str().unwrap().to_string();

    let ov_resp: Value = raw
        .get(format!("{base}/api/overview"))
        .header("Origin", &base)
        .header("X-MavltBackup-Page-Id", "page-bypass-ok")
        .bearer_auth(&bypass_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov_resp["auth_enabled"], false);

    // Turning password protection back ON works immediately, revokes bypass sessions,
    // and blocks local-session again.
    let reenable_resp = raw
        .post(format!("{base}/api/settings/security"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &csrf)
        .header("X-MavltBackup-Page-Id", "page-bypass-ok")
        .bearer_auth(&bypass_tok)
        .json(&json!({ "password_protection_enabled": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(reenable_resp.status(), Http::OK);
    let reenable_json: Value = reenable_resp.json().await.unwrap();
    assert_eq!(reenable_json["relogin_required"], true);
    assert_eq!(reenable_json["password_protection_enabled"], true);

    let after_reenable = raw
        .get(format!("{base}/api/overview"))
        .header("Origin", &base)
        .header("X-MavltBackup-Page-Id", "page-bypass-ok")
        .bearer_auth(&bypass_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(after_reenable.status(), Http::UNAUTHORIZED);

    let blocked_again = raw
        .post(format!("{base}/api/auth/local-session"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &csrf)
        .json(&json!({ "page_id": "page-bypass-after" }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_again.status(), Http::FORBIDDEN);

    web.abort();
}
