//! Integration test suite: `backup_transfers`.

mod common;
use common::*;

// ---------------------------------------------------------------------------
// Test 1: Password auth + Latest mode + Exclude .tmp + SHA-256 + Idempotent Dedup
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_password_auth_latest_dedup_and_sha256() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");

    write_file_with_mtime(
        &remote_root.join("backups/db_20261201.sql.gz"),
        b"old-dump",
        1_700_000_100,
    );
    write_file_with_mtime(
        &remote_root.join("backups/db_20261219.sql.gz"),
        b"newest-full-dump-payload",
        1_700_000_900,
    );
    write_file_with_mtime(
        &remote_root.join("backups/db_20261220.sql.gz.tmp"),
        b"in-progress",
        1_700_001_000,
    );

    let (port, srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("S3cr3tPass!".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(1),
        0,
    )
    .await;

    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("S3cr3tPass!"), true)
        .unwrap();

    let job = base_job("mysql-latest", port, local_dir.clone());

    // Test SSH connectivity helper first
    let probe = test_connection(&job.ssh, HostKeyPolicy::Tofu, None, &verifier, &secrets)
        .await
        .unwrap();
    assert_eq!(probe.remote_cwd, "/");
    assert!(probe
        .host_key
        .unwrap()
        .fingerprint_sha256
        .starts_with("SHA256:"));

    // First run downloads only newest .sql.gz
    let run1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(run1.status, "success");
    assert_eq!(run1.files_scanned, 1);
    assert_eq!(run1.files_downloaded, 1);
    assert_eq!(run1.files_skipped, 0);

    let fetched = local_dir.join("db_20261219.sql.gz");
    assert_eq!(fs::read(&fetched).unwrap(), b"newest-full-dump-payload");
    assert!(!local_dir.join("db_20261201.sql.gz").exists());
    assert!(!local_dir.join("db_20261220.sql.gz.tmp").exists());

    // Local .sha256 sidecar must match actual SHA-256
    let expected_sha = hex::encode(Sha256::digest(b"newest-full-dump-payload"));
    assert_eq!(compute_local_file_sha256(&fetched).unwrap(), expected_sha);
    let sidecar_text = fs::read_to_string(local_sha256_sidecar_path(&fetched)).unwrap();
    assert!(sidecar_text.starts_with(&expected_sha));

    // Second run must idempotently skip the already-fetched file!
    let run2 = runner
        .run_job(&cfg, &job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(run2.status, "success");
    assert_eq!(run2.files_downloaded, 0);
    assert_eq!(run2.files_skipped, 1);
    assert_eq!(db.list_runs(Some("mysql-latest"), 10).unwrap().len(), 2);

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 2: Encrypted Ed25519 Private Key (Passphrase) + Glob + Remote .sha256 Guard
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_encrypted_ed25519_key_glob_and_remote_checksum_verify() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");

    let good_bytes = b"valid-archive-content-1234567890";
    let good_sha = hex::encode(Sha256::digest(good_bytes));
    write_file_with_mtime(
        &remote_root.join("archives/good.tar.zst"),
        good_bytes,
        1_700_000_200,
    );
    write_file_with_mtime(
        &remote_root.join("archives/good.tar.zst.sha256"),
        format!("{good_sha}  good.tar.zst\n").as_bytes(),
        1_700_000_200,
    );

    let bad_bytes = b"corrupted-archive-bytes";
    write_file_with_mtime(
        &remote_root.join("archives/bad.tar.zst"),
        bad_bytes,
        1_700_000_201,
    );
    write_file_with_mtime(
        &remote_root.join("archives/bad.tar.zst.sha256"),
        format!("{}  bad.tar.zst\n", "0".repeat(64)).as_bytes(),
        1_700_000_201,
    );

    // Generate encrypted Ed25519 OpenSSH private key
    let client_key = deterministic_ed25519(42);
    let client_pubkey_openssh = client_key.public_key().to_openssh().unwrap();
    let encrypted = client_key
        .encrypt_with(
            Cipher::Aes256Ctr,
            Kdf::Bcrypt {
                salt: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                rounds: 4,
            },
            0x1234_5678,
            "KeyPass#2026",
        )
        .unwrap();
    let key_path = tmp.path().join("id_ed25519_enc");
    fs::write(
        &key_path,
        encrypted.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    mavltbackup::platform::harden_file_permissions(&key_path).unwrap();

    let (port, srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: None,
            expected_pubkey_openssh: Some(client_pubkey_openssh),
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(2),
        0,
    )
    .await;

    let (cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("key-pass", &SecretString::new("KeyPass#2026"), true)
        .unwrap();
    db.upsert_secret_binding("key-pass", "backup", &[]).unwrap();
    db.upsert_ssh_key_binding(
        &mavltbackup::security::authz::normalize_ssh_key_path(&key_path.to_string_lossy()),
        &key_path.to_string_lossy(),
        "backup",
        &[format!("127.0.0.1:{port}")],
    )
    .unwrap();

    let mut job = base_job("key-glob", port, local_dir.clone());
    job.ssh.auth_method = AuthMethod::PrivateKey;
    job.ssh.private_key_path = Some(key_path.display().to_string());
    job.ssh.passphrase_ref = Some("vault:key-pass".into());
    job.ssh.password_ref = None;
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/archives".into();
    job.source.pattern = Some("*.tar.zst".into());
    job.source.verify_remote_checksum = ChecksumVerifyMode::Required;

    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();

    assert_eq!(summary.status, "partial");
    assert_eq!(summary.files_downloaded, 1);
    assert_eq!(summary.files_failed, 1);
    assert!(local_dir.join("good.tar.zst").exists());
    // Corrupted file MUST NOT be moved to final destination!
    assert!(!local_dir.join("bad.tar.zst").exists());

    let transfers = db.list_transfers(Some("key-glob"), None, 10).unwrap();
    let good_row = transfers
        .iter()
        .find(|t| t.remote_path.ends_with("good.tar.zst"))
        .unwrap();
    assert!(good_row.verified_remote_checksum);
    assert_eq!(good_row.sha256.as_deref(), Some(good_sha.as_str()));

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 3: Jump Host (Bastion) SSH direct-tcpip Tunnel End-to-End
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_jump_host_bastion_tunnel_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let target_root = tmp.path().join("target_remote");
    let bastion_root = tmp.path().join("bastion_remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&bastion_root).unwrap();

    let payload = b"secret-intranet-erp-backup-binary-stream";
    write_file_with_mtime(&target_root.join("erp/daily.bak"), payload, 1_700_000_500);

    let bastion_client_key = deterministic_ed25519(77);
    let bastion_key_path = tmp.path().join("id_bastion");
    fs::write(
        &bastion_key_path,
        bastion_client_key
            .to_openssh(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    mavltbackup::platform::harden_file_permissions(&bastion_key_path).unwrap();

    // Start Target SSH server (password auth)
    let (target_port, target_srv) = spawn_test_ssh_server(
        target_root,
        MockAuthPolicy {
            expected_user: "erp-ro".into(),
            expected_password: Some("TargetPass!".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(3),
        0,
    )
    .await;

    // Start Bastion Jump Host (publickey auth + direct-tcpip forwarding enabled)
    let (bastion_port, bastion_srv) = spawn_test_ssh_server(
        bastion_root,
        MockAuthPolicy {
            expected_user: "ops-jump".into(),
            expected_password: None,
            expected_pubkey_openssh: Some(bastion_client_key.public_key().to_openssh().unwrap()),
            allow_direct_tcpip: true,
        },
        deterministic_ed25519(4),
        0,
    )
    .await;

    let (cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("target-pass", &SecretString::new("TargetPass!"), true)
        .unwrap();
    db.upsert_secret_binding("target-pass", "backup", &[])
        .unwrap();
    db.upsert_ssh_key_binding(
        &mavltbackup::security::authz::normalize_ssh_key_path(&bastion_key_path.to_string_lossy()),
        &bastion_key_path.to_string_lossy(),
        "backup",
        &[format!("127.0.0.1:{bastion_port}")],
    )
    .unwrap();

    let mut job = base_job("via-bastion", target_port, local_dir.clone());
    job.ssh.username = "erp-ro".into();
    job.ssh.password_ref = Some("vault:target-pass".into());
    job.ssh.jump_host = Some(Box::new(JumpHostConfig {
        host: "127.0.0.1".into(),
        port: bastion_port,
        username: "ops-jump".into(),
        auth_method: AuthMethod::PrivateKey,
        private_key_path: Some(bastion_key_path.display().to_string()),
        passphrase_ref: None,
        password_ref: None,
        host_key_policy: Some(HostKeyPolicy::Tofu),
        connect_timeout_secs: 10,
    }));
    job.source.mode = SourceMode::SingleFile;
    job.source.remote_path = "/erp/daily.bak".into();
    job.source.pattern = None;

    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(summary.status, "success");
    assert_eq!(summary.files_downloaded, 1);
    assert_eq!(fs::read(local_dir.join("daily.bak")).unwrap(), payload);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (file, mode) in [
            (local_dir.clone(), 0o700),
            (local_dir.join("daily.bak"), 0o600),
            (local_dir.join("daily.bak.sha256"), 0o600),
        ] {
            assert_eq!(
                fs::metadata(file).unwrap().permissions().mode() & 0o777,
                mode
            );
        }
    }

    bastion_srv.abort();
    target_srv.abort();
}

// ---------------------------------------------------------------------------
// Test 4: Resumable Partial Transfer Computes Exact Full SHA-256
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_resumable_partial_download_exact_sha256() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();

    // 256 KiB deterministic binary payload
    let full_data: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 31 + 17) % 251) as u8)
        .collect();
    let mtime = 1_700_000_888u64;
    write_file_with_mtime(&remote_root.join("big/dump.bin"), &full_data, mtime);

    // 1. Pre-seed interrupted 100 KiB partial download with LEGACY .part.meta (no source_identity):
    //    Must safely discard legacy part and re-download ALL 256 KiB with exact SHA-256!
    let prefix_len = 100 * 1024usize;
    let legacy_poison = vec![0xAAu8; prefix_len];
    fs::write(local_dir.join(".dump.bin.mavltbackup.part"), &legacy_poison).unwrap();
    fs::write(
        local_dir.join(".dump.bin.mavltbackup.part.meta"),
        serde_json::json!({
            "remote_path": "/big/dump.bin",
            "remote_size": full_data.len(),
            "remote_mtime": mtime,
        })
        .to_string(),
    )
    .unwrap();

    let server_key = deterministic_ed25519(5);
    let (port, srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        server_key,
        0,
    )
    .await;

    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();

    let mut job = base_job("resume-test", port, local_dir.clone());
    job.source.mode = SourceMode::SingleFile;
    job.source.remote_path = "/big/dump.bin".into();
    job.source.pattern = None;

    let legacy_summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(legacy_summary.status, "success");
    assert_eq!(
        legacy_summary.bytes_downloaded,
        full_data.len() as u64,
        "legacy .part.meta lacking source_identity must safely re-download full file"
    );
    let final_file = local_dir.join("dump.bin");
    assert_eq!(fs::read(&final_file).unwrap(), full_data);
    let expected_sha = hex::encode(Sha256::digest(&full_data));
    let transfers_leg = db.list_transfers(Some("resume-test"), None, 5).unwrap();
    assert_eq!(
        transfers_leg[0].sha256.as_deref(),
        Some(expected_sha.as_str())
    );

    // 2. Now test NEW-format .part.meta with matching source_identity in a fresh destination dir:
    //    Must resume and transfer ONLY the remaining 156 KiB!
    let local_dir_new = tmp.path().join("local_new");
    fs::create_dir_all(&local_dir_new).unwrap();
    let conn_info = test_connection(&job.ssh, HostKeyPolicy::Tofu, None, &verifier, &secrets)
        .await
        .unwrap();
    let src_id = mavltbackup::engine::transfer::build_source_identity(
        &job.ssh,
        conn_info
            .host_key
            .as_ref()
            .map(|h| h.fingerprint_sha256.as_str()),
    );
    fs::write(
        local_dir_new.join(".dump.bin.mavltbackup.part"),
        &full_data[..prefix_len],
    )
    .unwrap();
    fs::write(
        local_dir_new.join(".dump.bin.mavltbackup.part.meta"),
        serde_json::json!({
            "source_identity": src_id,
            "remote_path": "/big/dump.bin",
            "remote_size": full_data.len(),
            "remote_mtime": mtime,
        })
        .to_string(),
    )
    .unwrap();
    job.destination.local_dir = local_dir_new.clone();

    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();

    assert_eq!(summary.status, "success");
    // Only the remaining 156 KiB was transferred over the wire!
    assert_eq!(
        summary.bytes_downloaded,
        (full_data.len() - prefix_len) as u64
    );

    let final_file_new = local_dir_new.join("dump.bin");
    assert_eq!(fs::read(&final_file_new).unwrap(), full_data);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&final_file_new).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Temp files cleaned up after atomic rename
    assert!(!local_dir_new.join(".dump.bin.mavltbackup.part").exists());
    assert!(!local_dir_new
        .join(".dump.bin.mavltbackup.part.meta")
        .exists());

    // Final SHA-256 in ledger must match full 256 KiB payload!
    let transfers = db.list_transfers(Some("resume-test"), None, 5).unwrap();
    assert_eq!(transfers[0].sha256.as_deref(), Some(expected_sha.as_str()));

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 5: Host Key TOFU Pinning & MITM Key-Change Hard Block
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_host_key_tofu_and_mitm_block() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    fs::create_dir_all(&remote_root).unwrap();

    let auth = MockAuthPolicy {
        expected_user: "backup-ro".into(),
        expected_password: Some("pass".into()),
        expected_pubkey_openssh: None,
        allow_direct_tcpip: false,
    };

    let (port, srv1) = spawn_test_ssh_server(
        remote_root.clone(),
        auth.clone(),
        deterministic_ed25519(13),
        0,
    )
    .await;

    let (_cfg, _db, secrets, verifier, _runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();
    let job = base_job("mitm-check", port, tmp.path().join("local"));

    // First connect pins key 11 via TOFU
    test_connection(&job.ssh, HostKeyPolicy::Tofu, None, &verifier, &secrets)
        .await
        .unwrap();

    // Stop legitimate server and start attacker server on the SAME port with DIFFERENT key 99!
    srv1.abort();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (_port2, srv2) =
        spawn_test_ssh_server(remote_root, auth, deterministic_ed25519(99), port).await;

    let err = test_connection(&job.ssh, HostKeyPolicy::Tofu, None, &verifier, &secrets)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("REMOTE HOST IDENTIFICATION HAS CHANGED")
            || msg.contains("HostKeyRejected")
            || msg.contains("host key"),
        "expected MITM host key rejection, got: {msg}"
    );

    srv2.abort();
}

// ---------------------------------------------------------------------------
// Test 7: Directory Recursive Sync + Stability Guard (Rejects Actively Mutating File)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_directory_recursive_sync_and_stability_guard() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");

    write_file_with_mtime(
        &remote_root.join("srv/db/daily.sql.gz"),
        b"db-data",
        1_700_000_100,
    );
    write_file_with_mtime(
        &remote_root.join("srv/conf/nginx.tar.gz"),
        b"nginx-cfg",
        1_700_000_100,
    );
    write_file_with_mtime(
        &remote_root.join("srv/conf/ignore.log"),
        b"noise",
        1_700_000_100,
    );

    let (port, srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(12),
        0,
    )
    .await;

    let (cfg, _db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();

    let mut job = base_job("dir-sync", port, local_dir.clone());
    job.source.mode = SourceMode::Directory;
    job.source.remote_path = "/srv".into();
    job.source.pattern = Some("*.gz".into());
    job.source.max_depth = 5;

    let res = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(res.status, "success");
    assert_eq!(res.files_downloaded, 2);
    assert_eq!(
        fs::read(local_dir.join("db/daily.sql.gz")).unwrap(),
        b"db-data"
    );
    assert_eq!(
        fs::read(local_dir.join("conf/nginx.tar.gz")).unwrap(),
        b"nginx-cfg"
    );
    assert!(!local_dir.join("conf/ignore.log").exists());

    // Now test stability guard: mutate file mid-stability-window so it must be rejected!
    let mutating_path = remote_root.join("srv/db/growing.sql.gz");
    write_file_with_mtime(&mutating_path, b"part1", 1_700_000_200);
    let mutating_clone = mutating_path.clone();
    let writer = tokio::spawn(async move {
        for i in 1u64..=6 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let payload = format!("part1-growing-chunk-{i}");
            write_file_with_mtime(&mutating_clone, payload.as_bytes(), 1_700_000_200 + i);
        }
    });

    let mut job2 = base_job("stability-guard", port, tmp.path().join("local2"));
    job2.source.mode = SourceMode::SingleFile;
    job2.source.remote_path = "/srv/db/growing.sql.gz".into();
    job2.source.pattern = None;
    job2.source.stability_wait_secs = 1;

    let unstable_res = runner
        .run_job(&cfg, &job2, "manual", CancellationToken::new())
        .await
        .unwrap();
    writer.await.unwrap();
    assert_eq!(unstable_res.status, "failed");
    assert_eq!(unstable_res.files_downloaded, 0);
    assert!(!tmp.path().join("local2/growing.sql.gz").exists());

    srv.abort();
}

// ---------------------------------------------------------------------------
// P0-02: Unified Dedup (Destination Root, Layout, Cross-Day, Source Identity, Checksum Required, Preview)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_dedup_dir_switch_layout_source_checksum_and_preview() {
    let tmp = TempDir::new().unwrap();
    let remote_root_a = tmp.path().join("remote_a");
    let remote_root_b = tmp.path().join("remote_b");
    let dir_a = tmp.path().join("dest");
    let dir_b = tmp.path().join("dest_extra"); // intentionally shares string prefix with dir_a!
    let dir_c = tmp.path().join("dest_dated");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&dir_c).unwrap();

    let fixed_mtime = 1_700_005_000u64;
    let payload_a = b"server-A-payload-1234"; // 21 bytes
    let payload_b = b"server-B-payload-9999"; // SAME 21 bytes, SAME mtime, DIFFERENT content & server!
    write_file_with_mtime(
        &remote_root_a.join("backups/db.sql.gz"),
        payload_a,
        fixed_mtime,
    );
    write_file_with_mtime(
        &remote_root_b.join("backups/db.sql.gz"),
        payload_b,
        fixed_mtime,
    );

    let auth = MockAuthPolicy {
        expected_user: "backup-ro".into(),
        expected_password: Some("pass".into()),
        expected_pubkey_openssh: None,
        allow_direct_tcpip: false,
    };
    let (port_a, srv_a) = spawn_test_ssh_server(
        remote_root_a.clone(),
        auth.clone(),
        deterministic_ed25519(31),
        0,
    )
    .await;
    let (port_b, srv_b) =
        spawn_test_ssh_server(remote_root_b.clone(), auth, deterministic_ed25519(32), 0).await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();

    let mut job = base_job("p02-dedup", port_a, dir_a.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.verify_remote_checksum = ChecksumVerifyMode::Auto;
    job.destination.organize_by_date = false;
    job.retry.max_retries = 0;
    cfg.jobs = vec![job.clone()];

    // Start local Web API router to verify preview_remote agrees with runner!
    let cfg_path = tmp.path().join("config.toml");
    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web_srv, shared_cfg, _, _) = spawn_test_web_server(
        cfg_path,
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-p02", TEST_ADMIN_PWD).await;
    let preview_path = "/api/jobs/p02-dedup/preview-remote";

    let sync_web_job = |j: &JobConfig| {
        let mut g = shared_cfg.write().unwrap();
        g.jobs = vec![j.clone()];
    };

    // 1. Run to Dir A -> Download
    let r_a = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_a.status, "success");
    assert_eq!(r_a.files_downloaded, 1);
    assert_eq!(fs::read(dir_a.join("db.sql.gz")).unwrap(), payload_a);

    // 2. Switch local_dir to Dir B (`dest_extra` sharing string prefix with `dest`) ->
    //    Preview MUST say already_synced=false, run MUST download to B while keeping A intact!
    job.destination.local_dir = dir_b.clone();
    sync_web_job(&job);
    let prev_b1: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        prev_b1["files"][0]["already_synced"], false,
        "preview must NOT mark Dir B synced when file only exists in Dir A"
    );

    let r_b1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_b1.status, "success");
    assert_eq!(
        r_b1.files_downloaded, 1,
        "switching A -> B must download into B"
    );
    assert_eq!(r_b1.files_skipped, 0);
    assert_eq!(
        fs::read(dir_a.join("db.sql.gz")).unwrap(),
        payload_a,
        "Dir A file must remain intact"
    );
    assert_eq!(fs::read(dir_b.join("db.sql.gz")).unwrap(), payload_a);
    let expected_sha_a = hex::encode(Sha256::digest(payload_a));
    let active_now = db.list_active_backups_for_job(&job.id).unwrap();
    let rec_b = active_now
        .iter()
        .find(|t| t.local_path == dir_b.join("db.sql.gz").display().to_string())
        .expect("ledger must record Dir B transfer");
    assert_eq!(rec_b.sha256.as_deref(), Some(expected_sha_a.as_str()));

    // 3. Re-run to Dir B -> Preview says already_synced=true, run skips!
    let prev_b2: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prev_b2["files"][0]["already_synced"], true);

    let r_b2 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_b2.status, "success");
    assert_eq!(r_b2.files_downloaded, 0);
    assert_eq!(r_b2.files_skipped, 1);

    // 4. Switch organize_by_date: false -> true in Dir B -> layout mismatch forces download into YYYY-MM-DD/
    job.destination.organize_by_date = true;
    sync_web_job(&job);
    let prev_dated: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prev_dated["files"][0]["already_synced"], false);
    let r_dated = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_dated.status, "success");
    assert_eq!(r_dated.files_downloaded, 1);

    // 5. Cross-day dedup when organize_by_date=true: move the downloaded file in Dir C into yesterday's YYYY-MM-DD folder
    job.destination.local_dir = dir_c.clone();
    job.destination.organize_by_date = true;
    sync_web_job(&job);
    let r_c1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_c1.files_downloaded, 1);
    let yesterday_dir = dir_c.join(
        (Utc::now() - ChronoDuration::days(1))
            .format("%Y-%m-%d")
            .to_string(),
    );
    fs::create_dir_all(&yesterday_dir).unwrap();
    let today_rec = db
        .list_active_backups_for_job(&job.id)
        .unwrap()
        .into_iter()
        .find(|t| t.local_path.starts_with(&dir_c.display().to_string()))
        .unwrap();
    let yesterday_file = yesterday_dir.join("db.sql.gz");
    fs::rename(&today_rec.local_path, &yesterday_file).unwrap();
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        raw_conn
            .execute(
                "UPDATE transfers SET local_path = ?1 WHERE id = ?2",
                rusqlite::params![yesterday_file.display().to_string(), today_rec.id],
            )
            .unwrap();
    }
    let prev_cross_day: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        prev_cross_day["files"][0]["already_synced"], true,
        "valid historical YYYY-MM-DD/ file must deduplicate across days"
    );
    let r_c_cross = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_c_cross.status, "success");
    assert_eq!(r_c_cross.files_downloaded, 0);
    assert_eq!(r_c_cross.files_skipped, 1);

    // 6. Same remote path, same size, same mtime, DIFFERENT source server (port_b + different host key) -> MUST NOT SKIP!
    job.destination.local_dir = dir_b.clone();
    job.destination.organize_by_date = false;
    job.ssh.port = port_b;
    sync_web_job(&job);
    let prev_src_change: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        prev_src_change["files"][0]["already_synced"], false,
        "source change must invalidate dedup even with identical path/size/mtime"
    );
    let r_src_b = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_src_b.status, "success");
    assert_eq!(r_src_b.files_downloaded, 1);
    // A3 non-clobbering versioning: server A's existing dir_b/db.sql.gz is preserved intact,
    // and server B's payload_b is written to an independent versioned filename in dir_b!
    assert_eq!(fs::read(dir_b.join("db.sql.gz")).unwrap(), payload_a);
    let latest_b_path = PathBuf::from(
        db.list_active_backups_for_job(&job.id)
            .unwrap()
            .into_iter()
            .find(|t| {
                t.source_identity
                    .as_deref()
                    .unwrap_or("")
                    .contains(&format!(":{port_b}"))
            })
            .expect("server B transfer record must exist")
            .local_path,
    );
    assert_ne!(latest_b_path, dir_b.join("db.sql.gz"));
    assert_eq!(fs::read(&latest_b_path).unwrap(), payload_b);

    // 7. Upgrade verify_remote_checksum from auto -> required:
    //    (a) Missing sidecar -> preview=false, run FAILS, original valid payload_b file preserved!
    job.source.verify_remote_checksum = ChecksumVerifyMode::Required;
    sync_web_job(&job);
    let prev_req_fail: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        prev_req_fail["files"][0]["already_synced"], false,
        "unverified record must NOT be skipped under verify_remote_checksum=required"
    );
    let r_req_fail = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_req_fail.status, "failed");
    assert_eq!(
        fs::read(&latest_b_path).unwrap(),
        payload_b,
        "original valid file must stay intact when required checksum check fails"
    );

    //    (b) Add valid sidecar -> run SUCCEEDS & marks verified_remote_checksum=true; subsequent run skips!
    let sha_b = hex::encode(Sha256::digest(payload_b));
    write_file_with_mtime(
        &remote_root_b.join("backups/db.sql.gz.sha256"),
        format!("{sha_b}  db.sql.gz\n").as_bytes(),
        fixed_mtime,
    );
    let r_req_ok = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_req_ok.status, "success");
    assert_eq!(r_req_ok.files_downloaded, 1);

    let prev_req_ok: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prev_req_ok["files"][0]["already_synced"], true);
    let r_req_skip = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_req_skip.status, "success");
    assert_eq!(r_req_skip.files_skipped, 1);
    assert_eq!(r_req_skip.files_downloaded, 0);

    web_srv.abort();
    srv_a.abort();
    srv_b.abort();
}

#[tokio::test]
async fn test_legacy_db_migration_and_part_source_isolation() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("legacy.db");
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();

    // 1. Construct a v1 legacy SQLite database WITHOUT source_identity column
    let legacy_data = b"legacy-backup-bytes";
    let legacy_mtime = 1_700_001_234u64;
    write_file_with_mtime(
        &remote_root.join("backups/legacy.sql.gz"),
        legacy_data,
        legacy_mtime,
    );
    write_file_with_mtime(&local_dir.join("legacy.sql.gz"), legacy_data, legacy_mtime);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO schema_meta (key, value) VALUES ('schema_version', '1');
            CREATE TABLE runs (
                id TEXT PRIMARY KEY, job_id TEXT NOT NULL, trigger TEXT NOT NULL, status TEXT NOT NULL,
                started_at TEXT NOT NULL, finished_at TEXT, duration_ms INTEGER NOT NULL DEFAULT 0,
                files_scanned INTEGER NOT NULL DEFAULT 0, files_downloaded INTEGER NOT NULL DEFAULT 0,
                files_skipped INTEGER NOT NULL DEFAULT 0, files_failed INTEGER NOT NULL DEFAULT 0,
                bytes_downloaded INTEGER NOT NULL DEFAULT 0, retention_deleted INTEGER NOT NULL DEFAULT 0,
                retention_freed_bytes INTEGER NOT NULL DEFAULT 0, error_message TEXT
            );
            CREATE TABLE transfers (
                id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, job_id TEXT NOT NULL,
                remote_path TEXT NOT NULL, remote_size INTEGER NOT NULL, remote_mtime INTEGER NOT NULL,
                local_path TEXT NOT NULL, sha256 TEXT, status TEXT NOT NULL,
                bytes_transferred INTEGER NOT NULL DEFAULT 0, duration_ms INTEGER NOT NULL DEFAULT 0,
                verified_remote_checksum INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
                pruned_at TEXT, error_message TEXT
            );
            CREATE TABLE retention_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, job_id TEXT NOT NULL,
                local_path TEXT NOT NULL, file_size INTEGER NOT NULL, reason TEXT NOT NULL,
                dry_run INTEGER NOT NULL DEFAULT 0, executed_at TEXT NOT NULL
            );
            CREATE TABLE job_state (
                job_id TEXT PRIMARY KEY, last_run_id TEXT, last_run_at TEXT, last_success_at TEXT,
                last_status TEXT, consecutive_failures INTEGER NOT NULL DEFAULT 0,
                next_run_at TEXT, updated_at TEXT NOT NULL
            );
            CREATE TABLE known_hosts (
                host TEXT NOT NULL, port INTEGER NOT NULL, key_type TEXT NOT NULL,
                fingerprint_sha256 TEXT NOT NULL, public_key_b64 TEXT NOT NULL,
                first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
                PRIMARY KEY (host, port, key_type)
            );
            "#,
        )
        .unwrap();
        let sha = hex::encode(Sha256::digest(legacy_data));
        conn.execute(
            "INSERT INTO transfers (run_id, job_id, remote_path, remote_size, remote_mtime, local_path, sha256, status, created_at)
             VALUES ('r-leg', 'leg-job', '/backups/legacy.sql.gz', ?1, ?2, ?3, ?4, 'downloaded', ?5)",
            rusqlite::params![
                legacy_data.len() as i64,
                legacy_mtime as i64,
                local_dir.join("legacy.sql.gz").display().to_string(),
                sha,
                Utc::now().to_rfc3339()
            ],
        )
        .unwrap();
    }

    // Open DB TWICE to verify incremental migration is idempotent & does NOT backfill legacy source_identity
    let _db1 = Database::open(&db_path).unwrap();
    drop(_db1);
    let db = Arc::new(Database::open(&db_path).unwrap());
    let active_leg = db.list_active_backups_for_job("leg-job").unwrap();
    assert_eq!(active_leg.len(), 1, "legacy row must remain visible");

    // 2. Spawn SSH server & run job: legacy row lacking source_identity MUST be treated as miss on first run
    let (port, srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(33),
        0,
    )
    .await;

    let (mut cfg, _unused_db, secrets, _verifier, _unused_runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("pass"), true)
        .unwrap();
    db.upsert_secret_binding("ssh-pass", "backup", &[]).unwrap();
    let verifier = HostKeyVerifier::new(tmp.path().join("kh2"), Some(db.clone()));
    let notifier = Notifier::new(secrets.clone()).unwrap();
    let runner = JobRunner::new(db.clone(), secrets.clone(), verifier, notifier, 2);
    cfg.jobs.clear();

    let mut job = base_job("leg-job", port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.retry.max_retries = 0;

    let r1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r1.status, "success", "err={:?}", r1.error_message);
    assert_eq!(
        r1.files_downloaded, 1,
        "legacy row without source_identity must miss on first run"
    );

    let r2 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r2.status, "success");
    assert_eq!(r2.files_downloaded, 0);
    assert_eq!(
        r2.files_skipped, 1,
        "second run with recorded source_identity must skip"
    );

    // 3. PartMeta source mismatch / legacy format isolation: poisoned prefix from another source MUST NOT splice!
    let full_data: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 29 + 7) % 251) as u8)
        .collect();
    let mtime2 = 1_700_002_222u64;
    write_file_with_mtime(&remote_root.join("big/poison.bin"), &full_data, mtime2);

    // Poisoned partial file with WRONG bytes + mismatched source_identity
    let poisoned_prefix = vec![0xFFu8; 40 * 1024];
    fs::write(
        local_dir.join(".poison.bin.mavltbackup.part"),
        &poisoned_prefix,
    )
    .unwrap();
    fs::write(
        local_dir.join(".poison.bin.mavltbackup.part.meta"),
        serde_json::json!({
            "source_identity": "v1|ssh://other@10.9.9.9:22|fp=SHA256:other",
            "remote_path": "/big/poison.bin",
            "remote_size": full_data.len(),
            "remote_mtime": mtime2,
        })
        .to_string(),
    )
    .unwrap();

    let mut job2 = base_job("poison-resume", port, local_dir.clone());
    job2.source.mode = SourceMode::SingleFile;
    job2.source.remote_path = "/big/poison.bin".into();
    job2.source.pattern = None;
    let r_poison = runner
        .run_job(&cfg, &job2, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_poison.status, "success");
    assert_eq!(
        r_poison.bytes_downloaded,
        full_data.len() as u64,
        "mismatched source_identity .part must re-download full file, never splice"
    );
    assert_eq!(fs::read(local_dir.join("poison.bin")).unwrap(), full_data);

    srv.abort();
}
