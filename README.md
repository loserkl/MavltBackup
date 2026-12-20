# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust MSRV 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](.github/workflows/release.yml)

**English** | [简体中文](README.zh-CN.md)

**MavltBackup** is a lightweight, security-hardened, **100% pure-Rust single-binary** SSH/SFTP scheduled backup daemon, CLI, and zero-dependency embedded local Web console for **macOS, Linux, and Windows**.

It requires **no OpenSSL, no `libssh2`, no Electron/Tauri, no JVM, no Python, and no Node.js runtime**.

---

## Security Model & Scope (Read First)

1. **Single-owner local deployment**: Designed for an individual operator running under a standard unprivileged OS user. Every installation initializes independently—no hardcoded credentials, default passwords, or pre-configured hosts. It is **not** a multi-user shared SaaS server.
2. **Mandatory authentication on every entry point (including `127.0.0.1`)**:
   - The embedded Web console binds to `127.0.0.1:18790` by default, serves zero business data before login, and enforces independent Argon2id admin password auth, per-page sessions, fail-closed `Host` allowlisting (DNS rebinding guard), strict CSP (`script-src 'self'`), CSRF verification, and server-HMAC content-bound step-up tokens for high-risk actions.
   - Interactive management CLI commands (`run`, `test-ssh`, `status`, `history`, `retention`, `verify`, `secret`, `host-key`, `notify-test`, `service`, `backup-key`) require admin password verification, while an already-authorized background daemon (`daemon` / `daemon --no-web`) continues executing scheduled pulls unattended.
   - **OS user boundary**: Like any non-privileged local daemon, processes running as the **same OS user** or `root`/Administrator can access user-owned files on disk. MavltBackup hardens directories to `0700`, sensitive files to `0600`, fails closed if `admin_auth.json` is tampered with, and provides independent offline recovery keys (`MVB-RK1-...`) for encrypted backups—complementing OS account isolation and full-disk encryption (FileVault/BitLocker).
3. **Strict backup vs. operations identity isolation**:
   - Backup jobs default to read-only SFTP fetching with `allow_remote_exec = false`, `allow_inline_scripts = false`, `allow_remote_delete = false`, `allow_root_ssh = false`, and `strict` host-key verification (verified independently for jump hosts and targets).
   - Backup jobs **never** escalate into managed ops hosts. Managed servers (`[[servers]]`) use isolated `ops`-purpose credentials, explicit `allowed_paths` canonical SFTP root confinement, and opt-in capability flags.

---

## Core Capabilities

- **Single Native Binary**: Pure-Rust `russh` + `russh-sftp` + `ring` + bundled SQLite WAL ledger + compile-time embedded zero-build Web console (`axum`).
- **Reliable, Verified Backup Engine**:
  - **Multi-mode fetching**: `latest`, `glob`, `single_file`, `directory`, and multi-tenant `latest_per_subdir` with `exclude_subdirs` and optional hardened per-subdir `pre_exec`.
  - **Zero-match protection**: If remote filters match zero files, the run fails immediately and **blocks automatic retention pruning** so historical backups are never deleted by mistake.
  - **Resumable transfers & unified deduplication**: Source-isolated `.part` fragments (`O_NOFOLLOW`), remote stability wait, optional `.sha256` verification, disk-space safety watermarks (`min_free_disk_mb`), and cross-process `fs2` locks.
  - **Consistent retention & quarantine trash**: Evaluates `min_keep_count`, `keep_days`, GFS (`keep_daily`/`weekly`/`monthly`), and size caps identically across dry-runs, Web views, and real sweeps, with optional delayed-delete quarantine (`.mavltbackup-trash`) and manual pinning.
- **Zero-Plaintext Streaming Local Encryption (`MVBENC1`)**:
  - Chunked AES-256-GCM encryption streamed straight from SFTP to `0600` files (zero plaintext written to disk) with per-chunk nonces and final-chunk AAD authentication.
  - Independent offline recovery keys (`MVB-RK1-...`) decoupled from the admin login password and database, plus built-in isolated recovery drills (`mavltbackup drill`).
- **Managed Server Workbench & Visual SFTP File Manager**:
  - Live POSIX telemetry, anomaly alerts, systemd/Docker/Java inspection, allowlisted config validators (`nginx -t`, `sshd -t`, `haproxy -c`, `caddy validate`, `systemd-analyze verify`), bounded log center, and an atomic, symlink-safe visual SFTP explorer.
- **Native Desktop & Hardened Webhook Alerts**:
  - Native macOS (`UserNotifications`), Linux, and Windows desktop alerts plus SSRF-guarded HTTPS webhooks (Feishu, DingTalk, WeCom, Generic HMAC-SHA256) with IP pinning, zero redirects, and strict credential redaction.

---

## Quick Start

### 1. Build from Source

Prerequisites: Rust **1.89+** (and Xcode Command Line Tools on macOS for native session-lock & notification components).

```bash
cargo build --release --locked
# Binary: target/release/mavltbackup (Windows: target\release\mavltbackup.exe)
```

### 2. Initialize Configuration & Admin Password

```bash
# Generate a clean starter config (zero pre-seeded hosts or credentials)
mavltbackup init

# Option A (recommended): Set an independent admin password in the local terminal (Argon2id, >= 10 chars)
mavltbackup admin init

# Option B: Generate a 5-minute single-use local pairing code to initialize via http://127.0.0.1:18790
mavltbackup admin init --pairing-code
```

> **Save your offline Admin Recovery Code (`MVB-ADMIN-RK1-...`) immediately.** It is shown once and stored only as an Argon2id hash. If you forget the admin password or `admin_auth.json` is damaged, the Web console remains fail-closed; recover locally via:
> `mavltbackup admin reset-password --method recovery-code`

Default configuration path (override with `--config <path>` or `MAVLTBACKUP_CONFIG`):
- **macOS**: `~/Library/Application Support/mavltbackup/config.toml`
- **Linux**: `~/.config/mavltbackup/config.toml`
- **Windows**: `%APPDATA%\mavltbackup\config.toml`

### 3. Bind Least-Privilege Credentials & Pin SSH Host Keys

```bash
# Store purpose- and host-isolated credentials
mavltbackup secret set prod-db-pass --purpose backup --host 192.0.2.10
mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22

# Verify and pin remote SSH host fingerprint under `strict` policy
mavltbackup host-key trust 192.0.2.10 --port 22

# Validate config & test connectivity
mavltbackup validate
mavltbackup test-ssh prod-mysql-daily
```

### 4. Optional: Enable Streaming Local Backup Encryption

```bash
# Generate an independent offline recovery key (store offline separately from the host!)
mavltbackup backup-key generate --name prod-db-key

# Enable on a job's [jobs.destination]:
#   encrypt_local = true
#   encryption_key_ref = "keyring:prod-db-key"

# Decrypt offline anytime (even without the database or admin login password):
mavltbackup decrypt ./prod.sql.gz.mvbenc -o ./restored/prod.sql.gz
```

### 5. Run the Daemon & Embedded Console

```bash
# Start scheduler + authenticated local Web console (127.0.0.1:18790)
mavltbackup daemon

# Headless mode (scheduler only, zero HTTP sockets opened)
mavltbackup daemon --no-web

# Optional: Install as a standard user-level native OS background service
mavltbackup service install
mavltbackup service status
```

---

## Documentation

- **Architecture & Design**: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Security Policy & Vulnerability Reporting**: [SECURITY.md](SECURITY.md)
- **Release & Supply-Chain Security**: [docs/RELEASE_SECURITY.md](docs/RELEASE_SECURITY.md)
- **Contributing Guide**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Complete Chinese Guide (incl. least-privilege `sshd_config` chroot hardening)**: [README.zh-CN.md](README.zh-CN.md)
- **Example Configuration**: [config.example.toml](config.example.toml)

---

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo test --locked
cargo run --locked -- --config config.example.toml validate
node --test tests/frontend_unit.mjs
```

---

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
