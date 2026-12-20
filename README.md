# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![Release](https://github.com/loserkl/MavltBackup/actions/workflows/release.yml/badge.svg)](https://github.com/loserkl/MavltBackup/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust MSRV 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](.github/workflows/release.yml)

**English** | [简体中文](README.zh-CN.md) | [Architecture](docs/ARCHITECTURE.md) | [Security](SECURITY.md) | [Changelog](CHANGELOG.md)

**MavltBackup** is a lightweight, security-hardened, **100% pure-Rust single-binary** SSH/SFTP scheduled backup daemon, CLI, and zero-dependency embedded local Web console for **macOS, Linux, and Windows**.

Zero OpenSSL, zero `libssh2`, zero Electron/Tauri, zero JVM, zero Python, and zero Node.js runtime.

---

## Screenshots

> All screenshots below are rendered strictly from synthetic RFC-5737 documentation data (`192.0.2.x` / `198.51.100.x` / `203.0.113.x`). In live use, **Privacy Mask Mode** is enabled by default to hide IPs, ports, and usernames against shoulder-surfing.

<table>
  <tr>
    <td width="50%">
      <strong>Backup Jobs Workbench (Live Progress / Encryption / Multi-Tenant)</strong><br/>
      <img src="docs/screenshots/01-backup-jobs.png" alt="Backup Jobs Workbench" />
    </td>
    <td width="50%">
      <strong>Job Detail & Multi-Tenant Backups (Tenant Pills / Pin / Recovery Drill)</strong><br/>
      <img src="docs/screenshots/02-job-detail-backups.png" alt="Job Detail and Local Backups" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Job Editor (Sticky Step Nav + Live Summary & Readiness Checklist)</strong><br/>
      <img src="docs/screenshots/03-job-editor.png" alt="Job Editor" />
    </td>
    <td width="50%">
      <strong>Managed Server Workbench (Linked Backups / Telemetry / Security Radar)</strong><br/>
      <img src="docs/screenshots/04-server-workbench.png" alt="Managed Server Workbench" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Visual SFTP File Manager (Read-Only Default / Delete Lock / Diff Editor)</strong><br/>
      <img src="docs/screenshots/05-sftp-files.png" alt="Visual SFTP File Manager" />
    </td>
    <td width="50%">
      <strong>Executive Overview (Velvet Dark Theme / Trends / Storage Breakdown)</strong><br/>
      <img src="docs/screenshots/06-overview-dark.png" alt="Overview Dark Mode" />
    </td>
  </tr>
</table>

---

## What It Can Do

| Area | Capabilities |
|---|---|
| **Scheduled Multi-Scenario Backups** | Supports `latest`, `directory`, `glob`, `single_file`, and **multi-tenant `latest_per_subdir`** (with `exclude_subdirs` and optional hardened per-subdir `.sh` pre-exec). Ships with 16 built-in templates (MySQL, PostgreSQL, Redis, MongoDB, Docker, GitLab, k8s etcd, multi-tenant, etc.). |
| **Verified Transfer & Retention Engine** | Remote write-stability wait, source-isolated resumable `.part` transfers (`O_NOFOLLOW`), remote `.sha256`/`.md5` checks, local disk-space safety watermarks, **zero-match pruning guard**, unified retention evaluator (`keep_days`, `min_keep_count`, GFS, size caps, per-subdir minimums), manual pinning, and quarantine trash (`.mavltbackup-trash`). |
| **Zero-Plaintext Streaming Encryption** | Optional chunked AES-256-GCM (`MVBENC1`) streamed straight from SFTP to `0600` files with zero plaintext temporary files. Decoupled offline recovery keys (`MVB-RK1-...`) work independently of the admin password or SQLite ledger, paired with built-in isolated recovery drills (`mavltbackup drill`). |
| **Managed Server Workbench** | Single-host & Fleet Matrix comparison views, CPU/memory/disk/live RX-TX bandwidth sparklines, 24h SSH brute-force & SYN-flood radar, Java/JVM diagnostics, systemd & Docker inspection, allowlisted config validators (`nginx -t`, `sshd -t`, etc.), and time-range log filtering & redacted download. |
| **Visual SFTP Explorer** | Desktop-style dual-pane file browser with directory tree, pinned paths, inline code/log viewer with line diff, dual global + per-host delete lock, batch upload/download, and 1-click "turn folder into backup job". |
| **Native Alerts & Audit Trail** | Native macOS (`UserNotifications`), Linux, and Windows desktop alerts, browser notifications, SSRF-guarded HTTPS webhooks (Feishu, DingTalk, WeCom, Generic HMAC-SHA256), redacted audit logs, and sanitized diagnostic bundle export. |

---

## Design & Security Highlights

1. **100% Pure-Rust Single Binary**: Powered by `russh`, `russh-sftp`, `ring`, bundled SQLite WAL, and `axum`. All Web console assets are compiled into the binary for zero-dependency offline execution.
2. **Mandatory Authentication Everywhere (Including `127.0.0.1`)**:
   - Binds to `127.0.0.1:18790` by default with zero unauthenticated business data, Argon2id admin password auth, per-page in-memory sessions, fail-closed `Host`/Origin/CSRF checks, strict CSP (`script-src 'self'`), and content-bound single-use step-up tokens.
   - Native macOS screen-lock/sleep/user-switch observer revokes active console sessions immediately while **unattended scheduled backup jobs keep running in the background**.
3. **Strict Backup vs. Operations Credential Isolation**:
   - Backup jobs default to read-only SFTP (`allow_remote_exec = false`, `allow_inline_scripts = false`, `allow_remote_delete = false`, `allow_root_ssh = false`) and never escalate into ops hosts.
   - Both stored secrets and local SSH private keys require explicit purpose (`backup` / `ops` / `backup_encryption`) and host-endpoint binding.
4. **Built-in Anti-Shoulder-Surfing Privacy Mode**: Automatically masks IPs, hostnames, ports, and usernames across the UI (click the eye icon for a 12-second reveal), and redacts sensitive output in logs, exports, and notifications.
5. **Compact Desktop-Grade UI**: Crisp `5px` uniform panel spacing, sticky sub-tabs, live editor summary & readiness checklist, Studio Light & Velvet Dark themes, and bidirectional Server ↔ Backup quick links.

---

## Quick Start: How to Set Up Backups

### 1. Download or Build

Grab a pre-built native binary from [Releases](https://github.com/loserkl/MavltBackup/releases) (verify with `SHA256SUMS.txt`), or build from source (Rust **1.89+**; Xcode Command Line Tools on macOS):

```bash
cargo build --release --locked
# Output: target/release/mavltbackup (Windows: target\release\mavltbackup.exe)
```

### 2. Initialize Configuration & Admin Password

```bash
# Generate a clean starter config (zero pre-seeded hosts or credentials)
mavltbackup init

# Set an independent admin password (>= 10 chars, Argon2id salted hash)
mavltbackup admin init
# Or use a 5-minute single-use local pairing code in the browser:
# mavltbackup admin init --pairing-code
```

> **Save your offline Admin Recovery Code (`MVB-ADMIN-RK1-...`) immediately.** It is shown once; recover locally anytime via `mavltbackup admin reset-password --method recovery-code`.

Default config path (override via `--config <path>` or `MAVLTBACKUP_CONFIG`):
- **macOS**: `~/Library/Application Support/mavltbackup/config.toml`
- **Linux**: `~/.config/mavltbackup/config.toml`
- **Windows**: `%APPDATA%\mavltbackup\config.toml`

### 3. Start the Daemon & Console

```bash
# Run scheduler + authenticated local Web console (127.0.0.1:18790)
mavltbackup daemon

# Headless daemon mode (scheduler only, zero HTTP sockets opened)
mavltbackup daemon --no-web

# Optional: install as an unprivileged user-level native OS background service
mavltbackup service install
mavltbackup service status
```

### 4. Create & Verify a Backup Job

Open `http://127.0.0.1:18790`, unlock with your admin password, and click **New Job** (or choose from 16 built-in **Templates**):

1. **Step 1 — Server**: Enter or paste `ssh -p 2222 backup-ro@192.0.2.10`, select an authorized SSH private key (recommended) or encrypted password, test the connection, and confirm the SSH host fingerprint.
2. **Step 2 — Source & Destination**: Choose `latest`, `directory` (including multi-tenant `latest_per_subdir` + `exclude_subdirs`), `glob`, or `single_file`, browse/preview remote files, pick a local folder, and optionally enable **AES-256-GCM local encryption**.
3. **Step 3 — Schedule & Retention**: Set schedule (daily / interval / cron), `keep_days`, and `min_keep_count`, review the live right-side summary, and save.
4. **Verify & Drill**: Trigger a manual pull, verify SHA-256 checksums, or run an isolated restore drill.

#### Optional: Streaming Local Encryption & Offline Decryption

```bash
# 1. Generate an independent offline recovery key (store off-host!)
mavltbackup backup-key generate --name erp-db-key

# 2. Enable Local Encryption in the job editor and select keyring:erp-db-key

# 3. Decrypt anywhere offline (independent of login password or database):
mavltbackup decrypt ./erp_2026-12-20.sql.gz.mvbenc -o ./restored/erp_2026-12-20.sql.gz

# 4. Run an isolated non-destructive recovery drill:
mavltbackup drill mysql-erp-daily
```

---

## How Private Keys, Servers & SSH Work Together

MavltBackup separates **backup pull keys** from **operations keys** and verifies every hop under `strict` host-key pinning:

```mermaid
flowchart LR
  subgraph Local["Local Host (MavltBackup)"]
    BK["id_ed25519_backup\nbound: purpose=backup + host:port"]
    OK["id_ed25519_ops\nbound: purpose=ops + host:port"]
    KH["known_hosts (strict pinning)"]
  end

  subgraph Jump["Optional Jump Host"]
    BASTION["bastion@203.0.113.5:22\nindependent key & fingerprint"]
  end

  subgraph Target["Remote Linux Host (192.0.2.10:22)"]
    RO["backup-ro-erp\nChrootDirectory + internal-sftp -R\nread-only /dumps"]
    OPS["ops-audit\nexplicit allowed_paths & diagnostics"]
    CRON["Remote cron / timer\ndumps .sql.gz + .sha256"]
  end

  CRON --> RO
  BK -->|Read-only SFTP pull| KH --> RO
  OK -->|Metrics / Logs / SFTP| BASTION --> OPS
```

### 1. Generate Purpose-Isolated Ed25519 Keys Locally

```bash
ssh-keygen -t ed25519 -C "mavltbackup-backup" -f ~/.ssh/id_ed25519_backup
ssh-keygen -t ed25519 -C "mavltbackup-ops"    -f ~/.ssh/id_ed25519_ops
```

Keep private keys strictly on your local machine (`0600`); deploy **only** the `.pub` public keys to remote servers.

### 2. Deploy the Public Key (Least-Privilege Read-Only Chroot Recommended)

Basic public-key deployment:

```bash
ssh-copy-id -i ~/.ssh/id_ed25519_backup.pub backup-ro-erp@192.0.2.10
```

For production backups, confine the remote backup user to a read-only `ChrootDirectory` with `ForceCommand internal-sftp -R` and all forwarding disabled (see the full hardened `sshd_config` template and verification commands in [README.zh-CN.md](README.zh-CN.md#第二步将公钥部署到服务器并配置只读-sftp推荐)).

### 3. Bind Key Purpose & Pin Server Host Fingerprint

MavltBackup refuses to use arbitrary `~/.ssh/*` files until explicitly authorized for a purpose and target endpoint (via CLI or **Security Center → SSH Keys**):

```bash
# Bind key purpose & allowed host:port endpoints
mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22
mavltbackup secret bind-key ~/.ssh/id_ed25519_ops    --purpose ops    --host 192.0.2.10:22

# Verify remote host key out-of-band (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) and pin it
mavltbackup host-key trust 192.0.2.10 --port 22

# Validate config & test SSH/SFTP connectivity
mavltbackup validate
mavltbackup test-ssh mysql-erp-daily
```

- **Direct & Jump-Host SSH**: Paste `ssh -p 2222 user@192.0.2.10` or IPv6 `ssh -p 2222 user@[2001:db8::1]` directly into the host field; enable jump-host forwarding when reaching private subnets (both bastion and target verify fingerprints independently).
- **Server ↔ Backup Synergy**: Managed servers display their linked backup jobs with live status and a 1-click `+ New Backup` shortcut that pre-fills coordinates only (never copying ops credentials).

---

## Security Model & Scope

- **Single-owner local deployment**: Intended for an individual operator running under an unprivileged OS account, not as a multi-tenant SaaS server.
- **OS user boundary**: Same-user or root/Admin processes on the host can read user-owned files. Pair MavltBackup's `0600`/`0700` hardening and `MVBENC1` offline recovery keys with OS full-disk encryption (FileVault / BitLocker) and offline 3-2-1 copies.
- **Remote management**: Non-loopback binding is rejected unless `allow_remote_management = true`, `behind_trusted_https_proxy = true`, and exact `https://` `trusted_origins` are configured.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [docs/RELEASE_SECURITY.md](docs/RELEASE_SECURITY.md), and [CONTRIBUTING.md](CONTRIBUTING.md) for details.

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

## License

Dual-licensed under either of [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE), at your option.
