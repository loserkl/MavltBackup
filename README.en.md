# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![Release](https://github.com/loserkl/MavltBackup/actions/workflows/release.yml/badge.svg)](https://github.com/loserkl/MavltBackup/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.94+](https://img.shields.io/badge/rust-1.94%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](.github/workflows/release.yml)

[简体中文](README.md) | **English** | [User Manual (中文)](docs/USER_MANUAL.md) | [Architecture](docs/ARCHITECTURE.md) | [Security](SECURITY.md) | [Release Security](docs/RELEASE_SECURITY.md) | [Changelog](CHANGELOG.md)

> **Pure-Rust, single-binary, zero-runtime-dependency** backup and server ops workbench for **macOS, Linux, and Windows**.  
> Agentless on remote hosts and loopback-only by default — combining **Linux & Windows scheduled encrypted backups**, **live telemetry & anti-attack patrol**, **built-in Web RDP**, **visual SFTP + 57-command terminal + browser-close-safe background uploads**, and **SMTP / webhook alerts**.

<p align="center">
  <b>🔒 Zero-Plaintext AES-256-GCM</b> · <b>🖥️ Built-in Pure-Rust Web RDP</b> · <b>⚡ Background Uploads (Speed &amp; ETA)</b> · <b>🛡️ Anti-Attack Patrol</b> · <b>📖 Embedded 3-OS Manual</b>
</p>

<p align="center">
  <img src="docs/screenshots/01-jobs.png" alt="MavltBackup Backup Jobs Workbench" width="100%" />
</p>

---

## Table of Contents

- [Core Features Overview](#core-features-overview)
- [Feature Walkthrough & Screenshots](#feature-walkthrough--screenshots)
  - [1. Scheduled Backup Engine (Linux & Windows)](#1-scheduled-backup-engine-linux--windows)
  - [2. Server Monitoring, Telemetry Charts & Anti-Attack Patrol](#2-server-monitoring-telemetry-charts--anti-attack-patrol)
  - [3. Built-in Pure-Rust Web RDP Viewer](#3-built-in-pure-rust-web-rdp-viewer)
  - [4. Visual SFTP Explorer & Background Uploads](#4-visual-sftp-explorer--background-uploads)
  - [5. Interactive File Terminal (57 Built-in Commands)](#5-interactive-file-terminal-57-built-in-commands)
  - [6. Transfers Inventory, Streaming Encryption & Local Config Hot Backup](#6-transfers-inventory-streaming-encryption--local-config-hot-backup)
  - [7. Multi-Channel Alerting (SMTP / Webhooks / Native Desktop)](#7-multi-channel-alerting-smtp--webhooks--native-desktop)
  - [8. Security Center & Humane Controls](#8-security-center--humane-controls)
  - [9. Built-in 3-OS Manual & Executive Overview](#9-built-in-3-os-manual--executive-overview)
- [3-Minute Quick Start (macOS / Windows / Linux)](#3-minute-quick-start-macos--windows--linux)
- [SSH Keys & Host Fingerprints (3 Steps)](#ssh-keys--host-fingerprints-3-steps)
- [CLI Cheatsheet](#cli-cheatsheet)
- [Architecture & Build Transparency](#architecture--build-transparency)
- [Development & Verification](#development--verification)
- [License](#license)

---

## Core Features Overview

| Module | Capabilities |
|---|---|
| **Backup Engine** | Supports **Linux & Windows Server**; 4 modes (`latest`, `directory` + multi-tenant `latest_per_subdir`, `glob`, `single_file`); **21 ready-made templates**; write-stability checks, resumable `.part` downloads, SHA-256 verification, zero-match pruning guard, GFS / pinning / quarantine trash |
| **Crypto & Recovery** | Zero-plaintext streaming **AES-256-GCM (`MVBENC1`)** to `0600` files; independent offline recovery keys (`MVB-RK1-...`); key rotation & isolated drills; **default daily SQLite hot backup of local config** |
| **Monitoring & Patrol** | Pure-SVG **interactive time-series charts** (CPU, RAM, disk, I/O, network, TCP, latency), listening-port topology, Docker/systemd/JVM, fleet matrix, **periodic anti-attack patrol** (brute-force, SYN flood, suspicious processes, unreachability) |
| **Built-in Web RDP** | Pure-Rust **IronRDP** HTML5 Canvas remote desktop (zero FreeRDP deps); **direct & SSH-tunneled** modes, clipboard sync (CLIPRDR), file redirection (RDPDR), dynamic resize, Standard RDP (RC4) fallback |
| **SFTP & Background Upload** | Dual-pane tree, inline diff editor, delete lock, 1-click folder-to-backup job; configurable single-file cap (**unlimited by default**, O(1)-RAM spooling); **survives closing/refreshing the browser** with live speed & ETA |
| **File Terminal** | Toggle with `` Ctrl+` ``, fullscreen (`Ctrl+Shift+F`), **57 built-in commands + 10 ops recipes**, context-aware **Tab completion** (multi-level paths, flags, modes, pipes), history ghost hints, audited `! <shell>` |
| **Alerting** | Pure-Rust async **SMTP email** (QQ / 163 / Exmail / Aliyun / Gmail / Outlook presets), Feishu / DingTalk / WeCom / generic HMAC webhooks, native OS desktop notifications, anti-spam cooldown |
| **Security & Manual** | Loopback-only default (`127.0.0.1`), mandatory Argon2id per-page sessions, screen-lock auto-lock, default privacy mask, **1-click Boot Autostart toggle**, **unified step-up master + 5-category switches**, `rm *` password override modal (root wipes permanently blocked), **embedded 3-OS manual** |

---

## Feature Walkthrough & Screenshots

> All screenshots are rendered at **2× Retina** from synthetic RFC-5737 documentation data (`192.0.2.x` / `198.51.100.x` / `203.0.113.x`).

### 1. Scheduled Backup Engine (Linux & Windows)

- **4 Fetch Modes**: `latest`, `directory` (including multi-tenant `latest_per_subdir` & `exclude_subdirs`), `glob`, and `single_file`.
- **21 Built-in Templates**: **16 Linux** (MySQL, PostgreSQL, Redis, MongoDB, SQLite, ClickHouse, Docker, GitLab, MinIO, Nginx, SSL, k8s etcd, multi-tenant, etc.) + **5 Windows Server** (SQL Server `.bak`, IIS, data sync, Windows MySQL, multi-tenant `.ps1`).
- **Anti-Data-Loss Guards**: Double-`stat` stability check, remote `.sha256`/`.md5` verification, resumable `.part` transfers, zero-match pruning refusal, per-tenant retention floors, manual pinning, and quarantine trash (`.mavltbackup-trash`).

<p align="center">
  <img src="docs/screenshots/01-jobs.png" alt="Backup Jobs Workbench" width="100%" />
</p>

### 2. Server Monitoring, Telemetry Charts & Anti-Attack Patrol

- Manages **Linux and Windows Server** nodes with strict credential isolation from backup jobs.
- Pure-SVG **interactive telemetry charts** persisted in SQLite (24 / 60 / 120 samples, crosshair hover) for CPU/load, memory/Swap, disks/inodes, I/O, NIC traffic/drops, TCP states, and latency.
- Listening-port topology, systemd/Docker/Windows services, JVM inspection, allowlisted config validators, bounded redacted log viewer, fleet comparison matrix, and **periodic background patrol** detecting brute-force bursts, SYN floods, suspicious processes, resource spikes, MITM host-key drift, and unreachability.

<p align="center">
  <img src="docs/screenshots/02-servers.png" alt="Managed Server Workbench with Telemetry Charts" width="100%" />
</p>

### 3. Built-in Pure-Rust Web RDP Viewer

- Pure-Rust **IronRDP** compiled directly into the single binary — manage Windows desktops right in the browser with zero FreeRDP or OpenSSL dependencies.
- Supports **direct RDP** and **SSH-tunneled RDP** (plus `.rdp` download), TLS/NLA and **Standard RDP Security (RC4)** fallback, PS/2 scancodes + Unicode/IME, bidirectional clipboard (CLIPRDR), file redirection (RDPDR), dynamic resize (MS-RDPEDISP), and ticket-authenticated WebSockets wiped instantly on lock/logout.

### 4. Visual SFTP Explorer & Background Uploads

- Dual-pane tree, pinned directories, type filters, copy/cut/paste, batch `chmod`, archive/extract, inline diff editor, tail log viewer, delete lock, and 1-click folder-to-backup job setup.
- **Daemon-owned background uploads**: Configurable size limit (`general.max_upload_mb`, default `0` = unlimited) with O(1)-RAM `0600` disk spooling; returns `202 Accepted` and **keeps uploading even if you close/refresh the browser or lock your screen**, displaying live `%`, smoothed speed (`KB/s` / `MB/s`), exact ETA, and instant remote temp cleanup on cancel.

<p align="center">
  <img src="docs/screenshots/03-files.png" alt="Visual SFTP Explorer with Background Upload Progress" width="100%" />
</p>

### 5. Interactive File Terminal (57 Built-in Commands)

- Press `` Ctrl+` `` to switch to Terminal Mode, `Ctrl+Shift+F` for fullscreen, and `F1` for the searchable command manual.
- **57 built-in commands + 10 ops recipes** plus audited `! <shell>` passthrough, async multi-level **Tab autocomplete** (paths, flags, octal modes, pipes), history ghost hints, `Ctrl+R` reverse search, `&&`/`;` chains, and built-in `| grep / head / tail / wc` pipelines.

<p align="center">
  <img src="docs/screenshots/04-terminal.png" alt="Interactive File Terminal Mode" width="100%" />
</p>

### 6. Transfers Inventory, Streaming Encryption & Local Config Hot Backup

- Upgraded inventory with KPI strip (retained count, total volume, **SHA-256 coverage**, encrypted count), filters, CSV export, pinning, and inline decryption export.
- **Zero-plaintext `MVBENC1` streaming encryption**: 64 KiB chunked AES-256-GCM with independent offline recovery keys (`MVB-RK1-...`), key rotation, and isolated drills (`mavltbackup drill`).
- **Default daily local config & SQLite hot backup (`[local_backup]`)**: Packages `config.toml`, `VACUUM INTO` + `PRAGMA quick_check` SQLite snapshot, `known_hosts`, and SHA-256 manifest into `0600` `.tar.gz` archives (keeps 14 by default; strictly excludes key stores and auth files).

<p align="center">
  <img src="docs/screenshots/05-transfers.png" alt="Transfers Inventory with SHA-256 Coverage and Encryption Badges" width="100%" />
</p>

### 7. Multi-Channel Alerting (SMTP / Webhooks / Native Desktop)

- Pure-Rust async **SMTP email alerts** with 6 built-in provider presets (QQ / 163 / Exmail / Aliyun / Gmail / Outlook), TLS/STARTTLS, SSRF protection, and encrypted credentials.
- **Feishu / DingTalk / WeCom / generic HMAC-SHA256 webhooks** and native macOS / Linux / Windows desktop alerts with per-(host, alert-code) cooldown and immediate recovery notifications.

<p align="center">
  <img src="docs/screenshots/06-alerts.png" alt="SMTP Email Alerts and Periodic Server Patrol" width="100%" />
</p>

### 8. Security Center & Humane Controls

- Mandatory Argon2id per-page authentication (even on `127.0.0.1`), exact Host/Origin/CSRF/CSP (`script-src 'self'`), native macOS screen-lock revocation (without interrupting background backups or uploads), and default-on privacy mask.
- **Non-disruptive Boot Autostart toggle**, **unified step-up master + 5-category switches** (uploads/writes passwordless by default), **wildcard `rm *` / `rm -rf .` guard** with interactive password override or permanent opt-out (root wipes remain permanently blocked), emergency persistent pause (`pause-ops`), and SQLite-unified UI preferences.

<p align="center">
  <img src="docs/screenshots/07-security.png" alt="Security Center with Unified Step-Up Controls" width="100%" />
</p>

### 9. Built-in 3-OS Manual & Executive Overview

- Embedded searchable **Operation Manual** organized as 1-2-3-4 workflows with **macOS / Windows / Linux** command tabs, 1-click SMTP presets, copyable CLI commands, and restrained contextual help links.
- Light / Dark / System themes with executive overview KPIs, pull trend chart, storage breakdown, upcoming schedule, and security posture.

<p align="center">
  <img src="docs/screenshots/08-manual.png" alt="Built-in Interactive Operation Manual" width="100%" />
</p>

<p align="center">
  <img src="docs/screenshots/09-overview-dark.png" alt="Executive Overview Dark Theme" width="100%" />
</p>

---

## 3-Minute Quick Start (macOS / Windows / Linux)

Download your native archive from [Releases](https://github.com/loserkl/MavltBackup/releases) (or build with `cargo build --release --locked`), then initialize and launch:

```bash
# macOS / Linux (on macOS clear quarantine first if needed: xattr -d com.apple.quarantine ./mavltbackup)
chmod +x ./mavltbackup
./mavltbackup init
./mavltbackup admin init      # Save the one-time offline recovery code!
./mavltbackup daemon          # Add --no-web on headless servers
```

```powershell
# Windows (PowerShell)
.\mavltbackup.exe init
.\mavltbackup.exe admin init   # Save the one-time offline recovery code!
.\mavltbackup.exe daemon
```

Open **`http://127.0.0.1:18790`**, unlock with your admin password, and click **New Job** (or enable **Boot Autostart** in **Security Center** / run `mavltbackup service install`).

---

## SSH Keys & Host Fingerprints (3 Steps)

MavltBackup never reads arbitrary keys in `~/.ssh` until you explicitly authorize them and separate `backup` keys from `ops` keys:

```bash
# macOS / Linux
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup
ssh-copy-id -i ~/.ssh/id_ed25519_backup.pub user@192.0.2.10
./mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22
```

```powershell
# Windows (PowerShell)
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\id_ed25519_backup"
Get-Content "$env:USERPROFILE\.ssh\id_ed25519_backup.pub" | ssh user@192.0.2.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
.\mavltbackup.exe secret bind-key "$env:USERPROFILE\.ssh\id_ed25519_backup" --purpose backup --host 192.0.2.10:22
```

Verify a server's real host key fingerprint remotely with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`.

---

## CLI Cheatsheet

| Area | Commands |
|---|---|
| **Daemon & Service** | `mavltbackup daemon [--no-web]` · `mavltbackup service install\|status\|uninstall` |
| **Jobs & Checks** | `validate` · `status` · `history` · `test-ssh <id>` · `run <id\|--all>` · `verify <id>` · `retention --dry-run` · `drill <id>` · `security-checkup` |
| **Encryption & Secrets** | `backup-key generate\|rotate\|list` · `decrypt <in.mvbenc> -o <out>` · `secret set\|bind-key\|list` · `host-key trust\|list` |
| **Local Backup & Recovery** | `local-backup create\|list` · `admin reset-password --method recovery-code` · `admin lock-all` · `admin pause-ops --enable` |

---

## Architecture & Build Transparency

- **Single Pure-Rust Binary**: Powered by `russh`, `russh-sftp`, `ironrdp`, `ring`, bundled SQLite WAL, `axum`, and `rustls`. Zero telemetry, ads, or silent auto-updaters.
- **Reproducible CI Releases**: All 5 pre-built binaries are built publicly via [release.yml](.github/workflows/release.yml) with `SHA256SUMS.txt` and build provenance attestations (`gh attestation verify`).
- **Single-Owner Scope**: Built for an individual operator running locally under an unprivileged OS user. See [Architecture](docs/ARCHITECTURE.md), [Security Policy](SECURITY.md), and [Release Security](docs/RELEASE_SECURITY.md).

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
node --test tests/frontend_unit.mjs
```

## License

Dual-licensed under either [MIT License](LICENSE-MIT) or [Apache License 2.0](LICENSE-APACHE), at your option.
