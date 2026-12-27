# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![Release](https://github.com/loserkl/MavltBackup/actions/workflows/release.yml/badge.svg)](https://github.com/loserkl/MavltBackup/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.94+](https://img.shields.io/badge/rust-1.94%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](.github/workflows/release.yml)

[简体中文](README.md) | **English** | [User Manual (中文)](docs/USER_MANUAL.md) | [Architecture](docs/ARCHITECTURE.md) | [Security](SECURITY.md) | [Changelog](CHANGELOG.md)

> **Pure-Rust, single-binary, zero-dependency** backup & ops workbench (macOS / Linux / Windows). Agentless on remote hosts; loopback-only by default.

<p align="center">
  <img src="docs/screenshots/01-jobs.png" alt="MavltBackup Backup Jobs Workbench" width="100%" />
</p>

## Table of Contents

- [Core Features & Screenshots](#core-features--screenshots)
  - [1. Scheduled Backups (Linux & Windows)](#1-scheduled-backups-linux--windows)
  - [2. Server Monitoring & Anti-Attack Patrol](#2-server-monitoring--anti-attack-patrol)
  - [3. SFTP Explorer & Background Uploads](#3-sftp-explorer--background-uploads)
  - [4. Interactive Terminal (57 Commands)](#4-interactive-terminal-57-commands)
  - [5. Transfers Inventory & Encryption](#5-transfers-inventory--encryption)
  - [6. Email / Webhook Alerts & Patrol](#6-email--webhook-alerts--patrol)
  - [7. Security Center & Autostart](#7-security-center--autostart)
  - [8. Built-in 3-OS Manual](#8-built-in-3-os-manual)
  - [9. Executive Overview (Dark Theme)](#9-executive-overview-dark-theme)
- [3-Minute Quick Start](#3-minute-quick-start)
- [SSH Keys (3 Steps)](#ssh-keys-3-steps)
- [CLI Cheatsheet](#cli-cheatsheet)
- [Documentation & License](#documentation--license)

---

## Core Features & Screenshots

> Rendered at **2× Retina** from synthetic RFC-5737 data (`192.0.2.x` / `198.51.100.x` / `203.0.113.x`).

### 1. Scheduled Backups (Linux & Windows)

- 4 modes (`latest`, `directory` / multi-tenant, `glob`, `single_file`) and **21 templates** (16 Linux + 5 Windows Server).
- Double-`stat` stability check, resumable `.part` downloads, SHA-256 verification, zero-match pruning guard, optional `pre_exec`.

![Backup Jobs Workbench](docs/screenshots/01-jobs.png)

### 2. Server Monitoring & Anti-Attack Patrol

- Manages **Linux & Windows Server** with isolated credentials, pure-SVG telemetry charts, port topology, Docker/systemd/JVM.
- Periodic patrol detects **SSH/4625 brute-force, SYN floods, miners/reverse shells, host-key drift, and unreachability** with cooldown.
- Built-in pure-Rust **IronRDP Web Remote Desktop** (direct & SSH tunnel, clipboard, file redirection, RC4 fallback).

![Server Monitoring Workbench](docs/screenshots/02-servers.png)

### 3. SFTP Explorer & Background Uploads

- Dual-pane tree, inline diff editor, delete lock, 1-click folder-to-backup job, `allowed_paths` confinement.
- Configurable file size limit (**unlimited by default**). The background queue buffers up to 12 MiB of file data in memory across all tasks and spills to private temporary files. Once a file is queued, the daemon continues uploading after you close the browser. Reopen the console to check speed and ETA.

![Visual SFTP Explorer with Background Upload Progress](docs/screenshots/03-files.png)

### 4. Interactive Terminal (57 Commands)

- `` Ctrl+` `` toggle, `Ctrl+Shift+F` fullscreen, `F1` help manual; **57 built-in commands + 10 recipes** plus audited `! <shell>`.
- Multi-level **Tab completion**, ghost hints (`→`), `Ctrl+R` reverse search, `&&` chains & built-in pipes.

![Interactive File Terminal Mode](docs/screenshots/04-terminal.png)

### 5. Transfers Inventory & Encryption

- SHA-256 coverage, encryption filter, CSV export, **pinning**, quarantine trash, and online decrypt export.
- Streaming **AES-256-GCM (`MVBENC1`)** zero-plaintext storage (`MVB-RK1-...`) + **default daily SQLite/config hot backup**.

![Transfers Inventory](docs/screenshots/05-transfers.png)

### 6. Email / Webhook Alerts & Patrol

- Pure-Rust **SMTP email alerts** (QQ / 163 / Exmail / Aliyun / Gmail / Outlook presets, encrypted credentials).
- Feishu / DingTalk / WeCom / generic HMAC webhooks and native OS desktop alerts.

![SMTP Email Alerts and Patrol](docs/screenshots/06-alerts.png)

### 7. Security Center & Autostart

- Loopback-only default, Argon2id per-page sessions, macOS screen-lock revocation (backups/uploads keep running), privacy mask.
- **1-click Boot Autostart**, **unified step-up master + 5 switches** (uploads/writes passwordless by default), `rm *` override modal (root wipes hard-blocked).

![Security Center](docs/screenshots/07-security.png)

### 8. Built-in 3-OS Manual

- **1 → 2 → 3 → 4 workflows** with **macOS / Windows / Linux** command tabs, `⌘K` search, 1-click SMTP presets & copyable commands.

![Built-in Operation Manual](docs/screenshots/08-manual.png)

### 9. Executive Overview (Dark Theme)

- Light / Dark / System themes; health KPIs, pull trend chart, storage breakdown, upcoming runs & security posture.

![Executive Overview Dark Theme](docs/screenshots/09-overview-dark.png)

---

## 3-Minute Quick Start

Download from [Releases](https://github.com/loserkl/MavltBackup/releases) (or `cargo build --release --locked`), then open **`http://127.0.0.1:18790`**:

```bash
# macOS / Linux (macOS: xattr -d com.apple.quarantine ./mavltbackup)
chmod +x ./mavltbackup
./mavltbackup init && ./mavltbackup admin init   # Save the one-time recovery code!
./mavltbackup daemon                             # Add --no-web on headless servers
```

```powershell
# Windows PowerShell
.\mavltbackup.exe init
.\mavltbackup.exe admin init                     # Save the one-time recovery code!
.\mavltbackup.exe daemon
```

- Toggle **Boot Autostart** in **Security Center** or run `mavltbackup service install`.

---

## SSH Keys (3 Steps)

Never reads unauthorized `~/.ssh` keys; keep `backup` (read-only) and `ops` keys separate:

```bash
# macOS / Linux
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup
ssh-copy-id -i ~/.ssh/id_ed25519_backup.pub user@192.0.2.10
./mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22
```

```powershell
# Windows PowerShell
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\id_ed25519_backup"
Get-Content "$env:USERPROFILE\.ssh\id_ed25519_backup.pub" | ssh user@192.0.2.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
.\mavltbackup.exe secret bind-key "$env:USERPROFILE\.ssh\id_ed25519_backup" --purpose backup --host 192.0.2.10:22
```

---

## CLI Cheatsheet

| Area | Commands |
|---|---|
| Service | `daemon [--no-web]` · `service install\|status\|uninstall` |
| Jobs & Checks | `validate` · `status` · `history` · `test-ssh <id>` · `run <id\|--all>` · `verify <id>` · `retention --dry-run` · `drill <id>` |
| Crypto & Keys | `backup-key generate\|rotate\|list` · `decrypt <in> -o <out>` · `secret set\|bind-key\|list` · `host-key trust\|list` |
| Backup & Rescue | `local-backup create\|list` · `security-checkup` · `admin reset-password --method recovery-code` · `admin pause-ops --enable` |

---

## Documentation & License

| Document | What's Inside |
|---|---|
| [User Manual (中文)](docs/USER_MANUAL.md) | Step-by-step setup, SSH keys, Windows Web RDP, SMTP auth codes & troubleshooting |
| [Architecture](docs/ARCHITECTURE.md) | 5-layer module layout, security/encryption design & additive SQLite contract |
| [Security Policy](SECURITY.md) | Supported versions, private vulnerability reporting & trust boundaries |
| [Release Security](docs/RELEASE_SECURITY.md) | SHA-256 / provenance verification & packaging allowlist |
| [Changelog](CHANGELOG.md) | Version history, features & fixes |
| [Contributing](CONTRIBUTING.md) | Prerequisites, coding rules & local verification commands |

- **Single binary, zero telemetry** (`russh`, `ironrdp`, `ring`, SQLite WAL, `axum`, `rustls`); CI releases ship `SHA256SUMS.txt` & provenance attestations.
- **Verify locally**: `cargo fmt --all -- --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked && node --test tests/frontend_unit.mjs`
- **License**: [MIT License](LICENSE-MIT) OR [Apache License 2.0](LICENSE-APACHE), at your option.
