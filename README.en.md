# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![Release](https://github.com/loserkl/MavltBackup/actions/workflows/release.yml/badge.svg)](https://github.com/loserkl/MavltBackup/releases)
[![Gitee Mirror](https://img.shields.io/badge/Gitee-Mirror-c71d23.svg)](https://gitee.com/losertangxuesong/mavlt-backup)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.94+](https://img.shields.io/badge/rust-1.94%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)](.github/workflows/release.yml)

[简体中文](README.md) | **English** | [User Manual (中文)](docs/USER_MANUAL.md) | [Architecture](docs/ARCHITECTURE.md) | [Security](SECURITY.md) | [Changelog](CHANGELOG.md)

> **Pure-Rust, zero-dependency** cross-platform backup & server operations workbench — shipped both as a **standalone native Desktop App (macOS `.dmg` / Windows `.exe` & `.msi`)** and as a **single-binary CLI / Daemon (macOS / Windows / Linux)**. Agentless on remote hosts; loopback-only (`127.0.0.1`) by default.

<p align="center">
  <img src="docs/screenshots/00-overview.png" alt="MavltBackup Executive Overview" width="100%" />
</p>

## Table of Contents

- [Highlights](#highlights)
- [Features & Screenshots](#features--screenshots)
  - [1. Native Desktop App & Wallpaper Studio](#1-native-desktop-app--wallpaper-studio)
  - [2. Scheduled Backups & 23 Templates](#2-scheduled-backups--23-templates)
  - [3. Server Monitoring, Web RDP & Anti-Attack Patrol](#3-server-monitoring-web-rdp--anti-attack-patrol)
  - [4. SFTP Explorer & Background Uploads](#4-sftp-explorer--background-uploads)
  - [5. Interactive File Terminal (57 Commands)](#5-interactive-file-terminal-57-commands)
  - [6. Paged Ledgers, SHA-256 & Local Encryption](#6-paged-ledgers-sha-256--local-encryption)
  - [7. SMTP / Webhook Alerts & Periodic Patrol](#7-smtp--webhook-alerts--periodic-patrol)
  - [8. Security Center & Autostart](#8-security-center--autostart)
  - [9. Built-in 3-OS Manual & Obsidian Dark Mode](#9-built-in-3-os-manual--obsidian-dark-mode)
- [Quick Start](#quick-start)
- [Keyboard Shortcuts](#keyboard-shortcuts)
- [SSH Keys (3 Steps)](#ssh-keys-3-steps)
- [CLI Cheatsheet](#cli-cheatsheet)
- [Mirrors, Docs & License](#mirrors-docs--license)

---

## Highlights

- **Desktop App + Single-Binary Daemon**: Install native **MavltBackup Desktop** (Tauri v2 shell, embedded daemon, system tray, silent login autostart, window geometry memory) or run the zero-GUI `mavltbackup` binary on headless servers.
- **Agentless Across Linux & Windows**: Built on pure-Rust `russh`, `russh-sftp`, and `ironrdp` — zero remote agents, OpenSSL, FreeRDP, Node, or Electron dependencies.
- **Security Hardened by Default**: Loopback-only (`127.0.0.1:18790`), mandatory Argon2id per-page memory sessions, macOS screen-lock revocation (background backups/uploads keep running), backup vs. ops credential/key isolation, and streaming `AES-256-GCM` (`MVBENC1`) zero-plaintext encryption.
- **Lean & Fast**: Shared config snapshots, indexed SQLite summaries, bounded 12 MiB upload queue buffering with private disk spill, strong `ETag / 304` assets, and zero-flicker DOM patching.

---

## Features & Screenshots

> Rendered at **2× Retina** from synthetic RFC-5737 data (`192.0.2.x` / `198.51.100.x` / `203.0.113.x`).

### 1. Native Desktop App & Wallpaper Studio

- Native macOS `.dmg` (Apple Silicon & Intel) and Windows `.exe` / `.msi` installers with tray residency, 1-click autostart, and automatic attachment to an existing local daemon.
- Built-in **Wallpaper Studio** with 4 curated presets (*Porcelain*, *Obsidian*, *Misty Alpine*, *Black Cat*) plus drag-and-drop custom image upload and live opacity, blur, frosted surface, zoom, and focal point controls.

![Wallpaper Studio](docs/screenshots/10-wallpaper.png)

### 2. Scheduled Backups & 23 Templates

- 4 pull modes (`latest`, `directory` / multi-tenant per-subdir, `glob`, `single_file`) and **23 ready-to-use templates** (Linux databases, Docker, configs & Windows SQL Server / IIS).
- Double-`stat` stability wait, resumable `.part` transfers, SHA-256 verification, zero-match pruning guard, bounded parallel `pre_exec` (1–8), card/list views, batch actions, and per-job live cancellation.

![Backup Jobs Workbench](docs/screenshots/01-jobs.png)

### 3. Server Monitoring, Web RDP & Anti-Attack Patrol

- Unified **Linux & Windows Server** workbench (Direct RDP, SSH, and SSH+RDP hybrid modes), clean 2-line sidebar, Single-Host & **Fleet Matrix** views, pure-SVG trend charts, port topology, Docker/systemd/JVM, and allowlisted config checks.
- Built-in pure-Rust **IronRDP Web Remote Desktop** (direct & SSH-tunneled, clipboard sync, local folder redirection, dynamic resize, Standard RDP fallback).
- Periodic background patrol for **SSH/4625 brute-force, SYN floods, suspicious processes, host-key drift, and unreachability** with cooldown deduplication.

![Server Monitoring Workbench](docs/screenshots/02-servers.png)

### 4. SFTP Explorer & Background Uploads

- Dual-pane Finder-style tree, list/grid/terminal modes, native HTML5 drag-and-drop file & folder upload, inline Diff editor, delete master lock, 1-click folder-to-backup job, and canonical `allowed_paths` confinement.
- Configurable upload size limit (**unlimited by default**). The background queue buffers up to 12 MiB of file data in memory across all tasks and spills to private temporary files, continuing uploads even after closing the window or locking the screen.

![Visual SFTP Explorer with Background Upload Progress](docs/screenshots/03-files.png)

### 5. Interactive File Terminal (57 Commands)

- Press `` ` `` or `` Ctrl+` `` to switch modes, `Ctrl+Shift+F` for fullscreen, `F1` for the searchable command manual; **57 built-in commands + 10 recipes** plus audited `! <shell>` passthrough.
- Multi-level remote path/flag/pipe **Tab completion**, ghost history hints (`→`), `Ctrl+R` reverse search, and `&&` / pipe chaining.

![Interactive File Terminal Mode](docs/screenshots/04-terminal.png)

### 6. Paged Ledgers, SHA-256 & Local Encryption

- Server-side paginated **Runs** & **Transfers** ledgers (`20 / 50 / 100` rows/page), SHA-256 coverage tracking, encryption filter, RFC-4180 CSV export, **pinning**, quarantine trash, and isolated recovery drills.
- Streaming **AES-256-GCM (`MVBENC1`)** zero-plaintext storage (`MVB-RK1-...`) + **default daily SQLite/config hot backup** (strictly excluding keyring secrets and admin auth files).

![Transfers Inventory](docs/screenshots/05-transfers.png)

### 7. SMTP / Webhook Alerts & Periodic Patrol

- Pure-Rust async **SMTP email alerts** (QQ / 163 / Exmail / Aliyun / Gmail / Outlook presets, draft test send, encrypted credentials).
- Feishu, DingTalk, WeCom, generic HMAC-SHA256 webhooks, native OS desktop notifications, and redacted delivery history.

![SMTP Email Alerts and Patrol](docs/screenshots/06-alerts.png)

### 8. Security Center & Autostart

- Loopback-only default, Argon2id per-page sessions, macOS screen-lock revocation, and 1-click Privacy Mask mode.
- **1-click Boot Autostart** (macOS LaunchAgents / Windows Task Scheduler / Linux systemd), **unified step-up master + 5 category switches**, and interactive `rm *` override modal (root/OS wipes permanently hard-blocked).

![Security Center](docs/screenshots/07-security.png)

### 9. Built-in 3-OS Manual & Obsidian Dark Mode

- Structured **1 → 2 → 3 → 4 onboarding workflows** with live readiness indicators and **macOS / Windows / Linux** command tabs.
- Independently tuned **Porcelain Light**, **Obsidian Dark**, and **System** themes.

![Built-in Operation Manual](docs/screenshots/08-manual.png)

![Executive Overview Dark Theme](docs/screenshots/09-overview-dark.png)

---

## Quick Start

### Option 1: Native Desktop App (Recommended for Desktop)

Download from [GitHub Releases](https://github.com/loserkl/MavltBackup/releases) or [Gitee Releases](https://gitee.com/losertangxuesong/mavlt-backup/releases):
- **macOS**: `MavltBackup-<version>-macos-aarch64.dmg` (Apple Silicon) or `x64.dmg` (Intel). Drag to `Applications` (if Gatekeeper prompts on unsigned builds, run `xattr -dr com.apple.quarantine /Applications/MavltBackup.app`).
- **Windows**: `MavltBackup-<version>-windows-x64-setup.exe` or `.msi`.

### Option 2: Single-Binary CLI / Daemon

Download the platform archive (or `cargo build --release --locked`), then open **`http://127.0.0.1:18790`**:

```bash
# macOS / Linux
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

---

## Keyboard Shortcuts

| Shortcut (macOS / Windows) | Action |
|---|---|
| `⌘K` / `Ctrl+K` | Open global Command Palette |
| `⌥1`–`⌥0` / `Alt+1`–`Alt+0` | Switch across all 10 primary views |
| `/` | Focus current view search input |
| `[` / `]` | Previous/next page (ledgers) or previous/next job (detail) |
| `⌘S` / `Ctrl+S` | Save active form or inline file editor |
| `N` / `R` / `?` | New backup job / Refresh / Shortcuts cheatsheet |
| `` ` `` / `F1` / `Ctrl+Shift+F` | Toggle file terminal / Command manual / Fullscreen terminal |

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

## Mirrors, Docs & License

- **GitHub**: <https://github.com/loserkl/MavltBackup>
- **Gitee Mirror**: <https://gitee.com/losertangxuesong/mavlt-backup>

| Document | What's Inside |
|---|---|
| [User Manual (中文)](docs/USER_MANUAL.md) | Setup, SSH keys, Windows Web RDP, SMTP auth codes & troubleshooting |
| [Architecture](docs/ARCHITECTURE.md) | 5-layer core, isolated desktop shell, security/crypto & SQLite contract |
| [Security Policy](SECURITY.md) | Supported versions, private vulnerability reporting & trust boundaries |
| [Release Security](docs/RELEASE_SECURITY.md) | SHA-256 / provenance verification & packaging allowlist |
| [Changelog](CHANGELOG.md) | Version history, features & fixes |
| [Contributing](CONTRIBUTING.md) | Prerequisites, coding rules & local verification commands |

- **Verify locally**: `cargo fmt --all -- --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked && cargo test --manifest-path desktop/Cargo.toml --locked && node --test tests/frontend_unit.mjs`
- **License**: [MIT License](LICENSE-MIT) OR [Apache License 2.0](LICENSE-APACHE), at your option.
