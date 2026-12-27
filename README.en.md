<div align="center">

<img src="./desktop/icons/128x128@2x.png" alt="MavltBackup Icon" width="84" />

# MavltBackup

**Cross-Platform Scheduled Backups · Server Monitoring · Built-in Web RDP · SFTP & Terminal**

Native macOS / Windows Desktop App · Agentless on Remote Hosts · Loopback-Only by Default · Pure Rust

[![License](https://img.shields.io/badge/License-MIT%20%7C%20Apache--2.0-blue.svg)](./LICENSE-MIT)
[![Release](https://img.shields.io/badge/Release-v0.5.2-10b981.svg)](https://github.com/loserkl/MavltBackup/releases/tag/v0.5.2)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)](https://github.com/loserkl/MavltBackup/releases)
[![GitHub Stars](https://img.shields.io/github/stars/loserkl/MavltBackup?style=flat&logo=github)](https://github.com/loserkl/MavltBackup/stargazers)
[![Gitee Stars](https://gitee.com/losertangxuesong/mavlt-backup/badge/star.svg?theme=dark)](https://gitee.com/losertangxuesong/mavlt-backup/stargazers)
[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)

[Contents](#table-of-contents) · [Features](#core-features) · [Download](#download-and-quick-start) · [Walkthrough](#feature-walkthrough) · [Hot Updates](#online-hot-updates) · [Security](#security-and-architecture) · [简体中文](./README.md)

<br>

<img src="./docs/screenshots/00-overview.png" alt="MavltBackup Executive Overview" width="960" />

</div>

---

## Table of Contents

1. [Core Features](#core-features) — Key capabilities at a glance
2. [Download and Quick Start](#download-and-quick-start) — Native desktop installers, headless CLI, and 3-step onboarding
3. [Feature Walkthrough](#feature-walkthrough) — Layer-by-layer tour rendered with realistic simulated production data
   - [Executive Overview and Themes](#executive-overview-and-themes)
   - [Scheduled Backup Engine and Templates](#scheduled-backup-engine-and-templates)
   - [Backup Ledger and Streaming Encryption](#backup-ledger-and-streaming-encryption)
   - [Server Monitoring and Security Patrol](#server-monitoring-and-security-patrol)
   - [Built-in Windows Web RDP](#built-in-windows-web-rdp)
   - [SFTP File Manager and Interactive Terminal](#sftp-file-manager-and-interactive-terminal)
   - [Alerts and Wallpaper Studio](#alerts-and-wallpaper-studio)
4. [Online Hot Updates](#online-hot-updates) — Paste any GitHub / Gitee Release URL for ~450 KB UI updates with instant rollback
5. [Security and Architecture](#security-and-architecture) — Loopback isolation, OS keyring, security checkup, and daily config snapshots
6. [Built-in Manual and Shortcuts](#built-in-manual-and-shortcuts) — Cross-OS walkthroughs and keyboard-first navigation
7. [Headless CLI and FAQ](#headless-cli-and-faq) — Server deployment, Gatekeeper/SmartScreen notes, and common questions
8. [Mavlt Family and License](#mavlt-family-and-license) — Companion desktop apps and documentation links

---

## Core Features

MavltBackup consolidates **automated remote backups, live server telemetry, Windows remote desktop, SFTP file operations, and terminal diagnostics** into a single local-first desktop app with zero remote agents:

| Pillar | Highlights |
| --- | --- |
| **Native Desktop · Zero Agents** | Built with **Rust + Tauri v2** for macOS and Windows; remote servers need only standard SSH or RDP; closing the window minimizes cleanly to the system tray so scheduled jobs and uploads never stop |
| **Scheduled Backup Engine** | 4 pull modes (`latest`, multi-tenant `directory`, `glob`, `single_file`) + **23 ready-to-use templates**; double-`stat` stability checks, `.part` resumable downloads, SHA-256 verification, bounded `pre_exec`, and safe retention |
| **Linux & Windows Monitoring** | Single-host telemetry and **Fleet Matrix** comparison covering CPU, memory, disk, real-time RX/TX bandwidth, ports, Docker, systemd, and JVM; background patrol detects SSH/RDP brute-force, SYN spikes, and unreachable hosts |
| **Pure-Rust Web RDP** | Built-in **IronRDP** HTML5 Canvas viewer (no external RDP client required); **Direct & SSH-tunneled modes**, clipboard sync, local folder redirection, dynamic resize, and Standard RDP compatibility |
| **SFTP & 57 Terminal Commands** | Dual-pane Finder explorer, **native drag-and-drop background uploads** (12 MiB bounded memory buffer, survives window close), inline Diff editor, delete lock, plus an interactive file terminal (`F1` command manual) |
| **Encryption & Hot Updates** | Loopback-only (`127.0.0.1`), Argon2id auth, OS keyring isolation, streaming **AES-256-GCM (`MVBENC1`)** zero-plaintext storage; paste a GitHub / Gitee Release URL for **~450 KB UI hot updates** with SHA-256 verification and one-click rollback |

---

## Download and Quick Start

### 1. Installers and Binaries (`v0.5.2`)

| Platform | GitHub Direct Download | Gitee China Mirror | Recommended For |
| --- | --- | --- | --- |
| **Windows 64-bit (x64)** | [Installer setup.exe](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-setup.exe) · [MSI](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64.msi) · [Portable zip](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-portable.zip) | [Installer setup.exe](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-setup.exe) · [MSI](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64.msi) · [Portable zip](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-portable.zip) | Mainstream Windows PCs |
| **macOS Apple Silicon** | [macos-aarch64.dmg](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-aarch64.dmg) | [macos-aarch64.dmg](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-aarch64.dmg) | M1 – M4 Macs |
| **macOS Intel** | [macos-x64.dmg](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-x64.dmg) | [macos-x64.dmg](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-x64.dmg) | Intel Macs |
| **Linux / Headless CLI** | [Linux x64](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-x86_64-unknown-linux-gnu.tar.gz) · [Linux ARM64](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-aarch64-unknown-linux-gnu.tar.gz) · [Windows CLI](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-x86_64-pc-windows-msvc.zip) | [Linux x64](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/mavltbackup-x86_64-unknown-linux-gnu.tar.gz) · [Linux ARM64](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/mavltbackup-aarch64-unknown-linux-gnu.tar.gz) · [Windows CLI](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/mavltbackup-x86_64-pc-windows-msvc.zip) | Headless servers |
| **Online Hot Update** | [mavltbackup-update.json](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-update.json) · [Hot Bundle (~450 KB)](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-hot-0.5.2.json.gz) | [mavltbackup-update.json](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/mavltbackup-update.json) · [Hot Bundle (~450 KB)](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/mavltbackup-hot-0.5.2.json.gz) | One-click UI upgrade inside Security Center |

> All releases, `SHA256SUMS.txt`, and China mirror: [GitHub Releases](https://github.com/loserkl/MavltBackup/releases) · [Gitee Releases](https://gitee.com/losertangxuesong/mavlt-backup/releases)

### 2. Get Started in 3 Steps

1. **Launch & Secure**: Open the app, set a local admin password (save the one-time recovery code offline), and enable **Start at Login** from the tray menu or *Security → Local & Storage*.
2. **Add Servers**: Register Linux hosts (SSH key/password) or Windows servers (Direct RDP or Dual SSH+RDP) with 1-click connection tests and strict host-key pinning.
3. **Schedule & Alert**: Create a backup job from 23 built-in templates (MySQL, SQL Server, Nginx, Docker, etc.) and configure SMTP or webhook notifications for hands-free monitoring.

---

## Feature Walkthrough

> All screenshots below are captured directly from `v0.5.2` populated with realistic simulated production data using RFC 5737 documentation IP ranges.

### Executive Overview and Themes

Track system health from a single executive canvas: active jobs, 24h success rate, retained backup volume, 16/30-run trend bars (switchable by bytes, duration, or file count), 7-day disk runway forecast, upcoming runs, and per-job health scores—paired with finely tuned **Porcelain Light** and **Obsidian Matte Dark** themes.

| Porcelain Light Theme | Obsidian Matte Dark Theme |
| :---: | :---: |
| ![Light Overview](./docs/screenshots/00-overview.png) | ![Dark Overview](./docs/screenshots/09-overview-dark.png) |

---

### Scheduled Backup Engine and Templates

- **4 Flexible Pull Modes**: `latest`, multi-tenant per-subdirectory `directory`, `glob`, and `single_file`, backed by **23 built-in templates** across Linux databases, web stacks, and Windows SQL Server / IIS.
- **Safe & Resumable Transfers**: Double-`stat` checks prevent pulling half-written archives; `.part` files resume interrupted large downloads; bounded `pre_exec` hooks and live per-job cancellation keep pipelines predictable.
- **Card & List Views**: Inspect encryption readiness, retention window, 7-run health dots, and next-run countdown at a glance.

<div align="center">
  <img src="./docs/screenshots/01-jobs.png" alt="Backup Jobs Workbench" width="920" />
</div>

---

### Backup Ledger and Streaming Encryption

- **Server-Paged Inventory**: Browse every retained or pruned backup (`20 / 50 / 100` rows per page) with instant filtering by job, status, time range, encryption flag, and RFC-4180 CSV export.
- **SHA-256 Verification & Pinning**: Automatic local/remote SHA-256 checks, 1-click pinning to exempt critical snapshots from pruning, quarantine trash, and isolated recovery drills.
- **Zero-Plaintext Streaming Encryption (`MVBENC1`)**: 64 KiB chunked **AES-256-GCM** streams straight to `0600` encrypted files without writing plaintext to disk; independent recovery keys support offline decryption anytime.

<div align="center">
  <img src="./docs/screenshots/05-transfers.png" alt="Backup Files Ledger" width="920" />
</div>

---

### Server Monitoring and Security Patrol

- **Unified Linux & Windows Fleet**: Clean 2-line host list with group filters, single-host deep view, and multi-host **Fleet Matrix** comparison.
- **Live Pure-SVG Telemetry**: Real-time CPU, memory, disk, latency, and RX/TX bandwidth trend charts alongside partition usage, Inodes, Docker containers, systemd units, and Top processes.
- **Active Security Pulse & Patrol**: Tracks 24h SSH failures, SYN queues, and Fail2Ban status; scheduled background patrol raises alerts on brute-force bursts, resource spikes, or host downtime.

<div align="center">
  <img src="./docs/screenshots/02-servers.png" alt="Server Monitoring and Security Pulse" width="920" />
</div>

---

### Built-in Windows Web RDP

- **Zero External Client Required**: Powered by pure-Rust **IronRDP** inside an HTML5 Canvas viewer with reliable left/right-click handling, hotkey chords, and dynamic viewport scaling.
- **Direct & Dual-Mode Access**: Use **Direct RDP** for office or finance desktops with only port 3389 open, or **SSH + RDP Dual Mode** for production servers needing encrypted tunneling, backups, and telemetry together.
- **Productivity Essentials**: Seamless clipboard sync, local folder sharing, and 1-click `.rdp` export for the native Windows App.

<div align="center">
  <img src="./docs/screenshots/12-windows-rdp.png" alt="Windows Web RDP Workbench" width="920" />
</div>

---

### SFTP File Manager and Interactive Terminal

- **Visual SFTP & Background Drag-and-Drop**: Dual-pane Finder tree with list/grid views; drag files or entire directories into the daemon-managed upload queue—transfers continue with live speed and ETA **even after closing the window**, protected by an inline Diff editor and a global delete lock.
- **Interactive File Terminal**: Press `` ` `` to switch into an integrated ops terminal featuring **57 built-in commands** (`ls -la`, `df -h`, `docker ps`, `&&` chains, `| grep` pipes), multi-level Tab completion, and an interactive `F1` command manual.

| Visual SFTP Explorer & Background Upload Queue | Interactive File Terminal & 57-Command Manual |
| :---: | :---: |
| ![SFTP Explorer](./docs/screenshots/03-files.png) | ![Interactive Terminal](./docs/screenshots/04-terminal.png) |

---

### Alerts and Wallpaper Studio

- **Multi-Channel Notifications**: Built-in SMTP presets (QQ, 163, Tencent Exmail, Aliyun, Gmail, Outlook), Feishu / DingTalk / WeCom / HMAC webhooks, native OS desktop notifications, and delivery audit logs.
- **Tray Residency & Wallpaper Studio**: Customize the workspace with 4 curated presets (*Porcelain*, *Obsidian*, *Misty Alpine*, *Black Cat*) or upload your own local image with real-time opacity, blur, and frosted glass tuning.

| SMTP / Webhook Alerts & Periodic Patrol | Wallpaper Studio & Frosted Surface Controls |
| :---: | :---: |
| ![Alerts and Patrol](./docs/screenshots/06-alerts.png) | ![Wallpaper Studio](./docs/screenshots/10-wallpaper.png) |

---

## Online Hot Updates

Starting with `v0.5.2`, minor UI refinements and web console fixes no longer require reinstalling a full desktop package:

1. **Paste Any Release URL**: In *Security → Online Hot Update*, paste a GitHub or Gitee Release URL (or use **Copy Share** to send it to teammates) and check for ~**450 KB** lightweight updates.
2. **Defense-in-Depth Verification**: Enforces public HTTPS with per-hop SSRF redirect validation, mandatory SHA-256 checksums, strict embedded-asset allowlists, and `min_core_version` SemVer guards (automatically directing you to the full installer when core Rust changes are required).
3. **Instant Swap & One-Click Rollback**: Verified bundles swap live in memory without restarting the daemon; roll back to built-in UI assets in one click, and stale overlays clear automatically upon full binary upgrades.

<div align="center">
  <img src="./docs/screenshots/11-hot-update.png" alt="Online Hot Update Panel" width="920" />
</div>

---

## Security and Architecture

Built around **least privilege and local-only trust boundaries**, every control is surfaced cleanly in the Security Center:

- **Strict Local Boundaries**: Binds `127.0.0.1:18790` by default with Host/Origin/CSRF/CSP enforcement, Argon2id sessions, macOS screen-lock revocation, and a 1-click topbar Privacy Mask.
- **Credential Isolation & Step-Up Auth**: Remote delete, exec, inline scripts, and root SSH default to OFF; secrets live in the OS keyring with strict separation between `backup` and `ops` SSH keys; destructive operations require step-up password checks.
- **Checkup & Daily Config Snapshots**: Built-in read-only security baseline checkup plus daily online SQLite hot backups (`VACUUM INTO` + `PRAGMA quick_check`, retaining 14 private archives while excluding keys and auth credentials).

<div align="center">
  <img src="./docs/screenshots/07-security.png" alt="Security Center and Checkup Baseline" width="920" />
</div>

---

## Built-in Manual and Shortcuts

An embedded **macOS / Windows / Linux Operation Manual** tracks the 4-step initial setup progress and documents Web RDP, encrypted restores, SSH keys, SMTP app passwords, and troubleshooting:

<div align="center">
  <img src="./docs/screenshots/08-manual.png" alt="Built-in Operation Manual" width="920" />
</div>

- **Global Shortcuts**: `⌘K / Ctrl+K` Command Palette · `⌥1–0 / Alt+1–0` Switch Views · `/` Focus Search · `[ / ]` Page / Prev-Next · `⌘S / Ctrl+S` Save · `?` Shortcut Cheatsheet
- **Quick Entry Points**: File Terminal `` ` `` · Terminal Manual `F1` · Privacy Mask `Topbar Eye Icon` · Wallpaper Studio `Topbar Image Icon` · Login Autostart `System Tray Menu`

---

## Headless CLI and FAQ

<details>
<summary><b>1. Headless Linux / Windows Server CLI Quick Start</b></summary>

```bash
# 1. Initialize config and admin password (save the one-time recovery code offline)
./mavltbackup init && ./mavltbackup admin init

# 2. Run background daemon (add --no-web for headless servers without local UI)
./mavltbackup daemon

# 3. Generate and bind a dedicated backup-only SSH key (macOS / Linux)
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup
ssh-copy-id -i ~/.ssh/id_ed25519_backup.pub backup@198.51.100.15
./mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 198.51.100.15:22
```

See the full [Operation Manual (中文)](./docs/USER_MANUAL.md) for Windows PowerShell commands, recovery drills, and diagnostics.

</details>

<details>
<summary><b>2. macOS Gatekeeper / Windows SmartScreen prompt on first launch?</b></summary>

- **Windows**: Click **More info** → **Run anyway**.
- **macOS**: Drag to `Applications`, then run once in Terminal:
  ```bash
  xattr -cr /Applications/MavltBackup.app
  ```

</details>

<details>
<summary><b>3. Frequently Asked Questions</b></summary>

- **Do scheduled backups or background uploads stop when I close the window?**
  No. Closing the main window hides the desktop app to the system tray while the embedded daemon keeps running uninterrupted.
- **Will upgrading or applying an online hot update wipe my config or backups?**
  No. Configuration, SQLite ledgers, and backup files are stored independently in your user data directory and survive both full upgrades and hot updates.
- **How do I share a minor release hot update with a friend or teammate?**
  Click **Copy Share** inside *Security → Online Hot Update* to copy the Release URL; pasting it into another installation enables one-click ~450 KB updates.

</details>

---

## Mavlt Family and License

> **The Mavlt Family** — Local-first, zero-telemetry, cross-platform desktop utilities:

| App | Focus | Repository |
| --- | --- | --- |
| **MarkVault** | Local Markdown Notes · Desktop Floating Orb · Git Sync · 100+ Toolbox | [GitHub](https://github.com/loserkl/MarkVault) · [Gitee](https://gitee.com/losertangxuesong/mark-vault) |
| **MavltBackup** *(this project)* | Scheduled Backups · Server Monitoring · Built-in Web RDP · SFTP & Terminal | [GitHub](https://github.com/loserkl/MavltBackup) · [Gitee](https://gitee.com/losertangxuesong/mavlt-backup) |
| **MavltGuard** | Local Process, Port, Autostart & Outbound Network Radar | Local Host Guardian |

---

<div align="center">

MIT / Apache-2.0 Dual License © 2026 **Xuesong Tang**

[User Manual (中文)](./docs/USER_MANUAL.md) · [Architecture](./docs/ARCHITECTURE.md) · [Release Security](./docs/RELEASE_SECURITY.md) · [Security Policy](./SECURITY.md) · [Changelog](./CHANGELOG.md)

</div>
