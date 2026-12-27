<div align="center">

<img src="./desktop/icons/128x128@2x.png" alt="MavltBackup Icon" width="84" />

# MavltBackup

**Cross-Platform Scheduled Backups · Server Monitoring · Built-in Web RDP · SFTP & Terminal**

Native macOS / Windows Desktop App · Agentless on Remote Hosts · Loopback-Only by Default · Pure Rust

[![License](https://img.shields.io/badge/License-MIT%20%7C%20Apache--2.0-blue.svg)](./LICENSE-MIT)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)](https://github.com/loserkl/MavltBackup/releases)
[![GitHub Stars](https://img.shields.io/github/stars/loserkl/MavltBackup?style=flat&logo=github)](https://github.com/loserkl/MavltBackup/stargazers)
[![Gitee Stars](https://gitee.com/losertangxuesong/mavlt-backup/badge/star.svg?theme=dark)](https://gitee.com/losertangxuesong/mavlt-backup/stargazers)
[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)

[Download](#download--install) · [Features](#core-capabilities) · [Desktop App](#native-desktop-app--wallpaper-studio) · [Servers & Web RDP](#server-monitoring--windows-web-rdp) · [SFTP & Terminal](#sftp-explorer--interactive-terminal) · [Security](#alerts-security-manual--dark-theme) · [简体中文](./README.md)

<br>

<img src="./docs/screenshots/00-overview.png" alt="MavltBackup Executive Overview" width="960" />

</div>

---

## Core Capabilities

| Area | Highlights |
| --- | --- |
| **Native Desktop Client** | **Rust + Tauri v2** native macOS `.dmg` & Windows `.exe / .msi / .zip` app with embedded daemon, tray residency, silent login autostart, window geometry memory, and built-in **Wallpaper Studio** |
| **Scheduled Backup Engine** | 4 pull modes (`latest`, multi-tenant `directory`, `glob`, `single_file`) + **23 ready-to-use templates**; double-`stat` stability check, resumable `.part` downloads, SHA-256 verification, parallel `pre_exec`, and safe retention |
| **Server Monitoring & Patrol** | Unified **Linux & Windows Server** workbench, Single-Host & **Fleet Matrix**, pure-SVG trend charts, port topology, Docker/systemd/JVM, and periodic anti-attack patrol (SSH/4625 brute-force, SYN floods, miners, host-key drift) |
| **Built-in Web RDP** | Pure-Rust **IronRDP** HTML5 Canvas remote desktop (no external RDP client required); Direct & SSH-tunneled modes, clipboard sync, local folder redirection, dynamic resize, and Standard RDP compatibility |
| **SFTP Explorer & Terminal** | Dual-pane Finder tree, list/grid/terminal views, **native drag-and-drop background uploads** (12 MiB bounded RAM buffer + survives window close), inline Diff editor, delete lock, and **57 built-in terminal commands** |
| **Encryption & Security** | Loopback-only (`127.0.0.1`), Argon2id per-page sessions, macOS screen-lock revocation, Privacy Mask, streaming **AES-256-GCM (`MVBENC1`)** zero-plaintext backups, daily SQLite config hot-backup, and SMTP / Webhook alerts |

---

## Native Desktop App & Wallpaper Studio

Closing the desktop window minimizes cleanly to the system tray while scheduled backups and background uploads continue uninterrupted. Customize the main workspace with 4 curated presets (*Porcelain*, *Obsidian*, *Misty Alpine*, *Black Cat*) or upload any local image with live opacity, blur, and frosted surface controls.

<div align="center">
  <img src="./docs/screenshots/10-wallpaper.png" alt="Wallpaper Studio" width="900" />
</div>

---

## Scheduled Backups · 23 Templates · Local Encryption

| Backup Jobs Workbench (Cards / List · Batch & Live Cancel) | Transfers Ledger (SHA-256 · Pinning · Encrypted Archives) |
| :---: | :---: |
| ![Backup Jobs Workbench](./docs/screenshots/01-jobs.png) | ![Transfers Ledger](./docs/screenshots/05-transfers.png) |

---

## Server Monitoring & Windows Web RDP

<div align="center">
  <img src="./docs/screenshots/02-servers.png" alt="Server Monitoring and Windows Web RDP" width="920" />
</div>

---

## SFTP Explorer & Interactive Terminal

| Visual SFTP Explorer & Background Upload Queue | Interactive File Terminal (57 Built-in Commands) |
| :---: | :---: |
| ![SFTP Explorer](./docs/screenshots/03-files.png) | ![Interactive Terminal](./docs/screenshots/04-terminal.png) |

---

## Alerts, Security, Manual & Dark Theme

| SMTP / Webhook Alerts & Periodic Patrol | Security Center (Autostart · Step-Up · Key Isolation) |
| :---: | :---: |
| ![Alerts & Patrol](./docs/screenshots/06-alerts.png) | ![Security Center](./docs/screenshots/07-security.png) |

| Built-in 3-OS Manual (macOS / Windows / Linux) | Obsidian Matte Dark Theme |
| :---: | :---: |
| ![Operation Manual](./docs/screenshots/08-manual.png) | ![Dark Theme Overview](./docs/screenshots/09-overview-dark.png) |

---

## Download & Install

Latest release: **`v0.5.2`** (supports one-click ~450 KB UI hot updates via any pasted Release URL in Settings; full installers & CLI below):

| Platform | Direct Download (GitHub) | Recommended For |
| --- | --- | --- |
| **Windows 64-bit (x64)** | [Installer setup.exe](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-setup.exe) · [MSI](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64.msi) · [Portable zip](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-portable.zip) | Mainstream Windows PCs |
| **macOS Apple Silicon** | [MavltBackup-0.5.2-macos-aarch64.dmg](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-aarch64.dmg) | M1–M4 Macs |
| **macOS Intel** | [MavltBackup-0.5.2-macos-x64.dmg](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-x64.dmg) | Intel Macs |
| **Linux / Headless CLI** | [Linux x64](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-x86_64-unknown-linux-gnu.tar.gz) · [Linux ARM64](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-aarch64-unknown-linux-gnu.tar.gz) · [Windows CLI](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-x86_64-pc-windows-msvc.zip) | Headless servers |
| **Online Hot Update** | [mavltbackup-update.json](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-update.json) · [Hot Bundle (~450 KB)](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-hot-0.5.2.json.gz) | Paste Release URL in Security Center → Online Hot Update |

All versions, `SHA256SUMS.txt` & China mirror: [GitHub Releases](https://github.com/loserkl/MavltBackup/releases) · [Gitee Releases](https://gitee.com/losertangxuesong/mavlt-backup/releases)

<details>
<summary><b>Gatekeeper / SmartScreen prompt on first launch?</b></summary>

- **Windows**: Click **More info** → **Run anyway**.
- **macOS**: Drag to `Applications`, then run `xattr -cr /Applications/MavltBackup.app` once in Terminal.

</details>

---

## Mavlt Family

| App | Focus | Repository |
| --- | --- | --- |
| **MarkVault** | Local Markdown Notes · Desktop Floating Orb · Git Sync · 100+ Toolbox | [GitHub](https://github.com/loserkl/MarkVault) · [Gitee](https://gitee.com/losertangxuesong/mark-vault) |
| **MavltBackup** *(this project)* | Scheduled Backups · Server Monitoring · Built-in Web RDP · SFTP & Terminal | [GitHub](https://github.com/loserkl/MavltBackup) · [Gitee](https://gitee.com/losertangxuesong/mavlt-backup) |
| **MavltGuard** | Local Process, Port, Autostart & Outbound Network Radar | Local Host Guardian |

---

MIT / Apache-2.0 Dual License © 2026 **Xuesong Tang** · [User Manual (中文)](./docs/USER_MANUAL.md) · [Architecture](./docs/ARCHITECTURE.md) · [Security](./SECURITY.md) · [Changelog](./CHANGELOG.md)
