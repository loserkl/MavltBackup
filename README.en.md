# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![Release](https://github.com/loserkl/MavltBackup/actions/workflows/release.yml/badge.svg)](https://github.com/loserkl/MavltBackup/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](.github/workflows/release.yml)

[简体中文](README.md) | **English** | [User Manual (中文)](docs/USER_MANUAL.md) | [Architecture](docs/ARCHITECTURE.md) | [Security](SECURITY.md) | [Changelog](CHANGELOG.md)

**MavltBackup** is a lightweight, security-hardened, **pure-Rust single-binary** SSH/SFTP scheduled backup tool with a built-in server workbench and visual SFTP file explorer. Native on **macOS, Linux, and Windows** — zero OpenSSL, Python, Node.js, or Electron dependencies.

<p align="center">
  <img src="docs/screenshots/01-jobs.png" alt="MavltBackup Backup Jobs Workbench" width="100%" />
</p>

---

## Core Highlights

- **Scheduled Pull Backups**: Single-file, latest-N, glob, and **multi-tenant `latest_per_subdir`** pulls — with resumable `.part` transfers, SHA-256 verification, zero-plaintext AES-256-GCM local encryption (independent recovery keys & isolated drills), smart retention (`keep_days` / `min_keep_count` / GFS / zero-match guard), and 16 ready-made templates.
- **Live Server Monitoring, Periodic Patrol & Email/Webhook Alerts**: Real-time CPU, RAM, disk, RX/TX bandwidth, 24h SSH brute-force radar, Docker/systemd, JVM, and bounded log viewer; **periodic background server patrol** detects brute-force bursts, SYN floods, suspicious processes, resource spikes, and unreachability, alerting via **SMTP email** (with built-in provider presets & cooldown) plus Feishu / DingTalk / WeCom / generic HMAC webhooks.
- **Visual SFTP Explorer, Interactive Terminal & Background Uploads**:
  - Dual-pane file manager, inline diff editor, delete lock, and 1-click folder-to-backup-job setup;
  - **Terminal Mode**: **57 built-in commands + 10 ops recipes**, context-aware **Tab autocomplete** (paths, flags, modes, pipes), history ghost suggestions, and fullscreen focus mode;
  - **Daemon-Owned Background Uploads**: Configurable single-file size limit (unlimited by default, O(1)-RAM spooling) — uploads **survive closing or refreshing the browser**, with live `%`, smoothed transfer speed (`KB/s` / `MB/s`), exact ETA, and instant remote temp cleanup on cancel.
- **Humane Security Center & Built-in Manual**: Mandatory admin auth (including `127.0.0.1`), macOS screen-lock auto-lock (without interrupting background backups or uploads), privacy mask, **1-click Boot Autostart toggle**, **unified 5-category step-up password switches** (passwordless uploads/writes by default), **wildcard `rm *` / `rm -rf .` guard** with interactive password override or permanent opt-out (root/OS wipes remain permanently blocked), and an **embedded searchable manual** in the Web console.

---

## Screenshots

> All screenshots are rendered from synthetic RFC-5737 documentation data (`192.0.2.x` / `198.51.100.x` / `203.0.113.x`).

**Managed Server Workbench** — Linked backups, live traffic sparklines & SSH security radar

<p align="center">
  <img src="docs/screenshots/02-servers.png" alt="Managed Server Workbench" width="100%" />
</p>

**Visual SFTP File Manager** — Dual-pane directory tree, delete lock & 1-click backup setup

<p align="center">
  <img src="docs/screenshots/03-files.png" alt="Visual SFTP File Manager" width="100%" />
</p>

**Velvet Dark Overview** — Studio Light & Velvet Dark themes, pull trends & storage breakdown

<p align="center">
  <img src="docs/screenshots/04-overview-dark.png" alt="Executive Overview Dark Theme" width="100%" />
</p>

---

## 3-Minute Quick Start (macOS / Windows / Linux)

> **How it works in one sentence**: MavltBackup runs on **your own machine**, connects to remote servers over SSH on schedule, pulls backup files locally, and automatically prunes expired copies.

### Step 1: Download & Start for Your OS

Download the native archive from [Releases](https://github.com/loserkl/MavltBackup/releases) (or build from source with `cargo build --release --locked`):

#### macOS (Apple Silicon / Intel)

- Archive: `mavltbackup-aarch64-apple-darwin.tar.gz` (Apple Silicon) or `mavltbackup-x86_64-apple-darwin.tar.gz` (Intel)

```bash
# 1. Extract and clear quarantine flag if macOS Gatekeeper warns on first run
tar -xzf mavltbackup-aarch64-apple-darwin.tar.gz
xattr -d com.apple.quarantine ./mavltbackup 2>/dev/null || true
chmod +x ./mavltbackup

# 2. Initialize config, set admin password, and start the daemon + Web console
./mavltbackup init
./mavltbackup admin init      # Save the one-time recovery code!
./mavltbackup daemon
```

> **Auto-start on macOS**: Run `./mavltbackup service install` (no `sudo`, registers a user-level `launchd` agent). Default config: `~/Library/Application Support/mavltbackup/config.toml`.

#### Windows (64-bit · PowerShell)

- Archive: `mavltbackup-x86_64-pc-windows-msvc.zip`. Unzip it, open PowerShell in that folder, and run:

```powershell
# Initialize config, set admin password, and start the daemon + Web console
.\mavltbackup.exe init
.\mavltbackup.exe admin init   # Save the one-time recovery code!
.\mavltbackup.exe daemon
```

> **Auto-start on Windows**: Run `.\mavltbackup.exe service install` (registers a per-user Task Scheduler logon job, no admin needed), or run `.\mavltbackup.exe service install --system` in an Administrator PowerShell to install a native Windows Service. Default config: `%APPDATA%\mavltbackup\config.toml`.

#### Linux (x86_64 / ARM64)

- Archive: `mavltbackup-x86_64-unknown-linux-gnu.tar.gz` (x86_64) or `mavltbackup-aarch64-unknown-linux-gnu.tar.gz` (ARM64)

```bash
# 1. Extract and install into PATH (or run ./mavltbackup directly)
tar -xzf mavltbackup-x86_64-unknown-linux-gnu.tar.gz
chmod +x ./mavltbackup
sudo install -m 0755 ./mavltbackup /usr/local/bin/mavltbackup

# 2. Initialize config, set admin password, and start the daemon + Web console
mavltbackup init
mavltbackup admin init         # Save the one-time recovery code!
mavltbackup daemon             # Add --no-web on headless servers
```

> **Auto-start on Linux**: Run `mavltbackup service install` (enables a `systemd --user` service; optionally run `sudo loginctl enable-linger $USER` so it keeps running after SSH logout). Default config: `~/.config/mavltbackup/config.toml`.

---

### Step 2: Open the Web Console

Open **`http://127.0.0.1:18790`** in your browser and sign in with your admin password.

### Step 3: Create Your First Backup Job

1. Click **New Job** (or pick from 16 built-in **Templates** such as MySQL, Redis, or Multi-Tenant).
2. **Server**: Paste an SSH command like `ssh -p 22 user@192.0.2.10` to auto-fill host/port/user, select your SSH key (recommended) or password, click **Test Connection**, and confirm the host fingerprint.
3. **Source & Schedule**: Pick the remote folder and local destination, choose a schedule (e.g., daily at 03:00) and retention days.
4. Save and click **Pull** to verify your first backup!

<details>
<summary><b>Advanced: Streaming Local Encryption / Offline Recovery / Service Management</b></summary>

#### Streaming AES-256-GCM Local Encryption & Offline Recovery

```bash
# 1. Generate an independent offline recovery key (store off-host!)
mavltbackup backup-key generate --name db-backup-key

# 2. Enable Local Encryption in the job editor and select keyring:db-backup-key

# 3. Decrypt anywhere offline (independent of login password or database):
mavltbackup decrypt ./mysql_2026-12-20.sql.gz.mvbenc -o ./restored/mysql_2026-12-20.sql.gz

# 4. Run a non-destructive isolated recovery drill:
mavltbackup drill mysql-daily
```

#### Password Reset & Service Control

```bash
# Reset forgotten admin password locally with your recovery code
mavltbackup admin reset-password --method recovery-code

# Check or remove the auto-start background service (macOS / Windows / Linux)
mavltbackup service status
mavltbackup service uninstall
```

</details>

---

## How SSH Private Keys & Servers Work (3 Simple Steps)

> **Plain-English mental model**: Your **private key = the key** (stays on your machine forever), and the **public key = the lock** (copied to your server). No more typing passwords, and far safer.

```mermaid
flowchart LR
  A["1. Generate Key Pair Locally\nPrivate stays local · Public goes remote"] --> B["2. Copy Public Key to Server\nOne command into authorized_keys"]
  B --> C["3. Authorize in MavltBackup\nPick key in UI + confirm fingerprint"]
```

### Step 1: Generate an Ed25519 Key Pair Locally

**macOS / Linux:**

```bash
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup
```

**Windows (PowerShell):**

```powershell
ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\id_ed25519_backup
```

Press Enter to accept defaults. You get two files:
- `id_ed25519_backup` — **Private key** (never share, stays on your machine)
- `id_ed25519_backup.pub` — **Public key** (goes on your server)

### Step 2: Copy the Public Key to Your Server

**macOS / Linux:**

```bash
ssh-copy-id -i ~/.ssh/id_ed25519_backup.pub user@192.0.2.10
```

**Windows (PowerShell — Windows has no built-in `ssh-copy-id`):**

```powershell
Get-Content $env:USERPROFILE\.ssh\id_ed25519_backup.pub | ssh user@192.0.2.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
```

Verify passwordless login works:

```bash
# macOS / Linux
ssh -i ~/.ssh/id_ed25519_backup user@192.0.2.10

# Windows PowerShell
ssh -i $env:USERPROFILE\.ssh\id_ed25519_backup user@192.0.2.10
```

### Step 3: Authorize the Key in MavltBackup

For safety, MavltBackup **never touches arbitrary keys in `~/.ssh`** until you explicitly authorize one:

1. Open **Security Center → SSH Keys** in the Web console (or follow the prompt when choosing a key in a job).
2. Select `~/.ssh/id_ed25519_backup` (`%USERPROFILE%\.ssh\id_ed25519_backup` on Windows), assign purpose **Backup**, and add allowed `host:port` endpoints (e.g. `192.0.2.10:22`).
3. Click **Test Connection** on your job and confirm the server's SSH host fingerprint once. Done!

> **Tip: Separate Backup Keys from Ops Keys**
> If you also use the **Servers** monitoring workbench, create a second key (`~/.ssh/id_ed25519_ops`) for ops. Backup only reads files; ops views metrics and logs — clean least-privilege separation.
>
> **Behind a Jump Host / Bastion?**
> Toggle **Jump Host** when adding a server or backup job; both bastion and target fingerprints are verified independently.

<details>
<summary><b>Production Hardening: Read-Only Chroot SFTP User &amp; CLI Key Binding</b></summary>

#### 1. Confine the Backup User to Read-Only Chroot SFTP (No Shell, No Writes)

```bash
sudo groupadd -f sftpbackup
sudo useradd -M -g sftpbackup -s /usr/sbin/nologin backup-ro
sudo mkdir -p /srv/sftp-backup/dumps
sudo chown root:root /srv/sftp-backup && sudo chmod 0755 /srv/sftp-backup
sudo chown root:sftpbackup /srv/sftp-backup/dumps && sudo chmod 0750 /srv/sftp-backup/dumps
sudo mkdir -p /etc/ssh/authorized_keys && sudo chmod 0755 /etc/ssh/authorized_keys
sudo install -m 0644 -o root -g root id_ed25519_backup.pub /etc/ssh/authorized_keys/backup-ro
```

Add `/etc/ssh/sshd_config.d/90-mavltbackup-ro.conf` and reload `sshd`:

```sshdconfig
Match User backup-ro
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    PermitRootLogin no
    AuthorizedKeysFile /etc/ssh/authorized_keys/%u
    ChrootDirectory /srv/sftp-backup
    ForceCommand internal-sftp -R -u 0027
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
```

```bash
sudo sshd -t && sudo systemctl reload sshd
```

Then set the job's `remote_path` to `/dumps`.

#### 2. Bind Keys & Pin Host Fingerprints via CLI

```bash
mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22
mavltbackup secret bind-key ~/.ssh/id_ed25519_ops    --purpose ops    --host 192.0.2.10:22
mavltbackup host-key trust 192.0.2.10 --port 22
mavltbackup validate && mavltbackup test-ssh mysql-daily
```

</details>

---

## Why MavltBackup

- **Single Pure-Rust Binary**: Powered by `russh`, `ring`, bundled SQLite WAL, and `axum` — compiles to one native binary with embedded Web UI.
- **Anti-Data-Loss Guards**: Write-stability checks, resumable `.part` downloads, zero-match pruning guard, per-tenant minimum retention, manual pinning, and quarantine trash.
- **Security by Default**: Mandatory auth everywhere (including `127.0.0.1`), `strict` host-key pinning, step-up tokens for sensitive actions, shoulder-surfing privacy mask, and redacted audit trails.
- **Single-Owner Scope**: Built for an individual operator running locally under an unprivileged OS user (not a multi-tenant SaaS). See [Architecture](docs/ARCHITECTURE.md), [Security Policy](SECURITY.md), and [Release Security](docs/RELEASE_SECURITY.md).

---

## Build Transparency & Verification

- **Reproducible CI Releases**: All pre-built binaries in Releases are compiled automatically from public source by [release.yml](.github/workflows/release.yml) on GitHub Actions, published with `SHA256SUMS.txt` and build provenance attestations (`gh attestation verify`).
- **Build from Source Anytime**: 100% open-source Rust and embedded vanilla Web UI with zero closed-source blobs — compile locally anytime via `cargo build --release --locked`.
- **Zero Telemetry**: No analytics, ads, or silent auto-updaters. The console listens only on `127.0.0.1:18790` by default and connects strictly to the SSH hosts, SMTP servers, and webhooks you configure.
- **OS Gatekeeper / SmartScreen Notice**: As an independent open-source release without paid commercial code-signing certificates, macOS or Windows may show an unverified-publisher prompt on first launch; verify the checksum/attestation or build from source.

---

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
node --test tests/frontend_unit.mjs
```

## License

Dual-licensed under either [MIT License](LICENSE-MIT) or [Apache License 2.0](LICENSE-APACHE), at your option.
