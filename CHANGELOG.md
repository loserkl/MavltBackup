# Changelog

All notable changes to **MavltBackup** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-20

### Added
- **Pure-Rust Single Binary**: Native macOS, Linux, and Windows SSH/SFTP scheduled backup daemon, CLI, and compile-time embedded zero-dependency Web console (`russh`, `russh-sftp`, `ring`, bundled SQLite WAL, `axum`).
- **Multi-Scenario Backup Engine**: `latest`, `directory`, `glob`, `single_file`, and multi-tenant `latest_per_subdir` with `exclude_subdirs`, hardened `pre_exec`, resumable `.part` transfers, remote checksum verification, disk-space watermarks, zero-match pruning guard, unified retention with quarantine trash (`.mavltbackup-trash`), manual pinning, and cross-process `fs2` locks.
- **Zero-Plaintext Streaming Local Encryption (`MVBENC1`)**: Chunked AES-256-GCM encryption streamed straight to `0600` files with independent offline recovery keys (`MVB-RK1-...`), atomic offline decryption, and isolated recovery drills (`mavltbackup drill`).
- **Managed Server Workbench & Visual SFTP Explorer**: Live POSIX metrics, dual RX/TX bandwidth sparklines, 24h SSH brute-force & SYN radar, Java/JVM inspection, systemd/Docker status, allowlisted config validators, Fleet Matrix comparison, time-range server & daemon log filtering/download (16 MiB bounded & redacted), and dual-pane SFTP file manager with delete locks and inline diff editor.
- **UI/UX Polish & Server-Backup Synergy**:
  - Redesigned Backup Jobs, Job Detail (cardified hero, diagnostic alert stack, 4-column KPI strip, sticky sub-tabs, local backup search & multi-tenant directory filter pills), and Job Editor (sticky step navigation, 2-column layout with live summary & readiness checklist, encryption key quick-picks, and 3-step SSH key helper).
  - Bidirectional Server ↔ Backup integration (linked backup chips in server hero, sidebar counts, Fleet Matrix coverage badges, job card server/SFTP shortcuts, 1-click "Retry Failed Jobs", clickable job navigation from Runs/Transfers, and Security Center posture KPI strip).
  - Unified compact `5px` layout spacing system across all views in Studio Light and Velvet Dark modes, plus default-on Privacy Mask Mode.
- **Native Notifications, SMTP Email Alerts & Periodic Server Patrol**: macOS (`UserNotifications`), Linux, and Windows desktop alerts, SSRF-guarded Feishu/DingTalk/WeCom/generic HMAC webhooks, pure-Rust async SMTP email notifications (TLS / STARTTLS with provider presets and encrypted credentials), and configurable periodic server patrol detecting SSH brute-force bursts, SYN floods, suspicious processes, resource spikes, and recovery.
- **Interactive File Terminal & Background SFTP Uploads**: Built-in terminal mode with 57 first-class commands, 10 ops recipes, context-aware Tab completion, fullscreen layout, and searchable help dialog; configurable single-file upload limit (`general.max_upload_mb`, default unlimited) with O(1)-RAM disk spooling and daemon-owned background upload queue surviving browser close/refresh with live speed (`KB/s` / `MB/s`) and ETA.
- **Security Center & Built-in Operation Manual**: Non-disruptive cross-platform boot autostart toggle in Web UI, unified 5-category step-up password switches (passwordless uploads/writes by default), interactive password override (with optional permanent opt-out) for wildcard/relative `rm` guard while keeping critical root wipes hard-blocked, plus `docs/USER_MANUAL.md` and an embedded searchable console manual with contextual guides.

### Security
- Mandatory Argon2id admin password authentication on every entry point (including `127.0.0.1`), per-page in-memory sessions, fail-closed `Host` / Origin / CSRF / strict CSP (`script-src 'self'`), and server-HMAC content-bound single-use step-up tokens.
- Native macOS screen-lock / sleep / user-switch session revocation with race-free teardown (`os_unfair_lock` + semaphore join) while scheduled background backups continue uninterrupted.
- Strict backup vs. operations credential & local SSH key purpose/host isolation, canonical SFTP `allowed_paths` confinement, symlink/zip-slip/escape guards on uploads & archive extraction, fail-closed static & runtime `exec_guard`, and webhook `custom_headers` secret authorization & redaction.
- Atomic encrypted local vault (`0600` + cross-process locking + buffer zeroization), atomic `known_hosts` updates, and TOCTOU-safe backup decryption commit.

### Fixed
- Resolved cross-module JS helper references (`getFilteredRuns`, `renderTopbarProgress`, `renderOverviewAlerts`), SSH paste parser notification variables, undefined network interface drop counts (`NaN` guard), form required-asterisk alignment, and clickable-row checkbox propagation.
- Modularized Rust backend (`common`, `services`, `config`, `storage/db`, `ssh/ops`, `ssh/sftp_ops`, `web/security`, `web/handlers`), frontend assets, and 7 parallel integration test suites with CI/CD (`ci.yml` + hardened `release.yml` with provenance attestations).
