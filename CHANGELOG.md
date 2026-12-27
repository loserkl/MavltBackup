# Changelog

All notable changes to **MarkBackup** (formerly MavltBackup) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0] - 2026-12-28

### Changed
- **Unified Brand Rename to `MarkBackup` (Seamless Data & Keychain Compatibility)**:
  - Unified product naming across the macOS/Windows desktop app (`MarkBackup.app`, `MarkBackup.exe`, `MarkBackup-0.6.0-*` installers, window title, native menus, tray tooltip), Web Console UI, SMTP/Webhook/Desktop notifications, RDP shared folder (`MarkBackup`), CLI banners, exported CSV/log filenames, and bilingual documentation (`README.md`, `README.en.md`, `docs/`) to align with the **Mark** product family (`MarkVault` + `MarkBackup`).
  - Preserved existing local data directory, SQLite ledger (`mavltbackup.db`), OS keyring service (`io.mavltbackup.secrets`), desktop bundle ID (`io.mavltbackup.desktop`), HTTP security headers, and `mavltbackup-update.json` hot-update manifest filename so upgrading from `v0.5.x` migrates zero-friction without losing configurations, servers, backups, or Keychain credentials.
  - Refreshed all 13 2× Retina documentation screenshots (`docs/screenshots/`) and added Gitee China mirror direct-download links alongside GitHub across both `README.md` and `README.en.md`.

## [0.5.2] - 2026-12-27

### Added
- **Online UI Hot-Update System (`src/services/hot_update.rs`, `src/web/handlers/security_ops/hot_update.rs`, `scripts/build-hot-update.mjs`)**:
  - Added **「在线热更新」** configuration in **Security Center** allowing users to paste any GitHub Release page/tag URL, Gitee Release page/tag URL, or direct HTTPS `mavltbackup-update.json` manifest URL (plus 1-click presets and a **「复制分享」** link button).
  - Supports zero-reinstall ~450 KB gzipped UI hot updates verified by mandatory SHA-256 digest, strict embedded asset allowlist, CSRF meta placeholder check, `min_core_version` SemVer compatibility guard, HTTPS-only SSRF redirect validation, atomic private persistence, automatic stale-overlay cleanup on full binary upgrade, and one-click rollback to built-in UI assets.
  - Integrated automatic `mavltbackup-hot-<ver>.json.gz` and `mavltbackup-update.json` generation into GitHub Release CI (`.github/workflows/release.yml`) with relative bundle URLs that work seamlessly on both GitHub Releases and Gitee Releases mirrors.

## [0.5.1] - 2026-12-27

### Fixed
- **Windows Web Remote Desktop Left/Right Click Reliability (`js/views/rdp_viewer.js`, `css/views/rdp_viewer.css`, `src/rdp/session.rs`)**:
  - Removed all `navigator.clipboard.readText()` invocations from mouse clicks and gated passive clipboard pre-sync behind explicit `'granted'` clipboard-read permission on non-WebKit browsers, eliminating the macOS WKWebView/Safari `[ 粘贴 ]` floating bubble that intercepted clicks and swallowed `mouseup`.
  - Moved `mouseup` tracking to `window` with per-button `pressedButtons` state, cancelled stale `requestAnimationFrame` `mousemove` ticks on click, added `-webkit-touch-callout: none; touch-action: none` on `#rdp-canvas`, and added stuck-button auto-healing in IronRDP `apply_mouse_button` so neither left-click nor right-click can ever freeze after an interrupted `mouseup`.
- **Server-Type Switching Layout Stability & Over-Defensive Lockout Reduction (`js/views/servers.js`, `css/views/server_wizard.css`, `src/web/security/mod.rs`, `src/web/handlers/servers/rdp.rs`)**:
  - Unified Linux/SSH and Windows RDP-Direct views under the same persistent 3-slot stage shell (eliminating full-DOM teardown/rebuild when switching servers) and locked Step 2 credentials into a fixed 2-column grid (`.srv-cred-grid`).
  - Prevented monitor-only `DisplaySleep` dimming from revoking unlocked sessions, added throttled WebSocket activity touch during interactive Web RDP sessions so idle timeouts never disconnect active remote desktop work, and raised default absolute session lifetime from 1h to 8h (`28800s`).

## [0.5.0] - 2026-12-27

### Added
- **Wallpaper Studio & Main Canvas Customization (`src/web/handlers/wallpaper.rs`, `js/ui/wallpaper.js`)**:
  - Added 4 curated light/dark presets (*Porcelain Ice*, *Obsidian Matte*, *Misty Alpine*, *Minimalist Black Cat*) plus custom local image upload (`JPG/PNG/WebP`, up to 10 MB, stored privately under app data dir) with live opacity, blur, frosted card alpha, zoom, and 9-point focal controls persisted in SQLite.
- **Full Keyboard Navigation & Ergonomics**:
  - Added `⌥1–0` / `Alt+1–0` instant switching across all 10 primary views, `[` / `]` contextual ledger pagination & detail prev/next navigation, universal search clear (`×`) on every search box, tactile copy feedback, and cross-OS shortcut normalization.
- **Overview Analytics & Paged Ledgers**:
  - Upgraded Overview as the unified executive home with 7-day growth forecast, 16/30-run trend switching (bytes / duration / files), task health matrix, and live right-rail companion summary; added server-side pagination (`20 / 50 / 100` rows/page) across Runs, Transfers, and large local backup inventories.

### Changed
- **Unified Full-Bleed Porcelain/Obsidian Layout & Decluttered Information Architecture**:
  - Unified all 13 console views onto consistent full-bleed canvas margins (`6px 8px`), slimmer sidebar (`174px`) and right anchor rail (`202px`), fused single-surface chrome docks (zero floating double-bar gap), balanced 2-column Job Detail config Bento grid, centered empty/loading states (including vertical+horizontal centering in Log console & onboarding cards), and tightened dark-mode/wallpaper frosted alert contrast.
  - Decluttered Server sidebar (clean 2-line entries), simplified Server Hero card, removed redundant raw IP clutter from Overview, Jobs, and Fleet Matrix (grouped disk mount cleanly next to usage %), and hid onboarding cards automatically once jobs exist.
- **Daemon Memory & Large Inventory Performance**:
  - Shared `Arc<AppConfig>` snapshots across scheduler/monitor/web handlers, aggregated backup summaries in SQLite with partial indexes, bounded background upload buffering to 12 MiB with private temp-file spill, and released inactive job detail inventories on view exit.
- **Dead-Code Removal & Refreshed Documentation**:
  - Removed unreferenced Rust legacy SFTP/SSH wrappers, unused JS helpers/imports, and dead CSS rules (`-725` lines); rewrote `README.md`, `README.en.md`, and `docs/ARCHITECTURE.md` with freshly rendered 2× Retina screenshots (`docs/screenshots/`).

### Fixed
- **Screen-Lock / Re-Unlock Missing Backup Jobs & Cross-Domain Recovery**:
  - Fixed the bug where locking the screen (SSE `session_locked` / manual lock) and unlocking on another view left **Backup Jobs** empty or flashing `"还没有备份任务"`, fixed **File Manager** getting stuck empty after unlocking from non-server views, fixed **0-server** workspaces rendering blank after relock (`lastServersSnap`), reset server render caches & stale count badges on lock, synced `total_servers` from `/api/overview`, restored **Logs** empty state rendering on post-relock navigation, and eliminated empty-frame flicker during unlock preference hydration.
- **Windows Web RDP Paste-Bubble, Server-Type Jitter & macOS Keychain Prompt Reduction**:
  - Removed implicit `navigator.clipboard.readText()` calls on RDP canvas left-click/focus/visibilitychange on macOS WKWebView/Safari (eliminating Apple's native `[ 粘贴 ]` bubble on left-click) and routed `⌘V` through a hidden native DOM paste sink for zero-prompt clipboard paste.
  - Locked `scrollbar-gutter: stable` across `.canvas` and `#view-servers .srv-ops-stage` tabs (`logs` / `rdp_direct`) and placed `#srv-win-setup-bar` below the host/port row so switching server OS/modes produces 0px layout jitter.
  - Added a `Zeroize`-safe in-memory OS keyring read-through cache in `SecretStore` (invalidated on set/delete) and stable local certificate signing in `scripts/build-macos-app.sh` to prevent repeated macOS Keychain password prompts across runtime patrols and rebuilds.
  - Fixed Windows-only unused `CommandExt` import warning in `src/notify/desktop.rs` blocking cross-platform Release CI, added Windows portable `.zip` packaging (`MavltBackup-<ver>-windows-x64-portable.zip`), and aligned `README.md` / Release Notes with the MarkVault product family.
- **Desktop Drag-and-Drop Uploads & Modal Focus Chrome**:
  - Disabled Tauri's native drag-drop interceptor (`disable_drag_drop_handler()`) so HTML5 drag-and-drop file/folder uploads work natively inside WKWebView & WebView2, and removed distracting focus outlines on non-input modal containers (`.sheet:focus`).

## [0.4.1] - 2026-12-27

### Added
- **Native Standalone Desktop Client (`desktop/`, Tauri v2)**:
  - Packaged native **macOS `.app` / `.dmg`** (Apple Silicon & Intel) and **Windows `.exe` (NSIS) / `.msi`** desktop installers while keeping the root `mavltbackup` CLI/server binary completely free of GUI dependencies.
  - Embedded local loopback daemon bootstrap with automatic attach/reuse when an external `mavltbackup` daemon is already running, preserving all existing Host/Origin/CSRF/CSP/Argon2id/SSE/Web RDP security invariants unchanged.
  - Native system tray / macOS menu bar with 1-click **Open Main Window**, **Boot Autostart** toggle (`--minimized` / silent tray launch on login), **Open in Browser**, and graceful **Quit**; closing the window hides to tray while scheduled backups continue uninterrupted.
  - Automatic window size/position persistence (`min 860×600`), single-instance window focus (`tauri-plugin-single-instance` + macOS Dock reopen), native macOS Edit menu (`⌘C/⌘V/⌘X/⌘A/⌘Z`), collision-safe downloads to OS `Downloads`, and external link interception.
  - Added `scripts/build-macos-app.sh` and dual-platform `build-desktop` job in `.github/workflows/release.yml`.

### Changed
- **New Monochrome Chibi British Shorthair Black Cat Icon Suite**: Replaced macOS `.icns` (desktop app & macOS notification helper), Windows multi-resolution `.ico`, PNG icons, and 44×44 Retina macOS menu bar template icon with a crisp black-and-white British Shorthair black cat mascot holding a padlock on a white macOS squircle.
- **macOS App Autostart QoS**: Automatically emits `ProcessType = Interactive` in `LaunchAgents` plist when autostart points to a `.app/Contents/MacOS/` desktop bundle while keeping `Background` for CLI daemons.

## [0.4.0] - 2026-12-26

### Added
- **Unified Single-Topbar Console & Section Navigator**: Integrated status/action pill, quick command search pill (`⌘K` / `Ctrl+K`), utility icon dock, and right-side sticky section anchor navigation for long forms and settings.
- **Per-Job Cancellation, Draft SMTP Test & Detail Navigation**: Added active transfer cancellation per job (`POST /api/jobs/{id}/cancel`), unsaved draft SMTP test delivery, Prev/Next job & run inspection navigation, and cross-platform shortcut parity (`js/lib/platform.js` adapting `⌘` vs `Ctrl+` across macOS, Windows, and Linux).
- **Streamlined Onboarding & Enriched Windows Ops**: Simplified backup/server entry forms with unified macOS / Windows SSH key setup guides and improved Windows Server OpenSSH script generation and copy UX.

### Changed
- **Studio Porcelain & Luxury Carbon Design System**: Unified light/dark styling across all 14 views and 19 modals — eliminated all `transition: all` rules, removed capsule pill overuse, tokenized terminal/chart/rail colors, enforced `tabular-nums` and `scrollbar-gutter: stable`, and added `user-select: none` on action clusters with trimmed click-to-copy.
- **Zero-Flicker Performance & Accessibility**: Adopted `patchStableHtml` for flicker-free view/tab/filter switching, coalesced background refreshes, `O(1)` `Map`/`Set` render indexing eliminating `O(n²)` scans, monotonic async race guards on interactive loaders, and full `aria-labelledby` / `aria-label` dialog labeling.
- **Concise Visual-First Documentation**: Rewrote `README.md`, `README.en.md`, `docs/USER_MANUAL.md`, `docs/ARCHITECTURE.md`, and `docs/RELEASE_SECURITY.md`.

### Fixed
- **Full-Stack Core, Scheduler, SSH/RDP & Security Hardening**: Restored scheduler interval countdowns across restarts, added transient alert retries, hardened backup engine retention/mount guards, crypto, SSH/SFTP/RDP/Windows paths, strict HTTP `Host` header validation, and background poll route allowlisting.
- **SSE Idle Session Self-Termination**: Restored the 1-second `sweep_tick` in `sse_events` while retaining `tx.closed()` teardown and `RecvError::Lagged` resync events.
- **UI & Module Consistency**: Fixed Security Center HTML tag balance and barrel re-exports for alerts posture/history helpers; resolved `rustfmt` and `clippy -D warnings` lints.

## [0.3.0] - 2026-12-21

### Added
- **Windows Server Backup, Ops & Pure-Rust Web RDP (`ironrdp`)**: Full Windows Server remote management (SSH/PowerShell/SFTP, 5 Windows backup templates including SQL Server `.bak`, IIS, and multi-tenant `.ps1`), built-in HTML5 Canvas **Web RDP** viewer with **direct & SSH-tunneled** modes, clipboard sync (CLIPRDR), file redirection (RDPDR), dynamic resize, Standard RDP Security (RC4) fallback, and ticket-authenticated WebSockets wiped on lock.
- **Unified SQLite Local State & Default Daily Local Config Hot Backup (`[local_backup]`)**: Additive-only SQLite schema v7 storing UI preferences, pinned remote paths/logs/configs, and custom snippets (`user_preferences`) with automatic `localStorage` migration; default daily online SQLite snapshot (`VACUUM INTO` + `PRAGMA quick_check`) + `config.toml` + `known_hosts` packaged into `0600` `.tar.gz` archives (keeps 14, excludes keys and auth files).
- **Interactive Server Telemetry Charts & Upgraded Views**: Pure-SVG interactive multi-metric time-series charts (`server_charts.js`), listening-port topology, single-page backup & server editors, full-bleed responsive layouts, upgraded Transfers Inventory (KPI strip, SHA-256 coverage, encryption filters, CSV export), and centered 1-2-3-4 Operation Manual with 3-OS (`macOS / Windows / Linux`) command tabs.
- **Refreshed Documentation & 2× Retina Gallery**: Fully restructured `README.md` & `README.en.md` with clear table of contents, complete core-feature walkthrough, CLI cheatsheet, and 9 crisp Retina screenshots covering every major view.

### Fixed
- **Windows CI Upload Rejection (`413 Payload Too Large`)**: Drain a bounded tail (`<= 4 MiB`, `2s` cap, `Connection: close`) before returning HTTP `413` in `files_upload` so Windows Winsock clients receive the localized JSON error cleanly instead of a TCP RST (`WSAECONNRESET`).
- Stripped verbatim `\\?\` prefix from Windows canonicalized RDPDR shared directories and aligned `init-win-script` CLI flags with manual docs.
- Full-bleed layout, manual sidebar height/truncation fixes, restored natural job card widths, and removed redundant right-side summary rails from backup/server editors.

## [0.2.0] - 2026-12-20

### Added
- **Interactive File Terminal Mode**: Built-in terminal mode in SFTP File Manager with **57 first-class commands**, **10 ops recipes**, context-aware **Tab autocomplete** (multi-level remote paths, flags, `chmod` modes, pipes, and chained commands), history ghost suggestions, fullscreen layout (`Ctrl+Shift+F`), and searchable help manual (`F1`).
- **Daemon-Owned Background SFTP Uploads & Configurable Size Limit**: Removed hardcoded 64 MB upload cap (`general.max_upload_mb`, default `0` = unlimited) with O(1)-RAM `0600` disk-spooled streaming; uploads hand off to a detached daemon background SFTP queue that **survives closing/refreshing the browser or screen lock**, reporting live `%`, smoothed transfer speed (`KB/s` / `MB/s`), exact ETA, and instant remote temp cleanup on cancel.
- **SMTP Email Alerts & Periodic Server Patrol**: Pure-Rust async SMTP client (TLS / STARTTLS with QQ / 163 / Exmail / Aliyun / Gmail / Outlook presets and encrypted credentials) plus configurable periodic background patrol detecting SSH brute-force bursts, SYN floods, suspicious processes, resource spikes, unreachability, and recovery with anti-spam cooldown.
- **Security Center Enhancements**: Non-disruptive cross-platform **Boot Autostart** toggle in Web UI (`launchd` / `systemd --user` / Windows Task Scheduler), **unified 5-category step-up password switches** (uploads and file edits passwordless by default), and interactive password override modal (with optional permanent opt-out) for wildcard/relative `rm *` / `rm -rf .` guard while keeping critical root/OS wipes permanently hard-blocked.
- **Operation Manual (`docs/USER_MANUAL.md`) & Embedded Console Manual**: Comprehensive guide for non-obvious workflows and troubleshooting, plus an interactive searchable **操作手册** view in the Web Console with 1-click SMTP preset apply, copyable CLI commands, `⌘K` search integration, and restrained contextual help links.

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
- **Native Notifications & Hardened Webhooks**: macOS (`UserNotifications`), Linux, and Windows desktop alerts plus SSRF-guarded Feishu, DingTalk, WeCom, and generic HMAC-SHA256 webhooks.

### Security
- Mandatory Argon2id admin password authentication on every entry point (including `127.0.0.1`), per-page in-memory sessions, fail-closed `Host` / Origin / CSRF / strict CSP (`script-src 'self'`), and server-HMAC content-bound single-use step-up tokens.
- Native macOS screen-lock / sleep / user-switch session revocation with race-free teardown (`os_unfair_lock` + semaphore join) while scheduled background backups continue uninterrupted.
- Strict backup vs. operations credential & local SSH key purpose/host isolation, canonical SFTP `allowed_paths` confinement, symlink/zip-slip/escape guards on uploads & archive extraction, fail-closed static & runtime `exec_guard`, and webhook `custom_headers` secret authorization & redaction.
- Atomic encrypted local vault (`0600` + cross-process locking + buffer zeroization), atomic `known_hosts` updates, and TOCTOU-safe backup decryption commit.

### Fixed
- Resolved cross-module JS helper references (`getFilteredRuns`, `renderTopbarProgress`, `renderOverviewAlerts`), SSH paste parser notification variables, undefined network interface drop counts (`NaN` guard), form required-asterisk alignment, and clickable-row checkbox propagation.
- Modularized Rust backend (`common`, `services`, `config`, `storage/db`, `ssh/ops`, `ssh/sftp_ops`, `web/security`, `web/handlers`), frontend assets, and 7 parallel integration test suites with CI/CD (`ci.yml` + hardened `release.yml` with provenance attestations).
