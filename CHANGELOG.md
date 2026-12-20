# Changelog

All notable changes to **MavltBackup** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Enforced webhook purpose authorization and step-up digest binding on outbound `custom_headers` secret references, plus baseline redaction and tamper detection for webhook headers.
- Eliminated Windows PowerShell Unicode-quote injection and macOS AppleScript interpolation in native local path pickers; restricted local GUI picker and file-manager triggers to direct local sessions.
- Enforced canonical SFTP `allowed_paths` confinement and expanded sensitive-path guards across log reading, directory scanning, path-scoped diagnostics, and config validation endpoints.
- Hardened Java/JVM process inspection to verify `/proc/$PID/comm == java` and refuse executing JDK tools from non-root or group/world-writable directories.
- Hardened SFTP streaming uploads against intermediate directory symlink escapes and target symlink overwrites; rejected symlinks, hardlinks, and special device entries in remote archive extraction.
- Hardened remote script execution to fail closed when static pre-audit cannot read a script; expanded `exec_guard` to normalize backslash continuations, shell control keywords, nested inline interpreters, and PEM/header/CLI secret redaction.
- Fixed use-after-free/data-race during macOS native session-lock observer teardown using `os_unfair_lock` and synchronous semaphore completion join.
- Hardened local backup decryption against TOCTOU overwrite races (atomic `hard_link` commit), added cross-process file locking & buffer zeroization to local encrypted vault operations, and made `known_hosts` mutations atomic (`0600`).
- Enforced fail-closed `Host` header validation (HTTP/1.0 DNS rebinding guard), bounded absolute session lifetime even when `auto_lock_enabled = false`, and fixed DOM HTML escaping in managed server views and SFTP property dialogs.

### Architecture & Refactoring
- Extracted zero-dependency `src/common/` leaf utilities (`crypto`, `posix_path`, `redact`, `sync`), `src/platform/desktop_ui.rs`, `src/services/` (`baseline`, `checkup`, `backup_ops`), and `src/web/{error,guards}.rs`, eliminating backend circular dependencies and 214 lock-unwrap abort hazards.
- Decomposed monolithic Rust modules (`config`, `storage/db`, `ssh/ops`, `ssh/sftp_ops`, `web/security`, `web/handlers/{servers,security_ops,jobs}`) into focused, cohesive submodules.
- Decomposed embedded Web console assets (`src/web/assets.rs` declarative manifest, modular `css/views/*.css`, `js/lib/*`, `js/ui/primitives.js`, `js/core/dispatcher.js`, `js/data/templates.js`, and split secondary view modules); fixed Fleet Matrix security badge bindings, Chinese IME search input handling, view-aware 15s background polling, modal focus/inert isolation, and ARIA dropdown semantics.
- Modularized the 43 real SSH/SFTP integration tests into `tests/common/` + 7 parallel test suites and added zero-dependency `tests/frontend_unit.mjs`.

### Open-Source & CI/CD
- Added dual `LICENSE-MIT` and `LICENSE-APACHE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `docs/ARCHITECTURE.md`, bilingual `README.md` / `README.zh-CN.md`, `rustfmt.toml`, `.editorconfig`, GitHub issue/PR templates, and Dependabot config.
- Added comprehensive `.github/workflows/ci.yml` (format, clippy, multi-OS tests, MSRV 1.89 check, rustdoc, cargo-deny/audit, JS checks) and hardened `.github/workflows/release.yml` with least-privilege permissions, ARM64 Linux target, license bundling, and build-provenance attestations.

## [1.0.0] - 2026-12-20

### Added
- Pure-Rust single-binary SSH/SFTP scheduled backup daemon, CLI, and zero-dependency embedded local Web console for macOS, Windows, and Linux.
- Multi-mode backup fetching (`latest`, `glob`, `single_file`, `directory`, multi-tenant `latest_per_subdir` with `exclude_subdirs`), hardened `pre_exec`, resumable downloads, unified dedup, verified retention with quarantine trash, and cross-process `fs2` locks.
- Optional zero-plaintext streaming AES-256-GCM local backup encryption (`MVBENC1`) with independent offline recovery keys and isolated recovery drills.
- Mandatory per-page admin password authentication (Argon2id), content-bound step-up tokens, OS native screen-lock revocation, managed server operations workbench, visual SFTP file manager, and native macOS/Linux/Windows desktop & webhook alerts.
