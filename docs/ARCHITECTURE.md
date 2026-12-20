# MavltBackup Architecture

MavltBackup is engineered as a **pure-Rust, single-binary** SSH/SFTP backup daemon, CLI, and embedded local Web console with zero external runtime dependencies (no OpenSSL, no `libssh2`, no Node.js, no Electron/Tauri).

---

## 1. Layered Dependency Architecture

Modules are organized into five strict layers with an acyclic dependency flow from top to bottom:

```mermaid
flowchart TD
    subgraph L4["Layer 4 — Delivery Adapters"]
        WEB["web/\nAxum API, Security Middleware, Embedded Assets"]
        CLI["main.rs + cli/\nClap CLI Entrypoints"]
    end

    subgraph L3["Layer 3 — Engine & Application Services"]
        SVC["services/\nbaseline, checkup, backup_ops"]
        ENG["engine/\nrunner, transfer, retention"]
        SCH["scheduler/\ncron/interval hot-reload"]
    end

    subgraph L2["Layer 2 — Primitives, Transport & Persistence"]
        SSH["ssh/\nclient, pool, matcher, ops/*, sftp_ops/*"]
        SEC["security/\nadmin_auth, authz, backup_crypto, exec_guard, known_hosts, secrets"]
        NOT["notify/\nSSRF-guarded webhooks, native desktop alerts"]
        DB["storage/db/\nSQLite WAL ledger (runs, transfers, security, metrics)"]
    end

    subgraph L1["Layer 1 — Platform & Configuration"]
        CFG["config/\nschema, validate, security_diff"]
        PLT["platform/\npermissions, fs2 locks, services, session_lock, desktop_ui"]
    end

    subgraph L0["Layer 0 — Zero-Dependency Leaf Core"]
        COM["common/\ncrypto, posix_path, redact, sync"]
        ERR["error.rs\nMavltBackupError"]
    end

    WEB --> SVC & ENG & SSH & SEC & NOT & DB & CFG & PLT & COM
    CLI --> SVC & ENG & SSH & SEC & NOT & DB & CFG & PLT
    SVC --> ENG & SEC & DB & CFG & PLT
    SCH --> ENG & DB & CFG & COM
    ENG --> SSH & SEC & NOT & DB & CFG & PLT
    SSH --> SEC & CFG & PLT & COM
    NOT --> SEC & DB & CFG & PLT
    SEC --> DB & CFG & PLT & COM
    DB --> PLT & COM
    CFG --> PLT & COM
    PLT --> COM & ERR
    COM --> ERR
```

### Key Structural Invariants

- **Panic-free synchronization (`common/sync.rs`)**: Because release binaries compile with `panic = "abort"`, lock acquisitions use `MutexExt::lock_unpoisoned` and `RwLockExt::{read,write}_unpoisoned` rather than `.unwrap()`.
- **Single source of truth (`services/`)**: Shared workflows (baseline quarantine guard, security checkup, recovery drills, disk integrity & streaming decryption verification) live in `services/` and are invoked identically by both Web handlers and CLI commands.
- **Explicit SFTP vs. SSH-shell separation (`ssh/sftp_ops/`)**: Pure SFTP protocol operations (`sftp.rs`) and canonical `realpath` confinement (`confinement.rs`) are cleanly separated from SSH-shell utilities (`remote_shell.rs`).

---

## 2. Security Architecture

### 2.1 Zero-Flash Per-Page Web Authentication & Step-Up
- `GET /` injects only a CSPRNG CSRF token (`<meta name="vp-csrf">`) and serves zero business data before login.
- `security_headers_and_host_guard` enforces fail-closed `Host` allowlisting (DNS rebinding guard), strict CSP (`script-src 'self'; object-src 'none'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `nosniff`, and `Cache-Control: no-store`.
- Each browser tab establishes an independent page-bound session (`X-MavltBackup-Page-Id` + `Authorization: Bearer ...`) authenticated via Argon2id against `admin_auth.json`.
- High-risk mutations require a single-use, server-HMAC **content-bound step-up token** (`X-MavltBackup-StepUp`) tied to `(session_id, action, target, change_digest)`.
- Native OS screen-lock / sleep / fast-user-switch observers (`platform/session_lock.rs` + `security/macos_session_lock.m`) synchronously revoke active Web sessions and close SSE streams without interrupting background scheduled backup jobs.

### 2.2 Credential & Identity Isolation
- **Backup vs. Ops separation**: Backup jobs (`[[jobs]]`) and managed servers (`[[servers]]`) maintain strictly separate credentials, purpose bindings (`backup`, `ops`, `webhook`, `backup_encryption`), and target host restrictions in `secret_bindings` and `ssh_key_bindings`.
- **Instance-isolated secret storage**: Secrets prefer the native OS keyring namespaced by a per-data-dir `instance_id` (no silent fallback to disk). Headless environments can opt into `secrets.vault` (AES-256-GCM + Argon2id, `0600`, cross-process `fs2` lock, zeroized plaintext buffers).
- **Local TOML tamper quarantine (`services/baseline.rs`)**: Every admin-approved config is stored redacted in SQLite `schema_meta`. Out-of-band local edits to `config.toml` that widen capabilities or weaken policies are detected and quarantined on reload without disrupting compliant jobs.

### 2.3 Streaming Zero-Plaintext Backup Encryption (`MVBENC1`)
- Encrypted jobs stream SFTP chunks directly through AES-256-GCM (`security/backup_crypto.rs`) into `0600` temp files with zero intermediate plaintext written to disk.
- Each 64 KiB chunk uses a unique derived nonce (`base_nonce XOR chunk_index`) and authenticates `(chunk_index, is_final)` as AAD, detecting bit-flips, chunk reordering, truncation, and trailing bytes.
- Recovery keys (`MVB-RK1-...`) are completely independent of the admin login password and database ledger; offline recovery works in a clean directory via `mavltbackup decrypt`.

---

## 3. Reliability, Ledger & Concurrency Model

- **Embedded SQLite WAL ledger (`storage/db/`)**: Stores `runs`, `job_state`, `transfers`, `retention_events`, `known_hosts`, `audit_logs`, `secret_bindings`, `ssh_key_bindings`, `backup_key_versions`, `destination_identities`, `recovery_drills`, `server_metric_samples`, `user_preferences`, and `local_config_backups`.
- **Unified Local State Persistence (`user_preferences`)**: Console UI preferences, pinned remote directories, pinned server logs/configs, and custom ops command snippets are stored in SQLite (`GET/PUT/DELETE /api/preferences`) instead of browser-local `localStorage` (with automatic one-time migration on unlock and memory purge on lock).
- **Default-Enabled Local Configuration & DB Backup (`services/local_backup.rs`, `[local_backup]`)**: Enabled by default (`interval_hours = 24`, `keep_count = 14`, stored in `<data_dir>/config-backups/` with `0700`/`0600` permissions). Periodically packages `config.toml`, a transactionally consistent SQLite online snapshot (`VACUUM INTO` + `PRAGMA quick_check`), `known_hosts`, and a SHA-256 `manifest.json` into atomic `.tar.gz` archives while strictly excluding OS keyring entries, `.secrets.vault.key`, `secrets.vault`, `admin_auth.json`, and `admin_recovery.json`.
- **Database Schema Evolution Contract (Additive-Only, Strictly Non-Breaking)**:
  1. Never drop, rename, change types of, or tighten constraints on any existing table, column, primary key, or index from earlier schema versions (`v1..vN`).
  2. New features must use independent additive tables (`CREATE TABLE IF NOT EXISTS`) or unified KV extension tables (`user_preferences` / `schema_meta`). If extending an existing table is unavoidable, only append nullable columns or columns with explicit `DEFAULT` values guarded by an idempotent `PRAGMA table_info` check.
  3. Every schema version increment must pass the legacy-database immutability regression test in `storage::db`, asserting byte-for-byte preservation of all legacy `PRAGMA table_info` columns, legacy indexes, and historical rows.
- **Cross-process locking (`platform/mod.rs`)**: CLI runs, Web manual triggers, scheduled jobs, local config snapshots, and retention sweeps coordinate through both in-process registries and `fs2` exclusive file locks per job and normalized destination directory.
- **Zero-match & retention consistency (`engine/retention.rs`)**: Zero matched remote files fails the run and blocks automatic pruning. Dry-run previews, Web backup listings, and real cleanup share one pure decision engine with anomaly detection and optional delayed-delete quarantine (`.mavltbackup-trash`).
- **Pending-ledger reconciliation (`engine/transfer.rs`)**: Atomic local renames are guarded with `.mavltbackup.reconcile.json` fallback records if SQLite commit transiently fails, blocking pruning until reconciled.

---

## 4. Zero-Build Embedded Web Console

All frontend assets live under `src/web/assets/` and are compiled directly into the Rust binary via the declarative `static_asset_lookup!` manifest in `src/web/assets.rs`:

- **Stylesheets (`css/`)**: `tokens.css` (design tokens, `--z-*` layering scale, `--term-*` surfaces), `base.css`, `components.css`, and domain stylesheets under `css/views/{jobs,overview,servers,files,auth,server_wizard}.css`.
- **Native ES Modules (`js/`)**:
  - `lib/`: zero-DOM pure utilities (`escape.js`, `prefs.js`, `download.js`, `ssh_endpoint.js`, `diff.js`)
  - `core/`: decoupled event & wipe-hook registry (`dispatcher.js`)
  - `data/`: scenario templates & guided tour data (`templates.js`)
  - `ui/`: accessible modals with focus/inert isolation, ARIA dropdowns, and shared primitives (`modal.js`, `dropdown.js`, `primitives.js`)
  - `views/`: domain views (`jobs.js`, `detail.js`, `editor.js`, `servers.js`, `server_wizard.js`, `files.js`, `overview.js`, `ledger.js`, `security_view.js`, `alerts_logs.js`)
- **Verification**: Syntax checks (`node --check`), zero-dependency unit & static contract tests (`tests/frontend_unit.mjs`), and headless Playwright E2E scenarios (`tests/workbench.mjs`).
