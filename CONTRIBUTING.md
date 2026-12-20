# Contributing to MavltBackup

Thank you for your interest in contributing to **MavltBackup**! This guide covers our architecture principles, development environment, testing requirements, and pull-request standards.

## Development Prerequisites

- **Rust**: `1.94+` (MSRV enforced in CI via `Cargo.toml`)
- **macOS builds**: Xcode Command Line Tools (`clang`, `ar`, `/usr/bin/codesign`) for native session-lock and desktop notification components
- **Node.js**: `20+` (for zero-dependency JS syntax checks and `tests/frontend_unit.mjs`)
- **Optional security audit tools**: `cargo-deny` and `cargo-audit`

## Architecture Principles

Before making structural changes, read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). In short:

1. **Pure-Rust Single Binary, Zero External Runtime**: No OpenSSL, no `libssh2`, no Node/Electron runtime or frontend bundler required to build or run MavltBackup.
2. **Strict Acyclic Layering**:
   - `error` / `common` (Layer 0) must never import higher layers.
   - `platform` / `config::schema` (Layer 1) stay independent of storage, SSH, and HTTP.
   - Shared business orchestration belongs in `services/` so both Web handlers and CLI commands execute identical logic.
3. **Fail-Closed Security by Default**:
   - Every new mutating or sensitive endpoint must enforce purpose/host authorization, canonical SFTP root confinement (`verify_remote_path_within_allowed_roots`), content-bound step-up where appropriate, and audited error handling.
   - Never use `.unwrap()` or `.expect()` on locks or fallible inputs in production code (release builds compile with `panic = "abort"`). Use `common::sync::{MutexExt, RwLockExt}` and return typed `MavltBackupError` / `ApiError` values.
   - All embedded frontend HTML must comply with `script-src 'self'` (zero inline `onclick=` / `onerror=` handlers) and escape every interpolated string through `esc(...)`.
4. **Database Schema Backward-Compatibility Contract (Additive-Only)**:
   - All local state/preference persistence must go through SQLite (`storage/db/`), never scattering persistent business state into browser `localStorage` or ad-hoc flat files.
   - **Never alter, rename, drop, or tighten constraints on any existing SQLite table, column, or index.** New features must add independent tables (`CREATE TABLE IF NOT EXISTS`) or use extension KV storage, and keep the legacy schema immutability regression test (`test_schema_v6_to_v7_preserves_all_legacy_tables_indexes_and_data`) green.

## Local Verification Checklist

Run the full quality gate locally before opening a PR:

```bash
# 1. Formatting
cargo fmt --all -- --check

# 2. Static analysis (zero warnings tolerated)
cargo clippy --locked --all-targets -- -D warnings

# 3. Rustdoc verification
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps

# 4. Unit + real in-process SSH/SFTP integration tests
cargo test --locked

# 5. Validate example config
cargo run --locked -- --config config.example.toml validate

# 6. Embedded Web console JS syntax & unit/contract tests
for f in $(find src/web/assets/js tests -name '*.js' -o -name '*.mjs'); do node --check "$f"; done
node --test tests/frontend_unit.mjs
```

## Pull Request Guidelines

- Keep PRs focused and logically scoped; prefer small, reviewable commits following [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `security:`, `refactor:`, `docs:`, `test:`, `chore:`).
- Add regression tests for every bug fix and security hardening change (unit tests in the relevant module or integration tests under `tests/`).
- Never commit personal paths, private IPs (use RFC 5737 `192.0.2.0/24`, `198.51.100.0/24`, `2001:db8::/32`), real hostnames, or secrets.
- Update `README.md`, `README.en.md`, `docs/ARCHITECTURE.md`, or `config.example.toml` when adding user-visible features or configuration keys.
