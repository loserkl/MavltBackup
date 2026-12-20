//! Zero-dependency leaf utilities shared across all layers of MavltBackup.
//!
//! By design, modules under `common` depend ONLY on `crate::error` and external crates —
//! never on `config`, `platform`, `storage`, `security`, `ssh`, `engine`, `notify`, or `web`.
//! This guarantees a strictly acyclic dependency graph across the workspace.

pub mod crypto;
pub mod posix_path;
pub mod redact;
pub mod remote_path;
pub mod sync;
pub mod windows_path;
