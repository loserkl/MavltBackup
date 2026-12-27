//! Application-layer orchestration services shared by both the embedded Web console and CLI.
//!
//! Sitting at Layer 3 (above `config`, `storage`, `security`, `ssh`, `engine`, and `notify`),
//! `services` keeps cross-domain orchestration out of low-level security/config modules and
//! provides a single source of truth for Web handlers and CLI commands.

pub mod backup_ops;
pub mod baseline;
pub mod checkup;
pub mod hot_update;
pub mod local_backup;
pub mod monitor;
