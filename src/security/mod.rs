//! Security primitives: admin authentication, purpose/host authorization, streaming AES-256-GCM backup crypto, exec guard, known hosts, and secrets vault.

pub mod admin_auth;
pub mod authz;
pub mod backup_crypto;
pub mod exec_guard;
pub mod known_hosts;
pub mod secrets;
pub mod windows_exec_guard;
