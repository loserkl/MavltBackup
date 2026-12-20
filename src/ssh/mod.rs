//! Pure-Rust SSH/SFTP transport, connection pooling, glob/multi-tenant matching, managed ops, and SFTP file management.

pub mod client;
pub mod matcher;
pub mod ops;
pub mod pool;
pub mod rdp_tunnel;
pub mod sftp_ops;
pub mod win_setup_script;
