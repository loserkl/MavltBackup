//! Unified error hierarchy and `Result<T>` alias for MavltBackup.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, MavltBackupError>;

#[derive(Debug, Error)]
pub enum MavltBackupError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("security policy blocked: {0}")]
    Security(String),

    #[error("remote pre-exec failed: {0}")]
    RemoteExec(String),

    #[error("secret resolution error: {0}")]
    Secret(String),

    #[error("host key verification failed for {host}:{port}: {reason}")]
    HostKeyRejected {
        host: String,
        port: u16,
        reason: String,
    },

    #[error("SSH connection error: {0}")]
    Ssh(String),

    #[error("{0}")]
    Rdp(String),

    #[error("SFTP error: {0}")]
    Sftp(String),

    #[error("transfer integrity error: {0}")]
    Integrity(String),

    #[error("remote file is still being written: {0}")]
    FileUnstable(String),

    #[error("database error: {0}")]
    Database(String),

    #[error("retention error: {0}")]
    Retention(String),

    #[error("notification error: {0}")]
    Notification(String),

    #[error("platform service error: {0}")]
    Platform(String),

    #[error("job '{0}' is already running")]
    JobLocked(String),

    #[error("operation cancelled")]
    Cancelled,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for MavltBackupError {
    fn from(e: rusqlite::Error) -> Self {
        MavltBackupError::Database(e.to_string())
    }
}

impl From<russh::Error> for MavltBackupError {
    fn from(e: russh::Error) -> Self {
        MavltBackupError::Ssh(e.to_string())
    }
}
