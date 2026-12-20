//! Windows Server remote management operations via PowerShell over OpenSSH:
//! telemetry & Event 4625/OpenSSH anti-attack radar, Windows Services, Event & app logs,
//! allowlisted diagnostics, IIS/system configs, and JVM discovery.

mod configs;
mod diagnostics;
mod logs;
mod metrics;
mod services;

pub use configs::*;
pub use diagnostics::*;
pub use logs::*;
pub use metrics::*;
pub use services::*;
