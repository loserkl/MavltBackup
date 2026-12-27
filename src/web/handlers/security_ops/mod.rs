//! Security Center API handlers: host keys, secrets, webhook channels, global settings, and diagnostics.

use crate::common::sync::{MutexExt, RwLockExt};
use crate::config::{
    validate_email_config, validate_monitor_config, EmailConfig, NotificationConfig,
    ServerMonitorConfig, SmtpSecurity,
};
use crate::notify::{display_webhook_domain_only, AlertPayload};
use crate::security::authz::{authorize_secret_ref_for_email, authorize_secret_ref_for_webhook};
use crate::security::secrets::{SecretBackend, SecretString};
use crate::services::baseline::save_web_config;
use crate::services::checkup::run_security_checkup;
use crate::ssh::client::probe_host_key;
use crate::web::handlers::notify_scheduler_reload;
use crate::web::security::{
    err_code_resp, err_resp, step_up_required_resp, step_up_required_with_digest_resp,
    validate_webhook_url, AuthenticatedSession,
};
use crate::web::WebState;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

mod diagnostics;
mod host_keys;
mod hot_update;
mod local_backup;
mod notifications;
mod secrets;
mod settings;

pub use diagnostics::*;
pub use host_keys::*;
pub use hot_update::*;
pub use local_backup::*;
pub use notifications::*;
pub use secrets::*;
pub use settings::*;
