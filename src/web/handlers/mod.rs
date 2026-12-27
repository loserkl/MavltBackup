//! Axum HTTP API handlers organized by domain (`auth`, `jobs`, `servers`, `security_ops`, `system`, `telemetry`).

pub mod auth;
pub mod jobs;
pub mod preferences;
pub mod security_ops;
pub mod servers;
pub mod system;
pub mod telemetry;
pub mod wallpaper;

use crate::web::WebState;

pub fn notify_scheduler_reload(state: &WebState) {
    let next_ver = state.reload_tx.borrow().wrapping_add(1);
    let _ = state.reload_tx.send(next_ver);
}
