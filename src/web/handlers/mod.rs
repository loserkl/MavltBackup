pub mod auth;
pub mod jobs;
pub mod security_ops;
pub mod servers;
pub mod system;
pub mod telemetry;

use crate::web::WebState;

pub fn notify_scheduler_reload(state: &WebState) {
    {
        let cfg = state.config.read().unwrap().clone();
        crate::config::save_approved_security_baseline(&state.db, &cfg);
    }
    let next_ver = state.reload_tx.borrow().wrapping_add(1);
    let _ = state.reload_tx.send(next_ver);
}
