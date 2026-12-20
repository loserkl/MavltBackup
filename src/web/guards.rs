//! Shared HTTP security guards and audit-logging helpers.
//!
//! Centralizes step-up challenge verification and ensures audit-ledger write failures
//! are surfaced in structured warnings rather than silently discarded.

use crate::storage::db::Database;
use crate::web::error::{ApiError, ApiResult};
use crate::web::security::{AuthenticatedSession, WebSecurity};
use axum::http::HeaderMap;
use tracing::warn;

/// Records a security audit event and logs a structured warning if SQLite persistence fails.
pub fn record_audit_checked(
    db: &Database,
    actor: &str,
    auth_method: &str,
    action: &str,
    target: &str,
    result: &str,
    detail: Option<&str>,
) {
    if let Err(err) = db.record_audit(actor, auth_method, action, target, result, detail) {
        warn!(
            actor,
            action,
            target,
            result,
            error = %err,
            "failed to persist security audit record"
        );
    }
}

/// Computes a server-HMAC content-bound digest and verifies the single-use step-up token
/// from `headers`, logging denied attempts to the audit ledger automatically.
pub fn require_step_up_bound(
    security: &WebSecurity,
    db: &Database,
    sess: &AuthenticatedSession,
    headers: &HeaderMap,
    action: &str,
    target: &str,
    digest_parts: &[&str],
) -> ApiResult<()> {
    let digest = security.compute_protected_digest(&sess.session_id, action, target, digest_parts);
    if let Err(msg) =
        security.consume_step_up_bound(&sess.session_id, headers, action, target, Some(&digest))
    {
        record_audit_checked(
            db,
            "admin",
            &sess.auth_method,
            action,
            target,
            "denied",
            Some(msg),
        );
        return Err(ApiError::step_up_required(
            action,
            target,
            Some(digest),
            msg,
        ));
    }
    Ok(())
}
