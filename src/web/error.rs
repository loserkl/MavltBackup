//! Typed HTTP error envelope implementing [`axum::response::IntoResponse`].
//!
//! Replaces ad-hoc `err_resp(...)` / `map_sftp_err(...)` boilerplate and allows handlers
//! to return ergonomic `ApiResult<T>` values with the `?` operator.

use crate::error::MavltBackupError;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

/// Standard API result alias for Axum HTTP handlers.
pub type ApiResult<T> = std::result::Result<T, ApiError>;

/// Structured JSON error response returned by Web console API endpoints.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: Option<&'static str>,
    message: String,
    step_up: Option<StepUpChallengePayload>,
}

#[derive(Debug, Serialize)]
struct StepUpChallengePayload {
    action: String,
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    change_digest: Option<String>,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            code: None,
            message: message.into(),
            step_up: None,
        }
    }

    pub fn with_code(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: Some(code),
            message: message.into(),
            step_up: None,
        }
    }

    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }

    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, msg)
    }

    pub fn step_up_required(
        action: impl Into<String>,
        target: impl Into<String>,
        change_digest: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: Some("step_up_required"),
            message: message.into(),
            step_up: Some(StepUpChallengePayload {
                action: action.into(),
                target: target.into(),
                change_digest,
            }),
        }
    }
}

impl From<MavltBackupError> for ApiError {
    fn from(err: MavltBackupError) -> Self {
        match err {
            MavltBackupError::Security(m) | MavltBackupError::HostKeyRejected { reason: m, .. } => {
                Self::new(StatusCode::FORBIDDEN, m)
            }
            MavltBackupError::Validation(m) | MavltBackupError::Config(m) => {
                Self::new(StatusCode::BAD_REQUEST, m)
            }
            MavltBackupError::JobLocked(m) => Self::new(
                StatusCode::CONFLICT,
                format!("job '{m}' is currently locked"),
            ),
            MavltBackupError::Cancelled => {
                Self::new(StatusCode::REQUEST_TIMEOUT, "operation cancelled")
            }
            MavltBackupError::Ssh(m)
            | MavltBackupError::Rdp(m)
            | MavltBackupError::Sftp(m)
            | MavltBackupError::RemoteExec(m)
            | MavltBackupError::Notification(m) => Self::new(StatusCode::BAD_GATEWAY, m),
            other => Self::new(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Some(su) = self.step_up {
            let mut body = serde_json::json!({
                "error": self.message,
                "code": "step_up_required",
                "step_up_required": true,
                "action": su.action,
                "target": su.target,
            });
            if let Some(digest) = su.change_digest {
                body["change_digest"] = serde_json::Value::String(digest);
            }
            return (self.status, Json(body)).into_response();
        }
        let body = match self.code {
            Some(c) => serde_json::json!({ "error": self.message, "code": c }),
            None => serde_json::json!({ "error": self.message }),
        };
        (self.status, Json(body)).into_response()
    }
}
