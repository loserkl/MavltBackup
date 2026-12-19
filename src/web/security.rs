use crate::security::secrets::SecretString;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::RngCore;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const CSRF_HEADER: &str = "x-mavltbackup-token";

#[derive(Serialize)]
pub struct ApiError {
    pub error: String,
}

pub fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ApiError { error: msg.into() })).into_response()
}

/// Shared security context built once per Web Console instance (defense-in-depth).
#[derive(Clone)]
pub struct WebSecurity {
    csrf_token: Arc<String>,
    auth_token: Option<SecretString>,
    limiter: Arc<Mutex<RateLimiter>>,
}

struct RateLimiter {
    auth_failures: VecDeque<Instant>,
    sensitive_ops: VecDeque<Instant>,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            auth_failures: VecDeque::new(),
            sensitive_ops: VecDeque::new(),
        }
    }

    fn prune(queue: &mut VecDeque<Instant>, window: Duration) {
        let now = Instant::now();
        while let Some(&ts) = queue.front() {
            if now.duration_since(ts) > window {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    fn check_and_record_sensitive(&mut self, max_per_min: usize) -> bool {
        Self::prune(&mut self.sensitive_ops, Duration::from_secs(60));
        if self.sensitive_ops.len() >= max_per_min {
            return false;
        }
        self.sensitive_ops.push_back(Instant::now());
        true
    }

    fn is_auth_throttled(&mut self) -> bool {
        Self::prune(&mut self.auth_failures, Duration::from_secs(60));
        self.auth_failures.len() >= 15
    }

    fn record_auth_failure(&mut self) {
        Self::prune(&mut self.auth_failures, Duration::from_secs(60));
        self.auth_failures.push_back(Instant::now());
    }
}

impl WebSecurity {
    pub fn new(auth_token: Option<SecretString>) -> Self {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        Self {
            csrf_token: Arc::new(hex::encode(raw)),
            auth_token,
            limiter: Arc::new(Mutex::new(RateLimiter::new())),
        }
    }

    pub fn csrf_token(&self) -> &str {
        &self.csrf_token
    }

    pub fn has_auth_token(&self) -> bool {
        self.auth_token.is_some()
    }

    fn verify_bearer(&self, headers: &HeaderMap) -> bool {
        let Some(ref expected) = self.auth_token else {
            return false;
        };
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("");
        constant_time_eq(provided.as_bytes(), expected.expose().as_bytes())
    }

    fn verify_csrf(&self, headers: &HeaderMap) -> bool {
        let provided = headers
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        constant_time_eq(provided.as_bytes(), self.csrf_token.as_bytes())
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_host_without_port(host_hdr: &str) -> String {
    let trimmed = host_hdr.trim().to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return format!("[{}]", &rest[..end]);
        }
    }
    match trimmed.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => trimmed,
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

fn is_sensitive_path(path: &str) -> bool {
    path == "/api/test-ssh-draft"
        || path == "/api/preview-remote-draft"
        || path == "/api/browse-remote-draft"
        || path == "/api/system/pick-path"
        || path == "/api/host-keys/trust"
        || path == "/api/files/run-script"
        || path == "/api/files/delete"
        || path.ends_with("/test-ssh")
        || path.ends_with("/preview-remote")
        || path.ends_with("/browse-remote")
        || path.ends_with("/test")
        || path.ends_with("/diagnose")
}

/// Global middleware:
/// 1. DNS Rebinding defense via Host header allowlist (loopback mode).
/// 2. Strict CSP (script-src 'self', zero inline scripts), clickjacking, MIME-sniffing, and cache headers.
pub async fn security_headers_and_host_guard(
    State(sec): State<WebSecurity>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if !sec.has_auth_token() {
        if let Some(host_val) = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()) {
            let host_only = extract_host_without_port(host_val);
            if !is_loopback_host(&host_only) {
                return err_resp(
                    StatusCode::FORBIDDEN,
                    "blocked non-loopback Host header (DNS rebinding protection)",
                );
            }
        }
    }

    let is_api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();

    // Strict CSP: zero inline scripts ('self' only), preventing XSS script execution.
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if is_api {
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
    }

    resp
}

/// API middleware:
/// 1. Cross-site & cross-origin browser CSRF defense (Sec-Fetch-Site + Origin check).
/// 2. Constant-time Bearer auth (when configured) with brute-force rate limiting.
/// 3. Per-session CSPRNG CSRF token (X-MavltBackup-Token) for state-changing loopback browser calls.
/// 4. Sliding-window rate limiting on SSH probe / remote scan / OS dialog endpoints.
pub async fn api_guard(
    State(sec): State<WebSecurity>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let headers = req.headers();
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    // 1. Block cross-site browser requests outright
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if sfs.eq_ignore_ascii_case("cross-site") {
            return err_resp(StatusCode::FORBIDDEN, "cross-site API request blocked");
        }
    }

    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let origin_host = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .map(|rest| rest.split('/').next().unwrap_or(""))
            .map(extract_host_without_port)
            .unwrap_or_default();

        let host_match = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(extract_host_without_port)
            .map(|h| h == origin_host)
            .unwrap_or(false);

        if !(host_match || (!sec.has_auth_token() && is_loopback_host(&origin_host))) {
            return err_resp(StatusCode::FORBIDDEN, "cross-origin API request blocked");
        }
    }

    // 2. Bearer auth check (when auth_token is enabled)
    let bearer_authed = if sec.has_auth_token() {
        {
            let mut lim = sec.limiter.lock().unwrap();
            if lim.is_auth_throttled() {
                return err_resp(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many failed authentication attempts; retry in 60s",
                );
            }
        }
        if sec.verify_bearer(headers) {
            true
        } else {
            sec.limiter.lock().unwrap().record_auth_failure();
            return err_resp(StatusCode::UNAUTHORIZED, "missing or invalid Bearer token");
        }
    } else {
        false
    };

    // 3. Per-session CSRF token required on mutating calls unless authenticated via custom Bearer header
    let is_mutating = matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if is_mutating && !bearer_authed && !sec.verify_csrf(headers) {
        return err_resp(
            StatusCode::FORBIDDEN,
            "missing or invalid X-MavltBackup-Token session header",
        );
    }

    // 4. Rate limit expensive SSH / SFTP / OS picker endpoints
    if is_mutating && is_sensitive_path(&path) {
        let ok = sec.limiter.lock().unwrap().check_and_record_sensitive(30);
        if !ok {
            return err_resp(
                StatusCode::TOO_MANY_REQUESTS,
                "rate limit exceeded for sensitive probe/system endpoint",
            );
        }
    }

    next.run(req).await
}

/// Validates webhook destination URLs to prevent SSRF to cloud metadata or non-HTTP schemes.
pub fn validate_webhook_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("webhook url cannot be empty".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let is_https = lower.starts_with("https://");
    let is_local_http = lower.starts_with("http://127.0.0.1:")
        || lower.starts_with("http://localhost:")
        || lower.starts_with("http://[::1]:");

    if !is_https && !is_local_http {
        return Err("webhook url must use https:// (or local loopback http:// for testing)".into());
    }

    // Extract authority host and block cloud metadata / link-local SSRF targets
    let after_scheme = trimmed.split("://").nth(1).unwrap_or("");
    let authority = after_scheme.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = extract_host_without_port(host_port);

    if host.is_empty()
        || host == "169.254.169.254"
        || host == "100.100.100.200"
        || host == "metadata.google.internal"
        || host.starts_with("169.254.")
    {
        return Err("blocked unsafe metadata/link-local webhook destination".into());
    }

    Ok(())
}
