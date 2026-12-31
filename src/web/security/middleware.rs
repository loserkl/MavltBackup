//! Axum HTTP security middleware: DNS-rebinding Host allowlist, strict CSP, CSRF, Origin, and session guards.

use super::*;

fn is_public_auth_route(path: &str, method: &Method) -> bool {
    let norm = path.strip_prefix("/api").unwrap_or(path);
    matches!(
        (method, norm),
        (&Method::GET, "/auth/status")
            | (&Method::GET, "/desktop/handshake")
            | (&Method::POST, "/auth/challenge")
            | (&Method::POST, "/auth/setup")
            | (&Method::POST, "/auth/login")
            | (&Method::POST, "/auth/local-session")
    )
}

fn is_sensitive_path(path: &str) -> bool {
    let norm = path.strip_prefix("/api").unwrap_or(path);
    norm == "/test-ssh-draft"
        || norm == "/servers/test-ssh-draft"
        || norm == "/servers/test-rdp-draft"
        || norm == "/servers/browse-remote-draft"
        || norm == "/preview-remote-draft"
        || norm == "/browse-remote-draft"
        || norm.ends_with("/rdp-session")
        || norm == "/system/pick-path"
        || norm == "/system/ssh-keys/bind"
        || norm == "/settings/authorize-desktop-notify"
        || norm == "/settings/test-desktop-notify"
        || norm == "/host-keys/probe"
        || norm == "/host-keys/trust"
        || norm == "/files/run-script"
        || norm == "/files/exec"
        || norm == "/files/write"
        || norm == "/files/upload"
        || norm == "/files/delete"
        || norm == "/files/batch-delete"
        || norm == "/files/batch-chmod"
        || norm == "/files/extract"
        || norm == "/files/archive"
        || norm == "/files/download-archive"
        || norm == "/files/grep"
        || norm.ends_with("/test-ssh")
        || norm.ends_with("/preview-remote")
        || norm.ends_with("/browse-remote")
        || norm.ends_with("/decrypt")
        || norm.ends_with("/drill")
        || norm.ends_with("/test")
        || norm.ends_with("/diagnose")
        || norm.ends_with("/docker-logs")
        || norm.ends_with("/docker-action")
        || norm.ends_with("/services")
        || norm.ends_with("/service-action")
        || norm.ends_with("/java-apps")
        || norm.ends_with("/java-inspect")
        || norm.ends_with("/config-files")
        || norm.ends_with("/config-validate")
        || norm.ends_with("/log-sources")
        || norm.ends_with("/logs")
        || norm.ends_with("/logs/scan-dir")
}

/// Global middleware:
/// 1. Unconditional Host allowlist / DNS Rebinding defense (fail-closed on missing/invalid Host).
/// 2. Strict CSP (script-src 'self'), clickjacking, MIME-sniffing, and zero-cache headers on HTML & APIs.
pub async fn security_headers_and_host_guard(
    State(sec): State<WebSecurity>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let Some(host_val) = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return err_resp(StatusCode::BAD_REQUEST, "missing or invalid Host header");
    };
    let Some((host_only, host_port)) = parse_validated_host_header(&host_val) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid Host header");
    };
    let canonical_host_val = match host_port {
        Some(p) => format!("{host_only}:{p}"),
        None => host_only.clone(),
    };
    let path = req.uri().path().to_string();
    let peer_addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    if sec.is_loopback_bind() {
        if !is_loopback_host(&host_only) {
            return err_resp(
                StatusCode::FORBIDDEN,
                "blocked non-loopback Host header (DNS rebinding protection)",
            );
        }
    } else {
        let allowed_trusted = sec.trusted_origins.iter().any(|(scheme, h, p)| {
            let effective_port =
                host_port.unwrap_or_else(|| if scheme == "https" { 443 } else { 80 });
            h == &host_only && effective_port == *p
        });
        // On wildcard binds (`0.0.0.0` / `::`), still allow direct local loopback desktop
        // handshake & local desktop console access when peer is verified loopback with zero proxy headers.
        let allowed_direct_loopback = sec.is_wildcard_bind()
            && is_loopback_host(&host_only)
            && sec.is_direct_loopback_peer(req.headers(), peer_addr);
        if !allowed_trusted && !allowed_direct_loopback {
            return err_resp(StatusCode::FORBIDDEN, "blocked untrusted Host header");
        }
    }

    let is_dynamic = path == "/" || path.starts_with("/api/");
    let is_asset = path.starts_with("/assets/");

    // Prevent malicious third-party sites from probing local loopback presence via <img/link src="/assets/...">
    if is_asset {
        if let Some(sfs) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
        {
            if sfs.eq_ignore_ascii_case("cross-site") {
                return err_resp(StatusCode::FORBIDDEN, "cross-site asset request blocked");
            }
        }
    }

    let mut resp = next.run(req).await;
    let h = resp.headers_mut();

    let ws_connect = if sec.is_loopback_bind() && !sec.behind_trusted_https_proxy {
        format!("ws://{canonical_host_val} wss://{canonical_host_val}")
    } else {
        format!("wss://{canonical_host_val}")
    };
    let csp = format!(
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' {ws_connect}; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    );
    let csp_val = HeaderValue::from_str(&csp).unwrap_or_else(|_| {
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
    });
    h.insert(header::CONTENT_SECURITY_POLICY, csp_val);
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
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if is_dynamic {
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
        );
        h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        h.insert(header::EXPIRES, HeaderValue::from_static("0"));
    } else if is_asset && !h.contains_key(header::CACHE_CONTROL) {
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, private"),
        );
    }

    resp
}

/// API middleware:
/// 1. Cross-site & exact Origin (scheme+host+port) defense.
/// 2. Mandatory per-page session authentication on ALL APIs except minimal public `/api/auth/*` endpoints.
/// 3. Per-session CSRF header verification on mutating calls.
/// 4. Sliding-window rate limiting on sensitive SSH/SFTP/system endpoints.
pub async fn api_guard(
    State(sec): State<WebSecurity>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    // 1. Block cross-site browser requests outright
    if let Some(sfs) = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
    {
        if sfs.eq_ignore_ascii_case("cross-site") {
            return err_resp(StatusCode::FORBIDDEN, "cross-site API request blocked");
        }
    }

    // Exact scheme + host + port Origin check
    let origin = match sec.resolve_and_validate_origin(req.headers()) {
        Ok(o) => o,
        Err(msg) => return err_resp(StatusCode::FORBIDDEN, msg),
    };

    // 2. CSRF token required on mutating calls
    let is_mutating = matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if is_mutating && !sec.verify_csrf(req.headers()) {
        return err_resp(
            StatusCode::FORBIDDEN,
            "missing or invalid X-MavltBackup-Token session header",
        );
    }

    // 3. Minimal public auth endpoints bypass session check (still protected by Host/Origin/CSRF + per-IP rate limit!)
    if is_public_auth_route(&path, &method) {
        if is_mutating {
            let ip_key = req
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0.ip().to_string())
                .unwrap_or_else(|| "unknown".into());
            let ok = sec
                .limiter
                .lock_unpoisoned()
                .check_and_record_public_auth(&ip_key, 60, 240);
            if !ok {
                return err_resp(
                    StatusCode::TOO_MANY_REQUESTS,
                    "认证请求过于频繁，请稍后再试",
                );
            }
        }
        return next.run(req).await;
    }

    // 4. Mandatory per-page session check on ALL protected routes (including loopback!)
    let provided_token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    let page_id = req
        .headers()
        .get(PAGE_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if provided_token.is_empty() || page_id.is_empty() {
        return err_code_resp(
            StatusCode::UNAUTHORIZED,
            "session_invalidated",
            "管理台已锁定，请先使用管理密码登录",
        );
    }

    let norm_path = path.strip_prefix("/api").unwrap_or(&path);
    let is_poll_route = norm_path == "/events"
        || norm_path == "/auth/ping"
        || norm_path.ends_with("/metrics")
        || norm_path.ends_with("/logs")
        || norm_path.ends_with("/files/tail");
    let is_background = norm_path == "/events"
        || (is_poll_route
            && req
                .headers()
                .get(BACKGROUND_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false));

    let session = match sec.validate_session(provided_token, page_id, &origin, is_background) {
        Ok(s) => s,
        Err(msg) => return err_code_resp(StatusCode::UNAUTHORIZED, "session_invalidated", msg),
    };
    req.extensions_mut().insert(session);

    // 5. Rate limit expensive interactive SSH / SFTP / OS picker endpoints (120/min; background log/metrics follow excluded)
    if is_mutating && !is_background && is_sensitive_path(&path) {
        let ok = sec
            .limiter
            .lock_unpoisoned()
            .check_and_record_sensitive(120);
        if !ok {
            return err_resp(StatusCode::TOO_MANY_REQUESTS, "操作过于频繁，请稍后再试");
        }
    }

    next.run(req).await
}

pub use crate::notify::validate_webhook_url;
