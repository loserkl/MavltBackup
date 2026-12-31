//! Compile-time static asset manifest for the zero-dependency embedded Web console.
//!
//! All HTML, CSS, and ES module JavaScript files are embedded directly into the native
//! binary via `include_str!` so the single executable runs offline with zero external runtime.

use crate::web::WebState;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, OnceLock};

const INDEX_HTML: &str = include_str!("assets/index.html");

macro_rules! static_asset_lookup {
    ($fn_name:ident, $prefix:literal, $( $route:literal => $rel:literal ),* $(,)?) => {
        fn $fn_name(clean_path: &str) -> Option<&'static str> {
            match clean_path {
                $( $route => Some(include_str!(concat!("assets/", $prefix, "/", $rel))), )*
                _ => None,
            }
        }
    };
}

static_asset_lookup!(lookup_css, "css",
    "tokens.css" => "tokens.css",
    "base.css" => "base.css",
    "components.css" => "components.css",
    "views/jobs.css" => "views/jobs.css",
    "views/overview.css" => "views/overview.css",
    "views/servers.css" => "views/servers.css",
    "views/files.css" => "views/files.css",
    "views/auth.css" => "views/auth.css",
    "views/server_wizard.css" => "views/server_wizard.css",
    "views/rdp_viewer.css" => "views/rdp_viewer.css",
    "views/manual.css" => "views/manual.css",
);

static_asset_lookup!(lookup_js, "js",
    "api.js" => "api.js",
    "store.js" => "store.js",
    "privacy.js" => "privacy.js",
    "formatters.js" => "formatters.js",
    "data/templates.js" => "data/templates.js",
    "lib/escape.js" => "lib/escape.js",
    "lib/platform.js" => "lib/platform.js",
    "lib/prefs.js" => "lib/prefs.js",
    "lib/download.js" => "lib/download.js",
    "lib/ssh_endpoint.js" => "lib/ssh_endpoint.js",
    "lib/remote_path.js" => "lib/remote_path.js",
    "lib/diff.js" => "lib/diff.js",
    "lib/file_terminal.js" => "lib/file_terminal.js",
    "core/dispatcher.js" => "core/dispatcher.js",
    "core/sse.js" => "core/sse.js",
    "ui/dropdown.js" => "ui/dropdown.js",
    "ui/modal.js" => "ui/modal.js",
    "ui/primitives.js" => "ui/primitives.js",
    "ui/section_nav.js" => "ui/section_nav.js",
    "ui/ssh_guide.js" => "ui/ssh_guide.js",
    "ui/wallpaper.js" => "ui/wallpaper.js",
    "views/jobs.js" => "views/jobs.js",
    "views/detail.js" => "views/detail.js",
    "views/editor.js" => "views/editor.js",
    "views/servers.js" => "views/servers.js",
    "views/server_charts.js" => "views/server_charts.js",
    "views/server_wizard.js" => "views/server_wizard.js",
    "views/rdp_viewer.js" => "views/rdp_viewer.js",
    "views/files.js" => "views/files.js",
    "views/files_terminal.js" => "views/files_terminal.js",
    "views/secondary.js" => "views/secondary.js",
    "views/overview.js" => "views/overview.js",
    "views/ledger.js" => "views/ledger.js",
    "views/security_view.js" => "views/security_view.js",
    "views/alerts_logs.js" => "views/alerts_logs.js",
    "views/manual.js" => "views/manual.js",
    "main.js" => "main.js",
);

fn lookup_wallpaper(clean_path: &str) -> Option<(&'static [u8], &'static str)> {
    match clean_path {
        "porcelain.jpg" => Some((
            include_bytes!("assets/wallpapers/porcelain.jpg"),
            "image/jpeg",
        )),
        "obsidian.jpg" => Some((
            include_bytes!("assets/wallpapers/obsidian.jpg"),
            "image/jpeg",
        )),
        "alpine.jpg" => Some((include_bytes!("assets/wallpapers/alpine.jpg"), "image/jpeg")),
        "black-cat.jpg" => Some((
            include_bytes!("assets/wallpapers/black-cat.jpg"),
            "image/jpeg",
        )),
        _ => None,
    }
}

struct CachedStaticAsset {
    etag: String,
    raw: &'static [u8],
    gzip: Option<Vec<u8>>,
}

fn asset_etag_bytes(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    format!("\"{}\"", &hex::encode(digest)[..16])
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|raw| {
            raw.split(',').any(|part| {
                let tok = part.split(';').next().unwrap_or("").trim();
                tok.eq_ignore_ascii_case("gzip") && !part.contains("q=0")
            })
        })
        .unwrap_or(false)
}

fn etag_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|raw| {
            raw.split(',')
                .any(|tok| tok.trim() == etag || tok.trim() == "*")
        })
        .unwrap_or(false)
}

fn compress_gzip_if_smaller(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 1024 {
        return None;
    }
    let mut enc = GzEncoder::new(Vec::with_capacity(body.len() / 3), Compression::default());
    enc.write_all(body).ok()?;
    let gz = enc.finish().ok()?;
    if gz.len() + 64 < body.len() {
        Some(gz)
    } else {
        None
    }
}

fn get_or_build_static_cache(
    cache: &'static OnceLock<std::sync::Mutex<HashMap<usize, Arc<CachedStaticAsset>>>>,
    raw: &'static [u8],
    compressible: bool,
) -> Arc<CachedStaticAsset> {
    let key = raw.as_ptr() as usize;
    let map = cache.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    if let Ok(g) = map.lock() {
        if let Some(hit) = g.get(&key) {
            return hit.clone();
        }
    }
    let entry = Arc::new(CachedStaticAsset {
        etag: asset_etag_bytes(raw),
        raw,
        gzip: if compressible {
            compress_gzip_if_smaller(raw)
        } else {
            None
        },
    });
    if let Ok(mut g) = map.lock() {
        g.entry(key).or_insert_with(|| entry.clone());
    }
    entry
}

fn serve_cached_static(
    headers: &HeaderMap,
    content_type: &'static str,
    cache_control: &'static str,
    asset: &CachedStaticAsset,
) -> Response {
    if etag_matches(headers, &asset.etag) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, asset.etag.clone()),
                (header::CACHE_CONTROL, cache_control.to_string()),
                (header::VARY, "Accept-Encoding".to_string()),
            ],
        )
            .into_response();
    }
    if accepts_gzip(headers) {
        if let Some(ref gz) = asset.gzip {
            return (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, content_type.to_string()),
                    (header::CONTENT_ENCODING, "gzip".to_string()),
                    (header::VARY, "Accept-Encoding".to_string()),
                    (header::ETAG, asset.etag.clone()),
                    (header::CACHE_CONTROL, cache_control.to_string()),
                ],
                gz.clone(),
            )
                .into_response();
        }
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (header::VARY, "Accept-Encoding".to_string()),
            (header::ETAG, asset.etag.clone()),
            (header::CACHE_CONTROL, cache_control.to_string()),
        ],
        asset.raw,
    )
        .into_response()
}

fn serve_dynamic_asset(headers: &HeaderMap, content_type: &'static str, body: &[u8]) -> Response {
    let etag = asset_etag_bytes(body);
    let cache_control = "no-cache, private";
    if etag_matches(headers, &etag) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag),
                (header::CACHE_CONTROL, cache_control.to_string()),
                (header::VARY, "Accept-Encoding".to_string()),
            ],
        )
            .into_response();
    }
    if accepts_gzip(headers) {
        if let Some(gz) = compress_gzip_if_smaller(body) {
            return (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, content_type.to_string()),
                    (header::CONTENT_ENCODING, "gzip".to_string()),
                    (header::VARY, "Accept-Encoding".to_string()),
                    (header::ETAG, etag),
                    (header::CACHE_CONTROL, cache_control.to_string()),
                ],
                gz,
            )
                .into_response();
        }
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (header::VARY, "Accept-Encoding".to_string()),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, cache_control.to_string()),
        ],
        body.to_vec(),
    )
        .into_response()
}

/// Validates whether a bundle file key belongs to the exact embedded console asset allowlist.
pub fn is_allowed_hot_asset_key(key: &str) -> bool {
    if key == "index.html" {
        return true;
    }
    if let Some(rel) = key.strip_prefix("css/") {
        return lookup_css(rel).is_some();
    }
    if let Some(rel) = key.strip_prefix("js/") {
        return lookup_js(rel).is_some();
    }
    false
}

/// Serves `index.html` (hot-updated overlay if active, otherwise built-in) with the CSPRNG CSRF token injected.
pub async fn serve_index(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let meta = format!(
        r#"<meta name="vp-csrf" content="{}" />"#,
        state.security.csrf_token()
    );
    let rendered = match state.hot_update.get_index_html() {
        Some(ov) => ov.replace("<!--VP_CSRF_META-->", &meta),
        None => INDEX_HTML.replace("<!--VP_CSRF_META-->", &meta),
    };
    if accepts_gzip(&headers) {
        if let Some(gz) = compress_gzip_if_smaller(rendered.as_bytes()) {
            return (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                    (header::CONTENT_ENCODING, "gzip"),
                    (header::VARY, "Accept-Encoding"),
                    (header::CACHE_CONTROL, "no-cache, no-store, private"),
                ],
                gz,
            )
                .into_response();
        }
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::VARY, "Accept-Encoding"),
            (header::CACHE_CONTROL, "no-cache, no-store, private"),
        ],
        rendered,
    )
        .into_response()
}

pub async fn serve_css(
    State(state): State<WebState>,
    headers: HeaderMap,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> Response {
    static CSS_CACHE: OnceLock<std::sync::Mutex<HashMap<usize, Arc<CachedStaticAsset>>>> =
        OnceLock::new();
    let clean = path.trim_start_matches('/');
    if let Some(ov) = state.hot_update.get_css(clean) {
        return serve_dynamic_asset(&headers, "text/css; charset=utf-8", ov.as_bytes());
    }
    match lookup_css(clean) {
        Some(css) => {
            let asset = get_or_build_static_cache(&CSS_CACHE, css.as_bytes(), true);
            serve_cached_static(
                &headers,
                "text/css; charset=utf-8",
                "no-cache, private",
                &asset,
            )
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn serve_js(
    State(state): State<WebState>,
    headers: HeaderMap,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> Response {
    static JS_CACHE: OnceLock<std::sync::Mutex<HashMap<usize, Arc<CachedStaticAsset>>>> =
        OnceLock::new();
    let clean = path.trim_start_matches('/');
    if let Some(ov) = state.hot_update.get_js(clean) {
        return serve_dynamic_asset(
            &headers,
            "application/javascript; charset=utf-8",
            ov.as_bytes(),
        );
    }
    match lookup_js(clean) {
        Some(js) => {
            let asset = get_or_build_static_cache(&JS_CACHE, js.as_bytes(), true);
            serve_cached_static(
                &headers,
                "application/javascript; charset=utf-8",
                "no-cache, private",
                &asset,
            )
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn serve_wallpaper(
    headers: HeaderMap,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> Response {
    static WP_CACHE: OnceLock<std::sync::Mutex<HashMap<usize, Arc<CachedStaticAsset>>>> =
        OnceLock::new();
    let clean = path.trim_start_matches('/');
    match lookup_wallpaper(clean) {
        Some((bytes, mime)) => {
            let asset = get_or_build_static_cache(&WP_CACHE, bytes, false);
            serve_cached_static(&headers, mime, "private, max-age=86400", &asset)
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
