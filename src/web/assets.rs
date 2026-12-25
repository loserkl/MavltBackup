//! Compile-time static asset manifest for the zero-dependency embedded Web console.
//!
//! All HTML, CSS, and ES module JavaScript files are embedded directly into the native
//! binary via `include_str!` so the single executable runs offline with zero external runtime.

use crate::web::security::WebSecurity;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};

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
    "lib/prefs.js" => "lib/prefs.js",
    "lib/download.js" => "lib/download.js",
    "lib/ssh_endpoint.js" => "lib/ssh_endpoint.js",
    "lib/remote_path.js" => "lib/remote_path.js",
    "lib/diff.js" => "lib/diff.js",
    "lib/file_terminal.js" => "lib/file_terminal.js",
    "core/dispatcher.js" => "core/dispatcher.js",
    "ui/dropdown.js" => "ui/dropdown.js",
    "ui/modal.js" => "ui/modal.js",
    "ui/primitives.js" => "ui/primitives.js",
    "ui/section_nav.js" => "ui/section_nav.js",
    "ui/ssh_guide.js" => "ui/ssh_guide.js",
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

/// Serves `index.html` with the CSPRNG CSRF token injected into a `<meta>` tag.
pub async fn serve_index(State(sec): State<WebSecurity>) -> Html<String> {
    let meta = format!(r#"<meta name="vp-csrf" content="{}" />"#, sec.csrf_token());
    let rendered = INDEX_HTML.replace("<!--VP_CSRF_META-->", &meta);
    Html(rendered)
}

pub async fn serve_css(axum::extract::Path(path): axum::extract::Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    match lookup_css(clean) {
        Some(css) => ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], css).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn serve_js(axum::extract::Path(path): axum::extract::Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    match lookup_js(clean) {
        Some(js) => (
            [(
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            )],
            js,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
