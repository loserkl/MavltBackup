use crate::web::security::WebSecurity;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};

const INDEX_HTML: &str = include_str!("assets/index.html");

const CSS_TOKENS: &str = include_str!("assets/css/tokens.css");
const CSS_BASE: &str = include_str!("assets/css/base.css");
const CSS_COMPONENTS: &str = include_str!("assets/css/components.css");
const CSS_VIEWS: &str = include_str!("assets/css/views.css");

const JS_API: &str = include_str!("assets/js/api.js");
const JS_STORE: &str = include_str!("assets/js/store.js");
const JS_PRIVACY: &str = include_str!("assets/js/privacy.js");
const JS_FORMATTERS: &str = include_str!("assets/js/formatters.js");
const JS_DROPDOWN: &str = include_str!("assets/js/ui/dropdown.js");
const JS_MODAL: &str = include_str!("assets/js/ui/modal.js");
const JS_JOBS: &str = include_str!("assets/js/views/jobs.js");
const JS_DETAIL: &str = include_str!("assets/js/views/detail.js");
const JS_EDITOR: &str = include_str!("assets/js/views/editor.js");
const JS_SERVERS: &str = include_str!("assets/js/views/servers.js");
const JS_SERVER_WIZARD: &str = include_str!("assets/js/views/server_wizard.js");
const JS_FILES: &str = include_str!("assets/js/views/files.js");
const JS_SECONDARY: &str = include_str!("assets/js/views/secondary.js");
const JS_MAIN: &str = include_str!("assets/js/main.js");

/// Serves index.html with the per-session CSPRNG CSRF token injected into a <meta> tag.
pub async fn serve_index(State(sec): State<WebSecurity>) -> Html<String> {
    let meta = format!(r#"<meta name="vp-csrf" content="{}" />"#, sec.csrf_token());
    let rendered = INDEX_HTML.replace("<!--VP_CSRF_META-->", &meta);
    Html(rendered)
}

pub async fn serve_css(axum::extract::Path(name): axum::extract::Path<String>) -> Response {
    let body = match name.as_str() {
        "tokens.css" => Some(CSS_TOKENS),
        "base.css" => Some(CSS_BASE),
        "components.css" => Some(CSS_COMPONENTS),
        "views.css" => Some(CSS_VIEWS),
        _ => None,
    };
    match body {
        Some(css) => ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], css).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn serve_js(axum::extract::Path(path): axum::extract::Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    let body = match clean {
        "api.js" => Some(JS_API),
        "store.js" => Some(JS_STORE),
        "privacy.js" => Some(JS_PRIVACY),
        "formatters.js" => Some(JS_FORMATTERS),
        "ui/dropdown.js" => Some(JS_DROPDOWN),
        "ui/modal.js" => Some(JS_MODAL),
        "views/jobs.js" => Some(JS_JOBS),
        "views/detail.js" => Some(JS_DETAIL),
        "views/editor.js" => Some(JS_EDITOR),
        "views/servers.js" => Some(JS_SERVERS),
        "views/server_wizard.js" => Some(JS_SERVER_WIZARD),
        "views/files.js" => Some(JS_FILES),
        "views/secondary.js" => Some(JS_SECONDARY),
        "main.js" => Some(JS_MAIN),
        _ => None,
    };
    match body {
        Some(js) => (
            [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
            js,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
