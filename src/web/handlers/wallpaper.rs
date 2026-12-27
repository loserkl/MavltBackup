//! Local custom UI wallpaper storage API (JPEG / PNG / WebP, magic-byte validated).
//!
//! Stores at most one active user-uploaded wallpaper privately inside `<data_dir>`
//! (`custom-wallpaper.<ext>`) instead of bloating SQLite preferences or browser storage.

use crate::common::sync::RwLockExt;
use crate::platform::{create_private_dir_all, write_private_atomic};
use crate::web::security::err_resp;
use crate::web::WebState;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use std::path::{Path, PathBuf};

pub const MAX_WALLPAPER_BYTES: usize = 10 * 1024 * 1024;

const WALLPAPER_VARIANTS: [(&str, &str); 3] = [
    ("jpg", "image/jpeg"),
    ("png", "image/png"),
    ("webp", "image/webp"),
];

/// Validates raster image magic bytes strictly (rejects SVG/HTML/scripts).
pub fn detect_image_format(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some(("jpg", "image/jpeg"));
    }
    if bytes.len() >= 8 && bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(("png", "image/png"));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("webp", "image/webp"));
    }
    None
}

fn wallpaper_path(data_dir: &Path, ext: &str) -> PathBuf {
    data_dir.join(format!("custom-wallpaper.{ext}"))
}

fn find_existing_wallpaper(data_dir: &Path) -> Option<(PathBuf, &'static str)> {
    for (ext, mime) in WALLPAPER_VARIANTS {
        let p = wallpaper_path(data_dir, ext);
        if p.is_file() {
            return Some((p, mime));
        }
    }
    None
}

fn remove_all_wallpapers(data_dir: &Path, keep_ext: Option<&str>) -> bool {
    let mut removed = false;
    for (ext, _) in WALLPAPER_VARIANTS {
        if keep_ext == Some(ext) {
            continue;
        }
        let p = wallpaper_path(data_dir, ext);
        if p.exists() && std::fs::remove_file(&p).is_ok() {
            removed = true;
        }
    }
    removed
}

fn resolved_data_dir(state: &WebState) -> PathBuf {
    state.config.read_unpoisoned().resolved_data_dir()
}

/// Streams the stored custom wallpaper bytes for authenticated sessions.
pub async fn get_custom_wallpaper(State(state): State<WebState>) -> Response {
    let data_dir = resolved_data_dir(&state);
    let Some((path, mime)) = find_existing_wallpaper(&data_dir) else {
        return err_resp(StatusCode::NOT_FOUND, "尚未上传自定义背景图片");
    };
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, mime.to_string()),
                (header::CACHE_CONTROL, "no-store, private".to_string()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("读取自定义背景失败: {e}"),
        ),
    }
}

/// Saves a user-uploaded custom wallpaper (PNG / JPEG / WebP, max 10 MiB) privately on disk.
pub async fn upload_custom_wallpaper(State(state): State<WebState>, body: Bytes) -> Response {
    if body.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "上传的图片内容为空");
    }
    if body.len() > MAX_WALLPAPER_BYTES {
        return err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "背景图片大小不能超过 10 MB，请压缩后重试",
        );
    }
    let Some((ext, mime)) = detect_image_format(&body) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "仅支持 JPG、PNG 或 WebP 格式的图片作为背景",
        );
    };

    let data_dir = resolved_data_dir(&state);
    let dest = wallpaper_path(&data_dir, ext);
    let bytes_len = body.len();
    let payload = body.to_vec();

    let write_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        create_private_dir_all(&data_dir).map_err(|e| format!("创建数据目录失败: {e}"))?;
        write_private_atomic(&dest, &payload).map_err(|e| format!("写入背景图片失败: {e}"))?;
        remove_all_wallpapers(&data_dir, Some(ext));
        Ok(())
    })
    .await;

    match write_res {
        Ok(Ok(())) => Json(serde_json::json!({
            "ok": true,
            "mime": mime,
            "size": bytes_len,
            "updated_at": chrono::Utc::now().to_rfc3339(),
        }))
        .into_response(),
        Ok(Err(msg)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, msg),
        Err(e) => err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("保存背景任务中断: {e}"),
        ),
    }
}

/// Deletes any locally uploaded custom wallpaper image.
pub async fn delete_custom_wallpaper(State(state): State<WebState>) -> Response {
    let data_dir = resolved_data_dir(&state);
    let deleted = tokio::task::spawn_blocking(move || remove_all_wallpapers(&data_dir, None))
        .await
        .unwrap_or(false);
    Json(serde_json::json!({
        "ok": true,
        "deleted": deleted,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_only_supported_raster_image_formats() {
        assert_eq!(
            detect_image_format(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some(("jpg", "image/jpeg"))
        );
        assert_eq!(
            detect_image_format(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00]),
            Some(("png", "image/png"))
        );
        assert_eq!(
            detect_image_format(b"RIFF\x24\x00\x00\x00WEBPVP8 "),
            Some(("webp", "image/webp"))
        );
        assert_eq!(
            detect_image_format(b"<svg><script>alert(1)</script></svg>"),
            None
        );
        assert_eq!(detect_image_format(b"GIF89a..."), None);
        assert_eq!(detect_image_format(b""), None);
    }

    #[test]
    fn replaces_and_cleans_up_previous_wallpaper_variants() {
        let dir = std::env::temp_dir().join(format!(
            "mavltbackup-wp-test-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        create_private_dir_all(&dir).unwrap();

        let png_path = wallpaper_path(&dir, "png");
        write_private_atomic(&png_path, &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]).unwrap();
        assert_eq!(
            find_existing_wallpaper(&dir).map(|(_, m)| m),
            Some("image/png")
        );

        let jpg_path = wallpaper_path(&dir, "jpg");
        write_private_atomic(&jpg_path, &[0xFF, 0xD8, 0xFF, 0xE0]).unwrap();
        remove_all_wallpapers(&dir, Some("jpg"));
        assert!(!png_path.exists());
        assert_eq!(
            find_existing_wallpaper(&dir).map(|(_, m)| m),
            Some("image/jpeg")
        );

        assert!(remove_all_wallpapers(&dir, None));
        assert!(find_existing_wallpaper(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
