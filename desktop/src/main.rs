#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod daemon;
mod window_state;

use crate::daemon::{DaemonMode, DesktopDaemonHandle, LaunchArgs};
use crate::window_state::{
    load_geometry_from, save_geometry_to, state_file_path, WindowGeometry, MIN_HEIGHT, MIN_WIDTH,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::image::Image;
use tauri::menu::{CheckMenuItemBuilder, MenuBuilder, MenuItemBuilder};
#[cfg(target_os = "macos")]
use tauri::menu::{PredefinedMenuItem, SubmenuBuilder};
use tauri::tray::TrayIconBuilder;
#[cfg(not(target_os = "macos"))]
use tauri::tray::{MouseButton, MouseButtonState, TrayIconEvent};
use tauri::utils::config::BackgroundThrottlingPolicy;
use tauri::webview::{
    DownloadEvent, NewWindowResponse, PermissionKind, PermissionResponse, WebviewWindowBuilder,
};
#[cfg(target_os = "macos")]
use tauri::TitleBarStyle;
use tauri::{AppHandle, Manager, RunEvent, Url, WebviewUrl, WindowEvent};

const MAIN_WINDOW_LABEL: &str = "main";
const TRAY_ID: &str = "mavltbackup-tray";
const MENU_OPEN_MAIN: &str = "tray-open-main";
const MENU_AUTOSTART: &str = "tray-autostart";
const MENU_OPEN_BROWSER: &str = "tray-open-browser";
const MENU_ROLLBACK_HOT_UPDATE: &str = "tray-rollback-hot-update";
const MENU_QUIT: &str = "tray-quit";
#[cfg(target_os = "macos")]
const APP_MENU_QUIT: &str = "app-quit";
#[cfg(target_os = "macos")]
const MENU_VIEW_RELOAD: &str = "view-reload";
#[cfg(target_os = "macos")]
const MENU_VIEW_ZOOM_IN: &str = "view-zoom-in";
#[cfg(target_os = "macos")]
const MENU_VIEW_ZOOM_OUT: &str = "view-zoom-out";
#[cfg(target_os = "macos")]
const MENU_VIEW_ZOOM_RESET: &str = "view-zoom-reset";
#[cfg(target_os = "macos")]
const MIN_ZOOM_FACTOR: f64 = 0.7;
#[cfg(target_os = "macos")]
const MAX_ZOOM_FACTOR: f64 = 1.8;
#[cfg(target_os = "macos")]
const ZOOM_STEP: f64 = 0.1;

struct DesktopState {
    daemon: DesktopDaemonHandle,
    quitting: AtomicBool,
    last_geom_save: Mutex<Instant>,
    #[cfg(target_os = "macos")]
    zoom_level: Mutex<f64>,
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn open_external_url(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn is_allowed_console_navigation(url: &Url, allowed_port: u16) -> bool {
    match url.scheme() {
        "about" | "blob" => true,
        "http" | "https" => {
            let Some(host) = url.host_str() else {
                return false;
            };
            let is_loopback = host.eq_ignore_ascii_case("localhost")
                || host == "127.0.0.1"
                || host == "::1"
                || host == "[::1]";
            let port = url.port_or_known_default().unwrap_or(0);
            is_loopback && port == allowed_port
        }
        _ => false,
    }
}

fn sanitize_download_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let cleaned: String = base
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '/' | '\\' | '\0' | '\r' | '\n' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
            )
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        return "markbackup-download".to_string();
    }
    // Guard against Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`LPT9`)
    let stem_upper = Path::new(trimmed)
        .file_stem()
        .map(|s| s.to_string_lossy().to_ascii_uppercase())
        .unwrap_or_default();
    if matches!(
        stem_upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

fn unique_download_path(dir: &Path, filename: &str) -> PathBuf {
    let safe_name = sanitize_download_filename(filename);
    let candidate = dir.join(&safe_name);
    if !candidate.exists() {
        return candidate;
    }
    let stem = Path::new(&safe_name)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "markbackup-download".to_string());
    let ext = Path::new(&safe_name)
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    for idx in 1..=999 {
        let next = dir.join(format!("{stem} ({idx}){ext}"));
        if !next.exists() {
            return next;
        }
    }
    dir.join(format!("{stem}-{}{ext}", std::process::id()))
}

fn capture_and_save_geometry(win: &tauri::WebviewWindow, force: bool, last_save: &Mutex<Instant>) {
    if !force {
        if let Ok(mut guard) = last_save.lock() {
            if guard.elapsed() < Duration::from_millis(350) {
                return;
            }
            *guard = Instant::now();
        }
    }
    if win.is_minimized().unwrap_or(false) {
        return;
    }
    let scale = win.scale_factor().unwrap_or(1.0).max(0.5);
    let maximized = win.is_maximized().unwrap_or(false);
    let path = state_file_path();
    if maximized {
        // Preserve previous unmaximized dimensions so un-maximizing restores comfortably.
        let mut prev = load_geometry_from(&path);
        prev.maximized = true;
        save_geometry_to(&path, &prev);
        return;
    }
    let Ok(size) = win.inner_size() else {
        return;
    };
    let width = (size.width as f64) / scale;
    let height = (size.height as f64) / scale;
    if width < MIN_WIDTH * 0.5 || height < MIN_HEIGHT * 0.5 {
        return;
    }
    let pos = win
        .outer_position()
        .ok()
        .map(|p| ((p.x as f64) / scale, (p.y as f64) / scale));
    let geom = WindowGeometry {
        width,
        height,
        x: pos.map(|(x, _)| x),
        y: pos.map(|(_, y)| y),
        maximized: false,
    };
    save_geometry_to(&path, &geom);
}

#[cfg(target_os = "macos")]
fn adjust_main_zoom(app: &AppHandle, delta: Option<f64>) {
    let state = app.state::<Arc<DesktopState>>();
    let next = {
        let Ok(mut guard) = state.zoom_level.lock() else {
            return;
        };
        let raw = match delta {
            Some(d) => *guard + d,
            None => 1.0,
        };
        let clamped = (raw * 10.0).round() / 10.0;
        *guard = clamped.clamp(MIN_ZOOM_FACTOR, MAX_ZOOM_FACTOR);
        *guard
    };
    if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = win.set_zoom(next);
    }
}

#[cfg(target_os = "macos")]
fn build_native_app_menu(app: &AppHandle) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    let app_sub = SubmenuBuilder::new(app, "MarkBackup")
        .item(&PredefinedMenuItem::about(
            app,
            Some("关于 MarkBackup"),
            None,
        )?)
        .separator()
        .item(&PredefinedMenuItem::hide(app, Some("隐藏 MarkBackup"))?)
        .item(&PredefinedMenuItem::hide_others(app, Some("隐藏其他"))?)
        .item(&PredefinedMenuItem::show_all(app, Some("全部显示"))?)
        .separator()
        .item(
            &MenuItemBuilder::with_id(APP_MENU_QUIT, "退出 MarkBackup")
                .accelerator("CmdOrCtrl+Q")
                .build(app)?,
        )
        .build()?;

    let edit_sub = SubmenuBuilder::new(app, "编辑")
        .item(&PredefinedMenuItem::undo(app, Some("撤销"))?)
        .item(&PredefinedMenuItem::redo(app, Some("重做"))?)
        .separator()
        .item(&PredefinedMenuItem::cut(app, Some("剪切"))?)
        .item(&PredefinedMenuItem::copy(app, Some("复制"))?)
        .item(&PredefinedMenuItem::paste(app, Some("粘贴"))?)
        .item(&PredefinedMenuItem::select_all(app, Some("全选"))?)
        .build()?;

    let view_sub = SubmenuBuilder::new(app, "视图")
        .item(
            &MenuItemBuilder::with_id(MENU_VIEW_RELOAD, "重新加载控制台")
                .accelerator("CmdOrCtrl+KeyR")
                .build(app)?,
        )
        .separator()
        .item(
            &MenuItemBuilder::with_id(MENU_VIEW_ZOOM_IN, "放大界面")
                .accelerator("CmdOrCtrl+Equal")
                .build(app)?,
        )
        .item(
            &MenuItemBuilder::with_id(MENU_VIEW_ZOOM_OUT, "缩小界面")
                .accelerator("CmdOrCtrl+Minus")
                .build(app)?,
        )
        .item(
            &MenuItemBuilder::with_id(MENU_VIEW_ZOOM_RESET, "实际大小")
                .accelerator("CmdOrCtrl+Digit0")
                .build(app)?,
        )
        .separator()
        .item(&PredefinedMenuItem::fullscreen(app, Some("切换全屏"))?)
        .build()?;

    let win_sub = SubmenuBuilder::new(app, "窗口")
        .item(&PredefinedMenuItem::minimize(app, Some("最小化"))?)
        .item(&PredefinedMenuItem::close_window(
            app,
            Some("关闭窗口（最小化到托盘）"),
        )?)
        .build()?;

    MenuBuilder::new(app)
        .items(&[&app_sub, &edit_sub, &view_sub, &win_sub])
        .build()
}

fn load_tray_icon() -> tauri::Result<Image<'static>> {
    #[cfg(target_os = "macos")]
    {
        Image::from_bytes(include_bytes!("../icons/tray-template.png"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Image::from_bytes(include_bytes!("../icons/32x32.png"))
    }
}

fn show_fatal_startup_dialog(msg: &str) {
    eprintln!("MarkBackup desktop startup failed: {msg}");
    #[cfg(target_os = "macos")]
    {
        let escaped = msg.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = Command::new("osascript")
            .args([
                "-e",
                &format!(
                    "display alert \"MarkBackup 启动失败\" message \"{escaped}\" as critical buttons {{\"好\"}} default button \"好\""
                ),
            ])
            .status();
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let escaped = msg.replace('\'', "''");
        let ps = format!(
            "Add-Type -AssemblyName PresentationFramework; [System.Windows.MessageBox]::Show('{escaped}', 'MarkBackup 启动失败', 'OK', 'Error') | Out-Null"
        );
        let _ = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &ps,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
}

fn is_position_on_any_monitor(win: &tauri::WebviewWindow, x: f64, y: f64, w: f64, h: f64) -> bool {
    let Ok(monitors) = win.available_monitors() else {
        return false;
    };
    if monitors.is_empty() {
        return false;
    }
    let scale = win.scale_factor().unwrap_or(1.0).max(0.5);
    let px = x * scale;
    let py = y * scale;
    let pw = w * scale;
    let ph = h * scale;
    monitors.iter().any(|m| {
        let mp = m.position();
        let ms = m.size();
        let mx0 = mp.x as f64;
        let my0 = mp.y as f64;
        let mx1 = mx0 + ms.width as f64;
        let my1 = my0 + ms.height as f64;
        // Require at least 80px overlap so the titlebar/window stays reachable after unplugging a display
        px + pw > mx0 + 80.0 && px < mx1 - 80.0 && py + ph > my0 + 60.0 && py < my1 - 60.0
    })
}

fn trigger_clean_quit(app: &AppHandle) {
    let Some(state) = app.try_state::<Arc<DesktopState>>() else {
        app.exit(0);
        return;
    };
    if state.quitting.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        capture_and_save_geometry(&win, true, &state.last_geom_save);
    }
    state.daemon.shutdown_gracefully();
    app.exit(0);
}

fn main() {
    let launch = LaunchArgs::parse_from(std::env::args());
    let launch_cfg_path = launch.config_path.clone();
    let start_minimized = launch.start_minimized;

    let app = tauri::Builder::default()
        // Register single-instance FIRST so duplicate launches focus the existing window
        // and exit immediately without spawning a competing embedded daemon thread.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .on_menu_event(|app, event| {
            #[cfg(target_os = "macos")]
            match event.id().as_ref() {
                APP_MENU_QUIT => trigger_clean_quit(app),
                MENU_VIEW_RELOAD => {
                    if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                        let _ = win.reload();
                    }
                }
                MENU_VIEW_ZOOM_IN => adjust_main_zoom(app, Some(ZOOM_STEP)),
                MENU_VIEW_ZOOM_OUT => adjust_main_zoom(app, Some(-ZOOM_STEP)),
                MENU_VIEW_ZOOM_RESET => adjust_main_zoom(app, None),
                _ => {}
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (app, event);
            }
        })
        .setup(move |app| {
            let daemon = match DesktopDaemonHandle::start_or_attach(launch_cfg_path.clone()) {
                Ok(h) => h,
                Err(msg) => {
                    show_fatal_startup_dialog(&msg);
                    std::process::exit(1);
                }
            };

            let console_url_str = daemon.console_url.clone();
            let allowed_port = daemon.allowed_port;
            let bind_display = daemon.bind_display.clone();
            let mode = daemon.mode;

            let desktop_state = Arc::new(DesktopState {
                daemon,
                quitting: AtomicBool::new(false),
                last_geom_save: Mutex::new(Instant::now() - Duration::from_secs(10)),
                #[cfg(target_os = "macos")]
                zoom_level: Mutex::new(1.0),
            });
            app.manage(desktop_state.clone());
            let state_for_setup = desktop_state;
            #[cfg(target_os = "macos")]
            {
                let menu = build_native_app_menu(app.handle())?;
                app.set_menu(menu)?;
            }

            let autostart_enabled = mavltbackup::platform::autostart_status().enabled;
            let status_label = match mode {
                DaemonMode::Embedded => {
                    format!("运行中 · v{} ({bind_display})", env!("CARGO_PKG_VERSION"))
                }
                DaemonMode::External => {
                    format!(
                        "已连接后台服务 · v{} ({bind_display})",
                        env!("CARGO_PKG_VERSION")
                    )
                }
            };

            let open_item =
                MenuItemBuilder::with_id(MENU_OPEN_MAIN, "打开 MarkBackup 主界面").build(app)?;
            let status_item = MenuItemBuilder::with_id("tray-status", status_label)
                .enabled(false)
                .build(app)?;
            let autostart_item = CheckMenuItemBuilder::with_id(MENU_AUTOSTART, "开机自动启动")
                .checked(autostart_enabled)
                .build(app)?;
            let browser_item =
                MenuItemBuilder::with_id(MENU_OPEN_BROWSER, "在浏览器中打开").build(app)?;
            let rollback_item = MenuItemBuilder::with_id(
                MENU_ROLLBACK_HOT_UPDATE,
                "离线回滚界面热更新",
            )
            .build(app)?;
            let quit_item = MenuItemBuilder::with_id(MENU_QUIT, "退出 MarkBackup").build(app)?;

            let tray_menu = MenuBuilder::new(app)
                .item(&open_item)
                .item(&status_item)
                .separator()
                .item(&autostart_item)
                .item(&browser_item)
                .item(&rollback_item)
                .separator()
                .item(&quit_item)
                .build()?;

            let autostart_item_for_cb = autostart_item.clone();
            let cfg_for_tray = state_for_setup.daemon.config_path.clone();
            let url_for_tray = console_url_str.clone();

            let tray_builder = TrayIconBuilder::with_id(TRAY_ID)
                .tooltip(format!("MarkBackup ({bind_display})"))
                .menu(&tray_menu)
                .on_menu_event(move |app, event| {
                    let id = event.id().as_ref();
                    if id == MENU_OPEN_MAIN {
                        show_main_window(app);
                    } else if id == MENU_AUTOSTART {
                        let current = mavltbackup::platform::autostart_status().enabled;
                        match mavltbackup::platform::set_autostart(!current, &cfg_for_tray) {
                            Ok(st) => {
                                let _ = autostart_item_for_cb.set_checked(st.enabled);
                            }
                            Err(_) => {
                                let _ = autostart_item_for_cb.set_checked(current);
                            }
                        }
                    } else if id == MENU_OPEN_BROWSER {
                        open_external_url(&url_for_tray);
                    } else if id == MENU_ROLLBACK_HOT_UPDATE {
                        let state = app.state::<Arc<DesktopState>>();
                        let rollback_res = if let Some(ref live_svc) = state.daemon.hot_update {
                            // Clear BOTH disk overlay and the embedded daemon's in-memory overlay immediately.
                            live_svc.rollback()
                        } else {
                            let data_dir = mavltbackup::config::AppConfig::load(&cfg_for_tray)
                                .map(|c| c.resolved_data_dir())
                                .unwrap_or_else(|_| mavltbackup::platform::default_data_dir());
                            mavltbackup::services::hot_update::HotUpdateService::new(data_dir)
                                .rollback()
                        };
                        if let Err(e) = rollback_res {
                            tracing::warn!(error = %e, "Tray offline hot-update rollback failed");
                        } else if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                            let _ = win.reload();
                        }
                    } else if id == MENU_QUIT {
                        trigger_clean_quit(app);
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    #[cfg(not(target_os = "macos"))]
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                    #[cfg(target_os = "macos")]
                    {
                        let _ = (tray, event);
                    }
                });

            #[cfg(target_os = "macos")]
            let tray_builder = tray_builder
                .icon_templated(load_tray_icon()?)
                .show_menu_on_left_click(true);
            #[cfg(not(target_os = "macos"))]
            let tray_builder = tray_builder
                .icon(load_tray_icon()?)
                .show_menu_on_left_click(false);
            let _tray = tray_builder.build(app)?;

            let geom = load_geometry_from(&state_file_path());
            let parsed_url: Url = console_url_str
                .parse()
                .map_err(|e| format!("invalid console URL: {e}"))?;

            let mut win_builder =
                WebviewWindowBuilder::new(app, MAIN_WINDOW_LABEL, WebviewUrl::External(parsed_url))
                    .inner_size(geom.width, geom.height)
                    .min_inner_size(MIN_WIDTH, MIN_HEIGHT)
                    .resizable(true)
                    .visible(!start_minimized)
                    // Keep active multi-file JS upload queues alive when hidden to tray on macOS 14+.
                    .background_throttling(BackgroundThrottlingPolicy::Disabled)
                    // Let WKWebView / WebView2 handle native HTML5 drag-and-drop file/folder uploads directly.
                    .disable_drag_drop_handler()
                    .enable_clipboard_access()
                    // Native WebView2 zoom on Windows; macOS uses the native View menu (`win.set_zoom`)
                    // to avoid Tauri's IPC-based JS zoom polyfill on external HTTP origins.
                    .zoom_hotkeys_enabled(cfg!(target_os = "windows"))
                    .on_navigation(move |url| {
                        if is_allowed_console_navigation(url, allowed_port) {
                            return true;
                        }
                        if matches!(url.scheme(), "http" | "https") {
                            open_external_url(url.as_str());
                        }
                        false
                    })
                    .on_new_window(move |url, _features| {
                        if !is_allowed_console_navigation(&url, allowed_port)
                            && matches!(url.scheme(), "http" | "https")
                        {
                            open_external_url(url.as_str());
                        }
                        NewWindowResponse::Deny
                    })
                    .on_permission_request(|_webview, kind| match kind {
                        PermissionKind::ClipboardRead
                        | PermissionKind::AutomaticDownloads
                        | PermissionKind::Camera
                        | PermissionKind::Microphone
                        | PermissionKind::Geolocation => PermissionResponse::Deny,
                        _ => PermissionResponse::Default,
                    })
                    .on_download(move |_webview, event| {
                        match event {
                            DownloadEvent::Requested { url, destination } => {
                                if !is_allowed_console_navigation(&url, allowed_port) {
                                    tracing::warn!(
                                        url = %url,
                                        "Blocked desktop webview download from untrusted origin"
                                    );
                                    return false;
                                }
                                if let Some(dir) = dirs::download_dir() {
                                    let _ = std::fs::create_dir_all(&dir);
                                    let name = destination
                                        .file_name()
                                        .map(|s| s.to_string_lossy().to_string())
                                        .or_else(|| {
                                            url.path_segments()
                                                .and_then(|mut s| s.next_back().map(str::to_string))
                                        })
                                        .unwrap_or_else(|| "markbackup-download".to_string());
                                    *destination = unique_download_path(&dir, &name);
                                }
                            }
                            DownloadEvent::Finished {
                                url,
                                path,
                                success: false,
                                ..
                            } => {
                                tracing::warn!(
                                    url = %url,
                                    path = ?path,
                                    "Desktop webview download did not complete"
                                );
                            }
                            _ => {}
                        }
                        true
                    });

            // macOS uses an Overlay titlebar without the standalone white title strip;
            // Windows keeps the standard native titlebar with the application title.
            #[cfg(target_os = "macos")]
            {
                win_builder = win_builder
                    .title("")
                    .title_bar_style(TitleBarStyle::Overlay)
                    .hidden_title(true)
                    .initialization_script(
                        "window.__MAVLT_DESKTOP__ = true; window.__MAVLT_DESKTOP_MAC__ = true; if (document.documentElement) { document.documentElement.classList.add('is-mac-desktop'); }",
                    );
            }
            #[cfg(not(target_os = "macos"))]
            {
                win_builder = win_builder
                    .title("MarkBackup")
                    .initialization_script("window.__MAVLT_DESKTOP__ = true;");
            }

            let main_win = win_builder.build()?;
            if let (Some(x), Some(y)) = (geom.x, geom.y) {
                if is_position_on_any_monitor(&main_win, x, y, geom.width, geom.height) {
                    let _ = main_win.set_position(tauri::LogicalPosition::new(x, y));
                } else {
                    let _ = main_win.center();
                }
            } else {
                let _ = main_win.center();
            }
            if geom.maximized && !start_minimized {
                let _ = main_win.maximize();
            }

            let win_for_ev = main_win.clone();
            let state_for_ev = state_for_setup.clone();
            main_win.on_window_event(move |event| match event {
                WindowEvent::CloseRequested { api, .. } => {
                    if !state_for_ev.quitting.load(Ordering::SeqCst) {
                        api.prevent_close();
                        capture_and_save_geometry(&win_for_ev, true, &state_for_ev.last_geom_save);
                        let _ = win_for_ev.hide();
                    }
                }
                WindowEvent::Resized(_) | WindowEvent::Moved(_) => {
                    capture_and_save_geometry(&win_for_ev, false, &state_for_ev.last_geom_save);
                }
                _ => {}
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to build MarkBackup desktop application");

    app.run(move |app_handle, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => {
            show_main_window(app_handle);
        }
        RunEvent::ExitRequested { code, api, .. } => {
            if let Some(state) = app_handle.try_state::<Arc<DesktopState>>() {
                if code.is_none() && !state.quitting.load(Ordering::SeqCst) {
                    // Normal last-window-closed event: keep resident in system tray.
                    api.prevent_exit();
                } else if !state.quitting.swap(true, Ordering::SeqCst) {
                    // OS logout/shutdown or explicit exit code: stop embedded daemon cleanly.
                    state.daemon.shutdown_gracefully();
                }
            }
        }
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_only_exact_loopback_console_origin() {
        let ok = Url::parse("http://127.0.0.1:18790/").unwrap();
        let ok_local = Url::parse("http://localhost:18790/api/overview").unwrap();
        let wrong_port = Url::parse("http://127.0.0.1:9999/").unwrap();
        let external = Url::parse("https://github.com/loserkl/MavltBackup").unwrap();
        assert!(is_allowed_console_navigation(&ok, 18790));
        assert!(is_allowed_console_navigation(&ok_local, 18790));
        assert!(!is_allowed_console_navigation(&wrong_port, 18790));
        assert!(!is_allowed_console_navigation(&external, 18790));
    }

    #[test]
    fn sanitizes_download_filenames_against_traversal() {
        assert_eq!(sanitize_download_filename("../../etc/passwd"), "passwd");
        assert_eq!(
            sanitize_download_filename("backup:2026?.tar.gz"),
            "backup2026.tar.gz"
        );
        assert_eq!(sanitize_download_filename("   "), "markbackup-download");
    }
}
