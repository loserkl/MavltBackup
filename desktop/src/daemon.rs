use mavltbackup::config::AppConfig;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchArgs {
    pub config_path: Option<PathBuf>,
    pub start_minimized: bool,
}

impl LaunchArgs {
    pub fn parse_from<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut config_path = None;
        let mut start_minimized = false;
        let mut iter = args.into_iter().skip(1);

        while let Some(raw) = iter.next() {
            let arg = raw.as_ref();
            if arg == "--minimized" || arg == "--tray" || arg == "daemon" {
                start_minimized = true;
            } else if arg == "--config" || arg == "-c" {
                if let Some(val) = iter.next() {
                    let trimmed = val.as_ref().trim();
                    if !trimmed.is_empty() {
                        config_path = Some(PathBuf::from(trimmed));
                    }
                }
            } else if let Some(val) = arg.strip_prefix("--config=") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    config_path = Some(PathBuf::from(trimmed));
                }
            }
        }

        Self {
            config_path,
            start_minimized,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonMode {
    Embedded,
    External,
}

pub struct DesktopDaemonHandle {
    pub config_path: PathBuf,
    pub bind_display: String,
    pub console_url: String,
    pub allowed_port: u16,
    pub mode: DaemonMode,
    /// Live `HotUpdateService` shared with the embedded daemon so tray rollback clears RAM immediately.
    pub hot_update: Option<mavltbackup::services::hot_update::HotUpdateService>,
    shutdown: Option<CancellationToken>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl DesktopDaemonHandle {
    /// Ensures a valid config exists and either attaches to an already-running local daemon
    /// or boots an embedded MarkBackup daemon inside a dedicated Tokio runtime thread.
    pub fn start_or_attach(explicit_config: Option<PathBuf>) -> Result<Self, String> {
        let config_path = mavltbackup::resolve_config_path(explicit_config);
        ensure_config_exists(&config_path)?;

        let cfg = AppConfig::load(&config_path)
            .map_err(|e| format!("无法加载配置文件 {}: {e}", config_path.display()))?;
        if !cfg.web.enabled {
            return Err(format!(
                "配置文件 {} 中已关闭 web.enabled，桌面端无法加载本地控制台；请将 [web] enabled 设为 true 后重试",
                config_path.display()
            ));
        }
        let data_dir = cfg.resolved_data_dir();
        let (connect_addr, console_url, bind_display, allowed_port) =
            resolve_loopback_target(&cfg.web.bind)?;

        if probe_tcp_ready(connect_addr) {
            mavltbackup::web::security::verify_desktop_handshake(connect_addr, &data_dir)
                .map_err(|e| {
                    format!(
                        "本地端口 {bind_display} 已被占用且未通过 MarkBackup 握手验证：{e}（为防止本地端口抢占劫持，桌面端已拒绝加载；请关闭占用进程或更换 web.bind 端口）"
                    )
                })?;
            return Ok(Self {
                config_path,
                bind_display,
                console_url,
                allowed_port,
                mode: DaemonMode::External,
                hot_update: None,
                shutdown: None,
                thread: Mutex::new(None),
            });
        }

        let shutdown = CancellationToken::new();
        let thread_shutdown = shutdown.clone();
        let thread_cfg_path = config_path.clone();
        let (ready_tx, mut ready_rx) = tokio::sync::oneshot::channel::<
            mavltbackup::error::Result<mavltbackup::EmbeddedDaemonHandles>,
        >();
        let startup_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let startup_err_c = startup_err.clone();

        let join = std::thread::Builder::new()
            .name("mavltbackup-daemon".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        if let Ok(mut g) = startup_err_c.lock() {
                            *g = Some(format!("创建后台运行时失败: {e}"));
                        }
                        return;
                    }
                };
                if let Err(e) = rt.block_on(mavltbackup::run_daemon_for_desktop(
                    thread_cfg_path,
                    thread_shutdown,
                    ready_tx,
                )) {
                    if let Ok(mut g) = startup_err_c.lock() {
                        *g = Some(e.to_string());
                    }
                }
            })
            .map_err(|e| format!("无法启动后台守护线程: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            match ready_rx.try_recv() {
                Ok(Ok(handles)) => {
                    return Ok(Self {
                        config_path,
                        bind_display,
                        console_url,
                        allowed_port,
                        mode: DaemonMode::Embedded,
                        hot_update: Some(handles.hot_update),
                        shutdown: Some(shutdown),
                        thread: Mutex::new(Some(join)),
                    });
                }
                Ok(Err(e)) => {
                    // Another daemon instance may have come up simultaneously while we raced.
                    if probe_tcp_ready(connect_addr)
                        && mavltbackup::web::security::verify_desktop_handshake(
                            connect_addr,
                            &data_dir,
                        )
                        .is_ok()
                    {
                        shutdown.cancel();
                        return Ok(Self {
                            config_path,
                            bind_display,
                            console_url,
                            allowed_port,
                            mode: DaemonMode::External,
                            hot_update: None,
                            shutdown: None,
                            thread: Mutex::new(None),
                        });
                    }
                    shutdown.cancel();
                    join_with_timeout(join, Duration::from_secs(3));
                    return Err(format!("内嵌服务启动失败: {e}"));
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    if probe_tcp_ready(connect_addr)
                        && mavltbackup::web::security::verify_desktop_handshake(
                            connect_addr,
                            &data_dir,
                        )
                        .is_ok()
                    {
                        return Ok(Self {
                            config_path,
                            bind_display,
                            console_url,
                            allowed_port,
                            mode: DaemonMode::External,
                            hot_update: None,
                            shutdown: None,
                            thread: Mutex::new(None),
                        });
                    }
                    let detail = startup_err
                        .lock()
                        .ok()
                        .and_then(|g| g.clone())
                        .unwrap_or_else(|| "后台服务提前退出".into());
                    shutdown.cancel();
                    join_with_timeout(join, Duration::from_secs(3));
                    return Err(format!("内嵌服务未能就绪: {detail}"));
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            }
            if let Ok(g) = startup_err.lock() {
                if let Some(err) = g.as_ref() {
                    shutdown.cancel();
                    join_with_timeout(join, Duration::from_secs(3));
                    return Err(format!("内嵌服务启动失败: {err}"));
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        shutdown.cancel();
        join_with_timeout(join, Duration::from_secs(4));
        Err(format!(
            "等待本地控制台端口 {bind_display} 就绪超时（请检查端口是否被其他程序占用）"
        ))
    }

    pub fn shutdown_gracefully(&self) {
        if let Some(ref token) = self.shutdown {
            token.cancel();
        }
        if let Ok(mut guard) = self.thread.lock() {
            if let Some(handle) = guard.take() {
                join_with_timeout(handle, Duration::from_secs(6));
            }
        }
    }
}

fn join_with_timeout(handle: JoinHandle<()>, max_wait: Duration) {
    let deadline = Instant::now() + max_wait;
    while !handle.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(40));
    }
    if handle.is_finished() {
        let _ = handle.join();
    }
}

fn ensure_config_exists(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Ok(());
    }
    mavltbackup::write_starter_config(path, false)
        .map_err(|e| format!("初始化默认配置失败 {}: {e}", path.display()))
}

pub fn resolve_loopback_target(bind: &str) -> Result<(SocketAddr, String, String, u16), String> {
    let trimmed = bind.trim();
    let raw = if trimmed.is_empty() {
        "127.0.0.1:18790"
    } else {
        trimmed
    };
    let parsed: SocketAddr = raw
        .parse()
        .map_err(|e| format!("无效的 Web 监听地址 '{raw}': {e}"))?;
    let port = parsed.port();
    let connect_addr = match parsed {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => SocketAddr::from(([127, 0, 0, 1], port)),
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port))
        }
        other => other,
    };
    let (host_url, display) = match connect_addr {
        SocketAddr::V4(v4) => {
            let s = format!("{}:{}", v4.ip(), port);
            (format!("http://{s}/"), s)
        }
        SocketAddr::V6(v6) => {
            let s = format!("[{}]:{}", v6.ip(), port);
            (format!("http://{s}/"), s)
        }
    };
    Ok((connect_addr, host_url, display, port))
}

fn probe_tcp_ready(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(220)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_desktop_and_autostart_cli_args() {
        let normal = LaunchArgs::parse_from(["MarkBackup"]);
        assert_eq!(normal.config_path, None);
        assert!(!normal.start_minimized);

        let autostart =
            LaunchArgs::parse_from(["MarkBackup", "--config", "/tmp/mavlt/config.toml", "daemon"]);
        assert_eq!(
            autostart.config_path,
            Some(PathBuf::from("/tmp/mavlt/config.toml"))
        );
        assert!(autostart.start_minimized);

        let mini = LaunchArgs::parse_from(["MarkBackup", "--config=/tmp/a.toml", "--minimized"]);
        assert_eq!(mini.config_path, Some(PathBuf::from("/tmp/a.toml")));
        assert!(mini.start_minimized);
    }

    #[test]
    fn normalizes_wildcard_and_ipv6_bind_addresses() {
        let (_, url, disp, port) = resolve_loopback_target("127.0.0.1:18790").unwrap();
        assert_eq!(url, "http://127.0.0.1:18790/");
        assert_eq!(disp, "127.0.0.1:18790");
        assert_eq!(port, 18790);

        let (addr, url2, _, port2) = resolve_loopback_target("0.0.0.0:19999").unwrap();
        assert_eq!(addr.to_string(), "127.0.0.1:19999");
        assert_eq!(url2, "http://127.0.0.1:19999/");
        assert_eq!(port2, 19999);

        let (_, url3, _, port3) = resolve_loopback_target("[::1]:18790").unwrap();
        assert_eq!(url3, "http://[::1]:18790/");
        assert_eq!(port3, 18790);
    }
}
