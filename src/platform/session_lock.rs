use std::sync::Arc;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use tracing::info;
use tracing::warn;

/// OS-level lock, sleep, screen-saver, or user-switch events that immediately invalidate
/// all active Web console sessions, challenges, and step-up tokens on the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemLockEvent {
    ScreenLocked,
    ScreenSaverStarted,
    SystemWillSleep,
    SystemDidWake,
    UserSessionSwitched,
    DisplaySleep,
}

impl SystemLockEvent {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ScreenLocked => "screen_locked",
            Self::ScreenSaverStarted => "screen_saver",
            Self::SystemWillSleep => "system_sleep",
            Self::SystemDidWake => "system_wake",
            Self::UserSessionSwitched => "user_switched",
            Self::DisplaySleep => "display_sleep",
        }
    }

    pub fn from_macos_code(code: i32) -> Option<Self> {
        match code {
            1 => Some(Self::ScreenLocked),
            2 => Some(Self::ScreenSaverStarted),
            3 => Some(Self::SystemWillSleep),
            4 => Some(Self::SystemDidWake),
            5 => Some(Self::UserSessionSwitched),
            6 => Some(Self::DisplaySleep),
            _ => None,
        }
    }
}

pub type LockEventCallback = Arc<dyn Fn(SystemLockEvent) + Send + Sync>;

/// RAII handle for the active OS session-lock monitor. Dropping stops the native observer cleanly.
pub struct SystemLockMonitor {
    native_active: bool,
    description: &'static str,
    #[cfg(target_os = "macos")]
    macos_handle: *mut std::ffi::c_void,
    #[cfg(target_os = "macos")]
    macos_ctx: *mut LockEventCallback,
    #[cfg(target_os = "linux")]
    linux_stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

// Safety: `macos_handle` & `macos_ctx` are owned solely by `SystemLockMonitor` and released on Drop.
unsafe impl Send for SystemLockMonitor {}
unsafe impl Sync for SystemLockMonitor {}

impl SystemLockMonitor {
    pub fn native_active(&self) -> bool {
        self.native_active
    }

    pub fn description(&self) -> &'static str {
        self.description
    }
}

#[cfg(target_os = "macos")]
mod macos_ffi {
    use super::*;
    use std::ffi::c_void;

    type NativeCb = extern "C" fn(event_code: i32, ctx: *mut c_void);

    extern "C" {
        fn mavlt_macos_start_lock_observer(cb: NativeCb, ctx: *mut c_void) -> *mut c_void;
        fn mavlt_macos_stop_lock_observer(handle: *mut c_void);
    }

    extern "C" fn on_native_event(event_code: i32, ctx: *mut c_void) {
        if ctx.is_null() {
            return;
        }
        let Some(ev) = SystemLockEvent::from_macos_code(event_code) else {
            return;
        };
        // SAFETY: `ctx` is a live `Box<LockEventCallback>` owned by `SystemLockMonitor`, and
        // `mavlt_macos_stop_lock_observer` holds `_cbLock` and joins the observer thread before
        // `stop()` reclaims `ctx`.
        let cb = unsafe { &*(ctx as *const LockEventCallback) };
        cb(ev);
    }

    pub fn start(callback: LockEventCallback) -> SystemLockMonitor {
        let boxed = Box::new(callback);
        let ctx_ptr = Box::into_raw(boxed);
        // SAFETY: `on_native_event` and `ctx_ptr` remain valid until `stop()` joins the observer.
        let handle =
            unsafe { mavlt_macos_start_lock_observer(on_native_event, ctx_ptr as *mut c_void) };
        if handle.is_null() {
            // SAFETY: Startup failed, so no native thread retains `ctx_ptr`; reclaim immediately.
            unsafe {
                let _ = Box::from_raw(ctx_ptr);
            }
            warn!("macOS native system lock observer failed to start; using conservative clock-skew & browser-visibility fallback");
            return SystemLockMonitor {
                native_active: false,
                description: "fallback_only",
                macos_handle: std::ptr::null_mut(),
                macos_ctx: std::ptr::null_mut(),
            };
        }
        info!("macOS native system lock/sleep/user-switch observer active (NSDistributedNotificationCenter + NSWorkspace)");
        SystemLockMonitor {
            native_active: true,
            description: "macos_nsworkspace_distributed_notifications",
            macos_handle: handle,
            macos_ctx: ctx_ptr,
        }
    }

    pub fn stop(monitor: &mut SystemLockMonitor) {
        if !monitor.macos_handle.is_null() {
            // SAFETY: `macos_handle` was allocated by `mavlt_macos_start_lock_observer` and is
            // stopped exactly once here. `mavlt_macos_stop_lock_observer` acquires `_cbLock` and
            // waits for the observer thread to tear down all notification blocks before returning,
            // guaranteeing no callback can access `macos_ctx` after this call returns.
            unsafe {
                mavlt_macos_stop_lock_observer(monitor.macos_handle);
            }
            monitor.macos_handle = std::ptr::null_mut();
        }
        if !monitor.macos_ctx.is_null() {
            // SAFETY: The native observer has already synchronously stopped and cleared `_userCtx`.
            unsafe {
                let _ = Box::from_raw(monitor.macos_ctx);
            }
            monitor.macos_ctx = std::ptr::null_mut();
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_monitor {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};

    pub fn start(callback: LockEventCallback) -> SystemLockMonitor {
        let spawn = Command::new("gdbus")
            .args(["monitor", "--system", "--dest", "org.freedesktop.login1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = spawn else {
            warn!("Linux systemd-logind D-Bus monitor unavailable (gdbus not found); using conservative fallback");
            return SystemLockMonitor {
                native_active: false,
                description: "linux_fallback_only",
                linux_stop: None,
            };
        };
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = stop_flag.clone();
        if let Some(stdout) = child.stdout.take() {
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    if stop_clone.load(Ordering::Relaxed) {
                        break;
                    }
                    if line.contains(".Lock (") || line.contains("'LockedHint': <true>") {
                        callback(SystemLockEvent::ScreenLocked);
                    } else if line.contains("PrepareForSleep (true") {
                        callback(SystemLockEvent::SystemWillSleep);
                    } else if line.contains("PrepareForSleep (false") {
                        callback(SystemLockEvent::SystemDidWake);
                    } else if line.contains("'ActiveSession':") {
                        callback(SystemLockEvent::UserSessionSwitched);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
            });
        }
        info!("Linux systemd-logind D-Bus lock/sleep observer started (best-effort; requires desktop/logind session)");
        SystemLockMonitor {
            native_active: true,
            description: "linux_logind_gdbus",
            linux_stop: Some(stop_flag),
        }
    }
}

pub fn start_system_lock_monitor(callback: LockEventCallback) -> SystemLockMonitor {
    #[cfg(target_os = "macos")]
    {
        macos_ffi::start(callback)
    }
    #[cfg(target_os = "linux")]
    {
        linux_monitor::start(callback)
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "linux")))]
    {
        let _ = callback;
        warn!("Native OS lock-screen monitor not implemented on this platform; using conservative browser-visibility, idle timeout, and clock-skew revocation");
        SystemLockMonitor {
            native_active: false,
            description: "conservative_fallback_only",
        }
    }
}

impl Drop for SystemLockMonitor {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            macos_ffi::stop(self);
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(ref f) = self.linux_stop {
                f.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_macos_event_code_mapping() {
        assert_eq!(
            SystemLockEvent::from_macos_code(1),
            Some(SystemLockEvent::ScreenLocked)
        );
        assert_eq!(
            SystemLockEvent::from_macos_code(3),
            Some(SystemLockEvent::SystemWillSleep)
        );
        assert_eq!(
            SystemLockEvent::from_macos_code(5),
            Some(SystemLockEvent::UserSessionSwitched)
        );
        assert_eq!(SystemLockEvent::from_macos_code(99), None);
    }
}
