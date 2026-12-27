//! Native desktop file-manager & path-picker adapters (macOS / Windows / Linux).
//!
//! Isolated inside `platform` so HTTP handlers never directly invoke OS GUI subprocesses.

use std::path::Path;

/// Opens a local directory or reveals a specific file in the OS file manager
/// without leaving zombie child processes behind.
pub fn open_in_file_manager(target: &Path, is_file: bool) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("open");
        if is_file {
            cmd.arg("-R");
        }
        cmd.arg(target);
        spawn_and_reap(cmd, "failed to open Finder")
    }
    #[cfg(target_os = "windows")]
    {
        let mut cmd = std::process::Command::new("explorer");
        if is_file {
            cmd.arg(format!("/select,{}", target.display()));
        } else {
            cmd.arg(target);
        }
        spawn_and_reap(cmd, "failed to open Explorer")
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let dir = if is_file {
            target.parent().unwrap_or(target)
        } else {
            target
        };
        let mut cmd = std::process::Command::new("xdg-open");
        cmd.arg(dir);
        spawn_and_reap(cmd, "failed to open file manager")
    }
}

/// Invokes the OS native directory/file picker dialog safely without shell/script interpolation.
pub fn pick_native_path(is_dir: bool, prompt: &str) -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let script = if is_dir {
            "on run argv\nactivate\nPOSIX path of (choose folder with prompt (item 1 of argv))\nend run"
        } else {
            "on run argv\nactivate\nPOSIX path of (choose file with prompt (item 1 of argv) with invisibles)\nend run"
        };
        let out = std::process::Command::new("osascript")
            .arg("-e")
            .arg(script)
            .arg("--")
            .arg(prompt)
            .output()
            .map_err(|e| format!("无法唤起系统文件选择器: {e}"))?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok((!s.is_empty()).then_some(s));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("-128") || stderr.to_lowercase().contains("cancel") {
            return Ok(None);
        }
        Err(stderr.trim().to_string())
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps = if is_dir {
            "Add-Type -AssemblyName System.Windows.Forms; $owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false; Opacity = 0 }; try { $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = $env:MAVLT_PICK_PROMPT; if($d.ShowDialog($owner) -eq 'OK'){ Write-Output $d.SelectedPath } } finally { $owner.Dispose() }"
        } else {
            "Add-Type -AssemblyName System.Windows.Forms; $owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false; Opacity = 0 }; try { $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = $env:MAVLT_PICK_PROMPT; if($d.ShowDialog($owner) -eq 'OK'){ Write-Output $d.FileName } } finally { $owner.Dispose() }"
        };
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", ps])
            .env("MAVLT_PICK_PROMPT", prompt)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("无法唤起系统文件选择器: {e}"))?;
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((!s.is_empty()).then_some(s))
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let mut cmd = std::process::Command::new("zenity");
        cmd.arg("--file-selection").arg(format!("--title={prompt}"));
        if is_dir {
            cmd.arg("--directory");
        }
        let out = cmd
            .output()
            .map_err(|e| format!("当前系统未安装 zenity 文件选择器: {e}"))?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok((!s.is_empty()).then_some(s));
        }
        Ok(None)
    }
}

fn spawn_and_reap(mut cmd: std::process::Command, err_label: &str) -> Result<(), String> {
    let mut child = cmd.spawn().map_err(|e| format!("{err_label}: {e}"))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}
