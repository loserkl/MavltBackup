//! Windows PowerShell-backed filesystem utilities for managed Windows OpenSSH servers
//! (drive enumeration, SHA-256/dir-size stat, tail, find, grep, copy/move, safe Zip archive/extract, scripts, terminal).

use super::*;
use crate::common::remote_path::RemoteOs;
use crate::common::windows_path::{
    format_windows_display_path, guard_windows_destructive_path, guard_windows_sensitive_read_path,
    join_windows_path, normalize_windows_path, parent_windows_path, powershell_single_quote,
    to_windows_native_path, validate_windows_entry_name, validate_windows_zip_members,
    windows_path_basename,
};
use crate::security::windows_exec_guard::{
    audit_dangerous_windows_ops_command_with_options, audit_dangerous_windows_script_with_options,
    build_safe_windows_subdir_exec_invocation,
};

#[derive(Debug, Clone, Serialize)]
pub struct WindowsDriveInfo {
    pub letter: String,
    pub path: String,
    pub display_path: String,
    pub label: String,
    pub drive_type: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub use_pct: u32,
}

/// Enumerates local/network filesystem drives on a Windows server via PowerShell CIM.
pub async fn list_windows_drives(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<Vec<WindowsDriveInfo>> {
    let ps = r#"
Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue | Where-Object { $_.DriveType -in 2,3,4 } | ForEach-Object {
    $dt = switch ($_.DriveType) { 2 { 'Removable' } 3 { 'Local' } 4 { 'Network' } default { 'Other' } }
    $sz = if ($_.Size) { [uint64]$_.Size } else { 0 }
    $fr = if ($_.FreeSpace) { [uint64]$_.FreeSpace } else { 0 }
    $lb = if ($_.VolumeName) { ($_.VolumeName -replace '[\r\n\|]', ' ').Trim() } else { '' }
    Write-Output "$($_.DeviceID)|$lb|$dt|$sz|$fr"
}
"#;
    let res = conn
        .exec_powershell(ps, Duration::from_secs(12), cancel)
        .await?;
    let mut drives = Vec::new();
    for line in res.stdout.lines() {
        let p: Vec<&str> = line.splitn(5, '|').collect();
        if p.len() < 5 {
            continue;
        }
        let dev = p[0].trim();
        let bytes = dev.as_bytes();
        if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
            continue;
        }
        let letter = (bytes[0] as char).to_ascii_uppercase().to_string();
        let path = format!("/{letter}:/");
        let display_path = format!("{letter}:\\");
        let label = p[1].trim().to_string();
        let drive_type = p[2].trim().to_string();
        let total_bytes = p[3].trim().parse::<u64>().unwrap_or(0);
        let free_bytes = p[4].trim().parse::<u64>().unwrap_or(0).min(total_bytes);
        let used_bytes = total_bytes.saturating_sub(free_bytes);
        let use_pct = if total_bytes > 0 {
            ((used_bytes as f64 / total_bytes as f64) * 100.0).round() as u32
        } else {
            0
        };
        drives.push(WindowsDriveInfo {
            letter,
            path,
            display_path,
            label,
            drive_type,
            total_bytes,
            free_bytes,
            used_bytes,
            use_pct,
        });
    }
    drives.sort_by(|a, b| a.letter.cmp(&b.letter));
    Ok(drives)
}

fn format_human_bytes_win(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes}B")
    } else {
        format!("{val:.1}{}", UNITS[idx])
    }
}

/// Returns file/folder Properties metadata on Windows, with optional PowerShell SHA-256 or directory size.
pub async fn stat_entry_detail_windows(
    conn: &ConnectedSftp,
    raw_path: &str,
    compute_extra: bool,
    cancel: &CancellationToken,
) -> Result<RemoteStatDetail> {
    let canonical =
        resolve_dot_path_for_os(&conn.sftp, RemoteOs::Windows, raw_path, conn.io_timeout).await?;
    if canonical == "/" {
        return Ok(RemoteStatDetail {
            name: "此电脑 (/)".into(),
            path: "/".into(),
            is_dir: true,
            is_file: false,
            is_symlink: false,
            symlink_target: None,
            size: 0,
            dir_size_human: None,
            sha256: None,
            mtime: 0,
            atime: 0,
            permissions: None,
            mode_octal: "—".into(),
            mode_rwx: "---------".into(),
            uid: None,
            gid: None,
        });
    }
    let lmeta = timeout(conn.io_timeout, conn.sftp.symlink_metadata(&canonical))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out stating '{canonical}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("cannot stat '{canonical}': {e}")))?;
    let ft = lmeta.file_type();
    let is_symlink = ft.is_symlink();
    let symlink_target = if is_symlink {
        timeout(conn.io_timeout, conn.sftp.read_link(&canonical))
            .await
            .ok()
            .and_then(|r| r.ok())
    } else {
        None
    };

    let meta = if is_symlink {
        timeout(conn.io_timeout, conn.sftp.metadata(&canonical))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(lmeta)
    } else {
        lmeta
    };
    let is_dir = meta.file_type().is_dir();
    let is_file = meta.file_type().is_file();
    let name = windows_path_basename(&canonical);

    let mut sha256 = None;
    let mut dir_size_human = None;
    if compute_extra {
        if let Ok(native) = to_windows_native_path(&canonical) {
            let q = powershell_single_quote(&native);
            if is_file && guard_windows_sensitive_read_path(&canonical).is_ok() {
                let ps = format!("(Get-FileHash -LiteralPath {q} -Algorithm SHA256).Hash");
                if let Ok(r) = conn
                    .exec_powershell(&ps, Duration::from_secs(20), cancel)
                    .await
                {
                    let h = r.stdout.trim();
                    if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) {
                        sha256 = Some(h.to_ascii_lowercase());
                    }
                }
            } else if is_dir {
                let ps = format!(
                    "$sum = (Get-ChildItem -LiteralPath {q} -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum; if ($null -eq $sum) {{ 0 }} else {{ [uint64]$sum }}"
                );
                if let Ok(r) = conn
                    .exec_powershell(&ps, Duration::from_secs(20), cancel)
                    .await
                {
                    if let Ok(bytes) = r.stdout.trim().parse::<u64>() {
                        dir_size_human = Some(format_human_bytes_win(bytes));
                    }
                }
            }
        }
    }

    Ok(RemoteStatDetail {
        name,
        path: canonical,
        is_dir,
        is_file,
        is_symlink,
        symlink_target,
        size: meta.len(),
        dir_size_human,
        sha256,
        mtime: meta.mtime.unwrap_or(0) as i64,
        atime: meta.atime.unwrap_or(0) as i64,
        permissions: None,
        mode_octal: "—".into(),
        mode_rwx: "---------".into(),
        uid: None,
        gid: None,
    })
}

/// Safely reads the last N lines of a remote Windows text/log file via PowerShell `Get-Content -Tail`.
pub async fn tail_remote_file_windows(
    conn: &ConnectedSftp,
    raw_path: &str,
    lines: usize,
    cancel: &CancellationToken,
) -> Result<RemoteTailResult> {
    let path = normalize_windows_path(raw_path)?;
    if path == "." || path == "/" {
        return Err(MavltBackupError::Validation(
            "cannot tail a directory".into(),
        ));
    }
    guard_windows_sensitive_read_path(&path)?;
    let meta = timeout(conn.io_timeout, conn.sftp.metadata(&path))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out stating '{path}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("cannot stat '{path}': {e}")))?;
    if meta.file_type().is_dir() {
        return Err(MavltBackupError::Validation(format!(
            "'{path}' is a directory"
        )));
    }
    let n = lines.clamp(10, 1000);
    let native = to_windows_native_path(&path)?;
    let q = powershell_single_quote(&native);
    let ps = format!(
        "Get-Content -LiteralPath {q} -Tail {n} -ErrorAction Stop | ForEach-Object {{ Write-Output $_ }}"
    );
    let res = conn
        .exec_powershell_with_cap(&ps, Duration::from_secs(15), MAX_TAIL_CAPTURE_BYTES, cancel)
        .await?;
    if res.exit_code != 0 && res.stdout.is_empty() {
        return Err(MavltBackupError::RemoteExec(format!(
            "tail failed (exit {}): {}",
            res.exit_code,
            redact_exec_output(res.stderr.trim())
        )));
    }
    Ok(RemoteTailResult {
        path,
        lines_requested: n,
        content: redact_exec_output(&res.stdout),
        size: meta.len(),
        mtime: meta.mtime.unwrap_or(0) as i64,
    })
}

/// Recursively searches for files/folders matching `query` under `base_path` on Windows.
pub async fn find_remote_files_windows(
    conn: &ConnectedSftp,
    raw_base: &str,
    query: &str,
    max_depth: usize,
    cancel: &CancellationToken,
) -> Result<Vec<RemoteFindItem>> {
    let canonical =
        resolve_dot_path_for_os(&conn.sftp, RemoteOs::Windows, raw_base, conn.io_timeout).await?;
    if canonical == "/" {
        return Err(MavltBackupError::Validation(
            "请先进入具体盘符（例如 C:\\ 或 D:\\）再执行文件名检索".into(),
        ));
    }
    let q_clean = query.trim();
    if q_clean.is_empty() || q_clean.len() > 120 {
        return Err(MavltBackupError::Validation(
            "search query must be 1..=120 chars".into(),
        ));
    }
    if q_clean
        .bytes()
        .any(|b| b == 0 || b == b'/' || b == b'\\' || b == b'\n' || b == b'\r')
    {
        return Err(MavltBackupError::Security(
            "search query cannot contain path separators or NUL bytes".into(),
        ));
    }
    let depth = max_depth.clamp(1, 6);
    let native = to_windows_native_path(&canonical)?;
    let ps = format!(
        "$base = {base}; $needle = {needle}; \
         $count = 0; \
         Get-ChildItem -LiteralPath $base -Recurse -Depth {depth} -ErrorAction SilentlyContinue | ForEach-Object {{ \
             if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) {{ return }} \
             if ($_.Name.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {{ \
                 $kind = if ($_.PSIsContainer) {{ 'D' }} else {{ 'F' }}; \
                 $sz = if ($_.PSIsContainer) {{ 0 }} else {{ [uint64]$_.Length }}; \
                 Write-Output \"$kind`t$sz`t$($_.FullName)\"; \
                 $count++; if ($count -ge 120) {{ break }} \
             }} \
         }}",
        base = powershell_single_quote(&native),
        needle = powershell_single_quote(q_clean),
    );
    let res = conn
        .exec_powershell(&ps, Duration::from_secs(20), cancel)
        .await?;
    let mut items = Vec::new();
    for line in res.stdout.lines() {
        let parts: Vec<&str> = line.splitn(3, '\t').collect();
        if parts.len() != 3 {
            continue;
        }
        let is_dir = parts[0] == "D";
        let size = parts[1].trim().parse::<u64>().unwrap_or(0);
        let Ok(p) = normalize_windows_path(parts[2].trim()) else {
            continue;
        };
        let name = windows_path_basename(&p);
        items.push(RemoteFindItem {
            path: p,
            name,
            is_dir,
            size,
        });
    }
    items.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.path.cmp(&b.path)));
    Ok(items)
}

/// Searches text content across files under `base_path` on Windows using `Select-String -SimpleMatch`.
pub async fn grep_remote_files_windows(
    conn: &ConnectedSftp,
    raw_base: &str,
    query: &str,
    cancel: &CancellationToken,
) -> Result<Vec<RemoteGrepMatch>> {
    let canonical =
        resolve_dot_path_for_os(&conn.sftp, RemoteOs::Windows, raw_base, conn.io_timeout).await?;
    if canonical == "/" || (canonical.len() == 4 && canonical.ends_with(":/")) {
        return Err(MavltBackupError::Validation(
            "请先进入具体业务目录再执行全文内容检索（不支持直接对盘符根目录全盘 grep）".into(),
        ));
    }
    guard_windows_sensitive_read_path(&canonical)?;
    let q_clean = query.trim();
    if q_clean.is_empty() || q_clean.len() > 120 {
        return Err(MavltBackupError::Validation(
            "search query must be 1..=120 chars".into(),
        ));
    }
    if q_clean.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(MavltBackupError::Security(
            "grep query cannot contain NUL or newline characters".into(),
        ));
    }
    let native = to_windows_native_path(&canonical)?;
    let ps = format!(
        "$base = {base}; $needle = {needle}; $hits = 0; \
         Get-ChildItem -LiteralPath $base -Recurse -Depth 8 -File -ErrorAction SilentlyContinue | Where-Object {{ \
             -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and \
             $_.Length -le 8388608 -and \
             $_.FullName -notmatch '\\\\(\\.git|node_modules|target)\\\\' \
         }} | ForEach-Object {{ \
             if ($hits -ge 100) {{ return }} \
             $f = $_.FullName; \
             $m = Select-String -LiteralPath $f -Pattern $needle -SimpleMatch -ErrorAction SilentlyContinue | Select-Object -First 5; \
             foreach ($x in $m) {{ \
                 $ln = ($x.Line -replace '[\r\n\t]+', ' ').Trim(); \
                 Write-Output \"$f`t$($x.LineNumber)`t$ln\"; \
                 $hits++; if ($hits -ge 100) {{ break }} \
             }} \
         }}",
        base = powershell_single_quote(&native),
        needle = powershell_single_quote(q_clean),
    );
    let res = conn
        .exec_powershell(&ps, Duration::from_secs(20), cancel)
        .await?;
    let mut matches = Vec::new();
    for line in res.stdout.lines() {
        let parts: Vec<&str> = line.splitn(3, '\t').collect();
        if parts.len() != 3 {
            continue;
        }
        let Ok(path) = normalize_windows_path(parts[0].trim()) else {
            continue;
        };
        if guard_windows_sensitive_read_path(&path).is_err() {
            continue;
        }
        let Ok(line_num) = parts[1].trim().parse::<usize>() else {
            continue;
        };
        let redacted = redact_exec_output(parts[2].trim());
        let snippet: String = redacted.chars().take(180).collect();
        matches.push(RemoteGrepMatch {
            path,
            line_num,
            snippet,
        });
    }
    Ok(matches)
}

async fn resolve_non_conflicting_win_dest(
    sftp: &SftpSession,
    dest_dir: &str,
    orig_name: &str,
    io_timeout: Duration,
) -> String {
    let direct = join_windows_path(dest_dir, orig_name);
    if timeout(io_timeout, sftp.symlink_metadata(&direct))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        return direct;
    }
    let (stem, ext) = match orig_name.rfind('.') {
        Some(idx) if idx > 0 => (&orig_name[..idx], &orig_name[idx..]),
        _ => (orig_name, ""),
    };
    for i in 1..=50 {
        let suffix = if i == 1 {
            format!("{stem}_copy{ext}")
        } else {
            format!("{stem}_copy_{i}{ext}")
        };
        let cand = join_windows_path(dest_dir, &suffix);
        if timeout(io_timeout, sftp.symlink_metadata(&cand))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return cand;
        }
    }
    let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
    join_windows_path(dest_dir, &format!("{stem}_copy_{short}{ext}"))
}

fn is_win_same_or_descendant(parent: &str, candidate: &str) -> bool {
    let p = parent.to_ascii_lowercase();
    let c = candidate.to_ascii_lowercase();
    c == p || c.starts_with(&format!("{}/", p.trim_end_matches('/')))
}

/// Server-side batch Copy on Windows (`Copy-Item -Recurse`) with auto-conflict renaming.
pub async fn copy_entries_windows(
    conn: &ConnectedSftp,
    sources: &[String],
    dest_dir_raw: &str,
    cancel: &CancellationToken,
) -> Result<BatchOpResult> {
    if sources.is_empty() || sources.len() > 50 {
        return Err(MavltBackupError::Validation(
            "copy requires 1..=50 source paths".into(),
        ));
    }
    let dest_canonical =
        resolve_dot_path_for_os(&conn.sftp, RemoteOs::Windows, dest_dir_raw, conn.io_timeout)
            .await?;
    if dest_canonical == "/" {
        return Err(MavltBackupError::Validation(
            "不能复制到虚拟根目录 `/`，请先选择具体盘符目录".into(),
        ));
    }

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for raw_src in sources {
        let src = match normalize_windows_path(raw_src) {
            Ok(p) => p,
            Err(e) => {
                failed.push(BatchOpError {
                    path: raw_src.clone(),
                    error: e.to_string(),
                });
                continue;
            }
        };
        if let Err(e) = guard_windows_sensitive_read_path(&src) {
            failed.push(BatchOpError {
                path: src,
                error: e.to_string(),
            });
            continue;
        }
        if is_win_same_or_descendant(&src, &dest_canonical) {
            failed.push(BatchOpError {
                path: src,
                error: "不能将文件夹复制到其自身子目录内".into(),
            });
            continue;
        }
        let name = windows_path_basename(&src);
        let dst =
            resolve_non_conflicting_win_dest(&conn.sftp, &dest_canonical, &name, conn.io_timeout)
                .await;
        let (Ok(src_nat), Ok(dst_nat)) =
            (to_windows_native_path(&src), to_windows_native_path(&dst))
        else {
            failed.push(BatchOpError {
                path: src,
                error: "无效的 Windows 源或目标路径".into(),
            });
            continue;
        };
        let ps = format!(
            "Copy-Item -LiteralPath {} -Destination {} -Recurse -ErrorAction Stop",
            powershell_single_quote(&src_nat),
            powershell_single_quote(&dst_nat),
        );
        match conn
            .exec_powershell(&ps, Duration::from_secs(60), cancel)
            .await
        {
            Ok(r) if r.exit_code == 0 => succeeded.push(dst),
            Ok(r) => failed.push(BatchOpError {
                path: src,
                error: format!(
                    "Copy-Item exited {}: {}",
                    r.exit_code,
                    redact_exec_output(r.stderr.trim())
                ),
            }),
            Err(e) => failed.push(BatchOpError {
                path: src,
                error: e.to_string(),
            }),
        }
    }
    Ok(BatchOpResult { succeeded, failed })
}

/// Server-side batch Move on Windows (fast SFTP `rename` within same drive, PowerShell `Move-Item` across drives).
pub async fn move_entries_windows(
    conn: &ConnectedSftp,
    sources: &[String],
    dest_dir_raw: &str,
    cancel: &CancellationToken,
) -> Result<BatchOpResult> {
    if sources.is_empty() || sources.len() > 50 {
        return Err(MavltBackupError::Validation(
            "move requires 1..=50 source paths".into(),
        ));
    }
    let dest_canonical =
        resolve_dot_path_for_os(&conn.sftp, RemoteOs::Windows, dest_dir_raw, conn.io_timeout)
            .await?;
    if dest_canonical == "/" {
        return Err(MavltBackupError::Validation(
            "不能移动到虚拟根目录 `/`，请先选择具体盘符目录".into(),
        ));
    }

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for raw_src in sources {
        let src = match normalize_windows_path(raw_src) {
            Ok(p) => p,
            Err(e) => {
                failed.push(BatchOpError {
                    path: raw_src.clone(),
                    error: e.to_string(),
                });
                continue;
            }
        };
        if let Err(e) = guard_windows_destructive_path(&src) {
            failed.push(BatchOpError {
                path: src,
                error: e.to_string(),
            });
            continue;
        }
        if is_win_same_or_descendant(&src, &dest_canonical) {
            failed.push(BatchOpError {
                path: src,
                error: "不能将文件夹移动到其自身子目录内".into(),
            });
            continue;
        }
        let name = windows_path_basename(&src);
        let dst = join_windows_path(&dest_canonical, &name);
        if dst.eq_ignore_ascii_case(&src) {
            succeeded.push(dst);
            continue;
        }
        if timeout(conn.io_timeout, conn.sftp.symlink_metadata(&dst))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some()
        {
            failed.push(BatchOpError {
                path: src,
                error: format!("目标目录已存在同名项 '{name}'，为防止覆盖已跳过"),
            });
            continue;
        }
        let same_drive = src.get(..3).map(|s| s.to_ascii_uppercase())
            == dst.get(..3).map(|s| s.to_ascii_uppercase());
        if same_drive {
            match timeout(conn.io_timeout, conn.sftp.rename(&src, &dst)).await {
                Ok(Ok(())) => succeeded.push(dst),
                Ok(Err(e)) => failed.push(BatchOpError {
                    path: src,
                    error: format!("rename failed: {e}"),
                }),
                Err(_) => failed.push(BatchOpError {
                    path: src,
                    error: "timed out moving entry".into(),
                }),
            }
        } else {
            let (Ok(src_nat), Ok(dst_nat)) =
                (to_windows_native_path(&src), to_windows_native_path(&dst))
            else {
                failed.push(BatchOpError {
                    path: src,
                    error: "无效的跨盘符移动路径".into(),
                });
                continue;
            };
            let ps = format!(
                "Move-Item -LiteralPath {} -Destination {} -ErrorAction Stop",
                powershell_single_quote(&src_nat),
                powershell_single_quote(&dst_nat),
            );
            match conn
                .exec_powershell(&ps, Duration::from_secs(60), cancel)
                .await
            {
                Ok(r) if r.exit_code == 0 => succeeded.push(dst),
                Ok(r) => failed.push(BatchOpError {
                    path: src,
                    error: format!(
                        "跨盘移动失败 (exit {}): {}",
                        r.exit_code,
                        redact_exec_output(r.stderr.trim())
                    ),
                }),
                Err(e) => failed.push(BatchOpError {
                    path: src,
                    error: e.to_string(),
                }),
            }
        }
    }
    Ok(BatchOpResult { succeeded, failed })
}

/// Creates a `.zip` archive on Windows from 1..=50 selected entries in `parent_dir`.
pub async fn archive_entries_windows(
    conn: &ConnectedSftp,
    parent_dir_raw: &str,
    names: &[String],
    archive_name_raw: &str,
    cancel: &CancellationToken,
) -> Result<String> {
    if names.is_empty() || names.len() > 50 {
        return Err(MavltBackupError::Validation(
            "archive requires 1..=50 entries".into(),
        ));
    }
    let parent_dir = resolve_dot_path_for_os(
        &conn.sftp,
        RemoteOs::Windows,
        parent_dir_raw,
        conn.io_timeout,
    )
    .await?;
    if parent_dir == "/" {
        return Err(MavltBackupError::Validation(
            "不能在虚拟根目录 `/` 下打包压缩".into(),
        ));
    }
    let mut arch_name = validate_windows_entry_name(archive_name_raw)?;
    if !arch_name.to_ascii_lowercase().ends_with(".zip") {
        arch_name.push_str(".zip");
    }
    let out_path = join_windows_path(&parent_dir, &arch_name);
    if timeout(conn.io_timeout, conn.sftp.symlink_metadata(&out_path))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some()
    {
        return Err(MavltBackupError::Validation(format!(
            "归档文件 '{arch_name}' 已存在，请换一个名称以避免覆盖原文件"
        )));
    }

    let mut clean_native_srcs = Vec::with_capacity(names.len());
    for n in names {
        let valid = validate_windows_entry_name(n)?;
        let full = join_windows_path(&parent_dir, &valid);
        guard_windows_sensitive_read_path(&full)?;
        clean_native_srcs.push(powershell_single_quote(&to_windows_native_path(&full)?));
    }
    let out_native = to_windows_native_path(&out_path)?;
    let ps = format!(
        "Compress-Archive -LiteralPath @({}) -DestinationPath {} -CompressionLevel Optimal -ErrorAction Stop",
        clean_native_srcs.join(", "),
        powershell_single_quote(&out_native),
    );
    let res = conn
        .exec_powershell(&ps, Duration::from_secs(120), cancel)
        .await?;
    if res.exit_code != 0 {
        return Err(MavltBackupError::RemoteExec(format!(
            "Windows Zip 压缩失败 (exit {}): {}",
            res.exit_code,
            redact_exec_output(res.stderr.trim())
        )));
    }
    Ok(out_path)
}

/// Safely extracts a `.zip` archive on Windows after strict Zip-Slip, drive-path, reserved-name,
/// and symlink-attribute inspection via .NET `System.IO.Compression.ZipFile`.
pub async fn extract_archive_windows(
    conn: &ConnectedSftp,
    raw_archive_path: &str,
    dest_dir_raw: Option<&str>,
    cancel: &CancellationToken,
) -> Result<(String, usize)> {
    let arch_path = normalize_windows_path(raw_archive_path)?;
    guard_windows_sensitive_read_path(&arch_path)?;
    let lower = arch_path.to_ascii_lowercase();
    if !lower.ends_with(".zip") {
        return Err(MavltBackupError::Validation(
            "Windows 服务器目前仅支持在线解压 .zip 归档格式".into(),
        ));
    }

    let dest_dir = match dest_dir_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => normalize_windows_path(d)?,
        None => {
            let parent = parent_windows_path(&arch_path).unwrap_or_else(|| "/".into());
            let fname = windows_path_basename(&arch_path);
            let stem = if fname.len() > 4 && fname[fname.len() - 4..].eq_ignore_ascii_case(".zip") {
                &fname[..fname.len() - 4]
            } else {
                "extracted"
            };
            resolve_non_conflicting_win_dest(&conn.sftp, &parent, stem, conn.io_timeout).await
        }
    };
    guard_windows_destructive_path(&dest_dir)?;

    let arch_native = to_windows_native_path(&arch_path)?;
    let dest_native = to_windows_native_path(&dest_dir)?;

    // Step 1: Inspect EVERY archive entry before extracting
    let inspect_ps = format!(
        "Add-Type -AssemblyName System.IO.Compression.FileSystem; \
         $z = [System.IO.Compression.ZipFile]::OpenRead({}); \
         try {{ \
             foreach ($e in $z.Entries) {{ \
                 $unixMode = ($e.ExternalAttributes -shr 16) -band 0xF000; \
                 if ($unixMode -eq 0xA000) {{ throw 'SYMLINK_DETECTED' }} \
                 Write-Output $e.FullName; \
             }} \
         }} finally {{ $z.Dispose() }}",
        powershell_single_quote(&arch_native),
    );
    let inspect_res = conn
        .exec_powershell_with_cap(
            &inspect_ps,
            Duration::from_secs(20),
            MAX_ARCHIVE_INSPECT_BYTES,
            cancel,
        )
        .await?;
    if inspect_res.exit_code != 0 {
        if inspect_res.stderr.contains("SYMLINK_DETECTED") {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：Zip 归档包含符号链接条目，禁止在线解压".into(),
            ));
        }
        return Err(MavltBackupError::RemoteExec(format!(
            "解压前校验归档失败：{}",
            redact_exec_output(inspect_res.stderr.trim())
        )));
    }
    if inspect_res.stdout_truncated {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：压缩包文件列表超过 2 MiB 校验上限，无法完成完整 Zip-Slip 检查".into(),
        ));
    }
    let member_count = validate_windows_zip_members(&inspect_res.stdout)?;

    // Step 2: Extract entry-by-entry while re-verifying resolved canonical path stays inside dest_dir
    let extract_ps = format!(
        "Add-Type -AssemblyName System.IO.Compression.FileSystem; \
         $dest = [System.IO.Path]::GetFullPath({}); \
         [System.IO.Directory]::CreateDirectory($dest) | Out-Null; \
         $destPrefix = if ($dest.EndsWith('\\')) {{ $dest }} else {{ $dest + '\\' }}; \
         $z = [System.IO.Compression.ZipFile]::OpenRead({}); \
         try {{ \
             foreach ($e in $z.Entries) {{ \
                 $target = [System.IO.Path]::GetFullPath((Join-Path $dest $e.FullName)); \
                 if (-not $target.StartsWith($destPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {{ \
                     throw \"Zip-Slip blocked: $($e.FullName)\" \
                 }} \
                 if ($e.FullName.EndsWith('/') -or $e.FullName.EndsWith('\\')) {{ \
                     [System.IO.Directory]::CreateDirectory($target) | Out-Null; \
                 }} else {{ \
                     $pdir = [System.IO.Path]::GetDirectoryName($target); \
                     if ($pdir) {{ [System.IO.Directory]::CreateDirectory($pdir) | Out-Null }} \
                     if (-not (Test-Path -LiteralPath $target)) {{ \
                         [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $target, $false) \
                     }} \
                 }} \
             }} \
         }} finally {{ $z.Dispose() }}",
        powershell_single_quote(&dest_native),
        powershell_single_quote(&arch_native),
    );
    let ex_res = conn
        .exec_powershell(&extract_ps, Duration::from_secs(120), cancel)
        .await?;
    if ex_res.exit_code != 0 {
        return Err(MavltBackupError::RemoteExec(format!(
            "Windows 解压失败 (exit {}): {}",
            ex_res.exit_code,
            redact_exec_output(ex_res.stderr.trim())
        )));
    }
    Ok((dest_dir, member_count))
}

/// Builds a streaming `.tar.gz` command using Windows 10/Server 2019+ built-in `tar.exe` (bsdtar).
pub fn build_windows_streaming_tar_cmd(
    parent_dir_raw: &str,
    names: &[String],
) -> Result<(String, Option<Vec<u8>>, String)> {
    if names.is_empty() || names.len() > 50 {
        return Err(MavltBackupError::Validation(
            "archive download requires 1..=50 entries".into(),
        ));
    }
    let parent_dir = normalize_windows_path(parent_dir_raw)?;
    if parent_dir == "/" {
        return Err(MavltBackupError::Validation(
            "不支持直接打包下载整个 Windows 虚拟根目录 `/`".into(),
        ));
    }
    let mut clean_names = Vec::with_capacity(names.len());
    for n in names {
        let valid = validate_windows_entry_name(n)?;
        let joined = join_windows_path(&parent_dir, &valid);
        guard_windows_sensitive_read_path(&joined)?;
        clean_names.push(valid);
    }
    let parent_native = to_windows_native_path(&parent_dir)?;
    let mut args_lit = String::from("'-czf','-','--'");
    for n in &clean_names {
        args_lit.push(',');
        args_lit.push_str(&powershell_single_quote(n));
    }
    // Stream raw binary gzip bytes directly from tar.exe's StandardOutput.BaseStream into
    // [Console]::OpenStandardOutput() so PowerShell 5.1's UTF-8 text pipeline never corrupts bytes.
    let ps = format!(
        "$tarExe = Join-Path $env:SystemRoot 'System32\\tar.exe'; \
         if (-not (Test-Path -LiteralPath $tarExe)) {{ [Console]::Error.WriteLine('此 Windows 版本缺少内置 tar.exe，请先在服务端压缩为 .zip 后下载'); exit 1 }} \
         $psi = New-Object System.Diagnostics.ProcessStartInfo; \
         $psi.FileName = $tarExe; \
         $psi.WorkingDirectory = {parent_q}; \
         $psi.UseShellExecute = $false; \
         $psi.RedirectStandardOutput = $true; \
         $psi.RedirectStandardError = $true; \
         $psi.CreateNoWindow = $true; \
         $argsList = @({args_lit}); \
         $psi.Arguments = (($argsList | ForEach-Object {{ '\"' + ($_ -replace '\"','\\\"') + '\"' }}) -join ' '); \
         $p = [System.Diagnostics.Process]::Start($psi); \
         $stderrTask = $p.StandardError.ReadToEndAsync(); \
         $out = [Console]::OpenStandardOutput(); \
         $p.StandardOutput.BaseStream.CopyTo($out); \
         $out.Flush(); \
         $p.WaitForExit(); \
         $errText = $stderrTask.GetAwaiter().GetResult(); \
         if ($errText) {{ [Console]::Error.Write($errText) }} \
         exit $p.ExitCode",
        parent_q = powershell_single_quote(&parent_native),
        args_lit = args_lit
    );
    let (cmd, stdin) = crate::common::windows_path::build_powershell_invocation(&ps);

    let dl_name = if clean_names.len() == 1 {
        format!("{}.tar.gz", clean_names[0])
    } else {
        let dir_label = windows_path_basename(&parent_dir)
            .trim_end_matches(['\\', ':'])
            .to_string();
        let safe_label = if dir_label.is_empty() {
            "archive"
        } else {
            &dir_label
        };
        format!("{safe_label}-{}-items.tar.gz", clean_names.len())
    };
    Ok((cmd, stdin, dl_name))
}

/// Validates and executes a remote `.ps1`/`.bat`/`.cmd` script on Windows after fail-closed static auditing.
pub async fn run_remote_script_windows_with_override(
    conn: &ConnectedSftp,
    raw_script_path: &str,
    args: &[String],
    timeout_secs: u64,
    sec: &SecurityConfig,
    allow_rm_wildcard_override: bool,
    cancel: &CancellationToken,
) -> Result<RemoteExecResult> {
    let script_path = normalize_windows_path(raw_script_path)?;
    let preview = read_text_file_for_os(
        &conn.sftp,
        RemoteOs::Windows,
        &script_path,
        Duration::from_secs(10),
    )
    .await
    .map_err(|e| {
        MavltBackupError::Security(format!(
            "安全策略已拦截：无法读取 Windows 脚本内容进行执行前安全审计（{e}）"
        ))
    })?;
    if preview.is_binary {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：目标脚本包含二进制数据，禁止执行".into(),
        ));
    }
    if preview.too_large {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：目标脚本超过安全审计体积上限，无法完成静态审计".into(),
        ));
    }
    let enforce_rm_wildcard = sec.block_rm_wildcard_or_relative && !allow_rm_wildcard_override;
    audit_dangerous_windows_script_with_options(&preview.content, enforce_rm_wildcard)?;
    let subdir = parent_windows_path(&script_path)
        .ok_or_else(|| MavltBackupError::Validation("无法确定 Windows 脚本所在目录".into()))?;
    let (cmd, stdin) =
        build_safe_windows_subdir_exec_invocation(&subdir, &script_path, args, true, sec)?;
    let mut res = conn
        .exec_remote(
            &cmd,
            stdin.as_deref(),
            Duration::from_secs(timeout_secs.clamp(5, 600)),
            cancel,
        )
        .await?;
    res.stdout = redact_exec_output(&res.stdout);
    res.stderr = redact_exec_output(&res.stderr);
    Ok(res)
}

/// Executes an audited interactive PowerShell command scoped to `raw_cwd` on Windows.
pub async fn run_terminal_command_windows_with_override(
    conn: &ConnectedSftp,
    raw_cwd: &str,
    raw_command: &str,
    timeout_secs: u64,
    sec: &SecurityConfig,
    allow_rm_wildcard_override: bool,
    cancel: &CancellationToken,
) -> Result<RemoteTerminalExecResult> {
    if !sec.allow_remote_exec || !sec.allow_inline_scripts {
        return Err(MavltBackupError::Security(
            "远端 PowerShell 自由命令已被安全策略禁用（security.allow_remote_exec / allow_inline_scripts = false）；请使用内置 SFTP 文件命令（输入 help 查看）"
                .into(),
        ));
    }
    let trimmed = raw_command.trim();
    if trimmed.is_empty() {
        return Err(MavltBackupError::Validation("请输入要执行的命令".into()));
    }
    if trimmed.len() > 2048 {
        return Err(MavltBackupError::Validation(
            "终端命令长度不能超过 2048 字节".into(),
        ));
    }
    if trimmed.bytes().any(|b| b == 0) {
        return Err(MavltBackupError::Security("命令不能包含 NUL 字节".into()));
    }
    let enforce_rm_wildcard = sec.block_rm_wildcard_or_relative && !allow_rm_wildcard_override;
    audit_dangerous_windows_ops_command_with_options(trimmed, enforce_rm_wildcard)?;

    let canonical_cwd =
        resolve_dot_path_for_os(&conn.sftp, RemoteOs::Windows, raw_cwd, conn.io_timeout).await?;
    if canonical_cwd == "/" {
        return Err(MavltBackupError::Validation(
            "请先 `cd` 进入具体盘符（例如 cd C:\\ 或 cd D:\\）再执行 PowerShell 命令".into(),
        ));
    }
    let meta = timeout(conn.io_timeout, conn.sftp.metadata(&canonical_cwd))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out stating '{canonical_cwd}'")))?
        .map_err(|e| {
            MavltBackupError::Sftp(format!(
                "无法访问工作目录 '{}': {e}",
                format_windows_display_path(&canonical_cwd)
            ))
        })?;
    if !meta.file_type().is_dir() {
        return Err(MavltBackupError::Validation(format!(
            "工作目录 '{}' 不是有效文件夹",
            format_windows_display_path(&canonical_cwd)
        )));
    }
    let native_cwd = to_windows_native_path(&canonical_cwd)?;
    let ps = format!(
        "Set-Location -LiteralPath {};\n{trimmed}\nif (-not $?) {{ if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }} else {{ exit 1 }} }} elseif ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n",
        powershell_single_quote(&native_cwd)
    );
    let res = conn
        .exec_powershell(&ps, Duration::from_secs(timeout_secs.clamp(5, 120)), cancel)
        .await?;

    Ok(RemoteTerminalExecResult {
        cwd: canonical_cwd,
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        stdout_truncated: res.stdout_truncated,
        stderr_truncated: res.stderr_truncated,
    })
}
