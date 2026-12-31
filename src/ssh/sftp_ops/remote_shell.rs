//! SSH-shell-backed filesystem utilities (stat extras, tail, find, grep, archive/extract, scripts).

use super::*;

/// Returns rich Windows-style Properties metadata for a remote file/folder, with optional SHA-256 or `du -sh`.
pub async fn stat_entry_detail(
    conn: &ConnectedSftp,
    raw_path: &str,
    compute_extra: bool,
    cancel: &CancellationToken,
) -> Result<RemoteStatDetail> {
    let canonical = resolve_dot_path(&conn.sftp, raw_path, conn.io_timeout).await?;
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
    let name = if canonical == "/" {
        "/".into()
    } else {
        canonical
            .rsplit('/')
            .next()
            .unwrap_or(&canonical)
            .to_string()
    };

    let mut sha256 = None;
    let mut dir_size_human = None;
    if compute_extra {
        let q = shell_single_quote(&canonical);
        if is_file && guard_sensitive_read_path(&canonical).is_ok() {
            let cmd = format!(
                "(sha256sum -- {q} 2>/dev/null || shasum -a 256 -- {q} 2>/dev/null) | awk '{{print $1}}'"
            );
            if let Ok(r) = conn
                .exec_remote(&cmd, None, Duration::from_secs(20), cancel)
                .await
            {
                let h = r.stdout.trim();
                if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) {
                    sha256 = Some(h.to_ascii_lowercase());
                }
            }
        } else if is_dir {
            let cmd = format!("du -sh -- {q} 2>/dev/null | awk '{{print $1}}'");
            if let Ok(r) = conn
                .exec_remote(&cmd, None, Duration::from_secs(20), cancel)
                .await
            {
                let sz = r.stdout.trim();
                if !sz.is_empty()
                    && sz.len() <= 24
                    && sz
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ','))
                {
                    dir_size_human = Some(sz.to_string());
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
        permissions: meta.permissions,
        mode_octal: format_mode_octal(meta.permissions),
        mode_rwx: format_mode_rwx(meta.permissions),
        uid: meta.uid,
        gid: meta.gid,
    })
}

/// Safely reads the last N lines of a large remote log/text file without downloading the whole file.
pub async fn tail_remote_file(
    conn: &ConnectedSftp,
    raw_path: &str,
    lines: usize,
    cancel: &CancellationToken,
) -> Result<RemoteTailResult> {
    let path = normalize_remote_path(raw_path)?;
    if path == "." || path == "/" {
        return Err(MavltBackupError::Validation(
            "cannot tail a directory".into(),
        ));
    }
    guard_sensitive_read_path(&path)?;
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
    let q = shell_single_quote(&path);
    let cmd = format!("tail -n {n} -- {q}");
    let res = conn
        .exec_remote_with_cap(
            &cmd,
            None,
            Duration::from_secs(15),
            MAX_TAIL_CAPTURE_BYTES,
            cancel,
        )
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

/// Recursively searches for files/folders matching `query` under `base_path` (bounded depth & count).
pub async fn find_remote_files(
    conn: &ConnectedSftp,
    raw_base: &str,
    query: &str,
    max_depth: usize,
    cancel: &CancellationToken,
) -> Result<Vec<RemoteFindItem>> {
    let canonical = resolve_dot_path(&conn.sftp, raw_base, conn.io_timeout).await?;
    let q_clean = query.trim();
    if q_clean.is_empty() || q_clean.len() > 120 {
        return Err(MavltBackupError::Validation(
            "search query must be 1..=120 chars".into(),
        ));
    }
    if q_clean.bytes().any(|b| b == 0 || b == b'/') {
        return Err(MavltBackupError::Security(
            "search query cannot contain '/' or NUL bytes".into(),
        ));
    }
    let depth = max_depth.clamp(1, 6);
    let base_q = shell_single_quote(&canonical);
    let pat_q = shell_single_quote(&format!("*{q_clean}*"));
    // Portable GNU/BSD find output: -P + ! -type l avoids following symlinks/FIFOs, O(1) stat avoids full-file reads.
    let cmd = format!(
        "find -P {base_q} -maxdepth {depth} ! -type l -iname {pat_q} 2>/dev/null | head -n 120 | while IFS= read -r p; do [ \"$p\" = {base_q} ] && continue; if [ -d \"$p\" ]; then printf 'D\\t0\\t%s\\n' \"$p\"; elif [ -f \"$p\" ]; then sz=$(stat -c '%s' \"$p\" 2>/dev/null || stat -f '%z' \"$p\" 2>/dev/null || echo 0); printf 'F\\t%s\\t%s\\n' \"${{sz:-0}}\" \"$p\"; fi; done"
    );
    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(15), cancel)
        .await?;
    let mut items = Vec::new();
    for line in res.stdout.lines() {
        let parts: Vec<&str> = line.splitn(3, '\t').collect();
        if parts.len() != 3 {
            continue;
        }
        let is_dir = parts[0] == "D";
        let size = parts[1].trim().parse::<u64>().unwrap_or(0);
        let p = parts[2].to_string();
        let name = p.rsplit('/').next().unwrap_or(&p).to_string();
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

async fn resolve_non_conflicting_dest(
    sftp: &SftpSession,
    dest_dir: &str,
    orig_name: &str,
    io_timeout: Duration,
) -> String {
    let direct = join_remote_path(dest_dir, orig_name);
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
        let cand = join_remote_path(dest_dir, &suffix);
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
    join_remote_path(dest_dir, &format!("{stem}_copy_{short}{ext}"))
}

/// Server-side batch Copy (`cp -Rp --`) with auto-conflict renaming when pasting into the same folder.
pub async fn copy_entries(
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
    let dest_canonical = resolve_dot_path(&conn.sftp, dest_dir_raw, conn.io_timeout).await?;

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for raw_src in sources {
        let src = match normalize_remote_path(raw_src) {
            Ok(p) => p,
            Err(e) => {
                failed.push(BatchOpError {
                    path: raw_src.clone(),
                    error: e.to_string(),
                });
                continue;
            }
        };
        if let Err(e) = guard_sensitive_read_path(&src) {
            failed.push(BatchOpError {
                path: src,
                error: e.to_string(),
            });
            continue;
        }
        if dest_canonical == src || dest_canonical.starts_with(&format!("{src}/")) {
            failed.push(BatchOpError {
                path: src,
                error: "不能将文件夹复制到其自身子目录内".into(),
            });
            continue;
        }
        let name = src.rsplit('/').next().unwrap_or("item");
        let dst =
            resolve_non_conflicting_dest(&conn.sftp, &dest_canonical, name, conn.io_timeout).await;
        let cmd = format!(
            "cp -Rp -- {} {}",
            shell_single_quote(&src),
            shell_single_quote(&dst)
        );
        match conn
            .exec_remote(&cmd, None, Duration::from_secs(60), cancel)
            .await
        {
            Ok(r) if r.exit_code == 0 => succeeded.push(dst),
            Ok(r) => failed.push(BatchOpError {
                path: src,
                error: format!("cp exited {}: {}", r.exit_code, r.stderr.trim()),
            }),
            Err(e) => failed.push(BatchOpError {
                path: src,
                error: e.to_string(),
            }),
        }
    }
    Ok(BatchOpResult { succeeded, failed })
}

/// Server-side batch Move (fast SFTP `rename`, guarding critical OS directories & self-containment).
pub async fn move_entries(
    conn: &ConnectedSftp,
    sources: &[String],
    dest_dir_raw: &str,
) -> Result<BatchOpResult> {
    if sources.is_empty() || sources.len() > 50 {
        return Err(MavltBackupError::Validation(
            "move requires 1..=50 source paths".into(),
        ));
    }
    let dest_canonical = resolve_dot_path(&conn.sftp, dest_dir_raw, conn.io_timeout).await?;

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for raw_src in sources {
        let src = match normalize_remote_path(raw_src) {
            Ok(p) => p,
            Err(e) => {
                failed.push(BatchOpError {
                    path: raw_src.clone(),
                    error: e.to_string(),
                });
                continue;
            }
        };
        if let Err(e) = guard_destructive_path(&src) {
            failed.push(BatchOpError {
                path: src,
                error: e.to_string(),
            });
            continue;
        }
        if dest_canonical == src || dest_canonical.starts_with(&format!("{src}/")) {
            failed.push(BatchOpError {
                path: src,
                error: "不能将文件夹移动到其自身子目录内".into(),
            });
            continue;
        }
        let name = src.rsplit('/').next().unwrap_or("item").to_string();
        let dst = join_remote_path(&dest_canonical, &name);
        if dst == src {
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
    }
    Ok(BatchOpResult { succeeded, failed })
}

/// Creates a `.tar.gz` archive on the remote server from 1..=50 selected entries in `parent_dir`.
pub async fn archive_entries(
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
    let parent_dir = resolve_dot_path(&conn.sftp, parent_dir_raw, conn.io_timeout).await?;
    let mut arch_name = validate_entry_name(archive_name_raw)?;
    if !arch_name.ends_with(".tar.gz") && !arch_name.ends_with(".tgz") {
        arch_name.push_str(".tar.gz");
    }
    let out_path = join_remote_path(&parent_dir, &arch_name);
    if arch_name.contains(':') || arch_name.starts_with('-') {
        return Err(MavltBackupError::Validation(
            "归档文件名不允许包含冒号 ':' 或以 '-' 开头（防止 tar 误判远程主机或参数注入）".into(),
        ));
    }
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
    let mut clean_names = Vec::with_capacity(names.len());
    for n in names {
        let name = validate_entry_name(n)?;
        let entry_path = join_remote_path(&parent_dir, &name);
        guard_sensitive_read_path(&entry_path)?;
        // Resolve symlinks on each archived item and reject sensitive targets
        let real = timeout(conn.io_timeout, conn.sftp.canonicalize(&entry_path))
            .await
            .map_err(|_| MavltBackupError::Sftp(format!("timed out resolving '{entry_path}'")))?
            .map_err(|e| {
                MavltBackupError::Sftp(format!("cannot resolve real path for '{entry_path}': {e}"))
            })?;
        guard_sensitive_read_path(&normalize_remote_path(&real)?)?;
        clean_names.push(name);
    }

    let local_arch_arg = format!("./{arch_name}");
    let mut cmd = format!(
        "cd {} && tar -czf {} --",
        shell_single_quote(&parent_dir),
        shell_single_quote(&local_arch_arg)
    );
    for n in &clean_names {
        cmd.push(' ');
        cmd.push_str(&shell_single_quote(n));
    }

    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(120), cancel)
        .await?;
    if res.exit_code != 0 {
        return Err(MavltBackupError::RemoteExec(format!(
            "tar archive failed (exit {}): {}",
            res.exit_code,
            redact_exec_output(res.stderr.trim())
        )));
    }
    Ok(out_path)
}

/// Extracts a remote `.tar.gz` / `.tgz` / `.tar` / `.zip` archive after strict Zip-Slip / Tar-Slip inspection.
pub async fn extract_archive(
    conn: &ConnectedSftp,
    raw_archive_path: &str,
    dest_dir_raw: Option<&str>,
    cancel: &CancellationToken,
) -> Result<(String, usize)> {
    let arch_path = normalize_remote_path(raw_archive_path)?;
    guard_sensitive_read_path(&arch_path)?;
    let lower = arch_path.to_ascii_lowercase();
    let kind = if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        ArchiveKind::TarGz
    } else if lower.ends_with(".tar") {
        ArchiveKind::Tar
    } else if lower.ends_with(".zip") {
        ArchiveKind::Zip
    } else {
        return Err(MavltBackupError::Validation(
            "目前仅支持在线解压 .tar.gz / .tgz / .tar / .zip 格式".into(),
        ));
    };

    let dest_dir = match dest_dir_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => normalize_remote_path(d)?,
        None => {
            let parent = parent_remote_path(&arch_path).unwrap_or_else(|| "/".into());
            let fname = arch_path.rsplit('/').next().unwrap_or("extracted");
            let stem = fname
                .strip_suffix(".tar.gz")
                .or_else(|| fname.strip_suffix(".tgz"))
                .or_else(|| fname.strip_suffix(".tar"))
                .or_else(|| fname.strip_suffix(".zip"))
                .unwrap_or("extracted");
            // Never silently overwrite an existing live folder of the same name!
            resolve_non_conflicting_dest(&conn.sftp, &parent, stem, conn.io_timeout).await
        }
    };
    guard_destructive_path(&dest_dir)?;

    // Step 1: Inspect FULL archive listing (names + entry types) BEFORE extracting to block
    // Zip-Slip / Tar-Slip path escapes AND symlink / hardlink / device extraction escapes.
    let q_arch = shell_single_quote(&arch_path);
    let (inspect_names_cmd, inspect_verbose_cmd) = match kind {
        ArchiveKind::TarGz => (format!("tar -tzf {q_arch}"), format!("tar -tvzf {q_arch}")),
        ArchiveKind::Tar => (format!("tar -tf {q_arch}"), format!("tar -tvf {q_arch}")),
        ArchiveKind::Zip => (
            format!("unzip -Z1 {q_arch}"),
            format!("unzip -Z -s {q_arch}"),
        ),
    };
    let list_res = conn
        .exec_remote_with_cap(
            &inspect_names_cmd,
            None,
            Duration::from_secs(20),
            MAX_ARCHIVE_INSPECT_BYTES,
            cancel,
        )
        .await?;
    if list_res.exit_code != 0 {
        return Err(MavltBackupError::RemoteExec(format!(
            "failed inspecting archive before extract: {}",
            redact_exec_output(list_res.stderr.trim())
        )));
    }
    if list_res.stdout_truncated {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：压缩包文件列表超过 2 MiB 校验上限，无法完成完整 Zip-Slip 检查，请通过 SSH 手动解压".into(),
        ));
    }
    let member_count = validate_archive_members(&list_res.stdout)?;

    let verbose_res = conn
        .exec_remote_with_cap(
            &inspect_verbose_cmd,
            None,
            Duration::from_secs(20),
            MAX_ARCHIVE_INSPECT_BYTES,
            cancel,
        )
        .await?;
    if verbose_res.exit_code != 0 || verbose_res.stdout_truncated {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：无法完成压缩包条目类型（符号链接/特殊文件）校验，禁止在线解压".into(),
        ));
    }
    validate_archive_verbose_listing(&verbose_res.stdout, kind == ArchiveKind::Zip)?;

    // Step 2: Safe extraction into target directory without preserving untrusted ownership or clobbering
    let q_dest = shell_single_quote(&dest_dir);
    let extract_cmd = match kind {
        ArchiveKind::TarGz => format!(
            "mkdir -p -- {q_dest} && if tar --no-same-owner --help >/dev/null 2>&1; then tar --no-same-owner -xzf {q_arch} -C {q_dest}; else tar -xzf {q_arch} -C {q_dest}; fi"
        ),
        ArchiveKind::Tar => format!(
            "mkdir -p -- {q_dest} && if tar --no-same-owner --help >/dev/null 2>&1; then tar --no-same-owner -xf {q_arch} -C {q_dest}; else tar -xf {q_arch} -C {q_dest}; fi"
        ),
        ArchiveKind::Zip => format!("mkdir -p -- {q_dest} && unzip -q -n {q_arch} -d {q_dest}"),
    };
    let ex_res = conn
        .exec_remote(&extract_cmd, None, Duration::from_secs(120), cancel)
        .await?;
    if ex_res.exit_code != 0 {
        return Err(MavltBackupError::RemoteExec(format!(
            "extract failed (exit {}): {}",
            ex_res.exit_code,
            redact_exec_output(ex_res.stderr.trim())
        )));
    }
    Ok((dest_dir, member_count))
}

/// Parses a single `grep -rnIFi` output line (`/path/to/file:line_num:content`),
/// tolerating colons inside filenames (e.g. `app-12:30.log:42:matched`).
pub(super) fn parse_grep_output_line(line: &str) -> Option<(&str, usize, &str)> {
    let bytes = line.as_bytes();
    let mut pos = 0;
    while let Some(rel_idx) = line[pos..].find(':') {
        let idx = pos + rel_idx;
        let rest = &line[idx + 1..];
        if let Some(next_colon) = rest.find(':') {
            let num_part = &rest[..next_colon];
            if !num_part.is_empty() && num_part.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(line_num) = num_part.parse::<usize>() {
                    let path = &line[..idx];
                    let content = &rest[next_colon + 1..];
                    if path.starts_with('/') {
                        return Some((path, line_num, content));
                    }
                }
            }
        }
        if idx + 1 >= bytes.len() {
            break;
        }
        pos = idx + 1;
    }
    None
}

/// Searches text content across files under `base_path` using fixed-string `grep -rnIF`,
/// skipping binaries and sensitive OS directories, bounded to 100 matches, and redacting passwords.
pub async fn grep_remote_files(
    conn: &ConnectedSftp,
    raw_base: &str,
    query: &str,
    cancel: &CancellationToken,
) -> Result<Vec<RemoteGrepMatch>> {
    let canonical = resolve_dot_path(&conn.sftp, raw_base, conn.io_timeout).await?;
    if matches!(canonical.as_str(), "/" | "/proc" | "/sys" | "/dev") {
        return Err(MavltBackupError::Validation(
            "请先进入具体业务目录再执行全文内容检索（不支持直接对根目录 `/` 全盘 grep）".into(),
        ));
    }
    guard_sensitive_read_path(&canonical)?;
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
    let base_q = shell_single_quote(&canonical);
    let q_escaped = shell_single_quote(q_clean);
    // Use `find -P` + `-type f` so directory/file symlinks are never dereferenced outside allowed_paths.
    let cmd = format!(
        "find -P {base_q} -maxdepth 8 \\( -name .git -o -name node_modules -o -name target \\) -prune -o -type f -exec grep -HnIFi -m 5 -- {q_escaped} {{}} + 2>/dev/null | head -n 100"
    );
    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(15), cancel)
        .await?;

    let mut matches = Vec::new();
    for line in res.stdout.lines() {
        let Some((path, line_num, content)) = parse_grep_output_line(line) else {
            continue;
        };
        if guard_sensitive_read_path(path).is_err() {
            continue;
        }
        let redacted = redact_exec_output(content.trim());
        let snippet: String = redacted.chars().take(180).collect();
        matches.push(RemoteGrepMatch {
            path: path.to_string(),
            line_num,
            snippet,
        });
    }
    Ok(matches)
}

/// Builds a shell-safe streaming `tar -czf -` command for downloading folders or multi-selected items
/// without creating temporary files on the remote server.
pub fn build_streaming_tar_cmd(parent_dir_raw: &str, names: &[String]) -> Result<(String, String)> {
    if names.is_empty() || names.len() > 50 {
        return Err(MavltBackupError::Validation(
            "archive download requires 1..=50 entries".into(),
        ));
    }
    let parent_dir = normalize_remote_path(parent_dir_raw)?;
    let mut clean_names = Vec::with_capacity(names.len());
    for n in names {
        let valid = validate_entry_name(n)?;
        let joined = join_remote_path(&parent_dir, &valid);
        guard_sensitive_read_path(&joined)?;
        clean_names.push(valid);
    }
    let mut cmd = format!("cd {} && tar -czf - --", shell_single_quote(&parent_dir));
    for n in &clean_names {
        cmd.push(' ');
        cmd.push_str(&shell_single_quote(n));
    }
    let dl_name = if clean_names.len() == 1 {
        format!("{}.tar.gz", clean_names[0])
    } else {
        let dir_label = parent_dir
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("archive");
        format!("{dir_label}-{}-items.tar.gz", clean_names.len())
    };
    Ok((cmd, dl_name))
}

pub async fn run_remote_script_with_override(
    conn: &ConnectedSftp,
    raw_script_path: &str,
    args: &[String],
    timeout_secs: u64,
    sec: &SecurityConfig,
    allow_rm_wildcard_override: bool,
    cancel: &CancellationToken,
) -> Result<RemoteExecResult> {
    let script_path = normalize_remote_path(raw_script_path)?;
    // Fail-closed static safety pre-audit of remote script content before execution:
    // unreadable, binary, or oversized scripts cannot skip auditing.
    let preview = read_text_file(&conn.sftp, &script_path, Duration::from_secs(10))
        .await
        .map_err(|e| {
            MavltBackupError::Security(format!(
                "安全策略已拦截：无法读取脚本内容进行执行前安全审计（{e}）"
            ))
        })?;
    if preview.is_binary {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：目标脚本包含二进制数据，禁止作为 Shell 脚本执行".into(),
        ));
    }
    if preview.too_large {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：目标脚本超过安全审计体积上限，无法完成静态审计".into(),
        ));
    }
    let enforce_rm_wildcard = sec.block_rm_wildcard_or_relative && !allow_rm_wildcard_override;
    audit_dangerous_script_with_options(&preview.content, enforce_rm_wildcard)?;
    let subdir = parent_remote_path(&script_path).unwrap_or_else(|| "/".into());
    let cmd = build_safe_subdir_exec_invocation(&subdir, &script_path, args, true, sec)?;
    let mut res = conn
        .exec_remote(
            &cmd,
            None,
            Duration::from_secs(timeout_secs.clamp(5, 600)),
            cancel,
        )
        .await?;
    res.stdout = redact_exec_output(&res.stdout);
    res.stderr = redact_exec_output(&res.stderr);
    Ok(res)
}

/// Executes an audited interactive command in the File Manager terminal mode, strictly scoped to
/// `raw_cwd` and guarded by `audit_dangerous_ops_command` + output secret redaction.
pub async fn run_terminal_command_with_override(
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
            "远端 Shell 自由命令已被安全策略禁用（security.allow_remote_exec / allow_inline_scripts = false）；请使用内置 SFTP 文件命令（输入 help 查看）"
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
    audit_dangerous_ops_command_with_options(trimmed, enforce_rm_wildcard)?;

    let canonical_cwd = resolve_dot_path(&conn.sftp, raw_cwd, conn.io_timeout).await?;
    let meta = timeout(conn.io_timeout, conn.sftp.metadata(&canonical_cwd))
        .await
        .map_err(|_| MavltBackupError::Sftp(format!("timed out stating '{canonical_cwd}'")))?
        .map_err(|e| MavltBackupError::Sftp(format!("无法访问工作目录 '{canonical_cwd}': {e}")))?;
    if !meta.file_type().is_dir() {
        return Err(MavltBackupError::Validation(format!(
            "工作目录 '{canonical_cwd}' 不是有效文件夹"
        )));
    }

    let q_cwd = shell_single_quote(&canonical_cwd);
    let shell_cmd = format!(
        "cd -- {q_cwd} && (if command -v bash >/dev/null 2>&1; then exec bash -s; else exec sh -s; fi)"
    );
    let mut stdin_bytes = trimmed.as_bytes().to_vec();
    if !stdin_bytes.ends_with(b"\n") {
        stdin_bytes.push(b'\n');
    }

    let res = conn
        .exec_remote(
            &shell_cmd,
            Some(&stdin_bytes),
            Duration::from_secs(timeout_secs.clamp(5, 120)),
            cancel,
        )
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

pub async fn stat_entry_detail_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    raw_path: &str,
    compute_extra: bool,
    cancel: &CancellationToken,
) -> Result<RemoteStatDetail> {
    if os.is_windows() {
        stat_entry_detail_windows(conn, raw_path, compute_extra, cancel).await
    } else {
        stat_entry_detail(conn, raw_path, compute_extra, cancel).await
    }
}

pub async fn tail_remote_file_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    raw_path: &str,
    lines: usize,
    cancel: &CancellationToken,
) -> Result<RemoteTailResult> {
    if os.is_windows() {
        tail_remote_file_windows(conn, raw_path, lines, cancel).await
    } else {
        tail_remote_file(conn, raw_path, lines, cancel).await
    }
}

pub async fn find_remote_files_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    raw_base: &str,
    query: &str,
    max_depth: usize,
    cancel: &CancellationToken,
) -> Result<Vec<RemoteFindItem>> {
    if os.is_windows() {
        find_remote_files_windows(conn, raw_base, query, max_depth, cancel).await
    } else {
        find_remote_files(conn, raw_base, query, max_depth, cancel).await
    }
}

pub async fn grep_remote_files_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    raw_base: &str,
    query: &str,
    cancel: &CancellationToken,
) -> Result<Vec<RemoteGrepMatch>> {
    if os.is_windows() {
        grep_remote_files_windows(conn, raw_base, query, cancel).await
    } else {
        grep_remote_files(conn, raw_base, query, cancel).await
    }
}

pub async fn copy_entries_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    sources: &[String],
    dest_dir_raw: &str,
    cancel: &CancellationToken,
) -> Result<BatchOpResult> {
    if os.is_windows() {
        copy_entries_windows(conn, sources, dest_dir_raw, cancel).await
    } else {
        copy_entries(conn, sources, dest_dir_raw, cancel).await
    }
}

pub async fn move_entries_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    sources: &[String],
    dest_dir_raw: &str,
    cancel: &CancellationToken,
) -> Result<BatchOpResult> {
    if os.is_windows() {
        move_entries_windows(conn, sources, dest_dir_raw, cancel).await
    } else {
        move_entries(conn, sources, dest_dir_raw).await
    }
}

pub async fn archive_entries_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    parent_dir_raw: &str,
    names: &[String],
    archive_name_raw: &str,
    cancel: &CancellationToken,
) -> Result<String> {
    if os.is_windows() {
        archive_entries_windows(conn, parent_dir_raw, names, archive_name_raw, cancel).await
    } else {
        archive_entries(conn, parent_dir_raw, names, archive_name_raw, cancel).await
    }
}

pub async fn extract_archive_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    raw_archive_path: &str,
    dest_dir_raw: Option<&str>,
    cancel: &CancellationToken,
) -> Result<(String, usize)> {
    if os.is_windows() {
        extract_archive_windows(conn, raw_archive_path, dest_dir_raw, cancel).await
    } else {
        extract_archive(conn, raw_archive_path, dest_dir_raw, cancel).await
    }
}

pub fn build_streaming_tar_cmd_for_os(
    os: crate::common::remote_path::RemoteOs,
    parent_dir_raw: &str,
    names: &[String],
) -> Result<(String, Option<Vec<u8>>, String)> {
    if os.is_windows() {
        build_windows_streaming_tar_cmd(parent_dir_raw, names)
    } else {
        let (cmd, dl_name) = build_streaming_tar_cmd(parent_dir_raw, names)?;
        Ok((cmd, None, dl_name))
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_remote_script_with_override_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    raw_script_path: &str,
    args: &[String],
    timeout_secs: u64,
    sec: &SecurityConfig,
    allow_rm_wildcard_override: bool,
    cancel: &CancellationToken,
) -> Result<RemoteExecResult> {
    if os.is_windows() {
        run_remote_script_windows_with_override(
            conn,
            raw_script_path,
            args,
            timeout_secs,
            sec,
            allow_rm_wildcard_override,
            cancel,
        )
        .await
    } else {
        run_remote_script_with_override(
            conn,
            raw_script_path,
            args,
            timeout_secs,
            sec,
            allow_rm_wildcard_override,
            cancel,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_terminal_command_with_override_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    raw_cwd: &str,
    raw_command: &str,
    timeout_secs: u64,
    sec: &SecurityConfig,
    allow_rm_wildcard_override: bool,
    cancel: &CancellationToken,
) -> Result<RemoteTerminalExecResult> {
    if os.is_windows() {
        run_terminal_command_windows_with_override(
            conn,
            raw_cwd,
            raw_command,
            timeout_secs,
            sec,
            allow_rm_wildcard_override,
            cancel,
        )
        .await
    } else {
        run_terminal_command_with_override(
            conn,
            raw_cwd,
            raw_command,
            timeout_secs,
            sec,
            allow_rm_wildcard_override,
            cancel,
        )
        .await
    }
}
