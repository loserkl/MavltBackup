use crate::config::{normalize_exclude_subdir_entry, PreExecConfig, SourceConfig, SourceMode};
use crate::error::{MavltBackupError, Result};
use crate::security::exec_guard::{resolved_subdir_base, resolved_subdir_script_name};
use chrono::Utc;
use globset::{Glob, GlobSet, GlobSetBuilder};
use russh_sftp::client::SftpSession;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::time::Duration;
use tokio::time::timeout;
use tracing::debug;

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredSubdirScript {
    pub subdir_name: String,
    pub subdir_path: String,
    pub script_name: String,
    pub script_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteBrowseEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: i64,
    /// Detected `.sh` scripts inside this immediate directory (for multi-tenant discovery).
    pub scripts: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RemoteFile {
    pub remote_path: String,
    /// Relative path inside the job's local destination directory (POSIX-style segments)
    pub relative_path: String,
    pub file_name: String,
    pub size: u64,
    pub mtime: i64,
}

/// Matches ignored folders in multi-tenant / directory mode by:
/// - Exact folder name (e.g. `"demo_tenant"` matches `demo_tenant` or `region/demo_tenant`)
/// - Exact relative folder path (e.g. `"region_a/demo_tenant"`)
/// - Glob pattern (e.g. `"tmp_*"`, `"region_*/test_*"`)
struct DirExcludeMatcher {
    exact_names: HashSet<String>,
    exact_rel_paths: HashSet<String>,
    name_globs: GlobSet,
    rel_globs: GlobSet,
}

impl DirExcludeMatcher {
    fn build(patterns: &[String]) -> Result<Self> {
        let mut exact_names = HashSet::new();
        let mut exact_rel_paths = HashSet::new();
        let mut name_glob_builder = GlobSetBuilder::new();
        let mut rel_glob_builder = GlobSetBuilder::new();

        for raw in patterns {
            let Some(cleaned) = normalize_exclude_subdir_entry(raw).map_err(|msg| {
                MavltBackupError::Validation(format!(
                    "invalid exclude_subdirs entry '{raw}': {msg}"
                ))
            })?
            else {
                continue;
            };
            let is_glob = cleaned.contains('*') || cleaned.contains('?') || cleaned.contains('[');
            if cleaned.contains('/') {
                if is_glob {
                    let g = Glob::new(&cleaned).map_err(|e| {
                        MavltBackupError::Validation(format!(
                            "invalid exclude_subdirs glob '{cleaned}': {e}"
                        ))
                    })?;
                    rel_glob_builder.add(g);
                } else {
                    exact_rel_paths.insert(cleaned);
                }
            } else if is_glob {
                let g = Glob::new(&cleaned).map_err(|e| {
                    MavltBackupError::Validation(format!(
                        "invalid exclude_subdirs glob '{cleaned}': {e}"
                    ))
                })?;
                name_glob_builder.add(g);
            } else {
                exact_names.insert(cleaned);
            }
        }

        let name_globs = name_glob_builder.build().map_err(|e| {
            MavltBackupError::Validation(format!("failed to compile dir name globs: {e}"))
        })?;
        let rel_globs = rel_glob_builder.build().map_err(|e| {
            MavltBackupError::Validation(format!("failed to compile dir path globs: {e}"))
        })?;

        Ok(Self {
            exact_names,
            exact_rel_paths,
            name_globs,
            rel_globs,
        })
    }

    fn is_excluded(&self, dir_name: &str, rel_path: &str) -> bool {
        let clean_rel = rel_path.trim_matches('/');
        if self.exact_names.contains(dir_name)
            || self.exact_rel_paths.contains(clean_rel)
            || self.name_globs.is_match(dir_name)
            || self.rel_globs.is_match(clean_rel)
        {
            return true;
        }
        // Also exclude nested descendants under an ignored relative path prefix
        for prefix in &self.exact_rel_paths {
            if clean_rel
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
            {
                return true;
            }
        }
        false
    }
}

fn build_globset(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for p in patterns {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            continue;
        }
        let glob = Glob::new(trimmed).map_err(|e| {
            MavltBackupError::Validation(format!("invalid glob pattern '{trimmed}': {e}"))
        })?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|e| MavltBackupError::Validation(format!("failed to compile globset: {e}")))
}

fn build_optional_include(pattern: Option<&str>) -> Result<Option<GlobSet>> {
    match pattern.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => {
            let mut builder = GlobSetBuilder::new();
            let glob = Glob::new(p).map_err(|e| {
                MavltBackupError::Validation(format!("invalid source.pattern '{p}': {e}"))
            })?;
            builder.add(glob);
            Ok(Some(builder.build().map_err(|e| {
                MavltBackupError::Validation(format!("failed to compile source.pattern: {e}"))
            })?))
        }
        None => Ok(None),
    }
}

fn join_remote(base: &str, name: &str) -> String {
    if base == "/" {
        format!("/{name}")
    } else {
        format!("{}/{}", base.trim_end_matches('/'), name)
    }
}

fn join_rel(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{base}/{name}")
    }
}

fn file_name_of(remote_path: &str) -> String {
    remote_path
        .rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or("backup.bin")
        .to_string()
}

/// Discovers candidate remote files according to `SourceConfig` (`single_file`, `glob`, `latest`, `directory`).
pub async fn discover_remote_files(
    sftp: &SftpSession,
    source: &SourceConfig,
    io_timeout: Duration,
) -> Result<Vec<RemoteFile>> {
    let exclude = build_globset(&source.exclude)?;
    let include = build_optional_include(source.pattern.as_deref())?;
    let min_mtime_cutoff: Option<i64> = if source.max_age_days > 0 {
        Some(Utc::now().timestamp() - (source.max_age_days as i64) * 86_400)
    } else {
        None
    };

    match source.mode {
        SourceMode::SingleFile => {
            let meta = timeout(io_timeout, sftp.metadata(&source.remote_path))
                .await
                .map_err(|_| {
                    MavltBackupError::Sftp(format!(
                        "timed out stating remote file '{}'",
                        source.remote_path
                    ))
                })?
                .map_err(|e| {
                    MavltBackupError::Sftp(format!(
                        "remote file '{}' not accessible: {e}",
                        source.remote_path
                    ))
                })?;

            if meta.file_type().is_dir() {
                return Err(MavltBackupError::Validation(format!(
                    "source.mode=single_file but '{}' is a directory",
                    source.remote_path
                )));
            }

            let name = file_name_of(&source.remote_path);
            Ok(vec![RemoteFile {
                remote_path: source.remote_path.clone(),
                relative_path: name.clone(),
                file_name: name,
                size: meta.len(),
                mtime: meta.mtime.unwrap_or(0) as i64,
            }])
        }
        SourceMode::Glob | SourceMode::Latest => {
            let entries = timeout(io_timeout, sftp.read_dir(&source.remote_path))
                .await
                .map_err(|_| {
                    MavltBackupError::Sftp(format!(
                        "timed out listing remote directory '{}'",
                        source.remote_path
                    ))
                })?
                .map_err(|e| {
                    MavltBackupError::Sftp(format!(
                        "failed to read remote directory '{}': {e}",
                        source.remote_path
                    ))
                })?;

            let mut matched = Vec::new();
            for entry in entries {
                let name = entry.file_name();
                if name == "." || name == ".." {
                    continue;
                }
                let meta = entry.metadata();
                if !meta.file_type().is_file() {
                    continue;
                }
                if is_checksum_sidecar(&name) {
                    continue;
                }
                if exclude.is_match(&name) {
                    debug!(file = %name, "skipped excluded remote file");
                    continue;
                }
                if let Some(ref inc) = include {
                    if !inc.is_match(&name) {
                        continue;
                    }
                }
                let mtime = meta.mtime.unwrap_or(0) as i64;
                if let Some(cutoff) = min_mtime_cutoff {
                    if mtime > 0 && mtime < cutoff {
                        debug!(file = %name, mtime, cutoff, "skipped remote file older than max_age_days");
                        continue;
                    }
                }
                matched.push(RemoteFile {
                    remote_path: join_remote(&source.remote_path, &name),
                    relative_path: name.clone(),
                    file_name: name,
                    size: meta.len(),
                    mtime,
                });
            }

            // Sort newest first (mtime desc, then name desc for deterministic tie-breaking)
            matched.sort_by(|a, b| {
                b.mtime
                    .cmp(&a.mtime)
                    .then_with(|| b.file_name.cmp(&a.file_name))
            });

            if source.mode == SourceMode::Latest {
                matched.truncate(source.latest_count.max(1));
            }
            Ok(matched)
        }
        SourceMode::Directory => {
            let dir_exclude = DirExcludeMatcher::build(&source.exclude_subdirs)?;
            let mut results = Vec::new();
            let mut queue: VecDeque<(String, String, usize)> = VecDeque::new();
            queue.push_back((source.remote_path.clone(), String::new(), 0));

            while let Some((dir_path, rel_prefix, depth)) = queue.pop_front() {
                if depth > source.max_depth {
                    continue;
                }
                let entries = timeout(io_timeout, sftp.read_dir(&dir_path))
                    .await
                    .map_err(|_| {
                        MavltBackupError::Sftp(format!(
                            "timed out listing remote directory '{dir_path}'"
                        ))
                    })?
                    .map_err(|e| {
                        MavltBackupError::Sftp(format!(
                            "failed to read remote directory '{dir_path}': {e}"
                        ))
                    })?;

                for entry in entries {
                    let name = entry.file_name();
                    if name == "." || name == ".." {
                        continue;
                    }
                    let meta = entry.metadata();
                    let full = join_remote(&dir_path, &name);
                    let rel = join_rel(&rel_prefix, &name);

                    if meta.file_type().is_dir() {
                        if dir_exclude.is_excluded(&name, &rel) {
                            debug!(dir = %rel, "skipped ignored remote subdirectory");
                            continue;
                        }
                        if !exclude.is_match(&name) && !exclude.is_match(&rel) {
                            queue.push_back((full, rel, depth + 1));
                        }
                        continue;
                    }
                    if !meta.file_type().is_file() {
                        continue;
                    }
                    if is_checksum_sidecar(&name) {
                        continue;
                    }
                    if exclude.is_match(&name) || exclude.is_match(&rel) {
                        continue;
                    }
                    if let Some(ref inc) = include {
                        if !inc.is_match(&name) && !inc.is_match(&rel) {
                            continue;
                        }
                    }
                    let mtime = meta.mtime.unwrap_or(0) as i64;
                    if let Some(cutoff) = min_mtime_cutoff {
                        if mtime > 0 && mtime < cutoff {
                            debug!(file = %rel, mtime, cutoff, "skipped remote file older than max_age_days");
                            continue;
                        }
                    }
                    results.push(RemoteFile {
                        remote_path: full,
                        relative_path: rel,
                        file_name: name,
                        size: meta.len(),
                        mtime,
                    });
                }
            }

            Ok(apply_latest_per_subdir(results, source.latest_per_subdir))
        }
    }
}

fn parent_subdir(relative_path: &str) -> &str {
    match relative_path.rfind('/') {
        Some(idx) => &relative_path[..idx],
        None => "",
    }
}

fn apply_latest_per_subdir(files: Vec<RemoteFile>, limit: usize) -> Vec<RemoteFile> {
    if limit == 0 {
        let mut out = files;
        out.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        return out;
    }
    let mut groups: BTreeMap<String, Vec<RemoteFile>> = BTreeMap::new();
    for f in files {
        let dir = parent_subdir(&f.relative_path).to_string();
        groups.entry(dir).or_default().push(f);
    }
    let mut out = Vec::new();
    for (_dir, mut group) in groups {
        group.sort_by(|a, b| {
            b.mtime
                .cmp(&a.mtime)
                .then_with(|| b.file_name.cmp(&a.file_name))
        });
        group.truncate(limit);
        out.extend(group);
    }
    out.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    out
}

fn is_checksum_sidecar(name: &str) -> bool {
    name.ends_with(".sha256")
        || name.ends_with(".sha256sum")
        || name.ends_with(".md5")
        || name.ends_with(".md5sum")
}

/// Discovers matching `.sh` scripts inside each immediate subdirectory under the configured multi-tenant root.
/// Merges `pre.exclude_subdirs` with `source_exclude_subdirs` when the script root matches `fallback_base_path`
/// so folders ignored from backup are also skipped for multi-tenant `.sh` execution.
pub async fn discover_subdir_scripts(
    sftp: &SftpSession,
    pre: &PreExecConfig,
    fallback_base_path: Option<&str>,
    source_exclude_subdirs: &[String],
    io_timeout: Duration,
) -> Result<Vec<DiscoveredSubdirScript>> {
    let base = resolved_subdir_base(pre, fallback_base_path);
    if base.is_empty() {
        return Err(MavltBackupError::Validation(
            "per_subdir_script requires pre_exec.subdir_base_path or source.remote_path".into(),
        ));
    }
    let script_pat = resolved_subdir_script_name(pre);
    let script_matcher = Glob::new(script_pat)
        .map_err(|e| {
            MavltBackupError::Validation(format!(
                "invalid pre_exec.script_name '{script_pat}': {e}"
            ))
        })?
        .compile_matcher();

    let include_set: HashSet<String> = pre
        .include_subdirs
        .iter()
        .map(|s| s.trim().trim_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut merged_excludes: Vec<String> = pre.exclude_subdirs.clone();
    let shares_source_base = fallback_base_path
        .map(|fb| fb.trim().trim_end_matches('/') == base.trim().trim_end_matches('/'))
        .unwrap_or(false);
    if shares_source_base {
        merged_excludes.extend(source_exclude_subdirs.iter().cloned());
    }
    let dir_exclude = DirExcludeMatcher::build(&merged_excludes)?;

    let entries = timeout(io_timeout, sftp.read_dir(base))
        .await
        .map_err(|_| {
            MavltBackupError::Sftp(format!("timed out listing multi-tenant root '{base}'"))
        })?
        .map_err(|e| {
            MavltBackupError::Sftp(format!("failed to read multi-tenant root '{base}': {e}"))
        })?;

    let mut subdirs: Vec<(String, String)> = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        if name == "." || name == ".." || name.starts_with('.') {
            continue;
        }
        if !entry.metadata().file_type().is_dir() {
            continue;
        }
        if !include_set.is_empty() && !include_set.contains(&name) {
            continue;
        }
        if dir_exclude.is_excluded(&name, &name) {
            debug!(subdir = %name, "skipped excluded multi-tenant script subdirectory");
            continue;
        }
        subdirs.push((name.clone(), join_remote(base, &name)));
    }
    subdirs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut discovered = Vec::new();
    for (subdir_name, subdir_path) in subdirs {
        let sub_entries = match timeout(io_timeout, sftp.read_dir(&subdir_path)).await {
            Ok(Ok(e)) => e,
            _ => continue,
        };
        let mut matched_scripts: Vec<String> = Vec::new();
        for se in sub_entries {
            let fname = se.file_name();
            if fname == "." || fname == ".." || fname.starts_with('.') {
                continue;
            }
            if !se.metadata().file_type().is_file() {
                continue;
            }
            if script_matcher.is_match(&fname) {
                matched_scripts.push(fname);
            }
        }
        matched_scripts.sort();
        for sname in matched_scripts {
            discovered.push(DiscoveredSubdirScript {
                subdir_name: subdir_name.clone(),
                subdir_path: subdir_path.clone(),
                script_path: join_remote(&subdir_path, &sname),
                script_name: sname,
            });
        }
    }

    Ok(discovered)
}

/// Browses a remote directory over SFTP for the Web Console visual directory & tenant script picker.
pub async fn browse_remote_dir(
    sftp: &SftpSession,
    raw_path: &str,
    io_timeout: Duration,
) -> Result<(String, Vec<RemoteBrowseEntry>)> {
    browse_remote_dir_scoped(sftp, raw_path, &[], io_timeout).await
}

/// Browses a remote directory over SFTP while enforcing canonical full-segment directory boundaries.
pub async fn browse_remote_dir_scoped(
    sftp: &SftpSession,
    raw_path: &str,
    allowed_paths: &[String],
    io_timeout: Duration,
) -> Result<(String, Vec<RemoteBrowseEntry>)> {
    let target = if raw_path.trim().is_empty() {
        "."
    } else {
        raw_path.trim()
    };
    let (canonical, _) = crate::ssh::sftp_ops::resolve_and_verify_directory(
        sftp,
        target,
        allowed_paths,
        false,
        io_timeout,
    )
    .await?;

    let entries = timeout(io_timeout, sftp.read_dir(&canonical))
        .await
        .map_err(|_| {
            MavltBackupError::Sftp(format!("timed out listing remote directory '{canonical}'"))
        })?
        .map_err(|e| {
            MavltBackupError::Sftp(format!(
                "failed to read remote directory '{canonical}': {e}"
            ))
        })?;

    let mut out = Vec::new();
    let mut dirs_peeked = 0usize;
    for entry in entries {
        let name = entry.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let meta = entry.metadata();
        let is_dir = meta.file_type().is_dir();
        let is_file = meta.file_type().is_file();
        if !is_dir && !is_file {
            continue;
        }
        let full = join_remote(&canonical, &name);
        let mut scripts = Vec::new();
        // Lightweight peek for `.sh` scripts inside non-hidden subdirectories (capped for latency).
        if is_dir && !name.starts_with('.') && dirs_peeked < 40 {
            dirs_peeked += 1;
            if let Ok(Ok(sub)) = timeout(Duration::from_secs(3), sftp.read_dir(&full)).await {
                for se in sub {
                    let sname = se.file_name();
                    if se.metadata().file_type().is_file()
                        && sname.ends_with(".sh")
                        && !sname.starts_with('.')
                    {
                        scripts.push(sname);
                    }
                }
                scripts.sort();
            }
        }
        out.push(RemoteBrowseEntry {
            name,
            path: full,
            is_dir,
            size: meta.len(),
            mtime: meta.mtime.unwrap_or(0) as i64,
            scripts,
        });
    }

    // Directories first (alphabetical), then files (newest first)
    out.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            if a.is_dir {
                a.name.cmp(&b.name)
            } else {
                b.mtime.cmp(&a.mtime).then_with(|| a.name.cmp(&b.name))
            }
        })
    });

    Ok((canonical, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_join_remote_paths() {
        assert_eq!(join_remote("/", "a.tar.gz"), "/a.tar.gz");
        assert_eq!(
            join_remote("/var/backups/", "db.sql.gz"),
            "/var/backups/db.sql.gz"
        );
        assert_eq!(
            join_remote("/var/backups", "db.sql.gz"),
            "/var/backups/db.sql.gz"
        );
    }

    #[test]
    fn test_globset_matching() {
        let ex = build_globset(&["*.tmp".into(), "*.part".into()]).unwrap();
        assert!(ex.is_match("backup.sql.tmp"));
        assert!(!ex.is_match("backup.sql.gz"));
    }

    #[test]
    fn test_apply_latest_per_subdir_keeps_newest_per_tenant() {
        let mk = |rel: &str, name: &str, mtime: i64| RemoteFile {
            remote_path: format!("/var/backups/tenants/{rel}"),
            relative_path: rel.into(),
            file_name: name.into(),
            size: 100,
            mtime,
        };
        let input = vec![
            mk("tenant-a/db-1.sql.gz", "db-1.sql.gz", 100),
            mk("tenant-a/db-2.sql.gz", "db-2.sql.gz", 300),
            mk("tenant-a/db-3.sql.gz", "db-3.sql.gz", 200),
            mk("tenant-b/db-a.sql.gz", "db-a.sql.gz", 500),
            mk("tenant-b/db-b.sql.gz", "db-b.sql.gz", 400),
        ];
        let picked = apply_latest_per_subdir(input, 1);
        let rels: Vec<&str> = picked.iter().map(|f| f.relative_path.as_str()).collect();
        assert_eq!(rels, vec!["tenant-a/db-2.sql.gz", "tenant-b/db-a.sql.gz"]);
    }

    #[test]
    fn test_dir_exclude_matcher_exact_nested_glob_and_validation() {
        let matcher = DirExcludeMatcher::build(&[
            " /demo/ ".into(),
            "tmp_*".into(),
            "region_cn/staging".into(),
            "region_*/qa_*".into(),
            "".into(),
        ])
        .unwrap();

        // Exact folder name matches both top-level and nested occurrences, but not prefix-similar names
        assert!(matcher.is_excluded("demo", "demo"));
        assert!(matcher.is_excluded("demo", "other/demo"));
        assert!(!matcher.is_excluded("demo_prod", "demo_prod"));

        // Glob folder name
        assert!(matcher.is_excluded("tmp_123", "tmp_123"));
        assert!(matcher.is_excluded("tmp_abc", "nested/tmp_abc"));
        assert!(!matcher.is_excluded("prod", "prod"));

        // Nested relative folder path + descendants
        assert!(matcher.is_excluded("staging", "region_cn/staging"));
        assert!(matcher.is_excluded("sub", "region_cn/staging/sub"));
        assert!(!matcher.is_excluded("staging", "region_us/staging"));

        // Nested path glob
        assert!(matcher.is_excluded("qa_01", "region_eu/qa_01"));
        assert!(!matcher.is_excluded("prod_01", "region_eu/prod_01"));

        // Invalid traversal / control chars / root are rejected
        assert!(DirExcludeMatcher::build(&["../etc".into()]).is_err());
        assert!(DirExcludeMatcher::build(&["a/../b".into()]).is_err());
        assert!(DirExcludeMatcher::build(&["a\\b".into()]).is_err());
        assert!(DirExcludeMatcher::build(&["/".into()]).is_err());
    }
}
