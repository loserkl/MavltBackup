use crate::config::{SourceConfig, SourceMode};
use crate::error::{Result, MavltBackupError};
use globset::{Glob, GlobSet, GlobSetBuilder};
use russh_sftp::client::SftpSession;
use std::collections::VecDeque;
use std::time::Duration;
use tokio::time::timeout;
use tracing::debug;

#[derive(Debug, Clone)]
pub struct RemoteFile {
    pub remote_path: String,
    /// Relative path inside the job's local destination directory (POSIX-style segments)
    pub relative_path: String,
    pub file_name: String,
    pub size: u64,
    pub mtime: i64,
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
                matched.push(RemoteFile {
                    remote_path: join_remote(&source.remote_path, &name),
                    relative_path: name.clone(),
                    file_name: name,
                    size: meta.len(),
                    mtime: meta.mtime.unwrap_or(0) as i64,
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
                    results.push(RemoteFile {
                        remote_path: full,
                        relative_path: rel,
                        file_name: name,
                        size: meta.len(),
                        mtime: meta.mtime.unwrap_or(0) as i64,
                    });
                }
            }

            results.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
            Ok(results)
        }
    }
}

fn is_checksum_sidecar(name: &str) -> bool {
    name.ends_with(".sha256")
        || name.ends_with(".sha256sum")
        || name.ends_with(".md5")
        || name.ends_with(".md5sum")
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
}
