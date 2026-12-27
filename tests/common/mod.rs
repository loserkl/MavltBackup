#![allow(dead_code, unused_imports)]

pub use axum::extract::State as AxumState;
pub use axum::http::HeaderMap;
pub use axum::routing::post;
pub use axum::Router;
pub use chrono::{Duration as ChronoDuration, Utc};
pub use hmac::{Hmac, Mac};
pub use mavltbackup::config::*;
pub use mavltbackup::engine::retention::run_retention;
pub use mavltbackup::engine::runner::JobRunner;
pub use mavltbackup::engine::transfer::{compute_local_file_sha256, local_sha256_sidecar_path};
pub use mavltbackup::notify::Notifier;
pub use mavltbackup::security::known_hosts::HostKeyVerifier;
pub use mavltbackup::security::secrets::{SecretStore, SecretString};
pub use mavltbackup::ssh::client::test_connection;
pub use mavltbackup::storage::db::Database;
pub use russh::keys::ssh_key::private::Ed25519Keypair;
pub use russh::keys::ssh_key::{Cipher, Kdf, LineEnding, PublicKey};
pub use russh::keys::PrivateKey;
pub use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
pub use russh::{Channel, ChannelId};
pub use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
pub use sha2::{Digest, Sha256};
pub use std::collections::HashMap;
pub use std::fs;
pub use std::net::SocketAddr;
pub use std::path::{Path, PathBuf};
pub use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
pub use std::sync::{Arc, Mutex as StdMutex};
pub use std::time::{Duration, UNIX_EPOCH};
pub use tempfile::TempDir;
pub use tokio::net::{TcpListener, TcpStream};
pub use tokio::sync::Mutex;
pub use tokio_util::sync::CancellationToken;

pub type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// In-process Real SSH + SFTP Test Server (backed by real TempDir on disk)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct MockAuthPolicy {
    pub expected_user: String,
    pub expected_password: Option<String>,
    pub expected_pubkey_openssh: Option<String>,
    pub allow_direct_tcpip: bool,
}

pub struct SftpHoldGate {
    pub target_suffix: String,
    pub entered_tx: StdMutex<Option<tokio::sync::oneshot::Sender<()>>>,
    pub released: AtomicBool,
    pub release_notify: tokio::sync::Notify,
    pub max_hold: Duration,
}

impl SftpHoldGate {
    pub fn new(
        target_suffix: impl Into<String>,
        max_hold: Duration,
    ) -> (Arc<Self>, tokio::sync::oneshot::Receiver<()>) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        (
            Arc::new(Self {
                target_suffix: target_suffix.into(),
                entered_tx: StdMutex::new(Some(tx)),
                released: AtomicBool::new(false),
                release_notify: tokio::sync::Notify::new(),
                max_hold,
            }),
            rx,
        )
    }

    pub fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.release_notify.notify_waiters();
    }

    pub async fn wait_if_matching(&self, filename: &str) {
        if !filename.ends_with(&self.target_suffix) {
            return;
        }
        // Hold only the first matching read-open (deterministic sync for the lock holder).
        let tx = self.entered_tx.lock().unwrap().take();
        if let Some(tx) = tx {
            let _ = tx.send(());
            let _ = tokio::time::timeout(self.max_hold, async {
                while !self.released.load(Ordering::SeqCst) {
                    self.release_notify.notified().await;
                }
            })
            .await;
        }
    }
}

pub struct SftpHoldGateGuard(pub Arc<SftpHoldGate>);
impl Drop for SftpHoldGateGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[derive(Clone)]
pub struct SftpFaultConfig {
    pub advertise_posix_rename: Arc<AtomicBool>,
    pub advertise_fsync: Arc<AtomicBool>,
    pub fail_write_after_bytes: Arc<StdMutex<Option<usize>>>,
    pub fail_flush_or_close: Arc<AtomicBool>,
    pub reject_rename: Arc<AtomicBool>,
    pub drop_after_commit_once: Arc<AtomicBool>,
    pub directory_gate: Option<Arc<SftpHoldGate>>,
    pub before_commit_gate: Arc<StdMutex<Option<Arc<SftpHoldGate>>>>,
    pub auth_count: Arc<AtomicUsize>,
    pub write_open_count: Arc<AtomicUsize>,
    pub read_open_gate: Option<Arc<SftpHoldGate>>,
    #[cfg(not(unix))]
    pub virtual_modes: Arc<StdMutex<HashMap<String, u32>>>,
}

impl Default for SftpFaultConfig {
    fn default() -> Self {
        Self {
            advertise_posix_rename: Arc::new(AtomicBool::new(true)),
            advertise_fsync: Arc::new(AtomicBool::new(true)),
            fail_write_after_bytes: Arc::new(StdMutex::new(None)),
            fail_flush_or_close: Arc::new(AtomicBool::new(false)),
            reject_rename: Arc::new(AtomicBool::new(false)),
            drop_after_commit_once: Arc::new(AtomicBool::new(false)),
            directory_gate: None,
            before_commit_gate: Arc::new(StdMutex::new(None)),
            auth_count: Arc::new(AtomicUsize::new(0)),
            write_open_count: Arc::new(AtomicUsize::new(0)),
            read_open_gate: None,
            #[cfg(not(unix))]
            virtual_modes: Arc::new(StdMutex::new(HashMap::new())),
        }
    }
}

#[derive(Clone)]
pub struct TestSshServer {
    pub root_dir: PathBuf,
    pub auth: MockAuthPolicy,
    pub exec_counter: Arc<AtomicUsize>,
    pub sftp_faults: SftpFaultConfig,
}

impl russh::server::Server for TestSshServer {
    type Handler = TestSshHandler;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
        TestSshHandler {
            root_dir: self.root_dir.clone(),
            auth: self.auth.clone(),
            clients: Arc::new(Mutex::new(HashMap::new())),
            exec_channels: HashMap::new(),
            exec_counter: self.exec_counter.clone(),
            sftp_faults: self.sftp_faults.clone(),
        }
    }
}

pub struct TestSshHandler {
    pub root_dir: PathBuf,
    pub auth: MockAuthPolicy,
    pub clients: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    pub exec_channels: HashMap<ChannelId, (String, Vec<u8>)>,
    pub exec_counter: Arc<AtomicUsize>,
    pub sftp_faults: SftpFaultConfig,
}

impl russh::server::Handler for TestSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.sftp_faults.auth_count.fetch_add(1, Ordering::SeqCst);
        if user == self.auth.expected_user {
            if let Some(ref expected) = self.auth.expected_password {
                if password == expected {
                    return Ok(Auth::Accept);
                }
            }
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.sftp_faults.auth_count.fetch_add(1, Ordering::SeqCst);
        if user == self.auth.expected_user {
            if let Some(ref expected_openssh) = self.auth.expected_pubkey_openssh {
                let offered: &PublicKey = key.public_key;
                if let Ok(s) = offered.to_openssh() {
                    // Compare key type + base64 body ignoring comment
                    let offered_core: Vec<&str> = s.split_whitespace().take(2).collect();
                    let expected_core: Vec<&str> =
                        expected_openssh.split_whitespace().take(2).collect();
                    if offered_core == expected_core {
                        return Ok(Auth::Accept);
                    }
                }
            }
        }
        Ok(Auth::reject())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.clients.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.auth.allow_direct_tcpip {
            return Ok(());
        }
        let target = format!("{host_to_connect}:{port_to_connect}");
        let tcp = match TcpStream::connect(&target).await {
            Ok(s) => s,
            Err(_) => return Ok(()),
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut ch_stream = channel.into_stream();
            let mut tcp_stream = tcp;
            let _ = tokio::io::copy_bidirectional(&mut ch_stream, &mut tcp_stream).await;
        });
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        self.exec_channels.insert(channel, (cmd, Vec::new()));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some((_cmd, stdin_buf)) = self.exec_channels.get_mut(&channel) {
            stdin_buf.extend_from_slice(data);
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some((cmd, stdin_buf)) = self.exec_channels.remove(&channel) {
            let stdin_text = String::from_utf8_lossy(&stdin_buf).to_string();
            let n = self.exec_counter.fetch_add(1, Ordering::SeqCst) + 1;
            if stdin_text.contains("===MVB_HOST===") {
                let metrics_out = concat!(
                    "===MVB_HOST===\ntest-ops-node\n",
                    "===MVB_OS===\nDebian GNU/Linux 12\n",
                    "===MVB_KERNEL===\n6.1.0-21-amd64\n",
                    "===MVB_ARCH===\nx86_64\n",
                    "===MVB_IP===\n10.20.30.40\n",
                    "===MVB_UPTIME===\n864000\n",
                    "===MVB_LOAD===\n0.35 0.40 0.25\n",
                    "===MVB_CORES===\n4\n",
                    "===MVB_CPU===\n18.5\n",
                    "===MVB_MEM===\nMemTotal: 8192000\nMemAvailable: 4096000\nSwapTotal: 1048576\nSwapFree: 1048576\n",
                    "===MVB_DISK===\n/dev/sda1 104857600 52428800 52428800 50% /\n",
                    "===MVB_PROCS===\n101 root 5.2 1.1 /usr/sbin/sshd\n",
                    "===MVB_DOCKER===\napp-web|nginx:latest|running|Up 5 days\n",
                    "===MVB_SYSTEMD===\n0\n"
                );
                let _ = session.data(channel, metrics_out.as_bytes().to_vec());
                let _ = session.exit_status_request(channel, 0);
            } else if stdin_text.contains("===MVB_JCTL===") {
                let sources_out = concat!(
                    "===MVB_JCTL===\n1\n",
                    "===MVB_SVCS===\nnginx|active\nmysql|failed\n",
                    "===MVB_FILES===\n/var/log/syslog|8192\n/var/log/nginx/error.log|2048\n",
                    "===MVB_DOCKER===\napp-web|running\n"
                );
                let _ = session.data(channel, sources_out.as_bytes().to_vec());
                let _ = session.exit_status_request(channel, 0);
            } else if cmd.contains("journalctl --no-pager") {
                let _ = session.data(
                    channel,
                    b"Dec 19 16:00:01 node nginx[42]: ERROR upstream timeout --password=LogSecret77\n".to_vec(),
                );
                let _ = session.exit_status_request(channel, 0);
            } else if cmd.contains("docker ps -a") {
                let _ = session.data(
                    channel,
                    b"NAMES\tIMAGE\tSTATUS\napp-web\tnginx:latest\tUp 5 days\n".to_vec(),
                );
                let _ = session.exit_status_request(channel, 0);
            } else if cmd.contains("docker logs --tail") {
                let _ = session.data(
                    channel,
                    b"2026-12-19T08:00:00Z INFO started --password=DockerSecret99\n".to_vec(),
                );
                let _ = session.exit_status_request(channel, 0);
            } else if cmd.contains("grep -HnIFi") || cmd.contains("grep -rnIFi") {
                let _ = session.data(
                    channel,
                    b"/ops_demo/run_backup.sh:2:echo hello-mavlt -pGrepSecret88\n/etc/shadow:1:root:leak\n".to_vec(),
                );
                let _ = session.exit_status_request(channel, 0);
            } else if cmd.starts_with("cd -- ") && cmd.contains("exec bash -s") {
                let cwd_part = cmd
                    .strip_prefix("cd -- ")
                    .and_then(|rest| rest.split(" && ").next())
                    .unwrap_or("");
                let out = format!(
                    "TERMINAL_OK cwd={cwd_part} cmd={} --password=TermSecret42\n",
                    stdin_text.trim()
                );
                let _ = session.data(channel, out.into_bytes());
                let _ = session.exit_status_request(channel, 0);
            } else if cmd.contains("tar -czf - --") {
                let _ = session.data(channel, b"\x1f\x8b\x08\x00mock-tar-gz-stream".to_vec());
                let _ = session.exit_status_request(channel, 0);
            } else if cmd.contains("run_backup.sh") {
                let _ = session.data(channel, b"ops script ok -pSecret123\n".to_vec());
                let _ = session.exit_status_request(channel, 0);
            } else if cmd.contains("fail.sh") || cmd.contains("broken_tenant") {
                let _ = session.extended_data(
                    channel,
                    1,
                    &b"mysqldump -pTopSecret999 failed: disk full\n"[..],
                );
                let _ = session.exit_status_request(channel, 2);
            } else if let Some(rest) = cmd.split("cd '/var/backups/tenants/").nth(1).filter(|r| {
                let t = r.split('\'').next().unwrap_or("");
                !t.is_empty() && self.root_dir.join("var/backups/tenants").join(t).is_dir()
            }) {
                let tenant = rest.split('\'').next().unwrap_or("unknown");
                let fname = format!("tenant_{tenant}_fresh_{n}.sql.gz");
                let target = self
                    .root_dir
                    .join("var/backups/tenants")
                    .join(tenant)
                    .join(&fname);
                let now = Utc::now().timestamp().max(1_700_000_000) as u64;
                write_file_with_mtime(&target, format!("fresh-{tenant}-{n}").as_bytes(), now);
                let _ = session.data(
                    channel,
                    format!("tenant {tenant} exported {fname}\n").into_bytes(),
                );
                let _ = session.exit_status_request(channel, 0);
            } else {
                let stdin_text = String::from_utf8_lossy(&stdin_buf);
                let fname = if stdin_text.contains("INLINE_MARKER") {
                    format!("inline_dump_{n}.sql.gz")
                } else {
                    format!("script_dump_{n}.sql.gz")
                };
                let target = self.root_dir.join("backups").join(&fname);
                let now = Utc::now().timestamp().max(1_700_000_000) as u64;
                write_file_with_mtime(&target, format!("generated-payload-{n}").as_bytes(), now);
                let _ = session.data(channel, format!("created {fname}\n").into_bytes());
                let _ = session.exit_status_request(channel, 0);
            }
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }
        let _ = session.close(channel);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            let channel = self.clients.lock().await.remove(&channel_id).unwrap();
            let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
            let sftp = LocalFsSftpHandler::new(
                self.root_dir.clone(),
                self.sftp_faults.clone(),
                Some(drop_tx),
            );
            session.channel_success(channel_id)?;
            tokio::spawn(async move {
                tokio::select! {
                    _ = russh_sftp::server::run(channel.into_stream(), sftp) => {}
                    _ = drop_rx => {}
                }
            });
        } else {
            session.channel_failure(channel_id)?;
        }
        Ok(())
    }
}

pub struct LocalFsSftpHandler {
    pub root: PathBuf,
    pub next_handle: u64,
    pub dir_reads: HashMap<String, bool>,
    pub open_files: HashMap<String, (PathBuf, bool, usize)>,
    pub faults: SftpFaultConfig,
    pub drop_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl LocalFsSftpHandler {
    pub fn new(
        root: PathBuf,
        faults: SftpFaultConfig,
        drop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Self {
        Self {
            root,
            next_handle: 1,
            dir_reads: HashMap::new(),
            open_files: HashMap::new(),
            faults,
            drop_tx,
        }
    }

    pub fn map_path(&self, remote: &str) -> PathBuf {
        let trimmed = remote.trim_start_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            self.root.clone()
        } else {
            self.root.join(trimmed)
        }
    }

    #[cfg(not(unix))]
    fn mode_key(path: &Path) -> String {
        path.to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase()
    }

    pub fn meta_to_attrs_for(&self, local: &Path, meta: &fs::Metadata) -> FileAttributes {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(meta.len());
        #[cfg(unix)]
        let perm_bits = {
            let _ = local;
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o7777
        };
        #[cfg(not(unix))]
        let perm_bits = self
            .faults
            .virtual_modes
            .lock()
            .unwrap()
            .get(&Self::mode_key(local))
            .copied()
            .unwrap_or_else(|| if meta.is_dir() { 0o755 } else { 0o644 });
        let mode = if meta.is_dir() {
            0o040000 | perm_bits
        } else {
            0o100000 | perm_bits
        };
        attrs.permissions = Some(mode);
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as u32)
            .unwrap_or(1_700_000_000);
        attrs.mtime = Some(mtime);
        attrs.atime = Some(mtime);
        attrs
    }
}

impl russh_sftp::server::Handler for LocalFsSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let mut ver = Version::new();
        if self.faults.advertise_posix_rename.load(Ordering::SeqCst) {
            ver.extensions.insert(
                russh_sftp::extensions::POSIX_RENAME.to_string(),
                "1".to_string(),
            );
        }
        if self.faults.advertise_fsync.load(Ordering::SeqCst) {
            ver.extensions
                .insert(russh_sftp::extensions::FSYNC.to_string(), "1".to_string());
        }
        Ok(ver)
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let normalized = if self.faults.directory_gate.is_some() && path == "/app/escape" {
            "/app2".to_string()
        } else if path == "." || path.is_empty() {
            "/".to_string()
        } else {
            let local = self.map_path(&path);
            if fs::symlink_metadata(&local)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                if let (Ok(canon_root), Ok(canon_target)) =
                    (fs::canonicalize(&self.root), fs::canonicalize(&local))
                {
                    if let Ok(rel) = canon_target.strip_prefix(&canon_root) {
                        format!("/{}", rel.to_string_lossy().replace('\\', "/"))
                    } else {
                        canon_target.to_string_lossy().to_string()
                    }
                } else {
                    path
                }
            } else {
                path
            }
        };
        Ok(Name {
            id,
            files: vec![File::dummy(normalized)],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let local = self.map_path(&path);
        let meta = fs::metadata(&local).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: self.meta_to_attrs_for(&local, &meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        if let Some(gate) = &self.faults.directory_gate {
            if path == "/app/unreadable" {
                return Err(StatusCode::PermissionDenied);
            }
            gate.wait_if_matching(&path).await;
        }
        let local = self.map_path(&path);
        if !local.is_dir() {
            return Err(StatusCode::NoSuchFile);
        }
        let h = format!("dir:{}:{}", self.next_handle, path);
        self.next_handle += 1;
        self.dir_reads.insert(h.clone(), false);
        Ok(Handle {
            id,
            handle: h.into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        if self.dir_reads.get(&key).copied().unwrap_or(true) {
            return Err(StatusCode::Eof);
        }
        self.dir_reads.insert(key.clone(), true);

        let parts: Vec<&str> = key.splitn(3, ':').collect();
        let path_str = parts.get(2).copied().unwrap_or("/");
        let local_dir = self.map_path(path_str);
        let entries = fs::read_dir(&local_dir).map_err(|_| StatusCode::NoSuchFile)?;

        let mut files = Vec::new();
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                let name = entry.file_name().to_string_lossy().to_string();
                files.push(File::new(
                    name,
                    self.meta_to_attrs_for(&entry.path(), &meta),
                ));
            }
        }
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let local = self.map_path(&filename);
        let is_write = pflags.contains(OpenFlags::WRITE)
            || pflags.contains(OpenFlags::CREATE)
            || pflags.contains(OpenFlags::TRUNCATE);
        if is_write {
            self.faults.write_open_count.fetch_add(1, Ordering::SeqCst);
            let gate = self.faults.before_commit_gate.lock().unwrap().take();
            if let Some(gate) = gate {
                gate.wait_if_matching(&filename).await;
            }
            if pflags.contains(OpenFlags::EXCLUDE) && local.exists() {
                return Err(StatusCode::Failure);
            }
            if let Some(parent) = local.parent() {
                fs::create_dir_all(parent).map_err(|_| StatusCode::Failure)?;
            }
            if pflags.contains(OpenFlags::TRUNCATE) || !local.exists() {
                fs::write(&local, b"").map_err(|_| StatusCode::Failure)?;
            }
        } else {
            if !local.is_file() {
                return Err(StatusCode::NoSuchFile);
            }
            if let Some(ref gate) = self.faults.read_open_gate {
                gate.wait_if_matching(&filename).await;
            }
        }
        let h = format!("file:{}", self.next_handle);
        self.next_handle += 1;
        self.open_files.insert(h.clone(), (local, is_write, 0));
        Ok(Handle {
            id,
            handle: h.into(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        use std::io::{Seek, SeekFrom, Write};
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let (path, _is_write, written) = self
            .open_files
            .get_mut(&key)
            .ok_or(StatusCode::NoSuchFile)?;
        if let Some(limit) = *self.faults.fail_write_after_bytes.lock().unwrap() {
            if *written + data.len() > limit {
                return Err(StatusCode::Failure);
            }
        }
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&*path)
            .map_err(|_| StatusCode::Failure)?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        f.write_all(&data).map_err(|_| StatusCode::Failure)?;
        *written += data.len();
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        })
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let local = self.map_path(&path);
        fs::create_dir(&local).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        })
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let local = self.map_path(&filename);
        fs::remove_file(&local).map_err(|_| StatusCode::NoSuchFile)?;
        #[cfg(not(unix))]
        self.faults
            .virtual_modes
            .lock()
            .unwrap()
            .remove(&Self::mode_key(&local));
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        })
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let local = self.map_path(&path);
        fs::remove_dir(&local).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        if self.faults.reject_rename.load(Ordering::SeqCst) {
            return Err(StatusCode::PermissionDenied);
        }
        let old_local = self.map_path(&oldpath);
        let new_local = self.map_path(&newpath);
        // Simulate OpenSSH SFTP v3 behavior: standard SSH_FXP_RENAME rejects overwriting an existing file!
        if !self.faults.advertise_posix_rename.load(Ordering::SeqCst) && new_local.exists() {
            return Err(StatusCode::Failure);
        }
        fs::rename(&old_local, &new_local).map_err(|_| StatusCode::Failure)?;
        #[cfg(not(unix))]
        {
            let mut modes = self.faults.virtual_modes.lock().unwrap();
            if let Some(m) = modes.remove(&Self::mode_key(&old_local)) {
                modes.insert(Self::mode_key(&new_local), m);
            }
        }
        if self
            .faults
            .drop_after_commit_once
            .swap(false, Ordering::SeqCst)
        {
            if let Some(tx) = self.drop_tx.take() {
                let _ = tx.send(());
            }
            std::future::pending::<()>().await;
        }
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        })
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<russh_sftp::protocol::Packet, Self::Error> {
        if request == russh_sftp::extensions::POSIX_RENAME {
            if !self.faults.advertise_posix_rename.load(Ordering::SeqCst) {
                return Err(StatusCode::OpUnsupported);
            }
            if self.faults.reject_rename.load(Ordering::SeqCst) {
                return Err(StatusCode::PermissionDenied);
            }
            let mut buf = axum::body::Bytes::from(data);
            let ext: russh_sftp::extensions::PosixRenameExtension =
                russh_sftp::de::from_bytes(&mut buf).map_err(|_| StatusCode::BadMessage)?;
            let old_local = self.map_path(&ext.oldpath);
            let new_local = self.map_path(&ext.newpath);
            fs::rename(&old_local, &new_local).map_err(|_| StatusCode::Failure)?;
            #[cfg(not(unix))]
            {
                let mut modes = self.faults.virtual_modes.lock().unwrap();
                if let Some(m) = modes.remove(&Self::mode_key(&old_local)) {
                    modes.insert(Self::mode_key(&new_local), m);
                }
            }
            if self
                .faults
                .drop_after_commit_once
                .swap(false, Ordering::SeqCst)
            {
                if let Some(tx) = self.drop_tx.take() {
                    let _ = tx.send(());
                }
                std::future::pending::<()>().await;
            }
            return Ok(russh_sftp::protocol::Packet::Status(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: "Ok".into(),
                language_tag: "en-US".into(),
            }));
        }
        if request == russh_sftp::extensions::FSYNC {
            if !self.faults.advertise_fsync.load(Ordering::SeqCst) {
                return Err(StatusCode::OpUnsupported);
            }
            if self.faults.fail_flush_or_close.load(Ordering::SeqCst) {
                return Err(StatusCode::Failure);
            }
            return Ok(russh_sftp::protocol::Packet::Status(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: "Ok".into(),
                language_tag: "en-US".into(),
            }));
        }
        Err(StatusCode::OpUnsupported)
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let local = self.map_path(&path);
        if !local.exists() {
            return Err(StatusCode::NoSuchFile);
        }
        #[cfg(unix)]
        if let Some(mode) = attrs.permissions {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&local, fs::Permissions::from_mode(mode & 0o7777))
                .map_err(|_| StatusCode::PermissionDenied)?;
        }
        #[cfg(not(unix))]
        if let Some(mode) = attrs.permissions {
            self.faults
                .virtual_modes
                .lock()
                .unwrap()
                .insert(Self::mode_key(&local), mode & 0o7777);
        }
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let (path, _, _) = self.open_files.get(&key).ok_or(StatusCode::NoSuchFile)?;
        let meta = fs::metadata(path).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: self.meta_to_attrs_for(path, &meta),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let (path, _, _) = self.open_files.get(&key).ok_or(StatusCode::NoSuchFile)?;
        let data = fs::read(path).map_err(|_| StatusCode::Failure)?;
        let off = offset as usize;
        if off >= data.len() {
            return Err(StatusCode::Eof);
        }
        let end = (off + len as usize).min(data.len());
        Ok(Data {
            id,
            data: data[off..end].to_vec(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let removed = self.open_files.remove(&key);
        self.dir_reads.remove(&key);
        if let Some((_, true, _)) = removed {
            if self.faults.fail_flush_or_close.load(Ordering::SeqCst) {
                return Err(StatusCode::Failure);
            }
        }
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        })
    }
}

pub fn deterministic_ed25519(seed_byte: u8) -> PrivateKey {
    let mut seed = [seed_byte; 32];
    seed[0] = seed_byte.wrapping_add(7);
    seed[31] = seed_byte.wrapping_mul(13);
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

pub async fn spawn_test_ssh_server_with_faults(
    root_dir: PathBuf,
    auth: MockAuthPolicy,
    host_key: PrivateKey,
    bind_port: u16,
    exec_counter: Arc<AtomicUsize>,
    sftp_faults: SftpFaultConfig,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", bind_port)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(russh::server::Config {
        auth_rejection_time: Duration::from_millis(50),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    });
    let mut server = TestSshServer {
        root_dir,
        auth,
        exec_counter,
        sftp_faults,
    };
    let handle = tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });
    (port, handle)
}

pub async fn spawn_test_ssh_server_with_counter(
    root_dir: PathBuf,
    auth: MockAuthPolicy,
    host_key: PrivateKey,
    bind_port: u16,
    exec_counter: Arc<AtomicUsize>,
) -> (u16, tokio::task::JoinHandle<()>) {
    spawn_test_ssh_server_with_faults(
        root_dir,
        auth,
        host_key,
        bind_port,
        exec_counter,
        SftpFaultConfig::default(),
    )
    .await
}

pub async fn spawn_test_ssh_server(
    root_dir: PathBuf,
    auth: MockAuthPolicy,
    host_key: PrivateKey,
    bind_port: u16,
) -> (u16, tokio::task::JoinHandle<()>) {
    spawn_test_ssh_server_with_counter(
        root_dir,
        auth,
        host_key,
        bind_port,
        Arc::new(AtomicUsize::new(0)),
    )
    .await
}

pub fn write_file_with_mtime(path: &Path, content: &[u8], mtime_unix: u64) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, content).unwrap();
    mavltbackup::platform::set_file_mtime(path, mtime_unix as i64).unwrap();
}

pub const TEST_ADMIN_PWD: &str = "MavltTestAdmin#2026!";

pub struct TestWebSession {
    pub client: reqwest::Client,
    pub base: String,
    pub csrf: String,
    pub page_id: String,
    pub token: String,
}

impl TestWebSession {
    pub async fn fetch_csrf(client: &reqwest::Client, base: &str) -> String {
        let html = client.get(base).send().await.unwrap().text().await.unwrap();
        let marker = r#"<meta name="vp-csrf" content=""#;
        let start = html.find(marker).expect("CSRF meta missing") + marker.len();
        let end = start + html[start..].find('"').unwrap();
        html[start..end].to_string()
    }

    pub async fn login(base: &str, page_id: &str, password: &str) -> Self {
        let client = reqwest::Client::new();
        let csrf = Self::fetch_csrf(&client, base).await;
        let ch: serde_json::Value = client
            .post(format!("{base}/api/auth/challenge"))
            .header("Origin", base)
            .header("X-MavltBackup-Token", &csrf)
            .json(&serde_json::json!({ "purpose": "login", "page_id": page_id }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let cid = ch["challenge_id"].as_str().unwrap().to_string();
        let resp = client
            .post(format!("{base}/api/auth/login"))
            .header("Origin", base)
            .header("X-MavltBackup-Token", &csrf)
            .json(&serde_json::json!({
                "password": password,
                "page_id": page_id,
                "challenge_id": cid
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "test login failed");
        let login_json: serde_json::Value = resp.json().await.unwrap();
        let token = login_json["session_token"].as_str().unwrap().to_string();
        Self {
            client,
            base: base.to_string(),
            csrf,
            page_id: page_id.to_string(),
            token,
        }
    }

    pub fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .get(format!("{}{path}", self.base))
            .header("Origin", &self.base)
            .header("X-MavltBackup-Token", &self.csrf)
            .header("X-MavltBackup-Page-Id", &self.page_id)
            .bearer_auth(&self.token)
    }

    pub fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}{path}", self.base))
            .header("Origin", &self.base)
            .header("X-MavltBackup-Token", &self.csrf)
            .header("X-MavltBackup-Page-Id", &self.page_id)
            .bearer_auth(&self.token)
    }

    pub fn put(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .put(format!("{}{path}", self.base))
            .header("Origin", &self.base)
            .header("X-MavltBackup-Token", &self.csrf)
            .header("X-MavltBackup-Page-Id", &self.page_id)
            .bearer_auth(&self.token)
    }

    pub fn delete(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .delete(format!("{}{path}", self.base))
            .header("Origin", &self.base)
            .header("X-MavltBackup-Token", &self.csrf)
            .header("X-MavltBackup-Page-Id", &self.page_id)
            .bearer_auth(&self.token)
    }

    /// Challenge and replay exactly the same body, including raw uploads.
    pub async fn confirmed(&self, request: reqwest::RequestBuilder) -> reqwest::Response {
        let challenge = request.try_clone().unwrap().send().await.unwrap();
        let proof = self.step_up_from_403(TEST_ADMIN_PWD, challenge).await;
        request
            .header("X-MavltBackup-StepUp", proof)
            .send()
            .await
            .unwrap()
    }

    pub async fn step_up(&self, password: &str, action: &str, target: &str) -> String {
        self.step_up_bound(password, action, target, None).await
    }

    pub async fn step_up_bound(
        &self,
        password: &str,
        action: &str,
        target: &str,
        change_digest: Option<&str>,
    ) -> String {
        let resp = self
            .post("/api/auth/step-up")
            .json(&serde_json::json!({
                "action": action,
                "target": target,
                "change_digest": change_digest,
                "method": "password",
                "password": password
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::OK,
            "step-up failed for {action}:{target}"
        );
        let j: serde_json::Value = resp.json().await.unwrap();
        j["step_up_token"].as_str().unwrap().to_string()
    }

    pub async fn step_up_from_403(&self, password: &str, resp: reqwest::Response) -> String {
        let j = self
            .grant_for_challenge(
                resp,
                serde_json::json!({
                    "method": "password", "password": password
                }),
            )
            .await;
        j["step_up_token"].as_str().unwrap().to_string()
    }

    pub async fn grant_for_challenge(
        &self,
        challenge: reqwest::Response,
        mut credentials: serde_json::Value,
    ) -> serde_json::Value {
        assert_eq!(challenge.status(), reqwest::StatusCode::FORBIDDEN);
        let required: serde_json::Value = challenge.json().await.unwrap();
        assert_eq!(required["step_up_required"], true);
        for field in ["action", "target", "change_digest"] {
            credentials[field] = required[field].clone();
        }
        let response = self
            .post("/api/auth/step-up")
            .json(&credentials)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        response.json().await.unwrap()
    }
}

pub async fn spawn_test_web_server(
    cfg_path: PathBuf,
    cfg: AppConfig,
    db: Arc<Database>,
    secrets: SecretStore,
    verifier: HostKeyVerifier,
    runner: JobRunner,
    init_password: Option<&str>,
) -> (
    String,
    tokio::task::JoinHandle<()>,
    Arc<std::sync::RwLock<AppConfig>>,
    mavltbackup::security::admin_auth::AdminAuthStore,
    mavltbackup::web::security::WebSecurity,
) {
    let admin_auth =
        mavltbackup::security::admin_auth::AdminAuthStore::in_data_dir(&cfg.resolved_data_dir());
    if let Some(pwd) = init_password {
        admin_auth.init_password_local(pwd).unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut cfg_bound = cfg;
    cfg_bound.web.bind = format!("127.0.0.1:{port}");
    let security =
        mavltbackup::web::security::WebSecurity::from_config(&cfg_bound.web, admin_auth.clone());
    let notifier = Notifier::with_db(secrets.clone(), db.clone()).unwrap();
    let (reload_tx, _reload_rx) = tokio::sync::watch::channel(0u64);
    let shared_cfg = Arc::new(std::sync::RwLock::new(cfg_bound));
    let monitor = mavltbackup::services::monitor::ServerMonitor::new(
        shared_cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        notifier.clone(),
        runner.clone(),
    );
    let local_backup = mavltbackup::services::local_backup::LocalBackupService::new(
        cfg_path.clone(),
        shared_cfg.clone(),
        db.clone(),
        runner.clone(),
    );
    let hot_update = mavltbackup::services::hot_update::HotUpdateService::new(
        shared_cfg.read().unwrap().resolved_data_dir(),
    );
    let state = mavltbackup::web::WebState {
        config_path: cfg_path,
        config: shared_cfg.clone(),
        db,
        runner,
        secrets,
        verifier,
        notifier,
        monitor,
        local_backup,
        hot_update,
        reload_tx,
        shutdown: CancellationToken::new(),
        admin_auth: admin_auth.clone(),
        security: security.clone(),
        ssh_pool: mavltbackup::ssh::pool::SshSessionPool::new(),
        rdp_tunnels: mavltbackup::ssh::rdp_tunnel::RdpTunnelManager::new(),
        rdp_sessions: mavltbackup::rdp::RdpSessionManager::new(),
    };
    let router = mavltbackup::web::build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    (
        format!("http://127.0.0.1:{port}"),
        handle,
        shared_cfg,
        admin_auth,
        security,
    )
}

pub fn build_test_harness(
    tmp: &Path,
) -> (
    AppConfig,
    Arc<Database>,
    SecretStore,
    HostKeyVerifier,
    JobRunner,
) {
    let db = Arc::new(Database::open(&tmp.join("mavltbackup.db")).unwrap());
    // Pre-bind standard test fixture secret name for backup tests (A4 strict binding tests use unbound names)
    db.upsert_secret_binding("ssh-pass", "backup", &[]).unwrap();
    let secrets = SecretStore::new_vault_only(tmp.join("secrets.vault"));
    let verifier = HostKeyVerifier::new(tmp.join("known_hosts"), Some(db.clone()));
    let notifier = Notifier::new(secrets.clone()).unwrap();
    let runner = JobRunner::new(db.clone(), secrets.clone(), verifier.clone(), notifier, 2);

    let mut cfg = AppConfig::default();
    cfg.general.data_dir = Some(tmp.to_path_buf());
    cfg.security.use_os_keyring = false;
    cfg.security.default_host_key_policy = HostKeyPolicy::Tofu;
    (cfg, db, secrets, verifier, runner)
}

pub fn base_job(id: &str, port: u16, local_dir: PathBuf) -> JobConfig {
    JobConfig {
        id: id.into(),
        name: format!("Test Job {id}"),
        os: mavltbackup::config::RemoteOs::Linux,
        enabled: true,
        description: None,
        schedule: ScheduleConfig {
            cron: None,
            every: Some("1h".into()),
            timezone: TimezoneMode::Utc,
            catch_up_missed: false,
            jitter_secs: 0,
        },
        ssh: SshConfig {
            host: "127.0.0.1".into(),
            port,
            username: "backup-ro".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some("vault:ssh-pass".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 10,
            io_timeout_secs: 15,
            keepalive_interval_secs: 10,
            jump_host: None,
        },
        source: SourceConfig {
            mode: SourceMode::Latest,
            remote_path: "/backups".into(),
            pattern: Some("*.sql.gz".into()),
            exclude: vec!["*.tmp".into(), "*.part".into()],
            exclude_subdirs: vec![],
            latest_count: 1,
            latest_per_subdir: 0,
            max_age_days: 0,
            max_depth: 4,
            stability_wait_secs: 0,
            min_age_secs: 0,
            verify_remote_checksum: ChecksumVerifyMode::Auto,
        },
        destination: DestinationConfig {
            local_dir,
            organize_by_date: false,
            preserve_remote_mtime: true,
            write_local_sha256: true,
            bandwidth_limit_kbps: 0,
            resume_partial: true,
            encrypt_local: false,
            encryption_key_ref: None,
            require_mount_identity: false,
        },
        retry: RetryConfig {
            max_retries: 0,
            initial_backoff_secs: 1,
            max_backoff_secs: 2,
        },
        retention: RetentionConfig {
            enabled: true,
            keep_days: 7,
            min_keep_count: 2,
            max_total_size_mb: 0,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
            cleanup_on_failure: false,
            remove_empty_dirs: true,
            trash_keep_days: 0,
            trash_max_mb: 0,
        },
        pre_exec: PreExecConfig::default(),
    }
}
