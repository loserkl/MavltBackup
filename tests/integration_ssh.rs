use axum::extract::State as AxumState;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::Router;
use chrono::{Duration as ChronoDuration, Utc};
use hmac::{Hmac, Mac};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{Cipher, Kdf, LineEnding, PublicKey};
use russh::keys::PrivateKey;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use mavltbackup::config::*;
use mavltbackup::engine::retention::run_retention;
use mavltbackup::engine::runner::JobRunner;
use mavltbackup::engine::transfer::{compute_local_file_sha256, local_sha256_sidecar_path};
use mavltbackup::notify::Notifier;
use mavltbackup::security::known_hosts::HostKeyVerifier;
use mavltbackup::security::secrets::{SecretStore, SecretString};
use mavltbackup::ssh::client::test_connection;
use mavltbackup::storage::db::Database;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// In-process Real SSH + SFTP Test Server (backed by real TempDir on disk)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockAuthPolicy {
    expected_user: String,
    expected_password: Option<String>,
    expected_pubkey_openssh: Option<String>,
    allow_direct_tcpip: bool,
}

struct SftpHoldGate {
    target_suffix: String,
    entered_tx: StdMutex<Option<tokio::sync::oneshot::Sender<()>>>,
    released: AtomicBool,
    release_notify: tokio::sync::Notify,
    max_hold: Duration,
}

impl SftpHoldGate {
    fn new(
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

    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.release_notify.notify_waiters();
    }

    async fn wait_if_matching(&self, filename: &str) {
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

struct SftpHoldGateGuard(Arc<SftpHoldGate>);
impl Drop for SftpHoldGateGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[derive(Clone)]
struct SftpFaultConfig {
    advertise_posix_rename: Arc<AtomicBool>,
    advertise_fsync: Arc<AtomicBool>,
    fail_write_after_bytes: Arc<StdMutex<Option<usize>>>,
    fail_flush_or_close: Arc<AtomicBool>,
    reject_rename: Arc<AtomicBool>,
    drop_after_commit_once: Arc<AtomicBool>,
    directory_gate: Option<Arc<SftpHoldGate>>,
    before_commit_gate: Arc<StdMutex<Option<Arc<SftpHoldGate>>>>,
    auth_count: Arc<AtomicUsize>,
    write_open_count: Arc<AtomicUsize>,
    read_open_gate: Option<Arc<SftpHoldGate>>,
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
        }
    }
}

#[derive(Clone)]
struct TestSshServer {
    root_dir: PathBuf,
    auth: MockAuthPolicy,
    exec_counter: Arc<AtomicUsize>,
    sftp_faults: SftpFaultConfig,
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

struct TestSshHandler {
    root_dir: PathBuf,
    auth: MockAuthPolicy,
    clients: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    exec_channels: HashMap<ChannelId, (String, Vec<u8>)>,
    exec_counter: Arc<AtomicUsize>,
    sftp_faults: SftpFaultConfig,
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
                let _ = session.data(channel, b"NAMES\tIMAGE\tSTATUS\napp-web\tnginx:latest\tUp 5 days\n".to_vec());
                let _ = session.exit_status_request(channel, 0);
            } else if cmd.contains("docker logs --tail") {
                let _ = session.data(
                    channel,
                    b"2026-12-19T08:00:00Z INFO started --password=DockerSecret99\n".to_vec(),
                );
                let _ = session.exit_status_request(channel, 0);
            } else if cmd.contains("grep -rnIFi") {
                let _ = session.data(
                    channel,
                    b"/ops_demo/run_backup.sh:2:echo hello-mavlt -pGrepSecret88\n/etc/shadow:1:root:leak\n".to_vec(),
                );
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
            } else if let Some(rest) = cmd.split("cd '/home/data/backup/").nth(1).filter(|r| {
                let t = r.split('\'').next().unwrap_or("");
                !t.is_empty() && self.root_dir.join("home/data/backup").join(t).is_dir()
            }) {
                let tenant = rest.split('\'').next().unwrap_or("unknown");
                let fname = format!("tenant_{tenant}_fresh_{n}.sql.gz");
                let target = self
                    .root_dir
                    .join("home/data/backup")
                    .join(tenant)
                    .join(&fname);
                let now = Utc::now().timestamp().max(1_700_000_000) as u64;
                write_file_with_mtime(&target, format!("fresh-{tenant}-{n}").as_bytes(), now);
                let _ = session.data(channel, format!("tenant {tenant} exported {fname}\n").into_bytes());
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

struct LocalFsSftpHandler {
    root: PathBuf,
    next_handle: u64,
    dir_reads: HashMap<String, bool>,
    open_files: HashMap<String, (PathBuf, bool, usize)>,
    faults: SftpFaultConfig,
    drop_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl LocalFsSftpHandler {
    fn new(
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

    fn map_path(&self, remote: &str) -> PathBuf {
        let trimmed = remote.trim_start_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            self.root.clone()
        } else {
            self.root.join(trimmed)
        }
    }

    fn meta_to_attrs(meta: &fs::Metadata) -> FileAttributes {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(meta.len());
        #[cfg(unix)]
        let perm_bits = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o7777
        };
        #[cfg(not(unix))]
        let perm_bits = if meta.is_dir() { 0o755 } else { 0o644 };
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
            ver.extensions.insert(
                russh_sftp::extensions::FSYNC.to_string(),
                "1".to_string(),
            );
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
            attrs: Self::meta_to_attrs(&meta),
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
                files.push(File::new(name, Self::meta_to_attrs(&meta)));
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
        let (path, _is_write, written) = self.open_files.get_mut(&key).ok_or(StatusCode::NoSuchFile)?;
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
        f.seek(SeekFrom::Start(offset)).map_err(|_| StatusCode::Failure)?;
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
        if self.faults.drop_after_commit_once.swap(false, Ordering::SeqCst) {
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
            if self.faults.drop_after_commit_once.swap(false, Ordering::SeqCst) {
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
        let _ = attrs;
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
            attrs: Self::meta_to_attrs(&meta),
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

fn deterministic_ed25519(seed_byte: u8) -> PrivateKey {
    let mut seed = [seed_byte; 32];
    seed[0] = seed_byte.wrapping_add(7);
    seed[31] = seed_byte.wrapping_mul(13);
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

async fn spawn_test_ssh_server_with_faults(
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

async fn spawn_test_ssh_server_with_counter(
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

async fn spawn_test_ssh_server(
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

fn write_file_with_mtime(path: &Path, content: &[u8], mtime_unix: u64) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, content).unwrap();
    mavltbackup::platform::set_file_mtime(path, mtime_unix as i64).unwrap();
}

const TEST_ADMIN_PWD: &str = "MavltTestAdmin#2026!";

struct TestWebSession {
    client: reqwest::Client,
    base: String,
    csrf: String,
    page_id: String,
    token: String,
}

impl TestWebSession {
    async fn fetch_csrf(client: &reqwest::Client, base: &str) -> String {
        let html = client.get(base).send().await.unwrap().text().await.unwrap();
        let marker = r#"<meta name="vp-csrf" content=""#;
        let start = html.find(marker).expect("CSRF meta missing") + marker.len();
        let end = start + html[start..].find('"').unwrap();
        html[start..end].to_string()
    }

    async fn login(base: &str, page_id: &str, password: &str) -> Self {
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

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .get(format!("{}{path}", self.base))
            .header("Origin", &self.base)
            .header("X-MavltBackup-Token", &self.csrf)
            .header("X-MavltBackup-Page-Id", &self.page_id)
            .bearer_auth(&self.token)
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}{path}", self.base))
            .header("Origin", &self.base)
            .header("X-MavltBackup-Token", &self.csrf)
            .header("X-MavltBackup-Page-Id", &self.page_id)
            .bearer_auth(&self.token)
    }

    fn delete(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .delete(format!("{}{path}", self.base))
            .header("Origin", &self.base)
            .header("X-MavltBackup-Token", &self.csrf)
            .header("X-MavltBackup-Page-Id", &self.page_id)
            .bearer_auth(&self.token)
    }

    /// Challenge and replay exactly the same body, including raw uploads.
    async fn confirmed(&self, request: reqwest::RequestBuilder) -> reqwest::Response {
        let challenge = request.try_clone().unwrap().send().await.unwrap();
        let proof = self.step_up_from_403(TEST_ADMIN_PWD, challenge).await;
        request.header("X-MavltBackup-StepUp", proof).send().await.unwrap()
    }

    async fn step_up(&self, password: &str, action: &str, target: &str) -> String {
        self.step_up_bound(password, action, target, None).await
    }

    async fn step_up_bound(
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

    async fn step_up_from_403(&self, password: &str, resp: reqwest::Response) -> String {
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

    async fn grant_for_challenge(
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

async fn spawn_test_web_server(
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
    let admin_auth = mavltbackup::security::admin_auth::AdminAuthStore::in_data_dir(
        &cfg.resolved_data_dir(),
    );
    if let Some(pwd) = init_password {
        admin_auth.init_password_local(pwd).unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut cfg_bound = cfg;
    cfg_bound.web.bind = format!("127.0.0.1:{port}");
    let security =
        mavltbackup::web::security::WebSecurity::from_config(&cfg_bound.web, admin_auth.clone());
    let notifier = Notifier::new(secrets.clone()).unwrap();
    let (reload_tx, _reload_rx) = tokio::sync::watch::channel(0u64);
    let shared_cfg = Arc::new(std::sync::RwLock::new(cfg_bound));
    let state = mavltbackup::web::WebState {
        config_path: cfg_path,
        config: shared_cfg.clone(),
        db,
        runner,
        secrets,
        verifier,
        notifier,
        reload_tx,
        shutdown: CancellationToken::new(),
        admin_auth: admin_auth.clone(),
        security: security.clone(),
        ssh_pool: mavltbackup::ssh::pool::SshSessionPool::new(),
    };
    let router = mavltbackup::web::build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    (format!("http://127.0.0.1:{port}"), handle, shared_cfg, admin_auth, security)
}

fn build_test_harness(tmp: &Path) -> (AppConfig, Arc<Database>, SecretStore, HostKeyVerifier, JobRunner) {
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

fn base_job(id: &str, port: u16, local_dir: PathBuf) -> JobConfig {
    JobConfig {
        id: id.into(),
        name: format!("Test Job {id}"),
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

// ---------------------------------------------------------------------------
// Test 1: Password auth + Latest mode + Exclude .tmp + SHA-256 + Idempotent Dedup
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_password_auth_latest_dedup_and_sha256() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");

    write_file_with_mtime(&remote_root.join("backups/db_20261201.sql.gz"), b"old-dump", 1_700_000_100);
    write_file_with_mtime(&remote_root.join("backups/db_20261219.sql.gz"), b"newest-full-dump-payload", 1_700_000_900);
    write_file_with_mtime(&remote_root.join("backups/db_20261220.sql.gz.tmp"), b"in-progress", 1_700_001_000);

    let (port, srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("S3cr3tPass!".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(1),
        0,
    )
    .await;

    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ssh-pass", &SecretString::new("S3cr3tPass!"), true)
        .unwrap();

    let job = base_job("mysql-latest", port, local_dir.clone());

    // Test SSH connectivity helper first
    let probe = test_connection(&job.ssh, HostKeyPolicy::Tofu, None, &verifier, &secrets)
        .await
        .unwrap();
    assert_eq!(probe.remote_cwd, "/");
    assert!(probe.host_key.unwrap().fingerprint_sha256.starts_with("SHA256:"));

    // First run downloads only newest .sql.gz
    let run1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(run1.status, "success");
    assert_eq!(run1.files_scanned, 1);
    assert_eq!(run1.files_downloaded, 1);
    assert_eq!(run1.files_skipped, 0);

    let fetched = local_dir.join("db_20261219.sql.gz");
    assert_eq!(fs::read(&fetched).unwrap(), b"newest-full-dump-payload");
    assert!(!local_dir.join("db_20261201.sql.gz").exists());
    assert!(!local_dir.join("db_20261220.sql.gz.tmp").exists());

    // Local .sha256 sidecar must match actual SHA-256
    let expected_sha = hex::encode(Sha256::digest(b"newest-full-dump-payload"));
    assert_eq!(compute_local_file_sha256(&fetched).unwrap(), expected_sha);
    let sidecar_text = fs::read_to_string(local_sha256_sidecar_path(&fetched)).unwrap();
    assert!(sidecar_text.starts_with(&expected_sha));

    // Second run must idempotently skip the already-fetched file!
    let run2 = runner
        .run_job(&cfg, &job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(run2.status, "success");
    assert_eq!(run2.files_downloaded, 0);
    assert_eq!(run2.files_skipped, 1);
    assert_eq!(db.list_runs(Some("mysql-latest"), 10).unwrap().len(), 2);

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 2: Encrypted Ed25519 Private Key (Passphrase) + Glob + Remote .sha256 Guard
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_encrypted_ed25519_key_glob_and_remote_checksum_verify() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");

    let good_bytes = b"valid-archive-content-1234567890";
    let good_sha = hex::encode(Sha256::digest(good_bytes));
    write_file_with_mtime(&remote_root.join("archives/good.tar.zst"), good_bytes, 1_700_000_200);
    write_file_with_mtime(
        &remote_root.join("archives/good.tar.zst.sha256"),
        format!("{good_sha}  good.tar.zst\n").as_bytes(),
        1_700_000_200,
    );

    let bad_bytes = b"corrupted-archive-bytes";
    write_file_with_mtime(&remote_root.join("archives/bad.tar.zst"), bad_bytes, 1_700_000_201);
    write_file_with_mtime(
        &remote_root.join("archives/bad.tar.zst.sha256"),
        format!("{}  bad.tar.zst\n", "0".repeat(64)).as_bytes(),
        1_700_000_201,
    );

    // Generate encrypted Ed25519 OpenSSH private key
    let client_key = deterministic_ed25519(42);
    let client_pubkey_openssh = client_key.public_key().to_openssh().unwrap();
    let encrypted = client_key
        .encrypt_with(
            Cipher::Aes256Ctr,
            Kdf::Bcrypt {
                salt: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                rounds: 4,
            },
            0x1234_5678,
            "KeyPass#2026",
        )
        .unwrap();
    let key_path = tmp.path().join("id_ed25519_enc");
    fs::write(&key_path, encrypted.to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
    mavltbackup::platform::harden_file_permissions(&key_path).unwrap();

    let (port, srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: None,
            expected_pubkey_openssh: Some(client_pubkey_openssh),
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(2),
        0,
    )
    .await;

    let (cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("key-pass", &SecretString::new("KeyPass#2026"), true)
        .unwrap();
    db.upsert_secret_binding("key-pass", "backup", &[]).unwrap();
    db.upsert_ssh_key_binding(
        &mavltbackup::security::authz::normalize_ssh_key_path(&key_path.to_string_lossy()),
        &key_path.to_string_lossy(),
        "backup",
        &[format!("127.0.0.1:{port}")],
    ).unwrap();

    let mut job = base_job("key-glob", port, local_dir.clone());
    job.ssh.auth_method = AuthMethod::PrivateKey;
    job.ssh.private_key_path = Some(key_path.display().to_string());
    job.ssh.passphrase_ref = Some("vault:key-pass".into());
    job.ssh.password_ref = None;
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/archives".into();
    job.source.pattern = Some("*.tar.zst".into());
    job.source.verify_remote_checksum = ChecksumVerifyMode::Required;

    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();

    assert_eq!(summary.status, "partial");
    assert_eq!(summary.files_downloaded, 1);
    assert_eq!(summary.files_failed, 1);
    assert!(local_dir.join("good.tar.zst").exists());
    // Corrupted file MUST NOT be moved to final destination!
    assert!(!local_dir.join("bad.tar.zst").exists());

    let transfers = db.list_transfers(Some("key-glob"), None, 10).unwrap();
    let good_row = transfers.iter().find(|t| t.remote_path.ends_with("good.tar.zst")).unwrap();
    assert!(good_row.verified_remote_checksum);
    assert_eq!(good_row.sha256.as_deref(), Some(good_sha.as_str()));

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 3: Jump Host (Bastion) SSH direct-tcpip Tunnel End-to-End
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_jump_host_bastion_tunnel_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let target_root = tmp.path().join("target_remote");
    let bastion_root = tmp.path().join("bastion_remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&bastion_root).unwrap();

    let payload = b"secret-intranet-erp-backup-binary-stream";
    write_file_with_mtime(&target_root.join("erp/daily.bak"), payload, 1_700_000_500);

    let bastion_client_key = deterministic_ed25519(77);
    let bastion_key_path = tmp.path().join("id_bastion");
    fs::write(
        &bastion_key_path,
        bastion_client_key
            .to_openssh(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    mavltbackup::platform::harden_file_permissions(&bastion_key_path).unwrap();

    // Start Target SSH server (password auth)
    let (target_port, target_srv) = spawn_test_ssh_server(
        target_root,
        MockAuthPolicy {
            expected_user: "erp-ro".into(),
            expected_password: Some("TargetPass!".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(3),
        0,
    )
    .await;

    // Start Bastion Jump Host (publickey auth + direct-tcpip forwarding enabled)
    let (bastion_port, bastion_srv) = spawn_test_ssh_server(
        bastion_root,
        MockAuthPolicy {
            expected_user: "ops-jump".into(),
            expected_password: None,
            expected_pubkey_openssh: Some(bastion_client_key.public_key().to_openssh().unwrap()),
            allow_direct_tcpip: true,
        },
        deterministic_ed25519(4),
        0,
    )
    .await;

    let (cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("target-pass", &SecretString::new("TargetPass!"), true)
        .unwrap();
    db.upsert_secret_binding("target-pass", "backup", &[]).unwrap();
    db.upsert_ssh_key_binding(
        &mavltbackup::security::authz::normalize_ssh_key_path(&bastion_key_path.to_string_lossy()),
        &bastion_key_path.to_string_lossy(),
        "backup",
        &[format!("127.0.0.1:{bastion_port}")],
    ).unwrap();

    let mut job = base_job("via-bastion", target_port, local_dir.clone());
    job.ssh.username = "erp-ro".into();
    job.ssh.password_ref = Some("vault:target-pass".into());
    job.ssh.jump_host = Some(Box::new(JumpHostConfig {
        host: "127.0.0.1".into(),
        port: bastion_port,
        username: "ops-jump".into(),
        auth_method: AuthMethod::PrivateKey,
        private_key_path: Some(bastion_key_path.display().to_string()),
        passphrase_ref: None,
        password_ref: None,
        host_key_policy: Some(HostKeyPolicy::Tofu),
        connect_timeout_secs: 10,
    }));
    job.source.mode = SourceMode::SingleFile;
    job.source.remote_path = "/erp/daily.bak".into();
    job.source.pattern = None;

    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(summary.status, "success");
    assert_eq!(summary.files_downloaded, 1);
    assert_eq!(fs::read(local_dir.join("daily.bak")).unwrap(), payload);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (file, mode) in [
            (local_dir.clone(), 0o700),
            (local_dir.join("daily.bak"), 0o600),
            (local_dir.join("daily.bak.sha256"), 0o600),
        ] {
            assert_eq!(fs::metadata(file).unwrap().permissions().mode() & 0o777, mode);
        }
    }

    bastion_srv.abort();
    target_srv.abort();
}

// ---------------------------------------------------------------------------
// Test 4: Resumable Partial Transfer Computes Exact Full SHA-256
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_resumable_partial_download_exact_sha256() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();

    // 256 KiB deterministic binary payload
    let full_data: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 31 + 17) % 251) as u8).collect();
    let mtime = 1_700_000_888u64;
    write_file_with_mtime(&remote_root.join("big/dump.bin"), &full_data, mtime);

    // 1. Pre-seed interrupted 100 KiB partial download with LEGACY .part.meta (no source_identity):
    //    Must safely discard legacy part and re-download ALL 256 KiB with exact SHA-256!
    let prefix_len = 100 * 1024usize;
    let legacy_poison = vec![0xAAu8; prefix_len];
    fs::write(local_dir.join(".dump.bin.mavltbackup.part"), &legacy_poison).unwrap();
    fs::write(
        local_dir.join(".dump.bin.mavltbackup.part.meta"),
        serde_json::json!({
            "remote_path": "/big/dump.bin",
            "remote_size": full_data.len(),
            "remote_mtime": mtime,
        })
        .to_string(),
    )
    .unwrap();

    let server_key = deterministic_ed25519(5);
    let (port, srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        server_key,
        0,
    )
    .await;

    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();

    let mut job = base_job("resume-test", port, local_dir.clone());
    job.source.mode = SourceMode::SingleFile;
    job.source.remote_path = "/big/dump.bin".into();
    job.source.pattern = None;

    let legacy_summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(legacy_summary.status, "success");
    assert_eq!(
        legacy_summary.bytes_downloaded,
        full_data.len() as u64,
        "legacy .part.meta lacking source_identity must safely re-download full file"
    );
    let final_file = local_dir.join("dump.bin");
    assert_eq!(fs::read(&final_file).unwrap(), full_data);
    let expected_sha = hex::encode(Sha256::digest(&full_data));
    let transfers_leg = db.list_transfers(Some("resume-test"), None, 5).unwrap();
    assert_eq!(transfers_leg[0].sha256.as_deref(), Some(expected_sha.as_str()));

    // 2. Now test NEW-format .part.meta with matching source_identity in a fresh destination dir:
    //    Must resume and transfer ONLY the remaining 156 KiB!
    let local_dir_new = tmp.path().join("local_new");
    fs::create_dir_all(&local_dir_new).unwrap();
    let conn_info = test_connection(&job.ssh, HostKeyPolicy::Tofu, None, &verifier, &secrets)
        .await
        .unwrap();
    let src_id = mavltbackup::engine::transfer::build_source_identity(
        &job.ssh,
        conn_info.host_key.as_ref().map(|h| h.fingerprint_sha256.as_str()),
    );
    fs::write(
        local_dir_new.join(".dump.bin.mavltbackup.part"),
        &full_data[..prefix_len],
    )
    .unwrap();
    fs::write(
        local_dir_new.join(".dump.bin.mavltbackup.part.meta"),
        serde_json::json!({
            "source_identity": src_id,
            "remote_path": "/big/dump.bin",
            "remote_size": full_data.len(),
            "remote_mtime": mtime,
        })
        .to_string(),
    )
    .unwrap();
    job.destination.local_dir = local_dir_new.clone();

    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();

    assert_eq!(summary.status, "success");
    // Only the remaining 156 KiB was transferred over the wire!
    assert_eq!(summary.bytes_downloaded, (full_data.len() - prefix_len) as u64);

    let final_file_new = local_dir_new.join("dump.bin");
    assert_eq!(fs::read(&final_file_new).unwrap(), full_data);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&final_file_new).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // Temp files cleaned up after atomic rename
    assert!(!local_dir_new.join(".dump.bin.mavltbackup.part").exists());
    assert!(!local_dir_new.join(".dump.bin.mavltbackup.part.meta").exists());

    // Final SHA-256 in ledger must match full 256 KiB payload!
    let transfers = db.list_transfers(Some("resume-test"), None, 5).unwrap();
    assert_eq!(transfers[0].sha256.as_deref(), Some(expected_sha.as_str()));

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 5: Host Key TOFU Pinning & MITM Key-Change Hard Block
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_host_key_tofu_and_mitm_block() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    fs::create_dir_all(&remote_root).unwrap();

    let auth = MockAuthPolicy {
        expected_user: "backup-ro".into(),
        expected_password: Some("pass".into()),
        expected_pubkey_openssh: None,
        allow_direct_tcpip: false,
    };

    let (port, srv1) = spawn_test_ssh_server(
        remote_root.clone(),
        auth.clone(),
        deterministic_ed25519(13),
        0,
    )
    .await;

    let (_cfg, _db, secrets, verifier, _runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();
    let job = base_job("mitm-check", port, tmp.path().join("local"));

    // First connect pins key 11 via TOFU
    test_connection(&job.ssh, HostKeyPolicy::Tofu, None, &verifier, &secrets)
        .await
        .unwrap();

    // Stop legitimate server and start attacker server on the SAME port with DIFFERENT key 99!
    srv1.abort();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (_port2, srv2) =
        spawn_test_ssh_server(remote_root, auth, deterministic_ed25519(99), port).await;

    let err = test_connection(&job.ssh, HostKeyPolicy::Tofu, None, &verifier, &secrets)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") || msg.contains("HostKeyRejected") || msg.contains("host key"),
        "expected MITM host key rejection, got: {msg}"
    );

    srv2.abort();
}

// ---------------------------------------------------------------------------
// Test 6: Webhook Failure -> Recovery Alerts (HMAC Verified) + N-Day Retention
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_webhook_failure_recovery_and_retention() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    write_file_with_mtime(&remote_root.join("backups/a.sql.gz"), b"dump-A", 1_700_000_100);
    write_file_with_mtime(&remote_root.join("backups/b.sql.gz"), b"dump-B", 1_700_000_200);
    write_file_with_mtime(&remote_root.join("backups/c.sql.gz"), b"dump-C", 1_700_000_300);

    // Start local Axum webhook receiver capturing bodies + HMAC headers
    type CapturedWebhooks = Arc<StdMutex<Vec<(String, String)>>>;
    let received: CapturedWebhooks = Arc::new(StdMutex::new(Vec::new()));
    let rec_clone = received.clone();
    let webhook_app = Router::new()
        .route(
            "/hook",
            post(
                |AxumState(store): AxumState<CapturedWebhooks>,
                 headers: HeaderMap,
                 body: String| async move {
                    let sig = headers
                        .get("X-MavltBackup-Signature-256")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    store.lock().unwrap().push((sig, body));
                    "ok"
                },
            ),
        )
        .with_state(rec_clone);

    let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_port = hook_listener.local_addr().unwrap().port();
    let hook_srv = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, webhook_app).await;
    });

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("correct-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(6),
        0,
    )
    .await;

    let (mut cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    let hmac_secret = "webhook-hmac-key";
    secrets
        .set("hook-sec", &SecretString::new(hmac_secret), true)
        .unwrap();
    db.upsert_secret_binding("hook-sec", "webhook", &[]).unwrap();
    cfg.notifications.push(NotificationConfig {
        name: "local-test".into(),
        enabled: true,
        kind: NotificationKind::Generic,
        url: format!("http://127.0.0.1:{hook_port}/hook"),
        url_secret_ref: None,
        secret_ref: Some("vault:hook-sec".into()),
        on_failure: true,
        on_recovery: true,
        on_success: false,
        on_retention_error: true,
        timeout_secs: 5,
        custom_headers: Default::default(),
        allow_private_target: true,
        include_details: false,
    });

    let mut job = base_job("alert-ret", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 1;

    // 1. Trigger a failure (wrong password) -> Failure webhook MUST fire with valid HMAC!
    secrets
        .set("ssh-pass", &SecretString::new("WRONG-PASS"), true)
        .unwrap();
    let fail_res = runner
        .run_job(&cfg, &job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(fail_res.status, "failed");

    // 2. Fix password and run -> Recovery webhook MUST fire!
    secrets
        .set("ssh-pass", &SecretString::new("correct-pass"), true)
        .unwrap();
    let ok_res = runner
        .run_job(&cfg, &job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(ok_res.status, "success");
    assert_eq!(ok_res.files_downloaded, 3);

    // Verify both webhooks arrived with valid HMAC-SHA256 signatures
    let events = received.lock().unwrap().clone();
    assert_eq!(events.len(), 2);
    for (sig, body) in &events {
        let mut mac = HmacSha256::new_from_slice(hmac_secret.as_bytes()).unwrap();
        mac.update(body.as_bytes());
        let expected_sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        assert_eq!(sig, &expected_sig);
    }
    assert!(events[0].1.contains("\"event\":\"failure\""));
    assert!(events[1].1.contains("\"event\":\"recovery\""));

    // 3. Fast-forward 10 days -> retention keeps min_keep_count=1: MUST keep newest `c.sql.gz` + sidecar,
    //    and prune older `a.sql.gz` & `b.sql.gz` + their sidecars!
    let rep = run_retention(
        &db,
        &job,
        None,
        24,
        false,
        Utc::now() + ChronoDuration::days(10),
    )
    .unwrap();
    assert_eq!(rep.kept, 1);
    assert_eq!(rep.deleted, 2);
    assert!(local_dir.join("c.sql.gz").exists(), "newest backup c.sql.gz must be kept");
    assert!(local_dir.join("c.sql.gz.sha256").exists(), "newest sidecar c.sql.gz.sha256 must be kept");
    assert_eq!(fs::read(local_dir.join("c.sql.gz")).unwrap(), b"dump-C");
    assert!(!local_dir.join("a.sql.gz").exists(), "older a.sql.gz must be pruned");
    assert!(!local_dir.join("a.sql.gz.sha256").exists(), "older a.sql.gz.sha256 must be pruned");
    assert!(!local_dir.join("b.sql.gz").exists(), "older b.sql.gz must be pruned");
    assert!(!local_dir.join("b.sql.gz.sha256").exists(), "older b.sql.gz.sha256 must be pruned");

    hook_srv.abort();
    ssh_srv.abort();
}

// ---------------------------------------------------------------------------
// Test 7: Directory Recursive Sync + Stability Guard (Rejects Actively Mutating File)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_directory_recursive_sync_and_stability_guard() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");

    write_file_with_mtime(&remote_root.join("srv/db/daily.sql.gz"), b"db-data", 1_700_000_100);
    write_file_with_mtime(&remote_root.join("srv/conf/nginx.tar.gz"), b"nginx-cfg", 1_700_000_100);
    write_file_with_mtime(&remote_root.join("srv/conf/ignore.log"), b"noise", 1_700_000_100);

    let (port, srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(12),
        0,
    )
    .await;

    let (cfg, _db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();

    let mut job = base_job("dir-sync", port, local_dir.clone());
    job.source.mode = SourceMode::Directory;
    job.source.remote_path = "/srv".into();
    job.source.pattern = Some("*.gz".into());
    job.source.max_depth = 5;

    let res = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(res.status, "success");
    assert_eq!(res.files_downloaded, 2);
    assert_eq!(fs::read(local_dir.join("db/daily.sql.gz")).unwrap(), b"db-data");
    assert_eq!(fs::read(local_dir.join("conf/nginx.tar.gz")).unwrap(), b"nginx-cfg");
    assert!(!local_dir.join("conf/ignore.log").exists());

    // Now test stability guard: mutate file mid-stability-window so it must be rejected!
    let mutating_path = remote_root.join("srv/db/growing.sql.gz");
    write_file_with_mtime(&mutating_path, b"part1", 1_700_000_200);
    let mutating_clone = mutating_path.clone();
    let writer = tokio::spawn(async move {
        for i in 1u64..=6 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let payload = format!("part1-growing-chunk-{i}");
            write_file_with_mtime(&mutating_clone, payload.as_bytes(), 1_700_000_200 + i);
        }
    });

    let mut job2 = base_job("stability-guard", port, tmp.path().join("local2"));
    job2.source.mode = SourceMode::SingleFile;
    job2.source.remote_path = "/srv/db/growing.sql.gz".into();
    job2.source.pattern = None;
    job2.source.stability_wait_secs = 1;

    let unstable_res = runner
        .run_job(&cfg, &job2, "manual", CancellationToken::new())
        .await
        .unwrap();
    writer.await.unwrap();
    assert_eq!(unstable_res.status, "failed");
    assert_eq!(unstable_res.files_downloaded, 0);
    assert!(!tmp.path().join("local2/growing.sql.gz").exists());

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 8: Embedded Local Web Console REST API + Bearer Auth Enforcement
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_embedded_web_console_api_and_auth() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, srv, _, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;

    let raw_client = reqwest::Client::new();

    // Embedded HTML UI loads cleanly offline (zero-flash auth gate)
    let html = raw_client.get(&base).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("MavltBackup"));
    assert!(html.contains(r#"id="auth-gate""#));
    assert!(html.contains(r#"class="app-frame hidden""#));

    // API rejects unauthenticated request even on loopback
    let unauth = raw_client
        .get(format!("{base}/api/overview"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Login via real Argon2id challenge + per-page session
    let sess = TestWebSession::login(&base, "page-test-08", TEST_ADMIN_PWD).await;

    // API accepts valid per-page session
    let ok = sess.get("/api/overview").send().await.unwrap();
    assert_eq!(ok.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = ok.json().await.unwrap();
    assert_eq!(body["auth_enabled"], true);

    // Store secret via write-only API requires step-up, then succeeds
    let no_step = sess
        .post("/api/secrets")
        .json(&serde_json::json!({
            "name": "web-stored-pass",
            "value": "PassFromWeb!",
            "prefer_vault": true,
            "purpose": "backup"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_step.status(), reqwest::StatusCode::FORBIDDEN);

    let step_save = sess.step_up_from_403(TEST_ADMIN_PWD, no_step).await;
    let sec_resp = sess
        .post("/api/secrets")
        .header("X-MavltBackup-StepUp", step_save)
        .json(&serde_json::json!({
            "name": "web-stored-pass",
            "value": "PassFromWeb!",
            "prefer_vault": true,
            "purpose": "backup"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sec_resp.status(), reqwest::StatusCode::OK);
    let sec_json: serde_json::Value = sec_resp.json().await.unwrap();
    assert_eq!(sec_json["reference"], "vault:web-stored-pass");

    // List vault secrets (returns key names only, never values!)
    let list_sec: serde_json::Value = sess
        .get("/api/secrets")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_sec["vault_keys"], serde_json::json!(["web-stored-pass"]));
    assert!(!list_sec.to_string().contains("PassFromWeb!"));

    // Upsert & delete webhook notification channel via API (requires step-up!)
    let hook_payload = serde_json::json!({
        "name": "ops-feishu",
        "enabled": true,
        "kind": "feishu",
        "url": "https://open.feishu.cn/open-apis/bot/v2/hook/example-id",
        "secret_ref": null,
        "on_failure": true,
        "on_recovery": true,
        "on_success": false,
        "on_retention_error": true,
        "timeout_secs": 15,
        "custom_headers": {}
    });
    let hook_challenge = sess
        .post("/api/notifications")
        .json(&hook_payload)
        .send()
        .await
        .unwrap();
    let step_hook = sess.step_up_from_403(TEST_ADMIN_PWD, hook_challenge).await;
    let hook_upsert = sess
        .post("/api/notifications")
        .header("X-MavltBackup-StepUp", step_hook)
        .json(&hook_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(hook_upsert.status(), reqwest::StatusCode::OK);

    let hooks: serde_json::Value = sess
        .get("/api/notifications")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hooks.as_array().unwrap().len(), 1);
    assert_eq!(hooks[0]["url_masked"], "https://open.feishu.cn");

    let step_del_hook = sess.step_up(TEST_ADMIN_PWD, "notification.delete", "ops-feishu").await;
    let del_hook = sess
        .delete("/api/notifications/ops-feishu")
        .header("X-MavltBackup-StepUp", step_del_hook)
        .send()
        .await
        .unwrap();
    assert_eq!(del_hook.status(), reqwest::StatusCode::OK);

    let del_sec = sess.confirmed(sess.delete("/api/secrets/web-stored-pass")).await;
    assert_eq!(del_sec.status(), reqwest::StatusCode::OK);

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 9: Web Console Security Hardening (DNS Rebinding, CSRF, CSP, SSRF, Modular Assets)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_web_console_security_hardening() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, srv, _, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let port: u16 = base.rsplit(':').next().unwrap().parse().unwrap();

    let client = reqwest::Client::new();

    // 1. Verify strict CSP, Cache-Control: no-store & security headers + CSRF meta injection on index.html
    let home = client.get(&base).send().await.unwrap();
    assert_eq!(home.status(), reqwest::StatusCode::OK);
    let csp = home
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(
        home.headers().get("x-frame-options").unwrap().to_str().unwrap(),
        "DENY"
    );
    assert_eq!(
        home.headers()
            .get("x-content-type-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    assert!(
        home.headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store")
    );

    let html = home.text().await.unwrap();
    let marker = r#"<meta name="vp-csrf" content=""#;
    let start = html.find(marker).expect("CSRF meta tag missing") + marker.len();
    let end = start + html[start..].find('"').unwrap();
    let csrf_token = &html[start..end];
    assert_eq!(csrf_token.len(), 64);

    // 2. Modular CSS & nested ES Module JS assets serve cleanly
    for asset in [
        "/assets/css/tokens.css",
        "/assets/css/views.css",
        "/assets/js/main.js",
        "/assets/js/privacy.js",
        "/assets/js/ui/dropdown.js",
        "/assets/js/views/editor.js",
    ] {
        let r = client.get(format!("{base}{asset}")).send().await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK, "asset failed: {asset}");
    }

    let sess = TestWebSession::login(&base, "page-hardening", TEST_ADMIN_PWD).await;

    let probe = client
        .get(format!("{base}/api/settings/desktop-notify-status"))
        .send()
        .await
        .unwrap();
    assert_eq!(probe.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Neither native action may start a GUI process from an anonymous page,
    // or from a page with a session but no CSRF protection.
    for action in ["authorize-desktop-notify", "test-desktop-notify"] {
        let url = format!("{base}/api/settings/{action}");
        let anonymous = client
            .post(&url)
            .header("Origin", &base)
            .header("X-MavltBackup-Token", csrf_token)
            .send()
            .await
            .unwrap();
        assert_eq!(anonymous.status(), reqwest::StatusCode::UNAUTHORIZED);
        let no_csrf = client
            .post(&url)
            .header("Origin", &base)
            .header("X-MavltBackup-Page-Id", &sess.page_id)
            .bearer_auth(&sess.token)
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);
    }

    // 3. DNS Rebinding defense: reject forged external Host header even with valid session
    let dns_rebind = client
        .get(format!("{base}/api/overview"))
        .header("Host", format!("evil.attacker.com:{port}"))
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .bearer_auth(&sess.token)
        .send()
        .await
        .unwrap();
    assert_eq!(dns_rebind.status(), reqwest::StatusCode::FORBIDDEN);

    // 4. Cross-site browser defense: reject Sec-Fetch-Site: cross-site and bad Origin
    let xsite = sess
        .get("/api/overview")
        .header("Sec-Fetch-Site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(xsite.status(), reqwest::StatusCode::FORBIDDEN);

    let bad_origin = client
        .post(format!("{base}/api/secrets"))
        .header("Origin", "https://evil.example")
        .header("X-MavltBackup-Token", csrf_token)
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .bearer_auth(&sess.token)
        .json(&serde_json::json!({ "name": "x", "value": "y", "prefer_vault": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // 5. CSRF defense: mutating request WITHOUT X-MavltBackup-Token must be blocked
    let no_csrf = client
        .post(format!("{base}/api/secrets"))
        .header("Origin", &base)
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .bearer_auth(&sess.token)
        .json(&serde_json::json!({ "name": "no-csrf", "value": "val", "prefer_vault": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);

    // 6. Valid CSRF + Session + content-bound Step-Up succeeds
    let pre_sec = sess
        .post("/api/secrets")
        .json(&serde_json::json!({ "name": "with-csrf", "value": "val", "prefer_vault": true }))
        .send()
        .await
        .unwrap();
    let step_sec = sess.step_up_from_403(TEST_ADMIN_PWD, pre_sec).await;
    let with_csrf = sess
        .post("/api/secrets")
        .header("X-MavltBackup-StepUp", step_sec)
        .json(&serde_json::json!({ "name": "with-csrf", "value": "val", "prefer_vault": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(with_csrf.status(), reqwest::StatusCode::OK);

    // 7. SSRF defense: block cloud metadata IP & non-HTTPS schemes in webhook URL
    for bad_url in [
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "http://example.com/hook",
    ] {
        let r = sess
            .post("/api/notifications")
            .json(&serde_json::json!({
                "name": "bad-hook",
                "enabled": true,
                "kind": "generic",
                "url": bad_url,
                "secret_ref": null,
                "on_failure": true,
                "on_recovery": true,
                "on_success": false,
                "on_retention_error": true,
                "timeout_secs": 15,
                "custom_headers": {}
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "SSRF URL should be rejected: {bad_url}"
        );
    }

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 9: Multi-Tenant Directory Latest-Per-Subdir + Max-Age Cutoff
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_directory_latest_per_subdir_and_max_age_multi_tenant() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    let now = Utc::now().timestamp() as u64;

    for tenant in ["jg", "scm", "ysmx"] {
        let dir = remote_root.join("home/data/backup").join(tenant);
        write_file_with_mtime(&dir.join("backup.sh"), b"#!/bin/bash\n", now - 60);
        write_file_with_mtime(&dir.join("log.txt"), b"ok\n", now - 60);
        write_file_with_mtime(
            &dir.join(format!("tenant_db_{tenant}-old.sql.gz")),
            b"ancient",
            now - 10 * 86_400,
        );
        write_file_with_mtime(
            &dir.join(format!("tenant_db_{tenant}-prev.sql.gz")),
            b"previous",
            now - 3600,
        );
        write_file_with_mtime(
            &dir.join(format!("tenant_db_{tenant}-latest.sql.gz")),
            format!("newest-{tenant}").as_bytes(),
            now - 120,
        );
    }
    // Also add an expired-only tenant whose only dump is 20 days old -> excluded by max_age_days=5
    let stale_dir = remote_root.join("home/data/backup/stale_tenant");
    write_file_with_mtime(
        &stale_dir.join("tenant_db_stale-old.sql.gz"),
        b"too-old",
        now - 20 * 86_400,
    );

    let (port, srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(13),
        0,
    )
    .await;

    let (cfg, _db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();

    let mut job = base_job("scm-multi-tenant", port, local_dir.clone());
    job.source.mode = SourceMode::Directory;
    job.source.remote_path = "/home/data/backup".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.latest_per_subdir = 1;
    job.source.max_age_days = 5;

    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(summary.status, "success");
    assert_eq!(summary.files_scanned, 3);
    assert_eq!(summary.files_downloaded, 3);

    for tenant in ["jg", "scm", "ysmx"] {
        assert_eq!(
            fs::read(local_dir.join(tenant).join(format!("tenant_db_{tenant}-latest.sql.gz"))).unwrap(),
            format!("newest-{tenant}").as_bytes()
        );
        assert!(!local_dir.join(tenant).join(format!("tenant_db_{tenant}-prev.sql.gz")).exists());
        assert!(!local_dir.join(tenant).join("backup.sh").exists());
        assert!(!local_dir.join(tenant).join("log.txt").exists());
    }
    assert!(!local_dir.join("stale_tenant").exists());

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 10: Hardened Remote Pre-Exec (ScriptPath, ManualOnly, InlineScript, Fail Abort & Redaction)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_hardened_pre_exec_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(remote_root.join("backups")).unwrap();

    let exec_counter = Arc::new(AtomicUsize::new(0));
    let (port, srv) = spawn_test_ssh_server_with_counter(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(14),
        0,
        exec_counter.clone(),
    )
    .await;

    let (mut cfg, _db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    cfg.security.allow_remote_exec = true;
    cfg.security.allow_inline_scripts = true;
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();

    let mut job = base_job("pre-exec-job", port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.pre_exec = PreExecConfig {
        enabled: true,
        mode: PreExecMode::ScriptPath,
        trigger: PreExecTrigger::ManualOnly,
        script_path: Some("/home/data/backup/scm/backup.sh".into()),
        args: vec!["--tenant=scm".into()],
        inline_script: None,
        timeout_secs: 30,
        wait_after_secs: 0,
        ..Default::default()
    };

    // 1. Scheduled trigger must SKIP manual_only pre_exec (and empty /backups fails safely with no_matches)
    let sched_run = runner
        .run_job(&cfg, &job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(sched_run.status, "failed");
    assert!(sched_run
        .error_message
        .as_deref()
        .unwrap_or("")
        .contains("未匹配到备份文件，已暂停自动清理"));
    assert_eq!(exec_counter.load(Ordering::SeqCst), 0);
    assert_eq!(sched_run.files_downloaded, 0);

    // 2. Manual trigger EXECUTES script_path and immediately pulls newly generated dump
    let manual_run = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(manual_run.status, "success");
    assert_eq!(exec_counter.load(Ordering::SeqCst), 1);
    assert_eq!(manual_run.files_downloaded, 1);
    assert!(local_dir.join("script_dump_1.sql.gz").exists());

    // 3. InlineScript + Trigger::Always runs over SSH stdin during scheduled trigger
    job.pre_exec.mode = PreExecMode::InlineScript;
    job.pre_exec.trigger = PreExecTrigger::Always;
    job.pre_exec.inline_script = Some("#!/bin/bash\necho INLINE_MARKER\n".into());
    let inline_run = runner
        .run_job(&cfg, &job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(inline_run.status, "success");
    assert_eq!(exec_counter.load(Ordering::SeqCst), 2);
    assert!(local_dir.join("inline_dump_2.sql.gz").exists());

    // 4. Non-zero exit aborts job as failed, redacts password in stderr, and never prunes existing backups
    job.pre_exec.mode = PreExecMode::ScriptPath;
    job.pre_exec.script_path = Some("/home/data/backup/scm/fail.sh".into());
    job.pre_exec.inline_script = None;
    let fail_run = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(fail_run.status, "failed");
    let err = fail_run.error_message.unwrap_or_default();
    assert!(err.contains("-p[REDACTED]"), "stderr password must be redacted: {err}");
    assert!(!err.contains("TopSecret999"), "raw password leaked in error: {err}");
    assert!(local_dir.join("script_dump_1.sql.gz").exists());

    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 11: Multi-Tenant Per-Subdir .sh Exec + Live Progress Events + Remote Browse & Notify API
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_multi_tenant_per_subdir_sh_exec_progress_and_browse() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    let now = Utc::now().timestamp() as u64;

    // Multi-tenant layout: every tenant folder contains its own .sh script
    write_file_with_mtime(&remote_root.join("home/data/backup/jg/backup.sh"), b"#!/bin/bash\n", now - 60);
    write_file_with_mtime(&remote_root.join("home/data/backup/scm/backup.sh"), b"#!/bin/bash\n", now - 60);
    write_file_with_mtime(&remote_root.join("home/data/backup/ysmx/dump_ysmx.sh"), b"#!/bin/bash\n", now - 60);
    write_file_with_mtime(&remote_root.join("home/data/backup/skip_me/backup.sh"), b"#!/bin/bash\n", now - 60);
    write_file_with_mtime(&remote_root.join("home/data/backup/broken_tenant/backup.sh"), b"#!/bin/bash\n", now - 60);

    let exec_counter = Arc::new(AtomicUsize::new(0));
    let (port, srv) = spawn_test_ssh_server_with_counter(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(15),
        0,
        exec_counter.clone(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.security.allow_remote_exec = true;
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();

    let mut job = base_job("multi-tenant-sh", port, local_dir.clone());
    job.source.mode = SourceMode::Directory;
    job.source.remote_path = "/home/data/backup".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.latest_per_subdir = 1;
    job.pre_exec = PreExecConfig {
        enabled: true,
        mode: PreExecMode::PerSubdirScript,
        trigger: PreExecTrigger::ManualOnly,
        script_name: Some("*.sh".into()),
        exclude_subdirs: vec!["skip_me".into()],
        continue_on_error: true,
        run_in_script_dir: true,
        timeout_secs: 30,
        wait_after_secs: 0,
        ..Default::default()
    };

    let mut rx = runner.subscribe_events();
    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();

    // 4 non-excluded tenants executed (broken_tenant, jg, scm, ysmx); skip_me skipped
    assert_eq!(exec_counter.load(Ordering::SeqCst), 4);
    assert_eq!(summary.files_downloaded, 3);
    assert_eq!(summary.files_failed, 1); // broken_tenant script failure counted
    assert_eq!(summary.status, "partial");

    // Verify all 3 healthy tenants exported and downloaded into their own subdirs
    for tenant in ["jg", "scm", "ysmx"] {
        let dir = local_dir.join(tenant);
        let files: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".sql.gz"))
            .collect();
        assert_eq!(files.len(), 1, "expected 1 fresh dump for tenant {tenant}");
    }
    assert!(!local_dir.join("skip_me").exists());

    // Verify live progress events & rich run_finished summary event were emitted
    let mut saw_pre_exec_progress = false;
    let mut saw_dl_progress = false;
    let mut saw_finished_summary = false;
    while let Ok(ev) = rx.try_recv() {
        if ev.kind == "run_progress" {
            if let Some(p) = ev.progress {
                if p.phase == "pre_exec" && p.pre_exec_total == 4 {
                    saw_pre_exec_progress = true;
                }
                if p.phase == "downloading" && p.files_total == 3 {
                    saw_dl_progress = true;
                }
            }
        }
        if ev.kind == "run_finished" {
            if let Some(sum) = ev.summary {
                assert_eq!(sum.files_downloaded, 3);
                assert_eq!(sum.job_id, "multi-tenant-sh");
                saw_finished_summary = true;
            }
        }
    }
    assert!(saw_pre_exec_progress, "expected pre_exec progress events");
    assert!(saw_dl_progress, "expected downloading progress events");
    assert!(saw_finished_summary, "expected run_finished event with summary");
    assert!(runner.get_job_progress("multi-tenant-sh").is_none(), "progress must clear after run");

    // Verify embedded Web API: browse-remote-draft detects tenant .sh scripts + notify settings persist
    let cfg_path = tmp.path().join("web_cfg.toml");
    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web_srv, _, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-test-11", TEST_ADMIN_PWD).await;

    let browse_resp: serde_json::Value = sess
        .post("/api/browse-remote-draft")
        .json(&serde_json::json!({
            "ssh": job.ssh,
            "path": "/home/data/backup"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = browse_resp["entries"].as_array().unwrap();
    let ysmx_entry = entries.iter().find(|e| e["name"] == "ysmx").unwrap();
    assert_eq!(ysmx_entry["scripts"], serde_json::json!(["dump_ysmx.sh"]));

    let ns_upd: serde_json::Value = sess
        .post("/api/settings/notifications")
        .json(&serde_json::json!({
            "desktop_notifications": true,
            "desktop_notify_on_success": true,
            "desktop_notify_on_failure": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ns_upd["desktop_notifications"], true);

    web_srv.abort();
    srv.abort();
}

#[tokio::test]
async fn test_trust_preapproves_only_the_exact_new_server_once() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};
    const TRUST: &str = "/api/host-keys/trust";
    const HEADER: &str = "X-MavltBackup-StepUp";
    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let path = tmp.path().join("approval.toml");
    cfg.save_atomic(&path).unwrap();
    let (base, web, config, _, security) = spawn_test_web_server(
        path, cfg, db.clone(), secrets.clone(), verifier.clone(), runner, Some(TEST_ADMIN_PWD),
    ).await;
    let (port, ssh) = spawn_test_ssh_server(
        tmp.path().to_path_buf(),
        MockAuthPolicy {
            expected_user: "ops-admin".into(),
            expected_password: Some("only-in-draft".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(115),
        0,
    ).await;
    let sess = TestWebSession::login(&base, "direct-first", TEST_ADMIN_PWD).await;
    let host = "127.0.0.1";
    let probe: Value = sess.post("/api/host-keys/probe").json(&json!({"host":host,"port":port}))
        .send().await.unwrap().json().await.unwrap();
    let draft = json!({
        "id":"exact-draft", "name":"Office", "config_hash":"new", "inline_password":"only-in-draft",
        "ssh":{"host":host, "port":port, "username":"ops-admin", "auth_method":"password",
               "host_key_policy":"strict"}
    });
    let combined = json!({
        "host":host, "port":port, "expected_fingerprint":probe["fingerprint_sha256"], "approve_save":draft
    });
    let trust = || sess.post(TRUST).json(&combined);
    let save = |body: &Value, token: &str| sess.post("/api/servers").json(body).header(HEADER, token);
    let mut invalid = combined.clone();
    invalid["approve_save"]["config_hash"] = "stale".into();
    assert_eq!(sess.post(TRUST).json(&invalid).send().await.unwrap().status(), Http::CONFLICT);
    invalid = combined.clone();
    invalid["approve_save"]["ssh"]["host"] = "localhost".into();
    assert_eq!(sess.post(TRUST).json(&invalid).send().await.unwrap().status(), Http::BAD_REQUEST);
    invalid = combined.clone();
    invalid["approve_save"]["ssh"]["password_ref"] = "vault:ssh-pass".into();
    assert_eq!(sess.post(TRUST).json(&invalid).send().await.unwrap().status(), Http::FORBIDDEN);

    // A trust-only confirmation cannot mint a save grant. Changed drafts must
    // obtain a new confirmation even before the unauthenticated SSH re-probe.
    let mut ordinary = combined.clone();
    ordinary.as_object_mut().unwrap().remove("approve_save");
    let proof = sess.step_up_from_403(TEST_ADMIN_PWD, sess.post(TRUST).json(&ordinary)
        .send().await.unwrap()).await;
    let refused = trust().header(HEADER, proof).send().await.unwrap();
    assert_eq!(refused.status(), Http::FORBIDDEN);
    let challenge: Value = refused.json().await.unwrap();
    assert_eq!(challenge["action"], "host_key.trust");
    assert!(challenge["error"].as_str().unwrap().contains("预授权"));
    assert!(!challenge.to_string().contains("only-in-draft"));
    let proof = sess.step_up_bound(TEST_ADMIN_PWD, "host_key.trust",
        challenge["target"].as_str().unwrap(), challenge["change_digest"].as_str()).await;
    invalid = combined.clone();
    invalid["approve_save"]["inline_password"] = "tampered".into();
    let altered = sess.post(TRUST).json(&invalid).header(HEADER, proof).send().await.unwrap();
    assert_eq!(altered.status(), Http::FORBIDDEN);
    invalid = combined.clone();
    invalid["expected_fingerprint"] = "SHA256:wrong".into();
    let mismatch = sess.confirmed(sess.post(TRUST).json(&invalid)).await;
    assert_eq!(mismatch.status(), Http::CONFLICT);
    assert!(!mismatch.text().await.unwrap().contains("save_step_up_token"));
    assert!(db.list_known_hosts().unwrap().is_empty());

    for mutation in ["inline", "rights", "remove", "change", "other-tab", "save"] {
        let accepted = sess.confirmed(trust()).await;
        assert_eq!(accepted.status(), Http::OK);
        let grant: Value = accepted.json().await.unwrap();
        assert_eq!(grant["fingerprint_sha256"], probe["fingerprint_sha256"]);
        assert!(!grant.to_string().contains("only-in-draft"));
        let token = grant["save_step_up_token"].as_str().unwrap();
        assert_eq!(grant["save_expires_in_secs"], 60);
        assert!(config.read().unwrap().servers.is_empty());
        assert!(secrets.list_vault_keys().unwrap().is_empty());
        let mut changed = draft.clone();
        match mutation {
            "inline" => changed["inline_password"] = "different".into(),
            "rights" => changed["capabilities"] = json!({"allow_file_write":true}),
            "remove" => { verifier.remove_host(host, port).unwrap(); }
            "change" => {
                db.upsert_known_host(host, port, probe["key_type"].as_str().unwrap(), "dGVzdA==", "SHA256:changed").unwrap();
            }
            "other-tab" => {
                let other = TestWebSession::login(&base, "direct-other", TEST_ADMIN_PWD).await;
                let denied = other.post("/api/servers").json(&draft).header(HEADER, token).send().await.unwrap();
                assert_eq!(denied.status(), Http::FORBIDDEN);
            }
            "save" => {
                assert_eq!(save(&draft, token).send().await.unwrap().status(), Http::OK);
                assert_eq!(save(&draft, token).send().await.unwrap().status(), Http::CONFLICT);
                assert_eq!(sess.post(TRUST).json(&combined).send().await.unwrap().status(), Http::CONFLICT);
                break;
            }
            _ => unreachable!(),
        }
        assert_eq!(save(&changed, token).send().await.unwrap().status(), Http::FORBIDDEN);
        assert_eq!(save(&draft, token).send().await.unwrap().status(), Http::FORBIDDEN);
        if mutation == "change" {
            verifier.remove_host(host, port).unwrap();
        }
    }
    assert_eq!(config.read().unwrap().servers.len(), 1);
    assert_eq!(secrets.list_vault_keys().unwrap().len(), 1);

    // Stop in the SSH re-probe after the trust authorization has been consumed.
    // Cancelling the page must not pin the host or mint a follow-up token.
    let delayed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let delayed_port = delayed.local_addr().unwrap().port();
    let mut pending = combined.clone();
    pending["port"] = delayed_port.into();
    pending["approve_save"]["id"] = "pending-draft".into();
    pending["approve_save"]["ssh"]["port"] = delayed_port.into();
    let proof = sess.step_up_from_403(TEST_ADMIN_PWD, sess.post(TRUST).json(&pending)
        .send().await.unwrap()).await;
    let request = tokio::spawn(sess.post(TRUST).json(&pending).header(HEADER, proof).send());
    let (_socket, _) = tokio::time::timeout(Duration::from_secs(5), delayed.accept())
        .await.unwrap().unwrap();
    security.revoke_all_sessions();
    let cancelled = tokio::time::timeout(Duration::from_secs(5), request)
        .await.unwrap().unwrap().unwrap();
    assert_eq!(cancelled.status(), Http::UNAUTHORIZED);
    assert!(!cancelled.text().await.unwrap().contains("save_step_up_token"));
    assert!(db.get_known_hosts(host, delayed_port).unwrap().is_empty());
    assert_eq!(trust().send().await.unwrap().status(), Http::UNAUTHORIZED);
    web.abort();
    ssh.abort();
}

#[tokio::test]
async fn test_server_draft_jump_fingerprint_and_credential_isolation() {
    const DRAFT: &str = "/api/servers/test-ssh-draft";
    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let path = tmp.path().join("ops.toml");
    cfg.save_atomic(&path).unwrap();
    let original = fs::read(&path).unwrap();
    let (base, web, config, _, _) = spawn_test_web_server(
        path.clone(), cfg, db.clone(), secrets.clone(), verifier, runner,
        Some(TEST_ADMIN_PWD),
    ).await;
    let mut ports = Vec::new();
    let mut services = vec![web];
    let mut counters = Vec::new();
    for (name, pwd, jump, seed) in [
        ("ops-test", "test-target-only", false, 91),
        ("ops-jump", "test-bastion-only", true, 92),
    ] {
        let root = tmp.path().join(name);
        fs::create_dir(&root).unwrap();
        let faults = SftpFaultConfig::default();
        counters.push(faults.auth_count.clone());
        let (port, service) = spawn_test_ssh_server_with_faults(
            root,
            MockAuthPolicy {
                expected_user: name.into(),
                expected_password: Some(pwd.into()),
                expected_pubkey_openssh: None,
                allow_direct_tcpip: jump,
            },
            deterministic_ed25519(seed),
            0,
            Arc::new(AtomicUsize::new(0)),
            faults,
        ).await;
        ports.push(port);
        services.push(service);
    }
    let sess = TestWebSession::login(&base, "draft-server-test", TEST_ADMIN_PWD).await;
    let mut draft = serde_json::json!({
        "id": "jump-test", "name": "Office", "config_hash": "new",
        "inline_password": "test-target-only", "jump_inline_password": "test-bastion-only",
        "ssh": {
            "host": "127.0.0.1", "port": ports[0], "username": "ops-test",
            "auth_method": "password", "host_key_policy": "tofu",
            "connect_timeout_secs": 12, "io_timeout_secs": 35,
            "jump_host": {
                "host": "127.0.0.1", "port": ports[1], "username": "ops-jump",
                "auth_method": "password", "host_key_policy": "tofu", "connect_timeout_secs": 9
            }
        }
    });
    let anonymous = sess.client.post(format!("{base}{DRAFT}"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &sess.csrf)
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .json(&draft).send().await.unwrap();
    assert_eq!(anonymous.status(), reqwest::StatusCode::UNAUTHORIZED);

    for field in ["/ssh/username", "/ssh/jump_host/username"] {
        let mut root = draft.clone();
        *root.pointer_mut(field).unwrap() = "root".into();
        let response = sess.post(DRAFT).json(&root).send().await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    }
    let mut invalid = draft.clone();
    invalid["ssh"]["io_timeout_secs"] = 0.into();
    assert_eq!(sess.post(DRAFT).json(&invalid).send().await.unwrap().status(),
        reqwest::StatusCode::BAD_REQUEST);
    let mut backup = draft.clone();
    backup["inline_password"] = serde_json::Value::Null;
    backup["ssh"]["password_ref"] = "vault:ssh-pass".into();
    assert_eq!(sess.post(DRAFT).json(&backup).send().await.unwrap().status(),
        reqwest::StatusCode::FORBIDDEN);

    // Explicit target strictness cannot mask an unknown TOFU jump host on save.
    let mut unknown_jump = draft.clone();
    unknown_jump["ssh"]["host_key_policy"] = "strict".into();
    let blocked = sess.post("/api/servers").json(&unknown_jump).send().await.unwrap();
    assert_eq!(blocked.status(), reqwest::StatusCode::FORBIDDEN);
    let blocked: serde_json::Value = blocked.json().await.unwrap();
    assert_eq!(blocked["code"], "strict_required");

    let tested = sess.post(DRAFT).json(&draft).send().await.unwrap();
    assert_eq!(tested.status(), reqwest::StatusCode::CONFLICT);
    let result: serde_json::Value = tested.json().await.unwrap();
    assert_eq!(result["via_jump_host"], format!("127.0.0.1:{}", ports[1]));
    assert_eq!(result["untrusted_role"], "jump");
    assert_eq!(result["pending_confirm"], true);
    assert_eq!(result["steps"][2]["status"], "pending_confirm");
    assert_eq!(result["steps"][3]["status"], "not_run");
    let auth_count = |index: usize| counters[index].load(Ordering::SeqCst);
    assert_eq!((auth_count(1), auth_count(0)), (0, 0));
    let mut fingerprint = result["untrusted_host_key"]["fingerprint_sha256"].clone();
    assert!(fingerprint.as_str().unwrap().starts_with("SHA256:"));
    assert!(!result.to_string().contains("test-target-only"));
    assert!(db.list_known_hosts().unwrap().is_empty());
    assert!(!tmp.path().join("known_hosts").exists());
    assert!(config.read().unwrap().servers.is_empty());
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(secrets.list_vault_keys().unwrap().is_empty());

    // A combined approval cannot bypass independent trust of the bastion.
    let untrusted_jump = sess.post("/api/host-keys/trust").json(&serde_json::json!({
        "host": "127.0.0.1", "port": ports[0], "via": draft,
        "expected_fingerprint": fingerprint, "approve_save": draft
    })).send().await.unwrap();
    assert_eq!(untrusted_jump.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(!untrusted_jump.text().await.unwrap().contains("step_up_required"));
    assert_eq!((auth_count(1), auth_count(0)), (0, 0));

    // Pin the bastion first, then inspect the target through it with no target login.
    let mut save_proof = None;
    for index in [1, 0] {
        let mut request = serde_json::json!({ "host": "127.0.0.1", "port": ports[index] });
        if index == 0 {
            draft["ssh"]["host_key_policy"] = "strict".into();
            let pending = sess.post(DRAFT).json(&draft).send().await.unwrap();
            assert_eq!(pending.status(), reqwest::StatusCode::CONFLICT);
            let pending: serde_json::Value = pending.json().await.unwrap();
            assert_eq!(pending["untrusted_role"], "target");
            assert_eq!(pending["steps"][3]["status"], "success");
            assert_eq!(pending["steps"][5]["status"], "pending_confirm");
            assert_eq!(pending["steps"][6]["status"], "not_run");
            assert_eq!((auth_count(1), auth_count(0)), (1, 0));
            fingerprint = pending["untrusted_host_key"]["fingerprint_sha256"].clone();
            let mut via = draft.clone();
            via.as_object_mut().unwrap().remove("inline_password");
            request["via"] = via;
        }
        let resp = sess.post("/api/host-keys/probe").json(&request).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let info: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(info["fingerprint_sha256"], fingerprint);
        assert_eq!(auth_count(0), 0);
        request["expected_fingerprint"] = info["fingerprint_sha256"].clone();
        if index == 0 {
            request["approve_save"] = draft.clone();
            let mut altered = request.clone();
            altered["via"]["jump_inline_password"] = "different".into();
            assert_eq!(sess.post("/api/host-keys/trust").json(&altered).send().await.unwrap().status(),
                reqwest::StatusCode::BAD_REQUEST);
        }
        let required = sess.post("/api/host-keys/trust").json(&request).send().await.unwrap();
        let proof = sess.step_up_from_403(TEST_ADMIN_PWD, required).await;
        let trusted = sess.post("/api/host-keys/trust").header("X-MavltBackup-StepUp", proof)
            .json(&request).send().await.unwrap();
        assert_eq!(trusted.status(), reqwest::StatusCode::OK);
        let response: serde_json::Value = trusted.json().await.unwrap();
        if index == 0 {
            save_proof = Some(response["save_step_up_token"].as_str().unwrap().to_owned());
            assert_eq!(response["save_expires_in_secs"], 60);
        } else {
            assert!(response.get("save_step_up_token").is_none());
        }
        assert_eq!(auth_count(0), 0);
        assert_eq!(auth_count(1), if index == 1 { 0 } else { 3 });
        draft["ssh"]["jump_host"]["host_key_policy"] = "strict".into();
    }
    let success = sess.post(DRAFT).json(&draft).send().await.unwrap();
    assert_eq!(success.status(), reqwest::StatusCode::OK);
    let success: serde_json::Value = success.json().await.unwrap();
    assert_eq!(success["host_key"]["fingerprint_sha256"], fingerprint);
    assert_eq!(success["steps"].as_array().unwrap().len(), 9);
    for step in success["steps"].as_array().unwrap() {
        assert_eq!(step["status"], "success");
        assert!(step["duration_ms"].is_u64());
    }
    assert_eq!((auth_count(1), auth_count(0)), (4, 1));
    let proof = save_proof.unwrap();
    assert!(secrets.list_vault_keys().unwrap().is_empty());
    let saved = sess.post("/api/servers").header("X-MavltBackup-StepUp", proof)
        .json(&draft).send().await.unwrap();
    assert_eq!(saved.status(), reqwest::StatusCode::OK);
    assert_eq!(sess.post("/api/servers").json(&draft).send().await.unwrap().status(),
        reqwest::StatusCode::CONFLICT);
    let persisted = fs::read_to_string(&path).unwrap();
    assert!(!persisted.contains("test-target-only") && !persisted.contains("test-bastion-only"));
    let saved = config.read().unwrap().servers[0].clone();
    assert_eq!(saved.capabilities, ServerCapabilities::default());
    assert_eq!(saved.ssh.connect_timeout_secs, 12);
    assert_eq!(saved.ssh.io_timeout_secs, 35);
    let jump = saved.ssh.jump_host.as_deref().unwrap();
    assert_eq!(jump.connect_timeout_secs, 9);
    for (reference, port) in [(&saved.ssh.password_ref, ports[0]), (&jump.password_ref, ports[1])] {
        let name = reference.as_ref().unwrap().strip_prefix("vault:").unwrap();
        let binding = db.get_secret_binding(name).unwrap().unwrap();
        assert_eq!(binding.purpose, "ops");
        assert_eq!(binding.allowed_hosts, [format!("127.0.0.1:{port}")]);
    }
    let mut edit = serde_json::to_value(&saved).unwrap();
    edit["config_hash"] = mavltbackup::config::server_config_hash(&saved).into();
    assert_eq!(sess.post(DRAFT).json(&edit).send().await.unwrap().status(), reqwest::StatusCode::OK);
    for handle in services {
        handle.abort();
    }
}

// ---------------------------------------------------------------------------
// Test 12: Server Ops Management (CRUD, Metrics, Safe Diagnose) & Visual SFTP File Manager E2E
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_server_ops_and_visual_sftp_file_manager_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    fs::create_dir_all(&remote_root).unwrap();

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "ops".into(),
            expected_password: Some("ops-secret".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(21),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.security.allow_remote_exec = true;
    secrets
        .set("ops-srv-pass", &SecretString::new("ops-secret"), true)
        .unwrap();
    db.upsert_secret_binding("ops-srv-pass", "ops", &[]).unwrap();

    // Explicitly pin the loopback fixture before saving a strict managed server.
    let key = mavltbackup::ssh::client::probe_host_key("127.0.0.1", ssh_port, 5, &verifier).await.unwrap();
    verifier.record_trusted(&key.host, key.port, &key.key_type, &key.public_key_b64, &key.fingerprint_sha256).unwrap();

    let cfg_path = tmp.path().join("ops_cfg.toml");
    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web_srv, _, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;

    let raw_client = reqwest::Client::new();

    // 1. Embedded frontend assets for Servers & File Manager views serve 200 OK
    for asset in ["/assets/js/views/servers.js", "/assets/js/views/server_wizard.js", "/assets/js/views/files.js"] {
        let r = raw_client.get(format!("{base}{asset}")).send().await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK, "missing asset {asset}");
    }

    let sess = TestWebSession::login(&base, "page-test-12", TEST_ADMIN_PWD).await;

    // 2. Create managed server via POST /api/servers with explicit least-privilege capabilities (requires step-up!)
    let srv_payload = serde_json::json!({
        "id": "prod-ops-01",
        "config_hash": "new",
        "name": "Production Ops Node",
        "group": "Prod",
        "tags": ["Docker", "Linux"],
        "default_path": "/",
        "ssh": {
            "host": "127.0.0.1",
            "port": ssh_port,
            "username": "ops",
            "auth_method": "password",
            "password_ref": "vault:ops-srv-pass",
            "host_key_policy": "strict"
        },
        "capabilities": {
            "allow_diagnostics": true,
            "allow_file_write": true,
            "allow_file_delete": true,
            "allow_remote_exec": true,
            "allowed_paths": []
        }
    });
    let pre_srv = sess.post("/api/servers").json(&srv_payload).send().await.unwrap();
    let initial = sess.grant_for_challenge(pre_srv, serde_json::json!({
        "method": "password", "password": TEST_ADMIN_PWD, "remember_session": true
    })).await;
    let step_caps = initial["step_up_token"].as_str().unwrap();
    let reuse = serde_json::json!({"method": "session", "session_proof": initial["session_proof"]});
    let save_r = sess
        .post("/api/servers")
        .header("X-MavltBackup-StepUp", step_caps)
        .json(&srv_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(save_r.status(), reqwest::StatusCode::OK);

    // 3. List servers returns managed server
    let list_r: serde_json::Value = sess
        .get("/api/servers")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_r.as_array().unwrap().len(), 1);
    assert_eq!(list_r[0]["id"], "prod-ops-01");
    assert_eq!(list_r[0]["source"], "managed");

    // 4. Test connection & collect real-time metrics
    let metrics_r: serde_json::Value = sess
        .post("/api/servers/prod-ops-01/metrics")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metrics_r["hostname"], "test-ops-node");
    assert_eq!(metrics_r["cpu_cores"], 4);
    assert_eq!(metrics_r["mem_total_mb"], 8000);
    assert_eq!(metrics_r["docker_running"], 1);
    assert_eq!(metrics_r["disks"][0]["use_pct"], 50);

    // 5. Preset diagnostic succeeds; dangerous custom command is blocked by exec_guard (403)
    let diag_ok: serde_json::Value = sess
        .post("/api/servers/prod-ops-01/diagnose")
        .json(&serde_json::json!({ "action": "docker_ps" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(diag_ok["exit_code"], 0);
    assert!(diag_ok["stdout"].as_str().unwrap().contains("app-web"));

    let diag_blocked = sess
        .post("/api/servers/prod-ops-01/diagnose")
        .json(&serde_json::json!({ "action": "custom", "custom_cmd": "rm -rf /" }))
        .send()
        .await
        .unwrap();
    assert_eq!(diag_blocked.status(), reqwest::StatusCode::FORBIDDEN);

    // 6. Visual SFTP File Manager E2E: mkdir -> write -> list -> read -> chmod -> rename -> upload -> download -> run-script -> guard -> delete
    let mkdir_r = sess
        .post("/api/files/mkdir")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "parent_path": "/", "name": "ops_demo" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mkdir_r.status(), reqwest::StatusCode::OK);

    let write_r = sess.confirmed(sess
        .post("/api/files/write")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "path": "/ops_demo/hello.sh",
            "content": "#!/bin/bash\necho hello-mavlt\n",
            "make_executable": true
        }))
    ).await;
    assert_eq!(write_r.status(), reqwest::StatusCode::OK);

    let read_r: serde_json::Value = sess
        .post("/api/files/read")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/hello.sh" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(read_r["content"].as_str().unwrap().contains("hello-mavlt"));
    assert_eq!(read_r["is_binary"], false);

    let chmod_r: serde_json::Value = sess.confirmed(sess
        .post("/api/files/chmod")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/hello.sh", "mode": "0750" }))
    ).await
        .json()
        .await
        .unwrap();
    assert_eq!(chmod_r["mode_octal"], "0750");

    let rename_r = sess
        .post("/api/files/rename")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "old_path": "/ops_demo/hello.sh",
            "new_path": "/ops_demo/run_backup.sh"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rename_r.status(), reqwest::StatusCode::OK);

    // Upload raw bytes via /api/files/upload and stream back via /api/files/download
    let payload_bytes = b"binary-payload-\x00\x01\x02-mavltbackup";
    let upload_url = "/api/files/upload?server_id=prod-ops-01&dir=%2Fops_demo&filename=uploaded.bin";
    let upload = || sess.post(upload_url).body(payload_bytes.to_vec());
    let grant = sess.grant_for_challenge(upload().send().await.unwrap(), reuse.clone()).await;
    assert_eq!(grant["action"], "files.upload");
    assert!(grant.get("session_proof").is_none());
    let token = grant["step_up_token"].as_str().unwrap();
    let approved = || upload().header("X-MavltBackup-StepUp", token);
    let up_r: serde_json::Value = approved().send().await.unwrap().json().await.unwrap();
    assert_eq!(up_r["size"], payload_bytes.len());
    assert_eq!(approved().send().await.unwrap().status(), reqwest::StatusCode::FORBIDDEN);

    // B6: a same-sized substitution cannot reuse a grant. A false declared
    // length cannot cause an already committed destination to be deleted.
    let challenge = sess.post(upload_url).body("safe").send().await.unwrap();
    let next = sess.grant_for_challenge(challenge, reuse).await;
    let proof = next["step_up_token"].as_str().unwrap();
    assert_ne!(proof, token);
    for content in ["edit", "safe"] {
        let denied = sess.post(upload_url)
            .header("X-MavltBackup-StepUp", proof)
            .body(content)
            .send().await.unwrap();
        assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);
    }
    let bad_size = sess.post(&format!("{upload_url}&size=3"))
        .body("safe").send().await.unwrap();
    assert_eq!(bad_size.status(), reqwest::StatusCode::BAD_REQUEST);

    let dl_bytes = sess
        .post("/api/files/download")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/uploaded.bin" }))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(dl_bytes.as_ref(), payload_bytes);

    // Binary detection on read_text_file
    let read_bin: serde_json::Value = sess
        .post("/api/files/read")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/uploaded.bin" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read_bin["is_binary"], true);

    // Execute remote .sh script and verify password redaction in stdout
    let exec_r: serde_json::Value = sess.confirmed(sess
        .post("/api/files/run-script")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/run_backup.sh" }))
    ).await
        .json()
        .await
        .unwrap();
    assert_eq!(exec_r["exit_code"], 0);
    assert!(exec_r["stdout"].as_str().unwrap().contains("-p[REDACTED]"));
    assert!(!exec_r["stdout"].as_str().unwrap().contains("Secret123"));

    // Destructive path guard must block deleting critical system directory /etc
    let bad_del = sess
        .post("/api/files/delete")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/etc", "recursive": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_del.status(), reqwest::StatusCode::FORBIDDEN);

    // Sensitive OS credential read/tail/download guard must block /etc/shadow (403 Forbidden)
    for ep in ["/api/files/read", "/api/files/tail", "/api/files/download"] {
        let r = sess
            .post(ep)
            .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/etc/shadow" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN, "expected 403 on {ep}");
    }

    // Verify SSH/SFTP session pool reused the live connection
    let ov1: serde_json::Value = sess
        .get("/api/overview")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov1["ssh_pool_active"], 1, "expected 1 live pooled SSH session");

    // Streaming nested folder upload (auto-creates intermediate remote subdirs)
    let nested_up: serde_json::Value = sess.confirmed(sess
        .post("/api/files/upload?server_id=prod-ops-01&dir=%2Fops_demo&filename=nested%2Fdeep.txt")
        .body("nested-content".as_bytes().to_vec())
    ).await
        .json()
        .await
        .unwrap();
    assert_eq!(nested_up["path"], "/ops_demo/nested/deep.txt");

    // Server-side Move (Windows Explorer Cut + Paste)
    let mv_r: serde_json::Value = sess
        .post("/api/files/move")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "sources": ["/ops_demo/nested/deep.txt"],
            "dest_dir": "/ops_demo"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mv_r["succeeded"], serde_json::json!(["/ops_demo/deep.txt"]));

    // Properties inspector (/api/files/stat)
    let stat_r: serde_json::Value = sess
        .post("/api/files/stat")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "path": "/ops_demo/deep.txt",
            "compute_extra": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stat_r["is_file"], true);
    assert_eq!(stat_r["size"], 14);

    // Docker container logs endpoint: valid container returns redacted output; invalid name returns 400
    let dlogs_ok: serde_json::Value = sess
        .post("/api/servers/prod-ops-01/docker-logs")
        .json(&serde_json::json!({ "container": "app-web", "lines": 100 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dlogs_ok["exit_code"], 0);
    assert!(dlogs_ok["output"].as_str().unwrap().contains("[REDACTED]"));
    assert!(!dlogs_ok["output"].as_str().unwrap().contains("DockerSecret99"));

    let dlogs_bad = sess
        .post("/api/servers/prod-ops-01/docker-logs")
        .json(&serde_json::json!({ "container": "--help", "lines": 50 }))
        .send()
        .await
        .unwrap();
    assert_eq!(dlogs_bad.status(), reqwest::StatusCode::BAD_REQUEST);

    // Server Log Center: auto-discover sources + unified journal/file/security check
    let lsrc: serde_json::Value = sess
        .post("/api/servers/prod-ops-01/log-sources")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lsrc["has_journalctl"], true);
    assert_eq!(lsrc["services"].as_array().unwrap().len(), 2);
    assert_eq!(lsrc["files"].as_array().unwrap().len(), 2);

    let jlog: serde_json::Value = sess
        .post("/api/servers/prod-ops-01/logs")
        .json(&serde_json::json!({
            "kind": "journal",
            "target": "nginx",
            "lines": 100,
            "level": "error"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(jlog["exit_code"], 0);
    assert!(jlog["content"].as_str().unwrap().contains("[REDACTED]"));
    assert!(!jlog["content"].as_str().unwrap().contains("LogSecret77"));

    let bad_file_log = sess
        .post("/api/servers/prod-ops-01/logs")
        .json(&serde_json::json!({ "kind": "file", "target": "/etc/shadow", "lines": 50 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_file_log.status(), reqwest::StatusCode::FORBIDDEN);

    // Remote content search (grep): redacts inline passwords, filters /etc/shadow, rejects '/'
    let grep_ok: serde_json::Value = sess
        .post("/api/files/grep")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "base_path": "/ops_demo",
            "query": "hello-mavlt"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gmatches = grep_ok["matches"].as_array().unwrap();
    assert_eq!(gmatches.len(), 1, "sensitive /etc/shadow line must be filtered out");
    assert_eq!(gmatches[0]["path"], "/ops_demo/run_backup.sh");
    assert!(gmatches[0]["snippet"].as_str().unwrap().contains("-p[REDACTED]"));
    assert!(!gmatches[0]["snippet"].as_str().unwrap().contains("GrepSecret88"));

    let grep_root = sess
        .post("/api/files/grep")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "base_path": "/",
            "query": "root"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grep_root.status(), reqwest::StatusCode::BAD_REQUEST);

    // Batch chmod updates multiple files and blocks critical OS path /etc with 403
    let bchmod_ok: serde_json::Value = sess.confirmed(sess
        .post("/api/files/batch-chmod")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "paths": ["/ops_demo/deep.txt", "/ops_demo/run_backup.sh"],
            "mode": "0755"
        }))
    ).await
        .json()
        .await
        .unwrap();
    assert_eq!(bchmod_ok["succeeded"].as_array().unwrap().len(), 2);
    assert_eq!(bchmod_ok["failed"].as_array().unwrap().len(), 0);

    let bchmod_bad = sess
        .post("/api/files/batch-chmod")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "paths": ["/etc"],
            "mode": "0777"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bchmod_bad.status(), reqwest::StatusCode::FORBIDDEN);

    // Streaming folder/multi-item .tar.gz download
    let arch_resp = sess
        .post("/api/files/download-archive")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "parent_dir": "/ops_demo",
            "names": ["deep.txt", "run_backup.sh"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(arch_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        arch_resp.headers().get("content-type").unwrap().to_str().unwrap(),
        "application/gzip"
    );
    assert!(arch_resp
        .headers()
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("ops_demo-2-items.tar.gz"));
    let arch_bytes = arch_resp.bytes().await.unwrap();
    assert!(arch_bytes.starts_with(b"\x1f\x8b\x08\x00mock-tar-gz-stream"));

    // Remote delete master switch defaults to FALSE (blocked with 403 Forbidden even on normal dirs!)
    let locked_del = sess
        .post("/api/files/delete")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/deep.txt", "recursive": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        locked_del.status(),
        reqwest::StatusCode::FORBIDDEN,
        "remote delete must be blocked when master switch is OFF by default"
    );

    let locked_batch = sess
        .post("/api/files/batch-delete")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "paths": ["/ops_demo/deep.txt"],
            "recursive": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(locked_batch.status(), reqwest::StatusCode::FORBIDDEN);

    // Explicitly unlock remote delete master switch via /api/settings/security (requires step-up!)
    let unlock_r: serde_json::Value = sess.confirmed(sess
        .post("/api/settings/security")
        .json(&serde_json::json!({ "allow_remote_delete": true }))
    ).await
        .json()
        .await
        .unwrap();
    assert_eq!(unlock_r["allow_remote_delete"], true);

    // Even when unlocked, critical system directory /etc is STILL permanently blocked (403 Forbidden)
    let bad_del = sess
        .post("/api/files/delete")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/etc", "recursive": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_del.status(), reqwest::StatusCode::FORBIDDEN);

    let bad_batch = sess
        .post("/api/files/batch-delete")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "paths": ["/ops_demo/deep.txt", "/etc"],
            "recursive": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_batch.status(), reqwest::StatusCode::FORBIDDEN);

    // Recursive delete of /ops_demo succeeds once master switch is unlocked + step-up verified
    let del_r: serde_json::Value = sess.confirmed(sess
        .post("/api/files/delete")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo", "recursive": true }))
    ).await
        .json()
        .await
        .unwrap();
    assert_eq!(del_r["deleted_count"], 5);
    assert!(!remote_root.join("ops_demo").exists());

    // Re-lock master switch and verify overview reflects locked state
    let relock_r: serde_json::Value = sess
        .post("/api/settings/security")
        .json(&serde_json::json!({ "allow_remote_delete": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(relock_r["allow_remote_delete"], false);

    // Delete managed server immediately invalidates SSH session pool (security hygiene)
    let del_srv = sess.confirmed(sess
        .delete("/api/servers/prod-ops-01")
        .query(&[("config_hash", list_r[0]["config_hash"].as_str().unwrap())])
    ).await;
    assert_eq!(del_srv.status(), reqwest::StatusCode::OK);

    let ov2: serde_json::Value = sess
        .get("/api/overview")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov2["ssh_pool_active"], 0, "pool must be purged when server is deleted");

    web_srv.abort();
    ssh_srv.abort();
}
// ---------------------------------------------------------------------------
// P0-01: Zero-Match Guard Preserves Historical Backups, Sidecars, Stale Parts & Alerts
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_p0_01_zero_match_preserves_history_and_notifications() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(remote_root.join("empty_dir")).unwrap();
    fs::create_dir_all(&local_dir).unwrap();

    let now = Utc::now().timestamp() as u64;
    let payload_ok = b"valid-current-backup-data";
    write_file_with_mtime(&remote_root.join("backups/valid.sql.gz"), payload_ok, now - 60);
    write_file_with_mtime(
        &remote_root.join("old_only/ancient.sql.gz"),
        b"too-old-data",
        now - 20 * 86_400,
    );

    // Local webhook capture
    type CapturedHooks = Arc<StdMutex<Vec<String>>>;
    let hooks: CapturedHooks = Arc::new(StdMutex::new(Vec::new()));
    let hooks_c = hooks.clone();
    let hook_app = Router::new()
        .route(
            "/hook",
            post(
                |AxumState(store): AxumState<CapturedHooks>, body: String| async move {
                    store.lock().unwrap().push(body);
                    "ok"
                },
            ),
        )
        .with_state(hooks_c);
    let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_port = hook_listener.local_addr().unwrap().port();
    let hook_srv = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, hook_app).await;
    });

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(21),
        0,
    )
    .await;

    let (mut cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();
    cfg.notifications.push(NotificationConfig {
        name: "p01-hook".into(),
        enabled: true,
        kind: NotificationKind::Generic,
        url: format!("http://127.0.0.1:{hook_port}/hook"),
        url_secret_ref: None,
        secret_ref: None,
        on_failure: true,
        on_recovery: true,
        on_success: false,
        on_retention_error: true,
        timeout_secs: 5,
        custom_headers: Default::default(),
        allow_private_target: true,
        include_details: true,
    });

    let mut job = base_job("p01-zero-match", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.retention.enabled = true;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 0; // aggressive so retention WOULD delete expired files if triggered!
    job.retry.max_retries = 0;

    // Seed initial successful backup so last_success_at is recorded
    let init = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(init.status, "success");
    let orig_last_success = db
        .get_job_state(&job.id)
        .unwrap()
        .unwrap()
        .last_success_at
        .clone();
    assert!(orig_last_success.is_some());

    // Pre-seed expired backup + .sha256 + expired .part/.part.meta
    let old_file = local_dir.join("expired.sql.gz");
    let old_sha = local_dir.join("expired.sql.gz.sha256");
    let stale_part = local_dir.join(".stale.sql.gz.mavltbackup.part");
    let stale_meta = local_dir.join(".stale.sql.gz.mavltbackup.part.meta");
    write_file_with_mtime(&old_file, b"expired-backup", now - 30 * 86_400);
    write_file_with_mtime(&old_sha, b"deadbeef  expired.sql.gz\n", now - 30 * 86_400);
    write_file_with_mtime(&stale_part, b"partial-bytes", now - 48 * 3600);
    write_file_with_mtime(&stale_meta, b"{}", now - 48 * 3600);

    db.record_transfer(&mavltbackup::storage::db::NewTransfer {
        run_id: "seed-old",
        job_id: &job.id,
        remote_path: "/backups/expired.sql.gz",
        remote_size: 14,
        remote_mtime: (now - 30 * 86_400) as i64,
        local_path: &old_file.display().to_string(),
        sha256: Some("deadbeef"),
        status: "downloaded",
        bytes_transferred: 14,
        duration_ms: 1,
        verified_remote_checksum: false,
        error_message: None,
        source_identity: None,
    })
    .unwrap();
    // Backdate created_at in SQLite so expired.sql.gz is strictly > keep_days old
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        let old_ts = (Utc::now() - ChronoDuration::days(30)).to_rfc3339();
        raw_conn
            .execute(
                "UPDATE transfers SET created_at = ?1 WHERE run_id = 'seed-old'",
                rusqlite::params![old_ts],
            )
            .unwrap();
    }

    let mut ev_rx = runner.subscribe_events();

    // Test all 3 zero-match triggers x both cleanup_on_failure=false and true
    for cleanup_on_failure in [false, true] {
        job.retention.cleanup_on_failure = cleanup_on_failure;

        // Case 1: Empty directory
        let mut j_empty = job.clone();
        j_empty.source.remote_path = "/empty_dir".into();
        j_empty.source.pattern = Some("*.sql.gz".into());
        j_empty.source.max_age_days = 0;
        let r1 = runner
            .run_job(&cfg, &j_empty, "schedule", CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(r1.status, "failed", "empty dir must fail (cleanup_on_failure={cleanup_on_failure})");
        assert!(
            r1.error_message
                .as_deref()
                .unwrap_or("")
                .contains("未匹配到备份文件，已暂停自动清理"),
            "unexpected error_message: {:?}",
            r1.error_message
        );
        assert!(r1.retention.is_none());

        // Case 2: Glob pattern mismatch
        let mut j_glob = job.clone();
        j_glob.source.remote_path = "/backups".into();
        j_glob.source.pattern = Some("*.nonexistent".into());
        j_glob.source.max_age_days = 0;
        let r2 = runner
            .run_job(&cfg, &j_glob, "schedule", CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(r2.status, "failed", "glob mismatch must fail (cleanup_on_failure={cleanup_on_failure})");
        assert!(r2
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("未匹配到备份文件，已暂停自动清理"));
        assert!(r2.retention.is_none());

        // Case 3: All files filtered by max_age_days
        let mut j_age = job.clone();
        j_age.source.remote_path = "/old_only".into();
        j_age.source.pattern = Some("*.sql.gz".into());
        j_age.source.max_age_days = 5;
        let r3 = runner
            .run_job(&cfg, &j_age, "schedule", CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(r3.status, "failed", "max_age_days zero-match must fail (cleanup_on_failure={cleanup_on_failure})");
        assert!(r3
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("未匹配到备份文件，已暂停自动清理"));
        assert!(r3.retention.is_none());

        // All historical files, sidecars, and stale parts MUST still exist untouched!
        assert!(old_file.exists(), "expired backup must not be pruned on zero-match");
        assert!(old_sha.exists(), "expired .sha256 must not be pruned on zero-match");
        assert!(stale_part.exists(), "stale .part must not be cleaned on zero-match");
        assert!(stale_meta.exists(), "stale .part.meta must not be cleaned on zero-match");

        // last_success_at MUST remain unchanged
        let st_after = db.get_job_state(&job.id).unwrap().unwrap();
        assert_eq!(st_after.last_success_at, orig_last_success);
    }

    // Verify run_finished events were emitted for zero-match failures
    let mut saw_finished_fail = false;
    while let Ok(ev) = ev_rx.try_recv() {
        if ev.kind == "run_finished"
            && ev.summary.as_ref().map(|s| s.status.as_str()) == Some("failed")
        {
            saw_finished_fail = true;
        }
    }
    assert!(saw_finished_fail, "run_finished event must be emitted on zero-match failure");

    // Verify failure webhooks fired with specific reason and NO recovery alert yet
    {
        let sent = hooks.lock().unwrap();
        assert_eq!(sent.len(), 6);
        assert!(sent.iter().all(|b| b.contains("\"event\":\"failure\"") && b.contains("未匹配到备份文件")));
    }

    // Now restore matching config: valid.sql.gz is already synced -> ALL SKIPPED must be `success`,
    // triggers retention (cleaning expired.sql.gz + stale part), and sends Recovery alert ONCE!
    job.retention.cleanup_on_failure = false;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.max_age_days = 0;

    let skip_ok = runner
        .run_job(&cfg, &job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(skip_ok.status, "success");
    assert_eq!(skip_ok.files_downloaded, 0);
    assert_eq!(skip_ok.files_skipped, 1);
    assert!(!old_file.exists(), "retention should run once job matches & succeeds");
    assert!(!stale_part.exists(), "stale .part cleaned on real success");

    // Second all-skipped run must succeed and NOT emit a duplicate recovery alert
    let skip_ok2 = runner
        .run_job(&cfg, &job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(skip_ok2.status, "success");
    assert_eq!(skip_ok2.files_skipped, 1);

    {
        let sent = hooks.lock().unwrap();
        let recoveries = sent.iter().filter(|b| b.contains("\"event\":\"recovery\"")).count();
        assert_eq!(recoveries, 1, "recovery notification must fire exactly once");
    }

    hook_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_p0_01_partial_then_retry_zero_match_is_partial_and_no_repeat_pre_exec() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(remote_root.join("backups")).unwrap();
    let now = Utc::now().timestamp() as u64;

    // Seed file A with valid .sha256, and file B WITHOUT .sha256 while verify_remote_checksum=Required!
    let data_a = b"tenant-a-good";
    let sha_a = hex::encode(Sha256::digest(data_a));
    write_file_with_mtime(&remote_root.join("backups/a.sql.gz"), data_a, now - 120);
    write_file_with_mtime(&remote_root.join("backups/a.sql.gz.sha256"), format!("{sha_a}  a.sql.gz\n").as_bytes(), now - 120);
    write_file_with_mtime(&remote_root.join("backups/b.sql.gz"), b"missing-sidecar", now - 60);

    let exec_counter = Arc::new(AtomicUsize::new(0));
    let (port, srv) = spawn_test_ssh_server_with_counter(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(22),
        0,
        exec_counter.clone(),
    )
    .await;

    let (mut cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    cfg.security.allow_remote_exec = true;
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();

    // Seed an expired local backup that MUST NOT be deleted when run ends in partial+no_matches
    let old_file = local_dir.join("old.sql.gz");
    write_file_with_mtime(&old_file, b"old-keep", now - 30 * 86_400);
    db.record_transfer(&mavltbackup::storage::db::NewTransfer {
        run_id: "old-r",
        job_id: "p01-partial-retry",
        remote_path: "/backups/old.sql.gz",
        remote_size: 8,
        remote_mtime: (now - 30 * 86_400) as i64,
        local_path: &old_file.display().to_string(),
        sha256: Some("1111"),
        status: "downloaded",
        bytes_transferred: 8,
        duration_ms: 1,
        verified_remote_checksum: false,
        error_message: None,
        source_identity: None,
    })
    .unwrap();
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        let old_ts = (Utc::now() - ChronoDuration::days(30)).to_rfc3339();
        raw_conn
            .execute(
                "UPDATE transfers SET created_at = ?1 WHERE run_id = 'old-r'",
                rusqlite::params![old_ts],
            )
            .unwrap();
    }

    let mut job = base_job("p01-partial-retry", port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.verify_remote_checksum = ChecksumVerifyMode::Required;
    job.retry.max_retries = 1;
    job.retry.initial_backoff_secs = 1;
    job.retry.max_backoff_secs = 1;
    job.retention.enabled = true;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 0;
    job.retention.cleanup_on_failure = true;
    job.pre_exec = PreExecConfig {
        enabled: true,
        mode: PreExecMode::ScriptPath,
        trigger: PreExecTrigger::Always,
        script_path: Some("/home/data/backup/scm/run_backup.sh".into()),
        timeout_secs: 15,
        wait_after_secs: 0,
        ..Default::default()
    };

    // Wait for retry_scheduled event after attempt 1, then remove all remote .sql.gz so attempt 2 gets 0 matches!
    let mut ev_rx = runner.subscribe_events();
    let rr_clone = remote_root.clone();
    let wiper = tokio::spawn(async move {
        while let Ok(ev) = ev_rx.recv().await {
            if ev.kind == "retry_scheduled" {
                let _ = fs::remove_file(rr_clone.join("backups/a.sql.gz"));
                let _ = fs::remove_file(rr_clone.join("backups/b.sql.gz"));
                break;
            }
        }
    });

    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    let _ = wiper.await;

    assert_eq!(exec_counter.load(Ordering::SeqCst), 1, "pre_exec must NOT repeat on retry");
    assert_eq!(summary.status, "partial", "partial attempt 1 + zero-match retry must end partial");
    assert_eq!(summary.files_downloaded, 1, "cumulative downloaded file from attempt 1 must be preserved");
    assert!(
        summary
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("verify_remote_checksum=required"),
        "original error must be preserved, got: {:?}",
        summary.error_message
    );
    assert!(summary.retention.is_none(), "retention must be forbidden on zero-match retry");
    assert!(old_file.exists(), "expired historical backup must remain intact");

    srv.abort();
}

// ---------------------------------------------------------------------------
// P0-02: Unified Dedup (Destination Root, Layout, Cross-Day, Source Identity, Checksum Required, Preview)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_p0_02_dedup_dir_switch_layout_source_checksum_and_preview() {
    let tmp = TempDir::new().unwrap();
    let remote_root_a = tmp.path().join("remote_a");
    let remote_root_b = tmp.path().join("remote_b");
    let dir_a = tmp.path().join("dest");
    let dir_b = tmp.path().join("dest_extra"); // intentionally shares string prefix with dir_a!
    let dir_c = tmp.path().join("dest_dated");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&dir_c).unwrap();

    let fixed_mtime = 1_700_005_000u64;
    let payload_a = b"server-A-payload-1234"; // 21 bytes
    let payload_b = b"server-B-payload-9999"; // SAME 21 bytes, SAME mtime, DIFFERENT content & server!
    write_file_with_mtime(&remote_root_a.join("backups/db.sql.gz"), payload_a, fixed_mtime);
    write_file_with_mtime(&remote_root_b.join("backups/db.sql.gz"), payload_b, fixed_mtime);

    let auth = MockAuthPolicy {
        expected_user: "backup-ro".into(),
        expected_password: Some("pass".into()),
        expected_pubkey_openssh: None,
        allow_direct_tcpip: false,
    };
    let (port_a, srv_a) =
        spawn_test_ssh_server(remote_root_a.clone(), auth.clone(), deterministic_ed25519(31), 0)
            .await;
    let (port_b, srv_b) =
        spawn_test_ssh_server(remote_root_b.clone(), auth, deterministic_ed25519(32), 0).await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();

    let mut job = base_job("p02-dedup", port_a, dir_a.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.verify_remote_checksum = ChecksumVerifyMode::Auto;
    job.destination.organize_by_date = false;
    job.retry.max_retries = 0;
    cfg.jobs = vec![job.clone()];

    // Start local Web API router to verify preview_remote agrees with runner!
    let cfg_path = tmp.path().join("config.toml");
    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web_srv, shared_cfg, _, _) = spawn_test_web_server(
        cfg_path,
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-p02", TEST_ADMIN_PWD).await;
    let preview_path = "/api/jobs/p02-dedup/preview-remote";

    let sync_web_job = |j: &JobConfig| {
        let mut g = shared_cfg.write().unwrap();
        g.jobs = vec![j.clone()];
    };

    // 1. Run to Dir A -> Download
    let r_a = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_a.status, "success");
    assert_eq!(r_a.files_downloaded, 1);
    assert_eq!(fs::read(dir_a.join("db.sql.gz")).unwrap(), payload_a);

    // 2. Switch local_dir to Dir B (`dest_extra` sharing string prefix with `dest`) ->
    //    Preview MUST say already_synced=false, run MUST download to B while keeping A intact!
    job.destination.local_dir = dir_b.clone();
    sync_web_job(&job);
    let prev_b1: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        prev_b1["files"][0]["already_synced"], false,
        "preview must NOT mark Dir B synced when file only exists in Dir A"
    );

    let r_b1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_b1.status, "success");
    assert_eq!(r_b1.files_downloaded, 1, "switching A -> B must download into B");
    assert_eq!(r_b1.files_skipped, 0);
    assert_eq!(fs::read(dir_a.join("db.sql.gz")).unwrap(), payload_a, "Dir A file must remain intact");
    assert_eq!(fs::read(dir_b.join("db.sql.gz")).unwrap(), payload_a);
    let expected_sha_a = hex::encode(Sha256::digest(payload_a));
    let active_now = db.list_active_backups_for_job(&job.id).unwrap();
    let rec_b = active_now
        .iter()
        .find(|t| t.local_path == dir_b.join("db.sql.gz").display().to_string())
        .expect("ledger must record Dir B transfer");
    assert_eq!(rec_b.sha256.as_deref(), Some(expected_sha_a.as_str()));

    // 3. Re-run to Dir B -> Preview says already_synced=true, run skips!
    let prev_b2: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prev_b2["files"][0]["already_synced"], true);

    let r_b2 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_b2.status, "success");
    assert_eq!(r_b2.files_downloaded, 0);
    assert_eq!(r_b2.files_skipped, 1);

    // 4. Switch organize_by_date: false -> true in Dir B -> layout mismatch forces download into YYYY-MM-DD/
    job.destination.organize_by_date = true;
    sync_web_job(&job);
    let prev_dated: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prev_dated["files"][0]["already_synced"], false);
    let r_dated = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_dated.status, "success");
    assert_eq!(r_dated.files_downloaded, 1);

    // 5. Cross-day dedup when organize_by_date=true: move the downloaded file in Dir C into yesterday's YYYY-MM-DD folder
    job.destination.local_dir = dir_c.clone();
    job.destination.organize_by_date = true;
    sync_web_job(&job);
    let r_c1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_c1.files_downloaded, 1);
    let yesterday_dir = dir_c.join((Utc::now() - ChronoDuration::days(1)).format("%Y-%m-%d").to_string());
    fs::create_dir_all(&yesterday_dir).unwrap();
    let today_rec = db
        .list_active_backups_for_job(&job.id)
        .unwrap()
        .into_iter()
        .find(|t| t.local_path.starts_with(&dir_c.display().to_string()))
        .unwrap();
    let yesterday_file = yesterday_dir.join("db.sql.gz");
    fs::rename(&today_rec.local_path, &yesterday_file).unwrap();
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        raw_conn
            .execute(
                "UPDATE transfers SET local_path = ?1 WHERE id = ?2",
                rusqlite::params![yesterday_file.display().to_string(), today_rec.id],
            )
            .unwrap();
    }
    let prev_cross_day: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        prev_cross_day["files"][0]["already_synced"], true,
        "valid historical YYYY-MM-DD/ file must deduplicate across days"
    );
    let r_c_cross = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_c_cross.status, "success");
    assert_eq!(r_c_cross.files_downloaded, 0);
    assert_eq!(r_c_cross.files_skipped, 1);

    // 6. Same remote path, same size, same mtime, DIFFERENT source server (port_b + different host key) -> MUST NOT SKIP!
    job.destination.local_dir = dir_b.clone();
    job.destination.organize_by_date = false;
    job.ssh.port = port_b;
    sync_web_job(&job);
    let prev_src_change: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        prev_src_change["files"][0]["already_synced"], false,
        "source change must invalidate dedup even with identical path/size/mtime"
    );
    let r_src_b = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_src_b.status, "success");
    assert_eq!(r_src_b.files_downloaded, 1);
    // A3 non-clobbering versioning: server A's existing dir_b/db.sql.gz is preserved intact,
    // and server B's payload_b is written to an independent versioned filename in dir_b!
    assert_eq!(fs::read(dir_b.join("db.sql.gz")).unwrap(), payload_a);
    let latest_b_path = PathBuf::from(
        db.list_active_backups_for_job(&job.id)
            .unwrap()
            .into_iter()
            .find(|t| t.source_identity.as_deref().unwrap_or("").contains(&format!(":{port_b}")))
            .expect("server B transfer record must exist")
            .local_path,
    );
    assert_ne!(latest_b_path, dir_b.join("db.sql.gz"));
    assert_eq!(fs::read(&latest_b_path).unwrap(), payload_b);

    // 7. Upgrade verify_remote_checksum from auto -> required:
    //    (a) Missing sidecar -> preview=false, run FAILS, original valid payload_b file preserved!
    job.source.verify_remote_checksum = ChecksumVerifyMode::Required;
    sync_web_job(&job);
    let prev_req_fail: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        prev_req_fail["files"][0]["already_synced"], false,
        "unverified record must NOT be skipped under verify_remote_checksum=required"
    );
    let r_req_fail = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_req_fail.status, "failed");
    assert_eq!(
        fs::read(&latest_b_path).unwrap(),
        payload_b,
        "original valid file must stay intact when required checksum check fails"
    );

    //    (b) Add valid sidecar -> run SUCCEEDS & marks verified_remote_checksum=true; subsequent run skips!
    let sha_b = hex::encode(Sha256::digest(payload_b));
    write_file_with_mtime(
        &remote_root_b.join("backups/db.sql.gz.sha256"),
        format!("{sha_b}  db.sql.gz\n").as_bytes(),
        fixed_mtime,
    );
    let r_req_ok = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_req_ok.status, "success");
    assert_eq!(r_req_ok.files_downloaded, 1);

    let prev_req_ok: serde_json::Value = sess
        .post(preview_path)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prev_req_ok["files"][0]["already_synced"], true);
    let r_req_skip = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_req_skip.status, "success");
    assert_eq!(r_req_skip.files_skipped, 1);
    assert_eq!(r_req_skip.files_downloaded, 0);

    web_srv.abort();
    srv_a.abort();
    srv_b.abort();
}

#[tokio::test]
async fn test_p0_02_legacy_db_migration_and_part_source_isolation() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("legacy.db");
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();

    // 1. Construct a v1 legacy SQLite database WITHOUT source_identity column
    let legacy_data = b"legacy-backup-bytes";
    let legacy_mtime = 1_700_001_234u64;
    write_file_with_mtime(&remote_root.join("backups/legacy.sql.gz"), legacy_data, legacy_mtime);
    write_file_with_mtime(&local_dir.join("legacy.sql.gz"), legacy_data, legacy_mtime);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO schema_meta (key, value) VALUES ('schema_version', '1');
            CREATE TABLE runs (
                id TEXT PRIMARY KEY, job_id TEXT NOT NULL, trigger TEXT NOT NULL, status TEXT NOT NULL,
                started_at TEXT NOT NULL, finished_at TEXT, duration_ms INTEGER NOT NULL DEFAULT 0,
                files_scanned INTEGER NOT NULL DEFAULT 0, files_downloaded INTEGER NOT NULL DEFAULT 0,
                files_skipped INTEGER NOT NULL DEFAULT 0, files_failed INTEGER NOT NULL DEFAULT 0,
                bytes_downloaded INTEGER NOT NULL DEFAULT 0, retention_deleted INTEGER NOT NULL DEFAULT 0,
                retention_freed_bytes INTEGER NOT NULL DEFAULT 0, error_message TEXT
            );
            CREATE TABLE transfers (
                id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, job_id TEXT NOT NULL,
                remote_path TEXT NOT NULL, remote_size INTEGER NOT NULL, remote_mtime INTEGER NOT NULL,
                local_path TEXT NOT NULL, sha256 TEXT, status TEXT NOT NULL,
                bytes_transferred INTEGER NOT NULL DEFAULT 0, duration_ms INTEGER NOT NULL DEFAULT 0,
                verified_remote_checksum INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
                pruned_at TEXT, error_message TEXT
            );
            CREATE TABLE retention_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, job_id TEXT NOT NULL,
                local_path TEXT NOT NULL, file_size INTEGER NOT NULL, reason TEXT NOT NULL,
                dry_run INTEGER NOT NULL DEFAULT 0, executed_at TEXT NOT NULL
            );
            CREATE TABLE job_state (
                job_id TEXT PRIMARY KEY, last_run_id TEXT, last_run_at TEXT, last_success_at TEXT,
                last_status TEXT, consecutive_failures INTEGER NOT NULL DEFAULT 0,
                next_run_at TEXT, updated_at TEXT NOT NULL
            );
            CREATE TABLE known_hosts (
                host TEXT NOT NULL, port INTEGER NOT NULL, key_type TEXT NOT NULL,
                fingerprint_sha256 TEXT NOT NULL, public_key_b64 TEXT NOT NULL,
                first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
                PRIMARY KEY (host, port, key_type)
            );
            "#,
        )
        .unwrap();
        let sha = hex::encode(Sha256::digest(legacy_data));
        conn.execute(
            "INSERT INTO transfers (run_id, job_id, remote_path, remote_size, remote_mtime, local_path, sha256, status, created_at)
             VALUES ('r-leg', 'leg-job', '/backups/legacy.sql.gz', ?1, ?2, ?3, ?4, 'downloaded', ?5)",
            rusqlite::params![
                legacy_data.len() as i64,
                legacy_mtime as i64,
                local_dir.join("legacy.sql.gz").display().to_string(),
                sha,
                Utc::now().to_rfc3339()
            ],
        )
        .unwrap();
    }

    // Open DB TWICE to verify incremental migration is idempotent & does NOT backfill legacy source_identity
    let _db1 = Database::open(&db_path).unwrap();
    drop(_db1);
    let db = Arc::new(Database::open(&db_path).unwrap());
    let active_leg = db.list_active_backups_for_job("leg-job").unwrap();
    assert_eq!(active_leg.len(), 1, "legacy row must remain visible");

    // 2. Spawn SSH server & run job: legacy row lacking source_identity MUST be treated as miss on first run
    let (port, srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(33),
        0,
    )
    .await;

    let (mut cfg, _unused_db, secrets, _verifier, _unused_runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();
    db.upsert_secret_binding("ssh-pass", "backup", &[]).unwrap();
    let verifier = HostKeyVerifier::new(tmp.path().join("kh2"), Some(db.clone()));
    let notifier = Notifier::new(secrets.clone()).unwrap();
    let runner = JobRunner::new(db.clone(), secrets.clone(), verifier, notifier, 2);
    cfg.jobs.clear();

    let mut job = base_job("leg-job", port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.retry.max_retries = 0;

    let r1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r1.status, "success", "err={:?}", r1.error_message);
    assert_eq!(r1.files_downloaded, 1, "legacy row without source_identity must miss on first run");

    let r2 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r2.status, "success");
    assert_eq!(r2.files_downloaded, 0);
    assert_eq!(r2.files_skipped, 1, "second run with recorded source_identity must skip");

    // 3. PartMeta source mismatch / legacy format isolation: poisoned prefix from another source MUST NOT splice!
    let full_data: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 29 + 7) % 251) as u8).collect();
    let mtime2 = 1_700_002_222u64;
    write_file_with_mtime(&remote_root.join("big/poison.bin"), &full_data, mtime2);

    // Poisoned partial file with WRONG bytes + mismatched source_identity
    let poisoned_prefix = vec![0xFFu8; 40 * 1024];
    fs::write(local_dir.join(".poison.bin.mavltbackup.part"), &poisoned_prefix).unwrap();
    fs::write(
        local_dir.join(".poison.bin.mavltbackup.part.meta"),
        serde_json::json!({
            "source_identity": "v1|ssh://other@10.9.9.9:22|fp=SHA256:other",
            "remote_path": "/big/poison.bin",
            "remote_size": full_data.len(),
            "remote_mtime": mtime2,
        })
        .to_string(),
    )
    .unwrap();

    let mut job2 = base_job("poison-resume", port, local_dir.clone());
    job2.source.mode = SourceMode::SingleFile;
    job2.source.remote_path = "/big/poison.bin".into();
    job2.source.pattern = None;
    let r_poison = runner
        .run_job(&cfg, &job2, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_poison.status, "success");
    assert_eq!(
        r_poison.bytes_downloaded,
        full_data.len() as u64,
        "mismatched source_identity .part must re-download full file, never splice"
    );
    assert_eq!(fs::read(local_dir.join("poison.bin")).unwrap(), full_data);

    srv.abort();
}

// ---------------------------------------------------------------------------
// P0-03: Same-snapshot consistency between Web backups list, dry-run, and execution
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_p0_03_web_backups_dry_run_and_exec_consistency() {
    let tmp = TempDir::new().unwrap();
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let mut job = base_job("web-ret-consistency", 2222, local_dir.clone());
    job.source.mode = SourceMode::Directory;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.latest_per_subdir = 1;
    job.retention = RetentionConfig {
        enabled: true,
        keep_days: 7,
        min_keep_count: 1,
        max_total_size_mb: 1, // 1 MiB cap; 2 protected tenants (2 * 600 KiB) exceed cap -> triggers warning
        ..Default::default()
    };
    cfg.jobs = vec![job.clone()];

    // Seed two tenants with reverse-ingested remote_mtime so newest remote_mtime was ingested FIRST
    let old_created = (Utc::now() - chrono::Duration::days(30)).to_rfc3339();
    let newer_created = (Utc::now() - chrono::Duration::days(20)).to_rfc3339();
    let big_t1_new = vec![b'A'; 600_000];
    let big_t1_old = vec![b'B'; 600_000];
    let big_t2_new = vec![b'C'; 600_000];
    let big_t2_old = vec![b'D'; 600_000];
    for (tenant, fname, remote_mtime, created_at, data) in [
        ("t1", "t1_new.sql.gz", 3000i64, old_created.as_str(), big_t1_new.as_slice()),
        ("t1", "t1_old.sql.gz", 1000i64, newer_created.as_str(), big_t1_old.as_slice()),
        ("t2", "t2_new.sql.gz", 4000i64, old_created.as_str(), big_t2_new.as_slice()),
        ("t2", "t2_old.sql.gz", 2000i64, newer_created.as_str(), big_t2_old.as_slice()),
    ] {
        let p = local_dir.join(tenant).join(fname);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        fs::write(format!("{}.sha256", p.display()), format!("{}  {}\n", hex::encode(Sha256::digest(data)), fname)).unwrap();
        let tid = db
            .record_transfer(&mavltbackup::storage::db::NewTransfer {
                run_id: "seed-run",
                job_id: &job.id,
                source_identity: Some("v1|ssh://u@127.0.0.1:2222"),
                remote_path: &format!("/backups/{tenant}/{fname}"),
                remote_size: data.len() as u64,
                remote_mtime,
                local_path: &p.display().to_string(),
                sha256: Some(&hex::encode(Sha256::digest(data))),
                status: "downloaded",
                bytes_transferred: data.len() as u64,
                duration_ms: 1,
                verified_remote_checksum: false,
                error_message: None,
            })
            .unwrap();
        let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
        conn.execute(
            "UPDATE transfers SET created_at = ?1 WHERE id = ?2",
            rusqlite::params![created_at, tid],
        )
        .unwrap();
    }

    let cfg_path = tmp.path().join("cfg_p03.toml");
    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web_srv, _, _, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db.clone(),
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-p03", TEST_ADMIN_PWD).await;

    // 1. GET /api/jobs/{id}/backups must compute exact plan WITHOUT deleting files or writing retention_events
    let backups_resp: serde_json::Value = sess
        .get(&format!("/api/jobs/{}/backups", job.id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = backups_resp["items"].as_array().unwrap();
    assert_eq!(items.len(), 4);
    assert!(
        backups_resp["retention_warning"]
            .as_str()
            .unwrap_or("")
            .contains("超过容量上限"),
        "expected cap overrun warning when protected floor exceeds cap: {backups_resp}"
    );

    // Check 0 retention_events written by GET /backups!
    let ev_count_after_list: i64 = {
        let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
        conn.query_row("SELECT COUNT(*) FROM retention_events", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(
        ev_count_after_list, 0,
        "GET /backups must NEVER write retention_events audit rows"
    );

    let mut web_actions: std::collections::BTreeMap<String, (bool, String)> = Default::default();
    for item in items {
        web_actions.insert(
            item["local_path"].as_str().unwrap().to_string(),
            (
                item["protected"].as_bool().unwrap(),
                item["retention_action"].as_str().unwrap().to_string(),
            ),
        );
    }
    let t1_new = local_dir.join("t1/t1_new.sql.gz").display().to_string();
    let t1_old = local_dir.join("t1/t1_old.sql.gz").display().to_string();
    let t2_new = local_dir.join("t2/t2_new.sql.gz").display().to_string();
    let t2_old = local_dir.join("t2/t2_old.sql.gz").display().to_string();
    assert_eq!(web_actions[&t1_new], (true, "keep".to_string()));
    assert_eq!(web_actions[&t2_new], (true, "keep".to_string()));
    assert_eq!(web_actions[&t1_old], (false, "delete".to_string()));
    assert_eq!(web_actions[&t2_old], (false, "delete".to_string()));

    // 2. Dry-run via Web API must match Web list exactly AND mutate neither disk nor active ledger rows
    let dry_resp: serde_json::Value = sess
        .post(&format!("/api/jobs/{}/retention?dry_run=true", job.id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry_resp["dry_run"], true);
    assert_eq!(dry_resp["kept"], 2);
    assert_eq!(dry_resp["deleted"], 2);
    let mut dry_actions: std::collections::BTreeMap<String, (bool, String)> = Default::default();
    for d in dry_resp["decisions"].as_array().unwrap() {
        dry_actions.insert(
            d["local_path"].as_str().unwrap().to_string(),
            (
                d["protected"].as_bool().unwrap(),
                d["action"].as_str().unwrap().to_string(),
            ),
        );
    }
    assert_eq!(web_actions, dry_actions, "Web list and dry-run decisions must match");
    assert_eq!(db.list_active_backups_for_job(&job.id).unwrap().len(), 4, "dry-run must NOT mutate active ledger rows");
    assert!(local_dir.join("t1/t1_old.sql.gz").exists(), "dry-run must NOT delete disk files");
    assert!(local_dir.join("t2/t2_old.sql.gz").exists(), "dry-run must NOT delete disk files");

    // 3. Real retention execution requires step-up and matches dry-run & Web list decisions
    let step_ret = sess.step_up(TEST_ADMIN_PWD, "job.retention.exec", &job.id).await;
    let exec_resp: serde_json::Value = sess
        .post(&format!("/api/jobs/{}/retention?dry_run=false", job.id))
        .header("X-MavltBackup-StepUp", step_ret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_resp["dry_run"], false);
    assert_eq!(exec_resp["kept"], 2);
    assert_eq!(exec_resp["deleted"], 2);
    let mut exec_actions: std::collections::BTreeMap<String, (bool, String)> = Default::default();
    for d in exec_resp["decisions"].as_array().unwrap() {
        exec_actions.insert(
            d["local_path"].as_str().unwrap().to_string(),
            (
                d["protected"].as_bool().unwrap(),
                d["action"].as_str().unwrap().to_string(),
            ),
        );
    }
    assert_eq!(dry_actions, exec_actions, "dry-run and real execution decisions must match");

    assert!(local_dir.join("t1/t1_new.sql.gz").exists());
    assert!(local_dir.join("t2/t2_new.sql.gz").exists());
    assert!(!local_dir.join("t1/t1_old.sql.gz").exists());
    assert!(!local_dir.join("t1/t1_old.sql.gz.sha256").exists());
    assert!(!local_dir.join("t2/t2_old.sql.gz").exists());
    assert!(!local_dir.join("t2/t2_old.sql.gz.sha256").exists());
    assert_eq!(db.list_active_backups_for_job(&job.id).unwrap().len(), 2);

    web_srv.abort();
}

// ---------------------------------------------------------------------------
// P1-04: Ledger atomicity, landed-file DB write failure, restart drift detection & reconcile
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_p1_04_landed_file_ledger_failure_blocks_retention_detects_drift_and_reconciles() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();

    let v1_bytes = b"version-1-data"; // 14 bytes
    let v2_bytes = b"version-2-DATA"; // 14 bytes (same size!)
    let t1 = 1_700_010_000u64;
    let t2 = 1_700_020_000u64;
    write_file_with_mtime(&remote_root.join("backups/db.sql.gz"), v1_bytes, t1);

    let (port, srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(41),
        0,
    )
    .await;

    let (cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();

    let mut job = base_job("ledger-consistency", port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.destination.organize_by_date = false;
    job.destination.write_local_sha256 = true;
    job.retry.max_retries = 0;
    job.retention = RetentionConfig {
        enabled: true,
        keep_days: 1,
        min_keep_count: 1,
        cleanup_on_failure: true, // even with cleanup_on_failure=true, ledger error must block retention!
        ..Default::default()
    };

    // 1. Seed an expired historical backup so we can verify auto-retention is blocked on ledger failure
    let expired_path = local_dir.join("expired.sql.gz");
    fs::write(&expired_path, b"expired-backup").unwrap();
    let expired_tid = db
        .record_transfer(&mavltbackup::storage::db::NewTransfer {
            run_id: "r-old",
            job_id: &job.id,
            source_identity: Some("v1|ssh://backup-ro@127.0.0.1:22"),
            remote_path: "/backups/expired.sql.gz",
            remote_size: 14,
            remote_mtime: 1_600_000_000,
            local_path: &expired_path.display().to_string(),
            sha256: Some(&hex::encode(Sha256::digest(b"expired-backup"))),
            status: "downloaded",
            bytes_transferred: 14,
            duration_ms: 1,
            verified_remote_checksum: false,
            error_message: None,
        })
        .unwrap();
    {
        let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
        let old_ts = (Utc::now() - chrono::Duration::days(30)).to_rfc3339();
        conn.execute(
            "UPDATE transfers SET created_at = ?1 WHERE id = ?2",
            rusqlite::params![old_ts, expired_tid],
        )
        .unwrap();
    }

    // 2. First normal run downloads v1 cleanly
    let mut job_no_ret = job.clone();
    job_no_ret.retention.enabled = false;
    let r1 = runner
        .run_job(&cfg, &job_no_ret, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r1.status, "success");
    assert_eq!(r1.files_downloaded, 1);
    let h1 = hex::encode(Sha256::digest(v1_bytes));
    let h2 = hex::encode(Sha256::digest(v2_bytes));
    assert_eq!(fs::read(local_dir.join("db.sql.gz")).unwrap(), v1_bytes);

    // 3. Replace remote file with v2 AND inject SQLite BEFORE INSERT failure on transfers
    write_file_with_mtime(&remote_root.join("backups/db.sql.gz"), v2_bytes, t2);
    {
        let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_dl_insert BEFORE INSERT ON transfers
             WHEN NEW.status = 'downloaded'
             BEGIN SELECT RAISE(ABORT, 'simulated disk-landed ledger insert failure'); END;",
        )
        .unwrap();
    }

    let r2 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_ne!(
        r2.status, "success",
        "run must NOT report success when ledger write fails after file lands on disk"
    );
    assert!(r2.files_failed >= 1);
    let local_db_str = local_dir.join("db.sql.gz").display().to_string();
    // A3: v2 must land at an independent versioned filename without clobbering intact v1 on disk!
    assert_eq!(
        fs::read(local_dir.join("db.sql.gz")).unwrap(),
        v1_bytes,
        "existing intact v1 backup must remain untouched before v2 is committed to ledger"
    );
    let v2_landed_path = fs::read_dir(&local_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .map(|n| {
                    let s = n.to_string_lossy();
                    s.starts_with("db.sql.gz.v") && !s.ends_with(".sha256")
                })
                .unwrap_or(false)
        })
        .expect("v2 must have landed at an independent versioned path");
    let v2_landed_str = v2_landed_path.display().to_string();
    assert!(
        r2.error_message
            .as_deref()
            .unwrap_or("")
            .contains(&v2_landed_str),
        "error message must report landed local path {v2_landed_str}: {:?}",
        r2.error_message
    );
    assert_eq!(fs::read(&v2_landed_path).unwrap(), v2_bytes);
    // Auto-retention must be BLOCKED even with cleanup_on_failure=true
    assert!(
        expired_path.exists(),
        "expired backup must NOT be pruned when ledger write failed"
    );
    // Old v1 ledger row must NOT have been superseded!
    let active_after_fail = db.list_active_backups_for_job(&job.id).unwrap();
    let db_row = active_after_fail
        .iter()
        .find(|t| t.local_path == local_db_str)
        .expect("old active ledger row must survive failed insert transaction");
    assert_eq!(db_row.sha256.as_deref(), Some(h1.as_str()));

    // 4. Simulate process RESTART: drop trigger, reopen fresh DB & JobRunner
    drop(runner);
    drop(db);
    {
        let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
        conn.execute_batch("DROP TRIGGER fail_dl_insert;").unwrap();
    }
    let db2 = Arc::new(Database::open(&tmp.path().join("mavltbackup.db")).unwrap());
    let verifier2 = HostKeyVerifier::new(tmp.path().join("known_hosts"), Some(db2.clone()));
    let notifier2 = Notifier::new(secrets.clone()).unwrap();
    let runner2 = JobRunner::new(db2.clone(), secrets.clone(), verifier2, notifier2, 2);

    // Before reconciliation, remote v2 is NOT in ledger -> evaluate_dedup returns Fetch (never skips under old H1)!
    let src_id = db_row.source_identity.clone().unwrap();
    let remote_v2 = mavltbackup::ssh::matcher::RemoteFile {
        remote_path: "/backups/db.sql.gz".into(),
        relative_path: "db.sql.gz".into(),
        file_name: "db.sql.gz".into(),
        size: v2_bytes.len() as u64,
        mtime: t2 as i64,
    };
    let dedup_after_restart =
        mavltbackup::engine::transfer::evaluate_dedup(&db2, &job, &remote_v2, &src_id)
            .unwrap();
    assert!(
        matches!(
            dedup_after_restart,
            mavltbackup::engine::transfer::DedupDecision::Fetch(_)
        ),
        "after restart, evaluate_dedup must detect missing v2 ledger record instead of skipping: {dedup_after_restart:?}"
    );

    // Landed v2 SHA-256 matches h2 while v1 stays h1
    let actual_v2_sha =
        mavltbackup::engine::transfer::compute_local_file_sha256(&v2_landed_path).unwrap();
    assert_eq!(actual_v2_sha, h2);
    assert_ne!(actual_v2_sha, h1);

    // 5. Re-run after restart reconciles disk & ledger cleanly -> active row now holds H2
    let r3 = runner2
        .run_job(&cfg, &job_no_ret, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r3.status, "success");
    let active_after_reconcile = db2.list_active_backups_for_job(&job.id).unwrap();
    let reconciled_row = active_after_reconcile
        .iter()
        .find(|t| t.local_path == v2_landed_str)
        .expect("reconciled active row must exist for v2");
    assert_eq!(reconciled_row.sha256.as_deref(), Some(h2.as_str()));

    // 6. Next run skips cleanly using the reconciled H2 record
    let r4 = runner2
        .run_job(&cfg, &job_no_ret, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r4.status, "success");
    assert_eq!(r4.files_downloaded, 0);
    assert_eq!(r4.files_skipped, 1);

    srv.abort();
}

// ---------------------------------------------------------------------------
// P1-05: Atomic remote write/upload protects original file + no blind pool replay
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_p1_05_atomic_remote_write_upload_and_no_blind_pool_replay() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    fs::create_dir_all(remote_root.join("ops")).unwrap();
    let target_file = remote_root.join("ops/app.conf");
    let orig_bytes = b"ORIGINAL-CONF-BYTES-v1\n";
    fs::write(&target_file, orig_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o640)).unwrap();
    }

    let faults = SftpFaultConfig::default();
    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_faults(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "ops".into(),
            expected_password: Some("ops-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(51),
        0,
        Arc::new(AtomicUsize::new(0)),
        faults.clone(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("p105-pass", &SecretString::new("ops-pass"), true).unwrap();
    db.upsert_secret_binding("p105-pass", "ops", &[]).unwrap();
    cfg.servers.push(ServerConfig {
        id: "srv-p105".into(),
        name: "P105 Test Node".into(),
        group: Some("Test".into()),
        tags: vec![],
        notes: None,
        default_path: Some("/ops".into()),
        ssh: SshConfig {
            host: "127.0.0.1".into(),
            port: ssh_port,
            username: "ops".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some("vault:p105-pass".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 10,
            io_timeout_secs: 10,
            keepalive_interval_secs: 15,
            jump_host: None,
        },
        capabilities: ServerCapabilities {
            allow_diagnostics: true,
            allow_file_write: true,
            allow_file_delete: false,
            allow_remote_exec: false,
            allowed_paths: vec![],
        },
    });
    let cfg_path = tmp.path().join("cfg_p105.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, _, _, security) = spawn_test_web_server(
        cfg_path,
        cfg.clone(),
        db,
        secrets.clone(),
        verifier.clone(),
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-p105", TEST_ADMIN_PWD).await;

    let helper_has_no_tmp = |dir: &Path| {
        fs::read_dir(dir)
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().contains(".mavltbackup.tmp."))
    };

    // 1. Mid-write failure before commit -> MUST fail AND keep original bytes intact!
    *faults.fail_write_after_bytes.lock().unwrap() = Some(5);
    let r_mid = sess.confirmed(sess
        .post("/api/files/write")
        .json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/app.conf",
            "content": "CORRUPTED-HALF-WRITE-PAYLOAD",
            "make_executable": false
        }))
    ).await;
    assert!(!r_mid.status().is_success(), "mid-write fault must fail");
    assert_eq!(
        fs::read(&target_file).unwrap(),
        orig_bytes,
        "original file bytes must remain untouched after mid-write failure"
    );
    assert!(helper_has_no_tmp(&remote_root.join("ops")), "temp file must be cleaned up");
    *faults.fail_write_after_bytes.lock().unwrap() = None;

    // 2. Streaming upload mid-stream error & oversize -> MUST preserve original file untouched!
    {
        let conn = mavltbackup::ssh::client::connect_sftp(
            &cfg.servers[0].ssh,
            HostKeyPolicy::Tofu,
            None,
            &verifier,
            &secrets,
        )
        .await
        .unwrap();
        let failing_stream = futures::stream::iter(vec![
            Ok::<axum::body::Bytes, &'static str>(axum::body::Bytes::from_static(b"partial-chunk")),
            Err("simulated client disconnect"),
        ]);
        let res_stream_err = mavltbackup::ssh::sftp_ops::upload_file_stream(
            &conn.sftp,
            "/ops",
            "app.conf",
            failing_stream,
            conn.io_timeout,
        )
        .await;
        assert!(res_stream_err.is_err(), "aborted upload stream must return Err");
        assert_eq!(
            fs::read(&target_file).unwrap(),
            orig_bytes,
            "original file must remain intact after aborted streaming upload"
        );
        assert!(helper_has_no_tmp(&remote_root.join("ops")));

        // Oversize upload (> MAX_UPLOAD_BYTES) must fail AND preserve original file!
        let big_chunk = axum::body::Bytes::from(vec![b'X'; 4 * 1024 * 1024]);
        let over_chunks = (0..18).map(move |_| Ok::<axum::body::Bytes, &'static str>(big_chunk.clone()));
        let res_over = mavltbackup::ssh::sftp_ops::upload_file_stream(
            &conn.sftp,
            "/ops",
            "app.conf",
            futures::stream::iter(over_chunks),
            conn.io_timeout,
        )
        .await;
        assert!(res_over.is_err(), "oversize upload must fail");
        assert_eq!(
            fs::read(&target_file).unwrap(),
            orig_bytes,
            "original file must remain intact after oversize upload"
        );
        assert!(helper_has_no_tmp(&remote_root.join("ops")));
        conn.close().await;
    }

    // 3. Flush / close failure -> MUST fail AND keep original bytes intact!
    faults.fail_flush_or_close.store(true, Ordering::SeqCst);
    let r_flush = sess.confirmed(sess
        .post("/api/files/write")
        .json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/app.conf",
            "content": "UNFLUSHED-PAYLOAD",
            "make_executable": false
        }))
    ).await;
    assert!(!r_flush.status().is_success(), "flush/close failure must return error");
    assert_eq!(
        fs::read(&target_file).unwrap(),
        orig_bytes,
        "original file must remain intact after flush/close failure"
    );
    assert!(helper_has_no_tmp(&remote_root.join("ops")));
    faults.fail_flush_or_close.store(false, Ordering::SeqCst);

    // 4. Server rejects rename (or SFTP v3 without posix-rename rejects overwrite) -> MUST preserve original!
    faults.reject_rename.store(true, Ordering::SeqCst);
    let r_rej = sess.confirmed(sess
        .post("/api/files/write")
        .json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/app.conf",
            "content": "REJECTED-RENAME-PAYLOAD",
            "make_executable": false
        }))
    ).await;
    assert!(!r_rej.status().is_success(), "rename rejection must return error");
    assert_eq!(
        fs::read(&target_file).unwrap(),
        orig_bytes,
        "original file must remain intact when server rejects rename"
    );
    assert!(helper_has_no_tmp(&remote_root.join("ops")));
    faults.reject_rename.store(false, Ordering::SeqCst);

    // Also test SFTP v3 server without posix-rename@openssh.com rejecting overwrite of existing file
    faults.advertise_posix_rename.store(false, Ordering::SeqCst);
    {
        let conn = mavltbackup::ssh::client::connect_sftp(
            &cfg.servers[0].ssh,
            HostKeyPolicy::Tofu,
            None,
            &verifier,
            &secrets,
        )
        .await
        .unwrap();
        let res_no_posix = mavltbackup::ssh::sftp_ops::write_text_file(
            &conn.sftp,
            "/ops/app.conf",
            "NO-POSIX-OVERWRITE",
            false,
            conn.io_timeout,
        )
        .await;
        assert!(res_no_posix.is_err(), "server without safe atomic overwrite must fail cleanly");
        assert_eq!(fs::read(&target_file).unwrap(), orig_bytes);
        assert!(helper_has_no_tmp(&remote_root.join("ops")));
        conn.close().await;
    }
    faults.advertise_posix_rename.store(true, Ordering::SeqCst);

    // 5. Normal edit preserves existing mode (0640) and writes exact new content; new .sh gets 0755
    let r_ok = sess.confirmed(sess
        .post("/api/files/write")
        .json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/app.conf",
            "content": "UPDATED-CONF-v2\n",
            "make_executable": false
        }))
    ).await;
    assert_eq!(r_ok.status(), reqwest::StatusCode::OK);
    assert_eq!(fs::read(&target_file).unwrap(), b"UPDATED-CONF-v2\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target_file).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o640, "overwriting existing file must preserve 0640 permissions");
    }

    let r_sh = sess.confirmed(sess
        .post("/api/files/write")
        .json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/deploy.sh",
            "content": "#!/bin/sh\necho ok\n",
            "make_executable": false
        }))
    ).await;
    assert_eq!(r_sh.status(), reqwest::StatusCode::OK);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(remote_root.join("ops/deploy.sh")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755, "new .sh script must have 0755 permissions");
    }

    // 6. Connection drops IMMEDIATELY AFTER atomic rename commit (unknown outcome):
    //    Pool MUST NOT blindly replay the write (write_open_count delta == 1),
    //    and handler must inspect remote state to verify actual outcome!
    let opens_before = faults.write_open_count.load(Ordering::SeqCst);
    faults.drop_after_commit_once.store(true, Ordering::SeqCst);
    let r_drop = sess.confirmed(sess
        .post("/api/files/write")
        .json(&serde_json::json!({
            "server_id": "srv-p105",
            "path": "/ops/app.conf",
            "content": "COMMITTED-BEFORE-DROP-v3\n",
            "make_executable": false
        }))
    ).await;
    let opens_after = faults.write_open_count.load(Ordering::SeqCst);
    assert_eq!(
        opens_after - opens_before,
        1,
        "connection pool MUST NOT blindly replay a write operation after commit-time disconnect"
    );
    assert_eq!(
        r_drop.status(),
        reqwest::StatusCode::OK,
        "after verifying remote state matches committed payload, handler should reconcile cleanly"
    );
    assert_eq!(fs::read(&target_file).unwrap(), b"COMMITTED-BEFORE-DROP-v3\n");

    // A real lock between the SSH lease and atomic rename must preserve the original.
    let pending_write = sess.post("/api/files/write").json(&serde_json::json!({
        "server_id":"srv-p105", "path":"/ops/app.conf", "content":"must-never-commit",
    }));
    let challenge = pending_write.try_clone().unwrap().send().await.unwrap();
    let proof = sess.step_up_from_403(TEST_ADMIN_PWD, challenge).await;
    let (gate, entered) = SftpHoldGate::new("", Duration::from_secs(10));
    *faults.before_commit_gate.lock().unwrap() = Some(gate.clone());
    let pending = tokio::spawn(pending_write.header("X-MavltBackup-StepUp", proof).send());
    tokio::time::timeout(Duration::from_secs(3), entered).await.unwrap().unwrap();
    security.revoke_all_sessions();
    gate.release();
    let refused = pending.await.unwrap().unwrap();
    assert!(!refused.status().is_success());
    assert!(helper_has_no_tmp(&remote_root.join("ops")));
    assert_eq!(fs::read(&target_file).unwrap(), b"COMMITTED-BEFORE-DROP-v3\n");

    web_srv.abort();
    ssh_srv.abort();
}
// ---------------------------------------------------------------------------
// P1-06: Unified cross-process fs2 locking (CLI, Web 409, same-dir conflict, parallel diff dirs, startup recovery)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_p1_06_cross_process_locks_web_409_cli_exit_and_parallel_dirs() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let remote_root = tmp.path().join("remote");
    let shared_dir = tmp.path().join("local_shared");
    let shared_dir_alias = tmp.path().join("local_shared").join("sub").join("..");
    let other_dir = tmp.path().join("local_other");
    fs::create_dir_all(&shared_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();

    let now_u = Utc::now().timestamp().max(1_700_000_000) as u64;
    write_file_with_mtime(&remote_root.join("backups/a.sql.gz"), b"payload-a", now_u - 60);
    write_file_with_mtime(&remote_root.join("backups/c.sql.gz"), b"payload-c", now_u - 60);

    let (hold_gate, entered_rx) = SftpHoldGate::new("a.sql.gz", Duration::from_secs(90));
    let _hold_guard = SftpHoldGateGuard(hold_gate.clone());
    let sftp_faults = SftpFaultConfig {
        read_open_gate: Some(hold_gate.clone()),
        ..Default::default()
    };

    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_faults(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(61),
        0,
        Arc::new(AtomicUsize::new(0)),
        sftp_faults,
    )
    .await;

    let mut cfg = AppConfig::default();
    cfg.general.data_dir = Some(data_dir.clone());
    cfg.security.use_os_keyring = false;
    cfg.web.enabled = false;

    // Seed vault secret in data_dir so child CLI processes can authenticate
    let secrets = SecretStore::new_vault_only(cfg.resolved_vault_path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();

    // job-a pauses deterministically inside SFTP open(a.sql.gz) via hold_gate until all contention assertions finish
    let mut job_a = base_job("job-a", ssh_port, shared_dir.clone());
    job_a.source.mode = SourceMode::SingleFile;
    job_a.source.remote_path = "/backups/a.sql.gz".into();
    job_a.source.pattern = None;
    job_a.source.stability_wait_secs = 0;
    job_a.ssh.io_timeout_secs = 120;
    job_a.retry.max_retries = 0;
    job_a.retention.enabled = true;
    job_a.retention.keep_days = 30;
    job_a.retention.min_keep_count = 1;

    // job-b is a DIFFERENT job targeting the SAME normalized directory (with `/sub/..`)
    let mut job_b = base_job("job-b", ssh_port, shared_dir_alias);
    job_b.source.mode = SourceMode::SingleFile;
    job_b.source.remote_path = "/backups/a.sql.gz".into();
    job_b.source.pattern = None;
    job_b.source.stability_wait_secs = 0;

    // job-c is a DIFFERENT job targeting a DIFFERENT directory (must run in parallel!)
    let mut job_c = base_job("job-c", ssh_port, other_dir.clone());
    job_c.source.mode = SourceMode::SingleFile;
    job_c.source.remote_path = "/backups/c.sql.gz".into();
    job_c.source.pattern = None;
    job_c.source.stability_wait_secs = 0;

    cfg.jobs = vec![job_a.clone(), job_b.clone(), job_c.clone()];
    let cfg_path = tmp.path().join("p106.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    // Start Web console sharing the same data_dir / DB / locks
    let ctx = mavltbackup::RuntimeContext::build(cfg.clone()).unwrap();
    ctx.db.upsert_secret_binding("ssh-pass", "backup", &[]).unwrap();
    let (base, web_srv, _, _, _) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        ctx.db.clone(),
        ctx.secrets.clone(),
        ctx.verifier.clone(),
        ctx.runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-p106", TEST_ADMIN_PWD).await;

    let bin = env!("CARGO_BIN_EXE_mavltbackup");

    let run_cli_with_pwd = |args: &[&str]| {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.arg("--admin-password-stdin")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().expect("spawn authenticated mavltbackup cli");
        if let Some(mut stdin) = child.stdin.take() {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(format!("{TEST_ADMIN_PWD}\n").as_bytes()).await;
                let _ = stdin.shutdown().await;
            });
        }
        child
    };

    // 1. Spawn independent OS process #1 running job-a and wait for explicit SFTP enter signal
    let proc1 = run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "run", "job-a"]);

    tokio::time::timeout(Duration::from_secs(30), entered_rx)
        .await
        .expect("timed out waiting for proc1 to enter SFTP read gate while holding locks")
        .expect("SFTP hold gate sender dropped before proc1 entered");

    // Verify proc1 also recorded its 'running' row in SQLite before checking lock contention
    let runs = ctx.db.list_runs(Some("job-a"), 5).unwrap_or_default();
    assert!(
        runs.iter().any(|r| r.status == "running"),
        "proc1 must have recorded 'running' row in SQLite before SFTP read"
    );

    // 2. While proc1 holds the lock:
    //    (a) Competing CLI process #2 on SAME job MUST exit non-zero with JobLocked!
    let proc2 = run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "run", "job-a"])
        .wait_with_output()
        .await
        .expect("run competing CLI same job");
    let stderr2 = String::from_utf8_lossy(&proc2.stderr);
    assert!(
        !proc2.status.success() && stderr2.contains("already running"),
        "second process running same job-a must exit non-zero with JobLocked, got stdout={} stderr={stderr2}",
        String::from_utf8_lossy(&proc2.stdout),
    );

    //    (b) Competing CLI process #3 on DIFFERENT job with SAME normalized target dir MUST exit non-zero with JobLocked!
    let proc3 = run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "run", "job-b"])
        .wait_with_output()
        .await
        .expect("run competing CLI same dir");
    let stderr3 = String::from_utf8_lossy(&proc3.stderr);
    assert!(
        !proc3.status.success() && stderr3.contains("already running"),
        "second process targeting same normalized local_dir via job-b must exit non-zero with JobLocked, got stderr={stderr3}"
    );

    //    (c) Competing manual CLI retention (non-dry-run) on job-a MUST exit non-zero with JobLocked!
    let proc_ret = run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "retention", "job-a"])
        .wait_with_output()
        .await
        .expect("run competing CLI retention");
    let stderr_ret = String::from_utf8_lossy(&proc_ret.stderr);
    assert!(
        !proc_ret.status.success() && stderr_ret.contains("already running"),
        "manual CLI retention on locked job-a must exit non-zero with JobLocked, got stderr={stderr_ret}"
    );

    //    (d) Web POST /api/jobs/job-a/run, /job-b/run, and /job-a/retention?dry_run=false MUST return 409 Conflict!
    let web_a = sess.post("/api/jobs/job-a/run").send().await.unwrap();
    assert_eq!(
        web_a.status(),
        reqwest::StatusCode::CONFLICT,
        "Web API must verify cross-process lock and return 409 for job-a"
    );

    let web_b = sess.post("/api/jobs/job-b/run").send().await.unwrap();
    assert_eq!(
        web_b.status(),
        reqwest::StatusCode::CONFLICT,
        "Web API must verify directory lock and return 409 for job-b sharing local_dir"
    );

    let step_ret = sess.step_up(TEST_ADMIN_PWD, "job.retention.exec", "job-a").await;
    let web_ret = sess
        .post("/api/jobs/job-a/retention?dry_run=false")
        .header("X-MavltBackup-StepUp", step_ret)
        .send()
        .await
        .unwrap();
    assert_eq!(
        web_ret.status(),
        reqwest::StatusCode::CONFLICT,
        "Web manual retention (dry_run=false) must return 409 while job-a is locked"
    );

    //    (e) Different job targeting a DIFFERENT directory (job-c) MUST run in parallel!
    let proc_c = run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "run", "job-c"])
        .wait_with_output()
        .await
        .expect("run parallel job-c");
    assert!(
        proc_c.status.success(),
        "independent job-c with distinct local_dir must succeed in parallel: {}",
        String::from_utf8_lossy(&proc_c.stderr)
    );
    assert!(other_dir.join("c.sql.gz").exists());

    //    (f) Startup recovery MUST NOT mark proc1's active running row as interrupted!
    let stale_marked = ctx.db.mark_stale_running_runs_interrupted().unwrap();
    assert_eq!(
        stale_marked, 0,
        "startup recovery must NOT mark actively locked job-a run as interrupted"
    );

    // 3. Release explicit SFTP gate so proc1 finishes cleanly (including auto-retention reusing its held lock!)
    hold_gate.release();
    let out1 = proc1.wait_with_output().await.unwrap();
    assert!(
        out1.status.success(),
        "process 1 must finish cleanly (including auto-retention): stdout={} stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(shared_dir.join("a.sql.gz").exists());

    // 4. After proc1 exits, lock is released -> CLI & Web now succeed cleanly!
    let proc_after = run_cli_with_pwd(&["--config", cfg_path.to_str().unwrap(), "run", "job-a"])
        .wait_with_output()
        .await
        .expect("run job-a after release");
    assert!(
        proc_after.status.success(),
        "job-a must acquire lock cleanly after process 1 exited: {}",
        String::from_utf8_lossy(&proc_after.stderr)
    );

    // Also verify orphaned running row (no live lock holder) IS marked interrupted by startup recovery
    ctx.db.start_run("orphan-run-1", "job-a", "manual").unwrap();
    let orphan_marked = ctx.db.mark_stale_running_runs_interrupted().unwrap();
    assert_eq!(
        orphan_marked, 1,
        "genuinely orphaned running row without active lock must be marked interrupted"
    );

    web_srv.abort();
    ssh_srv.abort();
}

// ---------------------------------------------------------------------------
// S1: Auth Boundary, Uninitialized/Empty/Corrupt Fail-Closed, Legacy Token Rejection,
//     Single-Use Local Pairing Code, Exact Origin & Cache-Control: no-store
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_s1_auth_boundary_setup_corruption_legacy_token_and_origin_enforcement() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("s1.toml");
    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    // Simulate legacy v0.x config that had static `web.auth_token_ref`
    secrets
        .set("legacy-console-tok", &SecretString::new("old-static-token-xyz"), true)
        .unwrap();
    cfg.web.auth_token_ref = Some("vault:legacy-console-tok".into());
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, _, admin_auth, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db,
        secrets,
        verifier,
        runner,
        None, // Uninitialized!
    )
    .await;

    let client = reqwest::Client::new();
    let csrf = TestWebSession::fetch_csrf(&client, &base).await;

    // 1. Public /api/auth/status shows uninitialized + legacy_token_migrated=true + Cache-Control: no-store
    let st_resp = client.get(format!("{base}/api/auth/status")).send().await.unwrap();
    assert_eq!(st_resp.status(), reqwest::StatusCode::OK);
    assert!(st_resp
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    let st_json: serde_json::Value = st_resp.json().await.unwrap();
    assert_eq!(st_json["initialized"], false);
    assert_eq!(st_json["auth_state"], "uninitialized");
    assert_eq!(st_json["has_pairing_code"], false);
    assert_eq!(st_json["legacy_token_migrated"], true);

    // 2. Open self-registration MUST be rejected (403) when uninitialized without valid pairing code
    let bad_setup = client
        .post(format!("{base}/api/auth/setup"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &csrf)
        .json(&serde_json::json!({
            "pairing_code": "guessed-code",
            "password": "AttackerPassword#1234"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_setup.status(), reqwest::StatusCode::FORBIDDEN);

    // 3. ALL protected endpoints MUST return 401 unauthenticated (even on loopback AND even with legacy static token!)
    let protected_gets = [
        "/api/overview",
        "/api/jobs",
        "/api/runs",
        "/api/transfers",
        "/api/secrets",
        "/api/host-keys",
        "/api/servers",
        "/api/events",
        "/api/audit",
        "/api/system/ssh-keys",
        "/api/settings/security",
        "/api/notifications",
    ];
    for ep in protected_gets {
        let r_anon = client.get(format!("{base}{ep}")).send().await.unwrap();
        assert_eq!(
            r_anon.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "unauthenticated GET {ep} must return 401"
        );
        let r_legacy = client
            .get(format!("{base}{ep}"))
            .bearer_auth("old-static-token-xyz")
            .header("X-MavltBackup-Page-Id", "page-legacy-attempt")
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_legacy.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "legacy static token must NEVER authorize GET {ep}"
        );
    }
    for (ep, body) in [
        ("/api/secrets", serde_json::json!({"name":"x","value":"y"})),
        ("/api/files/list", serde_json::json!({"server_id":"s1","path":"/"})),
        ("/api/system/pick-path", serde_json::json!({"kind":"dir"})),
        ("/api/host-keys/probe", serde_json::json!({"host":"127.0.0.1","port":22})),
    ] {
        let r = client
            .post(format!("{base}{ep}"))
            .header("Origin", &base)
            .header("X-MavltBackup-Token", &csrf)
            .bearer_auth("old-static-token-xyz")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "legacy static token must NEVER authorize POST {ep}"
        );
    }

    // 4. Empty or corrupted admin_auth.json MUST fail closed (auth_state="corrupted", NO open setup!)
    let auth_file = tmp.path().join("admin_auth.json");
    fs::write(&auth_file, b"").unwrap();
    let st_empty: serde_json::Value = client
        .get(format!("{base}/api/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_empty["auth_state"], "corrupted");
    fs::write(&auth_file, b"{corrupt json").unwrap();
    let st_corrupt: serde_json::Value = client
        .get(format!("{base}/api/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_corrupt["auth_state"], "corrupted");
    assert_eq!(
        client
            .post(format!("{base}/api/auth/setup"))
            .header("Origin", &base)
            .header("X-MavltBackup-Token", &csrf)
            .json(&serde_json::json!({ "pairing_code": "any", "password": "TakeoverPassword#123" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    fs::remove_file(&auth_file).unwrap();

    // 5. Short-lived single-use local pairing code succeeds ONCE and rejects replay
    let (pairing_code, _exp) = admin_auth.create_pairing_code().unwrap();
    let st_pair: serde_json::Value = client
        .get(format!("{base}/api/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_pair["has_pairing_code"], true);

    let ok_setup = client
        .post(format!("{base}/api/auth/setup"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &csrf)
        .json(&serde_json::json!({
            "pairing_code": &pairing_code,
            "password": TEST_ADMIN_PWD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_setup.status(), reqwest::StatusCode::OK);

    let replay_setup = client
        .post(format!("{base}/api/auth/setup"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &csrf)
        .json(&serde_json::json!({
            "pairing_code": &pairing_code,
            "password": "ReplayPassword#999"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_setup.status(), reqwest::StatusCode::FORBIDDEN);

    // 6. Exact (scheme, host, port) Origin check: wrong port or scheme MUST be rejected (403)
    let sess = TestWebSession::login(&base, "page-s1-origin", TEST_ADMIN_PWD).await;
    let wrong_port_origin = client
        .post(format!("{base}/api/auth/challenge"))
        .header("Origin", "http://127.0.0.1:9")
        .header("X-MavltBackup-Token", &csrf)
        .json(&serde_json::json!({ "purpose": "login", "page_id": "page-s1-badport" }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_port_origin.status(), reqwest::StatusCode::FORBIDDEN);

    let wrong_scheme_origin = client
        .get(format!("{base}/api/overview"))
        .header("Origin", base.replace("http://", "https://"))
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .bearer_auth(&sess.token)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_scheme_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // Authenticated /api/overview carries Cache-Control: no-store
    let ov_resp = sess.get("/api/overview").send().await.unwrap();
    assert_eq!(ov_resp.status(), reqwest::StatusCode::OK);
    assert!(ov_resp
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));

    web_srv.abort();
}

// ---------------------------------------------------------------------------
// S2: Per-Page Session Isolation, Non-Extending Background Poll Idle Timeout,
//     SSE Stream Revocation on Logout/Password-Change, Locked Background Backup, CLI Auth
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_s2_per_page_session_idle_sse_revocation_password_change_and_cli_auth() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    write_file_with_mtime(&remote_root.join("backups/nightly.sql.gz"), b"scheduled-while-locked", 1_700_000_500);

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(61),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();
    let job = base_job("s2-sched-job", ssh_port, local_dir.clone());
    cfg.jobs = vec![job.clone()];
    // Short idle timeout (30s minimum in config validation, so test idle expiry directly on SessionStore + live 2s override)
    cfg.web.idle_timeout_secs = 30;
    let cfg_path = tmp.path().join("s2.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, _, admin_auth_s2, _) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets,
        verifier,
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;

    // 1. Dual-tab isolation: Tab A's session token CANNOT unlock Tab B (different page_id)!
    let tab_a = TestWebSession::login(&base, "tab-alpha-1111", TEST_ADMIN_PWD).await;
    assert_eq!(tab_a.get("/api/overview").send().await.unwrap().status(), reqwest::StatusCode::OK);

    let tab_b_hijack = tab_a
        .client
        .get(format!("{base}/api/overview"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &tab_a.csrf)
        .header("X-MavltBackup-Page-Id", "tab-beta-2222")
        .bearer_auth(&tab_a.token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        tab_b_hijack.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "Tab A session token MUST NOT unlock Tab B"
    );

    // 2. Open SSE stream terminates immediately upon POST /api/auth/logout!
    let mut sse_resp = tab_a
        .get("/api/events")
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    // Revoke Tab A via logout
    assert_eq!(tab_a.post("/api/auth/logout").send().await.unwrap().status(), reqwest::StatusCode::OK);

    // Existing SSE stream MUST finish cleanly within 2 seconds once session is revoked
    let sse_ended = tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(Some(_chunk)) = sse_resp.chunk().await {}
    })
    .await;
    assert!(sse_ended.is_ok(), "open SSE stream must terminate promptly when session is revoked");

    // Subsequent API call with revoked Tab A token MUST return 401
    assert_eq!(
        tab_a.get("/api/overview").send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // 3. Background polling (X-MavltBackup-Background: 1) MUST NOT extend idle timeout
    {
        let short_web_cfg = WebConfig::default();
        let short_sec = mavltbackup::web::security::WebSecurity::from_config(
            &short_web_cfg,
            admin_auth_s2.clone(),
        )
        .with_timeouts(Duration::from_secs(1), Duration::from_secs(60));
        let previous = short_sec.lock_generation();
        short_sec.handle_system_lock_event(mavltbackup::platform::session_lock::SystemLockEvent::ScreenLocked);
        assert!(short_sec.create_session("page-idle-test", &base, "password", 1, previous).is_err());
        assert_eq!(short_sec.active_session_count(), 0);
        let (tok, _sid, _) = short_sec.create_session(
            "page-idle-test", &base, "password", 1, short_sec.lock_generation(),
        ).unwrap();
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(450)).await;
            // Background poll (is_background = true) does NOT extend idle timer
            let _ = short_sec.validate_session(&tok, "page-idle-test", &base, true);
        }
        assert!(
            short_sec
                .validate_session(&tok, "page-idle-test", &base, false)
                .is_err(),
            "background polling must NEVER extend idle timeout"
        );
    }

    // 4. Password change requires current password, revokes all active sessions, and old password stops working
    let tab_c = TestWebSession::login(&base, "tab-gamma-3333", TEST_ADMIN_PWD).await;
    let bad_chg = tab_c
        .post("/api/auth/change-password")
        .json(&serde_json::json!({
            "current_password": "WrongOldPassword!",
            "new_password": "NewAdminPassword#2026"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_chg.status(), reqwest::StatusCode::UNAUTHORIZED);

    let ok_chg = tab_c
        .post("/api/auth/change-password")
        .json(&serde_json::json!({
            "current_password": TEST_ADMIN_PWD,
            "new_password": "NewAdminPassword#2026"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_chg.status(), reqwest::StatusCode::OK);

    // Tab C session immediately revoked!
    assert_eq!(
        tab_c.get("/api/overview").send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // 5. While console is completely locked (0 active sessions), scheduled backup continues cleanly!
    let sched_summary = runner
        .run_job(&cfg, &job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(sched_summary.status, "success");
    assert_eq!(sched_summary.files_downloaded, 1);
    assert_eq!(fs::read(local_dir.join("nightly.sql.gz")).unwrap(), b"scheduled-while-locked");

    // 6. Human management CLI requires admin password per invocation (rejects missing/wrong password, accepts new password!)
    let bin = env!("CARGO_BIN_EXE_mavltbackup");
    let cli_unauth = tokio::process::Command::new(bin)
        .args(["--config", cfg_path.to_str().unwrap(), "status"])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(
        !cli_unauth.status.success(),
        "human CLI command without admin password MUST fail closed"
    );

    let mut cli_bad = tokio::process::Command::new(bin)
        .args(["--admin-password-stdin", "--config", cfg_path.to_str().unwrap(), "status"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use tokio::io::AsyncWriteExt;
        let mut stdin = cli_bad.stdin.take().unwrap();
        stdin.write_all(format!("{TEST_ADMIN_PWD}\n").as_bytes()).await.unwrap();
    }
    let bad_out = cli_bad.wait_with_output().await.unwrap();
    assert!(!bad_out.status.success(), "CLI with revoked old password must fail");

    let mut cli_ok = tokio::process::Command::new(bin)
        .args(["--admin-password-stdin", "--config", cfg_path.to_str().unwrap(), "status"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use tokio::io::AsyncWriteExt;
        let mut stdin = cli_ok.stdin.take().unwrap();
        stdin.write_all(b"NewAdminPassword#2026\n").await.unwrap();
    }
    let ok_out = cli_ok.wait_with_output().await.unwrap();
    assert!(
        ok_out.status.success(),
        "CLI with valid admin password must succeed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    web_srv.abort();
    ssh_srv.abort();
}

// ---------------------------------------------------------------------------
// S3: the only supported login and initial step-up method is the admin password.
#[tokio::test]
async fn test_s3_password_only_rejects_retired_routes_and_replayed_challenges() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("s3.toml");
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.save_atomic(&path).unwrap();
    let (base, web, _, store, security) = spawn_test_web_server(
        path, cfg, db, secrets, verifier, runner, Some(TEST_ADMIN_PWD),
    ).await;
    let sess = TestWebSession::login(&base, "password-tab", TEST_ADMIN_PWD).await;
    let before = fs::read(store.auth_path()).unwrap();
    let status: Value = sess.get("/api/auth/status").send().await.unwrap().json().await.unwrap();
    assert_eq!(status["auth_state"], "ready");
    assert!(!status.as_object().unwrap().keys().any(|k| k.starts_with("biometric") || k.starts_with("touch_id")));
    assert_eq!(sess.get("/api/auth/biometric/status").send().await.unwrap().status(), Http::NOT_FOUND);
    for op in ["enroll", "login", "revoke"] {
        let response = sess.post(&format!("/api/auth/biometric/{op}"))
            .json(&json!({"current_password":TEST_ADMIN_PWD})).send().await.unwrap();
        assert_eq!(response.status(), Http::NOT_FOUND);
    }
    for purpose in ["biometric_login", "step_up"] {
        let response = sess.post("/api/auth/challenge")
            .json(&json!({"purpose":purpose, "page_id":sess.page_id})).send().await.unwrap();
        assert_eq!(response.status(), Http::BAD_REQUEST);
    }
    let response = sess.post("/api/auth/step-up")
        .json(&json!({"method":"touch_id", "password":TEST_ADMIN_PWD, "action":"security.policy", "target":"global"}))
        .send().await.unwrap();
    assert_eq!(response.status(), Http::BAD_REQUEST);
    let rejected: Value = response.json().await.unwrap();
    assert_eq!(rejected["code"], "invalid_method");
    assert!(rejected.get("step_up_token").is_none());
    assert_eq!(fs::read(store.auth_path()).unwrap(), before);
    assert_eq!(security.active_session_count(), 1);

    let request = |cid: &str, page: &str| sess.post("/api/auth/login")
        .json(&json!({"page_id":page, "challenge_id":cid, "password":TEST_ADMIN_PWD}));
    for (first_page, expected) in [("other-page", Http::UNAUTHORIZED), ("login-page", Http::OK)] {
        let challenge: Value = sess.post("/api/auth/challenge")
            .json(&json!({"purpose":"login", "page_id":"login-page"}))
            .send().await.unwrap().json().await.unwrap();
        let cid = challenge["challenge_id"].as_str().unwrap();
        assert_eq!(request(cid, first_page).send().await.unwrap().status(), expected);
        assert_eq!(request(cid, "login-page").send().await.unwrap().status(), Http::UNAUTHORIZED);
    }
    assert_eq!(security.active_session_count(), 2);
    web.abort();
}

// ---------------------------------------------------------------------------
// S4: Backup vs Ops Identity Isolation, Secret Purpose/Host Binding, Step-Up Single-Use,
//     Redacted Audit Log, Legacy Upgrade Compatibility, Independent Backup Recovery Key
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_s4_backup_ops_isolation_step_up_secret_binding_audit_and_legacy_migration() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local_ro");
    let enc_dir = tmp.path().join("local_enc");
    let backup_payload = b"production-db-dump-confidential-bytes-2026";
    let backup_sha = hex::encode(Sha256::digest(backup_payload));
    write_file_with_mtime(&remote_root.join("backups/prod.sql.gz"), backup_payload, 1_700_000_800);
    write_file_with_mtime(
        &remote_root.join("backups/prod.sql.gz.sha256"),
        format!("{backup_sha}  prod.sql.gz\n").as_bytes(),
        1_700_000_800,
    );
    write_file_with_mtime(&remote_root.join("other/secret.txt"), b"outside-backup-scope", 1_700_000_800);
    write_file_with_mtime(&remote_root.join("ops/a.txt"), b"ops-orig-a", 1_700_000_800);

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("ro-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(62),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    // Keep S4 secure defaults: allow_remote_exec=false, allow_remote_delete=false, allow_root_ssh=false!
    cfg.security.allow_remote_exec = false;
    cfg.security.allow_remote_delete = false;
    cfg.security.allow_root_ssh = false;

    secrets.set("backup-cred", &SecretString::new("ro-pass"), true).unwrap();
    db.upsert_secret_binding("backup-cred", "backup", &["127.0.0.1".into()])
        .unwrap();
    secrets.set("ops-cred", &SecretString::new("ro-pass"), true).unwrap();
    db.upsert_secret_binding("ops-cred", "ops", &["127.0.0.1".into()])
        .unwrap();
    secrets.set("wrong-host-cred", &SecretString::new("ro-pass"), true).unwrap();
    db.upsert_secret_binding("wrong-host-cred", "ops", &["10.99.99.99".into()])
        .unwrap();

    // Independent local backup recovery key
    let recovery_key = mavltbackup::security::backup_crypto::BackupRecoveryKey::generate();
    secrets
        .set("backup-enc-key", &SecretString::new(recovery_key.to_recovery_string()), true)
        .unwrap();
    db.upsert_secret_binding("backup-enc-key", "backup_encryption", &[])
        .unwrap();

    // Job 1: Compliant read-only SFTP backup job (with remote checksum verification)
    let mut ro_job = base_job("ro-backup", ssh_port, local_dir.clone());
    ro_job.ssh.password_ref = Some("vault:backup-cred".into());
    ro_job.source.verify_remote_checksum = ChecksumVerifyMode::Required;

    // Job 2: Legacy pre_exec job (must NOT block config load or compliant Job 1; pauses with explicit warning!)
    let mut legacy_pre_job = base_job("legacy-pre-exec", ssh_port, tmp.path().join("legacy_local"));
    legacy_pre_job.ssh.password_ref = Some("vault:backup-cred".into());
    legacy_pre_job.pre_exec = PreExecConfig {
        enabled: true,
        mode: PreExecMode::ScriptPath,
        trigger: PreExecTrigger::Always,
        script_path: Some("/backups/dump.sh".into()),
        ..Default::default()
    };

    // Job 3: Encrypted local backup job using independent recovery key
    let mut enc_job = base_job("enc-backup", ssh_port, enc_dir.clone());
    enc_job.ssh.password_ref = Some("vault:backup-cred".into());
    enc_job.destination.encrypt_local = true;
    enc_job.destination.encryption_key_ref = Some("vault:backup-enc-key".into());

    // Managed Ops Server 1: default read-only SFTP capabilities!
    let ops_ro_srv = ServerConfig {
        id: "ops-ro-node".into(),
        name: "Ops Read-Only".into(),
        group: None,
        tags: vec![],
        notes: None,
        default_path: Some("/ops".into()),
        ssh: SshConfig {
            host: "127.0.0.1".into(),
            port: ssh_port,
            username: "backup-ro".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some("vault:ops-cred".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 10,
            io_timeout_secs: 10,
            keepalive_interval_secs: 15,
            jump_host: None,
        },
        capabilities: ServerCapabilities::default(), // ALL false = read-only SFTP only!
    };

    // Managed Ops Server 2: write-enabled for step-up replay test
    let mut ops_wr_srv = ops_ro_srv.clone();
    ops_wr_srv.id = "ops-wr-node".into();
    ops_wr_srv.capabilities.allow_file_write = true;

    cfg.jobs = vec![ro_job.clone(), legacy_pre_job.clone(), enc_job.clone()];
    cfg.servers = vec![ops_ro_srv, ops_wr_srv];
    // Legacy config with incompatible pre_exec MUST still validate cleanly AND emit warning!
    cfg.validate().expect("legacy pre_exec config must load cleanly without aborting compliant jobs");
    let warnings = cfg.collect_compatibility_warnings();
    assert!(
        warnings.iter().any(|w| w.contains("legacy-pre-exec")),
        "expected explicit compatibility warning for legacy pre_exec job: {warnings:?}"
    );

    let cfg_path = tmp.path().join("s4.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    // 1. Compliant read-only job runs cleanly; legacy pre_exec job pauses safely with security error!
    let r_ro = runner.run_job(&cfg, &ro_job, "scheduled", CancellationToken::new()).await.unwrap();
    assert_eq!(r_ro.status, "success");
    assert_eq!(r_ro.files_downloaded, 1);
    assert_eq!(fs::read(local_dir.join("prod.sql.gz")).unwrap(), backup_payload);

    let r_legacy = runner.run_job(&cfg, &legacy_pre_job, "scheduled", CancellationToken::new()).await.unwrap();
    assert_eq!(r_legacy.status, "failed");
    assert!(r_legacy.error_message.as_deref().unwrap_or("").contains("allow_remote_exec=false"));

    // 2. Encrypted local backup succeeds, and survives complete admin login password reset!
    let r_enc = runner.run_job(&cfg, &enc_job, "scheduled", CancellationToken::new()).await.unwrap();
    assert_eq!(r_enc.status, "success");
    let enc_file = enc_dir.join("prod.sql.gz.mvbenc");
    assert!(enc_file.exists(), "expected encrypted backup artifact");
    assert_ne!(fs::read(&enc_file).unwrap(), backup_payload, "on-disk artifact must be encrypted");

    let init_admin = mavltbackup::security::admin_auth::AdminAuthStore::in_data_dir(
        &cfg.resolved_data_dir(),
    )
    .init_password_local(TEST_ADMIN_PWD)
    .unwrap();
    let (base, web_srv, _, admin_auth, _) = spawn_test_web_server(
        cfg_path,
        cfg,
        db.clone(),
        secrets,
        verifier,
        runner,
        None,
    )
    .await;

    // Reset admin login password via verified offline admin recovery code -> independent backup recovery key STILL decrypts backup!
    admin_auth
        .recover_password_with_recovery_code(
            &init_admin.recovery_code,
            "TotallyNewAdminPwd#999",
        )
        .unwrap();
    let dec_out = tmp.path().join("recovered.sql.gz");
    mavltbackup::security::backup_crypto::decrypt_backup_file(&enc_file, &dec_out, &recovery_key).unwrap();
    assert_eq!(fs::read(&dec_out).unwrap(), backup_payload);

    let sess = TestWebSession::login(&base, "page-s4-test", "TotallyNewAdminPwd#999").await;

    // 3. Backup job CANNOT auto-promote into Ops host (403 on job:<id> AND raw <job_id>)
    for forbidden_id in ["job:ro-backup", "ro-backup"] {
        assert_eq!(
            sess.post("/api/files/list")
                .json(&serde_json::json!({ "server_id": forbidden_id, "path": "/backups" }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN,
            "backup job identity '{forbidden_id}' must never work as Ops host"
        );
        assert_eq!(
            sess.post(&format!("/api/servers/{forbidden_id}/metrics"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
    }

    // 4. Backup job browse-remote stays strictly within declared source.remote_path (/backups)
    assert_eq!(
        sess.post("/api/jobs/ro-backup/browse-remote")
            .json(&serde_json::json!({ "path": "/backups" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        sess.post("/api/jobs/ro-backup/browse-remote")
            .json(&serde_json::json!({ "path": "/other" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 5. Default read-only Ops server allows SFTP list/read, blocks diagnostics/write/delete/chmod/exec (403)!
    assert_eq!(
        sess.post("/api/files/list")
            .json(&serde_json::json!({ "server_id": "ops-ro-node", "path": "/ops" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        sess.post("/api/servers/ops-ro-node/metrics").send().await.unwrap().status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        sess.post("/api/files/write")
            .json(&serde_json::json!({ "server_id": "ops-ro-node", "path": "/ops/a.txt", "content": "x" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        sess.post("/api/files/run-script")
            .json(&serde_json::json!({ "server_id": "ops-ro-node", "path": "/ops/a.sh" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 6. Secret purpose & host isolation: Ops server cannot use `backup-cred` or `wrong-host-cred` (403)!
    for bad_ref in ["vault:backup-cred", "vault:wrong-host-cred"] {
        let resp = sess
            .post("/api/servers")
            .json(&serde_json::json!({
                "id": "ops-bad-cred",
                "config_hash": "new",
                "name": "Bad Cred",
                "ssh": {
                    "host": "127.0.0.1",
                    "port": ssh_port,
                    "username": "backup-ro",
                    "auth_method": "password",
                    "password_ref": bad_ref,
                    "host_key_policy": "tofu"
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN, "expected 403 for {bad_ref}");
    }

    // 7. Single-use target+action-bound step-up: wrong target fails (& burns token), wrong action fails, valid succeeds ONCE, replay fails!
    let write_payload = serde_json::json!({ "server_id": "ops-wr-node", "path": "/ops/a.txt", "content": "updated-a" });
    let request_proof = || async {
        let challenge = sess.post("/api/files/write").json(&write_payload).send().await.unwrap();
        sess.step_up_from_403("TotallyNewAdminPwd#999", challenge).await
    };
    let step_wrong_target = request_proof().await;
    // Wrong target -> 403
    assert_eq!(
        sess.post("/api/files/write")
            .header("X-MavltBackup-StepUp", &step_wrong_target)
            .json(&serde_json::json!({ "server_id": "ops-wr-node", "path": "/ops/b.txt", "content": "nope" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    // Wrong action -> 403
    let step_wrong_action = request_proof().await;
    assert_eq!(
        sess.post("/api/files/chmod")
            .header("X-MavltBackup-StepUp", &step_wrong_action)
            .json(&serde_json::json!({ "server_id": "ops-wr-node", "path": "/ops/a.txt", "mode": "0600" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    let mut altered = write_payload.clone();
    altered["content"] = "modified-a".into();
    let step_wrong_content = request_proof().await;
    let altered_resp = sess.post("/api/files/write")
        .header("X-MavltBackup-StepUp", step_wrong_content)
        .json(&altered).send().await.unwrap();
    assert_eq!(altered_resp.status(), reqwest::StatusCode::FORBIDDEN);
    // Exact (action, target, content) succeeds ONCE
    let step_tok = request_proof().await;
    assert_eq!(
        sess.post("/api/files/write")
            .header("X-MavltBackup-StepUp", &step_tok)
            .json(&serde_json::json!({ "server_id": "ops-wr-node", "path": "/ops/a.txt", "content": "updated-a" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    // Replay of SAME single-use token -> 403!
    assert_eq!(
        sess.post("/api/files/write")
            .header("X-MavltBackup-StepUp", &step_tok)
            .json(&serde_json::json!({ "server_id": "ops-wr-node", "path": "/ops/a.txt", "content": "updated-a" }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 8. Audit log records actions & redacts secrets/passwords
    let audit_resp: serde_json::Value = sess
        .get("/api/audit?limit=50")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let audit_str = audit_resp.to_string();
    assert!(!audit_resp["items"].as_array().unwrap().is_empty());
    assert!(!audit_str.contains("TotallyNewAdminPwd#999"), "audit log must never leak admin password");
    assert!(!audit_str.contains("ro-pass"), "audit log must never leak SSH password");

    web_srv.abort();
    ssh_srv.abort();
}

// ===========================================================================
// Security Review Round 1 Follow-Up:
// Item 1 — Verified Admin Password Recovery (CLI + Corrupt Auth + Epoch Revocation)
// ===========================================================================
#[tokio::test]
async fn test_round1_01_verified_admin_recovery_cli_and_epoch_revocation() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let mut cfg = AppConfig::default();
    cfg.general.data_dir = Some(data_dir.clone());
    cfg.security.use_os_keyring = false;
    cfg.web.enabled = false;
    let cfg_path = tmp.path().join("r1_01.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    let bin = env!("CARGO_BIN_EXE_mavltbackup");
    let run_cli_stdin = |args: &[&str], stdin_payload: &str| {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.arg("--admin-password-stdin")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().expect("spawn mavltbackup cli");
        let payload = stdin_payload.to_string();
        if let Some(mut stdin) = child.stdin.take() {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(payload.as_bytes()).await;
                let _ = stdin.shutdown().await;
            });
        }
        child
    };

    // 1. First-time `admin init` succeeds and outputs a single-use MVB-ADMIN-RK1-... code
    let init_out = run_cli_stdin(
        &["--config", cfg_path.to_str().unwrap(), "admin", "init"],
        &format!("{TEST_ADMIN_PWD}\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        init_out.status.success(),
        "first admin init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    let recovery_code_1 = init_stdout
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("MVB-ADMIN-RK1-"))
        .expect("admin init must print MVB-ADMIN-RK1-... recovery code")
        .to_string();

    // 2. Second `admin init` is strictly refused (no silent re-init)
    let second_init = run_cli_stdin(
        &["--config", cfg_path.to_str().unwrap(), "admin", "init"],
        "AnotherPassword#888\n",
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(!second_init.status.success(), "second admin init must be refused");

    // 3. Start Web console + login + open SSE stream
    let ctx = mavltbackup::RuntimeContext::build(cfg.clone()).unwrap();
    let (base, web_srv, _, admin_auth, security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        ctx.db.clone(),
        ctx.secrets.clone(),
        ctx.verifier.clone(),
        ctx.runner.clone(),
        None,
    )
    .await;
    let sess = TestWebSession::login(&base, "page-r1-01", TEST_ADMIN_PWD).await;

    // Open SSE stream before recovery reset
    let sse_resp = sess
        .get("/api/events")
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    // 4. Delete admin_auth.json while sibling admin_recovery.json remains -> MUST report corrupted, NOT uninitialized!
    fs::remove_file(data_dir.join("admin_auth.json")).unwrap();
    let status_corrupt: serde_json::Value = reqwest::Client::new()
        .get(format!("{base}/api/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        status_corrupt["auth_state"], "corrupted",
        "deleting admin_auth.json while recovery anchor exists must fail closed as corrupted"
    );

    // 5. Reject backup decryption key (MVB-RK1-...) for admin recovery!
    let backup_key =
        mavltbackup::security::backup_crypto::BackupRecoveryKey::generate().to_recovery_string();
    let wrong_kind_out = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "recovery-code",
        ],
        &format!("{backup_key}\nNewRecoveredPass#2026\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        !wrong_kind_out.status.success(),
        "backup decryption key MVB-RK1-... must never unlock admin recovery"
    );

    // 6. Reject wrong recovery code and the retired recovery method
    let wrong_code_out = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "recovery-code",
        ],
        "MVB-ADMIN-RK1-WRONG-WRONG-WRONG-WRONG\nNewRecoveredPass#2026\n",
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(!wrong_code_out.status.success(), "wrong admin recovery code must fail");

    let no_bio_out = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "touch-id",
        ],
        "NewRecoveredPass#2026\n",
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        no_bio_out.status.code() == Some(2),
        "removed recovery method must be rejected by the CLI"
    );

    // 7. Valid single-use MVB-ADMIN-RK1-... recovers even after admin_auth.json deletion & rotates code!
    let reset_ok = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "recovery-code",
        ],
        &format!("{recovery_code_1}\nNewRecoveredPass#2026\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        reset_ok.status.success(),
        "valid offline admin recovery code should rebuild auth file: {}",
        String::from_utf8_lossy(&reset_ok.stderr)
    );
    let reset_stdout = String::from_utf8_lossy(&reset_ok.stdout);
    let recovery_code_2 = reset_stdout
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("MVB-ADMIN-RK1-"))
        .expect("reset-password must output rotated MVB-ADMIN-RK1-... code")
        .to_string();
    assert_ne!(recovery_code_1, recovery_code_2, "recovery code must rotate on use");

    // 8. Replaying old recovery_code_1 MUST fail!
    let replay_out = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "recovery-code",
        ],
        &format!("{recovery_code_1}\nReplayAttempt#999\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(!replay_out.status.success(), "used recovery code must not replay");

    // 9. Running daemon epoch sweep (or A5 proactive SSE self-sweep) revokes old Web session + pushes session_locked on SSE!
    let _ = security.sweep_stale_and_epoch();
    assert_eq!(
        security.active_session_count(),
        0,
        "epoch bump from CLI recovery must revoke active web session"
    );

    let sse_text = tokio::time::timeout(Duration::from_secs(5), sse_resp.text())
        .await
        .expect("SSE stream must close promptly after epoch revocation")
        .unwrap();
    assert!(
        sse_text.contains("session_locked"),
        "SSE stream must deliver session_locked control event on revocation, got: {sse_text}"
    );
    assert_eq!(
        sess.get("/api/overview").send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // 10. New password logs in cleanly
    let sess_new = TestWebSession::login(&base, "page-r1-01-new", "NewRecoveredPass#2026").await;
    assert_eq!(
        sess_new.get("/api/auth/ping").send().await.unwrap().status(),
        reqwest::StatusCode::OK
    );

    // 11. Corrupting BOTH admin_auth.json AND admin_recovery.json -> fail-closed refusal (no unverified reset)
    fs::write(data_dir.join("admin_auth.json"), b"{corrupt").unwrap();
    fs::write(data_dir.join("admin_recovery.json"), b"{corrupt").unwrap();
    assert!(matches!(
        admin_auth.state(),
        mavltbackup::security::admin_auth::AdminAuthState::Corrupted(_)
    ));
    let both_corrupt = run_cli_stdin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "admin",
            "reset-password",
            "--method",
            "recovery-code",
        ],
        &format!("{recovery_code_2}\nCannotBypass#2026\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        !both_corrupt.status.success(),
        "when both auth & recovery files are corrupted, reset-password must refuse instead of silently resetting"
    );

    web_srv.abort();
}

// ===========================================================================
// Security Review Round 1 Follow-Up:
// Item 2 — Native OS Lock / Sleep / User-Switch Revocation, Zero-Flash SSE,
//          In-Flight Prompt Cancellation, and Uninterrupted Background Backups
// ===========================================================================
#[tokio::test]
async fn test_round1_02_native_lock_events_revoke_sse_challenges_and_keep_backups_running() {
    use mavltbackup::platform::session_lock::SystemLockEvent;

    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("local");
    let now = Utc::now().timestamp() as u64;
    let payload = b"background-backup-must-continue-while-screen-locked";
    write_file_with_mtime(&remote_root.join("backups/prod.sql.gz"), payload, now - 60);

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("ro-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(77),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("ro-pass"), true).unwrap();
    let mut ro_job = base_job("bg-job", ssh_port, local_dir.clone());
    ro_job.source.mode = SourceMode::SingleFile;
    ro_job.source.remote_path = "/backups/prod.sql.gz".into();
    ro_job.source.pattern = None;
    cfg.jobs = vec![ro_job.clone()];
    let cfg_path = tmp.path().join("r1_02.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, _, _, security) = spawn_test_web_server(
        cfg_path,
        cfg.clone(),
        db,
        secrets,
        verifier,
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    for (lock_event, expected_reason) in [
        (SystemLockEvent::ScreenLocked, "screen_locked"),
        (SystemLockEvent::SystemWillSleep, "system_sleep"),
        (SystemLockEvent::UserSessionSwitched, "user_switched"),
    ] {
        let sess = TestWebSession::login(&base, &format!("page-{expected_reason}"), TEST_ADMIN_PWD).await;

        // Open SSE stream
        let sse_resp = sess
            .get("/api/events")
            .header("Accept", "text/event-stream")
            .send()
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

        // Simulate in-flight password login challenge and step-up token created right before OS lock
        let pending_login_ch: serde_json::Value = reqwest::Client::new()
            .post(format!("{base}/api/auth/challenge"))
            .header("Origin", &base)
            .header("X-MavltBackup-Token", &sess.csrf)
            .header("X-MavltBackup-Page-Id", "page-inflight")
            .json(&serde_json::json!({ "purpose": "login", "page_id": "page-inflight" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let pending_ch_id = pending_login_ch["challenge_id"].as_str().unwrap().to_string();
        let _pending_stepup = sess
            .step_up(TEST_ADMIN_PWD, "job.retention.exec", "bg-job")
            .await;

        // Trigger native OS lock / sleep / user-switch event
        let revoked = security.handle_system_lock_event(lock_event);
        assert!(revoked >= 1, "expected >=1 session revoked on {expected_reason}");

        // 1. Open SSE stream immediately emits `session_locked` with exact reason and closes
        let sse_body = tokio::time::timeout(Duration::from_secs(5), sse_resp.text())
            .await
            .expect("SSE stream must close promptly on OS lock event")
            .unwrap();
        assert!(
            sse_body.contains("session_locked") && sse_body.contains(expected_reason),
            "expected SSE session_locked ({expected_reason}), got: {sse_body}"
        );

        // 2. Active session is immediately rejected (401) on ping and business APIs
        assert_eq!(
            sess.get("/api/auth/ping").send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            sess.get("/api/overview").send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // 3. In-flight password challenge issued BEFORE OS lock cannot finish login after lock!
        let stale_login_resp = reqwest::Client::new()
            .post(format!("{base}/api/auth/login"))
            .header("Origin", &base)
            .header("X-MavltBackup-Token", &sess.csrf)
            .header("X-MavltBackup-Page-Id", "page-inflight")
            .json(&serde_json::json!({ "page_id": "page-inflight", "challenge_id": pending_ch_id, "password": TEST_ADMIN_PWD }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            stale_login_resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "in-flight password challenge created before OS lock must be purged"
        );
    }

    // 4. While console is locked (zero active sessions), authorized background scheduled backup STILL runs cleanly!
    let bg_res = runner
        .run_job(&cfg, &ro_job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(bg_res.status, "success");
    assert_eq!(bg_res.files_downloaded, 1);
    assert_eq!(fs::read(local_dir.join("prod.sql.gz")).unwrap(), payload);

    web_srv.abort();
    ssh_srv.abort();
}

// ===========================================================================
// Phase 2 Security Acceptance Suite (A1-A5 + Group B)
// ===========================================================================

#[tokio::test]
async fn test_phase2_a1_preserve_encryption_content_bound_stepup_concurrency_and_reload_guard() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let payload = b"PHASE2-A1-SECRET-SQL-DUMP-PLAINTEXT-CANARY";
    let now = Utc::now().timestamp() as u64;
    write_file_with_mtime(&remote_root.join("backups/db.sql.gz"), payload, now - 10);

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(111),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();

    // Generate and bind backup encryption recovery key
    let rk = mavltbackup::security::backup_crypto::BackupRecoveryKey::generate();
    secrets
        .set("bk-a1", &SecretString::new(rk.to_recovery_string()), true)
        .unwrap();
    db.upsert_secret_binding("bk-a1", "backup_encryption", &[]).unwrap();
    db.record_backup_key_version("bk-a1", 1, "bk-a1", "vault:bk-a1", &rk.key_fingerprint())
        .unwrap();

    let mut job = base_job("a1-enc-job", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.destination.encrypt_local = true;
    job.destination.encryption_key_ref = Some("vault:bk-a1".into());
    job.retention.enabled = true;
    job.retention.keep_days = 14;
    job.retention.min_keep_count = 3;
    cfg.jobs.push(job.clone());
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, shared_cfg, _admin_auth, _security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-phase2-a1", TEST_ADMIN_PWD).await;

    // 1. Inspect GET /api/jobs: exposes config_hash & encryption status, NEVER exposes raw key material!
    let jobs_list: serde_json::Value = sess.get("/api/jobs").send().await.unwrap().json().await.unwrap();
    let jobs_text = jobs_list.to_string();
    assert!(!jobs_text.contains(&rk.to_recovery_string()), "API must never leak recovery key material");
    assert_eq!(jobs_list[0]["effective_encryption"]["saved_enabled"], true);
    assert_eq!(jobs_list[0]["effective_encryption"]["effective_ready"], true);
    let hash_v1 = jobs_list[0]["config_hash"].as_str().unwrap().to_string();

    // 2. Rename-only save via Web API: requires NO extra step-up and preserves encryption!
    let mut rename_payload = serde_json::to_value(&job).unwrap();
    rename_payload["name"] = serde_json::json!("A1 Renamed Encrypted Job");
    rename_payload["expected_config_hash"] = serde_json::json!(hash_v1);
    let rename_resp = sess.post("/api/jobs").json(&rename_payload).send().await.unwrap();
    assert_eq!(rename_resp.status(), reqwest::StatusCode::OK);
    let hash_v2 = rename_resp.json::<serde_json::Value>().await.unwrap()["config_hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(hash_v1, hash_v2);

    // 3. Legacy-client request OMITTING encrypt_local & encryption_key_ref: MUST preserve encryption!
    let mut legacy_payload = serde_json::to_value(&job).unwrap();
    legacy_payload["name"] = serde_json::json!("A1 Legacy Client Save");
    legacy_payload["expected_config_hash"] = serde_json::json!(hash_v2);
    legacy_payload["destination"].as_object_mut().unwrap().remove("encrypt_local");
    legacy_payload["destination"].as_object_mut().unwrap().remove("encryption_key_ref");
    let legacy_resp = sess.post("/api/jobs").json(&legacy_payload).send().await.unwrap();
    assert_eq!(legacy_resp.status(), reqwest::StatusCode::OK);
    let hash_v3 = legacy_resp.json::<serde_json::Value>().await.unwrap()["config_hash"]
        .as_str()
        .unwrap()
        .to_string();
    {
        let cur = shared_cfg.read().unwrap();
        assert!(cur.jobs[0].destination.encrypt_local, "omitted encrypt_local must preserve true");
        assert_eq!(cur.jobs[0].destination.encryption_key_ref.as_deref(), Some("vault:bk-a1"));
    }

    // 4. Optimistic concurrency conflict: stale expected_config_hash MUST return 409 Conflict!
    let mut stale_payload = serde_json::to_value(&job).unwrap();
    stale_payload["name"] = serde_json::json!("Stale Overwrite Attempt");
    stale_payload["expected_config_hash"] = serde_json::json!(hash_v1);
    let conflict_resp = sess.post("/api/jobs").json(&stale_payload).send().await.unwrap();
    assert_eq!(conflict_resp.status(), reqwest::StatusCode::CONFLICT);
    assert_eq!(shared_cfg.read().unwrap().jobs[0].name, "A1 Legacy Client Save");

    // 5. Quick PATCH lowering min_keep_count requires content-bound step-up!
    let patch_403 = sess
        .post("/api/jobs/a1-enc-job/patch")
        .json(&serde_json::json!({ "min_keep_count": 1, "expected_config_hash": hash_v3 }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_403.status(), reqwest::StatusCode::FORBIDDEN);
    let step_tok_patch = sess.step_up_from_403(TEST_ADMIN_PWD, patch_403).await;
    // Replay that step-up token with DIFFERENT content (min_keep_count=0 instead of 1) -> MUST BE REJECTED!
    let replay_diff_resp = sess
        .post("/api/jobs/a1-enc-job/patch")
        .header("X-MavltBackup-StepUp", &step_tok_patch)
        .json(&serde_json::json!({ "min_keep_count": 0, "expected_config_hash": hash_v3 }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        replay_diff_resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "content-bound step-up must reject modified change payload"
    );
    // Config remained untouched on refusal!
    assert_eq!(shared_cfg.read().unwrap().jobs[0].retention.min_keep_count, 3);

    // 6. Attempting to disable encryption via full POST requires content-bound step-up; refused leaves config unchanged!
    let mut disable_enc = serde_json::to_value(&shared_cfg.read().unwrap().jobs[0]).unwrap();
    disable_enc["destination"]["encrypt_local"] = serde_json::json!(false);
    disable_enc["expected_config_hash"] = serde_json::json!(hash_v3);
    let disable_403 = sess.post("/api/jobs").json(&disable_enc).send().await.unwrap();
    assert_eq!(disable_403.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(shared_cfg.read().unwrap().jobs[0].destination.encrypt_local);

    // 7. Distinct action separation: secret.set step-up token MUST NOT authorize secret.delete!
    let set_tok = sess.step_up(TEST_ADMIN_PWD, "secret.set", "bk-a1").await;
    let del_attempt = sess
        .delete("/api/secrets/bk-a1")
        .header("X-MavltBackup-StepUp", &set_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(del_attempt.status(), reqwest::StatusCode::FORBIDDEN);

    // 8. Reload from saved config.toml (simulating restart) and run job -> ONLY ciphertext produced!
    web_srv.abort();
    let reloaded_cfg = AppConfig::load(&cfg_path).unwrap();
    assert!(reloaded_cfg.jobs[0].destination.encrypt_local);
    let run_res = runner
        .run_job(&reloaded_cfg, &reloaded_cfg.jobs[0], "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(run_res.status, "success");
    assert_eq!(run_res.files_downloaded, 1);

    let files: Vec<PathBuf> = fs::read_dir(&local_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file() && !p.file_name().unwrap().to_string_lossy().starts_with('.'))
        .collect();
    let enc_file = files
        .iter()
        .find(|p| p.to_string_lossy().ends_with(".mvbenc"))
        .expect("encrypted .mvbenc output must exist");
    assert!(
        !local_dir.join("db.sql.gz").exists(),
        "plaintext db.sql.gz must never exist for encrypted job"
    );
    let enc_bytes = fs::read(enc_file).unwrap();
    assert!(!enc_bytes.windows(payload.len()).any(|w| w == payload));

    ssh_srv.abort();
}

#[tokio::test]
async fn test_phase2_a2_zero_plaintext_streaming_crypto_dedup_key_rotation_and_protection() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let payload_v1: Vec<u8> = (0..(96 * 1024 + 13))
        .map(|i| ((i * 37 + 11) % 251) as u8)
        .collect();
    let payload_v2: Vec<u8> = (0..(96 * 1024 + 29))
        .map(|i| ((i * 53 + 7) % 251) as u8)
        .collect();
    let now = Utc::now().timestamp() as u64;
    write_file_with_mtime(&remote_root.join("backups/app-v1.sql.gz"), &payload_v1, now - 60);

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(112),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();
    cfg.save_atomic(&cfg_path).unwrap();

    // Initialize admin auth via CLI for CLI backup-key tests
    let bin = env!("CARGO_BIN_EXE_mavltbackup");
    let run_cli = |args: &[&str], stdin_data: &str| {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.arg("--admin-password-stdin")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().expect("spawn cli");
        let body = stdin_data.to_string();
        if let Some(mut stdin) = child.stdin.take() {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(body.as_bytes()).await;
                let _ = stdin.shutdown().await;
            });
        }
        child
    };
    let init_out = run_cli(&["--config", cfg_path.to_str().unwrap(), "admin", "init"], &format!("{TEST_ADMIN_PWD}\n"))
        .wait_with_output()
        .await
        .unwrap();
    assert!(init_out.status.success());

    // 1. CLI `backup-key generate --name bk-main` succeeds; SECOND generate with SAME name REFUSES overwrite!
    let gen1 = run_cli(
        &["--config", cfg_path.to_str().unwrap(), "backup-key", "generate", "--name", "bk-main", "--vault"],
        &format!("{TEST_ADMIN_PWD}\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(gen1.status.success(), "gen1 stderr: {}", String::from_utf8_lossy(&gen1.stderr));
    let key_v1_str = String::from_utf8_lossy(&gen1.stdout)
        .lines()
        .find_map(|l| l.split("MVB-RK1-").nth(1).map(|r| format!("MVB-RK1-{}", r.split_whitespace().next().unwrap_or(""))))
        .expect("must output MVB-RK1 key");

    let gen1_dup = run_cli(
        &["--config", cfg_path.to_str().unwrap(), "backup-key", "generate", "--name", "bk-main", "--vault"],
        &format!("{TEST_ADMIN_PWD}\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(!gen1_dup.status.success(), "duplicate backup-key generate must refuse overwrite!");

    // Helper: assert ZERO plaintext backup files or leftover .part files exist in local_dir
    let assert_no_plaintext = |dir: &Path, needle: &[u8]| {
        if !dir.exists() {
            return;
        }
        for ent in fs::read_dir(dir).unwrap().flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if name.starts_with(".mavltbackup-")
                || name.ends_with(".sha256")
                || name.ends_with(".mvbenc")
                || name.ends_with(".mavltbackup.reconcile.json")
            {
                let raw = fs::read(&p).unwrap();
                assert!(!raw.windows(64).any(|w| w == &needle[..64]), "file leaked plaintext: {name}");
                continue;
            }
            panic!("unexpected plaintext or temp file left on disk: {}", p.display());
        }
    };

    let mut job = base_job("a2-stream", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.destination.encrypt_local = true;
    job.destination.encryption_key_ref = Some("vault:nonexistent-key".into());
    job.retry.max_retries = 0;
    job.retention.enabled = true;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 0;

    // 2. Missing / unavailable encryption key: fails BEFORE touching disk, ZERO plaintext created!
    let miss_key_run = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(miss_key_run.status, "failed");
    assert!(miss_key_run.retention.is_none(), "retention must be suspended on key error");
    assert_no_plaintext(&local_dir, &payload_v1);

    // 3. Pre-cancelled token: fails/cancels with ZERO plaintext left behind!
    job.destination.encryption_key_ref = Some("vault:bk-main".into());
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    let cancel_run = runner.run_job(&cfg, &job, "manual", pre_cancel).await;
    assert!(
        matches!(
            cancel_run,
            Err(mavltbackup::error::MavltBackupError::Cancelled)
        ) || matches!(cancel_run, Ok(ref r) if r.status == "cancelled"),
        "expected cancellation result, got {cancel_run:?}"
    );
    assert_no_plaintext(&local_dir, &payload_v1);

    // 4. Ledger failure during encrypted run: NO plaintext on disk, retention blocked!
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TRIGGER fail_a2_insert BEFORE INSERT ON transfers BEGIN SELECT RAISE(ABORT, 'simulated ledger failure'); END;",
            )
            .unwrap();
    }
    let ledger_fail = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_ne!(ledger_fail.status, "success");
    assert!(ledger_fail.retention.is_none(), "ledger failure must suspend retention");
    assert_no_plaintext(&local_dir, &payload_v1);
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        raw_conn.execute_batch("DROP TRIGGER fail_a2_insert;").unwrap();
    }
    // Clean only the unrecorded landed .mvbenc/.sha256/.reconcile.json from the simulated crash
    // while keeping the `.mavltbackup-dest-id` volume marker intact!
    if let Ok(rd) = fs::read_dir(&local_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.file_name().and_then(|n| n.to_str()) != Some(mavltbackup::engine::transfer::DEST_VOLUME_MARKER_FILE) {
                let _ = fs::remove_file(&p);
            }
        }
    }

    // 5. Normal encrypted run with v1 key: produces ONLY .mvbenc, records distinct local_size & key version!
    let r1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r1.status, "success", "err={:?}", r1.error_message);
    assert_eq!(r1.files_downloaded, 1);
    assert_no_plaintext(&local_dir, &payload_v1);

    let active_v1 = db.list_active_backups_for_job(&job.id).unwrap();
    assert_eq!(active_v1.len(), 1);
    assert!(active_v1[0].encrypted);
    assert_ne!(active_v1[0].local_size, active_v1[0].remote_size);
    assert_eq!(active_v1[0].remote_size, payload_v1.len() as i64);
    assert_eq!(active_v1[0].encryption_key_ref.as_deref(), Some("vault:bk-main"));
    let enc_v1_path = PathBuf::from(&active_v1[0].local_path);
    assert!(mavltbackup::security::backup_crypto::is_encrypted_backup_file(&enc_v1_path).unwrap());

    // 6. Second consecutive run on SAME remote source -> MUST SKIP (files_downloaded=0, files_skipped=1)!
    let r1_skip = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r1_skip.status, "success");
    assert_eq!(r1_skip.files_downloaded, 0);
    assert_eq!(r1_skip.files_skipped, 1);

    // 7. Legacy plaintext file recorded in ledger MUST NOT satisfy encrypted policy & migration preview reports it without deleting!
    let legacy_plain_path = local_dir.join("legacy-plain.sql.gz");
    fs::write(&legacy_plain_path, b"legacy-plaintext-data").unwrap();
    let leg_sha = hex::encode(Sha256::digest(b"legacy-plaintext-data"));
    db.record_transfer(&mavltbackup::storage::db::NewTransfer {
        run_id: "seed-legacy-plain",
        job_id: &job.id,
        remote_path: "/backups/legacy-plain.sql.gz",
        remote_size: 21,
        remote_mtime: (now - 120) as i64,
        local_path: &legacy_plain_path.display().to_string(),
        sha256: Some(&leg_sha),
        status: "downloaded",
        bytes_transferred: 21,
        duration_ms: 1,
        verified_remote_checksum: false,
        error_message: None,
        source_identity: active_v1[0].source_identity.as_deref(),
    })
    .unwrap();
    cfg.jobs.push(job.clone());
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, _shared_cfg, _admin_auth, _security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        None, // already initialized via CLI!
    )
    .await;
    let sess = TestWebSession::login(&base, "page-phase2-a2", TEST_ADMIN_PWD).await;

    let mig_prev: serde_json::Value = sess
        .post("/api/jobs/a2-stream/encryption-migration-preview")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mig_prev["legacy_plaintext_count"], 1);
    assert_eq!(mig_prev["auto_delete_disabled"], true);
    assert!(legacy_plain_path.exists(), "migration preview must NEVER delete legacy plaintext");

    // 8. CLI `backup-key rotate --name bk-main`: creates new versioned key without overwriting bk-main!
    let rot = run_cli(
        &["--config", cfg_path.to_str().unwrap(), "backup-key", "rotate", "--name", "bk-main", "--vault"],
        &format!("{TEST_ADMIN_PWD}\n"),
    )
    .wait_with_output()
    .await
    .unwrap();
    assert!(rot.status.success(), "rotate stderr: {}", String::from_utf8_lossy(&rot.stderr));
    let rot_out = String::from_utf8_lossy(&rot.stdout);
    let key_v2_str = rot_out
        .lines()
        .find_map(|l| l.split("MVB-RK1-").nth(1).map(|r| format!("MVB-RK1-{}", r.split_whitespace().next().unwrap_or(""))))
        .expect("rotate must output new MVB-RK1 key");
    assert_ne!(key_v1_str, key_v2_str);
    assert!(rot_out.contains("bk-main-v2"), "rotated key name should be bk-main-v2: {rot_out}");

    // 9. Deleting OR overwriting bk-main via Web API MUST BE BLOCKED while v1 ciphertext exists!
    let del_403 = sess.delete("/api/secrets/bk-main").send().await.unwrap();
    let del_tok = sess.step_up_from_403(TEST_ADMIN_PWD, del_403).await;
    let del_blocked = sess
        .delete("/api/secrets/bk-main")
        .header("X-MavltBackup-StepUp", &del_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(
        del_blocked.status(),
        reqwest::StatusCode::CONFLICT,
        "must block deleting backup key still referenced by historical ciphertext"
    );

    let set_attempt = sess
        .post("/api/secrets")
        .json(&serde_json::json!({
            "name": "bk-main",
            "value": "overwrite-attempt",
            "prefer_vault": true,
            "purpose": "backup_encryption"
        }))
        .send()
        .await
        .unwrap();
    let set_blocked = if set_attempt.status() == reqwest::StatusCode::FORBIDDEN {
        let set_tok = sess.step_up_from_403(TEST_ADMIN_PWD, set_attempt).await;
        sess.post("/api/secrets")
            .header("X-MavltBackup-StepUp", &set_tok)
            .json(&serde_json::json!({
                "name": "bk-main",
                "value": "overwrite-attempt",
                "prefer_vault": true,
                "purpose": "backup_encryption"
            }))
            .send()
            .await
            .unwrap()
    } else {
        set_attempt
    };
    assert_eq!(
        set_blocked.status(),
        reqwest::StatusCode::CONFLICT,
        "must block overwriting backup key via generic secret set"
    );

    // 10. Download v2 file using rotated key bk-main-v2
    write_file_with_mtime(&remote_root.join("backups/app-v2.sql.gz"), &payload_v2, now - 5);
    job.destination.encryption_key_ref = Some("vault:bk-main-v2".into());
    let r2 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r2.status, "success", "err={:?}", r2.error_message);
    assert_eq!(r2.files_downloaded, 1);
    let active_all = db.list_active_backups_for_job(&job.id).unwrap();
    let enc_v2_path = PathBuf::from(
        &active_all
            .iter()
            .find(|t| t.remote_path.ends_with("app-v2.sql.gz"))
            .unwrap()
            .local_path,
    );

    // 11. Offline recovery in a BRAND-NEW EMPTY temp directory: BOTH v1 and v2 decrypt bit-for-bit!
    let empty_recovery_dir = TempDir::new().unwrap();
    let rk1 = mavltbackup::security::backup_crypto::BackupRecoveryKey::parse(&key_v1_str).unwrap();
    let rk2 = mavltbackup::security::backup_crypto::BackupRecoveryKey::parse(&key_v2_str).unwrap();

    let out_v1 = empty_recovery_dir.path().join("restored-v1.sql.gz");
    let out_v2 = empty_recovery_dir.path().join("restored-v2.sql.gz");
    mavltbackup::security::backup_crypto::decrypt_backup_file(&enc_v1_path, &out_v1, &rk1).unwrap();
    mavltbackup::security::backup_crypto::decrypt_backup_file(&enc_v2_path, &out_v2, &rk2).unwrap();
    assert_eq!(fs::read(&out_v1).unwrap(), payload_v1);
    assert_eq!(fs::read(&out_v2).unwrap(), payload_v2);

    // Wrong key & existing-target overwrite protection in offline recovery
    let wrong_out = empty_recovery_dir.path().join("wrong.out");
    assert!(mavltbackup::security::backup_crypto::decrypt_backup_file(&enc_v1_path, &wrong_out, &rk2).is_err());
    assert!(!wrong_out.exists());
    assert!(mavltbackup::security::backup_crypto::decrypt_backup_file(&enc_v1_path, &out_v1, &rk1).is_err());

    web_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_phase2_a3_verified_intact_min_keep_same_name_versioning_mount_guard_and_snapshot_preview() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let payload_1 = b"A3-VERSION-1-GOOD-BACKUP-PAYLOAD-0001";
    let payload_2 = b"A3-VERSION-2-WILL-BE-CORRUPTED-00002";
    let now = Utc::now().timestamp() as u64;
    write_file_with_mtime(&remote_root.join("backups/latest.sql.gz"), payload_1, now - 30 * 86_400);

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(113),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();
    let rk = mavltbackup::security::backup_crypto::BackupRecoveryKey::generate();
    secrets
        .set("bk-a3", &SecretString::new(rk.to_recovery_string()), true)
        .unwrap();
    db.upsert_secret_binding("bk-a3", "backup_encryption", &[]).unwrap();

    let mut job = base_job("a3-protect", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.destination.encrypt_local = true;
    job.destination.encryption_key_ref = Some("vault:bk-a3".into());
    job.destination.require_mount_identity = true;
    job.retention.enabled = false;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 1;
    job.retention.trash_keep_days = 0;

    // Need pre-existing dir when require_mount_identity=true
    fs::create_dir_all(&local_dir).unwrap();

    // 1. Download v1 of `latest.sql.gz`
    let r1 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r1.status, "success", "err={:?}", r1.error_message);
    let v1_rec = db.list_active_backups_for_job(&job.id).unwrap()[0].clone();
    let v1_path = PathBuf::from(&v1_rec.local_path);

    // 2. Overwrite SAME remote filename `latest.sql.gz` with new bytes & newer mtime -> MUST NOT clobber v1!
    write_file_with_mtime(&remote_root.join("backups/latest.sql.gz"), payload_2, now - 10);
    let r2 = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r2.status, "success", "err={:?}", r2.error_message);
    assert_eq!(r2.files_downloaded, 1);

    let active_two = db.list_active_backups_for_job(&job.id).unwrap();
    assert_eq!(active_two.len(), 2, "same-filename update must create an independent versioned copy");
    let v2_rec = active_two.iter().find(|t| t.id != v1_rec.id).unwrap().clone();
    let v2_path = PathBuf::from(&v2_rec.local_path);
    assert_ne!(v1_path, v2_path, "v2 must have distinct non-clobbering filename");
    assert!(v1_path.exists() && v2_path.exists());

    // 3. Backdate v1 so it is EXPIRED (> keep_days=7), then CORRUPT v2 (newest!) on disk!
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        let old_ts = (Utc::now() - ChronoDuration::days(30)).to_rfc3339();
        raw_conn
            .execute(
                "UPDATE transfers SET created_at = ?1 WHERE id = ?2",
                rusqlite::params![old_ts, v1_rec.id],
            )
            .unwrap();
    }
    let mut bad_bytes = fs::read(&v2_path).unwrap();
    let last = bad_bytes.len() - 1;
    bad_bytes[last] ^= 0xFF;
    fs::write(&v2_path, &bad_bytes).unwrap();

    // 4. Enable retention (min_keep_count=1): corrupted v2 MUST NOT satisfy min_keep_count -> expired intact v1 SURVIVES!
    job.retention.enabled = true;
    let ret_rep = mavltbackup::engine::retention::run_retention_checked(
        &db,
        Some(&secrets),
        &job,
        None,
        24,
        false,
        None,
        false,
        Utc::now(),
    )
    .unwrap();
    assert!(v1_path.exists(), "expired but verified-intact v1 MUST survive when latest v2 is corrupted!");
    assert_eq!(ret_rep.deleted, 0);
    // Verify v1 still decrypts bit-for-bit!
    let verify_dec = tmp.path().join("v1-recovered.sql.gz");
    mavltbackup::security::backup_crypto::decrypt_backup_file(&v1_path, &verify_dec, &rk).unwrap();
    assert_eq!(fs::read(&verify_dec).unwrap(), payload_1);

    // 5. External mount/volume identity guard: removing .mavltbackup-volume-id simulates unmount -> BOTH run & retention refuse!
    let marker = local_dir.join(mavltbackup::engine::transfer::DEST_VOLUME_MARKER_FILE);
    assert!(marker.exists());
    let saved_marker = fs::read_to_string(&marker).unwrap();
    fs::remove_file(&marker).unwrap();

    let unmounted_run = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(unmounted_run.status, "failed");
    assert!(
        unmounted_run
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("标识"),
        "expected volume identity error, got {:?}",
        unmounted_run.error_message
    );
    assert!(
        mavltbackup::engine::retention::run_retention_checked(
            &db,
            Some(&secrets),
            &job,
            None,
            24,
            false,
            None,
            false,
            Utc::now(),
        )
        .is_err(),
        "retention must refuse when volume marker is missing"
    );
    // Restore marker for snapshot preview test
    fs::write(&marker, &saved_marker).unwrap();

    // 6. Snapshot-locked preview (`expected_plan_digest`): mutating backup after preview returns 409 Conflict!
    // Restore v2 integrity first so dry-run plans to delete expired v1, then corrupt v2 before exec!
    let mut restored_v2 = fs::read(&v2_path).unwrap();
    let idx = restored_v2.len() - 1;
    restored_v2[idx] ^= 0xFF;
    fs::write(&v2_path, &restored_v2).unwrap();

    cfg.jobs.push(job.clone());
    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web_srv, _shared_cfg, _admin_auth, _security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-phase2-a3", TEST_ADMIN_PWD).await;

    let dry: serde_json::Value = sess
        .post("/api/jobs/a3-protect/retention?dry_run=true")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let digest = dry["plan_digest"].as_str().unwrap().to_string();
    assert!(!digest.is_empty());

    // Now corrupt v2 AFTER preview so actual state diverges from snapshot!
    let mut tamper2 = fs::read(&v2_path).unwrap();
    let last2 = tamper2.len() - 1;
    tamper2[last2] ^= 0x0F;
    fs::write(&v2_path, &tamper2).unwrap();

    let step_tok = sess
        .step_up_bound(TEST_ADMIN_PWD, "job.retention.exec", "a3-protect", Some(&digest))
        .await;
    let exec_stale = sess
        .post(&format!(
            "/api/jobs/a3-protect/retention?dry_run=false&expected_plan_digest={digest}"
        ))
        .header("X-MavltBackup-StepUp", &step_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(
        exec_stale.status(),
        reqwest::StatusCode::CONFLICT,
        "stale expected_plan_digest after disk change MUST return 409 Conflict"
    );
    assert!(v1_path.exists(), "v1 must not be deleted on digest mismatch");

    // 7. Mass-delete anomaly freeze (>=5 files AND >50% of active copies)
    let mass_dir = tmp.path().join("mass");
    fs::create_dir_all(&mass_dir).unwrap();
    let mut mass_job = base_job("a3-mass", ssh_port, mass_dir.clone());
    mass_job.retention.enabled = true;
    mass_job.retention.keep_days = 1;
    mass_job.retention.min_keep_count = 1;
    mass_job.retention.trash_keep_days = 0;
    for i in 0..8usize {
        let p = mass_dir.join(format!("m-{i}.sql.gz"));
        let data = format!("mass-data-{i}");
        fs::write(&p, data.as_bytes()).unwrap();
        let sha = hex::encode(Sha256::digest(data.as_bytes()));
        let tid = db
            .record_transfer(&mavltbackup::storage::db::NewTransfer {
                run_id: &format!("r-mass-{i}"),
                job_id: "a3-mass",
                remote_path: &format!("/backups/m-{i}.sql.gz"),
                remote_size: data.len() as u64,
                remote_mtime: (now - (20 - i as u64) * 86_400) as i64,
                local_path: &p.display().to_string(),
                sha256: Some(&sha),
                status: "downloaded",
                bytes_transferred: data.len() as u64,
                duration_ms: 1,
                verified_remote_checksum: false,
                error_message: None,
                source_identity: None,
            })
            .unwrap();
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        let old_ts = (Utc::now() - ChronoDuration::days(15)).to_rfc3339();
        raw_conn
            .execute(
                "UPDATE transfers SET created_at = ?1 WHERE id = ?2",
                rusqlite::params![old_ts, tid],
            )
            .unwrap();
    }
    let mass_rep = mavltbackup::engine::retention::run_retention_checked(
        &db,
        Some(&secrets),
        &mass_job,
        None,
        24,
        false,
        None,
        false,
        Utc::now(),
    )
    .unwrap();
    assert!(mass_rep.anomaly_frozen, "deleting 7/8 copies must trigger mass-delete anomaly freeze");
    assert_eq!(mass_rep.deleted, 0);
    assert_eq!(db.list_active_backups_for_job("a3-mass").unwrap().len(), 8);

    web_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_phase2_a4_instance_keyring_isolation_atomic_binding_host_fp_and_redacted_webhooks() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    // 1. Spawn local redirector & target receivers for webhook SSRF/redirect/anonymization checks
    let received_payloads: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
    let redirect_second_hop_hits = Arc::new(AtomicUsize::new(0));
    let rp_c = received_payloads.clone();
    let hop_c = redirect_second_hop_hits.clone();
    let hook_app = Router::new()
        .route(
            "/ok/{token}",
            post(move |body: String| {
                let rp = rp_c.clone();
                async move {
                    rp.lock().unwrap().push(body);
                    axum::http::StatusCode::OK
                }
            }),
        )
        .route(
            "/fail/{token}",
            post(|| async {
                (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "CANARY_ERR_BODY_LEAK_555",
                )
            }),
        )
        .route(
            "/hop2",
            post(move || {
                let h = hop_c.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    axum::http::StatusCode::OK
                }
            }),
        )
        .route(
            "/redir",
            post(|| async {
                (
                    axum::http::StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "/hop2")],
                    "redirecting",
                )
            }),
        );
    let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_port = hook_listener.local_addr().unwrap().port();
    let hook_srv = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, hook_app).await;
    });

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(114),
        0,
    )
    .await;

    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();
    secrets.set("ops-only-pass", &SecretString::new("pass"), true).unwrap();
    db.upsert_secret_binding("ops-only-pass", "ops", &[]).unwrap();
    secrets.set("unbound-pass", &SecretString::new("pass"), true).unwrap();
    // Deliberately leave `unbound-pass` with NO entry in secret_bindings!

    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web_srv, _shared_cfg, _admin_auth, _security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-phase2-a4", TEST_ADMIN_PWD).await;

    // 2. Atomic secret + DB binding rollback on SQLite write failure!
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TRIGGER fail_bind_insert BEFORE INSERT ON secret_bindings BEGIN SELECT RAISE(ABORT, 'binding write failed'); END;",
            )
            .unwrap();
    }
    let set_body = serde_json::json!({
        "name": "atomic-sec",
        "value": "super-atomic-secret",
        "prefer_vault": true,
        "purpose": "backup",
        "allowed_hosts": ["127.0.0.1"]
    });
    let s403 = sess.post("/api/secrets").json(&set_body).send().await.unwrap();
    let stok = sess.step_up_from_403(TEST_ADMIN_PWD, s403).await;
    let s500 = sess
        .post("/api/secrets")
        .header("X-MavltBackup-StepUp", &stok)
        .json(&set_body)
        .send()
        .await
        .unwrap();
    assert_eq!(s500.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        secrets.resolve("vault:atomic-sec").is_err(),
        "failed DB binding MUST roll back secret store so no orphan secret remains!"
    );
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        raw_conn.execute_batch("DROP TRIGGER fail_bind_insert;").unwrap();
    }

    // 3. Unbound secret AND wrong-purpose secret (`ops` used in `backup`) MUST be blocked at runtime!
    let mut bad_unbound_job = base_job("a4-unbound", ssh_port, local_dir.clone());
    bad_unbound_job.ssh.password_ref = Some("vault:unbound-pass".into());
    bad_unbound_job.retry.max_retries = 0;
    let r_unb = runner
        .run_job(&cfg, &bad_unbound_job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_unb.status, "failed");

    let mut bad_purpose_job = base_job("a4-wrong-purpose", ssh_port, local_dir.clone());
    bad_purpose_job.ssh.password_ref = Some("vault:ops-only-pass".into());
    bad_purpose_job.retry.max_retries = 0;
    let r_purp = runner
        .run_job(&cfg, &bad_purpose_job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_purp.status, "failed");

    // 4. Web API blocks introducing new env:/file: secret references!
    let mut env_job = base_job("a4-env-block", ssh_port, local_dir.clone());
    env_job.ssh.password_ref = Some("env:SSH_PASS_SECRET".into());
    let env_resp = sess
        .post("/api/jobs")
        .json(&serde_json::to_value(&env_job).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(env_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // 5. Host key trust REQUIRES expected_fingerprint and rejects mismatch!
    let trust_missing_fp = sess
        .post("/api/host-keys/trust")
        .json(&serde_json::json!({ "host": "127.0.0.1", "port": ssh_port }))
        .send()
        .await
        .unwrap();
    assert_eq!(trust_missing_fp.status(), reqwest::StatusCode::BAD_REQUEST);

    let trust_wrong_body = serde_json::json!({
        "host": "127.0.0.1",
        "port": ssh_port,
        "expected_fingerprint": "SHA256:WRONGFINGERPRINT000000000000000000000000000"
    });
    let t403 = sess
        .post("/api/host-keys/trust")
        .json(&trust_wrong_body)
        .send()
        .await
        .unwrap();
    let ttok = sess.step_up_from_403(TEST_ADMIN_PWD, t403).await;
    let t_mismatch = sess
        .post("/api/host-keys/trust")
        .header("X-MavltBackup-StepUp", &ttok)
        .json(&trust_wrong_body)
        .send()
        .await
        .unwrap();
    assert_eq!(t_mismatch.status(), reqwest::StatusCode::CONFLICT);

    // 6. Webhook URL hardening + synthetic canary redaction scan
    let canary_url_tok = "CANARY_SECRET_TOKEN_9988";
    let canary_job_id = "CANARY_JOB_ID_SECRET_7766";
    let canary_err_msg = "CANARY_FILE_SECRET_PATH=/etc/shadow/secret.sql";

    // (a) Unapproved private IP URL blocked with 400
    let priv_block = sess
        .post("/api/notifications")
        .json(&serde_json::json!({
            "name": "priv-blocked",
            "enabled": true,
            "kind": "generic",
            "url": format!("http://127.0.0.1:{hook_port}/ok/{canary_url_tok}"),
            "allow_private_target": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(priv_block.status(), reqwest::StatusCode::BAD_REQUEST);

    // (b) Approved local webhook saves tokenized URL into SecretStore and masks GET /api/notifications to domain-only!
    let hook_ok_body = serde_json::json!({
        "name": "a4-local-hook",
        "enabled": true,
        "kind": "generic",
        "url": format!("http://127.0.0.1:{hook_port}/ok/{canary_url_tok}"),
        "allow_private_target": true,
        "include_details": false,
        "on_failure": true,
        "on_recovery": true
    });
    let n403 = sess.post("/api/notifications").json(&hook_ok_body).send().await.unwrap();
    let ntok = sess.step_up_from_403(TEST_ADMIN_PWD, n403).await;
    let n_ok = sess
        .post("/api/notifications")
        .header("X-MavltBackup-StepUp", &ntok)
        .json(&hook_ok_body)
        .send()
        .await
        .unwrap();
    assert_eq!(n_ok.status(), reqwest::StatusCode::OK);

    // Domain-only display: GET /api/notifications MUST NOT contain token or path!
    let list_text = sess.get("/api/notifications").send().await.unwrap().text().await.unwrap();
    assert!(!list_text.contains(canary_url_tok), "notification list leaked URL token!");
    assert!(!list_text.contains("/ok/"), "notification list leaked URL path!");

    // (c) Send failure alert via Notifier directly: default include_details=false MUST anonymize job_id and strip error/path!
    let notifier = Notifier::new(secrets.clone()).unwrap();
    let saved_ch = {
        let c = AppConfig::load(&cfg_path).unwrap();
        c.notifications.into_iter().find(|n| n.name == "a4-local-hook").unwrap()
    };
    let fake_payload = mavltbackup::notify::AlertPayload {
        event: mavltbackup::notify::AlertEventKind::Failure,
        job_id: canary_job_id.into(),
        job_name: canary_job_id.into(),
        run_id: "r-canary".into(),
        host: "10.9.8.7".into(),
        status: "failed".into(),
        files_downloaded: 0,
        files_skipped: 0,
        files_failed: 1,
        bytes_downloaded: 0,
        duration_ms: 10,
        retention_deleted: 0,
        message: canary_err_msg.into(),
        timestamp: Utc::now().to_rfc3339(),
        node_hostname: "test-node".into(),
    };
    notifier.send_one(&saved_ch, &fake_payload).await.unwrap();
    let sent = received_payloads.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].contains("\"event\":\"failure\""));
    assert!(sent[0].contains("\"job_ref\":\"job:"));
    assert!(!sent[0].contains(canary_job_id), "default webhook leaked real job_id!");
    assert!(!sent[0].contains(canary_err_msg), "default webhook leaked error/path!");
    assert!(!sent[0].contains(canary_url_tok), "default webhook leaked URL token!");

    // (d) Redirecting webhook MUST fail (no auto-follow!) and second hop gets 0 hits!
    let redir_ch = NotificationConfig {
        name: "redir-test".into(),
        enabled: true,
        kind: NotificationKind::Generic,
        url: format!("http://127.0.0.1:{hook_port}/redir"),
        url_secret_ref: None,
        secret_ref: None,
        on_failure: true,
        on_recovery: true,
        on_success: false,
        on_retention_error: true,
        timeout_secs: 5,
        custom_headers: Default::default(),
        allow_private_target: true,
        include_details: false,
    };
    assert!(
        notifier
            .send_one(&redir_ch, &mavltbackup::notify::AlertPayload::test_sample())
            .await
            .is_err(),
        "HTTP 302 redirect must be rejected"
    );
    assert_eq!(redirect_second_hop_hits.load(Ordering::SeqCst), 0, "redirect target must never be contacted");

    // (e) Failing webhook error MUST redact upstream response body & URL token!
    let fail_ch = NotificationConfig {
        name: "fail-redact".into(),
        enabled: true,
        kind: NotificationKind::Generic,
        url: format!("http://127.0.0.1:{hook_port}/fail/{canary_url_tok}"),
        url_secret_ref: None,
        secret_ref: None,
        on_failure: true,
        on_recovery: true,
        on_success: false,
        on_retention_error: true,
        timeout_secs: 5,
        custom_headers: Default::default(),
        allow_private_target: true,
        include_details: false,
    };
    let fail_err = notifier
        .send_one(&fail_ch, &mavltbackup::notify::AlertPayload::test_sample())
        .await
        .unwrap_err()
        .to_string();
    assert!(!fail_err.contains("CANARY_ERR_BODY_LEAK_555"), "webhook error leaked response body: {fail_err}");
    assert!(!fail_err.contains(canary_url_tok), "webhook error leaked URL token: {fail_err}");

    // Audit logs must also contain ZERO synthetic secret canaries!
    let audits_json = serde_json::to_string(&db.list_audit_logs(100).unwrap()).unwrap();
    assert!(!audits_json.contains(canary_url_tok));
    assert!(!audits_json.contains("super-atomic-secret"));

    web_srv.abort();
    ssh_srv.abort();
    hook_srv.abort();
}

#[tokio::test]
async fn test_phase2_a5_sse_only_idle_timeout_and_screen_lock_mid_backup() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let payload = b"A5-MID-BACKUP-SCREEN-LOCK-PAYLOAD";
    let now = Utc::now().timestamp() as u64;
    write_file_with_mtime(&remote_root.join("backups/live.sql.gz"), payload, now - 5);

    let (gate, entered_rx) = SftpHoldGate::new("live.sql.gz", Duration::from_secs(30));
    let faults = SftpFaultConfig {
        read_open_gate: Some(gate.clone()),
        ..Default::default()
    };
    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_faults(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(115),
        0,
        Arc::new(AtomicUsize::new(0)),
        faults,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();
    // Valid 30s config on disk, with a live 2-second idle timeout on WebSecurity to verify
    // proactive SSE-only termination with ZERO other HTTP calls!
    cfg.web.idle_timeout_secs = 30;

    let mut job = base_job("a5-bg-job", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    cfg.jobs.push(job.clone());
    cfg.save_atomic(&cfg_path).unwrap();

    let admin_auth = mavltbackup::security::admin_auth::AdminAuthStore::in_data_dir(
        &cfg.resolved_data_dir(),
    );
    admin_auth.init_password_local(TEST_ADMIN_PWD).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_port = listener.local_addr().unwrap().port();
    let mut cfg_bound = cfg.clone();
    cfg_bound.web.bind = format!("127.0.0.1:{web_port}");
    let security = mavltbackup::web::security::WebSecurity::from_config(&cfg_bound.web, admin_auth.clone())
        .with_timeouts(Duration::from_secs(2), Duration::from_secs(60));
    let notifier = Notifier::new(secrets.clone()).unwrap();
    let (reload_tx, _reload_rx) = tokio::sync::watch::channel(0u64);
    let shared_cfg = Arc::new(std::sync::RwLock::new(cfg_bound));
    let web_state = mavltbackup::web::WebState {
        config_path: cfg_path.clone(),
        config: shared_cfg,
        db: db.clone(),
        runner: runner.clone(),
        secrets: secrets.clone(),
        verifier: verifier.clone(),
        notifier,
        reload_tx,
        shutdown: CancellationToken::new(),
        admin_auth,
        security: security.clone(),
        ssh_pool: mavltbackup::ssh::pool::SshSessionPool::new(),
    };
    let router = mavltbackup::web::build_router(web_state);
    let web_srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let base = format!("http://127.0.0.1:{web_port}");

    // 1. Open ONLY SSE stream and send ZERO subsequent HTTP requests -> server MUST self-terminate on idle timeout!
    let sess_idle = TestWebSession::login(&base, "page-a5-sse-only", TEST_ADMIN_PWD).await;
    let sse_resp = sess_idle
        .get("/api/events")
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    let sse_body = tokio::time::timeout(Duration::from_secs(8), sse_resp.text())
        .await
        .expect("SSE-only stream must proactively self-terminate on idle timeout without any other HTTP requests")
        .unwrap();
    assert!(
        sse_body.contains("session_locked") && sse_body.contains("idle"),
        "expected session_locked(idle) on SSE-only expiry, got: {sse_body}"
    );
    assert_eq!(security.active_session_count(), 0);

    // Only the SSE idle test needs a two-second clock. With several password
    // checks running in parallel, reauthentication itself can outlast that
    // clock, so use normal timeouts for the explicit logout and backup tests.
    web_srv.abort();
    let (base, web_srv, _, _, security) = spawn_test_web_server(
        cfg_path, cfg.clone(), db, secrets, verifier, runner.clone(), None,
    )
    .await;

    // 2. Password logout invalidates the authenticated page immediately.
    let sess_tmp = TestWebSession::login(&base, "page-a5-logout", TEST_ADMIN_PWD).await;
    assert_eq!(security.active_session_count(), 1);
    assert_eq!(sess_tmp.post("/api/auth/logout").send().await.unwrap().status(), reqwest::StatusCode::OK);
    assert_eq!(sess_tmp.get("/api/auth/ping").send().await.unwrap().status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(security.active_session_count(), 0);

    // 3. Screen lock MID-BACKUP: console locks & SSE terminates while authorized backup finishes cleanly!
    let sess_mid = TestWebSession::login(&base, "page-a5-mid", TEST_ADMIN_PWD).await;
    let sse_mid = sess_mid
        .get("/api/events")
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_mid.status(), reqwest::StatusCode::OK);

    let r_cfg = cfg.clone();
    let r_job = job.clone();
    let r_runner = runner.clone();
    let bg_task = tokio::spawn(async move {
        r_runner
            .run_job(&r_cfg, &r_job, "schedule", CancellationToken::new())
            .await
            .unwrap()
    });

    // Wait until backup is actively mid-SFTP download, THEN fire native screen lock event!
    tokio::time::timeout(Duration::from_secs(15), entered_rx)
        .await
        .expect("backup must reach SFTP hold gate")
        .unwrap();

    let revoked = security.handle_system_lock_event(
        mavltbackup::platform::session_lock::SystemLockEvent::ScreenLocked,
    );
    assert!(revoked >= 1);
    let mid_sse_text = tokio::time::timeout(Duration::from_secs(5), sse_mid.text())
        .await
        .unwrap()
        .unwrap();
    assert!(mid_sse_text.contains("session_locked"));
    assert_eq!(
        sess_mid.get("/api/overview").send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // Release SFTP hold -> background backup completes cleanly even while console is locked!
    gate.release();
    let bg_res = tokio::time::timeout(Duration::from_secs(15), bg_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bg_res.status, "success");
    assert_eq!(bg_res.files_downloaded, 1);
    assert_eq!(fs::read(local_dir.join("live.sql.gz")).unwrap(), payload);

    web_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_phase2_group_b_checkup_lock_all_pause_ops_drill_pin_and_trash() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let payload_old = b"GROUP-B-OLD-PAYLOAD-FOR-PIN-AND-TRASH";
    let payload_new = b"GROUP-B-NEW-ENCRYPTED-PAYLOAD-FOR-DRILL";
    let now = Utc::now().timestamp() as u64;
    write_file_with_mtime(&remote_root.join("backups/b-old.sql.gz"), payload_old, now - 20 * 86_400);
    write_file_with_mtime(&remote_root.join("backups/b-new.sql.gz"), payload_new, now - 10);

    let (ssh_port, ssh_srv) = spawn_test_ssh_server(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(116),
        0,
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();
    let rk = mavltbackup::security::backup_crypto::BackupRecoveryKey::generate();
    secrets
        .set("bk-grp-b", &SecretString::new(rk.to_recovery_string()), true)
        .unwrap();
    db.upsert_secret_binding("bk-grp-b", "backup_encryption", &[]).unwrap();

    let mut job = base_job("grpb-job", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Glob;
    job.source.remote_path = "/backups".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.destination.encrypt_local = true;
    job.destination.encryption_key_ref = Some("vault:bk-grp-b".into());
    job.retention.enabled = false;
    job.retention.keep_days = 7;
    job.retention.min_keep_count = 1;
    job.retention.trash_keep_days = 7;
    job.retention.trash_max_mb = 50;

    // Seed an ops server too so we can verify pause_destructive_ops blocks Ops writes!
    secrets.set("ops-b-pass", &SecretString::new("pass"), true).unwrap();
    db.upsert_secret_binding("ops-b-pass", "ops", &[]).unwrap();
    cfg.servers.push(ServerConfig {
        id: "ops-b".into(),
        name: "Ops B".into(),
        group: None,
        tags: vec![],
        notes: None,
        default_path: Some("/backups".into()),
        ssh: SshConfig {
            host: "127.0.0.1".into(),
            port: ssh_port,
            username: "backup-ro".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some("vault:ops-b-pass".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 20,
            io_timeout_secs: 60,
            keepalive_interval_secs: 15,
            jump_host: None,
        },
        capabilities: ServerCapabilities {
            allow_file_write: true,
            allow_file_delete: true,
            allow_remote_exec: false,
            allow_diagnostics: false,
            allowed_paths: vec!["/backups".into()],
        },
    });
    cfg.jobs.push(job.clone());
    cfg.save_atomic(&cfg_path).unwrap();

    // Run initial download (gets both b-old and b-new encrypted)
    let r_init = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_init.status, "success");
    assert_eq!(r_init.files_downloaded, 2);

    let active = db.list_active_backups_for_job(&job.id).unwrap();
    let old_rec = active.iter().find(|t| t.remote_path.ends_with("b-old.sql.gz")).unwrap().clone();
    let new_rec = active.iter().find(|t| t.remote_path.ends_with("b-new.sql.gz")).unwrap().clone();
    // Backdate old_rec so it is eligible for retention
    {
        let raw_conn = rusqlite::Connection::open(cfg.resolved_db_path()).unwrap();
        let old_ts = (Utc::now() - ChronoDuration::days(20)).to_rfc3339();
        raw_conn
            .execute(
                "UPDATE transfers SET created_at = ?1 WHERE id = ?2",
                rusqlite::params![old_ts, old_rec.id],
            )
            .unwrap();
    }

    let (base, web_srv, shared_cfg, _admin_auth, security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-grpb", TEST_ADMIN_PWD).await;

    // B1: Strictly read-only Security Checkup (explicit statuses, honest unverified, NO fake numeric score!)
    let checkup: serde_json::Value = sess
        .get("/api/security/checkup")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(checkup.get("score").is_none(), "must never display a fake numeric security score");
    let global_items = checkup["global_items"].as_array().unwrap();
    assert!(global_items.iter().any(|i| i["id"] == "global.remote_sftp_perms" && i["status"] == "unverified"));
    assert!(global_items.iter().any(|i| i["id"] == "global.offline_copies" && i["status"] == "unverified"));
    assert_eq!(checkup["jobs"][0]["job_id"], "grpb-job");
    assert!(checkup["jobs"][0]["available_disk_bytes"].as_u64().unwrap_or(0) > 0);

    // B3: Isolated non-overwriting Backup Recovery Drill!
    let drill_parent = tmp.path().join("isolated-drills");
    let drill: serde_json::Value = sess
        .post("/api/jobs/grpb-job/drill")
        .json(&serde_json::json!({
            "transfer_id": new_rec.id,
            "isolated_dir": drill_parent.display().to_string()
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(drill["file_integrity_ok"], true);
    assert_eq!(drill["decrypt_ok"], true);
    assert_eq!(drill["restore_ok"], true);
    assert_eq!(
        drill["business_usability"], "unverified",
        "recovery drill must NEVER claim database/business recovery verified"
    );
    let restored_out = PathBuf::from(drill["isolated_output_path"].as_str().unwrap());
    assert!(restored_out.starts_with(&drill_parent));
    assert_eq!(fs::read(&restored_out).unwrap(), payload_new);

    // B4: Manual pin protects expired copy; unpinning requires step-up; retention moves to quarantine trash & distinguishes quarantined vs freed bytes!
    let pin_resp = sess
        .post(&format!("/api/jobs/grpb-job/backups/{}/pin", old_rec.id))
        .json(&serde_json::json!({ "pinned": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(pin_resp.status(), reqwest::StatusCode::OK);

    // Enable retention in runtime config
    {
        let mut w = shared_cfg.write().unwrap();
        w.jobs[0].retention.enabled = true;
    }
    let dry_pinned: serde_json::Value = sess
        .post("/api/jobs/grpb-job/retention?dry_run=true")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry_pinned["deleted"], 0);
    assert_eq!(dry_pinned["quarantined"], 0);

    // Unpin requires step-up
    let unpin_403 = sess
        .post(&format!("/api/jobs/grpb-job/backups/{}/pin", old_rec.id))
        .json(&serde_json::json!({ "pinned": false }))
        .send()
        .await
        .unwrap();
    let unpin_tok = sess.step_up_from_403(TEST_ADMIN_PWD, unpin_403).await;
    let unpin_ok = sess
        .post(&format!("/api/jobs/grpb-job/backups/{}/pin", old_rec.id))
        .header("X-MavltBackup-StepUp", &unpin_tok)
        .json(&serde_json::json!({ "pinned": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(unpin_ok.status(), reqwest::StatusCode::OK);

    // Execute retention -> old_rec moved to .mavltbackup-trash/ (quarantined_bytes > 0, freed_bytes == 0!)
    let dry_unpinned: serde_json::Value = sess
        .post("/api/jobs/grpb-job/retention?dry_run=true")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let plan_digest = dry_unpinned["plan_digest"].as_str().unwrap().to_string();
    let ret_tok = sess
        .step_up_bound(TEST_ADMIN_PWD, "job.retention.exec", "grpb-job", Some(&plan_digest))
        .await;
    let ret_exec: serde_json::Value = sess
        .post(&format!(
            "/api/jobs/grpb-job/retention?dry_run=false&expected_plan_digest={plan_digest}"
        ))
        .header("X-MavltBackup-StepUp", &ret_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ret_exec["quarantined"], 1);
    assert!(ret_exec["quarantined_bytes"].as_u64().unwrap() > 0);
    assert_eq!(ret_exec["freed_bytes"], 0, "quarantined move must NOT be reported as permanently freed bytes");

    let trash_list: serde_json::Value = sess
        .get("/api/jobs/grpb-job/trash")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trash_list["count"], 1);

    // Restore quarantined copy from trash!
    let rest_resp = sess
        .post(&format!("/api/jobs/grpb-job/trash/{}/restore", old_rec.id))
        .send()
        .await
        .unwrap();
    assert_eq!(rest_resp.status(), reqwest::StatusCode::OK);
    assert!(Path::new(&old_rec.local_path).exists());

    // B2: Persistent `pause_destructive_ops` survives DB reopen, blocks Ops write & retention while read-only backup STILL works!
    let pause_ok = sess
        .post("/api/security/pause-ops")
        .json(&serde_json::json!({ "paused": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(pause_ok.status(), reqwest::StatusCode::OK);

    // Survives reopening SQLite database!
    let db_reopened = Database::open(&cfg.resolved_db_path()).unwrap();
    assert!(db_reopened.is_destructive_ops_paused());

    // Ops mkdir write MUST be blocked while paused!
    let mkdir_blocked = sess
        .post("/api/files/mkdir")
        .json(&serde_json::json!({ "server_id": "ops-b", "parent_path": "/backups", "name": "blocked-dir" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mkdir_blocked.status(), reqwest::StatusCode::FORBIDDEN);

    // Retention is skipped while paused, yet read-only scheduled backup STILL SUCCEEDS!
    write_file_with_mtime(&remote_root.join("backups/b-third.sql.gz"), b"GROUP-B-THIRD-READONLY", now);
    let mut paused_job = shared_cfg.read().unwrap().jobs[0].clone();
    paused_job.retention.enabled = true;
    let paused_run = runner
        .run_job(&cfg, &paused_job, "schedule", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(paused_run.status, "success");
    assert_eq!(paused_run.files_downloaded, 1);
    assert!(paused_run.retention.is_none(), "retention must be skipped while destructive ops are paused");

    // Unpausing requires step-up verification!
    let unpause_403 = sess
        .post("/api/security/pause-ops")
        .json(&serde_json::json!({ "paused": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(unpause_403.status(), reqwest::StatusCode::FORBIDDEN);
    let unpause_tok = sess.step_up_from_403(TEST_ADMIN_PWD, unpause_403).await;
    let unpause_ok = sess
        .post("/api/security/pause-ops")
        .header("X-MavltBackup-StepUp", &unpause_tok)
        .json(&serde_json::json!({ "paused": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(unpause_ok.status(), reqwest::StatusCode::OK);
    assert!(!db.is_destructive_ops_paused());

    // B2: One-click Lock All Sessions immediately revokes ALL sessions and closes SSE streams!
    let sess2 = TestWebSession::login(&base, "page-grpb-2", TEST_ADMIN_PWD).await;
    let sse2 = sess2
        .get("/api/events")
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse2.status(), reqwest::StatusCode::OK);

    let lock_all_resp = sess.post("/api/security/lock-all").send().await.unwrap();
    assert_eq!(lock_all_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(security.active_session_count(), 0);

    let sse2_body = tokio::time::timeout(Duration::from_secs(5), sse2.text())
        .await
        .expect("lock-all must close all SSE streams")
        .unwrap();
    assert!(sse2_body.contains("session_locked"));
    assert_eq!(sess.get("/api/overview").send().await.unwrap().status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(sess2.get("/api/overview").send().await.unwrap().status(), reqwest::StatusCode::UNAUTHORIZED);

    web_srv.abort();
    ssh_srv.abort();
}

#[tokio::test]
async fn test_multi_tenant_exclude_subdirs_skips_backup_scripts_and_preview() {
    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    let local_dir = tmp.path().join("backups");
    let cfg_path = tmp.path().join("config.toml");

    let now = Utc::now().timestamp() as u64;
    // Active tenants that MUST be backed up (and run .sh)
    write_file_with_mtime(&remote_root.join("home/data/backup/tenant_a/a.sql.gz"), b"TENANT-A-DATA", now - 30);
    write_file_with_mtime(&remote_root.join("home/data/backup/tenant_a/backup.sh"), b"#!/bin/sh\necho ok\n", now - 30);
    write_file_with_mtime(&remote_root.join("home/data/backup/tenant_b/b.sql.gz"), b"TENANT-B-DATA", now - 20);
    write_file_with_mtime(&remote_root.join("home/data/backup/tenant_b/backup.sh"), b"#!/bin/sh\necho ok\n", now - 20);
    write_file_with_mtime(&remote_root.join("home/data/backup/region_cn/prod/prod.sql.gz"), b"CN-PROD-DATA", now - 10);

    // Ignored folders (exact name, glob, and nested relative path) that MUST be skipped for BOTH files & .sh scripts!
    write_file_with_mtime(&remote_root.join("home/data/backup/demo/demo.sql.gz"), b"IGNORED-DEMO", now - 5);
    write_file_with_mtime(&remote_root.join("home/data/backup/demo/sub/deep.sql.gz"), b"IGNORED-DEMO-DEEP", now - 5);
    write_file_with_mtime(&remote_root.join("home/data/backup/demo/backup.sh"), b"#!/bin/sh\necho demo\n", now - 5);
    write_file_with_mtime(&remote_root.join("home/data/backup/tmp_sandbox/tmp.sql.gz"), b"IGNORED-TMP", now - 5);
    write_file_with_mtime(&remote_root.join("home/data/backup/tmp_sandbox/backup.sh"), b"#!/bin/sh\necho tmp\n", now - 5);
    write_file_with_mtime(&remote_root.join("home/data/backup/region_cn/staging/stg.sql.gz"), b"IGNORED-STG", now - 5);

    let exec_counter = Arc::new(AtomicUsize::new(0));
    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_counter(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(117),
        0,
        exec_counter.clone(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();
    cfg.security.allow_remote_exec = true;
    cfg.security.allowed_script_prefixes = vec!["/home/data/backup".into()];
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web_srv, shared_cfg, _admin_auth, _security) = spawn_test_web_server(
        cfg_path.clone(),
        cfg.clone(),
        db.clone(),
        secrets.clone(),
        verifier.clone(),
        runner.clone(),
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "page-mt-exdir", TEST_ADMIN_PWD).await;

    let mut job = base_job("mt-exdir-job", ssh_port, local_dir.clone());
    job.source.mode = SourceMode::Directory;
    job.source.remote_path = "/home/data/backup".into();
    job.source.pattern = Some("*.sql.gz".into());
    job.source.latest_per_subdir = 1;
    job.source.max_depth = 4;
    job.pre_exec = PreExecConfig {
        enabled: true,
        mode: PreExecMode::PerSubdirScript,
        trigger: PreExecTrigger::Always,
        script_path: None,
        args: vec![],
        inline_script: None,
        subdir_base_path: None,
        script_name: Some("backup.sh".into()),
        include_subdirs: vec![],
        exclude_subdirs: vec![],
        continue_on_error: true,
        run_in_script_dir: true,
        timeout_secs: 60,
        wait_after_secs: 0,
    };

    // 1. Traversal entry in exclude_subdirs MUST be rejected with 400
    let mut bad_job = job.clone();
    bad_job.source.exclude_subdirs = vec!["../etc".into()];
    let bad_resp = sess
        .post("/api/jobs")
        .json(&serde_json::to_value(&bad_job).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // 2. Valid multi-tenant exclude_subdirs (with duplicate & extra slashes) saves normalized & deduplicated!
    job.source.exclude_subdirs = vec![
        " /demo/ ".into(),
        "demo".into(),
        "tmp_*".into(),
        "region_cn/staging".into(),
    ];
    let save_403 = sess
        .post("/api/jobs")
        .json(&serde_json::to_value(&job).unwrap())
        .send()
        .await
        .unwrap();
    let save_tok = sess.step_up_from_403(TEST_ADMIN_PWD, save_403).await;
    let save_ok = sess
        .post("/api/jobs")
        .header("X-MavltBackup-StepUp", &save_tok)
        .json(&serde_json::to_value(&job).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(save_ok.status(), reqwest::StatusCode::OK);
    {
        let cur = shared_cfg.read().unwrap();
        assert_eq!(
            cur.jobs[0].source.exclude_subdirs,
            vec!["demo", "tmp_*", "region_cn/staging"]
        );
    }

    // 3. Web remote preview excludes BOTH ignored folders' files AND their per-subdir .sh scripts!
    let preview: serde_json::Value = sess
        .post("/api/jobs/mt-exdir-job/preview-remote")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut prev_files: Vec<String> = preview["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["relative_path"].as_str().unwrap().to_string())
        .collect();
    prev_files.sort();
    assert_eq!(
        prev_files,
        vec![
            "region_cn/prod/prod.sql.gz",
            "tenant_a/a.sql.gz",
            "tenant_b/b.sql.gz",
        ]
    );
    let mut prev_scripts: Vec<String> = preview["tenant_scripts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["subdir_name"].as_str().unwrap().to_string())
        .collect();
    prev_scripts.sort();
    assert_eq!(prev_scripts, vec!["tenant_a", "tenant_b"]);

    // 4. Actual run downloads ONLY non-ignored folders and executes ONLY the 2 non-ignored tenant scripts!
    let saved_cfg = shared_cfg.read().unwrap().clone();
    let saved_job = saved_cfg.jobs[0].clone();
    let res = runner
        .run_job(&saved_cfg, &saved_job, "manual", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(res.status, "success", "err={:?}", res.error_message);
    assert_eq!(res.files_downloaded, 3);
    assert_eq!(
        exec_counter.load(Ordering::SeqCst),
        2,
        "ignored tenant folders must NOT execute their .sh scripts"
    );

    assert_eq!(
        fs::read(local_dir.join("tenant_a/tenant_tenant_a_fresh_1.sql.gz")).unwrap(),
        b"fresh-tenant_a-1"
    );
    assert_eq!(
        fs::read(local_dir.join("tenant_b/tenant_tenant_b_fresh_2.sql.gz")).unwrap(),
        b"fresh-tenant_b-2"
    );
    assert_eq!(fs::read(local_dir.join("region_cn/prod/prod.sql.gz")).unwrap(), b"CN-PROD-DATA");
    assert!(!local_dir.join("demo").exists());
    assert!(!local_dir.join("tmp_sandbox").exists());
    assert!(!local_dir.join("region_cn/staging").exists());
    // Confirm ignored remote tenant folders had ZERO fresh script dumps generated
    assert_eq!(
        fs::read_dir(remote_root.join("home/data/backup/demo"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("_fresh_"))
            .count(),
        0
    );
    assert_eq!(
        fs::read_dir(remote_root.join("home/data/backup/tmp_sandbox"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("_fresh_"))
            .count(),
        0
    );

    web_srv.abort();
    ssh_srv.abort();
}


#[tokio::test]
async fn test_c3_c4_draft_steps_scoped_bounded_read_only_and_lock() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};
    const BROWSE: &str = "/api/servers/browse-remote-draft";
    const TEST: &str = "/api/servers/test-ssh-draft";
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("remote");
    for d in [
        "app/empty",
        "app/unreadable",
        "app/held",
        "app2",
        "log",
        "app/large",
    ] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    for n in 0..201 {
        fs::create_dir(root.join(format!("app/large/{n}"))).unwrap();
    }
    fs::write(root.join("app/only-file"), "test-content").unwrap();
    let (gate, entered) = SftpHoldGate::new("/app/held", Duration::from_secs(10));
    let faults = SftpFaultConfig {
        directory_gate: Some(gate.clone()),
        ..Default::default()
    };
    let commands = Arc::new(AtomicUsize::new(0));
    let (port, ssh_server) = spawn_test_ssh_server_with_faults(
        root.clone(),
        MockAuthPolicy {
            expected_user: "ops-reader".into(),
            expected_password: Some("fixture-only".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(96),
        0,
        commands.clone(),
        faults.clone(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let key = mavltbackup::ssh::client::probe_host_key("127.0.0.1", port, 5, &verifier)
        .await
        .unwrap();
    verifier
        .record_trusted(
            &key.host,
            key.port,
            &key.key_type,
            &key.public_key_b64,
            &key.fingerprint_sha256,
        )
        .unwrap();
    secrets
        .set("reader", &SecretString::new("fixture-only"), true)
        .unwrap();
    db.upsert_secret_binding("reader", "ops", &[format!("127.0.0.1:{port}")])
        .unwrap();
    let mut draft = json!({
        "id":"restricted", "name":"Restricted",
        "ssh":{"host":"127.0.0.1","port":port,"username":"ops-reader","auth_method":"password",
               "password_ref":"vault:reader","host_key_policy":"strict"},
        "capabilities":{"allowed_paths":["/app","/log"]},
        "default_path":"/app"
    });
    let server: ServerConfig = serde_json::from_value(draft.clone()).unwrap();
    draft["config_hash"] = mavltbackup::config::server_config_hash(&server).into();
    cfg.servers.push(server);
    let path = tmp.path().join("c4.toml");
    cfg.save_atomic(&path).unwrap();
    let before = fs::read(&path).unwrap();
    let (base, web, _, _, security) = spawn_test_web_server(
        path.clone(),
        cfg,
        db.clone(),
        secrets.clone(),
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "c4-test-reader", TEST_ADMIN_PWD).await;
    let anonymous = sess
        .client
        .post(format!("{base}{BROWSE}"))
        .header("Origin", &base)
        .header("X-MavltBackup-Token", &sess.csrf)
        .header("X-MavltBackup-Page-Id", &sess.page_id)
        .json(&draft)
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), Http::UNAUTHORIZED);
    let mut invalid = draft.clone();
    invalid["ssh"]["username"] = "other-account".into();
    for route in [TEST, BROWSE] {
        let response = sess.post(route).json(&invalid).send().await.unwrap();
        assert_eq!(response.status(), Http::FORBIDDEN);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "identity_changed");
        assert_eq!(body["steps"][0]["status"], "failed");
        assert!(body["directories"].is_null());
    }
    assert_eq!(faults.auth_count.load(Ordering::SeqCst), 0);
    draft["default_path"] = "/app/unreadable".into();
    let failed = sess.post(TEST).json(&draft).send().await.unwrap();
    assert_eq!(failed.status(), Http::BAD_GATEWAY);
    let failed: Value = failed.json().await.unwrap();
    assert_eq!(failed["steps"][1]["status"], "skipped");
    assert_eq!(failed["steps"][6]["status"], "success");
    assert_eq!(failed["steps"][7]["status"], "success");
    assert_eq!(failed["steps"][8]["error_code"], "default_path_invalid");
    assert!(!failed.to_string().contains("fixture-only"));
    draft["default_path"] = "/app/empty".into();
    let retry = sess.post(TEST).json(&draft).send().await.unwrap();
    assert_eq!(retry.status(), Http::OK);
    // Clearing draft restrictions cannot widen the server's previously approved scope.
    draft["capabilities"]["allowed_paths"] = json!([]);
    let roots: Value = sess
        .post(BROWSE)
        .json(&draft)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(roots["virtual_roots"], true);
    assert_eq!(roots["allowed_roots"], json!(["/app", "/log"]));
    for (requested, parent, len, truncated) in [
        ("/app", Value::Null, 4, false),
        ("/app/empty", json!("/app"), 0, false),
        ("/app/large", json!("/app"), 200, true),
    ] {
        draft["path"] = requested.into();
        let payload: Value = sess
            .post(BROWSE)
            .json(&draft)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(payload["current_path"], requested, "{payload}");
        assert_eq!(payload["parent"], parent);
        assert_eq!(payload["directories"].as_array().unwrap().len(), len);
        assert_eq!(payload["truncated"], truncated);
        assert!(!payload.to_string().contains("only-file"));
    }
    for forbidden in [
        "/app2",
        "/app/only-file",
        "/app/escape",
        "/app/missing",
        "~",
        "/",
        "/app/../app2",
    ] {
        draft["path"] = forbidden.into();
        for route in [BROWSE, "/api/files/list"] {
            let body = if route == BROWSE {
                draft.clone()
            } else {
                json!({"server_id":"restricted","path":forbidden})
            };
            let denied = sess.post(route).json(&body).send().await.unwrap();
            assert_eq!(denied.status(), Http::FORBIDDEN, "{route} {forbidden}");
            let payload: Value = denied.json().await.unwrap();
            assert!(payload.get("entries").is_none() && payload.get("directories").is_none());
        }
    }
    draft["capabilities"]["allowed_paths"] = json!(["/app/escape"]);
    draft["path"] = "".into();
    let escaped = sess.post(BROWSE).json(&draft).send().await.unwrap();
    assert_eq!(escaped.status(), Http::FORBIDDEN);
    draft["capabilities"]["allowed_paths"] = json!(["/app/held"]);
    let pending = tokio::spawn(sess.post(BROWSE).json(&draft).send());
    tokio::time::timeout(Duration::from_secs(3), entered)
        .await
        .unwrap()
        .unwrap();
    security.revoke_all_sessions();
    let cancelled = tokio::time::timeout(Duration::from_secs(2), pending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    gate.release();
    assert_eq!(cancelled.status(), Http::UNAUTHORIZED);
    assert!(!cancelled.text().await.unwrap().contains("directories"));
    assert_eq!(commands.load(Ordering::SeqCst), 0);
    assert_eq!(faults.write_open_count.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(secrets.list_vault_keys().unwrap(), ["reader"]);
    assert_eq!(db.list_known_hosts().unwrap().len(), 1);
    web.abort();
    ssh_server.abort();
}

#[tokio::test]
async fn test_b5_b6_b7_bound_changes_failure_rollback_and_concurrent_server_versions() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("ops.toml");
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    cfg.save_atomic(&path).unwrap();
    let (base, web, config, _, _) = spawn_test_web_server(
        path.clone(),
        cfg,
        db.clone(),
        secrets.clone(),
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let sess = TestWebSession::login(&base, "b567-ops-test", TEST_ADMIN_PWD).await;
    let mut draft = json!({
        "id":"office", "name":"Office",
        "ssh":{"host":"127.0.0.1","port":1,"username":"ops-test","auth_method":"password"},
        "inline_password":"test-only-password"
    });
    let save = |body: &Value| sess.post("/api/servers").json(body);
    assert_eq!(save(&draft).send().await.unwrap().status(), Http::CONFLICT);
    draft["config_hash"] = "new".into();
    // Inherit the fixture's default TOFU policy: an unknown endpoint cannot be saved.
    let rejected = save(&draft).send().await.unwrap();
    assert_eq!(rejected.status(), Http::FORBIDDEN);
    assert_eq!(
        rejected.json::<Value>().await.unwrap()["code"],
        "strict_required"
    );
    draft["ssh"]["host_key_policy"] = "strict".into();
    let accepted = sess.confirmed(save(&draft)).await;
    assert_eq!(accepted.status(), Http::OK);
    let server = config.read().unwrap().servers[0].clone();
    let old_ref = server.ssh.password_ref.as_deref().unwrap();
    let mut edit = serde_json::to_value(&server).unwrap();
    let hash = mavltbackup::config::server_config_hash(&server);
    edit["config_hash"] = hash.clone().into();
    let delete = || sess.delete("/api/servers/office");
    assert_eq!(delete().send().await.unwrap().status(), Http::CONFLICT);
    let target = delete().query(&[("config_hash", &hash)]);
    let proof = sess
        .step_up_from_403(
            TEST_ADMIN_PWD,
            target.try_clone().unwrap().send().await.unwrap(),
        )
        .await;
    let mut other = edit.clone();
    edit["name"] = "First".into();
    other["name"] = "Second".into();
    let (one, two) = tokio::join!(save(&edit).send(), save(&other).send());
    let mut statuses = [one.unwrap().status(), two.unwrap().status()];
    statuses.sort();
    assert_eq!(statuses, [Http::OK, Http::CONFLICT]);
    let stale = target
        .header("X-MavltBackup-StepUp", proof)
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), Http::CONFLICT);
    let current = config.read().unwrap().servers[0].clone();
    let before = fs::read(&path).unwrap();
    let keys = secrets.list_vault_keys().unwrap();
    let bindings = db.list_secret_bindings().unwrap().len();
    let baseline = db.get_schema_meta("approved_config_baseline_json").unwrap();
    let mut change = serde_json::to_value(&current).unwrap();
    change["config_hash"] = mavltbackup::config::server_config_hash(&current).into();
    change["ssh"]["password_ref"] = Value::Null;
    change["inline_password"] = "fresh-test-only".into();
    let conn = rusqlite::Connection::open(tmp.path().join("mavltbackup.db")).unwrap();
    conn.execute_batch("CREATE TRIGGER block_baseline BEFORE UPDATE ON schema_meta
        WHEN NEW.key='approved_config_baseline_json' BEGIN SELECT RAISE(ABORT, 'simulated disk failure'); END;").unwrap();
    assert_eq!(
        sess.confirmed(save(&change)).await.status(),
        Http::INTERNAL_SERVER_ERROR
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(
        db.get_schema_meta("approved_config_baseline_json").unwrap(),
        baseline
    );
    assert_eq!(secrets.list_vault_keys().unwrap(), keys);
    assert_eq!(db.list_secret_bindings().unwrap().len(), bindings);
    assert_eq!(
        secrets.resolve(old_ref).unwrap().expose(),
        "test-only-password"
    );
    assert_eq!(
        config.read().unwrap().servers[0].ssh.password_ref,
        server.ssh.password_ref
    );
    let secret =
        json!({"name":"new-test-key","purpose":"ops","value":"test-value","prefer_vault":true});
    let policy = json!({"allow_remote_delete":true});
    for (route, original, field, altered) in [
        ("/api/secrets", &secret, "value", json!("other")),
        ("/api/secrets", &secret, "prefer_vault", json!(false)),
        (
            "/api/settings/security",
            &policy,
            "allow_remote_exec",
            json!(true),
        ),
    ] {
        let challenge = sess.post(route).json(original).send().await.unwrap();
        let proof = sess.step_up_from_403(TEST_ADMIN_PWD, challenge).await;
        let mut changed = original.clone();
        changed[field] = altered;
        let rejected = sess
            .post(route)
            .header("X-MavltBackup-StepUp", proof)
            .json(&changed)
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), Http::FORBIDDEN);
        assert!(!rejected.text().await.unwrap().contains("test-value"));
    }
    assert_eq!(secrets.list_vault_keys().unwrap(), keys);
    assert!(!config.read().unwrap().security.allow_remote_delete);
    assert!(!config.read().unwrap().security.allow_remote_exec);

    // Two confirmations for the same name must not apply to a later revision,
    // even when the replacement uses the same storage backend and purpose.
    let put = || sess.post("/api/secrets").json(&secret);
    let remove = || sess.delete("/api/secrets/new-test-key");
    assert_eq!(sess.confirmed(put()).await.status(), Http::OK);
    let set_proof = sess.step_up_from_403(TEST_ADMIN_PWD, put().send().await.unwrap()).await;
    let del_proof = sess.step_up_from_403(TEST_ADMIN_PWD, remove().send().await.unwrap()).await;
    let mut replacement = secret.clone();
    replacement["value"] = json!("newer-test-value");
    let updated = sess.confirmed(sess.post("/api/secrets").json(&replacement)).await;
    assert_eq!(updated.status(), Http::OK);
    for (request, token) in [(put(), set_proof), (remove(), del_proof)] {
        let stale = request.header("X-MavltBackup-StepUp", token).send().await.unwrap();
        assert_eq!(stale.status(), Http::FORBIDDEN);
        assert!(!stale.text().await.unwrap().contains("test-value"));
        assert_eq!(secrets.resolve("vault:new-test-key").unwrap().expose(), "newer-test-value");
    }
    web.abort();
}

#[tokio::test]
async fn test_step_up_proof_is_page_scoped_and_only_issues_single_use_grants() {
    use mavltbackup::platform::session_lock::SystemLockEvent;
    use mavltbackup::web::security::STEP_UP_HEADER;
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    async fn denied(request: reqwest::RequestBuilder, status: Http, code: &str) {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), status);
        let reply: Value = response.json().await.unwrap();
        assert_eq!(reply["code"], code);
        for field in ["session_proof", "step_up_token", "step_up_required"] {
            assert!(reply.get(field).is_none());
        }
    }

    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let path = tmp.path().join("proof.toml");
    cfg.save_atomic(&path).unwrap();
    let (base, web, _, store, security) = spawn_test_web_server(
        path,
        cfg,
        db.clone(),
        secrets,
        verifier,
        runner,
        Some(TEST_ADMIN_PWD),
    )
    .await;
    let first = TestWebSession::login(&base, "proof-tab-a", TEST_ADMIN_PWD).await;
    let other = TestWebSession::login(&base, "proof-tab-b", TEST_ADMIN_PWD).await;
    let before = fs::read(store.auth_path()).unwrap();
    let password = |page: &TestWebSession, pwd: &str| {
        page.post("/api/auth/step-up").json(&json!({
            "method":"password", "password":pwd, "remember_session":true,
            "action":"security.policy", "target":"global"
        }))
    };
    let reuse = |page: &TestWebSession, proof: &str| {
        page.post("/api/auth/step-up").json(&json!({
            "method":"session", "session_proof":proof, "action":"files.upload",
            "target":"demo:/inbox/a", "change_digest":"exact-bytes"
        }))
    };
    denied(
        password(&first, "wrong"),
        Http::UNAUTHORIZED,
        "password_invalid",
    )
    .await;
    let missing = first.post("/api/auth/step-up").json(&json!({
        "method":"session", "action":"files.upload", "target":"demo:/inbox/a"
    }));
    denied(missing, Http::FORBIDDEN, "session_proof_invalid").await;
    denied(
        reuse(&first, &first.token),
        Http::FORBIDDEN,
        "session_proof_invalid",
    )
    .await;
    let initial: Value = password(&first, TEST_ADMIN_PWD)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proof = initial["session_proof"].as_str().unwrap();
    let token = initial["step_up_token"].as_str().unwrap();
    assert_eq!(proof.len(), 64);
    assert_ne!(proof, token);
    assert_ne!(proof, first.token);
    for request in [
        reuse(&other, proof),
        reuse(&first, token),
        reuse(&first, ""),
    ] {
        denied(request, Http::FORBIDDEN, "session_proof_invalid").await;
    }

    let ping: Value = first
        .get("/api/auth/ping")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = ping["session_id"].as_str().unwrap();
    let consume = |token: &str, action: &str, target: &str, digest: Option<&str>| {
        let mut headers = HeaderMap::new();
        headers.insert(STEP_UP_HEADER, token.parse().unwrap());
        security.consume_step_up_bound(sid, &headers, action, target, digest)
    };
    assert!(consume(proof, "security.policy", "global", None).is_err());
    assert!(consume(token, "security.policy", "global", None).is_ok());
    assert!(consume(token, "security.policy", "global", None).is_err());
    for (action, target, digest, valid) in [
        ("files.delete", "demo:/inbox/a", "exact-bytes", false),
        ("files.upload", "demo:/inbox/b", "exact-bytes", false),
        ("files.upload", "demo:/inbox/a", "changed", false),
        ("files.upload", "demo:/inbox/a", "exact-bytes", true),
    ] {
        let grant: Value = reuse(&first, proof)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(grant.get("session_proof").is_none());
        let next = grant["step_up_token"].as_str().unwrap();
        assert_ne!(next, token);
        assert_eq!(consume(next, action, target, Some(digest)).is_ok(), valid);
        assert!(consume(next, "files.upload", "demo:/inbox/a", Some("exact-bytes")).is_err());
    }
    assert_eq!(
        first
            .post("/api/auth/logout")
            .send()
            .await
            .unwrap()
            .status(),
        Http::OK
    );
    denied(
        reuse(&first, proof),
        Http::UNAUTHORIZED,
        "session_invalidated",
    )
    .await;
    let fresh = TestWebSession::login(&base, "proof-tab-a", TEST_ADMIN_PWD).await;
    denied(
        reuse(&fresh, proof),
        Http::FORBIDDEN,
        "session_proof_invalid",
    )
    .await;
    let renewed: Value = password(&fresh, TEST_ADMIN_PWD)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let renewed_proof = renewed["session_proof"].as_str().unwrap();
    assert_ne!(proof, renewed_proof);
    assert_eq!(
        security.handle_system_lock_event(SystemLockEvent::ScreenLocked),
        2
    );
    denied(
        reuse(&fresh, renewed_proof),
        Http::UNAUTHORIZED,
        "session_invalidated",
    )
    .await;
    assert_eq!(fs::read(store.auth_path()).unwrap(), before);
    let audit = db.list_audit_logs(100).unwrap();
    for outcome in ["success", "denied"] {
        assert!(audit.iter().any(|r| r.auth_method == "session"
            && r.action == "admin.step_up"
            && r.result == outcome));
    }
    let audit = serde_json::to_string(&audit).unwrap();
    for secret in [proof, renewed_proof, token, TEST_ADMIN_PWD] {
        assert!(!audit.contains(secret));
    }
    web.abort();
}

#[tokio::test]
async fn test_reauth_errors_distinguish_wrong_password_throttling_and_revoked_session() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let path = tmp.path().join("reauth.toml");
    cfg.save_atomic(&path).unwrap();
    let (base, web, _, store, security) = spawn_test_web_server(
        path, cfg, db, secrets, verifier, runner, Some(TEST_ADMIN_PWD),
    ).await;
    let sess = TestWebSession::login(&base, "reauth-page", TEST_ADMIN_PWD).await;
    let before = fs::read(store.auth_path()).unwrap();
    let change = |current: &str, new: &str| {
        sess.post("/api/auth/change-password")
            .json(&json!({"current_password": current, "new_password": new}))
    };
    let verify = |password: &str| {
        sess.post("/api/auth/step-up").json(&json!({
            "action": "security.policy", "target": "global", "password": password
        }))
    };
    let ping = || sess.get("/api/auth/ping").header("X-MavltBackup-Background", "1");
    let first: Value = ping().send().await.unwrap().json().await.unwrap();
    assert!(first["session_id"].is_string());

    for request in [change("wrong", "NewPassword#2026"), verify("wrong")] {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), Http::UNAUTHORIZED);
        let error: Value = response.json().await.unwrap();
        assert_eq!(error["code"], "password_invalid");
        assert!(error.get("step_up_token").is_none());
        let still_active: Value = ping().send().await.unwrap().json().await.unwrap();
        assert_eq!(still_active, first);
    }
    let legacy = verify(TEST_ADMIN_PWD).send().await.unwrap();
    assert_eq!(legacy.status(), Http::OK);
    assert!(legacy.json::<Value>().await.unwrap().get("session_proof").is_none());
    for invalid in ["short", TEST_ADMIN_PWD] {
        let response = change(TEST_ADMIN_PWD, invalid).send().await.unwrap();
        assert_eq!(response.status(), Http::BAD_REQUEST);
        assert_eq!(response.json::<Value>().await.unwrap()["code"], "new_password_invalid");
    }

    // Reusing an approved proof must not reset failures or bypass an active lockout.
    let approval: Value = sess.post("/api/auth/step-up").json(&json!({
        "action":"security.policy", "target":"global", "method":"password",
        "password":TEST_ADMIN_PWD, "remember_session":true
    })).send().await.unwrap().json().await.unwrap();
    let reuse = || sess.post("/api/auth/step-up").json(&json!({
        "action":"security.policy", "target":"global", "method":"session",
        "session_proof":approval["session_proof"]
    }));
    for failure in 1..=5 {
        assert_eq!(verify("wrong").send().await.unwrap().status(), Http::UNAUTHORIZED);
        if failure == 4 {
            assert_eq!(reuse().send().await.unwrap().status(), Http::OK);
        }
    }
    let attempts = || [verify(TEST_ADMIN_PWD), change(TEST_ADMIN_PWD, "NewPassword#2026"), reuse()];
    for request in attempts() {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), Http::TOO_MANY_REQUESTS);
        assert_eq!(response.json::<Value>().await.unwrap()["code"], "rate_limited");
    }
    assert_eq!(security.active_session_count(), 1);
    assert_eq!(sess.post("/api/auth/logout").send().await.unwrap().status(), Http::OK);
    for request in attempts() {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), Http::UNAUTHORIZED);
        assert_eq!(response.json::<Value>().await.unwrap()["code"], "session_invalidated");
    }
    assert_eq!(security.active_session_count(), 0);
    assert_eq!(fs::read(store.auth_path()).unwrap(), before);
    web.abort();
}

#[tokio::test]
async fn test_b8_screen_lock_during_password_step_up_rejects_late_approval() {
    use mavltbackup::platform::session_lock::SystemLockEvent;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let path = tmp.path().join("lock-test.toml");
    cfg.save_atomic(&path).unwrap();
    let (base, web, _, _, security) = spawn_test_web_server(
        path, cfg, db, secrets, verifier, runner, Some(TEST_ADMIN_PWD),
    ).await;
    let sess = TestWebSession::login(&base, "locked-tab", TEST_ADMIN_PWD).await;
    // The handler reads JSON only after the session middleware accepts headers.
    // Pause at that point without relying on how long a password check takes.
    let addr = base.strip_prefix("http://").unwrap();
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    let body = serde_json::json!({
        "method":"password", "password":TEST_ADMIN_PWD, "remember_session":true,
        "action":"security.policy", "target":"global"
    }).to_string();
    let headers = format!(
        "POST /api/auth/step-up HTTP/1.1\r\nHost: {addr}\r\nOrigin: {base}\r\n\
         Authorization: Bearer {}\r\nX-MavltBackup-Token: {}\r\nX-MavltBackup-Page-Id: {}\r\n\
         Expect: 100-continue\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        sess.token, sess.csrf, sess.page_id, body.len()
    );
    socket.write_all(headers.as_bytes()).await.unwrap();
    let mut interim = [0u8; 25];
    tokio::time::timeout(Duration::from_secs(5), socket.read_exact(&mut interim))
        .await.unwrap().unwrap();
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    assert_eq!(security.handle_system_lock_event(SystemLockEvent::ScreenLocked), 1);
    socket.write_all(body.as_bytes()).await.unwrap();
    let mut reply = String::new();
    tokio::time::timeout(Duration::from_secs(10), socket.read_to_string(&mut reply))
        .await.unwrap().unwrap();
    assert!(reply.starts_with("HTTP/1.1 401 "));
    assert!(reply.contains("session_invalidated"));
    assert!(!reply.contains("step_up_token"));
    assert!(!reply.contains("session_proof"));
    assert_eq!(security.active_session_count(), 0);
    web.abort();
}

#[tokio::test]
async fn test_humane_security_controls_ssh_key_bind_and_idle_timeout() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    let cfg_path = tmp.path().join("humane.toml");
    cfg.save_atomic(&cfg_path).unwrap();
    let (base, web, _, _, security) = spawn_test_web_server(
        cfg_path.clone(), cfg, db.clone(), secrets, verifier, runner, Some(TEST_ADMIN_PWD),
    ).await;
    let sess = TestWebSession::login(&base, "humane-page", TEST_ADMIN_PWD).await;

    // 1. Dynamic idle timeout: GET exposes current value; lengthening requires step-up, shortening succeeds directly
    let cur: Value = sess.get("/api/settings/security").send().await.unwrap().json().await.unwrap();
    assert!(cur["idle_timeout_secs"].as_u64().unwrap() >= 60);

    let r_unauth = sess.post("/api/settings/security")
        .json(&json!({ "idle_timeout_secs": 3600 }))
        .send().await.unwrap();
    assert_eq!(r_unauth.status(), Http::FORBIDDEN, "lengthening idle timeout must require step-up");

    let r_len = sess.confirmed(
        sess.post("/api/settings/security").json(&json!({ "idle_timeout_secs": 3600 }))
    ).await;
    assert_eq!(r_len.status(), Http::OK);
    let len_body: Value = r_len.json().await.unwrap();
    assert_eq!(len_body["idle_timeout_secs"], 3600);
    assert_eq!(security.idle_timeout_secs(), 3600);

    let r_short = sess.post("/api/settings/security")
        .json(&json!({ "idle_timeout_secs": 600 }))
        .send().await.unwrap();
    assert_eq!(r_short.status(), Http::OK, "tightening idle timeout should not require step-up");
    assert_eq!(security.idle_timeout_secs(), 600);

    // 2. Web SSH key binding & revocation
    let key_file = tmp.path().join("test_ops_ed25519");
    fs::write(&key_file, b"-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n").unwrap();
    let missing_file = tmp.path().join("does_not_exist");

    let r_missing = sess.post("/api/system/ssh-keys/bind")
        .json(&json!({ "key_path": missing_file.to_str().unwrap(), "purpose": "ops" }))
        .send().await.unwrap();
    assert_eq!(r_missing.status(), Http::BAD_REQUEST);

    let r_need_su = sess.post("/api/system/ssh-keys/bind")
        .json(&json!({ "key_path": key_file.to_str().unwrap(), "purpose": "ops" }))
        .send().await.unwrap();
    assert_eq!(r_need_su.status(), Http::FORBIDDEN, "binding SSH key from Web must require step-up");

    let r_bound = sess.confirmed(
        sess.post("/api/system/ssh-keys/bind")
            .json(&json!({ "key_path": key_file.to_str().unwrap(), "purpose": "ops" }))
    ).await;
    assert_eq!(r_bound.status(), Http::OK);
    let listed: Value = sess.get("/api/system/ssh-keys").send().await.unwrap().json().await.unwrap();
    let keys = listed["keys"].as_array().unwrap();
    assert!(
        keys.iter().any(|k| k["name"] == "test_ops_ed25519" && k["bound"] == true && k["purpose"] == "ops"),
        "bound custom SSH key should appear in /api/system/ssh-keys"
    );

    let r_revoke = sess.confirmed(
        sess.delete("/api/system/ssh-keys/bind")
            .json(&json!({ "key_path": key_file.to_str().unwrap() }))
    ).await;
    assert_eq!(r_revoke.status(), Http::OK);
    assert!(db.list_ssh_key_bindings().unwrap().is_empty());

    web.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn test_sftp_safety_no_clobber_and_symlink_escape_blocked() {
    use reqwest::StatusCode as Http;
    use serde_json::{json, Value};

    let tmp = TempDir::new().unwrap();
    let remote_root = tmp.path().join("remote");
    fs::create_dir_all(remote_root.join("ops/sub")).unwrap();
    fs::create_dir_all(remote_root.join("secret")).unwrap();
    fs::write(remote_root.join("ops/a.txt"), b"alpha").unwrap();
    fs::write(remote_root.join("ops/b.txt"), b"beta").unwrap();
    fs::write(remote_root.join("ops/sub/a.txt"), b"existing-in-sub").unwrap();
    fs::write(remote_root.join("secret/outside.txt"), b"TOP-SECRET").unwrap();
    std::os::unix::fs::symlink(
        remote_root.join("secret/outside.txt"),
        remote_root.join("ops/escape_link"),
    )
    .unwrap();

    let host_key = deterministic_ed25519(93);
    let (ssh_port, ssh_srv) = spawn_test_ssh_server_with_faults(
        remote_root.clone(),
        MockAuthPolicy {
            expected_user: "ops".into(),
            expected_password: Some("ops-pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        host_key.clone(),
        0,
        Arc::new(AtomicUsize::new(0)),
        SftpFaultConfig::default(),
    )
    .await;

    let (mut cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ops-pass-sec", &SecretString::new("ops-pass"), true).unwrap();
    db.upsert_secret_binding("ops-pass-sec", "ops", &["127.0.0.1".into()]).unwrap();

    cfg.servers.push(ServerConfig {
        id: "srv-safe".into(),
        name: "Safe SFTP Host".into(),
        group: None,
        tags: vec![],
        notes: None,
        default_path: Some("/ops".into()),
        ssh: SshConfig {
            host: "127.0.0.1".into(),
            port: ssh_port,
            username: "ops".into(),
            auth_method: AuthMethod::Password,
            private_key_path: None,
            passphrase_ref: None,
            password_ref: Some("vault:ops-pass-sec".into()),
            host_key_policy: Some(HostKeyPolicy::Tofu),
            connect_timeout_secs: 15,
            io_timeout_secs: 30,
            keepalive_interval_secs: 0,
            jump_host: None,
        },
        capabilities: ServerCapabilities {
            allow_diagnostics: false,
            allow_file_write: true,
            allow_file_delete: false,
            allow_remote_exec: false,
            allowed_paths: vec!["/ops".into()],
        },
    });
    let cfg_path = tmp.path().join("safe.toml");
    cfg.save_atomic(&cfg_path).unwrap();

    let (base, web, _, _, _) = spawn_test_web_server(
        cfg_path, cfg, db, secrets, verifier, runner, Some(TEST_ADMIN_PWD),
    ).await;
    let sess = TestWebSession::login(&base, "safe-page", TEST_ADMIN_PWD).await;

    // 1. Symlink inside /ops pointing outside allowed_paths (/secret/outside.txt) MUST be blocked on read & write!
    let r_read = sess.post("/api/files/read")
        .json(&json!({ "server_id": "srv-safe", "path": "/ops/escape_link" }))
        .send().await.unwrap();
    assert_eq!(r_read.status(), Http::FORBIDDEN, "symlink escaping allowed_paths must be rejected on read");

    let r_write = sess.confirmed(
        sess.post("/api/files/write")
            .json(&json!({ "server_id": "srv-safe", "path": "/ops/escape_link", "content": "pwned" }))
    ).await;
    assert_eq!(r_write.status(), Http::FORBIDDEN, "symlink escaping allowed_paths must be rejected on write");
    assert_eq!(fs::read(remote_root.join("secret/outside.txt")).unwrap(), b"TOP-SECRET");

    // 2. Rename must NOT silently overwrite an existing destination file!
    let r_ren = sess.post("/api/files/rename")
        .json(&json!({ "server_id": "srv-safe", "old_path": "/ops/a.txt", "new_path": "/ops/b.txt" }))
        .send().await.unwrap();
    assert_eq!(r_ren.status(), Http::BAD_REQUEST, "rename must refuse overwriting existing file");
    assert_eq!(fs::read(remote_root.join("ops/a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(remote_root.join("ops/b.txt")).unwrap(), b"beta");

    // 3. Move must NOT silently overwrite an existing item in destination dir!
    let r_mv = sess.post("/api/files/move")
        .json(&json!({ "server_id": "srv-safe", "sources": ["/ops/a.txt"], "dest_dir": "/ops/sub" }))
        .send().await.unwrap();
    assert_eq!(r_mv.status(), Http::OK);
    let mv_body: Value = r_mv.json().await.unwrap();
    assert_eq!(mv_body["succeeded"].as_array().unwrap().len(), 0);
    assert_eq!(mv_body["failed"].as_array().unwrap().len(), 1);
    assert_eq!(fs::read(remote_root.join("ops/sub/a.txt")).unwrap(), b"existing-in-sub");
    assert_eq!(fs::read(remote_root.join("ops/a.txt")).unwrap(), b"alpha");

    web.abort();
    ssh_srv.abort();
}
