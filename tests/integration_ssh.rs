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
use std::sync::atomic::{AtomicUsize, Ordering};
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

#[derive(Clone)]
struct TestSshServer {
    root_dir: PathBuf,
    auth: MockAuthPolicy,
    exec_counter: Arc<AtomicUsize>,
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
        }
    }
}

struct TestSshHandler {
    root_dir: PathBuf,
    auth: MockAuthPolicy,
    clients: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    exec_channels: HashMap<ChannelId, (String, Vec<u8>)>,
    exec_counter: Arc<AtomicUsize>,
}

impl russh::server::Handler for TestSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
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
            } else if cmd.contains("docker ps -a") {
                let _ = session.data(channel, b"NAMES\tIMAGE\tSTATUS\napp-web\tnginx:latest\tUp 5 days\n".to_vec());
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
            let sftp = LocalFsSftpHandler::new(self.root_dir.clone());
            session.channel_success(channel_id)?;
            tokio::spawn(async move {
                russh_sftp::server::run(channel.into_stream(), sftp).await;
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
    open_files: HashMap<String, PathBuf>,
}

impl LocalFsSftpHandler {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_handle: 1,
            dir_reads: HashMap::new(),
            open_files: HashMap::new(),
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
        let mode = if meta.is_dir() { 0o040755 } else { 0o100644 };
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
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let normalized = if path == "." || path.is_empty() {
            "/".to_string()
        } else {
            path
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
            if let Some(parent) = local.parent() {
                fs::create_dir_all(parent).map_err(|_| StatusCode::Failure)?;
            }
            if pflags.contains(OpenFlags::TRUNCATE) || !local.exists() {
                fs::write(&local, b"").map_err(|_| StatusCode::Failure)?;
            }
        } else if !local.is_file() {
            return Err(StatusCode::NoSuchFile);
        }
        let h = format!("file:{}", self.next_handle);
        self.next_handle += 1;
        self.open_files.insert(h.clone(), local);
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
        let path = self.open_files.get(&key).ok_or(StatusCode::NoSuchFile)?;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)
            .map_err(|_| StatusCode::Failure)?;
        f.seek(SeekFrom::Start(offset)).map_err(|_| StatusCode::Failure)?;
        f.write_all(&data).map_err(|_| StatusCode::Failure)?;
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
        let old_local = self.map_path(&oldpath);
        let new_local = self.map_path(&newpath);
        fs::rename(&old_local, &new_local).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let local = self.map_path(&path);
        if !local.exists() {
            return Err(StatusCode::NoSuchFile);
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
        let path = self.open_files.get(&key).ok_or(StatusCode::NoSuchFile)?;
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
        let path = self.open_files.get(&key).ok_or(StatusCode::NoSuchFile)?;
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
        self.open_files.remove(&key);
        self.dir_reads.remove(&key);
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

async fn spawn_test_ssh_server_with_counter(
    root_dir: PathBuf,
    auth: MockAuthPolicy,
    host_key: PrivateKey,
    bind_port: u16,
    exec_counter: Arc<AtomicUsize>,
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
    };
    let handle = tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });
    (port, handle)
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

fn build_test_harness(tmp: &Path) -> (AppConfig, Arc<Database>, SecretStore, HostKeyVerifier, JobRunner) {
    let db = Arc::new(Database::open(&tmp.join("mavltbackup.db")).unwrap());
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

    let (cfg, _db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("target-pass", &SecretString::new("TargetPass!"), true)
        .unwrap();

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

    // Pre-seed interrupted 100 KiB partial download + matching .part.meta sidecar
    let prefix_len = 100 * 1024usize;
    fs::write(local_dir.join(".dump.bin.mavltbackup.part"), &full_data[..prefix_len]).unwrap();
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

    let (port, srv) = spawn_test_ssh_server(
        remote_root,
        MockAuthPolicy {
            expected_user: "backup-ro".into(),
            expected_password: Some("pass".into()),
            expected_pubkey_openssh: None,
            allow_direct_tcpip: false,
        },
        deterministic_ed25519(5),
        0,
    )
    .await;

    let (cfg, db, secrets, _verifier, runner) = build_test_harness(tmp.path());
    secrets.set("ssh-pass", &SecretString::new("pass"), true).unwrap();

    let mut job = base_job("resume-test", port, local_dir.clone());
    job.source.mode = SourceMode::SingleFile;
    job.source.remote_path = "/big/dump.bin".into();
    job.source.pattern = None;

    let summary = runner
        .run_job(&cfg, &job, "manual", CancellationToken::new())
        .await
        .unwrap();

    assert_eq!(summary.status, "success");
    // Only the remaining 156 KiB was transferred over the wire!
    assert_eq!(summary.bytes_downloaded, (full_data.len() - prefix_len) as u64);

    let final_file = local_dir.join("dump.bin");
    assert_eq!(fs::read(&final_file).unwrap(), full_data);
    // Temp files cleaned up after atomic rename
    assert!(!local_dir.join(".dump.bin.mavltbackup.part").exists());
    assert!(!local_dir.join(".dump.bin.mavltbackup.part.meta").exists());

    // Final SHA-256 in ledger must match full 256 KiB payload!
    let expected_sha = hex::encode(Sha256::digest(&full_data));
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
    cfg.notifications.push(NotificationConfig {
        name: "local-test".into(),
        enabled: true,
        kind: NotificationKind::Generic,
        url: format!("http://127.0.0.1:{hook_port}/hook"),
        secret_ref: Some("vault:hook-sec".into()),
        on_failure: true,
        on_recovery: true,
        on_success: false,
        on_retention_error: true,
        timeout_secs: 5,
        custom_headers: Default::default(),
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

    // 3. Fast-forward 10 days -> retention keeps min_keep_count=1 and deletes 2 expired files!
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

    let notifier = Notifier::new(secrets.clone()).unwrap();
    let (reload_tx, _reload_rx) = tokio::sync::watch::channel(0u64);
    let shutdown = CancellationToken::new();

    let state = mavltbackup::web::WebState {
        config_path: cfg_path.clone(),
        config: Arc::new(std::sync::RwLock::new(cfg)),
        db,
        runner,
        secrets,
        verifier,
        notifier,
        reload_tx,
        shutdown: shutdown.clone(),
        auth_token: Some(SecretString::new("top-secret-console-token")),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = mavltbackup::web::build_router(state);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");

    // Embedded HTML UI loads cleanly offline
    let html = client.get(&base).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("MavltBackup"));

    // API rejects missing token
    let unauth = client
        .get(format!("{base}/api/overview"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // API accepts valid Bearer token
    let ok = client
        .get(format!("{base}/api/overview"))
        .bearer_auth("top-secret-console-token")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = ok.json().await.unwrap();
    assert_eq!(body["auth_enabled"], true);

    // Store secret via write-only API and verify it works
    let sec_resp = client
        .post(format!("{base}/api/secrets"))
        .bearer_auth("top-secret-console-token")
        .json(&serde_json::json!({
            "name": "web-stored-pass",
            "value": "PassFromWeb!",
            "prefer_vault": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sec_resp.status(), reqwest::StatusCode::OK);
    let sec_json: serde_json::Value = sec_resp.json().await.unwrap();
    assert_eq!(sec_json["reference"], "vault:web-stored-pass");

    // List vault secrets (returns key names only, never values!)
    let list_sec: serde_json::Value = client
        .get(format!("{base}/api/secrets"))
        .bearer_auth("top-secret-console-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_sec["vault_keys"], serde_json::json!(["web-stored-pass"]));
    assert!(!list_sec.to_string().contains("PassFromWeb!"));

    // Upsert & delete webhook notification channel via API
    let hook_upsert = client
        .post(format!("{base}/api/notifications"))
        .bearer_auth("top-secret-console-token")
        .json(&serde_json::json!({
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
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(hook_upsert.status(), reqwest::StatusCode::OK);

    let hooks: serde_json::Value = client
        .get(format!("{base}/api/notifications"))
        .bearer_auth("top-secret-console-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hooks.as_array().unwrap().len(), 1);

    let del_hook = client
        .delete(format!("{base}/api/notifications/ops-feishu"))
        .bearer_auth("top-secret-console-token")
        .send()
        .await
        .unwrap();
    assert_eq!(del_hook.status(), reqwest::StatusCode::OK);

    let del_sec = client
        .delete(format!("{base}/api/secrets/web-stored-pass"))
        .bearer_auth("top-secret-console-token")
        .send()
        .await
        .unwrap();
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

    let notifier = Notifier::new(secrets.clone()).unwrap();
    let (reload_tx, _reload_rx) = tokio::sync::watch::channel(0u64);
    let shutdown = CancellationToken::new();

    // Loopback mode without Bearer token (browser console default)
    let state = mavltbackup::web::WebState {
        config_path: cfg_path,
        config: Arc::new(std::sync::RwLock::new(cfg)),
        db,
        runner,
        secrets,
        verifier,
        notifier,
        reload_tx,
        shutdown,
        auth_token: None,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = mavltbackup::web::build_router(state);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");

    // 1. Verify strict CSP & security headers + CSRF meta injection on index.html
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
        "/assets/js/ui/dropdown.js",
        "/assets/js/views/editor.js",
    ] {
        let r = client.get(format!("{base}{asset}")).send().await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK, "asset failed: {asset}");
    }

    // 3. DNS Rebinding defense: reject forged external Host header
    let dns_rebind = client
        .get(format!("{base}/api/overview"))
        .header("Host", format!("evil.attacker.com:{port}"))
        .send()
        .await
        .unwrap();
    assert_eq!(dns_rebind.status(), reqwest::StatusCode::FORBIDDEN);

    // 4. Cross-site browser defense: reject Sec-Fetch-Site: cross-site and bad Origin
    let xsite = client
        .get(format!("{base}/api/overview"))
        .header("Sec-Fetch-Site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(xsite.status(), reqwest::StatusCode::FORBIDDEN);

    let bad_origin = client
        .post(format!("{base}/api/secrets"))
        .header("Origin", "https://evil.example")
        .header("X-MavltBackup-Token", csrf_token)
        .json(&serde_json::json!({ "name": "x", "value": "y", "prefer_vault": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // 5. CSRF defense: mutating request WITHOUT X-MavltBackup-Token must be blocked
    let no_csrf = client
        .post(format!("{base}/api/secrets"))
        .json(&serde_json::json!({ "name": "no-csrf", "value": "val", "prefer_vault": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);

    // 6. Valid CSRF token succeeds
    let with_csrf = client
        .post(format!("{base}/api/secrets"))
        .header("X-MavltBackup-Token", csrf_token)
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
        let r = client
            .post(format!("{base}/api/notifications"))
            .header("X-MavltBackup-Token", csrf_token)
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

    let (cfg, _db, secrets, _verifier, runner) = build_test_harness(tmp.path());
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

    // 1. Scheduled trigger must SKIP manual_only pre_exec
    let sched_run = runner
        .run_job(&cfg, &job, "scheduled", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(sched_run.status, "success");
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

    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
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
    let notifier = Notifier::new(secrets.clone()).unwrap();
    let (reload_tx, _rx) = tokio::sync::watch::channel(0u64);
    let state = mavltbackup::web::WebState {
        config_path: cfg_path,
        config: Arc::new(std::sync::RwLock::new(cfg)),
        db,
        runner,
        secrets,
        verifier,
        notifier,
        reload_tx,
        shutdown: CancellationToken::new(),
        auth_token: Some(SecretString::new("browse-tok")),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_port = listener.local_addr().unwrap().port();
    let web_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, mavltbackup::web::build_router(state)).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{web_port}");
    let browse_resp: serde_json::Value = client
        .post(format!("{base}/api/browse-remote-draft"))
        .bearer_auth("browse-tok")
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

    let ns_upd: serde_json::Value = client
        .post(format!("{base}/api/settings/notifications"))
        .bearer_auth("browse-tok")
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

    let (cfg, db, secrets, verifier, runner) = build_test_harness(tmp.path());
    secrets
        .set("ops-srv-pass", &SecretString::new("ops-secret"), true)
        .unwrap();

    let cfg_path = tmp.path().join("ops_cfg.toml");
    cfg.save_atomic(&cfg_path).unwrap();
    let notifier = Notifier::new(secrets.clone()).unwrap();
    let (reload_tx, _rx) = tokio::sync::watch::channel(0u64);
    let state = mavltbackup::web::WebState {
        config_path: cfg_path,
        config: Arc::new(std::sync::RwLock::new(cfg)),
        db,
        runner,
        secrets,
        verifier,
        notifier,
        reload_tx,
        shutdown: CancellationToken::new(),
        auth_token: Some(SecretString::new("ops-tok")),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_port = listener.local_addr().unwrap().port();
    let web_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, mavltbackup::web::build_router(state)).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{web_port}");

    // 1. Embedded frontend assets for Servers & File Manager views serve 200 OK
    for asset in ["/assets/js/views/servers.js", "/assets/js/views/files.js"] {
        let r = client.get(format!("{base}{asset}")).send().await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK, "missing asset {asset}");
    }

    // 2. Create managed server via POST /api/servers
    let srv_payload = serde_json::json!({
        "id": "prod-ops-01",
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
            "host_key_policy": "tofu"
        }
    });
    let save_r = client
        .post(format!("{base}/api/servers"))
        .bearer_auth("ops-tok")
        .json(&srv_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(save_r.status(), reqwest::StatusCode::OK);

    // 3. List servers returns managed server
    let list_r: serde_json::Value = client
        .get(format!("{base}/api/servers"))
        .bearer_auth("ops-tok")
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
    let metrics_r: serde_json::Value = client
        .post(format!("{base}/api/servers/prod-ops-01/metrics"))
        .bearer_auth("ops-tok")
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
    let diag_ok: serde_json::Value = client
        .post(format!("{base}/api/servers/prod-ops-01/diagnose"))
        .bearer_auth("ops-tok")
        .json(&serde_json::json!({ "action": "docker_ps" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(diag_ok["exit_code"], 0);
    assert!(diag_ok["stdout"].as_str().unwrap().contains("app-web"));

    let diag_blocked = client
        .post(format!("{base}/api/servers/prod-ops-01/diagnose"))
        .bearer_auth("ops-tok")
        .json(&serde_json::json!({ "action": "custom", "custom_cmd": "rm -rf /" }))
        .send()
        .await
        .unwrap();
    assert_eq!(diag_blocked.status(), reqwest::StatusCode::FORBIDDEN);

    // 6. Visual SFTP File Manager E2E: mkdir -> write -> list -> read -> chmod -> rename -> upload -> download -> run-script -> guard -> delete
    let mkdir_r = client
        .post(format!("{base}/api/files/mkdir"))
        .bearer_auth("ops-tok")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "parent_path": "/", "name": "ops_demo" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mkdir_r.status(), reqwest::StatusCode::OK);

    let write_r = client
        .post(format!("{base}/api/files/write"))
        .bearer_auth("ops-tok")
        .json(&serde_json::json!({
            "server_id": "prod-ops-01",
            "path": "/ops_demo/hello.sh",
            "content": "#!/bin/bash\necho hello-mavlt\n",
            "make_executable": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(write_r.status(), reqwest::StatusCode::OK);

    let read_r: serde_json::Value = client
        .post(format!("{base}/api/files/read"))
        .bearer_auth("ops-tok")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/hello.sh" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(read_r["content"].as_str().unwrap().contains("hello-mavlt"));
    assert_eq!(read_r["is_binary"], false);

    let chmod_r: serde_json::Value = client
        .post(format!("{base}/api/files/chmod"))
        .bearer_auth("ops-tok")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/hello.sh", "mode": "0750" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chmod_r["mode_octal"], "0750");

    let rename_r = client
        .post(format!("{base}/api/files/rename"))
        .bearer_auth("ops-tok")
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
    let up_r: serde_json::Value = client
        .post(format!(
            "{base}/api/files/upload?server_id=prod-ops-01&dir=%2Fops_demo&filename=uploaded.bin"
        ))
        .bearer_auth("ops-tok")
        .body(payload_bytes.to_vec())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(up_r["size"], payload_bytes.len());

    let dl_bytes = client
        .post(format!("{base}/api/files/download"))
        .bearer_auth("ops-tok")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/uploaded.bin" }))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(dl_bytes.as_ref(), payload_bytes);

    // Binary detection on read_text_file
    let read_bin: serde_json::Value = client
        .post(format!("{base}/api/files/read"))
        .bearer_auth("ops-tok")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/uploaded.bin" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read_bin["is_binary"], true);

    // Execute remote .sh script and verify password redaction in stdout
    let exec_r: serde_json::Value = client
        .post(format!("{base}/api/files/run-script"))
        .bearer_auth("ops-tok")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo/run_backup.sh" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_r["exit_code"], 0);
    assert!(exec_r["stdout"].as_str().unwrap().contains("-p[REDACTED]"));
    assert!(!exec_r["stdout"].as_str().unwrap().contains("Secret123"));

    // Destructive path guard must block deleting critical system directory /etc
    let bad_del = client
        .post(format!("{base}/api/files/delete"))
        .bearer_auth("ops-tok")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/etc", "recursive": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_del.status(), reqwest::StatusCode::FORBIDDEN);

    // Recursive delete of /ops_demo succeeds and removes directory cleanly
    let del_r: serde_json::Value = client
        .post(format!("{base}/api/files/delete"))
        .bearer_auth("ops-tok")
        .json(&serde_json::json!({ "server_id": "prod-ops-01", "path": "/ops_demo", "recursive": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_r["deleted_count"], 3);
    assert!(!remote_root.join("ops_demo").exists());

    // Delete managed server
    let del_srv = client
        .delete(format!("{base}/api/servers/prod-ops-01"))
        .bearer_auth("ops-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(del_srv.status(), reqwest::StatusCode::OK);

    web_srv.abort();
    ssh_srv.abort();
}

