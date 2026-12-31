//! Pure-Rust RDP connection driver (direct TCP or SSH `direct-tcpip` stream) with TLS certificate
//! fingerprinting/pinning, CredSSP/NLA authentication, DisplayControl, Clipboard, and optional RDPDR drive mapping.

use crate::error::{MavltBackupError, Result};
use crate::rdp::clipboard::{LocalClipboardBuffer, WebClipEvent, WebCliprdrBackend};
use crate::rdp::{
    clamp_desktop_size, normalize_rdp_fingerprint, rdp_cert_sha256, RdpCertInfo, RdpConnectParams,
    RdpTestResult,
};
use ironrdp_cliprdr::CliprdrClient;
use ironrdp_connector::sspi::generator::NetworkRequest;
use ironrdp_connector::{
    AudioPlaybackMode, BitmapConfig, ClientConnector, Config, ConnectionOutcome, ConnectionResult,
    ConnectorError, ConnectorErrorExt as _, ConnectorErrorKind, ConnectorResult, Credentials,
    DesktopSize, ServerName,
};
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_pdu::gcc::{self, ConnectionType, KeyboardType};
use ironrdp_pdu::nego::{FailureCode, SecurityProtocol};
use ironrdp_pdu::rdp::capability_sets::{BitmapCodecs, MajorPlatformType};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_rdpdr::Rdpdr;
use ironrdp_rdpsnd::client::{NoopRdpsndBackend, Rdpsnd};
use ironrdp_tokio::{
    connect_begin, connect_finalize, mark_as_upgraded, NetworkClient, TokioFramed,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{debug, info, warn};

/// No-op network client for NTLM CredSSP authentication (KDC proxy is unused in NTLMv2 mode).
struct NtlmOnlyNetworkClient;

impl NetworkClient for NtlmOnlyNetworkClient {
    async fn send(&mut self, _network_request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        Err(ConnectorError::general(
            "Kerberos KDC proxy is not configured; using NTLMv2 CredSSP authentication",
        ))
    }
}

/// Type-erased async stream so direct TCP and SSH `direct-tcpip` share one unified RDP pipeline.
pub trait AsyncRdpStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> AsyncRdpStream for T {}

pub type BoxedRdpTransport = Box<dyn AsyncRdpStream>;
pub type RdpFramed = TokioFramed<BoxedRdpTransport>;

pub struct EstablishedRdp {
    pub framed: RdpFramed,
    pub connection_result: ConnectionResult,
    pub cert_info: Option<RdpCertInfo>,
    pub clip_rx: mpsc::UnboundedReceiver<WebClipEvent>,
    pub local_clip: LocalClipboardBuffer,
    pub shared_dir_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RdpSecurityMode {
    EnhancedTlsOrNla,
    StandardRdpRc4,
}

enum RdpAttemptError {
    NeedsStandardRdpFallback,
    Fatal(MavltBackupError),
}

pub fn format_negotiated_protocol(proto: SecurityProtocol) -> String {
    if proto.is_standard_rdp_security() {
        "Standard RDP (RC4)".to_string()
    } else if proto.contains(SecurityProtocol::HYBRID_EX) {
        "CredSSP/NLA (HYBRID_EX)".to_string()
    } else if proto.contains(SecurityProtocol::HYBRID) {
        "CredSSP/NLA".to_string()
    } else if proto.contains(SecurityProtocol::SSL) {
        "TLS (SSL)".to_string()
    } else {
        format!("{proto:?}")
    }
}

fn is_standard_rdp_only_negotiation_err(err: &ConnectorError) -> bool {
    if let ConnectorErrorKind::Negotiation(neg) = err.kind() {
        return matches!(
            neg.code(),
            FailureCode::SSL_NOT_ALLOWED_BY_SERVER | FailureCode::SSL_CERT_NOT_ON_SERVER
        );
    }
    let msg = err.to_string();
    msg.contains("server selected STANDARD_RDP_SECURITY")
        || msg.contains("server selected PROTOCOL_RDP")
        || msg.contains("server selected RDP")
}

fn build_connector_config(params: &RdpConnectParams, security_mode: RdpSecurityMode) -> Config {
    let (width, height) = clamp_desktop_size(params.width, params.height);
    let client_name = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "MarkBackup".to_string());
    let truncated_name: String = client_name.chars().take(15).collect();

    let (enable_tls, enable_credssp, enable_standard_rdp_security) = match security_mode {
        RdpSecurityMode::EnhancedTlsOrNla => (true, true, false),
        RdpSecurityMode::StandardRdpRc4 => (false, false, true),
    };

    #[allow(deprecated)]
    Config {
        desktop_size: DesktopSize { width, height },
        monitor_layout: None,
        desktop_scale_factor: 100,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        // Try NLA/CredSSP + TLS first; fall back to Standard RDP Security (RC4) only when
        // the server explicitly refuses TLS and no TLS fingerprint has been pinned.
        enable_tls,
        enable_credssp,
        enable_standard_rdp_security,
        credentials: Credentials::UsernamePassword {
            username: params.username.clone(),
            password: params.password.clone(),
        },
        domain: params
            .domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        client_build: 2600,
        client_name: truncated_name,
        keyboard_type: KeyboardType(4), // IBM enhanced (101- or 102-key) keyboard
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0x0409, // US English standard scancode layout
        connection_type: ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: Some(BitmapConfig {
            lossy_compression: true,
            color_depth: 32,
            codecs: BitmapCodecs(Vec::new()),
            drawing_orders: false,
        }),
        dig_product_id: String::new(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_string(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
        platform: MajorPlatformType::MACINTOSH,
        hardware_id: None,
        request_data: None,
        autologon: true,
        enable_audio_playback: false,
        enable_audio_capture: false,
        redirect_multiple_audio_devices: false,
        audio_playback_mode: Some(AudioPlaybackMode::Disabled),
        performance_flags: PerformanceFlags::DISABLE_WALLPAPER
            | PerformanceFlags::DISABLE_FULLWINDOWDRAG
            | PerformanceFlags::DISABLE_MENUANIMATIONS
            | PerformanceFlags::DISABLE_THEMING,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        dynamic_time_zone: None,
        compression_type: None,
        enable_server_pointer: false,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: gcc::RdpVersion::V5_PLUS,
    }
}

/// Attaches the optional cross-platform native RDPDR local-folder drive backend + required `rdpsnd` channel.
fn attach_shared_drive_channel(
    connector: &mut ClientConnector,
    shared_dir: &Path,
    computer_name: &str,
) -> Result<bool> {
    crate::config::validate_safe_rdp_shared_dir(shared_dir)?;
    let canonical = std::fs::canonicalize(shared_dir).map_err(|e| {
        MavltBackupError::Validation(format!(
            "无法访问映射的本机共享目录 '{}': {e}",
            shared_dir.display()
        ))
    })?;
    crate::config::validate_safe_rdp_shared_dir(&canonical)?;
    if !canonical.is_dir() {
        return Err(MavltBackupError::Validation(format!(
            "映射的本机共享路径 '{}' 不是有效目录",
            canonical.display()
        )));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use ironrdp_rdpdr::RdpdrBackendFactory;
        use ironrdp_rdpdr_native::backend::NixRdpdrBackendFactory;

        let drive_label = "MarkBackup".to_string();
        let factory = NixRdpdrBackendFactory::new(canonical.to_string_lossy().into_owned())
            .with_drive(1, drive_label.clone());
        let product = factory.build_rdpdr_backend().map_err(|e| {
            MavltBackupError::Config(format!("初始化本机共享目录 RDPDR 通道失败: {e}"))
        })?;
        let (backend, drives) = product.into_parts();
        let initial_drives: Vec<(u32, String)> =
            drives.into_iter().map(|d| d.into_parts()).collect();
        let rdpdr =
            Rdpdr::new(backend, computer_name.to_string()).with_drives(Some(initial_drives));
        connector.attach_static_channel(rdpdr);
        // [MS-RDPEFS] Appendix A<1>: Windows servers require `rdpsnd` alongside `rdpdr` to process drives.
        connector.attach_static_channel(Rdpsnd::new(Box::new(NoopRdpsndBackend)));
        info!(dir = %canonical.display(), "attached RDPDR local drive redirection (MarkBackup)");
        return Ok(true);
    }

    #[cfg(windows)]
    {
        use ironrdp_rdpdr::RdpdrBackendFactory;
        use ironrdp_rdpdr_native::{RedirectedDrive, WindowsRdpdrBackendFactory};

        // `std::fs::canonicalize` returns a verbatim `\\?\C:\...` path on Windows, which
        // `RedirectedDrive::new` rejects; strip the `\\?\` prefix when it points to a local drive.
        let win_root = {
            let s = canonical.to_string_lossy();
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                if !stripped.starts_with("UNC\\") {
                    std::path::PathBuf::from(stripped)
                } else {
                    canonical.clone()
                }
            } else {
                canonical.clone()
            }
        };
        let drive = RedirectedDrive::new(1, "MarkBackup", win_root, false)
            .map_err(|e| MavltBackupError::Config(format!("无效的 Windows 共享目录配置: {e}")))?;
        let factory = WindowsRdpdrBackendFactory::new(drive);
        let product = factory
            .build_rdpdr_backend()
            .map_err(|e| MavltBackupError::Config(format!("初始化 Windows RDPDR 通道失败: {e}")))?;
        let (backend, drives) = product.into_parts();
        let initial_drives: Vec<(u32, String)> =
            drives.into_iter().map(|d| d.into_parts()).collect();
        let rdpdr =
            Rdpdr::new(backend, computer_name.to_string()).with_drives(Some(initial_drives));
        connector.attach_static_channel(rdpdr);
        connector.attach_static_channel(Rdpsnd::new(Box::new(NoopRdpsndBackend)));
        info!(dir = %canonical.display(), "attached Windows RDPDR local drive redirection (MarkBackup)");
        return Ok(true);
    }

    #[allow(unreachable_code)]
    Ok(false)
}

/// Maps low-level IronRDP / CredSSP / TLS errors into clear, actionable Chinese diagnostics.
pub fn humanize_rdp_error(err: &str) -> String {
    let lower = err.to_ascii_lowercase();
    if lower.contains("rdp_cert_mismatch:") {
        return err
            .split_once("rdp_cert_mismatch:")
            .map(|(_, rest)| rest.trim().to_string())
            .unwrap_or_else(|| err.to_string());
    }
    if lower.contains("logon_failure")
        || lower.contains("wrong_password")
        || lower.contains("0xc000006d")
        || lower.contains("0xc000006a")
        || lower.contains("status_logon_failure")
        || lower.contains("accessdenied")
        || lower.contains("access denied")
    {
        return "Windows 账号或密码不正确（或该账号无权登录远程桌面，请核对用户名、密码与 Remote Desktop Users 权限）".into();
    }
    if lower.contains("account_locked") || lower.contains("0xc0000234") {
        return "该 Windows 账号已被系统锁定（多次输错密码触发安全策略），请稍后重试或联系管理员解锁".into();
    }
    if lower.contains("password_expired")
        || lower.contains("password_must_change")
        || lower.contains("0xc0000071")
        || lower.contains("0xc0000224")
    {
        return "该 Windows 账号密码已过期或要求首次登录修改密码，请先更新密码后再连".into();
    }
    if lower.contains("connection refused") || lower.contains("refused") {
        return "目标主机拒绝了 RDP 端口连接：请确认远程桌面（TermService）已开启，且云安全组/防火墙已放行该 RDP 端口".into();
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        return "连接 Windows 远程桌面超时：请检查 IP、RDP 端口（默认 3389）及防火墙/安全组策略"
            .into();
    }
    if lower.contains("unexpected eof") || lower.contains("early eof") {
        return "远端提前断开了 RDP 连接：请确认目标端口确实运行的是 Windows 远程桌面服务，且账号未触发登录限制".into();
    }
    if lower.contains("standard rdp security") || lower.contains("ssl_not_allowed_by_server") {
        return "目标 Windows 服务器仅启用了旧版标准 RDP 安全层（未开启 TLS/NLA），自动兼容协商失败，请确认目标远程桌面服务状态或改用 TLS/NLA 安全层".into();
    }
    if lower.contains("unoffered rdp security") {
        return "目标 Windows 服务器要求旧版 FIPS 加密，当前暂不支持；建议在服务器远程桌面设置中启用 TLS/NLA 或兼容加密级别".into();
    }
    if lower.contains("ssl_with_user_auth") || lower.contains("client certificate") {
        return "目标 Windows 服务器强制要求客户端 TLS 证书认证，当前暂不支持该模式".into();
    }
    if lower.contains("entra") {
        return "目标 Windows 服务器强制要求 Microsoft Entra ID 认证，请改用本地账号或域账号登录"
            .into();
    }
    if lower.contains("credssp") || lower.contains("ntlm") {
        return format!("Windows RDP 身份认证 (CredSSP/NLA) 失败：{err}");
    }
    format!("Windows RDP 连接失败：{err}")
}

fn map_connector_err(e: ConnectorError) -> MavltBackupError {
    let msg = match e.kind() {
        ConnectorErrorKind::AccessDenied => {
            "Windows 拒绝登录：账号或密码错误，或该账号没有远程桌面登录权限".to_string()
        }
        ConnectorErrorKind::Credssp(sspi_err) => {
            humanize_rdp_error(&format!("CredSSP: {sspi_err}"))
        }
        _ => humanize_rdp_error(&e.to_string()),
    };
    MavltBackupError::Rdp(msg)
}

async fn connect_rdp_once(
    transport: BoxedRdpTransport,
    client_addr: SocketAddr,
    params: &RdpConnectParams,
    attach_channels: bool,
    security_mode: RdpSecurityMode,
) -> std::result::Result<EstablishedRdp, RdpAttemptError> {
    let connect_dur = params.connect_timeout.max(Duration::from_secs(5));
    let config = build_connector_config(params, security_mode);
    let computer_name = config.client_name.clone();

    let (clip_tx, clip_rx) = mpsc::unbounded_channel();
    let local_clip = LocalClipboardBuffer::new();

    let mut connector = ClientConnector::new(config, client_addr);
    if security_mode == RdpSecurityMode::StandardRdpRc4 {
        connector = connector.with_rc4_encryption();
    }
    let mut shared_dir_active = false;

    if attach_channels {
        let clip_backend = WebCliprdrBackend::new(clip_tx, local_clip.clone());
        connector.attach_static_channel(CliprdrClient::new(Box::new(clip_backend)));
        connector.attach_static_channel(
            DrdynvcClient::new()
                .with_dynamic_channel(DisplayControlClient::new(|_caps| Ok(Vec::new()))),
        );
        if let Some(ref dir) = params.shared_dir {
            match attach_shared_drive_channel(&mut connector, dir, &computer_name) {
                Ok(active) => shared_dir_active = active,
                Err(e) => {
                    warn!(error = %e, "skipping RDPDR drive redirection due to invalid shared_dir");
                    return Err(RdpAttemptError::Fatal(e));
                }
            }
        }
    }

    let mut framed = TokioFramed::new(transport);
    let should_upgrade = match timeout(connect_dur, connect_begin(&mut framed, &mut connector))
        .await
    {
        Ok(Ok(u)) => u,
        Ok(Err(e)) => {
            if security_mode == RdpSecurityMode::EnhancedTlsOrNla
                && is_standard_rdp_only_negotiation_err(&e)
            {
                if params.expected_tls_fingerprint.is_some() {
                    return Err(RdpAttemptError::Fatal(MavltBackupError::Security(
                        "目标 Windows 服务器仅协商标准 RDP 安全层（未启用 TLS），但该主机已固定 TLS 证书指纹。为防止降级攻击已拒绝连接；如服务器确已关闭 TLS，请在主机配置中重新测试并保存后再连。".into(),
                    )));
                }
                return Err(RdpAttemptError::NeedsStandardRdpFallback);
            }
            return Err(RdpAttemptError::Fatal(map_connector_err(e)));
        }
        Err(_) => {
            return Err(RdpAttemptError::Fatal(MavltBackupError::Rdp(format!(
                "连接 {}:{} RDP 协议协商超时（{}s）",
                params.host,
                params.port,
                connect_dur.as_secs()
            ))));
        }
    };

    let (mut active_framed, cert_info, server_public_key) = if security_mode
        == RdpSecurityMode::StandardRdpRc4
    {
        // Standard RDP Security (RC4) skips TLS completely; `mark_as_upgraded` is a no-op transition.
        (framed, None, Vec::new())
    } else {
        let (raw_stream, leftover) = framed.into_inner();
        if !leftover.is_empty() {
            debug!(
                leftover_len = leftover.len(),
                "leftover bytes before RDP TLS upgrade"
            );
        }

        // Perform TLS upgrade with strict SHA-256 certificate capture & pinning (fail-closed!).
        let expected_fp = match params
            .expected_tls_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match normalize_rdp_fingerprint(raw) {
                Some(fp) => Some(fp),
                None => {
                    return Err(RdpAttemptError::Fatal(MavltBackupError::Security(
                        "已配置的 RDP TLS 指纹格式无效（须为 SHA256:<64位十六进制>），已拒绝降级放行"
                            .into(),
                    )));
                }
            },
            None => None,
        };
        let captured_self_signed = Arc::new(Mutex::new(false));
        let mismatch_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let expected_fp_cb = expected_fp.clone();
        let captured_ss_cb = captured_self_signed.clone();
        let mismatch_cb = mismatch_err.clone();
        let endpoint_label = format!("{}:{}", params.host, params.port);

        let tls_cb: ironrdp_tls::CertificateValidationCallback = Arc::new(
            move |leaf_der: &[u8], _endpoint: &str, _reason: &str| {
                let actual_fp = rdp_cert_sha256(leaf_der);
                if let Ok(mut g) = captured_ss_cb.lock() {
                    *g = true;
                }
                if let Some(ref pinned) = expected_fp_cb {
                    if !actual_fp.eq_ignore_ascii_case(pinned) {
                        if let Ok(mut m) = mismatch_cb.lock() {
                            *m = Some(format!(
                                    "rdp_cert_mismatch: Windows RDP 服务器 TLS 证书指纹发生变化（已记录 {pinned}，当前收到 {actual_fp}）。为防止中间人攻击，已中断登录；若服务器确已重装或续签证书，请在服务器配置中重新探测并更新指纹。"
                                ));
                        }
                        return false;
                    }
                }
                true
            },
        );

        let tls_res = timeout(
            connect_dur,
            ironrdp_tls::upgrade_with_certificate_validation_callback_for_endpoint(
                raw_stream,
                &params.host,
                &endpoint_label,
                tls_cb,
            ),
        )
        .await
        .map_err(|_| {
            RdpAttemptError::Fatal(MavltBackupError::Rdp(format!(
                "Windows RDP TLS 握手超时（{}:{}）",
                params.host, params.port
            )))
        })?;

        let (tls_stream, tls_cert) = match tls_res {
            Ok(pair) => pair,
            Err(e) => {
                if let Ok(g) = mismatch_err.lock() {
                    if let Some(ref msg) = *g {
                        return Err(RdpAttemptError::Fatal(MavltBackupError::Security(
                            humanize_rdp_error(msg),
                        )));
                    }
                }
                return Err(RdpAttemptError::Fatal(MavltBackupError::Rdp(
                    humanize_rdp_error(&e.to_string()),
                )));
            }
        };

        // Extract leaf certificate DER + SHA-256 fingerprint & verify even if platform CA trusted it!
        let leaf_der = tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec())
            .unwrap_or_default();
        let actual_fp = rdp_cert_sha256(&leaf_der);
        if let Some(ref pinned) = expected_fp {
            if !actual_fp.eq_ignore_ascii_case(pinned) {
                return Err(RdpAttemptError::Fatal(MavltBackupError::Security(format!(
                        "Windows RDP 服务器 TLS 证书指纹与已固定记录不匹配（已固定 {pinned}，实际 {actual_fp}），已拒绝发送凭据"
                    ))));
            }
        }

        let cert_info = if !leaf_der.is_empty() {
            Some(RdpCertInfo {
                fingerprint_sha256: actual_fp,
                subject: tls_cert.tbs_certificate().subject().to_string(),
                issuer: tls_cert.tbs_certificate().issuer().to_string(),
                self_signed_or_untrusted: captured_self_signed.lock().map(|g| *g).unwrap_or(true),
            })
        } else {
            None
        };

        let server_public_key = ironrdp_tls::extract_tls_server_public_key(&tls_cert)
            .ok_or_else(|| {
                RdpAttemptError::Fatal(MavltBackupError::Rdp(
                    "无法从 Windows RDP TLS 证书提取公钥用于 CredSSP/NLA 校验".into(),
                ))
            })?
            .to_vec();

        let tls_framed: RdpFramed = TokioFramed::new(Box::new(tls_stream));
        (tls_framed, cert_info, server_public_key)
    };

    let upgraded = mark_as_upgraded(should_upgrade, &mut connector);
    let mut net_client = NtlmOnlyNetworkClient;
    let server_name = ServerName::new(params.host.clone());

    let outcome = timeout(
        connect_dur,
        connect_finalize(
            upgraded,
            connector,
            &mut active_framed,
            &mut net_client,
            server_name,
            server_public_key,
            None,
        ),
    )
    .await
    .map_err(|_| {
        RdpAttemptError::Fatal(MavltBackupError::Rdp(format!(
            "Windows RDP 身份认证/会话激活超时（{}:{}）",
            params.host, params.port
        )))
    })?
    .map_err(|e| RdpAttemptError::Fatal(map_connector_err(e)))?;

    let connection_result = match outcome {
        ConnectionOutcome::Connected(res) => res,
        ConnectionOutcome::Redirected(redir) => {
            return Err(RdpAttemptError::Fatal(MavltBackupError::Rdp(format!(
                "目标 Windows RDP 网关请求会话重定向（session_id={}），当前暂不支持多节点负载均衡重定向",
                redir.session_id
            ))));
        }
    };

    Ok(EstablishedRdp {
        framed: active_framed,
        connection_result,
        cert_info,
        clip_rx,
        local_clip,
        shared_dir_active,
    })
}

/// Connects an IronRDP session using `open_stream`, preferring CredSSP/NLA + TLS and automatically
/// retrying on a fresh stream with Standard RDP Security (RC4) when an unpinned legacy Windows
/// server replies `SSL_NOT_ALLOWED_BY_SERVER` / `SSL_CERT_NOT_ON_SERVER`.
pub async fn connect_rdp_with_opener<F, Fut>(
    mut open_stream: F,
    params: &RdpConnectParams,
    attach_channels: bool,
) -> Result<EstablishedRdp>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(BoxedRdpTransport, SocketAddr)>>,
{
    let (transport, client_addr) = open_stream().await?;
    match connect_rdp_once(
        transport,
        client_addr,
        params,
        attach_channels,
        RdpSecurityMode::EnhancedTlsOrNla,
    )
    .await
    {
        Ok(est) => Ok(est),
        Err(RdpAttemptError::NeedsStandardRdpFallback) => {
            let allow_legacy_rc4 = std::env::var("MAVLTBACKUP_ALLOW_LEGACY_RDP_RC4")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !allow_legacy_rc4 {
                return Err(MavltBackupError::Security(
                    "安全策略已拦截：目标 Windows 服务器仅协商不安全的标准 RDP（RC4，无 TLS/NLA），为防中间人降级攻击已拒绝发送凭据。请在 Windows 端开启「网络级别身份验证 (NLA) / TLS」。".into(),
                ));
            }
            warn!(
                host = %params.host,
                port = params.port,
                "MAVLTBACKUP_ALLOW_LEGACY_RDP_RC4=1 explicitly set; retrying with Standard RDP RC4 encryption"
            );
            let (retry_transport, retry_addr) = open_stream().await?;
            connect_rdp_once(
                retry_transport,
                retry_addr,
                params,
                attach_channels,
                RdpSecurityMode::StandardRdpRc4,
            )
            .await
            .map_err(|err| match err {
                RdpAttemptError::Fatal(e) => e,
                RdpAttemptError::NeedsStandardRdpFallback => MavltBackupError::Rdp(
                    "目标 Windows 服务器拒绝了标准 RDP 安全层协商，请检查远程桌面安全配置".into(),
                ),
            })
        }
        Err(RdpAttemptError::Fatal(e)) => Err(e),
    }
}

/// Performs a credential-free RDP TLS handshake solely to inspect and capture the server's
/// leaf TLS certificate SHA-256 fingerprint before any CredSSP/NLA credentials are sent.
///
/// Runs on a dedicated current-thread Tokio runtime so IronRDP's GAT/HRTB futures stay
/// isolated from Axum's multi-threaded worker pool.
pub async fn probe_rdp_tls_certificate(
    host: &str,
    port: u16,
    connect_timeout: Duration,
) -> Result<Option<RdpCertInfo>> {
    let host_owned = host.to_string();
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("mavlt-rdp-probe".into())
        .spawn(move || {
            let res = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(probe_rdp_tls_certificate_inner(
                    host_owned,
                    port,
                    connect_timeout,
                )),
                Err(e) => Err(MavltBackupError::Io(e)),
            };
            let _ = tx.send(res);
        })
        .map_err(|e| {
            MavltBackupError::Io(std::io::Error::other(format!(
                "spawn rdp-probe thread: {e}"
            )))
        })?;
    rx.await
        .map_err(|_| MavltBackupError::Rdp("RDP TLS 探测线程异常退出".into()))?
}

async fn probe_rdp_tls_certificate_inner(
    host: String,
    port: u16,
    connect_timeout: Duration,
) -> Result<Option<RdpCertInfo>> {
    let host = host.as_str();
    let connect_dur = connect_timeout.clamp(Duration::from_secs(3), Duration::from_secs(30));
    let tcp = timeout(connect_dur, TcpStream::connect((host, port)))
        .await
        .map_err(|_| {
            MavltBackupError::Rdp(format!(
                "连接 {}:{} TCP 超时（{}s）",
                host,
                port,
                connect_dur.as_secs()
            ))
        })?
        .map_err(|e| MavltBackupError::Rdp(format!("无法连接 {}:{} TCP 端口：{e}", host, port)))?;
    let _ = tcp.set_nodelay(true);
    let client_addr = tcp
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
    let dummy_params = RdpConnectParams {
        host: host.to_string(),
        port,
        username: "probe".into(),
        password: String::new(),
        domain: None,
        width: 1024,
        height: 768,
        connect_timeout: connect_dur,
        expected_tls_fingerprint: None,
        shared_dir: None,
    };
    let config = build_connector_config(&dummy_params, RdpSecurityMode::EnhancedTlsOrNla);
    let mut connector = ClientConnector::new(config, client_addr);
    let mut framed: RdpFramed = TokioFramed::new(Box::new(tcp));
    let _should_upgrade = timeout(connect_dur, connect_begin(&mut framed, &mut connector))
        .await
        .map_err(|_| MavltBackupError::Rdp(format!("探测 {}:{} RDP 协商超时", host, port)))?
        .map_err(|e| {
            if is_standard_rdp_only_negotiation_err(&e) {
                MavltBackupError::Security(
                    "目标 Windows 服务器未启用 TLS/NLA（仅支持不安全的标准 RDP RC4），已拒绝发送凭据"
                        .into(),
                )
            } else {
                map_connector_err(e)
            }
        })?;
    let (raw_stream, _) = framed.into_inner();
    let captured_self_signed = Arc::new(Mutex::new(false));
    let ss_cb = captured_self_signed.clone();
    let endpoint_label = format!("{host}:{port}");
    let tls_cb: ironrdp_tls::CertificateValidationCallback = Arc::new(move |_, _, _| {
        if let Ok(mut g) = ss_cb.lock() {
            *g = true;
        }
        true
    });
    let (tls_stream, tls_cert) = timeout(
        connect_dur,
        ironrdp_tls::upgrade_with_certificate_validation_callback_for_endpoint(
            raw_stream,
            host,
            &endpoint_label,
            tls_cb,
        ),
    )
    .await
    .map_err(|_| MavltBackupError::Rdp(format!("探测 {}:{} TLS 握手超时", host, port)))?
    .map_err(|e| MavltBackupError::Rdp(humanize_rdp_error(&e.to_string())))?;

    let leaf_der = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref().to_vec())
        .unwrap_or_default();
    if leaf_der.is_empty() {
        return Ok(None);
    }
    Ok(Some(RdpCertInfo {
        fingerprint_sha256: rdp_cert_sha256(&leaf_der),
        subject: tls_cert.tbs_certificate().subject().to_string(),
        issuer: tls_cert.tbs_certificate().issuer().to_string(),
        self_signed_or_untrusted: captured_self_signed.lock().map(|g| *g).unwrap_or(true),
    }))
}

/// Opens a direct TCP stream to `params.host:params.port` and completes the full IronRDP handshake.
pub async fn connect_rdp_direct(
    params: &RdpConnectParams,
    attach_channels: bool,
) -> Result<EstablishedRdp> {
    let connect_dur = params.connect_timeout.max(Duration::from_secs(5));
    let host = params.host.clone();
    let port = params.port;
    connect_rdp_with_opener(
        || {
            let host = host.clone();
            async move {
                let tcp = timeout(connect_dur, TcpStream::connect((host.as_str(), port)))
                    .await
                    .map_err(|_| {
                        MavltBackupError::Rdp(format!(
                            "连接 Windows RDP {host}:{port} 超时（{}s）：请确认远程桌面端口已放行",
                            connect_dur.as_secs()
                        ))
                    })?
                    .map_err(|e| MavltBackupError::Rdp(humanize_rdp_error(&e.to_string())))?;

                let _ = tcp.set_nodelay(true);
                let client_addr = tcp
                    .local_addr()
                    .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
                Ok((Box::new(tcp) as BoxedRdpTransport, client_addr))
            }
        },
        params,
        attach_channels,
    )
    .await
}

/// Runs an end-to-end direct RDP connectivity + TLS fingerprint + CredSSP/NLA password test,
/// then immediately closes the session gracefully without stealing an interactive desktop long-term.
///
/// Executes on a dedicated current-thread Tokio runtime so IronRDP's GAT/HRTB futures stay cleanly
/// isolated from Axum's multi-threaded worker pool.
pub async fn test_rdp_direct(params: RdpConnectParams) -> Result<RdpTestResult> {
    static RDP_TEST_SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    let sem = RDP_TEST_SEM
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(4)))
        .clone();
    let _permit = tokio::time::timeout(Duration::from_secs(10), sem.acquire_owned())
        .await
        .map_err(|_| MavltBackupError::Rdp("当前并发 RDP 探测任务过多，请稍后重试".into()))?
        .map_err(|_| MavltBackupError::Rdp("RDP 探测调度器不可用".into()))?;

    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("mavlt-rdp-test".into())
        .spawn(move || {
            let res = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(test_rdp_direct_inner(params)),
                Err(e) => Err(MavltBackupError::Io(e)),
            };
            let _ = tx.send(res);
        })
        .map_err(|e| {
            MavltBackupError::Io(std::io::Error::other(format!("spawn rdp-test thread: {e}")))
        })?;

    rx.await
        .map_err(|_| MavltBackupError::Rdp("RDP 测试线程异常退出".into()))?
}

async fn test_rdp_direct_inner(params: RdpConnectParams) -> Result<RdpTestResult> {
    let start = Instant::now();
    let established = connect_rdp_direct(&params, false).await?;
    let latency_ms = start.elapsed().as_millis() as u64;
    let desktop = established.connection_result.desktop_size;
    let proto = format_negotiated_protocol(established.connection_result.selected_protocol);
    let cert_info = established.cert_info.clone();

    // Send graceful disconnect cleanly before dropping
    let stage = ironrdp_session::ActiveStageBuilder {
        static_channels: established.connection_result.static_channels,
        user_channel_id: established.connection_result.user_channel_id,
        io_channel_id: established.connection_result.io_channel_id,
        message_channel_id: established.connection_result.message_channel_id,
        share_id: established.connection_result.share_id,
        compression_type: established.connection_result.compression_type,
        enable_server_pointer: false,
        pointer_software_rendering: false,
    }
    .build();
    let mut framed = established.framed;
    if let Ok(outputs) = stage.graceful_shutdown() {
        for out in outputs {
            if let ironrdp_session::ActiveStageOutput::ResponseFrame(frame) = out {
                let _ = ironrdp_tokio::FramedWrite::write_all(&mut framed, &frame).await;
            }
        }
    }

    Ok(RdpTestResult {
        ok: true,
        host: params.host.clone(),
        port: params.port,
        username: params.username.clone(),
        mode: "rdp_direct".into(),
        latency_ms,
        desktop_width: desktop.width,
        desktop_height: desktop.height,
        certificate: cert_info,
        negotiated_protocol: proto,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_connector::NegotiationFailure;
    use ironrdp_pdu::nego::{ConnectionConfirm, ConnectionRequest, ResponseFlags};
    use ironrdp_pdu::x224::X224;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn sample_params(expected_tls_fingerprint: Option<String>) -> RdpConnectParams {
        RdpConnectParams {
            host: "127.0.0.1".into(),
            port: 3389,
            username: "Administrator".into(),
            password: "secret".into(),
            domain: None,
            width: 1280,
            height: 720,
            connect_timeout: Duration::from_secs(5),
            expected_tls_fingerprint,
            shared_dir: None,
        }
    }

    async fn read_tpkt_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await.expect("read tpkt header");
        assert_eq!(
            hdr[0], 0x03,
            "expected TPKT version 3 (not TLS ClientHello)"
        );
        let total_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        assert!(total_len >= 4, "valid TPKT length");
        let mut buf = vec![0u8; total_len];
        buf[..4].copy_from_slice(&hdr);
        stream
            .read_exact(&mut buf[4..])
            .await
            .expect("read tpkt body");
        buf
    }

    #[test]
    fn format_negotiated_protocol_covers_standard_and_enhanced_modes() {
        assert_eq!(
            format_negotiated_protocol(SecurityProtocol::empty()),
            "Standard RDP (RC4)"
        );
        assert_eq!(
            format_negotiated_protocol(SecurityProtocol::HYBRID_EX),
            "CredSSP/NLA (HYBRID_EX)"
        );
        assert_eq!(
            format_negotiated_protocol(SecurityProtocol::HYBRID),
            "CredSSP/NLA"
        );
        assert_eq!(
            format_negotiated_protocol(SecurityProtocol::SSL),
            "TLS (SSL)"
        );
    }

    #[test]
    fn detects_standard_rdp_only_negotiation_errors_accurately() {
        let ssl_not_allowed = ConnectorError::new(
            "negotiation failure",
            ConnectorErrorKind::Negotiation(NegotiationFailure::from(
                FailureCode::SSL_NOT_ALLOWED_BY_SERVER,
            )),
        );
        let cert_missing = ConnectorError::new(
            "negotiation failure",
            ConnectorErrorKind::Negotiation(NegotiationFailure::from(
                FailureCode::SSL_CERT_NOT_ON_SERVER,
            )),
        );
        let ssl_required = ConnectorError::new(
            "negotiation failure",
            ConnectorErrorKind::Negotiation(NegotiationFailure::from(
                FailureCode::SSL_REQUIRED_BY_SERVER,
            )),
        );
        let hybrid_required = ConnectorError::new(
            "negotiation failure",
            ConnectorErrorKind::Negotiation(NegotiationFailure::from(
                FailureCode::HYBRID_REQUIRED_BY_SERVER,
            )),
        );
        let selected_std = ConnectorError::new(
            "Initiation",
            ConnectorErrorKind::Reason(
                "client advertised SSL | HYBRID | HYBRID_EX, but server selected STANDARD_RDP_SECURITY"
                    .into(),
            ),
        );

        assert!(is_standard_rdp_only_negotiation_err(&ssl_not_allowed));
        assert!(is_standard_rdp_only_negotiation_err(&cert_missing));
        assert!(is_standard_rdp_only_negotiation_err(&selected_std));
        assert!(!is_standard_rdp_only_negotiation_err(&ssl_required));
        assert!(!is_standard_rdp_only_negotiation_err(&hybrid_required));
    }

    #[test]
    fn rdp_error_display_has_no_ssh_prefix() {
        let err = MavltBackupError::Rdp(humanize_rdp_error(
            "[negotiation failure] server only supports Standard RDP Security",
        ));
        let rendered = err.to_string();
        assert!(!rendered.contains("SSH connection error"));
        assert!(rendered.contains("标准 RDP 安全层"));
    }

    #[tokio::test]
    async fn pinned_tls_host_refuses_downgrade_to_standard_rdp() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_ref = attempts.clone();
        let params = sample_params(Some(
            "SHA256:AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899".into(),
        ));

        let err = connect_rdp_with_opener(
            move || {
                let attempts_ref = attempts_ref.clone();
                async move {
                    attempts_ref.fetch_add(1, Ordering::SeqCst);
                    let (client_io, mut server_io) = tokio::io::duplex(8192);
                    tokio::spawn(async move {
                        let req_bytes = read_tpkt_frame(&mut server_io).await;
                        let req = ironrdp_core::decode::<X224<ConnectionRequest>>(&req_bytes)
                            .expect("decode X.224 CR")
                            .0;
                        assert!(req.protocol.contains(SecurityProtocol::SSL));
                        let resp = ironrdp_core::encode_vec(&X224(ConnectionConfirm::Failure {
                            code: FailureCode::SSL_NOT_ALLOWED_BY_SERVER,
                        }))
                        .expect("encode failure");
                        let _ = server_io.write_all(&resp).await;
                        let _ = server_io.shutdown().await;
                    });
                    Ok((
                        Box::new(client_io) as BoxedRdpTransport,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    ))
                }
            },
            &params,
            false,
        )
        .await
        .err()
        .expect("pinned host must reject Standard RDP downgrade");

        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(
            matches!(err, MavltBackupError::Security(_)),
            "expected Security error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn unpinned_host_retries_with_standard_rdp_rc4_and_skips_tls() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_ref = attempts.clone();
        let saw_mcs_without_tls = Arc::new(AtomicUsize::new(0));
        let saw_mcs_ref = saw_mcs_without_tls.clone();
        let params = sample_params(None);

        let err = connect_rdp_with_opener(
            move || {
                let attempts_ref = attempts_ref.clone();
                let saw_mcs_ref = saw_mcs_ref.clone();
                async move {
                    let n = attempts_ref.fetch_add(1, Ordering::SeqCst) + 1;
                    let (client_io, mut server_io) = tokio::io::duplex(16384);
                    tokio::spawn(async move {
                        let req_bytes = read_tpkt_frame(&mut server_io).await;
                        let req = ironrdp_core::decode::<X224<ConnectionRequest>>(&req_bytes)
                            .expect("decode X.224 CR")
                            .0;
                        if n == 1 {
                            assert!(req.protocol.contains(SecurityProtocol::SSL));
                            assert!(req.protocol.contains(SecurityProtocol::HYBRID));
                            let resp =
                                ironrdp_core::encode_vec(&X224(ConnectionConfirm::Failure {
                                    code: FailureCode::SSL_NOT_ALLOWED_BY_SERVER,
                                }))
                                .expect("encode SSL_NOT_ALLOWED_BY_SERVER");
                            let _ = server_io.write_all(&resp).await;
                        } else {
                            assert!(
                                req.protocol.is_standard_rdp_security(),
                                "retry must advertise Standard RDP Security (PROTOCOL_RDP)"
                            );
                            let resp =
                                ironrdp_core::encode_vec(&X224(ConnectionConfirm::Response {
                                    flags: ResponseFlags::empty(),
                                    protocol: SecurityProtocol::empty(),
                                }))
                                .expect("encode PROTOCOL_RDP confirm");
                            let _ = server_io.write_all(&resp).await;
                            // Client must skip TLS (0x16) and immediately transmit TPKT (0x03) MCS Connect-Initial!
                            let mcs_bytes = read_tpkt_frame(&mut server_io).await;
                            assert!(mcs_bytes.len() > 20);
                            saw_mcs_ref.fetch_add(1, Ordering::SeqCst);
                        }
                        let _ = server_io.shutdown().await;
                    });
                    Ok((
                        Box::new(client_io) as BoxedRdpTransport,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    ))
                }
            },
            &params,
            false,
        )
        .await
        .err()
        .expect("mock server closes after MCS Connect-Initial");

        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(saw_mcs_without_tls.load(Ordering::SeqCst), 0);
        assert!(
            matches!(err, MavltBackupError::Security(_)),
            "expected Security error refusing Standard RDP RC4 downgrade by default, got {err:?}"
        );
    }

    #[tokio::test]
    async fn unpinned_host_retries_when_server_selects_standard_rdp_response_directly() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_ref = attempts.clone();
        let saw_mcs_without_tls = Arc::new(AtomicUsize::new(0));
        let saw_mcs_ref = saw_mcs_without_tls.clone();
        let params = sample_params(None);

        let err = connect_rdp_with_opener(
            move || {
                let attempts_ref = attempts_ref.clone();
                let saw_mcs_ref = saw_mcs_ref.clone();
                async move {
                    let n = attempts_ref.fetch_add(1, Ordering::SeqCst) + 1;
                    let (client_io, mut server_io) = tokio::io::duplex(16384);
                    tokio::spawn(async move {
                        let req_bytes = read_tpkt_frame(&mut server_io).await;
                        let req = ironrdp_core::decode::<X224<ConnectionRequest>>(&req_bytes)
                            .expect("decode X.224 CR")
                            .0;
                        let resp = ironrdp_core::encode_vec(&X224(ConnectionConfirm::Response {
                            flags: ResponseFlags::empty(),
                            protocol: SecurityProtocol::empty(),
                        }))
                        .expect("encode PROTOCOL_RDP confirm");
                        let _ = server_io.write_all(&resp).await;
                        if n == 2 {
                            assert!(req.protocol.is_standard_rdp_security());
                            let _ = read_tpkt_frame(&mut server_io).await;
                            saw_mcs_ref.fetch_add(1, Ordering::SeqCst);
                        }
                        let _ = server_io.shutdown().await;
                    });
                    Ok((
                        Box::new(client_io) as BoxedRdpTransport,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    ))
                }
            },
            &params,
            false,
        )
        .await
        .err()
        .expect("must refuse Standard RDP RC4 downgrade by default");

        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(saw_mcs_without_tls.load(Ordering::SeqCst), 0);
        assert!(
            matches!(err, MavltBackupError::Security(_)),
            "expected Security error refusing direct Standard RDP RC4 downgrade, got {err:?}"
        );
    }
}
