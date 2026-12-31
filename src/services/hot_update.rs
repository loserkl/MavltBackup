//! Online UI hot-update service with HTTPS SSRF protection, SHA-256 digest verification,
//! strict embedded-asset allowlist validation, atomic persistence, and one-click rollback.
//!
//! Supports pasting any of the following Release URLs into Settings:
//! - GitHub Releases page / latest: `https://github.com/<owner>/<repo>/releases`
//! - GitHub Release tag page: `https://github.com/<owner>/<repo>/releases/tag/<tag>`
//! - Gitee Releases page / latest: `https://gitee.com/<owner>/<repo>/releases`
//! - Gitee Release tag page: `https://gitee.com/<owner>/<repo>/releases/tag/<tag>`
//! - Direct HTTPS manifest URL: `https://.../mavltbackup-update.json`

use crate::common::sync::RwLockExt;
use crate::config::HotUpdateConfig;
use crate::notify::{validate_and_resolve_webhook_target, validate_webhook_url};
use crate::platform::{create_private_dir_all, write_private_atomic};
use crate::web::assets::is_allowed_hot_asset_key;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use chrono::Utc;
use flate2::read::GzDecoder;
use reqwest::redirect::Policy;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::{info, warn};

pub const HOT_UPDATE_MANIFEST_FILENAME: &str = "mavltbackup-update.json";
const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_BUNDLE_COMPRESSED_BYTES: usize = 4 * 1024 * 1024;
const MAX_BUNDLE_UNCOMPRESSED_BYTES: usize = 12 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;
const REQUEST_TIMEOUT_SECS: u64 = 20;
const DOWNLOAD_TIMEOUT_SECS: u64 = 60;
const CSRF_META_PLACEHOLDER: &str = "<!--VP_CSRF_META-->";
const HOT_UPDATE_SIGN_DOMAIN: &str = "mavltbackup-hot-update-v1";

/// Official MarkBackup Release repositories permitted by default.
const OFFICIAL_GITHUB_REPO: (&str, &str) = ("loserkl", "mavltbackup");
const OFFICIAL_GITEE_REPO: (&str, &str) = ("losertangxuesong", "mavlt-backup");

/// Optional compile-time trusted Ed25519 public keys (comma-separated 64-char hex or base64 32-byte keys).
/// Release builds set `MAVLTBACKUP_HOT_UPDATE_PUBKEY`; when unset, unsigned hot updates fail closed.
const COMPILED_HOT_UPDATE_PUBKEYS: Option<&str> = option_env!("MAVLTBACKUP_HOT_UPDATE_PUBKEY");

fn parse_ed25519_pubkey(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).ok()?
    } else {
        B64_STD.decode(trimmed).ok()?
    };
    bytes.try_into().ok()
}

fn compiled_trusted_pubkeys() -> Vec<[u8; 32]> {
    COMPILED_HOT_UPDATE_PUBKEYS
        .unwrap_or("")
        .split([',', ';', '\n'])
        .filter_map(parse_ed25519_pubkey)
        .collect()
}

/// Canonical domain-separated message signed by the offline Ed25519 release key.
pub fn canonical_hot_update_signing_payload(
    version: &str,
    min_core_version: &str,
    sha256_hex: &str,
) -> Vec<u8> {
    format!(
        "{HOT_UPDATE_SIGN_DOMAIN}\n{}\n{}\n{}\n",
        version.trim(),
        min_core_version.trim(),
        sha256_hex.trim().to_ascii_lowercase()
    )
    .into_bytes()
}

fn verify_ed25519_signature(
    trusted_pubkeys: &[[u8; 32]],
    signature_raw: Option<&str>,
    version: &str,
    min_core_version: &str,
    sha256_hex: &str,
) -> Result<String, String> {
    if trusted_pubkeys.is_empty() {
        return Err(
            "当前构建未内置官方 Ed25519 热更新验签公钥，已默认拒绝应用未签名热更新包（请在发布构建时设置 MAVLTBACKUP_HOT_UPDATE_PUBKEY 并使用离线私钥签名）"
                .into(),
        );
    }
    let sig_str = signature_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "热更新包缺少 Ed25519 离线签名（signature_ed25519），已拒绝加载以防供应链篡改"
                .to_string()
        })?;
    let sig_bytes = if sig_str.len() == 128 && sig_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(sig_str).map_err(|_| "热更新 Ed25519 签名编码无效".to_string())?
    } else {
        B64_STD
            .decode(sig_str)
            .map_err(|_| "热更新 Ed25519 签名 Base64 编码无效".to_string())?
    };
    if sig_bytes.len() != 64 {
        return Err("热更新 Ed25519 签名长度无效（必须为 64 字节）".into());
    }
    let msg = canonical_hot_update_signing_payload(version, min_core_version, sha256_hex);
    for pk in trusted_pubkeys {
        let verifier = UnparsedPublicKey::new(&ED25519, pk);
        if verifier.verify(&msg, &sig_bytes).is_ok() {
            return Ok(B64_STD.encode(&sig_bytes));
        }
    }
    Err("热更新包 Ed25519 签名验证失败（签名与内置官方公钥不匹配，文件可能已被篡改）".into())
}

fn is_official_github_repo(owner: &str, repo: &str) -> bool {
    owner.eq_ignore_ascii_case(OFFICIAL_GITHUB_REPO.0)
        && repo
            .trim_end_matches(".git")
            .eq_ignore_ascii_case(OFFICIAL_GITHUB_REPO.1)
}

fn is_official_gitee_repo(owner: &str, repo: &str) -> bool {
    owner.eq_ignore_ascii_case(OFFICIAL_GITEE_REPO.0)
        && repo
            .trim_end_matches(".git")
            .eq_ignore_ascii_case(OFFICIAL_GITEE_REPO.1)
}

fn is_allowed_bundle_host(manifest_host: &str, bundle_host: &str) -> bool {
    if manifest_host.eq_ignore_ascii_case(bundle_host) {
        return true;
    }
    let mh = manifest_host.to_ascii_lowercase();
    let bh = bundle_host.to_ascii_lowercase();
    if mh == "github.com" || mh == "www.github.com" {
        return matches!(
            bh.as_str(),
            "github.com"
                | "objects.githubusercontent.com"
                | "release-assets.githubusercontent.com"
                | "github-releases.githubusercontent.com"
        );
    }
    if mh == "gitee.com" || mh == "www.gitee.com" {
        return bh == "gitee.com" || bh.ends_with(".gitee.com");
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedReleaseSource {
    /// Direct manifest fetch (GitHub `/releases/latest/download/...`, `/releases/download/<tag>/...`, or direct `.json`).
    DirectManifest {
        manifest_url: String,
        release_page_url: String,
        source_kind: &'static str,
    },
    /// Gitee latest release resolved via Gitee v5 public API (returns attachment download URL).
    GiteeLatestApi {
        api_url: String,
        repo_base_url: String,
        release_page_url: String,
    },
    /// Gitee tag release: tries direct tag download URL first, falls back to Gitee v5 tag API.
    GiteeTag {
        direct_manifest_url: String,
        api_url: String,
        release_page_url: String,
    },
}

/// Parses and normalizes official MarkBackup GitHub/Gitee Release URLs.
/// Rejects third-party repositories and arbitrary external manifest origins by default.
pub fn resolve_release_source(raw: &str) -> Result<ResolvedReleaseSource, String> {
    let allow_custom = std::env::var("MAVLTBACKUP_ALLOW_CUSTOM_HOT_UPDATE_URL")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    resolve_release_source_with_policy(raw, allow_custom)
}

pub fn resolve_release_source_with_policy(
    raw: &str,
    allow_custom_source: bool,
) -> Result<ResolvedReleaseSource, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请先填写 Release 更新源链接".into());
    }
    validate_webhook_url(trimmed).map_err(|_| {
        "热更新链接仅允许合法公网 https:// 地址（禁止 http://、本机或内网地址）".to_string()
    })?;
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| "更新源链接格式无效".to_string())?;
    let host = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .unwrap_or_default();
    let segs: Vec<&str> = parsed
        .path_segments()
        .map(|s| s.filter(|p| !p.is_empty()).collect())
        .unwrap_or_default();

    // Direct manifest JSON URL: restricted to official repositories unless explicit custom opt-in
    if parsed.path().to_ascii_lowercase().ends_with(".json") {
        let official_direct = ((host == "github.com" || host == "www.github.com")
            && segs.len() >= 2
            && is_official_github_repo(segs[0], segs[1]))
            || ((host == "gitee.com" || host == "www.gitee.com")
                && segs.len() >= 2
                && is_official_gitee_repo(segs[0], segs[1]));
        if !official_direct && !allow_custom_source {
            return Err(
                "安全策略已拦截：默认仅允许官方 MarkBackup GitHub / Gitee Release 更新源（禁止任意第三方 JSON 链接）"
                    .into(),
            );
        }
        let release_page = if (host == "github.com" || host == "gitee.com") && segs.len() >= 2 {
            format!("https://{host}/{}/{}/releases", segs[0], segs[1])
        } else {
            trimmed.to_string()
        };
        return Ok(ResolvedReleaseSource::DirectManifest {
            manifest_url: trimmed.to_string(),
            release_page_url: release_page,
            source_kind: "direct_manifest",
        });
    }

    if host == "github.com" || host == "www.github.com" {
        if segs.len() < 2 {
            return Err(
                "GitHub 链接需包含仓库路径，例如 https://github.com/loserkl/MavltBackup/releases"
                    .into(),
            );
        }
        let (owner, repo) = (segs[0], segs[1].trim_end_matches(".git"));
        if !allow_custom_source && !is_official_github_repo(owner, repo) {
            return Err(
                "安全策略已拦截：默认仅允许官方仓库 https://github.com/loserkl/MavltBackup/releases"
                    .into(),
            );
        }
        let base = format!("https://github.com/{owner}/{repo}");
        // https://github.com/owner/repo/releases/tag/<tag>
        if segs.len() >= 4 && segs[2] == "releases" && segs[3] == "tag" {
            let tag = segs.get(4).copied().unwrap_or_default();
            if tag.is_empty() {
                return Err("GitHub Release Tag 链接缺少版本号".into());
            }
            return Ok(ResolvedReleaseSource::DirectManifest {
                manifest_url: format!(
                    "{base}/releases/download/{tag}/{HOT_UPDATE_MANIFEST_FILENAME}"
                ),
                release_page_url: format!("{base}/releases/tag/{tag}"),
                source_kind: "github_tag",
            });
        }
        // https://github.com/owner/repo or .../releases or .../releases/latest
        if segs.len() == 2
            || (segs.len() == 3 && segs[2] == "releases")
            || (segs.len() == 4 && segs[2] == "releases" && segs[3] == "latest")
        {
            return Ok(ResolvedReleaseSource::DirectManifest {
                manifest_url: format!(
                    "{base}/releases/latest/download/{HOT_UPDATE_MANIFEST_FILENAME}"
                ),
                release_page_url: format!("{base}/releases"),
                source_kind: "github_latest",
            });
        }
        return Err(
            "无法识别该 GitHub 链接，请粘贴官方仓库首页、Releases 页或具体版本 Tag 链接".into(),
        );
    }

    if host == "gitee.com" || host == "www.gitee.com" {
        if segs.len() < 2 {
            return Err(
                "Gitee 链接需包含仓库路径，例如 https://gitee.com/losertangxuesong/mavlt-backup/releases"
                    .into(),
            );
        }
        let (owner, repo) = (segs[0], segs[1].trim_end_matches(".git"));
        if !allow_custom_source && !is_official_gitee_repo(owner, repo) {
            return Err(
                "安全策略已拦截：默认仅允许官方仓库 https://gitee.com/losertangxuesong/mavlt-backup/releases"
                    .into(),
            );
        }
        let base = format!("https://gitee.com/{owner}/{repo}");
        if segs.len() >= 4 && segs[2] == "releases" && segs[3] == "tag" {
            let tag = segs.get(4).copied().unwrap_or_default();
            if tag.is_empty() {
                return Err("Gitee Release Tag 链接缺少版本号".into());
            }
            return Ok(ResolvedReleaseSource::GiteeTag {
                direct_manifest_url: format!(
                    "{base}/releases/download/{tag}/{HOT_UPDATE_MANIFEST_FILENAME}"
                ),
                api_url: format!(
                    "https://gitee.com/api/v5/repos/{owner}/{repo}/releases/tags/{tag}"
                ),
                release_page_url: format!("{base}/releases/tag/{tag}"),
            });
        }
        if segs.len() == 2
            || (segs.len() == 3 && segs[2] == "releases")
            || (segs.len() == 4 && segs[2] == "releases" && segs[3] == "latest")
        {
            return Ok(ResolvedReleaseSource::GiteeLatestApi {
                api_url: format!("https://gitee.com/api/v5/repos/{owner}/{repo}/releases/latest"),
                repo_base_url: base.clone(),
                release_page_url: format!("{base}/releases"),
            });
        }
        return Err(
            "无法识别该 Gitee 链接，请粘贴官方仓库首页、Releases 页或具体版本 Tag 链接".into(),
        );
    }

    Err("安全策略已拦截：请使用官方 GitHub / Gitee Release 链接".into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Option<String>,
}

fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let cleaned = raw.trim().trim_start_matches(['v', 'V']);
    let without_build = cleaned.split('+').next()?;
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p.trim().to_string()).filter(|s| !s.is_empty())),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(ParsedSemver {
        major,
        minor,
        patch,
        prerelease: pre,
    })
}

pub fn normalize_semver(raw: &str) -> Option<String> {
    let p = parse_semver(raw)?;
    match p.prerelease {
        Some(pre) => Some(format!("{}.{}.{}-{pre}", p.major, p.minor, p.patch)),
        None => Some(format!("{}.{}.{}", p.major, p.minor, p.patch)),
    }
}

pub fn compare_semver(a: &str, b: &str) -> Option<Ordering> {
    let pa = parse_semver(a)?;
    let pb = parse_semver(b)?;
    let ord = (pa.major, pa.minor, pa.patch).cmp(&(pb.major, pb.minor, pb.patch));
    if ord != Ordering::Equal {
        return Some(ord);
    }
    match (&pa.prerelease, &pb.prerelease) {
        (None, None) => Some(Ordering::Equal),
        (Some(_), None) => Some(Ordering::Less),
        (None, Some(_)) => Some(Ordering::Greater),
        (Some(xa), Some(xb)) => Some(compare_prerelease(xa, xb)),
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(sa), Some(sb)) => {
                let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => sa.cmp(sb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotUpdateManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub version: String,
    #[serde(default)]
    pub min_core_version: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub full_release_url: Option<String>,
    pub hot_bundle: HotBundleDescriptor,
}

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotBundleDescriptor {
    pub filename: String,
    pub url: String,
    pub sha256: String,
    /// Offline Ed25519 signature (Base64 or 128-char hex) over `canonical_hot_update_signing_payload`.
    #[serde(default)]
    pub signature_ed25519: Option<String>,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub file_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotBundlePayload {
    pub schema_version: u32,
    pub version: String,
    #[serde(default)]
    pub min_core_version: Option<String>,
    #[serde(default)]
    pub notes: String,
    pub files: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedHotState {
    schema_version: u32,
    version: String,
    min_core_version: String,
    sha256: String,
    #[serde(default)]
    signature_ed25519: Option<String>,
    size_bytes: u64,
    file_count: usize,
    notes: String,
    source_url: String,
    applied_at: String,
    bundle_filename: String,
}

#[derive(Debug, Clone)]
struct ActiveHotOverlay {
    version: String,
    min_core_version: String,
    sha256: String,
    size_bytes: u64,
    file_count: usize,
    notes: String,
    source_url: String,
    applied_at: String,
    index_html: Option<Arc<str>>,
    css: HashMap<String, Arc<str>>,
    js: HashMap<String, Arc<str>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotUpdateCheckResult {
    /// `"hot_available"` | `"full_required"` | `"up_to_date"`
    pub state: String,
    pub core_version: String,
    pub effective_version: String,
    pub latest_version: String,
    pub min_core_version: String,
    pub published_at: Option<String>,
    pub notes: String,
    pub bundle_filename: String,
    pub bundle_size_bytes: u64,
    pub bundle_sha256: String,
    #[serde(default)]
    pub bundle_signature_ed25519: Option<String>,
    #[serde(default)]
    pub signature_verified: bool,
    pub bundle_file_count: usize,
    pub manifest_url: String,
    pub full_release_url: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotUpdateStatus {
    pub core_version: String,
    pub effective_version: String,
    pub hot_active: bool,
    pub signature_enforced: bool,
    pub active_version: Option<String>,
    pub active_min_core_version: Option<String>,
    pub active_applied_at: Option<String>,
    pub active_sha256: Option<String>,
    pub active_size_bytes: Option<u64>,
    pub active_file_count: Option<usize>,
    pub active_notes: Option<String>,
    pub active_source_url: Option<String>,
    pub release_url: String,
    pub auto_check: bool,
    pub last_check: Option<HotUpdateCheckResult>,
}

#[derive(Clone)]
pub struct HotUpdateService {
    store_dir: PathBuf,
    core_version: String,
    trusted_pubkeys: Arc<Vec<[u8; 32]>>,
    overlay: Arc<RwLock<Option<ActiveHotOverlay>>>,
    last_check: Arc<RwLock<Option<HotUpdateCheckResult>>>,
}

impl HotUpdateService {
    pub fn new(data_dir: PathBuf) -> Self {
        Self::with_core_version(data_dir, env!("CARGO_PKG_VERSION").to_string())
    }

    pub fn with_core_version(data_dir: PathBuf, core_version: String) -> Self {
        Self::with_trusted_public_keys(data_dir, core_version, compiled_trusted_pubkeys())
    }

    pub fn with_trusted_public_keys(
        data_dir: PathBuf,
        core_version: String,
        trusted_pubkeys: Vec<[u8; 32]>,
    ) -> Self {
        let store_dir = data_dir.join("hot-updates");
        let initial_overlay = load_persisted_overlay(&store_dir, &core_version, &trusted_pubkeys);
        Self {
            store_dir,
            core_version,
            trusted_pubkeys: Arc::new(trusted_pubkeys),
            overlay: Arc::new(RwLock::new(initial_overlay)),
            last_check: Arc::new(RwLock::new(None)),
        }
    }

    pub fn core_version(&self) -> &str {
        &self.core_version
    }

    pub fn get_index_html(&self) -> Option<Arc<str>> {
        self.overlay
            .read_unpoisoned()
            .as_ref()
            .and_then(|ov| ov.index_html.clone())
    }

    pub fn get_css(&self, clean_path: &str) -> Option<Arc<str>> {
        self.overlay
            .read_unpoisoned()
            .as_ref()
            .and_then(|ov| ov.css.get(clean_path).cloned())
    }

    pub fn get_js(&self, clean_path: &str) -> Option<Arc<str>> {
        self.overlay
            .read_unpoisoned()
            .as_ref()
            .and_then(|ov| ov.js.get(clean_path).cloned())
    }

    pub fn effective_version(&self) -> String {
        self.overlay
            .read_unpoisoned()
            .as_ref()
            .map(|ov| ov.version.clone())
            .unwrap_or_else(|| self.core_version.clone())
    }

    pub fn status(&self, cfg: &HotUpdateConfig) -> HotUpdateStatus {
        let ov = self.overlay.read_unpoisoned().clone();
        let last = self.last_check.read_unpoisoned().clone();
        let effective_version = ov
            .as_ref()
            .map(|o| o.version.clone())
            .unwrap_or_else(|| self.core_version.clone());
        HotUpdateStatus {
            core_version: self.core_version.clone(),
            effective_version,
            hot_active: ov.is_some(),
            signature_enforced: true,
            active_version: ov.as_ref().map(|o| o.version.clone()),
            active_min_core_version: ov.as_ref().map(|o| o.min_core_version.clone()),
            active_applied_at: ov.as_ref().map(|o| o.applied_at.clone()),
            active_sha256: ov.as_ref().map(|o| o.sha256.clone()),
            active_size_bytes: ov.as_ref().map(|o| o.size_bytes),
            active_file_count: ov.as_ref().map(|o| o.file_count),
            active_notes: ov.as_ref().map(|o| o.notes.clone()),
            active_source_url: ov.as_ref().map(|o| o.source_url.clone()),
            release_url: cfg.release_url.clone(),
            auto_check: cfg.auto_check,
            last_check: last,
        }
    }

    /// Checks for available updates from a user-supplied or saved Release URL.
    pub async fn check(&self, release_url: &str) -> Result<HotUpdateCheckResult, String> {
        let (manifest, final_manifest_url, fallback_release_page) =
            self.fetch_manifest(release_url).await?;
        let res = self.evaluate_manifest(&manifest, &final_manifest_url, &fallback_release_page)?;
        *self.last_check.write_unpoisoned() = Some(res.clone());
        Ok(res)
    }

    /// Downloads, verifies (Ed25519 signature + SHA-256 + allowlist + CSRF integrity), persists, and activates a hot update.
    pub async fn apply(
        &self,
        release_url: &str,
        expected_version: Option<&str>,
        expected_sha256: Option<&str>,
    ) -> Result<HotUpdateStatus, String> {
        let (manifest, logical_manifest_url, fallback_release_page) =
            self.fetch_manifest(release_url).await?;
        let eval =
            self.evaluate_manifest(&manifest, &logical_manifest_url, &fallback_release_page)?;
        if eval.state == "full_required" {
            return Err(format!(
                "v{} 需要核心程序升级（最低核心要求 v{}，当前核心 v{}），请前往 Release 页面下载完整安装包",
                eval.latest_version, eval.min_core_version, self.core_version
            ));
        }
        if eval.state == "up_to_date"
            || compare_semver(&eval.latest_version, &eval.effective_version)
                .is_none_or(|o| o != Ordering::Greater)
        {
            return Err(format!(
                "当前已是最新或更高版本（当前 v{}，远端 v{}），已拒绝重复应用或降级回放",
                eval.effective_version, eval.latest_version
            ));
        }
        if let Some(exp_ver) = expected_version.map(str::trim).filter(|s| !s.is_empty()) {
            let norm_exp = normalize_semver(exp_ver).unwrap_or_else(|| exp_ver.to_string());
            if norm_exp != eval.latest_version {
                return Err(format!(
                    "远端版本已变更为 v{}（预期 v{}），请重新检查更新后再确认升级",
                    eval.latest_version, norm_exp
                ));
            }
        }
        if let Some(exp_sha) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
            if !constant_time_hex_eq(exp_sha, &eval.bundle_sha256) {
                return Err("远端热更新包校验码已变更，请重新检查更新后再试".into());
            }
        }

        // Verify Ed25519 signature BEFORE downloading the compressed bundle to fail closed early.
        let _ = verify_ed25519_signature(
            &self.trusted_pubkeys,
            eval.bundle_signature_ed25519.as_deref(),
            &eval.latest_version,
            &eval.min_core_version,
            &eval.bundle_sha256,
        )?;

        let bundle_url =
            resolve_bundle_download_url(&logical_manifest_url, &manifest.hot_bundle.url)?;
        let (raw_bytes, _) = self
            .fetch_bounded_bytes(
                &bundle_url,
                MAX_BUNDLE_COMPRESSED_BYTES,
                Duration::from_secs(DOWNLOAD_TIMEOUT_SECS),
            )
            .await?;

        let svc = self.clone();
        let expected_sha = eval.bundle_sha256.clone();
        let sig = eval.bundle_signature_ed25519.clone();
        let latest_ver = eval.latest_version.clone();
        let min_core = eval.min_core_version.clone();
        let notes = eval.notes.clone();
        let src_url = release_url.trim().to_string();
        let bundle_fname = eval.bundle_filename.clone();
        tokio::task::spawn_blocking(move || {
            svc.install_verified_bundle_bytes(
                &raw_bytes,
                &expected_sha,
                sig.as_deref(),
                &latest_ver,
                &min_core,
                &notes,
                &src_url,
                &bundle_fname,
            )
        })
        .await
        .map_err(|e| format!("热更新安装任务异常中止：{e}"))??;

        let mut updated_eval = eval;
        updated_eval.effective_version = updated_eval.latest_version.clone();
        updated_eval.state = "up_to_date".into();
        *self.last_check.write_unpoisoned() = Some(updated_eval);

        Ok(self.status(&HotUpdateConfig {
            release_url: release_url.trim().to_string(),
            auto_check: false,
        }))
    }

    /// Validates (SHA-256 + Ed25519 signature BEFORE decompression + allowlist + CSRF integrity),
    /// atomically writes to `<data_dir>/hot-updates/`, and hot-swaps the in-memory UI overlay.
    #[allow(clippy::too_many_arguments)]
    pub fn install_verified_bundle_bytes(
        &self,
        raw_gz_bytes: &[u8],
        expected_sha256: &str,
        signature_ed25519: Option<&str>,
        expected_version: &str,
        expected_min_core: &str,
        notes: &str,
        source_url: &str,
        bundle_filename: &str,
    ) -> Result<(), String> {
        let actual_sha = hex::encode(Sha256::digest(raw_gz_bytes));
        if !constant_time_hex_eq(&actual_sha, expected_sha256) {
            return Err("热更新包 SHA-256 校验失败，已拒绝应用（文件可能已损坏或被篡改）".into());
        }

        let norm_expected_ver = normalize_semver(expected_version)
            .ok_or_else(|| format!("清单版本号无效：{expected_version}"))?;
        let norm_expected_min_core = normalize_semver(expected_min_core)
            .ok_or_else(|| format!("清单最低核心版本号无效：{expected_min_core}"))?;

        // Verify Ed25519 signature strictly BEFORE gzip decompression or JSON deserialization!
        let canonical_sig = verify_ed25519_signature(
            &self.trusted_pubkeys,
            signature_ed25519,
            &norm_expected_ver,
            &norm_expected_min_core,
            &actual_sha,
        )?;

        let overlay = decode_and_validate_bundle(
            raw_gz_bytes,
            &self.core_version,
            Some(&norm_expected_ver),
            &actual_sha,
            &norm_expected_min_core,
            notes,
            source_url,
            Utc::now().to_rfc3339(),
        )?;
        if overlay.min_core_version != norm_expected_min_core {
            return Err(format!(
                "热更新包内部最低核心版本要求（v{}）与已签名清单（v{}）不一致",
                overlay.min_core_version, norm_expected_min_core
            ));
        }

        create_private_dir_all(&self.store_dir)
            .map_err(|e| format!("无法创建热更新目录：{}", e))?;
        let safe_filename = sanitize_bundle_filename(bundle_filename, &overlay.version);
        let bundle_path = self.store_dir.join("active-bundle.json.gz");
        let meta_path = self.store_dir.join("active.json");
        let meta = PersistedHotState {
            schema_version: 1,
            version: overlay.version.clone(),
            min_core_version: overlay.min_core_version.clone(),
            sha256: overlay.sha256.clone(),
            signature_ed25519: Some(canonical_sig),
            size_bytes: overlay.size_bytes,
            file_count: overlay.file_count,
            notes: overlay.notes.clone(),
            source_url: overlay.source_url.clone(),
            applied_at: overlay.applied_at.clone(),
            bundle_filename: safe_filename,
        };
        let meta_bytes =
            serde_json::to_vec_pretty(&meta).map_err(|e| format!("序列化热更新元数据失败：{e}"))?;

        write_private_atomic(&bundle_path, raw_gz_bytes)
            .map_err(|e| format!("写入热更新包失败：{e}"))?;
        write_private_atomic(&meta_path, &meta_bytes)
            .map_err(|e| format!("写入热更新状态失败：{e}"))?;

        info!(
            version = %overlay.version,
            files = overlay.file_count,
            bytes = overlay.size_bytes,
            "Activated verified Web UI hot update"
        );
        *self.overlay.write_unpoisoned() = Some(overlay);
        Ok(())
    }

    /// Atomically clears the active hot-update overlay and restores built-in embedded UI assets.
    pub fn rollback(&self) -> Result<(), String> {
        *self.overlay.write_unpoisoned() = None;
        let meta_path = self.store_dir.join("active.json");
        let bundle_path = self.store_dir.join("active-bundle.json.gz");
        for path in [&meta_path, &bundle_path] {
            if path.exists() {
                std::fs::remove_file(path)
                    .map_err(|e| format!("清理热更新缓存失败 {}: {e}", path.display()))?;
            }
        }
        if let Some(ref mut last) = *self.last_check.write_unpoisoned() {
            last.effective_version = self.core_version.clone();
            if compare_semver(&last.latest_version, &self.core_version)
                .is_some_and(|o| o == Ordering::Greater)
            {
                let core_ok = compare_semver(&self.core_version, &last.min_core_version)
                    .is_some_and(|o| o != Ordering::Less);
                last.state = if core_ok {
                    "hot_available".into()
                } else {
                    "full_required".into()
                };
            }
        }
        info!("Rolled back Web UI hot update to built-in assets");
        Ok(())
    }

    fn evaluate_manifest(
        &self,
        manifest: &HotUpdateManifest,
        manifest_url: &str,
        fallback_release_page: &str,
    ) -> Result<HotUpdateCheckResult, String> {
        if manifest.schema_version != 1 {
            return Err(format!(
                "不支持的热更新清单格式版本（schema_version={}），请下载完整安装包升级",
                manifest.schema_version
            ));
        }
        let latest = normalize_semver(&manifest.version)
            .ok_or_else(|| format!("更新清单中的版本号无效：{}", manifest.version))?;
        let min_core = manifest
            .min_core_version
            .as_deref()
            .and_then(normalize_semver)
            .unwrap_or_else(|| self.core_version.clone());
        let sha = manifest.hot_bundle.sha256.trim().to_ascii_lowercase();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("更新清单缺少合法的 SHA-256 校验码".into());
        }
        if manifest.hot_bundle.url.trim().is_empty() {
            return Err("更新清单缺少热更新包下载地址".into());
        }

        let effective = self.effective_version();
        let core_compatible =
            compare_semver(&self.core_version, &min_core).is_some_and(|o| o != Ordering::Less);
        let newer_than_effective =
            compare_semver(&latest, &effective).is_some_and(|o| o == Ordering::Greater);

        let state = if !newer_than_effective {
            "up_to_date"
        } else if core_compatible {
            "hot_available"
        } else {
            "full_required"
        };

        let full_release_url = manifest
            .full_release_url
            .as_deref()
            .map(str::trim)
            .filter(|u| validate_webhook_url(u).is_ok())
            .unwrap_or(fallback_release_page)
            .to_string();

        let sig_verified = verify_ed25519_signature(
            &self.trusted_pubkeys,
            manifest.hot_bundle.signature_ed25519.as_deref(),
            &latest,
            &min_core,
            &sha,
        )
        .is_ok();

        Ok(HotUpdateCheckResult {
            state: state.into(),
            core_version: self.core_version.clone(),
            effective_version: effective,
            latest_version: latest,
            min_core_version: min_core,
            published_at: manifest.published_at.clone(),
            notes: manifest.notes.trim().to_string(),
            bundle_filename: manifest.hot_bundle.filename.trim().to_string(),
            bundle_size_bytes: manifest.hot_bundle.size_bytes,
            bundle_sha256: sha,
            bundle_signature_ed25519: manifest.hot_bundle.signature_ed25519.clone(),
            signature_verified: sig_verified,
            bundle_file_count: manifest.hot_bundle.file_count,
            manifest_url: manifest_url.to_string(),
            full_release_url,
            checked_at: Utc::now().to_rfc3339(),
        })
    }

    async fn fetch_manifest(
        &self,
        release_url: &str,
    ) -> Result<(HotUpdateManifest, String, String), String> {
        match resolve_release_source(release_url)? {
            ResolvedReleaseSource::DirectManifest {
                manifest_url,
                release_page_url,
                ..
            } => {
                let (bytes, final_url) = self
                    .fetch_bounded_bytes(
                        &manifest_url,
                        MAX_MANIFEST_BYTES,
                        Duration::from_secs(REQUEST_TIMEOUT_SECS),
                    )
                    .await
                    .map_err(|e| friendly_manifest_fetch_error(&e))?;
                let manifest: HotUpdateManifest = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("解析更新清单 JSON 失败：{e}"))?;
                Ok((manifest, final_url, release_page_url))
            }
            ResolvedReleaseSource::GiteeTag {
                direct_manifest_url,
                api_url,
                release_page_url,
            } => {
                if let Ok((bytes, final_url)) = self
                    .fetch_bounded_bytes(
                        &direct_manifest_url,
                        MAX_MANIFEST_BYTES,
                        Duration::from_secs(REQUEST_TIMEOUT_SECS),
                    )
                    .await
                {
                    if let Ok(manifest) = serde_json::from_slice::<HotUpdateManifest>(&bytes) {
                        return Ok((manifest, final_url, release_page_url));
                    }
                }
                let (manifest_url, resolved_page) = self
                    .resolve_gitee_api_manifest_url(&api_url, &release_page_url)
                    .await?;
                let (bytes, final_url) = self
                    .fetch_bounded_bytes(
                        &manifest_url,
                        MAX_MANIFEST_BYTES,
                        Duration::from_secs(REQUEST_TIMEOUT_SECS),
                    )
                    .await
                    .map_err(|e| friendly_manifest_fetch_error(&e))?;
                let manifest: HotUpdateManifest = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("解析 Gitee 更新清单 JSON 失败：{e}"))?;
                Ok((manifest, final_url, resolved_page))
            }
            ResolvedReleaseSource::GiteeLatestApi {
                api_url,
                repo_base_url,
                release_page_url,
            } => {
                let (manifest_url, resolved_page) = self
                    .resolve_gitee_api_manifest_url(&api_url, &repo_base_url)
                    .await
                    .map_err(|e| {
                        if e.contains("404") || e.contains("空") {
                            "该 Gitee 仓库尚未发布在线 Release，请先发布版本或改用 GitHub Release 链接".into()
                        } else {
                            e
                        }
                    })?;
                let (bytes, final_url) = self
                    .fetch_bounded_bytes(
                        &manifest_url,
                        MAX_MANIFEST_BYTES,
                        Duration::from_secs(REQUEST_TIMEOUT_SECS),
                    )
                    .await
                    .map_err(|e| friendly_manifest_fetch_error(&e))?;
                let manifest: HotUpdateManifest = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("解析 Gitee 更新清单 JSON 失败：{e}"))?;
                let page = if resolved_page.is_empty() {
                    release_page_url
                } else {
                    resolved_page
                };
                Ok((manifest, final_url, page))
            }
        }
    }

    async fn resolve_gitee_api_manifest_url(
        &self,
        api_url: &str,
        fallback_page: &str,
    ) -> Result<(String, String), String> {
        let (bytes, _) = self
            .fetch_bounded_bytes(
                api_url,
                MAX_MANIFEST_BYTES,
                Duration::from_secs(REQUEST_TIMEOUT_SECS),
            )
            .await?;
        let val: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| "Gitee 接口返回了非 JSON 数据".to_string())?;
        if val.is_null() {
            return Err("该 Gitee 仓库尚未发布任何 Release（接口返回空）".into());
        }
        let tag = val
            .get("tag_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let page = if !tag.is_empty() && fallback_page.contains("gitee.com/") {
            let repo_root = fallback_page
                .split("/releases")
                .next()
                .unwrap_or(fallback_page);
            format!("{repo_root}/releases/tag/{tag}")
        } else {
            fallback_page.to_string()
        };
        if let Some(assets) = val.get("assets").and_then(|v| v.as_array()) {
            for a in assets {
                let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if name == HOT_UPDATE_MANIFEST_FILENAME {
                    if let Some(dl) = a.get("browser_download_url").and_then(|v| v.as_str()) {
                        validate_webhook_url(dl).map_err(|_| {
                            "Gitee 返回的附件下载地址未通过 HTTPS 安全校验".to_string()
                        })?;
                        let dl_host = reqwest::Url::parse(dl)
                            .ok()
                            .and_then(|u| u.host_str().map(str::to_string))
                            .unwrap_or_default();
                        if !is_allowed_bundle_host("gitee.com", &dl_host) {
                            return Err(format!(
                                "Gitee 返回的附件主机（{dl_host}）不在官方域名白名单内，已拒绝"
                            ));
                        }
                        return Ok((dl.to_string(), page));
                    }
                }
            }
        }
        Err(format!(
            "该 Gitee Release{} 尚未附带热更新清单文件（{HOT_UPDATE_MANIFEST_FILENAME}），请使用 v0.5.2 及以上版本链接",
            if tag.is_empty() { String::new() } else { format!("（{tag}）") }
        ))
    }

    async fn fetch_bounded_bytes(
        &self,
        url: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<(Vec<u8>, String), String> {
        let initial_url = url.trim().to_string();
        let initial_host = reqwest::Url::parse(&initial_url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .unwrap_or_default();
        let mut current_url = initial_url.clone();
        // Preserve the last non-CDN logical URL on the origin host (e.g., GitHub's
        // `/releases/download/<tag>/mavltbackup-update.json` hop before jumping to signed
        // `release-assets.githubusercontent.com` CDN URLs) so relative bundle URLs resolve cleanly.
        let mut logical_url = initial_url;
        for hop in 0..=MAX_REDIRECT_HOPS {
            validate_webhook_url(&current_url)
                .map_err(|_| "更新地址未通过 HTTPS 安全策略校验".to_string())?;
            let (host, resolved_addrs) = validate_and_resolve_webhook_target(&current_url, false)
                .await
                .map_err(|e| format!("更新目标 DNS/IP 防 SSRF 校验未通过：{e}"))?;

            let hop_client = reqwest::Client::builder()
                .redirect(Policy::none())
                .no_proxy()
                .resolve_to_addrs(&host, &resolved_addrs)
                .connect_timeout(Duration::from_secs(12))
                .user_agent(format!("MarkBackup-Updater/{}", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|e| format!("初始化安全更新客户端失败：{e}"))?;

            let mut resp = hop_client
                .get(&current_url)
                .timeout(timeout)
                .header(
                    reqwest::header::ACCEPT,
                    "application/json, application/octet-stream, */*",
                )
                .header(reqwest::header::CACHE_CONTROL, "no-cache")
                .send()
                .await
                .map_err(|e| format!("网络请求失败（请检查网络连接）：{e}"))?;

            let status = resp.status();
            if status.is_redirection() {
                if hop >= MAX_REDIRECT_HOPS {
                    return Err("更新请求重定向次数过多，已中止".into());
                }
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "更新重定向响应缺少 Location 头".to_string())?;
                let base = reqwest::Url::parse(&current_url)
                    .map_err(|_| "无法解析重定向基地址".to_string())?;
                let next_parsed = base
                    .join(loc)
                    .map_err(|_| "更新重定向地址无效".to_string())?;
                let next_url = next_parsed.to_string();
                validate_webhook_url(&next_url)
                    .map_err(|_| "更新重定向目标违反 HTTPS/SSRF 安全策略".to_string())?;
                let next_host = next_parsed
                    .host_str()
                    .map(|h| h.to_ascii_lowercase())
                    .unwrap_or_default();
                if !is_allowed_bundle_host(&initial_host, &next_host) {
                    return Err(format!(
                        "更新重定向目标主机（{next_host}）超出受信任发布源范围，已拦截"
                    ));
                }
                if next_host == initial_host
                    || (initial_host == "www.github.com" && next_host == "github.com")
                    || (initial_host == "www.gitee.com" && next_host == "gitee.com")
                {
                    logical_url = next_url.clone();
                }
                current_url = next_url;
                continue;
            }

            if !status.is_success() {
                return Err(format!("HTTP {}", status.as_u16()));
            }
            if let Some(cl) = resp.content_length() {
                if cl > max_bytes as u64 {
                    return Err(format!("更新文件体积超出安全上限（{} 字节）", cl));
                }
            }
            let mut buf = Vec::with_capacity(
                resp.content_length()
                    .map(|n| (n as usize).min(max_bytes))
                    .unwrap_or(16 * 1024),
            );
            while let Some(data) = resp
                .chunk()
                .await
                .map_err(|e| format!("读取更新响应中断：{e}"))?
            {
                if buf.len().saturating_add(data.len()) > max_bytes {
                    return Err("更新文件体积超出安全上限，已中止下载".into());
                }
                buf.extend_from_slice(&data);
            }
            return Ok((buf, logical_url));
        }
        Err("更新请求重定向次数过多，已中止".into())
    }
}

fn friendly_manifest_fetch_error(raw: &str) -> String {
    if raw == "HTTP 404" {
        format!(
            "该 Release 尚未包含热更新清单（{HOT_UPDATE_MANIFEST_FILENAME}），请使用 v0.5.2 及以上版本的 Release 链接"
        )
    } else if raw == "HTTP 403" || raw == "HTTP 429" {
        format!("远端更新源访问受限（{raw}），请稍后重试或切换镜像源")
    } else {
        format!("拉取更新清单失败：{raw}")
    }
}

pub fn resolve_bundle_download_url(
    manifest_url: &str,
    raw_bundle_url: &str,
) -> Result<String, String> {
    let trimmed = raw_bundle_url.trim();
    if trimmed.is_empty() {
        return Err("热更新包地址为空".into());
    }
    let base = reqwest::Url::parse(manifest_url).map_err(|_| "无法解析清单基地址".to_string())?;
    let resolved_url = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        reqwest::Url::parse(trimmed).map_err(|_| "热更新包下载地址格式无效".to_string())?
    } else {
        base.join(trimmed)
            .map_err(|_| "无法拼接相对热更新包地址".to_string())?
    };
    let resolved = resolved_url.to_string();
    validate_webhook_url(&resolved)
        .map_err(|_| "热更新包下载地址未通过 HTTPS 安全策略校验".to_string())?;
    let manifest_host = base.host_str().unwrap_or_default();
    let bundle_host = resolved_url.host_str().unwrap_or_default();
    if !is_allowed_bundle_host(manifest_host, bundle_host) {
        return Err(format!(
            "热更新包下载地址主机（{bundle_host}）与清单源（{manifest_host}）不匹配，已拒绝跨源下载"
        ));
    }
    Ok(resolved)
}

#[allow(clippy::too_many_arguments)]
fn decode_and_validate_bundle(
    raw_gz_bytes: &[u8],
    core_version: &str,
    expected_version: Option<&str>,
    actual_sha256: &str,
    fallback_min_core: &str,
    fallback_notes: &str,
    source_url: &str,
    applied_at: String,
) -> Result<ActiveHotOverlay, String> {
    let decoder = GzDecoder::new(raw_gz_bytes);
    let mut limited = decoder.take((MAX_BUNDLE_UNCOMPRESSED_BYTES + 1) as u64);
    let mut json_bytes = Vec::new();
    limited
        .read_to_end(&mut json_bytes)
        .map_err(|e| format!("解压热更新包失败：{e}"))?;
    if json_bytes.len() > MAX_BUNDLE_UNCOMPRESSED_BYTES {
        return Err("热更新包解压后体积超出安全上限（12 MiB），已拒绝加载".into());
    }

    let payload: HotBundlePayload =
        serde_json::from_slice(&json_bytes).map_err(|e| format!("解析热更新包内容失败：{e}"))?;
    if payload.schema_version != 1 {
        return Err(format!(
            "不支持的热更新包格式版本：{}",
            payload.schema_version
        ));
    }
    let bundle_ver = normalize_semver(&payload.version)
        .ok_or_else(|| format!("热更新包内版本号无效：{}", payload.version))?;
    if compare_semver(&bundle_ver, core_version).is_none_or(|o| o == Ordering::Less) {
        return Err(format!(
            "热更新包版本（v{bundle_ver}）低于当前核心版本（v{core_version}），已拒绝降级加载"
        ));
    }
    if let Some(exp) = expected_version {
        let norm_exp = normalize_semver(exp).unwrap_or_else(|| exp.to_string());
        if bundle_ver != norm_exp {
            return Err(format!(
                "热更新包内部版本号（v{bundle_ver}）与清单版本（v{norm_exp}）不一致"
            ));
        }
    }
    let min_core = payload
        .min_core_version
        .as_deref()
        .and_then(normalize_semver)
        .unwrap_or_else(|| fallback_min_core.to_string());
    if compare_semver(core_version, &min_core).is_none_or(|o| o == Ordering::Less) {
        return Err(format!(
            "当前核心版本 v{core_version} 低于热更新包最低要求 v{min_core}"
        ));
    }
    if payload.files.is_empty() {
        return Err("热更新包不包含任何界面文件".into());
    }

    let mut index_html: Option<Arc<str>> = None;
    let mut css = HashMap::new();
    let mut js = HashMap::new();

    for (key, content) in payload.files {
        if !is_allowed_hot_asset_key(&key) {
            return Err(format!("热更新包包含未授权的文件路径：{key}"));
        }
        if key == "index.html" {
            if !content.contains(CSRF_META_PLACEHOLDER) {
                return Err("热更新包中的 index.html 缺少安全 CSRF 占位符，已拒绝加载".into());
            }
            index_html = Some(Arc::from(content));
        } else if let Some(rel) = key.strip_prefix("css/") {
            css.insert(rel.to_string(), Arc::from(content));
        } else if let Some(rel) = key.strip_prefix("js/") {
            js.insert(rel.to_string(), Arc::from(content));
        }
    }

    let file_count = css.len() + js.len() + usize::from(index_html.is_some());
    let notes = if payload.notes.trim().is_empty() {
        fallback_notes.trim().to_string()
    } else {
        payload.notes.trim().to_string()
    };

    Ok(ActiveHotOverlay {
        version: bundle_ver,
        min_core_version: min_core,
        sha256: actual_sha256.to_ascii_lowercase(),
        size_bytes: raw_gz_bytes.len() as u64,
        file_count,
        notes,
        source_url: source_url.to_string(),
        applied_at,
        index_html,
        css,
        js,
    })
}

fn load_persisted_overlay(
    store_dir: &Path,
    core_version: &str,
    trusted_pubkeys: &[[u8; 32]],
) -> Option<ActiveHotOverlay> {
    let meta_path = store_dir.join("active.json");
    let bundle_path = store_dir.join("active-bundle.json.gz");
    if !meta_path.is_file() || !bundle_path.is_file() {
        return None;
    }
    let meta_raw = std::fs::read(&meta_path).ok()?;
    let meta: PersistedHotState = serde_json::from_slice(&meta_raw).ok()?;

    // If the user upgraded to a newer full binary than the stored hot-update, deactivate stale overlay automatically.
    if compare_semver(&meta.version, core_version).is_none_or(|o| o == Ordering::Less) {
        info!(
            stored_hot = %meta.version,
            core = %core_version,
            "Built-in binary is newer than stored hot update; clearing stale overlay"
        );
        let _ = std::fs::remove_file(&meta_path);
        let _ = std::fs::remove_file(&bundle_path);
        return None;
    }

    let raw_gz = std::fs::read(&bundle_path).ok()?;
    let actual_sha = hex::encode(Sha256::digest(&raw_gz));
    if !constant_time_hex_eq(&actual_sha, &meta.sha256) {
        warn!("Persisted hot-update bundle failed SHA-256 check; falling back to built-in assets");
        return None;
    }

    if let Err(reason) = verify_ed25519_signature(
        trusted_pubkeys,
        meta.signature_ed25519.as_deref(),
        &meta.version,
        &meta.min_core_version,
        &actual_sha,
    ) {
        warn!(error = %reason, "Persisted hot-update bundle failed Ed25519 signature check; falling back to built-in assets");
        return None;
    }

    match decode_and_validate_bundle(
        &raw_gz,
        core_version,
        Some(&meta.version),
        &actual_sha,
        &meta.min_core_version,
        &meta.notes,
        &meta.source_url,
        meta.applied_at,
    ) {
        Ok(ov) => {
            info!(
                version = %ov.version,
                files = ov.file_count,
                "Loaded verified persisted Web UI hot update"
            );
            Some(ov)
        }
        Err(reason) => {
            warn!(error = %reason, "Rejected persisted hot-update bundle; falling back to built-in assets");
            None
        }
    }
}

fn sanitize_bundle_filename(raw: &str, version: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .trim();
    if base.is_empty()
        || base.contains("..")
        || base.bytes().any(|b| b <= 0x20 || b == b'/' || b == b'\\')
    {
        format!("mavltbackup-hot-{version}.json.gz")
    } else {
        base.to_string()
    }
}

fn constant_time_hex_eq(a: &str, b: &str) -> bool {
    let ab = a.trim().to_ascii_lowercase();
    let bb = b.trim().to_ascii_lowercase();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.bytes().zip(bb.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use tempfile::TempDir;

    fn make_gz_bundle(payload: &HotBundlePayload) -> (Vec<u8>, String) {
        let json = serde_json::to_vec(payload).unwrap();
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&json).unwrap();
        let gz = enc.finish().unwrap();
        let sha = hex::encode(Sha256::digest(&gz));
        (gz, sha)
    }

    fn make_signing_keypair() -> (ring::signature::Ed25519KeyPair, [u8; 32]) {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (kp, pk)
    }

    fn sign_bundle(
        kp: &ring::signature::Ed25519KeyPair,
        ver: &str,
        min_core: &str,
        sha: &str,
    ) -> String {
        let msg = canonical_hot_update_signing_payload(ver, min_core, sha);
        B64_STD.encode(kp.sign(&msg).as_ref())
    }

    #[test]
    fn resolves_github_gitee_and_direct_release_urls() {
        assert_eq!(
            resolve_release_source("https://github.com/loserkl/MavltBackup/releases").unwrap(),
            ResolvedReleaseSource::DirectManifest {
                manifest_url: "https://github.com/loserkl/MavltBackup/releases/latest/download/mavltbackup-update.json".into(),
                release_page_url: "https://github.com/loserkl/MavltBackup/releases".into(),
                source_kind: "github_latest",
            }
        );
        assert_eq!(
            resolve_release_source("https://github.com/loserkl/MavltBackup/releases/tag/v0.5.2").unwrap(),
            ResolvedReleaseSource::DirectManifest {
                manifest_url: "https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-update.json".into(),
                release_page_url: "https://github.com/loserkl/MavltBackup/releases/tag/v0.5.2".into(),
                source_kind: "github_tag",
            }
        );
        assert!(matches!(
            resolve_release_source("https://gitee.com/losertangxuesong/mavlt-backup/releases")
                .unwrap(),
            ResolvedReleaseSource::GiteeLatestApi { .. }
        ));
        assert!(matches!(
            resolve_release_source(
                "https://gitee.com/losertangxuesong/mavlt-backup/releases/tag/v0.5.2"
            )
            .unwrap(),
            ResolvedReleaseSource::GiteeTag { .. }
        ));

        // Third-party repos & arbitrary JSON origins must be rejected by default
        assert!(resolve_release_source("https://github.com/evil/fake/releases").is_err());
        assert!(resolve_release_source(
            "https://updates.example.com/mavlt/mavltbackup-update.json"
        )
        .is_err());
        // Custom source allowed only when explicitly opted in
        assert!(matches!(
            resolve_release_source_with_policy(
                "https://updates.example.com/mavlt/mavltbackup-update.json",
                true
            )
            .unwrap(),
            ResolvedReleaseSource::DirectManifest {
                source_kind: "direct_manifest",
                ..
            }
        ));

        // SSRF & non-HTTPS must be rejected
        assert!(resolve_release_source("http://github.com/loserkl/MavltBackup/releases").is_err());
        assert!(resolve_release_source("https://127.0.0.1/mavltbackup-update.json").is_err());
        assert!(resolve_release_source("https://169.254.169.254/latest.json").is_err());
    }

    #[test]
    fn compares_semver_and_resolves_relative_bundle_urls() {
        assert_eq!(compare_semver("v0.5.2", "0.5.1"), Some(Ordering::Greater));
        assert_eq!(compare_semver("0.5.2-hot1", "0.5.2"), Some(Ordering::Less));
        assert_eq!(
            compare_semver("0.5.2-hot2", "0.5.2-hot1"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_semver("0.5.2", "v0.5.2"), Some(Ordering::Equal));

        let joined = resolve_bundle_download_url(
            "https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-update.json",
            "mavltbackup-hot-0.5.2.json.gz",
        )
        .unwrap();
        assert_eq!(
            joined,
            "https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-hot-0.5.2.json.gz"
        );
        // Off-origin bundle URL must be rejected
        assert!(resolve_bundle_download_url(
            "https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-update.json",
            "https://evil.example.com/mavltbackup-hot-0.5.2.json.gz",
        )
        .is_err());
    }

    #[test]
    fn installs_persists_reloads_and_rolls_back_verified_hot_bundle() {
        let dir = TempDir::new().unwrap();
        let (kp, pk) = make_signing_keypair();
        let svc = HotUpdateService::with_trusted_public_keys(
            dir.path().to_path_buf(),
            "0.5.1".into(),
            vec![pk],
        );
        assert!(svc.get_index_html().is_none());

        let mut files = HashMap::new();
        files.insert(
            "index.html".into(),
            "<!doctype html><head><!--VP_CSRF_META--></head><body>HOT_V052</body>".into(),
        );
        files.insert(
            "js/views/rdp_viewer.js".into(),
            "// hot patched v0.5.2".into(),
        );
        let payload = HotBundlePayload {
            schema_version: 1,
            version: "0.5.2".into(),
            min_core_version: Some("0.5.1".into()),
            notes: "修复远程桌面细节".into(),
            files,
        };
        let (gz, sha) = make_gz_bundle(&payload);
        let sig = sign_bundle(&kp, "0.5.2", "0.5.1", &sha);

        // Missing or wrong signature must fail closed
        assert!(svc
            .install_verified_bundle_bytes(
                &gz,
                &sha,
                None,
                "0.5.2",
                "0.5.1",
                "unsigned",
                "https://github.com/loserkl/MavltBackup/releases",
                "mavltbackup-hot-0.5.2.json.gz",
            )
            .is_err());
        assert!(svc
            .install_verified_bundle_bytes(
                &gz,
                &sha,
                Some(&B64_STD.encode([0u8; 64])),
                "0.5.2",
                "0.5.1",
                "forged",
                "https://github.com/loserkl/MavltBackup/releases",
                "mavltbackup-hot-0.5.2.json.gz",
            )
            .is_err());

        // Wrong SHA-256 must fail
        assert!(svc
            .install_verified_bundle_bytes(
                &gz,
                &"0".repeat(64),
                Some(&sig),
                "0.5.2",
                "0.5.1",
                "bad",
                "https://github.com/loserkl/MavltBackup/releases",
                "mavltbackup-hot-0.5.2.json.gz",
            )
            .is_err());

        // Valid SHA-256 + Ed25519 signature installs and activates immediately
        svc.install_verified_bundle_bytes(
            &gz,
            &sha,
            Some(&sig),
            "0.5.2",
            "0.5.1",
            "修复远程桌面细节",
            "https://github.com/loserkl/MavltBackup/releases",
            "mavltbackup-hot-0.5.2.json.gz",
        )
        .unwrap();
        assert!(svc.get_index_html().unwrap().contains("HOT_V052"));
        assert_eq!(
            svc.get_js("views/rdp_viewer.js").unwrap().as_ref(),
            "// hot patched v0.5.2"
        );

        // Reloading service from disk with same trusted pubkey preserves active hot update
        let reloaded = HotUpdateService::with_trusted_public_keys(
            dir.path().to_path_buf(),
            "0.5.1".into(),
            vec![pk],
        );
        assert_eq!(reloaded.effective_version(), "0.5.2");
        assert!(reloaded.get_index_html().unwrap().contains("HOT_V052"));

        // Reloading with a different pubkey (simulating tampered disk overlay) rejects overlay
        let (_, other_pk) = make_signing_keypair();
        let rejected = HotUpdateService::with_trusted_public_keys(
            dir.path().to_path_buf(),
            "0.5.1".into(),
            vec![other_pk],
        );
        assert!(rejected.get_index_html().is_none());

        // Upgrading binary core past stored hot update automatically clears stale overlay
        let upgraded = HotUpdateService::with_trusted_public_keys(
            dir.path().to_path_buf(),
            "0.6.0".into(),
            vec![pk],
        );
        assert_eq!(upgraded.effective_version(), "0.6.0");
        assert!(upgraded.get_index_html().is_none());

        // Reinstall & verify explicit rollback
        svc.install_verified_bundle_bytes(
            &gz,
            &sha,
            Some(&sig),
            "0.5.2",
            "0.5.1",
            "test",
            "https://github.com/loserkl/MavltBackup/releases",
            "mavltbackup-hot-0.5.2.json.gz",
        )
        .unwrap();
        assert!(svc.get_index_html().is_some());
        svc.rollback().unwrap();
        assert!(svc.get_index_html().is_none());
    }

    #[test]
    fn rejects_disallowed_paths_missing_csrf_and_incompatible_min_core() {
        let dir = TempDir::new().unwrap();
        let (kp, pk) = make_signing_keypair();
        let svc = HotUpdateService::with_trusted_public_keys(
            dir.path().to_path_buf(),
            "0.5.1".into(),
            vec![pk],
        );

        // Disallowed path
        let mut bad_path_files = HashMap::new();
        bad_path_files.insert("../evil.js".into(), "alert(1)".into());
        let (gz1, sha1) = make_gz_bundle(&HotBundlePayload {
            schema_version: 1,
            version: "0.5.2".into(),
            min_core_version: Some("0.5.1".into()),
            notes: String::new(),
            files: bad_path_files,
        });
        let sig1 = sign_bundle(&kp, "0.5.2", "0.5.1", &sha1);
        assert!(svc
            .install_verified_bundle_bytes(
                &gz1,
                &sha1,
                Some(&sig1),
                "0.5.2",
                "0.5.1",
                "",
                "https://github.com/loserkl/MavltBackup/releases",
                "hot.json.gz"
            )
            .is_err());

        // index.html missing CSRF placeholder
        let mut bad_csrf = HashMap::new();
        bad_csrf.insert(
            "index.html".into(),
            "<html><body>no csrf</body></html>".into(),
        );
        let (gz2, sha2) = make_gz_bundle(&HotBundlePayload {
            schema_version: 1,
            version: "0.5.2".into(),
            min_core_version: Some("0.5.1".into()),
            notes: String::new(),
            files: bad_csrf,
        });
        let sig2 = sign_bundle(&kp, "0.5.2", "0.5.1", &sha2);
        assert!(svc
            .install_verified_bundle_bytes(
                &gz2,
                &sha2,
                Some(&sig2),
                "0.5.2",
                "0.5.1",
                "",
                "https://github.com/loserkl/MavltBackup/releases",
                "hot.json.gz"
            )
            .is_err());

        // Incompatible min_core_version
        let mut ok_files = HashMap::new();
        ok_files.insert("js/main.js".into(), "// ok".into());
        let (gz3, sha3) = make_gz_bundle(&HotBundlePayload {
            schema_version: 1,
            version: "0.6.0".into(),
            min_core_version: Some("0.6.0".into()),
            notes: String::new(),
            files: ok_files,
        });
        let sig3 = sign_bundle(&kp, "0.6.0", "0.6.0", &sha3);
        assert!(svc
            .install_verified_bundle_bytes(
                &gz3,
                &sha3,
                Some(&sig3),
                "0.6.0",
                "0.6.0",
                "",
                "https://github.com/loserkl/MavltBackup/releases",
                "hot.json.gz"
            )
            .is_err());
    }
}
