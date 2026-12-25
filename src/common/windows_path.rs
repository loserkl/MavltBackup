//! Pure Windows remote path normalization, case-insensitive boundary checks,
//! NTFS/Win32 sensitive & destructive path guards, and PowerShell safe-quoting/encoding helpers.
//!
//! Canonical wire representation for Win32-OpenSSH SFTP:
//! - Virtual drive-list root: `"/"`
//! - Drive root: `"/C:/"` (trailing slash preserved because bare `"C:"` is drive-relative in Win32)
//! - Non-root path: `"/C:/Backups/sql"` (uppercase drive letter, forward slashes, no trailing slash)

use crate::error::{MavltBackupError, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

const MAX_ENCODED_CMD_CHARS: usize = 6_000;

/// Windows reserved DOS device names (case-insensitive, with or without extension).
const RESERVED_DEVICE_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn is_reserved_device_name(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or(&lower);
    RESERVED_DEVICE_NAMES.contains(&stem)
}

fn validate_windows_segment(seg: &str) -> Result<()> {
    if seg.is_empty() {
        return Ok(());
    }
    if seg == "." || seg == ".." {
        return Err(MavltBackupError::Security(
            "Windows 远端路径不能包含 '.' 或 '..' 遍历段".into(),
        ));
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        return Err(MavltBackupError::Security(format!(
            "Windows 路径段 '{seg}' 不能以点号或空格结尾"
        )));
    }
    if seg.contains(':') {
        return Err(MavltBackupError::Security(format!(
            "Windows 路径段 '{seg}' 包含非法冒号（已拦截 NTFS 备用数据流）"
        )));
    }
    if seg
        .chars()
        .any(|c| matches!(c, '*' | '?' | '"' | '<' | '>' | '|') || (c as u32) < 0x20)
    {
        return Err(MavltBackupError::Security(format!(
            "Windows 路径段 '{seg}' 包含非法文件名字符"
        )));
    }
    if is_reserved_device_name(seg) {
        return Err(MavltBackupError::Security(format!(
            "Windows 路径段 '{seg}' 命中系统保留设备名，已拦截"
        )));
    }
    Ok(())
}

/// Returns true if a raw path string looks like a Windows drive path (`C:\...`, `C:/...`, `/C:/...`).
pub fn looks_like_windows_path(raw: &str) -> bool {
    let s = raw.trim();
    let s = s.strip_prefix('/').unwrap_or(s);
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/' || bytes[2] == b'\\')
}

/// Normalizes a Windows remote path into canonical Win32-OpenSSH SFTP format:
/// - `""`, `"."`, `"~"` -> `"."`
/// - `"/"`, `"\\"` -> `"/"` (virtual drive list root)
/// - `"c:\\"` / `"C:/"` / `"/C:"` / `"/C:/"` -> `"/C:/"`
/// - `"d:\\Backups\\SQL\\"` -> `"/D:/Backups/SQL"`
///
/// Rejects UNC paths (`\\host\share`), Win32 device prefixes (`\\?\`, `\\.\`),
/// `..` traversal, NTFS Alternate Data Streams (`:`), reserved device names, and control chars.
pub fn normalize_windows_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "~" {
        return Ok(".".into());
    }
    if trimmed
        .bytes()
        .any(|b| b == 0 || b == b'\r' || b == b'\n' || b < 0x20)
    {
        return Err(MavltBackupError::Security(
            "Windows 远端路径不能包含 NUL 或控制字符".into(),
        ));
    }
    if trimmed == "/" || trimmed == "\\" {
        return Ok("/".into());
    }
    // Block UNC shares (`\\server\share`, `//server/share`) and Win32 device namespace (`\\?\`, `\\.\`)
    if trimmed.starts_with("\\\\") || trimmed.starts_with("//") {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：禁止使用 UNC 网络共享路径或 Win32 设备前缀路径".into(),
        ));
    }

    let slashed = trimmed.replace('\\', "/");
    let without_lead = slashed.strip_prefix('/').unwrap_or(&slashed);
    let bytes = without_lead.as_bytes();

    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err(MavltBackupError::Validation(format!(
            "Windows 远端路径 '{trimmed}' 必须包含盘符（例如 C:/Backups 或 D:\\SQLBackups）或虚拟根目录 '/'"
        )));
    }
    if bytes.len() > 2 && bytes[2] != b'/' {
        return Err(MavltBackupError::Validation(format!(
            "Windows 远端路径 '{trimmed}' 盘符后必须紧跟 '/' 或 '\\'（不支持盘符相对路径）"
        )));
    }

    let drive = (bytes[0] as char).to_ascii_uppercase();
    let rest = if bytes.len() > 2 {
        &without_lead[3..]
    } else {
        ""
    };

    let mut segs = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() {
            continue;
        }
        validate_windows_segment(seg)?;
        segs.push(seg);
    }

    if segs.is_empty() {
        Ok(format!("/{drive}:/"))
    } else {
        Ok(format!("/{drive}:/{}", segs.join("/")))
    }
}

/// Converts a canonical Windows SFTP path (`/C:/Backups/a.bak`) into native Windows syntax (`C:\Backups\a.bak`).
pub fn to_windows_native_path(raw: &str) -> Result<String> {
    let canon = normalize_windows_path(raw)?;
    if canon == "/" || canon == "." {
        return Err(MavltBackupError::Validation(format!(
            "路径 '{canon}' 不是具体的 Windows 盘符路径"
        )));
    }
    let without_lead = canon.strip_prefix('/').unwrap_or(&canon);
    Ok(without_lead.replace('/', "\\"))
}

/// Formats a canonical Windows SFTP path for human display (`/` -> `/`, `/C:/Backups` -> `C:\Backups`).
pub fn format_windows_display_path(canonical: &str) -> String {
    if canonical == "/" || canonical == "." {
        return canonical.to_string();
    }
    if looks_like_windows_path(canonical) {
        let without_lead = canonical.strip_prefix('/').unwrap_or(canonical);
        without_lead.replace('/', "\\")
    } else {
        canonical.to_string()
    }
}

/// Validates a single Windows filename or folder name.
pub fn validate_windows_entry_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(MavltBackupError::Validation(
            "名称长度必须在 1..=255 字节之间".into(),
        ));
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(MavltBackupError::Security(format!(
            "无效的文件或目录名 '{trimmed}'"
        )));
    }
    validate_windows_segment(trimmed)?;
    Ok(trimmed.to_string())
}

/// Joins a canonical Windows remote base path and a validated child segment.
pub fn join_windows_path(base: &str, name: &str) -> String {
    if base == "/" {
        let trimmed = name.trim().trim_matches(['/', '\\']);
        if trimmed.len() == 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':'
        {
            return format!(
                "/{}:/",
                (trimmed.as_bytes()[0] as char).to_ascii_uppercase()
            );
        }
        return format!("/{trimmed}");
    }
    if base.ends_with('/') {
        format!("{base}{name}")
    } else {
        format!("{base}/{name}")
    }
}

/// Returns the parent directory of a canonical Windows SFTP path:
/// - `/C:/Backups/a.bak` -> `Some("/C:/Backups")`
/// - `/C:/Backups` -> `Some("/C:/")`
/// - `/C:/` -> `Some("/")` (virtual drive list root)
/// - `/` -> `None`
pub fn parent_windows_path(path: &str) -> Option<String> {
    let Ok(clean) = normalize_windows_path(path) else {
        return None;
    };
    if clean == "/" || clean == "." {
        return None;
    }
    // Drive root like "/C:/"
    if clean.len() == 4 && clean.ends_with(":/") {
        return Some("/".into());
    }
    let idx = clean.rfind('/')?;
    if idx <= 3 {
        // Parent is the drive root "/C:/"
        Some(format!("{}/", &clean[..3]))
    } else {
        Some(clean[..idx].to_string())
    }
}

/// Returns the file or directory basename for a canonical Windows path.
pub fn windows_path_basename(path: &str) -> String {
    let clean = path.trim_end_matches('/');
    if clean.is_empty() || clean == "/" {
        return "/".into();
    }
    if clean.len() == 3 && clean.starts_with('/') && clean.ends_with(':') {
        return format!("{}\\", &clean[1..]);
    }
    clean.rsplit('/').next().unwrap_or(clean).to_string()
}

/// Case-insensitive full-segment Windows directory boundary check.
/// Ensures `/C:/Backups` matches `/c:/backups` and `/C:/BACKUPS/sql`, never `/C:/Backups2`.
pub fn is_canonical_windows_path_within_roots(
    canonical_path: &str,
    canonical_roots: &[String],
) -> bool {
    let Ok(clean_path) = normalize_windows_path(canonical_path) else {
        return false;
    };
    if clean_path == "." {
        return false;
    }
    let path_lower = clean_path.to_ascii_lowercase();
    let path_segs: Vec<&str> = path_lower.split('/').filter(|s| !s.is_empty()).collect();

    for root in canonical_roots {
        let Ok(clean_root) = normalize_windows_path(root) else {
            continue;
        };
        if clean_root == "." {
            continue;
        }
        if clean_root == "/" {
            return true;
        }
        if clean_path == "/" {
            // Virtual root "/" is outside any drive-scoped allowed root
            continue;
        }
        let root_lower = clean_root.to_ascii_lowercase();
        let root_segs: Vec<&str> = root_lower.split('/').filter(|s| !s.is_empty()).collect();
        if path_segs.len() >= root_segs.len() && path_segs[..root_segs.len()] == root_segs[..] {
            return true;
        }
    }
    false
}

/// Extracts the drive-independent lowercased subpath (e.g. `"/C:/Windows/System32"` -> `"/windows/system32"`).
fn drive_subpath_lower(canonical_win: &str) -> Option<String> {
    if canonical_win.len() < 4 || !canonical_win.starts_with('/') {
        return None;
    }
    let lower = canonical_win.to_ascii_lowercase();
    let sub = &lower[3..];
    if sub.is_empty() {
        Some("/".into())
    } else {
        Some(sub.to_string())
    }
}

/// Blocks direct reading/downloading of highly sensitive Windows OS credential hives, AD databases, and SSH/TLS keys.
pub fn guard_windows_sensitive_read_path(path: &str) -> Result<()> {
    let clean = normalize_windows_path(path)?;
    if clean == "/" || clean == "." {
        return Ok(());
    }
    let Some(sub) = drive_subpath_lower(&clean) else {
        return Ok(());
    };
    let is_reg_hive = matches!(
        sub.as_str(),
        "/windows/system32/config"
            | "/windows/system32/config/sam"
            | "/windows/system32/config/system"
            | "/windows/system32/config/security"
            | "/windows/system32/config/default"
            | "/windows/ntds"
            | "/windows/ntds/ntds.dit"
            | "/programdata/ssh"
            | "/programdata/ssh/administrators_authorized_keys"
    ) || sub.starts_with("/windows/system32/config/regback/")
        || sub.starts_with("/windows/repair/");

    let is_programdata_ssh_key = sub.starts_with("/programdata/ssh/ssh_host_")
        && !sub.ends_with(".pub")
        && (sub.ends_with("_key") || sub.ends_with(".key") || sub.ends_with(".pem"));

    let is_user_ssh_key = sub.ends_with("/.ssh")
        || (sub.contains("/.ssh/")
            && (sub.ends_with("/authorized_keys")
                || sub.contains("/.ssh/id_")
                || sub.ends_with(".pem")
                || sub.ends_with(".key"))
            && !sub.ends_with(".pub"));

    let is_cert_private_bundle = sub.ends_with(".pfx") || sub.ends_with(".p12");

    if is_reg_hive || is_programdata_ssh_key || is_user_ssh_key || is_cert_private_bundle {
        return Err(MavltBackupError::Security(format!(
            "安全策略已拦截：禁止直接读取 Windows 高危系统凭据、注册表配置单元或私钥文件 `{}`",
            format_windows_display_path(&clean)
        )));
    }
    Ok(())
}

/// Blocks destructive mutations (`delete`, `rename`, `move`) on virtual root, drive roots, and critical Windows OS directories.
pub fn guard_windows_destructive_path(path: &str) -> Result<()> {
    let clean = normalize_windows_path(path)?;
    if clean == "." || clean == "/" {
        return Err(MavltBackupError::Security(
            "安全策略已拦截：禁止对根目录执行删除或重命名操作".into(),
        ));
    }
    if clean.len() == 4 && clean.ends_with(":/") {
        return Err(MavltBackupError::Security(format!(
            "安全策略已拦截：禁止对磁盘根目录 `{}` 执行删除或重命名操作",
            format_windows_display_path(&clean)
        )));
    }
    let Some(sub) = drive_subpath_lower(&clean) else {
        return Ok(());
    };
    const PROTECTED: &[&str] = &[
        "/windows",
        "/windows/system32",
        "/windows/syswow64",
        "/windows/system32/config",
        "/windows/system32/drivers",
        "/program files",
        "/program files (x86)",
        "/programdata",
        "/programdata/ssh",
        "/users",
        "/boot",
        "/recovery",
        "/system volume information",
        "/$recycle.bin",
        "/perflogs",
    ];
    if PROTECTED.contains(&sub.as_str()) {
        return Err(MavltBackupError::Security(format!(
            "安全策略已拦截：禁止对 Windows 关键系统目录 `{}` 执行删除或重命名操作",
            format_windows_display_path(&clean)
        )));
    }
    Ok(())
}

/// Wraps a string in a PowerShell single-quoted literal (`'` doubled to `''`).
/// In PowerShell, single-quoted strings never expand `$variables`, backticks, or subexpressions.
pub fn powershell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Encodes a PowerShell script as UTF-16LE Base64 for `-EncodedCommand`.
pub fn encode_powershell_utf16le_b64(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    B64.encode(&bytes)
}

/// Builds a shell-neutral PowerShell invocation that works identically regardless of whether
/// Win32-OpenSSH's default shell is `cmd.exe`, `powershell.exe`, or `pwsh.exe`, while forcing
/// clean UTF-8 (no BOM) console output to eliminate GBK/CP936 garbling.
pub fn build_powershell_invocation(script: &str) -> (String, Option<Vec<u8>>) {
    const UTF8_PRELUDE: &str = "$ProgressPreference='SilentlyContinue';\
$OutputEncoding=[System.Text.UTF8Encoding]::new($false);\
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);\
[Console]::InputEncoding=[System.Text.UTF8Encoding]::new($false);\n";

    let full = format!("{UTF8_PRELUDE}{script}");
    let encoded = encode_powershell_utf16le_b64(&full);
    if encoded.len() <= MAX_ENCODED_CMD_CHARS {
        (
            format!(
                "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}"
            ),
            None,
        )
    } else {
        let mut stdin = full.into_bytes();
        if !stdin.ends_with(b"\n") {
            stdin.push(b'\n');
        }
        (
            "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -".into(),
            Some(stdin),
        )
    }
}

/// Validates ZIP archive entry names before Windows extraction to block Zip-Slip,
/// absolute/drive paths, NTFS ADS, reserved names, and excessive entry counts.
pub fn validate_windows_zip_members(listing: &str) -> Result<usize> {
    let mut count = 0usize;
    for raw in listing.lines() {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        count += 1;
        if count > 10_000 {
            return Err(MavltBackupError::Security(
                "安全策略已拦截：压缩包内条目超过 10,000 个安全上限，请手动解压".into(),
            ));
        }
        if entry.starts_with('/') || entry.starts_with('\\') || looks_like_windows_path(entry) {
            return Err(MavltBackupError::Security(format!(
                "安全策略已拦截（Zip-Slip 防护）：压缩包包含绝对或盘符路径 `{entry}`"
            )));
        }
        for seg in entry.split(['/', '\\']) {
            if seg.is_empty() {
                continue;
            }
            if seg == ".." || seg == "." {
                return Err(MavltBackupError::Security(format!(
                    "安全策略已拦截（Zip-Slip 防护）：压缩包包含越权相对路径 `{entry}`"
                )));
            }
            validate_windows_segment(seg)?;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_windows_paths() {
        assert_eq!(normalize_windows_path("").unwrap(), ".");
        assert_eq!(normalize_windows_path(".").unwrap(), ".");
        assert_eq!(normalize_windows_path("~").unwrap(), ".");
        assert_eq!(normalize_windows_path("/").unwrap(), "/");
        assert_eq!(normalize_windows_path("\\").unwrap(), "/");
        assert_eq!(normalize_windows_path("c:").unwrap(), "/C:/");
        assert_eq!(normalize_windows_path("c:\\").unwrap(), "/C:/");
        assert_eq!(normalize_windows_path("/c:/").unwrap(), "/C:/");
        assert_eq!(
            normalize_windows_path("d:\\SQL Backups\\daily\\").unwrap(),
            "/D:/SQL Backups/daily"
        );
        assert_eq!(
            normalize_windows_path("/d:/SQL Backups//daily").unwrap(),
            "/D:/SQL Backups/daily"
        );
        assert_eq!(
            to_windows_native_path("/D:/SQL Backups/a.bak").unwrap(),
            "D:\\SQL Backups\\a.bak"
        );
        assert_eq!(to_windows_native_path("/C:/").unwrap(), "C:\\");
    }

    #[test]
    fn test_windows_path_blocks_traversal_unc_ads_and_reserved() {
        for bad in [
            "\\\\192.168.1.10\\c$\\Windows",
            "//192.168.1.10/share",
            "\\\\?\\C:\\Windows",
            "\\\\.\\PhysicalDrive0",
            "C:\\Backups\\..\\Windows\\System32",
            "C:relative\\path",
            "C:\\Backups\\file.txt:hidden_stream",
            "C:\\Backups\\NUL.txt",
            "C:\\Backups\\CON",
            "C:\\Windows\\System32\\config\\SAM.",
            "C:\\Backups\\a\0b",
            "relative/path",
        ] {
            assert!(
                normalize_windows_path(bad).is_err(),
                "must reject dangerous Windows path: {bad}"
            );
        }
    }

    #[test]
    fn test_windows_case_insensitive_confinement() {
        let roots = vec!["D:\\Backups".to_string(), "C:/inetpub/logs".to_string()];
        assert!(is_canonical_windows_path_within_roots(
            "/d:/backups",
            &roots
        ));
        assert!(is_canonical_windows_path_within_roots(
            "/D:/BACKUPS/sql/2026.bak",
            &roots
        ));
        assert!(is_canonical_windows_path_within_roots(
            "/c:/INETPUB/logs/w3svc1/u.log",
            &roots
        ));

        assert!(!is_canonical_windows_path_within_roots(
            "/D:/Backups2/a.bak",
            &roots
        ));
        assert!(!is_canonical_windows_path_within_roots("/D:/", &roots));
        assert!(!is_canonical_windows_path_within_roots("/", &roots));
        assert!(!is_canonical_windows_path_within_roots(
            "/C:/Windows/System32",
            &roots
        ));
    }

    #[test]
    fn test_windows_sensitive_and_destructive_guards() {
        for sens in [
            "C:\\Windows\\System32\\config\\SAM",
            "/c:/windows/system32/config/system",
            "D:\\Windows\\NTDS\\ntds.dit",
            "C:\\ProgramData\\ssh\\ssh_host_ed25519_key",
            "C:\\ProgramData\\ssh\\administrators_authorized_keys",
            "C:\\Users\\admin\\.ssh\\id_rsa",
            "D:\\certs\\server.pfx",
        ] {
            assert!(
                guard_windows_sensitive_read_path(sens).is_err(),
                "must block sensitive read: {sens}"
            );
        }
        assert!(guard_windows_sensitive_read_path("C:\\ProgramData\\ssh\\sshd_config").is_ok());
        assert!(guard_windows_sensitive_read_path(
            "C:\\ProgramData\\ssh\\ssh_host_ed25519_key.pub"
        )
        .is_ok());

        for crit in [
            "/",
            "C:\\",
            "/D:/",
            "C:\\Windows",
            "c:/windows/system32",
            "C:\\Program Files",
            "C:\\Users",
            "C:\\ProgramData\\ssh",
        ] {
            assert!(
                guard_windows_destructive_path(crit).is_err(),
                "must block destructive op: {crit}"
            );
        }
        assert!(guard_windows_destructive_path("D:\\Backups\\old.bak").is_ok());
    }

    #[test]
    fn test_windows_parent_and_join() {
        assert_eq!(
            parent_windows_path("/D:/Backups/sql/a.bak").as_deref(),
            Some("/D:/Backups/sql")
        );
        assert_eq!(parent_windows_path("/D:/Backups").as_deref(), Some("/D:/"));
        assert_eq!(parent_windows_path("/D:/").as_deref(), Some("/"));
        assert_eq!(parent_windows_path("/"), None);

        assert_eq!(join_windows_path("/", "d:"), "/D:/");
        assert_eq!(join_windows_path("/D:/", "Backups"), "/D:/Backups");
        assert_eq!(
            join_windows_path("/D:/Backups", "db.bak"),
            "/D:/Backups/db.bak"
        );
    }

    #[test]
    fn test_powershell_invocation_uses_encoded_command() {
        let (cmd, stdin) = build_powershell_invocation("Write-Output '你好 Windows'");
        assert!(cmd.contains("-EncodedCommand "));
        assert!(stdin.is_none());
        let big = "Write-Output 'x'\n".repeat(400);
        let (cmd2, stdin2) = build_powershell_invocation(&big);
        assert!(cmd2.contains("-Command -"));
        assert!(stdin2.is_some());
    }
}
