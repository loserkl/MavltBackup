//! Generator for ready-to-run Windows Server OpenSSH + least-privilege setup PowerShell scripts.

use crate::common::windows_path::{powershell_single_quote, to_windows_native_path};
use crate::error::{MavltBackupError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct WindowsSetupScriptOptions {
    /// SSH listening port (default 22).
    #[serde(default = "default_port")]
    pub ssh_port: u16,
    /// Optional single client IP or CIDR allowed in Windows Firewall (empty = Any).
    #[serde(default)]
    pub allowed_client_ip: Option<String>,
    /// Target Windows account username (e.g. `Administrator` or a new dedicated account `mvb-backup`).
    #[serde(default)]
    pub username: Option<String>,
    /// Whether to create a new dedicated local user account if it does not exist.
    #[serde(default)]
    pub create_user: bool,
    /// Optional SSH public key (`ssh-ed25519 AAAA...`) to install with strict NTFS ACLs.
    #[serde(default)]
    pub public_key: Option<String>,
    /// Optional backup directory path (`D:\Backups`) to grant read-only NTFS access to `username`.
    #[serde(default)]
    pub backup_dir: Option<String>,
    /// Include RDP security hardening snippet (allow TCP forwarding for SSH-RDP tunnel + keep 3389 local/private).
    #[serde(default)]
    pub enable_rdp_tunnel: bool,
    /// Configure Windows PowerShell as the default OpenSSH login shell (replaces legacy cmd.exe).
    #[serde(default = "default_true")]
    pub set_powershell_default: bool,
}

fn default_port() -> u16 {
    22
}

fn default_true() -> bool {
    true
}

fn validate_safe_username(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(MavltBackupError::Validation(
            "Windows 用户名仅允许字母、数字、点、下划线和短横线（1..=64 字符）".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_client_ip_or_cidr(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/'))
    {
        return Err(MavltBackupError::Validation(
            "允许来源 IP / CIDR 格式不正确（例如 192.168.1.10 或 10.0.0.0/24）".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_public_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.contains('\r') || trimmed.contains('\n') || trimmed.contains('\0') {
        return Err(MavltBackupError::Validation(
            "SSH 公钥只能为单行 OpenSSH 格式（例如 ssh-ed25519 AAAA...）".into(),
        ));
    }
    if !(trimmed.starts_with("ssh-ed25519 ")
        || trimmed.starts_with("ssh-rsa ")
        || trimmed.starts_with("ecdsa-sha2-"))
    {
        return Err(MavltBackupError::Validation(
            "SSH 公钥必须以 ssh-ed25519 / ssh-rsa / ecdsa-sha2- 开头（切勿粘贴私钥！）".into(),
        ));
    }
    if trimmed.len() > 4096 {
        return Err(MavltBackupError::Validation("SSH 公钥长度超出限制".into()));
    }
    Ok(trimmed.to_string())
}

/// Generates a clean, commented PowerShell administrator script that initializes OpenSSH Server
/// on Windows Server 2019/2022/2025 or Windows 10/11, configures firewall & strict ACLs
/// (automatically handling the `administrators_authorized_keys` quirk!), and prints the host SHA-256 fingerprint.
pub fn generate_windows_setup_script(opts: &WindowsSetupScriptOptions) -> Result<String> {
    let port = if opts.ssh_port == 0 {
        22
    } else {
        opts.ssh_port
    };
    let client_ip = match opts
        .allowed_client_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ip) => Some(validate_client_ip_or_cidr(ip)?),
        None => None,
    };
    let username = match opts
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(u) => Some(validate_safe_username(u)?),
        None => None,
    };
    let pubkey = match opts
        .public_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(k) => Some(validate_public_key(k)?),
        None => None,
    };
    let backup_dir_native = match opts
        .backup_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(d) => Some(to_windows_native_path(d)?),
        None => None,
    };

    let mut s = String::new();
    s.push_str("# ==========================================================================\n");
    s.push_str("# MavltBackup — Windows 服务器一键接入初始化脚本（请以管理员 PowerShell 运行）\n");
    s.push_str("# 适用系统: Windows Server 2019 / 2022 / 2025 及 Windows 10 / 11\n");
    s.push_str("# ==========================================================================\n");
    s.push_str("$ErrorActionPreference = 'Stop'\n\n");

    s.push_str("# 1. 安装并启动 Windows 内置 OpenSSH Server（若已通过 MSI 安装则直接启用）\n");
    s.push_str("if (-not (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {\n");
    s.push_str(
        "    $cap = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*'\n",
    );
    s.push_str("    if ($cap -and $cap.State -ne 'Installed') {\n");
    s.push_str("        Write-Host '[1/5] 正在安装 OpenSSH Server...' -ForegroundColor Cyan\n");
    s.push_str("        Add-WindowsCapability -Online -Name $cap.Name | Out-Null\n");
    s.push_str("    }\n");
    s.push_str("}\n");
    s.push_str("Set-Service -Name sshd -StartupType Automatic\n");
    s.push_str("Start-Service sshd\n\n");

    if opts.set_powershell_default {
        s.push_str(
            "# 1b. 将 OpenSSH 默认 Shell 设为 PowerShell（替代旧版 cmd.exe，中文与命令体验更好）\n",
        );
        s.push_str("$psExe = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'\n");
        s.push_str("if (Test-Path -LiteralPath $psExe) {\n");
        s.push_str("    if (-not (Test-Path -LiteralPath 'HKLM:\\SOFTWARE\\OpenSSH')) { New-Item -Path 'HKLM:\\SOFTWARE\\OpenSSH' -Force | Out-Null }\n");
        s.push_str("    New-ItemProperty -Path 'HKLM:\\SOFTWARE\\OpenSSH' -Name DefaultShell -Value $psExe -PropertyType String -Force | Out-Null\n");
        s.push_str("}\n\n");
    }

    if port != 22 || opts.enable_rdp_tunnel {
        s.push_str(
            "# 2. 更新 sshd_config（端口 / TCP 转发设置；无 BOM UTF-8 写入避免 sshd 拒载）\n",
        );
        s.push_str("$sshdCfg = 'C:\\ProgramData\\ssh\\sshd_config'\n");
        s.push_str("$utf8NoBom = New-Object System.Text.UTF8Encoding($false)\n");
        s.push_str("$cfgText = [System.IO.File]::ReadAllText($sshdCfg, $utf8NoBom)\n");
        if port != 22 {
            s.push_str(&format!(
                "if ($cfgText -match '(?m)^#?\\s*Port\\s+') {{\n    $cfgText = $cfgText -replace '(?m)^#?\\s*Port\\s+\\d+', 'Port {port}'\n}} else {{\n    $cfgText = \"Port {port}`r`n\" + $cfgText\n}}\n"
            ));
        }
        if opts.enable_rdp_tunnel {
            s.push_str("if ($cfgText -match '(?m)^#?\\s*AllowTcpForwarding\\s+') {\n");
            s.push_str("    $cfgText = $cfgText -replace '(?m)^#?\\s*AllowTcpForwarding\\s+\\S+', 'AllowTcpForwarding yes'\n");
            s.push_str("} elseif ($cfgText -match '(?m)^\\s*Match\\s+') {\n");
            s.push_str("    $cfgText = [regex]::Replace($cfgText, '(?m)^(?=\\s*Match\\s+)', \"AllowTcpForwarding yes`r`n\", 1)\n");
            s.push_str("} else {\n");
            s.push_str("    $cfgText += \"`r`nAllowTcpForwarding yes`r`n\"\n");
            s.push_str("}\n");
        }
        s.push_str("[System.IO.File]::WriteAllText($sshdCfg, $cfgText, $utf8NoBom)\n");
        s.push_str("Restart-Service sshd\n\n");
    }

    s.push_str("# 3. 配置 Windows 防火墙放行 SSH 端口\n");
    let rule_name = format!("MavltBackup-OpenSSH-{port}");
    s.push_str(&format!(
        "if (-not (Get-NetFirewallRule -Name {} -ErrorAction SilentlyContinue)) {{\n",
        powershell_single_quote(&rule_name)
    ));
    let remote_addr_arg = match &client_ip {
        Some(ip) => format!(" -RemoteAddress {}", powershell_single_quote(ip)),
        None => String::new(),
    };
    s.push_str(&format!(
        "    New-NetFirewallRule -Name {} -DisplayName {} -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort {port}{remote_addr_arg} | Out-Null\n",
        powershell_single_quote(&rule_name),
        powershell_single_quote(&format!("MavltBackup OpenSSH Server (TCP {port})"))
    ));
    s.push_str("}\n\n");

    if opts.create_user {
        if let Some(ref user) = username {
            s.push_str("# 4. 创建专用最小权限本地账号（若不存在）\n");
            s.push_str(&format!(
                "$targetUser = {}\n",
                powershell_single_quote(user)
            ));
            s.push_str(
                "if (-not (Get-LocalUser -Name $targetUser -ErrorAction SilentlyContinue)) {\n",
            );
            s.push_str(
                "    $pw = Read-Host \"请输入新账号 $targetUser 的初始强密码\" -AsSecureString\n",
            );
            s.push_str("    New-LocalUser -Name $targetUser -Password $pw -Description 'MavltBackup Dedicated Account' -PasswordNeverExpires | Out-Null\n");
            s.push_str("    Add-LocalGroupMember -Group 'Users' -Member $targetUser -ErrorAction SilentlyContinue\n");
            s.push_str("}\n\n");
        }
    }

    if let Some(ref dir) = backup_dir_native {
        if let Some(ref user) = username {
            let trimmed_dir = if dir.len() > 3 {
                dir.trim_end_matches('\\')
            } else {
                dir.as_str()
            };
            s.push_str("# 4b. 授予备份目录只读 NTFS 权限（最小权限原则）\n");
            s.push_str(&format!(
                "if (Test-Path -LiteralPath {dir_q}) {{\n    icacls {dir_q} /grant \"${{env:COMPUTERNAME}}\\{user}:(OI)(CI)(RX)\" /T /C | Out-Null\n}}\n\n",
                dir_q = powershell_single_quote(trimmed_dir),
                user = user
            ));
        }
    }

    if let Some(ref key) = pubkey {
        let user_expr = match &username {
            Some(u) => powershell_single_quote(u),
            None => "$env:USERNAME".to_string(),
        };
        s.push_str(
            "# 5. 安装 SSH 公钥并自动修复 Windows OpenSSH 严格 ACL（自动识别管理员组特例！）\n",
        );
        s.push_str(&format!("$pubKey = {}\n", powershell_single_quote(key)));
        s.push_str(&format!("$sshUser = {user_expr}\n"));
        s.push_str("$isAdminUser = $false\n");
        s.push_str("try {\n");
        s.push_str("    $admins = Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | ForEach-Object { ($_.Name -split '\\\\')[-1] }\n");
        s.push_str("    if ($admins -contains $sshUser) { $isAdminUser = $true }\n");
        s.push_str("} catch {}\n");
        s.push_str("if ($isAdminUser) {\n");
        s.push_str("    $authFile = 'C:\\ProgramData\\ssh\\administrators_authorized_keys'\n");
        s.push_str("    if (-not (Test-Path -LiteralPath $authFile)) { New-Item -ItemType File -Path $authFile -Force | Out-Null }\n");
        s.push_str("    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)\n");
        s.push_str(
            "    $existing = Get-Content -LiteralPath $authFile -ErrorAction SilentlyContinue\n",
        );
        s.push_str("    if ($existing -notcontains $pubKey) { [System.IO.File]::AppendAllText($authFile, \"$pubKey`r`n\", $utf8NoBom) }\n");
        s.push_str("    icacls $authFile /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null\n");
        s.push_str(
            "    Write-Host \"已写入管理员公钥并加固 ACL: $authFile\" -ForegroundColor Green\n",
        );
        s.push_str("} else {\n");
        s.push_str("    $profileDir = Join-Path 'C:\\Users' $sshUser\n");
        s.push_str("    $sshDir = Join-Path $profileDir '.ssh'\n");
        s.push_str("    New-Item -ItemType Directory -Path $sshDir -Force | Out-Null\n");
        s.push_str("    $authFile = Join-Path $sshDir 'authorized_keys'\n");
        s.push_str("    if (-not (Test-Path -LiteralPath $authFile)) { New-Item -ItemType File -Path $authFile -Force | Out-Null }\n");
        s.push_str("    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)\n");
        s.push_str(
            "    $existing = Get-Content -LiteralPath $authFile -ErrorAction SilentlyContinue\n",
        );
        s.push_str("    if ($existing -notcontains $pubKey) { [System.IO.File]::AppendAllText($authFile, \"$pubKey`r`n\", $utf8NoBom) }\n");
        s.push_str("    icacls $authFile /inheritance:r /grant \"${sshUser}:F\" /grant '*S-1-5-18:F' /grant '*S-1-5-32-544:F' | Out-Null\n");
        s.push_str(
            "    Write-Host \"已写入用户公钥并加固 ACL: $authFile\" -ForegroundColor Green\n",
        );
        s.push_str("}\n\n");
    }

    if opts.enable_rdp_tunnel {
        s.push_str("# 5b. 启用本地 RDP 服务（安全提示：建议在云安全组/公网防火墙关闭 3389，仅经 MavltBackup SSH 隧道访问）\n");
        s.push_str("Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 0\n");
        s.push_str("Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value 1\n");
        s.push_str("Start-Service TermService -ErrorAction SilentlyContinue\n\n");
    }

    s.push_str("# 6. 打印本机 SSH 主机密钥 SHA-256 指纹（用于在 MavltBackup 中核对并信任）\n");
    s.push_str("Write-Host \"`n=== Windows OpenSSH 初始化完成！请核对以下主机指纹 ===\" -ForegroundColor Green\n");
    s.push_str("Get-ChildItem 'C:\\ProgramData\\ssh\\ssh_host_*_key.pub' | ForEach-Object { ssh-keygen -lf $_.FullName }\n");

    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_windows_setup_script_basic_and_validation() {
        let script = generate_windows_setup_script(&WindowsSetupScriptOptions {
            ssh_port: 2222,
            allowed_client_ip: Some("192.168.1.50".into()),
            username: Some("mvb-backup".into()),
            create_user: true,
            public_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@mac".into()),
            backup_dir: Some("D:\\SQLBackups".into()),
            enable_rdp_tunnel: true,
            set_powershell_default: true,
        })
        .unwrap();
        assert!(script.contains("Port 2222"));
        assert!(script.contains("AllowTcpForwarding yes"));
        assert!(script.contains("UTF8Encoding($false)"));
        assert!(script.contains("DefaultShell"));
        assert!(!script.contains("-Encoding UTF8"));
        assert!(script.contains("(?m)^(?=\\s*Match\\s+)"));
        assert!(script.contains("administrators_authorized_keys"));
        assert!(script.contains("192.168.1.50"));
        assert!(script.contains("D:\\SQLBackups"));
        assert!(script.contains("ssh-keygen -lf"));

        // Reject private key or multiline injection
        assert!(generate_windows_setup_script(&WindowsSetupScriptOptions {
            public_key: Some("-----BEGIN OPENSSH PRIVATE KEY-----".into()),
            ..Default::default()
        })
        .is_err());
        assert!(generate_windows_setup_script(&WindowsSetupScriptOptions {
            username: Some("admin; Remove-Item C:\\".into()),
            ..Default::default()
        })
        .is_err());
    }
}
