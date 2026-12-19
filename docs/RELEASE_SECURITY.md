# MavltBackup 发布安全、依赖审计与签名公证规范

本文档定义面向终端安装者的可重复、最小信任发布流程。**发布签名凭据（Apple Developer ID 证书、App-Specific Password、Windows 代码签名证书、Cosign 私钥）仅允许存放在受保护的发布 CI 机密库中，绝不得提交到代码仓库或存放在开发工作区。**

---

## 一、依赖安全与构建完整性检查

每次发布前在锁定依赖（`--locked`）状态下执行以下检查，任一项失败即中止发布：

```bash
# 1. 单元 + 集成 + 安全边界测试 + 静态检查
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo run --locked -- --config config.example.toml validate
git diff --check

# 2. RustSec 漏洞公告审计（需在 CI 或联网环境安装 cargo-audit）
cargo audit --deny warnings

# 3. 依赖许可证、源白名单与撤回版本检查（使用仓库根目录 deny.toml）
cargo deny check advisories bans sources licenses

# 4. 生成 CycloneDX / SPDX SBOM（可选，推荐随 Release 附带）
# cargo cyclonedx --format json
```

---

## 二、macOS 代码签名、Hardened Runtime 与 Apple 公证（Notarization）

由于 MavltBackup 在 macOS 上使用原生 `LocalAuthentication`（Touch ID）和 `Security`（Keychain `kSecAccessControlBiometryCurrentSet`），正式分发的二进制或 `.app` 包**必须**使用受信任的 **Developer ID Application** 证书签名、开启 **Hardened Runtime** 并完成 Apple 公证；否则不同构建的签名哈希变化会导致 macOS Keychain 拒绝静默访问已绑定的生物识别密钥，或被 Gatekeeper 拦截。

### 1. 构建 Universal 或分架构 Release 二进制

```bash
# Apple Silicon
cargo build --release --locked --target aarch64-apple-darwin
# Intel x86_64
cargo build --release --locked --target x86_64-apple-darwin
# 可选合并为 Universal Binary
lipo -create \
  target/aarch64-apple-darwin/release/mavltbackup \
  target/x86_64-apple-darwin/release/mavltbackup \
  -output dist/mavltbackup-macos-universal
```

### 2. 开启 Hardened Runtime 签名（使用最小权限 Entitlements）

最小权限 `entitlements.plist`（**不开启** `allow-jit`、`allow-unsigned-executable-memory`、`disable-library-validation`）：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.allow-jit</key>
  <false/>
  <key>com.apple.security.cs.disable-library-validation</key>
  <false/>
</dict>
</plist>
```

执行签名与校验（由设备所有者或受信 CI 注入 `$APPLE_SIGN_IDENTITY`）：

```bash
codesign --force --options runtime --timestamp \
  --entitlements entitlements.plist \
  --sign "$APPLE_SIGN_IDENTITY" \
  dist/mavltbackup-macos-universal

codesign --verify --deep --strict --verbose=2 dist/mavltbackup-macos-universal
```

### 3. 提交 Apple 公证（`notarytool`）

```bash
# 打包为 ZIP（或 DMG/.pkg）提交公证
ditto -c -k --keepParent dist/mavltbackup-macos-universal dist/mavltbackup-macos-universal.zip

xcrun notarytool submit dist/mavltbackup-macos-universal.zip \
  --apple-id "$APPLE_ID" \
  --team-id "$APPLE_TEAM_ID" \
  --password "$APPLE_APP_SPECIFIC_PASSWORD" \
  --wait

# 若分发 .dmg / .app / .pkg，执行装订（staple）与 Gatekeeper 校验：
# xcrun stapler staple dist/MavltBackup.dmg
# spctl --assess --type open --context context:primary-signature -v dist/MavltBackup.dmg
```

---

## 三、Windows Authenticode 代码签名

使用受信任 CA 签发的 OV/EV 代码签名证书（推荐 Azure Trusted Signing / HSM / 云 KMS 托管，私钥不落盘）：

```powershell
cargo build --release --locked --target x86_64-pc-windows-msvc

signtool sign /fd SHA256 /td SHA256 `
  /tr http://timestamp.digicert.com `
  /sha1 "$env:WIN_CERT_THUMBPRINT" `
  target\x86_64-pc-windows-msvc\release\mavltbackup.exe

signtool verify /pa /v target\x86_64-pc-windows-msvc\release\mavltbackup.exe
```

---

## 四、Linux 发布制品校验和与离线验签

```bash
cargo build --release --locked --target x86_64-unknown-linux-gnu

# 生成 SHA-256 清单
(cd dist && shasum -a 256 mavltbackup-* > SHA256SUMS)

# 使用 Sigstore Cosign（OIDC 无长期私钥）或发布 GPG 公钥签名 SHA256SUMS
# cosign sign-blob --yes --bundle dist/SHA256SUMS.sigstore.json dist/SHA256SUMS
```

---

## 五、最小 CI 权限、打包白名单与仓库防泄露规范

1. **最小 CI 权限**：发布与测试工作流顶部默认声明 `permissions: contents: read`，仅在真正上传 Release 资产的隔离发布 Job 上单独授予最小所需权限；PR 构建绝不暴露任何签名证书或公证凭据。
2. **打包白名单（禁止打包数据目录与敏感产物）**：
   - 仅允许打入构建产物二进制、`config.example.toml`、`README.md`、`LICENSE`（如有）及 `SHA256SUMS`。
   - 严格检查 `.gitignore` 与打包清单，**严禁**将 `admin_auth.json`、`admin_recovery.json`、`pairing_code.json`、`instance_id`、`secrets.vault*`、`.secrets.vault.key`、`known_hosts`、`mavltbackup.db*`、`config.toml`、`*.mvbenc`、`.mavltbackup-trash/`、`recovery-drills/` 打入版本库或发布包。
3. **单机单所有者边界**：分发文档不得向用户承诺或提供“多人共享同一个管理员登录”的使用指引；任何独立安装实例均拥有独立 `instance_id`、独立管理密码和独立凭据绑定，不会默认继承其他实例的远端权限。

---

## 六、发布产物安全清单（每次发版逐项核对）

- [ ] 安装包与示例配置内**零默认密码、零通用凭据、零真实服务器地址、零内部私钥**。
- [ ] `.gitignore` 与发布打包白名单已核对，无认证文件、配对文件、本地密钥或备份文件混入。
- [ ] `config.example.toml` 通过 `mavltbackup --config config.example.toml validate`。
- [ ] `cargo test --locked`、`cargo clippy --locked --all-targets -- -D warnings`、`cargo audit`、`cargo deny check` 全绿。
- [ ] macOS 实机验证真实 Touch ID 弹窗（确认非模拟 Provider）、系统锁屏/休眠唤醒自动锁定、Developer ID 签名与 `notarytool` 公证状态。
- [ ] Linux 与 Windows 需在各自目标平台实机完成测试矩阵验证，未实测平台在发布说明中明确标注。
- [ ] 发布页明确提供 `SHA256SUMS` 与验签指引，以及旧版本升级迁移与回退步骤。
