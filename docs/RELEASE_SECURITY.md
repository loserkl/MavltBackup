# 发布安全与校验说明

> 说明每一次正式发布如何保证**来源透明、依赖干净、打包不含私密文件**。所有签名私钥只存在受保护的 CI 机密库中，绝不进仓库。

## 1. 每次发版必过检查（`--locked`）

- **静态与测试**：`cargo fmt --all -- --check`、`cargo clippy --locked --all-targets -- -D warnings`、`cargo doc --locked --no-deps`、`cargo test --locked`（含真实 SSH/SFTP 与 Windows 集成测试）与 `node --test tests/frontend_unit.mjs`。
- **供应链审计**：`cargo deny check advisories bans licenses sources` 与 `cargo audit`（依赖漏洞、许可证、撤回版本、来源白名单）。
- **示例配置校验**：`cargo run --locked -- --config config.example.toml validate`。

## 2. 用户下载后怎么验证文件没被篡改？

GitHub Releases 同时附带 `SHA256SUMS.txt` 与构建溯源证明（Build Provenance）：

```bash
# macOS / Linux 核对校验和
shasum -a 256 -c SHA256SUMS.txt --ignore-missing

# 可选：核验由本仓库公开 Actions 工作流构建
gh attestation verify mavltbackup-*.tar.gz --repo loserkl/MavltBackup
```

```powershell
# Windows PowerShell 核对校验和
Get-FileHash .\mavltbackup-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

> 注：个人开源项目暂未购买商业代码签名证书，macOS / Windows 首次启动可能出现“无法验证开发者 / 未知发布者”提示，核对哈希后放行或自行 `cargo build --release --locked` 编译即可。

## 3. 打包白名单与防泄露红线

- **只允许打入**：原生二进制、`config.example.toml`、`README.md`、`README.en.md`、`docs/USER_MANUAL.md`、`LICENSE-MIT`、`LICENSE-APACHE` 与 `SHA256SUMS.txt`。
- **严禁打入**：`config.toml`、`admin_auth.json`、`admin_recovery.json`、`secrets.vault*`、`.secrets.vault.key`、`known_hosts`、`mavltbackup.db*`、`*.mvbenc` 及任何真实服务器地址或私钥。
- **最小 CI 权限**：工作流默认 `permissions: contents: read`，仅最终发布 Job 临时授予写入与溯源权限。

## 4. 商业签名扩展参考（维护者启用证书时）

- **macOS**：`codesign --force --options runtime --timestamp`（不开启 `allow-jit` / `disable-library-validation`）+ `xcrun notarytool submit` 公证。
- **Windows**：`signtool sign /fd SHA256 /td SHA256 /tr http://timestamp.digicert.com`（证书放云 KMS/HSM，私钥不落盘）。
