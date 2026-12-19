# MavltBackup

轻量级、产品级**纯 Rust 原生单二进制**定时备份抓取引擎与守护进程，原生编译运行于 **macOS / Windows / Linux** 三端，不依赖 Electron / Tauri / JVM / Python / OpenSSL / libssh2。

## 核心特性

- **100% 纯 Rust 原生三端实现**：
  - 纯 Rust 异步 SSH2 / SFTP（`russh` + `russh-sftp` + `ring`）与内置 SQLite WAL 账本（`rusqlite` bundled），单文件即可运行。
  - 三端原生后台服务：`macOS launchd` / `Linux systemd` / `Windows Native Service & Task Scheduler`。
  - 三端原生系统凭据库：`macOS Keychain` / `Windows Credential Manager` / `Linux Secret Service`，在无桌面环境的 Linux 服务器上自动降级到 **AES-256-GCM + Argon2id** 加密本地凭据库（`0600` 权限）。
  - 内置零外部依赖本地 Web 控制台（HTML/CSS/JS 编译期静态嵌入二进制，默认仅监听 `127.0.0.1:18790`，纯内网离线可用）。
- **SSH / SFTP 多场景抓取**：
  - 认证方式：SSH 私钥（Ed25519 / RSA-SHA2 / ECDSA，支持加密私钥口令）、SSH 密码（强制安全引用，不落明文）、`key_then_password` 回退。
  - 跳板机隧道（`jump_host` / ProxyJump）：支持经由堡垒机 `direct-tcpip` 隧道安全拉取内网服务器备份，支持独立认证与独立主机指纹校验。
  - 4 种抓取模式：`single_file`（单文件）、`glob`（通配符批量）、`latest`（仅抓最新 N 个匹配文件）、`directory`（目录递归 + include/exclude + **多租户每子目录最新 N 份 `latest_per_subdir`** + `max_age_days` 旧文件过滤）。
  - **加固型抓取前远程脚本（`pre_exec`）**：支持调用服务器已有脚本路径（推荐，严格字符白名单防 Shell 注入，可选 `allowed_script_prefixes` 目录白名单）或动态脚本（自动拦截 `rm -rf /`、反弹 Shell、`curl | sh`、SSH 密钥篡改，输出日志密码自动脱敏，默认 `manual_only` 防重复压库，失败/超时直接中止且不删本地旧备份）。
  - **防半成品抓取保护**：结合 `min_age_secs` + `stability_wait_secs` 双次 `stat` 检测，自动忽略 `.tmp`/`.part`/`.writing`/`.lock` 等临时文件，确保只抓取已写完的完整备份。
  - **原子落盘 + 断点续传 + 完整校验**：下载至隐藏 `.mavltbackup.part` 临时文件，支持断点续传、流式 SHA-256 / MD5 计算、限速（KiB/s）、传输后远端二次 `stat` 防中途篡改、可选远端 `.sha256`/`.md5` sidecar 校验、`fsync` 落盘后再原子 `rename`。
- **灵活且防误删的 N 天保留策略**：
  - 支持按任务配置保留 `N` 天（`keep_days`）。
  - **最少保留份数兜底（`min_keep_count`）**：即使远端连续宕机超过 `N` 天，也绝不把本地最后 `min_keep_count` 份有效备份删光。
  - **失败不清理保护（`cleanup_on_failure = false`）**：仅在本次拉取成功后执行过期清理。
  - 支持本地总容量上限（`max_total_size_mb`）、可选 GFS 扩展（`keep_daily` / `keep_weekly` / `keep_monthly`）、安全路径边界检查、自动清理空目录与过期 `.part` 残留，并支持 `--dry-run` 预演。
- **产品级可观测性与可靠性**：
  - 每任务独立并发锁 + 全局并发上限 + 指数退避重试（含抖动）+ 电脑休眠/服务重启错过窗口自动补抓（`catch_up_missed`）。
  - 主机密钥安全策略（`strict` / `tofu` / `accept_any`），防 MITM 中间人劫持。
  - SQLite WAL 审计账本 + 每日滚动 JSON 结构化日志 + Webhook 告警（**飞书** HMAC 签名卡片 / **钉钉** HMAC 签名 Markdown / **企业微信** / 通用 JSON HMAC，支持失败告警、**故障恢复通知**与成功通知）。

---

## 快速上手

### 1. 编译原生二进制

```bash
cargo build --release
# 生成单二进制：target/release/mavltbackup (Windows 为 target\release\mavltbackup.exe)
```

### 2. 初始化配置文件

```bash
./target/release/mavltbackup init
```

默认配置路径按操作系统原生规范放置（也可用 `--config <path>` 或 `MAVLTBACKUP_CONFIG` 指定）：
- **macOS**：`~/Library/Application Support/mavltbackup/config.toml`
- **Windows**：`%APPDATA%\mavltbackup\config.toml`
- **Linux**：`~/.config/mavltbackup/config.toml`

### 3. 安全存储 SSH 密码或私钥口令

```bash
# 优先存入原生系统钥匙串（macOS Keychain / Windows 凭据管理器 / Linux Secret Service）
mavltbackup secret set prod-mysql-pass

# 无桌面环境的 Linux 服务器可直接存入 AES-256-GCM 加密库
mavltbackup secret set prod-mysql-pass --vault
```

随后在 `config.toml` 中使用引用：
- `password_ref = "keyring:prod-mysql-pass"`（或 `"vault:prod-mysql-pass"` / `"env:MY_SSH_PASS"` / `"file:/run/secrets/ssh_pass"`）
- `passphrase_ref = "keyring:prod-key-pass"`

### 4. 校验配置 & 测试 SSH 连接

```bash
mavltbackup validate
mavltbackup host-key trust 10.0.1.25 --port 22   # 可选：strict 策略下预先固定主机指纹
mavltbackup test-ssh prod-mysql-daily
```

### 5. 手动运行 / 清理预演 / 完整性复核

```bash
mavltbackup run prod-mysql-daily           # 立即抓取指定任务
mavltbackup run --all                      # 立即抓取所有已启用任务
mavltbackup retention --dry-run            # 安全预演 N 天过期清理结果（不删文件）
mavltbackup verify prod-mysql-daily        # 重新计算本地文件 SHA-256 核验账本完整性
mavltbackup status                         # 查看所有任务状态与下次调度时间
mavltbackup history --transfers --limit 30 # 查看传输与 SHA-256 账本
```

### 6. 启动守护进程与本地 Web 控制台

```bash
mavltbackup daemon
# 打开浏览器访问 http://127.0.0.1:18790
```

> 安全说明：Web 控制台默认仅绑定 `127.0.0.1:18790`。如需绑定非回环地址（如 `0.0.0.0:18790`），配置校验会强制要求设置 `web.auth_token_ref`（Bearer Token 鉴权）。

### 7. 注册为三端原生后台服务（开机自启）

```bash
# 用户级后台服务（macOS LaunchAgent / Linux systemd --user / Windows Task Scheduler）
mavltbackup service install
mavltbackup service status

# 系统级服务（macOS LaunchDaemon / Linux /etc/systemd/system / Windows Native Service，需管理员权限）
mavltbackup service install --system

# 卸载服务
mavltbackup service uninstall
```

---

## 运行自动化测试（含真实内嵌 SSH/SFTP 服务端集成测试）

```bash
cargo test
```

集成测试会在进程内启动真实的 `russh` + `russh-sftp` 服务端（以及真实跳板机隧道），端到端验证：
1. SSH 密码认证 + `latest` 模式 + 原子落盘 + SHA-256 校验 + 去重跳过
2. SSH Ed25519 加密私钥（带口令）+ `glob` 模式 + 远端 `.sha256` sidecar 核验
3. 跳板机（Jump Host `direct-tcpip` 隧道）端到端抓取
4. 断点续传（`.part` 残留续传后 SHA-256 依然 100% 精确）
5. 主机密钥 TOFU 固定与 MITM 密钥篡改拦截
6. N 天保留策略 + `min_keep_count` 安全兜底 + 伴随 `.sha256` 清理 + Webhook 告警送达
