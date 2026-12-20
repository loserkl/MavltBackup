# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![Release](https://github.com/loserkl/MavltBackup/actions/workflows/release.yml/badge.svg)](https://github.com/loserkl/MavltBackup/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust MSRV 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)

[English](README.md) | **简体中文** | [架构设计](docs/ARCHITECTURE.md) | [安全策略](SECURITY.md) | [更新日志](CHANGELOG.md)

**MavltBackup** 是一款轻量、安全加固的 **100% 纯 Rust 单二进制** SSH/SFTP 定时备份引擎、命令行工具与零依赖内嵌 Web 控制台，原生运行于 **macOS / Linux / Windows**，无需 OpenSSL、`libssh2`、Electron、JVM、Python 或 Node.js 运行时。

---

## 界面预览

> 以下截图均基于合成示例数据（RFC-5737 文档网段 `192.0.2.x` / `198.51.100.x` / `203.0.113.x`）渲染。实际使用时控制台默认开启**防偷窥隐私遮罩**，自动隐藏 IP、端口与账号。

<table>
  <tr>
    <td width="50%">
      <strong>备份任务工作台（实时进度 / 状态 / 加密与多租户标识）</strong><br/>
      <img src="docs/screenshots/01-backup-jobs.png" alt="备份任务列表" />
    </td>
    <td width="50%">
      <strong>任务详情与多租户备份清单（按租户筛选 / 锁定 / 恢复演练）</strong><br/>
      <img src="docs/screenshots/02-job-detail-backups.png" alt="多租户任务详情与本地备份" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>任务编辑器（吸顶步骤栏 + 右侧实时配置摘要与校验清单）</strong><br/>
      <img src="docs/screenshots/03-job-editor.png" alt="备份任务编辑器" />
    </td>
    <td width="50%">
      <strong>服务器运维工作台（关联备份 / 实时监控 / 流量与防攻击雷达）</strong><br/>
      <img src="docs/screenshots/04-server-workbench.png" alt="服务器运维工作台" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>可视化 SFTP 文件管理（只读默认 / 删改锁 / 权限与在线编辑）</strong><br/>
      <img src="docs/screenshots/05-sftp-files.png" alt="可视化 SFTP 文件管理" />
    </td>
    <td width="50%">
      <strong>运行概览（深色石墨主题 / 趋势图 / 存储分布 / 近期计划）</strong><br/>
      <img src="docs/screenshots/06-overview-dark.png" alt="运行概览深色主题" />
    </td>
  </tr>
</table>

---

## 它能做什么

| 模块 | 核心能力 |
|---|---|
| **多场景定时备份** | 支持 `latest`（最新 N 份）、`directory`（整目录增量）、`glob`（通配批量）、`single_file`（固定单文件）及**多租户逐子目录备份**（`latest_per_subdir` + 忽略目录集合 + 可选逐目录 `.sh` 前置脚本）；内置 16 套常用模板（MySQL / PostgreSQL / Redis / MongoDB / Docker / GitLab / k8s etcd / 多租户等）。 |
| **高可靠传输与清理** | 写前防残缺等待、断网分片续传（按来源隔离 `.part`）、SHA-256/MD5 远端核对、磁盘余量水位线中止、**零匹配拒清防误删**、按天/按容量/GFS 保留策略、保底份数（多租户按子目录分别保底）、版本锁定（Pin）与延迟删除回收区（`.mavltbackup-trash`）。 |
| **零明文流式本地加密** | 可选流式分块 AES-256-GCM（`MVBENC1`），密文直落 `0600` 磁盘，不生成明文临时文件；使用独立离线恢复密钥（`MVB-RK1-...`），与登录密码和数据库解耦，随时可离线解密与隔离恢复演练（`mavltbackup drill`）。 |
| **服务器运维工作台** | 单机与多机集群对比视图、CPU/内存/磁盘/实时带宽曲线、24h SSH 暴力破解与 SYN 半连接监测、Java/JVM 诊断、systemd 与 Docker 状态查看、配置文件白名单语法检验（`nginx -t` / `sshd -t` 等）、多源日志时间段筛选与脱敏导出。 |
| **可视化 SFTP 文件管理** | 类桌面资源管理器双栏视图、路径收藏与目录树、文本/日志在线查看与 Diff 对比、全局+主机双重删除锁、批量上传下载与一键将当前目录设为备份任务。 |
| **通知与审计** | 原生系统桌面通知（macOS / Linux / Windows）、浏览器通知、SSRF 防护的飞书 / 钉钉 / 企业微信 / 通用 Webhook，全链路脱敏审计日志与诊断包导出。 |

---

## 值得关注的架构与安全设计

1. **纯 Rust 单二进制 + 离线零依赖**：基于 `russh`、`russh-sftp`、`ring`、内嵌 SQLite WAL 与 `axum`，前端静态资源编译期打包进单个可执行文件，开箱离线运行。
2. **全入口强制验证（包含 `127.0.0.1`）**：
   - Web 控制台默认仅监听 `127.0.0.1:18790`，登录前零业务数据暴露；独立管理密码（Argon2id）、逐页内存会话、精准 Host/Origin/CSRF 校验、严格 CSP（`script-src 'self'`）。
   - macOS 原生监听锁屏、休眠、切用户与息屏事件，触发时服务端即刻撤销全部活跃会话并锁定界面，同时**后台定时备份任务不受影响继续运行**。
   - 高风险操作强制二次管理密码校验，并签发绑定动作、目标与内容摘要的单次令牌。
3. **备份与运维身份物理隔离**：
   - 备份任务默认纯只读 SFTP（默认关闭远程执行、内联脚本、远端删除与 `root` SSH），绝不会自动晋升为可操作运维主机。
   - 凭据与本机 SSH 私钥均强制绑定用途（`backup` / `ops` / `backup_encryption`）与允许主机端点，严防跨用途混用。
4. **防偷窥隐私遮罩与脱敏输出**：控制台默认隐藏 IP、域名、端口与用户名（按需点击眼睛 12 秒临时展开），日志复制、导出与桌面通知自动脱敏，大幅降低录屏与共享屏幕时的泄露风险。
5. **高密度桌面级视觉体验**：统一 `5px` 紧凑面板间距、吸顶导航栏与实时摘要侧栏、无冗余胶囊装饰，支持浅色瓷白 / 深色石墨 / 跟随系统三种外观。

---

## 快速上手：如何完成首次备份

### 1. 获取或编译二进制

- 从 [Releases](https://github.com/loserkl/MavltBackup/releases) 下载对应平台预编译包（macOS Apple Silicon / Intel、Linux x86_64 / ARM64、Windows x86_64），并核对 `SHA256SUMS.txt`；或从源码编译（需 Rust **1.89+**，macOS 需 Xcode Command Line Tools）：

```bash
cargo build --release --locked
# 二进制位于 target/release/mavltbackup（Windows 为 target\release\mavltbackup.exe）
```

### 2. 初始化配置与独立管理密码

```bash
# 生成干净示例配置（零预置账号、私钥或服务器）
mavltbackup init

# 在本机终端设置独立管理密码（至少 10 位，仅存 Argon2id 哈希）
mavltbackup admin init
# 或生成 5 分钟一次性配对码，在浏览器 http://127.0.0.1:18790 完成初始化：
# mavltbackup admin init --pairing-code
```

> **务必离线保存一次性管理恢复码（`MVB-ADMIN-RK1-...`）**：仅在初始化时展示一次。忘记密码或认证文件异常时可通过 `mavltbackup admin reset-password --method recovery-code` 恢复。

默认配置文件路径（可用 `--config <path>` 或环境变量 `MAVLTBACKUP_CONFIG` 覆盖）：
- **macOS**：`~/Library/Application Support/mavltbackup/config.toml`
- **Linux**：`~/.config/mavltbackup/config.toml`
- **Windows**：`%APPDATA%\mavltbackup\config.toml`

### 3. 启动守护进程与 Web 控制台

```bash
# 启动定时调度器 + 内嵌 Web 控制台（默认 127.0.0.1:18790）
mavltbackup daemon

# 纯后台无 Web 模式（不监听任何 HTTP 端口）
mavltbackup daemon --no-web

# 可选：注册为普通用户级系统自启动后台服务（launchd / systemd / Windows Service）
mavltbackup service install
mavltbackup service status
```

### 4. 创建定时备份任务

打开 `http://127.0.0.1:18790` 解锁控制台 → 点击「**新建任务**」或从「**常用模板**」一键套用：

1. **步骤 1 · 服务器**：填写主机地址与账号（支持直接粘贴 `ssh -p 2222 backup-ro@192.0.2.10` 自动识别），选择已授权的 SSH 私钥（推荐）或加密保存密码，点击「**测试连接**」并核对主机指纹。
2. **步骤 2 · 抓取与保存**：选择抓取模式（最新 N 份 / 整目录与多租户 / 通配批量 / 单文件），可点击「**浏览…**」可视化选定远端目录并「**预览文件**」；设置本机保存目录，按需开启 **AES-256-GCM 本地加密**。
3. **步骤 3 · 名称与计划**：设置任务名称、抓取频率（每日定时 / 每 N 小时 / 自定义 Cron）与自动清理天数 + 保底份数，核对右侧「实时配置摘要」后保存。
4. **验证与演练**：进入任务详情点击「**立即抓取**」测试首轮同步，随后可随时执行「**检查完整性**」与「**隔离恢复演练**」。

#### 可选：开启本地流式加密与独立离线恢复

```bash
# 1. 生成独立备份恢复密钥（与登录密码完全分离，请离线抄录至安全介质！）
mavltbackup backup-key generate --name erp-db-key

# 2. 在任务编辑页开启「本地加密（AES-256-GCM）」并一键选中 keyring:erp-db-key

# 3. 任意机器/空目录下凭 .mvbenc 文件与恢复密钥离线解密恢复：
mavltbackup decrypt ./erp_2026-12-20.sql.gz.mvbenc -o ./restored/erp_2026-12-20.sql.gz

# 4. 内置隔离恢复演练（不覆盖原文件、不导入生产库）：
mavltbackup drill mysql-erp-daily
```

---

## 私钥与服务器如何协同及 SSH 连接指南

MavltBackup 推荐**「远端服务器定时导出成品 + 本机专用只读 Ed25519 私钥按计划拉取」**模式，同时严格隔离备份私钥与运维私钥：

```mermaid
flowchart LR
  subgraph Local["本机 MavltBackup（普通用户运行）"]
    BK["备份私钥 id_ed25519_backup\n绑定 purpose=backup + 限定主机:端口"]
    OK["运维私钥 id_ed25519_ops\n绑定 purpose=ops + 限定主机:端口"]
    KH["known_hosts（strict 严格指纹校验）"]
  end

  subgraph Jump["可选：跳板机 / 堡垒机"]
    BASTION["bastion@203.0.113.5:22\n独立指纹与凭据校验"]
  end

  subgraph Target["目标 Linux 服务器 (192.0.2.10:22)"]
    RO["只读备份账号 backup-ro-erp\nChrootDirectory + internal-sftp -R\n仅允许读取 /dumps"]
    OPS["运维账号 ops-audit\n按需授权 allowed_paths / 诊断"]
    CRON["远端 cron / systemd timer\n本地导出 .sql.gz + .sha256"]
  end

  CRON --> RO
  BK -->|SFTP 只读拉取| KH --> RO
  OK -->|监控/日志/SFTP| BASTION --> OPS
```

### 第一步：在本机生成用途隔离的 Ed25519 密钥对

```bash
# 为备份任务生成专用私钥（绝不与运维私钥共用）
ssh-keygen -t ed25519 -C "mavltbackup-backup" -f ~/.ssh/id_ed25519_backup

# 如需接入「服务器」运维工作台，另生成独立运维私钥
ssh-keygen -t ed25519 -C "mavltbackup-ops" -f ~/.ssh/id_ed25519_ops
```

> **核心原则**：私钥（无后缀文件）永远留在本机（权限 `0600`），仅将公钥（`.pub`）部署到服务器。

### 第二步：将公钥部署到服务器并配置只读 SFTP（推荐）

最简接入方式（普通账号公钥登录）：

```bash
ssh-copy-id -i ~/.ssh/id_ed25519_backup.pub backup-ro-erp@192.0.2.10
```

**生产环境推荐：Chroot 隔离 + 只读 `internal-sftp -R`（禁止 Shell 与端口转发）**：

```bash
# 1. 创建隔离组与无 Shell 只读账号（Chroot 根目录归 root:root 0755）
sudo groupadd -f sftpbackup-erp
sudo useradd -M -g sftpbackup-erp -s /usr/sbin/nologin backup-ro-erp
sudo mkdir -p /srv/sftp-backup/erp/dumps
sudo chown root:root /srv/sftp-backup /srv/sftp-backup/erp
sudo chmod 0755 /srv/sftp-backup /srv/sftp-backup/erp
sudo chown root:sftpbackup-erp /srv/sftp-backup/erp/dumps
sudo chmod 0750 /srv/sftp-backup/erp/dumps

# 2. 公钥交由 root 托管在 Chroot 外部，防止账号篡改
sudo mkdir -p /etc/ssh/authorized_keys && sudo chmod 0755 /etc/ssh/authorized_keys
sudo install -m 0644 -o root -g root id_ed25519_backup.pub /etc/ssh/authorized_keys/backup-ro-erp
```

写入 `/etc/ssh/sshd_config.d/90-mavltbackup-ro.conf` 并重载 `sshd`：

```sshdconfig
Match User backup-ro-erp
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PermitRootLogin no
    AuthorizedKeysFile /etc/ssh/authorized_keys/%u
    ChrootDirectory /srv/sftp-backup/erp
    ForceCommand internal-sftp -R -u 0027
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    GatewayPorts no
    PermitTunnel no
    X11Forwarding no
    PermitTTY no
    PermitUserEnvironment no
    PermitUserRC no
```

```bash
sudo sshd -t && sudo systemctl reload sshd
# 验证实际生效策略
sudo sshd -T -C user=backup-ro-erp,host=client.local,addr=192.0.2.50 | grep -E '^(chrootdirectory|forcecommand|passwordauthentication|allowtcpforwarding) '
```

> 在该 Chroot 模式下，MavltBackup 任务的 `remote_path` 直接填写 `/dumps` 即可。

### 第三步：在本机授权私钥用途并固定服务器 SSH 指纹

MavltBackup **不会自动使用 `~/.ssh` 下的任意私钥**，必须显式绑定用途和允许连接的端点（命令行或 Web「安全中心 → SSH 私钥」一键授权均可）：

```bash
# 1. 绑定私钥用途与目标端点（--host 可重复指定多个 主机:端口）
mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22
mavltbackup secret bind-key ~/.ssh/id_ed25519_ops    --purpose ops    --host 192.0.2.10:22

# 2. strict 模式下先离线核对服务器主机指纹（服务器端运行 ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub）
mavltbackup host-key trust 192.0.2.10 --port 22

# 3. 校验配置并测试 SSH/SFTP 连通性
mavltbackup validate
mavltbackup test-ssh mysql-erp-daily
```

- **直连与跳板机**：在 Web 添加服务器或编辑备份任务时，支持直接粘贴 `ssh -p 2222 user@192.0.2.10` 或 `ssh -p 2222 user@[2001:db8::1]`；如需堡垒机中转，开启「经跳板机中转」即可，跳板机与目标机的指纹与凭据分别独立校验。
- **服务器与备份联动**：在「服务器」页可直接查看该主机已关联的全部备份任务，或点击「`+ 建备份`」预填主机坐标（不复用运维账号与密钥，确保最小权限隔离）。

---

## 安全模型与适用边界

- **单机单所有者模型**：面向个人或单运维负责人在本机普通用户下独立部署，不支持作为多人共享 SaaS 实例运行。
- **操作系统同用户边界**：与所有非特权本地程序一致，获得同一操作系统用户或 `root`/管理员权限的进程可读写用户目录。MavltBackup 在协议层严禁静默免密重置、收敛敏感文件权限为 `0600`/`0700`，建议同时配合系统全盘加密（FileVault / BitLocker）及离线加密副本（3-2-1 策略）防御勒索软件。
- **远程访问限制**：默认仅允许本机回环访问；非回环监听需同时显式开启 `allow_remote_management = true`、`behind_trusted_https_proxy = true` 与精确 `https://` `trusted_origins`。

完整分层架构见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，漏洞报告与信任边界见 [SECURITY.md](SECURITY.md)，发布签名与供应链校验见 [docs/RELEASE_SECURITY.md](docs/RELEASE_SECURITY.md)。

---

## 开发与验证

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo test --locked
cargo run --locked -- --config config.example.toml validate
node --test tests/frontend_unit.mjs
```

## 开源协议

本项目采用双协议开源，您可任选其一使用：

- **MIT License**（[LICENSE-MIT](LICENSE-MIT)）
- **Apache License, Version 2.0**（[LICENSE-APACHE](LICENSE-APACHE)）
