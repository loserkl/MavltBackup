# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![Release](https://github.com/loserkl/MavltBackup/actions/workflows/release.yml/badge.svg)](https://github.com/loserkl/MavltBackup/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.94+](https://img.shields.io/badge/rust-1.94%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](.github/workflows/release.yml)

**简体中文** | [English](README.en.md) | [操作手册](docs/USER_MANUAL.md) | [架构设计](docs/ARCHITECTURE.md) | [安全策略](SECURITY.md) | [更新日志](CHANGELOG.md)

> **纯 Rust 单文件、零依赖**的跨平台备份与运维工作台（macOS / Linux / Windows）。远端免装 Agent，默认仅监听 `127.0.0.1`。

<p align="center">
  <img src="docs/screenshots/01-jobs.png" alt="MavltBackup 备份任务工作台" width="100%" />
</p>

## 目录

- [核心功能与截图](#核心功能与截图)
  - [1. 定时备份（Linux & Windows）](#1-定时备份linux--windows)
  - [2. 服务器监控与防攻击巡检](#2-服务器监控与防攻击巡检)
  - [3. SFTP 文件管理与后台大文件上传](#3-sftp-文件管理与后台大文件上传)
  - [4. 文件终端（57 条内置命令）](#4-文件终端57-条内置命令)
  - [5. 备份清单与本地加密](#5-备份清单与本地加密)
  - [6. 邮件 / Webhook 告警与定时巡检](#6-邮件--webhook-告警与定时巡检)
  - [7. 安全中心与开机自启](#7-安全中心与开机自启)
  - [8. 内置操作手册](#8-内置操作手册)
  - [9. 运行概览（深色主题）](#9-运行概览深色主题)
- [3 分钟快速上手](#3-分钟快速上手)
- [SSH 私钥 3 步配置](#ssh-私钥-3-步配置)
- [常用 CLI 速查](#常用-cli-速查)
- [文档与开源协议](#文档与开源协议)

---

## 核心功能与截图

> 全部截图均为 2× Retina 渲染，使用虚构 RFC-5737 示例数据（`192.0.2.x` / `198.51.100.x` / `203.0.113.x`）。

### 1. 定时备份（Linux & Windows）

- 4 种模式：`latest`、`directory`（多租户逐子目录）、`glob`、`single_file`，内置 **21 套模板**（16 Linux + 5 Windows Server）。
- 双检测防抓半成品、`.part` 断点续传、SHA-256 校验、零匹配跳过清理、`pre_exec` 脚本（默认关闭）。

![备份任务工作台](docs/screenshots/01-jobs.png)

### 2. 服务器监控与防攻击巡检

- 同屏纳管 **Linux & Windows Server**（凭据与备份严格隔离），纯 SVG 实时遥测趋势图 + 监听端口拓扑 + Docker/systemd/JVM。
- 后台定时巡检 **SSH / 4625 爆破、SYN 洪水、挖矿/反弹 Shell、指纹突变与失联**，带冷却防轰炸。
- 内置纯 Rust **IronRDP 网页远程桌面**（免装客户端，支持直连 / SSH 隧道、剪贴板、文件重定向与 Standard RDP 兼容）。

![服务器监控工作台](docs/screenshots/02-servers.png)

### 3. SFTP 文件管理与后台大文件上传

- 双栏目录树、在线 Diff 编辑、防误删锁、一键转为备份任务、`allowed_paths` 防越狱。
- 单文件上限可配（**默认不限**）。后台队列的文件内容合计最多缓冲 12 MiB，超出时使用私有临时文件。入队后可关闭浏览器，守护进程继续上传，支持查看速度与预计剩余时间。

![可视化 SFTP 文件管理与后台上传进度](docs/screenshots/03-files.png)

### 4. 文件终端（57 条内置命令）

- `` Ctrl+` `` 秒切、`Ctrl+Shift+F` 全屏、`F1` 命令手册；内置 **57 条命令 + 10 套实战组合**，支持 `! Shell` 透传。
- 多级路径/参数/管道 **Tab 补全**、历史灰字提示（`→`）、`Ctrl+R` 反搜、`&&` 与管道过滤。

![交互式文件终端与命令帮助](docs/screenshots/04-terminal.png)

### 5. 备份清单与本地加密

- SHA-256 校验覆盖率、密文筛选、CSV 导出、**置顶免删**、回收区与在线解密导出。
- 流式 **AES-256-GCM（`MVBENC1`）** 零明文落盘（独立恢复密钥 `MVB-RK1-...`），**默认每日 SQLite/配置热备**（排除密钥与凭证）。

![备份清单](docs/screenshots/05-transfers.png)

### 6. 邮件 / Webhook 告警与定时巡检

- 纯 Rust **SMTP 邮箱告警**（内置 QQ / 163 / 腾讯企业邮 / 阿里企业邮 / Gmail / Outlook 预设，授权码加密存储）。
- 飞书 / 钉钉 / 企业微信 / 通用 HMAC Webhook 与原生系统桌面通知。

![消息通知与定时巡检](docs/screenshots/06-alerts.png)

### 7. 安全中心与开机自启

- 默认仅回环访问、强制 Argon2id 单页会话、macOS 锁屏自动锁定（后台备份与上传不中断）、隐私遮罩。
- 网页一键切换**开机自启**、**统一二次密码总开关 + 5 类开关**（上传/编辑默认免密）、`rm *` 弹窗放行或永久关闭（根目录硬拦截）。

![安全中心](docs/screenshots/07-security.png)

### 8. 内置操作手册

- **1 → 2 → 3 → 4 步骤指引** + **macOS / Windows / Linux** 命令切换，支持 `⌘K` 搜索、SMTP 一键套用与命令复制。

![内置操作手册](docs/screenshots/08-manual.png)

### 9. 运行概览（深色主题）

- 浅色 / 深色 / 跟随系统随心切换；汇总任务健康度、抓取趋势、存储分布、近期计划与安全基线。

![深色主题运行概览](docs/screenshots/09-overview-dark.png)

---

## 3 分钟快速上手

从 [GitHub Releases](https://github.com/loserkl/MavltBackup/releases) 下载对应平台包（或 `cargo build --release --locked`），运行后访问 **`http://127.0.0.1:18790`**：

```bash
# macOS / Linux（macOS 首次可先执行: xattr -d com.apple.quarantine ./mavltbackup）
chmod +x ./mavltbackup
./mavltbackup init && ./mavltbackup admin init   # 务必保存一次性恢复码
./mavltbackup daemon                             # 无头服务器可加 --no-web
```

```powershell
# Windows PowerShell
.\mavltbackup.exe init
.\mavltbackup.exe admin init                     # 务必保存一次性恢复码
.\mavltbackup.exe daemon
```

- **开机自启**：控制台 **安全中心 → 开机自动启动**，或执行 `mavltbackup service install`。
- **新建任务**：支持直接粘贴 `ssh -p 22 user@192.0.2.10` 自动解析，首次测试核对指纹即可。

---

## SSH 私钥 3 步配置

> 不擅自读取未授权 `~/.ssh` 私钥；推荐 `backup`（只读备份）与 `ops`（运维管理）分两把密钥。

```bash
# macOS / Linux
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup
ssh-copy-id -i ~/.ssh/id_ed25519_backup.pub user@192.0.2.10
./mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22
```

```powershell
# Windows PowerShell
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\id_ed25519_backup"
Get-Content "$env:USERPROFILE\.ssh\id_ed25519_backup.pub" | ssh user@192.0.2.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
.\mavltbackup.exe secret bind-key "$env:USERPROFILE\.ssh\id_ed25519_backup" --purpose backup --host 192.0.2.10:22
```

<details>
<summary><b>进阶：服务端只读 Chroot SFTP &amp; 本地加密解密命令</b></summary>

```bash
# 生成独立备份恢复密钥 / 隔离恢复演练 / 离线解密
mavltbackup backup-key generate --name db-backup-key
mavltbackup drill <job-id>
mavltbackup decrypt ./backup.sql.gz.mvbenc -o ./restored/backup.sql.gz

# 远端核对真实 SSH 主机指纹
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

完整 Chroot 配置见 [操作手册](docs/USER_MANUAL.md)。
</details>

---

## 常用 CLI 速查

| 场景 | 命令 |
|---|---|
| 服务与自启 | `daemon [--no-web]` · `service install\|status\|uninstall` |
| 任务与校验 | `validate` · `status` · `history` · `test-ssh <id>` · `run <id\|--all>` · `verify <id>` · `retention --dry-run` · `drill <id>` |
| 密钥与加密 | `backup-key generate\|rotate\|list` · `decrypt <in> -o <out>` · `secret set\|bind-key\|list` · `host-key trust\|list` |
| 快照与救援 | `local-backup create\|list` · `security-checkup` · `admin reset-password --method recovery-code` · `admin pause-ops --enable` |

---

## 文档与开源协议

| 文档 | 内容一览 |
|---|---|
| [操作手册](docs/USER_MANUAL.md) | 零门槛实战指引：部署自启、SSH 私钥、Windows 远程桌面、邮箱授权码与报错排查 |
| [架构设计](docs/ARCHITECTURE.md) | 五层模块结构、安全与加密设计、SQLite 只增不改契约 |
| [安全策略](SECURITY.md) | 支持版本、漏洞私密提交流程与信任边界说明 |
| [发布安全说明](docs/RELEASE_SECURITY.md) | 下载包 SHA-256 / 溯源核验方法与发布打包红线 |
| [更新日志](CHANGELOG.md) | 各版本新增功能与问题修复记录 |
| [贡献指南](CONTRIBUTING.md) | 本地环境要求、4 条代码约定与 PR 自检命令 |

- **单文件零遥测**：基于 `russh`、`ironrdp`、`ring`、SQLite WAL、`axum`、`rustls`；Releases 附 `SHA256SUMS.txt` 与构建溯源证明。
- **开发验证**：`cargo fmt --all -- --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked && node --test tests/frontend_unit.mjs`
- **开源协议**：[MIT License](LICENSE-MIT) 或 [Apache License 2.0](LICENSE-APACHE)（双协议任选其一）。
