# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![Release](https://github.com/loserkl/MavltBackup/actions/workflows/release.yml/badge.svg)](https://github.com/loserkl/MavltBackup/releases)
[![Gitee Mirror](https://img.shields.io/badge/Gitee-Mirror-c71d23.svg)](https://gitee.com/losertangxuesong/mavlt-backup)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.94+](https://img.shields.io/badge/rust-1.94%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)](.github/workflows/release.yml)

**简体中文** | [English](README.en.md) | [操作手册](docs/USER_MANUAL.md) | [架构设计](docs/ARCHITECTURE.md) | [安全策略](SECURITY.md) | [更新日志](CHANGELOG.md)

> **纯 Rust、零运行时依赖**的跨平台定时备份与服务器运维工作台，提供 **独立桌面客户端（macOS `.dmg` / Windows `.exe`）** 与 **单文件后台服务 / CLI（macOS / Windows / Linux）** 双形态。远端免装 Agent，默认仅监听本机 `127.0.0.1`。

<p align="center">
  <img src="docs/screenshots/00-overview.png" alt="MavltBackup 运行概览" width="100%" />
</p>

## 目录

- [为什么选择 MavltBackup](#为什么选择-mavltbackup)
- [核心功能与界面一览](#核心功能与界面一览)
  - [1. 独立桌面客户端与界面定制](#1-独立桌面客户端与界面定制)
  - [2. 运行概览与健康分析](#2-运行概览与健康分析)
  - [3. 定时备份与 23 套场景模板](#3-定时备份与-23-套场景模板)
  - [4. 服务器监控、Windows 网页远程桌面与防攻击巡检](#4-服务器监控windows-网页远程桌面与防攻击巡检)
  - [5. SFTP 文件管理与后台大文件上传](#5-sftp-文件管理与后台大文件上传)
  - [6. 交互式文件终端（57 条命令）](#6-交互式文件终端57-条命令)
  - [7. 分页账本、SHA-256 校验与本地流式加密](#7-分页账本sha-256-校验与本地流式加密)
  - [8. 邮箱 / 群机器人告警与定时巡检](#8-邮箱--群机器人告警与定时巡检)
  - [9. 安全中心与开机自启](#9-安全中心与开机自启)
  - [10. 内置三端操作手册与深色模式](#10-内置三端操作手册与深色模式)
- [安装与 3 分钟快速上手](#安装与-3-分钟快速上手)
- [快捷键速查](#快捷键速查)
- [SSH 私钥 3 步配置](#ssh-私钥-3-步配置)
- [常用 CLI 命令速查](#常用-cli-命令速查)
- [仓库镜像与开源协议](#仓库镜像与开源协议)

---

## 为什么选择 MavltBackup

- **双交付形态**：既可以直接双击安装原生桌面端 **MavltBackup Desktop**（内置后台守护进程、系统托盘常驻、窗口尺寸记忆、英短黑猫图标），也可以在无头服务器直接部署单文件 `mavltbackup` CLI/Daemon。
- **远端零侵入**：基于纯 Rust `russh` / `russh-sftp` / `ironrdp`，远端 Linux 与 Windows Server 无需安装任何 Agent 或额外运行时。
- **本地安全优先**：默认仅监听 `127.0.0.1:18790`；强制 Argon2id 独立管理密码、单页内存会话、macOS 系统锁屏自动锁定（后台备份与大文件上传不中断）、备份与运维凭据严格隔离、流式 `AES-256-GCM` 零明文加密落盘。
- **轻量高性能**：共享配置快照、SQLite 索引聚合、流式 12 MiB 有界内存上传队列、静态资源强 `ETag / 304` 与零闪烁前端渲染，大批量历史备份依然秒开。

---

## 核心功能与界面一览

> 全部截图均为 2× Retina 实机渲染，使用虚构 RFC-5737 示例数据（`192.0.2.x` / `198.51.100.x` / `203.0.113.x`）。

### 1. 独立桌面客户端与界面定制

- **原生桌面壳（Tauri v2）**：macOS Apple Silicon / Intel `.dmg` 与 Windows `.exe / .msi` 安装包；关闭主窗口自动最小化到托盘，托盘一键开关**开机静默自启**、打开主界面或浏览器控制台。
- **壁纸与外观工作室**：内置「浅瓷 / 曜黑 / 晨雾远山 / 英短黑猫」精选壁纸，支持拖拽上传自定义本地图片，并实时调节透明度、柔和模糊、卡片毛玻璃不透明度、缩放与九宫格焦点。

![界面背景与自定义壁纸](docs/screenshots/10-wallpaper.png)

### 2. 运行概览与健康分析

- 默认首页集中展示 **已开启任务、24h 成功率、本地备份与磁盘余量、已释放空间**，支持 16/30 次趋势切换（体积 / 耗时 / 文件数）、7 天增长预测、任务健康矩阵与右侧实时锚点导航。

### 3. 定时备份与 23 套场景模板

- 支持 4 种抓取模式：`latest`（最新 N 份）、`directory`（整目录 / 多租户逐子目录）、`glob`（通配批量）、`single_file`（单文件），内置 **23 套常用模板**（覆盖 MySQL、PostgreSQL、MongoDB、Redis、Docker、Nginx、Windows SQL Server / IIS 等）。
- 双 `stat` 防抓取半成品、`.part` 断点续传、SHA-256 校验、零匹配跳过清理、`pre_exec` 受限并发前置脚本（1–8 并发）、卡片 / 列表双视图、批量执行与单任务即时取消。

![备份任务工作台](docs/screenshots/01-jobs.png)

### 4. 服务器监控、Windows 网页远程桌面与防攻击巡检

- 同屏纳管 **Linux & Windows Server**（支持仅 RDP 直连、SSH、SSH+RDP 双模），左侧清爽 2 行主机列表，右侧单机详屏 + **全部对比（Fleet Matrix）**，提供纯 SVG 实时趋势图、监听端口拓扑、Docker / systemd / Java 进程与一键配置校验。
- 内置纯 Rust **IronRDP 网页远程桌面**（免装外部客户端，支持直连与 SSH 隧道、剪贴板双向同步、本地共享目录重定向、动态分辨率与 Standard RDP 兼容）。
- 后台定时巡检 **SSH / 4625 爆破、SYN 洪水、挖矿/反弹 Shell、指纹漂移与主机失联**，带冷却防重复轰炸。

![服务器监控工作台](docs/screenshots/02-servers.png)

### 5. SFTP 文件管理与后台大文件上传

- 类原生 Finder 双栏目录树、列表/图标/终端三视图、原生拖拽文件与文件夹上传、在线 Diff 文本编辑器、防误删总锁、一键从当前目录新建备份任务与 `allowed_paths` 沙箱防越狱。
- 上传单文件大小上限可配（**默认不限**）；后台队列合计最多缓冲 12 MiB 内存并自动落盘私有临时文件，入队后关闭窗口或锁屏仍由守护进程续传，实时展示进度、速度与预计剩余时间。

![可视化 SFTP 文件管理与后台上传进度](docs/screenshots/03-files.png)

### 6. 交互式文件终端（57 条命令）

- 按 `` ` `` 或 `` Ctrl+` `` 秒切终端模式，`Ctrl+Shift+F` 全屏，`F1` 打开内置命令手册；内置 **57 条常用命令 + 10 套运维组合**，支持审计放行的 `! <shell>` 透传。
- 支持多级远端路径 / 参数 / 管道 **Tab 自动补全**、历史灰字采纳（`→`）、`Ctrl+R` 反向检索、`&&` 链式与管道过滤。

![交互式文件终端与命令帮助](docs/screenshots/04-terminal.png)

### 7. 分页账本、SHA-256 校验与本地流式加密

- **执行记录** 与 **备份文件** 均支持服务端精准分页（20 / 50 / 100 条/页）、多维筛选、SHA-256 校验覆盖率统计、密文筛选、CSV 导出、**置顶免删**、隔离回收区与一键恢复演练。
- 流式 **AES-256-GCM（`MVBENC1`）** 零明文落盘（独立离线恢复密钥 `MVB-RK1-...`），并默认开启**每日 SQLite / 配置一致性热备**（严格排除钥匙串密钥与登录凭据）。

![备份文件与加密管理](docs/screenshots/05-transfers.png)

### 8. 邮箱 / 群机器人告警与定时巡检

- 纯 Rust 异步 **SMTP 邮箱告警**，内置 QQ / 163 / 腾讯企业邮 / 阿里企业邮 / Gmail / Outlook 一键预设，支持未保存草稿直接发信测试，授权码加密保存。
- 同步支持飞书、钉钉、企业微信、通用 HMAC Webhook、原生系统桌面通知与脱敏送达历史审计。

![通知与定时巡检](docs/screenshots/06-alerts.png)

### 9. 安全中心与开机自启

- 默认回环访问、Argon2id 管理密码、单页内存会话、macOS 系统锁屏/休眠即时撤销会话（后台任务不停）、一键隐私遮罩（自动打码 IP / 端口 / 用户名）。
- 网页一键开关 **开机自动启动**（macOS LaunchAgents / Windows 任务计划 / Linux systemd）、**统一二次密码总开关 + 5 类细粒度开关**、`rm *` 交互式放行（根目录与系统关键目录永久硬拦截）。

![安全中心](docs/screenshots/07-security.png)

### 10. 内置三端操作手册与深色模式

- **1 → 2 → 3 → 4 结构化上手指引** + **macOS / Windows / Linux** 三端命令切换，自动读取当前初始化进度，支持 `⌘K` 全局检索与一键复制。
- 提供清爽浅瓷白、曜黑哑光深色与跟随系统三种主题，全部表面层级独立精修对比度。

![内置操作手册](docs/screenshots/08-manual.png)

![深色主题运行概览](docs/screenshots/09-overview-dark.png)

---

## 安装与 3 分钟快速上手

### 方式一：独立桌面客户端（推荐个人桌面使用）

从 [GitHub Releases](https://github.com/loserkl/MavltBackup/releases) 或 [Gitee Releases](https://gitee.com/losertangxuesong/mavlt-backup/releases) 下载：
- **macOS**：`MavltBackup-<version>-macos-aarch64.dmg`（Apple Silicon）或 `x64.dmg`（Intel），拖入「应用程序」打开即可。
  - 若首次提示未公证，可执行：`xattr -dr com.apple.quarantine /Applications/MavltBackup.app`
- **Windows**：`MavltBackup-<version>-windows-x64-setup.exe` 或 `.msi` 安装包，安装后自动常驻系统托盘。

### 方式二：单文件 CLI / 后台守护进程（适合服务器或极客用户）

下载对应平台压缩包或源码编译 `cargo build --release --locked`，运行后访问 **`http://127.0.0.1:18790`**：

```bash
# macOS / Linux
chmod +x ./mavltbackup
./mavltbackup init && ./mavltbackup admin init   # 务必离线保存一次性恢复码
./mavltbackup daemon                             # 无头服务器可加 --no-web
```

```powershell
# Windows PowerShell
.\mavltbackup.exe init
.\mavltbackup.exe admin init                     # 务必离线保存一次性恢复码
.\mavltbackup.exe daemon
```

- **开机自启**：桌面托盘勾选「开机自动启动」、或在控制台 **安全 → 本机与存储** 开启，或执行 `mavltbackup service install`。
- **本地打包 macOS 桌面端**：`./scripts/build-macos-app.sh`

---

## 快捷键速查

| 快捷键（macOS / Windows） | 功能 |
|---|---|
| `⌘K` / `Ctrl+K` | 打开全局命令面板（跳转任务、服务器、RDP、手册与常用操作） |
| `⌥1`–`⌥0` / `Alt+1`–`Alt+0` | 秒切 10 大主视图（概览 → 帮助） |
| `/` | 聚焦当前页面搜索框 |
| `[` / `]` | 分页上/下一页，或任务详情上/下一个任务 |
| `⌘S` / `Ctrl+S` | 保存当前配置表单或在线文件编辑器 |
| `N` / `R` / `?` | 新建备份任务 / 刷新当前状态 / 打开快捷键速查 |
| `` ` `` / `F1` / `Ctrl+Shift+F` | 文件管理中切换终端模式 / 命令手册 / 终端全屏 |

---

## SSH 私钥 3 步配置

> 系统绝不擅自读取未授权的 `~/.ssh` 私钥；推荐为 `backup`（只读备份）与 `ops`（日常运维）分别授权独立私钥。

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
<summary><b>进阶：备份加密密钥、隔离恢复演练与离线解密命令</b></summary>

```bash
# 生成独立备份恢复密钥 / 隔离恢复演练 / 离线解密
mavltbackup backup-key generate --name db-backup-key
mavltbackup drill <job-id>
mavltbackup decrypt ./backup.sql.gz.mvbenc -o ./restored/backup.sql.gz

# 远端核对真实 SSH 主机指纹
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

完整 Chroot SFTP 与 Windows OpenSSH 配置详见 [操作手册](docs/USER_MANUAL.md)。
</details>

---

## 常用 CLI 命令速查

| 类别 | 命令 |
|---|---|
| 服务与自启 | `daemon [--no-web]` · `service install\|status\|uninstall` |
| 任务与校验 | `validate` · `status` · `history` · `test-ssh <id>` · `run <id\|--all>` · `verify <id>` · `retention --dry-run` · `drill <id>` |
| 密钥与加密 | `backup-key generate\|rotate\|list` · `decrypt <in> -o <out>` · `secret set\|bind-key\|list` · `host-key trust\|list` |
| 快照与应急 | `local-backup create\|list` · `security-checkup` · `admin reset-password --method recovery-code` · `admin pause-ops --enable` |

---

## 仓库镜像与开源协议

- **GitHub 主仓库**：<https://github.com/loserkl/MavltBackup>
- **Gitee 国内镜像**：<https://gitee.com/losertangxuesong/mavlt-backup>

| 文档 | 说明 |
|---|---|
| [操作手册](docs/USER_MANUAL.md) | 部署自启、SSH 私钥、Windows 远程桌面、邮箱授权码与常见报错排障 |
| [架构设计](docs/ARCHITECTURE.md) | 五层架构、桌面壳分离、安全与加密设计、SQLite 演进契约 |
| [安全策略](SECURITY.md) | 支持版本、漏洞上报方式与安全边界说明 |
| [发布安全说明](docs/RELEASE_SECURITY.md) | `SHA256SUMS.txt` 与构建溯源校验说明 |
| [更新日志](CHANGELOG.md) | 完整版本迭代与修复记录 |
| [贡献指南](CONTRIBUTING.md) | 开发环境、代码规范与自检命令 |

- **本地自检**：`cargo fmt --all -- --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked && cargo test --manifest-path desktop/Cargo.toml --locked && node --test tests/frontend_unit.mjs`
- **开源协议**：[MIT License](LICENSE-MIT) 或 [Apache License 2.0](LICENSE-APACHE)（双协议任选其一）。
