# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![Release](https://github.com/loserkl/MavltBackup/actions/workflows/release.yml/badge.svg)](https://github.com/loserkl/MavltBackup/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.94+](https://img.shields.io/badge/rust-1.94%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](.github/workflows/release.yml)

**简体中文** | [English](README.en.md) | [操作手册](docs/USER_MANUAL.md) | [架构设计](docs/ARCHITECTURE.md) | [安全策略](SECURITY.md) | [发布安全](docs/RELEASE_SECURITY.md) | [更新日志](CHANGELOG.md)

> **纯 Rust 单文件、零运行依赖、开箱即用**的跨平台服务器备份与运维工作台（macOS / Linux / Windows）。  
> 无需在远端安装 Agent，默认仅监听 `127.0.0.1`，集 **Linux & Windows 定时加密备份**、**实时监控与防攻击巡检**、**内置 Web RDP 远程桌面**、**可视化 SFTP + 57 命令终端 + 关浏览器后台上传**、**SMTP / 群机器人告警** 于一体。

<p align="center">
  <b>🔒 零明文 AES-256 流式加密</b> · <b>🖥️ 纯 Rust IronRDP 网页桌面</b> · <b>⚡ 后台大文件续传（速度 / ETA）</b> · <b>🛡️ 防爆破定时巡检</b> · <b>📖 内置三端操作手册</b>
</p>

<p align="center">
  <img src="docs/screenshots/01-jobs.png" alt="MavltBackup 备份任务工作台" width="100%" />
</p>

---

## 目录

- [核心功能总览](#核心功能总览)
- [功能详解与清晰截图](#功能详解与清晰截图)
  - [1. 自动定时备份引擎（Linux & Windows）](#1-自动定时备份引擎linux--windows)
  - [2. 服务器监控、遥测图表与定时防攻击巡检](#2-服务器监控遥测图表与定时防攻击巡检)
  - [3. 内置纯 Rust Web RDP 远程桌面](#3-内置纯-rust-web-rdp-远程桌面)
  - [4. 可视化 SFTP 文件管理与后台大文件上传](#4-可视化-sftp-文件管理与后台大文件上传)
  - [5. 交互式文件终端模式（57 条内置命令）](#5-交互式文件终端模式57-条内置命令)
  - [6. 备份清单、流式加密与本机配置热备](#6-备份清单流式加密与本机配置热备)
  - [7. 多渠道告警通知（SMTP / Webhook / 系统通知）](#7-多渠道告警通知smtp--webhook--系统通知)
  - [8. 安全中心与人性化防护](#8-安全中心与人性化防护)
  - [9. 内置三端操作手册与运行概览](#9-内置三端操作手册与运行概览)
- [3 分钟快速上手（macOS / Windows / Linux）](#3-分钟快速上手macos--windows--linux)
- [SSH 私钥与主机指纹（3 步看懂）](#ssh-私钥与主机指纹3-步看懂)
- [常用 CLI 速查](#常用-cli-速查)
- [架构原理与构建透明](#架构原理与构建透明)
- [源码开发与验证](#源码开发与验证)
- [文档导航与开源协议](#文档导航与开源协议)

---

## 核心功能总览

| 模块 | 核心能力 |
|---|---|
| **定时备份引擎** | 支持 **Linux & Windows Server**；4 种抓取模式（最新 N 份 / 整目录与多租户 / 通配批量 / 单文件）；**21 套开箱模板**；写入稳定性双检测、断点续传、SHA-256 校验、零匹配防误删、保底/GFS/置顶/回收区 |
| **加密与灾难恢复** | 全程内存流式 **AES-256-GCM（`MVBENC1`）** 零明文落盘；独立离线恢复密钥（`MVB-RK1-...`）；密钥轮换与隔离演练；**默认每日 SQLite 热备本机配置** |
| **服务器监控巡检** | 纯 SVG **交互式遥测趋势图**（CPU / 内存 / 磁盘 / I/O / 网络 / TCP / 延迟）、监听端口拓扑、Docker/systemd/JVM、多机对比、**定时巡检防爆破/SYN 洪水/异常进程/失联** |
| **内置 Web RDP** | 基于纯 Rust **IronRDP**（零 FreeRDP 依赖），浏览器直接操作 Windows 桌面；支持 **直连 & SSH 隧道**双模式、双向剪贴板、文件重定向与 Standard RDP 兼容 |
| **SFTP 与后台上传** | 双栏目录树、在线 Diff 编辑、防误删锁、一键转为备份任务；单文件上限可配置（**默认不限**，O(1) 内存缓冲）；**关闭浏览器/锁屏继续上传**，实时显示速度与 ETA |
| **交互式文件终端** | 快捷键 `` Ctrl+` `` 秒切、全屏沉浸；内置 **57 条运维命令 + 10 套实战组合**、多级路径/参数/管道 **Tab 补全**、历史幽灵提示、`! Shell` 审计透传 |
| **多渠道告警** | 纯 Rust **SMTP 邮箱告警**（QQ / 163 / 腾讯企业邮 / 阿里企业邮 / Gmail / Outlook 一键预设）、飞书/钉钉/企业微信/通用 HMAC Webhook、原生系统桌面通知与冷却防轰炸 |
| **安全中心与手册** | 默认仅监听 `127.0.0.1`、强制 Argon2id 单页会话、锁屏自动锁定、默认防偷窥遮罩、**一键开机自启**、**统一二次密码开关**、高危 `rm *` 弹窗放行（根目录永久硬拦截）、**内置三端操作手册** |

---

## 功能详解与清晰截图

> 以下全部截图均为 **2× Retina 实机渲染**，采用虚构 RFC-5737 示例数据（`192.0.2.x` / `198.51.100.x` / `203.0.113.x`）。

### 1. 自动定时备份引擎（Linux & Windows）

- **4 种抓取模式**：`latest`（最新 N 份）、`directory`（整目录同步，支持多租户 `latest_per_subdir` 与 `exclude_subdirs`）、`glob`（通配批量）、`single_file`（单文件）。
- **21 套开箱模板**：覆盖 **16 套 Linux 模板**（MySQL / PostgreSQL / Redis / MongoDB / SQLite / ClickHouse / Docker / GitLab / MinIO / Nginx / SSL / k8s etcd / 多租户等）与 **5 套 Windows Server 模板**（SQL Server `.bak`、IIS、业务目录同步、Windows MySQL、多租户 `.ps1`）。
- **防抓半成品与防误删多重保险**：
  - 双重 `stat` 写入稳定等待 + 最小文件龄检查 + `.sha256`/`.md5` 伴随文件校验（`auto` / `required`）；
  - `.part` 源隔离断点续传，校验通过后原子重命名落盘；
  - 保留策略支持按天（`keep_days`）、最小保底份数（多租户按每子目录独立保底）、总空间上限与 GFS（日/周/月）；**零匹配强制跳过清理**，旧档默认进入 `.mavltbackup-trash` 回收区。
- **可选前置导出脚本（`pre_exec`）**：默认关闭（推荐只读 SFTP 拉取），按需开启后支持多租户逐目录执行 `.sh` / `.ps1`，受目录白名单与高危命令审计约束。

<p align="center">
  <img src="docs/screenshots/01-jobs.png" alt="备份任务工作台：Linux 多租户加密与 Windows SQL Server 备份" width="100%" />
</p>

### 2. 服务器监控、遥测图表与定时防攻击巡检

- **统一单机 & 多机对比视图**：支持同时纳管 **Linux 与 Windows Server**（且与备份任务凭据严格隔离，绝不自动提权）。
- **纯 SVG 交互式遥测趋势图**：实时采集并持久化到 SQLite，支持 24 / 60 / 120 采样点切换与十字悬停，覆盖 CPU/负载、内存/Swap、磁盘与 Inode、磁盘 I/O、网卡流量/丢包、TCP 状态（`ESTABLISHED` / `SYN_RECV` / `TIME_WAIT` / `CLOSE_WAIT`）与连接延迟。
- **深度运维面板**：监听端口拓扑、systemd / Docker / Windows 服务状态与启停、Java/JVM 进程探测、配置文件发现校验、支持时间范围筛选与 16 MiB 有界脱敏下载的服务日志查看器。
- **后台定时防攻击巡检**：按 N 分钟 / 小时自动巡检开启「诊断与日志」权限的托管主机，探测 **SSH / Windows 4625 爆破突增、SYN 洪水、单 IP 并发激增、可疑挖矿/反弹 Shell、主机指纹突变（MITM）、资源越界与失联**，带冷却防轰炸与恢复通知。

<p align="center">
  <img src="docs/screenshots/02-servers.png" alt="服务器监控工作台：实时遥测趋势图与防爆破雷达" width="100%" />
</p>

### 3. 内置纯 Rust Web RDP 远程桌面

- **免装任何客户端**：基于纯 Rust **IronRDP** 协议栈直接编译进单文件二进制（零 FreeRDP / OpenSSL 依赖），在浏览器 HTML5 Canvas 中直接操作 Windows Server 桌面。
- **直连与 SSH 隧道双模式**：支持 **RDP 直连（`rdp_direct`）** 与 **经 SSH 隧道转发（`ssh_and_rdp`）**，同时支持一键导出标准 `.rdp` 文件；兼容性覆盖 TLS/NLA 及 **Standard RDP Security (RC4)** 回退。
- **完整交互与安全隔离**：PS/2 键位映射 + 中文/IME Unicode 输入、双向剪贴板同步（CLIPRDR）、受控文件重定向（RDPDR）、动态分辨率（MS-RDPEDISP）、全屏模式；采用一次性 Ticket 鉴权 WebSocket 桥接，**锁屏或注销瞬间清空画布与会话**。

### 4. 可视化 SFTP 文件管理与后台大文件上传

- **桌面级体验**：双栏目录树、快速收藏夹、按类型筛选、跨路径复制/剪切/粘贴、重命名、批量 `chmod`、在线压缩/解压、代码/配置在线 **Diff 对比编辑**、大日志实时尾部查看、**一键将当前目录设为备份任务**。
- **后台大文件上传（关闭浏览器也能继续传）**：
  - 单文件大小上限可通过 `general.max_upload_mb` 或安全中心随时调整，**默认 `0`（无限制）**；
  - 超过 4 MiB 自动溢出至 `0600` 本机私有磁盘流式缓冲（恒定低内存），提交给守护进程后返回 `202 Accepted` 并转入后台 SFTP 队列；
  - **关闭/刷新浏览器或电脑锁屏不会中断传输**，右下角实时显示 **百分比、已传 / 总大小、EWMA 平滑速率（`KB/s` · `MB/s`）与预计剩余时间（ETA）**，取消时立即清理远端残留临时文件。
- **严密路径防护**：规范路径 `allowed_paths` 白名单约束、防软链接越狱、防 Zip-Slip、默认开启防误删锁。

<p align="center">
  <img src="docs/screenshots/03-files.png" alt="可视化 SFTP 文件管理与后台大文件上传浮窗" width="100%" />
</p>

### 5. 交互式文件终端模式（57 条内置命令）

- **一键切换 & 沉浸全屏**：在文件管理按 `` Ctrl+` `` 秒切终端模式，按 `Ctrl+Shift+F` 全屏专注，按 `F1` 打开内置命令帮助手册；字体大小可调。
- **双引擎融合**：
  - **57 条内置命令 + 10 套实战组合**：涵盖 `ls / ll / cd / pwd / cat / head / tail / grep / find / cp / mv / rm / chmod / tar / untar / df / free / ps / ss / jps / bigfiles / recent / services / ssl / audit / crontab` 等；
  - **受审计原生 Shell 透传**：`! <命令>` 可直接执行远端 Shell（需主机与全局同时开启远程执行权限）。
- **超越常规 SSH 终端的手感**：异步多级远端路径 / 命令 / 参数 / `chmod` 八进制模式 / 管道 **Tab 智能补全**、历史灰色幽灵提示（`→` 采纳）、`Ctrl+R` 历史反搜、`&&`/`;` 链式执行与 `| grep / head / tail / wc` 内置管道、`⌘F` 输出检索。

<p align="center">
  <img src="docs/screenshots/04-terminal.png" alt="交互式文件终端模式与内置命令帮助" width="100%" />
</p>

### 6. 备份清单、流式加密与本机配置热备

- **升级版备份清单**：顶部 KPI 卡片直观展示保留中文件数、总容量、**SHA-256 校验覆盖率**、密文数与清理量；支持按状态（保留中 / 未变化 / 已覆盖 / 已清理 / 失败）、任务、仅看密文筛选与 RFC-4180 CSV 导出；支持**置顶（Pin）永久免清理**、**定位**与**在线解密导出**。
- **零明文流式本地加密（`MVBENC1`）**：每个 64 KiB 分块采用独立派生 Nonce + AES-256-GCM 认证，全程零明文落盘（`0600`）；使用与登录密码完全无关的独立恢复密钥（`MVB-RK1-...`），支持密钥轮换与隔离恢复演练（`mavltbackup drill`）。
- **默认开启的本机配置与数据库热备（`[local_backup]`）**：默认每 24 小时对 `config.toml`、在线一致性 SQLite 快照（`VACUUM INTO` + `PRAGMA quick_check`）、`known_hosts` 与 SHA-256 清单打包为 `0600` `.tar.gz` 快照（默认保留 14 份，**严格排除**钥匙串密钥、保险库与登录凭证文件）。

<p align="center">
  <img src="docs/screenshots/05-transfers.png" alt="备份清单：SHA-256 校验覆盖、密文标记与置顶管理" width="100%" />
</p>

### 7. 多渠道告警通知（SMTP / Webhook / 系统通知）

- **纯 Rust 异步 SMTP 邮箱告警**：内置 **QQ / 163 / 腾讯企业邮 / 阿里企业邮 / Gmail / Outlook** 6 套一键预设，支持 TLS (465) / STARTTLS (587) 与 DNS/IP 防 SSRF 绑定；密码/授权码加密存本机钥匙串或 AES-256 库，绝不明文落盘。
- **群机器人 Webhook**：支持 **飞书 / 钉钉 / 企业微信 / 通用 JSON**（含 HMAC-SHA256 签名与 `custom_headers` 密钥授权脱敏）。
- **原生桌面与浏览器通知**：macOS（`UserNotifications`）、Linux 与 Windows 原生通知，关闭网页后仍可接收。
- **精细触发与冷却防轰炸**：独立开关备份失败/恢复/成功、清理异常、服务器攻击/异常/恢复，按（主机, 告警码）冷却防重复刷屏，新攻击与恢复立即推送。

<p align="center">
  <img src="docs/screenshots/06-alerts.png" alt="消息通知：SMTP 邮箱预设、触发策略与服务器定时巡检" width="100%" />
</p>

### 8. 安全中心与人性化防护

- **全入口强制鉴权**：默认仅绑定 `127.0.0.1:18790`（含回环均强制独立 Argon2id 管理密码，至少 10 位）；单标签页内存会话 + 精确 Host / Origin / CSRF / 严格 CSP（`script-src 'self'`）；支持 **macOS 原生锁屏/休眠/切换用户自动锁定**（后台备份与大文件上传不中断）。
- **防偷窥隐私遮罩**：默认打码界面中的 IP、端口、用户名与敏感字段，右上角一键切换明文。
- **统一开关与顺手体验**：
  - **本机服务与存储**：网页一键开关 **开机自动启动**（`launchd` / `systemd --user` / Windows 计划任务，**非中断切换**）；可调并发数、磁盘保护水位线、单文件上传上限；
  - **统一二次密码校验**：提供**二次密码总开关** + 5 类独立开关（**上传文件、编辑/改权限/解压默认免密**，删除/远程执行/系统变更默认校验）；
  - **高危 `rm *` / `rm -rf .` 拦截**：默认拦截批量删除并**弹窗输入管理密码单次放行**，支持勾选永久关闭；`rm -rf /`、`/etc/*` 等关键系统路径**永久硬拦截**；
  - **应急止损**：一键开启「暂停清理和运维写入」（重启仍生效）+ 踢出全部会话（`lock-all`）+ 只读安全体检与审计日志。
- **SQLite 统一本地状态**：界面偏好、收藏目录/日志/配置及自定义命令片段统一存入 SQLite（兼容自动迁移历史 `localStorage`），锁屏即时清空内存。

<p align="center">
  <img src="docs/screenshots/07-security.png" alt="安全中心：开机自启、统一二次密码校验与高危命令拦截" width="100%" />
</p>

### 9. 内置三端操作手册与运行概览

- **内置交互式操作手册**：侧边栏直达，按 **1 → 2 → 3 → 4 步骤** 梳理核心场景，支持 **macOS / Windows / Linux** 三端命令切换、全文实时检索、**一键套用 SMTP 邮箱预设**、一键复制命令与直达配置页面；复杂面板右上角保留克制的「怎么配置 / 指引」深链接。
- **浅色 / 深色 / 跟随系统主题**：运行概览一屏汇总任务状态、24h 成功率、抓取趋势图、本地存储占用分布、近期计划与安全基线。

<p align="center">
  <img src="docs/screenshots/08-manual.png" alt="内置交互式操作手册：1-2-3-4 步骤指引与三端命令切换" width="100%" />
</p>

<p align="center">
  <img src="docs/screenshots/09-overview-dark.png" alt="深色主题运行概览：抓取趋势、存储占比与近期计划" width="100%" />
</p>

---

## 3 分钟快速上手（macOS / Windows / Linux）

> **一句话理解原理**：MavltBackup 跑在**你自己电脑**上（远端服务器免装 Agent），到点自动连接服务器拉回备份并按策略清理旧档。

### 第 1 步：下载对应平台二进制并启动

从 [GitHub Releases](https://github.com/loserkl/MavltBackup/releases) 下载原生压缩包（或源码编译 `cargo build --release --locked`）：

#### macOS（Apple Silicon / Intel）

- M 芯片：`mavltbackup-aarch64-apple-darwin.tar.gz`｜Intel：`mavltbackup-x86_64-apple-darwin.tar.gz`

```bash
tar -xzf mavltbackup-aarch64-apple-darwin.tar.gz
xattr -d com.apple.quarantine ./mavltbackup 2>/dev/null || true
chmod +x ./mavltbackup

./mavltbackup init
./mavltbackup admin init      # 请保存仅显示一次的离线恢复码 MVB-ADMIN-RK1-...
./mavltbackup daemon
```

> 配置默认位于 `~/Library/Application Support/mavltbackup/config.toml`。开机自启可在控制台 **安全中心** 一键开启，或执行 `./mavltbackup service install`。

#### Windows（64 位 · PowerShell）

- 下载包：`mavltbackup-x86_64-pc-windows-msvc.zip`，解压后在目录地址栏输入 `powershell` 回车：

```powershell
.\mavltbackup.exe init
.\mavltbackup.exe admin init   # 请保存仅显示一次的离线恢复码 MVB-ADMIN-RK1-...
.\mavltbackup.exe daemon
```

> 配置默认位于 `%APPDATA%\mavltbackup\config.toml`。开机自启可用 `.\mavltbackup.exe service install`（普通用户登录计划任务），或管理员运行加 `--system` 注册系统服务。

#### Linux（x86_64 / ARM64）

- x86_64：`mavltbackup-x86_64-unknown-linux-gnu.tar.gz`｜ARM64：`mavltbackup-aarch64-unknown-linux-gnu.tar.gz`

```bash
tar -xzf mavltbackup-x86_64-unknown-linux-gnu.tar.gz
chmod +x ./mavltbackup
sudo install -m 0755 ./mavltbackup /usr/local/bin/mavltbackup

mavltbackup init
mavltbackup admin init         # 请保存仅显示一次的离线恢复码 MVB-ADMIN-RK1-...
mavltbackup daemon             # 纯命令行无头服务器可加 --no-web
```

> 配置默认位于 `~/.config/mavltbackup/config.toml`。开机自启运行 `mavltbackup service install`（`systemd --user`；断开 SSH 仍常驻可执行 `sudo loginctl enable-linger $USER`）。

### 第 2 步：打开网页控制台

访问 **`http://127.0.0.1:18790`**，输入刚才设置的管理密码解锁。

### 第 3 步：创建第一个备份任务（或纳管服务器）

1. 点 **「+ 新建任务」**（或从 **21 套常用模板** 直接选用 MySQL / PostgreSQL / Redis / SQL Server / 多租户）。
2. 在地址栏直接粘贴 `ssh -p 22 user@192.0.2.10`，自动识别地址、端口、账号与密钥路径；点 **「测试连接」** 核对并确认主机指纹。
3. 浏览远端目录、选本机保存位置、设好定时计划与保留天数，保存后点 **「抓取」** 验证完成。

---

## SSH 私钥与主机指纹（3 步看懂）

> **私钥 = 钥匙**（永远留在本机），**公钥 = 锁芯**（放到服务器）。MavltBackup **绝不会擅自读取未授权的 `~/.ssh` 私钥**。

```mermaid
flowchart LR
  A["1. 本机生成 Ed25519 密钥\n私钥留本机 · 公钥待上传"] --> B["2. 公钥写入服务器\nauthorized_keys"]
  B --> C["3. 在安全中心授权私钥\n绑定用途 (backup/ops) 与主机"]
```

```bash
# macOS / Linux 生成备份专用密钥并部署公钥
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup
ssh-copy-id -i ~/.ssh/id_ed25519_backup.pub 用户名@192.0.2.10
./mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22
```

```powershell
# Windows PowerShell 生成备份专用密钥并部署公钥
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\id_ed25519_backup"
Get-Content "$env:USERPROFILE\.ssh\id_ed25519_backup.pub" | ssh 用户名@192.0.2.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
.\mavltbackup.exe secret bind-key "$env:USERPROFILE\.ssh\id_ed25519_backup" --purpose backup --host 192.0.2.10:22
```

> 推荐将 **`backup`（只读备份）** 与 **`ops`（监控/文件/执行）** 分为两把独立私钥，两类凭据严格隔离不能混用。核对服务器指纹可在远端执行：`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`。

<details>
<summary><b>生产环境进阶：只读 Chroot SFTP 账号 &amp; 加密恢复（点击展开）</b></summary>

#### 1. 服务器端只读 Chroot SFTP 账号（无 Shell、不可删改）

```bash
sudo groupadd -f sftpbackup
sudo useradd -M -g sftpbackup -s /usr/sbin/nologin backup-ro
sudo mkdir -p /srv/sftp-backup/dumps
sudo chown root:root /srv/sftp-backup && sudo chmod 0755 /srv/sftp-backup
sudo chown root:sftpbackup /srv/sftp-backup/dumps && sudo chmod 0750 /srv/sftp-backup/dumps
sudo mkdir -p /etc/ssh/authorized_keys && sudo chmod 0755 /etc/ssh/authorized_keys
sudo install -m 0644 -o root -g root id_ed25519_backup.pub /etc/ssh/authorized_keys/backup-ro
```

写入 `/etc/ssh/sshd_config.d/90-mavltbackup-ro.conf` 并执行 `sudo sshd -t && sudo systemctl reload sshd`：

```sshdconfig
Match User backup-ro
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    PermitRootLogin no
    AuthorizedKeysFile /etc/ssh/authorized_keys/%u
    ChrootDirectory /srv/sftp-backup
    ForceCommand internal-sftp -R -u 0027
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
```

#### 2. 本地 AES-256-GCM 加密、演练与离线还原

```bash
mavltbackup backup-key generate --name db-backup-key
mavltbackup drill <job-id>
mavltbackup decrypt ./mysql_2026-12-21.sql.gz.mvbenc -o ./restored/mysql_2026-12-21.sql.gz
```

</details>

---

## 常用 CLI 速查

| 类别 | 命令 | 说明 |
|---|---|---|
| **服务与自启** | `mavltbackup daemon [--no-web]` | 启动守护进程与内嵌控制台 |
| | `mavltbackup service install\|status\|uninstall` | 管理原生开机自启服务 |
| **任务与校验** | `mavltbackup validate` / `status` / `history` | 校验配置、查看状态与执行/传输历史 |
| | `mavltbackup test-ssh <job-id>` / `run <job-id\|--all>` | 测试连通性 / 立即执行抓取 |
| | `mavltbackup verify <job-id>` / `retention --dry-run` | 重算 SHA-256 / 演练过期清理 |
| | `mavltbackup drill <job-id>` / `security-checkup` | 隔离恢复演练 / 全局只读安全体检 |
| **加密与密钥** | `mavltbackup backup-key generate\|rotate\|list` | 生成、轮换独立备份恢复密钥 |
| | `mavltbackup decrypt <in.mvbenc> -o <out>` | 离线解密还原备份文件 |
| | `mavltbackup secret set\|bind-key\|list` / `host-key trust\|list` | 管理加密凭据、授权私钥与主机指纹 |
| **本机备份与救援** | `mavltbackup local-backup create\|list` | 手动生成或查看本机配置与 SQLite 热备 |
| | `mavltbackup admin reset-password --method recovery-code` | 使用一次性恢复码离线重置管理密码 |
| | `mavltbackup admin lock-all` / `pause-ops --enable` | 踢出全部会话 / 持久化应急冻结 |

---

## 架构原理与构建透明

- **单文件零依赖**：基于 `russh`、`russh-sftp`、`ironrdp`、`ring`、bundled SQLite WAL、`axum` 与 `rustls` 编译为单个原生二进制，离线可用、无遥测、无广告、无静默更新。
- **公开可复现构建**：GitHub Releases 中的 5 平台预编译二进制均由公开工作流 [release.yml](.github/workflows/release.yml) 在 GitHub Actions 自动构建，附带 `SHA256SUMS.txt` 与构建溯源证明（`gh attestation verify`）。
- **单机单所有者边界**：面向个人或单运维负责人本机独立运行，不作为多人共享公网 SaaS；详见 [架构设计](docs/ARCHITECTURE.md)、[安全策略](SECURITY.md) 与 [发布安全](docs/RELEASE_SECURITY.md)。
- **首次运行系统提示说明**：个人开源项目暂未购买商业代码签名证书，macOS 首次运行可能提示“无法验证开发者”、Windows SmartScreen 可能提示“未知发布者”，核对 SHA-256 与溯源证明后放行或自行源码编译即可。

---

## 源码开发与验证

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
node --test tests/frontend_unit.mjs
```

## 文档导航与开源协议

- [详细操作手册（中文）](docs/USER_MANUAL.md) · [系统架构设计](docs/ARCHITECTURE.md) · [安全策略](SECURITY.md) · [发布安全说明](docs/RELEASE_SECURITY.md) · [更新日志](CHANGELOG.md) · [贡献指南](CONTRIBUTING.md)
- 双协议开源，可任选其一：[MIT License](LICENSE-MIT) 或 [Apache License 2.0](LICENSE-APACHE)。
