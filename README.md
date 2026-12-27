<div align="center">

<img src="./desktop/icons/128x128@2x.png" alt="MavltBackup 图标" width="84" />

# MavltBackup

**跨平台定时备份 · 服务器实时监控 · 内置 Windows 网页远程桌面 · SFTP 文件与终端**

macOS / Windows 原生桌面客户端 · 远端免装 Agent · 默认仅监听本机回环 · 纯 Rust 零外部依赖

[![License](https://img.shields.io/badge/License-MIT%20%7C%20Apache--2.0-blue.svg)](./LICENSE-MIT)
[![Release](https://img.shields.io/badge/Release-v0.5.2-10b981.svg)](https://github.com/loserkl/MavltBackup/releases/tag/v0.5.2)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)](https://github.com/loserkl/MavltBackup/releases)
[![GitHub Stars](https://img.shields.io/github/stars/loserkl/MavltBackup?style=flat&logo=github)](https://github.com/loserkl/MavltBackup/stargazers)
[![Gitee Stars](https://gitee.com/losertangxuesong/mavlt-backup/badge/star.svg?theme=dark)](https://gitee.com/losertangxuesong/mavlt-backup/stargazers)
[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)

[目录](#目录) · [核心特性](#核心特性) · [下载与快速上手](#下载与快速上手) · [功能详解](#功能详解) · [在线热更新](#在线热更新与平滑升级) · [安全架构](#安全架构与隐私保护) · [English](./README.en.md)

<br>

<img src="./docs/screenshots/00-overview.png" alt="MavltBackup 运行概览" width="960" />

</div>

---

## 目录

1. [核心特性](#核心特性) — 一眼看懂 MavltBackup 能解决什么问题
2. [下载与快速上手](#下载与快速上手) — 获取 macOS / Windows 客户端或服务器 CLI，3 步完成初始化
3. [功能详解](#功能详解) — 按运维使用流程逐层展开（以下截图均来自模拟生产数据实机渲染）
   - [运行概览与深浅双主题](#运行概览与深浅双主题)
   - [定时备份与模板引擎](#定时备份与模板引擎)
   - [备份账本与流式加密](#备份账本与流式加密)
   - [服务器实时监控与安全巡检](#服务器实时监控与安全巡检)
   - [内置网页远程桌面](#内置网页远程桌面)
   - [文件管理与交互式终端](#文件管理与交互式终端)
   - [告警通知与壁纸定制](#告警通知与壁纸定制)
4. [在线热更新与平滑升级](#在线热更新与平滑升级) — 粘贴 Release 链接 ~450 KB 秒级热更新界面与一键回滚
5. [安全架构与隐私保护](#安全架构与隐私保护) — 仅监听本机、系统钥匙串、安全体检与每日配置热备
6. [内置手册与快捷键](#内置手册与快捷键) — 三端操作指引与全键盘工作流
7. [服务器命令行部署与常见问题](#服务器命令行部署与常见问题) — 无头服务器部署、首次启动安全提示与高频问答
8. [家族产品与开源协议](#家族产品与开源协议) — Mavlt 桌面效率三件套与文档索引

---

## 核心特性

MavltBackup 面向个人开发者、小型运维团队与混合云管理员，把**定时拉取备份、服务器状态观测、Windows 远程桌面、SFTP 文件传输与终端排障**收敛到同一个纯本地桌面应用中：

| 特性维度 | 核心亮点 |
| --- | --- |
| **原生桌面端 · 零远端 Agent** | 基于 **Rust + Tauri v2** 构建 macOS / Windows 原生客户端；远端服务器只需标准 SSH 或 RDP，无需安装任何侵入式采集代理；关闭窗口自动常驻托盘，定时备份与后台上传持续运行 |
| **多模式定时备份引擎** | 支持「最新 N 份 / 整目录多租户 / 通配批量 / 单文件」4 种抓取策略，内置 **23 套常用模板**；双 `stat` 防半成品、`.part` 断点续传、SHA-256 核对、前置导出脚本与保留期自动清理 |
| **Linux & Windows 统一监控** | 单机实时曲线与**多机对比（Fleet Matrix）**，覆盖 CPU / 内存 / 磁盘 / 实时带宽 / 监听端口 / Docker / systemd / JVM；内置定时安全巡检，主动发现 SSH/RDP 爆破、SYN 异常与主机失联 |
| **纯 Rust 网页远程桌面** | 内置 **IronRDP** HTML5 远程桌面，免装外部客户端；支持 **RDP 直连 / SSH 加密隧道双模**、剪贴板互通、本机目录挂载、自适应缩放与 Standard RDP 兼容 |
| **SFTP 文件与 57 条终端命令** | Finder 风格双栏目录树、**原生拖拽大文件与文件夹后台上传**（12 MiB 有界内存、关闭窗口不中断）、在线 Diff 编辑器、防误删总锁；按 `` ` `` 秒切交互式文件终端与 `F1` 命令手册 |
| **零明文加密与在线热更新** | 默认仅监听 `127.0.0.1`、Argon2id 密码锁、系统钥匙串隔离、流式 **AES-256-GCM（`MVBENC1`）** 加密落盘；支持粘贴 GitHub / Gitee Release 链接 **~450 KB 秒级热更新界面**，免重装且支持一键回滚 |

---

## 下载与快速上手

### 1. 获取安装包（当前版本 `v0.5.2`）

| 平台 | GitHub 直接下载 | Gitee 国内镜像（码云） | 适用场景 |
| --- | --- | --- | --- |
| **Windows 64 位 (x64)** | [安装版 setup.exe](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-setup.exe) · [MSI 安装包](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64.msi) · [免安装 zip](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-portable.zip) | [安装版 setup.exe](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-setup.exe) · [MSI 安装包](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64.msi) · [免安装 zip](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-portable.zip) | 日常 Windows 桌面端 |
| **macOS Apple Silicon** | [macos-aarch64.dmg](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-aarch64.dmg) | [macos-aarch64.dmg](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-aarch64.dmg) | M1 – M4 Mac |
| **macOS Intel** | [macos-x64.dmg](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-x64.dmg) | [macos-x64.dmg](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-x64.dmg) | Intel Mac |
| **Linux / 服务器 CLI** | [Linux x64](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-x86_64-unknown-linux-gnu.tar.gz) · [Linux ARM64](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-aarch64-unknown-linux-gnu.tar.gz) · [Windows CLI](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-x86_64-pc-windows-msvc.zip) | [Linux x64](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/mavltbackup-x86_64-unknown-linux-gnu.tar.gz) · [Linux ARM64](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/mavltbackup-aarch64-unknown-linux-gnu.tar.gz) · [Windows CLI](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/mavltbackup-x86_64-pc-windows-msvc.zip) | 无头服务器后台运行 |
| **在线热更新包** | [mavltbackup-update.json](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-update.json) · [热更新包 (~450 KB)](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-hot-0.5.2.json.gz) | [mavltbackup-update.json](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/mavltbackup-update.json) · [热更新包 (~450 KB)](https://gitee.com/losertangxuesong/mavlt-backup/releases/download/v0.5.2/mavltbackup-hot-0.5.2.json.gz) | 已有客户端在「安全 → 在线热更新」一键升级 |

> 全部历史版本、校验文件 `SHA256SUMS.txt` 与国内镜像：[GitHub Releases](https://github.com/loserkl/MavltBackup/releases) · [Gitee Releases](https://gitee.com/losertangxuesong/mavlt-backup/releases)

### 2. 三步完成首次上手

1. **安装并启动**：打开客户端，首次设置本机管理密码（离线保存一次性恢复码），并在托盘菜单或「安全 → 本机与存储」开启**开机自启**。
2. **接入服务器**：在「服务器 → 添加服务器」录入 Linux（SSH 密钥/密码）或 Windows（纯 RDP 直连 / SSH+RDP 双模）主机，支持一键测连与指纹固定。
3. **创建备份与告警**：在「备份任务 → 新建任务」套用 23 套内置模板之一（如 MySQL、SQL Server、Nginx），最后在「通知」配置邮箱或飞书/钉钉/企微机器人即可全自动值守。

---

## 功能详解

> 以下界面截图均由 `v0.5.2` 客户端使用模拟生产环境数据（RFC 5737 示例网段）实机渲染。

### 运行概览与深浅双主题

进入应用即可一眼掌握全局健康态：顶部 4 项核心指标（开启任务、24h 成功率、本地备份份数与磁盘余量、已释放空间），中部支持 `16 / 30 次` 备份趋势按**体积 / 耗时 / 文件数**切换，右侧配套安全概览、存储分布预测（预计可用天数）、近期计划与各任务健康评分；同时提供独立对比度精修的**浅瓷白 / 曜黑哑光**双主题。

| 浅瓷白主题（默认运行概览） | 曜黑哑光主题（独立暗色对比度精修） |
| :---: | :---: |
| ![浅色运行概览](./docs/screenshots/00-overview.png) | ![深色运行概览](./docs/screenshots/09-overview-dark.png) |

---

### 定时备份与模板引擎

- **4 种抓取模式**：`最新 N 份`、`多租户逐子目录`、`通配批量`、`单文件`，内置 MySQL、PostgreSQL、Redis、Docker、Nginx、Windows SQL Server / IIS 等 **23 套实战模板**。
- **防脏读与容错机制**：下载前双 `stat` 确认远端文件写入稳定；大文件通过 `.part` 临时文件支持断点续传；支持前置导出脚本（可限制最大并发数）与执行中单任务即时取消。
- **双视图与批量调度**：支持卡片/列表双视图切换，单卡直览加密标记、保留策略、近 7 次执行健康点与下次倒计时。

<div align="center">
  <img src="./docs/screenshots/01-jobs.png" alt="定时备份任务工作台" width="920" />
</div>

---

### 备份账本与流式加密

- **完整可追溯账本**：服务端分页展示所有历史备份文件（`20 / 50 / 100` 条/页），支持按任务、状态、时间范围与关键词毫秒筛选，并一键导出 CSV 报表。
- **SHA-256 核对与置顶免删**：每份备份自动计算并可与远端核对 SHA-256 摘要；关键版本可一键「锁定」免受保留期清理影响，过期文件先入回收区并支持隔离恢复演练。
- **零明文流式加密（`MVBENC1`）**：基于 64 KiB 分块 **AES-256-GCM** 边下载边加密落盘，本机磁盘不留明文；恢复密钥独立于管理密码，支持页面一键离线解密。

<div align="center">
  <img src="./docs/screenshots/05-transfers.png" alt="备份文件账本与加密管理" width="920" />
</div>

---

### 服务器实时监控与安全巡检

- **同屏纳管多平台主机**：清爽 2 行主机列表支持分组检索，同时管理 Linux 与 Windows Server，并可随时切换「单机详屏」或「全部对比（Fleet Matrix）」。
- **纯 SVG 实时遥测**：自动绘制 CPU / 内存 / 磁盘 / 延迟时间序列曲线与入站（RX）/ 出站（TX）实时带宽速率，同步展示磁盘分区、Inode、Docker 容器、systemd 服务与 Top 进程。
- **安全脉冲与后台巡检**：实时统计 24h SSH 登录失败来源、SYN 半连接与 Fail2Ban 状态；开启定时巡检后自动拦截异常爆破与资源飙升并触发告警。

<div align="center">
  <img src="./docs/screenshots/02-servers.png" alt="服务器实时监控与安全监测" width="920" />
</div>

---

### 内置网页远程桌面

- **免装外部客户端**：内置纯 Rust **IronRDP** 远程桌面引擎，点击「立即进入远程桌面」即可在应用窗口内直接操作 Windows 服务器，支持左/右键精准交互、快捷键组合与动态分辨率自适应。
- **双接入模式灵活切换**：仅开放 3389 端口的办公/财务主机可用 **RDP 直连** 快速接入；生产主机支持 **SSH + RDP 双模**（自动建立加密隧道，并同时享有定时备份与实时监控）。
- **实用效率套件**：支持剪贴板互通、本机目录共享映射，也可一键导出 `.rdp` 文件调用系统本机 Windows App。

<div align="center">
  <img src="./docs/screenshots/12-windows-rdp.png" alt="Windows 网页远程桌面工作台" width="920" />
</div>

---

### 文件管理与交互式终端

- **可视化 SFTP 与后台拖拽上传**：Finder 风格双栏目录树 + 列表/图标切换；直接拖拽单个大文件或整个文件夹即可进入后台守护队列，**关闭窗口或锁屏仍继续传输**，右下角实时展示速率与 ETA；配备在线 Diff 编辑器与防误删总锁。
- **交互式文件终端**：按 `` ` `` 一键切换终端模式，内置 **57 条高频运维与文件命令**（支持 `ls -la`、`df -h`、`docker ps`、`&&` 连写与 `| grep` 管道）、多级路径 Tab 补全，右侧 `F1` 可随时检索命令手册并一键执行。

| 可视化 SFTP 文件管理与后台上传进度 | 交互式文件终端与 57 条命令手册 |
| :---: | :---: |
| ![SFTP 文件管理](./docs/screenshots/03-files.png) | ![交互式文件终端](./docs/screenshots/04-terminal.png) |

---

### 告警通知与壁纸定制

- **多通道精准告警**：内置 QQ / 163 / 腾讯企业邮 / 阿里企业邮 / Gmail / Outlook 6 大 SMTP 预设，支持飞书、钉钉、企业微信及通用 HMAC Webhook，搭配原生系统桌面通知与送达记录审计，支持分别勾选备份失败、恢复、服务器攻击与异常事件。
- **桌面托盘与壁纸工作室**：桌面客户端关闭自动收入托盘不中断业务；点击顶栏壁纸图标可自由切换 4 套精选预设（浅瓷、曜黑、晨雾远山、英短黑猫）或拖拽上传本地图片，实时调节透明度、模糊与卡片毛玻璃质感。

| SMTP 邮箱 / 群机器人告警与定时巡检 | 桌面壁纸工作室与毛玻璃质感调节 |
| :---: | :---: |
| ![告警通知与巡检](./docs/screenshots/06-alerts.png) | ![壁纸工作室](./docs/screenshots/10-wallpaper.png) |

---

## 在线热更新与平滑升级

从 `v0.5.2` 起，小版本界面优化与交互修复**不再需要重新下载完整安装包**：

1. **粘贴链接即可更新**：在「安全 → 在线热更新」粘贴 GitHub / Gitee Release 页面链接（或点「复制分享」直接发给团队成员），点击「检查更新」即可拉取约 **450 KB** 的轻量热更新包。
2. **严格安全门禁**：仅允许公网 HTTPS 链接并做逐跳 SSRF 拦截；强制核验压缩包 SHA-256 摘要、内置资源白名单与 `min_core_version` 兼容性，若新版包含底层 Rust 核心变更会自动提示下载完整安装包。
3. **秒级生效与一键回滚**：校验通过后原子写入私有目录并在内存热切换，无需重启后台服务；出现异常可一键回滚至内置版本，覆盖安装新版完整包时也会自动清理旧热更新覆盖层。

<div align="center">
  <img src="./docs/screenshots/11-hot-update.png" alt="在线热更新与本机存储配置" width="920" />
</div>

---

## 安全架构与隐私保护

MavltBackup 按「默认最小权限、凭据不出本机」原则设计，核心防线全部内置在安全中心中可视化管控：

- **网络与会话边界**：默认仅绑定 `127.0.0.1:18790`；严格校验 `Host / Origin / CSRF / CSP`；Argon2id 独立管理密码，支持锁屏自动吊销会话与顶栏一键隐私遮罩（隐藏 IP / 端口 / 账号）。
- **权限隔离与二次验证**：远端删除、远程执行、内联脚本与 `root` 登录默认全关；所有敏感凭据与 SSH 口令托管于系统钥匙串，备份私钥与运维私钥严格分离；高危操作受一次性二次密码校验与 `rm -rf /` 路径拦截保护。
- **安全体检与配置热备**：内置一键只读安全基线体检；默认每 24 小时执行 SQLite 在线一致性快照（`VACUUM INTO` + `PRAGMA quick_check`）并打包保留 14 份（严格排除私钥与登录凭证）。

<div align="center">
  <img src="./docs/screenshots/07-security.png" alt="安全中心与安全体检基线" width="920" />
</div>

---

## 内置手册与快捷键

应用内置 **macOS / Windows / Linux 三端操作手册**，按「开机自启 → 添加服务器 → 新建任务 → 配置告警」4 步实时追踪初始化进度，并收录远程桌面、加密还原、SSH 免密、邮箱授权码与常见报错速查：

<div align="center">
  <img src="./docs/screenshots/08-manual.png" alt="内置三端操作手册" width="920" />
</div>

- **全局快捷键**：`⌘K / Ctrl+K` 命令面板 · `⌥1–0 / Alt+1–0` 秒切 10 大视图 · `/` 聚焦搜索 · `[ / ]` 账本翻页或切换详情 · `⌘S / Ctrl+S` 快捷保存 · `?` 快捷键速查
- **高频快捷入口**：文件终端 `` ` `` · 终端命令手册 `F1` · 隐私遮罩 `顶栏眼睛图标` · 界面壁纸 `顶栏图片图标` · 开机自启 `系统托盘菜单`

---

## 服务器命令行部署与常见问题

<details>
<summary><b>1. 无头 Linux / Windows 服务器 CLI 三步快速启动</b></summary>

```bash
# 第一步：初始化配置与管理密码（务必离线保存屏幕显示的一次性恢复码）
./mavltbackup init && ./mavltbackup admin init

# 第二步：启动后台守护进程（纯无头服务器无需网页端可加 --no-web）
./mavltbackup daemon

# 第三步：生成并绑定专用只读备份 SSH 私钥（macOS / Linux 示例）
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup
ssh-copy-id -i ~/.ssh/id_ed25519_backup.pub backup@198.51.100.15
./mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 198.51.100.15:22
```

更多 Windows PowerShell 脚本、离线加密恢复演练与参数说明请参阅 [完整操作手册](./docs/USER_MANUAL.md)。

</details>

<details>
<summary><b>2. macOS / Windows 首次打开提示安全拦截怎么办？</b></summary>

- **Windows**：SmartScreen 弹窗点击「更多信息」→「仍要运行」即可。
- **macOS**：将应用拖入「应用程序」后，在终端执行一次：
  ```bash
  xattr -cr /Applications/MavltBackup.app
  ```

</details>

<details>
<summary><b>3. 高频常见问题（FAQ）</b></summary>

- **关闭桌面窗口后，定时备份和后台上传会中断吗？**
  不会。桌面客户端关闭主窗口时会自动最小化至系统托盘继续运行，所有定时备份、服务器巡检与后台大文件上传均不受影响。
- **升级新版本或使用在线热更新会丢失配置和备份文件吗？**
  不会。所有配置文件、SQLite 账本、加密备份文件均独立存放在系统用户数据目录中，覆盖安装或在线热更新均平滑兼容。
- **如何将已发布的小版本热更新分享给同事或朋友？**
  在「安全 → 在线热更新」点击「复制分享」获取 Release 链接发给对方，对方粘贴到自己的热更新源并点击检查更新即可秒级同步界面。

</details>

---

## 家族产品与开源协议

> **Mavlt 家族** —— 纯本地、零遥测、克制统一的跨平台桌面效率三件套：

| 项目 | 核心定位 | 代码仓库 |
| --- | --- | --- |
| **MarkVault** | 本地 Markdown 笔记 · 桌面悬浮球 · Git 同步 · 100+ 效率工具箱 | [GitHub](https://github.com/loserkl/MarkVault) · [Gitee](https://gitee.com/losertangxuesong/mark-vault) |
| **MavltBackup**（本项目） | 跨平台定时备份 · 服务器实时监控 · 网页远程桌面 · SFTP 与终端 | [GitHub](https://github.com/loserkl/MavltBackup) · [Gitee](https://gitee.com/losertangxuesong/mavlt-backup) |
| **MavltGuard** | 个人电脑进程、端口、自启与外连网络透明掌控台 | 本地安全守卫 |

---

<div align="center">

MIT / Apache-2.0 Dual License © 2026 **Xuesong Tang**

[操作手册](./docs/USER_MANUAL.md) · [系统架构](./docs/ARCHITECTURE.md) · [发布安全说明](./docs/RELEASE_SECURITY.md) · [安全策略](./SECURITY.md) · [更新日志](./CHANGELOG.md)

</div>
