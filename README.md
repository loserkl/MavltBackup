<div align="center">

<img src="./desktop/icons/128x128@2x.png" alt="MavltBackup 图标" width="84" />

# MavltBackup

**跨平台定时备份 · 服务器实时监控 · Windows 网页远程桌面 · SFTP 文件与终端**

macOS / Windows 原生桌面客户端 · 远端免装 Agent · 仅监听本机回环 · 纯 Rust 零依赖

[![License](https://img.shields.io/badge/License-MIT%20%7C%20Apache--2.0-blue.svg)](./LICENSE-MIT)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)](https://github.com/loserkl/MavltBackup/releases)
[![GitHub Stars](https://img.shields.io/github/stars/loserkl/MavltBackup?style=flat&logo=github)](https://github.com/loserkl/MavltBackup/stargazers)
[![Gitee Stars](https://gitee.com/losertangxuesong/mavlt-backup/badge/star.svg?theme=dark)](https://gitee.com/losertangxuesong/mavlt-backup/stargazers)
[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)

[下载安装](#下载安装) · [核心能力](#核心能力总览) · [桌面客户端与外观](#独立桌面客户端与外观定制) · [监控与远程桌面](#服务器监控与-windows-网页远程桌面) · [文件与终端](#sftp-文件管理与交互式终端) · [安全与加密](#本地加密与安全中心) · [常见问题](#常用快捷键与常见问题) · [English](./README.en.md)

<br>

<img src="./docs/screenshots/00-overview.png" alt="MavltBackup 运行概览" width="960" />

</div>

---

## 核心能力总览

| 模块 | 核心功能 |
| --- | --- |
| **独立桌面客户端** | 基于 **Rust + Tauri v2** 的原生 macOS `.dmg` 与 Windows `.exe / .msi / .zip` 客户端；内嵌本地守护进程、关闭自动最小化托盘、开机静默自启、窗口几何记忆、内置壁纸工作室（支持自由上传与毛玻璃调节） |
| **定时备份引擎** | 支持最新 N 份、整目录/多租户逐子目录、通配批量、单文件 4 种模式，内置 **23 套常用模板**；双 `stat` 防半成品、`.part` 断点续传、SHA-256 完整性校验、受限并发前置脚本与保留期自动清理 |
| **服务器监控与巡检** | 同屏管理 **Linux & Windows Server**；单机详屏与**全部对比（Fleet Matrix）**、纯 SVG 实时趋势图、监听端口拓扑、Docker/systemd/JVM 观测；后台定时防攻击巡检（SSH/4625 爆破、SYN 洪水、挖矿与失联告警） |
| **Windows 网页远程桌面** | 内置纯 Rust **IronRDP** 网页远程桌面，无需另装客户端；支持 **RDP 直连 / SSH 加密隧道双模**、剪贴板同步、本机共享目录挂载、动态分辨率与 Standard RDP 兼容 |
| **SFTP 文件与终端** | Finder 风格双栏目录树、列表/图标/终端三视图、**原生拖拽文件与文件夹后台上传**（12 MiB 有界内存 + 断窗续传）、在线 Diff 编辑器、防误删总锁；内置 **57 条终端命令**与 `F1` 命令手册 |
| **本地加密与安全中心** | 默认仅监听 `127.0.0.1`、Argon2id 独立密码、macOS 锁屏自动锁定、一键隐私遮罩；流式 **AES-256-GCM（`MVBENC1`）** 零明文加密落盘 + **默认每日 SQLite 配置热备**；SMTP 邮箱与飞书/钉钉/企微推送 |

---

## 独立桌面客户端与外观定制

开箱即用的 macOS / Windows 原生桌面应用：关闭窗口常驻系统托盘，定时备份与后台大文件上传不中断；内置「浅瓷 / 曜黑 / 晨雾远山 / 英短黑猫」4 套壁纸预设，支持拖拽上传自定义本地图片并实时调节透明度、模糊与卡片毛玻璃质感。

<div align="center">
  <img src="./docs/screenshots/10-wallpaper.png" alt="界面背景与自定义壁纸" width="900" />
</div>

---

## 定时备份 · 23 套模板 · 本地流式加密

一键套用 MySQL、PostgreSQL、Redis、Docker、Nginx、Windows SQL Server / IIS 等 23 套常用模板；执行记录与备份文件均采用服务端分页（20 / 50 / 100 条/页），支持置顶免删、隔离回收区、恢复演练与 AES-256-GCM 离线解密。

| 备份任务工作台（卡片 / 列表 · 批量与单任务取消） | 备份文件账本（SHA-256 校验 · 置顶与密文管理） |
| :---: | :---: |
| ![备份任务工作台](./docs/screenshots/01-jobs.png) | ![备份文件账本](./docs/screenshots/05-transfers.png) |

---

## 服务器监控与 Windows 网页远程桌面

清爽 2 行主机列表，支持 Linux 与 Windows Server 同屏纳管（支持纯 RDP 直连、SSH、SSH+RDP 三种接入方式）；点击「远程操作桌面」直接在应用内打开纯 Rust IronRDP 远程桌面，无需额外远程客户端。

<div align="center">
  <img src="./docs/screenshots/02-servers.png" alt="服务器监控与 Windows 网页远程桌面" width="920" />
</div>

---

## SFTP 文件管理与交互式终端

支持拖拽上传单个大文件或整个文件夹（入队后关闭窗口仍由后台守护进程持续传输，实时查看速度与 ETA）；按 `` ` `` 秒切交互式文件终端，内置 57 条命令、多级路径 Tab 补全与 `F1` 实战命令手册。

| 可视化 SFTP 文件管理与后台上传进度 | 交互式文件终端（57 条内置命令与帮助手册） |
| :---: | :---: |
| ![SFTP 文件管理](./docs/screenshots/03-files.png) | ![交互式文件终端](./docs/screenshots/04-terminal.png) |

---

## 告警通知 · 安全中心 · 三端手册 · 深色主题

| 邮箱 / 群机器人告警与定时巡检 | 安全中心（开机自启 · 二次校验 · 凭据隔离） |
| :---: | :---: |
| ![通知与巡检](./docs/screenshots/06-alerts.png) | ![安全中心](./docs/screenshots/07-security.png) |

| 内置三端操作手册（macOS / Windows / Linux） | 曜黑哑光深色主题（独立对比度精修） |
| :---: | :---: |
| ![操作手册](./docs/screenshots/08-manual.png) | ![深色主题运行概览](./docs/screenshots/09-overview-dark.png) |

---

## 下载安装

当前最新版本：**`v0.5.2`**（支持设置内粘贴 Release 链接一键热更新界面，约 450 KB 免重装；首次安装可选下方桌面端或 CLI）：

| 系统 | GitHub 直接下载 | 适合谁 |
| --- | --- | --- |
| **Windows 64 位 (x64)** | [安装版 setup.exe](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-setup.exe) · [MSI 安装包](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64.msi) · [免安装 zip](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-windows-x64-portable.zip) | 主流 Windows 电脑 |
| **macOS Apple Silicon** | [MavltBackup-0.5.2-macos-aarch64.dmg](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-aarch64.dmg) | M1–M4 Mac |
| **macOS Intel** | [MavltBackup-0.5.2-macos-x64.dmg](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/MavltBackup-0.5.2-macos-x64.dmg) | Intel Mac |
| **Linux / 服务器 CLI** | [Linux x64](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-x86_64-unknown-linux-gnu.tar.gz) · [Linux ARM64](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-aarch64-unknown-linux-gnu.tar.gz) · [Windows CLI](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-x86_64-pc-windows-msvc.zip) | 无头服务器后台部署 |
| **在线热更新包** | [mavltbackup-update.json](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-update.json) · [热更新包 (~450 KB)](https://github.com/loserkl/MavltBackup/releases/download/v0.5.2/mavltbackup-hot-0.5.2.json.gz) | 在「安全中心 → 在线热更新」粘贴 Release 链接一键升级 |

全部版本、校验码 `SHA256SUMS.txt` 与国内镜像：[GitHub Releases](https://github.com/loserkl/MavltBackup/releases) · [Gitee Releases](https://gitee.com/losertangxuesong/mavlt-backup/releases)

<details>
<summary><b>首次打开提示安全拦截？</b></summary>

- **Windows**：SmartScreen 弹窗点击「更多信息」→「仍要运行」。
- **macOS**：拖入「应用程序」后，终端执行一次 `xattr -cr /Applications/MavltBackup.app`。

</details>

<details>
<summary><b>服务器命令行快速启动与 SSH 私钥 3 步配置</b></summary>

```bash
# 1. 初始化并启动无头后台服务
./mavltbackup init && ./mavltbackup admin init   # 务必离线保存一次性恢复码
./mavltbackup daemon                             # 无头服务器可加 --no-web

# 2. 生成并绑定专用只读备份 SSH 私钥（macOS / Linux）
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup
ssh-copy-id -i ~/.ssh/id_ed25519_backup.pub user@192.0.2.10
./mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22
```

完整 Windows PowerShell 命令、加密恢复演练与排障手册见 [操作手册](./docs/USER_MANUAL.md)。

</details>

---

## 常用快捷键与常见问题

- **全局快捷键**：`⌘K / Ctrl+K` 命令面板 · `⌥1–0 / Alt+1–0` 秒切 10 大视图 · `/` 聚焦搜索 · `[ / ]` 翻页或切换任务 · `⌘S / Ctrl+S` 快捷保存 · `?` 快捷键速查
- **常用入口**：开机自启 `托盘菜单` 或 `安全 → 本机与存储` · 界面壁纸 `顶栏图片图标` · 隐私遮罩 `顶栏眼睛图标` · 文件终端 `` ` `` / `F1`
- **关闭窗口后定时备份还会跑吗？** 会，桌面端关闭主窗口会自动最小化到托盘继续运行，后台定时备份与大文件上传均不中断。
- **升级会丢配置或备份文件吗？** 不会，所有配置、SQLite 账本与备份文件均独立存放在用户本地目录，覆盖安装即平滑升级。

---

## Mavlt 家族

> 纯本地、零遥测、克制统一的跨平台桌面效率三件套：

| 项目 | 定位 | 仓库 |
| --- | --- | --- |
| **MarkVault** | 本地 Markdown 笔记 · 桌面悬浮球 · Git 同步 · 100+ 效率工具箱 | [GitHub](https://github.com/loserkl/MarkVault) · [Gitee](https://gitee.com/losertangxuesong/mark-vault) |
| **MavltBackup**（本项目） | 跨平台定时备份 · 服务器实时监控 · 网页远程桌面 · SFTP 与终端 | [GitHub](https://github.com/loserkl/MavltBackup) · [Gitee](https://gitee.com/losertangxuesong/mavlt-backup) |
| **MavltGuard** | 个人电脑进程、端口、自启与外连网络透明掌控台 | 本地安全守卫 |

---

MIT / Apache-2.0 Dual License © 2026 **Xuesong Tang** · [操作手册](./docs/USER_MANUAL.md) · [技术架构](./docs/ARCHITECTURE.md) · [安全策略](./SECURITY.md) · [更新日志](./CHANGELOG.md)
