# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![Release](https://github.com/loserkl/MavltBackup/actions/workflows/release.yml/badge.svg)](https://github.com/loserkl/MavltBackup/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](.github/workflows/release.yml)

**简体中文** | [English](README.en.md) | [详细操作手册](docs/USER_MANUAL.md) | [架构设计](docs/ARCHITECTURE.md) | [安全策略](SECURITY.md) | [更新日志](CHANGELOG.md)

**MavltBackup** 是一款轻量、安全加固的 **纯 Rust 单文件** SSH/SFTP 定时备份工具，自带服务器监控与可视化 SFTP 文件管理面板，原生运行于 **macOS / Linux / Windows**，开箱即用，不依赖 OpenSSL、Python、Node.js 或 Electron。

<p align="center">
  <img src="docs/screenshots/01-jobs.png" alt="MavltBackup 备份任务工作台" width="100%" />
</p>

---

## 核心功能亮点

- **自动定时备份**：支持单文件、最新 N 份、通配批量与**多租户逐子目录**定时拉取；断点续传、SHA-256 校验、本地 AES-256-GCM 流式加密（独立离线恢复密钥 + 恢复演练）、按天/保底份数/GFS 自动清理与零匹配防误删，内置 16 套常用模板。
- **服务器监控 & 定时巡检告警**：一屏掌握多台主机 CPU、内存、磁盘、实时 RX/TX 带宽、24h SSH 防爆破雷达、Docker/systemd、JVM 与日志；支持**后台定时巡检**（自动探测爆破、SYN Flood、异常进程、资源告急与失联），通过 **SMTP 邮箱告警**（内置 QQ / 163 / 企业邮 / Gmail / Outlook 一键预设）及飞书/钉钉/企业微信 Webhook 实时推送并带冷却防轰炸。
- **可视化 SFTP + 交互式文件终端 + 后台大文件上传**：
  - 双栏目录树、在线 Diff 编辑、防误删锁、一键将远端目录转为备份任务；
  - **终端模式**：内置 **57 条运维命令 + 10 套实战组合**、路径/参数/管道 **Tab 智能补全**、历史建议与全屏沉浸窗口；
  - **后台上传队列**：单文件上限可配置（默认不限，O(1) 内存流式缓冲），转入守护进程后台传输——**关闭或刷新浏览器也能继续传**，实时显示百分比、速度（KB/s · MB/s）与预计剩余时间（ETA）。
- **人性化安全中心 & 内置操作手册**：默认仅监听 `127.0.0.1`、独立管理密码、macOS 锁屏自动锁定（后台备份与上传不中断）、默认防偷窥隐私遮罩；支持网页一键开关**开机自启**、**统一 5 类二次密码校验开关**（上传/编辑默认免密）、**高危 `rm *` / `rm -rf .` 拦截可弹窗输密码单次放行或永久关闭**（根目录永久硬拦截）；系统内置**交互式操作手册**，覆盖邮箱授权码、SSH 密钥、加密恢复与报错排查。

> 完整配置与排障指南请查阅 **[详细操作手册（docs/USER_MANUAL.md）](docs/USER_MANUAL.md)**，也可在启动后于控制台左侧 **「操作手册」** 直接检索。

---

## 界面预览

> 以下截图均使用虚构示例数据（`192.0.2.x` / `198.51.100.x` / `203.0.113.x`）。

**服务器监控与运维工作台** — 关联备份一目了然，实时带宽与防爆破雷达

<p align="center">
  <img src="docs/screenshots/02-servers.png" alt="服务器监控与运维工作台" width="100%" />
</p>

**可视化 SFTP 文件管理** — 双栏目录树、防误删保护、一键设为备份任务

<p align="center">
  <img src="docs/screenshots/03-files.png" alt="可视化 SFTP 文件管理" width="100%" />
</p>

**深色主题与运行概览** — 浅色 / 深色 / 跟随系统随心切换，抓取趋势与存储分布清晰呈现

<p align="center">
  <img src="docs/screenshots/04-overview-dark.png" alt="深色主题运行概览" width="100%" />
</p>

---

## 3 分钟快速上手（macOS / Windows / Linux）

> **一句话理解原理**：MavltBackup 跑在**你自己电脑**上，到点自动通过 SSH 连上远端服务器，把指定备份文件拉回本机保存，超期的旧文件自动清理。

### 第 1 步：按你的系统下载并启动

从 [Releases](https://github.com/loserkl/MavltBackup/releases) 下载对应系统的压缩包（也可源码编译 `cargo build --release --locked`）：

#### macOS（Apple Silicon / Intel）

- 下载包：M 芯片选 `mavltbackup-aarch64-apple-darwin.tar.gz`，Intel 芯片选 `mavltbackup-x86_64-apple-darwin.tar.gz`

```bash
# 1. 解压并解除系统隔离提示（首次运行若提示“无法验证开发者”）
tar -xzf mavltbackup-aarch64-apple-darwin.tar.gz
xattr -d com.apple.quarantine ./mavltbackup 2>/dev/null || true
chmod +x ./mavltbackup

# 2. 初始化配置、设置登录密码、启动后台与网页控制台
./mavltbackup init
./mavltbackup admin init      # 请记下只显示一次的恢复码
./mavltbackup daemon
```

> **macOS 开机自启**：可在网页控制台 **安全中心 → 本机服务与存储** 一键开启「开机自动启动」，或运行 `./mavltbackup service install`（无需 `sudo`，自动注册用户级 `launchd` 服务）。配置默认位于 `~/Library/Application Support/mavltbackup/config.toml`。

#### Windows（64 位 · PowerShell）

- 下载包：`mavltbackup-x86_64-pc-windows-msvc.zip`，右键解压后，在解压目录地址栏输入 `powershell` 回车：

```powershell
# 初始化配置、设置登录密码、启动后台与网页控制台
.\mavltbackup.exe init
.\mavltbackup.exe admin init   # 请记下只显示一次的恢复码
.\mavltbackup.exe daemon
```

> **Windows 开机自启**：普通用户运行 `.\mavltbackup.exe service install`（自动注册登录计划任务，无需管理员权限）；如需未登录桌面也在后台跑，用管理员 PowerShell 运行 `.\mavltbackup.exe service install --system` 注册为系统服务。配置默认位于 `%APPDATA%\mavltbackup\config.toml`。

#### Linux（x86_64 / ARM64）

- 下载包：常见 PC/服务器选 `mavltbackup-x86_64-unknown-linux-gnu.tar.gz`，ARM64 选 `mavltbackup-aarch64-unknown-linux-gnu.tar.gz`

```bash
# 1. 解压并安装到系统路径（也可直接 ./mavltbackup 运行）
tar -xzf mavltbackup-x86_64-unknown-linux-gnu.tar.gz
chmod +x ./mavltbackup
sudo install -m 0755 ./mavltbackup /usr/local/bin/mavltbackup

# 2. 初始化配置、设置登录密码、启动后台与网页控制台
mavltbackup init
mavltbackup admin init         # 请记下只显示一次的恢复码
mavltbackup daemon             # 纯命令行服务器无浏览器可加 --no-web
```

> **Linux 开机自启**：运行 `mavltbackup service install`（自动启用 `systemd --user` 服务；若希望断开 SSH 后继续常驻，可顺手执行 `sudo loginctl enable-linger $USER`）。配置默认位于 `~/.config/mavltbackup/config.toml`。

---

### 第 2 步：打开网页控制台

浏览器访问 **`http://127.0.0.1:18790`**，输入刚才设置的管理密码即可进入工作台。

### 第 3 步：新建第一个备份任务

1. 点击右上角 **「+ 新建任务」**（也可以在「常用模板」里直接套用 MySQL / Redis / 多租户等模板）。
2. **填服务器**：直接粘贴类似 `ssh -p 22 user@192.0.2.10` 的命令会自动识别地址、端口和账号；选择私钥（推荐）或密码，点 **「测试连接」** 并确认服务器指纹。
3. **选目录与计划**：点「浏览…」选服务器上要拉取的目录，再选本机保存目录，设好每天几点抓、保留几天。
4. 保存后在任务卡片上点 **「抓取」** 跑一次验证——看到绿色完成就全部搞定了！

<details>
<summary><b>进阶用法：本地文件加密 / 离线恢复 / 忘记密码重置（点击展开）</b></summary>

#### 开启本地 AES-256-GCM 流式加密与离线恢复

如果你希望备份文件落盘即为密文（即使硬盘或备份目录泄露也无法打开）：

```bash
# 1. 生成一把独立的备份恢复密钥（与登录密码无关，请抄录并离线保存！）
mavltbackup backup-key generate --name db-backup-key

# 2. 在网页编辑任务时，打开「本地加密」并选中 keyring:db-backup-key

# 3. 日后在任意电脑上离线解密还原：
mavltbackup decrypt ./mysql_2026-12-20.sql.gz.mvbenc -o ./restored/mysql_2026-12-20.sql.gz

# 4. 定期执行隔离恢复演练（不覆盖原文件、不碰生产库）：
mavltbackup drill mysql-daily
```

#### 忘记管理密码或停止自启服务

```bash
# 使用初始化时保存的恢复码本地重置密码
mavltbackup admin reset-password --method recovery-code

# 查看或卸载开机自启服务（macOS / Windows / Linux 通用）
mavltbackup service status
mavltbackup service uninstall
```

</details>

---

## SSH 私钥与服务器怎么连接？（3 步看懂）

> **大白话理解**：**私钥 = 钥匙**（永远留在自己电脑，不能给别人），**公钥 = 锁芯**（放到服务器上）。装好后不用再输服务器密码，也比密码安全得多。

```mermaid
flowchart LR
  A["1. 自己电脑生成密钥\n私钥留本机 · 公钥待上传"] --> B["2. 把公钥装到服务器\n一行命令写入 authorized_keys"]
  B --> C["3. 在网页里授权私钥\n点选密钥 + 确认服务器指纹"]
```

### 第 1 步：在自己电脑生成一对密钥

**macOS / Linux 终端：**

```bash
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup
```

**Windows PowerShell：**

```powershell
ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\id_ed25519_backup
```

一路回车即可，会生成两个文件：
- `id_ed25519_backup` —— **私钥**（留在本机，千万别发给别人）
- `id_ed25519_backup.pub` —— **公钥**（下一步放到服务器上）

### 第 2 步：把公钥放到服务器上

**macOS / Linux 终端：**

```bash
ssh-copy-id -i ~/.ssh/id_ed25519_backup.pub 用户名@192.0.2.10
```

**Windows PowerShell（Windows 默认无 `ssh-copy-id`，用这一行即可）：**

```powershell
Get-Content $env:USERPROFILE\.ssh\id_ed25519_backup.pub | ssh 用户名@192.0.2.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
```

按提示输入一次服务器密码就装好了。验证一下能免密登录即成功：

```bash
# macOS / Linux
ssh -i ~/.ssh/id_ed25519_backup 用户名@192.0.2.10

# Windows PowerShell
ssh -i $env:USERPROFILE\.ssh\id_ed25519_backup 用户名@192.0.2.10
```

### 第 3 步：在 MavltBackup 里授权这把私钥

出于安全考虑，MavltBackup **不会擅自读取你电脑里 `~/.ssh` 下的其他私钥**，需要你显式勾选一次：

1. 在网页打开 **「安全中心 → SSH 私钥」**（或新建任务选择私钥时按引导点击授权）。
2. 选择 `~/.ssh/id_ed25519_backup`（Windows 为 `C:\Users\你的用户名\.ssh\id_ed25519_backup`），用途选 **「备份」**，填入允许连接的服务器 `IP:端口`（如 `192.0.2.10:22`）。
3. 回到任务点击 **「测试连接」**，首次连接核对并确认服务器指纹后，以后就能自动连上拉取备份了。

> **为什么推荐「备份」和「运维」分开两把私钥？**
> - **备份任务**只需要“只读下载文件”，不需要改服务器配置；
> - **服务器工作台**需要看监控、查日志和管文件。
> 如果你同时用这两个功能，再生成一把 `~/.ssh/id_ed25519_ops` 专门给运维用，权限彻底隔离更放心。
>
> **需要经过跳板机（堡垒机）？**
> 添加服务器或编辑备份任务时打开 **「经跳板机中转」**，填好跳板机地址和密钥即可，跳板机与目标机各自独立校验指纹。

<details>
<summary><b>生产环境进阶：配置只读 Chroot SFTP 账号 &amp; 命令行绑定密钥（点击展开）</b></summary>

#### 1. 在服务器上创建「只能看备份目录、不能进 Shell、不能删改」的只读账号（推荐用于生产库）

```bash
# 创建隔离组与无 Shell 账号（Chroot 根目录必须归 root:root 0755）
sudo groupadd -f sftpbackup
sudo useradd -M -g sftpbackup -s /usr/sbin/nologin backup-ro
sudo mkdir -p /srv/sftp-backup/dumps
sudo chown root:root /srv/sftp-backup
sudo chmod 0755 /srv/sftp-backup
sudo chown root:sftpbackup /srv/sftp-backup/dumps
sudo chmod 0750 /srv/sftp-backup/dumps

# 公钥交由 root 托管在 Chroot 外部
sudo mkdir -p /etc/ssh/authorized_keys && sudo chmod 0755 /etc/ssh/authorized_keys
sudo install -m 0644 -o root -g root id_ed25519_backup.pub /etc/ssh/authorized_keys/backup-ro
```

新建 `/etc/ssh/sshd_config.d/90-mavltbackup-ro.conf` 并重载 `sshd`：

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

```bash
sudo sshd -t && sudo systemctl reload sshd
```

此时在 MavltBackup 任务的远程目录里直接填 `/dumps` 即可。

#### 2. 用命令行绑定私钥与固定服务器指纹（替代网页点击）

```bash
# 绑定私钥用途与允许连接的主机:端口
mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22
mavltbackup secret bind-key ~/.ssh/id_ed25519_ops    --purpose ops    --host 192.0.2.10:22

# 核对并信任服务器主机指纹（可在服务器执行 ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 对照）
mavltbackup host-key trust 192.0.2.10 --port 22

# 校验配置并测试连通性
mavltbackup validate
mavltbackup test-ssh mysql-daily
```

</details>

---

## 为什么选择 MavltBackup

- **单文件零依赖**：基于 `russh`、`ring`、内嵌 SQLite 与 `axum` 编译为一个原生二进制，无需装任何运行环境，离线可用。
- **防误删多重保险**：远端写稳再拉、断网续传、零匹配自动拒清（防空目录误删旧备份）、按多租户分别保底、延迟删除回收区。
- **全链路安全加固**：全入口强鉴权（含 `127.0.0.1`）、严格指纹校验（`strict`）、高危操作二次验证、防偷窥遮罩与全链路日志脱敏。
- **单机单所有者边界**：面向个人或单运维负责人本机独立运行；不作为多人共享 Web 服务。详见 [架构设计](docs/ARCHITECTURE.md)、[安全策略](SECURITY.md) 与 [发布安全说明](docs/RELEASE_SECURITY.md)。

---

## 构建透明与校验

- **云端公开构建**：Releases 中的各平台二进制均由公开工作流 [release.yml](.github/workflows/release.yml) 在 GitHub Actions 环境中自动编译生成，并附带 `SHA256SUMS.txt` 与构建溯源证明（Build Provenance），支持通过 `gh attestation verify` 核验来源。
- **随时可自行编译**：前后端全部代码公开透明且零闭源依赖，也可直接通过 `cargo build --release --locked` 在本机从源码构建。
- **无遥测、仅连目标主机**：不内置统计上报、广告或静默更新；控制台默认仅监听 `127.0.0.1:18790`，对外仅连接你配置的 SSH 服务器、SMTP 邮箱与通知 Webhook。
- **首次运行提示说明**：由于个人开源项目暂未购买商业代码签名证书，macOS 首次运行可能提示“无法验证开发者”、Windows SmartScreen 可能提示“未知发布者”，核对校验和后放行或自行源码编译即可。

---

## 源码开发与验证

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
node --test tests/frontend_unit.mjs
```

## 开源协议

采用双协议开源，可任选其一：[MIT License](LICENSE-MIT) 或 [Apache License 2.0](LICENSE-APACHE)。
