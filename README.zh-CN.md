# MavltBackup

[![CI](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MavltBackup/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust MSRV 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)

[English](README.md) | **简体中文** | [架构设计](docs/ARCHITECTURE.md) | [安全策略](SECURITY.md) | [贡献指南](CONTRIBUTING.md)

轻量级、产品级**Rust 原生单二进制**定时备份抓取引擎与守护进程，原生编译运行于 **macOS / Windows / Linux** 三端，不依赖 Electron / Tauri / JVM / Python / OpenSSL / libssh2。

---

## 安全模型与适用边界（请务必先读）

1. **单机单所有者部署模型**：MavltBackup 面向个人或单运维负责人在本机独立安装使用（**每个安装独立初始化，不捆绑任何通用账号、私钥、默认密码或真实服务器**），默认以普通系统用户运行。在实现独立用户体系、角色权限与多租户审计之前，**不支持也不应宣传为多人共享实例**。
2. **所有入口强制验证（包含回环地址）**：
   - Web 控制台默认仅监听 `127.0.0.1:18790`。每页独立内存会话，使用独立管理密码登录。新开或复制标签、刷新、关闭重开、从后退缓存恢复、页面冻结、系统锁屏、休眠或会话过期后需要重新登录。默认空闲时限为 5 分钟。
   - 本机直连且系统锁屏监听已启用时，短暂切换标签或最小化会遮住工作台。返回时服务端确认原会话仍有效后再恢复页面。远程访问或监听未启用时，页面转入后台即锁定。离开设备请主动锁定。
   - 人工管理 CLI（`run`、`test-ssh`、`status`、`history`、`retention`、`verify`、`secret`、`host-key`、`notify-test`、`service install/uninstall`、`backup-key`）每次调用均需输入独立管理密码；已授权的后台定时调度器（`daemon` / `daemon --no-web`）在控制台锁屏或无人值守期间按既有计划继续拉取备份。
   - **同系统用户本地文件系统边界说明（务必理解）**：与任何非特权本地桌面/守护程序一致，登录为**同一操作系统用户**或拥有系统 `root`/管理员权限的进程可读写该用户目录下的全部文件（包括 `admin_auth.json`、`admin_recovery.json`、`config.toml`、`mavltbackup.db` 及明文备份）。MavltBackup 的安全目标是在**软件协议层绝不提供免验证的静默重置或免密入口**，将目录收敛为 `0700`、敏感文件收敛为 `0600`，且在 `admin_auth.json` 被删除而 `admin_recovery.json` 仍存在时进入锁定故障态（而非重新开放网页注册）。但若攻击者已经取得同一 OS 用户完全文件系统控制权并可同时删除全部认证状态文件与替换本地二进制，则已超出普通应用层边界，必须依赖操作系统用户隔离、FileVault/BitLocker 全盘加密及独立备份解密密钥保护。
3. **凭据存储与回退风险提示**：
   - 优先使用原生系统凭据库（`macOS Keychain` / `Windows Credential Manager` / `Linux Secret Service`）。
   - 无桌面环境的服务器可回退至本地加密库（`secrets.vault`，AES-256-GCM + Argon2id，`0600` 权限）。请通过 `MAVLTBACKUP_VAULT_KEY` 注入独立主密钥或妥善保护宿主机账号权限；若仅依赖默认本机派生密钥，同系统用户读取磁盘文件存在解封风险。
4. **备份与运维身份严格隔离**：
   - 默认备份身份仅执行声明目录内的只读 SFTP 拉取，默认关闭远程脚本（`allow_remote_exec = false`）、内联脚本（`allow_inline_scripts = false`）、远端删除（`allow_remote_delete = false`）和 `root` SSH（`allow_root_ssh = false`），主机密钥默认 `strict` 严格校验（跳板机独立校验）。
   - 备份任务**绝不会自动晋升为可操作的运维主机**；运维主机须在 `[[servers]]` 中单独配置独立凭据与最小权限开关（默认仍仅允许只读 SFTP），工作台每次登录后首次高风险操作要再验证一次管理密码。后续操作沿用本页验证状态，每次仍独立校验权限和一次性操作令牌，并记录脱敏审计日志。

---

## 核心特性

- **100% 纯 Rust 原生三端单二进制**：`russh` + `russh-sftp` + `ring` + 内置 SQLite WAL 账本，编译期静态嵌入离线 Web 控制台。
- **高可靠备份抓取与校验**：
  - 零匹配保护：远端过滤后零匹配立即报失败并**禁止自动清理**，绝不误删历史备份。
  - 统一去重与断点续传：综合任务、来源标识（主机/端口/用户名/跳板/指纹）、本地目标根目录、归档布局与远端校验等级判断；分片按来源隔离防混拼。
  - 可靠保留与清理：按远端 `remote_mtime` 排定保底与容量淘汰顺序，按本地入库时间计算 `keep_days`，多租户 `directory + latest_per_subdir > 0` 按子目录分别保底；预演、Web 列表与真实清理共享同一份纯计算逻辑。
  - 事务化账本与跨进程互斥：SQLite 事务保证覆盖/入账原子一致，落地入账失败时阻止清理并支持对账；CLI / Web / 定时任务 / 手工清理共享 `fs2` 跨进程任务与目标目录互斥锁。
- **可选本地备份加密与独立恢复密钥**：
  - 流式分块 AES-256-GCM（`MVBENC1\0`），带分块序号与末尾标记防篡改/截断。
  - 恢复密钥独立于管理台登录密码：**重置登录密码绝不影响已加密备份的解密恢复**，既有未加密备份保持直接可读。

---

## 首次安装与安全初始化指引

### 1. 编译原生二进制

```bash
cargo build --release --locked
# 输出：target/release/mavltbackup (Windows 为 target\release\mavltbackup.exe)
```

在 macOS 上从源码构建需要 Xcode Command Line Tools。构建脚本使用 Clang 编译原生锁屏监听和通知组件，为通知组件添加本机临时签名，并将它嵌入主程序。运行时无需另装通知工具。此签名不含 Developer ID，分发前仍需独立完成发布签名及公证。

### 2. 初始化配置与独立管理密码（每次安装独立执行）

```bash
# 生成干净示例配置（不含任何预置账号、私钥或业务服务器）
mavltbackup init

# 方式 A（推荐）：在本机终端交互式设置独立管理密码（Argon2id 加盐哈希，至少 10 位）
mavltbackup admin init

# 方式 B：生成 5 分钟有效的一次性本机配对码，随后在 http://127.0.0.1:18790 完成初始化
mavltbackup admin init --pairing-code
```

> **独立管理恢复码与主动重验重置**：首次初始化（`mavltbackup admin init` 或一次性配对初始化）会生成并**仅展示一次**独立的离线一次性管理恢复码（`MVB-ADMIN-RK1-...`，与备份文件解密密钥 `MVB-RK1-...` 严格分离，磁盘仅存 Argon2id 哈希并同步备份到 `admin_recovery.json`）。请立即离线妥善保管。
>
> 若忘记管理密码或 `admin_auth.json` 缺失/损坏，网页端会严格保持锁定且**绝不开放注册**；`mavltbackup admin reset-password` **不再仅凭目录 UID 执行免密重置**，而必须通过以下之一的主动本人验证（任一方式不可用时均 fail-closed 拒绝，成功时撤销全部活跃会话并轮换恢复码）：
> - `mavltbackup admin reset-password --method recovery-code`（使用一次性离线管理恢复码 `MVB-ADMIN-RK1-...`，认证文件缺失/损坏时仍可基于 `admin_recovery.json` 核验恢复）
> - `mavltbackup admin reset-password --method current-password`（输入当前管理密码修改并轮换恢复码）
> - 如需主动轮换管理恢复码：`mavltbackup admin rotate-recovery-code`（需验证当前管理密码）。

默认配置路径（也可用 `--config <path>` 或 `MAVLTBACKUP_CONFIG` 指定）：
- **macOS**：`~/Library/Application Support/mavltbackup/config.toml`
- **Windows**：`%APPDATA%\mavltbackup\config.toml`
- **Linux**：`~/.config/mavltbackup/config.toml`

### 3. 绑定最小权限凭据与核对主机指纹

```bash
# 为备份任务存入专用凭据并绑定用途与目标主机（防止被运维主机混用）
mavltbackup secret set prod-mysql-key-pass --purpose backup --host 192.0.2.10

# 为运维主机存入独立凭据（与备份凭据物理隔离）
mavltbackup secret set ops-audit-pass --purpose ops --host 192.0.2.20

# strict 策略下先探测并核对远端 SSH 主机指纹，再固定到 known_hosts
mavltbackup host-key trust 192.0.2.10 --port 22

# 校验配置与测试连接（人工 CLI 每次执行都会要求输入管理密码）
mavltbackup validate
mavltbackup test-ssh prod-mysql-daily
```

使用私钥时，在运行服务的本机用户下批准用途和目标。跳板机和目标机分别核对。建议始终指定 `--host 主机:端口`，可重复列出同一用途的多个端点。只填主机名会覆盖该主机的所有端口，省略主机列表则不限制主机。

```bash
mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22
mavltbackup secret bind-key ~/.ssh/id_ed25519_ops --purpose ops --host 192.0.2.20:22
mavltbackup secret list-keys
# 停用时撤销对应的本机授权，保留原文件
mavltbackup secret unbind-key ~/.ssh/id_ed25519_ops
```

网页选择路径不会授予私钥使用权。升级后可在安全体检中查看待确认项。旧配置中仅供一个用途的未绑定私钥可沿用原账号和端点，跨用途复用会被拦截。明确撤销后须重新批准。授权依据是规范化文件路径，请保护密钥及其所在目录。

### 4. 可选：启用本地备份文件加密与离线解密恢复

```bash
# 生成独立恢复密钥（务必离线抄录/存入独立密码库，勿仅存在同一台机器！）
mavltbackup backup-key generate

# 将恢复密钥存入凭据库（用途 backup_encryption），并在任务 [jobs.destination] 开启：
#   encrypt_local = true
#   encryption_key_ref = "keyring:prod-backup-recovery-key"

# 任意时刻使用独立恢复密钥解密恢复（即使重置过管理台登录密码或脱离数据库也能恢复）：
mavltbackup decrypt ./prod.sql.gz.mvbenc ./prod.sql.gz
```

### 5. 启动守护进程与 Web 控制台

```bash
# 带认证 Web 控制台（默认仅绑定 127.0.0.1:18790）
mavltbackup daemon

# 无 Web 模式：纯后台按计划执行已授权备份任务，不监听任何 HTTP 端口
mavltbackup daemon --no-web
```

> **远程管理限制**：非回环绑定（如 `0.0.0.0`）默认被配置校验拒绝；仅在同时配置 `web.allow_remote_management = true`、受信任 HTTPS 反向代理（`behind_trusted_https_proxy = true`）与精确 `https://` `trusted_origins` 时才允许启动。本机和远程浏览器均使用独立管理密码。

### 6. 注册为原生后台服务（建议普通系统用户运行）

```bash
mavltbackup service install          # 普通用户级后台服务（推荐）
mavltbackup service status
mavltbackup service uninstall
```

---

## 工作台解锁与服务器接入

### 登录和恢复

工作台使用独立管理密码登录。首次上传、写入或执行其他高风险操作时，再输入一次管理密码。通过后，同一页面的本次登录可继续执行获准的操作，包括多文件上传、再次上传和更换目标，无需逐项输入密码。取消首次验证会停止本批上传。锁定、退出、刷新、另开页面或会话失效后须重新验证。修改管理密码仍需原密码。请在离开设备前主动锁定工作台。

旧版 Touch ID 绑定、解锁和指纹恢复已移除。系统锁屏、休眠和逐页会话保护继续生效，SSH 服务器指纹校验保持不变。

升级前请确认持有当前管理密码或一次性离线管理恢复码。旧认证文件可以继续读取，无需重新初始化。新版会忽略旧指纹绑定，不会自动删除系统钥匙串条目。只持有旧指纹绑定时，先在仍能访问的旧版本恢复管理密码并保存新恢复码。

短暂切出期间，草稿和已填的 SSH 凭据仍在原页面内存中。返回时仅校验会话，不延长空闲时间。前台输入会更新活动时间，后台自动刷新、事件流和日志追踪不会续期。切出时取消正在进行的管理密码确认。主动锁定、会话撤销或无法恢复连接时，工作台清空草稿和文件内容。重新验证后返回原栏目，任务详情和编辑页回到任务列表，文件管理需要主动连接。

配对后离开页面会清除恢复码。若错过显示，请在本机运行 `mavltbackup admin rotate-recovery-code`，验证当前管理密码并离线保存新码。

### 隐藏连接信息

服务器和备份任务默认隐藏 IP、主机名、端口、SSH 账号及跳板机信息。点击眼睛可查看这一项，12 秒后自动收起。再次点击、切换栏目、切出窗口、关闭弹窗或锁定也会收起。核对 SSH 主机密钥时，先展开确认目标，再通过独立渠道比对完整指纹。

「复制 SSH 命令」和「复制地址」会将真实连接信息写入系统剪贴板。服务器日志的复制和下载、本机日志的复制使用脱敏文本。系统通知只给出结果、匿名任务标识及统计，错误详情可回到工作台查看。

这些措施用于减少屏幕和截图泄露。登录后的页面内存、表单原值、授权接口及连接配置仍含真实信息。自由文本按常见格式识别，可能漏掉非标准写法。远端文件内容、命令输入和手动下载的原文件保留原样，分享前请复核。

### 接收备份通知

在「消息通知」中选择通知方式。要在网页关闭后继续收到提醒，开启**系统通知**即可。守护进程需要在已登录的桌面用户会话中运行。通知显示在运行服务的电脑上。

- **macOS**　打开该栏目会读取系统权限。首次开启或点击「测试系统通知」时，请在 Mac 上允许 MavltBackup 发送通知。旧版已开启开关的用户也需要首次授权。若曾拒绝，请到「系统设置 → 通知 → MavltBackup」开启「允许通知」并选择横幅或提醒。
- **查看测试结果**　页面会显示权限、发送失败、静默、系统已接受或通知中心已确认。只有在 macOS 通知中心查到对应编号时才会显示确认。专注模式、横幅样式和通知设置可能影响显示。
- **浏览器通知**　需单独允许当前网站发送通知。只在本浏览器工作台打开、会话有效且能接收实时事件时可用。同时开启两种方式可能收到两条提醒。两者共用成功和异常选项，分别测试不会更改开关。

macOS 通知组件按版本存放在 `~/Library/Application Support/mavltbackup/Notifications/`。后台备份和定时刷新不会弹出授权请求。设置环境变量 `MAVLTBACKUP_NO_DESKTOP_NOTIFY` 可禁用服务的桌面通知，测试时会明确提示已禁用。

### 添加或复制服务器

1. 在「服务器」点「添加」。可以粘贴 `ssh -p 2222 ops@[2001:db8::1]`，自动识别地址、端口和账号。名称留空时自动生成「服务器 2」这样的名称，编号也会自动生成，可展开修改。此步不连接远端。
2. 填写 SSH 密码，或选择本机私钥并按需填写口令。相同身份在本次向导中前后切换、检测、重试与保存都沿用已填内容。只提交选中的认证方式。更改主机、端口、账号或私钥后，请重新填写受影响的凭据。跳板机和目标机各自独立。
3. 点「检测并继续」，查看逐步耗时和失败建议。首次连接先通过独立渠道核对主机密钥类型和 SHA-256 指纹，再点「已核对，信任并继续检测」。有跳板机时先单独确认跳板机。信任记录随确认立即生效，取消向导仍保留。指纹发生变化时请联系管理员核实。只读预览可选默认目录、限定允许范围，每行一个绝对路径。默认目录须在允许范围内。留空时访问范围取决于远端账号。
4. 核对身份、目录与生效权限。新增默认只读 SFTP，按需开通诊断、写、删和执行，删除及执行还受全局开关约束。首次信任目标时可同时批准保存同一份新增草稿，保存令牌 60 秒内可用一次。修改草稿或令牌到期后，工作台会按当前内容重新申请授权，本页验证状态仍有效时无需再输密码。未完成检测时，可选「手动设置」，两端保持严格校验后离线保存。首次使用仍需核验指纹与权限。

例如使用名为 `id_ed25519_ops` 的密钥时，只把 `~/.ssh/id_ed25519_ops.pub` 公钥添加到远端账号的 `authorized_keys`。私钥 `~/.ssh/id_ed25519_ops` 留在本机，按上面的 `secret bind-key` 命令绑定到实际主机和端口，运维用途选 `ops`。SSH 主机指纹需向管理员另行核对，与生成用户密钥时显示的指纹不同。

「复制配置」只对托管主机开放。副本使用新编号，保留连接建议、超时和保活，目录只能保留或收紧并需复核。密码、私钥及口令、凭据引用、备注、额外权限和检测结果均需重新选择或填写。用「建备份」时只预填连接地址和端口，备份身份独立授权。

编辑时可直接切换步骤。预览只在已批准范围与草稿范围的交集内进行。改账号、凭据或跳板机身份后，先按严格校验保存并完成授权，再检测或浏览。受限主机更换授权根目录时，即使新路径看起来是子目录，也要重新核对真实范围。发现版本冲突时请从最新列表重新打开核对。

### 接口与升级注意事项

- `GET /api/auth/status` 提供登录状态。登录挑战仅接受 `purpose=login`，首次二次验证使用 `method=password`。旧指纹接口已停用。
- `POST /api/auth/step-up` 使用密码验证时，可加 `remember_session: true` 取得本页的 `session_proof`。不加时仅获得本次操作令牌。后续用 `method=session` 和 `session_proof` 代替密码，按新操作的动作、目标和摘要申请独立的单次令牌。验证凭证只保存在页面内存，服务端只存其摘要。它不能直接授权业务请求。仅在 403 带有 `session_proof_invalid` 时清理失效凭证，再请求密码验证。
- `POST /api/servers` 新增必须传 `config_hash: "new"`，编辑带上 `GET /api/servers` 返回的当前版本。删除使用 `DELETE /api/servers/{id}?config_hash=...`。缺失或过期返回 409 和 `config_conflict`，请重新加载后确认。
- `POST /api/servers/test-ssh-draft` 增加 `steps[]`。待核对指纹时也可能返回 409，可通过 `pending_confirm` 区分。`POST /api/servers/browse-remote-draft` 在相同的扁平草稿上增加 `path`。从空路径开始，多根时返回根列表。按 `parent`、`directories` 和 `truncated` 导航，每层最多展示 200 个子目录。
- `POST /api/host-keys/trust` 可选带上 `approve_save`，内容为同一目标和同一路线的完整新增草稿。信任成功后返回的 `save_step_up_token` 仅限原会话在 `save_expires_in_secs` 内保存这份草稿一次。传入 `POST /api/servers` 的 `X-MavltBackup-StepUp` 请求头即可。不要持久化令牌或记录草稿内容。
- 二次验证或修改密码时，401 且 `code=password_invalid` 表示密码错误，可原地重试。会话失效的 401 需要重新登录。403 只有带 `step_up_required` 时才能按提示二次验证。向 `/api/auth/step-up` 原样传递 `action`、`target` 及返回的 `change_digest`，将一次性令牌放在 `X-MavltBackup-StepUp` 里重试同一请求。原令牌不适用于变更后的内容或版本。版本冲突时需重新加载后核对。
- TOML 配置和历史备份格式保持兼容。启动或重载发现未批准的高风险修改时，工作台会沿用已批准的整份主机配置或暂停该主机。安全基线异常时请先检查体检告警与存储状态，保留原数据库、凭据库和恢复密钥。

## 远端服务器最小权限只读 SFTP 配置指南

**原则**：不要由客户端自动修改远端 SSH 配置，也不要为备份账号授予 `root`、`sudo`、交互式 Shell 或通用写权限。**由远端服务器自己的 cron / systemd timer 定时导出备份成品并生成 `.sha256`，MavltBackup 仅以专用只读账号拉取成品。**

> **重要安全提醒**：仅仅把账号 Shell 设为 `/usr/sbin/nologin` 或 `/bin/false` **并不能实现目录隔离**！`nologin` 仅阻止交互登录，若未配合 `ChrootDirectory` 与 `internal-sftp -R`，SFTP 子系统仍可读取整个文件系统上的全局可读文件（如 `/etc/passwd`、业务配置等）。

### 1. 按信任范围隔离账号、组、密钥与目录权限

不同业务或信任范围（例如 ERP 与 CRM）必须使用**各自独立的只读 SFTP 账号、独立组、独立 Ed25519 公钥与独立 Chroot 根目录**，禁止共享同一只读账号或跨目录可见：

```bash
# 示例：为两个独立信任范围（erp / crm）分别建号与隔离目录
for scope in erp crm; do
  sudo groupadd -f "sftpbackup-${scope}"
  sudo useradd -M -g "sftpbackup-${scope}" -s /usr/sbin/nologin "backup-ro-${scope}"

  # Chroot 根目录及其所有上级目录必须归 root:root 且严格 0755（禁止组/他人写入）
  sudo mkdir -p "/srv/sftp-backup/${scope}/dumps"
  sudo chown root:root /srv/sftp-backup "/srv/sftp-backup/${scope}"
  sudo chmod 0755 /srv/sftp-backup "/srv/sftp-backup/${scope}"

  # 仅允许远端导出任务以 root 或专属 exporter 写入；对 backup-ro-${scope} 严格只读（目录 0750，成品文件 0640）
  sudo chown "root:sftpbackup-${scope}" "/srv/sftp-backup/${scope}/dumps"
  sudo chmod 0750 "/srv/sftp-backup/${scope}/dumps"
done

# 独立公钥统一放在 Chroot 外并由 root 只读托管，禁止备份账号自行修改 authorized_keys
sudo mkdir -p /etc/ssh/authorized_keys
sudo chmod 0755 /etc/ssh/authorized_keys
sudo install -m 0644 -o root -g root /path/to/id_ed25519_erp.pub /etc/ssh/authorized_keys/backup-ro-erp
sudo install -m 0644 -o root -g root /path/to/id_ed25519_crm.pub /etc/ssh/authorized_keys/backup-ro-crm
```

> 远端导出脚本产出备份文件与 `.sha256` 后，确保属组为对应 `sftpbackup-<scope>` 且权限为 `0640`（`umask 0027`），禁止对 `other` 开放可读位，避免不同信任范围之间越权读取。

### 2. 仅公钥认证与禁用全部转发的 `sshd_config`

在 `/etc/ssh/sshd_config.d/90-mavltbackup-ro.conf` 中配置（确认主 `/etc/ssh/sshd_config` 包含 `Include /etc/ssh/sshd_config.d/*.conf` 且未被更靠前的 `Match` 块抢先匹配）：

```sshdconfig
# 仅公钥认证 + 强制只读 internal-sftp + 禁用全部端口/Socket/Agent/X11/隧道转发与环境执行
Match User backup-ro-erp
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    ChallengeResponseAuthentication no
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

Match User backup-ro-crm
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    ChallengeResponseAuthentication no
    PermitRootLogin no
    AuthorizedKeysFile /etc/ssh/authorized_keys/%u
    ChrootDirectory /srv/sftp-backup/crm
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

### 3. 核对实际生效配置与只读验收

修改后先校验语法、重载，再**务必用 `sshd -T -C` 检查该用户实际生效配置**（防止全局或更靠前 `Match` 块覆盖导致安全指令失效）：

```bash
# 1. 语法检查与平滑重载
sudo sshd -t && sudo systemctl reload sshd

# 2. 核对 backup-ro-erp 实际生效的 sshd 参数（以实际来源 IP / 主机名替换示例值）
sudo sshd -T -C user=backup-ro-erp,host=backup-client.local,addr=192.0.2.50 | grep -E \
  '^(authenticationmethods|pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|authorizedkeysfile|chrootdirectory|forcecommand|allowtcpforwarding|allowstreamlocalforwarding|allowagentforwarding|gatewayports|permittunnel|x11forwarding|permittty|permituserenvironment|permituserrc) '

# 3. 反向只读与隔离验收（以下命令均必须被拒绝/失败！）
ssh -i ~/.ssh/id_ed25519_erp -o IdentitiesOnly=yes backup-ro-erp@192.0.2.10 id                          # 必须失败（禁止 shell / exec）
ssh -i ~/.ssh/id_ed25519_erp -o IdentitiesOnly=yes -N -L 19999:127.0.0.1:22 backup-ro-erp@192.0.2.10   # 必须失败（禁止 TCP 转发）
ssh -o PubkeyAuthentication=no -o PasswordAuthentication=yes backup-ro-erp@192.0.2.10                  # 必须失败（禁止密码登录）
sftp -i ~/.ssh/id_ed25519_erp -o IdentitiesOnly=yes backup-ro-erp@192.0.2.10 <<'EOF'
ls /dumps                  # 预期成功：仅可见 ERP 备份成品
ls /etc                    # 预期失败：Chroot 隔离，不可访问宿主机 /etc
ls ../crm                  # 预期失败：无法越出 Chroot 访问其他信任范围
put /etc/hosts /dumps/x    # 预期失败：internal-sftp -R 严格只读
mkdir /dumps/testdir       # 预期失败：严格只读
rm /dumps/sample.sql.gz    # 预期失败：严格只读
EOF
```

验收通过后，在 MavltBackup 任务中将 `source.remote_path` 设为 `/dumps`（相对于 Chroot 根目录），主机指纹通过 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 离线核对后录入。

---

## 离线加密副本与独立恢复指南（防勒索与同用户边界）

> **关键边界说明**：应用内的**关键版本锁定（Pin）**和**延迟删除回收区（`.mavltbackup-trash`）**仅防误操作与策略误配，**不能抵御已经取得同一系统用户或管理员权限的恶意程序**！真正防勒索与本机损毁必须依赖**离线加密副本或只读/独立账号的异地保留存储**。MavltBackup **禁止任何默认上传**，所有离线归档完全由设备所有者显式控制。

1. **开启流式本地加密并按版本轮换密钥**：
   ```bash
   # 生成 v1 独立备份恢复密钥（绝不覆盖同名旧密钥）
   mavltbackup backup-key generate --name prod-db-key
   # 定期轮换产生 v2（v1 完整保留用于历史副本解密，请将两个版本的离线恢复密钥分别抄录至独立介质/密码库）
   mavltbackup backup-key rotate --name prod-db-key
   mavltbackup backup-key list
   ```
2. **离线副本轮换建议（3-2-1 最小落地）**：
   - 将受保护目录中的 `.mvbenc` 与 `.mvbenc.sha256` 定期复制到离线外置盘（启用 `require_mount_identity = true`）或仅允许追加（append-only / WORM）的独立对象存储/异地账号。
   - 离线复制后立即断开外置盘，避免恶意程序同时加密在线副本与离线介质。
3. **空数据目录独立恢复演练**：
   ```bash
   # 仅凭 .mvbenc 文件与离线抄录的 MVB-RK1-... 恢复密钥即可在全新空目录独立解密（不依赖数据库、不依赖管理登录密码）
   mavltbackup decrypt ./prod.sql.gz.mvbenc -o /tmp/isolated-restore/prod.sql.gz
   # 或在本地执行内置只读恢复演练（不覆盖、不执行脚本、不导入生产库，区分文件完整/可解密/试恢复与业务可用性未核验）：
   mavltbackup drill prod-mysql-daily
   ```

---

## 安全能力验证状态说明（已验证 vs 待实机验证）

为避免误导，以下严格区分**已在自动化测试中验证**与**需要真机/目标平台实测验收**的范围（不对未经实测的跨平台行为作保证）：

| 能力项 | 当前验证状态 | 说明 |
|---|---|---|
| 服务端默认拒绝未认证 API、逐页独立内存会话、Origin/CSRF、本页首次验证及逐操作一次性授权 | **已验证（本机 macOS 自动化集成测试）** | 覆盖未登录 401、跨页 `page_id` 拒用、空闲/绝对超时、刷新/重开需重验、SSE 断流与 `session_locked` 帧 |
| 主动验证式管理密码重置（`recovery-code` / `current-password`）、认证文件损坏 fail-closed、防重放与跨进程 epoch 撤销 | **已验证（本机 macOS 单元 + CLI/Web 集成测试）** | 覆盖禁用 UID 静默重置、拒绝将备份解密密钥 `MVB-RK1-` 当作管理恢复码、`admin_auth.json` 缺失仍保持锁定 |
| 系统锁屏/休眠/切用户事件触发服务端会话、挑战、步进令牌即刻撤销且后台定时备份继续 | **服务端/SSE 自动化已验证；真实硬件锁屏待实机验证** | 已通过自动化注入 `SystemLockEvent` 验证撤销、SSE `session_locked` 帧与后台备份不停；真实 macOS 锁屏/休眠/切用户系统回调需在真机手工实测 |
| 浏览器锁定、离页清理与迟到响应 | **无头 Chrome 隔离回归通过，真机交互待验收** | 模拟接口覆盖配对、登录、锁定与草稿清空。隔离服务与无头 Chrome 验证已打开标签页间切换、原页保留及新页独立登录。物理锁屏唤醒、后退缓存及 Safari 行为仍需实测 |
| Linux (`logind` `gdbus` 监听 / Secret Service) 与 Windows (Credential Manager / 无原生锁屏事件回退) | **待跨平台矩阵实测（当前未在 Linux / Windows 实机运行）** | Linux 与 Windows 行为当前仅完成静态设计/条件编译，不保证未经目标平台实机测试的具体表现；无原生锁屏监听环境仅依赖浏览器生命周期与服务端空闲超时兜底 |
| 远端 OpenSSH 只读 SFTP 模板（`sshd_config` 与 `sshd -T`） | **文档规范已提供；需运维在目标 Linux 主机实测** | 须在目标 OpenSSH 服务器上按上述 `sshd -T` 与反向验收命令逐条确认 |

---

## 开发测试与发布安全加固

```bash
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo run --locked -- --config config.example.toml validate
```

系统分层架构与安全设计详见[架构设计文档](docs/ARCHITECTURE.md)，漏洞披露与信任边界见[安全策略](SECURITY.md)，依赖审计和各平台签名、公证流程见[发布安全说明](docs/RELEASE_SECURITY.md)。
