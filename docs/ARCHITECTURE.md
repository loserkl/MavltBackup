# 系统架构设计

> 一句话看懂：**纯 Rust 核心 + 独立桌面壳**（零 OpenSSL / FreeRDP / Node / Electron 依赖）。根目录编译为无 GUI 单文件后台守护进程与命令行（`mavltbackup`），`desktop/` 作为独立 Tauri v2 桌面外壳（`MavltBackup.app` / Windows 安装包），内嵌同一套核心引擎与零构建离线控制台。

## 1. 五层单向依赖

上层可以调用下层，下层绝不反向依赖上层，防止模块缠绕：

```mermaid
flowchart TD
    L5["桌面外壳层（独立 Crate）：desktop/（Tauri v2 窗口、系统托盘、单实例、几何记忆、内嵌/复用 Daemon）"]
    L4["交付层：web/（Axum API + 编译期内嵌前端） · cli/（命令行）"]
    L3["业务层：services/（通用编排） · engine/（备份引擎） · scheduler/（定时调度）"]
    L2["基础能力层：ssh/（SFTP & Windows） · rdp/（IronRDP） · notify/（SMTP/Webhook/桌面） · security/ · storage/db/"]
    L1["配置与平台层：config/（解析与校验） · platform/（权限/锁/自启/息屏监听）"]
    L0["零依赖核心层：common/（路径/脱敏/加密/无 panic 锁） · error.rs"]

    L5 --> L4 --> L3 --> L2 --> L1 --> L0
```

### 核心模块一目了然

| 模块 | 职责（干什么用） |
|---|---|
| `engine/` | 定时拉取（Linux & Windows）、断点续传、SHA-256 校验、保留清理与回收区 |
| `ssh/` | SSH 连接池、SFTP 路径沙箱、Linux/Windows 指标与日志采集、SSH-RDP 隧道、交互式 Shell 审计 |
| `rdp/` | 纯 Rust IronRDP 网页远程桌面（直连 & 隧道、剪贴板、文件重定向、RC4 回退） |
| `services/` | Web 与 CLI 共用的核心流程：基线防篡改、安全体检、恢复演练、定时防攻击巡检、本机配置热备 |
| `security/` | Argon2id 登录鉴权、单次内容绑定二次校验、密钥隔离、高危命令拦截、`MVBENC1` 流式加密、指纹固定 |
| `notify/` | 纯 Rust 异步 SMTP 邮件、飞书/钉钉/企业微信/HMAC Webhook、原生桌面通知 |
| `storage/db/` | 内嵌 SQLite WAL 账本（任务状态、传输历史、监控采样、偏好设置、本机快照清单） |
| `web/assets/` | 原生 HTML / CSS / ES Module，编译期通过 `include_str!` 打进二进制，零构建步骤、完全离线可用 |

## 2. 关键安全与可靠性设计

- **防崩溃锁**：Release 编译使用 `panic = "abort"`，所有锁统一走 `common/sync.rs` 无 `.unwrap()` 封装。
- **默认回环强鉴权**：仅监听 `127.0.0.1:18790`；严格 Host / Origin / CSRF / CSP（`script-src 'self'`）；每个浏览器标签页独立内存会话；macOS 锁屏/休眠瞬间撤销会话，后台备份与大文件上传不停。
- **凭据与路径双隔离**：备份（`backup`）与运维（`ops`）私钥、凭据严格分离；远端文件操作强制规范化 `realpath` 白名单与软链接/Zip-Slip 防护；本机 `config.toml` 若被绕过界面悄悄放宽权限，热重载会自动隔离告警。
- **零明文流式加密（`MVBENC1`）**：64 KiB 分块 AES-256-GCM 边下载边写 `0600` 密文，独立派生 Nonce 并校验末块 AAD；恢复密钥与登录密码完全无关，可离线解密。
- **默认每日热备（`[local_backup]`）**：`VACUUM INTO` + `PRAGMA quick_check` 生成一致性 SQLite 快照，连同 `config.toml`、`known_hosts` 打包为 `0600` `.tar.gz`，**严格排除**钥匙串密钥、保险库与登录凭证。
- **后台上传**：最多同时进行 3 路后台 SFTP 上传。HTTP 接收完成后，按实际缓冲容量为各任务分配合计 12 MiB 的文件内容预算，超出时使用私有临时文件。该预算不含 HTTP 接收、网络协议和任务元数据的内存。
- **数据库兼容性**：SQLite 升级保留旧表、索引和历史数据。有效备份的路径查询与容量汇总使用两个部分索引，首次打开旧库时会花费额外时间和磁盘空间建立索引。

## 3. 前端零构建目录速查

- `css/`：`tokens.css`（设计变量）、`base.css`、`components.css`、`views/*.css`（按模块拆分）
- `js/lib/`：纯工具函数（转义、Diff、SSH 地址解析、终端命令目录、跨平台路径）
- `js/views/`：业务视图（任务、详情、编辑、服务器、遥测图表、Web RDP、文件管理、终端、概览、账本、安全、通知、操作手册）
- 新增静态文件必须在 `src/web/assets.rs` 注册（`tests/frontend_unit.mjs` 自动校验）。
