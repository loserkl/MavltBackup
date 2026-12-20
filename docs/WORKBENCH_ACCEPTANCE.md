# 工作台解锁与服务器接入验收记录

2026-12-20 · macOS 15.5 · Apple Silicon · Rust/Cargo 1.100.1 · Node 22.23.5 · Chrome 159.0.8154.110 · playwright-core 1.55.0

在 `ce53aaf` 及接手时的未提交工作区上继续开发。现场已含部分 A、B 及草稿 API，和[任务说明](NEON_WORKBENCH_SERVERS.md)中 12 月 19 日的快照有差异。未重置工作区、提交代码、连接业务主机、操作真实备份或更改系统服务。回归使用隔离 HOME、临时配置、合成凭据、临时 SSH/SFTP 和回环 HTTP 服务。

**后续变更**　应用户要求移除工作台 Touch ID。当前版本只接受独立管理密码登录及首次二次验证。后续高风险操作在同一页面会话内可复用验证状态。CLI 恢复支持当前管理密码和一次性离线管理恢复码。旧认证记录仍可读取，旧指纹绑定不再授权任何操作。未执行系统钥匙串清理。SSH 主机密钥校验和 macOS 系统锁屏监听保留。

**F 版启动验证**　移除 Touch ID 后按原配置重启过工作台。公开状态接口返回 `ready`，原生锁屏监听已启用，登录页只显示密码入口，实际返回的主脚本与本次构建源码一致。未使用真实密码登录，未触发物理锁屏。

## 结果与复验

| 检查 | 结果 |
|---|---|
| `cargo test --locked --offline` | 库 60/60，集成 41/41，无忽略。主程序和文档测试各 0 项 |
| `cargo clippy --locked --offline --all-targets -- -D warnings` | 通过 |
| `cargo run --locked --offline -- --config config.example.toml validate` | 通过，示例任务未启用 |
| 前端与浏览器 | 14 个内嵌 JS 及测试脚本逐件通过 `node --check`，从 main.js 链接全部 14 个模块。13 组无头 Chrome 交互通过，无页面异常 |
| `cargo build --release --locked --offline` | 通过，逐个在产物中查找并比对 1 个 HTML、14 个 JS、4 个 CSS 的完整字节 |
| `git diff --check` | 通过。新增文件另行检查 |
| 额外的 `cargo fmt --all -- --check` | 未通过。多个文件存在格式差异，含此次未改动的模块。保留局部改动，未执行整库格式化 |
| 依赖公告、来源和许可证 | 未核实。未安装 cargo-audit、cargo-deny，无可用的本地 RustSec 公告库，工具版本与公告日期不可用。正式发布前按[发布安全说明](RELEASE_SECURITY.md)复核 |

回归命令在仓库根目录运行。示例使用已有的离线依赖缓存，集成测试需要回环监听权限。浏览器测试要求本机安装 Chrome，`NODE_PATH` 指向装有 playwright-core 的 node_modules 目录，或该依赖已经可由 Node 解析。也可通过 `CHROME_PATH` 指定浏览器可执行文件。浏览器脚本不启动真实工作台，页面与脚本取自工作区，接口和事件由测试提供。

```sh
(
  set -eu
  scratch="$(mktemp -d)"
  export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
  export HOME="$scratch/home" WORKBENCH_SHOTS="$scratch/shots"
  mkdir -p "$HOME"
  cargo test --locked --offline
  cargo clippy --locked --offline --all-targets -- -D warnings
  cargo run --locked --offline -- --config config.example.toml validate
  find src/web/assets/js -name '*.js' -exec node --check {} \;
  node --check tests/workbench.mjs
  node tests/workbench.mjs
  cargo tree --locked --offline --depth 1
  cargo tree --locked --offline -e features > "$scratch/features.txt"
  cargo build --release --locked --offline
  wc -c target/release/mavltbackup
  git diff --check
  printf '%s\n' "$scratch"
)
```

## A 与 B 安全复核

下表所列用例均在最终运行中通过。Rust 单元测试在对应模块，回环用例见 [integration_ssh.rs](../tests/integration_ssh.rs)，浏览器函数见 [workbench.mjs](../tests/workbench.mjs)。

| 项目与位置 | 通过的证据与边界 |
|---|---|
| 登录与恢复 · `security/admin_auth.rs`、`web/handlers/auth.rs`、`main.js`、`macos_session_lock.m` | `test_s3_password_only_rejects_retired_routes_and_replayed_challenges` 验证旧指纹路由不可用、拒绝其他验证方式、跨页面错误与重放。`test_legacy_admin_files_ignore_retired_bindings_without_startup_migration`、`test_password_reverification_and_recovery_rotation` 检查旧文件兼容、改密与恢复码轮换。浏览器 gate 确认密码框聚焦，登录和每次新会话的首次二次验证均使用密码 |
| B1 · `main.js`、`api.js` | gate 在配对和登录响应到达前触发 pagehide，验证恢复码不会重现、提示轮换、迟发会话被注销、锁定前无业务请求。lockDraft 验证锁定后表单、引用和预览清空。模拟生命周期事件，真实后退缓存和最小化仍需实测 |
| B2 · `security/known_hosts.rs`、`ssh/client.rs`、`web/handlers/{servers,security_ops}.rs` | `test_read_only_verifier_rejects_unknown_even_under_tofu_and_accept_any`、`test_server_draft_jump_fingerprint_and_credential_isolation` 使用认证计数验证未知跳板和目标均未登录，先核对跳板再经隧道核对目标。未确认草稿不写信任。定时任务沿用原策略，真实指纹仍需独立核实 |
| B3 · `security/{authz,checkup}.rs`、`storage/db.rs`、`main.rs`、`web/handlers/{jobs,servers}.rs`、`editor.js` | `test_b3_private_key_purpose_and_host_isolation_target_and_jump`、`draft_rejects_unbound_or_cross_purpose_private_keys`、`test_s4_backup_ops_isolation_step_up_secret_binding_audit_and_legacy_migration` 和 background 验证两端隔离、撤销及建备份只带入坐标。旧的单一用途、相同账号和端点可兼容。私钥按本机规范化路径授权，需要系统保护对应文件 |
| B4 · `ssh/sftp_ops.rs` 的 DirectoryReader、`servers.rs`、`files.js` | `test_b4_canonical_directory_boundary_full_segments_and_multi_roots`、`test_c3_c4_draft_steps_scoped_bounded_read_only_and_lock` 覆盖草稿与正式文件列表、同前缀兄弟路径、多根、文件、解析失败与模拟链接越界。拒绝时不回退列父目录。真实远端目录隔离仍依赖 SSH 账号与服务器设置 |
| B5 · `config.rs`、`storage/db.rs`、`web/handlers/servers.rs` | `test_b5_unapproved_server_edit_reverts_entire_server_and_corrupted_baseline_quarantines` 覆盖首次启动、完整恢复、暂停、损坏基线及新增子根。离线无法证明子根无外跳链接，更换受限根须重新授权。`test_b5_b6_b7_bound_changes_failure_rollback_and_concurrent_server_versions` 注入 SQLite 写失败，核验 TOML、基线、凭据和绑定保持原状。未模拟断电、进程崩溃或系统钥匙串故障 |
| B6 · `web/security.rs`、`web/handlers/{security_ops,servers}.rs`、`ssh/sftp_ops.rs` | 上述 B5/B6/B7 联合测试覆盖改值、改后端、改策略、同名凭据更新后旧保存及删除授权失效。`test_server_ops_and_visual_sftp_file_manager_end_to_end` 与 `test_p1_05_atomic_remote_write_upload_and_no_blind_pool_replay` 覆盖同长度换内容、虚报长度、重放、写入失败和原件保护。凭据版本以绑定记录为准，同一 Web 实例内串行提交，未覆盖绕开应用直接修改系统凭据库 |
| B7 · `web/handlers/servers.rs`、`api.js`、`servers.js`、`server_wizard.js` | B5/B6/B7 联合测试验证缺版本、竞争编辑只能成功一次、过期删除拒绝。jumpCopy 验证冲突后关闭草稿并刷新。自建客户端须传版本 |
| B8 · `web/security.rs`、`web/handlers/auth.rs` | `test_b6_and_b8_protected_digest_and_step_up_session_epoch_lock_reverification`、`test_b8_screen_lock_during_password_step_up_rejects_late_approval` 验证会话、版本、锁定、一次性和锁屏前发起的密码二次验证失效。锁屏为注入事件 |
| B9 · `main.js`、`servers.js`、`files.js`、`web/security.rs` | `test_b9_background_polling_does_not_extend_idle_timeout`、`test_phase2_a5_sse_only_idle_timeout_and_screen_lock_mid_backup` 和 background 覆盖纯后台超时、SSE、指标、日志、文件跟踪、定时器清理和重连。另以 `test_round1_02_native_lock_events_revoke_sse_challenges_and_keep_backups_running` 验证锁定不打断已授权备份。未验证真实睡眠唤醒 |

SSE 空闲用例使用 2 秒时限，显式退出和备份测试使用配置的 30 秒。二次验证测试在服务端接受会话后、收到完整请求体前注入锁屏，确认有效密码也不能换取已失效会话的临时授权。

上传的首次请求流式计算内容摘要，服务端用 HMAC 绑定会话、动作、主机版本、路径、长度和内容。确认重试在写入远端之前完整核对数据，每个请求最多 64 MiB 文件内容，同时最多两个重试，超额返回 429。代价是重传及内存占用，不在本机落上传临时文件。这里的上限针对文件内容，不代表进程总内存上限。

## C 服务器接入

- **C1**　向导在 `src/web/assets/js/views/server_wizard.js`，由 `src/web/assets.rs` 嵌入并注册路由。direct 覆盖 IPv6、字段聚焦、取消、严格离线保存、保存后无监控和主动打开文件。narrow 覆盖 375 × 640 深色跳板输入和取消确认。lockDraft 验证在途检测与锁定。编辑可跳步，修改连接或目录使检测失效。
- **C2**　copyDraft 使用明确字段清单。jumpCopy 从已开高危权限的托管跳板主机复制，核验新编号、严格策略、无旧凭据和私钥路径、范围需确认、换地址使检测失效及冲突停止保存。只能保留或收紧原限制。复制及界面交互用模拟 API 验证，服务端保存另有回环测试。
- **C3**　`ssh/client.rs` 的 DraftTrace 与服务器处理器复用实际 SSH/SFTP 流程。两个草稿集成用例验证 9 阶段、直连跳过、未知指纹待确认、未执行、默认目录失败保留 SSH 和 SFTP 成功结果、修正后重试。浏览器截图中的耗时来自测试数据。
- **C4**　`test_c4_edit_mode_allowed_paths_intersection` 与 C3/C4 联合测试覆盖原范围和草稿范围交集、真实路径复核、多根、空目录、截断、锁定与只读。jumpCopy 验证面包屑、上级边界、文本渲染与选择目录。最多 64 个输入根，单层显示 200 个目录，扫描 2,000 个名字、16 个读目录包，名称与路径预算 64 KiB，整体检测或预览超时 45 秒。名称预算不等于完整 JSON 字节数。200 项截断已实测，包量、字节、45 秒超时、限流和网络断连清理未逐项压测。

回环服务实际返回匿名 **401**、改身份或越界 **403**、待核对指纹或版本冲突 **409**。被拒绝的预览不返回目录项。用例检查未执行远端命令、未打开远端写句柄、配置字节、凭据清单及信任数量未意外变化。预览的写权限仍须由远端管理员核实。

随附本地截图集按序包含直连取消、离线摘要、文件管理、复制换主机、跳板核验、失败重试、受限预览、冲突、深色窄屏、监控、日志、密码登录、检测中确认指纹、一次授权保存、首次上传验证、地址遮罩及系统与浏览器通知测试。脚本只用合成数据。截图、补丁和测试依赖置于仓库外。

## D 独立清理与体积（移除指纹功能前的对照）

按 `src/web/assets/` 下源文件字节求和。所有 release 在 aarch64-apple-darwin 上使用同一 Cargo 配置，opt-level=s、LTO、单 codegen unit、strip、panic=abort。接手代码将目录解析的可选父路径用作根列表，原样编译有 3 处错误。仅在临时副本中修正该类型误用以测得参照产物。原始源文件字节可直接计量。功能完成后先测量再清理。末轮安全补充后，在清理前副本上同步相同的 Rust 改动并重建三阶段，逐项验证二进制内嵌资源，避免复用旧缓存。

| 阶段 | HTML | JS | CSS | 合计字节 | release 字节 |
|---|---:|---:|---:|---:|---:|
| 接手工作区，release 取可编译参照副本 | 122,171 | 446,206 | 100,791 | 669,168 | 9,252,064 |
| 功能完成，清理前 | 124,200 | 465,547 | 103,479 | 693,226 | 9,202,560 |
| 清理完成 | 123,378 | 463,824 | 102,795 | 689,997 | 9,202,560 |
| 功能增减 | +2,029 | +19,341 | +2,688 | +24,058 | −49,504 |
| 清理增减 | −822 | −1,723 | −684 | −3,229 | 0 |
| 净变化 | +1,207 | +17,618 | +2,004 | +20,829 | −49,504 |

**移除指纹后单独复测**　HTML 121,210、JS 449,434、CSS 101,465，合计 672,109 字节，比 D 结束时减少 17,888 字节。release 9,100,688 字节，减少 101,872 字节。产物不再直接链接 LocalAuthentication，不含旧指纹路由和登录控件。

本次续做未改动接手时的 Cargo.toml 和 Cargo.lock。macOS 上 37 个直接运行依赖、1 个开发依赖。三阶段 `cargo tree --locked --offline -e features` 从相同项目路径导出的结果相同，SHA-256 为 `30e50c61be88a25fedf1b35772cf96c2d2bac1955904315264d49fa5422df96b`。原工作区已完成的特性和样式调整未计入清理。没有清空 target、压缩源码或删除测试。

| 处理 | 引用证据与回归 |
|---|---|
| 删 files.js 的 copyText 导入、linked_jobs 循环和随附去重状态 | copyText 在该模块无调用，main.js 仍使用。服务器清单只返回空数组，保留后端兼容字段。direct 验证文件入口，文件管理端到端通过 |
| 删旧身份卡片、事件、状态、孤立样式 | 备份编辑器只带入连接坐标。删除 picked-server-card、editPickedSsh、manual-ssh-fields 的旧标识、editingServerOriginal 和 server-fields-column。核对 HTML、data-action、选择器及动态引用。background、lockDraft、浅色和窄屏深色向导通过 |
| 收回 14 个模块内导出，保留原实现 | 全库核对具名导入、动态访问与模块链接。formatters 的 formatProgressMeta，servers 的 ensureServerLogSourcesAndFetch，files 的 isRemoteDeleteAllowed、exitAddressEditMode、getSortedVisibleEntries、patchSelectionDOM、handleEntrySelect、submitFileOpForm、handleFilesUploadList，editor 的 syncScheduleUI、buildScheduleFromForm、updateEditBanner、loadLocalSshKeys、renderDetectedSshKeys。验证文件、监控、日志和编辑器入口 |
| 保留动态及兼容入口 | jobs 的 `ICONS[t.icon]` 仍动态取值。docker-logs 有集成调用。保留公共 Rust 接口、Serde 兼容字段、迁移、CLI、原生桥接、平台分支及测试能力。未发现可据此移除的直接依赖 |

既有行为由 `test_password_auth_latest_dedup_and_sha256`、`test_phase2_a2_zero_plaintext_streaming_crypto_dedup_key_rotation_and_protection`、`test_round1_01_verified_admin_recovery_cli_and_epoch_revocation`、文件管理集成用例及浏览器监控、日志场景共同覆盖。历史备份无需转换，未操作真实副本。

## G 页面切换、录入和新增服务器

- **短暂切出**　仅在本机直连且系统锁屏监听启用的前提下，收到页面隐藏事件后遮住整个工作台、关闭密码明文显示、取消进行中的管理密码确认，在原页内存保留向导。恢复可见后以后台请求核对原会话编号，成功后恢复焦点。返回本身不续期。短暂网络错误最多尝试 3 次。前台真实输入以 10 秒为最小间隔通知服务端。日志追踪只更新内容及计数，不覆盖正在输入的查询条件。隐藏时暂停指标、日志、文件追踪与定时刷新。
- **锁定**　远程访问或无系统监听时切出仍立即锁定。页面冻结、刷新、主动锁定、系统锁屏、超时、会话撤销和持续无法连接时清空敏感内容。再次登录仅回到原栏目，独立的任务编辑或详情页回到任务列表。文件管理不自动连接远端。浏览器用例 sessionContinuity、relock、lateResults 和 background 覆盖事件流断开重连、延迟计时器、网络瞬断、输入、账号变化、迟到响应、失效会话、超时、无监听回退和手动重连。
- **新增服务器**　页面和编辑器使用可用宽度，接入向导铺满窗口，桌面双列、窄屏单列。支持粘贴 SSH 连接命令、自动编号和直接检测。相同账号在当前向导内保留 SSH 密码和私钥口令，更换身份会清除受影响的输入。firstContact 覆盖检测中核对目标指纹、输错管理密码原地重试以及同一草稿只需一次有效确认。管理密码不跨操作保存。
- **服务端**　`test_reauth_errors_distinguish_wrong_password_throttling_and_revoked_session` 验证输错、限流与失效的区别。`test_trust_preapproves_only_the_exact_new_server_once` 和 `test_server_draft_jump_fingerprint_and_credential_isolation` 验证目标、跳板路线、信任记录、权限、凭据、会话、复探期间撤销和单次消费。信任目标后可在 60 秒内保存同一新增草稿一次。改变内容或授权失效后须重新确认。跳板机需独立核对。保存时不自动连接，远端换钥由下一次 SSH 连接检查。
- **发布版实测**　用隔离 HOME、随机回环端口、关闭系统凭据库的临时配置及合成账号联测 release 守护进程与 Chrome。1920 × 1080 下核对 8 个栏目宽度，验证严格离线保存、二次验证输错重试、锁定、重登回到服务器、刷新需登录。另在临时测试工具副本关闭 Playwright 强制焦点模拟，两个已打开标签页间连续 4 次切换，原页遮蔽并恢复焦点及输入，新页独立登录。无头 Chrome 通过 `window.open` 首次创建新标签时曾出现原页已隐藏但尚未收到可见性事件，不能据此保证首帧遮蔽。实际系统锁屏与最小化仍待实测。
- **G 版启动验证**　确认本机工作台仅余监听、无活动 TCP 连接和子进程后，按原配置平稳重启。验证服务仅监听 `127.0.0.1:18790`，认证状态为 `ready`，本机直接访问和原生锁屏监听均已启用。核对登录页、向导按钮、实际进程的文件大小、主脚本、向导脚本、API 脚本和两份样式。未使用真实管理员账号登录或连接业务主机。
- **体积**　G 版 HTML 122,642、JS 460,907、CSS 103,333，共 686,882 字节。release 9,150,288 字节。与 F 相比分别增加 14,773 和 49,600 字节。

## H 每次登录首次高风险操作验证

- 首次使用管理密码验证后，页面仅在内存保存独立的随机凭证，服务端将其摘要保存在原页面会话中。每次操作仍申请新的单次令牌，继续核对权限、目标及相应的变更摘要。凭证不能替代登录，也不能跨页面使用。退出、锁屏、会话过期或认证版本变化后失效。改密仍需验证原密码。未锁定页面可继续使用全部已获准权限，离开设备前请主动锁定。
- `test_step_up_proof_is_page_scoped_and_only_issues_single_use_grants` 覆盖密码输错、跨页、注销重登、系统锁屏、摘要、动作、目标、重放和审计脱敏。`test_server_ops_and_visual_sftp_file_manager_end_to_end` 在临时 SSH/SFTP 服务上用同页验证凭证为文件上传签发令牌，验证内容变更与重放均被拒绝。旧客户端仍可选择单次验证。
- 浏览器 uploadBatch 使用合成文件和拦截的上传接口。首次取消停止整批，随后一批三份文件和切回页面后单独上传的第四份文件只用一次密码、四个不同令牌。锁定后丢弃迟到结果，停止后续文件。首次提交密码错误可原地修正，普通权限拒绝不会自动放行。测试环境早期发生系统时钟跳变，部分会话失效。未放宽过期和锁定检查，最后一轮全量通过。
- 使用 release 和临时配置实测第一次保存服务器输入管理密码，第二台使用本页验证凭证，锁定重登后再次要求输入。确认无活动连接及子进程后已按原配置重启本机工作台，认证就绪、原生监听开启、页面及脚本与构建一致。未上传业务文件或使用真实凭据。H 版内嵌 HTML、JS、CSS 合计 689,723 字节，release 9,150,288 字节。

## I 连接信息与通知脱敏

- 工作台默认遮住目标和跳板机地址、端口、SSH 账号及私钥路径。可临时查看一项，12 秒后、切换栏目或窗口、关闭弹窗、锁定时收起。保留完整 SSH 公钥指纹用于核验。旧名称或编号包含地址时只更改显示，已有配置不迁移。新建服务器不再用地址自动命名。
- `privacy()` 用合成主机与备份任务检查卡片、列表、详情、命令面板、输入框、监控、日志、诊断、文件追踪、审计和信任弹窗。核对可见文本、悬停提示及复制属性，检查主动复制的命令和提交的表单仍为原值。`direct()` 额外检查 IPv6 核对和自动命名。`desktop_notification_omits_addresses_names_and_error_details` 覆盖成功、部分失败和连接失败的系统通知内容。
- 工作台的日志复制和服务器日志下载使用脱敏文本。授权接口与页面内存保留连接信息，主动复制的 SSH 命令和地址进入系统剪贴板。自由文本仅识别常见格式，手工输入、远端文件编辑、源文件下载及原始系统日志仍可能包含敏感信息。
- Chrome 与临时配置的 release 联测验证了向导摘要、首次验证、真实端口保存、12 秒后收起、跨操作授权、锁定和重登。确认无活动连接及子进程后已按原配置重启，认证和原生锁屏监听正常，已核对本机服务的页面与脚本。内嵌资源共 703,267 字节，release 为 9,166,800 字节，较 H 版分别增加 13,544 和 16,512 字节。

## J macOS 原生通知与回执

- 原实现启动 AppleScript 后立即报告成功。现在由独立身份 `io.mavltbackup.notifications` 调用 UserNotifications。进入消息通知页时读取一次权限，轮询不启动组件。授权和测试由用户主动触发，备份完成时只在已有权限下发送。测试按单条 UUID 查询通知中心，分别提示已确认、已接受未确认、静默、未授权、失败和超时。横幅是否可见取决于系统设置和专注模式。
- `GET /api/settings/desktop-notify-status` 需认证。`POST /api/settings/authorize-desktop-notify` 仅申请权限，`POST /api/settings/test-desktop-notify` 测试系统通知，均沿用会话、来源、CSRF 和限流校验。工作台开启系统通知前检查权限，失败时恢复已保存的开关。测试不会改动开关，也不会同时触发网站通知。浏览器权限单独申请。
- `disabled_notifications_do_not_claim_delivery`、`mac_notification_receipts_distinguish_permission_and_delivery`、`embedded_mac_notification_app_is_signed_and_checked_before_reuse` 和 `test_web_console_security_hardening` 覆盖禁用、拒绝、未授权、静默、回执无效、组件被替换、匿名及缺少 CSRF。Chrome 的 `notifications()` 还覆盖迟到权限、锁定、保存失败、浏览器显示与失败回调、本机页面切出时的脱敏事件。截图使用模拟回执。
- 真实 Mac 上首次提示权限后，系统回调曾报告错误，随后只读复查显示已授权。现按实际授权状态反馈。使用临时配置、合成密码、回环服务和 Chrome 点击「测试系统通知」，实机返回 `delivered`，页面显示通知中心已确认。切换开关后另核对临时配置写入成功。未使用真实账号或启动业务备份，未人工确认横幅。正式版与调试版内嵌的通知可执行文件逐字节一致。设置 `MAVLTBACKUP_NO_DESKTOP_NOTIFY` 后，正式版测试及开启请求均返回 503 和 `desktop_disabled`，开关保持关闭。
- 组件在 `~/Library/Application Support/mavltbackup/Notifications/` 下按版本发布，启动前逐文件比对嵌入内容。仅作本地临时签名，通过 `codesign --verify --strict`。未做 Developer ID 签名或公证。Linux 和 Windows 仅按系统工具的执行结果反馈，未实机测试。
- 发布版与 Chrome 只读联测返回 `authorized`。待在途备份结束，确认无工作台客户端、任务锁、活动传输、子进程及收发流量后，已按原配置平稳重启本机服务。认证就绪，系统锁屏监听开启。核对了登录页、系统和浏览器测试按钮、权限查询接口路径及嵌入资源。未通过正式工作台再次发送测试。此记录与补丁只覆盖通知构建快照，不含同期其他 SSH 及会话设置改动。
- J 版内嵌 HTML、JS、CSS 合计 712,597 字节，release 为 9,332,288 字节，较 I 版分别增加 9,330 和 165,488 字节。

## 兼容与回退

1. 先保存当前未提交工作区的副本。已有部署升级前须一致备份配置、数据库及其日志、实例标识、信任记录、认证资料和凭据库，独立保存历史备份的解密密钥。保留系统钥匙串条目，避免旧程序绕过新授权。不要用旧认证文件恢复已经撤销的本机绑定。
2. 随附补丁以接手时的未提交代码为起点。A 为指纹及共享会话校验，B 为安全修复、共享 SSH/SFTP 及 C3/C4 后端，C 为向导、复制及浏览器回归，D 只含独立清理，E 为原说明文档，F 为移除 Touch ID 及相应回归，G 为会话、界面及合并确认调整，H 为每次登录首次操作验证，I 为工作台及通知脱敏，J 为原生通知、权限状态与分通道测试。已在临时副本按 A 到 J 正向、反序逆向检查并逐文件比对。中间状态只供核对，接手版本本身不能原样构建。
3. 在 A 至 E 对应快照上单独撤回清理时先在副本执行 `git apply --reverse --check /path/to/D-cleanup.patch`，再执行去掉 `--check` 的同一命令并重跑验证。若只撤向导，先退 D 再退 C，保留 B 内的服务端安全判定和版本保护。浏览器测试脚本在 C 中，撤回前可另存用于对照。文档 E 可单独撤回。
4. 若需撤回 B 或 A，先停止受影响的 Web 入口，在隔离副本逆序核对依赖。勿直接部署接手时的未完成代码。选用仍能校验会话、授权和基线的已验证构建，并在副本上确认配置、凭据和历史解密兼容。无法确认兼容时保持入口关闭。遇到基线告警保留现场，检查存储和可信快照，不删除基线强制重新初始化。回退时请保留 F 的密码登录限制，避免在旧构建重新启用过往指纹绑定。

## 仍需设备持有人或发布环境验证

- 在真实 Mac 上分别以前台和用户级服务启动，使用 Safari、Chrome 检查密码登录、刷新后重验、取消和多标签隔离。
- 验证物理锁屏、切换用户、最小化、后退缓存、休眠唤醒期间页面无敏感内容闪现，以及已经授权的调度不受影响。真实 Keychain、Developer ID 签名、公证、Linux 和 Windows 均未验。
- 在隔离 OpenSSH 环境验证真实目录链接竞态、只读账号、转发限制及异常断连。正式发布前补齐依赖审计，另行处理全库格式差异。
