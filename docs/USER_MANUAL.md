# MavltBackup 操作手册

> 精简速查版：只讲真正有门槛的配置、三端命令差异与高频避坑。
> 启动服务后，可在控制台左侧 **「操作手册」** 切换 **macOS / Windows / Linux** 标签页实时检索与复制命令。

---

## 1. 快速上手与三端命令

MavltBackup 运行在**你自己的电脑**上（远端服务器免装 Agent），默认监听 `http://127.0.0.1:18790`。关闭浏览器或锁屏**不会中断**后台定时备份与大文件上传。

| 平台 | 配置文件 | 数据目录 | 开机自启方式 |
|---|---|---|---|
| **macOS** | `~/Library/Application Support/mavltbackup/config.toml` | `~/Library/Application Support/mavltbackup` | `LaunchAgents` |
| **Windows** | `%APPDATA%\mavltbackup\config.toml` | `%APPDATA%\mavltbackup` | 登录计划任务（`schtasks`） |
| **Linux** | `~/.config/mavltbackup/config.toml` | `~/.local/share/mavltbackup` | `systemd --user` |

<details open>
<summary><b>macOS（zsh）</b></summary>

```bash
# 首次启动（解除浏览器下载隔离并初始化）
xattr -d com.apple.quarantine ./mavltbackup 2>/dev/null || true
chmod +x ./mavltbackup
./mavltbackup init && ./mavltbackup admin init
./mavltbackup daemon

# 开机自启（也可在控制台「安全中心」一键开关）
./mavltbackup service install
./mavltbackup service status
```
</details>

<details>
<summary><b>Windows（PowerShell）</b></summary>

```powershell
# 首次启动
.\mavltbackup.exe init
.\mavltbackup.exe admin init
.\mavltbackup.exe daemon

# 开机自启（无登录桌面常驻请用管理员 PowerShell 加 --system）
.\mavltbackup.exe service install
.\mavltbackup.exe service status
```
</details>

<details>
<summary><b>Linux（bash）</b></summary>

```bash
# 首次启动
chmod +x ./mavltbackup
./mavltbackup init && ./mavltbackup admin init
./mavltbackup daemon

# 开机自启（systemd --user）
./mavltbackup service install
./mavltbackup service status
```
</details>

> ⚠️ **一次性恢复码只显示一次**：初始化生成的 `MVB-ADMIN-RK1-...` 务必存入密码管理器，忘记管理密码时仅凭它可离线重置。

---

## 2. SSH 私钥、指纹与跳板机

> 快捷技巧：在「服务器」地址栏直接粘贴 `ssh -p 2222 -i ~/.ssh/id_ed25519 ops@192.0.2.10` 会自动拆解全部字段；误选 `.pub` 公钥会自动纠偏为对应私钥。

- **用途隔离**：`backup` 私钥仅限备份任务，`ops` 私钥仅限运维主机；MavltBackup 绝不会越权读取未授权私钥。
- **指纹与跳板机**：默认 `strict` 严格校验，首次「测试连接」核对 SHA-256 指纹后固定到 `known_hosts`；经跳板机时两跳各自独立校验。

<details open>
<summary><b>macOS / Linux 生成密钥并部署公钥</b></summary>

```bash
# 1. 生成专用 Ed25519 密钥对
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup

# 2. 部署公钥到远端服务器
ssh-copy-id -p 22 -i ~/.ssh/id_ed25519_backup.pub 用户名@192.0.2.10

# 3. 本机授权（也可在表单或安全中心点「一键授权」）
./mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22
```
</details>

<details>
<summary><b>Windows（PowerShell）生成密钥并部署公钥</b></summary>

```powershell
# 1. 生成专用 Ed25519 密钥对
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\id_ed25519_backup"

# 2. Windows 无 ssh-copy-id，直接用管道追加到远端 authorized_keys
Get-Content "$env:USERPROFILE\.ssh\id_ed25519_backup.pub" | ssh -p 22 用户名@192.0.2.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"

# 3. 本机授权（也可在表单或安全中心点「一键授权」）
.\mavltbackup.exe secret bind-key "$env:USERPROFILE\.ssh\id_ed25519_backup" --purpose backup --host 192.0.2.10:22
```
</details>

远端服务器查看真实 Host Key 指纹（用于首次核对）：
```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

---

## 3. 备份模式、加密与离线解密

| 模式 | 适用场景 | 关键项 |
|---|---|---|
| **最新 N 份 (`latest`)** | 数据库定时导出目录 | `*.sql.gz` + 最新 1 份 |
| **整目录 / 多租户 (`directory`)** | 网站或分租户目录 | 勾选「每子目录取最新 N 份」+ 排除子目录 |
| **通配批量 (`glob`)** | 同批次多文件 | `app_*.tar.gz` |
| **单个文件 (`single_file`)** | 固定路径单文件 | 填完整远端路径 |

- **防误删保底**：保留天数 + 最小保底份数双重生效（多租户按每个子目录保底）；**匹配到 0 个文件时强制跳过清理**；旧档先进 `.mavltbackup-trash` 回收区。
- **抓取前脚本 (`pre_exec`)**：默认只读 SFTP 拉取；需触发远端脚本时，先在「安全中心」开「允许远程执行」，建议先用「仅手动抓取时」验证。
- **本地 AES-256-GCM 加密**：全程内存流式直写 `.mvbenc`（零明文落盘），独立恢复密钥 `MVB-RK1-...` **务必离线备份**。

<details open>
<summary><b>macOS / Linux 加密密钥、演练与离线解密</b></summary>

```bash
./mavltbackup backup-key generate --name db-backup-key
./mavltbackup drill <任务ID>
./mavltbackup decrypt ./backup.sql.gz.mvbenc -o ./restored/backup.sql.gz
```
</details>

<details>
<summary><b>Windows（PowerShell）加密密钥、演练与离线解密</b></summary>

```powershell
.\mavltbackup.exe backup-key generate --name db-backup-key
.\mavltbackup.exe drill <任务ID>
.\mavltbackup.exe decrypt .\backup.sql.gz.mvbenc -o .\restored\backup.sql.gz
```
</details>

---

## 4. 后台大文件上传与文件终端

- **后台续传**：默认不限单文件大小（`0`）且免密。提交守护进程后即转后台 SFTP 队列，**关闭浏览器/锁屏继续上传**，实时显示速率与 ETA，点取消自动清理远端临时文件。
- **终端快捷键**：`Ctrl + \`` 切终端模式 · `Ctrl + Shift + F` 全屏 · `F1` 打开 57 条内置命令手册 · `Tab` 多级路径/参数补全 · `→` 采纳历史灰字 · `Ctrl + R` 历史反搜。
- **原生 Shell 与高危拦截**：`! 命令` 透传远端 Shell（需开主机和全局远程执行）；`rm *` / `rm -rf .` 默认弹窗输密码放行（可勾永久关闭），`rm -rf /` 等系统根路径永久硬拦截。

---

## 5. 服务器监控可视化与定时巡检

- **唯一必做前提**：托管服务器默认全关（仅只读 SFTP）。须先编辑主机勾选 **「诊断与日志」**，实时趋势图、端口拓扑、多机对比与后台定时巡检才会采集。
- **监测项**：CPU/内存/磁盘/I/O/网络/TCP/延迟趋势、监听端口拓扑、SSH 爆破、SYN 洪水、挖矿/反弹 Shell、Inode 耗尽、`CLOSE_WAIT` 堆积、主机指纹突变与失联。
- **冷却防轰炸**：建议 30 分钟；同主机同类告警冷却期内不重复发信，**新类型攻击或恢复正常立即通知**。开启「文件写入」时建议配 `allowed_paths` 目录白名单。

---

## 6. 邮箱告警（SMTP）速查

> **90% 失败原因**：QQ / 163 / Gmail **禁止填登录密码**，必须填网页邮箱生成的**专用授权码**（去空格）。

| 服务商 | SMTP 服务器 | 端口 | 加密 | 授权码位置 |
|---|---|---|---|---|
| **QQ 邮箱** | `smtp.qq.com` | `465` | TLS | 设置 → 账号 → 开启 POP3/SMTP → 16位授权码 |
| **网易 163 / 126** | `smtp.163.com` | `465` | TLS | 设置 → POP3/SMTP → 开启 IMAP/SMTP → 授权密码 |
| **腾讯企业邮** | `smtp.exmail.qq.com` | `465` | TLS | 设置 → 邮箱绑定 → 客户端专用密码 |
| **阿里企业邮** | `smtp.qiye.aliyun.com` | `465` | TLS | 完整企业邮箱 + 密码（或三方安全密码） |
| **Gmail** | `smtp.gmail.com` | `465` | TLS | 开启两步验证 → 16位应用专用密码（去空格） |
| **Outlook / M365** | `smtp.office365.com` | `587` | STARTTLS | 账号/应用密码（需开启 SMTP AUTH） |

- 发件人地址**留空即可**（默认复用登录账号）；收件人可填自己，多人用逗号隔开。
- 公网邮箱**勿勾**「允许内网 SMTP」；先点 **「保存邮箱配置」** 再点 **「发送测试邮件」**。

---

## 7. 安全策略与忘记密码救援

- **二次密码默认策略**：上传文件 / 在线编辑 / 改权限**默认免密**；删除 / 远程执行 / 改配置**二次密码**；凭据库 / 信任指纹 / 改密码 / 关防护**强制校验**。
- **一键应急止损**：安全中心开启「暂停清理和运维写入」立即全局冻结写/删，**重启进程仍生效**。

<details open>
<summary><b>macOS / Linux 忘记密码与紧急冻结</b></summary>

```bash
./mavltbackup admin reset-password --method recovery-code
./mavltbackup admin lock-all && ./mavltbackup admin pause-ops --enable
```
</details>

<details>
<summary><b>Windows（PowerShell）忘记密码与紧急冻结</b></summary>

```powershell
.\mavltbackup.exe admin reset-password --method recovery-code
.\mavltbackup.exe admin lock-all; .\mavltbackup.exe admin pause-ops --enable
```
</details>

---

## 8. 高频报错速查

| 报错特征 | 一句话原因与解法 |
|---|---|
| `SMTP 535 / Authentication failed` | 填成了邮箱登录密码或授权码带空格；改用专用授权码并填完整邮箱账号。 |
| `外部 SMTP 必须使用 TLS / STARTTLS` | 公网邮箱选 `TLS (465)` 或 `STARTTLS (587)`；仅公司内网中继勾「允许内网 SMTP」。 |
| `主机密钥指纹与已固定记录不符` | 核实服务器是否重装/换 IP，核对远端指纹后在安全中心删旧记录重信。 |
| `该 SSH 私钥未被授权用于此用途或主机` | 在表单或安全中心点「一键授权」；注意 `backup` 与 `ops` 不能混用且勿选 `.pub`。 |
| `403 未开启删除 / 写入 / 远程执行 / 诊断` | 编辑主机勾选单机开关；「删除」和「远程执行」还须在安全中心开全局总锁。 |
| `本次未匹配到任何文件，已跳过清理` | 点「预览远端文件」核对路径与通配符，或检查「最小文件龄」；跳过清理用于防误删旧档。 |
