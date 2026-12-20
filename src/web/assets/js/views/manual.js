/**
 * Built-in Interactive Operation Manual (操作手册)
 * Concise, scannable, 3-OS tabbed (macOS / Windows / Linux). Zero inline JS.
 */
import { esc } from '../lib/escape.js';

export const MANUAL_OS_META = {
  macos: {
    id: 'macos',
    label: 'macOS',
    shell: 'zsh',
    bin: './mavltbackup',
    configPath: '~/Library/Application Support/mavltbackup/config.toml',
    dataPath: '~/Library/Application Support/mavltbackup',
    autostart: 'LaunchAgents 用户自启（不中断当前进程）',
    firstRunNote: '首次从浏览器下载若提示无法验证，先执行 xattr 移除隔离属性',
  },
  windows: {
    id: 'windows',
    label: 'Windows',
    shell: 'PowerShell',
    bin: '.\\mavltbackup.exe',
    configPath: '%APPDATA%\\mavltbackup\\config.toml',
    dataPath: '%APPDATA%\\mavltbackup',
    autostart: '登录计划任务（无登录常驻用管理员加 --system）',
    firstRunNote: 'Windows PowerShell 无 ssh-copy-id，直接复制下方管道命令',
  },
  linux: {
    id: 'linux',
    label: 'Linux',
    shell: 'bash',
    bin: './mavltbackup',
    configPath: '~/.config/mavltbackup/config.toml',
    dataPath: '~/.local/share/mavltbackup',
    autostart: 'systemd --user 服务（不中断当前进程）',
    firstRunNote: '解压后先 chmod +x 赋权，建议放入 /usr/local/bin 方便全局调用',
  },
};

export const MANUAL_OS_LIST = ['macos', 'windows', 'linux'];

export function detectManualOs(preferred = '') {
  if (MANUAL_OS_META[preferred]) return preferred;
  const ua = typeof navigator !== 'undefined' ? `${navigator.userAgent || ''} ${navigator.platform || ''}`.toLowerCase() : '';
  if (ua.includes('win')) return 'windows';
  if (ua.includes('linux') && !ua.includes('android')) return 'linux';
  return 'macos';
}

const SMTP_PROVIDERS = [
  { key: 'qq', name: 'QQ 邮箱', host: 'smtp.qq.com', port: '465', sec: 'TLS', auth: '设置 → 账号 → 开启 POP3/SMTP → 16位授权码' },
  { key: '163', name: '网易 163 / 126', host: 'smtp.163.com', port: '465', sec: 'TLS', auth: '设置 → POP3/SMTP → 开启 IMAP/SMTP → 客户端授权密码' },
  { key: 'exmail', name: '腾讯企业邮', host: 'smtp.exmail.qq.com', port: '465', sec: 'TLS', auth: '设置 → 邮箱绑定 → 生成客户端专用密码' },
  { key: 'aliyun', name: '阿里企业邮', host: 'smtp.qiye.aliyun.com', port: '465', sec: 'TLS', auth: '完整企业邮箱地址 + 密码（或三方安全密码）' },
  { key: 'gmail', name: 'Gmail', host: 'smtp.gmail.com', port: '465', sec: 'TLS', auth: 'Google 账号开启两步验证 → 生成 16位应用密码（去空格）' },
  { key: 'outlook', name: 'Outlook / M365', host: 'smtp.office365.com', port: '587', sec: 'STARTTLS', auth: '587 + STARTTLS（企业租户需开启 SMTP AUTH）' },
];

function renderOsCmdBlock(title, cmdsByOs, activeOs = 'macos') {
  const os = MANUAL_OS_META[activeOs] ? activeOs : 'macos';
  const meta = MANUAL_OS_META[os];
  const cmd = cmdsByOs[os] || cmdsByOs.macos || '';
  return `
    <div class="manual-cmd-item">
      <div class="manual-cmd-bar">
        <span class="manual-cmd-title">${esc(title)}</span>
        <div class="manual-cmd-tools">
          <div class="manual-mini-os" role="tablist" aria-label="切换命令系统">
            ${MANUAL_OS_LIST.map((id) => `
              <button type="button" class="manual-mini-os-btn ${id === os ? 'active' : ''}" data-action="manual-set-os" data-os="${id}">${esc(MANUAL_OS_META[id].label)}</button>
            `).join('')}
          </div>
          <span class="manual-shell-tag">${esc(meta.shell)}</span>
          <button type="button" class="btn btn-ghost btn-xs" data-action="manual-copy-cmd" data-cmd="${esc(cmd)}">复制</button>
        </div>
      </div>
      <pre class="manual-cmd-pre">${esc(cmd)}</pre>
    </div>`;
}

function renderPlainCmdBlock(title, cmd, tag = '远端 / 通用') {
  return `
    <div class="manual-cmd-item">
      <div class="manual-cmd-bar">
        <span class="manual-cmd-title">${esc(title)}</span>
        <div class="manual-cmd-tools">
          <span class="manual-shell-tag">${esc(tag)}</span>
          <button type="button" class="btn btn-ghost btn-xs" data-action="manual-copy-cmd" data-cmd="${esc(cmd)}">复制</button>
        </div>
      </div>
      <pre class="manual-cmd-pre">${esc(cmd)}</pre>
    </div>`;
}

export const MANUAL_TOPICS = [
  {
    id: 'quickstart',
    title: '快速上手与开机自启',
    badge: '必看',
    summary: '三端启动命令、配置目录、开机自启与恢复码',
    keywords: '新手 快速上手 开机自启 launchd systemd 计划任务 schtasks 启动 恢复码 密码 后台 关浏览器 数据目录 配置文件 macos windows linux powershell xattr',
    actions: [
      { label: '开启开机自启', view: 'security', scroll: 'opt-autostart-enabled' },
      { label: '新建备份任务', view: 'jobs' },
    ],
    renderBody: (os = 'macos') => {
      const m = MANUAL_OS_META[os] || MANUAL_OS_META.macos;
      return `
        <div class="manual-kv-strip">
          <div class="manual-kv"><span>运行方式</span><strong>纯本机守护进程（远端免装 Agent），关浏览器/锁屏不中断任务</strong></div>
          <div class="manual-kv"><span>配置文件</span><code class="mono">${esc(m.configPath)}</code></div>
          <div class="manual-kv"><span>数据目录</span><code class="mono">${esc(m.dataPath)}</code></div>
          <div class="manual-kv"><span>开机自启</span><strong>${esc(m.autostart)}</strong></div>
        </div>
        ${renderOsCmdBlock('首次初始化与启动后台服务', {
          macos: 'xattr -d com.apple.quarantine ./mavltbackup 2>/dev/null || true\nchmod +x ./mavltbackup\n./mavltbackup init && ./mavltbackup admin init\n./mavltbackup daemon',
          windows: '.\\mavltbackup.exe init\n.\\mavltbackup.exe admin init\n.\\mavltbackup.exe daemon',
          linux: 'chmod +x ./mavltbackup\n./mavltbackup init && ./mavltbackup admin init\n./mavltbackup daemon',
        }, os)}
        ${renderOsCmdBlock('开机自启：查看状态 / 安装 / 卸载（也可在安全中心一键开关）', {
          macos: './mavltbackup service status\n./mavltbackup service install\n./mavltbackup service uninstall',
          windows: '.\\mavltbackup.exe service status\n.\\mavltbackup.exe service install\n# 无登录桌面也常驻（管理员 PowerShell）：\n.\\mavltbackup.exe service install --system',
          linux: './mavltbackup service status\n./mavltbackup service install\n./mavltbackup service uninstall',
        }, os)}
        <div class="manual-callout warn">
          <strong>恢复码仅显示一次：</strong>请保存 <code>MVB-ADMIN-RK1-...</code>，忘记密码时用于离线重置。
        </div>
      `;
    },
  },
  {
    id: 'ssh',
    title: 'SSH 私钥与指纹',
    badge: '三端命令',
    summary: '各系统生成并部署公钥、用途隔离与指纹校验',
    keywords: 'ssh 私钥 公钥 密钥 绑定 授权 指纹 known_hosts strict 跳板机 堡垒机 jump host ed25519 ssh-keygen ssh-copy-id powershell authorized_keys 粘贴',
    actions: [
      { label: '管理私钥与指纹', view: 'security', scroll: 'sec-ssh-keys-list' },
    ],
    renderBody: (os = 'macos') => `
      <div class="manual-callout info">
        <strong>快捷技巧：</strong>地址框可直接粘贴 <code>ssh -p 2222 -i ~/.ssh/id_ed25519 ops@192.0.2.10</code> 自动拆解；选 <code>.pub</code> 自动切对应私钥。
      </div>
      ${renderOsCmdBlock('1. 生成专用 Ed25519 密钥对 & 部署公钥到目标服务器', {
        macos: 'ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup\nssh-copy-id -p 22 -i ~/.ssh/id_ed25519_backup.pub 用户名@192.0.2.10',
        windows: 'ssh-keygen -t ed25519 -f "$env:USERPROFILE\\.ssh\\id_ed25519_backup"\nGet-Content "$env:USERPROFILE\\.ssh\\id_ed25519_backup.pub" | ssh -p 22 用户名@192.0.2.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"',
        linux: 'ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup\nssh-copy-id -p 22 -i ~/.ssh/id_ed25519_backup.pub 用户名@192.0.2.10',
      }, os)}
      ${renderOsCmdBlock('2. 本机授权私钥用途（也可在表单或安全中心点「一键授权」）', {
        macos: './mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22',
        windows: '.\\mavltbackup.exe secret bind-key "$env:USERPROFILE\\.ssh\\id_ed25519_backup" --purpose backup --host 192.0.2.10:22',
        linux: './mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup --host 192.0.2.10:22',
      }, os)}
      <div class="manual-grid2">
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>用途严格隔离</strong><span class="inline-badge ok">安全</span></div>
          <p><code>backup</code> 仅限备份任务，<code>ops</code> 仅限运维主机，绝不越权扫描未授权私钥。</p>
        </div>
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>指纹 &amp; 跳板机</strong><span class="inline-badge neutral">strict</span></div>
          <p>首次点「测试连接」核对 SHA-256 指纹后保存；跳板机与目标机各自独立校验。</p>
        </div>
      </div>
      ${renderPlainCmdBlock('在目标服务器上查看真实 Host Key 指纹（用于首次核对）', 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub', '目标 Linux 服务器')}
    `,
  },
  {
    id: 'backup',
    title: '备份模式与加密',
    badge: '核心配置',
    summary: '4 模式速选、防误删保护与 .mvbenc 离线还原命令',
    keywords: '备份 模式 最新 多租户 子目录 latest_per_subdir exclude_subdirs pre_exec 前置脚本 加密 aes mvbenc 恢复密钥 decrypt drill 演练 保留 清理 回收区 零匹配',
    actions: [
      { label: '配置备份任务', view: 'jobs' },
      { label: '远端执行开关', view: 'security', scroll: 'opt-allow-remote-exec' },
    ],
    renderBody: (os = 'macos') => `
      <table class="manual-tbl">
        <thead><tr><th>模式</th><th>适用场景</th><th>关键项</th></tr></thead>
        <tbody>
          <tr><td><strong>最新 N 份</strong></td><td>数据库定时导出目录</td><td><code>*.sql.gz</code> + 最新 1 份</td></tr>
          <tr><td><strong>整目录 / 多租户</strong></td><td>网站或多租户分目录归档</td><td>勾选「每子目录取最新 N 份」+ 排除目录</td></tr>
          <tr><td><strong>通配批量</strong></td><td>同批次拉取多个匹配包</td><td><code>app_*.tar.gz</code></td></tr>
          <tr><td><strong>单个文件</strong></td><td>固定路径单文件</td><td>直接填完整远端路径</td></tr>
        </tbody>
      </table>
      <ul class="manual-bullets">
        <li><strong>防误删：</strong>天数 + 保底份数双保护（多租户按子目录保底）；0 匹配跳过清理；旧档进 <code>.mavltbackup-trash</code>。</li>
        <li><strong>前置脚本：</strong>默认只读 SFTP；需触发远端脚本时先在安全中心开「允许远程执行」。</li>
        <li><strong>本地加密：</strong>内存流式写 <code>.mvbenc</code>（零明文落盘），恢复密钥 <code>MVB-RK1-...</code> 务必离线备份。</li>
      </ul>
      ${renderOsCmdBlock('生成加密密钥 / 隔离恢复演练 / 任意电脑离线解密', {
        macos: './mavltbackup backup-key generate --name db-backup-key\n./mavltbackup drill <任务ID>\n./mavltbackup decrypt ./backup.sql.gz.mvbenc -o ./restored/backup.sql.gz',
        windows: '.\\mavltbackup.exe backup-key generate --name db-backup-key\n.\\mavltbackup.exe drill <任务ID>\n.\\mavltbackup.exe decrypt .\\backup.sql.gz.mvbenc -o .\\restored\\backup.sql.gz',
        linux: './mavltbackup backup-key generate --name db-backup-key\n./mavltbackup drill <任务ID>\n./mavltbackup decrypt ./backup.sql.gz.mvbenc -o ./restored/backup.sql.gz',
      }, os)}
    `,
  },
  {
    id: 'files',
    title: '后台上传与文件终端',
    badge: '提效',
    summary: '关浏览器续传大文件、快捷键速查与 rm * 放行',
    keywords: '文件 上传 后台 后台上传 大文件上传 关闭浏览器 速度 kb mb eta 预计时间 上限 max_upload_mb 终端 terminal tab 补全 全屏 管道 命令 帮助 rm 通配符 拦截 放行 永久关闭',
    actions: [
      { label: '打开文件管理', view: 'files' },
      { label: '调整上传上限', view: 'security', scroll: 'opt-max-upload-mb' },
    ],
    renderBody: () => `
      <div class="manual-callout ok">
        <strong>后台大文件上传：</strong>默认不限大小（<code>0</code>）且免密，关闭浏览器或锁屏继续传，显示速率与 ETA。
      </div>
      <table class="manual-tbl">
        <thead><tr><th>快捷键 / 语法</th><th>作用</th></tr></thead>
        <tbody>
          <tr><td><kbd>Ctrl+\`</kbd> · <kbd>Ctrl+Shift+F</kbd> · <kbd>F1</kbd></td><td>切终端模式 / 全屏沉浸 / 57 条内置命令与组合手册</td></tr>
          <tr><td><kbd>Tab</kbd> · <kbd>→</kbd> · <kbd>Ctrl+R</kbd></td><td>多级路径与参数补全 / 采纳历史灰字 / 历史反搜</td></tr>
          <tr><td><code>! 原生命令</code></td><td>透传远端原生 Shell（需开主机与全局远程执行）</td></tr>
          <tr><td><code>rm *</code> / <code>rm -rf .</code></td><td>默认拦截并弹窗输管理密码放行（可勾永久关闭）；<code>rm -rf /</code> 等系统根路径永久硬拦截</td></tr>
        </tbody>
      </table>
      ${renderPlainCmdBlock('文件终端高频命令（支持内置管道与串联）', 'cd /var/log && ls -lt\ncat app.log | grep -i error | head -n 30\nbigfiles /srv 100M', '控制台终端')}
    `,
  },
  {
    id: 'windows-server',
    title: 'Windows 远程桌面与备份',
    badge: '新功能',
    summary: '原生 RDP 免安装网页操作桌面、本机磁盘映射互传文件、OpenSSH 定时备份与管理员公钥避坑',
    keywords: 'windows server win win32 openssh powershell sql server bak iis rdp 远程桌面 网页 桌面 隧道 3389 4625 administrators_authorized_keys 盘符 c盘 d盘 init-win-script rdpdr 剪贴板',
    actions: [
      { label: '添加 / 远程操作 Windows', view: 'servers' },
      { label: '新建 Windows 备份任务', view: 'jobs' },
    ],
    renderBody: (os = 'macos') => `
      <div class="manual-callout ok">
        <strong>两种接入方式，按需选择：</strong><br/>
        ① <strong>原生远程桌面直连 (RDP)</strong>：目标 Windows <strong>无需安装任何软件</strong>，填 IP、RDP 端口（如 3389 或自定义端口）、Windows 账号与密码即可直接在浏览器内操作桌面、同步剪贴板与映射本机文件夹。<br/>
        ② <strong>OpenSSH + SFTP（或混合模式）</strong>：用于无人值守定时自动备份（SQL Server / IIS / 指定目录）、多盘符文件管理、PowerShell 监控与安全 SSH-RDP 隧道。
      </div>
      <table class="manual-tbl">
        <thead><tr><th>能力</th><th>使用方式与安全特性</th></tr></thead>
        <tbody>
          <tr><td><strong>内置网页远程桌面 (RDP)</strong></td><td>纯 Rust IronRDP 引擎直连，支持完整键鼠、中文输入栏、Windows 组合键（Ctrl+Alt+Del / Win+R）、双向剪贴板、自适应分辨率与全屏；首次检测自动固定 TLS SHA-256 指纹防中间人</td></tr>
          <tr><td><strong>本机目录挂载 (RDPDR)</strong></td><td>在服务器设置选择「RDP 本机共享目录」，连上后自动在 Windows「此电脑」挂载 <code>MavltBackup</code> 磁盘，可直接复制拖拽文件做手工备份</td></tr>
          <tr><td><strong>一键升级定时备份</strong></td><td>网页远程桌面工具栏可一键将 OpenSSH 安装脚本推送到对方 Windows 剪贴板，在管理员 PowerShell 粘贴运行后即可开启定时自动备份</td></tr>
          <tr><td><strong>SQL Server / IIS / 目录备份</strong></td><td>内置 5 套 Windows 模板，支持 <code>D:\\Backups</code> 路径、<code>.ps1/.bat</code> 前置脚本与 UTF-16LE/UTF-8 校验文件</td></tr>
          <tr><td><strong>本机 Windows App 兜底</strong></td><td>支持一键下载无密码 <code>.rdp</code> 连接文件（直连或 <code>127.0.0.1</code> SSH 加密隧道），并在锁屏/登出/闲置 30 分钟时自动切断全部会话</td></tr>
        </tbody>
      </table>
      ${renderOsCmdBlock('生成目标 Windows OpenSSH 管理员一键配置脚本（用于开启定时自动备份）', {
        macos: './mavltbackup init-win-script --user mvb-backup --create-user --backup-dir "D:\\\\Backups" --enable-rdp-tunnel',
        windows: '.\\mavltbackup.exe init-win-script --user mvb-backup --create-user --backup-dir "D:\\Backups" --enable-rdp-tunnel',
        linux: './mavltbackup init-win-script --user mvb-backup --create-user --backup-dir "D:\\\\Backups" --enable-rdp-tunnel',
      }, os)}
      <div class="manual-callout warn">
        <strong>OpenSSH 管理员公钥避坑：</strong>若登录账号属于 <code>Administrators</code> 组，OpenSSH 会<strong>忽略</strong> <code>%USERPROFILE%\\.ssh\\authorized_keys</code>，必须写入 <code>C:\\ProgramData\\ssh\\administrators_authorized_keys</code> 并只保留 <code>SYSTEM</code> 与 <code>Administrators</code> 权限（一键脚本会自动处理）。
      </div>
    `,
  },
  {
    id: 'patrol',
    title: '监控图表与定时巡检',
    badge: '主动防御',
    summary: '开启前置条件、实时图表项与防攻击告警冷却',
    keywords: '服务器 监控 图表 趋势 巡检 攻击 爆破 syn flood 挖矿 反弹shell inode close_wait 端口 异常 离线 冷却 阈值 诊断 allow_diagnostics 权限 隔离',
    actions: [
      { label: '配置定时巡检', view: 'alerts', scroll: 'monitor-settings-card' },
      { label: '管理托管服务器', view: 'servers' },
    ],
    renderBody: () => `
      <div class="manual-callout warn">
        <strong>必做前提：</strong>托管主机默认纯只读 SFTP，先编辑主机勾选 <strong>「诊断与日志」</strong> 才会采集图表与定时巡检。
      </div>
      <div class="manual-tag-row">
        <span class="inline-badge ok">CPU/内存/磁盘/I/O 趋势</span>
        <span class="inline-badge ok">监听端口拓扑</span>
        <span class="inline-badge ok">多机对比排行</span>
        <span class="inline-badge warn">SSH 爆破 / SYN 洪水</span>
        <span class="inline-badge warn">挖矿 / 反弹 Shell</span>
        <span class="inline-badge warn">Inode / CLOSE_WAIT / 指纹突变</span>
      </div>
      <ul class="manual-bullets">
        <li><strong>角色隔离：</strong>备份任务与运维主机分开配置，凭据不互通。</li>
        <li><strong>告警冷却（推荐 30m）：</strong>同类不刷屏，新攻击或恢复正常立即通知。</li>
        <li><strong>目录白名单：</strong>开启写入时建议填 <code>allowed_paths</code> 锁死读写范围。</li>
      </ul>
    `,
  },
  {
    id: 'smtp',
    title: '邮箱告警（SMTP）',
    badge: '最常问',
    summary: '6 大邮箱参数一键套用与授权码避坑',
    keywords: 'smtp 邮箱 邮件 告警 通知 授权码 qq 163 网易 腾讯 企业邮 阿里 gmail outlook 465 587 tls starttls 535 发件人 收件人 内网',
    actions: [
      { label: '前往邮箱配置', view: 'alerts', scroll: 'email-settings-card' },
    ],
    renderBody: () => `
      <div class="manual-callout warn">
        <strong>核心避坑：</strong>QQ / 163 / Gmail <strong>禁止填登录密码</strong>，必须填网页邮箱生成的<strong>专用授权码</strong>（粘贴时去空格）。
      </div>
      <div class="manual-smtp-grid">
        ${SMTP_PROVIDERS.map((p) => `
          <div class="manual-smtp-card">
            <div class="manual-smtp-top">
              <strong>${esc(p.name)}</strong>
              <button type="button" class="btn btn-soft btn-xs" data-action="manual-apply-smtp" data-preset="${esc(p.key)}">套用</button>
            </div>
            <div class="manual-smtp-params">
              <code>${esc(p.host)}</code><code>${esc(p.port)}</code><code>${esc(p.sec)}</code>
            </div>
            <div class="manual-smtp-note">${esc(p.auth)}</div>
          </div>
        `).join('')}
      </div>
      <ul class="manual-bullets">
        <li><strong>发件人留空</strong>（默认复用登录账号）；<strong>收件人可填自己</strong>，多人用逗号隔开。</li>
        <li><strong>公网邮箱勿勾「允许内网 SMTP」</strong>；修改后先<strong>「保存邮箱配置」</strong>再点<strong>「发送测试邮件」</strong>。</li>
      </ul>
    `,
  },
  {
    id: 'security',
    title: '安全策略与救援',
    badge: '应急',
    summary: '二次密码默认矩阵、一键止损与三端离线重置',
    keywords: '安全 二次密码 校验 step-up 隐私 遮罩 锁屏 自动锁定 忘记密码 重置 恢复码 应急 暂停 pause-ops lock-all',
    actions: [
      { label: '打开安全中心', view: 'security', scroll: 'sec-stepup-badge' },
    ],
    renderBody: (os = 'macos') => `
      <table class="manual-tbl">
        <thead><tr><th>操作分类</th><th>默认策略</th><th>说明</th></tr></thead>
        <tbody>
          <tr><td>上传文件 / 在线编辑 / 改权限</td><td><span class="inline-badge ok">默认免密</span></td><td>可在安全中心按需打开校验</td></tr>
          <tr><td>删除文件 / 远程执行 / 改配置</td><td><span class="inline-badge warn">二次密码</span></td><td>防止误删与越权脚本执行</td></tr>
          <tr><td>凭据库 / 信任指纹 / 改密码 / 关防护</td><td><span class="inline-badge err">强制校验</span></td><td>核心防线不可关闭</td></tr>
        </tbody>
      </table>
      <div class="manual-callout info">
        <strong>应急止损：</strong>安全中心开「暂停写入与清理」全局冻结写/删，重启仍生效。
      </div>
      ${renderOsCmdBlock('忘记管理密码：凭一次性恢复码本地重置', {
        macos: './mavltbackup admin reset-password --method recovery-code',
        windows: '.\\mavltbackup.exe admin reset-password --method recovery-code',
        linux: './mavltbackup admin reset-password --method recovery-code',
      }, os)}
      ${renderOsCmdBlock('紧急踢出全部会话 & 全局冻结高危操作', {
        macos: './mavltbackup admin lock-all && ./mavltbackup admin pause-ops --enable',
        windows: '.\\mavltbackup.exe admin lock-all; .\\mavltbackup.exe admin pause-ops --enable',
        linux: './mavltbackup admin lock-all && ./mavltbackup admin pause-ops --enable',
      }, os)}
    `,
  },
  {
    id: 'troubleshoot',
    title: '高频报错速查',
    badge: '排障',
    summary: '报错特征 → 一句话原因与直达入口',
    keywords: '报错 错误 失败 排查 535 认证 403 权限 指纹 变更 冲突 端口 18790 超时 零匹配 无法连接 跳过',
    actions: [
      { label: '查看本机日志', view: 'logs' },
      { label: '安全体检', view: 'security' },
    ],
    renderBody: () => `
      <div class="manual-qa-list">
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>SMTP 535 / Authentication failed</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="alerts" data-scroll="email-settings-card">去改邮箱</button></div>
          <div class="manual-qa-a">误填登录密码或授权码含空格；换为邮箱专用授权码并填完整邮箱账号。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>外部 SMTP 必须使用 TLS / STARTTLS</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="alerts" data-scroll="email-settings-card">去修改</button></div>
          <div class="manual-qa-a">公网邮箱选 <code>TLS (465)</code> 或 <code>STARTTLS (587)</code>；仅公司内网中继勾「允许内网 SMTP」。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>主机密钥指纹与已固定记录不符</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="security">去核对</button></div>
          <div class="manual-qa-a">核实服务器是否重装/换 IP，在远端跑 <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> 后删旧指纹重信。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>该 SSH 私钥未被授权用于此用途或主机</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="security">去授权</button></div>
          <div class="manual-qa-a">在表单或安全中心点「一键授权」；注意 <code>backup</code> 与 <code>ops</code> 用途不能混用，且勿选 <code>.pub</code> 公钥。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>403 未开启删除 / 写入 / 远程执行 / 诊断权限</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="servers">改权限</button></div>
          <div class="manual-qa-a">编辑服务器勾选单机能力；「删除」与「远程执行」还须在安全中心开全局总锁。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>本次未匹配到任何文件，已跳过清理</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="jobs">核对任务</button></div>
          <div class="manual-qa-a">点「预览远端文件」核对路径与通配符，或检查「最小文件龄」；跳过清理是防空目录误删旧档。</div>
        </div>
      </div>
    `,
  },
];

export function getManualTopicById(id) {
  return MANUAL_TOPICS.find((t) => t.id === id) || null;
}

export function filterManualTopics(topicId, query) {
  const q = String(query || '').trim().toLowerCase();
  return MANUAL_TOPICS.filter((t) => {
    if (!q && topicId && topicId !== 'all' && t.id !== topicId) return false;
    if (!q) return true;
    const bodyText = MANUAL_OS_LIST.map((os) => t.renderBody(os).replace(/<[^>]+>/g, ' ')).join(' ');
    const hay = `${t.title} ${t.summary} ${t.keywords} ${bodyText}`.toLowerCase();
    return q.split(/\s+/).every((part) => hay.includes(part));
  });
}

export function renderManualView({ topic = 'quickstart', query = '', os = '', focusTopicId = null } = {}) {
  const tocEl = document.getElementById('manual-toc-list');
  const listEl = document.getElementById('manual-topics-list');
  const searchEl = document.getElementById('manual-search');
  const clearBtn = document.getElementById('manual-search-clear');
  const osTabsEl = document.getElementById('manual-os-tabs');
  if (!tocEl || !listEl) return;

  const activeTopic = topic || 'quickstart';
  const activeOs = detectManualOs(os);
  const q = (query || '').trim();
  if (searchEl && searchEl.value !== (query || '')) {
    searchEl.value = query || '';
  }
  clearBtn?.classList.toggle('hidden', !q);

  if (osTabsEl) {
    osTabsEl.querySelectorAll('[data-os]').forEach((btn) => {
      const on = btn.dataset.os === activeOs;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', String(on));
    });
  }

  const visible = filterManualTopics(activeTopic, q);

  tocEl.innerHTML = [
    ...MANUAL_TOPICS.map((t) => `
      <button type="button" class="manual-toc-btn ${activeTopic === t.id && !q ? 'active' : ''}" data-action="manual-select-topic" data-topic="${esc(t.id)}">
        <span class="manual-toc-btn-l"><span>${esc(t.title)}</span></span>
        ${t.badge ? `<span class="manual-toc-cnt">${esc(t.badge)}</span>` : ''}
      </button>`),
    `<div class="manual-toc-sep"></div>`,
    `<button type="button" class="manual-toc-btn ${activeTopic === 'all' && !q ? 'active' : ''}" data-action="manual-select-topic" data-topic="all">
      <span class="manual-toc-btn-l"><span>全部展开</span></span>
      <span class="manual-toc-cnt num">${MANUAL_TOPICS.length}</span>
    </button>`,
  ].join('');

  if (!visible.length) {
    listEl.innerHTML = `
      <div class="manual-empty">
        未找到匹配「${esc(q)}」的指引。试试搜索：<code>授权码</code>、<code>PowerShell</code>、<code>私钥</code>、<code>加密</code>、<code>后台上传</code> 或 <code>535</code>。
      </div>`;
    return;
  }

  listEl.innerHTML = visible.map((t) => `
    <article class="manual-topic-card ${focusTopicId === t.id ? 'is-focus' : ''}" id="manual-topic-${esc(t.id)}">
      <div class="manual-topic-head">
        <div class="manual-topic-head-l">
          <h3>${esc(t.title)}${t.badge ? `<span class="inline-badge ok">${esc(t.badge)}</span>` : ''}</h3>
          <small>${esc(t.summary)}</small>
        </div>
        <div class="manual-topic-actions">
          ${(t.actions || []).map((a) => `
            <button type="button" class="btn btn-soft btn-xs" data-action="manual-jump" data-view="${esc(a.view)}"${a.scroll ? ` data-scroll="${esc(a.scroll)}"` : ''}>${esc(a.label)} →</button>
          `).join('')}
        </div>
      </div>
      <div class="manual-topic-body">${t.renderBody(activeOs)}</div>
    </article>
  `).join('');
}
