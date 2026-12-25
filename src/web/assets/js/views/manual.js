/**
 * Built-in Client-Grade Interactive Operation Manual (操作手册与 1-2-3-4 步骤指引)
 * Centered, clean, zero developer jargon, 3-OS tabbed commands, zero inline JS.
 */
import { esc } from '../lib/escape.js';
import { patchStableHtml } from '../privacy.js';

export const MANUAL_OS_META = {
  macos: {
    id: 'macos',
    label: 'macOS',
    shell: 'zsh',
    bin: './mavltbackup',
    configPath: '~/Library/Application Support/mavltbackup/config.toml',
    dataPath: '~/Library/Application Support/mavltbackup',
    autostart: 'LaunchAgents 用户自启',
  },
  windows: {
    id: 'windows',
    label: 'Windows',
    shell: 'PowerShell',
    bin: '.\\mavltbackup.exe',
    configPath: '%APPDATA%\\mavltbackup\\config.toml',
    dataPath: '%APPDATA%\\mavltbackup',
    autostart: '登录计划任务',
  },
  linux: {
    id: 'linux',
    label: 'Linux',
    shell: 'bash',
    bin: './mavltbackup',
    configPath: '~/.config/mavltbackup/config.toml',
    dataPath: '~/.local/share/mavltbackup',
    autostart: 'systemd --user 服务',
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
  { key: 'qq', name: 'QQ 邮箱', host: 'smtp.qq.com', port: '465', sec: 'TLS', auth: '邮箱设置开启 POP3/SMTP 后获取 16 位授权码' },
  { key: '163', name: '网易 163 / 126', host: 'smtp.163.com', port: '465', sec: 'TLS', auth: '开启 IMAP/SMTP 后填写客户端授权密码' },
  { key: 'exmail', name: '腾讯企业邮', host: 'smtp.exmail.qq.com', port: '465', sec: 'TLS', auth: '邮箱绑定中生成客户端专用密码' },
  { key: 'aliyun', name: '阿里企业邮', host: 'smtp.qiye.aliyun.com', port: '465', sec: 'TLS', auth: '填写完整企业邮箱地址与专用密码' },
  { key: 'gmail', name: 'Gmail', host: 'smtp.gmail.com', port: '465', sec: 'TLS', auth: '开启两步验证后生成 16 位应用密码（去空格）' },
  { key: 'outlook', name: 'Outlook / M365', host: 'smtp.office365.com', port: '587', sec: 'STARTTLS', auth: '587 + STARTTLS（企业租户需启用 SMTP AUTH）' },
];

const QUICK_SCENARIOS = [
  {
    num: '场景 01',
    topic: 'windows-server',
    title: '远程操作 Windows 电脑',
    desc: '对方无需装任何软件，4 步直接在网页操作桌面与传文件',
  },
  {
    num: '场景 02',
    topic: 'backup',
    title: '配置定时自动备份',
    desc: '4 步接管数据库、网站或目录，按计划自动拉取并防误删',
  },
  {
    num: '场景 03',
    topic: 'smtp',
    title: '开启巡检与邮箱告警',
    desc: '备份失败或服务器异常自动邮件提醒，6 大邮箱一键套用',
  },
];

function renderGuideSteps(steps) {
  const tracked = steps.filter((s) => typeof s.done === 'boolean');
  const doneCnt = tracked.filter((s) => s.done).length;
  const progressHtml = tracked.length
    ? `<div class="manual-progress-strip">
        <span>当前初始化进度：<strong class="num">${doneCnt} / ${tracked.length}</strong> 步已完成</span>
        <div class="manual-progress-bar" aria-hidden="true"><div class="manual-progress-fill" style="width:${Math.round((doneCnt / tracked.length) * 100)}%"></div></div>
      </div>`
    : '';
  return `
    ${progressHtml}
    <div class="manual-steps-grid">
      ${steps.map((s, idx) => `
        <div class="manual-step-card${s.done ? ' is-done' : ''}">
          <div class="manual-step-head">
            <span class="manual-step-badge">${s.done ? '✓' : idx + 1}</span>
            <span class="manual-step-title">${esc(s.title)}</span>
            ${typeof s.done === 'boolean' ? `<span class="manual-step-status">${esc(s.doneLabel || (s.done ? '已完成' : '待配置'))}</span>` : ''}
          </div>
          ${s.path ? `<span class="manual-step-path">${esc(s.path)}</span>` : ''}
          <p class="manual-step-desc">${s.desc}</p>
          ${s.jump ? `
            <div class="manual-step-foot">
              <button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="${esc(s.jump.view)}"${s.jump.scroll ? ` data-scroll="${esc(s.jump.scroll)}"` : ''}>${esc(s.jump.label)} →</button>
            </div>` : ''}
        </div>
      `).join('')}
    </div>`;
}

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

function renderPlainCmdBlock(title, cmd, tag = '常用命令') {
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
    title: '4 步快速上手',
    badge: '必看',
    summary: '新装必看：按 1 → 2 → 3 → 4 完成初始化、开机自启与首台设备接入',
    keywords: '新手 快速上手 指引 步骤 1 2 3 4 开机自启 launchd systemd 计划任务 schtasks 启动 恢复码 密码 后台 关浏览器 数据目录 配置文件 macos windows linux powershell xattr',
    actions: [
      { label: '去添加服务器', view: 'servers' },
      { label: '新建备份任务', view: 'jobs' },
    ],
    renderBody: (os = 'macos', liveCtx = null) => {
      const m = MANUAL_OS_META[os] || MANUAL_OS_META.macos;
      return `
        ${renderGuideSteps([
          {
            title: '开启开机自启',
            path: '安全中心 › 后台守护',
            desc: '打开开机自启后，关闭浏览器或电脑休眠唤醒都会在后台持续执行计划任务。',
            done: liveCtx ? Boolean(liveCtx.autostart) : undefined,
            doneLabel: liveCtx ? (liveCtx.autostart ? '已开启' : '未开启') : undefined,
            jump: { label: '去开启自启', view: 'security', scroll: 'opt-autostart-enabled' },
          },
          {
            title: '添加第一台服务器',
            path: '服务器 › + 添加服务器',
            desc: '支持 Windows 远程桌面免装软件直连，也支持 Linux / Windows SSH 管理与监控。',
            done: liveCtx ? liveCtx.servers > 0 : undefined,
            doneLabel: liveCtx ? (liveCtx.servers > 0 ? `已有 ${liveCtx.servers} 台` : '待添加') : undefined,
            jump: { label: '前往服务器', view: 'servers' },
          },
          {
            title: '新建定时备份任务',
            path: '备份任务 › + 新建任务',
            desc: '选好模板或目录、设好每日时间与保留天数，系统自动拉取并校验 SHA-256。',
            done: liveCtx ? liveCtx.jobs > 0 : undefined,
            doneLabel: liveCtx ? (liveCtx.jobs > 0 ? `已有 ${liveCtx.jobs} 个` : '待新建') : undefined,
            jump: { label: '去建任务', view: 'jobs' },
          },
          {
            title: '绑定邮箱告警与备份清单',
            path: '消息通知 › 邮箱配置',
            desc: '填写邮箱授权码后，备份异常或服务器告急将第一时间发送提醒。',
            done: liveCtx ? liveCtx.alerts > 0 : undefined,
            doneLabel: liveCtx ? (liveCtx.alerts > 0 ? `已配 ${liveCtx.alerts} 项` : '待配置') : undefined,
            jump: { label: '去配通知', view: 'alerts', scroll: 'email-settings-card' },
          },
        ])}
        <div class="manual-kv-strip">
          <div class="manual-kv"><span>配置文件位置</span><code class="mono">${esc(m.configPath)}</code></div>
          <div class="manual-kv"><span>本地数据目录</span><code class="mono">${esc(m.dataPath)}</code></div>
        </div>
        <div class="manual-callout warn">
          <strong>请妥善保存恢复码：</strong>首次初始化生成的 <code>MVB-ADMIN-RK1-...</code> 仅展示一次，忘记管理密码时可用于离线重置。
        </div>
        <details class="manual-cmd-fold">
          <summary>终端启动与开机自启命令（${esc(m.label)} · ${esc(m.autostart)}）</summary>
          <div class="manual-cmd-fold-body">
            ${renderOsCmdBlock('首次初始化与启动后台服务', {
              macos: 'xattr -d com.apple.quarantine ./mavltbackup 2>/dev/null || true\nchmod +x ./mavltbackup\n./mavltbackup init && ./mavltbackup admin init\n./mavltbackup daemon',
              windows: '.\\mavltbackup.exe init\n.\\mavltbackup.exe admin init\n.\\mavltbackup.exe daemon',
              linux: 'chmod +x ./mavltbackup\n./mavltbackup init && ./mavltbackup admin init\n./mavltbackup daemon',
            }, os)}
            ${renderOsCmdBlock('开机自启：查看状态 / 安装 / 卸载', {
              macos: './mavltbackup service status\n./mavltbackup service install\n./mavltbackup service uninstall',
              windows: '.\\mavltbackup.exe service status\n.\\mavltbackup.exe service install\n# 无登录桌面也常驻（管理员 PowerShell）：\n.\\mavltbackup.exe service install --system',
              linux: './mavltbackup service status\n./mavltbackup service install\n./mavltbackup service uninstall',
            }, os)}
          </div>
        </details>
      `;
    },
  },
  {
    id: 'windows-server',
    title: 'Windows 远程桌面与备份',
    badge: '常用',
    summary: '4 步在网页直接操作 Windows 电脑、挂载本机共享盘与开启定时备份',
    keywords: 'windows server win win32 openssh powershell sql server bak iis rdp 远程桌面 网页 桌面 隧道 3389 4625 administrators_authorized_keys 盘符 c盘 d盘 init-win-script rdpdr 剪贴板',
    actions: [
      { label: '去添加 Windows', view: 'servers' },
      { label: '新建 Windows 备份', view: 'jobs' },
    ],
    renderBody: (os = 'macos') => `
      ${renderGuideSteps([
        {
          title: '选择「Windows 远程桌面」或「双模」',
          path: '服务器 › + 添加服务器 › 快速选择',
          desc: '纯操作桌面选「远程桌面直连（免装软件）」；同时需要定时备份、监控与日志则选「Windows 双模（桌面 + 备份）」。',
          jump: { label: '添加 Windows', view: 'servers' },
        },
        {
          title: '填写 IP、端口与账号密码',
          path: '1 连接地址 › 2 登录凭据',
          desc: '地址框支持直接粘贴 <code>IP:3389</code> 或 <code>Administrator@IP:3389</code>；可选填「本机共享目录」挂载到对方「此电脑」互传文件（RDPDR）。',
        },
        {
          title: '点「测试连接」并保存',
          path: '3 连接检测 › 保存服务器',
          desc: '实时校验远程桌面端口、TLS 指纹与密码是否正确，通过后保存即可返回主机台。',
        },
        {
          title: '体验完整 Windows 运维能力',
          path: '服务器 › 远程桌面 / 监控 / 日志 / 快检',
          desc: '支持网页键鼠、中文输入、剪贴板、<strong>桌面截图保存</strong>、<strong>1:1 缩放</strong>、IIS / SQL Server / RDP 会话 / 补丁 / SMB 共享专项巡检与 XML/JSON 配置校验。',
        },
      ])}
      <div class="manual-callout info">
        <strong>开启 Windows 定时自动备份 & 监控：</strong>在服务器表单、工作台或远程桌面顶部点「获取配置脚本 / 开启自动备份脚本」，可一键带入本机 <code>.pub</code> 公钥、自动将默认 Shell 设为 PowerShell、放行防火墙并修复管理员公钥权限，支持直接复制或下载 <code>.ps1</code>。
      </div>
      <div class="manual-callout warn">
        <strong>Windows 管理员公钥避坑：</strong>若 OpenSSH 使用 <code>Administrators</code> 组账号，公钥必须写入 <code>C:\\ProgramData\\ssh\\administrators_authorized_keys</code>（且无 BOM UTF-8 + <code>icacls</code> 仅授权 Administrators 与 SYSTEM）；使用内置一键脚本会自动全部处理。
      </div>
      <details class="manual-cmd-fold">
        <summary>命令行生成 Windows OpenSSH 一键配置脚本（选填）</summary>
        <div class="manual-cmd-fold-body">
          ${renderOsCmdBlock('生成目标 Windows 管理员一键配置脚本', {
            macos: './mavltbackup init-win-script --user mvb-backup --create-user --backup-dir "D:\\\\Backups" --enable-rdp-tunnel',
            windows: '.\\mavltbackup.exe init-win-script --user mvb-backup --create-user --backup-dir "D:\\Backups" --enable-rdp-tunnel',
            linux: './mavltbackup init-win-script --user mvb-backup --create-user --backup-dir "D:\\\\Backups" --enable-rdp-tunnel',
          }, os)}
        </div>
      </details>
    `,
  },
  {
    id: 'backup',
    title: '定时备份与加密还原',
    badge: '核心',
    summary: '4 步建好自动备份任务、防误删保留规则与本地密文还原',
    keywords: '备份 模式 最新 多租户 子目录 latest_per_subdir exclude_subdirs pre_exec 前置脚本 加密 aes mvbenc 恢复密钥 decrypt drill 演练 保留 清理 回收区 零匹配',
    actions: [
      { label: '前往备份任务', view: 'jobs' },
      { label: '查看备份清单', view: 'transfers' },
    ],
    renderBody: (os = 'macos') => `
      ${renderGuideSteps([
        {
          title: '选择场景或填写服务器',
          path: '备份任务 › + 新建任务 › 1 服务器',
          desc: '可直接套用 MySQL、Windows SQL Server、多租户等预设，填好地址后点「测试连接」。',
          jump: { label: '新建备份任务', view: 'jobs' },
        },
        {
          title: '选择远端目录与本机保存位置',
          path: '2 抓取与保存',
          desc: '支持「最新 N 份 / 整目录 / 通配批量 / 单文件」4 种模式，点「预览文件」确认无误。',
        },
        {
          title: '设好定时频率与防误删规则',
          path: '3 名称与计划',
          desc: '选择每天/每周/间隔自动执行，保留天数与保底份数双重防线，0 匹配时自动跳过清理。',
        },
        {
          title: '在「备份清单」随时定位与还原',
          path: '备份清单 › 定位 / 解密',
          desc: '所有下载文件统一归档并带 SHA-256 校验码；若开启加密，可一键离线解密导出。',
          jump: { label: '查看备份清单', view: 'transfers' },
        },
      ])}
      <table class="manual-tbl">
        <thead><tr><th>模式</th><th>适用场景</th><th>推荐配置</th></tr></thead>
        <tbody>
          <tr><td><strong>只抓最新</strong></td><td>数据库定时导出目录</td><td><code>*.sql.gz</code> 或 <code>*.bak</code> + 最新 1 份</td></tr>
          <tr><td><strong>整个目录</strong></td><td>网站或多租户分目录归档</td><td>开启「每子目录取最新 N 份」并排除临时目录</td></tr>
          <tr><td><strong>按名批量</strong></td><td>一次拉取多个同批次归档</td><td>通配符如 <code>app_*.tar.gz</code></td></tr>
          <tr><td><strong>单个文件</strong></td><td>固定路径单文件备份</td><td>直接填写完整远端文件路径</td></tr>
        </tbody>
      </table>
      <details class="manual-cmd-fold">
        <summary>加密密钥生成、演练与离线解密命令</summary>
        <div class="manual-cmd-fold-body">
          ${renderOsCmdBlock('生成加密密钥 / 恢复演练 / 任意电脑离线解密 .mvbenc', {
            macos: './mavltbackup backup-key generate --name db-backup-key\n./mavltbackup drill <任务ID>\n./mavltbackup decrypt ./backup.sql.gz.mvbenc -o ./restored/backup.sql.gz',
            windows: '.\\mavltbackup.exe backup-key generate --name db-backup-key\n.\\mavltbackup.exe drill <任务ID>\n.\\mavltbackup.exe decrypt .\\backup.sql.gz.mvbenc -o .\\restored\\backup.sql.gz',
            linux: './mavltbackup backup-key generate --name db-backup-key\n./mavltbackup drill <任务ID>\n./mavltbackup decrypt ./backup.sql.gz.mvbenc -o ./restored/backup.sql.gz',
          }, os)}
        </div>
      </details>
    `,
  },
  {
    id: 'files',
    title: '文件管理与大文件上传',
    badge: '提效',
    summary: '4 步玩转在线文件管理、后台续传大文件与交互式终端',
    keywords: '文件 上传 后台 后台上传 大文件上传 关闭浏览器 速度 kb mb eta 预计时间 上限 max_upload_mb 终端 terminal tab 补全 全屏 管道 命令 帮助 rm 通配符 拦截 放行 永久关闭',
    actions: [
      { label: '打开文件管理', view: 'files' },
      { label: '调整上传上限', view: 'security', scroll: 'opt-max-upload-mb' },
    ],
    renderBody: () => `
      ${renderGuideSteps([
        {
          title: '选择服务器与起始目录',
          path: '文件管理 › 左上角主机下拉',
          desc: '双击进入目录、右键打开菜单，点地址栏星标可固定常用路径到左侧快捷访问。',
          jump: { label: '打开文件管理', view: 'files' },
        },
        {
          title: '拖拽上传大文件（后台续传）',
          path: '拖入文件 / 点击「上传」',
          desc: '默认不限文件大小且免输二次密码，上传自动转入后台，关闭浏览器也不中断。',
        },
        {
          title: '在线编辑配置文件并自动备份',
          path: '右键文件 › 在线编辑',
          desc: '支持语法校验、修改对比与历史备份回滚；需在服务器权限中开启「文件写入」。',
        },
        {
          title: '切到交互终端高效排查',
          path: '右上角切换「终端」或按 Ctrl+`',
          desc: '支持 Tab 多级补全、内置管道过滤与 F1 命令帮助；高危 <code>rm *</code> 默认弹窗确认。',
        },
      ])}
      <table class="manual-tbl">
        <thead><tr><th>快捷键 / 语法</th><th>用途</th></tr></thead>
        <tbody>
          <tr><td><kbd>Ctrl+\`</kbd> · <kbd>Ctrl+Shift+F</kbd> · <kbd>F1</kbd></td><td>切换终端模式 / 全屏沉浸 / 打开命令帮助手册</td></tr>
          <tr><td><kbd>Tab</kbd> · <kbd>→</kbd> · <kbd>Ctrl+R</kbd></td><td>路径与命令补全 / 采纳建议 / 历史反搜</td></tr>
          <tr><td><code>! 原生命令</code></td><td>透传远端原生 Shell（需开启远程执行权限）</td></tr>
          <tr><td><code>rm *</code> / <code>rm -rf .</code></td><td>默认拦截并弹窗输入管理密码放行；系统根目录永久禁止删除</td></tr>
        </tbody>
      </table>
      ${renderPlainCmdBlock('文件终端高频命令示例', 'cd /var/log && ls -lt\ncat app.log | grep -i error | head -n 30\nbigfiles /srv 100M', '文件终端')}
    `,
  },
  {
    id: 'ssh',
    title: 'SSH 免密与密钥教程（Mac / Win）',
    badge: '必看',
    summary: '清晰区分 macOS 终端与 Windows PowerShell，4 步打通 Linux / Windows 服务器 SSH 免密登录',
    keywords: 'ssh 私钥 公钥 密钥 绑定 授权 指纹 known_hosts strict 跳板机 堡垒机 jump host ed25519 ssh-keygen ssh-copy-id powershell authorized_keys administrators_authorized_keys macos windows 终端 粘贴',
    actions: [
      { label: '管理私钥与指纹', view: 'security', scroll: 'ssh-keys-list' },
      { label: '去添加服务器', view: 'servers' },
    ],
    renderBody: (os = 'macos') => `
      ${renderGuideSteps([
        {
          title: '① 在本机生成 Ed25519 密钥对',
          path: os === 'windows' ? 'Windows：右键开始菜单 › 终端 (PowerShell)' : 'macOS：⌘+空格 › 打开「终端 (Terminal)」',
          desc: '执行下方第 1 条命令，提示输入路径与口令时<strong>连续按 3 次回车</strong>即可。生成两个文件：无后缀为<strong>私钥</strong>（留本机），<code>.pub</code> 为<strong>公钥</strong>（放服务器）。',
        },
        {
          title: '② 把 .pub 公钥部署到目标服务器',
          path: '按目标服务器是 Linux 还是 Windows 选用对应命令',
          desc: '<strong>只上传 <code>.pub</code> 公钥</strong>，切勿上传私钥！目标为 Windows 服务器时推荐使用内置「Windows 一键配置脚本」自动处理管理员路径与权限。',
        },
        {
          title: '③ 在表单选中私钥并点「一键授权」',
          path: '认证方式选「SSH 私钥」› 刷新 › 一键授权',
          desc: '选无 <code>.pub</code> 后缀的私钥文件，点「一键授权」放行本机读取（备份用 <code>backup</code>、服务器运维用 <code>ops</code>）。',
          jump: { label: '查看已授权私钥', view: 'security', scroll: 'ssh-keys-list' },
        },
        {
          title: '④ 点击「测试连接」并核对主机指纹',
          path: '表单 › 测试连接 › 确认信任 SHA-256 指纹',
          desc: '首次连接确认服务器 SHA-256 指纹后自动固定，后续若遭遇中间人劫持或指纹变更会自动拦截。',
        },
      ])}

      <table class="manual-tbl">
        <thead><tr><th>对比项</th><th>你的电脑是 macOS</th><th>你的电脑是 Windows</th></tr></thead>
        <tbody>
          <tr><td><strong>打开命令行</strong></td><td>按 <kbd>⌘+空格</kbd> 输入「终端 / Terminal」</td><td>右键「开始菜单」→ 打开「终端」或「PowerShell」</td></tr>
          <tr><td><strong>密钥默认目录</strong></td><td><code>~/.ssh/</code>（如 <code>~/.ssh/id_ed25519_ops</code>）</td><td><code>C:\\Users\\你的用户名\\.ssh\\</code>（<code>$env:USERPROFILE\\.ssh\\</code>）</td></tr>
          <tr><td><strong>上传到 Linux</strong></td><td>${os === 'windows' ? '切到上方「macOS」标签查看终端命令' : '直接用 <code>ssh-copy-id -i ~/.ssh/xxx.pub 用户@IP</code>'}</td><td>使用 PowerShell <code>Get-Content ... | ssh</code> 管道命令一键写入</td></tr>
          <tr><td><strong>上传到 Windows</strong></td><td colspan="2">点表单中的「获取 Windows 一键配置脚本」：直接勾选本机 <code>.pub</code> 公钥生成 PowerShell 脚本，自动写入 <code>administrators_authorized_keys</code> 并修复 <code>icacls</code> 权限</td></tr>
        </tbody>
      </table>

      <div class="manual-callout info">
        <strong>极速录入技巧：</strong>在服务器或任务表单的「主机地址」框直接粘贴 <code>ssh -p 2222 -i ~/.ssh/id_ed25519 ops@192.0.2.10</code>，会自动拆解主机、端口、账号与私钥路径；若误选 <code>.pub</code> 文件会自动帮您切回私钥。
      </div>

      ${renderOsCmdBlock('第 1 步：在本机生成密钥对（连续按 3 次回车，支持运维 ops / 备份 backup 分离）', {
        macos: '# 生成运维专用密钥（用于「服务器」管理）\nssh-keygen -t ed25519 -C "mavltbackup-ops" -f ~/.ssh/id_ed25519_ops\n\n# 如需单独的定时备份密钥（用于「备份任务」）\nssh-keygen -t ed25519 -C "mavltbackup-backup" -f ~/.ssh/id_ed25519_backup',
        windows: '# 生成运维专用密钥（用于「服务器」管理，PowerShell 执行）\nssh-keygen -t ed25519 -C "mavltbackup-ops" -f "$env:USERPROFILE\\.ssh\\id_ed25519_ops"\n\n# 如需单独的定时备份密钥（用于「备份任务」）\nssh-keygen -t ed25519 -C "mavltbackup-backup" -f "$env:USERPROFILE\\.ssh\\id_ed25519_backup"',
        linux: 'ssh-keygen -t ed25519 -C "mavltbackup-ops" -f ~/.ssh/id_ed25519_ops\nssh-keygen -t ed25519 -C "mavltbackup-backup" -f ~/.ssh/id_ed25519_backup',
      }, os)}

      ${renderOsCmdBlock('第 2 步（情形 A）：目标服务器是 Linux — 一键上传 .pub 公钥', {
        macos: '# macOS 推荐：使用 ssh-copy-id（把端口、用户名、IP 换成你的实际值）\nssh-copy-id -p 22 -i ~/.ssh/id_ed25519_ops.pub 用户名@192.0.2.10\n\n# 若系统未装 ssh-copy-id，可用通用管道命令：\ncat ~/.ssh/id_ed25519_ops.pub | ssh -p 22 用户名@192.0.2.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"',
        windows: '# Windows PowerShell（直接复制执行并输入一次服务器密码即可）：\nGet-Content "$env:USERPROFILE\\.ssh\\id_ed25519_ops.pub" | ssh -p 22 用户名@192.0.2.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"',
        linux: 'ssh-copy-id -p 22 -i ~/.ssh/id_ed25519_ops.pub 用户名@192.0.2.10',
      }, os)}

      ${renderOsCmdBlock('第 2 步（情形 B）：目标服务器是 Windows — 查看本机 .pub 公钥并写入目标机', {
        macos: '# 1) 在你的 Mac 打印 .pub 公钥并自动复制到剪贴板：\ncat ~/.ssh/id_ed25519_ops.pub | pbcopy && cat ~/.ssh/id_ed25519_ops.pub\n# 2) 在 MavltBackup 点「获取 Windows 配置脚本」粘贴公钥，再到目标 Windows 管理员 PowerShell 运行即可！',
        windows: '# 1) 在你的 Windows 打印 .pub 公钥并自动复制到剪贴板：\nGet-Content "$env:USERPROFILE\\.ssh\\id_ed25519_ops.pub" | Set-Clipboard; Get-Content "$env:USERPROFILE\\.ssh\\id_ed25519_ops.pub"\n# 2) 在 MavltBackup 点「获取 Windows 配置脚本」一键带入公钥，再到目标 Windows 管理员 PowerShell 运行即可！',
        linux: 'cat ~/.ssh/id_ed25519_ops.pub\n# 复制输出后，在 MavltBackup「获取 Windows 配置脚本」中粘贴并到目标 Windows 管理员 PowerShell 执行。',
      }, os)}

      <div class="manual-callout warn">
        <strong>4 大常见踩坑速避：</strong>
        ① <strong>误选 <code>.pub</code> 当私钥</strong>：表单必须填无后缀的私钥文件；
        ② <strong>Windows 上传公钥命令</strong>：直接用上方 PowerShell <code>Get-Content ... | ssh</code> 管道命令（无需额外工具）；
        ③ <strong>连 Windows 管理员总要输密码</strong>：管理员公钥必须放 <code>C:\\ProgramData\\ssh\\administrators_authorized_keys</code> 且不能带 UTF-8 BOM；
        ④ <strong>提示私钥未授权</strong>：点击表单私钥行旁的「一键授权」按钮即可。
      </div>

      <details class="manual-cmd-fold">
        <summary>核对服务器真实 SHA-256 指纹 & 命令行授权私钥</summary>
        <div class="manual-cmd-fold-body">
          ${renderPlainCmdBlock('在目标 Linux 服务器查看真实 Host Key 指纹', 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub', '目标 Linux')}
          ${renderPlainCmdBlock('在目标 Windows 服务器查看真实 Host Key 指纹（PowerShell）', "Get-ChildItem 'C:\\ProgramData\\ssh\\ssh_host_*_key.pub' | ForEach-Object { ssh-keygen -lf $_.FullName }", '目标 Windows')}
          ${renderOsCmdBlock('本机命令行授权私钥（也可直接在表单里点「一键授权」）', {
            macos: './mavltbackup secret bind-key ~/.ssh/id_ed25519_ops --purpose ops\n./mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup',
            windows: '.\\mavltbackup.exe secret bind-key "$env:USERPROFILE\\.ssh\\id_ed25519_ops" --purpose ops\n.\\mavltbackup.exe secret bind-key "$env:USERPROFILE\\.ssh\\id_ed25519_backup" --purpose backup',
            linux: './mavltbackup secret bind-key ~/.ssh/id_ed25519_ops --purpose ops\n./mavltbackup secret bind-key ~/.ssh/id_ed25519_backup --purpose backup',
          }, os)}
        </div>
      </details>
    `,
  },
  {
    id: 'smtp',
    title: '邮箱告警（SMTP）',
    badge: '最常问',
    summary: '4 步配通邮箱告警，6 大常用邮箱参数一键套用',
    keywords: 'smtp 邮箱 邮件 告警 通知 授权码 qq 163 网易 腾讯 企业邮 阿里 gmail outlook 465 587 tls starttls 535 发件人 收件人 内网',
    actions: [
      { label: '前往邮箱配置', view: 'alerts', scroll: 'email-settings-card' },
    ],
    renderBody: () => `
      ${renderGuideSteps([
        {
          title: '点击下方邮箱「套用」',
          path: '消息通知 › 邮箱配置 › 预设',
          desc: '自动填好服务器地址、端口与加密方式，省去手抄出错。',
          jump: { label: '打开邮箱配置', view: 'alerts', scroll: 'email-settings-card' },
        },
        {
          title: '填写发件邮箱与专用授权码',
          path: '邮箱授权码 / 密码',
          desc: 'QQ / 163 / Gmail <strong>切勿填登录密码</strong>，须填邮箱网页端生成的专用授权码（去空格）。',
        },
        {
          title: '填写收件人并保存配置',
          path: '收件人邮箱 › 保存邮箱配置',
          desc: '收件人可填自己，多个邮箱用逗号分隔；修改后务必先点「保存邮箱配置」。',
        },
        {
          title: '点「发送测试邮件」验收',
          path: '发送测试邮件',
          desc: '收到测试邮件即配置完成，后续备份失败或服务器告警将自动推送。',
        },
      ])}
      <div class="manual-smtp-grid">
        ${SMTP_PROVIDERS.map((p) => `
          <div class="manual-smtp-card">
            <div class="manual-smtp-top">
              <strong>${esc(p.name)}</strong>
              <button type="button" class="btn btn-soft btn-xs" data-action="manual-apply-smtp" data-preset="${esc(p.key)}">一键套用</button>
            </div>
            <div class="manual-smtp-params">
              <code>${esc(p.host)}</code><code>${esc(p.port)}</code><code>${esc(p.sec)}</code>
            </div>
            <div class="manual-smtp-note">${esc(p.auth)}</div>
          </div>
        `).join('')}
      </div>
    `,
  },
  {
    id: 'patrol',
    title: '监控图表与定时巡检',
    badge: '主动防御',
    summary: '4 步开启服务器资源监控、多机对比与攻击异常定时巡检',
    keywords: '服务器 监控 图表 趋势 巡检 攻击 爆破 syn flood 挖矿 反弹shell inode close_wait 端口 异常 离线 冷却 阈值 诊断 allow_diagnostics 权限 隔离',
    actions: [
      { label: '配置定时巡检', view: 'alerts', scroll: 'monitor-settings-card' },
      { label: '前往服务器', view: 'servers' },
    ],
    renderBody: () => `
      ${renderGuideSteps([
        {
          title: '勾选服务器「远程诊断与日志」',
          path: '服务器 › 编辑 › 4 权限与分组',
          desc: '主机默认仅开只读文件访问；开启诊断权限后即可采集 CPU/内存/磁盘/网络趋势图。',
          jump: { label: '去管理服务器', view: 'servers' },
        },
        {
          title: '查看单机图表或「全部对比」',
          path: '服务器 › 单机 / 全部对比',
          desc: '单机可看实时曲线与端口监听，切到「全部对比」一屏排行全部服务器负载。',
        },
        {
          title: '开启后台定时巡检',
          path: '消息通知 › 服务器定时巡检',
          desc: '设置巡检周期与告警冷却（推荐 30 分钟），自动排查爆破登录、异常进程与磁盘告急。',
          jump: { label: '配置定时巡检', view: 'alerts', scroll: 'monitor-settings-card' },
        },
        {
          title: '立即巡检一次验证通知',
          path: '点击「立即巡检一次」',
          desc: '即刻检测所有开启监控的主机，恢复正常时也会自动发送恢复通知。',
        },
      ])}
      <div class="manual-tag-row">
        <span class="inline-badge ok">CPU / 内存 / 磁盘 / 带宽曲线</span>
        <span class="inline-badge ok">多机负载对比排行</span>
        <span class="inline-badge warn">暴力破解 / SYN 洪水识别</span>
        <span class="inline-badge warn">可疑进程 / 磁盘告急 / 失联告警</span>
      </div>
    `,
  },
  {
    id: 'security',
    title: '安全策略与密码救援',
    badge: '应急',
    summary: '二次密码策略、隐私遮罩、一键冻结与忘记密码救援方法',
    keywords: '安全 二次密码 校验 step-up 隐私 遮罩 锁屏 自动锁定 忘记密码 重置 恢复码 应急 暂停 pause-ops lock-all',
    actions: [
      { label: '打开安全中心', view: 'security', scroll: 'sec-section-stepup' },
    ],
    renderBody: (os = 'macos') => `
      <table class="manual-tbl">
        <thead><tr><th>操作分类</th><th>默认策略</th><th>说明</th></tr></thead>
        <tbody>
          <tr><td>上传文件 / 在线编辑 / 改权限</td><td><span class="inline-badge ok">默认免密</span></td><td>高频日常操作顺畅不打断</td></tr>
          <tr><td>删除文件 / 远程执行 / 修改配置</td><td><span class="inline-badge warn">二次密码</span></td><td>可在安全中心按需统一开关</td></tr>
          <tr><td>凭据库 / 信任指纹 / 改密码 / 关防护</td><td><span class="inline-badge err">强制校验</span></td><td>核心防线始终保护</td></tr>
        </tbody>
      </table>
      <div class="manual-callout info">
        <strong>发现异常时的应急止损：</strong>在「安全中心」一键开启「暂停写入与清理」可立即全局冻结所有远端写删与清理操作，重启依然有效。
      </div>
      <details class="manual-cmd-fold" open>
        <summary>忘记管理密码或紧急踢出全部会话命令</summary>
        <div class="manual-cmd-fold-body">
          ${renderOsCmdBlock('忘记管理密码：使用一次性恢复码本地重置', {
            macos: './mavltbackup admin reset-password --method recovery-code',
            windows: '.\\mavltbackup.exe admin reset-password --method recovery-code',
            linux: './mavltbackup admin reset-password --method recovery-code',
          }, os)}
          ${renderOsCmdBlock('紧急锁定全部会话 & 全局冻结高危操作', {
            macos: './mavltbackup admin lock-all && ./mavltbackup admin pause-ops --enable',
            windows: '.\\mavltbackup.exe admin lock-all; .\\mavltbackup.exe admin pause-ops --enable',
            linux: './mavltbackup admin lock-all && ./mavltbackup admin pause-ops --enable',
          }, os)}
        </div>
      </details>
    `,
  },
  {
    id: 'troubleshoot',
    title: '常见报错速查',
    badge: '排障',
    summary: '遇到报错不用慌：对照现象一句话找到原因并直达处理入口',
    keywords: '报错 错误 失败 排查 535 认证 403 权限 指纹 变更 冲突 端口 18790 超时 零匹配 无法连接 跳过 3389',
    actions: [
      { label: '查看本机日志', view: 'logs' },
      { label: '运行安全体检', view: 'security' },
    ],
    renderBody: () => `
      <div class="manual-qa-list">
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>Windows 服务器密码正确却连不上 / 握手超时</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="servers">去改接入方式</button></div>
          <div class="manual-qa-a">目标端口可能是 Windows 远程桌面（3389 或自定义 RDP 端口）而非 OpenSSH 22；请编辑服务器切为「远程桌面直连（免安装）」。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>SMTP 535 / Authentication failed</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="alerts" data-scroll="email-settings-card">去改邮箱</button></div>
          <div class="manual-qa-a">误填登录密码或授权码带空格；换为邮箱网页端生成的专用授权码并填完整邮箱账号。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>主机密钥指纹与已记录不符</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="security">去核对指纹</button></div>
          <div class="manual-qa-a">核实服务器是否重装或更换了 IP，确认无误后在安全中心移除旧指纹再重新测试信任。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>该 SSH 私钥未被授权用于此用途或主机</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="security">去授权私钥</button></div>
          <div class="manual-qa-a">在编辑页或安全中心点「一键授权」；注意备份私钥与运维私钥分开授权，切勿选 <code>.pub</code> 公钥。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>403 未开启写入 / 删除 / 远程执行 / 诊断权限</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="servers">去调权限</button></div>
          <div class="manual-qa-a">在服务器「编辑 → 4 权限与分组」勾选对应开关；「删除」与「远程执行」还须在安全中心打开总开关。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>本次未匹配到任何文件，已跳过清理</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="jobs">去核对任务</button></div>
          <div class="manual-qa-a">点「预览远端文件」检查路径和通配符拼写；跳过清理是为防止空目录误删已有历史备份。</div>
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

export function renderManualView({ topic = 'quickstart', query = '', os = '', focusTopicId = null, liveCtx = null } = {}) {
  const tocEl = document.getElementById('manual-toc-list');
  const listEl = document.getElementById('manual-topics-list');
  const quickEl = document.getElementById('manual-quick-strip');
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

  if (quickEl) {
    quickEl.classList.toggle('hidden', Boolean(q));
    const quickHtml = QUICK_SCENARIOS.map((sc) => `
      <button type="button" class="manual-quick-card" data-action="manual-select-topic" data-topic="${esc(sc.topic)}">
        <div class="manual-quick-top">
          <span class="manual-quick-num">${esc(sc.num)}</span>
          <span class="muted" style="font-size:11.5px">查看步骤 →</span>
        </div>
        <strong>${esc(sc.title)}</strong>
        <span class="muted">${esc(sc.desc)}</span>
      </button>
    `).join('');
    patchStableHtml(quickEl, quickHtml);
    quickEl.querySelectorAll('.manual-quick-card[data-topic]').forEach((btn) => {
      btn.classList.toggle('active', !q && btn.dataset.topic === activeTopic);
    });
  }

  const visible = filterManualTopics(activeTopic, q);

  const tocHtml = [
    ...MANUAL_TOPICS.map((t, idx) => `
      <button type="button" class="manual-toc-btn" data-action="manual-select-topic" data-topic="${esc(t.id)}">
        <span class="manual-toc-btn-l">
          <span class="manual-toc-idx num">${idx + 1}</span>
          <span>${esc(t.title)}</span>
        </span>
        ${t.badge ? `<span class="manual-toc-cnt">${esc(t.badge)}</span>` : ''}
      </button>`),
    `<div class="manual-toc-sep"></div>`,
    `<button type="button" class="manual-toc-btn" data-action="manual-select-topic" data-topic="all">
      <span class="manual-toc-btn-l"><span>全部展开阅读</span></span>
      <span class="manual-toc-cnt num">${MANUAL_TOPICS.length}</span>
    </button>`,
  ].join('');
  patchStableHtml(tocEl, tocHtml);
  tocEl.querySelectorAll('.manual-toc-btn[data-topic]').forEach((btn) => {
    btn.classList.toggle('active', !q && btn.dataset.topic === activeTopic);
  });

  if (!visible.length) {
    patchStableHtml(
      listEl,
      `
      <div class="manual-empty">
        未找到匹配「${esc(q)}」的指引。试试搜索：<code>远程桌面</code>、<code>授权码</code>、<code>私钥</code>、<code>加密</code>、<code>后台上传</code> 或 <code>535</code>。
      </div>`,
    );
    return;
  }

  const showPager = !q && activeTopic !== 'all' && visible.length === 1;
  const nextListHtml = visible.map((t) => {
    const idx = MANUAL_TOPICS.findIndex((item) => item.id === t.id);
    const prev = idx > 0 ? MANUAL_TOPICS[idx - 1] : null;
    const next = idx >= 0 && idx < MANUAL_TOPICS.length - 1 ? MANUAL_TOPICS[idx + 1] : null;
    const pagerHtml = showPager
      ? `
        <footer class="manual-topic-pager">
          <div class="manual-pager-side">
            ${prev ? `<button type="button" class="btn btn-ghost btn-xs" data-action="manual-select-topic" data-topic="${esc(prev.id)}">← 上一篇：${esc(prev.title)}</button>` : '<span class="muted">已是第一篇</span>'}
          </div>
          <span class="manual-pager-mid num">第 ${idx + 1} / ${MANUAL_TOPICS.length} 篇</span>
          <div class="manual-pager-side">
            ${next ? `<button type="button" class="btn btn-ghost btn-xs" data-action="manual-select-topic" data-topic="${esc(next.id)}">下一篇：${esc(next.title)} →</button>` : `<button type="button" class="btn btn-ghost btn-xs" data-action="manual-select-topic" data-topic="all">全部展开阅读 →</button>`}
          </div>
        </footer>`
      : '';
    const badgeTone = t.badge === '应急' || t.badge === '排障' ? 'warn' : (t.badge === '必看' || t.badge === '核心' ? 'run' : 'neutral');
    return `
    <article class="manual-topic-card ${focusTopicId === t.id ? 'is-focus' : ''}" id="manual-topic-${esc(t.id)}">
      <div class="manual-topic-head">
        <div class="manual-topic-head-l">
          <h3>${esc(t.title)}${t.badge ? `<span class="inline-badge ${badgeTone}">${esc(t.badge)}</span>` : ''}</h3>
          <small>${esc(t.summary)}</small>
        </div>
        <div class="manual-topic-actions">
          ${(t.actions || []).map((a) => `
            <button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="${esc(a.view)}"${a.scroll ? ` data-scroll="${esc(a.scroll)}"` : ''}>${esc(a.label)} →</button>
          `).join('')}
        </div>
      </div>
      <div class="manual-topic-body">${t.renderBody(activeOs, liveCtx)}</div>
      ${pagerHtml}
    </article>
  `;
  }).join('');
  patchStableHtml(listEl, nextListHtml);
}
