/**
 * Built-in Interactive Operation Manual (操作手册)
 * Focuses strictly on non-obvious workflows, configuration pitfalls, security boundaries,
 * and troubleshooting — never pads obvious self-explanatory buttons.
 */
import { esc } from '../lib/escape.js';

const SMTP_PROVIDERS = [
  {
    key: 'qq',
    name: 'QQ 邮箱',
    host: 'smtp.qq.com',
    port: '465',
    sec: 'TLS / SSL',
    note: '网页登录 QQ 邮箱 → 设置 → 账号 → 开启「POP3/SMTP 服务」→ 短信验证获取 16 位授权码（绝不能填 QQ 登录密码）。',
  },
  {
    key: '163',
    name: '网易 163 / 126 邮箱',
    host: 'smtp.163.com',
    port: '465',
    sec: 'TLS / SSL',
    note: '网页版 → 设置 → POP3/SMTP/IMAP → 开启「IMAP/SMTP 服务」→ 新增客户端授权密码（126 邮箱把主机改为 smtp.126.com）。',
  },
  {
    key: 'exmail',
    name: '腾讯企业邮 / 企业微信',
    host: 'smtp.exmail.qq.com',
    port: '465',
    sec: 'TLS / SSL',
    note: '开启安全登录或微信绑定后，在邮箱「设置 → 邮箱绑定/客户端专用密码」中生成专用密码填入。',
  },
  {
    key: 'aliyun',
    name: '阿里企业邮箱',
    host: 'smtp.qiye.aliyun.com',
    port: '465',
    sec: 'TLS / SSL',
    note: '使用完整企业邮箱地址与邮箱密码（若管理员启用三方安全密码，则填客户端专用密码）。',
  },
  {
    key: 'gmail',
    name: 'Gmail',
    host: 'smtp.gmail.com',
    port: '465',
    sec: 'TLS / SSL',
    note: 'Google 账号 → 安全性 → 先开启「两步验证」→ 生成 16 位「应用专用密码 (App Password)」，粘贴时去掉空格。',
  },
  {
    key: 'outlook',
    name: 'Outlook / Microsoft 365',
    host: 'smtp.office365.com',
    port: '587',
    sec: 'STARTTLS',
    note: '使用 587 端口 + STARTTLS；企业租户需确认已在 Exchange 后台开启该账号的 Authenticated SMTP。',
  },
];

export const MANUAL_TOPICS = [
  {
    id: 'smtp',
    title: '邮箱告警（SMTP）怎么配',
    badge: '最常问',
    summary: '6 大常见邮箱参数一键套用、授权码获取路径与避坑要点',
    keywords: 'smtp 邮箱 邮件 告警 通知 授权码 qq 163 网易 腾讯 企业邮 阿里 gmail outlook 465 587 tls starttls 535 发件人 收件人 内网',
    actions: [
      { label: '前往邮箱配置', view: 'alerts', scroll: 'email-settings-card' },
    ],
    renderBody: () => `
      <div class="manual-callout warn">
        <strong>90% 发信失败的唯一原因：</strong>QQ、163、Gmail 等公共邮箱<strong>不能填邮箱登录密码</strong>，必须在网页版邮箱开启 SMTP 服务并生成<strong>专用授权码</strong>，粘贴时注意不要带前后空格。
      </div>
      <div class="manual-smtp-grid">
        ${SMTP_PROVIDERS.map((p) => `
          <div class="manual-smtp-card">
            <div class="manual-smtp-top">
              <strong>${esc(p.name)}</strong>
              <button type="button" class="btn btn-soft btn-xs" data-action="manual-apply-smtp" data-preset="${esc(p.key)}">套用并前往配置</button>
            </div>
            <div class="manual-smtp-params">
              <code>${esc(p.host)}</code>
              <code>端口 ${esc(p.port)}</code>
              <code>${esc(p.sec)}</code>
            </div>
            <div class="manual-smtp-note">${esc(p.note)}</div>
          </div>
        `).join('')}
      </div>
      <ol class="manual-steps">
        <li><strong>发件人地址建议留空</strong>：默认直接复用「发件邮箱账号」。QQ / 163 / Gmail 均强制发件人与登录账号一致，乱填会被拒信。</li>
        <li><strong>收件人邮箱可以填自己</strong>：允许自己发给自己，多个收件人用英文逗号 <code>,</code> 或换行隔开。</li>
        <li><strong>「允许内网 SMTP」不要乱勾</strong>：公网邮箱保持关闭；仅在使用公司内网自建中继（如 <code>192.168.x.x</code> 或 25 明文端口）时才勾选。</li>
        <li><strong>先保存再测试</strong>：开启顶部「启用邮箱通知」→ 点<strong>「保存邮箱配置」</strong>→ 再点<strong>「发送测试邮件」</strong>（首次未收到请顺手看一眼垃圾箱）。</li>
      </ol>
      <div class="manual-callout info">
        <strong>密钥安全：</strong>授权码保存后会加密写入本机钥匙串或 AES-256 加密库，绝不明文落盘；日后调整告警开关时，授权码留空即沿用已存密钥。
      </div>
    `,
  },
  {
    id: 'quickstart',
    title: '首次上手与开机自启',
    badge: '必看',
    summary: '运行原理、网页一键开启开机自启与恢复码保管',
    keywords: '新手 快速上手 开机自启 launchd systemd 计划任务 启动 恢复码 密码 后台 关浏览器 数据目录 配置文件',
    actions: [
      { label: '去开启开机自启', view: 'security', scroll: 'opt-autostart-enabled' },
      { label: '去新建备份任务', view: 'jobs' },
    ],
    renderBody: () => `
      <div class="manual-callout info">
        <strong>一句话理解运行原理：</strong>MavltBackup 跑在你<strong>自己电脑</strong>上（不需要在远端服务器装任何 Agent），到点自动连上服务器拉回备份并清理过期旧档。<strong>关闭浏览器或电脑锁屏不会中断后台备份与大文件上传。</strong>
      </div>
      <div class="manual-grid2">
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>网页一键开启开机自启</strong><span class="inline-badge ok">推荐</span></div>
          <p>打开 <strong>安全中心 → 本机服务与存储 → 开机自动启动</strong> 即可切换。macOS 写入用户级 <code>LaunchAgents</code>、Linux 维护 <code>systemd --user</code>、Windows 注册登录计划任务——<strong>切换不会杀掉或重复启动当前守护进程</strong>，下次开机自动生效。</p>
        </div>
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>一次性恢复码务必离线保存</strong><span class="inline-badge warn">关键</span></div>
          <p>首次初始化管理密码时生成的 <code>MVB-ADMIN-RK1-...</code> 恢复码<strong>只显示一次</strong>。如果忘记管理密码，只有凭此恢复码才能在终端离线重置；建议立刻记入密码管理器。</p>
        </div>
      </div>
      <div class="manual-cmd-list">
        ${renderCmdBlock('命令行查看 / 安装 / 卸载系统自启服务（macOS / Linux / Windows 通用）', 'mavltbackup service status\nmavltbackup service install')}
      </div>
    `,
  },
  {
    id: 'ssh',
    title: 'SSH 私钥、指纹与跳板机',
    badge: '连接避坑',
    summary: '为什么备份与运维要分开私钥、为何需绑定允许主机及指纹变更处理',
    keywords: 'ssh 私钥 公钥 密钥 绑定 授权 指纹 known_hosts strict 跳板机 堡垒机 jump host ed25519 ssh-keygen ssh-copy-id 粘贴',
    actions: [
      { label: '管理 SSH 私钥与指纹', view: 'security', scroll: 'sec-ssh-keys-list' },
    ],
    renderBody: () => `
      <div class="manual-callout info">
        <strong>快捷粘贴：</strong>在任务或服务器表单的「服务器」栏直接粘贴类似 <code>ssh -p 2222 -i ~/.ssh/id_ed25519 ops@192.0.2.10</code> 的命令，系统会自动拆分地址、端口、账号与密钥路径（绝不会提取明文密码）。
      </div>
      <div class="manual-grid2">
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>为什么必须「显式授权私钥」？</strong></div>
          <p>MavltBackup <strong>绝不会擅自读取你电脑 <code>~/.ssh</code> 里的其他私钥</strong>。必须在 <strong>安全中心 → SSH 私钥</strong> 明确指定每把私钥的用途（<code>backup</code> 或 <code>ops</code>）与允许连接的 <code>IP:端口</code>，且两类凭据严格隔离不能混用。</p>
        </div>
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>主机指纹 &amp; 跳板机独立校验</strong></div>
          <p>默认采用 <code>strict</code> 严格指纹校验。首次点「测试连接」核对 SHA-256 指纹并确认后即写入本机 <code>known_hosts</code>；开启「经跳板机中转」时，<strong>跳板机和目标机各自独立校验指纹与私钥白名单</strong>。</p>
        </div>
      </div>
      <div class="manual-cmd-list">
        ${renderCmdBlock('macOS / Linux：生成备份专用密钥并部署公钥到服务器', 'ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_backup\nssh-copy-id -i ~/.ssh/id_ed25519_backup.pub 用户名@服务器IP')}
        ${renderCmdBlock('目标服务器上查看真实 SSH 指纹用于核对', 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub')}
      </div>
    `,
  },
  {
    id: 'backup',
    title: '备份模式、前置脚本与本地加密',
    badge: '核心配置',
    summary: '4 种拉取模式选型、多租户按子目录保底、pre_exec 安全边界与加密离线解密',
    keywords: '备份 模式 最新 多租户 子目录 latest_per_subdir exclude_subdirs pre_exec 前置脚本 加密 aes mvbenc 恢复密钥 decrypt drill 演练 保留 清理 回收区 零匹配',
    actions: [
      { label: '去配置备份任务', view: 'jobs' },
      { label: '远端执行开关', view: 'security', scroll: 'opt-allow-remote-exec' },
    ],
    renderBody: () => `
      <div class="manual-grid2">
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>4 种抓取模式怎么选</strong></div>
          <p><strong>最新 N 份</strong>：数据库每日定时导出目录（配 <code>*.sql.gz</code> + 最新 1 份）；<br/><strong>整目录 / 多租户</strong>：开启「每子目录取最新 N 份」可一次管理几十个租户目录，配合「排除子目录」跳过 <code>tmp, archive</code>；<br/><strong>通配批量 / 单文件</strong>：拉取同批次多包或固定单文件。</p>
        </div>
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>保留策略与零匹配防误删</strong></div>
          <p><strong>保留天数 + 最小保底份数</strong>双重保护；多租户模式下「最小保底份数」会<strong>按每个子目录分别生效</strong>。若某次抓取意外匹配到 0 个文件，系统<strong>强制跳过本次清理</strong>，避免清空旧备份；过期文件默认先移入回收区 <code>.mavltbackup-trash</code>。</p>
        </div>
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>抓取前脚本（pre_exec）为何默认关？</strong></div>
          <p>默认只做只读 SFTP 拉取（最推荐服务器自身 cron 导出）。若需抓取前触发远端脚本（如逐目录跑 <code>backup.sh</code>），须先在 <strong>安全中心 → 远端权限</strong> 打开「允许远程执行」，建议先用「仅手动抓取时」测试再切定时。</p>
        </div>
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>本地 AES-256-GCM 加密注意项</strong></div>
          <p>全程内存流式加密落盘 <code>.mvbenc</code>（零明文落盘），使用与管理密码<strong>完全独立</strong>的恢复密钥（<code>MVB-RK1-...</code>）。<strong>务必离线备份该密钥</strong>——丢失后无人能解密历史备份。</p>
        </div>
      </div>
      <div class="manual-cmd-list">
        ${renderCmdBlock('生成独立备份恢复密钥 / 隔离恢复演练 / 任意电脑离线解密', 'mavltbackup backup-key generate --name db-backup-key\nmavltbackup drill <任务ID>\nmavltbackup decrypt ./backup.sql.gz.mvbenc -o ./restored/backup.sql.gz')}
      </div>
    `,
  },
  {
    id: 'files',
    title: '后台大文件上传与终端模式',
    badge: '提效必备',
    summary: '关浏览器继续传 + 速率/ETA、57 条内置命令与 Tab 补全、rm * 弹窗放行规则',
    keywords: '文件 上传 后台 后台上传 大文件上传 关闭浏览器 速度 kb mb eta 预计时间 上限 max_upload_mb 终端 terminal tab 补全 全屏 管道 命令 帮助 rm 通配符 拦截 放行 永久关闭',
    actions: [
      { label: '打开文件管理', view: 'files' },
      { label: '调整单文件上传上限', view: 'security', scroll: 'opt-max-upload-mb' },
    ],
    renderBody: () => `
      <div class="manual-callout ok">
        <strong>后台大文件上传（关闭浏览器也能继续传）：</strong>默认单文件上限为 <code>0</code>（无限制）且免输二次密码。文件提交至本机守护进程（约 1–2 秒）后即转入独立后台 SFTP 队列——<strong>此时关闭/刷新网页或锁屏都不会中断远端上传</strong>，右下角实时显示进度、速率（KB/s · MB/s）和预计剩余时间（ETA）；点击「取消」会立即清理远端临时文件。
      </div>
      <div class="manual-grid2">
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>内置 57 条命令 vs <code>!</code> 原生 Shell</strong></div>
          <p>按 <kbd>Ctrl+\`</kbd> 切到终端模式，按 <kbd>Ctrl+Shift+F</kbd> 全屏，按 <kbd>F1</kbd> 看完整命令手册与 10 套实战组合。内置 SFTP / 诊断命令（<code>ls / cd / tail / grep / find / chmod / tar / jps / bigfiles / ssl</code> 等）支持 <kbd>Tab</kbd> 多级路径/参数补全与管道；输入 <code>! 命令</code> 透传原生 Shell 需开启主机和全局远程执行权限。</p>
        </div>
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>高危 <code>rm *</code> / <code>rm -rf .</code> 拦截机制</strong></div>
          <p>默认拦截通配符与相对路径批量删除，防止手滑误清整个目录。被拦截时会<strong>自动弹窗要求输入管理密码</strong>：输密码即可单次放行，也可勾选弹窗中的<strong>「同时永久关闭该限制」</strong>。<strong>根目录 <code>rm -rf /</code> 与 <code>/etc/*</code> 等关键系统路径永久硬拦截</strong>。</p>
        </div>
      </div>
      <div class="manual-cmd-list">
        ${renderCmdBlock('文件终端高频实用组合（直接在终端模式输入）', 'cd /var/log && ls -lt\ncat app.log | grep -i error | head -n 30\nbigfiles /srv 100M')}
      </div>
    `,
  },
  {
    id: 'patrol',
    title: '服务器监控与定时防攻击巡检',
    badge: '主动防御',
    summary: '单机最小权限、开启巡检前置条件、攻击检测项与冷却防轰炸',
    keywords: '服务器 监控 巡检 攻击 爆破 syn flood 挖矿 反弹shell 异常 离线 冷却 阈值 诊断 allow_diagnostics 权限 隔离',
    actions: [
      { label: '去配置定时巡检', view: 'alerts', scroll: 'monitor-settings-card' },
      { label: '去管理托管服务器', view: 'servers' },
    ],
    renderBody: () => `
      <div class="manual-callout warn">
        <strong>开启巡检前最容易漏的一步：</strong>新增托管服务器默认<strong>全部权限关闭（纯只读 SFTP）</strong>。必须先在「服务器」页面编辑目标主机并勾选 <strong>「诊断与日志」</strong>，定时巡检和实时监控图表才会采集该主机。
      </div>
      <ol class="manual-steps">
        <li><strong>备份任务与运维主机严格隔离</strong>：备份任务绝不会自动变成运维主机；需要监控或管文件请在「服务器」页单独添加，推荐配置独立的运维账号/密钥。</li>
        <li><strong>巡检自动监测哪些风险</strong>：24h / 单 IP / 单周期突增 SSH 爆破、SYN 半连接洪水、单 IP 异常并发连接、可疑挖矿或反弹 Shell 进程、主机指纹突变（疑似中间人）、CPU / 内存 / 磁盘越界、systemd 服务失败、主机失联。</li>
        <li><strong>冷却时间怎么设（推荐 30 分钟）</strong>：同一台主机的同类告警在冷却期内不会重复发邮件刷屏；一旦出现<strong>新类型攻击</strong>或<strong>恢复正常</strong>会立刻发送通知，不受冷却限制。</li>
        <li><strong>允许路径白名单</strong>：如果开启了某台主机的「文件写入」，强烈建议同时填写 <code>allowed_paths</code>（如 <code>/srv/apps, /var/log</code>），把文件管理器严格限制在业务目录内。</li>
      </ol>
    `,
  },
  {
    id: 'security',
    title: '安全策略、二次校验与忘记密码救援',
    badge: '安全边界',
    summary: '5 项统一二次校验开关搭配、锁屏行为与离线重置管理密码',
    keywords: '安全 二次密码 校验 step-up 隐私 遮罩 锁屏 自动锁定 忘记密码 重置 恢复码 应急 暂停 pause-ops lock-all',
    actions: [
      { label: '打开安全中心', view: 'security', scroll: 'sec-stepup-badge' },
    ],
    renderBody: () => `
      <div class="manual-grid2">
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>二次密码校验怎么配最顺手？</strong></div>
          <p><strong>安全中心 → 二次密码校验与高危命令拦截</strong> 统一管理 5 类开关：<strong>上传文件与编辑/改权限默认免密</strong>，删除、远程执行和配置修改默认校验。注意：凭据库、信任主机指纹、改管理密码以及关闭防护项本身始终要求密码确认。</p>
        </div>
        <div class="manual-mini-card">
          <div class="manual-mini-head"><strong>应急一键止损（重启后仍生效）</strong></div>
          <p>怀疑账号异常或需要临时冻结所有危险动作时，点击安全中心的<strong>「暂停清理和运维写入」</strong>——立即全局拦截过期清理和远端写入/删除，且<strong>重启守护进程仍保持冻结</strong>，直到人工密码解除。</p>
        </div>
      </div>
      <div class="manual-cmd-list">
        ${renderCmdBlock('忘记管理密码：使用一次性恢复码本地重置（需本机终端）', 'mavltbackup admin reset-password --method recovery-code')}
        ${renderCmdBlock('紧急踢出全部网页会话 / 命令行切换紧急冻结', 'mavltbackup admin lock-all\nmavltbackup admin pause-ops --enable')}
      </div>
    `,
  },
  {
    id: 'troubleshoot',
    title: '高频报错排查速查',
    badge: '排障',
    summary: '遇到红字提示直接对照原因与一步解决方案',
    keywords: '报错 错误 失败 排查 535 认证 403 权限 指纹 变更 冲突 端口 18790 超时 零匹配 无法连接 跳过',
    actions: [
      { label: '查看本机日志', view: 'logs' },
      { label: '运行安全体检', view: 'security' },
    ],
    renderBody: () => `
      <div class="manual-qa-list">
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>SMTP 报错 535 / Authentication failed / Login fail</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="alerts" data-scroll="email-settings-card">去检查邮箱</button></div>
          <div class="manual-qa-a">把「邮箱登录密码」当成授权码填了，或复制授权码时带了空格。请按本手册「邮箱告警」章节重新生成专用授权码粘贴，并确认发件账号填的是完整邮箱地址。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>提示「外部 SMTP 通知必须使用 TLS 或 STARTTLS 加密」</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="alerts" data-scroll="email-settings-card">去修改</button></div>
          <div class="manual-qa-a">公网邮箱请将传输加密改为 <code>TLS (465)</code> 或 <code>STARTTLS (587)</code>；仅公司内网自建中继才勾选「允许内网 SMTP」。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>提示「主机密钥指纹与已固定记录不符」</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="security">去核对指纹</button></div>
          <div class="manual-qa-a">常见于服务器重装系统、更换弹性 IP 或轮换 SSH 密钥（也需排除中间人攻击）。在服务器执行 <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> 核对无误后，到安全中心移除旧指纹再重新信任。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>提示「该 SSH 私钥未被授权用于此用途或主机」</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="security">去授权私钥</button></div>
          <div class="manual-qa-a">检查三点：① 是否在安全中心绑定了该私钥；② 用途是否匹配（<code>backup</code> 只能给备份任务，<code>ops</code> 只能给运维主机）；③ 允许主机列表是否包含了当前的 <code>IP:端口</code>（含跳板机）。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>403 提示「未开启删除 / 写入 / 远程执行 / 诊断权限」</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="servers">去改主机权限</button></div>
          <div class="manual-qa-a">编辑对应服务器勾选单机能力开关；若是「删除」或「远程执行」，还必须同时在 <strong>安全中心 → 远端权限</strong> 打开全局总锁。</div>
        </div>
        <div class="manual-qa-item">
          <div class="manual-qa-q"><span>备份提示「本次未匹配到任何文件，已跳过清理」</span><button type="button" class="btn btn-ghost btn-xs" data-action="manual-jump" data-view="jobs">去核对任务</button></div>
          <div class="manual-qa-a">检查远端目录路径、通配符 <code>pattern</code>（在任务详情点「预览远端文件」最直观），或确认文件刚写入是否未满「最小文件龄」等待时间。跳过清理是有意保护，防止空目录把旧备份全删掉。</div>
        </div>
      </div>
    `,
  },
];

function renderCmdBlock(label, cmd) {
  return `
    <div class="manual-cmd-item">
      <div class="manual-cmd-bar">
        <span>${esc(label)}</span>
        <button type="button" class="btn btn-ghost btn-xs" data-action="manual-copy-cmd" data-cmd="${esc(cmd)}">复制</button>
      </div>
      <pre class="manual-cmd-pre">${esc(cmd)}</pre>
    </div>`;
}

export function getManualTopicById(id) {
  return MANUAL_TOPICS.find((t) => t.id === id) || null;
}

export function filterManualTopics(topicId, query) {
  const q = String(query || '').trim().toLowerCase();
  return MANUAL_TOPICS.filter((t) => {
    if (!q && topicId && topicId !== 'all' && t.id !== topicId) return false;
    if (!q) return true;
    const bodyText = t.renderBody().replace(/<[^>]+>/g, ' ');
    const hay = `${t.title} ${t.summary} ${t.keywords} ${bodyText}`.toLowerCase();
    return q.split(/\s+/).every((part) => hay.includes(part));
  });
}

export function renderManualView({ topic = 'all', query = '', focusTopicId = null } = {}) {
  const tocEl = document.getElementById('manual-toc-list');
  const listEl = document.getElementById('manual-topics-list');
  const searchEl = document.getElementById('manual-search');
  const clearBtn = document.getElementById('manual-search-clear');
  if (!tocEl || !listEl) return;

  const activeTopic = topic || 'all';
  const q = (query || '').trim();
  if (searchEl && searchEl.value !== (query || '')) {
    searchEl.value = query || '';
  }
  clearBtn?.classList.toggle('hidden', !q);

  const visible = filterManualTopics(activeTopic, q);

  tocEl.innerHTML = [
    `<button type="button" class="manual-toc-btn ${activeTopic === 'all' && !q ? 'active' : ''}" data-action="manual-select-topic" data-topic="all">
      <span class="manual-toc-btn-l"><span>全部核心专题</span></span>
      <span class="manual-toc-cnt num">${MANUAL_TOPICS.length}</span>
    </button>`,
    ...MANUAL_TOPICS.map((t) => `
      <button type="button" class="manual-toc-btn ${activeTopic === t.id && !q ? 'active' : ''}" data-action="manual-select-topic" data-topic="${esc(t.id)}">
        <span class="manual-toc-btn-l"><span>${esc(t.title)}</span></span>
        ${t.badge ? `<span class="manual-toc-cnt">${esc(t.badge)}</span>` : ''}
      </button>`),
  ].join('');

  if (!visible.length) {
    listEl.innerHTML = `
      <div class="manual-empty">
        未找到匹配「${esc(q)}」的操作指引。试试搜索：<code>授权码</code>、<code>私钥</code>、<code>加密</code>、<code>后台上传</code>、<code>巡检</code> 或 <code>535</code>。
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
      <div class="manual-topic-body">${t.renderBody()}</div>
    </article>
  `).join('');
}
