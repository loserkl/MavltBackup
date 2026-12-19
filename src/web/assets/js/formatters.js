/**
 * Pure Presentation Formatters, Icons, Scenario Templates & Guided Tour Content
 */
export const VIEW_TITLES = {
  jobs: '备份任务',
  overview: '运行统计',
  runs: '抓取记录',
  transfers: '已备份文件',
  security: '密码与安全',
  alerts: '消息提醒',
  logs: '运行日志',
};

const WEEKDAYS = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];

export const ICONS = {
  server: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="4" width="18" height="6" rx="1.6"/><rect x="3" y="14" width="18" height="6" rx="1.6"/><circle cx="7" cy="7" r="0.8" fill="currentColor"/><circle cx="7" cy="17" r="0.8" fill="currentColor"/></svg>',
  cloud: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>',
  key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="8" cy="15" r="4"/><path d="m11 12 9-9"/><path d="m17 6 3 3"/></svg>',
  folder: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>',
  recycle: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>',
  clock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
  terminal: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
};

export const TEMPLATES = [
  {
    key: 'multi-tenant',
    name: '多租户分目录数据库备份',
    desc: '每个子目录只抓最新 1 份 .sql.gz（如 /home/data/backup），过滤脚本与日志',
    sched_mode: 'custom_cron', raw_cron: '0 1,13 * * *',
    source_mode: 'directory', remote_path: '/home/data/backup', pattern: '*.sql.gz',
    latest_count: 1, latest_per_subdir: 1, max_age_days: 3,
    keep_days: 14, min_keep_count: 16,
  },
  {
    key: 'mysql',
    name: 'MySQL / MariaDB 每日备份',
    desc: '每天凌晨抓最新 1 份 .sql.gz，防抓残缺并保留 14 天',
    sched_mode: 'daily', sched_hour: '3', sched_min: '30',
    source_mode: 'latest', remote_path: '/var/backups/mysql', pattern: '*.sql.gz', latest_count: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'postgres',
    name: 'PostgreSQL 数据库归档',
    desc: '抓取最新 .dump / .sql.gz 备份并自动核对完整性',
    sched_mode: 'daily', sched_hour: '3', sched_min: '0',
    source_mode: 'latest', remote_path: '/var/backups/postgres', pattern: '*.dump', latest_count: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'site',
    name: '网站源码与上传目录',
    desc: '整目录增量抓取，已下载未变化的文件自动跳过',
    sched_mode: 'daily', sched_hour: '4', sched_min: '0',
    source_mode: 'directory', remote_path: '/var/www/backups', pattern: '', latest_count: 1,
    keep_days: 7, min_keep_count: 2,
  },
  {
    key: 'logs',
    name: 'Nginx / 应用日志归档包',
    desc: '每 6 小时批量抓回已打包日志，自动留存 30 天',
    sched_mode: 'interval', sched_interval: '6h',
    source_mode: 'glob', remote_path: '/var/log/archives', pattern: '*.tar.gz', latest_count: 1,
    keep_days: 30, min_keep_count: 3,
  },
  {
    key: 'docker',
    name: 'Docker 数据卷快照',
    desc: '每周日凌晨抓回整卷归档包，适合低频冷备',
    sched_mode: 'weekly', sched_weekday: '0', sched_hour: '2', sched_min: '0',
    source_mode: 'latest', remote_path: '/srv/docker-backups', pattern: '*.tar.gz', latest_count: 1,
    keep_days: 60, min_keep_count: 3,
  },
  {
    key: 'config',
    name: '核心单文件配置备份',
    desc: '固定抓取单个重要归档或配置文件，保留 90 天',
    sched_mode: 'daily', sched_hour: '2', sched_min: '30',
    source_mode: 'single_file', remote_path: '/etc/backup-bundle.tar.gz', pattern: '', latest_count: 1,
    keep_days: 90, min_keep_count: 5,
  },
];

export const TOUR_STEPS = [
  {
    title: '欢迎使用 MavltBackup',
    desc: '专门用来自动从服务器抓回备份文件。配置好一次后后台静默运行，不用再手动登服务器、敲命令或担心忘备份。',
    art: `
      <div class="art-grid">
        <div class="art-col"><div class="art-blk">官网数据库</div><div class="art-blk amber">每天 03:30</div><div class="art-blk">完整性核对</div></div>
        <div class="art-col"><div class="art-blk">网站目录</div><div class="art-blk amber">每天 04:00</div><div class="art-blk">按日期归档</div></div>
        <div class="art-col"><div class="art-blk">日志压缩包</div><div class="art-blk amber">每 6 小时</div><div class="art-blk">断网续传</div></div>
      </div>`,
  },
  {
    title: '不会写命令？直接套模板',
    desc: '在「常用模板」里挑一个接近的场景（如 MySQL、网站目录、日志包），填好服务器 IP、账号密码，再点一下选好本机文件夹就能跑。',
    art: `
      <div class="art-blk white" style="width:270px">
        <div style="font-size:13px;font-weight:700;margin-bottom:4px">MySQL 每日备份</div>
        <div class="art-sub">每天 03:30 · 只抓最新 1 份 · 留 14 天</div>
        <div style="text-align:right"><span class="art-mini-cta">✓ 一键套用</span></div>
      </div>`,
  },
  {
    title: '自动清理旧备份，绝不占满硬盘',
    desc: '自由设定保留 7 天、14 天、30 天或任意天数；系统还会保留最近几份保底，且只有在抓取成功时才清理过期旧文件。',
    art: `
      <div class="art-grid">
        <div class="art-col"><div class="art-blk">今天备份</div><div class="art-blk amber">保底保留</div></div>
        <div class="art-col"><div class="art-blk">7 天前备份</div><div class="art-blk amber">保留期内</div></div>
        <div class="art-col"><div class="art-blk">超期旧备份</div><div class="art-blk dashed">自动释放</div></div>
      </div>`,
  },
  {
    title: '可视下拉与原生选目录，零技术门槛',
    desc: '时间、密码和保存目录全部可视化操作：点「选择文件夹」直唤访达，密码自动加密进钥匙串，保存前可一键测试连接。',
    art: `
      <div class="art-blk white" style="width:280px">
        <div class="art-sub" style="margin-bottom:5px">抓取周期</div>
        <div style="border:1.5px solid var(--indigo);border-radius:7px;padding:6px 10px;font-size:12px;display:flex;justify-content:space-between">
          <span>每天 03:30</span><span style="color:var(--indigo-text)">▾</span>
        </div>
        <div style="margin-top:6px;border:1px solid var(--line-2);border-radius:7px;padding:6px 10px;font-size:11.5px;background:var(--bg-subtle)">
          <div>每天定时</div>
          <div style="color:var(--indigo-text);font-weight:600;margin-top:3px">每周定时 · 每隔几小时</div>
        </div>
      </div>`,
  },
];

export function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function pad2(v) { return String(v).padStart(2, '0'); }

export function fmtBytes(b) {
  const n = Number(b || 0);
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(2) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

export function fmtTime(iso) {
  if (!iso) return '尚未执行';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
}

export function fmtUnix(sec) { return sec ? fmtTime(new Date(sec * 1000).toISOString()) : '—'; }

export function fmtDuration(ms) {
  const n = Number(ms || 0);
  if (n < 1000) return `${n}ms`;
  if (n < 60000) return `${(n / 1000).toFixed(1)}s`;
  return `${Math.floor(n / 60000)}m ${Math.round((n % 60000) / 1000)}s`;
}

export function humanSchedule(sched) {
  if (!sched) return '未设置';
  if (sched.every) {
    const m = String(sched.every).trim().match(/^(\d+)\s*([smhd])$/i);
    if (m) {
      const n = Number(m[1]), u = m[2].toLowerCase();
      if (u === 'm') return `每 ${n} 分钟`;
      if (u === 'h') return n === 1 ? '每小时' : `每 ${n} 小时`;
      if (u === 'd') return n === 1 ? '每天一次' : `每 ${n} 天`;
      if (u === 's') return `每 ${n} 秒`;
    }
    return `每隔 ${sched.every}`;
  }
  if (sched.cron) {
    const parts = String(sched.cron).trim().split(/\s+/);
    const f = parts.length === 6 ? parts.slice(1) : parts;
    if (f.length === 5) {
      const [min, hour, dom, mon, dow] = f;
      if (/^\d+$/.test(min) && /^\d+$/.test(hour) && dom === '*' && mon === '*' && dow === '*') return `每天 ${pad2(hour)}:${pad2(min)}`;
      if (/^\d+$/.test(min) && /^\d+(,\d+)+$/.test(hour) && dom === '*' && mon === '*' && dow === '*') {
        return `每天 ${hour.split(',').map((h) => `${pad2(h)}:${pad2(min)}`).join(' / ')}`;
      }
      if (/^\d+$/.test(min) && /^\d+$/.test(hour) && dom === '*' && mon === '*' && /^[0-7]$/.test(dow)) return `每${WEEKDAYS[Number(dow) % 7]} ${pad2(hour)}:${pad2(min)}`;
      if (min === '0' && /^\*\/(\d+)$/.test(hour) && dom === '*' && mon === '*' && dow === '*') return `每 ${hour.slice(2)} 小时`;
      if (/^\*\/(\d+)$/.test(min) && hour === '*' && dom === '*' && mon === '*' && dow === '*') return `每 ${min.slice(2)} 分钟`;
    }
    return `计划 ${sched.cron}`;
  }
  return '未设置';
}

export const humanTrigger = (t) => ({ scheduled: '定时自动', manual: '手动点击', catch_up: '开机补抓', api: '手动点击' }[t] || t);
export const humanPolicy = (p) => ({ tofu: '首次自动信任', strict: '严格指纹校验', accept_any: '不校验指纹' }[p || 'tofu'] || (p || 'tofu'));
export const modeText = (m) => ({ latest: '只抓最新', glob: '按名批量', single_file: '单个文件', directory: '整个目录' }[m] || m);
export const authText = (a) => ({ private_key: '私钥文件', password: '账号密码', key_then_password: '私钥/密码' }[a] || a);
export const hookKindText = (k) => ({ feishu: '飞书机器人', dingtalk: '钉钉机器人', wecom: '企业微信机器人', generic: '自定义 Webhook' }[k] || k);

export function humanizeError(raw) {
  const l = String(raw || '').toLowerCase();
  if (l.includes('refused')) return '服务器拒绝了连接：请检查 IP 地址、SSH 端口和服务器防火墙。';
  if (l.includes('timeout') || l.includes('timed out')) return '连接服务器超时：请检查网络、VPN 或服务器防火墙设置。';
  if (l.includes('authentication') || l.includes('permission denied') || l.includes('publickey') || l.includes('password')) {
    return '登录验证未通过：请核对账号、密码或私钥是否与服务器匹配。';
  }
  if (l.includes('host key') || l.includes('fingerprint') || l.includes('mitm')) {
    return '服务器指纹未登记或已变化：可到「密码与安全」中移除旧记录后重试。';
  }
  if (l.includes('no such file') || l.includes('not found') || l.includes('does not exist')) {
    return '服务器上找不到该目录或文件：请核对路径拼写。';
  }
  if (l.includes('private key') || l.includes('passphrase') || l.includes('pem')) {
    return '无法读取私钥文件：请检查私钥路径或保护密码。';
  }
  if (l.includes('安全策略已拦截') || l.includes('security policy')) {
    return String(raw || '').replace(/^security policy blocked:\s*/i, '');
  }
  if (l.includes('pre_exec') || l.includes('remote pre-exec')) {
    return String(raw || '');
  }
  return '操作未能完成，请对照下方原始错误排查。';
}

export function statusBadge(st) {
  const map = {
    success: ['ok', '正常'],
    downloaded: ['ok', '保留中'],
    ok: ['ok', '完整无损'],
    enabled: ['ok', '已开启'],
    disabled: ['neutral', '已暂停'],
    skipped: ['neutral', '未变化跳过'],
    running: ['run', '正在抓取'],
    partial: ['warn', '部分失败'],
    pruned: ['neutral', '已自动清理'],
    failed: ['err', '失败'],
    corrupt: ['err', '文件损坏'],
    missing: ['err', '已缺失'],
    cancelled: ['warn', '已取消'],
    interrupted: ['warn', '已中断'],
  };
  const [cls, txt] = map[st] || ['neutral', '待首次抓取'];
  return `<span class="inline-badge ${cls}">${esc(txt)}</span>`;
}

export function dotClass(item) {
  if (item.running) return 'run';
  const s = item.state?.last_status;
  if (s === 'success') return 'ok';
  if (s === 'failed') return 'err';
  if (s === 'partial') return 'warn';
  return '';
}
