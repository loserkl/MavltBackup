import { maskText } from './privacy.js';

/**
 * Pure Presentation Formatters, Icons, Scenario Templates & Guided Tour Content
 */
export const VIEW_TITLES = {
  jobs: '备份任务',
  servers: '服务器',
  files: '文件管理',
  overview: '运行概览',
  runs: '抓取记录',
  transfers: '备份清单',
  security: '安全中心',
  alerts: '消息通知',
  logs: '本机日志',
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
  database: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.66 3.58 3 8 3s8-1.34 8-3V5"/><path d="M4 12c0 1.66 3.58 3 8 3s8-1.34 8-3"/></svg>',
  box: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>',
  layers: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>',
  archive: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5" rx="1"/><line x1="10" y1="12" x2="14" y2="12"/></svg>',
  fileCode: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><polyline points="10 13 8 15 10 17"/><polyline points="14 13 16 15 14 17"/></svg>',
};

export const TEMPLATE_CATEGORIES = [
  { key: 'all', label: '全部模板' },
  { key: 'multi', label: '多租户' },
  { key: 'db', label: '数据库与缓存' },
  { key: 'app', label: '应用与容器' },
  { key: 'ops', label: '运维与系统' },
];

export const TEMPLATES = [
  {
    key: 'multi-tenant',
    category: 'multi',
    badge: '多租户 .sh',
    icon: 'layers',
    name: '多租户分目录数据库备份',
    desc: '自动逐个子目录执行 .sh 导出脚本，并每目录只抓最新 1 份 .sql.gz（手动即时触发导出）',
    sched_mode: 'custom_cron', raw_cron: '0 1,13 * * *',
    source_mode: 'directory', remote_path: '/home/data/backup', pattern: '*.sql.gz',
    latest_count: 1, latest_per_subdir: 1, max_age_days: 3,
    keep_days: 14, min_keep_count: 16,
    pre_exec_enabled: true, pre_exec_mode: 'per_subdir_script', pre_exec_trigger: 'manual_only',
    pre_exec_script_name: '*.sh', pre_exec_continue_on_error: true,
  },
  {
    key: 'multi-tenant-auto',
    category: 'multi',
    badge: '定时全自动',
    icon: 'terminal',
    name: '多租户全自动定时导出抓取',
    desc: '每次定时抓取前自动逐子目录运行 backup.sh 导出最新库包，单租户异常不阻塞其余租户',
    sched_mode: 'daily', sched_hour: '2', sched_min: '0',
    source_mode: 'directory', remote_path: '/home/data/backup', pattern: '*.sql.gz',
    latest_count: 1, latest_per_subdir: 1, max_age_days: 2,
    keep_days: 30, min_keep_count: 20,
    pre_exec_enabled: true, pre_exec_mode: 'per_subdir_script', pre_exec_trigger: 'always',
    pre_exec_script_name: 'backup.sh', pre_exec_continue_on_error: true,
  },
  {
    key: 'mysql',
    category: 'db',
    badge: '关系型库',
    icon: 'database',
    name: 'MySQL / MariaDB 每日备份',
    desc: '每天凌晨抓最新 1 份 .sql.gz，防抓残缺、核对 SHA-256 并自动保留 14 天',
    sched_mode: 'daily', sched_hour: '3', sched_min: '30',
    source_mode: 'latest', remote_path: '/var/backups/mysql', pattern: '*.sql.gz', latest_count: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'postgres',
    category: 'db',
    badge: '关系型库',
    icon: 'database',
    name: 'PostgreSQL 数据库归档',
    desc: '抓取 pg_dump 生成的最新 .dump 归档并自动校验完整性，保留 14 天',
    sched_mode: 'daily', sched_hour: '3', sched_min: '0',
    source_mode: 'latest', remote_path: '/var/backups/postgres', pattern: '*.dump', latest_count: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'redis',
    category: 'db',
    badge: '内存缓存',
    icon: 'database',
    name: 'Redis RDB 快照高频备份',
    desc: '每 6 小时抓回最新 dump.rdb / *.rdb 快照，防止缓存持久化数据意外丢失',
    sched_mode: 'interval', sched_interval: '6h',
    source_mode: 'latest', remote_path: '/var/backups/redis', pattern: '*.rdb', latest_count: 1,
    keep_days: 7, min_keep_count: 4,
  },
  {
    key: 'mongodb',
    category: 'db',
    badge: '文档库',
    icon: 'database',
    name: 'MongoDB 全库归档备份',
    desc: '每日凌晨抓取 mongodump --gzip --archive 导出的最新 .archive.gz 归档包',
    sched_mode: 'daily', sched_hour: '3', sched_min: '15',
    source_mode: 'latest', remote_path: '/var/backups/mongodb', pattern: '*.archive.gz', latest_count: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'sqlite',
    category: 'db',
    badge: '轻量库',
    icon: 'database',
    name: 'SQLite 业务数据库文件',
    desc: '每 6 小时抓取服务器导出的 *.db / *.sqlite3 快照，适合中小项目与自建服务',
    sched_mode: 'interval', sched_interval: '6h',
    source_mode: 'glob', remote_path: '/var/backups/sqlite', pattern: '*.db', latest_count: 1,
    keep_days: 14, min_keep_count: 4,
  },
  {
    key: 'clickhouse',
    category: 'db',
    badge: '分析型库',
    icon: 'database',
    name: 'ClickHouse / 时序数据冷备',
    desc: '每周日凌晨拉取压缩后的大数据表归档包，长期留存 60 天',
    sched_mode: 'weekly', sched_weekday: '0', sched_hour: '2', sched_min: '30',
    source_mode: 'latest', remote_path: '/var/backups/clickhouse', pattern: '*.tar.gz', latest_count: 1,
    keep_days: 60, min_keep_count: 3,
  },
  {
    key: 'site',
    category: 'app',
    badge: '增量目录',
    icon: 'folder',
    name: '网站源码与上传目录',
    desc: '整目录增量抓取，已下载且未变化的文件自动跳过，节省带宽与本地空间',
    sched_mode: 'daily', sched_hour: '4', sched_min: '0',
    source_mode: 'directory', remote_path: '/var/www/backups', pattern: '', latest_count: 1,
    keep_days: 7, min_keep_count: 2,
  },
  {
    key: 'docker',
    category: 'app',
    badge: '容器数据卷',
    icon: 'box',
    name: 'Docker 数据卷快照',
    desc: '每周日凌晨抓回整卷打包归档，适合低频冷备与整机快速迁移恢复',
    sched_mode: 'weekly', sched_weekday: '0', sched_hour: '2', sched_min: '0',
    source_mode: 'latest', remote_path: '/srv/docker-backups', pattern: '*.tar.gz', latest_count: 1,
    keep_days: 60, min_keep_count: 3,
  },
  {
    key: 'gitlab',
    category: 'app',
    badge: '代码仓库',
    icon: 'box',
    name: 'GitLab / Gitea 代码仓备份',
    desc: '每日凌晨自动抓回最新 *_gitlab_backup.tar 仓库全量包，留存 30 天',
    sched_mode: 'daily', sched_hour: '2', sched_min: '30',
    source_mode: 'latest', remote_path: '/var/opt/gitlab/backups', pattern: '*_backup.tar*', latest_count: 1,
    keep_days: 30, min_keep_count: 3,
  },
  {
    key: 'minio',
    category: 'app',
    badge: '对象与媒体',
    icon: 'archive',
    name: 'MinIO / 媒体附件归档同步',
    desc: '每日凌晨增量同步导出的静态资源与附件目录，断点续传防大文件中断',
    sched_mode: 'daily', sched_hour: '4', sched_min: '30',
    source_mode: 'directory', remote_path: '/data/minio/backups', pattern: '', latest_count: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'logs',
    category: 'ops',
    badge: '审计日志',
    icon: 'cloud',
    name: 'Nginx / 应用日志归档包',
    desc: '每 6 小时批量抓回已切割打包的日志归档，自动留存 30 天满足合规审计',
    sched_mode: 'interval', sched_interval: '6h',
    source_mode: 'glob', remote_path: '/var/log/archives', pattern: '*.tar.gz', latest_count: 1,
    keep_days: 30, min_keep_count: 3,
  },
  {
    key: 'nginx-ssl',
    category: 'ops',
    badge: '网关与证书',
    icon: 'shield',
    name: 'Nginx 配置与 SSL 证书包',
    desc: '每周日抓回反代配置及 Let’s Encrypt 证书打包文件，保留 90 天防误改',
    sched_mode: 'weekly', sched_weekday: '0', sched_hour: '1', sched_min: '30',
    source_mode: 'latest', remote_path: '/var/backups/nginx', pattern: '*.tar.gz', latest_count: 1,
    keep_days: 90, min_keep_count: 4,
  },
  {
    key: 'k8s-etcd',
    category: 'ops',
    badge: 'K8s 集群',
    icon: 'server',
    name: 'Kubernetes etcd 集群快照',
    desc: '每天凌晨抓回最新 etcdctl snapshot 快照文件，守护集群元数据灾备',
    sched_mode: 'daily', sched_hour: '1', sched_min: '30',
    source_mode: 'latest', remote_path: '/var/backups/etcd', pattern: 'etcd-*.db*', latest_count: 1,
    keep_days: 30, min_keep_count: 5,
  },
  {
    key: 'config',
    category: 'ops',
    badge: '单文件',
    icon: 'lock',
    name: '核心单文件配置备份',
    desc: '固定抓取单个关键归档或配置文件（如 .env / bundle.tar.gz），保留 90 天',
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

export function fmtSpeed(bps) {
  const n = Number(bps || 0);
  if (n <= 0) return '';
  return `${fmtBytes(n)}/s`;
}

export function preExecModeText(m) {
  return {
    per_subdir_script: '多租户逐目录 .sh',
    script_path: '服务器单个脚本',
    inline_script: '自定义 Shell',
  }[m] || m;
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

export function fmtRelativeFuture(iso) {
  if (!iso) return '未排期';
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.round((ts - Date.now()) / 1000);
  if (diffSec <= 0) return '即将执行';
  if (diffSec < 60) return `${diffSec} 秒后`;
  const mins = Math.round(diffSec / 60);
  if (mins < 60) return `${mins} 分钟后`;
  const hrs = Math.floor(mins / 60);
  const remMin = mins % 60;
  if (hrs < 24) return remMin ? `${hrs} 小时 ${remMin} 分后` : `${hrs} 小时后`;
  const days = Math.floor(hrs / 24);
  return `${days} 天后`;
}

export function downloadTextFile(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function toCsvCell(val) {
  const s = String(val ?? '');
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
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

export const humanTrigger = (t) =>
  ({
    schedule: '定时自动',
    scheduled: '定时自动',
    manual: '手动点击',
    catchup: '开机补抓',
    catch_up: '开机补抓',
    api: '手动点击',
    cli: '命令行',
  }[t] || t);
export const humanPolicy = (p) => ({ tofu: '首次自动信任', strict: '严格指纹校验', accept_any: '不校验指纹' }[p || 'tofu'] || (p || 'tofu'));
export const modeText = (m) => ({ latest: '只抓最新', glob: '按名批量', single_file: '单个文件', directory: '整个目录' }[m] || m);
export const authText = (a) => ({ private_key: '私钥文件', password: '账号密码', key_then_password: '私钥/密码' }[a] || a);
export const hookKindText = (k) => ({ feishu: '飞书机器人', dingtalk: '钉钉机器人', wecom: '企业微信机器人', generic: '自定义 Webhook' }[k] || k);

export function humanRetention(ret) {
  if (!ret || !ret.enabled) return '永久保留（不自动删）';
  const parts = [];
  if (Number(ret.keep_days) > 0) parts.push(`保留最近 ${ret.keep_days} 天`);
  if (Number(ret.max_total_size_mb) > 0) parts.push(`上限 ${ret.max_total_size_mb} MB`);
  return parts.length ? parts.join(' · ') : '按规则清理';
}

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
  if (l.includes('pre_exec') || l.includes('remote pre-exec') || String(raw || '').includes('未匹配到备份文件')) {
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
    superseded: ['neutral', '已覆盖更新'],
    no_hash: ['neutral', '无历史校验码'],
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

function formatProgressMeta(p) {
  if (!p) return ['', ''];
  let left = '';
  if (p.phase === 'pre_exec' && p.pre_exec_total > 0) {
    left = `租户脚本 ${Math.min(p.pre_exec_done + 1, p.pre_exec_total)} / ${p.pre_exec_total}`;
  } else if (p.files_total > 0) {
    const done = Math.min(p.files_done + (p.phase === 'downloading' && p.files_done < p.files_total ? 1 : 0), p.files_total);
    left = `文件 ${done} / ${p.files_total}`;
    if (p.bytes_total > 0) left += ` · ${fmtBytes(p.bytes_done)} / ${fmtBytes(p.bytes_total)}`;
  } else if (p.phase === 'connecting') {
    left = '建立加密 SSH 隧道';
  } else if (p.phase === 'scanning') {
    left = '遍历远端目录';
  } else if (p.phase === 'retention') {
    left = '清理过期备份';
  }
  const right = p.speed_bps > 0 ? fmtSpeed(p.speed_bps) : '';
  return [left, right];
}

export function renderProgressInner(p) {
  const pct = Math.max(0, Math.min(100, Number(p?.percent ?? 0)));
  const indeterminate =
    !p ||
    p.phase === 'connecting' ||
    p.phase === 'scanning' ||
    (p.phase === 'pre_exec' && (!p.pre_exec_total || p.pre_exec_total <= 1));
  const [metaL, metaR] = formatProgressMeta(p);
  const phase = esc(maskText(p?.phase_label || '正在抓取…'));
  return `
    <div class="prog-head">
      <span class="prog-label" title="${phase}">${phase}</span>
      <span class="prog-pct">${indeterminate ? '处理中' : `${pct}%`}</span>
    </div>
    <div class="prog-track">
      <div class="prog-fill${indeterminate ? ' indeterminate' : ''}" style="width:${indeterminate ? 38 : pct}%"></div>
    </div>
    <div class="prog-meta">
      <span>${esc(metaL)}</span>
      <span>${esc(metaR)}</span>
    </div>`;
}

export function renderProgressBox(jobId, p, variant = 'card') {
  const cls = variant === 'detail' ? 'prog-detail-banner' : 'prog-box';
  const attr = variant === 'detail' ? 'data-progress-detail' : 'data-progress-card';
  return `<div class="${cls}" ${attr}="${esc(jobId)}">${renderProgressInner(p)}</div>`;
}
