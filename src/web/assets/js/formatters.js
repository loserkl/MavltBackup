import { maskText } from './privacy.js';
import { esc } from './lib/escape.js';
import { downloadText } from './lib/download.js';

export { esc };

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
  manual: '操作手册',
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

export { TEMPLATE_CATEGORIES, TEMPLATES, TOUR_STEPS } from './data/templates.js';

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
  downloadText(content, filename, mime);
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
  const s = String(raw || '').trim();
  const l = s.toLowerCase();
  if (
    s.includes('Windows 远程桌面') ||
    s.includes('RDP ') ||
    s.includes('非 OpenSSH') ||
    s.includes('目标端口像是') ||
    s.includes('TLS 证书指纹') ||
    s.includes('原生 RDP 直连') ||
    s.includes('未启用 SSH') ||
    s.includes('CredSSP') ||
    s.includes('NLA')
  ) {
    return s;
  }
  if (l.includes('refused')) return '服务器拒绝了连接：请检查 IP 地址、端口和服务器防火墙。';
  if (l.includes('timeout') || l.includes('timed out')) return '连接服务器超时：请检查网络、VPN 或服务器防火墙设置。';
  if (l.includes('authentication') || l.includes('permission denied') || l.includes('publickey') || l.includes('password')) {
    return '登录验证未通过：请核对账号、密码或私钥是否与服务器匹配。';
  }
  if (l.includes('host key') || l.includes('fingerprint') || l.includes('mitm')) {
    return '服务器指纹未登记或已变化：可到「安全中心」中移除旧记录后重试。';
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
