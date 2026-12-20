import { api, hasActiveSession } from '../api.js';
import { state } from '../store.js';
import { displayName, isPrivacyModeEnabled, maskedEndpoint, maskText, privateEndpoint, privateText } from '../privacy.js';
import { syncCustomSelect } from '../ui/dropdown.js';
import {
  dotClass,
  downloadTextFile,
  esc,
  fmtBytes,
  fmtDuration,
  fmtRelativeFuture,
  fmtSpeed,
  fmtTime,
  hookKindText,
  humanizeError,
  humanPolicy,
  humanTrigger,
  statusBadge,
  toCsvCell,
} from '../formatters.js';
import { toast } from '../ui/modal.js';

// Escape only after redaction. Keep action identifiers and checksums intact.
const masked = (value) => esc(maskText(value));

export function renderTopbarProgress() {
  const d = state.overview;
  const activeProgs = Object.values(state.liveProgress || {});
  const summaryEl = document.getElementById('sb-summary');
  const nowDot = document.getElementById('now-dot');
  if (!summaryEl) return;

  if (activeProgs.length > 0) {
    const p = activeProgs[0];
    const spd = p.speed_bps > 0 ? ` · ${fmtSpeed(p.speed_bps)}` : '';
    const suffix = activeProgs.length > 1 ? ` (+${activeProgs.length - 1})` : '';
    summaryEl.textContent = `抓取中 ${p.percent}%${spd}${suffix}`;
    if (nowDot) {
      nowDot.classList.remove('warn', 'err');
      nowDot.classList.add('run');
    }
    return;
  }
  if (!d) return;
  summaryEl.textContent = d.running_jobs.length
    ? `正在抓取 ${d.running_jobs.length} 个任务`
    : `${d.enabled_jobs}/${d.total_jobs} 任务开启 · ${d.stats.active_backups_count} 份备份`;
  if (nowDot) {
    nowDot.classList.remove('run', 'warn', 'err');
    if (d.running_jobs.length > 0) nowDot.classList.add('run');
    else if (d.stats.failed_runs_24h > 0 && d.stats.success_runs_24h === 0) nowDot.classList.add('err');
    else if (d.stats.failed_runs_24h > 0) nowDot.classList.add('warn');
  }
}

let notifyAction = null;
let statusRead = null;
const browserNotifyKey = 'mavltbackup_browser_notify';

function showDesktopPermission(status) {
  const [label, tone] = {
    checking: ['正在读取权限', 'neutral'],
    authorized: ['系统已授权', 'ok'],
    delivered: ['系统已授权', 'ok'],
    accepted: ['系统已受理', 'neutral'],
    quiet: ['静默通知', 'warn'],
    denied: ['系统通知被阻止', 'warn'],
    not_determined: ['系统尚未授权', 'neutral'],
    unavailable: ['通知服务不可用', 'warn'],
    disabled: ['服务已禁用通知', 'warn'],
  }[status] || ['权限状态未知', 'neutral'];
  const badge = document.getElementById('desktop-notify-permission');
  badge.textContent = label;
  badge.className = 'inline-badge ' + tone;
}

// Called on entry only. In particular, the 15-second settings poll never
// contacts the native notification service or prompts for permission.
export async function readDesktopPermission() {
  if (notifyAction || !hasActiveSession()) return;
  statusRead?.abort();
  const request = statusRead = new AbortController();
  showDesktopPermission('checking');
  try {
    const response = await api.desktopNotifyStatus(request.signal);
    if (!request.signal.aborted) showDesktopPermission(response.status);
  } catch {
    if (!request.signal.aborted) showDesktopPermission('unknown');
  } finally {
    if (statusRead === request) statusRead = null;
  }
}

export function renderNotifySettings() {
  // A background refresh must not revert a toggle while the OS is asking for permission.
  if (notifyAction) return;
  const ns = state.notifySettings || {};
  const permission = window.Notification?.permission;
  const badge = document.getElementById('browser-notify-permission');
  const browserOn = permission === 'granted' && localStorage.getItem(browserNotifyKey) === '1';
  badge.textContent = { granted: '网站已获授权', denied: '网站通知被阻止', default: '网站尚未授权' }[permission] || '此浏览器不支持';
  badge.className = 'inline-badge ' + (permission === 'granted' ? 'ok' : permission === 'denied' ? 'warn' : 'neutral');
  document.getElementById('opt-desktop-notify').checked = !!ns.desktop_notifications;
  document.getElementById('opt-desktop-success').checked = ns.desktop_notify_on_success !== false;
  document.getElementById('opt-desktop-failure').checked = ns.desktop_notify_on_failure !== false;
  document.getElementById('opt-browser-notify').checked = browserOn;
  document.getElementById('desktop-notify-sub').inert = !(ns.desktop_notifications || browserOn);
}

function setNotifyBusy(control) {
  for (const el of document.querySelectorAll('#notify-settings input, #notify-settings button')) {
    el.disabled = !!control;
    el.classList.toggle('is-loading', el === control && el.tagName === 'BUTTON');
  }
}

export function clearNotifyAction() {
  statusRead?.abort();
  statusRead = null;
  document.getElementById('desktop-notify-permission').textContent = '';
  notifyAction?.abort();
  notifyAction = null;
  setNotifyBusy(null);
  for (const result of document.querySelectorAll('.notify-result')) result.textContent = '';
  renderNotifySettings();
}

async function requestBrowserPermission() {
  if (!window.Notification) throw new Error('当前浏览器不支持站点通知，请使用系统通知。');
  const permission = Notification.permission === 'default'
    ? await Notification.requestPermission() : Notification.permission;
  if (permission === 'denied') throw new Error('浏览器已阻止通知。请在地址栏的网站设置中允许通知，再重试。');
  if (permission !== 'granted') throw new Error('尚未获得网站通知权限。请重试并选择允许。');
}

function testBrowserNotification(signal) {
  const notice = new Notification('MavltBackup 浏览器通知测试', {
    body: '此测试由当前浏览器发送。', tag: 'mavltbackup-browser-test',
  });
  return new Promise((resolve) => {
    const done = (message, tone) => {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
      notice.onshow = notice.onerror = null;
      resolve({ message, tone });
    };
    const cancel = () => { done(); notice.close(); };
    const timer = setTimeout(() => done('浏览器未确认显示结果，请检查系统中的浏览器通知设置。', 'warn'), 5000);
    signal.addEventListener('abort', cancel, { once: true });
    notice.onshow = () => done('浏览器已确认显示测试通知。', 'ok');
    notice.onerror = () => done('浏览器未能显示测试通知，请检查网站权限和系统通知设置。', 'err');
  });
}

// Only a user action can request permission. Testing never changes the saved switches.
export async function handleNotification(control, channel) {
  if (notifyAction || !hasActiveSession() || document.hidden || document.body.inert) return;
  const test = control.tagName === 'BUTTON';
  const enabling = control.checked;
  const action = notifyAction = new AbortController();
  const { signal } = action;
  const result = document.getElementById(channel + '-notify-result');
  const report = (message, tone = 'ok') => {
    if (signal.aborted) return;
    result.textContent = maskText(message);
    result.dataset.tone = tone;
  };
  setNotifyBusy(control);
  try {
    if (channel === 'browser') {
      if (test || enabling) {
        report('正在检查网站通知权限…', 'busy');
        await requestBrowserPermission();
        if (signal.aborted) return;
      }
      if (test) {
        report('等待浏览器确认测试结果…', 'busy');
        const response = await testBrowserNotification(signal);
        report(response.message, response.tone);
      } else {
        localStorage.setItem(browserNotifyKey, enabling ? '1' : '0');
        report(enabling ? '已开启浏览器通知。' : '已关闭浏览器通知。');
      }
      return;
    }

    let permission;
    if (channel === 'desktop' && (test || enabling)) {
      statusRead?.abort();
      statusRead = null;
      report('正在检查系统通知权限，如有提示请在本机允许。', 'busy');
      try {
        permission = test ? await api.testDesktopNotify(signal) : await api.authorizeDesktopNotify(signal);
        if (signal.aborted) return;
        if (!permission.ok || !permission.message) throw new Error('未收到系统通知服务的确认，请稍后重试。');
        showDesktopPermission(permission.status);
      } catch (error) {
        if (!signal.aborted) showDesktopPermission({
          desktop_denied: 'denied', desktop_permission_required: 'not_determined',
          desktop_disabled: 'disabled', desktop_unavailable: 'unavailable',
        }[error.code]);
        throw error;
      }
      if (test) {
        report(permission.message, permission.status === 'quiet' ? 'warn' : 'ok');
        return;
      }
    }
    const key = {
      'opt-desktop-notify': 'desktop_notifications',
      'opt-desktop-success': 'desktop_notify_on_success',
      'opt-desktop-failure': 'desktop_notify_on_failure',
    }[control.id];
    report('正在保存通知设置…', 'busy');
    const saved = await api.updateNotifySettings({ [key]: enabling }, signal);
    if (signal.aborted) return;
    if (saved[key] !== enabling) throw new Error('通知设置未保存，请刷新后重试。');
    state.notifySettings = saved;
    if (channel === 'events') report('已保存通知时机。');
    else if (enabling && permission.status === 'quiet') report(permission.message, 'warn');
    else if (enabling) report('已开启系统通知。');
    else report('已关闭系统通知。');
  } catch (error) {
    report(error.message || '未能完成通知操作，请重试。', 'err');
  } finally {
    if (notifyAction === action) {
      notifyAction = null;
      setNotifyBusy(null);
      renderNotifySettings();
    }
  }
}

/**
 * Secondary Views — Overview Stats, Runs History, Transfers Ledger, Security, Webhooks, Live Logs.
 */
export function renderOverviewChrome() {
  const d = state.overview;
  if (!d) return;
  document.getElementById('app-version').textContent = `v${d.version} · ${d.platform.split(' ')[0]}`;
  document.getElementById('badge-jobs').textContent = d.total_jobs;
  document.getElementById('badge-backups').textContent = d.stats.active_backups_count;
  document.getElementById('badge-alerts').textContent = d.notifications_count;
  renderTopbarProgress();

  document.getElementById('ov-jobs').textContent = `${d.enabled_jobs} / ${d.total_jobs}`;
  document.getElementById('ov-running').textContent = `抓取中 ${d.running_jobs.length} 个`;
  const t24 = Number(d.stats.total_runs_24h || 0);
  const s24 = Number(d.stats.success_runs_24h || 0);
  const f24 = Number(d.stats.failed_runs_24h || 0);
  const ratePct = t24 > 0 ? Math.round((s24 / t24) * 100) : null;
  document.getElementById('ov-rate').textContent = ratePct !== null ? `${ratePct}%` : '—';
  document.getElementById('ov-runs-sub').textContent = `${s24} 成功 · ${f24} 失败 · ${fmtBytes(d.stats.bytes_downloaded_24h)}`;
  const rateBar = document.getElementById('ov-rate-bar');
  const rateCard = document.getElementById('ov-rate-card');
  if (rateBar) {
    rateBar.style.width = `${ratePct !== null ? ratePct : 0}%`;
    rateBar.className = `m-health-fill${ratePct !== null && ratePct < 70 ? ' err' : ratePct !== null && ratePct < 95 ? ' warn' : ''}`;
  }
  if (rateCard) {
    rateCard.classList.toggle('tone-err', ratePct !== null && ratePct < 70);
    rateCard.classList.toggle('tone-warn', ratePct !== null && ratePct >= 70 && ratePct < 95);
  }
  document.getElementById('ov-backups').textContent = `${d.stats.active_backups_count} 份`;
  const diskFree = Number.isFinite(d.local_disk_free_bytes) ? d.local_disk_free_bytes : null;
  document.getElementById('ov-backups-bytes').textContent = diskFree !== null
    ? `${fmtBytes(d.stats.active_backups_bytes)} · 本机可用 ${fmtBytes(diskFree)}`
    : fmtBytes(d.stats.active_backups_bytes);
  document.getElementById('ov-pruned').textContent = fmtBytes(d.stats.total_pruned_bytes);
  document.getElementById('ov-pruned-count').textContent = `已清理 ${d.stats.total_pruned_files} 份`;

  const wmMb = Number(d.min_free_disk_mb || 0);
  const diskRow = diskFree !== null
    ? `<div class="il-row"><span class="muted">本机磁盘余量</span><span class="num">${fmtBytes(diskFree)}${d.local_disk_total_bytes ? ` / ${fmtBytes(d.local_disk_total_bytes)}` : ''}${wmMb > 0 ? ` · 水位线 ${wmMb >= 1024 ? `${(wmMb / 1024).toFixed(1).replace(/\.0$/, '')} GB` : `${wmMb} MB`}` : ' · 未设水位线'}</span></div>`
    : '';
  document.getElementById('ov-posture').innerHTML = `
    <div class="il-row"><span class="muted">管理台鉴权</span><span>独立管理密码（单页会话 · 自动锁定）</span></div>
    <div class="il-row"><span class="muted">凭证存储</span><span>${d.use_os_keyring ? '系统钥匙串' : '本地 AES-256 加密库'}</span></div>
    <div class="il-row"><span class="muted">主机验证</span><span>${esc(humanPolicy(d.default_host_key_policy))}</span></div>
    ${diskRow}
    <div class="il-row"><span class="muted">控制台防护</span><span>回环强鉴权 · 精确 Origin · CSRF · 严格 CSP · 并发上限 ${Number(d.max_concurrent_jobs || 3)}</span></div>
    <div class="il-row"><span class="muted">配置文件</span><code class="copyable" data-action="copy-config-path">复制路径</code></div>
  `;
  renderOverviewAlerts();
}

export function renderOverviewAlerts() {
  const box = document.getElementById('ov-alert-strip');
  if (!box) return;
  const d = state.overview;
  const failedJobs = state.jobs.filter((x) => {
    const s = x.state || {};
    return s.consecutive_failures > 0 || s.last_status === 'failed' || s.last_status === 'partial';
  });
  const srvAlertCount = Object.values(state.serverMetrics || {}).reduce(
    (acc, m) => acc + (Array.isArray(m?.alerts) ? m.alerts.length : 0),
    0,
  );
  const srvHasErr = Object.values(state.serverMetrics || {}).some(
    (m) => Array.isArray(m?.alerts) && m.alerts.some((a) => a.level === 'err'),
  );
  const paused = Boolean(state.securityCheckup?.destructive_ops_paused);
  const diskFree = Number.isFinite(d?.local_disk_free_bytes) ? d.local_disk_free_bytes : null;
  const wmBytes = Number(d?.min_free_disk_mb || 0) * 1024 * 1024;
  const diskLow = diskFree !== null && ((wmBytes > 0 && diskFree <= wmBytes * 1.15) || diskFree < 1024 * 1024 * 1024);
  const parts = [];
  if (paused) parts.push('应急冻结已开启（已暂停清理和运维写入）');
  if (diskLow) parts.push(`本机剩余空间偏低（仅余 ${fmtBytes(diskFree)}）`);
  if (failedJobs.length) parts.push(`${failedJobs.length} 个备份任务存在异常`);
  if (srvAlertCount) parts.push(`托管服务器发现 ${srvAlertCount} 项监控/防攻击预警`);

  if (!parts.length) {
    box.classList.add('hidden');
    box.innerHTML = '';
    return;
  }
  const isErr = failedJobs.length > 0 || srvHasErr || (diskFree !== null && wmBytes > 0 && diskFree < wmBytes);
  box.className = `ov-alert-strip${isErr ? ' err' : ''}`;
  box.innerHTML = `
    <div class="ov-alert-strip-l">
      <strong>${isErr ? '⚠ 需要关注' : '⚡ 运行提醒'}</strong>
      <span>${esc(parts.join(' · '))}</span>
    </div>
    <div class="tb-group">
      ${failedJobs.length ? '<button type="button" class="btn btn-soft btn-xs" data-action="ov-jump-failed-jobs">查看异常任务</button>' : ''}
      ${srvAlertCount ? '<button type="button" class="btn btn-ghost btn-xs" data-action="open-servers">查看服务器预警</button>' : ''}
      ${paused || diskLow ? '<button type="button" class="btn btn-ghost btn-xs" data-action="switch-view" data-view="security">安全与水位线</button>' : ''}
    </div>`;
}

const STORAGE_PALETTE = ['#525ceb', '#0ea5e9', '#10b981', '#f59e0b', '#8b5cf6', '#ec4899'];

export function renderOverviewStorageAndUpcoming() {
  const stBox = document.getElementById('ov-storage-box');
  const stTotalEl = document.getElementById('ov-storage-total');
  if (stBox) {
    const withBytes = state.jobs
      .map((item) => ({
        id: item.config.id,
        name: displayName(item.config),
        bytes: Math.max(0, Number(item.active_bytes || 0)),
        count: Number(item.active_backups || 0),
        encrypted: Boolean(item.config.destination?.encrypt_local),
      }))
      .sort((a, b) => b.bytes - a.bytes);
    const totalBytes = withBytes.reduce((sum, x) => sum + x.bytes, 0);
    if (stTotalEl) stTotalEl.textContent = `${fmtBytes(totalBytes)} · ${withBytes.reduce((s, x) => s + x.count, 0)} 份`;
    if (!withBytes.length || totalBytes <= 0) {
      stBox.innerHTML = '<div class="zero-box" style="padding:26px 16px">本地尚无备份占用统计</div>';
    } else {
      const top = withBytes.filter((x) => x.bytes > 0).slice(0, 5);
      const restBytes = Math.max(0, totalBytes - top.reduce((s, x) => s + x.bytes, 0));
      const segs = top.map((x, i) => ({
        ...x,
        color: STORAGE_PALETTE[i % STORAGE_PALETTE.length],
        pct: Math.max(2, Math.round((x.bytes / totalBytes) * 100)),
      }));
      if (restBytes > 0) {
        segs.push({ id: '', name: '其余任务', bytes: restBytes, count: 0, color: 'var(--line-3)', pct: Math.max(2, Math.round((restBytes / totalBytes) * 100)) });
      }
      stBox.innerHTML = `
        <div class="storage-bar-wrap">
          <div class="storage-stacked" aria-label="本地备份存储占比">
            ${segs.map((s) => `<div class="storage-seg" style="width:${s.pct}%;background:${s.color}" title="${esc(s.name)} · ${fmtBytes(s.bytes)} (${s.pct}%)"></div>`).join('')}
          </div>
        </div>
        <div class="inset-list">
          ${segs.map((s) => `
            <div class="il-row ${s.id ? 'clickable' : ''}" ${s.id ? `data-action="open-job-backups" data-id="${esc(s.id)}"` : ''}>
              <div style="display:flex;align-items:center;gap:8px;min-width:0">
                <span class="storage-swatch" style="background:${s.color}"></span>
                <span style="font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(s.name)}</span>
                ${s.encrypted ? '<span class="inline-badge ok" style="font-size:10px;padding:0.5px 5px">密文</span>' : ''}
              </div>
              <span class="muted num" style="flex-shrink:0">${fmtBytes(s.bytes)}${s.count ? ` · ${s.count} 份` : ''} (${s.pct}%)</span>
            </div>`).join('')}
        </div>`;
    }
  }

  const upBox = document.getElementById('ov-upcoming-list');
  if (upBox) {
    const upcoming = state.jobs
      .filter((x) => x.config.enabled && x.state?.next_run_at)
      .sort((a, b) => new Date(a.state.next_run_at).getTime() - new Date(b.state.next_run_at).getTime())
      .slice(0, 5);
    if (!upcoming.length) {
      upBox.innerHTML = '<div class="zero-box" style="padding:26px 16px">暂无待执行的定时计划（开启任务后将自动排期）</div>';
    } else {
      upBox.innerHTML = upcoming
        .map((item) => {
          const j = item.config;
          const nextIso = item.state.next_run_at;
          return `
            <div class="il-row clickable" data-action="open-detail" data-id="${esc(j.id)}">
              <div style="min-width:0;display:flex;flex-direction:column;gap:1px">
                <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(displayName(j))}</strong>
                <span class="muted num" style="font-size:11.2px">${esc(fmtTime(nextIso))}</span>
              </div>
              <div class="tb-group" style="flex-shrink:0">
                <span class="sched-countdown num">${esc(fmtRelativeFuture(nextIso))}</span>
                <button type="button" class="btn btn-soft btn-xs" data-action="run-job" data-id="${esc(j.id)}" ${item.running ? 'disabled' : ''}>抓取</button>
              </div>
            </div>`;
        })
        .join('');
    }
  }
}

export function renderOverviewQuickJobs() {
  const box = document.getElementById('ov-quick-jobs');
  if (!box) return;
  if (!state.jobs.length) {
    box.innerHTML = '<div class="zero-box">暂无备份任务</div>';
    return;
  }
  box.innerHTML = state.jobs
    .slice(0, 6)
    .map((item) => {
      const j = item.config;
      return `
        <div class="il-row clickable" data-action="open-detail" data-id="${esc(j.id)}">
          <div style="min-width:0;display:flex;align-items:center;gap:9px">
            <span class="jc-dot ${dotClass(item)}"></span>
            <span style="font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(displayName(j))}</span>
          </div>
          <button type="button" class="btn btn-soft btn-xs" data-action="run-job" data-id="${esc(j.id)}">立即抓取</button>
        </div>`;
    })
    .join('');
}

export function renderOverviewServers() {
  const box = document.getElementById('ov-servers-grid');
  if (!box) return;
  if (!state.servers.length) {
    box.innerHTML = '<div class="zero-box" style="grid-column:1/-1;padding:28px 16px">暂未添加托管服务器，前往「服务器」即可开启监控、流量与防攻击态势感知</div>';
    return;
  }
  box.innerHTML = state.servers
    .slice(0, 8)
    .map((s) => {
      const m = state.serverMetrics[s.id];
      const netH = state.serverNetHistory[s.id];
      const alerts = Array.isArray(m?.alerts) ? m.alerts : [];
      const hasErr = Boolean(m?.error || alerts.some((a) => a.level === 'err'));
      const hasWarn = !hasErr && alerts.length > 0;
      const maxDisk = m?.disks?.length ? Math.max(...m.disks.map((d) => d.use_pct)) : null;
      const statusPill = m
        ? m.error
          ? '<span class="inline-badge err">采集失败</span>'
          : alerts.length
            ? `<span class="inline-badge ${hasErr ? 'err' : 'warn'}">⚠ ${alerts.length} 项提醒</span>`
            : '<span class="inline-badge ok">运行正常</span>'
        : '<span class="inline-badge neutral">待巡检</span>';
      const statsLine = m && !m.error
        ? `CPU ${m.cpu_usage_pct != null ? `${m.cpu_usage_pct}%` : '—'} · 内存 ${m.mem_usage_pct ?? '—'}%${maxDisk !== null ? ` · 磁盘 ${maxDisk}%` : ''}${netH?.rxRateBps != null ? ` · ↓${fmtSpeed(netH.rxRateBps)}` : ''}`
        : maskedEndpoint(s.ssh);
      return `
        <div class="ov-srv-card ${hasErr ? 'has-err' : hasWarn ? 'has-warn' : ''}">
          <div class="ov-srv-top">
            <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(displayName(s))}</strong>
            ${statusPill}
          </div>
          <div class="muted num mono" style="font-size:11.6px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(statsLine)}</div>
          ${alerts.length ? `<div style="font-size:11.6px;color:${hasErr ? 'var(--err)' : 'var(--warn)'};overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${masked(alerts[0].title)}">${masked(alerts[0].title)}</div>` : ''}
          <div class="ov-srv-acts">
            <button type="button" class="btn btn-soft btn-xs" data-action="ov-open-srv-tab" data-id="${esc(s.id)}" data-tab="monitor">监控</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="ov-open-srv-tab" data-id="${esc(s.id)}" data-tab="services">服务</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="ov-open-srv-tab" data-id="${esc(s.id)}" data-tab="logs">日志</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="srv-open-path" data-id="${esc(s.id)}" data-path="${esc(s.default_path || '')}">文件</button>
          </div>
        </div>`;
    })
    .join('');
}

export function renderOverviewRunsAndChart() {
  const chart = document.getElementById('ov-pulse-chart');
  const sumEl = document.getElementById('ov-chart-summary');
  const metric = state.ovChartMetric || 'bytes';
  document.querySelectorAll('#ov-chart-metric .sr-b').forEach((b) => {
    b.classList.toggle('active', b.dataset.metric === metric);
  });
  const slots = 16;
  const recent = state.allRuns.slice(0, slots).reverse();
  if (sumEl) {
    if (!recent.length) {
      sumEl.innerHTML = '<span class="muted">近 16 次抓取：暂无执行数据</span>';
    } else {
      const okCnt = recent.filter((r) => r.status === 'success').length;
      const totalBytes = recent.reduce((a, r) => a + Number(r.bytes_downloaded || 0), 0);
      const avgMs = Math.round(recent.reduce((a, r) => a + Number(r.duration_ms || 0), 0) / recent.length);
      sumEl.innerHTML = `
        <span>近 ${recent.length} 次：<strong>${okCnt}</strong> 成功 · 累计下载 <strong>${fmtBytes(totalBytes)}</strong> · 平均耗时 <strong>${fmtDuration(avgMs)}</strong></span>
        <span class="muted">${metric === 'duration' ? '柱高表示单次耗时' : '柱高表示单次下载体积'}</span>`;
    }
  }
  if (!recent.length) {
    chart.innerHTML = '<div style="width:100%;align-self:center;text-align:center" class="muted">暂无抓取记录</div>';
  } else {
    const getVal = (r) => (metric === 'duration' ? Number(r.duration_ms || 0) : Number(r.bytes_downloaded || 0));
    const floorMax = metric === 'duration' ? 1000 : 1024;
    const maxV = Math.max(floorMax, ...recent.map(getVal));
    const out = [];
    for (let i = 0; i < slots; i++) {
      const idx = i - (slots - recent.length);
      if (idx < 0) {
        out.push('<div class="c-slot"><div class="c-bar" style="height:5%"></div></div>');
        continue;
      }
      const r = recent[idx];
      const pct = Math.round(Math.max(0.14, getVal(r) / maxV) * 100);
      const cls = r.status === 'success' ? 'ok' : r.status === 'failed' ? 'err' : 'warn';
      out.push(`<div class="c-slot" data-action="inspect-run" data-run-id="${esc(r.id)}" title="${masked(r.job_id)} · ${fmtBytes(r.bytes_downloaded)} · ${fmtDuration(r.duration_ms)} · ${esc(fmtTime(r.started_at))}"><div class="c-bar ${cls}" style="height:${pct}%"></div></div>`);
    }
    chart.innerHTML = out.join('');
  }

  const slice = state.allRuns.slice(0, 6);
  document.getElementById('ov-runs-tbody').innerHTML = slice.length
    ? slice
        .map(
          (r) => `
          <tr class="clickable" data-action="inspect-run" data-run-id="${esc(r.id)}">
            <td class="num muted">${esc(fmtTime(r.started_at))}</td>
            <td><code>${masked(r.job_id)}</code></td>
            <td>${statusBadge(r.status)}</td>
            <td class="r">${r.files_downloaded} / ${r.files_skipped} / ${r.files_failed}</td>
            <td class="r">${fmtBytes(r.bytes_downloaded)}</td>
            <td class="r muted">${fmtDuration(r.duration_ms)}</td>
          </tr>`,
        )
        .join('')
    : '<tr><td colspan="6" class="zero-box">暂无抓取记录</td></tr>';
}

function getFilteredRuns() {
  const st = document.getElementById('runs-status-filter')?.value || '';
  const q = (document.getElementById('runs-search')?.value || '').trim().toLowerCase();
  return state.runs.filter((r) => {
    if (st && r.status !== st) return false;
    if (q && !`${r.job_id} ${r.trigger || ''} ${r.error_message || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });
}

export function exportRunsCsv() {
  const rows = getFilteredRuns();
  if (!rows.length) { toast('当前没有可导出的抓取记录'); return; }
  const header = ['开始时间', '任务ID', '触发方式', '结果', '扫描', '新增', '跳过', '失败', '下载字节', '清理数', '耗时ms', '备注'];
  const lines = [
    header.map(toCsvCell).join(','),
    ...rows.map((r) => [
      r.started_at || '',
      maskText(r.job_id),
      humanTrigger(r.trigger),
      r.status,
      r.files_scanned,
      r.files_downloaded,
      r.files_skipped,
      r.files_failed,
      r.bytes_downloaded,
      r.retention_deleted,
      r.duration_ms,
      maskText(r.error_message || ''),
    ].map(toCsvCell).join(',')),
  ];
  const stamp = new Date().toISOString().slice(0, 10);
  downloadTextFile(`mavltbackup-runs-${stamp}.csv`, `\uFEFF${lines.join('\n')}`, 'text/csv;charset=utf-8');
  toast(`已导出 ${rows.length} 条抓取记录 (CSV)`, 'ok');
}

export function renderRunsTable() {
  const rows = getFilteredRuns();
  document.getElementById('runs-count-chip').textContent = `共 ${rows.length} 条`;
  const sumBar = document.getElementById('runs-summary-bar');
  if (sumBar) {
    if (!rows.length) {
      sumBar.classList.add('hidden');
      sumBar.innerHTML = '';
    } else {
      const ok = rows.filter((r) => r.status === 'success').length;
      const fail = rows.filter((r) => r.status === 'failed' || r.status === 'partial').length;
      const bytes = rows.reduce((a, r) => a + Number(r.bytes_downloaded || 0), 0);
      const pruned = rows.reduce((a, r) => a + Number(r.retention_deleted || 0), 0);
      const avgMs = Math.round(rows.reduce((a, r) => a + Number(r.duration_ms || 0), 0) / rows.length);
      sumBar.classList.remove('hidden');
      sumBar.innerHTML = `
        <div class="ledger-sum-items num">
          <span>成功<strong>${ok}</strong></span>
          <span>异常<strong class="${fail ? 'err-txt' : ''}">${fail}</strong></span>
          <span>累计下载<strong>${fmtBytes(bytes)}</strong></span>
          <span>累计清理<strong>${pruned} 份</strong></span>
          <span>平均耗时<strong>${fmtDuration(avgMs)}</strong></span>
        </div>
        <span class="muted">点击任意行查看本次文件明细</span>`;
    }
  }
  document.getElementById('runs-tbody').innerHTML = rows.length
    ? rows
        .map(
          (r) => `
          <tr class="clickable" data-action="inspect-run" data-run-id="${esc(r.id)}">
            <td class="num muted">${esc(fmtTime(r.started_at))}</td>
            <td><code>${masked(r.job_id)}</code></td>
            <td class="muted">${masked(humanTrigger(r.trigger))}</td>
            <td>${statusBadge(r.status)}</td>
            <td class="r">${r.files_scanned} / ${r.files_downloaded} / ${r.files_skipped} / ${r.files_failed}</td>
            <td class="r">${fmtBytes(r.bytes_downloaded)}</td>
            <td class="r">${r.retention_deleted}</td>
            <td class="r muted">${fmtDuration(r.duration_ms)}</td>
            <td class="muted" style="max-width:210px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${masked(r.error_message || '')}">${masked(r.error_message ? humanizeError(r.error_message) : '—')}</td>
            <td class="r muted">›</td>
          </tr>`,
        )
        .join('')
    : '<tr><td colspan="10" class="zero-box">暂无抓取记录</td></tr>';
}

function getFilteredTransfers() {
  const st = document.getElementById('transfers-status-filter')?.value || '';
  const q = (document.getElementById('transfers-search')?.value || '').trim().toLowerCase();
  return state.transfers.filter((t) => {
    if (st && t.status !== st) return false;
    if (q && !`${t.job_id} ${t.remote_path} ${t.local_path} ${t.sha256 || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });
}

export function exportTransfersCsv() {
  const rows = getFilteredTransfers();
  if (!rows.length) { toast('当前没有可导出的备份清单'); return; }
  const header = ['时间', '任务ID', '远端文件', '本地路径', '大小字节', 'SHA-256', '已加密', '状态'];
  const lines = [
    header.map(toCsvCell).join(','),
    ...rows.map((t) => [
      t.created_at || '',
      maskText(t.job_id),
      maskText(t.remote_path || ''),
      maskText(t.local_path || ''),
      t.remote_size || 0,
      t.sha256 || '',
      t.encrypted ? '是' : '否',
      t.status || '',
    ].map(toCsvCell).join(',')),
  ];
  const stamp = new Date().toISOString().slice(0, 10);
  downloadTextFile(`mavltbackup-transfers-${stamp}.csv`, `\uFEFF${lines.join('\n')}`, 'text/csv;charset=utf-8');
  toast(`已导出 ${rows.length} 条备份清单 (CSV)`, 'ok');
}

export function renderTransfersTable() {
  const rows = getFilteredTransfers();
  document.getElementById('transfers-count-chip').textContent = `共 ${rows.length} 个`;
  const sumBar = document.getElementById('transfers-summary-bar');
  if (sumBar) {
    if (!rows.length) {
      sumBar.classList.add('hidden');
      sumBar.innerHTML = '';
    } else {
      const totalBytes = rows.reduce((a, t) => a + Number(t.local_size || t.remote_size || 0), 0);
      const encCnt = rows.filter((t) => t.encrypted).length;
      const verCnt = rows.filter((t) => t.verified_remote_checksum || t.sha256).length;
      sumBar.classList.remove('hidden');
      sumBar.innerHTML = `
        <div class="ledger-sum-items num">
          <span>筛选总量<strong>${fmtBytes(totalBytes)}</strong></span>
          <span>含 SHA-256<strong>${verCnt} 份</strong></span>
          <span>AES-256 密文<strong>${encCnt} 份</strong></span>
        </div>
        <span class="muted">点击 SHA-256 校验码即可快速复制</span>`;
    }
  }
  document.getElementById('transfers-tbody').innerHTML = rows.length
    ? rows
        .map(
          (t) => `
          <tr>
            <td class="num muted">${esc(fmtTime(t.created_at))}</td>
            <td><code>${masked(t.job_id)}</code></td>
            <td><code>${masked(t.remote_path)}</code>${t.encrypted ? ' <span class="inline-badge ok">密文</span>' : ''}${t.pinned ? ' <span class="inline-badge ok">锁定</span>' : ''}</td>
            <td class="muted" style="max-width:240px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${masked(t.local_path)}">${masked(t.local_path || '—')}</td>
            <td class="r">${fmtBytes(t.remote_size)}</td>
            <td>${t.sha256 ? `<code class="copyable" data-action="copy-text" data-copy="${esc(t.sha256)}" data-label="已复制校验码">${esc(t.sha256.slice(0, 10))}…</code>` : '—'}${t.verified_remote_checksum ? ' <span class="inline-badge ok">已核对</span>' : ''}</td>
            <td>${statusBadge(t.status)}</td>
          </tr>`,
        )
        .join('')
    : '<tr><td colspan="7" class="zero-box">暂无已备份文件</td></tr>';
}

export function renderSecurityPolicyUI() {
  const sec = state.securitySettings || {};
  const on = Boolean(sec.allow_remote_delete);
  const chk = document.getElementById('opt-allow-remote-delete');
  if (chk) chk.checked = on;
  const execChk = document.getElementById('opt-allow-remote-exec');
  if (execChk) execChk.checked = Boolean(sec.allow_remote_exec);
  const inlineChk = document.getElementById('opt-allow-inline-scripts');
  if (inlineChk) inlineChk.checked = Boolean(sec.allow_inline_scripts);
  const rootChk = document.getElementById('opt-allow-root-ssh');
  if (rootChk) rootChk.checked = Boolean(sec.allow_root_ssh);
  const privChk = document.getElementById('opt-privacy-mode');
  if (privChk) privChk.checked = isPrivacyModeEnabled();

  const lockRefreshOn = (sec.lock_on_refresh ?? state.authMeta?.lock_on_refresh ?? true) !== false;
  const autoLockOn = (sec.auto_lock_enabled ?? state.authMeta?.auto_lock_enabled ?? true) !== false;
  const lockRefreshChk = document.getElementById('opt-lock-on-refresh');
  if (lockRefreshChk) lockRefreshChk.checked = lockRefreshOn;
  const autoLockChk = document.getElementById('opt-auto-lock-enabled');
  if (autoLockChk) autoLockChk.checked = autoLockOn;

  const idleRow = document.getElementById('opt-idle-timeout-row');
  if (idleRow) idleRow.style.opacity = autoLockOn ? '' : '0.55';

  const idleSel = document.getElementById('opt-idle-timeout');
  const curIdle = Number(sec.idle_timeout_secs || state.sessionInfo?.idle_timeout_secs || state.authMeta?.idle_timeout_secs || 300);
  if (idleSel && curIdle > 0) {
    const valStr = String(curIdle);
    if (!Array.from(idleSel.options).some((o) => o.value === valStr)) {
      const o = document.createElement('option');
      o.value = valStr;
      o.textContent = curIdle >= 3600 ? `${(curIdle / 3600).toFixed(1).replace(/\.0$/, '')} 小时` : `${Math.max(1, Math.round(curIdle / 60))} 分钟`;
      idleSel.appendChild(o);
    }
    idleSel.value = valStr;
    idleSel.disabled = !autoLockOn;
    syncCustomSelect(idleSel);
  }

  const badge = document.getElementById('sec-policy-badge');
  if (badge) {
    const enabledCount = [on, sec.allow_remote_exec, sec.allow_inline_scripts, sec.allow_root_ssh].filter(Boolean).length;
    badge.className = `inline-badge ${enabledCount ? 'warn' : 'ok'}`;
    badge.textContent = enabledCount ? `已开启 ${enabledCount} 项` : '全部关闭';
  }
}

export function renderLocalSshKeysList() {
  const box = document.getElementById('ssh-keys-list');
  if (!box) return;
  const list = state.localSshKeys || [];
  if (!list.length) {
    box.innerHTML = '<div class="zero-box">未在 ~/.ssh 发现私钥文件（支持在服务器/任务编辑中直接指定自定义路径）</div>';
    return;
  }
  box.innerHTML = list
    .map((k) => {
      const badge = k.bound
        ? `<span class="inline-badge ok">已授权 · ${esc(k.purpose || 'ops')}</span>`
        : '<span class="inline-badge neutral">未授权</span>';
      const hosts = (k.allowed_hosts || []).length
        ? `<span class="muted mono" style="font-size:11px">${privateText(k.allowed_hosts.join(', '), `限定 ${k.allowed_hosts.length} 台主机`)}</span>`
        : '';
      const actions = k.bound
        ? `<button type="button" class="btn btn-subtle btn-xs" data-action="bind-ssh-key" data-path="${esc(k.display_path)}" data-purpose="${k.purpose === 'ops' ? 'backup' : 'ops'}">切换为 ${k.purpose === 'ops' ? 'backup' : 'ops'}</button>
           <button type="button" class="btn btn-subtle btn-xs danger-txt" data-action="revoke-ssh-key" data-path="${esc(k.display_path)}" data-name="${esc(k.name)}">撤销授权</button>`
        : `<button type="button" class="btn btn-soft btn-xs" data-action="bind-ssh-key" data-path="${esc(k.display_path)}" data-purpose="ops">授权运维 (ops)</button>
           <button type="button" class="btn btn-ghost btn-xs" data-action="bind-ssh-key" data-path="${esc(k.display_path)}" data-purpose="backup">授权备份 (backup)</button>`;
      return `
        <div class="il-row" style="gap:8px;flex-wrap:wrap">
          <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;min-width:0">
            <strong class="mono" style="font-size:12.5px">${masked(k.name)}</strong>
            ${badge}
            <span class="muted mono" style="font-size:11.5px">${privateText(k.display_path, '私钥路径')}</span>
            ${hosts}
          </div>
          <div class="tb-group" style="gap:6px">${actions}</div>
        </div>`;
    })
    .join('');
}

function getFilteredAuditLogs() {
  const rf = state.auditFilter || 'all';
  const q = (document.getElementById('audit-search')?.value || '').trim().toLowerCase();
  return (state.auditLogs || []).filter((a) => {
    if (rf !== 'all' && a.result !== rf) return false;
    if (q && !`${a.action || ''} ${a.target || ''} ${a.detail || ''} ${a.auth_method || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });
}

export function exportAuditCsv() {
  const items = getFilteredAuditLogs();
  if (!items.length) { toast('当前没有可导出的审计日志'); return; }
  const header = ['时间', '认证方式', '动作', '目标', '结果', '摘要'];
  const lines = [
    header.map(toCsvCell).join(','),
    ...items.map((a) => [
      a.timestamp ?? a.created_at ?? '',
      maskText(a.auth_method || ''),
      maskText(a.action || ''),
      maskText(a.target || ''),
      maskText(a.result || ''),
      maskText(a.detail || ''),
    ].map(toCsvCell).join(',')),
  ];
  const stamp = new Date().toISOString().slice(0, 10);
  downloadTextFile(`mavltbackup-audit-${stamp}.csv`, `\uFEFF${lines.join('\n')}`, 'text/csv;charset=utf-8');
  toast(`已导出 ${items.length} 条脱敏审计日志 (CSV)`, 'ok');
}

export function renderAuditLogs() {
  const warnBox = document.getElementById('sec-compat-warnings');
  if (warnBox) {
    const warnings = state.compatibilityWarnings || [];
    if (warnings.length) {
      warnBox.classList.remove('hidden');
      warnBox.innerHTML = warnings
        .map((w) => `<div class="auth-banner warn"><strong>兼容与安全提示：</strong>${masked(w)}</div>`)
        .join('');
    } else {
      warnBox.classList.add('hidden');
      warnBox.innerHTML = '';
    }
  }

  document.querySelectorAll('#audit-result-filter .sr-b').forEach((b) => {
    b.classList.toggle('active', b.dataset.val === (state.auditFilter || 'all'));
  });

  const tbody = document.getElementById('sec-audit-tbody');
  if (!tbody) return;
  const items = getFilteredAuditLogs();
  tbody.innerHTML = items.length
    ? items
        .map((a) => {
          const resCls = a.result === 'success' ? 'ok' : a.result === 'denied' ? 'warn' : 'err';
          const hostAction = a.action === 'admin.step_up' ? a.target?.split(':', 1)[0] : a.action;
          const target = hostAction?.startsWith('host_key.')
            ? privateText(a.target, '主机地址已隐藏')
            : masked(a.target);
          return `
            <tr>
              <td class="num muted">${esc(fmtTime(a.timestamp ?? a.created_at))}</td>
              <td class="muted">${masked(a.auth_method || '—')}</td>
              <td><code>${masked(a.action)}</code></td>
              <td class="mono muted" style="max-width:180px;overflow-wrap:anywhere">${target}</td>
              <td><span class="inline-badge ${resCls}">${masked(a.result)}</span></td>
              <td class="muted" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${masked(a.detail || '')}">${masked(a.detail || '—')}</td>
            </tr>`;
        })
        .join('')
    : '<tr><td colspan="6" class="zero-box">暂无匹配的安全审计记录</td></tr>';
}

export function renderSecurity(secInfo, keys) {
  renderSecurityPolicyUI();

  const authSummary = document.getElementById('sec-auth-summary');
  if (authSummary) {
    const meta = state.authMeta || {};
    const idleSecs = Number(state.securitySettings?.idle_timeout_secs || state.sessionInfo?.idle_timeout_secs || meta.idle_timeout_secs || 300);
    const idleMins = Math.max(1, Math.round(idleSecs / 60));
    const lockRefreshOn = (state.securitySettings?.lock_on_refresh ?? meta.lock_on_refresh ?? true) !== false;
    const autoLockOn = (state.securitySettings?.auto_lock_enabled ?? meta.auto_lock_enabled ?? true) !== false;
    const lockDriver = meta.native_lock_monitor
      ? `原生事件监听已启用（${esc(meta.lock_monitor_driver || 'native')}）`
      : `仅浏览器生命周期兜底（${esc(meta.lock_monitor_driver || 'fallback')}，系统锁屏事件不可用）`;
    authSummary.innerHTML = `
      <div class="il-row"><span class="muted">当前解锁方式</span><span>独立管理密码</span></div>
      <div class="il-row"><span class="muted">刷新页面策略</span><span class="inline-badge ${lockRefreshOn ? 'ok' : 'warn'}">${lockRefreshOn ? '刷新自动锁定（默认）' : '同标签页刷新保持登录'}</span></div>
      <div class="il-row"><span class="muted">空闲与休眠锁屏</span><span class="inline-badge ${autoLockOn ? 'ok' : 'warn'}">${autoLockOn ? `已开启（${idleMins} 分钟无操作自动锁定）` : '已关闭（仅手动锁定或重启服务退出）'}</span></div>
      <div class="il-row"><span class="muted">系统锁屏/休眠监听</span><span>${autoLockOn ? lockDriver : '已按设置暂停自动锁屏'}</span></div>
      <div class="il-row"><span class="muted">后台定时备份</span><span>已授权任务在锁屏期间按计划继续运行</span></div>
    `;
  }

  const vault = secInfo.vault_path
    ? `${privateText(secInfo.vault_path, '加密库路径')}<button type="button" class="link-btn" data-action="copy-private" data-label="已复制加密库路径">复制</button>`
    : '—';
  document.getElementById('secrets-meta').innerHTML =
    `${secInfo.use_os_keyring ? '优先使用系统钥匙串 · ' : ''}本地加密库 ${vault}`;
  const vkeys = secInfo.vault_keys || [];
  const bindingMap = new Map((secInfo.bindings || []).map((b) => [b.name, b]));
  const allNames = Array.from(new Set([...vkeys, ...bindingMap.keys()])).sort();
  document.getElementById('secrets-list').innerHTML = allNames.length
    ? allNames
        .map((k) => {
          const b = bindingMap.get(k);
          const refText = vkeys.includes(k) ? `vault:${k}` : `keyring:${k}`;
          const purposeBadge = b ? `<span class="inline-badge neutral">${masked(b.purpose)}</span>` : '';
          const hosts = b?.allowed_hosts || [];
          const hostText = hosts.length
            ? `<span class="muted mono" style="font-size:11px;overflow-wrap:anywhere">${privateText(hosts.join(', '), `限定 ${hosts.length} 台主机`)}</span>`
            : '';
          return `
          <div class="il-row">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              ${privateText(refText, maskText(k))}
              <button type="button" class="link-btn" data-action="copy-private" data-label="已复制密码引用">复制</button>
              ${purposeBadge}
              ${hostText}
            </div>
            <button type="button" class="btn btn-subtle btn-xs" data-action="delete-secret" data-name="${esc(k)}">删除</button>
          </div>`;
        })
        .join('')
    : '<div class="zero-box">暂无已登记凭证（系统钥匙串条目不枚举）</div>';

  const hostTable = document.getElementById('hostkeys-tbody');
  hostTable.innerHTML = keys.length
    ? keys
        .map(
          (k, i) => `
          <tr>
            <td class="mono num"><span class="muted">#${i + 1}</span> ${privateEndpoint(k)}</td>
            <td class="mono muted">${esc(k.key_type)}</td>
            <td><code class="copyable fp-code" title="${esc(k.fingerprint_sha256)}" data-action="copy-text" data-copy="${esc(k.fingerprint_sha256)}" data-label="已复制安全指纹">${esc(k.fingerprint_sha256)}</code></td>
            <td class="r"><button type="button" class="btn btn-subtle btn-xs" data-action="remove-host-key">移除</button></td>
          </tr>`,
        )
        .join('')
    : '<tr><td colspan="4" class="zero-box">暂无已信任服务器</td></tr>';
  // Bind each button to the record the user actually saw, even if a refresh reorders rows.
  state.hostKeyByButton = new WeakMap();
  hostTable.querySelectorAll('[data-action="remove-host-key"]').forEach((btn, i) => {
    state.hostKeyByButton.set(btn, keys[i]);
  });

  renderLocalSshKeysList();
  renderGeneralSettingsUI();
  renderAuditLogs();
  renderSecurityCheckup();
}

export function renderGeneralSettingsUI() {
  const gs = state.generalSettings || {};
  const diskIn = document.getElementById('opt-min-free-disk');
  if (diskIn && document.activeElement !== diskIn) {
    diskIn.value = String(Math.max(0, Number(gs.min_free_disk_mb || 0)));
  }
  const concIn = document.getElementById('opt-max-concurrent-jobs');
  if (concIn && document.activeElement !== concIn) {
    concIn.value = String(Math.min(16, Math.max(1, Number(gs.max_concurrent_jobs || 3))));
  }
  const badge = document.getElementById('sec-local-disk-badge');
  if (badge) {
    const free = Number.isFinite(gs.local_disk_free_bytes) ? gs.local_disk_free_bytes : state.overview?.local_disk_free_bytes;
    const total = Number.isFinite(gs.local_disk_total_bytes) ? gs.local_disk_total_bytes : state.overview?.local_disk_total_bytes;
    const wmBytes = Number(gs.min_free_disk_mb || 0) * 1024 * 1024;
    if (Number.isFinite(free)) {
      const pct = Number.isFinite(total) && total > 0 ? Math.round(((total - free) / total) * 100) : null;
      const cls = wmBytes > 0 && free < wmBytes ? 'err' : (wmBytes > 0 && free < wmBytes * 1.2) || free < 2 * 1024 ** 3 ? 'warn' : 'ok';
      badge.className = `inline-badge ${cls} num`;
      badge.textContent = `本机可用 ${fmtBytes(free)}${pct !== null ? `（已用 ${pct}%）` : ''}`;
    } else {
      badge.className = 'inline-badge neutral num';
      badge.textContent = '本机磁盘信息暂不可用';
    }
  }
  const curMb = String(Math.max(0, Number(gs.min_free_disk_mb || 0)));
  document.querySelectorAll('[data-action="set-disk-watermark-preset"]').forEach((b) => {
    b.classList.toggle('active', b.dataset.mb === curMb);
  });
}

export async function downloadDiagnosticBundle() {
  try {
    const bundle = await api.exportDiagnosticBundle();
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    downloadTextFile(
      `mavltbackup-diagnostic-${stamp}.json`,
      JSON.stringify(bundle, null, 2),
      'application/json;charset=utf-8',
    );
    toast('已导出脱敏诊断包（零明文凭据、无真实 IP/地址）', 'ok');
  } catch (e) {
    if (!e.staleSession) toast(e.message, 'err');
  }
}

export function renderSecurityCheckup() {
  const rep = state.securityCheckup;
  const pauseChk = document.getElementById('opt-pause-destructive-ops');
  if (pauseChk && rep) pauseChk.checked = Boolean(rep.destructive_ops_paused);
  const box = document.getElementById('sec-checkup-box');
  if (!box) return;
  if (!rep) {
    box.innerHTML = '<div class="muted">点击「刷新体检」执行严格只读安全体检（不连接远端主机，不修改系统权限）。</div>';
    return;
  }
  const badgeMap = {
    blocking: ['err', '阻塞'],
    warning: ['warn', '警告'],
    pass: ['ok', '通过'],
    unverified: ['neutral', '未核实'],
  };
  const renderItem = (it) => {
    const [cls, lbl] = badgeMap[it.status] || ['neutral', it.status];
    return `<div class="il-row"><div><strong>${masked(it.title)}</strong><div class="muted" style="font-size:12px">${masked(it.impact)} · 建议：${masked(it.suggestion)}</div></div><span class="inline-badge ${cls}">${masked(lbl)}</span></div>`;
  };
  const anomaliesHtml = (rep.anomalies || []).length
    ? `<div class="auth-banner warn"><strong>异常合并提醒（${rep.anomalies.length} 项）：</strong>${rep.anomalies.map((a) => masked(a.summary)).join('；')}</div>`
    : '';
  const items = rep.global_items || [];
  const passCnt = items.filter((x) => x.status === 'pass').length;
  const warnCnt = items.filter((x) => x.status === 'warning').length;
  const blockCnt = items.filter((x) => x.status === 'blocking').length;
  const scorePct = items.length ? Math.round((passCnt / items.length) * 100) : 100;
  const ringR = 18;
  const ringC = 2 * Math.PI * ringR;
  const ringOffset = ringC * (1 - scorePct / 100);
  const ringTone = blockCnt > 0 ? 'err' : warnCnt > 0 ? 'warn' : '';
  const scoreCardHtml = items.length
    ? `<div class="sec-score-card">
        <div class="sec-score-l">
          <div class="sec-ring-wrap">
            <svg class="sec-ring-svg" viewBox="0 0 46 46" aria-hidden="true">
              <circle class="sec-ring-bg" cx="23" cy="23" r="${ringR}"/>
              <circle class="sec-ring-fg ${ringTone}" cx="23" cy="23" r="${ringR}" stroke-dasharray="${ringC.toFixed(1)}" stroke-dashoffset="${ringOffset.toFixed(1)}"/>
            </svg>
            <span class="sec-ring-val num">${scorePct}%</span>
          </div>
          <div>
            <strong>${blockCnt > 0 ? '存在阻塞级安全隐患' : warnCnt > 0 ? '安全基线良好（含建议优化项）' : '安全体检全部通过'}</strong>
            <div class="muted" style="font-size:11.6px">${masked(rep.read_only_note)}（${esc(fmtTime(rep.checked_at))}）</div>
          </div>
        </div>
        <div class="sec-score-pills num">
          <span class="inline-badge ok">通过 ${passCnt}</span>
          ${warnCnt ? `<span class="inline-badge warn">警告 ${warnCnt}</span>` : ''}
          ${blockCnt ? `<span class="inline-badge err">阻塞 ${blockCnt}</span>` : ''}
        </div>
      </div>`
    : `<div class="muted" style="font-size:12px">${masked(rep.read_only_note)}（检测时间：${esc(fmtTime(rep.checked_at))}）</div>`;

  box.innerHTML = `
    ${scoreCardHtml}
    ${anomaliesHtml}
    ${items.map(renderItem).join('')}
  `;
  renderOverviewAlerts();
}

export function renderWebhooks() {
  const box = document.getElementById('webhooks-grid');
  if (!state.webhooks.length) {
    box.innerHTML = '<div class="panel-box zero-box" style="grid-column:1/-1">暂无机器人，点击右上角「添加机器人」即可接入飞书、钉钉或企业微信</div>';
    return;
  }
  box.innerHTML = state.webhooks
    .map(
      (n) => `
      <div class="wh-item">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <div><strong>${masked(n.name)}</strong> <span class="muted" style="margin-left:6px">${masked(hookKindText(n.kind))}</span></div>
          ${n.enabled ? statusBadge('enabled') : statusBadge('disabled')}
        </div>
        <div class="muted mono" style="word-break:break-all">${privateText(n.url_masked, '通知地址')}</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          ${n.on_failure ? '<span class="inline-badge err">失败提醒</span>' : ''}
          ${n.on_recovery ? '<span class="inline-badge ok">恢复提醒</span>' : ''}
          ${n.on_success ? '<span class="inline-badge neutral">成功提醒</span>' : ''}
          ${n.has_secret ? '<span class="inline-badge neutral">加签</span>' : ''}
        </div>
        <div class="wh-foot">
          <button type="button" class="btn btn-subtle btn-xs" data-action="open-webhook-modal" data-name="${esc(n.name)}">编辑</button>
          <button type="button" class="btn btn-soft btn-xs" data-action="test-webhook" data-name="${esc(n.name)}">发测试消息</button>
          <button type="button" class="btn btn-danger btn-xs" data-action="delete-webhook" data-name="${esc(n.name)}">删除</button>
        </div>
      </div>`,
    )
    .join('');
}

export function exportLiveLogs() {
  const rows = getFilteredLiveLogs();
  if (!rows.length) { toast('当前没有可导出的本机日志'); return; }
  const text = maskText(
    rows
      .map((ev) => `[${ev.timestamp || ''}] [${(ev.level || 'info').toUpperCase()}] ${ev.job_id ? `[${ev.job_id}] ` : ''}${ev.message || ''}`)
      .join('\n'),
  );
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  downloadTextFile(`mavltbackup-daemon-${stamp}.log`, text, 'text/plain;charset=utf-8');
  toast(`已导出 ${rows.length} 条脱敏日志`, 'ok');
}

function getFilteredLiveLogs() {
  const q = (document.getElementById('log-search')?.value || '').trim().toLowerCase();
  const jid = document.getElementById('log-job-filter')?.value || '';
  return state.liveLogs.filter((ev) => {
    if (state.logFilter !== 'all' && (ev.level || 'info') !== state.logFilter) return false;
    if (jid && (ev.job_id || '') !== jid) return false;
    if (q && !`${ev.job_id || ''} ${ev.message || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });
}

export function syncLiveLogPauseBtn() {
  const btn = document.getElementById('log-pause-btn');
  if (!btn) return;
  if (state.liveLogsPaused) {
    btn.className = 'btn btn-soft btn-xs';
    btn.textContent = state.liveLogsBuffered > 0 ? `恢复滚屏 (+${state.liveLogsBuffered})` : '恢复滚屏';
  } else {
    btn.className = 'btn btn-ghost btn-xs';
    btn.textContent = '暂停滚屏';
  }
}

export function renderLiveLogs() {
  syncLiveLogPauseBtn();
  const box = document.getElementById('live-log-box');
  if (!box) return;
  const rows = getFilteredLiveLogs();
  document.getElementById('log-count-label').textContent = `共 ${rows.length} 条`;
  if (!rows.length) {
    box.innerHTML = `<div class="term-zero">${state.liveLogs.length ? '没有匹配当前筛选条件的日志' : '后台服务运行正常，有新动态时会实时显示在这里…'}</div>`;
    return;
  }
  box.innerHTML = rows
    .map((ev) => {
      const lv = ev.level || 'info';
      const rowCls = lv === 'error' ? ' error' : lv === 'warn' ? ' warn' : '';
      return `<div class="tl${rowCls}"><span class="tl-ts num">${esc(fmtTime(ev.timestamp))}</span><span class="tl-lv ${masked(lv)}">${masked(lv.toUpperCase())}</span>${ev.job_id ? `<span class="tl-job">[${masked(ev.job_id)}]</span>` : ''}<span class="tl-msg">${masked(ev.message)}</span></div>`;
    })
    .join('');
  if (document.getElementById('log-autoscroll')?.checked) box.scrollTop = box.scrollHeight;
}
