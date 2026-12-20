/**
 * Topbar live progress strip, desktop/browser notifications, webhooks, and live console logs.
 */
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

export function exportLiveLogsCurrentBuffer() {
  const rows = getFilteredLiveLogs();
  if (!rows.length) { toast('当前没有可导出的本机日志'); return false; }
  const text = maskText(
    rows
      .map((ev) => `[${ev.timestamp || ''}] [${(ev.level || 'info').toUpperCase()}] ${ev.job_id ? `[${ev.job_id}] ` : ''}${ev.message || ''}`)
      .join('\n'),
  );
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  downloadTextFile(`mavltbackup-daemon-${stamp}.log`, text, 'text/plain;charset=utf-8');
  toast(`已导出 ${rows.length} 条脱敏日志`, 'ok');
  return true;
}

export function exportLiveLogs() {
  return exportLiveLogsCurrentBuffer();
}

export function getFilteredLiveLogs() {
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
