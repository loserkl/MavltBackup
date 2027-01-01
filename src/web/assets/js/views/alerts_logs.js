/**
 * Topbar live progress strip, desktop/browser notifications, webhooks, and live console logs.
 */
import { api, hasActiveSession } from '../api.js';
import { getPref, PREF_KEYS, setPref } from '../lib/prefs.js';
import { state } from '../store.js';
import { maskText, patchStableHtml, privateText } from '../privacy.js';
import { syncCustomSelect } from '../ui/dropdown.js';
import {
  downloadTextFile,
  esc,
  fmtRelativeFuture,
  fmtSpeed,
  fmtTime,
  hookKindText,
  ICONS,
  statusBadge,
} from '../formatters.js';
import { toast } from '../ui/modal.js';
import { activateViewTab } from '../ui/section_nav.js';

// Escape only after redaction. Keep action identifiers and checksums intact.
const masked = (value) => esc(maskText(value));

const NOTIFY_CHANNEL_LABELS = {
  'notify.email': '邮箱告警',
  'notify.webhook': '群机器人',
  'notify.desktop': '系统通知',
};

export function setAlertsTab(tab, { onEnterChannels = null, onEnterHistory = null, scrollTop = true } = {}) {
  const valid = new Set(['email', 'patrol', 'channels', 'history']);
  const next = valid.has(tab) ? tab : 'email';
  const changed = (state.alertsTab || 'email') !== next;
  state.alertsTab = next;
  activateViewTab('alerts', next, { scrollTop });
  if (next === 'email') {
    renderEmailSettings(false);
  } else if (next === 'patrol') {
    renderMonitorSettings(false);
  } else if (next === 'channels') {
    renderNotifySettings();
    renderWebhooks();
    if (
      typeof onEnterChannels === 'function' &&
      (changed || !document.getElementById('desktop-notify-permission')?.textContent)
    ) {
      onEnterChannels();
    }
  } else if (next === 'history') {
    renderNotificationHistory();
    if (typeof onEnterHistory === 'function' && changed) onEnterHistory();
  }
}

export function renderAlertsPostureStrip() {
  const box = document.getElementById('alerts-posture-strip');
  if (!box) return;
  const email = state.emailSettings || {};
  const emailRules = [];
  if (email.enabled) {
    if (email.on_backup_failure !== false) emailRules.push('失败');
    if (email.on_backup_recovery !== false) emailRules.push('恢复');
    if (email.on_backup_success) emailRules.push('成功');
    if (email.on_server_attack !== false || email.on_server_anomaly !== false) emailRules.push('主机');
  }
  const emailSub = email.enabled
    ? (emailRules.length ? `仅${emailRules.join('/')}触发 · ${(email.to || []).length} 收件人` : '未勾选任何触发事件')
    : '配置授权码后异常自动发信';

  const mon = state.monitorSettings || {};
  const monSt = state.monitorStatus || {};
  const monErrs = Number(monSt.attack_count || 0) + Number(monSt.unreachable_count || 0);
  const monVal = mon.enabled ? (monErrs ? `${monErrs} 台异常` : '运行中') : '未开启';
  const monSub = mon.enabled
    ? `${fmtIntervalHuman(mon.interval_secs)} · 覆盖 ${monSt.eligible_servers || 0}/${monSt.total_servers || 0} 台`
    : '开启后自动监测攻击与资源告警';

  const ns = state.notifySettings || {};
  const desktopOn = Boolean(ns.desktop_notifications);
  const browserPref = getPref(PREF_KEYS.BROWSER_NOTIFY, false);
  const browserOn = window.Notification?.permission === 'granted' && (browserPref === true || browserPref === '1');
  const localVal = desktopOn && browserOn ? '双通道' : desktopOn ? '系统通知' : browserOn ? '浏览器' : '未开启';
  const localRules = [];
  if (ns.desktop_notify_on_success !== false) localRules.push('成功');
  if (ns.desktop_notify_on_failure !== false) localRules.push('异常');
  const localSub = (desktopOn || browserOn) ? `时机：${localRules.join('/') || '无'}` : '关闭网页仍可通过系统通知提醒';

  const hooks = Array.isArray(state.webhooks) ? state.webhooks : [];
  const enabledHooks = hooks.filter((h) => h.enabled).length;
  const hist = Array.isArray(state.notifyHistory) ? state.notifyHistory : [];
  const recentFail = hist.filter((r) => r.result !== 'success').length;

  patchStableHtml(
    box,
    `
    <div class="m-card clickable" data-action="set-alerts-tab" data-tab="email">
      <div class="m-label"><span>邮箱告警 (SMTP)</span><span class="m-ico ${email.enabled ? 'ok' : ''}" aria-hidden="true">${ICONS.shield}</span></div>
      <div class="m-val num">${email.enabled ? '已启用' : '未启用'}</div>
      <div class="m-sub">${esc(emailSub)}</div>
    </div>
    <div class="m-card clickable ${monErrs ? 'tone-err' : ''}" data-action="set-alerts-tab" data-tab="patrol">
      <div class="m-label"><span>服务器定时巡检</span><span class="m-ico ${monErrs ? 'warn' : mon.enabled ? 'ok' : ''}" aria-hidden="true">${ICONS.server}</span></div>
      <div class="m-val num">${esc(monVal)}</div>
      <div class="m-sub">${esc(monSub)}</div>
    </div>
    <div class="m-card clickable" data-action="set-alerts-tab" data-tab="channels">
      <div class="m-label"><span>本机与浏览器提醒</span><span class="m-ico ${desktopOn || browserOn ? 'ok' : ''}" aria-hidden="true">${ICONS.clock}</span></div>
      <div class="m-val num">${esc(localVal)}</div>
      <div class="m-sub">${esc(localSub)}</div>
    </div>
    <div class="m-card clickable ${recentFail ? 'tone-warn' : ''}" data-action="set-alerts-tab" data-tab="history">
      <div class="m-label"><span>群机器人与送达</span><span class="m-ico ${recentFail ? 'warn' : 'cyan'}" aria-hidden="true">${ICONS.archive}</span></div>
      <div class="m-val num">${enabledHooks} / ${hooks.length} 启用</div>
      <div class="m-sub num">${hist.length ? `近 ${hist.length} 条记录${recentFail ? ` · ${recentFail} 次失败` : ' · 全部成功'}` : '暂无通知送达记录'}</div>
    </div>`,
  );
}

export function renderNotificationHistory() {
  const tbody = document.getElementById('alerts-history-tbody');
  const cntEl = document.getElementById('alerts-history-count');
  const tabCntEl = document.getElementById('alerts-tab-cnt-history');
  const rows = Array.isArray(state.notifyHistory) ? state.notifyHistory : [];
  if (cntEl) cntEl.textContent = String(rows.length);
  if (tabCntEl) {
    const recentFail = rows.filter((r) => r.result !== 'success').length;
    tabCntEl.textContent = String(rows.length);
    tabCntEl.className = `tab-cnt${recentFail > 0 ? ' warn' : ''}`;
  }
  if ((state.alertsTab || 'email') !== 'history') return;
  if (!tbody) return;
  const html = rows.length
    ? rows
        .map((r) => {
          const chLabel = NOTIFY_CHANNEL_LABELS[r.action] || r.action;
          const ok = r.result === 'success';
          return `
            <tr>
              <td class="num muted" style="white-space:nowrap">${esc(fmtTime(r.timestamp))}</td>
              <td><span class="inline-badge neutral">${esc(chLabel)}</span></td>
              <td class="mono muted">${masked(r.target || '—')}</td>
              <td>${ok ? '<span class="inline-badge ok">已送达</span>' : '<span class="inline-badge err">失败</span>'}</td>
              <td class="muted" style="max-width:340px;overflow-wrap:anywhere">${masked(r.detail || '—')}</td>
            </tr>`;
        })
        .join('')
    : '<tr><td colspan="5" class="zero-box">暂无通知送达记录（发送备份结果或巡检告警后会记录于此）</td></tr>';
  patchStableHtml(tbody, html);
}

export function renderTopbarProgress() {
  const d = state.overview;
  const activeProgs = Object.values(state.liveProgress || {});
  const activeUploads = (state.filesBgUploads || []).filter(
    (t) => t.status === 'uploading' || t.status === 'committing',
  );
  const summaryEl = document.getElementById('sb-summary');
  const nowDot = document.getElementById('now-dot');
  if (!summaryEl) return;

  if (activeProgs.length > 0) {
    const p = activeProgs[0];
    const spd = p.speed_bps > 0 ? ` · ${fmtSpeed(p.speed_bps)}` : '';
    const extraJobs = activeProgs.length > 1 ? ` (+${activeProgs.length - 1})` : '';
    const upSuffix = activeUploads.length > 0 ? ` · 上传 ${activeUploads.length} 项` : '';
    summaryEl.textContent = `备份中 ${p.percent}%${spd}${extraJobs}${upSuffix}`;
    if (nowDot) {
      nowDot.classList.remove('warn', 'err');
      nowDot.classList.add('run');
    }
    return;
  }

  if (activeUploads.length > 0) {
    const u = activeUploads[0];
    const pct = Math.min(100, Math.max(0, Math.round(Number(u.pct || 0))));
    const spd = u.speed_bps > 0 ? ` · ${fmtSpeed(u.speed_bps)}` : '';
    const suffix = activeUploads.length > 1 ? ` (+${activeUploads.length - 1})` : '';
    summaryEl.textContent =
      u.status === 'committing'
        ? `上传提交中${suffix}`
        : `后台上传 ${pct}%${spd}${suffix}`;
    if (nowDot) {
      nowDot.classList.remove('warn', 'err');
      nowDot.classList.add('run');
    }
    return;
  }

  if (!d) return;
  summaryEl.textContent = d.running_jobs.length
    ? `正在备份 ${d.running_jobs.length} 个任务`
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
  renderAlertsPostureStrip();
  if ((state.alertsTab || 'email') !== 'channels') return;
  const ns = state.notifySettings || {};
  const permission = window.Notification?.permission;
  const badge = document.getElementById('browser-notify-permission');
  const browserPref = getPref(PREF_KEYS.BROWSER_NOTIFY, false);
  const browserOn = permission === 'granted' && (browserPref === true || browserPref === '1');
  const unsupportedLabel = window.__MAVLT_DESKTOP__
    ? '桌面端请使用上方系统通知'
    : '此浏览器不支持';
  badge.textContent = { granted: '网站已获授权', denied: '网站通知被阻止', default: '网站尚未授权' }[permission] || unsupportedLabel;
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
  if (!window.Notification) {
    throw new Error(
      window.__MAVLT_DESKTOP__
        ? '桌面客户端请直接使用上方的「本机系统通知」开关。'
        : '当前浏览器不支持站点通知，请使用系统通知。',
    );
  }
  const permission = Notification.permission === 'default'
    ? await Notification.requestPermission() : Notification.permission;
  if (permission === 'denied') throw new Error('浏览器已阻止通知。请在地址栏的网站设置中允许通知，再重试。');
  if (permission !== 'granted') throw new Error('尚未获得网站通知权限。请重试并选择允许。');
}

function testBrowserNotification(signal) {
  const notice = new Notification('MarkBackup 浏览器通知测试', {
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
        setPref(PREF_KEYS.BROWSER_NOTIFY, Boolean(enabling));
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


let emailFormDirty = false;
let monitorFormDirty = false;

const EMAIL_PRESETS = {
  qq: { smtp_host: 'smtp.qq.com', smtp_port: 465, security: 'tls', hint: 'QQ 邮箱请使用「设置 → 账户 → POP3/SMTP 服务」生成的 16 位授权码' },
  163: { smtp_host: 'smtp.163.com', smtp_port: 465, security: 'tls', hint: '163 邮箱请在网页版「设置 → POP3/SMTP/IMAP」开启 SMTP 并使用授权密码' },
  exmail: { smtp_host: 'smtp.exmail.qq.com', smtp_port: 465, security: 'tls', hint: '腾讯企业邮开启微信绑定时请使用专用客户端密码' },
  aliyun: { smtp_host: 'smtp.qiye.aliyun.com', smtp_port: 465, security: 'tls', hint: '阿里企业邮使用发件账号及 SMTP 密码（465 SSL）' },
  gmail: { smtp_host: 'smtp.gmail.com', smtp_port: 465, security: 'tls', hint: 'Gmail 需开启两步验证并创建「应用专用密码 (App Password)」' },
  outlook: { smtp_host: 'smtp.office365.com', smtp_port: 587, security: 'starttls', hint: 'Outlook / Microsoft 365 使用 587 STARTTLS（需允许 SMTP AUTH）' },
};

export function setEmailFormDirty(v) {
  emailFormDirty = Boolean(v);
}

export function setMonitorFormDirty(v) {
  monitorFormDirty = Boolean(v);
}

export function resetAlertFormsDirty() {
  emailFormDirty = false;
  monitorFormDirty = false;
}

function fmtIntervalHuman(secs) {
  const s = Math.max(60, Number(secs) || 300);
  if (s >= 3600 && s % 3600 === 0) return `每 ${s / 3600} 小时`;
  if (s >= 60 && s % 60 === 0) return `每 ${s / 60} 分钟`;
  return `每 ${s} 秒`;
}

export function applyEmailPreset(key) {
  const p = EMAIL_PRESETS[key];
  const f = document.getElementById('email-settings-form');
  if (!p || !f) return;
  f.smtp_host.value = p.smtp_host;
  f.smtp_port.value = String(p.smtp_port);
  f.security.value = p.security;
  syncCustomSelect(f.security);
  const hint = document.getElementById('email-pw-hint');
  if (hint) hint.textContent = p.hint;
  emailFormDirty = true;
}

export function renderEmailSettings(force = false) {
  const f = document.getElementById('email-settings-form');
  const badge = document.getElementById('email-status-badge');
  const cfg = state.emailSettings;
  if (!f || !cfg) return;

  if (badge) {
    if (cfg.enabled) {
      badge.className = 'inline-badge ok';
      badge.textContent = `已启用 · ${(cfg.to || []).length} 个收件人`;
    } else {
      badge.className = 'inline-badge neutral';
      badge.textContent = '未启用';
    }
  }
  renderAlertsPostureStrip();

  if ((emailFormDirty && !force) || (!force && (state.alertsTab || 'email') !== 'email')) return;

  f.enabled.checked = Boolean(cfg.enabled);
  f.smtp_host.value = cfg.smtp_host || '';
  f.smtp_port.value = String(cfg.smtp_port || 465);
  f.security.value = cfg.security || 'tls';
  syncCustomSelect(f.security);
  f.username.value = cfg.username || '';
  f.inline_password.value = '';
  f.inline_password.placeholder = cfg.has_password
    ? '已加密保存（不改请留空）'
    : '填写 SMTP 授权码或密码';
  f.from.value = cfg.from || '';
  f.from_name.value = cfg.from_name || 'MarkBackup 告警中心';
  f.to.value = Array.isArray(cfg.to) ? cfg.to.join(', ') : '';
  f.on_backup_failure.checked = cfg.on_backup_failure !== false;
  f.on_backup_recovery.checked = cfg.on_backup_recovery !== false;
  f.on_backup_success.checked = Boolean(cfg.on_backup_success);
  f.on_retention_error.checked = cfg.on_retention_error !== false;
  f.on_server_attack.checked = cfg.on_server_attack !== false;
  f.on_server_anomaly.checked = cfg.on_server_anomaly !== false;
  f.on_server_recovery.checked = cfg.on_server_recovery !== false;
  f.include_details.checked = cfg.include_details !== false;
  f.allow_private_target.checked = Boolean(cfg.allow_private_target);
}

function collectEmailFormPayload(f) {
  const toList = String(f.to.value || '')
    .split(/[\s,;，；]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return {
    enabled: Boolean(f.enabled.checked),
    smtp_host: f.smtp_host.value.trim(),
    smtp_port: Number(f.smtp_port.value) || 465,
    security: f.security.value || 'tls',
    username: f.username.value.trim(),
    inline_password: f.inline_password.value.trim() || null,
    clear_password: false,
    from: f.from.value.trim(),
    from_name: f.from_name.value.trim() || 'MarkBackup 告警中心',
    to: toList,
    on_backup_failure: Boolean(f.on_backup_failure.checked),
    on_backup_recovery: Boolean(f.on_backup_recovery.checked),
    on_backup_success: Boolean(f.on_backup_success.checked),
    on_retention_error: Boolean(f.on_retention_error.checked),
    on_server_attack: Boolean(f.on_server_attack.checked),
    on_server_anomaly: Boolean(f.on_server_anomaly.checked),
    on_server_recovery: Boolean(f.on_server_recovery.checked),
    include_details: Boolean(f.include_details.checked),
    allow_private_target: Boolean(f.allow_private_target.checked),
    timeout_secs: Number(state.emailSettings?.timeout_secs) || 20,
  };
}

export async function handleEmailFormSubmit(ev, onSaved) {
  ev.preventDefault();
  const f = ev.target;
  const resultEl = document.getElementById('email-test-result');
  const saveBtn = document.getElementById('btn-save-email');
  const setStatus = (msg, tone = 'ok') => {
    if (!resultEl) return;
    resultEl.textContent = maskText(msg);
    resultEl.dataset.tone = tone;
  };
  const payload = collectEmailFormPayload(f);

  if (saveBtn) { saveBtn.disabled = true; saveBtn.classList.add('is-loading'); }
  setStatus('正在保存邮箱配置…', 'busy');
  try {
    const saved = await api.saveEmailSettings(payload);
    state.emailSettings = saved;
    emailFormDirty = false;
    renderEmailSettings(true);
    setStatus('邮箱配置已加密保存。', 'ok');
    toast('已保存邮箱告警配置', 'ok');
    if (onSaved) onSaved();
  } catch (e) {
    if (!e.cancelled) {
      setStatus(e.message || '保存失败', 'err');
      toast(e.message, 'err');
    } else {
      setStatus('', '');
    }
  } finally {
    if (saveBtn) { saveBtn.disabled = false; saveBtn.classList.remove('is-loading'); }
  }
}

export async function handleTestEmail(btn) {
  const resultEl = document.getElementById('email-test-result');
  const f = document.getElementById('email-settings-form');
  const setStatus = (msg, tone = 'ok') => {
    if (!resultEl) return;
    resultEl.textContent = maskText(msg);
    resultEl.dataset.tone = tone;
  };
  const useDraft = Boolean(f && (emailFormDirty || !state.emailSettings?.smtp_host));
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  setStatus(
    useDraft ? '正在按当前表单草稿连接 SMTP 服务器并发送测试邮件…' : '正在连接 SMTP 服务器并发送测试邮件…',
    'busy',
  );
  try {
    const resp = useDraft
      ? await api.testEmailDraft(collectEmailFormPayload(f))
      : await api.testEmailSettings();
    const msg = resp?.message || '测试邮件发送成功，请查收收件箱（及垃圾箱）';
    setStatus(msg, 'ok');
    toast(msg, 'ok');
  } catch (e) {
    setStatus('发送失败：' + (e.message || '未知错误'), 'err');
    toast('测试邮件发送失败：' + e.message, 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

export function applyMonitorIntervalPreset(secs) {
  const f = document.getElementById('monitor-settings-form');
  if (!f) return;
  const n = Math.max(60, Math.min(86400, Number(secs) || 300));
  if (n >= 3600 && n % 3600 === 0) {
    f.interval_unit.value = 'hours';
    f.interval_value.value = String(n / 3600);
  } else {
    f.interval_unit.value = 'minutes';
    f.interval_value.value = String(Math.max(1, Math.round(n / 60)));
  }
  syncCustomSelect(f.interval_unit);
  monitorFormDirty = true;
}

export function renderMonitorSettings(force = false) {
  const f = document.getElementById('monitor-settings-form');
  const badge = document.getElementById('monitor-status-badge');
  const metaLine = document.getElementById('monitor-meta-line');
  const cfg = state.monitorSettings;
  const st = state.monitorStatus;
  if (!f) return;

  if (badge) {
    if (st?.running) {
      badge.className = 'inline-badge run';
      badge.textContent = '正在巡检…';
    } else if (cfg?.enabled) {
      if ((st?.attack_count || 0) > 0) {
        badge.className = 'inline-badge err';
        badge.textContent = `运行中 · 发现 ${st.attack_count} 台攻击预警`;
      } else if ((st?.unreachable_count || 0) > 0 || (st?.anomaly_count || 0) > 0) {
        badge.className = 'inline-badge warn';
        badge.textContent = `运行中 · ${(st?.unreachable_count || 0) + (st?.anomaly_count || 0)} 台异常`;
      } else {
        badge.className = 'inline-badge ok';
        badge.textContent = `运行中 · ${fmtIntervalHuman(cfg.interval_secs)}`;
      }
    } else {
      badge.className = 'inline-badge neutral';
      badge.textContent = '未开启';
    }
  }

  if (metaLine && st) {
    const parts = [`纳入巡检 ${st.eligible_servers}/${st.total_servers} 台服务器`];
    if (st.last_cycle_at) parts.push(`上次巡检 ${fmtTime(st.last_cycle_at)}`);
    if (cfg?.enabled && st.next_cycle_at) parts.push(`下次巡检 ${fmtRelativeFuture(st.next_cycle_at)}`);
    metaLine.textContent = parts.join(' · ');
  }

  if (cfg && (force || (!monitorFormDirty && (state.alertsTab || 'email') === 'patrol'))) {
    f.enabled.checked = Boolean(cfg.enabled);
    const secs = Math.max(60, Number(cfg.interval_secs) || 300);
    if (secs >= 3600 && secs % 3600 === 0) {
      f.interval_unit.value = 'hours';
      f.interval_value.value = String(secs / 3600);
    } else {
      f.interval_unit.value = 'minutes';
      f.interval_value.value = String(Math.max(1, Math.round(secs / 60)));
    }
    syncCustomSelect(f.interval_unit);

    const cdVal = String(cfg.cooldown_secs || 1800);
    if (!Array.from(f.cooldown_secs.options).some((o) => o.value === cdVal)) {
      const opt = document.createElement('option');
      opt.value = cdVal;
      opt.textContent = fmtIntervalHuman(cdVal);
      f.cooldown_secs.appendChild(opt);
    }
    f.cooldown_secs.value = cdVal;
    syncCustomSelect(f.cooldown_secs);

    f.notify_on_attack.checked = cfg.notify_on_attack !== false;
    f.notify_on_unreachable.checked = cfg.notify_on_unreachable !== false;
    f.notify_on_anomaly.checked = cfg.notify_on_anomaly !== false;
    f.notify_on_recovery.checked = cfg.notify_on_recovery !== false;
    f.include_warn_alerts.checked = Boolean(cfg.include_warn_alerts);

    f.ssh_fail_24h_threshold.value = String(cfg.ssh_fail_24h_threshold ?? 200);
    f.ssh_fail_ip_threshold.value = String(cfg.ssh_fail_ip_threshold ?? 60);
    f.ssh_fail_delta_threshold.value = String(cfg.ssh_fail_delta_threshold ?? 30);
    f.syn_recv_threshold.value = String(cfg.syn_recv_threshold ?? 300);
    f.conn_per_ip_threshold.value = String(cfg.conn_per_ip_threshold ?? 200);
    f.cpu_threshold_pct.value = String(cfg.cpu_threshold_pct ?? 90);
    f.mem_threshold_pct.value = String(cfg.mem_threshold_pct ?? 92);
    f.disk_threshold_pct.value = String(cfg.disk_threshold_pct ?? 92);
  }

  if ((state.alertsTab || 'email') === 'patrol' || force) {
    renderMonitorServersList();
  }
  renderAlertsPostureStrip();
}

export function renderMonitorServersList() {
  const box = document.getElementById('monitor-servers-list');
  if (!box) return;
  const st = state.monitorStatus;
  const list = Array.isArray(st?.servers) ? st.servers : [];
  if (!list.length) {
    if (!state.monitorSettings?.enabled) {
      patchStableHtml(box, '');
      return;
    }
    patchStableHtml(box, '<div class="muted" style="font-size:12px">暂无托管主机。去「服务器」添加并开启「诊断与日志」即可参与巡检。</div>');
    return;
  }
  const badgeMap = {
    ok: ['ok', '正常'],
    attack: ['err', '疑似被攻击'],
    anomaly: ['warn', '状态异常'],
    unreachable: ['err', '失联 / 不可达'],
    skipped: ['neutral', '已跳过'],
    pending: ['neutral', '待首次巡检'],
  };
  patchStableHtml(box, list
    .map((s) => {
      const [cls, txt] = badgeMap[s.status] || ['neutral', s.status || '未知'];
      const rowCls = s.status === 'attack' ? 'is-attack' : (s.status === 'anomaly' || s.status === 'unreachable' ? `is-${s.status}` : '');
      const metricsParts = [];
      if (s.cpu_pct != null) metricsParts.push(`CPU ${s.cpu_pct}%`);
      if (s.mem_pct != null) metricsParts.push(`内存 ${s.mem_pct}%`);
      if (s.max_disk_pct != null) metricsParts.push(`磁盘 ${s.max_disk_pct}%`);
      if (s.ssh_failed_24h != null) metricsParts.push(`SSH 24h 失败 ${s.ssh_failed_24h}`);
      if (s.tcp_syn_recv != null) metricsParts.push(`SYN ${s.tcp_syn_recv}`);
      if (s.latency_ms != null) metricsParts.push(`${s.latency_ms}ms`);
      const detailLine = s.skip_reason
        ? `<div class="muted" style="font-size:11.6px">${masked(s.skip_reason)}</div>`
        : metricsParts.length
          ? `<div class="patrol-row-metrics num">${esc(metricsParts.join(' · '))}</div>`
          : '';
      const alertLines = Array.isArray(s.alerts) && s.alerts.length
        ? `<div class="patrol-row-alerts">${s.alerts.map((a) => `• ${masked(a.title)}（${masked(a.detail)}）`).join('<br/>')}</div>`
        : '';
      return `
        <div class="patrol-row ${rowCls}">
          <div class="patrol-row-main">
            <div class="patrol-row-top">
              <strong>${masked(s.server_name)}</strong>
              <span class="muted mono" style="font-size:11.5px">${privateText(s.host, '主机地址')}</span>
              <span class="inline-badge ${cls}">${esc(txt)}</span>
            </div>
            ${detailLine}
            ${alertLines}
          </div>
          <div class="muted num" style="font-size:11.5px;flex-shrink:0">${s.last_checked_at ? esc(fmtTime(s.last_checked_at)) : '—'}</div>
        </div>`;
    })
    .join(''));
}

export async function handleMonitorFormSubmit(ev, onSaved) {
  ev.preventDefault();
  const f = ev.target;
  const resultEl = document.getElementById('monitor-run-result');
  const saveBtn = document.getElementById('btn-save-monitor');
  const setStatus = (msg, tone = 'ok') => {
    if (!resultEl) return;
    resultEl.textContent = maskText(msg);
    resultEl.dataset.tone = tone;
  };
  const unit = f.interval_unit.value === 'hours' ? 'hours' : 'minutes';
  const rawVal = Math.max(1, Number(f.interval_value.value) || 1);
  const intervalSecs = unit === 'hours' ? rawVal * 3600 : rawVal * 60;
  if (intervalSecs < 60 || intervalSecs > 86400) {
    setStatus('巡检间隔需在 1 分钟至 24 小时之间', 'err');
    toast('巡检间隔需在 1 分钟至 24 小时之间', 'err');
    return;
  }

  const payload = {
    enabled: Boolean(f.enabled.checked),
    interval_secs: intervalSecs,
    cooldown_secs: Number(f.cooldown_secs.value) || 1800,
    notify_on_attack: Boolean(f.notify_on_attack.checked),
    notify_on_unreachable: Boolean(f.notify_on_unreachable.checked),
    notify_on_anomaly: Boolean(f.notify_on_anomaly.checked),
    notify_on_recovery: Boolean(f.notify_on_recovery.checked),
    include_warn_alerts: Boolean(f.include_warn_alerts.checked),
    server_ids: Array.isArray(state.monitorSettings?.server_ids) ? state.monitorSettings.server_ids : [],
    ssh_fail_24h_threshold: Math.max(1, Number(f.ssh_fail_24h_threshold.value) || 200),
    ssh_fail_ip_threshold: Math.max(1, Number(f.ssh_fail_ip_threshold.value) || 60),
    ssh_fail_delta_threshold: Math.max(0, Number(f.ssh_fail_delta_threshold.value) || 0),
    syn_recv_threshold: Math.max(1, Number(f.syn_recv_threshold.value) || 300),
    conn_per_ip_threshold: Math.max(1, Number(f.conn_per_ip_threshold.value) || 200),
    cpu_threshold_pct: Math.max(10, Math.min(100, Number(f.cpu_threshold_pct.value) || 90)),
    mem_threshold_pct: Math.max(10, Math.min(100, Number(f.mem_threshold_pct.value) || 92)),
    disk_threshold_pct: Math.max(10, Math.min(100, Number(f.disk_threshold_pct.value) || 92)),
  };

  if (saveBtn) { saveBtn.disabled = true; saveBtn.classList.add('is-loading'); }
  setStatus('正在保存巡检配置…', 'busy');
  try {
    const resp = await api.saveMonitorSettings(payload);
    state.monitorSettings = resp.config || payload;
    if (resp.status) state.monitorStatus = resp.status;
    monitorFormDirty = false;
    renderMonitorSettings(true);
    setStatus(
      payload.enabled
        ? `已开启后台巡检（${fmtIntervalHuman(payload.interval_secs)}查询一次服务器状态）。`
        : '已保存配置（后台定时巡检已关闭）。',
      'ok',
    );
    toast('已保存服务器巡检设置', 'ok');
    if (onSaved) onSaved();
  } catch (e) {
    if (!e.cancelled) {
      setStatus(e.message || '保存失败', 'err');
      toast(e.message, 'err');
    } else {
      setStatus('', '');
    }
  } finally {
    if (saveBtn) { saveBtn.disabled = false; saveBtn.classList.remove('is-loading'); }
  }
}

export async function handleRunMonitorNow(btn, onDone) {
  const resultEl = document.getElementById('monitor-run-result');
  const setStatus = (msg, tone = 'ok') => {
    if (!resultEl) return;
    resultEl.textContent = maskText(msg);
    resultEl.dataset.tone = tone;
  };
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  setStatus('正在逐台巡检托管服务器状态与安全指标…', 'busy');
  try {
    const rep = await api.runMonitorNow();
    if (rep?.snapshot) state.monitorStatus = rep.snapshot;
    renderMonitorSettings(false);
    const atk = rep?.snapshot?.attack_count || 0;
    const anom = (rep?.snapshot?.anomaly_count || 0) + (rep?.snapshot?.unreachable_count || 0);
    const tone = atk > 0 ? 'err' : anom > 0 ? 'warn' : 'ok';
    const summary = `巡检完成：检查 ${rep.checked} 台，跳过 ${rep.skipped} 台，攻击预警 ${atk} 台，异常/离线 ${anom} 台${(rep.attack_alerts_sent + rep.anomaly_alerts_sent) > 0 ? `，已触发 ${rep.attack_alerts_sent + rep.anomaly_alerts_sent} 条告警通知` : ''}`;
    setStatus(summary, tone);
    toast(summary, tone === 'ok' ? 'ok' : tone);
    if (onDone) onDone();
  } catch (e) {
    setStatus('巡检失败：' + (e.message || '未知错误'), 'err');
    toast('巡检失败：' + e.message, 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

export function renderWebhooks() {
  renderAlertsPostureStrip();
  if ((state.alertsTab || 'email') !== 'channels') return;
  const box = document.getElementById('webhooks-grid');
  if (box) {
    if (!state.webhooks.length) {
      patchStableHtml(box, '<div class="panel-box zero-box" style="grid-column:1/-1">暂无群机器人，点右上角添加（飞书 / 钉钉 / 企业微信）</div>');
    } else {
      patchStableHtml(box, state.webhooks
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
          ${n.on_server_attack !== false ? '<span class="inline-badge err">攻击提醒</span>' : ''}
          ${n.on_server_anomaly !== false ? '<span class="inline-badge warn">主机异常</span>' : ''}
          ${n.on_recovery ? '<span class="inline-badge ok">恢复提醒</span>' : ''}
          ${n.on_success ? '<span class="inline-badge neutral">成功提醒</span>' : ''}
          ${n.has_secret ? '<span class="inline-badge neutral">加签</span>' : ''}
        </div>
        <div class="wh-foot">
          <button type="button" class="btn btn-ghost btn-xs" data-action="open-webhook-modal" data-name="${esc(n.name)}">编辑</button>
          <button type="button" class="btn btn-ghost btn-xs" data-action="test-webhook" data-name="${esc(n.name)}">发测试消息</button>
          <button type="button" class="btn btn-subtle btn-xs danger-txt" data-action="delete-webhook" data-name="${esc(n.name)}">删除</button>
        </div>
      </div>`,
        )
        .join(''));
    }
  }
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
  downloadTextFile(`markbackup-daemon-${stamp}.log`, text, 'text/plain;charset=utf-8');
  toast(`已导出 ${rows.length} 条脱敏日志`, 'ok');
  return true;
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
  if (state.currentView !== 'logs') return;
  syncLiveLogPauseBtn();
  const box = document.getElementById('live-log-box');
  if (!box) return;
  const rows = getFilteredLiveLogs();
  document.getElementById('log-count-label').textContent = `共 ${rows.length} 条`;
  if (!rows.length) {
    box.innerHTML = `<div class="term-zero">${state.liveLogs.length ? '无匹配日志' : '运行正常，等待新日志…'}</div>`;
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
