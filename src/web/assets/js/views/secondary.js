import { state } from '../store.js';
import {
  dotClass,
  esc,
  fmtBytes,
  fmtDuration,
  fmtSpeed,
  fmtTime,
  hookKindText,
  humanizeError,
  humanPolicy,
  humanTrigger,
  statusBadge,
} from '../formatters.js';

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

export function renderNotifySettings() {
  const ns = state.notifySettings || {};
  const desk = document.getElementById('opt-desktop-notify');
  const okEl = document.getElementById('opt-desktop-success');
  const failEl = document.getElementById('opt-desktop-failure');
  const brEl = document.getElementById('opt-browser-notify');
  const sub = document.getElementById('desktop-notify-sub');
  if (desk) desk.checked = !!ns.desktop_notifications;
  if (okEl) okEl.checked = ns.desktop_notify_on_success !== false;
  if (failEl) failEl.checked = ns.desktop_notify_on_failure !== false;
  if (brEl) brEl.checked = localStorage.getItem('mavltbackup_browser_notify') === '1';
  if (sub) {
    const anyOn = !!ns.desktop_notifications || localStorage.getItem('mavltbackup_browser_notify') === '1';
    sub.style.opacity = anyOn ? '1' : '0.45';
    sub.inert = !anyOn;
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
  const t24 = d.stats.total_runs_24h;
  document.getElementById('ov-rate').textContent = t24 > 0 ? `${Math.round((d.stats.success_runs_24h / t24) * 100)}%` : '—';
  document.getElementById('ov-runs-sub').textContent = `${d.stats.success_runs_24h} 成功 · ${d.stats.failed_runs_24h} 失败 · ${fmtBytes(d.stats.bytes_downloaded_24h)}`;
  document.getElementById('ov-backups').textContent = `${d.stats.active_backups_count} 份`;
  document.getElementById('ov-backups-bytes').textContent = fmtBytes(d.stats.active_backups_bytes);
  document.getElementById('ov-pruned').textContent = fmtBytes(d.stats.total_pruned_bytes);
  document.getElementById('ov-pruned-count').textContent = `已清理 ${d.stats.total_pruned_files} 份`;

  document.getElementById('ov-posture').innerHTML = `
    <div class="il-row"><span class="muted">管理台鉴权</span><span>独立管理密码${state.authMeta?.biometric_enabled ? ' + 本机 Touch ID' : ''}（单页会话 · 自动锁定）</span></div>
    <div class="il-row"><span class="muted">凭证存储</span><span>${d.use_os_keyring ? '系统钥匙串' : '本地 AES-256 加密库'}</span></div>
    <div class="il-row"><span class="muted">主机验证</span><span>${esc(humanPolicy(d.default_host_key_policy))}</span></div>
    <div class="il-row"><span class="muted">控制台防护</span><span>回环强鉴权 · 精确 Origin · CSRF · 严格 CSP</span></div>
    <div class="il-row"><span class="muted">配置文件</span><code class="copyable" data-action="copy-config-path">复制路径</code></div>
  `;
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
            <span style="font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(j.name)}</span>
          </div>
          <button type="button" class="btn btn-soft btn-xs" data-action="run-job" data-id="${esc(j.id)}">立即抓取</button>
        </div>`;
    })
    .join('');
}

export function renderOverviewRunsAndChart() {
  const chart = document.getElementById('ov-pulse-chart');
  const slots = 16;
  const recent = state.allRuns.slice(0, slots).reverse();
  if (!recent.length) {
    chart.innerHTML = '<div style="width:100%;align-self:center;text-align:center" class="muted">暂无抓取记录</div>';
  } else {
    const maxB = Math.max(1024, ...recent.map((r) => Number(r.bytes_downloaded || 0)));
    const out = [];
    for (let i = 0; i < slots; i++) {
      const idx = i - (slots - recent.length);
      if (idx < 0) {
        out.push('<div class="c-slot"><div class="c-bar" style="height:5%"></div></div>');
        continue;
      }
      const r = recent[idx];
      const pct = Math.round(Math.max(0.15, Number(r.bytes_downloaded || 0) / maxB) * 100);
      const cls = r.status === 'success' ? 'ok' : r.status === 'failed' ? 'err' : 'warn';
      out.push(`<div class="c-slot" data-action="inspect-run" data-run-id="${esc(r.id)}" title="${esc(r.job_id)} · ${fmtBytes(r.bytes_downloaded)} · ${fmtTime(r.started_at)}"><div class="c-bar ${cls}" style="height:${pct}%"></div></div>`);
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
            <td><code>${esc(r.job_id)}</code></td>
            <td>${statusBadge(r.status)}</td>
            <td class="r">${r.files_downloaded} / ${r.files_skipped} / ${r.files_failed}</td>
            <td class="r">${fmtBytes(r.bytes_downloaded)}</td>
            <td class="r muted">${fmtDuration(r.duration_ms)}</td>
          </tr>`,
        )
        .join('')
    : '<tr><td colspan="6" class="zero-box">暂无抓取记录</td></tr>';
}

export function renderRunsTable() {
  const st = document.getElementById('runs-status-filter')?.value || '';
  const rows = state.runs.filter((r) => !st || r.status === st);
  document.getElementById('runs-count-chip').textContent = `共 ${rows.length} 条`;
  document.getElementById('runs-tbody').innerHTML = rows.length
    ? rows
        .map(
          (r) => `
          <tr class="clickable" data-action="inspect-run" data-run-id="${esc(r.id)}">
            <td class="num muted">${esc(fmtTime(r.started_at))}</td>
            <td><code>${esc(r.job_id)}</code></td>
            <td class="muted">${esc(humanTrigger(r.trigger))}</td>
            <td>${statusBadge(r.status)}</td>
            <td class="r">${r.files_scanned} / ${r.files_downloaded} / ${r.files_skipped} / ${r.files_failed}</td>
            <td class="r">${fmtBytes(r.bytes_downloaded)}</td>
            <td class="r">${r.retention_deleted}</td>
            <td class="r muted">${fmtDuration(r.duration_ms)}</td>
            <td class="muted" style="max-width:210px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${esc(r.error_message || '')}">${esc(r.error_message ? humanizeError(r.error_message) : '—')}</td>
            <td class="r muted">›</td>
          </tr>`,
        )
        .join('')
    : '<tr><td colspan="10" class="zero-box">暂无抓取记录</td></tr>';
}

export function renderTransfersTable() {
  const st = document.getElementById('transfers-status-filter')?.value || '';
  const q = (document.getElementById('transfers-search')?.value || '').trim().toLowerCase();
  const rows = state.transfers.filter((t) => {
    if (st && t.status !== st) return false;
    if (q && !`${t.job_id} ${t.remote_path} ${t.local_path} ${t.sha256 || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });
  document.getElementById('transfers-count-chip').textContent = `共 ${rows.length} 个`;
  document.getElementById('transfers-tbody').innerHTML = rows.length
    ? rows
        .map(
          (t) => `
          <tr>
            <td class="num muted">${esc(fmtTime(t.created_at))}</td>
            <td><code>${esc(t.job_id)}</code></td>
            <td><code>${esc(t.remote_path)}</code></td>
            <td class="muted" style="max-width:240px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${esc(t.local_path)}">${esc(t.local_path || '—')}</td>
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

  const badge = document.getElementById('sec-delete-badge');
  if (badge) {
    badge.className = `inline-badge ${on ? 'warn' : 'ok'}`;
    badge.textContent = on ? '删除已解锁' : '默认安全锁定';
  }
}

export function renderAuditLogs() {
  const warnBox = document.getElementById('sec-compat-warnings');
  if (warnBox) {
    const warnings = state.compatibilityWarnings || [];
    if (warnings.length) {
      warnBox.classList.remove('hidden');
      warnBox.innerHTML = warnings
        .map((w) => `<div class="auth-banner warn"><strong>兼容与安全提示：</strong>${esc(w)}</div>`)
        .join('');
    } else {
      warnBox.classList.add('hidden');
      warnBox.innerHTML = '';
    }
  }

  const tbody = document.getElementById('sec-audit-tbody');
  if (!tbody) return;
  const items = state.auditLogs || [];
  tbody.innerHTML = items.length
    ? items
        .map((a) => {
          const resCls = a.result === 'success' ? 'ok' : a.result === 'denied' ? 'warn' : 'err';
          return `
            <tr>
              <td class="num muted">${esc(fmtTime(a.created_at))}</td>
              <td class="muted">${esc(a.auth_method || '—')}</td>
              <td><code>${esc(a.action)}</code></td>
              <td class="mono muted" style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(a.target)}">${esc(a.target)}</td>
              <td><span class="inline-badge ${resCls}">${esc(a.result)}</span></td>
              <td class="muted" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(a.detail || '')}">${esc(a.detail || '—')}</td>
            </tr>`;
        })
        .join('')
    : '<tr><td colspan="6" class="zero-box">暂无安全审计记录</td></tr>';
}

export function renderSecurity(secInfo, keys) {
  renderSecurityPolicyUI();

  const authSummary = document.getElementById('sec-auth-summary');
  if (authSummary) {
    const sess = state.sessionInfo || {};
    const meta = state.authMeta || {};
    const idleMins = Math.max(1, Math.round(Number(meta.idle_timeout_secs || 300) / 60));
    const lockDriver = meta.native_lock_monitor
      ? `原生事件监听已启用（${esc(meta.lock_monitor_driver || 'native')}）`
      : `仅浏览器生命周期兜底（${esc(meta.lock_monitor_driver || 'fallback')}，系统锁屏事件不可用）`;
    authSummary.innerHTML = `
      <div class="il-row"><span class="muted">当前解锁方式</span><span>${sess.auth_method === 'touch_id' ? '本机 Touch ID' : '独立管理密码'}</span></div>
      <div class="il-row"><span class="muted">空闲自动锁定</span><span>${idleMins} 分钟无操作自动锁定（轮询与 SSE 不续期）</span></div>
      <div class="il-row"><span class="muted">系统锁屏/休眠监听</span><span>${lockDriver}</span></div>
      <div class="il-row"><span class="muted">后台定时备份</span><span>已授权任务在锁屏期间按计划继续运行</span></div>
    `;
  }

  const bioBox = document.getElementById('sec-biometric-box');
  if (bioBox) {
    const meta = state.authMeta || {};
    if (!meta.touch_id_available) {
      bioBox.innerHTML = `
        <div class="sec-cap-head"><span>macOS Touch ID 解锁</span><span class="inline-badge neutral">当前环境不可用</span></div>
        <div class="muted" style="font-size:12px">仅限配备 Touch ID 的本机 macOS 直接回环访问时启用；其他平台与远程浏览器统一使用独立管理密码。</div>
      `;
    } else if (meta.biometric_enabled) {
      bioBox.innerHTML = `
        <div class="sec-cap-head"><span>macOS Touch ID 解锁</span><span class="inline-badge ok">已绑定本机密钥</span></div>
        <div class="muted" style="font-size:12px">已绑定受系统生物识别保护的专用签名密钥。撤销绑定需再次输入管理密码并注销全部会话。</div>
        <div><button type="button" class="btn btn-danger btn-xs" data-action="biometric-revoke">撤销 Touch ID 绑定</button></div>
      `;
    } else {
      bioBox.innerHTML = `
        <div class="sec-cap-head"><span>macOS Touch ID 解锁</span><span class="inline-badge neutral">未绑定</span></div>
        <div class="muted" style="font-size:12px">绑定后可在本机浏览器主动点击「使用 Touch ID 解锁」或确认高风险二次验证（不采集或保存指纹图像）。</div>
        <div><button type="button" class="btn btn-soft btn-xs" data-action="biometric-enroll">绑定本机 Touch ID</button></div>
      `;
    }
  }

  document.getElementById('secrets-meta').innerHTML =
    `${secInfo.use_os_keyring ? '密码优先存进系统钥匙串，本地加密库：' : '本地加密库：'}<code class="copyable" data-action="copy-text" data-copy="${esc(secInfo.vault_path)}" data-label="已复制加密库路径">${esc(secInfo.vault_path)}</code>`;
  const vkeys = secInfo.vault_keys || [];
  const bindingMap = new Map((secInfo.bindings || []).map((b) => [b.name, b]));
  const allNames = Array.from(new Set([...vkeys, ...bindingMap.keys()])).sort();
  document.getElementById('secrets-list').innerHTML = allNames.length
    ? allNames
        .map((k) => {
          const b = bindingMap.get(k);
          const refText = vkeys.includes(k) ? `vault:${k}` : `keyring:${k}`;
          const purposeBadge = b ? `<span class="inline-badge neutral">${esc(b.purpose)}</span>` : '';
          const hostText = b && b.allowed_hosts?.length ? `<span class="muted mono" style="font-size:11px">主机: ${esc(b.allowed_hosts.join(', '))}</span>` : '';
          return `
          <div class="il-row">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              <code class="copyable" data-action="copy-text" data-copy="${esc(refText)}" data-label="已复制密码引用">${esc(refText)}</code>
              ${purposeBadge}
              ${hostText}
            </div>
            <button type="button" class="btn btn-subtle btn-xs" data-action="delete-secret" data-name="${esc(k)}">删除</button>
          </div>`;
        })
        .join('')
    : '<div class="zero-box">暂无已登记凭证（系统钥匙串条目不枚举）</div>';

  document.getElementById('hostkeys-tbody').innerHTML = keys.length
    ? keys
        .map(
          (k) => `
          <tr>
            <td class="mono num">${esc(k.host)}:${k.port}</td>
            <td class="mono muted">${esc(k.key_type)}</td>
            <td><code class="copyable fp-code" title="${esc(k.fingerprint_sha256)}" data-action="copy-text" data-copy="${esc(k.fingerprint_sha256)}" data-label="已复制安全指纹">${esc(k.fingerprint_sha256)}</code></td>
            <td class="r"><button type="button" class="btn btn-subtle btn-xs" data-action="remove-host-key" data-host="${esc(k.host)}" data-port="${k.port}">移除</button></td>
          </tr>`,
        )
        .join('')
    : '<tr><td colspan="4" class="zero-box">暂无已信任服务器</td></tr>';

  renderAuditLogs();
  renderSecurityCheckup();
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
    return `<div class="il-row"><div><strong>${esc(it.title)}</strong><div class="muted" style="font-size:12px">${esc(it.impact)} · 建议：${esc(it.suggestion)}</div></div><span class="inline-badge ${cls}">${lbl}</span></div>`;
  };
  const anomaliesHtml = (rep.anomalies || []).length
    ? `<div class="auth-banner warn"><strong>异常合并提醒（${rep.anomalies.length} 项）：</strong>${rep.anomalies.map((a) => esc(a.summary)).join('；')}</div>`
    : '';
  box.innerHTML = `
    <div class="muted" style="font-size:12px">${esc(rep.read_only_note)}（检测时间：${esc(fmtTime(rep.checked_at))}）</div>
    ${anomaliesHtml}
    ${(rep.global_items || []).map(renderItem).join('')}
  `;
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
          <div><strong>${esc(n.name)}</strong> <span class="muted" style="margin-left:6px">${esc(hookKindText(n.kind))}</span></div>
          ${n.enabled ? statusBadge('enabled') : statusBadge('disabled')}
        </div>
        <div class="muted mono" style="word-break:break-all">${esc(n.url_masked)}</div>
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

export function renderLiveLogs() {
  const box = document.getElementById('live-log-box');
  const q = (document.getElementById('log-search')?.value || '').trim().toLowerCase();
  const rows = state.liveLogs.filter((ev) => {
    if (state.logFilter !== 'all' && (ev.level || 'info') !== state.logFilter) return false;
    if (q && !`${ev.job_id || ''} ${ev.message || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });
  document.getElementById('log-count-label').textContent = `共 ${rows.length} 条`;
  if (!rows.length) {
    box.innerHTML = `<div class="term-zero">${state.liveLogs.length ? '没有匹配当前筛选条件的日志' : '后台服务运行正常，有新动态时会实时显示在这里…'}</div>`;
    return;
  }
  box.innerHTML = rows
    .map(
      (ev) =>
        `<div class="tl"><span class="tl-ts num">${esc(fmtTime(ev.timestamp))}</span><span class="tl-lv ${esc(ev.level || 'info')}">${esc((ev.level || 'info').toUpperCase())}</span>${ev.job_id ? `<span class="tl-job">[${esc(ev.job_id)}]</span>` : ''}<span class="tl-msg">${esc(ev.message)}</span></div>`,
    )
    .join('');
  if (document.getElementById('log-autoscroll')?.checked) box.scrollTop = box.scrollHeight;
}
