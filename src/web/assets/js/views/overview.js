/**
 * Executive Overview dashboard: KPI strip, alerts, trend analytics, storage forecast,
 * task health matrix, schedule timeline, servers, and live right-rail companion summary.
 */
import { state } from '../store.js';
import { displayName, maskText, patchStableHtml } from '../privacy.js';
import { isWindowsOs } from '../lib/remote_path.js';
import {
  dotClass,
  esc,
  fmtBytes,
  fmtDuration,
  fmtRelativeFuture,
  fmtSpeed,
  fmtTime,
  humanizeError,
  humanPolicy,
  statusBadge,
} from '../formatters.js';
import { activateViewTab } from '../ui/section_nav.js';
import { renderTopbarProgress } from './alerts_logs.js';

// Escape only after redaction. Keep action identifiers and checksums intact.
const masked = (value) => esc(maskText(value));

function updateOverviewTabChrome() {
  const d = state.overview;
  const recentSlice = (state.allRuns || []).slice(0, 16);
  const recentOk = recentSlice.filter((r) => r.status === 'success').length;
  const recentFail = recentSlice.filter((r) => r.status === 'failed' || r.status === 'partial').length;
  const runsCntEl = document.getElementById('ov-tab-cnt-runs');
  if (runsCntEl) {
    runsCntEl.textContent = recentSlice.length ? `${recentOk}/${recentSlice.length}` : '—';
    runsCntEl.className = `tab-cnt${recentFail > 0 ? ' warn' : recentSlice.length ? ' ok' : ''}`;
  }

  const srvCount = (state.servers || []).length;
  const srvAlerts = Object.values(state.serverMetrics || {}).reduce(
    (acc, m) => acc + (Array.isArray(m?.alerts) ? m.alerts.length : 0),
    0,
  );
  const srvCntEl = document.getElementById('ov-tab-cnt-servers');
  if (srvCntEl) {
    srvCntEl.textContent = srvAlerts > 0 ? `${srvAlerts} 预警` : String(srvCount);
    srvCntEl.className = `tab-cnt${srvAlerts > 0 ? ' warn' : srvCount > 0 ? ' ok' : ''}`;
  }

  const envEl = document.getElementById('ov-env-inline');
  if (envEl && d) {
    const diskFree = Number.isFinite(d.local_disk_free_bytes) ? fmtBytes(d.local_disk_free_bytes) : '—';
    const patrol = d.patrol_status || state.monitorStatus || null;
    const patrolText = !patrol?.enabled
      ? '未开启'
      : Number(patrol.attack_count || 0) > 0
        ? `${patrol.attack_count} 攻击`
        : Number(patrol.anomaly_count || 0) + Number(patrol.unreachable_count || 0) > 0
          ? '有异常'
          : '正常';
    const patrolTone = !patrol?.enabled
      ? ''
      : Number(patrol.attack_count || 0) > 0
        ? 'err'
        : Number(patrol.anomaly_count || 0) + Number(patrol.unreachable_count || 0) > 0
          ? 'warn'
          : 'ok';
    const runningCnt = (d.running_jobs || []).length;
    const maxConc = Number(d.max_concurrent_jobs || 3);

    patchStableHtml(
      envEl,
      `<span>可用 <strong>${esc(diskFree)}</strong></span><span class="view-env-sep">·</span><span>并发 <strong>${runningCnt}/${maxConc}</strong></span><span class="view-env-sep">·</span><span>巡检 <strong class="${patrolTone}">${esc(patrolText)}</strong></span>`,
    );
  }
}

export function setOverviewTab(tab, opts = {}) {
  const valid = new Set(['trends', 'activity', 'servers']);
  const next = valid.has(tab) ? tab : 'trends';
  state.overviewTab = next;
  activateViewTab('overview', next, opts);
  if (next === 'trends') {
    renderOverviewChrome();
    renderOverviewRunsAndChart();
  } else if (next === 'activity') {
    renderOverviewRunsAndChart();
  } else if (next === 'servers') {
    renderOverviewServers();
  }
}

export function renderOverviewChrome() {
  const d = state.overview;
  if (!d) {
    return;
  }
  document.getElementById('app-version').textContent = `v${d.version} · ${d.platform.split(' ')[0]}`;
  document.getElementById('badge-jobs').textContent = d.total_jobs;
  if (typeof d.total_servers === 'number') {
    const srvBadge = document.getElementById('badge-servers');
    if (srvBadge) {
      srvBadge.textContent = String(d.total_servers);
    }
  }
  document.getElementById('badge-backups').textContent = d.stats.active_backups_count;
  document.getElementById('badge-alerts').textContent = d.notifications_count;
  renderTopbarProgress();

  document.getElementById('ov-jobs').textContent = `${d.enabled_jobs} / ${d.total_jobs}`;
  document.getElementById('ov-running').textContent = `备份中 ${d.running_jobs.length} 个`;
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
    ? `<div class="il-row"><span class="muted">磁盘余量</span><span class="num">${fmtBytes(diskFree)}${d.local_disk_total_bytes ? ` / ${fmtBytes(d.local_disk_total_bytes)}` : ''}${wmMb > 0 ? ` · 水位 ${wmMb >= 1024 ? `${(wmMb / 1024).toFixed(1).replace(/\.0$/, '')} GB` : `${wmMb} MB`}` : ''}</span></div>`
    : '';
  const postureEl = document.getElementById('ov-posture');
  if (postureEl && (state.overviewTab || 'trends') === 'trends') {
    patchStableHtml(
      postureEl,
      `
    <div class="il-row"><span class="muted">鉴权</span><span>${d.auth_enabled ? '管理密码 · 自动锁定' : '本机免密'}</span></div>
    <div class="il-row"><span class="muted">凭据存储</span><span>${d.use_os_keyring ? '系统钥匙串' : '本地加密库'} · ${esc(humanPolicy(d.default_host_key_policy))}</span></div>
    ${diskRow}
    <div class="il-row"><span class="muted">配置文件</span><button type="button" class="link-btn" data-action="copy-config-path">复制路径</button></div>
  `,
    );
  }
  renderOverviewAlerts();
  updateOverviewTabChrome();
}

export function renderOverviewAlerts() {
  const box = document.getElementById('ov-alert-strip');
  if (!box) {
    return;
  }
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
  const patrol = d?.patrol_status || state.monitorStatus || null;
  const patrolAttacks = Number(patrol?.attack_count || 0);
  const patrolUnreachable = Number(patrol?.unreachable_count || 0);
  const patrolAnomalies = Number(patrol?.anomaly_count || 0);
  const paused = Boolean(state.securityCheckup?.destructive_ops_paused);
  const diskFree = Number.isFinite(d?.local_disk_free_bytes) ? d.local_disk_free_bytes : null;
  const wmBytes = Number(d?.min_free_disk_mb || 0) * 1024 * 1024;
  const diskLow = diskFree !== null && ((wmBytes > 0 && diskFree <= wmBytes * 1.15) || diskFree < 1024 * 1024 * 1024);
  const parts = [];
  if (paused) {
    parts.push('应急冻结已开启（已暂停清理和运维写入）');
  }
  if (diskLow) {
    parts.push(`本机剩余空间偏低（仅余 ${fmtBytes(diskFree)}）`);
  }
  if (failedJobs.length) {
    parts.push(`${failedJobs.length} 个备份任务存在异常`);
  }
  if (patrolAttacks > 0) {
    parts.push(`${patrolAttacks} 台服务器疑似受攻击`);
  }
  if (patrolUnreachable > 0) {
    parts.push(`${patrolUnreachable} 台服务器失联`);
  }
  if (patrolAnomalies > 0) {
    parts.push(`${patrolAnomalies} 台服务器状态异常`);
  } else if (srvAlertCount) {
    parts.push(`服务器 ${srvAlertCount} 项告警`);
  }

  if (!parts.length) {
    box.classList.add('hidden');
    patchStableHtml(box, '');
    return;
  }
  const isErr = failedJobs.length > 0 || srvHasErr || patrolAttacks > 0 || patrolUnreachable > 0 || (diskFree !== null && wmBytes > 0 && diskFree < wmBytes);
  box.className = `ov-alert-strip${isErr ? ' err' : ''}`;
  patchStableHtml(
    box,
    `
    <div class="ov-alert-strip-l">
      <strong>${isErr ? '⚠ 需要关注' : '⚡ 运行提醒'}</strong>
      <span>${esc(parts.join(' · '))}</span>
    </div>
    <div class="tb-group">
      ${failedJobs.length ? '<button type="button" class="btn btn-ghost btn-xs" data-action="ov-jump-failed-jobs">查看异常任务</button>' : ''}
      ${patrolAttacks > 0 || patrolUnreachable > 0 || patrolAnomalies > 0 ? '<button type="button" class="btn btn-ghost btn-xs" data-action="switch-view" data-view="alerts">查看巡检与邮件告警</button>' : ''}
      ${srvAlertCount ? '<button type="button" class="btn btn-ghost btn-xs" data-action="open-servers">查看服务器预警</button>' : ''}
      ${paused || diskLow ? '<button type="button" class="btn btn-ghost btn-xs" data-action="switch-view" data-view="security">安全与水位线</button>' : ''}
    </div>`,
  );
}

const STORAGE_PALETTE = ['var(--indigo)', 'var(--cyan)', 'var(--ok-dot)', 'var(--chart-warn)', 'var(--chart-violet)', 'var(--chart-orange)'];

function computeGrowthForecast() {
  const runs = state.allRuns || [];
  if (!runs.length) {
    return null;
  }
  const now = Date.now();
  const sevenDaysMs = 7 * 24 * 3600 * 1000;
  let bytes7d = 0;
  let earliest = now;
  let count7d = 0;
  for (const r of runs) {
    const ts = r.started_at ? new Date(r.started_at).getTime() : NaN;
    if (!Number.isFinite(ts) || now - ts > sevenDaysMs) {
      continue;
    }
    bytes7d += Number(r.bytes_downloaded || 0);
    if (ts < earliest) {
      earliest = ts;
    }
    count7d += 1;
  }
  if (count7d === 0 || bytes7d <= 0) {
    return null;
  }
  const spanDays = Math.max(1, Math.min(7, (now - earliest) / (24 * 3600 * 1000)));
  const dailyBytes = Math.round(bytes7d / spanDays);
  const diskFree = Number.isFinite(state.overview?.local_disk_free_bytes) ? state.overview.local_disk_free_bytes : null;
  const runwayDays = diskFree !== null && dailyBytes > 0 ? Math.floor(diskFree / dailyBytes) : null;
  return { dailyBytes, runwayDays, count7d };
}

export function renderOverviewStorageAndUpcoming() {
  if ((state.overviewTab || 'trends') !== 'trends') {
    updateOverviewTabChrome();
    return;
  }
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
    if (stTotalEl) {
      stTotalEl.textContent = `${fmtBytes(totalBytes)} · ${withBytes.reduce((s, x) => s + x.count, 0)} 份`;
    }
    if (!withBytes.length || totalBytes <= 0) {
      patchStableHtml(stBox, '<div class="zero-box" style="padding:26px 16px">本地尚无备份占用统计</div>');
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
      const forecast = computeGrowthForecast();
      const forecastHtml = forecast
        ? `
          <div class="storage-forecast num">
            <span>近 7 天日均 <strong>${fmtBytes(forecast.dailyBytes)}/天</strong>（${forecast.count7d} 次）</span>
            <span>${forecast.runwayDays !== null ? (forecast.runwayDays > 365 ? '余量 <strong>&gt;1 年</strong>' : `预计可用 <strong>${forecast.runwayDays} 天</strong>`) : ''}</span>
          </div>`
        : '';
      patchStableHtml(
        stBox,
        `
        <div class="storage-bar-wrap">
          <div class="storage-stacked" aria-label="本地备份存储占比">
            ${segs.map((s) => `<div class="storage-seg" style="width:${s.pct}%;background:${s.color}" title="${esc(s.name)} · ${fmtBytes(s.bytes)} (${s.pct}%)"></div>`).join('')}
          </div>
        </div>
        <div class="inset-list">
          ${segs.map((s) => `
            <div class="il-row ${s.id ? 'clickable' : ''}" ${s.id ? `data-action="open-job-backups" data-id="${esc(s.id)}"` : ''}>
              <div class="u-row-sm u-min-w-0">
                <span class="storage-swatch" style="background:${s.color}"></span>
                <span class="u-strong u-truncate">${esc(s.name)}</span>
                ${s.encrypted ? '<span class="inline-badge ok">密文</span>' : ''}
              </div>
              <span class="muted num u-shrink-0">${fmtBytes(s.bytes)}${s.count ? ` · ${s.count} 份` : ''} (${s.pct}%)</span>
            </div>`).join('')}
        </div>
        ${forecastHtml}`,
      );
    }
  }

  const upBox = document.getElementById('ov-upcoming-list');
  if (upBox) {
    const upcoming = state.jobs
      .filter((x) => x.config.enabled && x.state?.next_run_at)
      .sort((a, b) => new Date(a.state.next_run_at).getTime() - new Date(b.state.next_run_at).getTime())
      .slice(0, 5);
    if (!upcoming.length) {
      patchStableHtml(upBox, '<div class="zero-box" style="padding:26px 16px">暂无待执行的定时计划（开启任务后将自动排期）</div>');
    } else {
      patchStableHtml(
        upBox,
        upcoming
          .map((item) => {
            const j = item.config;
            const nextIso = item.state.next_run_at;
            return `
            <div class="il-row clickable" data-action="open-detail" data-id="${esc(j.id)}">
              <div class="u-col-tight u-min-w-0">
                <strong class="u-truncate">${esc(displayName(j))}</strong>
                <span class="muted num">${esc(fmtTime(nextIso))}</span>
              </div>
              <div class="tb-group u-shrink-0">
                <span class="sched-countdown num">${esc(fmtRelativeFuture(nextIso))}</span>
                <button type="button" class="btn btn-ghost btn-xs" data-action="run-job" data-id="${esc(j.id)}" ${item.running ? 'disabled' : ''}>备份</button>
              </div>
            </div>`;
          })
          .join(''),
      );
    }
  }
  updateOverviewTabChrome();
}

export function renderOverviewQuickJobs() {
  if ((state.overviewTab || 'trends') !== 'activity') {
    return;
  }
  const box = document.getElementById('ov-quick-jobs');
  if (!box) {
    return;
  }
  if (!state.jobs.length) {
    patchStableHtml(box, '<div class="zero-box">暂无备份任务</div>');
    return;
  }

  // O(n) single-pass aggregation of per-job recent run health & top failure reasons
  const statsByJob = new Map();
  const errCounts = new Map();
  for (const r of state.allRuns || []) {
    let st = statsByJob.get(r.job_id);
    if (!st) {
      st = { total: 0, ok: 0, fail: 0, totalMs: 0, latestBytes: null, latestStatus: r.status };
      statsByJob.set(r.job_id, st);
    }
    st.total += 1;
    if (r.status === 'success') {
      st.ok += 1;
    } else if (r.status === 'failed' || r.status === 'partial') {
      st.fail += 1;
    }
    st.totalMs += Number(r.duration_ms || 0);
    if (st.latestBytes === null) {
      st.latestBytes = Number(r.bytes_downloaded || 0);
    }
    if ((r.status === 'failed' || r.status === 'partial') && r.error_message) {
      const reason = humanizeError(r.error_message);
      errCounts.set(reason, (errCounts.get(reason) || 0) + 1);
    }
  }

  const jobRows = state.jobs
    .slice(0, 6)
    .map((item) => {
      const j = item.config;
      const st = statsByJob.get(j.id);
      const rate = st && st.total > 0 ? Math.round((st.ok / st.total) * 100) : null;
      const tone = rate === null ? 'neutral' : rate < 70 ? 'err' : rate < 95 ? 'warn' : 'ok';
      const avgMs = st && st.total > 0 ? Math.round(st.totalMs / st.total) : 0;
      const activeCount = Number(item.active_backups || 0);
      const activeBytes = Number(item.active_bytes || 0);
      return `
        <div class="ov-health-item" data-action="open-detail" data-id="${esc(j.id)}">
          <div class="ov-health-top">
            <div class="ov-health-name">
              <span class="jc-dot ${dotClass(item)}"></span>
              <span>${esc(displayName(j))}</span>
              <span class="inline-badge ${tone}">${rate !== null ? `健康 ${rate}%` : '待执行'}</span>
            </div>
            <div class="tb-group u-shrink-0">
              <button type="button" class="btn btn-subtle btn-xs" data-action="ov-job-runs" data-id="${esc(j.id)}" title="筛选该任务的执行记录">记录</button>
              <button type="button" class="btn btn-ghost btn-xs" data-action="run-job" data-id="${esc(j.id)}" ${item.running ? 'disabled' : ''}>备份</button>
            </div>
          </div>
          <div class="ov-health-bar"><div class="ov-health-fill ${tone === 'err' ? 'err' : tone === 'warn' ? 'warn' : ''}" style="width:${rate ?? 0}%"></div></div>
          <div class="ov-health-meta">
            <span>${st ? `近 ${st.total} 次 · 均耗时 ${fmtDuration(avgMs)}${st.fail ? ` · ${st.fail} 异常` : ''}` : '暂无执行记录'}</span>
            <span>已存 ${activeCount} 份 · ${fmtBytes(activeBytes)}</span>
          </div>
        </div>`;
    })
    .join('');

  const topErrors = Array.from(errCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 2);
  const digestHtml = topErrors.length
    ? `
      <div class="ov-err-digest">
        <div class="ov-err-digest-head">
          <span>近期高频异常原因</span>
          <button type="button" class="link-btn" data-action="ov-jump-failed-runs">排查异常 →</button>
        </div>
        ${topErrors.map(([msg, cnt]) => `
          <div class="ov-err-digest-row">
            <span class="ov-err-digest-msg" title="${masked(msg)}">${masked(msg)}</span>
            <span class="inline-badge err num">×${cnt}</span>
          </div>`).join('')}
      </div>`
    : `
      <div class="ov-err-digest">
        <div class="ov-err-digest-head">
          <span>近期执行诊断</span>
          <span class="inline-badge ok">无高频报错</span>
        </div>
      </div>`;

  patchStableHtml(box, `${jobRows}${digestHtml}`);
}

export function renderOverviewServers() {
  if ((state.overviewTab || 'trends') !== 'servers') {
    updateOverviewTabChrome();
    return;
  }
  const box = document.getElementById('ov-servers-grid');
  if (!box) {
    return;
  }
  if (!state.servers.length) {
    patchStableHtml(box, '<div class="zero-box" style="grid-column:1/-1;padding:26px 16px">暂未添加服务器</div>');
    updateOverviewTabChrome();
    return;
  }
  patchStableHtml(
    box,
    state.servers
      .slice(0, 8)
      .map((s) => {
        const isRdpDirect = s.access_mode === 'rdp_direct';
        const isWin = isWindowsOs(s.os);
        const canWebRdp = isWin && (isRdpDirect || s.access_mode === 'ssh_and_rdp' || s.capabilities?.allow_rdp);
        if (isRdpDirect) {
          const rdpSub = `${s.group ? `${maskText(s.group)} · ` : ''}Windows 远程桌面`;
          return `
          <div class="ov-srv-card">
            <div class="ov-srv-top">
              <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(displayName(s))}</strong>
              <span class="inline-badge ok">RDP 直连</span>
            </div>
            <div class="muted" style="font-size:11.6px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(rdpSub)}</div>
            <div class="ov-srv-acts">
              <button type="button" class="btn btn-soft btn-xs" data-action="srv-rdp-web-open" data-id="${esc(s.id)}">操作桌面</button>
              <button type="button" class="btn btn-subtle btn-xs" data-action="srv-rdp-direct-download" data-id="${esc(s.id)}">.rdp 文件</button>
              <button type="button" class="btn btn-subtle btn-xs" data-action="ov-open-srv-tab" data-id="${esc(s.id)}" data-tab="monitor">管理</button>
            </div>
          </div>`;
        }
        const m = state.serverMetrics[s.id];
        const netH = state.serverNetHistory[s.id];
        const alerts = Array.isArray(m?.alerts) ? m.alerts : [];
        const hasErr = Boolean(m?.error || alerts.some((a) => a.level === 'err'));
        const hasWarn = !hasErr && alerts.length > 0;
        const maxDisk = m?.disks?.length ? Math.max(...m.disks.map((d) => d.use_pct)) : null;
        const statusPill = m
          ? m.error
            ? '<span class="inline-badge err">异常</span>'
            : alerts.length
              ? `<span class="inline-badge ${hasErr ? 'err' : 'warn'}">${alerts.length} 项提醒</span>`
              : '<span class="inline-badge ok">正常</span>'
          : '<span class="inline-badge neutral">未采集</span>';
        const statsLine = m && !m.error
          ? `CPU ${m.cpu_usage_pct != null ? `${Math.round(Number(m.cpu_usage_pct))}%` : '—'} · 内存 ${m.mem_usage_pct != null ? `${Math.round(Number(m.mem_usage_pct))}%` : '—'}${maxDisk !== null ? ` · 磁盘 ${Math.round(Number(maxDisk))}%` : ''}${netH?.rxRateBps != null ? ` · ↓${fmtSpeed(netH.rxRateBps)}` : ''}`
          : `${s.group ? `${maskText(s.group)} · ` : ''}点击监控采集指标`;
        return `
        <div class="ov-srv-card ${hasErr ? 'has-err' : hasWarn ? 'has-warn' : ''}">
          <div class="ov-srv-top">
            <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(displayName(s))}</strong>
            ${statusPill}
          </div>
          <div class="muted num mono" style="font-size:11.6px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(statsLine)}</div>
          ${alerts.length ? `<div style="font-size:11.6px;color:${hasErr ? 'var(--err)' : 'var(--warn)'};overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${masked(alerts[0].title)}">${masked(alerts[0].title)}</div>` : ''}
          <div class="ov-srv-acts">
            ${canWebRdp ? `<button type="button" class="btn btn-soft btn-xs" data-action="srv-rdp-web-open" data-id="${esc(s.id)}">桌面</button>` : ''}
            <button type="button" class="btn btn-subtle btn-xs" data-action="ov-open-srv-tab" data-id="${esc(s.id)}" data-tab="monitor">监控</button>
            <button type="button" class="btn btn-subtle btn-xs" data-action="ov-open-srv-tab" data-id="${esc(s.id)}" data-tab="services">服务</button>
            <button type="button" class="btn btn-subtle btn-xs" data-action="ov-open-srv-tab" data-id="${esc(s.id)}" data-tab="logs">日志</button>
            <button type="button" class="btn btn-subtle btn-xs" data-action="srv-open-path" data-id="${esc(s.id)}" data-path="${esc(s.default_path || '')}">文件</button>
          </div>
        </div>`;
      })
      .join(''),
  );
  updateOverviewTabChrome();
}

export function renderOverviewRunsAndChart() {
  const activeTab = state.overviewTab || 'trends';
  const jobMap = new Map((state.jobs || []).filter((x) => x?.config?.id).map((x) => [x.config.id, x.config]));

  if (activeTab === 'trends') {
    const chart = document.getElementById('ov-pulse-chart');
    const sumEl = document.getElementById('ov-chart-summary');
    const metric = state.ovChartMetric || 'bytes';
    const slots = Number(state.ovChartWindow) === 30 ? 30 : 16;

    document.querySelectorAll('#ov-chart-metric .sr-b').forEach((b) => {
      b.classList.toggle('active', b.dataset.metric === metric);
    });
    document.querySelectorAll('#ov-chart-window .sr-b').forEach((b) => {
      b.classList.toggle('active', Number(b.dataset.window) === slots);
    });

    const recent = state.allRuns.slice(0, slots).reverse();
    const getVal = (r) => {
      if (metric === 'duration') {
        return Number(r.duration_ms || 0);
      }
      if (metric === 'files') {
        return Number(r.files_downloaded || 0);
      }
      return Number(r.bytes_downloaded || 0);
    };
    const floorMax = metric === 'duration' ? 1000 : metric === 'files' ? 5 : 1024;
    const maxV = recent.length ? Math.max(floorMax, ...recent.map(getVal)) : floorMax;

    if (sumEl) {
      if (!recent.length) {
        patchStableHtml(sumEl, `<span class="muted">近 ${slots} 次：暂无数据</span>`);
      } else {
        const totalBytes = recent.reduce((a, r) => a + Number(r.bytes_downloaded || 0), 0);
        const totalFiles = recent.reduce((a, r) => a + Number(r.files_downloaded || 0), 0);
        const avgMs = Math.round(recent.reduce((a, r) => a + Number(r.duration_ms || 0), 0) / recent.length);
        const peakLbl = metric === 'duration'
          ? `峰值 ${fmtDuration(maxV)}`
          : metric === 'files'
            ? `峰值 ${maxV} 份`
            : `峰值 ${fmtBytes(maxV)}`;
        patchStableHtml(
          sumEl,
          `
        <span>近 ${recent.length} 次 · 累计 <strong>${fmtBytes(totalBytes)}</strong>（${totalFiles} 份）· 均耗时 <strong>${fmtDuration(avgMs)}</strong></span>
        <span class="muted num">${esc(peakLbl)}</span>`,
        );
      }
    }
    if (chart) {
      if (!recent.length) {
        patchStableHtml(chart, '<div class="zero-box u-w-full">暂无执行记录</div>');
      } else {
        const out = [];
        for (let i = 0; i < slots; i++) {
          const idx = i - (slots - recent.length);
          if (idx < 0) {
            out.push('<div class="c-slot"><div class="c-bar" style="height:5%"></div></div>');
            continue;
          }
          const r = recent[idx];
          const jobCfg = jobMap.get(r.job_id);
          const jobLabel = jobCfg ? displayName(jobCfg) : r.job_id;
          const pct = Math.round(Math.max(0.14, getVal(r) / maxV) * 100);
          const cls = r.status === 'success' ? 'ok' : r.status === 'failed' ? 'err' : 'warn';
          out.push(`<div class="c-slot" data-action="inspect-run" data-run-id="${esc(r.id)}" title="${masked(jobLabel)} · 新增 ${r.files_downloaded} 份 · ${fmtBytes(r.bytes_downloaded)} · ${fmtDuration(r.duration_ms)} · ${esc(fmtTime(r.started_at))}"><div class="c-bar ${cls}" style="height:${pct}%"></div></div>`);
        }
        patchStableHtml(chart, out.join(''));
      }
    }
    renderOverviewStorageAndUpcoming();
  }

  if (activeTab === 'activity') {
    const slice = state.allRuns.slice(0, 6);
    const ovRunsTbody = document.getElementById('ov-runs-tbody');
    if (ovRunsTbody) {
      patchStableHtml(
        ovRunsTbody,
        slice.length
          ? slice
              .map((r) => {
                const jobCfg = jobMap.get(r.job_id);
                const jobLabel = jobCfg ? displayName(jobCfg) : r.job_id;
                const down = Number(r.files_downloaded || 0);
                const skip = Number(r.files_skipped || 0);
                const fail = Number(r.files_failed || 0);
                return `
          <tr class="clickable" data-action="inspect-run" data-run-id="${esc(r.id)}">
            <td class="num muted">${esc(fmtTime(r.started_at))}</td>
            <td><button type="button" class="tr-job-pill" data-action="open-detail" data-id="${esc(r.job_id)}" title="查看任务详情">${masked(jobLabel)}</button></td>
            <td>${statusBadge(r.status)}</td>
            <td class="r">
              <span class="run-stat-pills">
                <span class="rsp ${down > 0 ? 'is-new' : ''}" title="新增">${down}</span>
                <span class="rsp" title="跳过">${skip}</span>
                <span class="rsp ${fail > 0 ? 'is-fail' : ''}" title="失败">${fail}</span>
              </span>
            </td>
            <td class="r num">${fmtBytes(r.bytes_downloaded)}</td>
            <td class="r muted num">${fmtDuration(r.duration_ms)}</td>
          </tr>`;
              })
              .join('')
          : '<tr><td colspan="6" class="zero-box">暂无执行记录</td></tr>',
      );
    }
    renderOverviewQuickJobs();
  }

  updateOverviewTabChrome();
}
