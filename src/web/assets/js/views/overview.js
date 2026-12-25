/**
 * Executive Overview dashboard: KPI strip, alerts, storage bar, schedule timeline, servers, and charts.
 */
import { api, hasActiveSession } from '../api.js';
import { state } from '../store.js';
import { displayName, isPrivacyModeEnabled, maskedEndpoint, maskText, patchStableHtml, privateEndpoint, privateText } from '../privacy.js';
import { isWindowsOs } from '../lib/remote_path.js';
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
import { renderTopbarProgress } from './alerts_logs.js';

// Escape only after redaction. Keep action identifiers and checksums intact.
const masked = (value) => esc(maskText(value));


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
  const postureEl = document.getElementById('ov-posture');
  if (postureEl) {
    patchStableHtml(
      postureEl,
      `
    <div class="il-row"><span class="muted">管理台鉴权</span><span>独立管理密码（单页会话 · 自动锁定）</span></div>
    <div class="il-row"><span class="muted">凭证存储</span><span>${d.use_os_keyring ? '系统钥匙串' : '本地 AES-256 加密库'}</span></div>
    <div class="il-row"><span class="muted">主机验证</span><span>${esc(humanPolicy(d.default_host_key_policy))}</span></div>
    ${diskRow}
    <div class="il-row"><span class="muted">控制台防护</span><span>回环强鉴权 · 精确 Origin · CSRF · 严格 CSP · 并发上限 ${Number(d.max_concurrent_jobs || 3)}</span></div>
    <div class="il-row"><span class="muted">配置文件</span><code class="copyable" data-action="copy-config-path">复制路径</code></div>
  `,
    );
  }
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
  const patrol = d?.patrol_status || state.monitorStatus || null;
  const patrolAttacks = Number(patrol?.attack_count || 0);
  const patrolUnreachable = Number(patrol?.unreachable_count || 0);
  const patrolAnomalies = Number(patrol?.anomaly_count || 0);
  const paused = Boolean(state.securityCheckup?.destructive_ops_paused);
  const diskFree = Number.isFinite(d?.local_disk_free_bytes) ? d.local_disk_free_bytes : null;
  const wmBytes = Number(d?.min_free_disk_mb || 0) * 1024 * 1024;
  const diskLow = diskFree !== null && ((wmBytes > 0 && diskFree <= wmBytes * 1.15) || diskFree < 1024 * 1024 * 1024);
  const parts = [];
  if (paused) parts.push('应急冻结已开启（已暂停清理和运维写入）');
  if (diskLow) parts.push(`本机剩余空间偏低（仅余 ${fmtBytes(diskFree)}）`);
  if (failedJobs.length) parts.push(`${failedJobs.length} 个备份任务存在异常`);
  if (patrolAttacks > 0) parts.push(`定时巡检发现 ${patrolAttacks} 台服务器疑似遭受攻击`);
  if (patrolUnreachable > 0) parts.push(`${patrolUnreachable} 台托管服务器失联/不可达`);
  if (patrolAnomalies > 0) parts.push(`${patrolAnomalies} 台服务器资源/状态异常`);
  else if (srvAlertCount) parts.push(`托管服务器发现 ${srvAlertCount} 项监控/防攻击预警`);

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
      ${failedJobs.length ? '<button type="button" class="btn btn-soft btn-xs" data-action="ov-jump-failed-jobs">查看异常任务</button>' : ''}
      ${patrolAttacks > 0 || patrolUnreachable > 0 || patrolAnomalies > 0 ? '<button type="button" class="btn btn-soft btn-xs" data-action="switch-view" data-view="alerts">查看巡检与邮件告警</button>' : ''}
      ${srvAlertCount ? '<button type="button" class="btn btn-ghost btn-xs" data-action="open-servers">查看服务器预警</button>' : ''}
      ${paused || diskLow ? '<button type="button" class="btn btn-ghost btn-xs" data-action="switch-view" data-view="security">安全与水位线</button>' : ''}
    </div>`,
  );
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
              <div style="display:flex;align-items:center;gap:8px;min-width:0">
                <span class="storage-swatch" style="background:${s.color}"></span>
                <span style="font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(s.name)}</span>
                ${s.encrypted ? '<span class="inline-badge ok" style="font-size:10px;padding:0.5px 5px">密文</span>' : ''}
              </div>
              <span class="muted num" style="flex-shrink:0">${fmtBytes(s.bytes)}${s.count ? ` · ${s.count} 份` : ''} (${s.pct}%)</span>
            </div>`).join('')}
        </div>`,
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
          .join(''),
      );
    }
  }
}

export function renderOverviewQuickJobs() {
  const box = document.getElementById('ov-quick-jobs');
  if (!box) return;
  patchStableHtml(
    box,
    !state.jobs.length
      ? '<div class="zero-box">暂无备份任务</div>'
      : state.jobs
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
          .join(''),
  );
}

export function renderOverviewServers() {
  const box = document.getElementById('ov-servers-grid');
  if (!box) return;
  if (!state.servers.length) {
    patchStableHtml(box, '<div class="zero-box" style="grid-column:1/-1;padding:26px 16px">暂未添加服务器</div>');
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
          const epText = maskedEndpoint({ host: s.ssh.host, port: s.rdp_port || 3389, username: s.rdp_username || s.ssh.username });
          return `
          <div class="ov-srv-card">
            <div class="ov-srv-top">
              <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(displayName(s))}</strong>
              <span class="inline-badge ok">RDP 直连</span>
            </div>
            <div class="muted num mono" style="font-size:11.6px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(epText)}</div>
            <div class="ov-srv-acts">
              <button type="button" class="btn btn-primary btn-xs" data-action="srv-rdp-web-open" data-id="${esc(s.id)}">操作桌面</button>
              <button type="button" class="btn btn-soft btn-xs" data-action="srv-rdp-direct-download" data-id="${esc(s.id)}">.rdp 文件</button>
              <button type="button" class="btn btn-ghost btn-xs" data-action="ov-open-srv-tab" data-id="${esc(s.id)}" data-tab="monitor">管理</button>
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
            ${canWebRdp ? `<button type="button" class="btn btn-primary btn-xs" data-action="srv-rdp-web-open" data-id="${esc(s.id)}">桌面</button>` : ''}
            <button type="button" class="btn btn-soft btn-xs" data-action="ov-open-srv-tab" data-id="${esc(s.id)}" data-tab="monitor">监控</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="ov-open-srv-tab" data-id="${esc(s.id)}" data-tab="services">服务</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="ov-open-srv-tab" data-id="${esc(s.id)}" data-tab="logs">日志</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="srv-open-path" data-id="${esc(s.id)}" data-path="${esc(s.default_path || '')}">文件</button>
          </div>
        </div>`;
      })
      .join(''),
  );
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
  const jobMap = new Map((state.jobs || []).filter((x) => x?.config?.id).map((x) => [x.config.id, x.config]));
  const getVal = (r) => (metric === 'duration' ? Number(r.duration_ms || 0) : Number(r.bytes_downloaded || 0));
  const floorMax = metric === 'duration' ? 1000 : 1024;
  const maxV = recent.length ? Math.max(floorMax, ...recent.map(getVal)) : floorMax;
  if (sumEl) {
    if (!recent.length) {
      patchStableHtml(sumEl, '<span class="muted">近 16 次抓取：暂无执行数据</span>');
    } else {
      const okCnt = recent.filter((r) => r.status === 'success').length;
      const totalBytes = recent.reduce((a, r) => a + Number(r.bytes_downloaded || 0), 0);
      const avgMs = Math.round(recent.reduce((a, r) => a + Number(r.duration_ms || 0), 0) / recent.length);
      const peakLbl = metric === 'duration' ? `峰值 ${fmtDuration(maxV)}` : `峰值 ${fmtBytes(maxV)}`;
      patchStableHtml(
        sumEl,
        `
        <span>近 ${recent.length} 次：<strong>${okCnt}</strong> 成功 · 累计下载 <strong>${fmtBytes(totalBytes)}</strong> · 平均耗时 <strong>${fmtDuration(avgMs)}</strong></span>
        <span class="muted num">${esc(peakLbl)} · ${metric === 'duration' ? '柱高表示单次耗时' : '柱高表示单次体积'}</span>`,
      );
    }
  }
  if (!recent.length) {
    patchStableHtml(chart, '<div style="width:100%;align-self:center;text-align:center" class="muted">暂无抓取记录</div>');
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
      out.push(`<div class="c-slot" data-action="inspect-run" data-run-id="${esc(r.id)}" title="${masked(jobLabel)} · ${fmtBytes(r.bytes_downloaded)} · ${fmtDuration(r.duration_ms)} · ${esc(fmtTime(r.started_at))}"><div class="c-bar ${cls}" style="height:${pct}%"></div></div>`);
    }
    patchStableHtml(chart, out.join(''));
  }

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
              return `
          <tr class="clickable" data-action="inspect-run" data-run-id="${esc(r.id)}">
            <td class="num muted">${esc(fmtTime(r.started_at))}</td>
            <td><button type="button" class="tr-job-pill" data-action="open-detail" data-id="${esc(r.job_id)}" title="查看任务详情">${masked(jobLabel)}</button></td>
            <td>${statusBadge(r.status)}</td>
            <td class="r">${r.files_downloaded} / ${r.files_skipped} / ${r.files_failed}</td>
            <td class="r">${fmtBytes(r.bytes_downloaded)}</td>
            <td class="r muted">${fmtDuration(r.duration_ms)}</td>
          </tr>`;
            })
            .join('')
        : '<tr><td colspan="6" class="zero-box">暂无抓取记录</td></tr>',
    );
  }
}

