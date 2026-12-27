/**
 * Backup run history and transfer inventory tables with fixed-height viewport layout,
 * numbered pagination, per-page sizing, inline visual micro-metrics, and RFC-4180 CSV export.
 */
import { state } from '../store.js';
import { displayName, maskText, patchStableHtml } from '../privacy.js';
import { syncCustomSelect } from '../ui/dropdown.js';
import {
  downloadTextFile,
  esc,
  fmtBytes,
  fmtDuration,
  fmtTime,
  humanizeError,
  humanTrigger,
  ICONS,
  statusBadge,
  toCsvCell,
} from '../formatters.js';
import { toast } from '../ui/modal.js';

// Escape only after redaction. Keep action identifiers and checksums intact.
const masked = (value) => esc(maskText(value));
const PAGE_SIZE_OPTIONS = Object.freeze([20, 50, 100]);

function buildPageNumbers(currentPage, totalPages) {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, i) => i);
  }
  const pages = [0];
  const start = Math.max(1, currentPage - 1);
  const end = Math.min(totalPages - 2, currentPage + 1);
  if (start > 1) {
    pages.push(-1);
  }
  for (let p = start; p <= end; p += 1) {
    pages.push(p);
  }
  if (end < totalPages - 2) {
    pages.push(-1);
  }
  pages.push(totalPages - 1);
  return pages;
}

function renderPager(
  elId,
  { page, pageSize, total, prevAction, nextAction, gotoAction, sizeAction, unit },
) {
  const el = document.getElementById(elId);
  if (!el) {
    return;
  }
  el.classList.remove('hidden');
  const safeTotal = Math.max(0, Number(total || 0));
  const totalPages = Math.max(1, Math.ceil(safeTotal / pageSize));
  const clampedPage = Math.max(0, Math.min(page, totalPages - 1));
  const start = safeTotal ? clampedPage * pageSize + 1 : 0;
  const end = Math.min(safeTotal, (clampedPage + 1) * pageSize);

  const sizeButtons = PAGE_SIZE_OPTIONS.map(
    (sz) =>
      `<button type="button" class="pg-size-btn${pageSize === sz ? ' active' : ''}" data-action="${sizeAction}" data-size="${sz}">${sz}</button>`,
  ).join('');

  const pageTokens = buildPageNumbers(clampedPage, totalPages)
    .map((p) => {
      if (p < 0) {
        return '<span class="pg-ellipsis">…</span>';
      }
      return `<button type="button" class="pg-btn${p === clampedPage ? ' active' : ''}" data-action="${gotoAction}" data-page="${p}" ${p === clampedPage ? 'aria-current="page"' : ''}>${p + 1}</button>`;
    })
    .join('');

  patchStableHtml(
    el,
    `
    <div class="ledger-pager-l">
      <span class="ledger-pager-info">${safeTotal ? `第 <strong>${start}–${end}</strong> ${esc(unit)} · 共 <strong>${safeTotal}</strong> ${esc(unit)}` : `共 <strong>0</strong> ${esc(unit)}`}</span>
      <span class="pg-size-wrap">
        <span>每页</span>
        <span class="pg-size-seg" role="group" aria-label="每页显示条数">${sizeButtons}</span>
      </span>
    </div>
    <div class="ledger-pager-nav">
      <button type="button" class="pg-btn" data-action="${gotoAction}" data-page="0" ${clampedPage <= 0 ? 'disabled' : ''} title="第一页">首页</button>
      <button type="button" class="pg-btn" data-action="${prevAction}" ${clampedPage <= 0 ? 'disabled' : ''}>上一页</button>
      ${pageTokens}
      <button type="button" class="pg-btn" data-action="${nextAction}" ${clampedPage + 1 >= totalPages ? 'disabled' : ''}>下一页</button>
      <button type="button" class="pg-btn" data-action="${gotoAction}" data-page="${totalPages - 1}" ${clampedPage + 1 >= totalPages ? 'disabled' : ''} title="最后一页">末页</button>
    </div>`,
  );
}

function getFilteredRuns() {
  return state.runs || [];
}

export function exportRunsCsv() {
  const rows = getFilteredRuns();
  if (!rows.length) {
    toast('当前没有可导出的抓取记录');
    return;
  }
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
  toast(`已导出本页 ${rows.length} 条抓取记录 (CSV)`, 'ok');
}

export function setRunsStatusFilter(status) {
  const inp = document.getElementById('runs-status-filter');
  if (inp) {
    inp.value = status || '';
  }
  document.querySelectorAll('#runs-status-seg .sr-b').forEach((b) => {
    b.classList.toggle('active', (b.dataset.status || '') === (status || ''));
  });
  state.runsPage = 0;
  renderRunsTable();
}

export function setRunsJobFilter(jobId) {
  const sel = document.getElementById('runs-job-filter');
  if (sel) {
    sel.value = jobId || '';
    syncCustomSelect(sel);
  }
  state.runsPage = 0;
  renderRunsTable();
}

export function setRunsPageSize(size) {
  const n = Number(size);
  if (!PAGE_SIZE_OPTIONS.includes(n)) {
    return;
  }
  state.runsPageSize = n;
  state.runsPage = 0;
}

export function gotoRunsPage(page) {
  const pageSize = state.runsPageSize || 20;
  const totalPages = Math.max(1, Math.ceil((state.runsTotal || 0) / pageSize));
  const next = Math.max(0, Math.min(Number(page) || 0, totalPages - 1));
  state.runsPage = next;
}

export function resetRunsFilters() {
  const inp = document.getElementById('runs-status-filter');
  if (inp) {
    inp.value = '';
  }
  document.querySelectorAll('#runs-status-seg .sr-b').forEach((b) => {
    b.classList.toggle('active', (b.dataset.status || '') === '');
  });
  const search = document.getElementById('runs-search');
  if (search) {
    search.value = '';
  }
  const rangeSel = document.getElementById('runs-range-filter');
  if (rangeSel) {
    rangeSel.value = 'all';
    syncCustomSelect(rangeSel);
  }
  state.runsTimeRange = 'all';
  state.runsPage = 0;
  const jobSel = document.getElementById('runs-job-filter');
  if (jobSel) {
    jobSel.value = '';
    syncCustomSelect(jobSel);
  }
  renderRunsTable();
}

function renderRunsKpiStrip(allRows) {
  const grid = document.getElementById('runs-kpi-grid');
  if (!grid) {
    return;
  }
  const sum = state.runsSummary;
  const total = sum ? Number(state.runsTotal || 0) : allRows.length;
  const ok = sum ? Number(sum.ok_count || 0) : allRows.filter((r) => r.status === 'success').length;
  const fail = sum ? Number(sum.fail_count || 0) : allRows.filter((r) => r.status === 'failed' || r.status === 'partial').length;
  const bytes = sum ? Number(sum.bytes_downloaded || 0) : allRows.reduce((a, r) => a + Number(r.bytes_downloaded || 0), 0);
  const filesDown = allRows.reduce((a, r) => a + Number(r.files_downloaded || 0), 0);
  const pruned = sum ? Number(sum.retention_deleted || 0) : allRows.reduce((a, r) => a + Number(r.retention_deleted || 0), 0);
  const avgMs = sum ? Number(sum.avg_duration_ms || 0) : (total ? Math.round(allRows.reduce((a, r) => a + Number(r.duration_ms || 0), 0) / total) : 0);
  const avgBytes = total > 0 ? Math.round(bytes / total) : 0;
  const rate = total ? Math.round((ok / total) * 100) : null;
  const rateTone = rate !== null && rate < 70 ? 'err' : rate !== null && rate < 95 ? 'warn' : '';

  const nextKpiHtml = `
    <div class="m-card clickable" data-action="runs-set-status" data-status="" title="查看全部抓取记录">
      <div class="m-label">
        <span>抓取总次数</span>
        <span class="m-ico" aria-hidden="true">${ICONS.clock}</span>
      </div>
      <div class="m-val num">${total} 次</div>
      <div class="m-sub num">成功 ${ok} · 异常 ${fail}</div>
    </div>
    <div class="m-card ${rateTone ? `tone-${rateTone}` : ''}">
      <div class="m-label">
        <span>执行成功率</span>
        <span class="m-ico ok" aria-hidden="true">${ICONS.shield}</span>
      </div>
      <div class="m-val num">${rate !== null ? `${rate}%` : '—'}</div>
      <div class="m-health-bar"><div class="m-health-fill ${rateTone}" style="width:${rate ?? 0}%"></div></div>
      <div class="m-sub num">平均耗时 ${total ? fmtDuration(avgMs) : '—'}</div>
    </div>
    <div class="m-card">
      <div class="m-label">
        <span>累计抓取体积</span>
        <span class="m-ico cyan" aria-hidden="true">${ICONS.archive}</span>
      </div>
      <div class="m-val num">${fmtBytes(bytes)}</div>
      <div class="m-sub num">均次 ${fmtBytes(avgBytes)} · 本页 ${filesDown} 份</div>
    </div>
    <div class="m-card ${fail ? 'clickable tone-warn' : ''}" ${fail ? 'data-action="runs-set-status" data-status="failed"' : ''}>
      <div class="m-label">
        <span>异常与清理</span>
        <span class="m-ico ${fail ? 'warn' : 'ok'}" aria-hidden="true">${ICONS.recycle}</span>
      </div>
      <div class="m-val num">${fail} 次异常</div>
      <div class="m-sub num">已清理 ${pruned} 份${fail ? ' · 点击筛选异常' : ''}</div>
    </div>`;
  patchStableHtml(grid, nextKpiHtml);
}

function triggerClass(trigger) {
  if (trigger === 'manual') {
    return 'is-manual';
  }
  if (trigger === 'startup_catchup' || trigger === 'catchup') {
    return 'is-boot';
  }
  return '';
}

export function renderRunsTable() {
  const rows = state.runs || [];
  renderRunsKpiStrip(rows);

  const st = document.getElementById('runs-status-filter')?.value || '';
  const q = (document.getElementById('runs-search')?.value || '').trim();
  const jid = document.getElementById('runs-job-filter')?.value || '';
  const range = document.getElementById('runs-range-filter')?.value || 'all';
  const isFiltered = Boolean(st || q || jid || range !== 'all');
  const totalCount = state.runsSummary ? Number(state.runsTotal || 0) : rows.length;

  document.getElementById('runs-count-chip').textContent = `共 ${totalCount} 条`;
  document.getElementById('runs-reset-btn')?.classList.toggle('hidden', !isFiltered);

  const sumBar = document.getElementById('runs-summary-bar');
  if (sumBar) {
    const s = state.runsSummary;
    const ok = s ? Number(s.ok_count || 0) : rows.filter((r) => r.status === 'success').length;
    const fail = s ? Number(s.fail_count || 0) : rows.filter((r) => r.status === 'failed' || r.status === 'partial').length;
    const bytes = s ? Number(s.bytes_downloaded || 0) : rows.reduce((a, r) => a + Number(r.bytes_downloaded || 0), 0);
    const pruned = s ? Number(s.retention_deleted || 0) : rows.reduce((a, r) => a + Number(r.retention_deleted || 0), 0);
    const avgMs = s ? Number(s.avg_duration_ms || 0) : Math.round(rows.reduce((a, r) => a + Number(r.duration_ms || 0), 0) / Math.max(1, rows.length));

    const errCounts = new Map();
    for (const r of rows) {
      if ((r.status === 'failed' || r.status === 'partial') && r.error_message) {
        const msg = humanizeError(r.error_message);
        errCounts.set(msg, (errCounts.get(msg) || 0) + 1);
      }
    }
    const topErr = Array.from(errCounts.entries()).sort((a, b) => b[1] - a[1])[0] || null;

    if (!totalCount) {
      sumBar.classList.add('hidden');
      patchStableHtml(sumBar, '');
    } else if (isFiltered) {
      sumBar.classList.remove('hidden');
      patchStableHtml(
        sumBar,
        `
        <div class="ledger-sum-items num">
          <span>筛选命中<strong>${totalCount} 条</strong></span>
          <span>成功<strong>${ok}</strong></span>
          <span>异常<strong class="${fail ? 'err-txt' : ''}">${fail}</strong></span>
          <span>下载<strong>${fmtBytes(bytes)}</strong></span>
          <span>清理<strong>${pruned} 份</strong></span>
          <span>均耗时<strong>${fmtDuration(avgMs)}</strong></span>
        </div>
        <span class="muted">点击任意行查看本次文件明细</span>`,
      );
    } else if (fail > 0) {
      sumBar.classList.remove('hidden');
      patchStableHtml(
        sumBar,
        `
        <div class="ledger-sum-items num">
          <span>诊断分析：累计 <strong>${fail} 次异常</strong></span>
          ${topErr ? `<span>本页主因：<strong title="${masked(topErr[0])}">${masked(topErr[0].slice(0, 42))}${topErr[0].length > 42 ? '…' : ''}</strong> (×${topErr[1]})</span>` : ''}
        </div>
        <div class="tb-group">
          <button type="button" class="ledger-chip-btn is-err" data-action="runs-set-status" data-status="failed">仅看失败</button>
          <button type="button" class="ledger-chip-btn" data-action="runs-set-status" data-status="partial">部分失败</button>
        </div>`,
      );
    } else {
      sumBar.classList.add('hidden');
      patchStableHtml(sumBar, '');
    }
  }

  renderPager('runs-pager', {
    page: state.runsPage || 0,
    pageSize: state.runsPageSize || 20,
    total: totalCount,
    prevAction: 'runs-prev-page',
    nextAction: 'runs-next-page',
    gotoAction: 'runs-goto-page',
    sizeAction: 'runs-page-size',
    unit: '条',
  });

  const jobMap = getJobMetaMap();
  const runsTbody = document.getElementById('runs-tbody');
  if (!runsTbody) {
    return;
  }
  const maxBytes = rows.reduce((m, r) => Math.max(m, Number(r.bytes_downloaded || 0)), 1);
  const maxDur = rows.reduce((m, r) => Math.max(m, Number(r.duration_ms || 0)), 1);

  const nextRunsTbodyHtml = rows.length
    ? rows
        .map((r) => {
          const jobCfg = jobMap.get(r.job_id);
          const jobLabel = jobCfg ? displayName(jobCfg) : r.job_id;
          const b = Number(r.bytes_downloaded || 0);
          const d = Number(r.duration_ms || 0);
          const bPct = b > 0 ? Math.max(8, Math.round((b / maxBytes) * 100)) : 0;
          const dPct = d > 0 ? Math.max(8, Math.round((d / maxDur) * 100)) : 0;
          const scanned = Number(r.files_scanned || 0);
          const down = Number(r.files_downloaded || 0);
          const skipped = Number(r.files_skipped || 0);
          const failed = Number(r.files_failed || 0);
          const rowCls = r.status === 'failed' ? ' row-err' : (r.status === 'partial' || r.status === 'cancelled') ? ' row-warn' : '';
          const canRetry = r.status === 'failed' || r.status === 'partial';

          return `
          <tr class="clickable${rowCls}" data-action="inspect-run" data-run-id="${esc(r.id)}">
            <td class="num muted" style="white-space:nowrap">${esc(fmtTime(r.started_at))}</td>
            <td><button type="button" class="tr-job-pill" data-action="open-detail" data-id="${esc(r.job_id)}" title="前往任务详情">${esc(maskText(jobLabel))}</button></td>
            <td><span class="trigger-chip ${triggerClass(r.trigger)}">${masked(humanTrigger(r.trigger))}</span></td>
            <td>${statusBadge(r.status)}</td>
            <td class="r">
              <span class="run-stat-pills" title="扫描 ${scanned} / 新增 ${down} / 跳过 ${skipped} / 失败 ${failed}">
                <span class="rsp is-scan">${scanned}</span>
                <span class="rsp ${down > 0 ? 'is-new' : ''}">${down}</span>
                <span class="rsp">${skipped}</span>
                <span class="rsp ${failed > 0 ? 'is-fail' : ''}">${failed}</span>
              </span>
            </td>
            <td class="r">
              <div class="cell-bar-wrap">
                <span class="num">${fmtBytes(b)}</span>
                ${bPct ? `<span class="cell-bar-track"><span class="cell-bar-fill" style="width:${bPct}%"></span></span>` : ''}
              </div>
            </td>
            <td class="r num ${Number(r.retention_deleted || 0) > 0 ? '' : 'muted'}">${Number(r.retention_deleted || 0)}</td>
            <td class="r">
              <div class="cell-bar-wrap">
                <span class="num muted">${fmtDuration(d)}</span>
                ${dPct ? `<span class="cell-bar-track"><span class="cell-bar-fill is-dur" style="width:${dPct}%"></span></span>` : ''}
              </div>
            </td>
            <td class="muted" style="max-width:220px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${masked(r.error_message || '')}">${masked(r.error_message ? humanizeError(r.error_message) : '—')}</td>
            <td class="r">
              <div class="tr-acts">
                ${canRetry ? `<button type="button" class="btn btn-soft btn-xs" data-action="run-job" data-id="${esc(r.job_id)}" title="重新抓取该任务">重抓</button>` : ''}
                <button type="button" class="btn btn-subtle btn-xs" data-action="inspect-run" data-run-id="${esc(r.id)}">明细</button>
              </div>
            </td>
          </tr>`;
        })
        .join('')
    : `
      <tr>
        <td colspan="10" class="tr-empty">
          <div class="tr-empty-inner">
            <span class="tr-empty-ico" aria-hidden="true">${ICONS.clock}</span>
            <strong>${isFiltered ? '没有符合筛选条件的抓取记录' : '还没有抓取执行记录'}</strong>
            <span>${isFiltered ? '切换结果标签或清空搜索词即可查看全部记录。' : '执行一次备份任务后，每次抓取的耗时、下载量与明细都会记录在这里。'}</span>
            ${isFiltered
              ? '<button type="button" class="btn btn-soft btn-xs" data-action="runs-reset-filters">清空筛选</button>'
              : '<button type="button" class="btn btn-primary btn-xs" data-action="open-jobs-list">前往备份任务</button>'}
          </div>
        </td>
      </tr>`;
  patchStableHtml(runsTbody, nextRunsTbodyHtml);
}

function splitFilePath(rawPath) {
  const s = String(rawPath || '').trim();
  if (!s) {
    return { name: '—', dir: '' };
  }
  const normalized = s.replace(/\\/g, '/');
  const idx = normalized.lastIndexOf('/');
  if (idx < 0) {
    return { name: s, dir: '' };
  }
  return {
    name: normalized.slice(idx + 1) || s,
    dir: s.slice(0, idx) || '/',
  };
}

function getJobMetaMap() {
  const map = new Map();
  for (const item of state.jobs || []) {
    if (item?.config?.id) {
      map.set(item.config.id, item.config);
    }
  }
  return map;
}

export function setTransfersStatusFilter(status) {
  const inp = document.getElementById('transfers-status-filter');
  if (inp) {
    inp.value = status || '';
  }
  document.querySelectorAll('#transfers-status-seg .sr-b').forEach((b) => {
    b.classList.toggle('active', (b.dataset.status || '') === (status || ''));
  });
  state.transfersPage = 0;
  renderTransfersTable();
}

export function setTransfersJobFilter(jobId) {
  const sel = document.getElementById('transfers-job-filter');
  if (sel) {
    sel.value = jobId || '';
    syncCustomSelect(sel);
  }
  state.transfersPage = 0;
  renderTransfersTable();
}

export function setTransfersPageSize(size) {
  const n = Number(size);
  if (!PAGE_SIZE_OPTIONS.includes(n)) {
    return;
  }
  state.transfersPageSize = n;
  state.transfersPage = 0;
}

export function gotoTransfersPage(page) {
  const pageSize = state.transfersPageSize || 20;
  const totalPages = Math.max(1, Math.ceil((state.transfersTotal || 0) / pageSize));
  const next = Math.max(0, Math.min(Number(page) || 0, totalPages - 1));
  state.transfersPage = next;
}

export function toggleTransfersEncryptedOnly() {
  state.transfersEncryptedOnly = !state.transfersEncryptedOnly;
  const btn = document.getElementById('transfers-enc-only-btn');
  if (btn) {
    btn.classList.toggle('active', state.transfersEncryptedOnly);
    btn.setAttribute('aria-pressed', String(state.transfersEncryptedOnly));
  }
  state.transfersPage = 0;
  renderTransfersTable();
}

export function resetTransfersFilters() {
  state.transfersEncryptedOnly = false;
  const encBtn = document.getElementById('transfers-enc-only-btn');
  if (encBtn) {
    encBtn.classList.remove('active');
    encBtn.setAttribute('aria-pressed', 'false');
  }
  const st = document.getElementById('transfers-status-filter');
  if (st) {
    st.value = '';
  }
  document.querySelectorAll('#transfers-status-seg .sr-b').forEach((b) => {
    b.classList.toggle('active', (b.dataset.status || '') === '');
  });
  const search = document.getElementById('transfers-search');
  if (search) {
    search.value = '';
  }
  const rangeSel = document.getElementById('transfers-range-filter');
  if (rangeSel) {
    rangeSel.value = 'all';
    syncCustomSelect(rangeSel);
  }
  state.transfersTimeRange = 'all';
  state.transfersPage = 0;
  const jobSel = document.getElementById('transfers-job-filter');
  if (jobSel) {
    jobSel.value = '';
    syncCustomSelect(jobSel);
  }
  renderTransfersTable();
}

function getFilteredTransfers() {
  return state.transfers || [];
}

export function exportTransfersCsv() {
  const rows = getFilteredTransfers();
  if (!rows.length) {
    toast('当前没有可导出的备份清单');
    return;
  }
  const header = ['时间', '任务ID', '远端文件', '本地路径', '大小字节', 'SHA-256', '已加密', '状态'];
  const lines = [
    header.map(toCsvCell).join(','),
    ...rows.map((t) => [
      t.created_at || '',
      maskText(t.job_id),
      maskText(t.remote_path || ''),
      maskText(t.local_path || ''),
      t.local_size || t.remote_size || 0,
      t.sha256 || '',
      t.encrypted ? '是' : '否',
      t.status || '',
    ].map(toCsvCell).join(',')),
  ];
  const stamp = new Date().toISOString().slice(0, 10);
  downloadTextFile(`mavltbackup-transfers-${stamp}.csv`, `\uFEFF${lines.join('\n')}`, 'text/csv;charset=utf-8');
  toast(`已导出本页 ${rows.length} 条备份清单 (CSV)`, 'ok');
}

function renderTransfersKpiStrip(allRows) {
  const grid = document.getElementById('transfers-kpi-grid');
  if (!grid) {
    return;
  }
  const sum = state.transfersSummary;
  const retained = allRows.filter((t) => t.status === 'downloaded');
  const retainedCount = sum ? Number(sum.downloaded_count || 0) : retained.length;
  const totalCount = sum ? Number(state.transfersTotal || 0) : allRows.length;
  const retainedBytes = sum ? Number(sum.total_bytes || 0) : retained.reduce((sumB, t) => sumB + Number(t.local_size || t.remote_size || 0), 0);
  const avgFileBytes = retainedCount > 0 ? Math.round(retainedBytes / retainedCount) : 0;
  const jobCount = new Set(retained.map((t) => t.job_id)).size;
  const withSha = retained.filter((t) => Boolean(t.sha256)).length;
  const remoteVerified = retained.filter((t) => Boolean(t.verified_remote_checksum)).length;
  const shaPct = retained.length ? Math.round((withSha / retained.length) * 100) : null;
  const encCount = sum ? Number(sum.encrypted_count || 0) : retained.filter((t) => Boolean(t.encrypted)).length;
  const pinnedCount = sum ? Number(sum.pinned_count || 0) : retained.filter((t) => Boolean(t.pinned)).length;
  const failedCount = sum ? Number(sum.failed_count || 0) : allRows.filter((t) => t.status === 'failed').length;

  const nextKpiHtml = `
    <div class="m-card clickable" data-action="transfers-set-status" data-status="downloaded" title="仅查看保留中的备份文件">
      <div class="m-label">
        <span>保留中文件</span>
        <span class="m-ico" aria-hidden="true">${ICONS.database}</span>
      </div>
      <div class="m-val num">${retainedCount} 份</div>
      <div class="m-sub num">匹配 ${totalCount} 份 · 本页 ${jobCount} 个任务</div>
    </div>
    <div class="m-card">
      <div class="m-label">
        <span>当前备份体积</span>
        <span class="m-ico cyan" aria-hidden="true">${ICONS.archive}</span>
      </div>
      <div class="m-val num">${fmtBytes(retainedBytes)}</div>
      <div class="m-sub num">单份均大小 ${fmtBytes(avgFileBytes)}${encCount ? ` · 密文 ${encCount} 份` : ''}</div>
    </div>
    <div class="m-card">
      <div class="m-label">
        <span>SHA-256 校验覆盖</span>
        <span class="m-ico ok" aria-hidden="true">${ICONS.shield}</span>
      </div>
      <div class="m-val num">${shaPct !== null ? `${shaPct}%` : '—'}</div>
      <div class="m-health-bar"><div class="m-health-fill" style="width:${shaPct ?? 0}%"></div></div>
      <div class="m-sub num">本页 ${withSha} 份${remoteVerified ? ` · ${remoteVerified} 份远端核对` : ''}</div>
    </div>
    <div class="m-card ${failedCount ? 'clickable tone-warn' : ''}" ${failedCount ? 'data-action="transfers-set-status" data-status="failed"' : ''}>
      <div class="m-label">
        <span>加密与锁存</span>
        <span class="m-ico ${failedCount ? 'warn' : 'ok'}" aria-hidden="true">${ICONS.lock}</span>
      </div>
      <div class="m-val num">${encCount} 份密文</div>
      <div class="m-sub num">锁存免删 ${pinnedCount} 份${failedCount ? ` · 失败 ${failedCount} 份` : ''}</div>
    </div>`;
  patchStableHtml(grid, nextKpiHtml);
}

export function renderTransfersTable() {
  const rows = state.transfers || [];
  renderTransfersKpiStrip(rows);

  const jobMap = getJobMetaMap();
  const st = document.getElementById('transfers-status-filter')?.value || '';
  const q = (document.getElementById('transfers-search')?.value || '').trim();
  const jid = document.getElementById('transfers-job-filter')?.value || '';
  const range = document.getElementById('transfers-range-filter')?.value || 'all';
  const isFiltered = Boolean(st || q || jid || range !== 'all' || state.transfersEncryptedOnly);
  const totalCount = state.transfersSummary ? Number(state.transfersTotal || 0) : rows.length;

  document.getElementById('transfers-count-chip').textContent = `共 ${totalCount} 份`;
  document.getElementById('transfers-reset-btn')?.classList.toggle('hidden', !isFiltered);

  const sumBar = document.getElementById('transfers-summary-bar');
  if (sumBar) {
    if (!totalCount) {
      sumBar.classList.add('hidden');
      patchStableHtml(sumBar, '');
    } else if (isFiltered) {
      const s = state.transfersSummary;
      const totalBytes = s ? s.total_bytes : rows.reduce((a, t) => a + Number(t.local_size || t.remote_size || 0), 0);
      const encCnt = s ? s.encrypted_count : rows.filter((t) => t.encrypted).length;
      const verCnt = rows.filter((t) => t.verified_remote_checksum || t.sha256).length;
      sumBar.classList.remove('hidden');
      patchStableHtml(
        sumBar,
        `
        <div class="ledger-sum-items num">
          <span>筛选命中<strong>${totalCount} 份</strong></span>
          <span>体积合计<strong>${fmtBytes(totalBytes)}</strong></span>
          <span>本页含校验码<strong>${verCnt} 份</strong></span>
          ${encCnt ? `<span>密文<strong>${encCnt} 份</strong></span>` : ''}
        </div>
        <span class="muted">点击校验码可一键复制</span>`,
      );
    } else {
      // Quick task volume distribution strip for fast inventory slicing
      const byJob = new Map();
      for (const item of state.jobs || []) {
        const b = Number(item.active_bytes || 0);
        if (b > 0) {
          byJob.set(item.config.id, { id: item.config.id, name: displayName(item.config), bytes: b, count: Number(item.active_backups || 0) });
        }
      }
      const topJobs = Array.from(byJob.values()).sort((a, b) => b.bytes - a.bytes).slice(0, 4);
      if (topJobs.length) {
        sumBar.classList.remove('hidden');
        patchStableHtml(
          sumBar,
          `
          <div class="ledger-sum-items num">
            <span class="muted">按任务快筛：</span>
            ${topJobs.map((j) => `<button type="button" class="ledger-chip-btn" data-action="transfers-filter-job" data-id="${esc(j.id)}">${esc(j.name)} · ${j.count} 份 (${fmtBytes(j.bytes)})</button>`).join('')}
          </div>
          <span class="muted">点击校验码一键复制</span>`,
        );
      } else {
        sumBar.classList.add('hidden');
        patchStableHtml(sumBar, '');
      }
    }
  }

  renderPager('transfers-pager', {
    page: state.transfersPage || 0,
    pageSize: state.transfersPageSize || 20,
    total: totalCount,
    prevAction: 'transfers-prev-page',
    nextAction: 'transfers-next-page',
    gotoAction: 'transfers-goto-page',
    sizeAction: 'transfers-page-size',
    unit: '份',
  });

  const tbody = document.getElementById('transfers-tbody');
  if (!tbody) {
    return;
  }
  const maxFileBytes = rows.reduce((m, t) => Math.max(m, Number(t.local_size || t.remote_size || 0)), 1);

  const nextTbodyHtml = !rows.length
    ? `
      <tr>
        <td colspan="7" class="tr-empty">
          <div class="tr-empty-inner">
            <span class="tr-empty-ico" aria-hidden="true">${ICONS.archive}</span>
            <strong>${isFiltered ? '没有符合筛选条件的备份文件' : '还没有本地备份记录'}</strong>
            <span>${isFiltered ? '可以切换状态标签或清空搜索词查看全部文件。' : '新建并执行一次备份任务后，下载的文件与 SHA-256 校验码会整齐汇总在这里。'}</span>
            ${isFiltered
              ? '<button type="button" class="btn btn-soft btn-xs" data-action="transfers-reset-filters">清空筛选</button>'
              : '<button type="button" class="btn btn-primary btn-xs" data-action="open-editor">+ 新建备份任务</button>'}
          </div>
        </td>
      </tr>`
    : rows
        .map((t) => {
          const jobCfg = jobMap.get(t.job_id);
          const jobLabel = jobCfg ? displayName(jobCfg) : t.job_id;
          const fileParts = splitFilePath(t.remote_path || t.local_path);
          const localDir = t.local_path ? splitFilePath(t.local_path).dir : '';
          const subDirText = localDir || fileParts.dir;
          const sizeBytes = Number(t.local_size || t.remote_size || 0);
          const sizePct = sizeBytes > 0 ? Math.max(8, Math.round((sizeBytes / maxFileBytes) * 100)) : 0;
          const canReveal = t.status === 'downloaded' && Boolean(t.local_path);
          const canPin = t.status === 'downloaded';
          const canDecrypt = Boolean(t.encrypted) && t.status === 'downloaded';
          const keyRef = t.encryption_key_ref || jobCfg?.destination?.encryption_key_ref || '';
          const rowCls = t.status === 'failed' ? 'row-err' : '';

          return `
            <tr class="${rowCls}">
              <td>
                <div class="tr-file-cell">
                  <span class="tr-file-ico ${t.encrypted ? 'is-enc' : ''}" aria-hidden="true">${t.encrypted ? ICONS.lock : ICONS.cloud}</span>
                  <div class="tr-file-meta">
                    <div class="tr-file-top">
                      <span class="tr-file-name mono" title="${masked(t.remote_path || t.local_path || '')}">${masked(fileParts.name)}</span>
                      ${t.encrypted ? '<span class="inline-badge ok">密文</span>' : ''}
                      ${t.pinned ? '<span class="inline-badge ok">锁定</span>' : ''}
                    </div>
                    ${subDirText ? `<span class="tr-file-dir mono" title="${masked(t.local_path || t.remote_path || '')}">${masked(subDirText)}</span>` : ''}
                  </div>
                </div>
              </td>
              <td>
                <button type="button" class="tr-job-pill" data-action="open-job-backups" data-id="${esc(t.job_id)}" title="查看该任务的全部备份">${esc(maskText(jobLabel))}</button>
              </td>
              <td class="r">
                <div class="cell-bar-wrap">
                  <span class="num">${fmtBytes(sizeBytes)}</span>
                  ${sizePct ? `<span class="cell-bar-track"><span class="cell-bar-fill" style="width:${sizePct}%"></span></span>` : ''}
                </div>
              </td>
              <td>
                ${t.sha256 ? `<code class="copyable" data-action="copy-text" data-copy="${esc(t.sha256)}" data-label="已复制 SHA-256 校验码" title="点击复制完整 SHA-256">${esc(t.sha256.slice(0, 10))}…</code>` : '<span class="muted">—</span>'}
                ${t.verified_remote_checksum ? ' <span class="inline-badge ok">已核对</span>' : ''}
              </td>
              <td class="num muted" style="white-space:nowrap">${esc(fmtTime(t.created_at))}</td>
              <td title="${masked(t.error_message || '')}">${statusBadge(t.status)}</td>
              <td class="r">
                <div class="tr-acts">
                  ${canPin ? `<button type="button" class="btn btn-subtle btn-xs" data-action="toggle-pin-backup" data-id="${esc(t.job_id)}" data-tid="${esc(t.id)}" data-pinned="${t.pinned ? '1' : '0'}" title="${t.pinned ? '解除锁定后将按保留策略参与清理' : '锁定免删，跳过过期自动清理'}">${t.pinned ? '解锁' : '锁存'}</button>` : ''}
                  ${canReveal ? `<button type="button" class="btn btn-subtle btn-xs" data-action="reveal-file" data-id="${esc(t.job_id)}" data-path="${esc(t.local_path)}" title="在系统文件夹中定位此备份">定位</button>` : ''}
                  ${canDecrypt ? `<button type="button" class="btn btn-soft btn-xs" data-action="open-decrypt-modal" data-id="${esc(t.job_id)}" data-tid="${esc(t.id)}" data-name="${esc(fileParts.name)}" data-key-ref="${esc(keyRef)}">解密</button>` : ''}
                  <button type="button" class="btn btn-subtle btn-xs" data-action="open-job-backups" data-id="${esc(t.job_id)}">详情</button>
                </div>
              </td>
            </tr>`;
        })
        .join('');
  patchStableHtml(tbody, nextTbodyHtml);
}
