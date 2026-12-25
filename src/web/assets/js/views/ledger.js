/**
 * Backup run history and transfer inventory tables with RFC-4180 CSV export.
 */
import { api, hasActiveSession } from '../api.js';
import { state } from '../store.js';
import { displayName, isPrivacyModeEnabled, maskedEndpoint, maskText, patchStableHtml, privateEndpoint, privateText } from '../privacy.js';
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
  ICONS,
  statusBadge,
  toCsvCell,
} from '../formatters.js';
import { toast } from '../ui/modal.js';

// Escape only after redaction. Keep action identifiers and checksums intact.
const masked = (value) => esc(maskText(value));

function renderPager(elId, { page, pageSize, total, prevAction, nextAction, unit }) {
  const el = document.getElementById(elId);
  if (!el) return;
  const totalPages = Math.max(1, Math.ceil((total || 0) / pageSize));
  if (!total || total <= pageSize) {
    el.classList.add('hidden');
    patchStableHtml(el, '');
    return;
  }
  const start = page * pageSize + 1;
  const end = Math.min(total, (page + 1) * pageSize);
  el.classList.remove('hidden');
  patchStableHtml(
    el,
    `
    <span class="ledger-pager-info">显示第 <strong>${start}–${end}</strong> ${esc(unit)}，共 <strong>${total}</strong> ${esc(unit)}</span>
    <div class="ledger-pager-nav">
      <button type="button" class="btn btn-ghost btn-xs" data-action="${prevAction}" ${page <= 0 ? 'disabled' : ''}>上一页</button>
      <span class="muted num">${page + 1} / ${totalPages}</span>
      <button type="button" class="btn btn-ghost btn-xs" data-action="${nextAction}" ${page + 1 >= totalPages ? 'disabled' : ''}>下一页</button>
    </div>`,
  );
}

function getFilteredRuns() {
  return state.runs || [];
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
  toast(`已导出本页 ${rows.length} 条抓取记录 (CSV)`, 'ok');
}

export function setRunsStatusFilter(status) {
  const inp = document.getElementById('runs-status-filter');
  if (inp) inp.value = status || '';
  document.querySelectorAll('#runs-status-seg .sr-b').forEach((b) => {
    b.classList.toggle('active', (b.dataset.status || '') === (status || ''));
  });
  state.runsPage = 0;
  renderRunsTable();
}

export function resetRunsFilters() {
  const inp = document.getElementById('runs-status-filter');
  if (inp) inp.value = '';
  document.querySelectorAll('#runs-status-seg .sr-b').forEach((b) => {
    b.classList.toggle('active', (b.dataset.status || '') === '');
  });
  const search = document.getElementById('runs-search');
  if (search) search.value = '';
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
  if (!grid) return;
  const sum = state.runsSummary;
  const total = sum ? Number(state.runsTotal || 0) : allRows.length;
  const ok = sum ? Number(sum.ok_count || 0) : allRows.filter((r) => r.status === 'success').length;
  const fail = sum ? Number(sum.fail_count || 0) : allRows.filter((r) => r.status === 'failed' || r.status === 'partial').length;
  const bytes = sum ? Number(sum.bytes_downloaded || 0) : allRows.reduce((a, r) => a + Number(r.bytes_downloaded || 0), 0);
  const filesDown = allRows.reduce((a, r) => a + Number(r.files_downloaded || 0), 0);
  const pruned = sum ? Number(sum.retention_deleted || 0) : allRows.reduce((a, r) => a + Number(r.retention_deleted || 0), 0);
  const avgMs = sum ? Number(sum.avg_duration_ms || 0) : (total ? Math.round(allRows.reduce((a, r) => a + Number(r.duration_ms || 0), 0) / total) : 0);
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
      <div class="m-sub num">本页 ${filesDown} 份文件</div>
    </div>
    <div class="m-card ${fail ? 'clickable tone-warn' : ''}" ${fail ? 'data-action="runs-set-status" data-status="failed"' : ''}>
      <div class="m-label">
        <span>异常与清理</span>
        <span class="m-ico ${fail ? 'warn' : 'ok'}" aria-hidden="true">${ICONS.recycle}</span>
      </div>
      <div class="m-val num">${fail} 次异常</div>
      <div class="m-sub num">已清理 ${pruned} 份</div>
    </div>`;
  patchStableHtml(grid, nextKpiHtml);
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
    if (!totalCount || !isFiltered) {
      sumBar.classList.add('hidden');
      patchStableHtml(sumBar, '');
    } else {
      const s = state.runsSummary;
      const ok = s ? s.ok_count : rows.filter((r) => r.status === 'success').length;
      const fail = s ? s.fail_count : rows.filter((r) => r.status === 'failed' || r.status === 'partial').length;
      const bytes = s ? s.bytes_downloaded : rows.reduce((a, r) => a + Number(r.bytes_downloaded || 0), 0);
      const pruned = s ? s.retention_deleted : rows.reduce((a, r) => a + Number(r.retention_deleted || 0), 0);
      const avgMs = s ? s.avg_duration_ms : Math.round(rows.reduce((a, r) => a + Number(r.duration_ms || 0), 0) / Math.max(1, rows.length));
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
    }
  }
  renderPager('runs-pager', {
    page: state.runsPage || 0,
    pageSize: state.runsPageSize || 50,
    total: totalCount,
    prevAction: 'runs-prev-page',
    nextAction: 'runs-next-page',
    unit: '条',
  });
  const jobMap = getJobMetaMap();
  const runsTbody = document.getElementById('runs-tbody');
  if (!runsTbody) return;
  const nextRunsTbodyHtml = rows.length
    ? rows
        .map((r) => {
          const jobCfg = jobMap.get(r.job_id);
          const jobLabel = jobCfg ? displayName(jobCfg) : r.job_id;
          return `
          <tr class="clickable" data-action="inspect-run" data-run-id="${esc(r.id)}">
            <td class="num muted" style="white-space:nowrap">${esc(fmtTime(r.started_at))}</td>
            <td><button type="button" class="tr-job-pill" data-action="open-detail" data-id="${esc(r.job_id)}" title="前往任务详情">${esc(maskText(jobLabel))}</button></td>
            <td class="muted">${masked(humanTrigger(r.trigger))}</td>
            <td>${statusBadge(r.status)}</td>
            <td class="r">${r.files_scanned} / ${r.files_downloaded} / ${r.files_skipped} / ${r.files_failed}</td>
            <td class="r">${fmtBytes(r.bytes_downloaded)}</td>
            <td class="r">${r.retention_deleted}</td>
            <td class="r muted">${fmtDuration(r.duration_ms)}</td>
            <td class="muted" style="max-width:240px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${masked(r.error_message || '')}">${masked(r.error_message ? humanizeError(r.error_message) : '—')}</td>
            <td class="r muted">›</td>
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
  if (!s) return { name: '—', dir: '' };
  const normalized = s.replace(/\\/g, '/');
  const idx = normalized.lastIndexOf('/');
  if (idx < 0) return { name: s, dir: '' };
  return {
    name: normalized.slice(idx + 1) || s,
    dir: s.slice(0, idx) || '/',
  };
}

function getJobMetaMap() {
  const map = new Map();
  for (const item of state.jobs || []) {
    if (item?.config?.id) map.set(item.config.id, item.config);
  }
  return map;
}

export function setTransfersStatusFilter(status) {
  const inp = document.getElementById('transfers-status-filter');
  if (inp) inp.value = status || '';
  document.querySelectorAll('#transfers-status-seg .sr-b').forEach((b) => {
    b.classList.toggle('active', (b.dataset.status || '') === (status || ''));
  });
  state.transfersPage = 0;
  renderTransfersTable();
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
  if (st) st.value = '';
  document.querySelectorAll('#transfers-status-seg .sr-b').forEach((b) => {
    b.classList.toggle('active', (b.dataset.status || '') === '');
  });
  const search = document.getElementById('transfers-search');
  if (search) search.value = '';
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
  if (!rows.length) { toast('当前没有可导出的备份清单'); return; }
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
  if (!grid) return;
  const sum = state.transfersSummary;
  const retained = allRows.filter((t) => t.status === 'downloaded');
  const retainedCount = sum ? Number(sum.downloaded_count || 0) : retained.length;
  const totalCount = sum ? Number(state.transfersTotal || 0) : allRows.length;
  const retainedBytes = sum ? Number(sum.total_bytes || 0) : retained.reduce((sumB, t) => sumB + Number(t.local_size || t.remote_size || 0), 0);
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
      <div class="m-sub num">匹配 ${totalCount} · 本页 ${jobCount} 个任务</div>
    </div>
    <div class="m-card">
      <div class="m-label">
        <span>当前备份体积</span>
        <span class="m-ico cyan" aria-hidden="true">${ICONS.archive}</span>
      </div>
      <div class="m-val num">${fmtBytes(retainedBytes)}</div>
      <div class="m-sub num">${encCount ? `含 ${encCount} 份密文` : '本地体积合计'}</div>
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
      <div class="m-sub num">锁存 ${pinnedCount} 份${failedCount ? ` · 失败 ${failedCount} 份` : ''}</div>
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
    if (!totalCount || !isFiltered) {
      sumBar.classList.add('hidden');
      patchStableHtml(sumBar, '');
    } else {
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
    }
  }
  renderPager('transfers-pager', {
    page: state.transfersPage || 0,
    pageSize: state.transfersPageSize || 50,
    total: totalCount,
    prevAction: 'transfers-prev-page',
    nextAction: 'transfers-next-page',
    unit: '份',
  });

  const tbody = document.getElementById('transfers-tbody');
  if (!tbody) return;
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
          const canReveal = t.status === 'downloaded' && Boolean(t.local_path);
          const canPin = t.status === 'downloaded';
          const canDecrypt = Boolean(t.encrypted) && t.status === 'downloaded';
          const keyRef = t.encryption_key_ref || jobCfg?.destination?.encryption_key_ref || '';

          return `
            <tr>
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
              <td class="r num">${fmtBytes(sizeBytes)}</td>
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

