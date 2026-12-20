/**
 * Backup run history and transfer inventory tables with RFC-4180 CSV export.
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
            <td><button type="button" class="link-btn mono" data-action="open-detail" data-id="${esc(r.job_id)}" title="前往任务详情">${masked(r.job_id)}</button></td>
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
            <td><button type="button" class="link-btn mono" data-action="open-detail" data-id="${esc(t.job_id)}" title="前往任务详情">${masked(t.job_id)}</button></td>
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

