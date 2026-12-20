import { hidePrivateValues, maskText } from '../privacy.js';
import { esc, fmtBytes, fmtDuration, humanizeError, TOUR_STEPS } from '../formatters.js';
import { closeActiveDropdown, syncAllCustomSelects } from './dropdown.js';

/**
 * Dialog Stack, Toast Service, Guided Tour, Popovers & Command Palette UI Controller.
 */
let openModals = [];
let confirmResolver = null;
let tourStep = 0;
let cmdFocusIdx = 0;
let cmdProvider = () => [];

export function toast(msg, kind = 'info') {
  const stack = document.getElementById('toast-stack');
  if (!stack) return;
  while (stack.children.length >= 4) {
    stack.firstElementChild?.remove();
  }
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = maskText(msg);
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 0.16s';
    setTimeout(() => el.remove(), 180);
  }, 3000);
}

export function showCompletionToast(summary, onInspect) {
  const stack = document.getElementById('toast-stack');
  if (!stack || !summary) return;
  while (stack.children.length >= 4) {
    stack.firstElementChild?.remove();
  }
  const ok = summary.status === 'success';
  const warn = summary.status === 'partial' || summary.status === 'cancelled';
  const cls = ok ? 'ok' : warn ? 'warn' : 'err';
  const title = ok
    ? `备份完成 · ${summary.job_name || summary.job_id}`
    : warn
      ? `部分完成 · ${summary.job_name || summary.job_id}`
      : `备份失败 · ${summary.job_name || summary.job_id}`;
  const pruned = summary.retention?.deleted ?? 0;
  const detail = ok
    ? `新增 ${summary.files_downloaded} 份（${fmtBytes(summary.bytes_downloaded)}）· 跳过 ${summary.files_skipped} 份${pruned ? ` · 清理 ${pruned} 份` : ''} · 耗时 ${fmtDuration(summary.duration_ms)}`
    : `${summary.error_message ? humanizeError(summary.error_message) : `失败 ${summary.files_failed} 份`} · 耗时 ${fmtDuration(summary.duration_ms)}`;

  const el = document.createElement('div');
  el.className = `toast rich ${cls}`;
  el.innerHTML = `
    <div class="toast-head">
      <span>${esc(maskText(title))}</span>
      <button type="button" class="toast-x" aria-label="关闭">✕</button>
    </div>
    <div class="toast-meta num">${esc(maskText(detail))}</div>
    <div class="toast-foot">
      <button type="button" class="link-btn">查看抓取详情 →</button>
    </div>`;

  const dismiss = () => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 0.16s';
    setTimeout(() => el.remove(), 180);
  };
  el.querySelector('.toast-x')?.addEventListener('click', dismiss);
  el.querySelector('.link-btn')?.addEventListener('click', () => {
    dismiss();
    if (onInspect && summary.run_id) onInspect(summary.run_id);
  });
  stack.appendChild(el);
  setTimeout(dismiss, 8500);
}

export function copyText(text, label = '已复制到剪贴板') {
  if (!text) return;
  navigator.clipboard?.writeText(text).then(
    () => toast(label, 'ok'),
    () => toast('复制失败', 'err'),
  );
}

function syncBackdrop() {
  document.getElementById('modal-backdrop')?.classList.toggle('hidden', openModals.length === 0 && !confirmResolver);
}

export function hasOpenModal() {
  return openModals.length > 0 || Boolean(confirmResolver);
}

export function isModalOpen(id) {
  return openModals.includes(id);
}

export function openModal(id) {
  hidePrivateValues();
  closeActiveDropdown();
  const el = document.getElementById(id);
  if (!el) return;
  if (!openModals.includes(id)) openModals.push(id);
  el.classList.remove('hidden');
  syncBackdrop();
  syncAllCustomSelects(el);
}

export function closeModal(id) {
  hidePrivateValues();
  closeActiveDropdown();
  document.getElementById(id)?.classList.add('hidden');
  openModals = openModals.filter((x) => x !== id);
  syncBackdrop();
}

export function closeTopModal() {
  closeActiveDropdown();
  if (confirmResolver) {
    resolveConfirm(false);
    return;
  }
  const top = openModals[openModals.length - 1];
  if (top) closeModal(top);
}

export function askConfirm({ title, desc, okText = '确认删除', danger = true }) {
  hidePrivateValues();
  return new Promise((resolve) => {
    confirmResolver = resolve;
    document.getElementById('confirm-title').textContent = maskText(title);
    document.getElementById('confirm-desc').textContent = maskText(desc);
    const btn = document.getElementById('confirm-ok-btn');
    btn.textContent = okText;
    btn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
    document.getElementById('confirm-modal').classList.remove('hidden');
    syncBackdrop();
    btn.focus();
  });
}

export function resolveConfirm(val) {
  document.getElementById('confirm-modal').classList.add('hidden');
  if (confirmResolver) {
    const fn = confirmResolver;
    confirmResolver = null;
    syncBackdrop();
    fn(val);
  }
}

export function openReport(title, sub, html, footHtml = null) {
  document.getElementById('report-title').textContent = maskText(title);
  document.getElementById('report-sub').textContent = maskText(sub);
  document.getElementById('report-body').innerHTML = html;
  document.getElementById('report-footer').innerHTML =
    footHtml || '<button type="button" class="btn btn-primary" data-action="close-modal" data-modal="report-modal">知道了</button>';
  openModal('report-modal');
}

/* Popover Menus */
export function closePopovers() {
  document.querySelectorAll('.pop-menu').forEach((p) => p.classList.add('hidden'));
  document.querySelectorAll('.job-card.menu-open').forEach((c) => c.classList.remove('menu-open'));
}

export function togglePopById(id) {
  const el = document.getElementById(id);
  if (!el) return;
  const wasHidden = el.classList.contains('hidden');
  closePopovers();
  if (wasHidden) {
    el.classList.remove('hidden');
    el.closest('.job-card')?.classList.add('menu-open');
  }
}

/* 4-Step Guided Tour */
export function startTour() {
  tourStep = 0;
  renderTourStep();
  openModal('tour-modal');
}

export function closeTour() {
  closeModal('tour-modal');
}

export function stepTour(delta) {
  const next = tourStep + Number(delta || 0);
  if (next >= TOUR_STEPS.length) {
    closeTour();
    return;
  }
  tourStep = Math.max(0, next);
  renderTourStep();
}

function renderTourStep() {
  const s = TOUR_STEPS[tourStep];
  document.getElementById('tour-art').innerHTML = s.art;
  document.getElementById('tour-title').textContent = s.title;
  document.getElementById('tour-desc').textContent = s.desc;
  document.getElementById('tour-ind').textContent = `${tourStep + 1} / ${TOUR_STEPS.length}`;
  document.getElementById('tour-prev').disabled = tourStep === 0;
  document.getElementById('tour-next').textContent = tourStep === TOUR_STEPS.length - 1 ? '开始使用 ✓' : '下一步 →';
}

/* Command Palette */
export function setCommandProvider(fn) {
  cmdProvider = fn;
}

export function openCmdPalette() {
  cmdFocusIdx = 0;
  const inp = document.getElementById('cmd-input');
  inp.value = '';
  renderCmdList();
  openModal('cmd-modal');
  setTimeout(() => inp.focus(), 20);
}

export function renderCmdList() {
  const q = (document.getElementById('cmd-input')?.value || '').trim().toLowerCase();
  const items = cmdProvider(q);
  if (cmdFocusIdx >= items.length) cmdFocusIdx = 0;
  const box = document.getElementById('cmd-list');
  if (!items.length) {
    box.innerHTML = '<div class="zero-box" style="padding:26px">没有找到匹配项</div>';
    return;
  }
  box.innerHTML = items
    .map(
      (it, i) => `
      <button type="button" class="cmd-item${i === cmdFocusIdx ? ' active' : ''}" data-cmd-idx="${i}">
        <span>${esc(maskText(it.label))}</span><small>${esc(maskText(it.sub))}</small>
      </button>`,
    )
    .join('');
  box.querySelectorAll('.cmd-item').forEach((el, i) => {
    el.addEventListener('click', () => items[i].run());
  });
}

export function handleCmdKeydown(e) {
  const q = (document.getElementById('cmd-input')?.value || '').trim().toLowerCase();
  const items = cmdProvider(q);
  if (e.key === 'ArrowDown' && items.length) {
    e.preventDefault();
    cmdFocusIdx = (cmdFocusIdx + 1) % items.length;
    renderCmdList();
    return true;
  }
  if (e.key === 'ArrowUp' && items.length) {
    e.preventDefault();
    cmdFocusIdx = (cmdFocusIdx - 1 + items.length) % items.length;
    renderCmdList();
    return true;
  }
  if (e.key === 'Enter' && items[cmdFocusIdx]) {
    e.preventDefault();
    items[cmdFocusIdx].run();
    return true;
  }
  return false;
}
