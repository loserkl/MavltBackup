import { hidePrivateValues, maskText } from '../privacy.js';
import { esc, fmtBytes, fmtDuration, humanizeError, TOUR_STEPS } from '../formatters.js';
import { closeActiveDropdown, syncAllCustomSelects } from './dropdown.js';

/**
 * Dialog Stack, Toast Service, Guided Tour, Popovers & Command Palette UI Controller.
 */
let openModals = [];
let confirmResolver = null;
let confirmBlockEnter = false;
let confirmGuardBound = false;
let tourStep = 0;
let cmdFocusIdx = 0;
let cmdProvider = () => [];
let cmdLastItems = [];
let cmdDelegated = false;
const modalReturnFocus = new Map();

const TOAST_ICONS = {
  ok: '<svg class="toast-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
  warn: '<svg class="toast-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
  err: '<svg class="toast-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>',
  info: '<svg class="toast-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>',
};

const TOAST_TTL_MS = { err: 5200, warn: 4000, ok: 2800, info: 2800 };
const NON_INPUT_MODALS = new Set([
  'report-modal',
  'shortcuts-modal',
  'tour-modal',
  'file-image-modal',
  'file-tail-modal',
  'file-cmd-help-modal',
]);

function attachAutoDismiss(el, delayMs) {
  let closed = false;
  let timer = null;
  const dismiss = () => {
    if (closed) return;
    closed = true;
    if (timer) { clearTimeout(timer); timer = null; }
    el.style.opacity = '0';
    el.style.transition = 'opacity 0.16s';
    setTimeout(() => el.remove(), 180);
  };
  const arm = (ms) => {
    if (closed) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(dismiss, ms);
  };
  el.addEventListener('mouseenter', () => {
    if (timer) { clearTimeout(timer); timer = null; }
  });
  el.addEventListener('mouseleave', () => arm(Math.min(delayMs, 1600)));
  arm(delayMs);
  return dismiss;
}

export function toast(msg, kind = 'info') {
  const stack = document.getElementById('toast-stack');
  if (!stack) return;
  while (stack.children.length >= 4) {
    stack.firstElementChild?.remove();
  }
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.title = '点击关闭';
  el.innerHTML = `${TOAST_ICONS[kind] || TOAST_ICONS.info}<span>${esc(maskText(msg))}</span>`;
  const dismiss = attachAutoDismiss(el, TOAST_TTL_MS[kind] || 2800);
  el.addEventListener('click', dismiss);
  stack.appendChild(el);
}

export function showCompletionToast(summary, onInspect) {
  const stack = document.getElementById('toast-stack');
  if (!stack || !summary) return;
  while (stack.children.length >= 4) {
    stack.firstElementChild?.remove();
  }
  const ok = summary.status === 'success';
  const cancelled = summary.status === 'cancelled';
  const warn = summary.status === 'partial' || cancelled;
  const cls = ok ? 'ok' : warn ? 'warn' : 'err';
  const title = ok
    ? `备份完成 · ${summary.job_name || summary.job_id}`
    : cancelled
      ? `已取消备份 · ${summary.job_name || summary.job_id}`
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
      <button type="button" class="link-btn">查看执行详情 →</button>
    </div>`;

  const dismiss = attachAutoDismiss(el, 8500);
  el.querySelector('.toast-x')?.addEventListener('click', dismiss);
  el.querySelector('.link-btn')?.addEventListener('click', () => {
    dismiss();
    if (onInspect && summary.run_id) onInspect(summary.run_id);
  });
  stack.appendChild(el);
}

export function copyText(text, label = '已复制到剪贴板', opts = {}) {
  const clean = opts.preserveWhitespace ? String(text ?? '') : String(text ?? '').trim();
  if (!clean) {
    return;
  }
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(clean).then(
      () => toast(label, 'ok'),
      () => fallbackCopyText(clean, label),
    );
    return;
  }
  fallbackCopyText(clean, label);
}

function fallbackCopyText(text, label) {
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.left = '-9999px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    toast(ok ? label : '复制失败', ok ? 'ok' : 'err');
  } catch {
    toast('复制失败', 'err');
  }
}

function syncBackdrop() {
  const anyOpen = openModals.length > 0 || Boolean(confirmResolver);
  document.getElementById('modal-backdrop')?.classList.toggle('hidden', !anyOpen);
  const frame = document.getElementById('app-frame');
  if (frame && !frame.classList.contains('hidden')) {
    frame.inert = anyOpen;
  }
  const topId = getTopModalId();
  for (const id of openModals) {
    const el = document.getElementById(id);
    if (el) el.inert = id !== topId;
  }
  const confirmEl = document.getElementById('confirm-modal');
  if (confirmEl) confirmEl.inert = !confirmResolver;
}

function restoreModalFocus(closedId) {
  const prevFocus = modalReturnFocus.get(closedId);
  modalReturnFocus.delete(closedId);
  const topId = getTopModalId();
  if (!topId) {
    if (prevFocus && prevFocus.isConnected && typeof prevFocus.focus === 'function') {
      prevFocus.focus({ preventScroll: true });
    }
    return;
  }
  const topEl = document.getElementById(topId);
  if (!topEl) return;
  if (prevFocus && prevFocus.isConnected && topEl.contains(prevFocus) && typeof prevFocus.focus === 'function') {
    prevFocus.focus({ preventScroll: true });
    return;
  }
  const card = topEl.querySelector('.sheet, .dialog, .confirm-box') || topEl;
  if (!card.hasAttribute('tabindex')) card.tabIndex = -1;
  card.focus({ preventScroll: true });
}

export function hasOpenModal() {
  return openModals.length > 0 || Boolean(confirmResolver);
}

export function isModalOpen(id) {
  return openModals.includes(id);
}

export function getTopModalId() {
  if (confirmResolver) return 'confirm-modal';
  return openModals[openModals.length - 1] || null;
}

export function openModal(id) {
  hidePrivateValues();
  closeActiveDropdown();
  const el = document.getElementById(id);
  if (!el) return;
  if (!openModals.includes(id)) {
    if (document.activeElement && document.activeElement instanceof HTMLElement) {
      modalReturnFocus.set(id, document.activeElement);
    }
    openModals.push(id);
  }
  el.classList.remove('hidden');
  syncBackdrop();
  syncAllCustomSelects(el);
  if (!NON_INPUT_MODALS.has(id)) {
    requestAnimationFrame(() => {
      if (el.classList.contains('hidden')) return;
      if (document.activeElement && el.contains(document.activeElement)) return;
      const firstInput = Array.from(
        el.querySelectorAll('input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]), textarea'),
      ).find((field) => !field.disabled && !field.readOnly && field.offsetParent !== null);
      firstInput?.focus({ preventScroll: true });
    });
  } else {
    requestAnimationFrame(() => {
      if (el.classList.contains('hidden')) return;
      if (document.activeElement && el.contains(document.activeElement)) return;
      const card = el.querySelector('.sheet, .dialog') || el;
      if (!card.hasAttribute('tabindex')) card.tabIndex = -1;
      card.focus({ preventScroll: true });
    });
  }
}

export function closeModal(id) {
  hidePrivateValues();
  closeActiveDropdown();
  const el = document.getElementById(id);
  if (el) {
    el.classList.add('hidden');
    el.inert = false;
  }
  openModals = openModals.filter((x) => x !== id);
  syncBackdrop();
  restoreModalFocus(id);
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

export function isConfirmBlockingEnter() {
  return Boolean(confirmResolver && confirmBlockEnter);
}

export function flashConfirmNoEnterHint() {
  const hint = document.getElementById('confirm-no-enter-hint');
  if (!hint) return;
  hint.classList.remove('hidden', 'shake');
  void hint.offsetWidth;
  hint.classList.add('shake');
}

function ensureConfirmKeyboardGuard() {
  if (confirmGuardBound) return;
  confirmGuardBound = true;
  document.addEventListener(
    'keydown',
    (e) => {
      if (!confirmResolver || !confirmBlockEnter) return;
      const modal = document.getElementById('confirm-modal');
      if (!modal || modal.classList.contains('hidden')) return;
      const isEnter = e.key === 'Enter' || e.key === 'NumpadEnter';
      const okBtn = document.getElementById('confirm-ok-btn');
      const isSpaceOnOk = (e.key === ' ' || e.code === 'Space') && document.activeElement === okBtn;
      if (isEnter || isSpaceOnOk) {
        e.preventDefault();
        e.stopPropagation();
        flashConfirmNoEnterHint();
      }
    },
    true,
  );
}

export function askConfirm({ title, desc, okText = '确认删除', danger = true, blockEnter = danger }) {
  hidePrivateValues();
  ensureConfirmKeyboardGuard();
  if (confirmResolver) {
    const prev = confirmResolver;
    confirmResolver = null;
    prev(false);
  }
  return new Promise((resolve) => {
    if (document.activeElement && document.activeElement instanceof HTMLElement) {
      modalReturnFocus.set('confirm-modal', document.activeElement);
    }
    confirmResolver = resolve;
    confirmBlockEnter = Boolean(blockEnter);
    document.getElementById('confirm-title').textContent = maskText(title);
    document.getElementById('confirm-desc').textContent = maskText(desc);
    const hint = document.getElementById('confirm-no-enter-hint');
    if (hint) {
      hint.classList.toggle('hidden', !confirmBlockEnter);
      hint.classList.remove('shake');
    }
    const btn = document.getElementById('confirm-ok-btn');
    btn.textContent = okText;
    btn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
    document.getElementById('confirm-modal').classList.remove('hidden');
    syncBackdrop();
    const cancelBtn = document.getElementById('confirm-cancel-btn');
    if (confirmBlockEnter && cancelBtn) cancelBtn.focus();
    else btn.focus();
  });
}

export function resolveConfirm(val) {
  document.getElementById('confirm-modal').classList.add('hidden');
  confirmBlockEnter = false;
  if (confirmResolver) {
    const fn = confirmResolver;
    confirmResolver = null;
    syncBackdrop();
    restoreModalFocus('confirm-modal');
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
  document.querySelectorAll('.pop-menu').forEach((p) => {
    p.classList.add('hidden');
    p.classList.remove('flip-up', 'flip-left');
  });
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
    const rect = el.getBoundingClientRect();
    if (rect.bottom > window.innerHeight - 10) el.classList.add('flip-up');
    if (rect.left < 8) el.classList.add('flip-left');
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

function syncCmdActiveItem(box, scroll = true) {
  if (!box) return;
  const prev = box.querySelector('.cmd-item.active');
  if (prev) prev.classList.remove('active');
  const next = box.querySelector(`.cmd-item[data-cmd-idx="${cmdFocusIdx}"]`);
  if (next) {
    next.classList.add('active');
    if (scroll) next.scrollIntoView({ block: 'nearest' });
  }
}

export function renderCmdList() {
  const q = (document.getElementById('cmd-input')?.value || '').trim().toLowerCase();
  const items = cmdProvider(q);
  if (cmdFocusIdx >= items.length) cmdFocusIdx = 0;
  const box = document.getElementById('cmd-list');
  const cntEl = document.getElementById('cmd-match-count');
  if (cntEl) cntEl.textContent = items.length ? `共 ${items.length} 项` : '无匹配';
  if (!items.length) {
    cmdLastItems = [];
    box.innerHTML = '<div class="zero-box" style="padding:26px">没有找到匹配项</div>';
    return;
  }
  let lastGroup = null;
  const parts = [];
  items.forEach((it, i) => {
    if (it.group && it.group !== lastGroup) {
      lastGroup = it.group;
      parts.push(`<div class="cmd-group-lbl">${esc(it.group)}</div>`);
    }
    parts.push(`
      <button type="button" class="cmd-item${i === cmdFocusIdx ? ' active' : ''}" data-cmd-idx="${i}">
        <span class="cmd-item-l">${it.icon ? `<span class="cmd-ico">${it.icon}</span>` : ''}<span>${esc(maskText(it.label))}</span></span>
        <small>${esc(maskText(it.sub))}</small>
      </button>`);
  });
  cmdLastItems = items;
  box.innerHTML = parts.join('');
  if (!cmdDelegated) {
    cmdDelegated = true;
    box.addEventListener('click', (ev) => {
      const btn = ev.target.closest('.cmd-item');
      if (!btn) return;
      const idx = Number(btn.dataset.cmdIdx);
      cmdLastItems[idx]?.run();
    });
    box.addEventListener('mousemove', (ev) => {
      const btn = ev.target.closest('.cmd-item');
      if (!btn) return;
      const idx = Number(btn.dataset.cmdIdx);
      if (Number.isInteger(idx) && idx !== cmdFocusIdx) {
        cmdFocusIdx = idx;
        syncCmdActiveItem(box, false);
      }
    });
  }
  syncCmdActiveItem(box, true);
}

export function handleCmdKeydown(e) {
  const len = cmdLastItems.length;
  if (e.key === 'ArrowDown' && len) {
    e.preventDefault();
    cmdFocusIdx = (cmdFocusIdx + 1) % len;
    syncCmdActiveItem(document.getElementById('cmd-list'), true);
    return true;
  }
  if (e.key === 'ArrowUp' && len) {
    e.preventDefault();
    cmdFocusIdx = (cmdFocusIdx - 1 + len) % len;
    syncCmdActiveItem(document.getElementById('cmd-list'), true);
    return true;
  }
  if (e.key === 'Enter' && cmdLastItems[cmdFocusIdx]) {
    e.preventDefault();
    cmdLastItems[cmdFocusIdx].run();
    return true;
  }
  return false;
}
