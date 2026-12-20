/**
 * Shared UI component primitives (pure HTML builders + async button guard).
 * Eliminates ad-hoc repetition across views while preserving strict CSP compliance.
 */
import { esc } from '../lib/escape.js';

/**
 * Wraps an async click handler with safe loading state management (`disabled` + `.is-loading`).
 */
export async function withBusy(btn, fn) {
  if (btn?.disabled) return undefined;
  if (btn) {
    btn.disabled = true;
    btn.classList.add('is-loading');
  }
  try {
    return await fn();
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.classList.remove('is-loading');
    }
  }
}

export function badge(label, tone = 'neutral', { title = '', extraClass = '' } = {}) {
  const cls = ['inline-badge', tone, extraClass].filter(Boolean).join(' ');
  const t = title ? ` title="${esc(title)}"` : '';
  return `<span class="${cls}"${t}>${esc(label)}</span>`;
}

export function emptyState({ title, desc = '', iconHtml = '', actionsHtml = '', compact = false } = {}) {
  const pad = compact ? ' style="padding:26px 16px"' : '';
  return `<div class="zero-box"${pad}>
    ${iconHtml ? `<div class="zero-ico">${iconHtml}</div>` : ''}
    <div class="zero-title">${esc(title)}</div>
    ${desc ? `<div class="zero-desc">${esc(desc)}</div>` : ''}
    ${actionsHtml ? `<div class="zero-actions">${actionsHtml}</div>` : ''}
  </div>`;
}

export function loadingBlock(message = '正在加载…', large = true) {
  return `<div class="modal-loader"><span class="spin-ring${large ? ' lg' : ''}"></span><span>${esc(message)}</span></div>`;
}

export function errorBox(title, detail = '') {
  return `<div class="err-human"><strong>${esc(title)}</strong>${detail ? `<div class="muted">${esc(detail)}</div>` : ''}</div>`;
}
