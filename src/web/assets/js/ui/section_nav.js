/**
 * Sticky right-side section anchor navigator with scrollspy for long multi-card views.
 */

let suppressUntilMs = 0;
let rafId = 0;
let initialized = false;

function getActiveRail() {
  return document.querySelector('.view.active .section-nav-rail[data-section-nav]');
}

function setRailActive(rail, targetId) {
  if (!rail || !targetId) return;
  rail.querySelectorAll('.sn-item[data-target]').forEach((btn) => {
    const active = btn.dataset.target === targetId;
    btn.classList.toggle('active', active);
    if (active) btn.setAttribute('aria-current', 'location');
    else btn.removeAttribute('aria-current');
  });
  const view = rail.closest('.view');
  if (view) {
    view.querySelectorAll('.edit-step-btn[data-step]').forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.step === targetId);
    });
  }
}

function isTargetVisible(el) {
  return Boolean(el && !el.classList.contains('hidden') && el.getClientRects().length > 0);
}

export function syncActiveSectionNav({ force = false } = {}) {
  if (!force && Date.now() < suppressUntilMs) return;
  const rail = getActiveRail();
  const canvas = document.getElementById('main-canvas');
  if (!rail || !canvas) return;

  const items = [];
  rail.querySelectorAll('.sn-item[data-target]').forEach((btn) => {
    const id = btn.dataset.target;
    const el = document.getElementById(id);
    const vis = isTargetVisible(el);
    btn.classList.toggle('hidden', !vis);
    if (vis) items.push({ btn, id, el });
  });
  if (!items.length) return;

  const atBottom = canvas.scrollTop + canvas.clientHeight >= canvas.scrollHeight - 8;
  if (canvas.scrollTop <= 6) {
    setRailActive(rail, items[0].id);
    return;
  }
  if (atBottom) {
    setRailActive(rail, items[items.length - 1].id);
    return;
  }

  const canvasTop = canvas.getBoundingClientRect().top;
  const stickyBar = rail.closest('.edit-page')?.querySelector('.edit-sticky-bar');
  const topRailOffset = window.innerWidth <= 1060 ? rail.getBoundingClientRect().height + 10 : 8;
  const stickyOffset = Math.max(topRailOffset, stickyBar ? stickyBar.getBoundingClientRect().height + 10 : 8);
  const threshold = canvasTop + stickyOffset + Math.min(120, Math.max(64, canvas.clientHeight * 0.2));
  let activeId = items[0].id;
  let lastTop = -Infinity;
  for (const it of items) {
    const top = Math.round(it.el.getBoundingClientRect().top);
    if (top <= threshold) {
      if (top !== lastTop) {
        activeId = it.id;
        lastTop = top;
      }
    } else break;
  }
  setRailActive(rail, activeId);
}

export function jumpToSection(targetId, btnEl = null) {
  const target = targetId ? document.getElementById(targetId) : null;
  if (!target) return;
  if (target.tagName === 'DETAILS' && !target.open) target.open = true;
  const rail = btnEl?.closest('.section-nav-rail[data-section-nav]') || getActiveRail();
  suppressUntilMs = Date.now() + 550;
  setRailActive(rail, targetId);
  target.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

export function scrollCanvasToTop() {
  const canvas = document.getElementById('main-canvas');
  if (!canvas) return;
  suppressUntilMs = Date.now() + 550;
  canvas.scrollTo({ top: 0, behavior: 'smooth' });
  const rail = getActiveRail();
  const firstId = rail?.querySelector('.sn-item[data-target]')?.dataset?.target;
  if (firstId) setRailActive(rail, firstId);
}

export function initSectionNav() {
  if (initialized) return;
  initialized = true;
  const canvas = document.getElementById('main-canvas');
  if (!canvas) return;
  canvas.addEventListener(
    'scroll',
    () => {
      if (rafId) return;
      rafId = requestAnimationFrame(() => {
        rafId = 0;
        syncActiveSectionNav();
      });
    },
    { passive: true },
  );
  window.addEventListener('resize', () => syncActiveSectionNav({ force: true }), { passive: true });
}
