/**
 * Horizontal view-tab and editor-step navigation helpers.
 * Keeps only the active tab pane visible and reveals target fields across tabs.
 */

const TAB_BAR_SELECTOR = '.view-tabs-bar[data-view-tabs]';

export function activateViewTab(viewId, tabKey, { scrollTop = true } = {}) {
  const view = document.getElementById(`view-${viewId}`);
  if (!view || !tabKey) return false;

  let matched = false;
  view.querySelectorAll(`.view-tabs-bar[data-view-tabs="${viewId}"] .u-tab[data-tab]`).forEach((btn) => {
    const active = btn.dataset.tab === tabKey;
    if (active) matched = true;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
    btn.setAttribute('tabindex', active ? '0' : '-1');
  });

  if (!matched) return false;

  view.querySelectorAll('.view-tab-pane[data-tab-pane]').forEach((pane) => {
    const active = pane.dataset.tabPane === tabKey;
    pane.classList.toggle('active', active);
    pane.hidden = !active;
  });

  if (scrollTop) {
    const canvas = document.getElementById('main-canvas');
    if (canvas) canvas.scrollTop = 0;
  }
  return true;
}

export function resolveTabForElement(elOrId) {
  const el = typeof elOrId === 'string' ? document.getElementById(elOrId) : elOrId;
  if (!el) return null;
  const pane = el.closest?.('.view-tab-pane[data-tab-pane]');
  const view = pane?.closest?.('.view[id^="view-"]');
  if (!pane || !view) return null;
  return {
    viewId: view.id.slice('view-'.length),
    tabKey: pane.dataset.tabPane,
    el,
  };
}

export function revealElementInTab(elOrId, activateTabFn = null, { scroll = true, block = 'center' } = {}) {
  const el = typeof elOrId === 'string' ? document.getElementById(elOrId) : elOrId;
  if (!el) return false;

  const target = resolveTabForElement(el);
  if (target) {
    if (typeof activateTabFn === 'function') activateTabFn(target.tabKey, { scrollTop: false });
    else activateViewTab(target.viewId, target.tabKey, { scrollTop: false });
  }

  let cur = el;
  while (cur) {
    if (cur.tagName === 'DETAILS' && !cur.open) cur.open = true;
    if (cur.id === 'sched-custom-panel') cur.classList.remove('hidden');
    cur = cur.parentElement;
  }

  if (scroll) {
    requestAnimationFrame(() => {
      el.scrollIntoView({ behavior: 'smooth', block });
    });
  }
  return true;
}

export function syncStepTabsDone(viewId, doneMap = {}) {
  const bar = document.querySelector(`${TAB_BAR_SELECTOR}[data-view-tabs="${viewId}"]`);
  if (!bar) return;
  bar.querySelectorAll('.u-tab[data-tab]').forEach((btn) => {
    const tabKey = btn.dataset.tab;
    const targetId = btn.dataset.target;
    const done = Boolean(doneMap[tabKey] ?? (targetId ? doneMap[targetId] : false));
    btn.classList.toggle('is-done', done);
  });
}

export function jumpToSection(targetId, activateTabFn = null) {
  if (!targetId) return false;
  return revealElementInTab(targetId, activateTabFn, { scroll: true, block: 'start' });
}
