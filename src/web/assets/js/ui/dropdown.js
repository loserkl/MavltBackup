import { esc } from '../formatters.js';

/**
 * Widget Pattern — Encapsulated Custom Select Dropdown with Portal Positioning & Keyboard Nav.
 */
let activeMenu = null;
let activeWrapper = null;
let activeKeyHandler = null;

export function closeActiveDropdown() {
  if (activeKeyHandler) {
    document.removeEventListener('keydown', activeKeyHandler);
    activeKeyHandler = null;
  }
  if (activeMenu) {
    activeMenu.remove();
    activeMenu = null;
  }
  if (activeWrapper) {
    activeWrapper.classList.remove('open');
    activeWrapper.querySelector('.vp-dd-trigger')?.setAttribute('aria-expanded', 'false');
    activeWrapper = null;
  }
}

export function isDropdownOpen() {
  return Boolean(activeMenu);
}

export function syncCustomSelect(sel) {
  if (!sel || !sel._vpLabel) return;
  const opt = sel.options[sel.selectedIndex];
  sel._vpLabel.textContent = opt ? opt.textContent : '';
  if (sel._vpTrigger) {
    sel._vpTrigger.disabled = Boolean(sel.disabled);
    if (sel.disabled && activeWrapper === sel._vpWrapper) closeActiveDropdown();
  }
}

export function syncAllCustomSelects(root = document) {
  root.querySelectorAll('select.ui-select').forEach((sel) => {
    if (!sel._vpWrapper) enhanceSelect(sel);
    else syncCustomSelect(sel);
  });
}

function enhanceSelect(sel) {
  if (!sel || sel._vpWrapper) return;
  const w = document.createElement('div');
  w.className = 'vp-dropdown';
  sel.parentNode.insertBefore(w, sel);
  w.appendChild(sel);
  sel.classList.add('vp-select-native');
  sel.tabIndex = -1;

  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'vp-dd-trigger';
  btn.setAttribute('role', 'combobox');
  btn.setAttribute('aria-haspopup', 'listbox');
  btn.setAttribute('aria-expanded', 'false');
  const lbl = document.createElement('span');
  lbl.className = 'vp-dd-label';
  const chev = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  chev.setAttribute('viewBox', '0 0 24 24');
  chev.setAttribute('fill', 'none');
  chev.setAttribute('stroke', 'currentColor');
  chev.setAttribute('stroke-width', '2');
  chev.setAttribute('aria-hidden', 'true');
  chev.classList.add('vp-dd-chev');
  chev.innerHTML = '<polyline points="6 9 12 15 18 9"/>';
  btn.appendChild(lbl);
  btn.appendChild(chev);
  w.appendChild(btn);

  sel._vpWrapper = w;
  sel._vpTrigger = btn;
  sel._vpLabel = lbl;
  syncCustomSelect(sel);

  sel.addEventListener('focus', () => {
    btn.focus();
  });

  const assocLabel = sel.id ? document.querySelector(`label[for="${CSS.escape(sel.id)}"]`) : null;
  if (assocLabel) {
    if (!assocLabel.id) assocLabel.id = `${sel.id}-lbl`;
    btn.setAttribute('aria-labelledby', assocLabel.id);
    assocLabel.addEventListener('click', (ev) => {
      ev.preventDefault();
      btn.focus();
    });
  }

  btn.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      if (sel.disabled || btn.disabled) return;
      if (activeWrapper !== w) {
        e.preventDefault();
        openDropdownMenu(sel, w, btn);
      }
    }
  });

  btn.addEventListener('click', (e) => {
    e.stopPropagation();
    if (sel.disabled || btn.disabled) return;
    if (activeWrapper === w) {
      closeActiveDropdown();
      return;
    }
    openDropdownMenu(sel, w, btn);
  });
}

function openDropdownMenu(sel, w, trigger) {
  closeActiveDropdown();
  document.querySelectorAll('.pop-menu').forEach((p) => p.classList.add('hidden'));
  document.querySelectorAll('.job-card.menu-open').forEach((c) => c.classList.remove('menu-open'));
  const rect = trigger.getBoundingClientRect();
  const menu = document.createElement('div');
  menu.className = 'vp-dd-menu';
  menu.setAttribute('role', 'listbox');
  const opts = Array.from(sel.options);
  let idx = Math.max(0, sel.selectedIndex);

  const buttons = opts.map((o, i) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.setAttribute('role', 'option');
    b.setAttribute('aria-selected', String(i === sel.selectedIndex));
    b.className = `vp-dd-opt${i === sel.selectedIndex ? ' selected' : ''}${i === idx ? ' focused' : ''}`;
    b.innerHTML = `<span>${esc(o.textContent)}</span><svg class="vp-dd-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`;
    b.addEventListener('click', (ev) => {
      ev.stopPropagation();
      sel.value = o.value;
      syncCustomSelect(sel);
      closeActiveDropdown();
      sel.dispatchEvent(new Event('change', { bubbles: true }));
      trigger.focus();
    });
    menu.appendChild(b);
    return b;
  });

  const updateFocus = () => {
    buttons.forEach((b, i) => b.classList.toggle('focused', i === idx));
    buttons[idx]?.scrollIntoView({ block: 'nearest' });
  };

  menu.style.minWidth = `${Math.max(rect.width, 160)}px`;
  menu.style.maxWidth = 'min(360px, calc(100vw - 16px))';
  document.body.appendChild(menu);
  const mr = menu.getBoundingClientRect();
  const below = window.innerHeight - rect.bottom - 10;
  menu.style.top = `${Math.max(8, below < mr.height && rect.top > mr.height + 10 ? rect.top - mr.height - 5 : rect.bottom + 5)}px`;
  menu.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - mr.width - 10))}px`;
  buttons[idx]?.scrollIntoView({ block: 'nearest' });

  w.classList.add('open');
  trigger.setAttribute('aria-expanded', 'true');
  activeMenu = menu;
  activeWrapper = w;

  const kh = (e) => {
    if (!activeMenu) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeActiveDropdown();
      trigger.focus();
      return;
    }
    if (e.key === 'ArrowDown' && opts.length) {
      e.preventDefault();
      idx = (idx + 1) % opts.length;
      updateFocus();
    } else if (e.key === 'ArrowUp' && opts.length) {
      e.preventDefault();
      idx = (idx - 1 + opts.length) % opts.length;
      updateFocus();
    } else if (e.key === 'Enter' && opts[idx]) {
      e.preventDefault();
      sel.value = opts[idx].value;
      syncCustomSelect(sel);
      closeActiveDropdown();
      sel.dispatchEvent(new Event('change', { bubbles: true }));
      trigger.focus();
    } else if (e.key === 'Tab') {
      closeActiveDropdown();
    }
  };
  activeKeyHandler = kh;
  document.addEventListener('keydown', kh);
}

export function initDropdownListeners() {
  document.addEventListener('click', (e) => {
    if (!e.target.closest('.vp-dropdown') && !e.target.closest('.vp-dd-menu')) closeActiveDropdown();
  });
  window.addEventListener('resize', closeActiveDropdown);
  document.addEventListener(
    'scroll',
    (e) => {
      if (activeMenu && !activeMenu.contains(e.target)) closeActiveDropdown();
    },
    true,
  );
}
