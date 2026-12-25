import { state } from './store.js';
import { esc as escHtml } from './lib/escape.js';
import { getPref, PREF_KEYS, setPref } from './lib/prefs.js';

const hidden = '••••••';
const duration = 12000;

/**
 * Defaults to ON (true) so fresh pages preserve strict privacy masking and anti-shoulder-surfing.
 * Users can explicitly toggle it off from the topbar or Security Center when working solo.
 */
export function isPrivacyModeEnabled() {
  const val = getPref(PREF_KEYS.PRIVACY, true);
  return val !== false && val !== '0';
}

export function syncPrivacyModeUI() {
  const on = isPrivacyModeEnabled();
  document.documentElement.classList.toggle('privacy-off', !on);
  const btn = document.getElementById('btn-privacy-mode');
  if (btn) {
    btn.classList.toggle('is-active', on);
    btn.setAttribute('aria-pressed', String(on));
    btn.title = on
      ? '隐私遮罩：已开启（打码 IP/地址/用户名，点击切换明文显示）'
      : '隐私遮罩：已关闭（明文显示主机地址，点击重新开启遮罩）';
  }
  const chk = document.getElementById('opt-privacy-mode');
  if (chk) chk.checked = on;
}

export function setPrivacyModeEnabled(on) {
  const next = Boolean(on);
  setPref(PREF_KEYS.PRIVACY, next);
  hidePrivateValues();
  syncPrivacyModeUI();
  return next;
}

// Cache against the lifetime of each API snapshot. Never store addresses on disk.
const knownHosts = new WeakMap();
function hostPattern(items) {
  if (!knownHosts.has(items)) {
    const names = new Set();
    for (const item of items) {
      const ssh = (item.config || item).ssh;
      for (const host of [ssh?.host, ssh?.jump_host?.host]) {
        if (!host) continue;
        names.add(host);
        // Older automatic IDs used a slug of the host, sometimes truncated.
        const slug = host.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 26);
        if (slug.length >= 4) names.add(slug);
      }
    }
    const parts = [...names].sort((a, b) => b.length - a.length).map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    knownHosts.set(items, parts.length ? new RegExp(`(?<![a-z0-9])(?:${parts.join('|')})(?![a-z0-9])(?::\\d{1,5})?`, 'gi') : null);
  }
  return knownHosts.get(items);
}

// Only for human-readable messages, never for payloads, paths used for I/O or edited files.
export function maskText(value, form) {
  let text = String(value ?? '');
  if (!text) return text;
  // Always redact inline secret/password/token key=value fragments even when privacy mode is off.
  text = text.replace(
    /(\b(?:password|passphrase|token|secret)\s*["']?\s*[:=]\s*["']?)[^\s"',;}\]]+/gi,
    '$1' + hidden,
  );
  if (!isPrivacyModeEnabled()) return text;
  text = text
    .replace(/(?<![\w.+-])[\w.+-]+@(?=\[|[\w.-])/g, '@')
    .replace(/\[(?=[\da-f:]{0,43}::|(?:[\da-f]{1,4}:){7})[\da-f:.]{2,45}(?:%[\w.-]+)?\](?::\d{1,5})?/gi, (m) =>
      /^\[::\](?::\d{1,5})?$/.test(m) ? (m.includes(']:') ? '[::]:••••' : '[::]') : hidden)
    .replace(/(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?::\d{1,5})?/g, (m) =>
      m === '0.0.0.0' ? '0.0.0.0' : (m.startsWith('0.0.0.0:') ? '0.0.0.0:••••' : hidden))
    // Full and compressed IPv6. Leave clocks, run durations, fingerprints and wildcard "::" readable.
    .replace(/(?<![\da-f:])(?=[\da-f]{0,4}:)[\da-f:]{2,45}(?:%[\w.-]+)?(?![\da-f:])/gi, (s) =>
      s === '::' ? '::' : (/^:::\d{1,5}$/.test(s) ? ':::••••' : (s.includes('::') || s.split(':').length === 8 ? hidden : s)))
    .replace(/@(?:[\w.-]+(?::\d{1,5})?|(?=•))|\b(?!sha256:)[a-z][\w.-]*:\d{1,5}\b/gi, hidden)
    .replace(/((?:\b(?:[a-z]+[_-])?port\b|端口|(?:^|\s)-p)\s*["']?\s*[:=：]?\s*["']?|(?:^|\s|\*):[ \t]*)\d{1,5}\b/gi, '$1••••')
    .replace(/(\b(?:hostname|host|username|user|login)\s*["']?\s*[:=]\s*["']?)[^\s"',;}\]]+/gi, '$1' + hidden);
  if (form) {
    for (const field of ['ssh_host', 'jump_host', 'host']) {
      const host = form.elements.namedItem(field)?.value.trim();
      if (host && host.length > 1 && !/[\s@/]/.test(host)) {
        const escaped = host.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        text = text.replace(new RegExp(`(?<![a-z0-9])${escaped}(?![a-z0-9])`, 'gi'), hidden);
      }
    }
  }
  for (const list of [state.servers, state.jobs]) {
    const pattern = hostPattern(list);
    if (pattern) text = text.replace(pattern, hidden);
  }
  return text;
}

export function displayName(item) {
  if (!isPrivacyModeEnabled()) {
    return String(item?.name || item?.id || '未命名');
  }
  const name = maskText(item.name);
  if (name && /[^•@:\s]/.test(name)) return name;
  const index = state.servers.indexOf(item);
  if (index !== -1) return `服务器 ${index + 1}`;
  return `备份任务 ${state.jobs.findIndex((x) => x.config === item) + 1 || ''}`.trim();
}

export function maskedEndpoint(ssh) {
  if (!isPrivacyModeEnabled()) {
    if (!ssh?.host) return '—';
    const host = ssh.host.includes(':') ? `[${ssh.host}]` : ssh.host;
    return `${ssh.username ? `${ssh.username}@` : ''}${host}${ssh.port ? `:${ssh.port}` : ''}`;
  }
  return ssh?.port ? hidden + ':••••' : hidden;
}

export function privateEndpoint(ssh) {
  const host = ssh.host.includes(':') ? '[' + ssh.host + ']' : ssh.host;
  return privateText((ssh.username ? ssh.username + '@' : '') + host + ':' + ssh.port, maskedEndpoint(ssh));
}

const eye = '<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M2 12Q12 -3 22 12Q12 27 2 12Z"/><circle cx="12" cy="12" r="3"/><path class="eye-slash" d="M4 4L20 20"/></svg>';
const show = `临时显示 ${duration / 1000} 秒`;
const pending = new Map();
let values = new WeakMap();
let serial = 0;
let active;
let timer;

// Views build HTML synchronously. Associate the value with the resulting node, not its markup.
function bindValues() {
  for (const button of document.querySelectorAll('[data-private-slot]')) {
    const entry = pending.get(button.dataset.privateSlot);
    if (entry) {
      values.set(button, entry);
      button.firstElementChild.textContent = entry.placeholder;
    }
    button.removeAttribute('data-private-slot');
  }
  pending.clear();
}

export function privateText(value, placeholder = hidden) {
  if (!value) return '—';
  if (!isPrivacyModeEnabled()) {
    return `<span class="private-plain" data-private-plain="1">${escHtml(value)}</span>`;
  }
  if (!pending.size) queueMicrotask(bindValues);
  const slot = String(++serial);
  pending.set(slot, { value: String(value), placeholder });
  return `<button type="button" class="private-text" data-private-slot="${slot}" aria-pressed="false" aria-label="${show}" title="${show}"><span>${hidden}</span>${eye}</button>`;
}

export function privateValue(button) {
  if (!button) return undefined;
  if (button.dataset?.privatePlain === '1') return button.textContent;
  return values.get(button)?.value;
}

function setVisible(button, visible) {
  const input = button.previousElementSibling;
  const entry = values.get(button);
  if (entry) button.firstElementChild.textContent = visible ? entry.value : entry.placeholder;
  else if (button.classList.contains('private-toggle')) input.classList.toggle('is-revealed', visible);
  button.title = visible ? '立即隐藏' : show;
  if (visible && entry) button.removeAttribute('aria-label');
  else button.setAttribute('aria-label', button.title);
  button.setAttribute('aria-pressed', String(visible));
}

export function hidePrivateValues() {
  clearTimeout(timer);
  if (active) setVisible(active, false);
  active = null;
}

const PRIVATE_SLOT_RE = /data-private-slot="(\d+)"/g;
let renderedMeta = new WeakMap();
let privateEpoch = 0;

function hashStringPair(input) {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < input.length; i += 1) {
    const c = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193);
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b);
  }
  return `${h1 >>> 0}:${h2 >>> 0}`;
}

/**
 * Updates `container.innerHTML` only when markup or any bound private slot value changed.
 * Ignores monotonic `data-private-slot` IDs so masked headers/KPIs stay stable across
 * sub-tab and filter switches while still refreshing whenever underlying values change
 * or `wipeSensitiveDOM()` / `clearPrivateValues()` resets the container.
 */
export function patchStableHtml(container, html) {
  if (!container) return false;
  const next = String(html ?? '');
  if (!next) {
    renderedMeta.delete(container);
    if (container.childNodes.length > 0 || container.innerHTML) {
      container.innerHTML = '';
      return true;
    }
    return false;
  }

  const slots = [];
  let valSeed = '';
  const norm = next.replace(PRIVATE_SLOT_RE, (_, slotId) => {
    slots.push(slotId);
    const entry = pending.get(slotId);
    if (entry) valSeed += `\u001f${entry.placeholder}\u001e${entry.value}`;
    return 'data-private-slot=""';
  });
  const valSig = valSeed ? hashStringPair(valSeed) : '';
  const prev = renderedMeta.get(container);
  if (
    prev &&
    container.childNodes.length > 0 &&
    prev.epoch === privateEpoch &&
    prev.norm === norm &&
    prev.valSig === valSig
  ) {
    for (const slotId of slots) pending.delete(slotId);
    return false;
  }

  container.innerHTML = next;
  renderedMeta.set(container, { epoch: privateEpoch, norm, valSig });
  return true;
}

export function clearPrivateValues() {
  hidePrivateValues();
  values = new WeakMap();
  renderedMeta = new WeakMap();
  privateEpoch += 1;
  pending.clear();
}

// Keep native validation, autofill-independent FormData and the existing paste parsers intact.
function protect(input, kind = 'label') {
  if (!input.parentElement.classList.contains('private-field')) {
    const wrapper = document.createElement('span');
    wrapper.className = 'private-field';
    input.before(wrapper);
    input.autocomplete = 'off';
    input.spellcheck = false;
    wrapper.append(input);
    wrapper.insertAdjacentHTML('beforeend', `<button type="button" class="private-toggle" aria-pressed="false" aria-label="${show}" title="${show}">${eye}</button>`);
  }
  if (kind === 'cred') input.dataset.privateKind = 'cred';
}

/**
 * Syncs privacy masking on credential/host inputs within a form:
 * - Port fields are never protected (always plaintext).
 * - Fresh/empty inputs stay unmasked while creating/typing so user input is never obscured by dots.
 * - Existing pre-populated records remain strictly masked (anti-shoulder-surfing) until revealed.
 */
export function syncPrivateFields(form, { fresh = false } = {}) {
  if (!form) return;
  for (const input of form.querySelectorAll('input[data-private-kind="cred"]')) {
    const wrapper = input.parentElement;
    if (!wrapper?.classList.contains('private-field')) continue;
    const isEmpty = !String(input.value || '').trim();
    const plain = Boolean(fresh || isEmpty);
    if (plain) {
      input.dataset.freshEntry = '1';
      wrapper.classList.add('plain-field');
    } else {
      delete input.dataset.freshEntry;
      wrapper.classList.remove('plain-field');
    }
    input.classList.remove('is-revealed');
    const toggle = wrapper.querySelector('.private-toggle');
    if (toggle) {
      toggle.setAttribute('aria-pressed', 'false');
      toggle.title = show;
      toggle.setAttribute('aria-label', show);
    }
  }
}

export function protectLabels(form) {
  for (const name of ['name', 'id', 'group', 'tags', 'notes', 'description', 'local_dir', 'remote_path', 'default_path', 'pre_exec_args']) {
    const field = form.elements.namedItem(name);
    if (!field) continue;
    protect(field, 'label');
    field.parentElement.classList.toggle('plain-field', maskText(field.value, form) === field.value);
  }
}

export function initPrivacy() {
  syncPrivacyModeUI();
  for (const form of document.querySelectorAll('#server-form, #job-form, #trust-host-form, #secret-form, #webhook-form')) {
    for (const input of form.querySelectorAll('input')) {
      if (/^(?:(?:jump_|ssh_)?(?:host|username)|(?:jump_)?private_key_path|password_ref_manual|jump_secret_ref|encryption_key_ref|allowed_hosts|url)$/.test(input.name)) {
        protect(input, 'cred');
      }
    }
    syncPrivateFields(form, { fresh: false });
    protectLabels(form);
    form.addEventListener('input', (ev) => {
      const target = ev.target;
      if (target?.dataset?.privateKind === 'cred' && target.dataset.freshEntry === '1') {
        target.parentElement?.classList.add('plain-field');
      }
      protectLabels(form);
    });
    form.addEventListener('reset', () => {
      if (form.contains(active)) hidePrivateValues();
      queueMicrotask(() => {
        syncPrivateFields(form, { fresh: false });
        protectLabels(form);
      });
    });
  }
  document.addEventListener('click', (event) => {
    const button = event.target.closest('.private-text, .private-toggle');
    if (!button) return;
    event.stopPropagation();
    const hide = active === button;
    hidePrivateValues();
    if (hide || document.hidden || document.body.inert) return;
    if (button.classList.contains('private-text') && !values.has(button)) return;
    setVisible(button, true);
    active = button;
    timer = setTimeout(hidePrivateValues, duration);
  }, true);
  document.addEventListener('visibilitychange', hidePrivateValues);
  window.addEventListener('blur', hidePrivateValues);
  window.addEventListener('pagehide', hidePrivateValues);
}
