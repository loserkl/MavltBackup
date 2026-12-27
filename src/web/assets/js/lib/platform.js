/**
 * Cross-platform keyboard modifier formatting and shortcut label normalization.
 */

export function isMacPlatform() {
  if (typeof navigator === 'undefined') {
    return false;
  }
  const raw = navigator.userAgentData?.platform || navigator.platform || navigator.userAgent || '';
  return /mac|iphone|ipad|ipod/i.test(raw);
}

export function modKey(key) {
  return isMacPlatform() ? `⌘${key}` : `Ctrl+${key}`;
}

export function replaceMacModifiers(text) {
  if (!text || isMacPlatform() || (!text.includes('⌘') && !text.includes('⌥'))) {
    return text;
  }
  return text
    .replace(/⌘([A-Za-z0-9]+)/g, 'Ctrl+$1')
    .replace(/⌘\s+([A-Za-z0-9]+(?:\s*\/\s*[A-Za-z0-9]+)*)/g, 'Ctrl+ $1')
    .replace(/⌥([A-Za-z0-9–-]+)/g, 'Alt+$1');
}

export function normalizePlatformShortcuts(root = document) {
  if (!root || isMacPlatform()) {
    return;
  }
  root.querySelectorAll('kbd').forEach((el) => {
    const raw = el.textContent || '';
    if ((!raw.includes('⌘') && !raw.includes('⌥')) || (raw.includes('Ctrl+') && !raw.includes('⌥'))) {
      return;
    }
    el.textContent = replaceMacModifiers(raw);
  });
  root.querySelectorAll('[title*="⌘"], [title*="⌥"]').forEach((el) => {
    const title = el.getAttribute('title') || '';
    if (!title.includes('Ctrl+') || title.includes('⌥')) {
      el.setAttribute('title', replaceMacModifiers(title));
    }
  });
  root.querySelectorAll('[placeholder*="⌘"], [placeholder*="⌥"]').forEach((el) => {
    const ph = el.getAttribute('placeholder') || '';
    if (!ph.includes('Ctrl+') || ph.includes('⌥')) {
      el.setAttribute('placeholder', replaceMacModifiers(ph));
    }
  });
  const saveBtn = root.querySelector('#fe-save-btn');
  if (saveBtn && (saveBtn.textContent || '').includes('⌘S')) {
    saveBtn.textContent = replaceMacModifiers(saveBtn.textContent);
  }
}
