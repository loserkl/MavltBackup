/**
 * Safe typed preference storage wrapper around `localStorage`.
 * Centralizes storage keys and tolerates private-browsing / quota exceptions.
 */
export const PREF_KEYS = Object.freeze({
  THEME: 'mavltbackup_theme',
  SIDEBAR: 'mavltbackup_sidebar',
  PRIVACY: 'mavltbackup_privacy',
  JOBS_LAYOUT: 'mavltbackup_jobs_layout',
  FM_VIEW: 'mavltbackup_fm_view',
  FM_PINS: 'mavltbackup_fm_pins_v1',
  SRV_PINNED_LOGS: 'mavltbackup_srv_pinned_logs_v1',
  SRV_PINNED_CFGS: 'mavltbackup_srv_pinned_cfgs_v1',
  OPS_SNIPPETS: 'mavltbackup_ops_snippets_v1',
  BROWSER_NOTIFY: 'mavltbackup_browser_notify',
});

export function getPref(key, fallback = null) {
  try {
    const val = localStorage.getItem(key);
    return val === null ? fallback : val;
  } catch {
    return fallback;
  }
}

export function setPref(key, value) {
  try {
    localStorage.setItem(key, String(value));
  } catch {
    // Ignore storage quota or sandbox restrictions.
  }
}

export function removePref(key) {
  try {
    localStorage.removeItem(key);
  } catch {
    // Ignore storage errors.
  }
}

export function getJsonPref(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw);
    return parsed ?? fallback;
  } catch {
    return fallback;
  }
}

export function setJsonPref(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Ignore storage errors.
  }
}
