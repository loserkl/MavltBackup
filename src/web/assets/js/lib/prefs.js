/**
 * Unified SQLite-backed local preference & workbench state store.
 *
 * - Persists all UI preferences, pinned remote folders, pinned server logs/configs, and custom
 *   ops snippets into SQLite (`user_preferences` table) via `/api/preferences`.
 * - Performs a one-time non-destructive migration of legacy `localStorage` entries upon unlock,
 *   then clears migrated data keys from `localStorage` (retaining only the non-sensitive theme
 *   visual hint so the pre-login auth gate avoids white/dark flash).
 * - Purges sensitive workbench entries from memory immediately on console lock/logout (S2).
 */

export const PREF_KEYS = Object.freeze({
  THEME: 'theme',
  SIDEBAR: 'sidebar_compact',
  PRIVACY: 'privacy_mode',
  JOBS_LAYOUT: 'jobs_layout',
  FM_VIEW: 'fm_view',
  FM_TERM_FONT: 'fm_term_font',
  GUIDE_DISMISSED: 'guide_dismissed',
  BROWSER_NOTIFY: 'browser_notify',
  FM_PINS: 'fm_pins',
  SRV_PINNED_LOGS: 'srv_pinned_logs',
  SRV_PINNED_CFGS: 'srv_pinned_cfgs',
  OPS_SNIPPETS: 'ops_snippets',
  SEC_COLLAPSED: 'sec_collapsed',
  WALLPAPER: 'ui_wallpaper',
});

const LEGACY_LOCALSTORAGE_MAP = Object.freeze([
  { prefKey: PREF_KEYS.THEME, lsKey: 'mavltbackup_theme_v8', kind: 'string', keepHint: true },
  { prefKey: PREF_KEYS.THEME, lsKey: 'mavltbackup_theme', kind: 'string', keepHint: false },
  { prefKey: PREF_KEYS.SIDEBAR, lsKey: 'mavltbackup_sidebar_compact', kind: 'bool01', keepHint: false },
  { prefKey: PREF_KEYS.PRIVACY, lsKey: 'mavltbackup_privacy_mode', kind: 'bool01', keepHint: false },
  { prefKey: PREF_KEYS.JOBS_LAYOUT, lsKey: 'mavltbackup_jobs_layout', kind: 'string', keepHint: false },
  { prefKey: PREF_KEYS.FM_VIEW, lsKey: 'mavltbackup_fm_view', kind: 'string', keepHint: false },
  { prefKey: PREF_KEYS.FM_TERM_FONT, lsKey: 'mavltbackup_fm_term_font', kind: 'int', keepHint: false },
  { prefKey: PREF_KEYS.GUIDE_DISMISSED, lsKey: 'mavltbackup_guide_dismissed', kind: 'bool01', keepHint: false },
  { prefKey: PREF_KEYS.BROWSER_NOTIFY, lsKey: 'mavltbackup_browser_notify', kind: 'bool01', keepHint: false },
  { prefKey: PREF_KEYS.FM_PINS, lsKey: 'mavltbackup_fm_pins_v1', kind: 'json', keepHint: false },
  { prefKey: PREF_KEYS.SRV_PINNED_LOGS, lsKey: 'mavltbackup_srv_pinned_logs_v1', kind: 'json', keepHint: false },
  { prefKey: PREF_KEYS.SRV_PINNED_CFGS, lsKey: 'mavltbackup_srv_pinned_cfgs_v1', kind: 'json', keepHint: false },
  { prefKey: PREF_KEYS.OPS_SNIPPETS, lsKey: 'mavltbackup_ops_snippets_v1', kind: 'json', keepHint: false },
]);

const THEME_HINT_KEY = 'mavltbackup_theme_v8';
const dbCache = new Map();
let apiClient = null;
let sessionActive = false;
let cacheGen = 0;

function safeLocalGet(key) {
  try {
    if (typeof localStorage === 'undefined') return null;
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeLocalSet(key, val) {
  try {
    if (typeof localStorage === 'undefined') return;
    localStorage.setItem(key, String(val));
  } catch {}
}

function safeLocalRemove(key) {
  try {
    if (typeof localStorage === 'undefined') return;
    localStorage.removeItem(key);
  } catch {}
}

function parseLegacyValue(raw, kind) {
  if (raw === null || raw === undefined) return undefined;
  if (kind === 'bool01') return raw === '1' || raw === 'true';
  if (kind === 'int') {
    const n = Number(raw);
    return Number.isFinite(n) ? Math.trunc(n) : undefined;
  }
  if (kind === 'json') {
    try {
      return JSON.parse(raw);
    } catch {
      return undefined;
    }
  }
  return String(raw);
}

/**
 * Reads the non-sensitive pre-login theme hint so the locked auth gate renders in the user's
 * last chosen theme without flashing before authentication.
 */
export function getPreLoginThemeHint(fallback = 'light') {
  const hint = safeLocalGet(THEME_HINT_KEY);
  if (hint === 'system' || hint === 'auto') return 'auto';
  return hint === 'dark' || hint === 'light' ? hint : fallback;
}

/**
 * Hydrates all preferences & workbench state from SQLite upon unlock, automatically migrating
 * any legacy `localStorage` entries once (`only_if_absent = true`) and scrubbing migrated keys.
 */
export async function hydratePreferencesFromDb(client, opts = {}) {
  apiClient = client || apiClient;
  sessionActive = true;
  const gen = ++cacheGen;
  if (!apiClient || typeof apiClient.listPreferences !== 'function') {
    return {};
  }

  let serverPrefs = {};
  try {
    const resp = await apiClient.listPreferences(opts);
    if (gen !== cacheGen || !sessionActive) return {};
    if (resp && typeof resp.preferences === 'object' && resp.preferences !== null) {
      serverPrefs = resp.preferences;
    }
  } catch {
    // Keep existing defaults if transient error occurs; never throw into unlock flow.
    return {};
  }

  dbCache.clear();
  for (const [k, v] of Object.entries(serverPrefs)) {
    dbCache.set(k, v);
  }

  // One-time migration from legacy browser localStorage into SQLite (non-clobbering).
  const toMigrate = {};
  const lsKeysToScrub = [];
  for (const entry of LEGACY_LOCALSTORAGE_MAP) {
    const raw = safeLocalGet(entry.lsKey);
    if (raw === null) continue;
    if (!entry.keepHint) lsKeysToScrub.push(entry.lsKey);
    if (dbCache.has(entry.prefKey) || Object.hasOwn(toMigrate, entry.prefKey)) continue;
    const parsed = parseLegacyValue(raw, entry.kind);
    if (parsed !== undefined) {
      toMigrate[entry.prefKey] = parsed;
    }
  }

  if (Object.keys(toMigrate).length > 0 && typeof apiClient.upsertPreferencesBatch === 'function') {
    try {
      await apiClient.upsertPreferencesBatch(toMigrate, true);
      if (gen !== cacheGen || !sessionActive) return {};
      for (const [k, v] of Object.entries(toMigrate)) {
        if (!dbCache.has(k)) dbCache.set(k, v);
      }
      for (const lsKey of lsKeysToScrub) {
        safeLocalRemove(lsKey);
      }
    } catch {
      // Leave legacy localStorage intact if migration write failed so next unlock retries cleanly.
    }
  } else if (lsKeysToScrub.length > 0) {
    // Already present in SQLite -> scrub obsolete localStorage duplicates.
    for (const lsKey of lsKeysToScrub) {
      safeLocalRemove(lsKey);
    }
  }

  // Keep non-sensitive theme visual hint in sync for the pre-login auth gate.
  const dbTheme = dbCache.get(PREF_KEYS.THEME);
  if (dbTheme === 'dark' || dbTheme === 'light' || dbTheme === 'auto' || dbTheme === 'system') {
    safeLocalSet(THEME_HINT_KEY, dbTheme === 'system' ? 'auto' : dbTheme);
  }

  const snapshot = {};
  for (const [k, v] of dbCache.entries()) snapshot[k] = v;
  return snapshot;
}

/**
 * Purges all SQLite-hydrated preferences and sensitive workbench paths/snippets from JS memory
 * immediately when the console locks or logs out (S2).
 */
export function wipeSensitivePrefsCache() {
  sessionActive = false;
  cacheGen += 1;
  dbCache.clear();
}

function persistKeyToDb(key, value) {
  if (!sessionActive || !apiClient || typeof apiClient.setPreference !== 'function') return;
  const gen = cacheGen;
  apiClient.setPreference(key, value).catch(() => {
    if (gen !== cacheGen) return;
  });
}

export function getPref(key, fallback = null) {
  if (dbCache.has(key)) {
    const val = dbCache.get(key);
    return val === null || val === undefined ? fallback : val;
  }
  if (key === PREF_KEYS.THEME) {
    return getPreLoginThemeHint(fallback ?? 'light');
  }
  return fallback;
}

export function setPref(key, value) {
  dbCache.set(key, value);
  if (key === PREF_KEYS.THEME) {
    const mode = String(value);
    if (mode === 'dark' || mode === 'light' || mode === 'auto' || mode === 'system') {
      safeLocalSet(THEME_HINT_KEY, mode === 'system' ? 'auto' : mode);
    }
  }
  persistKeyToDb(key, value);
}

export function removePref(key) {
  dbCache.delete(key);
  if (sessionActive && apiClient && typeof apiClient.deletePreference === 'function') {
    apiClient.deletePreference(key).catch(() => {});
  }
}

export function getJsonPref(key, fallback) {
  if (!dbCache.has(key)) return fallback;
  const val = dbCache.get(key);
  if (val === null || val === undefined) return fallback;
  // Clone structured values so callers mutating returned arrays/objects don't silently drift cache state.
  try {
    return structuredClone(val);
  } catch {
    try {
      return JSON.parse(JSON.stringify(val));
    } catch {
      return fallback;
    }
  }
}

export function setJsonPref(key, value) {
  let cloned = value;
  try {
    cloned = structuredClone(value);
  } catch {
    try {
      cloned = JSON.parse(JSON.stringify(value));
    } catch {}
  }
  dbCache.set(key, cloned);
  persistKeyToDb(key, cloned);
}
