/**
 * Main Workspace Background Wallpaper Studio & Live Renderer.
 *
 * - Ships 4 curated built-in studio presets (Porcelain, Obsidian, Alpine, British Shorthair Cat)
 *   plus smart "Follow Theme" auto-pairing and pure-canvas mode.
 * - Supports drag-and-drop / click custom image upload (JPG / PNG / WebP, max 10 MB) persisted
 *   privately on disk via `/api/ui/wallpaper` and loaded as a revocable Blob URL (S2 lock-safe).
 * - Live 60fps CSS variable adjustment for opacity, blur, frosted card translucency, zoom scale,
 *   fit mode, and 9-point focal anchor, debounced into SQLite preferences (`ui_wallpaper`).
 */

import { api, getSessionGen } from '../api.js';
import { getJsonPref, PREF_KEYS, setJsonPref } from '../lib/prefs.js';
import { closeModal, openModal, toast } from './modal.js';

export const WALLPAPER_PRESETS = Object.freeze([
  { id: 'none', label: '纯色画布', sub: '关闭背景图', url: '' },
  { id: 'auto', label: '跟随主题', sub: '浅瓷 / 曜黑', url: '' },
  { id: 'porcelain', label: '清爽浅瓷', sub: '冰蓝琉璃', url: '/assets/wallpapers/porcelain.jpg' },
  { id: 'obsidian', label: '曜黑哑光', sub: '钛银波浪', url: '/assets/wallpapers/obsidian.jpg' },
  { id: 'alpine', label: '晨雾远山', sub: '低饱和护眼', url: '/assets/wallpapers/alpine.jpg' },
  { id: 'black-cat', label: '英短黑猫', sub: '窗台晨光', url: '/assets/wallpapers/black-cat.jpg' },
]);

const PRESET_MAP = new Map(WALLPAPER_PRESETS.map((p) => [p.id, p]));
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const ALLOWED_MIME_RE = /^image\/(jpeg|png|webp)$/i;
const ALLOWED_EXT_RE = /\.(jpe?g|png|webp)$/i;

export const DEFAULT_WALLPAPER_CONFIG = Object.freeze({
  source: 'auto',
  opacity: 58,
  blur: 0,
  cardAlpha: 86,
  scale: 100,
  fit: 'cover',
  posX: 50,
  posY: 50,
  hasCustom: false,
});

const POS_ANCHORS = Object.freeze([
  { x: 0, y: 0, label: '左上' },
  { x: 50, y: 0, label: '顶部' },
  { x: 100, y: 0, label: '右上' },
  { x: 0, y: 50, label: '左侧' },
  { x: 50, y: 50, label: '居中' },
  { x: 100, y: 50, label: '右侧' },
  { x: 0, y: 100, label: '左下' },
  { x: 50, y: 100, label: '底部' },
  { x: 100, y: 100, label: '右下' },
]);

let config = { ...DEFAULT_WALLPAPER_CONFIG };
let customBlobUrl = null;
let customLoadSeq = 0;
let saveTimer = null;
let controlsBound = false;
let uploading = false;

function clampInt(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) {
    return fallback;
  }
  return Math.max(min, Math.min(max, Math.round(n)));
}

function normalizeConfig(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const validSource = src.source === 'custom' || PRESET_MAP.has(src.source)
    ? src.source
    : DEFAULT_WALLPAPER_CONFIG.source;
  return {
    source: validSource,
    opacity: clampInt(src.opacity, 10, 100, DEFAULT_WALLPAPER_CONFIG.opacity),
    blur: clampInt(src.blur, 0, 24, DEFAULT_WALLPAPER_CONFIG.blur),
    cardAlpha: clampInt(src.cardAlpha, 65, 100, DEFAULT_WALLPAPER_CONFIG.cardAlpha),
    scale: clampInt(src.scale, 100, 150, DEFAULT_WALLPAPER_CONFIG.scale),
    fit: src.fit === 'contain' ? 'contain' : 'cover',
    posX: clampInt(src.posX, 0, 100, DEFAULT_WALLPAPER_CONFIG.posX),
    posY: clampInt(src.posY, 0, 100, DEFAULT_WALLPAPER_CONFIG.posY),
    hasCustom: Boolean(src.hasCustom),
  };
}

function isEffectiveDarkTheme() {
  const theme = document.documentElement.getAttribute('data-theme');
  if (theme === 'dark') {
    return true;
  }
  if (theme === 'auto') {
    return Boolean(window.matchMedia?.('(prefers-color-scheme: dark)')?.matches);
  }
  return false;
}

function resolveActiveImageUrl() {
  if (config.source === 'none') {
    return '';
  }
  if (config.source === 'custom') {
    return customBlobUrl || '';
  }
  if (config.source === 'auto') {
    const id = isEffectiveDarkTheme() ? 'obsidian' : 'porcelain';
    return PRESET_MAP.get(id)?.url || '';
  }
  return PRESET_MAP.get(config.source)?.url || '';
}

function revokeCustomBlob() {
  if (customBlobUrl) {
    URL.revokeObjectURL(customBlobUrl);
    customBlobUrl = null;
  }
}

function schedulePersist() {
  if (saveTimer) {
    clearTimeout(saveTimer);
  }
  saveTimer = setTimeout(() => {
    saveTimer = null;
    setJsonPref(PREF_KEYS.WALLPAPER, config);
  }, 160);
}

function persistNow() {
  if (saveTimer) {
    clearTimeout(saveTimer);
    saveTimer = null;
  }
  setJsonPref(PREF_KEYS.WALLPAPER, config);
}

/**
 * Applies current wallpaper parameters to root CSS tokens & workspace layer immediately.
 */
export function applyWallpaperToDOM() {
  const root = document.documentElement;
  const imgUrl = resolveActiveImageUrl();
  const active = Boolean(imgUrl);

  root.classList.toggle('has-wallpaper', active);
  if (!active) {
    root.style.removeProperty('--wp-image');
    root.style.removeProperty('--wp-opacity');
    root.style.removeProperty('--wp-blur');
    root.style.removeProperty('--wp-scale');
    root.style.removeProperty('--wp-size');
    root.style.removeProperty('--wp-pos');
    root.style.removeProperty('--wp-card-alpha');
    root.style.removeProperty('--wp-topbar-alpha');
  } else {
    const opacity = (config.opacity / 100).toFixed(2);
    const blurOverscale = config.blur > 0 ? 1 + config.blur * 0.0045 : 1;
    const effScale = Math.max(config.scale / 100, blurOverscale).toFixed(3);
    const cardAlpha = (config.cardAlpha / 100).toFixed(2);
    const topbarAlpha = Math.max(0.58, Math.min(0.94, config.cardAlpha / 100 - 0.06)).toFixed(2);

    root.style.setProperty('--wp-image', `url("${imgUrl}")`);
    root.style.setProperty('--wp-opacity', opacity);
    root.style.setProperty('--wp-blur', `${config.blur}px`);
    root.style.setProperty('--wp-scale', effScale);
    root.style.setProperty('--wp-size', config.fit);
    root.style.setProperty('--wp-pos', `${config.posX}% ${config.posY}%`);
    root.style.setProperty('--wp-card-alpha', cardAlpha);
    root.style.setProperty('--wp-topbar-alpha', topbarAlpha);
  }

  const topBtn = document.getElementById('btn-wallpaper');
  if (topBtn) {
    topBtn.classList.toggle('is-active', active);
  }
  syncWallpaperModalUI();
}

export function syncWallpaperTheme() {
  if (config.source === 'auto') {
    applyWallpaperToDOM();
  }
}

async function ensureCustomBlobLoaded(force = false) {
  if (customBlobUrl && !force) {
    return true;
  }
  const seq = ++customLoadSeq;
  const gen = getSessionGen();
  try {
    const blob = await api.fetchCustomWallpaperBlob();
    if (seq !== customLoadSeq || gen !== getSessionGen()) {
      return false;
    }
    revokeCustomBlob();
    customBlobUrl = URL.createObjectURL(blob);
    config.hasCustom = true;
    applyWallpaperToDOM();
    return true;
  } catch (e) {
    if (seq !== customLoadSeq || gen !== getSessionGen()) {
      return false;
    }
    if (e?.status === 404) {
      config.hasCustom = false;
      if (config.source === 'custom') {
        config.source = 'auto';
        persistNow();
      }
      applyWallpaperToDOM();
    }
    return false;
  }
}

/**
 * Hydrates persisted wallpaper preferences after unlock and fetches any stored custom image.
 */
export function hydrateWallpaperFromPrefs() {
  const saved = getJsonPref(PREF_KEYS.WALLPAPER, null);
  config = normalizeConfig(saved);
  applyWallpaperToDOM();
  if (config.hasCustom || config.source === 'custom') {
    ensureCustomBlobLoaded(true).catch(() => {});
  }
}

/**
 * Revokes custom wallpaper object URLs and clears DOM state immediately on console lock (S2).
 */
export function wipeWallpaperRuntime() {
  customLoadSeq += 1;
  if (saveTimer) {
    clearTimeout(saveTimer);
    saveTimer = null;
  }
  revokeCustomBlob();
  config = { ...DEFAULT_WALLPAPER_CONFIG };
  const root = document.documentElement;
  root.classList.remove('has-wallpaper');
  for (const prop of [
    '--wp-image',
    '--wp-opacity',
    '--wp-blur',
    '--wp-scale',
    '--wp-size',
    '--wp-pos',
    '--wp-card-alpha',
    '--wp-topbar-alpha',
  ]) {
    root.style.removeProperty(prop);
  }
}

function renderCustomSectionUI() {
  const thumb = document.getElementById('wp-custom-thumb');
  const empty = document.getElementById('wp-custom-empty');
  const actions = document.getElementById('wp-custom-actions');
  const useBtn = document.getElementById('wp-custom-use-btn');
  const drop = document.getElementById('wp-upload-drop');
  if (!drop) {
    return;
  }
  const hasImg = Boolean(customBlobUrl && config.hasCustom);
  drop.classList.toggle('has-custom', hasImg);
  drop.classList.toggle('is-selected', config.source === 'custom' && hasImg);
  drop.classList.toggle('is-busy', uploading);

  if (thumb) {
    if (hasImg) {
      thumb.style.backgroundImage = `url("${customBlobUrl}")`;
      thumb.classList.remove('hidden');
    } else {
      thumb.style.backgroundImage = '';
      thumb.classList.add('hidden');
    }
  }
  if (empty) {
    empty.classList.toggle('hidden', hasImg);
  }
  if (actions) {
    actions.classList.toggle('hidden', !hasImg);
  }
  if (useBtn) {
    const active = config.source === 'custom' && hasImg;
    useBtn.textContent = active ? '使用中' : '设为背景';
    useBtn.classList.toggle('btn-primary', active);
    useBtn.classList.toggle('btn-soft', !active);
  }
}

export function syncWallpaperModalUI() {
  const modal = document.getElementById('wallpaper-modal');
  if (!modal) {
    return;
  }

  modal.querySelectorAll('[data-wp-preset]').forEach((card) => {
    const isSelected = card.dataset.wpPreset === config.source;
    card.classList.toggle('selected', isSelected);
    card.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
  });

  renderCustomSectionUI();

  const controlsWrap = document.getElementById('wp-adjust-controls');
  const disabled = config.source === 'none';
  if (controlsWrap) {
    controlsWrap.classList.toggle('is-disabled', disabled);
    controlsWrap.querySelectorAll('input, button').forEach((el) => {
      el.disabled = disabled;
    });
  }

  const bindRange = (id, valId, val, suffix) => {
    const inp = document.getElementById(id);
    if (inp && Number(inp.value) !== val) {
      inp.value = String(val);
    }
    const lbl = document.getElementById(valId);
    if (lbl) {
      lbl.textContent = `${val}${suffix}`;
    }
  };
  bindRange('wp-opacity', 'wp-opacity-val', config.opacity, '%');
  bindRange('wp-blur', 'wp-blur-val', config.blur, 'px');
  bindRange('wp-card-alpha', 'wp-card-alpha-val', config.cardAlpha, '%');
  bindRange('wp-scale', 'wp-scale-val', config.scale, '%');

  modal.querySelectorAll('[data-wp-fit]').forEach((btn) => {
    const active = btn.dataset.wpFit === config.fit;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
  });

  modal.querySelectorAll('[data-wp-pos]').forEach((btn) => {
    const [px, py] = String(btn.dataset.wpPos || '50,50').split(',').map(Number);
    const active = px === config.posX && py === config.posY;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
  });

  const miniBg = document.getElementById('wp-mini-bg');
  const miniCard = document.getElementById('wp-mini-card');
  const miniStage = document.getElementById('wp-mini-stage');
  const imgUrl = resolveActiveImageUrl();
  if (miniBg && miniStage) {
    miniStage.classList.toggle('has-img', Boolean(imgUrl));
    if (imgUrl) {
      const blurOverscale = config.blur > 0 ? 1 + config.blur * 0.0045 : 1;
      const effScale = Math.max(config.scale / 100, blurOverscale).toFixed(3);
      miniBg.style.backgroundImage = `url("${imgUrl}")`;
      miniBg.style.opacity = (config.opacity / 100).toFixed(2);
      miniBg.style.filter = `blur(${Math.round(config.blur * 0.6)}px)`;
      miniBg.style.transform = `scale(${effScale})`;
      miniBg.style.backgroundSize = config.fit;
      miniBg.style.backgroundPosition = `${config.posX}% ${config.posY}%`;
    } else {
      miniBg.style.backgroundImage = '';
      miniBg.style.opacity = '0';
    }
  }
  if (miniCard) {
    miniCard.style.opacity = (config.cardAlpha / 100).toFixed(2);
  }
}

export function openWallpaperModal() {
  openModal('wallpaper-modal');
  syncWallpaperModalUI();
  if (!customBlobUrl && config.hasCustom) {
    ensureCustomBlobLoaded(false).catch(() => {});
  }
}

export function selectWallpaperPreset(presetId) {
  if (presetId === 'custom') {
    if (config.hasCustom && customBlobUrl) {
      config.source = 'custom';
      applyWallpaperToDOM();
      persistNow();
    } else {
      document.getElementById('wp-file-input')?.click();
    }
    return;
  }
  if (!PRESET_MAP.has(presetId)) {
    return;
  }
  config.source = presetId;
  applyWallpaperToDOM();
  persistNow();
}

export function setWallpaperFit(fit) {
  config.fit = fit === 'contain' ? 'contain' : 'cover';
  applyWallpaperToDOM();
  persistNow();
}

export function setWallpaperPosition(posStr) {
  const [px, py] = String(posStr || '50,50').split(',').map(Number);
  config.posX = clampInt(px, 0, 100, 50);
  config.posY = clampInt(py, 0, 100, 50);
  applyWallpaperToDOM();
  persistNow();
}

export function resetWallpaperDefaults() {
  const keepCustom = config.hasCustom;
  config = { ...DEFAULT_WALLPAPER_CONFIG, hasCustom: keepCustom };
  applyWallpaperToDOM();
  persistNow();
  toast('已恢复默认背景设置', 'ok');
}

export async function handleWallpaperFileUpload(file) {
  if (!file || uploading) {
    return;
  }
  const typeOk = ALLOWED_MIME_RE.test(file.type || '') || ALLOWED_EXT_RE.test(file.name || '');
  if (!typeOk) {
    toast('仅支持 JPG、PNG 或 WebP 格式的图片', 'err');
    return;
  }
  if (file.size > MAX_UPLOAD_BYTES) {
    toast('图片体积不能超过 10 MB，请压缩后重试', 'err');
    return;
  }

  uploading = true;
  renderCustomSectionUI();
  const gen = getSessionGen();
  try {
    await api.uploadCustomWallpaper(file);
    if (gen !== getSessionGen()) {
      return;
    }
    revokeCustomBlob();
    customBlobUrl = URL.createObjectURL(file);
    config.hasCustom = true;
    config.source = 'custom';
    applyWallpaperToDOM();
    persistNow();
    toast('自定义背景已上传并立即生效', 'ok');
  } catch (e) {
    if (!e?.staleSession) {
      toast('上传背景失败：' + (e?.message || '未知错误'), 'err');
    }
  } finally {
    uploading = false;
    renderCustomSectionUI();
  }
}

export async function removeCustomWallpaperAction() {
  if (uploading) {
    return;
  }
  uploading = true;
  renderCustomSectionUI();
  const gen = getSessionGen();
  try {
    await api.deleteCustomWallpaper();
    if (gen !== getSessionGen()) {
      return;
    }
    revokeCustomBlob();
    config.hasCustom = false;
    if (config.source === 'custom') {
      config.source = 'auto';
    }
    applyWallpaperToDOM();
    persistNow();
    toast('已移除自定义背景图片', 'ok');
  } catch (e) {
    if (!e?.staleSession) {
      toast('移除背景失败：' + (e?.message || '未知错误'), 'err');
    }
  } finally {
    uploading = false;
    renderCustomSectionUI();
  }
}

export function triggerWallpaperFilePick() {
  document.getElementById('wp-file-input')?.click();
}

export function closeWallpaperModal() {
  closeModal('wallpaper-modal');
}

export function initWallpaperControls() {
  if (controlsBound) {
    return;
  }
  controlsBound = true;

  const posGrid = document.getElementById('wp-pos-grid');
  if (posGrid && !posGrid.children.length) {
    posGrid.innerHTML = POS_ANCHORS.map(
      (a) =>
        `<button type="button" class="wp-pos-dot" data-action="wp-set-pos" data-wp-pos="${a.x},${a.y}" title="${a.label}" aria-label="焦点：${a.label}"></button>`,
    ).join('');
  }

  const bindLiveSlider = (id, key, min, max) => {
    const el = document.getElementById(id);
    if (!el) {
      return;
    }
    el.addEventListener('input', () => {
      config[key] = clampInt(el.value, min, max, DEFAULT_WALLPAPER_CONFIG[key]);
      applyWallpaperToDOM();
      schedulePersist();
    });
  };
  bindLiveSlider('wp-opacity', 'opacity', 10, 100);
  bindLiveSlider('wp-blur', 'blur', 0, 24);
  bindLiveSlider('wp-card-alpha', 'cardAlpha', 65, 100);
  bindLiveSlider('wp-scale', 'scale', 100, 150);

  const fileInput = document.getElementById('wp-file-input');
  if (fileInput) {
    fileInput.addEventListener('change', async (ev) => {
      const f = ev.target.files?.[0];
      ev.target.value = '';
      if (f) {
        await handleWallpaperFileUpload(f);
      }
    });
  }

  const drop = document.getElementById('wp-upload-drop');
  if (drop) {
    const isFileDrag = (dt) => Boolean(dt && Array.from(dt.types || []).includes('Files'));
    drop.addEventListener('dragenter', (ev) => {
      if (!isFileDrag(ev.dataTransfer)) {
        return;
      }
      ev.preventDefault();
      drop.classList.add('drag-over');
    });
    drop.addEventListener('dragover', (ev) => {
      if (!isFileDrag(ev.dataTransfer)) {
        return;
      }
      ev.preventDefault();
      if (ev.dataTransfer) {
        ev.dataTransfer.dropEffect = 'copy';
      }
      drop.classList.add('drag-over');
    });
    drop.addEventListener('dragleave', (ev) => {
      if (ev.relatedTarget && drop.contains(ev.relatedTarget)) {
        return;
      }
      drop.classList.remove('drag-over');
    });
    drop.addEventListener('drop', async (ev) => {
      if (!isFileDrag(ev.dataTransfer)) {
        return;
      }
      ev.preventDefault();
      drop.classList.remove('drag-over');
      const f = ev.dataTransfer?.files?.[0];
      if (f) {
        await handleWallpaperFileUpload(f);
      }
    });
  }

  const mq = window.matchMedia?.('(prefers-color-scheme: dark)');
  if (mq && typeof mq.addEventListener === 'function') {
    mq.addEventListener('change', () => {
      syncWallpaperTheme();
    });
  }
}
