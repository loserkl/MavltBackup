/**
 * Built-in HTML5 Canvas Windows Remote Desktop Viewer (Pure-Rust IronRDP over WebSocket).
 * Zero inline JS; strict CSP compliant; supports raw & zlib dirty-rect RGBA frames,
 * mouse/wheel/keyboard PS/2 Set-1 scancodes, Unicode/IME text input, bidirectional CLIPRDR
 * clipboard sync, dynamic MS-RDPEDISP resize, fullscreen, and S2 immediate canvas wipe on lock.
 */

import { api, getSessionGen } from '../api.js';
import { displayName, maskText } from '../privacy.js';
import { state } from '../store.js';
import { downloadBlob } from '../lib/download.js';
import { esc, humanizeError } from '../formatters.js';
import { copyText, toast } from '../ui/modal.js';

const byId = (id) => document.getElementById(id);

// Complete DOM KeyboardEvent.code -> PS/2 Set-1 [extended, scancode] mapping
const DOM_CODE_TO_SCANCODE = {
  Escape: [false, 0x01],
  Digit1: [false, 0x02],
  Digit2: [false, 0x03],
  Digit3: [false, 0x04],
  Digit4: [false, 0x05],
  Digit5: [false, 0x06],
  Digit6: [false, 0x07],
  Digit7: [false, 0x08],
  Digit8: [false, 0x09],
  Digit9: [false, 0x0a],
  Digit0: [false, 0x0b],
  Minus: [false, 0x0c],
  Equal: [false, 0x0d],
  Backspace: [false, 0x0e],
  Tab: [false, 0x0f],
  KeyQ: [false, 0x10],
  KeyW: [false, 0x11],
  KeyE: [false, 0x12],
  KeyR: [false, 0x13],
  KeyT: [false, 0x14],
  KeyY: [false, 0x15],
  KeyU: [false, 0x16],
  KeyI: [false, 0x17],
  KeyO: [false, 0x18],
  KeyP: [false, 0x19],
  BracketLeft: [false, 0x1a],
  BracketRight: [false, 0x1b],
  Enter: [false, 0x1c],
  ControlLeft: [false, 0x1d],
  KeyA: [false, 0x1e],
  KeyS: [false, 0x1f],
  KeyD: [false, 0x20],
  KeyF: [false, 0x21],
  KeyG: [false, 0x22],
  KeyH: [false, 0x23],
  KeyJ: [false, 0x24],
  KeyK: [false, 0x25],
  KeyL: [false, 0x26],
  Semicolon: [false, 0x27],
  Quote: [false, 0x28],
  Backquote: [false, 0x29],
  ShiftLeft: [false, 0x2a],
  Backslash: [false, 0x2b],
  KeyZ: [false, 0x2c],
  KeyX: [false, 0x2d],
  KeyC: [false, 0x2e],
  KeyV: [false, 0x2f],
  KeyB: [false, 0x30],
  KeyN: [false, 0x31],
  KeyM: [false, 0x32],
  Comma: [false, 0x33],
  Period: [false, 0x34],
  Slash: [false, 0x35],
  ShiftRight: [false, 0x36],
  NumpadMultiply: [false, 0x37],
  AltLeft: [false, 0x38],
  Space: [false, 0x39],
  CapsLock: [false, 0x3a],
  F1: [false, 0x3b],
  F2: [false, 0x3c],
  F3: [false, 0x3d],
  F4: [false, 0x3e],
  F5: [false, 0x3f],
  F6: [false, 0x40],
  F7: [false, 0x41],
  F8: [false, 0x42],
  F9: [false, 0x43],
  F10: [false, 0x44],
  NumLock: [false, 0x45],
  ScrollLock: [false, 0x46],
  Numpad7: [false, 0x47],
  Numpad8: [false, 0x48],
  Numpad9: [false, 0x49],
  NumpadSubtract: [false, 0x4a],
  Numpad4: [false, 0x4b],
  Numpad5: [false, 0x4c],
  Numpad6: [false, 0x4d],
  NumpadAdd: [false, 0x4e],
  Numpad1: [false, 0x4f],
  Numpad2: [false, 0x50],
  Numpad3: [false, 0x51],
  Numpad0: [false, 0x52],
  NumpadDecimal: [false, 0x53],
  IntlBackslash: [false, 0x56],
  F11: [false, 0x57],
  F12: [false, 0x58],
  NumpadEnter: [true, 0x1c],
  ControlRight: [true, 0x1d],
  NumpadDivide: [true, 0x35],
  PrintScreen: [true, 0x37],
  AltRight: [true, 0x38],
  Home: [true, 0x47],
  ArrowUp: [true, 0x48],
  PageUp: [true, 0x49],
  ArrowLeft: [true, 0x4b],
  ArrowRight: [true, 0x4d],
  End: [true, 0x4f],
  ArrowDown: [true, 0x50],
  PageDown: [true, 0x51],
  Insert: [true, 0x52],
  Delete: [true, 0x53],
  MetaLeft: [true, 0x5b],
  MetaRight: [true, 0x5c],
  ContextMenu: [true, 0x5d],
};

let activeSession = null;
let listenersBound = false;
const IS_MAC = typeof navigator !== 'undefined' && /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || '');
// macOS Safari & WKWebView (Tauri desktop) pop a native floating "[ 粘贴 ]" bubble at the cursor
// whenever JS calls navigator.clipboard.readText(); avoid passive or click-triggered reads there.
const IS_WEBKIT_CLIPBOARD_PROMPT =
  IS_MAC &&
  (Boolean(typeof window !== 'undefined' && window.__MAVLT_DESKTOP__) ||
    (/AppleWebKit/i.test(navigator.userAgent || '') && !/Chrome|Chromium|Edg/i.test(navigator.userAgent || '')));

function ensurePasteSink() {
  let sink = byId('rdp-paste-sink');
  if (!sink) {
    sink = document.createElement('textarea');
    sink.id = 'rdp-paste-sink';
    sink.setAttribute('aria-hidden', 'true');
    sink.tabIndex = -1;
    sink.style.cssText = 'position:fixed;left:-9999px;top:0;width:1px;height:1px;opacity:0;pointer-events:none;';
    (byId('rdp-viewer-modal') || document.body).appendChild(sink);
  }
  return sink;
}

function isEditableTarget(el) {
  if (!el || typeof el !== 'object') return false;
  const tag = String(el.tagName || '').toUpperCase();
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || Boolean(el.isContentEditable);
}

async function canSilentlyReadClipboard() {
  if (IS_WEBKIT_CLIPBOARD_PROMPT || !navigator.clipboard?.readText) return false;
  if (!navigator.permissions?.query) return false;
  try {
    const status = await navigator.permissions.query({ name: 'clipboard-read' });
    return status?.state === 'granted';
  } catch {
    return false;
  }
}

async function syncLocalClipboardToRemote(sessionRef) {
  if (!sessionRef || activeSession !== sessionRef || !sessionRef.connected) return;
  if (!(await canSilentlyReadClipboard())) return;
  try {
    const text = await navigator.clipboard.readText();
    if (activeSession !== sessionRef || !sessionRef.connected) return;
    if (!text || text === sessionRef.lastSyncedLocalClipboard) return;
    sessionRef.lastSyncedLocalClipboard = text;
    const box = byId('rdp-clip-text');
    if (box && document.activeElement !== box) box.value = text;
    sendCmd({ type: 'clipboard', text });
  } catch {
    // Silent fallback when browser clipboard read permission is not granted yet;
    // native Cmd+V / Ctrl+V paste event still works without permissions.
  }
}

function performClipboardPaste(sessionRef, text) {
  if (!sessionRef || activeSession !== sessionRef || !sessionRef.connected) return;
  const normalized = typeof text === 'string' ? text : '';
  if (normalized) {
    sessionRef.lastSyncedLocalClipboard = normalized;
    const box = byId('rdp-clip-text');
    if (box && document.activeElement !== box) box.value = normalized;
  }
  sendCmd({ type: 'clipboard_paste', text: normalized });
}

async function readClipboardAndPaste(sessionRef) {
  if (!sessionRef || activeSession !== sessionRef || !sessionRef.connected) return;
  let text = '';
  if (navigator.clipboard?.readText) {
    try {
      text = (await navigator.clipboard.readText()) || '';
    } catch {}
  }
  performClipboardPaste(sessionRef, text);
}

function supportsZlibDecompression() {
  try {
    return typeof DecompressionStream === 'function';
  } catch {
    return false;
  }
}

async function inflateZlib(compressedBytes) {
  const ds = new DecompressionStream('deflate');
  const writer = ds.writable.getWriter();
  const writePromise = writer.write(compressedBytes).then(() => writer.close());
  const chunks = [];
  const reader = ds.readable.getReader();
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
  }
  await writePromise;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function clampEvenSize(w, h) {
  const cw = Math.max(640, Math.min(3840, Math.floor(w) & ~1));
  const ch = Math.max(480, Math.min(2160, Math.floor(h) & ~1));
  return [cw, ch];
}

function computeStageSize() {
  const stage = byId('rdp-stage');
  if (!stage) return [1280, 800];
  const rect = stage.getBoundingClientRect();
  if (rect.width < 320 || rect.height < 240) {
    return clampEvenSize(window.innerWidth - 24, window.innerHeight - 72);
  }
  return clampEvenSize(rect.width - 8, rect.height - 8);
}

function setStatus(stateKind, title, metaText = '') {
  const dot = byId('rdp-status-dot');
  const titleEl = byId('rdp-viewer-title');
  const metaEl = byId('rdp-viewer-meta');
  if (dot) {
    dot.className = `rdp-status-dot ${stateKind}`;
  }
  if (titleEl && title !== null) titleEl.textContent = title;
  if (metaEl && metaText !== null) metaEl.textContent = metaText;
}

function showOverlay(html) {
  const ov = byId('rdp-overlay');
  const card = byId('rdp-overlay-card');
  if (!ov || !card) return;
  card.innerHTML = html;
  ov.classList.remove('hidden');
}

function hideOverlay() {
  const ov = byId('rdp-overlay');
  if (ov) ov.classList.add('hidden');
}

function wipeCanvas() {
  const canvas = byId('rdp-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
  }
  canvas.width = 2;
  canvas.height = 2;
}

function sendCmd(obj) {
  if (!activeSession?.ws || activeSession.ws.readyState !== WebSocket.OPEN) return false;
  try {
    activeSession.ws.send(JSON.stringify(obj));
    return true;
  } catch {
    return false;
  }
}

function canvasPointFromEvent(ev) {
  const canvas = byId('rdp-canvas');
  if (!canvas || !canvas.width || !canvas.height) return { x: 0, y: 0 };
  const rect = canvas.getBoundingClientRect();
  if (!rect.width || !rect.height) return { x: 0, y: 0 };
  const x = Math.round(((ev.clientX - rect.left) * canvas.width) / rect.width);
  const y = Math.round(((ev.clientY - rect.top) * canvas.height) / rect.height);
  return {
    x: Math.max(0, Math.min(canvas.width - 1, x)),
    y: Math.max(0, Math.min(canvas.height - 1, y)),
  };
}

function paintBinaryFrame(buf, sessionRef) {
  if (activeSession !== sessionRef || buf.byteLength < 9) return;
  const view = new DataView(buf);
  const kind = view.getUint8(0);
  const x = view.getUint16(1, false);
  const y = view.getUint16(3, false);
  const w = view.getUint16(5, false);
  const h = view.getUint16(7, false);
  if (!w || !h) return;

  const expectedLen = w * h * 4;
  const drawPixels = (rgba) => {
    if (activeSession !== sessionRef) return;
    const canvas = byId('rdp-canvas');
    if (!canvas || !sessionRef.ctx) return;
    if (rgba.byteLength !== expectedLen) return;
    if (x + w > canvas.width || y + h > canvas.height) return;
    try {
      const clamped = rgba instanceof Uint8ClampedArray
        ? rgba
        : new Uint8ClampedArray(rgba.buffer, rgba.byteOffset, rgba.byteLength);
      const imgData = new ImageData(clamped, w, h);
      sessionRef.ctx.putImageData(imgData, x, y);
    } catch {}
  };

  if (kind === 0x01) {
    const raw = new Uint8ClampedArray(buf, 9, Math.min(expectedLen, buf.byteLength - 9));
    sessionRef.decodeChain = sessionRef.decodeChain.then(() => drawPixels(raw));
  } else if (kind === 0x02) {
    const compressed = new Uint8Array(buf, 9);
    sessionRef.decodeChain = sessionRef.decodeChain
      .then(() => inflateZlib(compressed))
      .then((inflated) => drawPixels(inflated))
      .catch(() => {});
  }
}

function handleJsonMessage(msg, sessionRef) {
  if (activeSession !== sessionRef) return;
  switch (msg.type) {
    case 'status': {
      setStatus('connecting', null, msg.message || '正在连接…');
      showOverlay(`
        <div style="display:flex;align-items:center;gap:10px">
          <span class="spin-ring"></span>
          <h3>正在连接 Windows 远程桌面</h3>
        </div>
        <p>${esc(maskText(msg.message || '正在建立加密通道…'))}</p>
        <div class="rdp-overlay-actions">
          <button type="button" class="rdp-btn" data-action="rdp-viewer-close">取消连接</button>
        </div>
      `);
      break;
    }
    case 'ready': {
      const canvas = byId('rdp-canvas');
      sessionRef.width = msg.width || 1280;
      sessionRef.height = msg.height || 800;
      if (canvas) {
        canvas.width = sessionRef.width;
        canvas.height = sessionRef.height;
        sessionRef.ctx = canvas.getContext('2d', { alpha: false });
      }
      sessionRef.connected = true;
      sessionRef.certFingerprint = msg.cert_fingerprint || '';
      const modeText = msg.mode === 'ssh_tunnel' ? 'SSH 加密隧道' : '原生 RDP 直连';
      setStatus('connected', null, `${sessionRef.width}×${sessionRef.height} · ${modeText}`);
      const badge = byId('rdp-shared-badge');
      if (badge) {
        badge.classList.toggle('hidden', !msg.shared_dir);
        badge.textContent = msg.shared_dir ? '已挂载本机目录: MavltBackup' : '';
      }
      const fpBadge = byId('rdp-fp-badge');
      if (fpBadge) {
        if (msg.cert_fingerprint) {
          fpBadge.classList.remove('hidden');
          fpBadge.textContent = 'TLS 已校验';
          fpBadge.title = `RDP TLS 指纹：${msg.cert_fingerprint}`;
        } else if (msg.protocol && /Standard RDP/i.test(msg.protocol)) {
          fpBadge.classList.remove('hidden');
          fpBadge.textContent = 'RDP RC4';
          fpBadge.title = '目标服务器仅启用标准 RDP 安全层（RC4 加密，未启用 TLS）';
        } else {
          fpBadge.classList.add('hidden');
          fpBadge.title = '';
        }
      }
      hideOverlay();
      canvas?.focus({ preventScroll: true });
      // Pre-sync local clipboard only where browsers do not pop an intrusive paste bubble.
      if (!IS_WEBKIT_CLIPBOARD_PROMPT) {
        syncLocalClipboardToRemote(sessionRef);
      }
      break;
    }
    case 'resize': {
      const canvas = byId('rdp-canvas');
      sessionRef.width = msg.width || sessionRef.width;
      sessionRef.height = msg.height || sessionRef.height;
      if (canvas) {
        canvas.width = sessionRef.width;
        canvas.height = sessionRef.height;
        sessionRef.ctx = canvas.getContext('2d', { alpha: false });
      }
      const modeText = sessionRef.mode === 'ssh_tunnel' ? 'SSH 加密隧道' : '原生 RDP 直连';
      setStatus('connected', null, `${sessionRef.width}×${sessionRef.height} · ${modeText}`);
      break;
    }
    case 'clipboard': {
      const txt = String(msg.text || '');
      sessionRef.lastRemoteClipboard = txt;
      sessionRef.lastSyncedLocalClipboard = txt;
      const box = byId('rdp-clip-text');
      if (box) box.value = txt;
      if (txt && navigator.clipboard?.writeText) {
        navigator.clipboard.writeText(txt).catch(() => {});
      }
      toast('已同步 Windows 剪贴板文本', 'ok');
      break;
    }
    case 'cursor': {
      const canvas = byId('rdp-canvas');
      if (canvas) canvas.classList.toggle('cursor-hidden', msg.kind === 'hidden');
      break;
    }
    case 'error':
    case 'closed': {
      const isErr = msg.type === 'error';
      const reason = humanizeError(msg.message || msg.reason || '远程桌面连接已关闭');
      setStatus(isErr ? 'error' : '', null, isErr ? '连接失败' : '已断开');
      sessionRef.connected = false;
      showOverlay(`
        <h3>${isErr ? '远程桌面连接失败' : '远程桌面已断开'}</h3>
        <p>${esc(maskText(reason))}</p>
        <div class="rdp-overlay-actions">
          <button type="button" class="rdp-btn" data-action="rdp-viewer-close">关闭窗口</button>
          <button type="button" class="rdp-btn primary" data-action="rdp-viewer-reconnect">重新连接</button>
        </div>
      `);
      break;
    }
    default:
      break;
  }
}

export function isRdpViewerOpen() {
  const modal = byId('rdp-viewer-modal');
  return Boolean(modal && !modal.classList.contains('hidden'));
}

export function closeRdpViewer(silent = false) {
  if (activeSession) {
    const s = activeSession;
    activeSession = null;
    clearInterval(s.pingTimer);
    clearTimeout(s.resizeTimer);
    clearTimeout(s.pasteFallbackTimer);
    if (s.resizeObserver) {
      try { s.resizeObserver.disconnect(); } catch {}
    }
    if (s.ws) {
      try { s.ws.onclose = null; s.ws.onerror = null; s.ws.onmessage = null; s.ws.close(); } catch {}
    }
  }
  exitAnyFullscreen();
  wipeCanvas();
  setRdpScaleMode('fit', false);
  const clipBox = byId('rdp-clip-text');
  if (clipBox) clipBox.value = '';
  const uniInput = byId('rdp-unicode-input');
  if (uniInput) uniInput.value = '';
  byId('rdp-unicode-drawer')?.classList.add('hidden');
  byId('rdp-clip-drawer')?.classList.add('hidden');
  byId('rdp-combo-menu')?.classList.add('hidden');
  byId('rdp-viewer-modal')?.classList.add('hidden');
  if (!silent) hideOverlay();
}

export async function openRdpViewer(serverId, opts = {}) {
  const srv = state.servers.find((s) => s.id === serverId);
  if (!srv) {
    toast('找不到对应的 Windows 服务器', 'err');
    return;
  }
  ensureListeners();
  closeRdpViewer(true);

  const modal = byId('rdp-viewer-modal');
  if (!modal) return;
  modal.classList.remove('hidden');

  const srvName = displayName(srv);
  setStatus('connecting', srvName, '正在准备安全会话…');
  byId('rdp-shared-badge')?.classList.add('hidden');
  byId('rdp-fp-badge')?.classList.add('hidden');
  byId('rdp-upgrade-ssh-btn')?.classList.toggle('hidden', srv.access_mode !== 'rdp_direct');

  const [initW, initH] = computeStageSize();
  const enableSharedDir = opts.enableSharedDir !== undefined
    ? Boolean(opts.enableSharedDir)
    : Boolean(srv.rdp_shared_dir);
  const transport = opts.transport || 'auto';

  const sessionRef = {
    serverId,
    serverName: srvName,
    gen: getSessionGen(),
    ws: null,
    ctx: null,
    width: initW,
    height: initH,
    mode: transport,
    enableSharedDir,
    connected: false,
    decodeChain: Promise.resolve(),
    pendingMouseMove: null,
    mouseRaf: 0,
    pressedButtons: new Set(),
    pingTimer: null,
    resizeTimer: null,
    pasteFallbackTimer: null,
    resizeObserver: null,
    lastRemoteClipboard: '',
    lastSyncedLocalClipboard: '',
    pasteSeq: 0,
    lastPasteHandledSeq: 0,
  };
  activeSession = sessionRef;

  showOverlay(`
    <div style="display:flex;align-items:center;gap:10px">
      <span class="spin-ring"></span>
      <h3>正在发起 Windows 远程桌面会话</h3>
    </div>
    <p>正在校验授权并获取一次性连接票据…</p>
    <div class="rdp-overlay-actions">
      <button type="button" class="rdp-btn" data-action="rdp-viewer-close">取消</button>
    </div>
  `);

  let ticketRes;
  try {
    ticketRes = await api.createRdpWebSession(serverId, {
      width: initW,
      height: initH,
      enable_shared_dir: enableSharedDir,
      transport,
      inline_rdp_password: opts.inlineRdpPassword || undefined,
    });
  } catch (e) {
    if (activeSession !== sessionRef) return;
    if (e.code === 'rdp_password_required') {
      setStatus('', srvName, '需要 Windows 登录密码');
      showOverlay(`
        <h3>输入 Windows 远程桌面登录密码</h3>
        <p>该主机通过 SSH 私钥管理且未保存 Windows 密码，请输入 <strong>${esc(maskText(srv.rdp_username || srv.ssh.username))}</strong> 的登录密码（仅用于本次连接，不落盘）。</p>
        <input id="rdp-otp-input" class="rdp-pw-input" type="password" autocomplete="off" placeholder="输入 Windows 登录密码" />
        <div class="rdp-overlay-actions">
          <button type="button" class="rdp-btn" data-action="rdp-viewer-close">取消</button>
          <button type="button" class="rdp-btn primary" data-action="rdp-viewer-submit-otp">连接桌面</button>
        </div>
      `);
      setTimeout(() => byId('rdp-otp-input')?.focus(), 30);
      return;
    }
    setStatus('error', srvName, '无法发起会话');
    showOverlay(`
      <h3>无法打开远程桌面</h3>
      <p>${esc(maskText(humanizeError(e.message || '请求失败')))}</p>
      <div class="rdp-overlay-actions">
        <button type="button" class="rdp-btn" data-action="rdp-viewer-close">关闭</button>
        <button type="button" class="rdp-btn primary" data-action="rdp-viewer-reconnect">重试</button>
      </div>
    `);
    return;
  }

  if (activeSession !== sessionRef || getSessionGen() !== sessionRef.gen) return;
  sessionRef.mode = ticketRes.mode || transport;

  const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${wsProto}//${location.host}${ticketRes.ws_path}`;
  const ws = new WebSocket(wsUrl);
  ws.binaryType = 'arraybuffer';
  sessionRef.ws = ws;

  ws.onopen = () => {
    if (activeSession !== sessionRef) { ws.close(); return; }
    sendCmd({ type: 'hello', zlib: supportsZlibDecompression() });
    sessionRef.pingTimer = setInterval(() => {
      sendCmd({ type: 'ping' });
    }, 25000);
  };

  ws.onmessage = (ev) => {
    if (activeSession !== sessionRef) return;
    if (ev.data instanceof ArrayBuffer) {
      paintBinaryFrame(ev.data, sessionRef);
    } else if (typeof ev.data === 'string') {
      try {
        handleJsonMessage(JSON.parse(ev.data), sessionRef);
      } catch {}
    }
  };

  ws.onerror = () => {
    if (activeSession !== sessionRef) return;
    if (!sessionRef.connected) {
      setStatus('error', null, 'WebSocket 连接失败');
      showOverlay(`
        <h3>远程桌面通道连接失败</h3>
        <p>请确认本机 MavltBackup 守护进程正常运行后重试。</p>
        <div class="rdp-overlay-actions">
          <button type="button" class="rdp-btn" data-action="rdp-viewer-close">关闭</button>
          <button type="button" class="rdp-btn primary" data-action="rdp-viewer-reconnect">重新连接</button>
        </div>
      `);
    }
  };

  ws.onclose = () => {
    if (activeSession !== sessionRef) return;
    clearInterval(sessionRef.pingTimer);
    if (sessionRef.connected) {
      sessionRef.connected = false;
      setStatus('', null, '已断开');
      showOverlay(`
        <h3>远程桌面连接已关闭</h3>
        <p>与目标 Windows 服务器的连接已结束。</p>
        <div class="rdp-overlay-actions">
          <button type="button" class="rdp-btn" data-action="rdp-viewer-close">关闭窗口</button>
          <button type="button" class="rdp-btn primary" data-action="rdp-viewer-reconnect">重新连接</button>
        </div>
      `);
    }
  };

  // Auto-adapt resolution cleanly when fullscreen or viewport resizes
  const stage = byId('rdp-stage');
  if (stage && typeof ResizeObserver === 'function') {
    sessionRef.resizeObserver = new ResizeObserver(() => {
      if (activeSession !== sessionRef || !sessionRef.connected) return;
      clearTimeout(sessionRef.resizeTimer);
      sessionRef.resizeTimer = setTimeout(() => {
        if (activeSession !== sessionRef || !sessionRef.connected) return;
        const [nw, nh] = computeStageSize();
        if (Math.abs(nw - sessionRef.width) >= 24 || Math.abs(nh - sessionRef.height) >= 24) {
          sendCmd({ type: 'resize', width: nw, height: nh });
        }
      }, 450);
    });
    sessionRef.resizeObserver.observe(stage);
  }
}

export function reconnectRdpViewer() {
  if (!activeSession) return;
  const { serverId, enableSharedDir, mode } = activeSession;
  openRdpViewer(serverId, { enableSharedDir, transport: mode });
}

export function submitRdpViewerOtp() {
  if (!activeSession) return;
  const pw = byId('rdp-otp-input')?.value || '';
  if (!pw) {
    toast('请输入 Windows 登录密码', 'warn');
    return;
  }
  const { serverId, enableSharedDir, mode } = activeSession;
  openRdpViewer(serverId, { enableSharedDir, transport: mode, inlineRdpPassword: pw });
}

export function sendRdpCombo(keys) {
  byId('rdp-combo-menu')?.classList.add('hidden');
  if (!sendCmd({ type: 'combo', keys })) {
    toast('远程桌面尚未连接', 'warn');
    return;
  }
  byId('rdp-canvas')?.focus({ preventScroll: true });
}

export function toggleRdpComboMenu() {
  byId('rdp-combo-menu')?.classList.toggle('hidden');
}

export function toggleRdpUnicodeDrawer() {
  const drawer = byId('rdp-unicode-drawer');
  if (!drawer) return;
  byId('rdp-clip-drawer')?.classList.add('hidden');
  const open = drawer.classList.toggle('hidden');
  if (!open) {
    setTimeout(() => byId('rdp-unicode-input')?.focus(), 20);
  }
}

export function sendRdpUnicodeInput() {
  const input = byId('rdp-unicode-input');
  if (!input) return;
  const text = input.value;
  if (!text) return;
  if (sendCmd({ type: 'unicode', text })) {
    input.value = '';
    byId('rdp-canvas')?.focus({ preventScroll: true });
  }
}

export function toggleRdpClipboardDrawer() {
  const drawer = byId('rdp-clip-drawer');
  if (!drawer) return;
  byId('rdp-unicode-drawer')?.classList.add('hidden');
  const hidden = drawer.classList.toggle('hidden');
  if (!hidden) {
    setTimeout(() => byId('rdp-clip-text')?.focus(), 20);
  }
}

export function pushRdpClipboardText() {
  const box = byId('rdp-clip-text');
  const text = box?.value || '';
  if (!text) {
    toast('请先输入或粘贴要发送到 Windows 剪贴板的文本', 'warn');
    return;
  }
  if (sendCmd({ type: 'clipboard', text })) {
    if (activeSession) activeSession.lastSyncedLocalClipboard = text;
    toast('已同步到 Windows 剪贴板', 'ok');
    byId('rdp-canvas')?.focus({ preventScroll: true });
  }
}

export function copyRdpRemoteClipboard() {
  const txt = byId('rdp-clip-text')?.value || activeSession?.lastRemoteClipboard || '';
  if (!txt) {
    toast('暂无可复制的剪贴板内容', 'warn');
    return;
  }
  copyText(txt, '已复制到本机剪贴板');
}

export function fitRdpResolution() {
  if (!activeSession?.connected) return;
  setRdpScaleMode('fit', false);
  const [w, h] = computeStageSize();
  sendCmd({ type: 'resize', width: w, height: h });
  sendCmd({ type: 'refresh' });
  toast(`已请求适配分辨率 ${w}×${h}`);
}

let rdpScaleMode = 'fit';

function setRdpScaleMode(mode, notify = false) {
  rdpScaleMode = mode === 'native' ? 'native' : 'fit';
  byId('rdp-stage')?.classList.toggle('scale-native', rdpScaleMode === 'native');
  byId('rdp-canvas')?.classList.toggle('scale-native', rdpScaleMode === 'native');
  const btn = byId('rdp-scale-btn');
  if (btn) {
    btn.textContent = rdpScaleMode === 'native' ? '1:1 原始' : '自适应';
    btn.classList.toggle('primary', rdpScaleMode === 'native');
  }
  if (notify) {
    toast(rdpScaleMode === 'native' ? '已切换为 1:1 原始像素（支持滚动查看清晰细节）' : '已切换为窗口自适应缩放');
  }
}

export function toggleRdpScaleMode() {
  setRdpScaleMode(rdpScaleMode === 'fit' ? 'native' : 'fit', true);
  byId('rdp-canvas')?.focus({ preventScroll: true });
}

export function captureRdpScreenshot() {
  if (!activeSession?.connected) {
    toast('远程桌面尚未连接', 'warn');
    return;
  }
  const canvas = byId('rdp-canvas');
  if (!canvas || canvas.width < 16 || canvas.height < 16) {
    toast('暂无可截取的桌面画面', 'warn');
    return;
  }
  const srv = state.servers.find((s) => s.id === activeSession.serverId);
  const safeBase = maskText(srv?.name || srv?.id || 'windows')
    .replace(/[^a-zA-Z0-9\u4e00-\u9fa5._-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 40) || 'windows';
  const d = new Date();
  const stamp = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}-${String(d.getHours()).padStart(2, '0')}${String(d.getMinutes()).padStart(2, '0')}${String(d.getSeconds()).padStart(2, '0')}`;
  const filename = `rdp-${safeBase}-${stamp}.png`;
  const triggerDataUrlDownload = (url) => {
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    toast(`已保存桌面截图 ${filename}`, 'ok');
  };
  if (typeof canvas.toBlob === 'function') {
    canvas.toBlob((blob) => {
      if (!blob) {
        toast('截图导出失败', 'err');
        return;
      }
      downloadBlob(blob, filename);
      toast(`已保存桌面截图 ${filename}`, 'ok');
    }, 'image/png');
  } else {
    triggerDataUrlDownload(canvas.toDataURL('image/png'));
  }
}

export function refreshRdpScreen() {
  if (!activeSession?.connected) return;
  sendCmd({ type: 'refresh' });
}

function getFullscreenElement() {
  return document.fullscreenElement || document.webkitFullscreenElement || null;
}

function exitAnyFullscreen() {
  if (!getFullscreenElement()) {
    return;
  }
  const exitFn = document.exitFullscreen || document.webkitExitFullscreen;
  if (typeof exitFn === 'function') {
    try {
      const res = exitFn.call(document);
      if (res && typeof res.catch === 'function') {
        res.catch(() => {});
      }
    } catch {}
  }
}

function syncRdpFullscreenBtn() {
  const modal = byId('rdp-viewer-modal');
  const btn = modal?.querySelector('[data-action="rdp-viewer-fullscreen"]');
  if (!btn) {
    return;
  }
  const isFs = Boolean(getFullscreenElement() === modal);
  btn.textContent = isFs ? '退出全屏' : '全屏';
  btn.classList.toggle('active', isFs);
}

let rdpFsBound = false;
export function toggleRdpFullscreen() {
  const modal = byId('rdp-viewer-modal');
  if (!modal) {
    return;
  }
  if (!rdpFsBound) {
    rdpFsBound = true;
    document.addEventListener('fullscreenchange', syncRdpFullscreenBtn);
    document.addEventListener('webkitfullscreenchange', syncRdpFullscreenBtn);
  }
  if (getFullscreenElement()) {
    exitAnyFullscreen();
    return;
  }
  const reqFn = modal.requestFullscreen || modal.webkitRequestFullscreen;
  if (typeof reqFn !== 'function') {
    toast(
      window.__MAVLT_DESKTOP__
        ? '请使用窗口左上角全屏按钮或快捷键切换桌面全屏'
        : '当前浏览器不支持全屏模式',
      'warn',
    );
    return;
  }
  try {
    const res = reqFn.call(modal);
    if (res && typeof res.catch === 'function') {
      res.catch(() => {
        toast(
          window.__MAVLT_DESKTOP__
            ? '请使用窗口左上角全屏按钮或快捷键切换桌面全屏'
            : '当前浏览器不支持全屏模式',
          'warn',
        );
      });
    }
  } catch {
    toast('当前环境暂不支持元素全屏模式', 'warn');
  }
}

export async function pushOpenSshScriptToRdp() {
  if (!activeSession) return;
  const srv = state.servers.find((s) => s.id === activeSession.serverId);
  try {
    const res = await api.generateWindowsSetupScript({
      ssh_port: srv?.ssh?.port || 22,
      username: srv?.rdp_username || srv?.ssh?.username || 'Administrator',
      enable_rdp_tunnel: true,
      set_powershell_default: true,
    });
    const script = res?.script || '';
    if (!script) return;
    const box = byId('rdp-clip-text');
    if (box) box.value = script;
    sendCmd({ type: 'clipboard', text: script });
    toast('配置脚本已同步到 Windows 剪贴板', 'ok');
  } catch (e) {
    toast('生成脚本失败：' + humanizeError(e.message), 'err');
  }
}

function ensureListeners() {
  if (listenersBound) return;
  listenersBound = true;

  const canvas = byId('rdp-canvas');
  if (!canvas) return;

  const cancelPendingMouseMove = (s) => {
    if (!s) return;
    if (s.mouseRaf) {
      cancelAnimationFrame(s.mouseRaf);
      s.mouseRaf = 0;
    }
    s.pendingMouseMove = null;
  };

  const releaseTrackedButtons = (s, pt) => {
    if (!s?.pressedButtons?.size) return;
    const buttons = Array.from(s.pressedButtons);
    s.pressedButtons.clear();
    for (const btn of buttons) {
      sendCmd({ type: 'mouse_up', button: btn, x: pt.x, y: pt.y });
    }
  };

  canvas.addEventListener('contextmenu', (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
  });
  canvas.addEventListener('dragstart', (ev) => ev.preventDefault());
  canvas.addEventListener('selectstart', (ev) => ev.preventDefault());

  canvas.addEventListener('mousemove', (ev) => {
    if (!activeSession?.connected) return;
    const pt = canvasPointFromEvent(ev);
    if (ev.buttons === 0 && activeSession.pressedButtons?.size) {
      cancelPendingMouseMove(activeSession);
      releaseTrackedButtons(activeSession, pt);
    }
    activeSession.pendingMouseMove = pt;
    if (!activeSession.mouseRaf) {
      const s = activeSession;
      s.mouseRaf = requestAnimationFrame(() => {
        s.mouseRaf = 0;
        if (activeSession === s && s.pendingMouseMove) {
          sendCmd({ type: 'mouse_move', x: s.pendingMouseMove.x, y: s.pendingMouseMove.y });
          s.pendingMouseMove = null;
        }
      });
    }
  });

  canvas.addEventListener('mousedown', (ev) => {
    if (!activeSession?.connected) return;
    ev.preventDefault();
    ev.stopPropagation();
    const s = activeSession;
    cancelPendingMouseMove(s);
    canvas.focus({ preventScroll: true });
    byId('rdp-combo-menu')?.classList.add('hidden');
    // Never call navigator.clipboard.readText() on mouse clicks: macOS WKWebView/Safari pops
    // a native "[ 粘贴 ]" bubble at the cursor that intercepts clicks and swallows mouseup.
    const pt = canvasPointFromEvent(ev);
    s.pressedButtons?.add(ev.button);
    sendCmd({ type: 'mouse_down', button: ev.button, x: pt.x, y: pt.y });
  });

  // Listen on window so mouseup is always delivered even when released outside the canvas bounds.
  window.addEventListener('mouseup', (ev) => {
    if (!activeSession?.connected) return;
    const s = activeSession;
    const wasTracked = Boolean(s.pressedButtons?.delete(ev.button));
    if (!wasTracked && ev.target !== canvas) return;
    ev.preventDefault();
    cancelPendingMouseMove(s);
    const pt = canvasPointFromEvent(ev);
    sendCmd({ type: 'mouse_up', button: ev.button, x: pt.x, y: pt.y });
  });

  canvas.addEventListener(
    'wheel',
    (ev) => {
      if (!activeSession?.connected) return;
      ev.preventDefault();
      const pt = canvasPointFromEvent(ev);
      const dy = ev.deltaY ? (ev.deltaY > 0 ? -120 : 120) : 0;
      const dx = ev.deltaX ? (ev.deltaX > 0 ? 120 : -120) : 0;
      if (dx || dy) sendCmd({ type: 'wheel', dx, dy, x: pt.x, y: pt.y });
    },
    { passive: false },
  );

  canvas.addEventListener('keydown', (ev) => {
    if (!activeSession?.connected) return;
    const s = activeSession;

    // On macOS, translate Cmd+C/V/X/A/Z/Y/S/F to Windows Ctrl shortcuts and suppress raw Meta (Win) key
    // so Cmd+V pastes cleanly instead of firing Win+V or popping the Windows Start Menu.
    if (IS_MAC && (ev.code === 'MetaLeft' || ev.code === 'MetaRight')) {
      return;
    }
    if (IS_MAC && ev.metaKey && !ev.ctrlKey && !ev.altKey) {
      if (ev.code === 'KeyV') {
        // Focus an off-screen paste sink synchronously so WKWebView/Safari dispatches a native
        // permission-free DOM `paste` event without popping the macOS "[ 粘贴 ]" bubble.
        const seq = ++s.pasteSeq;
        clearTimeout(s.pasteFallbackTimer);
        if (IS_WEBKIT_CLIPBOARD_PROMPT) {
          const sink = ensurePasteSink();
          sink.value = '';
          sink.focus({ preventScroll: true });
          s.pasteFallbackTimer = setTimeout(() => {
            if (activeSession === s && s.connected) {
              if (s.lastPasteHandledSeq !== seq) {
                sendCmd({ type: 'combo', keys: 'ctrl_v' });
              }
              canvas.focus({ preventScroll: true });
            }
          }, 80);
        } else {
          s.pasteFallbackTimer = setTimeout(() => {
            if (activeSession === s && s.connected && s.lastPasteHandledSeq !== seq) {
              readClipboardAndPaste(s);
            }
          }, 60);
        }
        return;
      }
      const macMap = {
        KeyC: 'ctrl_c',
        KeyX: 'ctrl_x',
        KeyA: 'ctrl_a',
        KeyZ: ev.shiftKey ? 'ctrl_shift_z' : 'ctrl_z',
        KeyY: 'ctrl_y',
        KeyS: 'ctrl_s',
        KeyF: 'ctrl_f',
      };
      const combo = macMap[ev.code];
      if (combo) {
        ev.preventDefault();
        ev.stopPropagation();
        sendCmd({ type: 'combo', keys: combo });
      }
      return;
    }

    // Intercept Ctrl+V so external clipboard text is synced into Windows right before paste executes.
    if (ev.ctrlKey && !ev.metaKey && !ev.altKey && ev.code === 'KeyV') {
      if (IS_MAC) {
        ev.preventDefault();
        ev.stopPropagation();
        if (IS_WEBKIT_CLIPBOARD_PROMPT) {
          sendCmd({ type: 'combo', keys: 'ctrl_v' });
        } else {
          readClipboardAndPaste(s);
        }
      } else {
        const seq = ++s.pasteSeq;
        clearTimeout(s.pasteFallbackTimer);
        s.pasteFallbackTimer = setTimeout(() => {
          if (activeSession === s && s.connected && s.lastPasteHandledSeq !== seq) {
            readClipboardAndPaste(s);
          }
        }, 60);
      }
      return;
    }

    const mapped = DOM_CODE_TO_SCANCODE[ev.code];
    if (!mapped) return;
    ev.preventDefault();
    ev.stopPropagation();
    const [extended, scancode] = mapped;
    sendCmd({ type: 'key', down: true, scancode, extended });
  });

  canvas.addEventListener('keyup', (ev) => {
    if (!activeSession?.connected) return;
    if (IS_MAC && (ev.code === 'MetaLeft' || ev.code === 'MetaRight')) {
      return;
    }
    if ((IS_MAC && ev.metaKey) || (ev.ctrlKey && !ev.metaKey && !ev.altKey && ev.code === 'KeyV')) {
      return;
    }
    const mapped = DOM_CODE_TO_SCANCODE[ev.code];
    if (!mapped) return;
    ev.preventDefault();
    ev.stopPropagation();
    const [extended, scancode] = mapped;
    sendCmd({ type: 'key', down: false, scancode, extended });
  });

  // Native DOM paste event captures external text synchronously without clipboard permission prompts
  document.addEventListener('paste', (ev) => {
    if (!isRdpViewerOpen() || !activeSession?.connected) return;
    const isPasteSink = ev.target?.id === 'rdp-paste-sink';
    if (!isPasteSink && isEditableTarget(ev.target)) return;
    const s = activeSession;
    ev.preventDefault();
    clearTimeout(s.pasteFallbackTimer);
    s.lastPasteHandledSeq = s.pasteSeq;
    const text = ev.clipboardData?.getData('text/plain') || '';
    if (isPasteSink) {
      ev.target.value = '';
      canvas.focus({ preventScroll: true });
    }
    performClipboardPaste(s, text);
  });

  window.addEventListener('focus', () => {
    if (!IS_WEBKIT_CLIPBOARD_PROMPT && isRdpViewerOpen() && activeSession?.connected) {
      syncLocalClipboardToRemote(activeSession);
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (!IS_WEBKIT_CLIPBOARD_PROMPT && !document.hidden && isRdpViewerOpen() && activeSession?.connected) {
      syncLocalClipboardToRemote(activeSession);
    }
  });

  canvas.addEventListener('blur', () => {
    if (activeSession?.connected) {
      cancelPendingMouseMove(activeSession);
      activeSession.pressedButtons?.clear();
      sendCmd({ type: 'release_all' });
    }
  });

  window.addEventListener('blur', () => {
    if (activeSession?.connected) {
      cancelPendingMouseMove(activeSession);
      activeSession.pressedButtons?.clear();
      sendCmd({ type: 'release_all' });
    }
  });

  // Enter key submits quick Unicode input bar
  const uniInput = byId('rdp-unicode-input');
  if (uniInput) {
    uniInput.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && !ev.isComposing) {
        ev.preventDefault();
        sendRdpUnicodeInput();
      }
    });
  }

  // Enter key submits one-time password prompt
  const overlay = byId('rdp-overlay');
  if (overlay) {
    overlay.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && ev.target?.id === 'rdp-otp-input') {
        ev.preventDefault();
        submitRdpViewerOtp();
      }
    });
  }
}

