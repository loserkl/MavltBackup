import { displayName, maskText, patchStableHtml, privateEndpoint, protectLabels, syncPrivateFields } from '../privacy.js';
import { api, hasSessionProof } from '../api.js';
import { state } from '../store.js';
import { downloadTextFile, esc, humanPolicy } from '../formatters.js';
import { parseSshEndpoint } from '../lib/ssh_endpoint.js';
import {
  formatClientDisplayPath,
  isValidClientRemotePath,
  isWindowsOs,
  normalizeClientRemotePath,
  withinClientRoot,
} from '../lib/remote_path.js';
import { syncAllCustomSelects } from '../ui/dropdown.js';
import { copyText, openModal, toast } from '../ui/modal.js';
import { activateViewTab, revealElementInTab, syncStepTabsDone } from '../ui/section_nav.js';
import { detectClientOs, renderInlineSshGuide } from '../ui/ssh_guide.js';

const byId = (id) => document.getElementById(id);
const form = () => byId('server-form');
const capabilities = {
  diagnostics: '诊断与日志', file_write: '写入', file_delete: '删除', remote_exec: '执行', rdp: '安全远程桌面',
};
let wizard = null;
let callbacks = null;
let srvSshGuideOs = detectClientOs();

function findLocalKeyPubContent(keyPath) {
  const clean = String(keyPath || '').trim().replace(/\.pub$/i, '');
  const list = state.localSshKeys || [];
  if (clean) {
    const baseName = clean.split(/[/\\]/).pop();
    const hit = list.find((k) =>
      k.display_path === clean || k.path === clean || (clean.startsWith('~/.ssh/') && k.name === baseName),
    );
    if (hit?.public_key) return hit.public_key;
  }
  return list.find((k) => k.public_key)?.public_key || '';
}

export function setServerSshGuideOs(os) {
  srvSshGuideOs = detectClientOs(os);
  renderServerSshGuide();
}

function renderServerSshGuide() {
  const box = byId('srv-ssh-guide');
  const f = form();
  if (!box || !f) return;
  const keyPath = f.private_key_path?.value?.trim() || '';
  renderInlineSshGuide(box, {
    scope: 'server',
    clientOs: srvSshGuideOs,
    targetOs: f.os?.value || 'linux',
    host: f.ssh_host?.value?.trim() || '',
    port: Number(f.ssh_port?.value) || 22,
    user: f.ssh_username?.value?.trim() || '',
    keyPath,
    purpose: 'ops',
    pubKeyContent: findLocalKeyPubContent(keyPath),
    formEl: f,
  });
}

function showServerPasteHint(html, tone = 'ok') {
  const el = byId('srv-paste-hint');
  if (!el) return;
  if (!html) {
    el.classList.add('hidden');
    patchStableHtml(el, '');
    return;
  }
  el.classList.remove('hidden');
  el.classList.toggle('info', tone === 'info');
  patchStableHtml(el, html);
}

export function switchServerToRdpFromHint() {
  const f = form();
  if (!f) return;
  f.os.value = 'windows';
  f.access_mode.value = 'rdp_direct';
  f.use_jump_host.checked = false;
  if (f.rdp_port) f.rdp_port.value = f.ssh_port?.value || '3389';
  if (f.rdp_port_step1) f.rdp_port_step1.value = f.ssh_port?.value || '3389';
  setServerAuthMethod('password');
  if (f.cap_rdp) f.cap_rdp.checked = true;
  if (!f.ssh_username.value.trim()) f.ssh_username.value = 'Administrator';
  showServerPasteHint('<span>✓ 已切换为 Windows 远程桌面直连（免安装软件），填好密码即可进入桌面。</span>', 'ok');
  syncServerSections(f);
  updateServerSummary();
}

function slugifyServerName(name) {
  const ascii = maskText(name, form())
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 26);
  const base = ascii.length >= 2 ? ascii : 'srv';
  let cand = ascii.length >= 2 ? base : `${base}-${state.servers.length + 1}`;
  let i = state.servers.length + 1;
  while (state.servers.some((x) => x.id === cand)) {
    i += 1;
    cand = `${base}-${i}`;
  }
  return cand;
}

function reportServerStatus(message, tone = '') {
  const el = byId('srv-draft-status');
  if (!el) return;
  el.textContent = maskText(message, form());
  el.dataset.tone = tone;
}

function currentAccessMode(f) {
  if (!isWindowsOs(f?.os?.value)) return 'ssh';
  const raw = f?.access_mode?.value || 'ssh';
  return ['rdp_direct', 'ssh', 'ssh_and_rdp'].includes(raw) ? raw : 'ssh';
}

function parseEndpoint(f, jump) {
  const hostField = jump ? f.jump_host : f.ssh_host;
  const isRdpDirect = !jump && currentAccessMode(f) === 'rdp_direct';
  const portField = jump ? f.jump_port : (isRdpDirect ? (f.rdp_port_step1 || f.rdp_port) : f.ssh_port);
  const userField = jump ? f.jump_username : f.ssh_username;
  const raw = hostField.value.trim();
  if (!raw) return;
  // Deliberately accept only connection coordinates via parseSshEndpoint. Never extract passwords.
  const parsed = parseSshEndpoint(raw);
  if (!parsed) return;
  const parts = [];
  if (parsed.host && parsed.host !== raw) {
    hostField.value = parsed.host;
  }
  if (parsed.username) {
    userField.value = parsed.username;
    parts.push(`账号 ${maskText(parsed.username, f)}`);
  }
  if (parsed.port) {
    portField.value = parsed.port;
    if (isRdpDirect) {
      if (f.rdp_port) f.rdp_port.value = parsed.port;
      if (f.rdp_port_step1) f.rdp_port_step1.value = parsed.port;
    }
    parts.push(`端口 ${parsed.port}`);
  }
  if (!jump && !isRdpDirect && parsed.keyPath) {
    f.private_key_path.value = parsed.keyPath;
    setServerAuthMethod('private_key');
    parts.push('已填入私钥路径');
  }
  if (!jump && parts.length) {
    if (String(parsed.port) === '3389' && !isWindowsOs(f.os?.value)) {
      showServerPasteHint(
        `<span>已识别端口 3389（Windows 远程桌面默认端口）· ${esc(parts.join(' · '))}</span><button type="button" class="btn btn-soft btn-xs" data-action="srv-switch-rdp-hint">一键切为 Windows 远程桌面</button>`,
        'info',
      );
    } else {
      showServerPasteHint(`<span>✓ 已自动拆解连接信息：${esc(parts.join(' · '))}</span>`, 'ok');
    }
  }
}

const SERVER_EDIT_STEPS = ['conn', 'verify', 'perms'];

export function setServerEditTab(tab, opts = {}) {
  const next = SERVER_EDIT_STEPS.includes(tab) ? tab : 'conn';
  state.serverEditTab = next;
  activateViewTab('server-edit', next, opts);
  const idx = SERVER_EDIT_STEPS.indexOf(next);
  const ind = byId('srv-edit-step-ind');
  if (ind) ind.textContent = `第 ${idx + 1} / ${SERVER_EDIT_STEPS.length} 步`;
  const prevBtn = byId('btn-srv-step-prev');
  const nextBtn = byId('btn-srv-step-next');
  if (prevBtn) prevBtn.disabled = idx <= 0;
  if (nextBtn) nextBtn.disabled = idx >= SERVER_EDIT_STEPS.length - 1;
}

export function stepServerEditTab(delta) {
  const curIdx = Math.max(0, SERVER_EDIT_STEPS.indexOf(state.serverEditTab || 'conn'));
  const nextIdx = Math.min(SERVER_EDIT_STEPS.length - 1, Math.max(0, curIdx + Number(delta || 0)));
  setServerEditTab(SERVER_EDIT_STEPS[nextIdx]);
}

function serverFieldError(field, message) {
  if (field) {
    revealElementInTab(field, setServerEditTab, { scroll: false });
  }
  const error = new Error(message);
  error.field = field?._vpTrigger || field;
  throw error;
}

function numberField(field, label) {
  const value = field.valueAsNumber;
  if (!Number.isSafeInteger(value) || !field.validity.valid) {
    const range = field.max ? `${field.min}–${field.max}` : `不小于 ${field.min}`;
    serverFieldError(field, `${label}必须为${range}的整数`);
  }
  return value;
}

function endpoint(f, jump) {
  parseEndpoint(f, jump);
  const field = jump ? f.jump_host : f.ssh_host;
  const host = field.value.trim();
  let valid = host && !/[\s/@\\?#\[\]]/.test(host) && !host.startsWith('-');
  if (valid && host.includes(':')) {
    try { new URL('http://[' + host + ']/'); } catch { valid = false; }
  }
  if (!valid) {
    serverFieldError(field, `请检查${jump ? '跳板机' : '主机'}地址，密码请单独填写`);
  }
  return { host, port: numberField(jump ? f.jump_port : f.ssh_port, '端口') };
}

function syncRdpPortInputs(f, sourceName) {
  if (!f.rdp_port || !f.rdp_port_step1) return;
  if (sourceName === 'rdp_port_step1') {
    f.rdp_port.value = f.rdp_port_step1.value;
  } else {
    f.rdp_port_step1.value = f.rdp_port.value;
  }
}

function syncServerSections(f) {
  const isWin = isWindowsOs(f.os?.value);
  const accessMode = currentAccessMode(f);
  const isRdpDirect = isWin && accessMode === 'rdp_direct';
  const isHybrid = isWin && accessMode === 'ssh_and_rdp';

  for (const b of f.querySelectorAll('#srv-os-seg .sf-btn')) {
    const active = b.dataset.os === (isWin ? 'windows' : 'linux');
    b.classList.toggle('active', active);
    b.setAttribute('aria-pressed', String(active));
  }
  byId('srv-win-mode-box')?.classList.toggle('hidden', !isWin);
  for (const b of f.querySelectorAll('#srv-win-mode-seg .sf-btn')) {
    const active = b.dataset.mode === accessMode;
    b.classList.toggle('active', active);
    b.setAttribute('aria-pressed', String(active));
  }

  byId('srv-win-setup-bar')?.classList.toggle('hidden', !isWin || isRdpDirect);
  const setupDesc = byId('srv-win-setup-desc');
  const setupBtn = byId('srv-win-setup-btn');
  if (setupDesc) {
    setupDesc.textContent = isHybrid
      ? '支持网页桌面与 OpenSSH 定时备份/监控。'
      : '通过 OpenSSH 接入，支持多盘符文件管理与定时备份。';
  }
  if (setupBtn) setupBtn.classList.toggle('hidden', isRdpDirect);

  byId('srv-ssh-port-wrap')?.classList.toggle('hidden', isRdpDirect);
  byId('srv-rdp-port-step1-wrap')?.classList.toggle('hidden', !isRdpDirect && !isHybrid);
  byId('srv-addr-row')?.classList.toggle('has-dual-ports', isHybrid);
  byId('srv-conn-adv')?.classList.toggle('hidden', isRdpDirect);
  byId('srv-jump-section')?.classList.toggle('hidden', isRdpDirect);
  byId('server-timeouts')?.classList.toggle('hidden', isRdpDirect);

  byId('srv-auth-method-wrap')?.classList.toggle('hidden', isRdpDirect);
  byId('srv-rdp-domain-wrap')?.classList.toggle('hidden', !isRdpDirect && !isHybrid);
  byId('srv-rdp-shared-wrap')?.classList.toggle('hidden', !isWin);
  byId('server-target-trust')?.classList.toggle('hidden', isRdpDirect);
  if (isRdpDirect) {
    byId('srv-key-row')?.classList.add('hidden');
    byId('srv-key-hint')?.classList.add('hidden');
    byId('srv-pass-row')?.classList.remove('hidden');
  }
  const passLabel = byId('srv-pass-label');
  if (passLabel) {
    passLabel.textContent = isRdpDirect ? 'Windows 登录密码' : isHybrid ? 'Windows 登录密码（SSH / RDP 共用）' : 'SSH 登录密码';
  }
  if (f.inline_password && !wizard?.original) {
    f.inline_password.placeholder = isRdpDirect ? '输入 Windows 登录密码' : '输入 SSH 登录密码';
  }

  byId('srv-dir-scope-block')?.classList.toggle('hidden', isRdpDirect);
  const testTitle = byId('srv-test-block-title');
  const testSub = byId('srv-test-block-sub');
  if (testTitle) testTitle.innerHTML = `${isRdpDirect ? '连接检测' : '连接检测与目录'} <span class="step-tag opt">选填</span>`;
  if (testSub) {
    testSub.textContent = isRdpDirect
      ? '测试远程桌面端口与账号密码，也可直接保存'
      : '验证连接、核对主机指纹，并可限定文件管理目录范围';
  }

  byId('srv-caps-block')?.classList.toggle('hidden', isRdpDirect);
  byId('srv-rdp-cap-box')?.classList.toggle('hidden', !isWin || isRdpDirect);
  const permsTitle = byId('srv-perms-card-title');
  const permsSub = byId('srv-perms-card-sub');
  if (permsTitle) permsTitle.innerHTML = `${isRdpDirect ? '分组与备注' : '权限与分组'} <span class="step-tag opt">选填</span>`;
  if (permsSub) {
    permsSub.textContent = isRdpDirect
      ? '选填，方便在多台电脑之间快速归类检索'
      : '按需开启运维能力并设置分组标签';
  }

  if (f.ssh_username) {
    f.ssh_username.placeholder = isWin ? 'Administrator 或 mvb-ops' : 'ops 或 ubuntu';
  }
  if (f.default_path) {
    f.default_path.placeholder = isWin ? '如 D:\\Backups 或留空查看磁盘列表' : '打开文件管理时的起始目录';
  }
  if (f.cap_allowed_paths) {
    f.cap_allowed_paths.placeholder = isWin ? '每行一个 Windows 目录，如 D:\\Backups' : '每行一个绝对路径，留空不限制';
  }
  const userChips = byId('srv-user-chips');
  if (userChips) {
    const users = isWin
      ? (isRdpDirect ? ['Administrator', 'admin', 'mvb-ops'] : ['mvb-ops', 'Administrator', 'backup'])
      : ['ops', 'ubuntu', 'admin'];
    const wantKey = users.join(',');
    if (userChips.dataset.osKey !== wantKey) {
      userChips.dataset.osKey = wantKey;
      userChips.innerHTML = users
        .map((u) => `<button type="button" class="qchip" data-action="srv-fill-field" data-field="ssh_username" data-val="${esc(u)}">${esc(u)}</button>`)
        .join('');
    }
  }

  const via = !isRdpDirect && f.use_jump_host.checked;
  byId('server-jump-fields')?.classList.toggle('hidden', !via);
  byId('server-jump-identity')?.classList.toggle('hidden', !via);
  byId('server-time-jump-row')?.classList.toggle('hidden', !via);
  byId('server-jump-key-row')?.classList.toggle('hidden', f.jump_auth_method.value === 'password');
  byId('server-jump-password-row')?.classList.toggle('hidden', f.jump_auth_method.value === 'private_key');
  const times = [f.connect_timeout_secs, f.io_timeout_secs, f.keepalive_interval_secs];
  if (via) times.push(f.jump_connect_timeout_secs);
  const timeSum = byId('server-timeout-summary');
  if (timeSum) timeSum.textContent = times.map((field) => `${field.value || '—'}s`).join(' / ');

  const trustSummary = byId('srv-trust-summary');
  if (trustSummary) {
    const p = f.host_key_policy.value || state.securitySettings.default_host_key_policy;
    trustSummary.textContent = humanPolicy(p);
  }

  for (const box of f.querySelectorAll('[data-trust]')) {
    const jump = box.dataset.trust === 'jump';
    const chosen = (jump ? f.jump_host_key_policy : f.host_key_policy).value;
    const policy = chosen || state.securitySettings.default_host_key_policy;
    const hint = box.querySelector('[data-server-policy]');
    const throughJump = via && !jump;
    const probeBtn = box.querySelector('[data-server-probe]');
    if (probeBtn) probeBtn.textContent = throughJump ? '经跳板查看' : '查看指纹';
    if (hint) {
      hint.classList.toggle('warning', policy !== 'strict');
      hint.textContent = policy === 'accept_any' ? '运维连接需选严格校验或首次信任'
        : policy === 'tofu' ? '未验证时请用严格校验保存'
          : throughJump ? '先核对跳板机指纹与凭据'
            : '首次连接需核对指纹';
    }
  }

  const caps = [f.cap_diagnostics, f.cap_file_write, f.cap_file_delete, f.cap_remote_exec];
  if (isWin && f.cap_rdp) caps.push(f.cap_rdp);
  const count = caps.filter((el) => el?.checked).length;
  const capsSum = byId('server-caps-summary');
  if (capsSum) {
    capsSum.textContent = isRdpDirect
      ? '远程桌面直连'
      : (count ? `已选 ${count} 项额外权限` : '只读 SFTP');
  }
  const scopeEl = byId('srv-scope');
  if (scopeEl) {
    scopeEl.textContent = f.cap_allowed_paths.value.trim()
      ? (isWin ? '仅限所列目录及其子目录' : '仅限所列目录及其子目录')
      : '';
  }
  const notes = [];
  if (f.cap_file_write.checked) notes.push('写入权限允许修改远端文件。');
  if (f.cap_file_delete.checked) notes.push(state.securitySettings.allow_remote_delete ? '删除操作不可恢复，请谨慎开启。' : '全局删除总开关当前已关闭。');
  if (f.cap_remote_exec.checked) notes.push(state.securitySettings.allow_remote_exec ? '脚本将使用登录账号权限执行。' : '全局脚本总开关当前已关闭。');
  const hint = byId('server-permission-hint');
  if (hint) {
    hint.textContent = notes.join(' ');
    hint.classList.toggle('warning', f.cap_file_delete.checked || f.cap_remote_exec.checked);
  }
}

export function setServerOs(os) {
  const f = form();
  if (!f || !f.os) return;
  const next = isWindowsOs(os) ? 'windows' : 'linux';
  f.os.value = next;
  if (next === 'linux') {
    if (f.access_mode) f.access_mode.value = 'ssh';
    if (f.cap_rdp) f.cap_rdp.checked = false;
  } else if (f.access_mode) {
    if (!wizard?.original) {
      f.access_mode.value = 'rdp_direct';
      if (f.cap_rdp) f.cap_rdp.checked = true;
      f.use_jump_host.checked = false;
      setServerAuthMethod('password');
    }
  }
  syncServerSections(f);
  onFieldChange({ target: f.os, type: 'change' });
}

export function setServerAccessMode(mode) {
  const f = form();
  if (!f || !f.access_mode) return;
  const next = ['rdp_direct', 'ssh', 'ssh_and_rdp'].includes(mode) ? mode : 'ssh';
  f.access_mode.value = next;
  if (next === 'rdp_direct') {
    f.use_jump_host.checked = false;
    setServerAuthMethod('password');
    if (f.cap_rdp) f.cap_rdp.checked = true;
  } else if (next === 'ssh_and_rdp') {
    if (f.cap_rdp) f.cap_rdp.checked = true;
  }
  syncServerSections(f);
  onFieldChange({ target: f.access_mode, type: 'change' });
}

export function applyServerQuickPreset(preset) {
  const f = form();
  if (!f || !wizard) return;
  document.querySelectorAll('#srv-quick-presets .qp-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.preset === preset);
  });
  if (preset === 'win_rdp') {
    f.os.value = 'windows';
    f.access_mode.value = 'rdp_direct';
    f.use_jump_host.checked = false;
    if (f.rdp_port) f.rdp_port.value = '3389';
    if (f.rdp_port_step1) f.rdp_port_step1.value = '3389';
    setServerAuthMethod('password');
    if (!f.ssh_username.value.trim()) f.ssh_username.value = 'Administrator';
    applyServerCapabilityPreset('readonly');
    if (f.cap_rdp) f.cap_rdp.checked = true;
  } else if (preset === 'win_hybrid') {
    f.os.value = 'windows';
    f.access_mode.value = 'ssh_and_rdp';
    setServerAuthMethod('password');
    if (!f.ssh_username.value.trim()) f.ssh_username.value = 'Administrator';
    applyServerCapabilityPreset('ops');
    if (f.cap_rdp) f.cap_rdp.checked = true;
  } else if (preset === 'linux_ops') {
    f.os.value = 'linux';
    f.access_mode.value = 'ssh';
    applyServerCapabilityPreset('ops');
  } else if (preset === 'linux_monitor') {
    f.os.value = 'linux';
    f.access_mode.value = 'ssh';
    applyServerCapabilityPreset('monitor');
  }
  syncServerSections(f);
  updateServerSummary();
  f.ssh_host?.focus();
}

function setServerAuthMethod(method) {
  const f = form();
  if (!f || !f.auth_method) return;
  f.auth_method.value = method;
  for (const b of f.querySelectorAll('#srv-auth-seg .sf-btn')) {
    b.classList.toggle('active', b.dataset.auth === method);
    b.setAttribute('aria-pressed', String(b.dataset.auth === method));
  }
  byId('srv-key-row')?.classList.toggle('hidden', method === 'password');
  byId('srv-pass-row')?.classList.toggle('hidden', method === 'private_key');
  byId('srv-key-hint')?.classList.toggle('hidden', method === 'password');
  f.auth_method.dispatchEvent(new Event('input', { bubbles: true }));
  if (method === 'private_key' || method === 'key_then_password') {
    refreshServerLocalKeys();
    renderServerSshGuide();
  }
}

async function refreshServerLocalKeys() {
  try {
    const { keys } = await api.listLocalSshKeys();
    state.localSshKeys = keys || [];
    renderServerDetectedKeys();
    renderServerSshGuide();
  } catch {}
}

function fillServerField(field, val) {
  const f = form();
  if (!f || !f[field]) return;
  f[field].value = val;
  f[field].dispatchEvent(new Event('change', { bubbles: true }));
}

function renderServerDetectedKeys() {
  const row = byId('srv-detected-keys-row');
  if (!row) return;
  const f = form();
  const cur = f.private_key_path.value.trim();
  const host = f.ssh_host.value.trim().toLowerCase();
  const port = f.ssh_port.value;
  const allKeys = state.localSshKeys || [];
  const eligible = allKeys.filter((k) => !k.bound || k.purpose === 'ops');

  const chunks = [];
  if (cur) {
    if (cur.endsWith('.pub')) {
      const stripped = cur.slice(0, -4);
      chunks.push(
        `<span class="key-chip-group"><span class="inline-badge warn">当前为 .pub 公钥</span><button type="button" class="key-chip bind" data-action="srv-select-key" data-path="${esc(stripped)}">切换为对应私钥</button></span>`,
      );
    } else {
      const baseName = cur.split(/[/\\]/).pop();
      const matched = allKeys.find((k) =>
        k.display_path === cur || k.path === cur || (cur.startsWith('~/.ssh/') && k.name === baseName),
      );
      const allowed = !matched?.allowed_hosts?.length
        || !host
        || matched.allowed_hosts.includes(host)
        || matched.allowed_hosts.includes(`${host}:${port}`);
      if (matched?.bound && matched.purpose === 'ops' && allowed) {
        chunks.push('<span class="inline-badge ok">✓ 当前私钥已授权</span>');
      } else if (matched?.bound && matched.purpose === 'ops' && !allowed) {
        chunks.push(
          `<span class="key-chip-group"><span class="inline-badge warn">未覆盖此主机</span><button type="button" class="key-chip bind" data-action="srv-bind-key" data-path="${esc(cur)}">一键授权全部主机</button></span>`,
        );
      } else if (matched?.bound && matched.purpose && matched.purpose !== 'ops') {
        chunks.push(
          `<span class="inline-badge warn">已绑定 ${esc(matched.purpose)} 用途（需独立运维私钥）</span>`,
        );
      } else {
        chunks.push(
          `<span class="key-chip-group"><span class="inline-badge warn">未授权</span><button type="button" class="key-chip bind" data-action="srv-bind-key" data-path="${esc(cur)}">一键授权「${esc(maskText(baseName || '当前私钥'))}」</button></span>`,
        );
      }
    }
  }

  chunks.push('<span class="muted">本机私钥：</span>');
  for (const k of eligible) {
    const active = cur === k.display_path || cur === k.path ? 'active' : '';
    const allowed = !k.allowed_hosts?.length || !host || k.allowed_hosts.includes(host) || k.allowed_hosts.includes(`${host}:${port}`);
    if (k.bound && allowed) {
      chunks.push(`<button type="button" class="key-chip ${active}" data-action="srv-select-key" data-path="${esc(k.display_path)}">${esc(maskText(k.name))} ✓</button>`);
    } else {
      chunks.push(`<span class="key-chip-group"><button type="button" class="key-chip ${active}" data-action="srv-select-key" data-path="${esc(k.display_path)}">${esc(maskText(k.name))}</button><button type="button" class="key-chip bind" data-action="srv-bind-key" data-path="${esc(k.display_path)}">授权</button></span>`);
    }
  }
  chunks.push('<button type="button" class="key-chip" data-action="srv-refresh-keys">刷新</button>');
  row.innerHTML = chunks.join('');
}

function applyServerCapabilityPreset(preset) {
  const f = form();
  if (!f || !wizard) return;
  const isWin = isWindowsOs(f.os?.value);
  const map = {
    readonly: { diagnostics: false, file_write: false, file_delete: false, remote_exec: false, rdp: false },
    monitor: { diagnostics: true, file_write: false, file_delete: false, remote_exec: false, rdp: false },
    ops: { diagnostics: true, file_write: true, file_delete: false, remote_exec: false, rdp: isWin },
    full: { diagnostics: true, file_write: true, file_delete: true, remote_exec: true, rdp: isWin },
  }[preset];
  if (!map) return;
  for (const [k, v] of Object.entries(map)) {
    if (f['cap_' + k]) f['cap_' + k].checked = v;
  }
  onFieldChange({ target: f.cap_diagnostics, type: 'change' });
}

function selectServerDetectedKey(path) {
  fillServerField('private_key_path', path);
  renderServerDetectedKeys();
}

function clearServerFingerprints(f) {
  for (const box of f.querySelectorAll('.server-fingerprint')) {
    box.replaceChildren();
    box.classList.add('hidden');
  }
}

function buildServerPayload(f, mode = 'full') {
  const orig = wizard.original;
  const inline = {};
  const os = isWindowsOs(f.os?.value) ? 'windows' : 'linux';
  const accessMode = currentAccessMode(f);
  const isRdpDirect = isWindowsOs(os) && accessMode === 'rdp_direct';

  if (isRdpDirect) {
    const hostField = f.ssh_host;
    parseEndpoint(f, false);
    const host = hostField.value.trim();
    let valid = host && !/[\s/@\\?#\[\]]/.test(host) && !host.startsWith('-');
    if (valid && host.includes(':')) {
      try { new URL('http://[' + host + ']/'); } catch { valid = false; }
    }
    if (!valid) serverFieldError(hostField, '请输入有效的 Windows 主机 IP 或域名');
    const rdpPort = numberField(f.rdp_port_step1 || f.rdp_port, 'RDP 端口');
    if (f.rdp_port) f.rdp_port.value = String(rdpPort);
    const username = f.ssh_username.value.trim();
    if (!username || /\s/.test(username)) serverFieldError(f.ssh_username, '请输入有效的 Windows 登录账号（如 Administrator）');
    const sameAccount = orig
      && orig.ssh.host.toLowerCase() === host.toLowerCase()
      && (orig.rdp_username || orig.ssh.username) === username;
    const password = f.inline_password.value;
    if (password) inline.inline_password = password;
    const savedPassword = !password && sameAccount && (orig.rdp_password_ref || orig.ssh.password_ref);
    if (!password && !savedPassword) serverFieldError(f.inline_password, '请输入 Windows 登录密码');
    const { name, id } = connection(f);
    const split = (value, saved = []) => saved.join(', ') === value ? saved : value.split(/[,，]/).map((v) => v.trim()).filter(Boolean);
    return {
      id,
      name,
      os: 'windows',
      access_mode: 'rdp_direct',
      config_hash: orig?.config_hash || 'new',
      group: f.group.value.trim() || null,
      tags: split(f.tags.value, orig?.tags),
      notes: f.notes.value.trim() || null,
      default_path: null,
      rdp_port: rdpPort,
      rdp_target_host: null,
      rdp_domain: f.rdp_domain?.value?.trim() || null,
      rdp_username: null,
      rdp_password_ref: null,
      rdp_tls_fingerprint: f.rdp_tls_fingerprint?.value?.trim() || null,
      rdp_shared_dir: f.rdp_shared_dir?.value?.trim() || null,
      ssh: {
        host,
        port: Number(f.ssh_port.value) || 22,
        username,
        auth_method: 'password',
        private_key_path: null,
        password_ref: savedPassword || null,
        passphrase_ref: null,
        host_key_policy: 'strict',
        connect_timeout_secs: numberField(f.connect_timeout_secs, '连接超时（秒）'),
        io_timeout_secs: numberField(f.io_timeout_secs, '读写超时（秒）'),
        keepalive_interval_secs: numberField(f.keepalive_interval_secs, '保活间隔（秒）'),
        jump_host: null,
      },
      ...inline,
      capabilities: {
        allow_diagnostics: false,
        allow_file_write: false,
        allow_file_delete: false,
        allow_remote_exec: false,
        allow_rdp: true,
        allowed_paths: [],
      },
    };
  }

  function makeSsh(jump) {
    const { host, port } = endpoint(f, jump);
    const usernameField = jump ? f.jump_username : f.ssh_username;
    const username = usernameField.value.trim();
    if (!username || /\s/.test(username)) serverFieldError(usernameField, '请输入有效的登录账号');
    if (username.toLowerCase() === 'root' && !state.securitySettings.allow_root_ssh) {
      serverFieldError(usernameField, '已禁止 root 登录，请改用专用账号或在「安全」中放行。');
    }
    const prev = jump ? orig?.ssh.jump_host : orig?.ssh;
    const prefix = jump ? 'jump_' : '';
    const el = (name) => f[prefix + name];
    const auth_method = el('auth_method').value;
    const keyPath = auth_method === 'password' ? null : el('private_key_path').value.trim() || null;
    const sameAccount = prev && prev.host.toLowerCase() === host.toLowerCase() && prev.port === port && prev.username === username;
    const clearPhrase = f.querySelector(`[data-clear-phrase="${jump ? 'jump' : 'target'}"]`)?.getAttribute('aria-pressed') === 'true';
    const password = auth_method !== 'private_key' && el('inline_password').value;
    const phrase = keyPath && el('inline_passphrase').value;
    if (password) inline[prefix + 'inline_password'] = password;
    if (phrase) inline[prefix + 'inline_passphrase'] = phrase;
    const savedPassword = !password && auth_method !== 'private_key' && sameAccount && prev.password_ref;
    const savedPhrase = !phrase && keyPath && !clearPhrase && sameAccount && prev.private_key_path === keyPath && prev.passphrase_ref;
    if (auth_method === 'private_key' && !keyPath) serverFieldError(el('private_key_path'), '请指定私钥文件');
    if (auth_method === 'key_then_password' && !keyPath && el('inline_passphrase').value) {
      serverFieldError(el('private_key_path'), '已填写私钥口令，请指定对应的私钥文件');
    }
    if (auth_method === 'key_then_password' && prev?.password_ref && !sameAccount && !password) {
      serverFieldError(el('inline_password'), '主机、端口或账号已变更，请重新填写备用密码或改用私钥认证');
    }
    if (!password && !savedPassword && !keyPath) serverFieldError(el('inline_password'), '请为当前账号填写登录密码或指定私钥');
    const policy = el('host_key_policy');
    if ((policy.value || state.securitySettings.default_host_key_policy) === 'accept_any') {
      serverFieldError(policy, '请选择严格校验或首次信任');
    }
    return {
      host, port, username, auth_method,
      private_key_path: keyPath,
      password_ref: savedPassword || null,
      passphrase_ref: savedPhrase || null,
      host_key_policy: policy.value || null,
      connect_timeout_secs: numberField(el('connect_timeout_secs'), jump ? '跳板连接超时（秒）' : '目标连接超时（秒）'),
    };
  }
  if (mode === 'probe') {
    if (!f.use_jump_host.checked) throw new Error('请先启用跳板机');
    const { host, port } = endpoint(f, false);
    return {
      id: f.id.value || 'host-key-probe',
      config_hash: orig?.config_hash || 'new',
      name: '主机指纹核对',
      ssh: {
        host, port, username: 'probe', host_key_policy: 'strict',
        connect_timeout_secs: numberField(f.connect_timeout_secs, '目标连接超时（秒）'),
        jump_host: makeSsh(true),
      },
      ...inline,
    };
  }
  const ssh = makeSsh(false);
  ssh.io_timeout_secs = numberField(f.io_timeout_secs, '读写超时（秒）');
  ssh.keepalive_interval_secs = numberField(f.keepalive_interval_secs, '保活间隔（秒）');
  ssh.jump_host = f.use_jump_host.checked ? makeSsh(true) : null;
  const { name, id } = connection(f);
  const split = (value, saved = []) => saved.join(', ') === value ? saved : value.split(/[,，]/).map((v) => v.trim()).filter(Boolean);
  const paths = mode === 'identity' ? [] : allowedPaths(f);
  const rawDefaultPath = mode === 'full' ? f.default_path.value.trim() || paths[0] || null : null;
  const path = rawDefaultPath ? (isWindowsOs(os) && !['.', '~'].includes(rawDefaultPath) ? normalizeClientRemotePath(os, rawDefaultPath) : rawDefaultPath) : null;
  if (rawDefaultPath && (!path || !isValidClientRemotePath(os, rawDefaultPath, { allowRelativeHome: true }))) {
    serverFieldError(f.default_path, isWindowsOs(os) ? '请输入有效的 Windows 绝对路径（如 D:\\Backups）' : '请输入绝对目录，不能包含 ..');
  }
  if (path && paths.length && !['.', '~'].includes(path) && !paths.some((root) => within(path, root, os))) {
    serverFieldError(f.default_path, '默认目录须位于允许目录范围内');
  }
  if (mode === 'full' && wizard.copy && !f.confirm_scope.checked) {
    serverFieldError(f.confirm_scope, '请先核对复制后的目录范围');
  }
  const rdpPortField = accessMode === 'ssh_and_rdp' ? (f.rdp_port_step1 || f.rdp_port) : f.rdp_port;
  const rdpPort = rdpPortField && isWindowsOs(os) ? numberField(rdpPortField, 'RDP 端口') : 3389;
  const rdpTargetHost = isWindowsOs(os) ? (f.rdp_target_host?.value?.trim() || null) : null;
  return {
    id, name, os, access_mode: accessMode, ssh, ...inline,
    config_hash: orig?.config_hash || 'new',
    group: f.group.value.trim() || null,
    tags: split(f.tags.value, orig?.tags),
    notes: f.notes.value.trim() || null,
    default_path: path,
    rdp_port: rdpPort,
    rdp_target_host: rdpTargetHost,
    rdp_domain: isWindowsOs(os) ? (f.rdp_domain?.value?.trim() || null) : null,
    rdp_username: isWindowsOs(os) ? (orig?.rdp_username || null) : null,
    rdp_password_ref: isWindowsOs(os) ? (orig?.rdp_password_ref || null) : null,
    rdp_tls_fingerprint: isWindowsOs(os) ? (f.rdp_tls_fingerprint?.value?.trim() || null) : null,
    rdp_shared_dir: isWindowsOs(os) ? (f.rdp_shared_dir?.value?.trim() || null) : null,
    capabilities: {
      allow_diagnostics: f.cap_diagnostics.checked,
      allow_file_write: f.cap_file_write.checked,
      allow_file_delete: f.cap_file_delete.checked,
      allow_remote_exec: f.cap_remote_exec.checked,
      allow_rdp: isWindowsOs(os) && (accessMode === 'ssh_and_rdp' || Boolean(f.cap_rdp?.checked)),
      allowed_paths: paths,
    },
  };
}

function copyDraft(source) {
  const hop = ({ host, port, username, auth_method, connect_timeout_secs }) =>
    ({ host, port, username, auth_method, connect_timeout_secs, host_key_policy: 'strict' });
  const { ssh } = source;
  return {
    id: slugifyServerName(source.id + '-copy'),
    name: (maskText(source.name) === source.name ? source.name : defaultName()) + ' 副本',
    os: isWindowsOs(source.os) ? 'windows' : 'linux',
    access_mode: source.access_mode || 'ssh',
    rdp_port: source.rdp_port || 3389,
    rdp_target_host: source.rdp_target_host || null,
    rdp_domain: source.rdp_domain || null,
    rdp_shared_dir: source.rdp_shared_dir || null,
    rdp_tls_fingerprint: null,
    config_hash: 'new',
    group: source.group,
    tags: [...(source.tags || [])],
    default_path: source.default_path,
    capabilities: { allowed_paths: [...(source.capabilities?.allowed_paths || [])] },
    ssh: {
      ...hop(ssh),
      io_timeout_secs: ssh.io_timeout_secs,
      keepalive_interval_secs: ssh.keepalive_interval_secs,
      jump_host: ssh.jump_host ? hop(ssh.jump_host) : null,
    },
  };
}

function defaultName() {
  let n = state.servers.length + 1;
  while (state.servers.some((server) => server.name === '服务器 ' + n)) n++;
  return '服务器 ' + n;
}

function connection(f) {
  if (currentAccessMode(f) === 'rdp_direct') {
    parseEndpoint(f, false);
    const host = f.ssh_host.value.trim();
    if (!host || /[\s/@\\?#\[\]]/.test(host) || host.startsWith('-')) {
      serverFieldError(f.ssh_host, '请输入有效的 Windows 主机地址（IP 或域名）');
    }
    numberField(f.rdp_port_step1 || f.rdp_port, 'RDP 端口');
  } else {
    endpoint(f, false);
    if (f.use_jump_host.checked) {
      endpoint(f, true);
      numberField(f.jump_connect_timeout_secs, '跳板连接超时');
    }
    numberField(f.connect_timeout_secs, '目标连接超时');
    numberField(f.io_timeout_secs, '读写超时');
    numberField(f.keepalive_interval_secs, '保活间隔');
  }
  const name = f.name.value.trim() || defaultName();
  const id = wizard.original?.id || f.id.value.trim() || slugifyServerName(name);
  if (!/^[a-zA-Z0-9_-]+$/.test(id)) serverFieldError(f.id, '编号仅支持字母、数字、- 和 _');
  if (!wizard.original && state.servers.some((s) => s.id === id)) serverFieldError(f.id, '编号已占用，请换一个编号');
  f.id.value = id;
  return { name, id };
}

function within(path, root, os = form()?.os?.value || 'linux') {
  return withinClientRoot(os, path, root);
}

function allowedPaths(f) {
  const os = isWindowsOs(f.os?.value) ? 'windows' : 'linux';
  const rawPaths = f.cap_allowed_paths.value.split('\n').map((p) => p.trim()).filter(Boolean);
  const normalized = [];
  for (const p of rawPaths) {
    const norm = normalizeClientRemotePath(os, p);
    if (!norm || norm === '.' || norm === '~') {
      serverFieldError(
        f.cap_allowed_paths,
        isWindowsOs(os)
          ? 'Windows 限定目录须使用绝对路径（如 D:\\Backups）'
          : '限定目录须使用绝对路径，不能包含 ..',
      );
    }
    normalized.push(norm);
  }
  const roots = wizard.copy?.capabilities.allowed_paths;
  if (roots?.length && (!normalized.length || normalized.some((p) => !roots.some((r) => within(p, r, os))))) {
    serverFieldError(f.cap_allowed_paths, '复制时请保留或收紧原目录范围');
  }
  return [...new Set(normalized)];
}

function clearApproval() {
  clearTimeout(wizard?.approval?.timer);
  if (wizard) wizard.approval = null;
  const hint = byId('srv-approval-hint');
  if (hint) hint.textContent = '';
}

function showApproval() {
  const hint = byId('srv-approval-hint');
  if (!hint || !wizard) return;
  const valid = Boolean(wizard.approval && Date.now() < wizard.approval.until);
  hint.dataset.approved = String(valid);
  hint.textContent = valid
    ? '已通过指纹核对，可直接保存。'
    : hasSessionProof()
      ? '本次登录已验证，保存无需重复输密码。'
      : '首次保存服务器将提示输入工作台管理密码确认。';
}

export function resetServerDraft() {
  clearApproval();
  cancelRequest();
  wizard = null;
  const f = form();
  if (!f) return;
  f.reset();
  if (f.rdp_tls_fingerprint) f.rdp_tls_fingerprint.value = '';
  if (f.rdp_shared_dir) f.rdp_shared_dir.value = '';
  if (f.rdp_domain) f.rdp_domain.value = '';
  for (const id of ['srv-next', 'srv-top-save']) {
    const b = byId(id);
    if (b) b.disabled = false;
  }
  for (const input of f.querySelectorAll('input[name*="inline_"]')) {
    input.type = 'password';
    input.value = '';
  }
  for (const eye of f.querySelectorAll('.pw-eye')) {
    eye.classList.remove('showing');
    eye.title = '显示密码';
    eye.setAttribute('aria-label', eye.title);
  }
  clearServerFingerprints(f);
  showServerPasteHint('');
  patchStableHtml(byId('srv-readiness-bar'), '');
  for (const id of ['srv-preview', 'srv-steps',
    'srv-dir-summary', 'srv-meta-summary', 'srv-jump-title', 'srv-duplicate', 'srv-detected-keys-row', 'srv-id-preview']) {
    byId(id)?.replaceChildren();
  }
  reportServerStatus('');
}

export function openServerModal(serverId = null, copy = false, initialPage = 1) {
  const source = state.servers.find((s) => s.id === serverId && s.source === 'managed');
  if ((serverId || copy) && !source) { toast('找不到该服务器，请刷新列表', 'err'); return; }
  resetServerDraft();
  const f = form();
  if (!f) return;
  const existing = copy ? copyDraft(source) : source;
  const current = wizard = {
    credentialScopes: new Map(),
    original: copy ? null : source,
    copy: copy ? existing : null,
    manualId: Boolean(existing),
    trustVersion: 0,
    request: null,
    known: [],
    result: null,
    verified: {},
  };
  const heading = copy ? '复制服务器' : source ? `编辑 · ${displayName(source)}` : '添加服务器';
  const titleEl = byId('server-modal-title');
  if (titleEl) titleEl.textContent = heading;
  byId('srv-quick-presets')?.classList.toggle('hidden', Boolean(source && !copy));
  document.querySelectorAll('#srv-quick-presets .qp-btn').forEach((b) => b.classList.remove('active'));
  byId('srv-copy-hint')?.classList.toggle('hidden', !copy);
  byId('srv-confirm-scope')?.classList.toggle('hidden', !copy);
  f.id.readOnly = Boolean(current.original);
  f.querySelectorAll('details.set-card').forEach((d) => { d.open = true; });
  f.querySelectorAll('details.adv-sub').forEach((d) => { d.open = false; });

  for (const field of ['id', 'name', 'group', 'default_path', 'notes']) {
    if (f[field]) f[field].value = existing?.[field] || '';
  }
  if (f.os) f.os.value = isWindowsOs(existing?.os) ? 'windows' : 'linux';
  if (f.access_mode) f.access_mode.value = isWindowsOs(existing?.os) ? (existing?.access_mode || 'ssh') : 'ssh';
  if (f.rdp_port) f.rdp_port.value = existing?.rdp_port ?? 3389;
  if (f.rdp_port_step1) f.rdp_port_step1.value = existing?.rdp_port ?? 3389;
  if (f.rdp_target_host) f.rdp_target_host.value = existing?.rdp_target_host || '';
  if (f.rdp_domain) f.rdp_domain.value = existing?.rdp_domain || '';
  if (f.rdp_shared_dir) f.rdp_shared_dir.value = existing?.rdp_shared_dir || '';
  if (f.rdp_tls_fingerprint) f.rdp_tls_fingerprint.value = existing?.rdp_tls_fingerprint || '';
  f.tags.value = (existing?.tags || []).join(', ');
  f.use_jump_host.checked = Boolean(existing?.ssh.jump_host);
  if (f.use_jump_host.checked) {
    const adv = byId('srv-conn-adv');
    if (adv) adv.open = true;
  }

  for (const jump of [false, true]) {
    const ssh = jump ? existing?.ssh.jump_host : existing?.ssh;
    const prefix = jump ? 'jump_' : '';
    const addr = jump ? 'jump_' : 'ssh_';
    f[addr + 'host'].value = ssh?.host || '';
    f[addr + 'port'].value = ssh?.port ?? 22;
    f[addr + 'username'].value = ssh?.username || '';
    f[prefix + 'private_key_path'].value = ssh?.private_key_path || '';
    f[prefix + 'host_key_policy'].value = !ssh || ssh.host_key_policy === 'accept_any' ? 'strict' : ssh.host_key_policy || '';
    f[prefix + 'connect_timeout_secs'].value = ssh?.connect_timeout_secs ?? 20;
    const hasSavedPass = jump ? Boolean(ssh?.password_ref) : Boolean(ssh?.password_ref || existing?.rdp_password_ref);
    f[prefix + 'inline_password'].placeholder = hasSavedPass
      ? '留空沿用原密码'
      : (isWindowsOs(existing?.os) && existing?.access_mode === 'rdp_direct' ? '输入 Windows 登录密码' : '输入 SSH 登录密码');
    f[prefix + 'inline_passphrase'].placeholder = ssh?.passphrase_ref ? '留空沿用原口令' : '无口令留空';
    const clear = f.querySelector(`[data-clear-phrase="${jump ? 'jump' : 'target'}"]`);
    if (clear) {
      clear.classList.toggle('hidden', !ssh?.passphrase_ref);
      clear.setAttribute('aria-pressed', 'false');
      clear.textContent = '不再使用已存口令';
    }
  }
  f.io_timeout_secs.value = existing?.ssh.io_timeout_secs ?? 60;
  f.keepalive_interval_secs.value = existing?.ssh.keepalive_interval_secs ?? 15;
  f.jump_auth_method.value = existing?.ssh.jump_host?.auth_method || 'password';
  setServerAuthMethod(existing?.ssh.auth_method || 'password');
  for (const key of Object.keys(capabilities)) {
    if (f['cap_' + key]) f['cap_' + key].checked = Boolean(existing?.capabilities?.['allow_' + key]);
  }
  f.cap_allowed_paths.value = (existing?.capabilities?.allowed_paths || []).join('\n');

  syncAllCustomSelects(f);
  syncServerSections(f);

  // Keep all top-level step cards open inside their tabs; auto-expand inner advanced details when values exist
  const cardVerify = byId('srv-card-verify');
  const cardPerms = byId('srv-card-perms');
  if (cardVerify) cardVerify.open = true;
  if (cardPerms) cardPerms.open = true;
  const dirAdv = byId('srv-dir-adv');
  if (dirAdv) dirAdv.open = Boolean(copy || existing?.default_path || existing?.capabilities?.allowed_paths?.length);
  const metaAdv = byId('srv-meta-adv');
  if (metaAdv) metaAdv.open = Boolean(existing?.group || existing?.tags?.length || existing?.notes);

  showDuplicate(f);
  renderVerification();
  updateServerSummary();
  renderServerSshGuide();
  syncPrivateFields(f);

  callbacks?.onOpen?.(heading);

  if (initialPage === 4) {
    setServerEditTab('perms', { scrollTop: true });
  } else {
    setServerEditTab('conn', { scrollTop: true });
    requestAnimationFrame(() => {
      f.ssh_host?.focus({ preventScroll: true });
    });
  }

  if (currentAccessMode(f) !== 'rdp_direct') refreshTrust();
  api.listLocalSshKeys().then(({ keys }) => {
    if (wizard !== current) return;
    state.localSshKeys = keys || [];
    renderServerDetectedKeys();
  }).catch(() => {});
}

export function exitServerEditor() {
  if (wizard?.request?.commit) return;
  resetServerDraft();
  callbacks?.onExit?.();
}

export function jumpToServerStep(cardId) {
  revealElementInTab(cardId, setServerEditTab, { scroll: true, block: 'start' });
}

export function focusServerField(fieldName) {
  const f = form();
  const el = f?.elements?.namedItem(fieldName);
  if (!el) return;
  revealElementInTab(el, setServerEditTab, { scroll: true, block: 'center' });
  setTimeout(() => el.focus(), 60);
}

function showDuplicate(f) {
  const base = f.name.value.trim() || (f.ssh_host.value.trim() ? defaultName() : '');
  if (!wizard.manualId) f.id.value = base ? slugifyServerName(base) : '';
  const idPrev = byId('srv-id-preview');
  if (idPrev) idPrev.textContent = maskText(f.id.value) || '自动生成';
  protectLabels(f);
  const isRdpDirect = currentAccessMode(f) === 'rdp_direct';
  const curHost = f.ssh_host.value.trim().toLowerCase();
  const curPort = isRdpDirect ? Number(f.rdp_port_step1?.value || f.rdp_port?.value || 3389) : Number(f.ssh_port.value);
  const other = curHost
    ? state.servers.filter((s) => s.id !== wizard.original?.id
        && s.ssh.host.toLowerCase() === curHost
        && (isRdpDirect ? (s.rdp_port || 3389) === curPort : s.ssh.port === curPort))
    : [];
  const el = byId('srv-duplicate');
  if (el) {
    el.classList.toggle('hidden', !other.length);
    el.textContent = other.length ? `相同地址已有 ${other.map(displayName).join('、')}，可为不同账号继续添加。` : '';
  }
}

function showError(error) {
  if (error.staleSession || error.name === 'AbortError' || !wizard) return;
  const field = error.field;
  if (field) {
    field.classList.add('field-error');
    const clearErr = () => {
      field.classList.remove('field-error');
      field.removeEventListener('input', clearErr);
      field.removeEventListener('change', clearErr);
    };
    field.addEventListener('input', clearErr);
    field.addEventListener('change', clearErr);
    field.scrollIntoView({ behavior: 'smooth', block: 'center' });
    setTimeout(() => field.focus(), 50);
  }
  reportServerStatus(error.message || '操作未完成', 'err');
  toast(error.message || '请检查表单输入', 'err');
}

function setBusyButtons(busy, commit = false) {
  byId('srv-stop')?.classList.toggle('hidden', !busy || commit);
  byId('srv-top-stop')?.classList.toggle('hidden', !busy || commit);
  for (const id of ['srv-next', 'srv-top-save']) {
    const b = byId(id);
    if (b) {
      b.disabled = busy;
      b.classList.toggle('is-loading', busy && commit);
    }
  }
  for (const id of ['srv-test', 'srv-top-test']) {
    const b = byId(id);
    if (b) b.disabled = busy;
  }
}

function cancelRequest() {
  const req = wizard?.request;
  if (!req) return;
  wizard.request = null;
  req.controller.abort();
  req.button?.classList.remove('is-loading');
  setBusyButtons(false, false);
  const f = form();
  if (f) f.inert = false;
}

async function runRequest(button, task, commit = false) {
  if (!wizard || wizard.request) return;
  const req = wizard.request = { button, controller: new AbortController(), commit };
  const current = () => wizard?.request === req;
  button?.classList.add('is-loading');
  setBusyButtons(true, commit);
  const f = form();
  if (f && commit) f.inert = true;
  try {
    await task({ signal: req.controller.signal }, current);
  } catch (e) {
    if (!current()) return;
    cancelRequest();
    if (e.code === 'config_conflict') {
      exitServerEditor();
      toast('配置版本冲突，请刷新后重新编辑。', 'err');
      await callbacks?.reload?.().catch(() => {});
    } else {
      showError(e);
    }
  } finally {
    if (current()) cancelRequest();
  }
}

function knownKey(jump) {
  const f = form();
  const host = (jump ? f.jump_host : f.ssh_host).value;
  const port = Number((jump ? f.jump_port : f.ssh_port).value);
  return wizard.known.find((key) => key.host === host && key.port === port);
}

async function refreshTrust() {
  const draft = wizard;
  if (!draft) return;
  const version = ++draft.trustVersion;
  const known = await api.listHostKeys({ background: true }).catch(() => []);
  if (wizard !== draft || version !== draft.trustVersion) return;
  draft.known = known;
  for (const box of form().querySelectorAll('[data-trust]')) {
    const key = knownKey(box.dataset.trust === 'jump');
    const output = box.querySelector('.server-fingerprint');
    if (!key || !output || !output.classList.contains('hidden')) continue;
    output.textContent = `本机已记录 · ${key.key_type}\n${key.fingerprint_sha256}`;
    output.classList.remove('hidden');
  }
}

function probeServerKey(btn) {
  const f = form();
  const box = btn.closest('[data-trust]');
  const jump = box.dataset.trust === 'jump';
  const via = () => !jump && f.use_jump_host.checked ? buildServerPayload(f, 'probe') : null;
  const output = box.querySelector('.server-fingerprint');
  runRequest(btn, async (opts, current) => {
    const { host, port } = endpoint(f, jump);
    output.replaceChildren();
    output.classList.add('hidden');
    reportServerStatus('正在读取主机公钥…');
    const info = await api.probeHostKey(host, port, via(), opts);
    if (!current()) return;
    const saved = knownKey(jump);
    output.classList.remove('hidden');
    output.innerHTML = `${jump ? '跳板机' : '目标'} · ${privateEndpoint(info)} · ${esc(info.key_type)}\n${esc(info.fingerprint_sha256)}`;
    if (saved) {
      const match = saved.fingerprint_sha256 === info.fingerprint_sha256;
      reportServerStatus(match ? '与本机记录一致。' : '指纹发生变化，已停止，请联系管理员核查。', match ? 'ok' : 'err');
      output.scrollIntoView({ block: 'nearest' });
      return;
    }
    offerTrust(output, info, jump, false);
    reportServerStatus('核对无误后点击「确认信任」。');
    output.scrollIntoView({ block: 'nearest' });
  });
}

function offerTrust(box, info, jump, retest) {
  const confirm = document.createElement('button');
  confirm.type = 'button';
  confirm.className = 'btn btn-soft btn-sm';
  confirm.textContent = retest ? '确认信任并继续检测' : '确认信任';
  confirm.addEventListener('click', async () => {
    const draft = wizard;
    let trusted = false;
    await runRequest(confirm, async (options, active) => {
      const f = form();
      const { host, port } = endpoint(f, jump);
      if (host !== info.host || port !== info.port) throw new Error('地址已变化，请重新检测');
      const via = !jump && f.use_jump_host.checked ? buildServerPayload(f, 'probe') : null;
      let approve;
      if (!jump && !draft.original && (!draft.copy || f.confirm_scope.checked)) {
        try { approve = buildServerPayload(f); } catch (error) {
          if (!error.field) throw error;
        }
      }
      const result = await api.trustHostKey(host, port, info.fingerprint_sha256, via, options, approve);
      if (!active()) return;
      clearApproval();
      if (approve && result.save_step_up_token && result.save_expires_in_secs > 0) {
        const ttl = result.save_expires_in_secs * 1000;
        const timer = setTimeout(() => {
          if (wizard !== draft) return;
          clearApproval();
          showApproval();
        }, ttl);
        draft.approval = { token: result.save_step_up_token, until: Date.now() + ttl, timer };
      }
      draft.trustVersion++;
      draft.known.push(info);
      trusted = true;
      confirm.remove();
      clearTest();
      showApproval();
      reportServerStatus('主机指纹已信任。', 'ok');
    }, true);
    if (trusted && retest && wizard === draft && !document.hidden) testDraft();
  });
  box.append(confirm);
}

function renderVerification() {
  if (!wizard) return;
  const result = wizard.result;
  const isRdpDirect = currentAccessMode(form()) === 'rdp_direct';
  const testBtn = byId('srv-test');
  if (testBtn) testBtn.textContent = result ? '重新检测' : '测试连接';
  const ver = byId('srv-verification');
  if (ver) {
    ver.textContent = result?.ok
      ? `✓ ${result.time} 检测通过`
      : isRdpDirect
        ? '可测试端口与登录密码并自动固定指纹，也可直接保存'
        : '可先测试连接与核对指纹，也可直接保存';
  }
}

function clearTest() {
  if (!wizard) return;
  wizard.result = null;
  byId('srv-steps')?.replaceChildren();
  byId('srv-preview')?.replaceChildren();
  const prevPath = byId('srv-preview-path');
  if (prevPath) prevPath.value = '';
  renderVerification();
}

export function runServerDraftTest() {
  setServerEditTab('verify');
  const card = byId('srv-card-verify');
  if (card && card.tagName === 'DETAILS') card.open = true;
  testDraft();
}

export function stopServerDraftRequest() {
  cancelRequest();
  reportServerStatus('已停止本次检测。');
}

export function submitServerForm() {
  const f = form();
  if (f) f.requestSubmit();
}

function testDraft() {
  const f = form();
  if (!f || !wizard) return;
  if (currentAccessMode(f) === 'rdp_direct') {
    runRequest(byId('srv-test'), async (opts, current) => {
      const draft = buildServerPayload(f);
      clearTest();
      reportServerStatus('正在连接 Windows 远程桌面并验证账号密码…');
      const res = await api.testServerRdpDraft(draft, opts);
      if (!current()) return;
      wizard.result = { ok: true, time: new Date().toLocaleTimeString('zh-CN', { hour12: false }), rdp: res };
      const fp = res.certificate?.fingerprint_sha256 || '';
      if (fp && f.rdp_tls_fingerprint) f.rdp_tls_fingerprint.value = fp;
      byId('srv-steps').innerHTML = `
        <div class="wizard-result" data-result="success">
          <span>远程桌面网络连通</span><b>通过</b>
          <span class="num">${esc(res.latency_ms)} ms</span>
        </div>
        <div class="wizard-result" data-result="${res.fingerprint_changed ? 'pending_confirm' : 'success'}">
          <span>安全连接校验${res.fingerprint_changed ? '（证书已变更，保存将更新）' : ''}</span>
          <b>${res.fingerprint_changed ? '已变更' : '通过'}</b>
          <span class="num">${esc(res.negotiated_protocol || 'NLA')}</span>
          ${fp ? `<code>${esc(fp)}</code>` : ''}
        </div>
        <div class="wizard-result" data-result="success">
          <span>Windows 账号密码验证</span><b>通过</b>
          <span class="num">${esc(res.desktop_width)}×${esc(res.desktop_height)}</span>
        </div>`;
      renderVerification();
      updateServerSummary();
      reportServerStatus(`连接通过（${res.latency_ms} ms），可直接点击保存。`, 'ok');
      toast('远程桌面连接与密码校验通过', 'ok');
    });
    return;
  }

  runRequest(byId('srv-test'), async (opts, current) => {
    const draft = buildServerPayload(form());
    clearTest();
    reportServerStatus('正在检测 SSH 连接与身份…');
    let outcome;
    try {
      outcome = await api.testServerDraft(draft, opts);
    } catch (e) {
      if (!e.payload?.steps || e.code === 'config_conflict') throw e;
      outcome = e.payload;
    }
    if (!current()) return;
    wizard.result = { ok: outcome.ok, time: new Date().toLocaleTimeString('zh-CN', { hour12: false }) };
    const labels = { success: '通过', failed: '失败', pending_confirm: '待确认', skipped: '跳过', not_run: '未执行' };
    byId('srv-steps').innerHTML = (outcome.steps || []).map((step) => {
      const measured = !['skipped', 'not_run'].includes(step.status);
      const key = step.host_key || (step.status === 'pending_confirm' && outcome.untrusted_host_key);
      const hop = step.stage.startsWith('jump_') ? 'jump' : 'target';
      if (step.stage.endsWith('_host_key')) wizard.verified[hop] = labels[step.status];
      return `<div class="wizard-result" data-result="${esc(step.status)}">
        <span>${esc(maskText(step.label))}</span><b>${esc(labels[step.status])}</b>
        <span class="num">${measured ? esc(step.duration_ms) + ' ms' : '—'}</span>
        ${key ? `<code>${privateEndpoint(key)} · ${esc(key.key_type)} · ${esc(key.fingerprint_sha256)}</code>` : ''}
        ${step.suggestion ? `<small>${esc(maskText(step.suggestion, form()))}</small>` : ''}
      </div>`;
    }).join('');
    if (outcome.pending_confirm && outcome.untrusted_host_key && ['target', 'jump'].includes(outcome.untrusted_role)) {
      const row = byId('srv-steps').querySelector('[data-result="pending_confirm"]');
      if (row) offerTrust(row, outcome.untrusted_host_key, outcome.untrusted_role === 'jump', true);
    }
    if (!outcome.ok && /尚未获本机授权|bind-key|私钥主机隔离/.test(String(outcome.error || ''))) {
      const curKey = form().private_key_path.value.trim().replace(/\.pub$/, '');
      const failedRow = byId('srv-steps').querySelector('[data-result="failed"]');
      const draftRef = wizard;
      if (curKey && failedRow) {
        const bindBtn = document.createElement('button');
        bindBtn.type = 'button';
        bindBtn.className = 'btn btn-soft btn-xs';
        bindBtn.textContent = '一键授权当前私钥并重试';
        bindBtn.addEventListener('click', async () => {
          let bound = false;
          await runRequest(bindBtn, async (_opts2, cur2) => {
            reportServerStatus('正在授权本机私钥…');
            const res = await api.bindLocalSshKey(curKey, 'ops', []);
            const { keys } = await api.listLocalSshKeys();
            if (!cur2()) return;
            state.localSshKeys = keys || [];
            selectServerDetectedKey(res?.display_path || curKey);
            bound = true;
            toast('已授权私钥，正在重新检测…', 'ok');
          }, true);
          if (bound && wizard === draftRef && !document.hidden) testDraft();
        });
        failedRow.append(bindBtn);
      }
    }
    renderVerification();
    updateServerSummary();
    let statusMsg = outcome.ok ? `连接成功 · ${outcome.latency_ms} ms`
      : outcome.pending_confirm ? '请核对指纹确认后继续'
        : outcome.error || '请按提示修正后重试';
    if (outcome.ok && outcome.detected_os && outcome.detected_os !== (form().os?.value || 'linux')) {
      statusMsg += ` · 检测到目标为 ${outcome.detected_os === 'windows' ? 'Windows' : 'Linux'}，建议切到对应系统`;
    }
    reportServerStatus(statusMsg, outcome.ok ? 'ok' : outcome.pending_confirm ? '' : 'err');
    if (outcome.ok) toast(`连接成功（${outcome.latency_ms} ms）`, 'ok');
    byId('srv-steps').querySelector('[data-result="pending_confirm"], [data-result="failed"]')?.scrollIntoView({ block: 'nearest' });
  });
}

function browse(path) {
  runRequest(byId('srv-browse'), async (opts, current) => {
    const box = byId('srv-preview');
    box.replaceChildren();
    const draft = buildServerPayload(form(), 'browse');
    reportServerStatus('正在读取远端目录…');
    const result = await api.browseServerDraft({ ...draft, path }, opts);
    if (!current()) return;
    renderPreview(box, result);
    reportServerStatus(result.truncated ? '目录较大，已截断显示。' : '仅展示目录列表。');
  });
}

function renderPreview(box, { current_path: path, parent, directories, virtual_roots, allowed_roots: roots }) {
  const f = form();
  function button(label, onClick) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn btn-ghost btn-xs';
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  }
  const go = (label, target) => button(label, () => browse(target));
  byId('srv-preview-path').value = virtual_roots ? '' : path;
  const bar = document.createElement('div');
  bar.className = 'wizard-crumbs';
  const up = go('上级', parent);
  up.disabled = !parent || parent === '@roots';
  bar.append(up);
  if (roots.length > 1) bar.append(go('允许目录', '@roots'));
  if (!virtual_roots) {
    const root = roots.filter((r) => within(path, r)).sort((a, b) => b.length - a.length)[0] || '/';
    bar.append(go(root, root));
    let cursor = root;
    for (const part of path.slice(root.length).split('/').filter(Boolean)) {
      cursor = cursor.replace(/\/$/, '') + '/' + part;
      bar.append(' / ', go(part, cursor));
    }
  }
  const list = document.createElement('div');
  list.className = 'wizard-folders';
  for (const item of directories) list.append(go(item.name, item.path));
  if (!directories.length) list.textContent = '此处没有可见的子目录。';
  box.append(bar, list);
  if (virtual_roots) return;
  box.append(
    button('设为默认目录', () => fillServerField('default_path', path)),
    button('加入允许目录', () => {
      const paths = allowedPaths(f);
      if (!paths.includes(path)) fillServerField('cap_allowed_paths', [...paths, path].join('\n'));
    }),
  );
}

function updateServerSummary() {
  const f = form();
  if (!f || !wizard) return;
  showApproval();

  const isWin = isWindowsOs(f.os?.value);
  const accessMode = currentAccessMode(f);
  const isRdpDirect = isWin && accessMode === 'rdp_direct';
  const host = f.ssh_host.value.trim();
  const port = isRdpDirect ? (f.rdp_port_step1?.value || f.rdp_port?.value || '3389') : (f.ssh_port.value || '22');
  const user = f.ssh_username.value.trim();
  const auth = isRdpDirect ? 'password' : f.auth_method.value;
  const orig = wizard.original;

  const sameTarget = orig
    && orig.ssh.host.toLowerCase() === host.toLowerCase()
    && (isRdpDirect ? (orig.rdp_username || orig.ssh.username) === user : (orig.ssh.port === Number(port) && orig.ssh.username === user));
  const hasPass = Boolean(f.inline_password.value || (sameTarget && (orig.rdp_password_ref || orig.ssh.password_ref)));
  const hasKey = Boolean(f.private_key_path.value.trim());
  const credOk = isRdpDirect
    ? hasPass
    : (auth === 'private_key' ? hasKey : auth === 'password' ? hasPass : (hasKey || hasPass));

  // Sync step tab completion state
  syncStepTabsDone('server-edit', {
    conn: Boolean(host && port && user && credOk),
    verify: Boolean(wizard.result?.ok),
    perms: true,
  });

  // Update compact summaries on collapsed optional blocks
  const dirSum = byId('srv-dir-summary');
  if (dirSum) {
    const dp = f.default_path?.value?.trim();
    const roots = (f.cap_allowed_paths?.value || '').split('\n').map((s) => s.trim()).filter(Boolean);
    dirSum.textContent = dp || roots.length
      ? `${dp ? `默认 ${maskText(dp, f)}` : ''}${dp && roots.length ? ' · ' : ''}${roots.length ? `限定 ${roots.length} 个目录` : ''}`
      : '默认不限制';
  }
  const metaSum = byId('srv-meta-summary');
  if (metaSum) {
    const parts = [f.group?.value?.trim(), f.tags?.value?.trim(), f.notes?.value?.trim()].filter(Boolean);
    metaSum.textContent = parts.length ? maskText(parts.slice(0, 2).join(' · '), f) : '留空自动命名';
  }

  // Render concise single-line readiness summary (step rail already tracks numbered completion)
  const bar = byId('srv-readiness-bar');
  if (bar) {
    const modeLabel = isRdpDirect
      ? 'Windows 远程桌面'
      : isWin
        ? (accessMode === 'ssh_and_rdp' ? 'Windows SSH + RDP' : 'Windows OpenSSH')
        : 'Linux SSH';
    const credLabel = isRdpDirect ? 'Windows 密码' : auth === 'private_key' ? 'SSH 私钥' : auth === 'password' ? '登录密码' : '私钥/密码';
    const credField = isRdpDirect ? 'inline_password' : auth === 'private_key' ? 'private_key_path' : 'inline_password';
    const missing = [];
    if (!host) missing.push({ field: 'ssh_host', label: '服务器地址' });
    if (!user) missing.push({ field: 'ssh_username', label: '登录账号' });
    if (!credOk) missing.push({ field: credField, label: credLabel });
    const readyAll = missing.length === 0;
    const statusHtml = readyAll
      ? `<span class="inline-badge ok">就绪</span><span class="er-summary"><strong>${esc(modeLabel)}</strong> · ${privateEndpoint({ host, port, username: user })}</span>`
      : `<span class="inline-badge neutral">待填 ${missing.length} 项</span><span class="er-summary"><strong>${esc(modeLabel)}</strong> · 缺 ${missing.map((m) => `<button type="button" class="link-btn" data-action="srv-focus-field" data-field="${esc(m.field)}">${esc(m.label)}</button>`).join('、')}</span>`;
    patchStableHtml(bar, `<div class="er-inline">${statusHtml}</div>`);
  }
  if (!isRdpDirect && auth !== 'password') renderServerSshGuide();
}

function save() {
  runRequest(byId('srv-top-save'), async (opts, current) => {
    const f = form();
    const payload = buildServerPayload(f);
    if (!wizard.result?.ok && payload.access_mode !== 'rdp_direct') {
      for (const policy of [f.host_key_policy, ...(f.use_jump_host.checked ? [f.jump_host_key_policy] : [])]) {
        if (policy.value !== 'strict') {
          serverFieldError(policy, '尚未检测连接，请先完成检测或将指纹策略设为「严格校验」。');
        }
      }
    }
    reportServerStatus('正在保存…');
    const approval = wizard.approval;
    clearApproval();
    showApproval();
    if (approval && Date.now() < approval.until) opts.stepUpToken = approval.token;
    await api.saveServer(payload, opts);
    if (!current()) return;
    const savedId = payload.id;
    const savedName = maskText(payload.name, f);
    resetServerDraft();
    toast(`已保存「${savedName}」`, 'ok');
    await callbacks?.onSaved?.(savedId);
  }, true);
}

function onFieldChange({ target, type }) {
  if (!wizard || wizard.request?.commit) return;
  const f = form();
  const name = target.name;
  if (target.id === 'srv-preview-path') {
    cancelRequest();
    byId('srv-preview')?.replaceChildren();
    reportServerStatus('');
    return;
  }
  if (!name) return;
  if (name === 'rdp_port_step1' || name === 'rdp_port') syncRdpPortInputs(f, name);
  if (['ssh_host', 'rdp_port_step1', 'rdp_port', 'access_mode', 'os'].includes(name) && f.rdp_tls_fingerprint) {
    f.rdp_tls_fingerprint.value = '';
  }
  clearApproval();
  if (name === 'id') wizard.manualId = Boolean(target.value.trim());
  if (name === 'use_jump_host' && !target.checked) {
    f.jump_inline_password.value = '';
    f.jump_inline_passphrase.value = '';
  }
  const activeRdpPort = f.rdp_port_step1?.value || f.rdp_port?.value || '3389';
  for (const prefix of ['', 'jump_']) {
    const addr = prefix || 'ssh_';
    const portVal = !prefix && currentAccessMode(f) === 'rdp_direct' ? activeRdpPort : f[addr + 'port'].value;
    const identity = [f[addr + 'host'].value.trim().toLowerCase(), portVal, f[addr + 'username'].value.trim()];
    for (const slot of ['inline_password', 'inline_passphrase']) {
      const field = f[prefix + slot];
      if (!field) continue;
      const scope = slot === 'inline_password' ? identity : [...identity, f[prefix + 'private_key_path'].value.trim()];
      const bound = wizard.credentialScopes.get(field);
      if (target !== field && bound?.some((v, i) => v && scope[i] !== v)) field.value = '';
      if (!field.value) wizard.credentialScopes.delete(field);
      else if (target === field || type === 'change') wizard.credentialScopes.set(field, scope);
    }
  }
  const directory = ['default_path', 'cap_allowed_paths'].includes(name);
  const capability = name.startsWith('cap_') && !directory;
  if (!capability && !['name', 'group', 'tags', 'notes', 'confirm_scope'].includes(name)) {
    cancelRequest();
    clearTest();
    if (!directory) {
      wizard.verified = {};
      clearServerFingerprints(f);
    }
    if (directory || /(_host|_port|_username)$/.test(name)) f.confirm_scope.checked = false;
  }
  showDuplicate(f);
  if (['private_key_path', 'ssh_host', 'ssh_port', 'auth_method'].includes(name)) {
    renderServerDetectedKeys();
  }
  syncServerSections(f);
  updateServerSummary();
  reportServerStatus('');
}

export function initServerModalControls(handlers) {
  callbacks = handlers;
  const f = form();
  if (!f) return;

  window.addEventListener('focus', () => {
    if (!wizard || state.currentView !== 'server-edit') return;
    if (f.auth_method.value !== 'password') refreshServerLocalKeys();
  });

  for (const field of [f.ssh_host, f.jump_host]) {
    field.addEventListener('change', () => {
      parseEndpoint(f, field === f.jump_host);
      updateServerSummary();
    });
    field.addEventListener('paste', (e) => {
      const text = e.clipboardData?.getData('text').trim();
      if (text && /\s/.test(text) && !parseSshEndpoint(text)) {
        e.preventDefault();
        reportServerStatus('仅支持粘贴主机地址、IP:端口 或标准 SSH 命令，密码请单独填写。', 'err');
        return;
      }
      setTimeout(() => {
        parseEndpoint(f, field === f.jump_host);
        updateServerSummary();
      }, 0);
    });
  }
  f.addEventListener('input', onFieldChange);
  f.addEventListener('change', onFieldChange);
  f.addEventListener('click', (e) => {
    const btn = e.target.closest('button');
    if (!btn || !wizard) return;
    const d = btn.dataset;
    if (d.action === 'srv-fill-field') fillServerField(d.field, d.val);
    if (d.action === 'srv-set-os') setServerOs(d.os);
    if (d.action === 'srv-set-access-mode') setServerAccessMode(d.mode);
    if (d.action === 'srv-set-auth') setServerAuthMethod(d.auth);
    if (d.action === 'srv-pick-rdp-shared-dir') {
      runRequest(btn, async (opts, current) => {
        const r = await api.pickLocalPath('dir', '选择要映射到 Windows「此电脑」的本机目录', opts);
        if (!current() || r.cancelled || !r.path) return;
        fillServerField('rdp_shared_dir', r.path);
      });
    }
    if (d.action === 'srv-select-key') selectServerDetectedKey(d.path);
    if (d.action === 'srv-cap-preset') applyServerCapabilityPreset(d.preset);
    if (d.action === 'srv-refresh-keys') {
      runRequest(btn, async (_opts, current) => {
        const { keys } = await api.listLocalSshKeys();
        if (!current()) return;
        state.localSshKeys = keys || [];
        renderServerDetectedKeys();
        toast(`已刷新本机私钥列表（${state.localSshKeys.length} 把）`, 'ok');
      });
    }
    if (d.action === 'srv-bind-key') {
      let keyPath = String(d.path || f.private_key_path.value || '').trim();
      if (keyPath.endsWith('.pub') && keyPath.length > 4) keyPath = keyPath.slice(0, -4);
      runRequest(btn, async (_opts, current) => {
        reportServerStatus('正在授权本机私钥…');
        const res = await api.bindLocalSshKey(keyPath, 'ops', []);
        const { keys } = await api.listLocalSshKeys();
        if (!current()) return;
        state.localSshKeys = keys || [];
        selectServerDetectedKey(res?.display_path || keyPath);
        reportServerStatus('私钥已授权，可直接检测连接。', 'ok');
        toast('已授权本机 SSH 私钥', 'ok');
      }, true);
    }
    if (d.action === 'srv-pick-key' || btn.id === 'server-jump-pick') {
      runRequest(btn, async (opts, current) => {
        const r = await api.pickLocalPath('file', '选择 SSH 私钥文件', opts);
        if (!current() || r.cancelled || !r.path) return;
        let picked = r.path;
        let strippedPub = Boolean(r.auto_stripped_pub);
        if (picked.endsWith('.pub') && picked.length > 4) {
          picked = picked.slice(0, -4);
          strippedPub = true;
        }
        if (strippedPub) toast('已自动切换为对应私钥文件', 'ok');
        if (btn.id === 'server-jump-pick') fillServerField('jump_private_key_path', picked);
        else {
          await refreshServerLocalKeys();
          selectServerDetectedKey(picked);
        }
      });
    }
    if (d.clearPhrase) {
      const clear = btn.getAttribute('aria-pressed') !== 'true';
      btn.setAttribute('aria-pressed', String(clear));
      btn.textContent = clear ? '将移除已存口令关联，点击撤销' : '不再使用已存口令';
      onFieldChange({ target: f[d.clearPhrase === 'jump' ? 'jump_inline_passphrase' : 'inline_passphrase'] });
    }
    if (btn.hasAttribute('data-server-probe')) probeServerKey(btn);
  });

  byId('srv-stop')?.addEventListener('click', stopServerDraftRequest);
  byId('srv-test')?.addEventListener('click', testDraft);
  byId('srv-browse')?.addEventListener('click', () => browse(byId('srv-preview-path').value.trim()));
  byId('srv-preview-path')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      byId('srv-browse')?.click();
    }
  });
  f.addEventListener('submit', (ev) => {
    ev.preventDefault();
    if (!wizard || wizard.request) return;
    save();
  });

  initWinSetupModal();
}

/* =========================================================================
 * Windows Server OpenSSH One-Click Setup Script Generator Modal
 * ========================================================================= */
let winSetupBound = false;
let winSetupReqSeq = 0;
let winSetupDebounce = null;

function setWinSetupStatus(text, tone = '') {
  const st = byId('ws-status');
  if (!st) return;
  st.textContent = text;
  st.classList.toggle('is-busy', tone === 'busy');
  st.classList.toggle('is-err', tone === 'err');
}

function updateWinSetupAdvSummary() {
  const f = byId('win-setup-form');
  const sum = byId('ws-adv-summary');
  if (!f || !sum) return;
  const parts = [];
  const ip = (f.allowed_client_ip?.value || '').trim();
  const user = (f.username?.value || '').trim();
  const dir = (f.backup_dir?.value || '').trim();
  if (ip) parts.push('来源限制');
  if (user) parts.push('指定账号');
  if (dir) parts.push('只读目录');
  if (f.create_user?.checked) parts.push('创建账号');
  if (f.set_powershell_default?.checked) parts.push('默认 PowerShell');
  if (f.enable_rdp_tunnel?.checked) parts.push('SSH-RDP 隧道');
  sum.textContent = parts.length ? parts.join(' · ') : '默认配置';
}

export async function generateWinSetupScriptAction() {
  const f = byId('win-setup-form');
  const out = byId('win-setup-output');
  const btn = byId('win-setup-gen-btn');
  if (!f || !out) return;
  const seq = ++winSetupReqSeq;
  const payload = {
    ssh_port: Math.max(1, Math.min(65535, Number(f.ssh_port?.value) || 22)),
    allowed_client_ip: (f.allowed_client_ip?.value || '').trim() || null,
    username: (f.username?.value || '').trim() || null,
    create_user: Boolean(f.create_user?.checked),
    public_key: (f.public_key?.value || '').trim() || null,
    backup_dir: (f.backup_dir?.value || '').trim() || null,
    enable_rdp_tunnel: Boolean(f.enable_rdp_tunnel?.checked),
    set_powershell_default: f.set_powershell_default ? Boolean(f.set_powershell_default.checked) : true,
  };
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  setWinSetupStatus('生成中…', 'busy');
  try {
    const res = await api.generateWindowsSetupScript(payload);
    if (seq !== winSetupReqSeq) return;
    out.textContent = res.script || '';
    setWinSetupStatus('已就绪');
  } catch (e) {
    if (seq !== winSetupReqSeq) return;
    setWinSetupStatus(e.message || '生成失败', 'err');
    if (!e.staleSession) toast('生成脚本失败：' + e.message, 'err');
  } finally {
    if (seq === winSetupReqSeq && btn) {
      btn.disabled = false;
      btn.classList.remove('is-loading');
    }
  }
}

function renderWinSetupPubKeyChips() {
  const row = byId('ws-pubkey-chips');
  if (!row) return;
  const withPub = (state.localSshKeys || []).filter((k) => k.public_key);
  if (!withPub.length) {
    row.classList.add('hidden');
    patchStableHtml(row, '');
    return;
  }
  const curPub = (byId('ws-pubkey')?.value || '').trim();
  row.classList.remove('hidden');
  patchStableHtml(
    row,
    '<span class="ws-pubkey-lbl">本机公钥</span>' +
      withPub
        .slice(0, 6)
        .map(
          (k) => `<button type="button" class="qchip mono ${curPub === k.public_key ? 'active' : ''}" data-action="win-setup-fill-pubkey" data-pubkey="${esc(k.public_key)}" title="一键填入 ${esc(k.name)}.pub 公钥内容">${esc(maskText(k.name))}.pub</button>`,
        )
        .join(''),
  );
}

export function fillWinSetupPubKey(pubKey) {
  const inp = byId('ws-pubkey');
  if (!inp || !pubKey) return;
  inp.value = pubKey;
  renderWinSetupPubKeyChips();
  generateWinSetupScriptAction();
  toast('已填入本机 .pub 公钥并重新生成脚本', 'ok');
}

export function openWinSetupModal(from = '') {
  const f = byId('win-setup-form');
  if (!f) return;
  f.reset();
  if (f.set_powershell_default) f.set_powershell_default.checked = true;
  if (from === 'server') {
    const sf = form();
    if (sf?.ssh_port?.value) f.ssh_port.value = sf.ssh_port.value;
    if (sf?.ssh_username?.value) f.username.value = sf.ssh_username.value.trim();
    if (sf?.default_path?.value) f.backup_dir.value = formatClientDisplayPath('windows', sf.default_path.value);
    const pub = findLocalKeyPubContent(sf?.private_key_path?.value);
    if (pub && sf?.auth_method?.value !== 'password') f.public_key.value = pub;
    f.enable_rdp_tunnel.checked = true;
  } else if (from === 'job') {
    const jf = byId('job-form');
    if (jf?.ssh_port?.value) f.ssh_port.value = jf.ssh_port.value;
    if (jf?.ssh_username?.value) f.username.value = jf.ssh_username.value.trim();
    if (jf?.remote_path?.value) f.backup_dir.value = formatClientDisplayPath('windows', jf.remote_path.value);
    const pub = findLocalKeyPubContent(jf?.private_key_path?.value);
    if (pub && jf?.auth_method?.value !== 'password') f.public_key.value = pub;
    f.enable_rdp_tunnel.checked = false;
  }
  const adv = byId('win-setup-adv');
  if (adv) adv.open = false;
  updateWinSetupAdvSummary();
  openModal('win-setup-modal');
  renderWinSetupPubKeyChips();
  if (!(state.localSshKeys || []).length) {
    api.listLocalSshKeys().then(({ keys }) => {
      state.localSshKeys = keys || [];
      renderWinSetupPubKeyChips();
    }).catch(() => {});
  }
  generateWinSetupScriptAction();
}

export function copyWinSetupScript() {
  const out = byId('win-setup-output');
  const txt = out?.textContent?.trim() || '';
  if (!txt) {
    toast('请先生成脚本', 'warn');
    return;
  }
  copyText(txt, '已复制 Windows OpenSSH 配置脚本');
}

export function downloadWinSetupScript() {
  const out = byId('win-setup-output');
  const txt = out?.textContent?.trim() || '';
  if (!txt) {
    toast('请先生成脚本', 'warn');
    return;
  }
  // UTF-8 with BOM ensures Windows PowerShell 5.1 parses Chinese comments reliably when double-clicked/run as .ps1
  downloadTextFile('markbackup-win-setup.ps1', `\uFEFF${txt.replace(/\r?\n/g, '\r\n')}\r\n`, 'text/plain;charset=utf-8');
  toast('已下载 markbackup-win-setup.ps1', 'ok');
}

function initWinSetupModal() {
  if (winSetupBound) return;
  const f = byId('win-setup-form');
  if (!f) return;
  winSetupBound = true;
  const scheduleRegen = () => {
    clearTimeout(winSetupDebounce);
    winSetupDebounce = setTimeout(() => {
      generateWinSetupScriptAction();
    }, 260);
  };
  f.addEventListener('submit', (ev) => {
    ev.preventDefault();
    clearTimeout(winSetupDebounce);
    generateWinSetupScriptAction();
  });
  f.addEventListener('input', (ev) => {
    if (ev.target?.type === 'checkbox') return;
    updateWinSetupAdvSummary();
    if (ev.target?.id === 'ws-pubkey') renderWinSetupPubKeyChips();
    scheduleRegen();
  });
  f.addEventListener('change', (ev) => {
    updateWinSetupAdvSummary();
    if (ev.target?.type === 'checkbox') {
      clearTimeout(winSetupDebounce);
      generateWinSetupScriptAction();
    }
  });
}
