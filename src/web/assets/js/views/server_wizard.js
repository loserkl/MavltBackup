import { displayName, hidePrivateValues, maskText, privateEndpoint, protectLabels, syncPrivateFields } from '../privacy.js';
import { api, hasSessionProof } from '../api.js';
import { state } from '../store.js';
import { authText, esc, humanPolicy } from '../formatters.js';
import { parseSshEndpoint } from '../lib/ssh_endpoint.js';
import {
  formatClientDisplayPath,
  isValidClientRemotePath,
  isWindowsOs,
  normalizeClientRemotePath,
  withinClientRoot,
} from '../lib/remote_path.js';
import { closeModal, copyText, openModal, toast } from '../ui/modal.js';

const byId = (id) => document.getElementById(id);
const form = () => byId('server-form');
const capabilities = {
  diagnostics: '诊断与日志', file_write: '写入', file_delete: '删除', remote_exec: '执行', rdp: '安全 RDP 隧道',
};
let wizard = null;
let callbacks;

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
  el.textContent = maskText(message, form());
  el.dataset.tone = tone;
}

function parseEndpoint(f, jump) {
  const hostField = jump ? f.jump_host : f.ssh_host;
  const isRdpDirect = !jump && currentAccessMode(f) === 'rdp_direct';
  const portField = jump ? f.jump_port : (isRdpDirect ? (f.rdp_port_step1 || f.rdp_port) : f.ssh_port);
  const userField = jump ? f.jump_username : f.ssh_username;
  const raw = hostField.value.trim();
  if (!raw) return;
  // Deliberately accept only connection coordinates. Never extract passwords from a host field.
  const parsed = parseSshEndpoint(raw);
  if (!parsed || !parsed.host) return;
  const hostChanged = parsed.host !== raw;
  if (hostChanged || parsed.username || parsed.port || parsed.keyPath) {
    hostField.value = parsed.host;
    if (parsed.username) userField.value = parsed.username;
    if (parsed.port) {
      portField.value = parsed.port;
      if (isRdpDirect) {
        if (f.rdp_port) f.rdp_port.value = parsed.port;
        if (f.rdp_port_step1) f.rdp_port_step1.value = parsed.port;
      }
    }
    if (parsed.keyPath && !isRdpDirect) {
      const keyField = jump ? f.jump_private_key_path : f.private_key_path;
      if (keyField) keyField.value = parsed.keyPath;
      if (jump) {
        f.jump_auth_method.value = 'private_key';
      } else {
        setServerAuthMethod('private_key');
      }
    }
  }
}

function serverFieldError(field, message) {
  const fold = field.closest('details');
  if (fold) fold.open = true;
  const error = new Error(message);
  error.field = field._vpTrigger || field;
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
    serverFieldError(field, `请检查${jump ? '跳板机' : '主机'}地址，密码应单独填写`);
  }
  return { host, port: numberField(jump ? f.jump_port : f.ssh_port, '端口') };
}

function currentAccessMode(f) {
  if (!isWindowsOs(f?.os?.value)) return 'ssh';
  const raw = f?.access_mode?.value || 'ssh';
  return ['rdp_direct', 'ssh', 'ssh_and_rdp'].includes(raw) ? raw : 'ssh';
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

  byId('srv-win-setup-bar')?.classList.toggle('hidden', !isWin);
  const setupDesc = byId('srv-win-setup-desc');
  const setupBtn = byId('srv-win-setup-btn');
  if (setupDesc) {
    setupDesc.textContent = isRdpDirect
      ? '原生 Windows 远程桌面直连（无需在对方电脑安装任何软件），填 IP、RDP 端口、账号密码即可在网页直接操作对方桌面。'
      : isHybrid
        ? '同时支持原生 RDP 远程桌面操作 + OpenSSH/SFTP 定时自动备份与文件管理。'
        : '通过 Windows 原生 OpenSSH 接入，支持多盘符文件管理、PowerShell 监控、备份与安全 SSH-RDP 隧道。';
  }
  if (setupBtn) setupBtn.classList.toggle('hidden', isRdpDirect);

  byId('srv-ssh-port-wrap')?.classList.toggle('hidden', isRdpDirect);
  byId('srv-rdp-port-step1-wrap')?.classList.toggle('hidden', !isRdpDirect && !isHybrid);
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
    passLabel.textContent = isRdpDirect ? 'Windows 远程桌面密码' : isHybrid ? 'Windows 登录密码 (SSH / RDP 共用)' : '服务器 SSH 密码';
  }
  if (f.inline_password && !wizard?.original) {
    f.inline_password.placeholder = isRdpDirect ? '输入 Windows 登录密码（自动加密）' : '输入 SSH 密码（自动加密）';
  }

  byId('srv-dir-scope-block')?.classList.toggle('hidden', isRdpDirect);
  const testTitle = byId('srv-test-block-title');
  if (testTitle) {
    testTitle.textContent = isRdpDirect ? 'Windows 远程桌面 (RDP) 直连与密码检测' : 'SSH 与 SFTP';
  }
  byId('srv-caps-block')?.classList.toggle('hidden', isRdpDirect);
  byId('srv-rdp-cap-box')?.classList.toggle('hidden', !isWin || isRdpDirect);

  if (f.ssh_username) {
    f.ssh_username.placeholder = isWin ? 'Administrator 或 mvb-ops' : 'ops 或 ubuntu（默认禁止 root）';
  }
  if (f.default_path) {
    f.default_path.placeholder = isWin ? '如 D:\\Backups 或留空查看磁盘列表' : '允许的首个目录或远端主目录';
  }
  if (f.cap_allowed_paths) {
    f.cap_allowed_paths.placeholder = isWin ? '每行一个 Windows 目录，如 D:\\Backups' : '每行一个绝对路径';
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
  byId('server-jump-fields').classList.toggle('hidden', !via);
  byId('server-jump-identity').classList.toggle('hidden', !via);
  byId('server-time-jump-row').classList.toggle('hidden', !via);
  byId('server-jump-key-row').classList.toggle('hidden', f.jump_auth_method.value === 'password');
  byId('server-jump-password-row').classList.toggle('hidden', f.jump_auth_method.value === 'private_key');
  const times = [f.connect_timeout_secs, f.io_timeout_secs, f.keepalive_interval_secs];
  if (via) times.push(f.jump_connect_timeout_secs);
  byId('server-timeout-summary').textContent = times.map((field) => `${field.value || '—'} s`).join(' / ');

  for (const box of f.querySelectorAll('[data-trust]')) {
    const jump = box.dataset.trust === 'jump';
    const chosen = (jump ? f.jump_host_key_policy : f.host_key_policy).value;
    const policy = chosen || state.securitySettings.default_host_key_policy;
    const hint = box.querySelector('[data-server-policy]');
    const throughJump = via && !jump;
    box.querySelector('[data-server-probe]').textContent = throughJump ? '经跳板查看' : '查看指纹';
    hint.classList.toggle('warning', policy !== 'strict');
    hint.textContent = policy === 'accept_any' ? '运维连接需选严格校验或首次信任'
      : policy === 'tofu' ? '未验证时请用严格校验保存'
      : throughJump ? '先核对跳板机指纹与凭据'
      : '首次连接需核对指纹';
  }

  const caps = [f.cap_diagnostics, f.cap_file_write, f.cap_file_delete, f.cap_remote_exec];
  if (isWin && f.cap_rdp) caps.push(f.cap_rdp);
  const count = caps.filter((el) => el?.checked).length;
  byId('server-caps-summary').textContent = isRdpDirect
    ? '原生 RDP 远程桌面直连'
    : (count ? `已选 ${count} 项额外权限` : '只读 SFTP');
  byId('srv-scope').textContent = f.cap_allowed_paths.value.trim()
    ? (isWin ? '仅限所列目录及其子目录（不区分大小写），每行一个绝对路径如 D:\\Backups。' : '仅限所列目录及其子目录，每行一个绝对路径。')
    : '访问范围取决于远端账号';
  const notes = [];
  if (f.cap_file_write.checked) notes.push('写入权限允许修改已有文件。');
  if (f.cap_file_delete.checked) notes.push(state.securitySettings.allow_remote_delete ? '远端删除操作可能无法恢复。' : '全局删除开关已关闭。');
  if (f.cap_remote_exec.checked) notes.push(state.securitySettings.allow_remote_exec ? '脚本可使用登录账号的权限执行命令。' : '全局脚本开关已关闭。');
  if (isWin && (isRdpDirect || f.cap_rdp?.checked)) notes.push('远程桌面会话会在锁屏、登出或闲置 30 分钟时自动断开，密码加密存于本机钥匙串。');
  const hint = byId('server-permission-hint');
  hint.textContent = notes.join('');
  hint.classList.toggle('warning', f.cap_file_delete.checked || f.cap_remote_exec.checked);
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
    // New Windows servers default to Direct Native RDP (zero target install required!).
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

function setServerAuthMethod(method) {
  const f = form();
  f.auth_method.value = method;
  for (const b of f.querySelectorAll('#srv-auth-seg .sf-btn')) {
    b.classList.toggle('active', b.dataset.auth === method);
    b.setAttribute('aria-pressed', String(b.dataset.auth === method));
  }
  byId('srv-key-row').classList.toggle('hidden', method === 'password');
  byId('srv-pass-row').classList.toggle('hidden', method === 'private_key');
  // Keep same-account input while switching tabs. Only the selected method is sent.
  byId('srv-key-hint').classList.toggle('hidden', method === 'password');
  f.auth_method.dispatchEvent(new Event('input', { bubbles: true }));
  if (method === 'private_key' || method === 'key_then_password') {
    refreshServerLocalKeys();
  }
}

async function refreshServerLocalKeys() {
  try {
    const { keys } = await api.listLocalSshKeys();
    state.localSshKeys = keys || [];
    renderServerDetectedKeys();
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
  if (!row) {
    return;
  }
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
        chunks.push('<span class="inline-badge ok">✓ 当前私钥已授权 (ops)</span>');
      } else if (matched?.bound && matched.purpose === 'ops' && !allowed) {
        chunks.push(
          `<span class="key-chip-group"><span class="inline-badge warn">当前私钥未覆盖此主机</span><button type="button" class="key-chip bind" data-action="srv-bind-key" data-path="${esc(cur)}">一键授权全部主机</button></span>`,
        );
      } else if (matched?.bound && matched.purpose && matched.purpose !== 'ops') {
        chunks.push(
          `<span class="inline-badge warn">当前私钥已绑定 ${esc(matched.purpose)} 用途（需独立运维私钥，或在安全中心修改）</span>`,
        );
      } else {
        chunks.push(
          `<span class="key-chip-group"><span class="inline-badge warn">未授权</span><button type="button" class="key-chip bind" data-action="srv-bind-key" data-path="${esc(cur)}" title="在本机一键授权所选私钥用于运维连接">一键授权「${esc(maskText(baseName || '当前私钥'))}」</button></span>`,
        );
      }
    }
  }

  chunks.push('<span class="muted">本机私钥：</span>');
  for (const k of eligible) {
    const active = cur === k.display_path || cur === k.path ? 'active' : '';
    const allowed = !k.allowed_hosts?.length || !host || k.allowed_hosts.includes(host) || k.allowed_hosts.includes(`${host}:${port}`);
    if (k.bound && allowed) {
      chunks.push(`<button type="button" class="key-chip ${active}" data-action="srv-select-key" data-path="${esc(k.display_path)}">${esc(maskText(k.name))} ✓已授权</button>`);
    } else {
      const bindLabel = k.bound ? '扩展授权' : '一键授权';
      const bindTitle = k.bound ? '当前私钥已绑定部分主机，点击扩展为授权全部主机用于运维连接' : '在本机一键授权此私钥用于运维连接';
      chunks.push(`<span class="key-chip-group"><button type="button" class="key-chip ${active}" data-action="srv-select-key" data-path="${esc(k.display_path)}">${esc(maskText(k.name))}</button><button type="button" class="key-chip bind" data-action="srv-bind-key" data-path="${esc(k.display_path)}" title="${bindTitle}">${bindLabel}</button></span>`);
    }
  }
  chunks.push('<button type="button" class="key-chip" data-action="srv-refresh-keys" title="重新扫描 ~/.ssh 目录中的新私钥">刷新</button>');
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
    if (!password && !savedPassword) serverFieldError(f.inline_password, '请输入 Windows 远程桌面登录密码');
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
      serverFieldError(usernameField, '当前已禁止 root 登录。请使用专用账号，或到「安全中心 → 高风险能力总开关」开启「允许使用 root 连接远端服务器」。');
    }
    const prev = jump ? orig?.ssh.jump_host : orig?.ssh;
    const prefix = jump ? 'jump_' : '';
    const el = (name) => f[prefix+name];
    const auth_method = el('auth_method').value;
    const keyPath = auth_method === 'password' ? null : el('private_key_path').value.trim() || null;
    const sameAccount = prev && prev.host.toLowerCase() === host.toLowerCase() && prev.port === port && prev.username === username;
    const clearPhrase = f.querySelector(`[data-clear-phrase="${jump ? 'jump' : 'target'}"]`).getAttribute('aria-pressed') === 'true';
    const password = auth_method !== 'private_key' && el('inline_password').value;
    const phrase = keyPath && el('inline_passphrase').value;
    if (password) inline[prefix+'inline_password'] = password;
    if (phrase) inline[prefix+'inline_passphrase'] = phrase;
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
      connect_timeout_secs: numberField(el('connect_timeout_secs'), jump ? '跳板机连接超时（秒）' : '目标连接超时（秒）'),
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
    serverFieldError(f.default_path, isWindowsOs(os) ? '请输入有效的 Windows 绝对路径（如 D:\\Backups 或 /D:/Backups），不能包含 .. 或 UNC 路径' : '请输入绝对目录，不能包含 ..');
  }
  if (path && paths.length && !['.', '~'].includes(path) && !paths.some((root) => within(path, root, os))) {
    serverFieldError(f.default_path, '默认目录须位于限定目录内');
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

// This allowlist is intentionally independent of the stored SSH/ServerConfig shapes.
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
          ? 'Windows 限定目录须使用绝对路径（如 D:\\Backups 或 /D:/Backups），不能包含 .. 或 UNC 路径'
          : '限定目录须使用绝对路径，不能包含 ..',
      );
    }
    normalized.push(norm);
  }
  const roots = wizard.copy?.capabilities.allowed_paths;
  if (roots?.length && (!normalized.length || normalized.some((p) => !roots.some((r) => within(p, r, os))))) {
    serverFieldError(f.cap_allowed_paths, '复制时请保留或收紧原目录范围。如需其他范围，请单独新建服务器。');
  }
  return [...new Set(normalized)];
}

function clearApproval() {
  clearTimeout(wizard?.approval?.timer);
  if (wizard) wizard.approval = null;
  byId('srv-approval-hint').textContent = '';
}

function showApproval() {
  const hint = byId('srv-approval-hint');
  const valid = Boolean(wizard.approval && Date.now() < wizard.approval.until);
  const stepUpOff = state.securitySettings?.step_up_enabled === false
    || state.securitySettings?.step_up_on_settings === false;
  hint.dataset.approved = String(valid || stepUpOff);
  hint.textContent = stepUpOff
    ? '当前已开启免二次密码保存，可直接保存配置。'
    : valid ? '已核对当前配置，可以直接保存。'
      : hasSessionProof() ? '本次登录已验证，保存时无需再次输入管理密码。'
        : '本次登录首次执行高风险操作时，需要输入工作台管理密码。';
}

function resetDraft() {
  clearApproval();
  cancelRequest();
  wizard = null;
  const f = form();
  f.reset();
  if (f.rdp_tls_fingerprint) f.rdp_tls_fingerprint.value = '';
  if (f.rdp_shared_dir) f.rdp_shared_dir.value = '';
  if (f.rdp_domain) f.rdp_domain.value = '';
  byId('srv-next').disabled = false;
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
  for (const id of ['srv-preview', 'srv-summary', 'srv-diff', 'srv-steps', 'srv-saved', 'srv-target-title',
    'srv-jump-title', 'srv-duplicate', 'srv-detected-keys-row', 'server-modal-title', 'srv-id-preview']) {
    byId(id).replaceChildren();
  }
  reportServerStatus('');
}

export function openServerModal(serverId = null, copy = false, initialPage = 1) {
  const source = state.servers.find((s) => s.id === serverId && s.source === 'managed');
  if ((serverId || copy) && !source) { toast('找不到该运维主机，请刷新列表', 'err'); return; }
  resetDraft();
  const f = form();
  const existing = copy ? copyDraft(source) : source;
  const current = wizard = {
    credentialScopes: new Map(),
    original: copy ? null : source,
    copy: copy ? existing : null,
    manualId: Boolean(existing), page: 1, trustVersion: 0, request: null, known: [], result: null, verified: {}, saved: null,
  };
  byId('server-modal-title').textContent = copy ? '复制服务器配置' : source ? `编辑 · ${displayName(source)}` : '添加服务器';
  byId('srv-copy-hint').classList.toggle('hidden', !copy);
  byId('srv-confirm-scope').classList.toggle('hidden', !copy);
  f.id.readOnly = Boolean(current.original);
  f.querySelectorAll('details').forEach((d) => { d.open = false; });
  for (const field of ['id', 'name', 'group', 'default_path', 'notes']) f[field].value = existing?.[field] || '';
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

  for (const jump of [false, true]) {
    const ssh = jump ? existing?.ssh.jump_host : existing?.ssh;
    const prefix = jump ? 'jump_' : '';
    const addr = jump ? 'jump_' : 'ssh_';
    f[addr+'host'].value = ssh?.host || '';
    f[addr+'port'].value = ssh?.port ?? 22;
    f[addr+'username'].value = ssh?.username || '';
    f[prefix+'private_key_path'].value = ssh?.private_key_path || '';
    f[prefix+'host_key_policy'].value = !ssh || ssh.host_key_policy === 'accept_any' ? 'strict' : ssh.host_key_policy || '';
    f[prefix+'connect_timeout_secs'].value = ssh?.connect_timeout_secs ?? 20;
    const hasSavedPass = jump ? Boolean(ssh?.password_ref) : Boolean(ssh?.password_ref || existing?.rdp_password_ref);
    f[prefix+'inline_password'].placeholder = hasSavedPass
      ? '留空沿用原密码'
      : (isWindowsOs(existing?.os) && existing?.access_mode === 'rdp_direct' ? '输入 Windows 登录密码（自动加密）' : '输入 SSH 密码');
    f[prefix+'inline_passphrase'].placeholder = ssh?.passphrase_ref ? '留空沿用原口令' : '无口令留空';
    const clear = f.querySelector(`[data-clear-phrase="${jump ? 'jump' : 'target'}"]`);
    clear.classList.toggle('hidden', !ssh?.passphrase_ref);
    clear.setAttribute('aria-pressed', 'false');
    clear.textContent = '不再使用已存口令';
  }
  f.io_timeout_secs.value = existing?.ssh.io_timeout_secs ?? 60;
  f.keepalive_interval_secs.value = existing?.ssh.keepalive_interval_secs ?? 15;
  f.jump_auth_method.value = existing?.ssh.jump_host?.auth_method || 'password';
  setServerAuthMethod(existing?.ssh.auth_method || 'password');
  for (const key of Object.keys(capabilities)) {
    if (f['cap_'+key]) f['cap_'+key].checked = Boolean(existing?.capabilities?.['allow_'+key]);
  }
  f.cap_allowed_paths.value = (existing?.capabilities?.allowed_paths || []).join('\n');
  syncPrivateFields(f, { fresh: !existing });
  protectLabels(f);
  openModal('server-modal');
  const startPage = source && !copy && initialPage >= 1 && initialPage <= 4 ? initialPage : 1;
  showPage(startPage);
  api.listLocalSshKeys().then(({ keys }) => {
    if (wizard !== current) return;
    state.localSshKeys = keys || [];
    renderServerDetectedKeys();
  }).catch(() => {});
}

function showDuplicate(f) {
  const base = f.name.value.trim() || (f.ssh_host.value.trim() ? defaultName() : '');
  if (!wizard.manualId) f.id.value = base ? slugifyServerName(base) : '';
  byId('srv-id-preview').textContent = maskText(f.id.value) || '自动生成';
  protectLabels(f);
  const isRdpDirect = currentAccessMode(f) === 'rdp_direct';
  const curHost = f.ssh_host.value.trim().toLowerCase();
  const curPort = isRdpDirect ? Number(f.rdp_port_step1?.value || f.rdp_port?.value || 3389) : Number(f.ssh_port.value);
  const other = state.servers.filter((s) => s.id !== wizard.original?.id
    && s.ssh.host.toLowerCase() === curHost
    && (isRdpDirect ? (s.rdp_port || 3389) === curPort : s.ssh.port === curPort));
  const el = byId('srv-duplicate');
  el.classList.toggle('hidden', !other.length);
  el.textContent = other.length ? `相同地址和端口已有 ${other.map(displayName).join('、')}。可为其他账号继续添加。` : '';
}

function showPage(page) {
  hidePrivateValues();
  wizard.page = page;
  const f = form();
  f.querySelectorAll('[data-page]').forEach((el) => el.classList.toggle('hidden', Number(el.dataset.page) !== page));
  f.querySelector('.wizard-nav').classList.toggle('hidden', page === 5);
  f.querySelectorAll('[data-step]').forEach((el) => {
    const step = Number(el.dataset.step);
    el.setAttribute('aria-current', step === page ? 'step' : 'false');
    el.disabled = !wizard.original && step > page;
  });
  f.querySelector('.server-fields').scrollTop = 0;
  byId('srv-back').classList.toggle('hidden', page === 1 || page === 5);
  byId('srv-check-next').classList.toggle('hidden', page !== 2);
  byId('srv-next').classList.toggle('btn-primary', page !== 2);
  byId('srv-next').classList.toggle('btn-ghost', page === 2);
  byId('srv-cancel').textContent = page === 5 ? '返回列表' : '取消';
  byId('srv-next').textContent = page === 5
    ? (wizard.saved?.accessMode === 'rdp_direct' ? '立即远程操作桌面' : '打开文件管理')
    : page === 4 ? '保存服务器' : page === 2 ? '手动设置' : '下一步';
  reportServerStatus('');
  if (page === 5) { byId('srv-cancel').focus(); return; }
  syncServerSections(f);
  if (page === 1) {
    showDuplicate(f);
    f.ssh_host.focus();
  } else if (page === 2) {
    const isRdpDirect = currentAccessMode(f) === 'rdp_direct';
    const ep = isRdpDirect
      ? { host: f.ssh_host.value.trim(), port: Number(f.rdp_port_step1?.value || f.rdp_port?.value) || 3389 }
      : endpoint(f, false);
    byId('srv-target-title').innerHTML = (isRdpDirect ? 'Windows 远程桌面 · ' : '目标 · ') + privateEndpoint(ep);
    byId('srv-jump-title').innerHTML = !isRdpDirect && f.use_jump_host.checked ? '跳板机 · ' + privateEndpoint(endpoint(f, true)) : '';
    renderServerDetectedKeys();
    const jump = !isRdpDirect && f.use_jump_host.checked;
    const account = jump ? f.jump_username : f.ssh_username;
    const key = !isRdpDirect && (jump ? f.jump_auth_method.value === 'private_key' : f.auth_method.value === 'private_key');
    const credential = jump ? (key ? f.jump_private_key_path : f.jump_inline_password) :
      (key ? f.private_key_path : f.inline_password);
    (account.value ? credential : account).focus({ preventScroll: true });
    if (!isRdpDirect) refreshTrust();
  } else if (page === 3) {
    renderVerification();
    byId('srv-test').focus();
  } else {
    renderReview(buildServerPayload(f));
    byId('srv-back').focus();
  }
}

function showError(error) {
  if (error.staleSession || error.name === 'AbortError' || !wizard) return;
  const field = error.field;
  if (field) {
    const page = Number(field.closest('[data-page]')?.dataset.page);
    if (page && page !== wizard.page) showPage(page);
    field.focus();
  }
  reportServerStatus(error.message || '操作未完成', 'err');
}

function navigate(page) {
  if (!wizard || wizard.saved || wizard.request?.commit) return;
  cancelRequest();
  try {
    if (page > 1) connection(form());
    if (page > 2 && !wizard.original) buildServerPayload(form(), 'identity');
    if (page === 4) buildServerPayload(form());
    showPage(page);
  } catch (e) {
    showError(e);
  }
}

// Every operation owns its own controller. Even a non-abortable OS picker must
// still match this draft and request before it may update the page.
function cancelRequest() {
  const req = wizard?.request;
  if (!req) return;
  wizard.request = null;
  req.controller.abort();
  req.button.classList.remove('is-loading');
  byId('srv-stop').classList.add('hidden');
  byId('srv-next').disabled = false;
  form().querySelector('.server-fields').inert = false;
}

async function runRequest(button, task, commit = false) {
  if (!wizard || wizard.request || wizard.saved) return;
  const req = wizard.request = { button, controller: new AbortController(), commit };
  const current = () => wizard?.request === req;
  button.classList.add('is-loading');
  byId('srv-stop').classList.toggle('hidden', commit);
  byId('srv-next').disabled = true;
  form().querySelector('.server-fields').inert = commit;
  try {
    await task({ signal: req.controller.signal }, current);
  } catch (e) {
    if (!current()) return;
    cancelRequest();
    if (e.code === 'config_conflict') {
      closeModal('server-modal');
      toast('配置版本冲突，已停止操作。请从最新列表重新打开并核对。', 'err');
      await callbacks.reload().catch(() => toast('刷新列表失败，请手动刷新', 'err'));
    } else showError(e);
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
  // Query the local trust inventory only. Never probe a host on navigation.
  const draft = wizard;
  const version = ++draft.trustVersion;
  const known = await api.listHostKeys({ background: true }).catch(() => []);
  if (wizard !== draft || version !== draft.trustVersion || draft.page !== 2) return;
  draft.known = known;
  for (const box of form().querySelectorAll('[data-trust]')) {
    const key = knownKey(box.dataset.trust === 'jump');
    const output = box.querySelector('.server-fingerprint');
    if (!key || !output.classList.contains('hidden')) continue;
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
    reportServerStatus('正在读取公钥，不登录被探测的主机…');
    const info = await api.probeHostKey(host, port, via(), opts);
    if (!current()) return;
    const saved = knownKey(jump);
    output.classList.remove('hidden');
    output.innerHTML = `${jump ? '跳板机' : '目标'} · ${privateEndpoint(info)} · ${esc(info.key_type)}\n${esc(info.fingerprint_sha256)}`;
    if (saved) {
      const match = saved.fingerprint_sha256 === info.fingerprint_sha256;
      reportServerStatus(match ? '与本机已记录指纹一致。' : '指纹发生变化，已停止。请联系管理员核查。', match ? 'ok' : 'err');
      output.scrollIntoView({ block: 'nearest' });
      return;
    }
    offerTrust(output, info, jump, false);
    reportServerStatus('请通过独立渠道核对指纹后再确认信任。');
    output.scrollIntoView({ block: 'nearest' });
  });
}

// A probe never carries the target credential. Only an explicit confirmation may
// also request a one-time authorization for saving this exact, complete draft.
function offerTrust(box, info, jump, retest) {
  const confirm = document.createElement('button');
  confirm.type = 'button';
  confirm.className = 'btn btn-soft btn-sm';
  confirm.textContent = retest ? '已核对，信任并继续检测' : '已核对并信任';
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
        // Users can still approve a fingerprint before entering SSH credentials.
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
          if (draft.page === 4) showApproval();
        }, ttl);
        draft.approval = { token: result.save_step_up_token, until: Date.now() + ttl, timer };
      }
      draft.trustVersion++;
      draft.known.push(info);
      trusted = true;
      confirm.remove();
      clearTest();
      reportServerStatus('指纹已保存。', 'ok');
    }, true);
    if (trusted && retest && wizard === draft && draft.page === 3 && !document.hidden) testDraft();
  });
  box.append(confirm);
}

function renderVerification() {
  const result = wizard.result;
  const isRdpDirect = currentAccessMode(form()) === 'rdp_direct';
  byId('srv-test').textContent = result ? '重新检测' : (isRdpDirect ? '测试 RDP 连接' : '开始检测');
  byId('srv-verification').textContent = result?.ok
    ? `${result.time} 检测通过`
    : (isRdpDirect ? '点击上方按钮直接验证 Windows RDP 端口、密码与 TLS 证书指纹（也可直接下一步离线保存）' : '未验证，可先离线保存（首次使用仍须核对指纹）');
}

function clearTest() {
  wizard.result = null;
  byId('srv-steps').replaceChildren();
  byId('srv-preview').replaceChildren();
  byId('srv-preview-path').value = '';
  renderVerification();
}

function testDraft() {
  const f = form();
  if (currentAccessMode(f) === 'rdp_direct') {
    runRequest(byId('srv-test'), async (opts, current) => {
      const draft = buildServerPayload(f);
      clearTest();
      reportServerStatus('正在直连 Windows RDP 并验证账号密码与 TLS 证书…');
      const res = await api.testServerRdpDraft(draft, opts);
      if (!current()) return;
      wizard.result = { ok: true, time: new Date().toLocaleString(), rdp: res };
      const fp = res.certificate?.fingerprint_sha256 || '';
      if (f.rdp_tls_fingerprint) {
        f.rdp_tls_fingerprint.value = fp;
      }
      const isStdRdp = !fp && /Standard RDP/i.test(res.negotiated_protocol || '');
      byId('srv-steps').innerHTML = `
        <div class="wizard-result" data-result="success">
          <span>RDP 网络连通与协议协商</span><b>通过</b>
          <span class="num">${esc(res.latency_ms)} ms</span>
        </div>
        <div class="wizard-result" data-result="${res.fingerprint_changed ? 'pending_confirm' : 'success'}">
          <span>${isStdRdp
            ? (res.fingerprint_changed
              ? '安全层协商（目标已降级为标准 RDP 安全层 RC4，无 TLS 证书；保存将清除旧固定指纹）'
              : '安全层协商（目标仅支持标准 RDP 安全层 RC4，无 TLS 证书）')
            : `TLS 证书指纹捕获${res.fingerprint_changed ? '（指纹已变化，保存将更新固定指纹）' : '（保存后自动固定防中间人）'}`}</span>
          <b>${isStdRdp ? (res.fingerprint_changed ? '已降级' : 'RC4 兼容') : (res.fingerprint_changed ? '已变更' : '已获取')}</b>
          <span class="num">${esc(res.negotiated_protocol || 'NLA')}</span>
          ${fp ? `<code>${esc(fp)}</code>` : ''}
        </div>
        <div class="wizard-result" data-result="success">
          <span>${isStdRdp ? 'Windows 远程桌面会话建立' : 'Windows 账号密码认证 (CredSSP/NLA)'}</span><b>通过</b>
          <span class="num">${esc(res.desktop_width)}×${esc(res.desktop_height)}</span>
        </div>`;
      renderVerification();
      reportServerStatus(
        isStdRdp
          ? `Windows RDP 连接通过（标准 RDP RC4 兼容模式）· ${res.latency_ms} ms · 可点「下一步」保存并立即远程操作桌面`
          : `Windows RDP 连接与密码校验通过 · ${res.latency_ms} ms · 可点「下一步」保存并立即远程操作桌面`,
        'ok',
      );
    });
    return;
  }

  runRequest(byId('srv-test'), async (opts, current) => {
    const draft = buildServerPayload(form());
    clearTest();
    reportServerStatus('正在检测连接、身份与目录…');
    let outcome;
    try {
      outcome = await api.testServerDraft(draft, opts);
    } catch (e) {
      if (!e.payload?.steps || e.code === 'config_conflict') throw e;
      outcome = e.payload;
    }
    if (!current()) return;
    wizard.result = { ok: outcome.ok, time: new Date().toLocaleString() };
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
        ${step.suggestion ? `<small>${esc(maskText(step.suggestion, form()))} · ${esc(step.error_code)}</small>` : ''}
      </div>`;
    }).join('');
    if (outcome.pending_confirm && outcome.untrusted_host_key && ['target', 'jump'].includes(outcome.untrusted_role)) {
      const row = byId('srv-steps').querySelector('[data-result="pending_confirm"]');
      if (row) offerTrust(row, outcome.untrusted_host_key, outcome.untrusted_role === 'jump', true);
    }
    if (!outcome.ok && /尚未获本机授权|bind-key|私钥主机隔离/.test(String(outcome.error || ''))) {
      const jumpFailed = (outcome.steps || []).some((s) => String(s.stage || '').startsWith('jump_') && s.status === 'failed');
      const keyInput = jumpFailed ? form().jump_private_key_path : form().private_key_path;
      const curKey = (keyInput?.value || '').trim().replace(/\.pub$/, '');
      const failedRow = byId('srv-steps').querySelector('[data-result="failed"]');
      const draftRef = wizard;
      if (curKey && failedRow) {
        const bindBtn = document.createElement('button');
        bindBtn.type = 'button';
        bindBtn.className = 'btn btn-primary btn-xs';
        bindBtn.style.marginTop = '6px';
        bindBtn.textContent = jumpFailed ? '一键授权跳板机私钥并重新检测' : '一键授权当前私钥并重新检测';
        bindBtn.addEventListener('click', async () => {
          let bound = false;
          await runRequest(bindBtn, async (_opts2, cur2) => {
            reportServerStatus('正在授权本机私钥用于运维连接…');
            const res = await api.bindLocalSshKey(curKey, 'ops', []);
            const { keys } = await api.listLocalSshKeys();
            if (!cur2()) return;
            state.localSshKeys = keys || [];
            if (jumpFailed) {
              fillServerField('jump_private_key_path', res?.display_path || curKey);
            } else {
              selectServerDetectedKey(res?.display_path || curKey);
            }
            bound = true;
            toast('已授权本机 SSH 私钥 (ops)，正在重新检测…', 'ok');
          }, true);
          if (bound && wizard === draftRef && draftRef.page === 3 && !document.hidden) testDraft();
        });
        failedRow.append(bindBtn);
      }
    }
    renderVerification();
    let statusMsg = outcome.ok ? `连接成功 · ${outcome.latency_ms} ms · ${outcome.remote_cwd}`
      : outcome.pending_confirm ? '核对指纹确认后继续检测'
        : outcome.error || '请按失败步骤修正后重试';
    if (outcome.ok && outcome.detected_os && outcome.detected_os !== (form().os?.value || 'linux')) {
      statusMsg += ` · 检测到目标更像 ${outcome.detected_os === 'windows' ? 'Windows Server' : 'Linux'}，建议回第 1 步切换操作系统`;
    }
    reportServerStatus(statusMsg, outcome.ok ? 'ok' : outcome.pending_confirm ? '' : 'err');
    byId('srv-steps').querySelector('[data-result="pending_confirm"], [data-result="failed"]')?.scrollIntoView({ block: 'nearest' });
  });
}

function browse(path) {
  runRequest(byId('srv-browse'), async (opts, current) => {
    const box = byId('srv-preview');
    box.replaceChildren();
    const draft = buildServerPayload(form(), 'browse');
    reportServerStatus('正在读取允许范围内的子目录…');
    const result = await api.browseServerDraft({ ...draft, path }, opts);
    if (!current()) return;
    renderPreview(box, result);
    reportServerStatus(result.truncated ? '目录较大，已截断。请缩小范围或直接输入完整路径。' : '仅显示目录，未读取文件内容。');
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

function renderReview(payload) {
  showApproval();
  const { ssh, capabilities: caps } = payload;
  const old = wizard.original;
  const describe = (hop, jump) => {
    if (!hop) return '直连';
    const trust = wizard.verified[jump ? 'jump' : 'target'] || (knownKey(jump) ? '已有记录' : '待核对');
    const policy = hop.host_key_policy || state.securitySettings.default_host_key_policy;
    return `${privateEndpoint(hop)} · ${esc(authText(hop.auth_method))} · ${esc(humanPolicy(policy))} · ${esc(trust)}`;
  };
  const paused = state.securityCheckup?.destructive_ops_paused;
  const rights = ['SFTP 读取'];
  for (const [key, label] of Object.entries(capabilities)) {
    if (!caps['allow_' + key]) continue;
    const blocked = (key === 'file_delete' && !state.securitySettings.allow_remote_delete) ||
      (key === 'remote_exec' && !state.securitySettings.allow_remote_exec);
    rights.push(label + (blocked ? '（总开关关闭）' : paused && key !== 'diagnostics' ? '（已暂停）' : ''));
  }
  const result = wizard.result;
  const isWin = isWindowsOs(payload.os);
  const isRdpDirect = isWin && payload.access_mode === 'rdp_direct';
  const rows = isRdpDirect
    ? [
        ['名称与编号', `${payload.name} · ${payload.id}`],
        ['接入模式', `Windows Server · 原生 RDP 远程桌面直连 (:${payload.rdp_port})`],
        ['目标地址', `${privateEndpoint({ host: ssh.host, port: payload.rdp_port, username: ssh.username })}${payload.rdp_domain ? ` · 域 ${esc(payload.rdp_domain)}` : ''}`, true],
        ['TLS 证书指纹', payload.rdp_tls_fingerprint || '首次连接或检测后自动固定'],
        ['本机共享目录', payload.rdp_shared_dir || '未配置（可在桌面操作前随时配置）'],
        ['最近检测', result?.ok ? `${result.time} RDP 账号密码校验通过` : '未检测（保存后打开桌面时自动连接验证）'],
      ]
    : [
        ['名称与编号', `${payload.name} · ${payload.id}`],
        ['操作系统', isWin ? `Windows Server (${payload.access_mode === 'ssh_and_rdp' ? `SSH + RDP 直连 :${payload.rdp_port}` : `OpenSSH${caps.allow_rdp ? ` · RDP 隧道 :${payload.rdp_port}` : ''}`})` : 'Linux / Unix'],
        ['目标', describe(ssh, false), true],
        ['跳板机', describe(ssh.jump_host, true), true],
        ['最近检测', (result?.time || '') + (result?.ok ? ' 通过' : ' 未验证 · 仅可严格校验离线保存，首次使用仍需核验')],
        ['默认目录', payload.default_path ? formatClientDisplayPath(payload.os, payload.default_path) : (isWin ? '磁盘列表 (/)' : '远端主目录')],
        ['允许范围', caps.allowed_paths.map((p) => formatClientDisplayPath(payload.os, p)).join('、') || '访问范围取决于远端账号'],
        ...(isWin && payload.rdp_shared_dir ? [['RDP 共享目录', payload.rdp_shared_dir]] : []),
        ['生效权限', rights.join('、') + '。远端写权限未核实'],
      ];
  byId('srv-summary').innerHTML = rows.map(([label, value, endpointHtml]) =>
    `<dt>${label}</dt><dd>${endpointHtml ? value : esc(maskText(value, form()))}</dd>`,
  ).join('');
  if (!old) return;
  const changes = [];
  const compare = (label, a, b) => {
    if (JSON.stringify(a ?? null) !== JSON.stringify(b ?? null)) changes.push(label);
  };
  for (const [key, label] of Object.entries({
    name: '名称', os: '操作系统', access_mode: '接入模式', group: '分组', tags: '标签', notes: '备注',
    default_path: '默认目录', rdp_port: 'RDP 端口', rdp_target_host: 'RDP 目标主机',
    rdp_domain: 'Windows 域', rdp_shared_dir: 'RDP 共享目录', rdp_tls_fingerprint: 'RDP 证书指纹',
  })) {
    compare(label, old[key], payload[key]);
  }
  for (const [label, before, after] of [['目标', old.ssh, ssh], ['跳板机', old.ssh.jump_host, ssh.jump_host]]) {
    if (!before || !after) {
      if (before || after) changes.push((after ? '启用' : '关闭') + label);
      continue;
    }
    for (const [field, title] of Object.entries({ host: '地址', port: '端口', username: '账号', auth_method: '认证方式',
      host_key_policy: '指纹策略', private_key_path: '私钥', password_ref: '密码', passphrase_ref: '口令',
      connect_timeout_secs: '连接超时', io_timeout_secs: '读写超时', keepalive_interval_secs: '保活' })) {
      compare(label + title, before[field], after[field]);
    }
  }
  compare('允许范围', old.capabilities.allowed_paths, caps.allowed_paths);
  for (const [key, label] of Object.entries(capabilities)) {
    const field = 'allow_' + key;
    compare((caps[field] ? '开启' : '关闭') + label, old.capabilities[field], caps[field]);
  }
  byId('srv-diff').textContent = changes.length ? '本次变更 · ' + changes.join('、') : '未更改配置';
}

function save() {
  runRequest(byId('srv-next'), async (opts, current) => {
    const f = form();
    const payload = buildServerPayload(f);
    if (!wizard.result?.ok && payload.access_mode !== 'rdp_direct') {
      for (const policy of [f.host_key_policy, ...(f.use_jump_host.checked ? [f.jump_host_key_policy] : [])]) {
        if (policy.value !== 'strict') serverFieldError(policy, '尚未完整检测。请将两端设为严格校验，或完成检测后再保存。');
      }
    }
    reportServerStatus('正在保存…');
    const approval = wizard.approval;
    clearApproval();
    showApproval();
    if (approval && Date.now() < approval.until) opts.stepUpToken = approval.token;
    await api.saveServer(payload, opts);
    if (!current()) return;
    const saved = { id: payload.id, path: payload.default_path || '', accessMode: payload.access_mode || 'ssh' };
    const savedName = maskText(payload.name, f);
    resetDraft();
    const done = wizard = { saved };
    byId('server-modal-title').textContent = '保存成功';
    byId('srv-saved').textContent = `已保存「${savedName}」`;
    showPage(5);
    byId('srv-next').disabled = true;
    try {
      await callbacks.onSaved(saved.id);
      if (wizard === done) byId('srv-next').disabled = false;
    } catch (e) {
      if (wizard === done) reportServerStatus('已保存，请刷新列表后操作。', 'err');
    }
  }, true);
}

function onFieldChange({ target, type }) {
  if (!wizard || wizard.saved || wizard.request?.commit) return;
  const f = form();
  const name = target.name;
  if (target.id === 'srv-preview-path') {
    cancelRequest();
    byId('srv-preview').replaceChildren();
    reportServerStatus('');
    return;
  }
  if (!name || name === 'confirm_scope') return;
  if (name === 'rdp_port_step1' || name === 'rdp_port') syncRdpPortInputs(f, name);
  if (['ssh_host', 'rdp_port_step1', 'rdp_port', 'access_mode', 'os'].includes(name) && f.rdp_tls_fingerprint) {
    f.rdp_tls_fingerprint.value = '';
  }
  clearApproval();
  if (name === 'id') wizard.manualId = Boolean(target.value.trim());
  // Retain credentials only within one identity. Never silently replay a typed
  // password to a different endpoint or key after editing the connection.
  if (name === 'use_jump_host' && !target.checked) {
    f.jump_inline_password.value = '';
    f.jump_inline_passphrase.value = '';
  }
  const activeRdpPort = f.rdp_port_step1?.value || f.rdp_port?.value || '3389';
  for (const prefix of ['', 'jump_']) {
    const addr = prefix || 'ssh_';
    const portVal = !prefix && currentAccessMode(f) === 'rdp_direct' ? activeRdpPort : f[addr+'port'].value;
    const identity = [f[addr+'host'].value.trim().toLowerCase(), portVal, f[addr+'username'].value.trim()];
    for (const slot of ['inline_password', 'inline_passphrase']) {
      const field = f[prefix+slot];
      const scope = slot === 'inline_password' ? identity : [...identity, f[prefix+'private_key_path'].value.trim()];
      const bound = wizard.credentialScopes.get(field);
      if (target !== field && bound?.some((v, i) => v && scope[i] !== v)) field.value = '';
      // If the account was initially blank, wait for the completed value before binding it.
      if (!field.value) wizard.credentialScopes.delete(field);
      else if (target === field || type === 'change') wizard.credentialScopes.set(field, scope);
    }
  }
  const directory = ['default_path', 'cap_allowed_paths'].includes(name);
  const capability = name.startsWith('cap_') && !directory;
  const rdpTunnelSetting = currentAccessMode(f) !== 'rdp_direct'
    && ['rdp_port', 'rdp_target_host', 'rdp_domain', 'rdp_shared_dir'].includes(name);
  if (!capability && !rdpTunnelSetting && !['name', 'group', 'tags', 'notes'].includes(name)) {
    cancelRequest();
    clearTest();
    if (!directory) {
      wizard.verified = {};
      clearServerFingerprints(f);
    }
    if (directory || /(_host|_port|_username)$/.test(name)) f.confirm_scope.checked = false;
  }
  if (wizard.page === 1) showDuplicate(f);
  if (wizard.page === 4 && (capability || rdpTunnelSetting)) {
    try { renderReview(buildServerPayload(f)); } catch {}
  }
  if (['private_key_path', 'ssh_host', 'ssh_port', 'auth_method'].includes(name)) {
    renderServerDetectedKeys();
  }
  syncServerSections(f);
  reportServerStatus('');
}

export function initServerModalControls(handlers) {
  callbacks = handlers;
  const f = form();
  const modal = byId('server-modal');
  new MutationObserver(() => {
    if (modal.classList.contains('hidden')) resetDraft();
  }).observe(modal, { attributes: true, attributeFilter: ['class'] });
  window.addEventListener('focus', () => {
    if (!wizard || wizard.saved || modal.classList.contains('hidden')) return;
    if (f.auth_method.value !== 'password') refreshServerLocalKeys();
  });
  for (const field of [f.ssh_host, f.jump_host]) {
    field.addEventListener('change', () => parseEndpoint(f, field === f.jump_host));
    field.addEventListener('paste', (e) => {
      const text = e.clipboardData?.getData('text').trim();
      if (text && /\s/.test(text)) {
        const parsed = /^ssh\s+/i.test(text) ? parseSshEndpoint(text) : null;
        if (!parsed?.host) {
          e.preventDefault();
          reportServerStatus('仅支持粘贴主机地址或 SSH 连接命令，密码请单独填写。', 'err');
        } else {
          setTimeout(() => parseEndpoint(f, field === f.jump_host), 0);
        }
      }
    });
  }
  f.addEventListener('input', onFieldChange);
  f.addEventListener('change', onFieldChange);
  f.addEventListener('click', (e) => {
    const btn = e.target.closest('button');
    if (!btn || !wizard) return;
    const d = btn.dataset;
    if (d.step) navigate(Number(d.step));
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
        toast(`已刷新本机私钥列表（发现 ${state.localSshKeys.length} 把）`, 'ok');
      });
    }
    if (d.action === 'srv-bind-key') {
      let keyPath = String(d.path || f.private_key_path.value || '').trim();
      if (keyPath.endsWith('.pub') && keyPath.length > 4) keyPath = keyPath.slice(0, -4);
      runRequest(btn, async (_opts, current) => {
        reportServerStatus('正在授权本机私钥用于运维连接…');
        const res = await api.bindLocalSshKey(keyPath, 'ops', []);
        const { keys } = await api.listLocalSshKeys();
        if (!current()) return;
        state.localSshKeys = keys || [];
        selectServerDetectedKey(res?.display_path || keyPath);
        reportServerStatus('私钥已授权为运维用途 (ops)，可直接检测连接。', 'ok');
        toast('已授权本机 SSH 私钥 (ops)', 'ok');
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
        if (strippedPub) toast('检测到选择了 .pub 公钥，已自动切换为对应的私钥文件', 'ok');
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
  byId('srv-stop').onclick = () => {
    cancelRequest();
    reportServerStatus('已停止本次操作。');
  };
  byId('srv-back').onclick = () => navigate(wizard.page - 1);
  byId('srv-check-next').onclick = () => {
    navigate(3);
    if (wizard?.page === 3) testDraft();
  };
  byId('srv-test').onclick = testDraft;
  byId('srv-browse').onclick = () => browse(byId('srv-preview-path').value.trim());
  byId('srv-preview-path').onkeydown = (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      byId('srv-browse').click();
    }
  };
  f.addEventListener('submit', (ev) => {
    ev.preventDefault();
    if (!wizard || wizard.request) return;
    if (wizard.saved) {
      closeModal('server-modal');
      if (wizard.saved.accessMode === 'rdp_direct' && callbacks.openRdp) {
        callbacks.openRdp(wizard.saved.id);
      } else {
        callbacks.openFiles(wizard.saved.id, wizard.saved.path);
      }
    } else if (wizard.page === 4) save();
    else navigate(wizard.page + 1);
  });

  initWinSetupModal();
}

/* =========================================================================
 * Windows Server OpenSSH One-Click Setup Script Generator Modal
 * ========================================================================= */
let winSetupBound = false;

export async function generateWinSetupScriptAction() {
  const f = byId('win-setup-form');
  const out = byId('win-setup-output');
  const st = byId('ws-status');
  const btn = byId('win-setup-gen-btn');
  if (!f || !out) return;
  const payload = {
    ssh_port: Math.max(1, Math.min(65535, Number(f.ssh_port?.value) || 22)),
    allowed_client_ip: (f.allowed_client_ip?.value || '').trim() || null,
    username: (f.username?.value || '').trim() || null,
    create_user: Boolean(f.create_user?.checked),
    public_key: (f.public_key?.value || '').trim() || null,
    backup_dir: (f.backup_dir?.value || '').trim() || null,
    enable_rdp_tunnel: Boolean(f.enable_rdp_tunnel?.checked),
  };
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  if (st) st.textContent = '生成中…';
  try {
    const res = await api.generateWindowsSetupScript(payload);
    out.textContent = res.script || '';
    if (st) st.textContent = '已生成，可直接复制并在目标 Windows 管理员 PowerShell 中运行';
  } catch (e) {
    if (st) st.textContent = e.message || '生成失败';
    if (!e.staleSession) toast('生成脚本失败：' + e.message, 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

export function openWinSetupModal(from = '') {
  const f = byId('win-setup-form');
  if (!f) return;
  f.reset();
  if (from === 'server') {
    const sf = form();
    if (sf?.ssh_port?.value) f.ssh_port.value = sf.ssh_port.value;
    if (sf?.ssh_username?.value) f.username.value = sf.ssh_username.value.trim();
    if (sf?.default_path?.value) f.backup_dir.value = formatClientDisplayPath('windows', sf.default_path.value);
    f.enable_rdp_tunnel.checked = true;
  } else if (from === 'job') {
    const jf = byId('job-form');
    if (jf?.ssh_port?.value) f.ssh_port.value = jf.ssh_port.value;
    if (jf?.ssh_username?.value) f.username.value = jf.ssh_username.value.trim();
    if (jf?.remote_path?.value) f.backup_dir.value = formatClientDisplayPath('windows', jf.remote_path.value);
    f.enable_rdp_tunnel.checked = false;
  }
  openModal('win-setup-modal');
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

function initWinSetupModal() {
  if (winSetupBound) return;
  const f = byId('win-setup-form');
  if (!f) return;
  winSetupBound = true;
  f.addEventListener('submit', (ev) => {
    ev.preventDefault();
    generateWinSetupScriptAction();
  });
}
