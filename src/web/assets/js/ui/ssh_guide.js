/**
 * Unified, dual-OS (macOS / Windows client × Linux / Windows target) interactive SSH key guide.
 * Zero inline JS; privacy-aware display with exact raw copy payloads.
 */
import { esc } from '../lib/escape.js';
import { maskText, patchStableHtml } from '../privacy.js';
import { isWindowsOs } from '../lib/remote_path.js';

export function detectClientOs(preferred = '') {
  if (preferred === 'macos' || preferred === 'windows') return preferred;
  const ua = typeof navigator !== 'undefined'
    ? `${navigator.userAgent || ''} ${navigator.platform || ''}`.toLowerCase()
    : '';
  return ua.includes('win') ? 'windows' : 'macos';
}

function quoteIfSpaces(str) {
  return /\s/.test(str) ? `"${str}"` : str;
}

function normalizeKeyPaths(rawKey, purpose, clientOs) {
  const defaultName = purpose === 'backup' ? 'id_ed25519_backup' : 'id_ed25519_ops';
  const clean = String(rawKey || '').trim().replace(/\.pub$/i, '');
  if (!clean) {
    if (clientOs === 'windows') {
      return {
        priv: `$env:USERPROFILE\\.ssh\\${defaultName}`,
        pub: `$env:USERPROFILE\\.ssh\\${defaultName}.pub`,
        displayPriv: `C:\\Users\\你的用户名\\.ssh\\${defaultName}`,
        keyName: defaultName,
      };
    }
    return {
      priv: `~/.ssh/${defaultName}`,
      pub: `~/.ssh/${defaultName}.pub`,
      displayPriv: `~/.ssh/${defaultName}`,
      keyName: defaultName,
    };
  }
  const baseName = clean.split(/[/\\]/).pop() || defaultName;
  if (clientOs === 'windows') {
    const winPriv = clean.startsWith('~/') || clean.startsWith('~\\')
      ? `$env:USERPROFILE\\${clean.slice(2).replace(/\//g, '\\')}`
      : clean.replace(/\//g, '\\');
    return {
      priv: winPriv,
      pub: `${winPriv}.pub`,
      displayPriv: winPriv,
      keyName: baseName,
    };
  }
  return {
    priv: clean,
    pub: `${clean}.pub`,
    displayPriv: clean,
    keyName: baseName,
  };
}

/**
 * Computes exact client-OS and target-OS tailored SSH key setup steps & copyable commands.
 */
export function buildSshGuideSpec({
  clientOs = '',
  targetOs = 'linux',
  host = '',
  port = 22,
  user = '',
  keyPath = '',
  purpose = 'ops',
  pubKeyContent = '',
} = {}) {
  const cOs = detectClientOs(clientOs);
  const tWin = isWindowsOs(targetOs);
  const cleanHost = String(host || '').trim() || '192.0.2.10';
  const cleanPort = Number(port) || 22;
  const cleanUser = String(user || '').trim() || (tWin ? 'Administrator' : (purpose === 'backup' ? 'backup-ro' : 'ops'));
  const kp = normalizeKeyPaths(keyPath, purpose, cOs);
  const portFlag = cleanPort !== 22 ? `-p ${cleanPort} ` : '';
  const targetRef = `${cleanUser}@${cleanHost}`;

  const genCmd = cOs === 'windows'
    ? `ssh-keygen -t ed25519 -C "mavltbackup-${purpose}" -f "${kp.priv}"`
    : `ssh-keygen -t ed25519 -C "mavltbackup-${purpose}" -f ${quoteIfSpaces(kp.priv)}`;

  const showPubCmd = cOs === 'windows'
    ? `Get-Content "${kp.pub}"`
    : `cat ${quoteIfSpaces(kp.pub)}`;

  let uploadCmd = '';
  let uploadAltCmd = '';
  let uploadTitle = '';
  let uploadHint = '';

  if (!tWin) {
    // Target is Linux / Unix
    if (cOs === 'windows') {
      uploadTitle = '在 Windows PowerShell 一键上传 .pub 公钥到 Linux 服务器';
      uploadCmd = `Get-Content "${kp.pub}" | ssh ${portFlag}${targetRef} "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"`;
      uploadHint = 'Windows 默认没有 ssh-copy-id，直接复制上方 PowerShell 管道命令并输入一次服务器密码即可完成部署。';
    } else {
      uploadTitle = '在 macOS 终端把 .pub 公钥上传到 Linux 服务器';
      uploadCmd = `ssh-copy-id ${portFlag}-i ${quoteIfSpaces(kp.pub)} ${targetRef}`;
      uploadAltCmd = `cat ${quoteIfSpaces(kp.pub)} | ssh ${portFlag}${targetRef} "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"`;
      uploadHint = '执行后输入一次服务器密码即可自动写入 ~/.ssh/authorized_keys 并修复 600 权限（只传 .pub 公钥，私钥留本机）。';
    }
  } else {
    // Target is Windows Server OpenSSH
    uploadTitle = '把本机 .pub 公钥写入目标 Windows 服务器（自动区分管理员与普通用户）';
    uploadCmd = showPubCmd;
    uploadHint = '重要避坑：Windows 管理员组账号公钥必须写入 C:\\ProgramData\\ssh\\administrators_authorized_keys 且需严格 ACL；强烈建议直接点下方「打开 Windows 配置脚本」，脚本会自动写入并修复权限。';
  }

  const fpCmd = tWin
    ? `Get-ChildItem 'C:\\ProgramData\\ssh\\ssh_host_*_key.pub' | ForEach-Object { ssh-keygen -lf $_.FullName }`
    : 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub';

  return {
    clientOs: cOs,
    targetIsWindows: tWin,
    terminalHint: cOs === 'windows'
      ? '在你的 Windows 电脑：右键「开始菜单」→ 打开「终端 / PowerShell」'
      : '在你的 Mac 电脑：按 ⌘+空格 搜索打开「终端 (Terminal)」',
    keyLocationHint: cOs === 'windows'
      ? `生成后会出现两个文件（位于 ${kp.displayPriv}）：无后缀为私钥、.pub 为公钥；提示输入口令时连续回车即可。`
      : `生成后会出现两个文件（位于 ${kp.displayPriv}）：无后缀为私钥、.pub 为公钥；提示输入口令时连续回车即可。`,
    genCmd,
    showPubCmd,
    uploadTitle,
    uploadCmd,
    uploadAltCmd,
    uploadHint,
    fpCmd,
    pubKeyContent: String(pubKeyContent || '').trim(),
    purposeLabel: purpose === 'backup' ? '备份专用 (backup)' : '运维专用 (ops)',
  };
}

/**
 * Renders an inline, interactive SSH key setup guide inside a form container (`server` or `job`).
 */
export function renderInlineSshGuide(container, {
  scope = 'server',
  clientOs = '',
  targetOs = 'linux',
  host = '',
  port = 22,
  user = '',
  keyPath = '',
  purpose = 'ops',
  pubKeyContent = '',
  formEl = null,
} = {}) {
  if (!container) return;
  const spec = buildSshGuideSpec({ clientOs, targetOs, host, port, user, keyPath, purpose, pubKeyContent });
  const mask = (v) => maskText(v, formEl);
  const fromAttr = scope === 'job' ? 'job' : 'server';

  const html = `
    <div class="skg-header">
      <div class="skg-os-switch" role="tablist" aria-label="切换本机系统">
        <span class="skg-os-lbl">我的电脑：</span>
        <button type="button" class="skg-os-btn ${spec.clientOs === 'macos' ? 'active' : ''}" data-action="ssh-guide-set-os" data-scope="${esc(scope)}" data-os="macos">macOS 终端</button>
        <button type="button" class="skg-os-btn ${spec.clientOs === 'windows' ? 'active' : ''}" data-action="ssh-guide-set-os" data-scope="${esc(scope)}" data-os="windows">Windows PowerShell</button>
      </div>
      <span class="inline-badge ${spec.targetIsWindows ? 'run' : 'neutral'}">目标：${spec.targetIsWindows ? 'Windows OpenSSH' : 'Linux / Unix'}</span>
    </div>

    <div class="skg-step">
      <span class="skg-num">1</span>
      <div class="skg-body">
        <strong>${esc(spec.terminalHint)}，生成 Ed25519 密钥对</strong>
        <div class="skg-cmd">
          <code class="mono">${esc(spec.genCmd)}</code>
          <button type="button" class="btn btn-subtle btn-xs" data-action="copy-text" data-copy="${esc(spec.genCmd)}" data-label="已复制生成密钥命令">复制</button>
        </div>
        <span class="skg-note">${esc(spec.keyLocationHint)}</span>
      </div>
    </div>

    <div class="skg-step">
      <span class="skg-num">2</span>
      <div class="skg-body">
        <strong>${esc(spec.uploadTitle)}</strong>
        ${spec.targetIsWindows && spec.pubKeyContent ? `
        <div class="skg-pub-ready">
          <span class="inline-badge ok">✓ 已读取到本机 .pub 公钥</span>
          <button type="button" class="btn btn-soft btn-xs" data-action="copy-text" data-copy="${esc(spec.pubKeyContent)}" data-label="已复制本机 .pub 公钥内容">复制 .pub 公钥</button>
          <button type="button" class="btn btn-primary btn-xs" data-action="open-win-setup-script" data-from="${esc(fromAttr)}">带入 Windows 一键脚本</button>
        </div>` : `
        <div class="skg-cmd">
          <code class="mono">${esc(mask(spec.uploadCmd))}</code>
          <button type="button" class="btn btn-subtle btn-xs" data-action="copy-text" data-copy="${esc(spec.uploadCmd)}" data-label="已复制部署公钥命令">复制</button>
        </div>`}
        ${spec.uploadAltCmd ? `
        <div class="skg-alt-row">
          <span class="muted">若提示无 ssh-copy-id：</span>
          <button type="button" class="link-btn" data-action="copy-text" data-copy="${esc(spec.uploadAltCmd)}" data-label="已复制通用上传命令">复制通用管道命令</button>
        </div>` : ''}
        ${spec.targetIsWindows && !spec.pubKeyContent ? `
        <div class="skg-alt-row">
          <button type="button" class="btn btn-soft btn-xs" data-action="open-win-setup-script" data-from="${esc(fromAttr)}">打开 Windows 一键配置脚本（自动配权限）</button>
        </div>` : ''}
        <span class="skg-note">${esc(spec.uploadHint)}</span>
      </div>
    </div>

    <div class="skg-step">
      <span class="skg-num">3</span>
      <div class="skg-body">
        <strong>点上方「刷新」选无 <code>.pub</code> 后缀的私钥，点「一键授权」（${esc(spec.purposeLabel)}）</strong>
        <span class="skg-note">仅授权本机读取该私钥；若误选 <code>.pub</code> 公钥，表单会自动帮您切回私钥路径。</span>
      </div>
    </div>

    <div class="skg-step">
      <span class="skg-num">4</span>
      <div class="skg-body">
        <strong>点击「测试连接」并核对目标主机 SHA-256 指纹</strong>
        <div class="skg-cmd">
          <code class="mono">${esc(spec.fpCmd)}</code>
          <button type="button" class="btn btn-subtle btn-xs" data-action="copy-text" data-copy="${esc(spec.fpCmd)}" data-label="已复制指纹核对命令">复制</button>
        </div>
      </div>
    </div>`;

  patchStableHtml(container, html);
}
