import { displayName, maskText, patchStableHtml } from '../privacy.js';
import { api, getSessionGen } from '../api.js';
import { state } from '../store.js';
import { computeLineDiff } from '../lib/diff.js';
import { downloadBlob } from '../lib/download.js';
import { modKey } from '../lib/platform.js';
import { getJsonPref, PREF_KEYS, setJsonPref, setPref } from '../lib/prefs.js';
import {
  breadcrumbSegmentsForOs,
  formatClientDisplayPath,
  isWindowsOs,
  joinClientRemotePath,
  parentClientRemotePath,
} from '../lib/remote_path.js';
import {
  esc,
  fmtBytes,
  fmtDuration,
  fmtSpeed,
  fmtUnix,
  humanizeError,
  ICONS,
} from '../formatters.js';
import { syncCustomSelect } from '../ui/dropdown.js';
import { askConfirm, closeModal, closePopovers, copyText, hasOpenModal, isModalOpen, openModal, openReport, toast } from '../ui/modal.js';
import {
  initCommandHelpModalListeners,
  initFileTerminalBridge,
  notifyTerminalDirSync,
  openCommandHelp,
  refreshCommandHelpUI,
  renderFileTerminalSurface,
  resetEphemeralTerminalUI,
  toggleTerminalFullscreen,
  toggleTerminalSearch,
} from './files_terminal.js';
import { renderSecurityPolicyUI } from './secondary.js';
import { renderTopbarProgress } from './alerts_logs.js';

/**
 * Desktop-Grade Zero-Reflow Remote SFTP Explorer:
 * - Instant Double-Click & Zero-Reflow Selection (`patchSelectionDOM`)
 * - Cohesive Loading UX: Shimmer Skeletons, Top Bar, Floating Glass Busy Pill, Live Upload/Download Transfer Dock, Immediate Modal Loaders
 * - Internal Drag-and-Drop Move onto Folders/Sidebar/Breadcrumbs + External Desktop File/Folder Upload
 * - Streaming Folder/Multi-Item `.tar.gz` Download, Content Grep Search, Inline Image Preview, Batch Chmod
 * - Online Script/Config Editor with Find/Replace (⌘F), JSON Formatter, Backup Script Templates & Dirty Guard
 * - Remote Delete Master Switch (Default OFF / Locked at Frontend & Backend!)
 */

const SCRIPT_TEMPLATES = {
  mysql: `#!/bin/bash
set -euo pipefail
# MySQL / MariaDB 导出备份模板（建议凭据写在 ~/.my.cnf 中，避免明文密码）
DB_NAME="your_database"
OUT_FILE="\${DB_NAME}-$(date +%F-%H%M%S).sql.gz"
mysqldump --single-transaction --quick --routines --triggers "$DB_NAME" | gzip -c > "$OUT_FILE"
sha256sum "$OUT_FILE" > "\${OUT_FILE}.sha256"
echo "Backup created: $OUT_FILE"
`,
  postgres: `#!/bin/bash
set -euo pipefail
# PostgreSQL 导出归档模板
DB_NAME="your_database"
OUT_FILE="\${DB_NAME}-$(date +%F-%H%M%S).dump"
pg_dump -Fc -f "$OUT_FILE" "$DB_NAME"
sha256sum "$OUT_FILE" > "\${OUT_FILE}.sha256"
echo "Backup created: $OUT_FILE"
`,
  tar: `#!/bin/bash
set -euo pipefail
# 目录打包压缩备份模板
SRC_DIR="/var/www/app"
OUT_FILE="app-$(date +%F-%H%M%S).tar.gz"
tar -czf "$OUT_FILE" -C "$(dirname "$SRC_DIR")" "$(basename "$SRC_DIR")"
sha256sum "$OUT_FILE" > "\${OUT_FILE}.sha256"
echo "Archive created: $OUT_FILE"
`,
  docker: `#!/bin/bash
set -euo pipefail
# Docker 数据卷冷备模板
VOLUME_NAME="app_data"
OUT_FILE="\${VOLUME_NAME}-$(date +%F-%H%M%S).tar.gz"
docker run --rm -v "\${VOLUME_NAME}:/data:ro" -v "$(pwd):/backup" alpine \\
  tar -czf "/backup/\${OUT_FILE}" -C /data .
echo "Docker volume backup created: $OUT_FILE"
`,
  nginx: `server {
    listen 80;
    server_name example.com;

    client_max_body_size 64m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
`,
  systemd: `[Unit]
Description=My Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ops
WorkingDirectory=/srv/app
ExecStart=/srv/app/bin/server
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`,
  win_sqlserver: `#Requires -Version 5.1
# Windows SQL Server 自动导出并生成 SHA-256 校验文件模板（UTF-8）
$ErrorActionPreference = 'Stop'
$Instance = 'localhost'
$Database = 'YourDatabase'
$OutDir   = 'D:\\SQLBackups'
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$Stamp   = Get-Date -Format 'yyyyMMdd-HHmmss'
$BakFile = Join-Path $OutDir "$Database-$Stamp.bak"
$Sql     = "BACKUP DATABASE [$Database] TO DISK = N'$BakFile' WITH INIT, COMPRESSION, CHECKSUM, STATS = 10;"
sqlcmd -S $Instance -E -Q $Sql

$Hash = (Get-FileHash -Algorithm SHA256 -Path $BakFile).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText("$BakFile.sha256", "$Hash  $(Split-Path $BakFile -Leaf)\`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Output "Backup created: $BakFile"
`,
  win_dir_zip: `#Requires -Version 5.1
# Windows 业务目录压缩归档并生成 SHA-256 校验模板
$ErrorActionPreference = 'Stop'
$SrcDir  = 'D:\\AppData'
$OutDir  = 'D:\\Backups'
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$Stamp   = Get-Date -Format 'yyyyMMdd-HHmmss'
$ZipFile = Join-Path $OutDir "appdata-$Stamp.zip"
Compress-Archive -Path (Join-Path $SrcDir '*') -DestinationPath $ZipFile -CompressionLevel Optimal -Force

$Hash = (Get-FileHash -Algorithm SHA256 -Path $ZipFile).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText("$ZipFile.sha256", "$Hash  $(Split-Path $ZipFile -Leaf)\`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Output "Archive created: $ZipFile"
`,
};

function isArchiveName(name) {
  const l = String(name || '').toLowerCase();
  return ['.tar.gz', '.tgz', '.tar', '.zip'].some((ext) => l.endsWith(ext));
}

function isImageName(name) {
  const l = String(name || '').toLowerCase();
  return ['.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.bmp', '.ico'].some((ext) => l.endsWith(ext));
}

function isCompressedVisual(name) {
  const l = String(name || '').toLowerCase();
  return ['.gz', '.tgz', '.tar', '.zip', '.bz2', '.xz', '.7z', '.zst', '.dump', '.rdb', '.bak'].some((ext) => l.endsWith(ext));
}

function isLogLikeName(name) {
  const l = String(name || '').toLowerCase();
  return l.endsWith('.log') || l.includes('.log.') || l.endsWith('.out') || l.endsWith('.err');
}

function fileTypeLabel(e) {
  if (e.is_dir) return '文件夹';
  if (e.is_script) return 'Shell 脚本';
  if (isImageName(e.name)) return '图片';
  if (isArchiveName(e.name)) return '压缩归档';
  if (isLogLikeName(e.name)) return '日志文件';
  const dot = e.name.lastIndexOf('.');
  if (dot > 0 && dot < e.name.length - 1) return `${e.name.slice(dot + 1).toUpperCase()} 文件`;
  return e.is_symlink ? '符号链接' : '文件';
}

function entryIcon(e) {
  if (e.is_dir) return `<span class="fm-ico dir">${ICONS.folder}</span>`;
  if (e.is_script) return `<span class="fm-ico script">${ICONS.terminal}</span>`;
  if (isCompressedVisual(e.name)) return `<span class="fm-ico archive">${ICONS.archive}</span>`;
  if (e.is_text_like) return `<span class="fm-ico text">${ICONS.fileCode}</span>`;
  return `<span class="fm-ico">${ICONS.cloud}</span>`;
}

function joinPosix(dir, name) {
  const srv = getActiveFilesServer();
  return joinClientRemotePath(srv?.os || 'linux', dir, name);
}

function parentPosix(path) {
  const srv = getActiveFilesServer();
  return parentClientRemotePath(srv?.os || 'linux', path);
}

/* =========================================================================
 * Cohesive Loading Feedback (Zero-Reflow Busy Pill + Shimmer Skeletons)
 * ========================================================================= */
function setFilesBusy(on, label = '正在处理…') {
  const dz = document.getElementById('files-dropzone');
  const bar = document.getElementById('fm-loading-bar');
  const pill = document.getElementById('fm-busy-pill');
  const txt = document.getElementById('fm-busy-text');
  if (txt && on) txt.textContent = label;
  bar?.classList.toggle('hidden', !on);
  pill?.classList.toggle('hidden', !on);
  dz?.classList.toggle('is-busy', on);
}

function renderSkeletonRows() {
  return `<div class="fm-tbl-box">${Array.from({ length: 8 })
    .map(
      (_, i) => `
      <div class="skel-row">
        <div class="skel skel-bar" style="width:16px"></div>
        <div class="skel skel-bar" style="width:${48 + ((i * 19) % 38)}%"></div>
        <div class="skel skel-bar" style="width:65%"></div>
        <div class="skel skel-bar" style="width:72%"></div>
        <div class="skel skel-bar" style="width:82%"></div>
        <div class="skel skel-bar" style="width:70%"></div>
      </div>`,
    )
    .join('')}</div>`;
}

/* =========================================================================
 * Remote Delete Master Switch (Default OFF / Locked!)
 * ========================================================================= */
function isRemoteDeleteAllowed() {
  return Boolean(state.securitySettings?.allow_remote_delete);
}

function isEffectiveDeleteAllowed(srv = getActiveFilesServer()) {
  return isRemoteDeleteAllowed() && Boolean(srv?.capabilities?.allow_file_delete);
}

export function syncDeleteLockUI() {
  const globalOn = isRemoteDeleteAllowed();
  const srv = getActiveFilesServer();
  const srvAllowsDelete = Boolean(srv?.capabilities?.allow_file_delete);
  const effectiveOn = globalOn && srvAllowsDelete;
  const btn = document.getElementById('fm-delete-lock-btn');
  if (btn) {
    btn.classList.toggle('locked', !effectiveOn);
    btn.classList.toggle('unlocked', effectiveOn);
    if (!globalOn) {
      btn.textContent = '删除已锁';
      btn.title = '远端删除总开关已关闭，点击解锁';
    } else if (srv && !srvAllowsDelete) {
      btn.textContent = '此主机禁删';
      btn.title = '当前服务器未开启删除权限';
    } else {
      btn.textContent = '允许删除';
      btn.title = '点击重新锁定';
    }
  }
  const roPill = document.getElementById('fm-ro-pill');
  if (roPill) {
    roPill.classList.toggle('hidden', !srv || Boolean(srv.capabilities?.allow_file_write));
  }
  renderSecurityPolicyUI();
  updateCommandStrip();
  if (state.filesViewMode === 'terminal' && srv) {
    notifyTerminalDirSync(srv, state.filesPath);
  }
  refreshCommandHelpUI();
}

export async function setRemoteDeleteMasterSwitch(wantOn) {
  if (wantOn) {
    const ok = await askConfirm({
      title: '允许删除远端文件？',
      desc: '开启后可删除服务器文件与目录，系统关键目录仍受保护。建议用完关闭。',
      okText: '允许删除',
    });
    if (!ok) {
      syncDeleteLockUI();
      return;
    }
  }
  try {
    const res = await api.updateSecuritySettings({ allow_remote_delete: !!wantOn });
    state.securitySettings.allow_remote_delete = Boolean(res.allow_remote_delete);
    syncDeleteLockUI();
    toast(
      state.securitySettings.allow_remote_delete
        ? '已允许删除远端文件'
        : '已锁定远端删除',
      'ok',
    );
  } catch (e) {
    syncDeleteLockUI();
    toast('切换删除总开关失败：' + humanizeError(e.message), 'err');
  }
}

export function toggleRemoteDeleteLock() {
  return setRemoteDeleteMasterSwitch(!isRemoteDeleteAllowed());
}

function assertDeleteAllowedOrToast() {
  if (!isRemoteDeleteAllowed()) {
    toast('远端删除已锁定，请先点击顶部「删除已锁」切换', 'err');
    return false;
  }
  const srv = getActiveFilesServer();
  if (srv && !srv.capabilities?.allow_file_delete) {
    toast('当前服务器未开启删除权限，请在服务器设置中开启', 'err');
    return false;
  }
  return true;
}

/* =========================================================================
 * Unified Address Bar (Breadcrumbs <-> Inline Editable Input)
 * ========================================================================= */
export function enterAddressEditMode() {
  const crumbs = document.getElementById('files-breadcrumbs');
  const inp = document.getElementById('files-path-input');
  if (!crumbs || !inp) return;
  const srv = getActiveFilesServer();
  inp.value = formatClientDisplayPath(srv?.os || 'linux', state.filesPath || '/');
  crumbs.classList.add('hidden');
  inp.classList.remove('hidden');
  inp.focus();
  inp.select();
}

function exitAddressEditMode() {
  const crumbs = document.getElementById('files-breadcrumbs');
  const inp = document.getElementById('files-path-input');
  if (!crumbs || !inp) return;
  inp.classList.add('hidden');
  crumbs.classList.remove('hidden');
}

/* Pinned Bookmarks (SQLite-backed via prefs.js) */
function loadPinsMap() {
  const map = getJsonPref(PREF_KEYS.FM_PINS, {});
  return map && typeof map === 'object' ? map : {};
}

function getServerPins(serverId) {
  const map = loadPinsMap();
  return Array.isArray(map[serverId]) ? map[serverId] : [];
}

function saveServerPins(serverId, pins) {
  const map = loadPinsMap();
  map[serverId] = pins;
  setJsonPref(PREF_KEYS.FM_PINS, map);
}

export function togglePinPath(path = null) {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const target = (path || state.filesPath || '/').trim() || '/';
  const pins = getServerPins(srv.id);
  const idx = pins.indexOf(target);
  if (idx >= 0) {
    pins.splice(idx, 1);
    saveServerPins(srv.id, pins);
    toast(`已取消收藏 ${target}`);
  } else {
    pins.unshift(target);
    saveServerPins(srv.id, pins.slice(0, 12));
    toast(`已固定到快速访问：${target}`, 'ok');
  }
  renderExplorerSidebar(srv);
  syncHeaderChrome(srv);
}

export function getActiveFilesServer() {
  const sftpServers = state.servers.filter((s) => s.access_mode !== 'rdp_direct');
  if (!sftpServers.length) return null;
  const found = sftpServers.find((s) => s.id === state.filesTargetId);
  if (found) return found;
  state.filesTargetId = sftpServers[0].id;
  return sftpServers[0];
}

export function syncFilesServerSelect() {
  const sel = document.getElementById('files-server-select');
  if (!sel) return;
  const sftpServers = state.servers.filter((s) => s.access_mode !== 'rdp_direct');
  const active = getActiveFilesServer();
  sel.innerHTML = sftpServers.length
    ? sftpServers
        .map(
          (s) =>
            `<option value="${esc(s.id)}">${esc(displayName(s))}</option>`,
        )
        .join('')
    : '<option value="">暂无支持 SFTP 的主机（RDP 直连主机请在「服务器」打开远程桌面）</option>';
  if (active) sel.value = active.id;
  syncCustomSelect(sel);
}

function cacheTreeDirs(serverId, dirPath, entries) {
  if (!state.filesTreeCache[serverId]) state.filesTreeCache[serverId] = {};
  const dirs = (entries || [])
    .filter((e) => e.is_dir && !e.name.startsWith('.'))
    .map((e) => ({ name: e.name, path: e.path }))
    .slice(0, 80);
  state.filesTreeCache[serverId][dirPath] = dirs;
}

async function loadWindowsDrivesForFiles(srv) {
  if (!srv || !isWindowsOs(srv)) return;
  if (Array.isArray(state.filesWinDrives[srv.id])) {
    renderWindowsDrivesBar(srv);
    return;
  }
  const gen = getSessionGen();
  try {
    const res = await api.listWindowsDrives(srv.id, { background: true });
    if (gen !== getSessionGen()) return;
    state.filesWinDrives[srv.id] = Array.isArray(res?.drives) ? res.drives : [];
    if (state.filesTargetId === srv.id) renderWindowsDrivesBar(srv);
  } catch {}
}

function renderWindowsDrivesBar(srv) {
  const bar = document.getElementById('fm-win-drives');
  if (!bar) return;
  if (!srv || !isWindowsOs(srv)) {
    bar.classList.add('hidden');
    patchStableHtml(bar, '');
    return;
  }
  const drives = state.filesWinDrives[srv.id] || [];
  bar.classList.remove('hidden');
  const cur = (state.filesPath || '/').toUpperCase();
  const chips = [
    `<button type="button" class="fm-drive-chip ${cur === '/' ? 'active' : ''}" data-action="fm-cd" data-path="/">全部磁盘</button>`,
    ...drives.map((d) => {
      const active = cur === `/${String(d.letter || '').toUpperCase()}:/` || cur.startsWith(`/${String(d.letter || '').toUpperCase()}:/`);
      const cap = d.total_bytes > 0 ? ` · 剩 ${fmtBytes(d.free_bytes)} (${d.use_pct}%)` : '';
      return `<button type="button" class="fm-drive-chip mono ${active ? 'active' : ''}" data-action="fm-cd" data-path="${esc(d.path)}" title="${esc(`${d.display_path} ${d.label || ''}${cap}`.trim())}"><strong>${esc(d.letter)}:\\</strong>${d.label ? ` <span>${esc(d.label)}</span>` : ''}${d.total_bytes > 0 ? `<span class="muted num">${d.use_pct}%</span>` : ''}</button>`;
    }),
  ];
  patchStableHtml(bar, `<span class="muted" style="font-size:11.5px;flex-shrink:0">Windows 磁盘：</span>${chips.join('')}`);
}

export async function openFilesForServer(serverId, initialPath = '') {
  if (serverId && serverId !== state.filesTargetId) {
    state.filesTargetId = serverId;
    state.filesParent = null;
    state.filesHistory = [];
    state.filesHistoryIdx = -1;
    state.filesEntries = [];
    state.filesSelected = new Set();
    state.filesAnchorPath = null;
    state.filesFindResults = null;
    state.filesTreeExpanded = new Set(['/']);
    state.filesError = '';
    state.filesTermRunning = false;
    state.filesTermDraft = '';
  } else if (serverId) {
    state.filesTargetId = serverId;
  }
  syncFilesServerSelect();
  const srv = getActiveFilesServer();
  if (!srv) {
    renderFilesView();
    return;
  }
  if (isWindowsOs(srv)) loadWindowsDrivesForFiles(srv);
  const targetPath = initialPath || srv.default_path || srv.capabilities?.allowed_paths?.[0] || (isWindowsOs(srv) ? '/' : '.');
  await loadFilesDirectory(targetPath, { recordHistory: true });
}

let filesLoadSeq = 0;
let filesSkeletonTimer = null;

function clearFilesSkeletonTimer() {
  if (filesSkeletonTimer) {
    clearTimeout(filesSkeletonTimer);
    filesSkeletonTimer = null;
  }
}

export async function loadFilesDirectory(path = null, opts = {}) {
  const { recordHistory = true, background = false } = opts;
  clearFilesSkeletonTimer();
  const srv = getActiveFilesServer();
  if (!srv) {
    renderFilesView();
    return;
  }
  const reqSeq = ++filesLoadSeq;
  const reqServerId = srv.id;
  const target = path !== null ? String(path).trim() : state.filesPath || '.';
  const hadLoadedBefore = state.filesEntries.length > 0 || state.filesHistory.length > 0;
  state.filesLoading = true;
  closeContextMenu();
  exitAddressEditMode();

  if (!hadLoadedBefore) {
    renderExplorerSidebar(srv);
    syncHeaderChrome(srv);
    // Defer skeleton shimmer so fast SFTP switches (<160ms) swap straight to the listing without flashing.
    filesSkeletonTimer = setTimeout(() => {
      filesSkeletonTimer = null;
      if (reqSeq !== filesLoadSeq || state.filesTargetId !== reqServerId || !state.filesLoading) return;
      const mainEl = document.getElementById('files-main-surface');
      if (mainEl) mainEl.innerHTML = renderSkeletonRows();
    }, 160);
  }
  setFilesBusy(true, `正在打开 ${target === '.' ? '主目录 ~' : target}…`);

  try {
    const res = await api.listRemoteFiles(reqServerId, target || '.', background ? { background: true } : {});
    if (reqSeq !== filesLoadSeq || state.filesTargetId !== reqServerId) return;
    clearFilesSkeletonTimer();
    const resolved = res.path || '/';
    state.filesParent = res.parent || null;
    state.filesPath = resolved;
    state.filesEntries = res.entries || [];
    state.filesError = '';
    state.filesFindResults = null;
    state.filesSelected = new Set();
    state.filesAnchorPath = null;
    state.filesRenderLimit = 300;
    cacheTreeDirs(reqServerId, resolved, state.filesEntries);

    state.filesTreeExpanded.add('/');
    const winDrive = resolved.match(/^(\/[A-Za-z]:)\/(.*)$/);
    if (winDrive) {
      let acc = `${winDrive[1]}/`;
      state.filesTreeExpanded.add(acc);
      for (const seg of winDrive[2].split('/').filter(Boolean)) {
        acc = acc.endsWith('/') ? `${acc}${seg}` : `${acc}/${seg}`;
        state.filesTreeExpanded.add(acc);
      }
    } else {
      let acc = '';
      for (const seg of resolved.split('/').filter(Boolean)) {
        acc += `/${seg}`;
        state.filesTreeExpanded.add(acc);
      }
    }

    if (recordHistory) {
      const curHist = state.filesHistory[state.filesHistoryIdx];
      if (curHist !== resolved) {
        state.filesHistory = state.filesHistory.slice(0, state.filesHistoryIdx + 1);
        state.filesHistory.push(resolved);
        if (state.filesHistory.length > 50) state.filesHistory.shift();
        state.filesHistoryIdx = state.filesHistory.length - 1;
      }
    }
    renderFilesView();
  } catch (e) {
    if (e.staleSession || e.status === 401 || reqSeq !== filesLoadSeq || state.filesTargetId !== reqServerId) return;
    if (hadLoadedBefore) {
      toast(`无法打开 ${target}：${humanizeError(e.message)}`, 'err');
    } else {
      state.filesError = e.message;
      state.filesEntries = [];
      renderFilesView();
    }
  } finally {
    if (reqSeq === filesLoadSeq) {
      clearFilesSkeletonTimer();
      state.filesLoading = false;
      setFilesBusy(false);
    }
  }
}

export function filesGoBack() {
  if (state.filesHistoryIdx <= 0) return;
  state.filesHistoryIdx -= 1;
  loadFilesDirectory(state.filesHistory[state.filesHistoryIdx], { recordHistory: false });
}

export function filesGoForward() {
  if (state.filesHistoryIdx >= state.filesHistory.length - 1) return;
  state.filesHistoryIdx += 1;
  loadFilesDirectory(state.filesHistory[state.filesHistoryIdx], { recordHistory: false });
}

export function filesGoUp() {
  if (state.filesParent) loadFilesDirectory(state.filesParent, { recordHistory: true });
}

export async function toggleTreeNode(dirPath) {
  const srv = getActiveFilesServer();
  if (!srv) return;
  if (state.filesTreeExpanded.has(dirPath)) {
    state.filesTreeExpanded.delete(dirPath);
    renderExplorerSidebar(srv);
    return;
  }
  state.filesTreeExpanded.add(dirPath);
  const cached = state.filesTreeCache[srv.id]?.[dirPath];
  if (!cached) {
    state.filesTreeLoading.add(dirPath);
    renderExplorerSidebar(srv);
    try {
      const res = await api.listRemoteFiles(srv.id, dirPath);
      cacheTreeDirs(srv.id, res.path || dirPath, res.entries || []);
    } catch {
      toast(`无法展开 ${dirPath}`, 'err');
    } finally {
      state.filesTreeLoading.delete(dirPath);
    }
  }
  renderExplorerSidebar(srv);
}

export function setFilesViewMode(mode) {
  const normalized = mode === 'grid' ? 'grid' : mode === 'terminal' ? 'terminal' : 'list';
  if (normalized !== 'terminal') {
    state.filesLastVisualMode = normalized;
    state.filesTermFullscreen = false;
    resetEphemeralTerminalUI();
  } else {
    state.filesFindResults = null;
    state.filesSelected = new Set();
    state.filesAnchorPath = null;
  }
  state.filesViewMode = normalized;
  setPref(PREF_KEYS.FM_VIEW, state.filesViewMode);
  renderFilesView();
  if (normalized === 'terminal') {
    setTimeout(() => document.getElementById('fm-term-input')?.focus(), 25);
  }
}

export function toggleFilesTerminalMode() {
  if (state.filesViewMode === 'terminal') {
    setFilesViewMode(state.filesLastVisualMode || 'list');
  } else {
    setFilesViewMode('terminal');
  }
}

function applyDirectoryListingState(serverId, res, recordHistory = true) {
  const resolved = res.path || '/';
  state.filesParent = res.parent || null;
  state.filesPath = resolved;
  state.filesEntries = res.entries || [];
  state.filesError = '';
  state.filesFindResults = null;
  state.filesSelected = new Set();
  state.filesAnchorPath = null;
  state.filesRenderLimit = 300;
  cacheTreeDirs(serverId, resolved, state.filesEntries);

  state.filesTreeExpanded.add('/');
  const winDrive = resolved.match(/^(\/[A-Za-z]:)\/(.*)$/);
  if (winDrive) {
    let acc = `${winDrive[1]}/`;
    state.filesTreeExpanded.add(acc);
    for (const seg of winDrive[2].split('/').filter(Boolean)) {
      acc = acc.endsWith('/') ? `${acc}${seg}` : `${acc}/${seg}`;
      state.filesTreeExpanded.add(acc);
    }
  } else {
    let acc = '';
    for (const seg of resolved.split('/').filter(Boolean)) {
      acc += `/${seg}`;
      state.filesTreeExpanded.add(acc);
    }
  }

  if (recordHistory) {
    const curHist = state.filesHistory[state.filesHistoryIdx];
    if (curHist !== resolved) {
      state.filesHistory = state.filesHistory.slice(0, state.filesHistoryIdx + 1);
      state.filesHistory.push(resolved);
      if (state.filesHistory.length > 50) state.filesHistory.shift();
      state.filesHistoryIdx = state.filesHistory.length - 1;
    }
  }
  const srv = getActiveFilesServer();
  if (srv && srv.id === serverId) {
    renderExplorerSidebar(srv);
    syncHeaderChrome(srv);
  }
}

export function setFilesSort(col) {
  if (state.filesSortBy === col) state.filesSortAsc = !state.filesSortAsc;
  else {
    state.filesSortBy = col;
    state.filesSortAsc = col === 'name' || col === 'type';
  }
  renderFilesView();
}

export function setFilesQuickFilter(kind) {
  state.filesQuickFilter = kind || 'all';
  renderFilesView();
}

export function resetFilesFilters() {
  state.filesQuickFilter = 'all';
  state.filesSearch = '';
  const inp = document.getElementById('files-search-input');
  if (inp) inp.value = '';
  renderFilesView();
}

export function copyRemoteOpsCmd(kind, path) {
  const srv = getActiveFilesServer();
  if (!srv || !path) return;
  const qPath = `'${String(path).replace(/'/g, `'\\''`)}'`;
  if (kind === 'cd') {
    copyText(`cd ${qPath}`, '已复制 cd 命令');
    return;
  }
  if (kind === 'tail') {
    copyText(`tail -n 200 -f ${qPath}`, '已复制 tail -f 命令');
    return;
  }
  if (kind === 'scp') {
    const ssh = srv.ssh;
    const host = ssh.host.includes(':') ? `[${ssh.host}]` : ssh.host;
    const port = ssh.port && Number(ssh.port) !== 22 ? ` -P ${ssh.port}` : '';
    copyText(`scp${port} ${ssh.username}@${host}:${qPath} ./`, '已复制 SCP 下载命令（含真实地址）');
  }
}

export function clearFilesClipboard() {
  state.filesClipboard = null;
  patchCutVisualDOM();
  toast('已清空剪贴板');
}

function getSortedVisibleEntries() {
  const q = (state.filesSearch || '').trim().toLowerCase();
  const qf = state.filesQuickFilter || 'all';
  const list = state.filesEntries.filter((e) => {
    if (!state.filesShowHidden && e.name.startsWith('.')) return false;
    if (q && !e.name.toLowerCase().includes(q)) return false;
    if (qf === 'dir' && !e.is_dir) return false;
    if (qf === 'script' && !e.is_script) return false;
    if (qf === 'log' && !isLogLikeName(e.name)) return false;
    if (qf === 'archive' && !isCompressedVisual(e.name)) return false;
    return true;
  });

  const dirMul = state.filesSortAsc ? 1 : -1;
  list.sort((a, b) => {
    if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
    let cmp = 0;
    if (state.filesSortBy === 'size') cmp = (a.size || 0) - (b.size || 0);
    else if (state.filesSortBy === 'mtime') cmp = (a.mtime || 0) - (b.mtime || 0);
    else if (state.filesSortBy === 'type') cmp = fileTypeLabel(a).localeCompare(fileTypeLabel(b), 'zh');
    else cmp = a.name.localeCompare(b.name, 'zh', { numeric: true, sensitivity: 'base' });
    return cmp * dirMul;
  });
  return list;
}

/* =========================================================================
 * ZERO-REFLOW Selection Patching (NEVER destroys DOM rows -> 100% Native Double-Click!)
 * ========================================================================= */
function getSelectedEntries() {
  const byPath = new Map(state.filesEntries.map((e) => [e.path, e]));
  const out = [];
  for (const p of state.filesSelected) {
    const hit = byPath.get(p);
    if (hit) out.push(hit);
  }
  return out;
}

function matchDiskForPath(disks, curPath, isWin) {
  if (!Array.isArray(disks) || !disks.length) return null;
  const curP = String(curPath || '/');
  if (isWin) {
    const driveMatch = curP.match(/^\/?([A-Za-z]):/);
    if (driveMatch) {
      const want = driveMatch[1].toUpperCase();
      const byDrive = disks.find((d) => {
        const m = String(d.mount || '').trim().match(/^\/?([A-Za-z]):/);
        return m && m[1].toUpperCase() === want;
      });
      if (byDrive) return byDrive;
    }
    return null;
  }
  return [...disks]
    .filter((d) => curP === d.mount || (d.mount === '/' ? curP.startsWith('/') : curP.startsWith(d.mount.replace(/\/+$/, '') + '/')))
    .sort((a, b) => b.mount.length - a.mount.length)[0] || null;
}

function updateCommandStrip() {
  const strip = document.getElementById('fm-cmd-strip');
  const leftEl = document.getElementById('fm-cmd-left');
  const pasteBtn = document.getElementById('fm-paste-btn');
  const footEl = document.getElementById('files-status-bar');
  if (!strip || !leftEl) return;

  const srv = getActiveFilesServer();
  const isTermMode = state.filesViewMode === 'terminal' && !state.filesFindResults;
  const helpBtn = document.getElementById('fm-help-btn');
  if (helpBtn) {
    helpBtn.classList.toggle('btn-soft', isTermMode && Boolean(state.filesTermHelpOpen));
    helpBtn.classList.toggle('btn-ghost', !(isTermMode && Boolean(state.filesTermHelpOpen)));
  }

  const cb = state.filesClipboard;
  const canPaste = Boolean(srv && cb && cb.serverId === srv.id && cb.paths?.length);
  if (pasteBtn) {
    pasteBtn.disabled = !canPaste;
    pasteBtn.className = canPaste ? 'btn btn-soft btn-xs' : 'btn btn-ghost btn-xs';
    pasteBtn.textContent = canPaste
      ? `${cb.mode === 'cut' ? '移动粘贴' : '粘贴'} (${cb.paths.length})`
      : '粘贴';
  }
  document.getElementById('fm-clear-cb-btn')?.classList.toggle('hidden', !canPaste);

  if (isTermMode) {
    strip.classList.remove('has-sel');
    const dirs = state.filesEntries.filter((e) => e.is_dir).length;
    const files = state.filesEntries.length - dirs;
    leftEl.innerHTML = srv
      ? `<span class="fm-term-strip-badge">终端模式</span><span class="muted">输入 <code>help</code> 查看全部文件命令 · <kbd>Tab</kbd> 补全 · <kbd>↑</kbd><kbd>↓</kbd> 历史</span><span class="muted num" style="margin-left:8px">${dirs} 文件夹 · ${files} 文件</span>`
      : '<span class="muted">请先选择一台服务器</span>';
    if (footEl && srv) {
      const delTxt = isEffectiveDeleteAllowed(srv) ? '⚠ 允许删除' : '🔒 防误删保护';
      const shTxt = (srv.capabilities?.allow_remote_exec && state.securitySettings?.allow_remote_exec && state.securitySettings?.allow_inline_scripts)
        ? 'Shell 已开'
        : '内置 SFTP 命令';
      footEl.textContent = `终端模式 · ${state.filesPath || '/'}（${dirs} 文件夹 · ${files} 文件）· ${shTxt} · ${delTxt} · Ctrl+\` 切视图 · F1 命令帮助`;
    }
    return;
  }

  const sel = getSelectedEntries();
  const isWin = isWindowsOs(srv);
  if (sel.length > 0 && !state.filesFindResults) {
    const selBytes = sel.reduce((a, e) => a + (e.is_dir ? 0 : Number(e.size || 0)), 0);
    const delAllowed = isEffectiveDeleteAllowed(srv);
    const isArchiveDl = sel.length > 1 || sel[0].is_dir;
    strip.classList.add('has-sel');
    leftEl.innerHTML = `
      <span class="fm-sel-cnt">已选 ${sel.length} 项${selBytes ? ` (${fmtBytes(selBytes)})` : ''}</span>
      <button type="button" class="btn btn-soft btn-xs" data-action="fm-download-sel">${isArchiveDl ? '打包下载' : '下载'}</button>
      <button type="button" class="btn btn-ghost btn-xs" data-action="fm-copy-sel">复制</button>
      <button type="button" class="btn btn-ghost btn-xs" data-action="fm-cut-sel">剪切</button>
      <button type="button" class="btn btn-ghost btn-xs" data-action="fm-archive-sel">压缩</button>
      ${!isWin ? '<button type="button" class="btn btn-ghost btn-xs" data-action="fm-batch-chmod">权限</button>' : ''}
      ${sel.length === 1 ? `<button type="button" class="btn btn-ghost btn-xs" data-action="fm-rename" data-path="${esc(sel[0].path)}" data-name="${esc(sel[0].name)}">重命名</button><button type="button" class="btn btn-ghost btn-xs" data-action="fm-props" data-path="${esc(sel[0].path)}">属性</button>` : ''}
      <button type="button" class="btn btn-ghost btn-xs ${delAllowed ? 'danger-txt' : ''}" data-action="fm-delete-sel" title="${delAllowed ? '删除所选项目（不支持回车确认）' : '删除权限未开启'}">${delAllowed ? `删除 (${sel.length})` : '🔒 删除'}</button>
      <button type="button" class="btn btn-ghost btn-xs" data-action="fm-clear-sel">取消</button>`;
    if (footEl && sel.length === 1) {
      const e = sel[0];
      footEl.textContent = `${e.name} · ${fileTypeLabel(e)} · ${e.is_dir ? '文件夹' : fmtBytes(e.size)} · 权限 ${e.mode_octal} (${e.mode_rwx}) · 修改于 ${fmtUnix(e.mtime)}`;
    }
  } else {
    strip.classList.remove('has-sel');
    const visible = getSortedVisibleEntries();
    const dirs = visible.filter((e) => e.is_dir).length;
    const files = visible.length - dirs;
    const qf = state.filesQuickFilter || 'all';
    const qfBtns = [
      ['all', '全部'],
      ['dir', '文件夹'],
      ['script', '脚本'],
      ['log', '日志'],
      ['archive', '归档'],
    ]
      .map(([k, lbl]) => `<button type="button" class="fm-qf-btn ${qf === k ? 'active' : ''}" data-action="fm-quick-filter" data-qf="${k}">${lbl}</button>`)
      .join('');
    const hasActiveFilter = Boolean((state.filesSearch || '').trim() || qf !== 'all');
    leftEl.innerHTML = srv
      ? `<div class="fm-qfilter-row">${qfBtns}${hasActiveFilter ? '<button type="button" class="fm-qf-btn" data-action="fm-reset-filters" title="清除搜索与类型筛选">清空</button>' : ''}</div><span class="muted num" style="margin-left:8px">${dirs} 文件夹 · ${files} 文件</span>`
      : '<span class="muted">请先选择一台服务器</span>';
    if (footEl && srv && !state.filesFindResults) {
      const totalBytes = visible.reduce((acc, e) => acc + (e.is_dir ? 0 : Number(e.size || 0)), 0);
      const delTxt = isEffectiveDeleteAllowed(srv) ? '⚠ 允许删除' : '🔒 防误删保护';
      const m = state.serverMetrics[srv.id];
      let diskHint = '';
      if (m?.disks?.length) {
        const matched = matchDiskForPath(m.disks, state.filesPath || '/', isWindowsOs(srv));
        if (matched) diskHint = ` · 分区 ${matched.mount} 可用 ${fmtBytes(Number(matched.avail_kb || 0) * 1024)} (${100 - Number(matched.use_pct || 0)}%)`;
      }
      footEl.textContent = `${dirs} 个文件夹 · ${files} 个文件（${fmtBytes(totalBytes)}）${diskHint} · ${delTxt} · F2 / ${modKey('C')} / ${modKey('X')} / ${modKey('V')} / F5`;
    }
  }
}

function patchSelectionDOM() {
  const surface = document.getElementById('files-main-surface');
  if (surface) {
    surface.querySelectorAll('[data-fm-entry]').forEach((el) => {
      const p = el.dataset.fmEntry;
      const isSel = state.filesSelected.has(p);
      el.classList.toggle('selected', isSel);
      const chk = el.querySelector('input[data-change="fm-check-row"]');
      if (chk) chk.checked = isSel;
    });
    const allChk = document.getElementById('fm-check-all');
    if (allChk) {
      const visible = getSortedVisibleEntries();
      allChk.checked = visible.length > 0 && visible.every((e) => state.filesSelected.has(e.path));
    }
  }
  updateCommandStrip();
}

let filesKeyboardFocusPath = null;

function handleEntrySelect(path, ev) {
  const visible = getSortedVisibleEntries();
  if (ev && ev.shiftKey && state.filesAnchorPath) {
    const aIdx = visible.findIndex((e) => e.path === state.filesAnchorPath);
    const bIdx = visible.findIndex((e) => e.path === path);
    if (aIdx >= 0 && bIdx >= 0) {
      const [lo, hi] = aIdx <= bIdx ? [aIdx, bIdx] : [bIdx, aIdx];
      if (!ev.metaKey && !ev.ctrlKey) state.filesSelected.clear();
      for (let i = lo; i <= hi; i++) state.filesSelected.add(visible[i].path);
      filesKeyboardFocusPath = path;
      patchSelectionDOM();
      return;
    }
  }
  if (ev && (ev.metaKey || ev.ctrlKey)) {
    if (state.filesSelected.has(path)) state.filesSelected.delete(path);
    else state.filesSelected.add(path);
    state.filesAnchorPath = path;
  } else {
    state.filesSelected = new Set([path]);
    state.filesAnchorPath = path;
  }
  filesKeyboardFocusPath = path;
  patchSelectionDOM();
}

function moveFileSelectionBy(delta, extend = false) {
  const visible = getSortedVisibleEntries();
  if (!visible.length) return;
  const curPath = filesKeyboardFocusPath || state.filesAnchorPath || Array.from(state.filesSelected).pop() || null;
  const curIdx = curPath ? visible.findIndex((e) => e.path === curPath) : -1;
  const nextIdx = curIdx < 0
    ? (delta > 0 ? 0 : visible.length - 1)
    : Math.max(0, Math.min(visible.length - 1, curIdx + delta));
  const nextPath = visible[nextIdx].path;

  if (nextIdx >= state.filesRenderLimit) {
    state.filesRenderLimit = Math.min(visible.length, nextIdx + 100);
    renderFilesView();
  }

  if (extend && state.filesAnchorPath) {
    const aIdx = visible.findIndex((e) => e.path === state.filesAnchorPath);
    if (aIdx >= 0) {
      const [lo, hi] = aIdx <= nextIdx ? [aIdx, nextIdx] : [nextIdx, aIdx];
      state.filesSelected.clear();
      for (let i = lo; i <= hi; i++) state.filesSelected.add(visible[i].path);
    } else {
      state.filesSelected = new Set([nextPath]);
      state.filesAnchorPath = nextPath;
    }
  } else {
    state.filesSelected = new Set([nextPath]);
    state.filesAnchorPath = nextPath;
  }
  filesKeyboardFocusPath = nextPath;
  patchSelectionDOM();
  document
    .querySelector(`#files-main-surface [data-fm-entry="${CSS.escape(nextPath)}"]`)
    ?.scrollIntoView({ block: 'nearest' });
}

export function toggleEntryCheckbox(path) {
  if (state.filesSelected.has(path)) state.filesSelected.delete(path);
  else state.filesSelected.add(path);
  state.filesAnchorPath = path;
  patchSelectionDOM();
}

export function toggleSelectAllVisible(checked) {
  const visible = getSortedVisibleEntries();
  if (checked) state.filesSelected = new Set(visible.map((e) => e.path));
  else state.filesSelected.clear();
  patchSelectionDOM();
}

export function clearFileSelection() {
  state.filesSelected.clear();
  state.filesAnchorPath = null;
  filesKeyboardFocusPath = null;
  patchSelectionDOM();
}

/* Server-Side Clipboard & Internal Drag-to-Move */
function patchCutVisualDOM() {
  const srv = getActiveFilesServer();
  const cutSet = new Set(
    srv && state.filesClipboard?.mode === 'cut' && state.filesClipboard?.serverId === srv.id
      ? state.filesClipboard.paths
      : [],
  );
  document.querySelectorAll('#files-main-surface [data-fm-entry]').forEach((el) => {
    el.classList.toggle('fm-cut-row', cutSet.has(el.dataset.fmEntry));
  });
  updateCommandStrip();
}

export function clipboardCopySelected(explicitPaths = null) {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const paths = explicitPaths?.length ? explicitPaths : Array.from(state.filesSelected);
  if (!paths.length) { toast('请先选择要复制的文件或文件夹'); return; }
  state.filesClipboard = { mode: 'copy', serverId: srv.id, paths };
  toast(`已复制 ${paths.length} 项（前往目标目录按 ${modKey('V')} 或点「粘贴」）`, 'ok');
  patchCutVisualDOM();
}

export function clipboardCutSelected(explicitPaths = null) {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const paths = explicitPaths?.length ? explicitPaths : Array.from(state.filesSelected);
  if (!paths.length) { toast('请先选择要剪切的文件或文件夹'); return; }
  state.filesClipboard = { mode: 'cut', serverId: srv.id, paths };
  toast(`已剪切 ${paths.length} 项（前往目标目录按 ${modKey('V')} 或点「粘贴」）`, 'ok');
  patchCutVisualDOM();
}

export async function clipboardPasteHere() {
  const srv = getActiveFilesServer();
  const cb = state.filesClipboard;
  if (!srv || !cb || !cb.paths?.length) return;
  if (cb.serverId !== srv.id) {
    toast('当前仅支持在同一台服务器内直接粘贴（跨主机请先下载再上传）', 'err');
    return;
  }
  const dest = state.filesPath || '/';
  setFilesBusy(true, cb.mode === 'cut' ? `正在移动 ${cb.paths.length} 项…` : `正在服务端复制 ${cb.paths.length} 项…`);
  try {
    const res =
      cb.mode === 'cut'
        ? await api.moveRemote(srv.id, cb.paths, dest)
        : await api.copyRemote(srv.id, cb.paths, dest);
    if (cb.mode === 'cut' && res.succeeded?.length) state.filesClipboard = null;
    if (res.failed?.length) {
      toast(`完成 ${res.succeeded.length} 项，失败 ${res.failed.length} 项：${res.failed[0].error}`, 'err');
    } else {
      toast(`${cb.mode === 'cut' ? '移动' : '复制'}成功（共 ${res.succeeded.length} 项）`, 'ok');
    }
    await loadFilesDirectory(null, { recordHistory: false });
  } catch (e) {
    setFilesBusy(false);
    toast('粘贴失败：' + humanizeError(e.message), 'err');
  }
}

async function movePathsIntoFolder(paths, destDir) {
  const srv = getActiveFilesServer();
  if (!srv || !paths?.length || !destDir) return;
  const clean = paths.filter((p) => p !== destDir && parentPosix(p) !== destDir);
  if (!clean.length) return;
  setFilesBusy(true, `正在移动 ${clean.length} 项到 ${destDir}…`);
  try {
    const res = await api.moveRemote(srv.id, clean, destDir);
    if (res.failed?.length) {
      toast(`已移动 ${res.succeeded.length} 项，失败 ${res.failed.length} 项：${res.failed[0].error}`, 'err');
    } else {
      toast(`已将 ${res.succeeded.length} 项移动到 ${destDir}`, 'ok');
    }
    await loadFilesDirectory(null, { recordHistory: false });
  } catch (e) {
    setFilesBusy(false);
    toast('移动失败：' + humanizeError(e.message), 'err');
  }
}

/* =========================================================================
 * Recursive Filename Search (`find`) & File Content Search (`grep`)
 * ========================================================================= */
export async function runRemoteFind() {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const q = (document.getElementById('files-search-input')?.value || state.filesSearch || '').trim();
  if (!q) {
    toast('请先在搜索框输入文件名关键词');
    document.getElementById('files-search-input')?.focus();
    return;
  }
  setFilesBusy(true, `正在递归查找文件名「${q}」…`);
  try {
    const res = await api.findRemoteFiles(srv.id, state.filesPath, q, 5);
    state.filesFindResults = { mode: 'find', query: q, basePath: state.filesPath, items: res.items || [] };
    toast(`共找到 ${res.count} 个匹配文件/目录`, 'ok');
    renderFilesView();
  } catch (e) {
    toast('递归查找失败：' + humanizeError(e.message), 'err');
  } finally {
    setFilesBusy(false);
  }
}

export async function runRemoteGrep() {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const q = (document.getElementById('files-search-input')?.value || state.filesSearch || '').trim();
  if (!q) {
    toast('请先在搜索框输入要检索的文件内容关键词');
    document.getElementById('files-search-input')?.focus();
    return;
  }
  setFilesBusy(true, `正在全文检索「${q}」…`);
  try {
    const res = await api.grepRemoteFiles(srv.id, state.filesPath, q);
    state.filesFindResults = { mode: 'grep', query: q, basePath: state.filesPath, items: res.matches || [] };
    toast(`全文检索命中 ${res.count} 处`, 'ok');
    renderFilesView();
  } catch (e) {
    toast('内容检索失败：' + humanizeError(e.message), 'err');
  } finally {
    setFilesBusy(false);
  }
}

export function exitRemoteFind() {
  state.filesFindResults = null;
  renderFilesView();
}

/* Tree & Breadcrumb Renderers */
function renderTreeNodes(serverId, dirPath, depth = 0) {
  if (depth > 4) return '';
  const children = state.filesTreeCache[serverId]?.[dirPath];
  if (!children?.length) return '';
  return children
    .map((node) => {
      const expanded = state.filesTreeExpanded.has(node.path);
      const isLoading = state.filesTreeLoading.has(node.path);
      const subHtml = expanded ? renderTreeNodes(serverId, node.path, depth + 1) : '';
      return `
        <div class="fm-tree-item" style="padding-left:${depth * 13}px">
          <button type="button" class="fm-tree-twisty ${isLoading ? 'loading' : ''}" data-action="fm-tree-toggle" data-path="${esc(node.path)}" aria-label="展开">${isLoading ? '<span class="spin-ring" style="width:10px;height:10px"></span>' : expanded ? '▾' : '▸'}</button>
          <button type="button" class="fm-tree-btn" data-action="fm-cd" data-path="${esc(node.path)}" data-fm-drop-dir="${esc(node.path)}" title="${esc(node.path)}">
            <span class="fm-ico dir">${ICONS.folder}</span>
            <span class="mono fm-side-lbl">${esc(node.name)}</span>
          </button>
        </div>
        ${subHtml}`;
    })
    .join('');
}

function renderExplorerSidebar(srv) {
  const sideEl = document.getElementById('fm-sidebar');
  if (!sideEl) return;
  if (!srv) {
    patchStableHtml(sideEl, '<div class="zero-box" style="padding:24px 12px">请先选择服务器</div>');
    return;
  }

  const isWin = isWindowsOs(srv);
  const roots = srv.capabilities?.allowed_paths || [];
  const quick = roots.length
    ? roots.map((path) => ({ label: formatClientDisplayPath(srv.os, path), path }))
    : isWin
      ? [
          { label: '磁盘列表', path: '/' },
          { label: 'C:\\', path: '/C:/' },
          { label: '用户主目录 ~', path: '.' },
        ]
      : [
          { label: '根目录 /', path: '/' },
          { label: '用户主目录 ~', path: '.' },
        ];
  if (srv.default_path && !quick.some((entry) => entry.path === srv.default_path)) {
    quick.push({ label: '默认目录', path: srv.default_path });
  }
  const pins = getServerPins(srv.id);
  const rootExpanded = state.filesTreeExpanded.has('/');
  const rootLoading = state.filesTreeLoading.has('/');
  const rootTreeHtml = rootExpanded ? renderTreeNodes(srv.id, '/', 1) : '';

  const m = state.serverMetrics[srv.id];
  let diskCardHtml = '';
  if (m?.disks?.length) {
    const matched = matchDiskForPath(m.disks, state.filesPath || '/', isWindowsOs(srv)) || m.disks[0];
    if (matched) {
      const pct = Math.min(100, Math.max(0, Number(matched.use_pct || 0)));
      const tone = pct >= 90 ? 'err' : pct >= 75 ? 'warn' : 'ok';
      diskCardHtml = `
        <div class="fm-disk-card num">
          <div class="fm-disk-top">
            <span class="mono" title="${esc(maskText(matched.mount))}">分区 ${esc(maskText(matched.mount))}</span>
            <strong class="${tone === 'err' ? 'err-txt' : tone === 'warn' ? 'warn-txt' : ''}">${pct}%</strong>
          </div>
          <div class="srv-bar-track" style="margin:0"><div class="srv-bar-fill ${tone}" style="width:${pct}%"></div></div>
          <span class="muted">可用 ${fmtBytes(Number(matched.avail_kb || 0) * 1024)}</span>
        </div>`;
    }
  }

  const nextSidebarHtml = `
    <div class="fm-side-sec">
      <div class="fm-side-title">快速访问</div>
      ${quick.map((item) => `
        <button type="button" class="fm-side-btn" data-action="fm-cd" data-path="${esc(item.path)}" data-fm-drop-dir="${item.path.startsWith('/') ? esc(item.path) : ''}" title="${esc(item.path)}">
          <span class="fm-ico dir">${ICONS.folder}</span>
          <span class="fm-side-lbl">${esc(item.label)}</span>
        </button>`).join('')}
    </div>

    ${pins.length ? `
    <div class="fm-side-sec">
      <div class="fm-side-title">我的收藏 (${pins.length})</div>
      ${pins.map((p) => `
        <div class="fm-pin-row">
          <button type="button" class="fm-side-btn" data-action="fm-cd" data-path="${esc(p)}" data-fm-drop-dir="${esc(p)}" title="${esc(p)}">
            <span class="fm-ico script">★</span>
            <span class="fm-side-lbl mono">${esc(p.split('/').filter(Boolean).pop() || '/')}</span>
          </button>
          <button type="button" class="fm-pin-del" data-action="fm-pin-toggle" data-path="${esc(p)}" title="取消收藏">✕</button>
        </div>`).join('')}
    </div>` : ''}

    <div class="fm-side-sec">
      <div class="fm-side-title">目录树</div>
      <div class="fm-tree-item">
        <button type="button" class="fm-tree-twisty ${rootLoading ? 'loading' : ''}" data-action="fm-tree-toggle" data-path="/">${rootLoading ? '<span class="spin-ring" style="width:10px;height:10px"></span>' : rootExpanded ? '▾' : '▸'}</button>
        <button type="button" class="fm-tree-btn" data-action="fm-cd" data-path="/" data-fm-drop-dir="/">
          <span class="fm-ico dir">${ICONS.server}</span>
          <span class="mono fm-side-lbl">/ (此主机)</span>
        </button>
      </div>
      ${rootTreeHtml}
    </div>
    ${diskCardHtml}`;
  const prevScroll = sideEl.scrollTop;
  if (patchStableHtml(sideEl, nextSidebarHtml)) {
    sideEl.scrollTop = prevScroll;
  }
  sideEl.querySelectorAll('.fm-side-btn[data-path], .fm-tree-btn[data-path]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.path === state.filesPath);
  });
}

function renderBreadcrumbs(path, os = 'linux') {
  const segs = breadcrumbSegmentsForOs(os, path);
  const parts = [];
  segs.forEach((seg, idx) => {
    if (idx > 0) parts.push('<span class="fm-crumb-sep">›</span>');
    const isLast = idx === segs.length - 1;
    parts.push(
      `<button type="button" class="fm-crumb ${isLast ? 'cur' : ''}" data-action="fm-cd" data-path="${esc(seg.path)}" data-fm-drop-dir="${esc(seg.path)}">${esc(seg.label)}</button>`,
    );
  });
  return parts.join('');
}

function sortArrow(col) {
  if (state.filesSortBy !== col) return '';
  return state.filesSortAsc ? ' ▲' : ' ▼';
}

function syncHeaderChrome(srv) {
  const crumbsEl = document.getElementById('files-breadcrumbs');
  const pinBtn = document.getElementById('fm-pin-cur-btn');
  const backBtn = document.getElementById('fm-back-btn');
  const fwdBtn = document.getElementById('fm-fwd-btn');
  document.querySelector('[data-action="fm-up"]').disabled = !state.filesParent;

  if (backBtn) backBtn.disabled = state.filesHistoryIdx <= 0;
  if (fwdBtn) fwdBtn.disabled = state.filesHistoryIdx >= state.filesHistory.length - 1;
  if (crumbsEl) {
    patchStableHtml(crumbsEl, srv ? renderBreadcrumbs(state.filesPath, srv.os) : '');
  }
  const pathIn = document.getElementById('files-path-input');
  if (pathIn) pathIn.placeholder = isWindowsOs(srv) ? 'D:\\Backups 或 C:\\' : '/var/backups/tenants';
  renderWindowsDrivesBar(srv);
  if (pinBtn && srv) {
    const pinned = getServerPins(srv.id).includes(state.filesPath);
    pinBtn.textContent = pinned ? '★' : '☆';
    pinBtn.classList.toggle('active', pinned);
    pinBtn.title = pinned ? '已收藏，点击取消收藏' : '固定当前目录到左侧快速访问';
  }
  document.querySelectorAll('[data-action="fm-view-mode"]').forEach((b) => {
    b.classList.toggle('active', b.dataset.mode === state.filesViewMode);
  });
  syncDeleteLockUI();
}

export function renderFilesView() {
  syncFilesServerSelect();
  const mainEl = document.getElementById('files-main-surface');
  const footEl = document.getElementById('files-status-bar');
  if (!mainEl) return;

  const srv = getActiveFilesServer();
  const isTermView = Boolean(srv && state.filesViewMode === 'terminal' && !state.filesFindResults);
  const viewSection = document.getElementById('view-files');
  if (viewSection) {
    viewSection.classList.toggle('fm-mode-terminal', isTermView);
    viewSection.classList.toggle('fm-term-side-open', isTermView && Boolean(state.filesTermSidebarOpen));
  }
  renderExplorerSidebar(srv);
  syncHeaderChrome(srv);

  if (!srv) {
    if (!state.loadedDomains.has('servers') && !state.servers.length) {
      mainEl.innerHTML = `
        <div class="zero-box" style="flex:1">
          <p style="margin:0;font-weight:650;color:var(--ink)">正在加载服务器列表…</p>
          <p class="muted" style="margin:4px 0 0">同步完成后即可选择主机浏览远端文件。</p>
        </div>`;
      if (footEl) footEl.textContent = '加载中…';
      return;
    }
    mainEl.innerHTML = `
      <div class="zero-box" style="flex:1">
        <p style="margin:0;font-weight:650;color:var(--ink)">还没有可连接的服务器</p>
        <p class="muted" style="margin:4px 0 12px">请先在「服务器」中添加独立的运维主机，再浏览远端文件。</p>
        <button type="button" class="btn btn-primary btn-sm" data-action="open-server-modal">+ 添加服务器</button>
      </div>`;
    if (footEl) footEl.textContent = '未选择服务器';
    return;
  }

  if (state.filesError && !state.filesEntries.length && !state.filesHistory.length) {
    mainEl.innerHTML = `
      <div class="zero-box" style="flex:1">
        <div class="err-human" style="max-width:520px;text-align:left">
          <strong>无法连接或读取远端目录</strong>
          ${esc(maskText(humanizeError(state.filesError)))}
          <div class="err-tech mono">${esc(maskText(state.filesError))}</div>
        </div>
        <button type="button" class="btn btn-soft btn-sm" style="margin-top:8px" data-action="fm-cd" data-path="/">尝试打开根目录 /</button>
      </div>`;
    if (footEl) footEl.textContent = '连接失败';
    return;
  }

  if (!state.filesLoading && !state.filesHistory.length && !state.filesEntries.length && !state.filesFindResults) {
    mainEl.innerHTML = `
      <div class="zero-box" style="flex:1">
        <p>请选择服务器并连接，查看远端目录。</p>
        <button type="button" class="btn btn-primary btn-sm" data-action="open-files">连接到 ${esc(displayName(srv))}</button>
      </div>`;
    if (footEl) footEl.textContent = '未连接';
    return;
  }

  // Recursive Search (`find`) or Content Search (`grep`) Results View
  if (state.filesFindResults) {
    const fr = state.filesFindResults;
    if (fr.mode === 'grep') {
      mainEl.innerHTML = `
        <div class="fm-find-banner">
          <span>在 <code>${esc(fr.basePath)}</code> 中全文检索「<strong>${esc(fr.query)}</strong>」命中 <strong>${fr.items.length}</strong> 处（密码已自动脱敏）</span>
          <button type="button" class="btn btn-ghost btn-xs" data-action="fm-exit-find">返回目录</button>
        </div>
        <div class="tbl-box fm-tbl-box">
          <table class="tbl fm-tbl">
            <thead><tr><th>文件与命中内容</th><th class="r" style="width:74px">行号</th><th class="r" style="width:140px">操作</th></tr></thead>
            <tbody>
              ${fr.items.length ? fr.items.map((m) => `
                <tr>
                  <td>
                    <button type="button" class="fm-name-btn" data-action="fm-edit" data-path="${esc(m.path)}">
                      <span class="fm-ico text">${ICONS.fileCode}</span>
                      <span class="mono">${esc(m.path)}</span>
                    </button>
                    <code class="grep-snippet">${esc(m.snippet)}</code>
                  </td>
                  <td class="r mono num muted">:${m.line_num}</td>
                  <td class="r fm-act-col">
                    <button type="button" class="btn btn-soft btn-xs" data-action="fm-edit" data-path="${esc(m.path)}">编辑</button>
                    <button type="button" class="btn btn-ghost btn-xs" data-action="fm-cd" data-path="${esc(parentPosix(m.path))}">所在目录</button>
                  </td>
                </tr>`).join('') : '<tr><td colspan="3" class="zero-box">未在文本文件中找到匹配内容</td></tr>'}
            </tbody>
          </table>
        </div>`;
      if (footEl) footEl.textContent = `全文检索命中 ${fr.items.length} 处（最多展示前 100 处）`;
      return;
    }

    mainEl.innerHTML = `
      <div class="fm-find-banner">
        <span>在 <code>${esc(fr.basePath)}</code> 中递归查找文件名「<strong>${esc(fr.query)}</strong>」共找到 <strong>${fr.items.length}</strong> 项</span>
        <button type="button" class="btn btn-ghost btn-xs" data-action="fm-exit-find">返回目录</button>
      </div>
      <div class="tbl-box fm-tbl-box">
        <table class="tbl fm-tbl">
          <thead><tr><th>匹配路径</th><th class="r" style="width:96px">大小</th><th class="r" style="width:168px">操作</th></tr></thead>
          <tbody>
            ${fr.items.length ? fr.items.map((it) => `
              <tr>
                <td>
                  <button type="button" class="fm-name-btn" data-action="fm-cd" data-path="${esc(it.is_dir ? it.path : parentPosix(it.path))}">
                    <span class="fm-ico ${it.is_dir ? 'dir' : 'text'}">${it.is_dir ? ICONS.folder : ICONS.cloud}</span>
                    <span class="mono">${esc(it.path)}</span>
                  </button>
                </td>
                <td class="r num muted">${it.is_dir ? '—' : fmtBytes(it.size)}</td>
                <td class="r fm-act-col">
                  <button type="button" class="btn btn-soft btn-xs" data-action="fm-cd" data-path="${esc(it.is_dir ? it.path : parentPosix(it.path))}">定位</button>
                  ${!it.is_dir ? `<button type="button" class="btn btn-ghost btn-xs" data-action="fm-edit" data-path="${esc(it.path)}">编辑</button><button type="button" class="btn btn-ghost btn-xs" data-action="fm-download" data-path="${esc(it.path)}">下载</button>` : ''}
                </td>
              </tr>`).join('') : '<tr><td colspan="3" class="zero-box">未找到匹配的文件或目录</td></tr>'}
          </tbody>
        </table>
      </div>`;
    if (footEl) footEl.textContent = `递归查找结果：${fr.items.length} 项（深度上限 5 层）`;
    return;
  }

  if (state.filesViewMode === 'terminal') {
    renderFileTerminalSurface(srv);
    updateCommandStrip();
    return;
  }

  const visible = getSortedVisibleEntries();
  const rendered = visible.slice(0, state.filesRenderLimit);
  const cutSet = new Set(
    state.filesClipboard?.mode === 'cut' && state.filesClipboard?.serverId === srv.id
      ? state.filesClipboard.paths
      : [],
  );
  const allChecked = visible.length > 0 && visible.every((e) => state.filesSelected.has(e.path));

  if (!visible.length) {
    mainEl.innerHTML = `<div class="zero-box" style="flex:1">${state.filesEntries.length ? '当前目录无匹配项（可点「搜名」或「搜内容」深查）' : '目录为空 · 右键新建或拖拽上传'}</div>`;
  } else if (state.filesViewMode === 'grid') {
    mainEl.innerHTML = `
      <div class="fm-grid-wrap">
        ${rendered.map((e) => {
          const isSel = state.filesSelected.has(e.path);
          const isCut = cutSet.has(e.path);
          return `
            <div class="fm-tile ${isSel ? 'selected' : ''} ${isCut ? 'fm-cut-row' : ''}" draggable="true" data-fm-entry="${esc(e.path)}" data-fm-dir="${e.is_dir ? '1' : '0'}" ${e.is_dir ? `data-fm-drop-dir="${esc(e.path)}"` : ''} title="${esc(e.name)}（双击打开，拖拽移动，右键更多）">
              <div class="fm-tile-ico">${entryIcon(e)}</div>
              <div class="fm-tile-name mono">${esc(e.name)}</div>
              <div class="fm-tile-meta num muted">${e.is_dir ? '文件夹' : fmtBytes(e.size)}</div>
            </div>`;
        }).join('')}
      </div>
      ${visible.length > rendered.length ? `<div class="fm-more-bar"><button type="button" class="btn btn-soft btn-xs" data-action="fm-load-more">显示更多（已渲染 ${rendered.length} / ${visible.length} 项）</button></div>` : ''}`;
  } else {
    mainEl.innerHTML = `
      <div class="tbl-box fm-tbl-box">
        <table class="tbl fm-tbl">
          <thead>
            <tr>
              <th style="width:34px;padding-right:0"><input type="checkbox" id="fm-check-all" data-change="fm-select-all" ${allChecked ? 'checked' : ''} aria-label="全选" /></th>
              <th class="fm-sort-th" data-action="fm-sort" data-col="name">名称${sortArrow('name')}</th>
              <th class="fm-sort-th r" data-action="fm-sort" data-col="size" style="width:92px">大小${sortArrow('size')}</th>
              <th style="width:68px">权限</th>
              <th class="fm-sort-th" data-action="fm-sort" data-col="mtime" style="width:128px">修改时间${sortArrow('mtime')}</th>
              <th class="r" style="width:118px">操作</th>
            </tr>
          </thead>
          <tbody>
            ${rendered.map((e) => {
              const isSel = state.filesSelected.has(e.path);
              const isCut = cutSet.has(e.path);
              let quickBtn = '';
              if (e.is_dir) {
                quickBtn = `<button type="button" class="btn btn-soft btn-xs" data-action="fm-cd" data-path="${esc(e.path)}">打开</button>`;
              } else if (e.is_script) {
                quickBtn = `<button type="button" class="btn btn-soft btn-xs" data-action="fm-run-script" data-path="${esc(e.path)}" data-name="${esc(e.name)}">执行</button>`;
              } else if (isImageName(e.name)) {
                quickBtn = `<button type="button" class="btn btn-soft btn-xs" data-action="fm-preview-img" data-path="${esc(e.path)}">预览</button>`;
              } else if (isLogLikeName(e.name) && e.size > 131072) {
                quickBtn = `<button type="button" class="btn btn-soft btn-xs" data-action="fm-tail" data-path="${esc(e.path)}">日志</button>`;
              } else if (e.is_text_like || e.size <= 65536) {
                quickBtn = `<button type="button" class="btn btn-soft btn-xs" data-action="fm-edit" data-path="${esc(e.path)}">编辑</button>`;
              } else if (isArchiveName(e.name)) {
                quickBtn = `<button type="button" class="btn btn-soft btn-xs" data-action="fm-extract" data-path="${esc(e.path)}" data-name="${esc(e.name)}">解压</button>`;
              } else {
                quickBtn = `<button type="button" class="btn btn-ghost btn-xs" data-action="fm-download" data-path="${esc(e.path)}">下载</button>`;
              }

              return `
                <tr class="fm-row ${isSel ? 'selected' : ''} ${isCut ? 'fm-cut-row' : ''}" draggable="true" data-fm-entry="${esc(e.path)}" data-fm-dir="${e.is_dir ? '1' : '0'}" ${e.is_dir ? `data-fm-drop-dir="${esc(e.path)}"` : ''}>
                  <td style="padding-right:0"><input type="checkbox" data-change="fm-check-row" data-path="${esc(e.path)}" ${isSel ? 'checked' : ''} /></td>
                  <td class="fm-name-col">
                    <span class="fm-name-inline">
                      ${entryIcon(e)}
                      <span class="mono fm-entry-name" title="${esc(e.name)}">${esc(e.name)}${e.is_dir ? '/' : ''}</span>
                      ${e.is_script ? '<span class="inline-badge ok">脚本</span>' : ''}
                      ${e.is_symlink ? '<span class="inline-badge neutral">链接</span>' : ''}
                    </span>
                  </td>
                  <td class="r num muted">${e.is_dir ? '—' : fmtBytes(e.size)}</td>
                  <td>${isWindowsOs(srv) ? '<span class="muted mono" title="Windows NTFS 权限">NTFS</span>' : `<button type="button" class="perm-pill mono" data-action="fm-chmod" data-path="${esc(e.path)}" data-mode="${esc(e.mode_octal)}" title="${esc(e.mode_rwx)}">${esc(e.mode_octal)}</button>`}</td>
                  <td class="num muted">${esc(fmtUnix(e.mtime))}</td>
                  <td class="r fm-act-col">${quickBtn}<button type="button" class="btn btn-ghost btn-xs" data-action="fm-open-ctx-btn" data-path="${esc(e.path)}" title="右键菜单">⋯</button></td>
                </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>
      ${visible.length > rendered.length ? `<div class="fm-more-bar"><button type="button" class="btn btn-soft btn-xs" data-action="fm-load-more">显示更多（已渲染 ${rendered.length} / ${visible.length} 项）</button></div>` : ''}`;
  }

  updateCommandStrip();
}

export function loadMoreFiles() {
  state.filesRenderLimit += 300;
  renderFilesView();
}

function openEntryDefault(path) {
  const e = state.filesEntries.find((x) => x.path === path);
  if (!e) return;
  if (e.is_dir) {
    loadFilesDirectory(e.path, { recordHistory: true });
    return;
  }
  if (isImageName(e.name)) {
    openImagePreview(e.path);
    return;
  }
  if (isLogLikeName(e.name) && e.size > 131072) {
    openTailViewer(e.path);
    return;
  }
  if (e.is_text_like || e.is_script || (e.size <= 65536 && !isCompressedVisual(e.name))) {
    openFileEditor(e.path, false);
    return;
  }
  downloadRemoteFileAction(e.path);
}

/* =========================================================================
 * Windows-Style Floating Right-Click Context Menu
 * ========================================================================= */
export function closeContextMenu() {
  const menu = document.getElementById('fm-ctx-menu');
  if (menu) menu.classList.add('hidden');
}

export function showContextMenuAt(x, y, targetPath = null) {
  const srv = getActiveFilesServer();
  const menu = document.getElementById('fm-ctx-menu');
  if (!srv || !menu) return;

  const cb = state.filesClipboard;
  const canPaste = Boolean(cb && cb.serverId === srv.id && cb.paths?.length);
  const delAllowed = isEffectiveDeleteAllowed(srv);
  const items = [];

  if (targetPath) {
    if (!state.filesSelected.has(targetPath)) {
      state.filesSelected = new Set([targetPath]);
      state.filesAnchorPath = targetPath;
      patchSelectionDOM();
    }
    const sel = getSelectedEntries();
    if (sel.length === 1) {
      const e = sel[0];
      if (e.is_dir) {
        items.push({ label: '打开文件夹', kbd: '双击', action: 'fm-cd', attrs: `data-path="${esc(e.path)}"` });
        if (srv.capabilities?.allow_diagnostics) {
          items.push({ label: '在日志中心扫描此目录日志', action: 'fm-scan-dir-logs', attrs: `data-path="${esc(e.path)}"` });
        }
        items.push({ label: '流式打包下载 (.tar.gz)', action: 'fm-download-sel' });
        items.push({ label: getServerPins(srv.id).includes(e.path) ? '取消固定快速访问' : '固定到快速访问', action: 'fm-pin-toggle', attrs: `data-path="${esc(e.path)}"` });
        items.push({ label: '设为备份任务目录', action: 'fm-create-job-path', attrs: `data-path="${esc(e.path)}"` });
      } else {
        if (e.is_script) {
          items.push({ label: '立即执行脚本', action: 'fm-run-script', attrs: `data-path="${esc(e.path)}" data-name="${esc(e.name)}"` });
        }
        if (isImageName(e.name)) {
          items.push({ label: '在线预览图片', kbd: '双击', action: 'fm-preview-img', attrs: `data-path="${esc(e.path)}"` });
        } else {
          items.push({ label: '在线查看 / 编辑', kbd: '双击', action: 'fm-edit', attrs: `data-path="${esc(e.path)}"` });
          items.push({ label: '查看尾部日志 (tail)', action: 'fm-tail', attrs: `data-path="${esc(e.path)}"` });
          if (isLogLikeName(e.name) && srv.capabilities?.allow_diagnostics) {
            items.push({ label: '在日志中心打开', action: 'fm-open-in-logs', attrs: `data-path="${esc(e.path)}"` });
          }
        }
        items.push({ label: '下载到本地', action: 'fm-download', attrs: `data-path="${esc(e.path)}"` });
        if (isArchiveName(e.name)) {
          items.push({ label: '在线解压到子目录', action: 'fm-extract', attrs: `data-path="${esc(e.path)}" data-name="${esc(e.name)}"` });
        }
      }
      items.push({ div: true });
      items.push({ label: '复制', kbd: modKey('C'), action: 'fm-copy-sel' });
      items.push({ label: '剪切', kbd: modKey('X'), action: 'fm-cut-sel' });
      if (canPaste && e.is_dir) {
        items.push({ label: `粘贴 (${cb.paths.length})`, kbd: modKey('V'), action: 'fm-paste' });
      }
      items.push({ label: isWindowsOs(srv) ? '服务端打包 (.zip)' : '服务端打包 (.tar.gz)', action: 'fm-archive-sel' });
      items.push({ div: true });
      items.push({ label: '重命名', kbd: 'F2', action: 'fm-rename', attrs: `data-path="${esc(e.path)}" data-name="${esc(e.name)}"` });
      if (!isWindowsOs(srv)) {
        items.push({ label: `修改权限 (${e.mode_octal})`, action: 'fm-chmod', attrs: `data-path="${esc(e.path)}" data-mode="${esc(e.mode_octal)}"` });
      }
      items.push({ label: '复制完整路径', action: 'copy-text', attrs: `data-copy="${esc(formatClientDisplayPath(srv.os, e.path))}" data-label="已复制远端路径"` });
      if (e.is_dir) {
        items.push({ label: '复制 cd 进入命令', action: 'fm-copy-cmd', attrs: `data-kind="cd" data-path="${esc(e.path)}"` });
      } else {
        if (e.is_text_like || isLogLikeName(e.name)) {
          items.push({ label: '复制 tail -f 命令', action: 'fm-copy-cmd', attrs: `data-kind="tail" data-path="${esc(e.path)}"` });
        }
        items.push({ label: '复制 SCP 下载命令', action: 'fm-copy-cmd', attrs: `data-kind="scp" data-path="${esc(e.path)}"` });
      }
      items.push({ label: '属性详情', kbd: 'Alt+↵', action: 'fm-props', attrs: `data-path="${esc(e.path)}"` });
      items.push({ div: true });
      items.push({
        label: delAllowed ? '删除' : '🔒 删除（总开关已关）',
        kbd: delAllowed ? 'Del' : '',
        danger: delAllowed,
        locked: !delAllowed,
        action: 'fm-delete',
        attrs: `data-path="${esc(e.path)}" data-name="${esc(e.name)}" data-dir="${e.is_dir ? '1' : '0'}"`,
      });
    } else if (sel.length > 1) {
      items.push({ label: `流式打包下载 ${sel.length} 项 (.tar.gz)`, action: 'fm-download-sel' });
      items.push({ label: `复制 ${sel.length} 项`, kbd: modKey('C'), action: 'fm-copy-sel' });
      items.push({ label: `剪切 ${sel.length} 项`, kbd: modKey('X'), action: 'fm-cut-sel' });
      items.push({ label: isWindowsOs(srv) ? `服务端打包 ${sel.length} 项 (.zip)` : `服务端打包 ${sel.length} 项 (.tar.gz)`, action: 'fm-archive-sel' });
      if (!isWindowsOs(srv)) {
        items.push({ label: `批量修改权限 (${sel.length} 项)`, action: 'fm-batch-chmod' });
      }
      items.push({ div: true });
      items.push({
        label: delAllowed ? `批量删除 ${sel.length} 项` : `🔒 批量删除（总开关已关）`,
        kbd: delAllowed ? 'Del' : '',
        danger: delAllowed,
        locked: !delAllowed,
        action: 'fm-delete-sel',
      });
    }
  } else {
    items.push({ label: '刷新当前目录', kbd: 'F5', action: 'fm-refresh' });
    items.push({ div: true });
    items.push({ label: '新建文件夹', action: 'fm-mkdir' });
    items.push({ label: '新建文件 / .sh 脚本', action: 'fm-new-file' });
    if (canPaste) {
      items.push({ label: `${cb.mode === 'cut' ? '移动粘贴' : '粘贴'} (${cb.paths.length} 项)`, kbd: modKey('V'), action: 'fm-paste' });
    }
    items.push({ div: true });
    items.push({ label: '上传本地文件…', action: 'fm-upload-trigger' });
    items.push({ label: '上传整个文件夹…', action: 'fm-upload-dir-trigger' });
    items.push({ label: '复制当前目录路径', action: 'copy-text', attrs: `data-copy="${esc(state.filesPath)}" data-label="已复制当前路径"` });
  }

  menu.innerHTML = items
    .map((it) =>
      it.div
        ? '<div class="ctx-div"></div>'
        : `<button type="button" class="ctx-item ${it.danger ? 'danger' : ''} ${it.locked ? 'locked-del' : ''}" data-action="${it.action}" ${it.attrs || ''}><span>${esc(it.label)}</span>${it.kbd ? `<kbd>${esc(it.kbd)}</kbd>` : ''}</button>`,
    )
    .join('');

  menu.classList.remove('hidden');
  const rect = menu.getBoundingClientRect();
  const left = Math.min(x, window.innerWidth - rect.width - 10);
  const top = Math.min(y, window.innerHeight - rect.height - 10);
  menu.style.left = `${Math.max(8, left)}px`;
  menu.style.top = `${Math.max(8, top)}px`;
}

/* =========================================================================
 * Remote Image Preview Modal (Immediate Loader + Dimensions + Download)
 * ========================================================================= */
let previewImgUrl = null;
let previewImgPath = null;
let previewRequest = null;

function clearImagePreview() {
  previewRequest?.abort();
  previewRequest = null;
  const img = document.getElementById('fi-img');
  img.onload = img.onerror = null;
  img.removeAttribute('src');
  img.classList.add('hidden');
  document.getElementById('fi-meta').textContent = '';
  if (previewImgUrl) {
    URL.revokeObjectURL(previewImgUrl);
    previewImgUrl = null;
  }
  previewImgPath = null;
}

export function closeImagePreview() {
  clearImagePreview();
  closeModal('file-image-modal');
}

export function downloadPreviewImage() {
  if (previewImgPath) downloadRemoteFileAction(previewImgPath);
}

export async function openImagePreview(path) {
  const srv = getActiveFilesServer();
  if (!srv || !path) return;
  clearImagePreview();
  const request = previewRequest = new AbortController();
  previewImgPath = path;
  const name = path.split('/').pop() || 'image';
  document.getElementById('fi-title').textContent = name;
  document.getElementById('fi-meta').textContent = path;
  const loader = document.getElementById('fi-loading');
  const img = document.getElementById('fi-img');
  loader.classList.remove('hidden');
  img.classList.add('hidden');
  openModal('file-image-modal');

  try {
    const blob = await api.downloadRemoteFileWithProgress(srv.id, path, null, request.signal);
    if (request !== previewRequest) return;
    previewImgUrl = URL.createObjectURL(blob);
    img.onload = () => {
      loader.classList.add('hidden');
      img.classList.remove('hidden');
      document.getElementById('fi-meta').textContent = `${path} · ${img.naturalWidth} × ${img.naturalHeight} · ${fmtBytes(blob.size)}`;
    };
    img.onerror = () => {
      loader.classList.add('hidden');
      toast('无法渲染此图片格式，请直接下载查看', 'err');
    };
    img.src = previewImgUrl;
  } catch (e) {
    if (request !== previewRequest || e.staleSession) return;
    closeImagePreview();
    toast('图片加载失败：' + humanizeError(e.message), 'err');
  }
}

/* =========================================================================
 * Windows-Style File Properties Modal (Immediate Loader + SHA-256 / du -sh)
 * ========================================================================= */
let propsReqSeq = 0;

export async function openPropertiesModal(path, computeExtra = false) {
  const srv = getActiveFilesServer();
  if (!srv || !path) {
    return;
  }
  const bodyEl = document.getElementById('fp-body');
  const footEl = document.getElementById('fp-foot');
  const titleEl = document.getElementById('fp-title');
  const subEl = document.getElementById('fp-sub');
  if (!bodyEl) {
    return;
  }
  const seq = ++propsReqSeq;

  titleEl.textContent = '属性详情';
  subEl.textContent = path;
  bodyEl.innerHTML = `<div class="modal-loader"><span class="spin-ring lg"></span><span>${computeExtra ? '正在远端计算 SHA-256 / 目录占用…' : '正在读取属性元数据…'}</span></div>`;
  if (footEl) {
    footEl.classList.add('hidden');
    footEl.innerHTML = '';
  }
  openModal('file-props-modal');

  try {
    const d = await api.statRemoteFile(srv.id, path, computeExtra);
    if (seq !== propsReqSeq || !isModalOpen('file-props-modal')) {
      return;
    }
    titleEl.textContent = `属性 · ${d.name}`;
    bodyEl.innerHTML = `
      <div class="rep-kv" style="margin-bottom:12px">
        <div class="rep-cell"><span>类型</span><strong>${d.is_dir ? '文件夹' : d.is_symlink ? '符号链接' : '常规文件'}</strong></div>
        <div class="rep-cell"><span>大小</span><strong class="num">${d.is_dir ? (d.dir_size_human ? esc(d.dir_size_human) : '点击下方统计目录大小') : `${fmtBytes(d.size)} (${Number(d.size).toLocaleString()} 字节)`}</strong></div>
        <div class="rep-cell"><span>权限 (chmod)</span><strong class="mono">${esc(d.mode_octal)} (${esc(d.mode_rwx)})</strong></div>
        <div class="rep-cell"><span>所有者 UID / GID</span><strong class="mono">${d.uid ?? '—'} : ${d.gid ?? '—'}</strong></div>
        <div class="rep-cell"><span>修改时间</span><strong class="num">${esc(fmtUnix(d.mtime))}</strong></div>
        <div class="rep-cell"><span>访问时间</span><strong class="num">${esc(fmtUnix(d.atime))}</strong></div>
      </div>
      <div class="inset-list panel-box">
        <div class="il-row">
          <span class="muted">完整路径</span>
          <code class="copyable path-wrap" data-action="copy-text" data-copy="${esc(d.path)}" data-label="已复制路径">${esc(d.path)}</code>
        </div>
        ${d.symlink_target ? `<div class="il-row"><span class="muted">链接目标</span><code class="path-wrap">${esc(d.symlink_target)}</code></div>` : ''}
        ${d.sha256 ? `<div class="il-row"><span class="muted">SHA-256</span><code class="copyable path-wrap" data-action="copy-text" data-copy="${esc(d.sha256)}" data-label="已复制 SHA-256">${esc(d.sha256)}</code></div>` : ''}
      </div>`;
    const footHtml = `
      <div class="tb-group" style="width:100%;justify-content:space-between">
        <div class="tb-group">
          ${!computeExtra ? `<button type="button" class="btn btn-soft btn-sm" data-action="fm-props-extra" data-path="${esc(d.path)}">${d.is_dir ? '统计目录占用 (du -sh)' : '计算远端 SHA-256'}</button>` : ''}
          ${!isWindowsOs(srv) ? `<button type="button" class="btn btn-ghost btn-sm" data-action="fm-chmod" data-path="${esc(d.path)}" data-mode="${esc(d.mode_octal)}">修改权限</button>` : ''}
        </div>
        <button type="button" class="btn btn-primary btn-sm" data-action="close-modal" data-modal="file-props-modal">关闭</button>
      </div>`;
    if (footEl) {
      footEl.innerHTML = footHtml;
      footEl.classList.remove('hidden');
    } else {
      bodyEl.insertAdjacentHTML('beforeend', `<div style="margin-top:12px">${footHtml}</div>`);
    }
  } catch (e) {
    if (seq !== propsReqSeq || !isModalOpen('file-props-modal')) {
      return;
    }
    bodyEl.innerHTML = `<div class="err-human"><strong>无法读取属性</strong>${esc(maskText(humanizeError(e.message)))}<div class="err-tech mono">${esc(maskText(e.message))}</div></div>`;
  }
}

/* =========================================================================
 * Large Log Tail Viewer Modal (Immediate Loader + Auto-Follow)
 * ========================================================================= */
let tailTimer = null;
let tailReqSeq = 0;

export function stopTailAutoFollow() {
  if (tailTimer) {
    clearInterval(tailTimer);
    tailTimer = null;
  }
  state.filesTailState.autoFollow = false;
  const chk = document.getElementById('ft-autofollow');
  if (chk) chk.checked = false;
}

export async function openTailViewer(path, lines = null) {
  const srv = getActiveFilesServer();
  if (!srv || !path) return;
  state.filesTailState.path = path;
  if (lines) state.filesTailState.lines = Number(lines);
  document.getElementById('ft-title').textContent = `日志尾部查看 · ${path.split('/').pop()}`;
  document.getElementById('ft-path').textContent = `${displayName(srv)} · ${path}`;
  document.getElementById('ft-output').textContent = '⟳ 正在读取远端日志尾部…';
  document.getElementById('ft-meta').textContent = '加载中…';
  const sel = document.getElementById('ft-lines-select');
  if (sel) sel.value = String(state.filesTailState.lines);
  openModal('file-tail-modal');
  await refreshTailViewer();
}

export async function refreshTailViewer(opts = {}) {
  const srv = getActiveFilesServer();
  const st = state.filesTailState;
  if (!srv || !st.path) {
    return;
  }
  const outEl = document.getElementById('ft-output');
  const metaEl = document.getElementById('ft-meta');
  if (!outEl) {
    return;
  }
  const seq = ++tailReqSeq;
  try {
    const r = await api.tailRemoteFile(srv.id, st.path, st.lines, opts);
    if (seq !== tailReqSeq || !isModalOpen('file-tail-modal')) {
      return;
    }
    outEl.textContent = maskText(r.content) || '(文件为空)';
    outEl.scrollTop = outEl.scrollHeight;
    if (metaEl) {
      metaEl.textContent = `文件总大小 ${fmtBytes(r.size)} · 显示最后 ${r.lines_requested} 行 · 更新于 ${fmtUnix(r.mtime)}`;
    }
  } catch (e) {
    if (e.staleSession || seq !== tailReqSeq || !isModalOpen('file-tail-modal')) {
      return;
    }
    outEl.textContent = maskText(`读取失败：${humanizeError(e.message)}\n${e.message}`);
    stopTailAutoFollow();
  }
}

export function setTailAutoFollow(on) {
  stopTailAutoFollow();
  if (on) {
    state.filesTailState.autoFollow = true;
    const chk = document.getElementById('ft-autofollow');
    if (chk) chk.checked = true;
    tailTimer = setInterval(() => {
      if (!isModalOpen('file-tail-modal')) {
        stopTailAutoFollow();
        return;
      }
      if (document.hidden || document.body.inert) return;
      refreshTailViewer({ background: true });
    }, 3000);
  }
}

/* =========================================================================
 * Online Text / Shell Script Editor Modal (Immediate Loader, Find/Replace, Templates, JSON Format, Dirty Guard)
 * ========================================================================= */
function isEditorDirty() {
  const ta = document.getElementById('fe-textarea');
  return Boolean(ta && ta.value !== state.filesEditorOriginal);
}

function syncEditorGutter() {
  const ta = document.getElementById('fe-textarea');
  const gutter = document.getElementById('fe-gutter');
  if (!ta || !gutter) return;
  const count = Math.max(1, (ta.value || '').split('\n').length);
  if (Number(gutter.dataset.lineCount) !== count) {
    gutter.dataset.lineCount = String(count);
    const nums = new Array(count);
    for (let i = 0; i < count; i += 1) nums[i] = i + 1;
    gutter.textContent = nums.join('\n');
  }
  gutter.scrollTop = ta.scrollTop;
}

function applyEditorAppearance() {
  const ta = document.getElementById('fe-textarea');
  const gutter = document.getElementById('fe-gutter');
  const wrapBtn = document.getElementById('fe-wrap-btn');
  const fs = Math.max(11, Math.min(20, Number(state.filesEditorFontSize) || 13));
  if (ta) {
    ta.style.fontSize = `${fs}px`;
    ta.classList.toggle('wrap-on', Boolean(state.filesEditorWrap));
    ta.wrap = state.filesEditorWrap ? 'soft' : 'off';
  }
  if (gutter) {
    gutter.style.fontSize = `${fs}px`;
  }
  if (wrapBtn) {
    wrapBtn.classList.toggle('btn-soft', Boolean(state.filesEditorWrap));
    wrapBtn.classList.toggle('btn-ghost', !state.filesEditorWrap);
  }
}

export function toggleEditorWrap() {
  state.filesEditorWrap = !state.filesEditorWrap;
  applyEditorAppearance();
}

function jumpEditorToLine(targetLine) {
  const ta = document.getElementById('fe-textarea');
  if (!ta) return;
  const lines = (ta.value || '').split('\n');
  const totalLines = Math.max(1, lines.length);
  const target = Math.max(1, Math.min(totalLines, Math.floor(Number(targetLine) || 1)));
  let offset = 0;
  for (let i = 0; i < target - 1; i += 1) offset += lines[i].length + 1;
  const lineEnd = offset + (lines[target - 1]?.length || 0);
  ta.focus();
  ta.setSelectionRange(offset, lineEnd);
  const lineHeight = (Number(state.filesEditorFontSize) || 13) * 1.62;
  ta.scrollTop = Math.max(0, (target - 5) * lineHeight);
  syncEditorGutter();
  toast(`已跳转到第 ${target} 行`, 'ok');
}

export function openEditorGotoLine() {
  const ta = document.getElementById('fe-textarea');
  if (!ta) return;
  const totalLines = Math.max(1, (ta.value || '').split('\n').length);
  activeFileOp = { kind: 'goto-line', totalLines };
  configureFileOpModal({
    title: '跳转到指定行',
    sub: `当前文件共 ${totalLines} 行`,
    label: `目标行号（1 – ${totalLines}）`,
    value: '1',
    placeholder: `输入 1 到 ${totalLines} 之间的行号`,
    okText: '跳转',
    showChmod: false,
  });
}

export function changeEditorFontSize(delta) {
  state.filesEditorFontSize = Math.max(11, Math.min(20, (Number(state.filesEditorFontSize) || 13) + Number(delta || 0)));
  applyEditorAppearance();
}

export function previewEditorDiff() {
  const ta = document.getElementById('fe-textarea');
  if (!ta) return;
  const before = (state.filesEditorOriginal || '').split('\n');
  const after = (ta.value || '').split('\n');
  if (state.filesEditorOriginal === ta.value) {
    toast('文件内容尚未发生修改');
    return;
  }
  const ops = computeLineDiff(before, after, 1500);
  let added = 0;
  let removed = 0;
  for (const op of ops) {
    if (op.type === 'add') added += 1;
    else if (op.type === 'del') removed += 1;
  }
  const keep = new Uint8Array(ops.length);
  for (let k = 0; k < ops.length; k += 1) {
    if (ops[k].type !== 'same') {
      for (let d = Math.max(0, k - 3); d <= Math.min(ops.length - 1, k + 3); d += 1) keep[d] = 1;
    }
  }
  const out = [];
  let skipping = false;
  for (let k = 0; k < ops.length; k += 1) {
    if (!keep[k]) {
      if (!skipping) {
        out.push('<div class="diff-line sep">··· 未改动行已折叠 ···</div>');
        skipping = true;
      }
      continue;
    }
    skipping = false;
    const op = ops[k];
    const cls = op.type === 'same' ? 'ctx' : op.type;
    const prefix = op.type === 'add' ? '+' : op.type === 'del' ? '-' : ' ';
    const ln = op.type === 'del' ? `${op.oldLine}` : `${op.newLine}`;
    out.push(`<div class="diff-line ${cls}">${prefix} ${String(ln).padStart(4, ' ')} | ${esc(op.line)}</div>`);
  }
  openReport(
    '保存前修改对比 (Diff)',
    `${state.filesEditingPath || ''} · 新增 ${added} 行 · 删除 ${removed} 行`,
    `<div class="diff-box">${out.join('') || '<div class="diff-line ctx">无内容差异</div>'}</div>`,
  );
}

function updateEditorStats() {
  const ta = document.getElementById('fe-textarea');
  const meta = document.getElementById('fe-stats');
  const dirtyEl = document.getElementById('fe-dirty-badge');
  const diffBtn = document.getElementById('fe-diff-btn');
  if (!ta) return;
  const val = ta.value || '';
  const lines = val ? val.split('\n').length : 0;
  const dirty = val !== state.filesEditorOriginal;
  if (meta) meta.textContent = `${lines} 行 · ${fmtBytes(new Blob([val]).size)}`;
  if (dirtyEl) dirtyEl.classList.toggle('hidden', !dirty);
  if (diffBtn) diffBtn.classList.toggle('hidden', !dirty || state.filesEditingIsNew);
  syncEditorGutter();
}

export async function closeFileEditorSafely() {
  if (isEditorDirty()) {
    const ok = await askConfirm({
      title: '放弃未保存的修改？',
      desc: '当前文件存在尚未保存的更改，关闭后这些编辑将会丢失。',
      okText: '放弃并关闭',
    });
    if (!ok) return;
  }
  closeModal('file-editor-modal');
}

export function toggleEditorFindBar(forceOpen = null) {
  const bar = document.getElementById('fe-find-bar');
  if (!bar) return;
  const show = forceOpen !== null ? forceOpen : bar.classList.contains('hidden');
  bar.classList.toggle('hidden', !show);
  if (show) {
    const inp = document.getElementById('fe-find-input');
    inp?.focus();
    inp?.select();
  }
}

export function editorFindNext() {
  const ta = document.getElementById('fe-textarea');
  const q = document.getElementById('fe-find-input')?.value || '';
  const st = document.getElementById('fe-find-status');
  if (!ta || !q) return;
  const text = ta.value;
  const lowerText = text.toLowerCase();
  const lowerQ = q.toLowerCase();
  const total = lowerText.split(lowerQ).length - 1;
  if (total === 0) {
    if (st) st.textContent = '0 匹配';
    return;
  }
  let idx = lowerText.indexOf(lowerQ, ta.selectionEnd);
  if (idx < 0) idx = lowerText.indexOf(lowerQ, 0);
  ta.focus();
  ta.setSelectionRange(idx, idx + q.length);
  if (st) st.textContent = `共 ${total} 处`;
}

export function editorReplaceAll() {
  const ta = document.getElementById('fe-textarea');
  const q = document.getElementById('fe-find-input')?.value || '';
  const rep = document.getElementById('fe-replace-input')?.value ?? '';
  if (!ta || !q) return;
  const count = ta.value.split(q).length - 1;
  if (!count) { toast('未找到可替换的内容'); return; }
  ta.value = ta.value.split(q).join(rep);
  updateEditorStats();
  toast(`已替换 ${count} 处`, 'ok');
}

export function editorFormatJson() {
  const ta = document.getElementById('fe-textarea');
  if (!ta) return;
  try {
    const parsed = JSON.parse(ta.value);
    ta.value = `${JSON.stringify(parsed, null, 2)}\n`;
    updateEditorStats();
    toast('已格式化 JSON', 'ok');
  } catch (e) {
    toast('JSON 语法有误：' + e.message, 'err');
  }
}

export function editorInsertTemplate(tplKey) {
  closePopovers();
  const body = SCRIPT_TEMPLATES[tplKey];
  const ta = document.getElementById('fe-textarea');
  if (!body || !ta) return;
  ta.value = body;
  updateEditorStats();
  toast('已插入脚本模板', 'ok');
}

let editorLoadSeq = 0;

function inferConfigValidatorFromPath(path) {
  const lower = String(path || '').replace(/\\/g, '/').toLowerCase();
  if (lower.includes('/nginx/') || lower.endsWith('nginx.conf')) return 'nginx';
  if (
    lower === '/etc/ssh/sshd_config'
    || lower.startsWith('/etc/ssh/sshd_config.d/')
    || lower.endsWith('/programdata/ssh/sshd_config')
    || lower.endsWith('/sshd_config')
  ) return 'sshd';
  if (lower.includes('haproxy') && lower.endsWith('.cfg')) return 'haproxy';
  if (lower.endsWith('caddyfile')) return 'caddy';
  if (lower.endsWith('.service') || lower.endsWith('.timer')) return 'systemd';
  return null;
}

function isConfigLikePath(path) {
  const lower = String(path || '').replace(/\\/g, '/').toLowerCase();
  return (
    /\.(conf|cnf|cfg|config|yml|yaml|properties|json|toml|ini|xml|env|service|timer)$/.test(lower)
    || lower.endsWith('caddyfile')
    || lower.endsWith('/hosts')
    || lower.endsWith('/crontab')
    || lower.endsWith('/sshd_config')
  );
}

function runLocalConfigLint(path, content) {
  const lower = String(path || '').toLowerCase();
  if (lower.endsWith('.json')) {
    try {
      JSON.parse(content);
      return { ok: true, msg: 'JSON 语法校验通过' };
    } catch (e) {
      return { ok: false, msg: `JSON 语法错误：${e.message}` };
    }
  }
  if (lower.endsWith('.yml') || lower.endsWith('.yaml')) {
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      if (/^\s*\t/.test(lines[i])) {
        return { ok: false, msg: `第 ${i + 1} 行缩进包含 Tab 制表符（YAML 规范要求使用空格缩进）` };
      }
    }
    return { ok: true, msg: `YAML 基础缩进检查通过（共 ${lines.length} 行）` };
  }
  if (lower.endsWith('.conf') || lower.includes('/nginx/')) {
    let depth = 0;
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const clean = lines[i].replace(/#.*$/, '');
      for (const ch of clean) {
        if (ch === '{') depth += 1;
        else if (ch === '}') {
          depth -= 1;
          if (depth < 0) return { ok: false, msg: `第 ${i + 1} 行出现多余的闭合花括号 '}'` };
        }
      }
    }
    if (depth !== 0) return { ok: false, msg: `花括号未闭合（缺少 ${depth} 个 '}'）` };
    return { ok: true, msg: '本地大括号配对检查通过' };
  }
  return null;
}

export async function openFileEditor(path, isNew = false, explicitServerId = null) {
  const srv = explicitServerId
    ? state.servers.find((s) => s.id === explicitServerId)
    : getActiveFilesServer();
  if (!srv) return;
  const reqSeq = ++editorLoadSeq;
  const ta = document.getElementById('fe-textarea');
  const mask = document.getElementById('fe-loading-mask');
  const titleEl = document.getElementById('fe-title');
  const pathEl = document.getElementById('fe-path');
  const execChk = document.getElementById('fe-make-exec');
  const bakChk = document.getElementById('fe-auto-backup');
  const runBtn = document.getElementById('fe-save-and-run');
  const saveBtn = document.getElementById('fe-save-btn');
  const jsonBtn = document.getElementById('fe-fmt-json-btn');
  const tplWrap = document.getElementById('fe-tpl-wrap');
  const valBtn = document.getElementById('fe-validate-btn');
  const bakBtn = document.getElementById('fe-backups-btn');
  const roNotice = document.getElementById('fe-ro-notice');

  state.filesEditingServerId = srv.id;
  state.filesEditingPath = path;
  state.filesEditingIsNew = isNew;
  const isWinSrv = isWindowsOs(srv);
  const lowerPath = path.toLowerCase();
  const isSh = isWinSrv
    ? ['.ps1', '.bat', '.cmd'].some((ext) => lowerPath.endsWith(ext))
    : lowerPath.endsWith('.sh');
  const isJson = lowerPath.endsWith('.json');
  const isCfg = isConfigLikePath(path);
  const remoteValidator = inferConfigValidatorFromPath(path);
  const showTpl = isNew || isSh || lowerPath.endsWith('.conf') || lowerPath.endsWith('.service') || lowerPath.endsWith('.ps1');
  const canWrite = Boolean(srv.capabilities?.allow_file_write);

  titleEl.textContent = isNew ? '新建远端文件' : isCfg ? '编辑服务器配置文件' : '在线编辑远端文件';
  pathEl.textContent = `${displayName(srv)} · ${maskText(formatClientDisplayPath(srv.os, path))}`;
  if (execChk) {
    execChk.checked = !isWinSrv && isSh;
    execChk.closest('label')?.classList.toggle('hidden', isWinSrv);
  }
  if (bakChk) {
    bakChk.checked = !isNew && isCfg;
    bakChk.disabled = isNew || !canWrite;
  }
  if (runBtn) runBtn.classList.toggle('hidden', !isSh || !canWrite);
  if (saveBtn) saveBtn.disabled = !canWrite;
  if (roNotice) roNotice.classList.toggle('hidden', canWrite);
  if (jsonBtn) jsonBtn.classList.toggle('hidden', !isJson);
  if (tplWrap) tplWrap.classList.toggle('hidden', !showTpl);
  if (bakBtn) bakBtn.classList.toggle('hidden', isNew);
  if (valBtn) {
    const canValidate = Boolean(remoteValidator || isJson || lowerPath.endsWith('.yml') || lowerPath.endsWith('.yaml') || lowerPath.endsWith('.conf'));
    valBtn.classList.toggle('hidden', !canValidate);
    valBtn.textContent = remoteValidator ? `校验 (${remoteValidator})` : '语法检查';
  }
  applyEditorAppearance();
  toggleEditorFindBar(false);

  if (isNew) {
    mask?.classList.add('hidden');
    ta.value = isSh
      ? (isWinSrv
        ? '#Requires -Version 5.1\n$ErrorActionPreference = \'Stop\'\n\n# 在此编写 Windows PowerShell 备份或运维脚本（可点右上角「插入模板」）\n'
        : '#!/bin/bash\nset -euo pipefail\n\n# 在此编写备份或运维脚本（可点右上角「插入模板」）\n')
      : '';
    state.filesEditorOriginal = ta.value;
    updateEditorStats();
    openModal('file-editor-modal');
    setTimeout(() => ta.focus(), 40);
    return;
  }

  // Open modal IMMEDIATELY with loading spinner so click feels instantaneous & cohesive!
  ta.value = '';
  state.filesEditorOriginal = '';
  mask?.classList.remove('hidden');
  updateEditorStats();
  openModal('file-editor-modal');

  try {
    const res = await api.readRemoteFile(srv.id, path);
    if (reqSeq !== editorLoadSeq || state.filesEditingServerId !== srv.id || state.filesEditingPath !== path) return;
    if (res.too_large) {
      closeModal('file-editor-modal');
      if (srv.id) state.filesTargetId = srv.id;
      toast(`文件较大（${fmtBytes(res.size)}，编辑上限 2 MB），已切换为尾部日志查看`, 'ok');
      openTailViewer(path);
      return;
    }
    if (res.is_binary) {
      closeModal('file-editor-modal');
      toast('检测到二进制文件，不支持文本编辑，请使用「下载」按钮', 'err');
      return;
    }
    ta.value = res.content || '';
    state.filesEditorOriginal = ta.value;
    if (execChk) execChk.checked = isSh || Boolean(res.permissions && (res.permissions & 0o100));
    mask?.classList.add('hidden');
    updateEditorStats();
    setTimeout(() => ta.focus(), 30);
  } catch (e) {
    if (reqSeq !== editorLoadSeq) return;
    closeModal('file-editor-modal');
    toast('读取失败：' + humanizeError(e.message), 'err');
  }
}

export async function validateActiveEditorConfig() {
  const sid = state.filesEditingServerId;
  const path = state.filesEditingPath;
  const ta = document.getElementById('fe-textarea');
  if (!sid || !path || !ta) return;
  const localRes = runLocalConfigLint(path, ta.value);
  if (localRes && !localRes.ok) {
    toast(localRes.msg, 'err');
    return;
  }
  const remoteValidator = inferConfigValidatorFromPath(path);
  const srv = state.servers.find((s) => s.id === sid);
  if (!remoteValidator || !srv?.capabilities?.allow_diagnostics) {
    if (localRes) toast(localRes.msg, 'ok');
    else toast('当前文件类型暂无远端校验器', 'warn');
    return;
  }
  const dirty = ta.value !== state.filesEditorOriginal;
  const btn = document.getElementById('fe-validate-btn');
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  try {
    const r = await api.validateServerConfig(sid, remoteValidator, path);
    const out = ((r.stdout || '') + (r.stderr ? `\n${r.stderr}` : '')).trim() || '(无输出)';
    openReport(
      r.title || `配置校验 (${remoteValidator})`,
      `${r.exit_code === 0 ? '校验通过' : `校验未通过 (exit ${r.exit_code})`} · 耗时 ${fmtDuration(r.duration_ms)}${dirty ? ' · 注意：远端校验针对服务器上已保存的文件，当前编辑器存在未保存修改' : ''}`,
      `<div class="auth-banner ${r.exit_code === 0 ? '' : 'err'}" style="margin-bottom:10px">${r.exit_code === 0 ? '✓ 远端配置语法有效，可安全重载服务。' : '✕ 检测到配置语法错误，请修复后再重载服务！'}</div><div class="term-out" style="border-radius:9px;max-height:46vh"><pre class="srv-diag-pre">${esc(maskText(out))}</pre></div>`,
    );
  } catch (e) {
    if (!e.staleSession) toast('配置校验失败：' + humanizeError(e.message), 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

export async function showEditorConfigBackups(explicitServerId = null, explicitPath = null) {
  const sid = explicitServerId || state.filesEditingServerId;
  const path = explicitPath || state.filesEditingPath;
  if (!sid || !path) return;
  openReport(
    '历史自动备份快照',
    maskText(path),
    '<div class="modal-loader"><span class="spin-ring"></span><span>正在查询同目录 .mavlt.bak.* 备份…</span></div>',
  );
  try {
    const res = await api.listRemoteFileBackups(sid, path);
    const items = Array.isArray(res?.items) ? res.items : [];
    const rows = items.length
      ? items.map((it) => `
          <tr>
            <td class="mono">${esc(maskText(it.name))}</td>
            <td class="r num">${fmtBytes(it.size)}</td>
            <td class="num muted">${esc(fmtUnix(it.mtime))}</td>
            <td class="r">
              <button type="button" class="btn btn-soft btn-xs" data-action="fe-restore-backup" data-sid="${esc(sid)}" data-target="${esc(path)}" data-bak="${esc(it.path)}">载入编辑器回滚</button>
            </td>
          </tr>`).join('')
      : '<tr><td colspan="4" class="zero-box">暂无该文件的自动备份（保存配置时勾选「保存前自动备份」即可自动生成）</td></tr>';
    openReport(
      '历史自动备份快照',
      `${maskText(path)} · 共 ${items.length} 份快照`,
      `<div class="panel-box tbl-box"><table class="tbl"><thead><tr><th>备份文件</th><th class="r">大小</th><th>备份时间</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`,
    );
  } catch (e) {
    closeModal('report-modal');
    if (!e.staleSession) toast('获取历史备份失败：' + humanizeError(e.message), 'err');
  }
}

export async function loadBackupIntoEditor(serverId, targetPath, backupPath) {
  if (!serverId || !targetPath || !backupPath) return;
  try {
    const res = await api.readRemoteFile(serverId, backupPath);
    closeModal('report-modal');
    if (state.filesEditingServerId !== serverId || state.filesEditingPath !== targetPath || !document.getElementById('file-editor-modal') || document.getElementById('file-editor-modal').classList.contains('hidden')) {
      await openFileEditor(targetPath, false, serverId);
    }
    const ta = document.getElementById('fe-textarea');
    if (ta) {
      ta.value = res.content || '';
      updateEditorStats();
      toast('已将历史备份载入编辑器，请点「修改对比」核对后再保存', 'ok');
    }
  } catch (e) {
    if (!e.staleSession) toast('读取备份内容失败：' + humanizeError(e.message), 'err');
  }
}

export async function saveFileEditor(runAfter = false) {
  const targetServerId = state.filesEditingServerId || getActiveFilesServer()?.id;
  const path = state.filesEditingPath;
  if (!targetServerId || !path) return;
  const srv = state.servers.find((s) => s.id === targetServerId);
  if (srv && !srv.capabilities?.allow_file_write) {
    toast('当前服务器未开启「文件写入」权限，请先在权限设置中开启', 'warn');
    return;
  }
  const ta = document.getElementById('fe-textarea');
  const localLint = runLocalConfigLint(path, ta.value);
  if (localLint && !localLint.ok) {
    const proceed = await askConfirm({
      title: '检测到潜在配置语法问题',
      desc: `${localLint.msg}。确定仍要强制保存吗？`,
      okText: '仍要保存',
    });
    if (!proceed) return;
  }
  const makeExec = !!document.getElementById('fe-make-exec')?.checked;
  const createBackup = !state.filesEditingIsNew && !!document.getElementById('fe-auto-backup')?.checked;
  const saveBtn = document.getElementById('fe-save-btn');
  const runBtn = document.getElementById('fe-save-and-run');
  if (saveBtn) { saveBtn.disabled = true; saveBtn.classList.add('is-loading'); }
  if (runBtn) runBtn.disabled = true;
  try {
    const res = await api.writeRemoteFile(targetServerId, path, ta.value, makeExec, createBackup);
    state.filesEditorOriginal = ta.value;
    updateEditorStats();
    const bakNote = res.backup_path ? '（已自动备份原文件）' : '';
    toast(`已保存 ${maskText(res.path)}（${fmtBytes(res.size)}）${bakNote}`, 'ok');
    const remoteValidator = inferConfigValidatorFromPath(path);
    if (!remoteValidator || runAfter) {
      closeModal('file-editor-modal');
    }
    if (state.filesTargetId === targetServerId) {
      await loadFilesDirectory(null, { recordHistory: false });
    }
    if (runAfter && state.filesTargetId === targetServerId) {
      const name = path.split('/').pop();
      await runRemoteScriptAction(path, name || path, true);
    }
  } catch (e) {
    if (!e.staleSession && !e.cancelled) toast('保存失败：' + humanizeError(e.message), 'err');
  } finally {
    if (saveBtn) { saveBtn.disabled = false; saveBtn.classList.remove('is-loading'); }
    if (runBtn) runBtn.disabled = false;
  }
}

/* =========================================================================
 * File Operations Modal (Mkdir / New File / Rename / Chmod / Batch Chmod / Archive)
 * ========================================================================= */
let activeFileOp = null;

export function openMkdirModal() {
  if (!getActiveFilesServer()) return;
  activeFileOp = { kind: 'mkdir' };
  configureFileOpModal({
    title: '新建文件夹',
    sub: `将在 ${state.filesPath} 下创建新子目录`,
    label: '文件夹名称',
    value: '',
    placeholder: '例如：tenant-a 或 backups',
    okText: '创建目录',
    showChmod: false,
  });
}

export function openNewFileModal() {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const isWin = isWindowsOs(srv);
  activeFileOp = { kind: 'newfile' };
  configureFileOpModal({
    title: isWin ? '新建远端文件 / .ps1 脚本' : '新建远端文件 / .sh 脚本',
    sub: `将在 ${formatClientDisplayPath(srv.os, state.filesPath)} 下创建并打开编辑器`,
    label: '文件名',
    value: isWin ? 'backup.ps1' : 'backup.sh',
    placeholder: isWin ? '例如：backup.ps1 或 app.config' : '例如：backup.sh 或 app.conf',
    okText: '创建并编辑',
    showChmod: false,
  });
}

export function openRenameModal(path, currentName) {
  if (!getActiveFilesServer()) return;
  activeFileOp = { kind: 'rename', path, currentName };
  configureFileOpModal({
    title: '重命名 (F2)',
    sub: path,
    label: '新名称',
    value: currentName,
    placeholder: currentName,
    okText: '确认重命名',
    showChmod: false,
  });
}

export function openChmodModal(path, currentOctal) {
  if (!getActiveFilesServer()) return;
  activeFileOp = { kind: 'chmod', path };
  configureFileOpModal({
    title: '修改文件权限 (chmod)',
    sub: path,
    label: '八进制权限值（如 0755 / 0644 / 0600）',
    value: currentOctal && /^\d{3,4}$/.test(currentOctal) ? currentOctal : '0755',
    placeholder: '0755',
    okText: '应用权限',
    showChmod: true,
  });
}

export function openBatchChmodModal() {
  if (!getActiveFilesServer()) return;
  const sel = getSelectedEntries();
  if (!sel.length) { toast('请先选择项目'); return; }
  if (sel.length === 1) {
    openChmodModal(sel[0].path, sel[0].mode_octal);
    return;
  }
  activeFileOp = { kind: 'batch-chmod', paths: sel.map((e) => e.path) };
  configureFileOpModal({
    title: `批量修改权限 (${sel.length} 项)`,
    sub: `将同时应用到选中的 ${sel.length} 个远端文件/目录`,
    label: '八进制权限值（如 0755 / 0644 / 0600）',
    value: '0755',
    placeholder: '0755',
    okText: `应用到 ${sel.length} 项`,
    showChmod: true,
  });
}

export function openArchiveModal() {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const sel = getSelectedEntries();
  if (!sel.length) { toast('请先选择要压缩的文件或文件夹'); return; }
  const isWin = isWindowsOs(srv);
  const ext = isWin ? '.zip' : '.tar.gz';
  const defaultName = sel.length === 1 ? `${sel[0].name}${ext}` : `archive-${new Date().toISOString().slice(0, 10)}${ext}`;
  activeFileOp = { kind: 'archive', names: sel.map((e) => e.name) };
  configureFileOpModal({
    title: `服务端打包压缩 (${sel.length} 项)`,
    sub: `在 ${formatClientDisplayPath(srv.os, state.filesPath)} 内直接打包，零下载流量`,
    label: isWin ? '归档文件名 (.zip)' : '归档文件名 (.tar.gz)',
    value: defaultName,
    placeholder: isWin ? 'backup.zip' : 'backup.tar.gz',
    okText: '开始压缩',
    showChmod: false,
  });
}

function configureFileOpModal({ title, sub, label, value, placeholder, okText, showChmod }) {
  const f = document.getElementById('file-op-form');
  if (!f) return;
  document.getElementById('file-op-title').textContent = title;
  document.getElementById('file-op-sub').textContent = sub;
  document.getElementById('file-op-label').textContent = label;
  f.value.value = value;
  f.value.placeholder = placeholder;
  document.getElementById('file-op-ok').textContent = okText;
  document.getElementById('file-op-chmod-presets')?.classList.toggle('hidden', !showChmod);
  openModal('file-op-modal');
  setTimeout(() => { f.value.focus(); f.value.select(); }, 35);
}

export function setChmodPreset(mode) {
  const f = document.getElementById('file-op-form');
  if (f) f.value.value = mode;
}

async function submitFileOpForm(ev) {
  ev.preventDefault();
  if (!activeFileOp) return;
  const val = ev.target.value.value.trim();
  if (!val) { toast('请输入有效内容', 'err'); return; }
  if (activeFileOp.kind === 'goto-line') {
    const lineNum = Number(val);
    if (!Number.isFinite(lineNum) || lineNum < 1) {
      toast('请输入有效的正整数行号', 'err');
      return;
    }
    closeModal('file-op-modal');
    jumpEditorToLine(lineNum);
    return;
  }
  const srv = getActiveFilesServer();
  if (!srv) return;
  const okBtn = document.getElementById('file-op-ok');
  if (okBtn) { okBtn.disabled = true; okBtn.classList.add('is-loading'); }
  try {
    if (activeFileOp.kind === 'mkdir') {
      await api.mkdirRemote(srv.id, state.filesPath, val);
      closeModal('file-op-modal');
      toast(`已创建目录 ${val}`, 'ok');
      await loadFilesDirectory(null, { recordHistory: false });
    } else if (activeFileOp.kind === 'newfile') {
      if (val.includes('/') || val === '.' || val === '..') { toast('文件名不能包含 / 或 ..', 'err'); return; }
      const fullPath = joinPosix(state.filesPath, val);
      closeModal('file-op-modal');
      await openFileEditor(fullPath, true);
    } else if (activeFileOp.kind === 'rename') {
      if (val.includes('/') || val === '.' || val === '..') { toast('新名称不能包含 / 或 ..', 'err'); return; }
      const newPath = joinPosix(parentPosix(activeFileOp.path), val);
      await api.renameRemote(srv.id, activeFileOp.path, newPath);
      closeModal('file-op-modal');
      toast(`已重命名为 ${val}`, 'ok');
      await loadFilesDirectory(null, { recordHistory: false });
    } else if (activeFileOp.kind === 'chmod') {
      const r = await api.chmodRemote(srv.id, activeFileOp.path, val);
      closeModal('file-op-modal');
      toast(`权限已更新为 ${r.mode_octal}`, 'ok');
      await loadFilesDirectory(null, { recordHistory: false });
    } else if (activeFileOp.kind === 'batch-chmod') {
      const r = await api.batchChmodRemote(srv.id, activeFileOp.paths, val);
      closeModal('file-op-modal');
      if (r.failed?.length) toast(`已改 ${r.succeeded.length} 项，失败 ${r.failed.length} 项`, 'err');
      else toast(`已批量修改 ${r.succeeded.length} 项权限为 ${val}`, 'ok');
      await loadFilesDirectory(null, { recordHistory: false });
    } else if (activeFileOp.kind === 'archive') {
      closeModal('file-op-modal');
      setFilesBusy(true, `正在服务端打包 ${val}…`);
      const r = await api.archiveRemote(srv.id, state.filesPath, activeFileOp.names, val);
      toast(`压缩完成：${r.path}`, 'ok');
      await loadFilesDirectory(null, { recordHistory: false });
    }
  } catch (e) {
    setFilesBusy(false);
    toast('操作失败：' + humanizeError(e.message), 'err');
  } finally {
    if (okBtn) { okBtn.disabled = false; okBtn.classList.remove('is-loading'); }
  }
}

export async function extractArchiveAction(path, name) {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const ok = await askConfirm({
    title: `在线解压「${name}」？`,
    desc: `将在服务端先执行 Zip-Slip 路径安全检查，通过后解压到当前目录下的同名子文件夹中。`,
    okText: '安全解压',
  });
  if (!ok) return;
  setFilesBusy(true, `正在安全校验并解压 ${name}…`);
  try {
    const r = await api.extractRemote(srv.id, path);
    toast(`解压完成（共 ${r.entries} 项）→ ${r.dest_dir}`, 'ok');
    await loadFilesDirectory(null, { recordHistory: false });
  } catch (e) {
    setFilesBusy(false);
    toast('解压失败：' + humanizeError(e.message), 'err');
  }
}

/* =========================================================================
 * Unified Transfer Dock (Live Foreground Staging/Downloads + Daemon Background SFTP Uploads!)
 * ========================================================================= */
let cancelCurrentTransfer = null;
let transferCancelled = false;
let foregroundTransferActive = false;
let bgUploadPollTimer = null;
let bgUploadRequest = null;
let bgUploadRefreshPending = false;
const bgUploadKnownStatus = new Map();

function fmtEta(secs) {
  if (secs === null || secs === undefined || !Number.isFinite(Number(secs))) return '计算中…';
  const s = Math.max(0, Math.round(Number(secs)));
  if (s === 0) return '即将完成';
  if (s < 60) return `预计 ${s} 秒`;
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) return `预计 ${m}分${remS ? `${remS}秒` : ''}`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return `预计 ${h}小时${remM ? `${remM}分` : ''}`;
}

export function cancelActiveUpload() {
  // Cancels only client-side foreground transfer (XHR staging or download);
  // daemon-owned background SFTP uploads continue unless explicitly cancelled via cancelBgUploadAction.
  transferCancelled = true;
  if (cancelCurrentTransfer) cancelCurrentTransfer();
  cancelCurrentTransfer = null;
  foregroundTransferActive = false;
  renderBackgroundUploadsDock();
}

export function stopBackgroundUploadPolling() {
  bgUploadRequest?.controller?.abort();
  bgUploadRequest = null;
  bgUploadRefreshPending = false;
  if (bgUploadPollTimer) {
    clearTimeout(bgUploadPollTimer);
    bgUploadPollTimer = null;
  }
  bgUploadKnownStatus.clear();
  toggleUploadDockMinimized(false);
  const dock = document.getElementById('fm-upload-dock');
  if (dock) dock.classList.add('hidden');
}

function updateTransferDock(visible, info = null) {
  const dock = document.getElementById('fm-upload-dock');
  if (!dock) return;
  foregroundTransferActive = Boolean(visible);
  if (!visible) {
    renderBackgroundUploadsDock();
    return;
  }
  dock.classList.remove('hidden');
  if (!info) return;
  document.getElementById('fm-up-title').textContent = info.title;
  const fill = document.getElementById('fm-up-fill');
  if (info.indeterminate) {
    document.getElementById('fm-up-pct').textContent = '流式传输中';
    fill.classList.add('indeterminate');
    fill.style.width = '38%';
  } else {
    document.getElementById('fm-up-pct').textContent = `${info.pct}%`;
    fill.classList.remove('indeterminate');
    fill.style.width = `${info.pct}%`;
  }
  document.getElementById('fm-up-meta').textContent = info.meta;
  const cancelBtn = document.getElementById('fm-up-cancel-btn');
  if (cancelBtn) {
    cancelBtn.dataset.action = 'fm-cancel-upload';
    delete cancelBtn.dataset.id;
    cancelBtn.textContent = '取消';
    cancelBtn.classList.remove('hidden');
  }
  document.getElementById('fm-up-bg-note')?.classList.add('hidden');
  document.getElementById('fm-up-bg-list')?.classList.add('hidden');
}

let uploadDockMinimized = false;

export function toggleUploadDockMinimized(force = null) {
  uploadDockMinimized = typeof force === 'boolean' ? force : !uploadDockMinimized;
  const dock = document.getElementById('fm-upload-dock');
  const btn = document.getElementById('fm-up-min-btn');
  if (dock) dock.classList.toggle('is-minimized', uploadDockMinimized);
  if (btn) {
    btn.textContent = uploadDockMinimized ? '+' : '−';
    btn.title = uploadDockMinimized ? '展开上传详情' : '最小化上传浮窗';
    btn.setAttribute('aria-label', btn.title);
  }
}

function renderBackgroundUploadsDock() {
  const dock = document.getElementById('fm-upload-dock');
  if (!dock || foregroundTransferActive) return;
  const tasks = Array.isArray(state.filesBgUploads) ? state.filesBgUploads : [];
  const active = tasks.filter((t) => t.status === 'uploading' || t.status === 'committing');
  const failed = tasks.filter((t) => t.status === 'failed');
  if (!active.length && !failed.length) {
    toggleUploadDockMinimized(false);
    dock.classList.add('hidden');
    return;
  }
  dock.classList.toggle('is-minimized', uploadDockMinimized);

  if (!active.length && failed.length) {
    const primary = failed[0];
    dock.classList.remove('hidden');
    document.getElementById('fm-up-title').textContent = failed.length > 1
      ? `后台上传失败 (${failed.length} 项) · ${primary.filename}`
      : `后台上传失败 · ${primary.filename}`;
    const fill = document.getElementById('fm-up-fill');
    document.getElementById('fm-up-pct').textContent = '失败';
    fill.classList.remove('indeterminate');
    fill.style.width = '100%';
    document.getElementById('fm-up-meta').textContent = humanizeError(primary.error || '远端传输中断');
    const cancelBtn = document.getElementById('fm-up-cancel-btn');
    if (cancelBtn) {
      cancelBtn.dataset.action = 'fm-dismiss-bg-upload';
      cancelBtn.dataset.id = primary.id;
      cancelBtn.textContent = '关闭';
      cancelBtn.classList.remove('hidden');
    }
    document.getElementById('fm-up-bg-note')?.classList.add('hidden');
    const listEl = document.getElementById('fm-up-bg-list');
    if (listEl) {
      if (failed.length > 1) {
        listEl.classList.remove('hidden');
        listEl.innerHTML = failed.slice(1, 5).map((t) => `
          <div class="fm-up-bg-item">
            <div class="fm-up-bg-item-top">
              <span class="mono" title="${esc(t.filename)}">${esc(t.filename)}</span>
              <span class="muted err-txt">失败</span>
              <button type="button" class="link-btn" data-action="fm-dismiss-bg-upload" data-id="${esc(t.id)}">关闭</button>
            </div>
          </div>`).join('');
      } else {
        listEl.classList.add('hidden');
        listEl.innerHTML = '';
      }
    }
    return;
  }

  const primary = active[0];
  const pct = Math.min(100, Math.max(0, Math.round(Number(primary.pct || 0))));
  const speedText = fmtSpeed(primary.speed_bps);
  const etaText = primary.status === 'committing' ? '校验提交中…' : fmtEta(primary.eta_secs);
  const metaParts = [
    `${fmtBytes(primary.bytes_sent || 0)} / ${fmtBytes(primary.total_bytes || 0)}`,
    speedText || '测速中…',
    etaText,
  ];
  dock.classList.remove('hidden');
  document.getElementById('fm-up-title').textContent = active.length > 1
    ? `后台上传 (${active.length} 项) · ${primary.filename}`
    : `后台上传 · ${primary.filename}`;
  const fill = document.getElementById('fm-up-fill');
  if (primary.status === 'committing') {
    document.getElementById('fm-up-pct').textContent = '提交中';
    fill.classList.add('indeterminate');
    fill.style.width = '100%';
  } else {
    document.getElementById('fm-up-pct').textContent = `${pct}%`;
    fill.classList.remove('indeterminate');
    fill.style.width = `${pct}%`;
  }
  document.getElementById('fm-up-meta').textContent = metaParts.join(' · ');

  const cancelBtn = document.getElementById('fm-up-cancel-btn');
  if (cancelBtn) {
    cancelBtn.dataset.action = 'fm-cancel-bg-upload';
    cancelBtn.dataset.id = primary.id;
    cancelBtn.textContent = '取消';
    cancelBtn.classList.toggle('hidden', primary.status === 'committing');
  }
  document.getElementById('fm-up-bg-note')?.classList.remove('hidden');

  const listEl = document.getElementById('fm-up-bg-list');
  if (listEl) {
    const extras = [...active.slice(1, 5), ...failed.slice(0, 2)];
    if (extras.length) {
      listEl.classList.remove('hidden');
      listEl.innerHTML = extras.map((t) => {
        if (t.status === 'failed') {
          return `
            <div class="fm-up-bg-item">
              <div class="fm-up-bg-item-top">
                <span class="mono" title="${esc(t.filename)}">${esc(t.filename)}</span>
                <span class="muted err-txt">失败</span>
                <button type="button" class="link-btn" data-action="fm-dismiss-bg-upload" data-id="${esc(t.id)}">关闭</button>
              </div>
            </div>`;
        }
        const tp = Math.min(100, Math.max(0, Math.round(Number(t.pct || 0))));
        const ts = fmtSpeed(t.speed_bps);
        return `
          <div class="fm-up-bg-item">
            <div class="fm-up-bg-item-top">
              <span class="mono" title="${esc(t.filename)}">${esc(t.filename)}</span>
              <span class="num muted">${tp}%${ts ? ` · ${esc(ts)}` : ''}</span>
              ${t.status === 'committing' ? '<span class="muted">提交中</span>' :
                `<button type="button" class="link-btn danger-txt" data-action="fm-cancel-bg-upload" data-id="${esc(t.id)}">取消</button>`}
            </div>
            <div class="prog-track thin"><div class="prog-fill" style="width:${tp}%"></div></div>
          </div>`;
      }).join('');
    } else {
      listEl.classList.add('hidden');
      listEl.innerHTML = '';
    }
  }
}

function hasActiveBackgroundUploads() {
  for (const status of bgUploadKnownStatus.values()) {
    if (status === 'uploading' || status === 'committing') return true;
  }
  return false;
}

export function resumeBackgroundUploadPolling() {
  if (bgUploadRefreshPending || hasActiveBackgroundUploads()) {
    return syncBackgroundUploads();
  }
}

export async function syncBackgroundUploads() {
  // SSE events, the poll timer and completed HTTP uploads can arrive together.
  // Serialize reads and coalesce any burst into one follow-up for the newest state.
  bgUploadRefreshPending = true;
  if (bgUploadPollTimer) {
    clearTimeout(bgUploadPollTimer);
    bgUploadPollTimer = null;
  }
  if (document.hidden || document.body.inert) return;
  const generation = getSessionGen();
  if (bgUploadRequest?.generation === generation) return bgUploadRequest.promise;
  const request = bgUploadRequest = { generation };
  request.promise = (async () => {
    try {
      do {
        bgUploadRefreshPending = false;
        await readBackgroundUploads(request);
      } while (bgUploadRequest === request && generation === getSessionGen()
        && bgUploadRefreshPending && !document.hidden && !document.body.inert);
    } finally {
      if (bgUploadRequest === request) {
        bgUploadRequest = null;
        if (generation === getSessionGen() && !document.hidden && !document.body.inert
          && hasActiveBackgroundUploads()) {
          bgUploadPollTimer = setTimeout(() => {
            bgUploadPollTimer = null;
            syncBackgroundUploads();
          }, request.retry ? 3000 : 650);
        }
      }
    }
  })();
  return request.promise;
}

async function readBackgroundUploads(request) {
  const { generation } = request;
  const controller = request.controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await api.listFileUploads({ background: true, signal: controller.signal });
    if (bgUploadRequest !== request || generation !== getSessionGen()) return;
    request.retry = false;
    if (document.hidden || document.body.inert) {
      bgUploadRefreshPending = true;
      return;
    }
    const tasks = Array.isArray(res?.tasks) ? res.tasks : [];
    state.filesBgUploads = tasks;

    const currentIds = new Set(tasks.map((t) => t.id));
    for (const id of bgUploadKnownStatus.keys()) {
      if (!currentIds.has(id)) bgUploadKnownStatus.delete(id);
    }

    let shouldRefreshDir = false;
    for (const t of tasks) {
      const prev = bgUploadKnownStatus.get(t.id);
      if (prev && (prev === 'uploading' || prev === 'committing')) {
        if (t.status === 'completed') {
          toast(`后台上传完成：${t.filename}（${fmtBytes(t.total_bytes)}）`, 'ok');
          if (state.filesTargetId === t.server_id && state.filesPath === t.dir) {
            shouldRefreshDir = true;
          }
        } else if (t.status === 'failed') {
          toast(`后台上传失败：${t.filename} · ${humanizeError(t.error || '未知错误')}`, 'err');
        } else if (t.status === 'cancelled') {
          toast(`已取消上传：${t.filename}`);
        }
      }
      bgUploadKnownStatus.set(t.id, t.status);
    }

    renderBackgroundUploadsDock();
    renderTopbarProgress();
    if (shouldRefreshDir) {
      loadFilesDirectory(null, { recordHistory: false, background: document.hidden }).catch(() => {});
    }
  } catch (e) {
    if (bgUploadRequest !== request || generation !== getSessionGen()) return;
    if (e?.staleSession || e?.status === 401) {
      stopBackgroundUploadPolling();
    } else if (document.hidden || document.body.inert) {
      bgUploadRefreshPending = true;
    } else {
      request.retry = true;
    }
  } finally {
    clearTimeout(timeout);
  }
}

export async function cancelBgUploadAction(taskId) {
  if (!taskId) return;
  try {
    const { task } = await api.cancelFileUpload(taskId);
    if (task?.status === 'committing') toast('文件正在提交，请等待上传结果');
    await syncBackgroundUploads();
  } catch (e) {
    if (!e.staleSession) toast('取消上传失败：' + humanizeError(e.message), 'err');
  }
}

export async function dismissBgUploadAction(taskId) {
  if (!taskId) return;
  try {
    await api.dismissFileUpload(taskId);
    await syncBackgroundUploads();
  } catch {}
}

function triggerBrowserBlobDownload(blob, filename) {
  downloadBlob(blob, filename);
}

export async function downloadRemoteFileAction(path) {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const name = path.split('/').pop() || 'download.bin';
  const ctrl = new AbortController();
  transferCancelled = false;
  cancelCurrentTransfer = () => ctrl.abort();
  const startTs = performance.now();
  updateTransferDock(true, { title: `正在下载 · ${name}`, pct: 0, indeterminate: false, meta: '连接中…' });
  try {
    const blob = await api.downloadRemoteFileWithProgress(
      srv.id,
      path,
      (loaded, total) => {
        const elapsed = Math.max(0.05, (performance.now() - startTs) / 1000);
        const pct = total > 0 ? Math.min(100, Math.round((loaded * 100) / total)) : 0;
        updateTransferDock(true, {
          title: `正在下载 · ${name}`,
          pct,
          indeterminate: total === 0,
          meta: `${fmtBytes(loaded)}${total ? ` / ${fmtBytes(total)}` : ''} · ${fmtSpeed(loaded / elapsed)}`,
        });
      },
      ctrl.signal,
    );
    triggerBrowserBlobDownload(blob, name);
    toast(`下载完成：${name}（${fmtBytes(blob.size)}）`, 'ok');
  } catch (e) {
    if (transferCancelled) toast('已取消下载');
    else toast('下载失败：' + humanizeError(e.message), 'err');
  } finally {
    cancelCurrentTransfer = null;
    updateTransferDock(false);
  }
}

async function downloadArchiveItems(parentDir, names, label) {
  const srv = getActiveFilesServer();
  if (!srv || !names?.length) return;
  const ctrl = new AbortController();
  transferCancelled = false;
  cancelCurrentTransfer = () => ctrl.abort();
  const startTs = performance.now();
  updateTransferDock(true, { title: `流式打包下载 · ${label}`, indeterminate: true, meta: '正在远端实时打包并流式拉取…' });
  try {
    const { blob, filename } = await api.downloadArchiveWithProgress(
      srv.id,
      parentDir,
      names,
      (loaded) => {
        const elapsed = Math.max(0.05, (performance.now() - startTs) / 1000);
        updateTransferDock(true, {
          title: `流式打包下载 · ${label}`,
          indeterminate: true,
          meta: `已接收 ${fmtBytes(loaded)} · ${fmtSpeed(loaded / elapsed)}`,
        });
      },
      ctrl.signal,
    );
    triggerBrowserBlobDownload(blob, filename);
    toast(`打包下载完成：${filename}（${fmtBytes(blob.size)}）`, 'ok');
  } catch (e) {
    if (transferCancelled) toast('已取消打包下载');
    else toast('打包下载失败：' + humanizeError(e.message), 'err');
  } finally {
    cancelCurrentTransfer = null;
    updateTransferDock(false);
  }
}

export async function downloadSelectedAction() {
  const srv = getActiveFilesServer();
  const sel = getSelectedEntries();
  if (!srv || !sel.length) return;
  if (sel.length === 1 && !sel[0].is_dir) {
    await downloadRemoteFileAction(sel[0].path);
    return;
  }
  const names = sel.map((e) => e.name);
  const label = sel.length === 1 ? `${sel[0].name}.tar.gz` : `${sel.length} 项打包.tar.gz`;
  await downloadArchiveItems(state.filesPath, names, label);
}

async function handleFilesUploadList(fileList) {
  const srv = getActiveFilesServer();
  if (!srv || !fileList?.length) return;
  // A batch belongs to the original session and directory even if the user navigates away.
  const generation = getSessionGen();
  const destination = state.filesPath;
  const files = Array.from(fileList);
  transferCancelled = false;
  let queuedCount = 0;
  let syncDoneCount = 0;

  const maxUploadMb = Math.max(0, Number(state.generalSettings?.max_upload_mb || 0));
  for (let i = 0; i < files.length; i++) {
    if (transferCancelled || generation !== getSessionGen()) break;
    const file = files[i];
    const relName = file._relPath || file.webkitRelativePath || file.name;
    if (maxUploadMb > 0 && file.size > maxUploadMb * 1024 * 1024) {
      toast(`跳过 ${relName}：超过 ${maxUploadMb} MB 单文件上限`, 'err');
      continue;
    }
    const startTs = performance.now();
    updateTransferDock(true, {
      title: `正在提交至后台上传 (${i + 1}/${files.length}) · ${relName}`,
      pct: 0,
      indeterminate: false,
      meta: `0 B / ${fmtBytes(file.size)}`,
    });
    try {
      const res = await api.uploadRemoteFileWithProgress(
        srv.id,
        destination,
        file,
        relName,
        (loaded, total) => {
          if (generation !== getSessionGen()) return;
          const elapsed = Math.max(0.05, (performance.now() - startTs) / 1000);
          const pct = total > 0 ? Math.min(100, Math.round((loaded * 100) / total)) : 0;
          const bps = loaded / elapsed;
          const eta = bps > 0 && total > loaded ? fmtEta((total - loaded) / bps) : '';
          updateTransferDock(true, {
            title: `正在提交至后台上传 (${i + 1}/${files.length}) · ${relName}`,
            pct,
            indeterminate: false,
            meta: `${fmtBytes(loaded)} / ${fmtBytes(total || file.size)}${fmtSpeed(bps) ? ` · ${fmtSpeed(bps)}` : ''}${eta ? ` · ${eta}` : ''}`,
          });
        },
        (fn) => { cancelCurrentTransfer = fn; },
        { background: true },
      );
      if (res?.async && res.task) {
        bgUploadKnownStatus.set(res.task.id, res.task.status || 'uploading');
        queuedCount += 1;
        if (queuedCount === 1) syncBackgroundUploads();
      } else {
        syncDoneCount += 1;
      }
    } catch (e) {
      if (generation !== getSessionGen()) return;
      if (e.cancelled || e.staleSession || e.status === 401) transferCancelled = true;
      if (!transferCancelled) toast(`上传 ${relName} 失败：${humanizeError(e.message)}`, 'err');
    } finally {
      if (generation === getSessionGen()) cancelCurrentTransfer = null;
    }
  }

  if (generation !== getSessionGen()) return;
  updateTransferDock(false);
  if (queuedCount > 0) {
    toast(`已转入后台上传 ${queuedCount} 个文件（关闭浏览器也会继续传输）`, 'ok');
    syncBackgroundUploads();
  } else if (transferCancelled) {
    toast(syncDoneCount ? `已取消剩余上传（已完成 ${syncDoneCount} 个）` : '已取消上传');
  } else if (syncDoneCount > 0) {
    toast(`已成功上传 ${syncDoneCount} 个文件至 ${destination}`, 'ok');
    if (state.filesTargetId === srv.id && state.filesPath === destination) {
      await loadFilesDirectory(null, { recordHistory: false });
    }
  }
}

export async function deleteRemoteFileAction(path, isDir, name) {
  if (!assertDeleteAllowedOrToast()) return;
  const srv = getActiveFilesServer();
  if (!srv) return;
  const ok = await askConfirm({
    title: isDir ? `删除服务器目录「${name}」？` : `删除服务器文件「${name}」？`,
    desc: isDir
      ? `将永久删除远端目录 ${path} 及其内部文件（系统关键根目录受永久硬保护）。`
      : `将永久删除服务器上的 ${path}，此操作不可撤销。`,
    okText: '确认删除',
  });
  if (!ok) return;
  setFilesBusy(true, `正在删除 ${name}…`);
  try {
    const res = await api.deleteRemote(srv.id, path, isDir);
    toast(`已删除（共 ${res.deleted_count} 项）`, 'ok');
    await loadFilesDirectory(null, { recordHistory: false });
  } catch (e) {
    setFilesBusy(false);
    toast('删除失败：' + humanizeError(e.message), 'err');
  }
}

export async function batchDeleteSelectedAction() {
  if (!assertDeleteAllowedOrToast()) return;
  const srv = getActiveFilesServer();
  const sel = getSelectedEntries();
  if (!srv || !sel.length) return;
  if (sel.length === 1) {
    await deleteRemoteFileAction(sel[0].path, sel[0].is_dir, sel[0].name);
    return;
  }
  const ok = await askConfirm({
    title: `确认批量删除已选的 ${sel.length} 项？`,
    desc: `将永久删除所选的 ${sel.length} 个远端文件/目录（关键系统目录受永久保护），此操作不可撤销。`,
    okText: `删除 ${sel.length} 项`,
  });
  if (!ok) return;
  setFilesBusy(true, `正在批量删除 ${sel.length} 项…`);
  try {
    const res = await api.batchDeleteRemote(srv.id, sel.map((e) => e.path), true);
    if (res.failed?.length) {
      toast(`已删 ${res.succeeded.length} 项，失败 ${res.failed.length} 项：${res.failed[0].error}`, 'err');
    } else {
      toast(`已批量删除 ${res.succeeded.length} 项`, 'ok');
    }
    await loadFilesDirectory(null, { recordHistory: false });
  } catch (e) {
    setFilesBusy(false);
    toast('批量删除失败：' + humanizeError(e.message), 'err');
  }
}

export async function runRemoteScriptAction(path, name, skipConfirm = false) {
  const srv = getActiveFilesServer();
  if (!srv) return;
  if (!skipConfirm) {
    const ok = await askConfirm({
      title: `立即在服务器执行「${name}」？`,
      desc: `将在 ${displayName(srv)} 上自动 cd 至脚本目录执行 ${path}，输出密码自动脱敏。`,
      okText: '立即执行',
    });
    if (!ok) return;
  }
  // Open report modal IMMEDIATELY with live spinner & elapsed counter!
  const myGen = getSessionGen();
  const start = performance.now();
  openReport(
    `正在执行脚本 · ${name}`,
    `${displayName(srv)} · ${path}`,
    `<div class="modal-loader"><span class="spin-ring lg"></span><span id="script-live-elapsed">正在服务器上运行，请稍候 (0.0s)…</span></div>`,
  );
  const ticker = setInterval(() => {
    if (myGen !== getSessionGen()) {
      clearInterval(ticker);
      return;
    }
    const el = document.getElementById('script-live-elapsed');
    if (el) el.textContent = `正在服务器上运行，请稍候 (${((performance.now() - start) / 1000).toFixed(1)}s)…`;
  }, 200);

  try {
    const r = await api.runRemoteScript(srv.id, path, [], 180);
    clearInterval(ticker);
    if (myGen !== getSessionGen()) return;
    const out = (r.stdout || '') + (r.stderr ? `\n[stderr]\n${r.stderr}` : '');
    openReport(
      `脚本执行完成 · ${name}`,
      `${displayName(srv)} · 退出码 ${r.exit_code} · 耗时 ${fmtDuration(r.duration_ms)}`,
      `<div class="rep-kv" style="margin-bottom:12px">
        <div class="rep-cell"><span>执行状态</span><strong><span class="inline-badge ${r.exit_code === 0 ? 'ok' : 'err'}">${r.exit_code === 0 ? '成功 (exit 0)' : `失败 (exit ${r.exit_code})`}</span></strong></div>
        <div class="rep-cell"><span>脚本路径</span><strong class="mono">${esc(path)}</strong></div>
      </div>
      <div class="term-out" style="border-radius:9px;max-height:46vh"><pre class="srv-diag-pre">${esc(maskText(out || '(脚本无输出)'))}</pre></div>`,
    );
    await loadFilesDirectory(null, { recordHistory: false });
  } catch (e) {
    clearInterval(ticker);
    if (myGen !== getSessionGen() || e?.staleSession || e?.status === 401) return;
    openReport(
      `脚本执行失败 · ${name}`,
      path,
      `<div class="err-human"><strong>执行未能完成</strong>${esc(maskText(humanizeError(e.message)))}<div class="err-tech mono">${esc(maskText(e.message))}</div></div>`,
    );
  }
}

/* =========================================================================
 * Windows Explorer Keyboard Shortcuts & Listeners (Including Internal Drag-to-Move!)
 * ========================================================================= */
export function handleFilesKeydown(e) {
  if (isModalOpen('file-editor-modal') && (e.metaKey || e.ctrlKey)) {
    const k = e.key.toLowerCase();
    if (k === 'f') {
      e.preventDefault();
      toggleEditorFindBar(true);
      return true;
    }
    if (k === 's') {
      e.preventDefault();
      saveFileEditor(false);
      return true;
    }
    if (k === 'g') {
      e.preventDefault();
      openEditorGotoLine();
      return true;
    }
  }
  if (state.currentView !== 'files' || hasOpenModal()) return false;
  if ((e.ctrlKey || e.metaKey) && e.key === '`') {
    e.preventDefault();
    toggleFilesTerminalMode();
    return true;
  }
  if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'f' && state.filesViewMode === 'terminal') {
    e.preventDefault();
    toggleTerminalFullscreen();
    return true;
  }
  if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === 'f' && state.filesViewMode === 'terminal') {
    e.preventDefault();
    toggleTerminalSearch(true);
    return true;
  }
  if (e.key === 'F1') {
    e.preventDefault();
    openCommandHelp(false);
    return true;
  }
  const tag = (document.activeElement?.tagName || '').toLowerCase();
  if (tag === 'input' || tag === 'textarea' || tag === 'select') return false;
  if (e.key === 'Escape' && state.filesViewMode === 'terminal' && state.filesTermFullscreen) {
    e.preventDefault();
    toggleTerminalFullscreen(false);
    return true;
  }
  if (e.key === '`' && !e.altKey && !e.shiftKey) {
    e.preventDefault();
    toggleFilesTerminalMode();
    return true;
  }
  // Do not let list/grid Explorer shortcuts leak while Terminal mode is active.
  if (state.filesViewMode === 'terminal') return false;

  const mod = e.metaKey || e.ctrlKey;
  if (e.altKey && e.key === 'ArrowLeft') { e.preventDefault(); filesGoBack(); return true; }
  if (e.altKey && e.key === 'ArrowRight') { e.preventDefault(); filesGoForward(); return true; }
  if (e.altKey && e.key === 'ArrowUp') { e.preventDefault(); filesGoUp(); return true; }
  if (e.altKey && e.key === 'Enter') {
    const sel = getSelectedEntries();
    if (sel.length === 1) { e.preventDefault(); openPropertiesModal(sel[0].path, false); return true; }
  }
  if (e.key === 'F5') { e.preventDefault(); loadFilesDirectory(null, { recordHistory: false }); return true; }
  if (e.key === 'F2') {
    const sel = getSelectedEntries();
    if (sel.length === 1) { e.preventDefault(); openRenameModal(sel[0].path, sel[0].name); return true; }
  }
  if (e.key === 'Delete' || (mod && e.key === 'Backspace')) {
    if (state.filesSelected.size > 0) { e.preventDefault(); batchDeleteSelectedAction(); return true; }
  }
  if (e.key === 'Backspace' && !mod && !e.altKey && !e.shiftKey) {
    e.preventDefault();
    filesGoUp();
    return true;
  }
  if (!state.filesFindResults && !mod && !e.altKey && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
    e.preventDefault();
    moveFileSelectionBy(e.key === 'ArrowDown' ? 1 : -1, e.shiftKey);
    return true;
  }
  if (e.key === 'Enter') {
    const sel = getSelectedEntries();
    if (sel.length === 1) { e.preventDefault(); openEntryDefault(sel[0].path); return true; }
  }
  if (mod && e.key.toLowerCase() === 'a') { e.preventDefault(); toggleSelectAllVisible(true); return true; }
  if (mod && e.key.toLowerCase() === 'c') { if (state.filesSelected.size > 0) { e.preventDefault(); clipboardCopySelected(); return true; } }
  if (mod && e.key.toLowerCase() === 'x') { if (state.filesSelected.size > 0) { e.preventDefault(); clipboardCutSelected(); return true; } }
  if (mod && e.key.toLowerCase() === 'v') { if (state.filesClipboard?.paths?.length) { e.preventDefault(); clipboardPasteHere(); return true; } }
  if (e.key === 'Escape') {
    closeContextMenu();
    if (state.filesSelected.size > 0) { clearFileSelection(); return true; }
  }
  return false;
}

export function initFilesViewListeners() {
  initFileTerminalBridge({
    getActiveServer: getActiveFilesServer,
    setViewMode: setFilesViewMode,
    syncAfterMutation: async () => {
      const srv = getActiveFilesServer();
      if (!srv) return;
      try {
        const res = await api.listRemoteFiles(srv.id, state.filesPath || '.');
        applyDirectoryListingState(srv.id, res, false);
      } catch {}
    },
    syncDirState: applyDirectoryListingState,
    openEditor: openFileEditor,
    openTail: openTailViewer,
    setTailAutoFollow,
    openImage: openImagePreview,
    openProps: openPropertiesModal,
    downloadSingle: downloadRemoteFileAction,
    downloadArchive: downloadArchiveItems,
    togglePin: togglePinPath,
    toggleDeleteLock: toggleRemoteDeleteLock,
    openServerPerms: () => {
      document.getElementById('fm-ro-pill')?.click();
    },
    isDeleteAllowed: isRemoteDeleteAllowed,
    isEffectiveDeleteAllowed,
    isImageName,
    isLogLikeName,
    isArchiveName,
    isCompressedVisual,
    parentPosix,
    joinPosix,
  });
  initCommandHelpModalListeners();

  document.getElementById('files-server-select')?.addEventListener('change', (ev) => {
    const sid = ev.target.value;
    if (sid) openFilesForServer(sid);
  });

  document.getElementById('files-breadcrumbs')?.addEventListener('click', (ev) => {
    if (!ev.target.closest('button')) enterAddressEditMode();
  });

  const addrIn = document.getElementById('files-path-input');
  if (addrIn) {
    addrIn.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        const val = addrIn.value.trim() || '/';
        exitAddressEditMode();
        loadFilesDirectory(val, { recordHistory: true });
      } else if (ev.key === 'Escape') {
        ev.preventDefault();
        exitAddressEditMode();
      }
    });
    addrIn.addEventListener('blur', () => exitAddressEditMode());
  }

  const filesSearchEl = document.getElementById('files-search-input');
  if (filesSearchEl) {
    let filesSearchTimer = null;
    const applyFilesSearch = () => {
      state.filesSearch = filesSearchEl.value;
      if (!state.filesFindResults && state.filesViewMode !== 'terminal') renderFilesView();
    };
    filesSearchEl.addEventListener('input', (ev) => {
      if (ev.isComposing) return;
      if (filesSearchTimer) clearTimeout(filesSearchTimer);
      if (!filesSearchEl.value) {
        filesSearchTimer = null;
        applyFilesSearch();
        return;
      }
      filesSearchTimer = setTimeout(() => {
        filesSearchTimer = null;
        applyFilesSearch();
      }, 80);
    });
    filesSearchEl.addEventListener('compositionend', () => {
      if (filesSearchTimer) { clearTimeout(filesSearchTimer); filesSearchTimer = null; }
      applyFilesSearch();
    });
  }
  document.getElementById('files-search-input')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') { ev.preventDefault(); runRemoteFind(); }
  });
  document.getElementById('files-show-hidden')?.addEventListener('change', (ev) => {
    state.filesShowHidden = !!ev.target.checked;
    renderFilesView();
  });
  document.getElementById('files-upload-input')?.addEventListener('change', async (ev) => {
    closePopovers();
    const fl = ev.target.files;
    if (fl?.length) await handleFilesUploadList(fl);
    ev.target.value = '';
  });
  document.getElementById('files-upload-dir-input')?.addEventListener('change', async (ev) => {
    closePopovers();
    const fl = ev.target.files;
    if (fl?.length) await handleFilesUploadList(fl);
    ev.target.value = '';
  });
  document.getElementById('file-op-form')?.addEventListener('submit', submitFileOpForm);
  document.getElementById('ft-lines-select')?.addEventListener('change', (ev) => {
    state.filesTailState.lines = Number(ev.target.value) || 200;
    refreshTailViewer();
  });
  document.getElementById('ft-autofollow')?.addEventListener('change', (ev) => {
    setTailAutoFollow(!!ev.target.checked);
  });
  document.getElementById('fe-find-input')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') { ev.preventDefault(); editorFindNext(); }
    else if (ev.key === 'Escape') { ev.preventDefault(); toggleEditorFindBar(false); }
  });

  const ta = document.getElementById('fe-textarea');
  if (ta) {
    ta.addEventListener('input', updateEditorStats);
    ta.addEventListener('scroll', syncEditorGutter);
    ta.addEventListener('keydown', (ev) => {
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 's') {
        ev.preventDefault();
        saveFileEditor(false);
        return;
      }
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'f') {
        ev.preventDefault();
        toggleEditorFindBar(true);
        return;
      }
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'g') {
        ev.preventDefault();
        openEditorGotoLine();
        return;
      }
      if (ev.key === 'Tab') {
        ev.preventDefault();
        const start = ta.selectionStart;
        const end = ta.selectionEnd;
        ta.value = `${ta.value.slice(0, start)}  ${ta.value.slice(end)}`;
        ta.selectionStart = ta.selectionEnd = start + 2;
        updateEditorStats();
      }
    });
  }

  // Explorer Pane: Click / Double-Click / Right-Click / Internal Drag-to-Move / Desktop File Upload Drop
  const filesSection = document.getElementById('view-files');
  const dz = document.getElementById('files-dropzone');
  let internalDragPaths = null;

  if (filesSection) {
    filesSection.addEventListener('dragstart', (ev) => {
      const entryEl = ev.target.closest('[data-fm-entry]');
      if (!entryEl) return;
      const p = entryEl.dataset.fmEntry;
      if (!state.filesSelected.has(p)) {
        state.filesSelected = new Set([p]);
        patchSelectionDOM();
      }
      internalDragPaths = Array.from(state.filesSelected);
      ev.dataTransfer.effectAllowed = 'move';
      ev.dataTransfer.setData('application/x-mavlt-paths', JSON.stringify(internalDragPaths));
    });

    filesSection.addEventListener('dragend', () => {
      internalDragPaths = null;
      filesSection.querySelectorAll('.fm-drop-target').forEach((el) => el.classList.remove('fm-drop-target'));
    });

    const isInvalidDropDest = (paths, dest) =>
      paths.some((p) => {
        const cleanP = String(p || '').replace(/\/+$/, '');
        return dest === p || (cleanP && dest.startsWith(`${cleanP}/`));
      });

    filesSection.addEventListener('dragover', (ev) => {
      if (!internalDragPaths) return;
      const target = ev.target.closest('[data-fm-drop-dir]');
      filesSection.querySelectorAll('.fm-drop-target').forEach((el) => {
        if (el !== target) el.classList.remove('fm-drop-target');
      });
      if (target && target.dataset.fmDropDir) {
        const dest = target.dataset.fmDropDir;
        if (!isInvalidDropDest(internalDragPaths, dest)) {
          ev.preventDefault();
          ev.dataTransfer.dropEffect = 'move';
          target.classList.add('fm-drop-target');
        }
      }
    });

    filesSection.addEventListener('drop', async (ev) => {
      if (!internalDragPaths) return;
      const target = ev.target.closest('[data-fm-drop-dir]');
      filesSection.querySelectorAll('.fm-drop-target').forEach((el) => el.classList.remove('fm-drop-target'));
      if (target && target.dataset.fmDropDir) {
        const dest = target.dataset.fmDropDir;
        const paths = internalDragPaths;
        internalDragPaths = null;
        if (isInvalidDropDest(paths, dest)) return;
        ev.preventDefault();
        await movePathsIntoFolder(paths, dest);
      }
    });
  }

  if (dz) {
    dz.addEventListener('click', (ev) => {
      if (state.filesViewMode === 'terminal') return;
      if (ev.target.closest('button, input, a')) return;
      const entryEl = ev.target.closest('[data-fm-entry]');
      if (entryEl) handleEntrySelect(entryEl.dataset.fmEntry, ev);
      else if (!ev.target.closest('thead')) clearFileSelection();
    });

    dz.addEventListener('dblclick', (ev) => {
      if (state.filesViewMode === 'terminal') return;
      if (ev.target.closest('button, input, a')) return;
      const entryEl = ev.target.closest('[data-fm-entry]');
      if (entryEl) {
        ev.preventDefault();
        openEntryDefault(entryEl.dataset.fmEntry);
      }
    });

    dz.addEventListener('contextmenu', (ev) => {
      if (state.filesFindResults || state.filesViewMode === 'terminal') return;
      ev.preventDefault();
      const entryEl = ev.target.closest('[data-fm-entry]');
      showContextMenuAt(ev.clientX, ev.clientY, entryEl?.dataset.fmEntry || null);
    });

    const hasExternalFiles = (dt) => {
      if (!dt) {
        return false;
      }
      if (Array.from(dt.types || []).includes('Files')) {
        return true;
      }
      return Boolean((dt.files && dt.files.length) || (dt.items && dt.items.length));
    };

    let dragDepth = 0;
    dz.addEventListener('dragenter', (ev) => {
      if (internalDragPaths || !hasExternalFiles(ev.dataTransfer)) {
        return;
      }
      ev.preventDefault();
      dragDepth += 1;
      dz.classList.add('drag-over');
    });
    dz.addEventListener('dragover', (ev) => {
      if (internalDragPaths || !hasExternalFiles(ev.dataTransfer)) {
        return;
      }
      ev.preventDefault();
      if (ev.dataTransfer) {
        ev.dataTransfer.dropEffect = 'copy';
      }
    });
    dz.addEventListener('dragleave', (ev) => {
      if (internalDragPaths) {
        return;
      }
      ev.preventDefault();
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) {
        dz.classList.remove('drag-over');
      }
    });
    const readDroppedEntries = async (dt) => {
      // Snapshot files & FileSystemEntry handles synchronously before any await,
      // since WKWebView/Safari clears DataTransferItemList right after the drop tick.
      const fallbackFiles = Array.from(dt?.files || []);
      const items = Array.from(dt?.items || []);
      const rootEntries = items
        .map((it) => (typeof it.webkitGetAsEntry === 'function' ? it.webkitGetAsEntry() : null))
        .filter(Boolean);
      if (!rootEntries.length) {
        return fallbackFiles;
      }
      const out = [];
      const walk = (entry, prefix = '') =>
        new Promise((resolve) => {
          if (!entry) {
            return resolve();
          }
          if (entry.isFile) {
            entry.file(
              (f) => {
                const rel = prefix ? `${prefix}/${f.name}` : f.name;
                f._relPath = rel;
                try {
                  Object.defineProperty(f, 'webkitRelativePath', { value: rel, configurable: true });
                } catch {}
                out.push(f);
                resolve();
              },
              () => resolve(),
            );
          } else if (entry.isDirectory) {
            const reader = entry.createReader();
            const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
            const readBatch = () => {
              reader.readEntries(
                async (entries) => {
                  if (!entries.length) {
                    return resolve();
                  }
                  for (const child of entries) {
                    await walk(child, nextPrefix);
                  }
                  readBatch();
                },
                () => resolve(),
              );
            };
            readBatch();
          } else {
            resolve();
          }
        });
      for (const entry of rootEntries) {
        await walk(entry, '');
      }
      return out.length ? out : fallbackFiles;
    };

    const resetDragHighlight = () => {
      dragDepth = 0;
      dz.classList.remove('drag-over');
    };
    window.addEventListener('blur', resetDragHighlight);
    window.addEventListener('dragend', resetDragHighlight);

    dz.addEventListener('drop', async (ev) => {
      if (internalDragPaths || !hasExternalFiles(ev.dataTransfer)) {
        return;
      }
      ev.preventDefault();
      resetDragHighlight();
      const dropped = await readDroppedEntries(ev.dataTransfer);
      if (dropped.length) {
        await handleFilesUploadList(dropped);
      }
    });

    // Prevent accidental file drops outside #files-dropzone from triggering
    // native WebView file:// navigation or icon snap-back animations.
    document.addEventListener('dragover', (ev) => {
      if (ev.defaultPrevented || internalDragPaths || !hasExternalFiles(ev.dataTransfer)) {
        return;
      }
      ev.preventDefault();
      if (ev.dataTransfer) {
        ev.dataTransfer.dropEffect = 'none';
      }
    });
    document.addEventListener('drop', (ev) => {
      if (ev.defaultPrevented || internalDragPaths || !hasExternalFiles(ev.dataTransfer)) {
        return;
      }
      ev.preventDefault();
      resetDragHighlight();
      if (state.currentView === 'files') {
        toast('请将文件拖放到文件列表区域内进行上传');
      }
    });
  }

  document.addEventListener('click', (ev) => {
    if (!ev.target.closest('#fm-ctx-menu') && !ev.target.closest('[data-action="fm-open-ctx-btn"]')) {
      closeContextMenu();
    }
  });
}
