import { api } from '../api.js';
import { state } from '../store.js';
import {
  esc,
  fmtBytes,
  fmtDuration,
  fmtUnix,
  humanizeError,
  ICONS,
} from '../formatters.js';
import { syncCustomSelect } from '../ui/dropdown.js';
import { askConfirm, closeModal, openModal, openReport, toast } from '../ui/modal.js';

/**
 * Visual Remote SFTP File Manager & Online Script/Config Editor (Zero Inline JS).
 */

function isArchiveName(name) {
  const l = String(name || '').toLowerCase();
  return ['.gz', '.tgz', '.tar', '.zip', '.bz2', '.xz', '.7z', '.zst', '.dump', '.rdb', '.bak'].some((ext) => l.endsWith(ext));
}

function entryIcon(e) {
  if (e.is_dir) return `<span class="fm-ico dir">${ICONS.folder}</span>`;
  if (e.is_script) return `<span class="fm-ico script">${ICONS.terminal}</span>`;
  if (isArchiveName(e.name)) return `<span class="fm-ico archive">${ICONS.archive}</span>`;
  if (e.is_text_like) return `<span class="fm-ico text">${ICONS.fileCode}</span>`;
  return `<span class="fm-ico">${ICONS.cloud}</span>`;
}

function joinPosix(dir, name) {
  const base = String(dir || '/').replace(/\/+$/, '');
  return base ? `${base}/${name}` : `/${name}`;
}

export function getActiveFilesServer() {
  if (!state.servers.length) return null;
  const found = state.servers.find((s) => s.id === state.filesTargetId);
  if (found) return found;
  state.filesTargetId = state.servers[0].id;
  return state.servers[0];
}

export function syncFilesServerSelect() {
  const sel = document.getElementById('files-server-select');
  if (!sel) return;
  const active = getActiveFilesServer();
  sel.innerHTML = state.servers.length
    ? state.servers
        .map(
          (s) =>
            `<option value="${esc(s.id)}">${esc(s.name)} (${esc(s.ssh.username)}@${esc(s.ssh.host)}:${s.ssh.port})</option>`,
        )
        .join('')
    : '<option value="">请先添加服务器或备份任务</option>';
  if (active) sel.value = active.id;
  syncCustomSelect(sel);
}

export async function openFilesForServer(serverId, initialPath = '') {
  if (serverId) state.filesTargetId = serverId;
  syncFilesServerSelect();
  const srv = getActiveFilesServer();
  if (!srv) {
    renderFilesView();
    return;
  }
  const targetPath = initialPath || srv.default_path || '.';
  await loadFilesDirectory(targetPath);
}

export async function loadFilesDirectory(path = null) {
  const srv = getActiveFilesServer();
  if (!srv) {
    renderFilesView();
    return;
  }
  const target = path !== null ? String(path).trim() : state.filesPath || '.';
  state.filesLoading = true;
  state.filesError = '';
  renderFilesView();
  try {
    const res = await api.listRemoteFiles(srv.id, target || '.');
    state.filesPath = res.path || '/';
    state.filesEntries = res.entries || [];
    state.filesError = '';
  } catch (e) {
    state.filesError = e.message;
    state.filesEntries = [];
  } finally {
    state.filesLoading = false;
    renderFilesView();
  }
}

export function filesGoUp() {
  const cur = String(state.filesPath || '/').replace(/\/+$/, '');
  if (!cur || cur === '/') {
    loadFilesDirectory('/');
    return;
  }
  const idx = cur.lastIndexOf('/');
  const parent = idx <= 0 ? '/' : cur.slice(0, idx);
  loadFilesDirectory(parent);
}

function renderBreadcrumbs(path) {
  const clean = String(path || '/');
  const segs = clean.split('/').filter(Boolean);
  let acc = '';
  const parts = [
    `<button type="button" class="fm-crumb ${segs.length === 0 ? 'cur' : ''}" data-action="fm-cd" data-path="/">/</button>`,
  ];
  segs.forEach((seg, idx) => {
    acc += `/${seg}`;
    const isLast = idx === segs.length - 1;
    parts.push('<span class="fm-crumb-sep">/</span>');
    parts.push(
      `<button type="button" class="fm-crumb ${isLast ? 'cur' : ''}" data-action="fm-cd" data-path="${esc(acc)}">${esc(seg)}</button>`,
    );
  });
  return parts.join('');
}

export function renderFilesView() {
  syncFilesServerSelect();
  const quickEl = document.getElementById('files-quick-paths');
  const crumbsEl = document.getElementById('files-breadcrumbs');
  const pathIn = document.getElementById('files-path-input');
  const tbody = document.getElementById('files-tbody');
  const footEl = document.getElementById('files-status-bar');
  const errEl = document.getElementById('files-error-banner');
  if (!tbody) return;

  const srv = getActiveFilesServer();
  if (!srv) {
    if (quickEl) quickEl.innerHTML = '';
    if (crumbsEl) crumbsEl.innerHTML = '';
    if (pathIn) pathIn.value = '';
    if (errEl) errEl.classList.add('hidden');
    tbody.innerHTML = `
      <tr>
        <td colspan="5" class="zero-box">
          <p style="margin:0;font-weight:650;color:var(--ink)">还没有可连接的服务器</p>
          <p class="muted" style="margin:4px 0 10px">先在「服务器运维」添加主机，或创建一个备份任务，即可可视化浏览、编辑脚本、上传与下载远端文件。</p>
          <button type="button" class="btn btn-primary btn-sm" data-action="open-server-modal">+ 添加服务器</button>
        </td>
      </tr>`;
    if (footEl) footEl.textContent = '未选择服务器';
    return;
  }

  // Build quick path shortcuts for this server
  const shortcuts = [
    { label: '根目录 /', path: '/' },
    { label: '主目录 ~', path: '.' },
  ];
  const seenPaths = new Set(['/', '.']);
  if (srv.default_path && !seenPaths.has(srv.default_path)) {
    seenPaths.add(srv.default_path);
    shortcuts.push({ label: `默认: ${srv.default_path}`, path: srv.default_path });
  }
  for (const j of srv.linked_jobs || []) {
    if (j.remote_path && !seenPaths.has(j.remote_path)) {
      seenPaths.add(j.remote_path);
      shortcuts.push({ label: `${j.name}: ${j.remote_path}`, path: j.remote_path });
    }
  }
  if (quickEl) {
    quickEl.innerHTML = shortcuts
      .slice(0, 6)
      .map(
        (sc) =>
          `<button type="button" class="key-chip ${state.filesPath === sc.path ? 'active' : ''}" data-action="fm-cd" data-path="${esc(sc.path)}">${esc(sc.label)}</button>`,
      )
      .join('');
  }

  if (crumbsEl) crumbsEl.innerHTML = renderBreadcrumbs(state.filesPath);
  if (pathIn && document.activeElement !== pathIn) pathIn.value = state.filesPath || '/';

  if (errEl) {
    if (state.filesError) {
      errEl.classList.remove('hidden');
      errEl.innerHTML = `<strong>无法读取远端目录</strong>${esc(humanizeError(state.filesError))}<div class="err-tech mono">${esc(state.filesError)}</div>`;
    } else {
      errEl.classList.add('hidden');
      errEl.innerHTML = '';
    }
  }

  if (state.filesLoading) {
    tbody.innerHTML = '<tr><td colspan="5" class="zero-box">正在通过 SFTP 加载目录内容…</td></tr>';
    if (footEl) footEl.textContent = '加载中…';
    return;
  }

  const q = (state.filesSearch || '').trim().toLowerCase();
  const visible = state.filesEntries.filter((e) => {
    if (!state.filesShowHidden && e.name.startsWith('.')) return false;
    if (q && !e.name.toLowerCase().includes(q)) return false;
    return true;
  });

  if (!visible.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="zero-box">${state.filesEntries.length ? '当前筛选条件下没有匹配文件' : '此目录为空（可直接拖拽本地文件到此处上传）'}</td></tr>`;
  } else {
    tbody.innerHTML = visible
      .map((e) => {
        const nameCell = e.is_dir
          ? `<button type="button" class="fm-name-btn" data-action="fm-cd" data-path="${esc(e.path)}">${entryIcon(e)}<span class="mono">${esc(e.name)}/</span></button>`
          : `<button type="button" class="fm-name-btn" data-action="${e.is_text_like || e.is_script ? 'fm-edit' : 'fm-download'}" data-path="${esc(e.path)}">${entryIcon(e)}<span class="mono">${esc(e.name)}</span>${e.is_script ? '<span class="inline-badge ok" style="margin-left:6px">脚本</span>' : ''}${e.is_symlink ? '<span class="inline-badge neutral" style="margin-left:6px">链接</span>' : ''}</button>`;

        const actions = [];
        if (e.is_dir) {
          actions.push(`<button type="button" class="btn btn-soft btn-xs" data-action="fm-cd" data-path="${esc(e.path)}">打开</button>`);
        } else {
          if (e.is_script) {
            actions.push(`<button type="button" class="btn btn-primary btn-xs" data-action="fm-run-script" data-path="${esc(e.path)}" data-name="${esc(e.name)}">执行</button>`);
          }
          if (e.is_text_like || e.is_script || e.size <= 65536) {
            actions.push(`<button type="button" class="btn btn-soft btn-xs" data-action="fm-edit" data-path="${esc(e.path)}">编辑</button>`);
          }
          actions.push(`<button type="button" class="btn btn-ghost btn-xs" data-action="fm-download" data-path="${esc(e.path)}">下载</button>`);
        }
        actions.push(`<button type="button" class="btn btn-ghost btn-xs" data-action="fm-rename" data-path="${esc(e.path)}" data-name="${esc(e.name)}">重命名</button>`);
        actions.push(`<button type="button" class="btn btn-ghost btn-xs danger-txt" data-action="fm-delete" data-path="${esc(e.path)}" data-name="${esc(e.name)}" data-dir="${e.is_dir ? '1' : '0'}">删除</button>`);

        return `
          <tr>
            <td class="fm-name-col">${nameCell}</td>
            <td class="r num muted">${e.is_dir ? '—' : fmtBytes(e.size)}</td>
            <td>
              <button type="button" class="perm-pill mono" data-action="fm-chmod" data-path="${esc(e.path)}" data-mode="${esc(e.mode_octal)}" title="点击修改权限 (${esc(e.mode_rwx)})">${esc(e.mode_octal)}</button>
            </td>
            <td class="num muted">${esc(fmtUnix(e.mtime))}</td>
            <td class="r fm-act-col">${actions.join('')}</td>
          </tr>`;
      })
      .join('');
  }

  if (footEl) {
    const dirs = visible.filter((e) => e.is_dir).length;
    const files = visible.filter((e) => !e.is_dir);
    const totalBytes = files.reduce((acc, e) => acc + Number(e.size || 0), 0);
    const scripts = files.filter((e) => e.is_script).length;
    footEl.textContent = `共 ${dirs} 个文件夹 · ${files.length} 个文件（${fmtBytes(totalBytes)}）${scripts ? ` · 含 ${scripts} 个 .sh 脚本` : ''} · 支持直接拖拽本地文件上传至此目录`;
  }
}

/* =========================================================================
 * Online Text / Shell Script Editor Modal
 * ========================================================================= */
function updateEditorStats() {
  const ta = document.getElementById('fe-textarea');
  const meta = document.getElementById('fe-stats');
  if (!ta || !meta) return;
  const val = ta.value || '';
  const lines = val ? val.split('\n').length : 0;
  meta.textContent = `${lines} 行 · ${fmtBytes(new Blob([val]).size)}`;
}

export async function openFileEditor(path, isNew = false) {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const ta = document.getElementById('fe-textarea');
  const titleEl = document.getElementById('fe-title');
  const pathEl = document.getElementById('fe-path');
  const execChk = document.getElementById('fe-make-exec');
  const runBtn = document.getElementById('fe-save-and-run');

  state.filesEditingPath = path;
  state.filesEditingIsNew = isNew;
  const isSh = path.endsWith('.sh');
  titleEl.textContent = isNew ? '新建远端文件' : '在线编辑远端文件';
  pathEl.textContent = `${srv.name} · ${path}`;
  if (execChk) execChk.checked = isSh;
  if (runBtn) runBtn.classList.toggle('hidden', !isSh);

  if (isNew) {
    ta.value = isSh ? '#!/bin/bash\nset -euo pipefail\n\n# 在此编写备份或运维脚本\n' : '';
    updateEditorStats();
    openModal('file-editor-modal');
    setTimeout(() => ta.focus(), 40);
    return;
  }

  toast('正在读取远端文件内容…');
  try {
    const res = await api.readRemoteFile(srv.id, path);
    if (res.too_large) {
      toast(`文件过大（${fmtBytes(res.size)}，在线编辑上限 512 KB），请直接下载查看`, 'err');
      return;
    }
    if (res.is_binary) {
      toast('检测到二进制文件，不支持文本在线编辑，请使用「下载」按钮', 'err');
      return;
    }
    ta.value = res.content || '';
    if (execChk) execChk.checked = isSh || Boolean(res.permissions && (res.permissions & 0o100));
    updateEditorStats();
    openModal('file-editor-modal');
    setTimeout(() => ta.focus(), 40);
  } catch (e) {
    toast('读取失败：' + humanizeError(e.message), 'err');
  }
}

export async function saveFileEditor(runAfter = false) {
  const srv = getActiveFilesServer();
  const path = state.filesEditingPath;
  if (!srv || !path) return;
  const ta = document.getElementById('fe-textarea');
  const makeExec = !!document.getElementById('fe-make-exec')?.checked;
  const saveBtn = document.getElementById('fe-save-btn');
  if (saveBtn) saveBtn.disabled = true;
  try {
    const res = await api.writeRemoteFile(srv.id, path, ta.value, makeExec);
    toast(`已保存 ${res.path}（${fmtBytes(res.size)}）`, 'ok');
    closeModal('file-editor-modal');
    await loadFilesDirectory();
    if (runAfter) {
      const name = path.split('/').pop();
      await runRemoteScriptAction(path, name || path, true);
    }
  } catch (e) {
    toast('保存失败：' + humanizeError(e.message), 'err');
  } finally {
    if (saveBtn) saveBtn.disabled = false;
  }
}

/* =========================================================================
 * File Operations Modal (Mkdir / New File / Rename / Chmod)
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
  if (!getActiveFilesServer()) return;
  activeFileOp = { kind: 'newfile' };
  configureFileOpModal({
    title: '新建远端文件 / .sh 脚本',
    sub: `将在 ${state.filesPath} 下创建并立即打开在线编辑器（.sh 自动带模板并设可执行）`,
    label: '文件名',
    value: 'backup.sh',
    placeholder: '例如：backup.sh 或 notes.conf',
    okText: '创建并编辑',
    showChmod: false,
  });
}

export function openRenameModal(path, currentName) {
  if (!getActiveFilesServer()) return;
  activeFileOp = { kind: 'rename', path, currentName };
  configureFileOpModal({
    title: '重命名',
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

export async function submitFileOpForm(ev) {
  ev.preventDefault();
  const srv = getActiveFilesServer();
  if (!srv || !activeFileOp) return;
  const val = ev.target.value.value.trim();
  if (!val) {
    toast('请输入有效内容', 'err');
    return;
  }
  try {
    if (activeFileOp.kind === 'mkdir') {
      await api.mkdirRemote(srv.id, state.filesPath, val);
      closeModal('file-op-modal');
      toast(`已创建目录 ${val}`, 'ok');
      await loadFilesDirectory();
    } else if (activeFileOp.kind === 'newfile') {
      if (val.includes('/') || val === '.' || val === '..') {
        toast('文件名不能包含 / 或 ..', 'err');
        return;
      }
      const fullPath = joinPosix(state.filesPath, val);
      closeModal('file-op-modal');
      await openFileEditor(fullPath, true);
    } else if (activeFileOp.kind === 'rename') {
      if (val.includes('/') || val === '.' || val === '..') {
        toast('新名称不能包含 / 或 ..', 'err');
        return;
      }
      const parent = activeFileOp.path.slice(0, activeFileOp.path.lastIndexOf('/')) || '/';
      const newPath = joinPosix(parent, val);
      await api.renameRemote(srv.id, activeFileOp.path, newPath);
      closeModal('file-op-modal');
      toast(`已重命名为 ${val}`, 'ok');
      await loadFilesDirectory();
    } else if (activeFileOp.kind === 'chmod') {
      const r = await api.chmodRemote(srv.id, activeFileOp.path, val);
      closeModal('file-op-modal');
      toast(`权限已更新为 ${r.mode_octal}`, 'ok');
      await loadFilesDirectory();
    }
  } catch (e) {
    toast('操作失败：' + humanizeError(e.message), 'err');
  }
}

export async function downloadRemoteFileAction(path) {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const name = path.split('/').pop() || 'download.bin';
  toast(`正在下载 ${name}…`);
  try {
    const blob = await api.downloadRemoteFile(srv.id, path);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    toast(`下载完成：${name}（${fmtBytes(blob.size)}）`, 'ok');
  } catch (e) {
    toast('下载失败：' + humanizeError(e.message), 'err');
  }
}

export async function deleteRemoteFileAction(path, isDir, name) {
  const srv = getActiveFilesServer();
  if (!srv) return;
  const ok = await askConfirm({
    title: isDir ? `删除服务器目录「${name}」？` : `删除服务器文件「${name}」？`,
    desc: isDir
      ? `将永久删除远端目录 ${path} 及其内部文件（系统关键根目录受保护，禁止删除）。此操作不可撤销！`
      : `将永久删除服务器上的 ${path}，此操作不可撤销。`,
    okText: '确认删除',
  });
  if (!ok) return;
  try {
    const res = await api.deleteRemote(srv.id, path, isDir);
    toast(`已删除（共 ${res.deleted_count} 项）`, 'ok');
    await loadFilesDirectory();
  } catch (e) {
    toast('删除失败：' + humanizeError(e.message), 'err');
  }
}

export async function runRemoteScriptAction(path, name, skipConfirm = false) {
  const srv = getActiveFilesServer();
  if (!srv) return;
  if (!skipConfirm) {
    const ok = await askConfirm({
      title: `立即在服务器执行「${name}」？`,
      desc: `将在 ${srv.name} (${srv.ssh.host}) 上自动 cd 至该脚本所在目录并执行 ${path}，输出密码自动脱敏。`,
      okText: '立即执行',
    });
    if (!ok) return;
  }
  toast(`正在执行 ${name}…`);
  try {
    const r = await api.runRemoteScript(srv.id, path, [], 180);
    const out = (r.stdout || '') + (r.stderr ? `\n[stderr]\n${r.stderr}` : '');
    openReport(
      `脚本执行完成 · ${name}`,
      `${srv.name} · 退出码 ${r.exit_code} · 耗时 ${fmtDuration(r.duration_ms)}`,
      `<div class="rep-kv" style="margin-bottom:12px">
        <div class="rep-cell"><span>执行状态</span><strong><span class="inline-badge ${r.exit_code === 0 ? 'ok' : 'err'}">${r.exit_code === 0 ? '成功 (exit 0)' : `失败 (exit ${r.exit_code})`}</span></strong></div>
        <div class="rep-cell"><span>脚本路径</span><strong class="mono">${esc(path)}</strong></div>
      </div>
      <div class="term-out" style="border-radius:9px;max-height:46vh"><pre class="srv-diag-pre">${esc(out || '(脚本无输出)')}</pre></div>`,
    );
    // Refresh directory in case the script generated a new backup file!
    await loadFilesDirectory();
  } catch (e) {
    openReport(
      `脚本执行失败 · ${name}`,
      path,
      `<div class="err-human"><strong>执行未能完成</strong>${esc(humanizeError(e.message))}<div class="err-tech mono">${esc(e.message)}</div></div>`,
    );
  }
}

export async function handleFilesUploadList(fileList) {
  const srv = getActiveFilesServer();
  if (!srv || !fileList?.length) return;
  const files = Array.from(fileList);
  let okCount = 0;
  for (const file of files) {
    if (file.size > 64 * 1024 * 1024) {
      toast(`跳过 ${file.name}：单个文件超过 64 MB 上限`, 'err');
      continue;
    }
    toast(`正在上传 ${file.name}（${fmtBytes(file.size)}）…`);
    try {
      await api.uploadRemoteFile(srv.id, state.filesPath, file);
      okCount += 1;
    } catch (e) {
      toast(`上传 ${file.name} 失败：${humanizeError(e.message)}`, 'err');
    }
  }
  if (okCount > 0) {
    toast(`已成功上传 ${okCount} 个文件至 ${state.filesPath}`, 'ok');
    await loadFilesDirectory();
  }
}

export function initFilesViewListeners() {
  document.getElementById('files-server-select')?.addEventListener('change', (ev) => {
    const sid = ev.target.value;
    if (sid) openFilesForServer(sid);
  });

  document.getElementById('files-path-input')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      loadFilesDirectory(ev.target.value);
    }
  });

  document.getElementById('files-search-input')?.addEventListener('input', (ev) => {
    state.filesSearch = ev.target.value;
    renderFilesView();
  });

  document.getElementById('files-show-hidden')?.addEventListener('change', (ev) => {
    state.filesShowHidden = !!ev.target.checked;
    renderFilesView();
  });

  document.getElementById('files-upload-input')?.addEventListener('change', async (ev) => {
    const fl = ev.target.files;
    if (fl?.length) await handleFilesUploadList(fl);
    ev.target.value = '';
  });

  document.getElementById('file-op-form')?.addEventListener('submit', submitFileOpForm);

  const ta = document.getElementById('fe-textarea');
  if (ta) {
    ta.addEventListener('input', updateEditorStats);
    ta.addEventListener('keydown', (ev) => {
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 's') {
        ev.preventDefault();
        saveFileEditor(false);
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

  // Drag-and-drop file upload onto file table panel
  const dz = document.getElementById('files-dropzone');
  if (dz) {
    let dragDepth = 0;
    dz.addEventListener('dragenter', (ev) => {
      ev.preventDefault();
      dragDepth += 1;
      dz.classList.add('drag-over');
    });
    dz.addEventListener('dragover', (ev) => {
      ev.preventDefault();
    });
    dz.addEventListener('dragleave', (ev) => {
      ev.preventDefault();
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) dz.classList.remove('drag-over');
    });
    dz.addEventListener('drop', async (ev) => {
      ev.preventDefault();
      dragDepth = 0;
      dz.classList.remove('drag-over');
      if (ev.dataTransfer?.files?.length) {
        await handleFilesUploadList(ev.dataTransfer.files);
      }
    });
  }
}
