import { api, getSessionGen } from '../api.js';
import {
  esc,
  fmtBytes,
  fmtDuration,
  fmtUnix,
  humanizeError,
  ICONS,
} from '../formatters.js';
import {
  analyzeCompletionContext,
  applyPipeStages,
  buildCompletionsForContext,
  computeGhostSuggestion,
  expandGlobArgs,
  FILE_TERMINAL_CATEGORIES,
  FILE_TERMINAL_CHEATSHEET,
  FILE_TERMINAL_COMMANDS,
  FILE_TERMINAL_RECIPES,
  filterTerminalCommands,
  filterTerminalRecipes,
  findTerminalCommand,
  getCommandPermissionState,
  getInlineCommandHint,
  matchGlobName,
  parseTerminalCommandLine,
  quoteTerminalArg,
  resolveExampleCommand,
  resolveTerminalPath,
  splitCommandChain,
  suggestClosestCommands,
} from '../lib/file_terminal.js';
import { displayName, isPrivacyModeEnabled, maskedEndpoint, maskText } from '../privacy.js';
import { breadcrumbSegmentsForOs, formatClientDisplayPath, isWindowsOs } from '../lib/remote_path.js';
import { modKey } from '../lib/platform.js';
import { PREF_KEYS, setPref } from '../lib/prefs.js';
import { state } from '../store.js';
import { askConfirm, closeModal, copyText, isModalOpen, openModal, toast } from '../ui/modal.js';

/**
 * Spacious, Native-Feeling Remote SFTP & Server Ops Terminal Mode + Interactive Command Help.
 *
 * Capabilities:
 * - Fullscreen 100vw×100vh workspace (`z-index: 55`, below modals/step-up), collapsible sidebar & help drawer, adjustable font size
 * - Multi-level async Tab completion popup (commands, flags, octal modes, pipes, relative/absolute remote subdirs) + Fish ghost text
 * - Bash/Zsh ergonomics: `&&`/`;` chains, `| grep/head/tail/wc/sort` pipelines, `*`/`?` globs, `Ctrl+R` reverse search, `⌘F` output search, `Ctrl+U`/`Ctrl+W`/`Ctrl+L`/`Ctrl+C`
 * - Out-of-the-box read-only server diagnostics (`df`, `free`, `ps`, `ss`, `docker`, `systemctl`, `uptime`, `ip`, `nginx -t`, `journalctl`, `crontab`, `last`, `ufw`, `nc`) + audited `! <shell>`
 * - Memory-only buffers/history/dir-cache wiped on lock/logout (S2), zero inline JS, strict `esc()` + `maskText()`.
 */

const MAX_BLOCKS_PER_SERVER = 140;
const MAX_HISTORY_PER_SERVER = 100;
const MAX_CAT_PREVIEW_LINES = 500;
const MAX_TERM_RENDER_CHARS = 131_072;
const DIR_CACHE_TTL_MS = 30_000;

let bridge = {
  getActiveServer: () => null,
  setViewMode: () => {},
  syncAfterMutation: async () => {},
  syncDirState: () => {},
  goBack: () => {},
  goUp: () => {},
  refreshDir: () => {},
  openEditor: () => {},
  openTail: () => {},
  setTailAutoFollow: () => {},
  openImage: () => {},
  openProps: () => {},
  downloadSingle: () => {},
  downloadArchive: async () => {},
  togglePin: () => {},
  toggleDeleteLock: () => {},
  openServerPerms: () => {},
  isDeleteAllowed: () => false,
  isEffectiveDeleteAllowed: () => false,
  isImageName: () => false,
  isLogLikeName: () => false,
  isArchiveName: () => false,
  isCompressedVisual: () => false,
  parentPosix: (p) => p,
  joinPosix: (a, b) => `${a}/${b}`,
};

let termBlockSeq = 0;

// Ephemeral autocomplete & reverse-search UI state (reset cleanly on lock/switch)
let acState = { open: false, items: [], activeIdx: -1, loading: false, seq: 0 };
let revSearch = { open: false, query: '', matchIdx: 0 };
let termSearchTimer = null;

export function initFileTerminalBridge(impl) {
  bridge = Object.assign({}, bridge, impl || {});
}

export function resetEphemeralTerminalUI() {
  if (termSearchTimer) {
    clearTimeout(termSearchTimer);
    termSearchTimer = null;
  }
  acState = { open: false, items: [], activeIdx: -1, loading: false, seq: 0 };
  revSearch = { open: false, query: '', matchIdx: 0 };
}

function getBuffer(serverId) {
  if (!serverId) return [];
  if (!state.filesTermBuffers[serverId]) state.filesTermBuffers[serverId] = [];
  return state.filesTermBuffers[serverId];
}

function getHistory(serverId) {
  if (!serverId) return [];
  if (!state.filesTermHistory[serverId]) state.filesTermHistory[serverId] = [];
  return state.filesTermHistory[serverId];
}

function cacheTermDirEntries(serverId, dirPath, entries) {
  if (!serverId || !dirPath) return;
  if (!state.filesTermDirCache[serverId]) state.filesTermDirCache[serverId] = {};
  const cache = state.filesTermDirCache[serverId];
  cache[dirPath] = { ts: Date.now(), entries: entries || [] };
  const keys = Object.keys(cache);
  if (keys.length > 40) {
    delete cache[keys[0]];
  }
}

function invalidateTermDirCache(serverId) {
  if (serverId && state.filesTermDirCache[serverId]) {
    state.filesTermDirCache[serverId] = {};
  }
}

async function fetchDirEntriesForCompletion(srv, lookupDir) {
  if (!srv || !lookupDir) return state.filesEntries || [];
  if (lookupDir === state.filesPath) {
    cacheTermDirEntries(srv.id, lookupDir, state.filesEntries || []);
    return state.filesEntries || [];
  }
  const cached = state.filesTermDirCache[srv.id]?.[lookupDir];
  if (cached && Date.now() - cached.ts < DIR_CACHE_TTL_MS) {
    return cached.entries;
  }
  try {
    const res = await api.listRemoteFiles(srv.id, lookupDir);
    const entries = res.entries || [];
    cacheTermDirEntries(srv.id, lookupDir, entries);
    if (res.path && res.path !== lookupDir) {
      cacheTermDirEntries(srv.id, res.path, entries);
    }
    return entries;
  } catch {
    return [];
  }
}

function pushBlock(serverId, block) {
  const buf = getBuffer(serverId);
  const entry = Object.assign({ id: ++termBlockSeq, ts: Date.now() }, block);
  buf.push(entry);
  if (buf.length > MAX_BLOCKS_PER_SERVER) {
    buf.splice(0, buf.length - MAX_BLOCKS_PER_SERVER);
  }
  return entry;
}

function recordHistory(serverId, rawCmd) {
  const clean = String(rawCmd || '').trim();
  if (!clean) return;
  const hist = getHistory(serverId);
  if (hist[hist.length - 1] !== clean) {
    hist.push(clean);
    if (hist.length > MAX_HISTORY_PER_SERVER) {
      hist.splice(0, hist.length - MAX_HISTORY_PER_SERVER);
    }
  }
  state.filesTermHistCursor[serverId] = hist.length;
}

function promptPrefix(srv, pathOverride = null) {
  const rawPath = pathOverride ?? state.filesPath ?? '/';
  const path = isWindowsOs(srv) ? formatClientDisplayPath('windows', rawPath) : rawPath;
  if (!srv) return { hostLabel: 'server', path, sig: '$' };
  const hostLabel = isPrivacyModeEnabled()
    ? displayName(srv)
    : `${srv.ssh?.username || 'ops'}@${srv.ssh?.host || srv.name}`;
  return { hostLabel, path, sig: isWindowsOs(srv) ? 'PS>' : '$' };
}

function getExampleContext() {
  const selPaths = Array.from(state.filesSelected || []);
  const byPath = new Map((state.filesEntries || []).map((e) => [e.path, e]));
  const selected = selPaths.map((p) => byPath.get(p)).filter(Boolean);
  const selFile = selected.find((e) => !e.is_dir) || (state.filesEntries || []).find((e) => !e.is_dir && !e.name.startsWith('.'));
  const selDir = selected.find((e) => e.is_dir) || (state.filesEntries || []).find((e) => e.is_dir && !e.name.startsWith('.'));
  const target = selected[0] || selFile || selDir;
  return {
    fileName: selFile?.name || 'app.conf',
    dirName: selDir?.name || 'logs',
    targetName: target?.name || 'app.conf',
  };
}

function isRemoteShellEnabled(srv) {
  return Boolean(
    srv?.capabilities?.allow_remote_exec
    && state.securitySettings?.allow_remote_exec
    && state.securitySettings?.allow_inline_scripts,
  );
}

function buildCapabilityBadgesHtml(srv) {
  if (!srv) return '';
  const caps = srv.capabilities || {};
  const delOn = bridge.isEffectiveDeleteAllowed(srv);
  const shOn = isRemoteShellEnabled(srv);
  return [
    '<span class="fm-term-cap ok" title="纯 SFTP 只读浏览与下载已可用">SFTP</span>',
    `<span class="fm-term-cap ${caps.allow_diagnostics ? 'ok' : 'off'}" title="df / free / ps / ss / docker / systemctl / tail / find / grep">诊断</span>`,
    `<span class="fm-term-cap ${caps.allow_file_write ? 'ok' : 'off'}" title="mkdir / touch / edit / cp / mv / chmod / tar / extract / upload">写入</span>`,
    `<span class="fm-term-cap ${delOn ? 'err' : 'off'}" title="rm 删除总开关与主机权限">${delOn ? '可删' : '锁删'}</span>`,
    `<span class="fm-term-cap ${shOn ? 'ok' : 'off'}" title="! 自由 Shell 审计执行与脚本运行">Shell</span>`,
  ].join('');
}

function renderTermBreadcrumbsHtml(path, os = 'linux') {
  const segs = breadcrumbSegmentsForOs(os, path);
  const parts = [];
  segs.forEach((seg, idx) => {
    const prevIsSlash = idx > 0 && segs[idx - 1]?.label === '/';
    if (idx > 0 && !prevIsSlash) parts.push('<span class="fm-tcrumb-sep">/</span>');
    const isLast = idx === segs.length - 1;
    parts.push(
      `<button type="button" class="fm-tcrumb ${isLast ? 'cur' : ''}" data-action="fm-term-cd-click" data-path="${esc(seg.path)}">${esc(seg.label)}</button>`,
    );
  });
  return parts.join('');
}

function formatInlineCode(rawText) {
  return esc(rawText).replace(/`([^`]+)`/g, '<code>$1</code>');
}

function highlightEscapedText(rawText, needle) {
  const safe = esc(rawText);
  const q = String(needle || '').trim();
  if (!q) return safe;
  const escapedQ = esc(q).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  try {
    return safe.replace(new RegExp(escapedQ, 'gi'), (m) => `<mark class="fm-term-hl">${m}</mark>`);
  } catch {
    return safe;
  }
}

function extractBlockPlainText(b) {
  if (!b) return '';
  if (b.kind === 'text') {
    return [b.data?.stdout || '', b.data?.stderr ? `[stderr]\n${b.data.stderr}` : ''].filter(Boolean).join('\n');
  }
  if (b.kind === 'ls') {
    return (b.data?.entries || [])
      .map((e) => `${e.mode_rwx || '---------'} ${e.is_dir ? '-' : fmtBytes(e.size)} ${e.name}${e.is_dir ? '/' : ''}`)
      .join('\n');
  }
  if (b.kind === 'kv') {
    return (b.data?.rows || []).map((r) => `${r.k}: ${r.v}`).join('\n');
  }
  if (b.kind === 'find') {
    return (b.data?.items || []).map((it) => it.path).join('\n');
  }
  if (b.kind === 'grep') {
    return (b.data?.matches || []).map((m) => `${m.path}:${m.line_num}: ${m.snippet}`).join('\n');
  }
  if (b.kind === 'notice') return b.data?.text || '';
  if (b.kind === 'error') return b.data?.message || '';
  return '';
}

/* =========================================================================
 * Terminal Scrollback Block Renderers (Structured Data -> Privacy-Safe HTML)
 * ========================================================================= */
function renderBlockBody(block, srv, searchQuery = '') {
  const hl = block.data?.highlight || searchQuery || '';
  switch (block.kind) {
    case 'ls': {
      const { entries = [], detailed = true, showHidden = false, dirPath = '/' } = block.data || {};
      const filtered = entries.filter((e) => showHidden || !e.name.startsWith('.'));
      if (!filtered.length) {
        return `<div class="fm-term-muted">（目录 ${esc(maskText(dirPath))} 中没有匹配项目${entries.length ? '，加 -a 可查看隐藏文件' : ''}）</div>`;
      }
      const rows = filtered.map((e) => {
        const cls = e.is_dir ? 'dir' : e.is_script ? 'script' : e.is_symlink ? 'link' : bridge.isCompressedVisual(e.name) ? 'archive' : 'file';
        const clickAct = e.is_dir
          ? `data-action="fm-term-cd-click" data-path="${esc(e.path)}"`
          : bridge.isImageName(e.name)
            ? `data-action="fm-preview-img" data-path="${esc(e.path)}"`
            : (e.is_text_like || e.is_script || e.size <= 65536)
              ? `data-action="fm-edit" data-path="${esc(e.path)}"`
              : `data-action="fm-props" data-path="${esc(e.path)}"`;
        const quickActs = e.is_dir
          ? `<button type="button" class="fm-term-mini" data-action="fm-term-cd-click" data-path="${esc(e.path)}">进入</button><button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(`du ${quoteTerminalArg(e.path)}`)}">占用</button><button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(`download ${quoteTerminalArg(e.path)}`)}">打包下载</button>`
          : `<button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(`cat ${quoteTerminalArg(e.path)}`)}">cat</button><button type="button" class="fm-term-mini" data-action="fm-edit" data-path="${esc(e.path)}">编辑</button>${bridge.isLogLikeName(e.name) ? `<button type="button" class="fm-term-mini" data-action="fm-tail" data-path="${esc(e.path)}">tail -f</button>` : ''}<button type="button" class="fm-term-mini" data-action="fm-download" data-path="${esc(e.path)}">下载</button>`;
        const nameHtml = `${highlightEscapedText(e.name, hl)}${e.is_dir ? '/' : ''}`;
        if (!detailed) {
          return `<button type="button" class="fm-term-ls-chip ${cls}" ${clickAct} title="${esc(e.path)}">${nameHtml}</button>`;
        }
        return `
          <div class="fm-term-ls-row">
            <span class="fm-term-ls-perm">${esc(e.mode_rwx || '---------')}</span>
            <span class="fm-term-ls-oct">${esc(e.mode_octal || '----')}</span>
            <span class="fm-term-ls-size">${e.is_dir ? '-' : esc(fmtBytes(e.size))}</span>
            <span class="fm-term-ls-time">${esc(fmtUnix(e.mtime))}</span>
            <button type="button" class="fm-term-ls-name ${cls}" ${clickAct} title="${esc(e.path)}">${nameHtml}</button>
            <span class="fm-term-ls-acts">${quickActs}</span>
          </div>`;
      });
      const dirs = filtered.filter((e) => e.is_dir).length;
      const files = filtered.length - dirs;
      return `
        <div class="${detailed ? 'fm-term-ls-table' : 'fm-term-ls-grid'}">${rows.join('')}</div>
        <div class="fm-term-foot-note">共 ${filtered.length} 项（${dirs} 个文件夹 · ${files} 个文件）</div>`;
    }

    case 'tree': {
      const { rootPath = '/', lines = [] } = block.data || {};
      const rows = lines.map((it) => {
        const cls = it.is_dir ? 'dir' : it.is_script ? 'script' : 'file';
        const act = it.is_dir
          ? `data-action="fm-term-cd-click" data-path="${esc(it.path)}"`
          : `data-action="fm-edit" data-path="${esc(it.path)}"`;
        return `<div class="fm-term-tree-line"><span class="fm-term-muted">${esc(it.prefix)}</span><button type="button" class="fm-term-ls-name ${cls}" ${act}>${highlightEscapedText(it.name, hl)}${it.is_dir ? '/' : ''}</button>${!it.is_dir ? `<span class="fm-term-muted"> (${esc(fmtBytes(it.size))})</span>` : ''}</div>`;
      });
      return `
        <div class="fm-term-tree-root">${esc(maskText(rootPath))}</div>
        <div class="fm-term-tree-list">${rows.length ? rows.join('') : '<div class="fm-term-muted">（空目录）</div>'}</div>`;
    }

    case 'find': {
      const { items = [], query = '', basePath = '/' } = block.data || {};
      if (!items.length) {
        return `<div class="fm-term-muted">在 ${esc(maskText(basePath))} 下未找到匹配「${esc(query)}」的文件或目录</div>`;
      }
      return `
        <div class="fm-term-find-list">
          ${items.map((it) => `
            <div class="fm-term-find-row">
              <button type="button" class="fm-term-ls-name ${it.is_dir ? 'dir' : 'file'}" data-action="${it.is_dir ? 'fm-term-cd-click' : 'fm-edit'}" data-path="${esc(it.path)}">${highlightEscapedText(maskText(it.path), hl || query)}${it.is_dir ? '/' : ''}</button>
              <span class="fm-term-muted">${it.is_dir ? '目录' : esc(fmtBytes(it.size))}</span>
              <span class="fm-term-ls-acts">
                <button type="button" class="fm-term-mini" data-action="fm-term-cd-click" data-path="${esc(it.is_dir ? it.path : bridge.parentPosix(it.path))}">定位</button>
                ${!it.is_dir ? `<button type="button" class="fm-term-mini" data-action="fm-edit" data-path="${esc(it.path)}">编辑</button><button type="button" class="fm-term-mini" data-action="fm-download" data-path="${esc(it.path)}">下载</button>` : ''}
              </span>
            </div>`).join('')}
        </div>`;
    }

    case 'grep': {
      const { matches = [], query = '', basePath = '/' } = block.data || {};
      if (!matches.length) {
        return `<div class="fm-term-muted">在 ${esc(maskText(basePath))} 的文本文件中未检索到「${esc(query)}」</div>`;
      }
      return `
        <div class="fm-term-grep-list">
          ${matches.map((m) => `
            <div class="fm-term-grep-row">
              <div class="fm-term-grep-head">
                <button type="button" class="fm-term-ls-name file" data-action="fm-edit" data-path="${esc(m.path)}">${esc(maskText(m.path))}:${m.line_num}</button>
                <button type="button" class="fm-term-mini" data-action="fm-term-cd-click" data-path="${esc(bridge.parentPosix(m.path))}">所在目录</button>
              </div>
              <div class="fm-term-grep-snip">${highlightEscapedText(maskText(m.snippet), hl || query)}</div>
            </div>`).join('')}
        </div>`;
    }

    case 'kv': {
      const { rows = [], note = '' } = block.data || {};
      return `
        <div class="fm-term-kv">
          ${rows.map((r) => `
            <div class="fm-term-kv-row">
              <span class="fm-term-kv-k">${esc(r.k)}</span>
              <span class="fm-term-kv-v ${r.tone || ''}">${r.copy ? `<button type="button" class="fm-term-copy-val" data-action="copy-text" data-copy="${esc(r.copy)}" data-label="已复制 ${esc(r.k)}">${highlightEscapedText(maskText(r.v), hl)}</button>` : highlightEscapedText(maskText(r.v), hl)}</span>
            </div>`).join('')}
        </div>
        ${note ? `<div class="fm-term-foot-note">${esc(maskText(note))}</div>` : ''}`;
    }

    case 'history': {
      const items = block.data?.items || [];
      if (!items.length) return '<div class="fm-term-muted">本次会话尚无匹配的历史命令</div>';
      return `
        <div class="fm-term-hist-list">
          ${items.map((item) => `
            <div class="fm-term-hist-row">
              <span class="fm-term-muted">${String(item.idx).padStart(3, ' ')}</span>
              <code class="fm-term-hist-cmd">${highlightEscapedText(maskText(item.cmd), hl)}</code>
              <span class="fm-term-ls-acts">
                <button type="button" class="fm-term-mini" data-action="fm-term-fill" data-cmd="${esc(item.cmd)}">填入</button>
                <button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(item.cmd)}">执行</button>
              </span>
            </div>`).join('')}
        </div>`;
    }

    case 'backups': {
      const { items = [], targetPath = '' } = block.data || {};
      if (!items.length) {
        return `<div class="fm-term-muted">未在同目录找到 ${esc(maskText(targetPath))} 的自动备份快照（使用 edit 保存时勾选「保存前自动备份」会生成 .mavlt.bak.*）</div>`;
      }
      return `
        <div class="fm-term-find-list">
          ${items.map((it) => `
            <div class="fm-term-find-row">
              <button type="button" class="fm-term-ls-name file" data-action="fm-term-run-inline" data-cmd="${esc(`cat ${quoteTerminalArg(it.path)}`)}">${highlightEscapedText(maskText(it.name), hl)}</button>
              <span class="fm-term-muted">${esc(fmtBytes(it.size))} · ${esc(fmtUnix(it.mtime))}</span>
              <span class="fm-term-ls-acts">
                <button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(`cat ${quoteTerminalArg(it.path)}`)}">查看</button>
                <button type="button" class="fm-term-mini" data-action="fm-edit" data-path="${esc(it.path)}">编辑</button>
                <button type="button" class="fm-term-mini" data-action="fm-download" data-path="${esc(it.path)}">下载</button>
              </span>
            </div>`).join('')}
        </div>`;
    }

    case 'help_all': {
      const filterCat = block.data?.category || 'all';
      const filterQ = block.data?.query || '';
      const matched = filterTerminalCommands(filterCat, filterQ);
      const groups = FILE_TERMINAL_CATEGORIES
        .filter((c) => c.key !== 'all' && c.key !== 'recipes' && (filterCat === 'all' || c.key === filterCat));
      return `
        <div class="fm-term-help-cheat">
          <span><strong>组合语法：</strong><code>&&</code> 串行 · <code>;</code> 顺序 · <code>| grep/head/tail/wc/sort</code> 管道 · <code>*</code> 通配符</span>
          <span><strong>快捷键：</strong><kbd>Tab</kbd> 补全 · <kbd>→</kbd> 采纳建议 · <kbd>Ctrl+R</kbd> 搜历史 · <kbd>${modKey('F')}</kbd> 搜输出 · <kbd>F1</kbd> 完整手册</span>
        </div>
        <div class="fm-term-help-grid">
          ${groups.map((cat) => {
            const cmds = matched.filter((c) => c.category === cat.key);
            if (!cmds.length) return '';
            return `
              <div class="fm-term-help-sec">
                <div class="fm-term-help-cat">
                  <span>${esc(cat.label)}</span>
                  <small class="fm-term-muted">${esc(cat.desc || '')}</small>
                </div>
                ${cmds.map((c) => {
                  const perm = getCommandPermissionState(c, srv, state.securitySettings);
                  return `
                    <div class="fm-term-help-row">
                      <button type="button" class="fm-term-cmd-link" data-action="fm-term-help-cmd" data-cmd="${esc(c.name)}" title="查看 ${esc(c.name)} 参数与示例">${esc(c.name)}</button>
                      <span class="fm-term-help-desc">${esc(c.summary)}</span>
                      <span class="fm-term-cap ${perm.allowed ? perm.tone : 'off'}">${esc(perm.label)}</span>
                      <span class="fm-term-ls-acts">
                        <button type="button" class="fm-term-mini" data-action="fm-term-help-cmd" data-cmd="${esc(c.name)}">详情</button>
                        <button type="button" class="fm-term-mini" data-action="fm-term-fill" data-cmd="${esc(c.template)}">填入</button>
                        ${c.quickRun && (perm.allowed || c.permission === 'local') ? `<button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(c.quickRun)}">执行</button>` : ''}
                      </span>
                    </div>`;
                }).join('')}
              </div>`;
          }).join('')}
        </div>
        <div class="fm-term-foot-note">提示：输入 <code>help &lt;命令名&gt;</code>（如 <code>help ls</code> / <code>help docker</code>）查看完整参数与示例，或输入 <code>help 磁盘</code> / <code>help 实战</code> 快速定位。</div>`;
    }

    case 'help_recipes': {
      const ctx = getExampleContext();
      const list = filterTerminalRecipes(block.data?.query || '');
      return `
        <div class="fm-term-help-grid">
          ${list.map((r) => `
            <div class="fm-term-help-sec">
              <div class="fm-term-help-cat">
                <span>${esc(r.title)}</span>
                <small class="fm-term-muted">${esc(r.desc)}</small>
              </div>
              ${(r.steps || []).map((st) => {
                const resolved = resolveExampleCommand(st.cmd, ctx);
                return `
                  <div class="fm-term-ex-row">
                    <span class="fm-term-muted">${esc(st.label)}</span>
                    <code>${esc(resolved)}</code>
                    <span class="fm-term-ls-acts">
                      <button type="button" class="fm-term-mini" data-action="fm-term-fill" data-cmd="${esc(resolved)}">填入</button>
                      ${st.runnable ? `<button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(resolved)}">执行</button>` : ''}
                    </span>
                  </div>`;
              }).join('')}
            </div>`).join('')}
        </div>`;
    }

    case 'help_cmd': {
      const def = findTerminalCommand(block.data?.name);
      if (!def) return '<div class="fm-term-muted">未找到该命令说明</div>';
      const perm = getCommandPermissionState(def, srv, state.securitySettings);
      const catMeta = FILE_TERMINAL_CATEGORIES.find((c) => c.key === def.category);
      const ctx = getExampleContext();
      const flags = def.flags || [];
      return `
        <div class="fm-term-man">
          <div class="fm-term-man-head">
            <strong>${esc(def.name)}</strong>
            ${(def.aliases || []).length ? `<span class="fm-term-muted">别名：${esc(def.aliases.join(', '))}</span>` : ''}
            ${catMeta ? `<span class="fm-term-cap neutral">${esc(catMeta.label)}</span>` : ''}
            <span class="fm-term-cap ${perm.allowed ? perm.tone : 'off'}">${esc(perm.label)}</span>
          </div>
          <div class="fm-term-man-syn"><strong>用法：</strong><code>${esc(def.syntax)}</code></div>
          <div class="fm-term-man-desc">${formatInlineCode(def.details)}</div>
          ${!perm.allowed && perm.reason ? `<div class="fm-term-man-warn">⚠ ${esc(perm.reason)}</div>` : ''}
          ${flags.length ? `
            <div class="fm-term-man-sec">
              <div class="fm-term-man-lbl">常用参数</div>
              <div class="fm-term-man-flags">
                ${flags.map((fl) => `<div class="fm-term-flag-row"><code>${esc(fl.flag)}</code><span>${esc(fl.desc)}</span></div>`).join('')}
              </div>
            </div>` : ''}
          <div class="fm-term-man-sec">
            <div class="fm-term-man-lbl">实战示例</div>
            <div class="fm-term-man-ex">
              ${(def.examples || []).map((ex) => {
                const resolved = resolveExampleCommand(ex.cmd, ctx);
                return `
                  <div class="fm-term-ex-row">
                    <code>${esc(resolved)}</code>
                    <span class="fm-term-muted">${esc(ex.desc)}</span>
                    <span class="fm-term-ls-acts">
                      <button type="button" class="fm-term-mini" data-action="fm-term-fill" data-cmd="${esc(resolved)}">填入</button>
                      ${ex.runnable && (perm.allowed || def.permission === 'local') ? `<button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(resolved)}">执行</button>` : ''}
                      <button type="button" class="fm-term-mini" data-action="copy-text" data-copy="${esc(resolved)}" data-label="已复制示例">复制</button>
                    </span>
                  </div>`;
              }).join('')}
            </div>
          </div>
        </div>`;
    }

    case 'error': {
      const msg = maskText(block.data?.message || '操作失败');
      const tech = block.data?.tech ? maskText(block.data.tech) : '';
      const suggestions = block.data?.suggestions || [];
      return `
        <div class="fm-term-err-msg">${esc(msg)}</div>
        ${tech && tech !== msg ? `<div class="fm-term-err-tech">${esc(tech)}</div>` : ''}
        ${suggestions.length ? `
          <div class="fm-term-sugg-row">
            <span class="fm-term-muted">推荐命令：</span>
            ${suggestions.map((name) => `<button type="button" class="fm-term-chip" data-action="fm-term-help-cmd" data-cmd="${esc(name)}">help ${esc(name)}</button>`).join('')}
          </div>` : ''}`;
    }

    case 'notice':
      return `<div class="fm-term-notice ${block.status || 'info'}">${highlightEscapedText(sanitizeTerminalDisplay(maskText(block.data?.text || '')), hl)}</div>`;

    case 'text':
    default: {
      const fullStdout = sanitizeTerminalDisplay(maskText(block.data?.stdout || ''));
      const fullStderr = sanitizeTerminalDisplay(maskText(block.data?.stderr || ''));
      const outTruncated = fullStdout.length > MAX_TERM_RENDER_CHARS;
      const errTruncated = fullStderr.length > MAX_TERM_RENDER_CHARS;
      const stdout = outTruncated ? fullStdout.slice(0, MAX_TERM_RENDER_CHARS) : fullStdout;
      const stderr = errTruncated ? fullStderr.slice(0, MAX_TERM_RENDER_CHARS) : fullStderr;
      const baseNote = block.data?.note ? sanitizeTerminalDisplay(maskText(block.data.note)) : '';
      const truncNote = (outTruncated || errTruncated)
        ? '输出较长，仅展示前 128 KB（点击右上角「复制」获取完整文本）'
        : '';
      const note = [baseNote, truncNote].filter(Boolean).join(' · ');
      return `
        ${stdout ? `<pre class="fm-term-pre">${highlightEscapedText(stdout, hl)}</pre>` : ''}
        ${stderr ? `<pre class="fm-term-pre err">${highlightEscapedText(stderr, hl)}</pre>` : ''}
        ${!stdout && !stderr && !note ? '<div class="fm-term-muted">（命令已执行，无文本输出）</div>' : ''}
        ${note ? `<div class="fm-term-foot-note">${esc(note)}</div>` : ''}`;
    }
  }
}

/** Strips ANSI CSI/OSC escape codes, invisible control bytes, and Unicode BiDi spoofing characters. */
function sanitizeTerminalDisplay(text) {
  return String(text || '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '');
}

function renderBlockActions(block) {
  const acts = block.actions || [];
  if (!acts.length) return '';
  return `
    <div class="fm-term-block-acts">
      ${acts.map((a) => `<button type="button" class="fm-term-chip" data-action="${esc(a.action)}" ${a.attrs || ''}>${esc(a.label)}</button>`).join('')}
    </div>`;
}

function renderBlocksHtml(srv) {
  const buf = getBuffer(srv.id);
  const sq = (state.filesTermSearchOpen ? state.filesTermSearchQuery : '').trim();
  const sqLower = sq.toLowerCase();

  const welcomeHtml = `
    <div class="fm-term-welcome">
      <div class="fm-term-welcome-line">
        <strong>${esc(displayName(srv))}</strong>
        <span class="fm-term-muted">(${esc(maskedEndpoint(srv.ssh))})</span>
        <span class="fm-term-muted">· 输入 <code>help</code> 查看命令 · <kbd>${modKey('F')}</kbd> 搜输出</span>
      </div>
      <div class="fm-term-welcome-chips">
        <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="ls -la">ls -la</button>
        <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="df -h">df -h</button>
        <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="free -h">free -h</button>
        <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="jps">jps</button>
        <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="ss -tulpn">ss -tulpn</button>
        <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="docker ps">docker ps</button>
        <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="services">services</button>
        <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="du --top">du --top</button>
        <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="help 实战">实战组合</button>
        <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="help">help</button>
      </div>
    </div>`;

  if (!buf.length) return welcomeHtml;

  const visibleBlocks = sqLower
    ? buf.filter((b) => {
        const hay = `${b.command || ''} ${extractBlockPlainText(b)}`.toLowerCase();
        return hay.includes(sqLower);
      })
    : buf;

  if (sqLower && !visibleBlocks.length) {
    return `${welcomeHtml}<div class="fm-term-muted" style="padding:12px 4px">终端历史中未找到包含「${esc(sq)}」的输出</div>`;
  }

  const itemsHtml = visibleBlocks.map((b) => {
    const pr = promptPrefix(srv, b.promptPath);
    const plainOut = extractBlockPlainText(b);
    const cmdHead = b.command
      ? `
        <div class="fm-term-cmd-head">
          <span class="fm-term-prompt">
            <span class="fm-term-p-host">${esc(pr.hostLabel)}</span>:<span class="fm-term-p-path">${esc(maskText(pr.path))}</span><span class="fm-term-p-sig">${esc(pr.sig || '$')}</span>
          </span>
          <span class="fm-term-cmd-txt">${highlightEscapedText(maskText(b.command), sq)}</span>
          <span class="fm-term-cmd-right">
            ${b.status === 'running' ? '<span class="spin-ring" style="width:11px;height:11px"></span>' : ''}
            ${b.meta ? `<span class="fm-term-meta ${b.status || ''}">${esc(maskText(b.meta))}</span>` : ''}
            <span class="fm-term-hover-acts">
              ${plainOut ? `<button type="button" class="fm-term-mini" data-action="fm-term-copy-block" data-bid="${b.id}" title="复制此条输出">复制</button>` : ''}
              <button type="button" class="fm-term-mini" data-action="fm-term-fill" data-cmd="${esc(b.command)}" title="填入输入框">填入</button>
              <button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(b.command)}" title="重新执行">重跑</button>
            </span>
          </span>
        </div>`
      : '';
    return `
      <div class="fm-term-block ${b.status || ''}" data-term-block="${b.id}">
        ${cmdHead}
        <div class="fm-term-block-body">${b.status === 'running' ? '<div class="fm-term-muted">正在执行…</div>' : renderBlockBody(b, srv, sq)}</div>
        ${b.status === 'running' ? '' : renderBlockActions(b)}
      </div>`;
  }).join('');

  return welcomeHtml + itemsHtml;
}

/* =========================================================================
 * Interactive Autocomplete Popup, Fish Ghost Text & Ctrl+R Reverse Search
 * ========================================================================= */
function updateGhostOverlay(inputValue) {
  const ghostEl = document.getElementById('fm-term-ghost');
  if (!ghostEl) return;
  const srv = bridge.getActiveServer();
  const raw = String(inputValue ?? '');
  if (!srv || !raw || acState.open || revSearch.open) {
    ghostEl.innerHTML = '';
    return;
  }
  const full = computeGhostSuggestion(raw, getHistory(srv.id), state.filesEntries || [], state.filesPath || '/');
  if (!full || !full.startsWith(raw) || full.length <= raw.length) {
    ghostEl.innerHTML = '';
    return;
  }
  const suffix = full.slice(raw.length);
  ghostEl.innerHTML = `<span class="fm-term-ghost-typed">${esc(raw)}</span><span class="fm-term-ghost-rest">${esc(suffix)}</span>`;
}

function renderAutocompletePopup() {
  const pop = document.getElementById('fm-term-ac-popup');
  if (!pop) return;
  if (!acState.open && !acState.loading) {
    pop.classList.add('hidden');
    pop.innerHTML = '';
    return;
  }
  pop.classList.remove('hidden');
  if (acState.loading) {
    pop.innerHTML = '<div class="fm-ac-loading"><span class="spin-ring" style="width:11px;height:11px"></span><span>正在读取远端目录补全…</span></div>';
    return;
  }
  if (!acState.items.length) {
    pop.classList.add('hidden');
    pop.innerHTML = '';
    return;
  }
  const visible = acState.items.slice(0, 60);
  const kindIcon = (it) => {
    if (it.kind === 'dir') return '<span class="fm-ac-ico dir">📁</span>';
    if (it.kind === 'script') return '<span class="fm-ac-ico script">⚡</span>';
    if (it.kind === 'file') return '<span class="fm-ac-ico file">📄</span>';
    if (it.kind === 'pipe') return '<span class="fm-ac-ico pipe">|</span>';
    if (it.kind === 'flag' || it.kind === 'mode') return '<span class="fm-ac-ico flag">⚙</span>';
    return '<span class="fm-ac-ico cmd">⌘</span>';
  };
  pop.innerHTML = `
    <div class="fm-ac-head">
      <span>Tab 补全候选（${acState.items.length}）</span>
      <span class="fm-term-muted"><kbd>Tab</kbd> / <kbd>↑↓</kbd> 切换 · <kbd>Enter</kbd> 确认 · <kbd>Esc</kbd> 关闭</span>
    </div>
    <div class="fm-ac-list">
      ${visible.map((it, idx) => `
        <button type="button" class="fm-ac-item ${idx === acState.activeIdx ? 'active' : ''}" data-action="fm-term-pick-ac" data-idx="${idx}">
          <span class="fm-ac-l">
            ${kindIcon(it)}
            <span class="fm-ac-name mono ${it.kind || ''}">${esc(it.display)}</span>
          </span>
          <span class="fm-ac-desc">${esc(it.desc || '')}</span>
        </button>`).join('')}
      ${acState.items.length > visible.length ? `<div class="fm-ac-more">还有 ${acState.items.length - visible.length} 项，继续输入字符可进一步缩小范围</div>` : ''}
    </div>`;
  pop.querySelector('.fm-ac-item.active')?.scrollIntoView({ block: 'nearest' });
}

function closeAutocompletePopup() {
  acState.open = false;
  acState.loading = false;
  acState.items = [];
  acState.activeIdx = -1;
  renderAutocompletePopup();
}

function applyAutocompleteIndex(idx, { closeAfter = false } = {}) {
  const inp = document.getElementById('fm-term-input');
  const item = acState.items[idx];
  if (!inp || !item) return;
  acState.activeIdx = idx;
  inp.value = item.insert;
  state.filesTermDraft = item.insert;
  inp.focus();
  inp.setSelectionRange(inp.value.length, inp.value.length);
  if (closeAfter) {
    closeAutocompletePopup();
  } else {
    renderAutocompletePopup();
  }
  updateInlineHintBar(inp.value);
  updateGhostOverlay(inp.value);
}

export function pickAutocompleteByIndex(idx) {
  applyAutocompleteIndex(Number(idx), { closeAfter: true });
}

async function triggerTabCompletion(shiftKey = false) {
  const inp = document.getElementById('fm-term-input');
  const srv = bridge.getActiveServer();
  if (!inp || !srv) return;

  // If popup is already open with multiple items, Tab / Shift+Tab cycles directly!
  if (acState.open && acState.items.length > 0) {
    const len = acState.items.length;
    const nextIdx = acState.activeIdx < 0
      ? (shiftKey ? len - 1 : 0)
      : (acState.activeIdx + (shiftKey ? -1 : 1) + len) % len;
    applyAutocompleteIndex(nextIdx, { closeAfter: false });
    return;
  }

  const raw = inp.value || '';
  const homePath = srv.default_path || srv.capabilities?.allowed_paths?.[0] || '.';
  const prevPath = state.filesTermPrevPath[srv.id] || null;
  const ctx = analyzeCompletionContext(raw, state.filesPath || '/', homePath, prevPath);
  const mySeq = ++acState.seq;

  let entries = state.filesEntries || [];
  if (ctx.kind === 'path' && ctx.lookupDir && ctx.lookupDir !== state.filesPath) {
    const cached = state.filesTermDirCache[srv.id]?.[ctx.lookupDir];
    if (cached && Date.now() - cached.ts < DIR_CACHE_TTL_MS) {
      entries = cached.entries;
    } else {
      acState.loading = true;
      renderAutocompletePopup();
      entries = await fetchDirEntriesForCompletion(srv, ctx.lookupDir);
      if (mySeq !== acState.seq) return;
      acState.loading = false;
    }
  }

  const { replacement, candidates } = buildCompletionsForContext(ctx, entries, state.filesShowHidden);
  if (!candidates.length) {
    closeAutocompletePopup();
    updateInlineHintBar(raw);
    return;
  }

  if (candidates.length === 1) {
    inp.value = candidates[0].insert;
    state.filesTermDraft = inp.value;
    closeAutocompletePopup();
    updateInlineHintBar(inp.value);
    updateGhostOverlay(inp.value);
    inp.focus();
    inp.setSelectionRange(inp.value.length, inp.value.length);
    return;
  }

  // Multiple matches: expand common prefix if longer, and open interactive popup!
  if (replacement && replacement !== raw) {
    inp.value = replacement;
    state.filesTermDraft = replacement;
    inp.setSelectionRange(inp.value.length, inp.value.length);
  }
  acState.open = true;
  acState.items = candidates;
  acState.activeIdx = -1;
  renderAutocompletePopup();
  updateInlineHintBar(inp.value);
  updateGhostOverlay(inp.value);
}

/* Reverse History Search (Ctrl+R) */
function getReverseSearchMatches(srv) {
  const hist = [...getHistory(srv?.id)].reverse();
  const q = (revSearch.query || '').trim().toLowerCase();
  if (!q) return hist.slice(0, 12);
  return hist.filter((c) => c.toLowerCase().includes(q)).slice(0, 12);
}

function updateReverseSearchMatchView() {
  const bar = document.getElementById('fm-term-rev-bar');
  if (!bar || !revSearch.open) return;
  const srv = bridge.getActiveServer();
  const matches = getReverseSearchMatches(srv);
  if (revSearch.matchIdx >= matches.length) revSearch.matchIdx = 0;
  const activeCmd = matches[revSearch.matchIdx] || '';
  const matchEl = bar.querySelector('.fm-rev-match');
  const countEl = bar.querySelector('.fm-rev-count');
  if (matchEl) {
    matchEl.title = activeCmd;
    matchEl.innerHTML = activeCmd
      ? highlightEscapedText(maskText(activeCmd), revSearch.query)
      : '<span class="fm-term-muted">无匹配</span>';
  }
  if (countEl) {
    countEl.textContent = matches.length ? `${revSearch.matchIdx + 1}/${matches.length}` : '0';
  }
}

function renderReverseSearchBar() {
  const bar = document.getElementById('fm-term-rev-bar');
  if (!bar) return;
  if (!revSearch.open) {
    bar.classList.add('hidden');
    bar.innerHTML = '';
    return;
  }
  bar.classList.remove('hidden');
  let revIn = document.getElementById('fm-rev-input');
  if (!revIn) {
    bar.innerHTML = `
      <span class="fm-rev-lbl">(reverse-i-search)</span>
      <input id="fm-rev-input" class="fm-rev-input mono" type="text" value="${esc(revSearch.query)}" placeholder="输入关键词搜索历史命令…" autocomplete="off" />
      <span class="fm-rev-match mono"></span>
      <span class="fm-term-muted fm-rev-count"></span>
      <button type="button" class="fm-term-mini" data-action="fm-term-rev-close">Esc</button>`;
    revIn = document.getElementById('fm-rev-input');
    if (revIn) {
      revIn.addEventListener('input', (ev) => {
        revSearch.query = ev.target.value;
        revSearch.matchIdx = 0;
        updateReverseSearchMatchView();
      });
      revIn.addEventListener('keydown', (ev) => {
        const mList = getReverseSearchMatches(bridge.getActiveServer());
        if (ev.key === 'Escape' || (ev.ctrlKey && ev.key.toLowerCase() === 'c')) {
          ev.preventDefault();
          ev.stopPropagation();
          closeReverseSearch(true);
        } else if ((ev.ctrlKey && ev.key.toLowerCase() === 'r') || ev.key === 'ArrowUp') {
          ev.preventDefault();
          if (mList.length) {
            revSearch.matchIdx = (revSearch.matchIdx + 1) % mList.length;
            updateReverseSearchMatchView();
          }
        } else if (ev.key === 'ArrowDown') {
          ev.preventDefault();
          if (mList.length) {
            revSearch.matchIdx = (revSearch.matchIdx - 1 + mList.length) % mList.length;
            updateReverseSearchMatchView();
          }
        } else if (ev.key === 'Tab' || ev.key === 'ArrowRight') {
          ev.preventDefault();
          const picked = mList[revSearch.matchIdx];
          closeReverseSearch(false);
          if (picked) fillCommandIntoTerminal(picked, true);
        } else if (ev.key === 'Enter') {
          ev.preventDefault();
          const picked = mList[revSearch.matchIdx];
          closeReverseSearch(false);
          if (picked) executeTerminalCommand(picked);
        }
      });
      revIn.focus();
      revIn.setSelectionRange(revIn.value.length, revIn.value.length);
    }
  } else if (revIn.value !== revSearch.query) {
    revIn.value = revSearch.query;
  }
  updateReverseSearchMatchView();
}

export function openReverseSearch() {
  closeAutocompletePopup();
  revSearch.open = true;
  revSearch.query = '';
  revSearch.matchIdx = 0;
  renderReverseSearchBar();
}

export function closeReverseSearch(focusMain = true) {
  revSearch.open = false;
  revSearch.query = '';
  revSearch.matchIdx = 0;
  renderReverseSearchBar();
  if (focusMain) document.getElementById('fm-term-input')?.focus();
}

/* =========================================================================
 * Shared Interactive Command Help Catalog Renderer (Drawer + Modal)
 * ========================================================================= */
function renderSingleHelpCard(def, srv, ctx, mode, expandAll, expandedName) {
  const perm = getCommandPermissionState(def, srv, state.securitySettings);
  const isExpanded = Boolean(expandAll || expandedName === def.name);
  const fillCmd = def.needsTarget && def.template.endsWith(' ')
    ? `${def.template}${def.needsTarget === 'file' ? quoteTerminalArg(ctx.fileName) : quoteTerminalArg(ctx.targetName)}`
    : def.template;
  const flags = def.flags || [];
  const examples = def.examples || [];
  const firstEx = examples[0] ? resolveExampleCommand(examples[0].cmd, ctx) : '';
  const canRunQuick = Boolean(def.quickRun && (perm.allowed || def.permission === 'local'));

  return `
    <div class="fm-help-card ${isExpanded ? 'expanded' : ''} ${!perm.allowed && def.permission !== 'local' ? 'locked' : ''}">
      <div class="fm-help-card-top">
        <div class="fm-help-cmd-title">
          <code class="fm-help-name">${esc(def.name)}</code>
          ${(def.aliases || []).slice(0, 3).map((al) => `<span class="fm-help-alias mono" title="别名">${esc(al)}</span>`).join('')}
        </div>
        <span class="inline-badge ${perm.allowed ? perm.tone : 'warn'}" title="${esc(perm.reason || perm.label)}">${esc(perm.label)}</span>
      </div>
      <div class="fm-help-syntax mono">${esc(def.syntax)}</div>
      <div class="fm-help-summary">${esc(def.summary)}</div>
      ${!isExpanded && firstEx ? `
        <div class="fm-help-quick-ex">
          <span class="fm-help-quick-lbl">常用</span>
          <code class="mono">${esc(firstEx)}</code>
          ${flags.length ? `<span class="fm-help-flag-cnt">${flags.length} 个参数</span>` : ''}
        </div>` : ''}
      <div class="fm-help-acts">
        <button type="button" class="btn btn-soft btn-xs" data-action="fm-help-fill" data-cmd="${esc(def.template)}" title="将命令模板填入终端输入框">${mode === 'modal' ? '填入终端' : '填入'}</button>
        ${def.quickRun ? `<button type="button" class="btn btn-soft btn-xs" data-action="fm-help-run" data-cmd="${esc(def.quickRun)}" ${!canRunQuick ? 'disabled' : ''}>执行</button>` : ''}
        <button type="button" class="btn btn-ghost btn-xs" data-action="fm-help-toggle-detail" data-cmd="${esc(def.name)}">${isExpanded ? '收起' : (flags.length ? '参数与示例' : '示例与说明')}</button>
        <button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(fillCmd)}" data-label="已复制命令">复制</button>
      </div>
      ${isExpanded ? `
        <div class="fm-help-detail">
          <p>${formatInlineCode(def.details)}</p>
          ${!perm.allowed && perm.reason ? `<div class="fm-help-warn">⚠ ${esc(perm.reason)}</div>` : ''}
          ${flags.length ? `
            <div class="fm-help-subsec">
              <div class="fm-help-sublbl">常用参数</div>
              <div class="fm-help-flags">
                ${flags.map((fl) => `
                  <div class="fm-help-flag-row">
                    <code class="mono">${esc(fl.flag)}</code>
                    <span>${esc(fl.desc)}</span>
                  </div>`).join('')}
              </div>
            </div>` : ''}
          ${examples.length ? `
            <div class="fm-help-subsec">
              <div class="fm-help-sublbl">实战示例</div>
              <div class="fm-help-ex-list">
                ${examples.map((ex) => {
                  const resolved = resolveExampleCommand(ex.cmd, ctx);
                  const exRunnable = Boolean(ex.runnable && (perm.allowed || def.permission === 'local'));
                  return `
                    <div class="fm-help-ex-item">
                      <div class="fm-help-ex-top">
                        <code class="mono">${esc(resolved)}</code>
                        <div class="fm-help-ex-btns">
                          <button type="button" class="btn btn-ghost btn-xs" data-action="fm-help-fill" data-cmd="${esc(resolved)}">填入</button>
                          ${exRunnable ? `<button type="button" class="btn btn-soft btn-xs" data-action="fm-help-run" data-cmd="${esc(resolved)}">执行</button>` : ''}
                          <button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(resolved)}" data-label="已复制示例命令">复制</button>
                        </div>
                      </div>
                      <div class="muted">${esc(ex.desc)}</div>
                    </div>`;
                }).join('')}
              </div>
            </div>` : ''}
        </div>` : ''}
    </div>`;
}

function renderHelpCheatsheetHtml(mode) {
  const synItems = FILE_TERMINAL_CHEATSHEET.syntax.slice(0, mode === 'modal' ? 5 : 3);
  const keyItems = FILE_TERMINAL_CHEATSHEET.shortcuts.slice(0, mode === 'modal' ? 8 : 5);
  return `
    <div class="fm-help-cheat">
      <div class="fm-help-cheat-row">
        <span class="fm-help-cheat-lbl">组合与管道</span>
        <div class="fm-help-cheat-pills">
          ${synItems.map((s) => `<span class="fm-help-cheat-pill" title="${esc(s.desc)}"><code class="mono">${esc(s.token)}</code><small>${esc(s.desc.split('（')[0])}</small></span>`).join('')}
        </div>
      </div>
      <div class="fm-help-cheat-row">
        <span class="fm-help-cheat-lbl">快捷操作</span>
        <div class="fm-help-cheat-pills">
          ${keyItems.map((k) => `<span class="fm-help-cheat-pill"><kbd>${esc(k.key)}</kbd><small>${esc(k.desc)}</small></span>`).join('')}
        </div>
      </div>
    </div>`;
}

export function renderCommandHelpCatalog(targetId, srv, mode = 'drawer') {
  const host = document.getElementById(targetId);
  if (!host) return;
  const cat = state.filesTermHelpCat || 'all';
  const q = (state.filesTermHelpQuery || '').trim();
  const availOnly = Boolean(state.filesTermHelpAvailOnly);
  const expandAll = Boolean(state.filesTermHelpExpandAll);
  const ctx = getExampleContext();
  const expandedName = state.filesTermSelectedHelpCmd;

  const catsHtml = FILE_TERMINAL_CATEGORIES.map((c) => {
    const count = c.key === 'all'
      ? FILE_TERMINAL_COMMANDS.length
      : c.key === 'recipes'
        ? FILE_TERMINAL_RECIPES.length
        : FILE_TERMINAL_COMMANDS.filter((x) => x.category === c.key).length;
    return `<button type="button" class="fm-help-cat ${cat === c.key ? 'active' : ''}" data-action="fm-help-cat" data-cat="${c.key}" title="${esc(c.desc || '')}">${esc(c.label)}<span>${count}</span></button>`;
  }).join('');

  const cheatHtml = !q && (cat === 'all' || cat === 'recipes') ? renderHelpCheatsheetHtml(mode) : '';

  if (cat === 'recipes') {
    const recipes = filterTerminalRecipes(q);
    const bodyHtml = recipes.length
      ? `<div class="fm-help-recipe-list">
          ${recipes.map((r) => `
            <div class="fm-help-recipe-card">
              <div class="fm-help-recipe-head">
                <strong>${esc(r.title)}</strong>
                <span class="fm-help-flag-cnt">${(r.steps || []).length} 步</span>
              </div>
              <div class="fm-help-recipe-desc">${esc(r.desc)}</div>
              <div class="fm-help-ex-list">
                ${(r.steps || []).map((st) => {
                  const resolved = resolveExampleCommand(st.cmd, ctx);
                  return `
                    <div class="fm-help-ex-item">
                      <div class="fm-help-recipe-step-lbl">${esc(st.label)}</div>
                      <div class="fm-help-ex-top">
                        <code class="mono">${esc(resolved)}</code>
                        <div class="fm-help-ex-btns">
                          <button type="button" class="btn btn-ghost btn-xs" data-action="fm-help-fill" data-cmd="${esc(resolved)}">填入</button>
                          ${st.runnable ? `<button type="button" class="btn btn-soft btn-xs" data-action="fm-help-run" data-cmd="${esc(resolved)}">执行</button>` : ''}
                          <button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(resolved)}" data-label="已复制命令">复制</button>
                        </div>
                      </div>
                    </div>`;
                }).join('')}
              </div>
            </div>`).join('')}
        </div>`
      : '<div class="zero-box" style="padding:28px 14px">未找到匹配的实战场景，试试搜索「磁盘」「Java」「Nginx」「Docker」「安全」或清空搜索框。</div>';

    host.innerHTML = `
      <div class="fm-help-cats">${catsHtml}</div>
      <div class="fm-help-meta-bar">
        <span class="muted">共 <strong>${recipes.length}</strong> 组高频运维场景模板 · 按顺序点击执行或填入</span>
      </div>
      ${cheatHtml}
      ${bodyHtml}`;
    return;
  }

  let filtered = filterTerminalCommands(cat, q);
  if (availOnly) {
    filtered = filtered.filter((def) => {
      const p = getCommandPermissionState(def, srv, state.securitySettings);
      return p.allowed || def.permission === 'local';
    });
  }

  let listHtml = '';
  if (!filtered.length) {
    listHtml = '<div class="zero-box" style="padding:28px 14px">未找到匹配的命令，试试搜索「磁盘」「Java」「证书」「回滚」「权限」或关闭「仅看可用」。</div>';
  } else if (cat === 'all' && !q) {
    const groups = FILE_TERMINAL_CATEGORIES.filter((c) => c.key !== 'all' && c.key !== 'recipes');
    listHtml = groups.map((g) => {
      const items = filtered.filter((def) => def.category === g.key);
      if (!items.length) return '';
      return `
        <div class="fm-help-group">
          <div class="fm-help-group-head">
            <div class="fm-help-group-title">
              <strong>${esc(g.label)}</strong>
              <span class="fm-help-flag-cnt">${items.length}</span>
            </div>
            <span class="muted">${esc(g.desc || '')}</span>
          </div>
          <div class="fm-help-list">
            ${items.map((def) => renderSingleHelpCard(def, srv, ctx, mode, expandAll, expandedName)).join('')}
          </div>
        </div>`;
    }).join('');
  } else {
    const activeCatMeta = FILE_TERMINAL_CATEGORIES.find((c) => c.key === cat);
    const catBanner = activeCatMeta && cat !== 'all'
      ? `<div class="fm-help-group-head" style="margin-bottom:2px"><div class="fm-help-group-title"><strong>${esc(activeCatMeta.label)}</strong><span class="fm-help-flag-cnt">${filtered.length}</span></div><span class="muted">${esc(activeCatMeta.desc || '')}</span></div>`
      : '';
    listHtml = `${catBanner}<div class="fm-help-list">${filtered.map((def) => renderSingleHelpCard(def, srv, ctx, mode, expandAll, expandedName)).join('')}</div>`;
  }

  host.innerHTML = `
    <div class="fm-help-cats">${catsHtml}</div>
    <div class="fm-help-meta-bar">
      <span class="muted">显示 <strong>${filtered.length}</strong> / ${FILE_TERMINAL_COMMANDS.length} 条命令</span>
      <div class="tb-group" style="gap:4px">
        <button type="button" class="fm-help-pill-btn ${availOnly ? 'active' : ''}" data-action="fm-help-toggle-avail" title="仅显示当前服务器权限下可立即执行的命令">仅看可用</button>
        <button type="button" class="fm-help-pill-btn ${expandAll ? 'active' : ''}" data-action="fm-help-toggle-expand-all" title="展开或收起所有命令的参数与示例">${expandAll ? '收起全部' : '展开参数'}</button>
      </div>
    </div>
    ${cheatHtml}
    ${listHtml}`;
}

export function toggleCommandHelpAvailOnly() {
  state.filesTermHelpAvailOnly = !state.filesTermHelpAvailOnly;
  refreshCommandHelpUI();
}

export function toggleCommandHelpExpandAll() {
  state.filesTermHelpExpandAll = !state.filesTermHelpExpandAll;
  refreshCommandHelpUI();
}

export function refreshCommandHelpUI() {
  const srv = bridge.getActiveServer();
  if (document.getElementById('fm-help-drawer-body')) {
    renderCommandHelpCatalog('fm-help-drawer-body', srv, 'drawer');
  }
  if (isModalOpen('file-cmd-help-modal')) {
    const sub = document.getElementById('fch-sub');
    if (sub) {
      sub.textContent = srv
        ? `${displayName(srv)} · 当前目录 ${maskText(state.filesPath || '/')} · 点击「填入终端」或「执行」可直接操作`
        : '内置 SFTP 文件命令、服务器诊断与远端 Shell 交互手册';
    }
    renderCommandHelpCatalog('fm-help-modal-body', srv, 'modal');
  }
}

export function openCommandHelp(preferModal = false) {
  const srv = bridge.getActiveServer();
  const isTerminal = state.filesViewMode === 'terminal';
  if (isTerminal && !preferModal && window.innerWidth >= 1040) {
    state.filesTermHelpOpen = !state.filesTermHelpOpen;
    renderFileTerminalSurface(srv);
    return;
  }
  const searchEl = document.getElementById('fch-search-input');
  if (searchEl) searchEl.value = state.filesTermHelpQuery || '';
  openModal('file-cmd-help-modal');
  refreshCommandHelpUI();
  setTimeout(() => searchEl?.focus(), 30);
}

export function setCommandHelpCategory(cat) {
  state.filesTermHelpCat = cat || 'all';
  refreshCommandHelpUI();
}

export function setCommandHelpQuery(query) {
  state.filesTermHelpQuery = String(query ?? '');
  refreshCommandHelpUI();
}

export function toggleCommandHelpDetail(cmdName) {
  state.filesTermSelectedHelpCmd = state.filesTermSelectedHelpCmd === cmdName ? null : cmdName;
  refreshCommandHelpUI();
}

export function toggleTerminalFullscreen(force = null) {
  const next = force !== null ? Boolean(force) : !state.filesTermFullscreen;
  state.filesTermFullscreen = next;
  const srv = bridge.getActiveServer();
  if (state.filesViewMode === 'terminal' && srv) {
    renderFileTerminalSurface(srv);
    setTimeout(() => document.getElementById('fm-term-input')?.focus(), 20);
  }
}

export function toggleTerminalSidebar() {
  state.filesTermSidebarOpen = !state.filesTermSidebarOpen;
  const view = document.getElementById('view-files');
  if (view) view.classList.toggle('fm-term-side-open', Boolean(state.filesTermSidebarOpen));
  const btn = document.getElementById('fm-term-side-btn');
  if (btn) btn.classList.toggle('active', Boolean(state.filesTermSidebarOpen));
}

export function changeTerminalFontSize(delta) {
  const next = Math.max(11, Math.min(18, (Number(state.filesTermFontSize) || 13) + Number(delta || 0)));
  state.filesTermFontSize = next;
  setPref(PREF_KEYS.FM_TERM_FONT, next);
  const scroll = document.getElementById('fm-term-scroll');
  const inp = document.getElementById('fm-term-input');
  const ghost = document.getElementById('fm-term-ghost');
  if (scroll) scroll.style.fontSize = `${next}px`;
  if (inp) inp.style.fontSize = `${next}px`;
  if (ghost) ghost.style.fontSize = `${next}px`;
  toast(`终端字号：${next}px`, 'ok');
}

export function toggleTerminalSearch(force = null) {
  const next = force !== null ? Boolean(force) : !state.filesTermSearchOpen;
  state.filesTermSearchOpen = next;
  if (!next) state.filesTermSearchQuery = '';
  const srv = bridge.getActiveServer();
  if (state.filesViewMode === 'terminal' && srv) {
    renderFileTerminalSurface(srv);
    if (next) {
      setTimeout(() => document.getElementById('fm-term-search-in')?.focus(), 20);
    } else {
      setTimeout(() => document.getElementById('fm-term-input')?.focus(), 20);
    }
  }
}

export function fillCommandIntoTerminal(cmd, focusInput = true) {
  if (isModalOpen('file-cmd-help-modal')) closeModal('file-cmd-help-modal');
  state.filesTermDraft = String(cmd || '');
  closeAutocompletePopup();
  if (state.filesViewMode !== 'terminal') {
    bridge.setViewMode('terminal');
  }
  const inp = document.getElementById('fm-term-input');
  if (inp) {
    inp.value = state.filesTermDraft;
    updateInlineHintBar(state.filesTermDraft);
    updateGhostOverlay(state.filesTermDraft);
    if (focusInput) {
      inp.focus();
      inp.setSelectionRange(inp.value.length, inp.value.length);
    }
  }
}

export async function runCommandInTerminalFromHelp(cmd) {
  if (isModalOpen('file-cmd-help-modal')) closeModal('file-cmd-help-modal');
  if (state.filesViewMode !== 'terminal') {
    bridge.setViewMode('terminal');
  }
  await executeTerminalCommand(cmd);
}

/* =========================================================================
 * Live Contextual Hint Strip
 * ========================================================================= */
export function updateInlineHintBar(inputValue = '') {
  const bar = document.getElementById('fm-term-hint');
  if (!bar) return;
  const srv = bridge.getActiveServer();
  const text = String(inputValue ?? '');

  const hint = getInlineCommandHint(text);
  if (hint?.def) {
    const def = hint.def;
    const perm = getCommandPermissionState(def, srv, state.securitySettings);
    const ctx = getExampleContext();
    const firstEx = def.examples?.[0] ? resolveExampleCommand(def.examples[0].cmd, ctx) : '';
    const matchChips = (hint.matches || []).length > 1
      ? `<div class="fm-term-hint-chips">${hint.matches.map((m) => `<button type="button" class="fm-term-chip" data-action="fm-term-fill" data-cmd="${esc(m.template)}">${esc(m.name)}</button>`).join('')}</div>`
      : firstEx
        ? `<button type="button" class="fm-term-chip" data-action="fm-term-fill" data-cmd="${esc(firstEx)}" title="点击填入示例">示例: ${esc(firstEx)}</button>`
        : '';
    bar.innerHTML = `
      <span class="fm-term-cap ${perm.allowed ? perm.tone : 'off'}">${esc(perm.label)}</span>
      <code class="fm-term-hint-syn">${esc(def.syntax)}</code>
      <span class="fm-term-hint-desc">${esc(def.summary)}</span>
      ${matchChips}
      <button type="button" class="fm-term-mini" data-action="fm-term-help-cmd" data-cmd="${esc(def.name)}">详情</button>`;
    return;
  }

  bar.innerHTML = `
    <span class="fm-term-hint-lbl">提示：</span>
    <span class="fm-term-muted"><kbd>Tab</kbd> 补全命令/多级路径 · <kbd>→</kbd> 采纳历史建议 · <kbd>Ctrl+R</kbd> 搜索历史 · 支持 <code>&&</code> 连写与 <code>| grep / head / tail / wc</code> 管道</span>`;
}

/* =========================================================================
 * Main Terminal Surface Renderer (Spacious + Fullscreen Capable!)
 * ========================================================================= */
export function renderFileTerminalSurface(srv) {
  const mainEl = document.getElementById('files-main-surface');
  if (!mainEl || !srv) return;

  const pr = promptPrefix(srv);
  const helpOpen = Boolean(state.filesTermHelpOpen);
  const full = Boolean(state.filesTermFullscreen);
  const sideOpen = Boolean(state.filesTermSidebarOpen);
  const running = Boolean(state.filesTermRunning);
  const fs = Math.max(11, Math.min(18, Number(state.filesTermFontSize) || 13));
  const searchOpen = Boolean(state.filesTermSearchOpen);

  mainEl.innerHTML = `
    <div class="fm-term-shell ${helpOpen ? 'help-open' : ''} ${full ? 'is-fullscreen' : ''}">
      <div class="fm-term-main">
        <div class="fm-term-bar">
          <div class="fm-term-bar-left">
            ${!full ? `<button type="button" class="fm-term-bar-btn ${sideOpen ? 'active' : ''}" id="fm-term-side-btn" data-action="fm-term-toggle-sidebar" title="展开/收起左侧目录树">目录树</button>` : ''}
            <button type="button" class="fm-term-bar-btn" data-action="fm-up" title="上一级目录" ${!state.filesParent ? 'disabled' : ''}>↑</button>
            <span class="fm-term-dot"></span>
            <span class="mono fm-term-id" title="${esc(maskedEndpoint(srv.ssh))}">${esc(pr.hostLabel)}</span>
            <div class="fm-tcrumbs mono" id="fm-term-crumbs">${renderTermBreadcrumbsHtml(state.filesPath, srv.os)}</div>
          </div>

          <div class="fm-term-bar-right">
            <span class="fm-term-caps">${buildCapabilityBadgesHtml(srv)}</span>
            <button type="button" class="fm-term-bar-btn ${searchOpen ? 'active' : ''}" data-action="fm-term-toggle-search" title="在终端输出中搜索 (⌘F / Ctrl+F)">查找</button>
            <button type="button" class="fm-term-bar-btn" data-action="fm-term-font" data-delta="-1" title="缩小终端字号">A-</button>
            <button type="button" class="fm-term-bar-btn" data-action="fm-term-font" data-delta="1" title="放大终端字号">A+</button>
            <button type="button" class="fm-term-bar-btn" data-action="fm-term-copy-all" title="复制全部输出">复制</button>
            <button type="button" class="fm-term-bar-btn" data-action="fm-term-clear" title="清屏 (Ctrl+L)">清屏</button>
            <button type="button" class="fm-term-bar-btn ${helpOpen ? 'active' : ''}" data-action="fm-open-help" title="命令帮助手册 (F1)">命令帮助</button>
            <button type="button" class="fm-term-bar-btn ${full ? 'active' : ''}" data-action="fm-term-fullscreen" title="${full ? '退出全屏 (Esc)' : '全屏放大终端 (Ctrl+Shift+F)'}">${full ? '退出全屏' : '全屏'}</button>
            <div class="fm-term-mode-mini">
              <button type="button" class="fm-term-mode-b" data-action="fm-view-mode" data-mode="list">列表</button>
              <button type="button" class="fm-term-mode-b" data-action="fm-view-mode" data-mode="grid">图标</button>
              <button type="button" class="fm-term-mode-b active" data-action="fm-view-mode" data-mode="terminal">终端</button>
            </div>
          </div>
        </div>

        ${searchOpen ? `
          <div class="fm-term-search-bar">
            <input id="fm-term-search-in" class="fm-term-search-in mono" type="search" value="${esc(state.filesTermSearchQuery || '')}" placeholder="筛选并高亮终端历史输出…" autocomplete="off" />
            <button type="button" class="fm-term-mini" data-action="fm-term-toggle-search">关闭 (Esc)</button>
          </div>` : ''}

        <div id="fm-term-scroll" class="fm-term-scroll mono" style="font-size:${fs}px" tabindex="-1">
          ${renderBlocksHtml(srv)}
        </div>

        <div class="fm-term-bottom">
          <div id="fm-term-ac-popup" class="fm-ac-popup hidden" role="listbox"></div>
          <div id="fm-term-rev-bar" class="fm-rev-bar hidden"></div>
          <div id="fm-term-hint" class="fm-term-hint mono"></div>

          <form id="fm-term-form" class="fm-term-input-row" autocomplete="off">
            <label for="fm-term-input" class="fm-term-in-prompt mono">
              <span class="fm-term-p-host">${esc(pr.hostLabel)}</span>:<span class="fm-term-p-path">${esc(maskText(pr.path))}</span><span class="fm-term-p-sig">${esc(pr.sig || '$')}</span>
            </label>
            <div class="fm-term-input-stage">
              <div id="fm-term-ghost" class="fm-term-ghost mono" style="font-size:${fs}px" aria-hidden="true"></div>
              <input
                id="fm-term-input"
                class="fm-term-input mono"
                style="font-size:${fs}px"
                type="text"
                spellcheck="false"
                autocomplete="off"
                value="${esc(state.filesTermDraft || '')}"
                placeholder="${running ? '正在执行命令，请稍候…' : '输入命令（Tab 补全，↑↓ 历史，Ctrl+R 搜历史，help 帮助）'}"
                ${running ? 'disabled' : ''}
              />
            </div>
            <button type="submit" class="btn btn-primary btn-xs" ${running ? 'disabled' : ''}>${running ? '执行中…' : '执行'}</button>
          </form>
        </div>
      </div>

      ${helpOpen ? `
        <aside class="fm-help-drawer" aria-label="文件终端命令帮助">
          <div class="fm-help-drawer-head">
            <div class="fm-help-drawer-title">
              <span class="fm-ico script">${ICONS.terminal}</span>
              <strong>命令帮助手册</strong>
            </div>
            <div class="tb-group" style="gap:4px">
              <button type="button" class="btn btn-ghost btn-xs" data-action="fm-open-help-modal" title="在弹窗中全览">弹窗</button>
              <button type="button" class="ico-btn" style="width:22px;height:22px;font-size:11px" data-action="fm-open-help" title="收起命令帮助">✕</button>
            </div>
          </div>
          <div class="fm-help-search-row">
            <input id="fm-help-search" class="fm-help-search" type="search" value="${esc(state.filesTermHelpQuery || '')}" placeholder="搜索命令、别名或中文用途…" />
          </div>
          <div id="fm-help-drawer-body" class="fm-help-drawer-body"></div>
        </aside>` : ''}
    </div>`;

  updateInlineHintBar(state.filesTermDraft || '');
  updateGhostOverlay(state.filesTermDraft || '');
  if (acState.open) renderAutocompletePopup();
  if (revSearch.open) renderReverseSearchBar();
  if (helpOpen) renderCommandHelpCatalog('fm-help-drawer-body', srv, 'drawer');

  const scrollEl = document.getElementById('fm-term-scroll');
  if (scrollEl) scrollEl.scrollTop = scrollEl.scrollHeight;
  bindRenderedTerminalEvents();
}

function rerenderTerminalOutputOnly(srv, focusInput = true) {
  if (state.filesViewMode !== 'terminal' || !srv) return;
  const scrollEl = document.getElementById('fm-term-scroll');
  if (!scrollEl) {
    renderFileTerminalSurface(srv);
    return;
  }
  scrollEl.innerHTML = renderBlocksHtml(srv);
  scrollEl.scrollTop = scrollEl.scrollHeight;

  const pr = promptPrefix(srv);
  const pathSpan = document.querySelector('#fm-term-form .fm-term-p-path');
  if (pathSpan) pathSpan.textContent = maskText(pr.path);
  const sigSpan = document.querySelector('#fm-term-form .fm-term-p-sig');
  if (sigSpan) sigSpan.textContent = pr.sig || '$';
  const crumbsEl = document.getElementById('fm-term-crumbs');
  if (crumbsEl) crumbsEl.innerHTML = renderTermBreadcrumbsHtml(state.filesPath, srv.os);
  const upBtn = document.querySelector('.fm-term-bar [data-action="fm-up"]');
  if (upBtn) upBtn.disabled = !state.filesParent;
  const capsEl = document.querySelector('.fm-term-bar .fm-term-caps');
  if (capsEl) capsEl.innerHTML = buildCapabilityBadgesHtml(srv);

  const inp = document.getElementById('fm-term-input');
  const btn = document.querySelector('#fm-term-form button[type="submit"]');
  if (inp) {
    inp.disabled = Boolean(state.filesTermRunning);
    inp.placeholder = state.filesTermRunning
      ? '正在执行命令，请稍候…'
      : '输入命令（Tab 补全，↑↓ 历史，Ctrl+R 搜历史，help 帮助）';
    if (focusInput && !state.filesTermRunning && !document.querySelector('.modal-wrap:not(.hidden)')) {
      inp.focus();
    }
  }
  if (btn) {
    btn.disabled = Boolean(state.filesTermRunning);
    btn.textContent = state.filesTermRunning ? '执行中…' : '执行';
  }
  updateInlineHintBar(inp?.value || '');
  updateGhostOverlay(inp?.value || '');
}

function bindRenderedTerminalEvents() {
  const form = document.getElementById('fm-term-form');
  const inp = document.getElementById('fm-term-input');
  const scrollEl = document.getElementById('fm-term-scroll');
  const helpSearch = document.getElementById('fm-help-search');
  const termSearch = document.getElementById('fm-term-search-in');

  if (form) {
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      if (acState.open && acState.activeIdx >= 0 && acState.items[acState.activeIdx]) {
        const picked = acState.items[acState.activeIdx];
        if (inp && inp.value !== picked.insert) {
          applyAutocompleteIndex(acState.activeIdx, { closeAfter: true });
          return;
        }
        closeAutocompletePopup();
      }
      const raw = inp?.value || '';
      if (!raw.trim()) return;
      state.filesTermDraft = '';
      if (inp) inp.value = '';
      closeAutocompletePopup();
      updateGhostOverlay('');
      executeTerminalCommand(raw);
    });
  }

  if (inp) {
    inp.addEventListener('input', (ev) => {
      state.filesTermDraft = ev.target.value;
      closeAutocompletePopup();
      updateInlineHintBar(ev.target.value);
      updateGhostOverlay(ev.target.value);
    });

    inp.addEventListener('keydown', (ev) => {
      const srv = bridge.getActiveServer();
      if (!srv) return;

      if (ev.key === 'Tab') {
        ev.preventDefault();
        triggerTabCompletion(ev.shiftKey);
        return;
      }

      // Accept Fish-style ghost suggestion with ArrowRight at end of input
      if (ev.key === 'ArrowRight' && !acState.open && inp.selectionStart === inp.value.length && inp.selectionEnd === inp.value.length) {
        const ghost = computeGhostSuggestion(inp.value, getHistory(srv.id), state.filesEntries || [], state.filesPath || '/');
        if (ghost && ghost.length > inp.value.length) {
          ev.preventDefault();
          inp.value = ghost;
          state.filesTermDraft = ghost;
          inp.setSelectionRange(ghost.length, ghost.length);
          updateInlineHintBar(ghost);
          updateGhostOverlay(ghost);
          return;
        }
      }

      // Navigate Autocomplete Popup with ArrowUp / ArrowDown
      if (acState.open && (ev.key === 'ArrowUp' || ev.key === 'ArrowDown')) {
        ev.preventDefault();
        const len = acState.items.length;
        if (!len) return;
        const nextIdx = acState.activeIdx < 0
          ? (ev.key === 'ArrowDown' ? 0 : len - 1)
          : (ev.key === 'ArrowDown'
            ? (acState.activeIdx + 1) % len
            : (acState.activeIdx - 1 + len) % len);
        applyAutocompleteIndex(nextIdx, { closeAfter: false });
        return;
      }

      if (ev.key === 'ArrowUp' || ev.key === 'ArrowDown') {
        const hist = getHistory(srv.id);
        if (!hist.length) return;
        ev.preventDefault();
        let cur = state.filesTermHistCursor[srv.id];
        if (cur === undefined || cur > hist.length) cur = hist.length;
        cur = ev.key === 'ArrowUp' ? Math.max(0, cur - 1) : Math.min(hist.length, cur + 1);
        state.filesTermHistCursor[srv.id] = cur;
        inp.value = cur < hist.length ? hist[cur] : '';
        state.filesTermDraft = inp.value;
        closeAutocompletePopup();
        updateInlineHintBar(inp.value);
        updateGhostOverlay(inp.value);
        inp.setSelectionRange(inp.value.length, inp.value.length);
        return;
      }

      // Bash/Zsh shortcuts: Ctrl+R, Ctrl+L, Ctrl+U, Ctrl+W, Ctrl+C, Cmd/Ctrl+F
      if (ev.ctrlKey && !ev.metaKey && ev.key.toLowerCase() === 'r') {
        ev.preventDefault();
        openReverseSearch();
        return;
      }
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'f') {
        ev.preventDefault();
        ev.stopPropagation();
        if (ev.shiftKey) {
          toggleTerminalFullscreen();
        } else {
          toggleTerminalSearch(true);
        }
        return;
      }
      if (ev.ctrlKey && !ev.metaKey && ev.key.toLowerCase() === 'l') {
        ev.preventDefault();
        clearTerminalOutput();
        return;
      }
      if (ev.ctrlKey && !ev.metaKey && ev.key.toLowerCase() === 'u') {
        ev.preventDefault();
        const pos = inp.selectionStart ?? inp.value.length;
        inp.value = inp.value.slice(pos);
        state.filesTermDraft = inp.value;
        inp.setSelectionRange(0, 0);
        closeAutocompletePopup();
        updateInlineHintBar(inp.value);
        updateGhostOverlay(inp.value);
        return;
      }
      if (ev.ctrlKey && !ev.metaKey && ev.key.toLowerCase() === 'w') {
        ev.preventDefault();
        const pos = inp.selectionStart ?? inp.value.length;
        const before = inp.value.slice(0, pos).replace(/\s+$/, '');
        const cut = before.lastIndexOf(' ');
        const nextBefore = cut < 0 ? '' : before.slice(0, cut + 1);
        inp.value = nextBefore + inp.value.slice(pos);
        state.filesTermDraft = inp.value;
        inp.setSelectionRange(nextBefore.length, nextBefore.length);
        closeAutocompletePopup();
        updateInlineHintBar(inp.value);
        updateGhostOverlay(inp.value);
        return;
      }
      if (ev.ctrlKey && !ev.metaKey && ev.key.toLowerCase() === 'c') {
        ev.preventDefault();
        if (acState.open) {
          closeAutocompletePopup();
          return;
        }
        if (inp.value) {
          pushBlock(srv.id, {
            kind: 'notice',
            promptPath: state.filesPath,
            command: `${inp.value}^C`,
            status: 'info',
            data: { text: '已中断当前输入行' },
          });
          inp.value = '';
          state.filesTermDraft = '';
          updateGhostOverlay('');
          rerenderTerminalOutputOnly(srv, true);
        }
        return;
      }
      if (ev.key === 'Escape') {
        if (acState.open) {
          ev.preventDefault();
          closeAutocompletePopup();
          updateGhostOverlay(inp.value);
        } else if (state.filesTermSearchOpen) {
          ev.preventDefault();
          toggleTerminalSearch(false);
        } else if (state.filesTermFullscreen) {
          ev.preventDefault();
          toggleTerminalFullscreen(false);
        }
      }
    });
  }

  if (scrollEl) {
    scrollEl.addEventListener('click', (ev) => {
      if (ev.target.closest('button, a, input, code')) return;
      const sel = window.getSelection?.();
      if (sel && sel.toString().length > 0) return;
      document.getElementById('fm-term-input')?.focus();
    });
  }

  if (helpSearch) {
    helpSearch.addEventListener('input', (ev) => {
      state.filesTermHelpQuery = ev.target.value;
      renderCommandHelpCatalog('fm-help-drawer-body', bridge.getActiveServer(), 'drawer');
    });
  }

  if (termSearch) {
    termSearch.addEventListener('input', (ev) => {
      state.filesTermSearchQuery = ev.target.value;
      if (termSearchTimer) clearTimeout(termSearchTimer);
      termSearchTimer = setTimeout(() => {
        termSearchTimer = null;
        const srv = bridge.getActiveServer();
        const scroll = document.getElementById('fm-term-scroll');
        if (srv && scroll) scroll.innerHTML = renderBlocksHtml(srv);
      }, 140);
    });
    termSearch.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        toggleTerminalSearch(false);
      }
    });
  }
}

export function clearTerminalOutput() {
  const srv = bridge.getActiveServer();
  if (!srv) return;
  state.filesTermBuffers[srv.id] = [];
  rerenderTerminalOutputOnly(srv, true);
}

export function copyTerminalBlockOutput(blockId) {
  const srv = bridge.getActiveServer();
  if (!srv) return;
  const hit = getBuffer(srv.id).find((b) => String(b.id) === String(blockId));
  if (!hit) return;
  const txt = maskText(extractBlockPlainText(hit));
  if (!txt) { toast('该条记录无文本输出'); return; }
  copyText(txt, isPrivacyModeEnabled() ? '已复制脱敏输出' : '已复制输出');
}

export function copyAllTerminalOutput() {
  const srv = bridge.getActiveServer();
  if (!srv) return;
  const buf = getBuffer(srv.id);
  if (!buf.length) {
    toast('当前终端暂无输出可复制');
    return;
  }
  const lines = [];
  for (const b of buf) {
    if (b.command) lines.push(`$ ${maskText(b.command)}`);
    const out = extractBlockPlainText(b);
    if (out) lines.push(maskText(out));
  }
  copyText(lines.join('\n'), isPrivacyModeEnabled() ? '已复制脱敏终端输出' : '已复制终端输出');
}

function syncTerminalChromeOnly(srv) {
  if (state.filesViewMode !== 'terminal' || !srv) return;
  const pr = promptPrefix(srv);
  const pathSpan = document.querySelector('#fm-term-form .fm-term-p-path');
  if (pathSpan) pathSpan.textContent = maskText(pr.path);
  const sigSpan = document.querySelector('#fm-term-form .fm-term-p-sig');
  if (sigSpan) sigSpan.textContent = pr.sig || '$';
  const crumbsEl = document.getElementById('fm-term-crumbs');
  if (crumbsEl) crumbsEl.innerHTML = renderTermBreadcrumbsHtml(state.filesPath, srv.os);
  const upBtn = document.querySelector('.fm-term-bar [data-action="fm-up"]');
  if (upBtn) upBtn.disabled = !state.filesParent;
  const capsEl = document.querySelector('.fm-term-bar .fm-term-caps');
  if (capsEl) capsEl.innerHTML = buildCapabilityBadgesHtml(srv);
}

export function notifyTerminalDirSync(srv) {
  if (!srv || state.filesViewMode !== 'terminal') return;
  cacheTermDirEntries(srv.id, state.filesPath, state.filesEntries || []);
  if (!document.getElementById('fm-term-scroll')) {
    renderFileTerminalSurface(srv);
    return;
  }
  syncTerminalChromeOnly(srv);
}

/* =========================================================================
 * Built-in File Commands + Server Diagnostics + Audited Remote Shell Engine
 * ========================================================================= */
function parseLinesFlag(args, defaultLines) {
  let lines = defaultLines;
  let follow = false;
  const positional = [];
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '-f' || a === '--follow') {
      follow = true;
    } else if (a === '-n' && i + 1 < args.length) {
      const n = Number(args[i + 1]);
      if (Number.isFinite(n) && n > 0) lines = Math.floor(n);
      i += 1;
    } else if (/^-\d+$/.test(a)) {
      lines = Math.max(1, Number(a.slice(1)));
    } else if (/^-n\d+$/.test(a)) {
      lines = Math.max(1, Number(a.slice(2)));
    } else {
      positional.push(a);
    }
  }
  return { lines, follow, positional };
}

function finalizeTextWithPipes(rawText, pipes, extra = {}) {
  if (!pipes?.length) {
    return {
      kind: 'text',
      status: extra.status || 'ok',
      meta: extra.meta || '',
      data: {
        stdout: rawText,
        stderr: extra.stderr || '',
        note: extra.note || '',
      },
      actions: extra.actions || [],
    };
  }
  const piped = applyPipeStages(rawText, pipes);
  if (piped.error) {
    return { kind: 'error', status: 'warn', data: { message: piped.error } };
  }
  const lineCnt = piped.text ? piped.text.split('\n').length : 0;
  return {
    kind: 'text',
    status: extra.status || 'ok',
    meta: `${extra.meta ? `${extra.meta} · ` : ''}管道后 ${lineCnt} 行`,
    data: {
      stdout: piped.text || '(管道过滤无匹配行)',
      stderr: extra.stderr || '',
      highlight: piped.highlight || '',
      note: extra.note || '',
    },
    actions: extra.actions || [],
  };
}

export async function executeTerminalCommand(rawInput) {
  const srv = bridge.getActiveServer();
  if (!srv) {
    toast('请先选择一台运维主机', 'err');
    return;
  }
  const trimmed = String(rawInput || '').trim();
  if (!trimmed) return;
  if (state.filesTermRunning) {
    toast('上一条命令正在执行，请稍候', 'warn');
    return;
  }

  recordHistory(srv.id, trimmed);
  const chain = splitCommandChain(trimmed);
  if (!chain.length) return;

  for (let idx = 0; idx < chain.length; idx += 1) {
    const item = chain[idx];
    const ok = await executeSingleTerminalSegment(srv, item.segment);
    if (!ok && idx + 1 < chain.length && chain[idx + 1].op === '&&') {
      break;
    }
  }
}

async function executeSingleTerminalSegment(srv, segmentRaw) {
  const trimmed = String(segmentRaw || '').trim();
  if (!trimmed) return true;
  const parsed = parseTerminalCommandLine(trimmed);
  if (parsed.kind === 'empty') return true;

  const startPath = state.filesPath || '/';
  const sessionGen = getSessionGen();
  const homePath = srv.default_path || srv.capabilities?.allowed_paths?.[0] || '.';

  if (parsed.kind === 'error') {
    pushBlock(srv.id, {
      kind: 'error',
      promptPath: startPath,
      command: trimmed,
      status: 'err',
      data: { message: parsed.error },
    });
    rerenderTerminalOutputOnly(srv, true);
    return false;
  }

  const pipes = parsed.pipes || [];

  // Instant local commands
  if (parsed.kind === 'builtin') {
    if (parsed.command === 'clear') {
      clearTerminalOutput();
      return true;
    }
    if (parsed.command === 'pwd') {
      if (pipes.length) {
        pushBlock(srv.id, Object.assign({ promptPath: startPath, command: trimmed }, finalizeTextWithPipes(startPath, pipes)));
      } else {
        pushBlock(srv.id, {
          kind: 'kv',
          promptPath: startPath,
          command: trimmed,
          status: 'ok',
          data: { rows: [{ k: '当前目录', v: startPath, copy: startPath }] },
        });
      }
      rerenderTerminalOutputOnly(srv, true);
      return true;
    }
    if (parsed.command === 'history') {
      const kw = (parsed.args[0] || '').toLowerCase();
      const hist = getHistory(srv.id)
        .map((cmd, idx) => ({ idx: idx + 1, cmd }))
        .filter((it) => !kw || it.cmd.toLowerCase().includes(kw));
      if (pipes.length) {
        const plain = hist.map((h) => `${h.idx}  ${h.cmd}`).join('\n');
        pushBlock(srv.id, Object.assign({ promptPath: startPath, command: trimmed }, finalizeTextWithPipes(plain, pipes)));
      } else {
        pushBlock(srv.id, {
          kind: 'history',
          promptPath: startPath,
          command: trimmed,
          status: 'ok',
          meta: `${hist.length} 条`,
          data: { items: hist, highlight: kw },
        });
      }
      rerenderTerminalOutputOnly(srv, true);
      return true;
    }
    if (parsed.command === 'help') {
      const target = parsed.args.join(' ').trim();
      if (target) {
        const lower = target.toLowerCase();
        const hit = findTerminalCommand(target);
        if (hit) {
          pushBlock(srv.id, {
            kind: 'help_cmd',
            promptPath: startPath,
            command: trimmed,
            status: 'ok',
            meta: hit.name,
            data: { name: hit.name },
          });
        } else if (['recipes', 'recipe', '实战', '组合', '场景', '实战组合'].includes(lower)) {
          pushBlock(srv.id, {
            kind: 'help_recipes',
            promptPath: startPath,
            command: trimmed,
            status: 'ok',
            meta: `${FILE_TERMINAL_RECIPES.length} 组实战场景`,
            data: { query: '' },
          });
        } else {
          const catMatch = FILE_TERMINAL_CATEGORIES.find(
            (c) => c.key !== 'all' && c.key !== 'recipes' && (c.key === lower || c.label.includes(target)),
          );
          if (catMatch) {
            const cnt = FILE_TERMINAL_COMMANDS.filter((c) => c.category === catMatch.key).length;
            pushBlock(srv.id, {
              kind: 'help_all',
              promptPath: startPath,
              command: trimmed,
              status: 'ok',
              meta: `${catMatch.label} · ${cnt} 条`,
              data: { category: catMatch.key, query: '' },
            });
          } else {
            const kwMatches = filterTerminalCommands('all', target);
            if (kwMatches.length) {
              pushBlock(srv.id, {
                kind: 'help_all',
                promptPath: startPath,
                command: trimmed,
                status: 'ok',
                meta: `匹配「${target}」· ${kwMatches.length} 条`,
                data: { category: 'all', query: target },
              });
            } else {
              pushBlock(srv.id, {
                kind: 'error',
                promptPath: startPath,
                command: trimmed,
                status: 'warn',
                data: {
                  message: `未找到与「${target}」相关的命令说明`,
                  suggestions: suggestClosestCommands(target).map((c) => c.name),
                },
                actions: [
                  { label: '查看全部命令', action: 'fm-term-run-inline', attrs: 'data-cmd="help"' },
                  { label: '查看实战组合', action: 'fm-term-run-inline', attrs: 'data-cmd="help 实战"' },
                ],
              });
            }
          }
        }
      } else {
        pushBlock(srv.id, {
          kind: 'help_all',
          promptPath: startPath,
          command: trimmed,
          status: 'ok',
          meta: `${FILE_TERMINAL_COMMANDS.length} 条命令`,
        });
      }
      rerenderTerminalOutputOnly(srv, true);
      return true;
    }
    if (parsed.command === 'props') {
      const target = parsed.args[0]
        ? resolveTerminalPath(startPath, parsed.args[0], homePath, state.filesTermPrevPath[srv.id], srv.os)
        : startPath;
      bridge.openProps(target);
      pushBlock(srv.id, {
        kind: 'notice',
        promptPath: startPath,
        command: trimmed,
        status: 'ok',
        data: { text: `已打开属性与权限窗口：${target}` },
      });
      rerenderTerminalOutputOnly(srv, true);
      return true;
    }
    if (parsed.command === 'info') {
      const caps = srv.capabilities || {};
      const delOn = bridge.isEffectiveDeleteAllowed(srv);
      const shOn = isRemoteShellEnabled(srv);
      const allowed = (caps.allowed_paths || []).length ? caps.allowed_paths.join(', ') : '未限制（跟随账号权限）';
      pushBlock(srv.id, {
        kind: 'kv',
        promptPath: startPath,
        command: trimmed,
        status: 'ok',
        data: {
          rows: [
            { k: '服务器', v: displayName(srv) },
            { k: '连接地址', v: maskedEndpoint(srv.ssh) },
            { k: '当前目录', v: startPath, copy: startPath },
            { k: '限定目录', v: allowed },
            { k: 'SFTP 只读', v: '已开启（ls / cd / cat / head / wc / stat / download）', tone: 'ok' },
            { k: '诊断运维', v: caps.allow_diagnostics ? '已开启（df / free / ps / ss / docker / systemctl / tail / find / grep / du）' : '未开启（可在服务器设置中启用）', tone: caps.allow_diagnostics ? 'ok' : 'warn' },
            { k: '文件写入', v: caps.allow_file_write ? '已开启（mkdir / touch / edit / cp / mv / chmod / tar / extract / upload）' : '只读模式（未开启文件写入）', tone: caps.allow_file_write ? 'ok' : 'warn' },
            { k: '远端删除', v: delOn ? '已解锁（rm 仍需鼠标确认与二次验证）' : '已锁定（防误删保护）', tone: delOn ? 'err' : 'warn' },
            { k: '远程 Shell', v: shOn ? '已开启（支持 run 与 ! 自由命令审计执行）' : '未开启（需「安全」+ 本机远程执行权限）', tone: shOn ? 'ok' : 'warn' },
          ],
        },
        actions: [
          { label: '管理主机权限', action: 'fm-open-perms' },
          { label: '切换删除锁', action: 'fm-toggle-delete-lock' },
        ],
      });
      rerenderTerminalOutputOnly(srv, true);
      return true;
    }
    if (parsed.command === 'view') {
      const sub = parsed.invoked === 'grid' || parsed.args[0]?.toLowerCase() === 'grid' ? 'grid' : 'list';
      state.filesTermFullscreen = false;
      bridge.setViewMode(sub);
      return true;
    }
    if (parsed.command === 'pin') {
      const target = parsed.args[0]
        ? resolveTerminalPath(startPath, parsed.args[0], homePath, state.filesTermPrevPath[srv.id], srv.os)
        : startPath;
      bridge.togglePin(target);
      pushBlock(srv.id, {
        kind: 'notice',
        promptPath: startPath,
        command: trimmed,
        status: 'ok',
        data: { text: `已切换左侧「我的收藏」状态：${target}` },
      });
      rerenderTerminalOutputOnly(srv, true);
      return true;
    }
    if (parsed.command === 'upload') {
      const isDir = parsed.args.some((a) => a === '-d' || a === '--dir');
      document.getElementById(isDir ? 'files-upload-dir-input' : 'files-upload-input')?.click();
      pushBlock(srv.id, {
        kind: 'notice',
        promptPath: startPath,
        command: trimmed,
        status: 'info',
        data: { text: `已打开本机${isDir ? '文件夹' : '文件'}选择窗口，上传目标目录：${startPath}` },
      });
      rerenderTerminalOutputOnly(srv, true);
      return true;
    }
    if (parsed.command === 'preview') {
      if (!parsed.args.length) {
        pushBlock(srv.id, { kind: 'error', promptPath: startPath, command: trimmed, status: 'warn', data: { message: '用法：preview <图片路径>' } });
        rerenderTerminalOutputOnly(srv, true);
        return false;
      }
      const imgPath = resolveTerminalPath(startPath, parsed.args[0], homePath, state.filesTermPrevPath[srv.id], srv.os);
      bridge.openImage(imgPath);
      pushBlock(srv.id, { kind: 'notice', promptPath: startPath, command: trimmed, status: 'ok', data: { text: `已打开图片预览：${imgPath}` } });
      rerenderTerminalOutputOnly(srv, true);
      return true;
    }
  }

  // Create live "running" block for async remote operations
  const block = pushBlock(srv.id, {
    kind: 'notice',
    promptPath: startPath,
    command: trimmed,
    status: 'running',
    data: { text: '正在执行…' },
  });
  state.filesTermRunning = true;
  rerenderTerminalOutputOnly(srv, false);

  let succeeded = true;
  const finish = (patch, okFlag = true) => {
    succeeded = okFlag;
    if (sessionGen !== getSessionGen()) return;
    Object.assign(block, patch);
    state.filesTermRunning = false;
    rerenderTerminalOutputOnly(srv, true);
  };

  const runReadOnlyDiag = async (diagAction, extraBody = {}) => {
    const r = await api.diagnoseServer(srv.id, Object.assign({ action: diagAction }, extraBody));
    const combined = (r.stdout || '') + (r.stderr ? `\n${r.stderr}` : '');
    const patch = finalizeTextWithPipes(combined, pipes, {
      status: r.exit_code === 0 ? 'ok' : 'warn',
      meta: `${r.title || diagAction} · ${fmtDuration(r.duration_ms)}${r.truncated ? ' · 已截断' : ''}`,
    });
    finish(patch, r.exit_code === 0);
  };

  try {
    // 1. Explicit `! <shell>` or unrecognized command fallback
    if (parsed.kind === 'shell' || parsed.kind === 'unknown') {
      const shellCmd = parsed.kind === 'shell' ? parsed.shellCommand : trimmed;
      if (!shellCmd) {
        finish({ kind: 'error', status: 'warn', data: { message: '请在 `!` 后输入要执行的远端命令，例如 `! df -h` 或 `! du -sh *`' } }, false);
        return false;
      }
      if (!isRemoteShellEnabled(srv)) {
        const sugg = parsed.kind === 'unknown' ? suggestClosestCommands(parsed.invoked) : [];
        const msg = parsed.kind === 'unknown'
          ? `未识别的内置命令「${parsed.invoked}」。当前主机未开启远端自由 Shell（支持全部内置 SFTP 文件命令与只读服务器运维命令）。`
          : '远端自由 Shell 未启用：需在「安全」开启「允许远程执行 + 允许自定义脚本」，并在当前主机开启「远程执行」。';
        finish({
          kind: 'error',
          status: 'warn',
          data: { message: msg, suggestions: sugg.map((c) => c.name) },
          actions: [
            { label: '查看命令帮助 (help)', action: 'fm-term-run-inline', attrs: 'data-cmd="help"' },
            { label: '服务器权限设置', action: 'fm-open-perms' },
          ],
        }, false);
        return false;
      }
      const r = await api.execRemoteTerminal(srv.id, startPath, shellCmd, 30);
      invalidateTermDirCache(srv.id);
      await bridge.syncAfterMutation();
      finish({
        kind: 'text',
        status: r.exit_code === 0 ? 'ok' : 'warn',
        meta: `exit ${r.exit_code} · ${fmtDuration(r.duration_ms)}${r.stdout_truncated || r.stderr_truncated ? ' · 已截断' : ''}`,
        data: { stdout: r.stdout || '', stderr: r.stderr || '', note: r.exit_code === 0 ? '' : `远端命令退出码 ${r.exit_code}` },
      }, r.exit_code === 0);
      return succeeded;
    }

    // 2. Built-in file & read-only Linux server commands
    const args = parsed.args || [];
    const prevPath = state.filesTermPrevPath[srv.id] || null;
    const resolveArg = (raw) => resolveTerminalPath(startPath, raw, homePath, prevPath, srv.os);

    switch (parsed.command) {
      case 'ls': {
        let showHidden = parsed.invoked === 'la' || state.filesShowHidden;
        let detailed = true;
        let sortBy = 'name';
        let reverse = false;
        const pos = [];
        for (const a of args) {
          if (a === '--short') detailed = false;
          else if (a.startsWith('-') && a.length > 1) {
            if (a.includes('a') || a.includes('A')) showHidden = true;
            if (a.includes('C')) detailed = false;
            if (a.includes('l')) detailed = true;
            if (a.includes('t')) sortBy = 'mtime';
            if (a.includes('S')) sortBy = 'size';
            if (a.includes('r')) reverse = true;
          } else {
            pos.push(a);
          }
        }
        let targetDir = startPath;
        let globFilter = null;
        if (pos[0]) {
          if ((pos[0].includes('*') || pos[0].includes('?')) && !pos[0].includes('/')) {
            globFilter = pos[0];
          } else {
            targetDir = resolveArg(pos[0]);
          }
        }
        const res = await api.listRemoteFiles(srv.id, targetDir || '.');
        cacheTermDirEntries(srv.id, res.path || targetDir, res.entries || []);
        if (!pos[0] || res.path === state.filesPath) {
          bridge.syncDirState(srv.id, res, false);
        }
        let entries = [...(res.entries || [])];
        if (globFilter) {
          entries = entries.filter((e) => matchGlobName(globFilter, e.name));
          showHidden = true;
        }
        entries.sort((a, b) => {
          let cmp = 0;
          if (sortBy === 'mtime') cmp = (b.mtime || 0) - (a.mtime || 0);
          else if (sortBy === 'size') cmp = (b.size || 0) - (a.size || 0);
          else {
            if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
            cmp = a.name.localeCompare(b.name, 'zh', { numeric: true, sensitivity: 'base' });
          }
          return reverse ? -cmp : cmp;
        });

        if (pipes.length) {
          const visible = entries.filter((e) => showHidden || !e.name.startsWith('.'));
          const textLines = visible
            .map((e) => `${e.mode_rwx || '---------'}  ${e.mode_octal || '----'}  ${(e.is_dir ? '-' : fmtBytes(e.size)).padStart(9, ' ')}  ${fmtUnix(e.mtime)}  ${e.name}${e.is_dir ? '/' : ''}`)
            .join('\n');
          finish(finalizeTextWithPipes(textLines, pipes, { meta: `${visible.length} 项` }), true);
          return true;
        }
        finish({
          kind: 'ls',
          status: 'ok',
          meta: `${entries.length} 项${sortBy !== 'name' ? ` · 按${sortBy === 'mtime' ? '时间' : '大小'}` : ''}`,
          data: { entries, detailed, showHidden, dirPath: res.path || targetDir },
        }, true);
        return true;
      }

      case 'cd': {
        const rawTarget = args[0] || '~';
        const target = resolveArg(rawTarget);
        const res = await api.listRemoteFiles(srv.id, target || '.');
        const nextPath = res.path || '/';
        if (nextPath !== startPath) state.filesTermPrevPath[srv.id] = startPath;
        cacheTermDirEntries(srv.id, nextPath, res.entries || []);
        bridge.syncDirState(srv.id, res, true);
        const entries = res.entries || [];
        const dirs = entries.filter((e) => e.is_dir).length;
        finish({
          kind: 'notice',
          status: 'ok',
          meta: nextPath,
          data: { text: `已进入 ${nextPath}（${dirs} 个文件夹 · ${entries.length - dirs} 个文件）` },
          actions: [{ label: '列出内容 (ls -la)', action: 'fm-term-run-inline', attrs: 'data-cmd="ls -la"' }],
        }, true);
        return true;
      }

      case 'tree': {
        const target = args[0] ? resolveArg(args[0]) : startPath;
        const rootRes = await api.listRemoteFiles(srv.id, target || '.');
        const rootPath = rootRes.path || target;
        const top = (rootRes.entries || [])
          .filter((e) => state.filesShowHidden || !e.name.startsWith('.'))
          .sort((a, b) => Number(b.is_dir) - Number(a.is_dir) || a.name.localeCompare(b.name, 'zh'));
        const lines = [];
        let subFetched = 0;
        for (let i = 0; i < Math.min(top.length, 60); i += 1) {
          const item = top[i];
          const isLast = i === Math.min(top.length, 60) - 1;
          lines.push({ prefix: isLast ? '└── ' : '├── ', name: item.name, path: item.path, is_dir: item.is_dir, is_script: item.is_script, size: item.size });
          if (item.is_dir && subFetched < 6) {
            subFetched += 1;
            try {
              const subRes = await api.listRemoteFiles(srv.id, item.path);
              const kids = (subRes.entries || [])
                .filter((e) => state.filesShowHidden || !e.name.startsWith('.'))
                .sort((a, b) => Number(b.is_dir) - Number(a.is_dir) || a.name.localeCompare(b.name, 'zh'))
                .slice(0, 12);
              const branch = isLast ? '    ' : '│   ';
              kids.forEach((k, idx) => {
                lines.push({ prefix: `${branch}${idx === kids.length - 1 ? '└── ' : '├── '}`, name: k.name, path: k.path, is_dir: k.is_dir, is_script: k.is_script, size: k.size });
              });
            } catch {}
          }
        }
        finish({ kind: 'tree', status: 'ok', meta: `${lines.length} 项`, data: { rootPath, lines } }, true);
        return true;
      }

      case 'cat':
      case 'head':
      case 'wc': {
        const isHead = parsed.command === 'head';
        const isWc = parsed.command === 'wc';
        const { lines: headLines, positional } = isHead ? parseLinesFlag(args, 20) : { lines: 0, positional: args.filter((a) => !a.startsWith('-')) };
        if (!positional.length) {
          const usage = isHead ? '用法：head [-n 行数] <文件路径>' : isWc ? '用法：wc [-l|-w|-c] <文件路径>' : '用法：cat <文件路径>';
          finish({ kind: 'error', status: 'warn', data: { message: usage } }, false);
          return false;
        }
        const target = resolveArg(positional[0]);
        const res = await api.readRemoteFile(srv.id, target);
        if (res.too_large) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: `文件较大（${fmtBytes(res.size)}，直接读取上限 2 MB），请改用 tail 查看尾部或下载查看。` },
            actions: [
              { label: 'tail -n 200', action: 'fm-term-run-inline', attrs: `data-cmd="${esc(`tail -n 200 ${quoteTerminalArg(target)}`)}"` },
              { label: '下载文件', action: 'fm-download', attrs: `data-path="${esc(target)}"` },
            ],
          }, false);
          return false;
        }
        if (res.is_binary) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: `检测到二进制文件（${fmtBytes(res.size)}），不支持终端文本打印。` },
            actions: [
              ...(bridge.isImageName(target) ? [{ label: '预览图片', action: 'fm-preview-img', attrs: `data-path="${esc(target)}"` }] : []),
              { label: '下载文件', action: 'fm-download', attrs: `data-path="${esc(target)}"` },
            ],
          }, false);
          return false;
        }
        if (isWc) {
          const txt = String(res.content || '');
          const lc = txt ? txt.split('\n').length : 0;
          const wc = txt.trim() ? txt.trim().split(/\s+/).length : 0;
          const bc = res.size || new TextEncoder().encode(txt).length;
          const out = args.includes('-l') ? `${lc} ${target}` : args.includes('-w') ? `${wc} ${target}` : args.includes('-c') ? `${bc} ${target}` : `行数: ${lc}  词数: ${wc}  字节: ${bc}  (${target})`;
          finish(finalizeTextWithPipes(out, pipes, { meta: `${lc} 行` }), true);
          return true;
        }
        const rawContent = String(res.content || '');
        if (pipes.length) {
          const preSliced = isHead ? rawContent.split('\n').slice(0, Math.min(500, Math.max(1, headLines))).join('\n') : rawContent;
          finish(finalizeTextWithPipes(preSliced, pipes, { meta: fmtBytes(res.size), actions: [{ label: '在线编辑', action: 'fm-edit', attrs: `data-path="${esc(target)}"` }] }), true);
          return true;
        }
        const allLines = rawContent.split('\n');
        const limit = isHead ? Math.min(500, Math.max(1, headLines)) : MAX_CAT_PREVIEW_LINES;
        const sliced = allLines.slice(0, limit);
        const truncated = allLines.length > sliced.length;
        finish({
          kind: 'text',
          status: 'ok',
          meta: `${fmtBytes(res.size)} · ${allLines.length} 行`,
          data: {
            stdout: sliced.join('\n'),
            note: truncated ? `已展示前 ${sliced.length} 行（共 ${allLines.length} 行），可使用 | grep 筛选或点击「在线编辑」查看全文` : '',
          },
          actions: [
            { label: '在线编辑', action: 'fm-edit', attrs: `data-path="${esc(target)}"` },
            { label: '下载', action: 'fm-download', attrs: `data-path="${esc(target)}"` },
          ],
        }, true);
        return true;
      }

      case 'tail': {
        const { lines, follow, positional } = parseLinesFlag(args, 80);
        if (!positional.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：tail [-n 行数] [-f] <文件路径>' } }, false);
          return false;
        }
        const target = resolveArg(positional[0]);
        if (follow) {
          finish({ kind: 'notice', status: 'ok', meta: '实时追踪', data: { text: `已打开实时日志追踪窗口：${target}（最后 ${lines} 行，每 3 秒刷新）` } }, true);
          await bridge.openTail(target, lines);
          bridge.setTailAutoFollow(true);
          return true;
        }
        const r = await api.tailRemoteFile(srv.id, target, Math.min(1000, Math.max(10, lines)));
        finish(finalizeTextWithPipes(r.content || '(文件为空)', pipes, {
          meta: `最后 ${r.lines_requested} 行 · ${fmtBytes(r.size)}`,
          actions: [
            { label: '实时追踪 (-f)', action: 'fm-tail', attrs: `data-path="${esc(target)}"` },
            { label: '在日志中心打开', action: 'fm-open-in-logs', attrs: `data-path="${esc(target)}"` },
          ],
        }), true);
        return true;
      }

      case 'stat':
      case 'du':
      case 'sha256': {
        const isDu = parsed.command === 'du';
        const isSha = parsed.command === 'sha256';
        if (isDu && args.some((a) => a === '--top' || a === '-d' || a === '-d1')) {
          const posDir = args.find((a) => !a.startsWith('-'));
          await runReadOnlyDiag('disk_hogs', { path: posDir ? resolveArg(posDir) : startPath });
          return succeeded;
        }
        let computeExtra = isDu || isSha;
        const pos = [];
        for (const a of args) {
          if (a === '-e' || a === '--extra' || a === '-sh' || a === '-h' || a === '-s') computeExtra = true;
          else pos.push(a);
        }
        if (!pos.length && !isDu) {
          finish({ kind: 'error', status: 'warn', data: { message: isSha ? '用法：sha256 <文件路径>' : '用法：stat [-e] <路径>' } }, false);
          return false;
        }
        const target = pos[0] ? resolveArg(pos[0]) : startPath;
        const d = await api.statRemoteFile(srv.id, target, computeExtra);
        const rows = [
          { k: '路径', v: d.path, copy: d.path },
          { k: '类型', v: d.is_dir ? '文件夹' : d.is_symlink ? '符号链接' : '常规文件' },
          { k: '大小', v: d.is_dir ? (d.dir_size_human || '目录（使用 du 或 stat -e 统计）') : `${fmtBytes(d.size)} (${Number(d.size).toLocaleString()} 字节)` },
          { k: '权限', v: `${d.mode_octal} (${d.mode_rwx})` },
          { k: '所有者', v: `${d.uid ?? '—'} : ${d.gid ?? '—'}` },
          { k: '修改时间', v: fmtUnix(d.mtime) },
        ];
        if (d.symlink_target) rows.push({ k: '链接目标', v: d.symlink_target, copy: d.symlink_target });
        if (d.sha256) rows.push({ k: 'SHA-256', v: d.sha256, copy: d.sha256, tone: 'ok' });
        finish({
          kind: 'kv',
          status: 'ok',
          meta: d.is_dir ? (d.dir_size_human || '目录') : fmtBytes(d.size),
          data: { rows },
          actions: [
            ...(d.is_dir ? [{ label: '子目录占用排行 (du --top)', action: 'fm-term-run-inline', attrs: `data-cmd="${esc(`du --top ${quoteTerminalArg(d.path)}`)}"` }] : []),
            ...(!computeExtra ? [{ label: d.is_dir ? '统计目录总占用' : '计算 SHA-256', action: 'fm-term-run-inline', attrs: `data-cmd="${esc(`${d.is_dir ? 'du' : 'sha256'} ${quoteTerminalArg(d.path)}`)}"` }] : []),
            ...(!isWindowsOs(srv) ? [{ label: '修改权限', action: 'fm-chmod', attrs: `data-path="${esc(d.path)}" data-mode="${esc(d.mode_octal)}"` }] : []),
          ],
        }, true);
        return true;
      }

      case 'find': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：find <文件名关键词> [起始目录]' } }, false);
          return false;
        }
        const query = args[0];
        const basePath = args[1] ? resolveArg(args[1]) : startPath;
        const r = await api.findRemoteFiles(srv.id, basePath, query, 5);
        if (pipes.length) {
          const text = (r.items || []).map((it) => `${it.path}${it.is_dir ? '/' : ''}`).join('\n');
          finish(finalizeTextWithPipes(text, pipes, { meta: `${r.count} 项` }), true);
          return true;
        }
        finish({ kind: 'find', status: 'ok', meta: `${r.count} 项`, data: { items: r.items || [], query, basePath } }, true);
        return true;
      }

      case 'grep': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：grep <内容关键词> [起始目录]' } }, false);
          return false;
        }
        const pos = args.filter((a) => !a.startsWith('-'));
        if (!pos.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：grep <内容关键词> [起始目录]' } }, false);
          return false;
        }
        const query = pos[0];
        const basePath = pos[1] ? resolveArg(pos[1]) : startPath;
        const r = await api.grepRemoteFiles(srv.id, basePath, query);
        if (pipes.length) {
          const text = (r.matches || []).map((m) => `${m.path}:${m.line_num}: ${m.snippet}`).join('\n');
          finish(finalizeTextWithPipes(text, pipes, { meta: `${r.count} 处` }), true);
          return true;
        }
        finish({ kind: 'grep', status: 'ok', meta: `${r.count} 处`, data: { matches: r.matches || [], query, basePath } }, true);
        return true;
      }

      case 'refresh': {
        invalidateTermDirCache(srv.id);
        const res = await api.listRemoteFiles(srv.id, startPath || '.');
        cacheTermDirEntries(srv.id, res.path || startPath, res.entries || []);
        bridge.syncDirState(srv.id, res, false);
        const entries = res.entries || [];
        const dirs = entries.filter((e) => e.is_dir).length;
        finish({
          kind: 'notice',
          status: 'ok',
          meta: `${entries.length} 项`,
          data: { text: `已同步最新目录列表：${res.path || startPath}（${dirs} 个文件夹 · ${entries.length - dirs} 个文件）` },
        }, true);
        return true;
      }

      case 'bigfiles': {
        const pos = args.find((a) => !a.startsWith('-'));
        await runReadOnlyDiag('large_files', { path: pos ? resolveArg(pos) : startPath });
        return succeeded;
      }

      case 'recent': {
        const pos = args.find((a) => !a.startsWith('-'));
        await runReadOnlyDiag('recent_modified', { path: pos ? resolveArg(pos) : startPath });
        return succeeded;
      }

      case 'backups': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：backups <配置文件路径>' } }, false);
          return false;
        }
        const target = resolveArg(args[0]);
        const res = await api.listRemoteFileBackups(srv.id, target);
        const items = Array.isArray(res?.items) ? res.items : [];
        if (pipes.length) {
          const text = items.map((it) => `${it.name}  ${fmtBytes(it.size)}  ${fmtUnix(it.mtime)}`).join('\n');
          finish(finalizeTextWithPipes(text || '(无历史备份快照)', pipes, { meta: `${items.length} 个快照` }), true);
          return true;
        }
        finish({
          kind: 'backups',
          status: 'ok',
          meta: `${items.length} 个快照`,
          data: { items, targetPath: target },
        }, true);
        return true;
      }

      // ---- Read-only Linux Server Ops Diagnostics (work out-of-the-box!) ----
      case 'df': {
        const isInode = args.some((a) => a.includes('i'));
        await runReadOnlyDiag(isInode ? 'disk_inodes' : 'df_h');
        return succeeded;
      }
      case 'free':
        await runReadOnlyDiag('memory_detail');
        return succeeded;
      case 'ps':
        await runReadOnlyDiag('ps_list');
        return succeeded;
      case 'jps':
        await runReadOnlyDiag('java_ps');
        return succeeded;
      case 'ss': {
        const isSummary = args.includes('-s');
        await runReadOnlyDiag(isSummary ? 'socket_summary' : 'listening_ports');
        return succeeded;
      }
      case 'nc': {
        const target = args.length >= 2 && !args[0].includes(':')
          ? `${args[0]}:${args[1]}`
          : (args.find((a) => !a.startsWith('-')) || '');
        if (!target) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：nc <主机:端口> 或 nc <主机> <端口>，例如 nc 127.0.0.1:3306' } }, false);
          return false;
        }
        await runReadOnlyDiag('net_probe', { target });
        return succeeded;
      }
      case 'uptime':
        await runReadOnlyDiag('sys_info');
        return succeeded;
      case 'ip':
        await runReadOnlyDiag('network_ifaces');
        return succeeded;
      case 'services':
        await runReadOnlyDiag('common_services');
        return succeeded;
      case 'nginx':
        await runReadOnlyDiag('nginx_test');
        return succeeded;
      case 'ssl':
        await runReadOnlyDiag('ssl_certs');
        return succeeded;
      case 'docker': {
        const sub = (args[0] || 'ps').toLowerCase();
        if (sub === 'logs') {
          const { lines, positional } = parseLinesFlag(args.slice(1), 120);
          if (!positional.length) {
            finish({ kind: 'error', status: 'warn', data: { message: '用法：docker logs [-n 行数] <容器名>' } }, false);
            return false;
          }
          const r = await api.getDockerLogs(srv.id, positional[0], lines);
          finish(finalizeTextWithPipes(r.output || '(无日志输出)', pipes, {
            status: r.exit_code === 0 ? 'ok' : 'warn',
            meta: `docker logs ${positional[0]} · ${fmtDuration(r.duration_ms)}`,
          }), r.exit_code === 0);
          return succeeded;
        }
        await runReadOnlyDiag('docker_ps');
        return succeeded;
      }
      case 'systemctl': {
        const sub = (args[0] || '--failed').toLowerCase();
        if (sub === 'status' && args[1]) {
          const r = await api.serviceAction(srv.id, args[1], 'status');
          const out = (r.stdout || '') + (r.stderr ? `\n${r.stderr}` : '');
          finish(finalizeTextWithPipes(out, pipes, {
            status: r.exit_code === 0 ? 'ok' : 'warn',
            meta: `systemctl status ${args[1]} · exit ${r.exit_code}`,
          }), true);
          return true;
        }
        if (sub === 'list' || sub === 'list-units') {
          const r = await api.listServerServices(srv.id);
          const text = (r.services || [])
            .map((s) => `${(s.unit || '').padEnd(32, ' ')} ${(s.active || '').padEnd(10, ' ')} ${(s.sub || '').padEnd(10, ' ')} ${s.description || ''}`)
            .join('\n');
          finish(finalizeTextWithPipes(text || '(未检测到 systemd 服务)', pipes, { meta: `${(r.services || []).length} 个服务` }), true);
          return true;
        }
        await runReadOnlyDiag('systemd_failed');
        return succeeded;
      }
      case 'journalctl':
        await runReadOnlyDiag('recent_logs');
        return succeeded;
      case 'crontab':
        await runReadOnlyDiag('crontab_list');
        return succeeded;
      case 'last':
        await runReadOnlyDiag('recent_logins');
        return succeeded;
      case 'ufw':
        await runReadOnlyDiag('firewall_status');
        return succeeded;
      case 'audit':
        await runReadOnlyDiag('security_audit');
        return succeeded;

      // ---- File Mutating & Transfer Commands ----
      case 'edit': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：edit <文件路径>' } }, false);
          return false;
        }
        const target = resolveArg(args[0]);
        let isNew = false;
        const inLocal = (state.filesEntries || []).find((e) => e.path === target);
        if (!inLocal) {
          try {
            const st = await api.statRemoteFile(srv.id, target, false);
            if (st.is_dir) {
              finish({ kind: 'error', status: 'warn', data: { message: `${target} 是文件夹，不能作为文本文件编辑` } }, false);
              return false;
            }
          } catch {
            isNew = true;
          }
        } else if (inLocal.is_dir) {
          finish({ kind: 'error', status: 'warn', data: { message: `${target} 是文件夹，不能作为文本文件编辑` } }, false);
          return false;
        }
        finish({ kind: 'notice', status: 'ok', meta: isNew ? '新建' : '编辑', data: { text: `已在在线编辑器中打开：${target}` } }, true);
        await bridge.openEditor(target, isNew);
        return true;
      }

      case 'mkdir': {
        const names = args.filter((a) => !a.startsWith('-'));
        if (!names.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：mkdir <目录名...>' } }, false);
          return false;
        }
        const created = [];
        for (const rawName of names) {
          const resolved = resolveArg(rawName);
          const parent = bridge.parentPosix(resolved);
          const leaf = resolved.split('/').filter(Boolean).pop();
          if (!leaf) throw new Error(`无效目录名：${rawName}`);
          const r = await api.mkdirRemote(srv.id, parent, leaf);
          created.push(r.path || resolved);
        }
        invalidateTermDirCache(srv.id);
        await bridge.syncAfterMutation();
        finish({ kind: 'notice', status: 'ok', meta: `${created.length} 个目录`, data: { text: `已创建目录：${created.join(', ')}` } }, true);
        return true;
      }

      case 'touch': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：touch <新文件名>' } }, false);
          return false;
        }
        const target = resolveArg(args[0]);
        let exists = (state.filesEntries || []).some((e) => e.path === target);
        if (!exists) {
          try {
            await api.statRemoteFile(srv.id, target, false);
            exists = true;
          } catch (statErr) {
            const msg = String(statErr?.message || '');
            const notFound = statErr?.status === 404 || /not found|no such file|不存在|找不到/i.test(msg);
            if (!notFound) throw statErr;
          }
        }
        if (exists) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: `目标 ${target} 已存在，为防止清空原内容已拒绝 touch；请使用 edit 编辑。` },
            actions: [{ label: '在线编辑', action: 'fm-edit', attrs: `data-path="${esc(target)}"` }],
          }, false);
          return false;
        }
        const r = await api.writeRemoteFile(srv.id, target, '', false, false);
        invalidateTermDirCache(srv.id);
        await bridge.syncAfterMutation();
        finish({
          kind: 'notice',
          status: 'ok',
          meta: '已创建',
          data: { text: `已创建空文件：${r.path || target}` },
          actions: [{ label: '打开编辑', action: 'fm-edit', attrs: `data-path="${esc(r.path || target)}"` }],
        }, true);
        return true;
      }

      case 'cp': {
        if (args.length < 2) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：cp <源路径或通配符...> <目标目录>' } }, false);
          return false;
        }
        const destDir = resolveArg(args[args.length - 1]);
        const sources = expandGlobArgs(args.slice(0, -1), state.filesEntries || []).map(resolveArg);
        const r = await api.copyRemote(srv.id, sources, destDir);
        invalidateTermDirCache(srv.id);
        await bridge.syncAfterMutation();
        finish({
          kind: 'text',
          status: r.failed?.length ? 'warn' : 'ok',
          meta: `成功 ${r.succeeded?.length || 0} · 失败 ${r.failed?.length || 0}`,
          data: {
            stdout: (r.succeeded || []).map((p) => `✓ ${p}`).join('\n'),
            stderr: (r.failed || []).map((f) => `${f.path}: ${f.error}`).join('\n'),
          },
        }, !r.failed?.length);
        return succeeded;
      }

      case 'mv': {
        if (args.length < 2) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：mv <源路径或通配符...> <目标路径或目录>' } }, false);
          return false;
        }
        const destRaw = resolveArg(args[args.length - 1]);
        const sources = expandGlobArgs(args.slice(0, -1), state.filesEntries || []).map(resolveArg);
        if (sources.length === 1) {
          let destIsDir = (state.filesEntries || []).some((e) => e.path === destRaw && e.is_dir);
          if (!destIsDir) {
            try {
              const st = await api.statRemoteFile(srv.id, destRaw, false);
              destIsDir = Boolean(st.is_dir);
            } catch {
              destIsDir = false;
            }
          }
          if (!destIsDir) {
            const r = await api.renameRemote(srv.id, sources[0], destRaw);
            invalidateTermDirCache(srv.id);
            await bridge.syncAfterMutation();
            finish({ kind: 'notice', status: 'ok', meta: '已重命名', data: { text: `已重命名：${sources[0]} → ${r.path || destRaw}` } }, true);
            return true;
          }
        }
        const r = await api.moveRemote(srv.id, sources, destRaw);
        invalidateTermDirCache(srv.id);
        await bridge.syncAfterMutation();
        finish({
          kind: 'text',
          status: r.failed?.length ? 'warn' : 'ok',
          meta: `成功 ${r.succeeded?.length || 0} · 失败 ${r.failed?.length || 0}`,
          data: {
            stdout: (r.succeeded || []).map((p) => `✓ ${p}`).join('\n'),
            stderr: (r.failed || []).map((f) => `${f.path}: ${f.error}`).join('\n'),
          },
        }, !r.failed?.length);
        return succeeded;
      }

      case 'rename': {
        if (args.length !== 2) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：rename <原名称或路径> <新名称>' } }, false);
          return false;
        }
        const oldPath = resolveArg(args[0]);
        const newName = args[1];
        if (newName.includes('/') || newName === '.' || newName === '..') {
          finish({ kind: 'error', status: 'warn', data: { message: '新名称不能包含 / 或 ..（跨目录移动请使用 mv）' } }, false);
          return false;
        }
        const newPath = bridge.joinPosix(bridge.parentPosix(oldPath), newName);
        const r = await api.renameRemote(srv.id, oldPath, newPath);
        invalidateTermDirCache(srv.id);
        await bridge.syncAfterMutation();
        finish({ kind: 'notice', status: 'ok', meta: '已重命名', data: { text: `已重命名：${oldPath} → ${r.path || newPath}` } }, true);
        return true;
      }

      case 'chmod': {
        if (args.length < 2) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：chmod <八进制权限> <路径或通配符...>（如 chmod 0755 *.sh）' } }, false);
          return false;
        }
        const mode = args[0];
        const paths = expandGlobArgs(args.slice(1), state.filesEntries || []).map(resolveArg);
        if (paths.length === 1) {
          const r = await api.chmodRemote(srv.id, paths[0], mode);
          await bridge.syncAfterMutation();
          finish({ kind: 'notice', status: 'ok', meta: r.mode_octal || mode, data: { text: `权限已更新：${paths[0]} → ${r.mode_octal || mode}` } }, true);
        } else {
          const r = await api.batchChmodRemote(srv.id, paths, mode);
          await bridge.syncAfterMutation();
          finish({
            kind: 'text',
            status: r.failed?.length ? 'warn' : 'ok',
            meta: `成功 ${r.succeeded?.length || 0} · 失败 ${r.failed?.length || 0}`,
            data: {
              stdout: (r.succeeded || []).map((p) => `✓ ${p} → ${mode}`).join('\n'),
              stderr: (r.failed || []).map((f) => `${f.path}: ${f.error}`).join('\n'),
            },
          }, !r.failed?.length);
        }
        return succeeded;
      }

      case 'tar': {
        if (args.length < 2) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：tar <归档名.tar.gz> <当前目录内的项或通配符...>' } }, false);
          return false;
        }
        const archiveName = args[0];
        const names = expandGlobArgs(args.slice(1), state.filesEntries || []).map((n) => n.replace(/\/+$/, ''));
        const r = await api.archiveRemote(srv.id, startPath, names, archiveName);
        invalidateTermDirCache(srv.id);
        await bridge.syncAfterMutation();
        finish({
          kind: 'notice',
          status: 'ok',
          meta: '打包完成',
          data: { text: `已创建服务端归档：${r.path}` },
          actions: [{ label: '下载归档', action: 'fm-download', attrs: `data-path="${esc(r.path)}"` }],
        }, true);
        return true;
      }

      case 'extract': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：extract <压缩包路径> [目标目录]' } }, false);
          return false;
        }
        const archPath = resolveArg(args[0]);
        const destDir = args[1] ? resolveArg(args[1]) : null;
        const ok = await askConfirm({
          title: `在线解压「${archPath.split('/').pop()}」？`,
          desc: `将先执行 Zip-Slip / 符号链接安全校验，再解压到 ${destDir || '同名不冲突子目录'}。`,
          okText: '安全解压',
          danger: false,
        });
        if (!ok) {
          finish({ kind: 'notice', status: 'info', data: { text: '已取消解压操作' } }, false);
          return false;
        }
        const r = await api.extractRemote(srv.id, archPath, destDir);
        invalidateTermDirCache(srv.id);
        await bridge.syncAfterMutation();
        finish({
          kind: 'notice',
          status: 'ok',
          meta: `${r.entries} 项`,
          data: { text: `安全解压完成（共 ${r.entries} 项）→ ${r.dest_dir}` },
          actions: [{ label: '进入解压目录', action: 'fm-term-cd-click', attrs: `data-path="${esc(r.dest_dir)}"` }],
        }, true);
        return true;
      }

      case 'download': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：download <路径或通配符...>' } }, false);
          return false;
        }
        const expanded = expandGlobArgs(args, state.filesEntries || []);
        if (expanded.length === 1) {
          const target = resolveArg(expanded[0]);
          const localHit = (state.filesEntries || []).find((e) => e.path === target);
          let isDir = Boolean(localHit?.is_dir);
          if (!localHit) {
            try {
              const st = await api.statRemoteFile(srv.id, target, false);
              isDir = Boolean(st.is_dir);
            } catch {
              isDir = false;
            }
          }
          if (!isDir) {
            finish({ kind: 'notice', status: 'ok', meta: '开始下载', data: { text: `正在下载文件：${target}（查看右下角传输进度）` } }, true);
            bridge.downloadSingle(target);
            return true;
          }
          const parent = bridge.parentPosix(target);
          const name = target.split('/').filter(Boolean).pop();
          finish({ kind: 'notice', status: 'ok', meta: '流式打包', data: { text: `正在流式打包下载目录：${target}` } }, true);
          await bridge.downloadArchive(parent, [name], `${name}.tar.gz`);
          return true;
        }
        const resolvedPaths = expanded.map(resolveArg);
        const parents = new Set(resolvedPaths.map((p) => bridge.parentPosix(p)));
        if (parents.size > 1) {
          finish({ kind: 'error', status: 'warn', data: { message: '批量流式打包下载要求所有项目位于同一目录下' } }, false);
          return false;
        }
        const sharedParent = [...parents][0] || startPath;
        const cleanNames = resolvedPaths.map((p) => p.split('/').filter(Boolean).pop()).filter(Boolean);
        finish({ kind: 'notice', status: 'ok', meta: '流式打包', data: { text: `正在流式打包下载 ${cleanNames.length} 项：${cleanNames.join(', ')}` } }, true);
        await bridge.downloadArchive(sharedParent, cleanNames, `${cleanNames.length}-items.tar.gz`);
        return true;
      }

      case 'run': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：run <脚本路径> [参数...]' } }, false);
          return false;
        }
        const scriptPath = resolveArg(args[0]);
        const scriptArgs = args.slice(1);
        const ok = await askConfirm({
          title: `执行远端脚本「${scriptPath.split('/').pop()}」？`,
          desc: `将在 ${displayName(srv)} 上安全审计并执行 ${scriptPath}${scriptArgs.length ? ` ${scriptArgs.join(' ')}` : ''}，输出自动脱敏。`,
          okText: '立即执行',
          danger: false,
        });
        if (!ok) {
          finish({ kind: 'notice', status: 'info', data: { text: '已取消执行脚本' } }, false);
          return false;
        }
        const r = await api.runRemoteScript(srv.id, scriptPath, scriptArgs, 180);
        invalidateTermDirCache(srv.id);
        await bridge.syncAfterMutation();
        finish({
          kind: 'text',
          status: r.exit_code === 0 ? 'ok' : 'warn',
          meta: `exit ${r.exit_code} · ${fmtDuration(r.duration_ms)}`,
          data: { stdout: r.stdout || '', stderr: r.stderr || '' },
        }, r.exit_code === 0);
        return succeeded;
      }

      case 'rm': {
        let recursive = false;
        const pos = [];
        for (const a of args) {
          if (a.startsWith('-') && a.length > 1) {
            if (a.includes('r') || a.includes('R')) recursive = true;
          } else {
            pos.push(a);
          }
        }
        if (!pos.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：rm [-r] <路径或通配符...>' } }, false);
          return false;
        }
        if (!bridge.isDeleteAllowed()) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: '远端删除总开关当前已锁定（防误删保护）。请先点击顶部「删除已锁」解锁后再执行 rm。' },
            actions: [{ label: '解锁远端删除', action: 'fm-toggle-delete-lock' }],
          }, false);
          return false;
        }
        if (!srv.capabilities?.allow_file_delete) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: `当前服务器「${displayName(srv)}」未开启远端删除权限（allow_file_delete = false）。` },
            actions: [{ label: '前往服务器权限设置', action: 'fm-open-perms' }],
          }, false);
          return false;
        }
        const targets = expandGlobArgs(pos, state.filesEntries || []).map(resolveArg);
        const ok = await askConfirm({
          title: targets.length === 1
            ? `确认删除「${targets[0].split('/').pop() || targets[0]}」？`
            : `确认批量删除 ${targets.length} 项？`,
          desc: `将永久删除：${targets.join(', ')}${recursive ? '（含子目录内容）' : ''}。关键系统目录受永久硬保护。`,
          okText: '确认删除',
          danger: true,
        });
        if (!ok) {
          finish({ kind: 'notice', status: 'info', data: { text: '已取消删除操作' } }, false);
          return false;
        }
        if (targets.length === 1) {
          const r = await api.deleteRemote(srv.id, targets[0], recursive);
          invalidateTermDirCache(srv.id);
          await bridge.syncAfterMutation();
          finish({ kind: 'notice', status: 'ok', meta: `已删 ${r.deleted_count} 项`, data: { text: `已永久删除：${r.path}（共 ${r.deleted_count} 项）` } }, true);
        } else {
          const r = await api.batchDeleteRemote(srv.id, targets, recursive);
          invalidateTermDirCache(srv.id);
          await bridge.syncAfterMutation();
          finish({
            kind: 'text',
            status: r.failed?.length ? 'warn' : 'ok',
            meta: `已删 ${r.succeeded?.length || 0} · 失败 ${r.failed?.length || 0}`,
            data: {
              stdout: (r.succeeded || []).map((p) => `✓ 已删除 ${p}`).join('\n'),
              stderr: (r.failed || []).map((f) => `${f.path}: ${f.error}`).join('\n'),
            },
          }, !r.failed?.length);
        }
        return succeeded;
      }

      default:
        finish({ kind: 'error', status: 'warn', data: { message: `暂不支持命令：${parsed.command}` } }, false);
        return false;
    }
  } catch (e) {
    if (e?.staleSession || e?.status === 401) {
      state.filesTermRunning = false;
      return false;
    }
    if (e?.cancelled) {
      finish({ kind: 'notice', status: 'info', data: { text: '已取消身份验证，命令未执行' } }, false);
      return false;
    }
    finish({
      kind: 'error',
      status: 'err',
      data: { message: humanizeError(e?.message || '命令执行失败'), tech: e?.message || '' },
    }, false);
    return false;
  }
}

export async function cdInTerminal(path) {
  if (!path) return;
  await executeTerminalCommand(`cd ${quoteTerminalArg(path)}`);
}

export function initCommandHelpModalListeners() {
  document.getElementById('fch-search-input')?.addEventListener('input', (ev) => {
    setCommandHelpQuery(ev.target.value);
  });
}
