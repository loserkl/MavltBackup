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
  completeTerminalInput,
  FILE_TERMINAL_CATEGORIES,
  FILE_TERMINAL_COMMANDS,
  filterTerminalCommands,
  findTerminalCommand,
  getCommandPermissionState,
  getInlineCommandHint,
  parseTerminalCommandLine,
  quoteTerminalArg,
  resolveExampleCommand,
  resolveTerminalPath,
  suggestClosestCommands,
} from '../lib/file_terminal.js';
import { displayName, isPrivacyModeEnabled, maskedEndpoint, maskText } from '../privacy.js';
import { state } from '../store.js';
import { askConfirm, closeModal, copyText, isModalOpen, openModal, toast } from '../ui/modal.js';

/**
 * Interactive File Operations Terminal Mode & Command Help Controller.
 *
 * Security & privacy invariants:
 * - All buffers & history live strictly in memory (`state`) and are wiped on lock/logout (S2).
 * - Built-in file commands reuse existing SFTP-confined / step-up-guarded `/api/files/*` endpoints.
 * - `rm` ALWAYS checks the Remote Delete Master Switch + server capability + no-Enter confirmation.
 * - Freeform remote shell commands go through audited `/api/files/exec` (strict exec_guard + step-up).
 * - Zero inline JS handlers; all dynamic remote output is escaped via `esc()` and masked via `maskText()`.
 */

const MAX_BLOCKS_PER_SERVER = 120;
const MAX_HISTORY_PER_SERVER = 80;
const MAX_CAT_PREVIEW_LINES = 400;

let bridge = {
  getActiveServer: () => null,
  setViewMode: () => {},
  syncAfterMutation: async () => {},
  syncDirState: () => {},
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
let activeTabCandidates = [];

export function initFileTerminalBridge(impl) {
  bridge = Object.assign({}, bridge, impl || {});
}

function getBuffer(serverId) {
  if (!serverId) return [];
  if (!state.filesTermBuffers[serverId]) {
    state.filesTermBuffers[serverId] = [];
  }
  return state.filesTermBuffers[serverId];
}

function getHistory(serverId) {
  if (!serverId) return [];
  if (!state.filesTermHistory[serverId]) {
    state.filesTermHistory[serverId] = [];
  }
  return state.filesTermHistory[serverId];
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
  const path = pathOverride ?? state.filesPath ?? '/';
  if (!srv) return `$ ${path}`;
  const hostLabel = isPrivacyModeEnabled()
    ? displayName(srv)
    : `${srv.ssh?.username || 'ops'}@${srv.ssh?.host || srv.name}`;
  return { hostLabel, path };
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
    '<span class="fm-term-cap ok">SFTP 只读</span>',
    `<span class="fm-term-cap ${caps.allow_diagnostics ? 'ok' : 'off'}">诊断${caps.allow_diagnostics ? '' : '关'}</span>`,
    `<span class="fm-term-cap ${caps.allow_file_write ? 'ok' : 'off'}">写入${caps.allow_file_write ? '' : '关'}</span>`,
    `<span class="fm-term-cap ${delOn ? 'err' : 'off'}">${delOn ? '允许删除' : '删除已锁'}</span>`,
    `<span class="fm-term-cap ${shOn ? 'ok' : 'off'}">Shell${shOn ? '已开' : '关'}</span>`,
  ].join('');
}

/* =========================================================================
 * Terminal Scrollback Block Renderers (Structured Data -> Privacy-Safe HTML)
 * ========================================================================= */
function renderBlockBody(block, srv) {
  switch (block.kind) {
    case 'ls': {
      const { entries = [], detailed = true, showHidden = false, dirPath = '/' } = block.data || {};
      const filtered = entries.filter((e) => showHidden || !e.name.startsWith('.'));
      if (!filtered.length) {
        return `<div class="fm-term-muted">（目录 ${esc(maskText(dirPath))} 中没有匹配项目${entries.length ? '，加 -a 可查看隐藏文件' : ''}）</div>`;
      }
      const rows = filtered.map((e) => {
        const cls = e.is_dir ? 'dir' : e.is_script ? 'script' : bridge.isCompressedVisual(e.name) ? 'archive' : 'file';
        const clickAct = e.is_dir
          ? `data-action="fm-term-cd-click" data-path="${esc(e.path)}"`
          : bridge.isImageName(e.name)
            ? `data-action="fm-preview-img" data-path="${esc(e.path)}"`
            : (e.is_text_like || e.is_script || e.size <= 65536)
              ? `data-action="fm-edit" data-path="${esc(e.path)}"`
              : `data-action="fm-props" data-path="${esc(e.path)}"`;
        const quickActs = e.is_dir
          ? `<button type="button" class="fm-term-mini" data-action="fm-term-cd-click" data-path="${esc(e.path)}">进入</button><button type="button" class="fm-term-mini" data-action="fm-term-fill" data-cmd="${esc(`du ${quoteTerminalArg(e.name)}`)}">占用</button>`
          : `<button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(`cat ${quoteTerminalArg(e.path)}`)}">cat</button><button type="button" class="fm-term-mini" data-action="fm-edit" data-path="${esc(e.path)}">编辑</button><button type="button" class="fm-term-mini" data-action="fm-download" data-path="${esc(e.path)}">下载</button>`;
        if (!detailed) {
          return `<button type="button" class="fm-term-ls-chip ${cls}" ${clickAct} title="${esc(e.path)}">${esc(e.name)}${e.is_dir ? '/' : ''}</button>`;
        }
        return `
          <div class="fm-term-ls-row">
            <span class="fm-term-ls-perm">${esc(e.mode_rwx || '---------')}</span>
            <span class="fm-term-ls-oct">${esc(e.mode_octal || '----')}</span>
            <span class="fm-term-ls-size">${e.is_dir ? '-' : esc(fmtBytes(e.size))}</span>
            <span class="fm-term-ls-time">${esc(fmtUnix(e.mtime))}</span>
            <button type="button" class="fm-term-ls-name ${cls}" ${clickAct} title="${esc(e.path)}">${esc(e.name)}${e.is_dir ? '/' : ''}</button>
            <span class="fm-term-ls-acts">${quickActs}</span>
          </div>`;
      });
      const dirs = filtered.filter((e) => e.is_dir).length;
      const files = filtered.length - dirs;
      return `
        <div class="${detailed ? 'fm-term-ls-table' : 'fm-term-ls-grid'}">${rows.join('')}</div>
        <div class="fm-term-foot-note">共 ${filtered.length} 项（${dirs} 个文件夹 · ${files} 个文件）· 点击目录可进入，点击文件可预览或编辑</div>`;
    }

    case 'tree': {
      const { rootPath = '/', lines = [] } = block.data || {};
      const rows = lines.map((it) => {
        const cls = it.is_dir ? 'dir' : it.is_script ? 'script' : 'file';
        const act = it.is_dir
          ? `data-action="fm-term-cd-click" data-path="${esc(it.path)}"`
          : `data-action="fm-edit" data-path="${esc(it.path)}"`;
        return `<div class="fm-term-tree-line"><span class="fm-term-muted">${esc(it.prefix)}</span><button type="button" class="fm-term-ls-name ${cls}" ${act}>${esc(it.name)}${it.is_dir ? '/' : ''}</button>${!it.is_dir ? `<span class="fm-term-muted"> (${esc(fmtBytes(it.size))})</span>` : ''}</div>`;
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
              <button type="button" class="fm-term-ls-name ${it.is_dir ? 'dir' : 'file'}" data-action="${it.is_dir ? 'fm-term-cd-click' : 'fm-edit'}" data-path="${esc(it.path)}">${esc(maskText(it.path))}${it.is_dir ? '/' : ''}</button>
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
              <div class="fm-term-grep-snip">${esc(maskText(m.snippet))}</div>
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
              <span class="fm-term-kv-v ${r.tone || ''}">${r.copy ? `<button type="button" class="fm-term-copy-val" data-action="copy-text" data-copy="${esc(r.copy)}" data-label="已复制 ${esc(r.k)}">${esc(maskText(r.v))}</button>` : esc(maskText(r.v))}</span>
            </div>`).join('')}
        </div>
        ${note ? `<div class="fm-term-foot-note">${esc(maskText(note))}</div>` : ''}`;
    }

    case 'history': {
      const items = block.data?.items || [];
      if (!items.length) return '<div class="fm-term-muted">本次会话尚无历史命令</div>';
      return `
        <div class="fm-term-hist-list">
          ${items.map((cmd, idx) => `
            <div class="fm-term-hist-row">
              <span class="fm-term-muted">${String(idx + 1).padStart(3, ' ')}</span>
              <code class="fm-term-hist-cmd">${esc(maskText(cmd))}</code>
              <span class="fm-term-ls-acts">
                <button type="button" class="fm-term-mini" data-action="fm-term-fill" data-cmd="${esc(cmd)}">填入</button>
                <button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(cmd)}">执行</button>
              </span>
            </div>`).join('')}
        </div>`;
    }

    case 'help_all': {
      const groups = FILE_TERMINAL_CATEGORIES.filter((c) => c.key !== 'all');
      return `
        <div class="fm-term-help-grid">
          ${groups.map((cat) => {
            const cmds = FILE_TERMINAL_COMMANDS.filter((c) => c.category === cat.key);
            return `
              <div class="fm-term-help-sec">
                <div class="fm-term-help-cat">${esc(cat.label)}</div>
                ${cmds.map((c) => {
                  const perm = getCommandPermissionState(c, srv, state.securitySettings);
                  return `
                    <div class="fm-term-help-row">
                      <button type="button" class="fm-term-cmd-link" data-action="fm-term-help-cmd" data-cmd="${esc(c.name)}">${esc(c.name)}</button>
                      <span class="fm-term-help-desc">${esc(c.summary)}</span>
                      <span class="fm-term-cap ${perm.allowed ? perm.tone : 'off'}">${esc(perm.label)}</span>
                      <button type="button" class="fm-term-mini" data-action="fm-term-fill" data-cmd="${esc(c.template)}">填入</button>
                    </div>`;
                }).join('')}
              </div>`;
          }).join('')}
        </div>
        <div class="fm-term-foot-note">输入 <code>help &lt;命令名&gt;</code> 查看详细参数与示例（如 <code>help chmod</code>），或点击右侧「命令帮助」交互搜索。</div>`;
    }

    case 'help_cmd': {
      const def = findTerminalCommand(block.data?.name);
      if (!def) return '<div class="fm-term-muted">未找到该命令说明</div>';
      const perm = getCommandPermissionState(def, srv, state.securitySettings);
      const ctx = getExampleContext();
      return `
        <div class="fm-term-man">
          <div class="fm-term-man-head">
            <strong>${esc(def.name)}</strong>
            ${(def.aliases || []).length ? `<span class="fm-term-muted">别名：${esc(def.aliases.join(', '))}</span>` : ''}
            <span class="fm-term-cap ${perm.allowed ? perm.tone : 'off'}">${esc(perm.label)}</span>
          </div>
          <div class="fm-term-man-syn">用法：<code>${esc(def.syntax)}</code></div>
          <div class="fm-term-man-desc">${esc(def.details)}</div>
          ${!perm.allowed && perm.reason ? `<div class="fm-term-man-warn">⚠ ${esc(perm.reason)}</div>` : ''}
          <div class="fm-term-man-ex">
            ${(def.examples || []).map((ex) => {
              const resolved = resolveExampleCommand(ex.cmd, ctx);
              return `
                <div class="fm-term-ex-row">
                  <code>${esc(resolved)}</code>
                  <span class="fm-term-muted">${esc(ex.desc)}</span>
                  <span class="fm-term-ls-acts">
                    <button type="button" class="fm-term-mini" data-action="fm-term-fill" data-cmd="${esc(resolved)}">填入</button>
                    ${ex.runnable ? `<button type="button" class="fm-term-mini" data-action="fm-term-run-inline" data-cmd="${esc(resolved)}">执行</button>` : ''}
                  </span>
                </div>`;
            }).join('')}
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
            <span class="fm-term-muted">推荐内置命令：</span>
            ${suggestions.map((name) => `<button type="button" class="fm-term-chip" data-action="fm-term-help-cmd" data-cmd="${esc(name)}">help ${esc(name)}</button>`).join('')}
          </div>` : ''}`;
    }

    case 'notice':
      return `<div class="fm-term-notice ${block.status || 'info'}">${esc(maskText(block.data?.text || ''))}</div>`;

    case 'text':
    default: {
      const stdout = maskText(block.data?.stdout || '');
      const stderr = maskText(block.data?.stderr || '');
      const note = block.data?.note ? maskText(block.data.note) : '';
      return `
        ${stdout ? `<pre class="fm-term-pre">${esc(stdout)}</pre>` : ''}
        ${stderr ? `<pre class="fm-term-pre err">${esc(stderr)}</pre>` : ''}
        ${!stdout && !stderr && !note ? '<div class="fm-term-muted">（命令已执行，无文本输出）</div>' : ''}
        ${note ? `<div class="fm-term-foot-note">${esc(note)}</div>` : ''}`;
    }
  }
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
  const welcomeHtml = `
    <div class="fm-term-welcome">
      <div class="fm-term-welcome-line">
        <strong>文件操作终端</strong> · 已连接 <span>${esc(displayName(srv))}</span>
        <span class="fm-term-muted">(${esc(maskedEndpoint(srv.ssh))})</span>
      </div>
      <div class="fm-term-muted">
        支持 SFTP 内置命令（<code>ls</code> / <code>cd</code> / <code>cat</code> / <code>edit</code> / <code>find</code> / <code>grep</code> / <code>chmod</code> / <code>tar</code> / <code>download</code>）与受审计的远端 Shell（<code>! 命令</code>）。输入 <code>help</code> 查看完整手册，按 <kbd>Tab</kbd> 补全，按 <kbd>↑</kbd><kbd>↓</kbd> 翻阅历史。
      </div>
    </div>`;

  if (!buf.length) return welcomeHtml;

  const itemsHtml = buf.map((b) => {
    const pr = promptPrefix(srv, b.promptPath);
    const cmdHead = b.command
      ? `
        <div class="fm-term-cmd-head">
          <span class="fm-term-prompt">
            <span class="fm-term-p-host">${esc(pr.hostLabel)}</span>:<span class="fm-term-p-path">${esc(maskText(pr.path))}</span>
            <span class="fm-term-p-sig">$</span>
          </span>
          <span class="fm-term-cmd-txt">${esc(maskText(b.command))}</span>
          <span class="fm-term-cmd-right">
            ${b.status === 'running' ? '<span class="spin-ring" style="width:11px;height:11px"></span>' : ''}
            ${b.meta ? `<span class="fm-term-meta ${b.status || ''}">${esc(maskText(b.meta))}</span>` : ''}
            <button type="button" class="fm-term-mini" data-action="fm-term-fill" data-cmd="${esc(b.command)}" title="重新填入输入框">填入</button>
          </span>
        </div>`
      : '';
    return `
      <div class="fm-term-block ${b.status || ''}" data-term-block="${b.id}">
        ${cmdHead}
        <div class="fm-term-block-body">${b.status === 'running' ? '<div class="fm-term-muted">正在执行…</div>' : renderBlockBody(b, srv)}</div>
        ${b.status === 'running' ? '' : renderBlockActions(b)}
      </div>`;
  }).join('');

  return welcomeHtml + itemsHtml;
}

/* =========================================================================
 * Shared Interactive Command Help Catalog Renderer (Drawer + Modal)
 * ========================================================================= */
export function renderCommandHelpCatalog(targetId, srv, mode = 'drawer') {
  const host = document.getElementById(targetId);
  if (!host) return;
  const cat = state.filesTermHelpCat || 'all';
  const q = state.filesTermHelpQuery || '';
  const filtered = filterTerminalCommands(cat, q);
  const ctx = getExampleContext();
  const expandedName = state.filesTermSelectedHelpCmd;

  const catsHtml = FILE_TERMINAL_CATEGORIES.map((c) => {
    const count = c.key === 'all'
      ? FILE_TERMINAL_COMMANDS.length
      : FILE_TERMINAL_COMMANDS.filter((x) => x.category === c.key).length;
    return `<button type="button" class="fm-help-cat ${cat === c.key ? 'active' : ''}" data-action="fm-help-cat" data-cat="${c.key}">${esc(c.label)}<span>${count}</span></button>`;
  }).join('');

  const cardsHtml = filtered.length
    ? filtered.map((def) => {
        const perm = getCommandPermissionState(def, srv, state.securitySettings);
        const isExpanded = expandedName === def.name;
        const fillCmd = def.needsTarget && def.template.endsWith(' ')
          ? `${def.template}${def.needsTarget === 'file' ? quoteTerminalArg(ctx.fileName) : quoteTerminalArg(ctx.targetName)}`
          : def.template;
        return `
          <div class="fm-help-card ${isExpanded ? 'expanded' : ''}">
            <div class="fm-help-card-top">
              <div class="fm-help-cmd-title">
                <code class="fm-help-name">${esc(def.name)}</code>
                ${(def.aliases || []).slice(0, 3).map((al) => `<span class="fm-help-alias mono">${esc(al)}</span>`).join('')}
              </div>
              <span class="inline-badge ${perm.allowed ? perm.tone : 'warn'}" title="${esc(perm.reason || perm.label)}">${esc(perm.label)}</span>
            </div>
            <div class="fm-help-syntax mono">${esc(def.syntax)}</div>
            <div class="fm-help-summary">${esc(def.summary)}</div>
            <div class="fm-help-acts">
              <button type="button" class="btn btn-soft btn-xs" data-action="fm-help-fill" data-cmd="${esc(def.template)}" title="将命令模板填入终端输入框">${mode === 'modal' ? '填入终端' : '填入'}</button>
              ${def.quickRun ? `<button type="button" class="btn btn-primary btn-xs" data-action="fm-help-run" data-cmd="${esc(def.quickRun)}" ${!perm.allowed && def.permission !== 'local' ? 'disabled' : ''}>执行</button>` : ''}
              <button type="button" class="btn btn-ghost btn-xs" data-action="fm-help-toggle-detail" data-cmd="${esc(def.name)}">${isExpanded ? '收起' : '详情'}</button>
              <button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(fillCmd)}" data-label="已复制命令">复制</button>
            </div>
            ${isExpanded ? `
              <div class="fm-help-detail">
                <p>${esc(def.details)}</p>
                ${!perm.allowed && perm.reason ? `<div class="fm-help-warn">⚠ ${esc(perm.reason)}</div>` : ''}
                <div class="fm-help-ex-list">
                  ${(def.examples || []).map((ex) => {
                    const resolved = resolveExampleCommand(ex.cmd, ctx);
                    return `
                      <div class="fm-help-ex-item">
                        <div class="fm-help-ex-top">
                          <code class="mono">${esc(resolved)}</code>
                          <div class="fm-help-ex-btns">
                            <button type="button" class="btn btn-ghost btn-xs" data-action="fm-help-fill" data-cmd="${esc(resolved)}">填入</button>
                            ${ex.runnable ? `<button type="button" class="btn btn-soft btn-xs" data-action="fm-help-run" data-cmd="${esc(resolved)}">执行</button>` : ''}
                            <button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(resolved)}" data-label="已复制示例命令">复制</button>
                          </div>
                        </div>
                        <div class="muted">${esc(ex.desc)}</div>
                      </div>`;
                  }).join('')}
                </div>
              </div>` : ''}
          </div>`;
      }).join('')
    : '<div class="zero-box" style="padding:28px 14px">未找到匹配的文件命令，试试搜索「权限」「压缩」「搜索」或清空筛选。</div>';

  host.innerHTML = `
    <div class="fm-help-cats">${catsHtml}</div>
    <div class="fm-help-list">${cardsHtml}</div>`;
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
        : '内置 SFTP 文件命令与远端 Shell 命令交互手册';
    }
    renderCommandHelpCatalog('fm-help-modal-body', srv, 'modal');
  }
}

export function openCommandHelp(preferModal = false) {
  const srv = bridge.getActiveServer();
  const isTerminal = state.filesViewMode === 'terminal';
  if (isTerminal && !preferModal && window.innerWidth >= 980) {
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

export function fillCommandIntoTerminal(cmd, focusInput = true) {
  const wasModal = isModalOpen('file-cmd-help-modal');
  if (wasModal) closeModal('file-cmd-help-modal');
  state.filesTermDraft = String(cmd || '');
  activeTabCandidates = [];
  if (state.filesViewMode !== 'terminal') {
    bridge.setViewMode('terminal');
  }
  const inp = document.getElementById('fm-term-input');
  if (inp) {
    inp.value = state.filesTermDraft;
    updateInlineHintBar(state.filesTermDraft);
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
 * Live Contextual Hint & Tab Completion Strip
 * ========================================================================= */
export function updateInlineHintBar(inputValue = '') {
  const bar = document.getElementById('fm-term-hint');
  if (!bar) return;
  const srv = bridge.getActiveServer();
  const text = String(inputValue ?? '');

  if (activeTabCandidates.length > 1) {
    bar.innerHTML = `
      <span class="fm-term-hint-lbl">补全候选 (${activeTabCandidates.length})：</span>
      <div class="fm-term-hint-chips">
        ${activeTabCandidates.slice(0, 14).map((cand) => `<button type="button" class="fm-term-chip" data-action="fm-term-pick-cand" data-cand="${esc(cand)}">${esc(cand)}</button>`).join('')}
        ${activeTabCandidates.length > 14 ? `<span class="fm-term-muted">… 等 ${activeTabCandidates.length} 项</span>` : ''}
      </div>`;
    return;
  }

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
    <span class="fm-term-hint-lbl">快捷命令：</span>
    <div class="fm-term-hint-chips">
      <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="ls -la">ls -la</button>
      <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="pwd">pwd</button>
      <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="tree">tree</button>
      <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="info">info</button>
      <button type="button" class="fm-term-chip" data-action="fm-term-run-inline" data-cmd="help">help</button>
    </div>
    <span class="fm-term-muted" style="margin-left:auto">Tab 补全 · ↑↓ 历史 · Ctrl+L 清屏</span>`;
}

export function pickAutocompleteCandidate(candidate) {
  const inp = document.getElementById('fm-term-input');
  if (!inp || !candidate) return;
  const raw = inp.value || '';
  const trimmedLeft = raw.replace(/^\s+/, '');
  if (!/\s/.test(trimmedLeft)) {
    inp.value = `${candidate} `;
  } else {
    const m = raw.match(/^(.*\s)([^\s]*)$/);
    const head = m ? m[1] : `${raw} `;
    const isDir = candidate.endsWith('/');
    const bare = isDir ? candidate.slice(0, -1) : candidate;
    const quoted = quoteTerminalArg(bare);
    const tokenOut = isDir
      ? (quoted.endsWith('"') ? `${quoted.slice(0, -1)}/"` : `${quoted}/`)
      : `${quoted} `;
    inp.value = `${head}${tokenOut}`;
  }
  state.filesTermDraft = inp.value;
  activeTabCandidates = [];
  updateInlineHintBar(inp.value);
  inp.focus();
  inp.setSelectionRange(inp.value.length, inp.value.length);
}

/* =========================================================================
 * Main Terminal Surface Renderer (Fits 100% Inside #files-main-surface)
 * ========================================================================= */
export function renderFileTerminalSurface(srv) {
  const mainEl = document.getElementById('files-main-surface');
  if (!mainEl || !srv) return;

  const pr = promptPrefix(srv);
  const helpOpen = Boolean(state.filesTermHelpOpen);
  const running = Boolean(state.filesTermRunning);

  mainEl.innerHTML = `
    <div class="fm-term-shell ${helpOpen ? 'help-open' : ''}">
      <div class="fm-term-main">
        <div class="fm-term-bar">
          <div class="fm-term-bar-left">
            <span class="fm-term-dot"></span>
            <span class="mono fm-term-id">${esc(pr.hostLabel)}</span>
            <span class="fm-term-caps">${buildCapabilityBadgesHtml(srv)}</span>
          </div>
          <div class="fm-term-bar-right">
            <button type="button" class="fm-term-bar-btn" data-action="fm-term-run-inline" data-cmd="ls -la" ${running ? 'disabled' : ''}>ls -la</button>
            <button type="button" class="fm-term-bar-btn" data-action="fm-term-run-inline" data-cmd="info" ${running ? 'disabled' : ''}>权限</button>
            <button type="button" class="fm-term-bar-btn" data-action="fm-term-copy-all">复制输出</button>
            <button type="button" class="fm-term-bar-btn" data-action="fm-term-clear">清屏</button>
            <button type="button" class="fm-term-bar-btn ${helpOpen ? 'active' : ''}" data-action="fm-open-help" title="展开/收起交互式命令帮助手册">命令帮助</button>
          </div>
        </div>

        <div id="fm-term-scroll" class="fm-term-scroll mono" tabindex="-1">
          ${renderBlocksHtml(srv)}
        </div>

        <div id="fm-term-hint" class="fm-term-hint mono"></div>

        <form id="fm-term-form" class="fm-term-input-row" autocomplete="off">
          <label for="fm-term-input" class="fm-term-in-prompt mono">
            <span class="fm-term-p-path">${esc(maskText(pr.path))}</span>
            <span class="fm-term-p-sig">$</span>
          </label>
          <input
            id="fm-term-input"
            class="fm-term-input mono"
            type="text"
            spellcheck="false"
            autocomplete="off"
            value="${esc(state.filesTermDraft || '')}"
            placeholder="${running ? '正在执行命令，请稍候…' : '输入文件命令（如 ls -la、cat、chmod、find、! df -h）或 help 查看帮助…'}"
            ${running ? 'disabled' : ''}
          />
          <button type="submit" class="btn btn-primary btn-xs" ${running ? 'disabled' : ''}>${running ? '执行中…' : '执行'}</button>
        </form>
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
  if (helpOpen) {
    renderCommandHelpCatalog('fm-help-drawer-body', srv, 'drawer');
  }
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
  const capsEl = document.querySelector('.fm-term-bar .fm-term-caps');
  if (capsEl) capsEl.innerHTML = buildCapabilityBadgesHtml(srv);

  const inp = document.getElementById('fm-term-input');
  const btn = document.querySelector('#fm-term-form button[type="submit"]');
  if (inp) {
    inp.disabled = Boolean(state.filesTermRunning);
    inp.placeholder = state.filesTermRunning
      ? '正在执行命令，请稍候…'
      : '输入文件命令（如 ls -la、cat、chmod、find、! df -h）或 help 查看帮助…';
    if (focusInput && !state.filesTermRunning && !document.querySelector('.modal-wrap:not(.hidden)')) {
      inp.focus();
    }
  }
  if (btn) {
    btn.disabled = Boolean(state.filesTermRunning);
    btn.textContent = state.filesTermRunning ? '执行中…' : '执行';
  }
  document.querySelectorAll('.fm-term-bar-btn[data-action="fm-term-run-inline"]').forEach((b) => {
    b.disabled = Boolean(state.filesTermRunning);
  });
  updateInlineHintBar(inp?.value || '');
}

function bindRenderedTerminalEvents() {
  const form = document.getElementById('fm-term-form');
  const inp = document.getElementById('fm-term-input');
  const scrollEl = document.getElementById('fm-term-scroll');
  const helpSearch = document.getElementById('fm-help-search');

  if (form) {
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const raw = inp?.value || '';
      if (!raw.trim()) return;
      state.filesTermDraft = '';
      if (inp) inp.value = '';
      activeTabCandidates = [];
      executeTerminalCommand(raw);
    });
  }

  if (inp) {
    inp.addEventListener('input', (ev) => {
      state.filesTermDraft = ev.target.value;
      activeTabCandidates = [];
      updateInlineHintBar(ev.target.value);
    });

    inp.addEventListener('keydown', (ev) => {
      const srv = bridge.getActiveServer();
      if (!srv) return;

      if (ev.key === 'Tab') {
        ev.preventDefault();
        const res = completeTerminalInput(inp.value, state.filesEntries || []);
        if (res.replacement !== inp.value) {
          inp.value = res.replacement;
          state.filesTermDraft = inp.value;
        }
        activeTabCandidates = res.candidates.length > 1 ? res.candidates : [];
        updateInlineHintBar(inp.value);
        return;
      }

      if (ev.key === 'ArrowUp' || ev.key === 'ArrowDown') {
        const hist = getHistory(srv.id);
        if (!hist.length) return;
        ev.preventDefault();
        let cur = state.filesTermHistCursor[srv.id];
        if (cur === undefined || cur > hist.length) cur = hist.length;
        if (ev.key === 'ArrowUp') {
          cur = Math.max(0, cur - 1);
        } else {
          cur = Math.min(hist.length, cur + 1);
        }
        state.filesTermHistCursor[srv.id] = cur;
        inp.value = cur < hist.length ? hist[cur] : '';
        state.filesTermDraft = inp.value;
        activeTabCandidates = [];
        updateInlineHintBar(inp.value);
        inp.setSelectionRange(inp.value.length, inp.value.length);
        return;
      }

      if (ev.ctrlKey && ev.key.toLowerCase() === 'l') {
        ev.preventDefault();
        clearTerminalOutput();
        return;
      }

      if (ev.ctrlKey && ev.key.toLowerCase() === 'c') {
        ev.preventDefault();
        if (inp.value) {
          pushBlock(srv.id, {
            kind: 'notice',
            promptPath: state.filesPath,
            command: `${inp.value}^C`,
            status: 'info',
            data: { text: '已清空当前输入行' },
          });
          inp.value = '';
          state.filesTermDraft = '';
          activeTabCandidates = [];
          rerenderTerminalOutputOnly(srv, true);
        }
        return;
      }

      if (ev.key === 'Escape' && activeTabCandidates.length) {
        ev.preventDefault();
        activeTabCandidates = [];
        updateInlineHintBar(inp.value);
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
}

export function clearTerminalOutput() {
  const srv = bridge.getActiveServer();
  if (!srv) return;
  state.filesTermBuffers[srv.id] = [];
  rerenderTerminalOutputOnly(srv, true);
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
    if (b.kind === 'text') {
      if (b.data?.stdout) lines.push(maskText(b.data.stdout));
      if (b.data?.stderr) lines.push(`[stderr]\n${maskText(b.data.stderr)}`);
    } else if (b.kind === 'ls') {
      for (const e of b.data?.entries || []) {
        lines.push(`${e.mode_rwx || '---------'} ${e.is_dir ? '-' : fmtBytes(e.size)} ${e.name}${e.is_dir ? '/' : ''}`);
      }
    } else if (b.kind === 'kv') {
      for (const r of b.data?.rows || []) lines.push(`${r.k}: ${maskText(r.v)}`);
    } else if (b.kind === 'error') {
      lines.push(`[error] ${maskText(b.data?.message || '')}`);
    } else if (b.kind === 'notice') {
      lines.push(maskText(b.data?.text || ''));
    }
  }
  copyText(lines.join('\n'), isPrivacyModeEnabled() ? '已复制脱敏终端输出' : '已复制终端输出');
}

export function notifyTerminalDirSync(srv, resolvedPath) {
  if (!srv || state.filesViewMode !== 'terminal') return;
  rerenderTerminalOutputOnly(srv, false);
}

/* =========================================================================
 * Built-in File Commands + Audited Remote Shell Execution Engine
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

  const parsed = parseTerminalCommandLine(trimmed);
  if (parsed.kind === 'empty') return;

  recordHistory(srv.id, trimmed);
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
    return;
  }

  // Pure local instant commands (no network round-trip)
  if (parsed.kind === 'builtin') {
    if (parsed.command === 'clear') {
      clearTerminalOutput();
      return;
    }
    if (parsed.command === 'pwd') {
      pushBlock(srv.id, {
        kind: 'kv',
        promptPath: startPath,
        command: trimmed,
        status: 'ok',
        data: { rows: [{ k: '当前目录', v: startPath, copy: startPath }] },
      });
      rerenderTerminalOutputOnly(srv, true);
      return;
    }
    if (parsed.command === 'history') {
      pushBlock(srv.id, {
        kind: 'history',
        promptPath: startPath,
        command: trimmed,
        status: 'ok',
        meta: `${getHistory(srv.id).length} 条`,
        data: { items: [...getHistory(srv.id)] },
      });
      rerenderTerminalOutputOnly(srv, true);
      return;
    }
    if (parsed.command === 'help') {
      const target = parsed.args[0];
      if (target) {
        const hit = findTerminalCommand(target);
        if (!hit) {
          pushBlock(srv.id, {
            kind: 'error',
            promptPath: startPath,
            command: trimmed,
            status: 'warn',
            data: {
              message: `未找到命令「${target}」的帮助说明`,
              suggestions: suggestClosestCommands(target).map((c) => c.name),
            },
            actions: [{ label: '查看全部命令', action: 'fm-term-run-inline', attrs: 'data-cmd="help"' }],
          });
        } else {
          pushBlock(srv.id, {
            kind: 'help_cmd',
            promptPath: startPath,
            command: trimmed,
            status: 'ok',
            meta: hit.name,
            data: { name: hit.name },
          });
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
      return;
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
            { k: 'SFTP 只读', v: '已开启（ls / cd / cat / stat / download）', tone: 'ok' },
            { k: '诊断查询', v: caps.allow_diagnostics ? '已开启（tail / find / grep / du / sha256）' : '未开启（可在服务器设置中启用）', tone: caps.allow_diagnostics ? 'ok' : 'warn' },
            { k: '文件写入', v: caps.allow_file_write ? '已开启（mkdir / touch / cp / mv / chmod / tar / extract / upload）' : '只读模式（未开启文件写入）', tone: caps.allow_file_write ? 'ok' : 'warn' },
            { k: '远端删除', v: delOn ? '已解锁（rm 仍需鼠标确认与二次验证）' : '已锁定（防误删保护）', tone: delOn ? 'err' : 'warn' },
            { k: '远程 Shell', v: shOn ? '已开启（支持 run 与 ! 自由命令审计执行）' : '未开启（需安全中心 + 本机远程执行权限）', tone: shOn ? 'ok' : 'warn' },
          ],
        },
        actions: [
          { label: '管理主机权限', action: 'fm-open-perms' },
          { label: '切换删除锁', action: 'fm-toggle-delete-lock' },
        ],
      });
      rerenderTerminalOutputOnly(srv, true);
      return;
    }
    if (parsed.command === 'view') {
      const sub = parsed.invoked === 'grid' || parsed.args[0]?.toLowerCase() === 'grid' ? 'grid' : 'list';
      bridge.setViewMode(sub);
      return;
    }
    if (parsed.command === 'pin') {
      const target = parsed.args[0]
        ? resolveTerminalPath(startPath, parsed.args[0], homePath, state.filesTermPrevPath[srv.id])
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
      return;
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
      return;
    }
    if (parsed.command === 'preview') {
      if (!parsed.args.length) {
        pushBlock(srv.id, {
          kind: 'error',
          promptPath: startPath,
          command: trimmed,
          status: 'warn',
          data: { message: '用法：preview <图片路径>' },
        });
        rerenderTerminalOutputOnly(srv, true);
        return;
      }
      const imgPath = resolveTerminalPath(startPath, parsed.args[0], homePath, state.filesTermPrevPath[srv.id]);
      bridge.openImage(imgPath);
      pushBlock(srv.id, {
        kind: 'notice',
        promptPath: startPath,
        command: trimmed,
        status: 'ok',
        data: { text: `已打开图片预览：${imgPath}` },
      });
      rerenderTerminalOutputOnly(srv, true);
      return;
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

  const finish = (patch) => {
    if (sessionGen !== getSessionGen()) return;
    Object.assign(block, patch);
    state.filesTermRunning = false;
    rerenderTerminalOutputOnly(srv, true);
  };

  try {
    // 1. Remote Shell passthrough (`! <cmd>` / `sh <cmd>`) OR unknown command fallback
    if (parsed.kind === 'shell' || parsed.kind === 'unknown') {
      const shellCmd = parsed.kind === 'shell' ? parsed.shellCommand : trimmed;
      if (!shellCmd) {
        finish({
          kind: 'error',
          status: 'warn',
          data: { message: '请在 `!` 后输入要执行的远端命令，例如 `! df -h` 或 `! du -sh *`' },
        });
        return;
      }
      if (!isRemoteShellEnabled(srv)) {
        const sugg = parsed.kind === 'unknown' ? suggestClosestCommands(parsed.invoked) : [];
        const msg = parsed.kind === 'unknown'
          ? `未识别的内置命令「${parsed.invoked}」。当前主机未开启远端 Shell 自由命令执行（仅可使用内置 SFTP 文件命令）。`
          : '远端 Shell 自由命令未启用：需在「安全中心」开启「允许远程执行 + 允许自定义脚本」，并在当前服务器设置中开启「远程执行」。';
        finish({
          kind: 'error',
          status: 'warn',
          data: { message: msg, suggestions: sugg.map((c) => c.name) },
          actions: [
            { label: '查看命令帮助 (help)', action: 'fm-term-run-inline', attrs: 'data-cmd="help"' },
            { label: '服务器权限设置', action: 'fm-open-perms' },
          ],
        });
        return;
      }

      const r = await api.execRemoteTerminal(srv.id, startPath, shellCmd, 30);
      finish({
        kind: 'text',
        status: r.exit_code === 0 ? 'ok' : 'warn',
        meta: `exit ${r.exit_code} · ${fmtDuration(r.duration_ms)}${r.stdout_truncated || r.stderr_truncated ? ' · 已截断' : ''}`,
        data: {
          stdout: r.stdout || '',
          stderr: r.stderr || '',
          note: r.exit_code === 0 ? '' : `远端命令退出码 ${r.exit_code}`,
        },
      });
      return;
    }

    // 2. Built-in remote file commands
    const args = parsed.args || [];
    const prevPath = state.filesTermPrevPath[srv.id] || null;
    const resolveArg = (raw) => resolveTerminalPath(startPath, raw, homePath, prevPath);

    switch (parsed.command) {
      case 'ls': {
        let showHidden = parsed.invoked === 'la' || state.filesShowHidden;
        let detailed = true;
        const pos = [];
        for (const a of args) {
          if (a === '--short') {
            detailed = false;
          } else if (a.startsWith('-') && a.length > 1) {
            if (a.includes('a') || a.includes('A')) showHidden = true;
            if (a.includes('C')) detailed = false;
            if (a.includes('l')) detailed = true;
          } else {
            pos.push(a);
          }
        }
        const target = pos[0] ? resolveArg(pos[0]) : startPath;
        const res = await api.listRemoteFiles(srv.id, target || '.');
        if (!pos[0] || res.path === state.filesPath) {
          bridge.syncDirState(srv.id, res, false);
        }
        finish({
          kind: 'ls',
          status: 'ok',
          meta: `${(res.entries || []).length} 项`,
          data: { entries: res.entries || [], detailed, showHidden, dirPath: res.path || target },
        });
        return;
      }

      case 'cd': {
        const rawTarget = args[0] || '~';
        const target = resolveArg(rawTarget);
        const res = await api.listRemoteFiles(srv.id, target || '.');
        const nextPath = res.path || '/';
        if (nextPath !== startPath) {
          state.filesTermPrevPath[srv.id] = startPath;
        }
        bridge.syncDirState(srv.id, res, true);
        const entries = res.entries || [];
        const dirs = entries.filter((e) => e.is_dir).length;
        finish({
          kind: 'notice',
          status: 'ok',
          meta: nextPath,
          data: { text: `已进入 ${nextPath}（${dirs} 个文件夹 · ${entries.length - dirs} 个文件）` },
          actions: [{ label: '列出内容 (ls -la)', action: 'fm-term-run-inline', attrs: 'data-cmd="ls -la"' }],
        });
        return;
      }

      case 'tree': {
        const target = args[0] ? resolveArg(args[0]) : startPath;
        const rootRes = await api.listRemoteFiles(srv.id, target || '.');
        const rootPath = rootRes.path || target;
        const top = (rootRes.entries || [])
          .filter((e) => state.filesShowHidden || !e.name.startsWith('.'))
          .sort((a, b) => Number(b.is_dir) - Number(a.is_dir) || a.name.localeCompare(b.name, 'zh'));
        const lines = [];
        const maxSubFetches = 6;
        let subFetched = 0;
        for (let i = 0; i < Math.min(top.length, 60); i += 1) {
          const item = top[i];
          const isLast = i === Math.min(top.length, 60) - 1;
          lines.push({
            prefix: isLast ? '└── ' : '├── ',
            name: item.name,
            path: item.path,
            is_dir: item.is_dir,
            is_script: item.is_script,
            size: item.size,
          });
          if (item.is_dir && subFetched < maxSubFetches) {
            subFetched += 1;
            try {
              const subRes = await api.listRemoteFiles(srv.id, item.path);
              const kids = (subRes.entries || [])
                .filter((e) => state.filesShowHidden || !e.name.startsWith('.'))
                .sort((a, b) => Number(b.is_dir) - Number(a.is_dir) || a.name.localeCompare(b.name, 'zh'))
                .slice(0, 12);
              const branch = isLast ? '    ' : '│   ';
              kids.forEach((k, idx) => {
                lines.push({
                  prefix: `${branch}${idx === kids.length - 1 ? '└── ' : '├── '}`,
                  name: k.name,
                  path: k.path,
                  is_dir: k.is_dir,
                  is_script: k.is_script,
                  size: k.size,
                });
              });
            } catch {
              // ignore unreadable subdirectories
            }
          }
        }
        finish({
          kind: 'tree',
          status: 'ok',
          meta: `${lines.length} 项`,
          data: { rootPath, lines },
        });
        return;
      }

      case 'cat':
      case 'head': {
        const isHead = parsed.command === 'head';
        const { lines: headLines, positional } = isHead ? parseLinesFlag(args, 20) : { lines: 0, positional: args };
        if (!positional.length) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: isHead ? '用法：head [-n 行数] <文件路径>' : '用法：cat <文件路径>' },
          });
          return;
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
          });
          return;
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
          });
          return;
        }
        const allLines = String(res.content || '').split('\n');
        const limit = isHead ? Math.min(500, Math.max(1, headLines)) : MAX_CAT_PREVIEW_LINES;
        const sliced = allLines.slice(0, limit);
        const truncated = allLines.length > sliced.length;
        finish({
          kind: 'text',
          status: 'ok',
          meta: `${fmtBytes(res.size)} · ${allLines.length} 行`,
          data: {
            stdout: sliced.join('\n'),
            note: truncated ? `已展示前 ${sliced.length} 行（共 ${allLines.length} 行），点击下方「在线编辑」可查看完整文件` : '',
          },
          actions: [
            { label: '在线编辑', action: 'fm-edit', attrs: `data-path="${esc(target)}"` },
            { label: '下载', action: 'fm-download', attrs: `data-path="${esc(target)}"` },
          ],
        });
        return;
      }

      case 'tail': {
        const { lines, follow, positional } = parseLinesFlag(args, 50);
        if (!positional.length) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: '用法：tail [-n 行数] [-f] <文件路径>' },
          });
          return;
        }
        const target = resolveArg(positional[0]);
        if (follow) {
          finish({
            kind: 'notice',
            status: 'ok',
            meta: '实时追踪',
            data: { text: `已打开实时日志追踪窗口：${target}（最后 ${lines} 行，每 3 秒刷新）` },
          });
          await bridge.openTail(target, lines);
          bridge.setTailAutoFollow(true);
          return;
        }
        const r = await api.tailRemoteFile(srv.id, target, Math.min(1000, Math.max(10, lines)));
        finish({
          kind: 'text',
          status: 'ok',
          meta: `最后 ${r.lines_requested} 行 · ${fmtBytes(r.size)}`,
          data: { stdout: r.content || '(文件为空)' },
          actions: [
            { label: '实时追踪 (-f)', action: 'fm-tail', attrs: `data-path="${esc(target)}"` },
            { label: '在日志中心打开', action: 'fm-open-in-logs', attrs: `data-path="${esc(target)}"` },
          ],
        });
        return;
      }

      case 'stat':
      case 'du':
      case 'sha256': {
        const isDu = parsed.command === 'du';
        const isSha = parsed.command === 'sha256';
        let computeExtra = isDu || isSha;
        const pos = [];
        for (const a of args) {
          if (a === '-e' || a === '--extra') computeExtra = true;
          else pos.push(a);
        }
        if (!pos.length && !isDu) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: isSha ? '用法：sha256 <文件路径>' : '用法：stat [-e] <路径>' },
          });
          return;
        }
        const target = pos[0] ? resolveArg(pos[0]) : startPath;
        const d = await api.statRemoteFile(srv.id, target, computeExtra);
        const rows = [
          { k: '路径', v: d.path, copy: d.path },
          { k: '类型', v: d.is_dir ? '文件夹' : d.is_symlink ? '符号链接' : '常规文件' },
          { k: '大小', v: d.is_dir ? (d.dir_size_human || '目录（使用 stat -e 或 du 统计）') : `${fmtBytes(d.size)} (${Number(d.size).toLocaleString()} 字节)` },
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
            ...(!computeExtra ? [{ label: d.is_dir ? '统计目录占用 (du)' : '计算 SHA-256', action: 'fm-term-run-inline', attrs: `data-cmd="${esc(`${d.is_dir ? 'du' : 'sha256'} ${quoteTerminalArg(d.path)}`)}"` }] : []),
            { label: '修改权限', action: 'fm-chmod', attrs: `data-path="${esc(d.path)}" data-mode="${esc(d.mode_octal)}"` },
          ],
        });
        return;
      }

      case 'find': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：find <文件名关键词> [起始目录]' } });
          return;
        }
        const query = args[0];
        const basePath = args[1] ? resolveArg(args[1]) : startPath;
        const r = await api.findRemoteFiles(srv.id, basePath, query, 5);
        finish({
          kind: 'find',
          status: 'ok',
          meta: `${r.count} 项`,
          data: { items: r.items || [], query, basePath },
        });
        return;
      }

      case 'grep': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：grep <内容关键词> [起始目录]' } });
          return;
        }
        const query = args[0];
        const basePath = args[1] ? resolveArg(args[1]) : startPath;
        const r = await api.grepRemoteFiles(srv.id, basePath, query);
        finish({
          kind: 'grep',
          status: 'ok',
          meta: `${r.count} 处`,
          data: { matches: r.matches || [], query, basePath },
        });
        return;
      }

      case 'edit': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：edit <文件路径>' } });
          return;
        }
        const target = resolveArg(args[0]);
        let isNew = false;
        const inLocal = (state.filesEntries || []).find((e) => e.path === target);
        if (!inLocal) {
          try {
            const st = await api.statRemoteFile(srv.id, target, false);
            if (st.is_dir) {
              finish({ kind: 'error', status: 'warn', data: { message: `${target} 是文件夹，不能作为文本文件编辑` } });
              return;
            }
          } catch {
            isNew = true;
          }
        } else if (inLocal.is_dir) {
          finish({ kind: 'error', status: 'warn', data: { message: `${target} 是文件夹，不能作为文本文件编辑` } });
          return;
        }
        finish({
          kind: 'notice',
          status: 'ok',
          meta: isNew ? '新建' : '编辑',
          data: { text: `已在在线编辑器中打开：${target}` },
        });
        await bridge.openEditor(target, isNew);
        return;
      }

      case 'mkdir': {
        const names = args.filter((a) => !a.startsWith('-'));
        if (!names.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：mkdir <目录名...>' } });
          return;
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
        await bridge.syncAfterMutation();
        finish({
          kind: 'notice',
          status: 'ok',
          meta: `${created.length} 个目录`,
          data: { text: `已创建目录：${created.join(', ')}` },
        });
        return;
      }

      case 'touch': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：touch <新文件名>' } });
          return;
        }
        const target = resolveArg(args[0]);
        const exists = (state.filesEntries || []).some((e) => e.path === target);
        if (exists) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: `文件 ${target} 已存在，为防止清空原内容已拒绝 touch；请使用 edit 编辑。` },
            actions: [{ label: '在线编辑', action: 'fm-edit', attrs: `data-path="${esc(target)}"` }],
          });
          return;
        }
        const r = await api.writeRemoteFile(srv.id, target, '', false, false);
        await bridge.syncAfterMutation();
        finish({
          kind: 'notice',
          status: 'ok',
          meta: '已创建',
          data: { text: `已创建空文件：${r.path || target}` },
          actions: [{ label: '打开编辑', action: 'fm-edit', attrs: `data-path="${esc(r.path || target)}"` }],
        });
        return;
      }

      case 'cp': {
        if (args.length < 2) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：cp <源路径...> <目标目录>' } });
          return;
        }
        const destDir = resolveArg(args[args.length - 1]);
        const sources = args.slice(0, -1).map(resolveArg);
        const r = await api.copyRemote(srv.id, sources, destDir);
        await bridge.syncAfterMutation();
        const failTxt = (r.failed || []).map((f) => `${f.path}: ${f.error}`).join('\n');
        finish({
          kind: 'text',
          status: r.failed?.length ? 'warn' : 'ok',
          meta: `成功 ${r.succeeded?.length || 0} · 失败 ${r.failed?.length || 0}`,
          data: {
            stdout: (r.succeeded || []).map((p) => `✓ ${p}`).join('\n'),
            stderr: failTxt,
          },
        });
        return;
      }

      case 'mv': {
        if (args.length < 2) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：mv <源路径...> <目标路径或目录>' } });
          return;
        }
        const destRaw = resolveArg(args[args.length - 1]);
        const sources = args.slice(0, -1).map(resolveArg);
        if (sources.length === 1) {
          // Determine whether destRaw is an existing directory (move into dir) or new path (rename)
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
            await bridge.syncAfterMutation();
            finish({
              kind: 'notice',
              status: 'ok',
              meta: '已重命名',
              data: { text: `已重命名：${sources[0]} → ${r.path || destRaw}` },
            });
            return;
          }
        }
        const r = await api.moveRemote(srv.id, sources, destRaw);
        await bridge.syncAfterMutation();
        finish({
          kind: 'text',
          status: r.failed?.length ? 'warn' : 'ok',
          meta: `成功 ${r.succeeded?.length || 0} · 失败 ${r.failed?.length || 0}`,
          data: {
            stdout: (r.succeeded || []).map((p) => `✓ ${p}`).join('\n'),
            stderr: (r.failed || []).map((f) => `${f.path}: ${f.error}`).join('\n'),
          },
        });
        return;
      }

      case 'rename': {
        if (args.length !== 2) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：rename <原名称或路径> <新名称>' } });
          return;
        }
        const oldPath = resolveArg(args[0]);
        const newName = args[1];
        if (newName.includes('/') || newName === '.' || newName === '..') {
          finish({ kind: 'error', status: 'warn', data: { message: '新名称不能包含 / 或 ..（跨目录移动请使用 mv）' } });
          return;
        }
        const newPath = bridge.joinPosix(bridge.parentPosix(oldPath), newName);
        const r = await api.renameRemote(srv.id, oldPath, newPath);
        await bridge.syncAfterMutation();
        finish({
          kind: 'notice',
          status: 'ok',
          meta: '已重命名',
          data: { text: `已重命名：${oldPath} → ${r.path || newPath}` },
        });
        return;
      }

      case 'chmod': {
        if (args.length < 2) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：chmod <八进制权限> <路径...>（如 chmod 0755 deploy.sh）' } });
          return;
        }
        const mode = args[0];
        const paths = args.slice(1).map(resolveArg);
        if (paths.length === 1) {
          const r = await api.chmodRemote(srv.id, paths[0], mode);
          await bridge.syncAfterMutation();
          finish({
            kind: 'notice',
            status: 'ok',
            meta: r.mode_octal || mode,
            data: { text: `权限已更新：${paths[0]} → ${r.mode_octal || mode}` },
          });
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
          });
        }
        return;
      }

      case 'tar': {
        if (args.length < 2) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：tar <归档名.tar.gz> <当前目录内的项1> [更多项...]' } });
          return;
        }
        const archiveName = args[0];
        const names = args.slice(1).map((n) => n.replace(/\/+$/, ''));
        const r = await api.archiveRemote(srv.id, startPath, names, archiveName);
        await bridge.syncAfterMutation();
        finish({
          kind: 'notice',
          status: 'ok',
          meta: '打包完成',
          data: { text: `已创建服务端归档：${r.path}` },
          actions: [{ label: '下载归档', action: 'fm-download', attrs: `data-path="${esc(r.path)}"` }],
        });
        return;
      }

      case 'extract': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：extract <压缩包路径> [目标目录]' } });
          return;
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
          finish({ kind: 'notice', status: 'info', data: { text: '已取消解压操作' } });
          return;
        }
        const r = await api.extractRemote(srv.id, archPath, destDir);
        await bridge.syncAfterMutation();
        finish({
          kind: 'notice',
          status: 'ok',
          meta: `${r.entries} 项`,
          data: { text: `安全解压完成（共 ${r.entries} 项）→ ${r.dest_dir}` },
          actions: [{ label: '进入解压目录', action: 'fm-term-cd-click', attrs: `data-path="${esc(r.dest_dir)}"` }],
        });
        return;
      }

      case 'download': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：download <路径...>' } });
          return;
        }
        if (args.length === 1) {
          const target = resolveArg(args[0]);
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
            finish({ kind: 'notice', status: 'ok', meta: '开始下载', data: { text: `正在下载文件：${target}（查看右下角传输进度）` } });
            bridge.downloadSingle(target);
            return;
          }
          const parent = bridge.parentPosix(target);
          const name = target.split('/').filter(Boolean).pop();
          finish({ kind: 'notice', status: 'ok', meta: '流式打包', data: { text: `正在流式打包下载目录：${target}` } });
          await bridge.downloadArchive(parent, [name], `${name}.tar.gz`);
          return;
        }
        const resolvedPaths = args.map(resolveArg);
        const parents = new Set(resolvedPaths.map((p) => bridge.parentPosix(p)));
        if (parents.size > 1) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: '批量流式打包下载要求所有项目位于同一目录下' },
          });
          return;
        }
        const sharedParent = [...parents][0] || startPath;
        const cleanNames = resolvedPaths
          .map((p) => p.split('/').filter(Boolean).pop())
          .filter(Boolean);
        finish({ kind: 'notice', status: 'ok', meta: '流式打包', data: { text: `正在流式打包下载 ${cleanNames.length} 项：${cleanNames.join(', ')}` } });
        await bridge.downloadArchive(sharedParent, cleanNames, `${cleanNames.length}-items.tar.gz`);
        return;
      }

      case 'run': {
        if (!args.length) {
          finish({ kind: 'error', status: 'warn', data: { message: '用法：run <脚本路径> [参数...]' } });
          return;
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
          finish({ kind: 'notice', status: 'info', data: { text: '已取消执行脚本' } });
          return;
        }
        const r = await api.runRemoteScript(srv.id, scriptPath, scriptArgs, 180);
        await bridge.syncAfterMutation();
        finish({
          kind: 'text',
          status: r.exit_code === 0 ? 'ok' : 'warn',
          meta: `exit ${r.exit_code} · ${fmtDuration(r.duration_ms)}`,
          data: { stdout: r.stdout || '', stderr: r.stderr || '' },
        });
        return;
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
          finish({ kind: 'error', status: 'warn', data: { message: '用法：rm [-r] <路径...>' } });
          return;
        }
        if (!bridge.isDeleteAllowed()) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: '远端删除总开关当前已锁定（防误删保护）。请先点击顶部「删除已锁」解锁后再执行 rm。' },
            actions: [{ label: '解锁远端删除', action: 'fm-toggle-delete-lock' }],
          });
          return;
        }
        if (!srv.capabilities?.allow_file_delete) {
          finish({
            kind: 'error',
            status: 'warn',
            data: { message: `当前服务器「${displayName(srv)}」未开启远端删除权限（allow_file_delete = false）。` },
            actions: [{ label: '前往服务器权限设置', action: 'fm-open-perms' }],
          });
          return;
        }
        const targets = pos.map(resolveArg);
        const ok = await askConfirm({
          title: targets.length === 1
            ? `确认删除「${targets[0].split('/').pop() || targets[0]}」？`
            : `确认批量删除 ${targets.length} 项？`,
          desc: `将永久删除：${targets.join(', ')}${recursive ? '（含子目录内容）' : ''}。关键系统目录受永久硬保护。`,
          okText: '确认删除',
          danger: true,
        });
        if (!ok) {
          finish({ kind: 'notice', status: 'info', data: { text: '已取消删除操作' } });
          return;
        }
        if (targets.length === 1) {
          const r = await api.deleteRemote(srv.id, targets[0], recursive);
          await bridge.syncAfterMutation();
          finish({
            kind: 'notice',
            status: 'ok',
            meta: `已删 ${r.deleted_count} 项`,
            data: { text: `已永久删除：${r.path}（共 ${r.deleted_count} 项）` },
          });
        } else {
          const r = await api.batchDeleteRemote(srv.id, targets, recursive);
          await bridge.syncAfterMutation();
          finish({
            kind: 'text',
            status: r.failed?.length ? 'warn' : 'ok',
            meta: `已删 ${r.succeeded?.length || 0} · 失败 ${r.failed?.length || 0}`,
            data: {
              stdout: (r.succeeded || []).map((p) => `✓ 已删除 ${p}`).join('\n'),
              stderr: (r.failed || []).map((f) => `${f.path}: ${f.error}`).join('\n'),
            },
          });
        }
        return;
      }

      default:
        finish({
          kind: 'error',
          status: 'warn',
          data: { message: `暂不支持命令：${parsed.command}` },
        });
    }
  } catch (e) {
    if (e?.staleSession || e?.status === 401) {
      state.filesTermRunning = false;
      return;
    }
    if (e?.cancelled) {
      finish({ kind: 'notice', status: 'info', data: { text: '已取消身份验证，命令未执行' } });
      return;
    }
    finish({
      kind: 'error',
      status: 'err',
      data: {
        message: humanizeError(e?.message || '命令执行失败'),
        tech: e?.message || '',
      },
    });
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
