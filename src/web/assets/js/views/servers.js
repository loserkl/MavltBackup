import { displayName, maskedEndpoint, maskText, privateEndpoint, privateText } from '../privacy.js';
import { api } from '../api.js';
import { state } from '../store.js';
import {
  authText,
  esc,
  fmtBytes,
  fmtDuration,
  fmtTime,
  humanizeError,
  humanPolicy,
  ICONS,
} from '../formatters.js';
import { askConfirm, toast } from '../ui/modal.js';

/**
 * Server Operations, Dedicated Server Log Center (Zero Inline JS).
 */

const DIAG_PRESETS = [
  { key: 'disk_hogs', label: '目录占用 (du)' },
  { key: 'docker_ps', label: 'Docker 容器' },
  { key: 'common_services', label: '核心服务' },
  { key: 'listening_ports', label: '监听端口' },
  { key: 'memory_detail', label: '内存排行' },
  { key: 'disk_inodes', label: 'Inode' },
  { key: 'socket_summary', label: '网络连接' },
  { key: 'crontab_list', label: '定时任务' },
  { key: 'systemd_failed', label: '异常服务' },
  { key: 'recent_logins', label: '登录记录' },
  { key: 'network_ifaces', label: '网卡路由' },
  { key: 'recent_logs', label: '系统日志' },
];

const PINNED_LOGS_KEY = 'mavltbackup_srv_pinned_logs_v1';

function usageClass(pct) {
  const n = Number(pct || 0);
  if (n >= 90) return 'err';
  if (n >= 75) return 'warn';
  return 'ok';
}

function fmtGbFromMb(mb) {
  const n = Number(mb || 0);
  if (n >= 1024) return `${(n / 1024).toFixed(1)} GB`;
  return `${n} MB`;
}

function fmtKbHuman(kb) {
  return fmtBytes(Number(kb || 0) * 1024);
}

function getPinnedLogs(serverId) {
  try {
    const all = JSON.parse(localStorage.getItem(PINNED_LOGS_KEY) || '{}');
    return Array.isArray(all[serverId]) ? all[serverId] : [];
  } catch {
    return [];
  }
}

function savePinnedLogs(serverId, list) {
  try {
    const all = JSON.parse(localStorage.getItem(PINNED_LOGS_KEY) || '{}');
    all[serverId] = list.slice(0, 15);
    localStorage.setItem(PINNED_LOGS_KEY, JSON.stringify(all));
  } catch {}
}

export function togglePinServerLogPath(serverId, path) {
  const clean = String(path || '').trim();
  if (!serverId || !clean.startsWith('/')) {
    toast('请输入以 / 开头的完整日志路径', 'err');
    return;
  }
  const list = getPinnedLogs(serverId);
  const idx = list.indexOf(clean);
  if (idx >= 0) {
    list.splice(idx, 1);
    savePinnedLogs(serverId, list);
    toast('已取消收藏此日志路径');
  } else {
    list.unshift(clean);
    savePinnedLogs(serverId, list);
    toast(`已收藏日志：${clean}`, 'ok');
  }
  renderServersView();
}

export function getSelectedServer() {
  if (!state.servers.length) return null;
  const found = state.servers.find((s) => s.id === state.selectedServerId);
  if (found) return found;
  state.selectedServerId = state.servers[0].id;
  return state.servers[0];
}

export function selectServer(serverId, autoFetch = true) {
  if (state.selectedServerId !== serverId) {
    stopServerLogFollow(false);
  }
  state.selectedServerId = serverId;
  renderServersView();
  if (!autoFetch || !serverId) return;
  if (state.serverSubTab === 'logs') {
    ensureServerLogSourcesAndFetch(serverId);
  } else if (!state.serverMetrics[serverId] && !state.serverMetricsLoading[serverId]) {
    loadServerMetrics(serverId);
  }
}

export function setServerSubTab(tab, opts = {}) {
  state.serverSubTab = tab || 'monitor';
  if (state.serverSubTab !== 'logs') {
    stopServerLogFollow(false);
  }
  const cur = getSelectedServer();
  if (cur && state.serverSubTab === 'logs') {
    if (opts.kind && opts.target) {
      state.serverLogActive[cur.id] = {
        kind: opts.kind,
        target: opts.target,
        label: opts.label || opts.target,
      };
    }
    renderServersView();
    ensureServerLogSourcesAndFetch(cur.id, Boolean(opts.kind && opts.target));
    return;
  }
  renderServersView();
  if (cur && state.serverSubTab === 'monitor' && !state.serverMetrics[cur.id] && !state.serverMetricsLoading[cur.id]) {
    loadServerMetrics(cur.id);
  }
}

export function openDockerContainerLogs(serverId, containerName) {
  if (!serverId || !containerName) return;
  state.selectedServerId = serverId;
  setServerSubTab('logs', {
    kind: 'docker',
    target: containerName,
    label: `容器 · ${containerName}`,
  });
}

export function openServerLogsForPath(serverId, filePath = '') {
  if (serverId) state.selectedServerId = serverId;
  if (filePath && filePath.startsWith('/')) {
    setServerSubTab('logs', {
      kind: 'file',
      target: filePath,
      label: filePath.split('/').pop() || filePath,
    });
  } else {
    setServerSubTab('logs');
  }
}

/* =========================================================================
 * Server Log Center Rendering & Fetching
 * ========================================================================= */
function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function renderFormattedLogLines(text, keyword) {
  if (!text) return '<div class="term-zero">当前筛选条件下暂无日志输出</div>';
  const lines = maskText(text).split(/\r?\n/);
  // Trim single trailing newline
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  if (!lines.length) return '<div class="term-zero">当前筛选条件下暂无日志输出</div>';

  const kwClean = String(keyword || '').trim();
  const kwRe = kwClean ? new RegExp(`(${escapeRegExp(kwClean)})`, 'gi') : null;

  return lines
    .map((raw, idx) => {
      const lower = raw.toLowerCase();
      let cls = '';
      if (/\b(error|err|fatal|crit|emerg|panic|exception|failed|traceback)\b/.test(lower)) cls = 'err';
      else if (/\b(warn|warning)\b/.test(lower)) cls = 'warn';
      let safe = esc(raw);
      if (kwRe) {
        safe = safe.replace(kwRe, '<mark class="sl-hl">$1</mark>');
      }
      return `<div class="sl-line ${cls}"><span class="sl-ln">${idx + 1}</span><span class="sl-txt">${safe}</span></div>`;
    })
    .join('');
}

function serverLogContent(res, keyword, loading = false) {
  if (res?.error) {
    return `<div class="err-human" style="margin:14px"><strong>读取失败</strong>${esc(maskText(humanizeError(res.error)))}<div class="err-tech mono">${esc(maskText(res.error))}</div></div>`;
  }
  if (res) return renderFormattedLogLines(res.content, keyword);
  return loading
    ? '<div class="modal-loader" style="color:#94a3b8;height:100%"><span class="spin-ring lg"></span><span>正在读取服务器日志…</span></div>'
    : '<div class="term-zero">点击左侧任意服务、日志文件或 Docker 容器即可查看</div>';
}

function serverLogStats(res) {
  return res && !res.error ? `${res.line_count} 行 · ${fmtDuration(res.duration_ms)}` : '';
}

function renderServerLogsTab(active) {
  const sid = active.id;
  const src = state.serverLogSources[sid];
  const srcLoading = !!state.serverLogSourcesLoading[sid];
  const cur = state.serverLogActive[sid] || null;
  const res = state.serverLogResult[sid] || null;
  const logLoading = !!state.serverLogLoading[sid];
  const opt = state.serverLogOptions;
  const pinned = getPinnedLogs(sid);

  const isAct = (kind, target) => cur && cur.kind === kind && cur.target === target;

  const quickItems = [
    { kind: 'journal', target: 'errors', label: '系统报错 (err)', show: !src || src.has_journalctl },
    { kind: 'journal', target: 'system', label: '系统全部日志', show: !src || src.has_journalctl },
    { kind: 'dmesg', target: 'dmesg', label: '内核 dmesg', show: true },
  ].filter((x) => x.show);

  const sidebarBody = srcLoading && !src
    ? `<div class="modal-loader" style="padding:28px 12px"><span class="spin-ring"></span><span class="muted">扫描日志源…</span></div>`
    : `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title">
          <span>快捷日志</span>
          <button type="button" class="link-btn" style="font-size:11px" data-action="srv-log-rediscover" data-id="${esc(sid)}">刷新源</button>
        </div>
        ${quickItems.map((it) => `
          <button type="button" class="srv-log-src-btn ${isAct(it.kind, it.target) ? 'active' : ''}" data-action="srv-log-pick" data-id="${esc(sid)}" data-kind="${it.kind}" data-target="${esc(it.target)}" data-label="${esc(it.label)}">
            <span class="srv-log-src-lbl">${esc(it.label)}</span>
          </button>`).join('')}
      </div>

      ${pinned.length ? `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title"><span>收藏路径</span></div>
        ${pinned.map((p) => `
          <div class="fm-pin-row">
            <button type="button" class="srv-log-src-btn ${isAct('file', p) ? 'active' : ''}" data-action="srv-log-pick" data-id="${esc(sid)}" data-kind="file" data-target="${esc(p)}" data-label="${esc(p)}" title="${esc(maskText(p))}">
              <span class="srv-log-src-lbl mono">${esc(maskText(p.split('/').pop() || p))}</span>
            </button>
            <button type="button" class="fm-pin-del" data-action="srv-log-pin" data-id="${esc(sid)}" data-path="${esc(p)}" title="取消收藏">✕</button>
          </div>`).join('')}
      </div>` : ''}

      ${src?.files?.length ? `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title"><span>日志文件</span><span class="num">${src.files.length}</span></div>
        ${src.files.map((f) => `
          <button type="button" class="srv-log-src-btn ${isAct('file', f.path) ? 'active' : ''}" data-action="srv-log-pick" data-id="${esc(sid)}" data-kind="file" data-target="${esc(f.path)}" data-label="${esc(f.label)}" title="${esc(maskText(f.path))}">
            <span class="srv-log-src-lbl mono">${esc(maskText(f.label))}</span>
            <span class="srv-log-src-meta num">${fmtBytes(f.size_bytes)}</span>
          </button>`).join('')}
      </div>` : ''}

      ${src?.services?.length ? `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title"><span>系统服务</span><span class="num">${src.services.length}</span></div>
        ${src.services.map((s) => `
          <button type="button" class="srv-log-src-btn ${isAct('journal', s.name) ? 'active' : ''}" data-action="srv-log-pick" data-id="${esc(sid)}" data-kind="journal" data-target="${esc(s.name)}" data-label="${esc(s.name)}">
            <span class="srv-log-src-lbl mono">${esc(maskText(s.name))}</span>
            <span class="jc-dot ${s.state === 'failed' ? 'err' : 'ok'}" title="${esc(s.state)}"></span>
          </button>`).join('')}
      </div>` : ''}

      ${src?.docker_containers?.length ? `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title"><span>Docker 容器</span><span class="num">${src.docker_containers.length}</span></div>
        ${src.docker_containers.map((c) => `
          <button type="button" class="srv-log-src-btn ${isAct('docker', c.name) ? 'active' : ''}" data-action="srv-log-pick" data-id="${esc(sid)}" data-kind="docker" data-target="${esc(c.name)}" data-label="容器 · ${esc(c.name)}">
            <span class="srv-log-src-lbl mono">${esc(maskText(c.name))}</span>
            <span class="jc-dot ${c.state === 'running' ? 'ok' : ''}"></span>
          </button>`).join('')}
      </div>` : ''}
    `;

  const isPinnedCur = cur?.kind === 'file' && pinned.includes(cur.target);

  return `
    <div class="srv-log-workbench">
      <aside class="panel-box srv-log-sidebar">
        <div class="srv-log-custom">
          <input id="srv-log-custom-path" class="mono" value="${cur?.kind === 'file' ? esc(cur.target) : ''}" placeholder="/var/log/app.log" />
          <button type="button" class="btn btn-soft btn-xs" data-action="srv-log-open-custom" data-id="${esc(sid)}">查看</button>
        </div>
        <div class="srv-log-src-scroll">${sidebarBody}</div>
      </aside>

      <div class="panel-box srv-log-viewer">
        <div class="srv-log-toolbar">
          <div class="srv-log-toolbar-l">
            <div class="seg-rect">
              <button type="button" class="sr-b ${opt.level === 'all' ? 'active' : ''}" data-action="srv-log-level" data-level="all">全部</button>
              <button type="button" class="sr-b ${opt.level === 'error' ? 'active' : ''}" data-action="srv-log-level" data-level="error">ERROR</button>
              <button type="button" class="sr-b ${opt.level === 'warn' ? 'active' : ''}" data-action="srv-log-level" data-level="warn">WARN</button>
            </div>
            <input id="srv-log-kw" class="srv-log-kw" value="${esc(opt.keyword)}" placeholder="过滤关键词，回车查询…" />
            <div class="seg-rect">
              ${[100, 200, 500, 1000].map((n) => `<button type="button" class="sr-b ${Number(opt.lines) === n ? 'active' : ''}" data-action="srv-log-lines" data-lines="${n}">${n}行</button>`).join('')}
            </div>
          </div>
          <div class="srv-log-toolbar-r">
            <label class="sw-lab" title="每 3 秒自动拉取最新日志">
              <span>追踪</span>
              <input type="checkbox" class="sw sm" data-change="srv-log-follow" ${opt.autoFollow ? 'checked' : ''} />
            </label>
            <label class="sw-lab">
              <span>换行</span>
              <input type="checkbox" class="sw sm" data-change="srv-log-wrap" ${opt.wrap ? 'checked' : ''} />
            </label>
            <button type="button" class="btn btn-soft btn-xs ${logLoading ? 'is-loading' : ''}" data-action="srv-log-refresh" data-id="${esc(sid)}" ${logLoading ? 'disabled' : ''}>刷新</button>
            <button type="button" class="btn btn-ghost btn-xs" title="复制脱敏日志" data-action="srv-log-copy" data-id="${esc(sid)}" ${res?.content ? '' : 'disabled'}>复制</button>
            <button type="button" class="btn btn-ghost btn-xs" title="下载脱敏日志" data-action="srv-log-download" data-id="${esc(sid)}" ${res?.content ? '' : 'disabled'}>下载</button>
          </div>
        </div>

        <div id="srv-log-body" class="srv-log-body ${opt.wrap ? 'wrap' : ''}">
          ${logLoading && res ? '<div class="fm-loading-bar"></div>' : ''}
          ${serverLogContent(res, opt.keyword, logLoading)}
        </div>

        <div class="srv-log-foot muted num">
          <div style="display:flex;align-items:center;gap:10px;min-width:0">
            <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(maskText(res?.title || cur?.label || '未选择日志源'))}</span>
            ${cur?.kind === 'file' ? `<button type="button" class="link-btn" style="font-size:11.5px" data-action="srv-log-pin" data-id="${esc(sid)}" data-path="${esc(cur.target)}">${isPinnedCur ? '★ 已收藏' : '☆ 收藏路径'}</button>` : ''}
          </div>
          <div style="display:flex;align-items:center;gap:10px;flex-shrink:0">
            ${opt.autoFollow ? '<span class="live-pill"><span class="live-dot ok"></span>3s 追踪中</span>' : ''}
            <span id="srv-log-stats">${esc(serverLogStats(res))}</span>
          </div>
        </div>
      </div>
    </div>`;
}

async function ensureServerLogSourcesAndFetch(serverId, forceFetchActive = false) {
  if (!state.servers.find((s) => s.id === serverId)?.capabilities?.allow_diagnostics) return;
  if (!state.serverLogSources[serverId] && !state.serverLogSourcesLoading[serverId]) {
    state.serverLogSourcesLoading[serverId] = true;
    renderServersView();
    try {
      state.serverLogSources[serverId] = await api.getServerLogSources(serverId);
    } catch (e) {
      if (e.staleSession || e.status === 401) return;
      toast('扫描日志源失败：' + humanizeError(e.message), 'err');
      state.serverLogSources[serverId] = { has_journalctl: true, services: [], files: [], docker_containers: [] };
    } finally {
      state.serverLogSourcesLoading[serverId] = false;
    }
  }
  if (!state.serverLogActive[serverId]) {
    const src = state.serverLogSources[serverId];
    if (src?.has_journalctl) {
      state.serverLogActive[serverId] = { kind: 'journal', target: 'errors', label: '系统报错 (err)' };
    } else if (src?.files?.length) {
      state.serverLogActive[serverId] = { kind: 'file', target: src.files[0].path, label: src.files[0].label };
    } else {
      state.serverLogActive[serverId] = { kind: 'dmesg', target: 'dmesg', label: '内核 dmesg' };
    }
  }
  renderServersView();
  if (forceFetchActive || !state.serverLogResult[serverId]) {
    await fetchActiveServerLog(serverId);
  }
}

export async function rediscoverServerLogSources(serverId) {
  if (!serverId) return;
  delete state.serverLogSources[serverId];
  await ensureServerLogSourcesAndFetch(serverId, false);
  toast('已刷新日志源列表', 'ok');
}

export async function pickServerLogSource(serverId, kind, target, label = '') {
  if (!serverId || !kind) return;
  state.serverLogActive[serverId] = { kind, target, label: label || target };
  delete state.serverLogResult[serverId];
  renderServersView();
  await fetchActiveServerLog(serverId);
}

export async function fetchActiveServerLog(serverId, silent = false) {
  const sid = serverId || getSelectedServer()?.id;
  if (!sid) {
    return;
  }
  if (!state.servers.find((s) => s.id === sid)?.capabilities?.allow_diagnostics) {
    return;
  }
  const active = state.serverLogActive[sid];
  if (!active) {
    return;
  }
  const request = Symbol();
  state.serverLogLoading[sid] = request;
  const current = () => state.serverLogLoading[sid] === request;
  if (!silent) {
    renderServersView();
  }
  try {
    const opt = state.serverLogOptions;
    const res = await api.readServerLog(
      sid,
      {
        kind: active.kind,
        target: active.target,
        lines: Number(opt.lines) || 200,
        keyword: opt.keyword || null,
        level: opt.level === 'all' ? null : opt.level,
      },
      silent ? { background: true } : {},
    );
    if (current()) state.serverLogResult[sid] = res;
  } catch (e) {
    if (!current() || e.staleSession) {
      return;
    }
    state.serverLogResult[sid] = { error: e.message };
    if (!silent) {
      toast('读取日志失败：' + humanizeError(e.message), 'err');
    }
  } finally {
    if (current()) {
      delete state.serverLogLoading[sid];
      if (state.selectedServerId === sid && state.serverSubTab === 'logs') {
        if (!silent) renderServersView();
        const box = document.getElementById('srv-log-body');
        if (silent && box) {
          // Keep unsubmitted paths, filter text, focus and the source list in place.
          const result = state.serverLogResult[sid];
          box.innerHTML = serverLogContent(result, state.serverLogOptions.keyword);
          document.getElementById('srv-log-stats').textContent = serverLogStats(result);
          for (const btn of document.querySelectorAll('[data-action="srv-log-copy"], [data-action="srv-log-download"]')) {
            btn.disabled = !result?.content;
          }
        }
        if (box) box.scrollTop = box.scrollHeight;
      }
    }
  }
}

export function setServerLogOption(patch, refetch = true) {
  Object.assign(state.serverLogOptions, patch);
  renderServersView();
  if (refetch) {
    const cur = getSelectedServer();
    if (cur) fetchActiveServerLog(cur.id);
  }
}

let srvLogFollowTimer = null;

export function setServerLogFollow(on) {
  state.serverLogOptions.autoFollow = !!on;
  if (srvLogFollowTimer) {
    clearInterval(srvLogFollowTimer);
    srvLogFollowTimer = null;
  }
  if (state.serverLogOptions.autoFollow) {
    srvLogFollowTimer = setInterval(() => {
      if (document.hidden || document.body.inert) return;
      if (state.currentView !== 'servers' || state.serverSubTab !== 'logs') return;
      const cur = getSelectedServer();
      if (cur && !state.serverLogLoading[cur.id]) {
        fetchActiveServerLog(cur.id, true);
      }
    }, 3000);
    toast('已开启 3 秒实时追踪', 'ok');
  }
  renderServersView();
}

export function stopServerLogFollow(rerender = false) {
  state.serverLogOptions.autoFollow = false;
  if (srvLogFollowTimer) {
    clearInterval(srvLogFollowTimer);
    srvLogFollowTimer = null;
  }
  if (rerender) renderServersView();
}

export function downloadActiveServerLog(serverId) {
  const sid = serverId || getSelectedServer()?.id;
  const res = sid ? state.serverLogResult[sid] : null;
  if (!res?.content) return;
  const nameBase = maskText(res.target || 'server').replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '') || 'server';
  const blob = new Blob([maskText(res.content)], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${nameBase}.log`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast(`已导出 ${nameBase}.log`, 'ok');
}

/* =========================================================================
 * Main Server Ops Workbench Renderer
 * ========================================================================= */
export function renderServersView() {
  const badge = document.getElementById('badge-servers');
  if (badge) badge.textContent = String(state.servers.length);

  const listEl = document.getElementById('servers-list-panel');
  const stageEl = document.getElementById('servers-ops-stage');
  if (!listEl || !stageEl) return;

  const q = (document.getElementById('srv-search')?.value || '').trim().toLowerCase();
  const filtered = state.servers.filter((s) => {
    if (!q) return true;
    return `${s.name} ${s.id} ${s.group || ''} ${(s.tags || []).join(' ')} ${s.ssh.host} ${s.ssh.username}`
      .toLowerCase()
      .includes(q);
  });

  if (!state.servers.length) {
    listEl.innerHTML = `
      <div class="zero-box" style="padding:36px 18px">
        <p style="margin:0;font-weight:650;color:var(--ink)">暂无服务器</p>
        <p class="muted" style="margin:0">添加后即可体检、看日志与管理文件</p>
        <button type="button" class="btn btn-primary btn-sm" style="margin-top:6px" data-action="open-server-modal">+ 添加服务器</button>
      </div>`;
    stageEl.innerHTML = `
      <div class="panel-box zero-box" style="min-height:420px">
        <div class="guide-ico subtle" style="margin-bottom:4px">${ICONS.server}</div>
        <p style="font-size:15.5px;font-weight:700;color:var(--ink);margin:0">添加第一台服务器</p>
        <p class="muted" style="margin:0;max-width:360px">一站式查看资源监控、服务与容器日志、快捷诊断和远程文件。</p>
        <button type="button" class="btn btn-primary" style="margin-top:8px" data-action="open-server-modal">+ 添加服务器</button>
      </div>`;
    return;
  }

  const active = getSelectedServer();
  listEl.innerHTML = filtered.length
    ? filtered
        .map((s) => {
          const isSel = active && s.id === active.id;
          const m = state.serverMetrics[s.id];
          const maxDisk = m?.disks?.length ? Math.max(...m.disks.map((d) => d.use_pct)) : null;
          const dotCls = m
            ? m.error
              ? 'err'
              : maxDisk !== null && maxDisk >= 90
                ? 'warn'
                : 'ok'
            : '';
          return `
            <button type="button" class="srv-list-item ${isSel ? 'active' : ''}" data-action="srv-select" data-id="${esc(s.id)}">
              <div class="srv-item-top">
                <span class="srv-item-name">
                  <span class="jc-dot ${dotCls}"></span>
                  <span>${esc(displayName(s))}</span>
                </span>
                <span class="inline-badge ok">托管</span>
              </div>
              <div class="srv-item-sub mono num">${maskedEndpoint(s.ssh)}</div>
              <div class="srv-item-meta">
                <span>${s.group ? esc(maskText(s.group)) : '默认'}</span>
                <span>${s.ssh.jump_host ? '经跳板机' : '直连'}</span>
              </div>
            </button>`;
        })
        .join('')
    : '<div class="zero-box" style="padding:28px 16px">无匹配服务器</div>';

  if (!active) return;

  const m = state.serverMetrics[active.id];
  const loading = !!state.serverMetricsLoading[active.id];
  const diagOut = state.serverDiagOutput[active.id];
  const diagLoading = !!state.serverDiagLoading[active.id];
  const tab = state.serverSubTab || 'monitor';

  const tagsHtml = (active.tags || [])
    .map((t) => `<span class="inline-badge neutral">${esc(maskText(t))}</span>`)
    .join('');

  let tabContentHtml = '';

  if (!active.capabilities?.allow_diagnostics && !(tab === 'diag' && active.capabilities?.allow_remote_exec)) {
    tabContentHtml = `
      <div class="panel-box zero-box">
        <strong>未开启远程诊断与日志</strong>
        <p class="muted">可直接测试连接或使用文件管理。如需查看监控、日志与快检，请在服务器权限中开启远程诊断。</p>
      </div>`;
  } else if (tab === 'logs') {
    tabContentHtml = renderServerLogsTab(active);
  } else if (tab === 'diag') {
    const duDefault = active.default_path || '/';
    const diagConsoleHtml = diagLoading
      ? '<div class="modal-loader" style="color:#94a3b8;padding:48px 20px"><span class="spin-ring lg"></span><span>正在执行只读诊断…</span></div>'
      : diagOut
        ? diagOut.error
          ? `<div class="err-human" style="margin:8px"><strong>执行失败</strong>${esc(maskText(humanizeError(diagOut.error)))}<div class="err-tech mono">${esc(maskText(diagOut.error))}</div></div>`
          : `<pre class="srv-diag-pre">${esc(maskText((diagOut.stdout || '') + (diagOut.stderr ? `\n[stderr]\n${diagOut.stderr}` : '') || '(无输出)'))}</pre>`
        : '<div class="term-zero">点击上方快检按钮，或输入安全只读命令排查状态</div>';

    tabContentHtml = `
      <div class="panel-box">
        <div class="panel-head">
          <span>快捷诊断</span>
          <div class="tb-group">
            ${diagOut && !diagOut.error ? `<span class="inline-badge ${diagOut.exit_code === 0 ? 'ok' : 'warn'}">${esc(maskText(diagOut.title))} · exit ${diagOut.exit_code} · ${fmtDuration(diagOut.duration_ms)}</span>` : ''}
            ${diagOut?.stdout ? `<button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(maskText(diagOut.stdout))}" data-label="已复制脱敏输出">复制</button>` : ''}
          </div>
        </div>
        <div class="srv-diag-tools">
          <div class="srv-diag-pills">
            ${DIAG_PRESETS.map((p) => `<button type="button" class="qp-btn ${diagOut?.action === p.key ? 'active' : ''}" data-action="srv-diagnose" data-id="${esc(active.id)}" data-diag="${p.key}" ${diagLoading ? 'disabled' : ''}>${esc(p.label)}</button>`).join('')}
          </div>
          <div class="srv-diag-inputs">
            <div class="srv-mini-in">
              <span class="muted">du 目录</span>
              <input id="srv-du-path" class="mono" value="${esc(duDefault)}" placeholder="/" />
            </div>
            <div class="srv-cmd-in">
              <input id="srv-custom-cmd" class="mono" placeholder="输入安全只读命令（如 ls -lah /opt、uptime），自动拦截高危命令…" />
              <button type="button" class="btn btn-soft btn-sm" data-action="srv-run-custom-cmd" data-id="${esc(active.id)}" ${diagLoading ? 'disabled' : ''}>执行</button>
            </div>
          </div>
        </div>
        <div class="term-out srv-diag-out" style="max-height:460px">${diagConsoleHtml}</div>
      </div>`;
  } else {
    // MONITOR TAB
    if (loading && !m) {
      tabContentHtml = `
        <div class="srv-kpi-grid">
          ${Array.from({ length: 4 }).map(() => `
            <div class="m-card">
              <div class="skel skel-bar sm" style="width:45%"></div>
              <div class="skel skel-bar" style="height:24px;width:55%;margin:12px 0 10px"></div>
              <div class="skel skel-bar sm" style="width:82%"></div>
            </div>`).join('')}
        </div>
        <div class="panel-box srv-refresh-bar">
          <div class="fm-loading-bar"></div>
          <div class="modal-loader" style="padding:36px 20px">
            <span class="spin-ring lg"></span>
            <span>正在采集 CPU / 内存 / 磁盘 / 容器状态…</span>
          </div>
        </div>`;
    } else if (m?.error) {
      tabContentHtml = `
        <div class="err-human">
          <strong>体检采集失败</strong>
          ${esc(maskText(humanizeError(m.error)))}
          <div class="err-tech mono">${esc(maskText(m.error))}</div>
        </div>`;
    } else if (m) {
      const maxDisk = m.disks?.length ? m.disks[0] : null;
      const cpuPct = m.cpu_usage_pct !== null && m.cpu_usage_pct !== undefined ? m.cpu_usage_pct : null;
      const cpuBarPct = cpuPct !== null ? cpuPct : Math.min(100, Math.round(((m.load_avg?.[0] || 0) / Math.max(1, m.cpu_cores)) * 100));

      tabContentHtml = `
        <div class="srv-kpi-grid">
          <div class="m-card">
            <div class="m-label">CPU 与负载</div>
            <div class="m-val num">${cpuPct !== null ? `${cpuPct}%` : `${Number(m.load_avg?.[0] || 0).toFixed(2)}`}</div>
            <div class="srv-bar-track"><div class="srv-bar-fill ${usageClass(cpuBarPct)}" style="width:${Math.min(100, Math.max(2, cpuBarPct))}%"></div></div>
            <div class="m-sub num">${m.cpu_cores} 核 · ${(m.load_avg || [0, 0, 0]).map((v) => Number(v).toFixed(2)).join(' / ')}</div>
          </div>

          <div class="m-card">
            <div class="m-label">内存占用</div>
            <div class="m-val num">${m.mem_total_mb ? `${m.mem_usage_pct}%` : '—'}</div>
            <div class="srv-bar-track"><div class="srv-bar-fill ${usageClass(m.mem_usage_pct)}" style="width:${Math.min(100, Math.max(2, m.mem_usage_pct || 0))}%"></div></div>
            <div class="m-sub num">${m.mem_total_mb ? `${fmtGbFromMb(m.mem_used_mb)} / ${fmtGbFromMb(m.mem_total_mb)}` : '—'}${m.swap_total_mb ? ` · Swap ${fmtGbFromMb(m.swap_used_mb)}` : ''}</div>
          </div>

          <div class="m-card">
            <div class="m-label">磁盘最高</div>
            <div class="m-val num">${maxDisk ? `${maxDisk.use_pct}%` : '—'}</div>
            <div class="srv-bar-track"><div class="srv-bar-fill ${usageClass(maxDisk?.use_pct || 0)}" style="width:${Math.min(100, Math.max(2, maxDisk?.use_pct || 0))}%"></div></div>
            <div class="m-sub num">${maxDisk ? `${esc(maxDisk.mount)} · 剩 ${fmtKbHuman(maxDisk.avail_kb)}` : '—'}</div>
          </div>

          <div class="m-card">
            <div class="m-label">运行时长</div>
            <div class="m-val num" style="font-size:18px;margin-top:10px">${esc(m.uptime_human || '—')}</div>
            <div class="m-sub" style="margin-top:8px">${esc(m.os_pretty)}</div>
            <div class="m-sub num">${m.docker_total !== null && m.docker_total !== undefined ? `Docker ${m.docker_running}/${m.docker_total}` : '无 Docker'}${m.systemd_failed ? ` · 异常服务 ${m.systemd_failed}` : ''} · ${m.latency_ms}ms</div>
          </div>
        </div>

        <div class="panel-box">
          <div class="panel-head">
            <span>磁盘分区 (${m.disks?.length || 0})</span>
            <span class="muted num">${privateText(m.hostname)} · ${esc(fmtTime(m.collected_at))}</span>
          </div>
          <div class="tbl-box">
            <table class="tbl">
              <thead><tr><th>挂载点</th><th>设备</th><th style="width:190px">占用</th><th class="r">已用 / 总量</th><th class="r">可用</th><th></th></tr></thead>
              <tbody>
                ${m.disks?.length ? m.disks.map((d) => `
                  <tr>
                    <td class="mono"><strong>${esc(maskText(d.mount))}</strong></td>
                    <td class="mono muted">${esc(maskText(d.filesystem))}</td>
                    <td>
                      <div class="disk-bar-cell">
                        <div class="srv-bar-track"><div class="srv-bar-fill ${usageClass(d.use_pct)}" style="width:${d.use_pct}%"></div></div>
                        <span class="num ${usageClass(d.use_pct) === 'err' ? 'err-txt' : usageClass(d.use_pct) === 'warn' ? 'warn-txt' : 'muted'}">${d.use_pct}%</span>
                      </div>
                    </td>
                    <td class="r num">${fmtKbHuman(d.used_kb)} / ${fmtKbHuman(d.total_kb)}</td>
                    <td class="r num muted">${fmtKbHuman(d.avail_kb)}</td>
                    <td class="r"><button type="button" class="btn btn-subtle btn-xs" data-action="srv-open-files" data-id="${esc(active.id)}" data-path="${esc(d.mount)}">文件</button></td>
                  </tr>`).join('') : '<tr><td colspan="6" class="zero-box">暂无分区数据</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>

        <div class="ov-cols">
          <div class="panel-box">
            <div class="panel-head"><span>Top 进程</span><span class="muted">按 CPU</span></div>
            <div class="tbl-box" style="max-height:280px">
              <table class="tbl">
                <thead><tr><th>PID</th><th>用户</th><th class="r">CPU</th><th class="r">MEM</th><th>命令</th></tr></thead>
                <tbody>
                  ${m.top_processes?.length ? m.top_processes.map((p) => `
                    <tr>
                      <td class="mono num muted">${esc(p.pid)}</td>
                      <td>${privateText(p.user)}</td>
                      <td class="r num">${Number(p.cpu_pct).toFixed(1)}%</td>
                      <td class="r num">${Number(p.mem_pct).toFixed(1)}%</td>
                      <td class="mono" style="max-width:250px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(maskText(p.command))}">${esc(maskText(p.command))}</td>
                    </tr>`).join('') : '<tr><td colspan="5" class="zero-box">暂无进程数据</td></tr>'}
                </tbody>
              </table>
            </div>
          </div>

          <div class="panel-box">
            <div class="panel-head">
              <span>${m.docker_total !== null && m.docker_total !== undefined ? `Docker 容器 (${m.docker_running}/${m.docker_total})` : '主机信息'}</span>
              <span class="muted mono">${esc(m.arch || '')} ${esc(m.kernel || '')}</span>
            </div>
            ${m.docker_total !== null && m.docker_total !== undefined ? `
              <div class="tbl-box" style="max-height:280px">
                <table class="tbl">
                  <thead><tr><th>容器</th><th>镜像</th><th>状态</th><th></th></tr></thead>
                  <tbody>
                    ${m.docker_containers?.length ? m.docker_containers.map((c) => `
                      <tr>
                        <td class="mono"><strong>${esc(maskText(c.name))}</strong></td>
                        <td class="mono muted" style="max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(maskText(c.image))}">${esc(maskText(c.image))}</td>
                        <td><span class="inline-badge ${c.state === 'running' ? 'ok' : 'neutral'}">${esc(maskText(c.status))}</span></td>
                        <td class="r"><button type="button" class="btn btn-subtle btn-xs" data-action="srv-docker-logs" data-id="${esc(active.id)}" data-container="${esc(c.name)}">日志</button></td>
                      </tr>`).join('') : '<tr><td colspan="4" class="zero-box">暂无容器</td></tr>'}
                  </tbody>
                </table>
              </div>` : `
              <div class="inset-list">
                <div class="il-row"><span class="muted">主机名</span><strong class="mono">${privateText(m.hostname)}</strong></div>
                <div class="il-row"><span class="muted">系统</span><strong>${esc(m.os_pretty)}</strong></div>
                <div class="il-row"><span class="muted">内核</span><span class="mono">${esc(m.kernel || '—')} · ${esc(m.arch || '—')}</span></div>
                <div class="il-row"><span class="muted">内网 IP</span><span class="mono">${privateText((m.ip_addrs || []).join(', '))}</span></div>
                <div class="il-row"><span class="muted">认证</span><span>${esc(authText(active.ssh.auth_method))} · ${esc(humanPolicy(active.ssh.host_key_policy))}</span></div>
                ${m.host_key ? `<div class="il-row"><span class="muted">指纹</span><code class="fp-code copyable" data-action="copy-text" data-copy="${esc(m.host_key.fingerprint_sha256)}" data-label="已复制指纹">${esc(m.host_key.fingerprint_sha256)}</code></div>` : ''}
              </div>`}
          </div>
        </div>`;
    } else {
      tabContentHtml = `
        <div class="panel-box zero-box" style="padding:44px 24px">
          <p style="margin:0;font-weight:650;color:var(--ink)">尚未采集指标</p>
          <button type="button" class="btn btn-primary btn-sm" style="margin-top:8px" data-action="srv-refresh-metrics" data-id="${esc(active.id)}">开始体检</button>
        </div>`;
    }
  }

  stageEl.innerHTML = `
    <div class="srv-hero-card">
      <div class="srv-hero-main">
        ${active.suspended_reason ? `<p class="err-txt">已暂停 · ${esc(maskText(active.suspended_reason))}</p>` : ''}
        <div class="detail-title-row">
          <h2 class="detail-title">${esc(displayName(active))}</h2>
          <span class="inline-badge ok">托管</span>
          ${tagsHtml}
        </div>
        <div class="srv-hero-sub">
          ${privateEndpoint(active.ssh)}
          <button type="button" class="btn btn-subtle btn-xs" data-action="srv-copy-ssh" title="复制命令，包含真实地址和账号">复制 SSH 命令</button>
          <span>${esc(authText(active.ssh.auth_method))}</span>
          ${active.default_path ? `<span class="mono muted">${esc(maskText(active.default_path))}</span>` : ''}
          ${active.notes ? `<span class="muted">· ${privateText(active.notes, '备注')}</span>` : ''}
        </div>
        ${active.ssh.jump_host ? `<div class="srv-linked-bar">经跳板机 ${privateEndpoint(active.ssh.jump_host)}</div>` : ''}
      </div>
      <div class="srv-hero-actions">
        <button type="button" class="btn btn-soft btn-sm" data-action="srv-open-files" data-id="${esc(active.id)}" data-path="${esc(active.default_path || '')}">文件管理</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="srv-new-job" data-id="${esc(active.id)}">建备份</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="srv-test" data-id="${esc(active.id)}">测连</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="open-server-modal" data-id="${esc(active.id)}">编辑</button>
        ${active.source === 'managed' ? `<button type="button" class="btn btn-ghost btn-sm" data-action="srv-copy" data-id="${esc(active.id)}">复制配置</button>` : ''}
        <button type="button" class="btn btn-ghost btn-sm danger-txt" data-action="srv-delete" data-id="${esc(active.id)}">删除</button>
      </div>
    </div>

    <div class="srv-tabs-bar">
      <div class="u-tabs">
        <button type="button" class="u-tab ${tab === 'monitor' ? 'active' : ''}" data-action="srv-set-tab" data-tab="monitor">实时监控</button>
        <button type="button" class="u-tab ${tab === 'logs' ? 'active' : ''}" data-action="srv-set-tab" data-tab="logs">服务器日志</button>
        <button type="button" class="u-tab ${tab === 'diag' ? 'active' : ''}" data-action="srv-set-tab" data-tab="diag">运维快检</button>
      </div>
      ${tab === 'monitor' && active.capabilities?.allow_diagnostics ? `
        <div class="tb-group" style="padding-bottom:6px">
          <label class="sw-lab" title="每 10 秒自动刷新指标">
            <span>自动刷新</span>
            <input type="checkbox" class="sw sm" data-change="srv-auto-refresh" ${state.serverAutoRefresh ? 'checked' : ''} />
          </label>
          <button type="button" class="btn btn-primary btn-xs ${loading ? 'is-loading' : ''}" data-action="srv-refresh-metrics" data-id="${esc(active.id)}" ${loading ? 'disabled' : ''}>${loading ? '采集中' : '刷新'}</button>
        </div>` : ''}
    </div>

    ${tabContentHtml}`;
}

let srvAutoTimer = null;

export function stopServerAutoRefresh(rerender = false) {
  state.serverAutoRefresh = false;
  if (srvAutoTimer) {
    clearInterval(srvAutoTimer);
    srvAutoTimer = null;
  }
  if (rerender) {
    renderServersView();
  }
}

export function setServerAutoRefresh(on) {
  state.serverAutoRefresh = Boolean(on);
  if (srvAutoTimer) {
    clearInterval(srvAutoTimer);
    srvAutoTimer = null;
  }
  if (state.serverAutoRefresh) {
    srvAutoTimer = setInterval(() => {
      if (document.hidden || document.body.inert) return;
      if (state.currentView !== 'servers' || state.serverSubTab !== 'monitor') {
        return;
      }
      const cur = getSelectedServer();
      if (cur && !state.serverMetricsLoading[cur.id]) {
        loadServerMetrics(cur.id, { background: true });
      }
    }, 10000);
    toast('已开启 10 秒自动刷新', 'ok');
  } else {
    toast('已关闭自动刷新');
  }
  renderServersView();
}

export async function loadServerMetrics(serverId, opts = {}) {
  if (!state.servers.find((s) => s.id === serverId)?.capabilities?.allow_diagnostics) {
    return;
  }
  const loading = state.serverMetricsLoading;
  const onMonitor = () => state.selectedServerId === serverId && state.serverSubTab === 'monitor';
  loading[serverId] = true;
  if (!opts.background && onMonitor()) renderServersView();
  try {
    const metrics = await api.getServerMetrics(serverId, opts);
    if (loading === state.serverMetricsLoading) state.serverMetrics[serverId] = metrics;
  } catch (e) {
    if (e.staleSession || loading !== state.serverMetricsLoading) return;
    state.serverMetrics[serverId] = { error: e.message };
    if (!opts.background) {
      toast('采集指标失败：' + humanizeError(e.message), 'err');
    }
  } finally {
    loading[serverId] = false;
    if (loading === state.serverMetricsLoading && onMonitor()) renderServersView();
  }
}

export async function runServerDiag(serverId, action, opts = {}) {
  if (!serverId) return;
  state.serverDiagLoading[serverId] = true;
  renderServersView();
  try {
    const body = { action };
    if (action === 'disk_hogs') {
      body.path = opts.path || document.getElementById('srv-du-path')?.value?.trim() || '/';
    }
    if (action === 'custom') {
      body.custom_cmd = opts.customCmd || '';
    }
    state.serverDiagOutput[serverId] = await api.diagnoseServer(serverId, body);
  } catch (e) {
    if (e.staleSession || e.status === 401) return;
    state.serverDiagOutput[serverId] = { action, error: e.message };
    toast(humanizeError(e.message), 'err');
  } finally {
    state.serverDiagLoading[serverId] = false;
    renderServersView();
  }
}

export async function testServerConn(serverId, btn) {
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  try {
    const r = await api.testServer(serverId);
    toast(`连接正常（${r.latency_ms}ms · ${r.remote_cwd}）`, 'ok');
  } catch (e) {
    toast('连接失败：' + humanizeError(e.message), 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

export async function deleteManagedServer(serverId, onReload) {
  const srv = state.servers.find((s) => s.id === serverId);
  const expectedHash = srv?.config_hash || '';
  const ok = await askConfirm({
    title: `移除服务器「${srv ? displayName(srv) : maskText(serverId)}」？`,
    desc: '仅移除此托管记录，不影响已有备份任务与远端文件。',
    okText: '移除',
  });
  if (!ok) {
    return;
  }
  try {
    await api.deleteServer(serverId, expectedHash);
    delete state.serverMetrics[serverId];
    delete state.serverDiagOutput[serverId];
    delete state.serverLogSources[serverId];
    delete state.serverLogResult[serverId];
    if (state.selectedServerId === serverId) {
      state.selectedServerId = null;
    }
    toast('已移除', 'ok');
    if (onReload) {
      await onReload();
    }
  } catch (e) {
    if (e.status === 409 && onReload) {
      await onReload();
    }
    toast(e.message, 'err');
  }
}
