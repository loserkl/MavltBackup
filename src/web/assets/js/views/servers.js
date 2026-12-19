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
import { syncAllCustomSelects } from '../ui/dropdown.js';
import { askConfirm, closeModal, openModal, toast } from '../ui/modal.js';

/**
 * Server Operations, Dedicated Server Log Center & Streamlined Server Modal (Zero Inline JS).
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
  const lines = text.split(/\r?\n/);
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
            <button type="button" class="srv-log-src-btn ${isAct('file', p) ? 'active' : ''}" data-action="srv-log-pick" data-id="${esc(sid)}" data-kind="file" data-target="${esc(p)}" data-label="${esc(p)}" title="${esc(p)}">
              <span class="srv-log-src-lbl mono">${esc(p.split('/').pop() || p)}</span>
            </button>
            <button type="button" class="fm-pin-del" data-action="srv-log-pin" data-id="${esc(sid)}" data-path="${esc(p)}" title="取消收藏">✕</button>
          </div>`).join('')}
      </div>` : ''}

      ${src?.files?.length ? `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title"><span>日志文件</span><span class="num">${src.files.length}</span></div>
        ${src.files.map((f) => `
          <button type="button" class="srv-log-src-btn ${isAct('file', f.path) ? 'active' : ''}" data-action="srv-log-pick" data-id="${esc(sid)}" data-kind="file" data-target="${esc(f.path)}" data-label="${esc(f.label)}" title="${esc(f.path)}">
            <span class="srv-log-src-lbl mono">${esc(f.label)}</span>
            <span class="srv-log-src-meta num">${fmtBytes(f.size_bytes)}</span>
          </button>`).join('')}
      </div>` : ''}

      ${src?.services?.length ? `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title"><span>系统服务</span><span class="num">${src.services.length}</span></div>
        ${src.services.map((s) => `
          <button type="button" class="srv-log-src-btn ${isAct('journal', s.name) ? 'active' : ''}" data-action="srv-log-pick" data-id="${esc(sid)}" data-kind="journal" data-target="${esc(s.name)}" data-label="${esc(s.name)}">
            <span class="srv-log-src-lbl mono">${esc(s.name)}</span>
            <span class="jc-dot ${s.state === 'failed' ? 'err' : 'ok'}" title="${esc(s.state)}"></span>
          </button>`).join('')}
      </div>` : ''}

      ${src?.docker_containers?.length ? `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title"><span>Docker 容器</span><span class="num">${src.docker_containers.length}</span></div>
        ${src.docker_containers.map((c) => `
          <button type="button" class="srv-log-src-btn ${isAct('docker', c.name) ? 'active' : ''}" data-action="srv-log-pick" data-id="${esc(sid)}" data-kind="docker" data-target="${esc(c.name)}" data-label="容器 · ${esc(c.name)}">
            <span class="srv-log-src-lbl mono">${esc(c.name)}</span>
            <span class="jc-dot ${c.state === 'running' ? 'ok' : ''}"></span>
          </button>`).join('')}
      </div>` : ''}
    `;

  let bodyHtml = '';
  if (logLoading && !res) {
    bodyHtml = '<div class="modal-loader" style="color:#94a3b8;height:100%"><span class="spin-ring lg"></span><span>正在读取服务器日志…</span></div>';
  } else if (res?.error) {
    bodyHtml = `<div class="err-human" style="margin:14px"><strong>读取失败</strong>${esc(humanizeError(res.error))}<div class="err-tech mono">${esc(res.error)}</div></div>`;
  } else if (res) {
    bodyHtml = renderFormattedLogLines(res.content, opt.keyword);
  } else {
    bodyHtml = '<div class="term-zero">点击左侧任意服务、日志文件或 Docker 容器即可查看</div>';
  }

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
            <button type="button" class="btn btn-ghost btn-xs" data-action="srv-log-copy" data-id="${esc(sid)}" ${res?.content ? '' : 'disabled'}>复制</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="srv-log-download" data-id="${esc(sid)}" ${res?.content ? '' : 'disabled'}>下载</button>
          </div>
        </div>

        <div id="srv-log-body" class="srv-log-body ${opt.wrap ? 'wrap' : ''}">
          ${logLoading && res ? '<div class="fm-loading-bar"></div>' : ''}
          ${bodyHtml}
        </div>

        <div class="srv-log-foot muted num">
          <div style="display:flex;align-items:center;gap:10px;min-width:0">
            <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(res?.title || cur?.label || '未选择日志源')}</span>
            ${cur?.kind === 'file' ? `<button type="button" class="link-btn" style="font-size:11.5px" data-action="srv-log-pin" data-id="${esc(sid)}" data-path="${esc(cur.target)}">${isPinnedCur ? '★ 已收藏' : '☆ 收藏路径'}</button>` : ''}
          </div>
          <div style="display:flex;align-items:center;gap:10px;flex-shrink:0">
            ${opt.autoFollow ? '<span class="live-pill"><span class="live-dot ok"></span>3s 追踪中</span>' : ''}
            ${res && !res.error ? `<span>${res.line_count} 行 · ${fmtDuration(res.duration_ms)}</span>` : ''}
          </div>
        </div>
      </div>
    </div>`;
}

export async function ensureServerLogSourcesAndFetch(serverId, forceFetchActive = false) {
  if (!serverId) return;
  if (!state.serverLogSources[serverId] && !state.serverLogSourcesLoading[serverId]) {
    state.serverLogSourcesLoading[serverId] = true;
    renderServersView();
    try {
      state.serverLogSources[serverId] = await api.getServerLogSources(serverId);
    } catch (e) {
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
  if (!sid) return;
  const active = state.serverLogActive[sid];
  if (!active) return;
  state.serverLogLoading[sid] = true;
  if (!silent) renderServersView();
  try {
    const opt = state.serverLogOptions;
    const res = await api.readServerLog(sid, {
      kind: active.kind,
      target: active.target,
      lines: Number(opt.lines) || 200,
      keyword: opt.keyword || null,
      level: opt.level === 'all' ? null : opt.level,
    });
    state.serverLogResult[sid] = res;
  } catch (e) {
    state.serverLogResult[sid] = { error: e.message };
    if (!silent) toast('读取日志失败：' + humanizeError(e.message), 'err');
  } finally {
    state.serverLogLoading[sid] = false;
    renderServersView();
    const box = document.getElementById('srv-log-body');
    if (box) box.scrollTop = box.scrollHeight;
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
  const nameBase = (res.target || 'server').replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '') || 'server';
  const blob = new Blob([res.content], { type: 'text/plain;charset=utf-8' });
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
                  <span>${esc(s.name)}</span>
                </span>
                <span class="inline-badge ${s.source === 'managed' ? 'ok' : 'neutral'}">${s.source === 'managed' ? '托管' : '任务'}</span>
              </div>
              <div class="srv-item-sub mono num">${esc(s.ssh.username)}@${esc(s.ssh.host)}:${s.ssh.port}</div>
              <div class="srv-item-meta">
                <span>${s.group ? esc(s.group) : '默认'}</span>
                <span>${s.linked_jobs?.length ? `${s.linked_jobs.length} 任务` : '独立主机'}</span>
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
    .map((t) => `<span class="inline-badge neutral">${esc(t)}</span>`)
    .join('');

  const linkedJobsHtml = active.linked_jobs?.length
    ? `<div class="srv-linked-bar">
        <span class="muted">备份任务：</span>
        ${active.linked_jobs
          .map(
            (j) =>
              `<button type="button" class="key-chip" data-action="open-detail" data-id="${esc(j.id)}">${esc(j.name)}</button>`,
          )
          .join('')}
      </div>`
    : '';

  const sshCmd = active.ssh.port && Number(active.ssh.port) !== 22
    ? `ssh -p ${active.ssh.port} ${active.ssh.username}@${active.ssh.host}`
    : `ssh ${active.ssh.username}@${active.ssh.host}`;

  let tabContentHtml = '';

  if (tab === 'logs') {
    tabContentHtml = renderServerLogsTab(active);
  } else if (tab === 'diag') {
    const duDefault = active.default_path || '/';
    const diagConsoleHtml = diagLoading
      ? '<div class="modal-loader" style="color:#94a3b8;padding:48px 20px"><span class="spin-ring lg"></span><span>正在执行只读诊断…</span></div>'
      : diagOut
        ? diagOut.error
          ? `<div class="err-human" style="margin:8px"><strong>执行失败</strong>${esc(humanizeError(diagOut.error))}<div class="err-tech mono">${esc(diagOut.error)}</div></div>`
          : `<pre class="srv-diag-pre">${esc((diagOut.stdout || '') + (diagOut.stderr ? `\n[stderr]\n${diagOut.stderr}` : '') || '(无输出)')}</pre>`
        : '<div class="term-zero">点击上方快检按钮，或输入安全只读命令排查状态</div>';

    tabContentHtml = `
      <div class="panel-box">
        <div class="panel-head">
          <span>快捷诊断</span>
          <div class="tb-group">
            ${diagOut && !diagOut.error ? `<span class="inline-badge ${diagOut.exit_code === 0 ? 'ok' : 'warn'}">${esc(diagOut.title)} · exit ${diagOut.exit_code} · ${fmtDuration(diagOut.duration_ms)}</span>` : ''}
            ${diagOut?.stdout ? `<button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(diagOut.stdout)}" data-label="已复制输出">复制</button>` : ''}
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
          ${esc(humanizeError(m.error))}
          <div class="err-tech mono">${esc(m.error)}</div>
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
            <span class="muted num">${esc(m.hostname)} · ${esc(fmtTime(m.collected_at))}</span>
          </div>
          <div class="tbl-box">
            <table class="tbl">
              <thead><tr><th>挂载点</th><th>设备</th><th style="width:190px">占用</th><th class="r">已用 / 总量</th><th class="r">可用</th><th></th></tr></thead>
              <tbody>
                ${m.disks?.length ? m.disks.map((d) => `
                  <tr>
                    <td class="mono"><strong>${esc(d.mount)}</strong></td>
                    <td class="mono muted">${esc(d.filesystem)}</td>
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
                      <td>${esc(p.user)}</td>
                      <td class="r num">${Number(p.cpu_pct).toFixed(1)}%</td>
                      <td class="r num">${Number(p.mem_pct).toFixed(1)}%</td>
                      <td class="mono" style="max-width:250px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(p.command)}">${esc(p.command)}</td>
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
                        <td class="mono"><strong>${esc(c.name)}</strong></td>
                        <td class="mono muted" style="max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(c.image)}">${esc(c.image)}</td>
                        <td><span class="inline-badge ${c.state === 'running' ? 'ok' : 'neutral'}">${esc(c.status)}</span></td>
                        <td class="r"><button type="button" class="btn btn-subtle btn-xs" data-action="srv-docker-logs" data-id="${esc(active.id)}" data-container="${esc(c.name)}">日志</button></td>
                      </tr>`).join('') : '<tr><td colspan="4" class="zero-box">暂无容器</td></tr>'}
                  </tbody>
                </table>
              </div>` : `
              <div class="inset-list">
                <div class="il-row"><span class="muted">主机名</span><strong class="mono">${esc(m.hostname)}</strong></div>
                <div class="il-row"><span class="muted">系统</span><strong>${esc(m.os_pretty)}</strong></div>
                <div class="il-row"><span class="muted">内核</span><span class="mono">${esc(m.kernel || '—')} · ${esc(m.arch || '—')}</span></div>
                <div class="il-row"><span class="muted">内网 IP</span><span class="mono">${esc((m.ip_addrs || []).join(', ') || '—')}</span></div>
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
        <div class="detail-title-row">
          <h2 class="detail-title">${esc(active.name)}</h2>
          <span class="inline-badge ${active.source === 'managed' ? 'ok' : 'neutral'}">${active.source === 'managed' ? '托管' : '来自任务'}</span>
          ${tagsHtml}
        </div>
        <div class="srv-hero-sub">
          <code class="copyable" data-action="copy-text" data-copy="${esc(sshCmd)}" data-label="已复制 SSH 命令">${esc(active.ssh.username)}@${esc(active.ssh.host)}:${active.ssh.port}</code>
          <span>${esc(authText(active.ssh.auth_method))}</span>
          ${active.default_path ? `<span class="mono muted">${esc(active.default_path)}</span>` : ''}
          ${active.notes ? `<span class="muted">· ${esc(active.notes)}</span>` : ''}
        </div>
        ${linkedJobsHtml}
      </div>
      <div class="srv-hero-actions">
        <button type="button" class="btn btn-soft btn-sm" data-action="srv-open-files" data-id="${esc(active.id)}" data-path="${esc(active.default_path || '')}">文件管理</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="srv-new-job" data-id="${esc(active.id)}">建备份</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="srv-test" data-id="${esc(active.id)}">测连</button>
        ${active.source === 'managed'
          ? `<button type="button" class="btn btn-ghost btn-sm" data-action="open-server-modal" data-id="${esc(active.id)}">编辑</button>
             <button type="button" class="btn btn-ghost btn-sm danger-txt" data-action="srv-delete" data-id="${esc(active.id)}">删除</button>`
          : `<button type="button" class="btn btn-soft btn-sm" data-action="srv-promote" data-id="${esc(active.id)}">存为托管</button>`}
      </div>
    </div>

    <div class="srv-tabs-bar">
      <div class="u-tabs">
        <button type="button" class="u-tab ${tab === 'monitor' ? 'active' : ''}" data-action="srv-set-tab" data-tab="monitor">实时监控</button>
        <button type="button" class="u-tab ${tab === 'logs' ? 'active' : ''}" data-action="srv-set-tab" data-tab="logs">服务器日志</button>
        <button type="button" class="u-tab ${tab === 'diag' ? 'active' : ''}" data-action="srv-set-tab" data-tab="diag">运维快检</button>
      </div>
      ${tab === 'monitor' ? `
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

export function setServerAutoRefresh(on) {
  state.serverAutoRefresh = !!on;
  if (srvAutoTimer) {
    clearInterval(srvAutoTimer);
    srvAutoTimer = null;
  }
  if (state.serverAutoRefresh) {
    srvAutoTimer = setInterval(() => {
      if (state.currentView !== 'servers' || state.serverSubTab !== 'monitor') return;
      const cur = getSelectedServer();
      if (cur && !state.serverMetricsLoading[cur.id]) {
        loadServerMetrics(cur.id);
      }
    }, 10000);
    toast('已开启 10 秒自动刷新', 'ok');
  } else {
    toast('已关闭自动刷新');
  }
  renderServersView();
}

export async function loadServerMetrics(serverId) {
  if (!serverId) return;
  state.serverMetricsLoading[serverId] = true;
  renderServersView();
  try {
    state.serverMetrics[serverId] = await api.getServerMetrics(serverId);
  } catch (e) {
    state.serverMetrics[serverId] = { error: e.message };
    toast('采集指标失败：' + humanizeError(e.message), 'err');
  } finally {
    state.serverMetricsLoading[serverId] = false;
    renderServersView();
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
  const ok = await askConfirm({
    title: `移除服务器「${srv?.name || serverId}」？`,
    desc: '仅移除此托管记录，不影响已有备份任务与远端文件。',
    okText: '移除',
  });
  if (!ok) return;
  try {
    await api.deleteServer(serverId);
    delete state.serverMetrics[serverId];
    delete state.serverDiagOutput[serverId];
    delete state.serverLogSources[serverId];
    delete state.serverLogResult[serverId];
    if (state.selectedServerId === serverId) state.selectedServerId = null;
    toast('已移除', 'ok');
    if (onReload) await onReload();
  } catch (e) {
    toast(e.message, 'err');
  }
}

/* =========================================================================
 * Streamlined Zero-Scroll Add / Edit Managed Server Modal
 * ========================================================================= */
function slugifyServerName(name) {
  const ascii = String(name || '')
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

function trySmartParseServerHost(f) {
  const raw = f.ssh_host.value.trim();
  if (!raw) return;
  // Supports:
  // 1) `ssh -p 2222 root@1.2.3.4`
  // 2) `root@1.2.3.4:2222`
  // 3) `1.2.3.4 root mypassword` or `1.2.3.4:2222 root mypassword`
  let text = raw.replace(/^ssh\s+/i, '').trim();
  let portFound = null;
  let passFound = null;
  const pFlag = text.match(/(?:^|\s)-p\s*(\d{1,5})(?:\s|$)/);
  if (pFlag) {
    portFound = pFlag[1];
    text = text.replace(pFlag[0], ' ').trim();
  }
  const parts = text.split(/\s+/).filter(Boolean);
  let user = null;
  let hostPart = parts[0] || text;

  if (parts.length >= 2 && !parts[0].includes('@') && !parts[1].startsWith('-')) {
    hostPart = parts[0];
    user = parts[1];
    if (parts.length >= 3 && !parts[2].startsWith('-')) {
      passFound = parts[2];
    }
  } else {
    const token = parts.find((t) => t.includes('@') || t.includes('.') || t.includes(':')) || hostPart;
    hostPart = token;
  }

  if (hostPart.includes('@')) {
    const idx = hostPart.lastIndexOf('@');
    user = hostPart.slice(0, idx).trim();
    hostPart = hostPart.slice(idx + 1).trim();
  }
  if (!hostPart.startsWith('[') && (hostPart.match(/:/g) || []).length === 1) {
    const [h, p] = hostPart.split(':');
    if (/^\d{1,5}$/.test(p)) {
      hostPart = h.trim();
      portFound = p;
    }
  }
  let changed = false;
  if (hostPart && hostPart !== raw) { f.ssh_host.value = hostPart; changed = true; }
  if (user) { f.ssh_username.value = user; changed = true; }
  if (portFound) { f.ssh_port.value = portFound; changed = true; }
  if (passFound) {
    f.inline_password.value = passFound;
    setServerAuthMethod('password');
    changed = true;
  }
  if (!f.name.value.trim() && hostPart) {
    f.name.value = hostPart;
    if (!state.editingServerOriginal && !f.id.dataset.touched) {
      f.id.value = slugifyServerName(hostPart);
    }
  }
  if (changed) {
    toast(`已自动识别：${f.ssh_username.value ? f.ssh_username.value + '@' : ''}${f.ssh_host.value}:${f.ssh_port.value}${passFound ? '（含密码）' : ''}`, 'ok');
  }
}

export function setServerAuthMethod(method) {
  const f = document.getElementById('server-form');
  if (!f) return;
  f.auth_method.value = method;
  document.querySelectorAll('#srv-auth-seg .sf-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.auth === method);
  });
  document.getElementById('srv-key-row')?.classList.toggle('hidden', method === 'password');
  document.getElementById('srv-pass-row')?.classList.toggle('hidden', method === 'private_key');
}

export function fillServerField(field, val) {
  const f = document.getElementById('server-form');
  if (!f || !f[field]) return;
  f[field].value = val;
  f[field].dispatchEvent(new Event('input', { bubbles: true }));
}

function renderServerDetectedKeys() {
  const row = document.getElementById('srv-detected-keys-row');
  if (!row) return;
  if (!state.localSshKeys.length) {
    row.innerHTML = '';
    return;
  }
  const cur = document.getElementById('server-form')?.private_key_path?.value?.trim() || '';
  row.innerHTML =
    '<span class="muted">本机私钥：</span>' +
    state.localSshKeys
      .map(
        (k) =>
          `<button type="button" class="key-chip ${cur === k.display_path || cur === k.path ? 'active' : ''}" data-action="srv-select-key" data-path="${esc(k.display_path)}">${esc(k.name)}</button>`,
      )
      .join('');
}

export function selectServerDetectedKey(path) {
  const f = document.getElementById('server-form');
  if (f) {
    f.private_key_path.value = path;
    renderServerDetectedKeys();
  }
}

export function openServerModal(serverId = null, promoteMode = false) {
  const f = document.getElementById('server-form');
  if (!f) return;
  f.reset();
  f.password_ref.value = '';
  f.passphrase_ref.value = '';
  f.id.readOnly = false;
  delete f.id.dataset.touched;
  state.editingServerOriginal = null;
  document.getElementById('srv-draft-status').textContent = '支持一键测连';
  const adv = document.getElementById('srv-adv-fold');
  if (adv) adv.open = false;

  const existing = serverId ? state.servers.find((s) => s.id === serverId) : null;
  if (existing) {
    const isManagedEdit = existing.source === 'managed' && !promoteMode;
    document.getElementById('server-modal-title').textContent = isManagedEdit
      ? `编辑 · ${existing.name}`
      : `存为托管 · ${existing.name}`;
    state.editingServerOriginal = isManagedEdit ? existing : null;
    f.id.value = isManagedEdit ? existing.id : slugifyServerName(existing.name || existing.ssh.host);
    f.id.readOnly = isManagedEdit;
    f.name.value = existing.name || '';
    f.group.value = existing.source === 'managed' ? (existing.group || '') : '生产';
    f.tags.value = (existing.tags || []).join(', ');
    f.default_path.value = existing.default_path || '';
    f.notes.value = existing.notes || '';
    f.ssh_host.value = existing.ssh.host || '';
    f.ssh_port.value = existing.ssh.port || 22;
    f.ssh_username.value = existing.ssh.username || '';
    setServerAuthMethod(existing.ssh.auth_method || 'password');
    f.private_key_path.value = existing.ssh.private_key_path || '';
    f.password_ref.value = existing.ssh.password_ref || '';
    f.passphrase_ref.value = existing.ssh.passphrase_ref || '';
    f.host_key_policy.value = existing.ssh.host_key_policy || 'strict';
    f.inline_password.placeholder = existing.ssh.password_ref ? '已加密保存（不改留空）' : '输入 SSH 密码';
    const caps = existing.capabilities || {};
    if (f.cap_diagnostics) f.cap_diagnostics.checked = Boolean(caps.allow_diagnostics);
    if (f.cap_file_write) f.cap_file_write.checked = Boolean(caps.allow_file_write);
    if (f.cap_file_delete) f.cap_file_delete.checked = Boolean(caps.allow_file_delete);
    if (f.cap_remote_exec) f.cap_remote_exec.checked = Boolean(caps.allow_remote_exec);
    if (f.cap_allowed_paths) f.cap_allowed_paths.value = (caps.allowed_paths || []).join(', ');
  } else {
    document.getElementById('server-modal-title').textContent = '添加服务器';
    setServerAuthMethod('password');
    f.ssh_port.value = 22;
    f.host_key_policy.value = 'strict';
    f.inline_password.placeholder = '输入 SSH 密码（自动加密）';
    if (f.cap_diagnostics) f.cap_diagnostics.checked = false;
    if (f.cap_file_write) f.cap_file_write.checked = false;
    if (f.cap_file_delete) f.cap_file_delete.checked = false;
    if (f.cap_remote_exec) f.cap_remote_exec.checked = false;
    if (f.cap_allowed_paths) f.cap_allowed_paths.value = '';
  }

  syncAllCustomSelects(f);
  renderServerDetectedKeys();
  openModal('server-modal');
  setTimeout(() => f.ssh_host.focus(), 40);
}

function buildServerSshFromForm(f, passRef, phraseRef) {
  return {
    host: f.ssh_host.value.trim(),
    port: Number(f.ssh_port.value) || 22,
    username: f.ssh_username.value.trim(),
    auth_method: f.auth_method.value || 'password',
    private_key_path: f.private_key_path.value.trim() || null,
    passphrase_ref: phraseRef ?? (f.passphrase_ref.value.trim() || null),
    password_ref: passRef ?? (f.password_ref.value.trim() || null),
    host_key_policy: f.host_key_policy.value || 'strict',
    connect_timeout_secs: 20,
    io_timeout_secs: 60,
    keepalive_interval_secs: 15,
    jump_host: state.editingServerOriginal?.ssh?.jump_host || null,
  };
}

async function sealServerInlineSecrets(f) {
  const safeId = (f.id.value.trim() || slugifyServerName(f.name.value || f.ssh_host.value)).replace(/[^a-zA-Z0-9._-]/g, '-');
  const host = f.ssh_host.value.trim();
  const allowedHosts = host ? [host] : [];
  let passRef = f.password_ref.value.trim() || null;
  let phraseRef = f.passphrase_ref.value.trim() || null;
  if (f.inline_password.value) {
    const res = await api.saveSecret({
      name: `srv-${safeId}-pass`,
      value: f.inline_password.value,
      prefer_vault: false,
      purpose: 'ops',
      allowed_hosts: allowedHosts,
    });
    passRef = res.reference;
    f.password_ref.value = passRef;
    f.inline_password.value = '';
  }
  if (f.inline_passphrase.value) {
    const res = await api.saveSecret({
      name: `srv-${safeId}-keypass`,
      value: f.inline_passphrase.value,
      prefer_vault: false,
      purpose: 'ops',
      allowed_hosts: allowedHosts,
    });
    phraseRef = res.reference;
    f.passphrase_ref.value = phraseRef;
    f.inline_passphrase.value = '';
  }
  return { passRef, phraseRef };
}

export async function testServerDraftSsh(btn, onSecurityReload) {
  const f = document.getElementById('server-form');
  trySmartParseServerHost(f);
  if (!f.ssh_host.value.trim() || !f.ssh_username.value.trim()) {
    toast('请填写主机地址与账号', 'err');
    return;
  }
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  const st = document.getElementById('srv-draft-status');
  st.textContent = '连接中…';
  try {
    const { passRef, phraseRef } = await sealServerInlineSecrets(f);
    const r = await api.testSshDraft(buildServerSshFromForm(f, passRef, phraseRef));
    st.innerHTML = `<span class="inline-badge ok">连接成功 · ${r.latency_ms}ms</span> ${esc(r.remote_cwd)}`;
    toast(`连接成功（${r.latency_ms}ms）`, 'ok');
    if (onSecurityReload) onSecurityReload();
  } catch (e) {
    st.innerHTML = `<span class="inline-badge err">连接失败</span> ${esc(humanizeError(e.message))}`;
    toast('连接失败：' + humanizeError(e.message), 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

export function initServerModalControls(onAfterSave) {
  const f = document.getElementById('server-form');
  if (!f) return;
  f.ssh_host.addEventListener('change', () => trySmartParseServerHost(f));
  f.ssh_host.addEventListener('paste', () => setTimeout(() => trySmartParseServerHost(f), 0));
  f.name.addEventListener('input', () => {
    if (!state.editingServerOriginal && !f.id.dataset.touched) {
      f.id.value = slugifyServerName(f.name.value);
    }
  });
  f.id.addEventListener('input', () => { f.id.dataset.touched = '1'; });

  f.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    trySmartParseServerHost(f);
    if (!f.ssh_host.value.trim() || !f.ssh_username.value.trim()) {
      toast('请填写主机地址与登录账号', 'err');
      return;
    }
    if (!f.name.value.trim()) f.name.value = f.ssh_host.value.trim();
    if (!f.id.value.trim()) f.id.value = slugifyServerName(f.name.value);
    const id = f.id.value.trim();
    if (!/^[a-zA-Z0-9_-]+$/.test(id)) {
      toast('编号仅支持字母、数字、- 和 _', 'err');
      return;
    }
    const subBtn = f.querySelector('button[type="submit"]');
    if (subBtn) { subBtn.disabled = true; subBtn.classList.add('is-loading'); }
    try {
      const { passRef, phraseRef } = await sealServerInlineSecrets(f);
      const payload = {
        id,
        name: f.name.value.trim(),
        group: f.group.value.trim() || null,
        tags: f.tags.value.split(',').map((s) => s.trim()).filter(Boolean),
        notes: f.notes.value.trim() || null,
        default_path: f.default_path.value.trim() || null,
        ssh: buildServerSshFromForm(f, passRef, phraseRef),
        capabilities: {
          allow_diagnostics: Boolean(f.cap_diagnostics?.checked),
          allow_file_write: Boolean(f.cap_file_write?.checked),
          allow_file_delete: Boolean(f.cap_file_delete?.checked),
          allow_remote_exec: Boolean(f.cap_remote_exec?.checked),
          allowed_paths: (f.cap_allowed_paths?.value || '')
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        },
      };
      await api.saveServer(payload);
      delete f.id.dataset.touched;
      closeModal('server-modal');
      state.selectedServerId = id;
      toast(`已保存「${payload.name}」`, 'ok');
      if (onAfterSave) await onAfterSave(id);
    } catch (e) {
      toast('保存失败：' + humanizeError(e.message), 'err');
    } finally {
      if (subBtn) { subBtn.disabled = false; subBtn.classList.remove('is-loading'); }
    }
  });
}
