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
 * Server Operations & Telemetry Workbench (Zero Inline JS, Declarative data-action).
 */

const DIAG_PRESETS = [
  { key: 'disk_hogs', label: '大目录占用 (du)' },
  { key: 'docker_ps', label: 'Docker 容器' },
  { key: 'listening_ports', label: '监听端口' },
  { key: 'memory_detail', label: '内存与进程' },
  { key: 'crontab_list', label: '定时任务 Cron' },
  { key: 'systemd_failed', label: '异常系统服务' },
  { key: 'network_ifaces', label: '网卡与路由' },
  { key: 'recent_logs', label: '近期系统日志' },
];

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

export function getSelectedServer() {
  if (!state.servers.length) return null;
  const found = state.servers.find((s) => s.id === state.selectedServerId);
  if (found) return found;
  state.selectedServerId = state.servers[0].id;
  return state.servers[0];
}

export function selectServer(serverId, autoFetch = true) {
  state.selectedServerId = serverId;
  renderServersView();
  if (autoFetch && serverId && !state.serverMetrics[serverId] && !state.serverMetricsLoading[serverId]) {
    loadServerMetrics(serverId);
  }
}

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
        <p class="muted" style="margin:0">添加服务器后，可实时查看 CPU、内存、磁盘、Docker 并直接可视化管理远端文件。</p>
        <button type="button" class="btn btn-primary btn-sm" style="margin-top:6px" data-action="open-server-modal">+ 添加第一台服务器</button>
      </div>`;
    stageEl.innerHTML = `
      <div class="panel-box zero-box" style="min-height:420px">
        <div class="guide-ico subtle" style="margin-bottom:4px">${ICONS.server}</div>
        <p style="font-size:15.5px;font-weight:700;color:var(--ink);margin:0">服务器运维工作台</p>
        <p class="muted" style="margin:0;max-width:420px;line-height:1.6">
          支持集中管理所有备份与生产主机：一键硬件体检（CPU / 内存 / 磁盘 / 负载 / Docker / Top 进程）、安全运维快检，以及无缝跳转可视化 SFTP 文件管理。
        </p>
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
                <span>${s.group ? esc(s.group) : '默认分组'}</span>
                <span>${s.linked_jobs?.length ? `${s.linked_jobs.length} 个备份任务` : '独立主机'}</span>
              </div>
            </button>`;
        })
        .join('')
    : '<div class="zero-box" style="padding:28px 16px">没有匹配的服务器</div>';

  if (!active) return;

  const m = state.serverMetrics[active.id];
  const loading = !!state.serverMetricsLoading[active.id];
  const diagOut = state.serverDiagOutput[active.id];
  const diagLoading = !!state.serverDiagLoading[active.id];

  const tagsHtml = (active.tags || [])
    .map((t) => `<span class="inline-badge neutral">${esc(t)}</span>`)
    .join('');

  const linkedJobsHtml = active.linked_jobs?.length
    ? `<div class="srv-linked-bar">
        <span class="muted">关联备份任务：</span>
        ${active.linked_jobs
          .map(
            (j) =>
              `<button type="button" class="key-chip" data-action="open-detail" data-id="${esc(j.id)}">${esc(j.name)} <span class="muted mono">${esc(j.remote_path)}</span></button>`,
          )
          .join('')}
      </div>`
    : '';

  let telemetryHtml = '';
  if (loading && !m) {
    telemetryHtml = `
      <div class="panel-box zero-box" style="padding:48px 24px">
        <p style="margin:0;font-weight:650;color:var(--ink)">正在通过 SSH 采集服务器运行指标…</p>
        <p class="muted" style="margin:0">仅执行只读体检命令（CPU、内存、磁盘、进程、Docker），不会改动服务器状态</p>
      </div>`;
  } else if (m?.error) {
    telemetryHtml = `
      <div class="err-human">
        <strong>体检采集失败</strong>
        ${esc(humanizeError(m.error))}
        <div class="err-tech mono">${esc(m.error)}</div>
      </div>`;
  } else if (m) {
    const maxDisk = m.disks?.length ? m.disks[0] : null;
    const cpuPct = m.cpu_usage_pct !== null && m.cpu_usage_pct !== undefined ? m.cpu_usage_pct : null;
    const cpuBarPct = cpuPct !== null ? cpuPct : Math.min(100, Math.round(((m.load_avg?.[0] || 0) / Math.max(1, m.cpu_cores)) * 100));

    telemetryHtml = `
      <div class="srv-kpi-grid">
        <div class="m-card">
          <div class="m-label">CPU 与系统负载</div>
          <div class="m-val num">${cpuPct !== null ? `${cpuPct}%` : `${Number(m.load_avg?.[0] || 0).toFixed(2)}`}</div>
          <div class="srv-bar-track"><div class="srv-bar-fill ${usageClass(cpuBarPct)}" style="width:${Math.min(100, Math.max(2, cpuBarPct))}%"></div></div>
          <div class="m-sub num">${m.cpu_cores} 核 · 负载 ${(m.load_avg || [0, 0, 0]).map((v) => Number(v).toFixed(2)).join(' / ')}</div>
        </div>

        <div class="m-card">
          <div class="m-label">内存使用率</div>
          <div class="m-val num">${m.mem_total_mb ? `${m.mem_usage_pct}%` : '—'}</div>
          <div class="srv-bar-track"><div class="srv-bar-fill ${usageClass(m.mem_usage_pct)}" style="width:${Math.min(100, Math.max(2, m.mem_usage_pct || 0))}%"></div></div>
          <div class="m-sub num">${m.mem_total_mb ? `${fmtGbFromMb(m.mem_used_mb)} / ${fmtGbFromMb(m.mem_total_mb)}` : '未读取 /proc/meminfo'}${m.swap_total_mb ? ` · Swap ${fmtGbFromMb(m.swap_used_mb)}/${fmtGbFromMb(m.swap_total_mb)}` : ''}</div>
        </div>

        <div class="m-card">
          <div class="m-label">磁盘最高占用</div>
          <div class="m-val num">${maxDisk ? `${maxDisk.use_pct}%` : '—'}</div>
          <div class="srv-bar-track"><div class="srv-bar-fill ${usageClass(maxDisk?.use_pct || 0)}" style="width:${Math.min(100, Math.max(2, maxDisk?.use_pct || 0))}%"></div></div>
          <div class="m-sub num">${maxDisk ? `挂载 ${esc(maxDisk.mount)} · 剩余 ${fmtKbHuman(maxDisk.avail_kb)}（共 ${m.disks.length} 分区）` : '暂无磁盘数据'}</div>
        </div>

        <div class="m-card">
          <div class="m-label">系统运行与容器</div>
          <div class="m-val num" style="font-size:18px;margin-top:10px">${esc(m.uptime_human || '—')}</div>
          <div class="m-sub" style="margin-top:8px">${esc(m.os_pretty)}</div>
          <div class="m-sub num">${m.docker_total !== null && m.docker_total !== undefined ? `Docker ${m.docker_running}/${m.docker_total} 运行` : '未检测到 Docker'}${m.systemd_failed !== null && m.systemd_failed !== undefined ? ` · 异常服务 ${m.systemd_failed}` : ''} · ${m.latency_ms}ms</div>
        </div>
      </div>

      <div class="panel-box">
        <div class="panel-head">
          <span>磁盘分区占用（共 ${m.disks?.length || 0} 个挂载点）</span>
          <span class="muted num">采集于 ${esc(fmtTime(m.collected_at))} · 主机名 ${esc(m.hostname)}</span>
        </div>
        <div class="tbl-box">
          <table class="tbl">
            <thead><tr><th>挂载目录</th><th>文件系统</th><th style="width:200px">使用率</th><th class="r">已用 / 总量</th><th class="r">可用空间</th><th></th></tr></thead>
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
                  <td class="r"><button type="button" class="btn btn-subtle btn-xs" data-action="srv-open-files" data-id="${esc(active.id)}" data-path="${esc(d.mount)}">浏览文件</button></td>
                </tr>`).join('') : '<tr><td colspan="6" class="zero-box">暂无磁盘分区信息</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>

      <div class="ov-cols">
        <div class="panel-box">
          <div class="panel-head"><span>资源占用 Top 进程</span><span class="muted">按 CPU 排序</span></div>
          <div class="tbl-box" style="max-height:280px">
            <table class="tbl">
              <thead><tr><th>PID</th><th>用户</th><th class="r">CPU%</th><th class="r">MEM%</th><th>命令</th></tr></thead>
              <tbody>
                ${m.top_processes?.length ? m.top_processes.map((p) => `
                  <tr>
                    <td class="mono num muted">${esc(p.pid)}</td>
                    <td>${esc(p.user)}</td>
                    <td class="r num">${Number(p.cpu_pct).toFixed(1)}%</td>
                    <td class="r num">${Number(p.mem_pct).toFixed(1)}%</td>
                    <td class="mono" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(p.command)}">${esc(p.command)}</td>
                  </tr>`).join('') : '<tr><td colspan="5" class="zero-box">暂无进程信息</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>

        <div class="panel-box">
          <div class="panel-head">
            <span>${m.docker_total !== null && m.docker_total !== undefined ? `Docker 容器 (${m.docker_running}/${m.docker_total})` : '主机系统详情'}</span>
            <span class="muted mono">${esc(m.arch || '')} ${esc(m.kernel || '')}</span>
          </div>
          ${m.docker_total !== null && m.docker_total !== undefined ? `
            <div class="tbl-box" style="max-height:280px">
              <table class="tbl">
                <thead><tr><th>容器名</th><th>镜像</th><th>状态</th></tr></thead>
                <tbody>
                  ${m.docker_containers?.length ? m.docker_containers.map((c) => `
                    <tr>
                      <td class="mono"><strong>${esc(c.name)}</strong></td>
                      <td class="mono muted" style="max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(c.image)}">${esc(c.image)}</td>
                      <td><span class="inline-badge ${c.state === 'running' ? 'ok' : 'neutral'}">${esc(c.status)}</span></td>
                    </tr>`).join('') : '<tr><td colspan="3" class="zero-box">暂无 Docker 容器</td></tr>'}
                </tbody>
              </table>
            </div>` : `
            <div class="inset-list">
              <div class="il-row"><span class="muted">主机名</span><strong class="mono">${esc(m.hostname)}</strong></div>
              <div class="il-row"><span class="muted">操作系统</span><strong>${esc(m.os_pretty)}</strong></div>
              <div class="il-row"><span class="muted">内核 / 架构</span><span class="mono">${esc(m.kernel || '—')} · ${esc(m.arch || '—')}</span></div>
              <div class="il-row"><span class="muted">内网 IP</span><span class="mono">${esc((m.ip_addrs || []).join(', ') || '—')}</span></div>
              <div class="il-row"><span class="muted">认证方式</span><span>${esc(authText(active.ssh.auth_method))} · ${esc(humanPolicy(active.ssh.host_key_policy))}</span></div>
              ${m.host_key ? `<div class="il-row"><span class="muted">SSH 指纹</span><code class="fp-code copyable" data-action="copy-text" data-copy="${esc(m.host_key.fingerprint_sha256)}" data-label="已复制指纹">${esc(m.host_key.fingerprint_sha256)}</code></div>` : ''}
            </div>`}
        </div>
      </div>`;
  } else {
    telemetryHtml = `
      <div class="panel-box zero-box" style="padding:44px 24px">
        <p style="margin:0;font-weight:650;color:var(--ink)">尚未采集此服务器的实时运行指标</p>
        <p class="muted" style="margin:0">点击下方按钮一键采集 CPU、内存、磁盘分区、Top 进程与 Docker 状态。</p>
        <button type="button" class="btn btn-primary btn-sm" style="margin-top:8px" data-action="srv-refresh-metrics" data-id="${esc(active.id)}">立即刷新体检</button>
      </div>`;
  }

  const duDefault = active.default_path || '/';
  const diagConsoleHtml = diagLoading
    ? '<div class="term-zero">正在服务器执行只读诊断命令，请稍候…</div>'
    : diagOut
      ? diagOut.error
        ? `<div class="err-human" style="margin:8px"><strong>诊断执行失败</strong>${esc(humanizeError(diagOut.error))}<div class="err-tech mono">${esc(diagOut.error)}</div></div>`
        : `<pre class="srv-diag-pre">${esc((diagOut.stdout || '') + (diagOut.stderr ? `\n[stderr]\n${diagOut.stderr}` : '') || '(无输出)')}</pre>`
      : '<div class="term-zero">点击上方运维快检按钮，或输入安全只读命令快速排查服务器状态…</div>';

  stageEl.innerHTML = `
    <div class="srv-hero-card">
      <div class="srv-hero-main">
        <div class="detail-title-row">
          <h2 class="detail-title">${esc(active.name)}</h2>
          <span class="inline-badge ${active.source === 'managed' ? 'ok' : 'neutral'}">${active.source === 'managed' ? '托管主机' : '来自备份任务'}</span>
          ${tagsHtml}
        </div>
        <div class="srv-hero-sub">
          <code class="copyable" data-action="copy-text" data-copy="${esc(active.ssh.username)}@${esc(active.ssh.host)}" data-label="已复制 SSH 地址">${esc(active.ssh.username)}@${esc(active.ssh.host)}:${active.ssh.port}</code>
          <span>${esc(authText(active.ssh.auth_method))}</span>
          ${active.default_path ? `<span class="mono muted">默认目录：${esc(active.default_path)}</span>` : ''}
          ${active.notes ? `<span class="muted">· ${esc(active.notes)}</span>` : ''}
        </div>
        ${linkedJobsHtml}
      </div>
      <div class="srv-hero-actions">
        <button type="button" class="btn btn-primary btn-sm" data-action="srv-refresh-metrics" data-id="${esc(active.id)}" ${loading ? 'disabled' : ''}>${loading ? '采集中…' : '刷新体检'}</button>
        <button type="button" class="btn btn-soft btn-sm" data-action="srv-open-files" data-id="${esc(active.id)}" data-path="${esc(active.default_path || '')}">文件管理</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="srv-new-job" data-id="${esc(active.id)}">新建备份</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="srv-test" data-id="${esc(active.id)}">测试连接</button>
        ${active.source === 'managed'
          ? `<button type="button" class="btn btn-ghost btn-sm" data-action="open-server-modal" data-id="${esc(active.id)}">编辑</button>
             <button type="button" class="btn btn-ghost btn-sm danger-txt" data-action="srv-delete" data-id="${esc(active.id)}">删除</button>`
          : `<button type="button" class="btn btn-soft btn-sm" data-action="srv-promote" data-id="${esc(active.id)}">存为托管主机</button>`}
      </div>
    </div>

    ${telemetryHtml}

    <div class="panel-box">
      <div class="panel-head">
        <span>一键运维快检与安全命令行</span>
        <div class="tb-group">
          ${diagOut && !diagOut.error ? `<span class="inline-badge ${diagOut.exit_code === 0 ? 'ok' : 'warn'}">${esc(diagOut.title)} · exit ${diagOut.exit_code} · ${fmtDuration(diagOut.duration_ms)}</span>` : ''}
          ${diagOut?.stdout ? `<button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(diagOut.stdout)}" data-label="已复制诊断输出">复制输出</button>` : ''}
        </div>
      </div>
      <div class="srv-diag-tools">
        <div class="srv-diag-pills">
          ${DIAG_PRESETS.map((p) => `<button type="button" class="qp-btn ${diagOut?.action === p.key ? 'active' : ''}" data-action="srv-diagnose" data-id="${esc(active.id)}" data-diag="${p.key}" ${diagLoading ? 'disabled' : ''}>${esc(p.label)}</button>`).join('')}
        </div>
        <div class="srv-diag-inputs">
          <div class="srv-mini-in">
            <span class="muted">du 目标目录</span>
            <input id="srv-du-path" class="mono" value="${esc(duDefault)}" placeholder="/" />
          </div>
          <div class="srv-cmd-in">
            <input id="srv-custom-cmd" class="mono" placeholder="输入安全只读运维命令（如 ls -lah /home/data/backup 或 uptime），受高危策略拦截与密码脱敏保护…" />
            <button type="button" class="btn btn-soft btn-sm" data-action="srv-run-custom-cmd" data-id="${esc(active.id)}" ${diagLoading ? 'disabled' : ''}>安全执行</button>
          </div>
        </div>
      </div>
      <div class="term-out srv-diag-out">${diagConsoleHtml}</div>
    </div>`;
}

export async function loadServerMetrics(serverId) {
  if (!serverId) return;
  state.serverMetricsLoading[serverId] = true;
  renderServersView();
  try {
    state.serverMetrics[serverId] = await api.getServerMetrics(serverId);
  } catch (e) {
    state.serverMetrics[serverId] = { error: e.message };
    toast('采集服务器指标失败：' + humanizeError(e.message), 'err');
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
  if (btn) btn.disabled = true;
  toast('正在测试服务器 SSH / SFTP 连接…');
  try {
    const r = await api.testServer(serverId);
    toast(`连接正常（${r.latency_ms}ms，主目录 ${r.remote_cwd}）`, 'ok');
  } catch (e) {
    toast('连接失败：' + humanizeError(e.message), 'err');
  } finally {
    if (btn) btn.disabled = false;
  }
}

export async function deleteManagedServer(serverId, onReload) {
  const srv = state.servers.find((s) => s.id === serverId);
  const ok = await askConfirm({
    title: `移除托管服务器「${srv?.name || serverId}」？`,
    desc: '仅从服务器列表移除此条目，不会影响任何已有的备份任务或服务器上的文件。',
    okText: '移除',
  });
  if (!ok) return;
  try {
    await api.deleteServer(serverId);
    delete state.serverMetrics[serverId];
    delete state.serverDiagOutput[serverId];
    if (state.selectedServerId === serverId) state.selectedServerId = null;
    toast('已移除托管服务器', 'ok');
    if (onReload) await onReload();
  } catch (e) {
    toast(e.message, 'err');
  }
}

/* =========================================================================
 * Add / Edit Managed Server Modal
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
  let text = raw.replace(/^ssh\s+/i, '').trim();
  let portFound = null;
  const pFlag = text.match(/(?:^|\s)-p\s*(\d{1,5})(?:\s|$)/);
  if (pFlag) {
    portFound = pFlag[1];
    text = text.replace(pFlag[0], ' ').trim();
  }
  const token = text.split(/\s+/).find((t) => t.includes('@') || t.includes('.') || t.includes(':')) || text;
  let user = null;
  let hostPart = token;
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
  if (changed) toast(`已解析：${f.ssh_username.value ? f.ssh_username.value + '@' : ''}${f.ssh_host.value}:${f.ssh_port.value}`, 'ok');
}

function syncServerModalAuth() {
  const f = document.getElementById('server-form');
  if (!f) return;
  const m = f.auth_method.value;
  document.getElementById('srv-key-row')?.classList.toggle('hidden', m === 'password');
  document.getElementById('srv-pass-row')?.classList.toggle('hidden', m === 'private_key');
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
  document.getElementById('srv-draft-status').textContent = '保存前可先一键测连';

  const existing = serverId ? state.servers.find((s) => s.id === serverId) : null;
  if (existing) {
    const isManagedEdit = existing.source === 'managed' && !promoteMode;
    document.getElementById('server-modal-title').textContent = isManagedEdit
      ? `编辑服务器 · ${existing.name}`
      : `保存为托管主机 · ${existing.name}`;
    state.editingServerOriginal = isManagedEdit ? existing : null;
    f.id.value = isManagedEdit ? existing.id : slugifyServerName(existing.name || existing.ssh.host);
    f.id.readOnly = isManagedEdit;
    f.name.value = existing.name || '';
    f.group.value = existing.source === 'managed' ? (existing.group || '') : '生产环境';
    f.tags.value = (existing.tags || []).join(', ');
    f.default_path.value = existing.default_path || '';
    f.notes.value = existing.notes || '';
    f.ssh_host.value = existing.ssh.host || '';
    f.ssh_port.value = existing.ssh.port || 22;
    f.ssh_username.value = existing.ssh.username || '';
    f.auth_method.value = existing.ssh.auth_method || 'password';
    f.private_key_path.value = existing.ssh.private_key_path || '';
    f.password_ref.value = existing.ssh.password_ref || '';
    f.passphrase_ref.value = existing.ssh.passphrase_ref || '';
    f.host_key_policy.value = existing.ssh.host_key_policy || 'tofu';
    f.inline_password.placeholder = existing.ssh.password_ref ? '已绑定加密密码（留空保持不变）' : '输入 SSH 登录密码';
  } else {
    document.getElementById('server-modal-title').textContent = '添加托管服务器';
    f.auth_method.value = 'password';
    f.ssh_port.value = 22;
    f.host_key_policy.value = 'tofu';
    f.inline_password.placeholder = '输入 SSH 登录密码（保存时自动加密）';
  }

  syncAllCustomSelects(f);
  syncServerModalAuth();
  renderServerDetectedKeys();
  openModal('server-modal');
}

function buildServerSshFromForm(f, passRef, phraseRef) {
  return {
    host: f.ssh_host.value.trim(),
    port: Number(f.ssh_port.value) || 22,
    username: f.ssh_username.value.trim(),
    auth_method: f.auth_method.value,
    private_key_path: f.private_key_path.value.trim() || null,
    passphrase_ref: phraseRef ?? (f.passphrase_ref.value.trim() || null),
    password_ref: passRef ?? (f.password_ref.value.trim() || null),
    host_key_policy: f.host_key_policy.value || 'tofu',
    connect_timeout_secs: 20,
    io_timeout_secs: 60,
    keepalive_interval_secs: 15,
    jump_host: state.editingServerOriginal?.ssh?.jump_host || null,
  };
}

async function sealServerInlineSecrets(f) {
  const safeId = (f.id.value.trim() || slugifyServerName(f.name.value || f.ssh_host.value)).replace(/[^a-zA-Z0-9._-]/g, '-');
  let passRef = f.password_ref.value.trim() || null;
  let phraseRef = f.passphrase_ref.value.trim() || null;
  if (f.inline_password.value) {
    const res = await api.saveSecret({ name: `srv-${safeId}-pass`, value: f.inline_password.value, prefer_vault: false });
    passRef = res.reference;
    f.password_ref.value = passRef;
    f.inline_password.value = '';
  }
  if (f.inline_passphrase.value) {
    const res = await api.saveSecret({ name: `srv-${safeId}-keypass`, value: f.inline_passphrase.value, prefer_vault: false });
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
    toast('请先填写服务器地址与登录账号', 'err');
    return;
  }
  if (btn) btn.disabled = true;
  const st = document.getElementById('srv-draft-status');
  st.textContent = '正在连接服务器…';
  try {
    const { passRef, phraseRef } = await sealServerInlineSecrets(f);
    const r = await api.testSshDraft(buildServerSshFromForm(f, passRef, phraseRef));
    st.innerHTML = `<span class="inline-badge ok">连接成功 · ${r.latency_ms}ms</span> ${esc(r.remote_cwd)}`;
    toast(`服务器连接成功（${r.latency_ms}ms）`, 'ok');
    if (onSecurityReload) onSecurityReload();
  } catch (e) {
    st.innerHTML = `<span class="inline-badge err">连接失败</span> ${esc(humanizeError(e.message))}`;
    toast('连接失败：' + humanizeError(e.message), 'err');
  } finally {
    if (btn) btn.disabled = false;
  }
}

export function initServerModalControls(onAfterSave) {
  const f = document.getElementById('server-form');
  if (!f) return;
  f.auth_method.addEventListener('change', syncServerModalAuth);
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
    if (!f.name.value.trim() || !f.ssh_host.value.trim() || !f.ssh_username.value.trim()) {
      toast('请填写服务器名称、地址与登录账号', 'err');
      return;
    }
    if (!f.id.value.trim()) f.id.value = slugifyServerName(f.name.value);
    const id = f.id.value.trim();
    if (!/^[a-zA-Z0-9_-]+$/.test(id)) {
      toast('服务器编号仅支持英文字母、数字、- 和 _', 'err');
      return;
    }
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
      };
      await api.saveServer(payload);
      delete f.id.dataset.touched;
      closeModal('server-modal');
      state.selectedServerId = id;
      toast(`已保存服务器「${payload.name}」`, 'ok');
      if (onAfterSave) await onAfterSave(id);
    } catch (e) {
      toast('保存失败：' + humanizeError(e.message), 'err');
    }
  });
}
