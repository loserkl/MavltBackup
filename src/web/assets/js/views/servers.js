import { displayName, isPrivacyModeEnabled, maskText, patchStableHtml, privateEndpoint, privateText } from '../privacy.js';
import { api, getSessionGen } from '../api.js';
import { state } from '../store.js';
import { getJsonPref, PREF_KEYS, setJsonPref } from '../lib/prefs.js';
import {
  formatClientDisplayPath,
  isValidClientRemotePath,
  isWindowsOs,
  normalizeClientRemotePath,
} from '../lib/remote_path.js';
import {
  authText,
  dotClass,
  downloadTextFile,
  esc,
  fmtBytes,
  fmtDuration,
  fmtSpeed,
  fmtTime,
  humanizeError,
  humanPolicy,
  ICONS,
} from '../formatters.js';
import { syncCustomSelect } from '../ui/dropdown.js';
import { askConfirm, closeModal, copyText, openModal, openReport, toast } from '../ui/modal.js';
import { exportLiveLogsCurrentBuffer, getFilteredLiveLogs } from './alerts_logs.js';
import { renderOverviewAlerts, renderOverviewServers } from './secondary.js';
import {
  bindTelemetryChartHover,
  renderCpuDetailVisual,
  renderFleetVisualOverview,
  renderListeningPortsPanel,
  renderMemoryCompositionVisual,
  renderTcpDistributionBar,
  renderTelemetryTrendPanel,
} from './server_charts.js';

/**
 * Server Operations, Live Traffic & Anti-Attack Radar, Service/Docker Lifecycle & Dedicated Server Log Center (Zero Inline JS).
 */

const DIAG_PRESETS = [
  { key: 'security_audit', label: '安全检查' },
  { key: 'java_ps', label: 'Java 进程' },
  { key: 'disk_hogs', label: '目录占用' },
  { key: 'large_files', label: '大文件 >100M' },
  { key: 'docker_ps', label: 'Docker' },
  { key: 'common_services', label: '常用服务' },
  { key: 'nginx_test', label: 'Nginx 检查' },
  { key: 'ssl_certs', label: 'SSL 证书' },
  { key: 'firewall_status', label: '防火墙' },
  { key: 'listening_ports', label: '监听端口' },
  { key: 'memory_detail', label: '内存排行' },
  { key: 'disk_inodes', label: 'Inode' },
  { key: 'recent_modified', label: '近 7 天修改' },
  { key: 'socket_summary', label: '网络连接' },
  { key: 'crontab_list', label: '定时任务' },
  { key: 'systemd_failed', label: '异常服务' },
  { key: 'recent_logins', label: '登录记录' },
  { key: 'network_ifaces', label: '网卡路由' },
  { key: 'recent_logs', label: '系统日志' },
];

const WINDOWS_DIAG_PRESETS = [
  { key: 'security_audit', label: '安全体检 (4625/防火墙)' },
  { key: 'rdp_sessions', label: 'RDP 会话与登录审计' },
  { key: 'iis_sites', label: 'IIS 站点与应用池' },
  { key: 'sql_server', label: 'SQL Server 与数据库' },
  { key: 'win_updates', label: '补丁与待重启' },
  { key: 'shared_folders', label: 'SMB 共享与会话' },
  { key: 'startup_items', label: '开机自启排查' },
  { key: 'listening_ports', label: '监听端口' },
  { key: 'memory_detail', label: '内存排行' },
  { key: 'disk_hogs', label: '目录占用' },
  { key: 'large_files', label: '大文件 >100M' },
  { key: 'common_services', label: '关键 Windows 服务' },
  { key: 'systemd_failed', label: '异常自动服务' },
  { key: 'firewall_status', label: 'Windows 防火墙' },
  { key: 'ssl_certs', label: 'SSL 证书到期' },
  { key: 'recent_logins', label: '登录事件 (4624/4625)' },
  { key: 'recent_logs', label: '系统错误事件' },
  { key: 'crontab_list', label: '计划任务' },
  { key: 'socket_summary', label: 'TCP 连接状态' },
  { key: 'network_ifaces', label: '网卡与 IP' },
  { key: 'java_ps', label: 'Java 进程' },
  { key: 'docker_ps', label: 'Docker' },
  { key: 'recent_modified', label: '近 7 天修改' },
];

const WINDOWS_BUILTIN_SNIPPETS = [
  { id: 'win-svc', name: '运行中服务', cmd: 'Get-Service | Where-Object Status -eq Running | Select-Object -First 30 Name,DisplayName,StartType | Format-Table -AutoSize' },
  { id: 'win-tcp', name: 'TCP 状态统计', cmd: 'Get-NetTCPConnection | Group-Object State | Sort-Object Count -Descending | Format-Table Name,Count -AutoSize' },
  { id: 'win-vol', name: '磁盘卷空间', cmd: 'Get-PSDrive -PSProvider FileSystem | Select-Object Name,@{N="UsedGB";E={[math]::Round($_.Used/1GB,2)}},@{N="FreeGB";E={[math]::Round($_.Free/1GB,2)}} | Format-Table -AutoSize' },
  { id: 'win-evt', name: '近期系统错误', cmd: 'Get-WinEvent -FilterHashtable @{LogName="System";Level=1,2} -MaxEvents 20 -ErrorAction SilentlyContinue | Format-Table TimeCreated,Id,ProviderName,Message -Wrap' },
  { id: 'win-sql', name: 'SQL Server 服务', cmd: 'Get-Service *SQL* -ErrorAction SilentlyContinue | Format-Table Name,Status,StartType,DisplayName -AutoSize' },
  { id: 'win-iis', name: 'IIS 站点状态', cmd: 'if (Get-Command Get-Website -ErrorAction SilentlyContinue) { Get-Website | Format-Table Name,State,PhysicalPath -AutoSize } else { "IIS WebAdministration 模块未安装" }' },
  { id: 'win-rdp-cfg', name: 'RDP 端口与会话', cmd: 'Get-ItemProperty "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" | Select-Object PortNumber,UserAuthentication; query user' },
  { id: 'win-port-pid', name: '按端口查占用进程', cmd: 'Get-NetTCPConnection -State Listen | Sort-Object LocalPort | Select-Object -First 35 LocalAddress,LocalPort,OwningProcess,@{N="Process";E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | Format-Table -AutoSize' },
  { id: 'win-smb', name: 'SMB 共享与活跃会话', cmd: 'Get-SmbShare | Select-Object Name,Path,Description | Format-Table -AutoSize; Get-SmbSession -ErrorAction SilentlyContinue | Format-Table ClientComputerName,ClientUserName,NumOpens -AutoSize' },
  { id: 'win-temp', name: 'Temp 目录体积 Top15', cmd: 'Get-ChildItem "$env:SystemRoot\\Temp" -ErrorAction SilentlyContinue | Sort-Object Length -Descending | Select-Object -First 15 @{N="MB";E={[math]::Round($_.Length/1MB,2)}},LastWriteTime,Name | Format-Table -AutoSize' },
  { id: 'win-time', name: '系统时间与时区', cmd: 'Get-Date; Get-TimeZone' },
  { id: 'win-hotfix', name: '近期系统补丁', cmd: 'Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 HotFixID,Description,InstalledOn | Format-Table -AutoSize' },
];

const BUILTIN_SNIPPETS = [
  { id: 'bi-oom', name: 'OOM 记录', cmd: '(dmesg -T 2>/dev/null || dmesg) | grep -iE "oom|killed process|out of memory" | tail -n 30 || echo "无 OOM 记录"' },
  { id: 'bi-tcp-states', name: 'TCP 状态', cmd: 'ss -tan | awk \'NR>1 {c[$1]++} END {for(k in c) printf "%-14s %d\\n", k, c[k]}\' | sort -k2 -rn' },
  { id: 'bi-io', name: '磁盘 IO', cmd: 'iostat -xz 1 2 2>/dev/null || vmstat 1 3' },
  { id: 'bi-docker-stats', name: 'Docker 资源', cmd: 'docker stats --no-stream --format "table {{.Name}}\\t{{.CPUPerc}}\\t{{.MemUsage}}\\t{{.NetIO}}"' },
  { id: 'bi-nginx-err', name: 'Nginx 错误', cmd: 'tail -n 40 /var/log/nginx/error.log 2>&1' },
  { id: 'bi-zombie', name: '僵尸进程', cmd: 'ps aux | awk \'$8 ~ /Z/ {print}\' || true' },
  { id: 'bi-ulimit', name: '文件句柄', cmd: 'cat /proc/sys/fs/file-nr && ulimit -n' },
  { id: 'bi-time', name: '系统时间', cmd: 'timedatectl status 2>/dev/null || date -u' },
];

function loadCustomSnippets() {
  const arr = getJsonPref(PREF_KEYS.OPS_SNIPPETS, []);
  return Array.isArray(arr) ? arr.filter((x) => x && x.name && x.cmd) : [];
}

function saveCustomSnippets(list) {
  setJsonPref(PREF_KEYS.OPS_SNIPPETS, list.slice(0, 30));
}

export function addCustomSnippetFromInput() {
  const cmdEl = document.getElementById('srv-custom-cmd');
  const nameEl = document.getElementById('srv-snippet-name');
  const cmd = (cmdEl?.value || '').trim();
  if (!cmd) {
    toast('请先在命令框输入要收藏的命令', 'warn');
    cmdEl?.focus();
    return;
  }
  const name = (nameEl?.value || '').trim() || cmd.slice(0, 22);
  const list = loadCustomSnippets();
  list.unshift({ id: `u-${Date.now()}`, name, cmd });
  saveCustomSnippets(list);
  if (nameEl) nameEl.value = '';
  toast(`已收藏运维片段「${name}」`, 'ok');
  renderServersView();
}

export async function deleteCustomSnippet(snippetId) {
  const list = loadCustomSnippets();
  const hit = list.find((s) => s.id === snippetId);
  if (!hit) return;
  const ok = await askConfirm({
    title: `删除命令片段「${hit.name}」？`,
    desc: `将从本机收藏夹移除：${hit.cmd}`,
    okText: '确认删除',
    danger: true,
  });
  if (!ok) return;
  saveCustomSnippets(list.filter((s) => s.id !== snippetId));
  toast('已删除命令片段');
  renderServersView();
}

function getFileManagerPins(serverId) {
  const map = getJsonPref(PREF_KEYS.FM_PINS, {});
  return Array.isArray(map?.[serverId]) ? map[serverId] : [];
}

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
  const all = getJsonPref(PREF_KEYS.SRV_PINNED_LOGS, {});
  return Array.isArray(all?.[serverId]) ? all[serverId] : [];
}

function savePinnedLogs(serverId, list) {
  const all = getJsonPref(PREF_KEYS.SRV_PINNED_LOGS, {});
  const next = all && typeof all === 'object' ? all : {};
  next[serverId] = list.slice(0, 15);
  setJsonPref(PREF_KEYS.SRV_PINNED_LOGS, next);
}

export function togglePinServerLogPath(serverId, path) {
  const srv = state.servers.find((s) => s.id === serverId);
  const os = srv?.os || 'linux';
  const clean = normalizeClientRemotePath(os, path);
  if (!serverId || !clean || !isValidClientRemotePath(os, path)) {
    toast(isWindowsOs(os) ? '请输入有效的 Windows 日志路径（如 C:\\inetpub\\logs\\app.log）' : '请输入以 / 开头的完整日志路径', 'err');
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
    toast(`已收藏日志：${formatClientDisplayPath(os, clean)}`, 'ok');
  }
  renderServersView();
}

function getPinnedConfigs(serverId) {
  const all = getJsonPref(PREF_KEYS.SRV_PINNED_CFGS, {});
  return Array.isArray(all?.[serverId]) ? all[serverId] : [];
}

function savePinnedConfigs(serverId, list) {
  const all = getJsonPref(PREF_KEYS.SRV_PINNED_CFGS, {});
  const next = all && typeof all === 'object' ? all : {};
  next[serverId] = list.slice(0, 25);
  setJsonPref(PREF_KEYS.SRV_PINNED_CFGS, next);
}

export function togglePinServerConfig(serverId, path) {
  const srv = state.servers.find((s) => s.id === serverId);
  const os = srv?.os || 'linux';
  const clean = normalizeClientRemotePath(os, path);
  if (!serverId || !clean || !isValidClientRemotePath(os, path)) {
    toast(isWindowsOs(os) ? '请输入有效的 Windows 配置文件路径（如 C:\\ProgramData\\ssh\\sshd_config）' : '请输入以 / 开头的完整配置文件路径', 'err');
    return;
  }
  const list = getPinnedConfigs(serverId);
  const idx = list.indexOf(clean);
  if (idx >= 0) {
    list.splice(idx, 1);
    savePinnedConfigs(serverId, list);
    toast('已取消收藏此配置文件');
  } else {
    list.unshift(clean);
    savePinnedConfigs(serverId, list);
    toast(`已收藏配置：${maskText(formatClientDisplayPath(os, clean))}`, 'ok');
  }
  renderServersView();
}

export async function loadServerConfigFiles(serverId) {
  if (!serverId) return;
  if (!state.servers.find((s) => s.id === serverId)?.capabilities?.allow_diagnostics) return;
  const req = Symbol();
  state.serverConfigLoading[serverId] = req;
  renderServersView();
  try {
    const res = await api.listServerConfigFiles(serverId);
    if (state.serverConfigLoading[serverId] !== req) return;
    state.serverConfigFiles[serverId] = Array.isArray(res?.items) ? res.items : [];
  } catch (e) {
    if (e.staleSession || e.status === 401 || state.serverConfigLoading[serverId] !== req) return;
    toast('扫描配置文件失败：' + humanizeError(e.message), 'err');
  } finally {
    if (state.serverConfigLoading[serverId] === req) {
      delete state.serverConfigLoading[serverId];
      renderServersView();
    }
  }
}

export function setServerConfigCatFilter(cat) {
  state.serverConfigCatFilter = cat || 'all';
  renderServersView();
}

export function setServerConfigSearch(q) {
  state.serverConfigSearch = String(q || '');
  renderServersView();
}

export async function validateConfigFromList(serverId, validator, path) {
  if (!serverId || !validator) return;
  openReport(
    `配置语法校验 (${validator})`,
    maskText(path || ''),
    '<div class="modal-loader"><span class="spin-ring"></span><span>正在服务器执行只读配置语法测试…</span></div>',
  );
  try {
    const r = await api.validateServerConfig(serverId, validator, path || null);
    const out = ((r.stdout || '') + (r.stderr ? `\n${r.stderr}` : '')).trim() || '(无输出)';
    openReport(
      r.title || `配置校验 (${validator})`,
      `${r.exit_code === 0 ? '校验通过' : `校验未通过 (exit ${r.exit_code})`} · 耗时 ${fmtDuration(r.duration_ms)}`,
      `<div class="auth-banner ${r.exit_code === 0 ? '' : 'err'}" style="margin-bottom:10px">${r.exit_code === 0 ? '✓ 配置语法有效，可安全重载服务。' : '✕ 检测到配置语法问题，请检查下方输出。'}</div><div class="term-out" style="border-radius:9px;max-height:50vh"><pre class="srv-diag-pre">${esc(maskText(out))}</pre></div>`,
    );
  } catch (e) {
    closeModal('report-modal');
    if (!e.staleSession) toast('语法校验失败：' + humanizeError(e.message), 'err');
  }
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
  const srv = state.servers.find((s) => s.id === serverId);
  if (isWindowsOs(srv)) loadServerRdpStatus(serverId, { background: true });
  if (srv?.access_mode === 'rdp_direct') return;
  hydrateServerMetricsHistory(serverId);
  if (state.serverSubTab === 'logs') {
    ensureServerLogSourcesAndFetch(serverId);
  } else if (state.serverSubTab === 'configs') {
    if (!state.serverConfigFiles[serverId] && !state.serverConfigLoading[serverId]) {
      loadServerConfigFiles(serverId);
    }
  } else if (state.serverSubTab === 'services') {
    loadServerServices(serverId);
    loadJavaApps(serverId);
    if (!state.serverMetrics[serverId] && !state.serverMetricsLoading[serverId]) {
      loadServerMetrics(serverId, { background: true });
    }
  } else if (!state.serverMetrics[serverId] && !state.serverMetricsLoading[serverId]) {
    loadServerMetrics(serverId);
  }
}

export function setServerViewMode(mode) {
  state.serverViewMode = mode === 'fleet' ? 'fleet' : 'single';
  renderServersView();
}

export function setServerChartMetric(metric) {
  if (!['resources', 'network', 'diskio', 'conn'].includes(metric)) return;
  state.serverChartMetric = metric;
  renderServersView();
}

export function setServerChartWindow(limit) {
  const n = Math.max(24, Math.min(120, Number(limit) || 60));
  state.serverChartWindow = n;
  const cur = getSelectedServer();
  if (cur && (state.serverMetricsHistoryLoaded[cur.id] || 0) < n) {
    hydrateServerMetricsHistory(cur.id, n);
  }
  renderServersView();
}

export function setServerProcSort(mode) {
  state.serverProcSort = mode === 'mem' ? 'mem' : 'cpu';
  renderServersView();
}

export function setServerFleetChartMetric(metric) {
  if (!['cpu', 'mem', 'disk', 'latency'].includes(metric)) return;
  state.serverFleetChartMetric = metric;
  renderServersView();
}

export function setServerAutoInterval(secs) {
  const n = [5, 10, 30].includes(Number(secs)) ? Number(secs) : 10;
  state.serverAutoRefreshSecs = n;
  if (state.serverAutoRefresh) {
    setServerAutoRefresh(true);
  } else {
    renderServersView();
  }
}

export async function hydrateServerMetricsHistory(serverId, requestedLimit = null) {
  const wantLimit = Math.max(24, Math.min(120, Number(requestedLimit) || Number(state.serverChartWindow) || 60));
  const prevLoaded = state.serverMetricsHistoryLoaded[serverId] || 0;
  if (!serverId || prevLoaded >= wantLimit) return;
  const srv = state.servers.find((s) => s.id === serverId);
  if (!srv?.capabilities?.allow_diagnostics) return;
  state.serverMetricsHistoryLoaded[serverId] = wantLimit;
  const gen = getSessionGen();
  try {
    const res = await api.getServerMetricsHistory(serverId, wantLimit, { background: true });
    if (gen !== getSessionGen()) return;
    const samples = Array.isArray(res?.samples) ? res.samples : [];
    state.serverMetricsRawSamples[serverId] = samples;
    if (!samples.length) return;
    const cpuHist = [];
    const memHist = [];
    const diskHist = [];
    const tcpHist = [];
    const latHist = [];
    const tsHist = [];
    const rxSeries = [];
    const txSeries = [];
    const netTsSeries = [];
    let prev = null;
    for (const s of samples) {
      const ts = Date.parse(s.sampled_at) || Date.now();
      tsHist.push(ts);
      if (s.cpu_pct != null) cpuHist.push(Math.max(0, Math.min(100, Number(s.cpu_pct))));
      else if (s.load_1m != null) cpuHist.push(Math.max(0, Math.min(100, Math.round(Number(s.load_1m) * 25))));
      else cpuHist.push(null);
      memHist.push(s.mem_pct != null ? Math.max(0, Math.min(100, Number(s.mem_pct))) : null);
      diskHist.push(s.max_disk_pct != null ? Math.max(0, Math.min(100, Number(s.max_disk_pct))) : null);
      tcpHist.push(s.tcp_established != null ? Math.max(0, Number(s.tcp_established)) : null);
      latHist.push(s.latency_ms != null ? Math.max(0, Number(s.latency_ms)) : null);
      if (prev && s.net_rx_bytes != null && prev.net_rx_bytes != null && s.net_tx_bytes != null && prev.net_tx_bytes != null) {
        const dt = (ts - Date.parse(prev.sampled_at)) / 1000;
        if (dt > 0.5 && dt <= 900 && s.net_rx_bytes >= prev.net_rx_bytes && s.net_tx_bytes >= prev.net_tx_bytes) {
          rxSeries.push(Math.round((s.net_rx_bytes - prev.net_rx_bytes) / dt));
          txSeries.push(Math.round((s.net_tx_bytes - prev.net_tx_bytes) / dt));
          netTsSeries.push(ts);
        }
      }
      prev = s;
    }
    const existing = state.serverMetricHistory[serverId] || { cpu: [], mem: [], disk: [], tcp: [], latency: [], ts: [] };
    const lastHistTs = tsHist.length ? tsHist[tsHist.length - 1] : 0;
    const liveTail = [];
    const exTs = existing.ts || [];
    for (let i = 0; i < (existing.cpu || []).length; i++) {
      if ((exTs[i] || 0) > lastHistTs) liveTail.push(i);
    }
    state.serverMetricHistory[serverId] = {
      cpu: [...cpuHist, ...liveTail.map((i) => existing.cpu[i])].slice(-120),
      mem: [...memHist, ...liveTail.map((i) => existing.mem[i])].slice(-120),
      disk: [...diskHist, ...liveTail.map((i) => existing.disk?.[i] ?? null)].slice(-120),
      tcp: [...tcpHist, ...liveTail.map((i) => existing.tcp?.[i] ?? null)].slice(-120),
      latency: [...latHist, ...liveTail.map((i) => existing.latency?.[i] ?? null)].slice(-120),
      ts: [...tsHist, ...liveTail.map((i) => exTs[i])].slice(-120),
    };
    const last = samples[samples.length - 1];
    if (rxSeries.length || txSeries.length) {
      const existingNet = state.serverNetHistory[serverId];
      if (!existingNet) {
        state.serverNetHistory[serverId] = {
          lastRx: Number(last.net_rx_bytes || 0),
          lastTx: Number(last.net_tx_bytes || 0),
          lastTs: Date.parse(last.sampled_at) || Date.now(),
          rxRateBps: rxSeries.length ? rxSeries[rxSeries.length - 1] : null,
          txRateBps: txSeries.length ? txSeries[txSeries.length - 1] : null,
          rxSeries: rxSeries.slice(-120),
          txSeries: txSeries.slice(-120),
          tsSeries: netTsSeries.slice(-120),
        };
      } else {
        const lastNetHistTs = netTsSeries.length ? netTsSeries[netTsSeries.length - 1] : 0;
        const exNetTs = existingNet.tsSeries || [];
        const netLiveTail = [];
        for (let i = 0; i < (existingNet.rxSeries || []).length; i++) {
          if ((exNetTs[i] || 0) > lastNetHistTs) netLiveTail.push(i);
        }
        existingNet.rxSeries = [...rxSeries, ...netLiveTail.map((i) => existingNet.rxSeries[i])].slice(-120);
        existingNet.txSeries = [...txSeries, ...netLiveTail.map((i) => existingNet.txSeries[i])].slice(-120);
        existingNet.tsSeries = [...netTsSeries, ...netLiveTail.map((i) => exNetTs[i])].slice(-120);
        if (existingNet.rxRateBps == null && rxSeries.length) {
          existingNet.rxRateBps = rxSeries[rxSeries.length - 1];
          existingNet.txRateBps = txSeries[txSeries.length - 1];
        }
      }
    }
    if (state.currentView === 'servers') renderServersView();
  } catch {
    if (gen === getSessionGen()) {
      if (prevLoaded > 0) state.serverMetricsHistoryLoaded[serverId] = prevLoaded;
      else delete state.serverMetricsHistoryLoaded[serverId];
    }
  }
}

export async function openServerAuditTimeline(serverId) {
  const srv = state.servers.find((s) => s.id === serverId);
  if (!srv) return;
  openReport(
    `操作留痕 · ${displayName(srv)}`,
    '仅显示该主机的运维、文件、诊断与权限变更审计（自动隐私脱敏）',
    '<div class="modal-loader"><span class="spin-ring lg"></span><span>正在加载审计轨迹…</span></div>',
  );
  try {
    const resp = await api.listAuditLogs(200);
    const logs = Array.isArray(resp?.items) ? resp.items : Array.isArray(resp) ? resp : [];
    state.auditLogs = logs;
    const matched = state.auditLogs.filter((a) => {
      const t = String(a.target || '');
      const d = String(a.detail || '');
      return t === serverId || t.startsWith(`${serverId}:`) || t.startsWith(`${serverId}/`) || d.includes(serverId);
    });
    const body = matched.length
      ? `<div class="panel-box tbl-box" style="max-height:56vh">
          <table class="tbl">
            <thead><tr><th>时间</th><th>动作</th><th>目标</th><th>结果</th><th>摘要</th></tr></thead>
            <tbody>
              ${matched.slice(0, 80).map((a) => {
                const cls = a.result === 'success' ? 'ok' : a.result === 'denied' ? 'warn' : 'err';
                return `
                  <tr>
                    <td class="num muted">${esc(fmtTime(a.timestamp ?? a.created_at))}</td>
                    <td><code>${esc(maskText(a.action))}</code></td>
                    <td class="mono muted" style="max-width:170px;overflow-wrap:anywhere">${esc(maskText(a.target || '—'))}</td>
                    <td><span class="inline-badge ${cls}">${esc(maskText(a.result))}</span></td>
                    <td class="muted" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(maskText(a.detail || ''))}">${esc(maskText(a.detail || '—'))}</td>
                  </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>`
      : '<div class="zero-box" style="padding:32px 16px">暂未记录到该服务器相关的审计操作。</div>';
    openReport(
      `操作留痕 · ${displayName(srv)}`,
      `共匹配 ${matched.length} 条审计记录 · 仅展示最近 80 条（已按隐私规则脱敏）`,
      body,
    );
  } catch (e) {
    if (!e.staleSession) {
      openReport(
        `操作留痕 · ${displayName(srv)}`,
        '',
        `<div class="err-human"><strong>无法加载审计记录</strong>${esc(maskText(humanizeError(e.message)))}</div>`,
      );
    }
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
  if (cur && state.serverSubTab === 'configs') {
    if (!state.serverConfigFiles[cur.id] && !state.serverConfigLoading[cur.id]) {
      loadServerConfigFiles(cur.id);
    }
  } else if (cur && state.serverSubTab === 'services') {
    if (!state.serverServices[cur.id] && !state.serverServicesLoading[cur.id]) {
      loadServerServices(cur.id);
    }
    if (!state.serverJavaApps[cur.id] && !state.serverJavaAppsLoading[cur.id]) {
      loadJavaApps(cur.id);
    }
    if (!state.serverMetrics[cur.id] && !state.serverMetricsLoading[cur.id]) {
      loadServerMetrics(cur.id, { background: true });
    }
  } else if (cur && state.serverSubTab === 'monitor' && !state.serverMetrics[cur.id] && !state.serverMetricsLoading[cur.id]) {
    loadServerMetrics(cur.id);
  }
}

export function openServiceLogs(serverId, unitName) {
  if (!serverId || !unitName) return;
  state.selectedServerId = serverId;
  setServerSubTab('logs', {
    kind: 'journal',
    target: unitName,
    label: `服务 · ${unitName}`,
  });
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

export async function loadServerRdpStatus(serverId, opts = {}) {
  const srv = state.servers.find((s) => s.id === serverId);
  if (!srv || !isWindowsOs(srv)) return;
  const gen = getSessionGen();
  try {
    const res = await api.getRdpTunnelStatus(serverId, opts);
    if (gen !== getSessionGen()) return;
    state.serverRdpTunnels[serverId] = res;
    if (state.currentView === 'servers' && state.selectedServerId === serverId) {
      renderServersView();
    }
  } catch {}
}

export async function openServerRdpTunnel(serverId) {
  const srv = state.servers.find((s) => s.id === serverId);
  if (!srv || !isWindowsOs(srv)) return;
  if (!srv.capabilities?.allow_rdp) {
    toast('请先开启「安全远程桌面隧道」权限', 'warn');
    return;
  }
  state.serverRdpLoading[serverId] = true;
  renderServersView();
  try {
    const res = await api.openRdpTunnel(serverId);
    state.serverRdpTunnels[serverId] = {
      server_id: serverId,
      os: 'windows',
      allow_rdp: true,
      rdp_port: srv.rdp_port || 3389,
      rdp_target_host: srv.rdp_target_host || '127.0.0.1',
      active: true,
      tunnel: res.tunnel,
    };
    toast(`RDP 隧道已开启：${res.tunnel?.local_bind}`, 'ok');
  } catch (e) {
    if (!e.staleSession && !e.cancelled) {
      toast('开启 RDP 隧道失败：' + humanizeError(e.message), 'err');
    }
  } finally {
    delete state.serverRdpLoading[serverId];
    renderServersView();
  }
}

export async function closeServerRdpTunnel(serverId) {
  if (!serverId) return;
  state.serverRdpLoading[serverId] = true;
  renderServersView();
  try {
    await api.closeRdpTunnel(serverId);
    const prev = state.serverRdpTunnels[serverId] || {};
    state.serverRdpTunnels[serverId] = Object.assign({}, prev, { active: false, tunnel: null });
    toast('已关闭安全 RDP 隧道', 'ok');
  } catch (e) {
    if (!e.staleSession) toast('关闭 RDP 隧道失败：' + humanizeError(e.message), 'err');
  } finally {
    delete state.serverRdpLoading[serverId];
    renderServersView();
  }
}

export async function downloadServerRdpFile(serverId) {
  if (!serverId) return;
  try {
    const { text, filename } = await api.downloadRdpFile(serverId);
    downloadTextFile(filename, text, 'application/x-rdp;charset=utf-8');
    toast(`已下载 ${filename}`, 'ok');
  } catch (e) {
    if (!e.staleSession) toast('下载 .rdp 文件失败：' + humanizeError(e.message), 'err');
  }
}

export async function downloadServerDirectRdpFile(serverId) {
  if (!serverId) return;
  try {
    const { text, filename } = await api.downloadDirectRdpFile(serverId);
    downloadTextFile(filename, text, 'application/x-rdp;charset=utf-8');
    toast(`已下载 ${filename}`, 'ok');
  } catch (e) {
    if (!e.staleSession) toast('下载直连 .rdp 文件失败：' + humanizeError(e.message), 'err');
  }
}

export function copyServerRdpAddress(serverId) {
  const st = state.serverRdpTunnels[serverId];
  const bind = st?.tunnel?.local_bind;
  if (!bind) {
    toast('请先开启安全 RDP 隧道', 'warn');
    return;
  }
  copyText(bind, `已复制本机隧道地址 ${bind}`);
}

export function openServerLogsForPath(serverId, filePath = '') {
  if (serverId) state.selectedServerId = serverId;
  const srv = state.servers.find((s) => s.id === (serverId || state.selectedServerId));
  const os = srv?.os || 'linux';
  const clean = normalizeClientRemotePath(os, filePath);
  if (clean && isValidClientRemotePath(os, filePath)) {
    setServerSubTab('logs', {
      kind: 'file',
      target: clean,
      label: clean.split('/').pop() || clean,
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

function renderSparklineSvg(values, tone = 'ok') {
  const clean = Array.isArray(values)
    ? values.filter((v) => v != null && Number.isFinite(Number(v)))
    : [];
  if (clean.length < 2) return '';
  const w = 78;
  const h = 24;
  const pts = clean.map((v, i) => {
    const x = (i / (clean.length - 1)) * w;
    const clamped = Math.max(0, Math.min(100, Number(v) || 0));
    const y = h - 2 - (clamped / 100) * (h - 4);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const stroke = tone === 'err' ? 'var(--err)' : tone === 'warn' ? 'var(--warn)' : 'var(--indigo)';
  const area = `0,${h} ${pts.join(' ')} ${w},${h}`;
  return `<svg class="srv-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
    <polygon points="${area}" fill="${stroke}" fill-opacity="0.14"/>
    <polyline points="${pts.join(' ')}" fill="none" stroke="${stroke}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>
  </svg>`;
}

export function setServerGroupFilter(group) {
  state.serverGroupFilter = group || 'all';
  renderServersView();
}

export async function batchCheckAllServers() {
  if (state.serverBatchChecking) return;
  const targets = state.servers.filter((s) => s.capabilities?.allow_diagnostics);
  if (!targets.length) {
    toast('暂无开启「远程诊断」权限的服务器', 'warn');
    return;
  }
  state.serverBatchChecking = true;
  const gen = getSessionGen();
  renderServersView();
  let okCnt = 0;
  let errCnt = 0;
  const concurrency = 3;
  let idx = 0;
  const worker = async () => {
    while (idx < targets.length && gen === getSessionGen()) {
      const srv = targets[idx++];
      await loadServerMetrics(srv.id, { background: true });
      if (gen !== getSessionGen()) return;
      const m = state.serverMetrics[srv.id];
      if (m && !m.error) okCnt += 1;
      else errCnt += 1;
      renderServersView();
    }
  };
  try {
    await Promise.all(Array.from({ length: Math.min(concurrency, targets.length) }, worker));
    if (gen === getSessionGen()) {
      toast(`批量巡检完成：${okCnt} 台正常${errCnt ? ` · ${errCnt} 台异常` : ''}`, errCnt ? 'warn' : 'ok');
    }
  } finally {
    if (gen === getSessionGen()) {
      state.serverBatchChecking = false;
      renderServersView();
    }
  }
}

export async function inspectDockerContainer(serverId, containerName) {
  if (!serverId || !containerName) return;
  openReport(
    `容器详情 · ${containerName}`,
    '正在获取容器状态、挂载点与端口映射…',
    '<div class="modal-loader"><span class="spin-ring lg"></span><span>读取只读容器信息（自动省略环境变量密钥）…</span></div>',
  );
  try {
    const r = await api.dockerAction(serverId, containerName, 'inspect');
    openReport(
      `容器详情 · ${containerName}`,
      `耗时 ${fmtDuration(r.duration_ms)} · 仅展示只读状态与配置（不含环境变量敏感值）`,
      `<div class="term-out" style="border-radius:9px;max-height:54vh"><pre class="srv-diag-pre">${esc(maskText(r.stdout || '(无输出)'))}</pre></div>`,
    );
  } catch (e) {
    openReport(
      `获取容器详情失败 · ${containerName}`,
      '',
      `<div class="err-human"><strong>无法读取容器信息</strong>${esc(maskText(humanizeError(e.message)))}<div class="err-tech mono">${esc(maskText(e.message))}</div></div>`,
    );
  }
}

function renderDualNetSparkline(rxSeries, txSeries, serverId = '', loading = false) {
  const len = Math.max(rxSeries?.length || 0, txSeries?.length || 0);
  if (len < 2) {
    return `<div class="net-spark-empty">
      <span class="muted">连续 2 次采样后显示实时带宽</span>
      ${serverId ? `<button type="button" class="btn btn-ghost btn-xs ${loading ? 'is-loading' : ''}" data-action="srv-refresh-metrics" data-id="${esc(serverId)}" ${loading ? 'disabled' : ''}>再采一次</button>` : ''}
    </div>`;
  }
  const w = 260;
  const h = 44;
  const all = [...(rxSeries || []), ...(txSeries || [])];
  const maxVal = Math.max(1024, ...all);
  const toPts = (arr) =>
    arr
      .map((v, i) => {
        const x = (i / Math.max(1, arr.length - 1)) * w;
        const y = h - 3 - (Math.max(0, Number(v) || 0) / maxVal) * (h - 6);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  const rxPts = toPts(rxSeries || []);
  const txPts = toPts(txSeries || []);
  const rxArea = rxPts ? `0,${h - 2} ${rxPts} ${w},${h - 2}` : '';
  const txArea = txPts ? `0,${h - 2} ${txPts} ${w},${h - 2}` : '';
  return `<div class="net-dual-wrap">
    <span class="net-dual-peak num">峰 ${esc(fmtSpeed(maxVal))}</span>
    <svg class="net-dual-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <line x1="0" y1="${(h / 2).toFixed(1)}" x2="${w}" y2="${(h / 2).toFixed(1)}" stroke="var(--line)" stroke-width="1" stroke-dasharray="3 3"/>
      <line x1="0" y1="${h - 2}" x2="${w}" y2="${h - 2}" stroke="var(--line-2)" stroke-width="1"/>
      ${rxArea ? `<polygon points="${rxArea}" fill="var(--indigo)" fill-opacity="0.11"/>` : ''}
      ${txArea ? `<polygon points="${txArea}" fill="var(--ok-dot)" fill-opacity="0.11"/>` : ''}
      ${rxPts ? `<polyline points="${rxPts}" fill="none" stroke="var(--indigo)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>` : ''}
      ${txPts ? `<polyline points="${txPts}" fill="none" stroke="var(--ok-dot)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>` : ''}
    </svg>
  </div>`;
}

export async function loadJavaApps(serverId) {
  if (!serverId) return;
  if (!state.servers.find((s) => s.id === serverId)?.capabilities?.allow_diagnostics) return;
  const req = Symbol();
  state.serverJavaAppsLoading[serverId] = req;
  renderServersView();
  try {
    const apps = await api.listJavaApps(serverId);
    if (state.serverJavaAppsLoading[serverId] !== req) return;
    state.serverJavaApps[serverId] = Array.isArray(apps) ? apps : [];
  } catch (e) {
    if (e.staleSession || e.status === 401 || state.serverJavaAppsLoading[serverId] !== req) return;
    toast('扫描 Java 进程失败：' + humanizeError(e.message), 'err');
  } finally {
    if (state.serverJavaAppsLoading[serverId] === req) {
      delete state.serverJavaAppsLoading[serverId];
      renderServersView();
    }
  }
}

export async function inspectJavaApp(serverId, pid, action = 'summary', appName = '') {
  if (!serverId || !pid) return;
  const labels = {
    summary: 'JVM 综合体检',
    top_threads: '高 CPU 线程堆栈与死锁排查',
    gc: 'GC 与堆内存趋势采样',
    vm_flags: 'JVM 启动参数与版本',
  };
  const label = labels[action] || 'JVM 诊断';
  const nameTxt = appName ? ` · ${maskText(appName)}` : '';
  openReport(
    `${label} (PID ${pid}${nameTxt})`,
    '正在安全采集只读 JVM 诊断信息（不会触发 Full GC / STW 停顿）…',
    '<div class="modal-loader"><span class="spin-ring lg"></span><span>正在采集 JVM 指标与线程信息…</span></div>',
  );
  try {
    const r = await api.inspectJavaApp(serverId, pid, action);
    const out = (r.stdout || '') + (r.stderr ? `\n[stderr]\n${r.stderr}` : '') || '(无输出)';
    const maskedOut = maskText(out);
    const privacyOn = isPrivacyModeEnabled();
    openReport(
      `${label} (PID ${pid}${nameTxt})`,
      `耗时 ${fmtDuration(r.duration_ms)} · exit ${r.exit_code}${r.truncated ? ' · 输出已截断' : ''}`,
      `${privacyOn && maskedOut !== out ? '<div class="srv-privacy-bar" style="border-radius:7px;margin-bottom:8px;border:1px solid var(--warn-bd)"><span>当前处于隐私遮罩模式，部分 IP/端口已打码</span><button type="button" class="btn btn-soft btn-xs" data-action="toggle-privacy-mode">切换明文</button></div>' : ''}<div class="term-out" style="border-radius:9px;max-height:58vh"><pre class="srv-diag-pre">${esc(maskedOut)}</pre></div>`,
    );
  } catch (e) {
    openReport(
      `${label}失败 (PID ${pid})`,
      '',
      `<div class="err-human"><strong>JVM 诊断失败</strong>${esc(maskText(humanizeError(e.message)))}<div class="err-tech mono">${esc(maskText(e.message))}</div></div>`,
    );
  }
}

export async function scanServerLogDirAction(serverId, dir) {
  const sid = serverId || getSelectedServer()?.id;
  const srv = state.servers.find((s) => s.id === sid);
  const os = srv?.os || 'linux';
  const cleanDir = normalizeClientRemotePath(os, dir);
  if (!sid) return;
  if (!cleanDir || !isValidClientRemotePath(os, dir)) {
    toast(isWindowsOs(os) ? '请输入有效的 Windows 目录路径，如 C:\\inetpub\\logs 或 D:\\Logs' : '请输入以 / 开头的目录路径，例如 /opt/app/logs 或 /data', 'warn');
    return;
  }
  state.serverLogScanning[sid] = true;
  renderServersView();
  try {
    const res = await api.scanServerLogDir(sid, cleanDir);
    state.serverLogScannedDir[sid] = res.dir || cleanDir;
    state.serverLogScannedFiles[sid] = Array.isArray(res.files) ? res.files : [];
    toast(`在 ${maskText(cleanDir)} 下找到 ${state.serverLogScannedFiles[sid].length} 个日志文件`, 'ok');
  } catch (e) {
    if (e.staleSession || e.status === 401) return;
    toast('扫描日志目录失败：' + humanizeError(e.message), 'err');
  } finally {
    delete state.serverLogScanning[sid];
    renderServersView();
  }
}

export function clearScannedLogDir(serverId) {
  const sid = serverId || getSelectedServer()?.id;
  if (!sid) return;
  delete state.serverLogScannedDir[sid];
  delete state.serverLogScannedFiles[sid];
  renderServersView();
}

export function jumpServerLogError(delta = 1) {
  const box = document.getElementById('srv-log-body');
  if (!box) return;
  const errLines = Array.from(box.querySelectorAll('.sl-line.err'));
  if (!errLines.length) {
    toast('当前日志输出中没有检测到 ERROR / Exception 行');
    return;
  }
  errLines.forEach((el) => el.classList.remove('jump-focus'));
  let next = state.serverLogErrCursor + (delta >= 0 ? 1 : -1);
  if (next < 0) next = errLines.length - 1;
  if (next >= errLines.length) next = 0;
  state.serverLogErrCursor = next;
  const target = errLines[next];
  target.classList.add('jump-focus');
  target.scrollIntoView({ behavior: 'smooth', block: 'center' });
  const counterEl = document.getElementById('srv-log-err-pos');
  if (counterEl) counterEl.textContent = `${next + 1}/${errLines.length}`;
}

export async function loadServerServices(serverId) {
  if (!serverId) return;
  if (!state.servers.find((s) => s.id === serverId)?.capabilities?.allow_diagnostics) return;
  const req = Symbol();
  state.serverServicesLoading[serverId] = req;
  renderServersView();
  try {
    const res = await api.listServerServices(serverId);
    if (state.serverServicesLoading[serverId] !== req) return;
    state.serverServices[serverId] = Array.isArray(res?.services) ? res.services : [];
  } catch (e) {
    if (e.staleSession || e.status === 401 || state.serverServicesLoading[serverId] !== req) return;
    toast('获取系统服务列表失败：' + humanizeError(e.message), 'err');
  } finally {
    if (state.serverServicesLoading[serverId] === req) {
      delete state.serverServicesLoading[serverId];
      renderServersView();
    }
  }
}

export function setServerServiceFilter(filter) {
  state.serverServiceFilter = filter || 'all';
  renderServersView();
}

export function setServerServiceSearch(q) {
  state.serverServiceSearch = String(q || '');
  renderServersView();
}

export async function runServiceLifecycleAction(serverId, unit, action) {
  const srv = state.servers.find((s) => s.id === serverId);
  if (!srv || !unit) return;
  if (action === 'status') {
    openReport(
      `服务状态 · ${unit}`,
      displayName(srv),
      '<div class="modal-loader"><span class="spin-ring lg"></span><span>正在查询 systemctl status…</span></div>',
    );
    try {
      const r = await api.serviceAction(serverId, unit, 'status');
      openReport(
        `服务状态 · ${unit}`,
        `退出码 ${r.exit_code} · 耗时 ${fmtDuration(r.duration_ms)}`,
        `<div class="term-out" style="border-radius:9px;max-height:54vh"><pre class="srv-diag-pre">${esc(maskText((r.stdout || '') + (r.stderr ? `\n${r.stderr}` : '') || '(无输出)'))}</pre></div>`,
      );
    } catch (e) {
      openReport(`查询服务状态失败 · ${unit}`, '', `<div class="err-human"><strong>查询失败</strong>${esc(maskText(humanizeError(e.message)))}</div>`);
    }
    return;
  }
  const labels = { start: '启动', stop: '停止', restart: '重启', reload: '重载配置' };
  const label = labels[action] || action;
  const isWin = isWindowsOs(srv);
  const isDanger = action === 'stop' || action === 'restart';
  const ok = await askConfirm({
    title: `确认${label}${isWin ? ' Windows ' : '系统'}服务「${unit}」？`,
    desc: isWin
      ? `将在 ${displayName(srv)} 上执行 Windows 服务 ${action}（${unit}）${action === 'stop' ? '，相关业务将停止响应' : ''}。`
      : `将在 ${displayName(srv)} 上执行 systemctl ${action} ${unit}.service${action === 'stop' ? '，相关业务将停止响应' : ''}。`,
    okText: `确认${label}`,
    danger: isDanger,
  });
  if (!ok) return;
  toast(`正在${label}服务 ${unit}…`);
  try {
    const r = await api.serviceAction(serverId, unit, action);
    if (r.exit_code === 0) {
      toast(`服务 ${unit} ${label}成功（${fmtDuration(r.duration_ms)}）`, 'ok');
      await Promise.all([loadServerServices(serverId), loadServerMetrics(serverId, { background: true })]);
    } else {
      toast(`操作返回非零状态 (${r.exit_code})：${maskText(r.stderr || r.stdout)}`, 'err');
    }
  } catch (e) {
    if (!e.staleSession) toast(`${label}服务失败：` + humanizeError(e.message), 'err');
  }
}

export async function runDockerLifecycle(serverId, containerName, action) {
  const srv = state.servers.find((s) => s.id === serverId);
  if (!srv || !containerName) return;
  const labels = { start: '启动', stop: '停止', restart: '重启' };
  const label = labels[action] || action;
  const ok = await askConfirm({
    title: `确认${label}容器「${containerName}」？`,
    desc: `将在 ${displayName(srv)} 上执行 docker ${action} ${containerName}${action === 'stop' ? '，容器内服务将停止' : ''}。`,
    okText: `确认${label}`,
    danger: action === 'stop' || action === 'restart',
  });
  if (!ok) return;
  toast(`正在${label}容器 ${containerName}…`);
  try {
    const r = await api.dockerAction(serverId, containerName, action);
    if (r.exit_code === 0) {
      toast(`容器 ${containerName} ${label}完成（${fmtDuration(r.duration_ms)}）`, 'ok');
      await loadServerMetrics(serverId);
    } else {
      toast(`${label}返回非零状态 (${r.exit_code})：${maskText(r.stderr || r.stdout)}`, 'err');
    }
  } catch (e) {
    if (!e.staleSession) toast(`${label}容器失败：` + humanizeError(e.message), 'err');
  }
}

export async function restartDockerContainer(serverId, containerName) {
  return runDockerLifecycle(serverId, containerName, 'restart');
}

export function downloadServerDiagOutput(serverId) {
  const sid = serverId || getSelectedServer()?.id;
  const out = sid ? state.serverDiagOutput[sid] : null;
  if (!out || out.error || (!out.stdout && !out.stderr)) {
    return;
  }
  const text = maskText((out.stdout || '') + (out.stderr ? `\n[stderr]\n${out.stderr}` : ''));
  const fname = `diag-${(out.action || 'report').replace(/[^a-zA-Z0-9_-]+/g, '_')}.txt`;
  downloadTextFile(fname, text, 'text/plain;charset=utf-8');
  toast(`已导出 ${fname}`, 'ok');
}

export function setServerDiagSearch(val) {
  state.serverDiagSearch = String(val || '');
  const active = getSelectedServer();
  if (!active) return;
  const pre = document.getElementById('srv-diag-pre');
  const diagOut = state.serverDiagOutput[active.id];
  if (pre && diagOut && !diagOut.error) {
    const full = maskText((diagOut.stdout || '') + (diagOut.stderr ? `\n[stderr]\n${diagOut.stderr}` : '') || '(无输出)');
    const kw = state.serverDiagSearch.trim().toLowerCase();
    pre.textContent = kw
      ? full.split(/\r?\n/).filter((line) => line.toLowerCase().includes(kw)).join('\n') || '(无匹配输出行)'
      : full;
  }
}

function contextModeToBounds(mode) {
  switch (mode) {
    case 'c5': return { before_lines: 5, after_lines: 5 };
    case 'c15': return { before_lines: 15, after_lines: 15 };
    case 'stack25': return { before_lines: 3, after_lines: 25 };
    default: return { before_lines: 0, after_lines: 0 };
  }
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
      if (raw === '--') {
        return '<div class="sl-line sep"><span class="sl-ln">···</span><span class="sl-txt">上下文分隔</span></div>';
      }
      const lower = raw.toLowerCase();
      let cls = '';
      if (/^\s*caused by:/.test(lower) || /\b(error|err|fatal|crit|emerg|panic|exception|outofmemoryerror|stackoverflowerror|failed|traceback)\b/.test(lower)) {
        cls = 'err';
      } else if (/^\s+at\s+[\w.$]+\(/.test(raw) || /^\s+\.\.\.\s+\d+\s+more\b/.test(raw)) {
        cls = 'stack';
      } else if (/\b(warn|warning)\b/.test(lower)) {
        cls = 'warn';
      }
      // Split & highlight on raw text BEFORE escaping HTML so searching "amp"/"lt"/"quot" never corrupts entities!
      let safe;
      if (kwRe) {
        const parts = raw.split(kwRe);
        safe = parts
          .map((part, i) => (i % 2 === 1 ? `<mark class="sl-hl">${esc(part)}</mark>` : esc(part)))
          .join('');
      } else {
        safe = esc(raw);
      }
      return `<div class="sl-line ${cls}"><span class="sl-ln">${idx + 1}</span><span class="sl-txt">${safe}</span></div>`;
    })
    .join('');
}

function countLogErrors(text) {
  if (!text) return 0;
  let cnt = 0;
  for (const raw of text.split(/\r?\n/)) {
    const lower = raw.toLowerCase();
    if (/^\s*caused by:/.test(lower) || /\b(error|err|fatal|crit|emerg|panic|exception|outofmemoryerror|stackoverflowerror|failed|traceback)\b/.test(lower)) {
      cnt++;
    }
  }
  return cnt;
}

function serverLogContent(res, keyword, loading = false) {
  if (res?.error) {
    return `<div class="err-human" style="margin:14px"><strong>读取失败</strong>${esc(maskText(humanizeError(res.error)))}<div class="err-tech mono">${esc(maskText(res.error))}</div></div>`;
  }
  if (res) return renderFormattedLogLines(res.content, keyword);
  return loading
    ? '<div class="modal-loader" style="color:#94a3b8;height:100%"><span class="spin-ring lg"></span><span>正在读取服务器日志…</span></div>'
    : '<div class="term-zero">点击左侧 Java/应用日志、系统服务、日志文件或扫描任意应用目录即可查看</div>';
}

function serverLogStats(res) {
  return res && !res.error ? `${res.line_count} 行${res.truncated ? '（已截断）' : ''} · ${fmtDuration(res.duration_ms)}` : '';
}

function renderLogFileBtn(sid, f, isAct) {
  const isGz = f.path.toLowerCase().endsWith('.gz');
  return `
    <button type="button" class="srv-log-src-btn ${isAct('file', f.path) ? 'active' : ''}" data-action="srv-log-pick" data-id="${esc(sid)}" data-kind="file" data-target="${esc(f.path)}" data-label="${esc(f.label)}" title="${esc(maskText(f.path))}">
      <span class="srv-log-src-lbl mono">${isGz ? '<span class="gz-badge">GZ</span>' : ''}${esc(maskText(f.label))}</span>
      <span class="srv-log-src-meta num">${fmtBytes(f.size_bytes)}</span>
    </button>`;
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
  const scannedDir = state.serverLogScannedDir[sid] || '';
  const scannedFiles = state.serverLogScannedFiles[sid] || [];
  const scanningDir = !!state.serverLogScanning[sid];
  const privacyOn = isPrivacyModeEnabled();
  const errCount = res && !res.error ? countLogErrors(res.content) : 0;

  const isAct = (kind, target) => cur && cur.kind === kind && cur.target === target;

  const isWin = isWindowsOs(active);
  const quickItems = isWin
    ? [
        { kind: 'journal', target: 'errors', label: '系统错误事件', show: true },
        { kind: 'journal', target: 'system', label: 'System 事件日志', show: true },
        { kind: 'journal', target: 'application', label: 'Application 事件日志', show: true },
        { kind: 'journal', target: 'security', label: 'Security 登录安全', show: true },
        { kind: 'journal', target: 'rdp', label: 'RDP 远程桌面会话', show: true },
        { kind: 'journal', target: 'openssh', label: 'OpenSSH 登录日志', show: true },
        { kind: 'journal', target: 'task_scheduler', label: '计划任务执行日志', show: true },
      ]
    : [
        { kind: 'journal', target: 'errors', label: '系统报错 (err)', show: !src || src.has_journalctl },
        { kind: 'journal', target: 'system', label: '系统全部日志', show: !src || src.has_journalctl },
        { kind: 'dmesg', target: 'dmesg', label: '内核 dmesg', show: true },
      ].filter((x) => x.show);

  const quickScanDirs = isWin
    ? [
        { label: 'C:\\inetpub\\logs', path: '/C:/inetpub/logs' },
        { label: 'C:\\ProgramData', path: '/C:/ProgramData' },
        { label: 'C:\\Logs', path: '/C:/Logs' },
        { label: 'D:\\Logs', path: '/D:/Logs' },
        { label: 'D:\\Backups', path: '/D:/Backups' },
      ]
    : [
        { label: '/opt', path: '/opt' },
        { label: '/data', path: '/data' },
        { label: '/home', path: '/home' },
        { label: '/var/log', path: '/var/log' },
      ];

  const sidebarBody = srcLoading && !src
    ? `<div class="modal-loader" style="padding:28px 12px"><span class="spin-ring"></span><span class="muted">扫描应用与系统日志源…</span></div>`
    : `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title">
          <span>快捷扫描目录</span>
          <button type="button" class="link-btn" style="font-size:11px" data-action="srv-log-rediscover" data-id="${esc(sid)}">刷新源</button>
        </div>
        <div class="srv-log-quick-dirs">
          ${quickScanDirs.map((d) => `<button type="button" class="qchip mono" data-action="srv-log-scan-dir" data-id="${esc(sid)}" data-dir="${esc(d.path)}" ${scanningDir ? 'disabled' : ''}>${esc(d.label)}</button>`).join('')}
        </div>
      </div>

      ${scannedDir ? `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title">
          <span title="${esc(maskText(scannedDir))}">目录: ${esc(maskText(scannedDir.split('/').filter(Boolean).pop() || scannedDir))} (${scannedFiles.length})</span>
          <button type="button" class="link-btn" style="font-size:11px" data-action="srv-log-clear-scan" data-id="${esc(sid)}">清除</button>
        </div>
        ${scannedFiles.length
          ? scannedFiles.map((f) => renderLogFileBtn(sid, f, isAct)).join('')
          : '<div class="muted" style="font-size:11px;padding:4px 7px">该目录下未发现 .log/.out/.gz</div>'}
      </div>` : ''}

      ${src?.app_logs?.length ? `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title"><span>Java / 应用日志</span><span class="num">${src.app_logs.length}</span></div>
        ${src.app_logs.map((f) => renderLogFileBtn(sid, f, isAct)).join('')}
      </div>` : ''}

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

      <div class="fm-side-sec">
        <div class="srv-log-sec-title"><span>系统快捷日志</span></div>
        ${quickItems.map((it) => `
          <button type="button" class="srv-log-src-btn ${isAct(it.kind, it.target) ? 'active' : ''}" data-action="srv-log-pick" data-id="${esc(sid)}" data-kind="${it.kind}" data-target="${esc(it.target)}" data-label="${esc(it.label)}">
            <span class="srv-log-src-lbl">${esc(it.label)}</span>
          </button>`).join('')}
      </div>

      ${src?.files?.length ? `
      <div class="fm-side-sec">
        <div class="srv-log-sec-title"><span>系统日志文件</span><span class="num">${src.files.length}</span></div>
        ${src.files.map((f) => renderLogFileBtn(sid, f, isAct)).join('')}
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
  const hasTimeRange = Boolean(opt.since || opt.until);
  const rangeLabel = hasTimeRange
    ? `${opt.since ? opt.since.slice(5, 16).replace('T', ' ') : '起始'} ~ ${opt.until ? opt.until.slice(5, 16).replace('T', ' ') : '现在'}`
    : '';

  return `
    <div class="srv-log-workbench">
      <aside class="panel-box srv-log-sidebar">
        <div class="srv-log-custom">
          <input id="srv-log-custom-path" class="mono" value="${cur?.kind === 'file' ? esc(formatClientDisplayPath(active.os, cur.target)) : esc(scannedDir ? formatClientDisplayPath(active.os, scannedDir) : '')}" placeholder="${isWin ? '路径或目录，如 C:\\inetpub\\logs' : '路径或目录，如 /opt/app/logs'}" />
          <button type="button" class="btn btn-soft btn-xs" data-action="srv-log-open-custom" data-id="${esc(sid)}" title="直接查看指定日志文件（支持 .gz）">看</button>
          <button type="button" class="btn btn-ghost btn-xs ${scanningDir ? 'is-loading' : ''}" data-action="srv-log-scan-dir" data-id="${esc(sid)}" title="扫描该目录下所有 .log / .out / .gz 文件" ${scanningDir ? 'disabled' : ''}>扫</button>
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
              <button type="button" class="sr-b ${opt.level === 'stack' ? 'active' : ''}" data-action="srv-log-level" data-level="stack" title="专为 Java/后端设计：捕获 Exception/Error 并自动携带前后堆栈行">异常堆栈</button>
            </div>
            <input id="srv-log-kw" class="srv-log-kw" value="${esc(opt.keyword)}" placeholder="过滤关键词 / traceId，回车…" />
            <div class="seg-rect" title="搜索或按级别筛选时附带的上下文行数（防 Java 堆栈截断）">
              <button type="button" class="sr-b ${(opt.contextMode || 'none') === 'none' ? 'active' : ''}" data-action="srv-log-ctx" data-ctx="none">±0</button>
              <button type="button" class="sr-b ${opt.contextMode === 'c5' ? 'active' : ''}" data-action="srv-log-ctx" data-ctx="c5">±5行</button>
              <button type="button" class="sr-b ${opt.contextMode === 'c15' ? 'active' : ''}" data-action="srv-log-ctx" data-ctx="c15">±15行</button>
              <button type="button" class="sr-b ${opt.contextMode === 'stack25' ? 'active' : ''}" data-action="srv-log-ctx" data-ctx="stack25">+25栈</button>
            </div>
            <div class="seg-rect">
              ${[100, 200, 500, 1000].map((n) => `<button type="button" class="sr-b ${Number(opt.lines) === n ? 'active' : ''}" data-action="srv-log-lines" data-lines="${n}">${n}</button>`).join('')}
            </div>
            ${hasTimeRange ? `
              <span class="srv-log-range-pill mono" title="当前预览已限定时间范围：${esc(opt.since || '不限')} ~ ${esc(opt.until || '不限')}">
                <span>${esc(rangeLabel)}</span>
                <button type="button" data-action="srv-log-clear-range" title="清除时间范围，恢复最新日志">✕</button>
              </span>` : ''}
          </div>
          <div class="srv-log-toolbar-r">
            ${errCount > 0 ? `
              <div class="srv-log-err-nav" title="在报错/异常行之间快速上下跳转">
                <span class="inline-badge err num">报错 ${errCount}<span id="srv-log-err-pos" style="margin-left:3px;opacity:0.8"></span></span>
                <button type="button" class="btn btn-ghost btn-xs" data-action="srv-log-err-jump" data-delta="-1" title="上一条报错">↑</button>
                <button type="button" class="btn btn-ghost btn-xs" data-action="srv-log-err-jump" data-delta="1" title="下一条报错">↓</button>
              </div>` : ''}
            <label class="sw-lab" title="每 3 秒自动拉取最新日志">
              <span>追踪</span>
              <input type="checkbox" class="sw sm" data-change="srv-log-follow" ${opt.autoFollow ? 'checked' : ''} />
            </label>
            <label class="sw-lab">
              <span>换行</span>
              <input type="checkbox" class="sw sm" data-change="srv-log-wrap" ${opt.wrap ? 'checked' : ''} />
            </label>
            ${privacyOn ? '<button type="button" class="btn btn-ghost btn-xs" data-action="toggle-privacy-mode" title="关闭隐私遮罩以显示明文 IP/端口">明文</button>' : ''}
            <button type="button" class="btn btn-soft btn-xs ${logLoading ? 'is-loading' : ''}" data-action="srv-log-refresh" data-id="${esc(sid)}" ${logLoading ? 'disabled' : ''}>刷新</button>
            <button type="button" class="btn btn-ghost btn-xs" title="${privacyOn ? '复制脱敏日志' : '复制日志'}" data-action="srv-log-copy" data-id="${esc(sid)}" ${res?.content ? '' : 'disabled'}>复制</button>
            <button type="button" class="btn btn-ghost btn-xs" title="下载日志（支持按指定时间范围导出完整片段）" data-action="srv-log-download" data-id="${esc(sid)}" ${cur ? '' : 'disabled'}>下载</button>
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
    const { before_lines, after_lines } = contextModeToBounds(opt.contextMode);
    state.serverLogErrCursor = -1;
    const res = await api.readServerLog(
      sid,
      {
        kind: active.kind,
        target: active.target,
        lines: Number(opt.lines) || 200,
        keyword: opt.keyword || null,
        level: opt.level === 'all' ? null : opt.level,
        before_lines,
        after_lines,
        since: opt.since ? formatDateTimeLocalToRfc3339(opt.since, false) : null,
        until: opt.until ? formatDateTimeLocalToRfc3339(opt.until, true) : null,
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
          for (const btn of document.querySelectorAll('[data-action="srv-log-copy"]')) {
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

function pad2(n) {
  return String(n).padStart(2, '0');
}

function toDateTimeLocalValue(date) {
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}T${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
}

function formatDateTimeLocalToRfc3339(val, isEnd = false) {
  const s = String(val || '').trim();
  if (!s) return null;
  const normalized = s.length === 16 ? `${s}:${isEnd ? '59' : '00'}` : s;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return normalized.replace('T', ' ');
  const offsetMin = -d.getTimezoneOffset();
  const sign = offsetMin >= 0 ? '+' : '-';
  const abs = Math.abs(offsetMin);
  const hh = pad2(Math.floor(abs / 60));
  const mm = pad2(abs % 60);
  return `${normalized}${sign}${hh}:${mm}`;
}

export function applyLogExportPreset(preset) {
  const now = new Date();
  let start = new Date(now.getTime() - 3600 * 1000);
  let end = now;
  if (preset === '15m') {
    start = new Date(now.getTime() - 15 * 60 * 1000);
  } else if (preset === '1h') {
    start = new Date(now.getTime() - 60 * 60 * 1000);
  } else if (preset === '6h') {
    start = new Date(now.getTime() - 6 * 60 * 60 * 1000);
  } else if (preset === '24h') {
    start = new Date(now.getTime() - 24 * 60 * 60 * 1000);
  } else if (preset === 'today') {
    start = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0, 0, 0);
  } else if (preset === 'yesterday') {
    start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1, 0, 0, 0);
    end = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1, 23, 59, 59);
  }
  const sinceEl = document.getElementById('log-export-since');
  const untilEl = document.getElementById('log-export-until');
  if (sinceEl) sinceEl.value = toDateTimeLocalValue(start);
  if (untilEl) untilEl.value = toDateTimeLocalValue(end);
  document.querySelectorAll('#log-export-presets .qchip').forEach((b) => {
    b.classList.toggle('active', b.dataset.preset === preset);
  });
}

export function setLogExportMode(mode) {
  const m = mode === 'current' ? 'current' : 'range';
  if (state.logExportContext) state.logExportContext.mode = m;
  document.querySelectorAll('#log-export-mode-seg .sf-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.mode === m);
  });
  document.getElementById('log-export-range-panel')?.classList.toggle('hidden', m !== 'range');
  document.getElementById('log-export-current-panel')?.classList.toggle('hidden', m === 'range');
  const previewBtn = document.getElementById('log-export-preview-btn');
  if (previewBtn) {
    previewBtn.classList.toggle('hidden', !(m === 'range' && state.logExportContext?.kind === 'server'));
  }
}

export function openLogExportModal(ctx) {
  const isServer = ctx?.kind === 'server';
  const titleEl = document.getElementById('log-export-title');
  const subEl = document.getElementById('log-export-sub');
  const levelSel = document.getElementById('log-export-level');
  const kwEl = document.getElementById('log-export-keyword');
  const hintEl = document.getElementById('log-export-hint');
  const curPanel = document.getElementById('log-export-current-panel');
  const sinceEl = document.getElementById('log-export-since');
  const untilEl = document.getElementById('log-export-until');

  if (isServer) {
    const sid = ctx.serverId || getSelectedServer()?.id;
    const srv = state.servers.find((s) => s.id === sid);
    const activeSrc = sid ? state.serverLogActive[sid] : null;
    if (!sid || !activeSrc) {
      toast('请先在左侧选择要下载的日志源', 'warn');
      return;
    }
    const res = state.serverLogResult[sid];
    const opt = state.serverLogOptions;
    state.logExportContext = { kind: 'server', serverId: sid, mode: 'range' };
    if (titleEl) titleEl.textContent = '下载服务器日志';
    if (subEl) subEl.textContent = `${srv ? displayName(srv) : sid} · ${maskText(res?.title || activeSrc.label || activeSrc.target)}`;
    if (levelSel) {
      levelSel.innerHTML = [
        '<option value="all">全部级别</option>',
        '<option value="error">仅 ERROR / 异常</option>',
        '<option value="warn">仅 WARN</option>',
        '<option value="stack">异常堆栈（含上下文）</option>',
      ].join('');
      levelSel.value = opt.level || 'all';
      syncCustomSelect(levelSel);
    }
    if (kwEl) kwEl.value = opt.keyword || '';
    if (opt.since || opt.until) {
      if (sinceEl) sinceEl.value = opt.since || '';
      if (untilEl) untilEl.value = opt.until || '';
      document.querySelectorAll('#log-export-presets .qchip').forEach((b) => b.classList.remove('active'));
    } else {
      applyLogExportPreset('1h');
    }
    if (hintEl) {
      hintEl.innerHTML = '按时间范围提取远端日志（支持 <code>journalctl</code> / Docker / <code>.gz</code>，上限 16 MB，自动脱敏）。';
    }
    if (curPanel) {
      curPanel.textContent = res?.content
        ? `导出当前预览的 ${res.line_count || 0} 行（${isPrivacyModeEnabled() ? '已脱敏' : '明文'}）。`
        : '暂无预览内容，请切到「按时间范围导出」。';
    }
  } else {
    const liveRows = getFilteredLiveLogs();
    state.logExportContext = { kind: 'local', mode: 'range' };
    if (titleEl) titleEl.textContent = '导出本机后台日志';
    if (subEl) subEl.textContent = '按时间范围导出 data_dir/logs/mavltbackup.log*';
    if (levelSel) {
      levelSel.innerHTML = [
        '<option value="all">全部级别</option>',
        '<option value="info">普通 (INFO)</option>',
        '<option value="warn">提醒 (WARN)</option>',
        '<option value="error">错误 (ERROR)</option>',
      ].join('');
      levelSel.value = state.logFilter || 'all';
      syncCustomSelect(levelSel);
    }
    if (kwEl) kwEl.value = document.getElementById('log-search')?.value || '';
    applyLogExportPreset('1h');
    if (hintEl) {
      hintEl.innerHTML = '扫描本机 <code>mavltbackup.log*</code> 滚动日志并按时间范围提取（上限 16 MB，自动脱敏）。';
    }
    if (curPanel) {
      curPanel.textContent = liveRows.length
        ? `导出当前已筛选的 ${liveRows.length} 条日志。`
        : '暂无缓冲日志，请用「按时间范围导出」。';
    }
  }

  setLogExportMode('range');
  openModal('log-export-modal');
}

export function applyLogExportPreview() {
  const ctx = state.logExportContext;
  if (!ctx || ctx.kind !== 'server') return;
  const since = (document.getElementById('log-export-since')?.value || '').trim();
  const until = (document.getElementById('log-export-until')?.value || '').trim();
  if (since && until && since > until) {
    toast('开始时间不能晚于结束时间', 'warn');
    return;
  }
  const level = document.getElementById('log-export-level')?.value || 'all';
  const keyword = (document.getElementById('log-export-keyword')?.value || '').trim();
  stopServerLogFollow(false);
  Object.assign(state.serverLogOptions, { since, until, level, keyword });
  closeModal('log-export-modal');
  state.logExportContext = null;
  renderServersView();
  fetchActiveServerLog(ctx.serverId);
}

export function clearServerLogTimeRange() {
  state.serverLogOptions.since = '';
  state.serverLogOptions.until = '';
  renderServersView();
  const cur = getSelectedServer();
  if (cur) fetchActiveServerLog(cur.id);
}

export async function submitLogExportForm() {
  const ctx = state.logExportContext;
  if (!ctx) return;

  if (ctx.mode === 'current') {
    if (ctx.kind === 'server') {
      const res = state.serverLogResult[ctx.serverId];
      if (!res?.content) {
        toast('当前预览窗口没有可下载的日志内容', 'warn');
        return;
      }
      const nameBase = maskText(res.target || 'server').replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '') || 'server';
      downloadTextFile(`${nameBase}.log`, maskText(res.content), 'text/plain;charset=utf-8');
      toast(`已下载 ${nameBase}.log（${res.line_count || 0} 行）`, 'ok');
      closeModal('log-export-modal');
      state.logExportContext = null;
      return;
    }
    if (exportLiveLogsCurrentBuffer()) {
      closeModal('log-export-modal');
      state.logExportContext = null;
    }
    return;
  }

  const sinceRaw = (document.getElementById('log-export-since')?.value || '').trim();
  const untilRaw = (document.getElementById('log-export-until')?.value || '').trim();
  if (!sinceRaw && !untilRaw) {
    toast('请至少填写开始时间或结束时间', 'warn');
    return;
  }
  if (sinceRaw && untilRaw && sinceRaw > untilRaw) {
    toast('开始时间不能晚于结束时间', 'warn');
    return;
  }

  const level = document.getElementById('log-export-level')?.value || 'all';
  const keyword = (document.getElementById('log-export-keyword')?.value || '').trim();
  const btn = document.getElementById('log-export-submit-btn');
  if (btn) {
    btn.disabled = true;
    btn.classList.add('is-loading');
    btn.textContent = '正在提取导出…';
  }
  try {
    const since = sinceRaw ? formatDateTimeLocalToRfc3339(sinceRaw, false) : null;
    const until = untilRaw ? formatDateTimeLocalToRfc3339(untilRaw, true) : null;
    if (ctx.kind === 'server') {
      const activeSrc = state.serverLogActive[ctx.serverId];
      if (!activeSrc) {
        toast('请先选择日志源', 'warn');
        return;
      }
      const { before_lines, after_lines } = contextModeToBounds(state.serverLogOptions.contextMode);
      const out = await api.downloadServerLog(ctx.serverId, {
        kind: activeSrc.kind,
        target: activeSrc.target,
        lines: 50000,
        keyword: keyword || null,
        level: level === 'all' ? null : level,
        before_lines,
        after_lines,
        since,
        until,
      });
      if (!out.text) {
        toast('指定时间范围内未匹配到日志内容（请确认服务器时区或放宽时间/关键词条件）', 'warn');
        return;
      }
      const safeContent = isPrivacyModeEnabled() ? maskText(out.text) : out.text;
      const safeName = maskText(out.filename || 'server.log').replace(/[^a-zA-Z0-9._-]+/g, '_');
      downloadTextFile(safeName, safeContent, 'text/plain;charset=utf-8');
      toast(
        `已下载 ${safeName}（${out.lines} 行${out.truncated ? ' · 达到 16MB 上限已截断' : ''}）`,
        out.truncated ? 'warn' : 'ok',
      );
      closeModal('log-export-modal');
      state.logExportContext = null;
    } else {
      const jobId = document.getElementById('log-job-filter')?.value || '';
      const out = await api.exportLocalLogs({
        since,
        until,
        level: level === 'all' ? null : level,
        job_id: jobId || null,
        keyword: keyword || null,
      });
      if (!out.text) {
        toast('指定时间范围内未匹配到本机日志文件记录', 'warn');
        return;
      }
      const safeContent = isPrivacyModeEnabled() ? maskText(out.text) : out.text;
      downloadTextFile(out.filename || 'mavltbackup-daemon.log', safeContent, 'text/plain;charset=utf-8');
      toast(
        `已导出 ${out.filename}（${out.lines} 行${out.truncated ? ' · 达到 16MB 上限已截断' : ''}）`,
        out.truncated ? 'warn' : 'ok',
      );
      closeModal('log-export-modal');
      state.logExportContext = null;
    }
  } catch (e) {
    if (!e.staleSession) toast('导出日志失败：' + humanizeError(e.message), 'err');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.classList.remove('is-loading');
      btn.textContent = '下载 .log';
    }
  }
}

export function downloadActiveServerLog(serverId) {
  openLogExportModal({ kind: 'server', serverId: serverId || getSelectedServer()?.id });
}

let lastRenderedServerId = null;
let lastRenderedSubTab = null;
let stageScrollBound = false;
let stageScrollRaf = 0;

export function resetServerRenderCache() {
  lastRenderedServerId = null;
  lastRenderedSubTab = null;
}

function syncServerStageScrollClass() {
  const stageEl = document.getElementById('servers-ops-stage');
  if (!stageEl) return;
  const canvasEl = document.getElementById('main-canvas');
  const stageScrollable = stageEl.scrollHeight > stageEl.clientHeight + 4;
  const scrolled = stageScrollable
    ? stageEl.scrollTop > 72
    : Boolean(canvasEl && state.currentView === 'servers' && canvasEl.scrollTop > 120);
  stageEl.classList.toggle('is-scrolled', scrolled);
}

function bindServerStageScroll() {
  if (stageScrollBound) return;
  const stageEl = document.getElementById('servers-ops-stage');
  if (!stageEl) return;
  stageScrollBound = true;
  const onScroll = () => {
    if (stageScrollRaf) return;
    stageScrollRaf = requestAnimationFrame(() => {
      stageScrollRaf = 0;
      syncServerStageScrollClass();
    });
  };
  stageEl.addEventListener('scroll', onScroll, { passive: true });
  document.getElementById('main-canvas')?.addEventListener('scroll', onScroll, { passive: true });
}

export function scrollServerStageTop() {
  const stageEl = document.getElementById('servers-ops-stage');
  const canvasEl = document.getElementById('main-canvas');
  if (stageEl && stageEl.scrollHeight > stageEl.clientHeight + 4) {
    stageEl.scrollTo({ top: 0, behavior: 'smooth' });
  } else if (canvasEl) {
    canvasEl.scrollTo({ top: 0, behavior: 'smooth' });
  }
}

/* =========================================================================
 * Main Server Ops Workbench Renderer
 * ========================================================================= */
export function renderServersView() {
  const badge = document.getElementById('badge-servers');
  if (badge) badge.textContent = String(state.servers.length);

  const listEl = document.getElementById('servers-list-panel');
  const stageEl = document.getElementById('servers-ops-stage');
  const singleWrap = document.getElementById('servers-workbench-single');
  const fleetStage = document.getElementById('servers-fleet-stage');
  if (!listEl || !stageEl) return;

  bindServerStageScroll();
  const prevListScroll = listEl.scrollTop;

  const isFleet = state.serverViewMode === 'fleet';
  document.querySelectorAll('#srv-view-mode-seg .sr-b').forEach((b) => {
    b.classList.toggle('active', b.dataset.mode === (isFleet ? 'fleet' : 'single'));
  });
  if (singleWrap) singleWrap.classList.toggle('hidden', isFleet);
  if (fleetStage) fleetStage.classList.toggle('hidden', !isFleet);
  const fleetSubbar = document.getElementById('srv-fleet-subbar');
  if (fleetSubbar && (!isFleet || !state.servers.length)) {
    fleetSubbar.classList.add('hidden');
  }

  const collectedCnt = state.servers.filter((s) => state.serverMetrics[s.id] && !state.serverMetrics[s.id].error).length;
  const totalAlerts = state.servers.reduce((acc, s) => acc + (state.serverMetrics[s.id]?.alerts?.length || 0), 0);
  const fleetHint = document.getElementById('srv-fleet-hint');
  if (fleetHint) {
    fleetHint.textContent = state.servers.length
      ? `共 ${state.servers.length} 台 · 已采集 ${collectedCnt} 台${totalAlerts ? ` · ${totalAlerts} 项预警` : ''}`
      : '尚未添加服务器';
  }

  const listCountEl = document.getElementById('srv-list-count');
  if (listCountEl) {
    listCountEl.textContent = `${state.servers.length} 台`;
  }

  for (const bid of ['srv-top-batch-check-btn']) {
    const batchBtn = document.getElementById(bid);
    if (batchBtn) {
      batchBtn.disabled = !!state.serverBatchChecking;
      batchBtn.classList.toggle('is-loading', !!state.serverBatchChecking);
      const labelEl = batchBtn.querySelector('.btn-label');
      if (labelEl) labelEl.textContent = state.serverBatchChecking ? '刷新中…' : '刷新全部';
      else batchBtn.textContent = state.serverBatchChecking ? '刷新中…' : '刷新全部';
    }
  }

  if (isFleet && fleetStage) {
    renderServersFleetView(fleetStage);
    return;
  }

  const groupChipsEl = document.getElementById('srv-group-chips');
  const groupCountMap = new Map();
  for (const s of state.servers) {
    const g = (s.group || '').trim();
    if (g) {
      groupCountMap.set(g, (groupCountMap.get(g) || 0) + 1);
    }
  }
  const groups = Array.from(groupCountMap.keys());
  if (groupChipsEl) {
    if (groups.length >= 1) {
      if (state.serverGroupFilter !== 'all' && !groupCountMap.has(state.serverGroupFilter)) {
        state.serverGroupFilter = 'all';
      }
      groupChipsEl.classList.remove('hidden');
      const groupHtml = [
        `<button type="button" class="srv-group-chip" data-action="srv-set-group" data-group="all">全部 (${state.servers.length})</button>`,
        ...groups.map((g) => {
          const cnt = groupCountMap.get(g) || 0;
          return `<button type="button" class="srv-group-chip" data-action="srv-set-group" data-group="${esc(g)}">${esc(maskText(g))} (${cnt})</button>`;
        }),
      ].join('');
      patchStableHtml(groupChipsEl, groupHtml);
      groupChipsEl.querySelectorAll('.srv-group-chip[data-group]').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.group === state.serverGroupFilter);
      });
    } else {
      groupChipsEl.classList.add('hidden');
      patchStableHtml(groupChipsEl, '');
    }
  }

  const q = (document.getElementById('srv-search')?.value || '').trim().toLowerCase();
  const filtered = state.servers.filter((s) => {
    if (state.serverGroupFilter !== 'all' && (s.group || '').trim() !== state.serverGroupFilter) return false;
    if (!q) return true;
    return `${s.name} ${s.id} ${s.group || ''} ${(s.tags || []).join(' ')} ${s.ssh.host} ${s.ssh.username}`
      .toLowerCase()
      .includes(q);
  });

  if (!state.servers.length) {
    if (!state.loadedDomains.has('servers')) {
      listEl.innerHTML = '<div class="zero-box" style="padding:36px 18px"><p class="muted" style="margin:0">正在加载服务器…</p></div>';
      stageEl.dataset.tab = 'loading';
      stageEl.innerHTML = `
        <div class="panel-box zero-box" style="min-height:420px">
          <p style="font-size:15px;font-weight:650;color:var(--ink);margin:0">正在加载服务器列表…</p>
          <p class="muted" style="margin:0">正在同步本机托管主机配置。</p>
        </div>`;
      lastRenderedServerId = null;
      lastRenderedSubTab = null;
      return;
    }
    listEl.innerHTML = `
      <div class="zero-box" style="padding:36px 18px">
        <p style="margin:0;font-weight:650;color:var(--ink)">暂无服务器</p>
        <p class="muted" style="margin:0">添加后即可体检、看日志与管理文件</p>
        <button type="button" class="btn btn-primary btn-sm" style="margin-top:6px" data-action="open-server-modal">+ 添加服务器</button>
      </div>`;
    stageEl.dataset.tab = 'empty';
    stageEl.innerHTML = `
      <div class="panel-box zero-box" style="min-height:420px">
        <div class="guide-ico subtle" style="margin-bottom:4px">${ICONS.server}</div>
        <p style="font-size:15.5px;font-weight:700;color:var(--ink);margin:0">添加第一台服务器</p>
        <p class="muted" style="margin:0;max-width:360px">一站式查看资源监控、服务与容器日志、快捷诊断和远程文件。</p>
        <button type="button" class="btn btn-primary" style="margin-top:8px" data-action="open-server-modal">+ 添加服务器</button>
      </div>`;
    lastRenderedServerId = null;
    lastRenderedSubTab = null;
    stageEl.scrollTop = 0;
    stageEl.classList.remove('is-scrolled');
    return;
  }

  const active = getSelectedServer();
  const nextListHtml = filtered.length
    ? filtered
        .map((s) => {
          const m = state.serverMetrics[s.id];
          const maxDisk = m?.disks?.length ? Math.max(...m.disks.map((d) => d.use_pct)) : null;
          const alerts = Array.isArray(m?.alerts) ? m.alerts : [];
          const hasErrAlert = alerts.some((a) => a.level === 'err');
          const hasWarnAlert = alerts.length > 0;
          const dotCls = m
            ? m.error || hasErrAlert
              ? 'err'
              : hasWarnAlert || (maxDisk !== null && maxDisk >= 90)
                ? 'warn'
                : 'ok'
            : '';
          const isRdpOnly = isWindowsOs(s) && s.access_mode === 'rdp_direct';
          const osBadge = isRdpOnly
            ? '<span class="inline-badge run" style="font-size:10px;padding:1px 5px">RDP</span>'
            : isWindowsOs(s)
              ? '<span class="inline-badge run" style="font-size:10px;padding:1px 5px">Win</span>'
              : '';
          const alertBadge = alerts.length
            ? `<span class="inline-badge ${hasErrAlert ? 'err' : 'warn'}" title="${esc(maskText(alerts[0].title))}">⚠ ${alerts.length}</span>`
            : osBadge;
          const linkedCount = (state.jobs || []).filter(
            (x) =>
              x.config.ssh.host.toLowerCase() === s.ssh.host.toLowerCase() &&
              Number(x.config.ssh.port) === Number(s.ssh.port),
          ).length;
          let metaRightHtml = '';
          if (isRdpOnly) {
            metaRightHtml = '<span class="srv-item-mode">远程桌面</span>';
          } else if (m && !m.error) {
            const diskHot = maxDisk !== null && maxDisk >= 75;
            const memHot = Number(m.mem_usage_pct || 0) >= 80;
            const cpuHot = Number(m.cpu_usage_pct || 0) >= 80;
            if (diskHot) {
              metaRightHtml = `<span class="srv-item-hot ${usageClass(maxDisk) === 'err' ? 'err-txt' : 'warn-txt'} num">磁盘 ${Math.round(maxDisk)}%</span>`;
            } else if (memHot) {
              metaRightHtml = `<span class="srv-item-hot ${usageClass(m.mem_usage_pct) === 'err' ? 'err-txt' : 'warn-txt'} num">内存 ${Math.round(Number(m.mem_usage_pct))}%</span>`;
            } else if (cpuHot) {
              metaRightHtml = `<span class="srv-item-hot ${usageClass(m.cpu_usage_pct) === 'err' ? 'err-txt' : 'warn-txt'} num">CPU ${Math.round(Number(m.cpu_usage_pct))}%</span>`;
            } else if (s.ssh.jump_host) {
              metaRightHtml = '<span class="srv-item-mode">跳板机</span>';
            }
          } else if (s.ssh.jump_host) {
            metaRightHtml = '<span class="srv-item-mode">跳板机</span>';
          }
          return `
            <button type="button" class="srv-list-item" data-action="srv-select" data-id="${esc(s.id)}">
              <div class="srv-item-top">
                <span class="srv-item-name">
                  <span class="jc-dot ${dotCls}"></span>
                  <span>${esc(displayName(s))}</span>
                </span>
                ${alertBadge}
              </div>
              <div class="srv-item-meta">
                <span class="srv-item-meta-l">${s.group ? esc(maskText(s.group)) : '默认'}${linkedCount ? ` · ${linkedCount} 备份` : ''}</span>
                ${metaRightHtml}
              </div>
            </button>`;
        })
        .join('')
    : '<div class="zero-box" style="padding:28px 16px">无匹配服务器</div>';
  if (patchStableHtml(listEl, nextListHtml)) {
    listEl.scrollTop = prevListScroll;
  }
  listEl.querySelectorAll('.srv-list-item[data-id]').forEach((btn) => {
    btn.classList.toggle('active', Boolean(active && btn.dataset.id === active.id));
  });

  if (!active) return;

  const m = state.serverMetrics[active.id];
  const loading = !!state.serverMetricsLoading[active.id];
  const diagOut = state.serverDiagOutput[active.id];
  const diagLoading = !!state.serverDiagLoading[active.id];
  const tab = state.serverSubTab || 'monitor';
  const isWinActive = isWindowsOs(active);

  const tagsHtml = [
    isWinActive ? '<span class="inline-badge run">Windows Server</span>' : '',
    ...(active.tags || []).map((t) => `<span class="inline-badge neutral">${esc(maskText(t))}</span>`),
  ].filter(Boolean).join('');

  let tabContentHtml = '';

  if (tab === 'configs') {
    tabContentHtml = renderServerConfigsTab(active);
  } else if (!active.capabilities?.allow_diagnostics && !(tab === 'diag' && active.capabilities?.allow_remote_exec)) {
    tabContentHtml = `
      <div class="panel-box zero-box" style="padding:44px 24px">
        <strong>未开启监控与日志</strong>
        <p class="muted" style="max-width:360px;margin:4px 0 12px">当前主机为只读 SFTP 模式，可开启对应权限以查看监控和日志。</p>
        <button type="button" class="btn btn-primary btn-sm" data-action="srv-edit-perms" data-id="${esc(active.id)}">开启权限</button>
      </div>`;
  } else if (tab === 'services') {
    const svcList = state.serverServices[active.id];
    const svcLoading = !!state.serverServicesLoading[active.id];
    const javaApps = state.serverJavaApps[active.id];
    const javaLoading = !!state.serverJavaAppsLoading[active.id];
    const svcFilter = state.serverServiceFilter || 'all';
    const svcQ = (state.serverServiceSearch || '').trim().toLowerCase();
    const visibleSvcs = (svcList || []).filter((u) => {
      if (svcFilter === 'active' && u.active_state !== 'active') return false;
      if (svcFilter === 'failed' && u.active_state !== 'failed') return false;
      if (svcQ && !`${u.name} ${u.description}`.toLowerCase().includes(svcQ)) return false;
      return true;
    });
    const canExec = Boolean(active.capabilities?.allow_remote_exec);
    const failedCnt = (svcList || []).filter((u) => u.active_state === 'failed').length;
    const activeCnt = (svcList || []).filter((u) => u.active_state === 'active').length;

    const javaSectionHtml = `
      <div class="panel-box">
        <div class="panel-head">
          <span>Java 进程${javaApps ? ` (${javaApps.length})` : ''}</span>
          <div class="tb-group">
            <button type="button" class="btn btn-soft btn-xs ${javaLoading ? 'is-loading' : ''}" data-action="srv-refresh-java" data-id="${esc(active.id)}" ${javaLoading ? 'disabled' : ''}>刷新</button>
          </div>
        </div>
        ${javaLoading && !javaApps ? '<div class="zero-box" style="padding:20px"><span class="spin-ring"></span> 扫描中…</div>' : javaApps?.length ? `
        <div class="java-app-grid">
          ${javaApps.map((app) => {
            const firstLog = app.log_files?.[0];
            return `
              <div class="java-app-card">
                <div class="java-app-head">
                  <div class="java-app-title-wrap">
                    <strong class="mono">${esc(maskText(app.name))}</strong>
                    <span class="inline-badge neutral mono">PID ${app.pid}</span>
                    ${app.ports?.length ? app.ports.slice(0, 4).map((p) => `<span class="inline-badge run mono">:${isPrivacyModeEnabled() ? '••••' : p}</span>`).join('') : ''}
                    ${app.systemd_unit ? `<span class="inline-badge ok mono" title="由 systemd 托管">svc:${esc(maskText(app.systemd_unit))}</span>` : ''}
                  </div>
                  <div class="java-app-metrics num">
                    <span class="${app.cpu_pct >= 80 ? 'err-txt' : app.cpu_pct >= 40 ? 'warn-txt' : ''}">CPU ${Number(app.cpu_pct).toFixed(1)}%</span>
                    <span>内存 ${fmtGbFromMb(app.rss_mb)} (${Number(app.mem_pct).toFixed(1)}%)</span>
                    <span>运行 ${esc(app.uptime || '—')}</span>
                  </div>
                </div>
                <div class="java-app-meta muted mono">
                  ${app.heap_args ? `<span>堆: ${esc(app.heap_args)}</span>` : ''}
                  ${app.cwd ? `<span title="${esc(maskText(app.cwd))}">目录: ${esc(maskText(app.cwd))}</span>` : ''}
                  <span>用户: ${privateText(app.user)}</span>
                </div>
                ${app.log_files?.length ? `
                <div class="java-app-logs">
                  <span class="muted" style="font-size:11px">日志：</span>
                  ${app.log_files.slice(0, 5).map((lf) => `<button type="button" class="qchip mono" data-action="srv-java-log" data-id="${esc(active.id)}" data-path="${esc(lf.path)}" title="${esc(maskText(lf.path))}">${esc(maskText(lf.label))} (${fmtBytes(lf.size_bytes)})</button>`).join('')}
                </div>` : ''}
                <div class="java-app-acts">
                  ${firstLog ? `<button type="button" class="btn btn-soft btn-xs" data-action="srv-java-log" data-id="${esc(active.id)}" data-path="${esc(firstLog.path)}">看日志</button>` : app.systemd_unit ? `<button type="button" class="btn btn-soft btn-xs" data-action="srv-service-logs" data-id="${esc(active.id)}" data-unit="${esc(app.systemd_unit)}">服务日志</button>` : ''}
                  <button type="button" class="btn btn-ghost btn-xs" data-action="srv-java-inspect" data-id="${esc(active.id)}" data-pid="${app.pid}" data-op="summary" data-name="${esc(app.name)}">JVM 体检</button>
                  <button type="button" class="btn btn-ghost btn-xs" data-action="srv-java-inspect" data-id="${esc(active.id)}" data-pid="${app.pid}" data-op="top_threads" data-name="${esc(app.name)}">高 CPU 线程</button>
                  <button type="button" class="btn btn-ghost btn-xs" data-action="srv-java-inspect" data-id="${esc(active.id)}" data-pid="${app.pid}" data-op="gc" data-name="${esc(app.name)}">GC 趋势</button>
                  <button type="button" class="btn btn-ghost btn-xs" data-action="srv-java-inspect" data-id="${esc(active.id)}" data-pid="${app.pid}" data-op="vm_flags" data-name="${esc(app.name)}">启动参数</button>
                  ${app.cwd ? `<button type="button" class="btn btn-subtle btn-xs" data-action="srv-open-path" data-id="${esc(active.id)}" data-path="${esc(app.cwd)}">工作目录</button>` : ''}
                  ${app.systemd_unit && canExec ? `<button type="button" class="btn btn-subtle btn-xs" data-action="srv-service-action" data-id="${esc(active.id)}" data-unit="${esc(app.systemd_unit)}" data-op="restart">重启服务</button>` : ''}
                </div>
              </div>`;
          }).join('')}
        </div>` : '<div class="zero-box" style="padding:18px">当前服务器未检测到运行中的 Java 进程</div>'}
      </div>`;

    tabContentHtml = `
      ${javaSectionHtml}
      <div class="panel-box">
        <div class="panel-head">
          <span>${isWinActive ? 'Windows 服务' : '系统服务'}${svcList ? `（${activeCnt} 运行${failedCnt ? ` · ${failedCnt} 异常` : ''} / ${svcList.length}）` : ''}</span>
          <div class="tb-group">
            ${!canExec ? '<button type="button" class="btn btn-ghost btn-xs" data-action="srv-edit-perms" data-id="' + esc(active.id) + '">开启启停权限</button>' : ''}
            <button type="button" class="btn btn-soft btn-xs ${svcLoading ? 'is-loading' : ''}" data-action="srv-refresh-services" data-id="${esc(active.id)}" ${svcLoading ? 'disabled' : ''}>刷新</button>
          </div>
        </div>
        <div class="srv-svc-toolbar">
          <div class="tb-group">
            <div class="seg-rect">
              <button type="button" class="sr-b ${svcFilter === 'all' ? 'active' : ''}" data-action="srv-svc-filter" data-val="all">全部</button>
              <button type="button" class="sr-b ${svcFilter === 'active' ? 'active' : ''}" data-action="srv-svc-filter" data-val="active">运行中</button>
              <button type="button" class="sr-b ${svcFilter === 'failed' ? 'active' : ''}" data-action="srv-svc-filter" data-val="failed">异常失败${failedCnt ? ` (${failedCnt})` : ''}</button>
            </div>
            <div class="search-box compact">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7.5"/><line x1="20" y1="20" x2="16.5" y2="16.5"/></svg>
              <input id="srv-svc-search" value="${esc(state.serverServiceSearch)}" placeholder="搜索服务名（如 nginx、mysql）…" />
            </div>
          </div>
          <span class="muted num">显示 ${visibleSvcs.length} 项</span>
        </div>
        <div class="tbl-box">
          <table class="tbl">
            <thead><tr><th>服务名</th><th>状态</th><th>说明</th><th class="r">操作</th></tr></thead>
            <tbody>
              ${svcLoading && !svcList ? '<tr><td colspan="4" class="zero-box"><span class="spin-ring"></span> 正在读取系统服务…</td></tr>' : visibleSvcs.length ? visibleSvcs.map((u) => {
                const stCls = u.active_state === 'failed' ? 'err' : u.active_state === 'active' ? 'ok' : 'neutral';
                return `
                  <tr>
                    <td class="mono"><strong>${esc(maskText(u.name))}</strong></td>
                    <td><span class="inline-badge ${stCls}">${esc(u.active_state)} (${esc(u.sub_state)})</span></td>
                    <td class="muted" style="max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(maskText(u.description))}">${esc(maskText(u.description || '—'))}</td>
                    <td class="r" style="white-space:nowrap">
                      <button type="button" class="btn btn-subtle btn-xs" data-action="srv-service-logs" data-id="${esc(active.id)}" data-unit="${esc(u.name)}">日志</button>
                      <button type="button" class="btn btn-subtle btn-xs" data-action="srv-service-action" data-id="${esc(active.id)}" data-unit="${esc(u.name)}" data-op="status">状态</button>
                      ${canExec ? `
                        ${!isWinActive ? `<button type="button" class="btn btn-subtle btn-xs" data-action="srv-service-action" data-id="${esc(active.id)}" data-unit="${esc(u.name)}" data-op="reload">重载</button>` : ''}
                        <button type="button" class="btn btn-subtle btn-xs" data-action="srv-service-action" data-id="${esc(active.id)}" data-unit="${esc(u.name)}" data-op="restart">重启</button>
                        ${u.active_state === 'active'
                          ? `<button type="button" class="btn btn-subtle btn-xs danger-txt" data-action="srv-service-action" data-id="${esc(active.id)}" data-unit="${esc(u.name)}" data-op="stop">停止</button>`
                          : `<button type="button" class="btn btn-soft btn-xs" data-action="srv-service-action" data-id="${esc(active.id)}" data-unit="${esc(u.name)}" data-op="start">启动</button>`}
                      ` : ''}
                    </td>
                  </tr>`;
              }).join('') : '<tr><td colspan="4" class="zero-box">未找到匹配的 systemd 服务</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>

      ${m && m.docker_total !== null && m.docker_total !== undefined ? `
      <div class="panel-box">
        <div class="panel-head">
          <span>Docker 容器 (${m.docker_running}/${m.docker_total})</span>
          <button type="button" class="btn btn-ghost btn-xs" data-action="srv-refresh-metrics" data-id="${esc(active.id)}">刷新</button>
        </div>
        <div class="tbl-box">
          <table class="tbl">
            <thead><tr><th>容器名称</th><th>镜像</th><th>状态</th><th class="r">操作</th></tr></thead>
            <tbody>
              ${m.docker_containers?.length ? m.docker_containers.map((c) => `
                <tr>
                  <td class="mono"><strong>${esc(maskText(c.name))}</strong></td>
                  <td class="mono muted">${esc(maskText(c.image))}</td>
                  <td><span class="inline-badge ${c.state === 'running' ? 'ok' : 'neutral'}">${esc(maskText(c.status))}</span></td>
                  <td class="r" style="white-space:nowrap">
                    <button type="button" class="btn btn-subtle btn-xs" data-action="srv-docker-logs" data-id="${esc(active.id)}" data-container="${esc(c.name)}">日志</button>
                    <button type="button" class="btn btn-subtle btn-xs" data-action="srv-docker-inspect" data-id="${esc(active.id)}" data-container="${esc(c.name)}">详情</button>
                    ${canExec ? `
                      ${c.state === 'running'
                        ? `<button type="button" class="btn btn-subtle btn-xs" data-action="srv-docker-lifecycle" data-id="${esc(active.id)}" data-container="${esc(c.name)}" data-op="restart">重启</button>
                           <button type="button" class="btn btn-subtle btn-xs danger-txt" data-action="srv-docker-lifecycle" data-id="${esc(active.id)}" data-container="${esc(c.name)}" data-op="stop">停止</button>`
                        : `<button type="button" class="btn btn-soft btn-xs" data-action="srv-docker-lifecycle" data-id="${esc(active.id)}" data-container="${esc(c.name)}" data-op="start">启动</button>`}
                    ` : ''}
                  </td>
                </tr>`).join('') : '<tr><td colspan="4" class="zero-box">暂无 Docker 容器</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>` : ''}`;
  } else if (tab === 'logs') {
    tabContentHtml = renderServerLogsTab(active);
  } else if (tab === 'diag') {
    const duDefault = active.default_path ? formatClientDisplayPath(active.os, active.default_path) : (isWinActive ? 'C:\\' : '/');
    const hist = state.serverDiagHistory[active.id] || [];
    const customSnippets = loadCustomSnippets();
    const builtinSet = isWinActive ? WINDOWS_BUILTIN_SNIPPETS : BUILTIN_SNIPPETS;
    const diagPresets = isWinActive ? WINDOWS_DIAG_PRESETS : DIAG_PRESETS;
    const allSnippets = [...customSnippets.map((s) => ({ ...s, custom: true })), ...builtinSet.map((s) => ({ ...s, custom: false }))];
    const privacyOn = isPrivacyModeEnabled();
    const rawDiagText = diagOut && !diagOut.error
      ? ((diagOut.stdout || '') + (diagOut.stderr ? `\n[stderr]\n${diagOut.stderr}` : '') || '(无输出)')
      : '';
    const fullDiagText = rawDiagText ? maskText(rawDiagText) : '';
    const diagHasMasked = Boolean(privacyOn && rawDiagText && fullDiagText !== rawDiagText);
    const diagKw = (state.serverDiagSearch || '').trim().toLowerCase();
    const displayDiagText = diagKw && fullDiagText
      ? fullDiagText.split(/\r?\n/).filter((l) => l.toLowerCase().includes(diagKw)).join('\n') || '(无匹配输出行)'
      : fullDiagText;

    const diagConsoleHtml = diagLoading
      ? '<div class="modal-loader" style="color:#94a3b8;padding:48px 20px"><span class="spin-ring lg"></span><span>正在执行只读诊断…</span></div>'
      : diagOut
        ? diagOut.error
          ? `<div class="err-human" style="margin:8px"><strong>执行失败</strong>${esc(maskText(humanizeError(diagOut.error)))}<div class="err-tech mono">${esc(maskText(diagOut.error))}</div></div>`
          : `<pre id="srv-diag-pre" class="srv-diag-pre">${esc(displayDiagText)}</pre>`
        : '<div class="term-zero">点击上方快检按钮、连通性拨测或下方命令片段排查状态</div>';

    tabContentHtml = `
      <div class="panel-box">
        <div class="panel-head">
          <span>诊断工具</span>
          <div class="tb-group">
            ${diagOut && !diagOut.error ? `<span class="inline-badge ${diagOut.exit_code === 0 ? 'ok' : 'warn'}">${esc(maskText(diagOut.title))} · exit ${diagOut.exit_code} · ${fmtDuration(diagOut.duration_ms)}${diagOut.truncated ? ' · 已截断' : ''}</span>` : ''}
            ${diagOut && !diagOut.error ? `<input id="srv-diag-filter" class="srv-log-kw" style="width:140px;height:24px" value="${esc(state.serverDiagSearch)}" placeholder="筛选输出…" />` : ''}
            ${diagOut && !diagOut.error ? `<button type="button" class="btn ${privacyOn ? 'btn-soft' : 'btn-ghost'} btn-xs" data-action="toggle-privacy-mode">${privacyOn ? '显示明文' : '隐藏 IP'}</button>` : ''}
            ${diagOut?.stdout ? `<button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(maskText(diagOut.stdout))}" data-label="${privacyOn ? '已复制脱敏输出' : '已复制输出'}">复制</button>` : ''}
            ${diagOut?.stdout ? `<button type="button" class="btn btn-ghost btn-xs" data-action="srv-diag-download" data-id="${esc(active.id)}">导出</button>` : ''}
          </div>
        </div>
        <div class="srv-diag-tools">
          <div class="srv-diag-pills">
            ${diagPresets.map((p) => `<button type="button" class="qp-btn ${diagOut?.action === p.key ? 'active' : ''}" data-action="srv-diagnose" data-id="${esc(active.id)}" data-diag="${p.key}" ${diagLoading ? 'disabled' : ''}>${esc(p.label)}</button>`).join('')}
          </div>
          <div class="srv-netprobe-bar">
            <span class="muted" style="font-weight:600">端口测试</span>
            <input id="srv-netprobe-target" class="mono" style="width:190px" placeholder="${isWinActive ? '127.0.0.1:1433' : '127.0.0.1:3306'}" />
            <button type="button" class="btn btn-soft btn-xs" data-action="srv-net-probe" data-id="${esc(active.id)}" ${diagLoading ? 'disabled' : ''}>测试</button>
            <div class="quick-chips" style="margin-top:0">
              ${isWinActive
                ? `<button type="button" class="qchip mono" data-action="srv-net-probe" data-id="${esc(active.id)}" data-target="127.0.0.1:1433">SQLServer:1433</button>
                   <button type="button" class="qchip mono" data-action="srv-net-probe" data-id="${esc(active.id)}" data-target="127.0.0.1:3389">RDP:3389</button>
                   <button type="button" class="qchip mono" data-action="srv-net-probe" data-id="${esc(active.id)}" data-target="127.0.0.1:80">IIS:80</button>
                   <button type="button" class="qchip mono" data-action="srv-net-probe" data-id="${esc(active.id)}" data-target="1.1.1.1:443">外网:443</button>`
                : `<button type="button" class="qchip mono" data-action="srv-net-probe" data-id="${esc(active.id)}" data-target="127.0.0.1:3306">MySQL:3306</button>
                   <button type="button" class="qchip mono" data-action="srv-net-probe" data-id="${esc(active.id)}" data-target="127.0.0.1:6379">Redis:6379</button>
                   <button type="button" class="qchip mono" data-action="srv-net-probe" data-id="${esc(active.id)}" data-target="127.0.0.1:80">HTTP:80</button>
                   <button type="button" class="qchip mono" data-action="srv-net-probe" data-id="${esc(active.id)}" data-target="1.1.1.1:443">外网:443</button>`}
            </div>
          </div>
          <div class="srv-diag-inputs">
            <div class="srv-mini-in">
              <span class="muted">目录</span>
              <input id="srv-du-path" class="mono" value="${esc(duDefault)}" placeholder="${isWinActive ? 'C:\\' : '/'}" />
            </div>
            <div class="srv-cmd-in">
              <input id="srv-custom-cmd" class="mono" placeholder="${isWinActive ? '输入只读 PowerShell 命令，如 Get-Service | Select -First 20' : '输入只读命令，如 ls -lh /opt、uptime'}" />
              <input id="srv-snippet-name" style="width:110px;flex:none" placeholder="收藏名" />
              <button type="button" class="btn btn-ghost btn-sm" data-action="srv-snippet-save">收藏</button>
              <button type="button" class="btn btn-soft btn-sm" data-action="srv-run-custom-cmd" data-id="${esc(active.id)}" ${diagLoading ? 'disabled' : ''}>执行</button>
            </div>
          </div>
          ${hist.length ? `<div class="quick-chips"><span class="muted" style="font-size:11.5px;align-self:center">最近命令：</span>${hist.map((c) => `<button type="button" class="qchip mono" data-action="srv-replay-cmd" data-id="${esc(active.id)}" data-cmd="${esc(c)}">${esc(maskText(c))}</button>`).join('')}</div>` : ''}
        </div>
        ${diagHasMasked ? `
        <div class="srv-privacy-bar">
          <span>当前已开启隐私遮罩，诊断输出中的 IP 与端口已打码（••••••）。</span>
          <button type="button" class="btn btn-soft btn-xs" data-action="toggle-privacy-mode">切换明文查看</button>
        </div>` : ''}
        <div class="term-out srv-diag-out" style="max-height:520px">${diagConsoleHtml}</div>
      </div>

      <details class="adv-sub">
        <summary>常用运维命令片段收藏夹（内置 ${builtinSet.length} 条 · 自定义 ${customSnippets.length} 条）</summary>
        <div class="srv-snippet-grid">
          ${allSnippets.map((sp) => `
            <div class="srv-snippet-card">
              <div class="srv-snippet-head">
                <strong title="${esc(maskText(sp.name))}">${esc(maskText(sp.name))}</strong>
                <span class="inline-badge ${sp.custom ? 'run' : 'neutral'}">${sp.custom ? '自定义' : '内置'}</span>
              </div>
              <code class="srv-snippet-cmd mono" title="${esc(maskText(sp.cmd))}">${esc(maskText(sp.cmd))}</code>
              <div class="srv-snippet-acts">
                <div class="tb-group" style="gap:5px">
                  <button type="button" class="btn btn-ghost btn-xs" data-action="srv-snippet-fill" data-cmd="${esc(sp.cmd)}">填入</button>
                  <button type="button" class="btn btn-soft btn-xs" data-action="srv-replay-cmd" data-id="${esc(active.id)}" data-cmd="${esc(sp.cmd)}" ${diagLoading ? 'disabled' : ''}>执行</button>
                </div>
                ${sp.custom ? `<button type="button" class="btn btn-ghost btn-xs danger-txt" data-action="srv-snippet-del" data-sid="${esc(sp.id)}">删除</button>` : ''}
              </div>
            </div>`).join('')}
        </div>
      </details>`;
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
      const hist = state.serverMetricHistory[active.id] || { cpu: [], mem: [], disk: [], tcp: [], latency: [], ts: [] };
      const netH = state.serverNetHistory[active.id] || null;
      const diskH = state.serverDiskIoHistory[active.id] || null;
      const pulse = m.security_pulse || {};
      const alerts = [...(m.alerts || [])];
      const rxRate = netH?.rxRateBps ?? null;
      const txRate = netH?.txRateBps ?? null;
      const rxHistLast = netH?.rxSeries?.length ? netH.rxSeries[netH.rxSeries.length - 1] : null;
      const txHistLast = netH?.txSeries?.length ? netH.txSeries[netH.txSeries.length - 1] : null;
      const displayRxRate = rxRate !== null ? rxRate : rxHistLast;
      const displayTxRate = txRate !== null ? txRate : txHistLast;
      const netRateIsHist = rxRate === null && rxHistLast !== null;
      const netCumRx = Number(m.net_total_rx_bytes || 0);
      const netCumTx = Number(m.net_total_tx_bytes || 0);
      const diskReadRate = diskH?.readRateBps ?? null;
      const diskWriteRate = diskH?.writeRateBps ?? null;
      if ((rxRate !== null && rxRate >= 50 * 1024 * 1024) || (txRate !== null && txRate >= 50 * 1024 * 1024)) {
        alerts.unshift({
          level: 'err',
          code: 'bandwidth_spike',
          title: `实时带宽突发告警（入站 ${fmtSpeed(rxRate || 0)} / 出站 ${fmtSpeed(txRate || 0)}）`,
          detail: '检测到接口实时吞吐超过 50 MB/s 阈值，请确认是否为正常大文件同步或异常流量冲击',
          suggestion: '核对下方并发来源 IP 与 Top 进程，排查异常流量来源',
        });
      }
      const alertsHtml = alerts.length
        ? `<div class="srv-alert-stack">
            ${alerts.map((a) => `
              <div class="srv-alert-item ${a.level === 'err' ? 'err' : ''}">
                <div class="srv-alert-main">
                  <div class="srv-alert-title"><span>${a.level === 'err' ? '⚠ 严重预警' : '⚡ 异常提醒'}</span><span>${esc(maskText(a.title))}</span></div>
                  <div class="srv-alert-detail">${esc(maskText(a.detail))}</div>
                  ${String(a.suggestion || '').trim() ? `<div class="srv-alert-sug">建议：${esc(maskText(a.suggestion))}</div>` : ''}
                </div>
                <div class="srv-alert-acts">
                  ${a.code === 'ssh_bruteforce' || a.code === 'syn_flood' || a.code === 'conn_flood' || a.code === 'bandwidth_spike'
                    ? `<button type="button" class="btn btn-soft btn-xs" data-action="srv-jump-sec-audit" data-id="${esc(active.id)}">安全排查</button>`
                    : a.code === 'systemd_failed'
                      ? `<button type="button" class="btn btn-soft btn-xs" data-action="srv-set-tab" data-tab="services">查看服务</button>`
                      : `<button type="button" class="btn btn-soft btn-xs" data-action="srv-set-tab" data-tab="diag">运维快检</button>`}
                </div>
              </div>`).join('')}
          </div>`
        : '';

      const cpuTone = usageClass(cpuBarPct);
      const memTone = usageClass(m.mem_usage_pct);
      const diskTone = usageClass(maxDisk?.use_pct || 0);
      const sshFailCnt = Number(pulse.ssh_failed_24h || 0);
      const synCnt = Number(m.tcp_syn_recv || 0);
      const cwCnt = Number(m.tcp_close_wait || 0);
      const f2b = pulse.fail2ban_status || 'unknown';
      const f2bText = f2b === 'active' ? '已启用' : f2b === 'not_installed' ? '未安装' : f2b === 'inactive' ? '未启动' : '未知';
      const latMs = Number(m.latency_ms || 0);
      const latTone = latMs >= 200 ? 'err' : latMs >= 80 ? 'warn' : 'ok';
      const procSort = state.serverProcSort === 'mem' && m.top_mem_processes?.length ? 'mem' : 'cpu';
      const procList = procSort === 'mem' ? m.top_mem_processes : m.top_processes;
      const maxInodePct = (m.disks || []).reduce((acc, d) => Math.max(acc, Number(d.inode_use_pct ?? -1)), -1);

      tabContentHtml = `
        ${alertsHtml}
        <div class="srv-kpi-grid">
          <div class="m-card ${cpuTone === 'err' ? 'tone-err' : cpuTone === 'warn' ? 'tone-warn' : ''}">
            <div class="m-label"><span>CPU 与负载</span>${m.cpu_breakdown?.iowait_pct >= 10 ? `<span class="inline-badge warn num">IO ${m.cpu_breakdown.iowait_pct}%</span>` : ''}</div>
            <div class="srv-spark-row">
              <div class="m-val num">${cpuPct !== null ? `${cpuPct}%` : `${Number(m.load_avg?.[0] || 0).toFixed(2)}`}</div>
              ${renderSparklineSvg(hist.cpu.slice(-24), cpuTone)}
            </div>
            ${renderCpuDetailVisual(m, cpuBarPct, cpuTone)}
          </div>

          <div class="m-card ${memTone === 'err' ? 'tone-err' : memTone === 'warn' ? 'tone-warn' : ''}">
            <div class="m-label"><span>内存占用</span>${m.swap_used_mb > 0 ? `<span class="inline-badge neutral num">Swap ${fmtGbFromMb(m.swap_used_mb)}</span>` : ''}</div>
            <div class="srv-spark-row">
              <div class="m-val num">${m.mem_total_mb ? `${m.mem_usage_pct}%` : '—'}</div>
              ${renderSparklineSvg(hist.mem.slice(-24), memTone)}
            </div>
            ${renderMemoryCompositionVisual(m, memTone)}
          </div>

          <div class="m-card ${diskTone === 'err' ? 'tone-err' : diskTone === 'warn' ? 'tone-warn' : ''}">
            <div class="m-label"><span>磁盘最高</span>${maxInodePct >= 0 ? `<span class="inline-badge ${maxInodePct >= 90 ? 'err' : maxInodePct >= 75 ? 'warn' : 'neutral'} num">Inode ${maxInodePct}%</span>` : ''}</div>
            <div class="m-val num">${maxDisk ? `${maxDisk.use_pct}%` : '—'}</div>
            <div class="srv-bar-track"><div class="srv-bar-fill ${diskTone}" style="width:${Math.min(100, Math.max(2, maxDisk?.use_pct || 0))}%"></div></div>
            <div class="m-sub num">${maxDisk ? `${esc(maxDisk.mount)} · 剩 ${fmtKbHuman(maxDisk.avail_kb)}` : '—'}</div>
            ${diskReadRate !== null ? `<div class="srv-micro-legend num"><span><i style="background:#8b5cf6"></i>读 ${fmtSpeed(diskReadRate)}</span><span><i style="background:#f59e0b"></i>写 ${fmtSpeed(diskWriteRate || 0)}</span></div>` : ''}
          </div>

          <div class="m-card ${alerts.some((a) => a.level === 'err') ? 'tone-err' : alerts.length ? 'tone-warn' : ''}">
            <div class="m-label"><span>系统状态</span><span class="inline-badge ${alerts.some((a) => a.level === 'err') ? 'err' : alerts.length ? 'warn' : 'ok'}">${alerts.length ? `${alerts.length} 项提醒` : '正常'}</span></div>
            <div class="m-val num m-val-uptime">${esc(m.uptime_human || '—')}</div>
            <div class="m-sub-stack">
              <div class="m-sub" title="${esc(m.os_pretty)}">${esc(m.os_pretty)}</div>
              <div class="m-sub num">
                ${m.docker_total !== null && m.docker_total !== undefined ? `Docker ${m.docker_running}/${m.docker_total}` : '无 Docker'}${m.systemd_failed ? ` · 异常服务 ${m.systemd_failed}` : ''}
                · <span class="srv-lat-pill ${latTone}">${latMs}ms</span>
              </div>
            </div>
          </div>
        </div>

        ${renderTelemetryTrendPanel({
          serverId: active.id,
          metric: state.serverChartMetric,
          windowLimit: state.serverChartWindow,
          hist,
          netH,
          diskH,
          loading,
        })}

        <div class="srv-ops-two">
          <div class="panel-box srv-net-panel">
            <div class="panel-head">
              <span>网络流量</span>
              <div class="lg-row">
                <span><i class="dot ok"></i>入站 RX</span>
                <span><i class="dot" style="background:var(--ok-dot)"></i>出站 TX</span>
              </div>
            </div>
            <div class="net-rate-bar">
              <div class="net-rate-cell">
                <span class="net-rate-k">入站 (RX)${netRateIsHist ? ' · 最近' : ''}</span>
                <span class="net-rate-v ${displayRxRate !== null ? 'rx' : 'placeholder'} num">${displayRxRate !== null ? fmtSpeed(displayRxRate) : '待下次采样'}</span>
              </div>
              <div class="net-rate-cell">
                <span class="net-rate-k">出站 (TX)${netRateIsHist ? ' · 最近' : ''}</span>
                <span class="net-rate-v ${displayTxRate !== null ? 'tx' : 'placeholder'} num">${displayTxRate !== null ? fmtSpeed(displayTxRate) : '待下次采样'}</span>
              </div>
              <div class="net-rate-cell">
                <span class="net-rate-k">累计 (RX / TX)</span>
                <span class="net-rate-v net-rate-cum num">${netCumRx > 0 || netCumTx > 0 ? `${fmtBytes(netCumRx)} / ${fmtBytes(netCumTx)}` : '—'}</span>
              </div>
            </div>
            <div class="net-spark-wrap">
              ${renderDualNetSparkline(netH?.rxSeries?.slice(-20), netH?.txSeries?.slice(-20), active.id, loading)}
            </div>
            ${renderTcpDistributionBar(m)}
            <div class="tcp-state-row">
              <span class="tcp-pill">ESTABLISHED<strong>${m.tcp_established ?? 0}</strong></span>
              <span class="tcp-pill ${synCnt >= 300 ? 'err' : synCnt >= 80 ? 'warn' : ''}">SYN_RECV<strong>${synCnt}</strong></span>
              <span class="tcp-pill">TIME_WAIT<strong>${m.tcp_time_wait ?? 0}</strong></span>
              ${m.tcp_listen ? `<span class="tcp-pill">LISTEN<strong>${m.tcp_listen}</strong></span>` : ''}
              ${cwCnt > 0 ? `<span class="tcp-pill ${cwCnt >= 200 ? 'err' : cwCnt >= 50 ? 'warn' : ''}">CLOSE_WAIT<strong>${cwCnt}</strong></span>` : ''}
            </div>
            <div class="tbl-box srv-net-tbl">
              <table class="tbl">
                <thead><tr><th>网卡</th><th class="r">累计入站</th><th class="r">累计出站</th><th class="r">丢包</th></tr></thead>
                <tbody>
                  ${m.net_ifaces?.length ? m.net_ifaces.slice(0, 6).map((ni) => {
                    const drops = Number(ni.rx_drop || 0) + Number(ni.tx_drop || 0);
                    return `
                    <tr>
                      <td class="mono"><strong>${esc(ni.iface || ni.name || '—')}</strong></td>
                      <td class="r num">${fmtBytes(ni.rx_bytes)}</td>
                      <td class="r num">${fmtBytes(ni.tx_bytes)}</td>
                      <td class="r num ${drops > 0 ? 'warn-txt' : 'muted'}">${drops}</td>
                    </tr>`;
                  }).join('') : '<tr><td colspan="4" class="zero-box">暂无网卡数据</td></tr>'}
                </tbody>
              </table>
            </div>
            <div class="srv-card-foot muted num">
              <span>${m.net_ifaces?.length || 0} 个网卡</span>
              <span>${esc(fmtTime(m.collected_at))}</span>
            </div>
          </div>

          <div class="panel-box srv-sec-panel">
            <div class="panel-head">
              <span>安全监测</span>
              <div class="tb-group" style="gap:5px">
                ${isPrivacyModeEnabled() ? '<button type="button" class="btn btn-ghost btn-xs" data-action="toggle-privacy-mode">显示 IP</button>' : ''}
                <button type="button" class="btn btn-soft btn-xs" data-action="srv-jump-sec-audit" data-id="${esc(active.id)}">安全检查</button>
              </div>
            </div>
            <div class="sec-radar-kpis">
              <div class="sec-radar-cell ${sshFailCnt >= 200 ? 'err' : sshFailCnt >= 40 ? 'warn' : ''}">
                <span>${isWinActive ? '24h 登录失败' : '24h SSH 失败'}</span>
                <strong class="num">${sshFailCnt}</strong>
              </div>
              <div class="sec-radar-cell ${synCnt >= 300 ? 'err' : synCnt >= 80 ? 'warn' : ''}">
                <span>SYN 半连接</span>
                <strong class="num">${synCnt}</strong>
              </div>
              <div class="sec-radar-cell ${f2b === 'not_installed' && sshFailCnt >= 40 ? 'warn' : ''}">
                <span>${isWinActive ? 'Windows 防火墙' : 'Fail2Ban'}</span>
                <strong style="font-size:12.8px;margin-top:3px">${esc(f2bText)}</strong>
              </div>
            </div>
            <div class="sec-radar-lists">
              <div class="sec-radar-col">
                <div class="sec-radar-col-h">${isWinActive ? '登录失败来源 IP (24h)' : 'SSH 失败来源 (24h)'}</div>
                ${pulse.ssh_fail_top_ips?.length ? pulse.ssh_fail_top_ips.slice(0, 5).map((h) => `
                  <div class="ip-hit-row">
                    <span class="mono">${privateText(h.ip)}</span>
                    <span class="ip-hit-cnt num ${h.count >= 60 ? 'err' : h.count >= 15 ? 'warn' : ''}">${h.count} 次</span>
                  </div>`).join('') : '<div class="muted" style="font-size:11.8px;padding:8px 0">暂无记录</div>'}
              </div>
              <div class="sec-radar-col">
                <div class="sec-radar-col-h">当前 TCP 来源</div>
                ${pulse.conn_top_ips?.length ? pulse.conn_top_ips.slice(0, 5).map((h) => `
                  <div class="ip-hit-row">
                    <span class="mono">${privateText(h.ip)}</span>
                    <span class="ip-hit-cnt num ${h.count >= 200 ? 'err' : h.count >= 80 ? 'warn' : ''}">${h.count}</span>
                  </div>`).join('') : '<div class="muted" style="font-size:11.8px;padding:8px 0">暂无连接</div>'}
              </div>
            </div>
            ${pulse.active_sessions?.length ? `
              <div class="srv-card-foot muted">
                <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap"><strong>在线终端 (${pulse.active_sessions.length})：</strong><span class="mono">${pulse.active_sessions.slice(0, 3).map((s) => esc(maskText(s))).join(' · ')}</span></span>
              </div>` : `
              <div class="srv-card-foot muted">
                <span>无其他在线终端</span>
              </div>`}
          </div>
        </div>

        ${renderListeningPortsPanel(m)}

        <div class="panel-box">
          <div class="panel-head">
            <span>磁盘分区 (${m.disks?.length || 0})</span>
            <span class="muted num">${privateText(m.hostname)}${m.disk_read_bytes || m.disk_write_bytes ? ` · 累计读 ${fmtBytes(m.disk_read_bytes)} / 写 ${fmtBytes(m.disk_write_bytes)}` : ''} · ${esc(fmtTime(m.collected_at))}</span>
          </div>
          <div class="tbl-box">
            <table class="tbl">
              <thead><tr><th>挂载点</th><th>设备</th><th style="width:180px">空间占用</th><th class="r">Inode</th><th class="r">已用 / 总量</th><th class="r">可用</th><th></th></tr></thead>
              <tbody>
                ${m.disks?.length ? m.disks.map((d) => {
                  const ipct = d.inode_use_pct;
                  return `
                  <tr>
                    <td class="mono"><strong>${esc(maskText(d.mount))}</strong></td>
                    <td class="mono muted">${esc(maskText(d.filesystem))}</td>
                    <td>
                      <div class="disk-bar-cell">
                        <div class="srv-bar-track"><div class="srv-bar-fill ${usageClass(d.use_pct)}" style="width:${d.use_pct}%"></div></div>
                        <span class="num ${usageClass(d.use_pct) === 'err' ? 'err-txt' : usageClass(d.use_pct) === 'warn' ? 'warn-txt' : 'muted'}">${d.use_pct}%</span>
                      </div>
                    </td>
                    <td class="r num">${ipct != null ? `<span class="inline-badge ${ipct >= 90 ? 'err' : ipct >= 75 ? 'warn' : 'neutral'}">${ipct}%</span>` : '<span class="muted">—</span>'}</td>
                    <td class="r num">${fmtKbHuman(d.used_kb)} / ${fmtKbHuman(d.total_kb)}</td>
                    <td class="r num muted">${fmtKbHuman(d.avail_kb)}</td>
                    <td class="r"><button type="button" class="btn btn-subtle btn-xs" data-action="srv-open-files" data-id="${esc(active.id)}" data-path="${esc(d.mount)}">文件</button></td>
                  </tr>`;
                }).join('') : '<tr><td colspan="7" class="zero-box">暂无分区数据</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>

        <div class="ov-cols">
          <div class="panel-box">
            <div class="panel-head">
              <span>Top 进程</span>
              <div class="srv-seg-tabs">
                <button type="button" class="srv-seg-btn ${procSort === 'cpu' ? 'active' : ''}" data-action="srv-proc-sort" data-val="cpu">按 CPU</button>
                <button type="button" class="srv-seg-btn ${procSort === 'mem' ? 'active' : ''}" data-action="srv-proc-sort" data-val="mem" ${!m.top_mem_processes?.length ? 'disabled' : ''}>按内存</button>
              </div>
            </div>
            <div class="tbl-box">
              <table class="tbl">
                <thead><tr><th>PID</th><th>用户</th><th class="r" style="width:76px">CPU</th><th class="r" style="width:76px">MEM</th><th>命令</th></tr></thead>
                <tbody>
                  ${procList?.length ? procList.map((p) => {
                    const c = Math.min(100, Math.max(0, Number(p.cpu_pct) || 0));
                    const mm = Math.min(100, Math.max(0, Number(p.mem_pct) || 0));
                    return `
                    <tr>
                      <td class="mono num muted">${esc(p.pid)}</td>
                      <td>${privateText(p.user)}</td>
                      <td class="r num">
                        <div class="srv-proc-bar-cell">
                          <span class="srv-proc-fill cpu" style="width:${Math.min(100, c).toFixed(0)}%"></span>
                          <span class="${c >= 80 ? 'err-txt' : c >= 40 ? 'warn-txt' : ''}">${c.toFixed(1)}%</span>
                        </div>
                      </td>
                      <td class="r num">
                        <div class="srv-proc-bar-cell">
                          <span class="srv-proc-fill mem" style="width:${Math.min(100, mm).toFixed(0)}%"></span>
                          <span class="${mm >= 50 ? 'warn-txt' : ''}">${mm.toFixed(1)}%</span>
                        </div>
                      </td>
                      <td class="mono" style="max-width:230px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(maskText(p.command))}">${esc(maskText(p.command))}</td>
                    </tr>`;
                  }).join('') : '<tr><td colspan="5" class="zero-box">暂无进程数据</td></tr>'}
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
              <div class="tbl-box">
                <table class="tbl">
                  <thead><tr><th>容器</th><th>镜像</th><th>状态</th><th></th></tr></thead>
                  <tbody>
                    ${m.docker_containers?.length ? m.docker_containers.map((c) => `
                      <tr>
                        <td class="mono"><strong>${esc(maskText(c.name))}</strong></td>
                        <td class="mono muted" style="max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(maskText(c.image))}">${esc(maskText(c.image))}</td>
                        <td><span class="inline-badge ${c.state === 'running' ? 'ok' : 'neutral'}">${esc(maskText(c.status))}</span></td>
                        <td class="r" style="white-space:nowrap">
                          <button type="button" class="btn btn-subtle btn-xs" data-action="srv-docker-logs" data-id="${esc(active.id)}" data-container="${esc(c.name)}">日志</button>
                          <button type="button" class="btn btn-subtle btn-xs" data-action="srv-docker-inspect" data-id="${esc(active.id)}" data-container="${esc(c.name)}">详情</button>
                          ${active.capabilities?.allow_remote_exec ? `<button type="button" class="btn btn-subtle btn-xs" data-action="srv-docker-restart" data-id="${esc(active.id)}" data-container="${esc(c.name)}">重启</button>` : ''}
                        </td>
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

  const quickPaths = Array.from(new Set([
    ...(active.default_path ? [active.default_path] : []),
    ...(active.capabilities?.allowed_paths || []),
    ...getFileManagerPins(active.id),
  ])).slice(0, 6);

  const sameContext = active.id === lastRenderedServerId && tab === lastRenderedSubTab;
  const canvasEl = document.getElementById('main-canvas');
  const prevStageScroll = sameContext ? stageEl.scrollTop : 0;
  const prevCanvasScroll = sameContext && canvasEl ? canvasEl.scrollTop : 0;
  const prevDiagScroll = sameContext ? (stageEl.querySelector('.srv-diag-out')?.scrollTop || 0) : 0;
  const prevLogSrcScroll = sameContext ? (stageEl.querySelector('.srv-log-src-scroll')?.scrollTop || 0) : 0;
  const prevLogBodyScroll = sameContext ? (stageEl.querySelector('#srv-log-body')?.scrollTop || 0) : 0;

  const linkedJobs = (state.jobs || []).filter(
    (x) =>
      x.config.ssh.host.toLowerCase() === active.ssh.host.toLowerCase() &&
      Number(x.config.ssh.port) === Number(active.ssh.port),
  );

  const isRdpOnlyActive = isWinActive && active.access_mode === 'rdp_direct';
  const canWebRdp = isWinActive && (isRdpOnlyActive || active.access_mode === 'ssh_and_rdp' || Boolean(active.capabilities?.allow_rdp));
  const rdpEndpoint = {
    host: active.ssh.host,
    port: active.rdp_port || 3389,
    username: active.rdp_username || active.ssh.username,
  };

  let heroSlot = stageEl.querySelector(':scope > .srv-hero-slot');
  let tabsBar = stageEl.querySelector(':scope > .srv-tabs-bar');
  let bodySlot = stageEl.querySelector(':scope > .srv-body-slot');
  if (!heroSlot || !tabsBar || !bodySlot) {
    stageEl.innerHTML = '<div class="srv-hero-slot"></div><div class="srv-tabs-bar"><div class="u-tabs"></div><div class="srv-tabs-tools"></div></div><div class="srv-body-slot"></div>';
    heroSlot = stageEl.querySelector(':scope > .srv-hero-slot');
    tabsBar = stageEl.querySelector(':scope > .srv-tabs-bar');
    bodySlot = stageEl.querySelector(':scope > .srv-body-slot');
  }

  if (isRdpOnlyActive) {
    stageEl.dataset.tab = 'rdp_direct';
    tabsBar.classList.add('hidden');
    patchStableHtml(heroSlot, `
      <div class="srv-hero-card srv-hero-card-rdp">
        <div class="srv-hero-main">
          ${active.suspended_reason ? `<p class="err-txt">已暂停 · ${esc(maskText(active.suspended_reason))}</p>` : ''}
          <div class="detail-title-row">
            <h2 class="detail-title">${esc(displayName(active))}</h2>
            <span class="inline-badge run">Windows · RDP 直连</span>
            ${(active.tags || []).map((t) => `<span class="inline-badge neutral">${esc(maskText(t))}</span>`).join('')}
          </div>
          <div class="srv-hero-sub">
            ${privateEndpoint(rdpEndpoint)}
            ${active.rdp_domain ? `<span class="muted">· 域 ${esc(maskText(active.rdp_domain))}</span>` : ''}
            ${active.notes ? `<span class="muted">· ${privateText(active.notes, '备注')}</span>` : ''}
          </div>
        </div>
        <div class="srv-hero-actions">
          <button type="button" class="btn btn-ghost btn-sm" data-action="srv-test" data-id="${esc(active.id)}">测连</button>
          <button type="button" class="btn btn-ghost btn-sm" data-action="open-server-modal" data-id="${esc(active.id)}">编辑</button>
          <div class="more-wrap" style="position:relative">
            <button type="button" class="ico-btn srv-more-btn" data-action="toggle-pop" data-pop="srv-hero-more-menu" aria-label="更多操作" title="更多操作">⋯</button>
            <div class="pop-menu hidden" id="srv-hero-more-menu">
              <button type="button" class="pm-btn" data-action="srv-audit-timeline" data-id="${esc(active.id)}">查看主机操作留痕</button>
              <button type="button" class="pm-btn" data-action="srv-copy" data-id="${esc(active.id)}">复制服务器配置</button>
              <div class="pm-sep"></div>
              <button type="button" class="pm-btn danger" data-action="srv-delete" data-id="${esc(active.id)}">删除此服务器</button>
            </div>
          </div>
        </div>
      </div>`);
    patchStableHtml(bodySlot, renderRdpDirectWorkbench(active));
    if (!sameContext) {
      stageEl.scrollTop = 0;
    }
    lastRenderedServerId = active.id;
    lastRenderedSubTab = 'rdp_direct';
    syncServerStageScrollClass();
    return;
  }
  tabsBar.classList.remove('hidden');

  const permParts = [];
  if (active.capabilities?.allow_diagnostics) {
    permParts.push('监控');
  }
  if (active.capabilities?.allow_file_write) {
    permParts.push('写入');
  }
  if (active.capabilities?.allow_remote_exec) {
    permParts.push('执行');
  }
  if (active.capabilities?.allow_file_delete) {
    permParts.push('删除');
  }
  const permSummary = permParts.length ? permParts.join(' / ') : '仅只读 SFTP';
  const compactQuickPaths = quickPaths.slice(0, 3);
  const linkedJobsInline = linkedJobs.length
    ? linkedJobs
        .map((item) => {
          const j = item.config;
          const dCls = dotClass(item);
          return `<button type="button" class="srv-job-chip" data-action="open-detail" data-id="${esc(j.id)}" title="前往备份任务详情">
            <span class="jc-dot ${dCls}"></span>
            <span>${esc(displayName(j))}</span>
            <span class="muted num">${item.active_backups}份</span>
          </button>`;
        })
        .join('')
    : '';

  stageEl.dataset.tab = tab;
  const heroHtml = `
    <div class="srv-hero-card">
      <div class="srv-hero-main">
        ${active.suspended_reason ? `<p class="err-txt">已暂停 · ${esc(maskText(active.suspended_reason))}</p>` : ''}
        <div class="srv-hero-head-row">
          <h2 class="detail-title">${esc(displayName(active))}</h2>
          ${tagsHtml}
          <span class="srv-hero-sep" aria-hidden="true"></span>
          ${privateEndpoint(active.ssh)}
          <div class="tool-pop-wrap">
            <button type="button" class="btn btn-subtle btn-xs" data-action="toggle-pop" data-pop="srv-conn-menu">命令 ▾</button>
            <div class="pop-menu hidden" id="srv-conn-menu">
              <button type="button" class="pm-btn" data-action="srv-copy-ssh">SSH 登录</button>
              <button type="button" class="pm-btn" data-action="srv-copy-sftp">SFTP 连接</button>
              ${isWinActive
                ? `<button type="button" class="pm-btn" data-action="srv-copy-rdp-tunnel">SSH-RDP 隧道 (13389→${active.rdp_port || 3389})</button>
                   <button type="button" class="pm-btn" data-action="srv-copy-mstsc">Windows 远程桌面 (mstsc)</button>`
                : '<button type="button" class="pm-btn" data-action="srv-copy-tunnel">端口转发 (ssh -L)</button>'}
              <button type="button" class="pm-btn" data-action="srv-copy-scp">SCP 上传</button>
            </div>
          </div>
          <span class="muted">${esc(authText(active.ssh.auth_method))}</span>
          ${active.ssh.jump_host ? `<span class="muted">· 经跳板机</span>` : ''}
          ${active.notes ? `<span class="muted">· ${privateText(active.notes, '备注')}</span>` : ''}
        </div>
        <div class="srv-hero-meta-strip">
          <div class="srv-meta-group">
            <span class="muted">备份</span>
            ${linkedJobsInline || '<span class="muted">无</span>'}
            <button type="button" class="link-btn srv-meta-link" data-action="srv-new-job" data-id="${esc(active.id)}">+ 新建</button>
          </div>
          ${compactQuickPaths.length ? `
          <span class="srv-hero-sep" aria-hidden="true"></span>
          <div class="srv-meta-group">
            <span class="muted">目录</span>
            ${compactQuickPaths.map((p) => `<button type="button" class="qchip mono" data-action="srv-open-path" data-id="${esc(active.id)}" data-path="${esc(p)}" title="${esc(maskText(p))}">${esc(maskText(p))}</button>`).join('')}
          </div>` : ''}
          <span class="srv-hero-sep" aria-hidden="true"></span>
          <div class="srv-meta-group">
            <span class="muted">权限：${esc(permSummary)}</span>
            <button type="button" class="link-btn srv-meta-link" data-action="srv-edit-perms" data-id="${esc(active.id)}">调整</button>
          </div>
        </div>
      </div>
      <div class="srv-hero-actions">
        ${canWebRdp ? `<button type="button" class="btn btn-primary btn-sm" data-action="srv-rdp-web-open" data-id="${esc(active.id)}">远程操作桌面</button>` : ''}
        <button type="button" class="btn btn-soft btn-sm" data-action="srv-open-files" data-id="${esc(active.id)}" data-path="${esc(active.default_path || '')}">文件管理</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="srv-test" data-id="${esc(active.id)}">测连</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="open-server-modal" data-id="${esc(active.id)}">编辑</button>
        <div class="more-wrap" style="position:relative">
          <button type="button" class="ico-btn srv-more-btn" data-action="toggle-pop" data-pop="srv-hero-more-menu" aria-label="更多操作" title="更多操作">⋯</button>
          <div class="pop-menu hidden" id="srv-hero-more-menu">
            <button type="button" class="pm-btn" data-action="srv-new-job" data-id="${esc(active.id)}">由此主机新建备份任务</button>
            <button type="button" class="pm-btn" data-action="srv-audit-timeline" data-id="${esc(active.id)}">查看主机操作留痕</button>
            ${active.source === 'managed' ? `<button type="button" class="pm-btn" data-action="srv-copy" data-id="${esc(active.id)}">复制服务器配置</button>` : ''}
            <button type="button" class="pm-btn" data-action="srv-edit-perms" data-id="${esc(active.id)}">调整连接权限</button>
            <div class="pm-sep"></div>
            <button type="button" class="pm-btn danger" data-action="srv-delete" data-id="${esc(active.id)}">删除此服务器</button>
          </div>
        </div>
      </div>
    </div>
    ${isWinActive ? renderWindowsRdpBar(active) : ''}`;

  const tabsButtonsHtml = `
      <button type="button" class="u-tab" data-action="srv-set-tab" data-tab="monitor">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
        <span>实时监控</span>${m?.alerts?.length ? `<span class="tab-cnt ${m.alerts.some((a) => a.level === 'err') ? 'err' : 'warn'}">${m.alerts.length}</span>` : ''}
      </button>
      <button type="button" class="u-tab" data-action="srv-set-tab" data-tab="services">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>
        <span>应用与服务</span>${m?.systemd_failed ? `<span class="tab-cnt err">${m.systemd_failed}</span>` : ''}
      </button>
      <button type="button" class="u-tab" data-action="srv-set-tab" data-tab="configs">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="9" y1="13" x2="15" y2="13"/><line x1="9" y1="17" x2="13" y2="17"/></svg>
        <span>配置文件</span>${state.serverConfigFiles[active.id]?.length ? `<span class="tab-cnt">${state.serverConfigFiles[active.id].length}</span>` : ''}
      </button>
      <button type="button" class="u-tab" data-action="srv-set-tab" data-tab="logs">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
        <span>服务器日志</span>
      </button>
      <button type="button" class="u-tab" data-action="srv-set-tab" data-tab="diag">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>
        <span>运维快检</span>
      </button>`;

  const tabsToolsHtml = `
      ${tab === 'monitor' && active.capabilities?.allow_diagnostics ? `
        <div class="srv-auto-group">
          <label class="srv-auto-chip ${state.serverAutoRefresh ? 'active' : ''}" title="每 ${state.serverAutoRefreshSecs} 秒自动刷新指标与实时吞吐">
            <span class="srv-auto-dot" aria-hidden="true"></span>
            <span>${state.serverAutoRefresh ? `自动 ${state.serverAutoRefreshSecs}s` : '自动刷新'}</span>
            <input type="checkbox" class="sw sm" data-change="srv-auto-refresh" ${state.serverAutoRefresh ? 'checked' : ''} />
          </label>
          <div class="srv-cadence-pills" role="group" aria-label="刷新间隔">
            ${[5, 10, 30].map((sec) => `<button type="button" class="srv-cad-btn ${state.serverAutoRefreshSecs === sec ? 'active' : ''}" data-action="srv-auto-interval" data-val="${sec}">${sec}s</button>`).join('')}
          </div>
        </div>
        <button type="button" class="btn btn-soft srv-refresh-btn ${loading ? 'is-loading' : ''}" data-action="srv-refresh-metrics" data-id="${esc(active.id)}" ${loading ? 'disabled' : ''}>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>
          <span>${loading ? '采集中' : '刷新'}</span>
        </button>` : ''}
      <button type="button" class="btn btn-ghost srv-scroll-top-btn" data-action="srv-scroll-top" title="回到顶部 (${esc(displayName(active))})" aria-label="回到顶部">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="18 15 12 9 6 15"/></svg>
        <span>顶部</span>
      </button>`;

  patchStableHtml(heroSlot, heroHtml);
  const uTabs = tabsBar.querySelector(':scope > .u-tabs');
  patchStableHtml(uTabs, tabsButtonsHtml);
  uTabs?.querySelectorAll('.u-tab[data-tab]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  });
  patchStableHtml(tabsBar.querySelector(':scope > .srv-tabs-tools'), tabsToolsHtml);
  if (patchStableHtml(bodySlot, tabContentHtml)) {
    bindTelemetryChartHover(bodySlot);
  }

  lastRenderedServerId = active.id;
  lastRenderedSubTab = tab;
  if (sameContext) {
    stageEl.scrollTop = prevStageScroll;
    if (canvasEl && stageEl.scrollHeight <= stageEl.clientHeight + 4) {
      canvasEl.scrollTop = prevCanvasScroll;
    }
    const diagEl = stageEl.querySelector('.srv-diag-out');
    if (diagEl && prevDiagScroll) diagEl.scrollTop = prevDiagScroll;
    const logSrcEl = stageEl.querySelector('.srv-log-src-scroll');
    if (logSrcEl && prevLogSrcScroll) logSrcEl.scrollTop = prevLogSrcScroll;
    const logBodyEl = stageEl.querySelector('#srv-log-body');
    if (logBodyEl && prevLogBodyScroll) logBodyEl.scrollTop = prevLogBodyScroll;
  } else {
    stageEl.scrollTop = 0;
  }
  syncServerStageScrollClass();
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
    const secs = [5, 10, 30].includes(Number(state.serverAutoRefreshSecs)) ? Number(state.serverAutoRefreshSecs) : 10;
    srvAutoTimer = setInterval(() => {
      if (document.hidden || document.body.inert) return;
      if (state.currentView !== 'servers' || state.serverSubTab !== 'monitor') {
        return;
      }
      const cur = getSelectedServer();
      if (cur && !state.serverMetricsLoading[cur.id]) {
        loadServerMetrics(cur.id, { background: true });
      }
    }, secs * 1000);
    toast(`已开启 ${secs} 秒自动刷新`, 'ok');
  } else {
    toast('已关闭自动刷新');
  }
  renderServersView();
}

export async function loadServerMetrics(serverId, opts = {}) {
  if (!state.servers.find((s) => s.id === serverId)?.capabilities?.allow_diagnostics) {
    return;
  }
  hydrateServerMetricsHistory(serverId);
  const loading = state.serverMetricsLoading;
  const req = Symbol();
  const onMonitor = () =>
    state.serverViewMode === 'fleet' || (state.selectedServerId === serverId && state.serverSubTab === 'monitor');
  loading[serverId] = req;
  if (!opts.background && onMonitor()) {
    renderServersView();
  }
  try {
    const metrics = await api.getServerMetrics(serverId, opts);
    if (loading === state.serverMetricsLoading && loading[serverId] === req) {
      state.serverMetrics[serverId] = metrics;
      renderOverviewServers();
      renderOverviewAlerts();
      const nowMs = Date.now();
      const cpuVal = metrics.cpu_usage_pct != null
        ? Number(metrics.cpu_usage_pct)
        : Math.min(100, Math.round(((metrics.load_avg?.[0] || 0) / Math.max(1, metrics.cpu_cores || 1)) * 100));
      const memVal = Number(metrics.mem_usage_pct || 0);
      const maxDiskVal = metrics.disks?.length ? Math.max(...metrics.disks.map((d) => Number(d.use_pct || 0))) : 0;
      const tcpVal = Number(metrics.tcp_established || 0);
      const latVal = Number(metrics.latency_ms || 0);
      const h = state.serverMetricHistory[serverId] || { cpu: [], mem: [], disk: [], tcp: [], latency: [], ts: [] };
      h.cpu.push(cpuVal);
      h.mem.push(memVal);
      (h.disk = h.disk || []).push(maxDiskVal);
      (h.tcp = h.tcp || []).push(tcpVal);
      (h.latency = h.latency || []).push(latVal);
      (h.ts = h.ts || []).push(nowMs);
      for (const k of ['cpu', 'mem', 'disk', 'tcp', 'latency', 'ts']) {
        if (h[k].length > 120) h[k].shift();
      }
      state.serverMetricHistory[serverId] = h;

      // Compute real-time RX / TX network rate between consecutive samples
      const curRx = Number(metrics.net_total_rx_bytes || 0);
      const curTx = Number(metrics.net_total_tx_bytes || 0);
      const prevNet = state.serverNetHistory[serverId];
      if (prevNet && nowMs > prevNet.lastTs && curRx >= prevNet.lastRx && curTx >= prevNet.lastTx) {
        const dtSec = Math.max(0.5, (nowMs - prevNet.lastTs) / 1000);
        const rxBps = Math.round((curRx - prevNet.lastRx) / dtSec);
        const txBps = Math.round((curTx - prevNet.lastTx) / dtSec);
        prevNet.rxRateBps = rxBps;
        prevNet.txRateBps = txBps;
        prevNet.rxSeries.push(rxBps);
        prevNet.txSeries.push(txBps);
        (prevNet.tsSeries = prevNet.tsSeries || []).push(nowMs);
        if (prevNet.rxSeries.length > 120) prevNet.rxSeries.shift();
        if (prevNet.txSeries.length > 120) prevNet.txSeries.shift();
        if (prevNet.tsSeries.length > 120) prevNet.tsSeries.shift();
        prevNet.lastRx = curRx;
        prevNet.lastTx = curTx;
        prevNet.lastTs = nowMs;
      } else if (prevNet) {
        // Counter reset (e.g. reboot/interface reset): preserve prior chart series, re-baseline counters.
        prevNet.lastRx = curRx;
        prevNet.lastTx = curTx;
        prevNet.lastTs = nowMs;
        prevNet.rxRateBps = null;
        prevNet.txRateBps = null;
      } else {
        state.serverNetHistory[serverId] = {
          lastRx: curRx,
          lastTx: curTx,
          lastTs: nowMs,
          rxRateBps: null,
          txRateBps: null,
          rxSeries: [],
          txSeries: [],
          tsSeries: [],
        };
      }

      // Compute real-time Disk Read / Write throughput (B/s) from /proc/diskstats deltas
      const curDiskR = Number(metrics.disk_read_bytes || 0);
      const curDiskW = Number(metrics.disk_write_bytes || 0);
      if (curDiskR > 0 || curDiskW > 0) {
        const prevDisk = state.serverDiskIoHistory[serverId];
        if (prevDisk && nowMs > prevDisk.lastTs && curDiskR >= prevDisk.lastRead && curDiskW >= prevDisk.lastWrite) {
          const dtSec = Math.max(0.5, (nowMs - prevDisk.lastTs) / 1000);
          const rBps = Math.round((curDiskR - prevDisk.lastRead) / dtSec);
          const wBps = Math.round((curDiskW - prevDisk.lastWrite) / dtSec);
          prevDisk.readRateBps = rBps;
          prevDisk.writeRateBps = wBps;
          prevDisk.readSeries.push(rBps);
          prevDisk.writeSeries.push(wBps);
          prevDisk.tsSeries.push(nowMs);
          if (prevDisk.readSeries.length > 120) prevDisk.readSeries.shift();
          if (prevDisk.writeSeries.length > 120) prevDisk.writeSeries.shift();
          if (prevDisk.tsSeries.length > 120) prevDisk.tsSeries.shift();
          prevDisk.lastRead = curDiskR;
          prevDisk.lastWrite = curDiskW;
          prevDisk.lastTs = nowMs;
        } else if (prevDisk) {
          prevDisk.lastRead = curDiskR;
          prevDisk.lastWrite = curDiskW;
          prevDisk.lastTs = nowMs;
          prevDisk.readRateBps = null;
          prevDisk.writeRateBps = null;
        } else {
          state.serverDiskIoHistory[serverId] = {
            lastRead: curDiskR,
            lastWrite: curDiskW,
            lastTs: nowMs,
            readRateBps: null,
            writeRateBps: null,
            readSeries: [],
            writeSeries: [],
            tsSeries: [],
          };
        }
      }

      // Surface high-severity attack/anomaly alerts as deduped toast warnings
      const errAlerts = (metrics.alerts || []).filter((a) => a.level === 'err');
      if (errAlerts.length) {
        const srv = state.servers.find((s) => s.id === serverId);
        const key = `${serverId}:${errAlerts.map((a) => a.code).sort().join(',')}`;
        if (!state.serverAlertSeen[key]) {
          state.serverAlertSeen[key] = true;
          toast(`⚠ ${srv ? displayName(srv) : serverId}：${errAlerts[0].title}`, 'err');
        }
      }
    }
  } catch (e) {
    if (e.staleSession || loading !== state.serverMetricsLoading || loading[serverId] !== req) {
      return;
    }
    state.serverMetrics[serverId] = { error: e.message };
    if (!opts.background) {
      toast('采集指标失败：' + humanizeError(e.message), 'err');
    }
  } finally {
    if (loading[serverId] === req) {
      delete loading[serverId];
    }
    if (loading === state.serverMetricsLoading && onMonitor()) {
      renderServersView();
    }
  }
}

export async function runServerDiag(serverId, action, opts = {}) {
  if (!serverId) return;
  const reqToken = Symbol();
  state.serverDiagLoading[serverId] = reqToken;
  state.serverDiagSearch = '';
  renderServersView();
  try {
    const body = { action };
    if (action === 'disk_hogs' || action === 'large_files' || action === 'recent_modified') {
      const srv = state.servers.find((s) => s.id === serverId);
      const fallbackPath = isWindowsOs(srv) ? (srv?.default_path || 'C:\\') : '/';
      body.path = opts.path || document.getElementById('srv-du-path')?.value?.trim() || fallbackPath;
    }
    if (action === 'net_probe') {
      body.target = opts.target || document.getElementById('srv-netprobe-target')?.value?.trim() || '';
    }
    if (action === 'custom') {
      const cmd = (opts.customCmd || '').trim();
      body.custom_cmd = cmd;
      if (cmd) {
        const prev = state.serverDiagHistory[serverId] || [];
        state.serverDiagHistory[serverId] = [cmd, ...prev.filter((x) => x !== cmd)].slice(0, 6);
      }
    }
    const res = await api.diagnoseServer(serverId, body);
    if (state.serverDiagLoading[serverId] !== reqToken) return;
    state.serverDiagOutput[serverId] = res;
  } catch (e) {
    if (e.staleSession || e.status === 401 || state.serverDiagLoading[serverId] !== reqToken) return;
    state.serverDiagOutput[serverId] = { action, error: e.message };
    toast(humanizeError(e.message), 'err');
  } finally {
    if (state.serverDiagLoading[serverId] === reqToken) {
      delete state.serverDiagLoading[serverId];
      renderServersView();
    }
  }
}

export async function testServerConn(serverId, btn) {
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  try {
    const r = await api.testServer(serverId);
    if (r.mode === 'rdp_direct') {
      state.serverRdpProbes[serverId] = {
        ok: true,
        latency_ms: r.latency_ms,
        negotiated_protocol: r.negotiated_protocol || '',
        certificate: r.certificate || null,
        desktop_width: r.desktop_width || 0,
        desktop_height: r.desktop_height || 0,
        checked_at: new Date().toLocaleTimeString(),
      };
      const protoLabel = r.negotiated_protocol ? ` · ${r.negotiated_protocol}` : '';
      toast(`Windows RDP 连通正常（${r.latency_ms}ms${protoLabel}）`, 'ok');
      if (state.currentView === 'servers' && state.selectedServerId === serverId) renderServersView();
    } else {
      toast(`连接正常（${r.latency_ms}ms · ${r.remote_cwd}）`, 'ok');
    }
  } catch (e) {
    const srv = state.servers.find((s) => s.id === serverId);
    const msg = humanizeError(e.message);
    if (srv?.access_mode === 'rdp_direct') {
      state.serverRdpProbes[serverId] = {
        ok: false,
        error: msg,
        checked_at: new Date().toLocaleTimeString(),
      };
      if (state.currentView === 'servers' && state.selectedServerId === serverId) renderServersView();
    }
    toast('连接失败：' + msg, 'err');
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
    delete state.serverMetricsHistoryLoaded[serverId];
    delete state.serverMetricsRawSamples[serverId];
    delete state.serverMetricHistory[serverId];
    delete state.serverNetHistory[serverId];
    delete state.serverDiskIoHistory[serverId];
    delete state.serverConfigFiles[serverId];
    delete state.serverDiagOutput[serverId];
    delete state.serverLogSources[serverId];
    delete state.serverLogResult[serverId];
    delete state.serverRdpProbes[serverId];
    delete state.serverRdpTunnels[serverId];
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

function fleetBarHtml(pct, subText = '') {
  if (pct == null || Number.isNaN(Number(pct))) {
    return `<span class="muted">${esc(subText || '—')}</span>`;
  }
  const v = Math.max(0, Math.min(100, Math.round(Number(pct))));
  const cls = usageClass(v);
  return `
    <div class="fleet-bar-cell">
      <div class="fleet-bar-top num">
        <strong class="${cls === 'err' ? 'err-txt' : cls === 'warn' ? 'warn-txt' : ''}">${v}%</strong>
        ${subText ? `<span class="muted">${esc(subText)}</span>` : ''}
      </div>
      <div class="fleet-bar-track"><div class="fleet-bar-fill ${cls}" style="width:${v}%"></div></div>
    </div>`;
}

function renderServersFleetView(fleetStage) {
  const fleetSubbar = document.getElementById('srv-fleet-subbar');
  if (!state.servers.length) {
    if (fleetSubbar) {
      fleetSubbar.classList.add('hidden');
      patchStableHtml(fleetSubbar, '');
    }
    fleetStage.innerHTML = `
      <div class="panel-box zero-box" style="min-height:360px">
        <div class="guide-ico subtle" style="margin-bottom:4px">${ICONS.server}</div>
        <p style="font-size:15px;font-weight:650;color:var(--ink);margin:0">暂无服务器</p>
        <p class="muted" style="margin:0;max-width:320px">添加服务器后可在此对比各节点状态。</p>
        <button type="button" class="btn btn-primary" style="margin-top:8px" data-action="open-server-modal">+ 添加服务器</button>
      </div>`;
    return;
  }

  const groups = Array.from(new Set(state.servers.map((s) => (s.group || '').trim()).filter(Boolean)));
  if (state.serverGroupFilter !== 'all' && !groups.includes(state.serverGroupFilter)) {
    state.serverGroupFilter = 'all';
  }
  const rows = state.servers
    .filter((s) => state.serverGroupFilter === 'all' || (s.group || '').trim() === state.serverGroupFilter)
    .map((s) => {
      const m = state.serverMetrics[s.id];
      const alerts = Array.isArray(m?.alerts) ? m.alerts : [];
      const errAlerts = alerts.filter((a) => a.level === 'err').length;
      const warnAlerts = alerts.filter((a) => a.level !== 'err').length;
      const maxDisk = m?.disks?.length ? Math.max(...m.disks.map((d) => Number(d.use_pct || 0))) : null;
      const cpuPct = m && !m.error
        ? (m.cpu_usage_pct != null ? Number(m.cpu_usage_pct) : null)
        : null;
      const memPct = m && !m.error ? m.mem_usage_pct : null;
      const riskRank = m?.error
        ? 4000
        : errAlerts * 1000 + warnAlerts * 200 + Math.max(cpuPct || 0, memPct || 0, maxDisk || 0);
      return { s, m, alerts, errAlerts, warnAlerts, maxDisk, cpuPct, memPct, riskRank };
    })
    .sort((a, b) => b.riskRank - a.riskRank || a.s.name.localeCompare(b.s.name, 'zh'));

  const errHostCnt = rows.filter((r) => r.errAlerts > 0 || r.m?.error).length;
  const warnHostCnt = rows.filter((r) => !r.m?.error && r.errAlerts === 0 && r.warnAlerts > 0).length;
  const okHostCnt = rows.filter((r) => r.m && !r.m.error && r.alerts.length === 0).length;
  const pendingCnt = rows.filter((r) => !r.m).length;

  const groupChips = groups.length
    ? `<div class="srv-group-chips u-m-0">
        <button type="button" class="jobs-pill-btn ${state.serverGroupFilter === 'all' ? 'active' : ''}" data-action="srv-set-group" data-group="all">全部分组 <span class="jp-cnt num">${state.servers.length}</span></button>
        ${groups.map((g) => `<button type="button" class="jobs-pill-btn ${state.serverGroupFilter === g ? 'active' : ''}" data-action="srv-set-group" data-group="${esc(g)}">${esc(maskText(g))}</button>`).join('')}
      </div>`
    : '';

  const jobsByHostPortMap = new Map();
  for (const x of state.jobs || []) {
    const key = `${x.config.ssh.host.toLowerCase()}:${Number(x.config.ssh.port)}`;
    jobsByHostPortMap.set(key, (jobsByHostPortMap.get(key) || 0) + 1);
  }
  const subbarHtml = `
    <div class="fleet-sum-pills num">
      <span class="inline-badge ${errHostCnt ? 'err' : 'neutral'}">异常 ${errHostCnt}</span>
      <span class="inline-badge ${warnHostCnt ? 'warn' : 'neutral'}">提醒 ${warnHostCnt}</span>
      <span class="inline-badge ok">正常 ${okHostCnt}</span>
      <span class="inline-badge neutral">未采集 ${pendingCnt}</span>
    </div>
    ${groupChips}`;
  if (fleetSubbar) {
    fleetSubbar.classList.remove('hidden');
    patchStableHtml(fleetSubbar, subbarHtml);
  }
  const prevFleetScroll = fleetStage.querySelector('.tbl-box')?.scrollTop || 0;
  fleetStage.innerHTML = `
    ${renderFleetVisualOverview(rows, state.serverNetHistory, state.serverFleetChartMetric)}
    <div class="panel-box tbl-box tall">
      <table class="tbl fleet-tbl">
        <thead>
          <tr>
            <th>服务器 / 分组</th>
            <th>状态与预警</th>
            <th>CPU / 负载</th>
            <th>内存</th>
            <th>最高磁盘</th>
            <th>实时网络</th>
            <th>安全 / 服务</th>
            <th class="r">操作</th>
          </tr>
        </thead>
        <tbody>
          ${rows.map(({ s, m, alerts, errAlerts, maxDisk, cpuPct, memPct }) => {
            const loading = !!state.serverMetricsLoading[s.id];
            const netH = state.serverNetHistory[s.id];
            const isRdpOnly = isWindowsOs(s) && s.access_mode === 'rdp_direct';
            const statusHtml = isRdpOnly
              ? '<span class="inline-badge run">RDP 远程桌面</span>'
              : !s.capabilities?.allow_diagnostics
                ? '<span class="inline-badge neutral">只读 SFTP</span>'
                : loading
                  ? '<span class="inline-badge run">采集中…</span>'
                  : !m
                    ? '<span class="inline-badge neutral">未采集</span>'
                    : m.error
                      ? `<span class="inline-badge err" title="${esc(maskText(m.error))}">异常</span>`
                      : alerts.length
                        ? `<span class="inline-badge ${errAlerts ? 'err' : 'warn'}" title="${esc(maskText(alerts.map((a) => a.title).join('；')))}">${alerts.length} 项 · ${esc(maskText(alerts[0].title))}</span>`
                        : '<span class="inline-badge ok">正常</span>';
            const loadSub = m && !m.error && m.load_avg?.length ? `L1 ${Number(m.load_avg[0]).toFixed(2)}` : '';
            const memSub = m && !m.error && m.mem_total_mb ? `${fmtGbFromMb(m.mem_used_mb)}/${fmtGbFromMb(m.mem_total_mb)}` : '';
            const diskMount = m?.disks?.length ? m.disks.slice().sort((a, b) => b.use_pct - a.use_pct)[0]?.mount : '';
            const netHtml = netH?.rxRateBps != null
              ? `<div class="num" style="font-size:11.6px"><div>↓ ${fmtSpeed(netH.rxRateBps)}</div><div class="muted">↑ ${fmtSpeed(netH.txRateBps || 0)}</div></div>`
              : m && !m.error
                ? '<span class="muted" style="font-size:11.5px">再刷一次算速率</span>'
                : '<span class="muted">—</span>';
            const fleetJobsCnt = jobsByHostPortMap.get(`${s.ssh.host.toLowerCase()}:${Number(s.ssh.port)}`) || 0;
            const secParts = [];
            if (fleetJobsCnt > 0) secParts.push(`<span class="inline-badge ok num">备份 ${fleetJobsCnt}</span>`);
            if (m && !m.error) {
              const sshFailed24h = Number(m.security_pulse?.ssh_failed_24h || 0);
              const synRecv = Number(m.tcp_syn_recv || 0);
              if (sshFailed24h > 0) secParts.push(`<span class="inline-badge ${sshFailed24h >= 100 ? 'err' : 'warn'} num">SSH败 ${sshFailed24h}</span>`);
              if (synRecv >= 30) secParts.push(`<span class="inline-badge err num">SYN ${synRecv}</span>`);
              if (m.systemd_failed > 0) secParts.push(`<span class="inline-badge err num">败服 ${m.systemd_failed}</span>`);
              if (m.docker_total != null) secParts.push(`<span class="inline-badge neutral num">容器 ${m.docker_running || 0}/${m.docker_total}</span>`);
            }
            return `
              <tr>
                <td>
                  <div class="fleet-host-cell">
                    <div style="display:flex;align-items:center;gap:6px">
                      <button type="button" class="link-btn fleet-host-btn" data-action="srv-fleet-open" data-id="${esc(s.id)}">${esc(displayName(s))}</button>
                      ${isWindowsOs(s) ? '<span class="inline-badge run" style="font-size:10px;padding:1px 5px">Win</span>' : ''}
                    </div>
                    <div class="muted" style="font-size:11.2px">${s.group ? esc(maskText(s.group)) : '默认'}${isRdpOnly ? ' · 远程桌面' : ''}</div>
                  </div>
                </td>
                <td style="max-width:200px">${statusHtml}</td>
                <td style="min-width:118px">${fleetBarHtml(cpuPct, loadSub)}</td>
                <td style="min-width:128px">${fleetBarHtml(memPct, memSub)}</td>
                <td style="min-width:118px">${fleetBarHtml(maxDisk, diskMount ? maskText(diskMount) : '')}</td>
                <td>${netHtml}</td>
                <td><div style="display:flex;gap:4px;flex-wrap:wrap">${secParts.length ? secParts.join('') : '<span class="muted">—</span>'}</div></td>
                <td class="r" style="white-space:nowrap">
                  ${isRdpOnly
                    ? `<button type="button" class="btn btn-soft btn-xs" data-action="srv-rdp-web-open" data-id="${esc(s.id)}">远程操作</button>
                       <button type="button" class="btn btn-subtle btn-xs" data-action="srv-fleet-open" data-id="${esc(s.id)}">详情</button>`
                    : `<button type="button" class="btn btn-soft btn-xs" data-action="srv-fleet-open" data-id="${esc(s.id)}">详情</button>
                       <button type="button" class="btn btn-subtle btn-xs ${loading ? 'is-loading' : ''}" data-action="srv-refresh-metrics" data-id="${esc(s.id)}" ${!s.capabilities?.allow_diagnostics || loading ? 'disabled' : ''}>刷新</button>
                       <button type="button" class="btn btn-subtle btn-xs" data-action="srv-open-files" data-id="${esc(s.id)}" data-path="${esc(s.default_path || '')}">文件</button>`}
                </td>
              </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>`;
  const fleetTbl = fleetStage.querySelector('.tbl-box');
  if (fleetTbl && prevFleetScroll) fleetTbl.scrollTop = prevFleetScroll;
}

function renderRdpDirectWorkbench(active) {
  const sid = active.id;
  const rdpPort = active.rdp_port || 3389;
  const rdpUser = active.rdp_username || active.ssh.username;
  const rdpHost = active.ssh.host.includes(':') ? `[${active.ssh.host}]` : active.ssh.host;
  const rdpAddr = `${rdpHost}:${rdpPort}`;
  const fp = active.rdp_tls_fingerprint || '';
  const sharedDir = active.rdp_shared_dir || '';
  const probe = state.serverRdpProbes?.[sid] || null;
  const rdpStatus = state.serverRdpTunnels?.[sid] || null;
  const activeSessions = Array.isArray(rdpStatus?.active_web_sessions) ? rdpStatus.active_web_sessions.length : 0;
  const isStdRdp = Boolean(probe?.ok && !probe.certificate && /Standard RDP/i.test(probe.negotiated_protocol || ''));

  let dotCls = 'standby';
  let statusText = '就绪 · 等待启动远程桌面';
  if (activeSessions > 0) {
    dotCls = 'online';
    statusText = `活跃网页会话 ${activeSessions} 个`;
  } else if (probe?.ok) {
    dotCls = 'online';
    statusText = `连通正常 · ${probe.latency_ms} ms${probe.negotiated_protocol ? ` · ${probe.negotiated_protocol}` : ''}`;
  } else if (probe && !probe.ok) {
    dotCls = 'error';
    statusText = `最近测连失败 · ${probe.checked_at || ''}`;
  }

  const securityBadgeHtml = fp
    ? '<span class="inline-badge ok">TLS 已固定</span>'
    : isStdRdp
      ? '<span class="inline-badge neutral">RDP RC4</span>'
      : '<span class="inline-badge warn">指纹待固定</span>';

  const protoText = probe?.ok && probe.negotiated_protocol
    ? probe.negotiated_protocol
    : '自动协商';

  const fpRowHtml = fp
    ? `<span class="rdp-spec-val mono" title="${esc(fp)}">${esc(fp.slice(0, 22))}…</span>`
    : isStdRdp
      ? '<span class="rdp-spec-val muted">标准加密</span>'
      : `<span class="rdp-spec-val"><span class="muted">未固定</span> <button type="button" class="link-btn" data-action="open-server-modal" data-id="${esc(sid)}">测连固定</button></span>`;

  const sharedRowHtml = sharedDir
    ? `<span class="rdp-spec-val mono" title="${esc(maskText(sharedDir))}">${esc(maskText(sharedDir))}</span>`
    : `<span class="rdp-spec-val"><span class="muted">未配置</span> <button type="button" class="link-btn" data-action="open-server-modal" data-id="${esc(sid)}">去配置</button></span>`;

  return `
    <div class="rdp-direct-workspace">
      <section class="rdp-console-stage" aria-label="Windows 远程桌面控制台">
        <div class="rdp-console-bar">
          <div class="rdp-console-bar-left">
            <span class="rdp-stage-dot ${dotCls}" aria-hidden="true"></span>
            <span class="rdp-console-status">${esc(statusText)}</span>
          </div>
          <div class="rdp-console-bar-right">
            <span class="rdp-console-chip mono">${esc(maskText(rdpAddr))}</span>
            ${sharedDir ? '<span class="rdp-console-chip ok">已挂载 MavltBackup 盘</span>' : ''}
          </div>
        </div>

        <div class="rdp-console-viewport">
          <div class="rdp-console-center">
            <div class="rdp-monitor-emblem" aria-hidden="true">
              <svg width="44" height="44" viewBox="0 0 44 44" fill="none">
                <rect x="4" y="7" width="36" height="24" rx="4" stroke="currentColor" stroke-width="1.8" fill="rgba(59,130,246,0.10)"/>
                <path d="M16 14.5H21.2V19.2H16V14.5ZM22.8 14.5H28V19.2H22.8V14.5ZM16 20.8H21.2V25.5H16V20.8ZM22.8 20.8H28V25.5H22.8V20.8Z" fill="currentColor" opacity="0.88"/>
                <path d="M16 36.5H28M22 31V36.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
              </svg>
            </div>
            <h3 class="rdp-console-title">${esc(displayName(active))} · Windows 远程桌面</h3>
            <p class="rdp-console-desc">点击下方按钮即可在当前窗口操作远端桌面</p>
            ${probe && !probe.ok ? `
              <div class="rdp-console-err">
                <span>${esc(maskText(probe.error || '连接失败'))}</span>
                <button type="button" class="rdp-stage-link" data-action="srv-test" data-id="${esc(sid)}">重试测连</button>
              </div>
            ` : ''}
            <div class="rdp-console-actions">
              <button type="button" class="btn btn-primary rdp-launch-btn" data-action="srv-rdp-web-open" data-id="${esc(sid)}">
                <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <rect x="1.75" y="2.5" width="12.5" height="8.5" rx="1.6" stroke="currentColor" stroke-width="1.4"/>
                  <path d="M5.5 13.75H10.5M8 11V13.75" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>
                </svg>
                <span>立即进入远程桌面</span>
              </button>
              <button type="button" class="rdp-stage-btn-ghost" data-action="srv-rdp-direct-download" data-id="${esc(sid)}">下载 .rdp（本机 Windows App）</button>
            </div>
          </div>
        </div>

        <div class="rdp-console-footer">
          <span>快捷组合键</span>
          <span>中文输入</span>
          <span>剪贴板互通</span>
          <span>窗口自适应</span>
        </div>
      </section>

      <aside class="rdp-side-rail">
        <section class="rdp-side-card rdp-spec-card">
          <div class="rdp-side-hd">
            <h4>连接与安全</h4>
            ${securityBadgeHtml}
          </div>
          <dl class="rdp-spec-list">
            <div class="rdp-spec-row">
              <dt>目标地址</dt>
              <dd class="rdp-spec-val mono">${esc(maskText(rdpAddr))}</dd>
            </div>
            <div class="rdp-spec-row">
              <dt>登录账号</dt>
              <dd class="rdp-spec-val mono">${esc(maskText(rdpUser))}${active.rdp_domain ? ` <span class="muted">(${esc(maskText(active.rdp_domain))})</span>` : ''}</dd>
            </div>
            <div class="rdp-spec-row">
              <dt>协商安全层</dt>
              <dd class="rdp-spec-val">${esc(protoText)}</dd>
            </div>
            <div class="rdp-spec-row">
              <dt>TLS 指纹</dt>
              <dd>${fpRowHtml}</dd>
            </div>
            <div class="rdp-spec-row">
              <dt>本机共享盘</dt>
              <dd>${sharedRowHtml}</dd>
            </div>
            ${probe?.ok ? `
              <div class="rdp-spec-row">
                <dt>最近测连</dt>
                <dd class="rdp-spec-val num">${esc(probe.latency_ms)} ms · ${esc(probe.checked_at)}</dd>
              </div>
            ` : ''}
          </dl>
        </section>

        <section class="rdp-side-card rdp-upgrade-card">
          <div class="rdp-upgrade-body">
            <div class="rdp-side-hd">
              <h4>开启定时备份与监控</h4>
              <span class="inline-badge neutral">可选</span>
            </div>
            <p class="rdp-upgrade-lead">如需无人值守定时备份或实时监控，可在目标电脑启用 OpenSSH 后切换为双模。</p>
            <details class="adv-sub">
              <summary>双模扩展能力</summary>
              <ul class="rdp-upgrade-list">
                <li><b>定时自动备份</b><span>按计划自动备份数据库或指定目录</span></li>
                <li><b>实时监控告警</b><span>CPU、内存、磁盘与异常登录巡检</span></li>
                <li><b>在线文件与日志</b><span>直接浏览磁盘、服务与系统日志</span></li>
              </ul>
            </details>
          </div>
          <div class="rdp-upgrade-actions">
            <button type="button" class="btn btn-soft btn-sm" data-action="open-win-setup-script" data-from="server">获取配置脚本</button>
            <button type="button" class="btn btn-ghost btn-sm" data-action="open-server-modal" data-id="${esc(sid)}">切换双模</button>
          </div>
        </section>
      </aside>
    </div>`;
}

function renderWindowsRdpBar(active) {
  const sid = active.id;
  const allowRdp = Boolean(active.capabilities?.allow_rdp) || active.access_mode === 'ssh_and_rdp';
  const isDirectCapable = active.access_mode === 'ssh_and_rdp' || active.access_mode === 'rdp_direct';
  const rdpState = state.serverRdpTunnels[sid];
  const rdpLoading = Boolean(state.serverRdpLoading[sid]);
  const tunnel = rdpState?.active ? rdpState.tunnel : null;
  const targetPort = active.rdp_port || 3389;

  if (!allowRdp) {
    return `
      <div class="srv-rdp-bar">
        <div class="srv-rdp-info">
          <strong>Windows 远程桌面</strong>
          <span class="muted">未开启 · 开启后可直接在网页操作桌面或转发 :${targetPort} 端口</span>
        </div>
        <div class="tb-group">
          <button type="button" class="btn btn-soft btn-xs" data-action="srv-edit-perms" data-id="${esc(sid)}">开启权限</button>
        </div>
      </div>`;
  }

  if (tunnel) {
    return `
      <div class="srv-rdp-bar active">
        <div class="srv-rdp-info">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <span class="inline-badge ok">本地隧道运行中</span>
            <code class="mono" style="font-weight:700">${esc(tunnel.local_bind)}</code>
            <span class="muted num">→ ${esc(tunnel.remote_target)} · 活跃 ${tunnel.active_connections || 0}</span>
          </div>
          <small class="muted">可直接在网页操作，或用本机 Windows App 连接上方地址。</small>
        </div>
        <div class="tb-group">
          <button type="button" class="btn btn-soft btn-xs" data-action="srv-rdp-download" data-id="${esc(sid)}">下载 .rdp</button>
          <button type="button" class="btn btn-ghost btn-xs" data-action="srv-rdp-copy" data-id="${esc(sid)}">复制地址</button>
          <button type="button" class="btn btn-ghost btn-xs danger-txt ${rdpLoading ? 'is-loading' : ''}" data-action="srv-rdp-close" data-id="${esc(sid)}" ${rdpLoading ? 'disabled' : ''}>关闭隧道</button>
        </div>
      </div>`;
  }

  return `
    <div class="srv-rdp-bar">
      <div class="srv-rdp-info">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <strong>Windows 远程桌面</strong>
          <span class="muted mono">:${targetPort}${active.rdp_shared_dir ? ' · 已配共享盘' : ''}</span>
        </div>
        <small class="muted">点击右侧按钮即可进入网页远程桌面，或下载 .rdp 使用本机客户端。</small>
      </div>
      <div class="tb-group">
        ${isDirectCapable ? `<button type="button" class="btn btn-soft btn-xs" data-action="srv-rdp-direct-download" data-id="${esc(sid)}">下载 .rdp</button>` : ''}
        <button type="button" class="btn btn-ghost btn-xs ${rdpLoading ? 'is-loading' : ''}" data-action="srv-rdp-open" data-id="${esc(sid)}" ${rdpLoading ? 'disabled' : ''}>开启本地隧道</button>
      </div>
    </div>`;
}

function renderServerConfigsTab(active) {
  const sid = active.id;
  const discovered = state.serverConfigFiles[sid];
  const loading = !!state.serverConfigLoading[sid];
  const pinned = getPinnedConfigs(sid);
  const pinnedSet = new Set(pinned);
  const canWrite = Boolean(active.capabilities?.allow_file_write);
  const canDiag = Boolean(active.capabilities?.allow_diagnostics);
  const cat = state.serverConfigCatFilter || 'all';
  const q = (state.serverConfigSearch || '').trim().toLowerCase();

  const catLabels = {
    web: 'Web / 代理',
    database: '数据库 / 缓存',
    system: '系统配置',
    app: '应用配置',
    pinned: '已收藏',
  };

  // Merge discovered items with user-pinned paths that weren't auto-discovered
  const byPath = new Map();
  for (const it of discovered || []) byPath.set(it.path, { ...it, pinned: pinnedSet.has(it.path) });
  for (const p of pinned) {
    if (!byPath.has(p)) {
      const normP = String(p).replace(/\\/g, '/').toLowerCase();
      byPath.set(p, {
        path: p,
        label: p.split(/[\\/]/).pop() || p,
        category: 'pinned',
        size_bytes: null,
        writable: canWrite,
        validator: normP.includes('/nginx/') ? 'nginx' : (normP.endsWith('/sshd_config') || normP.includes('/ssh/sshd_config.d/')) ? 'sshd' : null,
        risk: normP.endsWith('/sshd_config') || normP === '/etc/fstab' ? 'high' : 'normal',
        pinned: true,
      });
    }
  }
  const allItems = Array.from(byPath.values()).sort((a, b) => Number(b.pinned) - Number(a.pinned) || a.category.localeCompare(b.category) || a.path.localeCompare(b.path));
  const visible = allItems.filter((it) => {
    if (cat === 'pinned' && !it.pinned) return false;
    if (cat !== 'all' && cat !== 'pinned' && it.category !== cat) return false;
    if (q && !`${it.label} ${it.path} ${it.category}`.toLowerCase().includes(q)) return false;
    return true;
  });

  const countOf = (k) => (k === 'all' ? allItems.length : k === 'pinned' ? allItems.filter((x) => x.pinned).length : allItems.filter((x) => x.category === k).length);
  const isWinCfg = isWindowsOs(active);
  const quickPresets = isWinCfg
    ? [
        'C:\\Windows\\System32\\drivers\\etc\\hosts',
        'C:\\ProgramData\\ssh\\sshd_config',
        'C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config',
      ]
    : [
        '/etc/nginx/nginx.conf',
        '/etc/hosts',
        '/etc/my.cnf',
        '/etc/redis/redis.conf',
        '/etc/sysctl.conf',
      ];

  return `
    <div class="panel-box">
      <div class="panel-head">
        <span>配置文件${discovered ? ` (${allItems.length})` : ''}</span>
        <div class="tb-group">
          ${canDiag ? `<button type="button" class="btn btn-soft btn-xs ${loading ? 'is-loading' : ''}" data-action="srv-cfg-refresh" data-id="${esc(sid)}" ${loading ? 'disabled' : ''}>重新扫描</button>` : '<span class="muted">开启监控权限后可自动扫描</span>'}
        </div>
      </div>
      ${!canWrite ? `
        <div class="panel-notice-strip">
          <div class="ov-alert-strip-l">
            <strong>只读模式</strong>
            <span>支持查看与校验；在线保存需先开启「文件写入」权限。</span>
          </div>
          <button type="button" class="btn btn-soft btn-xs" data-action="srv-edit-perms" data-id="${esc(sid)}">开启写入</button>
        </div>` : ''}
      <div class="srv-diag-tools">
        <div class="srv-cmd-in">
          <input id="srv-cfg-custom-path" class="mono" placeholder="${isWinCfg ? '输入 Windows 配置文件路径，如 C:\\ProgramData\\ssh\\sshd_config' : '输入配置文件路径，如 /etc/nginx/nginx.conf'}" />
          <button type="button" class="btn btn-ghost btn-sm" data-action="srv-cfg-pin-input" data-id="${esc(sid)}">收藏</button>
          <button type="button" class="btn btn-soft btn-sm" data-action="srv-cfg-open-input" data-id="${esc(sid)}">${canWrite ? '编辑' : '查看'}</button>
        </div>
        <div class="quick-chips" style="margin-top:2px">
          ${quickPresets.map((p) => `<button type="button" class="qchip mono" data-action="srv-cfg-edit" data-id="${esc(sid)}" data-path="${esc(p)}">${esc(p)}</button>`).join('')}
        </div>
      </div>
      <div class="srv-svc-toolbar">
        <div class="tb-group">
          <div class="seg-rect">
            ${[
              ['all', '全部'],
              ['web', 'Web'],
              ['database', '数据库'],
              ['system', '系统'],
              ['app', '应用'],
              ['pinned', '收藏'],
            ].map(([k, lbl]) => `<button type="button" class="sr-b ${cat === k ? 'active' : ''}" data-action="srv-cfg-cat" data-val="${k}">${lbl}${countOf(k) ? ` (${countOf(k)})` : ''}</button>`).join('')}
          </div>
          <div class="search-box compact">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7.5"/><line x1="20" y1="20" x2="16.5" y2="16.5"/></svg>
            <input id="srv-cfg-search" value="${esc(state.serverConfigSearch)}" placeholder="筛选路径…" />
          </div>
        </div>
        <span class="muted num">${visible.length} 项</span>
      </div>
      <div class="tbl-box">
        <table class="tbl">
          <thead>
            <tr>
              <th>文件</th>
              <th>分类</th>
              <th class="r">大小</th>
              <th>标签</th>
              <th class="r">操作</th>
            </tr>
          </thead>
          <tbody>
            ${loading && !discovered
              ? '<tr><td colspan="5" class="zero-box"><span class="spin-ring"></span> 扫描中…</td></tr>'
              : visible.length
                ? visible.map((it) => {
                    const dir = it.path.includes('/') ? (it.path.slice(0, it.path.lastIndexOf('/')) || '/') : '/';
                    return `
                      <tr>
                        <td>
                          <div class="fleet-host-cell">
                            <button type="button" class="link-btn fleet-host-btn mono" data-action="srv-cfg-edit" data-id="${esc(sid)}" data-path="${esc(it.path)}">${it.pinned ? '★ ' : ''}${esc(maskText(it.label))}</button>
                            <div class="muted mono" style="font-size:11.2px">${esc(maskText(it.path))}</div>
                          </div>
                        </td>
                        <td><span class="inline-badge neutral">${esc(catLabels[it.category] || it.category)}</span></td>
                        <td class="r num muted">${it.size_bytes != null ? fmtBytes(it.size_bytes) : '—'}</td>
                        <td>
                          <div style="display:flex;gap:4px;flex-wrap:wrap">
                            ${it.risk === 'high' ? '<span class="inline-badge warn">关键配置</span>' : ''}
                            ${it.validator ? `<span class="inline-badge ok mono">${esc(it.validator)}</span>` : ''}
                            ${!it.writable ? '<span class="inline-badge neutral">只读</span>' : ''}
                          </div>
                        </td>
                        <td class="r" style="white-space:nowrap">
                          <button type="button" class="btn btn-soft btn-xs" data-action="srv-cfg-edit" data-id="${esc(sid)}" data-path="${esc(it.path)}">${canWrite ? '编辑' : '查看'}</button>
                          ${it.validator && canDiag ? `<button type="button" class="btn btn-subtle btn-xs" data-action="srv-cfg-validate" data-id="${esc(sid)}" data-validator="${esc(it.validator)}" data-path="${esc(it.path)}">校验</button>` : ''}
                          <button type="button" class="btn btn-subtle btn-xs" data-action="srv-cfg-backups" data-id="${esc(sid)}" data-path="${esc(it.path)}">备份</button>
                          <button type="button" class="btn btn-subtle btn-xs" data-action="srv-cfg-pin" data-id="${esc(sid)}" data-path="${esc(it.path)}" title="${it.pinned ? '取消收藏' : '收藏'}">${it.pinned ? '★' : '☆'}</button>
                          <button type="button" class="btn btn-subtle btn-xs" data-action="srv-open-path" data-id="${esc(sid)}" data-path="${esc(dir)}">目录</button>
                        </td>
                      </tr>`;
                  }).join('')
                : '<tr><td colspan="5" class="zero-box">暂无匹配配置</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>`;
}
