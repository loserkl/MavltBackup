import { api, getAuthToken, setAuthToken } from './api.js';
import { state } from './store.js';
import {
  esc,
  fmtBytes,
  fmtDuration,
  fmtTime,
  humanizeError,
  humanSchedule,
  renderProgressInner,
  statusBadge,
  TEMPLATES,
  VIEW_TITLES,
} from './formatters.js';
import {
  closeActiveDropdown,
  initDropdownListeners,
  isDropdownOpen,
  syncAllCustomSelects,
  syncCustomSelect,
} from './ui/dropdown.js';
import {
  askConfirm,
  closeModal,
  closePopovers,
  closeTopModal,
  closeTour,
  copyText,
  handleCmdKeydown,
  hasOpenModal,
  isModalOpen,
  openCmdPalette,
  openModal,
  openReport,
  renderCmdList,
  resolveConfirm,
  setCommandProvider,
  showCompletionToast,
  startTour,
  stepTour,
  toast,
  togglePopById,
} from './ui/modal.js';
import { renderJobsSurface } from './views/jobs.js';
import { renderJobDetail } from './views/detail.js';
import {
  applyEditorPreset,
  applySshToJobForm,
  browseRemoteUp,
  chooseRemoteBrowserCurrent,
  initEditorControls,
  loadLocalSshKeys,
  navigateRemoteBrowser,
  openRemoteBrowser,
  pickPathInto,
  populateJobEditor,
  previewDraftRemote,
  reuseServerFromJob,
  selectDetectedKey,
  setRetentionDays,
  setRetentionOff,
  setSchedulePreset,
  testDraftSsh,
} from './views/editor.js';
import {
  deleteManagedServer,
  getSelectedServer,
  initServerModalControls,
  loadServerMetrics,
  openServerModal,
  renderServersView,
  runServerDiag,
  selectServer,
  selectServerDetectedKey,
  testServerConn,
  testServerDraftSsh,
} from './views/servers.js';
import {
  deleteRemoteFileAction,
  downloadRemoteFileAction,
  filesGoUp,
  getActiveFilesServer,
  initFilesViewListeners,
  loadFilesDirectory,
  openChmodModal,
  openFileEditor,
  openFilesForServer,
  openMkdirModal,
  openNewFileModal,
  openRenameModal,
  renderFilesView,
  runRemoteScriptAction,
  saveFileEditor,
  setChmodPreset,
  syncFilesServerSelect,
} from './views/files.js';
import {
  renderLiveLogs,
  renderNotifySettings,
  renderOverviewChrome,
  renderOverviewQuickJobs,
  renderOverviewRunsAndChart,
  renderRunsTable,
  renderSecurity,
  renderTopbarProgress,
  renderTransfersTable,
  renderWebhooks,
} from './views/secondary.js';

/**
 * Application Controller & Centralized Command Dispatcher (Zero inline JS; strict CSP script-src 'self').
 */

/* Navigation & Theme */
function setTheme(mode) {
  localStorage.setItem('mavltbackup_theme_v8', mode);
  document.documentElement.setAttribute('data-theme', mode);
  document.querySelectorAll('.rail-theme .rt-btn').forEach((b) => b.classList.toggle('active', b.dataset.theme === mode));
}

function setBreadcrumb(parts) {
  document.getElementById('stage-breadcrumb').innerHTML = parts
    .map((p, i) => {
      if (i < parts.length - 1) {
        return `<span class="bc-parent" data-action="${p.action}">${esc(p.label)}</span><span class="bc-slash">/</span>`;
      }
      return `<span class="bc-cur">${esc(p.label)}</span>`;
    })
    .join('');
}

function setMobileNavOpen(open) {
  document.getElementById('nav-rail')?.classList.toggle('open', open);
  document.getElementById('mobile-nav-backdrop')?.classList.toggle('hidden', !open);
}

function switchView(name, navHighlight = name) {
  state.currentView = name;
  closeActiveDropdown();
  closePopovers();
  document.querySelectorAll('.n-item').forEach((b) => b.classList.toggle('active', b.dataset.view === navHighlight));
  document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${name}`));
  setMobileNavOpen(false);
  if (VIEW_TITLES[name]) setBreadcrumb([{ label: VIEW_TITLES[name] }]);
}

function openJobsList() {
  switchView('jobs', 'jobs');
  renderJobsSurface();
}

function openServersView(serverId = null) {
  switchView('servers', 'servers');
  if (serverId) {
    selectServer(serverId, true);
  } else {
    renderServersView();
    const cur = getSelectedServer();
    if (cur && !state.serverMetrics[cur.id] && !state.serverMetricsLoading[cur.id]) {
      loadServerMetrics(cur.id);
    }
  }
}

function openFilesView(serverId = null, initialPath = '') {
  switchView('files', 'files');
  if (serverId) {
    openFilesForServer(serverId, initialPath);
  } else {
    syncFilesServerSelect();
    const cur = getActiveFilesServer();
    if (cur && (!state.filesEntries.length && !state.filesLoading)) {
      openFilesForServer(cur.id, initialPath || cur.default_path || '.');
    } else {
      renderFilesView();
    }
  }
}

function findServerIdForJob(jobId) {
  const job = state.jobs.find((x) => x.config.id === jobId)?.config;
  if (!job) return `job:${jobId}`;
  const exact = state.servers.find((s) =>
    s.ssh.username === job.ssh.username &&
    s.ssh.host.toLowerCase() === job.ssh.host.toLowerCase() &&
    Number(s.ssh.port) === Number(job.ssh.port),
  );
  return exact ? exact.id : `job:${jobId}`;
}

function openJobEditorFromServer(serverId, remotePath = null) {
  const srv = state.servers.find((s) => s.id === serverId);
  openJobEditor(null, null);
  if (srv) {
    applySshToJobForm(srv.ssh, `${srv.name}`, remotePath || srv.default_path || null);
  }
}

function setJobsPageTab(tab) {
  state.jobsPageTab = tab;
  document.querySelectorAll('#jobs-page-tabs .u-tab').forEach((b) => b.classList.toggle('active', b.dataset.jtab === tab));
  document.getElementById('jobs-toolbar').classList.toggle('hidden', tab === 'templates');
  renderJobsSurface();
}

function openJobDetail(id) {
  state.selectedJobId = id;
  const found = state.jobs.find((x) => x.config.id === id);
  switchView('job-detail', 'jobs');
  setBreadcrumb([
    { label: '备份任务', action: 'open-jobs-list' },
    { label: found ? found.config.name : id },
  ]);
  renderJobDetail(openJobsList);
  if (state.detailSubTab === 'backups') loadJobBackups(id);
}

function openJobEditor(jobId = null, templateKey = null) {
  state.editingReturnView = state.currentView === 'job-detail' && jobId ? 'job-detail' : 'jobs';
  populateJobEditor(jobId, templateKey);
  switchView('job-edit', 'jobs');
  setBreadcrumb([
    { label: '备份任务', action: 'open-jobs-list' },
    { label: state.editingJobOriginal ? `编辑 · ${state.editingJobOriginal.name}` : '新建任务' },
  ]);
  document.getElementById('main-canvas').scrollTop = 0;
}

function exitJobEditor() {
  if (state.editingReturnView === 'job-detail' && state.selectedJobId) openJobDetail(state.selectedJobId);
  else openJobsList();
}

function duplicateJob(id) {
  openJobEditor(id);
  const f = document.getElementById('job-form');
  state.editingJobOriginal = null;
  state.jobIdTouched = true;
  state.localDirTouched = true;
  f.id.readOnly = false;
  let copyId = `${id}-copy`;
  let seq = 2;
  while (state.jobs.some((x) => x.config.id === copyId)) {
    copyId = `${id}-copy-${seq}`;
    seq += 1;
  }
  f.id.value = copyId;
  f.name.value = `${f.name.value} 副本`;
  f.local_dir.value = `~/Backups/${copyId}`;
  setBreadcrumb([{ label: '备份任务', action: 'open-jobs-list' }, { label: '复制任务' }]);
}

/* Data Loaders */
async function loadServers() {
  state.servers = await api.listServers();
  renderServersView();
  syncFilesServerSelect();
}

async function loadOverview() {
  state.overview = await api.getOverview();
  if (state.overview?.active_progress) {
    state.liveProgress = Object.assign({}, state.overview.active_progress);
  }
  renderOverviewChrome();
}

async function loadJobs() {
  state.jobs = await api.listJobs();
  const nextProg = {};
  for (const item of state.jobs) {
    if (item.running && item.progress) nextProg[item.config.id] = item.progress;
    else if (item.running && state.liveProgress[item.config.id]) nextProg[item.config.id] = state.liveProgress[item.config.id];
  }
  state.liveProgress = nextProg;
  renderTopbarProgress();
  const enabledCnt = state.jobs.filter((x) => x.config.enabled).length;
  const failedCnt = state.jobs.filter((x) => {
    const s = x.state || {};
    return s.consecutive_failures > 0 || s.last_status === 'failed' || s.last_status === 'partial';
  }).length;
  document.getElementById('cnt-all').textContent = state.jobs.length;
  document.getElementById('cnt-enabled').textContent = enabledCnt;
  document.getElementById('cnt-failed').textContent = failedCnt;

  for (const id of ['runs-job-filter', 'transfers-job-filter']) {
    const sel = document.getElementById(id);
    const cur = sel.value;
    sel.innerHTML =
      '<option value="">全部任务</option>' +
      state.jobs.map((x) => `<option value="${esc(x.config.id)}">${esc(x.config.name)}</option>`).join('');
    sel.value = cur;
    syncCustomSelect(sel);
  }
  renderJobsSurface();
  if (state.currentView === 'job-detail' && state.selectedJobId) renderJobDetail(openJobsList);
  renderOverviewQuickJobs();
}

async function loadRuns() {
  const jid = document.getElementById('runs-job-filter')?.value || '';
  if (jid) {
    const [all, filtered] = await Promise.all([api.listRuns('', 100), api.listRuns(jid, 100)]);
    state.allRuns = all;
    state.runs = filtered;
  } else {
    state.allRuns = await api.listRuns('', 100);
    state.runs = state.allRuns;
  }
  renderRunsTable();
  renderOverviewRunsAndChart();
  if (state.currentView === 'job-detail' && state.selectedJobId) renderJobDetail(openJobsList);
}

async function loadTransfers() {
  const jid = document.getElementById('transfers-job-filter')?.value || '';
  state.transfers = await api.listTransfers({ jobId: jid, limit: 150 });
  renderTransfersTable();
}

async function loadSecurity() {
  const [secInfo, keys] = await Promise.all([api.listSecrets(), api.listHostKeys()]);
  renderSecurity(secInfo, keys);
}

async function loadWebhooks() {
  const [hooks, ns] = await Promise.all([api.listWebhooks(), api.getNotifySettings().catch(() => state.notifySettings)]);
  state.webhooks = hooks;
  state.notifySettings = ns;
  renderWebhooks();
  renderNotifySettings();
}

async function loadJobBackups(id) {
  try {
    state.jobBackups[id] = await api.listJobBackups(id);
    renderJobDetail(openJobsList);
  } catch (e) {
    toast(e.message, 'err');
  }
}

function promptAuthIfNeeded() {
  if (!isModalOpen('auth-modal')) {
    const f = document.getElementById('auth-form');
    if (f) f.reset();
    openModal('auth-modal');
    setTimeout(() => f?.token?.focus(), 30);
  }
}

async function refreshAll(notify = false) {
  const btn = document.getElementById('btn-refresh');
  if (notify && btn) btn.classList.add('spinning');
  try {
    await Promise.all([loadOverview(), loadJobs(), loadServers(), loadRuns(), loadTransfers(), loadSecurity(), loadWebhooks()]);
    if (state.currentView === 'job-detail' && state.selectedJobId && state.detailSubTab === 'backups') {
      await loadJobBackups(state.selectedJobId);
    }
    if (notify) toast('已刷新最新状态', 'ok');
  } catch (e) {
    if (e.status === 401) {
      promptAuthIfNeeded();
      return;
    }
    toast('刷新失败：' + e.message, 'err');
  } finally {
    if (btn) setTimeout(() => btn.classList.remove('spinning'), 280);
  }
}

/* Domain Operations */
async function triggerRun(id) {
  try {
    await api.runJob(id);
    toast('已开始抓取…', 'ok');
    setTimeout(() => refreshAll(false), 500);
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function runAllEnabled() {
  try {
    const r = await api.runAllJobs();
    if (!r.started?.length) {
      toast('目前没有已开启的备份任务');
      return;
    }
    toast(`已启动 ${r.started.length} 个任务的抓取`, 'ok');
    setTimeout(() => refreshAll(false), 500);
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function toggleJob(id) {
  try {
    const r = await api.toggleJob(id);
    toast(r.enabled ? '已开启自动抓取' : '已暂停自动抓取', 'ok');
    refreshAll(false);
  } catch (e) {
    toast(e.message, 'err');
    loadJobs();
  }
}

async function deleteJob(id) {
  if (!(await askConfirm({ title: '确认删除这个任务？', desc: '仅删除配置，已经下载到电脑上的备份文件都会完整保留。' }))) return;
  try {
    await api.deleteJob(id);
    toast('任务已删除', 'ok');
    if (state.selectedJobId === id && state.currentView === 'job-detail') openJobsList();
    refreshAll(false);
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function quickPatchJob(id, patch) {
  try {
    await api.patchJob(id, patch);
    toast('已保存并生效', 'ok');
    refreshAll(false);
  } catch (e) {
    toast(humanizeError(e.message), 'err');
  }
}

async function testSshQuick(id, btn) {
  if (btn) btn.disabled = true;
  toast('正在测试服务器连接…');
  try {
    const r = await api.testSsh(id);
    state.inlineTest[id] = { state: 'ok', text: `连接正常 · ${r.latency_ms}ms` };
    toast(`连接正常（${r.latency_ms}ms）`, 'ok');
    loadSecurity();
  } catch (e) {
    state.inlineTest[id] = { state: 'err', text: '连接失败' };
    openReport('连接服务器失败', id, `<div class="err-human"><strong>可能原因</strong>${esc(humanizeError(e.message))}</div><div class="err-tech mono">原始错误：${esc(e.message)}</div>`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function testSshInline(id) {
  state.inlineTest[id] = { state: 'loading', text: '测连中…' };
  renderJobDetail(openJobsList);
  try {
    const r = await api.testSsh(id);
    state.inlineTest[id] = { state: 'ok', text: `连接正常 · ${r.latency_ms}ms` };
    toast(`服务器连接正常（${r.latency_ms}ms）`, 'ok');
    loadSecurity();
  } catch (e) {
    state.inlineTest[id] = { state: 'err', text: '无法连接' };
    openReport('连接服务器失败', id, `<div class="err-human"><strong>可能原因</strong>${esc(humanizeError(e.message))}</div><div class="err-tech mono">原始错误：${esc(e.message)}</div>`);
  } finally {
    renderJobDetail(openJobsList);
  }
}

async function scanRemoteFiles(id, btn) {
  if (btn) btn.disabled = true;
  toast('正在连上服务器扫描文件…');
  try {
    state.remotePreview[id] = await api.previewRemote(id);
    toast(`找到 ${state.remotePreview[id].count} 个文件`, 'ok');
  } catch (e) {
    state.remotePreview[id] = { count: 0, files: [], error: e.message };
    toast(humanizeError(e.message), 'err');
  } finally {
    if (btn) btn.disabled = false;
    renderJobDetail(openJobsList);
  }
}

async function previewRetention(id, dryRun = true) {
  try {
    const rep = await api.runRetention(id, dryRun);
    const rows = (rep.decisions || [])
      .map(
        (d) => `
        <tr>
          <td>${d.action === 'delete' ? '<span class="inline-badge err">将会清理</span>' : d.action === 'keep' ? '<span class="inline-badge ok">继续保留</span>' : statusBadge('missing')}</td>
          <td style="word-break:break-all">${esc(d.local_path)}</td>
          <td class="r">${fmtBytes(d.file_size)}</td>
          <td class="muted">${esc(d.reason)}</td>
        </tr>`,
      )
      .join('');
    const foot =
      dryRun && rep.deleted > 0
        ? `<button type="button" class="btn btn-ghost" data-action="close-modal" data-modal="report-modal">暂不清理</button><button type="button" class="btn btn-danger" data-action="exec-retention" data-id="${esc(id)}" data-count="${rep.deleted}" data-freed="${esc(fmtBytes(rep.freed_bytes))}">立即清理（释放 ${fmtBytes(rep.freed_bytes)}）</button>`
        : '<button type="button" class="btn btn-primary" data-action="close-modal" data-modal="report-modal">知道了</button>';
    openReport(
      dryRun ? '清理预演（暂未删除）' : '清理已完成',
      `共检查 ${rep.evaluated} 份 · 保留 ${rep.kept} 份 · ${dryRun ? '预计清理' : '已清理'} ${rep.deleted} 份`,
      `<div class="panel-box tbl-box"><table class="tbl"><thead><tr><th>处理方式</th><th>备份文件</th><th class="r">大小</th><th>说明</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="zero-box">当前没有需要清理的过期备份</td></tr>'}</tbody></table></div>`,
      foot,
    );
    if (!dryRun) refreshAll(false);
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function verifyBackups(id, btn) {
  if (btn) btn.disabled = true;
  toast('正在检查备份文件完整性…');
  try {
    const res = await api.verifyBackups(id);
    const rows = (res.items || [])
      .map(
        (it) =>
          `<tr><td>${statusBadge(it.status)}</td><td style="word-break:break-all">${esc(it.local_path)}</td><td><code>${it.actual_sha256 ? esc(it.actual_sha256.slice(0, 12)) + '…' : '—'}</code></td></tr>`,
      )
      .join('');
    openReport(
      '备份完整性检查结果',
      `共 ${res.total} 份 · 完整 ${res.verified_ok} 份 · 异常 ${res.failed_or_missing} 份`,
      `<div class="panel-box tbl-box"><table class="tbl"><thead><tr><th>状态</th><th>文件</th><th>校验码</th></tr></thead><tbody>${rows || '<tr><td colspan="3" class="zero-box">本机尚无备份文件</td></tr>'}</tbody></table></div>`,
    );
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function inspectRun(runId) {
  const run = state.runs.find((r) => r.id === runId) || state.allRuns.find((r) => r.id === runId);
  try {
    const files = await api.listTransfers({ runId, limit: 200 });
    const rows = files
      .map(
        (t) =>
          `<tr><td>${statusBadge(t.status)}</td><td><code>${esc(t.remote_path)}</code></td><td class="r">${fmtBytes(t.remote_size)}</td><td>${t.sha256 ? `<code class="copyable" data-action="copy-text" data-copy="${esc(t.sha256)}" data-label="已复制 SHA-256">${esc(t.sha256.slice(0, 10))}…</code>` : '—'}</td></tr>`,
      )
      .join('');
    openReport(
      '抓取详情',
      run ? `${fmtTime(run.started_at)} · 用时 ${fmtDuration(run.duration_ms)}` : '',
      `${run ? `<div class="rep-kv"><div class="rep-cell"><span>本次结果</span><strong>${statusBadge(run.status)}</strong></div><div class="rep-cell"><span>下载大小 / 清理</span><strong class="num">${fmtBytes(run.bytes_downloaded)} · 删 ${run.retention_deleted} 份</strong></div></div>${run.error_message ? `<div class="err-human"><strong>失败原因</strong>${esc(humanizeError(run.error_message))}<div class="err-tech mono">${esc(run.error_message)}</div></div>` : ''}` : ''}<div class="panel-box tbl-box"><table class="tbl"><thead><tr><th>状态</th><th>服务器文件</th><th class="r">大小</th><th>校验码</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="zero-box">无文件记录</td></tr>'}</tbody></table></div>`,
    );
  } catch (e) {
    toast(e.message, 'err');
  }
}

function openWebhookModal(existingName = null) {
  const f = document.getElementById('webhook-form');
  f.reset();
  f.name.readOnly = false;
  state.editingWebhookName = existingName || null;
  const reqStar = document.getElementById('wh-url-req');
  const urlHint = document.getElementById('wh-url-hint');
  if (existingName) {
    const cur = state.webhooks.find((x) => x.name === existingName);
    if (cur) {
      document.getElementById('webhook-modal-title').textContent = `编辑通知 · ${cur.name}`;
      f.name.value = cur.name;
      f.name.readOnly = true;
      f.kind.value = cur.kind;
      f.url.value = '';
      f.url.required = false;
      reqStar.classList.add('hidden');
      urlHint.classList.remove('hidden');
      f.secret_ref.value = cur.secret_ref || '';
      f.timeout_secs.value = cur.timeout_secs || 15;
      f.on_failure.checked = !!cur.on_failure;
      f.on_recovery.checked = !!cur.on_recovery;
      f.on_success.checked = !!cur.on_success;
      f.enabled.checked = !!cur.enabled;
    }
  } else {
    document.getElementById('webhook-modal-title').textContent = '添加通知机器人';
    f.url.required = true;
    reqStar.classList.remove('hidden');
    urlHint.classList.add('hidden');
  }
  openModal('webhook-modal');
}

/* =========================================================================
 * COMMAND PATTERN — Centralized Declarative Event Delegation
 * ========================================================================= */
const ACTIONS = {
  'open-jobs-list': () => openJobsList(),
  'open-servers': () => openServersView(),
  'open-files': () => openFilesView(),
  'switch-view': (el) => switchView(el.dataset.view),
  'set-template-cat': (el) => {
    state.templateCategory = el.dataset.cat || 'all';
    renderJobsSurface();
  },
  // Server Ops actions
  'open-server-modal': (el) => {
    loadLocalSshKeys();
    openServerModal(el.dataset.id || null, false);
  },
  'srv-promote': (el) => {
    loadLocalSshKeys();
    openServerModal(el.dataset.id, true);
  },
  'srv-select': (el) => selectServer(el.dataset.id, true),
  'srv-refresh-metrics': (el) => loadServerMetrics(el.dataset.id),
  'srv-test': (el) => testServerConn(el.dataset.id, el),
  'srv-test-draft': (el) => testServerDraftSsh(el, loadSecurity),
  'srv-delete': (el) => deleteManagedServer(el.dataset.id, () => refreshAll(false)),
  'srv-diagnose': (el) => runServerDiag(el.dataset.id, el.dataset.diag),
  'srv-run-custom-cmd': (el) => {
    const cmd = document.getElementById('srv-custom-cmd')?.value?.trim() || '';
    if (!cmd) { toast('请先输入要执行的命令', 'err'); return; }
    runServerDiag(el.dataset.id, 'custom', { customCmd: cmd });
  },
  'srv-open-files': (el) => openFilesView(el.dataset.id, el.dataset.path || ''),
  'srv-new-job': (el) => openJobEditorFromServer(el.dataset.id),
  'srv-select-key': (el) => selectServerDetectedKey(el.dataset.path),
  'srv-pick-key': async () => {
    try {
      const r = await api.pickLocalPath('file', '选择 SSH 私钥文件');
      if (!r.cancelled && r.path) selectServerDetectedKey(r.path);
    } catch { toast('无法打开文件选择器，可直接粘贴路径', 'err'); }
  },
  'job-open-server': (el) => openServersView(findServerIdForJob(el.dataset.id)),
  'job-open-files': (el) => openFilesView(findServerIdForJob(el.dataset.id), el.dataset.path || ''),
  // Visual Remote File Manager actions
  'fm-cd': (el) => loadFilesDirectory(el.dataset.path),
  'fm-up': () => filesGoUp(),
  'fm-go': () => loadFilesDirectory(document.getElementById('files-path-input')?.value || '/'),
  'fm-refresh': () => loadFilesDirectory(),
  'fm-mkdir': () => openMkdirModal(),
  'fm-new-file': () => openNewFileModal(),
  'fm-upload-trigger': () => document.getElementById('files-upload-input')?.click(),
  'fm-edit': (el) => openFileEditor(el.dataset.path, false),
  'fe-save': () => saveFileEditor(false),
  'fe-save-run': () => saveFileEditor(true),
  'fm-rename': (el) => openRenameModal(el.dataset.path, el.dataset.name),
  'fm-chmod': (el) => openChmodModal(el.dataset.path, el.dataset.mode),
  'fm-chmod-preset': (el) => setChmodPreset(el.dataset.mode),
  'fm-download': (el) => downloadRemoteFileAction(el.dataset.path),
  'fm-delete': (el) => deleteRemoteFileAction(el.dataset.path, el.dataset.dir === '1', el.dataset.name),
  'fm-run-script': (el) => runRemoteScriptAction(el.dataset.path, el.dataset.name, false),
  'fm-create-job': () => {
    const srv = getActiveFilesServer();
    if (!srv) { toast('请先选择一台服务器', 'err'); return; }
    openJobEditorFromServer(srv.id, state.filesPath || '/');
  },
  'fm-open-server-ops': () => {
    const srv = getActiveFilesServer();
    if (srv) openServersView(srv.id);
    else openServersView();
  },
  'toggle-sidebar': () => {
    const rail = document.getElementById('nav-rail');
    const isCompact = rail.classList.toggle('compact');
    localStorage.setItem('mavltbackup_sidebar_compact', isCompact ? '1' : '0');
  },
  'toggle-mobile-nav': () => {
    const rail = document.getElementById('nav-rail');
    setMobileNavOpen(!rail.classList.contains('open'));
  },
  'close-mobile-nav': () => setMobileNavOpen(false),
  'open-auth-modal': () => promptAuthIfNeeded(),
  'clear-auth-token': () => {
    setAuthToken('');
    toast('已清除本地访问令牌');
    closeModal('auth-modal');
  },
  'set-theme': (el) => setTheme(el.dataset.theme),
  'copy-config-path': () => state.overview?.config_path && copyText(state.overview.config_path, '已复制配置文件路径'),
  'copy-text': (el) => copyText(el.dataset.copy, el.dataset.label || '已复制'),
  'refresh': () => refreshAll(true),
  'run-all': () => runAllEnabled(),
  'open-cmd': () => openCmdPalette(),
  'open-secret-modal': () => { document.getElementById('secret-form').reset(); openModal('secret-modal'); },
  'open-webhook-modal': (el) => openWebhookModal(el.dataset.name || null),
  'close-modal': (el) => closeModal(el.dataset.modal),
  'close-top-modal': () => closeTopModal(),
  'confirm-yes': () => resolveConfirm(true),
  'confirm-no': () => resolveConfirm(false),
  'start-tour': () => { closePopovers(); startTour(); },
  'close-tour': () => closeTour(),
  'step-tour': (el) => stepTour(el.dataset.delta),
  'dismiss-guide': () => { localStorage.setItem('mavltbackup_guide_dismissed', '1'); renderJobsSurface(); },
  'toggle-pop': (el, ev) => { ev.stopPropagation(); togglePopById(el.dataset.pop); },
  'set-jobs-tab': (el) => { closePopovers(); setJobsPageTab(el.dataset.jtab); },
  'set-job-sort': (el) => {
    closePopovers();
    state.jobSort = el.dataset.sort;
    document.getElementById('sort-label').textContent = { name: '按名称', status: '按状态', backups: '按份数' }[state.jobSort] || '排序';
    renderJobsSurface();
  },
  'toggle-jobs-layout': () => {
    state.jobsLayout = state.jobsLayout === 'cards' ? 'list' : 'cards';
    localStorage.setItem('mavltbackup_jobs_layout', state.jobsLayout);
    renderJobsSurface();
  },
  'open-editor': (el) => { closePopovers(); openJobEditor(el.dataset.id || null, el.dataset.template || null); },
  'exit-editor': () => exitJobEditor(),
  'submit-job-btn': () => document.getElementById('job-form').requestSubmit(),
  'open-detail': (el) => openJobDetail(el.dataset.id),
  'set-detail-tab': (el) => {
    state.detailSubTab = el.dataset.tab;
    renderJobDetail(openJobsList);
    if (state.detailSubTab === 'backups' && state.selectedJobId) loadJobBackups(state.selectedJobId);
  },
  'run-job': (el, ev) => { ev.stopPropagation(); triggerRun(el.dataset.id); },
  'toggle-job': (el) => { closePopovers(); toggleJob(el.dataset.id); },
  'duplicate-job': (el) => { closePopovers(); duplicateJob(el.dataset.id); },
  'delete-job': (el) => { closePopovers(); deleteJob(el.dataset.id); },
  'open-dir': (el) => { closePopovers(); api.openJobDir(el.dataset.id).catch((e) => toast('无法打开文件夹：' + e.message, 'err')); },
  'reveal-file': (el) => api.openJobDir(el.dataset.id, el.dataset.path).catch((e) => toast('定位失败：' + e.message, 'err')),
  'test-ssh-quick': (el, ev) => { ev.stopPropagation(); testSshQuick(el.dataset.id, el); },
  'test-ssh-inline': (el) => testSshInline(el.dataset.id),
  'test-draft-ssh': (el) => testDraftSsh(el, loadSecurity),
  'preview-draft-remote': (el) => previewDraftRemote(el),
  'scan-remote': (el) => scanRemoteFiles(el.dataset.id, el),
  'scan-remote-from-config': (el) => { state.detailSubTab = 'remote'; renderJobDetail(openJobsList); scanRemoteFiles(el.dataset.id); },
  'preview-retention': (el) => { closePopovers(); previewRetention(el.dataset.id, true); },
  'exec-retention': async (el) => {
    if (await askConfirm({ title: `确认清理 ${el.dataset.count} 份过期备份？`, desc: `永久删除超期旧文件，释放约 ${el.dataset.freed} 空间。`, okText: '确认清理' })) {
      await previewRetention(el.dataset.id, false);
    }
  },
  'verify-backups': (el) => { closePopovers(); verifyBackups(el.dataset.id, el); },
  'patch-keep-days': (el) => quickPatchJob(el.dataset.id, { keep_days: Number(el.dataset.days), retention_enabled: true }),
  'patch-keep-off': (el) => quickPatchJob(el.dataset.id, { retention_enabled: false }),
  'patch-sched': (el) => quickPatchJob(el.dataset.id, el.dataset.cron ? { cron: el.dataset.cron } : { every: el.dataset.every }),
  'set-retention-days': (el) => setRetentionDays(el.dataset.days),
  'set-retention-off': () => setRetentionOff(),
  'set-sched-preset': (el) => setSchedulePreset(el.dataset.preset),
  'apply-editor-preset': (el) => applyEditorPreset(el.dataset.template, true),
  'reuse-server': (el) => reuseServerFromJob(el.dataset.id, el.dataset.kind || 'job'),
  'browse-remote-draft': (el) => openRemoteBrowser(el.dataset.field || 'remote_path'),
  'rb-enter': (el) => navigateRemoteBrowser(el.dataset.path),
  'rb-up': () => browseRemoteUp(),
  'rb-go': () => navigateRemoteBrowser(document.getElementById('rb-path-input')?.value || '/'),
  'rb-choose-current': () => chooseRemoteBrowserCurrent(),
  'test-desktop-notify': async (el) => {
    el.disabled = true;
    try {
      await api.testDesktopNotify();
      if (localStorage.getItem('mavltbackup_browser_notify') === '1' && 'Notification' in window && Notification.permission === 'granted') {
        new Notification('MavltBackup 浏览器通知测试', { body: '备份完成时，您将在这里收到即时推送。' });
      }
      toast('已发送测试通知，请查看系统右上角横幅', 'ok');
    } catch (e) {
      toast('测试通知发送失败：' + e.message, 'err');
    } finally {
      el.disabled = false;
    }
  },
  'pick-path': (el) => pickPathInto(el.dataset.field, el.dataset.kind, el.dataset.prompt),
  'select-ssh-key': (el) => selectDetectedKey(el.dataset.path),
  'inspect-run': (el) => inspectRun(el.dataset.runId),
  'delete-secret': async (el) => {
    if (await askConfirm({ title: `删除密码「${el.dataset.name}」？`, desc: '引用该密码的任务需重新填写密码。' })) {
      api.deleteSecret(el.dataset.name).then(() => { toast('已删除', 'ok'); loadSecurity(); }).catch((e) => toast(e.message, 'err'));
    }
  },
  'remove-host-key': async (el) => {
    if (await askConfirm({ title: `移除指纹 ${el.dataset.host}:${el.dataset.port}？`, desc: '移除后下次连接会重新校验。', okText: '移除' })) {
      api.deleteHostKey(el.dataset.host, Number(el.dataset.port)).then(() => { toast('已移除', 'ok'); loadSecurity(); }).catch((e) => toast(e.message, 'err'));
    }
  },
  'test-webhook': async (el) => {
    el.disabled = true;
    try { await api.testWebhook(el.dataset.name); toast(`测试消息已发往「${el.dataset.name}」`, 'ok'); }
    catch (e) { toast('发送失败：' + e.message, 'err'); }
    finally { el.disabled = false; }
  },
  'delete-webhook': async (el) => {
    if (await askConfirm({ title: `删除通知「${el.dataset.name}」？`, desc: '移除后该群不再接收备份提醒。' })) {
      api.deleteWebhook(el.dataset.name).then(() => { toast('已删除', 'ok'); refreshAll(false); }).catch((e) => toast(e.message, 'err'));
    }
  },
  'set-log-filter': (el) => {
    state.logFilter = el.dataset.val;
    document.querySelectorAll('#log-level-filter .sr-b').forEach((b) => b.classList.toggle('active', b.dataset.val === state.logFilter));
    renderLiveLogs();
  },
  'clear-logs': () => { state.liveLogs = []; renderLiveLogs(); },
  'copy-all-logs': () => {
    if (!state.liveLogs.length) return;
    copyText(state.liveLogs.map((ev) => `[${ev.timestamp}] [${(ev.level || 'info').toUpperCase()}] ${ev.job_id ? `[${ev.job_id}] ` : ''}${ev.message}`).join('\n'), '已复制全部日志');
  },
};

function bindGlobalDelegation() {
  document.addEventListener('click', (ev) => {
    const el = ev.target.closest('[data-action]');
    if (el && ACTIONS[el.dataset.action]) {
      ACTIONS[el.dataset.action](el, ev);
      return;
    }
    if (!ev.target.closest('.split-cta') && !ev.target.closest('.tool-pop-wrap') && !ev.target.closest('.jc-tools') && !ev.target.closest('.more-wrap')) {
      closePopovers();
    }
  });

  document.addEventListener('change', async (ev) => {
    const ch = ev.target.dataset.change;
    if (ch === 'toggle-job') {
      toggleJob(ev.target.dataset.id);
    } else if (ch === 'toggle-desktop-notify') {
      try {
        const res = await api.updateNotifySettings({
          desktop_notifications: !!document.getElementById('opt-desktop-notify')?.checked,
          desktop_notify_on_success: !!document.getElementById('opt-desktop-success')?.checked,
          desktop_notify_on_failure: !!document.getElementById('opt-desktop-failure')?.checked,
        });
        state.notifySettings = res;
        renderNotifySettings();
        toast(res.desktop_notifications ? '已开启系统桌面完成通知' : '已保存通知设置', 'ok');
      } catch (e) {
        toast('保存通知设置失败：' + e.message, 'err');
        renderNotifySettings();
      }
    } else if (ch === 'toggle-browser-notify') {
      const wantOn = !!ev.target.checked;
      if (wantOn) {
        if (!('Notification' in window)) {
          ev.target.checked = false;
          toast('当前浏览器不支持桌面推送通知', 'err');
          return;
        }
        const perm = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
        if (perm !== 'granted') {
          ev.target.checked = false;
          localStorage.setItem('mavltbackup_browser_notify', '0');
          toast('浏览器未授予通知权限，请在地址栏左侧允许通知', 'err');
          return;
        }
        localStorage.setItem('mavltbackup_browser_notify', '1');
        toast('已开启浏览器桌面完成推送', 'ok');
      } else {
        localStorage.setItem('mavltbackup_browser_notify', '0');
        toast('已关闭浏览器桌面推送');
      }
      renderNotifySettings();
    }
  });

  document.getElementById('job-search')?.addEventListener('input', renderJobsSurface);
  document.getElementById('srv-search')?.addEventListener('input', renderServersView);
  document.addEventListener('input', (ev) => {
    if (ev.target?.id === 'tpl-search-input') {
      state.templateSearch = ev.target.value;
      const pos = ev.target.selectionStart;
      renderJobsSurface();
      const el = document.getElementById('tpl-search-input');
      if (el) { el.focus(); el.setSelectionRange(pos, pos); }
    }
  });
  document.addEventListener('keydown', (ev) => {
    if (ev.target?.id === 'srv-custom-cmd' && ev.key === 'Enter') {
      ev.preventDefault();
      const cur = getSelectedServer();
      const cmd = ev.target.value.trim();
      if (cur && cmd) runServerDiag(cur.id, 'custom', { customCmd: cmd });
    }
  });
  document.getElementById('cmd-input')?.addEventListener('input', renderCmdList);
  document.getElementById('runs-job-filter')?.addEventListener('change', loadRuns);
  document.getElementById('runs-status-filter')?.addEventListener('change', renderRunsTable);
  document.getElementById('transfers-job-filter')?.addEventListener('change', loadTransfers);
  document.getElementById('transfers-status-filter')?.addEventListener('change', renderTransfersTable);
  document.getElementById('transfers-search')?.addEventListener('input', renderTransfersTable);
  document.getElementById('log-search')?.addEventListener('input', renderLiveLogs);

  document.getElementById('auth-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const tok = f.token.value.trim();
    if (!tok) { toast('请输入访问令牌', 'err'); return; }
    setAuthToken(tok);
    try {
      await api.getOverview();
      closeModal('auth-modal');
      toast('身份验证通过', 'ok');
      await refreshAll(false);
      connectSSE();
    } catch (e) {
      setAuthToken('');
      toast(e.status === 401 ? '访问令牌无效，请检查后重试' : e.message, 'err');
    }
  });

  document.getElementById('secret-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    try {
      const res = await api.saveSecret({ name: f.name.value.trim(), value: f.value.value, prefer_vault: f.prefer_vault.checked });
      closeModal('secret-modal');
      copyText(res.reference, `密码已加密保存，引用名 ${res.reference} 已复制`);
      loadSecurity();
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('trust-host-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const btn = document.getElementById('probe-submit-btn');
    btn.disabled = true;
    try {
      const info = await api.trustHostKey(f.host.value.trim(), Number(f.port.value) || 22);
      f.reset();
      f.port.value = 22;
      toast(`已识别并信任 ${info.host}:${info.port}`, 'ok');
      loadSecurity();
    } catch (e) { toast(humanizeError(e.message), 'err'); }
    finally { btn.disabled = false; }
  });

  document.getElementById('webhook-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    if (!state.editingWebhookName && !f.url.value.trim()) { toast('请填写 Webhook 地址', 'err'); return; }
    try {
      await api.saveWebhook({
        name: f.name.value.trim(),
        enabled: f.enabled.checked,
        kind: f.kind.value,
        url: f.url.value.trim(),
        secret_ref: f.secret_ref.value.trim() || null,
        on_failure: f.on_failure.checked,
        on_recovery: f.on_recovery.checked,
        on_success: f.on_success.checked,
        on_retention_error: true,
        timeout_secs: Number(f.timeout_secs.value) || 15,
        custom_headers: {},
      });
      closeModal('webhook-modal');
      toast(`已保存「${f.name.value.trim()}」`, 'ok');
      refreshAll(false);
    } catch (e) { toast(e.message, 'err'); }
  });

  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (isModalOpen('cmd-modal')) closeModal('cmd-modal');
      else openCmdPalette();
      return;
    }
    if (isModalOpen('cmd-modal') && handleCmdKeydown(e)) return;
    if (e.key === 'Escape') {
      if (isDropdownOpen()) { closeActiveDropdown(); return; }
      if (hasOpenModal()) { closeTopModal(); return; }
      closePopovers();
      return;
    }
    const tag = (document.activeElement?.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || e.metaKey || e.ctrlKey || e.altKey || hasOpenModal()) return;
    if (e.key === 'n' || e.key === 'N') openJobEditor();
    else if (e.key === 'r' || e.key === 'R') refreshAll(true);
  });
}

let sseAbort = null;
let sseTimer = null;

function patchLiveProgressDOM(jobId, prog) {
  let patchedAny = false;
  const escId = CSS.escape(jobId);
  const cardEl = document.querySelector(`[data-progress-card="${escId}"]`);
  if (cardEl) {
    cardEl.innerHTML = renderProgressInner(prog);
    patchedAny = true;
  }
  const detailEl = document.querySelector(`[data-progress-detail="${escId}"]`);
  if (detailEl) {
    detailEl.innerHTML = renderProgressInner(prog);
    patchedAny = true;
  }
  renderTopbarProgress();
  if (!patchedAny) {
    if (state.currentView === 'jobs') renderJobsSurface();
    if (state.currentView === 'job-detail' && state.selectedJobId === jobId) renderJobDetail(openJobsList);
  }
}

function sendBrowserCompletionNotify(summary) {
  if (localStorage.getItem('mavltbackup_browser_notify') !== '1') return;
  if (!('Notification' in window) || Notification.permission !== 'granted') return;
  const ns = state.notifySettings || {};
  const ok = summary.status === 'success';
  if (ok && ns.desktop_notify_on_success === false) return;
  if (!ok && ns.desktop_notify_on_failure === false) return;
  const title = ok
    ? `备份完成 · ${summary.job_name || summary.job_id}`
    : `备份异常 · ${summary.job_name || summary.job_id}`;
  const body = ok
    ? `新增 ${summary.files_downloaded} 份（${fmtBytes(summary.bytes_downloaded)}），跳过 ${summary.files_skipped} 份，耗时 ${fmtDuration(summary.duration_ms)}`
    : summary.error_message
      ? humanizeError(summary.error_message)
      : `失败 ${summary.files_failed} 份`;
  try {
    const n = new Notification(title, { body, tag: `mavltbackup-${summary.run_id}` });
    n.onclick = () => {
      window.focus();
      if (summary.run_id) inspectRun(summary.run_id);
      n.close();
    };
  } catch {}
}

function handleLiveEvent(ev) {
  if (ev.kind === 'run_progress' && ev.job_id && ev.progress) {
    state.liveProgress[ev.job_id] = ev.progress;
    patchLiveProgressDOM(ev.job_id, ev.progress);
    return;
  }

  state.liveLogs.push(ev);
  if (state.liveLogs.length > 400) state.liveLogs.shift();
  renderLiveLogs();

  if (ev.kind === 'run_finished' && ev.job_id) {
    delete state.liveProgress[ev.job_id];
    renderTopbarProgress();
    if (ev.summary) {
      showCompletionToast(ev.summary, (rid) => inspectRun(rid));
      sendBrowserCompletionNotify(ev.summary);
    }
    refreshAll(false);
    return;
  }

  if (['run_started', 'retention_pruned', 'config_updated', 'host_key_pinned'].includes(ev.kind)) {
    refreshAll(false);
  }
}

function connectSSE(retryMs = 2000) {
  if (sseTimer) { clearTimeout(sseTimer); sseTimer = null; }
  if (sseAbort) { sseAbort.abort(); sseAbort = null; }

  const dot = document.getElementById('sse-dot');
  const txt = document.getElementById('sb-daemon-text');
  const controller = new AbortController();
  sseAbort = controller;

  const headers = { Accept: 'text/event-stream' };
  const token = getAuthToken();
  if (token) headers['Authorization'] = `Bearer ${token}`;

  (async () => {
    try {
      const resp = await fetch('/api/events', {
        headers,
        credentials: 'same-origin',
        signal: controller.signal,
      });
      if (resp.status === 401) {
        dot.classList.remove('ok');
        txt.textContent = '需要令牌验证';
        promptAuthIfNeeded();
        return;
      }
      if (!resp.ok || !resp.body) throw new Error(`HTTP ${resp.status}`);

      dot.classList.add('ok');
      txt.textContent = '后台自动运行中';

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const frames = buf.split(/\r?\n\r?\n/);
        buf = frames.pop() || '';
        for (const frame of frames) {
          const dataLines = [];
          for (const line of frame.split(/\r?\n/)) {
            if (line.startsWith('data:')) dataLines.push(line.slice(5).trimStart());
          }
          if (!dataLines.length) continue;
          try {
            handleLiveEvent(JSON.parse(dataLines.join('\n')));
          } catch {}
        }
      }
      throw new Error('stream closed');
    } catch (e) {
      if (controller.signal.aborted) return;
      dot.classList.remove('ok');
      txt.textContent = '服务重连中…';
      const nextDelay = Math.min(retryMs * 1.5, 10000);
      sseTimer = setTimeout(() => connectSSE(nextDelay), retryMs);
    }
  })();
}

/* Bootstrap */
setCommandProvider((q) => {
  const entries = [
    ...state.jobs.map((x) => ({
      label: x.config.name,
      sub: `${x.config.ssh.host} · ${humanSchedule(x.config.schedule)}`,
      run: () => { closeModal('cmd-modal'); openJobDetail(x.config.id); },
    })),
    ...state.servers.map((s) => ({
      label: `运维 · ${s.name}`,
      sub: `${s.ssh.username}@${s.ssh.host}:${s.ssh.port}`,
      run: () => { closeModal('cmd-modal'); openServersView(s.id); },
    })),
    { label: '新建备份任务', sub: '快捷键 N', run: () => { closeModal('cmd-modal'); openJobEditor(); } },
    { label: '添加托管服务器', sub: '服务器运维', run: () => { closeModal('cmd-modal'); openServersView(); openServerModal(); } },
    { label: '打开可视化文件管理', sub: 'SFTP 浏览与在线编辑', run: () => { closeModal('cmd-modal'); openFilesView(); } },
    { label: `浏览 ${TEMPLATES.length} 套常用备份模板`, sub: '零门槛配置', run: () => { closeModal('cmd-modal'); openJobsList(); setJobsPageTab('templates'); } },
    { label: '查看 30 秒新手图解引导', sub: '帮助', run: () => { closeModal('cmd-modal'); startTour(); } },
    { label: '立即抓取全部已开启的任务', sub: '批量执行', run: () => { closeModal('cmd-modal'); runAllEnabled(); } },
    { label: '保存新的服务器密码', sub: '加密存放', run: () => { closeModal('cmd-modal'); document.getElementById('secret-form').reset(); openModal('secret-modal'); } },
    ...Object.entries(VIEW_TITLES).map(([k, v]) => ({
      label: `前往「${v}」`,
      sub: '页面',
      run: () => {
        closeModal('cmd-modal');
        if (k === 'jobs') openJobsList();
        else if (k === 'servers') openServersView();
        else if (k === 'files') openFilesView();
        else switchView(k);
      },
    })),
  ];
  return (q ? entries.filter((e) => `${e.label} ${e.sub}`.toLowerCase().includes(q)) : entries).slice(0, 10);
});

initDropdownListeners();
initEditorControls(async (savedId) => {
  setJobsPageTab('all');
  await refreshAll(false);
  openJobDetail(savedId);
});
initServerModalControls(async (savedServerId) => {
  await refreshAll(false);
  selectServer(savedServerId, true);
});
initFilesViewListeners();
bindGlobalDelegation();
if (localStorage.getItem('mavltbackup_sidebar_compact') === '1') {
  document.getElementById('nav-rail')?.classList.add('compact');
}
setTheme(localStorage.getItem('mavltbackup_theme_v8') || 'light');
syncAllCustomSelects();
openJobsList();
refreshAll(false);
connectSSE();
setInterval(() => {
  if (!isModalOpen('auth-modal')) refreshAll(false);
}, 15000);
