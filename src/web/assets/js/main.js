import {
  api,
  clearPageSession,
  getPageId,
  getSessionGen,
  getSessionHeaders,
  hasActiveSession,
  setAuthHandlers,
  setPageSession,
} from './api.js';
import { state, wipeSensitiveState } from './store.js';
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
  addExcludeSubdirsFromInput,
  applyEditorPreset,
  applySshToJobForm,
  browseRemoteUp,
  chooseRemoteBrowserCurrent,
  clearExcludeSubdirs,
  editPickedSsh,
  fillJobField,
  initEditorControls,
  loadLocalSshKeys,
  navigateRemoteBrowser,
  openRemoteBrowser,
  pickPathInto,
  populateJobEditor,
  previewDraftRemote,
  removeExcludeSubdir,
  reuseServerFromJob,
  scanRemoteExcludeSubdirs,
  selectDetectedKey,
  setJobAuthMethod,
  setJobSourceMode,
  setRetentionDays,
  setRetentionOff,
  setSchedulePreset,
  testDraftSsh,
  toggleExcludeSubdir,
} from './views/editor.js';
import {
  deleteManagedServer,
  downloadActiveServerLog,
  fetchActiveServerLog,
  fillServerField,
  getSelectedServer,
  initServerModalControls,
  loadServerMetrics,
  openDockerContainerLogs,
  openServerLogsForPath,
  openServerModal,
  pickServerLogSource,
  rediscoverServerLogSources,
  renderServersView,
  runServerDiag,
  selectServer,
  selectServerDetectedKey,
  setServerAuthMethod,
  setServerAutoRefresh,
  setServerLogFollow,
  setServerLogOption,
  setServerSubTab,
  stopServerLogFollow,
  testServerConn,
  testServerDraftSsh,
  togglePinServerLogPath,
} from './views/servers.js';
import {
  batchDeleteSelectedAction,
  cancelActiveUpload,
  clearFileSelection,
  clipboardCopySelected,
  clipboardCutSelected,
  clipboardPasteHere,
  closeContextMenu,
  closeFileEditorSafely,
  closeImagePreview,
  deleteRemoteFileAction,
  downloadPreviewImage,
  downloadRemoteFileAction,
  downloadSelectedAction,
  editorFindNext,
  editorFormatJson,
  editorInsertTemplate,
  editorReplaceAll,
  enterAddressEditMode,
  exitRemoteFind,
  extractArchiveAction,
  filesGoBack,
  filesGoForward,
  filesGoUp,
  getActiveFilesServer,
  handleFilesKeydown,
  initFilesViewListeners,
  loadFilesDirectory,
  loadMoreFiles,
  openArchiveModal,
  openBatchChmodModal,
  openChmodModal,
  openFileEditor,
  openFilesForServer,
  openImagePreview,
  openMkdirModal,
  openNewFileModal,
  openPropertiesModal,
  openRenameModal,
  openTailViewer,
  refreshTailViewer,
  renderFilesView,
  runRemoteFind,
  runRemoteGrep,
  runRemoteScriptAction,
  saveFileEditor,
  setChmodPreset,
  setFilesSort,
  setFilesViewMode,
  setRemoteDeleteMasterSwitch,
  showContextMenuAt,
  stopTailAutoFollow,
  syncDeleteLockUI,
  syncFilesServerSelect,
  toggleEditorFindBar,
  toggleEntryCheckbox,
  togglePinPath,
  toggleRemoteDeleteLock,
  toggleSelectAllVisible,
  toggleTreeNode,
} from './views/files.js';
import {
  renderAuditLogs,
  renderLiveLogs,
  renderNotifySettings,
  renderOverviewChrome,
  renderOverviewQuickJobs,
  renderOverviewRunsAndChart,
  renderRunsTable,
  renderSecurity,
  renderSecurityCheckup,
  renderSecurityPolicyUI,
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
  if (state.currentView === 'servers' && name !== 'servers') {
    stopServerLogFollow(false);
  }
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

function openServersView(serverId = null, initialTab = null, logPath = '') {
  switchView('servers', 'servers');
  if (initialTab) {
    if (serverId) state.selectedServerId = serverId;
    if (initialTab === 'logs') openServerLogsForPath(serverId || getSelectedServer()?.id, logPath);
    else setServerSubTab(initialTab);
    return;
  }
  if (serverId) {
    selectServer(serverId, true);
  } else {
    renderServersView();
    const cur = getSelectedServer();
    if (cur && state.serverSubTab === 'monitor' && !state.serverMetrics[cur.id] && !state.serverMetricsLoading[cur.id]) {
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
  if (!job) return null;
  const exact = state.servers.find((s) =>
    s.ssh.host.toLowerCase() === job.ssh.host.toLowerCase() &&
    Number(s.ssh.port) === Number(job.ssh.port),
  );
  return exact ? exact.id : null;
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
async function loadServers(opts = {}) {
  state.servers = await api.listServers(opts);
  renderServersView();
  syncFilesServerSelect();
}

async function loadOverview(opts = {}) {
  state.overview = await api.getOverview(opts);
  if (state.overview?.active_progress) {
    state.liveProgress = Object.assign({}, state.overview.active_progress);
  }
  if (typeof state.overview?.allow_remote_delete === 'boolean') {
    state.securitySettings.allow_remote_delete = state.overview.allow_remote_delete;
    syncDeleteLockUI();
  }
  if (Array.isArray(state.overview?.compatibility_warnings)) {
    state.compatibilityWarnings = state.overview.compatibility_warnings;
  }
  renderOverviewChrome();
}

async function loadJobs(opts = {}) {
  state.jobs = await api.listJobs(opts);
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

async function loadRuns(opts = {}) {
  const jid = document.getElementById('runs-job-filter')?.value || '';
  if (jid) {
    const [all, filtered] = await Promise.all([api.listRuns('', 100, opts), api.listRuns(jid, 100, opts)]);
    state.allRuns = all;
    state.runs = filtered;
  } else {
    state.allRuns = await api.listRuns('', 100, opts);
    state.runs = state.allRuns;
  }
  renderRunsTable();
  renderOverviewRunsAndChart();
  if (state.currentView === 'job-detail' && state.selectedJobId) renderJobDetail(openJobsList);
}

async function loadTransfers(opts = {}) {
  const jid = document.getElementById('transfers-job-filter')?.value || '';
  state.transfers = await api.listTransfers({ jobId: jid, limit: 150 }, opts);
  renderTransfersTable();
}

async function loadSecurity(opts = {}) {
  const [secInfo, keys, secSettings, auditResp, checkupResp] = await Promise.all([
    api.listSecrets(opts),
    api.listHostKeys(opts),
    api.getSecuritySettings(opts).catch(() => state.securitySettings),
    api.listAuditLogs(80, opts).catch(() => ({ items: state.auditLogs, compatibility_warnings: state.compatibilityWarnings })),
    api.securityCheckup(opts).catch(() => state.securityCheckup),
  ]);
  state.securitySettings = Object.assign({}, state.securitySettings, secSettings);
  state.auditLogs = Array.isArray(auditResp?.items) ? auditResp.items : [];
  state.compatibilityWarnings = Array.isArray(auditResp?.compatibility_warnings) ? auditResp.compatibility_warnings : [];
  state.securityCheckup = checkupResp || null;
  renderSecurity(secInfo, keys);
  syncDeleteLockUI();
}

async function loadWebhooks(opts = {}) {
  const [hooks, ns] = await Promise.all([api.listWebhooks(opts), api.getNotifySettings(opts).catch(() => state.notifySettings)]);
  state.webhooks = hooks;
  state.notifySettings = ns;
  renderWebhooks();
  renderNotifySettings();
}

async function loadJobBackups(id, opts = {}) {
  try {
    state.jobBackups[id] = await api.listJobBackups(id, opts);
    renderJobDetail(openJobsList);
  } catch (e) {
    if (!e.staleSession) toast(e.message, 'err');
  }
}

/* =========================================================================
 * S1–S4 Per-Page Session Lifecycle, Zero-Flash Gate, Idle/Visibility Lock & Step-Up
 * ========================================================================= */
let isUnlocked = false;
let biometricPromptInFlight = false;
let leftDuringBiometric = false;
let loginAttemptGen = 0;
let pollTimer = null;
let idleTimer = null;
let sleepWatchTimer = null;
let lastTickMs = 0;
let pendingHostProbe = null;
let stepUpResolver = null;
let stepUpContext = null;

function setRecoveryCodeBanner(code = '') {
  const box = document.getElementById('gate-recovery-code-box');
  const val = document.getElementById('gate-recovery-code-val');
  if (!box || !val) return;
  const trimmed = String(code || '').trim();
  if (!trimmed) {
    val.textContent = '';
    box.classList.add('hidden');
    return;
  }
  val.textContent = trimmed;
  box.classList.remove('hidden');
}

function setGateNotice(msg = '', level = '') {
  const el = document.getElementById('auth-gate-notice');
  if (!el) return;
  if (!msg) {
    el.className = 'auth-banner hidden';
    el.textContent = '';
    return;
  }
  el.className = `auth-banner${level ? ` ${level}` : ''}`;
  el.textContent = msg;
}

function renderAuthGateFromMeta(meta) {
  state.authMeta = meta;
  const legacyEl = document.getElementById('auth-legacy-banner');
  if (legacyEl) legacyEl.classList.toggle('hidden', !meta?.legacy_token_migrated);

  const badge = document.getElementById('auth-gate-badge');
  const readyP = document.getElementById('gate-ready-panel');
  const uninitP = document.getElementById('gate-uninit-panel');
  const corruptP = document.getElementById('gate-corrupt-panel');
  const setupForm = document.getElementById('gate-setup-form');
  const touchWrap = document.getElementById('gate-touchid-wrap');
  const corruptMsg = document.getElementById('gate-corrupt-msg');

  readyP?.classList.add('hidden');
  uninitP?.classList.add('hidden');
  corruptP?.classList.add('hidden');

  const st = meta?.auth_state || 'uninitialized';
  if (st === 'ready') {
    if (badge) { badge.className = 'inline-badge ok'; badge.textContent = '已锁定 · 等待验证'; }
    readyP?.classList.remove('hidden');
    if (touchWrap) {
      const showTouch = Boolean(meta.touch_id_available && meta.biometric_enabled);
      touchWrap.classList.toggle('hidden', !showTouch);
    }
    setTimeout(() => document.getElementById('gate-password-input')?.focus(), 40);
  } else if (st === 'corrupted') {
    if (badge) { badge.className = 'inline-badge err'; badge.textContent = '认证资料异常'; }
    corruptP?.classList.remove('hidden');
    if (corruptMsg && meta?.notice) corruptMsg.textContent = meta.notice;
  } else {
    if (badge) { badge.className = 'inline-badge warn'; badge.textContent = '待本机初始化'; }
    uninitP?.classList.remove('hidden');
    if (setupForm) setupForm.classList.toggle('hidden', !meta?.has_pairing_code);
  }
}

async function bootAuthGate(noticeText = '', noticeLevel = '') {
  if (noticeText) setGateNotice(noticeText, noticeLevel);
  else setGateNotice('');
  try {
    const meta = await api.authStatus();
    renderAuthGateFromMeta(meta);
    if (!noticeText && meta.notice && meta.auth_state === 'ready') {
      setGateNotice(meta.notice, '');
    }
  } catch (e) {
    setGateNotice(`无法获取服务认证状态：${e.message}`, 'err');
  }
}

function resetClientIdleTimer() {
  if (!isUnlocked) return;
  if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
  const secs = Math.max(30, Number(state.sessionInfo?.idle_timeout_secs || state.authMeta?.idle_timeout_secs || 300));
  idleTimer = setTimeout(() => {
    if (isUnlocked) {
      if (biometricPromptInFlight) leftDuringBiometric = true;
      lockConsole('idle');
    }
  }, secs * 1000);
}

function startSleepWatchdog() {
  if (sleepWatchTimer) clearInterval(sleepWatchTimer);
  lastTickMs = Date.now();
  sleepWatchTimer = setInterval(() => {
    const now = Date.now();
    const drift = now - lastTickMs;
    lastTickMs = now;
    if (isUnlocked && drift > 4500) {
      if (biometricPromptInFlight) leftDuringBiometric = true;
      lockConsole('sleep');
    }
  }, 1500);
}

function wipeSensitiveDOM() {
  const clearHtmlIds = [
    'jobs-surface',
    'servers-list-panel',
    'servers-ops-stage',
    'files-main-surface',
    'files-breadcrumbs',
    'fm-sidebar',
    'live-log-box',
    'runs-tbody',
    'transfers-tbody',
    'secrets-list',
    'hostkeys-tbody',
    'sec-audit-tbody',
    'sec-checkup-box',
    'sec-compat-warnings',
    'sec-auth-summary',
    'sec-biometric-box',
    'ov-runs-tbody',
    'ov-quick-jobs',
    'ov-posture',
    'ov-pulse-chart',
    'webhooks-grid',
    'report-body',
    'fp-body',
    'rb-list',
    'hostkey-probe-confirm',
  ];
  for (const id of clearHtmlIds) {
    const el = document.getElementById(id);
    if (el) el.innerHTML = '';
  }
  const clearValIds = ['fe-textarea', 'ft-output', 'gate-password-input', 'gate-pairing-input', 'gate-new-pwd', 'gate-new-pwd2'];
  for (const id of clearValIds) {
    const el = document.getElementById(id);
    if (!el) continue;
    if ('value' in el) el.value = '';
    else el.textContent = '';
  }
  document.querySelectorAll('input[type="password"]').forEach((inp) => { inp.value = ''; });
  const img = document.getElementById('fi-img');
  if (img) { img.removeAttribute('src'); img.classList.add('hidden'); }
}

function resolveStepUpPrompt(token) {
  const res = stepUpResolver;
  stepUpResolver = null;
  stepUpContext = null;
  const f = document.getElementById('stepup-form');
  if (f) f.reset();
  closeModal('stepup-modal');
  if (res) res(token || null);
}

function promptStepUpModal(action, target, msg, changeDigest = null) {
  return new Promise((resolve) => {
    if (stepUpResolver) stepUpResolver(null);
    stepUpResolver = resolve;
    stepUpContext = { action, target, changeDigest };
    const desc = document.getElementById('stepup-action-desc');
    if (desc) desc.textContent = `${msg}（动作：${action} · 目标：${target}）`;
    const f = document.getElementById('stepup-form');
    if (f) f.reset();
    const tidBtn = document.getElementById('stepup-touchid-btn');
    if (tidBtn) {
      const showTouch = Boolean(state.authMeta?.touch_id_available && state.authMeta?.biometric_enabled);
      tidBtn.classList.toggle('hidden', !showTouch);
    }
    openModal('stepup-modal');
    setTimeout(() => f?.password?.focus(), 40);
  });
}

function lockConsole(reason = 'manual', { keepalive = false, skipServer = false } = {}) {
  const wasUnlocked = isUnlocked;
  isUnlocked = false;
  loginAttemptGen += 1;

  if (sseTimer) { clearTimeout(sseTimer); sseTimer = null; }
  if (sseAbort) { sseAbort.abort(); sseAbort = null; }
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
  if (sleepWatchTimer) { clearInterval(sleepWatchTimer); sleepWatchTimer = null; }

  try { stopServerLogFollow(false); } catch {}
  try { stopTailAutoFollow(); } catch {}
  try { cancelActiveUpload(); } catch {}
  try { closeContextMenu(); } catch {}
  try { closePopovers(); } catch {}
  try { closeActiveDropdown(); } catch {}
  if (stepUpResolver) resolveStepUpPrompt(null);
  document.querySelectorAll('.modal-wrap:not(.hidden)').forEach((m) => closeModal(m.id));

  if (!skipServer && hasActiveSession()) {
    api.authLogout({ keepalive }).catch(() => {});
  }
  clearPageSession();
  pendingHostProbe = null;

  const frame = document.getElementById('app-frame');
  if (frame) {
    frame.classList.add('hidden');
    frame.setAttribute('aria-hidden', 'true');
  }
  document.getElementById('auth-gate')?.classList.remove('hidden');

  wipeSensitiveState();
  wipeSensitiveDOM();
  if (wasUnlocked) setRecoveryCodeBanner('');

  const noticeMap = {
    manual: ['管理台已主动锁定，当前会话已撤销。', ''],
    hidden: ['页面切出或最小化后已自动锁定并清空敏感内容，返回需重新验证。', 'warn'],
    idle: ['管理台长时间无操作，已自动锁定。', 'warn'],
    sleep: ['检测到设备休眠或锁屏恢复，已自动锁定管理台。', 'warn'],
    frozen: ['检测到页面被系统冻结或挂起，恢复后请重新验证。', 'warn'],
    screen_locked: ['检测到本机系统锁屏，服务端已立即撤销会话并锁定管理台。', 'warn'],
    screen_saver: ['检测到本机启动屏保，服务端已立即撤销会话并锁定管理台。', 'warn'],
    system_sleep: ['检测到设备即将休眠，服务端已立即撤销会话并锁定管理台。', 'warn'],
    system_wake: ['检测到设备从休眠唤醒，服务端已撤销旧会话，请重新验证。', 'warn'],
    user_switched: ['检测到系统切换用户，服务端已立即撤销会话并锁定管理台。', 'warn'],
    display_sleep: ['检测到显示器息屏，服务端已立即撤销会话并锁定管理台。', 'warn'],
    auth_unavailable: ['管理员认证资料发生变更或不可用，管理台已安全锁定。', 'err'],
    daemon_shutdown: ['本地服务正在停止或重启，会话已撤销。', 'warn'],
    admin_recovery: ['管理密码已通过恢复流程重置，全部旧会话已撤销，请使用新密码登录。', 'warn'],
    left_during_prompt: ['验证弹窗期间检测到页面离开或切换，已取消本次解锁，请重新验证。', 'warn'],
    bfcache: ['浏览器从缓存恢复页面，请重新验证身份。', 'warn'],
    expired: ['登录会话已过期或被撤销，请重新验证。', 'warn'],
    password_changed: ['管理密码已更新，全部会话已撤销，请使用新密码重新登录。', ''],
    biometric_revoked: ['Touch ID 绑定已撤销，全部会话已注销，请重新登录。', ''],
  };
  if (reason !== 'pagehide') {
    const [text, lvl] = noticeMap[reason] || (wasUnlocked ? ['管理台已锁定，请重新验证。', ''] : ['', '']);
    bootAuthGate(text, lvl);
  }
}

async function revokeLateLoginToken(token, reasonMsg) {
  if (token) {
    setPageSession(token);
    await api.authLogout({ keepalive: true }).catch(() => {});
  }
  clearPageSession();
  const frame = document.getElementById('app-frame');
  if (frame) {
    frame.classList.add('hidden');
    frame.setAttribute('aria-hidden', 'true');
  }
  document.getElementById('auth-gate')?.classList.remove('hidden');
  setGateNotice(reasonMsg || '验证期间页面曾离开或隐藏，已撤销本次会话并保持锁定，请重新验证。', 'warn');
}

async function unlockConsole(loginResp, expectedAttempt = null) {
  if (document.hidden || (expectedAttempt !== null && expectedAttempt !== loginAttemptGen)) {
    await revokeLateLoginToken(loginResp?.session_token, '检测到验证完成前页面已离开或切换，已撤销迟到的登录凭证并保持锁定。');
    return false;
  }
  setRecoveryCodeBanner('');
  setPageSession(loginResp.session_token);
  state.sessionInfo = {
    session_id: loginResp.session_id,
    auth_method: loginResp.auth_method,
    idle_timeout_secs: loginResp.idle_timeout_secs,
    expires_at: loginResp.expires_at,
  };
  isUnlocked = true;

  const pwdInput = document.getElementById('gate-password-input');
  if (pwdInput) pwdInput.value = '';
  document.getElementById('auth-gate')?.classList.add('hidden');
  const frame = document.getElementById('app-frame');
  if (frame) {
    frame.classList.remove('hidden');
    frame.setAttribute('aria-hidden', 'false');
  }

  resetClientIdleTimer();
  startSleepWatchdog();
  openJobsList();
  await refreshAll(false);
  connectSSE();

  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(() => {
    if (isUnlocked && !document.hidden) {
      refreshAll(false, { background: true });
    }
  }, 15000);
}

async function refreshAll(notify = false, opts = {}) {
  if (!isUnlocked || !hasActiveSession()) return;
  const btn = document.getElementById('btn-refresh');
  if (notify && btn) btn.classList.add('spinning');
  try {
    await Promise.all([
      loadOverview(opts),
      loadJobs(opts),
      loadServers(opts),
      loadRuns(opts),
      loadTransfers(opts),
      loadSecurity(opts),
      loadWebhooks(opts),
    ]);
    if (state.currentView === 'job-detail' && state.selectedJobId && state.detailSubTab === 'backups') {
      await loadJobBackups(state.selectedJobId, opts);
    }
    if (notify) toast('已刷新最新状态', 'ok');
  } catch (e) {
    if (e.staleSession || e.status === 401) return;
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
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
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
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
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
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  toast('正在连上服务器扫描文件…');
  try {
    state.remotePreview[id] = await api.previewRemote(id);
    toast(`找到 ${state.remotePreview[id].count} 个文件`, 'ok');
  } catch (e) {
    state.remotePreview[id] = { count: 0, files: [], error: e.message };
    toast(humanizeError(e.message), 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
    renderJobDetail(openJobsList);
  }
}

async function previewRetention(id, dryRun = true, expectedDigest = null, allowAnomaly = false) {
  try {
    const rep = await api.runRetention(id, dryRun, expectedDigest, allowAnomaly);
    const rows = (rep.decisions || [])
      .map(
        (d) => `
        <tr>
          <td>${d.action === 'delete' ? '<span class="inline-badge err">将会清理</span>' : d.action === 'keep' ? '<span class="inline-badge ok">继续保留</span>' : statusBadge('missing')}</td>
          <td style="word-break:break-all">${esc(d.local_path)}</td>
          <td class="r">${fmtBytes(d.file_size)}</td>
          <td class="muted">${esc(d.reason)}${d.last_verified_at ? ` · 上次校验 ${esc(fmtTime(d.last_verified_at))}` : ''}</td>
        </tr>`,
      )
      .join('');
    const foot =
      dryRun && rep.deleted > 0
        ? `<button type="button" class="btn btn-ghost" data-action="close-modal" data-modal="report-modal">暂不清理</button><button type="button" class="btn btn-danger" data-action="exec-retention" data-id="${esc(id)}" data-digest="${esc(rep.plan_digest || '')}" data-count="${rep.deleted}" data-freed="${esc(fmtBytes(rep.freed_bytes))}">立即清理（释放 ${fmtBytes(rep.freed_bytes)}）</button>`
        : '<button type="button" class="btn btn-primary" data-action="close-modal" data-modal="report-modal">知道了</button>';
    openReport(
      dryRun ? '清理预演（暂未删除）' : '清理已完成',
      `共检查 ${rep.evaluated} 份 · 保留 ${rep.kept} 份 · ${dryRun ? '预计清理' : '已清理'} ${rep.deleted} 份${rep.quarantined ? ` · 已移入回收区 ${rep.quarantined} 份（${fmtBytes(rep.quarantined_bytes)}）` : ''}`,
      `${rep.warning ? `<div class="auth-banner warn" style="margin-bottom:10px">${esc(rep.warning)}</div>` : ''}<div class="panel-box tbl-box"><table class="tbl"><thead><tr><th>处理方式</th><th>备份文件</th><th class="r">大小</th><th>说明</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="zero-box">当前没有需要清理的过期备份</td></tr>'}</tbody></table></div>`,
      foot,
    );
    if (!dryRun) refreshAll(false);
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function verifyBackups(id, btn) {
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  openReport('备份完整性检查', '正在逐份计算本地 SHA-256 校验码…', '<div class="modal-loader"><span class="spin-ring"></span><span>正在核验文件完整性，请稍候…</span></div>');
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
    closeModal('report-modal');
    toast(e.message, 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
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

const WEBHOOK_PLACEHOLDERS = {
  feishu: 'https://open.feishu.cn/open-apis/bot/v2/hook/...',
  dingtalk: 'https://oapi.dingtalk.com/robot/send?access_token=...',
  wecom: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...',
  generic: 'https://your-service.example.com/webhook',
};

function setWebhookKind(kind) {
  const f = document.getElementById('webhook-form');
  if (!f) return;
  const k = WEBHOOK_PLACEHOLDERS[kind] ? kind : 'feishu';
  f.kind.value = k;
  document.querySelectorAll('#wh-kind-seg .sf-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.kind === k);
  });
  if (f.url) f.url.placeholder = WEBHOOK_PLACEHOLDERS[k];
}

function togglePasswordVisibility(btn) {
  const wrap = btn.closest('.pw-wrap');
  const inp = wrap?.querySelector('input');
  if (!inp) return;
  const isPw = inp.type === 'password';
  inp.type = isPw ? 'text' : 'password';
  btn.classList.toggle('showing', isPw);
  btn.title = isPw ? '隐藏密码' : '显示密码';
}

function openWebhookModal(existingName = null) {
  const f = document.getElementById('webhook-form');
  f.reset();
  f.name.readOnly = false;
  f.secret_ref.value = '';
  state.editingWebhookName = existingName || null;
  const reqStar = document.getElementById('wh-url-req');
  const urlHint = document.getElementById('wh-url-hint');
  if (existingName) {
    const cur = state.webhooks.find((x) => x.name === existingName);
    if (cur) {
      document.getElementById('webhook-modal-title').textContent = `编辑 · ${cur.name}`;
      f.name.value = cur.name;
      f.name.readOnly = true;
      setWebhookKind(cur.kind || 'feishu');
      f.url.value = '';
      f.url.required = false;
      reqStar.classList.add('hidden');
      urlHint.classList.remove('hidden');
      f.secret_ref.value = cur.secret_ref || '';
      f.inline_secret.placeholder = cur.has_secret ? '已加密保存（不改留空）' : '开启加签时直接粘贴';
      f.timeout_secs.value = cur.timeout_secs || 15;
      f.on_failure.checked = !!cur.on_failure;
      f.on_recovery.checked = !!cur.on_recovery;
      f.on_success.checked = !!cur.on_success;
      f.enabled.checked = !!cur.enabled;
    }
  } else {
    document.getElementById('webhook-modal-title').textContent = '添加通知机器人';
    setWebhookKind('feishu');
    f.url.required = true;
    f.inline_secret.placeholder = '开启加签时直接粘贴';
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
  // Server Ops & Dedicated Server Log Center actions
  'open-server-modal': (el) => {
    loadLocalSshKeys();
    openServerModal(el.dataset.id || null, false);
  },
  'srv-promote': (el) => {
    loadLocalSshKeys();
    openServerModal(el.dataset.id, true);
  },
  'srv-select': (el) => selectServer(el.dataset.id, true),
  'srv-set-tab': (el) => setServerSubTab(el.dataset.tab),
  'srv-set-auth': (el) => setServerAuthMethod(el.dataset.auth),
  'srv-fill-field': (el) => fillServerField(el.dataset.field, el.dataset.val),
  'srv-refresh-metrics': (el) => loadServerMetrics(el.dataset.id),
  'srv-test': (el) => testServerConn(el.dataset.id, el),
  'srv-test-draft': (el) => testServerDraftSsh(el, loadSecurity),
  'srv-delete': (el) => deleteManagedServer(el.dataset.id, () => refreshAll(false)),
  'srv-diagnose': (el) => runServerDiag(el.dataset.id, el.dataset.diag),
  'srv-docker-logs': (el) => openDockerContainerLogs(el.dataset.id, el.dataset.container),
  'srv-log-pick': (el) => pickServerLogSource(el.dataset.id, el.dataset.kind, el.dataset.target, el.dataset.label),
  'srv-log-open-custom': (el) => {
    const p = document.getElementById('srv-log-custom-path')?.value?.trim() || '';
    if (!p.startsWith('/')) { toast('请输入以 / 开头的完整日志路径', 'err'); return; }
    pickServerLogSource(el.dataset.id, 'file', p, p);
  },
  'srv-log-rediscover': (el) => rediscoverServerLogSources(el.dataset.id),
  'srv-log-level': (el) => setServerLogOption({ level: el.dataset.level }, true),
  'srv-log-lines': (el) => setServerLogOption({ lines: Number(el.dataset.lines) || 200 }, true),
  'srv-log-refresh': (el) => {
    const kw = document.getElementById('srv-log-kw')?.value ?? state.serverLogOptions.keyword;
    state.serverLogOptions.keyword = kw;
    fetchActiveServerLog(el.dataset.id);
  },
  'srv-log-copy': (el) => {
    const txt = state.serverLogResult[el.dataset.id]?.content || '';
    if (txt) copyText(txt, '已复制服务器日志');
  },
  'srv-log-download': (el) => downloadActiveServerLog(el.dataset.id),
  'srv-log-pin': (el) => togglePinServerLogPath(el.dataset.id, el.dataset.path),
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
  'job-open-server': (el) => {
    const sid = findServerIdForJob(el.dataset.id);
    if (!sid) {
      toast('身份隔离：备份任务不得自动成为运维主机，请在「服务器」中单独配置最小权限运维主机', 'err');
      return;
    }
    openServersView(sid, 'monitor');
  },
  'job-open-logs': (el) => {
    const sid = findServerIdForJob(el.dataset.id);
    if (!sid) {
      toast('身份隔离：请在「服务器」中单独配置最小权限运维主机以查看日志', 'err');
      return;
    }
    openServersView(sid, 'logs');
  },
  'job-open-files': (el) => {
    const sid = findServerIdForJob(el.dataset.id);
    if (!sid) {
      toast('身份隔离：备份任务仅允许在声明来源目录只读抓取；如需管理远端文件请在「服务器」中配置独立运维主机', 'err');
      return;
    }
    openFilesView(sid, el.dataset.path || '');
  },
  'job-set-auth': (el) => setJobAuthMethod(el.dataset.auth),
  'job-set-mode': (el) => setJobSourceMode(el.dataset.mode),
  'job-fill-field': (el) => fillJobField(el.dataset.field, el.dataset.val),
  'edit-picked-ssh': () => editPickedSsh(),
  'wh-set-kind': (el) => setWebhookKind(el.dataset.kind),
  'toggle-pw-vis': (el) => togglePasswordVisibility(el),
  // Visual Remote File Manager actions (Windows-Explorer UX)
  'fm-cd': (el) => { closeContextMenu(); loadFilesDirectory(el.dataset.path, { recordHistory: true }); },
  'fm-back': () => filesGoBack(),
  'fm-forward': () => filesGoForward(),
  'fm-up': () => filesGoUp(),
  'fm-addr-edit': () => enterAddressEditMode(),
  'fm-toggle-delete-lock': () => toggleRemoteDeleteLock(),
  'fm-refresh': () => { closeContextMenu(); loadFilesDirectory(null, { recordHistory: false }); },
  'fm-tree-toggle': (el) => toggleTreeNode(el.dataset.path),
  'fm-pin-toggle': (el) => { closeContextMenu(); togglePinPath(el.dataset.path || null); },
  'fm-view-mode': (el) => setFilesViewMode(el.dataset.mode),
  'fm-sort': (el) => setFilesSort(el.dataset.col),
  'fm-find': () => runRemoteFind(),
  'fm-grep': () => runRemoteGrep(),
  'fm-exit-find': () => exitRemoteFind(),
  'fm-load-more': () => loadMoreFiles(),
  'fm-mkdir': () => { closeContextMenu(); openMkdirModal(); },
  'fm-new-file': () => { closeContextMenu(); openNewFileModal(); },
  'fm-upload-trigger': () => { closeContextMenu(); closePopovers(); document.getElementById('files-upload-input')?.click(); },
  'fm-upload-dir-trigger': () => { closeContextMenu(); closePopovers(); document.getElementById('files-upload-dir-input')?.click(); },
  'fm-cancel-upload': () => cancelActiveUpload(),
  'fm-download-sel': () => { closeContextMenu(); downloadSelectedAction(); },
  'fm-copy-sel': () => { closeContextMenu(); clipboardCopySelected(); },
  'fm-cut-sel': () => { closeContextMenu(); clipboardCutSelected(); },
  'fm-paste': () => { closeContextMenu(); clipboardPasteHere(); },
  'fm-clear-sel': () => clearFileSelection(),
  'fm-delete-sel': () => { closeContextMenu(); batchDeleteSelectedAction(); },
  'fm-archive-sel': () => { closeContextMenu(); openArchiveModal(); },
  'fm-batch-chmod': () => { closeContextMenu(); openBatchChmodModal(); },
  'fm-extract': (el) => { closeContextMenu(); extractArchiveAction(el.dataset.path, el.dataset.name); },
  'fm-props': (el) => { closeContextMenu(); openPropertiesModal(el.dataset.path, false); },
  'fm-props-extra': (el) => openPropertiesModal(el.dataset.path, true),
  'fm-preview-img': (el) => { closeContextMenu(); openImagePreview(el.dataset.path); },
  'fi-close': () => closeImagePreview(),
  'fi-download': () => downloadPreviewImage(),
  'fm-tail': (el) => { closeContextMenu(); openTailViewer(el.dataset.path); },
  'ft-refresh': () => refreshTailViewer(),
  'ft-copy': () => copyText(document.getElementById('ft-output')?.textContent || '', '已复制日志内容'),
  'ft-close': () => { stopTailAutoFollow(); closeModal('file-tail-modal'); },
  'fm-open-ctx-btn': (el, ev) => {
    ev.stopPropagation();
    const r = el.getBoundingClientRect();
    showContextMenuAt(r.left, r.bottom + 4, el.dataset.path);
  },
  'fm-edit': (el) => { closeContextMenu(); openFileEditor(el.dataset.path, false); },
  'fe-close': () => closeFileEditorSafely(),
  'fe-toggle-find': () => toggleEditorFindBar(),
  'fe-find-next': () => editorFindNext(),
  'fe-replace-all': () => editorReplaceAll(),
  'fe-format-json': () => editorFormatJson(),
  'fe-insert-tpl': (el) => editorInsertTemplate(el.dataset.tpl),
  'fe-save': () => saveFileEditor(false),
  'fe-save-run': () => saveFileEditor(true),
  'fm-rename': (el) => { closeContextMenu(); openRenameModal(el.dataset.path, el.dataset.name); },
  'fm-chmod': (el) => { closeContextMenu(); openChmodModal(el.dataset.path, el.dataset.mode); },
  'fm-chmod-preset': (el) => setChmodPreset(el.dataset.mode),
  'fm-download': (el) => { closeContextMenu(); downloadRemoteFileAction(el.dataset.path); },
  'fm-delete': (el) => { closeContextMenu(); deleteRemoteFileAction(el.dataset.path, el.dataset.dir === '1', el.dataset.name); },
  'fm-run-script': (el) => { closeContextMenu(); runRemoteScriptAction(el.dataset.path, el.dataset.name, false); },
  'fm-create-job': () => {
    const srv = getActiveFilesServer();
    if (!srv) { toast('请先选择一台服务器', 'err'); return; }
    openJobEditorFromServer(srv.id, state.filesPath || '/');
  },
  'fm-create-job-path': (el) => {
    closeContextMenu();
    const srv = getActiveFilesServer();
    if (!srv) return;
    openJobEditorFromServer(srv.id, el.dataset.path || state.filesPath || '/');
  },
  'fm-open-server-ops': () => {
    const srv = getActiveFilesServer();
    if (srv) openServersView(srv.id, 'monitor');
    else openServersView();
  },
  'fm-open-server-logs': () => {
    const srv = getActiveFilesServer();
    if (srv) openServersView(srv.id, 'logs');
    else openServersView(null, 'logs');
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
  'lock-console': () => lockConsole('manual'),
  'gate-refresh-status': () => bootAuthGate(),
  'copy-gate-recovery': () => {
    const code = document.getElementById('gate-recovery-code-val')?.textContent?.trim() || '';
    if (code) copyText(code, '已复制一次性管理恢复码，请妥善离线保存');
  },
  'gate-touchid-login': async (el) => {
    if (el) { el.disabled = true; el.classList.add('is-loading'); }
    biometricPromptInFlight = true;
    leftDuringBiometric = false;
    const myAttempt = ++loginAttemptGen;
    try {
      const ch = await api.authChallenge('biometric_login', getPageId());
      const res = await api.authBiometricLogin(ch.challenge_id, getPageId());
      if (leftDuringBiometric || document.hidden || myAttempt !== loginAttemptGen) {
        await revokeLateLoginToken(res?.session_token, '验证弹窗期间检测到页面离开或隐藏，已撤销本次会话，请重新验证。');
        return;
      }
      const ok = await unlockConsole(res, myAttempt);
      if (ok !== false) toast('Touch ID 验证通过', 'ok');
    } catch (e) {
      setGateNotice(e.message || 'Touch ID 验证未通过，管理台保持锁定', 'err');
    } finally {
      biometricPromptInFlight = false;
      leftDuringBiometric = false;
      if (el) { el.disabled = false; el.classList.remove('is-loading'); }
    }
  },
  'stepup-cancel': () => resolveStepUpPrompt(null),
  'stepup-touchid': async (el) => {
    if (!stepUpContext) return;
    if (el) { el.disabled = true; el.classList.add('is-loading'); }
    biometricPromptInFlight = true;
    leftDuringBiometric = false;
    try {
      const ch = await api.authChallenge('step_up', getPageId());
      const res = await api.authStepUp({
        action: stepUpContext.action,
        target: stepUpContext.target,
        change_digest: stepUpContext.changeDigest || undefined,
        method: 'touch_id',
        challenge_id: ch.challenge_id,
      });
      if (leftDuringBiometric || document.hidden || !isUnlocked) {
        resolveStepUpPrompt(null);
        if (isUnlocked) lockConsole('left_during_prompt');
        return;
      }
      resolveStepUpPrompt(res.step_up_token);
    } catch (e) {
      toast(e.message || 'Touch ID 二次验证失败', 'err');
    } finally {
      biometricPromptInFlight = false;
      leftDuringBiometric = false;
      if (el) { el.disabled = false; el.classList.remove('is-loading'); }
    }
  },
  'biometric-enroll': async () => {
    const pwd = window.prompt('绑定本机 Touch ID 需重新验证当前独立管理密码：');
    if (!pwd) return;
    biometricPromptInFlight = true;
    leftDuringBiometric = false;
    try {
      await api.authBiometricEnroll(pwd);
      if (leftDuringBiometric || document.hidden || !isUnlocked) {
        if (isUnlocked) lockConsole('left_during_prompt');
        return;
      }
      const meta = await api.authStatus();
      state.authMeta = meta;
      toast('已成功绑定本机 Touch ID 密钥', 'ok');
      await loadSecurity();
    } catch (e) {
      toast('绑定失败：' + e.message, 'err');
    } finally {
      biometricPromptInFlight = false;
      leftDuringBiometric = false;
    }
  },
  'biometric-revoke': async () => {
    const pwd = window.prompt('撤销本机 Touch ID 绑定需验证当前独立管理密码（撤销后全部会话将注销）：');
    if (!pwd) return;
    try {
      await api.authBiometricRevoke(pwd);
      lockConsole('biometric_revoked', { skipServer: true });
    } catch (e) {
      toast('撤销失败：' + e.message, 'err');
    }
  },
  'confirm-trust-host-key': async (el) => {
    if (!pendingHostProbe) return;
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      const info = await api.trustHostKey(
        pendingHostProbe.host,
        pendingHostProbe.port,
        pendingHostProbe.fingerprint_sha256,
      );
      pendingHostProbe = null;
      const box = document.getElementById('hostkey-probe-confirm');
      if (box) { box.classList.add('hidden'); box.innerHTML = ''; }
      const f = document.getElementById('trust-host-form');
      if (f) { f.reset(); f.port.value = 22; }
      toast(`已核对并信任 ${info.host}:${info.port}`, 'ok');
      await loadSecurity();
    } catch (e) {
      toast(humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'cancel-trust-host-key': () => {
    pendingHostProbe = null;
    const box = document.getElementById('hostkey-probe-confirm');
    if (box) { box.classList.add('hidden'); box.innerHTML = ''; }
  },
  'refresh-audit': async () => {
    try {
      const resp = await api.listAuditLogs(80);
      state.auditLogs = resp.items || [];
      state.compatibilityWarnings = resp.compatibility_warnings || [];
      renderAuditLogs();
      toast('已刷新审计日志', 'ok');
    } catch (e) {
      toast(e.message, 'err');
    }
  },
  'run-security-checkup': async () => {
    try {
      state.securityCheckup = await api.securityCheckup();
      renderSecurityCheckup();
      toast('已完成只读安全体检', 'ok');
    } catch (e) {
      toast('安全体检失败：' + e.message, 'err');
    }
  },
  'lock-all-sessions': async () => {
    if (!(await askConfirm({ title: '确认一键锁定全部管理会话？', desc: '将立即撤销全部管理会话、未完成登录挑战、二次验证令牌并关闭运维连接；已授权的后台只读备份将继续运行。', okText: '立即锁定全部' }))) return;
    try {
      const res = await api.lockAllSessions();
      const inFlight = (res.in_flight_cannot_undo || []).length;
      lockConsole('manual', { skipServer: true });
      if (inFlight > 0) setGateNotice(`已撤销全部管理会话（另有 ${inFlight} 个已启动的后台任务正在运行且不可撤回）。`, 'warn');
    } catch (e) {
      toast(e.message, 'err');
    }
  },
  'toggle-pin-backup': async (el) => {
    const id = el.dataset.id;
    const tid = Number(el.dataset.tid);
    const curPinned = el.dataset.pinned === '1';
    try {
      await api.pinJobBackup(id, tid, !curPinned);
      toast(!curPinned ? '已锁定该关键备份版本（防误删）' : '已解除版本锁定', 'ok');
      await loadJobBackups(id);
    } catch (e) {
      toast(e.message, 'err');
    }
  },
  'drill-backup': async (el) => {
    const id = el.dataset.id;
    const tid = el.dataset.tid ? Number(el.dataset.tid) : null;
    openReport('备份恢复演练', '正在校验完整性并向隔离目录执行只读试恢复…', '<div class="modal-loader"><span class="spin-ring"></span><span>不覆盖原文件 · 不执行脚本 · 不导入生产库…</span></div>');
    try {
      const rec = await api.runJobDrill(id, tid);
      openReport(
        '备份恢复演练报告',
        `演练时间 ${fmtTime(rec.executed_at)} · 耗时 ${fmtDuration(rec.duration_ms)} · 恢复 ${fmtBytes(rec.restored_bytes)}`,
        `<div class="rep-kv">
          <div class="rep-cell"><span>文件完整性</span><strong>${rec.file_integrity_ok ? '通过' : '失败'}</strong></div>
          <div class="rep-cell"><span>密文解密验证</span><strong>${rec.decrypt_ok === null ? '明文副本（无加密）' : rec.decrypt_ok ? '可解密通过' : '解密失败'}</strong></div>
          <div class="rep-cell"><span>隔离目录试恢复</span><strong>${rec.restore_ok ? '已试恢复' : '失败'}</strong></div>
          <div class="rep-cell"><span>业务可用性</span><strong>未核验（须在业务测试库导入确认）</strong></div>
        </div>
        <div class="auth-banner ${rec.restore_ok ? '' : 'err'}">${esc(rec.summary)}${rec.isolated_output_path ? `<div class="mono" style="margin-top:6px">隔离输出：${esc(rec.isolated_output_path)}</div>` : ''}</div>`,
      );
      await loadJobBackups(id);
    } catch (e) {
      closeModal('report-modal');
      toast('恢复演练失败：' + e.message, 'err');
    }
  },
  'close-mobile-nav': () => setMobileNavOpen(false),
  'set-theme': (el) => setTheme(el.dataset.theme),
  'copy-config-path': () => state.overview?.config_path && copyText(state.overview.config_path, '已复制配置文件路径'),
  'copy-text': (el) => copyText(el.dataset.copy, el.dataset.label || '已复制'),
  'refresh': () => refreshAll(true),
  'run-all': () => runAllEnabled(),
  'open-cmd': () => openCmdPalette(),
  'open-secret-modal': () => { document.getElementById('secret-form').reset(); openModal('secret-modal'); },
  'open-webhook-modal': (el) => openWebhookModal(el.dataset.name || null),
  'close-modal': (el) => {
    if (el.dataset.modal === 'file-tail-modal') stopTailAutoFollow();
    closeModal(el.dataset.modal);
  },
  'close-top-modal': () => {
    if (isModalOpen('file-editor-modal')) { closeFileEditorSafely(); return; }
    if (isModalOpen('file-image-modal')) { closeImagePreview(); return; }
    if (isModalOpen('file-tail-modal')) stopTailAutoFollow();
    closeTopModal();
  },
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
  'add-exclude-subdir': () => addExcludeSubdirsFromInput(),
  'remove-exclude-subdir': (el) => removeExcludeSubdir(el.dataset.dir),
  'toggle-exclude-subdir': (el) => toggleExcludeSubdir(el.dataset.dir),
  'clear-exclude-subdirs': () => clearExcludeSubdirs(),
  'scan-exclude-subdirs': (el) => scanRemoteExcludeSubdirs(el),
  'scan-remote': (el) => scanRemoteFiles(el.dataset.id, el),
  'scan-remote-from-config': (el) => { state.detailSubTab = 'remote'; renderJobDetail(openJobsList); scanRemoteFiles(el.dataset.id); },
  'preview-retention': (el) => { closePopovers(); previewRetention(el.dataset.id, true); },
  'exec-retention': async (el) => {
    if (await askConfirm({ title: `确认清理 ${el.dataset.count} 份过期备份？`, desc: `永久删除超期旧文件，释放约 ${el.dataset.freed} 空间。`, okText: '确认清理' })) {
      await previewRetention(el.dataset.id, false, el.dataset.digest || null, false);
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
    el.classList.add('is-loading');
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
      el.classList.remove('is-loading');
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
    el.classList.add('is-loading');
    try { await api.testWebhook(el.dataset.name); toast(`测试消息已发往「${el.dataset.name}」`, 'ok'); }
    catch (e) { toast('发送失败：' + e.message, 'err'); }
    finally { el.disabled = false; el.classList.remove('is-loading'); }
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
    } else if (ch === 'srv-auto-refresh') {
      setServerAutoRefresh(!!ev.target.checked);
    } else if (ch === 'srv-log-follow') {
      setServerLogFollow(!!ev.target.checked);
    } else if (ch === 'srv-log-wrap') {
      setServerLogOption({ wrap: !!ev.target.checked }, false);
    } else if (ch === 'fm-select-all') {
      toggleSelectAllVisible(!!ev.target.checked);
    } else if (ch === 'fm-check-row') {
      toggleEntryCheckbox(ev.target.dataset.path);
    } else if (ch === 'toggle-remote-delete-switch') {
      await setRemoteDeleteMasterSwitch(!!ev.target.checked);
    } else if (ch === 'toggle-pause-destructive') {
      const wantPaused = !!ev.target.checked;
      try {
        await api.setPauseDestructiveOps(wantPaused);
        toast(wantPaused ? '已开启「暂停清理和运维写入」（重启后仍生效）' : '已解除应急冻结', 'ok');
        await loadSecurity();
      } catch (e) {
        ev.target.checked = !wantPaused;
        toast('切换失败：' + humanizeError(e.message), 'err');
      }
    } else if (ch === 'toggle-security-flag') {
      const flag = ev.target.dataset.flag;
      const wantOn = !!ev.target.checked;
      if (!flag) return;
      try {
        const res = await api.updateSecuritySettings({ [flag]: wantOn });
        state.securitySettings = Object.assign({}, state.securitySettings, res);
        renderSecurityPolicyUI();
        toast(wantOn ? `已开启 ${flag}` : `已关闭 ${flag}`, 'ok');
        loadSecurity();
      } catch (e) {
        renderSecurityPolicyUI();
        toast('保存安全策略失败：' + humanizeError(e.message), 'err');
      }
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
    } else if (ev.target?.id === 'srv-log-custom-path' && ev.key === 'Enter') {
      ev.preventDefault();
      const cur = getSelectedServer();
      const p = ev.target.value.trim();
      if (cur && p.startsWith('/')) pickServerLogSource(cur.id, 'file', p, p);
      else if (p) toast('请输入以 / 开头的完整日志路径', 'err');
    } else if (ev.target?.id === 'srv-log-kw' && ev.key === 'Enter') {
      ev.preventDefault();
      setServerLogOption({ keyword: ev.target.value.trim() }, true);
    }
  });
  document.getElementById('cmd-input')?.addEventListener('input', renderCmdList);
  document.getElementById('runs-job-filter')?.addEventListener('change', loadRuns);
  document.getElementById('runs-status-filter')?.addEventListener('change', renderRunsTable);
  document.getElementById('transfers-job-filter')?.addEventListener('change', loadTransfers);
  document.getElementById('transfers-status-filter')?.addEventListener('change', renderTransfersTable);
  document.getElementById('transfers-search')?.addEventListener('input', renderTransfersTable);
  document.getElementById('log-search')?.addEventListener('input', renderLiveLogs);

  document.getElementById('gate-login-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const pwd = f.password.value;
    if (!pwd) { setGateNotice('请输入独立管理密码', 'err'); return; }
    const btn = document.getElementById('gate-login-submit');
    if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
    const myAttempt = ++loginAttemptGen;
    try {
      const ch = await api.authChallenge('login', getPageId());
      const res = await api.authLogin(pwd, ch.challenge_id, getPageId());
      f.reset();
      if (document.hidden || myAttempt !== loginAttemptGen) {
        await revokeLateLoginToken(res?.session_token, '密码提交后检测到页面曾离开或隐藏，已撤销本次登录会话，请重新验证。');
        return;
      }
      const ok = await unlockConsole(res, myAttempt);
      if (ok !== false) toast('身份验证通过', 'ok');
    } catch (e) {
      f.password.value = '';
      setGateNotice(e.message || '管理密码不正确，请重试', 'err');
    } finally {
      if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
    }
  });

  document.getElementById('gate-setup-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const code = f.pairing_code.value.trim();
    const pwd = f.password.value;
    const pwd2 = f.confirm_password.value;
    if (!code) { setGateNotice('请输入本机一次性配对码', 'err'); return; }
    if (pwd.length < 10) { setGateNotice('独立管理密码长度不得少于 10 个字符', 'err'); return; }
    if (pwd !== pwd2) { setGateNotice('两次输入的管理密码不一致', 'err'); return; }
    const btn = f.querySelector('button[type="submit"]');
    if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
    try {
      const res = await api.authSetup(code, pwd);
      f.reset();
      await bootAuthGate('独立管理密码初始化成功，请先离线保存下方一次性管理恢复码，再使用管理密码登录解锁。', '');
      if (res?.admin_recovery_code) setRecoveryCodeBanner(res.admin_recovery_code);
    } catch (e) {
      setGateNotice(e.message || '初始化失败', 'err');
    } finally {
      if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
    }
  });

  document.getElementById('stepup-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!stepUpContext) return;
    const f = ev.target;
    const pwd = f.password.value;
    if (!pwd) { toast('请输入独立管理密码', 'err'); return; }
    const btn = document.getElementById('stepup-submit-btn');
    if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
    try {
      const res = await api.authStepUp({
        action: stepUpContext.action,
        target: stepUpContext.target,
        change_digest: stepUpContext.changeDigest || undefined,
        method: 'password',
        password: pwd,
      });
      resolveStepUpPrompt(res.step_up_token);
    } catch (e) {
      f.password.value = '';
      toast(e.message || '二次验证未通过', 'err');
    } finally {
      if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
    }
  });

  document.getElementById('change-password-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const cur = f.current_password.value;
    const np = f.new_password.value;
    const np2 = f.confirm_password.value;
    if (np.length < 10) { toast('新管理密码长度不得少于 10 个字符', 'err'); return; }
    if (np !== np2) { toast('两次输入的新管理密码不一致', 'err'); return; }
    const btn = f.querySelector('button[type="submit"]');
    if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
    try {
      await api.authChangePassword(cur, np);
      f.reset();
      lockConsole('password_changed', { skipServer: true });
    } catch (e) {
      toast('修改密码失败：' + e.message, 'err');
    } finally {
      if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
    }
  });

  document.getElementById('secret-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const btn = f.querySelector('button[type="submit"]');
    if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
    try {
      const allowedHosts = (f.allowed_hosts?.value || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.saveSecret({
        name: f.name.value.trim(),
        value: f.value.value,
        prefer_vault: f.prefer_vault.checked,
        purpose: f.purpose?.value || 'backup',
        allowed_hosts: allowedHosts,
      });
      closeModal('secret-modal');
      copyText(res.reference, `密码已保存（用途 ${res.purpose}），引用名 ${res.reference} 已复制`);
      loadSecurity();
    } catch (e) { toast(e.message, 'err'); }
    finally { if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); } }
  });

  document.getElementById('trust-host-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const btn = document.getElementById('probe-submit-btn');
    btn.disabled = true;
    btn.classList.add('is-loading');
    try {
      const info = await api.probeHostKey(f.host.value.trim(), Number(f.port.value) || 22);
      pendingHostProbe = info;
      const box = document.getElementById('hostkey-probe-confirm');
      if (box) {
        box.classList.remove('hidden');
        box.innerHTML = `
          <div><strong>请核对目标主机指纹后再信任：</strong><code>${esc(info.host)}:${info.port}</code>（${esc(info.key_type)}）</div>
          <div><code class="fp-code">${esc(info.fingerprint_sha256)}</code></div>
          <div style="display:flex;gap:8px;justify-content:flex-end">
            <button type="button" class="btn btn-ghost btn-xs" data-action="cancel-trust-host-key">取消</button>
            <button type="button" class="btn btn-primary btn-xs" data-action="confirm-trust-host-key">确认指纹无误并信任</button>
          </div>`;
      }
    } catch (e) { toast(humanizeError(e.message), 'err'); }
    finally { btn.disabled = false; btn.classList.remove('is-loading'); }
  });

  document.getElementById('webhook-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    if (!state.editingWebhookName && !f.url.value.trim()) { toast('请填写 Webhook 地址', 'err'); return; }
    const btn = f.querySelector('button[type="submit"]');
    if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
    try {
      let secretRef = f.secret_ref.value.trim() || null;
      const rawInlineSecret = f.inline_secret?.value?.trim() || '';
      if (rawInlineSecret) {
        const slug = (f.name.value.trim() || 'hook').replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 32) || 'hook';
        const sec = await api.saveSecret({ name: `hook-${slug}-sec`, value: rawInlineSecret, prefer_vault: false, purpose: 'webhook' });
        secretRef = sec.reference;
      }
      await api.saveWebhook({
        name: f.name.value.trim(),
        enabled: f.enabled.checked,
        kind: f.kind.value || 'feishu',
        url: f.url.value.trim(),
        secret_ref: secretRef,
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
    finally { if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); } }
  });

  document.addEventListener('keydown', (e) => {
    if (!isUnlocked) return;
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (isModalOpen('cmd-modal')) closeModal('cmd-modal');
      else openCmdPalette();
      return;
    }
    if (isModalOpen('cmd-modal') && handleCmdKeydown(e)) return;
    if (e.key === 'Escape') {
      if (isModalOpen('stepup-modal')) { resolveStepUpPrompt(null); return; }
      if (isDropdownOpen()) { closeActiveDropdown(); return; }
      if (hasOpenModal()) {
        if (isModalOpen('file-editor-modal')) { closeFileEditorSafely(); return; }
        if (isModalOpen('file-image-modal')) { closeImagePreview(); return; }
        if (isModalOpen('file-tail-modal')) stopTailAutoFollow();
        closeTopModal();
        return;
      }
      closeContextMenu();
      closePopovers();
      if (state.currentView === 'files' && state.filesSelected.size > 0) {
        clearFileSelection();
      }
      return;
    }
    if (handleFilesKeydown(e)) return;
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
  if (ev.kind === 'session_locked') {
    lockConsole(ev.reason || 'screen_locked', { skipServer: true });
    return;
  }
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
  if (!isUnlocked || !hasActiveSession()) return;

  const myGen = getSessionGen();
  const dot = document.getElementById('sse-dot');
  const txt = document.getElementById('sb-daemon-text');
  const controller = new AbortController();
  sseAbort = controller;

  const headers = getSessionHeaders({ Accept: 'text/event-stream' });

  (async () => {
    try {
      const resp = await fetch('/api/events', {
        headers,
        credentials: 'same-origin',
        cache: 'no-store',
        signal: controller.signal,
      });
      if (myGen !== getSessionGen() || !isUnlocked) return;
      if (resp.status === 401) {
        dot?.classList.remove('ok');
        if (txt) txt.textContent = '会话已失效';
        lockConsole('expired', { skipServer: true });
        return;
      }
      if (!resp.ok || !resp.body) throw new Error(`HTTP ${resp.status}`);

      dot?.classList.add('ok');
      if (txt) txt.textContent = '后台自动运行中';

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (myGen !== getSessionGen() || !isUnlocked) break;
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
      if (myGen !== getSessionGen() || !isUnlocked) return;
      throw new Error('stream closed');
    } catch (e) {
      if (controller.signal.aborted || myGen !== getSessionGen() || !isUnlocked) return;
      // Zero-flash guard: hide workspace immediately before verifying whether server revoked session (e.g. OS lock/sleep).
      const frame = document.getElementById('app-frame');
      if (frame) {
        frame.classList.add('hidden');
        frame.setAttribute('aria-hidden', 'true');
      }
      dot?.classList.remove('ok');
      if (txt) txt.textContent = '正在核验会话…';
      try {
        await api.authPing();
      } catch {
        if (myGen === getSessionGen() && isUnlocked) {
          lockConsole('screen_locked', { skipServer: true });
        }
        return;
      }
      if (myGen !== getSessionGen() || !isUnlocked || document.hidden) return;
      if (frame) {
        frame.classList.remove('hidden');
        frame.setAttribute('aria-hidden', 'false');
      }
      if (txt) txt.textContent = '服务重连中…';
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
      label: `服务器监控 · ${s.name}`,
      sub: `${s.ssh.username}@${s.ssh.host}:${s.ssh.port}`,
      run: () => { closeModal('cmd-modal'); openServersView(s.id, 'monitor'); },
    })),
    ...state.servers.map((s) => ({
      label: `服务器日志 · ${s.name}`,
      sub: '系统服务 / /var/log / Docker',
      run: () => { closeModal('cmd-modal'); openServersView(s.id, 'logs'); },
    })),
    { label: '新建备份任务', sub: '快捷键 N', run: () => { closeModal('cmd-modal'); openJobEditor(); } },
    { label: '添加服务器', sub: '服务器', run: () => { closeModal('cmd-modal'); openServersView(); openServerModal(); } },
    { label: '打开文件管理', sub: 'SFTP', run: () => { closeModal('cmd-modal'); openFilesView(); } },
    { label: `浏览 ${TEMPLATES.length} 套场景模板`, sub: '备份任务', run: () => { closeModal('cmd-modal'); openJobsList(); setJobsPageTab('templates'); } },
    { label: '图解引导', sub: '帮助', run: () => { closeModal('cmd-modal'); startTour(); } },
    { label: '立即抓取全部任务', sub: '批量执行', run: () => { closeModal('cmd-modal'); runAllEnabled(); } },
    { label: '新增密码凭证', sub: '安全中心', run: () => { closeModal('cmd-modal'); document.getElementById('secret-form').reset(); openModal('secret-modal'); } },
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

setAuthHandlers({
  onUnauthorized: () => {
    if (isUnlocked) lockConsole('expired', { skipServer: true });
  },
  onStepUp: (action, target, msg, changeDigest) => promptStepUpModal(action, target, msg, changeDigest),
});

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    // A5: Invalidate any in-flight password or biometric login attempt AND lock unlocked console.
    loginAttemptGen += 1;
    if (biometricPromptInFlight) leftDuringBiometric = true;
    if (isUnlocked) lockConsole('hidden', { keepalive: true });
  } else if (isUnlocked) {
    // Zero-flash verification on visibility resume.
    const frame = document.getElementById('app-frame');
    const myGen = getSessionGen();
    if (frame) {
      frame.classList.add('hidden');
      frame.setAttribute('aria-hidden', 'true');
    }
    api.authPing().then(() => {
      if (myGen === getSessionGen() && isUnlocked && !document.hidden && frame) {
        frame.classList.remove('hidden');
        frame.setAttribute('aria-hidden', 'false');
      }
    }).catch(() => {
      if (myGen === getSessionGen() && isUnlocked) {
        lockConsole('screen_locked', { skipServer: true });
      }
    });
  }
});
document.addEventListener('freeze', () => {
  loginAttemptGen += 1;
  if (biometricPromptInFlight) leftDuringBiometric = true;
  if (isUnlocked) lockConsole('frozen', { keepalive: true });
});
document.addEventListener('resume', () => {
  if (isUnlocked) lockConsole('sleep', { skipServer: true });
});
window.addEventListener('focus', () => {
  if (!isUnlocked) return;
  const elapsed = lastTickMs ? Date.now() - lastTickMs : 0;
  if (elapsed > 3500) {
    const frame = document.getElementById('app-frame');
    if (frame) {
      frame.classList.add('hidden');
      frame.setAttribute('aria-hidden', 'true');
    }
  }
  const myGen = getSessionGen();
  api.authPing().then(() => {
    if (myGen === getSessionGen() && isUnlocked && !document.hidden) {
      const frame = document.getElementById('app-frame');
      if (frame) {
        frame.classList.remove('hidden');
        frame.setAttribute('aria-hidden', 'false');
      }
    }
  }).catch(() => {
    if (myGen === getSessionGen() && isUnlocked) {
      lockConsole('screen_locked', { skipServer: true });
    }
  });
});
window.addEventListener('pagehide', () => {
  loginAttemptGen += 1;
  if (biometricPromptInFlight) leftDuringBiometric = true;
  if (isUnlocked) lockConsole('pagehide', { keepalive: true });
});
window.addEventListener('pageshow', (ev) => {
  if (ev.persisted) lockConsole('bfcache', { skipServer: true });
});
for (const evName of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
  document.addEventListener(evName, () => {
    if (isUnlocked) resetClientIdleTimer();
  }, { passive: true });
}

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
// S1/S2: Zero business data fetched before active authentication; always start locked on auth gate.
bootAuthGate();
