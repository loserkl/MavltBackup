import {
  adoptPageId,
  api,
  clearPageSession,
  getPageId,
  getSessionGen,
  getSessionHeaders,
  hasActiveSession,
  persistTabSession,
  purgeTabSession,
  readTabSession,
  rotatePageId,
  setAuthHandlers,
  setPageSession,
} from './api.js';
import { state, wipeSensitiveState } from './store.js';
import { createSseClient } from './core/sse.js';
import {
  getPref,
  getPreLoginThemeHint,
  hydratePreferencesFromDb,
  PREF_KEYS,
  setPref,
  wipeSensitivePrefsCache,
} from './lib/prefs.js';
import { downloadBlob } from './lib/download.js';
import { isMacPlatform, normalizePlatformShortcuts } from './lib/platform.js';
import {
  clearPrivateValues, displayName, hidePrivateValues, initPrivacy, isPrivacyModeEnabled,
  maskedEndpoint, maskText, privateEndpoint, privateText, privateValue, protectLabels,
  setPrivacyModeEnabled, syncPrivacyModeUI,
} from './privacy.js';
import {
  esc,
  fmtBytes,
  fmtDuration,
  fmtTime,
  humanizeError,
  humanSchedule,
  ICONS,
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
  flashConfirmNoEnterHint,
  getTopModalId,
  handleCmdKeydown,
  hasOpenModal,
  isConfirmBlockingEnter,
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
import {
  activateViewTab,
  jumpToSection,
  revealElementInTab,
} from './ui/section_nav.js';
import {
  hydrateWallpaperFromPrefs,
  initWallpaperControls,
  openWallpaperModal,
  removeCustomWallpaperAction,
  resetWallpaperDefaults,
  selectWallpaperPreset,
  setWallpaperFit,
  setWallpaperPosition,
  syncWallpaperTheme,
  triggerWallpaperFilePick,
  wipeWallpaperRuntime,
} from './ui/wallpaper.js';
import { renderJobsSurface } from './views/jobs.js';
import { renderJobDetail } from './views/detail.js';
import {
  addExcludeSubdirsFromInput,
  applyEditorPreset,
  applySshToJobForm,
  bindJobSshKey,
  bindJobSshKeyAndTest,
  browseRemoteUp,
  chooseRemoteBrowserCurrent,
  clearExcludeSubdirs,
  confirmTrustDraftHost,
  fillJobField,
  focusEditorField,
  initEditorControls,
  navigateRemoteBrowser,
  openRemoteBrowser,
  pickPathInto,
  populateJobEditor,
  previewDraftRemote,
  probeAndTrustDraftHost,
  refreshLocalSshKeys,
  removeExcludeSubdir,
  reuseServerFromJob,
  scanRemoteExcludeSubdirs,
  selectDetectedKey,
  selectEncryptionKeyRef,
  setJobAuthMethod,
  setJobEditTab,
  setJobOs,
  stepJobEditTab,
  setJobSourceMode,
  setJobSshGuideOs,
  setRetentionDays,
  setRetentionOff,
  setSchedulePreset,
  testDraftSsh,
  toggleExcludeSubdir,
  updateEditBanner,
} from './views/editor.js';
import {
  addCustomSnippetFromInput,
  applyLogExportPreset,
  applyLogExportPreview,
  batchCheckAllServers,
  clearServerLogTimeRange,
  closeServerRdpTunnel,
  copyServerRdpAddress,
  deleteCustomSnippet,
  deleteManagedServer,
  downloadActiveServerLog,
  downloadServerDiagOutput,
  downloadServerDirectRdpFile,
  downloadServerRdpFile,
  fetchActiveServerLog,
  getSelectedServer,
  inspectDockerContainer,
  inspectJavaApp,
  jumpServerLogError,
  loadJavaApps,
  loadServerConfigFiles,
  loadServerMetrics,
  loadServerRdpStatus,
  loadServerServices,
  openDockerContainerLogs,
  openLogExportModal,
  openServerAuditTimeline,
  openServerLogsForPath,
  openServerRdpTunnel,
  openServiceLogs,
  pickServerLogSource,
  rediscoverServerLogSources,
  renderServersView,
  resetServerRenderCache,
  restartDockerContainer,
  runDockerLifecycle,
  runServerDiag,
  runServiceLifecycleAction,
  scanServerLogDirAction,
  clearScannedLogDir,
  scrollServerStageTop,
  selectServer,
  setLogExportMode,
  setServerAutoInterval,
  setServerAutoRefresh,
  setServerChartMetric,
  setServerChartWindow,
  setServerConfigCatFilter,
  setServerConfigSearch,
  setServerDiagSearch,
  setServerFleetChartMetric,
  setServerGroupFilter,
  setServerLogFollow,
  setServerLogOption,
  setServerProcSort,
  setServerServiceFilter,
  setServerServiceSearch,
  setServerSubTab,
  setServerViewMode,
  stopServerAutoRefresh,
  stopServerLogFollow,
  submitLogExportForm,
  testServerConn,
  togglePinServerConfig,
  togglePinServerLogPath,
  validateConfigFromList,
} from './views/servers.js';
import { clearTelemetryChartCache } from './views/server_charts.js';
import {
  applyServerQuickPreset,
  copyWinSetupScript,
  downloadWinSetupScript,
  exitServerEditor,
  fillWinSetupPubKey,
  focusServerField,
  initServerModalControls,
  openServerModal,
  openWinSetupModal,
  resetServerDraft,
  runServerDraftTest,
  setServerAccessMode,
  setServerEditTab,
  setServerOs,
  setServerSshGuideOs,
  stepServerEditTab,
  stopServerDraftRequest,
  submitServerForm,
  switchServerToRdpFromHint,
} from './views/server_wizard.js';
import {
  captureRdpScreenshot,
  closeRdpViewer,
  copyRdpRemoteClipboard,
  fitRdpResolution,
  isRdpViewerOpen,
  openRdpViewer,
  pushOpenSshScriptToRdp,
  pushRdpClipboardText,
  reconnectRdpViewer,
  refreshRdpScreen,
  sendRdpCombo,
  sendRdpUnicodeInput,
  submitRdpViewerOtp,
  toggleRdpClipboardDrawer,
  toggleRdpComboMenu,
  toggleRdpFullscreen,
  toggleRdpScaleMode,
  toggleRdpUnicodeDrawer,
} from './views/rdp_viewer.js';
import { isValidClientRemotePath, isWindowsOs, normalizeClientRemotePath } from './lib/remote_path.js';
import {
  batchDeleteSelectedAction,
  cancelActiveUpload,
  cancelBgUploadAction,
  changeEditorFontSize,
  clearFileSelection,
  clearFilesClipboard,
  clipboardCopySelected,
  clipboardCutSelected,
  clipboardPasteHere,
  closeContextMenu,
  closeFileEditorSafely,
  closeImagePreview,
  copyRemoteOpsCmd,
  deleteRemoteFileAction,
  dismissBgUploadAction,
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
  loadBackupIntoEditor,
  loadFilesDirectory,
  loadMoreFiles,
  openArchiveModal,
  openBatchChmodModal,
  openChmodModal,
  openEditorGotoLine,
  openFileEditor,
  openFilesForServer,
  openImagePreview,
  openMkdirModal,
  openNewFileModal,
  openPropertiesModal,
  openRenameModal,
  openTailViewer,
  previewEditorDiff,
  refreshTailViewer,
  renderFilesView,
  resetFilesFilters,
  runRemoteFind,
  runRemoteGrep,
  runRemoteScriptAction,
  saveFileEditor,
  setChmodPreset,
  setFilesQuickFilter,
  setFilesSort,
  setFilesViewMode,
  setRemoteDeleteMasterSwitch,
  showContextMenuAt,
  showEditorConfigBackups,
  stopBackgroundUploadPolling,
  stopTailAutoFollow,
  resumeBackgroundUploadPolling,
  syncBackgroundUploads,
  syncDeleteLockUI,
  syncFilesServerSelect,
  toggleEditorFindBar,
  toggleEditorWrap,
  toggleEntryCheckbox,
  togglePinPath,
  toggleRemoteDeleteLock,
  toggleSelectAllVisible,
  toggleTreeNode,
  toggleUploadDockMinimized,
  validateActiveEditorConfig,
} from './views/files.js';
import {
  cdInTerminal,
  changeTerminalFontSize,
  clearTerminalOutput,
  closeReverseSearch,
  copyAllTerminalOutput,
  copyTerminalBlockOutput,
  executeTerminalCommand,
  fillCommandIntoTerminal,
  openCommandHelp,
  pickAutocompleteByIndex,
  refreshCommandHelpUI,
  resetEphemeralTerminalUI,
  runCommandInTerminalFromHelp,
  setCommandHelpCategory,
  toggleCommandHelpAvailOnly,
  toggleCommandHelpDetail,
  toggleCommandHelpExpandAll,
  toggleTerminalFullscreen,
  toggleTerminalSearch,
  toggleTerminalSidebar,
} from './views/files_terminal.js';
import { MANUAL_TOPICS, renderManualView } from './views/manual.js';
import {
  applyEmailPreset,
  applyMonitorIntervalPreset,
  clearNotifyAction,
  downloadDiagnosticBundle,
  exportAuditCsv,
  exportRunsCsv,
  exportTransfersCsv,
  gotoRunsPage,
  gotoTransfersPage,
  handleEmailFormSubmit,
  handleMonitorFormSubmit,
  handleNotification,
  handleRunMonitorNow,
  handleTestEmail,
  readDesktopPermission,
  renderAuditLogs,
  renderEmailSettings,
  renderGeneralSettingsUI,
  renderHotUpdateSection,
  renderLiveLogs,
  renderLocalBackupSection,
  renderLocalSshKeysList,
  renderMonitorSettings,
  renderNotificationHistory,
  renderAlertsPostureStrip,
  renderNotifySettings,
  renderOverviewAlerts,
  renderOverviewChrome,
  renderOverviewQuickJobs,
  renderOverviewRunsAndChart,
  renderOverviewServers,
  renderOverviewStorageAndUpcoming,
  renderRunsTable,
  renderSecurity,
  renderSecurityCheckup,
  renderSecurityPolicyUI,
  renderTopbarProgress,
  renderTransfersTable,
  renderWebhooks,
  resetAlertFormsDirty,
  resetRunsFilters,
  resetTransfersFilters,
  setAlertsTab,
  setEmailFormDirty,
  setMonitorFormDirty,
  setOverviewTab,
  setRunsJobFilter,
  setRunsPageSize,
  setSecurityTab,
  setRunsStatusFilter,
  setTransfersJobFilter,
  setTransfersPageSize,
  setTransfersStatusFilter,
  syncLiveLogPauseBtn,
  toggleTransfersEncryptedOnly,
} from './views/secondary.js';

/**
 * Application Controller & Centralized Command Dispatcher (Zero inline JS; strict CSP script-src 'self').
 */

/* Navigation & Theme */
function setTheme(mode, persist = true) {
  const normalized = mode === 'dark' ? 'dark' : (mode === 'auto' || mode === 'system' ? 'auto' : 'light');
  if (persist) setPref(PREF_KEYS.THEME, normalized);
  document.documentElement.setAttribute('data-theme', normalized);
  document.querySelectorAll('.rail-theme .rt-btn, .gate-theme-seg .gt-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.theme === normalized);
  });
  syncWallpaperTheme();
}

function applyHydratedPreferences() {
  const dbTheme = getPref(PREF_KEYS.THEME, null);
  if (dbTheme === 'dark' || dbTheme === 'light' || dbTheme === 'auto' || dbTheme === 'system') {
    setTheme(dbTheme, false);
  }
  hydrateWallpaperFromPrefs();
  const compactPref = getPref(PREF_KEYS.SIDEBAR, false);
  const isCompact = compactPref === true || compactPref === '1';
  document.getElementById('nav-rail')?.classList.toggle('compact', isCompact);

  const jobsLayout = getPref(PREF_KEYS.JOBS_LAYOUT, 'cards');
  state.jobsLayout = jobsLayout === 'list' ? 'list' : 'cards';

  const fmView = getPref(PREF_KEYS.FM_VIEW, 'list');
  state.filesViewMode = fmView === 'grid' || fmView === 'terminal' ? fmView : 'list';
  state.filesLastVisualMode = fmView === 'grid' ? 'grid' : 'list';

  const termFont = Number(getPref(PREF_KEYS.FM_TERM_FONT, 13));
  state.filesTermFontSize = Number.isFinite(termFont) ? Math.max(11, Math.min(18, Math.trunc(termFont))) : 13;

  syncPrivacyModeUI();
}

function setBreadcrumb(parts) {
  document.getElementById('stage-breadcrumb').innerHTML = parts
    .map((p, i) => {
      if (i < parts.length - 1) {
        return `<span class="bc-parent" data-action="${p.action}">${esc(maskText(p.label))}</span><span class="bc-slash">/</span>`;
      }
      return `<span class="bc-cur" data-tauri-drag-region>${esc(maskText(p.label))}</span>`;
    })
    .join('');
}

function setMobileNavOpen(open) {
  document.getElementById('nav-rail')?.classList.toggle('open', open);
  document.getElementById('mobile-nav-backdrop')?.classList.toggle('hidden', !open);
}

function syncTopbarForView(name) {
  const isJobEdit = name === 'job-edit';
  const isServerEdit = name === 'server-edit';
  const isEditor = isJobEdit || isServerEdit;
  const showBack = isEditor || name === 'job-detail';
  document.getElementById('tb-back-btn')?.classList.toggle('hidden', !showBack);
  document.getElementById('tb-global-tools')?.classList.toggle('hidden', isEditor);
  document.getElementById('tb-job-edit-actions')?.classList.toggle('hidden', !isJobEdit);
  document.getElementById('tb-server-edit-actions')?.classList.toggle('hidden', !isServerEdit);
  document.getElementById('tb-ctx-sep')?.classList.toggle('hidden', !isEditor);
}

// Unlock can restore any section. First navigation must load the same dependencies
// even when the user never visited the overview in this session.
const viewDomains = {
  overview: ['jobs', 'servers', 'runs'],
  jobs: ['jobs', 'servers', 'runs'],
  'job-detail': ['jobs', 'servers', 'runs'],
  'job-edit': ['jobs', 'servers'],
  servers: ['servers'],
  'server-edit': ['servers'],
  files: ['servers'],
  runs: ['runs', 'jobs'],
  transfers: ['transfers', 'jobs'],
  logs: ['jobs'],
  security: ['security'],
  alerts: ['alerts'],
  manual: ['jobs', 'servers'],
};
const domainLoaders = {
  jobs: loadJobs, servers: loadServers, runs: loadRuns, transfers: loadTransfers,
  security: loadSecurity, alerts: loadWebhooks,
};
const pendingViewLoads = new Map();

function loadViewDomains(name, opts) {
  return (viewDomains[name] || [])
    .filter((key) => opts.initial || !state.loadedDomains.has(key))
    .map((key) => {
      // A fast tab switch can overlap the first fetch. Explicit refreshes still
      // issue fresh reads, including those following a configuration change.
      if (pendingViewLoads.has(key)) return pendingViewLoads.get(key);
      const load = domainLoaders[key](opts).finally(() => {
        if (pendingViewLoads.get(key) === load) pendingViewLoads.delete(key);
      });
      pendingViewLoads.set(key, load);
      return load;
    });
}

function getTabActivator(viewId) {
  if (viewId === 'overview') return (tab, opts) => setOverviewTab(tab, opts);
  if (viewId === 'security') return (tab, opts) => setSecurityTab(tab, opts);
  if (viewId === 'alerts') {
    return (tab, opts) =>
      setAlertsTab(tab, {
        ...opts,
        onEnterChannels: () => readDesktopPermission(),
        onEnterHistory: () => loadNotificationHistory({ background: true }).catch(() => {}),
      });
  }
  if (viewId === 'job-edit') return (tab, opts) => setJobEditTab(tab, opts);
  if (viewId === 'server-edit') return (tab, opts) => setServerEditTab(tab, opts);
  return null;
}

function switchView(name, navHighlight = name, { initial = false } = {}) {
  hidePrivateValues();
  if (
    name === 'alerts' &&
    (state.alertsTab || 'email') === 'channels' &&
    (state.currentView !== name || !document.getElementById('desktop-notify-permission').textContent)
  ) {
    readDesktopPermission();
  }
  if (state.currentView === 'servers' && name !== 'servers') {
    stopServerLogFollow(false);
  }
  if (state.currentView === 'server-edit' && name !== 'server-edit') {
    resetServerDraft();
  }
  if (state.currentView === 'job-detail' && name !== 'job-detail') {
    clearDetailInventory();
    document.getElementById('job-detail-stage')?.replaceChildren();
  }
  if (state.currentView !== name) {
    const canvas = document.getElementById('main-canvas');
    if (canvas) {
      canvas.scrollTop = 0;
      canvas.classList.remove('is-scrolled');
    }
  }
  state.viewRevision++;
  state.currentView = name;
  closeActiveDropdown();
  closePopovers();
  syncTopbarForView(name);
  document.querySelectorAll('.n-item').forEach((b) => b.classList.toggle('active', b.dataset.view === navHighlight));
  document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${name}`));
  setMobileNavOpen(false);
  if (name === 'overview') {
    if (state.overview) setOverviewTab(state.overviewTab || 'trends', { scrollTop: false });
    else activateViewTab('overview', state.overviewTab || 'trends', { scrollTop: false });
  } else if (name === 'security') {
    if (state.loadedDomains.has('security')) setSecurityTab(state.securityTab || 'policy', { scrollTop: false });
    else activateViewTab('security', state.securityTab || 'policy', { scrollTop: false });
  } else if (name === 'alerts') {
    activateViewTab('alerts', state.alertsTab || 'email', { scrollTop: false });
    renderNotifySettings();
    renderWebhooks();
    renderEmailSettings(false);
    renderMonitorSettings(false);
    renderAlertsPostureStrip();
    renderNotificationHistory();
    if (!initial && state.loadedDomains.has('alerts')) {
      loadNotificationHistory({ background: true }).catch(() => {});
    }
  }
  // The initial refresh already waits for these requests.
  if (!initial) {
    Promise.all(loadViewDomains(name, { background: true })).catch((e) => {
      if (!e.staleSession && e.status !== 401 && state.currentView === name) {
        toast('加载失败：' + humanizeError(e.message), 'err');
      }
    });
  }
  if (name === 'logs') {
    renderLiveLogs();
  }
  if (name === 'manual') {
    renderManualCurrent();
  }
  if (VIEW_TITLES[name]) setBreadcrumb([{ label: VIEW_TITLES[name] }]);
}

function buildManualLiveCtx() {
  const autostart = Boolean(state.generalSettings?.autostart?.enabled);
  const servers = Array.isArray(state.servers) ? state.servers.length : 0;
  const jobs = Array.isArray(state.jobs) ? state.jobs.length : 0;
  const alerts =
    Number(state.overview?.notifications_count ?? 0) ||
    (state.webhooks?.length || 0) + (state.emailSettings?.enabled ? 1 : 0);
  return { autostart, servers, jobs, alerts };
}

function renderManualCurrent(extra = {}) {
  renderManualView({
    topic: state.manualTopic,
    query: state.manualQuery,
    os: state.manualOs,
    liveCtx: buildManualLiveCtx(),
    ...extra,
  });
}

function openManualView(topic = null) {
  const nextTopic = topic || state.manualTopic || 'quickstart';
  state.manualTopic = nextTopic;
  state.manualQuery = '';
  switchView('manual', 'manual');
  renderManualCurrent({
    query: '',
    focusTopicId: nextTopic !== 'all' ? nextTopic : null,
  });
  if (nextTopic && nextTopic !== 'all') {
    requestAnimationFrame(() => {
      document.getElementById(`manual-topic-${nextTopic}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  }
}

function jumpFromManual(view, scrollId = '') {
  if (!view) return;
  if (view === 'jobs') openJobsList();
  else if (view === 'servers') openServersView();
  else if (view === 'files') openFilesView();
  else switchView(view);
  if (scrollId) {
    requestAnimationFrame(() => {
      revealElementInTab(scrollId, getTabActivator(view), { scroll: true, block: 'center' });
    });
  }
}

function openJobsList() {
  switchView('jobs', 'jobs');
  renderJobsSurface();
}

function openServersView(serverId = null, initialTab = null, logPath = '') {
  switchView('servers', 'servers');
  if (initialTab) {
    if (serverId) state.selectedServerId = serverId;
    const cur = getSelectedServer();
    if (cur && isWindowsOs(cur) && cur.access_mode !== 'rdp_direct') {
      loadServerRdpStatus(cur.id, { background: true });
    }
    if (initialTab === 'logs') openServerLogsForPath(serverId || cur?.id, logPath);
    else setServerSubTab(initialTab);
    return;
  }
  if (serverId) {
    selectServer(serverId, true);
  } else {
    renderServersView();
    const cur = getSelectedServer();
    if (cur && isWindowsOs(cur) && cur.access_mode !== 'rdp_direct') {
      loadServerRdpStatus(cur.id, { background: true });
    }
    if (cur && cur.access_mode !== 'rdp_direct' && state.serverSubTab === 'monitor' && !state.serverMetrics[cur.id] && !state.serverMetricsLoading[cur.id]) {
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
      openFilesForServer(cur.id, initialPath);
    } else {
      renderFilesView();
    }
  }
}

function findServerIdForJob(jobId) {
  const job = state.jobs.find((x) => x.config.id === jobId)?.config;
  if (!job) return null;
  const matches = state.servers.filter((s) =>
    s.source === 'managed' &&
    s.ssh.host.toLowerCase() === job.ssh.host.toLowerCase() &&
    Number(s.ssh.port) === Number(job.ssh.port),
  );
  if (!matches.length) return null;
  const exactUser = matches.find((s) => s.ssh.username === job.ssh.username);
  return (exactUser || matches[0]).id;
}

function openJobEditorFromServer(serverId, remotePath = null) {
  const srv = state.servers.find((s) => s.id === serverId);
  openJobEditor(null, null);
  if (srv) {
    applySshToJobForm(srv.ssh, displayName(srv), remotePath || srv.default_path || null, srv.os);
  }
}

function setJobsPageTab(tab) {
  state.jobsPageTab = tab;
  document.querySelectorAll('#jobs-page-tabs .u-tab').forEach((b) => b.classList.toggle('active', b.dataset.jtab === tab));
  document.getElementById('jobs-toolbar')?.classList.toggle('hidden', tab === 'templates');
  document.getElementById('jobs-tpl-toolbar')?.classList.toggle('hidden', tab !== 'templates');
  renderJobsSurface();
}

function renderCurrentJobDetail() {
  return renderJobDetail(openJobsList, (job) => findServerIdForJob(job.id));
}

let backupsLoadSeq = 0;
let trashLoadSeq = 0;

function clearDetailInventory() {
  // Large, per-job responses and late replies should not accumulate across views.
  backupsLoadSeq++;
  trashLoadSeq++;
  state.jobBackups = {};
  state.jobDrills = {};
  state.jobTrash = {};
  state.detailPage = 0;
}

function setDetailPage(page) {
  state.detailPage = Number.isSafeInteger(page) ? Math.max(0, page) : 0;
  renderCurrentJobDetail();
  document.querySelector('#job-detail-stage .tbl-box')?.scrollTo({ top: 0 });
}

function openJobDetail(id) {
  closeModal('report-modal');
  if (state.selectedJobId !== id) {
    clearDetailInventory();
    state.detailBackupsSearch = '';
    state.detailBackupsFilter = 'all';
    state.detailBackupsTenant = 'all';
  }
  state.selectedJobId = id;
  const found = state.jobs.find((x) => x.config.id === id);
  switchView('job-detail', 'jobs');
  setBreadcrumb([
    { label: '备份任务', action: 'open-jobs-list' },
    { label: found ? found.config.name : id },
  ]);
  renderCurrentJobDetail();
  if (state.detailSubTab === 'backups') loadJobBackups(id);
  else if (state.detailSubTab === 'trash') loadJobTrash(id);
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
  const idPrev = document.getElementById('auto-id-preview');
  if (idPrev) idPrev.textContent = copyId;
  f.name.value = `${f.name.value} 副本`;
  f.local_dir.value = `~/Backups/${copyId}`;
  protectLabels(f);
  const modePill = document.getElementById('edit-mode-pill');
  if (modePill) modePill.textContent = '复制备份任务';
  updateEditBanner();
  setBreadcrumb([{ label: '备份任务', action: 'open-jobs-list' }, { label: '复制任务' }]);
}

function rangeToSinceIso(range) {
  if (!range || range === 'all') return '';
  const d = new Date();
  if (range === 'today') {
    d.setHours(0, 0, 0, 0);
    return d.toISOString();
  }
  const days = range === '7d' ? 7 : range === '30d' ? 30 : 0;
  if (!days) return '';
  return new Date(Date.now() - days * 86400 * 1000).toISOString();
}

/* Data Loaders */
let lastServersSnap = '';

async function loadServers(opts = {}) {
  const servers = await api.listServers(opts);
  const snap = JSON.stringify(servers);
  state.loadedDomains.add('servers');
  // A routine refresh must not replace active controls, scroll positions or selections.
  if (opts.background && snap === lastServersSnap) {
    return;
  }
  lastServersSnap = snap;
  state.servers = servers;
  renderServersView();
  renderOverviewServers();
  syncFilesServerSelect();
  if (state.currentView === 'files' && !state.filesHistory.length && !state.filesLoading) {
    renderFilesView();
  }
  if (state.currentView === 'jobs' && state.loadedDomains.has('jobs')) {
    renderJobsSurface();
  }
  if (state.currentView === 'manual') {
    renderManualCurrent();
  }
}

async function loadOverview(opts = {}) {
  state.overview = await api.getOverview(opts);
  if (state.overview?.active_progress) {
    state.liveProgress = Object.assign({}, state.overview.active_progress);
  }
  if (typeof state.overview?.allow_remote_delete === 'boolean') {
    const prevAllowDelete = state.securitySettings.allow_remote_delete;
    state.securitySettings.allow_remote_delete = state.overview.allow_remote_delete;
    if (prevAllowDelete !== state.overview.allow_remote_delete) {
      syncDeleteLockUI();
    }
  }
  if (Array.isArray(state.overview?.compatibility_warnings)) {
    state.compatibilityWarnings = state.overview.compatibility_warnings;
  }
  renderOverviewChrome();
}

let lastJobsSnap = '';
let lastRunsSnap = '';
let lastTransfersSnap = '';
let bgRefreshPromise = null;

async function loadJobs(opts = {}) {
  const jobs = await api.listJobs(opts);
  const snap = JSON.stringify(jobs);
  const hasRunning = jobs.some((x) => x.running);
  if (opts.background && !hasRunning && snap === lastJobsSnap) return;
  lastJobsSnap = snap;
  state.jobs = jobs;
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

  for (const id of ['runs-job-filter', 'transfers-job-filter', 'log-job-filter']) {
    const sel = document.getElementById(id);
    if (!sel) continue;
    const cur = sel.value;
    sel.innerHTML =
      '<option value="">全部任务</option>' +
      state.jobs.map((x) => `<option value="${esc(x.config.id)}">${esc(displayName(x.config))}</option>`).join('');
    sel.value = cur;
    syncCustomSelect(sel);
  }
  state.loadedDomains.add('jobs');
  renderJobsSurface();
  if (state.currentView === 'job-detail' && state.selectedJobId) {
    renderCurrentJobDetail();
  }
  if (state.currentView === 'servers' && state.loadedDomains.has('servers')) {
    renderServersView();
  }
  if (state.currentView === 'manual') {
    renderManualCurrent();
  }
  renderOverviewQuickJobs();
  renderOverviewStorageAndUpcoming();
  renderOverviewAlerts();
}

let runsLoadSeq = 0;
let transfersLoadSeq = 0;

async function loadRuns(opts = {}) {
  const jid = document.getElementById('runs-job-filter')?.value || '';
  const status = document.getElementById('runs-status-filter')?.value || '';
  const range = document.getElementById('runs-range-filter')?.value || 'all';
  const search = (document.getElementById('runs-search')?.value || '').trim();
  const since = rangeToSinceIso(range);
  const pageSize = state.runsPageSize || 20;
  const page = state.runsPage || 0;
  const offset = page * pageSize;
  const seq = ++runsLoadSeq;

  const [recentAll, paged] = await Promise.all([
    api.listRuns('', 100, opts),
    api.listRunsPaged({ jobId: jid, status, since, search, limit: pageSize, offset }, opts),
  ]);
  if (seq !== runsLoadSeq) {
    return;
  }
  const items = Array.isArray(paged?.items) ? paged.items : [];
  const snap = `${jid}|${status}|${range}|${search}|${page}|${pageSize}|${JSON.stringify(recentAll)}|${JSON.stringify(paged)}`;
  state.loadedDomains.add('runs');
  if (opts.background && snap === lastRunsSnap) return;
  lastRunsSnap = snap;
  state.allRuns = Array.isArray(recentAll) ? recentAll : [];
  state.runs = items;
  state.runsTotal = Number(paged?.total || items.length);
  state.runsSummary = paged?.summary || null;
  renderRunsTable();
  renderOverviewRunsAndChart();
  if (state.currentView === 'jobs' && state.loadedDomains.has('jobs')) {
    renderJobsSurface();
  }
  if (state.currentView === 'job-detail' && state.selectedJobId) {
    renderCurrentJobDetail();
  }
}

async function loadTransfers(opts = {}) {
  const jid = document.getElementById('transfers-job-filter')?.value || '';
  const status = document.getElementById('transfers-status-filter')?.value || '';
  const range = document.getElementById('transfers-range-filter')?.value || 'all';
  const search = (document.getElementById('transfers-search')?.value || '').trim();
  const encOnly = Boolean(document.getElementById('transfers-enc-only-btn')?.classList.contains('active'));
  const since = rangeToSinceIso(range);
  const pageSize = state.transfersPageSize || 20;
  const page = state.transfersPage || 0;
  const offset = page * pageSize;
  const seq = ++transfersLoadSeq;

  const paged = await api.listTransfersPaged(
    { jobId: jid, status, since, search, encryptedOnly: encOnly, limit: pageSize, offset },
    opts,
  );
  if (seq !== transfersLoadSeq) {
    return;
  }
  const items = Array.isArray(paged?.items) ? paged.items : [];
  const snap = `${jid}|${status}|${range}|${search}|${encOnly}|${page}|${pageSize}|${JSON.stringify(paged)}`;
  state.loadedDomains.add('transfers');
  if (opts.background && snap === lastTransfersSnap) return;
  lastTransfersSnap = snap;
  state.transfers = items;
  state.transfersTotal = Number(paged?.total || items.length);
  state.transfersSummary = paged?.summary || null;
  renderTransfersTable();
}

async function loadNotificationHistory(opts = {}) {
  const resp = await api.listNotificationHistory(30, opts).catch(() => ({ items: state.notifyHistory }));
  state.notifyHistory = Array.isArray(resp?.items) ? resp.items : [];
  renderNotificationHistory();
  renderAlertsPostureStrip();
}

async function loadSecurity(opts = {}) {
  const [secInfo, keys, secSettings, generalSettings, auditResp, checkupResp, sshKeysResp, localBackupResp, hotUpdateResp] = await Promise.all([
    api.listSecrets(opts),
    api.listHostKeys(opts),
    api.getSecuritySettings(opts).catch(() => state.securitySettings),
    api.getGeneralSettings(opts).catch(() => state.generalSettings),
    api.listAuditLogs(80, opts).catch(() => ({ items: state.auditLogs, compatibility_warnings: state.compatibilityWarnings })),
    api.securityCheckup(opts).catch(() => state.securityCheckup),
    api.listLocalSshKeys(opts).catch(() => ({ keys: state.localSshKeys })),
    api.listLocalBackups(opts).catch(() => ({ status: state.localBackupStatus, backups: state.localBackups })),
    api.getHotUpdateStatus(opts).catch(() => state.hotUpdateStatus),
  ]);
  state.securitySettings = Object.assign({}, state.securitySettings, secSettings);
  state.generalSettings = Object.assign({}, state.generalSettings, generalSettings);
  if (hotUpdateResp && typeof hotUpdateResp === 'object') {
    state.hotUpdateStatus = hotUpdateResp;
    if (hotUpdateResp.last_check) state.hotUpdateCheck = hotUpdateResp.last_check;
  }
  if (localBackupResp && typeof localBackupResp === 'object') {
    state.localBackupStatus = localBackupResp.status || state.localBackupStatus;
    if (Array.isArray(localBackupResp.backups)) state.localBackups = localBackupResp.backups;
  }
  if (typeof secSettings?.idle_timeout_secs === 'number' && state.sessionInfo) {
    state.sessionInfo.idle_timeout_secs = secSettings.idle_timeout_secs;
  }
  if (typeof secSettings?.password_protection_enabled === 'boolean') {
    if (state.authMeta) {
      state.authMeta.password_protection_enabled = secSettings.password_protection_enabled;
      state.authMeta.password_protection_effective = secSettings.password_protection_effective !== false;
    }
    const lockBtn = document.getElementById('btn-lock-console');
    if (lockBtn) {
      lockBtn.title = secSettings.password_protection_enabled ? '立即锁定管理台' : '隐藏控制台（密码保护已关闭）';
    }
  }
  if (typeof secSettings?.can_disable_password_protection === 'boolean' && state.authMeta) {
    state.authMeta.can_disable_password_protection = secSettings.can_disable_password_protection;
  }
  if (typeof secSettings?.lock_on_refresh === 'boolean') {
    if (state.authMeta) state.authMeta.lock_on_refresh = secSettings.lock_on_refresh;
    if (isUnlocked) {
      if (isLockOnRefreshEnabled()) purgeTabSession();
      else persistTabSession(state.sessionInfo);
    }
  }
  if (typeof secSettings?.auto_lock_enabled === 'boolean') {
    if (state.authMeta) state.authMeta.auto_lock_enabled = secSettings.auto_lock_enabled;
    resetClientIdleTimer();
  }
  state.auditLogs = Array.isArray(auditResp?.items) ? auditResp.items : [];
  state.compatibilityWarnings = Array.isArray(auditResp?.compatibility_warnings) ? auditResp.compatibility_warnings : [];
  state.securityCheckup = checkupResp || null;
  state.localSshKeys = Array.isArray(sshKeysResp?.keys) ? sshKeysResp.keys : state.localSshKeys;
  state.loadedDomains.add('security');
  renderSecurity(secInfo, keys);
  syncDeleteLockUI();
}

function rerenderAllVisibleForPrivacy() {
  renderOverviewChrome();
  renderOverviewQuickJobs();
  renderOverviewStorageAndUpcoming();
  renderOverviewRunsAndChart();
  renderOverviewServers();
  renderJobsSurface();
  renderServersView();
  syncFilesServerSelect();
  renderFilesView();
  refreshCommandHelpUI();
  renderRunsTable();
  renderTransfersTable();
  renderWebhooks();
  renderLiveLogs();
  if (state.currentView === 'job-detail' && state.selectedJobId) renderCurrentJobDetail();
  if (state.currentView === 'job-edit') updateEditBanner();
  if (state.currentView === 'security') loadSecurity({ background: true }).catch(() => {});
  for (const id of ['runs-job-filter', 'transfers-job-filter', 'log-job-filter']) {
    const sel = document.getElementById(id);
    if (!sel) continue;
    const cur = sel.value;
    sel.innerHTML =
      '<option value="">全部任务</option>' +
      state.jobs.map((x) => `<option value="${esc(x.config.id)}">${esc(displayName(x.config))}</option>`).join('');
    sel.value = cur;
    syncCustomSelect(sel);
  }
}

async function loadWebhooks(opts = {}) {
  const before = state.notifySettings;
  const [hooks, ns, emailCfg, monResp, histResp] = await Promise.all([
    api.listWebhooks(opts),
    api.getNotifySettings(opts).catch(() => state.notifySettings),
    api.getEmailSettings(opts).catch(() => state.emailSettings),
    api.getMonitorSettings(opts).catch(() => null),
    api.listNotificationHistory(30, opts).catch(() => ({ items: state.notifyHistory })),
  ]);
  state.webhooks = hooks;
  // A poll started before a successful save must not overwrite it.
  if (state.notifySettings === before) state.notifySettings = ns;
  if (emailCfg) state.emailSettings = emailCfg;
  if (monResp) {
    if (monResp.config) state.monitorSettings = monResp.config;
    if (monResp.status) state.monitorStatus = monResp.status;
  }
  state.notifyHistory = Array.isArray(histResp?.items) ? histResp.items : state.notifyHistory;
  state.loadedDomains.add('alerts');
  renderWebhooks();
  renderNotifySettings();
  renderEmailSettings(false);
  renderMonitorSettings(false);
  renderNotificationHistory();
  renderAlertsPostureStrip();
}

async function loadJobBackups(id, opts = {}) {
  if (state.currentView !== 'job-detail' || state.selectedJobId !== id) return;
  const seq = ++backupsLoadSeq;
  try {
    const [backups, drillsResp] = await Promise.all([
      api.listJobBackups(id, opts),
      api.listJobDrills(id, opts).catch(() => ({ items: state.jobDrills[id] || [] })),
    ]);
    if (seq !== backupsLoadSeq || state.currentView !== 'job-detail' || state.selectedJobId !== id) return;
    state.jobBackups[id] = backups;
    state.jobDrills[id] = Array.isArray(drillsResp?.items) ? drillsResp.items : [];
    renderCurrentJobDetail();
  } catch (e) {
    if (!e.staleSession && seq === backupsLoadSeq) toast(e.message, 'err');
  }
}

async function loadJobTrash(id, opts = {}) {
  if (state.currentView !== 'job-detail' || state.selectedJobId !== id) return;
  const seq = ++trashLoadSeq;
  try {
    const trash = await api.listJobTrash(id, opts);
    if (seq !== trashLoadSeq || state.currentView !== 'job-detail' || state.selectedJobId !== id) return;
    state.jobTrash[id] = trash;
    renderCurrentJobDetail();
  } catch (e) {
    if (!e.staleSession && seq === trashLoadSeq) toast(e.message, 'err');
  }
}

/* =========================================================================
 * S1–S4 Per-Page Session Lifecycle, Zero-Flash Gate, Idle/Visibility Lock & Step-Up
 * ========================================================================= */
let isUnlocked = false;
let loginAttemptGen = 0;
let gateSetupGen = 0;
let gateStatusGen = 0;
let gateRetryTimer = null;
let pendingRecoveryMissedNotice = false;
let pollTimer = null;
let idleTimer = null;
let sleepWatchTimer = null;
let lastTickMs = 0;
let idleDeadline = 0;
let lastActivityPing = 0;
let sessionCheck = null;
let resumeFocus = null;
let pendingHostProbe = null;
let stepUpResolver = null;
let stepUpContext = null;

const ROTATE_RECOVERY_HINT =
  '离开页面时已自动清除一次性恢复码；若尚未保存，请在本机终端执行 mavltbackup admin rotate-recovery-code 重新签发。';

function setRecoveryCodeBanner(code = '') {
  const box = document.getElementById('gate-recovery-code-box');
  const val = document.getElementById('gate-recovery-code-val');
  if (!box || !val) {
    return;
  }
  const trimmed = String(code || '').trim();
  if (!trimmed) {
    val.textContent = '';
    box.classList.add('hidden');
    return;
  }
  val.textContent = trimmed;
  box.classList.remove('hidden');
}

function resetSubmitButton(id) {
  const btn = document.getElementById(id);
  btn.disabled = false;
  btn.classList.remove('is-loading');
}

function wipeLockedGateSensitiveDOM({ leftPage = false } = {}) {
  gateSetupGen += 1;
  loginAttemptGen += 1;
  const pendingLogin = document.getElementById('gate-login-submit').disabled;
  resetSubmitButton('gate-login-submit');
  if (leftPage && pendingLogin) setGateNotice('页面已离开，请重新登录。', 'warn');
  const recBox = document.getElementById('gate-recovery-code-box');
  const recVal = document.getElementById('gate-recovery-code-val');
  const hadRecovery = Boolean(recBox && !recBox.classList.contains('hidden') && recVal?.textContent?.trim());
  setRecoveryCodeBanner('');
  for (const id of ['gate-password-input', 'gate-pairing-input', 'gate-new-pwd', 'gate-new-pwd2']) {
    const el = document.getElementById(id);
    if (el && 'value' in el) {
      el.value = '';
    }
  }
  document.querySelectorAll('.pw-eye.showing').forEach(togglePasswordVisibility);
  document.getElementById('gate-login-form')?.reset();
  document.getElementById('gate-setup-form')?.reset();
  if (leftPage && hadRecovery) {
    pendingRecoveryMissedNotice = true;
    setGateNotice(ROTATE_RECOVERY_HINT, 'warn');
  }
}

function clearGateRetryTimer() {
  if (gateRetryTimer) {
    clearTimeout(gateRetryTimer);
    gateRetryTimer = null;
  }
}

function setGateNotice(msg = '', level = '') {
  const el = document.getElementById('auth-gate-notice');
  if (!el) {
    return;
  }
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
  if (legacyEl) {
    legacyEl.classList.toggle('hidden', !meta?.legacy_token_migrated);
  }

  const badge = document.getElementById('auth-gate-badge');
  const offlineP = document.getElementById('gate-offline-panel');
  const bypassP = document.getElementById('gate-bypass-panel');
  const readyP = document.getElementById('gate-ready-panel');
  const uninitP = document.getElementById('gate-uninit-panel');
  const corruptP = document.getElementById('gate-corrupt-panel');
  const setupForm = document.getElementById('gate-setup-form');
  const corruptMsg = document.getElementById('gate-corrupt-msg');

  offlineP?.classList.add('hidden');
  bypassP?.classList.add('hidden');
  readyP?.classList.add('hidden');
  uninitP?.classList.add('hidden');
  corruptP?.classList.add('hidden');

  const st = meta?.auth_state || 'uninitialized';
  if (st !== 'corrupted' && meta?.password_protection_effective === false) {
    if (badge) {
      badge.className = 'inline-badge warn';
      badge.textContent = '密码保护已关';
    }
    bypassP?.classList.remove('hidden');
  } else if (st === 'ready') {
    if (badge) {
      badge.className = 'inline-badge ok';
      badge.textContent = '已锁定';
    }
    readyP?.classList.remove('hidden');
    document.getElementById('gate-password-input')?.focus();
  } else if (st === 'corrupted') {
    if (badge) {
      badge.className = 'inline-badge err';
      badge.textContent = '认证资料异常';
    }
    corruptP?.classList.remove('hidden');
    if (corruptMsg && meta?.notice) {
      corruptMsg.textContent = meta.notice;
    }
  } else {
    if (badge) {
      badge.className = 'inline-badge warn';
      badge.textContent = '待本机初始化';
    }
    uninitP?.classList.remove('hidden');
    if (setupForm) {
      setupForm.classList.toggle('hidden', !meta?.has_pairing_code);
    }
  }
}

function isPasswordProtectionEnabled() {
  if (typeof state.securitySettings?.password_protection_enabled === 'boolean') return state.securitySettings.password_protection_enabled;
  if (typeof state.authMeta?.password_protection_enabled === 'boolean') return state.authMeta.password_protection_enabled;
  return true;
}

function isLockOnRefreshEnabled() {
  if (!isPasswordProtectionEnabled()) return false;
  if (typeof state.securitySettings?.lock_on_refresh === 'boolean') return state.securitySettings.lock_on_refresh;
  if (typeof state.authMeta?.lock_on_refresh === 'boolean') return state.authMeta.lock_on_refresh;
  return true;
}

function isAutoLockEnabled() {
  if (!isPasswordProtectionEnabled()) return false;
  if (typeof state.securitySettings?.auto_lock_enabled === 'boolean') return state.securitySettings.auto_lock_enabled;
  if (typeof state.authMeta?.auto_lock_enabled === 'boolean') return state.authMeta.auto_lock_enabled;
  return true;
}

async function enterLocalBypassSession(generation = gateStatusGen) {
  try {
    const res = await api.authLocalSession(getPageId());
    if (generation !== gateStatusGen || isUnlocked || document.hidden) {
      if (res?.session_token) {
        await api.revokeLateLogin(res.session_token).catch(() => {});
      }
      return false;
    }
    await unlockConsole(res);
    return true;
  } catch (e) {
    if (generation === gateStatusGen && !isUnlocked) {
      setGateNotice(`免密码本机会话进入失败：${e.message}`, 'err');
    }
    return false;
  }
}

async function bootAuthGate(noticeText = '', noticeLevel = '') {
  clearGateRetryTimer();
  document.getElementById('gate-offline-panel')?.classList.add('hidden');
  const generation = ++gateStatusGen;
  const useMissedNotice = !noticeText && pendingRecoveryMissedNotice;
  if (useMissedNotice) {
    pendingRecoveryMissedNotice = false;
    setGateNotice(ROTATE_RECOVERY_HINT, 'warn');
  } else if (noticeText) {
    setGateNotice(noticeText, noticeLevel);
  } else {
    setGateNotice('');
  }
  try {
    const meta = await api.authStatus();
    if (generation !== gateStatusGen || isUnlocked) return;
    state.authMeta = meta;
    state.securitySettings.password_protection_enabled = meta.password_protection_enabled !== false;
    state.securitySettings.can_disable_password_protection = meta.can_disable_password_protection !== false;
    state.securitySettings.lock_on_refresh = meta.lock_on_refresh !== false;
    state.securitySettings.auto_lock_enabled = meta.auto_lock_enabled !== false;

    if (meta.auth_state !== 'corrupted' && meta.password_protection_effective === false) {
      purgeTabSession();
      if (!noticeText && !useMissedNotice) {
        const entered = await enterLocalBypassSession(generation);
        if (entered || generation !== gateStatusGen || isUnlocked) return;
      }
      renderAuthGateFromMeta(meta);
      return;
    }

    if (meta.auth_state === 'ready' && meta.lock_on_refresh === false && !noticeText && !useMissedNotice) {
      const saved = readTabSession();
      if (saved && adoptPageId(saved.page_id)) {
        setPageSession(saved.token);
        try {
          const ping = await api.authPing(undefined, { silentAuth: true });
          if (generation !== gateStatusGen || isUnlocked) return;
          if (!ping?.ok) throw new Error('session invalid');
          await unlockConsole({
            session_token: saved.token,
            session_id: ping.session_id || saved.session_id,
            auth_method: saved.auth_method || 'password',
            idle_timeout_secs: meta.idle_timeout_secs,
            expires_at: saved.expires_at,
            lock_on_refresh: false,
            auto_lock_enabled: meta.auto_lock_enabled !== false,
          });
          return;
        } catch {
          clearPageSession();
          rotatePageId();
        }
      } else if (saved) {
        purgeTabSession();
      }
    } else if (meta.lock_on_refresh !== false) {
      purgeTabSession();
    }

    renderAuthGateFromMeta(meta);
    if (!noticeText && !useMissedNotice && meta.notice && meta.auth_state === 'ready') {
      setGateNotice(meta.notice, '');
    }
  } catch (e) {
    if (generation === gateStatusGen && !isUnlocked) {
      document.getElementById('gate-offline-panel')?.classList.remove('hidden');
      setGateNotice(`无法获取服务认证状态：${e.message}（4 秒后自动重试）`, 'err');
      gateRetryTimer = setTimeout(() => {
        gateRetryTimer = null;
        if (generation === gateStatusGen && !isUnlocked) {
          bootAuthGate();
        }
      }, 4000);
    }
  }
}

function updateIdlePill() {
  const el = document.getElementById('sb-idle-pill');
  if (!el) return;
  if (!isUnlocked || !isAutoLockEnabled() || !idleDeadline) {
    el.textContent = '';
    el.classList.remove('warn');
    return;
  }
  const rem = Math.max(0, Math.ceil((idleDeadline - Date.now()) / 1000));
  if (rem >= 3600) {
    el.textContent = `${Math.floor(rem / 3600)}h${Math.floor((rem % 3600) / 60)}m`;
  } else {
    el.textContent = `${Math.floor(rem / 60)}:${String(rem % 60).padStart(2, '0')}`;
  }
  el.classList.toggle('warn', rem <= 60);
}

function resetClientIdleTimer() {
  if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
  if (!isUnlocked || !isAutoLockEnabled()) {
    idleDeadline = 0;
    updateIdlePill();
    return;
  }
  const secs = Math.max(30, Number(state.sessionInfo?.idle_timeout_secs || state.authMeta?.idle_timeout_secs || 300));
  idleDeadline = Date.now() + secs * 1000;
  updateIdlePill();
  idleTimer = setTimeout(() => {
    if (isUnlocked && isAutoLockEnabled()) {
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
    if (isUnlocked && !document.hidden) updateIdlePill();
    // Timer throttling and OS pickers can delay a tick. Ask the server before discarding work.
    if (isUnlocked && !document.hidden && drift > 4500) checkPageSession(isAutoLockEnabled());
  }, 1500);
}

function coverWorkspace() {
  hidePrivateValues();
  if (document.body.inert) return;
  resumeFocus = document.activeElement;
  document.body.inert = true;
  document.querySelectorAll('.pw-eye.showing').forEach(togglePasswordVisibility);
}

function clearSessionCheck() {
  sessionCheck?.abort();
  sessionCheck = null;
}

// Visibility, focus, timer lag and SSE disconnects share one read-only check.
// A response from before hiding, logout or a new login cannot uncover the page.
async function checkPageSession(cover = false) {
  if (!isUnlocked || document.hidden) return;
  if (isAutoLockEnabled() && idleDeadline && Date.now() >= idleDeadline) return lockConsole('idle');
  if (cover) coverWorkspace();
  if (sessionCheck) return;
  const check = sessionCheck = new AbortController();
  const current = () => sessionCheck === check && isUnlocked && !document.hidden;
  for (let attempt = 0; attempt < 3; attempt++) {
    const timeout = new AbortController();
    const cancel = () => timeout.abort();
    check.signal.addEventListener('abort', cancel, { once: true });
    const timer = setTimeout(cancel, 3000);
    try {
      const status = await api.authPing(timeout.signal);
      if (!current()) return;
      if (!status.ok || status.session_id !== state.sessionInfo.session_id) {
        return lockConsole('expired');
      }
      if (isAutoLockEnabled() && idleDeadline && Date.now() >= idleDeadline) return lockConsole('idle');
      sessionCheck = null;
      lastTickMs = Date.now();
      document.body.inert = false;
      const focus = resumeFocus;
      resumeFocus = null;
      if (focus?.isConnected) focus.focus({ preventScroll: true });
      if (!sseClient.isActive()) sseClient.connect();
      // Only resume progress reads after the restored page has passed its session check.
      resumeBackgroundUploadPolling();
      return;
    } catch (e) {
      if (!current()) return;
      if (e.status === 401 || e.status === 403) return lockConsole('expired');
      coverWorkspace();
    } finally {
      clearTimeout(timer);
      check.signal.removeEventListener('abort', cancel);
    }
    if (attempt < 2) await new Promise((resolve) => setTimeout(resolve, 450 * (attempt + 1)));
    if (!current()) return;
  }
  lockConsole('offline');
}

function wipeSensitiveDOM() {
  pendingViewLoads.clear();
  lastServersSnap = '';
  lastJobsSnap = '';
  lastRunsSnap = '';
  lastTransfersSnap = '';
  bgRefreshPromise = null;
  resetServerRenderCache();
  clearPrivateValues();
  clearNotifyAction();
  resetAlertFormsDirty();
  for (const [id, val] of [
    ['cnt-all', '0'],
    ['cnt-enabled', '0'],
    ['cnt-failed', '0'],
    ['badge-jobs', '0'],
    ['badge-servers', '0'],
    ['badge-backups', '0'],
    ['badge-alerts', '0'],
    ['log-count-label', '共 0 条'],
    ['sb-summary', '连接中…'],
  ]) {
    const el = document.getElementById(id);
    if (el) {
      el.textContent = val;
    }
  }
  for (const id of ['job-form', 'secret-form', 'webhook-form', 'email-settings-form', 'monitor-settings-form', 'trust-host-form', 'file-op-form', 'decrypt-backup-form', 'log-export-form', 'win-setup-form']) {
    document.getElementById(id)?.reset();
  }
  // Hidden input values are also their defaults, so form.reset() alone retains references.
  for (const name of ['password_ref', 'passphrase_ref']) document.getElementById('job-form')[name].value = '';
  for (const id of ['files-server-select', 'runs-job-filter', 'transfers-job-filter', 'log-job-filter']) {
    const select = document.getElementById(id);
    if (!select) continue;
    select.replaceChildren();
    syncCustomSelect(select);
  }
  const clearHtmlIds = [
    'stage-breadcrumb', 'job-detail-stage', 'draft-prev-list', 'draft-ssh-status', 'draft-prev-hint',
    'job-enc-key-chips', 'detected-keys-row', 'reuse-server-row', 'cmd-list', 'cmd-match-count', 'report-title', 'report-sub', 'report-footer',
    'confirm-title', 'confirm-desc', 'stepup-action-desc', 'ft-title', 'ft-path', 'ft-meta', 'fp-sub',
    'fe-path', 'fi-title', 'files-status-bar', 'rb-summary', 'fm-up-title', 'fm-up-meta', 'sb-idle-pill',
    'toast-stack',
    'jobs-surface',
    'jobs-telemetry-inline',
    'jobs-attr-pills',
    'servers-list-panel',
    'srv-list-count',
    'srv-group-chips',
    'servers-ops-stage',
    'servers-fleet-stage',
    'srv-fleet-hint',
    'decrypt-modal-sub',
    'decrypt-key-hint',
    'decrypt-result-box',
    'sec-local-disk-badge',
    'sec-hot-update-badge',
    'sec-hot-update-meta',
    'sec-hot-update-result',
    'sec-local-backup-badge',
    'sec-local-backup-meta',
    'sec-local-backups-tbody',
    'files-main-surface',
    'files-breadcrumbs',
    'fm-sidebar',
    'fm-term-scroll',
    'fm-term-ac-popup',
    'fm-term-rev-bar',
    'fm-help-drawer-body',
    'fm-help-modal-body',
    'fch-sub',
    'live-log-box',
    'runs-tbody', 'runs-summary-bar', 'runs-kpi-grid', 'runs-pager',
    'transfers-tbody', 'transfers-summary-bar', 'transfers-kpi-grid', 'transfers-pager',
    'alerts-posture-strip', 'alerts-history-tbody', 'alerts-history-count',
    'secrets-list', 'secrets-meta', 'ssh-keys-list',
    'hostkeys-tbody',
    'sec-audit-tbody',
    'sec-checkup-box',
    'sec-compat-warnings',
    'sec-posture-strip',
    'sec-auth-summary',
    'ov-alert-strip',
    'ov-chart-summary',
    'ov-storage-box',
    'ov-upcoming-list',
    'ov-runs-tbody',
    'ov-quick-jobs',
    'ov-env-inline',
    'ov-servers-grid',
    'ov-posture',
    'ov-pulse-chart',
    'webhooks-grid',
    'monitor-servers-list',
    'email-test-result',
    'monitor-run-result',
    'monitor-meta-line',
    'report-body',
    'fp-body',
    'rb-list',
    'hostkey-probe-confirm',
    'win-setup-output',
    'ws-pubkey-chips',
    'srv-readiness-bar',
    'srv-paste-hint',
    'srv-ssh-guide',
    'job-readiness-bar',
    'job-ssh-guide',
    'fm-win-drives',
  ];
  for (const id of clearHtmlIds) {
    const el = document.getElementById(id);
    if (el) el.innerHTML = '';
  }
  const clearValIds = [
    'files-path-input', 'rb-path-input', 'cmd-input', 'fe-find-input', 'fe-replace-input',
    'files-upload-input', 'files-upload-dir-input', 'transfers-search', 'runs-search', 'audit-search',
    'fe-textarea',
    'ft-output',
    'gate-password-input',
    'gate-pairing-input',
    'gate-new-pwd',
    'gate-new-pwd2',
    'srv-log-kw',
    'srv-cfg-custom-path',
    'srv-cfg-search',
    'log-search',
    'srv-search',
    'srv-custom-cmd',
    'files-search-input',
    'fm-term-input',
    'fm-term-search-in',
    'fm-rev-input',
    'fm-help-search',
    'fch-search-input',
    'job-search',
    'detail-backups-search',
    'decrypt-output-dir',
    'decrypt-recovery-key',
    'log-export-since',
    'log-export-until',
    'log-export-keyword',
    'opt-hot-update-url',
    'opt-local-backup-dir',
  ];
  for (const id of clearValIds) {
    const el = document.getElementById(id);
    if (!el) {
      continue;
    }
    if ('value' in el) {
      el.value = '';
    } else {
      el.textContent = '';
    }
  }
  const feGutter = document.getElementById('fe-gutter');
  if (feGutter) {
    feGutter.textContent = '1';
    feGutter.dataset.lineCount = '1';
  }
  for (const id of ['fe-dirty-badge', 'fe-ro-notice', 'fe-find-bar', 'fe-loading-mask']) {
    document.getElementById(id)?.classList.add('hidden');
  }
  const errPos = document.getElementById('srv-log-err-pos');
  if (errPos) errPos.textContent = '';
  document.querySelectorAll('#log-level-filter .sr-b').forEach((b) => {
    b.classList.toggle('active', b.dataset.val === 'all');
  });
  for (const [inpId, segId] of [['runs-status-filter', 'runs-status-seg'], ['transfers-status-filter', 'transfers-status-seg']]) {
    const inp = document.getElementById(inpId);
    if (inp) inp.value = '';
    document.querySelectorAll(`#${segId} .sr-b`).forEach((b) => {
      b.classList.toggle('active', (b.dataset.status || '') === '');
    });
  }
  const encOnlyBtn = document.getElementById('transfers-enc-only-btn');
  if (encOnlyBtn) {
    encOnlyBtn.classList.remove('active');
    encOnlyBtn.setAttribute('aria-pressed', 'false');
  }
  document.querySelectorAll('.pw-eye.showing').forEach(togglePasswordVisibility);
  document.getElementById('gate-login-form')?.reset();
  document.querySelectorAll('input[type="password"]').forEach((inp) => {
    inp.value = '';
  });
}

function isDeleteStepUpAction(action) {
  return /(?:^|\.)delete\b|retention\.exec|host_key\.delete|ssh_key\.revoke|secret\.delete/.test(String(action || ''));
}

function flashStepUpNoEnterHint() {
  const hint = document.getElementById('stepup-no-enter-hint');
  if (!hint) return;
  hint.classList.remove('hidden', 'shake');
  void hint.offsetWidth;
  hint.classList.add('shake');
}

function resolveStepUpPrompt(result) {
  const res = stepUpResolver;
  stepUpResolver = null;
  if (!result) stepUpContext?.controller.abort();
  stepUpContext = null;
  resetSubmitButton('stepup-submit-btn');
  const error = document.getElementById('stepup-error');
  error.textContent = '';
  error.classList.add('hidden');
  document.getElementById('stepup-no-enter-hint')?.classList.add('hidden');
  document.getElementById('stepup-perm-disable-row')?.classList.add('hidden');
  const permChk = document.getElementById('stepup-perm-disable-chk');
  if (permChk) permChk.checked = false;
  const f = document.getElementById('stepup-form');
  if (f) {
    f.reset();
  }
  closeModal('stepup-modal');
  if (res) {
    res(result || null);
  }
}

function promptStepUpModal(action, target, msg, changeDigest = null, opts = {}) {
  return new Promise((resolve) => {
    if (stepUpResolver) resolveStepUpPrompt(null);
    stepUpResolver = resolve;
    const blockEnter = isDeleteStepUpAction(action);
    const allowPermanentDisable = Boolean(opts?.allowPermanentDisable);
    stepUpContext = {
      action,
      target,
      changeDigest,
      blockEnter,
      allowPermanentDisable,
      pointerConfirmed: false,
      controller: new AbortController(),
    };
    const desc = document.getElementById('stepup-action-desc');
    if (desc) {
      const STEP_UP_LABELS = {
        'files.upload': '上传文件',
        'files.write': '保存远端文件',
        'files.delete': '删除远端文件',
        'files.chmod': '修改文件权限',
        'files.extract': '解压远端归档',
        'ops.exec': '远端命令 / 脚本执行',
        'ops.exec.rm_wildcard': '放行高危批量删除命令 (rm * / rm -rf .)',
        'ops.rdp_web': '连接 Windows 网页远程桌面',
        'ops.rdp_tunnel': '开启 Windows 安全远程桌面隧道 (SSH-RDP)',
        'settings.general.update': '更新存储与并发设置',
        'settings.autostart.update': '更改开机自启设置',
        'hot_update.settings': '保存热更新源链接配置',
        'hot_update.apply': '下载并应用在线界面热更新',
        'hot_update.rollback': '恢复内置界面版本',
        'security.policy': '调整安全与二次校验策略',
      };
      const label = STEP_UP_LABELS[action] || action;
      desc.textContent = maskText(label) + ' · ';
      if (action.startsWith('host_key.')) desc.insertAdjacentHTML('beforeend', privateText(target, '主机地址已隐藏'));
      else desc.append(maskText(target));
      if (msg && msg !== '该高风险操作需要二次身份验证') desc.append('\n' + maskText(msg));
    }
    const hint = document.getElementById('stepup-no-enter-hint');
    if (hint) {
      hint.classList.toggle('hidden', !blockEnter);
      hint.classList.remove('shake');
    }
    const permRow = document.getElementById('stepup-perm-disable-row');
    const permChk = document.getElementById('stepup-perm-disable-chk');
    if (permRow) permRow.classList.toggle('hidden', !allowPermanentDisable);
    if (permChk) permChk.checked = false;
    const f = document.getElementById('stepup-form');
    if (f) {
      f.reset();
    }
    openModal('stepup-modal');
    f?.password?.focus();
  });
}

function lockConsole(reason = 'manual', { keepalive = false, skipServer = false } = {}) {
  const wasPasswordProtected = isPasswordProtectionEnabled();
  const wasUnlocked = isUnlocked;
  isUnlocked = false;
  clearGateRetryTimer();
  clearSessionCheck();
  resumeFocus = null;
  document.body.inert = false;
  loginAttemptGen += 1;
  gateSetupGen += 1;

  sseClient.stop();
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
  if (sleepWatchTimer) { clearInterval(sleepWatchTimer); sleepWatchTimer = null; }

  try { stopServerAutoRefresh(false); } catch {}
  try { stopServerLogFollow(false); } catch {}
  try { stopTailAutoFollow(); } catch {}
  closeImagePreview();
  try { cancelActiveUpload(); } catch {}
  try { stopBackgroundUploadPolling(); } catch {}
  try { closeContextMenu(); } catch {}
  try { closePopovers(); } catch {}
  try { closeActiveDropdown(); } catch {}
  if (stepUpResolver) {
    resolveStepUpPrompt(null);
  }
  resolveConfirm(false);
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

  closeRdpViewer(true);
  resetServerDraft();
  wipeSensitiveState();
  wipeSensitivePrefsCache();
  wipeWallpaperRuntime();
  clearTelemetryChartCache();
  resetEphemeralTerminalUI();
  clearExcludeSubdirs();
  wipeSensitiveDOM();
  wipeLockedGateSensitiveDOM({ leftPage: false });

  const noticeMap = {
    manual: ['管理台已主动锁定，当前会话已撤销。', ''],
    offline: ['暂时无法连接本机服务，已锁定工作台。请在连接恢复后重新登录。', 'warn'],
    hidden: ['当前环境无法监听系统锁屏，切出页面后已自动锁定。', 'warn'],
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
    bfcache: ['浏览器从缓存恢复页面，请重新验证身份。', 'warn'],
    expired: ['登录会话已过期或被撤销，请重新验证。', 'warn'],
    password_changed: ['管理密码已更新，全部会话已撤销，请使用新密码重新登录。', ''],
    password_protection_enabled: ['已重新开启密码保护，请使用管理密码登录。', ''],
  };
  if (reason !== 'pagehide') {
    const [text, lvl] = (reason === 'manual' && !wasPasswordProtected)
      ? ['控制台已隐藏，点击「进入控制台」可随时返回。', '']
      : (noticeMap[reason] || (wasUnlocked ? ['管理台已锁定，请重新验证。', ''] : ['', '']));
    bootAuthGate(text, lvl);
  }
}

async function submitGateLogin() {
  const form = document.getElementById('gate-login-form');
  const login = document.getElementById('gate-login-submit');
  if (isUnlocked || document.hidden || login.disabled) return;
  const password = form.password.value;
  if (!password) {
    setGateNotice('请输入独立管理密码', 'err');
    return;
  }
  const attempt = ++loginAttemptGen;
  const stale = () => document.hidden || attempt !== loginAttemptGen;
  login.disabled = true;
  login.classList.add('is-loading');
  form.password.value = '';
  form.querySelectorAll('.pw-eye.showing').forEach(togglePasswordVisibility);
  setGateNotice('正在验证管理密码…');
  try {
    const ch = await api.authChallenge('login', getPageId());
    if (stale()) return;
    const res = await api.authLogin(password, ch.challenge_id, getPageId());
    if (stale()) {
      if (res.session_token) {
        await api.revokeLateLogin(res.session_token).catch(() => {});
      }
      return;
    }
    form.reset();
    await unlockConsole(res);
  } catch (e) {
    if (!isUnlocked && !stale()) setGateNotice(e.message || '验证未通过，请重试', 'err');
  } finally {
    if (attempt === loginAttemptGen) resetSubmitButton('gate-login-submit');
  }
}

async function unlockConsole(loginResp) {
  clearGateRetryTimer();
  gateSetupGen++;
  gateStatusGen++;
  setRecoveryCodeBanner('');
  setPageSession(loginResp.session_token);
  const generation = getSessionGen();
  state.sessionInfo = {
    session_id: loginResp.session_id,
    auth_method: loginResp.auth_method,
    idle_timeout_secs: loginResp.idle_timeout_secs,
    expires_at: loginResp.expires_at,
  };
  if (typeof loginResp.password_protection_enabled === 'boolean') {
    state.securitySettings.password_protection_enabled = loginResp.password_protection_enabled;
    if (state.authMeta) {
      state.authMeta.password_protection_enabled = loginResp.password_protection_enabled;
      state.authMeta.password_protection_effective = loginResp.password_protection_effective !== false;
    }
  }
  const lockBtn = document.getElementById('btn-lock-console');
  if (lockBtn) {
    lockBtn.title = isPasswordProtectionEnabled() ? '立即锁定管理台' : '隐藏控制台（密码保护已关闭）';
  }
  if (typeof loginResp.lock_on_refresh === 'boolean') {
    state.securitySettings.lock_on_refresh = loginResp.lock_on_refresh;
    if (state.authMeta) state.authMeta.lock_on_refresh = loginResp.lock_on_refresh;
  }
  if (typeof loginResp.auto_lock_enabled === 'boolean') {
    state.securitySettings.auto_lock_enabled = loginResp.auto_lock_enabled;
    if (state.authMeta) state.authMeta.auto_lock_enabled = loginResp.auto_lock_enabled;
  }
  if (!isLockOnRefreshEnabled()) {
    persistTabSession(state.sessionInfo);
  } else {
    purgeTabSession();
  }
  isUnlocked = true;

  const pwdInput = document.getElementById('gate-password-input');
  if (pwdInput) pwdInput.value = '';

  resetClientIdleTimer();
  lastActivityPing = Date.now();
  startSleepWatchdog();
  await hydratePreferencesFromDb(api);
  if (!isUnlocked || generation !== getSessionGen()) return;
  applyHydratedPreferences();
  // Keep only the section name across a real lock. Never auto-connect to an SSH host.
  const parent = { 'server-edit': 'servers', 'job-edit': 'jobs', 'job-detail': 'jobs' };
  const previous = parent[state.currentView] || state.currentView;
  const section = Object.hasOwn(VIEW_TITLES, previous) ? previous : 'overview';
  switchView(section, section, { initial: true });
  if (section === 'jobs') {
    renderJobsSurface();
  } else if (section === 'servers') {
    renderServersView();
  }
  document.getElementById('auth-gate')?.classList.add('hidden');
  const frame = document.getElementById('app-frame');
  if (frame) {
    frame.classList.remove('hidden');
    frame.setAttribute('aria-hidden', 'false');
  }
  sseClient.connect();
  await refreshAll(false, { initial: true });
  if (!isUnlocked || generation !== getSessionGen()) return;
  if (state.currentView === 'files' && !state.filesHistory.length && !state.filesLoading) renderFilesView();

  // Optional opt-in silent hot-update check (zero egress when release_url is empty or auto_check is false)
  api.getHotUpdateStatus({ background: true }).then((hu) => {
    if (!isUnlocked || generation !== getSessionGen() || !hu) return;
    state.hotUpdateStatus = hu;
    if (hu.auto_check && hu.release_url) {
      api.checkHotUpdate({ release_url: hu.release_url }).then((chk) => {
        if (!isUnlocked || generation !== getSessionGen() || !chk) return;
        state.hotUpdateCheck = chk;
        if (state.currentView === 'security') renderHotUpdateSection();
        if (chk.state === 'hot_available') {
          toast(`发现轻量热更新 v${chk.latest_version}，可前往「安全中心 → 在线热更新」一键升级`, 'ok');
        } else if (chk.state === 'full_required') {
          toast(`发现新版本 v${chk.latest_version}（需完整安装包升级），可在「安全中心 → 在线热更新」查看`, 'warn');
        }
      }).catch(() => {});
    }
  }).catch(() => {});

  startBackgroundPoll();
}

function startBackgroundPoll() {
  if (pollTimer) clearInterval(pollTimer);
  // SSE pushes live job progress, completions, uploads, and config updates immediately;
  // keep a calm 30s fallback sweep to avoid unnecessary idle wakeups and DOM churn.
  pollTimer = setInterval(() => {
    if (isUnlocked && !document.hidden && !document.body.inert) {
      refreshAll(false, { background: true });
    }
  }, 30000);
}

async function refreshBackupDomain(opts = {}) {
  if (!isUnlocked || !hasActiveSession()) return;
  lastJobsSnap = '';
  const tasks = [loadOverview(opts), loadJobs(opts)];
  const v = state.currentView;
  if (v === 'runs' || v === 'overview' || v === 'job-detail') tasks.push(loadRuns(opts));
  if (v === 'transfers') tasks.push(loadTransfers(opts));
  try {
    await Promise.all(tasks);
  } catch (e) {
    if (e.staleSession || e.status === 401) return;
    toast('刷新失败：' + e.message, 'err');
  }
}

async function refreshAll(notify = false, opts = {}) {
  if (!isUnlocked || !hasActiveSession()) return;
  if (opts.background && bgRefreshPromise) return bgRefreshPromise;
  const btn = document.getElementById('btn-refresh');
  if (notify && btn) btn.classList.add('spinning');
  const run = (async () => {
    try {
      if (opts.initial) {
        await Promise.all([loadOverview(opts), ...loadViewDomains(state.currentView, opts), syncBackgroundUploads()]);
      } else if (opts.background) {
        // Poll only the data that can change while this view is visible.
        const tasks = [loadOverview(opts)];
        const v = state.currentView;
        if (v === 'jobs' || v === 'job-detail' || v === 'job-edit' || v === 'overview') tasks.push(loadJobs(opts));
        if (v === 'jobs' || v === 'job-edit' || v === 'servers' || v === 'server-edit' || v === 'files' || v === 'overview') tasks.push(loadServers(opts));
        if (v === 'runs' || v === 'overview' || v === 'job-detail') tasks.push(loadRuns(opts));
        if (v === 'transfers') tasks.push(loadTransfers(opts));
        if (v === 'security') tasks.push(loadSecurity(opts));
        if (v === 'alerts') tasks.push(loadWebhooks(opts));
        await Promise.all(tasks);
      } else {
        lastServersSnap = '';
        lastJobsSnap = '';
        lastRunsSnap = '';
        lastTransfersSnap = '';
        const tasks = [loadOverview(opts), syncBackgroundUploads()];
        const v = state.currentView;
        if (v === 'jobs' || v === 'job-detail' || v === 'job-edit') {
          tasks.push(loadJobs(opts), loadServers(opts));
          if (v === 'job-detail') tasks.push(loadRuns(opts));
        } else if (v === 'overview') {
          tasks.push(loadJobs(opts), loadServers(opts), loadRuns(opts));
        } else if (v === 'servers' || v === 'server-edit' || v === 'files') {
          tasks.push(loadServers(opts));
        } else if (v === 'runs') {
          tasks.push(loadRuns(opts), loadJobs(opts));
        } else if (v === 'transfers') {
          tasks.push(loadTransfers(opts), loadJobs(opts));
        } else if (v === 'security') {
          tasks.push(loadSecurity(opts));
        } else if (v === 'alerts') {
          tasks.push(loadWebhooks(opts));
        } else {
          tasks.push(loadJobs(opts));
        }
        await Promise.all(tasks);
      }
      if (state.currentView === 'job-detail' && state.selectedJobId) {
        if (state.detailSubTab === 'backups') await loadJobBackups(state.selectedJobId, opts);
        else if (state.detailSubTab === 'trash') await loadJobTrash(state.selectedJobId, opts);
      }
      if (notify) toast('已刷新最新状态', 'ok');
    } catch (e) {
      if (e.staleSession || e.status === 401) return;
      toast('刷新失败：' + e.message, 'err');
    } finally {
      if (btn) setTimeout(() => btn.classList.remove('spinning'), 280);
    }
  })();
  if (opts.background) {
    bgRefreshPromise = run.finally(() => { bgRefreshPromise = null; });
    return bgRefreshPromise;
  }
  return run;
}

/* Domain Operations */
async function triggerRun(id) {
  try {
    await api.runJob(id);
    toast('已开始备份', 'ok');
    setTimeout(() => refreshBackupDomain({ background: true }), 450);
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function triggerCancelJob(id) {
  const item = state.jobs.find((x) => x.config.id === id);
  const label = item ? displayName(item.config) : id;
  const ok = await askConfirm({
    title: `取消正在备份的任务「${label}」？`,
    desc: '传输会安全中止，已下载的临时分片可留待下次断点续传。',
    okText: '确认取消',
    danger: true,
  });
  if (!ok) return;
  try {
    const r = await api.cancelJob(id);
    if (r?.cancelling) {
      toast('已发送取消指令，正在安全中止…', 'ok');
    } else {
      toast('该任务当前未在运行中');
    }
    setTimeout(() => refreshBackupDomain({ background: true }), 450);
  } catch (e) {
    toast('取消失败：' + humanizeError(e.message), 'err');
  }
}

async function runAllEnabled() {
  try {
    const r = await api.runAllJobs();
    if (!r.started?.length) {
      toast('目前没有已开启的备份任务');
      return;
    }
    toast(`已启动 ${r.started.length} 个备份任务`, 'ok');
    setTimeout(() => refreshBackupDomain({ background: true }), 450);
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function toggleJob(id) {
  const item = state.jobs.find((x) => x.config.id === id);
  const prevEnabled = item ? Boolean(item.config.enabled) : null;
  if (item) {
    item.config.enabled = !prevEnabled;
    lastJobsSnap = '';
    renderJobsSurface();
    if (state.currentView === 'job-detail' && state.selectedJobId === id) renderCurrentJobDetail();
  }
  try {
    const r = await api.toggleJob(id);
    if (item && typeof r?.enabled === 'boolean') item.config.enabled = r.enabled;
    toast(r.enabled ? '已开启自动备份' : '已暂停自动备份', 'ok');
    refreshBackupDomain({ background: true });
  } catch (e) {
    if (item && prevEnabled !== null) {
      item.config.enabled = prevEnabled;
      renderJobsSurface();
      if (state.currentView === 'job-detail' && state.selectedJobId === id) renderCurrentJobDetail();
    }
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
    refreshBackupDomain();
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function quickPatchJob(id, patch) {
  try {
    await api.patchJob(id, patch);
    toast('已保存并生效', 'ok');
    refreshBackupDomain();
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
    openReport('连接服务器失败', id, `<div class="err-human"><strong>可能原因</strong>${esc(maskText(humanizeError(e.message)))}</div><div class="err-tech mono">原始错误：${esc(maskText(e.message))}</div>`);
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

async function testSshInline(id) {
  state.inlineTest[id] = { state: 'loading', text: '测连中…' };
  renderCurrentJobDetail();
  try {
    const r = await api.testSsh(id);
    state.inlineTest[id] = { state: 'ok', text: `连接正常 · ${r.latency_ms}ms` };
    toast(`服务器连接正常（${r.latency_ms}ms）`, 'ok');
    loadSecurity();
  } catch (e) {
    state.inlineTest[id] = { state: 'err', text: '无法连接' };
    openReport('连接服务器失败', id, `<div class="err-human"><strong>可能原因</strong>${esc(maskText(humanizeError(e.message)))}</div><div class="err-tech mono">原始错误：${esc(maskText(e.message))}</div>`);
  } finally {
    if (state.currentView === 'job-detail' && state.selectedJobId === id) renderCurrentJobDetail();
  }
}

let inspectRunSeq = 0;
const remoteScanSeqMap = new Map();

async function scanRemoteFiles(id, btn) {
  const seq = (remoteScanSeqMap.get(id) || 0) + 1;
  remoteScanSeqMap.set(id, seq);
  if (btn) {
    btn.disabled = true;
    btn.classList.add('is-loading');
  }
  toast('正在连上服务器扫描文件…');
  try {
    const res = await api.previewRemote(id);
    if (remoteScanSeqMap.get(id) !== seq) {
      return;
    }
    state.remotePreview[id] = res;
    toast(`找到 ${res.count} 个文件`, 'ok');
  } catch (e) {
    if (remoteScanSeqMap.get(id) !== seq) {
      return;
    }
    state.remotePreview[id] = { count: 0, files: [], error: e.message };
    toast(humanizeError(e.message), 'err');
  } finally {
    if (btn && remoteScanSeqMap.get(id) === seq) {
      btn.disabled = false;
      btn.classList.remove('is-loading');
    }
    if (remoteScanSeqMap.get(id) === seq && state.currentView === 'job-detail' && state.selectedJobId === id) {
      renderCurrentJobDetail();
    }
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
          <td style="word-break:break-all">${esc(maskText(d.local_path))}</td>
          <td class="r">${fmtBytes(d.file_size)}</td>
          <td class="muted">${esc(maskText(d.reason))}${d.last_verified_at ? ` · 上次校验 ${esc(fmtTime(d.last_verified_at))}` : ''}</td>
        </tr>`,
      )
      .join('');
    const foot =
      dryRun && rep.deleted > 0
        ? `<button type="button" class="btn btn-ghost" data-action="close-modal" data-modal="report-modal">暂不清理</button><button type="button" class="btn btn-danger" data-action="exec-retention" data-id="${esc(id)}" data-digest="${esc(rep.plan_digest || '')}" data-anomaly="${rep.anomaly_frozen ? '1' : '0'}" data-count="${rep.deleted}" data-freed="${esc(fmtBytes(rep.freed_bytes))}">${rep.anomaly_frozen ? `确认覆盖并清理（释放 ${fmtBytes(rep.freed_bytes)}）` : `立即清理（释放 ${fmtBytes(rep.freed_bytes)}）`}</button>`
        : '<button type="button" class="btn btn-primary" data-action="close-modal" data-modal="report-modal">知道了</button>';
    openReport(
      dryRun ? '清理预演（暂未删除）' : '清理已完成',
      `共检查 ${rep.evaluated} 份 · 保留 ${rep.kept} 份 · ${dryRun ? '预计清理' : '已清理'} ${rep.deleted} 份${rep.quarantined ? ` · 已移入回收区 ${rep.quarantined} 份（${fmtBytes(rep.quarantined_bytes)}）` : ''}`,
      `${rep.warning ? `<div class="auth-banner warn" style="margin-bottom:10px">${esc(maskText(rep.warning))}</div>` : ''}<div class="panel-box tbl-box"><table class="tbl"><thead><tr><th>处理方式</th><th>备份文件</th><th class="r">大小</th><th>说明</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="zero-box">当前没有需要清理的过期备份</td></tr>'}</tbody></table></div>`,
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
          `<tr><td>${statusBadge(it.status)}</td><td style="word-break:break-all">${esc(maskText(it.local_path))}</td><td><code>${it.actual_sha256 ? esc(it.actual_sha256.slice(0, 12)) + '…' : '—'}</code></td></tr>`,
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
  const seq = ++inspectRunSeq;
  const runList = state.runs.some((r) => r.id === runId) ? state.runs : state.allRuns;
  const runIdx = runList.findIndex((r) => r.id === runId);
  const run = runIdx >= 0 ? runList[runIdx] : null;
  try {
    const files = await api.listTransfers({ runId, limit: 200 });
    if (seq !== inspectRunSeq) {
      return;
    }
    const rows = files
      .map(
        (t) =>
          `<tr><td>${statusBadge(t.status)}</td><td><code>${esc(maskText(t.remote_path))}</code></td><td class="r">${fmtBytes(t.remote_size)}</td><td>${t.sha256 ? `<code class="copyable" data-action="copy-text" data-copy="${esc(t.sha256)}" data-label="已复制 SHA-256">${esc(t.sha256.slice(0, 10))}…</code>` : '—'}</td></tr>`,
      )
      .join('');
    const jobCfg = run ? state.jobs.find((x) => x.config.id === run.job_id)?.config : null;
    const jobTitle = jobCfg ? displayName(jobCfg) : (run?.job_id || '');
    const metricsHtml = run
      ? `<div class="rep-kv four u-mb-gap">
          <div class="rep-cell"><span>本次结果</span><strong>${statusBadge(run.status)}</strong></div>
          <div class="rep-cell"><span>扫描 / 新增 / 跳过 / 失败</span><strong class="num">${run.files_scanned} / ${run.files_downloaded} / ${run.files_skipped} / ${run.files_failed}</strong></div>
          <div class="rep-cell"><span>下载大小</span><strong class="num">${fmtBytes(run.bytes_downloaded)}</strong></div>
          <div class="rep-cell"><span>耗时 / 清理旧档</span><strong class="num">${fmtDuration(run.duration_ms)} · ${run.retention_deleted} 份</strong></div>
        </div>`
      : '';
    const errHtml = run?.error_message
      ? `<div class="err-human u-mb-gap"><strong>失败原因</strong>${esc(maskText(humanizeError(run.error_message)))}<div class="err-tech mono">${esc(maskText(run.error_message))}</div></div>`
      : '';
    const actionsHtml = run
      ? `<div class="rep-actions">
          <button type="button" class="btn btn-ghost btn-sm" data-action="open-detail" data-id="${esc(run.job_id)}">查看任务详情</button>
          <button type="button" class="btn btn-primary btn-sm" data-action="run-job" data-id="${esc(run.job_id)}">立即重跑此任务</button>
        </div>`
      : '';
    const prevRun = runIdx > 0 ? runList[runIdx - 1] : null;
    const nextRun = runIdx >= 0 && runIdx < runList.length - 1 ? runList[runIdx + 1] : null;
    const footHtml = runIdx >= 0 && runList.length > 1
      ? `<div class="rep-foot-nav">
          <button type="button" class="btn btn-ghost btn-sm" ${prevRun ? `data-action="inspect-run" data-run-id="${esc(prevRun.id)}"` : 'disabled'}>← 上一条</button>
          <span class="detail-nav-pos">${runIdx + 1}/${runList.length}</span>
          <button type="button" class="btn btn-ghost btn-sm" ${nextRun ? `data-action="inspect-run" data-run-id="${esc(nextRun.id)}"` : 'disabled'}>下一条 →</button>
        </div>
        <button type="button" class="btn btn-primary" data-action="close-modal" data-modal="report-modal">知道了</button>`
      : null;
    openReport(
      run ? `执行详情 · ${maskText(jobTitle)}` : '执行详情',
      run ? `${fmtTime(run.started_at)} · ${run.trigger || 'schedule'} · 用时 ${fmtDuration(run.duration_ms)}` : '',
      `${metricsHtml}${errHtml}<div class="panel-box tbl-box"><table class="tbl"><thead><tr><th>状态</th><th>服务器文件</th><th class="r">大小</th><th>校验码</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="zero-box">无文件记录</td></tr>'}</tbody></table></div>${actionsHtml}`,
      footHtml,
    );
  } catch (e) {
    if (seq !== inspectRunSeq) {
      return;
    }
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
  btn.setAttribute('aria-label', btn.title);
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
      document.getElementById('webhook-modal-title').textContent = `编辑 · ${maskText(cur.name)}`;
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
      if (f.on_server_attack) f.on_server_attack.checked = cur.on_server_attack !== false;
      if (f.on_server_anomaly) f.on_server_anomaly.checked = cur.on_server_anomaly !== false;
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
  protectLabels(f);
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
  'set-overview-tab': (el) => setOverviewTab(el.dataset.tab),
  'set-security-tab': (el) => setSecurityTab(el.dataset.tab),
  'set-alerts-tab': (el) =>
    setAlertsTab(el.dataset.tab, {
      onEnterChannels: () => readDesktopPermission(),
      onEnterHistory: () => loadNotificationHistory({ background: true }).catch(() => {}),
    }),
  'set-job-edit-tab': (el) => setJobEditTab(el.dataset.tab),
  'job-edit-step-prev': () => stepJobEditTab(-1),
  'job-edit-step-next': () => stepJobEditTab(1),
  'set-server-edit-tab': (el) => setServerEditTab(el.dataset.tab),
  'srv-edit-step-prev': () => stepServerEditTab(-1),
  'srv-edit-step-next': () => stepServerEditTab(1),
  'jump-section': (el) => jumpToSection(el.dataset.target, getTabActivator(state.currentView)),
  'scroll-canvas-top': () => document.getElementById('main-canvas')?.scrollTo({ top: 0, behavior: 'smooth' }),
  'gate-enter-local': () => enterLocalBypassSession(gateStatusGen),
  'set-template-cat': (el) => {
    state.templateCategory = el.dataset.cat || 'all';
    renderJobsSurface();
  },
  // Server Ops & Dedicated Server Log Center actions
  'open-server-modal': (el) => { closePopovers(); openServerModal(el.dataset.id || null, false, Number(el.dataset.page) || 1); },
  'srv-focus-field': (el) => focusServerField(el.dataset.field),
  'srv-apply-preset': (el) => applyServerQuickPreset(el.dataset.preset),
  'srv-run-test': () => runServerDraftTest(),
  'srv-stop-req': () => stopServerDraftRequest(),
  'srv-submit-btn': () => submitServerForm(),
  'srv-edit-perms': (el) => { closePopovers(); openServerModal(el.dataset.id || null, false, 4); },
  'srv-copy-ssh': () => {
    closePopovers();
    const ssh = getSelectedServer()?.ssh;
    if (!ssh) return;
    const jump = ssh.jump_host;
    const via = jump ? ` -J ${jump.username}@${jump.host.includes(':') ? '[' + jump.host + ']' : jump.host}:${jump.port}` : '';
    const port = ssh.port !== 22 ? ` -p ${ssh.port}` : '';
    copyText(`ssh${via}${port} ${ssh.username}@${ssh.host}`, '已复制 SSH 命令，含真实地址');
  },
  'srv-copy-sftp': () => {
    closePopovers();
    const ssh = getSelectedServer()?.ssh;
    if (!ssh) return;
    const jump = ssh.jump_host;
    const via = jump ? ` -J ${jump.username}@${jump.host.includes(':') ? '[' + jump.host + ']' : jump.host}:${jump.port}` : '';
    const port = ssh.port !== 22 ? ` -P ${ssh.port}` : '';
    copyText(`sftp${via}${port} ${ssh.username}@${ssh.host}`, '已复制 SFTP 命令，含真实地址');
  },
  'srv-copy-tunnel': () => {
    closePopovers();
    const ssh = getSelectedServer()?.ssh;
    if (!ssh) return;
    const jump = ssh.jump_host;
    const via = jump ? ` -J ${jump.username}@${jump.host.includes(':') ? '[' + jump.host + ']' : jump.host}:${jump.port}` : '';
    const port = ssh.port !== 22 ? ` -p ${ssh.port}` : '';
    copyText(`ssh -N -L 13306:127.0.0.1:3306${via}${port} ${ssh.username}@${ssh.host}`, '已复制本地端口转发模板，含真实地址');
  },
  'srv-copy-rdp-tunnel': () => {
    closePopovers();
    const srv = getSelectedServer();
    const ssh = srv?.ssh;
    if (!ssh) return;
    const jump = ssh.jump_host;
    const via = jump ? ` -J ${jump.username}@${jump.host.includes(':') ? '[' + jump.host + ']' : jump.host}:${jump.port}` : '';
    const port = ssh.port !== 22 ? ` -p ${ssh.port}` : '';
    const rdpPort = srv.rdp_port || 3389;
    const rdpTarget = srv.rdp_target_host || '127.0.0.1';
    copyText(`ssh -N -L 13389:${rdpTarget}:${rdpPort}${via}${port} ${ssh.username}@${ssh.host}`, '已复制 Windows SSH-RDP 隧道命令，含真实地址');
  },
  'srv-copy-mstsc': () => {
    closePopovers();
    const srv = getSelectedServer();
    if (!srv?.ssh?.host) return;
    const host = srv.ssh.host.includes(':') ? `[${srv.ssh.host}]` : srv.ssh.host;
    const rdpPort = srv.rdp_port || 3389;
    copyText(`mstsc /v:${host}:${rdpPort}`, '已复制 mstsc 远程桌面命令，含真实地址');
  },
  'srv-copy-scp': () => {
    closePopovers();
    const srv = getSelectedServer();
    if (!srv?.ssh) return;
    const ssh = srv.ssh;
    const host = ssh.host.includes(':') ? `[${ssh.host}]` : ssh.host;
    const port = ssh.port !== 22 ? ` -P ${ssh.port}` : '';
    const dest = srv.default_path || '/tmp/';
    copyText(`scp${port} ./local-file ${ssh.username}@${host}:${dest}`, '已复制 SCP 上传模板，含真实地址');
  },
  'ov-open-srv-tab': (el) => openServersView(el.dataset.id, el.dataset.tab || 'monitor'),
  'job-copy-address': () => {
    const ssh = state.jobs.find((x) => x.config.id === state.selectedJobId)?.config.ssh;
    if (ssh) copyText(`${ssh.username}@${ssh.host}`, '已复制真实地址');
  },
  'job-copy-id': () => copyText(state.selectedJobId, '已复制任务编号'),
  'srv-copy': (el) => { closePopovers(); openServerModal(el.dataset.id, true); },
  'srv-select': (el) => selectServer(el.dataset.id, true),
  'srv-set-tab': (el) => setServerSubTab(el.dataset.tab),
  'srv-scroll-top': () => scrollServerStageTop(),
  'srv-refresh-metrics': (el) => loadServerMetrics(el.dataset.id),
  'srv-test': (el) => testServerConn(el.dataset.id, el),
  'srv-delete': (el) => { closePopovers(); deleteManagedServer(el.dataset.id, () => refreshAll(false)); },
  'srv-set-group': (el) => setServerGroupFilter(el.dataset.group),
  'srv-chart-metric': (el) => setServerChartMetric(el.dataset.val),
  'srv-chart-window': (el) => setServerChartWindow(Number(el.dataset.val)),
  'srv-proc-sort': (el) => setServerProcSort(el.dataset.val),
  'srv-fleet-chart': (el) => setServerFleetChartMetric(el.dataset.val),
  'srv-auto-interval': (el) => setServerAutoInterval(Number(el.dataset.val)),
  'srv-batch-check': () => batchCheckAllServers(),
  'srv-diagnose': (el) => runServerDiag(el.dataset.id, el.dataset.diag),
  'srv-diag-download': (el) => downloadServerDiagOutput(el.dataset.id),
  'srv-replay-cmd': (el) => {
    const inp = document.getElementById('srv-custom-cmd');
    if (inp) inp.value = el.dataset.cmd || '';
    runServerDiag(el.dataset.id, 'custom', { customCmd: el.dataset.cmd || '' });
  },
  'srv-docker-logs': (el) => openDockerContainerLogs(el.dataset.id, el.dataset.container),
  'srv-docker-inspect': (el) => inspectDockerContainer(el.dataset.id, el.dataset.container),
  'srv-docker-restart': (el) => restartDockerContainer(el.dataset.id, el.dataset.container),
  'srv-docker-lifecycle': (el) => runDockerLifecycle(el.dataset.id, el.dataset.container, el.dataset.op),
  'srv-refresh-services': (el) => loadServerServices(el.dataset.id),
  'srv-refresh-java': (el) => loadJavaApps(el.dataset.id),
  'srv-java-inspect': (el) => inspectJavaApp(el.dataset.id, Number(el.dataset.pid), el.dataset.op, el.dataset.name || ''),
  'srv-java-log': (el) => openServerLogsForPath(el.dataset.id, el.dataset.path || ''),
  'srv-svc-filter': (el) => setServerServiceFilter(el.dataset.val),
  'srv-service-logs': (el) => openServiceLogs(el.dataset.id, el.dataset.unit),
  'srv-service-action': (el) => runServiceLifecycleAction(el.dataset.id, el.dataset.unit, el.dataset.op),
  'srv-net-probe': (el) => {
    const target = el.dataset.target || document.getElementById('srv-netprobe-target')?.value?.trim() || '';
    if (!target) { toast('请输入拨测目标（如 127.0.0.1:3306）', 'warn'); return; }
    const inp = document.getElementById('srv-netprobe-target');
    if (inp && el.dataset.target) inp.value = el.dataset.target;
    runServerDiag(el.dataset.id, 'net_probe', { target });
  },
  'srv-jump-sec-audit': (el) => {
    setServerSubTab('diag');
    runServerDiag(el.dataset.id, 'security_audit');
  },
  'srv-snippet-save': () => addCustomSnippetFromInput(),
  'srv-snippet-fill': (el) => {
    const inp = document.getElementById('srv-custom-cmd');
    if (inp) {
      inp.value = el.dataset.cmd || '';
      inp.focus();
      toast('已填入命令框，可编辑后点击执行');
    }
  },
  'srv-snippet-del': (el) => deleteCustomSnippet(el.dataset.sid),
  'srv-open-path': (el) => openFilesView(el.dataset.id, el.dataset.path || ''),
  'srv-log-pick': (el) => pickServerLogSource(el.dataset.id, el.dataset.kind, el.dataset.target, el.dataset.label),
  'srv-log-open-custom': (el) => {
    const srv = state.servers.find((s) => s.id === el.dataset.id);
    const os = srv?.os || 'linux';
    const raw = document.getElementById('srv-log-custom-path')?.value?.trim() || '';
    const norm = normalizeClientRemotePath(os, raw);
    if (!norm || !isValidClientRemotePath(os, raw)) {
      toast(isWindowsOs(os) ? '请输入有效的 Windows 日志路径（如 C:\\inetpub\\logs\\app.log）' : '请输入以 / 开头的完整日志路径', 'err');
      return;
    }
    pickServerLogSource(el.dataset.id, 'file', norm, raw);
  },
  'srv-log-scan-dir': (el) => {
    const dir = el.dataset.dir || document.getElementById('srv-log-custom-path')?.value?.trim() || '';
    scanServerLogDirAction(el.dataset.id, dir);
  },
  'srv-log-clear-scan': (el) => clearScannedLogDir(el.dataset.id),
  'srv-log-rediscover': (el) => rediscoverServerLogSources(el.dataset.id),
  'srv-log-level': (el) => setServerLogOption({ level: el.dataset.level }, true),
  'srv-log-ctx': (el) => setServerLogOption({ contextMode: el.dataset.ctx || 'none' }, true),
  'srv-log-lines': (el) => setServerLogOption({ lines: Number(el.dataset.lines) || 200 }, true),
  'srv-log-err-jump': (el) => jumpServerLogError(Number(el.dataset.delta) || 1),
  'srv-log-refresh': (el) => {
    const kw = document.getElementById('srv-log-kw')?.value ?? state.serverLogOptions.keyword;
    state.serverLogOptions.keyword = kw;
    fetchActiveServerLog(el.dataset.id);
  },
  'srv-log-copy': (el) => {
    const txt = state.serverLogResult[el.dataset.id]?.content || '';
    if (txt) copyText(maskText(txt), isPrivacyModeEnabled() ? '已复制脱敏日志' : '已复制日志');
  },
  'srv-log-download': (el) => downloadActiveServerLog(el.dataset.id),
  'srv-log-clear-range': () => clearServerLogTimeRange(),
  'log-export-mode': (el) => setLogExportMode(el.dataset.mode),
  'log-export-preset': (el) => applyLogExportPreset(el.dataset.preset),
  'log-export-apply-preview': () => applyLogExportPreview(),
  'srv-log-pin': (el) => togglePinServerLogPath(el.dataset.id, el.dataset.path),
  'srv-run-custom-cmd': (el) => {
    const cmd = document.getElementById('srv-custom-cmd')?.value?.trim() || '';
    if (!cmd) { toast('请先输入要执行的命令', 'err'); return; }
    runServerDiag(el.dataset.id, 'custom', { customCmd: cmd });
  },
  'srv-open-files': (el) => openFilesView(el.dataset.id, el.dataset.path || ''),
  'srv-new-job': (el) => { closePopovers(); openJobEditorFromServer(el.dataset.id); },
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
      toast('备份任务仅限只读，请在「服务器」配置运维主机', 'err');
      return;
    }
    openFilesView(sid, el.dataset.path || '');
  },
  'srv-rdp-open': (el) => openServerRdpTunnel(el.dataset.id),
  'srv-rdp-close': (el) => closeServerRdpTunnel(el.dataset.id),
  'srv-rdp-download': (el) => downloadServerRdpFile(el.dataset.id),
  'srv-rdp-direct-download': (el) => downloadServerDirectRdpFile(el.dataset.id),
  'srv-rdp-web-open': (el) => openRdpViewer(el.dataset.id),
  'srv-rdp-copy': (el) => copyServerRdpAddress(el.dataset.id),
  'srv-set-os': (el) => setServerOs(el.dataset.os),
  'srv-set-access-mode': (el) => setServerAccessMode(el.dataset.mode),
  'rdp-viewer-close': () => closeRdpViewer(),
  'rdp-viewer-reconnect': () => reconnectRdpViewer(),
  'rdp-viewer-submit-otp': () => submitRdpViewerOtp(),
  'rdp-viewer-combo-toggle': () => toggleRdpComboMenu(),
  'rdp-viewer-combo': (el) => sendRdpCombo(el.dataset.keys),
  'rdp-viewer-unicode-toggle': () => toggleRdpUnicodeDrawer(),
  'rdp-viewer-unicode-send': () => sendRdpUnicodeInput(),
  'rdp-viewer-clip-toggle': () => toggleRdpClipboardDrawer(),
  'rdp-viewer-clip-push': () => pushRdpClipboardText(),
  'rdp-viewer-clip-copy': () => copyRdpRemoteClipboard(),
  'rdp-viewer-fit': () => fitRdpResolution(),
  'rdp-viewer-screenshot': () => captureRdpScreenshot(),
  'rdp-viewer-scale-toggle': () => toggleRdpScaleMode(),
  'rdp-viewer-refresh': () => refreshRdpScreen(),
  'rdp-viewer-fullscreen': () => toggleRdpFullscreen(),
  'rdp-viewer-push-ssh-script': () => pushOpenSshScriptToRdp(),
  'ssh-guide-set-os': (el) => {
    if (el.dataset.scope === 'job') setJobSshGuideOs(el.dataset.os);
    else setServerSshGuideOs(el.dataset.os);
  },
  'srv-switch-rdp-hint': () => switchServerToRdpFromHint(),
  'open-win-setup-script': (el) => openWinSetupModal(el.dataset.from || ''),
  'win-setup-fill-pubkey': (el) => fillWinSetupPubKey(el.dataset.pubkey || ''),
  'win-setup-download': () => downloadWinSetupScript(),
  'win-setup-copy': () => copyWinSetupScript(),
  'job-set-os': (el) => setJobOs(el.dataset.os),
  'job-set-auth': (el) => setJobAuthMethod(el.dataset.auth),
  'job-set-mode': (el) => setJobSourceMode(el.dataset.mode),
  'job-fill-field': (el) => fillJobField(el.dataset.field, el.dataset.val),
  'wh-set-kind': (el) => setWebhookKind(el.dataset.kind),
  'toggle-pw-vis': (el) => togglePasswordVisibility(el),
  // Visual Remote File Manager actions (Windows-Explorer UX)
  'fm-cd': (el) => { closeContextMenu(); loadFilesDirectory(el.dataset.path, { recordHistory: true }); },
  'fm-back': () => filesGoBack(),
  'fm-forward': () => filesGoForward(),
  'fm-up': () => filesGoUp(),
  'fm-addr-edit': () => enterAddressEditMode(),
  'fm-toggle-delete-lock': () => toggleRemoteDeleteLock(),
  'fm-open-perms': () => {
    const srv = getActiveFilesServer();
    if (srv) openServerModal(srv.id, false, 4);
  },
  'fm-quick-filter': (el) => setFilesQuickFilter(el.dataset.qf),
  'fm-reset-filters': () => resetFilesFilters(),
  'fm-copy-cmd': (el) => { closeContextMenu(); copyRemoteOpsCmd(el.dataset.kind, el.dataset.path); },
  'fm-clear-clipboard': () => clearFilesClipboard(),
  'fm-open-in-logs': (el) => {
    closeContextMenu();
    const srv = getActiveFilesServer();
    if (srv) openServersView(srv.id, 'logs', el.dataset.path || '');
  },
  'fm-scan-dir-logs': (el) => {
    closeContextMenu();
    const srv = getActiveFilesServer();
    if (srv) {
      openServersView(srv.id, 'logs');
      scanServerLogDirAction(srv.id, el.dataset.path || '');
    }
  },
  'fm-refresh': () => { closeContextMenu(); loadFilesDirectory(null, { recordHistory: false }); },
  'fm-tree-toggle': (el) => toggleTreeNode(el.dataset.path),
  'fm-pin-toggle': (el) => { closeContextMenu(); togglePinPath(el.dataset.path || null); },
  'fm-view-mode': (el) => setFilesViewMode(el.dataset.mode),
  'fm-open-help': () => openCommandHelp(false),
  'fm-open-help-modal': () => openCommandHelp(true),
  'fm-help-cat': (el) => setCommandHelpCategory(el.dataset.cat),
  'fm-help-fill': (el) => fillCommandIntoTerminal(el.dataset.cmd, true),
  'fm-help-run': (el) => runCommandInTerminalFromHelp(el.dataset.cmd),
  'fm-help-toggle-detail': (el) => toggleCommandHelpDetail(el.dataset.cmd),
  'fm-help-toggle-avail': () => toggleCommandHelpAvailOnly(),
  'fm-help-toggle-expand-all': () => toggleCommandHelpExpandAll(),
  'fm-term-fill': (el) => fillCommandIntoTerminal(el.dataset.cmd, true),
  'fm-term-run-inline': (el) => executeTerminalCommand(el.dataset.cmd),
  'fm-term-help-cmd': (el) => executeTerminalCommand(`help ${el.dataset.cmd || ''}`.trim()),
  'fm-term-cd-click': (el) => cdInTerminal(el.dataset.path),
  'fm-term-pick-ac': (el) => pickAutocompleteByIndex(el.dataset.idx),
  'fm-term-rev-close': () => closeReverseSearch(true),
  'fm-term-toggle-sidebar': () => toggleTerminalSidebar(),
  'fm-term-toggle-search': () => toggleTerminalSearch(),
  'fm-term-font': (el) => changeTerminalFontSize(Number(el.dataset.delta) || 0),
  'fm-term-fullscreen': () => toggleTerminalFullscreen(),
  'fm-term-copy-block': (el) => copyTerminalBlockOutput(el.dataset.bid),
  'fm-term-clear': () => clearTerminalOutput(),
  'fm-term-copy-all': () => copyAllTerminalOutput(),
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
  'fm-cancel-bg-upload': (el) => cancelBgUploadAction(el.dataset.id),
  'fm-dismiss-bg-upload': (el) => dismissBgUploadAction(el.dataset.id),
  'fm-toggle-up-min': () => toggleUploadDockMinimized(),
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
  'ft-open-in-logs': () => {
    const srv = getActiveFilesServer();
    const path = state.filesTailState?.path || '';
    stopTailAutoFollow();
    closeModal('file-tail-modal');
    if (srv && path) openServersView(srv.id, 'logs', path);
  },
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
  'fe-diff': () => previewEditorDiff(),
  'fe-toggle-wrap': () => toggleEditorWrap(),
  'fe-font-size': (el) => changeEditorFontSize(Number(el.dataset.delta) || 0),
  'fe-goto-line': () => openEditorGotoLine(),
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
    setPref(PREF_KEYS.SIDEBAR, isCompact);
  },
  'toggle-mobile-nav': () => {
    const rail = document.getElementById('nav-rail');
    setMobileNavOpen(!rail.classList.contains('open'));
  },
  'lock-console': () => lockConsole('manual'),
  'toggle-privacy-mode': () => {
    const next = setPrivacyModeEnabled(!isPrivacyModeEnabled());
    rerenderAllVisibleForPrivacy();
    toast(next ? '已开启隐私遮罩（隐藏 IP、端口与用户名）' : '已关闭隐私遮罩（明文显示主机地址，密码仍保护）', 'ok');
  },
  'open-shortcuts': () => openModal('shortcuts-modal'),
  'refresh-ssh-keys': async () => {
    try {
      const r = await api.listLocalSshKeys();
      state.localSshKeys = r.keys || [];
      renderLocalSshKeysList();
      toast(`已扫描到 ${state.localSshKeys.length} 个本机私钥`, 'ok');
    } catch (e) {
      toast('刷新私钥列表失败：' + humanizeError(e.message), 'err');
    }
  },
  'bind-ssh-key': async (el) => {
    const keyPath = el.dataset.path;
    const purpose = el.dataset.purpose || 'ops';
    if (!keyPath) return;
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      await api.bindLocalSshKey(keyPath, purpose, []);
      toast(`已授权私钥用于 ${purpose === 'ops' ? '运维 (ops)' : '备份 (backup)'}`, 'ok');
      await loadSecurity();
    } catch (e) {
      if (!e.staleSession) toast('授权失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'revoke-ssh-key': async (el) => {
    const keyPath = el.dataset.path;
    const name = el.dataset.name || keyPath;
    if (!keyPath) return;
    if (!(await askConfirm({
      title: `撤销私钥「${name}」的授权？`,
      desc: '撤销后依赖该私钥的连接将需要重新授权或改用密码登录（不会删除本机私钥文件）。',
      okText: '确认撤销',
    }))) return;
    try {
      await api.revokeLocalSshKey(keyPath);
      toast('已撤销私钥授权', 'ok');
      await loadSecurity();
    } catch (e) {
      if (!e.staleSession) toast('撤销失败：' + humanizeError(e.message), 'err');
    }
  },
  'job-bind-ssh-key': (el) => bindJobSshKey(el.dataset.path, el),
  'job-bind-and-test-ssh-key': (el) => bindJobSshKeyAndTest(el.dataset.path, el, loadSecurity),
  'refresh-local-ssh-keys': (el) => refreshLocalSshKeys(el),
  'draft-probe-trust-host': (el) => probeAndTrustDraftHost(el, loadSecurity),
  'draft-confirm-trust-host': (el) => confirmTrustDraftHost(el.dataset.fp, el, loadSecurity),
  'gate-refresh-status': () => bootAuthGate(),
  'copy-gate-recovery': () => {
    const code = document.getElementById('gate-recovery-code-val')?.textContent?.trim() || '';
    if (code) copyText(code, '已复制一次性管理恢复码，请妥善离线保存');
  },
  'stepup-cancel': () => resolveStepUpPrompt(null),
  'confirm-trust-host-key': async (el) => {
    const probe = pendingHostProbe;
    if (!probe) return;
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      const info = await api.trustHostKey(probe.host, probe.port, probe.fingerprint_sha256);
      if (pendingHostProbe === probe) ACTIONS['cancel-trust-host-key']();
      toast(`已核对并信任 ${maskedEndpoint(info)}`, 'ok');
      await loadSecurity();
    } catch (e) {
      if (!e.staleSession) toast(maskText(humanizeError(e.message)), 'err');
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
      if (state.currentView === 'security') setSecurityTab('audit', { scrollTop: false });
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
      const tasks = [];
      if (state.jobBackups[id] || state.selectedJobId === id) tasks.push(loadJobBackups(id));
      if (state.currentView === 'transfers' || state.transfers.length) tasks.push(loadTransfers({ background: true }));
      if (tasks.length) await Promise.all(tasks);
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
  'gate-set-theme': (el) => setTheme(el.dataset.theme),
  'open-wallpaper': () => openWallpaperModal(),
  'wp-select-preset': (el) => selectWallpaperPreset(el.dataset.wpPreset),
  'wp-upload-pick': () => triggerWallpaperFilePick(),
  'wp-remove-custom': () => removeCustomWallpaperAction(),
  'wp-set-fit': (el) => setWallpaperFit(el.dataset.wpFit),
  'wp-set-pos': (el) => setWallpaperPosition(el.dataset.wpPos),
  'wp-reset': () => resetWallpaperDefaults(),
  'set-ov-chart-metric': (el) => {
    const m = el.dataset.metric;
    state.ovChartMetric = m === 'duration' || m === 'files' ? m : 'bytes';
    renderOverviewRunsAndChart();
  },
  'set-ov-chart-window': (el) => {
    state.ovChartWindow = Number(el.dataset.window) === 30 ? 30 : 16;
    renderOverviewRunsAndChart();
  },
  'ov-jump-failed-jobs': () => {
    openJobsList();
    setJobsPageTab('failed');
  },
  'ov-jump-failed-runs': () => {
    switchView('runs');
    setRunsStatusFilter('failed');
    loadRuns().catch(() => {});
  },
  'ov-job-runs': (el) => {
    switchView('runs');
    setRunsJobFilter(el.dataset.id || '');
    loadRuns().catch(() => {});
  },
  'open-job-backups': (el) => {
    state.detailSubTab = 'backups';
    openJobDetail(el.dataset.id);
  },
  'set-job-attr-filter': (el) => {
    state.jobsAttrFilter = el.dataset.attr || 'all';
    renderJobsSurface();
  },
  'clear-job-search': () => {
    const s = document.getElementById('job-search');
    if (s) {
      s.value = '';
      s.focus();
    }
    renderJobsSurface();
  },
  'set-detail-backups-filter': (el) => {
    state.detailBackupsFilter = el.dataset.filter || 'all';
    setDetailPage(0);
  },
  'set-detail-backups-tenant': (el) => {
    state.detailBackupsTenant = el.dataset.tenant || 'all';
    setDetailPage(0);
  },
  'detail-prev-page': () => setDetailPage(state.detailPage - 1),
  'detail-next-page': () => setDetailPage(state.detailPage + 1),
  'detail-goto-page': (el) => setDetailPage(Number(el.dataset.page)),
  'detail-page-size': (el) => {
    const size = Number(el.dataset.size);
    if (![20, 50, 100].includes(size)) return;
    const first = state.detailPage * state.detailPageSize;
    state.detailPageSize = size;
    setDetailPage(Math.floor(first / size));
  },
  'retry-failed-jobs': async (el) => {
    const targets = state.jobs.filter((x) => {
      const s = x.state || {};
      return !x.running && (s.consecutive_failures > 0 || s.last_status === 'failed' || s.last_status === 'partial');
    });
    if (!targets.length) { toast('当前没有待重试的异常任务'); return; }
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      let ok = 0;
      for (const item of targets) {
        try {
          await api.runJob(item.config.id);
          ok += 1;
        } catch {}
      }
      toast(`已触发重抓 ${ok} / ${targets.length} 个异常任务`, ok ? 'ok' : 'warn');
      await refreshAll();
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'edit-focus-field': (el) => focusEditorField(el.dataset.field),
  'select-enc-key-ref': (el) => selectEncryptionKeyRef(el.dataset.ref),
  'reset-job-filters': () => {
    state.jobsAttrFilter = 'all';
    const s = document.getElementById('job-search');
    if (s) s.value = '';
    setJobsPageTab('all');
  },
  'topbar-back': () => {
    if (state.currentView === 'job-edit') exitJobEditor();
    else if (state.currentView === 'server-edit') exitServerEditor();
    else if (state.currentView === 'job-detail') openJobsList();
  },
  'refresh-notify-history': () => loadNotificationHistory().then(() => toast('已刷新通知送达记录', 'ok')),
  'export-runs-csv': () => exportRunsCsv(),
  'runs-set-status': (el) => { setRunsStatusFilter(el.dataset.status || ''); loadRuns().catch(() => {}); },
  'runs-reset-filters': () => { resetRunsFilters(); loadRuns().catch(() => {}); },
  'runs-prev-page': () => {
    if (state.runsPage > 0) {
      state.runsPage -= 1;
      document.querySelector('#view-runs .ledger-scroll')?.scrollTo({ top: 0 });
      loadRuns().catch(() => {});
    }
  },
  'runs-next-page': () => {
    const totalPages = Math.max(1, Math.ceil((state.runsTotal || 0) / (state.runsPageSize || 20)));
    if (state.runsPage + 1 < totalPages) {
      state.runsPage += 1;
      document.querySelector('#view-runs .ledger-scroll')?.scrollTo({ top: 0 });
      loadRuns().catch(() => {});
    }
  },
  'runs-goto-page': (el) => {
    gotoRunsPage(Number(el.dataset.page));
    document.querySelector('#view-runs .ledger-scroll')?.scrollTo({ top: 0 });
    loadRuns().catch(() => {});
  },
  'runs-page-size': (el) => {
    setRunsPageSize(Number(el.dataset.size));
    document.querySelector('#view-runs .ledger-scroll')?.scrollTo({ top: 0 });
    loadRuns().catch(() => {});
  },
  'export-transfers-csv': () => exportTransfersCsv(),
  'transfers-set-status': (el) => { setTransfersStatusFilter(el.dataset.status || ''); loadTransfers().catch(() => {}); },
  'transfers-filter-job': (el) => { setTransfersJobFilter(el.dataset.id || ''); loadTransfers().catch(() => {}); },
  'transfers-toggle-enc': () => { state.transfersPage = 0; toggleTransfersEncryptedOnly(); loadTransfers().catch(() => {}); },
  'transfers-reset-filters': () => { resetTransfersFilters(); loadTransfers().catch(() => {}); },
  'transfers-prev-page': () => {
    if (state.transfersPage > 0) {
      state.transfersPage -= 1;
      document.querySelector('#view-transfers .ledger-scroll')?.scrollTo({ top: 0 });
      loadTransfers().catch(() => {});
    }
  },
  'transfers-next-page': () => {
    const totalPages = Math.max(1, Math.ceil((state.transfersTotal || 0) / (state.transfersPageSize || 20)));
    if (state.transfersPage + 1 < totalPages) {
      state.transfersPage += 1;
      document.querySelector('#view-transfers .ledger-scroll')?.scrollTo({ top: 0 });
      loadTransfers().catch(() => {});
    }
  },
  'transfers-goto-page': (el) => {
    gotoTransfersPage(Number(el.dataset.page));
    document.querySelector('#view-transfers .ledger-scroll')?.scrollTo({ top: 0 });
    loadTransfers().catch(() => {});
  },
  'transfers-page-size': (el) => {
    setTransfersPageSize(Number(el.dataset.size));
    document.querySelector('#view-transfers .ledger-scroll')?.scrollTo({ top: 0 });
    loadTransfers().catch(() => {});
  },
  'set-audit-filter': (el) => {
    state.auditFilter = el.dataset.val || 'all';
    renderAuditLogs();
  },
  'export-audit-csv': () => exportAuditCsv(),
  'toggle-log-pause': () => {
    state.liveLogsPaused = !state.liveLogsPaused;
    if (!state.liveLogsPaused) {
      state.liveLogsBuffered = 0;
      renderLiveLogs();
      toast('已恢复本机实时日志滚屏', 'ok');
    } else {
      syncLiveLogPauseBtn();
      toast('已暂停滚屏（新动态仍在后台缓存）');
    }
  },
  'export-live-logs': () => openLogExportModal({ kind: 'local' }),
  'copy-config-path': () => state.overview?.config_path && copyText(state.overview.config_path, '已复制配置文件路径'),
  'copy-private': (el) => copyText(privateValue(el.previousElementSibling), el.dataset.label),
  'copy-text': (el) => {
    copyText(el.dataset.copy, el.dataset.label || '已复制');
    if (el?.classList?.contains('copyable')) {
      el.classList.add('is-copied');
      setTimeout(() => el.classList.remove('is-copied'), 1100);
    }
  },
  'refresh': () => refreshAll(true),
  'run-all': () => runAllEnabled(),
  'open-active-work': () => {
    const runningIds = Object.keys(state.liveProgress || {});
    const fallbackRunning = state.overview?.running_jobs || [];
    const jobId = runningIds[0] || fallbackRunning[0];
    if (jobId) {
      openJobDetail(jobId);
      return;
    }
    const activeUpload = (state.filesBgUploads || []).find(
      (t) => t.status === 'uploading' || t.status === 'committing',
    );
    if (activeUpload) {
      toggleUploadDockMinimized(false);
      switchView('files', 'files');
      openFilesForServer(activeUpload.server_id, activeUpload.dir || '');
      return;
    }
    switchView('overview');
  },
  'open-cmd': () => openCmdPalette(),
  'open-secret-modal': () => { closePopovers(); document.getElementById('secret-form').reset(); openModal('secret-modal'); },
  'open-webhook-modal': (el) => openWebhookModal(el.dataset.name || null),
  'open-decrypt-modal': (el) => {
    const jobId = el.dataset.id || '';
    const transferId = Number(el.dataset.tid || 0);
    const fileName = el.dataset.name || `#${transferId}`;
    const keyRef = el.dataset.keyRef || '';
    if (!jobId || !transferId) return;
    state.decryptContext = { jobId, transferId, fileName, keyRef };
    document.getElementById('decrypt-backup-form')?.reset();
    const sub = document.getElementById('decrypt-modal-sub');
    if (sub) sub.textContent = `${maskText(jobId)} · ${maskText(fileName)}`;
    const hint = document.getElementById('decrypt-key-hint');
    if (hint) {
      hint.textContent = keyRef
        ? `当前任务已绑定密钥引用（${maskText(keyRef)}），留空即可自动使用；如需使用其他离线恢复密钥可在此粘贴。`
        : '当前任务未绑定加密密钥引用，请粘贴离线保存的恢复密钥（MVB-RK1-...）。';
    }
    const resBox = document.getElementById('decrypt-result-box');
    if (resBox) {
      resBox.classList.add('hidden');
      resBox.innerHTML = '';
    }
    openModal('decrypt-backup-modal');
  },
  'decrypt-pick-dir': async () => {
    try {
      const r = await api.pickLocalPath('directory', '选择解密导出父目录');
      if (r?.path) {
        const inp = document.getElementById('decrypt-output-dir');
        if (inp) inp.value = r.path;
      }
    } catch (e) {
      if (!e.staleSession) toast(e.message, 'err');
    }
  },
  'set-disk-watermark-preset': (el) => {
    const mb = Math.max(0, Number(el.dataset.mb || 0));
    const inp = document.getElementById('opt-min-free-disk');
    if (inp) inp.value = String(mb);
    document.querySelectorAll('[data-action="set-disk-watermark-preset"]').forEach((b) => {
      b.classList.toggle('active', b === el);
    });
  },
  'set-upload-limit-preset': (el) => {
    const mb = Math.max(0, Number(el.dataset.mb || 0));
    const inp = document.getElementById('opt-max-upload-mb');
    if (inp) inp.value = String(mb);
    document.querySelectorAll('[data-action="set-upload-limit-preset"]').forEach((b) => {
      b.classList.toggle('active', b === el);
    });
  },
  'save-general-settings': async (el) => {
    const minDiskRaw = Number(document.getElementById('opt-min-free-disk')?.value || 0);
    const maxUploadRaw = Number(document.getElementById('opt-max-upload-mb')?.value || 0);
    const maxConcRaw = Number(document.getElementById('opt-max-concurrent-jobs')?.value || 3);
    const minDisk = Number.isFinite(minDiskRaw) ? Math.max(0, Math.min(1048576, Math.floor(minDiskRaw))) : 0;
    const maxUpload = Number.isFinite(maxUploadRaw) ? Math.max(0, Math.min(1048576, Math.floor(maxUploadRaw))) : 0;
    const maxConc = Number.isFinite(maxConcRaw) ? Math.max(1, Math.min(16, Math.floor(maxConcRaw))) : 3;
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      const res = await api.updateGeneralSettings({
        min_free_disk_mb: minDisk,
        max_upload_mb: maxUpload,
        max_concurrent_jobs: maxConc,
      });
      state.generalSettings = Object.assign({}, state.generalSettings, {
        min_free_disk_mb: res.min_free_disk_mb,
        max_upload_mb: res.max_upload_mb,
        max_concurrent_jobs: res.max_concurrent_jobs,
      });
      renderGeneralSettingsUI();
      const note = document.getElementById('sec-general-save-note');
      if (note && res.restart_note) note.textContent = res.restart_note;
      toast(res.restart_note || '已保存存储与并发设置', 'ok');
      refreshAll(false, { background: true });
    } catch (e) {
      if (!e.staleSession && !e.cancelled) toast('保存失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'set-hot-update-preset': (el) => {
    const inp = document.getElementById('opt-hot-update-url');
    if (inp) {
      inp.value = el.dataset.url || '';
      inp.focus();
    }
    renderHotUpdateSection();
  },
  'copy-hot-update-url': () => {
    const val = (document.getElementById('opt-hot-update-url')?.value || state.hotUpdateStatus?.release_url || '').trim()
      || 'https://github.com/loserkl/MavltBackup/releases';
    copyText(val, '已复制 Release 更新链接，可直接发给朋友粘贴');
  },
  'save-hot-update-settings': async (el) => {
    const url = String(document.getElementById('opt-hot-update-url')?.value || '').trim();
    const autoCheck = Boolean(document.getElementById('opt-hot-update-auto-check')?.checked);
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      const res = await api.updateHotUpdateSettings({ release_url: url, auto_check: autoCheck });
      state.hotUpdateStatus = res;
      if (!url) state.hotUpdateCheck = null;
      renderHotUpdateSection();
      toast(url ? '已保存 Release 热更新源链接' : '已清空并停用在线热更新源', 'ok');
    } catch (e) {
      if (!e.staleSession && !e.cancelled) toast('保存热更新配置失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'check-hot-update': async (el) => {
    const url = String(document.getElementById('opt-hot-update-url')?.value || '').trim();
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      const res = await api.checkHotUpdate(url ? { release_url: url } : {});
      state.hotUpdateCheck = res;
      renderHotUpdateSection();
      if (res.state === 'hot_available') {
        toast(`发现可热更新版本 v${res.latest_version}（${fmtBytes(res.bundle_size_bytes || 0)}）`, 'ok');
      } else if (res.state === 'full_required') {
        toast(`发现新版本 v${res.latest_version}，需下载完整安装包升级`, 'warn');
      } else {
        toast(`当前已是最新版本 v${res.effective_version || res.latest_version}`, 'ok');
      }
    } catch (e) {
      if (!e.staleSession && !e.cancelled) toast('检查更新失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'apply-hot-update': async (el) => {
    const url = String(document.getElementById('opt-hot-update-url')?.value || state.hotUpdateStatus?.release_url || '').trim();
    const expectedVersion = el.dataset.version || state.hotUpdateCheck?.latest_version || '';
    const expectedSha256 = el.dataset.sha || state.hotUpdateCheck?.bundle_sha256 || '';
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      if (url && url !== (state.hotUpdateStatus?.release_url || '')) {
        try {
          await api.updateHotUpdateSettings({
            release_url: url,
            auto_check: Boolean(document.getElementById('opt-hot-update-auto-check')?.checked),
          });
        } catch (saveErr) {
          if (saveErr?.cancelled || saveErr?.staleSession) return;
        }
      }
      const status = await api.applyHotUpdate({
        release_url: url,
        expected_version: expectedVersion || undefined,
        expected_sha256: expectedSha256 || undefined,
      });
      state.hotUpdateStatus = status;
      if (status?.last_check) state.hotUpdateCheck = status.last_check;
      renderHotUpdateSection();
      const shouldReload = await askConfirm({
        title: `已安装热更新 v${status?.active_version || expectedVersion}`,
        desc: '新界面资源已通过 SHA-256 校验并生效。点击「立即刷新界面」即可加载新版（无需重装或重启后台服务）。',
        okText: '立即刷新界面',
      });
      if (shouldReload) {
        location.reload();
      }
    } catch (e) {
      if (!e.staleSession && !e.cancelled) toast('应用热更新失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'rollback-hot-update': async (el) => {
    const ok = await askConfirm({
      title: '恢复为客户端内置界面版本？',
      desc: '将移除本地热更新覆盖并立即切回应用内置的原始界面资源，不影响任何备份任务与服务器配置。',
      okText: '确认恢复',
      danger: true,
    });
    if (!ok) return;
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      const status = await api.rollbackHotUpdate();
      state.hotUpdateStatus = status;
      state.hotUpdateCheck = status?.last_check || null;
      renderHotUpdateSection();
      toast('已恢复内置界面版本，正在刷新界面…', 'ok');
      setTimeout(() => location.reload(), 400);
    } catch (e) {
      if (!e.staleSession && !e.cancelled) toast('恢复失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'reload-after-hot-update': () => {
    location.reload();
  },
  'save-local-backup-settings': async (el) => {
    const enabled = Boolean(document.getElementById('opt-local-backup-enabled')?.checked);
    const intervalRaw = Number(document.getElementById('opt-local-backup-interval')?.value || 24);
    const keepRaw = Number(document.getElementById('opt-local-backup-keep')?.value || 14);
    const dirRaw = String(document.getElementById('opt-local-backup-dir')?.value || '').trim();
    const interval_hours = Number.isFinite(intervalRaw) ? Math.max(1, Math.min(168, Math.floor(intervalRaw))) : 24;
    const keep_count = Number.isFinite(keepRaw) ? Math.max(1, Math.min(365, Math.floor(keepRaw))) : 14;
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      const res = await api.updateLocalBackupSettings({
        enabled,
        interval_hours,
        keep_count,
        backup_dir: dirRaw,
      });
      if (res?.status) state.localBackupStatus = res.status;
      renderLocalBackupSection();
      toast(enabled ? `已保存本地配置定时备份策略（每 ${interval_hours} 小时 · 保留 ${keep_count} 份）` : '已关闭本地配置自动定时备份', 'ok');
      loadSecurity({ background: true }).catch(() => {});
    } catch (e) {
      if (!e.staleSession && !e.cancelled) toast('保存备份策略失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'run-local-backup-now': async (el) => {
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      const res = await api.runLocalBackupNow();
      if (res?.status) state.localBackupStatus = res.status;
      await loadSecurity();
      const sz = res?.result?.record?.archive_size || 0;
      toast(`本地配置与数据库热备份完成（${fmtBytes(sz)}）`, 'ok');
    } catch (e) {
      if (!e.staleSession && !e.cancelled) toast('本地备份失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'pick-local-backup-dir': async (el) => {
    el.disabled = true;
    try {
      const r = await api.pickLocalPath('directory', '选择本地配置备份保存文件夹');
      if (!r.cancelled && r.path) {
        const inp = document.getElementById('opt-local-backup-dir');
        if (inp) inp.value = r.path;
      }
    } catch (e) {
      if (!e.staleSession) toast(humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
    }
  },
  'open-local-backup-dir': async () => {
    try {
      await api.openLocalBackupDir();
    } catch (e) {
      if (!e.staleSession) toast(humanizeError(e.message), 'err');
    }
  },
  'verify-local-backup': async (el) => {
    const id = el.dataset.id;
    if (!id) return;
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      const res = await api.verifyLocalBackup(id);
      const rep = res?.report;
      if (rep?.ok) {
        toast(`快照校验通过：${(rep.verified_files || []).join('、')} + SQLite 完整性 OK`, 'ok');
      } else {
        toast(`快照校验失败：${(rep?.errors || ['归档已损坏']).join('；')}`, 'err');
      }
    } catch (e) {
      if (!e.staleSession) toast('校验失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'download-local-backup': async (el) => {
    const id = el.dataset.id;
    if (!id) return;
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      const { blob, filename } = await api.downloadLocalBackup(id);
      downloadBlob(blob, filename);
      toast(`已下载本地配置快照 ${filename}`, 'ok');
    } catch (e) {
      if (!e.staleSession) toast('下载失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'delete-local-backup': async (el) => {
    const id = el.dataset.id;
    if (!id) return;
    const ok = await askConfirm({
      title: '删除本地配置备份快照？',
      desc: `将永久移除归档快照 ${id}（不影响当前正在运行的配置与数据库）。`,
      okText: '确认删除',
      danger: true,
    });
    if (!ok) return;
    el.disabled = true;
    try {
      const res = await api.deleteLocalBackup(id);
      if (res?.status) state.localBackupStatus = res.status;
      await loadSecurity();
      toast('已删除该本地配置快照', 'ok');
    } catch (e) {
      if (!e.staleSession && !e.cancelled) toast('删除失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
    }
  },
  'export-diagnostic-bundle': () => downloadDiagnosticBundle(),
  'srv-set-view-mode': (el) => setServerViewMode(el.dataset.mode),
  'srv-fleet-open': (el) => {
    state.serverViewMode = 'single';
    selectServer(el.dataset.id, true);
  },
  'srv-audit-timeline': (el) => { closePopovers(); openServerAuditTimeline(el.dataset.id); },
  'srv-cfg-refresh': (el) => loadServerConfigFiles(el.dataset.id),
  'srv-cfg-cat': (el) => setServerConfigCatFilter(el.dataset.val),
  'srv-cfg-edit': (el) => openFileEditor(el.dataset.path, false, el.dataset.id),
  'srv-cfg-open-input': (el) => {
    const srv = state.servers.find((s) => s.id === el.dataset.id);
    const os = srv?.os || 'linux';
    const raw = (document.getElementById('srv-cfg-custom-path')?.value || '').trim();
    const norm = normalizeClientRemotePath(os, raw);
    if (!norm || !isValidClientRemotePath(os, raw)) {
      toast(isWindowsOs(os) ? '请输入有效的 Windows 配置文件路径（如 C:\\ProgramData\\ssh\\sshd_config）' : '请输入以 / 开头的完整配置文件路径', 'warn');
      return;
    }
    openFileEditor(norm, false, el.dataset.id);
  },
  'srv-cfg-pin-input': (el) => {
    const p = (document.getElementById('srv-cfg-custom-path')?.value || '').trim();
    togglePinServerConfig(el.dataset.id, p);
  },
  'srv-cfg-pin': (el) => togglePinServerConfig(el.dataset.id, el.dataset.path),
  'srv-cfg-validate': (el) => validateConfigFromList(el.dataset.id, el.dataset.validator, el.dataset.path),
  'srv-cfg-backups': (el) => showEditorConfigBackups(el.dataset.id, el.dataset.path),
  'fe-validate-config': () => validateActiveEditorConfig(),
  'fe-show-backups': () => showEditorConfigBackups(),
  'fe-restore-backup': (el) => loadBackupIntoEditor(el.dataset.sid, el.dataset.target, el.dataset.bak),
  'fe-open-write-perms': () => {
    const sid = state.filesEditingServerId;
    closeModal('file-editor-modal');
    if (sid) openServerModal(sid, false, 4);
  },
  'toggle-jobs-batch': () => {
    state.jobsBatchMode = !state.jobsBatchMode;
    if (!state.jobsBatchMode) state.jobsSelected = new Set();
    renderJobsSurface();
  },
  'jobs-batch-select-all': (el) => {
    const ids = (el.dataset.ids || '').split(',').map((s) => s.trim()).filter(Boolean);
    const allIn = ids.length > 0 && ids.every((id) => state.jobsSelected.has(id));
    if (allIn) ids.forEach((id) => state.jobsSelected.delete(id));
    else ids.forEach((id) => state.jobsSelected.add(id));
    renderJobsSurface();
  },
  'detail-prev-job': () => {
    if (state.jobs.length <= 1) {
      return;
    }
    const idx = state.jobs.findIndex((x) => x.config.id === state.selectedJobId);
    const nextIdx = idx >= 0 ? (idx - 1 + state.jobs.length) % state.jobs.length : 0;
    openJobDetail(state.jobs[nextIdx].config.id);
  },
  'detail-next-job': () => {
    if (state.jobs.length <= 1) {
      return;
    }
    const idx = state.jobs.findIndex((x) => x.config.id === state.selectedJobId);
    const nextIdx = idx >= 0 ? (idx + 1) % state.jobs.length : 0;
    openJobDetail(state.jobs[nextIdx].config.id);
  },
  'jobs-batch-run': async (el) => {
    const jobMap = new Map(state.jobs.map((x) => [x.config.id, x]));
    const ids = Array.from(state.jobsSelected).filter((id) => {
      const item = jobMap.get(id);
      return Boolean(item && !item.running);
    });
    if (!ids.length) { toast('所选任务均在运行或为空', 'warn'); return; }
    el.disabled = true;
    el.classList.add('is-loading');
    let ok = 0;
    let err = 0;
    try {
      for (const id of ids) {
        try { await api.runJob(id); ok += 1; } catch { err += 1; }
      }
      toast(`批量触发完成：${ok} 个已启动${err ? ` · ${err} 个失败` : ''}`, err ? 'warn' : 'ok');
      refreshAll(false);
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'jobs-batch-enable': async (el) => {
    const targets = state.jobs.filter((x) => state.jobsSelected.has(x.config.id) && !x.config.enabled);
    if (!targets.length) { toast('所选任务已全部处于开启状态'); return; }
    el.disabled = true;
    el.classList.add('is-loading');
    let ok = 0;
    try {
      for (const item of targets) {
        await api.toggleJob(item.config.id);
        ok += 1;
      }
      toast(`已批量开启 ${ok} 个备份任务`, 'ok');
      await refreshAll(false);
    } catch (e) {
      if (!e.staleSession) toast('批量开启部分失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'jobs-batch-pause': async (el) => {
    const targets = state.jobs.filter((x) => state.jobsSelected.has(x.config.id) && x.config.enabled);
    if (!targets.length) { toast('所选任务已全部处于暂停状态'); return; }
    el.disabled = true;
    el.classList.add('is-loading');
    let ok = 0;
    try {
      for (const item of targets) {
        await api.toggleJob(item.config.id);
        ok += 1;
      }
      toast(`已批量暂停 ${ok} 个备份任务`, 'ok');
      await refreshAll(false);
    } catch (e) {
      if (!e.staleSession) toast('批量暂停部分失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'jobs-batch-test': async (el) => {
    const items = state.jobs.filter((x) => state.jobsSelected.has(x.config.id));
    if (!items.length) return;
    el.disabled = true;
    el.classList.add('is-loading');
    openReport('批量 SSH 连接测试', `正在并发检测 ${items.length} 个任务…`, '<div class="modal-loader"><span class="spin-ring"></span><span>测试远端连通性与目录可读性…</span></div>');
    const results = [];
    let idx = 0;
    const worker = async () => {
      while (idx < items.length) {
        const it = items[idx++];
        try {
          const r = await api.testSsh(it.config.id);
          results.push({ name: displayName(it.config), id: it.config.id, ok: true, detail: `${r.latency_ms}ms · ${maskText(r.remote_cwd || 'OK')}` });
        } catch (e) {
          results.push({ name: displayName(it.config), id: it.config.id, ok: false, detail: maskText(humanizeError(e.message)) });
        }
      }
    };
    try {
      await Promise.all(Array.from({ length: Math.min(3, items.length) }, worker));
      const okCnt = results.filter((r) => r.ok).length;
      openReport(
        '批量 SSH 测试结果',
        `${okCnt} 成功 · ${results.length - okCnt} 失败`,
        `<div class="panel-box tbl-box"><table class="tbl"><thead><tr><th>任务</th><th>状态</th><th>详情</th></tr></thead><tbody>${results.map((r) => `<tr><td><strong>${esc(r.name)}</strong></td><td><span class="inline-badge ${r.ok ? 'ok' : 'err'}">${r.ok ? '连通' : '失败'}</span></td><td class="muted mono">${esc(r.detail)}</td></tr>`).join('')}</tbody></table></div>`,
      );
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'close-modal': (el) => {
    if (el.dataset.modal === 'file-tail-modal') stopTailAutoFollow();
    if (el.dataset.modal === 'decrypt-backup-modal') {
      const k = document.getElementById('decrypt-recovery-key');
      if (k) k.value = '';
      state.decryptContext = null;
    }
    if (el.dataset.modal === 'log-export-modal') {
      state.logExportContext = null;
    }
    closeModal(el.dataset.modal);
  },
  'close-top-modal': () => {
    const top = getTopModalId();
    if (top === 'stepup-modal') { resolveStepUpPrompt(null); return; }
    if (top === 'file-editor-modal') { closeFileEditorSafely(); return; }
    if (top === 'file-image-modal') { closeImagePreview(); return; }
    if (top === 'file-tail-modal') stopTailAutoFollow();
    if (top === 'decrypt-backup-modal') {
      const k = document.getElementById('decrypt-recovery-key');
      if (k) k.value = '';
      state.decryptContext = null;
    }
    if (top === 'log-export-modal') {
      state.logExportContext = null;
    }
    closeTopModal();
  },
  'confirm-yes': (_el, ev) => {
    if (isConfirmBlockingEnter() && ev && ev.detail === 0) {
      ev.preventDefault();
      flashConfirmNoEnterHint();
      return;
    }
    resolveConfirm(true);
  },
  'confirm-no': () => resolveConfirm(false),
  'start-tour': () => { closePopovers(); startTour(); },
  'close-tour': () => closeTour(),
  'step-tour': (el) => stepTour(el.dataset.delta),
  'dismiss-guide': () => { setPref(PREF_KEYS.GUIDE_DISMISSED, true); renderJobsSurface(); },
  'toggle-pop': (el, ev) => { ev.stopPropagation(); togglePopById(el.dataset.pop); },
  'set-jobs-tab': (el) => { closePopovers(); setJobsPageTab(el.dataset.jtab); },
  'set-job-sort': (el) => {
    closePopovers();
    state.jobSort = el.dataset.sort;
    document.getElementById('sort-label').textContent = {
      name: '按名称',
      status: '按状态',
      next: '按下次计划',
      backups: '按份数',
      bytes: '按占用',
    }[state.jobSort] || '排序';
    renderJobsSurface();
  },
  'toggle-jobs-layout': () => {
    state.jobsLayout = state.jobsLayout === 'cards' ? 'list' : 'cards';
    setPref(PREF_KEYS.JOBS_LAYOUT, state.jobsLayout);
    renderJobsSurface();
  },
  'open-editor': (el) => { closePopovers(); openJobEditor(el.dataset.id || null, el.dataset.template || null); },
  'submit-job-btn': () => document.getElementById('job-form').requestSubmit(),
  'open-detail': (el) => openJobDetail(el.dataset.id),
  'set-detail-tab': (el) => {
    if (state.detailSubTab !== el.dataset.tab) state.detailPage = 0;
    state.detailSubTab = el.dataset.tab;
    renderCurrentJobDetail();
    if (state.detailSubTab === 'backups' && state.selectedJobId) loadJobBackups(state.selectedJobId);
    else if (state.detailSubTab === 'trash' && state.selectedJobId) loadJobTrash(state.selectedJobId);
  },
  'refresh-job-trash': (el) => loadJobTrash(el.dataset.id),
  'restore-trash-item': async (el) => {
    const id = el.dataset.id;
    const tid = Number(el.dataset.tid);
    if (!id || !tid) return;
    el.disabled = true;
    el.classList.add('is-loading');
    try {
      const r = await api.restoreJobTrash(id, tid);
      toast(`已安全还原至 ${maskText(r.restored_path || '原备份目录')}`, 'ok');
      await Promise.all([loadJobTrash(id), loadJobBackups(id), refreshAll(false)]);
    } catch (e) {
      if (!e.staleSession) toast('还原失败：' + humanizeError(e.message), 'err');
    } finally {
      el.disabled = false;
      el.classList.remove('is-loading');
    }
  },
  'show-drill-history': (el) => {
    const id = el.dataset.id;
    const drills = state.jobDrills[id] || [];
    const rows = drills
      .map(
        (d) => `<tr>
          <td class="num muted">${esc(fmtTime(d.executed_at))}</td>
          <td><span class="inline-badge ${d.restore_ok ? 'ok' : 'err'}">${d.restore_ok ? '通过' : '失败'}</span></td>
          <td class="r num">${fmtBytes(d.restored_bytes)}</td>
          <td class="r num muted">${fmtDuration(d.duration_ms)}</td>
          <td class="muted">${esc(maskText(d.summary || ''))}</td>
        </tr>`,
      )
      .join('');
    openReport(
      '历史恢复演练记录',
      `共 ${drills.length} 次隔离试恢复演练`,
      `<div class="panel-box tbl-box"><table class="tbl"><thead><tr><th>演练时间</th><th>结果</th><th class="r">试恢复大小</th><th class="r">耗时</th><th>摘要</th></tr></thead><tbody>${rows || '<tr><td colspan="5" class="zero-box">暂无演练记录</td></tr>'}</tbody></table></div>`,
    );
  },
  'preview-enc-migration': async (el) => {
    const id = el.dataset.id;
    if (!id) return;
    openReport('旧明文备份迁移预演', '只读扫描未加密的历史副本（绝不自动删除）…', '<div class="modal-loader"><span class="spin-ring"></span><span>正在扫描…</span></div>');
    try {
      const r = await api.encryptionMigrationPreview(id);
      const rows = (r.items || [])
        .map(
          (it) => `<tr>
            <td class="path-wrap mono">${esc(maskText(it.local_path))}</td>
            <td class="r num">${fmtBytes(it.size)}</td>
            <td class="num muted">${esc(fmtTime(it.created_at))}</td>
            <td>${it.exists ? '<span class="inline-badge warn">明文存在</span>' : '<span class="inline-badge neutral">文件已移除</span>'}</td>
          </tr>`,
        )
        .join('');
      openReport(
        '旧明文备份迁移预演',
        `发现 ${r.legacy_plaintext_count} 份旧明文副本 · 自动删除已关闭`,
        `<div class="auth-banner warn" style="margin-bottom:10px">${esc(r.note || '')}</div><div class="panel-box tbl-box"><table class="tbl"><thead><tr><th>本地路径</th><th class="r">大小</th><th>创建时间</th><th>状态</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="zero-box">无旧明文副本</td></tr>'}</tbody></table></div>`,
      );
    } catch (e) {
      closeModal('report-modal');
      toast('预览失败：' + humanizeError(e.message), 'err');
    }
  },
  'run-job': (el, ev) => {
    ev.stopPropagation();
    if (el.closest('#report-modal')) closeModal('report-modal');
    triggerRun(el.dataset.id);
  },
  'cancel-job': (el, ev) => { ev.stopPropagation(); triggerCancelJob(el.dataset.id); },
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
  'scan-remote-from-config': (el) => { state.detailSubTab = 'remote'; renderCurrentJobDetail(); scanRemoteFiles(el.dataset.id); },
  'preview-retention': (el) => { closePopovers(); previewRetention(el.dataset.id, true); },
  'exec-retention': async (el) => {
    const allowAnomaly = el.dataset.anomaly === '1';
    if (await askConfirm({ title: `确认清理 ${el.dataset.count} 份过期备份？`, desc: `${allowAnomaly ? '已触发大批量删除保护，确认覆盖后将' : '将'}永久删除超期旧文件，释放约 ${el.dataset.freed} 空间。`, okText: '确认清理' })) {
      await previewRetention(el.dataset.id, false, el.dataset.digest || null, allowAnomaly);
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
  'test-desktop-notify': (el) => handleNotification(el, 'desktop'),
  'test-browser-notify': (el) => handleNotification(el, 'browser'),
  'apply-email-preset': (el) => applyEmailPreset(el.dataset.preset),
  'test-email-settings': (el) => handleTestEmail(el),
  'set-monitor-interval': (el) => applyMonitorIntervalPreset(el.dataset.secs),
  'run-monitor-now': (el) => handleRunMonitorNow(el, () => refreshAll(false, { background: true })),
  'open-manual': (el) => openManualView(el?.dataset?.topic || null),
  'manual-set-os': (el) => {
    const os = el?.dataset?.os;
    if (!['macos', 'windows', 'linux'].includes(os)) return;
    state.manualOs = os;
    renderManualCurrent({ os });
  },
  'manual-select-topic': (el) => {
    const topic = el.dataset.topic || 'quickstart';
    state.manualTopic = topic;
    state.manualQuery = '';
    renderManualCurrent({ topic, query: '', focusTopicId: topic !== 'all' ? topic : null });
    document.querySelector('#view-manual .manual-content')?.scrollTo({ top: 0, behavior: 'smooth' });
  },
  'manual-clear-search': () => {
    state.manualQuery = '';
    renderManualCurrent({ query: '' });
    document.getElementById('manual-search')?.focus();
  },
  'manual-copy-cmd': (el) => copyText(el.dataset.cmd || '', '已复制命令'),
  'manual-jump': (el) => jumpFromManual(el.dataset.view, el.dataset.scroll || ''),
  'manual-apply-smtp': (el) => {
    const preset = el.dataset.preset;
    switchView('alerts');
    setAlertsTab('email', { scrollTop: false });
    applyEmailPreset(preset);
    requestAnimationFrame(() => {
      const form = document.getElementById('email-settings-form');
      if (form) {
        form.enabled.checked = true;
        form.username?.focus();
      }
    });
    toast('已自动填入该邮箱 SMTP 参数，请继续填写邮箱账号、授权码与收件人', 'ok');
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
    const key = state.hostKeyByButton?.get(el);
    if (!key) return;
    if (!(await askConfirm({
      title: `移除主机 #${el.closest('tr').sectionRowIndex + 1} 的指纹？`,
      desc: `${maskedEndpoint(key)} · ${key.key_type} · ${key.fingerprint_sha256}。移除后下次连接会重新校验。`,
      okText: '移除',
    }))) return;
    try {
      await api.deleteHostKey(key.host, key.port);
      toast('已移除', 'ok');
      await loadSecurity();
    } catch (e) {
      if (!e.staleSession) toast(maskText(e.message), 'err');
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
    copyText(maskText(state.liveLogs.map((ev) => `[${ev.timestamp}] [${(ev.level || 'info').toUpperCase()}] ${ev.job_id ? `[${ev.job_id}] ` : ''}${ev.message}`).join('\n')), '已复制脱敏日志');
  },
};

const DELETE_ACTIONS_NO_ENTER = new Set([
  'delete-job',
  'srv-delete',
  'srv-snippet-del',
  'fm-delete',
  'fm-delete-sel',
  'fm-toggle-delete-lock',
  'delete-secret',
  'remove-host-key',
  'delete-webhook',
  'exec-retention',
  'revoke-ssh-key',
  'delete-local-backup',
]);

function bindGlobalDelegation() {
  document.addEventListener(
    'keydown',
    (ev) => {
      if (ev.key !== 'Enter' && ev.key !== 'NumpadEnter') return;
      const actEl = ev.target?.closest?.('[data-action]');
      if (actEl && DELETE_ACTIONS_NO_ENTER.has(actEl.dataset.action)) {
        ev.preventDefault();
        ev.stopPropagation();
        toast('删除操作不允许回车执行，请用鼠标点击确认', 'warn');
      }
    },
    true,
  );

  document.addEventListener('click', (ev) => {
    if (ev.target.closest('.job-batch-chk, input[data-change], label:has(input[data-change])')) return;
    const el = ev.target.closest('[data-action]');
    if (el && ACTIONS[el.dataset.action]) {
      if (el.tagName === 'BUTTON' && el.closest('summary')) {
        ev.preventDefault();
        ev.stopPropagation();
      }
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
    } else if (ch === 'job-batch-toggle') {
      const id = ev.target.dataset.id;
      if (!id) return;
      if (ev.target.checked) state.jobsSelected.add(id);
      else state.jobsSelected.delete(id);
      renderJobsSurface();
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
    } else if (ch === 'toggle-privacy-mode') {
      const next = setPrivacyModeEnabled(!!ev.target.checked);
      rerenderAllVisibleForPrivacy();
      toast(next ? '已开启隐私遮罩' : '已关闭隐私遮罩（明文显示主机地址）', 'ok');
    } else if (ch === 'toggle-password-protection') {
      const wantOn = !!ev.target.checked;
      if (!wantOn) {
        const ok = await askConfirm({
          title: '确认关闭登录密码保护？',
          desc: '关闭后，本机回环地址打开控制台将跳过登录密码与常规二次密码校验（远程/代理访问仍禁止关闭，rm -rf / 等关键目录删除仍永久拦截）。确认后需输入一次当前管理密码。',
          okText: '继续验证密码',
        });
        if (!ok) {
          renderSecurityPolicyUI();
          return;
        }
      }
      try {
        const res = await api.updateSecuritySettings({ password_protection_enabled: wantOn });
        state.securitySettings = Object.assign({}, state.securitySettings, res);
        if (state.authMeta) {
          state.authMeta.password_protection_enabled = res.password_protection_enabled !== false;
          state.authMeta.password_protection_effective = res.password_protection_effective !== false;
        }
        if (res.relogin_required) {
          lockConsole('password_protection_enabled', { skipServer: true });
          return;
        }
        if (res.password_protection_enabled === false) {
          purgeTabSession();
        }
        resetClientIdleTimer();
        renderSecurityPolicyUI();
        renderGeneralSettingsUI();
        await loadSecurity();
        toast(wantOn ? '已重新开启密码保护' : '已关闭登录密码保护（仅限本机回环访问，可随时重新开启）', 'ok');
      } catch (e) {
        renderSecurityPolicyUI();
        if (!e.staleSession && !e.cancelled) toast('保存密码保护设置失败：' + humanizeError(e.message), 'err');
      }
    } else if (ch === 'toggle-lock-on-refresh') {
      const wantOn = !!ev.target.checked;
      try {
        const res = await api.updateSecuritySettings({ lock_on_refresh: wantOn });
        state.securitySettings = Object.assign({}, state.securitySettings, res);
        if (state.authMeta) state.authMeta.lock_on_refresh = res.lock_on_refresh !== false;
        if (res.lock_on_refresh === false) persistTabSession(state.sessionInfo);
        else purgeTabSession();
        renderSecurityPolicyUI();
        await loadSecurity();
        toast(wantOn ? '已开启「刷新页面自动锁定」' : '已关闭「刷新页面自动锁定」（同标签页刷新将保持登录）', 'ok');
      } catch (e) {
        renderSecurityPolicyUI();
        if (!e.staleSession) toast('保存刷新锁定设置失败：' + humanizeError(e.message), 'err');
      }
    } else if (ch === 'toggle-auto-lock') {
      const wantOn = !!ev.target.checked;
      try {
        const res = await api.updateSecuritySettings({ auto_lock_enabled: wantOn });
        state.securitySettings = Object.assign({}, state.securitySettings, res);
        if (state.authMeta) state.authMeta.auto_lock_enabled = res.auto_lock_enabled !== false;
        resetClientIdleTimer();
        renderSecurityPolicyUI();
        await loadSecurity();
        toast(wantOn ? '已开启「空闲与休眠自动锁屏」' : '已关闭「空闲与休眠自动锁屏」（仅手动锁定或重启服务退出）', 'ok');
      } catch (e) {
        renderSecurityPolicyUI();
        if (!e.staleSession) toast('保存自动锁屏设置失败：' + humanizeError(e.message), 'err');
      }
    } else if (ch === 'change-idle-timeout') {
      const secs = Number(ev.target.value) || 300;
      try {
        const res = await api.updateSecuritySettings({ idle_timeout_secs: secs });
        state.securitySettings = Object.assign({}, state.securitySettings, res);
        if (state.sessionInfo) state.sessionInfo.idle_timeout_secs = res.idle_timeout_secs || secs;
        if (state.authMeta) state.authMeta.idle_timeout_secs = res.idle_timeout_secs || secs;
        resetClientIdleTimer();
        renderSecurityPolicyUI();
        await loadSecurity();
        toast(`空闲自动锁定已调整为 ${Math.round((res.idle_timeout_secs || secs) / 60)} 分钟`, 'ok');
      } catch (e) {
        renderSecurityPolicyUI();
        if (!e.staleSession) toast('调整锁定时长失败：' + humanizeError(e.message), 'err');
      }
    } else if (ch === 'toggle-security-flag') {
      const flag = ev.target.dataset.flag;
      const wantOn = !!ev.target.checked;
      if (!flag) return;
      const FLAG_LABELS = {
        allow_remote_exec: '允许远程执行',
        allow_inline_scripts: '允许内联脚本',
        allow_root_ssh: '允许 root 登录',
        step_up_enabled: '高危操作二次密码校验（总开关）',
        step_up_on_file_upload: '上传文件二次密码校验',
        step_up_on_file_write: '编辑/改权限/解压二次密码校验',
        step_up_on_file_delete: '所有删除与清理操作二次密码校验',
        step_up_on_remote_exec: '脚本/终端/服务控制二次密码校验',
        step_up_on_settings: '系统与配置变更二次密码校验',
        block_rm_wildcard_or_relative: '拦截通配符/相对路径批量删除 (rm *)',
      };
      const label = FLAG_LABELS[flag] || flag;
      try {
        const res = await api.updateSecuritySettings({ [flag]: wantOn });
        state.securitySettings = Object.assign({}, state.securitySettings, res);
        renderSecurityPolicyUI();
        renderGeneralSettingsUI();
        toast(wantOn ? `已开启「${label}」` : `已关闭「${label}」`, 'ok');
        loadSecurity();
      } catch (e) {
        renderSecurityPolicyUI();
        if (!e.staleSession && !e.cancelled) toast('保存安全策略失败：' + humanizeError(e.message), 'err');
      }
    } else if (ch === 'toggle-autostart') {
      const wantOn = !!ev.target.checked;
      ev.target.disabled = true;
      try {
        const res = await api.updateAutostartSetting(wantOn);
        if (res?.autostart) {
          state.generalSettings = Object.assign({}, state.generalSettings, { autostart: res.autostart });
        }
        renderGeneralSettingsUI();
        toast(res?.message || (wantOn ? '已开启开机自启' : '已关闭开机自启'), 'ok');
      } catch (e) {
        renderGeneralSettingsUI();
        if (!e.staleSession && !e.cancelled) toast('设置开机自启失败：' + humanizeError(e.message), 'err');
      } finally {
        renderGeneralSettingsUI();
      }
    } else if (ch === 'toggle-desktop-notify') {
      await handleNotification(ev.target, ev.target.id === 'opt-desktop-notify' ? 'desktop' : 'events');
    } else if (ch === 'toggle-browser-notify') {
      await handleNotification(ev.target, 'browser');
    }
  });

  const mainCanvas = document.getElementById('main-canvas');
  mainCanvas?.addEventListener(
    'scroll',
    () => {
      mainCanvas.classList.toggle('is-scrolled', mainCanvas.scrollTop > 16);
    },
    { passive: true },
  );

  const bindSmoothSearch = (id, fn, delayMs = 80) => {
    const el = document.getElementById(id);
    if (!el) return;
    let timer = null;
    const run = (ev) => {
      if (timer) { clearTimeout(timer); timer = null; }
      fn(ev);
    };
    el.addEventListener('input', (ev) => {
      if (ev.isComposing) return;
      if (!el.value) { run(ev); return; }
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => { timer = null; fn(ev); }, delayMs);
    });
    el.addEventListener('compositionend', run);
  };

  bindSmoothSearch('job-search', renderJobsSurface);
  bindSmoothSearch('srv-search', renderServersView);
  const applyRerenderSearch = (target) => {
    if (!target) return;
    if (target.id === 'tpl-search-input') {
      state.templateSearch = target.value;
      const pos = target.selectionStart;
      renderJobsSurface();
      const el = document.getElementById('tpl-search-input');
      if (el) { el.focus(); el.setSelectionRange(pos, pos); }
    } else if (target.id === 'detail-backups-search') {
      state.detailBackupsSearch = target.value;
      state.detailPage = 0;
      const pos = target.selectionStart;
      renderCurrentJobDetail();
      const el = document.getElementById('detail-backups-search');
      if (el) { el.focus({ preventScroll: true }); el.setSelectionRange(pos, pos); }
    } else if (target.id === 'srv-diag-filter') {
      setServerDiagSearch(target.value);
    } else if (target.id === 'srv-svc-search') {
      const pos = target.selectionStart;
      setServerServiceSearch(target.value);
      const next = document.getElementById('srv-svc-search');
      if (next) { next.focus({ preventScroll: true }); next.setSelectionRange(pos, pos); }
    } else if (target.id === 'srv-cfg-search') {
      const pos = target.selectionStart;
      setServerConfigSearch(target.value);
      const next = document.getElementById('srv-cfg-search');
      if (next) { next.focus({ preventScroll: true }); next.setSelectionRange(pos, pos); }
    }
  };
  document.addEventListener('input', (ev) => {
    if (ev.isComposing) return;
    applyRerenderSearch(ev.target);
  });
  document.addEventListener('compositionend', (ev) => {
    applyRerenderSearch(ev.target);
  });
  document.addEventListener('keydown', (ev) => {
    if (ev.target?.id === 'srv-cfg-custom-path' && ev.key === 'Enter') {
      ev.preventDefault();
      const cur = getSelectedServer();
      const raw = ev.target.value.trim();
      const os = cur?.os || 'linux';
      const norm = normalizeClientRemotePath(os, raw);
      if (cur && norm && isValidClientRemotePath(os, raw)) openFileEditor(norm, false, cur.id);
      else toast(isWindowsOs(os) ? '请输入有效的 Windows 配置文件路径' : '请输入以 / 开头的完整配置文件路径', 'warn');
    } else if (ev.target?.id === 'srv-custom-cmd' && ev.key === 'Enter') {
      ev.preventDefault();
      const cur = getSelectedServer();
      const cmd = ev.target.value.trim();
      if (cur && cmd) runServerDiag(cur.id, 'custom', { customCmd: cmd });
    } else if (ev.target?.id === 'srv-netprobe-target' && ev.key === 'Enter') {
      ev.preventDefault();
      const cur = getSelectedServer();
      const target = ev.target.value.trim();
      if (cur && target) runServerDiag(cur.id, 'net_probe', { target });
    } else if (ev.target?.id === 'srv-log-custom-path' && ev.key === 'Enter') {
      ev.preventDefault();
      const cur = getSelectedServer();
      const raw = ev.target.value.trim();
      const os = cur?.os || 'linux';
      const norm = normalizeClientRemotePath(os, raw);
      if (cur && norm && isValidClientRemotePath(os, raw)) pickServerLogSource(cur.id, 'file', norm, raw);
      else if (raw) toast(isWindowsOs(os) ? '请输入有效的 Windows 日志路径' : '请输入以 / 开头的完整日志路径', 'err');
    } else if (ev.target?.id === 'srv-log-kw' && ev.key === 'Enter') {
      ev.preventDefault();
      setServerLogOption({ keyword: ev.target.value.trim() }, true);
    }
  });
  document.getElementById('cmd-input')?.addEventListener('input', renderCmdList);
  document.getElementById('runs-job-filter')?.addEventListener('change', () => { state.runsPage = 0; loadRuns().catch(() => {}); });
  document.getElementById('runs-range-filter')?.addEventListener('change', () => { state.runsPage = 0; loadRuns().catch(() => {}); });
  document.getElementById('runs-status-filter')?.addEventListener('change', () => { state.runsPage = 0; loadRuns().catch(() => {}); });
  bindSmoothSearch('runs-search', () => { state.runsPage = 0; loadRuns().catch(() => {}); });
  document.getElementById('transfers-job-filter')?.addEventListener('change', () => { state.transfersPage = 0; loadTransfers().catch(() => {}); });
  document.getElementById('transfers-range-filter')?.addEventListener('change', () => { state.transfersPage = 0; loadTransfers().catch(() => {}); });
  document.getElementById('transfers-status-filter')?.addEventListener('change', () => { state.transfersPage = 0; loadTransfers().catch(() => {}); });
  bindSmoothSearch('transfers-search', () => { state.transfersPage = 0; loadTransfers().catch(() => {}); });
  bindSmoothSearch('audit-search', renderAuditLogs);
  document.getElementById('log-job-filter')?.addEventListener('change', renderLiveLogs);
  bindSmoothSearch('log-search', renderLiveLogs);
  bindSmoothSearch('manual-search', (ev) => {
    state.manualQuery = ev.target?.value ?? document.getElementById('manual-search')?.value ?? '';
    renderManualCurrent();
  });

  document.getElementById('gate-login-form')?.addEventListener('submit', (ev) => {
    ev.preventDefault();
    submitGateLogin();
  });

  document.getElementById('gate-setup-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (document.hidden) {
      return;
    }
    const f = ev.target;
    const code = f.pairing_code.value.trim();
    const pwd = f.password.value;
    const pwd2 = f.confirm_password.value;
    if (!code) { setGateNotice('请输入本机一次性配对码', 'err'); return; }
    if (pwd.length < 10) { setGateNotice('独立管理密码长度不得少于 10 个字符', 'err'); return; }
    if (pwd !== pwd2) { setGateNotice('两次输入的管理密码不一致', 'err'); return; }
    const setupAttempt = ++gateSetupGen;
    const isStaleSetup = () => isUnlocked || document.hidden || setupAttempt !== gateSetupGen;
    f.pairing_code.value = '';
    f.password.value = '';
    f.confirm_password.value = '';
    f.querySelectorAll('.pw-eye.showing').forEach(togglePasswordVisibility);
    const btn = f.querySelector('button[type="submit"]');
    if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
    try {
      const res = await api.authSetup(code, pwd);
      if (isStaleSetup()) {
        if (!isUnlocked) await bootAuthGate(ROTATE_RECOVERY_HINT, 'warn');
        return;
      }
      f.reset();
      await bootAuthGate('独立管理密码初始化成功，请先离线保存下方一次性管理恢复码，再使用管理密码登录解锁。', '');
      if (isStaleSetup()) {
        if (!isUnlocked) setGateNotice(ROTATE_RECOVERY_HINT, 'warn');
        return;
      }
      if (res?.admin_recovery_code) {
        setRecoveryCodeBanner(res.admin_recovery_code);
      }
    } catch (e) {
      if (!isStaleSetup()) {
        setGateNotice(e.message || '初始化失败', 'err');
      }
    } finally {
      if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
    }
  });

  const stepupSubmitBtn = document.getElementById('stepup-submit-btn');
  const markStepUpPointer = () => {
    if (stepUpContext) stepUpContext.pointerConfirmed = true;
  };
  stepupSubmitBtn?.addEventListener('pointerdown', markStepUpPointer);
  stepupSubmitBtn?.addEventListener('mousedown', markStepUpPointer);
  stepupSubmitBtn?.addEventListener('click', (ev) => {
    if (stepUpContext && ev.detail > 0) stepUpContext.pointerConfirmed = true;
  });

  document.getElementById('stepup-form')?.addEventListener(
    'keydown',
    (ev) => {
      if (!stepUpContext?.blockEnter) return;
      const isEnter = ev.key === 'Enter' || ev.key === 'NumpadEnter';
      const isSpaceOnSubmit = (ev.key === ' ' || ev.code === 'Space') && document.activeElement === stepupSubmitBtn;
      if (isEnter || isSpaceOnSubmit) {
        ev.preventDefault();
        ev.stopPropagation();
        flashStepUpNoEnterHint();
      }
    },
    true,
  );

  document.getElementById('stepup-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!stepUpContext || !isUnlocked || document.hidden || document.body.inert) return;
    if (stepUpContext.blockEnter && !stepUpContext.pointerConfirmed) {
      flashStepUpNoEnterHint();
      return;
    }
    stepUpContext.pointerConfirmed = false;
    const context = stepUpContext;
    const f = ev.target;
    const pwd = f.password.value;
    if (!pwd) { toast('请输入独立管理密码', 'err'); return; }
    const btn = document.getElementById('stepup-submit-btn');
    if (btn?.disabled) return;
    f.password.value = '';
    if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
    try {
      const permanentDisable = Boolean(
        context.allowPermanentDisable && document.getElementById('stepup-perm-disable-chk')?.checked,
      );
      const res = await api.authStepUp({
        action: context.action,
        target: context.target,
        change_digest: context.changeDigest || undefined,
        method: 'password',
        password: pwd,
        remember_session: true,
      }, context.controller.signal);
      if (stepUpContext === context) resolveStepUpPrompt(Object.assign({}, res, { permanentDisable }));
    } catch (e) {
      if (stepUpContext === context) {
        const error = document.getElementById('stepup-error');
        error.textContent = maskText(e.message) || '二次验证未通过';
        error.classList.remove('hidden');
        f.password.focus();
      }
    } finally {
      if (stepUpContext === context) resetSubmitButton('stepup-submit-btn');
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
    const host = f.host.value.trim();
    const port = Number(f.port.value) || 22;
    ACTIONS['cancel-trust-host-key']();
    btn.disabled = true;
    btn.classList.add('is-loading');
    try {
      const info = await api.probeHostKey(host, port);
      if (host !== f.host.value.trim() || port !== (Number(f.port.value) || 22)) return;
      f.reset();
      pendingHostProbe = info;
      const box = document.getElementById('hostkey-probe-confirm');
      if (box) {
        box.classList.remove('hidden');
        box.innerHTML = `
          <div><strong>请核对主机地址和指纹</strong> ${privateEndpoint(info)}（${esc(info.key_type)}）</div>
          <div><code style="overflow-wrap:anywhere">${esc(info.fingerprint_sha256)}</code></div>
          <div style="display:flex;gap:8px;justify-content:flex-end">
            <button type="button" class="btn btn-ghost btn-xs" data-action="cancel-trust-host-key">取消</button>
            <button type="button" class="btn btn-primary btn-xs" data-action="confirm-trust-host-key">确认指纹无误并信任</button>
          </div>`;
      }
    } catch (e) { if (!e.staleSession) toast(maskText(humanizeError(e.message)), 'err'); }
    finally { btn.disabled = false; btn.classList.remove('is-loading'); }
  });

  document.getElementById('decrypt-backup-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const ctx = state.decryptContext;
    if (!ctx) return;
    const f = ev.target;
    const btn = document.getElementById('decrypt-submit-btn');
    const resBox = document.getElementById('decrypt-result-box');
    const outDir = f.output_dir?.value?.trim() || '';
    const recKey = f.recovery_key?.value?.trim() || '';
    if (!recKey && !ctx.keyRef) {
      toast('请粘贴离线恢复密钥（MVB-RK1-...）', 'err');
      return;
    }
    if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
    if (resBox) { resBox.classList.add('hidden'); resBox.innerHTML = ''; }
    try {
      const payload = {};
      if (outDir) payload.output_dir = outDir;
      if (recKey) payload.recovery_key = recKey;
      const r = await api.decryptJobBackup(ctx.jobId, ctx.transferId, payload);
      const shaBadge = r.plaintext_sha256_matched === true
        ? '<span class="inline-badge ok">明文 SHA-256 校验一致</span>'
        : r.plaintext_sha256_matched === false
          ? '<span class="inline-badge warn">明文 SHA-256 与记录不一致</span>'
          : '<span class="inline-badge neutral">已计算明文 SHA-256</span>';
      if (resBox) {
        resBox.className = 'auth-banner';
        resBox.innerHTML = `
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px">
            <strong>解密导出成功（${fmtBytes(r.plaintext_bytes)} · ${fmtDuration(r.duration_ms)}）</strong>
            ${shaBadge}
          </div>
          <div class="mono" style="font-size:11.6px;word-break:break-all;margin-bottom:8px">${esc(maskText(r.restored_file))}</div>
          <div class="tb-group" style="gap:6px">
            ${r.can_reveal ? `<button type="button" class="btn btn-soft btn-xs" data-action="reveal-file" data-id="${esc(ctx.jobId)}" data-path="${esc(r.restored_file)}">在文件夹中显示</button>` : ''}
            <button type="button" class="btn btn-ghost btn-xs" data-action="copy-text" data-copy="${esc(r.plaintext_sha256)}" data-label="已复制明文 SHA-256">复制明文 SHA-256</button>
          </div>`;
      }
      toast('密文备份已隔离解密导出', 'ok');
    } catch (e) {
      if (!e.staleSession && !e.cancelled) {
        if (resBox) {
          resBox.className = 'auth-banner err';
          resBox.textContent = maskText(humanizeError(e.message));
        }
        toast(maskText(humanizeError(e.message)), 'err');
      }
    } finally {
      if (f.recovery_key) f.recovery_key.value = '';
      if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
    }
  });

  document.getElementById('log-export-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    await submitLogExportForm();
  });
  for (const id of ['log-export-since', 'log-export-until']) {
    document.getElementById(id)?.addEventListener('input', () => {
      document.querySelectorAll('#log-export-presets .qchip').forEach((b) => b.classList.remove('active'));
    });
  }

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
        on_server_attack: f.on_server_attack ? f.on_server_attack.checked : true,
        on_server_anomaly: f.on_server_anomaly ? f.on_server_anomaly.checked : true,
        timeout_secs: Number(f.timeout_secs.value) || 15,
        custom_headers: {},
      });
      closeModal('webhook-modal');
      toast(`已保存「${f.name.value.trim()}」`, 'ok');
      refreshAll(false);
    } catch (e) { toast(e.message, 'err'); }
    finally { if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); } }
  });

  const emailFormEl = document.getElementById('email-settings-form');
  emailFormEl?.addEventListener('input', () => setEmailFormDirty(true));
  emailFormEl?.addEventListener('change', () => setEmailFormDirty(true));
  emailFormEl?.addEventListener('submit', (ev) => handleEmailFormSubmit(ev, () => refreshAll(false, { background: true })));

  const monitorFormEl = document.getElementById('monitor-settings-form');
  monitorFormEl?.addEventListener('input', () => setMonitorFormDirty(true));
  monitorFormEl?.addEventListener('change', () => setMonitorFormDirty(true));
  monitorFormEl?.addEventListener('submit', (ev) => handleMonitorFormSubmit(ev, () => refreshAll(false, { background: true })));

  const focusActiveViewSearch = () => {
    const candidates = [];
    if (state.currentView === 'jobs') {
      candidates.push(state.jobsPageTab === 'templates' ? 'tpl-search-input' : 'job-search');
    } else if (state.currentView === 'job-detail' && state.detailSubTab === 'backups') {
      candidates.push('detail-backups-search');
    } else if (state.currentView === 'servers') {
      if (state.serverSubTab === 'services') candidates.push('srv-svc-search', 'srv-search');
      else if (state.serverSubTab === 'configs') candidates.push('srv-cfg-search', 'srv-search');
      else candidates.push('srv-search');
    } else if (state.currentView === 'files' && state.filesViewMode !== 'terminal') {
      candidates.push('files-search-input');
    } else if (state.currentView === 'runs') {
      candidates.push('runs-search');
    } else if (state.currentView === 'transfers') {
      candidates.push('transfers-search');
    } else if (state.currentView === 'security') {
      if ((state.securityTab || 'policy') !== 'audit') setSecurityTab('audit', { scrollTop: false });
      candidates.push('audit-search');
    } else if (state.currentView === 'logs') {
      candidates.push('log-search');
    } else if (state.currentView === 'manual') {
      candidates.push('manual-search');
    }
    for (const id of candidates) {
      const el = document.getElementById(id);
      if (el && !el.disabled && el.offsetParent !== null) {
        el.focus();
        el.select();
        return true;
      }
    }
    return false;
  };

  const triggerShortcutSave = () => {
    const modalForms = [
      ['secret-modal', 'secret-form'],
      ['webhook-modal', 'webhook-form'],
      ['file-op-modal', 'file-op-form'],
      ['decrypt-backup-modal', 'decrypt-backup-form'],
      ['log-export-modal', 'log-export-form'],
    ];
    for (const [mid, fid] of modalForms) {
      if (isModalOpen(mid)) {
        document.getElementById(fid)?.requestSubmit();
        return true;
      }
    }
    if (hasOpenModal()) return false;
    if (state.currentView === 'job-edit') {
      document.getElementById('job-form')?.requestSubmit();
      return true;
    }
    if (state.currentView === 'server-edit') {
      document.getElementById('server-form')?.requestSubmit();
      return true;
    }
    if (state.currentView === 'alerts') {
      if ((state.alertsTab || 'email') === 'email') {
        document.getElementById('email-settings-form')?.requestSubmit();
        return true;
      }
      if (state.alertsTab === 'patrol') {
        document.getElementById('monitor-settings-form')?.requestSubmit();
        return true;
      }
    }
    return false;
  };

  document.addEventListener('keydown', (e) => {
    if (!isUnlocked || document.body.inert) return;
    if (isRdpViewerOpen()) {
      if (e.key === 'Escape' && isModalOpen('stepup-modal')) {
        resolveStepUpPrompt(null);
      }
      return;
    }
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (isModalOpen('cmd-modal')) closeModal('cmd-modal');
      else openCmdPalette();
      return;
    }
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's' && !isModalOpen('file-editor-modal')) {
      if (triggerShortcutSave()) {
        e.preventDefault();
        return;
      }
    }
    if (e.altKey && !e.metaKey && !e.ctrlKey && !e.shiftKey && !hasOpenModal()) {
      const digitViews = {
        Digit1: 'overview',
        Digit2: 'servers',
        Digit3: 'jobs',
        Digit4: 'files',
        Digit5: 'runs',
        Digit6: 'transfers',
        Digit7: 'security',
        Digit8: 'alerts',
        Digit9: 'logs',
        Digit0: 'manual',
      };
      const targetView = digitViews[e.code];
      if (targetView) {
        e.preventDefault();
        if (targetView === 'jobs') {
          openJobsList();
        } else if (targetView === 'servers') {
          openServersView();
        } else if (targetView === 'files') {
          openFilesView();
        } else if (targetView === 'manual') {
          openManualView();
        } else {
          switchView(targetView);
        }
        return;
      }
    }
    if (isModalOpen('cmd-modal') && handleCmdKeydown(e)) return;
    if (e.key === 'Escape') {
      const top = getTopModalId();
      if (top === 'stepup-modal') { resolveStepUpPrompt(null); return; }
      if (isDropdownOpen()) { closeActiveDropdown(); return; }
      if (hasOpenModal()) {
        if (top === 'file-editor-modal') { closeFileEditorSafely(); return; }
        if (top === 'file-image-modal') { closeImagePreview(); return; }
        if (top === 'file-tail-modal') stopTailAutoFollow();
        if (top === 'decrypt-backup-modal') {
          const k = document.getElementById('decrypt-recovery-key');
          if (k) k.value = '';
          state.decryptContext = null;
        }
        if (top === 'log-export-modal') {
          state.logExportContext = null;
        }
        closeTopModal();
        return;
      }
      const activeEl = document.activeElement;
      if (activeEl?.tagName === 'INPUT' && (activeEl.closest('.search-box') || activeEl.id === 'manual-search')) {
        e.preventDefault();
        if (activeEl.value) {
          activeEl.value = '';
          activeEl.dispatchEvent(new Event('input', { bubbles: true }));
        } else {
          activeEl.blur();
        }
        return;
      }
      closeContextMenu();
      closePopovers();
      if (state.currentView === 'files' && state.filesViewMode === 'terminal' && state.filesTermFullscreen) {
        toggleTerminalFullscreen(false);
        return;
      }
      if (state.currentView === 'files' && state.filesSelected.size > 0) {
        clearFileSelection();
      }
      return;
    }
    if (handleFilesKeydown(e)) return;
    const tag = (document.activeElement?.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || e.metaKey || e.ctrlKey || e.altKey || hasOpenModal()) return;
    if (e.key === '/') {
      if (focusActiveViewSearch()) e.preventDefault();
    } else if (e.key === '[' || e.key === ']') {
      const step = e.key === ']' ? 1 : -1;
      if (state.currentView === 'runs') {
        ACTIONS[step > 0 ? 'runs-next-page' : 'runs-prev-page']();
        e.preventDefault();
      } else if (state.currentView === 'transfers') {
        ACTIONS[step > 0 ? 'transfers-next-page' : 'transfers-prev-page']();
        e.preventDefault();
      } else if (state.currentView === 'job-detail') {
        ACTIONS[step > 0 ? 'detail-next-job' : 'detail-prev-job']();
        e.preventDefault();
      } else if (state.currentView === 'servers' && state.serverViewMode !== 'fleet' && state.servers.length > 1) {
        const idx = state.servers.findIndex((s) => s.id === state.selectedServerId);
        const nextIdx = idx >= 0 ? (idx + step + state.servers.length) % state.servers.length : 0;
        selectServer(state.servers[nextIdx].id, true);
        e.preventDefault();
      }
    } else if (e.key === 'n' || e.key === 'N') {
      if (state.currentView !== 'job-edit' && state.currentView !== 'server-edit') openJobEditor();
    } else if (e.key === 'r' || e.key === 'R') {
      if (state.currentView !== 'job-edit' && state.currentView !== 'server-edit') refreshAll(true);
    } else if (e.key === '?') openModal('shortcuts-modal');
  });
}

const sseClient = createSseClient({
  isUnlocked: () => isUnlocked,
  hasActiveSession,
  getSessionGen,
  getSessionHeaders,
  onEvent: handleLiveEvent,
  onUnauthorized: () => lockConsole('expired', { skipServer: true }),
  onSessionCheck: () => checkPageSession(true),
  getElements: () => ({
    dot: document.getElementById('sse-dot'),
    txt: document.getElementById('sb-daemon-text'),
  }),
});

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
    if (state.currentView === 'job-detail' && state.selectedJobId === jobId) renderCurrentJobDetail();
  }
}

function sendBrowserCompletionNotify(summary) {
  if (!isUnlocked || !hasActiveSession() || (isAutoLockEnabled() && idleDeadline && Date.now() >= idleDeadline) || summary.status === 'cancelled') return;
  const browserPref = getPref(PREF_KEYS.BROWSER_NOTIFY, false);
  if (browserPref !== true && browserPref !== '1') return;
  if (window.Notification?.permission !== 'granted') return;
  const ns = state.notifySettings || {};
  const ok = summary.status === 'success';
  if (ok && ns.desktop_notify_on_success === false) return;
  if (!ok && ns.desktop_notify_on_failure === false) return;
  const title = ok ? '备份完成' : '备份异常';
  const body = ok
    ? `新增 ${summary.files_downloaded} 份（${fmtBytes(summary.bytes_downloaded)}），跳过 ${summary.files_skipped} 份，耗时 ${fmtDuration(summary.duration_ms)}`
    : `新增 ${summary.files_downloaded} 份，失败 ${summary.files_failed} 份。打开工作台查看详情。`;
  try {
    const generation = getSessionGen();
    const n = new Notification(title, { body, tag: `mavltbackup-${summary.run_id}` });
    n.onclick = () => {
      window.focus();
      if (isUnlocked && generation === getSessionGen() && !document.body.inert && summary.run_id) inspectRun(summary.run_id);
      n.close();
    };
  } catch {}
}

function handleLiveEvent(ev) {
  if (ev.kind === 'session_locked') {
    lockConsole(ev.reason || 'screen_locked', { skipServer: true });
    return;
  }
  if (document.hidden) {
    // A covered local tab can send a count-only alert without touching the DOM
    // or extending the idle clock. Remote tabs lock as soon as they are hidden.
    if (state.authMeta?.is_local_client && state.authMeta?.native_lock_monitor &&
        ev.kind === 'run_finished' && ev.summary) sendBrowserCompletionNotify(ev.summary);
    return;
  }
  if (document.body.inert) return;
  if (ev.kind === 'run_progress' && ev.job_id && ev.progress) {
    state.liveProgress[ev.job_id] = ev.progress;
    patchLiveProgressDOM(ev.job_id, ev.progress);
    return;
  }
  if (ev.kind === 'resync') {
    refreshAll(false);
    return;
  }
  if (ev.kind === 'upload_progress') {
    syncBackgroundUploads();
    return;
  }

  state.liveLogs.push(ev);
  if (state.liveLogs.length > 400) state.liveLogs.shift();
  if (state.liveLogsPaused) {
    state.liveLogsBuffered += 1;
    syncLiveLogPauseBtn();
  } else {
    renderLiveLogs();
  }

  if (ev.kind === 'run_finished' && ev.job_id) {
    delete state.liveProgress[ev.job_id];
    renderTopbarProgress();
    if (ev.summary) {
      showCompletionToast(ev.summary, (rid) => inspectRun(rid));
      sendBrowserCompletionNotify(ev.summary);
    }
    refreshAll(false, { background: true });
    return;
  }

  if (['run_started', 'retention_pruned', 'config_updated', 'host_key_pinned', 'server_patrol'].includes(ev.kind)) {
    refreshAll(false, { background: true });
  }
}

/* Bootstrap */
setCommandProvider((q) => {
  const sshServers = state.servers.filter((s) => s.access_mode !== 'rdp_direct');
  const entries = [
    ...state.jobs.map((x) => ({
      group: '备份任务',
      icon: x.config.destination?.encrypt_local ? ICONS.lock : ICONS.database,
      label: displayName(x.config),
      search: `${x.config.id} ${x.config.ssh.host}`,
      sub: `${maskedEndpoint(x.config.ssh)} · ${humanSchedule(x.config.schedule)}`,
      run: () => { closeModal('cmd-modal'); openJobDetail(x.config.id); },
    })),
    ...state.jobs.filter((x) => !x.running).map((x) => ({
      group: '立即备份',
      icon: ICONS.clock,
      label: `立即备份 · ${displayName(x.config)}`,
      search: `run ${x.config.id} ${x.config.ssh.host}`,
      sub: '手动触发一次备份',
      run: () => { closeModal('cmd-modal'); triggerRun(x.config.id); },
    })),
    ...state.servers
      .filter((s) => isWindowsOs(s.os) && (s.access_mode === 'rdp_direct' || s.access_mode === 'ssh_and_rdp' || s.capabilities?.allow_rdp))
      .map((s) => ({
        group: '远程桌面',
        icon: ICONS.server,
        label: `远程操作桌面 · ${displayName(s)}`,
        search: `rdp windows desktop 远程桌面 ${s.ssh.host} ${s.rdp_username || s.ssh.username}`,
        sub: s.access_mode === 'rdp_direct'
          ? `原生 RDP 直连 · :${s.rdp_port || 3389}`
          : `网页内置远程桌面 · :${s.rdp_port || 3389}`,
        run: () => { closeModal('cmd-modal'); openRdpViewer(s.id); },
      })),
    ...sshServers.map((s) => ({
      group: '托管服务器',
      icon: ICONS.server,
      label: `服务器监控 · ${displayName(s)}`,
      search: `${s.ssh.username}@${s.ssh.host}:${s.ssh.port}`,
      sub: maskedEndpoint(s.ssh),
      run: () => { closeModal('cmd-modal'); openServersView(s.id, 'monitor'); },
    })),
    ...sshServers.map((s) => ({
      group: '托管服务器',
      icon: ICONS.terminal,
      label: `服务器日志 · ${displayName(s)}`,
      search: `log ${s.name}`,
      sub: 'Java 应用 / 系统服务 / /var/log / Docker',
      run: () => { closeModal('cmd-modal'); openServersView(s.id, 'logs'); },
    })),
    ...sshServers.map((s) => ({
      group: '托管服务器',
      icon: ICONS.database,
      label: `配置文件 · ${displayName(s)}`,
      search: `config nginx yml conf ${s.name}`,
      sub: 'Nginx / MySQL / Redis / 应用配置',
      run: () => { closeModal('cmd-modal'); openServersView(s.id, 'configs'); },
    })),
    ...sshServers.map((s) => ({
      group: '托管服务器',
      icon: ICONS.folder,
      label: `文件管理 · ${displayName(s)}`,
      search: `sftp files ${s.ssh.username}@${s.ssh.host}`,
      sub: 'SFTP 文件浏览与编辑',
      run: () => { closeModal('cmd-modal'); openFilesView(s.id, s.default_path || ''); },
    })),
    { group: '快捷操作', icon: ICONS.database, label: '新建备份任务', sub: '快捷键 N', run: () => { closeModal('cmd-modal'); openJobEditor(); } },
    { group: '快捷操作', icon: ICONS.server, label: '添加服务器', sub: '连接配置', run: () => { closeModal('cmd-modal'); openServerModal(); } },
    { group: '快捷操作', icon: ICONS.shield, label: '刷新全部服务器', sub: '采集运行状态', run: () => { closeModal('cmd-modal'); openServersView(); batchCheckAllServers(); } },
    { group: '快捷操作', icon: ICONS.layers, label: '全部服务器对比', sub: 'CPU / 内存 / 磁盘 / 带宽', run: () => { closeModal('cmd-modal'); openServersView(); setServerViewMode('fleet'); } },
    { group: '快捷操作', icon: ICONS.clock, label: '备份全部已开启任务', sub: '批量执行', run: () => { closeModal('cmd-modal'); runAllEnabled(); } },
    { group: '快捷操作', icon: ICONS.layers, label: '常用备份模板', sub: `${TEMPLATES.length} 套模板`, run: () => { closeModal('cmd-modal'); openJobsList(); setJobsPageTab('templates'); } },
    { group: '快捷操作', icon: ICONS.lock, label: isPrivacyModeEnabled() ? '关闭隐私遮罩' : '开启隐私遮罩', sub: '显示或隐藏主机地址', run: () => { closeModal('cmd-modal'); ACTIONS['toggle-privacy-mode'](); } },
    { group: '快捷操作', icon: ICONS.shield, label: '运行安全检查', sub: '安全', run: () => { closeModal('cmd-modal'); switchView('security'); ACTIONS['run-security-checkup'](); } },
    { group: '快捷操作', icon: ICONS.key, label: '新增凭据', sub: '安全', run: () => { closeModal('cmd-modal'); document.getElementById('secret-form').reset(); openModal('secret-modal'); } },
    { group: '快捷操作', icon: ICONS.box, label: '切换深色 / 浅色', sub: '主题', run: () => { closeModal('cmd-modal'); const cur = document.documentElement.getAttribute('data-theme'); const isDark = cur === 'dark' || (cur === 'auto' && window.matchMedia('(prefers-color-scheme: dark)').matches); setTheme(isDark ? 'light' : 'dark'); } },
    { group: '快捷操作', icon: ICONS.layers, label: '界面背景与自定义壁纸', search: 'wallpaper background theme bg 背景 壁纸 上传', sub: '预设 / 上传 / 透明度调节', run: () => { closeModal('cmd-modal'); openWallpaperModal(); } },
    { group: '快捷操作', icon: ICONS.layers, label: '切换卡片 / 列表视图', sub: '备份任务', run: () => { closeModal('cmd-modal'); openJobsList(); ACTIONS['toggle-jobs-layout'](); } },
    { group: '快捷操作', icon: ICONS.cloud, label: '导出诊断包 (.json)', sub: '脱敏快照', run: () => { closeModal('cmd-modal'); downloadDiagnosticBundle(); } },
    { group: '快捷操作', icon: ICONS.cloud, label: '导出执行记录 (CSV)', sub: '数据报表', run: () => { closeModal('cmd-modal'); exportRunsCsv(); } },
    { group: '快捷操作', icon: ICONS.cloud, label: '导出审计日志 (CSV)', sub: '审计留档', run: () => { closeModal('cmd-modal'); exportAuditCsv(); } },
    { group: '快捷操作', icon: ICONS.terminal, label: '文件终端模式', search: 'terminal shell sftp cli 命令行', sub: '切换到文件管理交互终端 (`)', run: () => { closeModal('cmd-modal'); openFilesView(); setFilesViewMode('terminal'); } },
    { group: '快捷操作', icon: ICONS.terminal, label: '文件命令帮助手册', search: 'help man commands 命令帮助 文件命令', sub: '浏览、填入或执行文件操作命令 (F1)', run: () => { closeModal('cmd-modal'); openFilesView(); openCommandHelp(true); } },
    { group: '快捷操作', icon: ICONS.terminal, label: '快捷键速查', sub: '快捷键 ?', run: () => { closeModal('cmd-modal'); openModal('shortcuts-modal'); } },
    { group: '快捷操作', icon: ICONS.box, label: '打开操作手册', search: 'manual docs guide 帮助 手册 指引 教程', sub: '三端命令、避坑与排障', run: () => { closeModal('cmd-modal'); openManualView(); } },
    { group: '快捷操作', icon: ICONS.box, label: '使用引导', sub: '帮助', run: () => { closeModal('cmd-modal'); startTour(); } },
    { group: '快捷操作', icon: ICONS.lock, label: '锁定管理台', sub: '退出当前会话', run: () => { closeModal('cmd-modal'); lockConsole('manual'); } },
    ...MANUAL_TOPICS.map((t) => ({
      group: '操作手册',
      icon: ICONS.fileCode,
      label: `手册 · ${t.title}`,
      search: `manual 手册 指引 ${t.keywords}`,
      sub: t.summary,
      run: () => { closeModal('cmd-modal'); openManualView(t.id); },
    })),
    ...(() => {
      const altPrefix = isMacPlatform() ? '⌥' : 'Alt+';
      const navMeta = {
        overview: { key: '1', kw: 'overview dashboard home 概览 首页' },
        servers: { key: '2', kw: 'servers hosts rdp ssh 服务器 主机 远程桌面' },
        jobs: { key: '3', kw: 'jobs tasks backup schedule 备份任务 计划' },
        files: { key: '4', kw: 'files sftp explorer terminal 文件管理 上传 终端' },
        runs: { key: '5', kw: 'runs history logs 执行记录 历史' },
        transfers: { key: '6', kw: 'transfers backups inventory 备份文件 校验码' },
        security: { key: '7', kw: 'security auth keys hostkeys 安全 密码 私钥 指纹' },
        alerts: { key: '8', kw: 'alerts notifications smtp email patrol 通知 告警 邮件 巡检' },
        logs: { key: '9', kw: 'logs daemon console 日志 控制台' },
        manual: { key: '0', kw: 'manual help docs guide 帮助 手册 教程' },
      };
      return Object.entries(VIEW_TITLES).map(([k, v]) => ({
        group: '页面导航',
        icon: ICONS.folder,
        label: `前往「${v}」`,
        search: navMeta[k]?.kw || k,
        sub: navMeta[k]?.key ? `切换视图 (${altPrefix}${navMeta[k].key})` : '切换视图',
        run: () => {
          closeModal('cmd-modal');
          if (k === 'jobs') openJobsList();
          else if (k === 'servers') openServersView();
          else if (k === 'files') openFilesView();
          else if (k === 'manual') openManualView();
          else switchView(k);
        },
      }));
    })(),
  ];
  if (q) {
    return entries.filter((e) => `${e.label} ${e.sub} ${e.group || ''} ${e.search || ''}`.toLowerCase().includes(q)).slice(0, 16);
  }
  const caps = { 备份任务: 3, 远程桌面: 2, 托管服务器: 3, 快捷操作: 4, 页面导航: 3 };
  const used = {};
  const picked = [];
  for (const e of entries) {
    const cap = caps[e.group] || 0;
    if (!cap) continue;
    const n = used[e.group] || 0;
    if (n >= cap) continue;
    used[e.group] = n + 1;
    picked.push(e);
  }
  return picked;
});

setAuthHandlers({
  onUnauthorized: () => {
    if (isUnlocked) lockConsole('expired', { skipServer: true });
  },
  onSecurityPolicyChanged: (updated) => {
    if (updated) {
      state.securitySettings = Object.assign({}, state.securitySettings, updated);
      renderSecurityPolicyUI();
      renderGeneralSettingsUI();
      toast('已关闭 rm 通配符拦截，可在「安全」恢复', 'ok');
    }
  },
  onStepUp: (action, target, msg, changeDigest, signal, opts) => {
    const result = promptStepUpModal(action, target, msg, changeDigest, opts);
    const context = stepUpContext;
    const cancel = () => {
      if (context === stepUpContext) resolveStepUpPrompt(null);
    };
    signal?.addEventListener('abort', cancel, { once: true });
    return result.finally(() => signal?.removeEventListener('abort', cancel));
  },
});

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    if (!isUnlocked) {
      wipeLockedGateSensitiveDOM({ leftPage: true });
    } else if (!isAutoLockEnabled()) {
      clearSessionCheck();
      if (stepUpContext) resolveStepUpPrompt(null);
      document.getElementById('change-password-form')?.reset();
    } else if (!state.authMeta?.native_lock_monitor || !state.authMeta?.is_local_client) {
      lockConsole('hidden', { keepalive: true });
    } else {
      clearSessionCheck();
      coverWorkspace();
      // Invalidate a pending privileged approval, not the SSH draft underneath it.
      if (stepUpContext) resolveStepUpPrompt(null);
      document.getElementById('change-password-form')?.reset();
    }
  } else if (isUnlocked) {
    checkPageSession(isAutoLockEnabled());
  } else if (pendingRecoveryMissedNotice) {
    pendingRecoveryMissedNotice = false;
    setGateNotice(ROTATE_RECOVERY_HINT, 'warn');
  }
});
document.addEventListener('freeze', () => {
  loginAttemptGen += 1;
  if (isUnlocked) {
    if (isAutoLockEnabled()) lockConsole('frozen', { keepalive: true });
  } else {
    wipeLockedGateSensitiveDOM({ leftPage: true });
  }
});
document.addEventListener('resume', () => {
  if (isUnlocked) {
    if (isAutoLockEnabled()) lockConsole('sleep', { skipServer: true });
    else checkPageSession(false);
  } else {
    wipeLockedGateSensitiveDOM({ leftPage: true });
  }
});
window.addEventListener('focus', () => {
  checkPageSession(isAutoLockEnabled() && Date.now() - lastTickMs > 3500);
});
window.addEventListener('pagehide', () => {
  loginAttemptGen += 1;
  if (isUnlocked) {
    if (isLockOnRefreshEnabled()) {
      lockConsole('pagehide', { keepalive: true });
    } else {
      persistTabSession(state.sessionInfo);
      sseClient.stop();
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
      if (sleepWatchTimer) { clearInterval(sleepWatchTimer); sleepWatchTimer = null; }
    }
  } else {
    wipeLockedGateSensitiveDOM({ leftPage: true });
  }
});
window.addEventListener('pageshow', (ev) => {
  if (ev.persisted) {
    if (isUnlocked) {
      if (isLockOnRefreshEnabled()) {
        lockConsole('bfcache', { skipServer: true });
      } else {
        resetClientIdleTimer();
        startSleepWatchdog();
        startBackgroundPoll();
        checkPageSession(false);
      }
    } else {
      wipeLockedGateSensitiveDOM({ leftPage: false });
      bootAuthGate('浏览器从缓存恢复页面，请重新验证身份。', 'warn');
    }
  }
});
function noteActivity(event) {
  if (!event.isTrusted || !isUnlocked || document.hidden || document.body.inert) return;
  const now = Date.now();
  if (isAutoLockEnabled() && idleDeadline && now >= idleDeadline) return lockConsole('idle');
  resetClientIdleTimer();
  // Typing in a long form is real foreground work even when no business request is sent.
  if (now - lastActivityPing < 10000) return;
  lastActivityPing = now;
  const generation = getSessionGen();
  api.recordActivity().catch(() => {
    if (isUnlocked && generation === getSessionGen()) checkPageSession(true);
  });
}
for (const evName of ['pointerdown', 'keydown', 'wheel', 'touchstart', 'input']) {
  document.addEventListener(evName, noteActivity, { passive: true, capture: true });
}

initPrivacy();
initDropdownListeners();
initEditorControls(async (savedId) => {
  const revision = state.viewRevision;
  await refreshAll(false);
  if (revision !== state.viewRevision || !state.jobs.some((job) => job.config.id === savedId)) return;
  setJobsPageTab('all');
  openJobDetail(savedId);
});
let serverEditReturnView = 'servers';
initServerModalControls({
  reload: loadServers,
  onOpen: (heading) => {
    if (state.currentView !== 'server-edit') {
      serverEditReturnView = ['servers', 'files', 'overview'].includes(state.currentView) ? state.currentView : 'servers';
    }
    switchView('server-edit', 'servers');
    setBreadcrumb([
      { label: '服务器', action: 'open-servers' },
      { label: heading || '添加服务器' },
    ]);
  },
  onExit: () => {
    if (serverEditReturnView === 'files') openFilesView();
    else if (serverEditReturnView === 'overview') switchView('overview');
    else openServersView();
  },
  onSaved: async (id) => {
    stopServerAutoRefresh();
    stopServerLogFollow();
    switchView('servers');
    state.selectedServerId = id;
    state.serverSubTab = 'monitor';
    document.getElementById('srv-search').value = '';
    for (const cache of [state.serverMetrics, state.serverConfigFiles, state.serverLogLoading, state.serverLogActive, state.serverLogResult, state.serverLogSources, state.serverDiagOutput]) {
      delete cache[id];
    }
    const revision = state.viewRevision;
    await loadServers();
    if (revision === state.viewRevision && state.selectedServerId === id) selectServer(id, false);
  },
  openFiles: openFilesView,
  openRdp: (id) => openRdpViewer(id),
});
function initUniversalSearchClear() {
  document.querySelectorAll('.search-box').forEach((box) => {
    const inp = box.querySelector('input');
    if (!inp || box.querySelector('.search-clear-btn')) {
      return;
    }
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'search-clear-btn hidden';
    btn.setAttribute('aria-label', '清空搜索');
    btn.title = '清空搜索 (Esc)';
    btn.textContent = '×';
    const sync = () => {
      btn.classList.toggle('hidden', !inp.value);
    };
    inp.addEventListener('input', sync);
    btn.addEventListener('click', () => {
      inp.value = '';
      sync();
      inp.dispatchEvent(new Event('input', { bubbles: true }));
      inp.focus();
    });
    box.appendChild(btn);
    sync();
  });
}

if (window.__MAVLT_DESKTOP_MAC__) {
  document.documentElement.classList.add('is-mac-desktop');
}
initFilesViewListeners();
initWallpaperControls();
initUniversalSearchClear();
bindGlobalDelegation();
normalizePlatformShortcuts(document);
setTheme(getPreLoginThemeHint('light'), false);
syncAllCustomSelects();
// Zero business data fetched before active authentication; always start locked on auth gate.
bootAuthGate();
