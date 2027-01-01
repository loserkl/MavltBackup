/**
 * In-memory console state, cleared on lock and logout.
 */
const DEFAULT_NOTIFY_SETTINGS = {
  desktop_notifications: false,
  desktop_notify_on_success: true,
  desktop_notify_on_failure: true,
};

const DEFAULT_SECURITY_SETTINGS = {
  allow_remote_delete: false,
  allow_remote_exec: false,
  allow_inline_scripts: false,
  allow_root_ssh: false,
  step_up_enabled: true,
  step_up_on_file_upload: false,
  step_up_on_file_write: false,
  step_up_on_file_delete: true,
  step_up_on_remote_exec: true,
  step_up_on_settings: true,
  block_rm_wildcard_or_relative: true,
  default_host_key_policy: 'strict',
  password_protection_enabled: true,
  lock_on_refresh: true,
  auto_lock_enabled: true,
};

export const state = {
  currentView: 'overview',
  overviewTab: 'trends', // 'trends' | 'activity' | 'servers'
  securityTab: 'policy', // 'policy' | 'creds' | 'system' | 'backup' | 'audit'
  alertsTab: 'email', // 'email' | 'patrol' | 'channels' | 'history'
  jobEditTab: 'core', // 'core' | 'plan' | 'preexec'
  serverEditTab: 'conn', // 'conn' | 'verify' | 'perms'
  viewRevision: 0,
  jobsPageTab: 'all',
  templateCategory: 'all',
  templateSearch: '',
  jobsLayout: 'cards',
  jobSort: 'name',
  jobsAttrFilter: 'all', // 'all' | 'encrypted' | 'multi' | 'pre_exec'
  jobsBatchMode: false,
  jobsSelected: new Set(),
  detailSubTab: 'config',
  detailBackupsSearch: '',
  detailBackupsFilter: 'all', // 'all' | 'pinned' | 'encrypted' | 'expiring'
  detailBackupsTenant: 'all',
  detailPage: 0,
  detailPageSize: 100,
  ovChartMetric: 'bytes', // 'bytes' | 'duration' | 'files'
  ovChartWindow: 16, // 16 | 30
  auditFilter: 'all', // 'all' | 'success' | 'denied' | 'failed'
  logFilter: 'all',
  manualTopic: 'quickstart',
  manualQuery: '',
  manualOs: '',
  liveLogsPaused: false,
  liveLogsBuffered: 0,
  decryptContext: null,
  logExportContext: null,

  authMeta: null, // latest /api/auth/status response
  sessionInfo: null, // { session_id, auth_method, idle_timeout_secs, expires_at }

  overview: null,
  jobs: [],
  servers: [],
  selectedServerId: null,
  serverViewMode: 'single', // 'single' | 'fleet'
  serverGroupFilter: 'all',
  serverSubTab: 'monitor', // 'monitor' | 'services' | 'logs' | 'diag'
  serverMetrics: {},
  serverMetricHistory: {}, // { [serverId]: { cpu: number[], mem: number[], disk: number[], tcp: number[], latency: number[], ts: number[] } }
  serverMetricsRawSamples: {}, // { [serverId]: Array<ServerMetricSample> }
  serverMetricsHistoryLoaded: {}, // { [serverId]: number } (loaded limit)
  serverNetHistory: {}, // { [serverId]: { lastRx, lastTx, lastTs, rxRateBps, txRateBps, rxSeries: number[], txSeries: number[], tsSeries: number[] } }
  serverDiskIoHistory: {}, // { [serverId]: { lastRead, lastWrite, lastTs, readRateBps, writeRateBps, readSeries: number[], writeSeries: number[], tsSeries: number[] } }
  serverChartMetric: 'resources', // 'resources' | 'network' | 'diskio' | 'conn'
  serverChartWindow: 60, // 24 | 60 | 120
  serverProcSort: 'cpu', // 'cpu' | 'mem'
  serverFleetChartMetric: 'cpu', // 'cpu' | 'mem' | 'disk' | 'latency'
  serverAutoRefreshSecs: 10, // 5 | 10 | 30
  serverAlertSeen: {}, // dedupes attack/anomaly alert toasts per session
  serverMetricsLoading: {},
  serverRdpTunnels: {}, // { [serverId]: { active, allow_rdp, rdp_port, rdp_target_host, tunnel } }
  serverRdpLoading: {},
  serverRdpProbes: {}, // { [serverId]: { ok, latency_ms, negotiated_protocol, certificate, desktop_width, desktop_height, error, checked_at } }
  filesWinDrives: {}, // { [serverId]: WindowsDriveInfo[] }
  serverServices: {}, // { [serverId]: SystemdServiceInfo[] }
  serverServicesLoading: {},
  serverJavaApps: {}, // { [serverId]: JavaAppInfo[] }
  serverJavaAppsLoading: {},
  serverConfigFiles: {}, // { [serverId]: DiscoveredConfigFile[] }
  serverConfigLoading: {},
  serverConfigCatFilter: 'all', // 'all' | 'web' | 'database' | 'system' | 'app' | 'pinned'
  serverConfigSearch: '',
  serverServiceFilter: 'all', // 'all' | 'active' | 'failed'
  serverServiceSearch: '',
  serverBatchChecking: false,
  serverAutoRefresh: false,
  serverDiagOutput: {},
  serverDiagLoading: {},
  serverDiagSearch: '',
  serverDiagHistory: {}, // { [serverId]: string[] }
  serverLogSources: {},
  serverLogSourcesLoading: {},
  serverLogScannedDir: {}, // { [serverId]: string }
  serverLogScannedFiles: {}, // { [serverId]: DiscoveredLogFile[] }
  serverLogScanning: {},
  serverLogActive: {}, // { [serverId]: { kind, target, label } }
  serverLogResult: {},
  serverLogLoading: {},
  serverLogOptions: { lines: 200, level: 'all', keyword: '', contextMode: 'none', wrap: true, autoFollow: false, since: '', until: '' },
  serverLogErrCursor: -1,

  filesTargetId: null,
  filesPath: '/',
  filesParent: null,
  filesEntries: [],
  filesLoading: false,
  filesError: '',
  filesSearch: '',
  filesQuickFilter: 'all', // 'all' | 'dir' | 'script' | 'log' | 'archive'
  filesShowHidden: false,
  filesViewMode: 'list',
  filesLastVisualMode: 'list',
  filesTermHelpOpen: false,
  filesTermSidebarOpen: false,
  filesTermFullscreen: false,
  filesTermFontSize: 13,
  filesTermSearchOpen: false,
  filesTermSearchQuery: '',
  filesTermHelpCat: 'all',
  filesTermHelpQuery: '',
  filesTermHelpAvailOnly: false,
  filesTermHelpExpandAll: false,
  filesTermSelectedHelpCmd: null,
  filesTermBuffers: {}, // { [serverId]: TerminalBlock[] } — memory only (S2)
  filesTermHistory: {}, // { [serverId]: string[] } — memory only (S2)
  filesTermHistCursor: {}, // { [serverId]: number }
  filesTermPrevPath: {}, // { [serverId]: string }
  filesTermDirCache: {}, // { [serverId]: { [dirPath]: { ts, entries } } } — memory only (S2)
  filesTermRunning: false,
  filesTermDraft: '',
  filesSortBy: 'name',
  filesSortAsc: true,
  filesSelected: new Set(),
  filesAnchorPath: null,
  filesHistory: [],
  filesHistoryIdx: -1,
  filesClipboard: null, // { mode: 'copy' | 'cut', serverId: string, paths: string[] }
  filesTreeCache: {}, // { [serverId]: { [dirPath]: [{name, path}] } }
  filesTreeExpanded: new Set(['/']),
  filesTreeLoading: new Set(),
  filesFindResults: null, // { mode: 'find' | 'grep', query, basePath, items } | null
  filesRenderLimit: 300,
  filesEditingServerId: null,
  filesEditingPath: null,
  filesEditingIsNew: false,
  filesEditorOriginal: '',
  filesEditorWrap: false,
  filesEditorFontSize: 13,
  filesTailState: { path: '', lines: 200, autoFollow: false },

  allRuns: [],
  runs: [],
  runsPage: 0,
  runsPageSize: 20,
  runsTotal: 0,
  runsSummary: null,
  runsTimeRange: 'all',
  transfers: [],
  transfersPage: 0,
  transfersPageSize: 20,
  transfersTotal: 0,
  transfersSummary: null,
  transfersTimeRange: 'all',
  transfersEncryptedOnly: false,
  loadedDomains: new Set(),
  notifyHistory: [],
  webhooks: [],
  emailSettings: null,
  monitorSettings: null,
  monitorStatus: null,
  auditLogs: [],
  hostKeyByButton: new WeakMap(),
  securityCheckup: null,
  securitySecretsInfo: null,
  securityHostKeys: [],
  compatibilityWarnings: [],
  notifySettings: { ...DEFAULT_NOTIFY_SETTINGS },
  securitySettings: { ...DEFAULT_SECURITY_SETTINGS },
  generalSettings: {
    max_concurrent_jobs: 3,
    min_free_disk_mb: 0,
    max_upload_mb: 0,
    stale_part_hours: 24,
    local_disk_free_bytes: null,
    local_disk_total_bytes: null,
    autostart: {
      supported: false,
      enabled: false,
      platform: '',
      mechanism: '',
      unit_path: '',
      detail: '',
    },
  },
  filesBgUploads: [],
  localSshKeys: [],
  localBackupStatus: null,
  localBackups: [],
  hotUpdateStatus: null,
  hotUpdateCheck: null,
  jobBackups: {},
  jobTrash: {},
  jobDrills: {},
  remotePreview: {},
  inlineTest: {},
  liveProgress: {},
  liveLogs: [],
  remoteBrowser: { path: '/', entries: [], targetField: 'remote_path', loading: false, error: '' },
  editorRemoteSubdirChoices: null,

  selectedJobId: null,
  editingJobOriginal: null,
  editingJobConfigHash: '',
  editingReturnView: 'jobs',
  editingWebhookName: null,
  jobIdTouched: false,
  localDirTouched: false,
};

/**
 * S2: Wipes all business data, server telemetry/logs, file contents, clipboard & previews
 * immediately when the console locks, unloads, or logs out.
 */
export function wipeSensitiveState() {
  state.viewRevision++;
  state.overviewTab = 'trends';
  state.securityTab = 'policy';
  state.alertsTab = 'email';
  state.jobEditTab = 'core';
  state.serverEditTab = 'conn';
  state.templateSearch = '';
  state.sessionInfo = null;
  state.jobsAttrFilter = 'all';
  state.jobsBatchMode = false;
  state.jobsSelected = new Set();
  state.detailBackupsSearch = '';
  state.detailBackupsFilter = 'all';
  state.detailBackupsTenant = 'all';
  state.detailPage = 0;
  state.detailPageSize = 100;
  state.ovChartMetric = 'bytes';
  state.ovChartWindow = 16;
  state.auditFilter = 'all';
  state.logFilter = 'all';
  state.manualTopic = 'quickstart';
  state.manualQuery = '';
  state.liveLogsPaused = false;
  state.liveLogsBuffered = 0;
  state.decryptContext = null;
  state.logExportContext = null;
  state.overview = null;
  state.jobs = [];
  state.servers = [];
  state.selectedServerId = null;
  state.serverViewMode = 'single';
  state.serverGroupFilter = 'all';
  state.serverMetrics = {};
  state.serverMetricHistory = {};
  state.serverMetricsRawSamples = {};
  state.serverMetricsHistoryLoaded = {};
  state.serverNetHistory = {};
  state.serverDiskIoHistory = {};
  state.serverChartMetric = 'resources';
  state.serverChartWindow = 60;
  state.serverProcSort = 'cpu';
  state.serverFleetChartMetric = 'cpu';
  state.serverAutoRefreshSecs = 10;
  state.serverAlertSeen = {};
  state.serverMetricsLoading = {};
  state.serverRdpTunnels = {};
  state.serverRdpLoading = {};
  state.serverRdpProbes = {};
  state.filesWinDrives = {};
  state.serverServices = {};
  state.serverServicesLoading = {};
  state.serverJavaApps = {};
  state.serverJavaAppsLoading = {};
  state.serverConfigFiles = {};
  state.serverConfigLoading = {};
  state.serverConfigCatFilter = 'all';
  state.serverConfigSearch = '';
  state.serverServiceFilter = 'all';
  state.serverServiceSearch = '';
  state.serverBatchChecking = false;
  state.serverAutoRefresh = false;
  state.serverDiagOutput = {};
  state.serverDiagLoading = {};
  state.serverDiagSearch = '';
  state.serverDiagHistory = {};
  state.serverLogSources = {};
  state.serverLogSourcesLoading = {};
  state.serverLogScannedDir = {};
  state.serverLogScannedFiles = {};
  state.serverLogScanning = {};
  state.serverLogActive = {};
  state.serverLogResult = {};
  state.serverLogLoading = {};
  state.serverLogOptions = { lines: 200, level: 'all', keyword: '', contextMode: 'none', wrap: true, autoFollow: false, since: '', until: '' };
  state.serverLogErrCursor = -1;

  state.filesTargetId = null;
  state.filesPath = '/';
  state.filesParent = null;
  state.filesEntries = [];
  state.filesLoading = false;
  state.filesError = '';
  state.filesSearch = '';
  state.filesQuickFilter = 'all';
  state.filesSelected = new Set();
  state.filesAnchorPath = null;
  state.filesHistory = [];
  state.filesHistoryIdx = -1;
  state.filesClipboard = null;
  state.filesTreeCache = {};
  state.filesTreeExpanded = new Set(['/']);
  state.filesTreeLoading = new Set();
  state.filesFindResults = null;
  state.filesEditingServerId = null;
  state.filesEditingPath = null;
  state.filesEditingIsNew = false;
  state.filesEditorOriginal = '';
  state.filesTailState = { path: '', lines: 200, autoFollow: false };
  state.filesTermHelpOpen = false;
  state.filesTermFullscreen = false;
  state.filesTermSearchOpen = false;
  state.filesTermSearchQuery = '';
  state.filesTermHelpCat = 'all';
  state.filesTermHelpQuery = '';
  state.filesTermHelpAvailOnly = false;
  state.filesTermHelpExpandAll = false;
  state.filesTermSelectedHelpCmd = null;
  state.filesTermBuffers = {};
  state.filesTermHistory = {};
  state.filesTermHistCursor = {};
  state.filesTermPrevPath = {};
  state.filesTermDirCache = {};
  state.filesTermRunning = false;
  state.filesTermDraft = '';

  state.allRuns = [];
  state.runs = [];
  state.runsPage = 0;
  state.runsTotal = 0;
  state.runsSummary = null;
  state.runsTimeRange = 'all';
  state.transfers = [];
  state.transfersPage = 0;
  state.transfersTotal = 0;
  state.transfersSummary = null;
  state.transfersTimeRange = 'all';
  state.transfersEncryptedOnly = false;
  state.loadedDomains = new Set();
  state.notifyHistory = [];
  state.webhooks = [];
  state.emailSettings = null;
  state.monitorSettings = null;
  state.monitorStatus = null;
  state.auditLogs = [];
  state.hostKeyByButton = new WeakMap();
  state.securityCheckup = null;
  state.securitySecretsInfo = null;
  state.securityHostKeys = [];
  state.compatibilityWarnings = [];
  state.notifySettings = { ...DEFAULT_NOTIFY_SETTINGS };
  state.securitySettings = { ...DEFAULT_SECURITY_SETTINGS };
  state.generalSettings = {
    max_concurrent_jobs: 3,
    min_free_disk_mb: 0,
    max_upload_mb: 0,
    stale_part_hours: 24,
    local_disk_free_bytes: null,
    local_disk_total_bytes: null,
    autostart: {
      supported: false,
      enabled: false,
      platform: '',
      mechanism: '',
      unit_path: '',
      detail: '',
    },
  };
  state.filesBgUploads = [];
  state.localSshKeys = [];
  state.hotUpdateStatus = null;
  state.hotUpdateCheck = null;
  state.localBackupStatus = null;
  state.localBackups = [];
  state.jobBackups = {};
  state.jobTrash = {};
  state.jobDrills = {};
  state.remotePreview = {};
  state.inlineTest = {};
  state.liveProgress = {};
  state.liveLogs = [];
  state.remoteBrowser = { path: '/', entries: [], targetField: 'remote_path', loading: false, error: '' };
  state.editorRemoteSubdirChoices = null;
  state.selectedJobId = null;
  state.editingJobOriginal = null;
  state.editingJobConfigHash = '';
  state.editingWebhookName = null;
}
