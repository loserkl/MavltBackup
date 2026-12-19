/**
 * Observer / Pub-Sub Reactive State Store (with strict S2 memory wipe on lock/logout)
 */
export const state = {
  currentView: 'jobs',
  jobsPageTab: 'all',
  templateCategory: 'all',
  templateSearch: '',
  jobsLayout: localStorage.getItem('mavltbackup_jobs_layout') || 'cards',
  jobSort: 'name',
  detailSubTab: 'config',
  logFilter: 'all',

  authMeta: null, // latest /api/auth/status response
  sessionInfo: null, // { session_id, auth_method, idle_timeout_secs, expires_at }

  overview: null,
  jobs: [],
  servers: [],
  selectedServerId: null,
  serverSubTab: 'monitor', // 'monitor' | 'logs' | 'diag'
  serverMetrics: {},
  serverMetricsLoading: {},
  serverAutoRefresh: false,
  serverDiagOutput: {},
  serverDiagLoading: {},
  serverLogSources: {},
  serverLogSourcesLoading: {},
  serverLogActive: {}, // { [serverId]: { kind, target, label } }
  serverLogResult: {},
  serverLogLoading: {},
  serverLogOptions: { lines: 200, level: 'all', keyword: '', wrap: true, autoFollow: false },
  editingServerOriginal: null,

  filesTargetId: null,
  filesPath: '/',
  filesEntries: [],
  filesLoading: false,
  filesError: '',
  filesSearch: '',
  filesShowHidden: false,
  filesViewMode: localStorage.getItem('mavltbackup_fm_view') || 'list',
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
  filesEditingPath: null,
  filesEditingIsNew: false,
  filesEditorOriginal: '',
  filesTailState: { path: '', lines: 200, autoFollow: false },

  allRuns: [],
  runs: [],
  transfers: [],
  webhooks: [],
  auditLogs: [],
  securityCheckup: null,
  compatibilityWarnings: [],
  notifySettings: { desktop_notifications: false, desktop_notify_on_success: true, desktop_notify_on_failure: true },
  securitySettings: {
    allow_remote_delete: false,
    allow_remote_exec: false,
    allow_inline_scripts: false,
    allow_root_ssh: false,
    default_host_key_policy: 'strict',
  },
  localSshKeys: [],
  jobBackups: {},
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
 * immediately when the console locks, hides, unloads, or logs out.
 */
export function wipeSensitiveState() {
  state.sessionInfo = null;
  state.overview = null;
  state.jobs = [];
  state.servers = [];
  state.selectedServerId = null;
  state.serverMetrics = {};
  state.serverMetricsLoading = {};
  state.serverAutoRefresh = false;
  state.serverDiagOutput = {};
  state.serverDiagLoading = {};
  state.serverLogSources = {};
  state.serverLogSourcesLoading = {};
  state.serverLogActive = {};
  state.serverLogResult = {};
  state.serverLogLoading = {};
  state.editingServerOriginal = null;

  state.filesTargetId = null;
  state.filesPath = '/';
  state.filesEntries = [];
  state.filesLoading = false;
  state.filesError = '';
  state.filesSearch = '';
  state.filesSelected = new Set();
  state.filesAnchorPath = null;
  state.filesHistory = [];
  state.filesHistoryIdx = -1;
  state.filesClipboard = null;
  state.filesTreeCache = {};
  state.filesTreeExpanded = new Set(['/']);
  state.filesTreeLoading = new Set();
  state.filesFindResults = null;
  state.filesEditingPath = null;
  state.filesEditingIsNew = false;
  state.filesEditorOriginal = '';
  state.filesTailState = { path: '', lines: 200, autoFollow: false };

  state.allRuns = [];
  state.runs = [];
  state.transfers = [];
  state.webhooks = [];
  state.auditLogs = [];
  state.securityCheckup = null;
  state.compatibilityWarnings = [];
  state.localSshKeys = [];
  state.jobBackups = {};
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

const listeners = new Map();

export function subscribe(topic, fn) {
  if (!listeners.has(topic)) listeners.set(topic, new Set());
  listeners.get(topic).add(fn);
  return () => listeners.get(topic)?.delete(fn);
}

export function emit(topic, payload) {
  listeners.get(topic)?.forEach((fn) => fn(payload));
}
