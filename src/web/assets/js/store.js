/**
 * Observer / Pub-Sub Reactive State Store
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

  overview: null,
  jobs: [],
  servers: [],
  selectedServerId: null,
  serverMetrics: {},
  serverMetricsLoading: {},
  serverDiagOutput: {},
  serverDiagLoading: {},
  editingServerOriginal: null,

  filesTargetId: null,
  filesPath: '/',
  filesEntries: [],
  filesLoading: false,
  filesError: '',
  filesSearch: '',
  filesShowHidden: false,
  filesEditingPath: null,
  filesEditingIsNew: false,

  allRuns: [],
  runs: [],
  transfers: [],
  webhooks: [],
  notifySettings: { desktop_notifications: false, desktop_notify_on_success: true, desktop_notify_on_failure: true },
  localSshKeys: [],
  jobBackups: {},
  remotePreview: {},
  inlineTest: {},
  liveProgress: {},
  liveLogs: [],
  remoteBrowser: { path: '/', entries: [], targetField: 'remote_path', loading: false, error: '' },

  selectedJobId: null,
  editingJobOriginal: null,
  editingReturnView: 'jobs',
  editingWebhookName: null,
  jobIdTouched: false,
  localDirTouched: false,
};

const listeners = new Map();

export function subscribe(topic, fn) {
  if (!listeners.has(topic)) listeners.set(topic, new Set());
  listeners.get(topic).add(fn);
  return () => listeners.get(topic)?.delete(fn);
}

export function emit(topic, payload) {
  listeners.get(topic)?.forEach((fn) => fn(payload));
}
