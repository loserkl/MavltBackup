/**
 * Observer / Pub-Sub Reactive State Store
 */
export const state = {
  currentView: 'jobs',
  jobsPageTab: 'all',
  jobsLayout: localStorage.getItem('mavltbackup_jobs_layout') || 'cards',
  jobSort: 'name',
  detailSubTab: 'config',
  logFilter: 'all',

  overview: null,
  jobs: [],
  allRuns: [],
  runs: [],
  transfers: [],
  webhooks: [],
  localSshKeys: [],
  jobBackups: {},
  remotePreview: {},
  inlineTest: {},
  liveLogs: [],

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
