/**
 * Repository Pattern — Centralized API client with automatic CSRF session token & Bearer auth.
 */
export function getAuthToken() {
  return localStorage.getItem('mavltbackup_token') || '';
}

export function setAuthToken(token) {
  const clean = String(token || '').trim();
  if (clean) localStorage.setItem('mavltbackup_token', clean);
  else localStorage.removeItem('mavltbackup_token');
}

function readCsrfToken() {
  return document.querySelector('meta[name="vp-csrf"]')?.getAttribute('content') || '';
}

async function request(url, opts = {}) {
  const token = getAuthToken();
  const csrf = readCsrfToken();
  const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  if (csrf) headers['X-MavltBackup-Token'] = csrf;
  if (token) headers['Authorization'] = `Bearer ${token}`;

  const resp = await fetch(url, Object.assign({}, opts, { headers, credentials: 'same-origin' }));
  const text = await resp.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!resp.ok) {
    const err = new Error(data.error || `HTTP ${resp.status}`);
    err.status = resp.status;
    throw err;
  }
  return data;
}

async function requestRaw(url, opts = {}) {
  const token = getAuthToken();
  const csrf = readCsrfToken();
  const headers = Object.assign({}, opts.headers || {});
  if (csrf) headers['X-MavltBackup-Token'] = csrf;
  if (token) headers['Authorization'] = `Bearer ${token}`;

  const resp = await fetch(url, Object.assign({}, opts, { headers, credentials: 'same-origin' }));
  if (!resp.ok) {
    const text = await resp.text().catch(() => '');
    let msg = `HTTP ${resp.status}`;
    try {
      const parsed = text ? JSON.parse(text) : {};
      if (parsed.error) msg = parsed.error;
    } catch {
      if (text) msg = text.slice(0, 200);
    }
    const err = new Error(msg);
    err.status = resp.status;
    throw err;
  }
  return resp;
}

export const api = {
  getOverview: () => request('/api/overview'),
  listJobs: () => request('/api/jobs'),
  saveJob: (payload) => request('/api/jobs', { method: 'POST', body: JSON.stringify(payload) }),
  patchJob: (id, patch) => request(`/api/jobs/${encodeURIComponent(id)}/patch`, { method: 'POST', body: JSON.stringify(patch) }),
  toggleJob: (id) => request(`/api/jobs/${encodeURIComponent(id)}/toggle`, { method: 'POST' }),
  deleteJob: (id) => request(`/api/jobs/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  runJob: (id) => request(`/api/jobs/${encodeURIComponent(id)}/run`, { method: 'POST' }),
  runAllJobs: () => request('/api/jobs/run-all', { method: 'POST' }),
  testSsh: (id) => request(`/api/jobs/${encodeURIComponent(id)}/test-ssh`, { method: 'POST' }),
  testSshDraft: (ssh) => request('/api/test-ssh-draft', { method: 'POST', body: JSON.stringify(ssh) }),
  previewRemote: (id) => request(`/api/jobs/${encodeURIComponent(id)}/preview-remote`, { method: 'POST' }),
  previewRemoteDraft: (body) => request('/api/preview-remote-draft', { method: 'POST', body: JSON.stringify(body) }),
  browseRemote: (id, path = '') => request(`/api/jobs/${encodeURIComponent(id)}/browse-remote`, { method: 'POST', body: JSON.stringify({ path }) }),
  browseRemoteDraft: (ssh, path = '') => request('/api/browse-remote-draft', { method: 'POST', body: JSON.stringify({ ssh, path }) }),
  listJobBackups: (id) => request(`/api/jobs/${encodeURIComponent(id)}/backups`),
  openJobDir: (id, file = null) => request(`/api/jobs/${encodeURIComponent(id)}/open-dir`, { method: 'POST', body: JSON.stringify(file ? { file } : {}) }),
  runRetention: (id, dryRun = true) => request(`/api/jobs/${encodeURIComponent(id)}/retention?dry_run=${dryRun}`, { method: 'POST' }),
  verifyBackups: (id) => request(`/api/jobs/${encodeURIComponent(id)}/verify`, { method: 'POST' }),

  listRuns: (jobId = '', limit = 100) =>
    request(jobId ? `/api/runs?job_id=${encodeURIComponent(jobId)}&limit=${limit}` : `/api/runs?limit=${limit}`),
  listTransfers: ({ jobId = '', runId = '', limit = 150 } = {}) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (jobId) qs.set('job_id', jobId);
    if (runId) qs.set('run_id', runId);
    return request(`/api/transfers?${qs.toString()}`);
  },

  listSecrets: () => request('/api/secrets'),
  saveSecret: (body) => request('/api/secrets', { method: 'POST', body: JSON.stringify(body) }),
  deleteSecret: (name) => request(`/api/secrets/${encodeURIComponent(name)}`, { method: 'DELETE' }),

  listHostKeys: () => request('/api/host-keys'),
  trustHostKey: (host, port) => request('/api/host-keys/trust', { method: 'POST', body: JSON.stringify({ host, port }) }),
  deleteHostKey: (host, port) => request(`/api/host-keys/${encodeURIComponent(host)}/${port}`, { method: 'DELETE' }),

  listWebhooks: () => request('/api/notifications'),
  saveWebhook: (body) => request('/api/notifications', { method: 'POST', body: JSON.stringify(body) }),
  deleteWebhook: (name) => request(`/api/notifications/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  testWebhook: (name) => request(`/api/notifications/${encodeURIComponent(name)}/test`, { method: 'POST' }),

  getNotifySettings: () => request('/api/settings/notifications'),
  updateNotifySettings: (body) => request('/api/settings/notifications', { method: 'POST', body: JSON.stringify(body) }),
  testDesktopNotify: () => request('/api/settings/test-desktop-notify', { method: 'POST' }),

  listLocalSshKeys: () => request('/api/system/ssh-keys'),
  pickLocalPath: (kind, prompt) => request('/api/system/pick-path', { method: 'POST', body: JSON.stringify({ kind, prompt }) }),

  // Server Operations & Management
  listServers: () => request('/api/servers'),
  saveServer: (payload) => request('/api/servers', { method: 'POST', body: JSON.stringify(payload) }),
  deleteServer: (id) => request(`/api/servers/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  testServer: (id) => request(`/api/servers/${encodeURIComponent(id)}/test`, { method: 'POST' }),
  getServerMetrics: (id) => request(`/api/servers/${encodeURIComponent(id)}/metrics`, { method: 'POST' }),
  diagnoseServer: (id, body) => request(`/api/servers/${encodeURIComponent(id)}/diagnose`, { method: 'POST', body: JSON.stringify(body) }),

  // Visual Remote SFTP File Manager
  listRemoteFiles: (serverId, path = '') => request('/api/files/list', { method: 'POST', body: JSON.stringify({ server_id: serverId, path }) }),
  readRemoteFile: (serverId, path) => request('/api/files/read', { method: 'POST', body: JSON.stringify({ server_id: serverId, path }) }),
  writeRemoteFile: (serverId, path, content, makeExecutable = false) =>
    request('/api/files/write', {
      method: 'POST',
      body: JSON.stringify({ server_id: serverId, path, content, make_executable: makeExecutable }),
    }),
  mkdirRemote: (serverId, parentPath, name) =>
    request('/api/files/mkdir', { method: 'POST', body: JSON.stringify({ server_id: serverId, parent_path: parentPath, name }) }),
  renameRemote: (serverId, oldPath, newPath) =>
    request('/api/files/rename', { method: 'POST', body: JSON.stringify({ server_id: serverId, old_path: oldPath, new_path: newPath }) }),
  deleteRemote: (serverId, path, recursive = false) =>
    request('/api/files/delete', { method: 'POST', body: JSON.stringify({ server_id: serverId, path, recursive }) }),
  chmodRemote: (serverId, path, mode) =>
    request('/api/files/chmod', { method: 'POST', body: JSON.stringify({ server_id: serverId, path, mode }) }),
  runRemoteScript: (serverId, path, args = [], timeoutSecs = 120) =>
    request('/api/files/run-script', {
      method: 'POST',
      body: JSON.stringify({ server_id: serverId, path, args, timeout_secs: timeoutSecs }),
    }),
  downloadRemoteFile: async (serverId, path) => {
    const resp = await requestRaw('/api/files/download', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ server_id: serverId, path }),
    });
    return resp.blob();
  },
  uploadRemoteFile: async (serverId, dir, file) => {
    const qs = new URLSearchParams({
      server_id: serverId,
      dir: dir || '/',
      filename: file.name,
    });
    const resp = await requestRaw(`/api/files/upload?${qs.toString()}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: file,
    });
    return resp.json();
  },
};
