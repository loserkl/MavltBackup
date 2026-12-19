/**
 * Repository Pattern — Centralized API client with automatic CSRF session token & Bearer auth.
 */
function readCsrfToken() {
  return document.querySelector('meta[name="vp-csrf"]')?.getAttribute('content') || '';
}

async function request(url, opts = {}) {
  const token = localStorage.getItem('mavltbackup_token');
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
  if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
  return data;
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

  listLocalSshKeys: () => request('/api/system/ssh-keys'),
  pickLocalPath: (kind, prompt) => request('/api/system/pick-path', { method: 'POST', body: JSON.stringify({ kind, prompt }) }),
};
