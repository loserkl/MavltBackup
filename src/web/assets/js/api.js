/**
 * Repository Pattern — Centralized API client with per-page memory-only session auth,
 * exact CSRF protection, single-use step-up re-authentication, and stale-response cancellation.
 */

// Immediately purge any legacy persistent token from browser storage on every load.
try {
  localStorage.removeItem('mavltbackup_token');
  sessionStorage.removeItem('mavltbackup_token');
} catch {}

function generatePageId() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

const TAB_SESSION_KEY = 'mavltbackup_tab_session_v1';
let currentPageId = generatePageId();
let sessionToken = '';
let sessionGen = 0;
// Kept in this module only. Never persist the proof, include it in general
// request headers or reuse a single-operation token for another mutation.
let sessionProof = '';
let pendingVerification = null;
let authHandlers = {
  onUnauthorized: null,
  onStepUp: null,
  onSecurityPolicyChanged: null,
};

export function getPageId() {
  return currentPageId;
}

export function adoptPageId(pageId) {
  const trimmed = String(pageId || '').trim();
  if (trimmed.length < 8 || trimmed.length > 128 || !/^[A-Za-z0-9_-]+$/.test(trimmed)) {
    return false;
  }
  currentPageId = trimmed;
  return true;
}

export function rotatePageId() {
  currentPageId = generatePageId();
  return currentPageId;
}

export function hasActiveSession() {
  return Boolean(sessionToken);
}

export function getSessionGen() {
  return sessionGen;
}

export function setPageSession(token) {
  sessionToken = String(token || '').trim();
  sessionProof = '';
  pendingVerification = null;
  sessionGen += 1;
}

export function purgeTabSession() {
  try {
    sessionStorage.removeItem(TAB_SESSION_KEY);
  } catch {}
}

// Only called when the administrator explicitly disables "刷新页面自动锁定".
// Scoped to the current browser tab via sessionStorage; never stores step-up proof or uses localStorage.
export function persistTabSession(info = {}) {
  if (!sessionToken || !currentPageId) return;
  try {
    sessionStorage.setItem(TAB_SESSION_KEY, JSON.stringify({
      token: sessionToken,
      page_id: currentPageId,
      session_id: String(info?.session_id || ''),
      auth_method: String(info?.auth_method || 'password'),
      expires_at: String(info?.expires_at || ''),
    }));
  } catch {}
}

export function readTabSession() {
  try {
    const raw = sessionStorage.getItem(TAB_SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    const token = String(parsed?.token || '').trim();
    const pageId = String(parsed?.page_id || '').trim();
    const sessionId = String(parsed?.session_id || '').trim();
    if (!token || !pageId || !sessionId) return null;
    return {
      token,
      page_id: pageId,
      session_id: sessionId,
      auth_method: String(parsed?.auth_method || 'password'),
      expires_at: String(parsed?.expires_at || ''),
    };
  } catch {
    return null;
  }
}

export function clearPageSession() {
  purgeTabSession();
  setPageSession('');
}

export function hasSessionProof() {
  return Boolean(sessionProof);
}

export function getSessionHeaders(extra = {}) {
  const csrf = readCsrfToken();
  const headers = Object.assign({}, extra);
  headers['X-MavltBackup-Page-Id'] = currentPageId;
  if (csrf) headers['X-MavltBackup-Token'] = csrf;
  if (sessionToken) headers['Authorization'] = `Bearer ${sessionToken}`;
  return headers;
}

export function setAuthHandlers({ onUnauthorized = null, onStepUp = null, onSecurityPolicyChanged = null } = {}) {
  authHandlers.onUnauthorized = onUnauthorized;
  authHandlers.onStepUp = onStepUp;
  authHandlers.onSecurityPolicyChanged = onSecurityPolicyChanged;
}

function readCsrfToken() {
  return document.querySelector('meta[name="vp-csrf"]')?.getAttribute('content') || '';
}

function makeStaleError() {
  const err = new Error('会话已锁定，已丢弃过期响应');
  err.staleSession = true;
  return err;
}

function cancelledVerification() {
  const error = new Error('已取消身份验证');
  error.status = 403;
  error.cancelled = true;
  return error;
}

// A single password prompt may serve simultaneous requests. Each caller still
// needs a fresh token for its own action, target and server-provided digest.
async function getStepUpToken(challenge, signal) {
  const generation = sessionGen;
  const check = () => {
    signal?.throwIfAborted();
    if (generation !== sessionGen || !sessionToken) throw makeStaleError();
  };
  const { action, target, error, change_digest: digest, allow_permanent_disable: allowPerm } = challenge;
  const forcePrompt = Boolean(allowPerm || challenge.code === 'rm_wildcard_blocked');
  check();
  if (sessionProof && !forcePrompt) {
    const proof = sessionProof;
    try {
      const result = await api.authStepUp({
        method: 'session', session_proof: proof, action, target, change_digest: digest || undefined,
      }, signal);
      check();
      if (!result.step_up_token) throw new Error('操作授权未返回，请重试');
      return { token: result.step_up_token, permanentDisable: false };
    } catch (e) {
      check();
      if (e.status === 403 && e.code === 'password_required') {
        // Backend requires explicit password re-entry for this critical action without invalidating sessionProof.
      } else if (e.status === 403 && e.code === 'session_proof_invalid') {
        if (sessionProof && sessionProof !== proof) return getStepUpToken(challenge, signal);
        sessionProof = '';
      } else {
        throw e;
      }
    }
  }
  if (pendingVerification && !forcePrompt) {
    const verified = await pendingVerification;
    check();
    if (!verified || !sessionProof) throw cancelledVerification();
    return getStepUpToken(challenge, signal);
  }
  if (document.hidden || document.body.inert) throw cancelledVerification();
  const prompt = authHandlers.onStepUp(action, target, error, digest, signal, {
    allowPermanentDisable: Boolean(allowPerm),
    code: challenge.code || null,
  }).then((result) => {
    check();
    if (!result?.step_up_token) throw cancelledVerification();
    if (result.session_proof) sessionProof = result.session_proof;
    return { token: result.step_up_token, permanentDisable: Boolean(result.permanentDisable) };
  });
  // Waiting callers see only the success flag, never the first caller's token.
  const pending = pendingVerification = prompt.then(() => true, () => false);
  try {
    return await prompt;
  } finally {
    if (pendingVerification === pending) pendingVerification = null;
  }
}

async function request(url, opts = {}) {
  const isPublic = Boolean(opts.public);
  const reqGen = sessionGen;
  const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  const csrf = readCsrfToken();
  headers['X-MavltBackup-Page-Id'] = currentPageId;
  if (csrf) headers['X-MavltBackup-Token'] = csrf;
  if (!isPublic && sessionToken) headers['Authorization'] = `Bearer ${sessionToken}`;
  if (opts.background) headers['X-MavltBackup-Background'] = '1';
  if (opts.stepUpToken) headers['X-MavltBackup-StepUp'] = opts.stepUpToken;

  const fetchOpts = {
    method: opts.method || 'GET',
    headers,
    credentials: 'same-origin',
    cache: 'no-store',
  };
  if (opts.body !== undefined) fetchOpts.body = opts.body;
  if (opts.signal) fetchOpts.signal = opts.signal;
  if (opts.keepalive) fetchOpts.keepalive = true;

  const resp = await fetch(url, fetchOpts);
  const text = await resp.text();
  opts.signal?.throwIfAborted();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }

  if (!isPublic && reqGen !== sessionGen) {
    throw makeStaleError();
  }

  if (resp.status === 401 && !isPublic) {
    // A wrong reauthentication password does not revoke the page session.
    const retryPassword = data.code === 'password_invalid' &&
      (url === '/api/auth/step-up' || url === '/api/auth/change-password');
    if (!retryPassword && !opts.silentAuth) authHandlers.onUnauthorized?.('unauthorized');
    const err = new Error(data.error || '登录会话已失效，请重新验证');
    err.status = 401;
    err.code = data.code || null;
    throw err;
  }

  if (resp.status === 403 && data.step_up_required && authHandlers.onStepUp) {
    const isRmWild = data.code === 'rm_wildcard_blocked';
    const canRetry = isRmWild ? !opts._rmWildcardRetried : (!opts._stepUpRetried && !opts.stepUpToken);
    if (canRetry) {
      const grant = await getStepUpToken(data, opts.signal);
      opts.signal?.throwIfAborted();
      if (reqGen !== sessionGen) throw makeStaleError();
      let nextBody = opts.body;
      if (isRmWild && typeof nextBody === 'string') {
        try {
          const obj = JSON.parse(nextBody);
          obj.allow_rm_wildcard = true;
          nextBody = JSON.stringify(obj);
        } catch {}
      }
      const result = await request(
        url,
        Object.assign({}, opts, {
          body: nextBody,
          stepUpToken: grant.token,
          _stepUpRetried: true,
          _rmWildcardRetried: opts._rmWildcardRetried || isRmWild,
        }),
      );
      if (isRmWild && grant.permanentDisable) {
        try {
          const updated = await api.updateSecuritySettings({ block_rm_wildcard_or_relative: false });
          authHandlers.onSecurityPolicyChanged?.(updated);
        } catch (err) {
          console.warn('failed to persist block_rm_wildcard_or_relative=false:', err);
        }
      }
      return result;
    }
  }

  if (!resp.ok) {
    const err = new Error(data.error || `HTTP ${resp.status}`);
    err.status = resp.status;
    err.code = data.code || null;
    err.payload = data;
    throw err;
  }
  return data;
}

async function requestRaw(url, opts = {}) {
  const reqGen = sessionGen;
  const headers = Object.assign({}, opts.headers || {});
  const csrf = readCsrfToken();
  headers['X-MavltBackup-Page-Id'] = currentPageId;
  if (csrf) headers['X-MavltBackup-Token'] = csrf;
  if (sessionToken) headers['Authorization'] = `Bearer ${sessionToken}`;
  if (opts.stepUpToken) headers['X-MavltBackup-StepUp'] = opts.stepUpToken;

  const resp = await fetch(url, Object.assign({}, opts, { headers, credentials: 'same-origin', cache: 'no-store' }));
  if (reqGen !== sessionGen) throw makeStaleError();

  if (resp.status === 401) {
    if (authHandlers.onUnauthorized) authHandlers.onUnauthorized('unauthorized');
    const err = new Error('登录会话已失效，请重新验证');
    err.status = 401;
    throw err;
  }
  if (!resp.ok) {
    const text = await resp.text().catch(() => '');
    opts.signal?.throwIfAborted();
    if (reqGen !== sessionGen) throw makeStaleError();
    let parsed = {};
    let msg = `HTTP ${resp.status}`;
    try {
      parsed = text ? JSON.parse(text) : {};
      if (parsed.error) msg = parsed.error;
    } catch {
      if (text) msg = text.slice(0, 200);
    }
    if (resp.status === 403 && parsed.step_up_required && !opts._stepUpRetried && authHandlers.onStepUp) {
      const grant = await getStepUpToken(parsed, opts.signal);
      opts.signal?.throwIfAborted();
      if (reqGen !== sessionGen) throw makeStaleError();
      return requestRaw(url, Object.assign({}, opts, { stepUpToken: grant.token, _stepUpRetried: true }));
    }
    const err = new Error(msg);
    err.status = resp.status;
    throw err;
  }
  return resp;
}

// Checking the response headers alone leaves a window while the body is downloading.
async function downloadBlob(resp, onProgress, signal, archive = false) {
  const generation = sessionGen;
  const check = () => {
    signal?.throwIfAborted();
    if (generation !== sessionGen) throw makeStaleError();
  };
  if (!resp.body || !onProgress) {
    const blob = await resp.blob();
    check();
    return blob;
  }
  const total = archive ? 0 : Number(resp.headers.get('content-length') || 0);
  const reader = resp.body.getReader();
  const chunks = [];
  let loaded = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      check();
      if (done) break;
      chunks.push(value);
      loaded += value.byteLength;
      onProgress(loaded, total);
    }
  } catch (error) {
    reader.cancel().catch(() => {});
    throw error;
  }
  return new Blob(chunks, { type: archive ? 'application/gzip' : '' });
}

function sendUploadOnce(url, file, onProgress, onCancelRef, stepUpToken = '') {
  return new Promise((resolve, reject) => {
    const reqGen = sessionGen;
    const xhr = new XMLHttpRequest();
    if (onCancelRef) onCancelRef(() => xhr.abort());
    xhr.open('POST', url, true);
    xhr.withCredentials = true;
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.setRequestHeader('X-MavltBackup-Page-Id', currentPageId);
    const csrf = readCsrfToken();
    if (csrf) xhr.setRequestHeader('X-MavltBackup-Token', csrf);
    if (sessionToken) xhr.setRequestHeader('Authorization', `Bearer ${sessionToken}`);
    if (stepUpToken) xhr.setRequestHeader('X-MavltBackup-StepUp', stepUpToken);
    xhr.upload.onprogress = (ev) => {
      if (onProgress && ev.lengthComputable) onProgress(ev.loaded, ev.total);
    };
    xhr.onload = () => {
      if (reqGen !== sessionGen) {
        reject(makeStaleError());
        return;
      }
      let data = {};
      try { data = xhr.responseText ? JSON.parse(xhr.responseText) : {}; } catch {}
      if (xhr.status === 401) {
        if (authHandlers.onUnauthorized) authHandlers.onUnauthorized('unauthorized');
        const err = new Error(data.error || '登录会话已失效');
        err.status = 401;
        reject(err);
        return;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve({ ok: true, data });
      } else {
        resolve({ ok: false, status: xhr.status, data });
      }
    };
    xhr.onerror = () => reject(new Error('网络错误，上传中断'));
    xhr.onabort = () => reject(new Error('已取消上传'));
    xhr.send(file);
  });
}

export const api = {
  // Authentication & Step-Up
  authStatus: () => request('/api/auth/status', { public: true }),
  authPing: (signal, opts = {}) => request('/api/auth/ping', Object.assign({ background: true, signal }, opts)),
  // Only called by throttled, trusted foreground input. Polling must use authPing.
  recordActivity: () => request('/api/auth/ping'),
  authChallenge: (purpose, pageId = currentPageId) =>
    request('/api/auth/challenge', {
      method: 'POST',
      public: true,
      body: JSON.stringify({ purpose, page_id: pageId }),
    }),
  authSetup: (pairingCode, password) =>
    request('/api/auth/setup', {
      method: 'POST',
      public: true,
      body: JSON.stringify({ pairing_code: pairingCode, password }),
    }),
  authLogin: (password, challengeId, pageId = currentPageId) =>
    request('/api/auth/login', {
      method: 'POST',
      public: true,
      body: JSON.stringify({ password, page_id: pageId, challenge_id: challengeId }),
    }),
  authLocalSession: (pageId = currentPageId) =>
    request('/api/auth/local-session', {
      method: 'POST',
      public: true,
      body: JSON.stringify({ page_id: pageId }),
    }),
  // A login may finish after this tab has locked or started a new session.
  revokeLateLogin: (token) => fetch('/api/auth/logout', {
    method: 'POST',
    headers: { ...getSessionHeaders(), Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: '{}',
    keepalive: true,
    credentials: 'same-origin',
    cache: 'no-store',
  }),
  authLogout: (opts = {}) =>
    request('/api/auth/logout', {
      method: 'POST',
      body: '{}',
      keepalive: Boolean(opts.keepalive),
    }),
  authChangePassword: (currentPassword, newPassword) =>
    request('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    }),
  authStepUp: (body, signal) =>
    request('/api/auth/step-up', {
      method: 'POST',
      signal,
      _stepUpRetried: true,
      body: JSON.stringify(body),
    }),
  listAuditLogs: (limit = 100, opts = {}) =>
    request(`/api/audit?limit=${limit}`, opts),

  getOverview: (opts = {}) => request('/api/overview', opts),
  listJobs: (opts = {}) => request('/api/jobs', opts),
  saveJob: (payload) => request('/api/jobs', { method: 'POST', body: JSON.stringify(payload) }),
  patchJob: (id, patch) => request(`/api/jobs/${encodeURIComponent(id)}/patch`, { method: 'POST', body: JSON.stringify(patch) }),
  toggleJob: (id) => request(`/api/jobs/${encodeURIComponent(id)}/toggle`, { method: 'POST' }),
  deleteJob: (id) => request(`/api/jobs/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  runJob: (id) => request(`/api/jobs/${encodeURIComponent(id)}/run`, { method: 'POST' }),
  cancelJob: (id) => request(`/api/jobs/${encodeURIComponent(id)}/cancel`, { method: 'POST' }),
  runAllJobs: () => request('/api/jobs/run-all', { method: 'POST' }),
  testSsh: (id) => request(`/api/jobs/${encodeURIComponent(id)}/test-ssh`, { method: 'POST' }),
  testSshDraft: (ssh) => request('/api/test-ssh-draft', { method: 'POST', body: JSON.stringify(ssh) }),
  previewRemote: (id) => request(`/api/jobs/${encodeURIComponent(id)}/preview-remote`, { method: 'POST' }),
  previewRemoteDraft: (body) => request('/api/preview-remote-draft', { method: 'POST', body: JSON.stringify(body) }),
  browseRemoteDraft: (ssh, path = '', os = 'linux') =>
    request('/api/browse-remote-draft', { method: 'POST', body: JSON.stringify({ os, ssh, path }) }),
  listJobBackups: (id, opts = {}) => request(`/api/jobs/${encodeURIComponent(id)}/backups`, opts),
  pinJobBackup: (id, transferId, pinned) =>
    request(`/api/jobs/${encodeURIComponent(id)}/backups/${encodeURIComponent(transferId)}/pin`, {
      method: 'POST',
      body: JSON.stringify({ pinned }),
    }),
  runJobDrill: (id, transferId = null) =>
    request(`/api/jobs/${encodeURIComponent(id)}/drill`, {
      method: 'POST',
      body: JSON.stringify(transferId ? { transfer_id: transferId } : {}),
    }),
  decryptJobBackup: (id, transferId, body = {}) =>
    request(`/api/jobs/${encodeURIComponent(id)}/backups/${encodeURIComponent(transferId)}/decrypt`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  listJobDrills: (id, opts = {}) => request(`/api/jobs/${encodeURIComponent(id)}/drills`, opts),
  listJobTrash: (id, opts = {}) => request(`/api/jobs/${encodeURIComponent(id)}/trash`, opts),
  restoreJobTrash: (id, transferId) =>
    request(`/api/jobs/${encodeURIComponent(id)}/trash/${encodeURIComponent(transferId)}/restore`, {
      method: 'POST',
      body: '{}',
    }),
  encryptionMigrationPreview: (id) =>
    request(`/api/jobs/${encodeURIComponent(id)}/encryption-migration-preview`, {
      method: 'POST',
      body: '{}',
    }),
  openJobDir: (id, file = null) => request(`/api/jobs/${encodeURIComponent(id)}/open-dir`, { method: 'POST', body: JSON.stringify(file ? { file } : {}) }),
  runRetention: (id, dryRun = true, expectedPlanDigest = null, allowAnomalyOverride = false) => {
    const qs = new URLSearchParams({ dry_run: String(dryRun) });
    if (expectedPlanDigest) qs.set('expected_plan_digest', expectedPlanDigest);
    if (allowAnomalyOverride) qs.set('allow_anomaly_override', 'true');
    return request(`/api/jobs/${encodeURIComponent(id)}/retention?${qs.toString()}`, { method: 'POST' });
  },
  securityCheckup: (opts = {}) => request('/api/security/checkup', opts),
  lockAllSessions: () => request('/api/security/lock-all', { method: 'POST', body: '{}' }),
  setPauseDestructiveOps: (paused) =>
    request('/api/security/pause-ops', { method: 'POST', body: JSON.stringify({ paused }) }),
  verifyBackups: (id) => request(`/api/jobs/${encodeURIComponent(id)}/verify`, { method: 'POST' }),

  listRuns: (jobId = '', limit = 100, opts = {}) =>
    request(jobId ? `/api/runs?job_id=${encodeURIComponent(jobId)}&limit=${limit}` : `/api/runs?limit=${limit}`, opts),
  listRunsPaged: ({ jobId = '', status = '', since = '', until = '', search = '', limit = 50, offset = 0 } = {}, opts = {}) => {
    const qs = new URLSearchParams({ paged: 'true', limit: String(limit), offset: String(offset) });
    if (jobId) qs.set('job_id', jobId);
    if (status) qs.set('status', status);
    if (since) qs.set('since', since);
    if (until) qs.set('until', until);
    if (search) qs.set('search', search);
    return request(`/api/runs?${qs.toString()}`, opts);
  },
  listTransfers: ({ jobId = '', runId = '', limit = 150 } = {}, opts = {}) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (jobId) qs.set('job_id', jobId);
    if (runId) qs.set('run_id', runId);
    return request(`/api/transfers?${qs.toString()}`, opts);
  },
  listTransfersPaged: ({ jobId = '', runId = '', status = '', since = '', until = '', search = '', encryptedOnly = false, limit = 50, offset = 0 } = {}, opts = {}) => {
    const qs = new URLSearchParams({ paged: 'true', limit: String(limit), offset: String(offset) });
    if (jobId) qs.set('job_id', jobId);
    if (runId) qs.set('run_id', runId);
    if (status) qs.set('status', status);
    if (since) qs.set('since', since);
    if (until) qs.set('until', until);
    if (search) qs.set('search', search);
    if (encryptedOnly) qs.set('encrypted_only', 'true');
    return request(`/api/transfers?${qs.toString()}`, opts);
  },

  listSecrets: (opts = {}) => request('/api/secrets', opts),
  saveSecret: (body) => request('/api/secrets', { method: 'POST', body: JSON.stringify(body) }),
  deleteSecret: (name) => request(`/api/secrets/${encodeURIComponent(name)}`, { method: 'DELETE' }),

  listHostKeys: (opts = {}) => request('/api/host-keys', opts),
  probeHostKey: (host, port, via = null, opts = {}) =>
    request('/api/host-keys/probe', Object.assign({ method: 'POST', body: JSON.stringify({ host, port, via }) }, opts)),
  trustHostKey: (host, port, expectedFingerprint = null, via = null, opts = {}, approveSave = undefined) =>
    request('/api/host-keys/trust', Object.assign({
      method: 'POST',
      body: JSON.stringify({ host, port, via, expected_fingerprint: expectedFingerprint, approve_save: approveSave }),
    }, opts)),
  deleteHostKey: (host, port) => request(`/api/host-keys/${encodeURIComponent(host)}/${port}`, { method: 'DELETE' }),

  listWebhooks: (opts = {}) => request('/api/notifications', opts),
  listNotificationHistory: (limit = 30, opts = {}) => request(`/api/notifications/history?limit=${limit}`, opts),
  saveWebhook: (body) => request('/api/notifications', { method: 'POST', body: JSON.stringify(body) }),
  deleteWebhook: (name) => request(`/api/notifications/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  testWebhook: (name) => request(`/api/notifications/${encodeURIComponent(name)}/test`, { method: 'POST' }),

  getEmailSettings: (opts = {}) => request('/api/settings/email', opts),
  saveEmailSettings: (body) => request('/api/settings/email', { method: 'POST', body: JSON.stringify(body) }),
  testEmailSettings: () => request('/api/settings/email/test', { method: 'POST', body: '{}' }),
  testEmailDraft: (body) => request('/api/settings/email/test-draft', { method: 'POST', body: JSON.stringify(body) }),

  getMonitorSettings: (opts = {}) => request('/api/monitor/settings', opts),
  saveMonitorSettings: (body) => request('/api/monitor/settings', { method: 'POST', body: JSON.stringify(body) }),
  getMonitorStatus: (opts = {}) => request('/api/monitor/status', opts),
  runMonitorNow: () => request('/api/monitor/run-now', { method: 'POST', body: '{}' }),

  getNotifySettings: (opts = {}) => request('/api/settings/notifications', opts),
  desktopNotifyStatus: (signal) => request('/api/settings/desktop-notify-status', { background: true, signal }),
  updateNotifySettings: (body, signal) => request('/api/settings/notifications', { method: 'POST', body: JSON.stringify(body), signal }),
  authorizeDesktopNotify: (signal) => request('/api/settings/authorize-desktop-notify', { method: 'POST', signal }),
  testDesktopNotify: (signal) => request('/api/settings/test-desktop-notify', { method: 'POST', signal }),
  getSecuritySettings: (opts = {}) => request('/api/settings/security', opts),
  updateSecuritySettings: (body) => request('/api/settings/security', { method: 'POST', body: JSON.stringify(body) }),
  getGeneralSettings: (opts = {}) => request('/api/settings/general', opts),
  updateGeneralSettings: (body) => request('/api/settings/general', { method: 'POST', body: JSON.stringify(body) }),
  updateAutostartSetting: (enabled) => request('/api/settings/autostart', { method: 'POST', body: JSON.stringify({ enabled: Boolean(enabled) }) }),
  exportDiagnosticBundle: () => request('/api/system/diagnostic-bundle'),

  listLocalSshKeys: (opts = {}) => request('/api/system/ssh-keys', opts),
  bindLocalSshKey: (keyPath, purpose, allowedHosts = []) =>
    request('/api/system/ssh-keys/bind', {
      method: 'POST',
      body: JSON.stringify({ key_path: keyPath, purpose, allowed_hosts: allowedHosts }),
    }),
  revokeLocalSshKey: (keyPath) =>
    request('/api/system/ssh-keys/bind', {
      method: 'DELETE',
      body: JSON.stringify({ key_path: keyPath }),
    }),
  pickLocalPath: (kind, prompt, opts = {}) => request('/api/system/pick-path', { method: 'POST', body: JSON.stringify({ kind, prompt }), ...opts }),

  // Server Operations & Management
  listServers: (opts = {}) => request('/api/servers', opts),
  generateWindowsSetupScript: (payload, opts = {}) =>
    request('/api/servers/windows-setup-script', Object.assign({ method: 'POST', body: JSON.stringify(payload || {}) }, opts)),
  listWindowsDrives: (id, opts = {}) =>
    request(`/api/servers/${encodeURIComponent(id)}/drives`, Object.assign({ method: 'POST' }, opts)),
  getRdpTunnelStatus: (id, opts = {}) =>
    request(`/api/servers/${encodeURIComponent(id)}/rdp-tunnel`, opts),
  openRdpTunnel: (id) =>
    request(`/api/servers/${encodeURIComponent(id)}/rdp-tunnel`, { method: 'POST', body: '{}' }),
  closeRdpTunnel: (id) =>
    request(`/api/servers/${encodeURIComponent(id)}/rdp-tunnel`, { method: 'DELETE' }),
  downloadRdpFile: async (id) => {
    const resp = await requestRaw(`/api/servers/${encodeURIComponent(id)}/rdp-file`, { method: 'GET' });
    const text = await resp.text();
    const cd = resp.headers.get('content-disposition') || '';
    const m = cd.match(/filename="([^"]+)"/);
    return { text, filename: m ? m[1] : `${id}-rdp.rdp` };
  },
  downloadDirectRdpFile: async (id) => {
    const resp = await requestRaw(`/api/servers/${encodeURIComponent(id)}/rdp-direct-file`, { method: 'GET' });
    const text = await resp.text();
    const cd = resp.headers.get('content-disposition') || '';
    const m = cd.match(/filename="([^"]+)"/);
    return { text, filename: m ? m[1] : `${id}-rdp.rdp` };
  },
  createRdpWebSession: (id, payload = {}) =>
    request(`/api/servers/${encodeURIComponent(id)}/rdp-session`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  testServerRdpDraft: (payload, opts = {}) =>
    request('/api/servers/test-rdp-draft', Object.assign({ method: 'POST', body: JSON.stringify(payload) }, opts)),
  testServerDraft: (payload, opts = {}) =>
    request('/api/servers/test-ssh-draft', Object.assign({ method: 'POST', body: JSON.stringify(payload) }, opts)),
  browseServerDraft: (payload, opts = {}) =>
    request('/api/servers/browse-remote-draft', Object.assign({ method: 'POST', body: JSON.stringify(payload) }, opts)),
  saveServer: (payload, opts = {}) =>
    request('/api/servers', Object.assign({ method: 'POST', body: JSON.stringify(payload) }, opts)),
  deleteServer: (id, configHash = '') => {
    const qs = configHash ? `?config_hash=${encodeURIComponent(configHash)}` : '';
    return request(`/api/servers/${encodeURIComponent(id)}${qs}`, { method: 'DELETE' });
  },
  testServer: (id) => request(`/api/servers/${encodeURIComponent(id)}/test`, { method: 'POST' }),
  getServerMetrics: (id, opts = {}) =>
    request(`/api/servers/${encodeURIComponent(id)}/metrics`, Object.assign({ method: 'POST' }, opts)),
  getServerMetricsHistory: (id, limit = 48, opts = {}) =>
    request(`/api/servers/${encodeURIComponent(id)}/metrics-history?limit=${encodeURIComponent(limit)}`, opts),
  diagnoseServer: (id, body) => request(`/api/servers/${encodeURIComponent(id)}/diagnose`, { method: 'POST', body: JSON.stringify(body) }),
  dockerAction: (id, container, action) =>
    request(`/api/servers/${encodeURIComponent(id)}/docker-action`, {
      method: 'POST',
      body: JSON.stringify({ container, action }),
    }),
  getDockerLogs: (id, container, lines = 120) =>
    request(`/api/servers/${encodeURIComponent(id)}/docker-logs`, {
      method: 'POST',
      body: JSON.stringify({ container, lines }),
    }),
  listServerServices: (id, opts = {}) =>
    request(`/api/servers/${encodeURIComponent(id)}/services`, Object.assign({ method: 'POST' }, opts)),
  serviceAction: (id, unit, action) =>
    request(`/api/servers/${encodeURIComponent(id)}/service-action`, {
      method: 'POST',
      body: JSON.stringify({ unit, action }),
    }),
  listJavaApps: (id, opts = {}) =>
    request(`/api/servers/${encodeURIComponent(id)}/java-apps`, Object.assign({ method: 'POST' }, opts)),
  inspectJavaApp: (id, pid, action = 'summary') =>
    request(`/api/servers/${encodeURIComponent(id)}/java-inspect`, {
      method: 'POST',
      body: JSON.stringify({ pid: Number(pid), action }),
    }),
  listServerConfigFiles: (id, opts = {}) =>
    request(`/api/servers/${encodeURIComponent(id)}/config-files`, Object.assign({ method: 'POST' }, opts)),
  validateServerConfig: (id, validator, path = null) =>
    request(`/api/servers/${encodeURIComponent(id)}/config-validate`, {
      method: 'POST',
      body: JSON.stringify({ validator, path }),
    }),
  getServerLogSources: (id) =>
    request(`/api/servers/${encodeURIComponent(id)}/log-sources`, { method: 'POST' }),
  readServerLog: (id, body, opts = {}) =>
    request(`/api/servers/${encodeURIComponent(id)}/logs`, Object.assign({ method: 'POST', body: JSON.stringify(body) }, opts)),
  downloadServerLog: async (id, body, opts = {}) => {
    const resp = await requestRaw(
      `/api/servers/${encodeURIComponent(id)}/logs/download`,
      Object.assign(
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        },
        opts,
      ),
    );
    const text = await resp.text();
    const cd = resp.headers.get('content-disposition') || '';
    const m = cd.match(/filename="([^"]+)"/);
    return {
      text,
      filename: m ? m[1] : 'server.log',
      lines: Number(resp.headers.get('x-mavltbackup-lines') || 0),
      truncated: resp.headers.get('x-mavltbackup-truncated') === 'true',
      durationMs: Number(resp.headers.get('x-mavltbackup-duration-ms') || 0),
    };
  },
  exportLocalLogs: async (body, opts = {}) => {
    const resp = await requestRaw(
      '/api/logs/export',
      Object.assign(
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        },
        opts,
      ),
    );
    const text = await resp.text();
    const cd = resp.headers.get('content-disposition') || '';
    const m = cd.match(/filename="([^"]+)"/);
    return {
      text,
      filename: m ? m[1] : 'mavltbackup-daemon.log',
      lines: Number(resp.headers.get('x-mavltbackup-lines') || 0),
      truncated: resp.headers.get('x-mavltbackup-truncated') === 'true',
    };
  },
  scanServerLogDir: (id, dir) =>
    request(`/api/servers/${encodeURIComponent(id)}/logs/scan-dir`, {
      method: 'POST',
      body: JSON.stringify({ dir }),
    }),

  // Visual Remote SFTP File Manager
  listRemoteFiles: (serverId, path = '', opts = {}) => request('/api/files/list', Object.assign({ method: 'POST', body: JSON.stringify({ server_id: serverId, path }) }, opts)),
  readRemoteFile: (serverId, path) => request('/api/files/read', { method: 'POST', body: JSON.stringify({ server_id: serverId, path }) }),
  listRemoteFileBackups: (serverId, path) => request('/api/files/backups', { method: 'POST', body: JSON.stringify({ server_id: serverId, path }) }),
  statRemoteFile: (serverId, path, computeExtra = false) =>
    request('/api/files/stat', { method: 'POST', body: JSON.stringify({ server_id: serverId, path, compute_extra: computeExtra }) }),
  tailRemoteFile: (serverId, path, lines = 200, opts = {}) =>
    request('/api/files/tail', Object.assign({ method: 'POST', body: JSON.stringify({ server_id: serverId, path, lines }) }, opts)),
  findRemoteFiles: (serverId, basePath, query, maxDepth = 5) =>
    request('/api/files/find', { method: 'POST', body: JSON.stringify({ server_id: serverId, base_path: basePath, query, max_depth: maxDepth }) }),
  grepRemoteFiles: (serverId, basePath, query) =>
    request('/api/files/grep', { method: 'POST', body: JSON.stringify({ server_id: serverId, base_path: basePath, query }) }),
  writeRemoteFile: (serverId, path, content, makeExecutable = false, createBackup = false) =>
    request('/api/files/write', {
      method: 'POST',
      body: JSON.stringify({
        server_id: serverId,
        path,
        content,
        make_executable: makeExecutable,
        create_backup: createBackup,
      }),
    }),
  mkdirRemote: (serverId, parentPath, name) =>
    request('/api/files/mkdir', { method: 'POST', body: JSON.stringify({ server_id: serverId, parent_path: parentPath, name }) }),
  renameRemote: (serverId, oldPath, newPath) =>
    request('/api/files/rename', { method: 'POST', body: JSON.stringify({ server_id: serverId, old_path: oldPath, new_path: newPath }) }),
  copyRemote: (serverId, sources, destDir) =>
    request('/api/files/copy', { method: 'POST', body: JSON.stringify({ server_id: serverId, sources, dest_dir: destDir }) }),
  moveRemote: (serverId, sources, destDir) =>
    request('/api/files/move', { method: 'POST', body: JSON.stringify({ server_id: serverId, sources, dest_dir: destDir }) }),
  deleteRemote: (serverId, path, recursive = false) =>
    request('/api/files/delete', { method: 'POST', body: JSON.stringify({ server_id: serverId, path, recursive }) }),
  batchDeleteRemote: (serverId, paths, recursive = true) =>
    request('/api/files/batch-delete', { method: 'POST', body: JSON.stringify({ server_id: serverId, paths, recursive }) }),
  chmodRemote: (serverId, path, mode) =>
    request('/api/files/chmod', { method: 'POST', body: JSON.stringify({ server_id: serverId, path, mode }) }),
  batchChmodRemote: (serverId, paths, mode) =>
    request('/api/files/batch-chmod', { method: 'POST', body: JSON.stringify({ server_id: serverId, paths, mode }) }),
  archiveRemote: (serverId, parentDir, names, archiveName) =>
    request('/api/files/archive', {
      method: 'POST',
      body: JSON.stringify({ server_id: serverId, parent_dir: parentDir, names, archive_name: archiveName }),
    }),
  extractRemote: (serverId, path, destDir = null) =>
    request('/api/files/extract', {
      method: 'POST',
      body: JSON.stringify({ server_id: serverId, path, dest_dir: destDir }),
    }),
  runRemoteScript: (serverId, path, args = [], timeoutSecs = 120) =>
    request('/api/files/run-script', {
      method: 'POST',
      body: JSON.stringify({ server_id: serverId, path, args, timeout_secs: timeoutSecs }),
    }),
  execRemoteTerminal: (serverId, cwd, command, timeoutSecs = 30) =>
    request('/api/files/exec', {
      method: 'POST',
      body: JSON.stringify({ server_id: serverId, cwd, command, timeout_secs: timeoutSecs }),
    }),
  downloadRemoteFileWithProgress: async (serverId, path, onProgress, signal) => {
    const resp = await requestRaw('/api/files/download', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ server_id: serverId, path }),
      signal,
    });
    return downloadBlob(resp, onProgress, signal);
  },
  downloadArchiveWithProgress: async (serverId, parentDir, names, onProgress, signal) => {
    const resp = await requestRaw('/api/files/download-archive', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ server_id: serverId, parent_dir: parentDir, names }),
      signal,
    });
    const cd = resp.headers.get('content-disposition') || '';
    const m = cd.match(/filename="([^"]+)"/);
    const filename = m ? m[1] : 'archive.tar.gz';
    return { blob: await downloadBlob(resp, onProgress, signal, true), filename };
  },
  listFileUploads: (opts = {}) => request('/api/files/uploads', opts),
  cancelFileUpload: (id) => request(`/api/files/uploads/${encodeURIComponent(id)}/cancel`, { method: 'POST' }),
  dismissFileUpload: (id) => request(`/api/files/uploads/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Unified SQLite-backed local preferences & workbench state
  listPreferences: (opts = {}) => request('/api/preferences', opts),
  upsertPreferencesBatch: (preferences, onlyIfAbsent = false) =>
    request('/api/preferences', {
      method: 'PUT',
      body: JSON.stringify({ preferences, only_if_absent: Boolean(onlyIfAbsent) }),
    }),
  setPreference: (key, value) =>
    request(`/api/preferences/${encodeURIComponent(key)}`, {
      method: 'PUT',
      body: JSON.stringify({ value }),
    }),
  deletePreference: (key) =>
    request(`/api/preferences/${encodeURIComponent(key)}`, { method: 'DELETE' }),

  // Local custom UI wallpaper binary storage (JPEG / PNG / WebP)
  fetchCustomWallpaperBlob: async (opts = {}) => {
    const resp = await requestRaw('/api/ui/wallpaper', Object.assign({ method: 'GET' }, opts));
    return resp.blob();
  },
  uploadCustomWallpaper: async (file) => {
    const resp = await requestRaw('/api/ui/wallpaper', {
      method: 'POST',
      headers: { 'Content-Type': file?.type || 'application/octet-stream' },
      body: file,
    });
    return resp.json();
  },
  deleteCustomWallpaper: () => request('/api/ui/wallpaper', { method: 'DELETE' }),

  // Local configuration & SQLite snapshot backups
  listLocalBackups: (opts = {}) => request('/api/local-backups', opts),
  updateLocalBackupSettings: (body) =>
    request('/api/local-backups/settings', { method: 'POST', body: JSON.stringify(body) }),
  runLocalBackupNow: () => request('/api/local-backups/run', { method: 'POST' }),
  verifyLocalBackup: (id) =>
    request(`/api/local-backups/${encodeURIComponent(id)}/verify`, { method: 'POST' }),
  deleteLocalBackup: (id) =>
    request(`/api/local-backups/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  openLocalBackupDir: () => request('/api/local-backups/open-dir', { method: 'POST' }),

  // Online Web UI hot updates (HTTPS Release URL -> SHA-256 verified bundle)
  getHotUpdateStatus: (opts = {}) => request('/api/hot-update/status', opts),
  updateHotUpdateSettings: (body) =>
    request('/api/hot-update/settings', { method: 'POST', body: JSON.stringify(body) }),
  checkHotUpdate: (body = {}) =>
    request('/api/hot-update/check', { method: 'POST', body: JSON.stringify(body) }),
  applyHotUpdate: (body = {}) =>
    request('/api/hot-update/apply', { method: 'POST', body: JSON.stringify(body) }),
  rollbackHotUpdate: () => request('/api/hot-update/rollback', { method: 'POST' }),
  downloadLocalBackup: async (id) => {
    const resp = await requestRaw(`/api/local-backups/${encodeURIComponent(id)}/download`, {
      method: 'GET',
    });
    const cd = resp.headers.get('content-disposition') || '';
    const m = cd.match(/filename="([^"]+)"/);
    const filename = m ? m[1] : `${id}.tar.gz`;
    return { blob: await resp.blob(), filename };
  },
  uploadRemoteFileWithProgress: async (serverId, dir, file, relName, onProgress, onCancelRef, { background = true } = {}) => {
    const generation = sessionGen;
    const controller = new AbortController();
    const register = (abort) => onCancelRef?.(() => { controller.abort(); abort(); });
    const qs = new URLSearchParams({
      server_id: serverId,
      dir: dir || '/',
      filename: relName || file.name,
      size: String(file?.size ?? 0),
    });
    if (background) qs.set('background', 'true');
    const url = `/api/files/upload?${qs.toString()}`;
    let res = await sendUploadOnce(url, file, onProgress, register);
    if (!res.ok && res.status === 403 && res.data?.step_up_required && authHandlers.onStepUp) {
      controller.signal.throwIfAborted();
      if (generation !== sessionGen) throw makeStaleError();
      const grant = await getStepUpToken(res.data, controller.signal);
      controller.signal.throwIfAborted();
      if (generation !== sessionGen) throw makeStaleError();
      res = await sendUploadOnce(url, file, onProgress, register, grant.token);
    }
    if (res.ok) {
      return res.data;
    }
    throw new Error(res.data?.error || `HTTP ${res.status}`);
  },
};
