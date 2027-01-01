// Run with Node 22 and playwright-core in NODE_PATH. Everything, including SSE,
// is served from fixtures. No backend, OS keychain, login profile or SSH access.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { mkdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';

const { chromium } = createRequire(import.meta.url)('playwright-core');
const browser = await chromium.launch({
  channel: process.env.CHROME_PATH ? undefined : 'chrome',
  executablePath: process.env.CHROME_PATH,
  headless: true,
  chromiumSandbox: true,
});
const shots = process.env.WORKBENCH_SHOTS;
if (shots) await mkdir(shots, { recursive: true });
const page = await browser.newPage({ viewport: { width: 1280, height: 920 }, locale: 'zh-CN' });
const errors = [];
page.on('pageerror', (e) => { errors.push(e.message); console.error(e); });
page.setDefaultTimeout(5000);
const $ = (selector) => page.locator(selector).first();
const click = (selector) => $(selector).click();
const fill = (selector, value) => $(selector).fill(value);
const wait = (selector) => $(selector).waitFor();
const saveServer = () => click('#srv-top-save');
const open = () => click('#view-servers [data-action="open-server-modal"]');
const snapshot = async (name) => {
  if (shots) await page.screenshot({ path: join(shots, name + '.png'), animations: 'disabled' });
};
const calls = () => page.evaluate(() => window.calls);
const testMode = (mode) => page.evaluate((value) => { window.mode = value; }, mode);

// Exercise the actual upload XHR with an isolated challenge and retry per file.
const uploads = [];
await page.route('**/*', async (route) => {
  const url = new URL(route.request().url());
  if (url.origin === 'http://127.0.0.1' && url.pathname === '/api/files/upload') {
    const name = url.searchParams.get('filename');
    const target = url.searchParams.get('server_id') + ':' + url.searchParams.get('dir') + '/' + name;
    const token = route.request().headers()['x-mavltbackup-stepup'];
    const content = route.request().postDataBuffer().toString();
    const digest = Buffer.from('upload-' + name + '-' + content).toString('hex');
    uploads.push({ target, token, content });
    if (!token) return route.fulfill({ status: 403, json: {
      step_up_required: true, action: 'files.upload', target, change_digest: digest,
    } });
    if (token !== 'once-' + digest) return route.fulfill({ status: 403, json: { error: 'wrong token' } });
    return route.fulfill({ json: { ok: true } });
  }
  if (url.origin !== 'http://127.0.0.1' || !/^\/(?:assets\/[\w./-]+\.(?:js|css))?$/.test(url.pathname)) {
    return route.abort();
  }
  const path = url.pathname === '/' ? '/assets/index.html' : url.pathname;
  const body = await readFile(new URL('../src/web' + path, import.meta.url));
  await route.fulfill({ body, contentType: path.endsWith('.js') ? 'text/javascript' : path.endsWith('.css') ? 'text/css' : 'text/html' });
});

await page.addInitScript(() => {
  const hop = (host) => ({
    host, port: 2222, username: 'ops', host_key_policy: 'tofu', auth_method: 'key_then_password',
    connect_timeout_secs: 21, private_key_path: '/fixture/SENSITIVE-key',
    password_ref: 'vault:SENSITIVE-password', passphrase_ref: 'vault:SENSITIVE-phrase',
  });
  const hosts = [{
    id: 'ops', name: '归档节点', source: 'managed', group: '测试', tags: ['文档'],
    ssh: { ...hop('archive.example'), jump_host: hop('gateway.example'), keepalive_interval_secs: 16, io_timeout_secs: 65 },
    notes: 'SENSITIVE-note', default_path: '/exports', config_hash: 'SENSITIVE-hash',
    capabilities: { allow_file_write: true, allow_file_delete: true, allow_diagnostics: true,
      allow_remote_exec: true, allowed_paths: ['/exports', '/logs'] },
  }];
  const ready = { auth_state: 'ready', is_local_client: true, native_lock_monitor: true };
  window.visibility = (hidden) => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: hidden });
    document.dispatchEvent(new Event('visibilitychange'));
  };
  const known = [];
  let loginNumber = 0;
  let proof = null;
  const keyFor = ({ host, port }) => ({
    host, port, key_type: 'ssh-ed25519', fingerprint_sha256: 'SHA256:' + btoa(host + '-' + port),
  });
  const privateServers = [
    { ...hosts[0], notes: '每日归档', ssh: { ...hop('archive.example'), username: 'reader-a1', port: 49221,
      jump_host: { ...hop('gateway.example'), username: 'relay-b2', port: 49222 } } },
    ...['192.0.2.81', '192.0.2.82'].map((host, i) => ({
      ...hosts[0], id: 'numeric-' + i, name: host, notes: '', ssh: { ...hop(host), port: 49223 + i },
    })),
  ];
  const privateKeys = privateServers.map((s) => keyFor(s.ssh));
  window.privateLine = 'connected 192.0.2.86:49226 [2001:db8:13::42]:49227 archive.example gateway.example port 49228 ' +
    '端口：49226 relay-b2@gateway.example:49222 2001:db8:13::42 ssh -p 49229 *:49224 user=reader-a1 ' +
    'password=synthetic-sensitive :49227 [12:34:56]';
  window.meta = { auth_state: 'uninitialized', has_pairing_code: true };
  window.calls = [];
  // Never request real browser permission or post a native notification.
  window.notify = { permission: 'default', decision: 'default', prompts: 0, sent: [], event: 'show' };
  window.Notification = class {
    static get permission() { return window.notify.permission; }
    static async requestPermission() {
      window.notify.prompts++;
      if (window.mode === 'browser-wait') await new Promise((resolve) => { window.allowBrowser = resolve; });
      return window.notify.permission = window.notify.decision;
    }
    constructor(title, options) {
      window.notify.sent.push({ title, ...options });
      queueMicrotask(() => this['on' + window.notify.event]?.());
    }
    close() {}
  };
  const notifySettings = { desktop_notifications: false, desktop_notify_on_success: true, desktop_notify_on_failure: true };
  window.pollIntervalMs = 30_000; // main.js startBackgroundPoll fallback after SSE
  const timers = new Map();
  const set = window.setInterval;
  const clear = window.clearInterval;
  window.setInterval = (fn, ms) => {
    const id = set(fn, ms);
    timers.set(id, { fn, ms });
    return id;
  };
  window.clearInterval = (id) => { timers.delete(id); clear(id); };
  window.tick = (ms) => {
    for (const timer of timers.values()) if (timer.ms === ms) timer.fn();
  };
  window.intervals = () => Array.from(timers.values(), (t) => t.ms);
  const json = (data, status = 200) => new Response(JSON.stringify(data), { status });
  window.fetch = async (url, opts) => {
    const path = url.split('?')[0].slice(4);
    const data = opts.body && JSON.parse(opts.body);
    const headers = new Headers(opts.headers);
    window.calls.push({ path, data, background: headers.has('X-MavltBackup-Background'), method: opts.method,
      approvedSave: headers.get('X-MavltBackup-StepUp') === 'save-once' });
    if (window.mode === 'privacy') {
      if (path === '/servers' && !data) return json(privateServers);
      if (path === '/jobs' && !data) return json([{
        // Unlinked jobs render their own revealable endpoint instead of the managed server name.
        config: { id: 'daily', name: '每日归档', description: window.privateLine, ssh: { ...privateServers[0].ssh, port: 49225 },
          schedule: { every: '1h' }, retention: { enabled: false }, source: { mode: 'directory', remote_path: '/exports' },
          destination: { local_dir: '~/Backups/daily' } },
        running: true, progress: { phase: 'connecting', phase_label: '正在连接 archive.example:49221', percent: 3 },
        active_backups: 235, active_bytes: 235 * 1024,
      }]);
      if (path === '/jobs/daily/backups') return json({
        items: Array.from({ length: 235 }, (_, i) => {
          const file = 'daily-' + String(i + 1).padStart(3, '0') + '.tar';
          const tenant = i < 130 ? 'alpha' : 'beta';
          return {
            id: 1001 + i, file_name: file, relative_path: tenant + '/' + file, tenant_group: tenant,
            local_path: '/fixture/' + tenant + '/' + file, size: 1024, exists: true,
            pinned: [8, 150, 234].includes(i), encrypted: i === 234, expires_in_days: null,
          };
        }),
      });
      if (path === '/jobs/daily/drills') return json({ items: [] });
      if (path === '/jobs/daily/trash' && window.delayTrash) {
        await new Promise((resolve) => { window.finishTrash = resolve; });
      }
      if (path === '/jobs/daily/trash') return json({
        items: Array.from({ length: 101 }, (_, i) => ({
          id: 2001 + i, local_path: '/fixture/deleted-' + (i + 1) + '.tar', local_size: 1024,
          trash_path: '/fixture/trash/' + (i + 1),
        })),
        quarantined_bytes: 101 * 1024,
      });
      if (path === '/host-keys') return json(privateKeys);
      if (path === '/secrets') return json({ vault_path: '/home/reader-a1/vault', bindings: [
        { name: 'docs', purpose: 'ops', allowed_hosts: ['archive.example:49221', '192.0.2.81'] },
      ] });
      if (path === '/audit') return json({ items: [
        { action: 'host_key.trust', target: 'archive.example:49221', detail: window.privateLine, result: 'success' },
      ], compatibility_warnings: [window.privateLine] });
      if (path === '/servers/ops/logs' || path === '/files/tail') return json({ content: window.privateLine, line_count: 1 });
      if (path === '/servers/ops/diagnose') return json({ action: data.action, title: '网络连接', exit_code: 0,
        stdout: window.privateLine, stderr: 'peer 2001:db8:13::42' });
      if (path.startsWith('/host-keys/') && opts.method === 'DELETE') {
        const index = privateKeys.findIndex((k) => path === '/host-keys/' + k.host + '/' + k.port);
        if (index < 0) return json({}, 404);
        privateKeys.splice(index, 1);
        return json({ ok: true });
      }
    }
    switch (path) {
      case '/settings/desktop-notify-status':
        if (window.mode === 'notify-status-wait') {
          await new Promise((resolve) => { window.finishStatus = resolve; });
          return json({ ok: true, status: 'authorized' });
        }
        return json({ ok: true, status: 'not_determined' });
      case '/settings/notifications':
        if (!data) return json(notifySettings);
        if (window.mode === 'notify-save-error') return json({ error: '无法保存通知设置。' }, 500);
        Object.assign(notifySettings, data);
        return json({ ok: true, ...notifySettings });
      case '/settings/authorize-desktop-notify':
      case '/settings/test-desktop-notify':
        if (window.mode === 'notify-wait') await new Promise((resolve) => { window.allowDesktop = resolve; });
        if (window.mode === 'notify-denied') return json({ code: 'desktop_denied', error: '请在系统设置中允许 MarkBackup 通知。' }, 403);
        if (window.mode === 'notify-quiet') return json({ ok: true, status: 'quiet', message: '系统已接受请求，但未开启横幅。' });
        if (path.includes('authorize')) return json({ ok: true, status: 'authorized', message: '可以启用系统通知。' });
        if (window.mode === 'notify-accepted') return json({ ok: true, status: 'accepted', message: '系统已接受通知请求，尚未确认显示。' });
        return json({ ok: true, status: 'delivered', message: '已在 macOS 通知中心确认这条测试通知。' });
      case '/auth/status': return json(window.meta);
      case '/auth/setup':
        await new Promise((resolve) => { window.finish = resolve; });
        window.meta = ready;
        return json({ admin_recovery_code: 'RECOVERY-MUST-NOT-REAPPEAR' });
      case '/auth/login':
        if (window.mode === 'late-login') {
          await new Promise((resolve) => { window.finish = resolve; });
          return json({ session_token: 'late' });
        }
        loginNumber++;
        proof = null;
        return json({ session_token: 'mock', session_id: 'this-page', idle_timeout_secs: 300 });
      case '/auth/ping':
        if (window.mode === 'delay-ping') await new Promise((resolve) => { window.finishPing = resolve; });
        if (window.mode === 'revoked') return json({ code: 'session_invalidated' }, 401);
        if (window.mode === 'transient') { window.mode = 'normal'; throw new TypeError('offline'); }
        return json({ session_id: 'this-page', ok: true });
      case '/overview': return json({ version: '1.0.0', platform: 'macOS', running_jobs: [],
        enabled_jobs: 0, total_jobs: 0, notifications_count: 0, default_host_key_policy: 'strict',
        stats: { active_backups_count: 0, success_runs_24h: 0, failed_runs_24h: 0, total_pruned_files: 0 } });
      case '/auth/challenge': return json({ challenge_id: 'mock-id' });
      case '/auth/step-up':
        if (data.method === 'session') {
          if (!proof || data.session_proof !== proof || window.mode === 'invalid-proof') {
            return json({ code: 'session_proof_invalid' }, 403);
          }
          if (window.mode === 'delayed-proof') await new Promise((resolve) => { window.finishGrant = resolve; });
          return json({ step_up_token: 'once-' + data.change_digest });
        }
        if (data.password !== 'synthetic-admin') return json({ code: 'password_invalid', error: '管理密码不正确' }, 401);
        if (data.remember_session) proof = 'page-proof-' + loginNumber;
        return json({ step_up_token: 'once-' + data.change_digest, session_proof: proof });
      case '/events':
        return new Response(new ReadableStream({ start(controller) {
          window.closeStream = () => controller.close();
          window.eventFrame = (ev) => controller.enqueue(new TextEncoder().encode('data: ' + JSON.stringify(ev) + '\n\n'));
          opts.signal.addEventListener('abort', () => controller.close());
        } }));
      case '/servers':
        if (!data) return json(hosts);
        if (window.mode === 'conflict') return json({ code: 'config_conflict', error: '版本已过期' }, 409);
        if (!headers.has('X-MavltBackup-StepUp')) {
          return json({ step_up_required: true, action: 'server.capabilities', target: data.id, change_digest: 'mock-digest' }, 403);
        }
        hosts.push({ ...data, source: 'managed', config_hash: 'revision' });
        return json({ ok: true });
      case '/servers/test-ssh-draft': {
        if (window.mode === 'delay') {
          opts.signal.addEventListener('abort', () => { window.aborted = true; });
          await new Promise((resolve) => { window.finish = resolve; });
        }
        if (window.mode === 'first-contact' && !known.some((k) => k.host === data.ssh.host)) {
          const key = keyFor(data.ssh);
          return json({ ok: false, pending_confirm: true, untrusted_role: 'target', untrusted_host_key: key,
            steps: [{ stage: 'target_host_key', label: '目标指纹', status: 'pending_confirm', duration_ms: 1, host_key: key }] }, 409);
        }
        const fail = window.mode === 'fail';
        const steps = ['config', 'jump_tcp', 'jump_host_key', 'jump_auth', 'target_tcp', 'target_host_key',
          'target_auth', 'sftp_init', 'default_path_check'].map((stage, i) => ({
          stage, duration_ms: i + 1, label: ['配置与授权', '跳板连接', '跳板指纹', '跳板认证', '目标连接', '目标指纹',
            '目标认证', 'SFTP 初始化', '默认目录可读性'][i],
          status: !data.ssh.jump_host && stage.startsWith('jump') ? 'skipped' : fail && i === 8 ? 'failed' : 'success',
        }));
        if (fail) Object.assign(steps[8], { error_code: 'default_path_invalid', suggestion: '请改选其他获准目录' });
        return json({ steps, ok: !fail, latency_ms: 45, remote_cwd: '/exports' }, fail ? 502 : 200);
      }
      case '/servers/browse-remote-draft': {
        if (data.path === '/denied') return json({ error: '目录超出授权范围' }, 403);
        const roots = ['/exports', '/logs'];
        const virtual = !data.path || data.path === '@roots';
        const path = data.path;
        return json({ current_path: virtual ? '@roots' : path, parent: path === '/exports/today' ? '/exports' : null,
          virtual_roots: virtual, allowed_roots: roots, directories: virtual ? roots.map((p) => ({ name: p, path: p })) :
            path === '/exports' ? [{ name: 'today', path: '/exports/today' }, { name: '<b>test</b>', path: '/exports/example' }] : [],
          truncated: !virtual && path === '/exports' });
      }
      case '/host-keys/probe':
      case '/host-keys/trust': {
        const jump = data.via?.ssh.jump_host;
        if (jump && !known.some((k) => k.host === jump.host && k.port === jump.port)) {
          return json({ error: '请先核实跳板机指纹' }, 409);
        }
        const info = keyFor(data);
        if (path.endsWith('/trust')) {
          if (info.fingerprint_sha256 !== data.expected_fingerprint) return json({ error: '指纹不一致' }, 409);
          if (!headers.has('X-MavltBackup-StepUp')) {
            return json({ step_up_required: true, action: 'host_key.trust',
              target: data.host + ':' + data.port, change_digest: 'mock-key-digest' }, 403);
          }
          known.push(info);
          if (data.approve_save) {
            if (data.approve_save.ssh.host !== data.host) throw new Error('wrong approval target');
            return json({ ...info, save_step_up_token: 'save-once', save_expires_in_secs: 60 });
          }
        }
        return json(info);
      }
      case '/host-keys': return json(known);
      case '/servers/ops/metrics': return json({ cpu_cores: 4, cpu_usage_pct: 18, mem_total_mb: 8192,
        mem_used_mb: 2048, mem_usage_pct: 25, uptime_human: '12 天', os_pretty: 'Linux', docker_total: 2, docker_running: 2,
        hostname: 'archive.example', latency_ms: 32, disks: [{ mount: '/', filesystem: '/dev/vda1', avail_kb: 4194304, use_pct: 45 }] });
      case '/servers/ops/log-sources': return json({ has_journalctl: true });
      case '/servers/ops/logs': return json({ content: '示例日志', line_count: 1 });
      case '/files/list': return json({ path: '/exports', entries: [] });
      case '/files/tail': return json({ content: 'line' });
      case '/files/download':
        return new Response(new ReadableStream({ start(controller) {
          window.finishImage = () => controller.close();
        } }));
      case '/jobs':
        if (!data) return json([]);
        if (window.mode === 'delay-save') await new Promise((resolve) => { window.finishSave = resolve; });
        return json({ ok: true });
      case '/notifications': case '/transfers': case '/runs': return json([]);
      default: return json({});
    }
  };
});

async function gate() {
  await page.goto('http://127.0.0.1/');
  await wait('#gate-pairing-input');
  assert.deepEqual((await calls()).map((c) => c.path), ['/auth/status']);
  await fill('#gate-pairing-input', 'synthetic');
  for (const field of ['#gate-new-pwd', '#gate-new-pwd2']) await fill(field, 'synthetic-admin');
  await click('#gate-setup-form button[type=submit]');
  await page.evaluate(() => { dispatchEvent(new Event('pagehide')); window.finish(); });
  await wait('#gate-password-input');
  assert.equal(await $('#gate-recovery-code-val').textContent(), '');
  assert.match(await $('#auth-gate-notice').textContent(), /rotate-recovery-code/);
  assert.equal(await page.evaluate(() => document.activeElement.id), 'gate-password-input');
  assert.equal(await page.locator('#gate-enroll, #gate-touchid-btn, #stepup-touchid-btn, #sec-biometric-box').count(), 0);
  await snapshot('12-password-login');
  await testMode('late-login');
  await fill('#gate-password-input', 'synthetic-admin');
  await click('#gate-login-submit');
  await page.waitForFunction(() => window.calls.some((c) => c.path === '/auth/login'));
  await page.evaluate(() => dispatchEvent(new Event('pagehide')));
  assert(await $('#gate-login-submit').isEnabled());
  await page.evaluate(() => window.finish());
  await page.waitForFunction(() => window.calls.some((c) => c.path === '/auth/logout'));
  assert(!(await calls()).some((c) => !c.path.startsWith('/auth/')));
  assert.equal(await $('#gate-password-input').inputValue(), '');
  await testMode('normal');
  await login();
  assert(await $('#app-frame').isVisible());
  console.log('PASS password-only login, late setup/login discarded, stale session revoked');
}

async function login() {
  await fill('#gate-password-input', 'synthetic-admin');
  await click('#gate-login-submit');
  await wait('#app-frame');
  await page.waitForFunction(() => window.intervals().includes(window.pollIntervalMs));
  if (!await $('#view-servers').isVisible()) await click('[data-action=open-servers]');
}

async function authorize() {
  await fill('#stepup-form input[name=password]', 'synthetic-admin');
  await click('#stepup-submit-btn');
}

async function confirm() {
  await authorize();
  await wait('#view-servers.active');
}

async function direct() {
  await open();
  await page.waitForFunction(() => document.activeElement.id === 'server-host');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'server-host');
  await fill('#server-host', 'ssh -p 2022 reader@[2001:db8::1]');
  await $('#server-host').blur();
  assert.equal(await $('#server-user').inputValue(), 'reader');
  assert.equal(await $('#server-port').inputValue(), '2022');
  await fill('#server-password', 'new-password');
  await testMode('delay');
  await click('#srv-top-test');
  await click('#srv-top-stop');
  await page.evaluate(() => window.finish());
  assert(await page.evaluate(() => window.aborted));
  assert.equal(await $('#srv-steps').textContent(), '');
  await snapshot('01-direct-cancel');
  await testMode('normal');
  assert.match(await $('#srv-verification').textContent(), /可.*直接保存/);
  assert.equal(await page.locator('[data-target=srv-card-verify].is-done').count(), 0);
  assert.doesNotMatch(await $('#srv-readiness-bar').textContent(), /2001:db8|2022|reader/);
  await click('#srv-readiness-bar .private-text');
  assert.match(await $('#srv-readiness-bar').textContent(), /reader@\[2001:db8::1\]:2022/);
  await click('#srv-readiness-bar .private-text');
  await snapshot('02-offline');
  const offset = (await calls()).length;
  await saveServer();
  await confirm();
  const saved = (await calls()).slice(offset);
  assert.equal(saved.filter((c) => c.path === '/servers' && c.data).length, 2);
  assert(!saved.some((c) => /metrics|logs|files|test-ssh/.test(c.path)));
  assert.equal(saved[0].data.config_hash, 'new');
  assert.equal(saved[0].data.ssh.host_key_policy, 'strict');
  assert.deepEqual([saved[0].data.ssh.host, saved[0].data.ssh.port], ['2001:db8::1', 2022]);
  assert.match(saved[0].data.name, /^服务器 \d+$/);
  assert.match(saved[0].data.id, /^srv-\d+$/);
  assert.equal(saved[0].data.capabilities.allow_file_write, false);
  assert.equal(await $('#server-password').inputValue(), '');
  await click('.srv-hero-actions [data-action=srv-open-files][data-id=' + saved[0].data.id + ']');
  await wait('#view-files.active');
  await snapshot('03-files');
  await click('[data-action=open-servers]');
  console.log('PASS C1 direct IPv6, cancel, strict offline save, explicit file open');
}

async function jumpCopy() {
  await click('[data-action=srv-select][data-id=ops]');
  const offset = (await calls()).length;
  await click('[data-pop=srv-hero-more-menu]');
  await click('[data-action=srv-copy]');
  assert.match(await $('#srv-duplicate').textContent(), /相同地址/);
  assert.notEqual(await $('#server-form [name=id]').inputValue(), 'ops');
  const entries = await page.evaluate(() => Object.fromEntries(new FormData(document.getElementById('server-form'))));
  assert(!JSON.stringify(entries).includes('SENSITIVE'));
  assert.equal(entries.jump_host_key_policy, 'strict');
  assert.equal(entries.host_key_policy, 'strict');
  assert.equal(entries.cap_allowed_paths, '/exports\n/logs');
  assert.equal(entries.jump_auth_method, 'key_then_password');
  assert.equal(entries.keepalive_interval_secs, '16');
  assert(!entries.cap_file_write);
  await fill('#server-host', 'copy.example');
  await snapshot('04-copy');
  await $('#server-host').blur();
  assert(!(await calls()).slice(offset).some((c) => c.path.endsWith('/probe') || c.path.includes('-draft')));
  await fill('#server-password', 'synthetic-target');
  await fill('#server-jump-password', 'synthetic-gateway');
  await click('[data-trust=jump] [data-server-probe]');
  await wait('[data-trust=jump] .server-fingerprint button.btn');
  await click('[data-trust=jump] .server-fingerprint button.btn');
  await page.waitForFunction(() => !document.querySelector('[data-trust=jump] .server-fingerprint button.btn'));
  await click('#server-target-trust > summary');
  await click('[data-trust=target] [data-server-probe]');
  await wait('[data-trust=target] .server-fingerprint button.btn');
  const probes = (await calls()).filter((c) => c.path.endsWith('/probe'));
  assert.equal(probes[0].data.via, null);
  assert(!JSON.stringify(probes[1].data).includes('synthetic-target'));
  assert.equal(probes[1].data.via.jump_inline_password, 'synthetic-gateway');
  await snapshot('05-jump');
  await click('[data-trust=target] .server-fingerprint button.btn');
  await page.waitForFunction(() => !document.querySelector('[data-trust=target] .server-fingerprint button.btn'));
  const trusts = (await calls()).filter((c) => c.path === '/host-keys/trust');
  assert.deepEqual(trusts.map((c) => c.data.host), ['gateway.example', 'gateway.example', 'copy.example', 'copy.example']);
  assert(!JSON.stringify(trusts).includes('synthetic-target'));
  assert.equal((await calls()).filter((c) => c.data?.change_digest === 'mock-key-digest').length, 2);
  await saveServer();
  assert.match(await $('#srv-draft-status').textContent(), /核对/);
  await click('[data-target=srv-card-verify]');
  await click('#srv-confirm-scope input');
  await testMode('fail');
  await click('#srv-top-test');
  await wait('[data-result=failed]');
  assert.equal(await page.locator('[data-result=success]').count(), 8);
  await snapshot('06-retry');
  await testMode('normal');
  await click('#srv-top-test');
  await page.waitForFunction(() => document.querySelectorAll('[data-result=success]').length === 9);
  await click('#srv-browse');
  await wait('.wizard-folders button');
  await click('.wizard-folders button');
  await wait('.wizard-folders button');
  assert.equal(await $('.wizard-crumbs button').isDisabled(), true);
  assert.equal(await page.locator('.wizard-folders b').count(), 0);
  assert.match(await $('.wizard-folders').textContent(), /<b>test/);
  assert.match(await $('#srv-draft-status').textContent(), /截断/);
  await $('.wizard-folders').scrollIntoViewIfNeeded();
  await snapshot('07-preview');
  await click('.wizard-folders button');
  await page.waitForFunction(() => document.querySelector('.wizard-folders')?.textContent.includes('没有可见'));
  await page.getByRole('button', { name: '设为默认目录' }).click();
  assert.equal(await $('#srv-default').inputValue(), '/exports/today');
  assert.equal(await $('#srv-steps').textContent(), '');
  await fill('#srv-preview-path', '/denied');
  await click('#srv-browse');
  await page.waitForFunction(() => document.querySelector('#srv-draft-status').textContent.includes('超出'));
  assert.equal(await $('#srv-preview').textContent(), '');
  await click('#srv-confirm-scope input');
  await click('#srv-top-test');
  await wait('[data-result=success]');
  await click('[data-target=srv-card-conn]');
  await fill('#server-form [name=name]', '新节点');
  assert.equal(await page.locator('[data-result=success]').count(), 9);
  await fill('#server-host', 'new.example');
  assert.equal(await $('#srv-steps').textContent(), '');
  await $('#server-host').blur();
  assert.equal(await $('#server-password').inputValue(), '');
  assert.equal(await $('#server-jump-password').inputValue(), 'synthetic-gateway');
  await fill('#server-password', 'synthetic-new-host');
  await click('[data-target=srv-card-verify]');
  await click('#srv-confirm-scope input');
  await saveServer();
  await wait('#view-servers.active');
  const followups = (await calls()).slice(offset).filter((c) => c.path === '/auth/step-up');
  assert.deepEqual(followups.map((c) => c.data.method), ['session', 'session', 'session']);
  const saved = (await calls()).filter((c) => c.path === '/servers' && c.data).at(-1).data;
  assert(!JSON.stringify(saved).includes('SENSITIVE'));
  assert.equal(saved.config_hash, 'new');
  assert.equal(saved.ssh.host, 'new.example');
  assert.deepEqual(saved.capabilities.allowed_paths, ['/exports', '/logs']);
  assert(!Object.values(saved.capabilities).includes(true));
  assert.equal(saved.ssh.private_key_path, null);
  assert.equal(saved.ssh.jump_host.password_ref, null);
  assert.equal(saved.notes, null);
  await click('[data-action=srv-select][data-id=ops]');
  await click('[data-action=open-server-modal][data-id=ops]');
  await page.waitForFunction(() => document.activeElement.id === 'server-host');
  await fill('#server-form [name=name]', '旧版编辑');
  await click('[data-target=srv-card-verify]');
  await click('#srv-top-test');
  await wait('[data-result=success]');
  const edited = (await calls()).filter((c) => c.path === '/servers/test-ssh-draft').at(-1).data;
  assert.equal(edited.name, '旧版编辑');
  assert.equal(edited.id, 'ops');
  await testMode('conflict');
  await saveServer();
  await page.waitForFunction(() => document.getElementById('toast-stack').textContent.includes('版本冲突'));
  assert.equal(await $('#view-server-edit').isVisible(), false);
  assert.equal(await $('#server-key').inputValue(), '');
  await snapshot('08-conflict');
  console.log('PASS C2/C3/C4/B7 copy, jump, failure/retry, roots, text escaping, stale results, conflict');
}

async function narrow() {
  await click('[data-action=set-theme][data-theme=dark]');
  await open();
  await page.setViewportSize({ width: 375, height: 640 });
  await fill('#server-host', 'lab.example');
  await click('#srv-conn-adv > summary');
  await click('#server-form [name=use_jump_host]');
  await fill('#server-jump-host', 'gate.example');
  await $('#server-jump-host').blur();
  await fill('#server-jump-password', 'gateway-secret');
  await $('#server-jump-user').pressSequentially('jump');
  await fill('#server-password', 'target-secret');
  await $('#server-user').pressSequentially('ops');
  await click('#server-password');
  assert.equal(await $('#server-jump-password').inputValue(), 'gateway-secret');
  assert.equal(await $('#server-password').inputValue(), 'target-secret');
  await fill('#server-user', 'reader');
  assert.equal(await $('#server-password').inputValue(), '');
  assert.equal(await $('#server-jump-password').inputValue(), 'gateway-secret');
  await fill('#server-password', 'new');
  assert(await $('#server-form').evaluate((el) => el.scrollWidth <= el.clientWidth));
  const rect = await $('#srv-top-save').boundingBox();
  assert(rect.y + rect.height <= 640 && rect.x + rect.width <= 375);
  if (shots) await page.waitForFunction(() => !document.querySelector('#toast-stack .toast'));
  await snapshot('09-dark-mobile');
  await testMode('invalid-proof');
  await saveServer();
  await click('#stepup-modal [data-action=stepup-cancel]');
  assert(await $('#view-server-edit').isVisible());
  await testMode('normal');
  await click('#tb-back-btn');
  assert.equal(await $('#server-password').inputValue(), '');
  assert.equal(await $('#server-jump-password').inputValue(), '');
  await page.setViewportSize({ width: 1280, height: 920 });
  console.log('PASS C1 narrow dark jump, cancelled confirmation');
}

async function background() {
  await click('[data-action=srv-select][data-id=ops]');
  await click('[data-change=srv-auto-refresh]');
  await page.evaluate(() => window.tick(10000));
  await page.waitForFunction(() => window.calls.some((c) => c.path.endsWith('/metrics') && c.background));
  await snapshot('10-monitor');
  await click('[data-action=srv-set-tab][data-tab=logs]');
  await wait('.sl-line');
  await click('[data-change=srv-log-follow]');
  await fill('#srv-log-custom-path', '/var/log/progress');
  await fill('#srv-log-kw', 'pending input');
  await page.evaluate(() => window.tick(3000));
  await page.waitForFunction(() => window.calls.some((c) => c.path.endsWith('/logs') && c.background));
  assert.equal(await $('#srv-log-custom-path').inputValue(), '/var/log/progress');
  assert.equal(await $('#srv-log-kw').inputValue(), 'pending input');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'srv-log-kw');
  await snapshot('11-logs');
  await page.evaluate(async () => {
    const files = await import('/assets/js/views/files.js');
    await files.openTailViewer('/exports/example.log');
    document.getElementById('ft-autofollow').click();
    window.tick(3000);
  });
  await page.waitForFunction(() => window.calls.some((c) => c.path.endsWith('/tail') && c.background));
  const hidden = (await calls()).length;
  await page.evaluate(() => { window.visibility(true); window.tick(3000); window.tick(window.pollIntervalMs); });
  assert.equal((await calls()).length, hidden);
  await page.evaluate(() => window.visibility(false));
  await page.waitForFunction(() => !document.body.inert);
  const before = (await calls()).length;
  await page.evaluate(() => window.eventFrame({ kind: 'config_updated' }));
  await page.waitForFunction((n) => window.calls.slice(n).some((c) => c.path === '/overview'), before);
  assert((await calls()).slice(before).every((c) => c.background));
  assert((await calls()).find((c) => c.path === '/events').background);
  await page.evaluate(() => {
    document.querySelector('#log-search').value = 'private';
    window.eventFrame({ kind: 'session_locked', reason: 'screen_locked' });
  });
  await wait('#gate-password-input');
  assert.equal(await $('#log-search').inputValue(), '');
  assert.deepEqual(await page.evaluate(() => window.intervals()), []);
  await login();
  assert.equal((await calls()).filter((c) => c.path === '/events').length, 2);
  await click('[data-action=srv-select][data-id=ops]');
  await click('.srv-meta-group [data-action=srv-new-job][data-id=ops]');
  const job = await page.evaluate(() => Object.fromEntries(new FormData(document.querySelector('#job-form'))));
  assert.equal(job.ssh_host, 'archive.example');
  assert.equal(job.jump_host, 'gateway.example');
  for (const field of ['ssh_username', 'jump_username', 'private_key_path', 'jump_private_key_path', 'jump_secret_ref', 'password_ref', 'passphrase_ref']) {
    assert.equal(job[field], '', field);
  }
  assert(!JSON.stringify(job).includes('SENSITIVE'));
  console.log('PASS B3/B9 isolated backup, background SSE/metrics/log/tail, lock and reconnect');
}

async function lockDraft() {
  await click('[data-action=open-servers]');
  await open();
  await fill('#server-host', 'private.example');
  await $('#server-host').blur();
  await fill('#server-user', 'ops');
  await fill('#server-password', 'synthetic');
  await testMode('delay');
  await page.evaluate(() => { window.aborted = false; });
  await click('#srv-top-test');
  await page.waitForFunction(() => window.calls.at(-1).path === '/servers/test-ssh-draft');
  await page.evaluate(() => window.eventFrame({ kind: 'session_locked' }));
  await wait('#gate-password-input');
  await page.evaluate(() => window.finish());
  assert(await page.evaluate(() => window.aborted));
  assert.equal(await $('#server-host').inputValue(), '');
  assert.equal(await $('#server-password').inputValue(), '');
  assert.equal(await $('#srv-steps').textContent(), '');
  assert.equal(await $('#srv-preview').textContent(), '');
  assert.equal(await $('#job-form [name=ssh_host]').inputValue(), '');
  assert.equal(await $('#job-form [name=password_ref]').inputValue(), '');
  assert.equal(await $('#files-server-select').textContent(), '');
  assert.equal(await $('#view-server-edit').isVisible(), false);
  console.log('PASS B1/C1 lock wipes active wizard and editor, ignores late test');
}

async function sessionContinuity() {
  await testMode('normal');
  await login();
  await wait('#view-servers.active');
  await open();
  await fill('#server-host', 'ssh -p 2222 reader@ops.example');
  await fill('#server-form [name=name]', 'prod-node-01');
  assert.equal(await $('#srv-id-preview').textContent(), 'prod-node-01');
  await fill('#server-password', 'one-ssh-entry');
  await click('[data-action=srv-set-auth][data-auth=private_key]');
  await fill('#server-key', '~/.ssh/id_ed25519_ops');
  await fill('#server-phrase', 'key-phrase');
  await click('[data-action=srv-set-auth][data-auth=password]');
  await click('[data-action=srv-set-auth][data-auth=private_key]');
  assert.equal(await $('#server-phrase').inputValue(), 'key-phrase');
  await click('[data-action=srv-set-auth][data-auth=password]');
  await click('#server-password');
  const offset = (await calls()).length;
  await testMode('delay-ping');
  await page.evaluate(() => { window.visibility(true); window.tick(window.pollIntervalMs); });
  assert(!await $('#view-server-edit').isVisible());
  assert(!await $('#app-frame').isVisible());
  await page.evaluate(() => { window.visibility(false); dispatchEvent(new Event('focus')); });
  assert(!await $('#view-server-edit').isVisible());
  assert.deepEqual((await calls()).slice(offset).map((c) => c.path), ['/auth/ping']);
  assert((await calls()).at(-1).background);
  await page.evaluate(() => window.finishPing());
  await wait('#server-password');
  assert.equal(await $('#server-password').inputValue(), 'one-ssh-entry');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'server-password');
  await testMode('normal');
  const streams = (await calls()).filter((c) => c.path === '/events').length;
  await page.evaluate(() => window.closeStream());
  await page.waitForFunction((n) => window.calls.filter((c) => c.path === '/events').length > n, streams);
  assert.equal((await calls()).filter((c) => c.path === '/events').length, streams + 1);
  assert.equal(await $('#server-password').inputValue(), 'one-ssh-entry');
  await testMode('transient');
  await page.evaluate(() => { dispatchEvent(new Event('focus')); });
  await page.waitForFunction(() => !document.body.inert);
  assert.equal(await $('#server-password').inputValue(), 'one-ssh-entry');
  await page.evaluate(() => {
    const now = Date.now;
    Date.now = () => now() + 12000;
    window.tick(1500);
  });
  await page.waitForFunction(() => !document.body.inert);
  assert(!(await calls()).slice(offset).some((c) => !c.background));
  await page.keyboard.press('End');
  await page.keyboard.press('End');
  assert.equal((await calls()).slice(offset).filter((c) => c.path === '/auth/ping' && !c.background).length, 1);
  assert(!(await calls()).slice(offset).some((c) => c.path === '/auth/logout'));
  console.log('PASS short tab switch, slow timer, transient error and throttled foreground typing preserve SSH draft');
}

async function firstContact() {
  const offset = (await calls()).length;
  await testMode('first-contact');
  await click('#srv-top-test');
  await wait('[data-result=pending_confirm] button.btn');
  await snapshot('13-first-contact');
  await click('[data-result=pending_confirm] button.btn');
  await fill('#stepup-password', 'wrong');
  await click('#stepup-submit-btn');
  await wait('#stepup-error');
  assert(await $('#stepup-modal').isVisible());
  assert(!await $('#auth-gate').isVisible());
  await authorize();
  await wait('[data-result=success]');
  assert.equal(await $('#srv-top-save').isEnabled(), true);
  await snapshot('14-one-approval');
  await saveServer();
  await wait('#view-servers.active');
  const requests = (await calls()).slice(offset);
  const approvals = requests.filter((c) => c.path === '/auth/step-up' && c.data.password === 'synthetic-admin');
  assert.equal(approvals.length, 1);
  const saves = requests.filter((c) => c.path === '/servers' && c.data);
  assert.equal(saves.length, 1);
  assert.equal(saves[0].approvedSave, true);
  assert.deepEqual(requests.find((c) => c.path === '/host-keys/trust').data.approve_save, saves[0].data);
  assert.equal(saves[0].data.inline_password, 'one-ssh-entry');
  assert(!saves[0].data.inline_passphrase);
  assert.equal(await $('#server-password').inputValue(), '');
  assert(!await $('#view-server-edit').isVisible());
  console.log('PASS inline first-contact trust, local wrong-password retry and a single valid approval through save');
}

async function uploadBatch() {
  await click('#btn-lock-console');
  await wait('#gate-password-input');
  await login();
  await click('[data-action=srv-select][data-id=ops]');
  await click('[data-action=srv-open-files][data-id=ops]');
  await wait('#view-files.active');
  const files = (names) => $('#files-upload-input').setInputFiles(names.map((name) => ({
    name, mimeType: 'text/plain', buffer: Buffer.from('fixture:' + name),
  })));
  const offset = (await calls()).length;
  await files(['cancel.txt', 'skip.txt']);
  await wait('#stepup-password');
  await click('#stepup-modal [data-action=stepup-cancel]');
  await page.waitForFunction(() => !document.querySelector('#files-upload-input').files.length);
  assert.deepEqual(uploads.map((u) => u.target), ['ops:/exports/cancel.txt']);
  assert(!uploads[0].token);
  assert.equal((await calls()).slice(offset).filter((c) => c.path === '/auth/step-up').length, 0);
  const batch = ['文档.md', 'second.txt', 'third.txt'];
  await files(batch);
  await wait('#stepup-password');
  assert.match(await $('#stepup-action-desc').textContent(), /上传文件.*文档.md/);
  assert.match(await $('#stepup-hint').textContent(), /本次登录/);
  if (shots) await page.waitForFunction(() => !document.querySelector('#toast-stack .toast'));
  await snapshot('15-first-upload');
  await authorize();
  await page.waitForFunction(() => !document.querySelector('#files-upload-input').files.length);
  await page.evaluate(() => { window.visibility(true); window.visibility(false); });
  await page.waitForFunction(() => !document.body.inert);
  await files(['fourth.txt']);
  await page.waitForFunction(() => !document.querySelector('#files-upload-input').files.length);
  const successful = uploads.filter((u) => u.token);
  assert.deepEqual(successful.map((u) => u.target), [...batch, 'fourth.txt'].map((n) => 'ops:/exports/' + n));
  assert.equal(new Set(successful.map((u) => u.token)).size, 4);
  const steps = (await calls()).slice(offset).filter((c) => c.path === '/auth/step-up').map((c) => c.data);
  assert.deepEqual(steps.map((s) => s.method), ['password', 'session', 'session', 'session']);
  assert.deepEqual(steps.map((s) => s.target), successful.map((u) => u.target));
  assert(!await $('#stepup-modal').isVisible());
  assert(!await page.evaluate(() => JSON.stringify([localStorage, sessionStorage, document.body.textContent]).includes('page-proof-')));
  await testMode('delayed-proof');
  await files(['late.txt', 'must-skip.txt']);
  await page.waitForFunction(() => !!window.finishGrant);
  await page.evaluate(() => window.eventFrame({ kind: 'session_locked', reason: 'screen_locked' }));
  await wait('#gate-password-input');
  await login();
  await testMode('normal');
  await page.evaluate(() => window.finishGrant());
  await page.waitForFunction(async () => !(await import('/assets/js/api.js')).hasSessionProof());
  assert(!uploads.some((u) => u.target.endsWith('must-skip.txt') || (u.target.endsWith('late.txt') && u.token)));
  console.log('PASS cancellation stops the batch, 4 uploads use one password and 4 distinct grants, lock discards delayed proof');
}

async function lateResults() {
  await testMode('delay-save');
  await click('[data-action=srv-select][data-id=ops]');
  await click('.srv-meta-group [data-action=srv-new-job][data-id=ops]');
  await page.evaluate(() => {
    const f = document.getElementById('job-form');
    for (const [field, value] of Object.entries({ name: 'Test job', ssh_username: 'reader',
      local_dir: '/tmp/test', remote_path: '/exports', password_ref: 'vault:fixture' })) f[field].value = value;
    f.requestSubmit();
  });
  await page.waitForFunction(() => !!window.finishSave);
  await click('[data-action=open-servers]');
  await page.evaluate(() => window.finishSave());
  await page.waitForFunction(() => !document.querySelector('#view-job-edit .is-loading'));
  assert(await $('#view-servers.active').isVisible());
  await testMode('normal');
  await page.evaluate(async () => {
    const files = await import('/assets/js/views/files.js');
    window.imageRequest = files.openImagePreview('/exports/preview.png');
  });
  await page.waitForFunction(() => !!window.finishImage);
  await page.evaluate(() => window.eventFrame({ kind: 'session_locked', reason: 'screen_locked' }));
  await wait('#gate-password-input');
  await login();
  await page.evaluate(async () => { window.finishImage(); await window.imageRequest; });
  assert.equal(await $('#fi-img').getAttribute('src'), null);
  assert.equal(await $('#fi-meta').textContent(), '');
  assert(!await $('#file-image-modal').isVisible());
  assert(await $('#view-servers.active').isVisible());
  console.log('PASS old job save stays on the selected section, late image does not reappear after relogin');
}

async function detailPagination() {
  const start = (await calls()).length;
  const rows = page.locator('#job-detail-stage .detail-table-card tbody tr');
  const rowIds = (action) => rows.locator(`[data-action="${action}"]`)
    .evaluateAll((buttons) => buttons.map((button) => Number(button.dataset.tid)));
  const assertRows = async (count, first, action = 'toggle-pin-backup') => {
    assert.equal(await rows.count(), count);
    assert.deepEqual(await rowIds(action), Array.from({ length: count }, (_, i) => first + i));
  };
  const next = '#detail-pager .pg-btn:has-text("下一页")';
  const last = '#detail-pager .pg-btn:has-text("末页")';
  const size = (count) => click(`#detail-pager .pg-size-btn[data-size="${count}"]`);
  await click('[data-action=set-detail-tab][data-tab=backups]');
  await wait(next);
  await assertRows(100, 1001);
  await click(next);
  await assertRows(100, 1101);
  await click(last);
  await assertRows(35, 1201);
  assert(await $(next).isDisabled());
  await size(20);
  await assertRows(20, 1201);
  await click(next);
  await assertRows(15, 1221);
  await size(50);
  await assertRows(35, 1201);
  await click('#detail-pager .pg-btn:has-text("首页")');
  await size(20);
  await assertRows(20, 1001);

  // Search and filters must inspect the entire snapshot, including offscreen rows.
  await fill('#detail-backups-search', 'DAILY-235.TAR');
  await assertRows(1, 1235);
  assert.deepEqual(await rowIds('drill-backup'), [1235]);
  assert.deepEqual(await rowIds('open-decrypt-modal'), [1235]);
  assert.equal(await rows.locator('[data-action=reveal-file]').getAttribute('data-path'), '/fixture/beta/daily-235.tar');
  await fill('#detail-backups-search', '');
  await click(last);
  await click('[data-action=set-detail-backups-filter][data-filter=pinned]');
  assert.deepEqual(await rowIds('toggle-pin-backup'), [1009, 1151, 1235]);
  await click('[data-action=set-detail-backups-tenant][data-tenant=beta]');
  assert.deepEqual(await rowIds('toggle-pin-backup'), [1151, 1235]);
  await click('[data-action=set-detail-backups-filter][data-filter=all]');
  await click('[data-action=set-detail-backups-tenant][data-tenant=all]');
  await size(100);
  await assertRows(100, 1001);

  await click('[data-action=set-detail-tab][data-tab=trash]');
  await wait('#job-detail-stage [data-action=restore-trash-item]');
  await assertRows(100, 2001, 'restore-trash-item');
  await click(next);
  await assertRows(1, 2101, 'restore-trash-item');
  assert.match(await rows.first().textContent(), /deleted-101\.tar/);
  const requests = (await calls()).slice(start).filter((c) => c.path.startsWith('/jobs/daily/'));
  assert.deepEqual(requests.map((c) => c.method + ' ' + c.path).sort(),
    ['GET /jobs/daily/backups', 'GET /jobs/daily/drills', 'GET /jobs/daily/trash']);

  // A response arriving after leaving the detail view must not refill its caches.
  await page.evaluate(() => { window.delayTrash = true; });
  await click('[data-action=refresh-job-trash][data-id=daily]');
  await page.waitForFunction(() => typeof window.finishTrash === 'function');
  await click('.n-item[data-view=servers]');
  await page.evaluate(() => {
    window.delayTrash = false;
    window.finishTrash();
    return new Promise((resolve) => requestAnimationFrame(resolve));
  });
  assert.equal(await page.locator('#job-detail-stage tbody tr, #detail-pager').count(), 0);
  assert.deepEqual(await page.evaluate(async () => {
    const { state } = await import('/assets/js/store.js');
    return [state.jobBackups, state.jobDrills, state.jobTrash].map((cache) => Object.hasOwn(cache, 'daily'));
  }), [false, false, false]);
  console.log('PASS local pagination, offscreen search, filters, exact backup/trash actions and release on exit');
}

async function privacy() {
  // Keep the clipboard entirely in this page, including the intentional SSH copy.
  await page.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', { value: {
      writeText: async (text) => { window.fixtureCopy = text; },
    } });
  });
  await testMode('privacy');
  await click('#btn-lock-console');
  await wait('#gate-password-input');
  await login();
  await click('[data-action=srv-select][data-id=ops]');
  await click('[data-action=srv-set-tab][data-tab=monitor]');
  await wait('.srv-kpi-grid .m-val');
  const sensitive = /archive\.example|gateway\.example|reader-a1|relay-b2|192\.0\.2\.8\d|2001:db8:13::42|4922\d|synthetic-sensitive/;
  const redacted = async (selector) => {
    const output = await $(selector).evaluate((el) => [
      el.textContent,
      ...Array.from(el.querySelectorAll('[title],[data-copy],[aria-label]'), (item) =>
        [item.title, item.dataset.copy, item.getAttribute('aria-label')].join(' ')),
    ].join('\n'));
    assert.doesNotMatch(output, sensitive, selector + ' exposes connection details');
  };
  const address = $('.srv-hero-head-row .private-text');
  await wait('.srv-hero-head-row .private-text');
  await redacted('#view-servers');
  const labels = await page.locator('[data-action=srv-select][data-id^=numeric-] .srv-item-name').allTextContents();
  assert.equal(new Set(labels.map((s) => s.trim()).filter(Boolean)).size, 2, 'distinct labels for IP-named servers');
  await snapshot('16-privacy');
  await address.click();
  // The compact hero exposes the address and notes. Jump credentials are
  // independently protected in the editor and included in explicit SSH copies.
  const notes = page.locator('.srv-hero-head-row .private-text').last();
  await notes.click();
  assert.equal(await address.getAttribute('aria-pressed'), 'false');
  assert.equal(await notes.getAttribute('aria-pressed'), 'true');
  assert.match(await notes.textContent(), /每日归档/);
  await notes.click();
  for (const reason of ['toggle', 'blur', 'hidden', 'section']) {
    assert.equal(await address.getAttribute('aria-pressed'), 'false');
    await address.click();
    assert.equal(await address.getAttribute('aria-pressed'), 'true');
    assert.match(await address.textContent(), /reader-a1@archive\.example:49221/);
    if (reason === 'toggle') await address.click();
    if (reason === 'blur') await page.evaluate(() => dispatchEvent(new Event('blur')));
    if (reason === 'hidden') {
      await page.evaluate(() => window.visibility(true));
      assert.equal(await address.getAttribute('aria-pressed'), 'false');
      await page.evaluate(() => window.visibility(false));
      await page.waitForFunction(() => !document.body.inert);
    }
    if (reason === 'section') {
      await click('.n-item[data-view=security]');
      await redacted('#view-servers');
      await click('.n-item[data-view=servers]');
    }
    await redacted('#view-servers');
  }
  await click('[data-pop=srv-conn-menu]');
  await click('[data-action=srv-copy-ssh]');
  assert.equal(await page.evaluate(() => window.fixtureCopy),
    'ssh -J relay-b2@gateway.example:49222 -p 49221 reader-a1@archive.example');

  await click('[data-action=open-server-modal][data-id=ops]');
  await page.waitForFunction(() => document.activeElement.id === 'server-host');
  const checkField = async (selector, value) => {
    const field = $(selector);
    const toggle = $(selector + ' + button.private-toggle');
    const revealed = () => field.evaluate((input) => input.classList.contains('is-revealed'));
    assert.equal(await field.inputValue(), value);
    assert.equal(await field.evaluate((input) => getComputedStyle(input).getPropertyValue('-webkit-text-security')), 'disc');
    await toggle.click();
    assert(await revealed());
    await page.evaluate(() => dispatchEvent(new Event('blur')));
    assert(!await revealed());
    assert.equal(await field.inputValue(), value);
  };
  await checkField('#server-host', 'archive.example');
  assert.equal(await $('#server-port').inputValue(), '49221');
  assert.equal(await $('#server-port').evaluate((input) => getComputedStyle(input).getPropertyValue('-webkit-text-security')), 'none');
  await checkField('#server-jump-host', 'gateway.example');
  await checkField('#server-jump-user', 'relay-b2');
  assert.equal(await $('#server-jump-port').inputValue(), '49222');
  assert.equal(await $('#server-jump-port').evaluate((input) => getComputedStyle(input).getPropertyValue('-webkit-text-security')), 'none');
  await checkField('#server-user', 'reader-a1');
  await redacted('#server-form');
  await click('#srv-ssh-guide-fold > summary');
  await click('#srv-ssh-guide [data-os=macos]');
  await click('#srv-ssh-guide [data-label="已复制生成密钥命令"]');
  assert.equal(await page.evaluate(() => window.fixtureCopy),
    'ssh-keygen -t ed25519 -C "mavltbackup-ops" -f /fixture/SENSITIVE-key');
  await click('#srv-ssh-guide [data-label="已复制部署公钥命令"]');
  assert.equal(await page.evaluate(() => window.fixtureCopy),
    'ssh-copy-id -p 49221 -i /fixture/SENSITIVE-key.pub reader-a1@archive.example');
  await click('#srv-ssh-guide [data-label="已复制通用上传命令"]');
  assert.match(await page.evaluate(() => window.fixtureCopy),
    /^cat \/fixture\/SENSITIVE-key\.pub \| ssh -p 49221 reader-a1@archive\.example /);
  await redacted('#srv-ssh-guide');
  assert.doesNotMatch(await $('#srv-ssh-guide').innerHTML(), /SENSITIVE-key/);
  await click('#srv-ssh-guide [data-os=windows]');
  await redacted('#srv-ssh-guide');
  assert.doesNotMatch(await $('#srv-ssh-guide').innerHTML(), /SENSITIVE-key/);
  await click('#srv-ssh-guide [data-label="已复制部署公钥命令"]');
  assert.match(await page.evaluate(() => window.fixtureCopy),
    /^Get-Content "\\fixture\\SENSITIVE-key\.pub" \| ssh -p 49221 reader-a1@archive\.example /);
  const draft = await $('#server-form').evaluate((form) => Object.fromEntries(new FormData(form)));
  assert.deepEqual([draft.ssh_host, draft.ssh_port, draft.jump_host, draft.jump_port, draft.ssh_username],
    ['archive.example', '49221', 'gateway.example', '49222', 'reader-a1']);
  await click('#tb-back-btn');

  await click('[data-action=srv-set-tab][data-tab=logs]');
  await wait('.sl-line');
  assert.match(await $('#srv-log-body').textContent(), /connected/);
  await redacted('#view-servers');
  await click('[data-action=srv-log-copy]');
  const copied = await page.evaluate(() => window.fixtureCopy);
  assert.match(copied, /connected.*\[12:34:56\]/);
  assert.doesNotMatch(copied, sensitive);
  await click('[data-action=srv-set-tab][data-tab=diag]');
  await click('[data-action=srv-diagnose][data-diag=socket_summary]');
  await wait('.srv-diag-pre');
  assert.match(await $('.srv-diag-pre').textContent(), /connected/);
  await redacted('#view-servers');
  await click('[data-action=srv-open-files][data-id=ops]');
  await wait('#view-files.active');
  await redacted('#view-files');
  await page.evaluate(async () => (await import('/assets/js/views/files.js')).openTailViewer('/exports/private.log'));
  assert.match(await $('#ft-output').textContent(), /connected/);
  await redacted('#file-tail-modal');
  await click('[data-action=ft-close]');
  await click('.n-item[data-view=logs]');
  await page.evaluate(() => window.eventFrame({ kind: 'fixture', level: 'info', message: window.privateLine }));
  await wait('#live-log-box .tl-msg');
  assert.match(await $('#live-log-box').textContent(), /connected/);
  await redacted('#live-log-box');
  await page.evaluate(() => { window.fixtureCopy = ''; });
  await click('[data-action=copy-all-logs]');
  const liveCopy = await page.evaluate(() => window.fixtureCopy);
  assert.match(liveCopy, /connected/);
  assert.doesNotMatch(liveCopy, sensitive);

  await click('.n-item[data-view=security]');
  await click('[data-action=set-security-tab][data-tab=creds]');
  await wait('#hostkeys-tbody .private-text');
  await click('#secrets-meta [data-action=copy-private]');
  assert.equal(await page.evaluate(() => window.fixtureCopy), '/home/reader-a1/vault');
  await redacted('#view-security');
  await click('[data-action=set-security-tab][data-tab=audit]');
  assert.match(await $('#sec-audit-tbody').textContent(), /connected/);
  await click('[data-action=set-security-tab][data-tab=creds]');
  assert.equal(await page.locator('#hostkeys-tbody [data-host], #hostkeys-tbody [data-port]').count(), 0);
  const secondKey = '#hostkeys-tbody tr:nth-child(2)';
  const fp = await $(secondKey + ' .fp-code').textContent();
  assert.match(fp, /^SHA256:/);
  await click(secondKey + ' .private-text');
  assert.match(await $(secondKey).textContent(), /192\.0\.2\.81:49223/);
  await click(secondKey + ' .private-text');
  await click(secondKey + ' [data-action=remove-host-key]');
  await redacted('#confirm-modal');
  assert((await $('#confirm-desc').textContent()).includes(fp));
  await click('#confirm-ok-btn');
  await page.waitForFunction(() => document.querySelectorAll('#hostkeys-tbody tr').length === 2);
  assert((await calls()).some((c) => c.method === 'DELETE' && c.path === '/host-keys/192.0.2.81/49223'));
  await fill('#trust-host-form [name=host]', '192.0.2.89');
  await fill('#trust-host-form [name=port]', '49229');
  await click('#probe-submit-btn');
  await wait('#hostkey-probe-confirm .private-text');
  assert.match(await $('#hostkey-probe-confirm').textContent(), /SHA256:/);
  await redacted('#view-security');
  await click('[data-action=confirm-trust-host-key]');
  await wait('#stepup-password');
  await redacted('#stepup-modal');
  assert((await calls()).some((c) => c.path === '/host-keys/trust' && c.data.host === '192.0.2.89' && c.data.port === 49229));
  await click('#stepup-modal [data-action=stepup-cancel]');
  await click('[data-action=cancel-trust-host-key]');
  await click('.n-item[data-view=jobs]');
  await wait('.job-card .private-text');
  await redacted('#view-jobs');
  await click('.job-card .private-text');
  assert(await $('#view-jobs').isVisible(), 'revealing an address must not open the row');
  assert.match(await $('.job-card .private-text').textContent(), /reader-a1@archive\.example:49225/);
  await click('.job-card .private-text');
  await click('#btn-layout-toggle');
  await redacted('#view-jobs');
  await click('#btn-layout-toggle');
  await click('.job-card .btn-open');
  await wait('#view-job-detail.active');
  await redacted('#view-job-detail');
  await click('[data-action=job-copy-address]');
  assert.equal(await page.evaluate(() => window.fixtureCopy), 'reader-a1@archive.example');
  await click('[data-action=open-cmd]');
  await redacted('#cmd-list');
  await page.keyboard.press('Escape');
  await detailPagination();
  await click('[data-action=srv-set-tab][data-tab=monitor]');
  await testMode('normal');
  console.log('PASS private endpoints and fields, original SSH copy, redacted logs, diagnostics, audit and fingerprint review');
}

async function notifications() {
  const desktop = '[data-action=test-desktop-notify]';
  const browserTest = '[data-action=test-browser-notify]';
  const systemSwitch = '#opt-desktop-notify';
  const browserSwitch = '#opt-browser-notify';
  const deskResult = $('#desktop-notify-result');
  const browserResult = $('#browser-notify-result');
  const statusReads = async () => (await calls()).filter((c) => c.path === '/settings/desktop-notify-status');
  const permission = $('#desktop-notify-permission');
  const settingsPosts = async () => (await calls()).filter((c) =>
    c.method === 'POST' && c.path.startsWith('/settings/')).map((c) => c.path);
  const sent = () => page.evaluate(() => window.notify.sent);
  // Checkbox clicks toggle immediately. Read the committed state only after the
  // response body has been processed and the whole panel is interactive again.
  const apply = async (control) => {
    await click(control);
    await wait(control + ':enabled');
  };
  assert.equal((await statusReads()).length, 0);
  await click('.n-item[data-view=alerts]');
  await click('[data-action=set-alerts-tab][data-tab=channels]');
  await page.waitForFunction(() => document.querySelector('#desktop-notify-permission').textContent === '系统尚未授权');
  await page.evaluate(() => window.tick(window.pollIntervalMs));
  const reads = await statusReads();
  assert.equal(reads.length, 1);
  assert(reads[0].background && reads[0].method === 'GET');
  assert.deepEqual(await settingsPosts(), []);
  assert.equal(await page.evaluate(() => window.notify.prompts), 0);

  await click('.n-item[data-view=servers]');
  await testMode('notify-status-wait');
  await click('.n-item[data-view=alerts]');
  await click('[data-action=set-alerts-tab][data-tab=channels]');
  assert.equal((await statusReads()).length, 2);
  assert(await $(systemSwitch).isEnabled());
  await testMode('notify-denied');
  await apply(systemSwitch);
  await page.evaluate(() => window.finishStatus());
  assert.equal(await permission.textContent(), '系统通知被阻止');
  assert(!await $(systemSwitch).isChecked());
  assert.equal(await deskResult.textContent(), '请在系统设置中允许 MarkBackup 通知。');
  assert.deepEqual(await settingsPosts(), ['/settings/authorize-desktop-notify']);
  await apply(desktop);
  assert.equal(await deskResult.getAttribute('data-tone'), 'err');
  assert(!await $('#stepup-modal').isVisible());
  await testMode('notify-save-error');
  await apply(systemSwitch);
  assert(!await $(systemSwitch).isChecked());
  assert.match(await deskResult.textContent(), /无法保存/);
  await testMode('notify-wait');
  await click(systemSwitch);
  assert(await $(desktop).isDisabled());
  await page.evaluate(() => {
    document.querySelector('#opt-desktop-notify').click();
    window.tick(window.pollIntervalMs);
  });
  assert(await $(systemSwitch).isChecked());
  await page.evaluate(() => window.allowDesktop());
  await wait('#opt-desktop-notify:enabled');
  assert.deepEqual((await settingsPosts()).slice(-2), ['/settings/authorize-desktop-notify', '/settings/notifications']);
  assert(await $(systemSwitch).isChecked());
  for (const [mode, message] of [
    ['notify-quiet', '系统已接受请求，但未开启横幅。'],
    ['notify-accepted', '系统已接受通知请求，尚未确认显示。'],
    ['normal', '已在 macOS 通知中心确认这条测试通知。'],
  ]) {
    await testMode(mode);
    await apply(desktop);
    assert.equal(await deskResult.textContent(), message);
    const label = { 'notify-quiet': '静默通知', 'notify-accepted': '系统已受理', normal: '系统已授权' }[mode];
    assert.equal(await permission.textContent(), label);
  }
  assert.equal((await statusReads()).length, 2);
  assert.deepEqual(await sent(), []);
  assert.equal(await page.evaluate(() => window.notify.prompts), 0);

  const beforeBrowser = await settingsPosts();
  await apply(browserTest);
  assert.match(await browserResult.textContent(), /尚未获得/);
  assert(!await $(browserSwitch).isChecked());
  await page.evaluate(() => { window.notify.permission = 'denied'; });
  await apply(browserSwitch);
  assert.match(await browserResult.textContent(), /已阻止/);
  assert(!await $(browserSwitch).isChecked());
  assert.equal(await page.evaluate(() => window.notify.prompts), 1);
  assert.deepEqual(await sent(), []);
  await page.evaluate(() => Object.assign(window.notify, { permission: 'default', decision: 'granted', event: 'error' }));
  await apply(browserTest);
  assert.equal(await browserResult.getAttribute('data-tone'), 'err');
  assert(!await $(browserSwitch).isChecked());
  await page.evaluate(() => { window.notify.event = 'show'; });
  await apply(browserSwitch);
  await apply(browserTest);
  assert.equal(await browserResult.getAttribute('data-tone'), 'ok');
  assert.equal((await sent()).length, 2);
  assert.deepEqual(await settingsPosts(), beforeBrowser);
  await apply(desktop);
  assert.equal((await sent()).length, 2, 'testing the system must not also test an enabled browser');
  if (shots) await page.waitForFunction(() => !document.querySelector('#toast-stack .toast'));
  await snapshot('17-notifications');
  await apply('#opt-desktop-success');
  assert.equal((await settingsPosts()).at(-1), '/settings/notifications');
  assert.deepEqual((await calls()).filter((c) => c.path === '/settings/notifications' && c.data).at(-1).data,
    { desktop_notify_on_success: false });

  const offset = (await calls()).length;
  await page.evaluate(() => {
    window.visibility(true);
    window.finishEvent = (status) => window.eventFrame({
      kind: 'run_finished', job_id: 'daily', summary: {
        status, job_name: window.privateLine, error_message: window.privateLine, run_id: 'fixture-run',
        files_failed: 2, files_downloaded: 1,
      },
    });
    window.finishEvent('success');
    window.finishEvent('failed');
  });
  await page.waitForFunction(() => window.notify.sent.length >= 3);
  const completion = (await sent()).at(-1);
  assert.match(completion.body, /失败 2 份/);
  assert.doesNotMatch(JSON.stringify(completion), /archive\.example|192\.0\.2|synthetic-sensitive/);
  assert.equal((await calls()).length, offset, 'background alerts must not refresh business data');
  await page.evaluate(async () => {
    window.notify.permission = 'denied';
    window.finishEvent('failed');
    await new Promise(requestAnimationFrame);
    window.visibility(false);
  });
  await page.waitForFunction(() => !document.body.inert);
  assert.equal((await sent()).length, 3);

  await page.evaluate(() => { window.notify.permission = 'granted'; });
  await apply(browserSwitch);
  await apply(systemSwitch);
  assert.equal((await settingsPosts()).at(-1), '/settings/notifications');
  const beforeLock = (await settingsPosts()).length;
  await testMode('notify-wait');
  await click(systemSwitch);
  await click('#btn-lock-console');
  await wait('#gate-password-input');
  await page.evaluate(() => window.allowDesktop());
  assert.equal((await settingsPosts()).length, beforeLock + 1, 'late authorization must not save after locking');
  assert.equal(await deskResult.textContent(), '');
  assert.equal(await permission.textContent(), '');
  await login();
  await click('.n-item[data-view=alerts]');
  await click('[data-action=set-alerts-tab][data-tab=channels]');
  await testMode('browser-wait');
  await page.evaluate(() => { window.notify.permission = 'default'; });
  await click(browserTest);
  assert(await $(browserTest).isDisabled());
  await click('#btn-lock-console');
  await wait('#gate-password-input');
  await page.evaluate(() => window.allowBrowser());
  assert.equal((await sent()).length, 3);
  assert.equal(await browserResult.textContent(), '');
  await testMode('normal');
  await login();
  console.log('PASS independent system and browser tests, permission, rollback, quiet delivery, redaction and lock');
}

async function relock() {
  await open();
  await fill('#server-host', 'draft.example');
  await testMode('delay-ping');
  await page.evaluate(() => { window.visibility(true); window.visibility(false); });
  await page.evaluate(() => window.eventFrame({ kind: 'session_locked', reason: 'screen_locked' }));
  await wait('#gate-password-input');
  await page.evaluate(() => window.finishPing());
  assert.equal(await $('#server-host').inputValue(), '');
  assert(!await $('#app-frame').isVisible());
  await testMode('normal');
  const restoreStart = (await calls()).length;
  await fill('#gate-password-input', 'synthetic-admin');
  await click('#gate-login-submit');
  await wait('#view-servers.active');
  await page.waitForFunction(() => window.intervals().includes(window.pollIntervalMs));
  assert.equal(await page.evaluate(() => window.intervals().filter((ms) => ms === window.pollIntervalMs).length), 1);
  const restored = (await calls()).slice(restoreStart);
  assert.equal(restored.filter((c) => c.path === '/servers').length, 1);
  assert.equal(restored.filter((c) => c.path === '/jobs').length, 0);
  await click('.n-item[data-view=jobs]');
  assert.equal((await calls()).slice(restoreStart).filter((c) => c.path === '/jobs' && c.method === 'GET').length, 1);
  await click('.n-item[data-view=servers]');
  await testMode('revoked');
  await page.evaluate(() => { window.visibility(true); window.visibility(false); });
  await wait('#gate-password-input');
  assert(!await $('#app-frame').isVisible());
  await testMode('normal');
  await login();
  const beforeOpen = (await calls()).length;
  await click('[data-action=open-files]');
  await page.waitForFunction((start) => window.calls.slice(start).some((c) => c.path === '/files/list'), beforeOpen);
  await page.evaluate(() => window.eventFrame({ kind: 'session_locked', reason: 'screen_locked' }));
  await wait('#gate-password-input');
  const offset = (await calls()).length;
  await fill('#gate-password-input', 'synthetic-admin');
  await click('#gate-login-submit');
  await wait('#view-files.active [data-action=open-files]');
  await page.waitForFunction(() => window.intervals().includes(window.pollIntervalMs));
  // Restoring the local transfer queue must not reconnect any remote SFTP session.
  const fileReads = (await calls()).slice(offset).filter((c) => c.path.startsWith('/files/'));
  assert.deepEqual(fileReads.map(({ path, method, background }) => ({ path, method, background })),
    [{ path: '/files/uploads', method: 'GET', background: true }]);
  await click('#view-files.active [data-action=open-files]');
  assert((await calls()).slice(offset).some((c) => c.path === '/files/list'));
  await page.evaluate(() => {
    const now = Date.now;
    Date.now = () => now() + 301000;
    window.visibility(true);
    window.visibility(false);
  });
  await wait('#gate-password-input');
  await page.evaluate(() => { window.meta.native_lock_monitor = false; });
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })));
  await wait('#gate-password-input');
  await login();
  await page.evaluate(() => window.visibility(true));
  await wait('#gate-password-input');
  assert(!await $('#app-frame').isVisible());
  console.log('PASS lock wins over late resume, relogin restores section only, explicit file reconnect, idle and fallback lock');
}

try {
  await gate();
  await direct();
  await jumpCopy();
  await narrow();
  await background();
  await lockDraft();
  await sessionContinuity();
  await firstContact();
  await uploadBatch();
  await lateResults();
  await privacy();
  await notifications();
  await relock();
  const requests = await calls();
  assert(!requests.some((c) => c.path.startsWith('/auth/biometric')));
  assert(requests.filter((c) => c.path === '/auth/challenge').every((c) => c.data.purpose === 'login'));
  const approvals = requests.filter((c) => c.path === '/auth/step-up');
  assert(approvals.length && approvals.every(({ data }) => data.method === 'password'
    ? data.password && data.remember_session && !data.session_proof
    : data.method === 'session' && data.session_proof && !('password' in data)));
  assert(!requests.some((c) => c.path !== '/auth/step-up' && c.data?.session_proof));
  assert.deepEqual(errors, []);
} catch (error) {
  console.error((await calls()).slice(-8).map((c) => c.path));
  console.error(await $('#srv-draft-status').textContent(), await $('#toast-stack').textContent());
  await snapshot('failure');
  throw error;
} finally {
  await browser.close();
}
