/**
 * Zero-dependency Node.js unit & static-contract tests for MarkBackup Web Console assets.
 * Run with: `node --test tests/frontend_unit.mjs`
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import { esc } from '../src/web/assets/js/lib/escape.js';
import {
  getJsonPref,
  getPref,
  getPreLoginThemeHint,
  hydratePreferencesFromDb,
  PREF_KEYS,
  removePref,
  setJsonPref,
  setPref,
  wipeSensitivePrefsCache,
} from '../src/web/assets/js/lib/prefs.js';
import { parseSshEndpoint } from '../src/web/assets/js/lib/ssh_endpoint.js';
import {
  breadcrumbSegmentsForOs,
  formatClientDisplayPath,
  isValidClientRemotePath,
  isWindowsOs,
  joinClientRemotePath,
  normalizeClientRemotePath,
  parentClientRemotePath,
  withinClientRoot,
} from '../src/web/assets/js/lib/remote_path.js';
import { TEMPLATE_CATEGORIES, TEMPLATES } from '../src/web/assets/js/data/templates.js';
import { computeLineDiff } from '../src/web/assets/js/lib/diff.js';
import {
  filterManualTopics,
  getManualTopicById,
  MANUAL_TOPICS,
} from '../src/web/assets/js/views/manual.js';
import {
  analyzeCompletionContext,
  applyPipeStages,
  buildCompletionsForContext,
  completeTerminalInput,
  computeGhostSuggestion,
  expandGlobArgs,
  FILE_TERMINAL_CHEATSHEET,
  FILE_TERMINAL_COMMANDS,
  FILE_TERMINAL_RECIPES,
  filterTerminalCommands,
  filterTerminalRecipes,
  findTerminalCommand,
  getCommandPermissionState,
  getInlineCommandHint,
  parseTerminalCommandLine,
  quoteTerminalArg,
  resolveExampleCommand,
  resolveTerminalPath,
  splitCommandChain,
  splitCommandPipeline,
  suggestClosestCommands,
  tokenizeCommandLine,
} from '../src/web/assets/js/lib/file_terminal.js';

const ROOT = path.resolve(import.meta.dirname, '..');
const ASSETS = path.join(ROOT, 'src/web/assets');

test('esc() neutralizes all HTML/attribute injection characters', () => {
  assert.equal(esc('<script>alert("x\'&")</script>'), '&lt;script&gt;alert(&quot;x&#39;&amp;&quot;)&lt;/script&gt;');
  assert.equal(esc(null), '');
  assert.equal(esc(undefined), '');
  assert.equal(esc(42), '42');
});

test('parseSshEndpoint() parses SSH commands and IPv6 while never extracting passwords', () => {
  assert.deepEqual(parseSshEndpoint('ssh -p 2222 -i ~/.ssh/id_ed25519 ops@192.0.2.10'), {
    host: '192.0.2.10',
    port: '2222',
    username: 'ops',
    keyPath: '~/.ssh/id_ed25519',
  });
  assert.deepEqual(parseSshEndpoint('ssh -p 2200 ops@[2001:db8::1]'), {
    host: '2001:db8::1',
    port: '2200',
    username: 'ops',
    keyPath: null,
  });
  assert.deepEqual(parseSshEndpoint('backup@198.51.100.7:2222'), {
    host: '198.51.100.7',
    port: '2222',
    username: 'backup',
    keyPath: null,
  });
  // Security invariant: third token (password) must NEVER be returned
  const withSecret = parseSshEndpoint('192.0.2.10 ops SuperSecretPass!');
  assert.equal(withSecret.host, '192.0.2.10');
  assert.equal(withSecret.username, 'ops');
  assert.equal('password' in withSecret, false);
});

test('computeLineDiff() computes exact additions, deletions, and unchanged context', () => {
  const ops = computeLineDiff(['a', 'b', 'c'], ['a', 'b2', 'c', 'd']);
  assert.deepEqual(
    ops.map((o) => `${o.type}:${o.line}`),
    ['same:a', 'del:b', 'add:b2', 'same:c', 'add:d'],
  );
  // Large fallback path
  const big = computeLineDiff(['x', 'y'], ['x', 'z'], 1);
  assert.equal(big.some((o) => o.type === 'del' && o.line === 'y'), true);
  assert.equal(big.some((o) => o.type === 'add' && o.line === 'z'), true);
});

test('static security & CSP invariants: zero inline onclick/onerror handlers and zero retired biometric IDs', () => {
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');
  assert.equal(/\bon(?:click|change|submit|input|error|load)\s*=/i.test(html), false, 'index.html must never contain inline event handlers');
  for (const retired of ['gate-enroll', 'gate-touchid-btn', 'stepup-touchid-btn', 'sec-biometric-box']) {
    assert.equal(html.includes(`id="${retired}"`), false, `retired biometric ID ${retired} must not appear in index.html`);
  }
});

test('asset manifest consistency: every JS and CSS file under src/web/assets is registered in src/web/assets.rs', () => {
  const assetsRs = fs.readFileSync(path.join(ROOT, 'src/web/assets.rs'), 'utf8');
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');

  function walk(dir, ext) {
    const out = [];
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) out.push(...walk(full, ext));
      else if (ent.name.endsWith(ext)) out.push(full);
    }
    return out;
  }

  for (const cssFile of walk(path.join(ASSETS, 'css'), '.css')) {
    const rel = path.relative(path.join(ASSETS, 'css'), cssFile).replace(/\\/g, '/');
    assert.equal(assetsRs.includes(`"${rel}" => "${rel}"`), true, `CSS file ${rel} missing from src/web/assets.rs`);
    assert.equal(html.includes(`/assets/css/${rel}`), true, `CSS file ${rel} missing <link> in index.html`);
  }
  for (const jsFile of walk(path.join(ASSETS, 'js'), '.js')) {
    const rel = path.relative(path.join(ASSETS, 'js'), jsFile).replace(/\\/g, '/');
    assert.equal(assetsRs.includes(`"${rel}" => "${rel}"`), true, `JS module ${rel} missing from src/web/assets.rs`);
  }
});

test('static security check: zero window.prompt() calls and no unescaped maskedEndpoint / dir_size_human', () => {
  const filesJs = fs.readFileSync(path.join(ASSETS, 'js/views/files.js'), 'utf8');
  const serversJs = fs.readFileSync(path.join(ASSETS, 'js/views/servers.js'), 'utf8');
  assert.equal(filesJs.includes('window.prompt('), false, 'files.js must not use blocking window.prompt()');
  assert.equal(/\$\{maskedEndpoint\(/.test(serversJs), false, 'servers.js must escape maskedEndpoint(...) via esc(...)');
  assert.equal(serversJs.includes('m.ssh_failed_24h'), false, 'Fleet matrix must read m.security_pulse?.ssh_failed_24h');
  assert.equal(serversJs.includes('m.syn_recv_count'), false, 'Fleet matrix must read m.tcp_syn_recv');
});

test('backup views integrity: split modules resolve cross-file helpers and all backup data-actions are wired', () => {
  const readJs = (rel) => fs.readFileSync(path.join(ASSETS, 'js', rel), 'utf8');
  const mainJs = readJs('main.js');
  const jobsJs = readJs('views/jobs.js');
  const detailJs = readJs('views/detail.js');
  const editorJs = readJs('views/editor.js');
  const ledgerJs = readJs('views/ledger.js');
  const overviewJs = readJs('views/overview.js');
  const securityJs = readJs('views/security_view.js');
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');

  // Regressions caught from earlier module split
  assert.match(ledgerJs, /function getFilteredRuns\s*\(/, 'ledger.js must define getFilteredRuns()');
  assert.match(overviewJs, /import\s*\{[^}]*\brenderTopbarProgress\b[^}]*\}\s*from\s*'\.\/alerts_logs\.js'/, 'overview.js must import renderTopbarProgress');
  assert.match(securityJs, /import\s*\{[^}]*\brenderOverviewAlerts\b[^}]*\}\s*from\s*'\.\/overview\.js'/, 'security_view.js must import renderOverviewAlerts');
  assert.equal(/\b(?:keyFound|passFound)\b/.test(editorJs), false, 'editor.js must not reference removed keyFound/passFound variables');

  // Zero inline event handlers in backup view templates
  for (const [name, src] of [['jobs.js', jobsJs], ['detail.js', detailJs], ['editor.js', editorJs]]) {
    assert.equal(/\bon(?:click|change|submit|input|error|load)\s*=/i.test(src), false, `${name} must not contain inline event handlers`);
  }

  // Verify every data-action referenced in backup views is registered in main.js
  const registeredActions = new Set([...mainJs.matchAll(/['"]([a-z0-9-]+)['"]\s*:/g)].map((m) => m[1]));
  const backupHtmlMatch = html.match(/<!-- VIEW 1: BACKUP JOBS -->[\s\S]*?<!-- VIEW 2: OVERVIEW -->/);
  assert.ok(backupHtmlMatch, 'index.html must contain backup views section');
  for (const [label, src] of [
    ['index.html (backup views)', backupHtmlMatch[0]],
    ['jobs.js', jobsJs],
    ['detail.js', detailJs],
    ['editor.js', editorJs],
  ]) {
    for (const m of src.matchAll(/data-action="([a-z0-9-]+)"/g)) {
      assert.equal(registeredActions.has(m[1]), true, `Unregistered data-action="${m[1]}" in ${label}`);
    }
  }
});

test('file_terminal parser: tokenizes quotes/escapes, aliases, ./script, and ! shell passthrough', () => {
  assert.deepEqual(tokenizeCommandLine(`grep "hello world" 'my file.log' dir\\ name`), {
    tokens: ['grep', 'hello world', 'my file.log', 'dir name'],
    error: null,
  });
  assert.ok(tokenizeCommandLine('cat "unclosed').error);

  const pLs = parseTerminalCommandLine('ll /var/log');
  assert.equal(pLs.kind, 'builtin');
  assert.equal(pLs.invoked, 'll');
  assert.equal(pLs.command, 'ls');
  assert.deepEqual(pLs.args, ['/var/log']);

  const pRun = parseTerminalCommandLine('./deploy.sh --dry-run');
  assert.equal(pRun.kind, 'builtin');
  assert.equal(pRun.command, 'run');
  assert.deepEqual(pRun.args, ['deploy.sh', '--dry-run']);

  const pShell = parseTerminalCommandLine('! df -h | head -n 5');
  assert.equal(pShell.kind, 'shell');
  assert.equal(pShell.shellCommand, 'df -h | head -n 5');

  const pUnk = parseTerminalCommandLine('uptime');
  assert.equal(pUnk.kind, 'builtin');
  assert.equal(pUnk.command, 'uptime');

  const pTrueUnk = parseTerminalCommandLine('mycustombin --flag');
  assert.equal(pTrueUnk.kind, 'unknown');
  assert.equal(pTrueUnk.invoked, 'mycustombin');

  // Chained commands & built-in pipelines & globs
  assert.deepEqual(splitCommandChain('cd /var/log && ls -lt; pwd'), [
    { segment: 'cd /var/log', op: null },
    { segment: 'ls -lt', op: '&&' },
    { segment: 'pwd', op: ';' },
  ]);
  assert.deepEqual(splitCommandChain('! cd /var/log && df -h'), [
    { segment: '! cd /var/log && df -h', op: null },
  ]);
  assert.deepEqual(splitCommandPipeline('cat app.log | grep -i error | head -n 5'), [
    'cat app.log',
    'grep -i error',
    'head -n 5',
  ]);
  const piped = applyPipeStages('INFO ok\nERROR disk full\nerror timeout\nWARN slow', ['grep -i error', 'wc -l']);
  assert.equal(piped.error, null);
  assert.equal(piped.text, '2');

  const globbed = expandGlobArgs(['*.log', 'other.txt'], [
    { name: 'app.log' },
    { name: 'err.log' },
    { name: '.hidden.log' },
    { name: 'readme.md' },
  ]);
  assert.deepEqual(globbed, ['app.log', 'err.log', 'other.txt']);
});

test('file_terminal paths & autocomplete: resolves multi-level paths, flags, modes, pipes, and ghost text', () => {
  assert.equal(resolveTerminalPath('/var/www/app', '../logs', '/home/ops', '/etc'), '/var/www/logs');
  assert.equal(resolveTerminalPath('/var/www/app', '~', '/srv/app', '/etc'), '/srv/app');
  assert.equal(resolveTerminalPath('/var/www/app', '-', '/srv/app', '/etc/nginx'), '/etc/nginx');
  assert.equal(resolveTerminalPath('/', '../../../etc//nginx/', '/srv/app', null), '/etc/nginx');

  const entries = [
    { name: 'nginx.conf', is_dir: false },
    { name: 'my folder', is_dir: true },
    { name: 'notes.txt', is_dir: false },
  ];
  assert.equal(completeTerminalInput('chm', entries).replacement, 'chmod ');
  assert.equal(completeTerminalInput('cat ng', entries).replacement, 'cat nginx.conf ');
  assert.equal(completeTerminalInput('cd my', entries).replacement, 'cd "my folder/"');
  const multi = completeTerminalInput('cat n', entries);
  assert.deepEqual(multi.candidates, ['nginx.conf', 'notes.txt']);

  // Multi-level remote path analysis & context-aware completion
  const subCtx = analyzeCompletionContext('cd /var/log/ng', '/srv/app');
  assert.equal(subCtx.kind, 'path');
  assert.equal(subCtx.lookupDir, '/var/log');
  assert.equal(subCtx.dirPart, '/var/log/');
  assert.equal(subCtx.leafPrefix, 'ng');
  assert.equal(subCtx.pathMode, 'dir');
  const subRes = buildCompletionsForContext(subCtx, [
    { name: 'nginx', is_dir: true },
    { name: 'nginx.log', is_dir: false },
  ]);
  assert.equal(subRes.replacement, 'cd /var/log/nginx/');

  // Chained command & pipe & chmod mode completion
  const pipeCtx = analyzeCompletionContext('cat app.log | gr', '/srv');
  assert.equal(pipeCtx.kind, 'pipe_cmd');
  assert.equal(buildCompletionsForContext(pipeCtx, []).replacement, 'cat app.log | grep ');

  const chmodCtx = analyzeCompletionContext('chmod 07', '/srv');
  assert.equal(chmodCtx.kind, 'chmod_mode');
  assert.ok(buildCompletionsForContext(chmodCtx, []).candidates.some((c) => c.value === '0755'));

  const chainCtx = analyzeCompletionContext('cd /etc && chm', '/srv');
  assert.equal(chainCtx.kind, 'command');
  assert.equal(buildCompletionsForContext(chainCtx, []).replacement, 'cd /etc && chmod ');

  // Ghost text prioritizes recent history
  assert.equal(
    computeGhostSuggestion('tail -n', ['ls -la', 'tail -n 200 error.log | grep ERROR'], entries, '/srv'),
    'tail -n 200 error.log | grep ERROR',
  );
});

test('file_terminal help catalog: filters Chinese/English keywords, recipes, flags, permissions, and examples', () => {
  assert.ok(FILE_TERMINAL_COMMANDS.length >= 45, `expected >= 45 first-class commands, got ${FILE_TERMINAL_COMMANDS.length}`);
  assert.ok(FILE_TERMINAL_RECIPES.length >= 8, `expected >= 8 ops recipes, got ${FILE_TERMINAL_RECIPES.length}`);
  assert.ok(FILE_TERMINAL_CHEATSHEET.syntax.length >= 4 && FILE_TERMINAL_CHEATSHEET.shortcuts.length >= 6);

  // Every newly separated/added first-class command must resolve cleanly
  for (const name of ['jps', 'bigfiles', 'recent', 'services', 'ssl', 'audit', 'crontab', 'last', 'ufw', 'nc', 'backups', 'props', 'refresh']) {
    assert.equal(findTerminalCommand(name)?.name, name, `command ${name} should be a first-class help entry`);
  }

  assert.ok(filterTerminalCommands('all', '权限').some((c) => c.name === 'chmod'));
  assert.ok(filterTerminalCommands('all', '证书').some((c) => c.name === 'ssl'));
  assert.ok(filterTerminalCommands('all', 'java').some((c) => c.name === 'jps'));
  assert.ok(filterTerminalCommands('transfer', '压缩').some((c) => c.name === 'tar'));
  assert.ok(filterTerminalRecipes('磁盘').some((r) => r.id === 'disk-full'));
  assert.ok(filterTerminalRecipes('java').some((r) => r.id === 'java-deploy'));
  assert.equal(getInlineCommandHint('chmod 0755')?.def?.name, 'chmod');
  assert.equal(resolveExampleCommand('chmod 0755 {{target}}', { targetName: 'my script.sh' }), 'chmod 0755 "my script.sh"');
  assert.ok(suggestClosestCommands('zip').some((c) => c.name === 'tar'));
  assert.ok(suggestClosestCommands('java').some((c) => c.name === 'jps'));

  const roSrv = { capabilities: { allow_diagnostics: false, allow_file_write: false, allow_file_delete: false, allow_remote_exec: false } };
  const lsCmd = FILE_TERMINAL_COMMANDS.find((c) => c.name === 'ls');
  const rmCmd = FILE_TERMINAL_COMMANDS.find((c) => c.name === 'rm');
  const shCmd = FILE_TERMINAL_COMMANDS.find((c) => c.name === '!');
  assert.equal(getCommandPermissionState(lsCmd, roSrv, {}).allowed, true);
  assert.equal(getCommandPermissionState(rmCmd, roSrv, { allow_remote_delete: false }).allowed, false);
  assert.equal(getCommandPermissionState(shCmd, roSrv, { allow_remote_exec: true, allow_inline_scripts: true }).allowed, false);

  const rwSrv = { capabilities: { allow_diagnostics: true, allow_file_write: true, allow_file_delete: true, allow_remote_exec: true } };
  assert.equal(getCommandPermissionState(rmCmd, rwSrv, { allow_remote_delete: true }).allowed, true);
  assert.equal(getCommandPermissionState(shCmd, rwSrv, { allow_remote_exec: true, allow_inline_scripts: true }).allowed, true);
});

test('file terminal & command help static contract: zero inline handlers and every data-action registered', () => {
  const mainJs = fs.readFileSync(path.join(ASSETS, 'js/main.js'), 'utf8');
  const filesJs = fs.readFileSync(path.join(ASSETS, 'js/views/files.js'), 'utf8');
  const termJs = fs.readFileSync(path.join(ASSETS, 'js/views/files_terminal.js'), 'utf8');
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');

  assert.equal(/\bon(?:click|change|submit|input|error|load)\s*=/i.test(termJs), false, 'files_terminal.js must not contain inline event handlers');
  assert.equal(termJs.includes('window.prompt('), false, 'files_terminal.js must not use blocking window.prompt()');

  const registeredActions = new Set([...mainJs.matchAll(/['"]([a-z0-9-]+)['"]\s*:/g)].map((m) => m[1]));
  const filesViewMatch = html.match(/<section id="view-files"[\s\S]*?<\/section>/);
  const helpModalMatch = html.match(/<div id="file-cmd-help-modal"[\s\S]*?<\/div>\s*\n\s*<!-- LARGE LOG TAIL/);
  assert.ok(filesViewMatch, 'index.html must contain #view-files');
  assert.ok(helpModalMatch, 'index.html must contain #file-cmd-help-modal');

  for (const [label, src] of [
    ['index.html (#view-files)', filesViewMatch[0]],
    ['index.html (#file-cmd-help-modal)', helpModalMatch[0]],
    ['files.js', filesJs],
    ['files_terminal.js', termJs],
  ]) {
    for (const m of src.matchAll(/data-action="([a-z0-9-]+)"/g)) {
      assert.equal(registeredActions.has(m[1]), true, `Unregistered data-action="${m[1]}" in ${label}`);
    }
  }

  // Configurable upload limit, autostart, unified step-up, rm-wildcard override, and background upload contracts
  assert.equal(filesJs.includes('64 * 1024 * 1024'), false, 'files.js must not hardcode a 64 MB upload ceiling');
  assert.equal(filesJs.includes('state.generalSettings?.max_upload_mb'), true, 'files.js must read configurable max_upload_mb');
  assert.equal(html.includes('id="opt-max-upload-mb"'), true, 'index.html must expose configurable #opt-max-upload-mb input');
  assert.equal(html.includes('id="opt-autostart-enabled"'), true, 'index.html must expose #opt-autostart-enabled switch');
  assert.equal(html.includes('id="opt-su-file-upload"'), true, 'index.html must expose unified step-up controls');
  assert.equal(html.includes('id="opt-block-rm-wildcard"'), true, 'index.html must expose #opt-block-rm-wildcard switch');
  assert.equal(html.includes('id="stepup-perm-disable-chk"'), true, 'stepup modal must support permanent rm-wildcard disable checkbox');
  assert.equal(html.includes('id="fm-up-bg-note"'), true, 'upload dock must display background persistence indicator');
  assert.equal(registeredActions.has('set-upload-limit-preset'), true, 'main.js must register set-upload-limit-preset action');
  assert.equal(registeredActions.has('fm-cancel-bg-upload'), true, 'main.js must register fm-cancel-bg-upload action');
});

test('email alerts & periodic server patrol static contract: zero inline handlers and every data-action registered', () => {
  const mainJs = fs.readFileSync(path.join(ASSETS, 'js/main.js'), 'utf8');
  const alertsJs = fs.readFileSync(path.join(ASSETS, 'js/views/alerts_logs.js'), 'utf8');
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');

  assert.equal(/\bon(?:click|change|submit|input|error|load)\s*=\s*["']/i.test(alertsJs), false, 'alerts_logs.js must not contain inline HTML event handlers');
  const alertsSection = html.match(/<section id="view-alerts"[\s\S]*?<\/section>/);
  assert.ok(alertsSection, 'index.html must contain #view-alerts');
  assert.equal(alertsSection[0].includes('id="email-settings-form"'), true, '#view-alerts must expose #email-settings-form');
  assert.equal(alertsSection[0].includes('id="monitor-settings-form"'), true, '#view-alerts must expose #monitor-settings-form');

  const registeredActions = new Set([...mainJs.matchAll(/['"]([a-z0-9-]+)['"]\s*:/g)].map((m) => m[1]));
  for (const [label, src] of [
    ['index.html (#view-alerts)', alertsSection[0]],
    ['alerts_logs.js', alertsJs],
  ]) {
    for (const m of src.matchAll(/data-action="([a-z0-9-]+)"/g)) {
      assert.equal(registeredActions.has(m[1]), true, `Unregistered data-action="${m[1]}" in ${label}`);
    }
  }
});

test('built-in operation manual & contextual help links: search, topic targets, zero inline handlers, and registered actions', () => {
  const mainJs = fs.readFileSync(path.join(ASSETS, 'js/main.js'), 'utf8');
  const manualJs = fs.readFileSync(path.join(ASSETS, 'js/views/manual.js'), 'utf8');
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');

  assert.equal(fs.existsSync(path.join(ROOT, 'docs/USER_MANUAL.md')), true, 'docs/USER_MANUAL.md must exist');
  assert.equal(readme.includes('docs/USER_MANUAL.md'), true, 'README.md must link to docs/USER_MANUAL.md');

  for (const id of ['smtp', 'quickstart', 'ssh', 'backup', 'files', 'patrol', 'security', 'troubleshoot']) {
    assert.ok(getManualTopicById(id), `manual topic "${id}" must exist`);
  }
  assert.ok(filterManualTopics('all', '授权码').some((t) => t.id === 'smtp'));
  assert.ok(filterManualTopics('all', '535').some((t) => t.id === 'troubleshoot'));
  assert.ok(filterManualTopics('all', '后台上传').some((t) => t.id === 'files'));
  assert.ok(filterManualTopics('all', '忘记密码').some((t) => t.id === 'security'));
  assert.ok(filterManualTopics('all', 'PowerShell').some((t) => t.id === 'ssh'));
  assert.equal(filterManualTopics('smtp', '').length, 1);

  // Verify 3-OS platform tabs render genuine OS-specific commands
  const sshWin = getManualTopicById('ssh').renderBody('windows');
  const sshMac = getManualTopicById('ssh').renderBody('macos');
  const qsLinux = getManualTopicById('quickstart').renderBody('linux');
  assert.equal(sshWin.includes('Get-Content'), true, 'Windows SSH guide must use PowerShell pipeline');
  assert.equal(sshWin.includes('ssh-copy-id'), false, 'Windows SSH guide must not use Unix-only ssh-copy-id');
  assert.equal(sshMac.includes('ssh-copy-id'), true, 'macOS SSH guide must use ssh-copy-id');
  assert.equal(qsLinux.includes('systemd --user'), true, 'Linux quickstart must reference systemd --user');

  assert.equal(/\bon(?:click|change|submit|input|error|load)\s*=\s*["']/i.test(manualJs), false, 'manual.js must not contain inline event handlers');
  const manualSection = html.match(/<section id="view-manual"[\s\S]*?<\/section>/);
  assert.ok(manualSection, 'index.html must contain #view-manual');

  const registeredActions = new Set([...mainJs.matchAll(/['"]([a-z0-9-]+)['"]\s*:/g)].map((m) => m[1]));
  const renderedBodies = ['macos', 'windows', 'linux']
    .flatMap((os) => MANUAL_TOPICS.map((t) => t.renderBody(os)))
    .join('\n');
  for (const [label, src] of [
    ['index.html (#view-manual)', manualSection[0]],
    ['manual.js (source)', manualJs],
    ['manual.js (rendered)', renderedBodies],
  ]) {
    assert.equal(/\bon(?:click|change|submit|input|error|load)\s*=\s*["']/i.test(src), false, `inline handler found in ${label}`);
    for (const m of src.matchAll(/data-action="([a-z0-9-]+)"/g)) {
      assert.equal(registeredActions.has(m[1]), true, `Unregistered data-action="${m[1]}" in ${label}`);
    }
  }

  // Every contextual deep-link (`data-action="open-manual" data-topic="..."`) must target an existing manual topic
  for (const m of html.matchAll(/data-action="open-manual"[^>]*data-topic="([a-z0-9-]+)"/g)) {
    assert.ok(getManualTopicById(m[1]), `Contextual help link targets unknown manual topic "${m[1]}"`);
  }
});

test('server telemetry visualization module: zero inline handlers, registered data-actions, and asset manifest wiring', () => {
  const mainJs = fs.readFileSync(path.join(ASSETS, 'js/main.js'), 'utf8');
  const chartsJs = fs.readFileSync(path.join(ASSETS, 'js/views/server_charts.js'), 'utf8');
  const serversJs = fs.readFileSync(path.join(ASSETS, 'js/views/servers.js'), 'utf8');

  assert.equal(/\bon(?:click|change|submit|input|error|load|mousemove|mouseover)\s*=\s*["']/i.test(chartsJs), false, 'server_charts.js must not contain inline HTML event handlers');
  const registeredActions = new Set([...mainJs.matchAll(/['"]([a-z0-9-]+)['"]\s*:/g)].map((m) => m[1]));
  for (const act of ['srv-chart-metric', 'srv-chart-window', 'srv-proc-sort', 'srv-fleet-chart', 'srv-auto-interval']) {
    assert.equal(registeredActions.has(act), true, `Missing main.js handler for "${act}"`);
  }
  for (const [label, src] of [
    ['server_charts.js', chartsJs],
    ['servers.js', serversJs],
  ]) {
    for (const m of src.matchAll(/data-action="([a-z0-9-]+)"/g)) {
      assert.equal(registeredActions.has(m[1]), true, `Unregistered data-action="${m[1]}" in ${label}`);
    }
  }
});

test('Windows remote path utilities, terminal path resolution, templates, manual, and static UI contracts', () => {
  // 1. Windows path canonicalization, display, parent/join, confinement & breadcrumbs
  assert.equal(isWindowsOs('windows'), true);
  assert.equal(isWindowsOs({ os: 'windows' }), true);
  assert.equal(isWindowsOs('linux'), false);

  assert.equal(normalizeClientRemotePath('windows', 'd:\\SQLBackups\\prod.bak'), '/D:/SQLBackups/prod.bak');
  assert.equal(normalizeClientRemotePath('windows', 'C:\\'), '/C:/');
  assert.equal(normalizeClientRemotePath('windows', '/'), '/');
  assert.equal(normalizeClientRemotePath('windows', '\\\\fileserver\\share\\a'), null);
  assert.equal(normalizeClientRemotePath('windows', 'D:\\Backups\\..\\Windows'), null);
  assert.equal(normalizeClientRemotePath('windows', 'D:\\Backups\\a.txt:ads'), null);
  assert.equal(normalizeClientRemotePath('windows', 'C:relative'), null);
  assert.equal(isValidClientRemotePath('windows', 'D:\\Backups'), true);
  assert.equal(isValidClientRemotePath('windows', '\\\\host\\share'), false);

  assert.equal(formatClientDisplayPath('windows', '/C:/'), 'C:\\');
  assert.equal(formatClientDisplayPath('windows', '/D:/SQLBackups/db.bak'), 'D:\\SQLBackups\\db.bak');
  assert.equal(formatClientDisplayPath('windows', '/'), '/');

  assert.equal(joinClientRemotePath('windows', '/D:/', 'Backups'), '/D:/Backups');
  assert.equal(joinClientRemotePath('windows', '/D:/Backups', 'a.bak'), '/D:/Backups/a.bak');
  assert.equal(parentClientRemotePath('windows', '/D:/Backups/a.bak'), '/D:/Backups');
  assert.equal(parentClientRemotePath('windows', '/D:/Backups'), '/D:/');
  assert.equal(parentClientRemotePath('windows', '/D:/'), '/');

  assert.equal(withinClientRoot('windows', 'd:\\backups\\sql\\a.bak', 'D:\\Backups'), true);
  assert.equal(withinClientRoot('windows', 'D:\\BackupsEvil\\a.bak', 'D:\\Backups'), false);
  assert.equal(withinClientRoot('windows', 'C:\\Windows', 'D:\\Backups'), false);

  assert.deepEqual(breadcrumbSegmentsForOs('windows', '/D:/SQLBackups/daily'), [
    { label: '磁盘列表', path: '/' },
    { label: 'D:\\', path: '/D:/' },
    { label: 'SQLBackups', path: '/D:/SQLBackups' },
    { label: 'daily', path: '/D:/SQLBackups/daily' },
  ]);

  // 2. Terminal path resolver handles Windows drive navigation cleanly
  assert.equal(resolveTerminalPath('/C:/Users', 'D:\\Backups', '/', null, 'windows'), '/D:/Backups');
  assert.equal(resolveTerminalPath('/D:/Backups', '..', '/', null, 'windows'), '/D:/');
  assert.equal(resolveTerminalPath('/D:/', '..', '/', null, 'windows'), '/');
  assert.equal(resolveTerminalPath('/', 'C:', '/', null, 'windows'), '/C:/');

  // 3. Windows templates & manual topic exist
  assert.ok(TEMPLATE_CATEGORIES.some((c) => c.key === 'windows'));
  const winTemplates = TEMPLATES.filter((t) => t.os === 'windows');
  assert.ok(winTemplates.length >= 5, `expected >= 5 Windows templates, got ${winTemplates.length}`);
  assert.ok(getManualTopicById('windows-server'), 'manual topic "windows-server" must exist');
  assert.ok(filterManualTopics('all', 'administrators_authorized_keys').some((t) => t.id === 'windows-server'));

  // 4. Static contract: Windows modals & UI controls wired in index.html & main.js
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');
  const mainJs = fs.readFileSync(path.join(ASSETS, 'js/main.js'), 'utf8');
  const registeredActions = new Set([...mainJs.matchAll(/['"]([a-z0-9-]+)['"]\s*:/g)].map((m) => m[1]));
  for (const id of ['srv-os-seg', 'job-os-seg', 'srv-rdp-cap-box', 'win-setup-modal', 'fm-win-drives']) {
    assert.equal(html.includes(`id="${id}"`), true, `index.html must expose #${id}`);
  }
  for (const act of ['srv-set-os', 'job-set-os', 'open-win-setup-script', 'win-setup-copy', 'srv-rdp-open', 'srv-rdp-close', 'srv-rdp-download', 'srv-rdp-copy']) {
    assert.equal(registeredActions.has(act), true, `main.js must register "${act}"`);
  }
});

test('Windows direct RDP mode & built-in Web Remote Desktop viewer static contracts', () => {
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');
  const mainJs = fs.readFileSync(path.join(ASSETS, 'js/main.js'), 'utf8');
  const viewerJs = fs.readFileSync(path.join(ASSETS, 'js/views/rdp_viewer.js'), 'utf8');
  const wizardJs = fs.readFileSync(path.join(ASSETS, 'js/views/server_wizard.js'), 'utf8');
  const overviewJs = fs.readFileSync(path.join(ASSETS, 'js/views/overview.js'), 'utf8');
  const formattersJs = fs.readFileSync(path.join(ASSETS, 'js/formatters.js'), 'utf8');

  // Zero inline event handlers & zero window.prompt in new viewer/wizard code
  for (const [label, src] of [
    ['rdp_viewer.js', viewerJs],
    ['server_wizard.js', wizardJs],
  ]) {
    assert.equal(/\bon(?:click|change|submit|input|error|load)\s*=\s*["']/i.test(src), false, `inline handler found in ${label}`);
    assert.equal(src.includes('window.prompt('), false, `${label} must not call window.prompt()`);
  }

  // Modal & controls present in index.html
  for (const id of [
    'rdp-viewer-modal',
    'rdp-canvas',
    'rdp-overlay',
    'rdp-unicode-drawer',
    'rdp-clip-drawer',
    'srv-win-mode-seg',
    'srv-rdp-port-step1-wrap',
    'srv-rdp-domain-wrap',
    'srv-rdp-shared-wrap',
  ]) {
    assert.equal(html.includes(`id="${id}"`), true, `index.html must expose #${id}`);
  }

  // Every data-action inside #rdp-viewer-modal, rdp_viewer.js, and overview.js must be registered in main.js
  const registeredActions = new Set([...mainJs.matchAll(/['"]([a-z0-9-]+)['"]\s*:/g)].map((m) => m[1]));
  const rdpModalMatch = html.match(/<div id="rdp-viewer-modal"[\s\S]*?<div id="toast-stack"/);
  assert.ok(rdpModalMatch, 'index.html must contain #rdp-viewer-modal section');
  for (const [label, src] of [
    ['index.html (#rdp-viewer-modal)', rdpModalMatch[0]],
    ['rdp_viewer.js', viewerJs],
    ['overview.js', overviewJs],
  ]) {
    for (const m of src.matchAll(/data-action="([a-z0-9-]+)"/g)) {
      assert.equal(registeredActions.has(m[1]), true, `Unregistered data-action="${m[1]}" in ${label}`);
    }
  }

  // Keyboard isolation + S2 session-lock canvas wipe contracts
  assert.equal(mainJs.includes('if (isRdpViewerOpen())'), true, 'main.js must bypass global hotkeys when RDP viewer is open');
  assert.equal(mainJs.includes('closeRdpViewer(true)'), true, 'main.js lockConsole must immediately close and wipe RDP viewer');
  assert.equal(formattersJs.includes('Windows 远程桌面'), true, 'formatters.js humanizeError must preserve detailed RDP diagnostics');
  assert.ok(filterManualTopics('all', 'RDPDR').some((t) => t.id === 'windows-server'));
});

test('unified SQLite preferences store migrates legacy localStorage once, persists to DB, and wipes on lock', async () => {
  // Stub minimal localStorage in Node test runtime
  const lsBacking = new Map([
    ['mavltbackup_theme_v8', 'dark'],
    ['mavltbackup_fm_pins_v1', JSON.stringify({ 'srv-a': ['/var/log'] })],
    ['mavltbackup_ops_snippets_v1', JSON.stringify([{ id: 'u-1', name: 'disk', cmd: 'df -h' }])],
    ['mavltbackup_sidebar_compact', '1'],
  ]);
  const prevLs = globalThis.localStorage;
  globalThis.localStorage = {
    getItem: (k) => (lsBacking.has(k) ? lsBacking.get(k) : null),
    setItem: (k, v) => lsBacking.set(k, String(v)),
    removeItem: (k) => lsBacking.delete(k),
  };

  try {
    const dbServer = { theme: 'light' }; // existing DB value must NOT be overwritten by legacy localStorage
    const calls = [];
    const mockApi = {
      listPreferences: async () => ({ preferences: { ...dbServer } }),
      upsertPreferencesBatch: async (prefs, onlyIfAbsent) => {
        calls.push({ op: 'batch', prefs, onlyIfAbsent });
        for (const [k, v] of Object.entries(prefs)) {
          if (!onlyIfAbsent || !(k in dbServer)) dbServer[k] = v;
        }
        return { ok: true };
      },
      setPreference: async (key, value) => {
        calls.push({ op: 'set', key, value });
        dbServer[key] = value;
        return { ok: true };
      },
      deletePreference: async (key) => {
        calls.push({ op: 'delete', key });
        delete dbServer[key];
        return { ok: true };
      },
    };

    const hydrated = await hydratePreferencesFromDb(mockApi);
    // Existing DB value wins over legacy localStorage; missing legacy keys migrate to SQLite
    assert.equal(hydrated.theme, 'light');
    assert.equal(getPref(PREF_KEYS.THEME), 'light');
    assert.equal(getPref(PREF_KEYS.SIDEBAR), true);
    assert.deepEqual(getJsonPref(PREF_KEYS.FM_PINS, {}), { 'srv-a': ['/var/log'] });
    assert.equal(calls[0].op, 'batch');
    assert.equal(calls[0].onlyIfAbsent, true);
    // Migrated workbench keys are scrubbed from localStorage; non-sensitive theme hint syncs to DB value
    assert.equal(lsBacking.has('mavltbackup_fm_pins_v1'), false);
    assert.equal(lsBacking.has('mavltbackup_ops_snippets_v1'), false);
    assert.equal(lsBacking.has('mavltbackup_sidebar_compact'), false);
    assert.equal(getPreLoginThemeHint(), 'light');

    // Writes go directly to SQLite API and do NOT write back to localStorage
    setJsonPref(PREF_KEYS.FM_PINS, { 'srv-a': ['/var/log', '/etc/nginx'] });
    assert.deepEqual(dbServer.fm_pins, { 'srv-a': ['/var/log', '/etc/nginx'] });
    assert.equal(lsBacking.has('mavltbackup_fm_pins_v1'), false);

    setPref(PREF_KEYS.PRIVACY, false);
    assert.equal(dbServer.privacy_mode, false);
    removePref(PREF_KEYS.GUIDE_DISMISSED);

    // S2 lock hygiene: sensitive pins & snippets purged from memory immediately on lock
    wipeSensitivePrefsCache();
    assert.deepEqual(getJsonPref(PREF_KEYS.FM_PINS, {}), {});
    assert.deepEqual(getJsonPref(PREF_KEYS.OPS_SNIPPETS, []), []);
  } finally {
    if (prevLs === undefined) delete globalThis.localStorage;
    else globalThis.localStorage = prevLs;
  }
});

test('static contract: zero scattered localStorage usage and complete local-backup UI wiring', () => {
  function walkJs(dir) {
    const out = [];
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) out.push(...walkJs(full));
      else if (ent.name.endsWith('.js')) out.push(full);
    }
    return out;
  }

  for (const file of walkJs(path.join(ASSETS, 'js'))) {
    const rel = path.relative(path.join(ASSETS, 'js'), file).replace(/\\/g, '/');
    if (rel === 'lib/prefs.js' || rel === 'api.js') continue;
    const src = fs.readFileSync(file, 'utf8');
    assert.equal(
      /\blocalStorage\b/.test(src),
      false,
      `Frontend module ${rel} must persist local state via lib/prefs.js (SQLite), not direct localStorage`,
    );
  }

  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');
  const mainJs = fs.readFileSync(path.join(ASSETS, 'js/main.js'), 'utf8');
  const secJs = fs.readFileSync(path.join(ASSETS, 'js/views/security_view.js'), 'utf8');
  const registeredActions = new Set([...mainJs.matchAll(/['"]([a-z0-9-]+)['"]\s*:/g)].map((m) => m[1]));

  for (const id of [
    'sec-local-backup-badge',
    'opt-local-backup-enabled',
    'opt-local-backup-interval',
    'opt-local-backup-keep',
    'opt-local-backup-dir',
    'sec-local-backup-meta',
    'sec-local-backups-tbody',
  ]) {
    assert.equal(html.includes(`id="${id}"`), true, `index.html must expose #${id}`);
  }
  for (const act of [
    'save-local-backup-settings',
    'run-local-backup-now',
    'pick-local-backup-dir',
    'open-local-backup-dir',
    'verify-local-backup',
    'download-local-backup',
    'delete-local-backup',
  ]) {
    assert.equal(registeredActions.has(act), true, `main.js must register "${act}"`);
  }
  assert.equal(/\bon(?:click|change|submit|input|error|load)\s*=/i.test(secJs), false);
});

test('regression coverage: unified step-up master switch, full-bleed editor, privacy port plaintext, and terminal/path fixes', () => {
  // 1. Unified step-up master switch UI & state wiring
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');
  const storeJs = fs.readFileSync(path.join(ASSETS, 'js/store.js'), 'utf8');
  const secJs = fs.readFileSync(path.join(ASSETS, 'js/views/security_view.js'), 'utf8');
  const mainJs = fs.readFileSync(path.join(ASSETS, 'js/main.js'), 'utf8');
  assert.equal(html.includes('id="opt-su-enabled"'), true, 'index.html must expose #opt-su-enabled master switch');
  assert.equal(html.includes('id="sec-stepup-subgrid"'), true, 'index.html must wrap sub-toggles in #sec-stepup-subgrid');
  assert.equal(storeJs.includes('step_up_enabled: true'), true, 'store.js must default step_up_enabled to true');
  assert.equal(secJs.includes('opt-su-enabled'), true, 'security_view.js must sync #opt-su-enabled');
  assert.equal(mainJs.includes('step_up_enabled:'), true, 'main.js must label step_up_enabled');

  // 2. Full-bleed task editor layout & privacy port plaintext + fresh-entry UX
  const jobsCss = fs.readFileSync(path.join(ASSETS, 'css/views/jobs.css'), 'utf8');
  const editPageBlock = jobsCss.match(/\.edit-page\s*\{[^}]*\}/)?.[0] || '';
  assert.equal(editPageBlock.includes('max-width'), false, '.edit-page must fill full canvas width without max-width');
  const privacyJs = fs.readFileSync(path.join(ASSETS, 'js/privacy.js'), 'utf8');
  assert.equal(privacyJs.includes('export function syncPrivateFields'), true, 'privacy.js must export syncPrivateFields');
  assert.equal(/host\|port\|username/.test(privacyJs), false, 'privacy.js must keep port inputs plaintext');

  // 3. Windows remote path edge cases (., ~)
  assert.equal(withinClientRoot('windows', '.', '/'), false);
  assert.equal(withinClientRoot('windows', '~', '/'), false);
  assert.deepEqual(breadcrumbSegmentsForOs('windows', '.'), [{ label: '磁盘列表', path: '/' }]);
  assert.deepEqual(breadcrumbSegmentsForOs('windows', '~'), [{ label: '磁盘列表', path: '/' }]);

  // 4. Built-in | grep regex support
  const pipedRegex = applyPipeStages('# comment\nserver_name example.com;\n# another\nlisten 80;', ['grep -v "^#"']);
  assert.equal(pipedRegex.error, null);
  assert.equal(pipedRegex.text, 'server_name example.com;\nlisten 80;');

  // 5. Quote-aware Tab completion for paths with spaces
  const quotedCtx = analyzeCompletionContext('cd "my folder/sub', '/srv');
  assert.equal(quotedCtx.kind, 'path');
  assert.equal(quotedCtx.dirPart, 'my folder/');
  assert.equal(quotedCtx.leafPrefix, 'sub');
  assert.equal(quotedCtx.lookupDir, '/srv/my folder');

  const closedQuotedCtx = analyzeCompletionContext('cd "my folder/"', '/srv');
  assert.equal(closedQuotedCtx.kind, 'path');
  assert.equal(closedQuotedCtx.dirPart, 'my folder/');
  assert.equal(closedQuotedCtx.leafPrefix, '');
  assert.equal(closedQuotedCtx.lookupDir, '/srv/my folder');

  // 6. ~/ resolution on Windows and Linux
  assert.equal(resolveTerminalPath('/C:/Windows', '~/Backups', '/D:/Users/ops', null, 'windows'), '/D:/Users/ops/Backups');
  assert.equal(resolveTerminalPath('/var/log', '~/app', '/home/ops', null, 'linux'), '/home/ops/app');

  // 7. Full-bleed Windows direct-RDP workstation, safe modal z-index, and seamless paste wiring
  const rdpCss = fs.readFileSync(path.join(ASSETS, 'css/views/rdp_viewer.css'), 'utf8');
  const srvCss = fs.readFileSync(path.join(ASSETS, 'css/views/servers.css'), 'utf8');
  const srvJs = fs.readFileSync(path.join(ASSETS, 'js/views/servers.js'), 'utf8');
  const rdpViewerJs = fs.readFileSync(path.join(ASSETS, 'js/views/rdp_viewer.js'), 'utf8');
  assert.equal(/var\(--(?:brand|surface)\b/.test(rdpCss), false, 'rdp_viewer.css must only use defined tokens.css variables');
  assert.equal(rdpCss.includes('.rdp-direct-workspace'), true, 'rdp_viewer.css must style .rdp-direct-workspace');
  const rdpModalZ = Number(rdpCss.match(/\.rdp-viewer-modal\s*\{[\s\S]*?z-index:\s*(\d+)/)?.[1] || 9999);
  assert.ok(rdpModalZ > 70 && rdpModalZ < 100, `.rdp-viewer-modal z-index (${rdpModalZ}) must sit below --z-modal-top (100) and --z-toast (160)`);
  assert.equal(srvCss.includes('[data-tab="rdp_direct"]'), true, 'servers.css must stretch direct-RDP workstation full-height');
  assert.equal(srvJs.includes('rdp-direct-workspace'), true, 'servers.js must render .rdp-direct-workspace');
  assert.equal(storeJs.includes('serverRdpProbes:'), true, 'store.js must track serverRdpProbes and wipe on lock');
  assert.equal(rdpViewerJs.includes("type: 'clipboard_paste'"), true, 'rdp_viewer.js must send atomic clipboard_paste');
  assert.equal(rdpViewerJs.includes("addEventListener('paste'"), true, 'rdp_viewer.js must capture native DOM paste events');

  // 8. UX Polish: single-page server editor, upgraded transfers inventory, centered 1-2-3-4 manual, concise RDP copy, zero duplicate HTML IDs
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]);
  const seenIds = new Set();
  const dupIds = [];
  for (const id of ids) {
    if (seenIds.has(id)) dupIds.push(id);
    seenIds.add(id);
  }
  assert.deepEqual(dupIds, [], `index.html must not contain duplicate id attributes: ${dupIds.join(', ')}`);

  assert.equal(html.includes('id="view-server-edit"'), true, 'server editor must be a single-page #view-server-edit view');
  assert.equal(html.includes('id="server-modal"'), false, 'retired multi-page #server-modal must be removed');
  assert.equal(html.includes('class="edit-aside"'), false, 'live summary rail (.edit-aside) must be removed from editors');
  assert.equal(html.includes('实时配置摘要'), false, 'live summary title must be removed from editors');
  assert.equal(html.includes('id="transfers-kpi-grid"'), true, '#view-transfers must render KPI summary strip');
  assert.equal(html.includes('id="transfers-status-seg"'), true, '#view-transfers must expose segmented status filter');
  assert.equal(html.includes('id="runs-kpi-grid"'), true, '#view-runs must render KPI summary strip');
  assert.equal(html.includes('id="runs-status-seg"'), true, '#view-runs must expose segmented status filter');
  assert.equal(html.includes('id="opt-local-backup-interval" class="ui-select"'), true, '#opt-local-backup-interval must use ui-select styling');
  assert.equal(html.includes('class="path-in"'), false, 'unstyled .path-in wrapper must be replaced with .pick-group');
  assert.equal(srvJs.includes('纯 Rust 原生 RDP 引擎直连'), false, 'RDP console description should stay concise and jargon-free');

  const manualCss = fs.readFileSync(path.join(ASSETS, 'css/views/manual.css'), 'utf8');
  const overviewCss = fs.readFileSync(path.join(ASSETS, 'css/views/overview.css'), 'utf8');
  const manualShellBlock = manualCss.match(/^\.manual-shell\s*\{[^}]*\}/m)?.[0] || '';
  assert.equal(manualShellBlock.includes('max-width'), false, '.manual-shell must fill full canvas width without leaving side voids');
  assert.equal(manualShellBlock.includes('292px'), true, '.manual-shell TOC rail must be wide enough so titles & badges never truncate');
  assert.equal(manualCss.includes('.manual-topic-pager'), true, 'manual single-topic view should include bottom prev/next navigation');
  assert.equal(html.includes('id="manual-topics-list" class="manual-topics-stack"'), true, '#manual-topics-list must avoid nested overflow class');
  assert.equal(jobsCss.includes('.cards-grid.count-2'), false, 'job cards must keep natural card width and never stretch across full viewport');
  assert.equal(overviewCss.includes('.tbl-box.tall .tbl'), false, 'table elements must not stretch row heights with min-height:100%');
  assert.equal(manualCss.includes('repeat(4, minmax(0, 1fr))'), true, 'manual steps grid should span 4 columns cleanly on desktop');
  assert.equal(getManualTopicById('quickstart').renderBody('macos').includes('manual-step-badge'), true, 'manual must render numbered 1-2-3-4 step cards');

  const registeredActions = new Set([...mainJs.matchAll(/['"]([a-z0-9-]+)['"]\s*:/g)].map((m) => m[1]));
  const localWizardActions = new Set([
    'srv-fill-field', 'srv-set-os', 'srv-set-access-mode', 'srv-set-auth',
    'srv-pick-rdp-shared-dir', 'srv-select-key', 'srv-cap-preset',
    'srv-refresh-keys', 'srv-bind-key', 'srv-pick-key',
  ]);
  const srvEditHtml = html.match(/<section id="view-server-edit"[\s\S]*?<\/section>\s*\n\s*<!-- VIEW 9/)?.[0] || '';
  const runsHtml = html.match(/<section id="view-runs"[\s\S]*?<\/section>/)?.[0] || '';
  const transfersHtml = html.match(/<section id="view-transfers"[\s\S]*?<\/section>/)?.[0] || '';
  const ledgerJs = fs.readFileSync(path.join(ASSETS, 'js/views/ledger.js'), 'utf8');
  assert.ok(srvEditHtml.length > 0 && runsHtml.length > 0 && transfersHtml.length > 0);
  for (const [label, src, extra] of [
    ['index.html (#view-server-edit)', srvEditHtml, localWizardActions],
    ['index.html (#view-runs)', runsHtml, new Set()],
    ['index.html (#view-transfers)', transfersHtml, new Set()],
    ['ledger.js', ledgerJs, new Set()],
  ]) {
    for (const m of src.matchAll(/data-action="([a-z0-9-]+)"/g)) {
      assert.equal(registeredActions.has(m[1]) || extra.has(m[1]), true, `Unregistered data-action="${m[1]}" in ${label}`);
    }
  }
});

test('password protection toggle and right-side section navigator wiring', () => {
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(ASSETS, 'css/components.css'), 'utf8');
  const apiJs = fs.readFileSync(path.join(ASSETS, 'js/api.js'), 'utf8');
  const storeJs = fs.readFileSync(path.join(ASSETS, 'js/store.js'), 'utf8');
  const secJs = fs.readFileSync(path.join(ASSETS, 'js/views/security_view.js'), 'utf8');
  const mainJs = fs.readFileSync(path.join(ASSETS, 'js/main.js'), 'utf8');
  const assetsRs = fs.readFileSync(path.join(ASSETS, '..', 'assets.rs'), 'utf8');
  const registeredActions = new Set([...mainJs.matchAll(/['"]([a-z0-9-]+)['"]\s*:/g)].map((m) => m[1]));

  // 1. Password protection toggle wiring
  for (const id of ['opt-password-protection', 'opt-password-protection-desc', 'gate-bypass-panel', 'btn-sec-lock-now']) {
    assert.equal(html.includes(`id="${id}"`), true, `index.html must expose #${id}`);
  }
  assert.equal(apiJs.includes('authLocalSession:'), true, 'api.js must expose authLocalSession');
  assert.equal(storeJs.includes('password_protection_enabled: true'), true, 'store.js must default password_protection_enabled to true');
  assert.equal(secJs.includes('opt-password-protection'), true, 'security_view.js must sync #opt-password-protection');
  assert.equal(mainJs.includes("toggle-password-protection"), true, 'main.js must handle toggle-password-protection');
  assert.equal(registeredActions.has('gate-enter-local'), true, 'main.js must register gate-enter-local');

  // 2. Clean horizontal view tabs (no right-side section-nav-rail) on multi-section views
  assert.equal(assetsRs.includes('"ui/section_nav.js" => "ui/section_nav.js"'), true, 'assets.rs must embed ui/section_nav.js');
  assert.equal(css.includes('.section-nav-rail'), false, 'components.css must remove .section-nav-rail');
  assert.equal(css.includes('.section-nav-shell'), false, 'components.css must remove .section-nav-shell');
  assert.equal(html.includes('section-nav-rail'), false, 'index.html must not contain .section-nav-rail');
  assert.equal(html.includes('section-nav-shell'), false, 'index.html must not contain .section-nav-shell');
  assert.equal(css.includes('.view-tabs-bar'), true, 'components.css must style .view-tabs-bar');
  assert.equal(css.includes('.view-tab-pane'), true, 'components.css must style .view-tab-pane');
  assert.equal(css.includes('.view-grid-2'), true, 'components.css must style .view-grid-2');
  for (const act of [
    'set-overview-tab',
    'set-security-tab',
    'set-alerts-tab',
    'set-job-edit-tab',
    'job-edit-step-prev',
    'job-edit-step-next',
    'set-server-edit-tab',
    'srv-edit-step-prev',
    'srv-edit-step-next',
  ]) {
    assert.equal(registeredActions.has(act), true, `main.js must register ${act}`);
  }
  for (const [view, expectedTabs] of [
    ['overview', ['trends', 'activity', 'servers']],
    ['security', ['policy', 'creds', 'system', 'backup', 'audit']],
    ['alerts', ['email', 'patrol', 'channels', 'history']],
    ['job-edit', ['core', 'plan', 'preexec']],
    ['server-edit', ['conn', 'verify', 'perms']],
  ]) {
    const viewMatch = html.match(new RegExp(`<section id="view-${view}" class="view(?: active)?">([\\s\\S]*?)<\\/section>\\s*(?=<!-- VIEW|</main>)`));
    assert.ok(viewMatch, `index.html must include #view-${view}`);
    const body = viewMatch[1];
    assert.equal(body.includes(`data-view-tabs="${view}"`), true, `#view-${view} must include .view-tabs-bar[data-view-tabs="${view}"]`);
    const tabKeys = [...body.matchAll(/data-tab="([^"]+)"/g)].map((m) => m[1]);
    const paneKeys = [...body.matchAll(/data-tab-pane="([^"]+)"/g)].map((m) => m[1]);
    assert.deepEqual(tabKeys, expectedTabs, `#view-${view} tab keys must match expected layout`);
    assert.deepEqual(paneKeys, expectedTabs, `#view-${view} tab panes must match tab keys 1-to-1`);
  }
  const secNavJs = fs.readFileSync(path.join(ASSETS, 'js/ui/section_nav.js'), 'utf8');
  assert.equal(secNavJs.includes('export function activateViewTab'), true, 'section_nav.js must export activateViewTab');
  assert.equal(secNavJs.includes('export function revealElementInTab'), true, 'section_nav.js must export revealElementInTab');
  assert.equal(secNavJs.includes("cur.tagName === 'DETAILS' && !cur.open"), true, 'revealElementInTab must auto-expand closed <details>');

  // Visible-only render guards in multi-tab views
  const ovJs = fs.readFileSync(path.join(ASSETS, 'js/views/overview.js'), 'utf8');
  const secViewJs = fs.readFileSync(path.join(ASSETS, 'js/views/security_view.js'), 'utf8');
  const alertsViewJs = fs.readFileSync(path.join(ASSETS, 'js/views/alerts_logs.js'), 'utf8');
  assert.match(ovJs, /state\.overviewTab/);
  assert.match(secViewJs, /state\.securityTab/);
  assert.match(alertsViewJs, /state\.alertsTab/);
});

test('UI polish & practical workflow upgrades: terminal alignment, job cancel, draft email test, upload dock, pin in ledger, live quickstart', () => {
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');
  const filesCss = fs.readFileSync(path.join(ASSETS, 'css/views/files.css'), 'utf8');
  const termJs = fs.readFileSync(path.join(ASSETS, 'js/views/files_terminal.js'), 'utf8');
  const apiJs = fs.readFileSync(path.join(ASSETS, 'js/api.js'), 'utf8');
  const mainJs = fs.readFileSync(path.join(ASSETS, 'js/main.js'), 'utf8');
  const jobsJs = fs.readFileSync(path.join(ASSETS, 'js/views/jobs.js'), 'utf8');
  const detailJs = fs.readFileSync(path.join(ASSETS, 'js/views/detail.js'), 'utf8');
  const ledgerJs = fs.readFileSync(path.join(ASSETS, 'js/views/ledger.js'), 'utf8');
  const alertsJs = fs.readFileSync(path.join(ASSETS, 'js/views/alerts_logs.js'), 'utf8');
  const overviewJs = fs.readFileSync(path.join(ASSETS, 'js/views/overview.js'), 'utf8');
  const secNavJs = fs.readFileSync(path.join(ASSETS, 'js/ui/section_nav.js'), 'utf8');
  const registeredActions = new Set([...mainJs.matchAll(/['"]([a-z0-9-]+)['"]\s*:/g)].map((m) => m[1]));

  // 1. Terminal ll size nowrap, breadcrumb double-slash fix, inline code formatting
  assert.match(filesCss, /\.fm-term-ls-size\s*\{[^}]*white-space:\s*nowrap/);
  assert.equal(termJs.includes('prevIsSlash'), true, 'terminal breadcrumb must avoid double slash after root /');
  assert.equal(termJs.includes('function formatInlineCode('), true, 'terminal help must format inline backticks into <code>');

  // 2. Per-job cancellation & draft SMTP test wiring
  assert.equal(apiJs.includes('cancelJob:'), true, 'api.js must expose cancelJob');
  assert.equal(apiJs.includes('testEmailDraft:'), true, 'api.js must expose testEmailDraft');
  assert.equal(registeredActions.has('cancel-job'), true, 'main.js must register cancel-job');
  assert.equal(jobsJs.includes('data-action="cancel-job"'), true, 'jobs.js must offer cancel action on running jobs');
  assert.equal(detailJs.includes('data-action="cancel-job"'), true, 'detail.js must offer cancel action on running job');
  assert.equal(alertsJs.includes('api.testEmailDraft('), true, 'alerts_logs.js must support unsaved SMTP draft testing');

  // 3. Topbar unified quick-create & activity jump, upload dock minimize, direct pin in transfers ledger
  assert.equal(html.includes('id="quick-topbar-menu"'), true, 'topbar must consolidate quick-create actions');
  assert.equal(html.includes('id="fm-up-min-btn"'), true, 'upload dock must expose minimize toggle button');
  assert.equal(registeredActions.has('open-active-work'), true, 'main.js must register open-active-work');
  assert.equal(registeredActions.has('fm-toggle-up-min'), true, 'main.js must register fm-toggle-up-min');
  assert.equal(alertsJs.includes('state.filesBgUploads'), true, 'topbar progress must surface background SFTP uploads');
  assert.equal(ledgerJs.includes('data-action="toggle-pin-backup"'), true, 'transfers ledger must allow direct pinning');
  assert.equal(overviewJs.includes('displayName(jobCfg)'), true, 'overview recent runs must show friendly job names');

  // 4. Tab/section reveal helper opens collapsed <details> cards automatically
  assert.equal(secNavJs.includes("cur.tagName === 'DETAILS'"), true, 'revealElementInTab must auto-expand collapsed editor cards');

  // 5. Quickstart manual renders live progress when liveCtx is provided while staying backward-compatible
  const quickstart = getManualTopicById('quickstart');
  const staticHtml = quickstart.renderBody('macos');
  assert.equal(staticHtml.includes('manual-progress-strip'), false, 'static quickstart call without liveCtx stays clean');
  const liveHtml = quickstart.renderBody('macos', { autostart: true, servers: 2, jobs: 1, alerts: 0 });
  assert.equal(liveHtml.includes('manual-progress-strip'), true, 'live quickstart must render progress strip');
  assert.equal(liveHtml.includes('3 / 4'), true, 'live quickstart must report accurate completion count');
  assert.equal(liveHtml.includes('已有 2 台'), true, 'live quickstart must reflect live server count');
});

test('index.html has balanced tags and keeps all views inside #main-canvas', () => {
  const rawHtml = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');
  const cleaned = rawHtml
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script></script>')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '<style></style>');

  const voidTags = new Set([
    'area', 'base', 'br', 'col', 'embed', 'hr', 'img',
    'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
  ]);
  const tagRe = /<(\/?)([a-zA-Z][\w-]*)((?:\s+[^<>]*?)?)(\/?)>/g;
  const stack = [];
  const errors = [];
  const views = [];

  for (const m of cleaned.matchAll(tagRe)) {
    const [, isClose, rawName, attrs, selfClose] = m;
    const tag = rawName.toLowerCase();
    if (isClose) {
      if (voidTags.has(tag)) continue;
      if (!stack.length) {
        errors.push(`extra </${tag}>`);
        continue;
      }
      const top = stack.pop();
      if (top.tag !== tag) {
        errors.push(`mismatch </${tag}> expected </${top.tag}> (id=${top.id})`);
        break;
      }
      continue;
    }
    if (voidTags.has(tag) || selfClose === '/') continue;
    const idMatch = attrs.match(/\bid\s*=\s*["']([^"']+)["']/i);
    const classMatch = attrs.match(/\bclass\s*=\s*["']([^"']+)["']/i);
    const id = idMatch ? idMatch[1] : '';
    const classes = classMatch ? classMatch[1].split(/\s+/) : [];
    const parent = stack.length ? stack[stack.length - 1] : null;
    if (tag === 'section' && id.startsWith('view-') && classes.includes('view')) {
      views.push({ id, parentTag: parent?.tag, parentId: parent?.id });
    }
    stack.push({ tag, id });
  }

  assert.deepEqual(errors, [], `HTML tag errors: ${errors.join('; ')}`);
  assert.deepEqual(stack, [], `Unclosed HTML tags: ${stack.map((t) => `<${t.tag}${t.id ? `#${t.id}` : ''}>`).join(', ')}`);
  assert.equal(views.length, 13, `expected 13 view sections, found ${views.length}: ${views.map((v) => v.id).join(', ')}`);
  for (const v of views) {
    assert.equal(v.parentTag, 'main', `view ${v.id} must be direct child of <main>, got <${v.parentTag}>`);
    assert.equal(v.parentId, 'main-canvas', `view ${v.id} must be direct child of #main-canvas, got #${v.parentId}`);
  }
});

test('unified topbar editors, alerts overview/history, SSE extraction, and paged ledger contracts', () => {
  const html = fs.readFileSync(path.join(ASSETS, 'index.html'), 'utf8');
  const assetsRs = fs.readFileSync(path.join(ROOT, 'src/web/assets.rs'), 'utf8');
  const mainJs = fs.readFileSync(path.join(ASSETS, 'js/main.js'), 'utf8');
  const registeredActions = new Set(Array.from(mainJs.matchAll(/'([a-z0-9-]+)'\s*:/g)).map((m) => m[1]));

  // Single unified topbar: zero duplicate .edit-sticky-bar elements in index.html
  assert.equal(html.includes('class="edit-sticky-bar"'), false, 'duplicate .edit-sticky-bar must be removed from index.html');
  for (const id of [
    'tb-back-btn',
    'tb-global-tools',
    'tb-job-edit-actions',
    'tb-server-edit-actions',
    'alerts-posture-strip',
    'alerts-history-card',
    'alerts-history-tbody',
    'runs-range-filter',
    'runs-pager',
    'transfers-range-filter',
    'transfers-pager',
  ]) {
    assert.equal(html.includes(`id="${id}"`), true, `index.html must expose #${id}`);
  }
  assert.equal(html.includes('name="pre_exec_max_parallel"'), true, 'job editor must expose pre_exec_max_parallel');

  // core/sse.js registered in embedded manifest
  assert.equal(fs.existsSync(path.join(ASSETS, 'js/core/sse.js')), true, 'core/sse.js must exist');
  assert.equal(assetsRs.includes('"core/sse.js" => "core/sse.js"'), true, 'assets.rs must register core/sse.js');

  // All new actions registered in main.js
  for (const act of [
    'topbar-back',
    'refresh-notify-history',
    'runs-prev-page',
    'runs-next-page',
    'transfers-prev-page',
    'transfers-next-page',
  ]) {
    assert.equal(registeredActions.has(act), true, `main.js must register action '${act}'`);
  }
});

test('ES module import/re-export integrity: every JS module resolves all imported and re-exported symbols', () => {
  const jsRoot = path.join(ASSETS, 'js');
  const files = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.js')) files.push(full);
    }
  };
  walk(jsRoot);

  const exportsByFile = new Map();
  for (const file of files) {
    const src = fs.readFileSync(file, 'utf8');
    const names = new Set();
    for (const m of src.matchAll(/export\s+(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z0-9_$]+)/g)) {
      names.add(m[1]);
    }
    for (const m of src.matchAll(/export\s*\{([^}]+)\}(?:\s*from\s*['"][^'"]+['"])?/g)) {
      for (const part of m[1].split(',')) {
        const cleaned = part.trim().split(/\s+as\s+/).pop()?.trim();
        if (cleaned) names.add(cleaned);
      }
    }
    exportsByFile.set(path.resolve(file), names);
  }

  const errors = [];
  for (const file of files) {
    const src = fs.readFileSync(file, 'utf8');
    for (const m of src.matchAll(/(?:import|export)\s*\{([^}]+)\}\s*from\s*['"]([^'"]+)['"]/g)) {
      const spec = m[2];
      if (!spec.startsWith('.')) continue;
      const target = path.resolve(path.dirname(file), spec);
      if (!fs.existsSync(target)) {
        errors.push(`${path.relative(ROOT, file)} references missing module ${spec}`);
        continue;
      }
      const targetExports = exportsByFile.get(target) || new Set();
      for (const raw of m[1].split(',')) {
        const name = raw.trim().split(/\s+as\s+/)[0]?.trim();
        if (name && !targetExports.has(name)) {
          errors.push(`${path.relative(ROOT, file)} references missing export '${name}' from ${spec}`);
        }
      }
    }
  }

  assert.ok(files.length >= 30, `expected at least 30 JS modules, found ${files.length}`);
  assert.deepEqual(errors, [], `ES module link errors:\n${errors.join('\n')}`);
});

test('background upload reads coalesce, resume after the session check and discard stale responses', async (t) => {
  const { api } = await import('../src/web/assets/js/api.js');
  const { state } = await import('../src/web/assets/js/store.js');
  const { syncBackgroundUploads, stopBackgroundUploadPolling, resumeBackgroundUploadPolling } =
    await import('../src/web/assets/js/views/files.js');
  const originalDocument = globalThis.document;
  const originalTasks = state.filesBgUploads;
  globalThis.document = { hidden: false, body: { inert: false }, getElementById: () => null };
  t.after(() => {
    stopBackgroundUploadPolling();
    state.filesBgUploads = originalTasks;
    if (originalDocument === undefined) delete globalThis.document;
    else globalThis.document = originalDocument;
  });

  const pending = [];
  const read = t.mock.method(api, 'listFileUploads', () => new Promise((resolve) => pending.push(resolve)));
  const timers = t.mock.method(globalThis, 'setTimeout');
  const respond = (id) => pending.shift()({ tasks: [{ id, status: 'uploading' }] });
  const burst = Array.from({ length: 25 }, () => syncBackgroundUploads());
  assert.equal(read.mock.callCount(), 1);
  respond('initial');
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(read.mock.callCount(), 2);
  respond('latest');
  await Promise.all(burst);
  assert.equal(state.filesBgUploads[0].id, 'latest');
  assert(read.mock.calls.every((call) => call.arguments[0].background === true));

  document.hidden = true;
  await syncBackgroundUploads();
  document.hidden = false;
  document.body.inert = true;
  await resumeBackgroundUploadPolling();
  assert.equal(read.mock.callCount(), 2);
  document.body.inert = false;
  const restored = resumeBackgroundUploadPolling();
  assert.equal(read.mock.callCount(), 3);
  respond('resumed');
  await restored;
  assert.equal(state.filesBgUploads[0].id, 'resumed');

  read.mock.mockImplementationOnce(async () => { throw new Error('temporary disconnect'); });
  await syncBackgroundUploads();
  const retry = timers.mock.calls.at(-1);
  assert.equal(retry.arguments[1], 3000);
  assert.equal(state.filesBgUploads[0].id, 'resumed');

  const stale = syncBackgroundUploads();
  const signal = read.mock.calls.at(-1).arguments[0].signal;
  assert(!signal.aborted);
  stopBackgroundUploadPolling();
  assert(signal.aborted);
  state.filesBgUploads = [];
  respond('previous-session');
  await stale;
  assert.deepEqual(state.filesBgUploads, []);
});

test('quoteTerminalArg() neutralizes shell command-chain, pipeline, and glob metacharacters', () => {
  assert.equal(quoteTerminalArg('/var/log/app.log'), '/var/log/app.log');
  for (const evil of ['a;rm', 'x&&id', 'f|nc', 'a$(whoami)', '`id`', 'file*name', 'a?b', 'a#b']) {
    const quoted = quoteTerminalArg(evil);
    assert.ok(quoted.startsWith('"') && quoted.endsWith('"'), `must quote metacharacter arg: ${evil}`);
    const chain = splitCommandChain(`cat ${quoted}`);
    assert.equal(chain.length, 1, `must stay a single command segment for: ${evil}`);
    const pipe = splitCommandPipeline(chain[0].segment);
    assert.equal(pipe.length, 1, `must stay a single pipeline segment for: ${evil}`);
  }
});
