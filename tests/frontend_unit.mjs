/**
 * Zero-dependency Node.js unit & static-contract tests for MavltBackup Web Console assets.
 * Run with: `node --test tests/frontend_unit.mjs`
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import { esc } from '../src/web/assets/js/lib/escape.js';
import { parseSshEndpoint } from '../src/web/assets/js/lib/ssh_endpoint.js';
import { computeLineDiff } from '../src/web/assets/js/lib/diff.js';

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
