#!/usr/bin/env node
/**
 * Builds a lightweight (~180 KiB) SHA-256 verified Web UI hot-update bundle and manifest
 * from the exact asset allowlist declared in `src/web/assets.rs`.
 *
 * Output files (in `--out-dir`, default `dist-hot`):
 *   - `mavltbackup-hot-<version>.json.gz`
 *   - `mavltbackup-update.json` (uses relative bundle URL so the exact same manifest works on
 *     GitHub Releases, Gitee Releases, and any custom HTTPS mirror)
 *
 * Usage:
 *   node scripts/build-hot-update.mjs [--version 0.5.2] [--min-core 0.5.2] [--notes "..."] [--out-dir artifacts]
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function parseArgs(argv) {
  const opts = {
    version: '',
    minCore: '',
    notes: '',
    outDir: path.join(ROOT, 'dist-hot'),
    releaseUrl: '',
    signKey: process.env.MAVLTBACKUP_HOT_UPDATE_SIGNING_KEY || '',
    requireSigned: false,
    keygenOut: '',
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--version' && argv[i + 1]) {
      opts.version = argv[++i].trim().replace(/^v/i, '');
    } else if (arg === '--min-core' && argv[i + 1]) {
      opts.minCore = argv[++i].trim().replace(/^v/i, '');
    } else if (arg === '--notes' && argv[i + 1]) {
      opts.notes = argv[++i];
    } else if (arg === '--out-dir' && argv[i + 1]) {
      opts.outDir = path.resolve(argv[++i]);
    } else if (arg === '--release-url' && argv[i + 1]) {
      opts.releaseUrl = argv[++i].trim();
    } else if (arg === '--sign-key' && argv[i + 1]) {
      opts.signKey = argv[++i].trim();
    } else if (arg === '--require-signed') {
      opts.requireSigned = true;
    } else if (arg === '--keygen' && argv[i + 1]) {
      opts.keygenOut = path.resolve(argv[++i]);
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node scripts/build-hot-update.mjs [--version <ver>] [--min-core <ver>] [--notes <text>] [--out-dir <dir>] [--release-url <https-url>] [--sign-key <ed25519-pem-path>] [--require-signed] [--keygen <out-pem-path>]',
      );
      process.exit(0);
    }
  }
  return opts;
}

function generateOfflineKeypair(outPath) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const rawPub32 = spkiDer.subarray(spkiDer.length - 32);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, privPem, { mode: 0o600 });
  console.log(`Generated offline Ed25519 signing key (0600): ${outPath}`);
  console.log(`MAVLTBACKUP_HOT_UPDATE_PUBKEY=${rawPub32.toString('hex')}`);
}

function signHotUpdateEd25519(signKeyInput, version, minCore, sha256Hex) {
  const trimmed = String(signKeyInput || '').trim();
  if (!trimmed) return null;
  const pem = trimmed.includes('BEGIN PRIVATE KEY')
    ? trimmed
    : fs.readFileSync(path.resolve(trimmed), 'utf8');
  const keyObj = crypto.createPrivateKey(pem);
  const canonical = Buffer.from(
    `mavltbackup-hot-update-v1\n${version}\n${minCore}\n${sha256Hex.toLowerCase()}\n`,
    'utf8',
  );
  return crypto.sign(null, canonical, keyObj).toString('base64');
}

function readCargoVersion() {
  const toml = fs.readFileSync(path.join(ROOT, 'Cargo.toml'), 'utf8');
  const m = toml.match(/^version\s*=\s*"([^"]+)"/m);
  if (!m) {
    throw new Error('Failed to parse version from Cargo.toml');
  }
  return m[1];
}

function parseAssetManifestKeys() {
  const src = fs.readFileSync(path.join(ROOT, 'src/web/assets.rs'), 'utf8');
  const keys = ['index.html'];

  const extractBlock = (fnName, prefix) => {
    const re = new RegExp(`static_asset_lookup!\\(${fnName},\\s*"${prefix}",([\\s\\S]*?)\\);`);
    const match = src.match(re);
    if (!match) {
      throw new Error(`Could not locate static_asset_lookup!(${fnName}, ...) in src/web/assets.rs`);
    }
    const pairRe = /"([^"]+)"\s*=>\s*"([^"]+)"/g;
    let m;
    while ((m = pairRe.exec(match[1])) !== null) {
      keys.push(`${prefix}/${m[1]}`);
    }
  };

  extractBlock('lookup_css', 'css');
  extractBlock('lookup_js', 'js');
  return keys;
}

function extractChangelogNotes(version) {
  try {
    const md = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
    const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`## \\[${escaped}\\][^\\n]*\\n([\\s\\S]*?)(?=\\n## \\[|$)`);
    const m = md.match(re);
    if (!m) return '';
    const bullets = m[1]
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.startsWith('- '))
      .slice(0, 6)
      .map((l) => l.replace(/\*\*/g, '').replace(/`([^`]+)`/g, '$1'));
    return bullets.join('\n');
  } catch {
    return '';
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.keygenOut) {
    generateOfflineKeypair(opts.keygenOut);
    return;
  }
  const cargoVersion = readCargoVersion();
  const version = opts.version || cargoVersion;
  const minCore = opts.minCore || cargoVersion;
  const notes = opts.notes.trim() || extractChangelogNotes(version) || `MarkBackup v${version} 在线界面热更新`;

  const keys = parseAssetManifestKeys();
  const files = {};
  let rawBytes = 0;

  for (const key of keys) {
    const diskPath = path.join(ROOT, 'src/web/assets', key);
    if (!fs.existsSync(diskPath)) {
      throw new Error(`Missing declared console asset: ${diskPath}`);
    }
    const content = fs.readFileSync(diskPath, 'utf8');
    if (key === 'index.html' && !content.includes('<!--VP_CSRF_META-->')) {
      throw new Error('index.html is missing required <!--VP_CSRF_META--> placeholder');
    }
    files[key] = content;
    rawBytes += Buffer.byteLength(content, 'utf8');
  }

  const bundlePayload = {
    schema_version: 1,
    version,
    min_core_version: minCore,
    notes,
    files,
  };
  const jsonBuf = Buffer.from(JSON.stringify(bundlePayload), 'utf8');
  const gzBuf = zlib.gzipSync(jsonBuf, { level: 9 });
  const sha256 = crypto.createHash('sha256').update(gzBuf).digest('hex');

  const signatureEd25519 = signHotUpdateEd25519(opts.signKey, version, minCore, sha256);
  if (opts.requireSigned && !signatureEd25519) {
    throw new Error(
      'Missing Ed25519 hot-update signing key (--require-signed): set MAVLTBACKUP_HOT_UPDATE_SIGNING_KEY or --sign-key',
    );
  }

  const bundleFilename = `mavltbackup-hot-${version}.json.gz`;
  const manifestFilename = 'mavltbackup-update.json';
  const manifest = {
    schema_version: 1,
    version,
    min_core_version: minCore,
    published_at: new Date().toISOString(),
    notes,
    full_release_url: opts.releaseUrl || `https://github.com/loserkl/MavltBackup/releases/tag/v${version}`,
    hot_bundle: {
      filename: bundleFilename,
      url: bundleFilename,
      sha256,
      ...(signatureEd25519 ? { signature_ed25519: signatureEd25519 } : {}),
      size_bytes: gzBuf.byteLength,
      file_count: keys.length,
    },
  };

  fs.mkdirSync(opts.outDir, { recursive: true });
  const bundleOut = path.join(opts.outDir, bundleFilename);
  const manifestOut = path.join(opts.outDir, manifestFilename);
  fs.writeFileSync(bundleOut, gzBuf);
  fs.writeFileSync(manifestOut, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  console.log(`Built MarkBackup hot-update bundle v${version} (min_core=v${minCore}):`);
  console.log(`  Files:    ${keys.length} (${(rawBytes / 1024).toFixed(1)} KiB raw -> ${(gzBuf.byteLength / 1024).toFixed(1)} KiB gzip)`);
  console.log(`  SHA-256:  ${sha256}`);
  console.log(`  Ed25519:  ${signatureEd25519 ? 'signed' : 'UNSIGNED (set --sign-key or MAVLTBACKUP_HOT_UPDATE_SIGNING_KEY for official release)'}`);
  console.log(`  Bundle:   ${bundleOut}`);
  console.log(`  Manifest: ${manifestOut}`);
}

main();
