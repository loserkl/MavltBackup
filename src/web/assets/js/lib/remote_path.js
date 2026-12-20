/**
 * Pure, zero-DOM cross-platform remote path utilities for Linux (POSIX) and Windows (Win32-OpenSSH SFTP).
 *
 * Canonical Win32-OpenSSH SFTP path format (matches `src/common/windows_path.rs` exactly):
 * - Virtual drive root:  `/`
 * - Drive root:          `/C:/` (keeps trailing slash because bare `C:` means CWD on Win32)
 * - Nested path:         `/C:/Backups/sql`
 *
 * Display format for Windows users:
 * - `/`               -> `此电脑` (or `/` in breadcrumb root)
 * - `/C:/`            -> `C:\`
 * - `/C:/Backups/sql` -> `C:\Backups\sql`
 */

export function isWindowsOs(osOrObj) {
  if (!osOrObj) return false;
  if (typeof osOrObj === 'string') return osOrObj.toLowerCase() === 'windows';
  return String(osOrObj.os || '').toLowerCase() === 'windows';
}

export function looksLikeWindowsPath(raw) {
  const s = String(raw || '').trim();
  if (!s) return false;
  if (/^\/?[a-zA-Z]:(?:[\\/]|$)/.test(s)) return true;
  if (s.includes('\\')) return true;
  return false;
}

/**
 * Normalizes a Windows path (`D:\Backups`, `D:/Backups`, `/D:/Backups`, `/`) into canonical
 * Win32-OpenSSH SFTP wire format (`/`, `/D:/`, `/D:/Backups`).
 * Returns `null` if invalid (UNC, device prefix, traversal `..`, ADS `:`, invalid drive).
 */
export function normalizeClientWindowsPath(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed || trimmed === '/' || trimmed === '\\') return '/';
  if (trimmed === '.' || trimmed === '~') return trimmed;
  if (trimmed.includes('\0') || trimmed.includes('\r') || trimmed.includes('\n')) return null;
  if (trimmed.startsWith('\\\\') || trimmed.startsWith('//')) return null;

  let rest = trimmed.replace(/\\/g, '/');
  if (rest.startsWith('/')) rest = rest.slice(1);
  if (rest.length < 2 || rest[1] !== ':' || !/^[a-zA-Z]$/.test(rest[0])) return null;

  const drive = rest[0].toUpperCase();
  const afterDrive = rest.slice(2);
  if (afterDrive && !afterDrive.startsWith('/')) return null; // Reject drive-relative `C:foo`

  const segments = [];
  for (const seg of afterDrive.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') return null;
    if (seg.includes(':')) return null; // Block NTFS Alternate Data Streams
    segments.push(seg);
  }
  if (!segments.length) return `/${drive}:/`;
  return `/${drive}:/${segments.join('/')}`;
}

export function normalizeClientPosixPath(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return '/';
  if (trimmed === '.' || trimmed === '~') return trimmed;
  if (!trimmed.startsWith('/') || trimmed.includes('\0') || trimmed.includes('\r') || trimmed.includes('\n')) {
    return null;
  }
  const parts = trimmed.split('/');
  if (parts.includes('..')) return null;
  const clean = parts.filter((p) => p && p !== '.');
  return clean.length ? `/${clean.join('/')}` : '/';
}

export function normalizeClientRemotePath(os, raw) {
  return isWindowsOs(os) ? normalizeClientWindowsPath(raw) : normalizeClientPosixPath(raw);
}

export function isValidClientRemotePath(os, raw, { allowRelativeHome = false } = {}) {
  const s = String(raw ?? '').trim();
  if (!s) return false;
  if (allowRelativeHome && (s === '.' || s === '~')) return true;
  const norm = normalizeClientRemotePath(os, s);
  if (!norm) return false;
  if (!allowRelativeHome && (norm === '.' || norm === '~')) return false;
  return true;
}

export function formatClientDisplayPath(os, canonical) {
  const s = String(canonical ?? '').trim();
  if (!isWindowsOs(os)) return s || '/';
  if (!s || s === '/') return '/';
  if (s === '.' || s === '~') return s;
  const norm = normalizeClientWindowsPath(s);
  if (!norm || norm === '/') return s;
  const inner = norm.slice(1); // `C:/` or `C:/Backups/sql`
  return inner.replace(/\//g, '\\');
}

export function joinClientRemotePath(os, dir, name) {
  const cleanName = String(name || '').replace(/^[\\/]+|[\\/]+$/g, '');
  if (!isWindowsOs(os)) {
    const base = String(dir || '/').replace(/\/+$/, '');
    return base ? `${base}/${cleanName}` : `/${cleanName}`;
  }
  const normDir = normalizeClientWindowsPath(dir) || '/';
  if (normDir === '/') {
    return normalizeClientWindowsPath(cleanName) || `/${cleanName}`;
  }
  if (normDir.endsWith('/')) return `${normDir}${cleanName}`;
  return `${normDir}/${cleanName}`;
}

export function parentClientRemotePath(os, path) {
  if (!isWindowsOs(os)) {
    const cur = String(path || '/').replace(/\/+$/, '');
    if (!cur || cur === '/') return '/';
    const idx = cur.lastIndexOf('/');
    return idx <= 0 ? '/' : cur.slice(0, idx);
  }
  const norm = normalizeClientWindowsPath(path);
  if (!norm || norm === '/') return '/';
  // Drive root `/C:/` -> virtual drive list `/`
  if (/^\/[A-Z]:\/$/.test(norm)) return '/';
  const idx = norm.lastIndexOf('/');
  // Direct child of drive root `/C:/Backups` -> `/C:/`
  if (idx <= 3) return `${norm.slice(0, 3)}/`;
  return norm.slice(0, idx);
}

export function withinClientRoot(os, path, root) {
  if (!isWindowsOs(os)) {
    const p = normalizeClientPosixPath(path);
    const r = normalizeClientPosixPath(root);
    if (!p || !r) return false;
    if (r === '/') return p.startsWith('/');
    return p === r || p.startsWith(`${r}/`);
  }
  const p = normalizeClientWindowsPath(path);
  const r = normalizeClientWindowsPath(root);
  if (!p || !r || p === '.' || p === '~' || r === '.' || r === '~') return false;
  if (r === '/') return true;
  const pl = p.toLowerCase();
  const rl = r.toLowerCase();
  if (pl === rl) return true;
  const prefix = rl.endsWith('/') ? rl : `${rl}/`;
  return pl.startsWith(prefix);
}

/**
 * Splits a remote path into clickable breadcrumb segments `{ label, path }`.
 */
export function breadcrumbSegmentsForOs(os, path) {
  if (!isWindowsOs(os)) {
    const clean = String(path || '/');
    const segs = clean.split('/').filter(Boolean);
    let acc = '';
    const out = [{ label: '/', path: '/' }];
    for (const seg of segs) {
      acc += `/${seg}`;
      out.push({ label: seg, path: acc });
    }
    return out;
  }
  const norm = normalizeClientWindowsPath(path) || '/';
  const out = [{ label: '磁盘列表', path: '/' }];
  if (norm === '/' || norm === '.' || norm === '~') return out;
  const drive = norm.slice(1, 3); // `C:`
  const drivePath = `/${drive}/`;
  out.push({ label: `${drive}\\`, path: drivePath });
  const tail = norm.slice(drivePath.length);
  let acc = drivePath;
  for (const seg of tail.split('/').filter(Boolean)) {
    acc = acc.endsWith('/') ? `${acc}${seg}` : `${acc}/${seg}`;
    out.push({ label: seg, path: acc });
  }
  return out;
}
