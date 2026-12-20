/**
 * Strict SSH connection-string parser shared by Job Editor and Server Wizard.
 *
 * Parses formats such as:
 * - `ssh -i ~/.ssh/id_ed25519 -p 2222 ops@192.0.2.10`
 * - `ssh -p 2222 ops@[2001:db8::1]`
 * - `ops@192.0.2.10:2222`
 * - `192.0.2.10:2222`
 *
 * Security invariant: NEVER extracts or populates passwords from pasted text.
 */
export function parseSshEndpoint(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;

  let text = trimmed.replace(/^ssh\s+/i, '').trim();
  let port = null;
  let keyPath = null;
  let username = null;

  const pFlag = text.match(/(?:^|\s)-p\s*(\d{1,5})(?:\s|$)/);
  if (pFlag) {
    port = Number(pFlag[1]);
    text = text.replace(pFlag[0], ' ').trim();
  }
  const iFlag = text.match(/(?:^|\s)-i\s+("[^"]+"|'[^']+'|\S+)(?:\s|$)/);
  if (iFlag) {
    keyPath = iFlag[1].replace(/^["']|["']$/g, '');
    text = text.replace(iFlag[0], ' ').trim();
  }

  const rawParts = text.split(/\s+/).filter(Boolean);
  const parts = [];
  for (let i = 0; i < rawParts.length; i += 1) {
    const tok = rawParts[i];
    if (tok.startsWith('-')) {
      if (['-o', '-l', '-J', '-F', '-b', '-c', '-m', '-L', '-R', '-D'].includes(tok) && i + 1 < rawParts.length) {
        if (tok === '-l') username = rawParts[i + 1];
        i += 1;
      }
      continue;
    }
    parts.push(tok);
  }

  let hostPart = parts.find((t) => t.includes('@') || t.includes('.') || t.includes(':')) || parts[0] || '';
  if (!username && parts.length >= 2 && !parts[0].includes('@') && !parts[0].startsWith('-') && !parts[1].startsWith('-')) {
    hostPart = parts[0];
    username = parts[1];
  }

  if (hostPart.includes('@')) {
    const idx = hostPart.lastIndexOf('@');
    username = hostPart.slice(0, idx).trim() || username;
    hostPart = hostPart.slice(idx + 1).trim();
  }

  // Handle IPv6 bracketed `[2001:db8::1]:2222` or `[2001:db8::1]`
  const v6Match = hostPart.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
  if (v6Match) {
    hostPart = v6Match[1].trim();
    if (v6Match[2]) port = Number(v6Match[2]);
  } else if (!hostPart.startsWith('[') && (hostPart.match(/:/g) || []).length === 1) {
    const [h, p] = hostPart.split(':');
    if (/^\d{1,5}$/.test(p)) {
      hostPart = h.trim();
      port = Number(p);
    }
  }

  const validPort = port !== null && Number.isInteger(port) && port >= 1 && port <= 65535 ? String(port) : null;
  const host = hostPart && !hostPart.startsWith('-') ? hostPart : null;
  if (!host && !username && !validPort && !keyPath) return null;

  return { host, port: validPort, username, keyPath };
}
