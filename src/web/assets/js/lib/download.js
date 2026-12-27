/**
 * Browser & Desktop WebView file download and RFC-4180 CSV export utilities.
 */
const BLOB_REVOKE_DELAY_MS = 60_000;

export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  // WKWebView / WebView2 stream blob downloads asynchronously via native WKDownload;
  // keep the object URL alive long enough for large files to finish saving to disk.
  setTimeout(() => URL.revokeObjectURL(url), BLOB_REVOKE_DELAY_MS);
}

export function downloadText(content, filename, mime = 'text/plain;charset=utf-8') {
  downloadBlob(new Blob([content], { type: mime }), filename);
}

function csvCell(val) {
  const s = String(val ?? '');
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/**
 * Exports rows to UTF-8 BOM CSV for clean Excel & LibreOffice import.
 * @param {string} filename
 * @param {Array<{ header: string, value: (row: any) => any }>} columns
 * @param {Array<any>} rows
 */
export function exportCsv(filename, columns, rows) {
  const head = columns.map((c) => csvCell(c.header)).join(',');
  const lines = rows.map((row) => columns.map((c) => csvCell(c.value(row))).join(','));
  const content = `\uFEFF${[head, ...lines].join('\r\n')}\r\n`;
  downloadText(content, filename, 'text/csv;charset=utf-8');
}
