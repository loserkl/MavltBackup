/**
 * Browser & Desktop WebView file download utilities.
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
