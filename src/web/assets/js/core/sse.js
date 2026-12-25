/**
 * Managed Server-Sent Events (SSE) stream client with exponential backoff,
 * session-generation fencing, and clean abort on lock / pagehide.
 */
export function createSseClient({
  isUnlocked,
  hasActiveSession,
  getSessionGen,
  getSessionHeaders,
  onEvent,
  onUnauthorized,
  onSessionCheck,
  getElements,
}) {
  let abortCtrl = null;
  let retryTimer = null;

  function stop() {
    if (retryTimer) {
      clearTimeout(retryTimer);
      retryTimer = null;
    }
    if (abortCtrl) {
      abortCtrl.abort();
      abortCtrl = null;
    }
  }

  function isActive() {
    return Boolean(abortCtrl || retryTimer);
  }

  function connect(retryMs = 2000) {
    stop();
    if (!isUnlocked() || !hasActiveSession()) return;

    const myGen = getSessionGen();
    const { dot, txt } = getElements();
    const controller = new AbortController();
    abortCtrl = controller;
    const headers = getSessionHeaders({ Accept: 'text/event-stream', 'X-MavltBackup-Background': '1' });

    (async () => {
      try {
        const resp = await fetch('/api/events', {
          headers,
          credentials: 'same-origin',
          cache: 'no-store',
          signal: controller.signal,
        });
        if (myGen !== getSessionGen() || !isUnlocked()) return;
        if (resp.status === 401) {
          dot?.classList.remove('ok');
          if (txt) txt.textContent = '会话已失效';
          onUnauthorized();
          return;
        }
        if (!resp.ok || !resp.body) throw new Error(`HTTP ${resp.status}`);

        dot?.classList.add('ok');
        if (txt) txt.textContent = '运行中';
        retryMs = 2000;

        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buf = '';
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (myGen !== getSessionGen() || !isUnlocked()) break;
          buf += decoder.decode(value, { stream: true });
          const frames = buf.split(/\r?\n\r?\n/);
          buf = frames.pop() || '';
          for (const frame of frames) {
            if (myGen !== getSessionGen() || !isUnlocked()) return;
            const dataLines = [];
            for (const line of frame.split(/\r?\n/)) {
              if (line.startsWith('data:')) dataLines.push(line.slice(5).trimStart());
            }
            if (!dataLines.length) continue;
            try {
              onEvent(JSON.parse(dataLines.join('\n')));
            } catch {}
          }
        }
        if (myGen !== getSessionGen() || !isUnlocked()) return;
        throw new Error('stream closed');
      } catch {
        if (controller.signal.aborted || myGen !== getSessionGen() || !isUnlocked()) return;
        abortCtrl = null;
        dot?.classList.remove('ok');
        if (txt) txt.textContent = '服务重连中…';
        const nextDelay = Math.min(retryMs * 1.5, 10000);
        retryTimer = setTimeout(() => {
          retryTimer = null;
          if (!document.hidden && !document.body.inert) connect(nextDelay);
        }, retryMs);
        onSessionCheck();
      }
    })();
  }

  return { connect, stop, isActive };
}
