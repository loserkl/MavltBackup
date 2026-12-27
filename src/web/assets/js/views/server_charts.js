/**
 * Pure-SVG server telemetry visualization components & interactive crosshair hover engine.
 * Zero external charting libraries; strict CSP compliant (no inline event handlers).
 */
import { esc, fmtBytes, fmtSpeed, pad2 } from '../formatters.js';
import { displayName, maskText, privateText } from '../privacy.js';

const chartPayloads = new Map();
let hoverBoundTarget = null;

export function clearTelemetryChartCache() {
  chartPayloads.clear();
}

function fmtClock(tsMs) {
  if (!tsMs || !Number.isFinite(tsMs)) return '—';
  const d = new Date(tsMs);
  if (Number.isNaN(d.getTime())) return '—';
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

function fmtGbFromMbLocal(mb) {
  const n = Number(mb || 0);
  if (n >= 1024) return `${(n / 1024).toFixed(1)} GB`;
  return `${Math.round(n)} MB`;
}

function fmtKbHumanLocal(kb) {
  const n = Number(kb || 0);
  if (n <= 0) return '0 B';
  return fmtBytes(n * 1024);
}

function usageTone(pct) {
  const v = Number(pct || 0);
  if (v >= 90) return 'err';
  if (v >= 75) return 'warn';
  return 'ok';
}

function niceByteRateCeil(v) {
  const raw = Math.max(1024, Number(v) || 0);
  const units = [1024, 1024 * 1024, 1024 * 1024 * 1024];
  let unit = 1024;
  for (const u of units) {
    if (raw >= u) unit = u;
  }
  const scaled = raw / unit;
  const steps = [1, 2, 4, 5, 8, 10, 16, 20, 25, 40, 50, 80, 100, 200, 400, 500, 800, 1024];
  const hit = steps.find((s) => s >= scaled) || Math.ceil(scaled / 100) * 100;
  return hit * unit;
}

function niceCeil(v, minFloor = 10) {
  const raw = Math.max(minFloor, Number(v) || 0);
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const norm = raw / mag;
  const step = norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 5 ? 5 : 10;
  return step * mag;
}

function smoothPath(coords, minY = -Infinity, maxY = Infinity) {
  if (!coords.length) return '';
  if (coords.length === 1) return `M ${coords[0].x.toFixed(1)} ${coords[0].y.toFixed(1)}`;
  const clamp = (y) => Math.max(minY, Math.min(maxY, y));
  let d = `M ${coords[0].x.toFixed(1)} ${coords[0].y.toFixed(1)}`;
  for (let i = 0; i < coords.length - 1; i++) {
    const p0 = coords[Math.max(0, i - 1)];
    const p1 = coords[i];
    const p2 = coords[i + 1];
    const p3 = coords[Math.min(coords.length - 1, i + 2)];
    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = clamp(p1.y + (p2.y - p0.y) / 6);
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = clamp(p2.y - (p3.y - p1.y) / 6);
    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

function seriesStats(arr) {
  const vals = (arr || []).filter((v) => v != null && Number.isFinite(Number(v))).map(Number);
  if (!vals.length) return null;
  const cur = vals[vals.length - 1];
  const avg = vals.reduce((s, x) => s + x, 0) / vals.length;
  const max = Math.max(...vals);
  return { cur, avg, max };
}

/**
 * Renders the full-width interactive multi-metric Time-Series Chart panel.
 */
export function renderTelemetryTrendPanel({
  serverId,
  metric,
  windowLimit,
  hist,
  netH,
  diskH,
  loading = false,
}) {
  const mode = ['resources', 'network', 'diskio', 'conn'].includes(metric) ? metric : 'resources';
  const win = Number(windowLimit) || 60;
  const uid = `srv_chart_${String(serverId || 'x').replace(/[^a-zA-Z0-9_-]/g, '')}_${mode}`;

  let series = [];
  let timestamps = [];
  let yMax = 100;
  let yFmt = (v) => `${Math.round(v)}%`;
  let valFmt = (v) => `${Number(v).toFixed(1)}%`;
  let emptyHint = '再采集 1 次或开启自动刷新，即可绘制实时趋势曲线';

  if (mode === 'resources') {
    const cpu = (hist?.cpu || []).slice(-win);
    const mem = (hist?.mem || []).slice(-win);
    const disk = (hist?.disk || []).slice(-win);
    timestamps = (hist?.ts || []).slice(-Math.max(cpu.length, mem.length, disk.length));
    yMax = 100;
    yFmt = (v) => `${Math.round(v)}%`;
    valFmt = (v) => `${Number(v).toFixed(1)}%`;
    const diskHasVals = disk.some((v) => v != null);
    series = [
      { key: 'cpu', label: 'CPU', color: 'var(--indigo)', fill: 'var(--indigo)', data: cpu, fmt: valFmt },
      { key: 'mem', label: '内存', color: 'var(--chart-cyan)', fill: 'var(--chart-cyan)', data: mem, fmt: valFmt },
      ...(diskHasVals ? [{ key: 'disk', label: '磁盘最高', color: 'var(--chart-warn)', fill: 'var(--chart-warn)', data: disk, fmt: valFmt, dashed: true }] : []),
    ];
  } else if (mode === 'network') {
    const rx = (netH?.rxSeries || []).slice(-win);
    const tx = (netH?.txSeries || []).slice(-win);
    timestamps = (netH?.tsSeries || []).slice(-Math.max(rx.length, tx.length));
    const peak = Math.max(1024, ...rx, ...tx);
    yMax = niceByteRateCeil(peak * 1.12);
    yFmt = (v) => fmtSpeed(v);
    valFmt = (v) => fmtSpeed(v);
    emptyHint = '网络吞吐需要连续 2 次采样计算差值（可点击刷新或开启自动刷新）';
    series = [
      { key: 'rx', label: '入站 RX', color: 'var(--indigo)', fill: 'var(--indigo)', data: rx, fmt: valFmt },
      { key: 'tx', label: '出站 TX', color: 'var(--ok-dot)', fill: 'var(--ok-dot)', data: tx, fmt: valFmt },
    ];
  } else if (mode === 'diskio') {
    const r = (diskH?.readSeries || []).slice(-win);
    const w = (diskH?.writeSeries || []).slice(-win);
    timestamps = (diskH?.tsSeries || []).slice(-Math.max(r.length, w.length));
    const peak = Math.max(1024, ...r, ...w);
    yMax = niceByteRateCeil(peak * 1.12);
    yFmt = (v) => fmtSpeed(v);
    valFmt = (v) => fmtSpeed(v);
    emptyHint = '磁盘 I/O 吞吐需要连续 2 次采样计算差值（开启自动刷新可实时观测）';
    series = [
      { key: 'read', label: '读取 Read', color: 'var(--chart-violet)', fill: 'var(--chart-violet)', data: r, fmt: valFmt },
      { key: 'write', label: '写入 Write', color: 'var(--chart-warn)', fill: 'var(--chart-warn)', data: w, fmt: valFmt },
    ];
  } else {
    const tcp = (hist?.tcp || []).slice(-win);
    const lat = (hist?.latency || []).slice(-win);
    timestamps = (hist?.ts || []).slice(-Math.max(tcp.length, lat.length));
    const peak = Math.max(
      10,
      ...tcp.filter((v) => v != null).map(Number),
      ...lat.filter((v) => v != null).map(Number),
    );
    yMax = niceCeil(peak * 1.15, 10);
    yFmt = (v) => `${Math.round(v)}`;
    emptyHint = '持续采样后将呈现 TCP 活跃连接与 SSH 探测延迟曲线';
    series = [
      { key: 'tcp', label: 'TCP 活跃连接', color: 'var(--indigo)', fill: 'var(--indigo)', data: tcp, fmt: (v) => `${Math.round(v)} 条` },
      { key: 'lat', label: 'SSH 延迟', color: 'var(--ok-dot)', fill: 'var(--ok-dot)', data: lat, fmt: (v) => `${Math.round(v)} ms` },
    ];
  }

  const maxLen = Math.max(0, ...series.map((s) => s.data.length));
  const primaryStats = seriesStats(series[0]?.data);
  const secondaryStats = seriesStats(series[1]?.data);

  const summaryHtml = primaryStats
    ? `<div class="srv-chart-stats num">
        <span><i class="srv-ch-dot" style="background:${series[0].color}"></i>${esc(series[0].label)} 当前 <strong>${esc(series[0].fmt(primaryStats.cur))}</strong> · 均 ${esc(series[0].fmt(primaryStats.avg))} · 峰 ${esc(series[0].fmt(primaryStats.max))}</span>
        ${secondaryStats && series[1] ? `<span><i class="srv-ch-dot" style="background:${series[1].color}"></i>${esc(series[1].label)} 当前 <strong>${esc(series[1].fmt(secondaryStats.cur))}</strong> · 峰 ${esc(series[1].fmt(secondaryStats.max))}</span>` : ''}
      </div>`
    : '';

  let bodyHtml = '';
  if (maxLen < 2) {
    bodyHtml = `
      <div class="srv-chart-empty">
        <span class="muted">${esc(emptyHint)}</span>
        <button type="button" class="btn btn-soft btn-xs ${loading ? 'is-loading' : ''}" data-action="srv-refresh-metrics" data-id="${esc(serverId)}" ${loading ? 'disabled' : ''}>再采一次</button>
      </div>`;
  } else {
    const W = 720;
    const H = 144;
    const padL = 4;
    const padR = 6;
    const padT = 8;
    const padB = 6;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const clampY = (y) => Math.max(padT, Math.min(padT + plotH, y));

    const gridSteps = [1, 0.75, 0.5, 0.25, 0];
    const gridSvg = gridSteps
      .map((frac) => {
        const y = padT + plotH * (1 - frac);
        return `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="var(--line)" stroke-width="1" ${frac > 0 && frac < 1 ? 'stroke-dasharray="3 3"' : ''}/>`;
      })
      .join('');

    const yAxisHtml = gridSteps
      .map((frac) => `<span>${esc(yFmt(yMax * frac))}</span>`)
      .join('');

    const defsSvg = series
      .filter((s) => !s.dashed)
      .map(
        (s, idx) => `
        <linearGradient id="${uid}_g${idx}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${s.fill}" stop-opacity="0.22"/>
          <stop offset="100%" stop-color="${s.fill}" stop-opacity="0.01"/>
        </linearGradient>`,
      )
      .join('');

    const seriesCoords = series.map((s) => {
      const len = s.data.length;
      const offset = maxLen - len;
      const pts = [];
      for (let i = 0; i < len; i++) {
        const raw = s.data[i];
        if (raw == null || !Number.isFinite(Number(raw))) continue;
        const idx = offset + i;
        const x = padL + (idx / Math.max(1, maxLen - 1)) * plotW;
        const v = Math.max(0, Number(raw));
        const y = clampY(padT + plotH - (Math.min(v, yMax) / Math.max(1e-6, yMax)) * plotH);
        pts.push({ x, y, v, idx });
      }
      return pts;
    });

    const pathsSvg = series
      .map((s, sIdx) => {
        const coords = seriesCoords[sIdx];
        if (!coords.length) return '';
        const lineD = smoothPath(coords, padT, padT + plotH);
        const baseY = (padT + plotH).toFixed(1);
        const areaD = !s.dashed
          ? `${lineD} L ${coords[coords.length - 1].x.toFixed(1)} ${baseY} L ${coords[0].x.toFixed(1)} ${baseY} Z`
          : '';
        const last = coords[coords.length - 1];
        return `
          ${areaD ? `<path d="${areaD}" fill="url(#${uid}_g${sIdx})"/>` : ''}
          <path d="${lineD}" fill="none" stroke="${s.color}" stroke-width="${s.dashed ? '1.5' : '2'}" vector-effect="non-scaling-stroke" ${s.dashed ? 'stroke-dasharray="4 3"' : ''} stroke-linecap="round" stroke-linejoin="round"/>`;
      })
      .join('');

    const endDotsHtml = series
      .map((s, sIdx) => {
        const coords = seriesCoords[sIdx];
        if (!coords.length) return '';
        const last = coords[coords.length - 1];
        const leftPct = ((last.x / W) * 100).toFixed(2);
        const topPct = ((last.y / H) * 100).toFixed(2);
        return `<span class="srv-ch-end-dot" style="left:${leftPct}%;top:${topPct}%;background:${s.color}"></span>`;
      })
      .join('');

    const labelIdxs = Array.from(
      new Set([
        0,
        Math.floor((maxLen - 1) * 0.33),
        Math.floor((maxLen - 1) * 0.66),
        maxLen - 1,
      ]),
    );
    const xAxisHtml = labelIdxs
      .map((idx) => {
        const tsVal = timestamps[idx];
        return `<span>${esc(tsVal ? fmtClock(tsVal) : `#${idx + 1}`)}</span>`;
      })
      .join('');

    // Store hover payload keyed by uid (zero inline handlers; bounded cache size)
    if (chartPayloads.size >= 32 && !chartPayloads.has(uid)) {
      const oldest = chartPayloads.keys().next().value;
      if (oldest) chartPayloads.delete(oldest);
    }
    chartPayloads.set(uid, {
      W,
      H,
      padL,
      padR,
      padT,
      plotW,
      plotH,
      maxLen,
      timestamps,
      series: series.map((s, idx) => ({
        label: s.label,
        color: s.color,
        fmt: s.fmt,
        coords: seriesCoords[idx],
      })),
    });

    const dotsHtml = series
      .map(
        (s, idx) =>
          `<span class="srv-ch-hover-dot" data-series-idx="${idx}" style="display:none;background:${s.color}"></span>`,
      )
      .join('');

    bodyHtml = `
      <div class="srv-chart-frame">
        <div class="srv-ch-y-axis num">${yAxisHtml}</div>
        <div class="srv-chart-plot-col">
          <div class="srv-chart-stage" data-chart-key="${esc(uid)}">
            <svg class="srv-trend-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="服务器监控趋势图">
              <defs>${defsSvg}</defs>
              ${gridSvg}
              ${pathsSvg}
              <line class="srv-ch-crosshair" x1="0" y1="${padT}" x2="0" y2="${padT + plotH}" stroke="var(--ink-3)" stroke-width="1" vector-effect="non-scaling-stroke" stroke-dasharray="3 2" style="display:none"/>
            </svg>
            ${endDotsHtml}
            ${dotsHtml}
            <div class="srv-ch-tooltip" style="display:none"></div>
          </div>
          <div class="srv-ch-x-axis num">${xAxisHtml}</div>
        </div>
      </div>`;
  }

  return `
    <div class="panel-box srv-trend-panel">
      <div class="panel-head srv-trend-head">
        <div class="srv-trend-head-l">
          <span>实时趋势</span>
          <div class="srv-seg-tabs" role="tablist">
            <button type="button" class="srv-seg-btn ${mode === 'resources' ? 'active' : ''}" data-action="srv-chart-metric" data-val="resources">综合资源</button>
            <button type="button" class="srv-seg-btn ${mode === 'network' ? 'active' : ''}" data-action="srv-chart-metric" data-val="network">网络吞吐</button>
            <button type="button" class="srv-seg-btn ${mode === 'diskio' ? 'active' : ''}" data-action="srv-chart-metric" data-val="diskio">磁盘 I/O</button>
            <button type="button" class="srv-seg-btn ${mode === 'conn' ? 'active' : ''}" data-action="srv-chart-metric" data-val="conn">连接与延迟</button>
          </div>
        </div>
        <div class="srv-trend-head-r">
          <div class="srv-win-pills">
            <button type="button" class="srv-win-btn ${win <= 24 ? 'active' : ''}" data-action="srv-chart-window" data-val="24">24点</button>
            <button type="button" class="srv-win-btn ${win > 24 && win <= 60 ? 'active' : ''}" data-action="srv-chart-window" data-val="60">60点</button>
            <button type="button" class="srv-win-btn ${win > 60 ? 'active' : ''}" data-action="srv-chart-window" data-val="120">120点</button>
          </div>
          <span class="muted num" style="font-size:11px">${maxLen} 样本</span>
        </div>
      </div>
      ${summaryHtml}
      ${bodyHtml}
    </div>`;
}

/**
 * Delegated zero-leak interactive crosshair hover listener on the server ops stage.
 */
export function bindTelemetryChartHover(stageEl) {
  if (!stageEl || hoverBoundTarget === stageEl) return;
  hoverBoundTarget = stageEl;

  const hideTooltip = (wrap) => {
    if (!wrap) return;
    const tip = wrap.querySelector('.srv-ch-tooltip');
    const line = wrap.querySelector('.srv-ch-crosshair');
    if (tip) tip.style.display = 'none';
    if (line) line.style.display = 'none';
    wrap.querySelectorAll('.srv-ch-hover-dot').forEach((d) => { d.style.display = 'none'; });
  };

  stageEl.addEventListener('mousemove', (e) => {
    const wrap = e.target?.closest?.('.srv-chart-stage');
    if (!wrap) return;
    const key = wrap.dataset.chartKey;
    const payload = chartPayloads.get(key);
    if (!payload || payload.maxLen < 2) return;
    const svg = wrap.querySelector('.srv-trend-svg');
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    if (rect.width <= 0) return;

    const svgX = ((e.clientX - rect.left) / rect.width) * payload.W;
    const frac = Math.max(0, Math.min(1, (svgX - payload.padL) / Math.max(1, payload.plotW)));
    const idx = Math.round(frac * (payload.maxLen - 1));
    const snapX = payload.padL + (idx / Math.max(1, payload.maxLen - 1)) * payload.plotW;

    const line = wrap.querySelector('.srv-ch-crosshair');
    if (line) {
      line.setAttribute('x1', snapX.toFixed(1));
      line.setAttribute('x2', snapX.toFixed(1));
      line.style.display = '';
    }

    const rows = [];
    payload.series.forEach((s, sIdx) => {
      const pt = s.coords.find((c) => c.idx === idx);
      const dot = wrap.querySelector(`.srv-ch-hover-dot[data-series-idx="${sIdx}"]`);
      if (pt) {
        if (dot) {
          dot.style.left = `${((pt.x / payload.W) * 100).toFixed(2)}%`;
          dot.style.top = `${((pt.y / payload.H) * 100).toFixed(2)}%`;
          dot.style.display = '';
        }
        rows.push(
          `<div class="srv-ch-tip-row"><span><i class="srv-ch-dot" style="background:${s.color}"></i>${esc(s.label)}</span><strong class="num">${esc(s.fmt(pt.v))}</strong></div>`,
        );
      } else if (dot) {
        dot.style.display = 'none';
      }
    });

    const tip = wrap.querySelector('.srv-ch-tooltip');
    if (tip && rows.length) {
      const tsVal = payload.timestamps[idx];
      tip.innerHTML = `<div class="srv-ch-tip-t num">${esc(tsVal ? fmtClock(tsVal) : `样本 #${idx + 1}`)}</div>${rows.join('')}`;
      tip.style.display = 'block';
      const relX = (snapX / payload.W) * rect.width;
      const tipW = tip.offsetWidth || 148;
      const placeLeft = relX + 14 + tipW > rect.width - 8;
      tip.style.left = `${Math.max(8, placeLeft ? relX - tipW - 12 : relX + 12)}px`;
      tip.style.top = '10px';
    }
  });

  stageEl.addEventListener('mouseleave', () => {
    stageEl.querySelectorAll('.srv-chart-stage').forEach(hideTooltip);
  });
  stageEl.addEventListener('mouseout', (e) => {
    const wrap = e.target?.closest?.('.srv-chart-stage');
    if (wrap && !wrap.contains(e.relatedTarget)) hideTooltip(wrap);
  });
}

/**
 * Renders the CPU segmented breakdown bar (user / system / iowait / steal) + 1m/5m/15m load bars.
 */
export function renderCpuDetailVisual(m, cpuBarPct, cpuTone) {
  const bd = m.cpu_breakdown;
  const cores = Math.max(1, Number(m.cpu_cores || 1));
  const loads = m.load_avg || [0, 0, 0];

  let segBarHtml = `<div class="srv-bar-track"><div class="srv-bar-fill ${cpuTone}" style="width:${Math.min(100, Math.max(2, cpuBarPct))}%"></div></div>`;
  if (bd) {
    const userPct = Number(bd.user_pct ?? 0);
    const sysPct = Number(bd.system_pct ?? bd.sys_pct ?? 0);
    const ioPct = Number(bd.iowait_pct ?? 0);
    const stealPct = Number(bd.steal_pct ?? 0);
    segBarHtml = `<div class="srv-seg-bar" title="用户 ${userPct}% · 系统 ${sysPct}% · I/O等待 ${ioPct}% · 窃取 ${stealPct}%">
        ${userPct > 0 ? `<span class="seg-u" style="width:${Math.min(100, userPct)}%"></span>` : ''}
        ${sysPct > 0 ? `<span class="seg-s" style="width:${Math.min(100, sysPct)}%"></span>` : ''}
        ${ioPct > 0 ? `<span class="seg-io" style="width:${Math.min(100, ioPct)}%"></span>` : ''}
        ${stealPct > 0 ? `<span class="seg-st" style="width:${Math.min(100, stealPct)}%"></span>` : ''}
      </div>
      <div class="srv-micro-legend num">
        <span><i style="background:var(--indigo)"></i>用户 ${userPct}%</span>
        <span><i style="background:var(--chart-warn)"></i>系统 ${sysPct}%</span>
        <span class="${ioPct >= 15 ? 'err-txt' : ''}"><i style="background:var(--chart-err)"></i>IO ${ioPct}%</span>
        ${stealPct > 0 ? `<span><i style="background:var(--chart-violet)"></i>窃取 ${stealPct}%</span>` : ''}
      </div>`;
  }

  const loadBarsHtml = `
    <div class="srv-load-bars num" title="1m / 5m / 15m 平均负载（${cores} 核）">
      <span class="muted">${cores}核 负载</span>
      ${['1m', '5m', '15m']
        .map((lbl, i) => {
          const v = Number(loads[i] || 0);
          const pct = Math.min(100, Math.round((v / cores) * 100));
          const tone = pct >= 100 ? 'err-txt' : pct >= 75 ? 'warn-txt' : '';
          return `<span class="srv-load-chip"><span class="muted">${lbl}</span><strong class="${tone}">${v.toFixed(2)}</strong></span>`;
        })
        .join('')}
    </div>`;

  return `${segBarHtml}${loadBarsHtml}`;
}

/**
 * Renders segmented Memory composition bar (active used / buffers+cached / free + swap).
 */
export function renderMemoryCompositionVisual(m, memTone) {
  const total = Number(m.mem_total_mb || 0);
  if (total <= 0) {
    return `<div class="srv-bar-track"><div class="srv-bar-fill ${memTone}" style="width:2%"></div></div><div class="m-sub num">—</div>`;
  }
  const used = Number(m.mem_used_mb || 0);
  const cacheBuf = Number(m.mem_buffers_mb || 0) + Number(m.mem_cached_mb || 0);
  const usedPct = Math.min(100, (used / total) * 100);
  const cachePct = Math.min(Math.max(0, 100 - usedPct), (cacheBuf / total) * 100);
  const swapTotal = Number(m.swap_total_mb || 0);
  const swapUsed = Number(m.swap_used_mb || 0);

  return `
    <div class="srv-seg-bar" title="活跃 ${fmtGbFromMbLocal(used)} · 缓存/缓冲 ${fmtGbFromMbLocal(cacheBuf)} · 总计 ${fmtGbFromMbLocal(total)}">
      <span class="seg-u ${memTone === 'err' ? 'err' : memTone === 'warn' ? 'warn' : ''}" style="width:${Math.max(2, usedPct).toFixed(1)}%"></span>
      ${cachePct > 0.5 ? `<span class="seg-cache" style="width:${cachePct.toFixed(1)}%"></span>` : ''}
    </div>
    <div class="srv-micro-legend num">
      <span><i style="background:${memTone === 'err' ? 'var(--err)' : memTone === 'warn' ? 'var(--warn)' : 'var(--indigo)'}"></i>活跃 ${fmtGbFromMbLocal(used)}</span>
      ${cacheBuf > 0 ? `<span><i style="background:var(--chart-cyan)"></i>缓存 ${fmtGbFromMbLocal(cacheBuf)}</span>` : ''}
      <span>共 ${fmtGbFromMbLocal(total)}${swapTotal ? ` · Swap ${fmtGbFromMbLocal(swapUsed)}` : ''}</span>
    </div>`;
}

/**
 * Renders TCP state proportional distribution stacked bar above TCP state pills.
 */
export function renderTcpDistributionBar(m) {
  const est = Number(m.tcp_established || 0);
  const tw = Number(m.tcp_time_wait || 0);
  const lst = Number(m.tcp_listen || 0);
  const cw = Number(m.tcp_close_wait || 0);
  const syn = Number(m.tcp_syn_recv || 0);
  const total = est + tw + lst + cw + syn;
  if (total <= 0) return '';
  const pct = (n) => ((n / total) * 100).toFixed(1);
  return `
    <div class="srv-tcp-dist" title="TCP 状态分布（共 ${total}）：ESTABLISHED ${est} · TIME_WAIT ${tw} · LISTEN ${lst} · CLOSE_WAIT ${cw} · SYN_RECV ${syn}">
      ${est > 0 ? `<span class="tcp-seg-est" style="width:${pct(est)}%"></span>` : ''}
      ${tw > 0 ? `<span class="tcp-seg-tw" style="width:${pct(tw)}%"></span>` : ''}
      ${lst > 0 ? `<span class="tcp-seg-lst" style="width:${pct(lst)}%"></span>` : ''}
      ${cw > 0 ? `<span class="tcp-seg-cw" style="width:${pct(cw)}%"></span>` : ''}
      ${syn > 0 ? `<span class="tcp-seg-syn" style="width:${pct(syn)}%"></span>` : ''}
    </div>`;
}

/**
 * Renders Listening Ports topology matrix (public vs loopback distinction).
 */
export function renderListeningPortsPanel(m) {
  const ports = Array.isArray(m.listening_ports) ? m.listening_ports : [];
  if (!ports.length) return '';
  const pubCnt = ports.filter((p) => p.is_public).length;
  const locCnt = ports.length - pubCnt;
  return `
    <div class="panel-box srv-ports-panel">
      <div class="panel-head">
        <span>监听端口拓扑 (${ports.length})</span>
        <div class="lg-row num">
          <span><i class="dot" style="background:var(--warn)"></i>对外监听 ${pubCnt}</span>
          <span><i class="dot" style="background:var(--ok-dot)"></i>仅本机 ${locCnt}</span>
        </div>
      </div>
      <div class="srv-ports-grid">
        ${ports
          .slice(0, 20)
          .map(
            (p) => `
          <div class="srv-port-tile ${p.is_public ? 'is-public' : 'is-local'}" title="${esc(p.proto.toUpperCase())} ${esc(maskText(p.bind_addr))}:${p.port}${p.process ? ` (${esc(maskText(p.process))})` : ''}">
            <span class="srv-port-dot" aria-hidden="true"></span>
            <strong class="mono num">:${p.port}</strong>
            <span class="srv-port-proc mono">${p.process ? esc(maskText(p.process)) : esc(p.proto)}</span>
            <span class="srv-port-bind mono muted">${p.is_public ? (p.bind_addr === '::' ? '[::]' : (p.bind_addr === '0.0.0.0' || p.bind_addr === '*' ? '0.0.0.0' : privateText(p.bind_addr))) : privateText(p.bind_addr)}</span>
          </div>`,
          )
          .join('')}
      </div>
    </div>`;
}

/**
 * Renders the Fleet Matrix visual overview: Health Donut Ring + Aggregate KPIs + Ranked Comparison Chart.
 */
export function renderFleetVisualOverview(rows, netHistMap, chartMetric = 'cpu') {
  const metric = ['cpu', 'mem', 'disk', 'latency'].includes(chartMetric) ? chartMetric : 'cpu';
  const total = rows.length;
  const errCnt = rows.filter((r) => r.errAlerts > 0 || r.m?.error).length;
  const warnCnt = rows.filter((r) => !r.m?.error && r.errAlerts === 0 && r.warnAlerts > 0).length;
  const okCnt = rows.filter((r) => r.m && !r.m.error && r.alerts.length === 0).length;
  const pendingCnt = Math.max(0, total - errCnt - warnCnt - okCnt);

  const sampled = rows.filter((r) => r.m && !r.m.error);
  const totalCores = sampled.reduce((s, r) => s + Number(r.m.cpu_cores || 0), 0);
  const cpuSampled = sampled.filter((r) => r.cpuPct !== null && r.cpuPct !== undefined && Number.isFinite(Number(r.cpuPct)));
  const avgCpu = cpuSampled.length
    ? cpuSampled.reduce((s, r) => s + Number(r.cpuPct), 0) / cpuSampled.length
    : null;
  const totalMemMb = sampled.reduce((s, r) => s + Number(r.m.mem_total_mb || 0), 0);
  const usedMemMb = sampled.reduce((s, r) => s + Number(r.m.mem_used_mb || 0), 0);
  const memRatio = totalMemMb > 0 ? Math.round((usedMemMb / totalMemMb) * 100) : null;
  const totalDiskAvailKb = sampled.reduce(
    (s, r) => s + (r.m.disks || []).reduce((ds, d) => ds + Number(d.avail_kb || 0), 0),
    0,
  );
  let totalRx = 0;
  let totalTx = 0;
  let hasNetRate = false;
  for (const r of sampled) {
    const nh = netHistMap?.[r.s.id];
    if (nh?.rxRateBps != null) {
      hasNetRate = true;
      totalRx += Number(nh.rxRateBps || 0);
      totalTx += Number(nh.txRateBps || 0);
    }
  }

  // Build SVG health donut ring
  const R = 24;
  const C = 2 * Math.PI * R;
  const segs = [
    { count: okCnt, color: 'var(--ok-dot)' },
    { count: warnCnt, color: 'var(--warn)' },
    { count: errCnt, color: 'var(--err)' },
    { count: pendingCnt, color: 'var(--line-3)' },
  ];
  let offset = 0;
  const donutSegsSvg =
    total > 0
      ? segs
          .filter((s) => s.count > 0)
          .map((s) => {
            const len = (s.count / total) * C;
            const out = `<circle cx="32" cy="32" r="${R}" fill="none" stroke="${s.color}" stroke-width="7" stroke-dasharray="${len.toFixed(1)} ${(C - len).toFixed(1)}" stroke-dashoffset="${(-offset).toFixed(1)}" transform="rotate(-90 32 32)"/>`;
            offset += len;
            return out;
          })
          .join('')
      : `<circle cx="32" cy="32" r="${R}" fill="none" stroke="var(--line-2)" stroke-width="7"/>`;

  // Ranked horizontal bar chart for sampled hosts
  const ranked = sampled
    .map((r) => {
      let val = 0;
      let label = '—';
      let pct = 0;
      let tone = 'ok';
      if (metric === 'cpu') {
        if (r.cpuPct === null || r.cpuPct === undefined || !Number.isFinite(Number(r.cpuPct))) {
          val = -1;
          pct = 0;
          label = '—';
          tone = 'ok';
        } else {
          val = Number(r.cpuPct);
          pct = Math.min(100, val);
          label = `${val.toFixed(1)}%`;
          tone = usageTone(val);
        }
      } else if (metric === 'mem') {
        val = Number(r.memPct || 0);
        pct = Math.min(100, val);
        label = `${val.toFixed(1)}%`;
        tone = usageTone(val);
      } else if (metric === 'disk') {
        val = Number(r.maxDisk || 0);
        pct = Math.min(100, val);
        label = `${val}%`;
        tone = usageTone(val);
      } else {
        val = Number(r.m.latency_ms || 0);
        label = `${val}ms`;
        tone = val >= 200 ? 'err' : val >= 80 ? 'warn' : 'ok';
      }
      return { s: r.s, val, pct, label, tone };
    })
    .sort((a, b) => b.val - a.val)
    .slice(0, 8);

  if (metric === 'latency' && ranked.length) {
    const maxLat = Math.max(50, ...ranked.map((x) => x.val));
    ranked.forEach((x) => {
      x.pct = Math.min(100, Math.round((x.val / maxLat) * 100));
    });
  }

  return `
    <div class="fleet-viz-grid">
      <div class="panel-box fleet-health-card">
        <div class="fleet-donut-wrap">
          <svg width="64" height="64" viewBox="0 0 64 64" aria-hidden="true">
            <circle cx="32" cy="32" r="${R}" fill="none" stroke="var(--line)" stroke-width="7"/>
            ${donutSegsSvg}
            <text x="32" y="31" text-anchor="middle" class="fleet-donut-num">${total}</text>
            <text x="32" y="42" text-anchor="middle" class="fleet-donut-sub">节点</text>
          </svg>
        </div>
        <div class="fleet-agg-grid num">
          <div class="fleet-agg-cell">
            <span>集群均值 CPU</span>
            <strong>${avgCpu != null ? `${avgCpu.toFixed(1)}%` : '—'}</strong>
            <small class="muted">${totalCores ? `共 ${totalCores} 核` : '待采集'}</small>
          </div>
          <div class="fleet-agg-cell">
            <span>集群内存池</span>
            <strong>${memRatio != null ? `${memRatio}%` : '—'}</strong>
            <small class="muted">${totalMemMb ? `${fmtGbFromMbLocal(usedMemMb)} / ${fmtGbFromMbLocal(totalMemMb)}` : '待采集'}</small>
          </div>
          <div class="fleet-agg-cell">
            <span>总剩余磁盘</span>
            <strong>${totalDiskAvailKb ? fmtKbHumanLocal(totalDiskAvailKb) : '—'}</strong>
            <small class="muted">${sampled.length} 台已采</small>
          </div>
          <div class="fleet-agg-cell">
            <span>集群实时吞吐</span>
            <strong>${hasNetRate ? `↓${fmtSpeed(totalRx)}` : '—'}</strong>
            <small class="muted">${hasNetRate ? `↑${fmtSpeed(totalTx)}` : '连续采样可见'}</small>
          </div>
        </div>
      </div>

      <div class="panel-box fleet-rank-card">
        <div class="panel-head">
          <span>节点压力排行</span>
          <div class="srv-seg-tabs">
            <button type="button" class="srv-seg-btn ${metric === 'cpu' ? 'active' : ''}" data-action="srv-fleet-chart" data-val="cpu">CPU</button>
            <button type="button" class="srv-seg-btn ${metric === 'mem' ? 'active' : ''}" data-action="srv-fleet-chart" data-val="mem">内存</button>
            <button type="button" class="srv-seg-btn ${metric === 'disk' ? 'active' : ''}" data-action="srv-fleet-chart" data-val="disk">磁盘</button>
            <button type="button" class="srv-seg-btn ${metric === 'latency' ? 'active' : ''}" data-action="srv-fleet-chart" data-val="latency">延迟</button>
          </div>
        </div>
        <div class="fleet-rank-list">
          ${
            ranked.length
              ? ranked
                  .map(
                    (item) => `
              <button type="button" class="fleet-rank-row" data-action="srv-fleet-open" data-id="${esc(item.s.id)}">
                <span class="fleet-rank-name">${esc(displayName(item.s))}</span>
                <span class="fleet-rank-track"><i class="fleet-rank-fill ${item.tone}" style="width:${Math.max(3, item.pct)}%"></i></span>
                <strong class="fleet-rank-val num ${item.tone === 'err' ? 'err-txt' : item.tone === 'warn' ? 'warn-txt' : ''}">${esc(item.label)}</strong>
              </button>`,
                  )
                  .join('')
              : '<div class="muted" style="padding:18px 12px;text-align:center;font-size:12px">点击右上角「刷新全部」采集后即可对比各节点压力排行</div>'
          }
        </div>
      </div>
    </div>`;
}
