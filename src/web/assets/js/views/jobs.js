import { displayName, maskText, patchStableHtml, privateEndpoint } from '../privacy.js';
import { getPref, PREF_KEYS } from '../lib/prefs.js';
import { state } from '../store.js';
import {
  dotClass,
  esc,
  fmtBytes,
  fmtRelativeFuture,
  fmtTime,
  humanizeError,
  humanRetention,
  humanSchedule,
  ICONS,
  modeText,
  pad2,
  renderProgressBox,
  statusBadge,
  TEMPLATE_CATEGORIES,
  TEMPLATES,
} from '../formatters.js';

const LOCK_MICRO_SVG =
  '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';

function shortRetentionLabel(ret) {
  if (!ret || !ret.enabled) return '永久保留';
  const parts = [];
  if (Number(ret.keep_days) > 0) parts.push(`留 ${ret.keep_days} 天`);
  if (Number(ret.max_total_size_mb) > 0) parts.push(`限 ${ret.max_total_size_mb} MB`);
  return parts.length ? parts.join(' · ') : '按规则清理';
}

function syncJobsToolbarChrome(visibleList) {
  const tplCnt = document.getElementById('cnt-templates');
  if (tplCnt) tplCnt.textContent = String(TEMPLATES.length);

  const failedCnt = state.jobs.filter((x) => {
    const s = x.state || {};
    return s.consecutive_failures > 0 || s.last_status === 'failed' || s.last_status === 'partial';
  }).length;
  const failedBadge = document.getElementById('cnt-failed');
  if (failedBadge) {
    failedBadge.classList.toggle('err', failedCnt > 0);
  }
  const retryFailedBtn = document.getElementById('btn-retry-failed');
  if (retryFailedBtn) {
    const showRetry = state.jobsPageTab !== 'templates' && failedCnt > 0;
    retryFailedBtn.classList.toggle('hidden', !showRetry);
    retryFailedBtn.textContent = `重试异常 (${failedCnt})`;
  }

  const layoutLbl = document.getElementById('layout-toggle-lbl');
  if (layoutLbl) layoutLbl.textContent = state.jobsLayout === 'cards' ? '列表' : '卡片';
  document.querySelectorAll('#btn-layout-toggle .ls-opt').forEach((el) => {
    el.classList.toggle('active', el.dataset.mode === state.jobsLayout);
  });

  document.querySelectorAll('#sort-menu .pm-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.sort === state.jobSort);
  });

  const searchInput = document.getElementById('job-search');
  const clearBtn = document.getElementById('job-search-clear');
  if (clearBtn) {
    clearBtn.classList.toggle('hidden', !(searchInput?.value || '').trim());
  }

  const isTemplates = state.jobsPageTab === 'templates';
  document.getElementById('jobs-toolbar')?.classList.toggle('hidden', isTemplates);
  document.getElementById('jobs-tpl-toolbar')?.classList.toggle('hidden', !isTemplates);
  const telEl = document.getElementById('jobs-telemetry-inline');
  if (telEl) {
    if (isTemplates || !state.jobs.length) {
      telEl.classList.add('hidden');
      patchStableHtml(telEl, '');
    } else {
      const totalBackups = state.jobs.reduce((acc, x) => acc + Number(x.active_backups || 0), 0);
      const totalBytes = state.jobs.reduce((acc, x) => acc + Number(x.active_bytes || 0), 0);
      const nextJob = state.jobs
        .filter((x) => x.config.enabled && x.state?.next_run_at)
        .sort((a, b) => new Date(a.state.next_run_at).getTime() - new Date(b.state.next_run_at).getTime())[0];
      telEl.classList.remove('hidden');
      patchStableHtml(
        telEl,
        `
        <span class="jt-metric"><strong>${totalBackups}</strong> 份 · <strong>${fmtBytes(totalBytes)}</strong></span>
        ${nextJob ? `<span class="jt-sep" aria-hidden="true"></span><span class="jt-next" title="${esc(displayName(nextJob.config))}">下次 <strong>${esc(fmtRelativeFuture(nextJob.state.next_run_at))}</strong></span>` : ''}
      `,
      );
    }
  }

  const attrEl = document.getElementById('jobs-attr-pills');
  if (attrEl) {
    if (isTemplates || !state.jobs.length) {
      patchStableHtml(attrEl, '');
    } else {
      let encCount = 0;
      let multiCount = 0;
      let preCount = 0;
      for (const x of state.jobs) {
        if (x.config.destination?.encrypt_local) {
          encCount += 1;
        }
        if (
          x.config.source?.mode === 'directory' &&
          (x.config.source?.latest_per_subdir > 0 || x.config.pre_exec?.mode === 'per_subdir_script')
        ) {
          multiCount += 1;
        }
        if (x.config.pre_exec?.enabled) {
          preCount += 1;
        }
      }
      const curAttr = state.jobsAttrFilter || 'all';
      const pills = [
        ['all', '全部', state.jobs.length],
        ['encrypted', '加密', encCount],
        ['multi', '多租户', multiCount],
        ['pre_exec', '前置脚本', preCount],
      ];
      const nextAttrHtml = pills
        .filter(([k, , cnt]) => k === 'all' || cnt > 0 || curAttr === k)
        .map(
          ([k, lbl, cnt]) =>
            `<button type="button" class="jobs-pill-btn" data-action="set-job-attr-filter" data-attr="${k}">${esc(lbl)}${k !== 'all' ? ` <span class="jp-cnt num">${cnt}</span>` : ''}</button>`,
        )
        .join('');
      patchStableHtml(attrEl, nextAttrHtml);
      attrEl.querySelectorAll('.jobs-pill-btn[data-attr]').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.attr === curAttr);
      });
    }
  }

  const batchBtn = document.getElementById('btn-jobs-batch');
  if (batchBtn) {
    const showBatch = !isTemplates && state.jobs.length > 0 && visibleList.length > 0;
    batchBtn.classList.toggle('hidden', !showBatch);
    batchBtn.classList.toggle('is-active', state.jobsBatchMode);
    batchBtn.textContent = state.jobsBatchMode ? '完成批量' : '批量';
  }
}

/**
 * Jobs List / Responsive Card Grid / Scenario Templates Renderer (Zero Inline JS).
 */
export function renderJobsSurface() {
  const surface = document.getElementById('jobs-surface');
  if (!surface) return;

  const writeSurface = (html) => patchStableHtml(surface, html);

  if (state.jobsPageTab === 'templates') {
    syncJobsToolbarChrome([]);
    const batchDock = document.getElementById('jobs-batch-dock');
    if (batchDock) {
      batchDock.classList.add('hidden');
      patchStableHtml(batchDock, '');
    }
    writeSurface(renderTemplatesGrid());
    return;
  }

  if (!state.loadedDomains.has('jobs') && !state.jobs.length) {
    syncJobsToolbarChrome([]);
    const batchDock = document.getElementById('jobs-batch-dock');
    if (batchDock) {
      batchDock.classList.add('hidden');
      patchStableHtml(batchDock, '');
    }
    writeSurface(`
      <div class="panel-box zero-box jobs-empty-card">
        <p class="jobs-empty-title">正在加载备份任务…</p>
        <p class="muted u-m-0">正在同步本机任务配置与运行状态。</p>
      </div>`);
    return;
  }

  const q = (document.getElementById('job-search')?.value || '').trim().toLowerCase();
  const attrF = state.jobsAttrFilter || 'all';
  const list = state.jobs.filter((item) => {
    const j = item.config;
    const st = item.state || {};
    if (state.jobsPageTab === 'enabled' && !j.enabled) return false;
    if (
      state.jobsPageTab === 'failed' &&
      !(st.consecutive_failures > 0 || st.last_status === 'failed' || st.last_status === 'partial')
    ) {
      return false;
    }
    if (attrF === 'encrypted' && !j.destination?.encrypt_local) return false;
    if (
      attrF === 'multi' &&
      !(j.source?.mode === 'directory' && (j.source?.latest_per_subdir > 0 || j.pre_exec?.mode === 'per_subdir_script'))
    ) {
      return false;
    }
    if (attrF === 'pre_exec' && !j.pre_exec?.enabled) return false;
    if (
      q &&
      !`${j.id} ${j.name} ${j.ssh.host} ${j.source.remote_path} ${j.destination.local_dir}`.toLowerCase().includes(q)
    ) {
      return false;
    }
    return true;
  });

  if (state.jobSort === 'name') list.sort((a, b) => a.config.name.localeCompare(b.config.name, 'zh'));
  else if (state.jobSort === 'backups') list.sort((a, b) => b.active_backups - a.active_backups);
  else if (state.jobSort === 'bytes') list.sort((a, b) => Number(b.active_bytes || 0) - Number(a.active_bytes || 0));
  else if (state.jobSort === 'next') {
    list.sort((a, b) => {
      const ta = a.config.enabled && a.state?.next_run_at ? new Date(a.state.next_run_at).getTime() : Number.MAX_SAFE_INTEGER;
      const tb = b.config.enabled && b.state?.next_run_at ? new Date(b.state.next_run_at).getTime() : Number.MAX_SAFE_INTEGER;
      return ta - tb;
    });
  } else if (state.jobSort === 'status') {
    list.sort((a, b) => {
      const score = (x) => {
        if (x.running) return 0;
        const s = x.state?.last_status;
        if (s === 'failed' || x.state?.consecutive_failures > 0) return 1;
        if (s === 'partial') return 2;
        if (x.config.enabled) return 3;
        return 4;
      };
      return score(a) - score(b) || a.config.name.localeCompare(b.config.name, 'zh');
    });
  }

  syncJobsToolbarChrome(list);

  const batchDock = document.getElementById('jobs-batch-dock');
  const showBatchDock = Boolean(state.jobs.length && state.jobsBatchMode);
  if (batchDock) {
    batchDock.classList.toggle('hidden', !showBatchDock);
    patchStableHtml(batchDock, showBatchDock ? renderJobsBatchBar(list) : '');
  }
  const showGuide =
    state.jobsPageTab === 'all' &&
    attrF === 'all' &&
    !q &&
    getPref(PREF_KEYS.GUIDE_DISMISSED, false) !== true &&
    getPref(PREF_KEYS.GUIDE_DISMISSED, false) !== '1';

  // Friendly empty state when there are 0 configured jobs (works in both cards and list layouts)
  if (!state.jobs.length && !q && attrF === 'all' && state.jobsPageTab === 'all') {
    if (showGuide) {
      writeSurface(`
        <div class="cards-grid empty-duo">
          ${renderGuideCard()}
          <div class="guide-card neutral-card">
            <div class="guide-ico subtle">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
            </div>
            <h3>创建第一个备份任务</h3>
            <p>填好服务器连接与本地保存目录，即可按计划自动备份。</p>
            <div class="tb-group u-center-mt">
              <button type="button" class="btn btn-primary btn-sm" data-action="open-editor">新建备份任务</button>
              <button type="button" class="btn btn-soft btn-sm" data-action="set-jobs-tab" data-jtab="templates">从模板开始</button>
            </div>
          </div>
        </div>`);
    } else {
      writeSurface(`
        <div class="panel-box zero-box jobs-empty-card">
          <div class="guide-ico subtle u-mb-xs">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="6" rx="1.6"/><rect x="3" y="14" width="18" height="6" rx="1.6"/></svg>
          </div>
          <p class="jobs-empty-title">还没有备份任务</p>
          <p class="muted u-mb-12">新建任务，或从常用模板一键套用配置。</p>
          <div class="tb-group u-center">
            <button type="button" class="btn btn-primary btn-sm" data-action="open-editor">新建备份任务</button>
            <button type="button" class="btn btn-soft btn-sm" data-action="set-jobs-tab" data-jtab="templates">浏览常用模板</button>
          </div>
        </div>`);
    }
    return;
  }

  if (!list.length) {
    writeSurface(`
      <div class="panel-box zero-box jobs-empty-card">
        <p class="jobs-empty-title">没有符合条件的任务</p>
        <p class="muted u-mb-10">试试换个关键词，或重置筛选查看全部任务。</p>
        <button type="button" class="btn btn-soft btn-sm" data-action="reset-job-filters">重置全部筛选</button>
      </div>`);
    return;
  }

  if (state.jobsLayout === 'list') {
    writeSurface(renderJobsTable(list));
    return;
  }

  writeSurface(`<div class="cards-grid">${list.map(renderJobCard).join('')}</div>`);
}

function renderJobsBatchBar(visibleList) {
  const visIds = visibleList.map((x) => x.config.id);
  const existingJobIdSet = new Set(state.jobs.map((x) => x.config.id));
  let selCount = 0;
  for (const id of state.jobsSelected) {
    if (existingJobIdSet.has(id)) {
      selCount += 1;
    }
  }
  const allSelected = visIds.length > 0 && visIds.every((id) => state.jobsSelected.has(id));
  return `
      <div class="tb-group">
        <strong class="num">已选 ${selCount} 项</strong>
        <button type="button" class="btn btn-ghost btn-xs" data-action="jobs-batch-select-all" data-ids="${esc(visIds.join(','))}">${allSelected ? '取消全选' : `全选当前 (${visIds.length})`}</button>
      </div>
      <div class="tb-group">
        <button type="button" class="btn btn-soft btn-xs" data-action="jobs-batch-run" ${selCount ? '' : 'disabled'}>批量备份</button>
        <button type="button" class="btn btn-ghost btn-xs" data-action="jobs-batch-enable" ${selCount ? '' : 'disabled'}>批量开启</button>
        <button type="button" class="btn btn-ghost btn-xs" data-action="jobs-batch-pause" ${selCount ? '' : 'disabled'}>批量暂停</button>
        <button type="button" class="btn btn-ghost btn-xs" data-action="jobs-batch-test" ${selCount ? '' : 'disabled'}>批量测连</button>
        <button type="button" class="btn btn-subtle btn-xs" data-action="toggle-jobs-batch">退出</button>
      </div>`;
}

function renderGuideCard() {
  return `
    <div class="guide-card">
      <button type="button" class="guide-x" data-action="dismiss-guide" title="不再显示" aria-label="关闭快速开始">✕</button>
      <div class="guide-ico">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg>
      </div>
      <h3>快速开始</h3>
      <p>查看使用引导，或套用 ${TEMPLATES.length} 套模板快速创建。</p>
      <div class="tb-group u-center-mt">
        <button type="button" class="btn btn-soft btn-sm" data-action="start-tour">使用引导</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="set-jobs-tab" data-jtab="templates">常用模板</button>
      </div>
    </div>`;
}

function renderTemplatesGrid() {
  const cat = state.templateCategory || 'all';
  const q = (state.templateSearch || '').trim().toLowerCase();
  const filtered = TEMPLATES.filter((t) => {
    if (cat !== 'all' && t.category !== cat) return false;
    if (q && !`${t.name} ${t.desc} ${t.badge || ''} ${t.remote_path} ${t.pattern || ''}`.toLowerCase().includes(q)) {
      return false;
    }
    return true;
  });

  const pillsEl = document.getElementById('jobs-tpl-pills');
  if (pillsEl) {
    const pillsHtml = TEMPLATE_CATEGORIES.map((c) => {
      const cnt = c.key === 'all' ? TEMPLATES.length : TEMPLATES.filter((t) => t.category === c.key).length;
      return `<button type="button" class="jobs-pill-btn" data-action="set-template-cat" data-cat="${c.key}">${esc(c.label)} <span class="jp-cnt num">${cnt}</span></button>`;
    }).join('');
    patchStableHtml(pillsEl, pillsHtml);
    pillsEl.querySelectorAll('.jobs-pill-btn[data-cat]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.cat === cat);
    });
  }
  const tplSearchEl = document.getElementById('tpl-search-input');
  if (tplSearchEl && tplSearchEl.value !== (state.templateSearch || '')) {
    tplSearchEl.value = state.templateSearch || '';
  }

  return filtered.length
    ? `
    <div class="cards-grid">
      ${filtered
        .map(
          (t) => `
        <article class="job-card tpl-card">
          <div class="jc-body" data-action="open-editor" data-template="${t.key}">
            <div class="tpl-head-row">
              <div class="jc-head-block u-m-0 u-flex-1 u-min-w-0">
                <span class="jc-glyph ${t.category === 'multi' ? 'is-multi' : t.category === 'db' ? 'is-db' : ''}">${ICONS[t.icon] || ICONS.server}</span>
                <div class="jc-head-text">
                  <h3 class="jc-title-txt" title="${esc(t.name)}">${esc(t.name)}</h3>
                  <div class="jc-path-sub mono" title="${esc(t.pattern ? `${t.remote_path}${t.os === 'windows' ? '\\' : '/'}${t.pattern}` : t.remote_path)}">${esc(t.pattern ? `${t.remote_path}${t.os === 'windows' ? '\\' : '/'}${t.pattern}` : t.remote_path)}</div>
                </div>
              </div>
              ${t.badge ? `<span class="inline-badge u-shrink-0 ${t.category === 'multi' ? 'run' : 'neutral'}">${esc(t.badge)}</span>` : ''}
            </div>
            <p class="tpl-desc">${esc(t.desc)}</p>
            <dl class="jc-specs">
              <div class="jc-spec"><dt>频率</dt><dd>${esc(t.sched_mode === 'custom_cron' ? humanSchedule({ cron: t.raw_cron }) : t.sched_mode === 'interval' ? `每 ${t.sched_interval}` : t.sched_mode === 'weekly' ? `每周日 ${pad2(t.sched_hour)}:${pad2(t.sched_min)}` : `每天 ${pad2(t.sched_hour)}:${pad2(t.sched_min)}`)}</dd></div>
              <div class="jc-spec"><dt>保留</dt><dd>最近 ${t.keep_days} 天 · 保底 ${t.min_keep_count} 份</dd></div>
            </dl>
          </div>
          <div class="jc-foot">
            <span class="jc-next paused">${esc(t.pre_exec_enabled ? (t.pre_exec_trigger === 'always' ? '自动执行 .sh + 备份' : '支持逐目录 .sh') : t.latest_per_subdir ? `每子目录最新 ${t.latest_per_subdir} 份` : modeText(t.source_mode))}</span>
            <button type="button" class="btn-open" data-action="open-editor" data-template="${t.key}">使用模板 ↗</button>
          </div>
        </article>`,
        )
        .join('')}
    </div>`
    : `
    <div class="panel-box zero-box jobs-empty-card">
      <p class="jobs-empty-title">没有匹配的模板</p>
      <p class="muted u-m-0">换个分类或清空搜索关键词试试。</p>
    </div>`;
}

function cardStatusMeta(item) {
  if (item.running) return ['run', '备份中'];
  if (!item.config.enabled) return ['', '已暂停'];
  const s = item.state?.last_status;
  if (s === 'success') return ['ok', '运行正常'];
  if (s === 'partial') return ['warn', '部分失败'];
  if (s === 'failed') return ['err', '上次失败'];
  if (s === 'cancelled') return ['warn', '已取消'];
  if (s === 'interrupted') return ['warn', '已中断'];
  return ['', '就绪'];
}

function renderJobCard(item) {
  const j = item.config;
  const st = item.state || {};
  const liveProg = state.liveProgress[j.id] || item.progress || null;
  const isRunning = Boolean(item.running || liveProg);
  const [stCls, stTxt] = cardStatusMeta({ ...item, running: isRunning });
  const isMulti =
    j.source?.mode === 'directory' &&
    (j.source?.latest_per_subdir > 0 || j.pre_exec?.mode === 'per_subdir_script');
  const isEncrypted = Boolean(j.destination?.encrypt_local);
  const failStreak = Number(st.consecutive_failures || 0);
  const hasErr = !isRunning && (failStreak > 0 || st.last_status === 'failed');
  const hasWarn = !isRunning && !hasErr && st.last_status === 'partial';
  const remotePath = j.source.pattern
    ? `${j.source.remote_path.replace(/\/$/, '')}/${j.source.pattern}`
    : j.source.remote_path;
  const maskedPath = maskText(remotePath);
  const keepShort = shortRetentionLabel(j.retention);

  const recentRuns = (state.allRuns || []).filter((r) => r.job_id === j.id).slice(0, 7).reverse();
  const latestRun = recentRuns[recentRuns.length - 1] || null;
  const lastRunTime = st.last_success_at || latestRun?.started_at || '';
  const lastSizeHint = latestRun && Number(latestRun.bytes_downloaded || 0) > 0 ? ` · ${fmtBytes(latestRun.bytes_downloaded)}` : '';
  const histDotsHtml = recentRuns.length
    ? `<div class="jc-history-row">
        <div class="jc-hist-left">
          <span class="muted">近 ${recentRuns.length} 次</span>
          <div class="jc-hist-dots" aria-label="近期执行历史">
            ${recentRuns
              .map((r) => {
                const cls =
                  r.status === 'success'
                    ? 'ok'
                    : r.status === 'failed'
                      ? 'err'
                      : r.status === 'running'
                        ? 'run'
                        : 'warn';
                return `<span class="jc-hdot ${cls}" title="${esc(fmtTime(r.started_at))} · ${esc(r.status)} · ${fmtBytes(r.bytes_downloaded)}"></span>`;
              })
              .join('')}
          </div>
        </div>
        ${lastRunTime ? `<span class="muted num jc-last-ts">上次 ${esc(fmtTime(lastRunTime))}${esc(lastSizeHint)}</span>` : ''}
      </div>`
    : '';

  const errNoteHtml =
    (hasErr || hasWarn) && st.last_error
      ? `<div class="jc-err-note ${hasWarn ? 'warn' : ''}" title="${esc(maskText(st.last_error))}">
          <span class="jc-err-dot" aria-hidden="true"></span>
          <span>${esc(maskText(humanizeError(st.last_error)))}</span>
        </div>`
      : '';

  const badgesHtml = [
    j.os === 'windows' ? '<span class="jc-chip multi" title="Windows Server (OpenSSH)">Windows</span>' : '',
    isEncrypted ? `<span class="jc-chip enc" title="流式 AES-256-GCM 加密">${LOCK_MICRO_SVG}密文</span>` : '',
    isMulti ? '<span class="jc-chip multi" title="多租户分目录模式">多租户</span>' : '',
    j.pre_exec?.enabled && !isMulti ? '<span class="jc-chip" title="启用了备份前远端脚本">脚本</span>' : '',
    failStreak > 0 ? `<span class="jc-chip err" title="连续失败 ${failStreak} 次">连败 ${failStreak}</span>` : '',
  ]
    .filter(Boolean)
    .join('');

  const menuId = `card-menu-${j.id.replace(/[^a-zA-Z0-9_-]/g, '_')}`;
  const isBatchSel = state.jobsBatchMode && state.jobsSelected.has(j.id);
  const glyphTone = isRunning ? 'is-run' : hasErr ? 'is-err' : isEncrypted ? 'is-enc' : isMulti ? 'is-multi' : '';
  const matchedServer = (state.servers || []).find(
    (s) =>
      s.source === 'managed' &&
      s.ssh.host.toLowerCase() === j.ssh.host.toLowerCase() &&
      Number(s.ssh.port) === Number(j.ssh.port),
  );
  const hasLinkedServer = Boolean(matchedServer);
  const serverDisplayHtml = matchedServer
    ? `${esc(displayName(matchedServer))}${matchedServer.group ? `<span class="muted"> · ${esc(maskText(matchedServer.group))}</span>` : ''}`
    : privateEndpoint(j.ssh);

  let footLeftHtml = '';
  if (isRunning) {
    footLeftHtml = `<span class="jc-next running">${esc(maskText(liveProg?.phase_label || '正在备份…'))}</span>`;
  } else if (!j.enabled) {
    footLeftHtml = '<span class="jc-next paused">自动备份已暂停</span>';
  } else if (st.next_run_at) {
    footLeftHtml = `<span class="jc-next num"><span class="muted">下次</span> ${esc(fmtTime(st.next_run_at))} <span class="jc-countdown">${esc(fmtRelativeFuture(st.next_run_at))}</span></span>`;
  } else {
    footLeftHtml = `<span class="jc-next num">${esc(humanSchedule(j.schedule))}</span>`;
  }

  return `
    <article class="job-card ${j.enabled ? '' : 'disabled'}${hasErr ? ' has-err' : ''}${hasWarn ? ' has-warn' : ''}${isRunning ? ' is-running' : ''}${isBatchSel ? ' is-batch-selected' : ''}">
      <div class="jc-top">
        <div class="jc-top-l">
          ${state.jobsBatchMode ? `<input type="checkbox" class="job-batch-chk" data-change="job-batch-toggle" data-id="${esc(j.id)}" ${isBatchSel ? 'checked' : ''} aria-label="选择任务" />` : ''}
          <span class="jc-status-pill ${stCls}">
            <span class="jc-dot ${dotClass({ ...item, running: isRunning })}"></span>
            ${esc(stTxt)}
          </span>
          ${badgesHtml ? `<div class="jc-badges">${badgesHtml}</div>` : ''}
        </div>
        <div class="jc-tools">
          <button type="button" class="jc-ico-btn" data-action="open-editor" data-id="${esc(j.id)}" title="编辑设置" aria-label="编辑设置">
            <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
          </button>
          <button type="button" class="jc-ico-btn" data-action="open-dir" data-id="${esc(j.id)}" title="打开保存文件夹" aria-label="打开保存文件夹">
            <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
          </button>
          <button type="button" class="jc-ico-btn" data-action="toggle-pop" data-pop="${menuId}" title="更多操作" aria-label="更多操作">
            <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="currentColor"><circle cx="12" cy="5" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="12" cy="19" r="1.5"/></svg>
          </button>
          <div class="pop-menu hidden" id="${menuId}">
            <button type="button" class="pm-btn" data-action="test-ssh-quick" data-id="${esc(j.id)}">测试 SSH 连接</button>
            <button type="button" class="pm-btn" data-action="toggle-job" data-id="${esc(j.id)}">${j.enabled ? '暂停自动备份' : '开启自动备份'}</button>
            ${hasLinkedServer ? `<button type="button" class="pm-btn" data-action="job-open-server" data-id="${esc(j.id)}">查看关联服务器监控</button><button type="button" class="pm-btn" data-action="job-open-files" data-id="${esc(j.id)}" data-path="${esc(j.source.remote_path)}">打开远端 SFTP 目录</button>` : ''}
            <button type="button" class="pm-btn" data-action="preview-retention" data-id="${esc(j.id)}">清理预演</button>
            <button type="button" class="pm-btn" data-action="verify-backups" data-id="${esc(j.id)}">检查备份完整性</button>
            <button type="button" class="pm-btn" data-action="duplicate-job" data-id="${esc(j.id)}">复制为新任务</button>
            <div class="pm-sep"></div>
            <button type="button" class="pm-btn danger" data-action="delete-job" data-id="${esc(j.id)}">删除此任务</button>
          </div>
        </div>
      </div>

      <div class="jc-body" data-action="open-detail" data-id="${esc(j.id)}">
        <div class="jc-head-block">
          <span class="jc-glyph ${glyphTone}">${isMulti ? ICONS.layers : isEncrypted ? ICONS.lock : ICONS.server}</span>
          <div class="jc-head-text">
            <h3 class="jc-title-txt" title="${esc(displayName(j))}">${esc(displayName(j))}</h3>
            <div class="jc-path-sub mono" title="${esc(maskedPath)}">${esc(maskedPath)}</div>
          </div>
        </div>
        ${errNoteHtml}
        <dl class="jc-specs">
          <div class="jc-spec"><dt>服务器</dt><dd class="${matchedServer ? '' : 'mono num'}">${serverDisplayHtml}</dd></div>
          <div class="jc-spec"><dt>计划</dt><dd>${esc(humanSchedule(j.schedule))} · ${esc(modeText(j.source.mode))}</dd></div>
          <div class="jc-spec"><dt>存储</dt><dd class="num jc-storage-dd"><strong class="jc-store-val">${item.active_backups} 份 · ${fmtBytes(item.active_bytes)}</strong><span class="jc-keep-tag">${esc(keepShort)}</span></dd></div>
        </dl>
        ${isRunning ? renderProgressBox(j.id, liveProg, 'card') : histDotsHtml}
      </div>

      <div class="jc-foot">
        ${footLeftHtml}
        <div class="jc-foot-acts">
          ${isRunning
            ? `<button type="button" class="btn btn-subtle btn-xs danger-txt" data-action="cancel-job" data-id="${esc(j.id)}" title="取消当前备份">取消</button>`
            : `<button type="button" class="btn btn-soft btn-xs" data-action="run-job" data-id="${esc(j.id)}">备份</button>`}
          <button type="button" class="btn-open" data-action="open-detail" data-id="${esc(j.id)}">详情 ↗</button>
        </div>
      </div>
    </article>`;
}

function renderJobsTable(list) {
  const batch = Boolean(state.jobsBatchMode);
  return `
    <div class="panel-box tbl-box tall">
      <table class="tbl">
        <thead>
          <tr>
            ${batch ? '<th class="u-w-32"></th>' : ''}
            <th>任务名称</th>
            <th>服务器</th>
            <th>自动计划</th>
            <th>保留策略</th>
            <th class="r">本地已存</th>
            <th>状态</th>
            <th class="r">操作</th>
          </tr>
        </thead>
        <tbody>
          ${
            list.length
              ? list
                  .map((item) => {
                    const j = item.config;
                    const st = item.state || {};
                    const liveProg = state.liveProgress[j.id] || item.progress || null;
                    const isRunning = Boolean(item.running || liveProg);
                    const sel = batch && state.jobsSelected.has(j.id);
                    const isEncrypted = Boolean(j.destination?.encrypt_local);
                    const isMulti =
                      j.source?.mode === 'directory' &&
                      (j.source?.latest_per_subdir > 0 || j.pre_exec?.mode === 'per_subdir_script');
                    const remotePath = j.source.pattern
                      ? `${j.source.remote_path.replace(/\/$/, '')}/${j.source.pattern}`
                      : j.source.remote_path;
                    const maskedPath = maskText(remotePath);
                    const recentRuns = (state.allRuns || []).filter((r) => r.job_id === j.id).slice(0, 5).reverse();
                    const chips = [
                      isEncrypted ? `<span class="jc-chip enc">${LOCK_MICRO_SVG}密文</span>` : '',
                      isMulti ? '<span class="jc-chip multi">多租户</span>' : '',
                      j.pre_exec?.enabled && !isMulti ? '<span class="jc-chip">脚本</span>' : '',
                    ]
                      .filter(Boolean)
                      .join('');
                    const nextSub =
                      j.enabled && st.next_run_at
                        ? `<div class="muted num u-fs-2xs">下次 ${esc(fmtRelativeFuture(st.next_run_at))}</div>`
                        : !j.enabled
                          ? '<div class="muted u-fs-2xs">已暂停</div>'
                          : '';
                    const pct = Math.max(0, Math.min(100, Number(liveProg?.percent ?? 0)));
                    const statusCell = isRunning
                      ? `<span class="inline-badge run num">备份中 ${pct > 0 ? `${pct}%` : ''}</span>`
                      : `<div class="jtbl-status-cell">
                          ${!j.enabled ? statusBadge('disabled') : statusBadge(st.last_status)}
                          ${
                            recentRuns.length
                              ? `<div class="jc-hist-dots">${recentRuns
                                  .map((r) => `<span class="jc-hdot ${r.status === 'success' ? 'ok' : r.status === 'failed' ? 'err' : 'warn'}"></span>`)
                                  .join('')}</div>`
                              : ''
                          }
                        </div>`;
                    const matchedSrv = (state.servers || []).find(
                      (s) =>
                        s.source === 'managed' &&
                        s.ssh.host.toLowerCase() === j.ssh.host.toLowerCase() &&
                        Number(s.ssh.port) === Number(j.ssh.port),
                    );
                    const srvCellHtml = matchedSrv
                      ? `<span>${esc(displayName(matchedSrv))}</span>${matchedSrv.group ? `<span class="muted"> · ${esc(maskText(matchedSrv.group))}</span>` : ''}`
                      : privateEndpoint(j.ssh);
                    return `
              <tr class="clickable${sel ? ' is-batch-selected' : ''}" data-action="open-detail" data-id="${esc(j.id)}">
                ${batch ? `<td><input type="checkbox" class="job-batch-chk" data-change="job-batch-toggle" data-id="${esc(j.id)}" ${sel ? 'checked' : ''} aria-label="选择任务" /></td>` : ''}
                <td>
                  <div class="jtbl-name-cell">
                    <div class="jtbl-name-top">
                      <strong>${esc(displayName(j))}</strong>
                      ${chips}
                    </div>
                    <div class="jtbl-path-sub mono muted" title="${esc(maskedPath)}">${esc(maskedPath)}</div>
                  </div>
                </td>
                <td class="${matchedSrv ? '' : 'mono muted'}">${srvCellHtml}</td>
                <td>
                  <div>${esc(humanSchedule(j.schedule))}</div>
                  ${nextSub}
                </td>
                <td class="muted">${esc(j.retention.enabled ? humanRetention(j.retention) : '永久保留')}</td>
                <td class="r num"><strong>${item.active_backups} 份</strong><div class="muted u-fs-2xs">${fmtBytes(item.active_bytes)}</div></td>
                <td>${statusCell}</td>
                <td class="r u-nowrap">
                  <div class="jtbl-acts">
                    <input type="checkbox" class="sw sm" data-change="toggle-job" data-id="${esc(j.id)}" ${j.enabled ? 'checked' : ''} title="${j.enabled ? '点击暂停' : '点击开启'}" aria-label="开关自动备份" />
                    ${isRunning
                      ? `<button type="button" class="btn btn-subtle btn-xs danger-txt" data-action="cancel-job" data-id="${esc(j.id)}" title="取消本次备份">取消</button>`
                      : `<button type="button" class="btn btn-soft btn-xs" data-action="run-job" data-id="${esc(j.id)}">备份</button>`}
                    <button type="button" class="btn btn-ghost btn-xs" data-action="open-editor" data-id="${esc(j.id)}">编辑</button>
                    <button type="button" class="btn-open" data-action="open-detail" data-id="${esc(j.id)}">详情</button>
                  </div>
                </td>
              </tr>`;
                  })
                  .join('')
              : `<tr><td colspan="${batch ? 8 : 7}" class="zero-box">${state.jobs.length ? '没有符合条件的任务' : '还没有备份任务'}</td></tr>`
          }
        </tbody>
      </table>
    </div>`;
}
