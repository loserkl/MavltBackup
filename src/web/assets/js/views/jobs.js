import { state } from '../store.js';
import {
  dotClass,
  esc,
  fmtBytes,
  fmtTime,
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

/**
 * Jobs List / 3-Column Card Grid / Scenario Templates Renderer (Zero Inline JS).
 */
export function renderJobsSurface() {
  const surface = document.getElementById('jobs-surface');
  if (!surface) return;

  const tplCnt = document.getElementById('cnt-templates');
  if (tplCnt) tplCnt.textContent = String(TEMPLATES.length);

  const layoutLbl = document.getElementById('layout-toggle-lbl');
  if (layoutLbl) layoutLbl.textContent = state.jobsLayout === 'cards' ? '列表' : '卡片';

  if (state.jobsPageTab === 'templates') {
    surface.innerHTML = renderTemplatesGrid();
    return;
  }

  const q = (document.getElementById('job-search')?.value || '').trim().toLowerCase();
  const list = state.jobs.filter((item) => {
    const j = item.config;
    const st = item.state || {};
    if (state.jobsPageTab === 'enabled' && !j.enabled) return false;
    if (state.jobsPageTab === 'failed' && !(st.consecutive_failures > 0 || st.last_status === 'failed' || st.last_status === 'partial')) {
      return false;
    }
    if (q && !`${j.id} ${j.name} ${j.ssh.host} ${j.source.remote_path} ${j.destination.local_dir}`.toLowerCase().includes(q)) {
      return false;
    }
    return true;
  });

  if (state.jobSort === 'name') list.sort((a, b) => a.config.name.localeCompare(b.config.name, 'zh'));
  else if (state.jobSort === 'backups') list.sort((a, b) => b.active_backups - a.active_backups);
  else if (state.jobSort === 'status') list.sort((a, b) => Number(b.config.enabled) - Number(a.config.enabled));

  if (state.jobsLayout === 'list') {
    surface.innerHTML = renderJobsTable(list);
    return;
  }

  const showGuide = state.jobsPageTab === 'all' && !q && localStorage.getItem('mavltbackup_guide_dismissed') !== '1';

  // Centered 2-card Welcome Duo when user has 0 jobs yet (fixes awkward lonely top-left card!)
  if (!list.length && !q && state.jobsPageTab === 'all') {
    if (showGuide) {
      surface.innerHTML = `
        <div class="cards-grid empty-duo">
          ${renderGuideCard()}
          <div class="guide-card neutral-card">
            <div class="guide-ico subtle">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
            </div>
            <h3>创建第一个备份任务</h3>
            <p>填好服务器地址、账号密码与保存目录，即可自动按计划抓回备份。</p>
            <div class="tb-group" style="margin-top:4px;justify-content:center">
              <button type="button" class="btn btn-primary btn-sm" data-action="open-editor">新建备份任务</button>
              <button type="button" class="btn btn-soft btn-sm" data-action="set-jobs-tab" data-jtab="templates">从模板开始</button>
            </div>
          </div>
        </div>`;
    } else {
      surface.innerHTML = `
        <div class="panel-box zero-box" style="max-width:560px;margin:48px auto;padding:64px 28px">
          <div class="guide-ico subtle" style="margin-bottom:4px">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="6" rx="1.6"/><rect x="3" y="14" width="18" height="6" rx="1.6"/></svg>
          </div>
          <p style="font-size:15.5px;font-weight:700;color:var(--ink);margin:0">还没有备份任务</p>
          <p class="muted" style="margin:0 0 12px">点击下方按钮新建任务，或者从 ${TEMPLATES.length} 套常用模板里一键套用。</p>
          <div class="tb-group" style="justify-content:center">
            <button type="button" class="btn btn-primary" data-action="open-editor">新建备份任务</button>
            <button type="button" class="btn btn-soft" data-action="set-jobs-tab" data-jtab="templates">浏览常用模板</button>
          </div>
        </div>`;
    }
    return;
  }

  if (!list.length) {
    surface.innerHTML = `
      <div class="panel-box zero-box" style="max-width:520px;margin:40px auto">
        <p style="font-size:14.5px;font-weight:650;color:var(--ink);margin:0">没有符合条件的任务</p>
        <p class="muted" style="margin:0">试试换个关键词，或切换回「全部任务」查看。</p>
      </div>`;
    return;
  }

  const guideHtml = showGuide ? renderGuideCard() : '';
  surface.innerHTML = `<div class="cards-grid">${guideHtml}${list.map(renderJobCard).join('')}</div>`;
}

function renderGuideCard() {
  return `
    <div class="guide-card">
      <button type="button" class="guide-x" data-action="dismiss-guide" title="不再显示">✕</button>
      <div class="guide-ico">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg>
      </div>
      <h3>30 秒上手自动备份</h3>
      <p>不懂命令行也能轻松配置，点下方看图解引导，或直接套用 ${TEMPLATES.length} 套常见模板。</p>
      <div class="tb-group" style="margin-top:4px;justify-content:center">
        <button type="button" class="btn btn-primary btn-sm" data-action="start-tour">看图解引导</button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="set-jobs-tab" data-jtab="templates">挑个模板</button>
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

  const pills = TEMPLATE_CATEGORIES.map((c) => {
    const cnt = c.key === 'all' ? TEMPLATES.length : TEMPLATES.filter((t) => t.category === c.key).length;
    return `<button type="button" class="tpl-cat-pill ${cat === c.key ? 'active' : ''}" data-action="set-template-cat" data-cat="${c.key}">${esc(c.label)} <span class="tab-cnt">${cnt}</span></button>`;
  }).join('');

  return `
    <div class="tpl-filter-bar">
      <div class="tpl-cat-pills">${pills}</div>
      <div class="search-box compact">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7.5"/><line x1="20" y1="20" x2="16.5" y2="16.5"/></svg>
        <input id="tpl-search-input" value="${esc(state.templateSearch || '')}" placeholder="筛选模板（如 Redis、Docker、多租户）…" />
      </div>
    </div>
    ${filtered.length ? `
    <div class="cards-grid">
      ${filtered.map((t) => `
        <article class="job-card tpl-card">
          <div class="jc-body" data-action="open-editor" data-template="${t.key}" style="padding-top:16px">
            <div class="tpl-head-row">
              <h3 class="jc-title" style="margin:0;min-width:0;flex:1">
                <span class="jc-glyph">${ICONS[t.icon] || ICONS.server}</span>
                <span class="jc-title-txt" title="${esc(t.name)}">${esc(t.name)}</span>
              </h3>
              ${t.badge ? `<span class="inline-badge ${t.category === 'multi' ? 'run' : 'neutral'}" style="flex-shrink:0">${esc(t.badge)}</span>` : ''}
            </div>
            <p class="muted" style="margin:10px 0 12px;line-height:1.55">${esc(t.desc)}</p>
            <dl class="jc-specs">
              <div class="jc-spec"><dt>频率</dt><dd>${esc(t.sched_mode === 'custom_cron' ? humanSchedule({ cron: t.raw_cron }) : t.sched_mode === 'interval' ? `每 ${t.sched_interval}` : t.sched_mode === 'weekly' ? `每周日 ${pad2(t.sched_hour)}:${pad2(t.sched_min)}` : `每天 ${pad2(t.sched_hour)}:${pad2(t.sched_min)}`)}</dd></div>
              <div class="jc-spec"><dt>规则</dt><dd class="mono">${esc(t.pattern ? `${t.remote_path}/${t.pattern}` : t.remote_path)}</dd></div>
              <div class="jc-spec"><dt>保留</dt><dd>最近 ${t.keep_days} 天 · 保底 ${t.min_keep_count} 份</dd></div>
            </dl>
          </div>
          <div class="jc-foot">
            <span class="jc-next paused">${esc(t.pre_exec_enabled ? (t.pre_exec_trigger === 'always' ? '自动执行 .sh + 抓取' : '支持逐目录 .sh') : t.latest_per_subdir ? `每子目录最新 ${t.latest_per_subdir} 份` : modeText(t.source_mode))}</span>
            <button type="button" class="btn-open" data-action="open-editor" data-template="${t.key}">使用此模板 ↗</button>
          </div>
        </article>`).join('')}
    </div>` : `
    <div class="panel-box zero-box" style="max-width:480px;margin:32px auto">
      <p style="margin:0;font-weight:650;color:var(--ink)">没有匹配的模板</p>
      <p class="muted" style="margin:0">换个分类或清空搜索关键词试试。</p>
    </div>`}`;
}

function cardStatusMeta(item) {
  if (item.running) return ['run', '抓取中'];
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
  const nextTxt = isRunning
    ? (liveProg?.phase_label || '正在抓取中…')
    : !j.enabled
      ? '自动抓取已暂停'
      : st.next_run_at
        ? `下次：${fmtTime(st.next_run_at)}`
        : `计划：${humanSchedule(j.schedule)}`;
  const keepStr = j.retention.enabled
    ? `${humanRetention(j.retention)} · 保底 ${j.retention.min_keep_count} 份`
    : '永久保留（不自动删）';
  const preTag = j.pre_exec?.enabled
    ? j.pre_exec.mode === 'per_subdir_script'
      ? ' · 多租户 .sh'
      : ' · 含前置脚本'
    : '';
  const menuId = `card-menu-${j.id.replace(/[^a-zA-Z0-9_-]/g, '_')}`;

  return `
    <article class="job-card ${j.enabled ? '' : 'disabled'}">
      <div class="jc-top">
        <span class="jc-status-pill ${stCls}">
          <span class="jc-dot ${dotClass({ ...item, running: isRunning })}"></span>
          ${esc(stTxt)}
        </span>
        <div class="jc-tools">
          <button type="button" class="jc-ico-btn" data-action="open-editor" data-id="${esc(j.id)}" title="编辑设置">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
          </button>
          <button type="button" class="jc-ico-btn" data-action="run-job" data-id="${esc(j.id)}" ${isRunning ? 'disabled' : ''} title="立即抓取一次">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="12" cy="12" r="9"/><polygon points="10 8 16 12 10 16 10 8" fill="currentColor" stroke="none"/></svg>
          </button>
          <button type="button" class="jc-ico-btn" data-action="test-ssh-quick" data-id="${esc(j.id)}" title="测试 SSH 连接">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1" fill="currentColor"/></svg>
          </button>
          <button type="button" class="jc-ico-btn" data-action="open-dir" data-id="${esc(j.id)}" title="打开保存文件夹">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
          </button>
          <button type="button" class="jc-ico-btn" data-action="toggle-pop" data-pop="${menuId}" title="更多操作">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><circle cx="12" cy="5" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="12" cy="19" r="1.5"/></svg>
          </button>
          <div class="pop-menu hidden" id="${menuId}">
            <button type="button" class="pm-btn" data-action="toggle-job" data-id="${esc(j.id)}">${j.enabled ? '暂停自动抓取' : '开启自动抓取'}</button>
            <button type="button" class="pm-btn" data-action="preview-retention" data-id="${esc(j.id)}">清理预演</button>
            <button type="button" class="pm-btn" data-action="verify-backups" data-id="${esc(j.id)}">检查备份完整性</button>
            <button type="button" class="pm-btn" data-action="duplicate-job" data-id="${esc(j.id)}">复制为新任务</button>
            <button type="button" class="pm-btn danger" data-action="delete-job" data-id="${esc(j.id)}">删除此任务</button>
          </div>
        </div>
      </div>

      <div class="jc-body" data-action="open-detail" data-id="${esc(j.id)}">
        <h3 class="jc-title">
          <span class="jc-glyph">${ICONS.server}</span>
          <span class="jc-title-txt" title="${esc(j.name)}">${esc(j.name)}</span>
        </h3>
        <dl class="jc-specs">
          <div class="jc-spec"><dt>服务器</dt><dd class="mono num" title="${esc(j.ssh.username)}@${esc(j.ssh.host)}:${j.ssh.port}">${esc(j.ssh.username)}@${esc(j.ssh.host)}:${j.ssh.port}</dd></div>
          <div class="jc-spec"><dt>计划</dt><dd>${esc(humanSchedule(j.schedule))} · ${esc(modeText(j.source.mode))}${preTag}</dd></div>
          <div class="jc-spec"><dt>保留</dt><dd class="num">${esc(keepStr)} · 已存 ${item.active_backups} 份</dd></div>
        </dl>
        ${isRunning ? renderProgressBox(j.id, liveProg, 'card') : ''}
      </div>

      <div class="jc-foot">
        <span class="jc-next num ${j.enabled || isRunning ? '' : 'paused'}">${esc(nextTxt)}</span>
        <button type="button" class="btn-open" data-action="open-detail" data-id="${esc(j.id)}">查看 ↗</button>
      </div>
    </article>`;
}

function renderJobsTable(list) {
  return `
    <div class="panel-box tbl-box tall">
      <table class="tbl">
        <thead>
          <tr><th>任务名称</th><th>服务器</th><th>自动计划</th><th>保留策略</th><th class="r">本地已存</th><th>状态</th><th></th></tr>
        </thead>
        <tbody>
          ${list.length ? list.map((item) => {
            const j = item.config;
            const st = item.state || {};
            return `
              <tr class="clickable" data-action="open-detail" data-id="${esc(j.id)}">
                <td><strong>${esc(j.name)}</strong> <span class="muted mono" style="margin-left:6px">${esc(j.id)}</span></td>
                <td class="mono muted">${esc(j.ssh.username)}@${esc(j.ssh.host)}:${j.ssh.port}</td>
                <td>${esc(humanSchedule(j.schedule))}</td>
                <td class="muted">${esc(j.retention.enabled ? humanRetention(j.retention) : '不自动删')}</td>
                <td class="r">${item.active_backups} 份 · ${fmtBytes(item.active_bytes)}</td>
                <td>${item.running ? statusBadge('running') : !j.enabled ? statusBadge('disabled') : statusBadge(st.last_status)}</td>
                <td class="r">
                  <button type="button" class="btn btn-soft btn-xs" data-action="run-job" data-id="${esc(j.id)}">抓取</button>
                  <button type="button" class="btn btn-ghost btn-xs" data-action="open-editor" data-id="${esc(j.id)}">编辑</button>
                </td>
              </tr>`;
          }).join('') : `<tr><td colspan="7" class="zero-box">${state.jobs.length ? '没有符合条件的任务' : '还没有备份任务'}</td></tr>`}
        </tbody>
      </table>
    </div>`;
}
