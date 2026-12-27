import { displayName, maskText, patchStableHtml, privateEndpoint, privateText } from '../privacy.js';
import { state } from '../store.js';
import { renderPager } from './ledger.js';
import {
  authText,
  esc,
  fmtBytes,
  fmtDuration,
  fmtRelativeFuture,
  fmtTime,
  fmtUnix,
  humanizeError,
  humanPolicy,
  humanRetention,
  humanSchedule,
  humanTrigger,
  ICONS,
  modeText,
  preExecModeText,
  renderProgressBox,
  statusBadge,
} from '../formatters.js';

const LOCK_MICRO_SVG =
  '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';

function shortRetention(ret) {
  if (!ret || !ret.enabled) return '永久保留';
  const parts = [];
  if (Number(ret.keep_days) > 0) parts.push(`保留 ${ret.keep_days} 天`);
  if (Number(ret.max_total_size_mb) > 0) parts.push(`上限 ${ret.max_total_size_mb} MB`);
  return parts.length ? parts.join(' · ') : '按规则清理';
}

/**
 * Full-Page Task Detail View Renderer (Zero Inline JS, Declarative data-action).
 * Aligned with Servers workbench visual hierarchy: Hero Card + Alert Stack + KPI Strip + Sticky Pill Sub-Tabs.
 */
export function renderJobDetail(onMissing, findServerId = null) {
  const stage = document.getElementById('job-detail-stage');
  if (!stage) return;
  const item = state.jobs.find((x) => x.config.id === state.selectedJobId);
  if (!item) {
    if (onMissing) onMissing();
    return;
  }

  const j = item.config;
  const st = item.state || {};
  const liveProg = state.liveProgress[j.id] || item.progress || null;
  const isRunning = Boolean(item.running || liveProg);
  const jobRuns = state.allRuns.filter((r) => r.job_id === j.id);
  const testRes = state.inlineTest[j.id];
  const schedHuman = humanSchedule(j.schedule);
  const keepDays = j.retention.enabled ? j.retention.keep_days : -1;
  const isEncrypted = Boolean(j.destination?.encrypt_local);
  const encReady = Boolean(item.effective_encryption?.effective_ready);
  const isMulti =
    j.source?.mode === 'directory' &&
    (j.source?.latest_per_subdir > 0 || j.pre_exec?.mode === 'per_subdir_script');
  const failStreak = Number(st.consecutive_failures || 0);
  const hasErr = !isRunning && (failStreak > 0 || st.last_status === 'failed');
  const hasWarn = !isRunning && !hasErr && st.last_status === 'partial';
  const remotePath = j.source.pattern
    ? `${j.source.remote_path.replace(/\/$/, '')}/${j.source.pattern}`
    : j.source.remote_path;
  const maskedRemotePath = maskText(remotePath);

  const recentSlice = jobRuns.slice(0, 20);
  const okCnt = recentSlice.filter((r) => r.status === 'success').length;
  const failCnt = recentSlice.filter((r) => r.status === 'failed' || r.status === 'partial').length;
  const ratePct = recentSlice.length ? Math.round((okCnt / recentSlice.length) * 100) : null;
  const rateTone = ratePct !== null && ratePct < 70 ? 'err' : ratePct !== null && ratePct < 95 ? 'warn' : '';

  const alerts = [];
  if (hasErr || hasWarn) {
    alerts.push({
      level: hasErr ? 'err' : 'warn',
      title: hasErr
        ? `最近备份失败${failStreak > 1 ? `（连续 ${failStreak} 次）` : ''}`
        : '最近一次备份部分失败',
      detail: st.last_error ? maskText(humanizeError(st.last_error)) : '部分文件未能完成备份，请查看执行记录详情。',
      tech: st.last_error ? maskText(st.last_error) : '',
      acts: `
        <button type="button" class="btn btn-primary btn-xs" data-action="run-job" data-id="${esc(j.id)}">立即重试</button>
        <button type="button" class="btn btn-soft btn-xs" data-action="test-ssh-inline" data-id="${esc(j.id)}">测连</button>
        <button type="button" class="btn btn-ghost btn-xs" data-action="set-detail-tab" data-tab="runs">查看记录</button>
      `,
    });
  }
  if (isEncrypted && !encReady) {
    alerts.push({
      level: 'err',
      title: '本地加密密钥尚未就绪',
      detail: '加密恢复密钥未就绪，下次备份将自动中止以防明文落盘。',
      tech: '',
      acts: `
        <button type="button" class="btn btn-soft btn-xs" data-action="open-editor" data-id="${esc(j.id)}">检查密钥引用</button>
        <button type="button" class="btn btn-ghost btn-xs" data-action="switch-view" data-view="security">安全设置</button>
      `,
    });
  }

  const matchedServerId = typeof findServerId === 'function' ? findServerId(j) : null;
  const alertsHtml = alerts.length
    ? `<div class="srv-alert-stack">
        ${alerts
          .map(
            (a) => `
          <div class="srv-alert-item ${a.level === 'err' ? 'err' : ''}">
            <div class="srv-alert-main">
              <div class="srv-alert-title">${esc(a.title)}</div>
              <div class="srv-alert-detail">${esc(a.detail)}</div>
              ${a.tech ? `<div class="srv-alert-sug mono">${esc(a.tech)}</div>` : ''}
            </div>
            <div class="srv-alert-acts">${a.acts}</div>
          </div>`,
          )
          .join('')}
      </div>`
    : '';

  // Filter the complete inventory first. Only the visible rows need DOM nodes.
  let pager = null;
  function pageRows(rows) {
    const pageSize = state.detailPageSize;
    const last = Math.max(0, Math.ceil(rows.length / pageSize) - 1);
    const page = state.detailPage = Math.min(last, Math.max(0, state.detailPage));
    if (!last) return rows;
    pager = { page, pageSize, total: rows.length, unit: '份',
      prevAction: 'detail-prev-page', nextAction: 'detail-next-page',
      gotoAction: 'detail-goto-page', sizeAction: 'detail-page-size' };
    return rows.slice(page * pageSize, (page + 1) * pageSize);
  }

  let tabBody = '';
  if (state.detailSubTab === 'config') {
    const authBrief =
      j.ssh.auth_method === 'private_key'
        ? '私钥文件登录'
        : `${authText(j.ssh.auth_method)}${j.ssh.password_ref ? ' · 密码已加密保存' : ' · 尚未填密码'}`;

    tabBody = `
      <div class="detail-config-grid">
        <div class="igroup">
          <div class="igroup-head">服务器与备份内容</div>
          <div class="irow">
            <div class="irow-main">
              <span class="irow-ico">${ICONS.server}</span>
              <div class="irow-text">
                <span class="irow-k">服务器地址</span>
                <span class="irow-v mono num">${privateEndpoint(j.ssh)}${j.ssh.jump_host ? `<span class="sub">经跳板机 ${privateEndpoint(j.ssh.jump_host)}</span>` : ''}</span>
              </div>
            </div>
            <div class="irow-act">
              ${testRes ? `<span class="inline-badge ${testRes.state === 'ok' ? 'ok' : testRes.state === 'err' ? 'err' : 'neutral'}">${esc(maskText(testRes.text))}</span>` : ''}
              <button type="button" class="btn btn-subtle btn-xs" data-action="job-copy-address" title="包含真实地址和账号">复制地址</button>
              <button type="button" class="btn btn-ghost btn-xs" data-action="job-open-server" data-id="${esc(j.id)}">监控</button>
              <button type="button" class="btn btn-ghost btn-xs" data-action="job-open-logs" data-id="${esc(j.id)}">日志</button>
              <button type="button" class="btn btn-soft btn-xs ${testRes?.state === 'loading' ? 'is-loading' : ''}" data-action="test-ssh-inline" data-id="${esc(j.id)}" ${testRes?.state === 'loading' ? 'disabled' : ''}>测连</button>
            </div>
          </div>

          <div class="irow">
            <div class="irow-main">
              <span class="irow-ico">${ICONS.cloud}</span>
              <div class="irow-text">
                <span class="irow-k">备份路径</span>
                <span class="irow-v mono" title="${esc(maskedRemotePath)}">${esc(maskedRemotePath)}<span class="sub">${esc(modeText(j.source.mode))}${j.source.mode === 'latest' ? ` ${j.source.latest_count} 份` : ''}${j.source.mode === 'directory' && j.source.latest_per_subdir > 0 ? ` · 每子目录最新 ${j.source.latest_per_subdir} 份` : ''}${j.source.max_age_days > 0 ? ` · 近 ${j.source.max_age_days} 天` : ''}${j.source.mode === 'directory' && j.source.exclude_subdirs?.length ? ` · 忽略目录(${j.source.exclude_subdirs.length})：${esc(j.source.exclude_subdirs.slice(0, 6).join(', '))}${j.source.exclude_subdirs.length > 6 ? '…' : ''}` : ''}</span></span>
              </div>
            </div>
            <div class="irow-act">
              <button type="button" class="btn btn-ghost btn-xs" data-action="job-open-files" data-id="${esc(j.id)}" data-path="${esc(j.source.remote_path)}">文件</button>
              <button type="button" class="btn btn-soft btn-xs" data-action="scan-remote-from-config" data-id="${esc(j.id)}">预览远端</button>
            </div>
          </div>

          ${
            j.pre_exec?.enabled
              ? `
          <div class="irow">
            <div class="irow-main">
              <span class="irow-ico">${ICONS.terminal}</span>
              <div class="irow-text">
                <span class="irow-k">备份前脚本（${esc(preExecModeText(j.pre_exec.mode))}）</span>
                <span class="irow-v mono">${
                  j.pre_exec.mode === 'per_subdir_script'
                    ? `${esc(maskText((j.pre_exec.subdir_base_path || j.source.remote_path).replace(/\/$/, '')))}/*/${esc(j.pre_exec.script_name || 'backup.sh')}`
                    : j.pre_exec.mode === 'script_path'
                      ? `${esc(maskText(j.pre_exec.script_path || '未设置'))}${j.pre_exec.args?.length ? ` ${esc(maskText(j.pre_exec.args.join(' ')))}` : ''}`
                      : '动态 Shell 脚本（高危拦截已开启）'
                }<span class="sub">${j.pre_exec.trigger === 'manual_only' ? '仅手动备份时执行' : '每次备份前执行'} · 超时 ${j.pre_exec.timeout_secs || 300}s${j.pre_exec.mode === 'per_subdir_script' && j.pre_exec.continue_on_error ? ' · 单租户失败继续' : ''}${j.pre_exec.include_subdirs?.length ? ` · 仅 ${esc(j.pre_exec.include_subdirs.join(','))}` : ''}${j.pre_exec.exclude_subdirs?.length ? ` · 跳过 ${esc(j.pre_exec.exclude_subdirs.join(','))}` : ''}</span></span>
              </div>
            </div>
            <div class="irow-act">
              <span class="inline-badge ok">安全防护中</span>
            </div>
          </div>`
              : ''
          }

          <div class="irow">
            <div class="irow-main">
              <span class="irow-ico">${ICONS.key}</span>
              <div class="irow-text">
                <span class="irow-k">登录与安全验证</span>
                <span class="irow-v">${esc(authBrief)}${j.ssh.private_key_path ? ` · ${privateText(j.ssh.private_key_path, '私钥路径')}` : ''}<span class="sub">${esc(humanPolicy(j.ssh.host_key_policy))}</span></span>
              </div>
            </div>
            <div class="irow-act">
              <button type="button" class="btn btn-subtle btn-xs" data-action="switch-view" data-view="security">安全设置</button>
            </div>
          </div>
        </div>

        <div class="igroup">
          <div class="igroup-head">本机保存与 N 天自动清理</div>
          <div class="irow">
            <div class="irow-main">
              <span class="irow-ico">${ICONS.folder}</span>
              <div class="irow-text">
                <span class="irow-k">保存到本机</span>
                <span class="irow-v mono" title="${esc(maskText(j.destination.local_dir))}">${esc(maskText(j.destination.local_dir))}<span class="sub">${j.destination.organize_by_date ? '按日期建子文件夹' : '平铺存放'}</span></span>
              </div>
            </div>
            <div class="irow-act">
              <button type="button" class="btn btn-soft btn-xs" data-action="open-dir" data-id="${esc(j.id)}">打开文件夹</button>
            </div>
          </div>

          <div class="irow">
            <div class="irow-main">
              <span class="irow-ico">${ICONS.lock}</span>
              <div class="irow-text">
                <span class="irow-k">本地加密状态</span>
                <span class="irow-v">${
                  isEncrypted
                    ? `AES-256-GCM 加密 · <code>${privateText(j.destination.encryption_key_ref, '密钥引用')}</code><span class="sub">${encReady ? '密钥已就绪' : '密钥未就绪（备份前将中止）'}${item.legacy_plaintext_count > 0 ? ` · ${item.legacy_plaintext_count} 份旧明文` : ''}</span>`
                    : '未开启本地加密<span class="sub">可在「编辑设置」中启用</span>'
                }</span>
              </div>
            </div>
            <div class="irow-act">
              ${isEncrypted && item.legacy_plaintext_count > 0 ? `<button type="button" class="btn btn-soft btn-xs" data-action="preview-enc-migration" data-id="${esc(j.id)}">旧明文迁移预演</button>` : ''}
              <span class="inline-badge ${isEncrypted ? (encReady ? 'ok' : 'err') : 'neutral'}">${isEncrypted ? (encReady ? '密文保护' : '密钥待检') : '明文'}</span>
            </div>
          </div>

          <div class="irow">
            <div class="irow-main">
              <span class="irow-ico">${ICONS.recycle}</span>
              <div class="irow-text">
                <span class="irow-k">过期自动清理</span>
                <span class="irow-v num">${esc(humanRetention(j.retention))}<span class="sub">${j.source.mode === 'directory' && j.source.latest_per_subdir > 0 ? `每子目录至少留 ${j.retention.min_keep_count} 份兜底` : `至少留 ${j.retention.min_keep_count} 份兜底`}</span></span>
              </div>
            </div>
            <div class="irow-act">
              <div class="seg-rect">
                ${[7, 14, 30, 90].map((d) => `<button type="button" class="sr-b ${keepDays === d ? 'active' : ''}" data-action="patch-keep-days" data-id="${esc(j.id)}" data-days="${d}">${d}天</button>`).join('')}
                <button type="button" class="sr-b ${!j.retention.enabled ? 'active' : ''}" data-action="patch-keep-off" data-id="${esc(j.id)}">不删</button>
              </div>
              <button type="button" class="btn btn-ghost btn-xs" data-action="preview-retention" data-id="${esc(j.id)}">清理预演</button>
            </div>
          </div>

          <div class="irow">
            <div class="irow-main">
              <span class="irow-ico">${ICONS.shield}</span>
              <div class="irow-text">
                <span class="irow-k">本地已存备份</span>
                <span class="irow-v num">${item.active_backups} 份 · 共 ${fmtBytes(item.active_bytes)}<span class="sub">SHA-256 防损坏校验</span></span>
              </div>
            </div>
            <div class="irow-act">
              <button type="button" class="btn btn-ghost btn-xs" data-action="verify-backups" data-id="${esc(j.id)}">检查完整性</button>
            </div>
          </div>
        </div>

        <div class="igroup detail-config-span2">
          <div class="igroup-head">自动计划与传输保护</div>
          <div class="irow">
            <div class="irow-main">
              <span class="irow-ico">${ICONS.clock}</span>
              <div class="irow-text">
                <span class="irow-k">备份频率</span>
                <span class="irow-v num">${esc(schedHuman)}<span class="sub">下次 ${esc(fmtTime(st.next_run_at))}${j.enabled && st.next_run_at ? `（${esc(fmtRelativeFuture(st.next_run_at))}）` : ''}</span></span>
              </div>
            </div>
            <div class="irow-act">
              <div class="seg-rect">
                <button type="button" class="sr-b ${j.schedule.cron === '30 3 * * *' ? 'active' : ''}" data-action="patch-sched" data-id="${esc(j.id)}" data-cron="30 3 * * *">每天03:30</button>
                <button type="button" class="sr-b ${j.schedule.every === '6h' ? 'active' : ''}" data-action="patch-sched" data-id="${esc(j.id)}" data-every="6h">每6小时</button>
                <button type="button" class="sr-b ${j.schedule.every === '1h' ? 'active' : ''}" data-action="patch-sched" data-id="${esc(j.id)}" data-every="1h">每小时</button>
              </div>
            </div>
          </div>

          <div class="irow">
            <div class="irow-main">
              <span class="irow-ico">${ICONS.lock}</span>
              <div class="irow-text">
                <span class="irow-k">保护机制</span>
                <span class="irow-v">防残缺等待 ${j.source.stability_wait_secs} 秒 · ${j.destination.resume_partial ? '支持断网续传' : '直传'}${j.destination.bandwidth_limit_kbps ? ` · 限速 ${j.destination.bandwidth_limit_kbps} KB/s` : ''}</span>
              </div>
            </div>
            <div class="irow-act">
              <span class="muted num">上次成功：${esc(fmtTime(st.last_success_at))}</span>
            </div>
          </div>
        </div>
      </div>`;
  } else if (state.detailSubTab === 'backups') {
    const cached = state.jobBackups[j.id];
    const allRows = cached?.items || [];
    const retWarn = cached?.retention_warning || '';
    const drills = state.jobDrills[j.id] || [];
    const latestDrill = drills[0] || null;
    const bq = (state.detailBackupsSearch || '').trim().toLowerCase();
    const bf = state.detailBackupsFilter || 'all';
    const tenantCounts = new Map();
    for (const b of allRows) {
      if (b.tenant_group) tenantCounts.set(b.tenant_group, (tenantCounts.get(b.tenant_group) || 0) + 1);
    }
    const tenants = Array.from(tenantCounts.entries()).sort((a, b) => a[0].localeCompare(b[0]));
    const activeTenant = state.detailBackupsTenant && tenantCounts.has(state.detailBackupsTenant) ? state.detailBackupsTenant : 'all';
    const pinnedCnt = allRows.filter((b) => b.pinned).length;
    const encCnt = allRows.filter((b) => b.encrypted).length;
    const expCnt = allRows.filter(
      (b) => !b.protected && (b.retention_action === 'delete' || (b.expires_in_days !== null && b.expires_in_days <= 0)),
    ).length;

    const rows = pageRows(allRows.filter((b) => {
      if (activeTenant !== 'all' && b.tenant_group !== activeTenant) return false;
      if (bf === 'pinned' && !b.pinned) return false;
      if (bf === 'encrypted' && !b.encrypted) return false;
      if (
        bf === 'expiring' &&
        (b.protected || (b.retention_action !== 'delete' && !(b.expires_in_days !== null && b.expires_in_days <= 0)))
      ) {
        return false;
      }
      if (
        bq &&
        !`${b.relative_path || ''} ${b.file_name || ''} ${b.tenant_group || ''} ${b.sha256 || ''}`.toLowerCase().includes(bq)
      ) {
        return false;
      }
      return true;
    }));

    const bPills = [
      ['all', '全部', allRows.length],
      ['pinned', '已锁定', pinnedCnt],
      ['encrypted', '密文', encCnt],
      ['expiring', '待清理', expCnt],
    ];

    const drillBanner = latestDrill
      ? `<div class="drill-banner">
          <div>
            <strong>最近恢复演练：</strong>
            <span class="inline-badge ${latestDrill.restore_ok ? 'ok' : 'err'}">${latestDrill.restore_ok ? '隔离试恢复通过' : '演练失败'}</span>
            <span class="muted num u-ml-6">${esc(fmtTime(latestDrill.executed_at))} · ${fmtBytes(latestDrill.restored_bytes)} · ${fmtDuration(latestDrill.duration_ms)}</span>
          </div>
          <button type="button" class="btn btn-ghost btn-xs" data-action="show-drill-history" data-id="${esc(j.id)}">查看演练记录 (${drills.length})</button>
        </div>`
      : '';

    const tenantBarHtml =
      tenants.length >= 2
        ? `<div class="detail-tenant-bar">
            <span class="muted u-fs-xs u-shrink-0">租户目录：</span>
            <button type="button" class="jobs-pill-btn ${activeTenant === 'all' ? 'active' : ''}" data-action="set-detail-backups-tenant" data-tenant="all">全部 <span class="jp-cnt num">${allRows.length}</span></button>
            ${tenants
              .map(
                ([tg, cnt]) =>
                  `<button type="button" class="jobs-pill-btn mono ${activeTenant === tg ? 'active' : ''}" data-action="set-detail-backups-tenant" data-tenant="${esc(tg)}">${esc(maskText(tg))} <span class="jp-cnt num">${cnt}</span></button>`,
              )
              .join('')}
          </div>`
        : '';

    tabBody = `
      <div class="panel-box detail-table-card">
        <div class="jobs-filter-bar">
          <div class="jobs-filter-l">
            <div class="search-box compact">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7.5"/><line x1="20" y1="20" x2="16.5" y2="16.5"/></svg>
              <input id="detail-backups-search" value="${esc(state.detailBackupsSearch || '')}" placeholder="筛选备份文件、租户目录或校验码…" />
            </div>
            <div class="jobs-attr-filters">
              ${bPills
                .filter(([k, , cnt]) => k === 'all' || cnt > 0 || bf === k)
                .map(
                  ([k, lbl, cnt]) =>
                    `<button type="button" class="jobs-pill-btn ${bf === k ? 'active' : ''}" data-action="set-detail-backups-filter" data-filter="${k}">${esc(lbl)} <span class="jp-cnt num">${cnt}</span></button>`,
                )
                .join('')}
            </div>
          </div>
          <div class="jobs-filter-r">
            <button type="button" class="btn btn-soft btn-xs" data-action="open-dir" data-id="${esc(j.id)}">打开文件夹</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="verify-backups" data-id="${esc(j.id)}">检查完整性</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="drill-backup" data-id="${esc(j.id)}">恢复演练</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="preview-retention" data-id="${esc(j.id)}">清理预演</button>
          </div>
        </div>
        ${tenantBarHtml}
        ${drillBanner}
        ${retWarn ? `<div class="sec-notice"><strong>保留保护提示：</strong>${esc(retWarn)}</div>` : ''}
        ${pager ? '<div id="detail-pager" class="ledger-pager"></div>' : ''}
        <div class="tbl-box tall">
          <table class="tbl">
            <thead><tr><th>备份文件名</th><th class="r">大小</th><th>备份时间</th><th>保留状态</th><th>校验码</th><th class="r">操作</th></tr></thead>
            <tbody>
              ${
                rows.length
                  ? rows
                      .map(
                        (b) => `
              <tr>
                <td class="path-wrap"><span class="mono" title="${esc(maskText(b.local_path))}">${esc(maskText(b.relative_path || b.file_name))}</span>${b.encrypted ? ' <span class="inline-badge ok">密文</span>' : ''}${b.pinned ? ' <span class="inline-badge ok">已锁定</span>' : ''}${!b.exists ? ' <span class="inline-badge err">已移除</span>' : ''}</td>
                <td class="r">${fmtBytes(b.size)}</td>
                <td class="num muted">${esc(fmtTime(b.created_at))}</td>
                <td title="${esc(maskText(b.retention_reason || ''))}">${
                  b.protected
                    ? `<span class="inline-badge ok">保底受保护${b.tenant_group ? ` · ${esc(b.tenant_group)}` : ''}</span>`
                    : b.retention_action === 'delete'
                      ? '<span class="inline-badge warn">下次自动清理</span>'
                      : b.retention_reason && b.retention_reason.includes('outside current job local_dir')
                        ? '<span class="inline-badge neutral">旧目录保留</span>'
                        : b.expires_in_days !== null
                          ? b.expires_in_days > 0
                            ? `<span class="muted num">还可保留 ${b.expires_in_days} 天</span>`
                            : '<span class="inline-badge warn">下次自动清理</span>'
                          : '<span class="muted">永久保留</span>'
                }</td>
                <td>${b.sha256 ? `<code class="copyable" data-action="copy-text" data-copy="${esc(b.sha256)}" data-label="已复制校验码">${esc(b.sha256.slice(0, 10))}…</code>` : '—'}</td>
                <td class="r u-nowrap">
                  ${b.encrypted ? `<button type="button" class="btn btn-soft btn-xs" data-action="open-decrypt-modal" data-id="${esc(j.id)}" data-tid="${b.id}" data-name="${esc(b.relative_path || b.file_name || '')}" data-key-ref="${esc(j.destination.encryption_key_ref || '')}" ${b.exists ? '' : 'disabled'}>解密</button>` : ''}
                  <button type="button" class="btn btn-subtle btn-xs" data-action="toggle-pin-backup" data-id="${esc(j.id)}" data-tid="${b.id}" data-pinned="${b.pinned ? '1' : '0'}">${b.pinned ? '解锁' : '锁定'}</button>
                  <button type="button" class="btn btn-subtle btn-xs" data-action="drill-backup" data-id="${esc(j.id)}" data-tid="${b.id}" ${b.exists ? '' : 'disabled'}>演练</button>
                  <button type="button" class="btn btn-subtle btn-xs" data-action="reveal-file" data-id="${esc(j.id)}" data-path="${esc(b.local_path)}" ${b.exists ? '' : 'disabled'}>定位</button>
                </td>
              </tr>`,
                      )
                      .join('')
                  : `<tr><td colspan="6" class="zero-box">${
                      !cached
                        ? '<span class="spin-ring"></span> 正在加载备份文件…'
                        : allRows.length
                          ? '没有符合筛选条件的备份文件'
                          : '本地尚无备份，点右上角「立即备份」试试'
                    }</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>`;
  } else if (state.detailSubTab === 'trash') {
    const trashResp = state.jobTrash[j.id];
    const allItems = trashResp?.items || [];
    const items = pageRows(allItems);
    tabBody = `
      <div class="panel-box detail-table-card">
        <div class="jobs-filter-bar">
          <span class="muted">本地回收区${trashResp ? `（共 ${allItems.length} 份 · ${fmtBytes(trashResp.quarantined_bytes || 0)}）` : ''}：清理的备份先软删隔离至此，到期前可一键无损还原</span>
          <button type="button" class="btn btn-soft btn-xs" data-action="refresh-job-trash" data-id="${esc(j.id)}">刷新回收区</button>
        </div>
        ${pager ? '<div id="detail-pager" class="ledger-pager"></div>' : ''}
        <div class="tbl-box tall">
          <table class="tbl">
            <thead><tr><th>原备份文件</th><th class="r">大小</th><th>移入时间</th><th>校验码</th><th>状态</th><th class="r">操作</th></tr></thead>
            <tbody>
              ${
                items.length
                  ? items
                      .map((t) => {
                        const sz = Number(t.local_size || t.remote_size || 0);
                        const fname = (t.local_path || t.remote_path || `#${t.id}`).split('/').pop();
                        return `
              <tr>
                <td class="path-wrap"><span class="mono" title="${esc(maskText(t.local_path || ''))}">${esc(maskText(fname))}</span>${t.encrypted ? ' <span class="inline-badge ok">密文</span>' : ''}</td>
                <td class="r num">${fmtBytes(sz)}</td>
                <td class="num muted">${esc(fmtTime(t.trashed_at || t.created_at))}</td>
                <td>${t.sha256 ? `<code class="copyable" data-action="copy-text" data-copy="${esc(t.sha256)}" data-label="已复制校验码">${esc(t.sha256.slice(0, 10))}…</code>` : '—'}</td>
                <td>${t.trash_path ? '<span class="inline-badge ok">隔离可还原</span>' : '<span class="inline-badge neutral">无隔离副本</span>'}</td>
                <td class="r">
                  <button type="button" class="btn btn-soft btn-xs" data-action="restore-trash-item" data-id="${esc(j.id)}" data-tid="${t.id}" ${t.trash_path ? '' : 'disabled'}>安全还原</button>
                </td>
              </tr>`;
                      })
                      .join('')
                  : `<tr><td colspan="6" class="zero-box">${trashResp ? '回收区当前为空' : '<span class="spin-ring"></span> 正在加载回收区…'}</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>`;
  } else if (state.detailSubTab === 'runs') {
    tabBody = `
      <div class="panel-box tbl-box tall">
        <table class="tbl">
          <thead><tr><th>时间</th><th>触发方式</th><th>结果</th><th class="r">新增 / 已有 / 失败</th><th class="r">下载大小</th><th class="r">用时</th><th></th></tr></thead>
          <tbody>
            ${
              jobRuns.length
                ? jobRuns
                    .slice(0, 40)
                    .map(
                      (r) => `
              <tr class="clickable" data-action="inspect-run" data-run-id="${esc(r.id)}">
                <td class="num">${esc(fmtTime(r.started_at))}</td>
                <td class="muted">${esc(humanTrigger(r.trigger))}</td>
                <td title="${esc(maskText(r.error_message || ''))}">${statusBadge(r.status)}</td>
                <td class="r">${r.files_downloaded} / ${r.files_skipped} / ${r.files_failed}</td>
                <td class="r">${fmtBytes(r.bytes_downloaded)}</td>
                <td class="r muted">${fmtDuration(r.duration_ms)}</td>
                <td class="r muted">›</td>
              </tr>`,
                    )
                    .join('')
                : '<tr><td colspan="7" class="zero-box">暂无执行记录</td></tr>'
            }
          </tbody>
        </table>
      </div>`;
  } else if (state.detailSubTab === 'remote') {
    const prev = state.remotePreview[j.id];
    const scripts = prev?.tenant_scripts || [];
    tabBody = `
      ${prev?.error ? `<div class="err-human"><strong>扫描未能完成</strong>${esc(maskText(humanizeError(prev.error)))}<div class="err-tech mono">${esc(maskText(prev.error))}</div></div>` : ''}
      ${
        scripts.length
          ? `
      <div class="panel-box tbl-box">
        <div class="panel-head"><span>将按顺序执行的租户脚本（共 ${scripts.length} 个）</span><span class="inline-badge ok">自动 cd 至各自目录</span></div>
        <table class="tbl">
          <thead><tr><th>租户目录</th><th>脚本路径</th></tr></thead>
          <tbody>
            ${scripts.map((sc) => `<tr><td><strong>${esc(sc.subdir_name)}</strong></td><td class="path-wrap"><code>${esc(maskText(sc.script_path))}</code></td></tr>`).join('')}
          </tbody>
        </table>
      </div>`
          : ''
      }
      <div class="panel-box detail-table-card">
        <div class="jobs-filter-bar">
          <span class="muted">${prev ? (prev.error ? '无法读取远端目录' : `${scripts.length ? `${scripts.length} 个租户脚本 · ` : ''}匹配 ${prev.count} 个文件`) : '预览远端待备份文件与脚本（不产生实际下载）'}</span>
          <button type="button" class="btn btn-primary btn-sm" data-action="scan-remote" data-id="${esc(j.id)}">扫描远端</button>
        </div>
        <div class="tbl-box tall">
          <table class="tbl">
            <thead><tr><th>服务器上的文件</th><th class="r">大小</th><th>最后修改时间</th><th>状态</th></tr></thead>
            <tbody>
              ${
                prev?.files?.length
                  ? prev.files
                      .map(
                        (f) => `
              <tr>
                <td class="path-wrap"><code title="${esc(maskText(f.remote_path))}">${esc(maskText(f.remote_path))}</code></td>
                <td class="r">${fmtBytes(f.size)}</td>
                <td class="num muted">${esc(fmtUnix(f.mtime))}</td>
                <td title="${esc(maskText(f.sync_reason || ''))}">${f.already_synced ? '<span class="inline-badge neutral">电脑上已有</span>' : '<span class="inline-badge run">下次备份</span>'}</td>
              </tr>`,
                      )
                      .join('')
                  : `<tr><td colspan="4" class="zero-box">${prev ? (prev.error ? '请检查上方提示后重试' : '当前规则未匹配到远端文件') : '点击右上角「扫描远端」查看'}</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>`;
  }

  const heroChips = [
    j.os === 'windows' ? '<span class="jc-chip multi">Windows Server</span>' : '',
    isEncrypted ? `<span class="jc-chip enc">${LOCK_MICRO_SVG}AES-256 密文</span>` : '',
    isMulti ? '<span class="jc-chip multi">多租户</span>' : '',
    j.pre_exec?.enabled && !isMulti ? '<span class="jc-chip">前置脚本</span>' : '',
  ]
    .filter(Boolean)
    .join('');

  const glyphTone = isRunning ? 'is-run' : hasErr ? 'is-err' : isEncrypted ? 'is-enc' : isMulti ? 'is-multi' : '';
  const trashCount = state.jobTrash[j.id]?.items?.length || 0;
  const jobIdx = state.jobs.findIndex((x) => x.config.id === j.id);
  const prevJob = state.jobs.length > 1 && jobIdx >= 0 ? state.jobs[(jobIdx - 1 + state.jobs.length) % state.jobs.length] : null;
  const nextJob = state.jobs.length > 1 && jobIdx >= 0 ? state.jobs[(jobIdx + 1) % state.jobs.length] : null;
  const jobNavHtml = prevJob && nextJob
    ? `<div class="detail-nav-group" role="group" aria-label="切换备份任务">
        <button type="button" class="ico-btn" data-action="detail-prev-job" title="上一个：${esc(displayName(prevJob.config))}" aria-label="上一个任务">‹</button>
        <span class="detail-nav-pos">${jobIdx + 1}/${state.jobs.length}</span>
        <button type="button" class="ico-btn" data-action="detail-next-job" title="下一个：${esc(displayName(nextJob.config))}" aria-label="下一个任务">›</button>
      </div>`
    : '';

  const chromeHtml = `
    <div class="detail-hero-card">
      <div class="detail-hero-main">
        <div class="detail-title-row">
          <span class="jc-glyph lg ${glyphTone}">${isMulti ? ICONS.layers : isEncrypted ? ICONS.lock : ICONS.server}</span>
          <div class="detail-title-col">
            <div class="detail-title-line">
              <h2 class="detail-title">${esc(displayName(j))}</h2>
              <code class="copyable" data-action="job-copy-id" title="复制原始任务编号">${esc(maskText(j.id))}</code>
              ${isRunning ? statusBadge('running') : !j.enabled ? statusBadge('disabled') : statusBadge(st.last_status)}
              ${heroChips}
            </div>
            <div class="detail-hero-sub num">
              <span class="mono">${privateEndpoint(j.ssh)}</span>
              <span class="detail-dot-sep" aria-hidden="true">·</span>
              <span class="mono detail-sub-path" title="${esc(maskedRemotePath)}">${esc(maskedRemotePath)}</span>
            </div>
            ${j.description ? `<p class="detail-desc">${esc(maskText(j.description))}</p>` : ''}
          </div>
        </div>
      </div>
      <div class="detail-actions">
        ${jobNavHtml}
        ${isRunning
          ? `<button type="button" class="btn btn-danger" data-action="cancel-job" data-id="${esc(j.id)}">取消备份</button>`
          : `<button type="button" class="btn btn-primary" data-action="run-job" data-id="${esc(j.id)}">立即备份</button>`}
        <button type="button" class="btn btn-ghost" data-action="open-editor" data-id="${esc(j.id)}">编辑设置</button>
        ${matchedServerId ? `<button type="button" class="btn btn-ghost" data-action="ov-open-srv-tab" data-id="${esc(matchedServerId)}" data-tab="monitor" title="打开对应服务器运维面板">打开主机</button>` : ''}
        <label class="srv-auto-chip ${j.enabled ? 'active' : ''}" title="${j.enabled ? '点击暂停自动备份' : '点击开启自动备份'}">
          <span class="srv-auto-dot" aria-hidden="true"></span>
          <span>${j.enabled ? '自动备份' : '已暂停'}</span>
          <input type="checkbox" class="sw sm" data-change="toggle-job" data-id="${esc(j.id)}" ${j.enabled ? 'checked' : ''} />
        </label>
        <div class="more-wrap u-rel">
          <button type="button" class="ico-btn srv-more-btn" data-action="toggle-pop" data-pop="detail-more-menu" aria-label="更多">⋯</button>
          <div class="pop-menu hidden" id="detail-more-menu">
            <button type="button" class="pm-btn" data-action="test-ssh-inline" data-id="${esc(j.id)}">测试 SSH 连接</button>
            <button type="button" class="pm-btn" data-action="open-dir" data-id="${esc(j.id)}">打开保存文件夹</button>
            <button type="button" class="pm-btn" data-action="preview-retention" data-id="${esc(j.id)}">清理预演</button>
            <button type="button" class="pm-btn" data-action="verify-backups" data-id="${esc(j.id)}">检查备份完整性</button>
            <button type="button" class="pm-btn" data-action="duplicate-job" data-id="${esc(j.id)}">复制为新任务</button>
            <div class="pm-sep"></div>
            <button type="button" class="pm-btn danger" data-action="delete-job" data-id="${esc(j.id)}">删除此任务</button>
          </div>
        </div>
      </div>
    </div>

    ${isRunning ? renderProgressBox(j.id, liveProg, 'detail') : ''}
    ${alertsHtml}

    <div class="detail-kpi-grid">
      <div class="m-card clickable" data-action="set-detail-tab" data-tab="backups" title="查看本地备份文件">
        <div class="m-label">
          <span>本地已存备份</span>
          <span class="m-ico cyan" aria-hidden="true">${ICONS.database}</span>
        </div>
        <div class="m-val num">${item.active_backups} 份</div>
        <div class="m-sub num">${fmtBytes(item.active_bytes)} · ${esc(shortRetention(j.retention))}</div>
      </div>

      <div class="m-card">
        <div class="m-label">
          <span>下次自动计划</span>
          <span class="m-ico" aria-hidden="true">${ICONS.clock}</span>
        </div>
        <div class="m-val m-val-uptime num">${isRunning ? '正在备份' : !j.enabled ? '已暂停' : esc(fmtRelativeFuture(st.next_run_at))}</div>
        <div class="m-sub num">${j.enabled && st.next_run_at ? `${esc(fmtTime(st.next_run_at))} · ` : ''}${esc(schedHuman)}</div>
      </div>

      <div class="m-card clickable ${rateTone ? `tone-${rateTone}` : ''}" data-action="set-detail-tab" data-tab="runs" title="查看执行记录">
        <div class="m-label">
          <span>近期成功率</span>
          <span class="m-ico ok" aria-hidden="true">${ICONS.shield}</span>
        </div>
        <div class="m-val num">${ratePct !== null ? `${ratePct}%` : '—'}</div>
        <div class="m-health-bar"><div class="m-health-fill ${rateTone}" style="width:${ratePct !== null ? ratePct : 0}%"></div></div>
        <div class="m-sub num">${recentSlice.length ? `${okCnt} 成功 · ${failCnt} 异常 · 上次 ${esc(fmtTime(st.last_success_at))}` : '尚未执行过备份'}</div>
      </div>

      <div class="m-card ${isEncrypted && !encReady ? 'tone-err' : ''}">
        <div class="m-label">
          <span>安全与加密</span>
          <span class="m-ico ${isEncrypted ? (encReady ? 'ok' : 'warn') : ''}" aria-hidden="true">${ICONS.lock}</span>
        </div>
        <div class="m-val m-val-uptime">${isEncrypted ? (encReady ? '密文保护' : '密钥待检') : 'SHA-256 校验'}</div>
        <div class="m-sub">${esc(humanPolicy(j.ssh.host_key_policy))} · ${esc(authText(j.ssh.auth_method))}</div>
      </div>
    </div>`;

  const tabsInnerHtml = `
      <div class="u-tabs">
        <button type="button" class="u-tab" data-action="set-detail-tab" data-tab="config">
          ${ICONS.server}
          <span>配置概览</span>
        </button>
        <button type="button" class="u-tab" data-action="set-detail-tab" data-tab="backups">
          ${ICONS.archive}
          <span>本地备份</span>
          <span class="tab-cnt">${item.active_backups}</span>
        </button>
        <button type="button" class="u-tab" data-action="set-detail-tab" data-tab="trash">
          ${ICONS.recycle}
          <span>回收区</span>
          ${trashCount ? `<span class="tab-cnt">${trashCount}</span>` : ''}
        </button>
        <button type="button" class="u-tab" data-action="set-detail-tab" data-tab="runs">
          ${ICONS.clock}
          <span>执行记录</span>
          <span class="tab-cnt">${jobRuns.length}</span>
        </button>
        <button type="button" class="u-tab" data-action="set-detail-tab" data-tab="remote">
          ${ICONS.cloud}
          <span>远端预览</span>
        </button>
      </div>
      <div class="detail-tabs-tools">
        <button type="button" class="btn btn-ghost btn-sm" data-action="open-dir" data-id="${esc(j.id)}">打开目录</button>
        <button type="button" class="btn btn-soft btn-sm ${testRes?.state === 'loading' ? 'is-loading' : ''}" data-action="test-ssh-inline" data-id="${esc(j.id)}" ${testRes?.state === 'loading' ? 'disabled' : ''}>测连</button>
      </div>`;

  let chromeSlot = stage.querySelector(':scope > .detail-chrome-slot');
  let tabsBar = stage.querySelector(':scope > .detail-tabs-bar');
  let bodySlot = stage.querySelector(':scope > .detail-body-slot');
  if (!chromeSlot || !tabsBar || !bodySlot) {
    stage.innerHTML = '<div class="detail-chrome-slot"></div><div class="detail-tabs-bar"></div><div class="detail-body-slot"></div>';
    chromeSlot = stage.querySelector(':scope > .detail-chrome-slot');
    tabsBar = stage.querySelector(':scope > .detail-tabs-bar');
    bodySlot = stage.querySelector(':scope > .detail-body-slot');
  }

  patchStableHtml(chromeSlot, chromeHtml);
  patchStableHtml(tabsBar, tabsInnerHtml);
  tabsBar.querySelectorAll('.u-tab[data-tab]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === state.detailSubTab);
  });
  patchStableHtml(bodySlot, tabBody);
  if (pager) renderPager('detail-pager', pager);
}
