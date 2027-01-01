/**
 * Security Center view: policy toggles, SSH keys, secrets, host keys, checkup, and audit trail.
 */
import { api } from '../api.js';
import { getJsonPref, PREF_KEYS, setJsonPref } from '../lib/prefs.js';
import { state } from '../store.js';
import { isPrivacyModeEnabled, maskText, patchStableHtml, privateEndpoint, privateText } from '../privacy.js';
import { syncCustomSelect } from '../ui/dropdown.js';
import {
  downloadTextFile,
  esc,
  fmtBytes,
  fmtRelativeFuture,
  fmtTime,
  humanPolicy,
  ICONS,
  toCsvCell,
} from '../formatters.js';
import { toast } from '../ui/modal.js';
import { activateViewTab } from '../ui/section_nav.js';
import { renderOverviewAlerts } from './overview.js';

// Escape only after redaction. Keep action identifiers and checksums intact.
const masked = (value) => esc(maskText(value));


export function renderSecurityPolicyUI() {
  if ((state.securityTab || 'policy') !== 'policy') return;
  const sec = state.securitySettings || {};
  const on = Boolean(sec.allow_remote_delete);
  const chk = document.getElementById('opt-allow-remote-delete');
  if (chk) chk.checked = on;
  const execChk = document.getElementById('opt-allow-remote-exec');
  if (execChk) execChk.checked = Boolean(sec.allow_remote_exec);
  const inlineChk = document.getElementById('opt-allow-inline-scripts');
  if (inlineChk) inlineChk.checked = Boolean(sec.allow_inline_scripts);
  const rootChk = document.getElementById('opt-allow-root-ssh');
  if (rootChk) rootChk.checked = Boolean(sec.allow_root_ssh);
  const pwProtOn = (sec.password_protection_enabled ?? state.authMeta?.password_protection_enabled ?? true) !== false;
  const canDisablePwProt = (sec.can_disable_password_protection ?? state.authMeta?.can_disable_password_protection ?? true) !== false;
  const pwProtChk = document.getElementById('opt-password-protection');
  if (pwProtChk) {
    pwProtChk.checked = pwProtOn;
    pwProtChk.disabled = pwProtOn && !canDisablePwProt;
  }
  const pwProtDesc = document.getElementById('opt-password-protection-desc');
  if (pwProtDesc) {
    if (!pwProtOn) {
      pwProtDesc.textContent = '已关闭 · 仅本机回环免登录访问（开启后立即要求输密）';
    } else if (!canDisablePwProt) {
      pwProtDesc.textContent = '远程或代理访问模式下禁止关闭密码保护';
    } else {
      pwProtDesc.textContent = '仅本机回环可关闭（关闭时需验证当前密码）';
    }
  }
  const lockBtn = document.getElementById('btn-sec-lock-now');
  if (lockBtn) {
    lockBtn.textContent = pwProtOn ? '立即锁定' : '隐藏控制台';
  }

  const suMasterOn = pwProtOn && sec.step_up_enabled !== false;
  const suMasterChk = document.getElementById('opt-su-enabled');
  if (suMasterChk) {
    suMasterChk.checked = sec.step_up_enabled !== false;
    suMasterChk.disabled = !pwProtOn;
  }
  const suSubgrid = document.getElementById('sec-stepup-subgrid');
  if (suSubgrid) {
    suSubgrid.classList.toggle('sec-subgrid-muted', !suMasterOn);
    suSubgrid.inert = !suMasterOn;
  }
  const suUploadChk = document.getElementById('opt-su-file-upload');
  if (suUploadChk) suUploadChk.checked = Boolean(sec.step_up_on_file_upload);
  const suWriteChk = document.getElementById('opt-su-file-write');
  if (suWriteChk) suWriteChk.checked = Boolean(sec.step_up_on_file_write);
  const suDelChk = document.getElementById('opt-su-file-delete');
  if (suDelChk) suDelChk.checked = sec.step_up_on_file_delete !== false;
  const suExecChk = document.getElementById('opt-su-remote-exec');
  if (suExecChk) suExecChk.checked = sec.step_up_on_remote_exec !== false;
  const suSetChk = document.getElementById('opt-su-settings');
  if (suSetChk) suSetChk.checked = sec.step_up_on_settings !== false;
  const rmWildChk = document.getElementById('opt-block-rm-wildcard');
  if (rmWildChk) rmWildChk.checked = sec.block_rm_wildcard_or_relative !== false;
  const privChk = document.getElementById('opt-privacy-mode');
  if (privChk) privChk.checked = isPrivacyModeEnabled();

  const suBadge = document.getElementById('sec-stepup-badge');
  if (suBadge) {
    if (!pwProtOn) {
      suBadge.className = 'inline-badge warn';
      suBadge.textContent = '已免密（总保护已关）';
    } else if (!suMasterOn) {
      suBadge.className = 'inline-badge warn';
      suBadge.textContent = '已统一免密';
    } else {
      const suOnCount = [
        Boolean(sec.step_up_on_file_upload),
        Boolean(sec.step_up_on_file_write),
        sec.step_up_on_file_delete !== false,
        sec.step_up_on_remote_exec !== false,
        sec.step_up_on_settings !== false,
        sec.block_rm_wildcard_or_relative !== false,
      ].filter(Boolean).length;
      suBadge.className = `inline-badge ${suOnCount >= 4 ? 'ok' : suOnCount >= 2 ? 'neutral' : 'warn'}`;
      suBadge.textContent = `${suOnCount} / 6 项开启`;
    }
  }
  const suNote = document.getElementById('sec-stepup-note');
  if (suNote) {
    if (!pwProtOn) {
      suNote.innerHTML = '当前已关闭登录密码保护：本机控制台跳过登录与常规二次密码校验（<code>rm -rf /</code> 等系统关键目录仍永久拦截，修改已设密码仍需旧密码）。';
    } else {
      suNote.innerHTML = suMasterOn
        ? '登录期间首次通过验证后，后续高危操作免重复输密，锁屏失效；<code>rm -rf /</code> 等系统关键目录始终永久拦截。'
        : '当前已关闭二次密码总开关：全站所有业务与管理操作统一免二次密码（修改登录密码除外），<code>rm -rf /</code> 仍永久拦截。';
    }
  }

  const lockRefreshOn = (sec.lock_on_refresh ?? state.authMeta?.lock_on_refresh ?? true) !== false;
  const autoLockOn = (sec.auto_lock_enabled ?? state.authMeta?.auto_lock_enabled ?? true) !== false;
  const lockRefreshChk = document.getElementById('opt-lock-on-refresh');
  if (lockRefreshChk) {
    lockRefreshChk.checked = lockRefreshOn;
    lockRefreshChk.disabled = !pwProtOn;
  }
  const lockRefreshRow = document.getElementById('opt-lock-on-refresh-row');
  if (lockRefreshRow) lockRefreshRow.style.opacity = pwProtOn ? '' : '0.55';
  const autoLockChk = document.getElementById('opt-auto-lock-enabled');
  if (autoLockChk) {
    autoLockChk.checked = autoLockOn;
    autoLockChk.disabled = !pwProtOn;
  }
  const autoLockRow = document.getElementById('opt-auto-lock-row');
  if (autoLockRow) autoLockRow.style.opacity = pwProtOn ? '' : '0.55';

  const idleRow = document.getElementById('opt-idle-timeout-row');
  if (idleRow) idleRow.style.opacity = pwProtOn && autoLockOn ? '' : '0.55';

  const idleSel = document.getElementById('opt-idle-timeout');
  const curIdle = Number(sec.idle_timeout_secs || state.sessionInfo?.idle_timeout_secs || state.authMeta?.idle_timeout_secs || 300);
  if (idleSel && curIdle > 0) {
    const valStr = String(curIdle);
    if (!Array.from(idleSel.options).some((o) => o.value === valStr)) {
      const o = document.createElement('option');
      o.value = valStr;
      o.textContent = curIdle >= 3600 ? `${(curIdle / 3600).toFixed(1).replace(/\.0$/, '')} 小时` : `${Math.max(1, Math.round(curIdle / 60))} 分钟`;
      idleSel.appendChild(o);
    }
    idleSel.value = valStr;
    idleSel.disabled = !pwProtOn || !autoLockOn;
    syncCustomSelect(idleSel);
  }

  const badge = document.getElementById('sec-policy-badge');
  if (badge) {
    const enabledCount = [on, sec.allow_remote_exec, sec.allow_inline_scripts, sec.allow_root_ssh].filter(Boolean).length;
    badge.className = `inline-badge ${enabledCount ? 'warn' : 'ok'}`;
    badge.textContent = enabledCount ? `已开启 ${enabledCount} 项` : '全部关闭';
  }
  const authSummary = document.getElementById('sec-auth-summary');
  if (authSummary) {
    const meta = state.authMeta || {};
    const idleSecs = Number(sec.idle_timeout_secs || state.sessionInfo?.idle_timeout_secs || meta.idle_timeout_secs || 300);
    const idleMins = Math.max(1, Math.round(idleSecs / 60));
    const autoLockOn = (sec.auto_lock_enabled ?? meta.auto_lock_enabled ?? true) !== false;
    const lockDriver = meta.native_lock_monitor ? '系统原生锁屏' : '浏览器定时锁屏';
    authSummary.innerHTML = !pwProtOn
      ? '<span class="inline-badge warn">仅本机免密</span>'
      : autoLockOn
        ? `<span class="inline-badge ok">${idleMins} 分钟 · ${lockDriver}</span>`
        : '<span class="inline-badge neutral">手动锁定</span>';
  }
}

export function renderLocalSshKeysList() {
  if ((state.securityTab || 'policy') !== 'creds') return;
  const box = document.getElementById('ssh-keys-list');
  if (!box) return;
  const list = state.localSshKeys || [];
  if (!list.length) {
    patchStableHtml(box, '<div class="zero-box">未在 ~/.ssh 发现私钥文件（支持在服务器/任务编辑中直接指定自定义路径）</div>');
    return;
  }
  patchStableHtml(box, list
    .map((k) => {
      const badge = k.bound
        ? `<span class="inline-badge ok">已授权 · ${esc(k.purpose || 'ops')}</span>`
        : '<span class="inline-badge neutral">未授权</span>';
      const hosts = (k.allowed_hosts || []).length
        ? `<span class="muted mono" style="font-size:11px">${privateText(k.allowed_hosts.join(', '), `限定 ${k.allowed_hosts.length} 台主机`)}</span>`
        : '';
      const actions = k.bound
        ? `<button type="button" class="btn btn-subtle btn-xs" data-action="bind-ssh-key" data-path="${esc(k.display_path)}" data-purpose="${k.purpose === 'ops' ? 'backup' : 'ops'}">改为 ${k.purpose === 'ops' ? 'backup' : 'ops'}</button>
           <button type="button" class="btn btn-subtle btn-xs danger-txt" data-action="revoke-ssh-key" data-path="${esc(k.display_path)}" data-name="${esc(k.name)}">撤销</button>`
        : `<button type="button" class="btn btn-ghost btn-xs" data-action="bind-ssh-key" data-path="${esc(k.display_path)}" data-purpose="ops">授权运维</button>
           <button type="button" class="btn btn-ghost btn-xs" data-action="bind-ssh-key" data-path="${esc(k.display_path)}" data-purpose="backup">授权备份</button>`;
      return `
        <div class="il-row" style="gap:8px;flex-wrap:wrap">
          <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;min-width:0">
            <strong class="mono" style="font-size:12.5px">${masked(k.name)}</strong>
            ${badge}
            <span class="muted mono" style="font-size:11.5px">${privateText(k.display_path, '私钥路径')}</span>
            ${hosts}
          </div>
          <div class="tb-group" style="gap:6px">${actions}</div>
        </div>`;
    })
    .join(''));
}

function getFilteredAuditLogs() {
  const rf = state.auditFilter || 'all';
  const q = (document.getElementById('audit-search')?.value || '').trim().toLowerCase();
  return (state.auditLogs || []).filter((a) => {
    if (rf !== 'all' && a.result !== rf) return false;
    if (q && !`${a.action || ''} ${a.target || ''} ${a.detail || ''} ${a.auth_method || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });
}

export function exportAuditCsv() {
  const items = getFilteredAuditLogs();
  if (!items.length) { toast('当前没有可导出的审计日志'); return; }
  const header = ['时间', '认证方式', '动作', '目标', '结果', '摘要'];
  const lines = [
    header.map(toCsvCell).join(','),
    ...items.map((a) => [
      a.timestamp ?? a.created_at ?? '',
      maskText(a.auth_method || ''),
      maskText(a.action || ''),
      maskText(a.target || ''),
      maskText(a.result || ''),
      maskText(a.detail || ''),
    ].map(toCsvCell).join(',')),
  ];
  const stamp = new Date().toISOString().slice(0, 10);
  downloadTextFile(`markbackup-audit-${stamp}.csv`, `\uFEFF${lines.join('\n')}`, 'text/csv;charset=utf-8');
  toast(`已导出 ${items.length} 条脱敏审计日志 (CSV)`, 'ok');
}

export function renderAuditLogs() {
  const warnBox = document.getElementById('sec-compat-warnings');
  if (warnBox) {
    const warnings = state.compatibilityWarnings || [];
    if (warnings.length) {
      warnBox.classList.remove('hidden');
      warnBox.innerHTML = warnings
        .map((w) => `<div class="auth-banner warn"><strong>兼容与安全提示：</strong>${masked(w)}</div>`)
        .join('');
    } else {
      warnBox.classList.add('hidden');
      warnBox.innerHTML = '';
    }
  }
  updateSecurityTabCounts();

  document.querySelectorAll('#audit-result-filter .sr-b').forEach((b) => {
    b.classList.toggle('active', b.dataset.val === (state.auditFilter || 'all'));
  });

  if ((state.securityTab || 'policy') !== 'audit') return;
  const tbody = document.getElementById('sec-audit-tbody');
  if (!tbody) return;
  const items = getFilteredAuditLogs();
  patchStableHtml(tbody, items.length
    ? items
        .map((a) => {
          const resCls = a.result === 'success' ? 'ok' : a.result === 'denied' ? 'warn' : 'err';
          const hostAction = a.action === 'admin.step_up' ? a.target?.split(':', 1)[0] : a.action;
          const target = hostAction?.startsWith('host_key.')
            ? privateText(a.target, '主机地址已隐藏')
            : masked(a.target);
          return `
            <tr>
              <td class="num muted">${esc(fmtTime(a.timestamp ?? a.created_at))}</td>
              <td class="muted">${masked(a.auth_method || '—')}</td>
              <td><code>${masked(a.action)}</code></td>
              <td class="mono muted" style="max-width:180px;overflow-wrap:anywhere">${target}</td>
              <td><span class="inline-badge ${resCls}">${masked(a.result)}</span></td>
              <td class="muted" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${masked(a.detail || '')}">${masked(a.detail || '—')}</td>
            </tr>`;
        })
        .join('')
    : '<tr><td colspan="6" class="zero-box">暂无匹配的安全审计记录</td></tr>');
}

let secCollapseBound = false;

export function syncSecurityCollapsiblePanels() {
  const saved = getJsonPref(PREF_KEYS.SEC_COLLAPSED, {}) || {};
  document.querySelectorAll('#view-security details[data-sec-collapse]').forEach((el) => {
    const key = el.dataset.secCollapse;
    if (key && Object.hasOwn(saved, key)) {
      el.open = !saved[key];
    }
    if (!secCollapseBound) {
      el.addEventListener('toggle', () => {
        const cur = Object.assign({}, getJsonPref(PREF_KEYS.SEC_COLLAPSED, {}) || {});
        cur[el.dataset.secCollapse] = !el.open;
        setJsonPref(PREF_KEYS.SEC_COLLAPSED, cur);
      });
    }
  });
  secCollapseBound = true;
}

function updateSecurityTabCounts(secretCount = null, hostKeyCount = null) {
  const secInfo = state.securitySecretsInfo;
  const sCnt = secretCount ?? (secInfo
    ? new Set([...(secInfo.vault_keys || []), ...(secInfo.bindings || []).map((b) => b.name)]).size
    : 0);
  const kCnt = hostKeyCount ?? (state.securityHostKeys || []).length;
  const credsEl = document.getElementById('sec-tab-cnt-creds');
  if (credsEl) {
    credsEl.textContent = secInfo ? String(sCnt + kCnt) : '—';
  }
  const bkEl = document.getElementById('sec-tab-cnt-backups');
  if (bkEl) {
    const bkLen = (state.localBackups || []).length;
    bkEl.textContent = state.localBackupStatus || bkLen ? String(bkLen) : '—';
  }
  const auditEl = document.getElementById('sec-tab-cnt-audit');
  if (auditEl) {
    const auditLen = (state.auditLogs || []).length;
    const blockCnt = (state.securityCheckup?.global_items || []).filter((x) => x.status === 'blocking').length;
    auditEl.textContent = blockCnt > 0 ? `${blockCnt} 阻塞` : auditLen ? String(auditLen) : '—';
    auditEl.className = `tab-cnt${blockCnt > 0 ? ' err' : ''}`;
  }
}

function renderSecurityCredsTab() {
  const secInfo = state.securitySecretsInfo || {};
  const keys = state.securityHostKeys || [];
  const vault = secInfo.vault_path
    ? `${privateText(secInfo.vault_path, '加密库路径')}<button type="button" class="link-btn" data-action="copy-private" data-label="已复制加密库路径">复制</button>`
    : '—';
  const metaEl = document.getElementById('secrets-meta');
  if (metaEl) {
    metaEl.innerHTML = `${secInfo.use_os_keyring ? '优先使用系统钥匙串 · ' : ''}本地加密库 ${vault}`;
  }
  const vkeys = secInfo.vault_keys || [];
  const bindingMap = new Map((secInfo.bindings || []).map((b) => [b.name, b]));
  const allNames = Array.from(new Set([...vkeys, ...bindingMap.keys()])).sort();
  const listEl = document.getElementById('secrets-list');
  if (listEl) {
    patchStableHtml(listEl, allNames.length
      ? allNames
          .map((k) => {
            const b = bindingMap.get(k);
            const refText = vkeys.includes(k) ? `vault:${k}` : `keyring:${k}`;
            const purposeBadge = b ? `<span class="inline-badge neutral">${masked(b.purpose)}</span>` : '';
            const hosts = b?.allowed_hosts || [];
            const hostText = hosts.length
              ? `<span class="muted mono" style="font-size:11px;overflow-wrap:anywhere">${privateText(hosts.join(', '), `限定 ${hosts.length} 台主机`)}</span>`
              : '';
            return `
            <div class="il-row">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                ${privateText(refText, maskText(k))}
                <button type="button" class="link-btn" data-action="copy-private" data-label="已复制密码引用">复制</button>
                ${purposeBadge}
                ${hostText}
              </div>
              <button type="button" class="btn btn-subtle btn-xs" data-action="delete-secret" data-name="${esc(k)}">删除</button>
            </div>`;
          })
          .join('')
      : '<div class="zero-box">暂无已登记凭证（系统钥匙串条目不枚举）</div>');
  }

  const hostTable = document.getElementById('hostkeys-tbody');
  if (hostTable) {
    patchStableHtml(hostTable, keys.length
      ? keys
          .map(
            (k, i) => `
            <tr>
              <td class="mono num"><span class="muted">#${i + 1}</span> ${privateEndpoint(k)}</td>
              <td class="mono muted">${esc(k.key_type)}</td>
              <td><code class="copyable fp-code" title="${esc(k.fingerprint_sha256)}" data-action="copy-text" data-copy="${esc(k.fingerprint_sha256)}" data-label="已复制安全指纹">${esc(k.fingerprint_sha256)}</code></td>
              <td class="r"><button type="button" class="btn btn-subtle btn-xs" data-action="remove-host-key">移除</button></td>
            </tr>`,
          )
          .join('')
      : '<tr><td colspan="4" class="zero-box">暂无已信任服务器</td></tr>');
    // Bind each button to the record the user actually saw, even if a refresh reorders rows.
    state.hostKeyByButton = new WeakMap();
    hostTable.querySelectorAll('[data-action="remove-host-key"]').forEach((btn, i) => {
      state.hostKeyByButton.set(btn, keys[i]);
    });
  }

  renderLocalSshKeysList();
}

export function setSecurityTab(tab, opts = {}) {
  const valid = new Set(['policy', 'creds', 'system', 'backup', 'audit']);
  const next = valid.has(tab) ? tab : 'policy';
  state.securityTab = next;
  activateViewTab('security', next, opts);
  syncSecurityCollapsiblePanels();
  if (next === 'policy') {
    renderSecurityPolicyUI();
  } else if (next === 'creds') {
    renderSecurityCredsTab();
  } else if (next === 'system') {
    renderGeneralSettingsUI();
    renderHotUpdateSection();
  } else if (next === 'backup') {
    renderLocalBackupSection();
  } else if (next === 'audit') {
    renderSecurityCheckup();
    renderAuditLogs();
  }
}

export function renderSecurity(secInfo, keys) {
  state.securitySecretsInfo = secInfo || null;
  state.securityHostKeys = Array.isArray(keys) ? keys : [];
  syncSecurityCollapsiblePanels();

  const warnBox = document.getElementById('sec-compat-warnings');
  if (warnBox) {
    const warnings = state.compatibilityWarnings || [];
    if (warnings.length) {
      warnBox.classList.remove('hidden');
      warnBox.innerHTML = warnings
        .map((w) => `<div class="auth-banner warn"><strong>兼容与安全提示：</strong>${masked(w)}</div>`)
        .join('');
    } else {
      warnBox.classList.add('hidden');
      warnBox.innerHTML = '';
    }
  }

  const vkeys = state.securitySecretsInfo?.vault_keys || [];
  const bindingMap = new Map((state.securitySecretsInfo?.bindings || []).map((b) => [b.name, b]));
  const secretCount = new Set([...vkeys, ...bindingMap.keys()]).size;
  const hostKeyCount = state.securityHostKeys.length;

  renderSecurityPostureStrip(secretCount, hostKeyCount);
  updateSecurityTabCounts(secretCount, hostKeyCount);

  const activeTab = state.securityTab || 'policy';
  if (activeTab === 'policy') {
    renderSecurityPolicyUI();
  } else if (activeTab === 'creds') {
    renderSecurityCredsTab();
  } else if (activeTab === 'system') {
    renderGeneralSettingsUI();
    renderHotUpdateSection();
  } else if (activeTab === 'backup') {
    renderLocalBackupSection();
  } else if (activeTab === 'audit') {
    renderSecurityCheckup();
    renderAuditLogs();
  }
}

function renderSecurityPostureStrip(secretCount, hostKeyCount) {
  const strip = document.getElementById('sec-posture-strip');
  if (!strip) return;
  const sec = state.securitySettings || {};
  const enabledFlags = [sec.allow_remote_delete, sec.allow_remote_exec, sec.allow_inline_scripts, sec.allow_root_ssh].filter(Boolean).length;
  const sshKeys = state.localSshKeys || [];
  const boundKeys = sshKeys.filter((k) => k.bound).length;
  const rep = state.securityCheckup;
  const items = rep?.global_items || [];
  const passCnt = items.filter((x) => x.status === 'pass').length;
  const blockCnt = items.filter((x) => x.status === 'blocking').length;
  const scorePct = items.length ? Math.round((passCnt / items.length) * 100) : null;
  const paused = Boolean(rep?.destructive_ops_paused);
  const policyTxt = humanPolicy(sec.default_host_key_policy);

  patchStableHtml(strip, `
    <div class="m-card clickable ${enabledFlags ? 'tone-warn' : ''}" data-action="set-security-tab" data-tab="policy" title="查看访问与权限">
      <div class="m-label">
        <span>远端危险权限</span>
        <span class="m-ico ${enabledFlags ? 'warn' : 'ok'}" aria-hidden="true">${ICONS.lock}</span>
      </div>
      <div class="m-val num">${enabledFlags ? `${enabledFlags} / 4 开启` : '最小权限'}</div>
      <div class="m-sub">${paused ? '应急冻结已开启' : enabledFlags ? '高风险操作仍受二次密码保护' : '删除 / 执行 / 内联 / root 全关'}</div>
    </div>
    <div class="m-card clickable" data-action="set-security-tab" data-tab="creds" title="查看已信任主机指纹">
      <div class="m-label">
        <span>已信任主机指纹</span>
        <span class="m-ico" aria-hidden="true">${ICONS.server}</span>
      </div>
      <div class="m-val num">${hostKeyCount} 台</div>
      <div class="m-sub">默认策略：${esc(policyTxt)}</div>
    </div>
    <div class="m-card clickable" data-action="set-security-tab" data-tab="creds" title="查看凭据与 SSH 私钥">
      <div class="m-label">
        <span>凭证与 SSH 私钥</span>
        <span class="m-ico cyan" aria-hidden="true">${ICONS.key}</span>
      </div>
      <div class="m-val num">${secretCount} / ${boundKeys}</div>
      <div class="m-sub">${secretCount} 个凭据 · ${boundKeys}/${sshKeys.length} 把已授权私钥</div>
    </div>
    <div class="m-card clickable ${blockCnt ? 'tone-err' : ''}" data-action="run-security-checkup" title="点击立即运行安全体检">
      <div class="m-label">
        <span>安全体检基线</span>
        <span class="m-ico ${blockCnt ? 'warn' : 'ok'}" aria-hidden="true">${ICONS.shield}</span>
      </div>
      <div class="m-val num">${scorePct !== null ? `${scorePct}%` : '未体检'}</div>
      <div class="m-sub">${items.length ? `${passCnt}/${items.length} 项通过 · 点击复检` : '点击运行只读安全基线检查'}</div>
    </div>
  `);
}

export function renderGeneralSettingsUI() {
  if ((state.securityTab || 'policy') !== 'system') return;
  const gs = state.generalSettings || {};
  const diskIn = document.getElementById('opt-min-free-disk');
  if (diskIn && document.activeElement !== diskIn) {
    diskIn.value = String(Math.max(0, Number(gs.min_free_disk_mb || 0)));
  }
  const uploadIn = document.getElementById('opt-max-upload-mb');
  if (uploadIn && document.activeElement !== uploadIn) {
    uploadIn.value = String(Math.max(0, Number(gs.max_upload_mb || 0)));
  }
  const concIn = document.getElementById('opt-max-concurrent-jobs');
  if (concIn && document.activeElement !== concIn) {
    concIn.value = String(Math.min(16, Math.max(1, Number(gs.max_concurrent_jobs || 3))));
  }
  const badge = document.getElementById('sec-local-disk-badge');
  if (badge) {
    const free = Number.isFinite(gs.local_disk_free_bytes) ? gs.local_disk_free_bytes : state.overview?.local_disk_free_bytes;
    const total = Number.isFinite(gs.local_disk_total_bytes) ? gs.local_disk_total_bytes : state.overview?.local_disk_total_bytes;
    const wmBytes = Number(gs.min_free_disk_mb || 0) * 1024 * 1024;
    if (Number.isFinite(free)) {
      const pct = Number.isFinite(total) && total > 0 ? Math.round(((total - free) / total) * 100) : null;
      const cls = wmBytes > 0 && free < wmBytes ? 'err' : (wmBytes > 0 && free < wmBytes * 1.2) || free < 2 * 1024 ** 3 ? 'warn' : 'ok';
      badge.className = `inline-badge ${cls} num`;
      badge.textContent = `本机可用 ${fmtBytes(free)}${pct !== null ? `（已用 ${pct}%）` : ''}`;
    } else {
      badge.className = 'inline-badge neutral num';
      badge.textContent = '本机磁盘信息暂不可用';
    }
  }
  const curMb = String(Math.max(0, Number(gs.min_free_disk_mb || 0)));
  document.querySelectorAll('[data-action="set-disk-watermark-preset"]').forEach((b) => {
    b.classList.toggle('active', b.dataset.mb === curMb);
  });
  const curUploadMb = String(Math.max(0, Number(gs.max_upload_mb || 0)));
  document.querySelectorAll('[data-action="set-upload-limit-preset"]').forEach((b) => {
    b.classList.toggle('active', b.dataset.mb === curUploadMb);
  });

  const auto = gs.autostart || {};
  const autoChk = document.getElementById('opt-autostart-enabled');
  if (autoChk) {
    autoChk.checked = Boolean(auto.enabled);
    autoChk.disabled = auto.supported === false;
  }
  const autoBadge = document.getElementById('sec-autostart-badge');
  if (autoBadge) {
    if (auto.supported === false) {
      autoBadge.className = 'inline-badge neutral';
      autoBadge.textContent = '不支持';
    } else if (auto.enabled) {
      autoBadge.className = 'inline-badge ok';
      autoBadge.textContent = `已开启 · ${auto.mechanism || '系统服务'}`;
    } else {
      autoBadge.className = 'inline-badge warn';
      autoBadge.textContent = '未开启';
    }
  }
  const autoDesc = document.getElementById('sec-autostart-desc');
  if (autoDesc) {
    autoDesc.textContent = auto.detail || '切换系统登录/开机自动启动，不影响当前运行中的控制台';
  }
  const saveNote = document.getElementById('sec-general-save-note');
  if (saveNote && !saveNote.dataset.customNote) {
    const pwProtOn = (state.securitySettings?.password_protection_enabled ?? state.authMeta?.password_protection_enabled ?? true) !== false;
    const needPwd = pwProtOn && state.securitySettings?.step_up_enabled !== false && state.securitySettings?.step_up_on_settings !== false;
    saveNote.textContent = !pwProtOn
      ? '保存后立即生效（已关闭密码保护）'
      : needPwd
        ? '保存时需验证管理密码（可在上方二次密码校验中调整）'
        : '保存后立即生效（已免二次密码验证）';
  }
}

export function renderHotUpdateSection() {
  if ((state.securityTab || 'policy') !== 'system') return;
  const st = state.hotUpdateStatus;
  const check = state.hotUpdateCheck || st?.last_check || null;
  const badge = document.getElementById('sec-hot-update-badge');
  const meta = document.getElementById('sec-hot-update-meta');
  const urlIn = document.getElementById('opt-hot-update-url');
  const autoChk = document.getElementById('opt-hot-update-auto-check');
  const rbBtn = document.getElementById('btn-rollback-hot-update');
  const resBox = document.getElementById('sec-hot-update-result');

  if (st) {
    if (urlIn && document.activeElement !== urlIn) {
      urlIn.value = st.release_url || '';
    }
    if (autoChk && document.activeElement !== autoChk) {
      autoChk.checked = Boolean(st.auto_check);
    }
    if (rbBtn) {
      rbBtn.classList.toggle('hidden', !st.hot_active);
    }
    if (badge) {
      if (check?.state === 'hot_available') {
        badge.className = 'inline-badge run num';
        badge.textContent = `可热更新 v${check.latest_version}`;
      } else if (check?.state === 'full_required') {
        badge.className = 'inline-badge warn num';
        badge.textContent = `需整包升级 v${check.latest_version}`;
      } else if (st.hot_active) {
        badge.className = 'inline-badge ok num';
        badge.textContent = `热更新生效 · v${st.active_version || st.effective_version}`;
      } else if (st.release_url) {
        badge.className = 'inline-badge ok num';
        badge.textContent = `内置 v${st.core_version} · 已配置源`;
      } else {
        badge.className = 'inline-badge neutral num';
        badge.textContent = `内置 v${st.core_version} · 未配置`;
      }
    }
    if (meta) {
      const parts = [
        `<span>核心程序 <strong class="mono num">v${esc(st.core_version || '')}</strong></span>`,
        `<span>当前界面 <strong class="mono num">v${esc(st.effective_version || st.core_version || '')}</strong>${st.hot_active ? '（热更新覆盖中）' : '（内置）'}</span>`,
      ];
      if (st.hot_active && st.active_applied_at) {
        parts.push(`<span>生效于 <span class="num">${esc(fmtTime(st.active_applied_at))}</span></span>`);
      }
      if (st.hot_active && st.active_sha256) {
        parts.push(`<span class="mono">SHA-256 ${esc(st.active_sha256.slice(0, 12))}…</span>`);
      }
      patchStableHtml(meta, parts.join('<span class="muted">·</span>'));
    }
  }

  const curUrl = (urlIn?.value || st?.release_url || '').trim();
  document.querySelectorAll('[data-action="set-hot-update-preset"]').forEach((btn) => {
    btn.classList.toggle('active', Boolean(btn.dataset.url) && btn.dataset.url === curUrl);
  });

  if (!resBox) return;
  if (!check) {
    resBox.className = 'hu-result-box hidden';
    patchStableHtml(resBox, '');
    return;
  }

  const toneCls = check.state === 'up_to_date' ? 'tone-ok' : check.state === 'full_required' ? 'tone-warn' : '';
  resBox.className = `hu-result-box ${toneCls}`.trim();
  const sizeLabel = check.bundle_size_bytes ? fmtBytes(check.bundle_size_bytes) : '轻量包';
  const notesHtml = check.notes ? `<p class="hu-notes">${esc(check.notes)}</p>` : '';
  const sigBadgeHtml = check.signature_verified === true
    ? '<span class="inline-badge ok">Ed25519 已验签</span>'
    : check.signature_verified === false
      ? '<span class="inline-badge err">签名未通过</span>'
      : '';

  let actionHtml = '';
  let titleHtml = '';
  if (check.state === 'hot_available') {
    const sigBlocked = check.signature_verified === false;
    titleHtml = `<span class="inline-badge run">轻量热更新</span>${sigBadgeHtml}<span>发现新版本 <span class="mono num">v${esc(check.latest_version)}</span>（${esc(sizeLabel)} · ${esc(String(check.bundle_file_count || 0))} 个文件）</span>`;
    actionHtml = `<button type="button" class="btn btn-primary btn-xs" id="btn-apply-hot-update" data-action="apply-hot-update" data-version="${esc(check.latest_version)}" data-sha="${esc(check.bundle_sha256 || '')}"${sigBlocked ? ' disabled title="更新包未通过 Ed25519 签名校验，已禁止安装"' : ''}>一键热更新</button>`;
  } else if (check.state === 'full_required') {
    titleHtml = `<span class="inline-badge warn">需完整安装包</span><span>v${esc(check.latest_version)} 含底层核心更新（最低核心要求 v${esc(check.min_core_version)}）</span>`;
    actionHtml = check.full_release_url
      ? `<a class="btn btn-soft btn-xs" href="${esc(check.full_release_url)}" target="_blank" rel="noopener noreferrer">前往下载完整包</a>`
      : '';
  } else {
    titleHtml = `<span class="inline-badge ok">已是最新</span>${sigBadgeHtml}<span>当前已是最新版本 <span class="mono num">v${esc(check.effective_version || check.latest_version)}</span></span>`;
    if (st?.hot_active && st?.active_version === check.latest_version) {
      actionHtml = '<button type="button" class="btn btn-soft btn-xs" data-action="reload-after-hot-update">立即刷新界面</button>';
    }
  }

  patchStableHtml(
    resBox,
    `
    <div class="hu-result-head">
      <div class="hu-result-title">${titleHtml}</div>
      <div class="tb-group">${actionHtml}</div>
    </div>
    ${notesHtml}
    <div class="hu-result-foot">
      <span class="mono">SHA-256: ${esc((check.bundle_sha256 || '').slice(0, 16))}…</span>
      <span class="num">检查于 ${esc(fmtTime(check.checked_at))}</span>
    </div>`,
  );
}

export function renderLocalBackupSection() {
  updateSecurityTabCounts();
  if ((state.securityTab || 'policy') !== 'backup') return;
  const st = state.localBackupStatus;
  const list = state.localBackups || [];
  const badge = document.getElementById('sec-local-backup-badge');
  const meta = document.getElementById('sec-local-backup-meta');
  const enabledChk = document.getElementById('opt-local-backup-enabled');
  const intervalSel = document.getElementById('opt-local-backup-interval');
  const keepIn = document.getElementById('opt-local-backup-keep');
  const dirIn = document.getElementById('opt-local-backup-dir');
  const tbody = document.getElementById('sec-local-backups-tbody');

  if (st) {
    if (badge) {
      if (st.running) {
        badge.className = 'inline-badge run';
        badge.textContent = '备份中…';
      } else if (st.enabled) {
        badge.className = 'inline-badge ok';
        badge.textContent = `自动开启 · 每 ${st.interval_hours || 24} 小时`;
      } else {
        badge.className = 'inline-badge warn';
        badge.textContent = '已关闭';
      }
    }
    if (enabledChk && document.activeElement !== enabledChk) {
      enabledChk.checked = st.enabled !== false;
    }
    if (intervalSel && document.activeElement !== intervalSel) {
      const ivStr = String(st.interval_hours || 24);
      if (!Array.from(intervalSel.options).some((o) => o.value === ivStr)) {
        const o = document.createElement('option');
        o.value = ivStr;
        o.textContent = `每 ${ivStr} 小时`;
        intervalSel.appendChild(o);
      }
      intervalSel.value = ivStr;
      syncCustomSelect(intervalSel);
    }
    if (keepIn && document.activeElement !== keepIn) {
      keepIn.value = String(st.keep_count || 14);
    }
    if (dirIn && document.activeElement !== dirIn) {
      dirIn.value = st.custom_backup_dir || '';
    }
    if (meta) {
      const parts = [
        `现存 ${st.active_count || 0} 份（共 ${fmtBytes(st.total_bytes || 0)}）`,
      ];
      if (st.last_backup_at) {
        parts.push(`最近：${fmtTime(st.last_backup_at)}`);
      }
      if (st.enabled && st.next_backup_at) {
        parts.push(`下次：${fmtRelativeFuture(st.next_backup_at)}`);
      }
      if (st.backup_dir) {
        meta.innerHTML = `${esc(parts.join(' · '))} · 目录 ${privateText(st.backup_dir, '本地备份目录')}`;
      } else {
        meta.textContent = parts.join(' · ');
      }
    }
  }

  if (!tbody) return;
  if (!list.length) {
    patchStableHtml(tbody, '<tr><td colspan="6" class="zero-box">暂无本地配置备份快照（后台服务启动后将自动按计划创建，或点击右上角「立即备份」）</td></tr>');
    return;
  }

  const itemLabel = (name) => {
    if (name === 'mavltbackup.db') return 'SQLite 热备';
    return name;
  };
  const triggerLabel = (t) => (t === 'schedule' ? '定时' : t === 'manual' ? '手动' : t || '—');

  patchStableHtml(tbody, list
    .map((b) => {
      const ok = b.status === 'success';
      const itemsHtml = (b.included_items || []).length
        ? (b.included_items || [])
            .map((n) => `<span class="inline-badge neutral" style="margin-right:4px">${esc(itemLabel(n))}</span>`)
            .join('')
        : '<span class="muted">—</span>';
      const stBadge = ok
        ? (b.file_exists ? '<span class="inline-badge ok">正常</span>' : '<span class="inline-badge warn">文件缺失</span>')
        : `<span class="inline-badge err" title="${masked(b.error_message || '')}">失败</span>`;
      const actions = ok && b.file_exists
        ? `<div class="tb-group" style="justify-content:flex-end;gap:4px">
             <button type="button" class="btn btn-subtle btn-xs" data-action="verify-local-backup" data-id="${esc(b.id)}">校验</button>
             <button type="button" class="btn btn-subtle btn-xs" data-action="download-local-backup" data-id="${esc(b.id)}">下载</button>
             <button type="button" class="btn btn-subtle btn-xs danger-txt" data-action="delete-local-backup" data-id="${esc(b.id)}">删除</button>
           </div>`
        : `<button type="button" class="btn btn-subtle btn-xs danger-txt" data-action="delete-local-backup" data-id="${esc(b.id)}">移除</button>`;
      return `
        <tr>
          <td class="num muted">${esc(fmtTime(b.created_at))}</td>
          <td class="muted">${esc(triggerLabel(b.trigger))}</td>
          <td>${itemsHtml}</td>
          <td>${stBadge}</td>
          <td class="r num muted">${ok ? esc(fmtBytes(b.archive_size || 0)) : '—'}</td>
          <td class="r">${actions}</td>
        </tr>`;
    })
    .join(''));
}

export async function downloadDiagnosticBundle() {
  try {
    const bundle = await api.exportDiagnosticBundle();
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    downloadTextFile(
      `markbackup-diagnostic-${stamp}.json`,
      JSON.stringify(bundle, null, 2),
      'application/json;charset=utf-8',
    );
    toast('已导出脱敏诊断包（零明文凭据、无真实 IP/地址）', 'ok');
  } catch (e) {
    if (!e.staleSession) toast(e.message, 'err');
  }
}

export function renderSecurityCheckup() {
  updateSecurityTabCounts();
  renderOverviewAlerts();
  if ((state.securityTab || 'policy') !== 'audit') return;
  const rep = state.securityCheckup;
  const pauseChk = document.getElementById('opt-pause-destructive-ops');
  if (pauseChk && rep) pauseChk.checked = Boolean(rep.destructive_ops_paused);
  const box = document.getElementById('sec-checkup-box');
  if (!box) return;
  if (!rep) {
    patchStableHtml(box, '<div class="muted">点击「运行检查」查看当前安全状态。</div>');
    return;
  }
  const badgeMap = {
    blocking: ['err', '阻塞'],
    warning: ['warn', '警告'],
    pass: ['ok', '通过'],
    unverified: ['neutral', '未核实'],
  };
  const renderItem = (it) => {
    const [cls, lbl] = badgeMap[it.status] || ['neutral', it.status];
    return `<div class="il-row"><div><strong>${masked(it.title)}</strong><div class="muted" style="font-size:12px">${masked(it.impact)} · 建议：${masked(it.suggestion)}</div></div><span class="inline-badge ${cls}">${masked(lbl)}</span></div>`;
  };
  const anomaliesHtml = (rep.anomalies || []).length
    ? `<div class="auth-banner warn"><strong>异常合并提醒（${rep.anomalies.length} 项）：</strong>${rep.anomalies.map((a) => masked(a.summary)).join('；')}</div>`
    : '';
  const items = rep.global_items || [];
  const passCnt = items.filter((x) => x.status === 'pass').length;
  const warnCnt = items.filter((x) => x.status === 'warning').length;
  const blockCnt = items.filter((x) => x.status === 'blocking').length;
  const scorePct = items.length ? Math.round((passCnt / items.length) * 100) : 100;
  const ringR = 18;
  const ringC = 2 * Math.PI * ringR;
  const ringOffset = ringC * (1 - scorePct / 100);
  const ringTone = blockCnt > 0 ? 'err' : warnCnt > 0 ? 'warn' : '';
  const scoreCardHtml = items.length
    ? `<div class="sec-score-card">
        <div class="sec-score-l">
          <div class="sec-ring-wrap">
            <svg class="sec-ring-svg" viewBox="0 0 46 46" aria-hidden="true">
              <circle class="sec-ring-bg" cx="23" cy="23" r="${ringR}"/>
              <circle class="sec-ring-fg ${ringTone}" cx="23" cy="23" r="${ringR}" stroke-dasharray="${ringC.toFixed(1)}" stroke-dashoffset="${ringOffset.toFixed(1)}"/>
            </svg>
            <span class="sec-ring-val num">${scorePct}%</span>
          </div>
          <div>
            <strong>${blockCnt > 0 ? '存在阻塞级安全隐患' : warnCnt > 0 ? '安全基线良好（含建议优化项）' : '安全体检全部通过'}</strong>
            <div class="muted" style="font-size:11.6px">${masked(rep.read_only_note)}（${esc(fmtTime(rep.checked_at))}）</div>
          </div>
        </div>
        <div class="sec-score-pills num">
          <span class="inline-badge ok">通过 ${passCnt}</span>
          ${warnCnt ? `<span class="inline-badge warn">警告 ${warnCnt}</span>` : ''}
          ${blockCnt ? `<span class="inline-badge err">阻塞 ${blockCnt}</span>` : ''}
        </div>
      </div>`
    : `<div class="muted" style="font-size:12px">${masked(rep.read_only_note)}（检测时间：${esc(fmtTime(rep.checked_at))}）</div>`;

  patchStableHtml(box, `
    ${scoreCardHtml}
    ${anomaliesHtml}
    ${items.map(renderItem).join('')}
  `);
}

