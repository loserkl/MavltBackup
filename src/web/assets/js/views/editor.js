import { displayName, maskedEndpoint, maskText, patchStableHtml, protectLabels, syncPrivateFields } from '../privacy.js';
import { api } from '../api.js';
import { state } from '../store.js';
import { parseSshEndpoint } from '../lib/ssh_endpoint.js';
import { formatClientDisplayPath, isWindowsOs, parentClientRemotePath } from '../lib/remote_path.js';
import {
  esc,
  fmtBytes,
  humanizeError,
  humanRetention,
  humanSchedule,
  ICONS,
  modeText,
  pad2,
  TEMPLATES,
} from '../formatters.js';
import { syncAllCustomSelects } from '../ui/dropdown.js';
import { closeModal, openModal, toast } from '../ui/modal.js';
import { jumpToSection, syncActiveSectionNav } from '../ui/section_nav.js';
import { detectClientOs, renderInlineSshGuide } from '../ui/ssh_guide.js';

/**
 * Full-Page Streamlined 3-Step Task Settings Editor + Visual Remote Directory Browser.
 */
let editorExcludeSubdirs = [];
let jobSshGuideOs = detectClientOs();

export function setJobSshGuideOs(os) {
  jobSshGuideOs = detectClientOs(os);
  updateSshKeyGuideCommands();
}

function maybeAutoSuggestLocalDir(f) {
  if (!f || state.editingJobOriginal || state.localDirTouched) return;
  if (f.local_dir.value.trim()) return;
  const rpath = f.remote_path.value.trim();
  const host = f.ssh_host.value.trim();
  if (!rpath && !host) return;
  const leaf = rpath.split(/[\\/]/).filter(Boolean).pop() || '';
  const seed = f.name.value.trim() || leaf || host;
  const slug = slugifyJobName(seed);
  if (slug) {
    f.local_dir.value = `~/Backups/${slug}`;
  }
}

function normalizeExcludeDirToken(raw) {
  const s = String(raw || '').trim().replace(/^\/+|\/+$/g, '');
  if (!s) return { ok: false, empty: true };
  if (s.includes('\\') || s.includes('\0') || s.includes('\r') || s.includes('\n')) {
    return { ok: false, err: `「${raw}」包含非法分隔符或控制字符（请使用 /）` };
  }
  const segs = s.split('/');
  if (segs.some((seg) => !seg || seg === '.' || seg === '..')) {
    return { ok: false, err: `「${raw}」不能包含 . 或 .. 路径段` };
  }
  return { ok: true, value: s };
}

function renderExcludeSubdirsUI() {
  const tagsEl = document.getElementById('exclude-subdirs-tags');
  const countEl = document.getElementById('exclude-subdirs-count');
  if (countEl) {
    if (editorExcludeSubdirs.length) {
      countEl.className = 'inline-badge warn';
      countEl.textContent = `已忽略 ${editorExcludeSubdirs.length} 个`;
    } else {
      countEl.className = 'inline-badge neutral';
      countEl.textContent = '未设置';
    }
  }
  if (tagsEl) {
    if (!editorExcludeSubdirs.length) {
      tagsEl.innerHTML = '<span class="muted" style="font-size:12px">当前不忽略任何子目录，所有匹配租户目录均参与备份</span>';
    } else {
      tagsEl.innerHTML = editorExcludeSubdirs
        .map(
          (dir) =>
            `<span class="exdir-chip mono" title="将跳过此子目录及其文件">${esc(dir)}<button type="button" data-action="remove-exclude-subdir" data-dir="${esc(dir)}" title="移出忽略集合">×</button></span>`,
        )
        .join('');
    }
  }
  const set = new Set(editorExcludeSubdirs);
  document.querySelectorAll('#exclude-subdir-presets .qchip').forEach((btn) => {
    btn.classList.toggle('active', set.has(btn.dataset.dir));
  });
  renderRemoteExcludeSubdirsPicker();
}

function renderRemoteExcludeSubdirsPicker() {
  const panel = document.getElementById('exclude-subdirs-remote-picker');
  if (!panel) return;
  if (!state.editorRemoteSubdirChoices) {
    panel.classList.add('hidden');
    panel.innerHTML = '';
    return;
  }
  panel.classList.remove('hidden');
  const { path, dirs } = state.editorRemoteSubdirChoices;
  if (!dirs.length) {
    panel.innerHTML = `<div class="exdir-remote-head"><span class="mono">${esc(path)}</span><span>未发现子目录</span></div>`;
    return;
  }
  const set = new Set(editorExcludeSubdirs);
  panel.innerHTML = `
    <div class="exdir-remote-head">
      <span>远端目录 <code class="mono">${esc(path)}</code> 下共 ${dirs.length} 个子目录（点击切换忽略）</span>
      <span>已勾选忽略 ${dirs.filter((d) => set.has(d.name)).length} 个</span>
    </div>
    <div class="exdir-remote-grid">
      ${dirs
        .map((d) => {
          const ignored = set.has(d.name);
          const shHint = d.scripts?.length ? `<span class="inline-badge neutral mono" style="font-size:10.5px">${esc(d.scripts[0])}</span>` : '';
          return `<button type="button" class="exdir-remote-btn mono ${ignored ? 'ignored' : ''}" data-action="toggle-exclude-subdir" data-dir="${esc(d.name)}" title="${ignored ? '点击恢复参与备份' : '点击加入忽略集合'}">
            <span>${ignored ? '✕' : '✓'} ${esc(d.name)}/</span>${shHint}
          </button>`;
        })
        .join('')}
    </div>`;
}

export function addExcludeSubdirsFromInput() {
  const input = document.getElementById('exclude-subdir-input');
  if (!input) return;
  const raw = input.value.trim();
  if (!raw) return;
  const parts = raw.split(/[,，;\n]+/).map((s) => s.trim()).filter(Boolean);
  let added = 0;
  for (const part of parts) {
    const res = normalizeExcludeDirToken(part);
    if (!res.ok) {
      if (res.err) toast(res.err, 'err');
      continue;
    }
    if (!editorExcludeSubdirs.includes(res.value)) {
      editorExcludeSubdirs.push(res.value);
      added += 1;
    }
  }
  input.value = '';
  if (added > 0) {
    renderExcludeSubdirsUI();
    updateEditBanner();
  }
}

export function removeExcludeSubdir(dir) {
  editorExcludeSubdirs = editorExcludeSubdirs.filter((d) => d !== dir);
  renderExcludeSubdirsUI();
  updateEditBanner();
}

export function toggleExcludeSubdir(dir) {
  const res = normalizeExcludeDirToken(dir);
  if (!res.ok) return;
  if (editorExcludeSubdirs.includes(res.value)) {
    editorExcludeSubdirs = editorExcludeSubdirs.filter((d) => d !== res.value);
  } else {
    editorExcludeSubdirs.push(res.value);
  }
  renderExcludeSubdirsUI();
  updateEditBanner();
}

export function clearExcludeSubdirs() {
  editorExcludeSubdirs = [];
  renderExcludeSubdirsUI();
  updateEditBanner();
}

export async function scanRemoteExcludeSubdirs(btn) {
  const f = document.getElementById('job-form');
  trySmartParseSshHost(f);
  if (!f.ssh_host.value.trim() || !f.ssh_username.value.trim()) {
    focusFieldWithError(!f.ssh_host.value.trim() ? f.ssh_host : f.ssh_username, '请先填写主机地址与账号');
    return;
  }
  const targetPath = f.remote_path.value.trim();
  if (!targetPath) {
    focusFieldWithError(f.remote_path, '请先填写服务器根目录');
    return;
  }
  const panel = document.getElementById('exclude-subdirs-remote-picker');
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  if (panel) {
    panel.classList.remove('hidden');
    panel.innerHTML = '<div class="muted" style="font-size:12px">正在读取远端租户子目录…</div>';
  }
  try {
    const { passRef, phraseRef } = await sealInlineSecretsIfNeeded(f);
    const os = isWindowsOs(f.os?.value) ? 'windows' : 'linux';
    const res = await api.browseRemoteDraft(buildSshFromForm(f, passRef, phraseRef), targetPath, os);
    const dirs = (res.entries || [])
      .filter((e) => e.is_dir && !String(e.name || '').startsWith('.'))
      .map((e) => ({ name: e.name, scripts: e.scripts || [] }));
    state.editorRemoteSubdirChoices = { path: res.path || targetPath, dirs };
    renderRemoteExcludeSubdirsPicker();
  } catch (e) {
    state.editorRemoteSubdirChoices = null;
    if (panel) {
      panel.classList.remove('hidden');
      panel.innerHTML = `<div class="err-human"><strong>无法读取远端目录</strong>${esc(maskText(humanizeError(e.message), f))}</div>`;
    }
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

export function initEditorControls(onAfterSave) {
  initHourOptions();
  const f = document.getElementById('job-form');
  if (!f) return;

  f.name.addEventListener('input', () => onJobNameInput(f.name.value));
  f.id.addEventListener('input', () => {
    state.jobIdTouched = true;
    updateAutoIdPreview(f.id.value);
  });
  f.local_dir.addEventListener('input', () => { state.localDirTouched = true; });
  f.ssh_host.addEventListener('change', () => {
    trySmartParseSshHost(f);
    renderDetectedSshKeys();
    updateSshKeyGuideCommands();
  });
  f.ssh_host.addEventListener('paste', () => setTimeout(() => {
    trySmartParseSshHost(f);
    renderDetectedSshKeys();
    updateSshKeyGuideCommands();
  }, 0));
  f.ssh_port.addEventListener('input', () => {
    renderDetectedSshKeys();
    updateSshKeyGuideCommands();
  });
  f.ssh_username.addEventListener('input', () => updateSshKeyGuideCommands());
  f.private_key_path.addEventListener('input', () => {
    renderDetectedSshKeys();
    updateSshKeyGuideCommands();
  });
  f.private_key_path.addEventListener('change', () => {
    const fixed = normalizePrivateKeyField(f.private_key_path);
    if (fixed) toast('检测到 .pub 公钥，已自动切换为对应私钥文件', 'ok');
    renderDetectedSshKeys();
    updateSshKeyGuideCommands();
  });

  // Auto-rescan ~/.ssh/ when user switches back from Terminal after running ssh-keygen
  window.addEventListener('focus', () => {
    if (state.currentView !== 'job-edit') return;
    const auth = f.auth_method?.value || 'password';
    if (auth === 'private_key' || auth === 'key_then_password') {
      loadLocalSshKeys();
    }
  });

  f.sched_mode.addEventListener('change', () => { syncScheduleUI(); syncSchedulePresetActive(); });
  f.sched_hour.addEventListener('change', () => { syncSchedulePresetActive(); updateEditBanner(); });
  f.sched_min.addEventListener('change', () => { syncSchedulePresetActive(); updateEditBanner(); });
  f.sched_weekday.addEventListener('change', () => { syncSchedulePresetActive(); updateEditBanner(); });
  f.sched_interval.addEventListener('change', () => { syncSchedulePresetActive(); updateEditBanner(); });
  f.raw_cron.addEventListener('input', () => { syncSchedulePresetActive(); updateEditBanner(); });

  f.use_jump_host.addEventListener('change', () => toggleJumpFields(f.use_jump_host.checked));
  f.encrypt_local?.addEventListener('change', () => { syncEncryptionUI(); updateEditBanner(); });
  f.encryption_key_ref?.addEventListener('input', () => { syncEncryptionUI(); });
  f.pre_exec_enabled.addEventListener('change', () => { syncPreExecUI(); updateEditBanner(); });
  f.pre_exec_mode.addEventListener('change', () => { syncPreExecUI(); updateEditBanner(); });
  f.retention_enabled.addEventListener('change', () => { syncRetentionUI(); updateEditBanner(); });
  f.keep_days.addEventListener('input', () => { syncRetentionPresets(); updateEditBanner(); });
  f.min_keep_count.addEventListener('input', updateRetentionHint);
  f.max_total_size_mb.addEventListener('input', () => { updateRetentionHint(); updateEditBanner(); });
  f.only_clean_on_success.addEventListener('change', updateRetentionHint);

  f.addEventListener('input', (ev) => {
    if (ev.target.classList?.contains('field-error')) ev.target.classList.remove('field-error');
    if (ev.target.name === 'remote_path' || ev.target.name === 'ssh_host') {
      maybeAutoSuggestLocalDir(f);
    }
    updateEditBanner();
  });
  f.addEventListener('change', () => {
    updateEditBanner();
  });

  document.getElementById('exclude-subdir-input')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      addExcludeSubdirsFromInput();
    }
  });

  document.getElementById('rb-path-input')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      navigateRemoteBrowser(ev.target.value);
    }
  });

  f.addEventListener('submit', (ev) => submitJobForm(ev, onAfterSave));

  // Live scroll-spy for sticky editor step navigation
  const canvas = document.getElementById('main-canvas');
  let spyRaf = 0;
  if (canvas) {
    canvas.addEventListener('scroll', () => {
      if (state.currentView !== 'job-edit' || spyRaf) return;
      spyRaf = requestAnimationFrame(() => {
        spyRaf = 0;
        syncActiveEditorStepNav();
      });
    }, { passive: true });
  }
}

function setActiveEditorStepNav(stepId) {
  const view = document.getElementById('view-job-edit');
  if (!view) return;
  view.querySelectorAll('.edit-step-btn[data-step]').forEach((btn) => {
    btn.classList.toggle('is-active', btn.dataset.step === stepId);
  });
  view.querySelectorAll('.section-nav-rail .sn-item[data-target]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.target === stepId);
  });
}

function syncActiveEditorStepNav() {
  if (state.currentView !== 'job-edit') return;
  syncActiveSectionNav();
}

function trySmartParseSshHost(f) {
  const raw = f.ssh_host.value.trim();
  if (!raw) return;
  // Security invariant: never extract passwords from pasted strings into the host field.
  const parsed = parseSshEndpoint(raw);
  if (!parsed) return;
  let changed = false;
  if (parsed.host && parsed.host !== raw) {
    f.ssh_host.value = parsed.host;
    changed = true;
  }
  if (parsed.username) {
    f.ssh_username.value = parsed.username;
    changed = true;
  }
  if (parsed.port) {
    f.ssh_port.value = parsed.port;
    changed = true;
  }
  if (parsed.keyPath) {
    f.private_key_path.value = parsed.keyPath;
    setJobAuthMethod('private_key');
    changed = true;
  }
  if (changed) {
    toast(`已识别连接信息${parsed.keyPath ? '（含私钥路径）' : ''}，点眼睛可核对`, 'ok');
  }
}

function initHourOptions() {
  const sel = document.querySelector('#job-form select[name="sched_hour"]');
  if (!sel || sel.options.length) return;
  for (let h = 0; h < 24; h++) {
    const o = document.createElement('option');
    o.value = String(h);
    o.textContent = `${pad2(h)} 点`;
    if (h === 3) o.selected = true;
    sel.appendChild(o);
  }
}

function slugifyJobName(name) {
  const ascii = maskText(name, document.getElementById('job-form')).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 28);
  const base = ascii.length >= 3 ? ascii : 'backup';
  let cand = ascii.length >= 3 ? base : `${base}-${state.jobs.length + 1}`;
  let i = state.jobs.length + 1;
  while (state.jobs.some((x) => x.config.id === cand)) {
    i += 1;
    cand = `${base}-${i}`;
  }
  return cand;
}

function updateAutoIdPreview(idVal) {
  const el = document.getElementById('auto-id-preview');
  if (!el) return;
  const v = String(idVal || '').trim();
  el.textContent = v ? `编号: ${maskText(v)}` : '编号自动生成';
}

function onJobNameInput(val) {
  if (state.editingJobOriginal) return;
  const f = document.getElementById('job-form');
  const slug = slugifyJobName(val);
  if (!state.jobIdTouched) f.id.value = slug;
  if (!state.localDirTouched) f.local_dir.value = `~/Backups/${f.id.value || slug}`;
  updateAutoIdPreview(f.id.value);
}

function focusFieldWithError(el, msg) {
  if (!el) {
    toast(msg, 'err');
    return;
  }
  let cur = el.parentElement;
  while (cur) {
    if (cur.tagName === 'DETAILS') cur.open = true;
    if (cur.id === 'sched-custom-panel') cur.classList.remove('hidden');
    cur = cur.parentElement;
  }
  el.classList.add('field-error');
  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  setTimeout(() => el.focus(), 60);
  toast(msg, 'err');
}

function syncScheduleUI() {
  const f = document.getElementById('job-form');
  const m = f.sched_mode.value;
  document.getElementById('sched-time-wrap').classList.toggle('hidden', m !== 'daily' && m !== 'weekly');
  document.getElementById('sched-weekday-wrap').classList.toggle('hidden', m !== 'weekly');
  document.getElementById('sched-interval-wrap').classList.toggle('hidden', m !== 'interval');
  document.getElementById('sched-cron-wrap').classList.toggle('hidden', m !== 'custom_cron');
  updateEditBanner();
}

function detectCurrentSchedPreset(f) {
  const s = buildScheduleFromForm(f);
  if (s.cron === '30 3 * * *') return 'daily_0330';
  if (s.cron === '0 1,13 * * *') return 'twice_daily';
  if (s.every === '6h') return 'every_6h';
  if (s.cron === '0 2 * * 0') return 'weekly_sun';
  return 'custom';
}

function syncSchedulePresetActive(forceShowCustom = false) {
  const f = document.getElementById('job-form');
  const preset = detectCurrentSchedPreset(f);
  const customPanel = document.getElementById('sched-custom-panel');
  if (forceShowCustom || preset === 'custom') {
    customPanel?.classList.remove('hidden');
  }
  document.querySelectorAll('#sched-preset-line .pbtn').forEach((b) => {
    const active = forceShowCustom ? b.dataset.preset === 'custom' : b.dataset.preset === preset;
    b.classList.toggle('active', active);
  });
}

export function setSchedulePreset(preset) {
  const f = document.getElementById('job-form');
  const customPanel = document.getElementById('sched-custom-panel');
  if (preset === 'custom') {
    customPanel?.classList.remove('hidden');
    syncSchedulePresetActive(true);
    return;
  }
  if (preset === 'daily_0330') {
    f.sched_mode.value = 'daily';
    f.sched_hour.value = '3';
    f.sched_min.value = '30';
  } else if (preset === 'twice_daily') {
    f.sched_mode.value = 'custom_cron';
    f.raw_cron.value = '0 1,13 * * *';
  } else if (preset === 'every_6h') {
    f.sched_mode.value = 'interval';
    f.sched_interval.value = '6h';
  } else if (preset === 'weekly_sun') {
    f.sched_mode.value = 'weekly';
    f.sched_weekday.value = '0';
    f.sched_hour.value = '2';
    f.sched_min.value = '0';
  }
  customPanel?.classList.add('hidden');
  syncAllCustomSelects(f);
  syncJobOsUI();
  syncScheduleUI();
  syncSchedulePresetActive(false);
}

function buildScheduleFromForm(f) {
  const m = f.sched_mode.value;
  let cron = null;
  let every = null;
  if (m === 'daily') cron = `${Number(f.sched_min.value) || 0} ${Number(f.sched_hour.value) || 0} * * *`;
  else if (m === 'weekly') cron = `${Number(f.sched_min.value) || 0} ${Number(f.sched_hour.value) || 0} * * ${Number(f.sched_weekday.value) || 0}`;
  else if (m === 'interval') every = f.sched_interval.value || '6h';
  else cron = f.raw_cron.value.trim();
  return {
    cron,
    every,
    timezone: f.timezone.value,
    catch_up_missed: f.catch_up_missed.checked,
    jitter_secs: Number(f.jitter_secs.value) || 0,
  };
}

export function updateEditBanner() {
  const f = document.getElementById('job-form');
  if (!f) return;
  const host = f.ssh_host.value.trim();
  const user = f.ssh_username.value.trim();
  const remotePath = f.remote_path.value.trim();
  const localDir = f.local_dir.value.trim();
  const jobName = f.name.value.trim();
  const preOn = Boolean(f.pre_exec_enabled?.checked);

  const stepDone = {
    'step-ssh': Boolean(host && user),
    'step-source': Boolean(remotePath && localDir),
    'step-plan': Boolean(jobName),
    'pre-exec-card': Boolean(preOn),
  };
  document.querySelectorAll('#view-job-edit .edit-step-btn[data-step]').forEach((btn) => {
    btn.classList.toggle('is-done', Boolean(stepDone[btn.dataset.step]));
  });
  document.querySelectorAll('#view-job-edit .section-nav-rail .sn-item[data-target]').forEach((btn) => {
    btn.classList.toggle('is-done', Boolean(stepDone[btn.dataset.target]));
  });

  // Live configuration readiness & one-sentence summary bar
  const bar = document.getElementById('job-readiness-bar');
  if (bar) {
    const isWin = isWindowsOs(f.os?.value);
    const schedText = humanSchedule(buildScheduleFromForm(f));
    const retText = f.retention_enabled.checked
      ? (Number(f.keep_days.value) > 0 ? `留 ${f.keep_days.value} 天` : '按规则保留')
      : '永久保留';
    const modeLbl = modeText(f.source_mode.value || 'latest');
    const osTag = isWin ? 'Windows' : 'Linux';
    const readyAll = Boolean(host && user && remotePath && localDir && jobName);
    const summaryText = readyAll
      ? `<strong>${esc(schedText)}</strong> · ${esc(osTag)} ${esc(modeLbl)} · ${esc(retText)} · 可直接保存`
      : `<strong>${esc(osTag)} 备份</strong> · 按左侧 4 项必填完成后保存（${esc(schedText)} · ${esc(retText)}）`;
    patchStableHtml(
      bar,
      `
        <div class="er-pills">
          <span class="er-title">必填项：</span>
          <button type="button" class="er-pill ${host && user ? 'done' : ''}" data-action="edit-focus-field" data-field="${host ? 'ssh_username' : 'ssh_host'}">${host && user ? '✓' : '1'} 服务器</button>
          <button type="button" class="er-pill ${remotePath ? 'done' : ''}" data-action="edit-focus-field" data-field="remote_path">${remotePath ? '✓' : '2'} 远端路径</button>
          <button type="button" class="er-pill ${localDir ? 'done' : ''}" data-action="edit-focus-field" data-field="local_dir">${localDir ? '✓' : '3'} 本机目录</button>
          <button type="button" class="er-pill ${jobName ? 'done' : ''}" data-action="edit-focus-field" data-field="name">${jobName ? '✓' : '4'} 任务名称</button>
        </div>
        <span class="er-summary">${summaryText}</span>
      `,
    );
  }
}

export function jumpToEditorStep(stepId) {
  jumpToSection(stepId);
}

export function focusEditorField(fieldName) {
  const f = document.getElementById('job-form');
  const el = f?.elements?.namedItem(fieldName);
  if (!el) return;
  let cur = el.parentElement;
  while (cur) {
    if (cur.tagName === 'DETAILS') cur.open = true;
    cur = cur.parentElement;
  }
  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  setTimeout(() => el.focus(), 60);
}

export function selectEncryptionKeyRef(ref) {
  const f = document.getElementById('job-form');
  if (!f?.encryption_key_ref || !ref) return;
  f.encryption_key_ref.value = ref;
  f.encrypt_local.checked = true;
  syncEncryptionUI();
  updateEditBanner();
}

async function loadEncryptionKeyChips() {
  const box = document.getElementById('job-enc-key-chips');
  if (!box) return;
  try {
    const info = await api.listSecrets({ background: true });
    const bindings = Array.isArray(info?.bindings) ? info.bindings : [];
    const vkeys = new Set(Array.isArray(info?.vault_keys) ? info.vault_keys : []);
    const encKeys = bindings.filter((b) => b && b.purpose === 'backup_encryption' && b.name);
    if (!encKeys.length) {
      box.innerHTML = '';
      return;
    }
    const cur = document.getElementById('job-form')?.encryption_key_ref?.value?.trim() || '';
    box.innerHTML =
      '<span class="muted">已绑定加密密钥：</span>' +
      encKeys
        .map((b) => {
          const ref = vkeys.has(b.name) ? `vault:${b.name}` : `keyring:${b.name}`;
          const active = cur === ref ? 'active' : '';
          return `<button type="button" class="qchip mono ${active}" data-action="select-enc-key-ref" data-ref="${esc(ref)}">${esc(maskText(b.name))}</button>`;
        })
        .join('');
  } catch {
    box.innerHTML = '';
  }
}

function syncEncryptionUI() {
  const f = document.getElementById('job-form');
  if (!f || !f.encrypt_local) return;
  const on = Boolean(f.encrypt_local.checked);
  const box = document.getElementById('job-enc-fields');
  if (box) box.classList.toggle('hidden', !on);
  const badge = document.getElementById('job-enc-status-badge');
  const keyRef = (f.encryption_key_ref?.value || '').trim();
  const savedOn = Boolean(state.editingJobOriginal?.destination?.encrypt_local);
  if (badge) {
    if (!on && savedOn) {
      badge.className = 'inline-badge warn';
      badge.textContent = '拟关闭加密（高风险操作）';
    } else if (on && !keyRef) {
      badge.className = 'inline-badge err';
      badge.textContent = '待填写密钥引用';
    } else if (on) {
      badge.className = 'inline-badge ok';
      badge.textContent = savedOn ? '已保存并启用' : '启用中（保存后生效）';
    } else {
      badge.className = 'inline-badge neutral';
      badge.textContent = '未启用（明文落盘）';
    }
  }
  const foldBadge = document.getElementById('job-enc-fold-badge');
  if (foldBadge) {
    foldBadge.textContent = on ? (keyRef ? '已开启 AES-256' : '待填密钥引用') : '未启用';
  }
  const encFold = document.getElementById('job-enc-fold');
  if (encFold && on) encFold.open = true;
}

function parseScheduleIntoForm(sched, f) {
  if (sched?.every) {
    const sel = f.sched_interval;
    if (!Array.from(sel.options).some((o) => o.value === sched.every)) {
      const o = document.createElement('option');
      o.value = sched.every;
      o.textContent = `每 ${sched.every}`;
      sel.appendChild(o);
    }
    f.sched_mode.value = 'interval';
    sel.value = sched.every;
    return;
  }
  const cron = String(sched?.cron || '30 3 * * *').trim();
  const parts = cron.split(/\s+/);
  const p = parts.length === 6 ? parts.slice(1) : parts;
  if (p.length === 5 && /^\d+$/.test(p[0]) && /^\d+$/.test(p[1]) && p[2] === '*' && p[3] === '*' && (p[4] === '*' || /^[0-7]$/.test(p[4]))) {
    const minVal = String(Number(p[0]));
    const minSel = f.sched_min;
    if (!Array.from(minSel.options).some((o) => o.value === minVal)) {
      const o = document.createElement('option');
      o.value = minVal;
      o.textContent = `${pad2(minVal)} 分`;
      minSel.appendChild(o);
    }
    f.sched_hour.value = String(Number(p[1]));
    minSel.value = minVal;
    if (p[4] === '*') f.sched_mode.value = 'daily';
    else {
      f.sched_mode.value = 'weekly';
      f.sched_weekday.value = String(Number(p[4]) % 7);
    }
  } else {
    f.sched_mode.value = 'custom_cron';
    f.raw_cron.value = cron;
  }
}

function syncJobOsUI() {
  const f = document.getElementById('job-form');
  if (!f) return;
  const isWin = isWindowsOs(f.os?.value);
  document.querySelectorAll('#job-os-seg .sf-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.os === (isWin ? 'windows' : 'linux'));
  });
  document.getElementById('job-win-setup-bar')?.classList.toggle('hidden', !isWin);
  if (f.ssh_username) {
    f.ssh_username.placeholder = isWin ? 'mvb-backup 或 Administrator' : 'root';
  }
  const userChips = document.getElementById('job-user-chips');
  if (userChips) {
    const users = isWin ? ['mvb-backup', 'Administrator', 'ops'] : ['root', 'ubuntu', 'backup'];
    const key = users.join(',');
    if (userChips.dataset.osKey !== key) {
      userChips.dataset.osKey = key;
      userChips.innerHTML = users
        .map((u) => `<button type="button" class="qchip" data-action="job-fill-field" data-field="ssh_username" data-val="${esc(u)}">${esc(u)}</button>`)
        .join('');
    }
  }
  const patternChips = document.getElementById('job-pattern-chips');
  if (patternChips) {
    const pats = isWin
      ? [['*.bak', '*.bak'], ['*.zip', '*.zip'], ['*.7z', '*.7z'], ['*.sql.*', '*.sql.*'], ['', '全部']]
      : [['*.sql.gz', '*.sql.gz'], ['*.tar.gz', '*.tar.gz'], ['*.zip', '*.zip'], ['*.bak', '*.bak'], ['*.rdb', '*.rdb'], ['', '全部']];
    const pKey = pats.map((x) => x[0]).join('|');
    if (patternChips.dataset.osKey !== pKey) {
      patternChips.dataset.osKey = pKey;
      patternChips.innerHTML = pats
        .map(([val, lbl]) => `<button type="button" class="qchip${val ? ' mono' : ''}" data-action="job-fill-field" data-field="pattern" data-val="${esc(val)}">${esc(lbl)}</button>`)
        .join('');
    }
  }
  if (f.pre_exec_script_path) {
    f.pre_exec_script_path.placeholder = isWin ? 'D:\\Backups\\export.ps1' : '/var/backups/tenants/tenant-a/backup.sh';
  }
  if (f.pre_exec_inline_script) {
    f.pre_exec_inline_script.placeholder = isWin
      ? '# PowerShell 导出脚本示例\nCompress-Archive -Path D:\\AppData -DestinationPath D:\\Backups\\app.zip -Force'
      : '#!/bin/bash\ncd /var/backups/tenants/tenant-a\nbash ./backup.sh';
  }
  syncSourceModeUI();
  updateSshKeyGuideCommands();
}

export function setJobOs(os) {
  const f = document.getElementById('job-form');
  if (!f || !f.os) return;
  const next = isWindowsOs(os) ? 'windows' : 'linux';
  f.os.value = next;
  if (next === 'windows' && f.pre_exec_script_name && f.pre_exec_script_name.value === 'backup.sh') {
    f.pre_exec_script_name.value = 'backup.ps1';
  } else if (next === 'linux' && f.pre_exec_script_name && f.pre_exec_script_name.value === 'backup.ps1') {
    f.pre_exec_script_name.value = 'backup.sh';
  }
  syncJobOsUI();
  updateEditBanner();
}

function syncSourceModeUI() {
  const f = document.getElementById('job-form');
  const m = f.source_mode.value || 'latest';
  const isWin = isWindowsOs(f.os?.value);
  document.querySelectorAll('#job-mode-cards .mode-card').forEach((c) => {
    c.classList.toggle('active', c.dataset.mode === m);
  });
  document.getElementById('remote-path-label').innerHTML = m === 'single_file' ? '服务器文件路径 <i>*</i>' : '服务器目录 <i>*</i>';
  f.remote_path.placeholder = isWin
    ? (m === 'single_file' ? 'D:\\SQLBackups\\prod.bak' : 'D:\\SQLBackups')
    : (m === 'single_file' ? '/var/backups/database.sql.gz' : '/var/backups/mysql');
  document.getElementById('pattern-field-wrap').classList.toggle('hidden', m === 'single_file');
  document.getElementById('latest-count-wrap').classList.toggle('hidden', m !== 'latest');
  document.getElementById('latest-per-subdir-wrap').classList.toggle('hidden', m !== 'directory');
  document.getElementById('source-exclude-subdirs-wrap')?.classList.toggle('hidden', m !== 'directory');
}

export function setJobSourceMode(mode) {
  const f = document.getElementById('job-form');
  if (!f) return;
  f.source_mode.value = mode;
  syncSourceModeUI();
  updateEditBanner();
}

export function setJobAuthMethod(method) {
  const f = document.getElementById('job-form');
  if (!f) return;
  f.auth_method.value = method;
  syncAuthVisibility();
  if (method === 'private_key' || method === 'key_then_password') {
    loadLocalSshKeys();
    updateSshKeyGuideCommands();
  }
  updateEditBanner();
}

export function fillJobField(field, val) {
  const f = document.getElementById('job-form');
  if (!f || !f[field]) return;
  f[field].value = val;
  f[field].dispatchEvent(new Event('input', { bubbles: true }));
}

function syncPreExecUI() {
  const f = document.getElementById('job-form');
  const on = f.pre_exec_enabled.checked;
  const mode = f.pre_exec_mode.value;
  document.getElementById('pre-exec-fields').classList.toggle('hidden', !on);
  document.getElementById('pre-exec-subdir-wrap').classList.toggle('hidden', mode !== 'per_subdir_script');
  document.getElementById('pre-exec-path-wrap').classList.toggle('hidden', mode !== 'script_path');
  document.getElementById('pre-exec-inline-wrap').classList.toggle('hidden', mode !== 'inline_script');
}

function updateRetentionHint() {
  const f = document.getElementById('job-form');
  const hint = document.getElementById('ret-brief-hint');
  if (!hint) return;
  if (!f.retention_enabled.checked) {
    hint.textContent = '不会自动删除任何本地备份文件';
    return;
  }
  const minK = Number(f.min_keep_count.value) || 0;
  const cap = Number(f.max_total_size_mb.value) || 0;
  const parts = [`至少保底 ${minK} 份`];
  if (cap > 0) parts.push(`上限 ${cap} MB`);
  parts.push(f.only_clean_on_success.checked ? '仅抓取成功时清理' : '失败也清理');
  hint.textContent = parts.join(' · ');
}

function syncRetentionPresets() {
  const f = document.getElementById('job-form');
  const on = f.retention_enabled.checked;
  const days = Number(f.keep_days.value);
  f.querySelectorAll('[data-action="set-retention-days"]').forEach((btn) => {
    btn.classList.toggle('active', on && Number(btn.dataset.days) === days);
  });
  f.querySelector('[data-action="set-retention-off"]')?.classList.toggle('active', !on);
  updateRetentionHint();
}

function syncRetentionUI() {
  const on = document.getElementById('job-form').retention_enabled.checked;
  const box = document.getElementById('retention-main-fields');
  box.style.opacity = on ? '1' : '0.42';
  box.style.pointerEvents = on ? 'auto' : 'none';
  box.inert = !on;
  syncRetentionPresets();
}

export function setRetentionDays(days) {
  const f = document.getElementById('job-form');
  f.retention_enabled.checked = true;
  f.keep_days.value = Number(days);
  syncRetentionUI();
  updateEditBanner();
}

export function setRetentionOff() {
  const f = document.getElementById('job-form');
  f.retention_enabled.checked = false;
  syncRetentionUI();
  updateEditBanner();
}

function toggleJumpFields(show) {
  document.getElementById('jump-fields').classList.toggle('hidden', !show);
}

function syncAuthVisibility() {
  const m = document.getElementById('job-form').auth_method.value || 'password';
  document.querySelectorAll('#job-auth-seg .sf-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.auth === m);
  });
  document.getElementById('ssh-key-row').classList.toggle('hidden', m === 'password');
  document.getElementById('ssh-pass-row').classList.toggle('hidden', m === 'private_key');
}

function normalizePrivateKeyField(input) {
  if (!input) return false;
  const raw = input.value.trim();
  if (raw.endsWith('.pub') && raw.length > 4) {
    input.value = raw.slice(0, -4);
    return true;
  }
  return false;
}

function updateSshKeyGuideCommands() {
  const container = document.getElementById('job-ssh-guide');
  const f = document.getElementById('job-form');
  if (!container || !f) return;
  const rawKey = (f.private_key_path?.value || '').trim().replace(/\.pub$/i, '');
  const matched = matchKeyRecord(rawKey, state.localSshKeys) || (state.localSshKeys || []).find((k) => k.public_key);
  renderInlineSshGuide(container, {
    scope: 'job',
    clientOs: jobSshGuideOs,
    targetOs: f.os?.value || 'linux',
    host: (f.ssh_host?.value || '').trim(),
    port: Number(f.ssh_port?.value) || 22,
    user: (f.ssh_username?.value || '').trim(),
    keyPath: rawKey,
    purpose: 'backup',
    pubKeyContent: matched?.public_key || '',
    formEl: f,
  });
}

async function loadLocalSshKeys() {
  try {
    const r = await api.listLocalSshKeys();
    state.localSshKeys = r.keys || [];
    renderDetectedSshKeys();
    updateSshKeyGuideCommands();
  } catch {}
}

export async function refreshLocalSshKeys(btn) {
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  try {
    const r = await api.listLocalSshKeys();
    state.localSshKeys = r.keys || [];
    renderDetectedSshKeys();
    toast(`已刷新本机私钥列表（发现 ${state.localSshKeys.length} 把）`, 'ok');
  } catch (e) {
    if (!e.staleSession) toast('刷新私钥列表失败：' + humanizeError(e.message), 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

function matchKeyRecord(cur, list) {
  if (!cur) return null;
  const clean = cur.trim();
  const baseName = clean.split(/[/\\]/).pop();
  return (list || []).find((k) =>
    k.display_path === clean
    || k.path === clean
    || (clean.startsWith('~/.ssh/') && k.name === baseName),
  ) || null;
}

function renderDetectedSshKeys() {
  const row = document.getElementById('detected-keys-row');
  if (!row) {
    return;
  }
  const f = document.getElementById('job-form');
  const cur = f?.private_key_path?.value?.trim() || '';
  const host = (f?.ssh_host?.value || '').trim().toLowerCase();
  const port = Number(f?.ssh_port?.value) || 22;
  const allKeys = state.localSshKeys || [];
  const eligible = allKeys.filter((k) => !k.bound || k.purpose === 'backup');

  const chunks = [];

  // 1. Direct authorization status & one-click button for the CURRENTLY selected/typed key (even custom paths!)
  if (cur) {
    if (cur.endsWith('.pub')) {
      const stripped = cur.slice(0, -4);
      chunks.push(
        `<span class="key-chip-group"><span class="inline-badge warn">当前为 .pub 公钥</span><button type="button" class="key-chip bind" data-action="select-ssh-key" data-path="${esc(stripped)}">切换为对应私钥</button></span>`,
      );
    } else {
      const matched = matchKeyRecord(cur, allKeys);
      const allowedHost = !matched?.allowed_hosts?.length
        || !host
        || matched.allowed_hosts.includes(host)
        || matched.allowed_hosts.includes(`${host}:${port}`);
      if (matched?.bound && matched.purpose === 'backup' && allowedHost) {
        chunks.push('<span class="inline-badge ok">✓ 当前私钥已授权 (backup)</span>');
      } else if (matched?.bound && matched.purpose === 'backup' && !allowedHost) {
        chunks.push(
          `<span class="key-chip-group"><span class="inline-badge warn">当前私钥未覆盖此主机</span><button type="button" class="key-chip bind" data-action="job-bind-ssh-key" data-path="${esc(cur)}">一键授权全部主机</button></span>`,
        );
      } else if (matched?.bound && matched.purpose && matched.purpose !== 'backup') {
        chunks.push(
          `<span class="inline-badge warn">当前私钥已绑定 ${esc(matched.purpose)} 用途（需专用备份私钥，或在安全中心修改）</span>`,
        );
      } else {
        const label = cur.split(/[/\\]/).pop() || '当前私钥';
        chunks.push(
          `<span class="key-chip-group"><span class="inline-badge warn">未授权</span><button type="button" class="key-chip bind" data-action="job-bind-ssh-key" data-path="${esc(cur)}" title="在本机一键授权所选私钥用于备份连接">一键授权「${esc(maskText(label))}」</button></span>`,
        );
      }
    }
  }

  // 2. Discovered ~/.ssh/ keys + live Rescan button
  chunks.push('<span class="muted">本机私钥：</span>');
  if (eligible.length) {
    for (const k of eligible) {
      const active = cur === k.display_path || cur === k.path ? 'active' : '';
      const allowedHost = !k.allowed_hosts?.length
        || !host
        || k.allowed_hosts.includes(host)
        || k.allowed_hosts.includes(`${host}:${port}`);
      if (k.bound && allowedHost) {
        chunks.push(
          `<button type="button" class="key-chip ${active}" data-action="select-ssh-key" data-path="${esc(k.display_path)}">${esc(maskText(k.name))} ✓已授权</button>`,
        );
      } else {
        const bindLabel = k.bound ? '扩展授权' : '一键授权';
        const bindTitle = k.bound ? '当前私钥已绑定部分主机，点击扩展为授权全部主机用于备份拉取' : '在本机一键授权此私钥用于备份拉取';
        chunks.push(
          `<span class="key-chip-group"><button type="button" class="key-chip ${active}" data-action="select-ssh-key" data-path="${esc(k.display_path)}">${esc(maskText(k.name))}</button><button type="button" class="key-chip bind" data-action="job-bind-ssh-key" data-path="${esc(k.display_path)}" title="${bindTitle}">${bindLabel}</button></span>`,
        );
      }
    }
  } else {
    chunks.push('<span class="muted">未发现可用私钥</span>');
  }
  chunks.push(
    '<button type="button" class="key-chip" data-action="refresh-local-ssh-keys" title="重新扫描 ~/.ssh 目录中的新私钥">刷新</button>',
  );

  row.innerHTML = chunks.join('');
}

export async function bindJobSshKey(path, btn) {
  const f = document.getElementById('job-form');
  let cleanPath = String(path || f?.private_key_path?.value || '').trim();
  if (!cleanPath) {
    toast('请先填写或选择本机私钥路径', 'err');
    return false;
  }
  if (cleanPath.endsWith('.pub') && cleanPath.length > 4) {
    cleanPath = cleanPath.slice(0, -4);
    if (f?.private_key_path) f.private_key_path.value = cleanPath;
  }
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  try {
    const res = await api.bindLocalSshKey(cleanPath, 'backup', []);
    await loadLocalSshKeys();
    selectDetectedKey(res?.display_path || cleanPath);
    toast('已授权本机 SSH 私钥 (backup)', 'ok');
    return true;
  } catch (e) {
    if (!e.staleSession && !e.cancelled) toast('授权私钥失败：' + humanizeError(e.message), 'err');
    return false;
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

export async function bindJobSshKeyAndTest(path, btn, onSecurityReload) {
  const ok = await bindJobSshKey(path, btn);
  if (ok) {
    await testDraftSsh(null, onSecurityReload);
  }
}

function renderReuseServerChips() {
  const row = document.getElementById('reuse-server-row');
  if (!row) {
    return;
  }
  const sources = [];
  const seenCoords = new Set();
  for (const s of state.servers || []) {
    const jumpKey = s.ssh.jump_host ? `via-${s.ssh.jump_host.host.toLowerCase()}:${s.ssh.jump_host.port}` : 'direct';
    const coordKey = `${s.ssh.host.toLowerCase()}:${s.ssh.port}:${jumpKey}`;
    if (!seenCoords.has(coordKey)) {
      seenCoords.add(coordKey);
      sources.push({ id: s.id, label: displayName(s), kind: 'server' });
    }
  }
  for (const item of state.jobs || []) {
    const s = item.config.ssh;
    const jumpKey = s.jump_host ? `via-${s.jump_host.host.toLowerCase()}:${s.jump_host.port}` : 'direct';
    const coordKey = `${s.host.toLowerCase()}:${s.port}:${jumpKey}`;
    if (!seenCoords.has(coordKey)) {
      seenCoords.add(coordKey);
      sources.push({ id: item.config.id, label: displayName(item.config), kind: 'job' });
    }
  }
  if (state.editingJobOriginal || !sources.length) {
    row.classList.add('hidden');
    row.innerHTML = '';
    return;
  }
  row.classList.remove('hidden');
  row.innerHTML =
    '<span class="muted">从托管服务器导入（独立配置备份凭据）：</span>' +
    sources
      .slice(0, 8)
      .map(
        (it) =>
          `<button type="button" class="key-chip" data-action="reuse-server" data-id="${esc(it.id)}" data-kind="${it.kind}">${esc(it.label)}</button>`,
      )
      .join('');
}

export function applySshToJobForm(s, label = '', remotePath = null, os = null) {
  if (!s) {
    return;
  }
  const f = document.getElementById('job-form');
  if (!f) {
    return;
  }
  if (os && f.os) {
    f.os.value = isWindowsOs(os) ? 'windows' : 'linux';
  }
  // Prefill ONLY non-confidential connection coordinates; NEVER copy Ops/other usernames,
  // secret references, or private key paths—require an independent backup identity!
  f.ssh_host.value = s.host || '';
  f.ssh_port.value = s.port || 22;
  f.ssh_username.value = '';
  f.auth_method.value = 'password';
  f.private_key_path.value = '';
  f.passphrase_ref.value = '';
  f.password_ref.value = '';
  f.password_ref_manual.value = '';
  f.inline_password.value = '';
  f.inline_passphrase.value = '';
  f.inline_password.placeholder = '请输入独立的只读备份账号密码';
  const boundHint = document.getElementById('pass-bound-hint');
  if (boundHint) {
    boundHint.textContent = '需独立备份账号与凭据';
  }
  f.host_key_policy.value = 'strict';
  f.jump_username.value = '';
  f.jump_auth_method.value = 'password';
  f.jump_private_key_path.value = '';
  f.jump_secret_ref.value = '';
  if (s.connect_timeout_secs) {
    f.connect_timeout_secs.value = s.connect_timeout_secs;
  }
  if (s.io_timeout_secs) {
    f.io_timeout_secs.value = s.io_timeout_secs;
  }
  if (s.jump_host) {
    f.use_jump_host.checked = true;
    toggleJumpFields(true);
    const fold = document.getElementById('adv-ssh-fold');
    if (fold) {
      fold.open = true;
    }
    f.jump_host.value = s.jump_host.host || '';
    f.jump_port.value = s.jump_host.port || 22;
  } else {
    f.use_jump_host.checked = false;
    f.jump_host.value = '';
    f.jump_port.value = '22';
    toggleJumpFields(false);
  }
  if (remotePath) {
    f.remote_path.value = isWindowsOs(f.os?.value) ? formatClientDisplayPath('windows', remotePath) : remotePath;
  }
  if (!state.editingJobOriginal && !f.name.value.trim() && label) {
    const cleanLbl = label.trim();
    const leaf = remotePath ? remotePath.split(/[\\/]/).filter(Boolean).pop() : '';
    const base = maskText(cleanLbl, f) === cleanLbl ? cleanLbl : '服务器';
    f.name.value = leaf && maskText(leaf, f) === leaf ? `${base} · ${leaf}` : `${base} 备份`;
    onJobNameInput(f.name.value);
  }
  syncPrivateFields(f, { fresh: false });
  protectLabels(f);
  syncAllCustomSelects(f);
  syncJobOsUI();
  syncAuthVisibility();
  renderDetectedSshKeys();
  updateEditBanner();
  setTimeout(() => f.ssh_username?.focus(), 40);
  if (label) {
    toast(`已预填连接地址，请填写独立的备份账号与凭据`, 'ok');
  }
}

export function reuseServerFromJob(id, kind = 'job') {
  if (kind === 'server') {
    const srv = state.servers.find((x) => x.id === id);
    if (srv) {
      applySshToJobForm(srv.ssh, displayName(srv), null, srv.os);
      return;
    }
  }
  const found = state.jobs.find((x) => x.config.id === id);
  if (found) {
    const s = found.config.ssh;
    applySshToJobForm(s, displayName(found.config), null, found.config.os);
    return;
  }
  const srv = state.servers.find((x) => x.id === id);
  if (srv) {
    applySshToJobForm(srv.ssh, displayName(srv), null, srv.os);
  }
}

export function selectDetectedKey(path) {
  const f = document.getElementById('job-form');
  if (!f) return;
  f.private_key_path.value = path;
  renderDetectedSshKeys();
  updateSshKeyGuideCommands();
}

export async function pickPathInto(fieldName, kind, prompt) {
  try {
    const r = await api.pickLocalPath(kind, prompt);
    if (!r.cancelled && r.path) {
      const f = document.getElementById('job-form');
      let picked = r.path;
      let strippedPub = Boolean(r.auto_stripped_pub);
      if (fieldName === 'private_key_path' && picked.endsWith('.pub') && picked.length > 4) {
        picked = picked.slice(0, -4);
        strippedPub = true;
      }
      f[fieldName].value = picked;
      f[fieldName].classList.remove('field-error');
      if (fieldName === 'local_dir') state.localDirTouched = true;
      if (fieldName === 'private_key_path') {
        if (strippedPub) toast('检测到选择了 .pub 公钥，已自动切换为对应的私钥文件', 'ok');
        await loadLocalSshKeys();
        renderDetectedSshKeys();
        updateSshKeyGuideCommands();
      }
      protectLabels(f);
      updateEditBanner();
    }
  } catch {
    toast('无法打开系统选择器，可直接粘贴路径', 'err');
  }
}

export function applyEditorPreset(templateKey, keepSsh = true) {
  const tpl = TEMPLATES.find((t) => t.key === templateKey);
  if (!tpl) return;
  const f = document.getElementById('job-form');
  if (f.os) f.os.value = isWindowsOs(tpl.os) ? 'windows' : 'linux';
  if (!keepSsh || !f.name.value.trim()) {
    f.name.value = tpl.name;
    onJobNameInput(tpl.name);
  }
  f.sched_mode.value = tpl.sched_mode;
  if (tpl.sched_hour) f.sched_hour.value = tpl.sched_hour;
  if (tpl.sched_min) f.sched_min.value = tpl.sched_min;
  if (tpl.sched_weekday) f.sched_weekday.value = tpl.sched_weekday;
  if (tpl.sched_interval) f.sched_interval.value = tpl.sched_interval;
  if (tpl.raw_cron) f.raw_cron.value = tpl.raw_cron;
  f.source_mode.value = tpl.source_mode;
  f.remote_path.value = tpl.remote_path;
  f.pattern.value = tpl.pattern;
  f.latest_count.value = tpl.latest_count;
  f.latest_per_subdir.value = tpl.latest_per_subdir || 0;
  f.max_age_days.value = tpl.max_age_days || 0;
  editorExcludeSubdirs = [...(tpl.exclude_subdirs || [])];
  state.editorRemoteSubdirChoices = null;
  renderExcludeSubdirsUI();
  f.retention_enabled.checked = true;
  f.keep_days.value = tpl.keep_days;
  f.min_keep_count.value = tpl.min_keep_count;

  if (tpl.pre_exec_enabled) {
    f.pre_exec_enabled.checked = true;
    f.pre_exec_mode.value = tpl.pre_exec_mode || 'per_subdir_script';
    f.pre_exec_trigger.value = tpl.pre_exec_trigger || 'manual_only';
    f.pre_exec_script_name.value = tpl.pre_exec_script_name || 'backup.sh';
    f.pre_exec_continue_on_error.checked = tpl.pre_exec_continue_on_error ?? true;
    f.pre_exec_run_in_script_dir.checked = true;
    document.getElementById('pre-exec-card').open = true;
  } else {
    f.pre_exec_enabled.checked = false;
  }

  document.querySelectorAll('#editor-quick-presets .qp-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.template === templateKey);
  });

  syncAllCustomSelects(f);
  syncJobOsUI();
  syncScheduleUI();
  syncSchedulePresetActive(false);
  syncSourceModeUI();
  syncEncryptionUI();
  syncPreExecUI();
  syncRetentionUI();
  toast(`已套用「${tpl.name}」场景配置`, 'ok');
}

export function populateJobEditor(jobId = null, templateKey = null) {
  initHourOptions();
  const f = document.getElementById('job-form');
  f.reset();
  f.password_ref.value = '';
  f.passphrase_ref.value = '';
  f.password_ref_manual.value = '';
  f.id.readOnly = false;
  state.jobIdTouched = false;
  state.localDirTouched = false;
  state.editingJobOriginal = null;
  state.editingJobConfigHash = '';
  f.querySelectorAll('.field-error').forEach((el) => el.classList.remove('field-error'));
  f.querySelectorAll('details.adv-sub').forEach((d) => { d.open = false; });
  f.querySelectorAll('details.set-card').forEach((d) => { d.open = d.id !== 'pre-exec-card'; });
  document.getElementById('sched-custom-panel')?.classList.add('hidden');
  document.getElementById('draft-prev-list').classList.add('hidden');
  document.getElementById('draft-prev-list').innerHTML = '';
  document.getElementById('draft-prev-hint').textContent = '保存前可预览远端匹配文件';
  document.getElementById('draft-ssh-status').textContent = '可先测试连接再浏览服务器目录';
  document.querySelectorAll('#editor-quick-presets .qp-btn').forEach((b) => b.classList.remove('active'));
  toggleJumpFields(false);
  loadLocalSshKeys();
  loadEncryptionKeyChips();

  const quickBar = document.getElementById('editor-quick-presets');
  const modePill = document.getElementById('edit-mode-pill');
  if (modePill) modePill.textContent = jobId ? '编辑备份任务' : '新建备份任务';

  if (jobId) {
    quickBar?.classList.add('hidden');
    const found = state.jobs.find((x) => x.config.id === jobId);
    if (found) {
      const j = found.config;
      state.editingJobOriginal = j;
      state.editingJobConfigHash = found.config_hash || '';
      state.jobIdTouched = true;
      state.localDirTouched = true;
      f.id.value = j.id;
      f.id.readOnly = true;
      updateAutoIdPreview(j.id);
      if (f.os) f.os.value = isWindowsOs(j.os) ? 'windows' : 'linux';
      f.name.value = j.name;
      f.description.value = j.description || '';
      parseScheduleIntoForm(j.schedule, f);
      f.timezone.value = j.schedule.timezone || 'local';
      f.jitter_secs.value = j.schedule.jitter_secs ?? 15;
      f.catch_up_missed.checked = !!j.schedule.catch_up_missed;
      f.max_retries.value = j.retry?.max_retries ?? 3;

      f.ssh_host.value = j.ssh.host;
      f.ssh_port.value = j.ssh.port;
      f.ssh_username.value = j.ssh.username;
      f.auth_method.value = j.ssh.auth_method;
      f.private_key_path.value = j.ssh.private_key_path || '';
      f.passphrase_ref.value = j.ssh.passphrase_ref || '';
      f.password_ref.value = j.ssh.password_ref || '';
      f.password_ref_manual.value = j.ssh.password_ref || '';
      f.inline_password.placeholder = j.ssh.password_ref ? '已安全加密保存（不修改请留空）' : '输入服务器登录密码';
      document.getElementById('pass-bound-hint').textContent = j.ssh.password_ref ? '已加密保存，留空不变' : '自动加密存储';
      f.inline_passphrase.placeholder = j.ssh.passphrase_ref ? '已安全加密保存（不修改请留空）' : '可选：直接填密码，自动加密保存';
      f.host_key_policy.value = j.ssh.host_key_policy || 'strict';
      f.connect_timeout_secs.value = j.ssh.connect_timeout_secs || 20;
      f.io_timeout_secs.value = j.ssh.io_timeout_secs || 60;

      if (j.ssh.jump_host) {
        f.use_jump_host.checked = true;
        toggleJumpFields(true);
        document.getElementById('adv-ssh-fold').open = true;
        f.jump_host.value = j.ssh.jump_host.host || '';
        f.jump_port.value = j.ssh.jump_host.port || 22;
        f.jump_username.value = j.ssh.jump_host.username || '';
        f.jump_auth_method.value = j.ssh.jump_host.auth_method || 'private_key';
        f.jump_private_key_path.value = j.ssh.jump_host.private_key_path || '';
        f.jump_secret_ref.value =
          j.ssh.jump_host.auth_method === 'private_key'
            ? (j.ssh.jump_host.passphrase_ref || '')
            : (j.ssh.jump_host.password_ref || j.ssh.jump_host.passphrase_ref || '');
      }

      f.source_mode.value = j.source.mode;
      f.remote_path.value = j.source.remote_path;
      f.pattern.value = j.source.pattern || '';
      f.local_dir.value = j.destination.local_dir;
      f.latest_count.value = j.source.latest_count || 1;
      f.latest_per_subdir.value = j.source.latest_per_subdir || 0;
      f.max_age_days.value = j.source.max_age_days || 0;
      editorExcludeSubdirs = [...(j.source.exclude_subdirs || [])];
      state.editorRemoteSubdirChoices = null;
      renderExcludeSubdirsUI();
      f.max_depth.value = j.source.max_depth || 8;
      f.bandwidth_limit_kbps.value = j.destination.bandwidth_limit_kbps || 0;
      f.exclude.value = (j.source.exclude || []).join(', ');
      f.stability_wait_secs.value = j.source.stability_wait_secs ?? 3;
      f.min_age_secs.value = j.source.min_age_secs ?? 5;
      f.verify_remote_checksum.value = j.source.verify_remote_checksum || 'auto';
      f.organize_by_date.checked = !!j.destination.organize_by_date;
      f.resume_and_sha.checked = !!(j.destination.resume_partial && j.destination.write_local_sha256);
      if (f.encrypt_local) f.encrypt_local.checked = Boolean(j.destination.encrypt_local);
      if (f.encryption_key_ref) f.encryption_key_ref.value = j.destination.encryption_key_ref || '';
      syncEncryptionUI();

      const pe = j.pre_exec || {};
      f.pre_exec_enabled.checked = !!pe.enabled;
      f.pre_exec_mode.value = pe.mode || 'per_subdir_script';
      f.pre_exec_trigger.value = pe.trigger || 'manual_only';
      f.pre_exec_script_path.value = pe.script_path || '';
      f.pre_exec_args.value = (pe.args || []).join(', ');
      f.pre_exec_inline_script.value = pe.inline_script || '';
      f.pre_exec_subdir_base_path.value = pe.subdir_base_path || '';
      f.pre_exec_script_name.value = pe.script_name || (isWindowsOs(j.os) ? 'backup.ps1' : 'backup.sh');
      f.pre_exec_include_subdirs.value = (pe.include_subdirs || []).join(', ');
      f.pre_exec_exclude_subdirs.value = (pe.exclude_subdirs || []).join(', ');
      f.pre_exec_continue_on_error.checked = !!pe.continue_on_error;
      f.pre_exec_run_in_script_dir.checked = pe.run_in_script_dir ?? true;
      f.pre_exec_timeout_secs.value = pe.timeout_secs ?? 300;
      f.pre_exec_wait_after_secs.value = pe.wait_after_secs ?? 2;
      if (f.pre_exec_max_parallel) {
        f.pre_exec_max_parallel.value = String(pe.max_parallel || 1);
      }
      if (pe.enabled) document.getElementById('pre-exec-card').open = true;

      f.retention_enabled.checked = !!j.retention.enabled;
      f.keep_days.value = j.retention.keep_days;
      f.min_keep_count.value = j.retention.min_keep_count;
      f.max_total_size_mb.value = j.retention.max_total_size_mb || 0;
      f.keep_daily.value = j.retention.keep_daily || 0;
      f.keep_weekly.value = j.retention.keep_weekly || 0;
      f.keep_monthly.value = j.retention.keep_monthly || 0;
      f.only_clean_on_success.checked = !j.retention.cleanup_on_failure;
    }
  } else {
    quickBar?.classList.remove('hidden');
    updateAutoIdPreview('');
    if (f.os) f.os.value = 'linux';
    if (f.source_mode) f.source_mode.value = 'latest';
    f.auth_method.value = 'password';
    f.sched_mode.value = 'daily';
    f.sched_hour.value = '3';
    f.sched_min.value = '30';
    f.pre_exec_mode.value = 'per_subdir_script';
    f.pre_exec_script_name.value = 'backup.sh';
    f.pre_exec_continue_on_error.checked = true;
    f.pre_exec_run_in_script_dir.checked = true;
    f.inline_password.placeholder = '输入服务器登录密码';
    document.getElementById('pass-bound-hint').textContent = '保存时自动加密，不会明文存放';
    f.inline_passphrase.placeholder = '可选：直接填密码，自动加密保存';
    editorExcludeSubdirs = [];
    state.editorRemoteSubdirChoices = null;
    renderExcludeSubdirsUI();

    if (templateKey) {
      applyEditorPreset(templateKey, false);
    }
  }

  renderReuseServerChips();
  syncPrivateFields(f, { fresh: !jobId });
  protectLabels(f);
  syncAllCustomSelects(f);
  syncJobOsUI();
  syncAuthVisibility();
  syncScheduleUI();
  syncSchedulePresetActive(false);
  syncSourceModeUI();
  syncEncryptionUI();
  syncPreExecUI();
  syncRetentionUI();
  loadLocalSshKeys();
  renderDetectedSshKeys();
  updateSshKeyGuideCommands();
  updateEditBanner();
  setActiveEditorStepNav('step-ssh');
}

function buildSshFromForm(f, passRefOverride, phraseRefOverride) {
  const origJump = state.editingJobOriginal?.ssh?.jump_host;
  let jumpHost = null;
  if (f.use_jump_host.checked && f.jump_host.value.trim()) {
    const jAuth = f.jump_auth_method.value;
    const jSec = f.jump_secret_ref.value.trim() || null;
    jumpHost = {
      host: f.jump_host.value.trim(),
      port: Number(f.jump_port.value) || 22,
      username: f.jump_username.value.trim(),
      auth_method: jAuth,
      private_key_path: f.jump_private_key_path.value.trim() || null,
      passphrase_ref: jAuth === 'private_key' ? jSec : (origJump?.passphrase_ref || null),
      password_ref: jAuth === 'private_key' ? null : jSec,
      host_key_policy: origJump?.host_key_policy ?? f.host_key_policy.value,
      connect_timeout_secs: Number(f.connect_timeout_secs.value) || 20,
    };
  }
  const manualPassRef = f.password_ref_manual.value.trim();
  return {
    host: f.ssh_host.value.trim(),
    port: Number(f.ssh_port.value) || 22,
    username: f.ssh_username.value.trim(),
    auth_method: f.auth_method.value,
    private_key_path: f.private_key_path.value.trim() || null,
    passphrase_ref: phraseRefOverride ?? (f.passphrase_ref.value.trim() || null),
    password_ref: passRefOverride ?? (manualPassRef || f.password_ref.value.trim() || null),
    host_key_policy: f.host_key_policy.value,
    connect_timeout_secs: Number(f.connect_timeout_secs.value) || 20,
    io_timeout_secs: Number(f.io_timeout_secs.value) || 60,
    keepalive_interval_secs: 15,
    jump_host: jumpHost,
  };
}

function buildSourceFromForm(f) {
  // Commit any pending text sitting inside the exclude-subdir input so saving never drops un-submitted input
  const pendingEx = document.getElementById('exclude-subdir-input')?.value?.trim();
  if (pendingEx) addExcludeSubdirsFromInput();
  return {
    mode: f.source_mode.value,
    remote_path: f.remote_path.value.trim(),
    pattern: f.source_mode.value === 'single_file' ? null : (f.pattern.value.trim() || null),
    exclude: f.exclude.value.split(',').map((s) => s.trim()).filter(Boolean),
    exclude_subdirs: f.source_mode.value === 'directory' ? [...editorExcludeSubdirs] : [],
    latest_count: Number(f.latest_count.value) || 1,
    latest_per_subdir: f.source_mode.value === 'directory' ? (Number(f.latest_per_subdir.value) || 0) : 0,
    max_age_days: Number(f.max_age_days.value) || 0,
    max_depth: Number(f.max_depth.value) || 8,
    stability_wait_secs: Number(f.stability_wait_secs.value) || 0,
    min_age_secs: Number(f.min_age_secs.value) || 0,
    verify_remote_checksum: f.verify_remote_checksum.value,
  };
}

function buildPreExecFromForm(f) {
  const enabled = f.pre_exec_enabled.checked;
  const mode = f.pre_exec_mode.value;
  return {
    enabled,
    mode,
    trigger: f.pre_exec_trigger.value,
    script_path: f.pre_exec_script_path.value.trim() || null,
    args: f.pre_exec_args.value.split(',').map((s) => s.trim()).filter(Boolean),
    inline_script: f.pre_exec_inline_script.value || null,
    subdir_base_path: f.pre_exec_subdir_base_path.value.trim() || null,
    script_name: f.pre_exec_script_name.value.trim() || null,
    include_subdirs: f.pre_exec_include_subdirs.value.split(',').map((s) => s.trim()).filter(Boolean),
    exclude_subdirs: f.pre_exec_exclude_subdirs.value.split(',').map((s) => s.trim()).filter(Boolean),
    continue_on_error: f.pre_exec_continue_on_error.checked,
    run_in_script_dir: f.pre_exec_run_in_script_dir.checked,
    timeout_secs: Number(f.pre_exec_timeout_secs.value) || 300,
    wait_after_secs: Number(f.pre_exec_wait_after_secs.value) || 0,
    max_parallel: Math.max(1, Math.min(8, Number(f.pre_exec_max_parallel?.value) || 1)),
  };
}

async function sealInlineSecretsIfNeeded(f) {
  const revision = state.viewRevision;
  const checkEditor = () => {
    if (state.viewRevision !== revision) throw new Error('已离开编辑器，操作已停止');
  };
  const safeId = (f.id.value.trim() || slugifyJobName(f.name.value) || 'ssh').replace(/[^a-zA-Z0-9._-]/g, '-');
  const host = f.ssh_host.value.trim();
  const allowedHosts = host ? [host] : [];
  let passRef = f.password_ref_manual.value.trim() || f.password_ref.value.trim() || null;
  let phraseRef = f.passphrase_ref.value.trim() || null;
  if (f.inline_password.value) {
    const res = await api.saveSecret({
      name: `${safeId}-pass`,
      value: f.inline_password.value,
      prefer_vault: false,
      purpose: 'backup',
      allowed_hosts: allowedHosts,
    });
    checkEditor();
    passRef = res.reference;
    f.password_ref.value = passRef;
    f.password_ref_manual.value = passRef;
    f.inline_password.value = '';
    document.getElementById('pass-bound-hint').textContent = '已安全加密保存';
  }
  if (f.inline_passphrase.value) {
    const res = await api.saveSecret({
      name: `${safeId}-keypass`,
      value: f.inline_passphrase.value,
      prefer_vault: false,
      purpose: 'backup',
      allowed_hosts: allowedHosts,
    });
    checkEditor();
    phraseRef = res.reference;
    f.passphrase_ref.value = phraseRef;
    f.inline_passphrase.value = '';
  }
  return { passRef, phraseRef };
}

export async function testDraftSsh(btn, onSecurityReload) {
  const f = document.getElementById('job-form');
  trySmartParseSshHost(f);
  if (normalizePrivateKeyField(f.private_key_path)) {
    toast('检测到 .pub 公钥，已自动切换为对应私钥文件', 'ok');
    renderDetectedSshKeys();
    updateSshKeyGuideCommands();
  }
  if (!f.ssh_host.value.trim() || !f.ssh_username.value.trim()) {
    focusFieldWithError(!f.ssh_host.value.trim() ? f.ssh_host : f.ssh_username, '请先填写服务器地址和登录账号');
    return;
  }
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  const st = document.getElementById('draft-ssh-status');
  st.textContent = '连接中…';
  try {
    const { passRef, phraseRef } = await sealInlineSecretsIfNeeded(f);
    const r = await api.testSshDraft(buildSshFromForm(f, passRef, phraseRef));
    const curOs = isWindowsOs(f.os?.value) ? 'windows' : 'linux';
    const osMismatch = r.detected_os && r.detected_os !== curOs
      ? ` <button type="button" class="btn btn-soft btn-xs" data-action="job-set-os" data-os="${esc(r.detected_os)}">检测到 ${r.detected_os === 'windows' ? 'Windows' : 'Linux'}，点击切换</button>`
      : '';
    st.innerHTML = `<span class="inline-badge ok">连接成功 · ${r.latency_ms}ms</span> ${esc(maskText(r.remote_cwd))}${osMismatch}`;
    toast(`连接成功（${r.latency_ms}ms）`, 'ok');
    if (onSecurityReload) onSecurityReload();
  } catch (e) {
    const rawMsg = String(e.message || '');
    const curKey = f.private_key_path?.value?.trim() || '';
    const needKeyBind = Boolean(curKey) && /尚未获本机授权|bind-key|私钥主机隔离/.test(rawMsg);
    const needHostTrust = !needKeyBind && /未知主机|未信任|strict|known_hosts|指纹|host key/i.test(rawMsg);
    const actionBtn = needKeyBind
      ? ` <button type="button" class="btn btn-primary btn-xs" data-action="job-bind-and-test-ssh-key" data-path="${esc(curKey)}">一键授权当前私钥并重试</button>`
      : needHostTrust
        ? ` <button type="button" class="btn btn-soft btn-xs" data-action="draft-probe-trust-host">探测并信任主机指纹</button>`
        : '';
    const friendly = needKeyBind
      ? '当前私钥尚未获本机授权，点击右侧按钮直接授权并重新测试'
      : maskText(humanizeError(rawMsg), f);
    st.innerHTML = `<span class="inline-badge err">连接失败</span> ${esc(friendly)}${actionBtn}`;
    toast('连接失败：' + (needKeyBind ? '当前私钥尚未本机授权，可直接点击一键授权' : humanizeError(rawMsg)), 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

export async function probeAndTrustDraftHost(btn, onSecurityReload) {
  const f = document.getElementById('job-form');
  if (!f) return;
  const host = f.ssh_host.value.trim();
  const port = Number(f.ssh_port.value) || 22;
  if (!host) { toast('请先填写服务器地址', 'err'); return; }
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  const st = document.getElementById('draft-ssh-status');
  try {
    const info = await api.probeHostKey(host, port);
    st.innerHTML = `<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:4px">
      <span class="inline-badge warn">请核对指纹 (${esc(info.key_type)})</span>
      <code class="mono" style="font-size:11.5px;overflow-wrap:anywhere">${esc(info.fingerprint_sha256)}</code>
      <button type="button" class="btn btn-primary btn-xs" data-action="draft-confirm-trust-host" data-fp="${esc(info.fingerprint_sha256)}">确认无误并信任</button>
    </div>`;
  } catch (e) {
    if (!e.staleSession) toast('探测指纹失败：' + humanizeError(e.message), 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

export async function confirmTrustDraftHost(fp, btn, onSecurityReload) {
  const f = document.getElementById('job-form');
  if (!f) return;
  const host = f.ssh_host.value.trim();
  const port = Number(f.ssh_port.value) || 22;
  if (!host || !fp) return;
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  try {
    await api.trustHostKey(host, port, fp);
    toast('已信任主机指纹，正在重新测试连接…', 'ok');
    if (onSecurityReload) await onSecurityReload();
    await testDraftSsh(null, onSecurityReload);
  } catch (e) {
    if (!e.staleSession) toast('保存主机指纹失败：' + humanizeError(e.message), 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

export async function previewDraftRemote(btn) {
  const f = document.getElementById('job-form');
  if (!f.ssh_host.value.trim() || !f.ssh_username.value.trim()) {
    focusFieldWithError(!f.ssh_host.value.trim() ? f.ssh_host : f.ssh_username, '请先填写主机地址与账号');
    return;
  }
  if (!f.remote_path.value.trim()) {
    focusFieldWithError(f.remote_path, '请先填写服务器目录或文件路径');
    return;
  }
  if (btn) { btn.disabled = true; btn.classList.add('is-loading'); }
  const hint = document.getElementById('draft-prev-hint');
  const list = document.getElementById('draft-prev-list');
  hint.textContent = '扫描中…';
  try {
    const { passRef, phraseRef } = await sealInlineSecretsIfNeeded(f);
    const os = isWindowsOs(f.os?.value) ? 'windows' : 'linux';
    const r = await api.previewRemoteDraft({
      os,
      ssh: buildSshFromForm(f, passRef, phraseRef),
      source: buildSourceFromForm(f),
      pre_exec: buildPreExecFromForm(f),
    });
    const scripts = r.tenant_scripts || [];
    const parts = [];
    if (scripts.length) parts.push(`发现 ${scripts.length} 个租户 .sh 脚本`);
    parts.push(r.count ? `匹配 ${r.count} 个备份文件` : '暂未匹配到备份文件');
    hint.textContent = parts.join(' · ');

    const htmlChunks = [];
    if (scripts.length) {
      htmlChunks.push('<div class="prev-section-hdr">将按顺序执行的租户脚本</div>');
      htmlChunks.push(
        ...scripts.slice(0, 20).map(
          (sc) => `<div class="draft-prev-item"><span class="mono">${esc(sc.script_path)}</span><span class="inline-badge ok">租户 ${esc(sc.subdir_name)}</span></div>`,
        ),
      );
    }
    if (r.files?.length) {
      if (scripts.length) htmlChunks.push('<div class="prev-section-hdr" style="margin-top:8px">匹配到的远端备份文件</div>');
      htmlChunks.push(
        ...r.files.slice(0, 15).map(
          (it) => `<div class="draft-prev-item"><span class="mono">${esc(it.relative_path || it.remote_path)}</span><span class="num muted">${fmtBytes(it.size)}</span></div>`,
        ),
      );
    }

    if (htmlChunks.length) {
      list.classList.remove('hidden');
      list.innerHTML = htmlChunks.join('');
    } else {
      list.classList.add('hidden');
    }
  } catch (e) {
    hint.textContent = maskText(humanizeError(e.message), f);
    list.classList.add('hidden');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-loading'); }
  }
}

/* Visual Remote Server Directory & Tenant Script Browser */
export async function openRemoteBrowser(targetField = 'remote_path') {
  const f = document.getElementById('job-form');
  trySmartParseSshHost(f);
  if (!f.ssh_host.value.trim() || !f.ssh_username.value.trim()) {
    focusFieldWithError(!f.ssh_host.value.trim() ? f.ssh_host : f.ssh_username, '请先填写主机地址与账号');
    return;
  }
  const initialPath = (f[targetField]?.value || f.remote_path?.value || '').trim() || '/';
  state.remoteBrowser.targetField = targetField;
  state.remoteBrowser.path = initialPath;
  openModal('remote-browser-modal');
  await navigateRemoteBrowser(initialPath);
}

let remoteBrowserSeq = 0;

export async function navigateRemoteBrowser(path) {
  const f = document.getElementById('job-form');
  const listEl = document.getElementById('rb-list');
  const pathInput = document.getElementById('rb-path-input');
  const sumEl = document.getElementById('rb-summary');
  const cleanPath = String(path || '/').trim() || '/';
  const seq = ++remoteBrowserSeq;
  pathInput.value = cleanPath;
  state.remoteBrowser.loading = true;
  listEl.innerHTML = '<div class="modal-loader"><span class="spin-ring lg"></span><span>正在读取目录…</span></div>';
  sumEl.textContent = '扫描中…';

  try {
    const { passRef, phraseRef } = await sealInlineSecretsIfNeeded(f);
    const os = isWindowsOs(f.os?.value) ? 'windows' : 'linux';
    const res = await api.browseRemoteDraft(buildSshFromForm(f, passRef, phraseRef), cleanPath, os);
    if (seq !== remoteBrowserSeq) {
      return;
    }
    state.remoteBrowser.path = res.path || cleanPath;
    state.remoteBrowser.entries = res.entries || [];
    state.remoteBrowser.loading = false;
    pathInput.value = state.remoteBrowser.path;

    const dirs = state.remoteBrowser.entries.filter((e) => e.is_dir);
    const scriptDirs = dirs.filter((d) => d.scripts && d.scripts.length > 0);
    sumEl.textContent = `${dirs.length} 个子目录${scriptDirs.length ? `（其中 ${scriptDirs.length} 个含 .sh 脚本）` : ''}`;

    if (!state.remoteBrowser.entries.length) {
      listEl.innerHTML = '<div class="zero-box">此目录为空</div>';
      return;
    }

    listEl.innerHTML = state.remoteBrowser.entries
      .map((entry) => {
        if (entry.is_dir) {
          const tags = (entry.scripts || [])
            .slice(0, 3)
            .map((s) => `<span class="inline-badge ok mono">${esc(s)}</span>`)
            .join('');
          return `
            <button type="button" class="rb-row" data-action="rb-enter" data-path="${esc(entry.path)}">
              <span class="rb-row-l">
                <span class="rb-ico">${ICONS.folder}</span>
                <span class="rb-name mono">${esc(entry.name)}/</span>
              </span>
              <span class="rb-tags">${tags}<span class="muted">›</span></span>
            </button>`;
        }
        return `
          <div class="rb-row file-row">
            <span class="rb-row-l">
              <span class="rb-ico">${ICONS.cloud}</span>
              <span class="rb-name mono">${esc(entry.name)}</span>
            </span>
            <span class="muted num">${fmtBytes(entry.size)}</span>
          </div>`;
      })
      .join('');
  } catch (e) {
    state.remoteBrowser.loading = false;
    sumEl.textContent = '读取失败';
    listEl.innerHTML = `<div class="err-human" style="margin:12px"><strong>无法读取目录</strong>${esc(maskText(humanizeError(e.message), f))}<div class="err-tech mono">${esc(maskText(e.message, f))}</div></div>`;
  }
}

export function browseRemoteUp() {
  const f = document.getElementById('job-form');
  const os = isWindowsOs(f?.os?.value) ? 'windows' : 'linux';
  const parent = parentClientRemotePath(os, state.remoteBrowser.path || '/');
  navigateRemoteBrowser(parent);
}

export function chooseRemoteBrowserCurrent() {
  const f = document.getElementById('job-form');
  const chosen = (document.getElementById('rb-path-input')?.value || state.remoteBrowser.path || '/').trim();
  const field = state.remoteBrowser.targetField || 'remote_path';
  if (f[field]) {
    f[field].value = chosen;
    f[field].classList.remove('field-error');
  }
  if (field === 'remote_path') {
    maybeAutoSuggestLocalDir(f);
  }
  protectLabels(f);
  updateEditBanner();
  // Smart assist: if the chosen folder has >=2 subdirs containing .sh scripts and user is creating a job, hint/offer multi-tenant!
  const scriptDirs = (state.remoteBrowser.entries || []).filter((e) => e.is_dir && e.scripts?.length > 0);
  if (field === 'remote_path' && scriptDirs.length >= 2 && !state.editingJobOriginal) {
    f.source_mode.value = 'directory';
    if (!Number(f.latest_per_subdir.value)) f.latest_per_subdir.value = 1;
    syncAllCustomSelects(f);
    syncSourceModeUI();
    toast(`已选中 ${chosen}（检测到 ${scriptDirs.length} 个租户脚本子目录，已切为多租户目录模式）`, 'ok');
  } else {
    toast(`已选中目录：${chosen}`, 'ok');
  }
  closeModal('remote-browser-modal');
}

let savingJob = false;

async function submitJobForm(ev, onAfterSave) {
  ev.preventDefault();
  if (savingJob || state.currentView !== 'job-edit') return;
  const revision = state.viewRevision;
  const f = ev.target;
  trySmartParseSshHost(f);
  f.querySelectorAll('.field-error').forEach((el) => el.classList.remove('field-error'));

  for (const [name, msg] of [
    ['ssh_host', '请填写主机地址'],
    ['ssh_username', '请填写登录账号'],
    ['remote_path', '请填写服务器目录或路径'],
    ['local_dir', '请选择本机保存目录'],
    ['name', '请填写任务名称'],
  ]) {
    if (!f[name].value.trim()) {
      focusFieldWithError(f[name], msg);
      return;
    }
  }

  if (!f.id.value.trim()) f.id.value = slugifyJobName(f.name.value);
  const jobId = f.id.value.trim();
  if (!/^[a-zA-Z0-9_-]+$/.test(jobId)) {
    focusFieldWithError(f.id, '任务编号仅支持英文字母、数字、- 和 _');
    return;
  }
  if (!state.editingJobOriginal && state.jobs.some((x) => x.config.id === jobId)) {
    focusFieldWithError(f.id, `任务编号「${jobId}」已存在，请展开高级选项修改编号以避免覆盖原任务`);
    return;
  }

  const schedule = buildScheduleFromForm(f);
  if (!schedule.cron && !schedule.every) {
    focusFieldWithError(f.sched_mode.value === 'custom_cron' ? f.raw_cron : null, '请设置自动抓取时间或 Cron 表达式');
    return;
  }

  if (f.retention_enabled.checked && (Number(f.keep_days.value) || 0) === 0 && (Number(f.max_total_size_mb.value) || 0) === 0) {
    focusFieldWithError(f.keep_days, '开启自动清理时，保留天数与总容量上限不能同时为 0');
    return;
  }

  if (f.pre_exec_enabled.checked) {
    const mode = f.pre_exec_mode.value;
    if (mode === 'script_path' && !f.pre_exec_script_path.value.trim()) {
      focusFieldWithError(f.pre_exec_script_path, '开启远程执行后，请填写服务器脚本绝对路径');
      return;
    }
    if (mode === 'inline_script' && !f.pre_exec_inline_script.value.trim()) {
      focusFieldWithError(f.pre_exec_inline_script, '请填写动态 Shell 脚本内容');
      return;
    }
    if (mode === 'per_subdir_script' && !f.pre_exec_subdir_base_path.value.trim() && !f.remote_path.value.trim()) {
      focusFieldWithError(f.pre_exec_subdir_base_path, '请填写多租户脚本根目录');
      return;
    }
  }

  const saveBtns = document.querySelectorAll('#tb-job-edit-actions [data-action="submit-job-btn"], #view-job-edit [data-action="submit-job-btn"], #job-form button[type="submit"]');
  savingJob = true;
  saveBtns.forEach((b) => { b.disabled = true; b.classList.add('is-loading'); b.dataset.origTxt = b.textContent; b.textContent = '保存中'; });

  try {
    if (f.encrypt_local?.checked && !f.encryption_key_ref?.value?.trim()) {
      focusFieldWithError(f.encryption_key_ref, '开启本地加密时，请填写已绑定的恢复密钥引用（如 keyring:prod-backup-key）');
      return;
    }

    const { passRef, phraseRef } = await sealInlineSecretsIfNeeded(f);
    if (revision !== state.viewRevision) return;
    const orig = state.editingJobOriginal;
    const encryptLocal = f.encrypt_local
      ? Boolean(f.encrypt_local.checked)
      : Boolean(orig?.destination?.encrypt_local);
    const encryptionKeyRef = f.encryption_key_ref
      ? (f.encryption_key_ref.value.trim() || null)
      : (orig?.destination?.encryption_key_ref ?? null);
    const payload = {
      id: jobId,
      name: f.name.value.trim(),
      os: isWindowsOs(f.os?.value) ? 'windows' : 'linux',
      enabled: orig ? orig.enabled : true,
      description: f.description.value.trim() || null,
      expected_config_hash: state.editingJobConfigHash || undefined,
      schedule,
      ssh: buildSshFromForm(f, passRef, phraseRef),
      source: buildSourceFromForm(f),
      pre_exec: buildPreExecFromForm(f),
      destination: {
        local_dir: f.local_dir.value.trim(),
        organize_by_date: f.organize_by_date.checked,
        preserve_remote_mtime: orig?.destination?.preserve_remote_mtime ?? true,
        write_local_sha256: f.resume_and_sha.checked,
        bandwidth_limit_kbps: Number(f.bandwidth_limit_kbps.value) || 0,
        resume_partial: f.resume_and_sha.checked,
        encrypt_local: encryptLocal,
        encryption_key_ref: encryptionKeyRef,
        require_mount_identity: orig?.destination?.require_mount_identity ?? false,
      },
      retry: {
        max_retries: Number(f.max_retries.value) || 0,
        initial_backoff_secs: orig?.retry?.initial_backoff_secs ?? 10,
        max_backoff_secs: orig?.retry?.max_backoff_secs ?? 300,
      },
      retention: {
        enabled: f.retention_enabled.checked,
        keep_days: Number(f.keep_days.value) || 0,
        min_keep_count: Number(f.min_keep_count.value) || 0,
        max_total_size_mb: Number(f.max_total_size_mb.value) || 0,
        keep_daily: Number(f.keep_daily.value) || 0,
        keep_weekly: Number(f.keep_weekly.value) || 0,
        keep_monthly: Number(f.keep_monthly.value) || 0,
        cleanup_on_failure: !f.only_clean_on_success.checked,
        remove_empty_dirs: orig?.retention?.remove_empty_dirs ?? true,
      },
    };
    await api.saveJob(payload);
    if (revision !== state.viewRevision) return;
    toast(`已保存「${payload.name}」`, 'ok');
    if (onAfterSave) await onAfterSave(payload.id);
  } catch (e) {
    if (revision === state.viewRevision) toast('保存失败：' + humanizeError(e.message), 'err');
  } finally {
    savingJob = false;
    saveBtns.forEach((b) => { b.disabled = false; b.classList.remove('is-loading'); if (b.dataset.origTxt) b.textContent = b.dataset.origTxt; });
  }
}
