import { api } from '../api.js';
import { state } from '../store.js';
import { esc, fmtBytes, humanizeError, humanSchedule, pad2, TEMPLATES } from '../formatters.js';
import { syncAllCustomSelects } from '../ui/dropdown.js';
import { toast } from '../ui/modal.js';

/**
 * Full-Page Task Settings Editor Controller.
 */
export function initEditorControls(onAfterSave) {
  initHourOptions();
  const f = document.getElementById('job-form');
  if (!f) return;

  f.name.addEventListener('input', () => onJobNameInput(f.name.value));
  f.id.addEventListener('input', () => { state.jobIdTouched = true; });
  f.local_dir.addEventListener('input', () => { state.localDirTouched = true; });
  f.sched_mode.addEventListener('change', syncScheduleUI);
  f.sched_hour.addEventListener('change', updateEditBanner);
  f.sched_min.addEventListener('change', updateEditBanner);
  f.sched_weekday.addEventListener('change', updateEditBanner);
  f.sched_interval.addEventListener('change', updateEditBanner);
  f.raw_cron.addEventListener('input', updateEditBanner);
  f.auth_method.addEventListener('change', syncAuthVisibility);
  f.use_jump_host.addEventListener('change', () => toggleJumpFields(f.use_jump_host.checked));
  f.source_mode.addEventListener('change', syncSourceModeUI);
  f.pre_exec_enabled.addEventListener('change', syncPreExecUI);
  f.pre_exec_mode.addEventListener('change', syncPreExecUI);
  f.retention_enabled.addEventListener('change', () => { syncRetentionUI(); updateEditBanner(); });
  f.keep_days.addEventListener('input', updateEditBanner);

  f.addEventListener('submit', (ev) => submitJobForm(ev, onAfterSave));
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
  const ascii = String(name || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 28);
  const base = ascii.length >= 3 ? ascii : 'backup';
  let cand = ascii.length >= 3 ? base : `${base}-${state.jobs.length + 1}`;
  let i = state.jobs.length + 1;
  while (state.jobs.some((x) => x.config.id === cand)) {
    i += 1;
    cand = `${base}-${i}`;
  }
  return cand;
}

function onJobNameInput(val) {
  if (state.editingJobOriginal) return;
  const f = document.getElementById('job-form');
  const slug = slugifyJobName(val);
  if (!state.jobIdTouched) f.id.value = slug;
  if (!state.localDirTouched) f.local_dir.value = `~/Backups/${f.id.value || slug}`;
}

export function syncScheduleUI() {
  const f = document.getElementById('job-form');
  const m = f.sched_mode.value;
  document.getElementById('sched-time-wrap').classList.toggle('hidden', m !== 'daily' && m !== 'weekly');
  document.getElementById('sched-weekday-wrap').classList.toggle('hidden', m !== 'weekly');
  document.getElementById('sched-interval-wrap').classList.toggle('hidden', m !== 'interval');
  document.getElementById('sched-cron-wrap').classList.toggle('hidden', m !== 'custom_cron');
  updateEditBanner();
}

export function buildScheduleFromForm(f) {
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
  const s = buildScheduleFromForm(f);
  const keep = f.retention_enabled.checked ? `保留最近 ${Number(f.keep_days.value) || 0} 天` : '永久保留';
  document.getElementById('edit-banner-text').textContent = `当前计划：${humanSchedule(s)}自动抓取 · ${keep}${s.cron ? `（Cron: ${s.cron}）` : ''}`;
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

function syncSourceModeUI() {
  const f = document.getElementById('job-form');
  const m = f.source_mode.value;
  document.getElementById('remote-path-label').innerHTML = m === 'single_file' ? '服务器上的完整文件路径 <i>*</i>' : '服务器上的文件夹路径 <i>*</i>';
  f.remote_path.placeholder = m === 'single_file' ? '/var/backups/database.sql.gz' : '/var/backups/mysql';
  document.getElementById('pattern-field-wrap').classList.toggle('hidden', m === 'single_file');
  document.getElementById('latest-count-wrap').classList.toggle('hidden', m !== 'latest');
  document.getElementById('latest-per-subdir-wrap').classList.toggle('hidden', m !== 'directory');
}

function syncPreExecUI() {
  const f = document.getElementById('job-form');
  const on = f.pre_exec_enabled.checked;
  const mode = f.pre_exec_mode.value;
  document.getElementById('pre-exec-fields').classList.toggle('hidden', !on);
  document.getElementById('pre-exec-path-wrap').classList.toggle('hidden', mode !== 'script_path');
  document.getElementById('pre-exec-inline-wrap').classList.toggle('hidden', mode !== 'inline_script');
}

function syncRetentionUI() {
  const on = document.getElementById('job-form').retention_enabled.checked;
  const box = document.getElementById('retention-main-fields');
  box.style.opacity = on ? '1' : '0.42';
  box.style.pointerEvents = on ? 'auto' : 'none';
}

export function setRetentionDays(days) {
  const f = document.getElementById('job-form');
  f.retention_enabled.checked = true;
  f.keep_days.value = Number(days);
  syncRetentionUI();
  updateEditBanner();
}

function toggleJumpFields(show) {
  document.getElementById('jump-fields').classList.toggle('hidden', !show);
}

function syncAuthVisibility() {
  const m = document.getElementById('job-form').auth_method.value;
  document.getElementById('ssh-key-row').classList.toggle('hidden', m === 'password');
  document.getElementById('ssh-pass-row').classList.toggle('hidden', m === 'private_key');
}

export async function loadLocalSshKeys() {
  try {
    const r = await api.listLocalSshKeys();
    state.localSshKeys = r.keys || [];
    renderDetectedSshKeys();
  } catch {}
}

export function renderDetectedSshKeys() {
  const row = document.getElementById('detected-keys-row');
  if (!row) return;
  if (!state.localSshKeys.length) {
    row.innerHTML = '<span class="muted">点右侧「选择文件…」浏览本机私钥，或直接填写路径</span>';
    return;
  }
  const cur = document.getElementById('job-form')?.private_key_path?.value?.trim() || '';
  row.innerHTML =
    '<span class="muted">本机检测到私钥：</span>' +
    state.localSshKeys
      .map(
        (k) =>
          `<button type="button" class="key-chip ${cur === k.display_path || cur === k.path ? 'active' : ''}" data-action="select-ssh-key" data-path="${esc(k.display_path)}">${esc(k.name)}</button>`,
      )
      .join('');
}

export function selectDetectedKey(path) {
  document.getElementById('job-form').private_key_path.value = path;
  renderDetectedSshKeys();
}

export async function pickPathInto(fieldName, kind, prompt) {
  try {
    const r = await api.pickLocalPath(kind, prompt);
    if (!r.cancelled && r.path) {
      document.getElementById('job-form')[fieldName].value = r.path;
      if (fieldName === 'local_dir') state.localDirTouched = true;
      if (fieldName === 'private_key_path') renderDetectedSshKeys();
    }
  } catch {
    toast('无法打开系统选择器，可直接粘贴路径', 'err');
  }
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
  f.querySelectorAll('.field-error').forEach((el) => el.classList.remove('field-error'));
  f.querySelectorAll('details.adv-sub').forEach((d) => { d.open = false; });
  f.querySelectorAll('details.set-card').forEach((d) => { d.open = d.id !== 'pre-exec-card'; });
  document.getElementById('draft-prev-list').classList.add('hidden');
  document.getElementById('draft-prev-list').innerHTML = '';
  document.getElementById('draft-prev-hint').textContent = '保存前可以先连上服务器，预览路径下能找到哪些文件';
  document.getElementById('draft-ssh-status').textContent = '填好账号信息后，可先测试是否能正常连上服务器';
  toggleJumpFields(false);
  loadLocalSshKeys();

  if (jobId) {
    const found = state.jobs.find((x) => x.config.id === jobId);
    if (found) {
      const j = found.config;
      state.editingJobOriginal = j;
      state.jobIdTouched = true;
      state.localDirTouched = true;
      f.id.value = j.id;
      f.id.readOnly = true;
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
      document.getElementById('pass-bound-hint').textContent = j.ssh.password_ref ? '已绑定加密密码，留空保持不变' : '保存时自动加密，不会明文存放';
      f.inline_passphrase.placeholder = j.ssh.passphrase_ref ? '已安全加密保存（不修改请留空）' : '可选：直接填密码，自动加密保存';
      f.host_key_policy.value = j.ssh.host_key_policy || 'tofu';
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
        f.jump_secret_ref.value = j.ssh.jump_host.passphrase_ref || j.ssh.jump_host.password_ref || '';
      }

      f.source_mode.value = j.source.mode;
      f.remote_path.value = j.source.remote_path;
      f.pattern.value = j.source.pattern || '';
      f.local_dir.value = j.destination.local_dir;
      f.latest_count.value = j.source.latest_count || 1;
      f.latest_per_subdir.value = j.source.latest_per_subdir || 0;
      f.max_age_days.value = j.source.max_age_days || 0;
      f.max_depth.value = j.source.max_depth || 8;
      f.bandwidth_limit_kbps.value = j.destination.bandwidth_limit_kbps || 0;
      f.exclude.value = (j.source.exclude || []).join(', ');
      f.stability_wait_secs.value = j.source.stability_wait_secs ?? 3;
      f.min_age_secs.value = j.source.min_age_secs ?? 5;
      f.verify_remote_checksum.value = j.source.verify_remote_checksum || 'auto';
      f.organize_by_date.checked = !!j.destination.organize_by_date;
      f.resume_and_sha.checked = !!(j.destination.resume_partial && j.destination.write_local_sha256);

      const pe = j.pre_exec || {};
      f.pre_exec_enabled.checked = !!pe.enabled;
      f.pre_exec_mode.value = pe.mode || 'script_path';
      f.pre_exec_trigger.value = pe.trigger || 'manual_only';
      f.pre_exec_script_path.value = pe.script_path || '';
      f.pre_exec_args.value = (pe.args || []).join(', ');
      f.pre_exec_inline_script.value = pe.inline_script || '';
      f.pre_exec_timeout_secs.value = pe.timeout_secs ?? 300;
      f.pre_exec_wait_after_secs.value = pe.wait_after_secs ?? 2;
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
    f.auth_method.value = 'password';
    f.sched_mode.value = 'daily';
    f.sched_hour.value = '3';
    f.sched_min.value = '30';
    f.inline_password.placeholder = '输入服务器登录密码';
    document.getElementById('pass-bound-hint').textContent = '保存时自动加密，不会明文存放';
    f.inline_passphrase.placeholder = '可选：直接填密码，自动加密保存';

    const tpl = TEMPLATES.find((t) => t.key === templateKey);
    if (tpl) {
      f.name.value = tpl.name;
      onJobNameInput(tpl.name);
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
      f.keep_days.value = tpl.keep_days;
      f.min_keep_count.value = tpl.min_keep_count;
      toast(`已套用「${tpl.name}」模板`, 'ok');
    }
  }

  syncAllCustomSelects(f);
  syncAuthVisibility();
  syncScheduleUI();
  syncSourceModeUI();
  syncPreExecUI();
  syncRetentionUI();
  renderDetectedSshKeys();
}

function buildSshFromForm(f, passRefOverride, phraseRefOverride) {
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
      passphrase_ref: jAuth !== 'password' ? jSec : null,
      password_ref: jAuth === 'password' ? jSec : null,
      host_key_policy: f.host_key_policy.value,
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
  return {
    mode: f.source_mode.value,
    remote_path: f.remote_path.value.trim(),
    pattern: f.source_mode.value === 'single_file' ? null : (f.pattern.value.trim() || null),
    exclude: f.exclude.value.split(',').map((s) => s.trim()).filter(Boolean),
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
    timeout_secs: Number(f.pre_exec_timeout_secs.value) || 300,
    wait_after_secs: Number(f.pre_exec_wait_after_secs.value) || 0,
  };
}

async function sealInlineSecretsIfNeeded(f) {
  const safeId = (f.id.value.trim() || slugifyJobName(f.name.value) || 'ssh').replace(/[^a-zA-Z0-9._-]/g, '-');
  let passRef = f.password_ref_manual.value.trim() || f.password_ref.value.trim() || null;
  let phraseRef = f.passphrase_ref.value.trim() || null;
  if (f.inline_password.value) {
    const res = await api.saveSecret({ name: `${safeId}-pass`, value: f.inline_password.value, prefer_vault: false });
    passRef = res.reference;
    f.password_ref.value = passRef;
    f.password_ref_manual.value = passRef;
    f.inline_password.value = '';
    document.getElementById('pass-bound-hint').textContent = '已安全加密保存';
  }
  if (f.inline_passphrase.value) {
    const res = await api.saveSecret({ name: `${safeId}-keypass`, value: f.inline_passphrase.value, prefer_vault: false });
    phraseRef = res.reference;
    f.passphrase_ref.value = phraseRef;
    f.inline_passphrase.value = '';
  }
  return { passRef, phraseRef };
}

export async function testDraftSsh(btn, onSecurityReload) {
  const f = document.getElementById('job-form');
  if (!f.ssh_host.value.trim() || !f.ssh_username.value.trim()) {
    toast('请先填写服务器地址和登录账号', 'err');
    f.ssh_host.focus();
    return;
  }
  if (btn) btn.disabled = true;
  const st = document.getElementById('draft-ssh-status');
  st.textContent = '正在尝试连接服务器…';
  try {
    const { passRef, phraseRef } = await sealInlineSecretsIfNeeded(f);
    const r = await api.testSshDraft(buildSshFromForm(f, passRef, phraseRef));
    st.innerHTML = `<span class="inline-badge ok">连接成功 · ${r.latency_ms}ms</span> 已连上服务器，目录 ${esc(r.remote_cwd)}`;
    toast(`服务器连接成功（${r.latency_ms}ms）`, 'ok');
    if (onSecurityReload) onSecurityReload();
  } catch (e) {
    st.innerHTML = `<span class="inline-badge err">连接失败</span> ${esc(humanizeError(e.message))}`;
    toast('未能连上服务器', 'err');
  } finally {
    if (btn) btn.disabled = false;
  }
}

export async function previewDraftRemote(btn) {
  const f = document.getElementById('job-form');
  if (!f.ssh_host.value.trim() || !f.ssh_username.value.trim()) {
    toast('请先填好服务器地址和登录账号', 'err');
    return;
  }
  if (!f.remote_path.value.trim()) {
    f.remote_path.focus();
    toast('请先填写服务器目录或文件路径', 'err');
    return;
  }
  if (btn) btn.disabled = true;
  const hint = document.getElementById('draft-prev-hint');
  const list = document.getElementById('draft-prev-list');
  hint.textContent = '正在连上服务器扫描文件…';
  try {
    const { passRef, phraseRef } = await sealInlineSecretsIfNeeded(f);
    const r = await api.previewRemoteDraft({
      ssh: buildSshFromForm(f, passRef, phraseRef),
      source: buildSourceFromForm(f),
    });
    hint.textContent = r.count ? `成功找到 ${r.count} 个匹配文件：` : '连上服务器了，但当前规则暂未找到文件';
    if (r.files?.length) {
      list.classList.remove('hidden');
      list.innerHTML = r.files
        .slice(0, 12)
        .map((it) => `<div class="draft-prev-item"><span class="mono">${esc(it.remote_path)}</span><span class="num muted">${fmtBytes(it.size)}</span></div>`)
        .join('');
    } else {
      list.classList.add('hidden');
    }
  } catch (e) {
    hint.textContent = humanizeError(e.message);
    list.classList.add('hidden');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function submitJobForm(ev, onAfterSave) {
  ev.preventDefault();
  const f = ev.target;
  f.querySelectorAll('.field-error').forEach((el) => el.classList.remove('field-error'));
  if (!f.name.value.trim()) {
    f.name.classList.add('field-error');
    f.name.focus();
    toast('请填写任务名称', 'err');
    return;
  }
  if (!f.id.value.trim()) f.id.value = slugifyJobName(f.name.value);
  if (!f.local_dir.value.trim()) f.local_dir.value = `~/Backups/${f.id.value}`;
  const schedule = buildScheduleFromForm(f);
  if (!schedule.cron && !schedule.every) {
    toast('请设置自动抓取时间', 'err');
    return;
  }

  for (const [name, msg] of [
    ['ssh_host', '请填写服务器 IP 或域名'],
    ['ssh_username', '请填写登录账号'],
    ['remote_path', '请填写服务器上的目录或路径'],
    ['local_dir', '请选择本机保存文件夹'],
  ]) {
    if (!f[name].value.trim()) {
      f[name].classList.add('field-error');
      f[name].focus();
      toast(msg, 'err');
      return;
    }
  }

  if (f.pre_exec_enabled.checked) {
    if (f.pre_exec_mode.value === 'script_path' && !f.pre_exec_script_path.value.trim()) {
      document.getElementById('pre-exec-card').open = true;
      f.pre_exec_script_path.classList.add('field-error');
      f.pre_exec_script_path.focus();
      toast('开启远程执行后，请填写服务器脚本绝对路径', 'err');
      return;
    }
    if (f.pre_exec_mode.value === 'inline_script' && !f.pre_exec_inline_script.value.trim()) {
      document.getElementById('pre-exec-card').open = true;
      f.pre_exec_inline_script.classList.add('field-error');
      f.pre_exec_inline_script.focus();
      toast('请填写动态 Shell 脚本内容', 'err');
      return;
    }
  }

  try {
    const { passRef, phraseRef } = await sealInlineSecretsIfNeeded(f);
    const orig = state.editingJobOriginal;
    const payload = {
      id: f.id.value.trim(),
      name: f.name.value.trim(),
      enabled: orig ? orig.enabled : true,
      description: f.description.value.trim() || null,
      schedule,
      ssh: buildSshFromForm(f, passRef, phraseRef),
      source: buildSourceFromForm(f),
      pre_exec: buildPreExecFromForm(f),
      destination: {
        local_dir: f.local_dir.value.trim(),
        organize_by_date: f.organize_by_date.checked,
        preserve_remote_mtime: true,
        write_local_sha256: f.resume_and_sha.checked,
        bandwidth_limit_kbps: Number(f.bandwidth_limit_kbps.value) || 0,
        resume_partial: f.resume_and_sha.checked,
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
        remove_empty_dirs: true,
      },
    };
    await api.saveJob(payload);
    toast(`已保存「${payload.name}」`, 'ok');
    if (onAfterSave) await onAfterSave(payload.id);
  } catch (e) {
    toast('保存失败：' + humanizeError(e.message), 'err');
  }
}
