import { t, te, tf, tn, t as tr } from '../i18n.js';
// Settings (SPEC M14): live settings grouped, applied at once; a value set by
// an environment variable or service parameter is shown read-only.
import { api } from '../api.js';
import { ask, say } from '../dialog.js';
import { el, clear, server, fmtDate } from '../util.js';
import { bytes } from './uplinks.js';
import { sshKeysCard } from './ssh-keys.js';

export async function renderSettings(root) {
  clear(root);
  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Settings'))));
  const holder = el('div', {}, el('div', { class: 'spinner' }, t('Loading…')));
  root.append(holder);
  let data;
  try {
    data = await api.get('/api/settings');
  } catch (e) {
    clear(holder).append(el('div', { class: 'card', style: 'padding:16px' }, e.message));
    return;
  }
  draw(holder, data);
}

function draw(holder, data) {
  clear(holder);
  const inputs = {};
  const groups = [...new Set(data.settings.map((s) => s.group))];
  for (const g of groups) {
    const rows = data.settings.filter((s) => s.group === g).map((s) => {
      const fromEnv = s.source === 'env';
      const input = s.kind === 'choice'
        ? el('select', { disabled: fromEnv }, ...s.choices.filter((c) => !(server.readOnly && s.key === 'ids.mode' && c === 'auto' && s.value !== c)) // it writes to routers (SPEC M16.6)
          .map((c) => el('option', { value: c, selected: c === s.value }, t(c))))
        : s.kind === 'text'
          ? el('input', { type: 'text', value: s.value, disabled: fromEnv, style: 'max-width:260px' })
          : el('input', { type: 'number', min: s.min, max: s.max, value: s.value, disabled: fromEnv, style: 'max-width:160px' });
      if (!fromEnv) inputs[s.key] = { input, value: s.value };
      const badge = fromEnv
        ? el('span', { class: 'pill ro', title: t('Change the variable or the service parameter, then restart') }, `${t('from')} ${s.env}`)
        : s.source === 'db' ? el('span', { class: 'pill tag' }, t('changed')) : el('span', { class: 'pill' }, t('default'));
      const reset = s.source === 'db'
        ? el('button', { class: 'btn ghost sm', title: `${t('Default:')} ${s.default}`, onclick: () => resetOne(holder, s.key) }, t('Reset')) : null;
      return el('div', { class: 'setting-row' },
        el('div', {}, el('div', { style: 'font-weight:600' }, t(s.label), ' ', badge),
          el('div', { class: 'muted', style: 'font-size:12px;margin-top:2px' }, t(s.help),
            s.source !== 'default' ? ` ${t('Default:')} ${s.default}${s.unit ? ` ${t(s.unit)}` : ''}.` : ''),
          s.key === 'updates.mayak' ? updateStatus() : null),
        el('div', { class: 'setting-value' }, input, s.unit ? el('span', { class: 'muted' }, t(s.unit)) : null, reset));
    });
    holder.append(el('h2', { class: 'section' }, t(g)), el('div', { class: 'card', style: 'padding:6px 16px' }, ...rows));
  }
  const err = el('div', { class: 'err' });
  const ok = el('span', { class: 'muted' });
  holder.append(el('div', { class: 'btn-row', style: 'margin-top:14px;align-items:center' },
    el('button', { class: 'btn', onclick: save }, t('Save changes')), ok), err);

  holder.append(el('h2', { class: 'section' }, t('SSH keys for the routers')), sshKeysCard());

  holder.append(el('h2', { class: 'section' }, t('Set at start')),
    el('p', { class: 'muted' }, t('Installer or service parameters and environment variables; changing them needs a restart.')),
    el('div', { class: 'card' }, el('table', {}, el('tbody', {}, ...data.fixed.map((f) => el('tr', {},
      el('td', { style: 'width:220px' }, t(f.label)),
      el('td', { class: 'mono' }, te(f.value)),
      el('td', { class: 'muted mono' }, f.env || '')))))));

  // what Mayak keeps on the disk (audit D21)
  if (data.storage?.length) {
    holder.append(el('h2', { class: 'section' }, t('Disk space')),
      el('div', { class: 'card' }, el('table', {}, el('tbody', {},
        ...data.storage.filter((x) => x.files).map((x) => el('tr', {}, el('td', {}, t(x.label)), el('td', { class: 'mono' }, bytes(x.bytes)),
          el('td', { class: 'muted' }, tn(x.files, 'file', 'files')))),
        el('tr', {}, el('td', { style: 'font-weight:600' }, t('In all')), el('td', { class: 'mono' }, bytes(data.storage.reduce((n, x) => n + x.bytes, 0))), el('td'))))),
      el('p', { class: 'muted', style: 'font-size:12px' }, t('Mayak keeps the three newest copies made before an upgrade and the last five full log files. Copies you made yourself (mayak backup) are not counted and never deleted.')));
  }

  async function save() {
    err.textContent = ''; ok.textContent = '';
    const values = {};
    for (const [key, { input, value }] of Object.entries(inputs)) if (input.value !== value) values[key] = input.value;
    if (!Object.keys(values).length) { ok.textContent = t('Nothing changed.'); return; }
    // a value that changes routers by itself (auto blocking) is confirmed first
    const asks = data.settings.filter((s) => values[s.key] !== undefined && s.confirm && s.confirm[values[s.key]]).map((s) => s.confirm[values[s.key]]);
    if (asks.length && !(await ask(asks.map((x) => t(x)).join('\n\n'), { yes: t('Save'), danger: true }))) return;
    try {
      const next = await api.put('/api/settings', asks.length ? { values, confirm: true } : { values });
      draw(holder, next);
      holder.querySelector('.btn-row .muted').textContent = t('Saved — applied at once.');
    } catch (e) { err.textContent = e.message; }
  }
}

// the state of the check for new versions of Mayak (SPEC M0.8), and Check now
function updateStatus() {
  const line = el('div', { class: 'update-status', style: 'font-size:12px;margin-top:6px' });
  const show = (st) => {
    const when = (t) => (t ? fmtDate(t) : tr('never'));
    const parts = [tf('Running {v}.', { v: st.current })];
    if (st.latest) {
      parts.push(st.newer ? tf('Newer: {v}.', { v: st.latest.version }) : tf('Latest: {v} — up to date.', { v: st.latest.version }));
    }
    parts.push(tf('Last checked: {t}.', { t: when(st.checked) }));
    clear(line).append(el('span', {}, parts.join(' ')), ' ');
    if (st.newer && st.latest && st.latest.url) line.append(el('a', { href: st.latest.url, target: '_blank', rel: 'noopener noreferrer' }, t('Release notes')), ' ');
    if (st.error) line.append(el('span', { class: 'err' }, tf('Last try failed: {err}', { err: st.error })), ' ');
    if (st.enabled) line.append(el('button', { class: 'btn ghost sm', onclick: check }, t('Check now')));
  };
  async function check() {
    try { show(await api.post('/api/mayak/update/check')); } catch (e) { say(e.message); }
  }
  api.get('/api/mayak/update').then(show).catch(() => {});
  return line;
}

async function resetOne(holder, key) {
  try { draw(holder, await api.del(`/api/settings/${encodeURIComponent(key)}`)); } catch (e) { say(e.message); }
}
