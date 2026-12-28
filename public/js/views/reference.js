import { t, tf } from '../i18n.js';
// The reference configuration (SPEC M7.12, queue 67): rules "this command
// must be there" / "must not be there", and the routers whose newest backup
// differs. Told, never corrected. Admins only: it is the text of configurations.
import { api } from '../api.js';
import { el, clear, ROLE_LABELS } from '../util.js';
import { ask } from '../dialog.js';
import { ackButton } from './acks.js';
import { fleetHardening } from './hardening.js';

// the ready-made rules (internal/backup Presets), named here
const PRESETS = {
  'telnet-off': t('Telnet is switched off'), 'ftp-off': t('FTP is switched off'), 'http-off': t('The web page without encryption (HTTP) is switched off'),
  'api-off': t('The API without encryption is switched off'), 'ntp-on': t('The clock is set over NTP'), 'bandwidth-test-off': t('The bandwidth test server is switched off'),
  'mac-telnet-limited': t('MAC Telnet only from chosen interfaces'), 'ssh-strong-crypto': t('SSH takes strong encryption only'),
  'upnp-off': t('UPnP is switched off'), 'socks-off': t('The SOCKS proxy is switched off'), 'proxy-off': t('The web proxy is switched off'),
};

const mustText = (must) => (must ? t('must be there') : t('must not be there'));

// the routers that differ, each with what stands there and should not
const deviationList = (list, actions) => el('div', { style: 'padding:6px 0 0 14px' }, ...list.map((d) => el('div', { style: 'margin-bottom:8px;font-size:13px' },
  el('div', { style: 'display:flex;flex-wrap:wrap;gap:4px 10px;align-items:center' }, el('a', { href: `#/devices/${d.deviceId}` }, d.name),
    el('span', { class: 'muted' }, `${d.site || '–'} · ${d.total ? tf('commands: {n}', { n: d.total }) : t('no such command')} · ${tf('backup of {t}', { t: new Date(d.checkedAt).toLocaleString() })}`),
    actions ? actions(d) : null),
  ...d.hits.map((h) => el('div', { class: 'mono', style: 'font-size:12px;word-break:break-word' }, el('span', { class: 'muted' }, `${h.section} `), h.text)),
  d.total > d.hits.length ? el('div', { class: 'muted', style: 'font-size:12px' }, tf('…and {n} more', { n: d.total - d.hits.length })) : null)));

const noBackup = (list) => (list.length ? el('p', { style: 'font-size:13px' }, el('span', { class: 'muted' }, `${t('No complete backup to compare')}: `),
  ...list.flatMap((d, i) => [i ? ', ' : '', el('a', { href: `#/devices/${d.deviceId}` }, d.name)])) : null);

export async function renderReference(root) {
  const again = () => renderReference(root);
  clear(root).append(el('div', { class: 'spinner' }, t('Loading…')));
  const [v, sites] = await Promise.all([api.get('/api/config-rules'), api.get('/api/sites')]);
  const scope = (r) => [r.siteId ? (sites.find((s) => s.id === r.siteId) || {}).name || '?' : null, r.role ? ROLE_LABELS[r.role] : null].filter(Boolean).join(' · ') || t('every device');
  const result = (r) => {
    if (!r.enabled) return el('span', { class: 'badge disabled' }, el('span', { class: 'dot' }), t('Not checked'));
    if (!r.checked) return el('span', { class: 'badge unknown' }, el('span', { class: 'dot' }), t('nothing to compare'));
    const open = r.deviations.filter((d) => !d.acked).length;
    const known = r.deviations.length - open;
    return el('span', {}, el('span', { class: `badge ${open ? 'offline' : 'online'}` }, el('span', { class: 'dot' }), open ? tf('{n} of {m} differ', { n: open, m: r.checked }) : tf('{m} as they should be', { m: r.checked - known })),
      known ? el('span', { class: 'muted', style: 'font-size:12px;margin-left:8px' }, tf('acknowledged: {n}', { n: known })) : null);
  };
  clear(root).append(
    el('div', { class: 'page-head' }, el('h1', {}, t('Reference settings')),
      v.mayEdit ? el('div', { class: 'btn-row' }, el('button', { class: 'btn ghost', onclick: () => choose(v, sites, again) }, t('Ready-made rules')), el('button', { class: 'btn', onclick: () => edit(null, sites, again) }, t('+ Rule'))) : null),
    el('p', { class: 'muted', style: 'font-size:13px' }, t('What every router should have in its configuration, and what none should. Compared with the newest complete backup of each; the routers are not asked and nothing is corrected.')),
    v.rules.length ? '' : el('div', { class: 'card muted', style: 'padding:16px' }, t('No rules yet. For example: Telnet is switched off on every router — /ip service set telnet disabled=yes, must be there.')),
    ...v.rules.map((r) => el('div', { class: 'card', style: `padding:12px 16px;margin-bottom:12px${r.enabled ? '' : ';opacity:.6'}` },
      el('div', { style: 'display:flex;flex-wrap:wrap;gap:6px 12px;align-items:center' }, el('b', {}, r.name), result(r),
        el('span', { class: 'muted', style: 'font-size:12px' }, scope(r)),
        v.mayEdit ? el('button', { class: 'btn ghost sm', style: 'margin-left:auto', onclick: () => edit(r, sites, again) }, t('Edit')) : null),
      el('div', { style: 'font-size:13px;margin-top:4px' }, el('span', { class: 'mono', style: 'word-break:break-word' }, r.pattern), el('span', { class: 'muted' }, ` — ${mustText(r.must)}`)),
      r.deviations.some((d) => !d.acked) ? el('details', { style: 'margin-top:6px', open: r.deviations.length <= 5 }, el('summary', { style: 'cursor:pointer;font-size:13px' }, t('Which differ')),
        deviationList(r.deviations.filter((d) => !d.acked), (d) => ackButton({ kind: 'config-rule', deviceIds: [d.deviceId], ref: r.name, what: `${d.name}: ${r.name}` }, again))) : null)),
    noBackup(v.noBackup) || '', await fleetHardening());
}

// choose: a ready-made rule opens as a new one, already tried
function choose(v, sites, done) {
  const has = (p) => v.rules.some((r) => r.pattern === p.pattern && r.must === p.must);
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, el('div', { class: 'modal', style: 'width:680px' },
    el('h3', {}, t('Ready-made rules')),
    el('p', { class: 'muted', style: 'font-size:13px' }, t('Choose one: Mayak shows which routers differ, and nothing is kept until you save it. Not every rule fits every network.')),
    ...v.presets.map((p) => el('div', { style: 'display:flex;gap:10px;align-items:center;padding:6px 0;border-top:1px solid var(--border)' },
      el('div', { style: 'flex:1;min-width:0' }, PRESETS[p.id] || p.id, el('div', { class: 'muted', style: 'font-size:12px' }, el('span', { class: 'mono' }, p.pattern), ` — ${mustText(p.must)}`)),
      has(p) ? el('span', { class: 'muted', style: 'font-size:12px' }, t('already there'))
        : el('button', { class: 'btn ghost sm', onclick: () => { overlay.remove(); edit(null, sites, done, { name: PRESETS[p.id] || p.id, pattern: p.pattern, must: p.must }); } }, t('Choose')))),
    el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:12px' }, el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Close')))));
  document.body.append(overlay);
}

function edit(r, sites, done, preset = null) {
  const cur = r || { name: '', pattern: '', must: true, siteId: null, role: '', enabled: true, ...preset };
  const name = el('input', { value: cur.name, maxlength: 100 });
  const pattern = el('input', { value: cur.pattern, maxlength: 500, class: 'mono', placeholder: '/ip service set telnet disabled=yes', autocomplete: 'off', spellcheck: 'false' });
  const must = el('select', {}, ...[true, false].map((m) => el('option', { value: String(m), selected: m === cur.must }, mustText(m))));
  const site = el('select', {}, el('option', { value: '' }, t('every site')), ...sites.map((s) => el('option', { value: s.id, selected: s.id === cur.siteId }, s.name)));
  const role = el('select', {}, el('option', { value: '' }, t('every role')), ...Object.entries(ROLE_LABELS).map(([k, label]) => el('option', { value: k, selected: k === cur.role }, label)));
  const enabled = el('input', { type: 'checkbox', checked: cur.enabled });
  const err = el('div', { class: 'err' });
  const tried = el('div', { style: 'font-size:13px;margin-top:8px' });
  const body = () => ({ name: name.value, pattern: pattern.value, must: must.value === 'true', siteId: site.value ? Number(site.value) : null, role: role.value, enabled: enabled.checked });
  const field = (label, input) => el('div', { class: 'field' }, el('label', {}, label), input);
  const attempt = (fn) => async () => { err.textContent = ''; try { await fn(); } catch (e) { err.textContent = e.message; } };
  const tryIt = attempt(async () => {
    clear(tried);
    const v = await api.post('/api/config-rules/try', { ...body(), name: name.value.trim() || '-' });
    tried.append(el('b', {}, tf('{n} of {m} differ', { n: v.rule.deviations.length, m: v.rule.checked })), deviationList(v.rule.deviations.slice(0, 20)), noBackup(v.noBackup) || '');
  });
  const save = attempt(async () => {
    if (r) await api.put(`/api/config-rules/${r.id}`, body()); else await api.post('/api/config-rules', body());
    overlay.remove(); done();
  });
  const remove = attempt(async () => {
    if (!(await ask(tf('Delete the rule "{name}"? Routers are not touched; what was acknowledged about it is forgotten.', { name: r.name }), { yes: t('Delete'), danger: true }))) return;
    await api.del(`/api/config-rules/${r.id}`);
    overlay.remove(); done();
  });
  const box = el('div', { class: 'modal', style: 'width:680px' }, el('h3', {}, r ? tf('Rule "{name}"', { name: r.name }) : t('New rule')),
    field(t('Name'), name), field(t('Command'), pattern),
    el('div', { class: 'muted', style: 'font-size:12px;margin:-6px 0 12px' },
      t('As in an export: the menu, then the words the command must have, in any order; * stands for any text. A command switched off on the router (disabled=yes) does not count unless the rule says disabled=.'), ' ',
      t('An export leaves out what is at its default: such a setting cannot be asked for as "must be there" — ask for the opposite as "must not be there".')),
    field(t('It'), must),
    el('div', { class: 'row2' }, field(t('Site'), site), field(t('Role'), role)),
    el('label', { class: 'check-inline' }, enabled, t('on')),
    tried, err,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:12px' },
      r ? el('button', { class: 'btn ghost danger', style: 'margin-right:auto', onclick: remove }, t('Delete')) : null,
      el('button', { class: 'btn ghost', onclick: tryIt }, t('Try')),
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
      el('button', { class: 'btn', onclick: save }, t('Save'))));
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  document.body.append(overlay);
  name.focus();
  if (preset) tryIt();
}
