import { t, tf, tn } from '../i18n.js';
// The routers Mayak may write to (SPEC M16.6, queue 138): one router, a site,
// then all of them. None is marked until an admin does it here; the server
// refuses every change to the others, whoever asks.
import { api } from '../api.js';
import { ask, say } from '../dialog.js';
import { el, server } from '../util.js';

const TICK = 'width:auto;margin:0;flex:none'; // a dialog stretches its fields
const mayMark = () => ['admin', 'superadmin'].includes((api.user() || {}).role) && !(api.user() || {}).apiKey;

// openWrites: the list by sites; done() after a change.
export async function openWrites(done) {
  const [devices, sites] = await Promise.all([api.get('/api/devices'), api.get('/api/sites')]);
  const usable = devices.filter((d) => d.method !== 'snmp');
  const siteName = Object.fromEntries(sites.map((s) => [s.id, s.name]));
  const groups = new Map();
  for (const d of usable) {
    const name = d.site_id ? siteName[d.site_id] || '–' : t('No site');
    groups.set(name, [...(groups.get(name) || []), { d, box: el('input', { type: 'checkbox', checked: d.write_allowed, style: TICK, onchange: () => show() }) }]);
  }
  const rows = [...groups.values()].flat();
  // a box over several: ticked when all are, half when some are
  const over = (list) => {
    const box = el('input', { type: 'checkbox', style: TICK, onchange: () => { for (const r of list) r.box.checked = box.checked; show(); } });
    return { box, list };
  };
  const heads = [...groups.entries()].map(([name, list]) => ({ name, ...over(list) }));
  const all = over(rows);
  const count = el('span', { class: 'muted', style: 'font-size:13px' });
  const show = () => {
    for (const { box, list } of [...heads, all]) {
      const n = list.filter((r) => r.box.checked).length;
      box.checked = n > 0 && n === list.length;
      box.indeterminate = n > 0 && n < list.length;
    }
    count.textContent = tf('chosen: {n} of {m}', { n: rows.filter((r) => r.box.checked).length, m: rows.length });
  };
  const err = el('div', { class: 'err' });
  const line = (box, ...text) => el('label', { style: 'display:flex;align-items:center;gap:8px;font-size:13px;margin:5px 0;cursor:pointer' }, box, el('span', {}, ...text));
  const save = async () => {
    err.textContent = '';
    const on = rows.filter((r) => r.box.checked && !r.d.write_allowed).map((r) => r.d);
    const off = rows.filter((r) => !r.box.checked && r.d.write_allowed).map((r) => r.d);
    if (!on.length && !off.length) { overlay.remove(); return; }
    if (on.length && !(await allow(on))) return;
    const blocking = off.filter((d) => d.ids_block).map((d) => d.name);
    if (blocking.length && !(await ask(tf('These routers block attackers now: {names}\n\nOnce writing is forbidden, Mayak cannot take the addresses off their lists: they go by their timeout. To take them off at once, switch blocking off on the Security page first.', { names: blocking.join(', ') }), { yes: t('Forbid') }))) return;
    try {
      if (off.length) await api.post('/api/devices/writes', { deviceIds: off.map((d) => d.id), allowed: false });
      if (on.length) await api.post('/api/devices/writes', { deviceIds: on.map((d) => d.id), allowed: true, confirm: true });
      overlay.remove();
      done?.();
    } catch (e) { err.textContent = e.message; }
  };
  const box = el('div', { class: 'modal', style: 'width:620px' }, el('h3', {}, t('Writing to routers')),
    el('p', { style: 'margin-top:0;font-size:13px' }, t('Mayak changes only the routers ticked here: commands, upgrades, blocking, leases, WireGuard clients, reboots. On the others it only reads. Begin with one router, then a site, then all.')),
    server.readOnly ? el('p', { style: 'color:var(--amber);font-size:13px' }, t('This installation is read-only (READ_ONLY=true): nothing is written even to the ticked ones. The choice counts once writing is switched on.')) : null,
    rows.length ? line(all.box, el('b', {}, t('All routers')), ' ', count) : el('div', { class: 'muted' }, t('No devices yet.')),
    el('div', { style: 'max-height:min(380px, 45vh);overflow:auto' }, ...heads.map((h) => el('div', { style: 'margin-top:8px' },
      line(h.box, el('b', {}, h.name)),
      el('div', { style: 'margin-left:22px' }, ...h.list.map((r) => line(r.box, r.d.name, el('span', { class: 'muted' }, ` · ${r.d.host}`))))))),
    devices.length > usable.length ? el('div', { class: 'muted', style: 'font-size:12px;margin-top:8px' }, tf('Polled over SNMP only, never written to: {n}', { n: devices.length - usable.length })) : null,
    err,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:10px' },
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
      el('button', { class: 'btn', onclick: save }, t('Save'))));
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  show();
  document.body.append(overlay);
}

async function allow(list) {
  const names = list.slice(0, 8).map((d) => d.name).join(', ') + (list.length > 8 ? ', …' : '');
  return await ask(tf('Let Mayak write to {routers}?\n\n{names}\n\nEach change still asks for a confirmation and goes to the activity log.', { routers: tn(list.length, 'router', 'routers'), names }), { yes: t('Allow'), danger: true });
}

// writesCard: on the page of a device that is not marked, why its buttons are
// missing, and the way to allow it.
export function writesCard(d, done) {
  if (d.write_allowed || d.method === 'snmp' || server.readOnly) return null;
  const go = async () => {
    if (!(await allow([d]))) return;
    try {
      await api.post('/api/devices/writes', { deviceIds: [d.id], allowed: true, confirm: true });
      done();
    } catch (e) { say(e.message); }
  };
  return el('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:14px' },
    el('b', {}, t('Mayak only reads this router')),
    el('span', { class: 'muted' }, ` — ${mayMark() ? t('commands, upgrades and other changes are refused until you allow them.') : t('commands, upgrades and other changes are refused until an admin allows them.')}`),
    mayMark() ? el('button', { class: 'btn ghost sm', style: 'margin-left:10px', onclick: go }, t('Allow writing…')) : null);
}

// writesInfo: on a marked device, the way back.
export function writesInfo(d, done) {
  if (d.method === 'snmp') return null;
  const stop = async () => {
    if (!(await ask(tf('Mayak writes nothing to {name} any more. A run going on stops before its next command. Addresses it blocks now go off its list by their timeout.', { name: d.name }), { yes: t('Forbid') }))) return;
    await api.post('/api/devices/writes', { deviceIds: [d.id], allowed: false }).catch((e) => say(e.message));
    done();
  };
  return el('div', {}, el('div', { class: 'k' }, t('Changes by Mayak')),
    el('div', { class: 'v' }, server.readOnly ? t('never (read-only installation)') : d.write_allowed ? t('allowed') : t('not allowed'),
      d.write_allowed && mayMark() ? el('button', { class: 'btn ghost sm', style: 'margin-left:8px', onclick: stop }, t('Forbid')) : null));
}
