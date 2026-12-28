import { t, te, tf, tn } from '../i18n.js';
// Backups (SPEC M7): fleet health, backup now, schedules, ZIP of the latest;
// the device page shows the history with view, download and compare.
import { api } from '../api.js';
import { ask, say } from '../dialog.js';
import { deviceHardening } from './hardening.js';
import { el, clear, ago } from '../util.js';
import { fullCopyButtons } from './fullcopy.js';

const STATES = {
  ok: ['online', 'OK'], overdue: ['offline', t('Overdue')], incomplete: ['offline', t('Incomplete')],
  none: ['stale', t('No backup')], unscheduled: ['unknown', t('No schedule')], excluded: ['disabled', t('Excluded')],
};
const INTERVALS = [0, 1, 2, 4, 6, 8, 10, 12, 24, 48, 168];
const ivText = (h) => (h === 0 ? t('none') : h === 168 ? t('weekly') : h === 24 ? t('daily') : h === 48 ? t('every 2 days') : tf('every {h} h', { h }));
const size = (b) => (b >= 1024 ? `${(b / 1024).toFixed(1)} KB` : `${b} B`);
const when = (ms) => (ms ? ago(new Date(ms).toISOString()) : '–');
const role = () => (api.user() || {}).role;
const isAdmin = () => ['admin', 'superadmin'].includes(role());
const canBackup = () => ['operator', 'admin', 'superadmin'].includes(role());

// minutes after 00:00 UTC <-> "HH:MM" in the browser's time zone (today's offset)
const off = () => new Date().getTimezoneOffset();
const toLocal = (m) => { const x = ((m - off()) % 1440 + 1440) % 1440; return `${String(Math.floor(x / 60)).padStart(2, '0')}:${String(x % 60).padStart(2, '0')}`; };
const toUTC = (hhmm) => { const [h, mi] = hhmm.split(':').map(Number); return ((h * 60 + mi + off()) % 1440 + 1440) % 1440; };

export function scheduleText(sc) {
  if (!sc) return t('none');
  if (!sc.intervalHours) return `${t('none')} (${t(sc.scope)})`;
  const keep = [sc.keepCount ? tf('keep {n}', { n: sc.keepCount }) : null, sc.keepDays ? tn(sc.keepDays, 'day', 'days') : null].filter(Boolean).join(', ');
  return `${tf('{every} from {start}', { every: ivText(sc.intervalHours), start: toLocal(sc.startMinute) })}${keep ? `, ${keep}` : ''} (${t(sc.scope)})`;
}

// queue 56: copies of Mayak's own database, for those who manage the
// installation (others are refused and see nothing of it)
async function ownCopies(box) {
  const me = api.user() || {};
  if (me.role !== 'superadmin' && !(me.role === 'admin' && me.allSites)) return;
  const v = await api.get('/api/system/db-copies').catch(() => null);
  if (!v) return;
  clear(box);
  const bad = v.problem !== '';
  const last = v.files.find((f) => !f.full);
  const mb = (b) => `${(b / 1048576).toFixed(1)} MB`;
  const now = el('button', { class: 'btn ghost sm', onclick: async () => {
    now.disabled = true; now.textContent = t('Copying…');
    try { await api.post('/api/system/db-copies'); } catch (e) { say(e.message); }
    ownCopies(box);
  } }, t('Copy now'));
  box.append(el('div', { class: 'card', style: `padding:12px 16px;margin-bottom:16px${bad ? ';border-color:var(--red)' : ''}` },
    el('div', { style: 'display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center' },
      el('b', {}, t('Copy of Mayak\'s own database')),
      el('span', { class: `badge ${!v.on ? 'disabled' : bad ? 'offline' : last ? 'online' : 'unknown'}` }, el('span', { class: 'dot' }),
        !v.on ? t('Off') : v.problem === 'failed' ? t('Failed') : bad ? t('Old') : last ? 'OK' : t('none yet')),
      el('span', { class: 'muted', style: 'font-size:13px' }, [last ? tf('last: {t}, {size}', { t: new Date(last.at).toLocaleString(), size: mb(last.bytes) }) : '',
        v.on ? tf('every night at {h}:00, kept: {n}', { h: v.hour, n: v.keep }) : t('switched off in Settings')].filter(Boolean).join(' · ')),
      el('span', { class: 'btn-row', style: 'margin-left:auto' }, now, ...(me.role === 'superadmin' ? fullCopyButtons(v, () => ownCopies(box)) : []))),
    v.error ? el('div', { style: 'color:var(--red);font-size:13px;margin-top:6px' }, te(v.error)) : null,
    el('div', { class: 'muted', style: 'font-size:12px;margin-top:6px' }, tf('Folder: {dir}. ', { dir: v.dir }),
      v.full ? t('Beside each copy lies a full one (.mayak) with the key in it, sealed with your password: it is all that a new computer needs. Take one to another place now and then.')
        : t('Keep the key file .secrets.json from the data folder too, in another place: without it the router passwords in a copy cannot be read.'))));
}

export async function renderBackups(root) {
  clear(root);
  root.append(el('div', { class: 'page-head' },
    el('h1', {}, t('Backups')),
    el('div', { class: 'btn-row' },
      isAdmin() ? el('button', { class: 'btn ghost sm', onclick: () => scheduleModal({ scope: 'global', refId: 0 }, t('Global schedule (all devices without their own or their site\'s)'), () => renderBackups(root)) }, t('Global schedule')) : null,
      isAdmin() ? el('button', { class: 'btn ghost sm', onclick: () => api.download('/api/backups/latest.zip').catch((e) => say(e.message)) }, t('Download latest (ZIP)')) : null)));
  if (!isAdmin()) root.append(el('p', { class: 'muted', style: 'font-size:12px' }, t('Only admins may open and download backups.')));
  const own = el('div');
  root.append(own);
  ownCopies(own);
  if (isAdmin()) root.append(searchCard(), readyCard());
  const holder = el('div', {}, el('div', { class: 'spinner' }, t('Loading…')));
  root.append(holder);
  const [rows, sites] = await Promise.all([api.get('/api/backups'), api.get('/api/sites')]);
  const counts = {};
  for (const r of rows) counts[r.state] = (counts[r.state] || 0) + 1;
  const stateSel = el('select', { style: 'max-width:180px' }, el('option', { value: '' }, t('All states')),
    ...Object.entries(STATES).map(([k, [, label]]) => el('option', { value: k }, `${label} (${counts[k] || 0})`)));
  const siteSel = el('select', { style: 'max-width:180px' }, el('option', { value: '' }, t('All sites')),
    ...sites.map((s) => el('option', { value: s.id }, s.name)));
  const table = el('div', {});
  const draw = () => {
    const list = rows.filter((r) => (!stateSel.value || r.state === stateSel.value) && (!siteSel.value || String(r.siteId) === siteSel.value));
    clear(table).append(el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Device'), t('Site'), t('State'), t('Latest'), t('Schedule'), ''].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...list.map((r) => el('tr', {},
        el('td', { class: 'name' }, el('a', { href: `#/devices/${r.deviceId}` }, r.name)),
        el('td', { class: 'muted' }, r.site || '–'),
        el('td', {}, el('span', { class: `badge ${STATES[r.state][0]}`, title: te(r.lastError || '') }, STATES[r.state][1]),
          r.lastError ? el('div', { class: 'muted', style: 'font-size:11px;max-width:260px' }, te(r.lastError)) : null),
        el('td', {}, r.latest ? el('div', {}, when(r.latest.checkedAt),
          el('div', { class: 'muted', style: 'font-size:11px' }, `${r.latest.routeros || '?'} · ${size(r.latest.size)} · ${tf('{n} kept', { n: r.count })}`)) : '–'),
        el('td', { class: 'muted', style: 'font-size:12px' }, scheduleText(r.schedule)),
        el('td', { class: 'right' }, canBackup() && r.state !== 'excluded'
          ? el('button', { class: 'btn ghost sm', onclick: (e) => backupNow(e.target, r.deviceId, () => renderBackups(root)) }, t('Backup now')) : null)))))));
  };
  stateSel.addEventListener('change', draw);
  siteSel.addEventListener('change', draw);
  const unscheduled = rows.filter((r) => r.state !== 'excluded' && !r.schedule).length; // queue 141
  clear(holder).append(...(unscheduled ? [el('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:14px;border-color:var(--amber)' },
    el('b', {}, tf('Backups do not make themselves for {devices}: there is no schedule', { devices: tn(unscheduled, 'device', 'devices') })),
    el('div', { class: 'muted', style: 'font-size:13px;margin-top:4px' }, isAdmin() ? t('Press Global schedule above, then Save: daily is chosen already. It holds for every device without a schedule of its own.') : t('An admin sets the schedule.')))] : []),
    el('div', { class: 'stats' }, ...Object.entries(STATES).filter(([k]) => k !== 'excluded').map(([k, [, label]]) =>
      el('div', { class: `stat ${k === 'ok' ? 'good' : (k === 'overdue' || k === 'incomplete') && counts[k] ? 'bad' : ''}` },
        el('div', { class: 'num' }, String(counts[k] || 0)), el('div', { class: 'lbl' }, label)))),
    el('div', { class: 'toolbar' }, stateSel, siteSel,
      isAdmin() ? el('button', { class: 'btn ghost sm', onclick: () => pickSiteSchedule(sites, () => renderBackups(root)) }, t('Site schedule…')) : null),
    table);
  draw();
}

// queue 59: which routers have a text in their newest backup, and which not
function searchCard() {
  const q = el('input', { type: 'search', maxlength: 200, placeholder: t('An address, an account, a list, a rule…'), style: 'flex:1;min-width:200px' });
  const go = el('button', { class: 'btn sm', type: 'submit' }, t('Search'));
  const out = el('div');
  const names = (list) => list.flatMap((d, i) => [i ? ', ' : '', el('a', { href: `#/devices/${d.deviceId}` }, d.name)]);
  const run = async (e) => {
    e.preventDefault();
    if (q.value.trim().length < 2) return;
    go.disabled = true;
    try {
      const r = await api.post('/api/backups/search', { q: q.value });
      const checked = r.found.length + r.notFound.length;
      clear(out).append(el('p', { style: 'font-size:13px' }, el('b', {}, tf('Found on {n} of {m} routers', { n: r.found.length, m: checked }))),
        ...r.found.map((d) => el('details', { style: 'margin:6px 0', open: r.found.length <= 3 },
          el('summary', { style: 'cursor:pointer;font-size:13px' }, el('a', { href: `#/devices/${d.deviceId}` }, d.name),
            el('span', { class: 'muted' }, ` ${d.site || '–'} · ${tf('commands: {n}', { n: d.total })} · ${tf('backup of {t}', { t: new Date(d.checkedAt).toLocaleString() })}`)),
          el('div', { class: 'mono', style: 'font-size:12px;padding:6px 0 0 14px' },
            ...d.hits.map((h) => el('div', { style: 'word-break:break-word;margin-bottom:3px' }, el('span', { class: 'muted' }, `${h.section} `), h.text)),
            d.total > d.hits.length ? el('div', { class: 'muted' }, tf('…and {n} more', { n: d.total - d.hits.length })) : null))),
        ...(r.notFound.length ? [el('p', { style: 'font-size:13px' }, el('span', { class: 'muted' }, `${t('Not found on')}: `), ...names(r.notFound))] : []),
        ...(r.noBackup.length ? [el('p', { style: 'font-size:13px' }, el('span', { class: 'muted' }, `${t('No complete backup to search')}: `), ...names(r.noBackup))] : []));
    } catch (err) { clear(out).append(el('div', { class: 'err' }, err.message)); }
    go.disabled = false;
  };
  return el('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:16px' },
    el('form', { style: 'display:flex;flex-wrap:wrap;gap:8px 10px;align-items:center', onsubmit: run },
      el('b', {}, t('Search the configurations')), q, go),
    el('div', { class: 'muted', style: 'font-size:12px;margin-top:6px' },
      t('Looks through the newest complete backup of each router; the routers themselves are not asked. Start with "/" to search by section: /ip dns set.')),
    out);
}

async function backupNow(btn, deviceId, done) {
  btn.disabled = true;
  btn.textContent = t('Exporting…');
  try {
    const r = await api.post(`/api/devices/${deviceId}/backup`);
    say(r.stored ? (r.complete ? t('Backup stored.') : tf('Stored, but incomplete: {why}', { why: r.problem })) : t('The configuration has not changed since the latest backup (its time was refreshed).'));
  } catch (e) { say(tf('Backup failed: {err}', { err: e.message })); }
  done();
}

function pickSiteSchedule(sites, done) {
  const sel = el('select', {}, ...sites.map((s) => el('option', { value: s.id }, s.name)));
  const box = el('div', { class: 'modal' }, el('h3', {}, t('Schedule of a site')),
    el('div', { class: 'field' }, el('label', {}, t('Site')), sel),
    el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
      el('button', { class: 'btn', onclick: () => { overlay.remove(); const s = sites.find((x) => String(x.id) === sel.value); scheduleModal({ scope: 'site', refId: s.id }, tf('Schedule of site {name}', { name: s.name }), done); } }, t('Next'))));
  const overlay = el('div', { class: 'overlay' }, box);
  document.body.append(overlay);
}

// Edits one schedule row (global, a site's or a device's own).
export async function scheduleModal(target, title, done) {
  const all = await api.get('/api/backups/schedules');
  const cur = all.find((s) => s.scope === target.scope && s.refId === target.refId);
  const iv = el('select', {}, ...INTERVALS.map((h) => el('option', { value: h, selected: (cur ? cur.intervalHours : 24) === h }, ivText(h))));
  const start = el('input', { type: 'time', value: toLocal(cur ? cur.startMinute : 180) });
  const keepCount = el('input', { type: 'number', min: 1, max: 10000, placeholder: t('no limit'), value: cur?.keepCount ?? '' });
  const keepDays = el('input', { type: 'number', min: 1, max: 3650, placeholder: t('no limit'), value: cur?.keepDays ?? '' });
  const utc = el('span', { class: 'muted', style: 'font-size:12px' });
  const showUtc = () => { const m = toUTC(start.value || '00:00'); utc.textContent = ` = ${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')} UTC`; };
  start.addEventListener('input', showUtc);
  showUtc();
  const err = el('div', { class: 'err' });
  const save = async () => {
    err.textContent = '';
    try {
      await api.put('/api/backups/schedules', { scope: target.scope, refId: target.refId, intervalHours: Number(iv.value),
        startMinute: toUTC(start.value || '00:00'), keepCount: keepCount.value ? Number(keepCount.value) : null, keepDays: keepDays.value ? Number(keepDays.value) : null });
      overlay.remove(); done();
    } catch (e) { err.textContent = e.message; }
  };
  const remove = async () => {
    try { await api.del(`/api/backups/schedules/${target.scope}/${target.refId}`); overlay.remove(); done(); } catch (e) { err.textContent = e.message; }
  };
  const box = el('div', { class: 'modal' }, el('h3', {}, title),
    el('div', { class: 'row2' },
      el('div', { class: 'field' }, el('label', {}, t('How often')), iv),
      el('div', { class: 'field' }, el('label', {}, t('Starting at (your time)')), start, utc)),
    el('div', { class: 'row2' },
      el('div', { class: 'field' }, el('label', {}, t('Keep at most (backups)')), keepCount),
      el('div', { class: 'field' }, el('label', {}, t('Keep for (days)')), keepDays)),
    el('p', { class: 'muted', style: 'font-size:12px' }, t('An unchanged configuration is not stored twice. The newest complete backup is always kept. Only reads the router (/export).')),
    err,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
      cur && target.scope !== 'global' ? el('button', { class: 'btn ghost', onclick: remove }, t('Remove (inherit)')) : null,
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
      el('button', { class: 'btn', onclick: save }, t('Save'))));
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  document.body.append(overlay);
}

// ---- device page -------------------------------------------------------------

export async function deviceBackups(root, device) {
  const list = await api.get(`/api/devices/${device.id}/backups`).catch(() => null);
  if (!list) return;
  const health = (await api.get('/api/backups').catch(() => [])).find((r) => r.deviceId === device.id);
  const picked = new Set();
  const compare = el('button', { class: 'btn ghost sm', disabled: true, onclick: () => diffModal([...picked].sort((a, b) => a - b)) }, t('Compare selected'));
  const head = el('h2', { class: 'section', 'data-sec': 'backups' }, t('Backups '),
    el('span', { class: 'muted', style: 'font-size:12px;font-weight:400' }, health ? ` ${tf('schedule: {s}', { s: scheduleText(health.schedule) })}` : ''));
  const actions = el('div', { class: 'btn-row', style: 'margin-bottom:8px' },
    canBackup() && device.method !== 'snmp' ? el('button', { class: 'btn ghost sm', onclick: (e) => backupNow(e.target, device.id, () => location.reload()) }, t('Backup now')) : null,
    isAdmin() ? el('button', { class: 'btn ghost sm', onclick: () => scheduleModal({ scope: 'device', refId: device.id }, tf('Own schedule of {name}', { name: device.name }), () => location.reload()) }, t('Own schedule…')) : null,
    isAdmin() && list.length > 1 ? compare : null);
  root.append(head, actions);
  if (!list.length) {
    root.append(el('div', { class: 'card muted', style: 'padding:14px' }, device.method === 'snmp' ? t('An SNMP-only device has no backups (the export needs SSH).') : t('No backup yet.')));
    return;
  }
  if (isAdmin()) root.append(await deviceHardening(device.id));
  if (!isAdmin()) root.append(el('p', { class: 'muted', style: 'font-size:12px' }, t('Only admins may open and download backups.')));
  root.append(el('div', { class: 'card' }, el('table', {},
    el('thead', {}, el('tr', {}, ...['', 'Taken', 'Unchanged until', 'RouterOS', 'Size', '', ''].map((h) => el('th', {}, t(h))))),
    el('tbody', {}, ...list.map((b) => {
      const box = el('input', { type: 'checkbox', style: 'width:auto', onchange: (e) => {
        if (e.target.checked) picked.add(b.id); else picked.delete(b.id);
        compare.disabled = picked.size !== 2;
      } });
      return el('tr', {},
        el('td', {}, isAdmin() ? box : null),
        el('td', {}, new Date(b.createdAt).toLocaleString(), el('span', { class: 'muted', style: 'font-size:11px' }, ` ${t(b.trigger)}`)),
        el('td', { class: 'muted' }, new Date(b.checkedAt).toLocaleString()),
        el('td', {}, b.routeros || '–'),
        el('td', {}, size(b.size)),
        el('td', {}, b.complete ? el('span', { class: 'badge online' }, t('complete')) : el('span', { class: 'badge offline', title: b.problem || '' }, t('incomplete'))),
        el('td', { class: 'right', style: 'white-space:nowrap' }, ...(isAdmin() ? [
          el('button', { class: 'btn ghost sm', onclick: () => viewModal(b.id) }, t('View')), ' ',
          el('button', { class: 'btn ghost sm', onclick: () => api.download(`/api/backups/${b.id}?download=1`).catch((e) => say(e.message)) }, t('Download')), ' ',
          b.complete ? el('button', { class: 'btn ghost sm', onclick: () => restoreModal(b.id).catch((e) => say(e.message)) }, t('Put back…')) : null].filter(Boolean) : [])));
    })))));
}

async function viewModal(id) {
  const r = await api.get(`/api/backups/${id}`);
  const box = el('div', { class: 'modal', style: 'max-width:980px;width:95vw' },
    el('h3', {}, `${r.device} — ${new Date(r.backup.createdAt).toLocaleString()}`),
    el('pre', { class: 'mono', style: 'max-height:65vh;overflow:auto;font-size:12px;background:var(--bg-elev);padding:12px;border-radius:8px' }, r.text),
    el('div', { class: 'btn-row', style: 'justify-content:flex-end' }, el('button', { class: 'btn', onclick: () => overlay.remove() }, t('Close'))));
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  document.body.append(overlay);
}

// queue 155: what it takes to put a router back from a copy. Mayak writes
// nothing to a router here: it gives a file and says what is not in it.
const WHAT = {
  password: () => t('password'), secret: () => t('shared secret'), 'ipsec-secret': () => t('IPsec secret'), 'private-key': () => t('private key: put the old one in, or give the other side the new public key'),
  'preshared-key': () => t('preshared key'), 'auth-key': () => t('key'), 'tcp-md5-key': () => t('MD5 key'), cak: () => t('key'), secrets: () => t('secrets'), passphrase: () => t('Wi-Fi password'),
  'pre-shared-key': () => t('Wi-Fi password'), 'authentication-password': () => t('authentication password'), 'encryption-password': () => t('encryption password'), certificate: () => t('certificate: import it, then repeat the command'),
};
export const whatText = (m) => (WHAT[m.what] || (() => m.what))();

// queue 158: is everything written down for the day a router has to be put
// back? Every router, what its newest backup does not hold, and who noted it.
const READY = {
  open: ['offline', () => t('Not written down')], changed: ['stale', () => t('Something new')], 'no-backup': ['offline', () => t('No backup')],
  noted: ['online', () => t('Written down')], nothing: ['online', () => t('Nothing to write down')],
};
function readyCard() {
  const body = el('div', {});
  const count = el('span', { class: 'muted', style: 'font-size:13px;font-weight:400' });
  const box = el('details', { class: 'card ready-card', 'data-part': 'restore', style: 'padding:12px 16px;margin-bottom:16px' },
    el('summary', { style: 'cursor:pointer;font-weight:600' }, t('Ready to put a router back?'), ' ', count), body);
  const load = async () => {
    const rows = await api.get('/api/backups/restore-ready').catch((e) => { clear(body).append(el('div', { class: 'err' }, e.message)); return null; });
    if (!rows) return;
    const order = Object.keys(READY);
    rows.sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state));
    const ready = rows.filter((r) => ['noted', 'nothing'].includes(r.state)).length;
    count.textContent = tf('ready: {n} of {m}', { n: ready, m: rows.length });
    if (!box.open) return;
    const note = (r, noted) => async () => {
      if (noted && !(await ask(tf('Is all of this written down in a safe place, not in Mayak?\n\n{list}\n\nMayak remembers only that it is, never the passwords.', { list: r.missing.map((m) => `${m.section} ${m.name} — ${whatText(m)}${m.sure ? '' : ` (${t('if it was set')})`}`).join('\n') }), { yes: t('Written down') }))) return;
      try { await api.put(`/api/backups/${r.backupId}/noted`, { noted }); } catch (e) { say(e.message); }
      load();
    };
    clear(body).append(el('p', { class: 'muted', style: 'font-size:13px' }, t('A backup holds no passwords, keys, certificates or accounts. Here is what each router would lack; write it down while the router works. The accounts are lost with every router.'), ' ', el('a', { href: '#/backups/sheet' }, t('A sheet to print and fill in…'))),
      el('table', { class: 'ready-lines' }, el('thead', {}, el('tr', {}, ...[t('Device'), t('State'), t('Not in the backup'), ''].map((h) => el('th', {}, h)))),
        el('tbody', {}, ...rows.map((r) => {
          const shown = r.state === 'changed' ? r.new : r.missing;
          const names = shown.slice(0, 4).map((m) => `${m.name || m.section}: ${whatText(m).split(/[:(]/)[0].trim()}`).join(', ');
          return el('tr', {}, el('td', { class: 'name' }, el('a', { href: `#/devices/${r.deviceId}?s=backups` }, r.name), r.site ? el('span', { class: 'muted', style: 'font-weight:400' }, ` · ${r.site}`) : null),
            el('td', {}, el('span', { class: `badge ${READY[r.state][0]}` }, READY[r.state][1]()),
              r.note ? el('div', { class: 'muted', style: 'font-size:11px' }, `${r.note.by}, ${new Date(r.note.at).toLocaleDateString()}`) : null),
            el('td', { class: 'ready-what', style: 'font-size:13px' }, names, shown.length > 4 ? ` ${tf('and {n} more', { n: shown.length - 4 })}` : ''),
            el('td', { class: 'right', style: 'white-space:nowrap' }, r.backupId ? el('button', { class: 'btn ghost sm', onclick: () => restoreModal(r.backupId).catch((e) => say(e.message)) }, t('Show all…')) : null, ' ',
              ['open', 'changed'].includes(r.state) ? el('button', { class: 'btn sm', onclick: note(r, true) }, t('Written down')) : null,
              r.state === 'noted' ? el('button', { class: 'btn ghost sm', onclick: note(r, false) }, t('Take back')) : null));
        }))));
  };
  box.addEventListener('toggle', load);
  load();
  return box;
}

async function restoreModal(id) {
  const r = await api.get(`/api/backups/${id}/restore`);
  const list = (items, note) => (items.length ? el('div', { class: 'restore-list' }, ...items.map((m) => el('div', {},
    el('span', { class: 'mono' }, m.section), m.name ? el('b', {}, ` ${m.name}`) : null, ` — ${whatText(m)}`,
    note && m.off ? el('span', { style: 'color:var(--amber)' }, ` · ${t('comes back switched off')}`) : null))) : el('div', { class: 'muted' }, t('Nothing.')));
  const h = (text) => el('h4', { style: 'margin:14px 0 6px' }, text);
  const step = (text, cmd) => el('li', { style: 'margin-bottom:6px' }, text, cmd ? el('pre', { class: 'cmd-preview', style: 'margin:4px 0 0' }, cmd) : null);
  const accounts = r.accounts.filter((a) => a.name !== 'admin');
  const box = el('div', { class: 'modal', style: 'max-width:760px;width:95vw' },
    el('h3', {}, tf('Put {name} back from the copy of {when}', { name: r.device, when: new Date(r.backup.createdAt).toLocaleString() })),
    el('p', { style: 'margin-top:0;font-size:13px' }, t('For a router that was reset or replaced. The file sets it up as in this copy; a command the router refuses does not stop the rest. Mayak itself sends nothing.')),
    el('div', { style: 'max-height:56vh;overflow:auto;font-size:13px' },
      h(t('Not in the copy: enter by hand')), list(r.missing.filter((m) => m.sure), true),
      h(t('Only if it was set: the copy does not tell')), list(r.missing.filter((m) => !m.sure), true),
      h(t('Accounts: none is in the copy')),
      accounts.length ? el('div', {}, accounts.map((a) => `${a.name} (${a.group})`).join(', ')) : el('div', { class: 'muted' }, t('Mayak has not read which ones there were.')),
      h(t('How')),
      el('ol', { style: 'margin:0;padding-left:20px' },
        step(tf('Sit next to the router, with a cable and WinBox by its MAC address: during this it has no address. Its RouterOS should be {v} or newer. Leave the provider\'s cable out until admin has a password.', { v: r.backup.routeros || '–' })),
        step(t('Put the file into Files on the router, then in its terminal (this erases what is set on it now):'), `/system reset-configuration no-defaults=yes skip-backup=yes run-after-reset=${r.file}`),
        step(t('A minute or two later set the password of admin, then see what was not done:'), '/user set admin password="…"\n:put [/file get mayak-restore.txt contents]'),
        step(t('Enter what is listed above, make the accounts, the one of Mayak too: its commands are in the form of the device.')),
        step(t('In Mayak accept the new identity of the router: its SSH key is another one now.')))),
    el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:10px' },
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Close')),
      el('button', { class: 'btn', onclick: () => api.download(`/api/backups/${id}/restore?download=1`).catch((e) => say(e.message)) }, t('Download the file for the router'))));
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  document.body.append(overlay);
}

// queue 165: what of a change matters for the protection of the router
// (internal/backup/notable.go)
const NOTABLE = {
  'service-on': t('a service was switched on'), 'service-wider': t('a service answers more addresses'),
  'drop-removed': t('a firewall rule that drops was removed or switched off'), 'drop-changed': t('a firewall rule that drops was changed'),
  'accept-added': t('a new firewall rule lets everybody in to the router'), 'port-forward': t('a port is forwarded inside'),
  'vpn-on': t('a VPN server was switched on'), 'vpn-user': t('a new VPN user'), 'dns-on': t('the router answers DNS requests of others'),
  'proxy-on': t('a proxy was switched on'), 'snmp-on': t('SNMP was switched on'), 'script-added': t('a new script'), 'scheduler-added': t('a new scheduler entry'),
  'logging-removed': t('the log is no longer written or sent somewhere'), 'account-new': t('a new account on the router'), 'account-rights': t('an account got full rights'),
};

export function notableList(items) {
  return el('ul', { style: 'margin:4px 0 0;padding-left:20px' }, ...items.slice(0, 20).map((x) => el('li', {}, NOTABLE[x.kind] || x.kind,
    x.name ? [': ', el('span', { class: 'mono', style: 'overflow-wrap:anywhere' }, x.name)] : null, x.line ? el('span', { class: 'muted' }, ` · ${tf('line {n}', { n: x.line })}`) : null)),
    items.length > 20 ? el('li', { class: 'muted' }, tf('…and {n} more', { n: items.length - 20 })) : null);
}

// queue 60: who changed the configuration between two backups, by the log
// the router sent here
function changedByText(r) {
  if (!r.logged) return t('Who changed it is not known: the router sent no log for that time.');
  if (!r.changedBy.length) return t('Who changed it is not known: the router\'s log for that time names nobody.');
  return `${t('Changed by, from the router\'s log')}: ${r.changedBy.map((x) => tf('{who} from {ip} ({via}), changes: {n}', { who: x.account, ip: x.address, via: x.via, n: x.changes })).join('; ')}`;
}

const COMMAND_OPS = {
  '+': { word: () => t('command added'), badge: 'online', cls: 'diff-add' },
  '-': { word: () => t('command removed'), badge: 'offline', cls: 'diff-del' },
  '~': { word: () => t('command changed'), badge: 'stale', cls: '' },
  '>': { word: () => t('command moved'), badge: 'unknown', cls: '' },
};

// By command (M7.6, queue 94): menu by menu, one entry a command; of a
// changed one the parameters that differ, before → after.
function commandRows(commands) {
  const rows = [];
  let section = null;
  for (const c of commands) {
    if (c.section !== section) {
      section = c.section;
      rows.push(el('tr', {}, el('td', { class: 'mono', colspan: 3, style: 'font-weight:600;padding-top:12px' }, section)));
    }
    const op = COMMAND_OPS[c.op];
    const value = (v, cls) => (v === null ? el('span', { class: 'muted' }, t('not set')) : el('span', { class: cls }, v));
    rows.push(el('tr', {},
      el('td', { class: 'muted mono', style: 'white-space:nowrap;text-align:right;font-size:11px' }, c.a && c.b && c.a !== c.b ? `${c.a} → ${c.b}` : String(c.b || c.a)),
      el('td', { style: 'white-space:nowrap' }, el('span', { class: `badge ${op.badge}` }, op.word())),
      el('td', { class: `mono ${op.cls}`, style: 'width:100%;font-size:12px;white-space:pre-wrap;word-break:break-word' },
        c.op === '~' ? el('div', { class: 'muted' }, c.text) : c.text,
        ...(c.params || []).map((p) => el('div', { style: 'padding:3px 0 3px 12px' }, el('b', {}, p.name), ': ', value(p.a, 'diff-del'), ' → ', value(p.b, 'diff-add'))))));
  }
  return rows;
}

// Two exports compared (M7.6): by command, or line by line side by side -
// removed lines left in red, added right in green, runs of removed + added
// lines paired row by row.
export async function diffModal(/** @type {number[]} */ [a, b]) {
  const r = await api.get(`/api/backups/diff?a=${a}&b=${b}`);
  const rows = [];
  const cell = (n, text, cls) => [el('td', { class: 'muted mono', style: 'width:40px;text-align:right;font-size:11px' }, n || ''),
    el('td', { class: `mono ${cls}`, style: 'font-size:12px;white-space:pre-wrap;word-break:break-all' }, text ?? '')];
  let i = 0;
  let changed = 0;
  while (i < r.lines.length) {
    const l = r.lines[i];
    if (l.op === ' ') { rows.push(el('tr', {}, ...cell(l.a, l.text, ''), ...cell(l.b, l.text, ''))); i++; continue; }
    const minus = []; const plus = [];
    while (i < r.lines.length && r.lines[i].op === '-') minus.push(r.lines[i++]);
    while (i < r.lines.length && r.lines[i].op === '+') plus.push(r.lines[i++]);
    changed += Math.max(minus.length, plus.length);
    for (let k = 0; k < Math.max(minus.length, plus.length); k++) {
      const m = minus[k]; const p = plus[k];
      rows.push(el('tr', {}, ...cell(m?.a, m?.text, m ? 'diff-del' : ''), ...cell(p?.b, p?.text, p ? 'diff-add' : '')));
    }
  }
  const body = el('tbody');
  const note = el('span', { class: 'muted' });
  const how = el('select', { 'aria-label': t('How to compare'), style: 'width:auto', onchange: () => show() },
    el('option', { value: 'command' }, t('Command by command')), el('option', { value: 'line' }, t('Line by line')));
  const show = () => {
    if (how.value === 'line') {
      note.textContent = changed ? tf('Changed lines: {n}; the time line of the export is ignored.', { n: changed }) : t('No differences.');
      body.replaceChildren(...rows);
      return;
    }
    note.textContent = r.commands.length ? tf('Commands that differ: {n}; where a line is wrapped does not matter.', { n: r.commands.length })
      : changed ? t('No command differs, only how the lines are written.') : t('No differences.');
    body.replaceChildren(...commandRows(r.commands));
  };
  const box = el('div', { class: 'modal', style: 'max-width:1200px;width:96vw' },
    el('h3', {}, tf('Compare: {a} → {b}', { a: new Date(r.a.createdAt).toLocaleString(), b: new Date(r.b.createdAt).toLocaleString() })),
    el('div', { style: 'display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:10px' }, how, note),
    changed && r.sameDevice ? el('p', { style: 'font-size:13px' }, changedByText(r)) : null,
    r.sameDevice && r.notable.length ? el('div', { class: 'notable', style: 'font-size:13px;margin-bottom:10px' }, el('b', { style: 'color:var(--amber)' }, t('Matters for the protection:')), notableList(r.notable)) : null,
    el('div', { style: 'max-height:65vh;overflow:auto' }, el('table', { class: 'diff' }, body)),
    el('div', { class: 'btn-row', style: 'justify-content:flex-end' }, el('button', { class: 'btn', onclick: () => overlay.remove() }, t('Close'))));
  show();
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  document.body.append(overlay);
}
