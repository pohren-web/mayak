import { t, te, tf } from '../i18n.js';
// Scan Network (SPEC M12, M2.8): routers that are not devices here yet —
// the neighbours the polls stored, and a scan of addresses — and adding them.
// A scan only knocks at ports: it reads the SSH greeting or the start page and
// sends no user name or password. Found routers are added like devices typed
// in by hand, disabled unless asked: a password goes to a router only when
// an admin switches the device on.
import { api } from '../api.js';
import { el, clear, fmtDate } from '../util.js';
import { cvePill } from './dashboard.js';

let timer = null;

export async function renderScan(root) {
  clear(root);
  clearTimeout(timer);
  const me = api.user() || {};
  if (!['admin', 'superadmin'].includes(me.role)) {
    root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Scan Network'))),
      el('div', { class: 'card', style: 'padding:16px' }, t('Finding and adding routers is for admins.')));
    return;
  }
  const picked = new Map(); // host -> { host, name }
  const addCard = el('div', { class: 'card', style: 'padding:16px;margin-top:16px' });

  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Scan Network'))));
  root.append(el('p', { class: 'muted', style: 'font-size:13px;max-width:900px' },
    t('Routers that are not devices here yet: the neighbours your routers report (read with every poll), and what answers a scan of addresses. '),
    t('A scan only knocks: it reads the SSH greeting and the start page of the web ports, and sends no user name or password. '),
    t('Tick what to add; it is added disabled unless you ask, so Mayak signs in to a router only once you switch it on.')));

  // ---- neighbours ------------------------------------------------------------
  const nbHolder = el('div', { class: 'card' }, el('div', { class: 'spinner', style: 'padding:16px' }, t('Loading…')));
  root.append(el('h3', { style: 'margin:18px 0 8px' }, t('Neighbours that are not devices here')), nbHolder);

  // ---- scan ------------------------------------------------------------------
  const ranges = el('textarea', { rows: 3, placeholder: '10.0.0.0/24, 10.0.1.1-50, 192.168.88.1', style: 'width:100%;font-family:var(--mono)' });
  const port = (v) => el('input', { type: 'number', min: 0, max: 65535, value: v, style: 'max-width:110px' });
  const ports = { ssh: port(22), https: port(443), http: port(80) };
  const startBtn = el('button', { class: 'btn' }, t('Start scan'));
  const stopBtn = el('button', { class: 'btn ghost', style: 'display:none' }, t('Stop'));
  const progress = el('div', { class: 'muted', style: 'font-size:12px;margin-top:8px;min-height:16px' });
  const results = el('div');
  const scanCard = el('div', { class: 'card', style: 'padding:16px' },
    el('div', { class: 'field' }, el('label', {}, t('Addresses: single ones, prefixes or ranges, at most 4096 (a /20); documentation and demo addresses are never contacted')), ranges),
    el('div', { class: 'btn-row', style: 'align-items:end' },
      el('div', { class: 'field' }, el('label', {}, t('SSH port')), ports.ssh),
      el('div', { class: 'field' }, el('label', {}, t('HTTPS port')), ports.https),
      el('div', { class: 'field' }, el('label', {}, t('HTTP port (0: skip)')), ports.http),
      el('div', { class: 'field' }, startBtn), el('div', { class: 'field' }, stopBtn)),
    progress, results);
  // ---- every day (queue 116): the same fields, once a day by the server's clock
  const hour = el('select', { style: 'max-width:110px', 'aria-label': t('Hour') }, ...Array.from({ length: 24 }, (_, h) => el('option', { value: h }, `${String(h).padStart(2, '0')}:00`)));
  hour.value = '10';
  const planLine = el('div', { style: 'margin:8px 0' });
  const planErr = el('div', { class: 'err', hidden: true });
  const planCard = el('div', { class: 'card', style: 'padding:16px;margin-top:16px' },
    el('div', { class: 'muted' }, t('Mayak scans the addresses above by itself and the webhook event “scan.found” tells of a MikroTik that is not in Mayak, each address once. It only knocks, as by hand; no user name or password is sent.')),
    planLine, el('div', { class: 'btn-row', style: 'align-items:center' }, hour, el('button', { class: 'btn', onclick: () => plan(() => api.put('/api/discovery/schedule', { ranges: ranges.value, ports: portsNow(), hour: Number(hour.value) })) }, t('Scan the addresses above every day'))), planErr);
  const portsNow = () => ({ ssh: Number(ports.ssh.value) || 0, https: Number(ports.https.value) || 0, http: Number(ports.http.value) || 0 });
  const plan = async (change) => {
    planErr.hidden = true;
    try {
      if (change) await change();
      const p = (await api.get('/api/discovery/schedule')).plan;
      clear(planLine);
      if (!p) { planLine.append(t('Off: nothing is scanned by itself.')); return; }
      planLine.append(el('strong', {}, tf('Every day at {time}', { time: `${String(p.hour).padStart(2, '0')}:00` })), ' ', el('span', { class: 'mono' }, p.ranges), ' ',
        el('span', { class: 'muted' }, p.lastAt ? tf('last run {when}: MikroTik not in Mayak: {found}, of these new: {fresh}', { when: new Date(p.lastAt).toLocaleString(), found: p.lastFound, fresh: p.lastNew }) : t('did not run yet')), ' ',
        el('button', { class: 'btn ghost sm', onclick: () => plan(() => api.del('/api/discovery/schedule')) }, t('Switch off')));
      if (!change && !ranges.value) { ranges.value = p.ranges; hour.value = String(p.hour); for (const k of ['ssh', 'https', 'http']) ports[k].value = p[k]; }
    } catch (e) { planErr.textContent = te(e.message); planErr.hidden = false; }
  };
  root.append(el('h3', { style: 'margin:18px 0 8px' }, t('Scan addresses')), scanCard, el('h3', { style: 'margin:18px 0 8px' }, t('Scan every day')), planCard, addCard);
  plan();

  const renderAdd = () => renderAddCard(addCard, picked, () => { renderScan(root); });
  const tick = (host, name, on) => { if (on) picked.set(host, { host, name }); else picked.delete(host); renderAdd(); };
  const box = (host, name, enabled) => {
    const c = el('input', { type: 'checkbox', disabled: !enabled, checked: picked.has(host) });
    c.addEventListener('change', () => tick(host, name, c.checked));
    return c;
  };

  api.get('/api/discovery/neighbours').then(({ neighbours }) => {
    if (!neighbours.length) { clear(nbHolder).append(el('div', { class: 'muted', style: 'padding:16px' }, t('Every neighbour your routers report is a device here (or none reported yet).'))); return; }
    clear(nbHolder).append(el('table', {},
      el('thead', {}, el('tr', {}, ...['', 'Identity', 'Address', 'Board', 'RouterOS', 'Platform', 'Seen by'].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...neighbours.map((n) => el('tr', {},
        el('td', {}, box(n.address, n.identity || n.address, !!n.address)),
        el('td', { class: 'name' }, n.identity || '–'),
        el('td', { class: 'mono' }, n.address
          ? [n.address, n.fromArp ? el('span', { class: 'muted', style: 'font-size:11px;margin-left:6px', title: t('It reported no address; this is the ARP entry of its MAC on the router that sees it') }, 'ARP') : null]
          : el('span', { class: 'muted', title: t('It reported no address and the ARP table has none for its MAC: add it by hand') }, t('none'))),
        el('td', {}, n.board || '–'),
        el('td', {}, n.version || '–', n.cves ? cvePill({ cves: n.cves, cve_max: n.cveMax, routeros: n.version }) : null),
        el('td', {}, n.mikrotik ? n.platform : el('span', { class: 'muted' }, n.platform || '–')),
        el('td', {}, n.seenBy.join(', ')))))));
  }).catch((e) => clear(nbHolder).append(el('div', { class: 'err', style: 'margin:12px' }, e.message)));

  const show = (st) => {
    const running = st.state === 'running';
    startBtn.disabled = running;
    stopBtn.style.display = running ? '' : 'none';
    if (st.state === 'idle') { progress.textContent = t('No scan yet.'); clear(results); return; }
    const found = st.results.filter((r) => r.routeros && !r.device).length;
    progress.textContent = `${{ running: t('Scanning'), done: t('Done'), cancelled: t('Stopped') }[st.state]}: ${tf('{done} of {total} addresses', { done: st.done, total: st.total })} · ${st.ranges} · ${tf('by {who}, {t}', { who: st.by === 'schedule' ? t('the schedule') : st.by, t: fmtDate(st.started) })} · ${tf('{n} answered, {found} RouterOS not here yet', { n: st.results.filter((r) => r.services.length).length, found })}`;
    if (!st.results.length) { clear(results); return; }
    const selectAll = el('button', { class: 'btn ghost', style: 'margin:10px 0' }, t('Tick every RouterOS not here yet'));
    selectAll.addEventListener('click', () => {
      for (const r of st.results) if (r.routeros && !r.device && !r.skipped) picked.set(r.address, { host: r.address, name: r.neighbour?.identity || r.address });
      show(st); renderAdd();
    });
    clear(results).append(found ? selectAll : el('div', { style: 'height:10px' }), el('table', {},
      el('thead', {}, el('tr', {}, ...['', 'Address', 'RouterOS', 'Answered', 'Here', 'Neighbour table'].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...st.results.map((r) => el('tr', {},
        el('td', {}, box(r.address, r.neighbour?.identity || r.address, !r.device && !r.skipped && r.services.length > 0)),
        el('td', { class: 'mono' }, r.address),
        el('td', {}, r.skipped ? '–' : r.routeros ? el('span', { class: 'pill tag' }, 'RouterOS') : el('span', { class: 'muted' }, t('no'))),
        el('td', {}, r.skipped ? el('span', { class: 'muted' }, te(r.skipped))
          : r.services.map((s) => el('span', { class: 'pill', title: s.detail || '' }, `${s.kind.toUpperCase()} ${s.port}${s.detail ? ` · ${s.detail.length > 40 ? `${s.detail.slice(0, 39)}…` : s.detail}` : ''}`))),
        el('td', {}, r.device ? el('a', { href: `#/devices/${r.device.id}` }, r.device.name) : el('span', { class: 'muted' }, t('no'))),
        el('td', {}, r.neighbour ? [r.neighbour.identity, r.neighbour.board, r.neighbour.version].filter(Boolean).join(' · ') + ` (${tf('seen by {names}', { names: r.neighbour.seenBy.join(', ') })})` : '–'))))));
  };
  const poll = async () => {
    if (!document.body.contains(scanCard)) return; // left the page
    try {
      const st = await api.get('/api/discovery/scan');
      show(st);
      if (st.state === 'running') timer = setTimeout(poll, 1000);
    } catch (e) {
      clear(scanCard).append(el('div', { class: 'muted' }, e.message));
    }
  };
  startBtn.addEventListener('click', async () => {
    try {
      show(await api.post('/api/discovery/scan', { ranges: ranges.value, ports: portsNow() }));
      clearTimeout(timer); timer = setTimeout(poll, 500);
    } catch (e) { progress.textContent = e.message; }
  });
  stopBtn.addEventListener('click', async () => {
    try { await api.del('/api/discovery/scan'); } catch (e) { progress.textContent = e.message; }
    poll();
  });
  poll();
  renderAdd();
}

async function renderAddCard(card, picked, done) {
  clear(card);
  if (!picked.size) {
    card.append(el('div', { class: 'muted' }, t('Tick routers above to add them.')));
    return;
  }
  let sites = [];
  try { sites = await api.get('/api/sites'); } catch { /* no site then */ }
  const names = [...picked.values()].map((p) => {
    const i = el('input', { value: p.name, style: 'max-width:220px' });
    i.addEventListener('input', () => { p.name = i.value; });
    return el('div', { class: 'btn-row', style: 'align-items:center;margin-bottom:6px' }, el('span', { class: 'mono', style: 'min-width:150px' }, p.host), i);
  });
  const siteSel = el('select', {}, el('option', { value: '' }, t('No site')), ...sites.map((s) => el('option', { value: s.id }, s.name)));
  const method = el('select', {}, el('option', { value: 'ssh' }, t('SSH')), el('option', { value: 'rest' }, t('REST')));
  const portIn = el('input', { type: 'number', min: 1, max: 65535, placeholder: t('default'), style: 'max-width:110px' });
  const user = el('input', { placeholder: t('a read-only account, e.g. mayak-ro') });
  const pass = el('input', { type: 'password', autocomplete: 'new-password' });
  const tags = el('input', { placeholder: t('comma,separated') });
  const enable = el('input', { type: 'checkbox' });
  const addBtn = el('button', { class: 'btn' }, tf('Add devices: {n}', { n: picked.size }));
  const out = el('div', { style: 'margin-top:10px;font-size:13px' });
  card.append(el('h3', { style: 'margin:0 0 10px' }, tf('Add devices: {n}', { n: picked.size })),
    el('div', { class: 'field' }, el('label', {}, t('Names (from the neighbour table where known)')), ...names),
    el('div', { class: 'row2' }, el('div', { class: 'field' }, el('label', {}, t('Site')), siteSel), el('div', { class: 'field' }, el('label', {}, t('Tags')), tags)),
    el('div', { class: 'row2' }, el('div', { class: 'field' }, el('label', {}, t('Method')), method), el('div', { class: 'field' }, el('label', {}, t('Port')), portIn)),
    el('div', { class: 'row2' }, el('div', { class: 'field' }, el('label', {}, t('Username (the same for all)')), user), el('div', { class: 'field' }, el('label', {}, t('Password')), pass)),
    el('div', { class: 'field' }, el('label', { class: 'check', title: t('Off: added disabled; switch each on from its page once the address is checked') }, enable,
      t('Poll at once (sends this account to every address above)'))),
    el('div', { class: 'btn-row' }, addBtn), out);
  addBtn.addEventListener('click', async () => {
    const body = {
      devices: [...picked.values()].map((p) => ({ host: p.host, name: p.name })),
      siteId: siteSel.value ? Number(siteSel.value) : null,
      method: method.value, username: user.value, password: pass.value, enabled: enable.checked,
      tags: tags.value.split(',').map((t) => t.trim()).filter(Boolean),
    };
    if (portIn.value) body[method.value === 'rest' ? 'apiPort' : 'sshPort'] = Number(portIn.value);
    addBtn.disabled = true;
    try {
      const r = await api.post('/api/discovery/add', body);
      picked.clear();
      clear(out).append(
        el('div', {}, `${tf('Added {n}', { n: r.added.length })}${enable.checked ? '' : t(' (disabled)')}: `, ...r.added.flatMap((a, i) => [i ? ', ' : '', el('a', { href: `#/devices/${a.id}` }, a.name)])),
        ...r.skipped.map((s) => el('div', { class: 'muted' }, `${s.name}: ${te(s.reason)}`)),
        el('button', { class: 'btn ghost', style: 'margin-top:8px' }, t('Refresh the lists')));
      out.lastChild.addEventListener('click', done);
      addBtn.remove();
    } catch (e) {
      addBtn.disabled = false;
      clear(out).append(el('div', { class: 'err' }, e.message));
    }
  });
}
