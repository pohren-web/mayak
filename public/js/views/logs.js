import { t, tf, tn } from '../i18n.js';
// Logs (SPEC M8.4, M8.5): syslog messages with filters, a live stream that
// obeys them, "load older", CSV/TXT export, and the RouterOS setup guide.
import { api } from '../api.js';
import { say } from '../dialog.js';
import { onWs } from '../ws.js';
import { el, clear } from '../util.js';
import { logRulesSection } from './logrules.js';
import { digestSection } from './digest.js';
import { setupGuide } from './router-setup.js';

const SEV = ['emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug'];
const SEV_CLASS = (s) => (s <= 3 ? 'offline' : s === 4 ? 'stale' : 'unknown');
const MAX_ROWS = 1000;

// a line attributed by the host name in it alone, not by the sender's
// address: anybody who reaches the syslog port can write a router's name
// (REVIEW R17)
const byNameMark = (r) => (r.deviceId && r.byName
  ? el('span', { class: 'pill', style: 'margin-right:6px', title: tf('Attributed by the host name in the message only: it came from {src}, not from an address of this device. Anybody who reaches the syslog port can send such a line.', { src: r.src }) }, t('by name'))
  : null);

export function logTable(rows, { showDevice = true } = {}) {
  const tbody = el('tbody');
  const add = (list, atTop) => {
    const trs = list.map((r) => el('tr', {},
      el('td', { class: 'mono', style: 'white-space:nowrap;font-size:12px' }, new Date(r.ts).toLocaleString()),
      showDevice ? el('td', { style: 'white-space:nowrap' }, r.device
        ? el('a', { href: `#/devices/${r.deviceId}` }, r.device)
        : el('span', { class: 'muted', title: t('Sender not recognised as a device') }, r.src)) : null,
      el('td', {}, el('span', { class: `badge ${SEV_CLASS(r.severity)}` }, SEV[r.severity])),
      el('td', { class: 'muted', style: 'font-size:12px' }, r.topics || ''),
      el('td', { class: 'mono log-text', style: 'font-size:12px;word-break:break-word' }, byNameMark(r), r.message)));
    if (atTop) tbody.prepend(...trs); else tbody.append(...trs);
    while (tbody.children.length > MAX_ROWS) tbody.lastChild.remove();
  };
  add(rows, false);
  const table = el('table', { class: 'log-lines' }, // on a phone the text goes under the rest: styles.css
    el('thead', {}, el('tr', {}, ...[t('Time'), showDevice ? t('Device') : null, t('Severity'), t('Topics'), t('Message')].filter(Boolean).map((h) => el('th', {}, t(h))))),
    tbody);
  return { node: el('div', { class: 'card' }, table), add };
}

function matches(r, f) {
  if (f.device && r.deviceId !== f.device) return false;
  if (f.site && r.siteId !== f.site) return false;
  if (f.unknown && r.deviceId !== null) return false;
  if (f.severity !== '' && r.severity > Number(f.severity)) return false;
  if (f.topic && !(r.topics || '').includes(f.topic)) return false;
  if (f.q && !(`${r.message} ${r.src} ${r.host || ''}`.toLowerCase().includes(f.q.toLowerCase()))) return false;
  if (f.from && r.ts < f.from) return false;
  if (f.to && r.ts >= f.to) return false; // the API's "to" is exclusive
  return true;
}

export async function renderLogs(root) {
  clear(root);
  const params = new URLSearchParams((location.hash.split('?')[1]) || '');
  const me = api.user() || {};
  const isAdmin = ['admin', 'superadmin'].includes(me.role);
  const [sites, devices, receiver] = await Promise.all([
    api.get('/api/sites'), api.get('/api/devices'),
    isAdmin ? api.get('/api/logs/receiver').catch(() => null) : Promise.resolve(null)]);

  const status = receiver ? receiverChip(receiver) : null;
  root.append(el('div', { class: 'page-head' },
    el('div', { style: 'display:flex;align-items:center;gap:12px' }, el('h1', {}, t('Logs')), status, receiver ? refusedChip(receiver) : null),
    el('div', { class: 'btn-row' },
      isAdmin ? el('button', { class: 'btn ghost sm', onclick: () => setupGuide(receiver) }, t('Router setup')) : null,
      el('button', { class: 'btn ghost sm', onclick: () => exportAs('csv') }, t('Export CSV')),
      el('button', { class: 'btn ghost sm', onclick: () => exportAs('txt') }, t('Export TXT')))));

  const site = el('select', { style: 'max-width:170px' }, el('option', { value: '' }, t('All sites')),
    ...sites.map((s) => el('option', { value: s.id }, s.name)));
  const device = el('select', { style: 'max-width:200px' }, el('option', { value: '' }, t('All devices')),
    ...devices.map((d) => el('option', { value: d.id, selected: String(d.id) === params.get('device') }, d.name)));
  const severity = el('select', { style: 'max-width:170px' }, el('option', { value: '' }, t('Any severity')),
    ...[[4, t('Warning and worse')], [3, t('Error and worse')], [2, t('Critical and worse')], [6, t('Info and worse')]]
      .map(([v, t]) => el('option', { value: v }, t)));
  const topic = el('input', { placeholder: t('Topic (e.g. account)'), style: 'max-width:170px' });
  const q = el('input', { placeholder: t('Search text or address'), style: 'max-width:240px' });
  const unknown = el('input', { type: 'checkbox' });
  const pause = el('input', { type: 'checkbox' });
  // queue 37: follow the newest lines, or keep still what is being read
  // queue 39: on a phone it starts off (a page that jumps under the finger is unreadable)
  const phone = matchMedia('(max-width: 900px)').matches;
  const stored = localStorage.getItem('mayak.logs.follow');
  const follow = el('input', { type: 'checkbox', checked: stored ? stored !== 'off' : !phone });
  follow.addEventListener('change', () => localStorage.setItem('mayak.logs.follow', follow.checked ? 'on' : 'off'));
  // queue 37: a long device list narrowed by typing
  const findDevice = el('input', { type: 'search', placeholder: t('Find a device'), style: 'min-width:175px;max-width:175px' });
  findDevice.addEventListener('input', () => {
    const s = findDevice.value.trim().toLowerCase();
    const shown = [];
    for (const o of device.options) {
      if (!o.value) continue;
      o.hidden = !!s && !o.textContent.toLowerCase().includes(s);
      if (!o.hidden) shown.push(o);
    }
    if (s && shown.length === 1 && device.value !== shown[0].value) { device.value = shown[0].value; load(); countFilters(); }
  });
  // the period (SPEC M8.4): the last hour … 30 days, or from–to in this browser's time
  const SPANS = { '1h': 3600e3, '6h': 6 * 3600e3, '24h': 24 * 3600e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3 };
  const period = el('select', { style: 'max-width:150px', title: t('Period') }, el('option', { value: '' }, t('Any time')),
    ...[['1h', t('Last hour')], ['6h', t('Last 6 hours')], ['24h', t('Last 24 hours')], ['7d', t('Last 7 days')], ['30d', t('Last 30 days')], ['custom', t('From – to…')]]
      .map(([v, t]) => el('option', { value: v }, t)));
  const fromIn = el('input', { type: 'datetime-local', title: t('From') });
  const toIn = el('input', { type: 'datetime-local', title: t('To (empty: until now)') });
  const custom = el('span', { style: 'display:none;gap:6px;align-items:center' }, fromIn, '–', toIn);
  let span = { from: 0, to: 0 };
  const setSpan = () => {
    custom.style.display = period.value === 'custom' ? 'inline-flex' : 'none';
    if (period.value === 'custom') {
      const ms = (input) => (input.value ? new Date(input.value).getTime() || 0 : 0);
      span = { from: ms(fromIn), to: ms(toIn) };
    } else {
      span = { from: SPANS[period.value] ? Date.now() - SPANS[period.value] : 0, to: 0 };
    }
  };
  // queue 145: on a phone only the search stays above the lines, the rest is
  // behind a button that says how many of them hold something back (styles.css)
  const filtersBtn = el('button', { class: 'btn ghost filters-btn', 'aria-expanded': 'false', onclick: () => {
    filtersBtn.setAttribute('aria-expanded', String(bar.classList.toggle('open')));
  } });
  const countFilters = () => {
    const n = [site.value, device.value, severity.value, topic.value.trim(), period.value, unknown.checked, pause.checked].filter(Boolean).length;
    filtersBtn.textContent = n ? tf('Filters: {n}', { n }) : t('Filters');
    filtersBtn.classList.toggle('on', n > 0);
  };
  q.classList.add('keep');
  const bar = el('div', { class: 'toolbar log-filters', style: 'flex-wrap:wrap' }, filtersBtn, site, devices.length > 10 ? findDevice : null, device, severity, topic, q, period, custom,
    isAdmin ? el('label', { class: 'check-inline' }, unknown, t(' Unrecognised senders only')) : null,
    el('label', { class: 'check-inline' }, pause, t(' Pause live')),
    el('label', { class: 'check-inline', title: t('On: the page goes up to each new line. Off: new lines are added above without moving what you read.') }, follow, t(' Follow new lines')));
  for (const e of ['input', 'change']) bar.addEventListener(e, countFilters);
  countFilters();
  root.append(bar);

  const holder = el('div', {});
  const more = el('button', { class: 'btn ghost sm', style: 'margin-top:10px' }, t('Load older'));
  root.append(holder, more);

  let table = null;
  let before = null;
  const filters = () => ({
    site: site.value ? Number(site.value) : null, device: device.value ? Number(device.value) : null,
    severity: severity.value, topic: topic.value.trim(), q: q.value.trim(), unknown: unknown.checked,
    from: span.from, to: span.to,
  });
  const qs = (extra = {}) => {
    const f = filters();
    const p = new URLSearchParams();
    if (f.site) p.set('site', String(f.site));
    if (f.device) p.set('device', String(f.device));
    if (f.severity !== '') p.set('severity', f.severity);
    if (f.topic) p.set('topic', f.topic);
    if (f.q) p.set('q', f.q);
    if (f.unknown) p.set('unknown', '1');
    if (f.from) p.set('from', String(Math.floor(f.from)));
    if (f.to) p.set('to', String(Math.floor(f.to)));
    for (const [k, v] of Object.entries(extra)) p.set(k, v);
    return p.toString();
  };
  async function load() {
    setSpan();
    clear(holder).append(el('div', { class: 'spinner' }, t('Loading…')));
    const r = await api.get(`/api/logs?${qs({ limit: 200 })}`);
    table = logTable(r.rows);
    before = r.before;
    more.style.display = before ? '' : 'none';
    clear(holder).append(r.rows.length ? table.node : el('div', { class: 'card', style: 'padding:16px' },
      t('No messages match.'), isAdmin && receiver && !receiver.status?.received ? t(' Nothing received yet — see "Router setup".') : ''));
  }
  more.onclick = async () => {
    const r = await api.get(`/api/logs?${qs({ limit: 200, before })}`);
    table.add(r.rows, false);
    before = r.before;
    more.style.display = before ? '' : 'none';
  };
  let timer = null;
  for (const c of [site, device, severity, unknown, period, fromIn, toIn]) c.addEventListener('change', load);
  for (const c of [topic, q]) c.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(load, 300); });

  // queue 39: while a finger is on the screen (and a moment after) the page
  // is not moved; new lines above the screen are counted on a button that
  // goes up to them
  let touchedAt = 0;
  const touch = () => { touchedAt = Date.now(); };
  for (const e of ['touchstart', 'touchmove', 'touchend']) window.addEventListener(e, touch, { passive: true });
  let unseen = 0;
  const jump = el('button', { class: 'btn sm logs-new', style: 'display:none', onclick: () => { toNewest(); } });
  root.append(jump);
  const page = () => document.scrollingElement || document.documentElement;
  const tableTop = () => holder.getBoundingClientRect().top + page().scrollTop - 10;
  const showJump = () => {
    jump.style.display = unseen ? '' : 'none';
    jump.textContent = `↑ ${tn(unseen, 'new line', 'new lines')}`;
  };
  const toNewest = () => { page().scrollTop = Math.max(0, tableTop()); unseen = 0; showJump(); };
  const onScroll = () => { if (unseen && page().scrollTop <= tableTop() + 5) { unseen = 0; showJump(); } };
  window.addEventListener('scroll', onScroll, { passive: true });

  const off = onWs((ev) => {
    if (ev.type !== 'logs' || pause.checked || !table) return;
    const f = filters();
    const rows = ev.rows.filter((r) => matches(r, f)).reverse();
    if (!rows.length) return;
    if (!holder.querySelector('table')) clear(holder).append(table.node);
    const pg = page();
    const height = pg.scrollHeight, y = pg.scrollTop;
    const below = y > tableTop() + 5; // the newest line is above the screen
    table.add(rows, true);
    const touching = Date.now() - touchedAt < 2000;
    if (follow.checked && !touching) {
      if (below) toNewest(); // back to the newest line
    } else if (below) {
      pg.scrollTop = y + (pg.scrollHeight - height); // what was on screen stays there
      unseen += rows.length;
      showJump();
    }
  });
  window.addEventListener('hashchange', () => {
    off();
    window.removeEventListener('scroll', onScroll);
    for (const e of ['touchstart', 'touchmove', 'touchend']) window.removeEventListener(e, touch);
  }, { once: true });

  function exportAs(format) {
    // the token lives in memory: fetch, then save the blob
    setSpan();
    api.download(`/api/logs/export?${qs({ format })}`).catch((e) => say(e.message));
  }
  await load();
  root.append(digestSection(params.get('device') ? `device=${params.get('device')}` : '')); // SPEC M17.5
  root.append(await sourcesSection()); // queue 61
  root.append(logRulesSection(isAdmin, sites, devices)); // SPEC M17.4
}

// queue 61: when each router last sent a line; the silent ones first, then
// the ones never heard. Open when a router stopped sending.
async function sourcesSection() {
  const box = el('div');
  const r = await api.get('/api/logs/sources').catch(() => null);
  if (!r || !r.receiver || !r.sources.length) return box;
  const LABEL = { silent: ['offline', t('stopped sending')], never: ['unknown', t('never sent')], idle: ['disabled', t('not judged now')], ok: ['online', 'OK'] };
  const order = Object.keys(LABEL);
  const list = [...r.sources].sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state) || (a.lastAt || 0) - (b.lastAt || 0));
  const n = (state) => list.filter((x) => x.state === state).length;
  box.append(el('details', { open: n('silent') > 0, style: 'margin-top:24px' },
    el('summary', { style: 'cursor:pointer' }, el('b', {}, t('Which routers send their log')),
      el('span', { class: 'muted', style: 'font-size:13px' }, ` · ${tf('sending: {a}, stopped: {b}, never sent: {c}', { a: n('ok') + n('idle'), b: n('silent'), c: n('never') })}`)),
    el('p', { class: 'muted', style: 'font-size:12px' }, r.silentHours
      ? tf('Stopped: online, sent its log before, nothing for {h} h (Settings → Logs). Only lines from an address of the router count.', { h: r.silentHours })
      : t('Silence is not watched (Settings → Logs). Only lines from an address of the router count.')),
    el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...['Device', 'Site', 'State', 'Last line'].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...list.map((x) => el('tr', {},
        el('td', { class: 'name' }, el('a', { href: `#/devices/${x.deviceId}` }, x.device)),
        el('td', { class: 'muted' }, x.site || '–'),
        el('td', {}, el('span', { class: `badge ${LABEL[x.state][0]}` }, LABEL[x.state][1])),
        el('td', {}, x.lastAt ? new Date(x.lastAt).toLocaleString() : '–'))))))));
  return box;
}

function receiverChip(rcv) {
  if (!rcv.enabled) return el('span', { class: 'pill', title: 'SYSLOG_PORT=0' }, t('receiver off'));
  const ok = rcv.status.udp === 'listening';
  return el('span', { class: `badge ${ok ? 'online' : 'offline'}`, title: `UDP: ${rcv.status.udp}\nTCP: ${rcv.status.tcp}\n${tf('received {n}, dropped {m}', { n: rcv.status.received, m: rcv.status.dropped })}` },
    el('span', { class: 'dot' }), ok ? tf('receiving on {port}', { port: rcv.port }) : tf('port {port} not open', { port: rcv.port }));
}

// Attack review A7: by default only the addresses of devices are stored
// from. What was refused is shown, with the addresses: a router whose
// address Mayak does not know is found here, not silently lost.
function refusedChip(rcv) {
  const st = rcv.status;
  if (!rcv.enabled || !st || !(st.refused > 0 || st.connectionsRefused > 0)) return null;
  const who = (st.strangers || []).map((x) => tf('{addr}: {n} (last {t})', { addr: x.addr, n: x.messages, t: new Date(x.lastSeen).toLocaleString() }));
  const title = [
    tf('{n} messages came from addresses of no device: counted, not stored.', { n: st.refused }),
    st.connectionsRefused ? tf('{n} TCP connections were closed at once (too many from one address, or from addresses of no device).', { n: st.connectionsRefused }) : '',
    who.length ? [t('Lately from:'), ...who].join('\n') : '',
    t('A router of yours among them? Add the address it sends from to the device (its host), or wait for the next poll: every address on its interfaces counts.'),
    t('Settings → Logs → "Store messages from" changes this.'),
  ].filter(Boolean).join('\n');
  return el('span', { class: 'pill', title }, tf('refused: {n}', { n: st.refused }));
}
