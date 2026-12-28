import { t, tf } from '../i18n.js';
// The state of the router itself (queue 63-66): flash memory, clock and NTP,
// how full its DHCP pools are, its tunnels - which of them are watched is
// chosen here - and, for admins, the accounts on it. As last read; nothing
// is asked of the router by opening the page.
import { api } from '../api.js';
import { el, clear } from '../util.js';
import { seriesChart } from '../chart.js';

const size = (b) => (b >= 1048576 ? `${(b / 1048576).toFixed(b < 10485760 ? 1 : 0)} MiB` : `${Math.round(b / 1024)} KiB`);

// spanText: seconds in words, the two largest units.
export function spanText(s) {
  const parts = [[86400, t('d')], [3600, t('h')], [60, t('min')], [1, t('s')]];
  const out = []; let left = Math.abs(Math.round(s));
  for (const [n, unit] of parts) {
    if (left >= n && out.length < 2) { out.push(`${Math.floor(left / n)} ${unit}`); left %= n; }
  }
  return out.join(' ') || `0 ${t('s')}`;
}

export const RIGHTS = { full: t('full'), write: t('write'), read: t('read only'), '': '?' };

function clockText(c) {
  const lines = [];
  if (c.offset != null) {
    lines.push(Math.abs(c.offset) <= 2 ? t('exact') : tf(c.offset > 0 ? '{t} ahead' : '{t} behind', { t: spanText(c.offset) }));
  }
  if (c.ntpEnabled != null) lines.push(c.ntpEnabled ? `NTP: ${c.ntpStatus || t('on')}` : t('NTP is off'));
  return lines.join(' · ');
}

const kv = (k, v) => el('div', {}, el('div', { class: 'muted', style: 'font-size:12px' }, k), el('div', {}, v));
const readAt = (ms) => tf('read {t}', { t: new Date(ms).toLocaleString() });

// soon: about when it is full, going on as in the last weeks (queue 72)
const soon = (series, name, text) => {
  const at = series.find((x) => x.name === name)?.runsOut;
  return at ? el('div', { style: 'font-size:12px;color:var(--amber)' }, text({ date: new Date(`${at}T12:00:00`).toLocaleDateString() })) : null;
};

// fillingCharts: free flash memory and the pools over a month or a year,
// asked for when opened.
function fillingCharts(d) {
  const box = el('div', {});
  let range = '30d';
  const DAYS = { '30d': 30, '1y': 365 };
  const tabs = el('div', { class: 'chart-tabs' }, ...Object.keys(DAYS).map((r) => el('button', { class: r === range ? 'active' : '',
    onclick: (e) => { range = r; [...tabs.children].forEach((b) => b.classList.toggle('active', b === e.target)); draw(); } }, r === '1y' ? t('a year') : t('30 days'))));
  async function draw() {
    try {
      const v = await api.get(`/api/devices/${d.id}/state/history?range=${range}`);
      const to = Date.now(); const from = to - DAYS[range] * 86400000;
      clear(box).append(...v.series.map((x) => el('div', { style: 'margin-top:12px' },
        el('div', { style: 'font-size:13px;margin-bottom:4px' }, x.name ? tf('DHCP pool {name}', { name: x.name }) : t('Free flash memory')),
        seriesChart([{ points: x.points, color: x.name ? '#d29922' : '#2f81f7' }], { from, to, height: 130, top: x.total, gapMs: 2.5 * x.stepHours * 3600000, fmt: x.name ? (n) => `${Math.round(n)}%` : size }))));
    } catch (e) { clear(box).append(el('div', { class: 'err' }, e.message)); }
  }
  let drawn = false;
  return el('details', { style: 'margin-top:12px', ontoggle: () => { if (!drawn) { drawn = true; draw(); } } },
    el('summary', { style: 'cursor:pointer;font-size:13px' }, t('Over time')), el('div', { style: 'margin-top:8px' }, tabs), box);
}

function healthCard(d, s, series) {
  const items = [];
  if (s.storage) {
    items.push(kv(t('Free flash memory'), [`${size(s.storage.free)} / ${size(s.storage.total)}`, soon(series, '', (v) => tf('going on like this, used up about {date}', v))]));
    if (s.storage.badBlocks != null) items.push(kv(t('Bad flash blocks'), `${s.storage.badBlocks}%`));
  }
  if (s.clock) items.push(kv(t('Clock against Mayak'), clockText(s.clock)));
  for (const p of s.pools || []) {
    const pct = Math.floor((p.used / p.total) * 100);
    items.push(kv(tf('DHCP pool {name}', { name: p.name }), el('span', { title: p.servers.join(', ') }, `${pct}% (${p.used} / ${p.total})`, soon(series, p.name, (v) => tf('going on like this, full about {date}', v)))));
  }
  if (!items.length) return [];
  return [el('h2', { class: 'section', 'data-sec': 'state' }, t('State of the router')),
    el('div', { class: 'card', style: 'padding:14px' },
      el('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px' }, ...items),
      s.storage || s.pools?.length ? fillingCharts(d) : null)];
}

export function tunnelState(x) {
  const badge = el('span', { class: `badge ${x.up ? 'online' : 'offline'}` }, el('span', { class: 'dot' }), x.up ? t('Up') : t('Down'));
  const note = x.kind === 'wireguard'
    ? (x.handshakeS == null ? t('no handshake yet') : tf('last handshake {t} before it was read', { t: spanText(x.handshakeS) }))
    : (x.phase || '');
  return [badge, el('div', { class: 'muted', style: 'font-size:12px;margin-top:3px' }, note)];
}

function tunnelsCard(d, s, canPick, redraw) {
  const list = s.tunnels || [];
  const gone = s.watched.filter((id) => !list.some((x) => x.id === id));
  if (!list.length && !gone.length) return [];
  const err = el('div', { class: 'err' });
  const watch = async (id, on) => {
    err.textContent = '';
    try {
      redraw(await api.put(`/api/devices/${d.id}/tunnels`, { watch: on ? [...s.watched, id] : s.watched.filter((x) => x !== id) }));
    } catch (e) { err.textContent = e.message; }
  };
  const box = (id, name) => el('input', { type: 'checkbox', checked: s.watched.includes(id), disabled: !canPick, 'aria-label': tf('Watch {name}', { name }), onchange: (e) => watch(id, e.target.checked) });
  return [el('h2', { class: 'section', 'data-sec': 'tunnels' }, t('Tunnels'), ' ', el('span', { class: 'chip' }, String(list.length))),
    el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Watch'), t('Tunnel'), t('Kind'), t('State')].map((h) => el('th', {}, h)))),
      el('tbody', {},
        ...list.map((x) => el('tr', {},
          el('td', { style: 'width:70px' }, box(x.id, x.name)),
          el('td', {}, x.name, el('div', { class: 'muted mono', style: 'font-size:12px' }, x.detail)),
          el('td', {}, x.kind === 'ipsec' ? 'IPsec' : 'WireGuard'),
          el('td', {}, ...tunnelState(x)))),
        ...gone.map((id) => el('tr', {}, el('td', {}, box(id, id)), el('td', { class: 'mono' }, id), el('td', {}, '–'), el('td', { class: 'muted' }, t('not on the router')))))),
    err,
    el('p', { class: 'muted', style: 'font-size:12px;margin:10px 14px' },
      el('a', { href: '#/tunnels' }, t('Tunnels of every router →')), ' ',
      t('A watched tunnel is read at every poll; the webhooks that take tunnel.down and tunnel.up are told when it stops and works again. '),
      t('WireGuard has no "connected": it counts as up while the last handshake is under 5 minutes old. Watch only tunnels with a persistent keepalive — a phone that sleeps looks down.')))];
}

function accountsCard(s) {
  if (!s.accounts) return [];
  return [el('h2', { class: 'section', 'data-sec': 'accounts' }, t('Accounts on the router'), ' ', el('span', { class: 'chip' }, String(s.accounts.length))),
    el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Account'), t('Group'), t('Rights'), t('Signs in from'), t('Last sign-in')].map((h) => el('th', {}, h)))),
      el('tbody', {}, ...s.accounts.map((a) => el('tr', { style: a.disabled ? 'opacity:.55' : '' },
        el('td', {}, el('span', { class: 'mono' }, a.name), a.disabled ? el('span', { class: 'pill', style: 'margin-left:6px' }, t('disabled')) : null,
          a.comment ? el('div', { class: 'muted', style: 'font-size:12px' }, a.comment) : null),
        el('td', {}, a.group || '–'), el('td', {}, RIGHTS[a.rights] ?? a.rights),
        el('td', { class: 'mono', style: 'font-size:12px' }, a.addresses.length ? a.addresses.join(', ') : t('any address')),
        el('td', { style: 'font-size:12px' }, a.lastLogin || t('none recorded')))))),
    el('p', { class: 'muted', style: 'font-size:12px;margin:10px 14px' }, `${t('Names and rights only: passwords are never read.')} ${readAt(s.accountsAt)}`))];
}

// routerStateSection: a holder that fills itself; canPick - admins choose
// the tunnels watched (a setting of Mayak, not a change on the router).
export function routerStateSection(d, canPick) {
  const holder = el('div', {});
  let series = [];
  const draw = (s) => {
    clear(holder).append(...healthCard(d, s, series), ...tunnelsCard(d, s, canPick, draw), ...accountsCard(s));
  };
  Promise.all([api.get(`/api/devices/${d.id}/state`), api.get(`/api/devices/${d.id}/state/history`).catch(() => ({ series: [] }))])
    .then(([s, h]) => { series = h.series; draw(s); }).catch((e) => { clear(holder).append(el('div', { class: 'err' }, e.message)); });
  return holder;
}
