import { t, tf, tn } from '../i18n.js';
// Wi-Fi (SPEC M4.5, the read part): the radios and their SSIDs, the access
// points of a CAPsMAN on this router, the clients with their signal, rates
// and address, the profiles (names only, never a key), and the number of
// clients over 1 hour to 30 days (the sensor tiers).
import { api } from '../api.js';
import { el, clear, duration, rangeLabel } from '../util.js';
import { lineChart } from '../chart.js';
import { radioState } from '../wifistate.js';

const STEP_MS = { '1h': 300000, '6h': 300000, '24h': 300000, '7d': 3600000, '30d': 3600000 };

// how good a client's signal is: [at least, word, colour]
const GRADES = [[-60, 'good', 'var(--green)'], [-70, 'fair', 'var(--amber)'], [-Infinity, 'weak', 'var(--red)']];

const WORD = { good: t('good'), fair: t('fair'), weak: t('weak') };

function signal(v) {
  if (v == null) return el('span', { class: 'muted' }, '–');
  const [, word, color] = GRADES.find(([min]) => v >= min);
  return el('span', {}, `${v} dBm `, el('span', { style: `color:${color};font-size:12px` }, WORD[word]));
}

const dim = (t) => el('span', { class: 'muted', style: 'font-size:12px' }, t);
const table = (heads, rows) => el('div', { class: 'card', style: 'padding:0;overflow-x:auto;margin-bottom:10px' },
  el('table', {}, el('thead', {}, el('tr', {}, ...heads.map((h) => el('th', {}, t(h))))), el('tbody', {}, ...rows)));

function radios(w) {
  if (!w.interfaces.length) return null;
  return table([t('Interface'), 'SSID', t('Band'), t('Frequency'), t('Mode'), t('Security'), t('Clients'), t('State')], w.interfaces.map((i) => el('tr', {},
    el('td', {}, i.name, i.master ? dim(` ${tf('on {name}', { name: i.master })}`) : null),
    el('td', {}, i.ssid || '–'),
    el('td', {}, i.band || '–'),
    el('td', { class: 'mono' }, i.frequency || '–'),
    el('td', {}, i.mode || '–'),
    el('td', {}, i.security || '–', i.configuration ? dim(` · ${i.configuration}`) : null),
    el('td', { class: 'mono' }, String(i.clients)),
    el('td', {}, state(i)))));
}

function state(i) {
  const s = radioState(i);
  if (s === 'off') return dim(t('Disabled'));
  if (s === 'idle') return dim(t('no clients'));
  return el('span', { class: `badge ${s === 'works' ? 'online' : 'offline'}` }, el('span', { class: 'dot' }), s === 'works' ? t('running') : t('not running'));
}

function caps(w) {
  if (!w.caps.length) return null;
  return el('div', {},
    el('div', { style: 'font-weight:600;margin:4px 0 6px' }, t('Access points of this CAPsMAN '), el('span', { class: 'chip' }, String(w.caps.length))),
    table([t('Access point'), t('Address'), t('Model'), t('RouterOS'), t('State')], w.caps.map((c) => el('tr', {},
      el('td', { class: 'name' }, c.deviceId ? el('a', { href: `#/devices/${c.deviceId}` }, c.identity || c.address) : (c.identity || '–'),
        c.deviceId ? null : dim(t(' not in Mayak'))),
      el('td', { class: 'mono' }, c.address || '–'),
      el('td', {}, c.board || '–'),
      el('td', {}, c.version || '–'),
      el('td', {}, c.state || '–')))));
}

function clients(w) {
  if (!w.clients.length) return el('div', { class: 'muted', style: 'margin-bottom:10px' }, t('No clients connected at the last read.'));
  const list = [...w.clients].sort((a, b) => (b.signal ?? -999) - (a.signal ?? -999));
  const body = el('tbody', {});
  const filter = el('input', { type: 'search', placeholder: t('Filter: name, address, MAC, SSID'), style: 'width:260px' });
  const draw = () => {
    const q = filter.value.trim().toLowerCase();
    const rows = list.filter((c) => !q || [c.host, c.ip, c.mac, c.ssid, c.interface].some((v) => (v || '').toLowerCase().includes(q)));
    clear(body).append(...rows.map((c) => el('tr', {},
      el('td', {}, c.host || c.ip || dim(t('unknown')), c.host && c.ip ? dim(` ${c.ip}`) : null),
      el('td', { class: 'mono', style: 'white-space:nowrap' }, c.mac),
      el('td', {}, c.ssid || '–'),
      el('td', {}, c.interface || '–', c.capsman ? dim(' · CAPsMAN') : null),
      el('td', {}, c.band || '–'),
      el('td', { class: 'mono', style: 'white-space:nowrap' }, signal(c.signal)),
      el('td', { class: 'mono', style: 'white-space:nowrap' }, c.txRate || '–', dim(' / '), c.rxRate || '–'),
      el('td', { class: 'mono', style: 'white-space:nowrap' }, duration(c.uptime) || '–'))));
  };
  filter.addEventListener('input', draw);
  draw();
  return el('div', {},
    el('div', { style: 'display:flex;gap:8px;align-items:center;margin:4px 0 6px' },
      el('span', { style: 'font-weight:600' }, t('Clients '), el('span', { class: 'chip' }, String(list.length))),
      list.length > 10 ? filter : null),
    el('div', { class: 'card', style: 'padding:0;overflow-x:auto;margin-bottom:10px' },
      el('table', {}, el('thead', {}, el('tr', {}, ...[t('Client'), 'MAC', 'SSID', t('Interface'), t('Band'), t('Signal'), t('Tx / Rx rate'), t('Connected')].map((h) => el('th', {}, t(h))))), body)));
}

function profiles(w) {
  if (!w.profiles.length) return null;
  return el('details', { style: 'margin-bottom:10px' },
    el('summary', { class: 'muted', style: 'cursor:pointer' }, tf('Profiles ({n})', { n: w.profiles.length })),
    table([t('Profile'), t('Kind'), 'SSID', t('Mode'), t('Authentication')], w.profiles.map((p) => el('tr', {},
      el('td', {}, p.name), el('td', {}, p.kind), el('td', {}, p.ssid || '–'), el('td', {}, p.mode || '–'), el('td', {}, p.auth || '–')))));
}

function history(d) {
  let range = '24h';
  const chart = el('div', {});
  const ranges = el('div', { class: 'chart-tabs', style: 'margin-left:auto' }, ...Object.keys(STEP_MS).map((r) => el('button', {
    class: r === range ? 'active' : '',
    onclick: (e) => { range = r; [...ranges.children].forEach((b) => b.classList.remove('active')); e.target.classList.add('active'); draw(); },
  }, rangeLabel(r))));
  async function draw() {
    clear(chart).append(el('div', { class: 'spinner', style: 'padding:20px' }, t('Loading chart…')));
    try {
      const res = await api.get(`/api/metrics/${d.id}?metric=${encodeURIComponent('sensor:wifi.clients')}&range=${range}`);
      const gapMs = Math.max(15 * 60000, 2.5 * (res.stepMs || STEP_MS[range]));
      clear(chart).append(lineChart(res.points, { color: '#2f81f7', gapMs, unit: '' }));
    } catch (e) {
      clear(chart).append(el('div', { class: 'err' }, e.message));
    }
  }
  draw();
  return el('div', {},
    el('div', { style: 'display:flex;gap:8px;align-items:center;margin-bottom:6px' }, el('span', { style: 'font-weight:600' }, t('Clients over time')), ranges),
    el('div', { class: 'card', style: 'padding:14px' }, chart));
}

// wifiSection: nothing on a device without Wi-Fi (or never read).
export function wifiSection(d) {
  const w = d.wifi;
  if (!w || (!w.interfaces.length && !w.caps.length)) return el('div', {});
  return el('div', {},
    el('h2', { class: 'section', 'data-sec': 'wifi' }, t('Wi-Fi '), el('span', { class: 'chip' }, tn(w.clients.length, 'client', 'clients'))),
    radios(w), caps(w), clients(w), profiles(w), history(d),
    el('div', { class: 'muted', style: 'font-size:12px;margin-top:6px' },
      t('Read every 5 minutes with the polling account; nothing is changed on the router, and Wi-Fi passwords are never read. A client\'s address and name come from this router\'s DHCP leases and ARP table.')));
}
