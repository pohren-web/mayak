import { t } from '../i18n.js';
// SFP optics (SPEC M3.5): each module as last read — what it is, the light
// it receives and sends, its temperature, supply and laser current — and
// the history of each reading over 1 hour to 30 days (the sensor tiers:
// 5-minute rows up to 24 hours, hourly rows above).
import { api } from '../api.js';
import { el, clear, rangeLabel } from '../util.js';
import { lineChart } from '../chart.js';

const READINGS = [
  ['rx', t('Rx'), ' dBm', 'rxPower', '#3fb950'],
  ['tx', t('Tx'), ' dBm', 'txPower', '#2f81f7'],
  ['temp', t('Temp'), '°', 'temp', '#d29922'],
  ['volt', t('Supply'), ' V', 'voltage', '#a371f7'],
  ['bias', t('Bias'), ' mA', 'biasMa', '#db61a2'],
];
const STEP_MS = { '1h': 300000, '6h': 300000, '24h': 300000, '7d': 3600000, '30d': 3600000 };

const num = (v, digits, unit) => (v == null ? '–' : `${v.toFixed(digits)}${unit}`);

// sfpSection: nothing on a device without modules (or never read).
export function sfpSection(d) {
  const mods = d.sfp || [];
  if (!mods.length) return el('div', {});
  const rows = mods.map((m) => el('tr', {},
    el('td', {}, m.name, m.name !== m.port ? el('span', { class: 'muted', style: 'font-size:12px' }, ` (${m.port})`) : null),
    el('td', {}, [m.vendor, m.partNumber].filter(Boolean).join(' ') || '–',
      m.wavelength ? el('span', { class: 'muted', style: 'font-size:12px' }, ` · ${m.wavelength}`) : null),
    el('td', { class: 'mono' }, m.rxLoss
      ? el('span', { style: 'color:var(--red)', title: t('The module receives no light (rx-los): fibre, connector or the far end') }, t('no light'))
      : num(m.rxPower, 2, ' dBm')),
    el('td', { class: 'mono' }, num(m.txPower, 2, ' dBm')),
    el('td', { class: 'mono' }, num(m.temp, 1, ' °C')),
    el('td', { class: 'mono' }, num(m.voltage, 2, ' V')),
    el('td', { class: 'mono' }, num(m.biasMa, 1, ' mA'))));
  const table = el('div', { class: 'card', style: 'padding:0;overflow-x:auto;margin-bottom:10px' },
    el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Port'), t('Module'), t('Rx'), t('Tx'), t('Temperature'), t('Supply'), t('Laser bias')].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...rows)));

  let port = mods[0].port; let reading = 'rx'; let range = '24h';
  const chart = el('div', {});
  const pick = el('select', { onchange: (e) => { port = e.target.value; draw(); } },
    ...mods.map((m) => el('option', { value: m.port }, m.name)));
  const tabs = el('div', { class: 'chart-tabs' }, ...READINGS.map(([k, label]) => el('button', {
    class: k === reading ? 'active' : '',
    onclick: (e) => { reading = k; [...tabs.children].forEach((b) => b.classList.remove('active')); e.target.classList.add('active'); draw(); },
  }, label)));
  const ranges = el('div', { class: 'chart-tabs', style: 'margin-left:auto' }, ...Object.keys(STEP_MS).map((r) => el('button', {
    class: r === range ? 'active' : '',
    onclick: (e) => { range = r; [...ranges.children].forEach((b) => b.classList.remove('active')); e.target.classList.add('active'); draw(); },
  }, rangeLabel(r))));
  async function draw() {
    const [, , unit, , color] = READINGS.find(([k]) => k === reading);
    clear(chart).append(el('div', { class: 'spinner', style: 'padding:20px' }, t('Loading chart…')));
    try {
      const res = await api.get(`/api/metrics/${d.id}?metric=${encodeURIComponent(`sensor:sfp.${port}.${reading}`)}&range=${range}`);
      const gapMs = Math.max(15 * 60000, 2.5 * (res.stepMs || STEP_MS[range]));
      clear(chart).append(lineChart(res.points, { color, gapMs, unit }));
    } catch (e) {
      clear(chart).append(el('div', { class: 'err' }, e.message));
    }
  }
  draw();
  return el('div', {},
    el('h2', { class: 'section', 'data-sec': 'sfp' }, t('SFP optics '), el('span', { class: 'chip' }, String(mods.length))),
    table,
    el('div', { style: 'display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px' }, pick, tabs, ranges),
    el('div', { class: 'card', style: 'padding:14px' }, chart),
    el('div', { class: 'muted', style: 'font-size:12px;margin-top:6px' }, t('Read every 5 minutes with the polling account; nothing is changed on the router.')));
}
