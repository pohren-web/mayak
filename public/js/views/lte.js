import { t, tf } from '../i18n.js';
// LTE (SPEC M4.8, the read part): each LTE interface as last read — the
// provider, the cell, the radio — with how good each signal number is, the
// data moved this month, and the history of each signal reading over 1 hour
// to 30 days (the sensor tiers).
import { api } from '../api.js';
import { el, clear, rangeLabel } from '../util.js';
import { lineChart } from '../chart.js';
import { lteWorks } from '../wifistate.js';

const READINGS = [
  ['rsrp', 'RSRP', ' dBm', '#3fb950'],
  ['sinr', 'SINR', ' dB', '#2f81f7'],
  ['rsrq', 'RSRQ', ' dB', '#d29922'],
  ['rssi', 'RSSI', ' dBm', '#a371f7'],
];
const STEP_MS = { '1h': 300000, '6h': 300000, '24h': 300000, '7d': 3600000, '30d': 3600000 };

// how good a reading is, by the usual LTE bands: [at least, word, colour]
const GRADES = {
  rsrp: [[-80, 'excellent', 'var(--green)'], [-90, 'good', 'var(--green)'], [-100, 'fair', 'var(--amber)'], [-Infinity, 'poor', 'var(--red)']],
  sinr: [[20, 'excellent', 'var(--green)'], [13, 'good', 'var(--green)'], [0, 'fair', 'var(--amber)'], [-Infinity, 'poor', 'var(--red)']],
  rsrq: [[-10, 'excellent', 'var(--green)'], [-15, 'good', 'var(--green)'], [-20, 'fair', 'var(--amber)'], [-Infinity, 'poor', 'var(--red)']],
  rssi: [[-65, 'excellent', 'var(--green)'], [-75, 'good', 'var(--green)'], [-85, 'fair', 'var(--amber)'], [-Infinity, 'poor', 'var(--red)']],
};

const WORD = { excellent: t('excellent'), good: t('good'), fair: t('fair'), poor: t('poor') };

function graded(k, v, unit) {
  if (v == null) return el('span', { class: 'muted' }, '–');
  const [, word, color] = GRADES[k].find(([min]) => v >= min);
  return el('span', {}, `${v}${unit} `, el('span', { style: `color:${color};font-size:12px` }, WORD[word]));
}

export function bytes(n) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; let v = n;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i += 1; }
  return `${v.toFixed(i ? 1 : 0)} ${u[i]}`;
}

// planCard: all LTE data this month against the device's limit (set here by
// admins; Mayak only warns, the router is not touched) — the webhooks that
// take lte.limit are told at the warning share and at the limit.
function planCard(d) {
  const admin = ['admin', 'superadmin'].includes((api.user() || {}).role);
  const body = el('div', {}, el('span', { class: 'muted' }, '…'));
  function show(u) {
    const used = u.rxBytes + u.txBytes;
    const parts = [el('div', {}, el('b', {}, bytes(used)), el('span', { class: 'muted', style: 'font-size:12px' }, ` ${tf('since {t}', { t: `${u.month}-01` })}`))];
    if (u.limitMb) {
      const pct = Math.min(100, (used / (u.limitMb * 1e6)) * 100);
      const color = used >= u.limitMb * 1e6 ? 'var(--red)' : pct >= u.warnPct ? 'var(--amber)' : 'var(--green)';
      parts.push(el('div', { style: 'height:8px;border-radius:4px;background:var(--border);margin:8px 0 4px;overflow:hidden' },
        el('div', { style: `height:100%;width:${pct.toFixed(1)}%;background:${color}` })),
      el('div', { class: 'muted', style: 'font-size:12px' }, tf('{pct}% of {limit} · warning at {warn}%', { pct: pct.toFixed(0), limit: bytes(u.limitMb * 1e6), warn: u.warnPct })));
    } else {
      parts.push(el('div', { class: 'muted', style: 'font-size:12px;margin-top:4px' }, t('No monthly limit set.')));
    }
    if (admin) parts.push(editor(u));
    clear(body).append(...parts);
  }
  function editor(u) {
    const limit = el('input', { type: 'number', min: '0.001', step: 'any', placeholder: t('none'), value: u.limitMb ? String(u.limitMb / 1000) : '', style: 'width:90px' });
    const warn = el('input', { type: 'number', min: '1', max: '100', value: String(u.warnPct || 80), style: 'width:60px' });
    const msg = el('span', { class: 'muted', style: 'font-size:12px' });
    const save = async () => {
      const gb = limit.value.trim();
      try {
        show(await api.put(`/api/devices/${d.id}/lte`, { limitMb: gb === '' ? null : Math.round(Number(gb) * 1000), warnPct: Number(warn.value) || 80 }));
      } catch (e) { msg.textContent = e.message; }
    };
    return el('div', { style: 'display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-top:10px;font-size:13px' },
      t('Limit'), limit, t('GB a month, warn at'), warn, '%',
      el('button', { class: 'btn sm', onclick: save }, t('Save')), msg);
  }
  api.get(`/api/devices/${d.id}/lte`).then(show).catch((e) => { clear(body).append(el('span', { class: 'err' }, e.message)); });
  return el('div', { class: 'card', style: 'padding:14px;margin-bottom:10px' },
    el('div', { style: 'font-weight:600;margin-bottom:6px' }, t('LTE data this month')), body);
}

// lteSection: nothing on a device without LTE (or never read).
export function lteSection(d) {
  const list = d.lte || [];
  if (!list.length) return el('div', {});
  const cards = list.map((m) => {
    const month = el('span', {}, el('span', { class: 'muted' }, '…'));
    api.get(`/api/traffic/${d.id}/month?iface=${encodeURIComponent(m.name)}`)
      .then((r) => { clear(month).append(`${bytes(r.rxBytes + r.txBytes)} `, el('span', { class: 'muted', style: 'font-size:12px' }, `↓ ${bytes(r.rxBytes)} · ↑ ${bytes(r.txBytes)} ${tf('since {t}', { t: `${r.month}-01` })}`)); })
      .catch(() => { clear(month).append('–'); });
    const kv = (k, v) => el('div', {}, el('div', { class: 'muted', style: 'font-size:12px' }, k), el('div', {}, v || '–'));
    return el('div', { class: 'card', style: 'padding:14px;margin-bottom:10px' },
      el('div', { style: 'font-weight:600;margin-bottom:8px' }, m.name, m.name !== m.port ? el('span', { class: 'muted', style: 'font-size:12px;font-weight:400' }, ` (${m.port})`) : null,
        el('span', { class: `badge ${lteWorks(m.registration) ? 'online' : 'offline'}`, style: 'margin-left:8px' }, el('span', { class: 'dot' }), t(m.registration || 'unknown'))),
      el('div', { style: 'display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px' },
        kv(t('Operator'), m.operator), kv(t('Technology'), m.technology), kv(t('Band'), m.band), kv(t('Cell'), [m.cellId, m.phyCellId && `PCI ${m.phyCellId}`].filter(Boolean).join(' · ')),
        ...READINGS.map(([k, label, unit]) => kv(label, graded(k, m[k], unit))),
        kv(t('This month'), month)));
  });
  cards.push(planCard(d));

  let port = list[0].port; let reading = 'rsrp'; let range = '24h';
  const chart = el('div', {});
  const pick = list.length > 1 ? el('select', { onchange: (e) => { port = e.target.value; draw(); } },
    ...list.map((m) => el('option', { value: m.port }, m.name))) : null;
  const tabs = el('div', { class: 'chart-tabs' }, ...READINGS.map(([k, label]) => el('button', {
    class: k === reading ? 'active' : '',
    onclick: (e) => { reading = k; [...tabs.children].forEach((b) => b.classList.remove('active')); e.target.classList.add('active'); draw(); },
  }, label)));
  const ranges = el('div', { class: 'chart-tabs', style: 'margin-left:auto' }, ...Object.keys(STEP_MS).map((r) => el('button', {
    class: r === range ? 'active' : '',
    onclick: (e) => { range = r; [...ranges.children].forEach((b) => b.classList.remove('active')); e.target.classList.add('active'); draw(); },
  }, rangeLabel(r))));
  async function draw() {
    const [, , unit, color] = READINGS.find(([k]) => k === reading);
    clear(chart).append(el('div', { class: 'spinner', style: 'padding:20px' }, t('Loading chart…')));
    try {
      const res = await api.get(`/api/metrics/${d.id}?metric=${encodeURIComponent(`sensor:lte.${port}.${reading}`)}&range=${range}`);
      const gapMs = Math.max(15 * 60000, 2.5 * (res.stepMs || STEP_MS[range]));
      clear(chart).append(lineChart(res.points, { color, gapMs, unit }));
    } catch (e) {
      clear(chart).append(el('div', { class: 'err' }, e.message));
    }
  }
  draw();
  return el('div', {},
    el('h2', { class: 'section', 'data-sec': 'lte' }, 'LTE ', el('span', { class: 'chip' }, String(list.length))),
    ...cards,
    el('div', { style: 'display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px' }, pick, tabs, ranges),
    el('div', { class: 'card', style: 'padding:14px' }, chart),
    el('div', { class: 'muted', style: 'font-size:12px;margin-top:6px' },
      t('Read every 5 minutes with the polling account; nothing is changed on the router. The month counts what the polls saw: a lower bound, the provider\'s own counter may be a little higher.')));
}
