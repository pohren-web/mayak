import { t } from '../i18n.js';
// Traffic history of an interface (SPEC M3.5): received and sent over 1 hour
// to 30 days, from the minute rows (1h, 6h), 5-minute rows (24h) or hourly
// rows (7d, 30d); above the minute rows the peak minute is drawn dashed.
import { api } from '../api.js';
import { el, clear, bps, rangeLabel } from '../util.js';
import { seriesChart } from '../chart.js';

const RX = '#3fb950'; const TX = '#2f81f7';
const RANGES = { '1h': 1, '6h': 6, '24h': 24, '7d': 168, '30d': 720 };

// trafficSection: a holder that fills itself; nothing when the device has no
// traffic history yet.
export function trafficSection(d) {
  const holder = el('div', {});
  (async () => {
    const names = await api.get(`/api/traffic/${d.id}/interfaces`).catch(() => []);
    if (!names.length) return;
    // first the uplinks, then running ports, then the rest
    const byName = Object.fromEntries((d.interfaces || []).map((i) => [i.name, i]));
    const rank = (n) => (byName[n]?.uplink ? 0 : byName[n]?.running ? 1 : 2);
    names.sort((a, b) => rank(a) - rank(b) || a.localeCompare(b, undefined, { numeric: true }));
    let iface = names[0]; let range = '24h';
    const pick = el('select', { onchange: (e) => { iface = e.target.value; draw(); } },
      ...names.map((n) => el('option', { value: n }, byName[n]?.comment ? `${n} — ${byName[n].comment}` : n)));
    const ranges = el('div', { class: 'chart-tabs', style: 'margin-left:auto' }, ...Object.keys(RANGES).map((r) => el('button', {
      class: r === range ? 'active' : '',
      onclick: (e) => { range = r; [...ranges.children].forEach((b) => b.classList.remove('active')); e.target.classList.add('active'); draw(); },
    }, rangeLabel(r))));
    const chart = el('div', {});
    const note = el('span', { class: 'muted', style: 'font-size:12px' });
    async function draw() {
      clear(chart).append(el('div', { class: 'spinner', style: 'padding:20px' }, t('Loading chart…')));
      try {
        const res = await api.get(`/api/traffic/${d.id}?iface=${encodeURIComponent(iface)}&range=${range}`);
        const to = Date.now(); const from = to - RANGES[range] * 3600000;
        const pts = (k) => res.points.map((p) => ({ ts: p.ts, value: p[k] }));
        const peaks = res.points.some((p) => p.rxPeak != null);
        clear(chart).append(seriesChart([
          { points: pts('rx'), color: RX }, { points: pts('tx'), color: TX },
          ...(peaks ? [{ points: pts('rxPeak'), color: RX, dash: true }, { points: pts('txPeak'), color: TX, dash: true }] : []),
        ], { from, to, height: 170, gapMs: Math.max(3 * 60000, 2.5 * res.stepMs), fmt: bps }));
        note.textContent = peaks ? t(' · solid: average · dashed: the busiest minute') : t(' · average of each minute');
      } catch (e) {
        clear(chart).append(el('div', { class: 'err' }, e.message));
      }
    }
    holder.append(el('h2', { class: 'section', 'data-sec': 'traffic' }, t('Traffic history')),
      el('div', { style: 'display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px' }, pick,
        el('span', { class: 'muted', style: 'font-size:12px' },
          el('span', { style: `color:${RX}` }, t('━ ↓ received')), '  ', el('span', { style: `color:${TX}` }, t('━ ↑ sent')), note),
        ranges),
      el('div', { class: 'card', style: 'padding:14px' }, chart));
    draw();
  })();
  return holder;
}
