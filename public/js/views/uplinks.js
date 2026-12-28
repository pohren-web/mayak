import { t, tf } from '../i18n.js';
// Uplinks of a device (SPEC M17.2): the provider links — picked by hand or
// named by their comment — with state, addresses and traffic over the last
// 24 hours and 7 days, summed per hour from the interface counters, and the
// rate of each hour (average and peak) drawn over 24 hours or 7 days. With
// probe targets set (SPEC M16.3) also how well each link carries: loss, delay
// and jitter of the pings out of it, over a day to a year.
import { api } from '../api.js';
import { el, clear, bps, fmtDate } from '../util.js';
import { seriesChart } from '../chart.js';
import { alertText } from './dashboard.js';

const RX = '#3fb950'; const TX = '#2f81f7';
const DELAY = 'var(--purple)'; const JITTER = 'var(--amber)'; const LOST = 'var(--red)';
const QUALITY_RANGES = { '24h': 24, '7d': 168, '30d': 720, '1y': 8760 };

const num = (v) => String(Number(v.toFixed(v < 10 ? 1 : 0)));
const ms = (v) => tf('{n} ms', { n: num(v) });

// qualityText: "loss 0.3% · 24 ms · jitter 3 ms" of a span; null: not probed then
function qualityText(q) {
  if (!q) return null;
  const parts = [];
  if (q.lossPct != null) parts.push(tf('loss {n}%', { n: num(q.lossPct) }));
  if (q.rttMs != null) parts.push(ms(q.rttMs));
  if (q.jitterMs != null) parts.push(tf('jitter {n} ms', { n: num(q.jitterMs) }));
  if (q.silent) parts.push(tf('no answer in {n} of {m} checks', { n: q.silent, m: q.probes }));
  const title = q.rttMs == null ? '' : tf('Pings out of the uplink: from {min} to {max} ms', { min: num(q.rttMinMs ?? q.rttMs), max: num(q.rttMaxMs ?? q.rttMs) });
  return el('div', { class: 'muted', style: 'font-size:12px', title }, parts.join(' · '));
}

export function bytes(n) {
  if (n == null) return '–';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']; let i = 0; let v = n;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${u[i]}`;
}

function sumText(s) {
  if (!s || !s.coveredSeconds) return el('span', { class: 'muted' }, t('not counted yet'));
  return el('div', {},
    el('div', {}, `↓ ${bytes(s.rxBytes)} · ↑ ${bytes(s.txBytes)}`),
    el('div', { class: 'muted', style: 'font-size:12px' }, `${t('avg')} ↓ ${bps(s.rxAvgBps)} ↑ ${bps(s.txAvgBps)} · ${t('peak')} ↓ ${bps(s.rxPeakBps)} ↑ ${bps(s.txPeakBps)}`));
}

function state(u) {
  if (!u.present) return el('span', { class: 'pill' }, t('not on the router'));
  if (u.disabled) return el('span', { class: 'pill' }, t('Disabled'));
  return u.running ? el('span', { class: 'badge online' }, el('span', { class: 'dot' }), t('Up')) : el('span', { class: 'badge offline' }, el('span', { class: 'dot' }), t('Down'));
}

// probeLine: the last ping out of the uplink (SPEC M16.3), when probed
function probeLine(u) {
  const p = u.probe;
  if (!p || !u.running) return null;
  const when = fmtDate(p.at);
  if (p.state === 'answers') return el('div', { class: 'muted', style: 'font-size:12px;margin-top:3px', title: tf('Pinged out of {iface} at {t}', { iface: u.name, t: when }) }, tf('✓ {target} answers ({n}/{m})', { target: p.target, n: p.received, m: p.sent }), p.rttMs == null ? '' : `, ${ms(p.rttMs)}`);
  if (p.state === 'silent') return el('div', { style: 'font-size:12px;margin-top:3px;color:var(--red)', title: tf('Pinged out of {iface} at {t}', { iface: u.name, t: when }) }, tf('✗ no answer — the link runs, the provider is silent ({target})', { target: p.target }));
  return el('div', { class: 'muted', style: 'font-size:12px;margin-top:3px', title: p.error || '' }, tf('ping not possible: {err}', { err: p.error || '–' }));
}

// badly: the uplink is over one of its limits now
function badly(u) {
  if (!u.alerts?.length) return null;
  return el('div', { style: 'margin-top:3px' }, el('span', { class: 'pill', style: 'background:rgba(248,81,73,.15);color:var(--red);white-space:nowrap', title: u.alerts.map(alertText).join('\n') }, t('works badly')));
}

// qualityCharts: the pings of one uplink, delay and jitter above, loss below.
function qualityCharts(d, u) {
  const charts = el('div', {});
  const spans = el('div', { class: 'chart-tabs', style: 'display:inline-flex;margin-left:10px' });
  const label = { '24h': t('24 hours'), '7d': t('7 days'), '30d': t('30 days'), '1y': t('1 year') };
  let asked = 0;
  const draw = async (range) => {
    [...spans.children].forEach((b) => b.classList.toggle('active', b.dataset.span === range));
    const mine = ++asked;
    let res;
    try { res = await api.get(`/api/devices/${d.id}/uplinks/quality?iface=${encodeURIComponent(u.name)}&range=${range}`); } catch (e) { if (mine === asked) clear(charts).append(el('div', { class: 'err' }, e.message)); return; }
    if (mine !== asked) return; // another range was chosen meanwhile
    const to = Date.now(); const from = to - QUALITY_RANGES[range] * 3600000;
    // an hour or a day is drawn at its middle (the one going on: at now)
    const half = range === '24h' ? 0 : res.stepMs / 2;
    const at = (ts) => new Date(Math.min(new Date(ts.replace(' ', 'T') + 'Z').getTime() + half, to)).toISOString().slice(0, 19).replace('T', ' ');
    const pts = (value) => res.points.map((p) => ({ ts: at(p.ts), value: value(p) }));
    const view = { from, to, gapMs: Math.max(15 * 60000, 1.5 * res.stepMs) };
    const pct = (v) => `${num(v)}%`;
    const title = (color, text) => el('span', { style: 'margin-right:14px' }, el('span', { style: `color:${color}` }, '━ '), text);
    clear(charts).append(
      el('div', { class: 'muted', style: 'font-size:12px' }, title(DELAY, t('delay')), title(JITTER, t('jitter: how much it differs from one ping to the next'))),
      seriesChart([{ name: t('delay'), points: pts((p) => p.rttMs), color: DELAY }, { name: t('jitter'), points: pts((p) => p.jitterMs), color: JITTER }], { ...view, height: 130, top: 10, fmt: ms }),
      el('div', { class: 'muted', style: 'font-size:12px;margin-top:8px' }, title(LOST, t('packets lost (100%: nobody answered)'))),
      seriesChart([{ name: t('lost'), points: pts((p) => (p.probes ? (100 * p.silent + (p.probes - p.silent) * (p.lossPct ?? 0)) / p.probes : null)), color: LOST }], { ...view, height: 100, top: 10, fmt: pct }));
  };
  spans.append(...Object.keys(QUALITY_RANGES).map((r) => el('button', { 'data-span': r, onclick: () => draw(r) }, label[r])));
  draw('24h');
  return el('div', {},
    el('div', { style: 'margin:14px 0 4px;font-size:13px;display:flex;align-items:center;flex-wrap:wrap;gap:6px' },
      el('span', { class: 'mono' }, u.name), el('span', {}, t('how well it carries')), spans),
    el('div', { class: 'card', style: 'padding:14px' }, charts));
}

// uplinksSection: a holder that fills itself; canPick — admins choose by hand.
export function uplinksSection(d, canPick) {
  const holder = el('div', {});
  const draw = async () => {
    let v;
    try { v = await api.get(`/api/devices/${d.id}/uplinks`); } catch (e) { clear(holder).append(el('div', { class: 'err' }, e.message)); return; }
    clear(holder);
    const how = v.picked ? (v.picked.length ? t('picked by hand') : t('none picked')) : tf('interfaces whose comment has {words} (or else members of an interface list named so, like WAN)', { words: v.words });
    holder.append(el('h2', { class: 'section', 'data-sec': 'uplinks' }, t('Uplinks '), el('span', { class: 'chip' }, String(v.uplinks.length)),
      el('span', { class: 'muted', style: 'font-size:12px;font-weight:400;margin-left:10px' }, how),
      canPick ? el('button', { class: 'btn ghost sm', style: 'margin-left:10px', onclick: () => pick(v) }, t('Pick…')) : null));
    if (!v.uplinks.length) {
      holder.append(el('div', { class: 'card muted', style: 'padding:14px' },
        tf('No uplink: no interface comment has {words}, and no interface list named so has members (the list is read every 5 minutes).', { words: v.words }), canPick ? ` ${t('Pick the provider links by hand, or add the word to the interface comment on the router.')}` : ''));
      return;
    }
    holder.append(el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Uplink'), t('State'), t('Address'), t('Now'), t('Last 24 hours'), t('Last 7 days')].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...v.uplinks.map((u) => el('tr', {},
        el('td', {}, el('div', { class: 'mono' }, u.name), u.comment ? el('div', { class: 'muted', style: 'font-size:12px' }, u.comment) : null),
        el('td', {}, state(u), badly(u), probeLine(u)),
        el('td', { class: 'mono', style: 'font-size:12px' }, u.addresses.length ? u.addresses.join(', ') : '–'),
        el('td', { style: 'white-space:nowrap' }, u.running ? `↓ ${bps(u.rxBps)} ↑ ${bps(u.txBps)}` : '–'),
        el('td', {}, sumText(u.day), qualityText(u.qualityDay)),
        el('td', {}, sumText(u.week), qualityText(u.qualityWeek))))))));
    // the rate per hour (SPEC M17.2): average over the polled seconds, peak dashed; 24 hours or 7 days
    for (const u of v.uplinks) {
      if (!u.hours.length) { if (u.qualityWeek) holder.append(qualityCharts(d, u)); continue; }
      const chartBox = el('div', {});
      const spans = el('div', { class: 'chart-tabs', style: 'display:inline-flex;margin-left:10px' });
      const drawChart = (span) => {
        [...spans.children].forEach((b) => b.classList.toggle('active', b.dataset.span === span));
        const to = Date.now(); const from = to - (span === '24h' ? 24 : 168) * 3600000;
        // a point in the middle of its hour (the hour going on now: at now)
        const mid = (ts) => Math.min(new Date(ts.replace(' ', 'T') + 'Z').getTime() + 1800000, to);
        const pts = (k) => u.hours.map((h) => ({ ts: new Date(mid(h.ts)).toISOString().slice(0, 19).replace('T', ' '), value: h[k] }));
        clear(chartBox).append(seriesChart([
          { name: t('↓ received'), points: pts('rxAvgBps'), color: RX }, { name: t('↑ sent'), points: pts('txAvgBps'), color: TX },
          { name: t('↓ peak'), points: pts('rxPeakBps'), color: RX, dash: true }, { name: t('↑ peak'), points: pts('txPeakBps'), color: TX, dash: true },
        ], { from, to, height: 150, gapMs: 90 * 60000, fmt: bps }));
      };
      spans.append(...['24h', '7d'].map((sp) => el('button', { 'data-span': sp, onclick: () => drawChart(sp) }, sp === '24h' ? t('24 hours') : t('7 days'))));
      holder.append(el('div', { style: 'margin:14px 0 4px;font-size:13px;display:flex;align-items:center;flex-wrap:wrap;gap:6px' },
        el('span', { class: 'mono' }, u.name), spans,
        el('span', { class: 'muted', style: 'font-size:12px;margin-left:8px' },
          el('span', { style: `color:${RX}` }, t('━ ↓ received')), '  ', el('span', { style: `color:${TX}` }, t('━ ↑ sent')),
          t(' · solid: average of the hour · dashed: its peak'))),
      el('div', { class: 'card', style: 'padding:14px' }, chartBox));
      drawChart('24h');
      if (u.qualityWeek) holder.append(qualityCharts(d, u));
    }
  };

  function pick(v) {
    const names = [...new Set((d.interfaces || []).map((i) => i.name).concat(v.picked || []))].sort();
    const chosen = new Set(v.picked || v.uplinks.map((u) => u.name));
    const byComment = el('input', { type: 'radio', name: 'uplink-how', checked: !v.picked });
    const byHand = el('input', { type: 'radio', name: 'uplink-how', checked: !!v.picked });
    const boxes = names.map((n) => {
      const c = el('input', { type: 'checkbox', checked: chosen.has(n) });
      const iface = (d.interfaces || []).find((i) => i.name === n);
      return { n, c, row: el('label', { class: 'check-inline', style: 'display:flex;margin:3px 0;color:var(--text)' }, c, el('span', { class: 'mono' }, n),
        iface && iface.comment ? el('span', { class: 'muted', style: 'font-size:12px' }, iface.comment) : null) };
    });
    const err = el('div', { class: 'err' });
    const save = async () => {
      err.textContent = '';
      const body = byComment.checked ? { interfaces: null } : { interfaces: boxes.filter((b) => b.c.checked).map((b) => b.n) };
      try { await api.put(`/api/devices/${d.id}/uplinks`, body); overlay.remove(); draw(); } catch (e) { err.textContent = e.message; }
    };
    const box = el('div', { class: 'modal' }, el('h3', {}, tf('Uplinks of {name}', { name: d.name })),
      el('p', { class: 'muted', style: 'font-size:12px' }, t('A setting of Mayak: nothing is changed on the router. A new choice applies from the next poll; the traffic counted so far stays.')),
      el('label', { class: 'check-inline', style: 'display:flex;color:var(--text)' }, byComment, tf('By comment ({words}; Settings → Monitoring), or else by an interface list named so', { words: v.words })),
      el('label', { class: 'check-inline', style: 'display:flex;margin-top:8px;color:var(--text)' }, byHand, t('These interfaces:')),
      el('div', { style: 'max-height:260px;overflow:auto;margin:6px 0 0 24px' }, ...boxes.map((b) => b.row)),
      err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
        el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
        el('button', { class: 'btn', onclick: save }, t('Save'))));
    for (const b of boxes) b.c.addEventListener('change', () => { byHand.checked = true; });
    const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
    document.body.append(overlay);
  }

  draw();
  return holder;
}
