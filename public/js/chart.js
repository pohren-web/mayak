import { t } from './i18n.js';
// Minimal dependency-free line chart as inline SVG. Draws against real time and
// breaks the line where sampling stopped (a gap is drawn as a gap).
import { el } from './util.js';

export function svgNode(name, attrs) {
  const n = document.createElementNS('http://www.w3.org/2000/svg', name);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
  return n;
}

// fitted: a chart drawn for the width it gets - its letters keep their shape
// on a phone as on a wide screen - and drawn again when that changes.
function fitted(height, draw) {
  const box = el('div', { style: `height:${height}px` });
  let w = 0;
  new ResizeObserver(() => {
    const got = Math.round(box.clientWidth);
    if (got > 0 && got !== w) { w = got; box.replaceChildren(draw(w)); }
  }).observe(box);
  return box;
}

export function lineChart(points, opts = {}) { return fitted(opts.height || 180, (w) => drawLine(points, w, opts)); }

function drawLine(points, w, { height = 180, color = '#2f81f7', unit = '', gapMs = 15 * 60000 } = {}) {
  const h = height; const padL = 40; const padB = 22; const padT = 10; const padR = 10;
  if (!points || points.length === 0) {
    return el('div', { class: 'muted center', style: `height:${h}px;display:grid;place-items:center` }, t('No data for this range'));
  }
  const parsed = points.map((p) => ({ t: new Date(p.ts.replace(' ', 'T') + 'Z').getTime(), v: p.value }));
  const t0 = parsed[0].t; const t1 = parsed[parsed.length - 1].t || t0 + 1;
  // a level in dB has no zero to stand on: from -110 to 1 dBm its line is flat
  const fit = unit.trim().startsWith('dB');
  const vmax = fit ? Math.max(...parsed.map((p) => p.v)) + 1 : Math.max(...parsed.map((p) => p.v), 1);
  const vmin = fit ? Math.min(...parsed.map((p) => p.v)) - 1 : Math.min(...parsed.map((p) => p.v), 0);
  const span = (vmax - vmin) || 1;
  const x = (t) => padL + ((t - t0) / ((t1 - t0) || 1)) * (w - padL - padR);
  const y = (v) => padT + (1 - (v - vmin) / span) * (h - padT - padB);

  // build path with gaps
  let d = ''; let prev = null;
  for (const p of parsed) {
    if (prev && p.t - prev.t > gapMs) d += ` M ${x(p.t).toFixed(1)} ${y(p.v).toFixed(1)}`;
    else d += `${d ? ' L' : 'M'} ${x(p.t).toFixed(1)} ${y(p.v).toFixed(1)}`;
    prev = p;
  }
  const svg = svgNode('svg', { viewBox: `0 0 ${w} ${h}`, class: 'chart', preserveAspectRatio: 'none' });
  // gridlines + labels
  for (let i = 0; i <= 4; i++) {
    const gv = vmin + (span * i) / 4; const gy = y(gv);
    svg.append(svgNode('line', { x1: padL, x2: w - padR, y1: gy, y2: gy, stroke: 'var(--border)', 'stroke-width': 1 }));
    const lbl = svgNode('text', { x: 4, y: gy + 3, fill: 'var(--text-faint)', 'font-size': 10 });
    lbl.textContent = gv.toFixed(span / 4 < 1 ? 1 : 0) + unit; // small values: five different marks, not "1% 1% 1% 0% 0%" (T14)
    svg.append(lbl);
  }
  svg.append(svgNode('path', { d, fill: 'none', stroke: color, 'stroke-width': 2, 'vector-effect': 'non-scaling-stroke' }));
  // Isolated samples (the first poll, or a lone point between gaps) have no
  // segment to draw — mark each one so it is still visible.
  parsed.forEach((p, i) => {
    const prevGap = i === 0 || p.t - parsed[i - 1].t > gapMs;
    const nextGap = i === parsed.length - 1 || parsed[i + 1].t - p.t > gapMs;
    if (!(prevGap && nextGap)) return;
    svg.append(svgNode('circle', { cx: parsed.length === 1 ? w - padR : x(p.t), cy: y(p.v), r: 3, fill: color }));
  });
  return svg;
}

// seriesChart: several lines over one fixed time window [from, to] (ms), so
// "24 hours" is always a day wide even when hours are missing. series:
// [{ points: [{ ts, value }], color, dash }]; a value null is not drawn; a
// gap longer than gapMs breaks the line. top: the axis goes at least so high. fmt labels the y axis; the x axis
// gets a few local-time ticks.
// A series with a name is told under the pointer (readout), by its own fmt.
export function seriesChart(series, opts) { return fitted(opts.height || 160, (w) => drawSeries(series, w, opts)); }

function drawSeries(series, w, { from, to, height = 160, top = 1, gapMs = 90 * 60000, fmt = (v) => String(Math.round(v)) }) {
  const h = height; const padL = 64; const padB = 20; const padT = 8; const padR = 10;
  const parse = (p) => ({ t: new Date(p.ts.replace(' ', 'T') + 'Z').getTime(), v: p.value });
  const all = series.map((s) => ({ ...s, pts: s.points.map(parse).filter((p) => p.v != null && p.t >= from && p.t <= to) }));
  if (!all.some((s) => s.pts.length)) {
    return el('div', { class: 'muted center', style: `height:${h}px;display:grid;place-items:center` }, t('No data for this range'));
  }
  const vmax = Math.max(...all.flatMap((s) => s.pts.map((p) => p.v)), top);
  const x = (t) => padL + ((t - from) / ((to - from) || 1)) * (w - padL - padR);
  const y = (v) => padT + (1 - v / vmax) * (h - padT - padB);
  const svg = svgNode('svg', { viewBox: `0 0 ${w} ${h}`, class: 'chart', preserveAspectRatio: 'none' });
  for (let i = 0; i <= 4; i++) {
    const gy = y((vmax * i) / 4);
    svg.append(svgNode('line', { x1: padL, x2: w - padR, y1: gy, y2: gy, stroke: 'var(--border)', 'stroke-width': 1 }));
    const lbl = svgNode('text', { x: 4, y: gy + 3, fill: 'var(--text-faint)', 'font-size': 10 });
    lbl.textContent = fmt((vmax * i) / 4);
    svg.append(lbl);
  }
  // x ticks: every 6 hours for a day, every day for longer; ten at most, and
  // no more than there is room for
  const day = to - from > 36 * 3600000;
  const ticks = Math.max(2, Math.min(10, Math.floor((w - padL - padR) / 60)));
  const step = day ? 86400000 * Math.max(1, Math.ceil((to - from) / 86400000 / ticks)) : 6 * 3600000;
  const first = new Date(from); first.setMinutes(0, 0, 0);
  if (day) first.setHours(0); else first.setHours(Math.ceil(first.getHours() / 6) * 6);
  for (let t = first.getTime(); t <= to; t += step) {
    if (t < from) continue;
    const tx = x(t);
    svg.append(svgNode('line', { x1: tx, x2: tx, y1: padT, y2: h - padB, stroke: 'var(--border)', 'stroke-width': 1, 'stroke-dasharray': '2 4' }));
    if (tx > w - 44) continue; // its text would be cut off
    const lbl = svgNode('text', { x: tx + 3, y: h - 6, fill: 'var(--text-faint)', 'font-size': 10 });
    const d = new Date(t);
    lbl.textContent = day ? d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' }) : `${String(d.getHours()).padStart(2, '0')}:00`;
    svg.append(lbl);
  }
  for (const s of all) {
    let d = ''; let prev = null;
    for (const p of s.pts) {
      d += `${!prev || p.t - prev.t > gapMs ? ' M' : ' L'} ${x(p.t).toFixed(1)} ${y(p.v).toFixed(1)}`;
      prev = p;
    }
    svg.append(svgNode('path', { d: d.trim(), fill: 'none', stroke: s.color, 'stroke-width': s.dash ? 1 : 2, 'stroke-dasharray': s.dash ? '4 3' : 'none', 'vector-effect': 'non-scaling-stroke' }));
    s.pts.forEach((p, i) => { // a lone hour has no segment: a dot
      if ((i === 0 || p.t - s.pts[i - 1].t > gapMs) && (i === s.pts.length - 1 || s.pts[i + 1].t - p.t > gapMs)) {
        svg.append(svgNode('circle', { cx: x(p.t), cy: y(p.v), r: 2.5, fill: s.color }));
      }
    });
  }
  const named = all.filter((s) => s.name && s.pts.length);
  return named.length ? readout(svg, named, { x, w, y0: padT, y1: h - padB, fmt }) : svg;
}

// readout: the values of every named series at the time nearest to the
// pointer, and a line there; with the keyboard: the arrow keys.
function readout(svg, series, { x, w, y0, y1, fmt }) {
  const times = [...new Set(series.flatMap((s) => s.pts.map((p) => p.t)))].sort((a, b) => a - b);
  const line = svgNode('line', { y1: y0, y2: y1, stroke: 'var(--text-dim)', 'stroke-width': 1, 'vector-effect': 'non-scaling-stroke', visibility: 'hidden' });
  svg.append(line);
  const tip = el('div', { class: 'chart-tip', hidden: true });
  const box = el('div', { class: 'chart-box', tabindex: 0, role: 'img', 'aria-label': series.map((s) => s.name).join(', ') }, svg, tip);
  let at = -1;
  const hide = () => { at = -1; tip.hidden = true; line.setAttribute('visibility', 'hidden'); };
  const show = (i) => {
    at = Math.max(0, Math.min(times.length - 1, i));
    const part = x(times[at]) / w;
    line.setAttribute('x1', String(x(times[at]))); line.setAttribute('x2', String(x(times[at]))); line.setAttribute('visibility', 'visible');
    tip.replaceChildren(el('div', { class: 'muted' }, new Date(times[at]).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })),
      ...series.map((s) => {
        const p = s.pts.find((q) => q.t === times[at]);
        return p && el('div', {}, el('span', { class: 'key', style: `background:${s.color}` }), el('b', {}, (s.fmt || fmt)(p.v)), ` ${s.name}`);
      }).filter(Boolean));
    tip.hidden = false;
    tip.style.left = `${part * 100}%`;
    tip.style.transform = `translateX(${part > 0.5 ? 'calc(-100% - 10px)' : '10px'})`;
  };
  const follow = (e) => {
    const r = svg.getBoundingClientRect();
    const px = ((e.clientX - r.left) / (r.width || 1)) * w;
    let best = 0;
    for (let i = 1; i < times.length; i++) if (Math.abs(x(times[i]) - px) < Math.abs(x(times[best]) - px)) best = i;
    show(best);
  };
  box.addEventListener('pointermove', follow);
  box.addEventListener('pointerdown', follow);
  // a finger leaves at once: what it tapped stays, until it taps elsewhere (blur)
  box.addEventListener('pointerleave', (e) => { if (e.pointerType !== 'touch') hide(); });
  box.addEventListener('blur', hide);
  box.addEventListener('keydown', (e) => {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (!step) return;
    e.preventDefault();
    show(at < 0 ? times.length - 1 : at + step);
  });
  return box;
}
