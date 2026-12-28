// A line of the network map told in full (queue 204, 205): the card beside the
// mouse and the panel of a line: its ports, speed, traffic of a day or a week,
// damaged frames, when it was lost. Everything is what Mayak has stored: no
// router is asked.
import { t, te, tf } from '../i18n.js';
import { api } from '../api.js';
import { el, clear, bps, rangeLabel } from '../util.js';
import { seriesChart } from '../chart.js';
import { eventsOf } from '../mapstate.js';
import { clock, eventText } from './topology-stage.js';

const HOURS = { '1h': 1, '24h': 24, '7d': 168 };
const KEEP = 5 * 60000; // what was read is good for so long
const THERE = 'var(--map-fast)'; const BACK = 'var(--map-ap)';

export const lineKey = (l) => `l:${l.a} ${l.b}`;

// a day or a week of a port as it is stored; the same port is asked once
const kept = new Map();
function traffic(deviceId, iface, range) {
  const key = `${deviceId} ${range} ${iface}`; const old = kept.get(key);
  if (old && Date.now() - old.at < KEEP) return old.answer;
  const answer = api.get(`/api/traffic/${deviceId}?iface=${encodeURIComponent(iface)}&range=${range}`);
  kept.set(key, { at: Date.now(), answer });
  answer.catch(() => kept.delete(key));
  if (kept.size > 200) kept.delete(kept.keys().next().value);
  return answer;
}

// history: the traffic of a cable from the first of its ends that has any:
// { points, there: what that end sends, back: what it receives, end }
export async function lineTraffic(ends, range) {
  for (const end of ends) {
    const r = await traffic(end.deviceId, end.port, range).catch(() => null);
    if (r?.points?.length) return { ...r, end };
  }
  return null;
}
const chartOf = (r, range, height) => seriesChart([{ points: r.points.map((p) => ({ ts: p.ts, value: p.tx })), color: THERE }, { points: r.points.map((p) => ({ ts: p.ts, value: p.rx })), color: BACK }],
  { from: Date.now() - HOURS[range] * 3600000, to: Date.now(), height, gapMs: Math.max(3 * 60000, 2.5 * r.stepMs), fmt: bps });
const ways = (r) => el('div', { class: 'topo-ways' }, el('span', { style: `color:${THERE}` }, '━ '), tf('to {name}', { name: r.end.other }), ' ', el('span', { style: `color:${BACK}` }, '━ '), tf('to {name}', { name: r.end.name }));

// createTip: the card beside the mouse. about(target) → { lines, ends }: the
// first line is its title; ends: of a line, to draw the traffic of a day.
export function createTip(holder, about) {
  const box = el('div', { class: 'topo-tip', hidden: true });
  holder.append(box);
  let now = 0;
  return (target, at) => {
    const mine = ++now; const what = target && about(target);
    box.hidden = !what;
    if (!what) return;
    clear(box).append(...what.lines.filter(Boolean).map((s, i) => el(i ? 'div' : 'strong', {}, s)));
    const place = () => {
      const { width: w, height: h } = holder.getBoundingClientRect();
      box.style.left = `${Math.max(4, at.x + 16 + box.offsetWidth > w ? at.x - box.offsetWidth - 12 : at.x + 16)}px`;
      box.style.top = `${Math.max(4, Math.min(at.y + 14, h - box.offsetHeight - 4))}px`;
    };
    place();
    if (what.ends?.length) lineTraffic(what.ends, '24h').then((r) => { if (r && mine === now) { box.append(chartOf(r, '24h', 90), ways(r)); place(); } });
  };
}

// linePanel: cables: [{ said: text of its ports, about: [text], ends, hints:
// [text], acts }]; history(): of the month; title: the name of a node.
export function linePanel({ link, cables, title, pick, history, down }) {
  const to = (k) => el('button', { class: 'topo-to', onclick: () => pick(k) }, title(k));
  const past = el('div', { class: 'muted' }, t('Loading…'));
  Promise.resolve(history()).then((h) => {
    clear(past).classList.remove('muted');
    const ours = (e) => (e.a === link.a && e.b === link.b) || (e.a === link.b && e.b === link.a);
    const mine = eventsOf(h).filter(ours); const runs = h.cables.filter(ours);
    if (!runs.length) { past.append(t('Mayak does not remember this line: only cables between its own devices are remembered')); return; }
    const lost = mine.filter((e) => e.type === 'cable-lost').length; const along = runs.filter((c) => c.ended === 'down' && c.to >= h.from).length - lost;
    past.append(el('div', {}, lossText({ lost, down, from: Math.max(h.from, h.since) })), along > 0 ? el('div', { class: 'muted' }, tf('times it was lost together with a device that did not answer: {n}', { n: along })) : '',
      ...mine.slice(0, 12).map((e) => el('div', { class: `topo-was${e.bad ? ' bad' : ''}` }, el('span', { class: 'muted' }, clock(e.at)), ' ', eventText(e, { title }).filter(Boolean).join(' · '))));
  }).catch((e) => { clear(past).append(te(e.message)); });
  return [el('h3', {}, to(link.a), ' – ', to(link.b)), ...cables.flatMap(cable), el('h4', {}, t('What happened to it')), past];
}

// lossText: how often it was lost, as far back as it is remembered (from), and
// no "not once" of what does not work now
export function lossText({ lost, down, from, back = false }) {
  const month = from <= Date.now() - 29.5 * 86400000; const when = clock(from);
  if (lost) return month ? tf('Lost in the last 30 days: {n}', { n: lost }) : tf('Lost since {when}: {n}', { when, n: lost });
  if (down) return tf('It does not work; when it was lost is not known: it is remembered since {when}', { when });
  if (back) return t('It was not on the router for a while: what was then is not known');
  return month ? t('Not lost once in the last 30 days') : tf('Not lost since {when}, when Mayak began to remember it', { when });
}

let chosen = '24h'; // the time of the charts, kept when the panel is drawn anew
// cable: one of them: what it is, its traffic of an hour, a day or a week
function cable(c) {
    const chart = el('div', {}); let range = chosen;
    const tabs = el('div', { class: 'chart-tabs no-print' }, ...Object.keys(HOURS).map((r) => el('button', { 'aria-pressed': String(r === range), class: r === range ? 'active' : '', onclick: (e) => {
      range = r; chosen = r;
      for (const b of tabs.children) { b.classList.toggle('active', b === e.currentTarget); b.setAttribute('aria-pressed', String(b === e.currentTarget)); }
      draw();
    } }, rangeLabel(r))));
    const draw = async () => {
      const asked = range; const r = await lineTraffic(c.ends, asked);
      if (asked !== range) return;
      clear(chart).append(...(r ? [chartOf(r, asked, 130), ways(r)] : [el('div', { class: 'muted' }, t('No traffic is stored for this time'))]));
    };
    if (c.ends.length) draw();
    return [el('div', { class: 'topo-cable' }, el('strong', {}, c.said), ...c.about.filter(Boolean).map((s) => el('div', { class: 'muted' }, s)), ...c.hints.map((s) => el('div', { class: 'topo-hint' }, `⚠ ${s}`)), ...c.acts),
      c.ends.length ? tabs : '', chart];
}

// tunnelEnds: whose traffic is that of the tunnel: the interface that carries
// it alone; of one with several tunnels the traffic is of all of them.
export function tunnelEnds(x) {
  const ends = [{ deviceId: x.aDevice, port: x.aPort, name: x.aName, other: x.bName, peers: x.aPeers }, { deviceId: x.bDevice, port: x.bPort, name: x.bName, other: x.aName, peers: x.bPeers }].filter((e) => e.peers > 0);
  const own = ends.filter((e) => e.peers === 1);
  return own.length ? { ends: own, shared: 0 } : { ends, shared: ends.length ? Math.min(...ends.map((e) => e.peers)) : 0 };
}

// tunnelPanel: the tunnels between two sites (queue 209)
export function tunnelPanel({ link, title, pick }) {
  const to = (k) => el('button', { class: 'topo-to', onclick: () => pick(k) }, title(k));
  return [el('h3', {}, to(link.a), ' – ', to(link.b)), ...link.tunnels.flatMap((x) => {
    const { ends, shared } = tunnelEnds(x);
    return [...cable({ said: `${x.aName} ${x.aPort} ↔ ${x.bName} ${x.bPort}`, ends, hints: [], acts: [],
      about: [`${x.kind} · ${x.up ? t('up') : t('down')}${x.since ? ` · ${tf('since {when}', { when: clock(x.since) })}` : ''}`, shared ? tf('The traffic is of all {n} tunnels of this interface', { n: shared }) : '', ends.length ? '' : t('IPsec has no interface of its own: its traffic is not counted apart')] }),
    el('div', {}, !x.wasFrom ? t('The router does not tell when this kind of tunnel is lost') : lossText({ lost: x.lost, down: !x.up, from: x.wasFrom, back: x.was.some((e) => e.back) })),
    x.lost && x.kind === 'wireguard' ? el('div', { class: 'muted' }, t('A WireGuard tunnel that is silent for 5 minutes counts as lost: without keepalive an idle one does too')) : '',
    ...x.was.map((e) => el('div', { class: `topo-was${e.up ? '' : ' bad'}` }, el('span', { class: 'muted' }, clock(e.at)), ' ', e.back ? t('The tunnel is on the router again') : e.up ? t('The tunnel works again') : t('The tunnel is lost')))];
  })];
}
