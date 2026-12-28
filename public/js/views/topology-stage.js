// What stands around the network map (queue 105 to 108): the line above it
// with who is online, the events and the fullest lines beside it, the slider
// that shows the network as it was, and the wall screen, the map over the
// whole monitor. The map itself is topology.js; this asks no router anything.
import { t, te, tf } from '../i18n.js';
import { api } from '../api.js';
import { el, clear } from '../util.js';
import { blindAt, eventsOf, stillOf } from '../mapstate.js';
import { dur } from './availability.js';

const EVENTS_EVERY = 60000;
const IDLE = 120000; // on the wall: what somebody picked or zoomed goes back
const FRAME = 150; // of the playback
const SPANS = [['24', t('Day')], ['168', t('Week')], ['720', t('Month')]];
const MINUTE = 60000;

// clock: a time of today as hours and minutes, of another day with the date
export function clock(ms) {
  const d = new Date(ms); const now = new Date();
  const time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return d.toDateString() === now.toDateString() ? time : `${d.toLocaleDateString([], { day: '2-digit', month: '2-digit' })} ${time}`;
}

// eventText: an event in words: [what, the ports and how long]
export function eventText(e, host) {
  const line = () => ({ a: host.title(e.a), b: host.title(e.b) });
  const uplink = e.port && host.provider(e.node, e.port); const where = e.port ? `${host.title(e.node)} ${e.port}` : '';
  const ports = [e.aPort, e.bPort].filter(Boolean).join(' – ');
  const away = e.ms ? tf('it lasted {time}', { time: dur(Math.round(e.ms / 1000)) }) : '';
  switch (e.type) {
    case 'device-offline': return [tf('{name} does not answer', { name: host.title(e.node) }), ''];
    case 'device-back': return [tf('{name} answers again', { name: host.title(e.node) }), away];
    case 'uplink-down': return [tf('{name}: no link', { name: uplink }), where];
    case 'uplink-silent': return [tf('{name}: no answer from the internet', { name: uplink }), where];
    case 'uplink-back': return [tf('{name} works again', { name: uplink }), [where, away].filter(Boolean).join(' · ')];
    case 'cable-lost': return [tf('The line {a} – {b} is gone', line()), ports];
    case 'cable-back': return [tf('The line {a} – {b} works again', line()), [ports, away].filter(Boolean).join(' · ')];
    case 'cable-speed': return [`${line().a} – ${line().b}: ${e.was} → ${e.now}`, ports];
    case 'cable-gone': return [tf('The line {a} – {b} was moved or taken away', line()), ports];
    default: return [tf('A new line: {a} – {b}', line()), ports];
  }
}

// host: { qs, wall, title(key), provider(node, port), chips(), fullest(),
// pick(key), onWall(on), onMoment(time | null, history), idle() }
export function createStage(host) {
  const chips = el('div', { class: 'topo-chips', role: 'status' });
  const time = el('strong', { class: 'topo-clock' });
  const wallBtn = el('button', { class: 'btn wall-btn', onclick: () => setWall(!wall) });
  const pastBtn = el('button', { class: 'btn ghost', onclick: () => (open ? closePast() : openPast()) }, t('History'));
  const layers = el('div', { class: 'topo-layers' });
  const bar = el('div', { class: 'topo-bar no-print' }, el('strong', { class: 'topo-place' }, host.place), chips, layers, host.events ? pastBtn : null, wallBtn, time);
  const events = el('div', {}); const full = el('div', {});
  const rail = el('aside', { class: 'topo-rail no-print' }, el('section', { class: 'card' }, el('h3', {}, t('Events')), events), el('section', { class: 'card' }, el('h3', {}, t('The fullest lines')), full));
  const box = el('div', { class: `topo-stage${host.events ? '' : ' bare'}` }, bar, host.body, ...(host.events ? [rail] : []));

  let wall = false; let lock = null; let touchedAt = Date.now();
  let day = null; // the last 24 hours, for the events
  let failed = null; // since when Mayak does not answer this page

  // ---- the line above
  function drawChips() {
    clear(chips);
    if (failed) chips.append(el('span', { class: 'topo-chip bad' }, tf('Mayak does not answer since {time}: the picture is old', { time: clock(failed) })));
    for (const c of host.chips()) chips.append(c.go ? el('button', { class: `topo-chip ${c.cls || ''}`, onclick: c.go }, c.text) : el('span', { class: `topo-chip ${c.cls || ''}` }, c.text));
    wallBtn.textContent = wall ? t('Leave') : t('Wall screen');
    wallBtn.title = wall ? t('Leave the wall screen') : t('The map over the whole monitor: for a screen on the wall');
  }
  const tick = () => { time.textContent = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); };

  // ---- events
  const say = (e) => eventText(e, host);
  const known = (e) => (e.node ? host.title(e.node) !== e.node : host.title(e.a) !== e.a && host.title(e.b) !== e.b);
  function drawEvents() {
    if (!host.events) return;
    const h = open && past ? past : day;
    clear(events);
    if (!h) { events.append(el('div', { class: 'muted' }, t('Loading…'))); return; }
    const upTo = moment ?? Infinity;
    // what has not worked since before that time is said too, last
    const list = [...eventsOf(h), ...stillOf(h)].filter((e) => e.at <= upTo && known(e)).slice(0, 40);
    for (const e of list) {
      const [text, more] = say(e);
      events.append(el('button', { class: `topo-event${e.bad ? ' bad' : ''}`, onclick: () => (open && e.at >= h.from ? goTo(e.at + MINUTE) : host.pick(e.node || e.b)) }, el('time', {}, clock(e.at)), el('span', {}, text, more ? el('small', {}, more) : '')));
    }
    if (!list.length) events.append(el('div', { class: 'muted' }, t('Nothing happened.')));
  }
  function drawFullest() {
    clear(full);
    const list = host.fullest();
    for (const x of list) {
      const p = Math.round(x.load * 100);
      const fill = el('i', { class: x.load >= 0.8 ? 'red' : x.load >= 0.5 ? 'amber' : '' });
      fill.style.width = `${Math.max(1, Math.min(100, p))}%`;
      full.append(el('button', { class: 'topo-full', onclick: () => host.pick(x.key) }, el('span', {}, x.name), el('span', { class: 'num' }, x.said), el('span', { class: 'bar' }, fill)));
    }
    if (!list.length) full.append(el('div', { class: 'muted' }, t('The traffic of the lines is not known.')));
  }
  async function loadEvents() {
    if (!host.events) return;
    try { day = await api.get(`/api/topology/history${host.qs}`); } catch { return; } // the map itself says that Mayak does not answer
    if (!open) drawEvents();
  }

  // ---- the wall screen
  async function setWall(on) {
    wall = on;
    box.classList.toggle('wall', on);
    document.body.classList.toggle('on-wall', on);
    const [hash, query] = location.hash.split('?'); const q = new URLSearchParams(query || '');
    if (on) q.set('wall', '1'); else q.delete('wall');
    history.replaceState(history.state, '', `${hash}${q.size ? `?${q}` : ''}`); // so a page opened again is a wall again
    touchedAt = Date.now();
    drawChips(); host.onWall(on);
    try {
      if (on) { if (!document.fullscreenElement) await document.documentElement.requestFullscreen(); lock = await navigator.wakeLock?.request('screen'); } else await leave();
    } catch { /* the browser asks for a click first: the map still covers the page */ }
  }
  async function leave() {
    await lock?.release(); lock = null;
    if (document.fullscreenElement) await document.exitFullscreen();
  }
  const escaped = () => { if (!document.fullscreenElement && wall && box.isConnected) setWall(false); };
  // the browser lets the lock go when the page is hidden
  const seenAgain = async () => { if (!document.hidden && wall && box.isConnected) { try { lock = await navigator.wakeLock?.request('screen'); } catch { /* */ } } };
  document.addEventListener('fullscreenchange', escaped);
  document.addEventListener('visibilitychange', seenAgain);
  for (const kind of ['pointerdown', 'wheel', 'keydown']) box.addEventListener(kind, () => { touchedAt = Date.now(); }, { passive: true });

  // ---- the past
  let open = false; let past = null; let moment = null; let span = '24'; let playing = null; let hold = 0;
  const slider = el('input', { type: 'range', 'aria-label': t('Time'), step: 1 });
  const marks = el('div', { class: 'topo-marks', 'aria-hidden': 'true' });
  const said = el('strong', { class: 'topo-moment' });
  const about = el('span', { class: 'muted' });
  const playBtn = el('button', { class: 'btn ghost', onclick: () => (playing ? stop() : play()) }, t('Play'));
  const spans = el('div', { class: 'seg', role: 'group', 'aria-label': t('How far back') }, ...SPANS.map(([v, text]) => el('button', { type: 'button', 'data-span': v, onclick: () => { span = v; openPast(); } }, text)));
  const strip = el('div', { class: 'topo-time no-print', hidden: true }, playBtn, el('div', { class: 'topo-slide' }, slider, marks), said, spans, el('button', { class: 'btn ghost', onclick: closePast }, t('Now')), about);
  box.insertBefore(strip, host.body.nextSibling);
  slider.addEventListener('input', () => { stop(); goTo(Number(slider.value) * MINUTE); });

  async function openPast() {
    stop();
    open = true; strip.hidden = false; pastBtn.setAttribute('aria-pressed', 'true');
    for (const b of /** @type {NodeListOf<HTMLElement>} */ (spans.querySelectorAll('button'))) b.setAttribute('aria-pressed', String(b.dataset.span === span));
    about.textContent = t('Loading…');
    const asked = span;
    let h;
    try { h = await api.get(`/api/topology/history${host.qs}${host.qs ? '&' : '?'}hours=${span}&loads=1`); } catch (e) { about.textContent = te(e.message); return; }
    if (!open || asked !== span) return;
    past = h;
    slider.min = String(Math.ceil(h.from / MINUTE)); slider.max = String(Math.floor(h.to / MINUTE));
    clear(marks);
    for (const e of eventsOf(h)) if (e.bad && known(e)) { const m = el('i', {}); m.style.left = `${((e.at - h.from) / (h.to - h.from)) * 100}%`; marks.append(m); }
    for (const [a, b] of h.blind) { const m = el('u', {}); m.style.left = `${((Math.max(a, h.from) - h.from) / (h.to - h.from)) * 100}%`; m.style.width = `${((b - Math.max(a, h.from)) / (h.to - h.from)) * 100}%`; marks.append(m); }
    goTo(moment ? Math.min(Math.max(moment, h.from), h.to) : h.to);
  }
  function goTo(ms) {
    if (!past) return;
    moment = Math.min(ms, past.to);
    slider.value = String(Math.floor(moment / MINUTE));
    said.textContent = clock(moment);
    slider.setAttribute('aria-valuetext', said.textContent);
    about.textContent = blindAt(past, moment) ? t('Mayak was not looking at this time: this is what it saw before.')
      : !past.since || moment < past.since ? tf('Mayak remembers cables since {time}; before it the lines are as now.', { time: past.since ? clock(past.since) : t('now') }) : '';
    host.onMoment(moment, past);
    drawChips(); drawEvents(); drawFullest();
  }
  function play() {
    if (!past) return;
    if (moment >= past.to - MINUTE) moment = past.from;
    const step = (past.to - past.from) / 180; const stops = eventsOf(past).filter((e) => e.bad && known(e)).map((e) => e.at + MINUTE).reverse();
    hold = 0; playBtn.textContent = t('Pause');
    playing = setInterval(() => {
      if (!box.isConnected) { stop(); return; }
      if (hold-- > 0) return;
      const next = stops.find((x) => x > moment && x <= moment + step);
      if (next) hold = 8; // time to see what broke
      goTo(next || moment + step);
      if (moment >= past.to) stop();
    }, FRAME);
  }
  function stop() { clearInterval(playing); playing = null; playBtn.textContent = t('Play'); }
  function closePast() {
    stop(); open = false; moment = null; past = null; strip.hidden = true; pastBtn.setAttribute('aria-pressed', 'false');
    host.onMoment(null, null);
    update();
  }

  function update() { drawChips(); drawEvents(); if (host.events) drawFullest(); }
  let ticks = 0;
  const timer = setInterval(() => {
    if (!box.isConnected) {
      clearInterval(timer); stop();
      document.removeEventListener('fullscreenchange', escaped); document.removeEventListener('visibilitychange', seenAgain);
      if (wall && !document.querySelector('.topo-stage.wall')) { document.body.classList.remove('on-wall'); leave().catch(() => {}); } // else: the map of another site took its place
      else lock?.release();
      wall = false;
      return;
    }
    tick();
    if (++ticks % (EVENTS_EVERY / 1000) === 0 && !document.hidden) loadEvents();
    if (wall && !open && Date.now() - touchedAt > IDLE) { touchedAt = Infinity; host.idle(); }
  }, 1000);
  tick(); loadEvents();
  return {
    box, layers, update, setWall,
    wall: () => wall,
    soon: () => { loadEvents(); },
    failed: (yes) => { if (!yes === !failed) return; failed = yes ? Date.now() : null; drawChips(); },
    // what has no past and no layers: the departments
    still: (yes) => { layers.hidden = yes; pastBtn.hidden = yes; if (yes && open) closePast(); },
    hidden: (yes) => { bar.hidden = yes; rail.hidden = yes; if (yes && open) closePast(); },
  };
}
