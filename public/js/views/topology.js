// The network map (SPEC M12): the devices with the cables between them, and
// what is connected to their ports, as the polls and internal/mapread stored
// it. Opening it asks no router anything; "Read now" does, and only reads.
import { t, te, tf, tn } from '../i18n.js';
import { api } from '../api.js';
import { ask } from '../dialog.js';
import { el, clear, copyText, ago, bps, STATUS_LABELS, ROLE_LABELS } from '../util.js';
import { deviceIcon, iconEl } from '../mapicons.js';
import { HOT, WARM, channelOf, health, keepOnly, vlanLine, vlanPorts } from '../maplayers.js';
import { load, outage, past, speedBps } from '../mapstate.js';
import { onWs } from '../ws.js';
import { groupCards, groupForm, why } from './topology-groups.js';
import { handForms } from './topology-hand.js';
import { dataUrl, onPlan, planPlaces, planSize, smaller } from './topology-plan.js';
import { mergeNotes } from '../mapedit.js';
import { createEdit, createMini, openMenu, saveAs } from './topology-edit.js';
import { createTip, lineKey, linePanel, tunnelEnds, tunnelPanel } from './topology-line.js';
import { clock, createStage } from './topology-stage.js';
import { LOOKS, ROW, beside, createMap, cut, fromLook, layoutTree, pathUp, shortNames, toLook, treeOf, visible } from '../mapdraw.js';

const STATUS_COLOR = { online: 'var(--green)', stale: 'var(--amber)', 'not-accessible': 'var(--amber)', unknown: 'var(--text-faint)' };
const ROLE_COLOR = { router: 'var(--map-router)', switch: 'var(--map-switch)', ap: 'var(--map-ap)' };
const KINDS = {
  pc: t('Computer'), phone: t('Telephone'), printer: t('Printer'), server: t('Server'), camera: t('Camera'), ap: t('Access point'), switch: t('Switch'), router: t('Router'),
  mobile: t('Phone or tablet'), tv: t('TV'), vm: t('Virtual machine'), other: t('Something else'), '': t('Type not known'),
};
const LEADS = {
  switch: [t('an unmanaged switch'), t('probably an unmanaged switch')], ap: [t('an access point that is not in Mayak'), t('probably an access point that is not in Mayak')],
  vms: [t('a server with virtual machines'), t('probably a server with virtual machines')], phone: [t('a telephone with a computer behind it'), t('probably a telephone with a computer behind it')],
  one: [t('one device with several addresses'), t('one device with several addresses')],
};
const LABEL_CLASS = { pc: 'PC', phone: 'TEL', printer: 'PRN', server: 'SRV', camera: 'CAM', ap: 'AP', switch: 'SW', tv: 'TV' };
const REFRESH = 30000;
const LIVE_EVERY = 2000; // of one device somebody asked to watch, as on its page
const LIVE_FOR = 10 * 60000;
const MANY = 150; // lines: with more of them nothing moves

const when = (ms) => ago(new Date(ms).toISOString());
const nameOf = (x) => x.name || x.addresses[0] || x.mac;
const portOrder = (a, b) => a.port.localeCompare(b.port, 'en', { numeric: true });

function hintText(h, p) {
  switch (h.kind) {
    case 'no-label': {
      const x = p.things.length === 1 && p.things[0];
      return x && x.name && LABEL_CLASS[x.kind] ? tf('the port has no comment; it could be “{label}”', { label: `${LABEL_CLASS[x.kind]}: ${x.name}` }) : t('the port has no comment');
    }
    case 'free-used': return tf('the comment says “{said}”, but something is connected', { said: h.said });
    case 'other-address': return tf('the comment says {said}, the address is {seen}', { said: h.said, seen: h.seen });
    case 'other-name': return tf('the comment says {said}, connected is {seen}', { said: h.said, seen: h.seen });
    case 'slow': return tf('works only at {speed}: look at the cable', { speed: h.seen });
    case 'errors': return tf('damaged frames in a day: {n}. Look at the cable and the connectors', { n: h.seen });
    default: return h.kind;
  }
}

// strangerIcon: what a neighbour that is not in Mayak looks to be, by what it says
const strangerIcon = (n) => {
  const says = `${n.board || ''} ${n.platform || ''}`;
  return /\b(CRS|CSS|switch)/i.test(says) ? 'switch' : /\b([cw]AP|access point)/i.test(says) ? 'ap' : /mikrotik|router|\bRB|\bCCR|h[AE][PX]/i.test(says) ? 'router' : '';
};
const shortSpeed = (v) => { const s = speedBps(v); return !s ? '' : s >= 1e9 ? `${s / 1e9}G` : `${s / 1e6}M`; };
// a port of the front panel, by its speed
const portColor = (p) => (!p.up ? 'var(--map-off)' : !p.mbps ? 'var(--map-wire)' : p.mbps >= 2500 ? 'var(--map-fast)' : p.mbps >= 1000 ? 'var(--green)' : p.mbps >= 100 ? 'var(--map-slow)' : 'var(--red)');
const portSpeed = (p) => (p.disabled ? t('switched off') : !p.up ? t('no link') : p.mbps >= 1000 ? `${p.mbps / 1000}G` : p.mbps ? `${p.mbps}M` : t('works'));
// the kind of a port as RouterOS names it; '' for a plain Ethernet one
const plug = (port) => { const m = /^(qsfp28|qsfpplus|qsfp|sfp28|sfp-sfpplus|sfpplus|sfp)/i.exec(port || ''); return m ? { qsfp28: 'QSFP28', qsfpplus: 'QSFP+', qsfp: 'QSFP', sfp28: 'SFP28', 'sfp-sfpplus': 'SFP+', sfpplus: 'SFP+', sfp: 'SFP' }[m[1].toLowerCase()] : ''; };
// The colour of a line says one thing: how it is. Its speed is its width and is
// written at it (queue 204).
const WORKS = 'var(--map-wire)';
// and in a layer of its own: chosen, good, worth a look, bad, not known
const CHOSEN = 'var(--map-fast)'; const GOOD = 'var(--green)'; const LOOK = 'var(--amber)'; const BAD = 'var(--red)'; const PALE = 'var(--text-faint)';
const speedWidth = (s) => (s >= 1e10 ? 4 : s >= 2.5e9 ? 3.2 : s >= 1e9 || !s ? 2.4 : 1.8);

const tight = (v) => bps(v).replace(/ ?bps$/, '').replace(' ', ''); // 5.4M
const percent = (u) => (u > 0 && u < 0.01 ? '<1%' : `${Math.round(u * 100)}%`);
// heat: the colour of a line by how full it is
const heat = (u) => (u == null ? 'var(--text-faint)' : u >= 0.8 ? 'var(--red)' : u >= 0.5 ? 'var(--amber)' : u >= 0.1 ? 'var(--green)' : 'var(--map-fast)');
// flow: the dots that run along a line, the way most of its traffic goes
function flow(a, b, p, layer) {
  const most = Math.max(p.aBps || 0, p.bBps || 0);
  if (most < 1000) return null;
  const u = Math.min(1, load(p) ?? 0.1);
  return { from: (p.aBps || 0) >= (p.bBps || 0) ? a : b, seconds: Math.round((3.4 - u * 2.8) * 5) / 5, width: Math.min(7, 3 + u * 5), color: layer === 'load' ? 'var(--text)' : 'var(--map-fast)' };
}

// how: { layer, moves, broken: 'cause' or 'behind' when it does not work }
function cable(l, p, name, how) {
  const full = load(p); const s = speedBps(p.speed);
  const seen = p.since ? tf('worked until {time}', { time: clock(p.since) }) : '';
  const tip = [`${name(l.a)} ${p.a || '?'} ↔ ${name(l.b)} ${p.b || '?'}`, [p.speed, p.faster && tf('the other end says {speed}', { speed: p.faster }), plug(p.a) || plug(p.b) || (/^ether/.test(p.a || p.b) ? 'Ethernet' : ''), l.wireless && t('radio link'), p.standby && t('standby: STP keeps it for the day the other one breaks')].filter(Boolean).join(' · '), p.hand ? [t('drawn by hand: Mayak does not see this cable'), p.note].filter(Boolean).join(': ') : '', p.down ? [t('does not work'), seen].filter(Boolean).join(', ') : '',
    p.aBps != null || p.bBps != null ? `${name(l.a)} → ${bps(p.aBps)}, ${name(l.b)} → ${bps(p.bBps)}${full == null ? '' : ` (${Math.round(full * 100)}%)`}` : ''].filter(Boolean).join('\n');
  if (how.broken) return { tip, standby: p.standby, down: true, dash: '7 6', pulse: how.broken === 'cause', width: p.standby ? 1.6 : Math.max(2.4, speedWidth(s)), color: how.broken === 'cause' ? 'var(--red)' : 'var(--text-faint)' };
  const moving = how.moves && !p.standby ? flow(l.a, l.b, p, how.layer) : null;
  if (how.layer === 'load' && !p.standby) return { tip, flow: moving, dash: l.wireless ? '9 5' : null, width: 2 + Math.min(1, full || 0) * 6, color: heat(full) };
  if (p.hand) return { tip, flow: moving, dash: '10 4 2 4', width: speedWidth(s), color: WORKS };
  return { tip, flow: moving, standby: p.standby, dash: p.standby ? '2 5' : l.wireless ? '9 5' : null, width: p.standby ? 1.6 : speedWidth(s),
    color: p.standby ? 'var(--text-faint)' : full >= 0.8 ? 'var(--red)' : WORKS };
}

// labelOf: what is written at a line: the speed (and the load, once it is half
// or more), the port of the upper end, the port of the lower one.
function labelOf(l, upper, layer, broken) {
  const works = l.ports.filter((p) => !p.down); const gone = l.ports.length - works.length;
  const use = (works.length ? works : l.ports).filter((p) => !p.standby); const all = use.length ? use : works.length ? works : l.ports;
  if (!all.length) return null;
  const p = all.reduce((x, y) => (speedBps(y.speed) > speedBps(x.speed) ? y : x));
  const [hi, lo] = upper === l.a ? ['a', 'b'] : ['b', 'a'];
  const names = (end) => [...new Set(all.map((x) => x[end]).filter(Boolean))].map((x) => cut(x, 14)).join(' + ');
  const [from, to] = [names(hi), names(lo)];
  const joined = from && to && from !== to ? `${from} – ${to}` : from || to;
  if (!works.length) {
    const since = Math.max(...all.map((x) => x.since || 0)); const cause = broken(all[0]) === 'cause';
    return { pill: !cause ? t('no data') : since ? tf('lost {time}', { time: clock(since) }) : t('no link'), color: cause ? 'var(--red)' : 'var(--text-faint)', text: joined, short: from || to };
  }
  const full = Math.max(...all.map((x) => load(x) || 0)); const spare = works.length - all.length;
  if (layer === 'load') {
    const known = all.some((x) => load(x) != null); const rate = all.reduce((s, x) => s + Math.max(x.aBps || 0, x.bBps || 0), 0);
    return { pill: known ? percent(full) : '', color: heat(full), text: known ? bps(rate) : l.wireless ? t('radio') : '', short: known ? bps(rate) : '' };
  }
  const hand = all.every((x) => x.hand); // drawn, not seen (queue 114)
  return { pill: [hand ? '✎' : '', l.wireless ? t('radio') : [shortSpeed(p.speed), plug(p.a) || plug(p.b)].filter(Boolean).join(' '), all.length > 1 ? `×${all.length}` : '', full >= 0.5 ? `${Math.round(full * 100)}%` : ''].filter(Boolean).join(' '),
    color: full >= 0.8 ? 'var(--red)' : WORKS,
    text: [joined || (hand && cut(p.note, 28)), spare ? tf('+{n} standby', { n: spare }) : '', gone ? tf('{n} lost', { n: gone }) : ''].filter(Boolean).join(' · '), short: from || to };
}

// how the map is drawn: kept in this browser
const PREFS = { look: 'card', dir: 'down', line: 'round', layer: 'now', ports: true, providers: true, short: true, moves: true, dark: false, legend: true, vlan: 0 };
const EXTRA = ['vlan', 'wifi', 'health']; // the layers that are asked for apart
function readPrefs() {
  let kept = {};
  try { kept = JSON.parse(localStorage.getItem('mayak.map') || '{}') || {}; } catch { /* as if nothing was kept */ }
  const out = { ...PREFS };
  for (const [k, ok] of Object.entries({ look: Object.keys(LOOKS), dir: ['down', 'right'], line: ['round', 'curve'], layer: ['now', 'load', 'bad', ...EXTRA] })) if (ok.includes(kept[k])) out[k] = kept[k];
  if (Number.isInteger(kept.vlan)) out.vlan = kept.vlan;
  for (const k of ['ports', 'providers', 'short', 'moves', 'dark', 'legend']) if (typeof kept[k] === 'boolean') out[k] = kept[k];
  return out;
}

// what of a view this browser draws, when it is not as saved for everyone
const SHOWN = 'mayak.map.shown';
const allShown = () => { try { return JSON.parse(localStorage.getItem(SHOWN) || '{}') || {}; } catch { return {}; } };
function readShown(view) {
  const v = allShown()[view];
  return v && Array.isArray(v.hidden) && Array.isArray(v.folded) ? { root: String(v.root || ''), hidden: v.hidden.map(String), folded: v.folded.map(String) } : null;
}
const sameShown = (a, b) => ['hidden', 'folded'].every((k) => [...a[k]].sort().join('\n') === [...b[k]].sort().join('\n')) && a.root === b.root;

// blockOf: the list drawn under an opened device: its ports with what is in
// them, in up to four columns: the map has more room sideways.
function blockOf(dev, onMap) {
  const rows = [];
  for (const p of dev.ports) {
    const things = p.things.filter((x) => !onMap.has(x.mac.toLowerCase()));
    if (!things.length) continue;
    const row = (x, port) => ({ id: x.mac, icon: x.kind, text: `${port}${cut(nameOf(x), port ? 20 : 24)}`, cls: x.online ? '' : 'gone',
      tip: [nameOf(x), KINDS[x.kind], x.addresses.join(', '), x.online ? '' : tf('last seen {when}', { when: when(x.lastSeen) })].filter(Boolean).join('\n') });
    if (things.length === 1 && !p.wifi) { rows.push(row(things[0], `${p.port}  `)); continue; }
    rows.push({ text: `${p.port}  ${p.wifi ? t('Wi-Fi') : cut(p.leads ? LEADS[p.leads][p.sure ? 0 : 1] : '', 24)} (${things.length})`, cls: 'head', tip: [p.port, p.comment].filter(Boolean).join('\n') });
    for (const x of things) rows.push({ ...row(x, ''), in: true });
  }
  if (!rows.length) return null;
  const per = Math.max(6, Math.ceil(rows.length / 4));
  const cols = Math.ceil(rows.length / per); const W = 214;
  return { w: cols * W + 8, h: Math.min(per, rows.length) * ROW + 14, rows: rows.map((r, i) => ({ ...r, x: 10 + Math.floor(i / per) * W + (r.in ? 12 : 0), y: 18 + (i % per) * ROW })) };
}

export async function renderTopology(root) {
  clear(root);
  const me = api.user() || {};
  const isAdmin = ['admin', 'superadmin'].includes(me.role);
  const mayThings = isAdmin || me.role === 'operator';
  const params = new URLSearchParams((location.hash.split('?')[1]) || '');
  let sites = [];
  try { sites = await api.get('/api/sites'); } catch { /* the map still opens for all */ }
  let site = params.get('site') || (sites.length > 1 ? 'sites' : 'all');
  if (site !== 'sites' && site !== 'all' && site !== 'none' && !/^\d+$/.test(site)) site = 'all';
  // what was moved or written and not saved is not thrown away unasked
  const unsaved = () => Object.keys(moved).length > 0 || !!wrote || Object.keys(sitesMoved).length > 0 || mainSite !== null;
  const mayLose = async () => !unsaved() || await ask(t('What you moved or wrote is not saved. Leave it?'), { yes: t('Leave it'), danger: true });
  const mayPlan = isAdmin && (site !== 'all' || !Array.isArray(me.siteScope)); // the map of all sites is of admins of all sites
  const listFirst = matchMedia('(max-width: 900px)').matches;
  const onWall = params.get('wall') === '1';
  const asked = params.get('view') || (listFirst && mayThings && !onWall ? 'list' : 'map');
  let mode = site === 'sites' || !['map', 'groups', 'plan', 'list'].includes(asked) || (asked === 'list' && (onWall || !mayThings)) ? 'map' : asked;
  const go = (s, view = mode) => { location.hash = `#/topology?site=${s}${stage.wall() ? `&wall=1&view=${view}` : view === mode && s === site ? '' : `&view=${view}`}`; };

  const siteSel = el('select', { style: 'max-width:240px', 'aria-label': t('Site') },
    sites.length > 1 ? el('option', { value: 'sites' }, t('Sites and tunnels')) : null,
    ...sites.map((s) => el('option', { value: s.id }, s.name)),
    isAdmin ? el('option', { value: 'none' }, t('Without a site')) : null,
    el('option', { value: 'all' }, t('All devices')));
  siteSel.value = site;
  siteSel.addEventListener('change', async () => { if (!(await mayLose())) { siteSel.value = site; return; } moved = {}; wrote = null; sitesMoved = {}; mainSite = null; location.hash = `#/topology?site=${siteSel.value}`; });
  const button = (text, fn, attrs = {}) => el('button', { class: 'btn ghost', onclick: fn, ...attrs }, text);
  const prefs = readPrefs();
  if (site === 'sites' && prefs.look === 'face') prefs.look = 'card'; // a site has no ports
  const keep = () => { try { localStorage.setItem('mayak.map', JSON.stringify(prefs)); } catch { /* private mode: for this page only */ } };
  const saveBtn = button(t('Save for everyone'), saveLayout, { class: 'btn', hidden: true, title: t('The places of the boxes, what is hidden and the main device are kept for everyone') });
  const resetBtn = button(t('Reset layout'), resetLayout);
  const readBtn = button(t('Read now'), readNow, { title: t('Read the tables of the switches now; nothing on them changes') });
  const openBtn = button(t('Show everything connected'), openAll);
  const MODES = [['map', t('Diagram')], ['groups', t('Departments')], ['plan', t('Plan')], ...(mayThings ? [['list', t('As a list')]] : [])];
  const modes = el('div', { class: 'seg', role: 'group', 'aria-label': t('What to show') }, ...MODES.map(([v, text]) => el('button', { type: 'button', 'data-mode': v, onclick: () => setMode(v) }, text)));
  const groupBtn = button(t('Add a department'), () => editGroup(null));
  // what is not saved yet: places and captions
  const arrange = createEdit({ map: () => map, look: () => how().look, turned: () => buttons(), state: () => ({ moved, wrote }), restore: (s) => { moved = s.moved; wrote = s.wrote; draw(); buttons(); },
    move: (p) => { put(p); draw(); buttons(); }, notes: () => notesNow().map((n) => noteTo(n, toLook)), write: (list) => { if (!wrote) wroteFrom = top.notes || []; wrote = list.map((n) => noteTo(n, fromLook)); draw(); buttons(); note.textContent = t('Moved: save to keep it for everyone.'); } });
  const arrangeBtn = button(t('Arrange'), () => arrange.set(true), { title: t('Choose several boxes, put them in line, write captions') });
  // the map as a file
  const withAddr = el('input', { type: 'checkbox' });
  const saveTo = (kind) => async () => { const site2 = siteSel.selectedOptions[0]?.textContent || ''; try { await saveAs(kind, { map, title: site2, name: `mayak-${site2.replace(/[^\p{L}\p{N}]+/gu, '-')}-${new Date().toISOString().slice(0, 10)}`, nodes: drawn.nodes, links: drawn.links, frames: how().frames || [], notes: how().notes || [], parent: parents(), look: how().look }, withAddr.checked); } catch (e) { note.textContent = te(e.message); } };
  const files = el('div', { class: 'topo-files no-print' }, el('strong', {}, t('Save as a file')), button('PNG', saveTo('png')), button('SVG', saveTo('svg')), button('draw.io', saveTo('drawio')), el('label', {}, withAddr, t('with addresses')));
  const file = el('input', { type: 'file', accept: 'image/*', hidden: true, 'aria-label': t('Picture of the plan') });
  file.addEventListener('change', () => { if (file.files?.[0]) sendPlan(file.files[0]); file.value = ''; });
  const planBtn = button(t('Choose a picture'), () => file.click());
  const noPlanBtn = button(t('Delete the plan'), dropPlan);
  const find = el('input', { type: 'search', placeholder: t('Name, address, MAC or comment'), 'aria-label': t('Search on the map'), autocomplete: 'off' });
  const found = el('div', { class: 'topo-found' });
  // one of several ways to draw: a row of buttons, the chosen one pressed
  const choice = (key, label, options) => {
    const row = el('div', { class: 'seg', role: 'group', 'aria-label': label });
    const press = () => row.querySelectorAll('button').forEach((b, i) => b.setAttribute('aria-pressed', String(options[i][0] === prefs[key])));
    row.append(...options.map(([v, text]) => el('button', { type: 'button', onclick: async () => { if (prefs[key] === v || (key === 'dir' && !(await mayLose()))) return; prefs[key] = v; keep(); press(); redraw(key); } }, text)));
    press();
    return row;
  };
  const tick = (key, text) => {
    const box = el('input', { type: 'checkbox', checked: prefs[key] ? '' : null });
    box.addEventListener('change', () => { prefs[key] = box.checked; keep(); redraw(key); });
    return el('label', {}, box, text);
  };
  const looks = el('div', { class: 'topo-looks no-print' }, choice('look', t('Look'), [['card', t('Cards')], ['icon', t('Icons')], ...(site === 'sites' ? [] : [['face', t('Front panels')]])]), choice('dir', t('Direction of the tree'), [['down', t('Top to bottom')], ['right', t('Left to right')]]),
    choice('line', t('Line style'), [['round', t('Rounded')], ['curve', t('Curved')]]), ...(site === 'sites' ? [] : [tick('providers', t('Providers')), tick('ports', t('Ports and speed')), tick('short', t('Short names')), tick('moves', t('Moving traffic'))]));
  const planLooks = el('div', { class: 'topo-looks no-print' }, tick('dark', t('Dark picture')), tick('short', t('Short names')), tick('moves', t('Moving traffic')));
  looks.hidden = mode !== 'map'; planLooks.hidden = mode !== 'plan'; // at once, not when the map has come
  const viewIn = el('div', { class: 'topo-view-in' }, looks, planLooks, files);
  // queue 146: how the map is drawn, behind one button; what is chosen is kept as before
  const viewBox = /** @type {HTMLDetailsElement} */ (el('details', { class: 'topo-view no-print' }, el('summary', { class: 'btn ghost' }, t('How it is drawn')), viewIn));
  const shut = (e) => {
    if (!root.contains(viewBox)) { document.removeEventListener('pointerdown', shut, true); document.removeEventListener('keydown', shut, true); return; }
    if (viewBox.open && (e.type === 'pointerdown' ? !viewBox.contains(e.target) : e.key === 'Escape')) viewBox.open = false;
  };
  const note = el('div', { class: 'muted topo-note' });
  const hid = el('div', { class: 'topo-hid no-print' });
  const vlanSel = el('select', { 'aria-label': 'VLAN', hidden: true, onchange: () => { prefs.vlan = Number(vlanSel.value); keep(); draw(); drawPanel(); } });
  // only this: the rest of the map is out of the way; for this visit
  let only = '';
  const onlySel = el('select', { 'aria-label': t('Show only this'), onchange: async () => { only = onlySel.value; if (only && arrange.on) arrange.set(false); if (only.startsWith('vlan:')) await readLayers(); regrow(); } });
  const body = el('div', { class: 'topo-body' });
  const worth = el('div', {});
  const stage = createStage({ body, qs: site === 'all' || site === 'sites' ? '' : `?site=${site}`, events: site !== 'sites', place: siteSel.selectedOptions[0]?.textContent || '',
    title: (k) => title(k), provider: (k, port) => { const p = top.providers.find((x) => x.device === k && x.port === port); return p?.name || port; },
    chips, fullest, pick: (k) => { if (byKey.has(k) || providerOf(k)) { if (live.drop.has(k)) reveal(k); pick(k, null, !stage.wall()); } },
    onWall: () => { if (mode === 'list' && stage.wall()) setMode('map'); else if (map) { draw2(); map.fit(); } },
    onMoment: (time, h) => { moment = time; history = h; watchStop(); settle(); if (map) { draw(); drawPanel(); buttons(); } },
    idle: () => { if (!map) return; pick(null); map.fit(); } });
  if (site !== 'sites') stage.layers.append(choice('layer', t('What the map shows'), [['now', t('Usual')], ['load', t('Load')], ['bad', t('Problems')], ['vlan', 'VLAN'], ['wifi', 'Wi-Fi'], ['health', t('Health')]]), vlanSel, onlySel);
  const head = el('div', { class: 'btn-row no-print' }, siteSel, site === 'sites' ? null : modes);
  const printBtn = button(t('Print'), () => window.print());
  const wallBtn = button(t('Wall screen'), () => stage.setWall(true));
  const acts = el('div', { class: 'topo-more', onclick: (e) => { if (e.target.closest('button')) viewBox.open = false; } },
    ...(site === 'sites' ? [] : [mayThings ? openBtn : null, mayThings ? readBtn : null, isAdmin ? arrangeBtn : null, isAdmin ? groupBtn : null, isAdmin ? planBtn : null, isAdmin ? noPlanBtn : null, isAdmin ? resetBtn : null]));
  const tools = site === 'sites' ? null : el('div', { class: 'topo-tools no-print' }, el('div', { class: 'topo-search' }, find, found), acts, file, isAdmin ? saveBtn : null);
  // On a phone the map began under seven rows of buttons (queue 152, T6): there
  // the search stays, with "View" beside it, which holds the rest. What is to be
  // saved stays in sight. "screen": printing moves nothing.
  const narrow = matchMedia('screen and (max-width: 900px)');
  const place = () => {
    if (narrow.matches) { acts.append(wallBtn, printBtn); viewIn.append(acts); (tools?.firstChild || head.lastChild).after(viewBox); }
    else { tools?.firstChild.after(acts); head.append(viewBox, printBtn, wallBtn); } // not in the line above the map: on a laptop it took a second one
    viewBox.hidden = !narrow.matches && looks.hidden && planLooks.hidden;
  };
  const turned = () => { if (root.contains(viewBox)) place(); else narrow.removeEventListener('change', turned); };
  narrow.addEventListener('change', turned);
  place();
  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Topology')), head), tools || '',
    note, hid, arrange.bar, stage.box, worth);
  const leave = (e) => { if (!root.contains(arrange.bar)) window.removeEventListener('beforeunload', leave); else if (unsaved()) e.preventDefault(); };
  window.addEventListener('beforeunload', leave);
  const away = async (e) => {
    if (!root.contains(arrange.bar)) { document.removeEventListener('click', away, true); return; }
    const a = e.target.closest?.('a[href^="#/"]');
    if (!a || !unsaved() || e.ctrlKey || e.metaKey || e.shiftKey) return;
    e.preventDefault(); e.stopPropagation();
    if (await mayLose()) { moved = {}; wrote = null; sitesMoved = {}; mainSite = null; location.hash = a.getAttribute('href'); }
  };
  document.addEventListener('click', away, true);
  const keys = (e) => { if (!root.contains(arrange.bar)) document.removeEventListener('keydown', keys); else arrange.key(e); };
  document.addEventListener('keydown', keys);
  for (const e of ['pointerdown', 'keydown']) document.addEventListener(e, shut, true);

  const qs = site === 'all' || site === 'sites' ? '' : `?site=${site}`;
  let fresh = null; // what the server answered; top: of it, or of the past, what is shown
  let moment = null; let history = null;
  let trouble = outage([], new Map());
  let top = { nodes: [], links: [], providers: [], layout: {}, shown: { root: '', hidden: [], folded: [] } };
  let things = { devices: [], groups: [], minutes: 0, keepDays: 30 };
  let groups = []; // the departments, when they are shown
  let picture = null; // of the plan: { at, url }
  const dirNow = () => (mode === 'plan' ? 'plan' : prefs.dir);
  let fleetMap = null;
  let layers = null; // of the view: VLANs, Wi-Fi, health; read when one of them is shown
  const byDevice = new Map(); const byKey = new Map(); const seenOn = new Map(); // MAC → { dev, port, thing }
  let tree = { parent: new Map(), kids: new Map(), roots: [] }; // of the whole view
  let live = visible(tree, top.shown); // of what is drawn
  let own = readShown(site); // null: as saved for everyone
  const shown = () => own || top.shown;
  const opened = new Set(); let moved = {}; let wrote = null; let wroteFrom = []; // captions and frames changed here, and what they were
  const notesNow = () => wrote || top.notes || [];
  const noteTo = (n, how2) => { if (mode === 'plan') return { ...n }; const a = how2({ x: n.x, y: n.y }, prefs.look); const b = how2({ x: n.w || 0, y: n.h || 0 }, prefs.look); return { ...n, x: a.x, y: a.y, w: b.x, h: b.y }; };
  let sitesMoved = {}; let mainSite = null; // of the map of the sites
  let picked = null; // { key, mac }
  let map = null; let panel = null; let edited = false;

  async function loadData() {
    if (site === 'sites') { fleetMap = await api.get(`/api/topology/sites?dir=${prefs.dir}`); return; }
    const [a, b, c] = await Promise.all([api.get(`/api/topology${qs}${qs ? '&' : '?'}dir=${dirNow()}${prefs.look === 'face' ? '&ports=1' : ''}`), mayThings ? api.get(`/api/topology/things${qs}`) : things, mode === 'groups' ? api.get(`/api/topology/groups${qs}`) : null]);
    if (mode === 'plan' && a.plan && picture?.at !== a.plan.at) picture = { at: a.plan.at, url: await dataUrl(await api.get(`/api/topology/plan${qs}`)) };
    if (EXTRA.includes(prefs.layer) || only.startsWith('vlan:')) await readLayers();
    fresh = a; things = b; groups = c?.groups || [];
    // the name people gave it on the map (queue 114) is what the map calls it
    const own = new Map();
    for (const n of a.nodes) if (n.own) { n.real = n.name; n.name = n.own; own.set(n.deviceId, n.own); }
    for (const d of things.devices) d.name = own.get(d.deviceId) || d.name;
    byDevice.clear(); seenOn.clear();
    for (const d of things.devices) {
      d.ports.sort(portOrder);
      byDevice.set(d.deviceId, d);
      for (const p of d.ports) for (const x of p.things) seenOn.set(x.mac.toLowerCase(), { dev: d, port: p, thing: x });
    }
    settle();
  }

  async function readLayers() { layers = await api.get(`/api/topology/layers${qs}`); }
  // the choices above the map follow what there is
  function drawChoices() {
    const list = layers?.vlans || [];
    if (list.length && !list.some((v) => v.id === prefs.vlan)) prefs.vlan = (list.find((v) => v.id !== 1) || list[0]).id;
    clear(vlanSel).append(...(list.length ? list.map((v) => el('option', { value: v.id }, `VLAN ${v.id}${v.name ? ` · ${v.name}` : ''}`)) : [el('option', { value: 0 }, t('no VLANs are seen'))]));
    vlanSel.value = String(list.length ? prefs.vlan : 0); vlanSel.hidden = prefs.layer !== 'vlan' || mode === 'list' || mode === 'groups';
    const part = (label, options) => (options.length ? [el('optgroup', { label }, ...options.map(([v, text]) => el('option', { value: v }, text)))] : []);
    clear(onlySel).append(el('option', { value: '' }, t('Show everything')), ...part(t('Only the devices'), Object.entries(ROLE_LABELS).filter(([r]) => top.nodes.some((n) => n.managed && n.role === r)).map(([r, text]) => [`role:${r}`, text])),
      ...part(t('Only the department'), (things.groups || []).map((g) => [`group:${g.id}`, g.name])), ...part(t('Only the VLAN'), list.map((v) => [`vlan:${v.id}`, `VLAN ${v.id}${v.name ? ` · ${v.name}` : ''}`])));
    onlySel.value = only; if (onlySel.value !== only) { only = ''; onlySel.value = ''; }
    onlySel.hidden = mode !== 'map';
  }
  // onlyThis: what is hidden besides when only a part is asked for
  function onlyThis() {
    if (!only || mode !== 'map') return [];
    const [what, v] = only.split(':'); const id = Number(v);
    const match = { role: (k) => byKey.get(k).managed && byKey.get(k).role === v, vlan: (k) => !!vlanPorts(layers?.devices[k], id)?.length,
      group: (k) => !!deviceOf(k)?.ports.some((p) => p.group === id || p.things.some((x) => x.group === id)) }[what];
    return keepOnly([...byKey.keys()], tree.parent, match);
  }

  // settle: from what is stored to what is shown, now or at a time in the past
  function settle() {
    if (!fresh) return;
    top = moment === null ? { ...fresh } : { ...fresh, ...past(fresh, history, moment) };
    byKey.clear();
    // a phone or a computer that speaks LLDP is in the list of its port already
    const hide = new Set(top.nodes.filter((n) => n.endpoint && n.mac && seenOn.has(n.mac.toLowerCase())).map((n) => n.key));
    top.nodes = top.nodes.filter((n) => !hide.has(n.key));
    top.links = top.links.filter((l) => !hide.has(l.a) && !hide.has(l.b));
    for (const n of top.nodes) byKey.set(n.key, n);
    grow(); drawChoices();
  }

  // grow: who hangs on whom, from the chosen device or the best router on
  function grow() {
    const links = (k) => top.links.filter((l) => l.a === k || l.b === k).length;
    const weight = new Map(top.nodes.map((n) => [n.key, (n.key === shown().root ? 1e6 : 0) + (n.managed && !n.outside && n.role === 'router' ? 1000 : 0) + (n.managed ? 100 : 0) + (n.outside ? -50 : 0) + links(n.key)]));
    const keys = [...byKey.keys()].sort((a2, b2) => weight.get(b2) - weight.get(a2) || byKey.get(a2).name.localeCompare(byKey.get(b2).name, 'en', { numeric: true }));
    tree = treeOf(keys, top.links.map((l) => ({ a: l.a, b: l.b, spare: l.ports.length > 0 && l.ports.every((p) => p.standby || p.down) })), shown().root);
    // the parts of one site stand one after another
    const order = [...new Set(tree.roots.map((k) => byKey.get(k).siteId || 0))]; const at = new Map(tree.roots.map((k, i) => [k, order.indexOf(byKey.get(k).siteId || 0) * 1e4 + i]));
    tree.roots.sort((x, y) => at.get(x) - at.get(y));
    // the order does not depend on what works now: nothing moves when a cable breaks
    for (const list of tree.kids.values()) list.sort((a, b) => a.localeCompare(b, 'en', { numeric: true }));
    trouble = outage(top.nodes, tree.parent);
    // on the plan stands what was put there, hidden on the diagram or not
    live = visible(tree, mode === 'plan' ? { hidden: [], folded: [] } : { hidden: [...shown().hidden, ...onlyThis()], folded: only ? [] : shown().folded });
  }

  // ---- what is drawn: hidden and folded branches, the main device
  function show(change) {
    const s = shown(); const next = { root: s.root, hidden: [...s.hidden], folded: [...s.folded] };
    change(next);
    keepShown(sameShown(next, top.shown) ? null : next);
    regrow();
  }
  function keepShown(v) {
    own = v;
    const all = allShown();
    if (v) all[site] = v; else delete all[site];
    try { localStorage.setItem(SHOWN, JSON.stringify(all)); } catch { /* private mode: for this page only */ }
  }
  function regrow() {
    grow();
    const p = picked && !live.drop.has(picked.key) && !shown().hidden.includes(picked.key) ? picked : null;
    draw(); pick(p?.key || null, p?.mac); buttons(); summary(); map.fit();
  }
  const without = (list, ...keys) => list.filter((k) => !keys.includes(k));
  const hide = (key) => show((s) => { s.hidden = [...without(s.hidden, key), key]; });
  const fold = (key) => show((s) => { s.folded = s.folded.includes(key) ? without(s.folded, key) : [...s.folded, key]; });
  // to see a node again, nothing on its way to the root may be hidden or folded
  const reveal = (key) => show((s) => { const way = pathUp(tree.parent, key); s.hidden = without(s.hidden, key, ...way); s.folded = without(s.folded, ...way.slice(1)); });
  const main = (key) => {
    show((s) => { s.root = key; });
    if (Object.keys({ ...top.layout, ...moved }).length) note.textContent = t('The boxes were placed by hand: reset the layout to have the tree drawn anew.');
  };
  function drawHidden() {
    clear(hid);
    if (mode !== 'map' || site === 'sites') return;
    const names = shown().hidden.filter((k) => byKey.has(k) || providerOf(k));
    if (names.length) hid.append(el('span', { class: 'muted' }, t('Hidden:')), ...names.map((k) => el('button', { class: 'topo-back', title: t('Show on the map'), onclick: () => reveal(k) }, providerOf(k) ? providerName(providerOf(k)) : title(k), ' ↩')));
    if (own) hid.append(el('button', { class: 'topo-to', onclick: () => { keepShown(null); regrow(); } }, t('Back to the map saved for everyone')));
  }

  const deviceOf = (key) => byDevice.get(byKey.get(key)?.deviceId);
  const title = (key) => { const n = byKey.get(key); return n ? n.key.startsWith('s:') && !n.own ? t('unmanaged switch') : n.name : key; };

  const sheet = () => (mode === 'plan' && top.plan ? planSize(top.plan) : null);
  const how = () => (sheet() ? { down: true, look: 'icon', curve: false, ports: prefs.layer === 'load', notes: notesNow().map((n) => noteTo(n, toLook)), plan: { ...sheet(), url: picture?.url, dark: prefs.dark } } : { down: prefs.dir === 'down', look: prefs.look, curve: prefs.line === 'curve', ports: prefs.ports, notes: notesNow().map((n) => noteTo(n, toLook)), frames: siteFrames(), roomy: siteFrames().length > 0 });
  // a frame round each site, on the map of all of them
  function siteFrames() {
    if (site !== 'all' || mode !== 'map') return [];
    const by = new Map();
    // what is not in Mayak belongs where it hangs
    const siteOf = (n) => (n.managed ? n : pathUp(tree.parent, n.key).map((k) => byKey.get(k)).find((x) => x.managed))?.siteId || 0;
    for (const n of top.nodes) if (!live.drop.has(n.key)) by.set(siteOf(n), [...(by.get(siteOf(n)) || []), n]);
    if (by.size < 2) return [];
    return [...by].filter(([id]) => id).map(([id, list]) => {
      const all = list.filter((n) => n.managed && n.status !== 'disabled'); const on = all.filter((n) => n.status === 'online' || n.status === 'stale').length; const mine = new Set(list.map((n) => n.key));
      return { title: sites.find((s) => s.id === id)?.name || '', note: tf('online {n} of {all}', { n: on, all: all.length }), color: on === all.length ? 'var(--text-faint)' : 'var(--red)',
        keys: [...mine, ...(prefs.providers ? top.providers.filter((p) => mine.has(p.device)).map((p) => p.key) : [])] };
    });
  }
  const providerOf = (key) => top.providers.find((p) => p.key === key);
  const providerName = (p) => p.name || t('Provider');
  const PROVIDER_STATE = { up: t('internet'), down: t('no link'), silent: t('no answer'), unknown: t('not known') };
  const providerColor = (p) => (p.state === 'down' || p.state === 'silent' ? 'var(--red)' : p.state === 'unknown' ? 'var(--text-faint)' : 'var(--map-provider)');

  // countsOf: what is connected now, by kind
  function countsOf(d) {
    const n = new Map();
    for (const p of d.ports) for (const x of p.things) if (x.online) n.set(x.kind || '', (n.get(x.kind || '') || 0) + 1);
    return Object.keys(KINDS).filter((k) => n.has(k)).map((k) => ({ icon: k, n: n.get(k), tip: `${KINDS[k]}: ${n.get(k)}` }));
  }

  // brokenBy: a line that does not work: the cause of an outage, or only behind it
  const brokenBy = (l) => (p) => (!p.down ? '' : trouble.behind.has(l.a) || trouble.behind.has(l.b) || !byKey.get(l.a)?.managed || !byKey.get(l.b)?.managed ? 'behind' : 'cause');
  const hintsOf = (d) => (d && moment === null ? d.ports.flatMap((p) => p.hints || []).filter((h) => h.kind === 'errors' || h.kind === 'slow').length : 0);
  const sick = (n) => n.managed && !n.outside && !['online', 'stale', 'disabled'].includes(n.status);
  const sickProvider = (p) => p.state === 'down' || p.state === 'silent';
  const sickLine = (l) => l.ports.some((p) => p.down || load(p) >= 0.8);

  // ---- the line above the map, and the fullest lines
  function chips() {
    if (site === 'sites') {
      const all = fleetMap?.links.flatMap((l) => l.tunnels) || []; const down = all.filter((x) => !x.up).length; const off = fleetMap?.sites.reduce((s, x) => s + x.down, 0) || 0;
      return [{ text: tf('tunnels between them: {n}', { n: all.length }) }, down ? { text: tf('down: {n}', { n: down }), cls: 'bad' } : null, off ? { text: tf('devices that do not answer: {n}', { n: off }), cls: 'bad' } : null].filter(Boolean);
    }
    const all = top.nodes.filter((n) => n.managed && !n.outside && n.status !== 'disabled'); const on = all.filter((n) => n.status === 'online' || n.status === 'stale');
    const cause = [...trouble.causes]; const other = all.filter((n) => sick(n) && n.status !== 'offline');
    const lines = top.links.flatMap((l) => l.ports.filter((p) => brokenBy(l)(p) === 'cause' && !cause.includes(l.a) && !cause.includes(l.b)).map(() => l));
    const net = top.providers.filter(sickProvider); const worthN = moment === null ? things.devices.reduce((s, d) => s + d.ports.reduce((m, p) => m + (p.hints?.length || 0), 0), 0) : 0;
    return [{ text: tf('Online: {n} of {all}', { n: on.length, all: all.length }), cls: on.length === all.length ? 'good' : '' },
      cause.length ? { cls: 'bad', text: tf('Do not answer: {names}', { names: cause.length > 3 ? cause.length : cause.map(title).join(', ') }), go: () => pick(cause[0], null, true) } : null,
      trouble.behind.size ? { cls: 'bad', text: tf('behind them: {n}', { n: trouble.behind.size }) } : null,
      trouble.lost ? { cls: 'bad', text: tf('without the network: {n}', { n: trouble.lost }) } : null,
      lines.length ? { cls: 'bad', text: tf('Lines lost: {n}', { n: lines.length }), go: () => pick(lines[0].b, null, true) } : null,
      other.length ? { cls: 'warn', text: tf('Not read: {n}', { n: other.length }), go: () => pick(other[0].key, null, true) } : null,
      ...net.map((p) => ({ cls: 'bad', text: `${providerName(p)}: ${PROVIDER_STATE[p.state]}`, go: () => pick(prefs.providers ? p.key : p.device, null, true) })),
      worthN && !stage?.wall() ? { cls: 'warn', text: tf('Worth a look: {n}', { n: worthN }), go: () => worth.scrollIntoView({ behavior: 'smooth' }) } : null].filter(Boolean);
  }
  function fullest() {
    const names = prefs.short ? shortNames(top.nodes.filter((n) => n.managed && !n.outside).map((n) => n.name)) : (n) => n; const said = (k) => names(title(k)); // as on the boxes
    const list = top.links.flatMap((l) => l.ports.filter((p) => !p.down && !p.standby).map((p) => ({ key: tree.parent.get(l.a) === l.b ? l.a : l.b, name: `${said(l.a)} – ${said(l.b)}`, load: load(p), bps: Math.max(p.aBps || 0, p.bBps || 0) })));
    for (const p of top.providers) list.push({ key: prefs.providers ? p.key : p.device, name: `${said(p.device)} – ${p.name || p.port}`, load: load({ speed: p.speed, aBps: p.rxBps, bBps: p.txBps }), bps: Math.max(p.rxBps || 0, p.txBps || 0) });
    return list.filter((x) => x.load != null).sort((a, b) => b.load - a.load || b.bps - a.bps).slice(0, 6).map((x) => ({ ...x, said: `${bps(x.bps)} · ${percent(x.load)}` }));
  }

  const hintsOn = (k) => (moment === null ? deviceOf(k)?.ports.flatMap((p) => p.hints || []) || [] : []);
  const HEALTH = { warm: (x) => `${x.temperature} °C`, errors: (x) => tf('damaged frames on ports: {n}', { n: x.n }), slow: (x) => tf('slow ports: {n}', { n: x.n }), routeros: (x) => `RouterOS ${x.now} → ${x.latest}`, firmware: () => t('old firmware (RouterBOARD)') };
  // onAir: the channels of a device and who is on them; the clients of an
  // access point that a CAPsMAN manages are known from the map alone
  function onAir(key) {
    const d = layers?.devices[key]; const seen = (deviceOf(key)?.ports || []).flatMap((p) => p.things).filter((x) => x.wifi && x.online);
    const clients = Math.max(d?.clients || 0, seen.length);
    if (!d?.radios?.length && !clients) return null;
    return { channels: [...new Set((d?.radios || []).map((r) => channelOf(r.frequency)).filter(Boolean))], clients, weak: Math.max(d?.weak || 0, seen.filter((x) => x.signal != null && x.signal < -70).length) };
  }
  // the layers tell of now: with the slider in the past the map is the usual one
  const layerNow = () => (moment !== null && EXTRA.includes(prefs.layer) ? 'now' : prefs.layer);
  // checked: its ports were read, and this user may see what was found there
  const checked = (k) => mayThings && !!deviceOf(k)?.readAt;
  // inLayer: what the layer makes of a box: other words, a colour, or pale
  function inLayer(n, state) {
    if (!layers || state || layerNow() !== prefs.layer || !EXTRA.includes(prefs.layer)) return {};
    const d = layers.devices[n.key]; const first = n.board || ROLE_LABELS[n.role] || n.platform || '';
    const say = (text, color, more) => ({ lines: [first, text], brief: text, ...(color ? { color, dot: color } : {}), warn: '', ...more });
    if (prefs.layer === 'vlan') {
      const ports = vlanPorts(d, prefs.vlan);
      if (!ports) return say(t('its VLANs are not known'), PALE, { dim: true });
      return ports.length ? say(ports.length > 2 ? tf('ports with it: {n}', { n: ports.length }) : tf('ports: {names}', { names: ports.map((p) => p.name).join(', ') }), CHOSEN, { tip: [title(n.key), ...ports.map((p) => `${p.name}: ${{ access: t('for one computer (access)'), trunk: t('tagged (trunk)'), hybrid: t('tagged and not (hybrid)') }[p.role]}`)].join('\n') }) : say(tf('no VLAN {id}', { id: prefs.vlan }), PALE, { dim: true });
    }
    if (prefs.layer === 'wifi') {
      const w = onAir(n.key);
      if (!w) return { dim: true, warn: '' };
      return say([tf('clients: {n}', { n: w.clients }), w.weak ? tf('weak: {n}', { n: w.weak }) : ''].filter(Boolean).join(' · '), w.weak ? LOOK : GOOD, w.channels.length ? { lines: [tf('ch. {n}', { n: w.channels.join(', ') }), [tf('clients: {n}', { n: w.clients }), w.weak ? tf('weak: {n}', { n: w.weak }) : ''].filter(Boolean).join(' · ')] } : {});
    }
    if (!n.managed) return { dim: true };
    if (n.status !== 'online') return { lines: [first, STATUS_LABELS[n.status] || n.status], brief: STATUS_LABELS[n.status] || n.status, warn: '' }; // nothing is known of it now
    const bad = health(d, hintsOn(n.key)); const warmth = d?.temperature != null ? `${d.temperature} °C` : '';
    if (!bad.length && !checked(n.key)) return say(warmth || t('ports not checked'), PALE, { dot: undefined, tip: [title(n.key), warmth, t('ports not checked')].filter(Boolean).join('\n') });
    if (!bad.length) return say(warmth ? tf('all is well, {n} °C', { n: d.temperature }) : t('all is well'), GOOD);
    return say(bad.map((x) => HEALTH[x.kind](x)).join(' · '), bad[0].bad ? BAD : LOOK, { tip: [title(n.key), ...bad.map((x) => HEALTH[x.kind](x))].join('\n') });
  }
  // lineIn: the same of a line
  function lineIn(l, p) {
    if (!layers || p.down || layerNow() !== prefs.layer) return {};
    if (prefs.layer === 'vlan') return { on: { color: 'var(--map-fast)', dash: null }, cut: { color: 'var(--red)', dash: '7 6', width: 3, tip: [`${title(l.a)} ${p.a || '?'} ↔ ${title(l.b)} ${p.b || '?'}`, tf('VLAN {id} ends here: only one end of the cable has it', { id: prefs.vlan })].join('\n') }, off: { color: 'var(--text-faint)', off: true }, unknown: { color: 'var(--text-faint)', off: true } }[vlanLine(layers, l, p, prefs.vlan)];
    return prefs.layer === 'health' ? hintsAt(l, p).length ? { color: LOOK } : checked(l.a) || checked(l.b) ? { color: GOOD } : {} : {};
  }

  function model() {
    const only = prefs.layer === 'bad'; const moves = prefs.moves && !only && !EXTRA.includes(prefs.layer) && top.links.length <= MANY;
    const short = prefs.short ? shortNames(top.nodes.filter((n) => n.managed && !n.outside).map((n) => n.name)) : (n) => n;
    const onMap = new Set(top.nodes.filter((n) => n.mac).map((n) => n.mac.toLowerCase()));
    /** @type {any[]} */
    const nodes = top.nodes.filter((n) => !live.drop.has(n.key)).map((n) => {
      const wire = n.key.startsWith('s:'); const d = byDevice.get(n.deviceId);
      const warn = hintsOf(d);
      const state = trouble.causes.has(n.key) ? 'cause' : trouble.behind.has(n.key) ? 'behind' : '';
      const said = state === 'cause' ? (n.since ? tf('no answer since {time}', { time: clock(n.since) }) : t('does not answer')) : state ? tf('behind {name}', { name: short(title(trouble.behind.get(n.key))) }) : '';
      const now = n.clients ? tf('connected now: {n}', { n: n.clients }) : '';
      const at = n.managed ? [n.address, n.outside ? t('other site') : n.status !== 'online' ? STATUS_LABELS[n.status] || n.status : n.cpu != null ? `CPU ${n.cpu}%` : ''].filter(Boolean).join(' · ') : '';
      return { key: n.key, state, dim: only && !sick(n) && !warn && !top.links.some((l) => (l.a === n.key || l.b === n.key) && sickLine(l)) && !top.providers.some((p) => p.device === n.key && sickProvider(p)), title: n.managed ? short(n.name) : title(n.key), dashed: !n.managed, faded: n.outside, icon: n.managed ? deviceIcon(n.role, n.board) : wire ? 'switch' : strangerIcon(n),
        lines: wire ? [n.port ? n.said || tf('on port {port}', { port: n.port }) : t('between these devices')] : n.managed ? [n.board || ROLE_LABELS[n.role] || n.role, said || at] : [n.board || n.platform || t('not in Mayak'), n.address || t('not in Mayak')],
        color: !n.managed || state === 'behind' ? 'var(--text-faint)' : n.status === 'online' || n.status === 'stale' ? ROLE_COLOR[n.role] || 'var(--map-switch)' : 'var(--red)',
        dot: state === 'behind' ? 'var(--text-faint)' : n.managed ? STATUS_COLOR[n.status] || 'var(--red)' : null,
        counts: d && n.clients ? countsOf(d) : [], foot: how().look === 'icon' && n.clients ? tf('connected: {n}', { n: n.clients }) : now, ...(state && n.lost ? { counts: [], foot: tf('without the network: {n}', { n: n.lost }) } : {}), footTip: mayThings && d ? t('Connected now: click to open or close the list') : t('Connected now'),
        warn: warn ? t('Something is wrong with a cable: click the box') : '',
        tip: [title(n.key), n.managed ? STATUS_LABELS[n.status] || n.status : '', state ? said : '', n.said, n.address, n.board || n.platform, n.version].filter(Boolean).join('\n'),
        block: d && moment === null && opened.has(n.key) ? blockOf(d, onMap) : null, brief: state === 'cause' ? t('no answer') : '', count: n.clients || 0, countIcon: d ? countsOf(d).sort((x, y) => y.n - x.n)[0]?.icon : n.role === 'ap' ? 'mobile' : 'pc',
        ports: (n.ports || []).map((p) => ({ sfp: !!plug(p.name), off: p.disabled, color: n.status === 'online' ? portColor(p) : 'var(--map-off)', tip: [p.name, n.status === 'online' ? portSpeed(p) : t('not known'), p.comment].filter(Boolean).join(' · ') })),
        acts: [n.key !== tree.roots[0] && { act: 'hide', tip: t('Hide from the map with everything behind it') },
          live.folded.has(n.key) ? { act: 'fold', text: `+${live.folded.get(n.key)}`, tip: t('Unfold the branch') } : live.kids.get(n.key)?.length ? { act: 'fold', tip: t('Fold the branch') } : null].filter(Boolean), ...inLayer(n, state) };
    });
    /** @type {any[]} */
    const links = top.links.filter((l) => !live.drop.has(l.a) && !live.drop.has(l.b)).map((l) => {
      const lines = (l.ports.length ? l.ports : [{ a: '', b: '' }]).map((p) => ({ ...cable(l, p, title, { layer: prefs.layer, moves, broken: brokenBy(l)(p) }), ...lineIn(l, p), port: p }));
      lines.sort((x, y) => Number(!!x.down) - Number(!!y.down) || Number(!!x.standby) - Number(!!y.standby) || y.width - x.width);
      return { a: l.a, b: l.b, lines, dim: (only && !sickLine(l)) || (layerNow() === 'vlan' && lines.every((x) => x.off)) || (layerNow() === 'wifi' && !l.wireless), label: labelOf(l, tree.parent.get(l.a) === l.b ? l.b : l.a, prefs.layer, brokenBy(l)) };
    });
    if (mode === 'plan') return onSheet(nodes, links);
    if (prefs.providers) {
      for (const p of top.providers) {
        if (live.drop.has(p.device) || shown().hidden.includes(p.key)) continue;
        const color = providerColor(p); const wire = p.state === 'up' ? WORKS : color; const full = load({ speed: p.speed, aBps: p.rxBps, bBps: p.txBps });
        const tip = [`${providerName(p)} ↔ ${title(p.device)} ${p.port}`, [PROVIDER_STATE[p.state], p.speed].filter(Boolean).join(' · '), p.rxBps == null ? '' : `↓ ${bps(p.rxBps)} ↑ ${bps(p.txBps)}`, p.comment].filter(Boolean).join('\n');
        const v = { speed: p.speed, aBps: p.rxBps, bBps: p.txBps }; const ok = p.state === 'up';
        nodes.push({ key: p.key, pill: true, dim: only && !sickProvider(p), title: providerName(p), lines: [ok && p.rxBps != null ? `↓ ${tight(p.rxBps)}  ↑ ${tight(p.txBps)}` : PROVIDER_STATE[p.state]], icon: 'provider', color, tip, acts: [{ act: 'hide', tip: t('Hide from the map') }] });
        links.push({ a: p.key, b: p.device, labelAtA: true, dim: only && !sickProvider(p), lines: [{ tip, pulse: sickProvider(p), flow: ok && moves ? flow(p.key, p.device, v, prefs.layer) : null, color: ok && prefs.layer === 'load' ? heat(full) : ok && full >= 0.8 ? 'var(--red)' : wire, width: prefs.layer === 'load' ? 2 + Math.min(1, full || 0) * 6 : 2.2, dash: p.state === 'up' ? null : '6 5' }],
          label: { pill: [shortSpeed(p.speed), plug(p.port), full >= 0.5 ? `${Math.round(full * 100)}%` : ''].filter(Boolean).join(' '), color: full >= 0.8 ? 'var(--red)' : wire, text: cut(p.port, 22), short: cut(p.port, 14) } });
      }
    }
    return { nodes, links };
  }
  // onSheet: on the plan stand the devices of Mayak, with lines between those
  // that have a place; the others wait under it, where an admin sees them
  function onSheet(nodes, links) {
    const size = sheet(); const kept = { ...top.layout, ...moved };
    const shownHere = nodes.filter((n) => byKey.get(n.key).managed && !byKey.get(n.key).outside && (onPlan(kept[n.key], size) || (isAdmin && !stage.wall()) || (isAdmin && byKey.get(n.key).status === 'offline'))).map((n) => ({ ...n, block: null, acts: [], counts: [], warn: '' }));
    const placed = (k) => onPlan(kept[k], size) && shownHere.some((n) => n.key === k);
    return { nodes: shownHere, links: links.filter((l) => placed(l.a) && placed(l.b)) };
  }
  function places(m, plain) {
    if (mode === 'plan') return planPlaces(m.nodes.map((n) => n.key), { ...top.layout, ...moved }, sheet()).pos;
    const above = new Map();
    for (const n of m.nodes) if (n.pill) { const { device } = providerOf(n.key); above.set(device, [...(above.get(device) || []), n.key]); }
    const auto = layoutTree(live, { ...how(), above, aspect: map.aspect(), blocks: plain ? new Map() : new Map(m.nodes.filter((n) => n.block).map((n) => [n.key, n.block])) });
    const kept = Object.fromEntries(Object.entries({ ...top.layout, ...moved }).map(([k, p]) => [k, toLook(p, prefs.look)]));
    return beside(auto, kept, m.nodes.map((n) => n.key), LOOKS[prefs.look]);
  }
  const parents = () => new Map([...live.parent, ...top.providers.filter((p) => live.parent.has(p.device) && !live.roots.includes(p.device)).map((p) => /** @type {[string, string]} */ ([p.key, p.device]))]);
  const draw = () => { const m = model(); drawn = m; map.draw(m, places(m), parents(), { ...how(), grow: stage.wall() ? 2.2 : 1 }); stage.update(); };
  const draw2 = () => (site === 'sites' ? renderSites() : draw());

  // another way to draw: the whole map again; each direction has places of its own
  async function redraw(key) {
    if (site === 'sites') { if (key === 'dir') { sitesMoved = {}; loadData().then(() => { renderSites(); map.fit(); }).catch((e) => { note.textContent = te(e.message); }); } else if (map) { renderSites(); map.fit(); } return; }
    if (key === 'layer' && EXTRA.includes(prefs.layer)) { try { await readLayers(); } catch (e) { note.textContent = te(e.message); return; } }
    if (key === 'layer') drawChoices();
    if (key === 'layer' && map) { draw(); body.querySelector('.topo-legend')?.replaceWith(legend()); return; }
    if (mode === 'plan') { if (map) draw(); return; }
    if (key === 'dir') { moved = {}; wrote = null; arrange.forget(); }
    if (key === 'dir' || (key === 'look' && prefs.look === 'face')) await refresh(true);
    if (!map) return;
    draw(); buttons(); map.fit(); body.querySelector('.topo-legend')?.replaceWith(legend());
  }

  // wayOut: a node, what is before it up to the router, and the providers of
  // that router that work: which of several is in use the map does not know
  function wayOut(key) {
    const l = linkOf(key);
    if (l) return new Set([l.a, l.b]);
    const p = providerOf(key);
    if (p) return new Set([key, ...pathUp(tree.parent, p.device)]);
    const way = pathUp(tree.parent, key); const last = way[way.length - 1];
    return new Set([...way, ...top.providers.filter((x) => x.device === last && x.state === 'up').map((x) => x.key)]);
  }

  const linkOf = (key) => (key?.startsWith('l:') ? top.links.find((l) => lineKey(l) === key) : null);
  // the ends of a cable whose traffic is stored, the upper one first
  const endsOf = (l, p) => [[l.a, p.a, l.b], [l.b, p.b, l.a]].filter(([k, port]) => port && byKey.get(k)?.managed && !byKey.get(k).outside)
    .map(([k, port, other]) => ({ deviceId: byKey.get(k).deviceId, port, name: title(k), other: title(other) }));
  // hintsAt: what is wrong with the two ports of a cable
  const hintsAt = (l, p) => (moment !== null ? [] : [[l.a, p.a], [l.b, p.b]].flatMap(([k, port]) => {
    const at = deviceOf(k)?.ports.find((x) => x.port === port);
    return (at?.hints || []).filter((h) => h.kind === 'errors' || h.kind === 'slow').map((h) => `${title(k)} ${port}: ${hintText(h, at)}`);
  }));
  // about: what the card beside the mouse says
  function about(target) {
    if (stage.wall()) return null;
    if (target.key) { const n = drawn.nodes.find((x) => x.key === target.key); return n && { lines: [...(n.tip || n.title).split('\n'), n.foot, ...(n.counts || []).map((c) => c.tip)] }; }
    const l = drawn.links.find((x) => `${x.a} ${x.b}` === target.link); const x = l?.lines[target.line];
    if (!x) return null;
    const p = target.end ? providerOf(target.end) : null; const real = p ? null : top.links.find((y) => `${y.a} ${y.b}` === target.link);
    const ends = moment !== null ? [] : p ? [{ deviceId: byKey.get(p.device)?.deviceId, port: p.port, name: title(p.device), other: providerName(p) }] : x.port ? endsOf(real, x.port) : [];
    return { lines: [...x.tip.split('\n'), ...(real && x.port ? hintsAt(real, x.port) : []).map((s) => `⚠ ${s}`)], ends };
  }
  function lineCard(l) {
    return linePanel({ link: l, title, pick: (k) => pick(k, null, true), down: l.ports.length > 0 && l.ports.every((p) => p.down), history: () => (month && Date.now() - monthAt < 60000 ? month : (monthAt = Date.now(), month = api.get(`/api/topology/history${qs}${qs ? '&' : '?'}hours=720`).catch((e) => { month = null; throw e; }))),
      cables: (l.ports.length ? l.ports : [{ a: '', b: '' }]).map((p) => ({ said: `${p.a || '?'} ↔ ${p.b || '?'}`, about: aboutCable(l, p), ends: moment === null ? endsOf(l, p) : [], hints: hintsAt(l, p), acts: actsOf(l, p) })) });
  }
  let month = null; let monthAt = 0; // what happened to the lines in 30 days, asked when a line is opened
  let drawn = { nodes: [], links: [] };

  function pick(key, mac = null, look = false) {
    if (picked?.key !== key) watchStop();
    picked = key ? { key, mac } : null; edited = false;
    if (map) {
      if (mac && mode === 'map' && !opened.has(key)) { opened.add(key); draw(); buttons(); }
      map.mark(picked ? { keys: wayOut(key), main: key, row: mac } : null);
      if (look && key && !linkOf(key)) map.center(key, listFirst ? 0 : 340);
    }
    drawPanel();
  }

  // ---- the panel beside the map: one device or one connected thing
  const pathLine = (key, first) => {
    const keys = pathUp(tree.parent, key); const out = first ? [first] : [];
    keys.forEach((k, i) => {
      const l = i + 1 < keys.length && top.links.find((x) => (x.a === k && x.b === keys[i + 1]) || (x.b === k && x.a === keys[i + 1]));
      const p = l && (l.ports.find((x) => !x.standby) || l.ports[0]);
      out.push(title(k));
      if (p) out.push((l.a === keys[i + 1] ? p.a : p.b) || '?');
    });
    return el('div', { class: 'topo-path' }, el('span', { class: 'muted' }, t('Path to the router: ')), out.join(' → '));
  };
  const thingLine = (key, x) => el('button', { class: `topo-thing${x.online ? '' : ' gone'}`, onclick: () => pick(key, x.mac, true) },
    el('span', { title: KINDS[x.kind] }, iconEl(x.kind)), el('span', { class: 'n' }, nameOf(x)),
    el('span', { class: 'muted' }, [x.name ? x.addresses[0] : '', x.online ? '' : when(x.lastSeen)].filter(Boolean).join(' · ')));

  function leadsRow(d, p) {
    if (!p.leads) return null;
    if (!isAdmin) return el('div', { class: 'muted' }, LEADS[p.leads][p.sure ? 0 : 1]);
    const sel = el('select', { 'aria-label': t('What the port leads to') }, el('option', { value: '' }, p.sure ? t('let Mayak guess') : LEADS[p.leads][1]),
      ...Object.entries(LEADS).map(([k, [sure]]) => el('option', { value: k }, sure)));
    sel.value = p.sure ? p.leads : '';
    sel.addEventListener('change', () => change('/api/topology/ports', { deviceId: d.deviceId, port: p.port, kind: sel.value }));
    return sel;
  }
  // whose a thing is, or all that is on a port or a device; asked of admins
  function groupRow(label, of, now, dev, said) {
    const list = (things.groups || []).filter((g) => g.site === dev.site);
    if (!list.length) return null;
    const sel = el('select', { 'aria-label': label }, el('option', { value: 0 }, said), ...list.map((g) => el('option', { value: g.id }, g.name)));
    sel.value = String(now || 0);
    sel.addEventListener('change', () => change('/api/topology/group-of', { deviceId: dev.deviceId, ...of, group: Number(sel.value) }));
    return el('label', { class: 'topo-of no-print' }, label, sel);
  }
  const groupName = (id) => (things.groups || []).find((g) => g.id === id)?.name || '';
  async function change(url, what) {
    try { await api.put(url, what); edited = false; await refresh(true); } catch (e) { panel.append(el('div', { class: 'err' }, te(e.message))); }
  }

  // ---- live: the counters of one device every 2 s, because somebody asked
  let watch = null; // { key, timer, until, text }
  function watchStop(why = '') { if (watch) clearTimeout(watch.timer); watch = null; if (why && panel) panel.append(el('div', { class: 'err' }, why)); }
  function watchStart(key) { watchStop(); watch = { key, timer: null, until: Date.now() + LIVE_FOR, read: false }; watchTick(watch); drawPanel(); }
  async function watchTick(w) {
    if (watch !== w) return;
    if (!body.isConnected || Date.now() > w.until) { watchStop(); if (body.isConnected) drawPanel(); return; }
    if (!document.hidden) {
      let a;
      try { a = await api.get(`/api/traffic/${byKey.get(w.key).deviceId}/live`); } catch (e) { if (watch === w) { watchStop(te(e.message)); } return; }
      if (watch !== w || moment !== null) return;
      const rate = new Map(a.interfaces.map((x) => [x.name, x]));
      for (const l of fresh.links) for (const p of l.ports) {
        const mine = l.a === w.key ? p.a : l.b === w.key ? p.b : ''; const v = rate.get(mine);
        if (!v || v.rx_bps == null || p.down) continue;
        [p.aBps, p.bBps] = l.a === w.key ? [v.tx_bps, v.rx_bps] : [v.rx_bps, v.tx_bps]; w.read = true;
      }
      for (const p of fresh.providers) if (p.device === w.key && rate.get(p.port)?.rx_bps != null) { p.rxBps = rate.get(p.port).rx_bps; p.txBps = rate.get(p.port).tx_bps; w.read = true; }
      if (map && !map.busy()) { settle(); draw(); const y = panel.scrollTop; drawPanel(); panel.scrollTop = y; }
    }
    w.timer = setTimeout(() => watchTick(w), LIVE_EVERY);
  }
  async function forget(p, l) {
    if (!(await ask(tf('Forget the line {a} – {b}? The map stops showing it as lost. Do this when it was taken away on purpose.', { a: title(l.a), b: title(l.b) }), { yes: t('Forget') }))) return;
    try { await api.del(`/api/topology/cables/${p.cable}`); await refresh(true); } catch (e) { panel.append(el('div', { class: 'err' }, te(e.message))); }
  }

  async function erase(p, l) {
    if (!(await ask(tf('Delete the line {a} – {b} drawn by hand?', { a: title(l.a), b: title(l.b) }), { yes: t('Delete') }))) return;
    try { await api.del(`/api/topology/lines/${p.hand}`); await refresh(true); } catch (e) { panel.append(el('div', { class: 'err' }, te(e.message))); }
  }
  // by hand: a name on the map, a line to a device no cable is seen to
  function handPart(n) {
    if (!isAdmin || moment !== null || stage.wall() || (!n.managed && !n.key.startsWith('s:'))) return [];
    const seen = new Set(top.links.filter((l) => (l.a === n.key || l.b === n.key) && l.ports.some((p) => !p.hand)).flatMap((l) => [l.a, l.b]));
    const others = top.nodes.filter((x) => x.managed && x.key !== n.key && !seen.has(x.key)).map((x) => ({ id: x.deviceId, name: x.name })).sort((a, b) => a.name.localeCompare(b.name, 'en', { numeric: true }));
    const covered = (top.covered || []).filter((l) => l.a === n.key || l.b === n.key).map((l) => ({ id: l.id, name: title(l.a === n.key ? l.b : l.a) }));
    return handForms({ node: n, others, covered, title: title(n.key), begun: () => { edited = true; }, done: () => { edited = false; refresh(true); } });
  }

  // a cable in words, seen from the end mine (the A end when not said)
  const aboutCable = (l, p, mine = true) => [[p.speed, p.faster && tf('the other end says {speed}', { speed: p.faster }), plug(p.a) || plug(p.b), l.wireless && t('radio link'), p.standby && t('standby'), p.hand ? [t('drawn by hand'), p.note].filter(Boolean).join(': ') : ''].filter(Boolean).join(' · '),
    p.down ? [t('does not work'), p.since ? tf('worked until {time}', { time: clock(p.since) }) : ''].filter(Boolean).join(', ') : '', p.aBps == null && p.bBps == null ? '' : `↑ ${bps(mine ? p.aBps : p.bBps)} ↓ ${bps(mine ? p.bBps : p.aBps)}`];
  const actsOf = (l, p) => (isAdmin && moment === null ? [p.down && p.cable ? el('button', { class: 'topo-to no-print', onclick: () => forget(p, l) }, t('It was taken away: forget it')) : '',
    p.hand ? el('button', { class: 'topo-to no-print', onclick: () => erase(p, l) }, t('Delete the drawn line')) : ''] : []);

  function devicePanel(key) {
    const n = byKey.get(key); const d = deviceOf(key);
    const cables = top.links.filter((l) => l.a === key || l.b === key).flatMap((l) => {
      const mine = l.a === key; const other = mine ? l.b : l.a;
      return (l.ports.length ? l.ports : [{ a: '', b: '' }]).map((p) => ({ port: (mine ? p.a : p.b) || '?', row: el('div', { class: 'topo-cable' },
        el('div', {}, el('strong', {}, (mine ? p.a : p.b) || '?'), ' → ', el('button', { class: 'topo-to', onclick: () => pick(other, null, true) }, title(other)), el('span', { class: 'muted' }, ` ${(mine ? p.b : p.a) || ''}`)),
        el('div', { class: 'muted' }, aboutCable(l, p, mine).filter(Boolean).join(' · ')), l.ports.length ? el('button', { class: 'topo-to no-print', onclick: () => pick(lineKey(l)) }, t('Traffic and history of the line')) : '', ...actsOf(l, p)) }));
    }).sort(portOrder).map((x) => x.row);
    const out = [el('h3', {}, title(key)),
      el('div', { class: 'muted' }, [n.managed ? ROLE_LABELS[n.role] || n.role : '', n.said, n.board || n.platform, n.address, n.version, n.real ? tf('in Mayak: {name}', { name: n.real }) : ''].filter(Boolean).join(' · ')),
      trouble.behind.has(key) ? el('div', { class: 'topo-hint' }, tf('Does not answer because it stands behind {name}: look there first.', { name: title(trouble.behind.get(key)) })) : null,
      n.managed ? el('div', {}, STATUS_LABELS[n.status] || n.status, n.since ? ` ${tf('since {when}', { when: clock(n.since) })}` : '', ' · ', el('a', { href: `#/devices/${n.deviceId}` }, t('Open the device'))) : null,
      n.port ? el('p', { class: 'muted' }, t('The comment of the port or an admin says that an unmanaged switch is here. It says nothing of itself, so whether it works can only be told by what is behind it.')) : n.key.startsWith('s:') ? el('p', { class: 'muted' }, t('Several devices answer over one cable here, so there is a switch between them that does not say who it is. Which of its ports each cable is in cannot be known.')) : null,
      tree.parent.get(key) ? pathLine(key) : null,
      el('div', { class: 'topo-acts no-print' }, live.drop.has(key) ? button(t('Show on the map'), () => reveal(key)) : key !== tree.roots[0] ? button(t('Hide from the map'), () => hide(key)) : null,
        live.folded.has(key) ? button(t('Unfold the branch'), () => fold(key)) : !live.drop.has(key) && live.kids.get(key)?.length ? button(t('Fold the branch'), () => fold(key)) : null,
        n.managed && n.status === 'online' && moment === null ? button(watch?.key === key ? t('Stop the live traffic') : t('Live traffic'), () => { if (watch?.key === key) { watchStop(); drawPanel(); } else watchStart(key); }, { title: t('Read the counters of this device every 2 seconds, for 10 minutes at most') }) : null,
        n.managed && key !== tree.roots[0] ? button(t('Make it the main one'), () => main(key), { title: t('The tree starts from it') }) : null,
        shown().root === key ? button(t('Choose the main one automatically'), () => main('')) : null),
      ...top.providers.filter((p) => p.device === key).map((p) => el('div', { class: 'topo-cable' }, el('div', {}, el('strong', {}, p.port), ' → ', prefs.providers ? el('button', { class: 'topo-to', onclick: () => pick(p.key, null, true) }, providerName(p)) : providerName(p)),
        el('div', { class: 'muted' }, [PROVIDER_STATE[p.state], p.speed, plug(p.port), p.rxBps == null ? '' : `↑ ${bps(p.txBps)} ↓ ${bps(p.rxBps)}`].filter(Boolean).join(' · ')))),
      ...cables];
    if (n.port && moment === null) { // what is behind it: the list of the port it is on
      const at = key.split(':')[1]; const p = byDevice.get(Number(at))?.ports.find((x) => x.port === n.port);
      out.push(...(p?.things || []).map((x) => thingLine(`d:${at}`, x)));
    }
    if (!d || moment !== null) return [...out, ...handPart(n)];
    if (d.error) out.push(el('div', { class: 'err' }, tf('The last read failed: {why}', { why: te(d.error) })));
    out.push(el('div', { class: 'muted' }, d.readAt ? tf('Tables read {when}', { when: when(d.readAt) }) : t('The tables of this device are not read')));
    for (const p of d.ports) {
      if (!p.things.length && !p.hints?.length) continue;
      out.push(el('div', { class: 'topo-slot' }, el('div', {}, el('strong', {}, p.port), ' ', el('span', { class: 'muted' }, [p.comment, p.speed].filter(Boolean).join(' · '))),
        leadsRow(d, p), ...(p.hints || []).map((h) => el('div', { class: 'topo-hint' }, `⚠ ${hintText(h, p)}`)), ...p.things.map((x) => thingLine(key, x))));
    }
    out.push(...handPart(n));
    return out;
  }

  function providerPanel(p) {
    const n = byKey.get(p.device);
    const line = (label, v) => (v ? el('tr', {}, el('td', { class: 'muted' }, label), el('td', {}, v)) : null);
    return [el('h3', {}, iconEl('provider'), ' ', providerName(p)), el('div', {}, { up: t('The port is up'), down: t('The port has no link'), silent: t('The port is up, but the check of the uplink gets no answer'), unknown: t('The router is not read now') }[p.state]),
      el('table', { class: 'topo-cables' }, el('tbody', {}, line(t('Router'), el('button', { class: 'topo-to', onclick: () => pick(p.device, null, true) }, title(p.device))), line(t('Port'), p.port), line(t('Speed'), [p.speed, plug(p.port)].filter(Boolean).join(' · ')),
        line(t('Traffic'), p.rxBps == null ? '' : `↓ ${bps(p.rxBps)} ↑ ${bps(p.txBps)}`), line(t('Comment'), p.comment))),
      el('div', {}, el('a', { href: `#/devices/${n.deviceId}` }, t('Open the device'))),
      el('p', { class: 'muted' }, t('The name comes from the comment of the port, or from the name of the port.')),
      el('div', { class: 'topo-acts no-print' }, shown().hidden.includes(p.key) ? button(t('Show on the map'), () => reveal(p.key)) : button(t('Hide from the map'), () => hide(p.key)))];
  }

  function thingPanel(key, { dev, port, thing: x }) {
    const line = (label, v) => (v ? el('tr', {}, el('td', { class: 'muted' }, label), el('td', {}, v)) : null);
    const out = [el('h3', {}, iconEl(x.kind), ' ', nameOf(x)), el('div', {}, x.online ? t('Connected now') : tf('Last seen {when}', { when: when(x.lastSeen) })),
      pathLine(key, `${nameOf(x)} → ${port.port}`),
      el('table', { class: 'topo-cables' }, el('tbody', {}, line(t('Type'), KINDS[x.kind]), line(t('Address'), x.addresses.join(', ')), line('MAC', x.mac + (x.random ? ` (${t('made up by the device')})` : '')),
        line(t('Port'), [port.port, port.comment].filter(Boolean).join(' · ')), line('Wi-Fi', x.wifi ? [x.ssid, x.signal != null ? `${x.signal} dBm` : ''].filter(Boolean).join(' · ') || t('yes') : ''),
        line(t('Department'), x.group ? `${groupName(x.group)} (${why(x.groupBy)})` : ''), line('VLAN', x.vlans), line(t('Calls itself'), x.host !== x.name ? x.host : ''), line(t('Comment'), x.comment), line(t('Here since'), new Date(x.firstSeen).toLocaleString())))];
    if (x.groupUnsure) out.push(el('div', { class: 'topo-hint' }, t('The port and the name speak of different departments: open it and choose')));
    if (!isAdmin) return out;
    out.push(...[groupRow(t('Department of this device'), { mac: x.mac }, x.groupBy === 'hand' ? x.group : 0, dev, t('let Mayak tell')), groupRow(tf('Of everything on {port}', { port: port.port }), { port: port.port }, port.group, dev, t('let Mayak tell'))].filter(Boolean));
    const name = el('input', { value: x.given?.name || '', maxlength: 60, placeholder: nameOf(x), 'aria-label': t('Name') });
    const kind = el('select', { 'aria-label': t('Type') }, el('option', { value: '' }, t('let Mayak guess')), ...Object.entries(KINDS).filter(([k]) => k).map(([k, text]) => el('option', { value: k }, text)));
    kind.value = x.given?.kind || '';
    for (const f of [name, kind]) f.addEventListener('input', () => { edited = true; });
    out.push(el('form', { class: 'topo-edit no-print', onsubmit: (e) => { e.preventDefault(); change('/api/topology/things', { deviceId: dev.deviceId, mac: x.mac, name: name.value, kind: kind.value }); } },
      el('div', { class: 'muted' }, t('A name and a type of your own (kept in Mayak, nothing is written to the router):')), name, kind, el('button', { class: 'btn' }, t('Save'))));
    return out;
  }

  const closer = (fn) => el('button', { class: 'topo-close no-print', 'aria-label': t('Close'), onclick: fn }, '×');
  function drawPanel() {
    if (!panel) return;
    clear(panel);
    panel.classList.toggle('empty', !picked);
    const provider = picked && providerOf(picked.key);
    if (mode === 'groups' && form) { panel.classList.remove('empty'); panel.append(closer(() => { form = null; edited = false; drawPanel(); }), ...groupForm(form)); return; }
    const line = picked && linkOf(picked.key);
    if (line) { const y = panel.scrollTop; panel.append(closer(() => pick(null)), ...lineCard(line)); if (y) setTimeout(() => { panel.scrollTop = y; }, 60); return; }
    if (!picked || !byKey.has(picked.key) && !provider) { panel.classList.add('empty'); return; }
    const x = picked.mac && seenOn.get(picked.mac.toLowerCase());
    panel.append(closer(() => pick(null)),
      ...(provider ? providerPanel(provider) : x ? thingPanel(picked.key, x) : devicePanel(picked.key)).filter(Boolean));
  }

  // ---- the departments
  let form = null; // the one being made or changed
  function drawGroups() {
    const at = body.querySelector('.topo-groups'); const y = at?.scrollTop || 0;
    if (!at) {
      clear(body);
      panel = el('aside', { class: 'topo-panel empty' });
      body.append(el('div', { class: 'card topo-wrap' }, el('div', { class: 'topo-groups' }), panel));
    }
    const inside = new Map();
    for (const d of things.devices) for (const p of d.ports) for (const x of p.things) {
      if (['ap', 'switch', 'router'].includes(x.kind)) continue;
      const id = x.group || 0; inside.set(id, [...(inside.get(id) || []), { key: `d:${d.deviceId}`, x, port: `${d.name} ${p.port}` }]);
    }
    for (const list of inside.values()) list.sort((a, b) => Number(b.x.online || !!b.x.lost) - Number(a.x.online || !!a.x.lost) || nameOf(a.x).localeCompare(nameOf(b.x), 'en', { numeric: true }));
    const cards = groupCards({ groups, things: mayThings ? inside : null, kinds: KINDS, isAdmin, oneSite: site !== 'all', nameOf, pick: (key, mac) => { form = null; pick(key, mac); }, edit: editGroup, fromSwitches,
      short: prefs.short ? shortNames(top.nodes.filter((n) => n.managed).map((n) => n.name)) : (n) => n });
    body.querySelector('.topo-groups').replaceWith(cards);
    cards.scrollTop = y;
    stage.update();
  }
  const groupAt = (id) => `/api/topology/groups${id ? `/${id}` : qs}`;
  const sayDevice = (deviceId, group) => api.put('/api/topology/group-of', { deviceId, group });
  const saidOf = (id) => groups.find((g) => g.devices.includes(id));
  function editGroup(group) {
    if (site === 'all') { note.textContent = t('Departments belong to a site: choose one site above.'); return; }
    const devices = things.devices.filter((d) => d.ports.some((p) => p.things.length)).map((d) => ({ id: d.deviceId, name: d.name, group: saidOf(d.deviceId)?.id || 0, of: saidOf(d.deviceId)?.name || '' })).sort((a, b) => a.name.localeCompare(b.name, 'en', { numeric: true }));
    form = { group, devices,
      save: async (name, words, ids) => {
        const id = group ? group.id : (await api.post(groupAt(0), { name, words })).id;
        if (group) await api.put(groupAt(id), { name, words });
        for (const d of devices) { const on = ids.includes(d.id); if (on && d.group !== id) await sayDevice(d.id, id); else if (!on && d.group === id) await sayDevice(d.id, 0); }
        form = null; edited = false; await refresh(true);
      },
      remove: async () => {
        if (!(await ask(tf('Delete the department “{name}”? Its computers stay on the map.', { name: group.name }), { yes: t('Delete'), danger: true }))) return;
        try { await api.del(groupAt(group.id)); form = null; edited = false; await refresh(true); } catch (e) { note.textContent = te(e.message); }
      } };
    edited = true; drawPanel();
  }
  async function fromSwitches() {
    const short = shortNames(top.nodes.filter((n) => n.managed).map((n) => n.name));
    try {
      for (const d of things.devices) if (d.ports.some((p) => p.things.some((x) => !['ap', 'switch', 'router'].includes(x.kind)))) await sayDevice(d.deviceId, (await api.post(groupAt(0), { name: short(d.name).slice(0, 60), words: [] })).id);
    } catch (e) { note.textContent = te(e.message); }
    await refresh(true);
  }

  // ---- the plan
  async function sendPlan(f) {
    note.textContent = t('Sending the picture…');
    try { await api.put(`/api/topology/plan${qs}`, await smaller(f)); await refresh(true); map?.fit(); note.textContent = t('Now drag the devices to their places and save.'); } catch (e) { note.textContent = te(e.message); }
  }
  async function dropPlan() {
    if (!(await ask(t('Delete the picture and the places on it for everyone?'), { yes: t('Delete'), danger: true }))) return;
    try { await api.del(`/api/topology/plan${qs}`); moved = {}; picture = null; await refresh(true); } catch (e) { note.textContent = te(e.message); }
  }
  function noPlan() {
    clear(body).append(el('div', { class: 'card topo-start' }, el('h3', {}, t('No plan yet')),
      el('p', {}, t('A picture of the floor, the plant or the yard, with the switches and access points where they really stand. Red shows at once where to go.')),
      mayPlan ? el('div', { class: 'btn-row' }, el('button', { class: 'btn', onclick: () => file.click() }, t('Choose a picture'))) : el('p', { class: 'muted' }, t('An admin of the site adds it.'))));
  }

  // setMode: another way to look at the same network
  async function setMode(v) {
    if (v === mode || !(await mayLose())) return;
    watchStop(); mode = v; moved = {}; wrote = null; arrange.forget(); arrange.set(false); form = null; edited = false; picked = null; map = null; panel = null;
    const [hash, query] = location.hash.split('?'); const q = new URLSearchParams(query || '');
    q.set('view', v); window.history.replaceState(window.history.state, '', `${hash}?${q}`);
    buttons(); clear(body).append(el('div', { class: 'spinner', style: 'padding:20px' }, t('Loading…')));
    try { await loadData(); } catch (e) { note.textContent = te(e.message); return; }
    if (mode === v) render();
  }

  // ---- the list: the same by device and port, for a phone and for paper
  function drawList() {
    const q = find.value.trim().toLowerCase();
    clear(body);
    for (const key of [...byKey.keys()].sort((a, b) => pathUp(tree.parent, a).length - pathUp(tree.parent, b).length)) {
      const d = deviceOf(key); const n = byKey.get(key);
      if (!d || n.outside) continue;
      const up = tree.parent.get(key);
      const ports = d.ports.filter((p) => p.things.length || p.hints?.length).map((p) => ({ p, list: p.things.filter((x) => !q || matches(x, p, q)) })).filter(({ p, list }) => !q || list.length || p.comment.toLowerCase().includes(q));
      if (q && !ports.length && !n.name.toLowerCase().includes(q)) continue;
      body.append(el('div', { class: 'card topo-dev' }, el('h3', {}, el('a', { href: `#/devices/${n.deviceId}` }, n.name), ' ', el('span', { class: 'muted' }, [STATUS_LABELS[n.status] || n.status, up ? tf('behind {name}', { name: title(up) }) : ''].filter(Boolean).join(' · '))),
        ports.length ? null : el('div', { class: 'muted' }, d.readAt ? t('nothing is connected to its ports') : t('The tables of this device are not read')),
        ...ports.map(({ p, list }) => el('div', { class: 'topo-slot' }, el('div', {}, el('strong', {}, p.port), ' ', el('span', { class: 'muted' }, [p.comment, p.leads && LEADS[p.leads][p.sure ? 0 : 1]].filter(Boolean).join(' · '))),
          ...(p.hints || []).map((h) => el('div', { class: 'topo-hint' }, `⚠ ${hintText(h, p)}`)),
          ...list.map((x) => el('div', { class: `topo-thing${x.online ? '' : ' gone'}` }, el('span', { title: KINDS[x.kind] }, iconEl(x.kind)), el('span', { class: 'n' }, nameOf(x)),
            el('span', { class: 'muted' }, [x.name ? x.addresses.join(', ') : '', x.mac, x.online ? '' : when(x.lastSeen)].filter(Boolean).join(' · '))))))));
    }
    if (!body.firstChild) body.append(el('div', { class: 'card muted', style: 'padding:16px' }, q ? t('Nothing found') : t('No devices in this view.')));
  }

  // ---- search
  const matches = (x, p, q) => [x.name, x.host, x.comment, x.mac, p.comment, ...x.addresses].some((v) => v && v.toLowerCase().includes(q));
  function search() {
    if (mode === 'list') { drawList(); return; }
    clear(found);
    const q = find.value.trim().toLowerCase();
    if (!q) return;
    const hits = [];
    for (const n of top.nodes) if ([n.name, n.real, n.address, n.board, n.mac].some((v) => v && v.toLowerCase().includes(q))) hits.push([n.key, null, title(n.key), n.address || '']);
    if (prefs.providers) for (const p of top.providers) if ([p.name, p.comment, p.port].some((v) => v && v.toLowerCase().includes(q))) hits.push([p.key, null, providerName(p), `${title(p.device)} ${p.port}`]);
    for (const { dev, port, thing } of seenOn.values()) if (matches(thing, port, q)) hits.push([`d:${dev.deviceId}`, thing.mac, nameOf(thing), `${dev.name} ${port.port}`]);
    for (const [key, mac, name, where] of hits.slice(0, 12)) found.append(el('button', { onclick: () => { clear(found); pick(key, mac, true); } }, name, ' ', el('span', { class: 'muted' }, where)));
    if (!hits.length) found.append(el('div', { class: 'muted' }, t('Nothing found')));
    else if (hits.length > 12) found.append(el('div', { class: 'muted' }, tf('and {n} more', { n: hits.length - 12 })));
  }
  find.addEventListener('input', search);
  find.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') /** @type {HTMLElement} */ (found.querySelector('button'))?.click();
    if (e.key === 'Escape') { find.value = ''; search(); }
  });

  // ---- what is worth a look, for the whole view
  function drawWorth() {
    clear(worth);
    const rows = things.devices.flatMap((d) => d.ports.flatMap((p) => (p.hints || []).map((h) => ({ d, p, h }))));
    if (!rows.length || mode !== 'map') return;
    const rank = ['errors', 'slow', 'free-used', 'other-address', 'other-name', 'no-label'];
    rows.sort((a, b) => rank.indexOf(a.h.kind) - rank.indexOf(b.h.kind));
    worth.append(el('details', { class: 'card topo-worth', open: rows.some((r) => r.h.kind === 'errors' || r.h.kind === 'slow') || rows.length <= 10 },
      el('summary', {}, tf('Worth a look: {n}', { n: rows.length })),
      el('table', {}, el('tbody', {}, ...rows.map(({ d, p, h }) => el('tr', { onclick: () => pick(`d:${d.deviceId}`, null, true) }, el('td', {}, d.name), el('td', {}, p.port), el('td', {}, hintText(h, p))))))));
  }

  // ---- actions
  // the places of all boxes, also when only a part of the map is shown
  const allPlaces = () => { const was = only; if (was) { only = ''; grow(); } try { return places(model(), true); } finally { if (was) { only = was; grow(); } } };
  async function saveNotes() {
    const at = `/api/topology/notes${qs}${qs ? '&' : '?'}dir=${dirNow()}`;
    try { await api.put(at, { notes: wrote, base: wroteFrom }); } catch (e) {
      if (e.status !== 409) throw e; // somebody else saved captions meanwhile: both stay
      const now = (await api.get(`/api/topology${qs}${qs ? '&' : '?'}dir=${dirNow()}`)).notes;
      await api.put(at, { notes: mergeNotes(wroteFrom, wrote, now), base: now });
    }
  }
  async function saveLayout() {
    try {
      // the places of what is hidden now stay as they were saved
      if (mode === 'plan') { const size = sheet(); await api.put(`/api/topology/layout${qs}${qs ? '&' : '?'}dir=plan`, { layout: Object.fromEntries(Object.entries({ ...top.layout, ...moved }).filter(([, p]) => onPlan(p, size))) }); } else if (Object.keys(moved).length || wrote) await api.put(`/api/topology/layout${qs}${qs ? '&' : '?'}dir=${prefs.dir}`, { layout: { ...top.layout, ...Object.fromEntries(Object.entries(allPlaces()).map(([k, p]) => [k, fromLook(p, prefs.look)])) } });
      if (wrote) await saveNotes(); // with the places of the boxes: a frame is round what it was drawn round
      moved = {}; wrote = null; arrange.forget();
      if (own && mode === 'map') { await api.put(`/api/topology/shown${qs}`, own); keepShown(null); }
      await refresh(true);
      note.textContent = t('Saved: everyone sees this map so.');
    } catch (e) { note.textContent = te(e.message); }
  }
  async function resetLayout() {
    if (!(await ask(top.notes?.length ? t('Forget the saved layout of this view for everyone, with its captions and frames, and place the boxes automatically?') : t('Forget the saved layout of this view for everyone and place the boxes automatically?'), { yes: t('Forget'), danger: true }))) return;
    try { await api.del(`/api/topology/layout${qs}${qs ? '&' : '?'}dir=${dirNow()}`); if (top.notes?.length) await api.put(`/api/topology/notes${qs}${qs ? '&' : '?'}dir=${dirNow()}`, { notes: [] }); moved = {}; wrote = null; arrange.forget(); await refresh(true); map?.fit(); } catch (e) { note.textContent = te(e.message); }
  }
  async function readNow() {
    readBtn.disabled = true;
    try { await api.post(`/api/topology/read${qs}`); note.textContent = t('Reading the tables of the switches…'); setTimeout(() => refresh(), 8000); } catch (e) { note.textContent = te(e.message); }
    setTimeout(() => { readBtn.disabled = false; }, 8000);
  }
  const withThings = () => things.devices.filter((d) => d.ports.some((p) => p.things.length) && byKey.has(`d:${d.deviceId}`) && !live.drop.has(`d:${d.deviceId}`)).map((d) => `d:${d.deviceId}`);
  const allOpen = () => opened.size > 0 && withThings().every((k) => opened.has(k));
  function openAll() {
    if (allOpen()) opened.clear(); else withThings().forEach((k) => opened.add(k));
    draw(); map.fit(); buttons();
  }
  const buttons = () => {
    stage.hidden(mode === 'list'); stage.still(mode === 'groups');
    const drawn = mode === 'map' || (mode === 'plan' && !!top.plan);
    openBtn.hidden = mode !== 'map'; looks.hidden = mode !== 'map'; planLooks.hidden = mode !== 'plan' || !top.plan; viewBox.hidden = !narrow.matches && looks.hidden && planLooks.hidden; groupBtn.hidden = mode !== 'groups' || site === 'all'; planBtn.hidden = mode !== 'plan' || !top.plan || !mayPlan; noPlanBtn.hidden = planBtn.hidden;
    resetBtn.hidden = !drawn || !Object.keys({ ...top.layout, ...moved }).length; saveBtn.hidden = !drawn || !((mode === 'map' && own) || Object.keys(moved).length || wrote); arrangeBtn.hidden = mode !== 'map' || arrange.on || !!only;
    files.hidden = !drawn;
    drawHidden();
    openBtn.textContent = allOpen() ? t('Hide what is connected') : t('Show everything connected');
    for (const b of /** @type {NodeListOf<HTMLElement>} */ (modes.querySelectorAll('button'))) b.setAttribute('aria-pressed', String(b.dataset.mode === mode));
  };
  const summary = () => {
    const managed = top.nodes.filter((n) => n.managed && !n.outside);
    const now = managed.reduce((s, n) => s + (n.clients || 0), 0);
    note.textContent = [tn(managed.length, 'device', 'devices'), tf('connected now: {n}', { n: now }), things.minutes ? tf('read every {n} min', { n: things.minutes }) : mayThings ? t('reading the switch tables is off (Settings → Network map)') : ''].filter(Boolean).join(' · ');
  };

  function put(p) { for (const [k, v] of Object.entries(p)) moved[k] = mode === 'plan' ? v : fromLook(v, prefs.look); }
  const miniLater = () => { let mini = null; return (view, all) => { if (stage.wall()) return; mini ||= createMini(body.querySelector('.topo-wrap'), { map: () => map, nodes: () => drawn.nodes, places: () => map?.places() || {}, look: () => how().look }); mini(view, all); }; };
  // menuOf: the menu of the right button on a box, a line or the ground
  function menuOf(key, at) {
    const n = byKey.get(key); const holder = body.querySelector('.topo-wrap'); const copy = (s) => async () => { note.textContent = await copyText(s) ? tf('Copied: {text}', { text: s }) : t('The browser did not let it be copied'); };
    const web = n?.address && (n.address.includes(':') && !n.address.startsWith('[') ? `[${n.address}]` : n.address);
    const items = !key ? [[t('Show the whole map'), () => map.fit()], isAdmin && mode === 'map' && !arrange.on && !only && [t('Arrange'), () => arrange.set(true)]]
      : !n ? [[providerOf(key) ? t('About the provider') : t('Traffic and history of the line'), () => pick(key)], providerOf(key) && [t('Hide from the map'), () => hide(key)]]
        : [n.managed && [t('Open the device'), `#/devices/${n.deviceId}`], [t('What is connected to it'), () => pick(key)], web && [t('Open WebFig'), `https://${web}/`], n.address && [t('Copy the address'), copy(n.address)], n.address && [t('Copy the command for WinBox'), copy(`winbox.exe ${n.address}`)],
          n.managed && n.status === 'online' && moment === null && [t('Live traffic'), () => { pick(key); watchStart(key); }],
          mode === 'map' && live.kids.get(key)?.length && [live.folded.has(key) ? t('Unfold the branch') : t('Fold the branch'), () => fold(key)], mode === 'map' && key !== tree.roots[0] && [t('Hide from the map'), () => hide(key)], mode === 'map' && n.managed && key !== tree.roots[0] && [t('Make it the main one'), () => main(key)]];
    openMenu(holder, items, at);
  }
  // the card needs the holder of the map, which is made with it
  const createTipLater = () => { let tip = null; return (target, at) => { tip ||= createTip(body.querySelector('.topo-wrap'), about); tip(target, at); }; };
  function mapCard(handlers) {
    clear(body);
    const holder = el('div', { class: 'card topo-wrap' });
    panel = el('aside', { class: 'topo-panel empty' });
    body.append(holder);
    map = createMap(holder, { label: t('Network map'), ...handlers });
    holder.append(el('div', { class: 'topo-zoom no-print' }, button('+', () => map.zoom(1 / 1.3), { 'aria-label': t('Zoom in') }), button('−', () => map.zoom(1.3), { 'aria-label': t('Zoom out') }), button('⤢', () => map.fit(), { 'aria-label': t('Show the whole map'), title: t('Show the whole map') })));
    if (panel) holder.append(panel);
  }

  function render() {
    buttons(); summary(); clear(found);
    if (mode === 'list') { map = null; panel = null; drawList(); drawWorth(); return; }
    if (mode === 'groups') { map = null; drawWorth(); drawGroups(); drawPanel(); return; }
    if (mode === 'plan' && !top.plan) { map = null; panel = null; drawWorth(); noPlan(); stage.update(); return; }
    if (!top.nodes.length) { clear(body).append(el('div', { class: 'card muted', style: 'padding:16px' }, t('No devices in this view.'))); return; }
    mapCard({
      onPick: (key, mac) => pick(key, mac), onTip: createTipLater(),
      onOpen: (key) => { if (mode === 'plan') { pick(key); return; } if (!mayThings || !deviceOf(key)) return; if (!opened.delete(key)) opened.add(key); draw(); buttons(); },
      onAct: (key, act) => (act === 'hide' ? hide(key) : fold(key)),
      onMenu: menuOf, onNote: isAdmin ? (i, changed) => arrange.note(i, changed) : null, onView: miniLater(),
      onMove: isAdmin ? (p) => { if (only) { draw(); note.textContent = t('Only a part of the map is shown: choose "Show everything" to place the boxes'); return; } arrange.remember(); put(p); if (mode === 'plan') draw(); buttons(); note.textContent = t('Moved: save to keep it for everyone.'); } : null,
    });
    draw(); map.fit(); drawPanel(); drawWorth(); arrange.again();
    if (mode === 'map') body.append(legend());
  }
  function legend() {
    const box = (color, text) => el('span', {}, el('i', { class: 'sw', style: `border-color:${color}` }), text);
    const port = (color, text) => el('span', {}, el('i', { class: 'pt', style: `background:${color}` }), text);
    const line = (color, w, dash, text) => el('span', {}, el('i', { class: 'ln', style: `border-top:${w}px ${dash} ${color}` }), text);
    const heats = layerNow() === 'load';
    return el('details', { class: 'muted topo-legend no-print', open: prefs.legend, ontoggle: (e) => { prefs.legend = e.currentTarget.open; try { localStorage.setItem('mayak.map', JSON.stringify(prefs)); } catch { /* private mode */ } } }, el('summary', {}, t('What the colours and lines mean')), el('div', { class: 'in' }, ...(EXTRA.includes(layerNow()) ? [] : [box('var(--map-router)', t('router')), box('var(--map-switch)', t('switch')), box('var(--map-ap)', t('access point'))]), box('var(--map-provider)', t('provider')), box('var(--red)', t('does not answer')),
      ...({ vlan: [line('var(--map-fast)', 2.4, 'solid', t('the VLAN goes here')), line('var(--red)', 3, 'dashed', t('the VLAN ends here: only one end of the cable has it')), line('var(--text-faint)', 2, 'solid', t('no such VLAN, or not known'))],
        wifi: [box('var(--green)', t('every client is heard well')), box('var(--amber)', tf('some clients are weaker than {n} dBm', { n: -70 }))],
        health: [box('var(--green)', t('all is well')), box(PALE, t('ports not checked')), box('var(--amber)', tf('warmer than {n} °C, damaged frames, a slow port, an old RouterOS', { n: WARM })), box('var(--red)', tf('hotter than {n} °C', { n: HOT }))] }[layerNow()] || []),
      ...(heats || layerNow() === 'vlan' || layerNow() === 'health' ? [] : [line(WORKS, 4, 'solid', t('faster than 1G')), line(WORKS, 2.4, 'solid', '1G'), line(WORKS, 1.8, 'solid', t('100M and slower')), line('var(--red)', 2.4, 'solid', t('more than 80% full'))]),
      line(WORKS, 2, 'dashed', t('radio')), line('var(--text-faint)', 2, 'dotted', t('standby (STP)')), top.links.some((l) => l.ports.some((p) => p.hand)) ? line(WORKS, 2.4, 'dashed', t('✎ drawn by hand')) : '', line('var(--red)', 2.4, 'dashed', t('lost')), line('var(--text-faint)', 2.4, 'dashed', t('no data: behind what broke')),
      ...(layerNow() === 'load' ? [line('var(--map-fast)', 3, 'solid', t('under 10%')), line('var(--green)', 4, 'solid', '10–50%'), line('var(--amber)', 6, 'solid', '50–80%'), line('var(--red)', 8, 'solid', t('over 80%'))] : []),
      ...(prefs.look === 'face' ? [port('var(--map-fast)', t('faster than 1G')), port('var(--green)', '1G'), port('var(--map-slow)', '100M'), port('var(--red)', '10M'), port('var(--map-off)', t('no link'))] : []),
      el('div', {}, t('Click a device to see its cables and what is in its ports. The row at the bottom of a card is what is connected now: click it to open the list.'), ' ', t('The cross hides a branch, the minus folds it.'), ' ', t('Click a line to see its traffic and when it was lost.'))));
  }

  // ---- the sites and the tunnels between them
  // ---- the map of the sites (queue 100, 209)
  // sitesMoved, mainSite: not saved yet; null: as it is kept
  let sitesNow = { show: (/** @type {string} */ _k, _look = false) => {}, open: (/** @type {string} */ _k) => {} }; // of the last answer
  const siteRoot = el('select', { 'aria-label': t('Main site'), onchange: () => { mainSite = siteRoot.value; renderSites(); map.fit(); } });
  const siteSave = button(t('Save for everyone'), () => keepSites({ layout: { ...fleetMap.layout, ...sitesMoved }, root: mainSite ?? fleetMap.root }, t('Saved: everyone sees this map so.')), { class: 'btn', hidden: true });
  const siteReset = button(t('Reset layout'), async () => { if (await ask(t('Forget the saved layout of this view for everyone and place the boxes automatically?'), { yes: t('Forget'), danger: true })) keepSites({ layout: {}, root: '' }, ''); });
  async function keepSites(what, said) {
    try { await api.put(`/api/topology/sites?dir=${prefs.dir}`, what); sitesMoved = {}; mainSite = null; await refresh(true); if (!said) map.fit(); else note.textContent = said; } catch (e) { note.textContent = te(e.message); }
  }
  if (site === 'sites' && isAdmin && !Array.isArray(me.siteScope)) root.querySelector('.page-head').after(el('div', { class: 'topo-tools no-print' }, el('label', { class: 'topo-main' }, t('Main site'), siteRoot), siteReset, siteSave));
  // a site that fills the window: its own map comes
  let enter = null;
  const nearSite = (view, open, places) => {
    clearTimeout(enter);
    if (Object.keys(sitesMoved).length || mainSite !== null) return; // not saved yet
    const s = LOOKS[prefs.look]; const wide = body.querySelector('.topo-wrap').clientWidth;
    if (!wide || view.w > Math.min(wide * 0.6, Math.max(s.w * 2.2, wide * 0.3))) return;
    const [x, y] = [view.x + view.w / 2, view.y + view.h / 2];
    const hit = Object.entries(places).find(([, p]) => Math.abs(p.x - x) < s.w / 2 && Math.abs(p.y - y) < s.h / 2);
    if (hit) enter = setTimeout(() => { if (body.isConnected && !map.busy()) open(hit[0]); }, 400);
  };
  function renderSites() {
    const m = fleetMap;
    const name = new Map(m.sites.map((s) => [s.id, s.name || t('Without a site')]));
    const key = (id) => `site:${id}`; const title = (k) => name.get(Number(k.slice(5)));
    const many = (id) => m.links.filter((l) => l.a === id || l.b === id).length;
    const order = [...m.sites].sort((a, b) => many(b.id) - many(a.id) || name.get(a.id).localeCompare(name.get(b.id)));
    const start = mainSite ?? m.root;
    clear(siteRoot).append(el('option', { value: '' }, t('Automatically')), ...order.map((s) => el('option', { value: key(s.id) }, name.get(s.id)))); siteRoot.value = start;
    const first = [...order.filter((s) => key(s.id) === start), ...order.filter((s) => key(s.id) !== start)]; // the tree grows from the first
    const shape = treeOf(first.map((s) => key(s.id)), m.links.map((l) => ({ a: key(l.a), b: key(l.b) })), start);
    const colorOf = (s) => (!s.devices ? 'var(--text-faint)' : s.down === s.devices ? 'var(--red)' : s.down ? 'var(--amber)' : 'var(--green)');
    const nodes = m.sites.map((s) => ({ key: key(s.id), title: name.get(s.id), icon: 'site', color: 'var(--map-switch)', dot: colorOf(s), foot: s.clients ? tf('connected now: {n}', { n: s.clients }) : '',
      lines: [tn(s.devices, 'device', 'devices'), s.down ? tf('down: {n}', { n: s.down }) : ''].filter(Boolean) }));
    const links = m.links.map((l) => ({ a: key(l.a), b: key(l.b), tunnels: l.tunnels, label: { text: [...new Set(l.tunnels.map((x) => x.kind))].join(' + ') }, lines: l.tunnels.map((x) => ({ width: 2.4, color: x.up ? 'var(--green)' : 'var(--red)', dash: x.up ? null : '6 5' })) }));
    const open = async (k) => { if (!(await mayLose())) return; sitesMoved = {}; mainSite = null; const id = k.slice(5); go(id === '0' ? 'none' : id, listFirst && mayThings ? 'list' : 'map'); };
    const linkOfSites = (k) => links.find((l) => lineKey(l) === k || `l:${l.b} ${l.a}` === k);
    const show = (k, look = false) => {
      const link = linkOfSites(k); clearTimeout(enter); picked = link ? { key: k } : null;
      clear(panel).classList.toggle('empty', !link);
      if (link) { panel.append(closer(() => show('')), ...tunnelPanel({ link, title, pick: open })); if (look) map.center(link.a, listFirst ? 0 : 340); }
    };
    sitesNow = { show, open };
    if (!map) {
      let tip = null;
      mapCard({ onPick: (k) => { if (!k || k.startsWith('l:')) sitesNow.show(k || '', true); else sitesNow.open(k); }, onOpen: (k) => sitesNow.open(k),
        onMove: siteRoot.isConnected ? (p) => { for (const [k, v] of Object.entries(p)) sitesMoved[k] = fromLook(v, prefs.look); siteSave.hidden = false; note.textContent = t('Moved: save to keep it for everyone.'); } : null,
        onZoom: (nearer, view) => { if (nearer) nearSite(view, open, map.places()); else clearTimeout(enter); }, // by hand only
        onTip: (target, at) => { tip ||= createTip(body.querySelector('.topo-wrap'), aboutSites); tip(target, at); } });
    }
    if (picked) show(picked.key);
    aboutSites = (target) => {
      const s = m.sites.find((x) => key(x.id) === target.key); const link = linkOfSites(`l:${target.link}`); const one = link?.tunnels[target.line] || link?.tunnels[0];
      if (s) return { lines: [name.get(s.id), tn(s.devices, 'device', 'devices'), s.down ? tf('down: {n}', { n: s.down }) : '', s.loose ? tf('tunnels whose other end is not known here: {n}', { n: s.loose }) : '', t('Click, or zoom in, to open the map of the site')] };
      return link && { lines: [`${title(link.a)} – ${title(link.b)}`, ...link.tunnels.map((x) => `${x.aName} ${x.aPort} ↔ ${x.bName} ${x.bPort} · ${x.kind} · ${x.up ? t('up') : t('down')}`)], ends: tunnelEnds(one).ends };
    };
    const kept = Object.fromEntries(Object.entries({ ...m.layout, ...sitesMoved }).map(([k, p]) => [k, toLook(p, prefs.look)]));
    siteSave.hidden = mainSite === null && !Object.keys(sitesMoved).length; siteReset.hidden = !m.root && !Object.keys(kept).length;
    map.draw({ nodes, links }, beside(layoutTree(shape, { ...how(), aspect: map.aspect() }), kept, nodes.map((n) => n.key), LOOKS[prefs.look]), shape.parent, { ...how(), notes: [], frames: [], grow: stage.wall() ? 2.2 : 1 });
    stage.update();
    const down = m.links.flatMap((l) => l.tunnels).filter((x) => !x.up).length;
    if (siteSave.hidden) note.textContent = [tf('sites: {n}', { n: m.sites.length }), tf('tunnels between them: {n}', { n: m.links.reduce((s, l) => s + l.tunnels.length, 0) }), down ? tf('down: {n}', { n: down }) : '', t('click a site to open its map, a line for its traffic')].filter(Boolean).join(' · ');
  }
  let aboutSites = (/** @type {any} */ _) => null;

  async function refresh(force = false) {
    if (!force && (map?.busy() || edited)) return;
    if (!force && moment !== null) return; // somebody looks at the past
    try { await loadData(); } catch (e) { note.textContent = te(e.message); stage.failed(true); return; }
    stage.failed(false);
    if (!body.isConnected || (!force && (map?.busy() || edited))) return; // a name begun while the answer was on its way
    if (site === 'sites') { renderSites(); return; }
    summary(); buttons();
    if (mode === 'list') { drawList(); return; }
    if (mode === 'groups' && body.querySelector('.topo-groups')) { drawGroups(); drawPanel(); return; }
    if (!map || !top.nodes.length || (mode === 'plan' && !top.plan)) { render(); return; }
    draw(); drawPanel(); drawWorth(); body.querySelector('.topo-legend')?.replaceWith(legend());
  }

  body.append(el('div', { class: 'spinner', style: 'padding:20px' }, t('Loading…')));
  try { await loadData(); } catch (e) { clear(body).append(el('div', { class: 'err', style: 'margin:12px' }, te(e.message))); return; }
  if (site === 'sites') renderSites(); else render();
  if (onWall) stage.setWall(true);
  // a device went away or came back: not only at the next round
  let soon = null;
  const off = onWs((ev) => { if (ev.type === 'device-transition' && !soon) soon = setTimeout(() => { soon = null; if (body.isConnected) { refresh(); stage.soon(); } }, 1500); });
  const paper = () => { if (body.isConnected) map?.fit(); };
  window.addEventListener('beforeprint', paper);
  const timer = setInterval(() => {
    if (!body.isConnected) { clearInterval(timer); window.removeEventListener('beforeprint', paper); off(); watchStop(); return; }
    if (!document.hidden) refresh();
  }, REFRESH);
}
