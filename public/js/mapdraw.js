// Drawing of a network map (SPEC M12): a tree from the router on, from top to
// bottom or from left to right, drawn as SVG with zoom, pan and drag. It knows
// nothing of devices: the page gives it nodes { key, title, lines, icon, color,
// dot, counts, foot, pill, dashed, faded, tip, warn, block, ports, count, acts,
// state (cause or behind: of an outage), dim }, links { a, b, dim,
// lines: [{ color, width, dash, tip, pulse, flow: { from, seconds, color, width } }],
// label: { pill, color, text, short }, labelAtA } and how to draw them: { down,
// look, curve, ports, grow: how many times larger than life at most, plan: { url,
// w, h, dark }: a picture under it all, from 0,0 on; the lines are straight then }.
import { ICONS } from './mapicons.js';
import { snap } from './mapedit.js';

const NS = 'http://www.w3.org/2000/svg';
// the room a box takes, by look; a provider is a pill in every look
export const LOOKS = { card: { w: 204, h: 88 }, icon: { w: 112, h: 78 }, face: { w: 232, h: 112 } };
export const PILL = { w: 164, h: 44 };
const TILE = 52; // the square of the look "icon", its texts are under it
const TILE_H = 44;
// places are kept in the measure of the cards; the other looks need less room
const SCALE = { card: [1, 1], icon: [0.76, 0.94], face: [1.14, 1.28] };
const LIST_GAP = 14;
const SIDE = 18; // beside boxes that stand one under another: their line
const APART = 60; // between parts of the map that are not linked
export const ROW = 17; // of a list under a box

export function svgEl(name, attrs = {}, ...children) {
  const n = document.createElementNS(NS, name);
  for (const [k, v] of Object.entries(attrs)) if (v !== null && v !== undefined) n.setAttribute(k, v);
  for (const c of children) n.append(c.nodeType ? c : document.createTextNode(String(c)));
  return n;
}
// head: the first n letters, never half of an emoji
const head = (s, n) => s.slice(0, n).replace(/[\uD800-\uDBFF]$/, '');
export const cut = (s, n) => (s.length > n ? `${head(s, n - 1)}…` : s);
export const toLook = (p, look) => ({ x: p.x * SCALE[look][0], y: p.y * SCALE[look][1] });
export const fromLook = (p, look) => ({ x: Math.round(p.x / SCALE[look][0]), y: Math.round(p.y / SCALE[look][1]) });

// treeOf: who hangs on whom. order: the keys, the best root first. A line held
// back by STP is walked only when nothing else leads there. Of the parts that
// are not linked the largest comes first, or the one of the chosen device.
export function treeOf(keys, links, chosen = '') {
  const adj = new Map(keys.map((k) => [k, []]));
  for (const l of links) {
    if (!adj.has(l.a) || !adj.has(l.b)) continue;
    adj.get(l.a).push([l.b, !!l.spare]); adj.get(l.b).push([l.a, !!l.spare]);
  }
  const parent = new Map();
  const kids = new Map(keys.map((k) => [k, []]));
  const roots = [];
  for (const root of keys) {
    if (parent.has(root)) continue;
    parent.set(root, null);
    roots.push(root);
    const queue = [root];
    const later = [];
    while (queue.length || later.length) {
      const [k, from] = queue.length ? [queue.shift(), undefined] : later.shift();
      if (from !== undefined) {
        if (parent.has(k)) continue;
        parent.set(k, from); kids.get(from).push(k);
      }
      for (const [nb, spare] of adj.get(k)) {
        if (parent.has(nb)) continue;
        if (spare) later.push([nb, k]); else { parent.set(nb, k); kids.get(k).push(nb); queue.push(nb); }
      }
    }
  }
  const size = (k) => kids.get(k).reduce((n, c) => n + size(c), 1);
  const sizes = new Map(roots.map((k) => [k, k === chosen ? Infinity : size(k)]));
  roots.sort((a, b) => (sizes.get(a) === sizes.get(b) ? 0 : sizes.get(b) - sizes.get(a)));
  return { parent, kids, roots };
}

// visible: the tree without the hidden nodes and what hangs on them, and
// without what hangs on the folded ones; folded: key → how many are in it.
export function visible(tree, { hidden, folded }) {
  const under = (k) => (tree.kids.get(k) || []).flatMap((c) => [c, ...under(c)]);
  const drop = new Set();
  for (const k of hidden) if (tree.parent.has(k) && k !== tree.roots[0]) [k, ...under(k)].forEach((x) => drop.add(x));
  const count = new Map();
  for (const k of folded) {
    const inside = tree.parent.has(k) && !drop.has(k) ? under(k).filter((x) => !drop.has(x)) : [];
    if (inside.length) count.set(k, inside);
  }
  for (const list of count.values()) list.forEach((x) => drop.add(x));
  for (const k of [...count.keys()]) if (drop.has(k)) count.delete(k); // folded inside another folded one
  const stays = (k) => !drop.has(k);
  return { drop, folded: new Map([...count].map(([k, list]) => [k, list.length])), roots: tree.roots.filter(stays), parent: new Map([...tree.parent].filter(([k]) => stays(k))),
    kids: new Map([...tree.kids].filter(([k]) => stays(k)).map(([k, list]) => [k, list.filter(stays)])) };
}

export const pathUp = (parent, key) => {
  const out = [];
  for (let k = key; k != null && !out.includes(k); k = parent.get(k)) out.push(k);
  return out;
};

// layoutTree gives each key the middle of its box. down: the root above, what
// hangs on a box under it; else the root at the left, what hangs on a box to
// the right of it. blocks: key → { w, h } of the list opened under a box.
// above: key → keys of its providers, before it. aspect: width to height of
// the screen: ends of the tree stand in columns as high as fits it best.
export function layoutTree(tree, { down = false, look = 'card', ports = true, blocks = new Map(), above = new Map(), aspect = 1.6, roomy = false } = {}) {
  if (!down) return arrange(tree, { down, look, ports, blocks, above, aspect, roomy }, 1).pos;
  let best = null;
  for (let rows = 1; rows <= 8; rows++) {
    const a = arrange(tree, { down, look, ports, blocks, above, aspect, roomy }, rows);
    const size = Math.max(a.w / aspect, a.h);
    if (!best || size < best.size - 1) best = { size, pos: a.pos };
  }
  return best.pos;
}

function arrange(tree, { down, look, ports, blocks, above, aspect, roomy }, rows) {
  const { w: W, h: H } = LOOKS[look];
  const ACROSS = down ? (look === 'icon' ? 34 : 40) : ports ? 178 : 70; // side by side; from column to column
  const UNDER = down ? (ports ? 66 : 46) : 18;
  const STACK = ports ? 36 : 20; // one under another in a column of ends
  // each line under a box has a height of its own (lanes): room for them
  const under = (k) => UNDER + (down ? Math.min(60, Math.max(0, Math.ceil(kidsOf(k).length / 2) - 2) * 7) : 0);
  const pos = {};
  const roots = new Set(tree.roots);
  const kidsOf = (k) => tree.kids.get(k) || [];
  const extra = (k) => (roots.has(k) ? [] : above.get(k) || []); // providers of a router that hangs on another
  const own = (k) => { const b = blocks.get(k); return { w: Math.max(W, b ? b.w : 0), h: H + (b ? b.h + LIST_GAP : 0) }; };
  const units = new Map(); const size = new Map();

  // columns: what hangs on a box, one part of the tree under another as long
  // as they are no higher than so many boxes
  const high = rows * (H + STACK) - STACK;
  const columns = (list) => {
    const out = [];
    for (const u of list) {
      const last = out[out.length - 1];
      if (last && last.h + STACK + u.h <= high) { last.col.push(u); last.h += STACK + u.h; last.w = SIDE + Math.max(...last.col.map((c) => c.w)); } else out.push({ col: [u], w: u.w, h: u.h });
    }
    return out;
  };
  const measureDown = (k) => {
    const o = own(k); const kids = kidsOf(k).map((c) => ({ key: c, ...measureDown(c) }));
    const branches = columns(kids.filter((u) => kidsOf(u.key).length)); const half = Math.ceil(branches.length / 2);
    // the branches at the sides, the ends of the tree in the middle
    const all = [...branches.slice(0, half), ...columns(kids.filter((u) => !kidsOf(u.key).length)), ...extra(k).map((c) => ({ pill: c, w: Math.max(PILL.w, W), h: PILL.h })), ...branches.slice(half)];
    units.set(k, all);
    const kw = all.reduce((sum, u) => sum + u.w, 0) + ACROSS * Math.max(0, all.length - 1);
    const s = { w: Math.max(o.w, kw), h: o.h + (all.length ? under(k) + Math.max(...all.map((u) => u.h)) : 0), kw };
    size.set(k, s);
    return { w: s.w, h: s.h };
  };
  // left: at the left of its place, not in the middle: one of a column
  const placeDown = (k, x, y, left = false) => {
    const o = own(k); const s = size.get(k);
    pos[k] = { x: x + (left ? 0 : (s.w - o.w) / 2) + W / 2, y: y + H / 2 };
    let at = x + (left ? 0 : (s.w - s.kw) / 2); const below = y + o.h + under(k);
    for (const u of units.get(k)) {
      if (u.pill !== undefined) pos[u.pill] = { x: at + u.w / 2, y: below + PILL.h / 2 };
      else if (u.col.length === 1) placeDown(u.col[0].key, at, below, left && u === units.get(k)[0]);
      else { let down = below; for (const c of u.col) { placeDown(c.key, at + SIDE, down, true); down += c.h + STACK; } }
      at += u.w + ACROSS;
    }
  };
  const measureRight = (k) => {
    const o = own(k); let kh = 0; let kw = 0;
    for (const c of kidsOf(k)) { const m = measureRight(c); kh += m.h; kw = Math.max(kw, m.w); }
    const more = extra(k).length;
    if (more) { kh += more * (PILL.h + UNDER); kw = Math.max(kw, PILL.w); }
    const s = { w: o.w + (kw ? ACROSS + kw : 0), h: Math.max(o.h + UNDER, kh), kh };
    size.set(k, s);
    return s;
  };
  const placeRight = (k, x, y) => {
    const o = own(k); const s = size.get(k);
    pos[k] = { x: x + W / 2, y: y + (s.h - o.h - UNDER) / 2 + UNDER / 2 + H / 2 };
    let at = y + (s.h - s.kh) / 2; const right = x + o.w + ACROSS;
    for (const c of kidsOf(k)) { placeRight(c, right, at); at += size.get(c).h; }
    for (const p of extra(k)) { pos[p] = { x: right + PILL.w / 2, y: at + (PILL.h + UNDER) / 2 }; at += PILL.h + UNDER; }
  };

  // the parts of the map: each a rectangle, in rows as wide as fits the screen
  const parts = tree.roots.map((k) => {
    const first = above.get(k) || [];
    const m = down ? measureDown(k) : measureRight(k);
    if (!first.length) return { k, first, m, w: m.w, h: m.h };
    return down ? { k, first, m, w: Math.max(m.w, first.length * (PILL.w + 26) - 26), h: m.h + PILL.h + UNDER }
      : { k, first, m, w: m.w + PILL.w + ACROSS, h: Math.max(m.h, first.length * (PILL.h + 20) - 20) };
  });
  const gapOf = (p) => (!roomy && p.m.h <= H + UNDER && p.m.w <= W && !p.first.length ? 26 : APART); // a box alone needs less room around
  const limit = rowWidth(parts.map((p) => ({ w: p.w, h: p.h, gap: gapOf(p) })), aspect);
  let x = 0; let y = 0; let line = 0; let w = 0;
  for (const p of parts) {
    const gap = gapOf(p);
    if (x && x + p.w > limit) { x = 0; y += line + gap; line = 0; }
    if (down) {
      const mid = x + p.w / 2;
      p.first.forEach((k, i) => { pos[k] = { x: mid + (i - (p.first.length - 1) / 2) * (PILL.w + 26), y: y + PILL.h / 2 }; });
      placeDown(p.k, mid - p.m.w / 2, y + (p.first.length ? PILL.h + UNDER : 0));
    } else {
      const mid = y + p.h / 2;
      placeRight(p.k, x + (p.first.length ? PILL.w + ACROSS : 0), mid - p.m.h / 2);
      p.first.forEach((k, i) => { pos[k] = { x: x + PILL.w / 2, y: mid + (i - (p.first.length - 1) / 2) * (PILL.h + 20) }; });
    }
    line = Math.max(line, p.h); w = Math.max(w, x + p.w); x += p.w + gap;
  }
  return { pos, w, h: y + line };
}

// rowWidth: how wide a row of the parts may be for all of them to be drawn as
// large as the screen allows: the widths of the first 1, 2, 3 … parts are tried
// (queue 204: a guess by the area alone left four sites in one narrow column).
export function rowWidth(parts, aspect) {
  const widest = Math.max(0, ...parts.map((p) => p.w));
  let best = { size: Infinity, limit: widest }; let sum = 0;
  for (const first of parts.slice(0, 60)) {
    sum += first.w;
    const limit = Math.max(widest, sum); sum += first.gap;
    let x = 0; let y = 0; let line = 0; let w = 0;
    for (const p of parts) {
      if (x && x + p.w > limit) { x = 0; y += line + p.gap; line = 0; }
      line = Math.max(line, p.h); w = Math.max(w, x + p.w); x += p.w + p.gap;
    }
    const size = Math.max(w / aspect, y + line);
    if (size < best.size - 1) best = { size, limit };
  }
  return best.limit;
}

// framesOf: the frames round the groups of boxes: { title, note, color, keys }
// → { …, x, y, w, h }. A frame never takes in a box of somebody else: a group
// that stands apart gets a frame for each part of the tree it has, but none round
// providers alone: it would tell of a site that is elsewhere.
export const FRAME = { pad: 14, top: 30, left: 32 }; // left: the lines of a column run there
export function framesOf(groups, rects, parent) {
  const round = (keys) => {
    const r = keys.map((k) => rects.get(k)).filter(Boolean);
    if (!r.length) return null;
    const x = Math.min(...r.map((b) => b.x)) - FRAME.left; const y = Math.min(...r.map((b) => b.y)) - FRAME.top;
    return { x, y, w: Math.max(...r.map((b) => b.x + b.w)) + FRAME.pad - x, h: Math.max(...r.map((b) => b.y + b.h)) + FRAME.pad - y };
  };
  return groups.flatMap((g) => {
    const mine = new Set(g.keys);
    const free = (f) => ![...rects].some(([k, b]) => !mine.has(k) && b.x < f.x + f.w && f.x < b.x + b.w && b.y < f.y + f.h && f.y < b.y + b.h);
    const all = round(g.keys);
    if (!all) return [];
    if (free(all)) return [{ ...g, ...all }];
    const parts = new Map();
    for (const k of g.keys) { let top = k; for (let i = 0; i < 99 && mine.has(parent.get(top)); i++) top = parent.get(top); parts.set(top, [...(parts.get(top) || []), k]); }
    return [...parts.values()].filter((keys) => keys.some((k) => !k.startsWith('i:'))).map(round).filter((f) => f && free(f)).map((f) => ({ ...g, ...f }));
  });
}

// beside: the places kept by hand, and what has none where the tree puts it,
// moved down until it covers no other box.
export function beside(auto, kept, keys, { w, h } = LOOKS.card) {
  const pos = {};
  for (const k of keys) if (kept[k]) pos[k] = { ...kept[k] };
  const byHand = Object.keys(pos).length > 0;
  for (const k of keys) {
    if (pos[k]) continue;
    const p = { ...auto[k] };
    while (byHand && Object.values(pos).some((q) => Math.abs(q.x - p.x) < w && Math.abs(q.y - p.y) < h)) p.y += h + 18;
    pos[k] = p;
  }
  return pos;
}

// stacked: the boxes that stand right over or under another one hanging on the
// same box: a line from above would cross that one, so theirs comes from the
// side.
export function stacked(pos, parent) {
  const out = new Set(); const by = new Map();
  for (const [k, up] of parent) {
    if (up == null || !pos[k] || !pos[up] || pos[k].y <= pos[up].y) continue;
    const id = `${up} ${Math.round(pos[k].x)}`;
    if (by.has(id)) { out.add(k); out.add(by.get(id)); } else by.set(id, k);
  }
  return out;
}

// rounded: a line through the points with its corners cut round.
function rounded(points, r = 11) {
  let d = `M${points[0].join(' ')}`;
  const far = (u, v) => Math.hypot(v[0] - u[0], v[1] - u[1]);
  const toward = (u, v, n) => { const z = far(u, v); return [u[0] + ((v[0] - u[0]) * n) / z, u[1] + ((v[1] - u[1]) * n) / z].join(' '); };
  for (let i = 1; i < points.length; i++) {
    const [a, b, c] = [points[i - 1], points[i], points[i + 1]];
    const q = c ? Math.min(r, far(a, b) / 2, far(b, c) / 2) : 0;
    d += q ? `L${toward(b, a, q)}Q${b.join(' ')} ${toward(b, c, q)}` : `L${b.join(' ')}`;
  }
  return d;
}

// ends: where lines meet a box, from its middle.
function ends(n, look) {
  if (n.pill) return { t: PILL.h / 2, b: PILL.h / 2, s: PILL.w / 2, cy: 0 };
  const { w, h } = LOOKS[look];
  const b = n.block ? h / 2 + 10 + n.block.h : h / 2 + (look === 'icon' ? 3 : 0); // from under the opened list
  return look === 'icon' ? { t: h / 2, b, s: TILE / 2, cy: (TILE_H - h) / 2 } : { t: h / 2, b, s: w / 2, cy: 0 };
}

// lanes: the lines that leave one box each get a way of their own instead of
// one trunk for all, so a line can be followed with the eye and its width says
// something. targets: { key, t: how far beside the middle it has to go }. The
// one that goes farthest leaves outermost and turns first: none crosses another.
// half: how far from the middle a line may leave; room: for the turns.
export function lanes(targets, { half, room, base = 14 }) {
  const out = new Map();
  const near = targets.filter((x) => Math.abs(x.t) < 14 && !x.side);
  const rest = targets.filter((x) => !near.includes(x)).sort((x, y) => Math.abs(x.t) - Math.abs(y.t));
  const sides = [rest.filter((x) => x.t < 0), rest.filter((x) => x.t >= 0)];
  const most = Math.max(1, ...sides.map((l) => l.length));
  const gap = Math.min(13, half / (most + 0.5)); const step = Math.min(8, Math.max(0, room) / most);
  for (const x of near) out.set(x.key, { out: x.t, bus: base });
  sides.forEach((list, i) => list.forEach((x, j) => out.set(x.key, { out: (i ? 1 : -1) * gap * (j + (near.length ? 1 : 0.5)), bus: base + (list.length - 1 - j) * step })));
  return out;
}

// wire: the line between two boxes and the place of its label. off: px beside
// the middle, of several cables between the same two. land: px beside the middle
// where it ends, for a provider: its line bends at the router, not at itself.
// lane: its own way among the lines of the same box (lanes).
export function wire(p, P, q, Q, { down, curve, side = false, off = 0, look = 'card', land = null, lane = null, plan = null }) {
  if (plan) return { d: `M${p.x + off} ${p.y + P.cy}L${q.x + off} ${q.y + Q.cy}`, from: [p.x, p.y + P.cy], to: [q.x, q.y + Q.cy], down, close: true };
  const under = (a, A, b, B) => b.y - B.t - (a.y + A.b) >= 24;
  const right = (a, A, b, B) => b.x - B.s - (a.x + A.s) >= 24;
  const vertical = (a, A, b, B) => {
    const from = [a.x + off + (lane?.out || 0), a.y + A.b]; const bus = land === null ? from[1] + (lane?.bus ?? 20) - off * Math.sign(b.x - a.x) : b.y - B.t - 16;
    if (side) {
      const x = b.x - B.s - (look === 'icon' ? 24 : 12) - (lane?.shift || 0) + off; const y = b.y + B.cy + off;
      return { d: rounded([from, [from[0], bus], [x, bus], [x, y], [b.x - B.s, y]]), from, to: [b.x - B.s, y], down: true, side: true };
    }
    const to = [b.x + off + (land || 0), b.y - B.t]; const mid = (from[1] + to[1]) / 2;
    const d = Math.abs(from[0] - to[0]) < 1 ? `M${from.join(' ')}L${to.join(' ')}` : curve ? `M${from.join(' ')}C${from[0]} ${mid} ${to[0]} ${mid} ${to.join(' ')}` : rounded([from, [from[0], bus], [to[0], bus], to]);
    return { d, from, to, down: true };
  };
  const horizontal = (a, A, b, B) => {
    const from = [a.x + A.s, a.y + A.cy + off + (lane?.out || 0)]; const to = [b.x - B.s, b.y + B.cy + off + (land || 0)]; const bus = land === null ? from[0] + Math.min(lane?.bus ?? 22, (to[0] - from[0]) / 2) - off * Math.sign(b.y - a.y) : to[0] - 20;
    const c = Math.min(66, to[0] - from[0]);
    const d = Math.abs(from[1] - to[1]) < 1 ? `M${from.join(' ')}L${to.join(' ')}` : curve ? (land === null ? `M${from.join(' ')}C${from[0] + c * 0.7} ${from[1]} ${from[0] + c * 0.3} ${to[1]} ${from[0] + c} ${to[1]}L${to.join(' ')}` : `M${from.join(' ')}L${to[0] - c} ${from[1]}C${to[0] - c * 0.3} ${from[1]} ${to[0] - c * 0.7} ${to[1]} ${to.join(' ')}`) : rounded([from, [bus, from[1]], [bus, to[1]], to]);
    return { d, from, to, down: false };
  };
  for (const [fits, draw] of down ? [[under, vertical], [right, horizontal]] : [[right, horizontal], [under, vertical]]) {
    if (fits(p, P, q, Q)) return draw(p, P, q, Q);
    if (fits(q, Q, p, P)) return Object.assign(/** @type {any} */ (draw(q, Q, p, P)), { turned: true });
  }
  return { d: `M${p.x + off} ${p.y}L${q.x + off} ${q.y}`, from: [p.x, p.y], to: [q.x, q.y], down, close: true };
}

// shortNames: what nearly all names of a view begin with ("nyc-hq-") is left
// out on the boxes; the full names are in the hints and in the panel. It ends
// at a sign or a digit ("nyc2gw"), never inside a word, and leaves a word.
export function shortNames(names) {
  let best = '';
  if (names.length > 2) {
    for (const n of names) {
      for (let i = n.length - 1; i > Math.max(best.length, 2); i--) {
        const head = n.slice(0, i);
        if (/\p{L}$/u.test(head)) continue;
        if (names.filter((x) => x.startsWith(head) && /^[-_. ]*\p{L}/u.test(x.slice(i))).length >= names.length * 0.8) { best = head; break; }
      }
    }
  }
  return (n) => (best && n.startsWith(best) && /^[-_. ]*(\p{L}.*)$/u.exec(n.slice(best.length))?.[1]) || n;
}

// farText: a name as it is written on a box seen from afar: size: of the
// letters, in the measure of the map, so that they are FAR_PX high on the
// screen; two lines, broken at a sign, when one is too short for it.
export const FAR_PX = 11.5;
// midText: between near and far a box keeps its size and its letters grow, so
// that they can be read on the screen (owner, 2026-12-27: with the whole map on
// a laptop only names were left). Of the lines under the name as many are
// written as there is room for. h: the room; s: the map's units in a px of the
// screen; → { name, sub: the size of the letters, room: lines under the name }.
export const NAME_PX = 12; const SUB_PX = 10.3;
export function midText(h, s) {
  const name = NAME_PX * s; const sub = SUB_PX * s;
  return { name, sub, room: Math.max(0, Math.floor((h - 6 - name * 1.15) / (sub * 1.17))) };
}
export function farText(name, { w, h }, size) {
  const per = Math.max(3, Math.floor((w - 12) / (size * 0.6)));
  if (name.length <= per) return [name];
  if (h < size * 2.3) return [cutMiddle(name, per)];
  const mac = /^([0-9a-f]{2}:){5}/i.test(name); // broken between its pairs only
  const breaks = [...name.matchAll(mac ? /:/g : /[-_. ]+|(?<=\d)(?=\p{L})/gu)].map((m) => m.index + m[0].length).filter((i) => i > 0 && i <= per && i < name.length);
  const at = breaks.length ? breaks[breaks.length - 1] : per;
  return [name.slice(0, at).trimEnd(), cutMiddle(name.slice(at), per)];
}
// cutMiddle: the number at the end is what tells one switch from the next
export function cutMiddle(s, n) {
  if (s.length <= n) return s;
  const end = s.match(/[-_. ]?\d{1,4}$/)?.[0] || '';
  return end && end.length < n - 2 ? `${head(s, n - 1 - end.length)}…${end}` : cut(s, n);
}

// cleaned: a copy of what is drawn with every text passed through clean; what
// names a box or a row stays
const NAMES = new Set(['key', 'a', 'b', 'mac', 'icon', 'countIcon', 'color', 'dot', 'dash', 'kind', 'act', 'state', 'look']);
function cleaned(x, clean, name = '') {
  if (typeof x === 'string') return NAMES.has(name) ? x : clean(x);
  if (Array.isArray(x)) return x.map((y) => cleaned(y, clean, name));
  if (x && Object.getPrototypeOf(x) === Object.prototype) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, k === 'keys' || k === 'g' ? y : cleaned(y, clean, k)]));
  return x;
}

export function createMap(holder, { onPick, onMove, onOpen, onAct = null, onTip = null, onMenu = null, onNote = null, onView = null, onZoom = null, label }) {
  const svg = svgEl('svg', { class: 'topology', role: 'group', 'aria-label': label });
  const wires = svgEl('g'); const lists = svgEl('g'); const boxes = svgEl('g'); const labels = svgEl('g');
  const ground = svgEl('g', { class: 'topo-plan' });
  const frames = svgEl('g', { class: 'topo-frames' });
  const notes = svgEl('g', { class: 'topo-notes' }); const captions = svgEl('g', { class: 'topo-notes' }); const band = svgEl('rect', { class: 'topo-band', visibility: 'hidden' });
  svg.append(ground, frames, notes, wires, labels, lists, boxes, captions, band);
  holder.append(svg);
  let model = { nodes: [], links: [] };
  /** @type {{ down: boolean, look: string, curve: boolean, ports: boolean, notes?: { kind: string, text: string, x: number, y: number, w: number, h: number }[], frames?: { title: string, note: string, color: string, keys: string[] }[], grow?: number, plan?: { url: string, w: number, h: number, dark: boolean } | null }} */
  let how = { down: false, look: 'card', curve: false, ports: true };
  let parent = new Map();
  const sizeOf = (n) => (n.pill ? PILL : LOOKS[how.look]);
  let pos = {};
  let view = { x: 0, y: 0, w: 1000, h: 600 };
  let touched = false; // zoomed or moved by hand: a refresh keeps the view
  let marked = null; // { keys: Set, main: key, row }
  let arranging = null; // { grid }: boxes are moved together, a pull on the ground chooses them
  let chosen = new Set();
  let last = null; // what draw() was asked for

  const show = () => { svg.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`); detail(); onView?.(view, bounds()); };
  const pen = document.createElement('canvas').getContext('2d');
  const family = getComputedStyle(holder).fontFamily || 'sans-serif';
  const wide = (s, size, bold = false) => { pen.font = `${bold ? 600 : 400} ${size}px ${family}`; return pen.measureText(s).width; };
  // fitted: what of a text goes into so much room: without its last parts
  // ("address · CPU 3%"), else cut
  const fitted = (s, w, size, bold = false) => {
    let out = s; const less = bold ? cutMiddle : cut; // of a name the number at its end tells it from the next
    while (wide(out, size, bold) > w && out.includes(' · ')) out = out.slice(0, out.lastIndexOf(' · '));
    for (let n = out.length; n > 2 && wide(out, size, bold) > w; n--) out = less(s, n - 1);
    return out;
  };
  // detail: the farther the map, the less a box says, always in letters that can
  // be read: all of it, then fewer lines (midOf), then its name only (queue 204)
  let far = 0; // the size of the letters now, 0: near
  const detail = (again = false) => {
    const s = scale(); const size = (how.look === 'icon' ? 12.5 / s >= 11 : 14 / s >= NAME_PX) ? 0 : Math.round(FAR_PX * s);
    if (size === far && !again) return;
    far = size;
    svg.classList.toggle('far', !!size);
    drawFrames(); if (labelled !== labelsAt()) drawWires();
    for (const n of model.nodes) {
      n.g?.querySelector('.topo-far')?.remove(); n.list?.querySelector('.topo-far')?.remove(); n.g?.classList.remove('with-face');
      if (!size) continue;
      n.g?.append(midOf(n, size / FAR_PX) || farOf(n, size));
      if (n.list) n.list.append(text('topo-far', n.block.w / 2, n.block.h / 2 + size * 0.35, String(n.block.rows.filter((r) => r.id).length), 'middle'));
      if (n.list) n.list.lastChild.setAttribute('font-size', size);
    }
  };
  // midOf: a box with its name and some of its lines; null: there is room for
  // the name alone
  const midOf = (n, s) => {
    const { w, h } = sizeOf(n); const lines = [...new Set((n.lines || []).filter(Boolean))];
    const g = svgEl('g', { class: 'topo-far topo-mid' });
    const put = (cls, x, y, words, size, anchor = 'start') => { const x2 = text(cls, x, y, words, anchor); x2.setAttribute('font-size', size); g.append(x2); };
    if (how.look === 'icon' && !n.pill) {
      const { name, sub } = midText(0, s); const top = -h / 2 + TILE_H + name;
      const words = n.brief || n.foot || lines[lines.length - 1];
      if (!words || name + sub > h - TILE_H + 6) return null;
      put('', 0, top, fitted(n.title, w + 26, name, true), name, 'middle'); put('sub', 0, top + sub * 1.12, fitted(words, w + 26, sub), sub, 'middle');
      return g;
    }
    // the front panel stays as long as there is room above it
    let { name, sub, room } = midText(n.ports?.length && how.look === 'face' ? 66 : h, s); const face = how.look === 'face' && !n.pill && !!n.ports?.length && room > 0;
    if (!face) ({ name, sub, room } = midText(h, s));
    if (n.pill) { // two short lines in its middle
      if (!lines[0] || name + sub * 1.1 > h - 2) return null;
      put('', 0, name * 0.9 - (name + sub * 1.1) / 2, fitted(n.title, w - 22, name, true), name, 'middle'); put('sub', 0, name * 0.9 - (name + sub * 1.1) / 2 + sub * 1.1, fitted(lines[0], w - 18, sub), sub, 'middle');
      return g;
    }
    if (!room) return null;
    const about = room === 1 ? [n.brief || lines[lines.length - 1]] : lines.slice(0, 2);
    const last = !face && room > about.length && (n.counts?.length || n.foot);
    const x = -w / 2 + 11; const inside = w - 22; const all = name * 1.15 + (about.length + (last ? 1 : 0)) * sub * 1.17;
    let y = (face ? -h / 2 + 5 : -all / 2) + name * 0.92;
    const pic = name * 1.25; const withPic = s <= 1.7 && wide(n.title, name, true) <= inside - 16 - pic - 5;
    if (withPic) g.append(icon(n.icon, x - 1, y - name * 0.98, pic, 'icon mid'));
    put('', withPic ? x + pic + 4 : x, y, fitted(n.title, inside - 16 - (withPic ? pic + 5 : 0), name, true), name);
    if (n.brief && about.length > 1 && wide(about[about.length - 1], sub) > inside) about[about.length - 1] = n.brief; // "no answer" whole, not its time cut
    for (const s2 of about) { y += sub * 1.17; put('sub', x, y, fitted(s2, inside, sub), sub); }
    if (last) {
      y += sub * 1.17; const badge = svgEl('g', { class: 'topo-badge mid' }, svgEl('rect', { x: x - 5, y: y - sub * 0.93, width: inside + 10, height: sub * 1.2, rx: 6 })); let at = x;
      // "connected now: 2" that does not fit: a picture and the number
      const counts = n.counts?.length || !n.count || wide(n.foot, sub) <= inside ? n.counts || [] : [{ icon: n.countIcon || 'pc', n: n.count, tip: n.foot }];
      for (const c of counts) {
        const words = String(c.n); const need = sub * 1.35 + wide(words, sub);
        if (at + need > x + inside) { const more = text('sub', at, y, '…', 'start'); more.setAttribute('font-size', String(sub)); badge.append(more); break; }
        const num = text('sub', at + sub * 1.3, y, words, 'start'); num.setAttribute('font-size', String(sub));
        badge.append(icon(c.icon, at, y - sub * 0.92, sub * 1.12, 'icon count mid'), num, svgEl('title', {}, c.tip)); at += need + sub * 0.55;
      }
      if (!counts.length) { const words = text('sub', x, y, fitted(n.foot, inside, sub), 'start'); words.setAttribute('font-size', String(sub)); badge.append(words, svgEl('title', {}, n.footTip || n.foot)); }
      g.append(badge);
    }
    n.g?.classList.toggle('with-face', face);
    return g;
  };
  const farOf = (n, size) => {
    const under = how.look === 'icon' && !n.pill; const { w, h } = sizeOf(n);
    const lines = under ? [fitted(n.title, w + 26, size, true)] : wide(n.title, size, true) <= w - 14 ? [n.title] : farText(n.title, { w, h }, size);
    if (!under && n.brief && (lines.length + 1) * size * 1.15 < h) lines.push(cut(n.brief, Math.floor((w - 12) / (size * 0.6))));
    const top = under ? -h / 2 + TILE_H + size : size * 0.35 - ((lines.length - 1) * size * 1.15) / 2;
    return svgEl('g', { class: 'topo-far', 'font-size': size }, ...lines.map((s, i) => text('', 0, top + i * size * 1.15, s, 'middle')));
  };
  // what people wrote on the map: { kind, text, x, y, w, h }, from its corner
  const drawNotes = () => {
    for (const g of [notes, captions]) while (g.firstChild) g.firstChild.remove();
    const size = Math.max(15, far);
    (how.notes || []).forEach((n, i) => {
      const g = svgEl('g', { class: `topo-note ${n.kind}`, 'data-note': i, transform: `translate(${n.x} ${n.y})` });
      if (n.kind === 'frame') g.append(svgEl('rect', { width: n.w, height: n.h, rx: 10 }), svgEl('text', { x: 10, y: size + 4, 'font-size': size }, cut(n.text, Math.max(3, Math.floor((n.w - 16) / (size * 0.58))))));
      else g.append(svgEl('text', { y: size, 'font-size': size }, n.text));
      if (arranging && n.kind === 'frame') g.append(svgEl('rect', { class: 'corner', x: n.w - 14, y: n.h - 14, width: 14, height: 14, rx: 3 }));
      (n.kind === 'frame' ? notes : captions).append(g); // a caption is never under a box
    });
  };
  const drawFrames = () => {
    drawNotes();
    while (frames.firstChild) frames.firstChild.remove();
    if (!how.frames?.length) return;
    const rects = new Map(model.nodes.filter((n) => pos[n.key]).map((n) => { const { w, h } = sizeOf(n); const p = pos[n.key]; return [n.key, { x: p.x - w / 2, y: p.y - h / 2, w: Math.max(w, n.block?.w || 0), h: h + (n.block ? n.block.h + 10 : 0) }]; }));
    const size = Math.min(26, far || 14);
    for (const f of framesOf(how.frames, rects, parent)) {
      const room = Math.floor((f.w - 20) / (size * 0.58)); const all = `${f.title} · ${f.note}`;
      frames.append(svgEl('g', { class: 'topo-frame' }, svgEl('rect', { x: f.x, y: f.y, width: f.w, height: f.h, rx: 14, stroke: f.color }),
        svgEl('text', { x: f.x + 10, y: f.y + 8 + size * 0.72, 'font-size': size }, all.length <= room ? all : cut(f.title, room))));
    }
  };
  const bounds = () => {
    const box = how.plan ? { x1: 0, y1: 0, x2: how.plan.w, y2: how.plan.h } : { x1: Infinity, y1: Infinity, x2: -Infinity, y2: -Infinity };
    for (const n of model.nodes) {
      const p = pos[n.key]; const { w, h } = sizeOf(n);
      const left = p.x - w / 2;
      box.x1 = Math.min(box.x1, left); box.x2 = Math.max(box.x2, left + Math.max(w, n.block?.w || 0));
      box.y1 = Math.min(box.y1, p.y - h / 2); box.y2 = Math.max(box.y2, p.y + h / 2 + (n.block ? n.block.h + 10 : 0));
    }
    if (how.frames?.length) { box.x1 -= FRAME.left; box.x2 += FRAME.pad; box.y1 -= FRAME.top; box.y2 += FRAME.pad; }
    if (model.nodes.length) for (const n of how.notes || []) { box.x1 = Math.min(box.x1, n.x); box.y1 = Math.min(box.y1, n.y); box.x2 = Math.max(box.x2, n.x + (n.w || n.text.length * 9)); box.y2 = Math.max(box.y2, n.y + (n.h || 20)); }
    // more room at the left: the buttons of the zoom are there
    return { x: box.x1 - 64, y: box.y1 - 20, w: box.x2 - box.x1 + 84, h: box.y2 - box.y1 + 40 };
  };
  const fit = () => {
    if (!model.nodes.length && !how.plan) return;
    let b = bounds();
    // on a phone the buttons of the zoom are under the map, not beside it
    if (holder.clientWidth < 620) b = { x: b.x + 48, y: b.y, w: b.w - 48, h: b.h * 1.13 };
    // no larger than life: two boxes do not fill the screen
    const grow = how.grow || 1; const full = [svg.clientWidth || 800, svg.clientHeight || 400];
    const w = Math.max(b.w, full[0] / grow); const h = Math.max(b.h, full[1] / grow);
    view = { x: b.x - (w - b.w) / 2, y: b.y - (h - b.h) / 2, w, h };
    touched = false;
    show();
  };
  const scale = () => Math.max(view.w / (svg.clientWidth || 1), view.h / (svg.clientHeight || 1));
  const zoom = (by, at) => {
    const s = scale() * by;
    if (s < 0.25 || s > 12) return;
    const p = at || { x: view.x + view.w / 2, y: view.y + view.h / 2 };
    view = { x: p.x - (p.x - view.x) * by, y: p.y - (p.y - view.y) * by, w: view.w * by, h: view.h * by };
    touched = true;
    show();
    onZoom?.(by < 1, view); // by hand: the wheel, two fingers, a button
  };
  const center = (key, aside = 0) => { // aside: px at the right covered by the panel
    const p = pos[key];
    if (!p) return;
    const s = Math.min(scale(), 1.1);
    const w = (svg.clientWidth || 800) * s; const h = (svg.clientHeight || 400) * s;
    const n = model.nodes.find((x) => x.key === key);
    view = { x: p.x - (w - aside * s) / 2, y: p.y - h / 3 + (n?.block && n.block.h < h ? n.block.h / 4 : 0), w, h };
    touched = true;
    show();
  };

  // labelsAt: how many times larger than drawn near the labels of the lines are,
  // to be read from here; 0: there is no room for them between the boxes
  const labelsAt = () => { if (!far) return 1; const k = Math.max(1, (far / FAR_PX) * 0.87); return k <= 1.75 ? k : 0; };
  let labelled = 1;
  // farLabel: the same label with larger letters, cut to the room it has
  const farLabel = (l, w, k) => {
    const g = svgEl('g', { class: 'topo-label' }); const { pill = '', color, text: full = '', short = '' } = l.label; const { w: W, h: H } = LOOKS[how.look];
    const p = pill ? pill.length * 6.4 + 12 : 0; const gap = p ? p + 6 : 0; const small = how.look === 'icon';
    const at = (x, y, ...inside) => g.append(svgEl('g', { transform: `translate(${x} ${y}) scale(${k})` }, ...inside));
    const speed = (x) => (pill ? [svgEl('rect', { x, y: -9, width: p, height: 18, rx: 9, stroke: color }), svgEl('text', { x: x + p / 2, y: 4, 'text-anchor': 'middle', class: 'pill', fill: color }, pill)] : []);
    // the ports of both ends, else of one, else cut; no two letters alone
    const words = (room) => { const s = [full, short].find((x) => x && wide(x, 11) <= room) ?? fitted(short || full, room, 11); return wide(s, 11) <= room && (s === full || s === short || s.length > 5) ? s : ''; };
    const port = (x, s, anchor = 'start') => (s ? [svgEl('text', { x, y: 4, 'text-anchor': anchor, class: 'topo-port' }, s)] : []);
    if (w.close) { at(w.from[0] / 2 + w.to[0] / 2, w.from[1] / 2 + w.to[1] / 2, ...speed(-p / 2)); return g; }
    if (l.labelAtA && !w.turned) {
      const [x, y] = w.from;
      if (w.down) at(x + 7, y + 5 + 9 * k, ...speed(0), ...port(gap, words((PILL.w - 6) / k - gap))); else { at(x + 8, y, ...speed(0)); at(x + 8, y - 17 * k, ...port(0, words(150 / k))); }
    } else if (w.down) {
      const x = w.side ? w.to[0] + 2 - (small ? 14 : 0) : w.to[0] + 7; const y = (w.side ? w.to[1] - ends({}, how.look).cy - H / 2 : w.to[1]) - 3 - 9 * k;
      if (w.side) { at(x, y, ...speed(0), ...port(gap, words((W + (small ? 24 : 8)) / k - gap))); return g; }
      // the line comes down in the middle: the speed at its right, the ports
      // after it, or at the left of the line when there is no room
      const room = (W / 2 + 10) / k; const beside2 = [full, short].find((s) => s && wide(s, 11) <= room - gap);
      at(x + (l.lines.length > 1 ? 8 : 0), y, ...speed(0), ...port(gap, beside2 || ''));
      if (!beside2 && full) at(w.to[0] - 7 - (l.lines.length > 1 ? 8 : 0), y, ...port(0, words(room), 'end'));
    } else { at(w.to[0] - 10, w.to[1], ...speed(-p)); at(w.to[0] - 10, w.to[1] - 17 * k, ...port(0, words(150 / k), 'end')); }
    return g;
  };
  // the label of a line: a pill with the speed, and the ports it joins
  const labelOf = (l, w) => {
    const g = svgEl('g', { class: 'topo-label' });
    const { pill = '', color, text = '', short = '' } = l.label;
    const wide = pill ? pill.length * 6.4 + 12 : 0;
    const many = Math.min(l.lines.length, 5) > 1 ? 10 : 0;
    const words = w.close ? '' : cut(how.look === 'icon' ? short || text : text, how.look === 'icon' ? 15 : 34);
    const put = (x, y, tx, ty, anchor) => {
      if (pill) g.append(svgEl('rect', { x, y: y - 9, width: wide, height: 18, rx: 9, stroke: color }), svgEl('text', { x: x + wide / 2, y: y + 4, 'text-anchor': 'middle', class: 'pill', fill: color }, pill));
      if (words) g.append(svgEl('text', { x: tx, y: ty, 'text-anchor': anchor, class: 'topo-port' }, words));
    };
    const gap = pill ? wide + 6 : 0;
    if (w.close) put(w.from[0] / 2 + w.to[0] / 2 - wide / 2, w.from[1] / 2 + w.to[1] / 2, 0, 0, 'middle');
    else if (l.labelAtA && !w.turned) {
      const [x, y] = w.from;
      if (w.down) put(x + 7, y + 14, x + 7 + gap, y + 18, 'start'); else put(x + 8, y, x + 8, y - 13, 'start');
    } else if (w.down) {
      const x = w.side ? w.to[0] + 2 - (how.look === 'icon' ? 14 : 0) : w.to[0] + 8 + many;
      const y = (w.side ? w.to[1] - ends({}, how.look).cy - LOOKS[how.look].h / 2 : w.to[1]) - 14;
      put(x, y, x + gap, y + 4, 'start');
    } else put(w.to[0] - 10 - wide, w.to[1], w.to[0] - 10, w.to[1] - 13 - many / 2, 'end');
    return g;
  };
  const drawWires = () => {
    while (wires.firstChild) wires.firstChild.remove();
    while (labels.firstChild) labels.firstChild.remove();
    labelled = labelsAt();
    const onPath = (l) => marked && marked.keys.has(l.a) && marked.keys.has(l.b);
    // where lines share a stretch the chosen path is on top, then the faster one
    const sorted = [...model.links].sort((x, y) => Number(!!onPath(x)) - Number(!!onPath(y)) || x.lines[0].width - y.lines[0].width);
    const byKey = new Map(model.nodes.map((n) => [n.key, n]));
    const beside = how.down ? stacked(pos, parent) : new Set();
    // the lines of several providers end side by side at their router
    const land = new Map();
    for (const l of model.links) if (l.labelAtA && pos[l.a] && pos[l.b]) land.set(l.b, [...(land.get(l.b) || []), l.a]);
    for (const list of land.values()) list.sort((x, y) => (how.down ? pos[x].x - pos[y].x : pos[x].y - pos[y].y));
    const landing = (l) => { const list = land.get(l.b); return (list.indexOf(l.a) - (list.length - 1) / 2) * Math.min(how.down && how.look !== 'icon' ? 34 : 13, 80 / list.length); };
    const lane = lanesNow(byKey, beside);
    for (const l of sorted) {
      if (!pos[l.a] || !pos[l.b]) continue;
      // from the box above to the one that hangs on it
      const [a, b] = parent.get(l.a) === l.b ? [l.b, l.a] : [l.a, l.b];
      const state = marked ? (onPath(l) ? ' on' : ' off') : l.dim ? ' off' : '';
      const g = svgEl('g', { class: `topo-link${state}` });
      const n = Math.min(l.lines.length, 5);
      for (let i = n - 1; i >= 0; i--) { // the first one in the middle and on top
        const x = l.lines[i];
        const w = wire(pos[a], ends(byKey.get(a), how.look), pos[b], ends(byKey.get(b), how.look), { ...how, side: parent.get(b) === a && beside.has(b), off: i ? (i % 2 ? -1 : 1) * Math.ceil(i / 2) * 8 : 0, land: l.labelAtA && a === l.a ? landing(l) : null, lane: lane.get(`${a} ${b}`) });
        g.append(svgEl('path', { d: w.d, class: `${i ? 'line' : 'line main'}${x.pulse ? ' pulse' : ''}`, stroke: x.color, 'stroke-width': x.width, 'stroke-dasharray': x.dash }),
          ...(x.flow ? [flowOf(w, x.flow, a)] : []),
          svgEl('path', { d: w.d, class: 'hit', 'data-link': `${l.a} ${l.b}`, 'data-line': i, 'data-end': l.labelAtA ? l.a : null }, onTip ? '' : svgEl('title', {}, x.tip)));
        if (!i && how.ports && l.label && labelled) { const t = far ? farLabel(l, w, labelled) : labelOf(l, w); if (state === ' off') t.classList.add('off'); labels.append(t); }
      }
      wires.append(g);
    }
  };
  // lanesNow: the ways of the lines from each box to those that hang on it
  const lanesNow = (byKey, beside) => {
    const by = new Map();
    for (const l of model.links) {
      if (l.labelAtA || !pos[l.a] || !pos[l.b]) continue;
      const [a, b] = parent.get(l.a) === l.b ? [l.b, l.a] : [l.a, l.b];
      if (parent.get(b) === a) by.set(a, [...(by.get(a) || []), b]);
    }
    const out = new Map();
    for (const [a, kids] of by) {
      const A = ends(byKey.get(a), how.look); const p = pos[a];
      const size = (k) => ends(byKey.get(k), how.look);
      const after = kids.filter((k) => (how.down ? pos[k].y - size(k).t - (p.y + A.b) : pos[k].x - size(k).s - (p.x + A.s)) >= 24);
      if (!after.length) continue;
      const columns = new Map(); // boxes one under another: the lower, the farther out its line
      for (const k of after.filter((x) => beside.has(x)).sort((x, y) => pos[x].y - pos[y].y)) { const x = Math.round(pos[k].x); columns.set(x, [...(columns.get(x) || []), k]); }
      const shift = (k) => { const c = columns.get(Math.round(pos[k].x)); return beside.has(k) && c ? c.indexOf(k) * Math.min(8, 24 / c.length) : 0; };
      const targets = after.map((k) => ({ key: k, side: beside.has(k), t: !how.down ? pos[k].y - p.y : beside.has(k) ? pos[k].x - size(k).s - 12 - shift(k) - p.x : pos[k].x - p.x }));
      const free = Math.min(...after.map((k) => (how.down ? pos[k].y - size(k).t - (p.y + A.b) : pos[k].x - size(k).s - (p.x + A.s))));
      for (const [k, v] of lanes(targets, how.down ? { half: A.s - 10, room: free - 40 } : { half: LOOKS[how.look].h / 2 - 12, room: Math.min(44, free - 40), base: 10 })) out.set(`${a} ${k}`, { ...v, shift: shift(k) });
    }
    return out;
  };
  // the traffic on a line: dots that run the way most of it goes. The clock
  // gives them their place, so drawing the map again does not make them jump.
  const flowOf = (w, f, a) => {
    const p = svgEl('path', { d: w.d, class: `flow${(f.from === a) === !!w.turned ? ' back' : ''}`, stroke: f.color, 'stroke-width': f.width });
    p.style.setProperty('--d', `${f.seconds}s`);
    p.style.animationDelay = `-${((performance.now() / 1000) % f.seconds).toFixed(2)}s`;
    return p;
  };
  const moveNode = (n) => {
    const { w, h } = sizeOf(n);
    n.g.setAttribute('transform', `translate(${pos[n.key].x} ${pos[n.key].y})`);
    n.list?.setAttribute('transform', `translate(${pos[n.key].x - w / 2} ${pos[n.key].y + h / 2 + 10})`);
  };
  const mark = (m) => {
    marked = m;
    for (const n of model.nodes) {
      n.g.classList.toggle('off', m ? !m.keys.has(n.key) : !!n.dim);
      n.g.classList.toggle('picked', m?.main === n.key); n.g.classList.toggle('chosen', chosen.has(n.key));
      n.list?.classList.toggle('off', !!m && !m.keys.has(n.key));
      for (const r of n.list?.querySelectorAll('[data-row]') || []) r.classList.toggle('picked', !!m?.row && r.dataset.row === m.row);
    }
    drawWires();
  };

  const icon = (kind, x, y, s, cls) => svgEl('path', { d: ICONS[kind] ?? ICONS[''], class: cls, transform: `translate(${x} ${y}) scale(${s / 24})` });
  const text = (cls, x, y, s, anchor) => svgEl('text', { class: cls, x, y, 'text-anchor': anchor }, s);
  // the front panel: the ports in one row or, from eleven on, in two as on the
  // device: 1, 3, 5 … above 2, 4, 6 …; the SFP cages after the others
  function faceOf(ports, x, y, w) {
    const two = ports.length > 10; const groups = [ports.filter((p) => !p.sfp), ports.filter((p) => p.sfp)];
    const cols = groups.map((l) => (two ? Math.ceil(l.length / 2) : l.length)); const gap = cols[0] && cols[1] ? 8 : 0;
    const step = Math.min(two ? 13 : 17, (w - 12 - gap) / (cols[0] + cols[1] * 1.3));
    const g = svgEl('g', { class: 'topo-face' }, svgEl('rect', { class: 'frame', x, y, width: w, height: 34, rx: 5 }));
    let at = x + 6;
    groups.forEach((list, i) => {
      const wide = step * (i ? 1.3 : 1);
      list.forEach((p, j) => g.append(svgEl('rect', { class: p.off ? 'port off' : 'port', x: at + (two ? Math.floor(j / 2) : j) * wide, y: two ? y + 5 + (j % 2) * 13 : y + 10, width: wide - Math.min(2.5, wide * 0.25), height: two ? 10.5 : 14, rx: 1.5, fill: p.color }, svgEl('title', {}, p.tip))));
      at += cols[i] * wide + gap;
    });
    return g;
  }
  // the drawing of a box in each look, from its middle
  function boxOf(n) {
    const g = svgEl('g', { class: `topo-node${n.pill || how.look !== 'icon' ? ' look-card' : ''}${n.dashed ? ' unmanaged' : ''}${n.faded ? ' outside' : ''}${n.block ? ' open' : ''}${n.state ? ` ${n.state}` : ''}`, 'data-key': n.key, tabindex: 0, role: 'button', 'aria-label': [n.title, ...(n.lines || []), n.foot].filter(Boolean).join(', ') });
    g.style.setProperty('--c', n.color);
    const dot = (x, y) => (n.dot ? [svgEl('circle', { cx: x, cy: y, r: 4.5, fill: n.dot })] : []);
    const dash = n.dashed ? '5 4' : null;
    const foot = (x, y, w, h, ...inside) => svgEl('g', { class: 'topo-badge' }, svgEl('rect', { x, y, width: w, height: h, rx: 6 }), ...inside, svgEl('title', {}, n.footTip || n.foot || ''));
    if (n.pill) {
      const { w, h } = PILL;
      g.append(svgEl('rect', { class: 'box', x: -w / 2, y: -h / 2, width: w, height: h, rx: h / 2, 'stroke-dasharray': dash }), icon(n.icon, -w / 2 + 14, -12, 24, 'icon'),
        text('topo-title', -w / 2 + 46, -2, cut(n.title, 14)), text('topo-sub', -w / 2 + 46, 13, cut(n.lines[0] || '', 18)));
    } else if (how.look === 'icon') {
      const top = -LOOKS.icon.h / 2;
      g.append(svgEl('rect', { class: 'box', x: -TILE / 2, y: top, width: TILE, height: TILE_H, rx: 12, 'stroke-dasharray': dash }), svgEl('rect', { class: 'tile', x: -TILE / 2, y: top, width: TILE, height: TILE_H, rx: 12 }),
        icon(n.icon, -14, top + 8, 28, 'icon'), ...dot(TILE / 2 - 3, top + 4), text('topo-title small', 0, top + 59, cut(n.title, 16), 'middle'),
        n.foot ? foot(-54, top + 63, 108, 16, text('topo-sub', 0, top + 74, cut(n.foot, 20), 'middle')) : text('topo-sub', 0, top + 74, cut(n.lines[n.lines.length - 1] || '', 20), 'middle'));
    } else {
      const { w, h } = LOOKS[how.look]; const x = -w / 2; const y = -h / 2;
      g.append(svgEl('rect', { class: 'box', x, y, width: w, height: h, rx: 12, 'stroke-dasharray': dash }), svgEl('rect', { class: 'tile', x: x + 9, y: y + 9, width: 38, height: 38, rx: 10 }),
        icon(n.icon, x + 15, y + 15, 26, 'icon'), ...dot(w / 2 - 13, y + 15), text('topo-title', x + 56, y + 21, cut(n.title, how.look === 'face' ? 19 : 16)), ...(n.lines || []).slice(0, 2).map((s, i) => text('topo-sub', x + 56, y + 36 + i * 15, cut(s, how.look === 'face' ? 28 : 24))));
      const face = how.look === 'face' && n.ports?.length;
      if (face) {
        g.append(faceOf(n.ports, x + 10, y + 66, w - 20 - (n.count ? 38 : 0)));
        if (n.count) g.append(foot(w / 2 - 44, y + 62, 36, 42, icon(n.countIcon || 'pc', w / 2 - 33, y + 65, 15, 'icon count'), text('topo-count', w / 2 - 26, y + 97, String(n.count), 'middle')));
      }
      const counts = []; let at = x + 13;
      for (const c of face ? [] : n.counts || []) {
        const room = 22 + String(c.n).length * 7;
        if (at + room > w / 2 - 8) { counts.push(text('topo-count', at, y + 77, '…')); break; }
        counts.push(svgEl('g', {}, icon(c.icon, at, y + 65, 15, 'icon count'), text('topo-count', at + 18, y + 77, String(c.n)), svgEl('title', {}, c.tip)));
        at += room;
      }
      if (counts.length) g.append(foot(x + 7, y + 62, w - 14, 21, ...counts));
      else if (n.foot && !face) g.append(foot(x + 7, y + 62, w - 14, 21, text('topo-count', x + 13, y + 77, cut(n.foot, 32))));
    }
    if (!onTip) g.append(svgEl('title', {}, n.tip || n.title));
    // what can be done with it: seen under the mouse, +N of a folded one always
    const { t, b, s, cy } = ends({ ...n, block: null }, how.look);
    for (const a of n.acts || []) {
      const wide = a.text ? 12 + a.text.length * 7 : 18;
      const [ax, ay] = a.act === 'hide' ? [s + (how.look === 'icon' ? 15 : -2), 3 - t] : how.down ? [0, b] : [s, cy];
      g.append(svgEl('g', { class: `topo-act${a.text ? ' stay' : ''}`, 'data-act': a.act, transform: `translate(${ax} ${ay})` }, svgEl('rect', { x: -wide / 2, y: -9, width: wide, height: 18, rx: 9 }),
        a.text ? text('', 0, 4, a.text, 'middle') : svgEl('path', { d: a.act === 'hide' ? 'M-3.5-3.5 3.5 3.5M3.5-3.5-3.5 3.5' : 'M-4 0H4' }), svgEl('title', {}, a.tip)));
    }
    return g;
  }

  // parents: who hangs on whom; opts: how to draw (see the top of the file)
  function draw(next, places, parents, opts) {
    model = next; pos = places; parent = parents; how = opts; last = [next, places, parents, opts];
    for (const k of chosen) if (!pos[k] || !next.nodes.some((n) => n.key === k)) chosen.delete(k); // hidden or gone meanwhile
    const old = ground.firstElementChild;
    if (old?.getAttribute('href') !== (how.plan?.url ?? undefined)) { old?.remove(); if (how.plan) ground.append(svgEl('image', { href: how.plan.url, width: how.plan.w, height: how.plan.h })); }
    ground.classList.toggle('dark', !!how.plan?.dark);
    const focused = /** @type {SVGElement} */ (document.activeElement)?.dataset?.key;
    for (const g of [lists, boxes]) while (g.firstChild) g.firstChild.remove();
    for (const n of model.nodes) {
      n.g = boxOf(n);
      if (n.warn) { const { w, h } = sizeOf(n); n.g.append(svgEl('g', { class: 'topo-warn', transform: `translate(${how.look === 'icon' ? -TILE / 2 : -w / 2 + 4} ${-h / 2 + 2})` }, svgEl('circle', { r: 8 }), svgEl('text', { y: 4, 'text-anchor': 'middle' }, '!'), svgEl('title', {}, n.warn))); }
      boxes.append(n.g);
      if (n.block) {
        n.list = svgEl('g', { class: 'topo-list' }, svgEl('rect', { width: n.block.w, height: n.block.h, rx: 7 }), ...n.block.rows.map((r) => svgEl('g', { class: r.cls, 'data-row': r.id, 'data-owner': n.key }, ...(r.icon === undefined ? [] : [icon(r.icon, r.x, r.y - 11, 13, 'icon count')]), svgEl('text', { x: r.x + (r.icon === undefined ? 0 : 18), y: r.y }, r.text), svgEl('title', {}, r.tip || r.text))));
        lists.append(n.list);
      }
      moveNode(n);
    }
    mark(marked);
    if (!touched && !arranging) fit(); // while boxes are put in place the view stands still
    detail(true);
    if (focused) /** @type {SVGElement} */ (boxes.querySelector(`[data-key="${CSS.escape(focused)}"]`))?.focus();
  }

  // One finger or the mouse: a box is moved (when it may be), the map else;
  // two fingers and the wheel zoom.
  const at = (e) => { const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(svg.getScreenCTM().inverse()); return { x: p.x, y: p.y }; };
  const fingers = new Map();
  let drag = null; let pinch = 0;
  svg.addEventListener('pointerdown', (e) => {
    if (e.button) return;
    fingers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    const target = /** @type {Element} */ (e.target);
    if (fingers.size === 2) { drag = null; const [a, b] = fingers.values(); pinch = Math.hypot(a.x - b.x, a.y - b.y); return; }
    const box = /** @type {SVGElement} */ (target.closest('.topo-node'));
    const row = /** @type {SVGElement} */ (target.closest('[data-row]'));
    drag = { key: box?.dataset.key, badge: !!target.closest('.topo-badge'), act: /** @type {SVGElement} */ (target.closest('[data-act]'))?.dataset.act, row: row?.dataset.row, owner: row?.dataset.owner, from: at(e), start: box ? { ...pos[box.dataset.key] } : null, sx: e.clientX, sy: e.clientY, moved: false };
    if (arranging && box && !drag.act && !drag.badge) {
      if (e.shiftKey || e.ctrlKey || !chosen.has(box.dataset.key)) { if (!e.shiftKey && !e.ctrlKey) chosen.clear(); if (!chosen.delete(box.dataset.key)) chosen.add(box.dataset.key); mark(marked); }
      drag.group = [...new Set([...chosen, box.dataset.key])].filter((k) => pos[k]).map((k) => [k, { ...pos[k] }]);
    }
    const note = /** @type {SVGElement} */ (target.closest('.topo-note'));
    if (arranging && note && !box) { const i = Number(note.dataset.note); drag.note = { i, corner: !!target.closest('.corner'), ...how.notes[i] }; }
    else if (arranging && !box && !row && e.pointerType !== 'touch') { drag.band = true; drag.had = e.shiftKey ? [...chosen] : []; }
    if (!box && !row) { const hit = /** @type {SVGElement} */ (target.closest('.hit')); if (hit) drag.line = hit.dataset.end || `l:${hit.dataset.link}`; }
    tell(null);
    svg.setPointerCapture(e.pointerId);
  });
  svg.addEventListener('pointermove', (e) => {
    if (!fingers.has(e.pointerId)) return;
    fingers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (fingers.size === 2) {
      const [a, b] = fingers.values(); const d = Math.hypot(a.x - b.x, a.y - b.y);
      if (pinch && d) zoom(pinch / d, at({ clientX: (a.x + b.x) / 2, clientY: (a.y + b.y) / 2 }));
      pinch = d;
      return;
    }
    if (!drag || (!drag.moved && Math.abs(e.clientX - drag.sx) + Math.abs(e.clientY - drag.sy) < 5)) return;
    drag.moved = true;
    const p = at(e); const dx = p.x - drag.from.x; const dy = p.y - drag.from.y;
    if (drag.band) {
      const [x, y] = [Math.min(p.x, drag.from.x), Math.min(p.y, drag.from.y)];
      for (const [k, v] of Object.entries({ x, y, width: Math.abs(dx), height: Math.abs(dy), visibility: 'visible' })) band.setAttribute(k, v);
      chosen = new Set([...drag.had, ...model.nodes.filter((n) => pos[n.key].x > x && pos[n.key].x < x + Math.abs(dx) && pos[n.key].y > y && pos[n.key].y < y + Math.abs(dy)).map((n) => n.key)]);
      for (const n of model.nodes) n.g.classList.toggle('chosen', chosen.has(n.key));
    } else if (drag.note) {
      const n = how.notes[drag.note.i]; const to = (q) => (arranging.grid ? snap(q) : { x: Math.round(q.x), y: Math.round(q.y) });
      if (drag.note.corner) { const q = to({ x: drag.note.w + dx, y: drag.note.h + dy }); n.w = Math.max(40, q.x); n.h = Math.max(40, q.y); } else Object.assign(n, to({ x: drag.note.x + dx, y: drag.note.y + dy }));
      drawNotes();
    } else if (drag.key && drag.group && onMove) {
      const lead = { x: drag.start.x + dx, y: drag.start.y + dy }; const to = arranging.grid ? snap(lead) : { x: Math.round(lead.x), y: Math.round(lead.y) };
      for (const [k, q] of drag.group) { pos[k] = { x: q.x + to.x - drag.start.x, y: q.y + to.y - drag.start.y }; moveNode(model.nodes.find((n) => n.key === k)); }
      drawWires(); drawFrames();
    } else if (drag.key && onMove) {
      pos[drag.key] = { x: Math.round(drag.start.x + p.x - drag.from.x), y: Math.round(drag.start.y + p.y - drag.from.y) };
      moveNode(model.nodes.find((n) => n.key === drag.key));
      drawWires(); drawFrames();
    } else {
      view.x -= p.x - drag.from.x; view.y -= p.y - drag.from.y;
      touched = true;
      show();
    }
  });
  const up = (e) => {
    fingers.delete(e.pointerId);
    const d = drag; drag = null;
    if (!d || e.type === 'pointercancel') return;
    band.setAttribute('visibility', 'hidden');
    if (d.note) { onNote?.(d.note.i, d.moved ? { ...how.notes[d.note.i] } : null); return; }
    if (d.moved) { if (d.key && onMove) onMove(Object.fromEntries((d.group || [[d.key]]).map(([k]) => [k, pos[k]]))); return; }
    if (arranging && !d.act && !d.badge) { if (!d.key && !d.line) { chosen.clear(); mark(marked); } if (d.group) return; }
    if (d.act && onAct) onAct(d.key, d.act); else if (d.badge) onOpen(d.key); else onPick(d.key || d.owner || d.line || null, d.row || null);
  };
  // the card beside the mouse: after a moment of rest on a box or a line
  let rest = 0; let told = null;
  const tell = (target, e) => {
    const same = target && told && target.key === told.key && target.link === told.link && target.line === told.line;
    if (same) return;
    clearTimeout(rest); if (told) onTip?.(null); told = target;
    if (target && onTip) rest = window.setTimeout(() => { const r = holder.getBoundingClientRect(); onTip(target, { x: e.clientX - r.left, y: e.clientY - r.top }); }, 350);
  };
  svg.addEventListener('pointermove', (e) => {
    if (e.pointerType !== 'mouse' || e.buttons || !onTip) return;
    const target = /** @type {Element} */ (e.target); const hit = /** @type {SVGElement} */ (target.closest('.hit')); const box = /** @type {SVGElement} */ (target.closest('.topo-node'));
    tell(target.closest('.topo-badge, .topo-act, .topo-warn, .port') ? null : box ? { key: box.dataset.key } : hit ? { link: hit.dataset.link, line: Number(hit.dataset.line), end: hit.dataset.end } : null, e);
  });
  svg.addEventListener('pointerleave', () => tell(null));
  svg.addEventListener('contextmenu', (e) => {
    if (!onMenu) return;
    const target = /** @type {Element} */ (e.target); const box = /** @type {SVGElement} */ (target.closest('.topo-node')); const hit = /** @type {SVGElement} */ (target.closest('.hit'));
    e.preventDefault(); tell(null); fingers.clear(); drag = null;
    const r = holder.getBoundingClientRect(); const own = box?.getBoundingClientRect();
    // from the keyboard: at the box itself
    const [x, y] = e.clientX || e.clientY ? [e.clientX, e.clientY] : own ? [own.left + own.width / 2, own.bottom] : [r.left + 60, r.top + 60];
    onMenu(box ? box.dataset.key : hit ? hit.dataset.end || `l:${hit.dataset.link}` : null, { x: x - r.left, y: y - r.top });
  });
  // picture: the whole map as an SVG of its own, near, with no style sheet
  // clean: applied to the whole texts, before they are cut to fit
  const picture = (clean = null) => {
    const was = [view, far, marked, chosen]; const shown = last; const stay = touched;
    if (clean) { touched = true; draw(cleaned(shown[0], clean), shown[1], shown[2], cleaned(shown[3], clean)); }
    const box = bounds();
    const w = Math.ceil(box.w); const h = Math.ceil(box.h);
    chosen = new Set(); mark(null);
    far = 0; svg.classList.remove('far'); svg.classList.add('still'); for (const x of svg.querySelectorAll('.topo-far')) x.remove(); drawFrames(); drawWires();
    const copy = /** @type {SVGElement} */ (svg.cloneNode(true)); const [from, to] = [svg, copy].map((n) => [n, ...n.querySelectorAll('*')]);
    from.forEach((n, i) => {
      const c = /** @type {SVGElement} */ (to[i]); const s = getComputedStyle(n);
      if (i && (s.display === 'none' || s.visibility === 'hidden' || n.matches('title, .hit, .topo-act:not(.stay), .corner, .topo-band'))) { c.setAttribute('data-out', ''); return; }
      for (const a of ['fill', 'fill-opacity', 'stroke', 'stroke-opacity', 'stroke-width', 'stroke-dasharray', 'stroke-linejoin', 'stroke-linecap', 'opacity', 'paint-order', ...(n.nodeName === 'text' ? ['font-size', 'font-weight', 'font-style'] : [])]) c.setAttribute(a, s.getPropertyValue(a));
    });
    for (const n of copy.querySelectorAll('[data-out], .flow')) n.remove();
    for (const n of [copy, ...copy.querySelectorAll('*')]) for (const a of [...n.attributes]) if (/^(data-|aria-|class$|style$|tabindex$|role$)/.test(a.name)) n.removeAttribute(a.name);
    if (clean) for (const n of copy.querySelectorAll('text')) n.textContent = clean(n.textContent);
    for (const [k, v] of Object.entries({ xmlns: NS, viewBox: `${box.x} ${box.y} ${box.w} ${box.h}`, width: w, height: h, 'font-family': 'Segoe UI, system-ui, sans-serif' })) copy.setAttribute(k, String(v));
    copy.prepend(svgEl('rect', { x: box.x, y: box.y, width: box.w, height: box.h, fill: getComputedStyle(holder).backgroundColor }));
    svg.classList.remove('still'); [view, , marked, chosen] = was; labelled = -1; if (clean) draw(...shown);
    touched = stay; mark(marked); detail(true);
    return { svg: new XMLSerializer().serializeToString(copy), w, h };
  };
  const arrange2 = (v) => { arranging = v; if (!v) chosen.clear(); svg.classList.toggle('arranging', !!v); mark(marked); drawNotes(); };
  svg.addEventListener('pointerup', up);
  svg.addEventListener('pointercancel', up);
  svg.addEventListener('wheel', (e) => { e.preventDefault(); zoom(e.deltaY > 0 ? 1.15 : 1 / 1.15, at(e)); }, { passive: false });
  svg.addEventListener('dblclick', (e) => { const k = /** @type {SVGElement} */ (/** @type {Element} */ (e.target).closest('.topo-node'))?.dataset.key; if (k) onOpen(k); });
  svg.addEventListener('keydown', (e) => {
    const k = /** @type {SVGElement} */ (document.activeElement)?.dataset?.key;
    if (e.key === '+' || e.key === '=') zoom(1 / 1.25);
    else if (e.key === '-') zoom(1.25);
    else if (e.key === '0') fit();
    else if (k && e.key === 'Enter') onPick(k, null);
    else if (k && e.key === ' ') onOpen(k);
    else return;
    e.preventDefault();
  });
  return { svg, draw, mark, fit, zoom, center, picture, arrange: arrange2, chosen: () => [...chosen], places: () => pos,
    middle: () => ({ x: Math.round(view.x + view.w / 2), y: Math.round(view.y + view.h / 2) }), look: (x, y) => { view.x = x - view.w / 2; view.y = y - view.h / 2; touched = true; show(); }, aspect: () => (svg.clientWidth || 1000) / (svg.clientHeight || 600), busy: () => fingers.size > 0 };
}
