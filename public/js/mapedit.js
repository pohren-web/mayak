// Arranging the network map by hand (queue 207): a grid, boxes put in line,
// steps back and forth, and the map as a file. Pure rules, no page.

export const GRID = 20;
export const snap = (p, grid = GRID) => ({ x: Math.round(p.x / grid) * grid, y: Math.round(p.y / grid) * grid });

// align: new places of the chosen boxes. column, row: in one line, that of the
// first box (the leftmost, the highest); across, down: with equal gaps.
export function align(pos, keys, how) {
  const list = keys.filter((k) => pos[k]).map((k) => ({ k, x: pos[k].x, y: pos[k].y }));
  if (list.length < 2) return {};
  const axis = how === 'column' || how === 'across' ? 'x' : 'y';
  list.sort((a, b) => a[axis] - b[axis] || a.k.localeCompare(b.k));
  const first = list[0][axis]; const step = (list[list.length - 1][axis] - first) / (list.length - 1);
  return Object.fromEntries(list.map((b, i) => [b.k, { x: b.x, y: b.y, [axis]: Math.round(how === 'column' || how === 'row' ? first : first + i * step) }]));
}

// freePlace: the corner nearest to at where a caption of the size covers no box
export function freePlace(places, box, at, size, step = GRID) {
  const free = (x, y) => !places.some((p) => p.x - box.w / 2 < x + size.w && x < p.x + box.w / 2 && p.y - box.h / 2 < y + size.h && y < p.y + box.h / 2);
  const from = snap(at, step);
  for (let r = 0; r < 200; r++) {
    for (let i = -r; i <= r; i++) for (const [dx, dy] of [[i, -r], [i, r], [-r, i], [r, i]]) if (free(from.x + dx * step, from.y + dy * step)) return { x: from.x + dx * step, y: from.y + dy * step };
  }
  return from;
}

// steps: what was before each change; at most 100 are kept
export function steps() {
  let back = []; let forth = [];
  return {
    push(state) { back.push(JSON.stringify(state)); if (back.length > 100) back.shift(); forth = []; },
    undo(now) { if (!back.length) return null; forth.push(JSON.stringify(now)); return JSON.parse(back.pop()); },
    redo(now) { if (!forth.length) return null; back.push(JSON.stringify(now)); return JSON.parse(forth.pop()); },
    clear() { back = []; forth = []; },
    get can() { return [back.length > 0, forth.length > 0]; },
  };
}

// mergeNotes: my captions and those somebody saved meanwhile: theirs, without
// what I removed or changed, and with what is new or changed of mine
const noteId = (n) => JSON.stringify([n.kind, n.text, n.x, n.y, n.w || 0, n.h || 0]);
export function mergeNotes(base, mine, theirs) {
  const [was, now] = [base, mine].map((l) => new Set(l.map(noteId))); const there = new Set(theirs.map(noteId));
  return [...theirs.filter((n) => !was.has(noteId(n)) || now.has(noteId(n))), ...mine.filter((n) => !was.has(noteId(n)) && !there.has(noteId(n)))];
}

// withoutAddresses: a text without IP and MAC addresses, whole or cut short (…)
export const withoutAddresses = (s) => String(s)
  .replace(/(?<![0-9a-z])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-z])/gi, '')
  .replace(/(?<![0-9a-z])(?:[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}|[0-9a-f]{12})(?![0-9a-z])/gi, '')
  .replace(/(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d)(?:\/\d{1,2}(?!\d))?(?::\d{1,5})?/g, '')
  .replace(/(?<![\d.])\d{1,3}(?:\.\d{1,3}){1,3}\.?…\d*/g, '…')
  .replace(/(?<![0-9a-z:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|[0-9a-f:]*::[0-9a-f:]*)(?:%[\w-]+)?(?:\/\d{1,3})?(?![0-9a-z:])/gi, '')
  .replace(/(?<![0-9a-z:])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}…/gi, '…')
  .replace(/^[\s·,]+|[\s·,]+$/g, '').replace(/\s*·\s*(?:·\s*)+/g, ' · ');

const xml = (s) => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])).replace(/\n/g, '&#10;');

// drawio: the map as a file of draw.io (diagrams.net): boxes: [{ key, title,
// lines, x, y, w, h, color, dashed }] with x and y of the middle; lines: [{ a,
// b, text, color, dashed }]; frames: [{ title, x, y, w, h }];
// notes: what people wrote: [{ kind, text, x, y, w, h }]
export function drawio({ name, boxes, lines, frames = [], notes = [] }) {
  const id = new Map(boxes.map((b, i) => [b.key, `b${i}`]));
  const r = Math.round;
  const box = (key, value, style, g) => `<mxCell id="${key}" value="${xml(value)}" style="${xml(style)}" vertex="1" parent="1"><mxGeometry x="${r(g.x)}" y="${r(g.y)}" width="${r(g.w)}" height="${r(g.h)}" as="geometry"/></mxCell>`;
  const cells = [
    ...frames.map((f, i) => box(`f${i}`, f.title, 'rounded=1;arcSize=4;fillColor=none;strokeColor=#8894a6;verticalAlign=top;align=left;spacingLeft=8;fontStyle=1;', f)),
    ...notes.map((n, i) => (n.kind === 'frame' ? box(`n${i}`, n.text, 'rounded=1;arcSize=4;dashed=1;fillColor=none;strokeColor=#5b6675;verticalAlign=top;align=left;spacingLeft=8;fontStyle=1;', n)
      : box(`n${i}`, n.text, 'text;align=left;verticalAlign=top;fontStyle=1;fontSize=15;', { ...n, w: Math.max(60, n.text.length * 9), h: 24 }))),
    ...lines.filter((l) => id.has(l.a) && id.has(l.b)).map((l, i) => `<mxCell id="l${i}" value="${xml(l.text || '')}" style="${xml(`edgeStyle=orthogonalEdgeStyle;rounded=1;endArrow=none;strokeColor=${l.color || '#6b7a8f'};strokeWidth=2;fontSize=10;${l.dashed ? 'dashed=1;' : ''}`)}" edge="1" parent="1" source="${id.get(l.a)}" target="${id.get(l.b)}"><mxGeometry relative="1" as="geometry"/></mxCell>`),
    ...boxes.map((b) => box(id.get(b.key), [b.title, ...(b.lines || [])].filter(Boolean).join('\n'), `rounded=1;whiteSpace=wrap;fillColor=#ffffff;fontColor=#1c2530;strokeColor=${b.color || '#4f9cf9'};strokeWidth=2;${b.dashed ? 'dashed=1;' : ''}`, { x: b.x - b.w / 2, y: b.y - b.h / 2, w: b.w, h: b.h })),
  ];
  return `<?xml version="1.0" encoding="UTF-8"?>\n<mxfile host="Mayak"><diagram id="map" name="${xml(name)}"><mxGraphModel grid="1" gridSize="10" page="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>${cells.join('')}</root></mxGraphModel></diagram></mxfile>\n`;
}
