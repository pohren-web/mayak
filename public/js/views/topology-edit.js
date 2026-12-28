// What is done with the network map itself (queue 207, 208): the boxes put in
// place by hand, captions and frames, the menu of the right button, the small
// map of the whole, the map saved as a file. No router is asked or changed.
import { t, tf } from '../i18n.js';
import { askText } from '../dialog.js';
import { el, clear } from '../util.js';
import { LOOKS, PILL, framesOf, svgEl } from '../mapdraw.js';
import { GRID, align, drawio, freePlace, steps, withoutAddresses } from '../mapedit.js';

// createEdit: the row of buttons of "Arrange". host: { map(), state() → what is
// not saved yet, restore(state), look(), move({ key: place }), notes(), write(notes), turned() };
// places and notes are in the measure of the look that is drawn.
export function createEdit(host) {
  const past = steps(); let grid = true;
  const btn = (text, fn, title) => el('button', { class: 'btn ghost', type: 'button', title, 'aria-label': title || text, onclick: fn }, text);
  const back = btn('↶', () => go('undo'), t('Undo (Ctrl+Z)')); const forth = btn('↷', () => go('redo'), t('Redo (Ctrl+Y)'));
  const box = el('input', { type: 'checkbox', checked: '', onchange: () => { grid = box.checked; host.map()?.arrange({ grid }); } });
  const line = (how) => () => { const p = align(host.map().places(), host.map().chosen(), how); if (Object.keys(p).length) { remember(); host.move(p); } };
  const add = (kind) => async () => {
    const got = await askText('', [{ label: kind === 'text' ? t('Caption') : t('Name of the frame'), optional: kind === 'frame' }], { yes: t('Add') });
    if (!got) return;
    const { x, y } = host.map().middle(); remember();
    host.write([...host.notes(), kind === 'text' ? { kind, text: got[0], ...freePlace(Object.values(host.map().places()), { w: LOOKS[host.look()].w + 24, h: LOOKS[host.look()].h + 64 }, { x, y }, { w: got[0].length * 9, h: 20 }), w: 0, h: 0 } : { kind, text: got[0], x: x - 160, y: y - 100, w: 320, h: 200 }]);
  };
  const bar = el('div', { class: 'topo-arrange no-print', hidden: true, role: 'toolbar', 'aria-label': t('Arrange the map') }, back, forth, el('label', {}, box, t('By the grid')),
    btn(t('In a column'), line('column')), btn(t('In a row'), line('row')), btn(t('Equal gaps →'), line('across')), btn(t('Equal gaps ↓'), line('down')),
    btn(t('+ Caption'), add('text')), btn(t('+ Frame'), add('frame')), el('button', { class: 'btn', type: 'button', onclick: () => set(false) }, t('Done')),
    el('span', { class: 'muted' }, t('Pull a frame round the boxes to choose several, or hold Shift. A click on a caption changes it.')));
  function remember() { past.push(host.state()); show(); }
  function show() { const [a, b] = past.can; back.toggleAttribute('disabled', !a); forth.toggleAttribute('disabled', !b); }
  function go(way) { const s = past[way](host.state()); if (s) host.restore(s); show(); }
  function set(on) { bar.hidden = !on; host.map()?.arrange(on ? { grid } : null); if (on) show(); host.turned(); }
  const key = (e) => {
    if (bar.hidden || !bar.isConnected || /^(INPUT|SELECT|TEXTAREA)$/.test(/** @type {Element} */ (e.target).tagName) || document.querySelector('dialog[open]')) return;
    const k = e.key.toLowerCase(); const ctrl = e.ctrlKey || e.metaKey; const by = { arrowleft: [-1, 0], arrowright: [1, 0], arrowup: [0, -1], arrowdown: [0, 1] }[k];
    if (ctrl && k === 'z' && !e.shiftKey) go('undo');
    else if (ctrl && (k === 'y' || k === 'z')) go('redo');
    else if (k === 'escape') set(false);
    else if (by && host.map()?.chosen().length) { const pos = host.map().places(); const d = grid ? GRID : 4; remember(); host.move(Object.fromEntries(host.map().chosen().map((c) => [c, { x: pos[c].x + by[0] * d, y: pos[c].y + by[1] * d }]))); } else return;
    e.preventDefault();
  };
  return { bar, set, remember, key, get on() { return !bar.hidden; }, again: () => { if (!bar.hidden) host.map()?.arrange({ grid }); }, forget: () => { past.clear(); show(); },
    // a caption or a frame was moved (changed: as it is now) or clicked (null)
    async note(i, changed) {
      const list = host.notes();
      if (changed) { remember(); host.write(list.map((n, j) => (j === i ? changed : n))); return; }
      const got = await askText(t('An empty text removes it.'), [{ label: list[i].kind === 'text' ? t('Caption') : t('Name of the frame'), value: list[i].text, optional: true }], { yes: t('Save') });
      if (!got) return;
      remember(); host.write(got[0] ? list.map((n, j) => (j === i ? { ...n, text: got[0] } : n)) : list.filter((_, j) => j !== i));
    } };
}

// openMenu: the menu of the right button: items: [text, function or address]
export function openMenu(holder, items, at) {
  holder.querySelector('.topo-menu')?.remove();
  const before = /** @type {HTMLElement} */ (document.activeElement);
  const close = (back = false) => { menu.remove(); document.removeEventListener('pointerdown', away, true); if (back) before?.focus?.(); };
  const away = (e) => { if (!menu.contains(e.target)) close(); };
  const menu = el('div', { class: 'topo-menu', role: 'menu', onkeydown: (e) => {
    const all = /** @type {HTMLElement[]} */ ([...menu.children]); const i = all.indexOf(/** @type {HTMLElement} */ (document.activeElement));
    if (e.key === 'Escape') close(true); else if (e.key === 'ArrowDown') all[(i + 1) % all.length].focus(); else if (e.key === 'ArrowUp') all[(i - 1 + all.length) % all.length].focus(); else return;
    e.preventDefault(); e.stopPropagation();
  } }, ...items.filter(Boolean).map(([text, what]) => (typeof what === 'string'
    ? el('a', { href: what, role: 'menuitem', onclick: () => close(), ...(what.startsWith('#') ? {} : { target: '_blank', rel: 'noopener noreferrer' }) }, text)
    : el('button', { type: 'button', role: 'menuitem', onclick: () => { close(); what(); } }, text))));
  holder.append(menu);
  menu.style.left = `${Math.max(4, Math.min(at.x, holder.clientWidth - menu.offsetWidth - 4))}px`;
  menu.style.top = `${Math.max(4, Math.min(at.y, holder.clientHeight - menu.offsetHeight - 4))}px`;
  document.addEventListener('pointerdown', away, true);
  /** @type {HTMLElement} */ (menu.firstElementChild)?.focus();
}

// createMini: the whole map in the corner, while only a part of it is seen
export function createMini(holder, host) {
  const svg = svgEl('svg', { class: 'topo-mini no-print', 'aria-hidden': 'true' }); svg.toggleAttribute('hidden', true);
  holder.append(svg);
  const go = (e) => { if (!e.buttons) return; const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(/** @type {SVGSVGElement} */ (svg).getScreenCTM().inverse()); host.map()?.look(p.x, p.y); };
  svg.addEventListener('pointerdown', (e) => { e.stopPropagation(); svg.setPointerCapture(e.pointerId); go(e); });
  svg.addEventListener('pointermove', go);
  // it stands in the corner where it covers the fewest boxes, and moves there
  // only when the map has come to rest
  let rest = null;
  const corner = (view) => {
    const r = holder.getBoundingClientRect(); const s = Math.max(view.w / r.width, view.h / r.height); const w = 160 * s; const h = 95 * s;
    const mid = [view.x + view.w / 2, view.y + view.h / 2]; const [x1, x2, y1, y2] = [mid[0] - (r.width * s) / 2, mid[0] + (r.width * s) / 2, mid[1] - (r.height * s) / 2, mid[1] + (r.height * s) / 2];
    const covers = (x, y) => host.nodes().filter((n) => { const p = host.places()[n.key]; const b = n.pill ? PILL : LOOKS[host.look()]; return p && p.x + b.w / 2 > x && p.x - b.w / 2 < x + w && p.y + b.h / 2 > y && p.y - b.h / 2 < y + h; }).length;
    const n = { 'left-bottom': covers(x1, y2 - h), 'right-bottom': covers(x2 - w, y2 - h), 'right-top': covers(x2 - w, y1) };
    const now = svg.dataset.at || 'left-bottom'; const best = Object.keys(n).reduce((a, b) => (n[b] < n[a] ? b : a), now);
    if (best !== now) svg.dataset.at = best;
  };
  return (view, all) => {
    const part = Number.isFinite(all.w) && host.nodes().length > 0 && (view.w < all.w * 0.75 || view.h < all.h * 0.75);
    svg.toggleAttribute('hidden', !part);
    clearTimeout(rest);
    if (!part) return;
    rest = setTimeout(corner, 250, { ...view });
    svg.setAttribute('viewBox', `${all.x} ${all.y} ${all.w} ${all.h}`);
    clear(svg).append(...host.nodes().filter((n) => host.places()[n.key]).map((n) => { const p = host.places()[n.key]; const s = n.pill ? PILL : LOOKS[host.look()]; return svgEl('rect', { class: `b${n.state === 'cause' ? ' bad' : ''}`, x: p.x - s.w / 2, y: p.y - s.h / 2, width: s.w, height: s.h, rx: 12 }); }),
      svgEl('rect', { class: 'v', x: view.x, y: view.y, width: view.w, height: view.h, 'stroke-width': 1.5 }));
  };
}

// saveAs: the map as a file: svg, png or drawio. shown: { map, name, title,
// nodes, links, frames, notes, parent, look }; addresses: they are left in it.
export async function saveAs(kind, shown, addresses) {
  const clean = addresses ? (s) => String(s) : withoutAddresses;
  const give = (blob) => {
    const a = el('a', { href: URL.createObjectURL(blob), download: `${shown.name}.${kind}` });
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  };
  if (kind === 'drawio') {
    const style = getComputedStyle(document.documentElement); const color = (v) => /var\((--[\w-]+)\)/.exec(v || '') ? style.getPropertyValue(/var\((--[\w-]+)\)/.exec(v)[1]).trim() : v;
    const pos = shown.map.places(); const size = (n) => (n.pill ? PILL : LOOKS[shown.look]);
    const boxes = shown.nodes.filter((n) => pos[n.key]).map((n) => ({ key: n.key, title: clean(n.title), lines: n.lines.map(clean), color: color(n.color), dashed: n.dashed, x: pos[n.key].x, y: pos[n.key].y, ...size(n) }));
    const rects = new Map(boxes.map((b) => [b.key, { x: b.x - b.w / 2, y: b.y - b.h / 2, w: b.w, h: b.h }]));
    give(new Blob([drawio({ name: shown.title, boxes, lines: shown.links.map((l) => ({ a: l.a, b: l.b, text: [l.label?.pill, l.label?.text].filter(Boolean).map(clean).join(' '), color: color(l.lines[0].color), dashed: !!l.lines[0].dash })), frames: framesOf(shown.frames, rects, shown.parent), notes: shown.notes.map((n) => ({ ...n, text: clean(n.text) })) })], { type: 'application/xml' }));
    return;
  }
  const p = shown.map.picture(addresses ? null : clean);
  if (kind === 'svg') { give(new Blob([p.svg], { type: 'image/svg+xml' })); return; }
  const img = new Image(); img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(p.svg.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, ''))}`;
  await img.decode();
  const by = Math.min(2, 8000 / p.w, 8000 / p.h); const c = document.createElement('canvas'); c.width = Math.round(p.w * by); c.height = Math.round(p.h * by);
  c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
  const blob = await new Promise((r) => { c.toBlob(r, 'image/png'); });
  if (!blob) throw new Error(tf('The picture is too large: {w} × {h}', { w: c.width, h: c.height }));
  give(blob);
}
