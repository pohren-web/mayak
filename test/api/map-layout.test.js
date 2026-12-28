// The layout of the network map (public/js/mapdraw.js, SPEC M12): the tree it
// is drawn as, and that no two boxes or opened lists lie over each other.
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { LOOKS, PILL, beside, cutMiddle, farText, midText, framesOf, fromLook, layoutTree, pathUp, rowWidth, shortNames, stacked, toLook, treeOf, visible, wire } = await import(new URL('../../public/js/mapdraw.js', import.meta.url));
const BOX = LOOKS.card;

const overlaps = (pos, blocks = new Map(), look = 'card') => {
  const rects = Object.entries(pos).flatMap(([k, p]) => {
    const { w, h } = k.startsWith('i:') ? PILL : LOOKS[look];
    const x = p.x - w / 2; const y = p.y - h / 2;
    const b = blocks.get(k);
    return [{ k, x, y, w, h }, ...(b ? [{ k: `${k} list`, x, y: y + h + 10, w: b.w, h: b.h }] : [])];
  });
  const out = [];
  rects.forEach((a, i) => rects.slice(i + 1).forEach((b) => { if (a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h) out.push(`${a.k} / ${b.k}`); }));
  return out;
};

test('M12: the tree goes by the working cables, a standby one only when nothing else leads there', () => {
  // gw — core — a, b; a — b held back by STP; c only by a standby line; x and y apart; z alone
  const links = [{ a: 'gw', b: 'core' }, { a: 'a', b: 'b', spare: true }, { a: 'gw', b: 'b', spare: true }, { a: 'core', b: 'a' }, { a: 'b', b: 'core' }, { a: 'b', b: 'c', spare: true }, { a: 'x', b: 'y' }, { a: 'x', b: 'gone' }];
  const tree = treeOf(['gw', 'core', 'a', 'b', 'c', 'x', 'y', 'z'], links);
  assert.deepEqual(tree.roots, ['gw', 'x', 'z']);
  assert.deepEqual(pathUp(tree.parent, 'b'), ['b', 'core', 'gw']);
  assert.deepEqual(pathUp(tree.parent, 'c'), ['c', 'b', 'core', 'gw']);
  assert.deepEqual(tree.kids.get('core'), ['a', 'b']);
});

test('M12: a ring of cables ends', () => {
  const tree = treeOf(['a', 'b', 'c'], [{ a: 'a', b: 'b' }, { a: 'b', b: 'c' }, { a: 'c', b: 'a' }]);
  assert.deepEqual(tree.roots, ['a']);
  assert.equal(tree.parent.size, 3);
});

test('M12: boxes, providers and opened lists never lie over each other, in every look and both ways', () => {
  const keys = ['gw', 'core']; const links = [{ a: 'gw', b: 'core' }];
  for (let i = 0; i < 12; i++) { keys.push(`sw${i}`); links.push({ a: 'core', b: `sw${i}` }); }
  for (let i = 0; i < 9; i++) { keys.push(`ap${i}`); links.push({ a: `sw${i % 4}`, b: `ap${i}` }); }
  for (let i = 0; i < 7; i++) keys.push(`alone${i}`);
  const tree = treeOf(keys, links);
  // of the root, of a router further on, of one that stands alone
  const above = new Map([['gw', ['i:1', 'i:2', 'i:3', 'i:4', 'i:5', 'i:6', 'i:7']], ['sw2', ['i:8', 'i:9']], ['sw5', ['i:10']], ['alone1', ['i:11']]]);
  for (const look of Object.keys(LOOKS)) for (const down of [false, true]) for (const ports of [false, true]) for (const aspect of [0.5, 1.6, 4]) {
    const { w: W, h: H } = LOOKS[look];
    for (const open of [[], ['core'], ['gw', 'sw1', 'ap1', 'alone3'], keys]) {
      const blocks = new Map(open.map((k, i) => [k, { w: 222 + (i % 4) * 214, h: 40 + (i % 5) * 60 }]));
      const pos = layoutTree(tree, { down, look, ports, blocks, above, aspect });
      const said = `${look}, down ${down}, ports ${ports}, aspect ${aspect}, open: ${open.length}`;
      assert.equal(Object.keys(pos).length, keys.length + 11, said);
      assert.deepEqual(overlaps(pos, blocks, look), [], said);
      for (const [k, up] of tree.parent) {
        if (!up) continue;
        const b = blocks.get(up);
        if (down) assert.ok(pos[k].y - H / 2 > pos[up].y + H / 2 + (b ? b.h + 10 : 0), `${k} under ${up}: ${said}`);
        else assert.ok(pos[k].x - W / 2 > pos[up].x + Math.max(W / 2, (b?.w || 0) - W / 2), `${k} right of ${up}: ${said}`);
      }
      for (const p of above.get('gw')) assert.ok(down ? pos[p].y + PILL.h / 2 < pos.gw.y - H / 2 : pos[p].x + PILL.w / 2 < pos.gw.x - W / 2, `${p} before the router: ${said}`);
    }
  }
  assert.deepEqual(layoutTree(treeOf([], [])), {});
  assert.deepEqual(layoutTree(treeOf([], []), { down: true }), {});
});

test('queue 101: a tree drawn from top to bottom fits the shape of the screen', () => {
  const keys = ['gw']; const links = [];
  for (let i = 0; i < 24; i++) { keys.push(`sw${i}`); links.push({ a: 'gw', b: `sw${i}` }); }
  const shape = (aspect) => { const all = Object.values(layoutTree(treeOf(keys, links), { down: true, aspect })); const span = (f) => Math.max(...all.map(f)) - Math.min(...all.map(f)); return (span((p) => p.x) + BOX.w) / (span((p) => p.y) + BOX.h); };
  assert.ok(shape(3) > shape(0.8) * 1.5, `${shape(3)} and ${shape(0.8)}`);
  for (const a of [0.8, 1.6, 3]) assert.ok(shape(a) < a * 2.2 && shape(a) > a / 2.2, `${a}: ${shape(a)}`);
});

test('queue 101: a line to a box that stands under another one comes from the side and crosses neither', () => {
  const tree = treeOf(['gw', 'a', 'b', 'c', 'd'], ['a', 'b', 'c', 'd'].map((k) => ({ a: 'gw', b: k })));
  const pos = layoutTree(tree, { down: true, aspect: 0.4 });
  const side = stacked(pos, tree.parent);
  assert.ok(side.size >= 2, 'a column');
  const size = { t: BOX.h / 2, b: BOX.h / 2, s: BOX.w / 2, cy: 0 };
  for (const k of ['a', 'b', 'c', 'd']) {
    const { d } = wire(pos.gw, size, pos[k], size, { down: true, curve: false, side: side.has(k) });
    const points = d.match(/-?[\d.]+(e-?\d+)?/g).map(Number);
    for (let i = 0; i < points.length; i += 2) {
      for (const other of ['gw', 'a', 'b', 'c', 'd']) {
        const q = pos[other];
        assert.ok(Math.abs(points[i] - q.x) >= BOX.w / 2 - 0.01 || Math.abs(points[i + 1] - q.y) >= BOX.h / 2 - 0.01, `${k}: ${points[i]} ${points[i + 1]} is inside ${other}`);
      }
    }
  }
});

test('queue 101: places kept by hand are the same in every look', () => {
  for (const look of Object.keys(LOOKS)) for (const p of [{ x: 0, y: 0 }, { x: 301, y: -77 }]) assert.deepEqual(fromLook(toLook(p, look), look), { x: p.x, y: p.y }, look);
});

test('a device added after the layout was saved covers no other box', () => {
  const kept = { a: { x: 352, y: 85 }, b: { x: 352, y: 191 }, gone: { x: 1, y: 1 } };
  const pos = beside({ a: { x: 0, y: 0 }, b: { x: 0, y: 0 }, c: { x: 352, y: 85 }, d: { x: 360, y: 90 } }, kept, ['a', 'b', 'c', 'd']);
  assert.deepEqual([pos.a, pos.b, pos.gone], [kept.a, kept.b, undefined]);
  const all = Object.values(pos);
  for (const p of all) for (const q of all) assert.ok(p === q || Math.abs(p.x - q.x) >= BOX.w || Math.abs(p.y - q.y) >= BOX.h, JSON.stringify(pos));
});

test('queue 101: what nearly all names begin with is left out', () => {
  const short = shortNames(['plant-gw', 'plant-core', 'plant-sw-hall', 'plant-sw-lab', 'plant-ap1', 'garage']);
  assert.deepEqual(['plant-gw', 'plant-sw-lab', 'garage'].map(short), ['gw', 'sw-lab', 'garage']);
  assert.deepEqual(['a-gw', 'b-gw'].map(shortNames(['a-gw', 'b-gw', 'c-gw'])), ['a-gw', 'b-gw']);
  assert.deepEqual(['nyc2gw', 'nyc2swhall'].map(shortNames(['nyc2gw', 'nyc2swhall', 'nyc2caphall'])), ['gw', 'swhall'], 'no sign between, but a digit');
  assert.equal(shortNames(['kitchen1', 'kitchen2', 'kitchen3'])('kitchen1'), 'kitchen1', 'not inside a word, not down to a number');
  assert.equal(shortNames(['plant-', 'plant-1', 'plant-2'])('plant-'), 'plant-', 'never an empty name');
  assert.equal(shortNames(['plant-1', 'plant-2'])('plant-1'), 'plant-1', 'two devices are not a habit');
});

test('queue 103: the largest part of the map comes first, unless another device is chosen: a lone router can be hidden', () => {
  const links = [{ a: 'garage', b: 'pc' }, { a: 'gw', b: 'core' }, { a: 'core', b: 'sw' }];
  const keys = ['garage', 'gw', 'core', 'sw', 'pc', 'alone']; // both routers are as good: the name put the garage first
  assert.deepEqual(treeOf(keys, links).roots, ['gw', 'garage', 'alone']);
  assert.deepEqual([...visible(treeOf(keys, links), { hidden: ['garage'], folded: [] }).parent.keys()].sort(), ['alone', 'core', 'gw', 'sw']);
  assert.deepEqual(treeOf(keys, links, 'garage').roots, ['garage', 'gw', 'alone']);
  assert.deepEqual(treeOf(['core', 'garage', 'gw', 'sw', 'pc', 'alone'], links, 'core').roots, ['core', 'garage', 'alone']);
});

test('queue 103: a hidden branch goes with all behind it, a folded one is counted, the first device stays', () => {
  // gw — core — a — (b, c — d); core — e; alone
  const tree = treeOf(['gw', 'core', 'a', 'b', 'c', 'd', 'e', 'alone'], [['gw', 'core'], ['core', 'a'], ['a', 'b'], ['a', 'c'], ['c', 'd'], ['core', 'e']].map(([a, b]) => ({ a, b })));
  const seen = (hidden, folded) => { const v = visible(tree, { hidden, folded }); return [[...v.parent.keys()].sort().join(' '), Object.fromEntries(v.folded)]; };
  assert.deepEqual(seen([], []), ['a alone b c core d e gw', {}]);
  assert.deepEqual(seen(['a'], []), ['alone core e gw', {}]);
  assert.deepEqual(seen(['alone', 'gone', 'gw'], []), ['a b c core d e gw', {}], 'the first device and what is not there are not hidden');
  assert.deepEqual(seen([], ['a']), ['a alone core e gw', { a: 3 }]);
  assert.deepEqual(seen([], ['c', 'a']), ['a alone core e gw', { a: 3 }], 'folded inside a folded one');
  assert.deepEqual(seen([], ['a', 'c']), ['a alone core e gw', { a: 3 }]);
  assert.deepEqual(seen(['c'], ['a', 'b']), ['a alone core e gw', { a: 1 }], 'the hidden are not counted; a leaf folds nothing');
  assert.deepEqual(seen(['a'], ['a', 'core']), ['alone core gw', { core: 1 }]);
  const v = visible(tree, { hidden: ['a'], folded: [] });
  assert.deepEqual([v.kids.get('core'), v.roots], [['e'], ['gw', 'alone']]);
  assert.ok(Object.keys(layoutTree(v, { down: true })).length === 4);
});

test('queue 204: the parts of a map stand in as many rows as fill the screen best', () => {
  const four = [1, 2, 3, 4].map(() => ({ w: 744, h: 384, gap: 60 }));
  assert.equal(rowWidth(four, 1.6), 744 * 2 + 60, 'two and two, not one column');
  assert.equal(rowWidth(four, 0.4), 744, 'a phone: one under another');
  assert.equal(rowWidth([], 1.6), 0);
  // four sites of a router, three devices and a provider each, from left to right
  const keys = []; const links = []; const above = new Map();
  for (const s of ['a', 'b', 'c', 'd']) {
    keys.push(`${s}gw`); above.set(`${s}gw`, [`i:${s}`]);
    for (let i = 0; i < 4; i++) { keys.push(`${s}${i}`); links.push({ a: `${s}gw`, b: `${s}${i}` }); }
  }
  for (const look of Object.keys(LOOKS)) {
    const all = Object.values(layoutTree(treeOf(keys, links), { down: false, look, above, aspect: 1.96 }));
    const span = (f) => Math.max(...all.map(f)) - Math.min(...all.map(f));
    const shape = span((p) => p.x) / span((p) => p.y);
    assert.ok(shape > 1, `${look}: ${shape}`);
  }
});

test('queue 204: a name seen from afar is broken at a sign and cut only when two lines are too short', () => {
  const box = LOOKS.card;
  assert.deepEqual(farText('gw', box, 26), ['gw']);
  assert.deepEqual(farText('north-switch-hall', box, 26), ['north-', 'switch-hall']);
  assert.deepEqual(farText('nyc2swwarehouse', box, 26), ['nyc2', 'swwarehouse']);
  assert.equal(farText('Provider of the north', { w: 164, h: 44 }, 26).length, 1, 'a low box has one line');
  for (const size of [12, 20, 30, 40]) for (const line of farText('a-rather-long-name-of-a-switch', box, size)) assert.ok(line.length * size * 0.6 <= box.w + size, `${size}: ${line}`);
});

test('queue 204: a name cut short keeps the number at its end', () => {
  assert.equal(cutMiddle('swwarehouse12', 10), 'swwareh…12');
  assert.equal(cutMiddle('hall-switch-7', 9), 'hall-s…-7');
  assert.equal(cutMiddle('warehouse', 6), 'wareh…');
  assert.equal(cutMiddle('sw12', 6), 'sw12');
  for (const n of [4, 6, 9]) assert.ok(cutMiddle('switch-of-the-hall-1234', n).length <= n);
});

test('queue 204: a frame goes round a site, never round a box of another one', () => {
  const at = (x, y) => ({ x, y, w: 100, h: 50 });
  const rects = new Map([['a', at(0, 0)], ['b', at(0, 100)], ['c', at(400, 0)], ['x', at(200, 0)]]);
  const parent = new Map([['a', null], ['b', 'a'], ['c', null], ['x', null]]);
  const one = framesOf([{ title: 'S', keys: ['a', 'b'] }], rects, parent);
  assert.equal(one.length, 1);
  assert.ok(one[0].x < 0 && one[0].y < 0 && one[0].x + one[0].w > 100 && one[0].y + one[0].h > 150 && one[0].x + one[0].w < 200);
  assert.equal(framesOf([{ title: 'S', keys: ['a', 'b', 'c'] }], rects, parent).length, 2, 'the box x stands between: a frame for each part');
  assert.equal(framesOf([{ title: 'S', keys: ['i:1:ether1', 'a', 'b', 'c'] }], new Map([...rects, ['i:1:ether1', { x: 5000, y: 0, w: 10, h: 10 }]]), parent).length, 2, 'no frame round a provider alone');
  assert.deepEqual(framesOf([{ title: 'S', keys: ['gone'] }, { title: 'E', keys: [] }], rects, parent), []);
});

test('queue 204: a device is drawn as what it is, by its model', async () => {
  const { ICONS, deviceIcon } = await import(new URL('../../public/js/mapicons.js', import.meta.url));
  for (const [role, board, want] of [['router', 'CCR2004-16G-2S+', 'router-rack'], ['router', 'RB5009UPr+S+IN', 'router-rack'], ['router', 'hAP ax^3', 'router-desk'], ['router', 'RB4011iGS+', 'router-rack'], ['router', 'RB750Gr3', 'router-desk'],
    ['switch', 'CRS326-24G-2S+', 'switch-sfp'], ['switch', 'CRS318-16P-2S+', 'switch-sfp'], ['switch', 'CSS610-8G-2S+', 'switch-sfp'], ['switch', '', 'switch'], ['ap', 'cAP ax', 'ap-ceiling'], ['ap', 'cAPGi-5acD2nD', 'ap-ceiling'], ['ap', 'wAP ac', 'ap-outdoor'],
    ['ap', 'SXTsq 5 ac', 'ap-outdoor'], ['ap', 'OmniTIK 5', 'ap-outdoor'], ['router', 'Chateau LTE12', 'lte'], ['ap', 'wAP LTE kit', 'lte'], ['ap', 'hAP ac^2', 'ap'], ['router', 'something new', 'router'], ['ap', undefined, 'ap']]) assert.equal(deviceIcon(role, board), want, `${role} ${board}`);
  for (const k of ['router-desk', 'router-rack', 'switch-sfp', 'ap-ceiling', 'ap-outdoor', 'lte']) assert.ok(ICONS[k], k);
});

test('a box says as much as fits in letters that can be read: from near to far one line after another goes', () => {
  assert.deepEqual([1.2, 1.64, 2, 2.6, 4].map((s) => midText(88, s).room), [4, 3, 2, 1, 0]);
  for (const s of [1.2, 1.64, 2, 2.6]) { const { name, sub, room } = midText(88, s); assert.ok(name / s >= 11 && sub / s >= 10 && name * 1.15 + room * sub * 1.17 <= 88, `${s}`); }
  assert.deepEqual(farText('30:9C:23:00:00:E8', { w: 204, h: 88 }, 26), ['30:9C:23:00:', '00:E8'], 'broken between its pairs');
});
