// Arranging the network map by hand and the map as a file (public/js/mapedit.js,
// queue 207).
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { align, drawio, freePlace, mergeNotes, snap, steps, withoutAddresses } = await import(new URL('../../public/js/mapedit.js', import.meta.url));

test('queue 207: boxes go to the grid and stand in line', () => {
  assert.deepEqual(snap({ x: 29, y: -31 }), { x: 20, y: -40 });
  const pos = { a: { x: 10, y: 5 }, b: { x: 40, y: 90 }, c: { x: 210, y: 50 } }; const all = ['a', 'b', 'c'];
  assert.deepEqual(align(pos, all, 'column'), { a: { x: 10, y: 5 }, b: { x: 10, y: 90 }, c: { x: 10, y: 50 } });
  assert.deepEqual(Object.values(align(pos, all, 'row')).map((p) => p.y), [5, 5, 5]);
  assert.deepEqual(align(pos, all, 'across').b, { x: 110, y: 90 });
  assert.deepEqual(align(pos, all, 'down').c, { x: 210, y: 48 });
  assert.deepEqual([align(pos, ['a'], 'row'), align(pos, ['a', 'gone'], 'row')], [{}, {}]);
  assert.deepEqual(pos.b, { x: 40, y: 90 }, 'the places given are not changed');
});

test('queue 207: a step back and one forth; a new change forgets what was undone', () => {
  const s = steps();
  assert.equal(s.undo({}), null);
  s.push({ n: 1 }); s.push({ n: 2 });
  assert.deepEqual([s.undo({ n: 3 }), s.undo({ n: 2 }), s.undo({ n: 1 })], [{ n: 2 }, { n: 1 }, null]);
  assert.deepEqual([s.redo({ n: 1 }), s.can], [{ n: 2 }, [true, true]]);
  s.push({ n: 2 });
  assert.equal(s.redo({ n: 9 }), null);
  for (let i = 0; i < 150; i++) s.push({ i });
  let n = 0; while (s.undo({})) n++;
  assert.equal(n, 100);
});

test('queue 207: a file without addresses has none of any kind', () => {
  assert.equal(withoutAddresses('192.0.2.10 · CPU 3%'), 'CPU 3%');
  assert.equal(withoutAddresses('hall 192.0.2.0/24 · AA:BB:CC:00:11:22 · up'), 'hall · up');
  assert.equal(withoutAddresses('2001:db8::1/64'), '');
  assert.equal(withoutAddresses('fe80::1'), '');
  assert.equal(withoutAddresses('aa-bb-cc-dd-ee-ff'), '');
  // next to letters, cut short, written another way (independent check, 2026-12-27)
  assert.equal(withoutAddresses('gw_10.1.1.1'), 'gw_');
  assert.equal(withoutAddresses('CORE10.20.30.40'), 'CORE');
  assert.equal(withoutAddresses('Kyiv 192.168.10…'), 'Kyiv …');
  assert.equal(withoutAddresses('ap 192.168…40'), 'ap …');
  assert.equal(withoutAddresses('aabb.ccdd.eeff'), '');
  assert.equal(withoutAddresses('nas 001122aabbcc'), 'nas');
  assert.equal(withoutAddresses('fe80::1%ether1 wan'), 'wan');
  assert.equal(withoutAddresses('2001:db8:0:1:2:3:4:5'), '');
  for (const s of ['work 10:30:00', 'RB5009UPr+S+IN', 'RouterOS 7.24.4 → 7.25.3', '10:48', '1G ether3 – ether2', 'sw-hall-12', 'ether1 ×2']) assert.equal(withoutAddresses(s), s, s);
});

test('queue 207: a file of draw.io: every box, the lines between them, what people typed cannot break it', () => {
  const text = drawio({ name: 'A & B', boxes: [{ key: 'd:1', title: '<gw>"', lines: ['x'], x: 100, y: 50, w: 200, h: 80 }, { key: 'd:2', title: 'sw', x: 100, y: 250, w: 200, h: 80, dashed: true }],
    lines: [{ a: 'd:1', b: 'd:2', text: '1G' }, { a: 'd:1', b: 'gone', text: '' }], frames: [{ title: 'Site', x: 0, y: 0, w: 400, h: 400 }] });
  assert.match(text, /^<\?xml/);
  assert.match(text, /name="A &amp; B"/);
  assert.match(text, /value="&lt;gw&gt;&quot;&#10;x"/);
  assert.match(text, /source="b0" target="b1"/);
  assert.equal(text.match(/edge="1"/g).length, 1, 'a line to nowhere is left out');
  assert.match(text, /<mxGeometry x="0" y="10" width="200" height="80"/);
  assert.doesNotMatch(text, /<gw>/);
});

test('queue 208: a new caption stands beside the boxes, not under them', () => {
  const box = { w: 100, h: 60 }; const places = [{ x: 0, y: 0 }, { x: 110, y: 0 }];
  const p = freePlace(places, box, { x: 3, y: 4 }, { w: 90, h: 20 });
  assert.ok(places.every((q) => Math.abs(q.x - (p.x + 45)) >= 95 || Math.abs(q.y - (p.y + 10)) >= 40), JSON.stringify(p));
  assert.ok(Math.abs(p.y) <= 60, 'near');
  assert.deepEqual(freePlace([], box, { x: 9, y: 11 }, { w: 9, h: 9 }), { x: 0, y: 20 });
});

test('queue 210: captions of two admins at once: both stay, what one removed goes', () => {
  const n = (text, x = 0) => ({ kind: 'text', text, x, y: 0, w: 0, h: 0 });
  const base = [n('a'), n('b'), n('c')];
  const mine = [n('a', 9), n('c'), n('mine')]; // moved a, removed b
  const theirs = [{ kind: 'text', text: 'a', x: 0, y: 0 }, n('b'), n('theirs')]; // removed c
  assert.deepEqual(mergeNotes(base, mine, theirs).map((x) => `${x.text}${x.x}`).sort(), ['a9', 'mine0', 'theirs0']);
  assert.deepEqual(mergeNotes(base, base, base), base);
});

test('queue 210: draw.io gets the captions and frames; a name is never cut through an emoji', async () => {
  const text = drawio({ name: 'x', boxes: [], lines: [], notes: [{ kind: 'text', text: 'Hall <1>', x: 5, y: 6 }, { kind: 'frame', text: 'Store', x: 0, y: 0, w: 90, h: 70 }] });
  assert.match(text, /value="Hall &lt;1&gt;"/);
  assert.match(text, /value="Store"[^>]*><mxGeometry x="0" y="0" width="90" height="70"/);
  const { cut, cutMiddle } = await import(new URL('../../public/js/mapdraw.js', import.meta.url));
  for (let i = 2; i < 12; i++) for (const s of [cut('ab🏭🏭🏭🏭🏭', i), cutMiddle('ab🏭🏭🏭🏭-12', i)]) assert.doesNotThrow(() => encodeURIComponent(s), `${i}: ${s}`);
});
