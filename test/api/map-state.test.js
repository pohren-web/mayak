// What the network map tells about an outage and the past (public/js/
// mapstate.js, queue 105 to 108), and the ways of its lines (mapdraw.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { blindAt, eventsOf, load, outage, past, stillOf } = await import(new URL('../../public/js/mapstate.js', import.meta.url));
const { lanes } = await import(new URL('../../public/js/mapdraw.js', import.meta.url));

const M = 60000;
const node = (key, status = 'online', more = {}) => ({ key, managed: true, status, ...more });

test('queue 107: the first device that does not answer is the cause, those behind it are not', () => {
  const parent = new Map([['gw', null], ['core', 'gw'], ['a', 'core'], ['wire', 'a'], ['b', 'wire'], ['c', 'b'], ['d', 'core'], ['e', 'd']]);
  const nodes = [node('gw'), node('core'), node('a', 'offline', { lost: 5 }), { key: 'wire', managed: false }, node('b', 'offline', { lost: 2 }), node('c'), node('d'), node('e', 'offline')];
  const o = outage(nodes, parent);
  assert.deepEqual([...o.causes], ['a', 'e']);
  assert.deepEqual([...o.behind], [['b', 'a']], 'also through a switch that says nothing');
  assert.equal(o.lost, 7);
  assert.deepEqual([...outage([node('x', 'auth-failed'), node('y', 'offline', { outside: true })], new Map()).causes], [], 'not read is not an outage, another site is another view');
  assert.deepEqual([...outage([node('p', 'offline'), node('q', 'offline')], new Map([['p', 'q'], ['q', 'p']])).causes].length <= 2, true, 'a ring ends');
});

const history = (more) => ({ from: 0, to: 1000 * M, step: 5 * M, since: 1, runs: [], cables: [], blind: [], loads: [], ...more });
const cable = (id, from, to, ended, more = {}) => ({ id, a: 'd:1', b: 'd:2', aPort: 'ether2', bPort: 'ether1', speed: '1G', from: from * M, to: to * M, ended, ...more });

test('queue 107: events: a cable cut, back, slower, moved; a device that went away is told once', () => {
  const h = history({
    runs: [{ node: 'd:3', port: '', kind: 'offline', from: 300 * M, to: 340 * M, ended: true }, { node: 'd:1', port: 'ether1', kind: 'silent', from: 500 * M, to: 501 * M, ended: false }],
    cables: [cable(1, 0, 100, 'down'), cable(2, 130, 200, 'speed'), cable(3, 200, 1000, '', { speed: '100M' }),
      { ...cable(4, 0, 300, 'down'), b: 'd:3' }, { ...cable(5, 340, 600, 'gone'), b: 'd:3' }, { ...cable(6, 700, 1000, ''), b: 'd:4' }],
  });
  assert.deepEqual(eventsOf(h).map((e) => [e.at / M, e.type]), [[700, 'cable-new'], [600, 'cable-gone'], [500, 'uplink-silent'], [340, 'device-back'], [300, 'device-offline'], [200, 'cable-speed'], [130, 'cable-back'], [100, 'cable-lost']]);
  const [slower] = eventsOf(h).filter((e) => e.type === 'cable-speed');
  assert.deepEqual([slower.was, slower.now, slower.bad], ['1G', '100M', true]);
  assert.equal(eventsOf(h).find((e) => e.type === 'cable-back').ms, 30 * M);
});

test('queue 114: a line drawn by hand is, in the past, as its ends were', () => {
  const top = { nodes: [node('d:1'), node('d:2')], links: [{ a: 'd:1', b: 'd:2', ports: [{ a: '', b: '', hand: 7, down: true, noLink: true, aBps: 5 }] }], providers: [] };
  const h = history({ runs: [{ node: 'd:2', port: '', kind: 'offline', from: 100 * M, to: 200 * M, ended: true }] });
  const then = (time) => { const p = past(top, h, time * M).links[0].ports[0]; return [p.hand, p.down, p.noLink, p.since]; };
  assert.deepEqual(then(150), [7, true, false, 100 * M]);
  assert.deepEqual(then(300), [7, false, false, 0]);
});

test('queue 108: the map as it was', () => {
  const top = {
    nodes: [node('d:1', 'online', { cpu: 5, clients: 9 }), node('d:2', 'offline', { lost: 3 }), node('d:3'), { key: 'n:x', managed: false }],
    links: [{ a: 'd:1', b: 'd:2', ports: [{ a: 'ether2', b: 'ether1', speed: '1G', down: true, since: 900 * M }] }, { a: 'd:1', b: 'n:x', ports: [{ a: 'ether9', b: '' }] }],
    providers: [{ key: 'w', device: 'd:1', port: 'ether1', state: 'up', rxBps: 1, txBps: 1 }],
  };
  const rows = Array.from({ length: 201 }, (_, i) => (i === 10 ? 5e8 : null));
  const h = history({ since: 20 * M, runs: [{ node: 'd:2', port: '', kind: 'offline', from: 900 * M, to: 1000 * M, ended: false }, { node: 'd:1', port: 'ether1', kind: 'down', from: 60 * M, to: 70 * M, ended: true }],
    cables: [cable(1, 20, 200, 'down'), cable(2, 300, 900, 'down'), { ...cable(3, 20, 400, 'down'), b: 'd:3', aPort: 'ether3' }, { ...cable(4, 500, 1000, ''), b: 'd:3', aPort: 'ether4' }],
    loads: [{ node: 'd:1', port: 'ether2', rx: rows, tx: rows.map(() => null) }], blind: [[80 * M, 90 * M]] });
  const at = (m) => { const p = past(top, h, m * M); return { ...p, line: (b) => p.links.find((l) => l.b === b)?.ports.map((x) => `${x.a}${x.down ? ` lost ${x.since / M}` : ''}`).join(' ') }; };
  assert.equal(at(50).nodes[1].status, 'online');
  assert.deepEqual([at(50).nodes[0].cpu, at(50).nodes[0].clients], [undefined, 0], 'numbers that are not kept are not made up');
  assert.equal(at(50).line('d:2'), 'ether2');
  assert.equal(load(at(50).links.find((l) => l.b === 'd:2').ports[0]), 0.5);
  assert.equal(at(250).line('d:2'), 'ether2 lost 200');
  assert.equal(at(350).line('d:2'), 'ether2');
  assert.equal(at(950).line('d:2'), 'ether2 lost 900');
  assert.equal(at(950).nodes[1].status, 'offline');
  assert.equal(at(450).line('d:3'), 'ether3 lost 400');
  assert.equal(at(600).line('d:3'), 'ether4', 'plugged in at another port: the first one is not missing');
  assert.equal(at(600).line('n:x'), 'ether9', 'what is not of Mayak stays as now');
  assert.deepEqual([at(65).providers[0].state, at(75).providers[0].state, at(75).providers[0].rxBps], ['down', 'up', null]);
  assert.equal(at(10).line('d:2'), 'ether2', 'before cables were remembered: as now, and none is called lost');
  assert.deepEqual([blindAt(h, 85 * M), blindAt(h, 95 * M)], [true, false]);
});

test('queue 106: every line of a box has a way of its own, and none crosses another', () => {
  const targets = [-900, -500, -260, 0, 250, 255, 700].map((t, i) => ({ key: i, t }));
  const w = lanes(targets, { half: 90, room: 40 });
  // a line: down from (out, 0) to the height of its turn, along it to t, down to the box
  const lines = targets.map(({ key, t }) => ({ x: w.get(key).out, y: w.get(key).bus, t }));
  for (const p of lines) {
    for (const q of lines) {
      if (p === q) continue;
      assert.notEqual(p.x, q.x);
      const over = (x) => x > Math.min(p.x, p.t) + 1e-9 && x < Math.max(p.x, p.t) - 1e-9;
      assert.ok(!(over(q.x) && q.y > p.y), `leaving at ${q.x} crosses the line to ${p.t}`);
      assert.ok(!(over(q.t) && q.y < p.y), `arriving at ${q.t} crosses the line to ${p.t}`);
      if (Math.sign(p.t) === Math.sign(q.t) && p.t) assert.notEqual(p.y, q.y, 'no stretch shared');
    }
  }
  const many = lanes(Array.from({ length: 30 }, (_, i) => ({ key: i, t: 100 + i * 50 })), { half: 90, room: 40 });
  assert.ok([...many.values()].every((v) => Math.abs(v.out) <= 90 && v.bus <= 54 + 1e-9), 'they stay under the box and above the labels');
});

test('what has been silent since before the time told of is said too', () => {
  const h = { from: 1000, to: 5000, runs: [{ node: 'd:1', kind: 'offline', from: 100, to: 5000, ended: false }, { node: 'd:2', port: 'ether1', kind: 'down', from: 500, to: 5000, ended: false }, { node: 'd:3', kind: 'offline', from: 200, to: 2000, ended: true }, { node: 'd:4', kind: 'offline', from: 2000, to: 5000, ended: false }] };
  assert.deepEqual(stillOf(h).map((e) => [e.type, e.node, e.at, e.bad]), [['uplink-down', 'd:2', 500, true], ['device-offline', 'd:1', 100, true]]);
});
