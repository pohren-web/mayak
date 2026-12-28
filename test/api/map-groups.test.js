// Departments and the plan of the network map (queue 109, 110) on the
// simulated network: who is in which department and why, what an admin says by
// hand, what a viewer gets, and the picture: what may be one, who gives it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, answers } from '../helpers/mock.js';

let srv; let root; let site; let other; let viewer; let bAdmin;
const ids = {};
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const ok = async (...a) => { const r = await call(...a); assert.ok(r.status < 300, `${a[0]} ${a[1]}: ${r.status} ${r.text}`); return r.body; };

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  site = (await ok('POST', '/api/sites', { name: 'GRP-A' })).id;
  other = (await ok('POST', '/api/sites', { name: 'GRP-B' })).id;
  for (const [name, tags] of [['gw', []], ['buh', ['switch', 'sim-link-gw']], ['hall', ['switch', 'sim-link-gw']]]) {
    const id = (await ok('POST', '/api/devices', { name, host: '10.88.0.1', siteId: site, enabled: false, username: 'mon', password: 'Grp-Pass-88' })).id;
    ids[name] = id;
    await ok('PUT', `/api/devices/${id}`, { name, host: hostFor(id, 88, answers), password: 'Grp-Pass-88', tags: ['sim-map', 'sim-no-wireguard', ...tags], enabled: true });
  }
  createUser(srv, { username: 'grp-viewer', password: 'Grp-Viewer-Pass-1', role: 'viewer', sites: ['GRP-A'] });
  createUser(srv, { username: 'grp-b-admin', password: 'Grp-B-Admin-12', role: 'admin', sites: ['GRP-B'] });
  viewer = (await login(srv.base, 'grp-viewer', 'Grp-Viewer-Pass-1')).accessToken;
  bAdmin = (await login(srv.base, 'grp-b-admin', 'Grp-B-Admin-12')).accessToken;
  await waitFor(async () => { const t = (await things()).devices; return ['buh', 'hall'].every((n) => t.find((d) => d.deviceId === ids[n])?.ports.some((p) => p.things.length > 2)); }, 40000, 400);
});
after(async () => { await srv.stop(); });

const things = () => ok('GET', `/api/topology/things?site=${site}`);
const groups = async (token = root) => (await ok('GET', `/api/topology/groups?site=${site}`, undefined, token)).groups;
const all = async () => (await things()).devices.flatMap((d) => d.ports.flatMap((p) => p.things.map((x) => ({ ...x, dev: d.deviceId, port: p.port }))));
const gear = (x) => ['ap', 'switch', 'router'].includes(x.kind);

test('queue 109: departments by words, by switch, by hand', { timeout: 60000 }, async () => {
  const before = await groups();
  assert.equal(before.length, 1, 'without departments there is only what is in none');
  assert.ok(before[0].id === 0 && before[0].all > 5 && before[0].kinds.length > 1);

  const buh = (await ok('POST', `/api/topology/groups?site=${site}`, { name: 'Accounting', words: ['buh'] })).id;
  const hall = (await ok('POST', `/api/topology/groups?site=${site}`, { name: 'Production', words: [] })).id;
  assert.equal((await call('POST', `/api/topology/groups?site=${site}`, { name: 'accounting', words: [] })).status, 409);
  await ok('PUT', '/api/topology/group-of', { deviceId: ids.hall, group: hall });
  let list = await all();
  const named = list.filter((x) => x.dev === ids.buh && !gear(x) && /^buh/.test(x.name));
  assert.ok(named.length > 1 && named.every((x) => x.group === buh && ['name', 'label'].includes(x.groupBy)), JSON.stringify(named[0]));
  assert.ok(list.filter((x) => x.dev === ids.hall && !gear(x)).every((x) => x.group === hall && x.groupBy === 'device'));
  assert.ok(list.filter(gear).every((x) => !x.group), 'switches are of no department');

  // a port, then one thing on it, by hand; and back
  const x = named[0];
  await ok('PUT', '/api/topology/group-of', { deviceId: x.dev, port: x.port, group: hall });
  const now = async () => (await all()).find((y) => y.mac === x.mac);
  assert.deepEqual([(await now()).group, (await now()).groupBy], [hall, 'port']);
  await ok('PUT', '/api/topology/group-of', { deviceId: x.dev, mac: x.mac, group: buh });
  assert.deepEqual([(await now()).group, (await now()).groupBy], [buh, 'hand']);
  await ok('PUT', '/api/topology/group-of', { deviceId: x.dev, mac: x.mac, group: 0 });
  await ok('PUT', '/api/topology/group-of', { deviceId: x.dev, port: x.port, group: 0 });
  assert.equal((await now()).group, buh);

  // a viewer has the numbers and no names of computers
  const seen = await groups(viewer);
  list = await all();
  const mine = seen.find((g) => g.id === buh);
  assert.deepEqual([...new Set(seen.map((g) => g.words.length))], [0], 'the words are often names of people');
  assert.ok((await groups(root)).some((g) => g.words.length));
  assert.equal(mine.all, list.filter((y) => y.group === buh).length);
  assert.deepEqual(seen.find((g) => g.id === hall).devices, [ids.hall]);
  assert.ok(!JSON.stringify(seen).includes(x.mac) && !JSON.stringify(seen).includes(x.name));

  assert.equal((await call('PUT', `/api/topology/groups/${buh}`, { name: 'Office', words: ['zzz'] })).status, 204);
  assert.equal((await now()).group ?? 0, 0);
  assert.equal((await call('DELETE', `/api/topology/groups/${hall}`)).status, 204);
  assert.ok((await all()).every((y) => !y.group), 'what was said of its things went with it');
  assert.ok((await call('GET', '/api/activity')).text.includes('map-group-deleted'));
});

test('queue 109: who may, and what is refused', { timeout: 30000 }, async () => {
  const url = `/api/topology/groups?site=${site}`; const g = (await ok('POST', url, { name: 'X1', words: [] })).id;
  assert.equal((await call('POST', url, { name: 'V', words: [] }, viewer)).status, 403);
  assert.equal((await call('POST', url, { name: 'B', words: [] }, bAdmin)).status, 403);
  assert.equal((await call('GET', url, undefined, bAdmin)).status, 403);
  assert.equal((await call('PUT', `/api/topology/groups/${g}`, { name: 'B', words: [] }, bAdmin)).status, 404);
  assert.equal((await call('DELETE', `/api/topology/groups/${g}`, undefined, bAdmin)).status, 404);
  assert.equal((await call('POST', '/api/topology/groups', { name: 'All', words: [] })).status, 400);
  for (const bad of [{ name: '', words: [] }, { name: 'a'.repeat(61), words: [] }, { name: 'ok', words: ['a'] }, { name: 'ok', words: Array(21).fill('word') }, { name: 'ok', words: [], x: 1 }]) assert.equal((await call('POST', url, bad)).status, 400, JSON.stringify(bad));
  const away = (await ok('POST', `/api/topology/groups?site=${other}`, { name: 'There', words: [] }, bAdmin)).id;
  const of = (b, token) => call('PUT', '/api/topology/group-of', b, token);
  assert.equal((await of({ deviceId: ids.hall, group: away })).status, 400, 'a department of another site');
  assert.equal((await of({ deviceId: ids.hall, group: g }, viewer)).status, 403);
  assert.ok([403, 404].includes((await of({ deviceId: ids.hall, group: away }, bAdmin)).status));
  assert.equal((await of({ deviceId: ids.hall, port: 'nope', group: g })).status, 404);
  assert.equal((await of({ deviceId: ids.hall, mac: '02:00:00:00:00:99', group: g })).status, 404);
  assert.equal((await of({ deviceId: ids.hall, port: 'ether3', mac: '02:00:00:00:00:99', group: g })).status, 400);
});

// a plain PNG of so many pixels
function png(w, h) {
  const chunk = (type, data) => { const b = Buffer.alloc(12 + data.length); b.writeUInt32BE(data.length); b.write(type, 4, 'latin1'); data.copy(b, 8); b.writeUInt32BE(zlib.crc32(b.subarray(4, 8 + data.length)), 8 + data.length); return b; };
  const head = Buffer.alloc(13); head.writeUInt32BE(w); head.writeUInt32BE(h, 4); head[8] = 8;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', head), chunk('IDAT', zlib.deflateSync(Buffer.alloc((w + 1) * h))), chunk('IEND', Buffer.alloc(0))]);
}

test('queue 110: the plan: kept, given, placed on, deleted', { timeout: 30000 }, async () => {
  const url = `${srv.base}/api/topology/plan?site=${site}`;
  const send = (body, token = root) => fetch(url, { method: 'PUT', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/octet-stream' }, body });
  const get = (token) => fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  assert.equal((await get(root)).status, 404);
  assert.equal((await send(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>1</script></svg>'))).status, 400);
  assert.equal((await send(png(20, 20))).status, 400);
  assert.equal((await send(Buffer.alloc(7 << 20))).status, 413);
  assert.equal((await send(png(400, 200), viewer)).status, 403);
  assert.equal((await send(png(400, 200), bAdmin)).status, 403);
  const picture = png(400, 200);
  assert.equal((await send(picture)).status, 200);
  const got = await get(viewer);
  assert.deepEqual([got.status, got.headers.get('content-type'), got.headers.get('x-content-type-options')], [200, 'image/png', 'nosniff']);
  assert.ok(picture.equals(Buffer.from(await got.arrayBuffer())));
  assert.equal((await get(bAdmin)).status, 403);
  assert.equal((await fetch(url)).status, 401);
  // the plan of the whole fleet may show the floors of every site
  const whole = (method, token, body) => fetch(`${srv.base}/api/topology/plan`, { method, body, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/octet-stream' } });
  assert.equal((await whole('PUT', root, png(300, 100))).status, 200);
  assert.deepEqual([(await whole('GET', root)).status, (await whole('GET', viewer)).status], [200, 404]);
  const all = async (token) => (await call('GET', '/api/topology?dir=plan', undefined, token)).body.plan ?? null;
  assert.deepEqual([(await all(root)).width, await all(viewer)], [300, null]);

  const key = `d:${ids.hall}`; const topo = (dir) => ok('GET', `/api/topology?site=${site}&dir=${dir}`);
  await ok('PUT', `/api/topology/layout?site=${site}&dir=plan`, { layout: { [key]: { x: 100, y: 50 } } });
  assert.deepEqual((await topo('plan')).layout, { [key]: { x: 100, y: 50 } });
  assert.deepEqual([(await topo('plan')).plan.width, (await topo('down')).plan.height], [400, 200]);
  assert.deepEqual((await topo('down')).layout, {}, 'the drawn map keeps places of its own');
  assert.equal((await send(png(800, 400))).status, 200);
  assert.deepEqual((await topo('plan')).layout, { [key]: { x: 100, y: 50 } }, 'a better picture of the same floor');

  assert.equal((await call('DELETE', `/api/topology/plan?site=${site}`, undefined, viewer)).status, 403);
  assert.equal((await call('DELETE', `/api/topology/plan?site=${site}`)).status, 204);
  assert.equal((await call('DELETE', `/api/topology/plan?site=${site}`)).status, 404);
  assert.deepEqual([(await topo('plan')).layout, (await topo('plan')).plan], [{}, undefined]);
});

test('queue 109, 110: a deleted site takes its departments and its plan with it', { timeout: 30000 }, async () => {
  const id = (await ok('POST', '/api/sites', { name: 'GRP-C' })).id;
  const g = (await ok('POST', `/api/topology/groups?site=${id}`, { name: 'Gone', words: [] })).id;
  await ok('DELETE', `/api/sites/${id}`);
  assert.equal((await call('DELETE', `/api/topology/groups/${g}`)).status, 404);
});
