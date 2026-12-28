// The network map corrected by hand (queue 114) and asked in words (queue
// 115), on the simulated network: a line where Mayak sees no cable is told
// from a seen one and gives way to it; a name on the map leaves the device's
// own alone; who may draw; what the questions and the MCP tools answer, and
// that they show nothing of another site.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, answers } from '../helpers/mock.js';

let srv; let root; let site; let other; let siteAdmin; let bAdmin; let viewer; let operator;
const ids = {}; const hosts = {};
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });

async function tag(name, tags) {
  const r = await call('PUT', `/api/devices/${ids[name]}`, { name, host: hosts[name], password: 'Map-Pass-91', tags: ['sim-map', 'sim-no-wireguard', ...tags], enabled: true });
  assert.equal(r.status, 200, r.text);
}
async function add(name, siteId, tags) {
  const made = await call('POST', '/api/devices', { name, host: '10.91.0.1', siteId, enabled: false, username: 'mon', password: 'Map-Pass-91' });
  assert.equal(made.status, 201, made.text);
  ids[name] = made.body.id;
  hosts[name] = hostFor(ids[name], 91, answers);
  await tag(name, tags);
}
const map = async (token = root, q = `?site=${site}`) => (await call('GET', `/api/topology${q}`, undefined, token)).body;
const between = (top, x, y) => top.links.find((l) => [l.a, l.b].sort().join() === [`d:${ids[x]}`, `d:${ids[y]}`].sort().join());

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  site = (await call('POST', '/api/sites', { name: 'HND-A' })).body.id;
  other = (await call('POST', '/api/sites', { name: 'HND-B' })).body.id;
  await add('hnd-gw', site, []);
  await add('hnd-sw', site, ['switch', 'sim-link-hnd-gw']);
  await add('hnd-far', site, ['switch']);
  await add('hnd-b', other, []);
  createUser(srv, { username: 'hnd-viewer', password: 'Hnd-Viewer-Pass-1', role: 'viewer', sites: ['HND-A'] });
  createUser(srv, { username: 'hnd-oper', password: 'Hnd-Operator-Pass-1', role: 'operator', sites: ['HND-A'] });
  createUser(srv, { username: 'hnd-a-admin', password: 'Hnd-A-Admin-12', role: 'admin', sites: ['HND-A'] });
  createUser(srv, { username: 'hnd-b-admin', password: 'Hnd-B-Admin-12', role: 'admin', sites: ['HND-B'] });
  viewer = (await login(srv.base, 'hnd-viewer', 'Hnd-Viewer-Pass-1')).accessToken;
  operator = (await login(srv.base, 'hnd-oper', 'Hnd-Operator-Pass-1')).accessToken;
  siteAdmin = (await login(srv.base, 'hnd-a-admin', 'Hnd-A-Admin-12')).accessToken;
  bAdmin = (await login(srv.base, 'hnd-b-admin', 'Hnd-B-Admin-12')).accessToken;
  await waitFor(async () => { const t = await map(); return between(t, 'hnd-gw', 'hnd-sw')?.ports[0]?.speed && t.nodes.filter((n) => n.status === 'online').length === 3; }, 40000, 300);
});
after(async () => { await srv?.stop(); });

let line;
test('queue 114: a line drawn by hand joins two devices and is told from a seen one', { timeout: 40000 }, async () => {
  const sees = between(await map(), 'hnd-gw', 'hnd-sw');
  assert.ok(sees.ports.every((p) => !p.hand));
  assert.equal(between(await map(), 'hnd-sw', 'hnd-far'), undefined);

  for (const [who, code] of [[viewer, 403], [operator, 403], [bAdmin, 403]])
    assert.equal((await call('POST', '/api/topology/lines', { a: ids['hnd-sw'], b: ids['hnd-far'] }, who)).status, code);
  assert.equal((await call('POST', '/api/topology/lines', { a: ids['hnd-sw'], b: ids['hnd-b'] }, siteAdmin)).status, 403, 'the other end is of a site they do not see');
  assert.equal((await call('POST', '/api/topology/lines', { a: ids['hnd-sw'], b: ids['hnd-sw'] })).status, 400);
  assert.equal((await call('POST', '/api/topology/lines', { a: ids['hnd-sw'], b: ids['hnd-far'], aPort: 'ether99' })).status, 404);
  assert.equal((await call('POST', '/api/topology/lines', { a: ids['hnd-sw'], b: ids['hnd-far'], note: 'x'.repeat(61) })).status, 400);
  assert.equal((await call('POST', '/api/topology/lines', { a: ids['hnd-gw'], b: ids['hnd-sw'] })).status, 409, 'Mayak sees that cable itself');

  const made = await call('POST', '/api/topology/lines', { a: ids['hnd-far'], b: ids['hnd-sw'], aPort: 'ether1', note: 'radio bridge' }, siteAdmin);
  assert.equal(made.status, 201, made.text);
  line = made.body.id;
  assert.equal((await call('POST', '/api/topology/lines', { a: ids['hnd-sw'], b: ids['hnd-far'], bPort: 'ether1' })).status, 409, 'the same line from the other end');
  const l = between(await map(viewer), 'hnd-sw', 'hnd-far');
  assert.equal(l.ports.length, 1);
  const p = l.ports[0];
  assert.deepEqual([p.hand, p.note, l.a === `d:${ids['hnd-far']}` ? p.a : p.b], [line, 'radio bridge', 'ether1']);
  const past = (await call('GET', `/api/topology/history?site=${site}`)).body;
  assert.ok(!past.cables.some((c) => [c.a, c.b].includes(`d:${ids['hnd-far']}`)), 'a drawn line is not remembered as a cable');
});

test('queue 114: a line to a device of another site is seen by who sees both', { timeout: 20000 }, async () => {
  const made = await call('POST', '/api/topology/lines', { a: ids['hnd-gw'], b: ids['hnd-b'], note: 'leased fibre' });
  assert.equal(made.status, 201, made.text);
  const top = await map();
  assert.equal(top.nodes.find((n) => n.key === `d:${ids['hnd-b']}`)?.outside, true);
  assert.ok(between(top, 'hnd-gw', 'hnd-b'));
  const theirs = await map(viewer);
  assert.ok(!theirs.nodes.some((n) => n.key === `d:${ids['hnd-b']}`) && !JSON.stringify(theirs).includes('leased fibre'));
  assert.equal((await call('DELETE', `/api/topology/lines/${made.body.id}`, undefined, siteAdmin)).status, 403);
  assert.equal((await call('DELETE', `/api/topology/lines/${made.body.id}`)).status, 204);
  assert.equal(between(await map(), 'hnd-gw', 'hnd-b'), undefined);
});

test('queue 114: a name on the map leaves the name of the device alone', async () => {
  const node = `d:${ids['hnd-far']}`;
  for (const [who, code] of [[viewer, 403], [operator, 403], [bAdmin, 403]]) assert.equal((await call('PUT', '/api/topology/name', { node, name: 'Boiler house' }, who)).status, code);
  for (const bad of ['n:x', 'd:0', 's:1', 'q']) assert.equal((await call('PUT', '/api/topology/name', { node: bad, name: 'x' })).status, 400, bad);
  assert.equal((await call('PUT', '/api/topology/name', { node: `s:${ids['hnd-sw']}:ether99`, name: 'x' })).status, 404);
  assert.equal((await call('PUT', '/api/topology/name', { node, name: ' Boiler house ' }, siteAdmin)).status, 204);
  const n = (await map(viewer)).nodes.find((x) => x.key === node);
  assert.deepEqual([n.own, n.name], ['Boiler house', 'hnd-far']);
  assert.equal((await call('GET', `/api/devices/${ids['hnd-far']}`)).body.name, 'hnd-far');
  const log = (await call('GET', '/api/activity?limit=50')).body;
  const done = log.map((e) => e.action);
  for (const a of ['map-line', 'map-line-deleted', 'map-name']) assert.ok(done.includes(a), `${a} in the activity log: ${done}`);
});

test('queue 115: what is connected, the way to the router, what is lost', { timeout: 60000 }, async () => {
  const [sw, far, gw] = [ids['hnd-sw'], ids['hnd-far'], ids['hnd-gw']];
  assert.equal((await call('GET', `/api/topology/connected?device=${sw}`, undefined, viewer)).status, 403);
  assert.equal((await call('GET', `/api/topology/connected?device=${ids['hnd-b']}`, undefined, operator)).status, 403);
  assert.equal((await call('GET', '/api/topology/connected?device=x')).status, 400);
  const c = await waitFor(async () => { const r = (await call('GET', `/api/topology/connected?device=${sw}`, undefined, operator)).body; return r.ports.some((p) => p.things.length) ? r : null; }, 40000, 400);
  assert.deepEqual(c.cables.map((e) => [e.to, !!e.drawnByHand]).sort(), [['Boiler house', true], ['hnd-gw', false]]);
  const slot = c.ports.find((p) => p.things.length);
  const one = (await call('GET', `/api/topology/connected?device=${sw}&port=${encodeURIComponent(slot.port)}`, undefined, operator)).body;
  assert.deepEqual(one.ports.map((p) => p.port), [slot.port]);
  assert.ok(one.cables.every((e) => e.port === slot.port));
  assert.equal((await call('GET', `/api/topology/connected?device=${sw}&port=ether99`)).status, 404);

  const way = (await call('GET', `/api/topology/path?device=${far}`, undefined, viewer)).body;
  assert.deepEqual([way.from, way.whole, way.steps.map((s) => s.deviceId)], ['Boiler house', true, [far, sw, gw]]);
  assert.equal(way.steps[0].next.drawnByHand, true);
  assert.equal(way.steps[0].next.port, 'ether1');
  assert.ok(!way.steps[1].next.drawnByHand && !way.steps[2].next);
  const mac = slot.things[0].mac;
  assert.equal((await call('GET', `/api/topology/path?mac=${mac}`, undefined, viewer)).status, 403);
  assert.equal((await call('GET', `/api/topology/path?mac=${mac}`, undefined, bAdmin)).status, 404, 'of another site');
  const of = (await call('GET', `/api/topology/path?mac=${mac}`, undefined, operator)).body;
  assert.deepEqual([of.port, of.steps.map((s) => s.deviceId)], [slot.port, [sw, gw]]);
  for (const bad of ['', '?mac=12', `?mac=${mac}&device=${sw}`]) assert.equal((await call('GET', `/api/topology/path${bad}`)).status, 400, bad);

  assert.deepEqual((await call('GET', `/api/topology/lost?site=${site}`)).body, { devices: [], cables: [] });
  await tag('hnd-sw', ['switch', 'sim-link-hnd-gw', `sim-down-${hosts['hnd-sw']}`]);
  const lost = await waitFor(async () => { const r = (await call('GET', `/api/topology/lost?site=${site}`, undefined, viewer)).body; return r.devices.length && r.cables.length === 2 ? r : null; }, 30000, 300);
  assert.deepEqual(lost.devices.map((d) => [d.name, d.behind]), [['hnd-sw', undefined]]);
  assert.deepEqual(lost.cables.map((x) => !!x.drawnByHand).sort(), [false, true]);
  assert.equal((await call('GET', `/api/topology/path?device=${far}`)).body.broken, 'hnd-sw');
  assert.equal((await call('GET', `/api/topology/lost?site=${site}`, undefined, bAdmin)).status, 403);
  await tag('hnd-sw', ['switch', 'sim-link-hnd-gw']);
});

test('queue 115: the MCP tools answer with the rights of the key', { timeout: 30000 }, async () => {
  assert.equal((await call('PUT', '/api/settings', { values: { 'integrations.mcp': 'on' } })).status, 200);
  const key = async (role, siteIds) => (await call('POST', '/api/keys', { name: `hnd-${role}-${siteIds}`, role, allSites: false, siteIds })).body.key;
  const ask = async (k, name, args) => {
    const r = await fetch(`${srv.base}/mcp`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${k}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) });
    const { result } = await r.json();
    return { bad: result.isError, text: result.content[0].text };
  };
  const [mine, low, theirs] = [await key('operator', [site]), await key('viewer', [site]), await key('operator', [other])];
  const c = await ask(mine, 'connected_to', { device: ids['hnd-sw'] });
  assert.ok(!c.bad && JSON.parse(c.text).cables.some((e) => e.to === 'hnd-gw'), c.text);
  assert.ok((await ask(low, 'connected_to', { device: ids['hnd-sw'] })).bad);
  assert.equal(JSON.parse((await ask(low, 'path_to', { device: ids['hnd-far'] })).text).steps.length, 3);
  for (const [tool, args] of [['connected_to', { device: ids['hnd-sw'] }], ['path_to', { device: ids['hnd-far'] }], ['lost_on_map', { site: String(site) }]]) {
    const r = await ask(theirs, tool, args);
    assert.ok(r.bad && !/hnd-(gw|sw|far)|Boiler/.test(r.text), `${tool}: ${r.text}`);
  }
  assert.ok(!/hnd-(gw|sw|far)|Boiler/.test((await ask(theirs, 'lost_on_map', {})).text));
});

test('queue 114: once Mayak sees a cable between the two, the drawn line steps aside', { timeout: 40000 }, async () => {
  await tag('hnd-far', ['switch', 'sim-link-hnd-sw']);
  const top = await waitFor(async () => { const t = await map(); return between(t, 'hnd-sw', 'hnd-far')?.ports.some((p) => !p.hand) ? t : null; }, 30000, 300);
  assert.ok(between(top, 'hnd-sw', 'hnd-far').ports.every((p) => !p.hand));
  assert.deepEqual(top.covered.map((l) => l.id), [line]);
  assert.equal((await call('DELETE', `/api/topology/lines/${line}`, undefined, siteAdmin)).status, 204);
  assert.equal((await map()).covered, undefined);
  assert.equal((await call('DELETE', `/api/topology/lines/${line}`)).status, 404);
});
