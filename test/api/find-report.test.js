// Queue 74 (where is it: a MAC, an address or a name over the routers a user
// sees) and queue 76 (a month on one page), on the simulator.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv; let root; let gw; let sw; let far; let viewer; let operator; let scoped;
const THING = '00005E005377';
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });
const find = (q, token = root, more = '') => call('GET', `/api/find?q=${encodeURIComponent(q)}${more}`, token);

async function add(name, siteId, net, tags) {
  const made = await call('POST', '/api/devices', root, { name, host: `10.${net}.0.1`, enabled: false, siteId, tags, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  const host = hostFor(made.body.id, net, writable);
  assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host, enabled: true, tags })).status, 200);
  return { id: made.body.id, name, host, siteId };
}

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  const site = async (name) => (await call('POST', '/api/sites', root, { name })).body.id;
  const [a, b] = [await site('Find-A'), await site('Find-B')];
  gw = await add('find-gw', a, 94, ['sim-wifi']);
  sw = await add('find-sw', a, 95, [`sim-host-${THING}`]);
  far = await add('find-far', b, 96, [`sim-host-${THING}`]);
  createUser(srv, { username: 'fi-view', password: 'View-Pass-1234', role: 'viewer' });
  createUser(srv, { username: 'fi-oper', password: 'Oper-Pass-1234', role: 'operator' });
  createUser(srv, { username: 'fi-scoped', password: 'Scop-Pass-1234', role: 'operator', sites: ['Find-A'] });
  viewer = (await login(srv.base, 'fi-view', 'View-Pass-1234')).accessToken;
  operator = (await login(srv.base, 'fi-oper', 'Oper-Pass-1234')).accessToken;
  scoped = (await login(srv.base, 'fi-scoped', 'Scop-Pass-1234')).accessToken;
  await waitFor(async () => (await call('GET', '/api/devices')).body.filter((d) => d.name.startsWith('find-') && d.status === 'online').length === 3, 20000, 200);
});
after(() => srv.stop());

test('queue 74: a MAC in any writing, by a part of it, and the port it is on', async () => {
  for (const q of ['00:00:5E:00:53:77', '00-00-5e-00-53-77', '0000.5e00.5377', THING, '53:77']) {
    const r = await find(q, operator);
    assert.equal(r.status, 200, r.text);
    assert.deepEqual([r.body.results.length, r.body.asked, r.body.skipped.length, r.body.more], [1, 3, 0, false], q);
    const x = r.body.results[0];
    assert.deepEqual([x.mac, x.found, x.seen.length], ['00:00:5E:00:53:77', true, 2]);
    assert.deepEqual(x.seen.map((s) => [s.device, s.kind, s.interface, s.others]), [['find-far', 'port', 'ether5', 0], ['find-sw', 'port', 'ether5', 0]]);
  }
});

test('queue 74: an address and a name lead to the MAC and its port; a whole address is only that one', async () => {
  const leases = (await call('GET', `/api/devices/${gw.id}/config/dhcp`)).body.tables.find((x) => x.name === 'Leases').rows;
  const nas = leases.find((l) => l['host-name'] === 'nas');
  const r = (await find(nas.address)).body.results;
  assert.equal(r.length, 1);
  assert.deepEqual([r[0].mac, r[0].names, r[0].addresses, r[0].seen.map((s) => s.kind)], [nas['mac-address'], ['nas'], [nas.address], ['port', 'arp', 'lease']]);
  assert.equal(r[0].seen[0].interface, 'ether3');
  // the simulator gives every router leases of the same names: one result a MAC
  const named = (await find('LAPTOP-anna')).body.results;
  assert.equal(new Set(named.map((x) => x.mac)).size, named.length);
  assert.ok(named.length >= 1 && named.every((x) => x.names.includes('laptop-anna')));
  assert.deepEqual((await find('no-such-thing-here')).body.results, []);
});

test('queue 74: a Wi-Fi client is found at its radio', async () => {
  const w = await waitFor(async () => (await call('GET', `/api/devices/${gw.id}`)).body.wifi, 15000, 200);
  const c = w.clients[0];
  const x = (await find(c.mac)).body.results[0];
  assert.deepEqual([x.found, x.seen[0].kind, x.seen[0].device, x.seen[0].interface, x.seen[0].ssid], [true, 'wifi', 'find-gw', c.interface, c.ssid]);
});

test('queue 74: only the routers of the user, a paused one is not asked, one site at will', async () => {
  const mine = (await find(THING, scoped)).body;
  assert.deepEqual([mine.asked, mine.results[0].seen.map((s) => s.device)], [2, ['find-sw']]);
  assert.doesNotMatch(JSON.stringify(mine), /find-far|Find-B/);
  assert.equal((await find(THING, root, `&site=${far.siteId}`)).body.asked, 1);
  assert.equal((await call('POST', `/api/devices/${far.id}/pause`, root, {})).status, 200);
  const r = (await find(THING)).body;
  assert.deepEqual([r.asked, r.skipped.map((s) => s.device), r.results[0].seen.length], [2, ['find-far'], 1]);
  assert.match(r.skipped[0].why, /not contacted/);
});

test('queue 74: who may, and what is refused', async () => {
  assert.equal((await find(THING, viewer)).status, 403);
  assert.equal((await http(srv.base, 'GET', `/api/find?q=${THING}`)).status, 401);
  for (const bad of ['', 'ab', 'x'.repeat(65)]) assert.equal((await find(bad)).status, 400, bad);
  assert.equal((await find(THING, root, '&site=x')).status, 400);
  assert.equal((await find(THING, root, '&fresh=1')).status, 400);
  // the text of a search is no area a tab may read
  assert.equal((await call('GET', `/api/devices/${gw.id}/config/find`)).status, 404);
});

test('queue 76: the report of a month: this one, another one, only the own sites', async () => {
  const r = await call('GET', '/api/report', viewer);
  assert.equal(r.status, 200, r.text);
  const now = new Date();
  assert.equal(r.body.month, `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`);
  assert.deepEqual([r.body.routersAll, r.body.percent, r.body.outages, r.body.versions, r.body.configs], [3, 100, [], [], []]);
  assert.equal((await call('GET', '/api/report', scoped)).body.routersAll, 2);
  assert.doesNotMatch((await call('GET', '/api/report', scoped)).text, /find-far|Find-B/);
  assert.deepEqual((await call('GET', '/api/report?month=2001-02')).body.percent, null);
  for (const bad of ['?month=2026', '?month=2026-13', '?year=2026']) assert.equal((await call('GET', `/api/report${bad}`)).status, 400, bad);
  assert.equal((await http(srv.base, 'GET', '/api/report')).status, 401);
});

test('queue 76: a changed configuration counts, the first backup does not', async () => {
  const backup = () => call('POST', `/api/devices/${sw.id}/backup`, root, {});
  assert.equal((await backup()).status, 200);
  assert.deepEqual((await call('GET', '/api/report')).body.configs, []);
  // the simulator writes the device's name into the export
  assert.equal((await call('PUT', `/api/devices/${sw.id}`, root, { name: 'find-sw2', host: sw.host, tags: [] })).status, 200);
  assert.equal((await backup()).status, 200);
  assert.deepEqual((await call('GET', '/api/report')).body.configs.map((c) => [c.device, c.times]), [['find-sw2', 1]]);
});
