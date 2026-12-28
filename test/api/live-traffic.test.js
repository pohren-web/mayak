// Live traffic on the device page (SPEC M3.8), on the simulator: the rates of
// every interface from two counter reads, one read of the router however
// many people watch, any role that sees the device, what is refused.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;
let id;
let viewer;
let north;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: 'live-gw', host: '10.95.0.1', enabled: false, siteId: hq, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  assert.equal((await call('PUT', `/api/devices/${id}`, root, { name: 'live-gw', host: hostFor(id, 95, writable), enabled: true, password: 'Stored-Pass-1' })).status, 200);
  await createUser(srv, { username: 'lena', password: 'Lena-Pass-12345', role: 'viewer' });
  await createUser(srv, { username: 'nord', password: 'Nord-Pass-12345', role: 'viewer', sites: ['BRANCH-NORTH'] });
  viewer = (await login(srv.base, 'lena', 'Lena-Pass-12345')).accessToken;
  north = (await login(srv.base, 'nord', 'Nord-Pass-12345')).accessToken;
});
after(async () => { await srv.stop(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const live = (token = viewer, qs = '') => call('GET', `/api/traffic/${id}/live${qs}`, token);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('M3.8: the first read has no rates, the next one has them for every port', { timeout: 20000 }, async () => {
  const a = await live();
  assert.equal(a.status, 200, a.text);
  assert.equal(a.body.interval, 2);
  assert.match(a.body.readAt, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);
  assert.ok(a.body.interfaces.length >= 2, JSON.stringify(a.body));
  assert.ok(a.body.interfaces.every((i) => i.rx_bps === null && i.tx_bps === null), 'a rate from one read');
  const names = a.body.interfaces.map((i) => i.name);
  assert.deepEqual(names, [...names].sort(), 'sorted by name');
  await sleep(2000);
  const b = await live();
  assert.equal(b.status, 200, b.text);
  const e1 = b.body.interfaces.find((i) => i.name === 'ether1');
  assert.ok(e1 && e1.rx_bps > 1e5 && e1.tx_bps > 0, JSON.stringify(e1)); // the simulated uplink is never idle
  assert.ok(b.body.interfaces.every((i) => typeof i.rx_bps === 'number' && i.rx_bps >= 0), JSON.stringify(b.body));
});

test('M3.8: two people watching cost one read of the router', { timeout: 20000 }, async () => {
  await sleep(1600);
  const [x, y] = await Promise.all([live(viewer), live(root)]);
  assert.equal(x.status, 200, x.text);
  assert.deepEqual(x.body, y.body, 'the second one was not answered from the same read');
  const again = await live(root);
  assert.deepEqual(again.body, x.body, 'read again within 1.5 s');
});

test('M3.8: who sees the device may watch it; what is refused', { timeout: 20000 }, async () => {
  assert.equal((await live(north)).status, 403, 'a viewer of another site (as GET /api/devices/{id})');
  assert.equal((await live(viewer, '?x=1')).status, 400);
  assert.equal((await call('GET', '/api/traffic/999999/live', viewer)).status, 404);
  assert.equal((await call('GET', '/api/traffic/abc/live', viewer)).status, 404);
  assert.equal((await call('POST', `/api/devices/${id}/pause`, root, { seconds: 3600 })).status, 200);
  await sleep(1600);
  assert.equal((await live(root)).status, 409, 'a paused device is not contacted');
  assert.equal((await call('POST', `/api/devices/${id}/resume`, root)).status, 200);
  assert.equal((await call('GET', `/api/traffic/${id}/live`, undefined)).status, 401);
});
