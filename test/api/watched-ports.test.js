// Watched ports (queue 90, SPEC M4.1) on the simulator: admins choose
// interfaces on a device; the webhooks hear port.down and port.up, with the
// hold; a restart of Mayak loses nothing and repeats nothing; a port that is
// an uplink too is told once.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, tempDataDir, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let recv; let srv; let root; let dev;
const got = [];
const dataDir = tempDataDir();
const start = async () => { srv = await startServer({ MONITOR_INTERVAL_MS: '1000' }, { dataDir }); };
const restart = async () => { await srv.stop({ keepData: true }); await start(); root = (await login(srv.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken; };
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });
const save = async (over) => { const r = await call('PUT', `/api/devices/${dev.id}`, root, { name: dev.name, host: dev.host, ...over }); assert.equal(r.status, 200, r.text); };
const device = async (token = root) => (await call('GET', `/api/devices/${dev.id}`, token)).body;
const port = async (name) => (await device()).interfaces.find((i) => i.name === name);
const watch = (names, token = root) => call('PUT', `/api/devices/${dev.id}/ports`, token, { watch: names });
const told = (path) => got.filter((e) => e.path === path && e.device?.id === dev.id).map((e) => `${e.event} ${e.data.interface}`);
const polls = (n) => new Promise((r) => setTimeout(r, n * 1200));

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push({ ...JSON.parse(body), path: req.url }); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  await start();
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: 'wp-sw', host: '10.94.0.1', enabled: false, siteId: hq, tags: [], username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  // a simulated switch of 26 ports: ether1 (the uplink) to ether10 run, ether11 does not
  dev = { id: made.body.id, name: 'wp-sw', host: hostFor(made.body.id, 94, (s) => writable(s) && s % 6 === 2) };
  await save({ enabled: true, password: 'Stored-Pass-1' });
  await waitFor(async () => ((await device()).interfaces.length > 20) || null, 20000, 200);
  const url = `http://127.0.0.1:${recv.address().port}`;
  for (const [path, more] of [['/now', {}], ['/held', { holdOfflineS: 60 }], ['/both', { more: ['uplink.down', 'uplink.up'] }]]) {
    const r = await call('POST', '/api/webhooks', root, { name: path, format: 'json', url: url + path, events: ['port.down', 'port.up', ...(more.more || [])], ...(more.holdOfflineS ? more : {}) });
    assert.equal(r.status, 201, r.text);
  }
});
after(async () => { await srv.stop(); recv.close(); });

test('queue 90: admins choose the ports; names the router does not have are refused', async () => {
  createUser(srv, { username: 'wp-view', password: 'View-Pass-1234', role: 'viewer' });
  createUser(srv, { username: 'wp-oper', password: 'Oper-Pass-1234', role: 'operator' });
  const viewer = (await login(srv.base, 'wp-view', 'View-Pass-1234')).accessToken;
  const operator = (await login(srv.base, 'wp-oper', 'Oper-Pass-1234')).accessToken;
  assert.deepEqual((await device(viewer)).watchedPorts, []);
  assert.equal((await watch(['ether3'], viewer)).status, 403);
  assert.equal((await watch(['ether3'], operator)).status, 403);
  assert.equal((await watch(['ether99'])).status, 400);
  assert.equal((await call('PUT', `/api/devices/${dev.id}/ports`, root, {})).status, 400);
  assert.equal((await call('PUT', '/api/devices/999999/ports', root, { watch: [] })).status, 404);
  const ok = await watch(['ether3', 'ether11', 'ether3']);
  assert.equal(ok.status, 200, ok.text);
  assert.deepEqual(ok.body.watched, ['ether3', 'ether11']);
  assert.deepEqual((await device(viewer)).watchedPorts, ['ether3', 'ether11']);
  assert.match(JSON.stringify((await call('GET', '/api/activity?action=device-ports')).body), /watched: ether3, ether11/);
});

test('queue 90: a watched port that goes down and comes up is told, others are not; a short break is held back', { timeout: 60000 }, async () => {
  await polls(2);
  assert.deepEqual(told('/now'), [], 'choosing tells nothing, not even of a port that is down');
  await save({ tags: ['sim-port-down-ether3', 'sim-port-down-ether4'] });
  await waitFor(() => told('/now').length || null, 15000, 100);
  const down = got.find((e) => e.path === '/now');
  assert.match(down.summary, /^wp-sw \(10\.94\.\d+\.\d+\): port ether3 is down$/);
  assert.deepEqual(down.data, { interface: 'ether3', comment: '', gone: false, disabled: false, uplink: false });
  await save({ tags: [] });
  await waitFor(() => told('/now').length >= 2 || null, 15000, 100);
  await polls(2);
  assert.deepEqual(told('/now'), ['port.down ether3', 'port.up ether3']);
  assert.deepEqual(told('/held'), [], 'back within the hold time: neither is told');
});

test('queue 90: a port that went down while Mayak was stopped is told after the start, once', { timeout: 90000 }, async () => {
  got.length = 0;
  await save({ enabled: false });
  await polls(1);
  await save({ enabled: false, tags: ['sim-port-down-ether3'] }); // what the router will answer next time
  await restart();
  assert.equal((await port('ether3')).running, true, 'as last read, before the stop');
  await save({ enabled: true });
  await waitFor(() => told('/now').length || null, 20000, 100);
  await polls(2);
  assert.deepEqual(told('/now'), ['port.down ether3']);
  // stopped and started again with the port still down: nothing new
  await restart();
  await polls(3);
  assert.deepEqual(told('/now'), ['port.down ether3']);
  assert.equal((await port('ether3')).running, false);
});

test('queue 90: a watched port that is an uplink is told once, as the uplink where that is taken', { timeout: 120000 }, async () => {
  await save({ tags: [] });
  await waitFor(() => told('/now').includes('port.up ether3') || null, 15000, 100);
  assert.equal((await watch(['ether1'])).status, 200);
  await polls(2);
  got.length = 0;
  await save({ tags: ['sim-uplink-down'] });
  await waitFor(() => (told('/now').length && told('/both').length) || null, 15000, 100);
  await polls(2);
  assert.deepEqual(told('/now'), ['port.down ether1']);
  assert.deepEqual(told('/both'), ['uplink.down ether1']);
  assert.equal(got.find((e) => e.path === '/now').data.uplink, true);
  await save({ tags: [] });
  await waitFor(() => (told('/both').length >= 2 && told('/now').length >= 2) || null, 15000, 100);

  // it goes down while Mayak is stopped: told as the uplink there too (queue 95)
  got.length = 0;
  await save({ enabled: false });
  await polls(1);
  await save({ enabled: false, tags: ['sim-uplink-down'] });
  await restart();
  await save({ enabled: true });
  await waitFor(() => told('/both').length || null, 20000, 100);
  await polls(2);
  assert.deepEqual(told('/both'), ['uplink.down ether1']);
  assert.deepEqual(told('/now'), ['port.down ether1']);

  assert.equal((await watch([])).status, 200);
  got.length = 0;
  await save({ tags: [] });
  await waitFor(() => told('/both').length || null, 15000, 100);
  assert.deepEqual(told('/both'), ['uplink.up ether1']);
  assert.deepEqual(told('/now'), [], 'no longer watched');
});
