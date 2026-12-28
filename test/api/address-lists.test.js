// Address-list thresholds (SPEC M17.6) on the simulator: the lists named in
// the setting alerts.address_lists are counted on every router; at or above
// the limit it is an alert (on the dashboard, told as metric.exceeded),
// under it again it recovers. A router tagged sim-big-list has 100 000
// entries in each list, the others a few dozen.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;
let id;
let host;
let recv;
const got = [];

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  const made = await call('POST', '/api/devices', root, { name: 'al-gw', host: '10.95.0.1', enabled: false, username: 'admin', password: 'Stored-Pass-1' });
  id = made.body.id;
  host = hostFor(id, 95, writable);
  assert.equal((await call('PUT', `/api/devices/${id}`, root, { name: 'al-gw', host, enabled: true, password: 'Stored-Pass-1', tags: ['sim-big-list'] })).status, 200);
  assert.equal((await call('POST', '/api/webhooks', root, { name: 'm', format: 'json', url: `http://127.0.0.1:${recv.address().port}/m`, events: ['metric.exceeded', 'metric.recovered'] })).status, 201);
});
after(async () => { await srv.stop(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const listAlert = async () => (await call('GET', '/api/alerts', root)).body.find((a) => a.deviceId === id && a.metric === 'addrlist:mayak-blocklist');

test('M17.6: the setting is checked and kept in its own form', async () => {
  for (const bad of ['blocklist', 'a b=1', 'x=0', 'x=10000001', 'x=1, x=2']) {
    assert.equal((await call('PUT', '/api/settings', root, { values: { 'alerts.address_lists': bad } })).status, 400, bad);
  }
  const r = await call('PUT', '/api/settings', root, { values: { 'alerts.address_lists': ' mayak-blocklist = 50000 ,ddos=7' } });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.settings.find((s) => s.key === 'alerts.address_lists').value, 'mayak-blocklist=50000, ddos=7');
});

test('M17.6: at or above the limit an alert, told once; under it again, recovered', { timeout: 40000 }, async () => {
  const a = await waitFor(listAlert, 15000, 300);
  assert.deepEqual([a.value, a.threshold], [100000, 50000]);
  await waitFor(() => got.find((e) => e.event === 'metric.exceeded' && e.data.metric === 'addrlist:mayak-blocklist') || null, 10000, 200);
  const ex = got.find((e) => e.data.metric === 'addrlist:mayak-blocklist');
  assert.match(ex.summary, /: address list mayak-blocklist: 100000 entries — at or above 50000$/);
  assert.equal(got.filter((e) => e.event === 'metric.exceeded' && e.data.metric === 'addrlist:mayak-blocklist').length, 1);

  assert.equal((await call('PUT', `/api/devices/${id}`, root, { name: 'al-gw', host, tags: [] })).status, 200);
  await waitFor(async () => !(await listAlert()) || null, 15000, 300);
  await waitFor(() => got.find((e) => e.event === 'metric.recovered' && e.data.metric === 'addrlist:mayak-blocklist') || null, 10000, 200);
  // ddos=7: a few dozen entries on any router — an alert; switched off, it ends
  await waitFor(async () => (await call('GET', '/api/alerts', root)).body.some((x) => x.metric === 'addrlist:ddos') || null, 15000, 300);
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'alerts.address_lists': '' } })).status, 200);
  await waitFor(async () => !(await call('GET', '/api/alerts', root)).body.some((x) => x.metric.startsWith('addrlist:')) || null, 15000, 300);
});

test('M17.6: a device\'s own lists - a list counted only there, a global list stopped there', { timeout: 60000 }, async () => {
  for (const bad of [{ 'addrlist:bad name': 5 }, { 'addrlist:x': -1 }, { 'addrlist:x': 10000001 }, { 'addrlist:': 5 },
    Object.fromEntries(Array.from({ length: 21 }, (_, i) => [`addrlist:l${i}`, 5]))]) {
    const r = await call('PUT', `/api/devices/${id}`, root, { name: 'al-gw', host, thresholds: bad });
    assert.equal(r.status, 400, `${JSON.stringify(bad).slice(0, 60)}: ${r.text}`);
  }
  // a second router, without lists of its own
  const other = (await call('POST', '/api/devices', root, { name: 'al-sw', host: '10.96.0.1', enabled: false, username: 'admin', password: 'Stored-Pass-1' })).body.id;
  const otherHost = hostFor(other, 96, writable);
  assert.equal((await call('PUT', `/api/devices/${other}`, root, { name: 'al-sw', host: otherHost, enabled: true, password: 'Stored-Pass-1' })).status, 200);

  // port-scan=5 on al-gw only: an alert there and nowhere else
  assert.equal((await call('PUT', `/api/devices/${id}`, root, { name: 'al-gw', host, thresholds: { cpu: 95, 'addrlist:port-scan': 5 } })).status, 200);
  const alerts = async () => (await call('GET', '/api/alerts', root)).body;
  await waitFor(async () => (await alerts()).some((a) => a.deviceId === id && a.metric === 'addrlist:port-scan') || null, 15000, 300);
  assert.equal((await call('GET', `/api/devices/${id}`, root)).body.thresholds['addrlist:port-scan'], 5);

  // ddos=7 globally, 0 on al-gw: al-sw raises it, al-gw does not
  assert.equal((await call('PUT', `/api/devices/${id}`, root, { name: 'al-gw', host, thresholds: { 'addrlist:port-scan': 5, 'addrlist:ddos': 0 } })).status, 200);
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'alerts.address_lists': 'ddos=7' } })).status, 200);
  await waitFor(async () => (await alerts()).some((a) => a.deviceId === other && a.metric === 'addrlist:ddos') || null, 15000, 300);
  await new Promise((r) => setTimeout(r, 2500)); // two more polls of al-gw
  const now = await alerts();
  assert.ok(!now.some((a) => a.deviceId === id && a.metric === 'addrlist:ddos'), 'stopped on al-gw, raised there anyway');
  assert.ok(!now.some((a) => a.deviceId === other && a.metric === 'addrlist:port-scan'), 'a list of al-gw counted on al-sw');

  // its own list removed: its alert ends
  assert.equal((await call('PUT', `/api/devices/${id}`, root, { name: 'al-gw', host, thresholds: {} })).status, 200);
  await waitFor(async () => !(await alerts()).some((a) => a.deviceId === id && a.metric === 'addrlist:port-scan') || null, 15000, 300);
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'alerts.address_lists': '' } })).status, 200);
});
