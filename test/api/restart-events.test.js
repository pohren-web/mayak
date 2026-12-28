// What happens on the routers while Mayak is stopped (queue 95, SPEC M17.2,
// M10) on the simulator: an uplink, a tunnel, a BGP session and a silent
// provider that changed meanwhile are told by the first poll after the
// start, once; what did not change is not told, and neither is a router read
// for the first time.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, tempDataDir, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD, allowWrites } from '../helpers/server.js';
import { hostFor, writable } from '../helpers/mock.js';

let recv; let srv; let root; let dev;
const got = [];
const dataDir = tempDataDir();
const CALM = ['sim-wireguard', 'sim-ipsec', 'sim-bgp'];
const start = async () => { srv = await startServer({ MONITOR_INTERVAL_MS: '1000' }, { dataDir }); };
const call = (method, url, body) => http(srv.base, method, url, { token: root, body });
const save = async (over) => { const r = await call('PUT', `/api/devices/${dev.id}`, { name: dev.name, host: dev.host, ...over }); assert.equal(r.status, 200, r.text); };
const device = async () => (await call('GET', `/api/devices/${dev.id}`)).body;
const uplink = async () => (await call('GET', `/api/devices/${dev.id}/uplinks`)).body.uplinks?.[0];
const told = () => got.map((e) => e.event).sort();
const polls = (n) => new Promise((r) => setTimeout(r, n * 1200));
// the routers change while Mayak is stopped: the device is switched off, its
// answers changed, Mayak started again and the device polled again
const whileStopped = async (tags) => {
  await save({ enabled: false });
  await polls(1);
  got.length = 0;
  await save({ enabled: false, tags });
  await srv.stop({ keepData: true });
  await start();
  root = (await login(srv.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
  await save({ enabled: true });
};

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  await start();
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  const hook = await call('POST', '/api/webhooks', { name: 'restart', format: 'json', url: `http://127.0.0.1:${recv.address().port}/r`,
    events: ['uplink.down', 'uplink.up', 'uplink.address', 'uplink.silent', 'uplink.answers', 'tunnel.down', 'tunnel.up', 'bgp.down', 'bgp.up', 'bgp.reset'] });
  assert.equal(hook.status, 201, hook.text);
  const made = await call('POST', '/api/devices', { name: 're-gw', host: '10.95.0.1', enabled: false, siteId: hq, tags: CALM, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  await allowWrites(srv.base, root, made.body.id);
  dev = { id: made.body.id, name: 're-gw', host: hostFor(made.body.id, 95, writable) };
  await save({ enabled: true, password: 'Stored-Pass-1' });
  const tunnels = (await waitFor(async () => { const s = (await call('GET', `/api/devices/${dev.id}/state`)).body; return s.tunnels?.length ? s : null; }, 20000, 200)).tunnels;
  const r = await call('PUT', `/api/devices/${dev.id}/tunnels`, { watch: tunnels.filter((x) => x.up).map((x) => x.id) });
  assert.equal(r.status, 200, r.text);
  await waitFor(async () => (await device()).bgp?.[0]?.established || null, 20000, 200);
});
after(async () => { await srv.stop(); recv.close(); });

test('queue 95: a router read for the first time, and a stop during which nothing changed, tell nothing', { timeout: 60000 }, async () => {
  await polls(2);
  assert.deepEqual(told().filter((e) => e !== 'bgp.up'), []);
  await whileStopped(CALM);
  await waitFor(async () => (await device()).status === 'online' || null, 20000, 200);
  await polls(3);
  assert.deepEqual(told().filter((e) => e !== 'bgp.reset'), [], 'the simulated BGP session starts anew with the simulator');
});

test('queue 95: an uplink and tunnels that went down while Mayak was stopped are told after the start, once; so is their return', { timeout: 90000 }, async () => {
  await whileStopped([...CALM, 'sim-uplink-down', 'sim-tunnel-down']);
  await waitFor(() => told().filter((e) => e !== 'bgp.reset').length >= 3 || null, 20000, 100);
  await polls(2);
  assert.deepEqual(told().filter((e) => !e.startsWith('bgp.')), ['tunnel.down', 'tunnel.down', 'uplink.down']);

  await whileStopped([...CALM, 'sim-uplink-down', 'sim-tunnel-down']);
  await polls(4);
  assert.deepEqual(told().filter((e) => !e.startsWith('bgp.')), [], 'still down: told before the stop');

  await whileStopped(CALM);
  await waitFor(() => told().filter((e) => !e.startsWith('bgp.')).length >= 3 || null, 20000, 100);
  await polls(2);
  assert.deepEqual(told().filter((e) => !e.startsWith('bgp.')), ['tunnel.up', 'tunnel.up', 'uplink.up']);
});

test('queue 95: a BGP session that was down before the stop and works after it is told', { timeout: 60000 }, async () => {
  const run = await call('POST', '/api/commands/runs', { command: '/routing bgp connection disable to-isp', deviceIds: [dev.id], confirm: true, checkReachable: false });
  assert.equal(run.status, 201, run.text);
  await waitFor(async () => (await device()).bgp?.[0]?.established === false || null, 20000, 200);
  await whileStopped(CALM); // the simulator starts with the session up
  await waitFor(() => told().includes('bgp.up') || null, 20000, 100);
  await polls(2);
  assert.deepEqual(told(), ['bgp.up']);
});

test('queue 95: a provider that fell silent while Mayak was stopped is told', { timeout: 60000 }, async () => {
  assert.equal((await call('PUT', '/api/settings', { values: { 'uplinks.probe_targets': '1.1.1.1' } })).status, 200);
  await waitFor(async () => (await uplink())?.probe?.state === 'answers' || null, 20000, 200);
  await whileStopped([...CALM, 'sim-silent-uplink']);
  await waitFor(() => told().includes('uplink.silent') || null, 20000, 100);
  await polls(2);
  assert.deepEqual(told().filter((e) => e.startsWith('uplink.')), ['uplink.silent']);
});
