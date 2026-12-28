// The state of the router itself on the simulator (queue 63-66): flash
// memory, clock, DHCP pools as alerts with their own limits; the accounts on
// the routers, for admins only; tunnels - which are watched is chosen on the
// device - told by the webhooks, with the hold.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let recv; let srv; let root; let dev; let viewer; let operator;
const got = [];
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });
const setTags = async (tags) => { const r = await call('PUT', `/api/devices/${dev.id}`, root, { name: dev.name, host: dev.host, tags }); assert.equal(r.status, 200, r.text); };
const state = async (token = root) => (await call('GET', `/api/devices/${dev.id}/state`, token)).body;
const alerts = async () => Object.fromEntries((await call('GET', `/api/alerts?device=${dev.id}`)).body.map((a) => [a.metric, a]));
const told = (path, event) => got.filter((e) => e.path === path && e.event === event && e.device?.id === dev.id);

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push({ ...JSON.parse(body), path: req.url }); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: 'rs-gw', host: '10.93.0.1', enabled: false, siteId: hq, tags: [], username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  dev = { id: made.body.id, name: 'rs-gw', host: hostFor(made.body.id, 93, writable) };
  assert.equal((await call('PUT', `/api/devices/${dev.id}`, root, { name: dev.name, host: dev.host, enabled: true, password: 'Stored-Pass-1', username: 'mayak-poll', tags: ['sim-wireguard', 'sim-ipsec'] })).status, 200);
  const url = `http://127.0.0.1:${recv.address().port}`;
  for (const [path, more] of [['/now', {}], ['/held', { holdOfflineS: 60 }]]) {
    const r = await call('POST', '/api/webhooks', root, { name: path, format: 'json', url: url + path, events: ['metric.exceeded', 'metric.recovered', 'tunnel.down', 'tunnel.up'], ...more });
    assert.equal(r.status, 201, r.text);
  }
  createUser(srv, { username: 'rs-view', password: 'View-Pass-1234', role: 'viewer' });
  createUser(srv, { username: 'rs-oper', password: 'Oper-Pass-1234', role: 'operator' });
  viewer = (await login(srv.base, 'rs-view', 'View-Pass-1234')).accessToken;
  operator = (await login(srv.base, 'rs-oper', 'Oper-Pass-1234')).accessToken;
  await waitFor(async () => (await state()).tunnels, 20000, 200);
});
after(async () => { await srv.stop(); recv.close(); });

test('queue 63-66: the state as last read; the accounts for admins only; no password anywhere', async () => {
  const s = await state();
  assert.ok(s.storage.free > 0 && s.storage.total > s.storage.free, JSON.stringify(s.storage));
  assert.deepEqual([s.storage.badBlocks, s.clock.ntpEnabled, s.clock.ntpStatus], [0, true, 'synchronized']);
  assert.ok(Math.abs(s.clock.offset) <= 1);
  assert.equal(s.pools[0].name, 'dhcp-lan');
  assert.deepEqual(s.tunnels.map((x) => [x.kind, x.name, x.up]), [['wireguard', 'branch-1', true], ['wireguard', 'admin phone', false], ['ipsec', 'to the warehouse', true]]);
  assert.deepEqual(s.watched, []);
  assert.deepEqual(s.accounts.map((a) => a.name), ['mayak-poll', 'netadmin']);
  assert.doesNotMatch(JSON.stringify(s), /password|private|preshared/i);
  for (const token of [viewer, operator]) {
    const r = await state(token);
    assert.ok(r.storage && !('accounts' in r) && !('accountsAt' in r), JSON.stringify(r));
  }
  assert.equal((await call('GET', '/api/devices/999999/state')).status, 404);
  assert.deepEqual(await alerts(), {}, 'a router in order raises nothing');
});

test('queue 63, 65: little flash memory, a wrong clock, a full pool: alerts, told and ended', { timeout: 60000 }, async () => {
  await setTags(['sim-wireguard', 'sim-ipsec', 'sim-storage-low', 'sim-clock-off', 'sim-pool-full']);
  const raised = await waitFor(async () => { const a = await alerts(); return a.storage && a.clock && a['pool:dhcp-lan'] ? a : null; }, 20000, 200);
  assert.deepEqual([raised.storage.value, raised.storage.threshold], [212, 512]);
  assert.deepEqual([raised.clock.value, raised.clock.threshold], [-754, 60]);
  assert.deepEqual([raised['pool:dhcp-lan'].value, raised['pool:dhcp-lan'].threshold], [95, 90]);
  await waitFor(() => told('/now', 'metric.exceeded').length >= 3, 10000, 100);
  const text = told('/now', 'metric.exceeded').map((e) => e.summary).sort().join('\n');
  assert.match(text, /clock 754 s behind — more than 60 s off/);
  assert.match(text, /DHCP pool dhcp-lan: 95 % in use/);
  assert.match(text, /free storage 212 KiB — under the limit of 512 KiB/);
  // a limit of its own, and one switched off
  const own = await call('PUT', `/api/devices/${dev.id}`, root, { name: dev.name, host: dev.host, thresholds: { storage: 128, clock: 0, pool: 97 } });
  assert.equal(own.status, 200, own.text);
  await waitFor(async () => Object.keys(await alerts()).length === 0, 20000, 200);
  await waitFor(() => told('/now', 'metric.recovered').length >= 3, 10000, 100);
  for (const bad of [{ storage: -1 }, { clock: 86401 }, { pool: 101 }, { 'pool:dhcp-lan': 50 }]) {
    assert.equal((await call('PUT', `/api/devices/${dev.id}`, root, { name: dev.name, host: dev.host, thresholds: bad })).status, 400, JSON.stringify(bad));
  }
  assert.equal((await call('PUT', `/api/devices/${dev.id}`, root, { name: dev.name, host: dev.host, thresholds: {} })).status, 200);
  await setTags(['sim-wireguard', 'sim-ipsec']);
});

test('queue 66: the tunnels watched are chosen by admins; ids the router does not have are refused', async () => {
  const [wg, , ipsec] = (await state()).tunnels;
  const put = (watch, token = root) => call('PUT', `/api/devices/${dev.id}/tunnels`, token, { watch });
  assert.equal((await put([wg.id], viewer)).status, 403);
  assert.equal((await put([wg.id], operator)).status, 403);
  assert.equal((await put(['wg-ffffffffffff'])).status, 400);
  assert.equal((await call('PUT', `/api/devices/${dev.id}/tunnels`, root, {})).status, 400);
  const ok = await put([wg.id, ipsec.id, wg.id]);
  assert.equal(ok.status, 200, ok.text);
  assert.deepEqual(ok.body.watched, [wg.id, ipsec.id]);
  const log = (await call('GET', '/api/activity?action=device-tunnels')).body;
  assert.match(JSON.stringify(log), /watched: branch-1, to the warehouse/);
});

test('queue 66: a watched tunnel that stops and works again is told; a short break is held back', { timeout: 60000 }, async () => {
  await setTags(['sim-wireguard', 'sim-ipsec', 'sim-tunnel-down']);
  await waitFor(() => told('/now', 'tunnel.down').length >= 2, 20000, 100);
  const down = told('/now', 'tunnel.down');
  assert.deepEqual(down.map((e) => e.data.tunnel).sort(), ['branch-1', 'to the warehouse'], 'the phone is not watched');
  assert.match(down.find((e) => e.data.kind === 'ipsec').summary, /tunnel to the warehouse \(IPsec, 10\.98\.1\.0\/24 → 10\.98\.2\.0\/24\) is down/);
  await setTags(['sim-wireguard', 'sim-ipsec']);
  await waitFor(() => told('/now', 'tunnel.up').length >= 2, 20000, 100);
  assert.deepEqual(got.filter((e) => e.path === '/held' && e.event.startsWith('tunnel.')), [], 'back within the hold time: neither is told');
});

test('queue 71: the tunnels of the fleet; several watched at once by admins, all or none', { timeout: 60000 }, async () => {
  const mine = async (token = root) => (await call('GET', '/api/tunnels', token)).body.filter((x) => x.deviceId === dev.id);
  const list = await mine(viewer);
  assert.deepEqual(list.map((x) => [x.device, x.site, x.status, x.name, x.gone]), ['branch-1', 'admin phone', 'to the warehouse'].map((n) => ['rs-gw', 'HQ', 'online', n, false]));
  const down = list.find((x) => x.name === 'branch-1');
  assert.ok(down.up && down.lastDown > 0 && down.since > down.lastDown, 'it was down in the test before');
  assert.equal(list.find((x) => x.name === 'admin phone').lastDown, null, 'never seen to change');
  const watch = (on, ids, token = root) => call('POST', '/api/tunnels/watch', token, { watch: on, tunnels: ids.map((id) => ({ deviceId: dev.id, id })) });
  const all = list.map((x) => x.id);
  assert.equal((await watch(true, all, operator)).status, 403);
  assert.equal((await watch(false, all)).status, 200);
  assert.deepEqual((await mine()).map((x) => x.watched), [false, false, false]);
  assert.equal((await watch(true, [...all, 'wg-ffffffffffff'])).status, 400);
  assert.deepEqual((await mine()).map((x) => x.watched), [false, false, false], 'one is wrong: none is watched');
  const r = await watch(true, all);
  assert.equal(r.status, 200, r.text);
  assert.ok(r.body.filter((x) => x.deviceId === dev.id).every((x) => x.watched));
  assert.deepEqual((await state()).watched.toSorted(), all.toSorted());
  for (const bad of [{}, { watch: true }, { watch: true, tunnels: [] }, { tunnels: [{ deviceId: dev.id, id: all[0] }] }, { watch: true, tunnels: [{ deviceId: dev.id, id: all[0], x: 1 }] }]) {
    assert.equal((await call('POST', '/api/tunnels/watch', root, bad)).status, 400, JSON.stringify(bad));
  }
  assert.equal((await call('POST', '/api/tunnels/watch', root, { watch: true, tunnels: [{ deviceId: 999999, id: 'x' }] })).status, 404);
});

test('queue 72: the history of the flash memory and the pools', async () => {
  const get = (q = '', token = viewer) => call('GET', `/api/devices/${dev.id}/state/history${q}`, token);
  for (const [q, step] of [['', 1], ['?range=30d', 1], ['?range=1y', 24]]) {
    const v = (await get(q)).body;
    assert.deepEqual(v.series.map((x) => [x.name, x.stepHours, x.runsOut]), [['', step, null], ['dhcp-lan', step, null]], 'an hour of history is no trend');
  }
  const [flash, pool] = (await get()).body.series;
  assert.ok(flash.points.length >= 1 && flash.points[0].value > 0 && flash.points[0].value < flash.total);
  assert.ok(pool.points.some((p) => p.value === 95), 'the fullest of the hour');
  assert.equal((await get('?range=7d')).status, 400);
  assert.equal((await call('GET', '/api/devices/999999/state/history')).status, 404);
  const sensors = (await call('GET', `/api/metrics/${dev.id}/available`)).body;
  assert.ok(!sensors.some((m) => /flash|pool/.test(m)), sensors.join());
});

test('queue 64: accounts worth a look on the Security page, for admins; acknowledged with a reason', { timeout: 60000 }, async () => {
  const mine = async (token = root) => (await call('GET', `/api/security?device=${dev.id}`, token)).body;
  assert.deepEqual((await mine()).accounts, [], 'names are not checked, full rights only from an address');
  await setTags(['sim-accounts']);
  const list = await waitFor(async () => { const a = (await mine()).accounts; return a.length ? a : null; }, 20000, 200);
  assert.deepEqual(list.map((a) => [a.account.name, a.problems]), [['admin', ['default-name', 'unlimited']]]);
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'security.router_accounts': 'netadmin' } })).status, 200);
  const v = await mine();
  assert.equal(v.accountsExpected, 1);
  assert.deepEqual(v.accounts.map((a) => [a.account.name, a.problems]),
    [['admin', ['default-name', 'unexpected', 'unlimited']], ['contractor', ['unexpected']]], 'not Mayak\'s own, not a disabled one');
  const row = v.accounts[1];
  assert.equal((await mine(operator)).accounts, null);
  assert.equal((await call('POST', '/api/acks', operator, { kind: 'router-account', deviceIds: [dev.id], ref: row.ackRef, reason: 'x', days: 3 })).status, 403);
  const ack = await call('POST', '/api/acks', root, { kind: 'router-account', deviceIds: [dev.id], ref: row.ackRef, reason: 'works until March', days: 30 });
  assert.equal(ack.status, 200, ack.text);
  assert.deepEqual((await mine()).accounts.map((a) => a.account.name), ['admin']);
  for (const url of ['/api/acks', '/api/security']) {
    assert.match((await call('GET', url)).text, /contractor/);
    assert.doesNotMatch((await call('GET', url, operator)).text, /contractor/, `${url}: account names are for admins`);
  }
});
