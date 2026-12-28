// Port speeds (queue 41-42) on the simulator: a simulated router's uplink
// (ether1, "WAN uplink") runs at 1G, at 100M when tagged sim-uplink-slow.
// The fleet report lists it below its usual speed, a webhook is told
// port.speed both ways; ports at 10/100 Mbit/s are listed, others are not;
// a user who does not see the site sees none of it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, waitFor, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let recv;
const got = [];
let srv;
let root;
let id;
let host;
let hq;
const NAME = 'speed-gw';

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: NAME, host: '10.93.0.1', enabled: false, siteId: hq, tags: [], username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  host = hostFor(id, 93, writable);
  assert.equal((await call('PUT', `/api/devices/${id}`, root, { name: NAME, host, enabled: true, password: 'Stored-Pass-1' })).status, 200);
  const hook = await call('POST', '/api/webhooks', root, { name: 'speed', format: 'json', url: `http://127.0.0.1:${recv.address().port}/p`,
    events: ['port.speed'] });
  assert.equal(hook.status, 201, hook.text);
});
after(async () => { await srv.stop(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const setTags = async (tags) => { const r = await call('PUT', `/api/devices/${id}`, root, { name: NAME, host, tags }); assert.equal(r.status, 200, r.text); };
const report = async () => {
  const r = await call('GET', '/api/devices/port-speeds', root);
  assert.equal(r.status, 200, r.text);
  return r.body.rows.filter((x) => x.deviceId === id);
};
const ether1 = async () => (await call('GET', `/api/devices/${id}`, root)).body.interfaces?.find((i) => i.name === 'ether1');

test('queue 41: the report lists slow ports only; strict query', async () => {
  await waitFor(async () => (await ether1())?.speed === '1G', 15000, 300);
  const rows = await report();
  assert.ok(!rows.some((r) => r.port === 'ether1'), 'an uplink at its usual speed is not listed');
  for (const r of rows) {
    assert.ok(r.mbps <= 100 && r.slow, JSON.stringify(r));
    assert.equal(r.device, NAME);
    assert.equal(r.siteId, hq);
    assert.equal(r.site, 'HQ');
  }
  assert.equal((await call('GET', '/api/devices/port-speeds?siteId=1', root)).status, 400);
  assert.equal((await call('GET', '/api/devices/port-speeds')).status, 401);
});

test('queue 41-42: an uplink fallen to 100M is listed and told; back to 1G is told', { timeout: 40000 }, async () => {
  await setTags(['sim-uplink-slow']);
  const row = await waitFor(async () => (await report()).find((r) => r.port === 'ether1'), 15000, 300);
  assert.deepEqual([row.speed, row.usual, row.uplink, row.slow, row.comment], ['100M', '1G', true, true, 'WAN uplink']);
  assert.equal((await report())[0].port, 'ether1', 'uplinks first');
  const ev = await waitFor(() => got.find((e) => e.event === 'port.speed' && e.data.to === '100M'), 10000, 200);
  assert.deepEqual([ev.data.interface, ev.data.from, ev.data.slower], ['ether1', '1G', true]);
  assert.match(ev.summary, /^speed-gw \([^)]+\): uplink ether1 \(WAN uplink\) runs at 100M now \(was 1G\)$/);

  // queue 45: the dashboard and the log digest raise it, until acknowledged at this speed
  const dash = async () => (await call('GET', '/api/dashboard', root)).body;
  const digest = async () => (await call('GET', `/api/logs/digest?device=${id}`, root)).body;
  const slowItem = (v) => v.devices[0]?.problems.find((x) => x.kind === 'slow-uplink');
  const raised = await dash();
  assert.deepEqual(raised.slowUplinks.map((x) => [x.deviceId, x.port, x.speed, x.usual, x.ackRef]), [[id, 'ether1', '100M', '1G', 'ether1 at 100M']]);
  const item = slowItem(await digest());
  assert.deepEqual([item?.title, item?.key, item?.lines], ['uplink ether1 (WAN uplink) runs at 100M now, below its usual 1G', 'ether1 at 100M', []]);
  assert.deepEqual(item.args, { port: 'ether1 (WAN uplink)', speed: '100M', usual: '1G' });
  assert.ok((await digest()).sites[0].items.some((x) => x.kind === 'slow-uplink' && x.title === 'uplinks below their usual speed on 1 router'));
  const ack = (body) => call('POST', '/api/acks', root, { kind: 'uplink-speed', deviceIds: [id], reason: 'cable ordered', days: 3, ...body });
  assert.equal((await ack({})).status, 400, 'which uplink');
  assert.equal((await ack({ ref: 'ether1 at 10M' })).status, 200);
  assert.equal((await dash()).slowUplinks.length, 1, 'acknowledged at another speed: still raised');
  assert.equal((await ack({ ref: 'ether1 at 100M' })).status, 200);
  const acked = await dash();
  assert.deepEqual(acked.slowUplinks, []);
  assert.equal(acked.summary.attention, raised.summary.attention - 1);
  assert.equal(acked.summary.attentionAcked, raised.summary.attentionAcked + 1);
  assert.equal(slowItem(await digest()), undefined);

  await setTags([]);
  const back = await waitFor(() => got.find((e) => e.event === 'port.speed' && e.data.to === '1G'), 15000, 200);
  assert.equal(back.data.slower, false);
  await waitFor(async () => !(await report()).some((r) => r.port === 'ether1'), 15000, 300);
  assert.equal(got.filter((e) => e.event === 'port.speed').length, 2, 'each change told once');
});

test('queue 41: a viewer of another site sees none of its ports', async () => {
  createUser(srv, { username: 'speeds-north', password: 'North-View-Pass-1', role: 'viewer', sites: ['BRANCH-NORTH'] });
  const t = (await login(srv.base, 'speeds-north', 'North-View-Pass-1')).accessToken;
  const r = await call('GET', '/api/devices/port-speeds', t);
  assert.equal(r.status, 200, r.text);
  assert.ok(!r.body.rows.some((x) => x.deviceId === id), JSON.stringify(r.body.rows));
  // queue 45: nor on the dashboard or in the digest
  await setTags(['sim-uplink-slow']);
  await call('DELETE', '/api/acks', root, { kind: 'uplink-speed', deviceId: id, ref: 'ether1 at 100M' });
  await waitFor(async () => (await call('GET', '/api/dashboard', root)).body.slowUplinks.some((x) => x.deviceId === id), 15000, 300);
  assert.deepEqual((await call('GET', '/api/dashboard', t)).body.slowUplinks, []);
  assert.ok(!(await call('GET', '/api/logs/digest', t)).body.devices.some((x) => x.deviceId === id));
});
