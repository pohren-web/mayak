// Metric threshold alerts (SPEC M3.7) on the simulator: global limits on the
// Settings page, a device's own limits (0 = off), N samples in a row before
// an alert fires and before it recovers, the active alerts per user scope,
// and the webhook events metric.exceeded / metric.recovered.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let recv;
const got = [];
let srv;
let root;
let dev; // { id, name, host }

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: 'al-a', host: '10.91.0.1', enabled: false, siteId: hq, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  const host = hostFor(made.body.id, 91, writable);
  assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name: 'al-a', host, enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
  dev = { id: made.body.id, name: 'al-a', host };
  await waitFor(async () => ((await call('GET', `/api/devices/${dev.id}`, root)).body.status === 'online') || null, 20000, 300);
  const hook = await call('POST', '/api/webhooks', root, { name: 'alerts', format: 'json', url: `http://127.0.0.1:${recv.address().port}/alerts`,
    events: ['metric.exceeded', 'metric.recovered'] });
  assert.equal(hook.status, 201, hook.text);
});
after(async () => { await srv.stop(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const setLimits = (thresholds) => call('PUT', `/api/devices/${dev.id}`, root, { name: dev.name, host: dev.host, thresholds });

test('global limits on the Settings page: CPU and RAM 90 %, temperature off, 3 samples; checked', async () => {
  const view = (await call('GET', '/api/settings', root)).body;
  const find = (k) => view.settings.find((x) => x.key === k);
  assert.deepEqual(['alerts.cpu', 'alerts.memory', 'alerts.temperature', 'alerts.samples'].map((k) => find(k).value), ['90', '90', '0', '3']);
  for (const values of [{ 'alerts.cpu': 101 }, { 'alerts.samples': 0 }, { 'alerts.temperature': -1 }]) {
    assert.equal((await call('PUT', '/api/settings', root, { values })).status, 400, JSON.stringify(values));
  }
});

test("a device's own limits: checked; shown with the device", async () => {
  for (const bad of [{ cpu: 101 }, { temperature: 151 }, { disk: 5 }, { memory: -1 }]) {
    assert.equal((await setLimits(bad)).status, 400, JSON.stringify(bad));
  }
  assert.equal((await setLimits({ cpu: 95, temperature: 0 })).status, 200);
  assert.deepEqual((await call('GET', `/api/devices/${dev.id}`, root)).body.thresholds, { cpu: 95, temperature: 0 });
  assert.equal((await setLimits({})).status, 200);
  assert.deepEqual((await call('GET', `/api/devices/${dev.id}`, root)).body.thresholds, {});
});

test('RAM above its limit for 3 samples fires; back under it for 3 samples recovers — listed meanwhile, per scope', { timeout: 60000 }, async () => {
  // the simulator's RAM sits between 20 and 80 %: 5 % is always above, 99 % never
  assert.equal((await setLimits({ memory: 5 })).status, 200);
  await waitFor(() => got.some((e) => e.event === 'metric.exceeded') || null, 20000, 200);
  const ex = got.find((e) => e.event === 'metric.exceeded');
  assert.deepEqual([ex.device.name, ex.data.metric, ex.data.threshold, ex.data.samples], ['al-a', 'memory', 5, 3]);
  assert.match(ex.summary, /^al-a \(.+\): RAM \d+ % — above 5 % for 3 samples in a row$/);

  const list = (await call('GET', '/api/alerts', root)).body;
  assert.deepEqual(list.map((a) => [a.deviceName, a.metric, a.threshold]), [['al-a', 'memory', 5]]);
  assert.deepEqual((await call('GET', `/api/alerts?device=${dev.id}`, root)).body.length, 1);
  assert.equal((await call('GET', '/api/alerts?device=x', root)).status, 400);
  assert.equal((await call('GET', '/api/alerts?all=1', root)).status, 400);
  createUser(srv, { username: 'nils-viewer', password: 'Viewer-Pass-1234', role: 'viewer', sites: ['BRANCH-NORTH'] });
  const nils = (await login(srv.base, 'nils-viewer', 'Viewer-Pass-1234')).accessToken;
  assert.deepEqual((await call('GET', '/api/alerts', nils)).body, [], 'an alert of a site he does not see');
  assert.equal(got.filter((e) => e.event === 'metric.exceeded').length, 1, 'fired once, not at every sample');

  assert.equal((await setLimits({ memory: 99 })).status, 200);
  await waitFor(() => got.some((e) => e.event === 'metric.recovered') || null, 20000, 200);
  const rec = got.find((e) => e.event === 'metric.recovered');
  assert.deepEqual([rec.data.metric, rec.data.threshold], ['memory', 99]);
  assert.match(rec.summary, /^al-a \(.+\): RAM \d+ % — back at or under 99 %$/);
  assert.deepEqual((await call('GET', '/api/alerts', root)).body, []);

  // switched off while on: it ends at once, saying why
  assert.equal((await setLimits({ memory: 5 })).status, 200);
  await waitFor(() => got.filter((e) => e.event === 'metric.exceeded').length === 2 || null, 20000, 200);
  assert.equal((await setLimits({ memory: 0 })).status, 200);
  await waitFor(() => got.filter((e) => e.event === 'metric.recovered').length === 2 || null, 10000, 200);
  assert.equal(got.filter((e) => e.event === 'metric.recovered')[1].data.reason, 'the threshold was switched off');
  assert.deepEqual((await call('GET', '/api/alerts', root)).body, []);
});
