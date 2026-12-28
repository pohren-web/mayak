// Prometheus /metrics and the API description (SPEC M11). /metrics is off
// by default, always needs authentication, reads the database only, and a
// key limited to some sites sees only their devices.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

let srv;
let root;
const call = (method, path, token, body) => http(srv.base, method, path, { token, body });

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
});
after(() => srv?.stop());

const scrape = (token) => fetch(`${srv.base}/metrics`, { headers: token ? { authorization: `Bearer ${token}` } : {} });

test('M11: /metrics off by default, never without authentication', async () => {
  assert.equal((await scrape()).status, 401);
  const off = await scrape(root);
  assert.equal(off.status, 404);
  assert.match((await off.json()).error, /off/);
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'integrations.prometheus': 'on' } })).status, 200);
  assert.equal((await scrape()).status, 401, 'still needs a token when on');
});

test('M11: device and interface metrics, labelled; a site key sees its site only', { timeout: 30000 }, async () => {
  await call('PUT', '/api/settings', root, { values: { 'integrations.prometheus': 'on' } });
  const text = await waitFor(async () => {
    const r = await scrape(root);
    const t = await r.text();
    return r.status === 200 && /mayak_interface_rx_bps\{/.test(t) ? t : null;
  }, 20000, 500);
  assert.match(text, /^# TYPE mayak_device_up gauge$/m);
  // the simulator takes devices down now and then: the line is there, 0 or 1
  assert.match(text, /^mayak_device_up\{device="east-gw",host="192\.0\.2\.1",site="BRANCH-EAST"\} [01]$/m);
  assert.match(text, /^mayak_device_up\{[^}]+\} 1$/m, 'some device is up');
  for (const m of ['mayak_device_cpu_percent', 'mayak_device_memory_percent', 'mayak_device_uptime_seconds', 'mayak_interface_running', 'mayak_interface_tx_bps']) {
    assert.match(text, new RegExp(`^${m}\\{device="[^"]+",host="[^"]+",site="[^"]*"`, 'm'), m);
  }
  assert.match(text, /^mayak_build_info\{version="[^"]+"\} 1$/m);
  assert.doesNotMatch(text, /password|community/i);

  const sites = Object.fromEntries((await call('GET', '/api/sites', root)).body.map((s) => [s.name, s.id]));
  const key = (await call('POST', '/api/keys', root, { name: 'prom', role: 'viewer', allSites: false, siteIds: [sites['BRANCH-EAST']] })).body.key;
  const scoped = await (await scrape(key)).text();
  const devices = [...scoped.matchAll(/^mayak_device_up\{device="([^"]+)",host="[^"]+",site="([^"]*)"\}/gm)];
  assert.ok(devices.length > 0);
  for (const [, , site] of devices) assert.equal(site, 'BRANCH-EAST');
  assert.equal((await fetch(`${srv.base}/metrics?x=1`, { headers: { authorization: `Bearer ${key}` } })).status, 400);
});

test('M11: two devices with the same name and address are two series', { timeout: 30000 }, async () => {
  const add = async (extra) => (await call('POST', '/api/devices', root, { name: 'twin', host: '192.0.2.77', ...extra })).body.id;
  const one = await add({ method: 'ssh', username: 'x', password: 'y' });
  const two = await add({ method: 'snmp', snmpCommunity: 'c' });
  assert.ok(one < two);
  const twins = async () => {
    const samples = (await (await scrape(root)).text()).split('\n').filter((l) => l && !l.startsWith('#')).map((l) => l.slice(0, l.lastIndexOf(' ')));
    assert.equal(new Set(samples).size, samples.length, 'no series twice');
    return samples.filter((l) => l.startsWith('mayak_device_up{device="twin"'));
  };
  const second = `mayak_device_up{device="twin",host="192.0.2.77",site="",id="${two}"}`;
  assert.deepEqual((await twins()).sort(), [second, 'mayak_device_up{device="twin",host="192.0.2.77",site=""}'].sort());
  assert.equal((await call('PUT', `/api/devices/${one}`, root, { name: 'twin', host: '192.0.2.77', enabled: false })).status, 200);
  assert.deepEqual(await twins(), [second], 'a pause renames nobody');
});

test('M11: a device that is down gives up 0 and no interfaces of its last good poll', { timeout: 30000 }, async () => {
  const device = { name: 'falls', host: '192.0.2.78', username: 'x', password: 'y' };
  const id = (await call('POST', '/api/devices', root, device)).body.id;
  const lines = async () => (await (await scrape(root)).text()).split('\n').filter((l) => l.includes('device="falls"'));
  await waitFor(async () => (await lines()).some((l) => l.startsWith('mayak_interface_running')), 15000, 300);
  assert.equal((await call('PUT', `/api/devices/${id}`, root, { ...device, tags: ['sim-down-192.0.2.78'] })).status, 200);
  const left = await waitFor(async () => { const l = await lines(); return l.some((x) => x.startsWith('mayak_device_up') && x.endsWith(' 0')) ? l : null; }, 15000, 300);
  assert.equal(left.length, 1, left.join('\n'));
});

test('M11: the OpenAPI description lists the routes, needs a sign-in', async () => {
  assert.equal((await call('GET', '/api/openapi.json')).status, 401);
  const r = await call('GET', '/api/openapi.json', root);
  assert.equal(r.status, 200);
  assert.equal(r.body.openapi, '3.1.0');
  assert.ok(r.body.paths['/api/devices/{id}'].get);
  assert.deepEqual(r.body.paths['/api/health'].get.security, []);
  assert.ok(r.body.paths['/metrics'].get.responses['200'].content['text/plain']);
  assert.ok(Object.keys(r.body.paths).length > 80);
});
