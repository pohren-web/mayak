// Device-mode "flagged" (SPEC M9.3) on the simulator: a router tagged
// sim-flagged is read as flagged — on the device, in the dashboard's summary
// and rows — and the webhooks hear device.flagged once, not at every poll.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';
import { hostFor, writable } from '../helpers/mock.js';

let recv;
const got = [];
let srv;
let root;
const lab = {};

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hook = await call('POST', '/api/webhooks', root, { name: 'flags', format: 'json', url: `http://127.0.0.1:${recv.address().port}/flags`, events: ['device.flagged'] });
  assert.equal(hook.status, 201, hook.text);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  for (const [name, tags] of [['fl-bad', ['sim-flagged']], ['fl-good', []]]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.89.0.1', enabled: false, siteId: hq, tags, username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    const host = hostFor(made.body.id, 89, writable);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
    lab[name] = made.body.id;
  }
});
after(async () => { await srv.stop(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const device = async (name) => (await call('GET', `/api/devices/${lab[name]}`, root)).body;

test('a flagged router: on the device, in the dashboard, told once to the webhooks', { timeout: 30000 }, async () => {
  await waitFor(async () => ((await device('fl-bad')).device_flagged === true) || null, 15000, 250);
  await waitFor(async () => ((await device('fl-good')).device_flagged === false) || null, 15000, 250);

  const dash = (await call('GET', '/api/dashboard', root)).body;
  assert.equal(dash.summary.flagged, 1);
  const rows = dash.grouped.flatMap((g) => g.devices);
  assert.equal(rows.find((d) => d.name === 'fl-bad').device_flagged, true);
  assert.equal(rows.find((d) => d.name === 'fl-good').device_flagged, false);

  await waitFor(() => got.length || null, 10000, 200);
  await new Promise((r) => setTimeout(r, 3000)); // three more polls: still flagged, not told again
  assert.equal(got.length, 1, JSON.stringify(got.map((e) => e.device.name)));
  assert.deepEqual([got[0].event, got[0].device.name], ['device.flagged', 'fl-bad']);
  assert.match(got[0].summary, /^fl-bad \(.+\): RouterOS flagged this router \(device-mode\)/);
});
