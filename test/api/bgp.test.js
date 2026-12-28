// BGP sessions (SPEC M4.9) and their events (M10) on the simulator: a router
// tagged sim-bgp has a session "to-isp-1"; disabling its connection takes it
// down, enabling brings it back, both in one run resets it between two
// polls. The device page lists the sessions; webhooks hear bgp.down, bgp.up
// and bgp.reset.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';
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
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  for (const [name, tags] of [['bg-edge', ['sim-bgp']], ['bg-plain', []]]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.90.0.1', enabled: false, siteId: hq, tags, username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 90, writable);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
    lab[name] = made.body.id;
  }
  const hook = await call('POST', '/api/webhooks', root, { name: 'bgp', format: 'json', url: `http://127.0.0.1:${recv.address().port}/bgp`,
    events: ['bgp.down', 'bgp.up', 'bgp.reset'] });
  assert.equal(hook.status, 201, hook.text);
});
after(async () => { await srv.stop(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const bgpOf = async (name) => (await call('GET', `/api/devices/${lab[name]}`, root)).body.bgp;
async function run(command) {
  const r = await call('POST', '/api/commands/runs', root, { command, deviceIds: [lab['bg-edge']], confirm: true, checkReachable: false });
  assert.equal(r.status, 201, r.text);
  await waitFor(async () => ((await call('GET', `/api/commands/runs/${r.body.id}`, root)).body.run.status !== 'running') || null, 20000, 200);
}
const events = () => got.map((e) => e.event);

test('the device page lists the sessions: established, with its peer and prefixes; none on a router without BGP', { timeout: 30000 }, async () => {
  const list = await waitFor(async () => { const b = await bgpOf('bg-edge'); return b && b.length ? b : null; }, 15000, 250);
  assert.equal(list.length, 1);
  const s = list[0];
  assert.deepEqual([s.name, s.remoteAddress, s.remoteAs, s.localAs, s.established, s.prefixes], ['to-isp-1', '192.0.2.254', '65001', '65000', true, 12]);
  assert.match(s.uptime, /^1d2h/);
  assert.deepEqual(await bgpOf('bg-plain'), []);
});

test('down, up again, and reset between two polls — each told once to the webhooks', { timeout: 90000 }, async () => {
  await waitFor(async () => ((await bgpOf('bg-edge'))[0]?.established) || null, 15000, 250);
  await new Promise((r) => setTimeout(r, 1500)); // a poll that read it established, as the base of the comparison

  await run('/routing bgp connection disable to-isp');
  await waitFor(() => events().includes('bgp.down') || null, 15000, 200);
  const down = got.find((e) => e.event === 'bgp.down');
  assert.deepEqual([down.device.name, down.data.session, down.data.remoteAddress, down.data.remoteAs], ['bg-edge', 'to-isp-1', '192.0.2.254', '65001']);
  assert.match(down.summary, /^bg-edge \(.+\): BGP session to-isp-1 \(192\.0\.2\.254, AS 65001\) is down$/);
  assert.equal((await bgpOf('bg-edge'))[0].established, false, 'still listed, not established');

  await run('/routing bgp connection enable to-isp');
  await waitFor(() => events().includes('bgp.up') || null, 15000, 200);
  assert.match(got.find((e) => e.event === 'bgp.up').summary, /is established$/);

  await new Promise((r) => setTimeout(r, 1500));
  await run('/routing bgp connection disable to-isp\n/routing bgp connection enable to-isp');
  await waitFor(() => events().includes('bgp.reset') || null, 15000, 200);
  assert.match(got.find((e) => e.event === 'bgp.reset').summary, /was reset \(up \d+s again\)$/);
  await new Promise((r) => setTimeout(r, 2000));
  assert.deepEqual(events(), ['bgp.down', 'bgp.up', 'bgp.reset'], 'each change told once');
});
