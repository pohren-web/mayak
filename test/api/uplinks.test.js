// Uplinks (SPEC M17.2) on the simulator: ether1 of every simulated router
// has the comment "WAN uplink" and an address; tagged sim-uplink-down it
// stops running, tagged sim-uplink-addr2 it gets another address. The device
// page lists the uplinks with their traffic over 24 hours and 7 days, summed
// per hour from the counters; admins pick them by hand (a Mayak setting, not
// a router change); the words of the comment are a setting; the webhooks
// hear uplink.down, uplink.up and uplink.address.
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
const NAME = 'up-gw';

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push({ ...JSON.parse(body), path: req.url }); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: NAME, host: '10.91.0.1', enabled: false, siteId: hq, tags: [], username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  host = hostFor(id, 91, writable);
  assert.equal((await call('PUT', `/api/devices/${id}`, root, { name: NAME, host, enabled: true, password: 'Stored-Pass-1' })).status, 200);
  const hook = await call('POST', '/api/webhooks', root, { name: 'uplinks', format: 'json', url: `http://127.0.0.1:${recv.address().port}/up`,
    events: ['uplink.down', 'uplink.up', 'uplink.address'] });
  assert.equal(hook.status, 201, hook.text);
  const held = await call('POST', '/api/webhooks', root, { name: 'uplinks held', format: 'json', url: `http://127.0.0.1:${recv.address().port}/held`,
    events: ['uplink.down', 'uplink.up', 'uplink.address'], holdOfflineS: 60 });
  assert.equal(held.status, 201, held.text);
});
after(async () => { await srv.stop(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const uplinks = async (token = root) => (await call('GET', `/api/devices/${id}/uplinks`, token)).body;
const setTags = async (tags) => { const r = await call('PUT', `/api/devices/${id}`, root, { name: NAME, host, tags }); assert.equal(r.status, 200, r.text); };

test('M17.2: an interface whose comment names the provider is an uplink, with state, address and traffic', { timeout: 30000 }, async () => {
  const v = await waitFor(async () => {
    const x = await uplinks();
    return x.uplinks?.[0]?.day?.coveredSeconds >= 2 ? x : null;
  }, 20000, 300);
  assert.equal(v.picked, null);
  assert.equal(v.words, 'WAN, ISP');
  assert.equal(v.uplinks.length, 1);
  const u = v.uplinks[0];
  assert.deepEqual([u.name, u.comment, u.running, u.present], ['ether1', 'WAN uplink', true, true]);
  assert.match(u.addresses[0], /^198\.51\.100\.\d+\/30$/);
  assert.ok(u.day.rxBytes + u.day.txBytes > 0, JSON.stringify(u.day)); // the simulated rate may be 0 one way
  assert.ok(u.day.rxAvgBps + u.day.txAvgBps > 0 && u.day.rxPeakBps >= u.day.rxAvgBps && u.day.txPeakBps >= u.day.txAvgBps, JSON.stringify(u.day));
  assert.ok(u.week.rxBytes >= u.day.rxBytes && u.week.txBytes >= u.day.txBytes);
  assert.ok(u.hours.length >= 1 && u.hours.at(-1).rxBytes + u.hours.at(-1).txBytes > 0, JSON.stringify(u.hours));
  // the rate of each hour for the charts (M17.2): its average over the polled seconds, and its peak
  const h = u.hours.at(-1);
  assert.ok(h.coveredSeconds > 0 && h.rxAvgBps > 0 && h.rxPeakBps >= h.rxAvgBps * 0.5, JSON.stringify(h));
  assert.ok(Math.abs(h.rxAvgBps - (h.rxBytes * 8) / h.coveredSeconds) < 1e-6, 'the average is bytes over the seconds polled');
  const d = (await call('GET', `/api/devices/${id}`, root)).body;
  const e1 = d.interfaces.find((i) => i.name === 'ether1');
  assert.deepEqual([e1.comment, e1.uplink], ['WAN uplink', true]);
  assert.equal(d.interfaces.find((i) => i.name === 'ether2').uplink, false);
});

test('M17.2: down, up and another address are told to the webhooks, each once', { timeout: 60000 }, async () => {
  const kinds = (path = '/up') => got.filter((e) => e.device?.id === id && e.path === path).map((e) => e.event);
  await setTags(['sim-uplink-down']);
  await waitFor(() => kinds().includes('uplink.down') || null, 15000, 200);
  const down = got.find((e) => e.event === 'uplink.down');
  assert.equal(down.data.interface, 'ether1');
  assert.match(down.summary, /uplink ether1 \(WAN uplink\) is down$/);
  assert.equal((await uplinks()).uplinks[0].running, false);
  await setTags([]);
  await waitFor(() => kinds().includes('uplink.up') || null, 15000, 200);
  await setTags(['sim-uplink-addr2']);
  await waitFor(() => kinds().includes('uplink.address') || null, 15000, 200);
  const moved = got.find((e) => e.event === 'uplink.address');
  assert.deepEqual(moved.data.addresses, ['198.51.100.254/30']);
  assert.match(moved.summary, /has another address: 198\.51\.100\.254\/30 \(was 198\.51\.100\.\d+\/30\)$/);
  await new Promise((r) => setTimeout(r, 2500)); // a few more polls: nothing new
  assert.deepEqual(kinds(), ['uplink.down', 'uplink.up', 'uplink.address']);
  // held back for 60 s: a link back within the hold tells neither (as an offline router, M10)
  assert.deepEqual(kinds('/held'), ['uplink.address']);
  await setTags([]);
});

test('M17.2: admins pick uplinks by hand (activity log); viewers only read; the comment words are a setting', { timeout: 60000 }, async () => {
  await createUser(srv, { username: 'vera', password: 'Vera-Pass-12345', role: 'viewer' });
  const vera = (await login(srv.base, 'vera', 'Vera-Pass-12345')).accessToken;
  assert.equal((await uplinks(vera)).uplinks.length, 1);
  assert.equal((await call('PUT', `/api/devices/${id}/uplinks`, vera, { interfaces: ['ether2'] })).status, 403);

  const r = await call('PUT', `/api/devices/${id}/uplinks`, root, { interfaces: ['ether2', 'lte9'] });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.body.picked, ['ether2', 'lte9']);
  const picked = await waitFor(async () => {
    const x = await uplinks();
    return x.uplinks.map((u) => u.name).join() === 'ether2,lte9' ? x : null;
  }, 15000, 300);
  assert.equal(picked.uplinks.find((u) => u.name === 'lte9').present, false, 'a picked name that is not on the router');
  assert.equal((await call('PUT', `/api/devices/${id}/uplinks`, root, { interfaces: ['a\nb'] })).status, 400);
  assert.equal((await call('PUT', `/api/devices/${id}/uplinks`, root, { interfaces: null })).status, 200);
  await waitFor(async () => ((await uplinks()).uplinks.map((u) => u.name).join() === 'ether1') || null, 15000, 300);
  const log = (await call('GET', '/api/activity?limit=200', root)).body.filter((a) => a.action === 'device-uplinks');
  assert.ok(log.some((a) => /picked: ether2, lte9/.test(a.detail)) && log.some((a) => /by comment/.test(a.detail)), JSON.stringify(log));

  assert.equal((await call('PUT', '/api/settings', root, { values: { 'uplinks.words': 'a b' } })).status, 400);
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'uplinks.words': ' isp , provider ' } })).status, 200);
  const st = (await call('GET', '/api/settings', root)).body.settings.find((s) => s.key === 'uplinks.words');
  assert.deepEqual([st.value, st.kind], ['isp, provider', 'text']);
  await waitFor(async () => ((await uplinks()).uplinks.length === 0) || null, 15000, 300); // "WAN uplink" has neither word now
  assert.equal((await call('DELETE', '/api/settings/uplinks.words', root)).status, 200);
  await waitFor(async () => ((await uplinks()).uplinks.length === 1) || null, 15000, 300);
});
