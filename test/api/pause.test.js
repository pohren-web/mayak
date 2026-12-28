// Pausing a device or a site (SPEC M16.2): a paused device is not polled and
// raises nothing; with a time it is polled again by itself; a site pause takes
// the devices polled now and a resume gives back only those — a device
// disabled by hand stays disabled. Admins only, strict input, activity log.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
let devices;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  devices = await waitFor(async () => {
    const list = (await http(srv.base, 'GET', '/api/devices', { token: root })).body;
    return list.every((d) => d.last_check || !d.enabled) ? list : null;
  }, 20000, 300);
});
after(() => srv.stop());

const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const get = async (id) => (await call('GET', `/api/devices/${id}`)).body;

test('a device paused for a time is not polled, and is polled again by itself', { timeout: 40000 }, async () => {
  const d = devices.find((x) => x.status === 'online');
  const r = await call('POST', `/api/devices/${d.id}/pause`, { seconds: 4 });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual([r.body.paused, r.body.enabled, r.body.status], [true, false, 'disabled']);
  assert.match(r.body.paused_until, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);
  const checked = r.body.last_check;
  await sleep(2500); // two polls of the others
  assert.equal((await get(d.id)).last_check, checked, 'a paused device was polled');
  const back = await waitFor(async () => { const x = await get(d.id); return x.status === 'online' && x.last_check !== checked ? x : null; }, 20000, 300);
  assert.deepEqual([back.paused, back.enabled, back.paused_until], [false, true, null]);
  const log = (await call('GET', '/api/activity')).text;
  assert.match(log, /device-pause/);
});

test('without a time: until resumed by hand; switching it on by hand ends the pause too', { timeout: 30000 }, async () => {
  const [a, b] = devices.filter((x) => x.status === 'online').slice(1, 3);
  const r = await call('POST', `/api/devices/${a.id}/pause`, {});
  assert.equal(r.status, 200, r.text);
  assert.deepEqual([r.body.paused, r.body.paused_until], [true, null]);
  await sleep(6000); // longer than the loop that ends timed pauses
  assert.equal((await get(a.id)).paused, true);
  const resumed = await call('POST', `/api/devices/${a.id}/resume`);
  assert.equal(resumed.status, 200, resumed.text);
  assert.deepEqual([resumed.body.paused, resumed.body.enabled], [false, true]);
  assert.equal((await call('POST', `/api/devices/${a.id}/resume`)).status, 409, 'not paused any more');

  assert.equal((await call('POST', `/api/devices/${b.id}/pause`, { seconds: 3600 })).status, 200);
  const on = await call('PUT', `/api/devices/${b.id}`, { name: b.name, host: b.host, enabled: true });
  assert.equal(on.status, 200, on.text);
  assert.deepEqual([on.body.paused, on.body.enabled, on.body.paused_until], [false, true, null]);
});

test('a site: its polled devices are paused; a device disabled by hand is not switched on by the resume', { timeout: 30000 }, async () => {
  const all = (await call('GET', '/api/devices')).body;
  const siteId = all.find((x) => x.site_id && all.filter((y) => y.site_id === x.site_id).length >= 3).site_id;
  const inSite = all.filter((x) => x.site_id === siteId);
  const off = inSite.find((x) => x.enabled);
  assert.equal((await call('PUT', `/api/devices/${off.id}`, { name: off.name, host: off.host, enabled: false })).status, 200);
  const polled = inSite.filter((x) => x.enabled && x.id !== off.id).length;

  const p = await call('POST', `/api/sites/${siteId}/pause`, { seconds: 3600 });
  assert.equal(p.status, 200, p.text);
  assert.equal(p.body.paused, polled);
  const now = (await call('GET', '/api/devices')).body;
  assert.ok(now.filter((x) => x.site_id === siteId).every((x) => !x.enabled), 'a device of a paused site is still polled');
  assert.ok(now.filter((x) => x.site_id !== siteId).some((x) => x.enabled), 'the pause reached another site');
  assert.equal(now.find((x) => x.id === off.id).paused, false, 'a device disabled by hand counts as paused');

  const r = await call('POST', `/api/sites/${siteId}/resume`);
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.resumed, polled);
  const after = (await call('GET', '/api/devices')).body;
  assert.equal(after.find((x) => x.id === off.id).enabled, false, 'the resume switched on a device disabled by hand');
  assert.match((await call('GET', '/api/activity')).text, /site-pause/);
  assert.equal((await call('POST', '/api/sites/999999/pause', {})).status, 404);
});

test('who may and what is accepted', async () => {
  const d = (await call('GET', '/api/devices')).body.find((x) => x.enabled);
  createUser(srv, { username: 'olga-operator', password: 'Operator-Pass-1234', role: 'operator' });
  const operator = (await login(srv.base, 'olga-operator', 'Operator-Pass-1234')).accessToken;
  assert.equal((await call('POST', `/api/devices/${d.id}/pause`, {}, operator)).status, 403);
  assert.equal((await call('POST', `/api/sites/${d.site_id}/pause`, {}, operator)).status, 403);
  assert.equal((await call('POST', `/api/devices/${d.id}/pause`, { seconds: 8 * 24 * 3600 })).status, 400, 'longer than a week');
  assert.equal((await call('POST', `/api/devices/${d.id}/pause`, { seconds: -1 })).status, 400);
  assert.equal((await call('POST', `/api/devices/${d.id}/pause`, { minutes: 5 })).status, 400, 'strict input');
  assert.equal((await call('POST', '/api/devices/999999/pause', {})).status, 404);
  const off = (await call('GET', '/api/devices')).body.find((x) => !x.enabled && !x.paused);
  if (off) assert.equal((await call('POST', `/api/devices/${off.id}/pause`, {})).status, 409, 'a disabled device has nothing to pause');
});

test('the end of a pause is not told to the webhooks as "device online"', { timeout: 60000 }, async () => {
  const http_ = await import('node:http');
  const got = [];
  const recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  try {
    const hook = await call('POST', '/api/webhooks', { name: 'pause', format: 'json', url: `http://127.0.0.1:${recv.address().port}/p`, events: ['device.online', 'device.offline'] });
    assert.equal(hook.status, 201, hook.text);
    const [a, b] = (await call('GET', '/api/devices')).body.filter((x) => x.status === 'online' && x.enabled).slice(-2);
    const online = (id) => waitFor(async () => ((await get(id)).status === 'online') || null, 20000, 300);

    assert.equal((await call('POST', `/api/devices/${a.id}/pause`, { seconds: 2 })).status, 200); // ends by itself
    assert.equal((await call('POST', `/api/devices/${b.id}/pause`, {})).status, 200);
    assert.equal((await call('POST', `/api/devices/${b.id}/resume`)).status, 200); // ended by hand
    await sleep(3000);
    await online(a.id);
    await online(b.id);
    // the hook works: its test delivery arrives
    assert.equal((await call('POST', `/api/webhooks/${hook.body.id}/test`, {})).status, 200);
    await waitFor(() => got.length || null, 10000, 200);
    await sleep(1500);
    assert.deepEqual(got.filter((e) => /^device\.(online|offline)$/.test(e.event) && [a.name, b.name].includes(e.device?.name)).map((e) => e.event), []);
  } finally { recv.close(); }
});

test('a paused site: a device added to it, copied in it or moved into it is paused too, until the same time', { timeout: 30000 }, async () => {
  const site = await call('POST', '/api/sites', { name: 'Pause works' });
  assert.equal(site.status, 201, site.text);
  const sid = site.body.id;
  const p = await call('POST', `/api/sites/${sid}/pause`, { seconds: 3600 }); // no devices yet: the site is paused all the same
  assert.equal(p.status, 200, p.text);
  const listed = (await call('GET', '/api/sites')).body.find((x) => x.id === sid);
  assert.equal(listed.paused, true);
  assert.match(listed.paused_until, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);

  const added = await call('POST', '/api/devices', { name: 'pause-added', host: '192.0.2.201', siteId: sid });
  assert.equal(added.status, 201, added.text);
  assert.deepEqual([added.body.paused, added.body.enabled, added.body.paused_until], [true, false, listed.paused_until], 'added to a paused site');
  const copy = await call('POST', `/api/devices/${added.body.id}/duplicate`, { name: 'pause-copy', host: '192.0.2.202' });
  assert.equal(copy.status, 201, copy.text);
  // a copy of a paused device: paused with the site, not left as a plain disabled one
  assert.equal((await get(copy.body.id)).paused, true, 'copied in a paused site');

  const other = devices.find((x) => x.enabled && x.site_id && x.site_id !== sid);
  const moved = await call('PUT', `/api/devices/${other.id}`, { name: other.name, host: other.host, siteId: sid });
  assert.equal(moved.status, 200, moved.text);
  assert.deepEqual([moved.body.paused, moved.body.enabled], [true, false], 'moved into a paused site');
  assert.match((await call('GET', '/api/activity')).text, /paused with its site/);

  const r = await call('POST', `/api/sites/${sid}/resume`);
  assert.equal(r.status, 200, r.text);
  assert.ok(r.body.resumed >= 2, r.text);
  assert.equal((await call('GET', '/api/sites')).body.find((x) => x.id === sid).paused, false);
  const later = await call('POST', '/api/devices', { name: 'pause-later', host: '192.0.2.203', siteId: sid });
  assert.deepEqual([later.body.paused, later.body.enabled], [false, true], 'the site was resumed: a new device is polled');
  // put the moved device back where it was, for the other tests
  assert.equal((await call('PUT', `/api/devices/${other.id}`, { name: other.name, host: other.host, siteId: other.site_id })).status, 200);
});

test('the end of a pause is told to the webhooks as device.resumed: by whom, or that its time ran out', { timeout: 60000 }, async () => {
  const http_ = await import('node:http');
  const got = [];
  const recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  try {
    assert.ok((await call('GET', '/api/webhooks')).body.events.some((e) => e.name === 'device.resumed'), 'the event is offered');
    const hook = await call('POST', '/api/webhooks', { name: 'resumed', format: 'json', url: `http://127.0.0.1:${recv.address().port}/r`, events: ['device.resumed'] });
    assert.equal(hook.status, 201, hook.text);
    const [a, b] = (await call('GET', '/api/devices')).body.filter((x) => x.enabled && !x.paused).slice(0, 2);
    assert.equal((await call('POST', `/api/devices/${a.id}/pause`, { seconds: 2 })).status, 200);
    assert.equal((await call('POST', `/api/devices/${b.id}/pause`, {})).status, 200);
    assert.equal((await call('POST', `/api/devices/${b.id}/resume`)).status, 200);
    const of = (name) => got.find((e) => e.event === 'device.resumed' && e.device?.name === name);
    await waitFor(() => (of(a.name) && of(b.name)) || null, 20000, 200);
    assert.deepEqual(of(b.name).data, { how: 'by hand', by: 'admin' });
    assert.match(of(b.name).summary, /pause ended by admin/);
    assert.deepEqual(of(a.name).data, { how: 'its time ran out' });
    assert.match(of(a.name).summary, /time ran out/);
  } finally { recv.close(); }
});

test('a site paused for a time is not paused any more when it ends: a device added then is polled', { timeout: 30000 }, async () => {
  const site = await call('POST', '/api/sites', { name: 'Pause ends' });
  const sid = site.body.id;
  assert.equal((await call('POST', `/api/sites/${sid}/pause`, { seconds: 2 })).status, 200);
  await waitFor(async () => (await call('GET', '/api/sites')).body.find((x) => x.id === sid).paused === false || null, 15000, 300);
  const d = await call('POST', '/api/devices', { name: 'pause-after-end', host: '192.0.2.204', siteId: sid });
  assert.deepEqual([d.body.paused, d.body.enabled], [false, true]);
});
