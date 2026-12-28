// The update channel of a router (SPEC M6.9) on the simulator: changed with
// confirmation, read back from the router, kept with the previous one (undo);
// upgrades follow the channel the router installs from — a channel whose
// latest version is older than the installed one gives no upgrade (never a
// downgrade). Local stand-in for the upgrade server: stable 7.24.4, long-term 7.23.5.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable, readOnly } from '../helpers/mock.js';

let feedSrv;
let srv;
let root;
const lab = {};

before(async () => {
  feedSrv = http_.createServer((req, res) => {
    const m = /^\/routeros\/NEWESTa7\.(.+)$/.exec(req.url);
    const newest = { stable: '7.24.4 1789558341', 'long-term': '7.23.5 1789561155' };
    if (m && newest[m[1]]) res.end(`${newest[m[1]]}\n`);
    else { res.statusCode = 404; res.end(); }
  });
  await new Promise((r) => feedSrv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', ROUTEROS_FEED: 'on', ROUTEROS_FEED_URL: `http://127.0.0.1:${feedSrv.address().port}/routeros` });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  // 7.24.4 stable (the simulator's first version), writable / read-only stored account
  const stable724 = (s) => (s >>> 3) % 4 === 0;
  for (const [name, want] of [['ch-a', (s) => writable(s) && stable724(s)], ['ch-ro', (s) => readOnly(s) && stable724(s)]]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.97.0.1', enabled: false, siteId: hq, tags: ['ch'], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 97, want);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
    lab[name] = made.body.id;
  }
  await waitFor(async () => {
    const list = (await call('GET', '/api/devices', root)).body.filter((d) => d.tags.includes('ch'));
    return list.every((d) => d.status === 'online' && d.update_channel) || null;
  }, 20000, 300);
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 200);
});
after(async () => { await srv.stop(); feedSrv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const device = async (name) => (await call('GET', `/api/devices/${lab[name]}`, root)).body;
const row = async (name) => (await call('GET', '/api/upgrades', root)).body.devices.find((d) => d.name === name);
const put = (name, body, token = root) => call('PUT', `/api/devices/${lab[name]}/channel`, token, body);

test('who may, and what is refused before the router is asked', async () => {
  createUser(srv, { username: 'cora-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  const viewer = (await login(srv.base, 'cora-viewer', 'Viewer-Pass-1234')).accessToken;
  assert.equal((await put('ch-a', { channel: 'long-term', confirm: true }, viewer)).status, 403);
  const key = (await call('POST', '/api/keys', root, { name: 'ch-key', role: 'admin' })).body.key;
  assert.equal((await http(srv.base, 'PUT', `/api/devices/${lab['ch-a']}/channel`, { headers: { 'X-API-Key': key }, body: { channel: 'long-term', confirm: true } })).status, 403);
  assert.equal((await put('ch-a', { channel: 'beta', confirm: true })).status, 400);
  assert.equal((await put('ch-a', { channel: 'long-term' })).status, 400, 'no confirmation');
  const same = await put('ch-a', { channel: 'stable', confirm: true });
  assert.equal(same.status, 409);
  assert.match(same.body.error, /on stable already/);
  const ro = await put('ch-ro', { channel: 'long-term', confirm: true });
  assert.equal(ro.status, 422, 'a read-only account changed the channel');
  assert.match(ro.body.error, /not enough permissions/);
});

test('change, read back, undo; upgrades follow the channel and never go down', async () => {
  const before = await device('ch-a');
  assert.equal(before.routeros, '7.24.4');
  assert.equal(before.update_channel, 'stable');
  assert.equal((await row('ch-a')).state, 'current');

  const r = await put('ch-a', { channel: 'long-term', confirm: true });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual([r.body.channel, r.body.previous, r.body.latest], ['long-term', 'stable', '7.23.5']);
  assert.match(r.body.note, /older than the installed 7\.24\.4: no upgrade until long-term passes it — never a downgrade/);
  const after = await device('ch-a');
  assert.equal(after.update_channel, 'long-term');
  assert.equal(after.previous_channel, 'stable');
  assert.equal(after.latest_in_channel, '7.23.5');

  const now = await row('ch-a');
  assert.equal(now.channel, 'long-term');
  assert.equal(now.state, 'newer');
  const up = await call('POST', '/api/upgrades/runs', root, { deviceIds: [lab['ch-a']], confirm: true });
  assert.equal(up.status, 409);
  assert.match(up.body.error, /never a downgrade/);
  const filtered = (await call('GET', '/api/commands/targets?filter=channel:long-term tag:ch', root)).body.devices.map((d) => d.name);
  assert.deepEqual(filtered, ['ch-a']);

  const back = await put('ch-a', { channel: 'stable', confirm: true }); // the "back to" button
  assert.equal(back.status, 200, back.text);
  assert.equal(back.body.previous, 'long-term');
  assert.equal(back.body.note, undefined);
  assert.equal((await row('ch-a')).state, 'current');
  const log = (await call('GET', '/api/activity', root)).text;
  assert.match(log, /channel-change/);
  assert.match(log, /stable → long-term/);
  assert.match(log, /long-term → stable/);
});
