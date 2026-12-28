// Queue 85, V5: a device added - or pointed at another machine - by an admin
// of some sites or with an API key names nobody the other sites' routers
// block, until an admin of all sites allows it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { syslogPort, tcpSend, cefFailure, cefLogin } from '../helpers/syslog.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;
let north; // the token of an admin of BRANCH-NORTH only
let key;
let port;
let blocker;
let mine;
const site = {};
const call = (method, url, token, body) => http(srv.base, method, url, { token, body });
const withKey = (method, url, body) => http(srv.base, method, url, { headers: { 'X-API-Key': key }, body });
const source = async (id) => (await call('GET', `/api/devices/${id}`, root)).body.ids_source;
const overview = async () => (await call('GET', '/api/ids', root)).body;
const attack = (ip) => tcpSend(port, ...Array.from({ length: 5 }, () => cefFailure(ip)));
const said = (ip) => waitFor(async () => (await call('GET', '/api/activity', root)).body.find((x) => x.target === ip && ['ids-unconfirmed', 'ids-block'].includes(x.action)) || null, 20000, 200);

before(async () => {
  port = await syslogPort();
  srv = await startServer({ SYSLOG_PORT: String(port), MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  for (const s of (await call('GET', '/api/sites', root)).body) site[s.name] = s.id;
  createUser(srv, { username: 'north', password: 'North-Admin-Pass-1', role: 'admin', sites: ['BRANCH-NORTH'] });
  north = (await login(srv.base, 'north', 'North-Admin-Pass-1')).accessToken;
  key = (await call('POST', '/api/keys', root, { name: 'k', role: 'admin' })).body.key;

  const made = await call('POST', '/api/devices', root, { name: 'hq-a', host: '10.93.0.1', enabled: false, siteId: site.HQ, username: 'admin', password: 'Stored-Pass-1' });
  await allowWrites(srv.base, root, made.body.id);
  blocker = made.body.id;
  await call('PUT', `/api/devices/${blocker}`, root, { name: 'hq-a', host: hostFor(blocker, 93, writable), enabled: true, password: 'Stored-Pass-1' });
  await waitFor(async () => (await call('GET', `/api/devices/${blocker}`, root)).body.status === 'online' || null, 20000, 300);
  assert.equal((await call('POST', '/api/ids/routers', root, { deviceIds: [blocker], block: true, confirm: true })).status, 200);
  await call('POST', '/api/ids/whitelist', root, { cidr: '198.51.100.0/24', note: 'office' });

  const dev = await call('POST', '/api/devices', north, { name: 'mine', host: '127.0.0.1', siteId: site['BRANCH-NORTH'], username: 'mayak-watch', password: 'Stored-Pass-1' });
  assert.equal(dev.status, 201, dev.text);
  mine = dev.body.id;
  await waitFor(async () => {
    await tcpSend(port, cefLogin('mayak-watch', '192.0.2.200'));
    return (await overview()).learned.includes('192.0.2.200') || null;
  }, 20000, 500);
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'ids.mode': 'auto' }, confirm: true })).status, 200);
});
after(() => srv?.stop());

test('V5: what another site\'s admin adds blocks nobody until it is allowed', { timeout: 90000 }, async () => {
  assert.equal(await source(blocker), true, 'added by an admin of all sites');
  assert.equal(await source(mine), false);
  assert.ok((await overview()).ready.find((d) => d.id === mine).lacks.includes('not-a-source'));
  await attack('203.0.113.77');
  const no = await said('203.0.113.77');
  assert.equal(no.action, 'ids-unconfirmed');
  assert.match(no.detail, /its word does not count for blocks yet/);
  assert.deepEqual((await overview()).offenders.find((o) => o.ip === '203.0.113.77').blocks, []);

  const allow = (req, body) => req('POST', '/api/ids/sources', { deviceIds: [mine], source: true, confirm: true, ...body });
  assert.equal((await allow((m, u, b) => call(m, u, north, b))).status, 403);
  assert.equal((await allow(withKey)).status, 403);
  assert.equal((await allow((m, u, b) => call(m, u, root, b), { confirm: false })).status, 400);
  assert.equal((await allow((m, u, b) => call(m, u, root, b), { deviceIds: [999999] })).status, 404);
  assert.equal(await source(mine), false);
  assert.equal((await allow((m, u, b) => call(m, u, root, b))).status, 200);
  assert.equal(await source(mine), true);
  assert.ok((await call('GET', '/api/activity', root)).body.some((x) => x.action === 'ids-source-on' && x.target === 'mine'));
  await attack('203.0.113.78');
  assert.equal((await said('203.0.113.78')).action, 'ids-block');
});

test('V5: pointed at another machine, it has to be allowed again', { timeout: 60000 }, async () => {
  const edit = (req, body) => req('PUT', `/api/devices/${mine}`, { name: 'mine', host: '127.0.0.1', password: 'Stored-Pass-1', ...body });
  const asNorth = (m, u, b) => call(m, u, north, b);
  const asRoot = (m, u, b) => call(m, u, root, b);
  const allow = async () => assert.equal((await call('POST', '/api/ids/sources', root, { deviceIds: [mine], source: true, confirm: true })).status, 200);
  assert.equal((await edit(asNorth, { notes: 'a note' })).status, 200);
  assert.equal(await source(mine), true, 'a note changes nothing');
  for (const [who, body] of [[asNorth, { host: '10.93.0.77' }], [asNorth, { host2: '10.93.0.78' }], [withKey, { sshPort: 2222 }]]) {
    const r = await edit(who, body);
    assert.equal(r.status, 200, r.text);
    assert.equal(await source(mine), false, JSON.stringify(body));
    await allow();
  }
  assert.equal((await edit(asRoot, { host: '10.93.0.79' })).status, 200);
  assert.equal(await source(mine), true, 'by an admin of all sites');

  const copy = async (req) => (await req('POST', `/api/devices/${mine}/duplicate`, { name: `copy-${Math.random()}`, host: '10.93.0.80' })).body.ids_source;
  assert.deepEqual([await copy(asNorth), await copy(withKey), await copy(asRoot)], [false, false, true]);
  const made = await withKey('POST', '/api/devices', { name: 'by-key', host: '10.93.0.81', siteId: site.HQ });
  assert.deepEqual([made.status, made.body.ids_source], [201, false]);
  assert.equal((await call('POST', '/api/devices', north, { name: 'x', host: '10.93.0.82', siteId: site['BRANCH-NORTH'], ids_source: true })).status, 400, 'nobody says it of themselves');
});

test('V9: a router chosen while addresses are blocked gets them, too', { timeout: 60000 }, async () => {
  const made = await call('POST', '/api/devices', root, { name: 'hq-b', host: '10.93.1.1', enabled: false, siteId: site.HQ, username: 'admin', password: 'Stored-Pass-1' });
  await allowWrites(srv.base, root, made.body.id);
  const id = made.body.id;
  await call('PUT', `/api/devices/${id}`, root, { name: 'hq-b', host: hostFor(id, 93, writable), enabled: true, password: 'Stored-Pass-1' });
  await waitFor(async () => (await call('GET', `/api/devices/${id}`, root)).body.status === 'online' || null, 20000, 300);
  assert.equal((await call('POST', '/api/ids/routers', root, { deviceIds: [id], block: true, confirm: true })).status, 200);
  const b = await waitFor(async () => (await overview()).offenders.find((o) => o.ip === '203.0.113.78').blocks.find((x) => x.name === 'hq-b' && !x.error) || null, 20000, 200);
  assert.equal(b.action, 'block');
});
