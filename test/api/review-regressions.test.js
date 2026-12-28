// Regression tests for the findings of docs/REVIEW.md. They were written as
// `todo` bug reports against v0.2.0 (Node) and pass since v0.3.0 (Go): keep
// them green. IDs refer to docs/REVIEW.md.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import WebSocket from 'ws';
import { startServer, http, login, adminToken, storedInClear } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

const STACK = /at .*\.js:\d+/;

let srv;
let admin;
let sites;
before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  admin = await adminToken(srv.base);
  sites = (await http(srv.base, 'GET', '/api/sites', { token: admin })).body;
  createUser(srv, { username: 'hq-viewer', password: 'hq-pass-123', role: 'viewer', sites: ['HQ'] });
  createUser(srv, { username: 'operator', password: 'op-pass-123', role: 'operator' });
  createUser(srv, { username: 'rotator', password: 'rot-pass-1', role: 'viewer' });
  createUser(srv, { username: 'hq-admin', password: 'hq-admin-pass', role: 'admin', sites: ['HQ'] });
});
after(async () => { await srv.stop(); });

const hqId = () => sites.find((s) => s.name === 'HQ').id;

test('SEC-1: WebSocket only delivers events for devices the user may see',
  { timeout: 15000 }, async () => {
    const t = (await login(srv.base, 'hq-viewer', 'hq-pass-123')).accessToken;
    const all = (await http(srv.base, 'GET', '/api/devices', { token: admin })).body;
    const foreign = new Set(all.filter((d) => d.site_id !== hqId()).map((d) => d.id));
    const { ticket } = (await http(srv.base, 'POST', '/api/auth/ws-ticket', { token: t })).body;
    const ws = new WebSocket(`${srv.base.replace('http', 'ws')}/ws?ticket=${encodeURIComponent(ticket)}`);
    const seen = [];
    let states = 0;
    ws.on('message', (m) => {
      const e = JSON.parse(m);
      // the states of many devices come together, once a second (0.7.72)
      if (e.type === 'device-statuses') { states += e.devices.length; seen.push(...e.devices.map((d) => d.deviceId)); }
      if (e.deviceId) seen.push(e.deviceId);
    });
    await new Promise((r) => setTimeout(r, 3500));
    ws.close();
    assert.ok(seen.length > 0, 'no events received at all');
    assert.ok(states > 0, 'no states of devices received');
    assert.ok(seen.every(Number.isInteger), 'an event of a device without its id');
    assert.deepEqual(seen.filter((id) => foreign.has(id)), [], 'received events for devices outside scope');
  });

test('SEC-2: changing the password revokes existing refresh tokens', async () => {
    const s = await login(srv.base, 'rotator', 'rot-pass-1');
    const ch = await http(srv.base, 'POST', '/api/auth/password', { token: s.accessToken, body: { currentPassword: 'rot-pass-1', newPassword: 'rot-pass-2' } });
    assert.equal(ch.status, 200);
    const r = await http(srv.base, 'POST', '/api/auth/refresh', { body: { refreshToken: s.refreshToken } });
    assert.equal(r.status, 401);
  });

test('SEC-6: errors are JSON without stack traces (duplicate site name -> 409)', async () => {
    const r = await http(srv.base, 'PUT', `/api/sites/${sites[0].id}`, { token: admin, body: { name: sites[1].name } });
    assert.equal(r.status, 409);
    assert.equal(typeof r.body, 'object');
    assert.ok(!/at .*\.js:\d+/.test(r.text), 'stack trace leaked');
  });

test('SEC-9a: scoped operator/viewer does not see devices without a site', async () => {
    const created = await http(srv.base, 'POST', '/api/devices', { token: admin, body: { name: 'nosite', host: '192.0.2.77' } });
    assert.equal(created.status, 201);
    const t = (await login(srv.base, 'hq-viewer', 'hq-pass-123')).accessToken;
    const list = (await http(srv.base, 'GET', '/api/devices', { token: t })).body;
    assert.ok(!list.some((d) => d.id === created.body.id));
  });

test('SEC-9b: tag list only contains tags of accessible devices', async () => {
    const all = (await http(srv.base, 'GET', '/api/devices', { token: admin })).body;
    const east = all.find((d) => d.name === 'east-gw');
    await http(srv.base, 'PUT', `/api/devices/${east.id}`, { token: admin, body: { name: east.name, host: east.host, siteId: east.site_id, tags: ['demo', 'secret-east'] } });
    const t = (await login(srv.base, 'hq-viewer', 'hq-pass-123')).accessToken;
    const tags = (await http(srv.base, 'GET', '/api/devices/meta/tags', { token: t })).body;
    assert.ok(!tags.includes('secret-east'));
  });

test('SEC-10: only admins add devices (operators run day-to-day operations)', async () => {
    const t = (await login(srv.base, 'operator', 'op-pass-123')).accessToken;
    const r = await http(srv.base, 'POST', '/api/devices', { token: t, body: { name: 'op-dev', host: '192.0.2.78' } });
    assert.equal(r.status, 403);
  });

test('SEC-13: deleting the only site of a scoped user does not widen their scope', async () => {
    const tmp = await http(srv.base, 'POST', '/api/sites', { token: admin, body: { name: 'SCOPE-TMP' } });
    assert.equal(tmp.status, 201);
    createUser(srv, { username: 'tmp-viewer', password: 'tmp-pass-123', role: 'viewer', sites: ['SCOPE-TMP'] });
    const t = (await login(srv.base, 'tmp-viewer', 'tmp-pass-123')).accessToken;
    // compare sets, so the test does not depend on the site-less rule (SEC-9a)
    const ids = async () => (await http(srv.base, 'GET', '/api/devices', { token: t })).body.map((d) => d.id);
    const before = new Set(await ids());
    assert.equal((await http(srv.base, 'DELETE', `/api/sites/${tmp.body.id}`, { token: admin })).status, 200);
    const gained = (await ids()).filter((id) => !before.has(id));
    assert.deepEqual(gained, [], 'user lost the site and gained other sites\' devices');
  });

test('SEC-14: a scoped admin cannot edit a site outside its scope; unknown site -> 404', async () => {
    const t = (await login(srv.base, 'hq-admin', 'hq-admin-pass')).accessToken;
    const east = sites.find((s) => s.name === 'BRANCH-EAST');
    const r = await http(srv.base, 'PUT', `/api/sites/${east.id}`, { token: t, body: { name: east.name, location: 'changed-by-hq-admin' } });
    assert.equal(r.status, 403);
    const missing = await http(srv.base, 'PUT', '/api/sites/999999', { token: admin, body: { name: 'ghost' } });
    assert.equal(missing.status, 404);
  });

test('SEC-15: the SNMP community is not stored in clear', async () => {
    const community = `Comm-${Date.now().toString(36)}-x7`;
    const r = await http(srv.base, 'POST', '/api/devices', { token: admin, body: { name: 'snmp-at-rest', host: '192.0.2.160', method: 'snmp', snmpCommunity: community } });
    assert.equal(r.status, 201);
    assert.ok(!(await storedInClear(srv.dataDir, community)), 'community found in the data dir');
  });

test('BUG-11: editing a device keeps the fields the edit form does not send', async () => {
    const c = await http(srv.base, 'POST', '/api/devices', { token: admin, body: {
      name: 'edge', host: '192.0.2.161', method: 'ssh', sshPort: 2222, apiPort: 8443, snmpCommunity: 'edge-comm',
      pollIntervalMs: 30000, enabled: false, notes: 'keep me', username: 'ro', password: 'pw', tags: ['x'] } });
    assert.equal(c.status, 201);
    // exactly what public/js/views/devices.js sends when only the name changes
    const u = await http(srv.base, 'PUT', `/api/devices/${c.body.id}`, { token: admin, body: {
      name: 'edge-renamed', host: c.body.host, username: c.body.username, method: c.body.method, siteId: null, tags: c.body.tags } });
    assert.equal(u.status, 200);
    const d = (await http(srv.base, 'GET', `/api/devices/${c.body.id}`, { token: admin })).body;
    assert.equal(d.name, 'edge-renamed');
    assert.deepEqual(
      { ssh_port: d.ssh_port, api_port: d.api_port, enabled: d.enabled, notes: d.notes, poll_interval_ms: d.poll_interval_ms, hasSnmpCommunity: d.hasSnmpCommunity },
      { ssh_port: 2222, api_port: 8443, enabled: false, notes: 'keep me', poll_interval_ms: 30000, hasSnmpCommunity: true });
  });

test('BUG-14: login with non-string fields -> 400 JSON, no stack trace', async () => {
    for (const body of [{ username: 'admin', password: 123 }, { username: { a: 1 }, password: 'x' }, { username: ['admin'], password: 'x' }]) {
      const r = await http(srv.base, 'POST', '/api/auth/login', { body });
      assert.equal(r.status, 400, `${JSON.stringify(body)} -> ${r.status}`);
      assert.equal(typeof r.body, 'object');
      assert.ok(!STACK.test(r.text), 'stack trace leaked');
    }
  });

test('SEC-12: invalid input -> 4xx JSON, never 500 or a stack trace', async () => {
    const hq = hqId();
    const cases = [
      ['GET', '/api/devices?q[a]=1', undefined],
      ['POST', '/api/devices', { name: 'bad-site', host: '192.0.2.162', siteId: 999999 }],
      ['POST', '/api/devices', { name: 'bad-port', host: '192.0.2.163', sshPort: 70000 }],
      ['POST', '/api/devices', { name: 'bad-method', host: '192.0.2.164', method: 'telnet' }],
      ['PUT', `/api/sites/${hq}`, {}],
    ];
    for (const [method, url, body] of cases) {
      const r = await http(srv.base, method, url, { token: admin, body });
      assert.ok(r.status >= 400 && r.status < 500, `${method} ${url} ${JSON.stringify(body)} -> ${r.status}`);
      assert.equal(typeof r.body, 'object');
      assert.ok(!STACK.test(r.text), 'stack trace leaked');
    }
  });

// A1 (attack review 2026-11-12): the stored secrets never follow a device to a
// new address, port or method - they must be typed in again in the same
// request. A copy gets no secrets at all.
test('A1: a new host, port or method needs the stored secrets again; a copy gets none',
  async () => {
    const made = await http(srv.base, 'POST', '/api/devices', {
      token: admin,
      body: {
        name: 'a1-move', host: '192.0.2.171', siteId: hqId(), method: 'ssh', username: 'mayak-ro', password: 'ro-pass-1',
        writeUsername: 'mayak-rw', writePassword: 'rw-pass-1', snmpCommunity: 'comm-1',
      },
    });
    assert.equal(made.status, 201, made.text);
    const id = made.body.id;
    const put = (body) => http(srv.base, 'PUT', `/api/devices/${id}`, { token: admin, body: { name: 'a1-move', host: '192.0.2.171', ...body } });
    const all = { password: 'ro-pass-2', writePassword: 'rw-pass-2', snmpCommunity: 'comm-2' };

    // the same place: nothing to type again (BUG-11 still holds)
    assert.equal((await put({ notes: 'renamed nothing' })).status, 200);
    assert.equal((await put({ host: '192.0.2.171', sshPort: 22, method: 'ssh' })).status, 200, 'unchanged values are no change');

    for (const change of [{ host: '192.0.2.172' }, { sshPort: 2222 }, { apiPort: 8443 }, { snmpPort: 1161 }, { method: 'rest' }]) {
      const r = await put(change);
      assert.equal(r.status, 400, `${JSON.stringify(change)} without secrets: ${r.status}`);
      for (const f of ['password', 'writePassword', 'snmpCommunity']) assert.match(r.body.error, new RegExp(f), `${JSON.stringify(change)}: ${f} not named`);
      for (const f of Object.keys(all)) {
        const partial = await put({ ...change, ...all, [f]: undefined });
        assert.equal(partial.status, 400, `${JSON.stringify(change)} without ${f}: ${partial.status}`);
      }
    }
    const d0 = (await http(srv.base, 'GET', `/api/devices/${id}`, { token: admin })).body;
    assert.equal(d0.host, '192.0.2.171', 'a refused change was applied');

    // removing the account for changes instead of typing its password again
    const moved = await put({ host: '192.0.2.172', password: 'ro-pass-2', snmpCommunity: 'comm-2', writeUsername: '' });
    assert.equal(moved.status, 200, moved.text);
    assert.equal(moved.body.host, '192.0.2.172');
    assert.equal(moved.body.hasCredentials, true);
    assert.equal(moved.body.hasWriteAccount, false);
    const back = await http(srv.base, 'PUT', `/api/devices/${id}`, { token: admin, body: { name: 'a1-move', host: '192.0.2.171', ...all, writeUsername: 'mayak-rw' } });
    assert.equal(back.status, 200, back.text);
    assert.equal(back.body.hasWriteAccount, true);

    // a scoped admin is held to the same rule
    const hqAdmin = (await login(srv.base, 'hq-admin', 'hq-admin-pass')).accessToken;
    assert.equal((await http(srv.base, 'PUT', `/api/devices/${id}`, { token: hqAdmin, body: { name: 'a1-move', host: '192.0.2.173' } })).status, 400);

    const copy = await http(srv.base, 'POST', `/api/devices/${id}/duplicate`, { token: admin, body: { name: 'a1-copy', host: '192.0.2.174' } });
    assert.equal(copy.status, 201, copy.text);
    assert.equal(copy.body.hasCredentials, false, 'the copy got the password');
    assert.equal(copy.body.hasWriteAccount, false, 'the copy got the account for changes');
    assert.equal(copy.body.hasSnmpCommunity, false, 'the copy got the SNMP community');
    assert.equal(copy.body.username, 'mayak-ro', 'user names are not secrets: copied');
  });

// Destructive: keep near the end.
test('BUG-1: a site that still has devices cannot be deleted (409)', async () => {
    const r = await http(srv.base, 'DELETE', `/api/sites/${hqId()}`, { token: admin });
    assert.equal(r.status, 409);
  });

// Keep LAST: once throttling exists, logins from 127.0.0.1 may be blocked.
test('SEC-3: repeated failed logins are throttled (429)',
  { timeout: 30000 }, async () => {
    const codes = [];
    for (let i = 0; i < 25; i++) {
      codes.push((await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'admin', password: `wrong-${i}` } })).status);
    }
    assert.ok(codes.includes(429), `statuses: ${[...new Set(codes)].join(',')}`);
  });
