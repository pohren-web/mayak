// Bulk edit of connection parameters (SPEC M2.4): one change for many
// devices, written to Mayak's records only. The rules of a single edit hold
// for each device, and it is all or nothing.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, storedInClear } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
const ids = {};
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const dev = async (name) => (await call('GET', `/api/devices/${ids[name]}`)).body;

before(async () => {
  srv = await startServer();
  root = await adminToken(srv.base);
  const sites = (await call('GET', '/api/sites')).body;
  const hq = sites.find((s) => s.name === 'HQ').id;
  const north = sites.find((s) => s.name === 'BRANCH-NORTH').id;
  for (const [name, siteId, host] of [['be-a', hq, '10.94.0.1'], ['be-b', hq, '10.94.0.2'], ['be-n', north, '10.94.0.3']]) {
    const r = await call('POST', '/api/devices', { name, host, siteId, enabled: false, username: 'mayak-ro', password: 'Old-Pass-12345' });
    assert.equal(r.status, 201, r.text);
    ids[name] = r.body.id;
  }
  createUser(srv, { username: 'be-hq', password: 'Hq-Admin-Pass-1', role: 'admin', sites: ['HQ'] });
  createUser(srv, { username: 'be-op', password: 'Operator-Pass-1', role: 'operator' });
});
after(async () => { await srv.stop(); });

test('a new SSH port and password for several devices: written to each, logged without the secret', { timeout: 30000 }, async () => {
  const r = await call('POST', '/api/devices/bulk-edit', { ids: [ids['be-a'], ids['be-b']], set: { sshPort: 2222, password: 'New-Bulk-Pass-77' } });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.updated, 2);
  for (const n of ['be-a', 'be-b']) {
    const d = await dev(n);
    assert.equal(d.ssh_port, 2222, n);
    assert.equal(d.username, 'mayak-ro', `${n}: what was not set stays`);
    assert.ok(!JSON.stringify(d).includes('New-Bulk-Pass-77'), 'never returned');
  }
  assert.equal((await dev('be-n')).ssh_port, 22, 'a device not named is not touched');
  const log = (await call('GET', '/api/activity')).text;
  assert.match(log, /devices-bulk-edit/);
  assert.match(log, /SSH port 2222, password/);
  assert.ok(!log.includes('New-Bulk-Pass-77'), 'the password is not in the activity log');
  assert.equal(await storedInClear(srv.dataDir, 'New-Bulk-Pass-77'), false, 'stored encrypted');
});

test('all or nothing: a new port without the password is refused for the device that has one, and none changes', { timeout: 30000 }, async () => {
  const r = await call('POST', '/api/devices/bulk-edit', { ids: [ids['be-a'], ids['be-n']], set: { apiPort: 8443 } });
  assert.equal(r.status, 400, r.text);
  assert.match(r.body.error, /^be-(a|n): new host, port or method: enter password again/);
  assert.equal((await dev('be-a')).api_port, 443);
  assert.equal((await dev('be-n')).api_port, 443);

  const bad = await call('POST', '/api/devices/bulk-edit', { ids: [ids['be-a'], ids['be-b']], set: { sshPort: 70000 } });
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /^be-a: sshPort must be 1\.\.65535/);

  // an account name alone moves nothing: no secret is needed
  const ok = await call('POST', '/api/devices/bulk-edit', { ids: [ids['be-a'], ids['be-n']], set: { username: 'mayak-watch', pollIntervalMs: 60000 } });
  assert.equal(ok.status, 200, ok.text);
  assert.deepEqual([(await dev('be-a')).username, (await dev('be-n')).username, (await dev('be-n')).poll_interval_ms], ['mayak-watch', 'mayak-watch', 60000]);
});

test('who may: an admin of the devices\' sites only; refused input', { timeout: 30000 }, async () => {
  const hq = (await login(srv.base, 'be-hq', 'Hq-Admin-Pass-1')).accessToken;
  const out = await call('POST', '/api/devices/bulk-edit', { ids: [ids['be-a'], ids['be-n']], set: { username: 'x-user' } }, hq);
  assert.equal(out.status, 403, 'a device of another site: forbidden, as for a single edit');
  assert.equal((await dev('be-a')).username, 'mayak-watch', 'nothing changed');
  const mine = await call('POST', '/api/devices/bulk-edit', { ids: [ids['be-a'], ids['be-b']], set: { username: 'hq-user' } }, hq);
  assert.equal(mine.status, 200, mine.text);

  const op = (await login(srv.base, 'be-op', 'Operator-Pass-1')).accessToken;
  assert.equal((await call('POST', '/api/devices/bulk-edit', { ids: [ids['be-a']], set: { username: 'op' } }, op)).status, 403);
  assert.equal((await http(srv.base, 'POST', '/api/devices/bulk-edit', { body: { ids: [ids['be-a']], set: { username: 'x' } } })).status, 401);

  for (const body of [
    { ids: [], set: { username: 'x' } },
    { ids: Array.from({ length: 501 }, (_, i) => i + 1), set: { username: 'x' } },
    { ids: [ids['be-a'], ids['be-a']], set: { username: 'x' } },
    { ids: [ids['be-a']], set: {} },
    { ids: [ids['be-a']], set: { password: '' } },
    { ids: [ids['be-a']], set: { host: '10.0.0.9' } }, // not a connection parameter shared by many
    { ids: [ids['be-a']], set: { method: 'telnet' } },
    { ids: [ids['be-a']], set: { username: 'x' }, extra: 1 },
  ]) {
    const r = await call('POST', '/api/devices/bulk-edit', body);
    assert.equal(r.status, 400, `${JSON.stringify(body).slice(0, 80)}: ${r.text}`);
  }
  assert.equal((await call('POST', '/api/devices/bulk-edit?x=1', { ids: [ids['be-a']], set: { username: 'x' } })).status, 400);
});
