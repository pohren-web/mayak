// Users and API keys (SPEC M1.1, M1.3, M1.5, M1.9, M14): superadmin only,
// temporary passwords, role and scope changes take effect at once, the last
// superadmin is protected; API keys are shown once, scoped, revocable.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, storedInClear } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root; // the superadmin
let sites;

before(async () => {
  srv = await startServer(); // demo fleet: sites HQ, BRANCH-NORTH, BRANCH-SOUTH, BRANCH-EAST
  root = await adminToken(srv.base);
  sites = Object.fromEntries((await http(srv.base, 'GET', '/api/sites', { token: root })).body.map((s) => [s.name, s.id]));
});
after(() => srv.stop());

const call = (method, url, token, body) => http(srv.base, method, url, { token, body });
const deviceSites = async (headers) => {
  const r = await http(srv.base, 'GET', '/api/devices', { headers });
  assert.equal(r.status, 200, r.text);
  return [...new Set(r.body.map((d) => d.site_id))].sort();
};

test('only a superadmin manages users', async () => {
  createUser(srv, { username: 'plain-admin', password: 'Plain-Admin-1', role: 'admin' });
  const t = (await login(srv.base, 'plain-admin', 'Plain-Admin-1')).accessToken;
  for (const [m, u] of [['GET', '/api/users'], ['POST', '/api/users'], ['GET', '/api/keys'], ['POST', '/api/keys']]) {
    assert.equal((await call(m, u, t, m === 'POST' ? {} : undefined)).status, 403, `${m} ${u}`);
  }
});

test('a new account has a temporary password, a scope, and changes take effect at once', async () => {
  const created = await call('POST', '/api/users', root, {
    username: 'nina', fullName: 'Nina N.', role: 'viewer', allSites: false, siteIds: [sites['BRANCH-NORTH']], password: 'Temporary-Pass-1',
  });
  assert.equal(created.status, 201, created.text);
  assert.equal(created.body.mustChangePassword, true);
  assert.deepEqual(created.body.siteIds, [sites['BRANCH-NORTH']]);
  assert.equal((await call('POST', '/api/users', root, { username: 'nina', role: 'viewer', password: 'Another-Pass-12' })).status, 409);
  assert.equal((await call('POST', '/api/users', root, { username: 'weak', role: 'viewer', password: 'short' })).status, 400);
  assert.equal((await call('POST', '/api/users', root, { username: 'x', role: 'viewer', password: 'Long-Enough-1', siteIds: [999999], allSites: false })).status, 400);

  // first sign-in: nothing but the password change
  const first = await login(srv.base, 'nina', 'Temporary-Pass-1');
  assert.equal((await call('GET', '/api/devices', first.accessToken)).status, 403);
  assert.equal((await call('POST', '/api/auth/password', first.accessToken, { currentPassword: 'Temporary-Pass-1', newPassword: 'Nina-Own-Pass-1' })).status, 200);
  let t = (await login(srv.base, 'nina', 'Nina-Own-Pass-1')).accessToken;
  assert.deepEqual(await deviceSites({ Authorization: `Bearer ${t}` }), [sites['BRANCH-NORTH']]);

  // scope widened, role raised: the same session sees it on the next request
  const id = created.body.id;
  const up = await call('PUT', `/api/users/${id}`, root, { role: 'admin', allSites: false, siteIds: [sites['BRANCH-NORTH'], sites['BRANCH-SOUTH']] });
  assert.equal(up.status, 200, up.text);
  assert.deepEqual(await deviceSites({ Authorization: `Bearer ${t}` }), [sites['BRANCH-NORTH'], sites['BRANCH-SOUTH']].sort());
  assert.equal((await call('GET', '/api/auth/me', t)).body.role, 'admin');
  assert.equal((await call('PUT', `/api/users/${id}`, root, { password: 'Sneaky-Change-1' })).status, 400, 'no password change through PUT');

  // reset by the superadmin: sessions end, a new password must be chosen
  assert.equal((await call('POST', `/api/users/${id}/password`, root, { password: 'Reset-Temp-Pass-1' })).status, 200);
  assert.equal((await call('GET', '/api/auth/me', t)).status, 401, 'old session still alive after a reset');
  const again = await login(srv.base, 'nina', 'Reset-Temp-Pass-1');
  assert.equal(again.user.mustChangePassword, true);

  // sign-out everywhere, then delete
  t = again.accessToken;
  assert.equal((await call('POST', `/api/users/${id}/sign-out`, root)).status, 200);
  assert.equal((await call('GET', '/api/auth/me', t)).status, 401);
  assert.equal((await call('DELETE', `/api/users/${id}`, root)).status, 200);
  assert.equal((await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'nina', password: 'Reset-Temp-Pass-1' } })).status, 401);

  const log = (await call('GET', '/api/activity', root)).body.map((a) => a.action);
  for (const a of ['user-create', 'user-update', 'user-password-reset', 'user-sign-out', 'user-delete']) assert.ok(log.includes(a), `no ${a} in the activity log`);
});

test('the last superadmin cannot be demoted or deleted, nobody deletes themselves', async () => {
  const me = (await call('GET', '/api/auth/me', root)).body;
  assert.equal((await call('DELETE', `/api/users/${me.id}`, root)).status, 409);
  assert.equal((await call('PUT', `/api/users/${me.id}`, root, { role: 'admin' })).status, 409);
  const second = await call('POST', '/api/users', root, { username: 'root2', role: 'superadmin', password: 'Second-Root-Pass-1' });
  assert.equal(second.status, 201);
  assert.equal((await call('PUT', `/api/users/${second.body.id}`, root, { allSites: false, siteIds: [sites.HQ] })).status, 200);
  assert.equal((await call('GET', '/api/users', root)).body.find((u) => u.id === second.body.id).allSites, true, 'a superadmin is never scoped');
  assert.equal((await call('DELETE', `/api/users/${second.body.id}`, root)).status, 200, 'not the last one: may go');
});

test('API keys: shown once, scoped, role-limited, revocable, never stored in clear', async () => {
  const bad = await call('POST', '/api/keys', root, { name: 'root-key', role: 'superadmin' });
  assert.equal(bad.status, 400);

  const viewer = await call('POST', '/api/keys', root, { name: 'grafana', role: 'viewer', allSites: false, siteIds: [sites['BRANCH-SOUTH']], expiresInDays: 30 });
  assert.equal(viewer.status, 201, viewer.text);
  const key = viewer.body.key;
  assert.match(key, /^mkk_[A-Za-z0-9_-]{40,}$/);
  assert.ok(viewer.body.apiKey.expiresAt > Date.now());
  const listed = (await call('GET', '/api/keys', root)).body.find((k) => k.name === 'grafana');
  assert.ok(key.startsWith(listed.prefix) && !JSON.stringify(listed).includes(key), 'the key must not be listed again');
  assert.equal(await storedInClear(srv.dataDir, key), false, 'API key stored in clear');

  assert.deepEqual(await deviceSites({ 'X-API-Key': key }), [sites['BRANCH-SOUTH']]);
  assert.deepEqual(await deviceSites({ Authorization: `Bearer ${key}` }), [sites['BRANCH-SOUTH']]);
  const asKey = (m, u, body) => http(srv.base, m, u, { headers: { 'X-API-Key': key }, body });
  assert.equal((await asKey('POST', '/api/devices', { name: 'nope', host: '10.9.9.9' })).status, 403, 'viewer key wrote');
  assert.equal((await asKey('GET', '/api/users')).status, 403);
  assert.equal((await asKey('POST', '/api/auth/ws-ticket')).status, 403);
  assert.equal((await asKey('POST', '/api/auth/password', { currentPassword: 'x', newPassword: 'Whatever-Pass-1' })).status, 403);
  assert.equal((await asKey('GET', '/api/auth/me')).body.apiKey, true);

  // an admin key writes, and the activity log names the key
  const admin = (await call('POST', '/api/keys', root, { name: 'ansible', role: 'admin' })).body.key;
  const made = await http(srv.base, 'POST', '/api/devices', { headers: { 'X-API-Key': admin }, body: { name: 'from-ansible', host: '10.9.9.10' } });
  assert.equal(made.status, 201, made.text);
  const entry = (await call('GET', '/api/activity', root)).body.find((a) => a.action === 'device-create' && a.target === 'from-ansible');
  assert.equal(entry.username, 'key:ansible');

  // revoked
  assert.equal((await call('DELETE', `/api/keys/${listed.id}`, root)).status, 200);
  assert.equal((await asKey('GET', '/api/devices')).status, 401);
  assert.equal((await http(srv.base, 'GET', '/api/devices', { headers: { 'X-API-Key': 'mkk_not-a-real-key' } })).status, 401);
});
