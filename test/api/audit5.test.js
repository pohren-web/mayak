// Audit of 2026-12-21, package 5: what a caller sees of the small fixes.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv, root;
before(async () => { srv = await startServer({}); root = await adminToken(srv.base); });
after(() => srv.stop());

const PASS = 'Test-Audit5-Pass-1';

test('D28: the keys an account issued are revoked with it', async () => {
  const id = createUser(srv, { username: 'issuer', password: PASS, role: 'superadmin' });
  const token = (await login(srv.base, 'issuer', PASS)).accessToken;
  const made = await http(srv.base, 'POST', '/api/keys', { token, body: { name: 'issued', role: 'viewer' } });
  assert.equal(made.status, 201, made.text);
  const withKey = () => http(srv.base, 'GET', '/api/devices', { headers: { 'X-API-Key': made.body.key } });
  assert.equal((await withKey()).status, 200);
  const user = (await http(srv.base, 'GET', '/api/users', { token: root })).body.find((u) => u.username === 'issuer');
  assert.ok(user, `created: ${id}`);
  assert.equal((await http(srv.base, 'DELETE', `/api/users/${user.id}`, { token: root })).status, 200);
  assert.equal((await withKey()).status, 401);
  const log = JSON.stringify((await http(srv.base, 'GET', '/api/activity', { token: root })).body);
  assert.match(log, /API keys revoked with the account: issued/);
});

test('D24: two browser tabs renew side by side and keep their tokens', async () => {
  const first = await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'admin', password: 'Test-Admin-Pass-1', session: 'cookie' } });
  const cookieOf = (res) => res.headers.getSetCookie().find((c) => c.startsWith('mayak_refresh=')).split(';')[0];
  const renew = (cookie) => http(srv.base, 'POST', '/api/auth/refresh', { headers: { Cookie: cookie, Origin: srv.base } });
  const tabs = await Promise.all([1, 2].map(() => renew(cookieOf(first))));
  for (const r of tabs) {
    assert.equal(r.status, 200, r.text);
    assert.equal((await http(srv.base, 'GET', '/api/auth/me', { token: r.body.accessToken })).status, 200, 'each tab keeps its own token');
  }
  assert.equal((await http(srv.base, 'GET', '/api/auth/me', { token: first.body.accessToken })).status, 200, 'and the tab that did not renew');
});

test('D29: the version is told here and to the signed in, not through a proxy to anybody', async () => {
  const far = { 'X-Forwarded-For': '192.0.2.9' };
  const open = (await http(srv.base, 'GET', '/api/health', { headers: far })).body;
  assert.equal(open.ok, true);
  assert.equal(open.version, undefined);
  assert.equal(open.platform, undefined);
  assert.ok((await http(srv.base, 'GET', '/api/health', { headers: far, token: root })).body.version);
  assert.ok((await http(srv.base, 'GET', '/api/health')).body.version);
});

test('D38: taking the fleet register is in the activity log', async () => {
  assert.equal((await http(srv.base, 'GET', '/api/devices/register.csv', { token: root })).status, 200);
  const log = JSON.stringify((await http(srv.base, 'GET', '/api/activity', { token: root })).body);
  assert.match(log, /register-export/);
});

test('D47: the interface goes out compressed and is not sent twice', async () => {
  const one = await fetch(`${srv.base}/js/i18n.js`);
  assert.equal(one.headers.get('content-encoding'), 'gzip');
  assert.match(await one.text(), /export const DICT/);
  const again = await fetch(`${srv.base}/js/i18n.js`, { headers: { 'If-None-Match': one.headers.get('etag') } });
  assert.equal(again.status, 304);
});
