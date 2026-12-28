import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, login } from '../helpers/server.js';

let srv;
before(async () => { srv = await startServer(); });
after(async () => { await srv.stop(); });

test('health reports name, version and provider', async () => {
  const r = await http(srv.base, 'GET', '/api/health');
  assert.equal(r.status, 200);
  assert.equal(r.body.ok, true);
  assert.ok(r.body.version);
  assert.equal(r.body.provider, 'mock');
});

test('first start creates admin/admin as superadmin', async () => {
  const s = await login(srv.base, 'admin', 'admin');
  assert.ok(s.accessToken && s.refreshToken);
  assert.equal(s.user.role, 'superadmin');
});

test('wrong password -> 401, missing fields -> 400', async () => {
  assert.equal((await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'admin', password: 'nope' } })).status, 401);
  assert.equal((await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'admin' } })).status, 400);
  assert.equal((await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'ghost', password: 'x' } })).status, 401);
});

test('API requires a token', async () => {
  assert.equal((await http(srv.base, 'GET', '/api/devices')).status, 401);
  assert.equal((await http(srv.base, 'GET', '/api/devices', { token: 'garbage' })).status, 401);
});

test('refresh token issues a working access token; access token is rejected as refresh', async () => {
  const s = await login(srv.base, 'admin', 'admin');
  const r = await http(srv.base, 'POST', '/api/auth/refresh', { body: { refreshToken: s.refreshToken } });
  assert.equal(r.status, 200);
  assert.equal((await http(srv.base, 'GET', '/api/auth/me', { token: r.body.accessToken })).status, 200);
  const wrongType = await http(srv.base, 'POST', '/api/auth/refresh', { body: { refreshToken: s.accessToken } });
  assert.equal(wrongType.status, 401);
});

test('refresh token cannot be used as an access token', async () => {
  const s = await login(srv.base, 'admin', 'admin');
  assert.equal((await http(srv.base, 'GET', '/api/devices', { token: s.refreshToken })).status, 401);
});

// REVIEW SEC-4. Runs before the password test below changes admin's password.
test('SEC-4: the default admin/admin account must change its password before using the API', async () => {
    const s = await login(srv.base, 'admin', 'admin');
    const r = await http(srv.base, 'GET', '/api/devices', { token: s.accessToken });
    assert.notEqual(r.status, 200);
  });

// audit D18: a session is no place to guess the password without a limit -
// and guessing there locks nobody out of signing in
async function limited() {
  const session = await login(srv.base, 'admin', 'n3w-passw0rd');
  const other = await login(srv.base, 'admin', 'n3w-passw0rd');
  const guess = (s, currentPassword) => http(srv.base, 'POST', '/api/auth/password', { token: s.accessToken, body: { currentPassword, newPassword: 'an0ther-passw0rd' } });
  const statuses = (await Promise.all(Array.from({ length: 12 }, (_, i) => guess(session, `wrong-${i}`)))).map((r) => r.status);
  assert.deepEqual(statuses.sort(), [...Array(5).fill(403), ...Array(7).fill(429)], 'sent at the same time');
  const right = await guess(session, 'n3w-passw0rd');
  assert.equal(right.status, 429, 'the right one is not told apart');
  assert.ok(Number(right.headers.get('retry-after')) > 0);
  await login(srv.base, 'admin', 'n3w-passw0rd');
  // the owner's other session works; a refused new password uses no try up
  for (let i = 0; i < 6; i++) {
    const r = await http(srv.base, 'POST', '/api/auth/password', { token: other.accessToken, body: { currentPassword: 'n3w-passw0rd', newPassword: 'x' } });
    assert.equal(r.status, 400);
  }
  const log = JSON.stringify((await http(srv.base, 'GET', '/api/activity', { token: other.accessToken })).body);
  assert.equal(log.split('password-check-throttled').length - 1, 1, 'written once');
  assert.equal(log.split('password-check-failed').length - 1, 6, 'five here, one before');
}

test('password change requires the current password', async () => {
  const s = await login(srv.base, 'admin', 'admin');
  const bad = await http(srv.base, 'POST', '/api/auth/password', { token: s.accessToken, body: { currentPassword: 'wrong', newPassword: 'n3w-passw0rd' } });
  assert.equal(bad.status, 403);
  const ok = await http(srv.base, 'POST', '/api/auth/password', { token: s.accessToken, body: { currentPassword: 'admin', newPassword: 'n3w-passw0rd' } });
  assert.equal(ok.status, 200);
  await login(srv.base, 'admin', 'n3w-passw0rd');
  await limited();
  assert.equal((await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'admin', password: 'admin' } })).status, 401);
});
