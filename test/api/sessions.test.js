// Sessions, sign-in throttling and the forced password change
// (REVIEW SEC-2, SEC-3, SEC-4; SPEC M1.5, M1.6, M1.10).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import WebSocket from 'ws';
import { startServer, http, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
before(async () => {
  srv = await startServer();
  createUser(srv, { username: 'alice', password: 'alice-pass-1', role: 'viewer' });
  createUser(srv, { username: 'bob', password: 'bob-pass-12', role: 'viewer' });
  createUser(srv, { username: 'carol', password: 'carol-pass-1', role: 'viewer' });
  createUser(srv, { username: 'dave', password: 'dave-pass-12', role: 'viewer' });
});
after(async () => { await srv.stop(); });

const me = (token) => http(srv.base, 'GET', '/api/auth/me', { token });

function refreshCookie(res) {
  const raw = res.headers.getSetCookie().find((c) => c.startsWith('mayak_refresh='));
  return raw && { raw, value: raw.split(';')[0].slice('mayak_refresh='.length) };
}

// Opens /ws with a ticket; resolves with { ws, closed } where closed resolves to the close code.
async function openSocket(token) {
  const t = await http(srv.base, 'POST', '/api/auth/ws-ticket', { token });
  assert.equal(t.status, 200);
  return socketWithTicket(t.body.ticket);
}

function socketWithTicket(ticket) {
  const ws = new WebSocket(`${srv.base.replace('http', 'ws')}/ws?ticket=${encodeURIComponent(ticket)}`);
  const closed = new Promise((r) => ws.on('close', (code) => r(code)));
  const hello = new Promise((resolve) => ws.on('message', (m) => { if (JSON.parse(m).type === 'hello') resolve(true); }));
  return { ws, closed, hello };
}

test('logout ends the session: its access and refresh tokens stop working', async () => {
  const s = await login(srv.base, 'alice', 'alice-pass-1');
  assert.equal((await me(s.accessToken)).status, 200);
  assert.equal((await http(srv.base, 'POST', '/api/auth/logout', { token: s.accessToken })).status, 200);
  assert.equal((await me(s.accessToken)).status, 401);
  assert.equal((await http(srv.base, 'POST', '/api/auth/refresh', { body: { refreshToken: s.refreshToken } })).status, 401);
});

test('refresh rotates both tokens; replaying a rotated refresh token revokes the session', async () => {
  const s = await login(srv.base, 'alice', 'alice-pass-1');
  const r1 = await http(srv.base, 'POST', '/api/auth/refresh', { body: { refreshToken: s.refreshToken } });
  assert.equal(r1.status, 200);
  assert.notEqual(r1.body.refreshToken, s.refreshToken);
  assert.equal((await me(s.accessToken)).status, 401, 'old access token still valid after rotation');
  assert.equal((await me(r1.body.accessToken)).status, 200);
  // the stolen copy of the old refresh token is used: the whole session dies
  assert.equal((await http(srv.base, 'POST', '/api/auth/refresh', { body: { refreshToken: s.refreshToken } })).status, 401);
  assert.equal((await me(r1.body.accessToken)).status, 401, 'session survived refresh-token reuse');
  assert.equal((await http(srv.base, 'POST', '/api/auth/refresh', { body: { refreshToken: r1.body.refreshToken } })).status, 401);
});

test('browser session: the refresh token lives only in an HttpOnly SameSite=Strict cookie', async () => {
  const res = await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'bob', password: 'bob-pass-12', session: 'cookie' } });
  assert.equal(res.status, 200);
  assert.ok(res.body.accessToken);
  assert.ok(!('refreshToken' in res.body), 'refresh token readable by page scripts');
  const cookie = refreshCookie(res);
  assert.ok(cookie, 'no refresh cookie');
  for (const attr of [/HttpOnly/i, /SameSite=Strict/i, /Path=\/api\/auth/i]) assert.match(cookie.raw, attr);

  const same = await http(srv.base, 'POST', '/api/auth/refresh', { headers: { Cookie: `mayak_refresh=${cookie.value}`, Origin: srv.base } });
  assert.equal(same.status, 200);
  assert.ok(same.body.accessToken && !('refreshToken' in same.body));
  const rotated = refreshCookie(same);
  assert.ok(rotated && rotated.value !== cookie.value, 'cookie not rotated');

  const cross = await http(srv.base, 'POST', '/api/auth/refresh', { headers: { Cookie: `mayak_refresh=${rotated.value}`, Origin: 'http://evil.example' } });
  assert.equal(cross.status, 403);

  const out = await http(srv.base, 'POST', '/api/auth/logout', { headers: { Cookie: `mayak_refresh=${rotated.value}`, Origin: srv.base } });
  assert.equal(out.status, 200);
  assert.match(refreshCookie(out).raw, /Max-Age=0|Expires=Thu, 01 Jan 1970/i, 'cookie not cleared');
  assert.equal((await http(srv.base, 'POST', '/api/auth/refresh', { headers: { Cookie: `mayak_refresh=${rotated.value}`, Origin: srv.base } })).status, 401);
});

test('WebSocket: tickets are single-use and a token in the URL is refused', async () => {
  const s = await login(srv.base, 'carol', 'carol-pass-1');
  const t = (await http(srv.base, 'POST', '/api/auth/ws-ticket', { token: s.accessToken })).body.ticket;
  const first = socketWithTicket(t);
  assert.ok(await first.hello);
  const again = socketWithTicket(t);
  assert.equal(await again.closed, 4001, 'ticket accepted twice');
  const byToken = new WebSocket(`${srv.base.replace('http', 'ws')}/ws?token=${encodeURIComponent(s.accessToken)}`);
  assert.equal(await new Promise((r) => byToken.on('close', (code) => r(code))), 4001, 'access token accepted in the URL');
  first.ws.close();
});

test('changing the password ends every session of the user and closes their live sockets', async () => {
  const a = await login(srv.base, 'dave', 'dave-pass-12');
  const b = await login(srv.base, 'dave', 'dave-pass-12');
  const sock = await openSocket(b.accessToken);
  assert.ok(await sock.hello);
  const ch = await http(srv.base, 'POST', '/api/auth/password', { token: a.accessToken, body: { currentPassword: 'dave-pass-12', newPassword: 'dave-pass-new-1' } });
  assert.equal(ch.status, 200);
  const code = await Promise.race([sock.closed, new Promise((r) => setTimeout(() => r('still open'), 3000))]);
  assert.equal(code, 4001, 'live socket of another session kept streaming');
  assert.equal((await me(a.accessToken)).status, 401);
  assert.equal((await me(b.accessToken)).status, 401);
  await login(srv.base, 'dave', 'dave-pass-new-1');
});

test('default admin/admin: only /auth/me and the password change work until the password is replaced', async () => {
  const s = await login(srv.base, 'admin', 'admin');
  assert.equal(s.user.mustChangePassword, true);
  const who = await me(s.accessToken);
  assert.equal(who.status, 200);
  assert.equal(who.body.mustChangePassword, true);
  for (const [method, url] of [['GET', '/api/devices'], ['GET', '/api/dashboard'], ['POST', '/api/auth/ws-ticket']]) {
    const r = await http(srv.base, method, url, { token: s.accessToken });
    assert.equal(r.status, 403, `${method} ${url}`);
    assert.equal(r.body.error, 'password_change_required');
  }
  for (const weak of ['short', 'admin', 'aaaaaaaaaaaa', 'Admin']) {
    const r = await http(srv.base, 'POST', '/api/auth/password', { token: s.accessToken, body: { currentPassword: 'admin', newPassword: weak } });
    assert.equal(r.status, 400, `weak password "${weak}" accepted`);
  }
  const ok = await http(srv.base, 'POST', '/api/auth/password', { token: s.accessToken, body: { currentPassword: 'admin', newPassword: 'Admin-Chosen-1' } });
  assert.equal(ok.status, 200);
  const fresh = await login(srv.base, 'admin', 'Admin-Chosen-1');
  assert.equal(fresh.user.mustChangePassword, false);
  assert.equal((await http(srv.base, 'GET', '/api/devices', { token: fresh.accessToken })).status, 200);
});

// Keep LAST: it blocks sign-ins for one user name.
test('failed sign-ins are throttled per user with Retry-After; other users are unaffected', async () => {
  const codes = [];
  for (let i = 0; i < 6; i++) {
    codes.push((await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'alice', password: `wrong-${i}` } })).status);
  }
  assert.deepEqual(codes.slice(0, 5), [401, 401, 401, 401, 401]);
  const blocked = await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'alice', password: 'alice-pass-1' } });
  assert.equal(blocked.status, 429, 'correct password accepted while throttled');
  assert.ok(Number(blocked.headers.get('retry-after')) > 0, 'no Retry-After');
  await login(srv.base, 'bob', 'bob-pass-12');
});
