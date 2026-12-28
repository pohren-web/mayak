// Kiosk accounts (SPEC M16.10): a viewer marked as a screen on the wall. Its
// sessions last sessions.kiosk_days (365 by default) instead of
// sessions.days, and hold only from the address they signed in from — a
// request from another address ends the session. Other accounts unchanged.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import net from 'node:net';
import { startServer, http, adminToken, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
const users = {};
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });

// a request from another loopback address (127.0.0.2): another machine to the server
function from(address, method, url, token) {
  const u = new URL(srv.base + url);
  return new Promise((resolve, reject) => {
    const req = http_.request({ host: u.hostname, port: u.port, path: u.pathname + u.search, method, localAddress: address,
      headers: { Authorization: `Bearer ${token}` } }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => resolve({ status: res.statusCode, text }));
    });
    req.on('error', reject);
    req.end();
  });
}
// days a cookie sign-in keeps the refresh cookie
async function cookieDays(username, password) {
  const r = await http(srv.base, 'POST', '/api/auth/login', { body: { username, password, session: 'cookie' } });
  assert.equal(r.status, 200, r.text);
  const raw = r.headers.getSetCookie().find((c) => c.startsWith('mayak_refresh='));
  return Math.round(Number(/Max-Age=(\d+)/i.exec(raw)[1]) / 86400);
}

before(async () => {
  srv = await startServer();
  root = await adminToken(srv.base);
  createUser(srv, { username: 'wall', password: 'Wall-Screen-Pass-1', role: 'viewer' });
  createUser(srv, { username: 'plain-viewer', password: 'Plain-View-Pass-1', role: 'viewer' });
  createUser(srv, { username: 'ops', password: 'Operator-Pass-12', role: 'operator' });
  for (const u of (await call('GET', '/api/users')).body) users[u.username] = u.id;
});
after(async () => { await srv.stop(); });

test('a viewer only is made a kiosk; the change is logged', { timeout: 30000 }, async () => {
  const r = await call('PUT', `/api/users/${users.wall}`, { kiosk: true });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.kiosk, true);
  assert.equal((await call('GET', '/api/users')).body.find((u) => u.username === 'wall').kiosk, true);
  assert.match((await call('GET', '/api/activity')).text, /kiosk on/);

  assert.equal((await call('PUT', `/api/users/${users.ops}`, { kiosk: true })).status, 400, 'an operator');
  assert.equal((await call('PUT', `/api/users/${users.wall}`, { role: 'operator' })).status, 400, 'a kiosk given another role');
  const made = await call('POST', '/api/users', { username: 'wall-admin', role: 'admin', password: 'Wall-Admin-Pass-1', kiosk: true });
  assert.equal(made.status, 400, made.text);
});

test('a kiosk session lasts the kiosk days; others keep theirs', { timeout: 30000 }, async () => {
  assert.equal(await cookieDays('wall', 'Wall-Screen-Pass-1'), 365);
  assert.equal(await cookieDays('plain-viewer', 'Plain-View-Pass-1'), 7);
  assert.equal((await call('PUT', '/api/settings', { values: { 'sessions.kiosk_days': 30 } })).status, 200);
  assert.equal(await cookieDays('wall', 'Wall-Screen-Pass-1'), 30);
  assert.equal(await cookieDays('plain-viewer', 'Plain-View-Pass-1'), 7);
});

test('a kiosk session from another address ends; an ordinary one is not bound', { timeout: 30000 }, async (t) => {
  // macOS has no 127.0.0.2 without an alias (ci.yml makes one)
  const can = await new Promise((resolve) => {
    const s = net.createServer();
    s.once('error', () => resolve(false));
    s.listen(0, '127.0.0.2', () => s.close(() => resolve(true)));
  });
  if (!can) { assert.equal(process.platform, 'darwin'); t.skip('127.0.0.2 cannot be bound on this system'); return; }
  const wall = (await login(srv.base, 'wall', 'Wall-Screen-Pass-1')).accessToken;
  assert.equal((await from('127.0.0.1', 'GET', '/api/auth/me', wall)).status, 200);
  assert.equal((await from('127.0.0.2', 'GET', '/api/dashboard', wall)).status, 401, 'copied to another machine');
  assert.equal((await from('127.0.0.1', 'GET', '/api/auth/me', wall)).status, 401, 'the session ended');
  assert.match((await call('GET', '/api/activity')).text, /kiosk-session-ended[\s\S]*127\.0\.0\.2/);

  // the refresh token too: used from elsewhere, the session ends
  const s = await login(srv.base, 'wall', 'Wall-Screen-Pass-1');
  const moved = await new Promise((resolve, reject) => {
    const u = new URL(srv.base + '/api/auth/refresh');
    const body = JSON.stringify({ refreshToken: s.refreshToken });
    const req = http_.request({ host: u.hostname, port: u.port, path: u.pathname, method: 'POST', localAddress: '127.0.0.2',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
    req.on('error', reject);
    req.end(body);
  });
  assert.equal(moved, 401);
  assert.equal((await from('127.0.0.1', 'GET', '/api/auth/me', s.accessToken)).status, 401);

  const plain = (await login(srv.base, 'plain-viewer', 'Plain-View-Pass-1')).accessToken;
  assert.equal((await from('127.0.0.2', 'GET', '/api/auth/me', plain)).status, 200, 'not a kiosk: not bound');
});

test('switching kiosk off ends its sessions; a kiosk stays read-only', { timeout: 30000 }, async () => {
  const wall = (await login(srv.base, 'wall', 'Wall-Screen-Pass-1')).accessToken;
  assert.equal((await call('POST', '/api/devices', { name: 'k-x', host: '10.95.0.1' }, wall)).status, 403, 'a viewer');
  assert.equal((await call('PUT', `/api/users/${users.wall}`, { kiosk: false })).status, 200);
  assert.equal((await call('GET', '/api/auth/me', undefined, wall)).status, 401, 'its sessions ended');
  assert.equal(await cookieDays('wall', 'Wall-Screen-Pass-1'), 7, 'an ordinary account again');
});
