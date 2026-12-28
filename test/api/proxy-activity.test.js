// Queue 28 + 29: behind a trusted reverse proxy the client's address, HTTPS
// and host name come from X-Forwarded-*; from anybody else those headers are
// ignored. Every activity entry carries the address and the browser.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';

const servers = [];
after(() => Promise.all(servers.map((s) => s.stop())));

const signIn = (srv, headers) =>
  http(srv.base, 'POST', '/api/auth/login', { body: { username: 'admin', password: TEST_ADMIN_PASSWORD, session: 'cookie' }, headers });

async function lastLogin(srv, token) {
  const r = await http(srv.base, 'GET', '/api/activity?action=login&limit=1', { token });
  assert.equal(r.status, 200, r.text);
  return r.body[0];
}

test('a trusted proxy: forwarded address, Secure cookie, and the browser in the log', { timeout: 30000 }, async () => {
  const srv = await startServer({ TRUSTED_PROXIES: '127.0.0.1,::1', ALLOWED_HOSTS: 'mayak.example.com' });
  servers.push(srv);
  await adminToken(srv.base); // sets the real password
  const headers = {
    'X-Forwarded-For': '198.51.100.1, 203.0.113.7',
    'X-Forwarded-Proto': 'https',
    'X-Forwarded-Host': 'mayak.example.com',
    'User-Agent': 'MayakTest/1.0 (proxy)',
  };
  const r = await signIn(srv, headers);
  assert.equal(r.status, 200, r.text);
  assert.match(r.headers.get('set-cookie') || '', /;\s*Secure/i, 'the browser used HTTPS: the cookie is Secure');
  const e = await lastLogin(srv, r.body.accessToken);
  assert.equal(e.ip, '203.0.113.7', 'the nearest hop the proxy saw, not the first one a client may write');
  assert.equal(e.userAgent, 'MayakTest/1.0 (proxy)');

  // the host check (A9) applies to the forwarded name
  const bad = await http(srv.base, 'GET', '/api/health', { headers: { 'X-Forwarded-Host': 'evil.example' } });
  assert.notEqual(bad.status, 200, 'a forwarded host that is not allowed is refused');

  // the search finds the address
  const found = await http(srv.base, 'GET', '/api/activity?q=203.0.113', { token: r.body.accessToken });
  assert.ok(found.body.some((x) => x.action === 'login'));

  // the keeping time is a setting
  const s = await http(srv.base, 'GET', '/api/settings', { token: r.body.accessToken });
  const keep = s.body.settings.find((x) => x.key === 'activity.retention_days');
  assert.ok(keep, 'activity.retention_days is on the Settings page');
  assert.equal(String(keep.value), '90');
});

test('no trusted proxy: forwarded headers are ignored', { timeout: 30000 }, async () => {
  const srv = await startServer();
  servers.push(srv);
  await adminToken(srv.base);
  const r = await signIn(srv, { 'X-Forwarded-For': '203.0.113.7', 'X-Forwarded-Proto': 'https', 'User-Agent': 'MayakTest/2.0' });
  assert.equal(r.status, 200, r.text);
  assert.doesNotMatch(r.headers.get('set-cookie') || '', /;\s*Secure/i, 'plain HTTP stays plain');
  const e = await lastLogin(srv, r.body.accessToken);
  assert.match(e.ip, /^(127\.0\.0\.1|::1)$/, 'the real peer, not the header');
  assert.equal(e.userAgent, 'MayakTest/2.0');
});

test('a bad TRUSTED_PROXIES stops the start', { timeout: 30000 }, async () => {
  await assert.rejects(startServer({ TRUSTED_PROXIES: '*' }));
});

test('queue 32: a failed sign-in to Mayak is logged with the reason, address and browser, never the password', { timeout: 30000 }, async () => {
  const srv = await startServer({});
  servers.push(srv);
  const token = await adminToken(srv.base);
  const ua = { 'User-Agent': 'MayakTest/2.0 (failed)' };
  const wrong = await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'admin', password: 'Not-The-Password-7' }, headers: ua });
  assert.equal(wrong.status, 401);
  const nobody = await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'nobody-here', password: 'Secret-Guess-8' }, headers: ua });
  assert.equal(nobody.status, 401);
  assert.equal(nobody.body.error, wrong.body.error, 'the client cannot tell an unknown name from a wrong password');

  const r = await http(srv.base, 'GET', '/api/activity?action=login-', { token });
  assert.equal(r.status, 200, r.text);
  const by = (name) => r.body.find((e) => e.action === 'login-failed' && e.target === name);
  assert.deepEqual([by('admin').detail, by('admin').ip, by('admin').userAgent], ['wrong password', '127.0.0.1', 'MayakTest/2.0 (failed)']);
  assert.deepEqual([by('nobody-here').detail, by('nobody-here').ip], ['unknown user', '127.0.0.1']);
  assert.doesNotMatch(r.text, /Not-The-Password-7|Secret-Guess-8/, 'no password is logged');
  assert.ok(!r.body.some((e) => e.action === 'login'), 'the filter keeps successful sign-ins out');
});

test('queue 35: one address failing to sign in too often is told to the webhooks once, with account names only', { timeout: 30000 }, async () => {
  const got = [];
  const recv = http_.createServer((req, res) => {
    let b = '';
    req.on('data', (c) => { b += c; });
    req.on('end', () => { got.push(b); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  const srv = await startServer({});
  servers.push(srv);
  try {
    const token = await adminToken(srv.base);
    const hook = await http(srv.base, 'POST', '/api/webhooks', { token, body: { name: 'mayak sign-ins', format: 'json', url: `http://127.0.0.1:${recv.address().port}/x`, events: ['auth.failed'] } });
    assert.equal(hook.status, 201, hook.text);
    const set = await http(srv.base, 'PUT', '/api/settings', { token, body: { values: { 'auth.alert_failures': 3 } } });
    assert.equal(set.status, 200, set.text);
    const fail = (username, password) => http(srv.base, 'POST', '/api/auth/login', { body: { username, password } });
    assert.equal((await fail('admin', 'Wrong-Guess-111')).status, 401);
    assert.equal((await fail('Password-In-Name-222', 'x')).status, 401);
    assert.equal(got.length, 0, 'two are not enough');
    assert.equal((await fail('admin', 'Wrong-Guess-333')).status, 401);
    await waitFor(() => got.length || null, 10000, 100);
    const e = JSON.parse(got[0]);
    assert.equal(e.event, 'auth.failed');
    assert.deepEqual([e.data.ip, e.data.failures, e.data.accounts, e.data.unknownNames], ['127.0.0.1', 3, ['admin'], 1]);
    assert.equal(e.summary, 'Sign-in to Mayak failed 3 times in 15 min from 127.0.0.1; accounts: admin and 1 unknown name(s)');
    assert.doesNotMatch(got[0], /Wrong-Guess|Password-In-Name/, 'no password, no name no account has');
    await fail('admin', 'Wrong-Guess-444');
    await new Promise((r) => setTimeout(r, 500));
    assert.equal(got.length, 1, 'told once within 15 minutes');

    const ids = await http(srv.base, 'GET', '/api/ids', { token });
    assert.equal(ids.status, 200, ids.text);
    assert.deepEqual([ids.body.signIns.count, ids.body.signIns.addresses, ids.body.signIns.top[0].ip, ids.body.signIns.top[0].count, ids.body.signInAlert], [4, 1, '127.0.0.1', 4, 3]);
  } finally {
    recv.close();
  }
});
