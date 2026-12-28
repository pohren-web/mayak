// Two-factor sign-in (SPEC M1.7): setup with a QR code, confirm, sign-in in
// two steps, no code reuse, single-use backup codes, code guessing counted
// like password guessing, disable with password + code, superadmin reset.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startServer, http, adminToken, login, storedInClear } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;

function base32(s) {
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of s.replace(/=+$/, '')) bits += abc.indexOf(ch).toString(2).padStart(5, '0');
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
function totp(secret, stepOffset = 0) {
  const step = Math.floor(Date.now() / 30000) + stepOffset;
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', base32(secret)).update(msg).digest();
  const o = h[h.length - 1] & 0xf;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, '0');
}

const post = (url, token, body) => http(srv.base, 'POST', url, { token, body });
const password = async (user, pass) => http(srv.base, 'POST', '/api/auth/login', { body: { username: user, password: pass } });

before(async () => {
  srv = await startServer();
  root = await adminToken(srv.base);
});
after(() => srv.stop());

async function enable(user, pass) {
  let t = (await login(srv.base, user, pass)).accessToken;
  const setup = await post('/api/auth/2fa/setup', t, { password: pass });
  assert.equal(setup.status, 200, setup.text);
  assert.match(setup.body.qr, /^data:image\/png;base64,iVBORw0KGgo/);
  assert.match(setup.body.uri, new RegExp(`^otpauth://totp/Mayak:${user}\\?secret=${setup.body.secret}`));
  assert.equal((await post('/api/auth/2fa/enable', t, { code: totp(setup.body.secret) === '000000' ? '111111' : '000000' })).status, 400);
  const on = await post('/api/auth/2fa/enable', t, { code: totp(setup.body.secret) });
  assert.equal(on.status, 200, on.text);
  assert.equal(on.body.backupCodes.length, 8);
  assert.equal((await http(srv.base, 'GET', '/api/auth/me', { token: t })).status, 401, 'sessions survived enabling 2FA');
  return { secret: setup.body.secret, codes: on.body.backupCodes };
}

test('enable, then sign in with a code; no reuse; backup codes once; disable', { timeout: 60000 }, async () => {
  createUser(srv, { username: 'tanya', password: 'Tanya-Pass-123', role: 'viewer' });
  const { secret, codes } = await enable('tanya', 'Tanya-Pass-123');
  assert.equal(await storedInClear(srv.dataDir, secret), false, 'TOTP secret stored in clear');

  const step1 = await password('tanya', 'Tanya-Pass-123');
  assert.equal(step1.status, 200);
  assert.deepEqual([step1.body.twoFactor, step1.body.accessToken], [true, undefined], 'tokens before the second factor');
  assert.equal((await post('/api/auth/login/2fa', null, { challenge: step1.body.challenge, code: '123456' === totp(secret, 1) ? '654321' : '123456' })).status, 401);
  const code = totp(secret, 1); // the next step (clock drift window); the current one was used to enable
  const ok = await post('/api/auth/login/2fa', null, { challenge: step1.body.challenge, code });
  assert.equal(ok.status, 200, ok.text);
  assert.ok(ok.body.accessToken && ok.body.refreshToken);
  assert.equal((await http(srv.base, 'GET', '/api/auth/me', { token: ok.body.accessToken })).body.twoFactor, true);

  const again = await password('tanya', 'Tanya-Pass-123');
  assert.equal((await post('/api/auth/login/2fa', null, { challenge: again.body.challenge, code })).status, 401, 'a code was accepted twice');
  assert.equal((await post('/api/auth/login/2fa', null, { challenge: 'mkc_forged', code })).status, 401);

  const viaBackup = await post('/api/auth/login/2fa', null, { challenge: (await password('tanya', 'Tanya-Pass-123')).body.challenge, code: codes[0] });
  assert.equal(viaBackup.status, 200, 'backup code');
  const reused = await post('/api/auth/login/2fa', null, { challenge: (await password('tanya', 'Tanya-Pass-123')).body.challenge, code: codes[0] });
  assert.equal(reused.status, 401, 'a backup code was accepted twice');
  const log = (await http(srv.base, 'GET', '/api/activity', { token: root })).body;
  assert.ok(log.some((a) => a.action === 'login' && /2FA backup code, 7 left/.test(a.detail || '')), 'backup code use not logged');

  // turning it off needs the password and a code
  const t = viaBackup.body.accessToken;
  assert.equal((await post('/api/auth/2fa/disable', t, { password: 'wrong-password', code: codes[1] })).status, 403);
  assert.equal((await post('/api/auth/2fa/disable', t, { password: 'Tanya-Pass-123', code: codes[1] })).status, 200);
  const plain = await password('tanya', 'Tanya-Pass-123');
  assert.ok(plain.body.accessToken, 'still asked for a code after turning 2FA off');
});

test('code guessing is throttled like password guessing', { timeout: 60000 }, async () => {
  createUser(srv, { username: 'guess', password: 'Guess-Pass-123', role: 'viewer' });
  const { secret } = await enable('guess', 'Guess-Pass-123');
  let status;
  for (let i = 0; i < 6; i++) {
    const ch = (await password('guess', 'Guess-Pass-123')).body.challenge;
    const wrong = String((Number(totp(secret)) + 500000 + i) % 1000000).padStart(6, '0');
    status = (await post('/api/auth/login/2fa', null, { challenge: ch, code: wrong })).status;
    if (status === 429) break;
    if (!ch) { status = 429; break; } // the password step itself is blocked
  }
  const last = await password('guess', 'Guess-Pass-123');
  assert.ok(status === 429 || last.status === 429, 'unlimited code guessing');
});

test('a second factor required: whoever has none can only set one up', { timeout: 60000 }, async () => {
  const get = (url, token) => http(srv.base, 'GET', url, { token });
  const require_ = (value, token) => http(srv.base, 'PUT', '/api/settings', { token, body: { values: { 'auth.require_second': value } } });
  createUser(srv, { username: 'boss', password: 'Boss-Pass-1234', role: 'superadmin' });
  createUser(srv, { username: 'helper', password: 'Helper-Pass-123', role: 'admin' });
  createUser(srv, { username: 'looker', password: 'Looker-Pass-123', role: 'viewer' });
  const plain = (await login(srv.base, 'boss', 'Boss-Pass-1234')).accessToken;
  const refused = await require_('admins', plain);
  assert.equal(refused.status, 409, 'who turns it on has none: they would be the first shut out');
  assert.match(refused.body.error, /your own second factor/);
  const key = (await post('/api/keys', root, { name: 'k-second', role: 'admin' })).body.key;
  assert.equal((await http(srv.base, 'PUT', '/api/settings', { headers: { 'X-API-Key': key }, body: { values: { 'auth.require_second': 'all' } } })).status, 403);

  const { secret } = await enable('boss', 'Boss-Pass-1234');
  const step1 = await password('boss', 'Boss-Pass-1234');
  const boss = (await http(srv.base, 'POST', '/api/auth/login/2fa', { body: { challenge: step1.body.challenge, code: totp(secret, 1) } })).body.accessToken;
  const before = (await login(srv.base, 'helper', 'Helper-Pass-123')).accessToken;
  assert.equal((await get('/api/devices', before)).status, 200);
  try {
    assert.equal((await require_('admins', boss)).status, 200);
    assert.equal((await get('/api/devices', boss)).status, 200, 'who has one goes on');
    assert.equal((await get('/api/devices', before)).body.error, 'second_factor_required', 'a session from before, too');
    const looker = await login(srv.base, 'looker', 'Looker-Pass-123');
    assert.equal(looker.user.secondFactorDue, false);
    assert.equal((await get('/api/devices', looker.accessToken)).status, 200, 'admins only');
    assert.equal((await http(srv.base, 'GET', '/api/devices', { headers: { 'X-API-Key': key } })).status, 200, 'a key has no second factor');

    const helper = await login(srv.base, 'helper', 'Helper-Pass-123');
    assert.equal(helper.user.secondFactorDue, true);
    assert.equal((await get('/api/auth/me', helper.accessToken)).body.secondFactorDue, true);
    for (const [method, url] of [['GET', '/api/devices'], ['GET', '/api/settings'], ['POST', '/api/auth/ws-ticket'], ['POST', '/api/keys'], ['POST', '/api/auth/2fa/disable'], ['GET', '/metrics'], ['GET', '/api/activity']]) {
      const r = await http(srv.base, method, url, { token: helper.accessToken, body: method === 'POST' ? {} : undefined });
      assert.deepEqual([r.status, r.body.error], [403, 'second_factor_required'], `${method} ${url}`);
    }
    assert.equal((await get('/api/auth/passkeys', helper.accessToken)).status, 200);
    const setup = await post('/api/auth/2fa/setup', helper.accessToken, { password: 'Helper-Pass-123' });
    const on = await post('/api/auth/2fa/enable', helper.accessToken, { code: totp(setup.body.secret) });
    assert.equal(on.status, 200, on.text);
    const again = await password('helper', 'Helper-Pass-123');
    const done = await http(srv.base, 'POST', '/api/auth/login/2fa', { body: { challenge: again.body.challenge, code: totp(setup.body.secret, 1) } });
    assert.equal(done.body.user.secondFactorDue, false);
    assert.equal((await get('/api/devices', done.body.accessToken)).status, 200, 'set up: everything opens');

    assert.equal((await require_('all', boss)).status, 200);
    assert.equal((await get('/api/devices', looker.accessToken)).body.error, 'second_factor_required');
  } finally {
    assert.equal((await require_('off', boss)).status, 200);
  }
  assert.equal((await get('/api/devices', before)).status, 401, 'the sessions of an account end when its second factor is set up');
});

test('superadmin reset; the users list shows 2FA; API keys cannot use it', { timeout: 60000 }, async () => {
  createUser(srv, { username: 'lostphone', password: 'Lost-Phone-123', role: 'viewer' });
  await enable('lostphone', 'Lost-Phone-123');
  const users = (await http(srv.base, 'GET', '/api/users', { token: root })).body;
  const u = users.find((x) => x.username === 'lostphone');
  assert.equal(u.twoFactor, true);
  createUser(srv, { username: 'plain-v', password: 'Plain-Viewer-12', role: 'viewer' });
  const viewer = (await login(srv.base, 'plain-v', 'Plain-Viewer-12')).accessToken;
  assert.equal((await post(`/api/users/${u.id}/2fa/reset`, viewer)).status, 403);
  assert.equal((await post(`/api/users/${u.id}/2fa/reset`, root)).status, 200);
  assert.ok((await password('lostphone', 'Lost-Phone-123')).body.accessToken, 'reset did not remove the second factor');

  const key = (await post('/api/keys', root, { name: 'k2fa', role: 'viewer' })).body.key;
  assert.equal((await http(srv.base, 'POST', '/api/auth/2fa/setup', { headers: { 'X-API-Key': key } })).status, 403);
});

test('S1: an open session alone sets no second factor up: the password is asked', async () => {
  createUser(srv, { username: 'open-desk', password: 'Open-Desk-1234', role: 'operator' });
  const t = (await login(srv.base, 'open-desk', 'Open-Desk-1234')).accessToken;
  for (const body of [{}, { password: '' }, { password: 'not-the-password' }]) {
    const r = await post('/api/auth/2fa/setup', t, body);
    assert.equal(r.status, 403, r.text);
    assert.equal(r.body.secret, undefined);
  }
  assert.notEqual((await post('/api/auth/2fa/enable', t, { code: '000000' })).status, 200, 'nothing to enable');
  assert.equal((await post('/api/auth/2fa/setup', t, { password: 'Open-Desk-1234' })).status, 200);
});

test('S2: a superadmin does not take the own second factor off by the reset for others', async () => {
  const me = (await http(srv.base, 'GET', '/api/auth/me', { token: root })).body.id;
  const r = await post(`/api/users/${me}/2fa/reset`, root);
  assert.equal(r.status, 409, r.text);
  assert.equal((await http(srv.base, 'GET', '/api/auth/me', { token: root })).status, 200, 'the session goes on');
});
