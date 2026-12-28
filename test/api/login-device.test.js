// A10 (attack review 2026-11-12): five wrong passwords for "admin" from
// anyone closed the sign-in for the real admin for 15 minutes, again and
// again; on loopback every client is 127.0.0.1. A browser that signed in as
// a user before carries a device cookie (HttpOnly, SameSite=Strict,
// /api/auth) and is counted on its own: someone else's failures do not lock
// it out, its own still do. Without the cookie the limits are as they were
// (SEC-3, sessions.test.js). Its own server: the test throttles 127.0.0.1.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
before(async () => {
  srv = await startServer({ SEED_DEMO: 'false' });
  await adminToken(srv.base);
});
after(async () => { await srv.stop(); });

const signIn = (username, password, cookie, session) => http(srv.base, 'POST', '/api/auth/login', {
  body: { username, password, ...(session ? { session } : {}) },
  headers: cookie ? { Cookie: cookie } : {},
});

function deviceCookie(res) {
  const set = res.headers.getSetCookie().find((c) => c.startsWith('mayak_device='));
  assert.ok(set, `no device cookie: ${res.headers.getSetCookie()}`);
  assert.match(set, /HttpOnly/i);
  assert.match(set, /SameSite=Strict/i);
  assert.match(set, /Path=\/api\/auth/);
  return set.split(';')[0];
}

test('A10: a known browser still signs in while others guess the password; its own failures still block it',
  { timeout: 60000 }, async () => {
    const browser = await signIn('admin', TEST_ADMIN_PASSWORD, undefined, 'cookie');
    assert.equal(browser.status, 200, browser.text);
    const mine = deviceCookie(browser);
    const api = await signIn('admin', TEST_ADMIN_PASSWORD);
    assert.equal(api.status, 200);
    assert.ok(!api.headers.getSetCookie().some((c) => c.startsWith('mayak_device=')), 'an API sign-in gets no device cookie');

    await createUser(srv, { username: 'olga', password: 'Olga-Pass-12345', role: 'viewer' });
    const hers = deviceCookie(await signIn('olga', 'Olga-Pass-12345', undefined, 'cookie'));

    // someone without the cookie guesses: the name is blocked for them
    for (let i = 0; i < 5; i++) assert.equal((await signIn('admin', `wrong-${i}-password`)).status, 401);
    const blocked = await signIn('admin', TEST_ADMIN_PASSWORD);
    assert.equal(blocked.status, 429, 'without the cookie the limit holds (SEC-3)');

    // a made-up cookie, or another user's, is no cookie at all
    for (const fake of ['mayak_device=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', hers, `${mine.slice(0, -2)}xx`]) {
      assert.equal((await signIn('admin', TEST_ADMIN_PASSWORD, fake)).status, 429, fake);
    }
    // the admin's browser is not blocked (and its sign-in forgets the
    // name's failures, as any successful sign-in does)
    const again = await signIn('admin', TEST_ADMIN_PASSWORD, mine, 'cookie');
    assert.equal(again.status, 200, again.text);
    assert.ok(again.body.accessToken);

    // the browser's own failures block the browser
    for (let i = 0; i < 5; i++) assert.equal((await signIn('admin', `typo-${i}-password`, mine)).status, 401);
    const own = await signIn('admin', TEST_ADMIN_PASSWORD, mine);
    assert.equal(own.status, 429, 'a known device has a limit of its own');
    assert.ok(Number(own.headers.get('retry-after')) > 0);
  });
