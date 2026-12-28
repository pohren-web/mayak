// A8 (attack review 2026-11-12): a sign-in without an account must not be
// able to fill the disk or the memory. The user name was unbounded (the body
// may be 2 MB) and written whole to the activity log on every refusal, also
// after throttling; the activity log is never pruned. Its own server: the
// flood throttles 127.0.0.1, which would lock other tests out.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startServer, http, adminToken } from '../helpers/server.js';

let srv;
let admin;
before(async () => {
  srv = await startServer({ SEED_DEMO: 'false' });
  admin = await adminToken(srv.base); // before the flood: 127.0.0.1 is throttled afterwards
});
after(async () => { await srv.stop(); });

const signIn = (username, password) => http(srv.base, 'POST', '/api/auth/login', { body: { username, password } });
const activity = async () => (await http(srv.base, 'GET', '/api/activity?limit=1000', { token: admin })).body;
const loginRows = async () => (await activity()).filter((a) => a.action === 'login-failed' || a.action === 'login-throttled');

function dirSize(dir) {
  let n = 0;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    n += e.isDirectory() ? dirSize(p) : fs.statSync(p).size;
  }
  return n;
}

test('A8: an overlong user name or password is refused before throttling and the activity log',
  { timeout: 60000 }, async () => {
    const before = dirSize(srv.dataDir);
    const huge = 'u'.repeat(1024 * 1024);
    for (let i = 0; i < 30; i++) {
      const r = await signIn(huge + i, 'whatever-pass');
      assert.equal(r.status, 400, `a 1 MB user name: ${r.status}`);
    }
    assert.equal((await signIn('u'.repeat(65), 'whatever-pass')).status, 400, '65 characters');
    assert.equal((await signIn('admin', 'p'.repeat(257))).status, 400, 'a 257-character password');
    assert.deepEqual(await loginRows(), [], 'a refused request reached the activity log');
    const grown = dirSize(srv.dataDir) - before;
    assert.ok(grown < 5 * 1024 * 1024, `the data folder grew by ${grown} bytes`);

    // the longest allowed name and password still reach the password check
    assert.equal((await signIn('n'.repeat(64), 'p'.repeat(256))).status, 401);
    const rows = await loginRows();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].target, 'n'.repeat(64));
  });

test('A8: once throttled, more refused sign-ins do not add an activity entry each',
  { timeout: 60000 }, async () => {
    const statuses = [];
    for (let i = 0; i < 120; i++) statuses.push((await signIn(`spray-${i}`, 'wrong-pass-1')).status);
    assert.ok(statuses.includes(429), `never throttled: ${[...new Set(statuses)]}`);
    assert.equal(statuses.at(-1), 429);
    const rows = await loginRows();
    const throttled = rows.filter((a) => a.action === 'login-throttled');
    const failed = rows.filter((a) => a.action === 'login-failed');
    assert.ok(failed.length <= 20, `${failed.length} login-failed entries: the per-address limit is 20`);
    assert.ok(throttled.length >= 1, 'the throttling itself is not in the activity log');
    assert.ok(throttled.length <= 2, `${throttled.length} login-throttled entries for one address in one window`);
  });
