// Site access from the site form (SPEC M1.3): the form grants a new or an
// edited site with a PUT of the user's siteIds alone — the role and the
// other sites stay, the change is in the activity log; only a superadmin may.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;

before(async () => {
  srv = await startServer({ SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  createUser(srv, { username: 'plain-admin', password: 'Plain-Admin-1', role: 'admin' });
});
after(async () => { await srv.stop(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }

test('M1.3: a new site granted from its form; the rest of the user unchanged', async () => {
  const a = (await call('POST', '/api/sites', root, { name: 'Access-A' })).body;
  const made = await call('POST', '/api/users', root, { username: 'olga', role: 'operator', allSites: false, siteIds: [a.id], password: 'Temporary-Pass-1' });
  assert.equal(made.status, 201, made.text);
  const b = (await call('POST', '/api/sites', root, { name: 'Access-B' })).body;

  const up = await call('PUT', `/api/users/${made.body.id}`, root, { siteIds: [a.id, b.id] });
  assert.equal(up.status, 200, up.text);
  assert.deepEqual(up.body.siteIds.sort(), [a.id, b.id].sort());
  assert.equal(up.body.role, 'operator');
  assert.equal(up.body.allSites, false);
  const log = (await call('GET', '/api/activity?limit=5', root)).body;
  const rows = log.rows || log;
  assert.ok(rows.some((r) => r.action === 'user-update' && /sites/.test(r.details || r.detail || '')), JSON.stringify(rows.slice(0, 2)));

  const off = await call('PUT', `/api/users/${made.body.id}`, root, { siteIds: [b.id] });
  assert.deepEqual(off.body.siteIds, [b.id], 'taken away again');

  const admin = (await login(srv.base, 'plain-admin', 'Plain-Admin-1')).accessToken;
  assert.equal((await call('PUT', `/api/users/${made.body.id}`, admin, { siteIds: [a.id] })).status, 403, 'an admin grants nothing');
});
