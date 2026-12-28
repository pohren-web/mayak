// Security check 2026-12-24, S3 and S4: the API keys of an account, and names
// that differ in case only.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login } from '../helpers/server.js';
import { cli, createUser } from '../helpers/users.js';

let srv;
let root;
before(async () => { srv = await startServer(); root = await adminToken(srv.base); });
after(() => srv.stop());
const PASS = 'Issued-Keys-Pass-1';
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const withKey = (key) => http(srv.base, 'GET', '/api/devices', { headers: { 'X-API-Key': key } });
const byName = async (name) => (await call('GET', '/api/users')).body.find((u) => u.username === name);

test('S3: a superadmin given another role loses the API keys they issued', async () => {
  createUser(srv, { username: 'boss', password: PASS, role: 'superadmin' });
  const boss = (await login(srv.base, 'boss', PASS)).accessToken;
  const made = await call('POST', '/api/keys', { name: 'boss-key', role: 'admin' }, boss);
  const other = await call('POST', '/api/keys', { name: 'admin-key', role: 'viewer' });
  assert.equal(made.status, 201, made.text);
  const { id } = await byName('boss');
  assert.equal((await call('PUT', `/api/users/${id}`, { fullName: 'The Boss' })).status, 200);
  assert.equal((await withKey(made.body.key)).status, 200, 'another change leaves them');
  assert.equal((await call('PUT', `/api/users/${id}`, { role: 'viewer' })).status, 200);
  assert.equal((await withKey(made.body.key)).status, 401, 'the key of a former superadmin still works');
  assert.equal((await withKey(other.body.key)).status, 200, 'those of others stay');
  assert.match((await call('GET', '/api/activity')).text, /API keys revoked: boss-key/);
});

test('S4: a name that differs in case only is taken', async () => {
  const r = await call('POST', '/api/users', { username: 'ADMIN', role: 'viewer', password: PASS });
  assert.equal(r.status, 409, r.text);
  const c = cli(srv, ['user', 'add', 'Admin', '--role', 'viewer', '--password-stdin'], { input: `${PASS}\n` });
  assert.notEqual(c.status, 0, 'the command line made one');
  assert.match(c.stderr, /already exists/);
});
