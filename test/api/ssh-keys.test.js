// SSH keys instead of router passwords (queue 118): Mayak makes the pair, the
// private part is stored encrypted and never answered; who may make one and
// give it to a device; what an edit of such a device may and may not do. The
// login itself: internal/routeros/sshkey_test.go and test/chr/ssh-key.test.js.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, storedInClear, waitFor } from '../helpers/server.js';
import { hostFor, answers } from '../helpers/mock.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
let siteAdmin;
let site;
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });

before(async () => {
  srv = await startServer({ SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  site = (await call('POST', '/api/sites', { name: 'KEYS' })).body.id;
  createUser(srv, { username: 'keys-site', password: 'Keys-Site-Admin-1', role: 'admin', sites: ['KEYS'] });
  siteAdmin = (await login(srv.base, 'keys-site', 'Keys-Site-Admin-1')).accessToken;
});
after(() => srv.stop());

test('a key pair: the public part only, by admins of every site', { timeout: 60000 }, async () => {
  const made = await call('POST', '/api/ssh-keys', { name: 'Main 2026' });
  assert.equal(made.status, 201, made.text);
  assert.match(made.body.public, /^ssh-ed25519 [A-Za-z0-9+/=]+ mayak$/);
  assert.match(made.body.fingerprint, /^SHA256:/);
  const list = await call('GET', '/api/ssh-keys');
  assert.deepEqual(list.body.keys.map((k) => [k.name, k.by, k.devices]), [['Main 2026', 'admin', 0]]);
  for (const r of [made, list]) assert.doesNotMatch(r.text, /PRIVATE|private/, 'the private part is answered');
  assert.equal(await storedInClear(srv.dataDir, 'PRIVATE KEY'), false, 'the private part is stored in clear');

  assert.equal((await call('POST', '/api/ssh-keys', { name: 'main 2026' })).status, 409);
  for (const name of ['', 'a"b', 'x'.repeat(41), 'two\nlines']) assert.equal((await call('POST', '/api/ssh-keys', { name })).status, 400, name);
  for (const [method, url, body] of [['GET', '/api/ssh-keys'], ['POST', '/api/ssh-keys', { name: 'mine' }], ['DELETE', `/api/ssh-keys/${made.body.id}`]]) {
    assert.equal((await call(method, url, body, siteAdmin)).status, 403, `${method} by an admin of one site`);
  }
  const key = (await call('POST', '/api/keys', { name: 'k-ssh', role: 'admin' })).body.key;
  assert.equal((await http(srv.base, 'POST', '/api/ssh-keys', { headers: { 'X-API-Key': key }, body: { name: 'by-key' } })).status, 403);
  const log = (await call('GET', '/api/activity?limit=20')).text;
  assert.match(log, /ssh-key-create/);
  assert.doesNotMatch(log, /PRIVATE/);
});

test('a new identity of a device with a key: accepted by an admin of all sites only; moved and given a key in one edit', { timeout: 60000 }, async () => {
  const k = (await call('POST', '/api/ssh-keys', { name: 'fleet' })).body;
  const id = (await call('POST', '/api/devices', { name: 'led', host: '10.87.0.1', siteId: site, enabled: false, username: 'mon', password: 'Old-Pass-90' })).body.id;
  const get = async () => (await call('GET', `/api/devices/${id}`)).body;
  const put = (body, token) => call('PUT', `/api/devices/${id}`, { name: 'led', ...body }, token);
  const [h1, h2] = [hostFor(id, 88, answers), hostFor(id, 89, answers)];
  // the stored password does not go to the new address, so nobody has to type it
  const moved = await put({ host: h1, sshKeyId: k.id, enabled: true });
  assert.equal(moved.status, 200, moved.text);
  await waitFor(async () => { const d = await get(); return d.status === 'online' && d.serial; }, 20000);
  assert.equal((await put({ host: h1, sshKeyId: null })).body.hasCredentials, false, 'the password from before the key is forgotten');
  await put({ host: h1, sshKeyId: k.id });
  // the same address leads to another router: whoever holds the site's network can do that
  assert.equal((await put({ host: h2 })).status, 200);
  const other = await waitFor(async () => { const d = await get(); return d.status === 'other-device' ? d : null; }, 20000);
  const accept = (token) => call('POST', `/api/devices/${id}/accept-identity`, other.pending_identity, token);
  assert.equal((await accept(siteAdmin)).status, 403);
  assert.equal((await get()).serial, other.serial);
  assert.equal((await accept(root)).status, 200);
});

test('a device signs in with a key: who decides, and what an edit may do', { timeout: 60000 }, async () => {
  const [k1, k2] = [(await call('POST', '/api/ssh-keys', { name: 'one' })).body, (await call('POST', '/api/ssh-keys', { name: 'two' })).body];
  const made = await call('POST', '/api/devices', { name: 'key-dev', host: '10.94.0.1', siteId: site, username: 'mon', password: 'Stored-Pass-9', enabled: false });
  const id = made.body.id;
  const put = (body, token) => call('PUT', `/api/devices/${id}`, { name: 'key-dev', host: '10.94.0.1', ...body }, token);

  assert.equal((await put({ sshKeyId: k1.id }, siteAdmin)).status, 403, 'an admin of one site would reach other sites with it');
  assert.equal((await call('POST', '/api/devices', { name: 'own', host: '10.94.0.9', siteId: site, username: 'mon', sshKeyId: k1.id }, siteAdmin)).status, 403);
  const apiKey = (await call('POST', '/api/keys', { name: 'k-dev', role: 'admin' })).body.key;
  assert.equal((await http(srv.base, 'PUT', `/api/devices/${id}`, { headers: { 'X-API-Key': apiKey }, body: { name: 'key-dev', host: '10.94.0.1', sshKeyId: k1.id } })).status, 403);
  assert.equal((await put({ sshKeyId: 9999 })).status, 400);
  assert.equal((await put({ sshKeyId: k1.id, password: 'Another-1' })).status, 400, 'a key or a password');
  assert.equal((await put({ sshKeyId: k1.id, method: 'rest' })).status, 400, 'REST has passwords');

  const on = await put({ sshKeyId: k1.id });
  assert.equal(on.status, 200, on.text);
  assert.deepEqual([on.body.ssh_key_id, on.body.ssh_key_name, on.body.hasCredentials], [k1.id, 'one', true]);
  assert.match((await call('GET', '/api/activity?limit=5')).text, /SSH key/);
  assert.equal((await call('DELETE', `/api/ssh-keys/${k1.id}`)).status, 409, 'in use');
  assert.equal((await put({ method: 'rest' })).status, 400, 'the key is still chosen');

  // an admin of the site edits the rest of it, but not where the key goes
  assert.equal((await put({ notes: 'rack 2' }, siteAdmin)).status, 200);
  for (const body of [{ host: '10.94.0.2' }, { sshPort: 2222 }, { username: 'root' }, { host2: '10.94.0.3' }, { sshKeyId: k2.id }]) {
    assert.equal((await put(body, siteAdmin)).status, 403, JSON.stringify(body));
  }

  // the key moves without the password being typed again; the old one is
  // forgotten, or going back to it would send it to the new address
  const moved = await put({ host: '10.94.0.2' });
  assert.equal(moved.status, 200, moved.text);
  assert.deepEqual([moved.body.ssh_key_id, moved.body.hasCredentials], [k1.id, false]);

  // a new key for many at once, then back to a password
  const bulk = await call('POST', '/api/devices/bulk-edit', { ids: [id], set: { sshKeyId: k2.id } });
  assert.equal(bulk.status, 200, bulk.text);
  assert.equal((await call('GET', `/api/devices/${id}`)).body.ssh_key_name, 'two');
  assert.equal((await call('POST', '/api/devices/bulk-edit', { ids: [id], set: { sshKeyId: k1.id } }, siteAdmin)).status, 403);
  assert.equal((await call('DELETE', `/api/ssh-keys/${k1.id}`)).status, 204);
  const copy = await call('POST', `/api/devices/${id}/duplicate`, { name: 'key-copy', host: '10.94.0.7' });
  assert.equal(copy.body.ssh_key_id, null, 'a copy goes to an address nobody has checked');
  const back = await call('PUT', `/api/devices/${id}`, { name: 'key-dev', host: '10.94.0.2', sshKeyId: null, password: 'New-Pass-1' });
  assert.deepEqual([back.status, back.body.ssh_key_id, back.body.hasCredentials], [200, null, true]);
  assert.equal((await call('DELETE', `/api/ssh-keys/${k2.id}`)).status, 204);
});
