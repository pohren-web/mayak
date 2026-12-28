// Device bundles (SPEC M2.7): devices carried to another Mayak with their
// credentials, sealed with a passphrase. Superadmins only, never an API key;
// the file holds no secret in clear; import is all or nothing, leaves out a
// device already there, comes in disabled unless asked, keeps the pinned
// identity and the site by name.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let a; let b;
let rootA; let rootB;
const PASS = 'Bundle-Passphrase-2026';

before(async () => {
  [a, b] = await Promise.all([startServer({ SEED_DEMO: 'false' }), startServer({ SEED_DEMO: 'false' })]);
  [rootA, rootB] = await Promise.all([adminToken(a.base), adminToken(b.base)]);
});
after(async () => { await Promise.all([a.stop(), b.stop()]); });

const call = (srv, token, method, url, body) => http(srv.base, method, url, { token, body });

async function device(srv, token, body) {
  const r = await call(srv, token, 'POST', '/api/devices', { enabled: false, ...body });
  assert.equal(r.status, 201, r.text);
  return r.body;
}

test('export, then import elsewhere: credentials, identity and site carried; nothing in clear', { timeout: 60000 }, async () => {
  const site = (await call(a, rootA, 'POST', '/api/sites', { name: 'Warehouse' })).body;
  await call(b, rootB, 'POST', '/api/sites', { name: 'warehouse' });
  const gw = await device(a, rootA, { name: 'wh-gw', host: '10.77.0.1', siteId: site.id, username: 'mon', password: 'Secret-Poll-77',
    writeUsername: 'ops', writePassword: 'Secret-Write-77', tags: ['core', 'wh'], notes: 'rack 2', role: 'switch', host2: '10.77.9.1', enabled: true });
  const sw = await device(a, rootA, { name: 'wh-snmp', host: '10.77.0.2', method: 'snmp', snmpCommunity: 'Secret-Comm-77', snmpPort: 1161 });

  const ex = await call(a, rootA, 'POST', '/api/devices/export', { ids: [gw.id, sw.id], passphrase: PASS });
  assert.equal(ex.status, 200, ex.text);
  assert.match(ex.headers.get('content-disposition'), /attachment; filename="mayak-devices-\d{4}-\d\d-\d\d\.json"/);
  assert.equal(ex.body.format, 'mayak-devices');
  assert.equal(ex.body.count, 2);
  assert.ok(!/Secret-|wh-gw|10\.77|mon|ops/.test(ex.text), 'something readable in the file');
  assert.match((await call(a, rootA, 'GET', '/api/activity')).text, /devices-export/);

  const wrong = await call(b, rootB, 'POST', '/api/devices/import', { bundle: ex.body, passphrase: 'Not-The-Passphrase' });
  assert.equal(wrong.status, 400);
  assert.match(wrong.body.error, /wrong passphrase/);
  const tampered = structuredClone(ex.body);
  tampered.sealed.data = Buffer.from(Buffer.from(tampered.sealed.data, 'base64').map((x, i) => (i === 5 ? x ^ 1 : x))).toString('base64');
  assert.equal((await call(b, rootB, 'POST', '/api/devices/import', { bundle: tampered, passphrase: PASS })).status, 400, 'a changed file');

  const im = await call(b, rootB, 'POST', '/api/devices/import', { bundle: ex.body, passphrase: PASS });
  assert.equal(im.status, 200, im.text);
  assert.deepEqual(im.body.added.map((x) => x.name).sort(), ['wh-gw', 'wh-snmp']);
  assert.deepEqual(im.body.skipped, []);
  const list = (await call(b, rootB, 'GET', '/api/devices')).body;
  const got = list.find((d) => d.name === 'wh-gw');
  const siteB = (await call(b, rootB, 'GET', '/api/sites')).body.find((x) => x.name === 'warehouse');
  assert.equal(got.site_id, siteB.id, 'site matched by name');
  assert.equal(got.enabled, false, 'added disabled');
  assert.deepEqual([got.hasCredentials, got.hasWriteAccount, got.username, got.write_username], [true, true, 'mon', 'ops']);
  assert.deepEqual([got.tags, got.notes, got.role, got.role_set], [['core', 'wh'], 'rack 2', 'switch', 'switch']);
  assert.equal(got.host2, '10.77.9.1', 'the second address travels too (SPEC M17.8)');
  const snmp = list.find((d) => d.name === 'wh-snmp');
  assert.deepEqual([snmp.method, snmp.snmp_port, snmp.hasSnmpCommunity], ['snmp', 1161, true]);
  assert.ok(!/Secret-/.test(JSON.stringify(list)), 'a secret in the API');

  // the same file again: both already there
  const again = await call(b, rootB, 'POST', '/api/devices/import', { bundle: ex.body, passphrase: PASS, enabled: true });
  assert.equal(again.status, 200, again.text);
  assert.deepEqual(again.body.added, []);
  assert.deepEqual(again.body.skipped.map((x) => x.reason).sort(), ['already here as wh-gw', 'already here as wh-snmp']);
});

test('a device signed in with an SSH key: no old password in the file, and the import says so', { timeout: 60000 }, async () => {
  const k = (await call(a, rootA, 'POST', '/api/ssh-keys', { name: 'fleet key' })).body;
  const d = await device(a, rootA, { name: 'by-key', host: '10.79.0.1', username: 'mon', password: 'Secret-Old-78', enabled: false });
  assert.equal((await call(a, rootA, 'PUT', `/api/devices/${d.id}`, { name: 'by-key', host: '10.79.0.1', sshKeyId: k.id })).status, 200);
  const ex = await call(a, rootA, 'POST', '/api/devices/export', { ids: [d.id], passphrase: PASS });
  const im = await call(b, rootB, 'POST', '/api/devices/import', { bundle: ex.body, passphrase: PASS });
  assert.equal(im.status, 200, im.text);
  assert.match(im.body.notes.join(), /by-key: signed in with the SSH key "fleet key", which is not in the file/);
  const got = (await call(b, rootB, 'GET', '/api/devices')).body.find((x) => x.name === 'by-key');
  assert.deepEqual([got.hasCredentials, got.ssh_key_id], [false, null]);
});

test('the pinned identity comes along; a site missing is said; enabled on request', { timeout: 60000 }, async () => {
  const r = await device(a, rootA, { name: 'far-gw', host: '10.78.0.1', siteId: (await call(a, rootA, 'POST', '/api/sites', { name: 'Far away' })).body.id, enabled: true });
  const ex = (await call(a, rootA, 'POST', '/api/devices/export', { ids: [r.id], passphrase: PASS })).body;
  const im = await call(b, rootB, 'POST', '/api/devices/import', { bundle: ex, passphrase: PASS, enabled: true });
  assert.equal(im.status, 200, im.text);
  assert.match(im.body.notes[0], /far-gw: no site "Far away" here, added without a site/);
  const d = (await call(b, rootB, 'GET', `/api/devices/${im.body.added[0].id}`)).body;
  assert.equal(d.enabled, true);
  assert.equal(d.site_id, null);
  assert.match((await call(b, rootB, 'GET', '/api/activity')).text, /devices-import/);
});

test('who may: a superadmin, signed in; strict input', { timeout: 60000 }, async () => {
  const d = await device(a, rootA, { name: 'who-gw', host: '10.79.0.1' });
  createUser(a, { username: 'bd-admin', password: 'Bundle-Admin-Pass-1', role: 'admin' });
  const admin = (await login(a.base, 'bd-admin', 'Bundle-Admin-Pass-1')).accessToken;
  assert.equal((await call(a, admin, 'POST', '/api/devices/export', { ids: [d.id], passphrase: PASS })).status, 403, 'an admin');
  const key = (await call(a, rootA, 'POST', '/api/keys', { name: 'bundle-key', role: 'admin' })).body.key; // a key is never superadmin
  const viaKey = await http(a.base, 'POST', '/api/devices/export', { headers: { 'X-API-Key': key }, body: { ids: [d.id], passphrase: PASS } });
  assert.equal(viaKey.status, 403, 'an API key');
  assert.match(viaKey.body.error, /API key/);

  const bad = (body) => call(a, rootA, 'POST', '/api/devices/export', body);
  assert.equal((await bad({ ids: [d.id], passphrase: 'short' })).status, 400, 'a short passphrase');
  assert.equal((await bad({ ids: [], passphrase: PASS })).status, 400);
  assert.equal((await bad({ ids: [d.id, d.id], passphrase: PASS })).status, 400);
  assert.equal((await bad({ ids: [d.id], passphrase: PASS, extra: 1 })).status, 400);
  assert.equal((await bad({ ids: [999999], passphrase: PASS })).status, 404);
  assert.equal((await call(b, rootB, 'POST', '/api/devices/import', { bundle: { format: 'other', version: 1 }, passphrase: PASS })).status, 400);
});
