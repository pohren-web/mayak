// REST certificate pinning end to end (REVIEW SEC-5): the server in live mode
// polls a RouterOS-shaped REST API over HTTPS on 127.0.0.1. The certificate
// is pinned on first use; when another certificate appears at the address,
// polling stops before the credentials are sent, the device is 'key-changed',
// and only an admin accepts exactly the certificate that was presented.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { startServer, http, adminToken, login, waitFor, ROOT } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

const USER = 'mayak-ro';
const PASSWORD = 'rest-pass-7';
const pem = (name) => fs.readFileSync(path.join(ROOT, 'test', 'fixtures', 'tls', name));
const tls = (n) => ({ key: pem(`router-${n}.key`), cert: pem(`router-${n}.crt`) });
const fingerprint = (n) => new crypto.X509Certificate(pem(`router-${n}.crt`)).fingerprint256.replaceAll(':', '').toLowerCase();

const answers = {
  '/rest/system/resource': {
    uptime: '1w2d3h4m5s', version: '7.24.4 (stable)', 'cpu-load': '7', 'cpu-count': '4',
    'free-memory': '805306368', 'total-memory': '1073741824', 'board-name': 'hAP ax^2', 'architecture-name': 'arm64',
  },
  '/rest/system/routerboard': { 'serial-number': 'HGB0REST01', model: 'hAP ax^2' },
  '/rest/system/health': [{ name: 'cpu-temperature', value: '48', type: 'C' }],
  '/rest/interface': [{ name: 'ether1', type: 'ether', 'mac-address': '02:00:00:00:00:01', running: 'true', disabled: 'false' }],
};

let srv;
let token;
let router;
let port;
let sawCredentials = 0; // requests that reached the handler, i.e. carried the password

before(async () => {
  router = https.createServer(tls('a'), (req, res) => {
    sawCredentials++;
    if (req.headers.authorization !== `Basic ${Buffer.from(`${USER}:${PASSWORD}`).toString('base64')}`) {
      res.writeHead(401).end();
      return;
    }
    const body = answers[req.url];
    if (!body) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(body));
  });
  router.on('tlsClientError', () => {}); // the refused handshake of the pinned client
  await new Promise((r) => router.listen(0, '127.0.0.1', r));
  port = router.address().port;
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '1000' });
  token = await adminToken(srv.base);
});
after(async () => {
  await srv.stop();
  router.closeAllConnections();
  await new Promise((r) => router.close(r));
});

const device = async (id) => (await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body;

test('the REST certificate is pinned on first use; another one is refused before the password is sent', { timeout: 60000 }, async () => {
  const created = await http(srv.base, 'POST', '/api/devices', {
    token, body: { name: 'rest-lab', host: '127.0.0.1', method: 'rest', apiPort: port, username: USER, password: PASSWORD },
  });
  assert.equal(created.status, 201, created.text);
  const id = created.body.id;

  const up = await waitFor(async () => { const d = await device(id); return d.status === 'online' ? d : null; }, 20000, 250);
  assert.equal(up.tls_fingerprint, fingerprint('a'), 'certificate A pinned on first use');
  assert.equal(up.serial, 'HGB0REST01');
  assert.equal(up.cpu, 7);
  assert.equal(up.temperature, 48);
  assert.equal(up.pending_identity, null);

  // Another machine takes over the address: new connections get certificate B.
  router.setSecureContext(tls('b'));
  router.closeAllConnections();
  const before = sawCredentials;
  const changed = await waitFor(async () => { const d = await device(id); return d.status === 'key-changed' ? d : null; }, 20000, 250);
  await new Promise((r) => setTimeout(r, 2500)); // a few more poll cycles
  assert.equal(sawCredentials, before, 'a request (with the password) reached the server with the new certificate');
  const still = await device(id);
  assert.equal(still.status, 'key-changed');
  assert.equal(still.tls_fingerprint, fingerprint('a'), 'the pin is not replaced silently');
  assert.deepEqual(still.pending_identity, { tlsFingerprint: fingerprint('b') });
  assert.match(changed.last_error, /certificate changed/);

  // Test Connection says the same, and sends nothing either.
  const tested = await http(srv.base, 'POST', `/api/devices/${id}/test`, { token });
  assert.equal(tested.body.status, 'key-changed');
  assert.equal(sawCredentials, before);

  // Only an admin accepts, and only exactly what was presented.
  createUser(srv, { username: 'op-rest', password: 'Operator-Pass-1', role: 'operator' });
  const op = (await login(srv.base, 'op-rest', 'Operator-Pass-1')).accessToken;
  const url = `/api/devices/${id}/accept-identity`;
  assert.equal((await http(srv.base, 'POST', url, { token: op, body: still.pending_identity })).status, 403);
  assert.equal((await http(srv.base, 'POST', url, { token, body: { tlsFingerprint: fingerprint('a') } })).status, 409);
  assert.equal((await http(srv.base, 'POST', url, { token, body: { tlsFingerprint: fingerprint('b'), extra: 1 } })).status, 400);
  const accepted = await http(srv.base, 'POST', url, { token, body: still.pending_identity });
  assert.equal(accepted.status, 200, accepted.text);
  assert.equal(accepted.body.tls_fingerprint, fingerprint('b'));
  assert.equal(accepted.body.pending_identity, null);

  const back = await waitFor(async () => { const d = await device(id); return d.status === 'online' ? d : null; }, 20000, 250);
  assert.equal(back.tls_fingerprint, fingerprint('b'));
  assert.ok(sawCredentials > before, 'polling resumed after the accept');

  const log = await http(srv.base, 'GET', '/api/activity', { token });
  const entry = log.body.find((a) => a.action === 'device-accept-identity');
  assert.ok(entry, 'accepting is in the activity log');
  assert.match(JSON.stringify(entry), new RegExp(fingerprint('b')));
});

// A1 (attack review 2026-11-12): a new address or port forgets the pinned
// certificate (right: it may be another service), so the stored password must
// not follow the device there - the next poll would trust the new address on
// first use and send it the credentials. An admin API key was enough.
test('A1: a new port without the password again is refused; the stored password never reaches it',
  { timeout: 60000 }, async () => {
    const created = await http(srv.base, 'POST', '/api/devices', {
      token, body: { name: 'rest-a1', host: '127.0.0.1', method: 'rest', apiPort: port, username: USER, password: PASSWORD },
    });
    assert.equal(created.status, 201, created.text);
    const id = created.body.id;
    await waitFor(async () => { const d = await device(id); return d.status === 'online' ? d : null; }, 20000, 250);

    const heard = []; // Authorization headers that reached the other service
    const other = https.createServer(tls('a'), (req, res) => {
      if (req.headers.authorization) heard.push(req.headers.authorization);
      res.writeHead(401).end();
    });
    other.on('tlsClientError', () => {});
    await new Promise((r) => other.listen(0, '127.0.0.1', r));
    try {
      const key = (await http(srv.base, 'POST', '/api/keys', { token, body: { name: 'a1-admin', role: 'admin' } })).body.key;
      const moved = await http(srv.base, 'PUT', `/api/devices/${id}`, {
        headers: { 'X-API-Key': key }, body: { name: 'rest-a1', host: '127.0.0.1', apiPort: other.address().port },
      });
      assert.equal(moved.status, 400, `moved without the password: ${moved.status} ${moved.text}`);
      assert.match(moved.body.error, /password/);
      await new Promise((r) => setTimeout(r, 3000)); // a few poll cycles
      assert.deepEqual(heard, [], 'the stored credentials were sent to the new port');
      const still = await device(id);
      assert.equal(still.api_port, port, 'the refused change was applied anyway');
      assert.equal(still.status, 'online');
    } finally {
      other.closeAllConnections();
      await new Promise((r) => other.close(r));
    }
  });
