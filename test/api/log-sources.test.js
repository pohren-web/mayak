// Queue 60 and 61 through the API: who changed a configuration, from the
// router's own log, shown with the comparison of two backups and told with
// backup.changed; and when each router last sent its log.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { syslogPort, udpSend } from '../helpers/syslog.js';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { answers, seedOf } from '../helpers/mock.js';
import { createUser } from '../helpers/users.js';

let srv; let root; let port; let dev; let other; let recv;
const got = [];
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  for (let attempt = 1; ; attempt++) {
    port = await syslogPort();
    srv = await startServer({ SYSLOG_PORT: String(port), SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '1000' });
    root = await adminToken(srv.base);
    const st = (await call('GET', '/api/logs/receiver')).body;
    if (st.status.udp === 'listening' || attempt === 3) break;
    await srv.stop();
  }
  const add = async (name, host, siteName) => {
    const site = (await call('POST', '/api/sites', root, { name: siteName })).body;
    const r = await call('POST', '/api/devices', root, { name, host, siteId: site.id, enabled: true, tags: [], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(r.status, 201, r.text);
    return r.body;
  };
  // the messages come from 127.0.0.1, so the router has to be there; the
  // simulator never answers for some pairs of id and address: take an id that does
  other = await add('ls-other', '10.99.0.9', 'LS2');
  for (let id = other.id + 1; !answers(seedOf(id, '127.0.0.1')); id++) await call('POST', '/api/devices', root, { name: `skip-${id}`, host: `10.99.1.${id}`, enabled: false, tags: [] });
  dev = await add('ls-gw', '127.0.0.1', 'LS');
  await waitFor(async () => (await call('GET', `/api/devices/${dev.id}`)).body.status === 'online');
  const hook = await call('POST', '/api/webhooks', root, { name: 'c', format: 'json', url: `http://127.0.0.1:${recv.address().port}/`, events: ['backup.changed'] });
  assert.equal(hook.status, 201, hook.text);
});
after(async () => { await srv.stop(); recv.close(); });

test('queue 60: who changed it, in the comparison and in the event', { timeout: 60000 }, async () => {
  const backup = async () => { const r = await call('POST', `/api/devices/${dev.id}/backup`); assert.equal(r.status, 200, r.text); return r.body.backupId; };
  const a = await backup();
  await udpSend(port, '<30>system,info filter rule added by winbox-3.41/tcp-msg(winbox):ivan@192.0.2.10/action:12 (/ip firewall filter add chain=input)');
  await waitFor(async () => (await call('GET', '/api/logs?q=ivan')).body.rows.some((r) => r.deviceId === dev.id));
  const renamed = await call('PUT', `/api/devices/${dev.id}`, root, { name: 'ls-gw-2', host: '127.0.0.1' }); // the simulator writes the name into its export
  assert.equal(renamed.status, 200, renamed.text);
  const b = await backup();
  const by = [{ account: 'ivan', address: '192.0.2.10', via: 'winbox', changes: 1 }];
  const diff = (await call('GET', `/api/backups/diff?a=${a}&b=${b}`)).body;
  assert.deepEqual([diff.logged, diff.sameDevice, diff.changedBy], [true, true, by]);
  await waitFor(() => got.length > 0);
  assert.deepEqual(got[0].data.changedBy, [{ account: 'ivan', from: '192.0.2.10', via: 'winbox', changes: 1 }]);
  assert.match(got[0].summary, /; by its log: ivan from 192\.0\.2\.10 \(winbox\) ×1$/);
  assert.doesNotMatch(JSON.stringify(got[0]), /firewall filter/, 'the changed line itself is not sent');
});

test('queue 168 (A8): the text of a script a router writes into its log is not kept', { timeout: 30000 }, async () => {
  await udpSend(port, '<30>system,info new script added by ssh-cmd:mayak-rw@192.0.2.10 (*1 = /system script add name=a8 source=":local p \\"Marker-7731\\"")');
  const row = await waitFor(async () => (await call('GET', '/api/logs?q=name=a8')).body.rows[0], 10000, 200);
  assert.equal(row.message, 'new script added by ssh-cmd:mayak-rw@192.0.2.10 (*1 = /system script add name=a8 source=[not kept])');
  assert.equal((await call('GET', '/api/logs?q=Marker-7731')).body.rows.length, 0);
});

test('queue 61: when each router last sent its log, within the sites of the user', { timeout: 30000 }, async () => {
  const r = await call('GET', '/api/logs/sources');
  assert.equal(r.status, 200, r.text);
  assert.deepEqual([r.body.receiver, r.body.silentHours], [true, 48]);
  const of = Object.fromEntries(r.body.sources.map((x) => [x.deviceId, x]));
  assert.ok(of[dev.id].lastAt > Date.now() - 60000 && of[dev.id].state !== 'never');
  assert.deepEqual([of[other.id].state, of[other.id].lastAt], ['never', null]);
  assert.deepEqual((await call('GET', '/api/dashboard')).body.silentLogs, []);
  createUser(srv, { username: 'ls-viewer', password: 'Ls-Viewer-Pass-1', role: 'viewer', sites: ['LS2'] });
  const viewer = (await login(srv.base, 'ls-viewer', 'Ls-Viewer-Pass-1')).accessToken;
  assert.deepEqual((await call('GET', '/api/logs/sources', viewer)).body.sources.map((x) => x.deviceId), [other.id]);
  assert.equal((await call('GET', '/api/logs/sources?x=1')).status, 400);
  assert.equal((await call('POST', '/api/acks', root, { kind: 'log-silent', deviceIds: [dev.id], reason: 'moved', days: 3 })).status, 400, 'which silence is not said');
});
