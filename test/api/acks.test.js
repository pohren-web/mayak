// Acknowledged issues (SPEC M17.3) on the simulator: an item of the Security
// page or the dashboard is acknowledged with a reason for 1-30 days (the
// patch gap: until a newer release); it leaves its list for the
// "acknowledged" one, with who, why and until when, and comes back when
// brought back. Operators and up; activity log.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;
let id;
let oper;
let viewer;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: 'ack-gw', host: '10.92.0.1', enabled: false, siteId: hq, tags: ['sim-flagged'], username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  const host = hostFor(id, 92, writable);
  assert.equal((await call('PUT', `/api/devices/${id}`, root, { name: 'ack-gw', host, enabled: true, password: 'Stored-Pass-1', thresholds: { memory: 1 } })).status, 200);
  await createUser(srv, { username: 'otto', password: 'Otto-Pass-12345', role: 'operator' });
  await createUser(srv, { username: 'vic', password: 'Vic-Pass-123456', role: 'viewer' });
  oper = (await login(srv.base, 'otto', 'Otto-Pass-12345')).accessToken;
  viewer = (await login(srv.base, 'vic', 'Vic-Pass-123456')).accessToken;
  await waitFor(async () => (await security()).flagged.some((d) => d.id === id) || null, 20000, 300);
});
after(async () => { await srv.stop(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const security = async () => (await call('GET', '/api/security', root)).body;
const ack = (body, token = oper) => call('POST', '/api/acks', token, body);

test('M17.3: acknowledged, an item leaves its list for the acknowledged one; brought back, it returns', { timeout: 30000 }, async () => {
  assert.equal((await ack({ kind: 'flagged', deviceIds: [id], reason: 'lab router, flag known', days: 3 }, viewer)).status, 403);
  const r = await ack({ kind: 'flagged', deviceIds: [id], reason: 'lab router, flag known', days: 3 });
  assert.equal(r.status, 200, r.text);
  let v = await security();
  assert.ok(!v.flagged.some((d) => d.id === id), 'still listed as flagged');
  const a = v.acknowledged.find((x) => x.kind === 'flagged' && x.deviceId === id);
  assert.ok(a, JSON.stringify(v.acknowledged));
  assert.deepEqual([a.deviceName, a.reason, a.by, a.ref], ['ack-gw', 'lab router, flag known', 'otto', '']);
  const days = (Date.parse(`${a.until.replace(' ', 'T')}Z`) - Date.parse(`${a.at.replace(' ', 'T')}Z`)) / 86400000;
  assert.ok(Math.abs(days - 3) < 0.01, `until ${a.until}, at ${a.at}`);
  assert.equal((await call('GET', '/api/acks', viewer)).body.length >= 1, true, 'viewers see the list');

  assert.equal((await call('DELETE', '/api/acks', viewer, { kind: 'flagged', deviceId: id, ref: '' })).status, 403);
  assert.equal((await call('DELETE', '/api/acks', oper, { kind: 'flagged', deviceId: id, ref: '' })).status, 200);
  assert.equal((await call('DELETE', '/api/acks', oper, { kind: 'flagged', deviceId: id, ref: '' })).status, 404);
  v = await security();
  assert.ok(v.flagged.some((d) => d.id === id), 'not back after bringing it back');
  const log = (await call('GET', '/api/activity?limit=100', root)).body;
  assert.ok(log.some((x) => x.action === 'issue-ack' && x.target === 'ack-gw' && /flagged for 3 day\(s\): lab router/.test(x.detail)), 'issue-ack');
  assert.ok(log.some((x) => x.action === 'issue-unack' && x.target === 'ack-gw'), 'issue-unack');
});

test('M17.3: an open service, a certificate and a metric alert are acknowledged one by one', { timeout: 40000 }, async () => {
  let v = await security();
  const svc = v.openServices.find((o) => o.id === id);
  assert.ok(svc, 'the simulated router has a service open to anyone');
  assert.equal((await ack({ kind: 'open-service', deviceIds: [id], ref: svc.service, reason: 'firewalled upstream', days: 30 })).status, 200);
  v = await security();
  assert.ok(!v.openServices.some((o) => o.id === id && o.service === svc.service));

  const cert = v.certificates[0];
  if (cert) {
    assert.equal((await ack({ kind: 'certificate', deviceIds: [cert.id], ref: cert.name, reason: 'renewal ordered', days: 7 })).status, 200);
    assert.ok(!(await security()).certificates.some((c) => c.id === cert.id && c.name === cert.name));
  }

  await waitFor(async () => (await call('GET', '/api/alerts', root)).body.some((a) => a.deviceId === id && a.metric === 'memory') || null, 20000, 300);
  assert.equal((await ack({ kind: 'alert', deviceIds: [id], ref: 'memory', reason: 'known leak, reboot planned', days: 1 })).status, 200);
  assert.ok(!(await call('GET', '/api/alerts', root)).body.some((a) => a.deviceId === id && a.metric === 'memory'), 'the alert is still raised');
  assert.ok(!(await call('GET', `/api/alerts?device=${id}`, root)).body.some((a) => a.metric === 'memory'), 'still on the device page');
});

test('M17.3: a status that needs attention is acknowledged for that status only', { timeout: 40000 }, async () => {
  // a device pointed at another address meets "another router" there (the simulator's serial follows the address)
  const hq = (await call('GET', '/api/sites', root)).body.find((x) => x.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: 'moved-gw', host: '10.93.0.1', enabled: false, siteId: hq });
  assert.equal(made.status, 201, made.text);
  const mid = made.body.id;
  const first = hostFor(mid, 93, writable);
  assert.equal((await call('PUT', `/api/devices/${mid}`, root, { name: 'moved-gw', host: first, enabled: true })).status, 200);
  await waitFor(async () => { const d = (await call('GET', `/api/devices/${mid}`, root)).body; return d.status === 'online' && d.serial ? d : null; }, 20000, 250);
  const second = hostFor(mid, 94, writable);
  assert.equal((await call('PUT', `/api/devices/${mid}`, root, { name: 'moved-gw', host: second, enabled: true })).status, 200);
  await waitFor(async () => (await call('GET', `/api/devices/${mid}`, root)).body.status === 'other-device' || null, 20000, 250);
  const before = (await call('GET', '/api/dashboard', root)).body.summary;
  assert.ok(before.attention >= 1, JSON.stringify(before));

  assert.equal((await ack({ kind: 'status', deviceIds: [mid], reason: 'x', days: 1 })).status, 400, 'no status named');
  assert.equal((await ack({ kind: 'status', deviceIds: [mid], ref: 'online', reason: 'x', days: 1 })).status, 400, 'not a status that needs attention');
  assert.equal((await ack({ kind: 'status', deviceIds: [mid], ref: 'auth-failed', reason: 'x', days: 1 })).status, 409, 'not its status');
  assert.equal((await ack({ kind: 'status', deviceIds: [mid], ref: 'other-device', reason: 'x', untilRelease: true })).status, 400);
  const r = await ack({ kind: 'status', deviceIds: [mid], ref: 'other-device', reason: 'router swapped, new one checked on site', days: 2 });
  assert.equal(r.status, 200, r.text);
  const after_ = (await call('GET', '/api/dashboard', root)).body.summary;
  assert.equal(after_.attention, before.attention - 1);
  assert.equal(after_.attentionAcked, 1);
  assert.ok((await call('GET', '/api/acks', viewer)).body.some((a) => a.kind === 'status' && a.ref === 'other-device' && a.deviceId === mid));
  assert.equal((await call('DELETE', '/api/acks', oper, { kind: 'status', deviceId: mid, ref: 'other-device' })).status, 200);
  assert.equal((await call('GET', '/api/dashboard', root)).body.summary.attention, before.attention, 'brought back');
});

test('M17.3: what is refused', async () => {
  const bad = [
    [{ kind: 'nonsense', deviceIds: [id], reason: 'x', days: 1 }, 400],
    [{ kind: 'flagged', deviceIds: [], reason: 'x', days: 1 }, 400],
    [{ kind: 'flagged', deviceIds: [id], reason: ' ', days: 1 }, 400],
    [{ kind: 'flagged', deviceIds: [id], reason: 'x'.repeat(501), days: 1 }, 400],
    [{ kind: 'flagged', deviceIds: [id], reason: 'x', days: 0 }, 400],
    [{ kind: 'flagged', deviceIds: [id], reason: 'x', days: 31 }, 400],
    [{ kind: 'flagged', deviceIds: [id], reason: 'x', untilRelease: true }, 400],
    [{ kind: 'cve', deviceIds: [id], reason: 'x', days: 1 }, 400], // no CVE named
    [{ kind: 'flagged', deviceIds: [id], ref: 'x', reason: 'x', days: 1 }, 400],
    [{ kind: 'patch-gap', deviceIds: [id], reason: 'x', untilRelease: true }, 409], // the feed is off: no gap
    [{ kind: 'flagged', deviceIds: [999999], reason: 'x', days: 1 }, 404],
  ];
  for (const [body, status] of bad) {
    const r = await ack(body);
    assert.equal(r.status, status, `${JSON.stringify(body).slice(0, 120)}: ${r.status} ${r.text}`);
  }
});
