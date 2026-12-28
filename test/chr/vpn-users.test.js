// Who dials in to a router over PPP (queue 183, SPEC M16.8) against a real
// RouterOS 7 CHR: the router calls itself over PPTP, and Mayak, with the
// read-only account, over SSH and over REST, says who is connected, over what,
// and after the hang-up when it was - in UTC, though the router keeps its
// local time. The throw-away VM's admin sets this up and puts it back.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/vpn-users.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const HOW = { ssh: { method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222) }, rest: { method: 'rest', apiPort: Number(process.env.CHR_HTTPS_PORT || 8443) } };
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}

let srv; let token; let zone;
const made = [];
const add = async (path, body) => { const x = await rest('PUT', path, body); made.unshift([path, x['.id']]); return x; };
// a new device is read at once, an old one every few minutes only
async function users(how, name) {
  const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name, host: '127.0.0.1', ...HOW[how], username: 'mayak-ro', password: PASSWORD } });
  assert.equal(dev.status, 201, dev.text);
  try {
    const list = await waitFor(async () => {
      const r = await http(srv.base, 'GET', `/api/devices/${dev.body.id}/vpn-users`, { token });
      assert.equal(r.status, 200, r.text);
      return r.body.users.length ? r.body.users : null;
    }, 60000, 500);
    return Object.fromEntries(list.map((x) => [x.name, x]));
  } finally { await http(srv.base, 'DELETE', `/api/devices/${dev.body.id}`, { token }); }
}

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  zone = (await rest('GET', '/system/clock'))['time-zone-name'];
  await rest('POST', '/system/clock/set', { 'time-zone-name': 'Asia/Tokyo' });
  await rest('POST', '/interface/pptp-server/server/set', { enabled: 'yes' });
  await add('/ppp/secret', { name: 'lab-in', password: 'Lab-Only-1', 'local-address': '198.18.0.1', 'remote-address': '198.18.0.2' });
  await add('/ppp/secret', { name: 'lab-never', password: 'Lab-Only-1', service: 'l2tp' });
  await add('/ppp/secret', { name: 'lab-off', password: 'Lab-Only-1', service: 'pptp', disabled: 'yes' });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
});
after(async () => {
  await srv?.stop();
  for (const [path, x] of made) await fetch(`${ADMIN_REST}${path}/${x}`, { method: 'DELETE', headers: admin });
  await rest('POST', '/interface/pptp-server/server/set', { enabled: 'no' });
  if (zone) await rest('POST', '/system/clock/set', { 'time-zone-name': zone });
});

test('who is connected, over what, and when each was last there', { timeout: 240000 }, async (t) => {
  const client = await add('/interface/pptp-client', { name: 'lab-self', 'connect-to': '127.0.0.1', user: 'lab-in', password: 'Lab-Only-1', disabled: 'no' });
  // RouterOS 7.24.4 once left the port shut after the server was switched off and
  // on within seconds (the test before does it): switched on anew until it answers
  const here = () => waitFor(async () => ((await rest('GET', '/ppp/active')).some((x) => x.name === 'lab-in')) || null, 15000, 500);
  for (let i = 1; ; i++) {
    try { await here(); break; } catch (e) { if (i === 5) throw e; }
    t.diagnostic('the PPTP server does not answer: off and on again');
    await rest('POST', '/interface/pptp-server/server/set', { enabled: 'no' });
    await new Promise((r) => { setTimeout(r, 3000); });
    await rest('POST', '/interface/pptp-server/server/set', { enabled: 'yes' });
  }
  t.diagnostic(`active: ${JSON.stringify(await rest('GET', '/ppp/active'))}`);
  for (const how of ['ssh', 'rest']) {
    const u = await users(how, `chr-in-${how}`);
    assert.deepEqual([u['lab-in'].now, u['lab-in'].via, u['lab-in'].service], [true, 'pptp', 'any'], how);
    assert.deepEqual([u['lab-never'].usedAt, u['lab-never'].service, u['lab-never'].disabled], [null, 'l2tp', false], how);
    assert.deepEqual([u['lab-off'].usedAt, u['lab-off'].disabled], [null, true], how);
  }
  await rest('PATCH', `/interface/pptp-client/${client['.id']}`, { disabled: 'yes' });
  await waitFor(async () => (!(await rest('GET', '/ppp/active')).length) || null, 60000, 500);
  const out = Date.now();
  t.diagnostic(`secret: ${JSON.stringify((await rest('GET', '/ppp/secret?.proplist=name,service,disabled,last-logged-out')))}`);
  for (const how of ['ssh', 'rest']) {
    const u = (await users(how, `chr-out-${how}`))['lab-in'];
    assert.deepEqual([u.now, u.via], [false, ''], how);
    assert.ok(Math.abs(u.usedAt - out) < 90000, `${how}: ${new Date(u.usedAt).toISOString()}, hung up at ${new Date(out).toISOString()}`);
  }
});
