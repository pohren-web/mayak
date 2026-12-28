// Forged syslog (REVIEW R1, R2): syslog has no authentication, and a message
// whose sender address belongs to no router is still attributed to the router
// named in its header (SPEC M8.2, the Logs page). The attack watch must never
// act on such a message: no offender, no webhook, and a "logged in" line of
// Mayak's account never makes an address Mayak's own. Here the router
// is polled at 198.18.7.8; the test sends from 127.0.0.1, an address of no
// router, naming that router in the header.
// Since attack review A7 a message from an address of no device is stored
// only where every sender is accepted (SYSLOG_SENDERS=any, as here); by
// default it is counted and dropped (syslog-flood.test.js).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';
import { syslogPort, udpSend, tcpSend, cefLogin, watched } from '../helpers/syslog.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;
let port;
let far;
let marks = 0;

before(async () => {
  for (let attempt = 1; ; attempt++) { // a free port may be taken by another test server first
    port = await syslogPort();
    srv = await startServer({ SYSLOG_PORT: String(port), MONITOR_INTERVAL_MS: '1000', SYSLOG_SENDERS: 'any' });
    root = await adminToken(srv.base);
    const st = (await call('GET', '/api/logs/receiver', root)).body;
    if ((st.status.udp === 'listening') || attempt === 3) break;
    await srv.stop();
  }
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: 'far-gw', host: '198.18.7.8', siteId: hq, username: 'mayak-watch', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  far = made.body.id;
});
after(() => srv.stop());

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
async function send(...messages) {
  for (const m of messages) await udpSend(port, m);
  const mark = `forged-mark-${++marks}`;
  await udpSend(port, `<30>system,info ${mark}`);
  await watched(port, mark, async (q) => (await call('GET', `/api/logs?q=${q}`, root)).body.rows.length || null);
}

test('a message naming a router from an address of no router is logged, never counted or learned from', { timeout: 60000 }, async () => {
  const forged = Array.from({ length: 6 }, () => '<10>Oct 13 10:00:00 far-gw system,error,critical login failure for user admin from 203.0.113.80 via winbox');
  await send(...forged, '<30>Oct 13 10:00:01 far-gw system,info,account user mayak-watch logged in from 203.0.113.81 via ssh');
  const rows = (await call('GET', '/api/logs?q=203.0.113.80', root)).body.rows;
  assert.equal(rows.length, 6);
  assert.ok(rows.every((r) => r.deviceId === far && r.device === 'far-gw'), 'attributed by the host name for the Logs page (SPEC M8.2)');
  await new Promise((r) => setTimeout(r, 1000));
  const v = (await call('GET', '/api/ids', root)).body;
  assert.equal(v.mode, 'audit');
  assert.deepEqual(v.offenders, [], 'a forged message listed an address');
  assert.deepEqual(v.learned, [], 'a forged "logged in" made an address Mayak\'s own');
});

test('the Logs page marks a line attributed by the host name alone: anybody can write a router\'s name (REVIEW R17)', { timeout: 60000 }, async () => {
  await send('<30>Oct 13 10:00:02 far-gw system,info claims to be far-gw r17-by-name');
  const [row] = (await call('GET', '/api/logs?q=r17-by-name', root)).body.rows;
  assert.equal(row.deviceId, far, 'still attributed by the host name (SPEC M8.2)');
  assert.equal(row.src, '127.0.0.1');
  assert.equal(row.byName, true, 'not marked as attributed by the host name');
});

test('auto mode: a forged attack naming a router writes nothing to the routers that block (REVIEW R1)', { timeout: 60000 }, async () => {
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: 'far-blk', host: '10.92.0.1', enabled: false, siteId: hq, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  await allowWrites(srv.base, root, made.body.id);
  const blk = made.body.id;
  assert.equal((await call('PUT', `/api/devices/${blk}`, root, { name: 'far-blk', host: hostFor(blk, 92, writable), enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
  await waitFor(async () => ((await call('GET', `/api/devices/${blk}`, root)).body.status === 'online') || null, 20000, 300);
  assert.equal((await call('POST', '/api/ids/routers', root, { deviceIds: [blk], block: true, confirm: true })).status, 200);
  // the whitelist holds the admins' office, and Mayak's own address is
  // known: auto mode needs both (REVIEW R5). A router at 127.0.0.1 logs
  // Mayak's login, then goes, so 127.0.0.1 is an address of no router again.
  const src = await call('POST', '/api/devices', root, { name: 'src-gw', host: '127.0.0.1', siteId: hq, username: 'mayak-watch', password: 'Stored-Pass-1' });
  assert.equal(src.status, 201, src.text);
  await waitFor(async () => ((await call('GET', `/api/devices/${src.body.id}`, root)).body.status === 'online') || null, 20000, 300);
  // (a whitelist change makes the watch read the devices and their accounts again at once)
  assert.equal((await call('POST', '/api/ids/whitelist', root, { cidr: '198.51.100.0/24', note: 'office' })).status, 201);
  await waitFor(async () => {
    await tcpSend(port, cefLogin('mayak-watch', '192.0.2.200'));
    return (await call('GET', '/api/ids', root)).body.learned.includes('192.0.2.200') || null;
  }, 20000, 1000);
  assert.equal((await call('DELETE', `/api/devices/${src.body.id}`, root)).status, 200);
  const on = await call('PUT', '/api/settings', root, { values: { 'ids.mode': 'auto' }, confirm: true });
  assert.equal(on.status, 200, on.text);

  // the admins' office is the usual target; any public address works the same
  await send(...Array.from({ length: 8 }, () => '<10>Oct 13 10:00:00 far-gw system,error,critical login failure for user admin from 203.0.113.90 via winbox'));
  await new Promise((r) => setTimeout(r, 3000)); // blocks are written within a second or two
  const v = (await call('GET', '/api/ids', root)).body;
  assert.equal(v.mode, 'auto');
  assert.deepEqual(v.offenders, [], 'a forged message listed an address');
  const log = (await call('GET', '/api/activity', root)).body;
  assert.ok(!log.some((x) => /^ids-(block|paused)$/.test(x.action) || (x.target || '').includes('203.0.113.90')), JSON.stringify(log.slice(0, 5)));
});
