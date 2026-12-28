// Attack review A14: the login-attack watch at the size of a fleet.
//  - the safety stop of new blocks an hour follows the number of routers
//    (a fixed 20 for the whole fleet is used up by the usual background on
//    30 routers) and, once it stopped auto mode, auto comes back by itself
//    and says so: whoever trips it on purpose (21 addresses) must not get an
//    unblocked run for good;
//  - an IPv6 source is counted under its /64: one network is one offender,
//    however many addresses it tries from;
//  - the overview counts the confirmed offenders an hour - what the limit is
//    measured against before auto is switched on (docs/AUTOBLOCK.md).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, tempDataDir, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD, allowWrites } from '../helpers/server.js';
import { syslogPort, tcpSend, cef, cefFailure, cefLogin, watched } from '../helpers/syslog.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;
let port;
let blocker;
let marks = 0;
const dataDir = tempDataDir();
const env = () => ({ SYSLOG_PORT: String(port), MONITOR_INTERVAL_MS: '1000' });

const call = (method, url, body) => http(srv.base, method, url, { token: root, body });
const overview = async () => (await call('GET', '/api/ids')).body;
const listed = async (ip) => (await overview()).offenders.find((o) => o.ip === ip);
// stored and read by the watch: a marker sent the same way has arrived
async function sent(...lines) {
  const mark = `a14-mark-${++marks}`;
  await tcpSend(port, ...lines, cef('script,info', mark));
  await watched(port, mark, async (q) => (await call('GET', `/api/logs?q=${q}`)).body.rows.length || null);
}
const blockedOn = (ip) => async () => {
  const o = await listed(ip);
  return o && o.state === 'blocked' && o.blocks.some((b) => b.deviceId === blocker && b.action === 'block' && b.error === '') ? o : null;
};
const settle = () => new Promise((r) => setTimeout(r, 2500)); // a block, if any, would be written by now

before(async () => {
  for (let attempt = 1; ; attempt++) {
    port = await syslogPort();
    srv = await startServer(env(), { dataDir });
    root = await adminToken(srv.base);
    const st = (await call('GET', '/api/logs/receiver')).body.status;
    if (st.tcp === 'listening' || attempt === 3) break;
    await srv.stop({ keepData: true });
  }
  const hq = (await call('GET', '/api/sites')).body.find((x) => x.name === 'HQ').id;
  const src = await call('POST', '/api/devices', { name: 'a14-src', host: '127.0.0.1', siteId: hq, username: 'mayak-watch', password: 'Stored-Pass-1' });
  assert.equal(src.status, 201, src.text);
  const made = await call('POST', '/api/devices', { name: 'a14-a', host: '10.98.0.1', enabled: false, siteId: hq, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  await allowWrites(srv.base, root, made.body.id);
  blocker = made.body.id;
  assert.equal((await call('PUT', `/api/devices/${blocker}`, { name: 'a14-a', host: hostFor(blocker, 98, writable), enabled: true, password: 'Stored-Pass-1' })).status, 200);
  await waitFor(async () => ((await call('GET', `/api/devices/${blocker}`)).body.status === 'online') || null, 20000, 300);
  assert.equal((await call('POST', '/api/ids/routers', { deviceIds: [blocker], block: true, confirm: true })).status, 200);
  assert.equal((await call('POST', '/api/ids/whitelist', { cidr: '198.51.100.0/24', note: 'office' })).status, 201);
  assert.equal((await call('POST', '/api/ids/whitelist', { cidr: '2001:db8:c:d::5', note: 'an admin at home' })).status, 201);
  await waitFor(async () => {
    await tcpSend(port, cefLogin('mayak-watch', '192.0.2.200'));
    return (await overview()).learned.includes('192.0.2.200') || null;
  }, 20000, 1000);
  const on = await call('PUT', '/api/settings', { values: { 'ids.mode': 'auto' }, confirm: true });
  assert.equal(on.status, 200, on.text);
});
after(() => srv?.stop());

test('A14: the limit follows the number of routers, and the overview counts the confirmed offenders an hour', { timeout: 60000 }, async () => {
  const v = await overview();
  assert.equal(v.maxPerHourAuto, true, 'the default: the limit is worked out from the number of routers');
  const list = (await call('GET', '/api/devices')).body;
  const routers = (list.devices || list.rows || list).filter((d) => d.method !== 'snmp').length;
  assert.ok(routers >= 2);
  assert.equal(v.maxPerHour, Math.max(20, 2 * routers), '2 new blocks an hour for every router Mayak logs in to, never under 20');
  assert.ok(v.rate && v.rate.confirmed24h === 0 && v.rate.confirmedPeakHour === 0, 'nothing confirmed yet');
  await sent(...Array.from({ length: 5 }, () => cefFailure('203.0.113.141')));
  await waitFor(blockedOn('203.0.113.141'), 15000, 300);
  const r = (await overview()).rate;
  assert.equal(r.confirmedPeakHour, 1);
  assert.deepEqual([r.confirmed24h, r.confirmed7d], [1, 1]);
  assert.ok(r.listed24h >= 1 && r.confirmedPeakAt > Date.now() - 2 * 3600000);
  // a number typed in is the limit, whatever the fleet
  assert.equal((await call('PUT', '/api/settings', { values: { 'ids.max_per_hour': 7 } })).status, 200);
  const typed = await overview();
  assert.deepEqual([typed.maxPerHour, typed.maxPerHourAuto], [7, false]);
  assert.equal((await call('PUT', '/api/settings', { values: { 'ids.max_per_hour': 0 } })).status, 200);
});

test('A14: an IPv6 source is counted under its /64 - one offender, blocked as the network', { timeout: 60000 }, async () => {
  // one failure from each of six addresses of one /64: no address reaches the threshold of 5
  await sent(...Array.from({ length: 6 }, (_, i) => cefFailure(`2001:db8:a:b::${i + 1}`)));
  const o = await waitFor(blockedOn('2001:db8:a:b::'), 15000, 300);
  assert.equal(o.net, '2001:db8:a:b::/64', 'the offender is the network');
  assert.equal(o.confirmed, true);
  assert.ok(o.failures >= 5);
  assert.equal((await overview()).offenders.filter((x) => x.ip.startsWith('2001:db8:a:b:')).length, 1, 'one offender for the network');
  // a /64 that holds an address never counted (the whitelist) is not blocked
  // as a whole: its addresses are counted one by one
  await sent(...Array.from({ length: 6 }, (_, i) => cefFailure(`2001:db8:c:d::${i + 10}`)));
  await settle();
  assert.deepEqual((await overview()).offenders.filter((x) => x.ip.startsWith('2001:db8:c:d:')), [], 'a network with a whitelisted address in it was listed as a whole');
  await sent(...Array.from({ length: 5 }, () => cefFailure('2001:db8:c:d::66')));
  const one = await waitFor(blockedOn('2001:db8:c:d::66'), 15000, 300);
  assert.equal(one.net, undefined, 'a single address');
  // released as the network
  const rel = await call('POST', '/api/ids/release', { ip: '2001:db8:a:b::', confirm: true });
  assert.equal(rel.status, 200, rel.text);
  const gone = await listed('2001:db8:a:b::');
  assert.deepEqual([gone.state, gone.active], ['released', false]);
});

test('A14: after the safety stop auto comes back by itself: said, kept over a restart, cancelled by a mode set by hand', { timeout: 120000 }, async () => {
  assert.equal((await call('PUT', '/api/settings', { values: { 'ids.max_per_hour': 1 } })).status, 200);
  const t0 = Date.now();
  await sent(...Array.from({ length: 5 }, () => cefFailure('203.0.113.151')), ...Array.from({ length: 5 }, () => cefFailure('203.0.113.152')),
    ...Array.from({ length: 5 }, () => cefFailure('203.0.113.153')));
  await waitFor(async () => ((await overview()).mode === 'audit') || null, 20000, 300);
  const v = await overview();
  assert.ok(v.resumeAt >= t0 + 55 * 60000 && v.resumeAt <= Date.now() + 61 * 60000, `auto comes back in an hour by default: resumeAt ${v.resumeAt}`);
  const log = (await call('GET', '/api/activity')).text;
  assert.match(log, /ids-paused/);
  assert.match(log, /more than 1 new blocks within an hour[^"]*comes back by itself/);

  // kept over a restart
  await srv.stop({ keepData: true });
  srv = await startServer(env(), { dataDir });
  root = (await login(srv.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken; // the password set before the restart
  const again = await overview();
  assert.equal(again.mode, 'audit');
  assert.equal(again.resumeAt, v.resumeAt, 'the time auto comes back was lost in a restart');

  // a person who sets the mode - audit as it is - decides: nothing comes back by itself
  assert.equal((await call('PUT', '/api/settings', { values: { 'ids.mode': 'audit' } })).status, 200);
  assert.equal((await overview()).resumeAt, null);
  await srv.stop({ keepData: true });
  srv = await startServer(env(), { dataDir });
  root = (await login(srv.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
  assert.equal((await overview()).resumeAt, null, 'a cancelled return came back with a restart');
  assert.equal((await overview()).mode, 'audit');
});
