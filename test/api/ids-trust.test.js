// The trust model of the login-attack watch (ADR-0008 "Trust", attack review
// 2026-11-12: A3, A4, A5). A message is trusted when it came over TCP from the
// router's management address and is a CEF event that proves itself (A6,
// ADR-0011); everything else that is attributed by the sender's address (UDP
// here) is untrusted: it may list an address, and it may never cause, hold
// back or prevent a write to a router.
//   A3  untrusted messages never count towards a block;
//   A4  an address listed from untrusted messages is still blocked once
//       trusted messages reach the threshold;
//   A5  Mayak's own address is learned from trusted messages only, and
//       every new one is in the activity log.
// The router whose syslog is read is polled at 127.0.0.1, where the test
// sends from: UDP is the forgeable way, TCP the trusted one.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';
import { syslogPort, udpSend, tcpSend, cefFailure, cefLogin, watched } from '../helpers/syslog.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;
let port;
let blocker;
let marks = 0;

before(async () => {
  for (let attempt = 1; ; attempt++) {
    port = await syslogPort();
    srv = await startServer({ SYSLOG_PORT: String(port), MONITOR_INTERVAL_MS: '1000' });
    root = await adminToken(srv.base);
    const st = (await call('GET', '/api/logs/receiver')).body.status;
    if ((st.udp === 'listening' && st.tcp === 'listening') || attempt === 3) break;
    await srv.stop();
  }
  const hq = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  const src = await call('POST', '/api/devices', { name: 'trust-src', host: '127.0.0.1', siteId: hq, username: 'mayak-watch', password: 'Stored-Pass-1' });
  assert.equal(src.status, 201, src.text);
  const made = await call('POST', '/api/devices', { name: 'trust-a', host: '10.94.0.1', enabled: false, siteId: hq, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  await allowWrites(srv.base, root, made.body.id);
  blocker = made.body.id;
  assert.equal((await call('PUT', `/api/devices/${blocker}`, { name: 'trust-a', host: hostFor(blocker, 94, writable), enabled: true, password: 'Stored-Pass-1' })).status, 200);
  await waitFor(async () => ((await call('GET', `/api/devices/${blocker}`)).body.status === 'online') || null, 20000, 300);
  assert.equal((await call('POST', '/api/ids/routers', { deviceIds: [blocker], block: true, confirm: true })).status, 200);
  assert.equal((await call('POST', '/api/ids/whitelist', { cidr: '198.51.100.0/24', note: 'office' })).status, 201);
  // Mayak's own address, as the router reports its login: over TCP
  await waitFor(async () => {
    await tcpSend(port, cefLogin('mayak-watch', '192.0.2.200'));
    return (await overview()).learned.includes('192.0.2.200') || null;
  }, 20000, 1000);
  const on = await call('PUT', '/api/settings', { values: { 'ids.mode': 'auto' }, confirm: true });
  assert.equal(on.status, 200, on.text);
});
after(() => srv.stop());

function call(method, url, body) { return http(srv.base, method, url, { token: root, body }); }
const overview = async () => (await call('GET', '/api/ids')).body;
const listed = async (ip) => (await overview()).offenders.find((o) => o.ip === ip);
const failure = (ip) => `<10>system,error,critical login failure for user admin from ${ip} via ssh`;
// stored and read by the watch: a marker sent the same way has arrived
async function sent(udp, ...lines) {
  const mark = `trust-mark-${++marks}`;
  if (udp) {
    for (const l of lines) await udpSend(port, l);
    await udpSend(port, `<30>system,info ${mark}`);
  } else {
    await tcpSend(port, ...lines, `<30>system,info ${mark}`);
  }
  await watched(port, mark, async (q) => (await call('GET', `/api/logs?q=${q}`)).body.rows.length || null);
}
const forged = (ip, n) => sent(true, ...Array.from({ length: n }, () => failure(ip)));
const real = (ip, n) => sent(false, ...Array.from({ length: n }, () => cefFailure(ip))); // a CEF event with RouterOS's own fields (ADR-0011)
const settle = () => new Promise((r) => setTimeout(r, 2500)); // a block, if any, would be written by now
const blockedOn = (ip) => async () => {
  const o = await listed(ip);
  return o && o.blocks.some((b) => b.deviceId === blocker && b.action === 'block' && b.error === '') ? o : null;
};

test('A3: forged messages never count towards a block - four over UDP and one real one block nothing', { timeout: 60000 }, async () => {
  const ip = '203.0.113.61';
  await forged(ip, 4);
  assert.equal(await listed(ip), undefined, 'four failures listed an address');
  await real(ip, 1);
  await settle();
  const o = await listed(ip);
  assert.ok(o, 'five failures, forged or not, are listed for a person to look at');
  assert.deepEqual([o.state, o.confirmed, o.blocks], ['detected', false, []], 'one trusted message out of five wrote to a router');
  assert.doesNotMatch((await call('GET', '/api/activity')).text, /203\.0\.113\.61/);

  // the threshold in trusted messages: four more
  await real(ip, 4);
  const b = await waitFor(blockedOn(ip), 20000, 300);
  assert.equal(b.confirmed, true);
  await waitFor(async () => ((await listed(ip)).state === 'blocked') || null, 15000, 300);
});

test('A4: an address listed from forged messages is not immune - trusted failures still block it', { timeout: 60000 }, async () => {
  const ip = '203.0.113.62';
  await forged(ip, 5);
  await settle();
  const o = await listed(ip);
  assert.ok(o, 'not listed');
  assert.deepEqual([o.state, o.confirmed, o.blocks], ['detected', false, []]);
  const until = o.until;

  await real(ip, 5);
  const b = await waitFor(blockedOn(ip), 20000, 300);
  assert.equal(b.confirmed, true);
  assert.ok(b.failures >= 10, `failures ${b.failures}`);
  assert.ok(b.until >= until, 'the listing time starts again with the block');
  await waitFor(async () => ((await listed(ip)).state === 'blocked') || null, 15000, 300);
  assert.match((await call('GET', '/api/activity')).text, /ids-block[^}]*203\.0\.113\.62/);
});

test('A5: Mayak\'s own address is learned from trusted messages only, and told in the activity log', { timeout: 60000 }, async () => {
  const ip = '192.0.2.201';
  // the forged line may be sent again and again: Mayak logs in to the router all the time
  for (let i = 0; i < 3; i++) {
    await sent(true, `<30>system,info,account user mayak-watch logged in from ${ip} via ssh`);
    await new Promise((r) => setTimeout(r, 700));
  }
  assert.deepEqual((await overview()).learned, ['192.0.2.200'], 'a forged "logged in" made an address Mayak\'s own');
  await real(ip, 6);
  await waitFor(blockedOn(ip), 20000, 300);

  // the address learned in before(): who, where, how — for a person to check
  const log = (await call('GET', '/api/activity')).body.filter((x) => x.action === 'ids-own-address');
  assert.equal(log.length, 1, JSON.stringify(log));
  assert.equal(log[0].target, '192.0.2.200');
  assert.match(log[0].detail, /trust-src/);
  assert.match(log[0].detail, /mayak-watch/);
});

test('I2: messages from the router\'s address that its own log does not have block nobody and teach nothing (queue 80)', { timeout: 60000 }, async () => {
  const src = (await call('GET', '/api/devices')).body.find((d) => d.name === 'trust-src');
  // the simulated router wrote down none of it: a computer behind its NAT sent the messages
  assert.equal((await call('PUT', `/api/devices/${src.id}`, { name: 'trust-src', host: '127.0.0.1', tags: ['sim-empty-log'] })).status, 200);
  const ip = '203.0.113.64';
  await real(ip, 6);
  const said = (target) => waitFor(async () => (await call('GET', '/api/activity')).body.find((x) => x.action === 'ids-unconfirmed' && x.target === target) || null, 20000, 300);
  const entry = await said(ip);
  assert.match(entry.detail, /^not blocked: the routers' own logs do not show 5 failed logins from it within 10m0s \(trust-src: 0\)/);
  await settle();
  const o = await listed(ip);
  assert.deepEqual([o.state, o.confirmed, o.blocks], ['detected', false, []]);
  await sent(false, cefLogin('mayak-watch', '192.0.2.203'));
  await settle();
  assert.deepEqual((await overview()).learned, ['192.0.2.200'], 'learned from a login the router does not know of');

  // the router has them in its log after all: the next failures block it
  assert.equal((await call('PUT', `/api/devices/${src.id}`, { name: 'trust-src', host: '127.0.0.1', tags: [] })).status, 200);
  const again = '203.0.113.65';
  await real(again, 5);
  await waitFor(blockedOn(again), 20000, 300);
});
