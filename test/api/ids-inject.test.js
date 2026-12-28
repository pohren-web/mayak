// A line break inside a router's message (attack review 2026-11-12, A6). The
// user name of a failed login is whatever the client sent. If RouterOS writes
// it into its remote log as it is, a line break in it ends the message, and
// what follows reads as more messages of the same router - over TCP, trusted
// ones: anybody who reaches a router's login port names the address to block.
// Mayak's side, as of 0.6.3 (ADR-0008 "Trust", message boundaries):
//   UDP  one datagram is one message, whatever is in it;
//   TCP  a "login failure" line cut before its "via <service>" is the sign
//        of a break put in, and the activity log says so.
// What RouterOS 7.24.4 really does was then seen on a CHR: it cuts the
// message itself, in every format, and separates messages over TCP only in
// the CEF format. So a message in the formats of this file - "default" with
// a priority, "syslog" - is never trusted, over TCP either: the lines below
// block nobody whatever their order. What may block: ids-cef.test.js, ADR-0011.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';
import { syslogPort, udpSend, tcpSend, cefLogin, watched } from '../helpers/syslog.js';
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
  const src = await call('POST', '/api/devices', { name: 'inj-src', host: '127.0.0.1', siteId: hq, username: 'mayak-watch', password: 'Stored-Pass-1' });
  assert.equal(src.status, 201, src.text);
  const made = await call('POST', '/api/devices', { name: 'inj-a', host: '10.95.0.1', enabled: false, siteId: hq, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  await allowWrites(srv.base, root, made.body.id);
  blocker = made.body.id;
  assert.equal((await call('PUT', `/api/devices/${blocker}`, { name: 'inj-a', host: hostFor(blocker, 95, writable), enabled: true, password: 'Stored-Pass-1' })).status, 200);
  await waitFor(async () => ((await call('GET', `/api/devices/${blocker}`)).body.status === 'online') || null, 20000, 300);
  assert.equal((await call('POST', '/api/ids/routers', { deviceIds: [blocker], block: true, confirm: true })).status, 200);
  assert.equal((await call('POST', '/api/ids/whitelist', { cidr: '198.51.100.0/24', note: 'office' })).status, 201);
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
const settle = () => new Promise((r) => setTimeout(r, 2500)); // a block, if any, would be written by now
async function marked(udp) {
  const mark = `inj-mark-${++marks}`;
  await (udp ? udpSend(port, `<30>system,info ${mark}`) : tcpSend(port, `<30>system,info ${mark}`));
  await watched(port, mark, async (q) => (await call('GET', `/api/logs?q=${q}`)).body.rows.length || null);
}
// the failed login of a client at `real` whose user name is: x, a line break, a whole
// failure line naming `victim`, a line break, y - as the router would send it
const injected = (victim, real) => `<10>system,error,critical login failure for user x\nlogin failure for user admin from ${victim} via ssh\ny from ${real} via ssh`;

test('A6, UDP: one datagram is one message - a line break in it makes no second one', { timeout: 60000 }, async () => {
  for (let i = 0; i < 5; i++) await udpSend(port, injected('203.0.113.64', '192.0.2.78'));
  await marked(true);
  const rows = (await call('GET', '/api/logs?q=203.0.113.64')).body.rows;
  assert.equal(rows.length, 5, 'one row a datagram on the Logs page');
  assert.ok(rows.every((r) => /^login failure for user x .* from 192\.0\.2\.78 via ssh$/.test(r.message)), JSON.stringify(rows[0]));
  assert.equal(await listed('203.0.113.64'), undefined, 'the address inside the user name was listed');
  // the failures are those of the client that sent the name: the last "from … via …" is the router's own
  const o = await listed('192.0.2.78');
  assert.ok(o, 'the real source is not listed');
  assert.deepEqual([o.failures, o.confirmed, o.blocks], [5, false, []]);
});

test('A6, TCP: the lines after a break put into a user name block nobody, and the activity log tells', { timeout: 60000 }, async () => {
  for (let i = 0; i < 5; i++) await tcpSend(port, injected('203.0.113.63', '192.0.2.77'));
  await marked(false);
  await settle();
  const o = await listed('203.0.113.63');
  assert.ok(!o || (o.confirmed === false && o.blocks.length === 0 && o.state === 'detected'), `the address inside the user name: ${JSON.stringify(o)}`);
  const log = (await call('GET', '/api/activity')).body;
  assert.ok(!log.some((x) => x.action === 'ids-block'), 'a write to the routers');
  const told = log.filter((x) => x.action === 'ids-injection');
  assert.equal(told.length, 1, `once for the router, not once a line: ${JSON.stringify(told)}`);
  assert.equal(told[0].target, 'inj-src');
  assert.match(told[0].detail, /login failure/);

  // what the router sends next in this format is not trusted either - no format
  // but CEF is (ADR-0011)
  await tcpSend(port, ...Array.from({ length: 5 }, () => '<10>system,error,critical login failure for user admin from 203.0.113.65 via ssh'));
  await marked(false);
  await settle();
  const next = await listed('203.0.113.65');
  assert.ok(next, 'still listed for a person to look at');
  assert.deepEqual([next.state, next.confirmed, next.blocks], ['detected', false, []]);
});
