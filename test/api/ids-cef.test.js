// What a real RouterOS sends, and which of it may block (attack review
// 2026-11-12, A6; ADR-0011). Measured on a CHR 7.24.4
// (internal/routeros/lab_syslog_probe_test.go, the bytes in
// test/fixtures/routeros/7.24.4/chr-syslog-line-breaks):
//   - a line break in the user name of a failed login cuts the record of the
//     router's log into several, and each piece is sent as a message of its
//     own - in every format, over UDP and TCP. In the formats "default" and
//     "syslog" a piece that reads "login failure for user admin from <any
//     address> via ssh" is, byte for byte, what a real failure looks like;
//   - only the CEF format separates messages over TCP, and only there a real
//     login carries fields RouterOS writes itself after the text: app=,
//     duser=, outcome=, src=. A piece of a cut record never has outcome= and
//     src=: RouterOS escapes every "=" that came from the client.
// So a message may lead to a write on routers only when it is a CEF event
// whose own fields say what its text says. Everything else lists, at most.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';
import { syslogPort, udpSend, tcpSend, cef, cefFailure, cefLogin, cefSplit, cefSplitFields, watched } from '../helpers/syslog.js';
import { hostFor, writable } from '../helpers/mock.js';

// one server per transport: UDP counts only with IDS_TRUST_UDP, set at the start
function setup(prefix, net, env = {}) {
  const s = { marks: 0 };
  s.call = (method, url, body) => http(s.srv.base, method, url, { token: s.root, body });
  s.overview = async () => (await s.call('GET', '/api/ids')).body;
  s.listed = async (ip) => (await s.overview()).offenders.find((o) => o.ip === ip);
  s.send = (udp, ...lines) => (udp ? lines.reduce((p, l) => p.then(() => udpSend(s.port, l)), Promise.resolve()) : tcpSend(s.port, ...lines));
  // stored and read by the watch: a marker sent the same way has arrived
  s.sent = async (udp, ...lines) => {
    const mark = `${prefix}-mark-${++s.marks}`;
    await s.send(udp, ...lines, cef('script,info', mark));
    await watched(s.port, mark, async (q) => (await s.call('GET', `/api/logs?q=${q}`)).body.rows.length || null);
  };
  s.blockedOn = (ip) => async () => {
    const o = await s.listed(ip);
    return o && o.state === 'blocked' && o.blocks.some((b) => b.deviceId === s.blocker && b.action === 'block' && b.error === '') ? o : null;
  };
  s.start = async (udp) => {
    for (let attempt = 1; ; attempt++) {
      s.port = await syslogPort();
      s.srv = await startServer({ SYSLOG_PORT: String(s.port), MONITOR_INTERVAL_MS: '1000', ...env });
      s.root = await adminToken(s.srv.base);
      const st = (await s.call('GET', '/api/logs/receiver')).body.status;
      if ((st.udp === 'listening' && st.tcp === 'listening') || attempt === 3) break;
      await s.srv.stop();
    }
    const hq = (await s.call('GET', '/api/sites')).body.find((x) => x.name === 'HQ').id;
    const src = await s.call('POST', '/api/devices', { name: `${prefix}-src`, host: '127.0.0.1', siteId: hq, username: 'mayak-watch', password: 'Stored-Pass-1' });
    assert.equal(src.status, 201, src.text);
    const made = await s.call('POST', '/api/devices', { name: `${prefix}-a`, host: `10.${net}.0.1`, enabled: false, siteId: hq, username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    s.blocker = made.body.id;
    await allowWrites(s.srv.base, s.root, s.blocker);
    assert.equal((await s.call('PUT', `/api/devices/${s.blocker}`, { name: `${prefix}-a`, host: hostFor(s.blocker, net, writable), enabled: true, password: 'Stored-Pass-1' })).status, 200);
    await waitFor(async () => ((await s.call('GET', `/api/devices/${s.blocker}`)).body.status === 'online') || null, 20000, 300);
    assert.equal((await s.call('POST', '/api/ids/routers', { deviceIds: [s.blocker], block: true, confirm: true })).status, 200);
    assert.equal((await s.call('POST', '/api/ids/whitelist', { cidr: '198.51.100.0/24', note: 'office' })).status, 201);
    // Mayak's own address, as the router reports its login
    await waitFor(async () => {
      await s.send(udp, cefLogin('mayak-watch', '192.0.2.200'));
      return (await s.overview()).learned.includes('192.0.2.200') || null;
    }, 20000, 1000);
    const on = await s.call('PUT', '/api/settings', { values: { 'ids.mode': 'auto' }, confirm: true });
    assert.equal(on.status, 200, on.text);
  };
  return s;
}
const settle = () => new Promise((r) => setTimeout(r, 2500)); // a block, if any, would be written by now
const times = (n, f) => Array.from({ length: n }, f).flat();

const tcp = setup('cef', 96);
const udp = setup('cefu', 97, { IDS_TRUST_UDP: 'true' });
before(async () => { await Promise.all([tcp.start(false), udp.start(true)]); });
after(async () => { await Promise.all([tcp.srv?.stop(), udp.srv?.stop()]); });

test('CEF over TCP: Mayak\'s own address is learned and five real failed logins block', { timeout: 60000 }, async () => {
  await tcp.sent(false, ...times(5, () => cefFailure('203.0.113.80')));
  const o = await waitFor(tcp.blockedOn('203.0.113.80'), 20000, 300);
  assert.deepEqual([o.failures, o.confirmed, o.state, o.users, o.vias], [5, true, 'blocked', ['admin'], ['ssh']]);
  // the Logs page shows the text, the topics and the router's name - not the CEF wrapping
  const row = (await tcp.call('GET', '/api/logs?q=203.0.113.80')).body.rows[0];
  assert.deepEqual([row.message, row.topics, row.host, row.severity], ['login failure for user admin from 203.0.113.80 via ssh', 'system,error,critical', 'CHR', 2]);
});

test('A6, CEF over TCP: the pieces RouterOS makes of a user name with a line break block nobody', { timeout: 60000 }, async () => {
  // three logins, six lines that name the victim; then the name that spells the fields out
  await tcp.sent(false, ...times(3, () => cefSplit('203.0.113.81', '192.0.2.81')), ...times(5, () => cefSplitFields('203.0.113.83', '192.0.2.81')));
  await settle();
  for (const victim of ['203.0.113.81', '203.0.113.83']) {
    const o = await tcp.listed(victim);
    assert.ok(!o || (o.confirmed === false && o.blocks.length === 0 && o.state === 'detected'), `the address inside the user name: ${JSON.stringify(o)}`);
  }
  const log = (await tcp.call('GET', '/api/activity')).body;
  assert.ok(!log.some((x) => x.action === 'ids-block' && /203\.0\.113\.8[13]/.test(x.target)), 'a write to the routers');
  const told = log.filter((x) => x.action === 'ids-injection');
  assert.equal(told.length, 1, `once for the router, not once a line: ${JSON.stringify(told)}`);
  assert.equal(told[0].target, 'cef-src');

  // whoever sends such names does not switch the router's reports off: a real
  // attack reported next is blocked as before
  await tcp.sent(false, ...times(5, () => cefFailure('203.0.113.82')));
  await waitFor(tcp.blockedOn('203.0.113.82'), 20000, 300);
});

test('A6: a message in the format "default" or "syslog" is never trusted - a piece of a cut record reads as a real one', { timeout: 60000 }, async () => {
  // what a CHR sent over UDP for three logins with "x <LF> login failure … <LF> y" as the name
  const piece = (ip, header) => `${header}system,error,critical login failure for user admin from ${ip} via ssh`;
  await udp.sent(true, ...times(6, () => piece('203.0.113.84', '')), ...times(6, () => piece('203.0.113.85', '<27>Nov 13 18:53:18 CHR ')));
  await settle();
  for (const victim of ['203.0.113.84', '203.0.113.85']) {
    const o = await udp.listed(victim);
    assert.ok(o, `${victim}: listed for a person to look at`);
    assert.deepEqual([o.confirmed, o.state, o.blocks], [false, 'detected', []], victim);
  }
  // with IDS_TRUST_UDP a CEF datagram of the router counts, and its pieces do not
  await udp.sent(true, ...times(3, () => cefSplit('203.0.113.86', '192.0.2.86')), ...times(5, () => cefFailure('203.0.113.87')));
  await waitFor(udp.blockedOn('203.0.113.87'), 20000, 300);
  const o = await udp.listed('203.0.113.86');
  assert.ok(!o || (o.confirmed === false && o.blocks.length === 0), JSON.stringify(o));
});
