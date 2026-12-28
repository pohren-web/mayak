// Syslog receiver and Logs API (SPEC M8): UDP and TCP, RouterOS formats,
// attribution by the sender's address (ambiguous → nobody, a host name may
// break the tie), filters, scope, live updates, export, a busy port.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import WebSocket from 'ws';
import { syslogPort, udpSend } from '../helpers/syslog.js';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
let port;

const freePort = syslogPort;
const udp = (msg) => udpSend(port, msg);

function tcp(lines) {
  return new Promise((resolve, reject) => {
    const c = net.connect(port, '127.0.0.1', () => { c.end(lines.join('\n') + '\n'); });
    c.on('close', resolve);
    c.on('error', reject);
  });
}

const logs = async (qs, token = root) => {
  const r = await http(srv.base, 'GET', `/api/logs?${qs}`, { token });
  assert.equal(r.status, 200, r.text);
  return r.body.rows;
};
// the receiver writes in batches: wait until a marked message is stored
const find = (mark, qs = '', token = root) => waitFor(async () => (await logs(`q=${encodeURIComponent(mark)}&${qs}`, token))[0], 10000, 200);

before(async () => {
  // the port is free when picked, but ~20 test servers start in parallel: one
  // may take it before this server binds it — then try another port
  for (let attempt = 1; ; attempt++) {
    port = await freePort();
    srv = await startServer({ SYSLOG_PORT: String(port), SEED_DEMO: 'true', MONITOR_INTERVAL_MS: '1000' });
    root = await adminToken(srv.base);
    const st = (await http(srv.base, 'GET', '/api/logs/receiver', { token: root })).body;
    if ((st.status.udp === 'listening' && st.status.tcp === 'listening') || attempt === 3) break;
    await srv.stop();
  }
});
after(() => srv.stop());

test('receiver status, UDP in RouterOS formats, attribution by address', { timeout: 60000 }, async () => {
  const st = (await http(srv.base, 'GET', '/api/logs/receiver', { token: root })).body;
  assert.equal(st.enabled, true);
  assert.equal(st.status.udp, 'listening');
  assert.equal(st.status.tcp, 'listening');

  const sites = (await http(srv.base, 'GET', '/api/sites', { token: root })).body;
  const hq = sites.find((s) => s.name === 'HQ').id;
  const dev = (await http(srv.base, 'POST', '/api/devices', { token: root, body: { name: 'lab-gw', host: '127.0.0.1', siteId: hq } })).body;

  // default format; the device was added a moment ago: it is still recognised
  await udp('<28>system,warning,account login failure for user root from 203.0.113.9 via ssh mark-a1');
  const a = await waitFor(async () => { const r = await find('mark-a1'); return r && r.deviceId ? r : null; }, 15000, 500);
  assert.equal(a.deviceId, dev.id);
  assert.equal(a.device, 'lab-gw');
  assert.equal(a.siteId, hq);
  assert.equal(a.src, '127.0.0.1');
  assert.equal(a.severity, 4);
  assert.equal(a.topics, 'system,warning,account');
  assert.match(a.message, /^login failure for user root/);

  // RFC 3164 (remote-log-format=syslog)
  await udp('<30>Sep 27 02:20:27 lab-gw dhcp,info dhcp1 assigned 192.168.88.254 mark-a2');
  const b = await find('mark-a2');
  assert.deepEqual([b.deviceId, b.host, b.topics, b.severity], [dev.id, 'lab-gw', 'dhcp,info', 6]);

  // filters
  assert.ok((await logs(`device=${dev.id}&severity=warning`)).every((r) => r.severity <= 4));
  assert.ok((await logs(`device=${dev.id}&topic=dhcp`)).every((r) => r.topics.includes('dhcp')));
});

test('TCP with octet counting; ambiguous address: nobody, unless the host name breaks the tie', { timeout: 60000 }, async () => {
  const twin = (await http(srv.base, 'POST', '/api/devices', { token: root, body: { name: 'lab-twin', host: '127.0.0.1' } })).body;
  // two devices at 127.0.0.1 now: a message without a host name belongs to nobody
  await waitFor(async () => {
    await tcp([`<30>system,info config changed mark-b1-${Date.now()}`]);
    const r = (await logs('q=mark-b1'))[0];
    return r && r.deviceId === null ? r : null;
  }, 20000, 1000);
  // RFC 6587 octet counting over TCP, host name of one of them
  const msg = '<30>Sep 27 02:20:28 lab-twin system,info hello from the twin mark-b2';
  await tcp([`${msg.length} ${msg}`]);
  const r = await find('mark-b2');
  assert.equal(r.deviceId, twin.id);
  assert.equal(r.device, 'lab-twin');
  await http(srv.base, 'DELETE', `/api/devices/${twin.id}`, { token: root });
});

test('a line from the device\'s own address is not marked "by name" (REVIEW R17; the marked case: ids-forged.test.js)', { timeout: 60000 }, async () => {
  await udp('<30>Sep 27 02:20:30 lab-gw system,info from its own address mark-r17-addr');
  const byAddr = await find('mark-r17-addr');
  assert.equal(byAddr.device, 'lab-gw');
  assert.equal(byAddr.byName, false);
});

test('scope: other sites and unrecognised senders stay hidden', { timeout: 60000 }, async () => {
  createUser(srv, { username: 'north-op', password: 'North-Operator-1', role: 'operator', sites: ['BRANCH-NORTH'] });
  const op = (await login(srv.base, 'north-op', 'North-Operator-1')).accessToken;
  await udp('<30>system,info visible only to HQ mark-c1');
  await find('mark-c1');
  assert.equal((await logs('q=mark-c1', op)).length, 0, 'an operator of another site sees HQ logs');
  assert.equal((await logs('q=mark-b1', op)).length, 0, 'an operator sees messages of unrecognised senders');
  assert.ok((await logs('unknown=1')).every((r) => r.deviceId === null));
});

test('live updates and export', { timeout: 60000 }, async () => {
  const ticket = (await http(srv.base, 'POST', '/api/auth/ws-ticket', { token: root })).body.ticket;
  const ws = new WebSocket(`${srv.base.replace('http', 'ws')}/ws?ticket=${encodeURIComponent(ticket)}`);
  await new Promise((resolve, reject) => { ws.once('open', resolve); ws.once('error', reject); });
  const got = new Promise((resolve) => ws.on('message', (d) => {
    const ev = JSON.parse(d);
    if (ev.type === 'logs' && ev.rows.some((r) => r.message.includes('mark-d1'))) resolve(ev);
  }));
  await udp('<30>system,info live one mark-d1');
  const ev = await Promise.race([got, new Promise((_, rej) => setTimeout(() => rej(new Error('no live update')), 10000))]);
  assert.equal(ev.rows.find((r) => r.message.includes('mark-d1')).device, 'lab-gw');
  ws.close();

  await udp('<27>system,error =HYPERLINK("http://evil") mark-d2');
  await find('mark-d2');
  const csv = await http(srv.base, 'GET', '/api/logs/export?format=csv&q=mark-d2', { token: root });
  assert.equal(csv.status, 200);
  assert.match(csv.headers.get('content-disposition'), /attachment; filename="mayak-logs-.*\.csv"/);
  assert.match(csv.text, /^time,device,source,severity,topics,host,message/);
  assert.match(csv.text, /"'=HYPERLINK/, 'a message starting with = must not become a spreadsheet formula');
  const txt = await http(srv.base, 'GET', '/api/logs/export?format=txt&q=mark-d1', { token: root });
  assert.match(txt.text, /lab-gw\s+info\s+system,info live one mark-d1/);
  assert.equal((await http(srv.base, 'GET', '/api/logs/export?format=xml', { token: root })).status, 400);
});

test('a busy syslog port does not stop the server', { timeout: 60000 }, async () => {
  const second = await startServer({ SYSLOG_PORT: String(port) });
  try {
    const t = await adminToken(second.base);
    const st = (await http(second.base, 'GET', '/api/logs/receiver', { token: t })).body;
    assert.match(st.status.udp + st.status.tcp, /not listening/);
  } finally {
    await second.stop();
  }
});
