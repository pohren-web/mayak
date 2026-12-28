// Login attacks in the routers' syslog (SPEC M9.4), audit mode: an address
// that fails to log in 5 times in 10 minutes over the fleet is listed and
// told to the webhooks once; private addresses, the whitelist, Mayak's
// own address (learned from its logins) and its own accounts never count.
// Messages as RouterOS 7.24.4 writes them (test/fixtures/routeros/7.24.4/chr-login).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import zlib from 'node:zlib';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { syslogPort, udpSend, tcpSend, cefLogin, watched } from '../helpers/syslog.js';

let srv;
let root;
let port;
let recv;
const got = [];
let gw;
let marks = 0;
const geoAsked = [];
// a whole table is at least 100 000 ranges: filler, then the documentation networks
function geoTable() {
  const ip = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  const rows = ['0.0.0.0,0.255.255.255,ZZ'];
  for (let i = 0; i < 100000; i++) rows.push(`${ip(0x01000000 + i * 256)},${ip(0x01000000 + i * 256 + 255)},AU`);
  rows.push(`${ip(0x01000000 + 100000 * 256)},203.0.112.255,ZZ`, '203.0.113.0,203.0.113.255,UA', '203.0.114.0,255.255.255.255,ZZ',
    '::,2001:db7:ffff:ffff:ffff:ffff:ffff:ffff,ZZ', '2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,PL', '2001:db9::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ');
  return zlib.gzipSync(rows.join('\n') + '\n');
}

before(async () => {
  recv = http_.createServer((req, res) => {
    if (req.url.startsWith('/geoip/')) { // the monthly country table (queue 31), in DB-IP's form
      geoAsked.push(req.url);
      res.setHeader('Content-Type', 'application/gzip');
      res.end(geoTable());
      return;
    }
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  // a free port may be taken by another test server before this one binds it
  for (let attempt = 1; ; attempt++) {
    port = await syslogPort();
    srv = await startServer({ SYSLOG_PORT: String(port), MONITOR_INTERVAL_MS: '1000', GEOIP_FEED: 'on', GEOIP_FEED_URL: `http://127.0.0.1:${recv.address().port}/geoip/{month}.csv.gz` });
    root = await adminToken(srv.base);
    const st = (await call('GET', '/api/logs/receiver', root)).body;
    if ((st.status.udp === 'listening') || attempt === 3) break;
    await srv.stop();
  }
  const hook = await call('POST', '/api/webhooks', root, { name: 'attacks', format: 'json', url: `http://127.0.0.1:${recv.address().port}/ids`, events: ['ids.detected'] });
  assert.equal(hook.status, 201, hook.text);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  // the router the messages come from (attributed by the sender's address), polled as mayak-watch
  const made = await call('POST', '/api/devices', root, { name: 'ids-gw', host: '127.0.0.1', siteId: hq, username: 'mayak-watch', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  gw = made.body.id;
  createUser(srv, { username: 'ids-north', password: 'North-View-Pass-1', role: 'viewer', sites: ['BRANCH-NORTH'] });
});
after(async () => { await srv.stop(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const overview = async (token = root) => {
  const r = await call('GET', '/api/ids', token);
  assert.equal(r.status, 200, r.text);
  return r.body;
};
const listed = async (ip) => (await overview()).offenders.find((o) => o.ip === ip);
// sends messages, then a marker: once it is through, every message before it was read by the watch
async function send(...messages) {
  for (const m of messages) await udpSend(port, m);
  const mark = `ids-mark-${++marks}`;
  await udpSend(port, `<30>system,info ${mark}`);
  await watched(port, mark, async (q) => (await call('GET', `/api/logs?q=${q}`, root)).body.rows.length || null);
}
const failures = (n, ip, user = 'admin', via = 'ssh') => Array.from({ length: n }, () => `<10>system,error,critical login failure for user ${user} from ${ip} via ${via}`);

test('the fifth failure in ten minutes lists the address and tells the webhooks once', { timeout: 60000 }, async () => {
  const v = await overview();
  assert.deepEqual([v.mode, v.threshold, v.windowMinutes, v.timeoutHours, v.denied, v.syslog, v.canManage], ['audit', 5, 10, 72, false, true, true]);
  assert.deepEqual(v.offenders, []);
  assert.deepEqual(v.whitelist, []);

  await send(...failures(4, '203.0.113.50'));
  assert.equal(await listed('203.0.113.50'), undefined, 'four are not enough');
  await send(...failures(1, '203.0.113.50', 'root', 'rest-api'));
  const o = await listed('203.0.113.50');
  assert.ok(o, 'the fifth lists it');
  assert.deepEqual([o.failures, o.devices, o.users, o.vias, o.state, o.active], [5, [gw], ['admin', 'root'], ['ssh', 'rest-api'], 'detected', true]);
  assert.deepEqual(o.routers.map((d) => [d.name, d.site]), [['ids-gw', 'HQ']]);
  assert.ok(o.until - o.firstSeen >= 72 * 3600e3 - 1000);

  await waitFor(() => got.length || null, 10000, 100);
  assert.deepEqual([got[0].event, got[0].data.ip, got[0].data.failures, got[0].data.routers, got[0].data.vias],
    ['ids.detected', '203.0.113.50', 5, 1, ['ssh', 'rest-api']]);
  assert.equal(got[0].summary, '203.0.113.50 failed to log in 5 times on 1 router(s) via ssh, rest-api');

  // it keeps trying: counted on the listed entry, not told again
  await send(...failures(3, '203.0.113.50', 'support'));
  await waitFor(async () => ((await listed('203.0.113.50')).failures === 8) || null, 15000, 300);
  assert.deepEqual((await listed('203.0.113.50')).users, ['admin', 'root', 'support']);
  assert.equal(got.length, 1);
});

test('queue 31: the country of an address, from the local table', { timeout: 60000 }, async () => {
  await waitFor(async () => (await overview()).geoip?.month || null, 30000, 300);
  const v = await overview();
  assert.match(v.geoip.month, /^\d{4}-\d{2}$/);
  assert.equal(v.geoip.source, 'IP Geolocation by DB-IP', 'CC BY 4.0: the source is named');
  assert.ok(geoAsked.length >= 1 && geoAsked.every((u) => /^\/geoip\/\d{4}-\d{2}\.csv\.gz$/.test(u)), 'only the table is asked for, no address');
  assert.equal((await listed('203.0.113.50')).country, 'UA');
});

test('never counted: Mayak\'s own account and address, private addresses, refused connections (by default)', { timeout: 60000 }, async () => {
  // Mayak, as the router sees it: learned only from a CEF event over TCP from
  // the router's own address - a datagram's sender can be forged (attack review A5),
  // and so can a message without RouterOS's own fields (A6, ADR-0011)
  await tcpSend(port, cefLogin('mayak-watch', '198.51.100.30'));
  await waitFor(async () => ((await overview()).learned.includes('198.51.100.30')) || null, 15000, 200);
  await send(
    ...failures(6, '198.51.100.20', 'mayak-watch'), // its own account: a wrong stored password, not an attack
    ...failures(6, '198.51.100.30'),
    ...failures(6, '192.168.5.5', 'admin', 'winbox'),
    ...Array.from({ length: 6 }, () => '<30>system,info,account denied winbox/dude connect from 203.0.113.60'),
  );
  const v = await overview();
  assert.deepEqual(v.offenders.map((o) => o.ip), ['203.0.113.50']);
  assert.deepEqual(v.learned, ['198.51.100.30']);
});

test('another site\'s viewer sees nothing of it and cannot touch the whitelist', async () => {
  const north = (await login(srv.base, 'ids-north', 'North-View-Pass-1')).accessToken;
  const v = await overview(north);
  assert.deepEqual(v.offenders, [], 'the router it hit is in HQ');
  assert.equal(v.whitelist, undefined);
  assert.equal(v.learned, undefined);
  assert.equal(v.canManage, false);
  assert.equal((await call('POST', '/api/ids/whitelist', north, { cidr: '203.0.113.0/24' })).status, 403);
  assert.equal((await call('GET', '/api/ids?x=1', root)).status, 400);
  assert.equal((await call('GET', '/api/ids')).status, 401);
});

test('the whitelist: checked input; an entry forgets what it covers and stops counting it', { timeout: 60000 }, async () => {
  for (const bad of [{ cidr: 'x' }, { cidr: '203.0.113.1/24' }, { cidr: '0.0.0.0/0' }, { cidr: '203.0.113.0/24', note: 'n'.repeat(201) }, { cidr: '203.0.113.0/24', extra: 1 }])
    assert.equal((await call('POST', '/api/ids/whitelist', root, bad)).status, 400, JSON.stringify(bad));
  const add = await call('POST', '/api/ids/whitelist', root, { cidr: ' 203.0.113.0/24 ', note: 'our office' });
  assert.equal(add.status, 201, add.text);
  assert.deepEqual([add.body.cidr, add.body.note], ['203.0.113.0/24', 'our office']);
  assert.equal((await call('POST', '/api/ids/whitelist', root, { cidr: '203.0.113.0/24' })).status, 409);
  assert.equal(await listed('203.0.113.50'), undefined, 'whitelisted: no longer listed');
  await send(...failures(6, '203.0.113.70'));
  assert.equal(await listed('203.0.113.70'), undefined);
  assert.match((await call('GET', '/api/activity', root)).text, /ids-whitelist-add/);
  assert.deepEqual((await overview()).whitelist.map((e) => e.cidr), ['203.0.113.0/24']);

  assert.equal((await call('DELETE', `/api/ids/whitelist/${add.body.id}`, root)).status, 200);
  assert.equal((await call('DELETE', `/api/ids/whitelist/${add.body.id}`, root)).status, 404);
  await send(...failures(5, '203.0.113.71'));
  assert.ok(await listed('203.0.113.71'), 'counted again once removed');
});

test('the settings: off counts nothing; refused connections counted when asked', { timeout: 60000 }, async () => {
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'ids.mode': 'off' } })).status, 200);
  await send(...failures(6, '198.18.5.5'));
  assert.equal(await listed('198.18.5.5'), undefined);
  assert.equal((await overview()).mode, 'off');

  const set = await call('PUT', '/api/settings', root, { values: { 'ids.mode': 'audit', 'ids.denied': 'on', 'ids.threshold': 3 } });
  assert.equal(set.status, 200, set.text);
  await send(...Array.from({ length: 3 }, () => '<30>system,info,account denied winbox/dude connect from 198.18.9.9'));
  const o = await listed('198.18.9.9');
  assert.ok(o);
  assert.deepEqual([o.failures, o.users, o.vias], [3, [], ['winbox/dude']]);
});

test('queue 33: the country goes with the webhook event', { timeout: 60000 }, async () => {
  await waitFor(async () => (await overview()).geoip?.month || null, 30000, 300);
  const before = got.length;
  await send(...failures(3, '203.0.113.88'));
  assert.equal((await listed('203.0.113.88')).country, 'UA');
  await waitFor(() => got.slice(before).find((e) => e.data.ip === '203.0.113.88') || null, 10000, 100);
  const e = got.slice(before).find((x) => x.data.ip === '203.0.113.88');
  assert.equal(e.data.country, 'UA');
  assert.match(e.summary, /^203\.0\.113\.88 \(UA\) failed to log in 3 times/);
});

test('queue 34: a RouterOS script for the countries chosen, never sent to a router', { timeout: 60000 }, async () => {
  await waitFor(async () => (await overview()).geoip?.month || null, 30000, 300);
  assert.deepEqual((await overview()).countries, ['AU', 'PL', 'UA']);
  const get = (q) => fetch(`${srv.base}/api/ids/countries.rsc?${q}`, { headers: { Authorization: `Bearer ${root}` } });
  let r = await get('countries=ua');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-type'), /^text\/plain/);
  assert.match(r.headers.get('content-disposition'), /filename="mayak-countries\.rsc"/);
  let text = await r.text();
  assert.match(text, /^# Mayak: address-list "mayak-countries" for UA, 1 IPv4 and 0 IPv6 networks\n/);
  assert.match(text, /IP Geolocation by DB-IP \d{4}-\d{2} .*CC BY 4\.0/);
  assert.match(text, /\n\/ip firewall address-list\nremove \[find list=mayak-countries\]\nadd list=mayak-countries address=203\.0\.113\.0\/24 comment=UA\n$/);
  assert.doesNotMatch(text, /ipv6/);

  r = await get('countries=PL,UA,pl&list=geo.block&family=both');
  text = await r.text();
  assert.equal(r.status, 200, text);
  assert.match(text, /for PL, UA, 1 IPv4 and 1 IPv6 networks/);
  assert.match(text, /\/ipv6 firewall address-list\nremove \[find list=geo\.block\]\nadd list=geo\.block address=2001:db8::\/32 comment=PL\n/);
  // the 100 000 neighbouring AU ranges are one network range: merged
  text = await (await get('countries=AU')).text();
  assert.ok(text.split('\nadd ').length - 1 < 20, text.slice(0, 300));

  for (const [q, want] of [['', 'countries required'], ['countries=XX', 'unknown country "XX"'], ['countries=UA&family=ip4', 'family must be'],
    ['countries=UA&list=a%20b', 'list: letters'], ['countries=UA&list=x%3By', 'list: letters'], ['countries=UA&router=1', 'unknown query parameter']]) {
    const bad = await get(q);
    assert.equal(bad.status, 400, q);
    assert.match((await bad.json()).error, new RegExp(want.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), q);
  }
  assert.equal((await fetch(`${srv.base}/api/ids/countries.rsc?countries=UA`)).status, 401);
});
