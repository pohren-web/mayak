// Log rules (SPEC M17.4): a rule fires when N matching lines arrive within
// M minutes from one device - once, then quiet for that device; it can be
// tried on the last 24 hours before it is saved; what it fired on is listed
// and told to the webhooks (log.rule). Admins of every site manage rules;
// changes are in the activity log.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { syslogPort, udpSend } from '../helpers/syslog.js';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
let port;
let dev;
let recv;
const got = [];

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  for (let attempt = 1; ; attempt++) {
    port = await syslogPort();
    srv = await startServer({ SYSLOG_PORT: String(port), SEED_DEMO: 'false' });
    root = await adminToken(srv.base);
    const st = (await call('GET', '/api/logs/receiver', root)).body;
    if (st.status.udp === 'listening' || attempt === 3) break;
    await srv.stop();
  }
  const site = (await call('POST', '/api/sites', root, { name: 'LR' })).body;
  dev = (await call('POST', '/api/devices', root, { name: 'lr-gw', host: '127.0.0.1', siteId: site.id, enabled: false, tags: ['edge'] })).body;
  const hook = await call('POST', '/api/webhooks', root, { name: 'rules', format: 'json', url: `http://127.0.0.1:${recv.address().port}/r`, events: ['log.rule'] });
  assert.equal(hook.status, 201, hook.text);
});
after(async () => { await srv.stop(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const send = (msg) => udpSend(port, msg);
async function stored(mark) {
  return waitFor(async () => (await call('GET', `/api/logs?q=${mark}`, root)).body.rows.find((r) => r.deviceId === dev.id) || null, 15000, 200);
}
const flap = { name: 'ether2 flapping', pattern: 'ether2 link (down|up)', regex: true, topic: 'interface', severity: 6, siteId: null, tag: 'edge',
  deviceId: null, count: 3, minutes: 5, quietMinutes: 60, enabled: true };

test('M17.4: tried on the last 24 hours first; then saved, it fires once and is quiet', { timeout: 60000 }, async () => {
  for (const [i, s] of ['down', 'up', 'down', 'up'].entries()) await send(`<30>interface,info ether2 link ${s} old-${i}`);
  await send('<30>system,info ether2 link down wrong-topic');
  await stored('old-3');
  await stored('wrong-topic'); // the last one may come in a batch of its own
  const tried = await call('POST', '/api/log-rules/try', root, flap);
  assert.equal(tried.status, 200, tried.text);
  assert.equal(tried.body.fires.length, 1, JSON.stringify(tried.body));
  assert.deepEqual([tried.body.fires[0].deviceName, tried.body.fires[0].lines], ['lr-gw', 3]);
  assert.ok(tried.body.scanned >= 5);
  assert.equal((await call('GET', '/api/log-rules', root)).body.rules.length, 0, 'a try saves nothing');

  const made = await call('POST', '/api/log-rules', root, flap);
  assert.equal(made.status, 201, made.text);
  assert.equal(made.body.by, 'admin');
  for (const [i, s] of ['down', 'up', 'down', 'up', 'down'].entries()) await send(`<30>interface,info ether2 link ${s} new-${i}`);
  await waitFor(() => got.length >= 1 || null, 15000, 200);
  await stored('new-4');
  await new Promise((r) => setTimeout(r, 1000));
  assert.equal(got.length, 1, `quiet after firing: ${got.length} events`);
  assert.equal(got[0].event, 'log.rule');
  assert.match(got[0].summary, /^lr-gw \(127\.0\.0\.1\): log rule "ether2 flapping" — 3 lines within 5 min; last: ether2 link down new-2$/);
  const v = (await call('GET', '/api/log-rules', root)).body;
  assert.ok(v.rules[0].lastFired);
  assert.deepEqual([v.fired[0].ruleName, v.fired[0].deviceName, v.fired[0].lines], ['ether2 flapping', 'lr-gw', 3]);
  assert.match(v.fired[0].sample, /new-2$/);
});

test('M17.4: who may; what is refused; changes in the activity log', { timeout: 30000 }, async () => {
  await createUser(srv, { username: 'ira', password: 'Ira-Pass-123456', role: 'operator' });
  const ira = (await login(srv.base, 'ira', 'Ira-Pass-123456')).accessToken;
  assert.equal((await call('GET', '/api/log-rules', ira)).status, 200, 'everyone who sees logs sees the rules');
  assert.equal((await call('POST', '/api/log-rules', ira, flap)).status, 403);
  assert.equal((await call('POST', '/api/log-rules/try', ira, flap)).status, 403);
  for (const bad of [{ pattern: '(' }, { count: 0 }, { minutes: 2000 }, { severity: 9 }, { name: '' }, { deviceId: 999999 }]) {
    const r = await call('POST', '/api/log-rules', root, { ...flap, ...bad });
    assert.ok(r.status === 400 || r.status === 404, `${JSON.stringify(bad)}: ${r.status}`);
  }
  assert.equal((await call('POST', '/api/log-rules', root, { ...flap, extra: 1 })).status, 400, 'strict input');
  const id = (await call('GET', '/api/log-rules', root)).body.rules[0].id;
  const off = await call('PUT', `/api/log-rules/${id}`, root, { ...flap, enabled: false });
  assert.equal(off.status, 200, off.text);
  assert.equal(off.body.enabled, false);
  assert.equal((await call('DELETE', `/api/log-rules/${id}`, root)).status, 200);
  assert.equal((await call('DELETE', `/api/log-rules/${id}`, root)).status, 404);
  const log = (await call('GET', '/api/activity?limit=100', root)).body.map((a) => a.action);
  for (const a of ['log-rule-create', 'log-rule-update', 'log-rule-delete']) assert.ok(log.includes(a), a);
});

// SPEC M17.5: the digest of the last 24 hours, from what was stored
test('M17.5: the log digest names repeated failures, flapping ports and unexpected changes', { timeout: 30000 }, async () => {
  for (let i = 0; i < 3; i++) await send(`<26>system,error,critical login failure for user admin from 203.0.113.9 via ssh dg-${i}`);
  await send('<30>system,info filter rule added by api:olga@10.0.0.9 (*7 = /ip firewall filter add chain=input action=accept) dg-c');
  await send('<30>system,info,account user anna logged in from 192.0.2.77 via winbox');
  await send('<30>system,info device changed by winbox-3.41/tcp-msg(winbox):mayak-rw@10.0.0.5 (/interface set ether3 comment=x) dg-e');
  await stored('dg-e');
  // no account set as expected (the default): every list is a list, never
  // null - the page read `expected.length` and drew nothing (found on the
  // owner's PC after the 0.7.0 upgrade)
  const none = await call('GET', `/api/logs/digest?device=${dev.id}`, root);
  assert.equal(none.status, 200, none.text);
  assert.deepEqual(none.body.expected, []);
  for (const d of none.body.devices) for (const k of ['problems', 'changes']) assert.ok(Array.isArray(d[k]), `${k}: ${JSON.stringify(d[k])}`);
  assert.ok(none.body.devices[0].changes.some((x) => x.key === 'mayak-rw'), 'without expected accounts every account that changes a router is listed');
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'logs.expected_accounts': 'admin, mayak-rw' } })).status, 200);
  const r = await call('GET', `/api/logs/digest?device=${dev.id}`, root);
  assert.equal(r.status, 200, r.text);
  const d = r.body.devices[0];
  assert.equal(d.deviceName, 'lr-gw');
  const titles = [...d.problems, ...d.changes].map((x) => `${x.kind}: ${x.title}`);
  assert.ok(titles.includes('login-failures: 3 failed logins (from 203.0.113.9 ×3)'), titles.join('\n'));
  assert.ok(titles.some((t) => /^flapping: ether2 went down \d+ times$/.test(t)), titles.join('\n'));
  assert.ok(titles.includes('changed-by: 1 configuration change(s) by olga (via api ×1), not an account expected to change routers'), titles.join('\n'));
  assert.ok(!titles.some((t) => t.includes('mayak-rw')), 'an expected account is not listed');
  assert.ok(titles.includes('new-source: logged in from 192.0.2.77, not seen on this router before (anna ×1)'), titles.join('\n'));
  assert.match(d.problems[0].lines[0].message, /login failure/);
  // the parts, for the page to say it in another language
  const args = Object.fromEntries([...d.problems, ...d.changes].map((x) => [x.kind, x.args]));
  assert.deepEqual([args['login-failures'], args.flapping, args['changed-by'], args['new-source']],
    [{ list: '203.0.113.9 ×3' }, { port: 'ether2' }, { list: 'api ×1' }, { list: 'anna ×1' }]);
  // one block per site, from the same items (the site of lr-gw: LR)
  const block = r.body.sites.find((x) => x.siteId === d.siteId);
  assert.ok(block && block.site === 'LR' && block.routers === 1, JSON.stringify(r.body.sites));
  const lines = block.items.map((x) => x.title);
  assert.equal(lines[0], '3 failed logins on 1 router', lines.join('\n'));
  assert.ok(lines.includes('1 configuration change by olga on 1 router'), lines.join('\n'));
  assert.deepEqual(block.items[0].routers, [{ id: dev.id, name: 'lr-gw' }]);
  assert.deepEqual((await call('GET', `/api/logs/digest?site=${d.siteId}`, root)).body.sites.map((x) => x.siteId), [d.siteId]);
  assert.equal((await call('GET', '/api/logs/digest?x=1', root)).status, 400);
  assert.deepEqual((await call('GET', '/api/logs/digest?device=999999', root)).body.devices, []);
  // an item acknowledged (M17.3) leaves the digest
  const acked = await call('POST', '/api/acks', root, { kind: 'digest', deviceIds: [dev.id], ref: 'changed-by:olga', reason: 'olga is our contractor', days: 7 });
  assert.equal(acked.status, 200, acked.text);
  const after = (await call('GET', `/api/logs/digest?device=${dev.id}`, root)).body.devices[0];
  assert.ok(!after.changes.some((x) => x.key === 'olga') && after.changes.some((x) => x.kind === 'new-source'), JSON.stringify(after.changes));
  assert.equal((await call('POST', '/api/acks', root, { kind: 'digest', deviceIds: [dev.id], reason: 'x', days: 1 })).status, 400, 'a digest item needs its ref');
});
