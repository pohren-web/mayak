// Refused VPN logins (queue 164, SPEC M9.4) from the routers' logs, in the
// words a CHR 7.24.4 wrote (test/chr/old-vpn.test.js): shown on the Security
// page and told by the webhook event vpn.failed; names only to operators.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { syslogPort, udpSend } from '../helpers/syslog.js';
import { createUser } from '../helpers/users.js';

let srv; let root; let port; let id; let recv;
const got = [];
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });
const vpn = async (token) => (await call('GET', '/api/ids', token)).body.vpn;

before(async () => {
  recv = http_.createServer((req, res) => { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => { got.push(JSON.parse(b)); res.end(); }); });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  for (let attempt = 1; ; attempt++) {
    port = await syslogPort();
    srv = await startServer({ SYSLOG_PORT: String(port), SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '1000' });
    root = await adminToken(srv.base);
    if ((await call('GET', '/api/logs/receiver')).body.status.udp === 'listening' || attempt === 3) break;
    await srv.stop();
  }
  const site = (await call('POST', '/api/sites', root, { name: 'HQ' })).body.id;
  await call('POST', '/api/sites', root, { name: 'North' });
  const made = await call('POST', '/api/devices', root, { name: 'vpn-gw', host: '127.0.0.1', siteId: site, tags: [], username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  const hook = await call('POST', '/api/webhooks', root, { name: 'v', format: 'json', url: `http://127.0.0.1:${recv.address().port}/`, events: ['vpn.failed'] });
  assert.equal(hook.status, 201, hook.text);
});
after(async () => { await srv?.stop(); recv.close(); });

test('queue 164: refused VPN logins are counted, shown and told', { timeout: 60000 }, async () => {
  assert.deepEqual(await vpn(), []);
  // one message after the other: each is seen before the next is sent
  for (let i = 0; i < 12; i++) {
    await udpSend(port, '<30>pptp,info TCP connection established from 203.0.113.7');
    await udpSend(port, `<27>pptp,ppp,error <${i}>: user ${['anna', 'boris', 'admin'][i % 3]} authentication failed`);
    await waitFor(async () => (await vpn())[0]?.week === i + 1, 10000, 50);
  }
  await udpSend(port, '<27>system,error,critical login failure for user eve from 203.0.113.9 via ssh');
  const [x] = await vpn();
  assert.deepEqual([x.id, x.name, x.site, x.day, x.week, x.names, x.tried], [id, 'vpn-gw', 'HQ', 12, 12, 3, ['admin', 'anna', 'boris']]);
  assert.deepEqual(x.from.map((f) => [f.ip, f.n]), [['203.0.113.7', 12]]);
  const told = await waitFor(() => got[0], 15000, 100);
  assert.deepEqual([told.event, told.data.failures, told.data.names, told.data.ip], ['vpn.failed', 10, 3, '203.0.113.7']);
  assert.doesNotMatch(JSON.stringify(told), /anna|boris/, 'the accounts are only counted');
  assert.equal(got.length, 1);
});

test('queue 164: a viewer gets no names, another site nothing', { timeout: 30000 }, async () => {
  createUser(srv, { username: 'v-view', password: 'View-Pass-1234', role: 'viewer', sites: ['HQ'] });
  createUser(srv, { username: 'v-north', password: 'View-Pass-1234', role: 'admin', sites: ['North'] });
  const as = async (name) => (await login(srv.base, name, 'View-Pass-1234')).accessToken;
  const [x] = await vpn(await as('v-view'));
  assert.deepEqual([x.week, x.names, x.tried], [12, 3, []]);
  assert.deepEqual(await vpn(await as('v-north')), []);
});
