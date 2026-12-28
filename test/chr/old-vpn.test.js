// Old VPN servers (queue 161, SPEC M16.8) against a real RouterOS 7 CHR: what
// its /export says of a PPTP and an L2TP server that is switched on, read by
// Mayak from the backup it takes with the read-only account; and that a wrong
// VPN password is not reported as a failed login to the router, which is why
// the watch for login attacks does not count it. The throw-away VM's admin
// switches the servers on and puts everything back.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/old-vpn.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}

let srv; let token; let id;
const made = [];
const add = async (path, body) => { const x = await rest('PUT', path, body); made.unshift([path, x['.id']]); return x; };
const pptp = (enabled) => rest('POST', '/interface/pptp-server/server/set', { enabled });
const l2tp = (enabled, ipsec) => rest('POST', '/interface/l2tp-server/server/set', { enabled, 'use-ipsec': ipsec, ...(ipsec === 'no' ? {} : { 'ipsec-secret': 'Lab-Only-Secret-1' }) });
const seen = async () => {
  const b = await http(srv.base, 'POST', `/api/devices/${id}/backup`, { token });
  assert.ok(b.body.complete, b.text);
  return (await http(srv.base, 'GET', '/api/security', { token })).body.oldVPN.map((x) => `${x.service} ${x.problem} ${x.users}`);
};

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'chr-vpn', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: 'mayak-ro', password: PASSWORD } });
  assert.equal(dev.status, 201, dev.text);
  id = dev.body.id;
  await waitFor(async () => ((await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body.status === 'online') || null, 60000, 500);
});
after(async () => {
  await srv?.stop();
  for (const [path, x] of made) await fetch(`${ADMIN_REST}${path}/${x}`, { method: 'DELETE', headers: admin });
  await pptp('no');
  await l2tp('no', 'no');
});

test('the export of a PPTP and an L2TP server is understood', { timeout: 240000 }, async () => {
  assert.deepEqual(await seen(), [], 'both are off by default');
  await add('/ppp/secret', { name: 'mayak-vpn-any', password: 'Lab-Only-1' });
  await add('/ppp/secret', { name: 'mayak-vpn-pptp', password: 'Lab-Only-1', service: 'pptp' });
  await add('/ppp/secret', { name: 'mayak-vpn-off', password: 'Lab-Only-1', disabled: 'yes' });
  await pptp('yes');
  await l2tp('yes', 'no');
  assert.deepEqual(await seen(), ['vpn-pptp pptp 2', 'vpn-l2tp no-ipsec 1']);
  await l2tp('yes', 'yes');
  assert.deepEqual(await seen(), ['vpn-pptp pptp 2', 'vpn-l2tp ipsec-optional 1']);
  await l2tp('yes', 'required');
  assert.deepEqual(await seen(), ['vpn-pptp pptp 2']);
  // queue 186: a RADIUS server that lets in others, as the export says it
  const radius = async (on) => { await rest('POST', '/ppp/aaa/set', { 'use-radius': on }); await seen(); return (await http(srv.base, 'GET', '/api/security', { token })).body.oldVPN.map((x) => x.radius); };
  assert.deepEqual([await radius('yes'), await radius('no')], [[true], [false]]);
});

// queue 164: the same lines as internal/vpnwatch reads them. L2TP cannot be
// tried here: both ends need UDP 1701, and one router cannot be both.
test('pptp: a wrong VPN password, as the router writes it in its log', { timeout: 120000 }, async (t) => {
  const last = (await rest('GET', '/log')).at(-1)?.['.id'];
  const since = async () => { const all = await rest('GET', '/log'); return all.slice(all.findIndex((x) => x['.id'] === last) + 1); };
  await add('/interface/pptp-client', { name: 'mayak-pptp-self', 'connect-to': '127.0.0.1', user: 'mayak-vpn-any', password: 'Wrong-One', disabled: 'no' });
  const lines = await waitFor(async () => { const l = (await since()).filter((x) => x.topics.includes('pptp')); return l.some((x) => /authentication failed/.test(x.message)) ? l : null; }, 60000, 1000);
  for (const l of lines.slice(0, 8)) t.diagnostic(`${l.topics} | ${l.message}`);
  const refused = lines.find((l) => /authentication failed/.test(l.message));
  assert.deepEqual(refused.topics.split(',').sort(), ['error', 'ppp', 'pptp']);
  assert.match(refused.message, /^<[^>]*>: user mayak-vpn-any authentication failed( - .*)?$/);
  assert.ok(lines.some((l) => /^TCP connection established from 127\.0\.0\.1$/.test(l.message)), 'who had just connected');
  assert.ok(lines.every((l) => !l.message.startsWith('login failure for user')), 'not a login to the router');
});
