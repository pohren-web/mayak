// Services open over IPv6 (queue 167, SPEC M16.8) against a real RouterOS 7
// CHR: with a public IPv6 address and no IPv6 rule its services are listed,
// though a drop closes them over IPv4; the firewall MikroTik ships closes
// them. That a rule for ipsec-policy=in,ipsec takes nothing a stranger sends
// is counted, not read somewhere; and that the services answer over IPv6 at
// all is tried by the router itself. Everything is removed afterwards.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/open-ipv6.test.js"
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
const add = async (path, body) => { const x = await rest('PUT', path, body); made.unshift([path, x['.id']]); return x['.id']; };
const call = (method, url, body) => http(srv.base, method, url, { token, body });
const open6 = async () => { const b = await call('POST', `/api/devices/${id}/backup`); assert.ok(b.body.complete, b.text); return (await call('GET', '/api/security')).body.openIPv6; };

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  for (const name of ['LAN', 'WAN']) await add('/interface/list', { name });
  await add('/interface/list/member', { list: 'WAN', interface: 'ether1' });
  await add('/ipv6/address', { address: '2001:db8:77::1/64', interface: 'ether1', advertise: 'no' });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  const dev = await call('POST', '/api/devices', { name: 'chr-v6', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: 'mayak-ro', password: PASSWORD });
  assert.equal(dev.status, 201, dev.text);
  id = dev.body.id;
  await waitFor(async () => ((await call('GET', `/api/devices/${id}/uplinks`)).body.uplinks?.length) || null, 90000, 1000);
});
after(async () => {
  await srv?.stop();
  for (const [path, x] of made) await fetch(`${ADMIN_REST}${path}/${x}`, { method: 'DELETE', headers: admin });
});

test('open without an IPv6 rule, closed by the firewall MikroTik ships', { timeout: 240000 }, async (t) => {
  const list = await waitFor(async () => { const l = await open6(); return l.length ? l : null; }, 90000, 5000);
  t.diagnostic(JSON.stringify(list[0]));
  assert.deepEqual([list[0].id, list[0].verdict], [id, 'open']);
  assert.ok(list[0].services.includes('ssh (22)'), list[0].services.join());
  // the default IPv6 firewall of RouterOS 7 (/system default-configuration), its input chain
  const f = (body) => add('/ipv6/firewall/filter', { chain: 'input', ...body });
  await f({ action: 'accept', 'connection-state': 'established,related,untracked' });
  await f({ action: 'drop', 'connection-state': 'invalid' });
  await f({ action: 'accept', protocol: 'icmpv6' });
  await f({ action: 'accept', protocol: 'udp', 'dst-port': '33434-33534' });
  await f({ action: 'accept', protocol: 'udp', 'dst-port': '546', 'src-address': 'fe80::/10' });
  await f({ action: 'accept', protocol: 'udp', 'dst-port': '500,4500' });
  await f({ action: 'accept', protocol: 'ipsec-ah' });
  await f({ action: 'accept', protocol: 'ipsec-esp' });
  await f({ action: 'accept', 'ipsec-policy': 'in,ipsec' });
  await f({ action: 'drop', 'in-interface-list': '!LAN' });
  const left = await open6();
  assert.deepEqual(left, [], JSON.stringify(left));
});

test('services answer over IPv6, and a plain packet is not "in,ipsec"', { timeout: 120000 }, async (t) => {
  // the router speaks to itself here, not from the LAN: without the firewall of the test before
  for (const x of await rest('GET', '/ipv6/firewall/filter')) if (x.dynamic !== 'true') await rest('DELETE', `/ipv6/firewall/filter/${x['.id']}`);
  const before6 = async (policy) => add('/ipv6/firewall/raw', { chain: 'prerouting', action: 'passthrough', 'ipsec-policy': policy, comment: `mayak ${policy}` });
  await before6('in,ipsec'); await before6('in,none');
  const said = (await rest('POST', '/execute', { script: ':put ([/tool fetch url="http://[2001:db8:77::1]/" output=user as-value]->"status")', 'as-string': 'yes' }))?.ret;
  t.diagnostic(`fetch over IPv6: ${JSON.stringify(said)}`);
  assert.match(said || '', /finished/);
  const count = Object.fromEntries((await rest('GET', '/ipv6/firewall/raw')).filter((x) => x.comment?.startsWith('mayak ')).map((x) => [x.comment, Number(x.packets)]));
  t.diagnostic(JSON.stringify(count));
  assert.equal(count['mayak in,ipsec'], 0);
  assert.ok(count['mayak in,none'] > 0, 'the plain packets are counted by the other one');
});
