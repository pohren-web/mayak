// Jumps in the firewall (queue 182, SPEC M16.8) against a real RouterOS 7 CHR:
// for each set of rules what Mayak says of a service, and what a connection
// from outside really meets. This machine is the stranger: it comes in by
// ether1, over the port QEMU forwards to the router's FTP (21). The rules
// touch that port alone and are removed after each set.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/exposure-jumps.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const FTP_PORT = Number(process.env.CHR_FTP_PORT || 2121);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const execute = async (script) => {
  const r = await fetch(`${ADMIN_REST}/execute`, { method: 'POST', headers: admin, body: JSON.stringify({ script, 'as-string': 'yes' }) });
  const said = (await r.json()).ret ?? '';
  assert.equal(said.trim(), '', `${script}: ${said}`);
};
// does the FTP service greet somebody who comes from outside?
const greets = () => new Promise((resolve) => {
  const c = net.createConnection({ host: '127.0.0.1', port: FTP_PORT });
  const done = (v) => { clearTimeout(timer); c.destroy(); resolve(v); };
  const timer = setTimeout(() => done(false), 4000);
  c.once('data', (d) => done(d.toString().startsWith('220')));
  c.once('error', () => done(false));
  c.once('close', () => done(false));
});

const T = 'protocol=tcp dst-port=21';
// [name, rules (table, words after "add"), what Mayak has to say]; "unclear"
// says nothing about the connection
const SETS = [
  ['no rule', [], 'open'],
  ['a chain that drops', [['filter', `chain=input action=jump jump-target=jt-a ${T}`], ['filter', `chain=jt-a action=drop ${T}`]], 'closed'],
  ['a chain that accepts before a drop', [['filter', `chain=input action=jump jump-target=jt-a ${T}`], ['filter', `chain=input action=drop ${T}`], ['filter', `chain=jt-a action=accept ${T}`]], 'open'],
  ['a chain that decides nothing, then a drop', [['filter', `chain=input action=jump jump-target=jt-a ${T}`], ['filter', `chain=input action=drop ${T}`], ['filter', 'chain=jt-a action=accept protocol=tcp dst-port=9']], 'closed'],
  ['return before the drop of the chain', [['filter', `chain=input action=jump jump-target=jt-a ${T}`], ['filter', `chain=jt-a action=return ${T}`], ['filter', `chain=jt-a action=drop ${T}`]], 'open'],
  ['return for another network only', [['filter', `chain=input action=jump jump-target=jt-a ${T}`], ['filter', `chain=jt-a action=return src-address=192.0.2.0/24 ${T}`], ['filter', `chain=jt-a action=drop ${T}`]], 'closed'],
  ['return in the input chain, then a drop', [['filter', `chain=input action=return ${T}`], ['filter', `chain=input action=drop ${T}`]], 'open'],
  ['a jump for another network only', [['filter', `chain=input action=jump jump-target=jt-a src-address=192.0.2.0/24 ${T}`], ['filter', `chain=jt-a action=drop ${T}`]], 'open'],
  ['a jump for all but another network', [['filter', `chain=input action=jump jump-target=jt-a src-address=!192.0.2.0/24 ${T}`], ['filter', `chain=jt-a action=drop ${T}`]], 'closed'],
  ['two chains deep', [['filter', `chain=input action=jump jump-target=jt-a ${T}`], ['filter', `chain=jt-a action=jump jump-target=jt-b ${T}`], ['filter', `chain=jt-b action=drop ${T}`], ['filter', `chain=jt-a action=accept ${T}`]], 'closed'],
  ['a drop in raw behind a jump', [['raw', `chain=prerouting action=jump jump-target=jt-r ${T}`], ['raw', `chain=jt-r action=drop ${T}`]], 'closed'],
  ['an accept in raw behind a jump, a drop in the filter', [['raw', `chain=prerouting action=jump jump-target=jt-r ${T}`], ['raw', `chain=jt-r action=accept ${T}`], ['filter', `chain=input action=drop ${T}`]], 'closed'],
  ['the traps for port scans (tcp-flags)', [['filter', 'chain=input action=drop protocol=tcp tcp-flags=!fin,!syn,!rst,!ack'], ['filter', 'chain=input action=drop protocol=tcp tcp-flags=fin,syn'], ['filter', 'chain=input action=drop protocol=tcp tcp-flags=fin,rst']], 'open'],
  ['a drop of the opening packet (tcp-flags)', [['filter', `chain=input action=drop tcp-flags=syn,!ack ${T}`]], 'closed'],
  ['an accept of the opening packet, a drop of the rest', [['filter', `chain=input action=accept tcp-flags=syn,!ack ${T}`], ['filter', `chain=input action=drop connection-state=new ${T}`]], 'open'],
  ['a drop for source or destination port 0', [['filter', 'chain=input action=drop protocol=tcp port=0']], 'open'],
];

let srv; let token; let id;
const call = (method, url, body) => http(srv.base, method, url, { token, body });
// RouterOS takes a second to put a new rule in force and calls it invalid till
// then (measured on 7.24.4): before that a connection meets the old rules
const inForce = (n) => waitFor(async () => {
  const mine = [];
  for (const table of ['filter', 'raw']) mine.push(...(await (await fetch(`${ADMIN_REST}/ip/firewall/${table}`, { headers: admin })).json()).filter((x) => x.comment === 'jt'));
  return (mine.length === n && mine.every((x) => x.invalid !== 'true')) || null;
}, 15000, 200);
const clean = () => execute('/ip firewall filter remove [find comment="jt"]; /ip firewall raw remove [find comment="jt"]');

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await execute('/interface list add name=WAN; /interface list member add list=WAN interface=ether1');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  const dev = await call('POST', '/api/devices', { name: 'chr-jumps', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: 'mayak-ro', password: PASSWORD });
  assert.equal(dev.status, 201, dev.text);
  id = dev.body.id;
  await waitFor(async () => ((await call('GET', `/api/devices/${id}/uplinks`)).body.uplinks?.length) || null, 90000, 1000);
});
after(async () => {
  await srv?.stop();
  await clean().catch(() => {});
  await execute('/interface list member remove [find list=WAN]; /interface list remove [find name=WAN]').catch(() => {});
});

test('what is said of a service is what a stranger meets', { timeout: 420000 }, async (t) => {
  const wrong = [];
  for (const [name, rules, want] of SETS) {
    for (const [table, words] of rules) await execute(`/ip firewall ${table} add ${words} comment="jt"`);
    await inForce(rules.length);
    const live = (await call('GET', `/api/devices/${id}/exposure?fresh=1`)).body.services?.find((x) => x.service === 'ftp');
    assert.ok((await call('POST', `/api/devices/${id}/backup`)).body.complete);
    const saved = (await call('GET', '/api/security')).body.openServices.find((x) => x.service === 'ftp');
    const real = await greets();
    t.diagnostic(`${name}: ${live?.verdict} (${live?.why}); by the backup ${saved?.verdict}; the service ${real ? 'answers' : 'is silent'}`);
    if (live?.verdict !== want || saved?.verdict !== want || real !== (want === 'open')) wrong.push({ name, want, live: live?.verdict, saved: saved?.verdict, real, why: live?.why });
    await clean();
    await inForce(0);
  }
  assert.deepEqual(wrong, []);
});
