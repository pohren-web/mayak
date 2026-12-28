// What to improve on a router (queue 166, SPEC M7.16) against a real RouterOS
// 7 CHR: the defaults the judge believes in are the router's own, every
// command it shows is taken by RouterOS and sets the thing right, and Mayak
// still comes in afterwards, over a new connection. A command with addresses
// to fill in is refused as it stands and changes nothing. The throw-away VM's
// admin runs the commands and puts the old settings back.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/hardening.test.js"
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
// as a person would in the terminal; what RouterOS answers
const run = async (script) => (await rest('POST', '/execute', { script, 'as-string': 'yes' }))?.ret ?? '';
// the settings touched here, to be put back; www stays on: this test comes in by it
const SETTINGS = [['/ip/ssh', 'strong-crypto'], ['/tool/bandwidth-server', 'enabled'], ['/tool/mac-server', 'allowed-interface-list'], ['/tool/mac-server/mac-winbox', 'allowed-interface-list'],
  ['/ip/neighbor/discovery-settings', 'discover-interface-list'], ['/system/ntp/client', 'enabled'], ['/ip/upnp', 'enabled'], ['/ip/socks', 'enabled'], ['/ip/proxy', 'enabled'], ['/snmp', 'enabled']];

let srv; let token; let id;
const was = {}; const made = []; let services;
const add = async (path, body) => { const x = await rest('PUT', path, body); made.unshift([path, x['.id']]); };
const call = (method, url, body) => http(srv.base, method, url, { token, body });
const advised = async () => { const b = await call('POST', `/api/devices/${id}/backup`); assert.ok(b.body.complete, b.text); return (await call('GET', `/api/hardening?device=${id}`)).body[0].items; };

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  for (const [path, key] of SETTINGS) was[path] = (await rest('GET', path))[key];
  services = await rest('GET', '/ip/service');
  for (const name of ['LAN', 'WAN']) await add('/interface/list', { name });
  await add('/interface/list/member', { list: 'WAN', interface: 'ether1' });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  const dev = await call('POST', '/api/devices', { name: 'chr-hard', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: 'mayak-ro', password: PASSWORD });
  assert.equal(dev.status, 201, dev.text);
  id = dev.body.id;
  await waitFor(async () => ((await call('GET', `/api/devices/${id}/uplinks`)).body.uplinks?.length) || null, 90000, 1000);
});
after(async () => {
  await srv?.stop();
  for (const [path, key] of SETTINGS) if (was[path] !== undefined) await rest('POST', `${path}/set`, { [key]: was[path] });
  for (const s of services || []) if (s.dynamic !== 'true') await fetch(`${ADMIN_REST}/ip/service/${s['.id']}`, { method: 'PATCH', headers: admin, body: JSON.stringify({ disabled: s.disabled, address: s.address || '' }) });
  await run('/snmp community set [find default=yes] addresses=::/0');
  for (const [path, x] of made) await fetch(`${ADMIN_REST}${path}/${x}`, { method: 'DELETE', headers: admin });
});

test('the defaults are the router\'s own; every command is taken and helps', { timeout: 300000 }, async (t) => {
  t.diagnostic(`as they are: ${JSON.stringify(was)}`);
  for (const path of ['/ip/upnp', '/ip/socks', '/ip/proxy', '/snmp']) await rest('POST', `${path}/set`, { enabled: 'yes' });
  const items = await advised();
  t.diagnostic(items.map((x) => x.id).join(' '));
  const has = (x) => items.some((y) => y.id === x);
  // what RouterOS says it has, and what the judge made of the export, agree
  const on = (name) => services.some((s) => s.name === name && s.disabled !== 'true' && s.dynamic !== 'true');
  for (const n of ['telnet', 'ftp', 'www', 'api']) assert.equal(has(`service-${n}`), on(n), n);
  assert.equal(has('bandwidth-server'), was['/tool/bandwidth-server'] === 'true');
  assert.equal(has('ssh-crypto'), was['/ip/ssh'] !== 'true');
  assert.equal(has('ntp'), was['/system/ntp/client'] !== 'true');
  assert.equal(has('mac-server'), was['/tool/mac-server'] === 'all');
  assert.equal(has('mac-winbox'), was['/tool/mac-server/mac-winbox'] === 'all');
  assert.equal(has('neighbors'), ['all', 'static', '!dynamic', 'dynamic'].includes(was['/ip/neighbor/discovery-settings']));
  for (const x of ['upnp', 'socks', 'proxy', 'snmp-public']) assert.ok(has(x), x);

  for (const x of items) {
    if (x.id === 'service-www') continue; // this test comes in by it
    const said = await run(x.command);
    t.diagnostic(`${x.command.replaceAll('\n', ' ; ')} -> ${JSON.stringify(said)}`);
    if (x.command.includes('<YOUR-NETWORKS>')) {
      assert.notEqual(said.trim(), '', 'a list to fill in must be refused as it stands');
      for (const s of await rest('GET', '/ip/service')) if (s.name === 'ssh' && s.dynamic !== 'true') assert.ok(!s.address, 'the refused command changed nothing');
      assert.equal((await run(x.command.replace('<YOUR-NETWORKS>', '10.0.2.0/24'))).trim(), '', 'filled in, it is taken'); // QEMU's network: this machine is in it
    }
    else assert.equal(said.trim(), '', x.command);
  }
  // read back from the export of this RouterOS: 7.24 and 7.25 call the list available-from there
  const left = (await advised()).map((x) => x.id);
  assert.deepEqual(left, items.map((x) => x.id).filter((x) => x === 'service-www'));
});

test('Mayak still comes in, over a new connection', { timeout: 180000 }, async () => {
  await srv.stop(); // its session was opened before the changes
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  const dev = await call('POST', '/api/devices', { name: 'chr-hard-2', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: 'mayak-ro', password: PASSWORD });
  assert.equal(dev.status, 201, dev.text);
  await waitFor(async () => ((await call('GET', `/api/devices/${dev.body.id}`)).body.status === 'online') || null, 90000, 1000);
});
