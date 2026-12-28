// Queue 140 (SPEC M5, ADR-0014) against a real RouterOS 7 CHR: the VLANs of a
// bridge are read with the read-only account of the polls, over SSH and for a
// router polled over REST, on a router nobody marked for writing; a plan comes
// back and the router is as before.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const BR = 'br "look" 1';
const made = [];
const ids = {};
let srv;
let token;
async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
async function put(path, body) { const x = await rest('PUT', path, body); made.unshift(`${path}/${x['.id']}`); return x; }
const call = (method, url, body) => http(srv.base, method, url, { token, body });
const set = async () => JSON.stringify([await rest('GET', '/interface/bridge/vlan'), (await rest('GET', '/interface/bridge/port')).map((p) => [p.interface, p.pvid, p['frame-types']]), (await rest('GET', '/interface/bridge')).map((b) => [b.name, b['vlan-filtering'], b.pvid]), await rest('GET', '/system/scheduler')]);

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await put('/interface/bridge', { name: BR, 'protocol-mode': 'none', 'vlan-filtering': 'true' });
  await put('/interface/bridge/port', { bridge: BR, interface: 'ether2', pvid: '10' });
  await put('/interface/bridge/port', { bridge: BR, interface: 'ether3', 'frame-types': 'admit-only-vlan-tagged' });
  // as a script: REST reads no name with quotes in a list
  const q = `"${BR.replaceAll('"', '\\"')}"`;
  await rest('POST', '/execute', { script: `/interface bridge vlan add bridge=${q} vlan-ids=10 tagged=(${q},"ether3"); /interface bridge vlan add bridge=${q} vlan-ids=20-22 tagged=ether3`, 'as-string': '' });
  const rows = (await rest('GET', '/interface/bridge/vlan')).filter((r) => r.bridge === BR && r.dynamic !== 'true');
  assert.equal(rows.length, 2, JSON.stringify(rows));
  made.unshift(...rows.map((r) => `/interface/bridge/vlan/${r['.id']}`));
  await put('/interface/vlan', { name: 'look v10', interface: BR, 'vlan-id': '10' });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000', READ_ONLY: 'true' });
  token = await adminToken(srv.base);
  for (const [n, how] of [['ssh', { method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222) }], ['rest', { method: 'rest', apiPort: Number(process.env.CHR_HTTPS_PORT || 8443), sshPort: Number(process.env.CHR_SSH_PORT || 2222) }]]) {
    const dev = await call('POST', '/api/devices', { name: `look-${n}`, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD });
    assert.equal(dev.status, 201, dev.text);
    ids[n] = dev.body.id;
  }
  await waitFor(async () => ((await call('GET', '/api/devices')).body.every((d) => d.status === 'online')) || null, 90000, 500);
});
after(async () => {
  await srv?.stop();
  for (const p of made) await fetch(`${ADMIN_REST}${p}`, { method: 'DELETE', headers: admin });
});

for (const dev of ['ssh', 'rest']) {
  test(`queue 140: ${dev}: read with the read-only account, planned, nothing changed`, { timeout: 120000 }, async (t) => {
    const before = await set();
    const r = await call('GET', `/api/devices/${ids[dev]}/vlans`);
    assert.equal(r.status, 200, r.text);
    t.diagnostic(r.text);
    const b = r.body.bridges.find((x) => x.name === BR);
    assert.deepEqual([b.filtering, b.pvid, b.tagged, b.problem], [true, 1, ['10'], '']);
    assert.deepEqual(b.ports.map((p) => [p.name, p.pvid, p.tagged]), [['ether2', 10, []], ['ether3', 0, ['10', '20-22']]]);
    assert.deepEqual(b.interfaces.map((i) => [i.name, i.vlan]), [['look v10', 10]]);
    assert.deepEqual([b.ways, r.body.unsure], [[], []], 'Mayak comes by ether1, past the bridge, and the router says so');
    const p = await call('POST', `/api/devices/${ids[dev]}/vlans/plan`, { bridge: BR, filtering: true, pvid: 1, tagged: ['10'], ports: { ether2: { pvid: 20, tagged: [] }, ether3: { pvid: 0, tagged: ['10', '20-22'] } } });
    assert.equal(p.status, 200, p.text);
    assert.deepEqual(p.body.refused, []);
    assert.ok(p.body.do.some((x) => x.includes('pvid=20')), p.text);
    assert.equal(await set(), before, 'something changed on the router');
  });
}
