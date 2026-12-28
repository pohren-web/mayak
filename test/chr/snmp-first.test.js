// SNMP against a real RouterOS 7 (SPEC M3.6): the CHR's own SNMPv2c agent
// (community mayak-lab, enabled by scripts/chr/ci-chr.sh, UDP 1161 on the
// host). An SNMP-only device gets status, version and traffic from the 64-bit
// IF-MIB counters; an SSH device tagged snmp-first is read in full once and
// over SNMP between full polls, its page keeping what only SSH reads.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const SNMP_PORT = Number(process.env.CHR_SNMP_PORT || 1161);
const COMMUNITY = 'mayak-lab';

let srv;
let token;

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '2000' });
  token = await adminToken(srv.base);
});
after(() => srv?.stop());

const device = async (id) => (await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body;
const ether1 = (d) => (d.interfaces || []).find((i) => i.name === 'ether1');

test('SNMP only: version, uptime and traffic from the 64-bit counters', { timeout: 90000 }, async (t) => {
  const made = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'chr-snmp', host: '127.0.0.1', method: 'snmp', snmpPort: SNMP_PORT, snmpCommunity: COMMUNITY } });
  assert.equal(made.status, 201, made.text);
  try {
    const d = await waitFor(async () => { const x = await device(made.body.id); return typeof ether1(x)?.rx_bps === 'number' ? x : null; }, 60000, 500);
    t.diagnostic(`snmp: ${d.routeros} up ${d.uptime}, ether1 rx ${ether1(d).rx_bps} tx ${ether1(d).tx_bps} bit/s`);
    assert.equal(d.status, 'online');
    assert.match(d.routeros || '', /^7\./);
    assert.equal(d.pollVia, 'snmp');
    assert.ok(ether1(d).rx_bps >= 0 && ether1(d).tx_bps >= 0);
    assert.equal(ether1(d).running, true);
  } finally {
    await http(srv.base, 'DELETE', `/api/devices/${made.body.id}`, { token });
  }
});

test('SNMP first: an SSH device read in full, then over SNMP; its page keeps the full read', { timeout: 120000 }, async (t) => {
  const made = await http(srv.base, 'POST', '/api/devices', { token, body: {
    name: 'chr-snmp-first', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: 'mayak-ro', password: PASSWORD,
    snmpPort: SNMP_PORT, snmpCommunity: COMMUNITY, tags: ['snmp-first'] } });
  assert.equal(made.status, 201, made.text);
  try {
    const full = await waitFor(async () => { const x = await device(made.body.id); return x.pollVia === 'ssh' ? x : null; }, 60000, 300);
    assert.equal(full.status, 'online');
    assert.ok(full.routing?.v4, 'the full poll read the routes');
    const between = await waitFor(async () => {
      const x = await device(made.body.id);
      return x.pollVia === 'snmp' && typeof ether1(x)?.rx_bps === 'number' ? x : null;
    }, 30000, 300);
    t.diagnostic(`between: ether1 rx ${ether1(between).rx_bps} bit/s, cpu ${between.cpu}, routes ${between.routing?.v4?.total}`);
    assert.equal(between.status, 'online');
    assert.equal(between.routeros, full.routeros, 'version kept from the full poll');
    assert.deepEqual(between.routing, full.routing, 'routes kept from the full poll');
    assert.equal(ether1(between).type, ether1(full).type);
    assert.equal(between.read_only, true, 'read-only badge kept');
  } finally {
    await http(srv.base, 'DELETE', `/api/devices/${made.body.id}`, { token });
  }
});
