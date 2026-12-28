// SNMP monitoring end to end (REVIEW BUG-7, SPEC M3.6): the server in live
// mode polls a real SNMPv2c agent on 127.0.0.1 that answers with RouterOS-shaped
// data — RAM at hrStorage row 65536 and sensors in mtxrGaugeTable, as seen on
// a real RouterOS 7.24.4 router (test/fixtures/routeros/7.24.4/…/*-oid.txt).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import snmp from 'net-snmp';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const COMMUNITY = 'lab-community-7';
let srv;
let token;
let agent;
let agentPort;
let counters;
let rxBytes = 5_000_000_000n;
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(n); return b; };

// Start the agent on a random free port. Probing a port with a throw-away
// socket first is racy on Windows (EADDRINUSE), so the agent itself retries.
async function startAgent() {
  for (let i = 0; i < 20; i++) {
    const port = 20000 + Math.floor(Math.random() * 30000);
    let failed = false;
    const a = snmp.createAgent({ port, address: '127.0.0.1' }, (err) => { if (err && /bind|EADDRINUSE/.test(err.message)) failed = true; });
    await new Promise((r) => setTimeout(r, 200));
    if (!failed) return { agent: a, port };
  }
  throw new Error('no free UDP port for the SNMP agent');
}

function table(mib, name, oid, columns, rows) {
  mib.registerProvider({
    name, type: snmp.MibProviderType.Table, oid, maxAccess: snmp.MaxAccess['not-accessible'],
    tableColumns: columns.map(([number, colName, type]) => ({ number, name: colName, type, maxAccess: snmp.MaxAccess['read-only'] })),
    tableIndex: [{ columnName: columns[0][1] }],
  });
  for (const row of rows) mib.addTableRow(name, row);
}

function scalar(mib, name, oid, type, value) {
  mib.registerProvider({ name, type: snmp.MibProviderType.Scalar, oid, scalarType: type, maxAccess: snmp.MaxAccess['read-only'] });
  mib.setScalarValue(name, value);
}

before(async () => {
  ({ agent, port: agentPort } = await startAgent());
  agent.getAuthorizer().addCommunity(COMMUNITY);
  const mib = agent.getMib();
  const T = snmp.ObjectType;
  scalar(mib, 'sysUpTime', '1.3.6.1.2.1.1.3', T.TimeTicks, 63812800); // 1w9h15m28s
  scalar(mib, 'mtxrLicVersion', '1.3.6.1.4.1.14988.1.1.4.4', T.OctetString, '7.24.4');
  scalar(mib, 'mtxrBoardName', '1.3.6.1.4.1.14988.1.1.7.8', T.OctetString, 'hAP ax^2');
  table(mib, 'hrProcessorTable', '1.3.6.1.2.1.25.3.3.1', [[1, 'cpuIdx', T.Integer], [2, 'hrProcessorLoad', T.Integer]],
    [[1, 10], [2, 30]]);
  table(mib, 'hrStorageTable', '1.3.6.1.2.1.25.2.3.1', [[1, 'hrStorageIndex', T.Integer], [2, 'hrStorageType', T.OID],
    [3, 'hrStorageDescr', T.OctetString], [4, 'hrStorageAllocationUnits', T.Integer], [5, 'hrStorageSize', T.Integer],
    [6, 'hrStorageUsed', T.Integer]],
  [[65536, '1.3.6.1.2.1.25.2.1.2', 'main memory', 1024, 1048576, 262144],
    [131072, '1.3.6.1.2.1.25.2.1.4', 'system disk', 1024, 131072, 120000]]);
  table(mib, 'mtxrGaugeTable', '1.3.6.1.4.1.14988.1.1.3.100.1', [[1, 'mtxrGaugeIndex', T.Integer],
    [2, 'mtxrGaugeName', T.OctetString], [3, 'mtxrGaugeValue', T.Integer], [4, 'mtxrGaugeUnit', T.Integer]],
  [[17, 'cpu-temperature', 51, 1], [7101, 'board-temperature1', 36, 1], [7201, 'psu1-voltage', 241, 3]]);
  table(mib, 'ifTable', '1.3.6.1.2.1.2.2.1', [[1, 'ifIndex', T.Integer], [2, 'ifDescr', T.OctetString], [3, 'ifType', T.Integer],
    [6, 'ifPhysAddress', T.OctetString], [7, 'ifAdminStatus', T.Integer], [8, 'ifOperStatus', T.Integer]],
  [[1, 'ether1', 6, Buffer.from([2, 0, 0, 0, 0, 1]), 1, 1],
    [2, 'ether2', 6, Buffer.from([2, 0, 0, 0, 0, 2]), 1, 2],
    [3, 'wifi1', 71, Buffer.from([2, 0, 0, 0, 0, 3]), 2, 2]]);
  // IF-MIB ifXTable, indexed as ifTable: the 64-bit byte counters (SPEC M3.6).
  // ether1 starts past 2^32, so a 32-bit read would be wrong.
  table(mib, 'ifXTable', '1.3.6.1.2.1.31.1.1.1', [[1, 'ifXIndex', T.Integer], [6, 'ifHCInOctets', T.Counter64], [10, 'ifHCOutOctets', T.Counter64], [15, 'ifHighSpeed', T.Gauge]],
    [[1, u64(rxBytes), u64(1000n), 1000], [2, u64(0n), u64(0n), 100], [3, u64(0n), u64(0n), 0]]);
  counters = setInterval(() => { // ~8 Mbit/s in on ether1
    rxBytes += 100_000n;
    mib.setTableSingleCell('ifXTable', 6, [1], u64(rxBytes));
  }, 100);

  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '1500' });
  token = await adminToken(srv.base);
});
after(async () => {
  clearInterval(counters);
  await srv.stop();
  await new Promise((r) => agent.close(r));
});

async function addSNMPDevice(name, extra) {
  const r = await http(srv.base, 'POST', '/api/devices', { token, body: { name, host: '127.0.0.1', method: 'snmp', snmpPort: agentPort, ...extra } });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return r.body;
}

const device = async (id) => (await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body;

test('an SNMP device is polled: RAM found by type, sensors from mtxrGaugeTable, interfaces', { timeout: 30000 }, async () => {
  const created = await addSNMPDevice('snmp-lab', { snmpCommunity: COMMUNITY });
  assert.equal(created.snmp_port, agentPort);
  assert.equal(created.hasSnmpCommunity, true);
  const d = await waitFor(async () => { const x = await device(created.id); return x.status === 'online' ? x : null; }, 20000, 300);
  assert.equal(d.cpu, 20, 'average of the processor loads');
  assert.equal(d.memory, 25, 'hrStorageRam row 65536');
  assert.equal(d.temperature, 51, 'cpu-temperature gauge');
  assert.equal(d.voltage, 24.1, 'dV gauge');
  assert.equal(d.uptime, '1w9h15m28s');
  assert.equal(d.routeros, '7.24.4');
  assert.equal(d.board, 'hAP ax^2');
  const byName = Object.fromEntries(d.interfaces.map((i) => [i.name, i]));
  assert.deepEqual(Object.keys(byName).sort(), ['ether1', 'ether2', 'wifi1']);
  assert.equal(byName.ether1.running, true);
  assert.equal(byName.ether1.mac, '02:00:00:00:00:01');
  assert.equal(byName.ether1.speed, '1Gbps', 'queue 38: ifHighSpeed of a running port');
  assert.equal(byName.ether2.speed, null, 'a port that is down has no speed');
  assert.equal(byName.ether2.running, false);
  assert.equal(byName.wifi1.disabled, true);
  const metrics = (await http(srv.base, 'GET', `/api/metrics/${created.id}/available`, { token })).body;
  for (const m of ['cpu', 'memory', 'temperature', 'voltage']) assert.ok(metrics.includes(m), `no ${m} history`);
});

test('SNMP traffic (SPEC M3.6): rates from two polls of the 64-bit counters', { timeout: 30000 }, async () => {
  const created = await addSNMPDevice('snmp-traffic', { snmpCommunity: COMMUNITY });
  const d = await waitFor(async () => {
    const x = await device(created.id);
    const e1 = (x.interfaces || []).find((i) => i.name === 'ether1');
    return e1 && e1.rx_bps > 0 ? x : null;
  }, 20000, 300);
  const e1 = d.interfaces.find((i) => i.name === 'ether1');
  assert.ok(e1.rx_bps > 1e6 && e1.rx_bps < 1e8, `ether1 ${e1.rx_bps} bit/s, the agent counts ~8 Mbit/s`);
  assert.equal(e1.tx_bps, 0, 'ether1 out counter does not move');
  assert.equal(d.pollVia, 'snmp');
});

// Audit D3: requests lost on the way are no ports that went down. The device
// is polled through a relay that drops the requests holding these bytes.
test('an answer that breaks off: the ports stay as they were, and the device says so', { timeout: 60000 }, async (t) => {
  const IF_OPER_STATUS = Buffer.from([0x2b, 6, 1, 2, 1, 2, 2, 1, 8]); // 1.3.6.1.2.1.2.2.1.8
  let drop = null;
  let asker = null;
  const inside = dgram.createSocket('udp4');
  const outside = dgram.createSocket('udp4');
  t.after(() => { inside.close(); outside.close(); });
  outside.on('message', (m, from) => { asker = from; if (!drop || !m.includes(drop)) inside.send(m, agentPort, '127.0.0.1'); });
  inside.on('message', (m) => outside.send(m, asker.port, asker.address));
  await new Promise((r) => outside.bind(0, '127.0.0.1', r));

  const created = await addSNMPDevice('snmp-broken-off', { snmpCommunity: COMMUNITY, snmpPort: outside.address().port });
  const whole = await waitFor(async () => { const x = await device(created.id); return x.status === 'online' && x.interfaces.length === 3 ? x : null; }, 20000, 300);
  assert.equal(whole.last_error, null);
  drop = IF_OPER_STATUS;
  const d = await waitFor(async () => { const x = await device(created.id); return x.last_error ? x : null; }, 30000, 300);
  assert.equal(d.status, 'online');
  assert.match(d.last_error, /broke off/);
  const state = (x) => x.interfaces.map((i) => [i.name, i.type, i.running, i.disabled, i.speed, i.mac]);
  assert.deepEqual(state(d), state(whole), 'the ports as last read');
  assert.equal(d.interfaces.find((i) => i.name === 'ether1').running, true);
  drop = null;
  await waitFor(async () => { const x = await device(created.id); return x.status === 'online' && x.last_error === null ? x : null; }, 30000, 300);
});

test('a wrong community is offline; no community means the device is not polled over SNMP', { timeout: 40000 }, async () => {
  const wrong = await addSNMPDevice('snmp-wrong', { snmpCommunity: 'not-the-community' });
  const none = await addSNMPDevice('snmp-none', {});
  const w = await waitFor(async () => { const x = await device(wrong.id); return x.last_check ? x : null; }, 30000, 500);
  assert.equal(w.status, 'offline');
  const n = await waitFor(async () => { const x = await device(none.id); return x.last_check ? x : null; }, 10000, 300);
  assert.equal(n.status, 'unknown');
  assert.match(n.last_error, /no SNMP community/);
});
