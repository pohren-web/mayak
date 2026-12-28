// Routing (SPEC M4.11, M4.9) on the simulator: route counts of IPv4 and IPv6
// per protocol, OSPF and IPv6 neighbours on the device; the device list
// leaves them out.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
});
after(async () => { await srv.stop(); });

function call(method, url, body) { return http(srv.base, method, url, { token: root, body }); }

async function device(name, octet, tags) {
  const made = await call('POST', '/api/devices', { name, host: `10.${octet}.0.1`, enabled: false, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  const put = await call('PUT', `/api/devices/${made.body.id}`, { name, host: hostFor(made.body.id, octet, writable), enabled: true, password: 'Stored-Pass-1', tags });
  assert.equal(put.status, 200, put.text);
  return waitFor(async () => {
    const d = (await call('GET', `/api/devices/${made.body.id}`)).body;
    return d.routing ? d : null;
  }, 20000, 250);
}

test('M4.11, M4.9: route counts per protocol, OSPF and IPv6 neighbours', { timeout: 40000 }, async () => {
  const d = await device('core-1', 98, ['sim-ospf', 'sim-bgp-table']);
  const { v4, v6, ospf, ipv6Neighbors } = d.routing;
  assert.ok(v4.by.bgp >= 1200 && v4.by.ospf === 14 && v4.by.connect >= 3, JSON.stringify(v4));
  const sum = Object.values(v4.by).reduce((a, b) => a + b, 0);
  assert.equal(sum, v4.total, 'every route counted once ("other" holds the rest)');
  assert.ok(v4.active < v4.total, 'an inactive static route');
  assert.equal(v6.total, 3);
  assert.deepEqual(ospf.map((n) => n.state), ['Full', 'Exchange']);
  assert.equal(ospf[0].stateChanges, 6);
  assert.ok(ipv6Neighbors.some((n) => n.router && n.address.startsWith('fe80::')), JSON.stringify(ipv6Neighbors));

  const inList = (await call('GET', '/api/devices')).body.find((x) => x.id === d.id);
  assert.equal(inList.routing, null, 'the device page only');
});

test('M4.11: the ipv6 package off: no IPv6 counts or neighbours, IPv4 still there', { timeout: 40000 }, async () => {
  const d = await device('edge-1', 99, ['sim-no-ipv6']);
  assert.equal(d.routing.v6, null);
  assert.deepEqual(d.routing.ipv6Neighbors, []);
  assert.deepEqual(d.routing.ospf, []);
  assert.ok(d.routing.v4.total >= 4);
});
