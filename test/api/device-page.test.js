// Device page data (SPEC M4.1, M4.3) with the simulator: IP services,
// discovery neighbours, VLAN roles and traffic of the interfaces.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

let srv;
let token;
before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  token = await adminToken(srv.base);
});
after(() => srv.stop());

test('services, neighbours, VLAN roles and rates on the device page', { timeout: 30000 }, async () => {
  const id = (await http(srv.base, 'GET', '/api/devices', { token })).body.find((d) => d.name === 'hq-switch').id;
  const d = await waitFor(async () => {
    const x = (await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body;
    return x.services.length ? x : null;
  }, 15000, 300);
  const ssh = d.services.find((s) => s.name === 'ssh');
  assert.deepEqual([ssh.port, ssh.disabled], [22, false]);
  assert.equal(d.services.find((s) => s.name === 'winbox').allowed, '10.0.0.0/8');
  assert.ok(d.neighbors.length > 0 && d.neighbors[0].identity, JSON.stringify(d.neighbors));
  const trunk = d.interfaces.find((i) => i.vlan_role === 'trunk');
  assert.ok(trunk && trunk.vlan_ids.length > 1, 'a trunk port with its VLANs');
  assert.ok(d.interfaces.some((i) => i.rx_bps > 0), 'traffic rates');
});
