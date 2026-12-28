// Port labels against neighbours (SPEC M16.12): a port whose comment names a
// device while another neighbour is seen on it is listed; a label that names
// what is there is not; scoped like the devices. The mock labels the first
// port "to <name>" for the tag sim-label-<name> (sim-label-neighbor: what is
// seen there).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
const call = (method, url, token = root) => http(srv.base, method, url, { token });
before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  for (const [name, tags, host] of [['lbl-core', [], '10.93.0.1'], ['lbl-edge', ['sim-label-lbl-core'], '10.93.0.2'], ['lbl-fine', ['sim-label-neighbor'], '10.93.0.3']]) {
    const r = await http(srv.base, 'POST', '/api/devices', { token: root, body: { name, host, siteId: hq, tags, username: 'admin', password: 'Stored-Pass-1' } });
    assert.equal(r.status, 201, r.text);
  }
  createUser(srv, { username: 'lbl-north', password: 'North-View-Pass-1', role: 'viewer', sites: ['BRANCH-NORTH'] });
});
after(async () => { await srv.stop(); });

test('a port labelled with another device than its neighbour is listed; a right label is not', { timeout: 60000 }, async () => {
  const rows = await waitFor(async () => {
    const r = await call('GET', '/api/devices/port-labels');
    assert.equal(r.status, 200, r.text);
    return r.body.rows.some((x) => x.device === 'lbl-edge') ? r.body.rows : null;
  }, 30000, 500);
  const edge = rows.filter((x) => x.device === 'lbl-edge');
  assert.equal(edge.length, 1, JSON.stringify(rows));
  assert.equal(edge[0].port, 'ether1');
  assert.equal(edge[0].comment, 'to lbl-core');
  assert.deepEqual(edge[0].named, ['lbl-core']);
  assert.equal(edge[0].neighbors.length, 1);
  assert.match(edge[0].neighbors[0], /^neighbor-\d+$/);
  // what the device page shows for that port is the same
  const dev = (await call('GET', `/api/devices/${edge[0].deviceId}`)).body;
  const port = dev.interfaces.find((i) => i.name === 'ether1');
  assert.deepEqual([port.comment, port.neighbor], ['to lbl-core', edge[0].neighbors[0]]);

  // a label naming the neighbour seen there, and the plain demo labels: not listed
  const fine = (await call('GET', '/api/devices')).body.find((d) => d.name === 'lbl-fine');
  const fineDev = await waitFor(async () => {
    const d = (await call('GET', `/api/devices/${fine.id}`)).body;
    return d.interfaces.find((i) => i.name === 'ether1' && i.comment && i.neighbor) ? d : null;
  }, 30000, 500);
  const p1 = fineDev.interfaces.find((i) => i.name === 'ether1');
  assert.equal(p1.comment, `to ${p1.neighbor}`);
  const again = (await call('GET', '/api/devices/port-labels')).body.rows;
  assert.ok(!again.some((x) => x.device === 'lbl-fine'), JSON.stringify(again));
  assert.ok(again.every((x) => x.device === 'lbl-edge'), `only the moved label: ${JSON.stringify(again)}`);
});

test('scoped: a viewer of another site sees none of it; strict query; signed in only', { timeout: 30000 }, async () => {
  const t = (await login(srv.base, 'lbl-north', 'North-View-Pass-1')).accessToken;
  const r = await call('GET', '/api/devices/port-labels', t);
  assert.equal(r.status, 200, r.text);
  assert.ok(!r.body.rows.some((x) => x.device.startsWith('lbl-')), JSON.stringify(r.body.rows));
  assert.equal((await call('GET', '/api/devices/port-labels?x=1')).status, 400);
  assert.equal((await http(srv.base, 'GET', '/api/devices/port-labels')).status, 401);
});
