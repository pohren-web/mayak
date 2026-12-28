// PoE budget (SPEC M4.2): the model's ceiling from MikroTik's product page,
// the device's own power supply set by an admin (activity log), never sent
// to the router.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

let srv;
let root;
const call = (method, path, token, body) => http(srv.base, method, path, { token, body });

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
});
after(() => srv?.stop());

test('M4.2: model ceiling, own budget, refused for a viewer', { timeout: 30000 }, async () => {
  const d = await waitFor(async () => {
    for (const x of (await call('GET', '/api/devices', root)).body.filter((y) => y.board === 'RB5009UPr+S+IN')) {
      const full = (await call('GET', `/api/devices/${x.id}`, root)).body;
      if (full.poe) return full;
    }
    return null;
  }, 20000, 500);
  assert.equal(d.poe.ceiling, 130);
  assert.equal(d.poe.from, 'model');
  assert.equal(d.poe.portW, 25);
  assert.ok(d.poe.delivered > 0 && d.poe.ports > 0);
  assert.match(d.poe.source, /^https:\/\/mikrotik\.com\/product\//);

  assert.equal((await call('PUT', `/api/devices/${d.id}/poe-budget`, root, { watts: 0 })).status, 400);
  assert.equal((await call('PUT', `/api/devices/${d.id}/poe-budget`, root, { watts: 60, volts: 48 })).status, 400, 'unknown field');
  assert.equal((await call('PUT', `/api/devices/${d.id}/poe-budget`, root, { watts: 60 })).status, 200);
  const set = (await call('GET', `/api/devices/${d.id}`, root)).body;
  assert.deepEqual([set.poe.ceiling, set.poe.from, set.poe.setW, set.poeBudgetW], [60, 'device', 60, 60]);
  const log = (await call('GET', '/api/activity', root)).body;
  assert.ok(JSON.stringify(log).includes('device-poe-budget'));
  assert.equal((await call('PUT', `/api/devices/${d.id}/poe-budget`, root, { watts: null })).status, 200);
  assert.equal((await call('GET', `/api/devices/${d.id}`, root)).body.poe.from, 'model');

  // queue 22: the MikroTik supply instead of watts
  assert.ok(d.poe.psus.some((p) => p.name === '48V2A96W' && p.w === 96 && p.v === 48));
  assert.equal((await call('PUT', `/api/devices/${d.id}/poe-budget`, root, { psu: 'NO-SUCH-PSU' })).status, 400);
  assert.equal((await call('PUT', `/api/devices/${d.id}/poe-budget`, root, { psu: '48V2A96W', watts: 50 })).status, 400, 'not both');
  assert.equal((await call('PUT', `/api/devices/${d.id}/poe-budget`, root, { psu: '48V2A96W' })).status, 200);
  const psu = (await call('GET', `/api/devices/${d.id}`, root)).body;
  assert.deepEqual([psu.poe.ceiling, psu.poe.from, psu.poe.psu, psu.poePsu, psu.poeBudgetW], [80, 'psu', '48V2A96W', '48V2A96W', null]);
  assert.match(psu.poe.note, /less the model's own 16 W/);
  assert.ok(JSON.stringify((await call('GET', '/api/activity', root)).body).includes('power supply 48V2A96W'));
  assert.equal((await call('PUT', `/api/devices/${d.id}/poe-budget`, root, { psu: null })).status, 200);
  assert.equal((await call('GET', `/api/devices/${d.id}`, root)).body.poe.from, 'model');

  const viewer = (await call('POST', '/api/keys', root, { name: 'v', role: 'viewer' })).body.key;
  assert.equal((await call('PUT', `/api/devices/${d.id}/poe-budget`, viewer, { watts: 50 })).status, 403);
});
