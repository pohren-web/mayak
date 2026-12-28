// Device identity and status model (REVIEW BUG-4) with the built-in
// simulator: the simulated serial number depends on the address, so pointing
// a device at another address makes "another router" answer.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

let srv;
let token;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  token = await adminToken(srv.base);
});
after(() => srv.stop());

const device = async (id) => (await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body;
const put = (id, body) => http(srv.base, 'PUT', `/api/devices/${id}`, { token, body });

// The simulator's hash (internal/poller/mock.go): 1 address in 17 simulates
// an unreachable router; the tests need reachable ones.
function simSeed(id, host) {
  let h = 2166136261;
  for (const ch of `${id}:${host}`) { h ^= ch.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; }
  return h;
}
function reachableHost(id, from) {
  for (let i = from; ; i++) if (simSeed(id, `10.77.0.${i}`) % 17 !== 0) return `10.77.0.${i}`;
}

test('another router at the address is other-device until an admin accepts it', { timeout: 60000 }, async () => {
  // created disabled: not polled until it has its real (reachable) address
  const created = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'moved', host: '10.77.1.1', enabled: false } });
  assert.equal(created.status, 201, created.text);
  const id = created.body.id;
  const first = reachableHost(id, 1);
  assert.equal((await put(id, { name: 'moved', host: first, enabled: true })).status, 200);
  const up = await waitFor(async () => { const d = await device(id); return d.status === 'online' && d.serial ? d : null; }, 15000, 250);

  const second = reachableHost(id, Number(first.split('.').pop()) + 1);
  assert.equal((await put(id, { name: 'moved', host: second })).status, 200);
  const other = await waitFor(async () => { const d = await device(id); return d.status === 'other-device' ? d : null; }, 15000, 250);
  assert.equal(other.serial, up.serial, 'the stored identity is kept');
  assert.equal(other.software_id, up.software_id);
  assert.equal(other.cpu, null, 'nothing the other router reported is shown');
  assert.ok(other.pending_identity.serial && other.pending_identity.serial !== up.serial, JSON.stringify(other.pending_identity));
  assert.match(other.last_error, /another router/);

  const tested = await http(srv.base, 'POST', `/api/devices/${id}/test`, { token });
  assert.equal(tested.body.status, 'other-device');

  const url = `/api/devices/${id}/accept-identity`;
  assert.equal((await http(srv.base, 'POST', url, { token, body: { serial: up.serial } })).status, 409);
  const accepted = await http(srv.base, 'POST', url, { token, body: other.pending_identity });
  assert.equal(accepted.status, 200, accepted.text);
  assert.equal(accepted.body.serial, other.pending_identity.serial);
  assert.equal((await http(srv.base, 'POST', url, { token, body: other.pending_identity })).status, 409, 'accepted twice');
  await waitFor(async () => (await device(id)).status === 'online', 15000, 250);
});

test('disabled is a status of its own and is never overwritten by a poll', { timeout: 30000 }, async () => {
  const created = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'toggle', host: '10.77.2.1', enabled: false } });
  const id = created.body.id;
  const host = reachableHost(id, 10);
  await put(id, { name: 'toggle', host, enabled: true });
  await waitFor(async () => (await device(id)).status === 'online', 15000, 250);

  const off = await put(id, { name: 'toggle', host, enabled: false });
  assert.equal(off.body.status, 'disabled');
  await new Promise((r) => setTimeout(r, 2500));
  assert.equal((await device(id)).status, 'disabled', 'a poll overwrote the disabled status');
  const list = (await http(srv.base, 'GET', '/api/devices?status=disabled', { token })).body;
  assert.ok(list.some((d) => d.id === id), 'filter by status=disabled');
  assert.ok(list.every((d) => d.status === 'disabled'));

  const on = await put(id, { name: 'toggle', host, enabled: true });
  assert.equal(on.body.status, 'unknown');
  await waitFor(async () => (await device(id)).status === 'online', 15000, 250);

  const born = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'born-off', host: '10.77.3.1', enabled: false } });
  assert.equal(born.body.status, 'disabled');
});

// SPEC M3.4: the router's own /system identity and every /system health
// sensor come with the device (the simulator: some keep the factory name
// "MikroTik"; some have fans and two power supplies, one of them failed).
test('identity and health sensors are read and shown with the device', { timeout: 30000 }, async () => {
  const seen = { factory: false, fans: false };
  for (let n = 0; n < 12 && !(seen.factory && seen.fans); n++) {
    const created = await http(srv.base, 'POST', '/api/devices', { token, body: { name: `ident-${n}`, host: '10.78.1.1', enabled: false } });
    assert.equal(created.status, 201, created.text);
    const id = created.body.id;
    const host = reachableHost(id, 1).replace('10.77.', '10.78.');
    if (simSeed(id, host) % 17 === 0) continue;
    assert.equal((await put(id, { name: `ident-${n}`, host, enabled: true })).status, 200);
    const d = await waitFor(async () => { const x = await device(id); return x.status === 'online' && x.identity ? x : null; }, 15000, 250);
    const seed = simSeed(id, host);
    assert.equal(d.identity, seed % 6 === 0 ? 'MikroTik' : `ident-${n}`);
    assert.ok(Array.isArray(d.health));
    for (const h of d.health) assert.deepEqual(Object.keys(h).sort(), ['name', 'type', 'value']);
    const by = Object.fromEntries(d.health.map((h) => [h.name, h]));
    if (seed % 4 === 0) {
      assert.equal(by['fan1-speed'].type, 'RPM');
      assert.equal(by['psu2-state'].value, seed % 8 === 0 ? 'fail' : 'ok');
      assert.equal(by['psu2-state'].type, '');
      seen.fans = true;
    } else {
      assert.equal(by['fan1-speed'], undefined);
    }
    if (seed % 6 === 0) seen.factory = true;
    const listed = (await http(srv.base, 'GET', '/api/devices', { token })).body.find((x) => x.id === id);
    assert.equal(listed.identity, d.identity);
    assert.ok(Array.isArray(listed.health));
  }
  assert.ok(seen.fans, 'no simulated router with fans among the devices made');
});
