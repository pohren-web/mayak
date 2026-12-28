// The layers of the network map (queue 206): the rules (public/js/maplayers.js)
// and what the server answers to whom.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

const { channelOf, health, keepOnly, vlanLine, vlanPorts } = await import(new URL('../../public/js/maplayers.js', import.meta.url));

test('queue 206: where a VLAN goes and where it ends', () => {
  const layers = { devices: { a: { ports: { e1: { role: 'trunk', ids: [10, 20] }, e2: { role: 'access', ids: [10] }, e3: { role: 'trunk', all: true } } }, b: { ports: { e1: { role: 'trunk', ids: [10] }, e2: { role: 'access', ids: [30] } } }, c: {} } };
  const l = { a: 'a', b: 'b' }; const line = (a, b, v, link = l) => vlanLine(layers, link, { a, b }, v);
  assert.equal(line('e1', 'e1', 10), 'on');
  assert.equal(line('e1', 'e1', 20), 'cut', 'the other end does not have it');
  assert.equal(line('e3', 'e1', 10), 'on', 'a port that carries them all');
  assert.equal(line('e2', 'e2', 77), 'off');
  assert.equal(line('e1', 'bond1', 10), 'on', 'a port that is in no table says nothing: no false alarm');
  assert.equal(line('x', 'y', 10), 'unknown');
  assert.equal(line('e1', 'e1', 10, { a: 'a', b: 'c' }), 'on', 'a device without VLANs is not a break');
  assert.deepEqual(vlanPorts(layers.devices.a, 20).map((p) => p.name), ['e1', 'e3']);
  assert.deepEqual([vlanPorts(layers.devices.b, 99), vlanPorts(layers.devices.c, 10), vlanPorts(undefined, 10)], [[], null, null]);
});

test('queue 206: the channel of a frequency, what is wrong with a device', () => {
  assert.deepEqual(['2412/ax/Ce', '2437', '2472', '2484', '5180/ax/Ceee', '5745', '5955', '6115', '', undefined, 'auto'].map(channelOf), ['1', '6', '13', '14', '36', '149', '1', '33', '', '', '']);
  assert.deepEqual(health({ temperature: 59 }), []);
  assert.deepEqual(health(undefined), []);
  assert.deepEqual(health({ temperature: 80, latest: '7.25', routeros: '7.20', firmware: true }, [{ kind: 'errors' }, { kind: 'slow' }, { kind: 'no-label' }]).map((x) => [x.kind, x.bad]), [['warm', true], ['errors', false], ['slow', false], ['routeros', false], ['firmware', false]]);
});

test('queue 206: only this: what stands before it stays; nothing found hides nothing', () => {
  const parent = new Map([['gw', null], ['sw', 'gw'], ['ap', 'sw'], ['sw2', 'gw'], ['lone', null]]); const keys = [...parent.keys()];
  assert.deepEqual(keepOnly(keys, parent, (k) => k === 'ap'), ['sw2', 'lone']);
  assert.deepEqual(keepOnly(keys, parent, () => false), []);
  assert.deepEqual(keepOnly(['a', 'b'], new Map([['a', 'b'], ['b', 'a']]), (k) => k === 'a'), [], 'a ring ends');
});

let srv; let root;
before(async () => { srv = await startServer({ MONITOR_INTERVAL_MS: '1000' }); root = await adminToken(srv.base); });
after(async () => { await srv.stop(); });

test('queue 206: the layers of a view, to whom sees it, with nobody\'s address', { timeout: 40000 }, async () => {
  const get = (url, token = root) => http(srv.base, 'GET', url, { token });
  const sites = (await get('/api/sites')).body; const [a, b] = sites;
  const all = await waitFor(async () => { const r = (await get('/api/topology/layers')).body; return r.vlans?.length >= 3 && Object.values(r.devices).some((d) => d.radios) && Object.values(r.devices).every((d) => d.routeros) ? r : null; }, 20000);
  assert.ok(all.vlans.some((v) => v.id === 10 && v.name), JSON.stringify(all.vlans));
  const trunk = Object.values(all.devices).flatMap((d) => Object.values(d.ports || {})).find((p) => p.role === 'trunk');
  assert.deepEqual(trunk.ids, [10, 20, 30]);
  assert.ok(Object.values(all.devices).some((d) => d.temperature > 0) && Object.values(all.devices).every((d) => !d.ports || !('bridge-local' in d.ports)), 'the bridge itself is no port');
  assert.doesNotMatch(JSON.stringify(all), /([0-9A-F]{2}:){5}|\b\d+\.\d+\.\d+\.\d+\b/i, 'an address of a client');

  createUser(srv, { username: 'layer-viewer', password: 'Layer-Viewer-Pass-1', role: 'viewer', sites: [a.name] });
  const v = (await login(srv.base, 'layer-viewer', 'Layer-Viewer-Pass-1')).accessToken;
  const own = (await get(`/api/topology/layers?site=${a.id}`, v)).body;
  assert.deepEqual(Object.keys((await get('/api/topology/layers', v)).body.devices).sort(), Object.keys(own.devices).sort(), 'all sites: only what is seen');
  assert.ok(Object.keys(own.devices).length && Object.keys(own.devices).length < Object.keys(all.devices).length);
  assert.equal((await get(`/api/topology/layers?site=${b.id}`, v)).status, 403);
  assert.deepEqual([(await get('/api/topology/layers?site=none', v)).status, (await get('/api/topology/layers?site=x')).status, (await get('/api/topology/layers?vlan=1')).status, (await http(srv.base, 'GET', '/api/topology/layers')).status], [403, 400, 400, 401]);
});
