// Roles (SPEC M16.9): router, switch or access point — told from the model
// RouterOS reports, unless set by hand; a filter of the device list and a
// column of the fleet register.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

let srv;
let root;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  await waitFor(async () => {
    const list = (await http(srv.base, 'GET', '/api/devices', { token: root })).body;
    return list.every((d) => d.last_check || !d.enabled) || null;
  }, 20000, 300);
});
after(() => srv.stop());

const call = (method, url, body) => http(srv.base, method, url, { token: root, body });
const guess = (board) => (/^(crs|css|netpower)/i.test(board || '') ? 'switch' : /^(rb)?(cap|wap)/i.test(board || '') ? 'ap' : 'router');

test('told from the model; set by hand it wins; back to the model', async () => {
  const list = (await call('GET', '/api/devices')).body;
  for (const d of list) {
    assert.equal(d.role, guess(d.board), `${d.name}: ${d.board}`);
    assert.equal(d.role_set, null);
  }
  const d = list.find((x) => x.role === 'router');
  const put = (role) => call('PUT', `/api/devices/${d.id}`, { name: d.name, host: d.host, role });
  const set = await put('ap');
  assert.equal(set.status, 200, set.text);
  assert.deepEqual([set.body.role, set.body.role_set], ['ap', 'ap']);
  assert.equal((await put('firewall')).status, 400);
  // an edit that does not name the role keeps it
  const other = await call('PUT', `/api/devices/${d.id}`, { name: d.name, host: d.host, notes: 'x' });
  assert.equal(other.body.role, 'ap');

  const aps = (await call('GET', '/api/devices?role=ap')).body;
  assert.ok(aps.some((x) => x.id === d.id) && aps.every((x) => x.role === 'ap'));
  const routers = (await call('GET', '/api/devices?role=router')).body;
  assert.ok(routers.length > 0 && routers.every((x) => x.role === 'router' && x.id !== d.id));
  assert.equal((await call('GET', '/api/devices?role=bridge')).status, 400);
  const csv = (await call('GET', '/api/devices/register.csv')).text.split(/\r?\n/);
  const col = csv[0].split(',').indexOf('role');
  assert.equal(csv.find((l) => l.includes(`,${d.name},`)).split(',')[col], 'ap');

  const back = await put('');
  assert.deepEqual([back.body.role, back.body.role_set], ['router', null]);

  const made = await call('POST', '/api/devices', { name: 'role-sw', host: '10.94.0.7', enabled: false, role: 'switch' });
  assert.equal(made.status, 201, made.text);
  assert.equal((await call('GET', `/api/devices/${made.body.id}`)).body.role, 'switch');
});

test('role: in the filter language of bulk commands', async () => {
  const all = (await call('GET', '/api/devices')).body;
  const targets = async (filter) => {
    const r = await call('GET', `/api/commands/targets?filter=${encodeURIComponent(filter)}`);
    assert.equal(r.status, 200, `${filter}: ${r.text}`);
    return r.body.devices.map((d) => d.name).sort();
  };
  for (const role of ['router', 'switch', 'ap']) {
    assert.deepEqual(await targets(`role:${role}`), all.filter((d) => d.role === role).map((d) => d.name).sort(), role);
  }
  assert.deepEqual(await targets('-role:router'), all.filter((d) => d.role !== 'router').map((d) => d.name).sort());
  const bad = await call('GET', `/api/commands/targets?filter=${encodeURIComponent('role:bridge')}`);
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /router, switch or ap/);
});
