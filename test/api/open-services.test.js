// Services open to any address (SPEC M16.8): the Security page lists, per
// router the user sees, the IP services that are enabled without an
// "available from" list — the same ones the device page marks.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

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

const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });

test('the list is what the device pages show; scoped; a disabled device is left out', async () => {
  const list = (await call('GET', '/api/devices')).body;
  const want = [];
  for (const d of list.filter((x) => x.enabled)) {
    const detail = (await call('GET', `/api/devices/${d.id}`)).body;
    for (const s of detail.services || []) if (!s.disabled && !s.allowed) want.push(`${d.name}:${s.name}:${s.port}`);
  }
  assert.ok(want.length > 0, 'the simulator has no open service to list');
  const sec = (await call('GET', '/api/security')).body;
  assert.deepEqual(sec.openServices.map((o) => `${o.name}:${o.service}:${o.port}`).sort(), want.sort());
  assert.ok(sec.openServices.every((o) => o.id && o.site !== undefined));

  createUser(srv, { username: 'os-north', password: 'North-View-Pass-1', role: 'viewer', sites: ['BRANCH-NORTH'] });
  const viewer = (await login(srv.base, 'os-north', 'North-View-Pass-1')).accessToken;
  const own = (await call('GET', '/api/security', viewer)).body.openServices;
  assert.ok(own.every((o) => o.site === 'BRANCH-NORTH'), 'a scoped user sees another site');
  assert.deepEqual(own.length, sec.openServices.filter((o) => o.site === 'BRANCH-NORTH').length);

  const one = list.find((d) => d.name === sec.openServices[0].name);
  assert.equal((await call('PUT', `/api/devices/${one.id}`, root, { name: one.name, host: one.host, enabled: false })).status, 200);
  const after = (await call('GET', '/api/security')).body.openServices;
  assert.ok(!after.some((o) => o.id === one.id), 'a disabled device is still listed');
});
