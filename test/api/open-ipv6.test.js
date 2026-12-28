// Services open over IPv6 (queue 167, SPEC M16.8) on the simulator: judged by
// the IPv6 firewall of the last backup, only of a router with a public IPv6
// address.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv; let root; const dev = {};
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });
const open6 = async (token) => (await call('GET', '/api/security', token)).body.openIPv6;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  const site = (await call('POST', '/api/sites', root, { name: 'HQ' })).body.id;
  await call('POST', '/api/sites', root, { name: 'North' });
  for (const [name, tags] of [['v6-open', ['sim-ipv6']], ['v6-shut', ['sim-ipv6', 'sim-ipv6-shut']], ['v4-only', []]]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.94.0.1', enabled: false, siteId: site, tags: [], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    const id = dev[name] = made.body.id;
    const put = await call('PUT', `/api/devices/${id}`, root, { name, host: hostFor(id, 94, writable), enabled: true, tags, password: 'Stored-Pass-1' });
    assert.equal(put.status, 200, put.text);
  }
  await waitFor(async () => (await call('GET', '/api/devices')).body.every((d) => d.status === 'online') || null, 20000, 200);
  for (const id of Object.values(dev)) assert.ok((await call('POST', `/api/devices/${id}/backup`)).body.complete);
});
after(() => srv?.stop());

test('queue 167: open over IPv6, though closed over IPv4', { timeout: 60000 }, async () => {
  const list = await open6();
  assert.deepEqual(list.map((x) => [x.id, x.site, x.verdict]), [[dev['v6-open'], 'HQ', 'open']]);
  assert.ok(list[0].services.includes('ssh (22)') && list[0].services.includes('dns (53)'), JSON.stringify(list[0].services));
  assert.match(list[0].why, /^from ether1: no input rule drops it/);
});

test('queue 167: a viewer sees no rule, another site nothing, an acknowledged one goes', { timeout: 30000 }, async () => {
  createUser(srv, { username: 'v6-view', password: 'View-Pass-1234', role: 'viewer', sites: ['HQ'] });
  createUser(srv, { username: 'v6-north', password: 'View-Pass-1234', role: 'admin', sites: ['North'] });
  const as = async (name) => (await login(srv.base, name, 'View-Pass-1234')).accessToken;
  assert.deepEqual((await open6(await as('v6-view'))).map((x) => [x.id, x.why]), [[dev['v6-open'], '']]);
  assert.deepEqual(await open6(await as('v6-north')), []);
  assert.ok((await call('POST', '/api/acks', root, { kind: 'open-service', deviceIds: [dev['v6-open']], ref: 'ipv6', reason: 'rules on Monday', days: 7 })).status < 300);
  assert.deepEqual(await open6(), []);
});
