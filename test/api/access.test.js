// Role checks and site scoping (server-side enforcement).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, login, adminToken } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let admin;
before(async () => {
  srv = await startServer();
  admin = await adminToken(srv.base);
  createUser(srv, { username: 'viewer', password: 'viewer-pass', role: 'viewer' });
  createUser(srv, { username: 'hq-viewer', password: 'hq-pass-123', role: 'viewer', sites: ['HQ'] });
  createUser(srv, { username: 'hq-admin', password: 'hq-admin-pass', role: 'admin', sites: ['HQ'] });
});
after(async () => { await srv.stop(); });

test('viewer cannot create, change or delete devices', async () => {
  const t = (await login(srv.base, 'viewer', 'viewer-pass')).accessToken;
  assert.equal((await http(srv.base, 'POST', '/api/devices', { token: t, body: { name: 'x', host: '192.0.2.50' } })).status, 403);
  assert.equal((await http(srv.base, 'PUT', '/api/devices/1', { token: t, body: { name: 'x', host: '192.0.2.50' } })).status, 403);
  assert.equal((await http(srv.base, 'DELETE', '/api/devices/1', { token: t })).status, 403);
});

test('activity log is admin-only', async () => {
  const t = (await login(srv.base, 'viewer', 'viewer-pass')).accessToken;
  assert.equal((await http(srv.base, 'GET', '/api/activity', { token: t })).status, 403);
  assert.equal((await http(srv.base, 'GET', '/api/activity', { token: admin })).status, 200);
});

test('site-scoped user sees only devices of their sites', async () => {
  const t = (await login(srv.base, 'hq-viewer', 'hq-pass-123')).accessToken;
  const r = await http(srv.base, 'GET', '/api/devices', { token: t });
  assert.equal(r.status, 200);
  const sites = (await http(srv.base, 'GET', '/api/sites', { token: admin })).body;
  const hq = sites.find((s) => s.name === 'HQ');
  assert.ok(r.body.length > 0);
  assert.ok(r.body.every((d) => d.site_id === hq.id), 'device from another site visible');
});

test('site-scoped user gets 403 for a device of another site', async () => {
  const t = (await login(srv.base, 'hq-viewer', 'hq-pass-123')).accessToken;
  const all = (await http(srv.base, 'GET', '/api/devices', { token: admin })).body;
  const sites = (await http(srv.base, 'GET', '/api/sites', { token: admin })).body;
  const hq = sites.find((s) => s.name === 'HQ');
  const foreign = all.find((d) => d.site_id !== hq.id);
  assert.equal((await http(srv.base, 'GET', `/api/devices/${foreign.id}`, { token: t })).status, 403);
  assert.equal((await http(srv.base, 'GET', `/api/metrics/${foreign.id}`, { token: t })).status, 403);
  assert.equal((await http(srv.base, 'GET', `/api/traffic/${foreign.id}?iface=ether1`, { token: t })).status, 403);
  assert.equal((await http(srv.base, 'GET', `/api/traffic/${foreign.id}/interfaces`, { token: t })).status, 403);
  assert.equal((await http(srv.base, 'GET', `/api/traffic/${foreign.id}/ports`, { token: t })).status, 403);
});

test('site-scoped dashboard and site list are filtered', async () => {
  const t = (await login(srv.base, 'hq-viewer', 'hq-pass-123')).accessToken;
  const dash = await http(srv.base, 'GET', '/api/dashboard', { token: t });
  assert.deepEqual(dash.body.grouped.map((g) => g.site), ['HQ']);
  const sites = await http(srv.base, 'GET', '/api/sites', { token: t });
  assert.deepEqual(sites.body.map((s) => s.name), ['HQ']);
});

test('scoped admin cannot create or delete sites', async () => {
  const t = (await login(srv.base, 'hq-admin', 'hq-admin-pass')).accessToken;
  assert.equal((await http(srv.base, 'POST', '/api/sites', { token: t, body: { name: 'NEW' } })).status, 403);
  const sites = (await http(srv.base, 'GET', '/api/sites', { token: admin })).body;
  assert.equal((await http(srv.base, 'DELETE', `/api/sites/${sites[0].id}`, { token: t })).status, 403);
});
