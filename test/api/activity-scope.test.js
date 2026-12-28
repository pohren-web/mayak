// The activity log by site (SPEC M1.4): an admin of every site sees every
// entry; an admin of some sites sees the entries about those sites only (a
// device without a site counts as one they see) and their own — never an
// entry about another site, one about two sites of which one is not theirs,
// or one about the whole installation (settings, users) written by someone else.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
let north;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '60000' });
  root = await adminToken(srv.base);
  createUser(srv, { username: 'nora-north', password: 'North-Admin-Pass-1', role: 'admin', sites: ['BRANCH-NORTH'] });
  north = (await login(srv.base, 'nora-north', 'North-Admin-Pass-1')).accessToken;
});
after(() => srv.stop());

const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const log = async (token) => {
  const r = await call('GET', '/api/activity?limit=1000', undefined, token);
  assert.equal(r.status, 200, r.text);
  return r.body;
};
const has = (list, action, target) => list.some((e) => e.action === action && e.target === target);

test('an admin of one site: the entries of that site and their own; not another site, not the installation', { timeout: 30000 }, async () => {
  const devices = (await call('GET', '/api/devices')).body;
  const sites = (await call('GET', '/api/sites')).body;
  const northId = sites.find((s) => s.name === 'BRANCH-NORTH').id;
  const inNorth = devices.find((d) => d.site_id === northId && d.enabled);
  const elsewhere = devices.find((d) => d.site_id && d.site_id !== northId && d.enabled);
  const mover = devices.filter((d) => d.site_id === northId && d.enabled && d.id !== inNorth.id)[0];

  assert.equal((await call('POST', `/api/devices/${inNorth.id}/pause`, { seconds: 600 })).status, 200);
  assert.equal((await call('POST', `/api/devices/${elsewhere.id}/pause`, { seconds: 600 })).status, 200);
  assert.equal((await call('PUT', '/api/settings', { values: { 'heartbeat.seconds': 600 } })).status, 200);
  const loose = await call('POST', '/api/devices', { name: 'no-site-router', host: '192.0.2.77' });
  assert.equal(loose.status, 201, loose.text);
  // moved out of North: about two sites, one of them not hers
  assert.equal((await call('PUT', `/api/devices/${mover.id}`, { name: mover.name, host: mover.host, siteId: elsewhere.site_id })).status, 200);
  // her own action
  assert.equal((await call('POST', `/api/devices/${inNorth.id}/resume`, undefined, north)).status, 200);

  const all = await log(root);
  for (const [a, t] of [['device-pause', inNorth.name], ['device-pause', elsewhere.name], ['device-create', 'no-site-router'], ['device-update', mover.name], ['device-resume', inNorth.name]]) {
    assert.ok(has(all, a, t), `an admin of every site misses ${a} ${t}`);
  }
  assert.ok(all.some((e) => e.action === 'settings-change'));

  const hers = await log(north);
  assert.ok(has(hers, 'device-pause', inNorth.name), 'her site');
  assert.ok(has(hers, 'device-resume', inNorth.name), 'her own');
  assert.ok(has(hers, 'device-create', 'no-site-router'), 'a device without a site is one she sees');
  assert.ok(hers.some((e) => e.action === 'login' && e.username === 'nora-north'), 'her own sign-in');
  assert.ok(!has(hers, 'device-pause', elsewhere.name), 'another site');
  assert.ok(!has(hers, 'device-update', mover.name), 'about two sites, one not hers');
  assert.ok(!hers.some((e) => e.action === 'settings-change'), 'the installation');
  assert.ok(!hers.some((e) => e.action === 'login' && e.username === 'admin'), "someone else's sign-in");

  // back where they were, for nothing else to notice
  assert.equal((await call('PUT', `/api/devices/${mover.id}`, { name: mover.name, host: mover.host, siteId: northId })).status, 200);
  assert.equal((await call('POST', `/api/devices/${elsewhere.id}/resume`)).status, 200);
});

test('still admins only', async () => {
  createUser(srv, { username: 'otto-operator', password: 'Operator-Pass-1234', role: 'operator' });
  const op = (await login(srv.base, 'otto-operator', 'Operator-Pass-1234')).accessToken;
  assert.equal((await call('GET', '/api/activity', undefined, op)).status, 403);
});
