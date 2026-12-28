// The cables the network map remembers (queue 107, 108) on the simulated
// network: a cable pulled out stays on the map as lost, one put back works
// again, a slower one is told; who sees the history, and who may have a cable
// forgotten.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, answers } from '../helpers/mock.js';

let srv;
let root;
let site;
let other;
const ids = {}; const hosts = {};
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });

async function tag(name, siteId, tags) {
  const r = await call('PUT', `/api/devices/${ids[name]}`, { name, host: hosts[name], password: 'Map-Pass-86', tags: ['sim-map', 'sim-no-wireguard', ...tags], enabled: true });
  assert.equal(r.status, 200, r.text);
}
async function add(name, siteId, tags) {
  const made = await call('POST', '/api/devices', { name, host: '10.86.0.1', siteId, enabled: false, username: 'mon', password: 'Map-Pass-86' });
  assert.equal(made.status, 201, made.text);
  ids[name] = made.body.id;
  hosts[name] = hostFor(ids[name], 86, answers);
  await tag(name, siteId, tags);
}

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  site = (await call('POST', '/api/sites', { name: 'CBL-A' })).body.id;
  other = (await call('POST', '/api/sites', { name: 'CBL-B' })).body.id;
  await add('cbl-gw', site, []);
  await add('cbl-sw', site, ['switch', 'sim-link-cbl-gw']);
  await add('cbl-ap', site, ['ap', 'sim-link-cbl-sw']);
  createUser(srv, { username: 'cbl-viewer', password: 'Cbl-Viewer-Pass-1', role: 'viewer', sites: ['CBL-A'] });
  createUser(srv, { username: 'cbl-b-admin', password: 'Cbl-B-Admin-12', role: 'admin', sites: ['CBL-B'] });
});
after(async () => { await srv.stop(); });

const lineTo = async (name) => {
  const top = (await call('GET', `/api/topology?site=${site}`)).body;
  const up = name === 'cbl-sw' ? 'cbl-gw' : 'cbl-sw';
  const [a, b] = [ids[up], ids[name]].map((x) => `d:${x}`);
  const l = top.links.find((x) => (x.a === a && x.b === b) || (x.a === b && x.b === a));
  return { top, ports: l?.ports || [], node: top.nodes.find((n) => n.key === b) };
};
const past = async (token = root, q = '') => call('GET', `/api/topology/history?site=${site}${q}`, undefined, token);

test('a cable pulled out stays on the map as lost, with the time', { timeout: 90000 }, async () => {
  await waitFor(async () => (await past()).body.cables.length === 2 && (await lineTo('cbl-ap')).ports[0]?.speed, 40000, 400);
  assert.ok(!(await lineTo('cbl-ap')).ports[0].down);
  await tag('cbl-ap', site, ['ap', 'sim-link-cbl-sw', 'sim-unplugged']);
  const lost = await waitFor(async () => { const p = (await lineTo('cbl-ap')).ports; return p.length === 1 && p[0].down && p[0].cable ? p[0] : null; }, 30000, 400);
  assert.equal(lost.noLink, true);
  assert.ok(lost.since > Date.now() - 60000 && lost.since <= Date.now());
  assert.equal(lost.aBps ?? null, null);

  // the map says so at once; the memory of cables writes it with its next round
  await waitFor(async () => (await past()).body.cables.some((c) => [c.a, c.b].includes(`d:${ids['cbl-ap']}`) && c.ended === 'down'), 30000, 400);

  // put back, at 100M
  await tag('cbl-ap', site, ['ap', 'sim-link-cbl-sw', 'sim-slow-cable']);
  await waitFor(async () => { const p = (await lineTo('cbl-ap')).ports; return p.length === 1 && !p[0].down && /100M/.test(p[0].speed); }, 30000, 400);
  const runs = await waitFor(async () => { const c = (await past()).body.cables.filter((x) => [x.a, x.b].includes(`d:${ids['cbl-ap']}`)); return c.length >= 2 && c.at(-1).ended === '' ? c : null; }, 20000, 400);
  assert.equal(runs[0].ended, 'down');
  assert.ok(runs.at(-1).from > runs[0].to);
});

test('a device that does not answer: since when, and how much was connected', { timeout: 60000 }, async () => {
  await waitFor(async () => (await lineTo('cbl-sw')).node.clients > 5, 40000, 400);
  await tag('cbl-sw', site, ['switch', 'sim-link-cbl-gw', `sim-down-${hosts['cbl-sw']}`]);
  const x = await waitFor(async () => { const l = await lineTo('cbl-sw'); return l.node.status === 'offline' && l.node.since && l.ports[0]?.down ? l : null; }, 30000, 400);
  assert.ok(x.node.lost > 5, `lost: ${x.node.lost}`);
  const h = (await past()).body;
  assert.ok(h.runs.some((r) => r.node === `d:${ids['cbl-sw']}` && r.kind === 'offline' && !r.ended));
  assert.ok(h.since > 0 && h.step === 300000);
});

test('the history: strict input, scope, loads', { timeout: 30000 }, async () => {
  for (const q of ['&hours=5', '&loads=yes', '&x=1']) assert.equal((await past(root, q)).status, 400, q);
  const viewer = (await login(srv.base, 'cbl-viewer', 'Cbl-Viewer-Pass-1')).accessToken;
  const b = (await login(srv.base, 'cbl-b-admin', 'Cbl-B-Admin-12')).accessToken;
  assert.equal((await past(viewer, '&hours=168&loads=1')).status, 200);
  assert.ok((await past(root, '&loads=1')).body.loads.length > 0);
  assert.equal((await past(b)).status, 403);
  const all = (await call('GET', '/api/topology/history', undefined, b)).body;
  assert.deepEqual([all.cables, all.runs, all.loads], [[], [], []]);
  assert.equal((await call('GET', `/api/topology/history?site=${other}`, undefined, b)).status, 200);

  // a cable taken away on purpose
  const { cable } = (await lineTo('cbl-sw')).ports[0];
  const del = (id, token) => call('DELETE', `/api/topology/cables/${id}`, undefined, token);
  assert.equal((await del(cable, viewer)).status, 403);
  assert.ok([403, 404].includes((await del(cable, b)).status));
  assert.equal((await del(999999)).status, 404);
  assert.equal((await del(cable)).status, 204);
  assert.equal((await del(cable)).status, 409);
  assert.ok(JSON.stringify((await call('GET', '/api/activity')).body).includes('map-cable-forgotten'));
});
