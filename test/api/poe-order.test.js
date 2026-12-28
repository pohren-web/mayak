// PoE-aware upgrade order (SPEC M6.8) on the simulator: "powered by" is set
// by hand on a device — never itself, never a loop, only a device one sees;
// an upgrade takes a powered router before the one powering it, down a
// chain, and says why before it is confirmed; a run and a schedule keep that
// order. Local stand-in for the upgrade server: stable 7.24.4, long-term 7.23.5.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable, behind } from '../helpers/mock.js';

let feedSrv;
let srv;
let root;
const lab = {};

before(async () => {
  feedSrv = http_.createServer((req, res) => {
    const m = /^\/routeros\/NEWESTa7\.(.+)$/.exec(req.url);
    const newest = { stable: '7.24.4 1789558341', 'long-term': '7.23.5 1789561155' };
    if (m && newest[m[1]]) res.end(`${newest[m[1]]}\n`);
    else { res.statusCode = 404; res.end(); }
  });
  await new Promise((r) => feedSrv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', ROUTEROS_FEED: 'on', ROUTEROS_FEED_URL: `http://127.0.0.1:${feedSrv.address().port}/routeros` });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  for (const [name, want] of [
    ['po-sw', (s) => writable(s) && behind(s)],
    ['po-ap1', (s) => writable(s) && behind(s)],
    ['po-ap2', (s) => writable(s) && behind(s)],
    ['po-other', (s) => writable(s) && behind(s)],
    ['po-cam', writable],
  ]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.94.0.1', enabled: false, siteId: hq, tags: ['po'], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 94, want);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
    lab[name] = made.body.id;
  }
  // po-sw powers po-ap1 and po-cam; po-ap1 powers po-ap2
  for (const [pd, pse] of [['po-ap1', 'po-sw'], ['po-ap2', 'po-ap1'], ['po-cam', 'po-sw']]) {
    const r = await setPower(pd, lab[pse]);
    assert.equal(r.status, 200, r.text);
  }
  await waitFor(async () => {
    const list = (await call('GET', '/api/devices', root)).body.filter((d) => d.tags.includes('po'));
    return list.every((d) => d.status === 'online' && d.routeros && d.update_channel) || null;
  }, 20000, 300);
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 200);
});
after(async () => { await srv.stop(); feedSrv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const ids = (...names) => names.map((n) => lab[n]);
const device = async (id, token = root) => (await call('GET', `/api/devices/${id}`, token)).body;
async function setPower(name, poweredBy, token = root) {
  const d = await device(lab[name] ?? name, token);
  return call('PUT', `/api/devices/${d.id}`, token, { name: d.name, host: d.host, poweredBy });
}
const plan = (names, extra = {}) => call('POST', '/api/upgrades/plan', root, { deviceIds: ids(...names), ...extra });

test('powered by: set, shown both ways, cleared; never itself or a loop; only a device one sees; gone with its PSE', async () => {
  assert.equal((await device(lab['po-ap1'])).poweredBy, lab['po-sw']);
  const sw = await device(lab['po-sw']);
  assert.deepEqual(sw.powers.map((x) => x.name), ['po-ap1', 'po-cam']);
  assert.equal((await device(lab['po-ap2'])).poweredByName, 'po-ap1');

  const self = await setPower('po-sw', lab['po-sw']);
  assert.equal(self.status, 400, self.text);
  const loop = await setPower('po-sw', lab['po-ap2']); // po-ap2 gets its power from po-ap1, from po-sw
  assert.equal(loop.status, 400, loop.text);
  assert.match(loop.body.error, /loop/);
  assert.equal((await setPower('po-sw', 999999)).status, 400, 'a device that does not exist');

  // an admin of another site cannot point at a device she does not see
  createUser(srv, { username: 'pia-admin', password: 'Pia-Admin-Pass-1', role: 'admin', sites: ['BRANCH-NORTH'] });
  const pia = (await login(srv.base, 'pia-admin', 'Pia-Admin-Pass-1')).accessToken;
  const north = (await call('GET', '/api/devices', pia)).body[0];
  assert.ok(north, 'a device of BRANCH-NORTH');
  const hidden = await setPower(north.id, lab['po-sw'], pia);
  assert.equal(hidden.status, 400, hidden.text);
  assert.equal((await device(north.id, pia)).poweredBy, null);

  // cleared by null; the PSE deleted, the link goes with it
  const hq = sw.site_id;
  const tmp = (await call('POST', '/api/devices', root, { name: 'po-tmp', host: '10.94.250.1', enabled: false, siteId: hq })).body;
  const pd = (await call('POST', '/api/devices', root, { name: 'po-tmp-pd', host: '10.94.250.2', enabled: false, siteId: hq, poweredBy: tmp.id })).body;
  assert.equal(pd.poweredBy, tmp.id, 'set when the device is added');
  assert.equal((await setPower(pd.id, null)).status, 200);
  assert.equal((await device(pd.id)).poweredBy, null);
  assert.equal((await setPower(pd.id, tmp.id)).status, 200);
  assert.equal((await call('DELETE', `/api/devices/${tmp.id}`, root)).status, 200);
  assert.equal((await device(pd.id)).poweredBy, null, 'the link outlived its PSE');
  await call('DELETE', `/api/devices/${pd.id}`, root);
});

test('the plan: a powered router before its PSE, down the chain, the others in place — and why', async () => {
  const r = await plan(['po-sw', 'po-other', 'po-ap1', 'po-ap2']);
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.body.items.map((x) => x.name), ['po-other', 'po-ap2', 'po-ap1', 'po-sw']);
  assert.deepEqual(r.body.refused, []);
  assert.deepEqual(r.body.notes, [ // in the order the routers run
    'po-ap1 goes after po-ap2: it gets power over PoE from it',
    'po-sw goes after po-ap1, po-ap2: they get power over PoE from it',
    'po-sw restarting cuts the power of po-cam (not in this run)',
  ]);
  assert.deepEqual((await plan(['po-other'])).body.notes, [], 'no PoE, no notes');

  // who may, strict input
  createUser(srv, { username: 'pete-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  const viewer = (await login(srv.base, 'pete-viewer', 'Viewer-Pass-1234')).accessToken;
  assert.equal((await call('POST', '/api/upgrades/plan', viewer, { deviceIds: ids('po-sw') })).status, 403);
  assert.equal((await plan(['po-sw'], { confirm: true })).status, 400, 'an unknown field');
  assert.equal((await call('POST', '/api/upgrades/plan', root, { deviceIds: [] })).status, 400);
  assert.equal((await call('POST', '/api/upgrades/plan', root, { deviceIds: ids('po-sw', 'po-sw') })).status, 400);
});

test('a schedule and a run keep the PoE order', { timeout: 120000 }, async () => {
  const s = await call('POST', '/api/upgrades/schedules', root, { deviceIds: ids('po-sw', 'po-ap2'), runAt: Date.now() + 3600e3, confirm: true });
  assert.equal(s.status, 201, s.text);
  const stored = (await call('GET', '/api/upgrades/schedules', root)).body.schedules.find((x) => x.id === s.body.id);
  assert.deepEqual(stored.plan.map((x) => x.name), ['po-ap2', 'po-sw'], 'the schedule keeps the order it was confirmed in');
  assert.equal((await call('DELETE', `/api/upgrades/schedules/${s.body.id}`, root)).status, 200);

  const run = await call('POST', '/api/upgrades/runs', root, { deviceIds: ids('po-sw', 'po-ap1'), confirm: true });
  assert.equal(run.status, 201, run.text);
  const done = await waitFor(async () => {
    const x = (await call('GET', `/api/commands/runs/${run.body.id}`, root)).body;
    return x.run && x.run.status !== 'running' ? x : null;
  }, 90000, 250);
  assert.equal(done.run.status, 'done', JSON.stringify(done.run));
  assert.deepEqual(done.results.map((x) => [x.deviceName, x.status]), [['po-ap1', 'ok'], ['po-sw', 'ok']]);
  assert.match(done.run.command, /po-ap1: .*\npo-sw: /, 'the command lists them in the order they ran');
});
