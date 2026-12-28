// Installing RouterOS upgrades (SPEC M6.7, M6.11, ADR-0005) on the simulator:
// only routers behind their channel, never down; a backup first; device-mode
// respected; the router must come back running the new version; one router
// after another with the safety stop; a router in a run takes no other run
// or action. The upgrade server is a local stand-in with the simulator's
// latest versions (stable 7.24.4, long-term 7.23.5).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable, readOnly, behind, upToDate } from '../helpers/mock.js';

const RUN_AS_PASSWORD = 'Upgrade-Run-As-5521';
let feedSrv;
let srv;
let root;
const lab = {}; // name -> { id, host }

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
  // routers of the simulator with known versions and behaviour; created
  // disabled (the simulated identity depends on the address), enabled at their final address
  for (const [name, want, tags] of [
    ['up-a', (s) => writable(s) && behind(s), []],
    ['up-b', (s) => writable(s) && behind(s), []],
    ['up-c', (s) => writable(s) && behind(s), []],
    ['up-ro', (s) => readOnly(s) && behind(s), []],
    ['up-strict', (s) => writable(s) && behind(s), ['sim-strict']],
    ['up-stuck', (s) => writable(s) && behind(s), ['sim-stuck']],
    ['up-current', (s) => writable(s) && upToDate(s), []],
  ]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.98.0.1', enabled: false, siteId: hq, tags: ['up', ...tags], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 98, want);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
    lab[name] = { id: made.body.id, host };
  }
  await waitFor(async () => {
    const list = (await call('GET', '/api/devices', root)).body.filter((d) => d.tags.includes('up'));
    return list.every((d) => d.status === 'online' && d.routeros) || null;
  }, 20000, 300);
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 200);
});
after(async () => { await srv.stop(); feedSrv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const ids = (...names) => names.map((n) => lab[n].id);
const device = async (name) => (await call('GET', `/api/devices/${lab[name].id}`, root)).body;
async function upgrade(body, token = root) {
  const r = await call('POST', '/api/upgrades/runs', token, { confirm: true, ...body });
  assert.equal(r.status, 201, r.text);
  return r.body.id;
}
async function finished(id, token = root) {
  return waitFor(async () => {
    const r = (await call('GET', `/api/commands/runs/${id}`, token)).body;
    return r.run && r.run.status !== 'running' ? r : null;
  }, 60000, 250);
}

test('who may: operators and up, signed in, confirmed; never an API key', async () => {
  createUser(srv, { username: 'uwe-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  const viewer = (await login(srv.base, 'uwe-viewer', 'Viewer-Pass-1234')).accessToken;
  assert.equal((await call('POST', '/api/upgrades/runs', viewer, { deviceIds: ids('up-a'), confirm: true })).status, 403);
  const key = (await call('POST', '/api/keys', root, { name: 'up-key', role: 'admin' })).body.key;
  assert.equal((await http(srv.base, 'POST', '/api/upgrades/runs', { headers: { 'X-API-Key': key }, body: { deviceIds: ids('up-a'), confirm: true } })).status, 403);
  assert.equal((await call('POST', '/api/upgrades/runs', root, { deviceIds: ids('up-a') })).status, 400, 'no confirmation');
  assert.equal((await call('POST', '/api/upgrades/runs', root, { deviceIds: [], confirm: true })).status, 400);
});

test('an upgrade of several routers always stops at a failure: stopAfter 0 only for one router (REVIEW R20)', async () => {
  for (const url of ['/api/upgrades/runs', '/api/upgrades/schedules']) {
    const extra = url.endsWith('schedules') ? { runAt: Date.now() + 3600000 } : {};
    const r = await call('POST', url, root, { deviceIds: ids('up-a', 'up-b'), confirm: true, stopAfter: 0, ...extra });
    assert.equal(r.status, 400, `${url}, two routers, stopAfter 0: ${r.text}`);
    assert.match(r.body.error, /stopAfter/);
  }
  // one router: nothing comes after it, 0 is allowed (refused here only because it is current)
  const one = await call('POST', '/api/upgrades/runs', root, { deviceIds: ids('up-current'), confirm: true, stopAfter: 0 });
  assert.equal(one.status, 409, one.text);
});

test('only routers behind their channel: up to date or SNMP-only are refused, nothing runs', async () => {
  const cap = (await call('GET', '/api/devices', root)).body.find((d) => d.name === 'hq-cap-1');
  const r = await call('POST', '/api/upgrades/runs', root, { deviceIds: [...ids('up-a', 'up-current'), cap.id], confirm: true });
  assert.equal(r.status, 409);
  assert.match(r.body.error, /up-current: already runs the latest of its channel/);
  assert.match(r.body.error, /hq-cap-1: SNMP-only/);
  assert.equal((await call('GET', '/api/commands/runs', root)).body.length, 0, 'a run was made');
});

test('a version other than the one confirmed is refused: now and by a schedule (independent audit I11)', async () => {
  const [a] = ids('up-a');
  for (const [url, extra] of [['/api/upgrades/runs', {}], ['/api/upgrades/schedules', { runAt: Date.now() + 3600000 }]]) {
    const r = await call('POST', url, root, { deviceIds: [a], versions: { [a]: '7.99.1' }, confirm: true, ...extra });
    assert.equal(r.status, 409, `${url}: ${r.text}`);
    assert.match(r.body.error, /up-a: 7\.\d+(\.\d+)?, not 7\.99\.1/);
  }
  assert.equal((await call('GET', '/api/commands/runs', root)).body.length, 0, 'a run was made');
});

test('an upgrade: backup first, install, back running the new version; then current, and never again', { timeout: 60000 }, async () => {
  const before = await Promise.all(['up-a', 'up-b'].map(device));
  const plan = (await call('POST', '/api/upgrades/plan', root, { deviceIds: ids('up-a', 'up-b') })).body;
  const versions = Object.fromEntries(plan.items.map((x) => [x.deviceId, x.to])); // what the page sends
  const id = await upgrade({ deviceIds: ids('up-a', 'up-b'), versions, runAs: { username: 'upgrader', password: RUN_AS_PASSWORD } });
  const { run, results } = await finished(id);
  assert.equal(run.kind, 'upgrade');
  assert.equal(run.status, 'done', JSON.stringify(results));
  for (const [i, r] of results.entries()) {
    const to = before[i].channel === 'stable' ? '7.24.4' : '7.23.5';
    assert.equal(r.status, 'ok', r.error);
    assert.match(r.output, new RegExp(`RouterOS ${before[i].routeros.replace(/\./g, '\\.')} → ${to.replace(/\./g, '\\.')}`));
    assert.match(r.output, /backup \d+ \(complete/);
    assert.match(r.output, /device-mode allows 7\.13\+,6\.49\.8\+/);
    assert.match(r.output, new RegExp(`back after .*, running ${to.replace(/\./g, '\\.')}`));
    const backups = (await call('GET', `/api/devices/${results[i].deviceId}/backups`, root)).body;
    assert.ok((backups.items || backups).some((b) => b.trigger === 'upgrade'), JSON.stringify(backups).slice(0, 300));
  }
  assert.match(run.command, /up-a: 7\.2\d\.\d → 7\.2\d\.\d/);
  await waitFor(async () => (await device('up-a')).routeros !== before[0].routeros || null, 10000, 300);
  const view = (await call('GET', '/api/upgrades', root)).body.devices;
  assert.equal(view.find((d) => d.name === 'up-a').state, 'current');

  const again = await call('POST', '/api/upgrades/runs', root, { deviceIds: ids('up-a'), confirm: true });
  assert.equal(again.status, 409, 'upgraded twice');
  const log = (await call('GET', '/api/activity', root)).text;
  assert.match(log, /upgrade-run/);
  assert.match(log, /done: 2 ok, 0 failed, 0 held/);
  assert.ok(!log.includes(RUN_AS_PASSWORD) && !srv.output().includes(RUN_AS_PASSWORD), 'run-as password leaked');
});

test('the safety stop: the first failure holds the rest; device-mode is respected', { timeout: 60000 }, async () => {
  const cBefore = (await device('up-c')).routeros;
  const id = await upgrade({ deviceIds: ids('up-ro', 'up-c') }); // the stored account of up-ro is read-only
  const { run, results } = await finished(id);
  assert.equal(run.status, 'stopped');
  assert.deepEqual(results.map((r) => r.status), ['failed', 'held']);
  assert.match(results[0].error, /not enough permissions/);
  assert.equal((await device('up-c')).routeros, cBefore, 'a held router was upgraded');

  const strict = await finished(await upgrade({ deviceIds: ids('up-strict') }));
  assert.equal(strict.results[0].status, 'failed');
  assert.match(strict.results[0].error, /device-mode allows 7\.99\+ only/);
  assert.doesNotMatch(strict.results[0].output, /install/);
});

test('a router that does not come back stops the run at once; while it runs, nothing else touches it', { timeout: 90000 }, async () => {
  const id = await upgrade({ deviceIds: ids('up-stuck', 'up-c'), stopAfter: 2 }); // even with a failure limit one failure does not reach (0 is refused for two routers: REVIEW R20)
  await waitFor(async () => (await call('GET', `/api/commands/runs/${id}`, root)).body.results[0].status === 'running' || null, 10000, 100);
  const reboot = await call('POST', `/api/devices/${lab['up-stuck'].id}/reboot`, root, { confirm: true });
  assert.equal(reboot.status, 409, 'a device action on a router in an upgrade');
  assert.match(reboot.body.error, /in a run right now/);
  createUser(srv, { username: 'olga-operator', password: 'Operator-Pass-1234', role: 'operator', sites: ['HQ'] });
  const other = (await login(srv.base, 'olga-operator', 'Operator-Pass-1234')).accessToken;
  const cmd = await call('POST', '/api/commands/runs', other, { command: ':put 1', deviceIds: ids('up-stuck'), confirm: true });
  assert.equal(cmd.status, 409, "another user's run on a router in an upgrade");
  assert.match(cmd.body.error, /in another run right now: up-stuck/);

  const { run, results } = await finished(id);
  assert.equal(run.status, 'stopped');
  assert.match(run.stopReason, /up-stuck did not come back with the new version/);
  assert.deepEqual(results.map((r) => r.status), ['failed', 'held']);
  assert.match(results[0].error, /no answer/);
});
