// Scheduled upgrades (SPEC M6.8) on the simulator: planned now and pinned —
// at its time a schedule installs exactly the versions approved then, with
// the accounts stored for changes (never a run-as password kept); a router
// that moved away from the plan, or a scheduled run that fails, pauses every
// schedule until someone resumes them. The account for changes of a device:
// stored encrypted, never returned. Local stand-in for the upgrade server:
// stable 7.24.4, long-term 7.23.5 (the simulator's own latest).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, storedInClear, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable, readOnly, behind } from '../helpers/mock.js';

const WRITE_PASSWORD = 'Write-Account-Pass-4410';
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
  const stableBehind = (s) => behind(s) && (s >>> 3) % 4 === 1; // 7.24.1 stable
  for (const [name, want, extra, tags] of [
    ['sc-a', (s) => writable(s) && stableBehind(s), {}, []],
    ['sc-b', (s) => writable(s) && stableBehind(s), {}, []],
    ['sc-c', (s) => writable(s) && behind(s), {}, []],
    ['sc-ro', (s) => readOnly(s) && behind(s), {}, []],
    ['sc-ro-w', (s) => readOnly(s) && behind(s), { writeUsername: 'mayak-up', writePassword: WRITE_PASSWORD }, []],
    ['sc-strict', (s) => writable(s) && behind(s), {}, ['sim-strict']],
    ['sc-later', (s) => writable(s) && behind(s), {}, []],
  ]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.96.0.1', enabled: false, siteId: hq, tags: ['sc', ...tags], username: 'mayak-ro', password: 'Stored-Pass-1', ...extra });
    assert.equal(made.status, 201, made.text);
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 96, want);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host, enabled: true, password: 'Stored-Pass-1', ...extra })).status, 200); // a new host: the secrets again (A1)
    lab[name] = made.body.id;
  }
  await waitFor(async () => {
    const list = (await call('GET', '/api/devices', root)).body.filter((d) => d.tags.includes('sc'));
    return list.every((d) => d.status === 'online' && d.update_channel) || null;
  }, 20000, 300);
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 200);
});
after(async () => { await srv.stop(); feedSrv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const ids = (...names) => names.map((n) => lab[n]);
const device = async (name) => (await call('GET', `/api/devices/${lab[name]}`, root)).body;
const schedules = async () => (await call('GET', '/api/upgrades/schedules', root)).body;
const soon = (s) => Date.now() + s * 1000;
async function schedule(names, runAt, extra = {}) {
  const r = await call('POST', '/api/upgrades/schedules', root, { deviceIds: ids(...names), runAt, confirm: true, ...extra });
  assert.equal(r.status, 201, r.text);
  return r.body.id;
}
const ended = (id, ms = 40000) => waitFor(async () => {
  const x = (await schedules()).schedules.find((s) => s.id === id);
  return x && !['pending', 'starting', 'running'].includes(x.status) ? x : null;
}, ms, 250);

test('the account for changes: stored encrypted, never returned', async () => {
  const d = await device('sc-ro-w');
  assert.equal(d.write_username, 'mayak-up');
  assert.equal(d.hasWriteAccount, true);
  assert.ok(!JSON.stringify(d).includes(WRITE_PASSWORD));
  assert.equal(await storedInClear(srv.dataDir, WRITE_PASSWORD), false, 'the password of the account for changes is stored in clear');
  assert.equal((await call('PUT', `/api/devices/${lab['sc-ro-w']}`, root, { name: 'sc-ro-w', host: d.host, writePassword: 'x' })).status, 400, 'a password without a user');
});

test('who may, and what a schedule refuses up front', async () => {
  createUser(srv, { username: 'sid-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  const viewer = (await login(srv.base, 'sid-viewer', 'Viewer-Pass-1234')).accessToken;
  assert.equal((await call('POST', '/api/upgrades/schedules', viewer, { deviceIds: ids('sc-a'), runAt: soon(60), confirm: true })).status, 403);
  const key = (await call('POST', '/api/keys', root, { name: 'sc-key', role: 'admin' })).body.key;
  assert.equal((await http(srv.base, 'POST', '/api/upgrades/schedules', { headers: { 'X-API-Key': key }, body: { deviceIds: ids('sc-a'), runAt: soon(60), confirm: true } })).status, 403);
  const bad = (body) => call('POST', '/api/upgrades/schedules', root, { deviceIds: ids('sc-a'), runAt: soon(60), confirm: true, ...body });
  assert.equal((await bad({ confirm: false })).status, 400);
  assert.equal((await bad({ runAt: Date.now() - 3600e3 })).status, 400, 'in the past');
  assert.equal((await bad({ runAt: Date.now() + 91 * 86400e3 })).status, 400, 'too far ahead');
  assert.equal((await bad({ runAs: { username: 'x', password: 'y' } })).status, 400, 'a run-as password would have to be kept');
  const ro = await bad({ deviceIds: ids('sc-ro') });
  assert.equal(ro.status, 409);
  assert.match(ro.body.error, /no account for changes/);
  assert.equal((await schedules()).schedules.length, 0);
});

test('a schedule runs at its time with the accounts stored for changes; cancel a pending one', { timeout: 60000 }, async () => {
  const later = await schedule(['sc-later'], soon(3600), { note: 'next hour' });
  assert.equal((await call('DELETE', `/api/upgrades/schedules/${later}`, root)).status, 200);
  assert.equal((await call('DELETE', `/api/upgrades/schedules/${later}`, root)).status, 409, 'cancelled twice');

  const id = await schedule(['sc-a', 'sc-ro-w'], soon(2), { note: 'maintenance window' });
  const pending = (await schedules()).schedules.find((s) => s.id === id);
  assert.equal(pending.status, 'pending');
  assert.deepEqual(pending.plan.map((p) => [p.name, p.from, p.to]), [['sc-a', '7.24.1', '7.24.4'], ['sc-ro-w', (await device('sc-ro-w')).routeros, pending.plan[1].to]]);
  const done = await ended(id);
  assert.equal(done.status, 'done', JSON.stringify(done));
  const run = (await call('GET', `/api/commands/runs/${done.runId}`, root)).body;
  assert.equal(run.run.kind, 'upgrade');
  assert.match(run.run.command, new RegExp(`scheduled upgrade #${id}`));
  assert.deepEqual(run.results.map((r) => r.status), ['ok', 'ok'], JSON.stringify(run.results));
  await waitFor(async () => (await device('sc-a')).routeros === '7.24.4' || null, 10000, 300);
  const log = (await call('GET', '/api/activity', root)).text;
  assert.match(log, /upgrade-schedule-start/);
  assert.ok(!log.includes(WRITE_PASSWORD) && !srv.output().includes(WRITE_PASSWORD));
});

test('pinned: a router whose channel moved since is not upgraded — the schedule fails and pauses the others until resumed', { timeout: 60000 }, async () => {
  const id = await schedule(['sc-b'], soon(3));
  // after scheduling, sc-b moves to long-term: its latest is no longer the pinned 7.24.4
  assert.equal((await call('PUT', `/api/devices/${lab['sc-b']}/channel`, root, { channel: 'long-term', confirm: true })).status, 200);
  const next = await schedule(['sc-c'], soon(4));
  const failed = await ended(id);
  assert.equal(failed.status, 'failed');
  assert.match(failed.reason, /long-term offers 7\.23\.5 now, not 7\.24\.4 as when scheduled/);
  const view = await schedules();
  assert.match(view.paused, new RegExp(`scheduled upgrade #${id} did not start`));
  await new Promise((r) => setTimeout(r, 3000));
  assert.equal((await schedules()).schedules.find((s) => s.id === next).status, 'pending', 'ran while paused');
  assert.equal((await device('sc-b')).routeros, '7.24.1', 'upgraded unapproved');

  assert.equal((await call('POST', '/api/upgrades/schedules/resume', root, { confirm: true })).status, 200);
  assert.equal((await ended(next)).status, 'done');
  assert.equal((await call('POST', '/api/upgrades/schedules/resume', root, { confirm: true })).status, 409, 'not paused');
});

test('a scheduled run that fails pauses the schedules', { timeout: 60000 }, async () => {
  const id = await schedule(['sc-strict'], soon(2)); // device-mode refuses the version
  const x = await ended(id);
  assert.equal(x.status, 'stopped', JSON.stringify(x));
  assert.match((await schedules()).paused, new RegExp(`scheduled upgrade #${id} stopped`));
  assert.equal((await call('POST', '/api/upgrades/schedules/resume', root, { confirm: true })).status, 200);
});

test('the pause is lifted only by who sees every router of the schedule that paused, or an admin of all sites, with confirm (REVIEW R9)', { timeout: 60000 }, async () => {
  createUser(srv, { username: 'nils-north-ops', password: 'North-Ops-Pass-1234', role: 'operator', sites: ['BRANCH-NORTH'] });
  createUser(srv, { username: 'nadia-north-admin', password: 'North-Admin-Pass-1234', role: 'admin', sites: ['BRANCH-NORTH'] });
  createUser(srv, { username: 'hugo-hq-ops', password: 'Hq-Ops-Pass-1234', role: 'operator', sites: ['HQ'] });
  const northOps = (await login(srv.base, 'nils-north-ops', 'North-Ops-Pass-1234')).accessToken;
  const northAdmin = (await login(srv.base, 'nadia-north-admin', 'North-Admin-Pass-1234')).accessToken;
  const hqOps = (await login(srv.base, 'hugo-hq-ops', 'Hq-Ops-Pass-1234')).accessToken;
  const resume = (token, body = { confirm: true }) => call('POST', '/api/upgrades/schedules/resume', token, body);

  const id = await schedule(['sc-strict'], soon(2)); // device-mode refuses the version: stopped, paused
  assert.equal((await ended(id)).status, 'stopped');
  const paused = (await schedules()).paused;
  assert.match(paused, new RegExp(`scheduled upgrade #${id} stopped`));

  assert.equal((await resume(northOps)).status, 403, 'an operator of another site lifted the pause');
  assert.equal((await resume(northAdmin)).status, 403, 'an admin of another site lifted the pause');
  assert.equal((await resume(hqOps, {})).status, 400, 'no confirmation');
  assert.equal((await resume(root, { confirm: false })).status, 400, 'no confirmation');
  assert.equal((await schedules()).paused, paused, 'still paused');

  assert.equal((await resume(hqOps)).status, 200, 'an operator who sees every router of the schedule');
  assert.equal((await schedules()).paused, '');
  const log = (await call('GET', '/api/activity', root)).body;
  assert.ok(log.some((x) => x.action === 'upgrade-schedules-resume' && x.username === 'hugo-hq-ops'), 'resume not in the activity log');
});
