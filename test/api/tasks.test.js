// Active tasks tray (SPEC M6.10) on the simulator: GET /api/tasks answers
// what goes on now and what is due — nothing lives in the browser, so a
// reload shows the same — and every signed-in user gets a bare "tasks" nudge
// when it changes. Own runs show their command and the router they are at; of
// somebody else's runs only upgrades that touch a router one sees, without
// the command; pending schedules of routers one sees; the pause. Local
// stand-in for the upgrade server: stable 7.24.4, long-term 7.23.5.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import WebSocket from 'ws';
import { startServer, http, adminToken, login, waitFor, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable, behind } from '../helpers/mock.js';

let feedSrv;
let srv;
let root;
let tia; // operator, every site
let nora; // operator, BRANCH-NORTH only: sees none of the routers below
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
  for (const [name, want, tags] of [
    ['tk-a', writable, []],
    ['tk-b', writable, []],
    ['tk-up', (s) => writable(s) && behind(s), []],
    ['tk-later', (s) => writable(s) && behind(s), []],
    ['tk-strict', (s) => writable(s) && behind(s), ['sim-strict']],
  ]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.95.0.1', enabled: false, siteId: hq, tags: ['tk', ...tags], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 95, want);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
    lab[name] = made.body.id;
  }
  await waitFor(async () => {
    const list = (await call('GET', '/api/devices', root)).body.filter((d) => d.tags.includes('tk'));
    return list.every((d) => d.status === 'online' && d.routeros && d.update_channel) || null;
  }, 20000, 300);
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 200);
  createUser(srv, { username: 'tia-op', password: 'Tia-Op-Pass-1234', role: 'operator' });
  createUser(srv, { username: 'nora-op', password: 'Nora-Op-Pass-1234', role: 'operator', sites: ['BRANCH-NORTH'] });
  tia = (await login(srv.base, 'tia-op', 'Tia-Op-Pass-1234')).accessToken;
  nora = (await login(srv.base, 'nora-op', 'Nora-Op-Pass-1234')).accessToken;
});
after(async () => { await srv.stop(); feedSrv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const ids = (...names) => names.map((n) => lab[n]);
const tasks = async (token) => {
  const r = await call('GET', '/api/tasks', token);
  assert.equal(r.status, 200, r.text);
  return r.body;
};
const finished = (id) => waitFor(async () => {
  const r = (await call('GET', `/api/commands/runs/${id}`, root)).body;
  return r.run && r.run.status !== 'running' ? r : null;
}, 60000, 250);

async function socket(token) {
  const ticket = (await call('POST', '/api/auth/ws-ticket', token)).body.ticket;
  const ws = new WebSocket(`${srv.base.replace('http', 'ws')}/ws?ticket=${encodeURIComponent(ticket)}`);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  const events = [];
  ws.onmessage = (m) => events.push(JSON.parse(m.data));
  return { ws, events };
}

test('strict input: no query parameters', async () => {
  assert.equal((await call('GET', '/api/tasks?all=1', root)).status, 400);
  assert.equal((await http(srv.base, 'GET', '/api/tasks')).status, 401);
});

test('a command run: its owner sees it at its router; nobody else sees it; every tray is nudged, with nothing in the nudge', { timeout: 60000 }, async () => {
  const other = await socket(nora);
  try {
    const r = await call('POST', '/api/commands/runs', root, { command: ':delay 2s', deviceIds: ids('tk-a', 'tk-b'), checkReachable: false, confirm: true });
    assert.equal(r.status, 201, r.text);
    const id = r.body.id;
    const mine = await waitFor(async () => (await tasks(root)).runs.find((x) => x.id === id && x.current) || null, 10000, 100);
    assert.equal(mine.own, true);
    assert.equal(mine.kind, 'commands');
    assert.equal(mine.command, ':delay 2s');
    assert.equal(mine.total, 2);
    assert.ok(['tk-a', 'tk-b'].includes(mine.current), mine.current);
    assert.equal(typeof mine.currentSince, 'number');
    assert.ok(!(await tasks(tia)).runs.some((x) => x.id === id), "somebody else's command run");
    assert.ok(!(await tasks(nora)).runs.some((x) => x.id === id));

    await waitFor(() => other.events.some((e) => e.type === 'tasks') || null, 5000, 100);
    for (const e of other.events) {
      assert.ok(!String(e.type).startsWith('command-'), 'the output of a run went to somebody else');
      if (e.type === 'tasks') assert.deepEqual(Object.keys(e), ['type'], 'a nudge carries nothing');
    }
    await finished(id);
    assert.ok(!(await tasks(root)).runs.some((x) => x.id === id), 'a finished run is no task');
  } finally {
    other.ws.close();
  }
});

test("an emergency stop from the tray: somebody else's command run shows, without its command, to who may stop it (REVIEW R6)", { timeout: 60000 }, async () => {
  const r = await call('POST', '/api/commands/runs', tia, { command: ':delay 2s', deviceIds: ids('tk-a', 'tk-b'), checkReachable: false, confirm: true });
  assert.equal(r.status, 201, r.text);
  const id = r.body.id;
  const hers = await waitFor(async () => (await tasks(tia)).runs.find((x) => x.id === id && x.current) || null, 10000, 100);
  assert.equal(hers.canStop, true, 'her own run');
  const seen = await waitFor(async () => (await tasks(root)).runs.find((x) => x.id === id) || null, 10000, 100);
  assert.equal(seen.own, false);
  assert.equal(seen.canStop, true, 'the superadmin may stop it');
  assert.equal(seen.username, 'tia-op');
  assert.equal(seen.command, undefined, "the command of somebody else's run");
  assert.ok(!(await tasks(nora)).runs.some((x) => x.id === id), 'an operator who may not stop it');
  assert.equal((await call('POST', `/api/commands/runs/${id}/stop`, root)).status, 200);
  const { run } = await waitFor(async () => {
    const x = (await call('GET', `/api/commands/runs/${id}`, tia)).body;
    return x.run && x.run.status !== 'running' ? x : null;
  }, 30000, 200);
  assert.equal(run.status, 'stopped');
  assert.match(run.stopReason, /stopped by admin/);
});

test("somebody else's upgrade: who and how far, and the router when one sees it — never the command", { timeout: 90000 }, async () => {
  const r = await call('POST', '/api/upgrades/runs', root, { deviceIds: ids('tk-up'), confirm: true });
  assert.equal(r.status, 201, r.text);
  const id = r.body.id;
  const seen = await waitFor(async () => (await tasks(tia)).runs.find((x) => x.id === id && x.current) || null, 20000, 100);
  assert.equal(seen.own, false);
  assert.equal(seen.kind, 'upgrade');
  assert.equal(seen.username, 'admin');
  assert.equal(seen.current, 'tk-up');
  assert.equal(seen.total, 1);
  assert.equal(seen.command, undefined, 'the command of somebody else\'s run');
  assert.ok(!(await tasks(nora)).runs.some((x) => x.id === id), 'an upgrade of routers she does not see');
  const own = (await tasks(root)).runs.find((x) => x.id === id);
  assert.match(own.command, /^upgrade RouterOS/);
  const { run } = await finished(id);
  assert.equal(run.status, 'done', JSON.stringify(run));
  assert.ok(!(await tasks(tia)).runs.some((x) => x.id === id));
});

test('schedules: the pending ones of routers one sees, cancelled gone; a stopped scheduled run shows the pause until resumed', { timeout: 90000 }, async () => {
  const later = await call('POST', '/api/upgrades/schedules', root, { deviceIds: ids('tk-later'), runAt: Date.now() + 3600e3, note: 'window', confirm: true });
  assert.equal(later.status, 201, later.text);
  const x = (await tasks(tia)).schedules.find((s) => s.id === later.body.id);
  assert.deepEqual({ status: x.status, routers: x.routers, note: x.note }, { status: 'pending', routers: 1, note: 'window' });
  assert.ok(!(await tasks(nora)).schedules.some((s) => s.id === later.body.id), 'a schedule of routers she does not see');
  assert.equal((await call('DELETE', `/api/upgrades/schedules/${later.body.id}`, root)).status, 200);
  assert.ok(!(await tasks(tia)).schedules.some((s) => s.id === later.body.id), 'a cancelled schedule');

  // the simulated device-mode of tk-strict refuses the install: the run fails, the schedules pause
  const bad = await call('POST', '/api/upgrades/schedules', root, { deviceIds: ids('tk-strict'), runAt: Date.now() + 1000, confirm: true });
  assert.equal(bad.status, 201, bad.text);
  const paused = await waitFor(async () => { const t = await tasks(tia); return t.schedulesPaused ? t : null; }, 40000, 250);
  assert.match(paused.schedulesPaused, new RegExp(`scheduled upgrade #${bad.body.id} stopped`));
  assert.ok(!paused.schedules.some((s) => s.id === bad.body.id), 'a stopped schedule is no task');
  // the pause holds every schedule, so she learns of it — but its reason may
  // name routers she does not see
  const hers = (await tasks(nora)).schedulesPaused;
  assert.match(hers, new RegExp(`scheduled upgrade #${bad.body.id} did not go through; its routers are not all visible to you`));
  assert.equal((await call('GET', '/api/upgrades/schedules', nora)).body.paused, hers);
  for (const text of [hers, JSON.stringify((await call('GET', '/api/upgrades/schedules', nora)).body)]) {
    assert.ok(!text.includes('tk-'), `a router she does not see: ${text}`);
  }
  assert.equal((await call('POST', '/api/upgrades/schedules/resume', root, { confirm: true })).status, 200);
  assert.equal((await tasks(tia)).schedulesPaused, '');
});
