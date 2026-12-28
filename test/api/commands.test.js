// Bulk commands (SPEC M6.1–M6.4, ADR-0005) on the simulator: targets by the
// filter language, a run on exactly the confirmed devices, one after another,
// the safety stop (failures, no answer after the command), stop by hand,
// run-as, output private to the user who started the run, runs cut by a
// server stop marked interrupted.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor, storedInClear, TEST_ADMIN_PASSWORD, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, readOnly, writable } from '../helpers/mock.js';

const RUN_AS_PASSWORD = 'Bulk-Run-As-9152';
const ENV = { MONITOR_INTERVAL_MS: '1000' };

let srv;
let root;
let ops; // an operator
const lab = {}; // name -> device made for these tests

before(async () => {
  srv = await startServer(ENV);
  root = await adminToken(srv.base);
  createUser(srv, { username: 'otto-operator', password: 'Operator-Pass-1234', role: 'operator', sites: ['HQ'] });
  ops = (await login(srv.base, 'otto-operator', 'Operator-Pass-1234')).accessToken;
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  // five routers of the simulator with known behaviour, all at HQ, tagged "lab"
  for (const [name, want] of [['lab-a', writable], ['lab-ro', readOnly], ['lab-b', writable], ['lab-c', writable], ['lab-cut', writable]]) {
    // created disabled: never polled at the placeholder address (the simulator's
    // serial number depends on the address); enabled at its final one
    const made = await call('POST', '/api/devices', root, { name, host: '10.99.0.1', enabled: false, siteId: hq, tags: ['lab'], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 99, want);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
    lab[name] = { ...made.body, host };
  }
  await waitFor(async () => {
    const list = (await call('GET', '/api/devices', root)).body.filter((d) => d.tags.includes('lab'));
    return list.every((d) => d.status === 'online' && d.host === lab[d.name].host) || null;
  }, 20000, 300);
});
after(() => srv.stop());

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const ids = (...names) => names.map((n) => lab[n].id);
async function finished(id, token = root) {
  return waitFor(async () => {
    const r = (await call('GET', `/api/commands/runs/${id}`, token)).body;
    return r.run && r.run.status !== 'running' ? r : null;
  }, 30000, 200);
}
async function run(body, token = root) {
  const r = await call('POST', '/api/commands/runs', token, { confirm: true, ...body });
  assert.equal(r.status, 201, r.text);
  return r.body.id;
}

test('who may: operators and up, signed in; never an API key', async () => {
  createUser(srv, { username: 'val-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  const viewer = (await login(srv.base, 'val-viewer', 'Viewer-Pass-1234')).accessToken;
  assert.equal((await call('GET', '/api/commands/targets', viewer)).status, 403);
  assert.equal((await call('POST', '/api/commands/runs', viewer, { command: '/system identity print', deviceIds: ids('lab-a'), confirm: true })).status, 403);
  const key = (await call('POST', '/api/keys', root, { name: 'bulk-key', role: 'admin' })).body.key;
  const r = await http(srv.base, 'POST', '/api/commands/runs', { headers: { 'X-API-Key': key }, body: { command: '/system identity print', deviceIds: ids('lab-a'), confirm: true } });
  assert.equal(r.status, 403, 'an API key ran commands');
});

test('targets: the filter language, eligibility with the reason', async () => {
  const t = async (filter, token = root) => {
    const r = await call('GET', `/api/commands/targets?filter=${encodeURIComponent(filter)}`, token);
    assert.equal(r.status, 200, `${filter}: ${r.text}`);
    return r.body.devices;
  };
  assert.deepEqual((await t('tag:lab')).map((d) => d.name).sort(), Object.keys(lab).sort());
  assert.deepEqual((await t('tag:lab -name:/^lab-[ab]$/')).map((d) => d.name).sort(), ['lab-c', 'lab-cut', 'lab-ro']);
  assert.ok((await t('site:hq')).every((d) => d.site === 'HQ'));
  const cap = (await t('name:hq-cap-1'))[0];
  assert.equal(cap.eligible, false, 'SNMP-only');
  assert.match(cap.reason, /SNMP/);
  assert.equal((await t('tag:lab')).find((d) => d.name === 'lab-ro').readOnly, true);
  // the operator sees only HQ
  assert.ok((await t('', ops)).every((d) => d.site === 'HQ'));

  const bad = await call('GET', '/api/commands/targets?filter=nmae:x', root);
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /unknown key/);
  assert.equal((await call('GET', '/api/commands/targets?filter=x&other=1', root)).status, 400, 'strict query');
});

test('a run: in order, output per device, activity log; exactly the confirmed devices', { timeout: 30000 }, async () => {
  const bad = (body) => call('POST', '/api/commands/runs', root, { command: '/system identity print', deviceIds: ids('lab-a'), confirm: true, ...body });
  assert.equal((await bad({ confirm: false })).status, 400, 'no confirmation');
  assert.equal((await bad({ command: '  ' })).status, 400, 'no command');
  assert.equal((await bad({ deviceIds: [] })).status, 400, 'no devices');
  assert.equal((await bad({ deviceIds: [lab['lab-a'].id, lab['lab-a'].id] })).status, 400, 'a device twice');
  assert.equal((await bad({ deviceIds: [999999] })).status, 404);
  assert.equal((await bad({ stopPercent: 101 })).status, 400);
  const cap = (await call('GET', '/api/devices', root)).body.find((d) => d.name === 'hq-cap-1');
  const refused = await bad({ deviceIds: [lab['lab-a'].id, cap.id] });
  assert.equal(refused.status, 409);
  assert.match(refused.body.error, /hq-cap-1: SNMP/);

  const id = await run({ command: '/system identity print', deviceIds: ids('lab-a', 'lab-b', 'lab-c') });
  const { run: r, results } = await finished(id);
  assert.equal(r.status, 'done');
  assert.deepEqual([r.total, r.ok, r.failed, r.held], [3, 3, 0, 0]);
  assert.deepEqual(results.map((x) => x.deviceName), ['lab-a', 'lab-b', 'lab-c']);
  assert.deepEqual(results.map((x) => x.output.trim()), ['name: lab-a', 'name: lab-b', 'name: lab-c']);
  assert.ok(results.every((x) => x.startedAt <= x.finishedAt));
  const log = (await call('GET', '/api/activity', root)).text;
  assert.match(log, new RegExp(`run ${id}: 3 device`));
  assert.match(log, /done: 3 ok, 0 failed, 0 held/);
});

test('safety stop after failures: the rest is held; a limit by percent', { timeout: 30000 }, async () => {
  // lab-ro has a read-only stored account: the router refuses the write
  const id = await run({ command: '/ip dns set allow-remote-requests=no', deviceIds: ids('lab-a', 'lab-ro', 'lab-b', 'lab-c'), stopAfter: 1, checkReachable: false });
  const { run: r, results } = await finished(id);
  assert.equal(r.status, 'stopped');
  assert.match(r.stopReason, /safety stop after 1 failure/);
  assert.deepEqual(results.map((x) => x.status), ['ok', 'failed', 'held', 'held']);
  assert.match(results[1].error, /not enough permissions/);

  const pct = await run({ command: '/ip dns set allow-remote-requests=no', deviceIds: ids('lab-a', 'lab-ro', 'lab-b', 'lab-c'), stopAfter: 0, stopPercent: 50, checkReachable: false });
  const p = await finished(pct);
  assert.equal(p.run.status, 'done', '1 of 4 failed: under 50 %');
  assert.deepEqual([p.run.ok, p.run.failed], [3, 1]);
});

test('run-as for one run: the read-only device works; the password is kept nowhere', { timeout: 30000 }, async () => {
  const id = await run({ command: '/ip dns set allow-remote-requests=no', deviceIds: ids('lab-ro'), runAs: { username: 'bulk-ops', password: RUN_AS_PASSWORD }, checkReachable: false });
  const { run: r } = await finished(id);
  assert.equal(r.status, 'done');
  assert.equal(r.runAs, 'bulk-ops');
  const all = [(await call('GET', '/api/activity', root)).text, (await call('GET', `/api/commands/runs/${id}`, root)).text,
    (await call('GET', '/api/commands/runs', root)).text, srv.output()].join('\n');
  assert.ok(!all.includes(RUN_AS_PASSWORD), 'run-as password returned or logged');
  assert.match(all, /\(as bulk-ops\)/);
  assert.equal(await storedInClear(srv.dataDir, RUN_AS_PASSWORD), false, 'run-as password stored');
});

test('no answer after the command stops the run at once, whatever the failure limit', { timeout: 60000 }, async () => {
  // the simulator takes "disable ether1" and then stops answering (the uplink)
  // stopPercent 100: one failure of two never reaches the limit (a limit is required: REVIEW R7)
  const id = await run({ command: '/interface ethernet disable ether1', deviceIds: ids('lab-cut', 'lab-c'), stopAfter: 0, stopPercent: 100, checkReachable: true });
  const { run: r, results } = await finished(id);
  assert.equal(r.status, 'stopped');
  assert.match(r.stopReason, /lab-cut did not answer after the command/);
  assert.deepEqual(results.map((x) => x.status), ['failed', 'held']);
  assert.match(results[0].error, /no answer after the command/);
});

test('a safety stop cannot be switched off; a router that cannot be reached stops the run at once (REVIEW R7)', { timeout: 60000 }, async () => {
  for (const checkReachable of [false, true]) {
    const r = await call('POST', '/api/commands/runs', root, { command: '/system identity print', deviceIds: ids('lab-a', 'lab-b'), confirm: true,
      stopAfter: 0, stopPercent: 0, checkReachable });
    assert.equal(r.status, 400, `no limit at all, checkReachable ${checkReachable}`);
    assert.match(r.body.error, /stopAfter|stopPercent/);
  }
  // lab-cut stops answering after this (the simulator's uplink); it may already be cut by the test before
  await finished(await run({ command: '/interface ethernet disable ether1', deviceIds: ids('lab-cut'), checkReachable: false }));
  // no reachability check and a limit one failure never reaches: the run still stops at lab-cut
  const id = await run({ command: '/system identity print', deviceIds: ids('lab-cut', 'lab-c'), stopAfter: 0, stopPercent: 100, checkReachable: false });
  const { run: r, results } = await finished(id);
  assert.equal(r.status, 'stopped');
  assert.match(r.stopReason, /lab-cut could not take the command/);
  assert.deepEqual(results.map((x) => x.status), ['failed', 'held']);
});

test('output is private; live events only to the one who started the run; stop by hand; one run at a time', { timeout: 60000 }, async () => {
  const events = { root: [], ops: [] };
  const sockets = [];
  for (const [who, token] of [['root', root], ['ops', ops]]) {
    const ticket = (await call('POST', '/api/auth/ws-ticket', token)).body.ticket;
    const ws = new WebSocket(`${srv.base.replace('http', 'ws')}/ws?ticket=${encodeURIComponent(ticket)}`);
    await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
    ws.onmessage = (m) => { const ev = JSON.parse(m.data); if (String(ev.type).startsWith('command-')) events[who].push(ev); };
    sockets.push(ws);
  }
  try {
    const id = await run({ command: ':delay 1s', deviceIds: ids('lab-a', 'lab-b', 'lab-c'), checkReachable: false });
    const busy = await call('POST', '/api/commands/runs', root, { command: ':put x', deviceIds: ids('lab-a'), confirm: true });
    assert.equal(busy.status, 409, 'a second run while one is going');
    assert.equal((await call('GET', `/api/commands/runs/${id}`, ops)).status, 404, "another user's run");
    assert.equal((await call('POST', `/api/commands/runs/${id}/stop`, ops)).status, 404);
    assert.ok(!(await call('GET', '/api/commands/runs', ops)).body.some((x) => x.id === id));

    await waitFor(async () => events.root.some((e) => e.runId === id && e.status === 'ok') || null, 10000, 100);
    assert.equal((await call('POST', `/api/commands/runs/${id}/stop`, root)).status, 200);
    const { run: r, results } = await finished(id);
    assert.equal(r.status, 'stopped');
    assert.match(r.stopReason, /stopped by admin/);
    assert.ok(results.some((x) => x.status === 'held'), JSON.stringify(results.map((x) => x.status)));
    assert.ok(results.every((x) => x.status !== 'running'));
    await waitFor(async () => events.root.some((e) => e.type === 'command-run' && e.runId === id) || null, 5000, 100);
    assert.equal(events.ops.length, 0, 'another user got the live output');
  } finally {
    for (const ws of sockets) ws.close();
  }
});

test("emergency stop of another user's run: superadmin, or an admin who sees every device of it (REVIEW R6)", { timeout: 60000 }, async () => {
  createUser(srv, { username: 'nora-north-admin', password: 'North-Admin-Pass-1234', role: 'admin', sites: ['BRANCH-NORTH'] });
  createUser(srv, { username: 'hana-hq-admin', password: 'Hq-Admin-Pass-1234', role: 'admin', sites: ['HQ'] });
  const north = (await login(srv.base, 'nora-north-admin', 'North-Admin-Pass-1234')).accessToken;
  const hqAdmin = (await login(srv.base, 'hana-hq-admin', 'Hq-Admin-Pass-1234')).accessToken;
  const going = (id) => waitFor(async () => (await call('GET', `/api/commands/runs/${id}`, ops)).body.results.some((x) => x.status === 'running') || null, 5000, 50);

  // an admin of the HQ routers stops an operator's run on HQ routers
  const first = await run({ command: ':delay 1s', deviceIds: ids('lab-a', 'lab-b', 'lab-c'), checkReachable: false }, ops);
  await going(first);
  assert.equal((await call('POST', `/api/commands/runs/${first}/stop`, north)).status, 404, 'an admin of another site stopped the run');
  assert.equal((await call('POST', `/api/commands/runs/${first}/stop`, hqAdmin)).status, 200);
  const a = await finished(first, ops);
  assert.equal(a.run.status, 'stopped');
  assert.match(a.run.stopReason, /stopped by hana-hq-admin/);
  assert.ok(a.results.some((x) => x.status === 'held'), JSON.stringify(a.results.map((x) => x.status)));
  assert.equal((await call('GET', `/api/commands/runs/${first}`, hqAdmin)).status, 404, 'the output stays private');

  // the superadmin stops anybody's run
  const second = await run({ command: ':delay 1s', deviceIds: ids('lab-a', 'lab-b', 'lab-c'), checkReachable: false }, ops);
  await going(second);
  assert.equal((await call('POST', `/api/commands/runs/${second}/stop`, root)).status, 200);
  const b = await finished(second, ops);
  assert.equal(b.run.status, 'stopped');
  assert.match(b.run.stopReason, /stopped by admin/);
  assert.equal((await call('POST', `/api/commands/runs/${second}/stop`, root)).status, 409, 'not going any more');

  const stops = (await call('GET', '/api/activity', root)).body.filter((x) => x.action === 'command-run-stop');
  assert.ok(stops.some((x) => x.username === 'hana-hq-admin' && x.target === `run ${first}`), JSON.stringify(stops));
  assert.ok(stops.some((x) => x.username === 'admin' && x.target === `run ${second}`), JSON.stringify(stops));
});

test('the activity log names the run, never the command: it is seen by every admin (REVIEW R12)', { timeout: 30000 }, async () => {
  const secret = 'R12-Leaked-Pass-4410';
  const id = await run({ command: `/user set [find name=backup] password=${secret}\n:put done`, deviceIds: ids('lab-a'), checkReachable: false });
  await finished(id);
  const entry = (await call('GET', '/api/activity', root)).body.find((x) => x.action === 'command-run' && x.target === `run ${id}: 1 device(s)`);
  assert.ok(entry, 'no command-run entry');
  assert.ok(!entry.detail.includes(secret) && !entry.detail.includes('/user set'), `the command is in the activity log: ${entry.detail}`);
  assert.ok(!(await call('GET', '/api/activity', root)).text.includes(secret), 'the password is in the activity log');
  // the one who started the run still has the command in the history
  assert.match((await call('GET', `/api/commands/runs/${id}`, root)).body.run.command, /password=R12-Leaked-Pass-4410/);
});

test('each router is read anew before its turn: disabled or paused during the run, it gets nothing (REVIEW R11)', { timeout: 60000 }, async () => {
  const b = lab['lab-b'];
  const c = lab['lab-c'];
  const id = await run({ command: ':delay 1s\n:put [/system identity get name]', deviceIds: ids('lab-a', 'lab-b', 'lab-c'), stopAfter: 0, stopPercent: 100, checkReachable: false });
  await waitFor(async () => (await call('GET', `/api/commands/runs/${id}`, root)).body.results[0].status === 'running' || null, 5000, 50);
  // while lab-a runs: lab-b is renamed (what the run sends must be what is stored now), lab-c is switched off
  assert.equal((await call('PUT', `/api/devices/${b.id}`, root, { name: 'lab-b-renamed', host: b.host })).status, 200);
  assert.equal((await call('PUT', `/api/devices/${c.id}`, root, { name: 'lab-c', host: c.host, enabled: false })).status, 200);
  try {
    const { run: r, results } = await finished(id);
    assert.deepEqual(results.map((x) => x.status), ['ok', 'ok', 'failed'], JSON.stringify(results));
    assert.equal(results[1].output.trim(), 'lab-b-renamed', 'lab-b got the command with the data from the start of the run');
    assert.match(results[2].error, /not sent.*disabled/);
    assert.ok(!results[2].output, 'the command reached a router switched off during the run');
    assert.equal(r.failed, 1);
  } finally {
    assert.equal((await call('PUT', `/api/devices/${b.id}`, root, { name: 'lab-b', host: b.host })).status, 200);
    assert.equal((await call('PUT', `/api/devices/${c.id}`, root, { name: 'lab-c', host: c.host, enabled: true })).status, 200);
    await waitFor(async () => (await call('GET', `/api/devices/${c.id}`, root)).body.status === 'online' || null, 20000, 300);
  }
});

test('a run cut by a server stop is marked interrupted and never resumed', { timeout: 60000 }, async () => {
  const id = await run({ command: ':delay 2s', deviceIds: ids('lab-a', 'lab-b', 'lab-c'), checkReachable: false });
  await waitFor(async () => (await call('GET', `/api/commands/runs/${id}`, root)).body.results.some((x) => x.status === 'running') || null, 5000, 100);
  await srv.stop({ keepData: true });
  srv = await startServer(ENV, { dataDir: srv.dataDir });
  root = (await login(srv.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken; // the password set before the restart
  const { run: r, results } = (await call('GET', `/api/commands/runs/${id}`, root)).body;
  assert.equal(r.status, 'interrupted');
  assert.equal(results[0].status, 'failed');
  assert.match(results[0].error, /result is unknown/);
  assert.deepEqual(results.slice(1).map((x) => x.status), ['held', 'held']);
  await new Promise((res) => setTimeout(res, 2500));
  assert.equal((await call('GET', `/api/commands/runs/${id}`, root)).body.results[1].status, 'held', 'resumed after the restart');
});

test('queue 75: a typed command is read for dangers, whichever way its path is written; nothing is sent', async () => {
  const check = async (command, token = root) => call('POST', '/api/commands/check', token, { command });
  assert.deepEqual((await check('/ip/service/set telnet disabled=no port=99\n/system identity print')).body.warnings, ['line 1 changes how the router is reached (IP services)']);
  assert.deepEqual((await check('/system\nreboot')).body.warnings, ['line 2 reboots or shuts the router down']);
  assert.deepEqual((await check('/ip/address/print')).body, { warnings: [] });
  assert.equal((await check('x'.repeat(70000))).status, 400);
  createUser(srv, { username: 'vera-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  assert.equal((await check('/x', (await login(srv.base, 'vera-viewer', 'Viewer-Pass-1234')).accessToken)).status, 403);
  assert.equal((await call('GET', '/api/commands/runs', ops)).body.filter((r) => r.command.includes('telnet')).length, 0);
});

test('queue 75: of requests sent at once one starts: one run a user, one write a router', { timeout: 60000 }, async () => {
  const body = (name) => ({ command: ':delay 1s', deviceIds: ids(name), confirm: true, checkReachable: false });
  const both = await Promise.all(['lab-a', 'lab-b', 'lab-c'].map((n) => call('POST', '/api/commands/runs', root, body(n))));
  assert.deepEqual(both.map((r) => r.status).sort(), [201, 409, 409]);
  assert.ok(both.filter((r) => r.status === 409).every((r) => /still going/.test(r.body.error)));
  await finished(both.find((r) => r.status === 201).body.id);
  // two people, one router: a reboot and a run
  const [reboot, bulk] = await Promise.all([call('POST', `/api/devices/${lab['lab-b'].id}/reboot`, ops, { confirm: true }),
    call('POST', '/api/commands/runs', root, body('lab-b'))]);
  assert.ok([reboot.status, bulk.status].some((s) => s < 300), `${reboot.text} ${bulk.text}`);
  for (const r of [reboot, bulk]) if (r.status >= 300) { assert.equal(r.status, 409); assert.match(r.body.error, /in a(nother)? run right now/); }
  if (bulk.status === 201) await finished(bulk.body.id);
});
