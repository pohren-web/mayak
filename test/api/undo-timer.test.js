// Queue 126 (ADR-0013) on the simulator: a command run under an undo timer.
// The router keeps the command only after a fresh login; one that is cut off,
// or refuses half way, takes it back and the run says so.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, storedInClear, allowWrites } from '../helpers/server.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;
const id = {};
const call = (method, url, body) => http(srv.base, method, url, { token: root, body });

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  for (const name of ['undo-a', 'undo-b', 'undo-cut']) {
    const made = await call('POST', '/api/devices', { name, host: '10.98.0.1', enabled: false, username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 98, writable);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200);
    id[name] = made.body.id;
  }
});
after(() => srv.stop());

const start = (body) => call('POST', '/api/commands/runs', { confirm: true, checkReachable: false, ...body });
async function finished(r) {
  assert.equal(r.status, 201, r.text);
  return waitFor(async () => {
    const x = (await call('GET', `/api/commands/runs/${r.body.id}`)).body;
    return x.run.status !== 'running' ? x : null;
  }, 200000, 200);
}
async function channel(name) {
  const r = await finished(await start({ command: ':put [/system package update get channel]', deviceIds: [id[name]] }));
  return r.results[0].output.trim();
}

test('what is refused before anything is sent', async () => {
  const bad = async (body, says) => {
    const r = await start({ command: ':put ok', deviceIds: [id['undo-a']], undo: ':put back', ...body });
    assert.equal(r.status, 400, r.text);
    assert.match(r.body.error, says);
  };
  await bad({ undoAfter: 59 }, /60 to 900/);
  await bad({ undoAfter: 901 }, /60 to 900/);
  await bad({ undoAfter: -5 }, /60 to 900/);
  await bad({ undo: '', undoAfter: 120 }, /needs undo/);
  await bad({ undo: 'x'.repeat(5000) }, /too long/);
  await bad({ command: '/system/reboot' }, /cannot run under an undo timer/);
  await bad({ command: '/system\nreset-configuration' }, /cannot run under an undo timer/);
  // check of queue 126: an undo that restarts the router would come again and again; one with a password ends in the router's log
  for (const undo of ['/system reboot', '/system identity set name=old\n/system/reboot', '/system backup load name=before', '/system/reset-configuration']) await bad({ undo }, /must not reboot, reset or restore/);
  for (const undo of ['/user set x password=old', '/snmp community set 0 authentication-password="x"', '/interface wifi security set s passphrase = abc', '/ppp secret set a password=b']) await bad({ undo }, /no passwords or keys/);
});

test('confirmed: the command stays; the undo is in the history, encrypted at rest', { timeout: 30000 }, async () => {
  const undo = '/system package update set channel=stable\n:put Undo-Text-7713';
  const { run, results } = await finished(await start({ command: '/system package update set channel=testing\n:put said', deviceIds: [id['undo-a'], id['undo-b']], undo }));
  assert.equal(run.status, 'done', JSON.stringify(results));
  assert.deepEqual([run.ok, run.undo, run.undoAfter], [2, undo, 120]);
  assert.deepEqual(results.map((x) => x.output.trim()), ['said', 'said']);
  assert.equal(await channel('undo-a'), 'testing');
  assert.equal(await storedInClear(srv.dataDir, 'Undo-Text-7713'), false, 'the undo is stored in clear');
  assert.ok(!(await call('GET', '/api/activity')).text.includes('Undo-Text-7713'), 'the undo is in the activity log');
});

test('refused half way: the router is as before, the next router waits', { timeout: 30000 }, async () => {
  const { run, results } = await finished(await start({ command: '/system package update set channel=development\n:error "no way"',
    deviceIds: [id['undo-a'], id['undo-b']], undo: '/system package update set channel=testing' }));
  assert.equal(run.status, 'stopped');
  assert.deepEqual(results.map((x) => x.status), ['failed', 'held']);
  assert.match(results[0].error, /taken back, the router is as before: no way/);
  assert.equal(await channel('undo-a'), 'testing');
});

test('an undo the router cannot read: nothing is changed', { timeout: 30000 }, async () => {
  const { results } = await finished(await start({ command: '/system package update set channel=development', deviceIds: [id['undo-a']], undo: 'sytem identity set name=x' }));
  assert.match(results[0].error, /nothing was sent, the router cannot read what takes them back: bad command name sytem/);
  assert.equal(await channel('undo-a'), 'testing');
});

test('cut off: the router takes it back by itself, answers again, the run stops there', { timeout: 200000 }, async () => {
  const { run, results } = await finished(await start({ command: '/system package update set channel=development\n/interface ethernet disable ether1',
    deviceIds: [id['undo-cut'], id['undo-b']], undo: '/system package update set channel=stable', undoAfter: 60, stopAfter: 0, stopPercent: 100 }));
  assert.equal(run.status, 'stopped');
  assert.match(run.stopReason, /undo-cut did not confirm the change and took it back/);
  assert.deepEqual(results.map((x) => x.status), ['failed', 'held']);
  assert.match(results[0].error, /taken back, the router is as before: the router did not answer after the change/);
  assert.equal(await channel('undo-cut'), 'stable');
});
