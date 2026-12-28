// Queue 126 (ADR-0013) against a real RouterOS 7 CHR: a command run under an
// undo timer, over SSH and over REST. The link is cut on purpose (the port the
// router is managed through is switched off): the router comes back alone.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const runAs = { username: 'mayak-rw', password: PASSWORD };
const ids = {};
let srv;
let token;
let name; // the identity before the tests

async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(20000) });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
const identity = async () => (await rest('GET', '/system/identity')).name;
const timers = async () => (await rest('GET', '/system/scheduler')).filter((x) => x.name.startsWith('mayak-undo-'));

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  name = await identity();
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  for (const [n, how] of [['undo-ssh', { method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222) }], ['undo-rest', { method: 'rest', apiPort: Number(process.env.CHR_HTTPS_PORT || 8443) }]]) {
    const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name: n, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(dev.status, 201, dev.text);
    ids[n] = dev.body.id;
    await allowWrites(srv.base, token, ids[n]);
  }
  await waitFor(async () => ((await http(srv.base, 'GET', '/api/devices', { token })).body.every((d) => d.status === 'online')) || null, 90000, 500);
});
after(async () => {
  await srv?.stop();
  await rest('POST', '/system/identity/set', { name });
});

async function run(dev, body) {
  const at = performance.now();
  const r = await http(srv.base, 'POST', '/api/commands/runs', { token, body: { deviceIds: [ids[dev]], confirm: true, runAs, checkReachable: false, ...body } });
  assert.equal(r.status, 201, r.text);
  const x = await waitFor(async () => {
    const v = (await http(srv.base, 'GET', `/api/commands/runs/${r.body.id}`, { token })).body;
    return v.run.status !== 'running' ? v : null;
  }, 240000, 500);
  return { ...x.results[0], took: Math.round((performance.now() - at) / 1000) };
}

const undo = `/system identity set name=undo-before\n/interface enable [find where name=ether1]`;

for (const dev of ['undo-ssh', 'undo-rest']) {
  test(`queue 126: ${dev}: confirmed, the change stays and no timer; refused half way, all is as before`, { timeout: 120000 }, async (t) => {
    await rest('POST', '/system/identity/set', { name: 'undo-before' });
    const ok = await run(dev, { command: '/system identity set name=undo-after\n:put said', undo });
    t.diagnostic(`confirmed in ${ok.took} s`);
    assert.equal(ok.status, 'ok', ok.error);
    assert.equal(ok.output.trim(), 'said');
    assert.equal(await identity(), 'undo-after');
    assert.deepEqual(await timers(), []);

    await rest('POST', '/system/identity/set', { name: 'undo-before' });
    const half = await run(dev, { command: '/system identity set name=undo-half\n/interface set nope mtu=1\n/system identity set name=undo-after', undo });
    t.diagnostic(`taken back in ${half.took} s: ${half.error}`);
    assert.equal(half.status, 'failed');
    assert.match(half.error, /taken back, the router is as before: no such item/);
    assert.equal(await identity(), 'undo-before');
    assert.deepEqual(await timers(), []);
  });
}

test('queue 126: an account that may not write, a command the router cannot read: nothing is changed', { timeout: 60000 }, async () => {
  await rest('POST', '/system/identity/set', { name: 'undo-before' });
  const ro = await run('undo-ssh', { command: '/system identity set name=undo-after', undo, runAs: { username: 'mayak-ro', password: PASSWORD } });
  assert.match(ro.error, /nothing was changed, the undo timer could not be set: not enough permissions/);
  const bad = await run('undo-ssh', { command: '/system identity set name=undo-after\nbla bla', undo });
  assert.match(bad.error, /nothing was sent, the router cannot read the commands: bad command name bla \(line 2/);
  assert.equal(await identity(), 'undo-before');
  assert.deepEqual(await timers(), []);
});

test('queue 126: the link is cut on purpose: the router comes back alone and Mayak says so', { timeout: 260000 }, async (t) => {
  const cut = await run('undo-ssh', { command: '/system identity set name=undo-cut\n/interface disable [find where name=ether1]', undo, undoAfter: 60 });
  t.diagnostic(`${cut.took} s: ${cut.error}`);
  assert.equal(cut.status, 'failed');
  assert.match(cut.error, /taken back, the router is as before: the router did not answer after the change/);
  assert.equal(await identity(), 'undo-before');
  assert.equal((await rest('GET', '/interface?name=ether1'))[0].disabled, 'false');
  assert.deepEqual(await timers(), []);
});
