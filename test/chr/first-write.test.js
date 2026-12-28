// docs/FIRST-WRITE.md against a real RouterOS 7 CHR: the commands of steps 5-7 as
// they stand in the guide, sent with the account typed in for this run, over SSH
// and over REST; and what the guide says to look at on the router itself.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const ids = {};
let srv;
let token;

// the blocks of commands of one step of the guide, in order
const guide = fs.readFileSync(new URL('../../docs/FIRST-WRITE.md', import.meta.url), 'utf8').replace(/\r/g, '');
const blocks = (step) => {
  const part = guide.split(/^## /m).find((x) => x.startsWith(`Шаг ${step}.`));
  assert.ok(part, `no step ${step} in the guide`);
  return [...part.matchAll(/^ *```\n([\s\S]*?)^ *```$/gm)].map((m) => m[1].split('\n').map((l) => l.trim()).filter(Boolean).join('\n'));
};
const [trialA, undo, look] = blocks(5);
const [trialB] = blocks(6);
const [clean] = blocks(7);

async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(20000) });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
// a command as in the terminal: what it prints
const terminal = async (script) => (await rest('POST', '/execute', { script, 'as-string': '' })).ret || '';
const entries = async () => (await rest('GET', '/ip/firewall/address-list')).filter((x) => x.list === 'mayak-proba');
const timers = async () => (await rest('GET', '/system/scheduler')).filter((x) => x.name.startsWith('mayak-undo-'));

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  for (const [n, how] of [['first-ssh', { method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222) }], ['first-rest', { method: 'rest', apiPort: Number(process.env.CHR_HTTPS_PORT || 8443) }]]) {
    const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name: n, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(dev.status, 201, dev.text);
    ids[n] = dev.body.id;
    await allowWrites(srv.base, token, ids[n]);
  }
  await waitFor(async () => ((await http(srv.base, 'GET', '/api/devices', { token })).body.every((d) => d.status === 'online')) || null, 90000, 500);
});
after(async () => {
  await srv?.stop();
  await terminal('/ip firewall address-list remove [find where list=mayak-proba]');
});

async function run(dev, body) {
  const r = await http(srv.base, 'POST', '/api/commands/runs', { token, body: { deviceIds: [ids[dev]], confirm: true, runAs: { username: 'mayak-rw', password: PASSWORD }, ...body } });
  assert.equal(r.status, 201, r.text);
  const x = await waitFor(async () => {
    const v = (await http(srv.base, 'GET', `/api/commands/runs/${r.body.id}`, { token })).body;
    return v.run.status !== 'running' ? v : null;
  }, 240000, 500);
  return x.results[0];
}

for (const dev of ['first-ssh', 'first-rest']) {
  test(`FIRST-WRITE over ${dev}: taken back, then made, then cleaned up`, { timeout: 240000 }, async (t) => {
    assert.match(trialA, /address-list add list=mayak-proba[\s\S]*:error/);
    const [list, scheduler, log] = look.split('\n');
    // RouterOS logs the whole text of a new entry, these words in it: only the
    // line of its own counts, and the look at the log must show nothing else
    const told = async () => (await terminal(log)).split(/\r?\n/).filter((l) => l.trim());
    const before = (await told()).length;
    const a = await run(dev, { command: trialA, undo, undoAfter: 300 });
    t.diagnostic(`trial A: ${a.error}`);
    assert.equal(a.status, 'failed');
    assert.match(a.error, /^the change was taken back, the router is as before: proverka otmeny/);
    assert.deepEqual(await entries(), []);
    assert.deepEqual(await timers(), []);

    // what the guide has the admin look at, typed as it stands there
    const lines = await told();
    const said = [await terminal(list), await terminal(scheduler), lines];
    t.diagnostic(`on the router: ${JSON.stringify(said)}`);
    assert.doesNotMatch(said[0], /mayak-proba/);
    assert.doesNotMatch(said[1], /mayak-undo/);
    assert.equal(lines.length, before + 1);
    for (const l of lines) assert.match(l, /script,warning mayak-undo-\w+: a change was not confirmed and was taken back$/);

    const b = await run(dev, { command: trialB, undo, undoAfter: 300 });
    assert.equal(b.status, 'ok', b.error);
    assert.deepEqual((await entries()).map((x) => x.address), ['192.0.2.1']);
    assert.deepEqual(await timers(), []);
    assert.match(await terminal(list), /mayak-proba/, 'the look at the list shows what is there');

    const c = await run(dev, { command: clean });
    assert.equal(c.status, 'ok', c.error);
    assert.deepEqual(await entries(), []);
  });
}
