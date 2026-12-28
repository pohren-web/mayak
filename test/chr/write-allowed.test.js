// Queue 138 (ADR-0005 "marked routers") against a real RouterOS 7 CHR: a router
// no admin has marked sees no login of an account that could change it; marked,
// it takes a command; the mark taken off in the middle of a change under an
// undo timer, nobody confirms it and the router goes back alone.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const runAs = { username: 'mayak-rw', password: PASSWORD };
let srv;
let token;
let id;
const call = (method, url, body) => http(srv.base, method, url, { token, body });
const mark = async (allowed) => assert.equal((await call('POST', '/api/devices/writes', { deviceIds: [id], allowed, confirm: true })).status, 200);
async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
const logins = async () => (await rest('GET', '/log')).filter((l) => /mayak-rw logged in/.test(l.message)).length;
const note = async () => (await rest('GET', '/system/note')).note;

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await rest('POST', '/system/note/set', { note: 'as before' });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  const dev = await call('POST', '/api/devices', { name: 'chr-mark', host: '127.0.0.1', method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222), username: 'mayak-ro', password: PASSWORD });
  assert.equal(dev.status, 201, dev.text);
  id = dev.body.id;
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online' || null, 90000, 500);
});
after(async () => { await srv?.stop(); await rest('POST', '/system/note/set', { note: '' }).catch(() => {}); });

test('not marked: polled, but nobody signs in to change it', { timeout: 60000 }, async () => {
  const seen = await logins();
  for (const [method, url, body] of [
    ['POST', `/api/devices/${id}/reboot`, { confirm: true, runAs }],
    ['POST', '/api/commands/runs', { command: '/system note set note=changed', deviceIds: [id], confirm: true, runAs }],
    ['POST', `/api/devices/${id}/dhcp-leases`, { address: '10.0.2.99', mac: '02:00:5E:10:00:01', server: 'x', confirm: true, runAs }],
  ]) {
    const r = await call(method, url, body);
    assert.equal(r.status, 409, `${url}: ${r.status} ${r.text}`);
    assert.match(r.body.error, /may not write to this router/);
  }
  assert.equal(await logins(), seen, 'the account for changes signed in');
  assert.equal(await note(), 'as before');
});

test('marked: it takes the command', { timeout: 90000 }, async () => {
  await mark(true);
  const run = await call('POST', '/api/commands/runs', { command: '/system note set note=marked', deviceIds: [id], confirm: true, runAs, checkReachable: false });
  assert.equal(run.status, 201, run.text);
  await waitFor(async () => (await note()) === 'marked' || null, 60000, 500);
  await waitFor(async () => (await call('GET', `/api/commands/runs/${run.body.id}`)).body.run.status !== 'running' || null, 30000, 500);
});

test('the mark taken off in the middle: not confirmed, the router goes back alone', { timeout: 300000 }, async (t) => {
  const run = await call('POST', '/api/commands/runs', { command: '/system note set note="in between"\n:delay 6s', undo: '/system note set note=marked', undoAfter: 60, deviceIds: [id], confirm: true, runAs });
  assert.equal(run.status, 201, run.text);
  await waitFor(async () => (await note()) === 'in between' || null, 60000, 200);
  await mark(false);
  const began = performance.now();
  await waitFor(async () => (await note()) === 'marked' || null, 120000, 500);
  t.diagnostic(`back after ${Math.round((performance.now() - began) / 1000)} s`);
  const end = await waitFor(async () => { const r = (await call('GET', `/api/commands/runs/${run.body.id}`)).body; return r.run.status !== 'running' ? r : null; }, 240000, 1000);
  t.diagnostic(end.results[0].error);
  assert.equal(end.results[0].status, 'failed');
  assert.match(end.results[0].error, /check this router/, 'it cannot know that the router went back');
});
