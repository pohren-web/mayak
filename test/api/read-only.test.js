// Read-only installation (SPEC M16.6): started with READ_ONLY=true the
// server has no way to write to a router. Every action that would change one
// is refused with the reason — for the superadmin too — nothing reaches the
// device, and nothing in the settings switches it back; reads go on. A typo
// in the variable stops the start instead of leaving the installation writing.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, launchServer, http, adminToken, waitFor } from '../helpers/server.js';

let srv;
let root;
let dev; // an online SSH device with a writable account: it would take every action

before(async () => {
  srv = await startServer({ READ_ONLY: 'true', MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  dev = await waitFor(async () => {
    const list = (await http(srv.base, 'GET', '/api/devices', { token: root })).body;
    return list.every((d) => d.last_check || !d.enabled) ? list.find((d) => d.status === 'online' && d.method === 'ssh' && !d.read_only) : null;
  }, 20000, 300);
});
after(() => srv.stop());

const call = (method, url, body) => http(srv.base, method, url, { token: root, body });
const refused = (r, what) => {
  assert.equal(r.status, 403, `${what}: ${r.status} ${r.text}`);
  assert.match(r.body.error, /read-only installation/, what);
};

test('the server says it is read-only: health, settings', async () => {
  assert.equal((await http(srv.base, 'GET', '/api/health')).body.readOnly, true);
  const fixed = (await call('GET', '/api/settings')).body.fixed.find((f) => f.env === 'READ_ONLY');
  assert.match(fixed.value, /never/);
});

test('every change to a router is refused, and the router is not touched', { timeout: 30000 }, async () => {
  const before = (await call('GET', `/api/devices/${dev.id}`)).body;
  refused(await call('POST', `/api/devices/${dev.id}/reboot`, { confirm: true }), 'reboot');
  refused(await call('POST', `/api/devices/${dev.id}/check-updates`, {}), 'update check');
  refused(await call('PUT', `/api/devices/${dev.id}/services/telnet`, { disabled: true, confirm: true }), 'IP service');
  refused(await call('PUT', `/api/devices/${dev.id}/channel`, { channel: 'long-term', confirm: true }), 'channel');
  refused(await call('POST', '/api/commands/runs', { command: '/system identity print', deviceIds: [dev.id], confirm: true }), 'bulk command');
  refused(await call('POST', '/api/upgrades/runs', { deviceIds: [dev.id], confirm: true }), 'upgrade');
  refused(await call('POST', '/api/ids/routers', { deviceIds: [dev.id], block: true, confirm: true }), 'blocking on a router');
  refused(await call('PUT', '/api/settings', { values: { 'ids.mode': 'auto' }, confirm: true }), 'auto blocking');

  // a run-as account does not get around it
  refused(await call('POST', `/api/devices/${dev.id}/reboot`, { confirm: true, runAs: { username: 'admin', password: 'Some-Run-As-1' } }), 'reboot with run-as');

  // the router was not rebooted and its telnet service still runs; polling goes on
  const after = await waitFor(async () => {
    const d = (await call('GET', `/api/devices/${dev.id}`)).body;
    return d.last_check !== before.last_check ? d : null;
  }, 10000, 300);
  assert.equal(after.status, 'online');
  assert.equal(after.services.find((s) => s.name === 'telnet')?.disabled, before.services.find((s) => s.name === 'telnet')?.disabled);
  const log = (await call('GET', '/api/activity')).text;
  assert.ok(!/rebooting/.test(log), 'a reboot reached the activity log');
});

test('reads and the things that do not touch routers still work', async () => {
  assert.equal((await call('GET', '/api/devices')).status, 200);
  assert.equal((await call('GET', '/api/dashboard')).status, 200);
  assert.equal((await call('GET', '/api/ids')).status, 200);
  // audit mode of the login watch only counts: allowed
  assert.equal((await call('PUT', '/api/settings', { values: { 'ids.mode': 'audit' } })).status, 200);
});

test('READ_ONLY with a typo stops the start', { timeout: 30000 }, async () => {
  const bad = await launchServer({ READ_ONLY: 'ture' });
  if (bad.started) await bad.stop();
  assert.equal(bad.started, false, 'the server started with READ_ONLY=ture');
  assert.match(bad.output(), /READ_ONLY/);
});

// a Windows service gets its settings as arguments, not as environment
test('serve --read-only is the same switch', { timeout: 30000 }, async () => {
  const s2 = await launchServer({}, { args: ['serve', '--read-only'] });
  assert.equal(s2.started, true, s2.started ? '' : s2.output());
  try {
    assert.equal((await http(s2.base, 'GET', '/api/health')).body.readOnly, true);
  } finally { await s2.stop(); }
});

// A13 (attack review 2026-11-12): the service's command line says --read-only,
// its environment (the same registry key) says READ_ONLY=false - the
// environment won, silently, and the service wrote to routers.
test('serve --read-only against READ_ONLY=false in the environment: no start, and the reason is told', { timeout: 30000 }, async () => {
  const bad = await launchServer({ READ_ONLY: 'false' }, { args: ['serve', '--read-only'] });
  let readOnly;
  if (bad.started) {
    readOnly = (await http(bad.base, 'GET', '/api/health')).body.readOnly;
    await bad.stop();
  }
  assert.equal(bad.started, false, `started; /api/health readOnly: ${readOnly}`);
  assert.match(bad.output(), /--read-only/);
  assert.match(bad.output(), /READ_ONLY=false/);

  // the two agreeing, either way round, is read-only
  for (const [env, args] of [[{ READ_ONLY: 'true' }, ['serve', '--read-only']], [{ READ_ONLY: 'true' }, ['serve']]]) {
    const ok = await launchServer(env, { args });
    assert.equal(ok.started, true, ok.started ? '' : ok.output());
    try {
      assert.equal((await http(ok.base, 'GET', '/api/health')).body.readOnly, true);
    } finally { await ok.stop(); }
  }
});
