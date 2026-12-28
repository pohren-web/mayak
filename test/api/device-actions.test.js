// Device actions that go to the router (SPEC M4.3, M4.12, ADR-0005), on the
// simulator: reboot, update check, IP services on and off. Each one needs a
// signed-in operator (not an API key), a device the user sees and that can
// take commands, confirmation where it changes the router, and leaves an
// activity-log entry; a run-as password is never stored, logged or returned;
// the service Mayak uses to reach the router cannot be disabled.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor, storedInClear, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

const RUN_AS_PASSWORD = 'Run-As-Secret-7731';

let srv;
let root;
let devices; // name -> device, after the first poll

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  devices = await waitFor(async () => {
    const list = (await http(srv.base, 'GET', '/api/devices', { token: root })).body;
    return list.every((d) => d.last_check || !d.enabled) ? Object.fromEntries(list.map((d) => [d.name, d])) : null;
  }, 20000, 300);
});
after(() => srv.stop());

const call = (method, url, token, body) => http(srv.base, method, url, { token, body });
const detail = async (id) => (await call('GET', `/api/devices/${id}`, root)).body;
const pick = (f) => Object.values(devices).find(f);
const usable = (d) => d.status === 'online' && d.method === 'ssh' && !d.read_only;

// the simulator's per-device hash (internal/poller/mock.go): a read-only
// account when it divides by 11, no answer when it divides by 17
function seedOf(id, host) {
  let h = 2166136261;
  for (const c of `${id}:${host}`) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; }
  return h;
}

test('who may: operators and up, signed in, never with an API key', async () => {
  const d = pick(usable);
  createUser(srv, { username: 'vic-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  const viewer = (await login(srv.base, 'vic-viewer', 'Viewer-Pass-1234')).accessToken;
  assert.equal((await call('POST', `/api/devices/${d.id}/reboot`, viewer, { confirm: true })).status, 403);
  assert.equal((await call('POST', `/api/devices/${d.id}/check-updates`, viewer, {})).status, 403);
  assert.equal((await call('PUT', `/api/devices/${d.id}/services/telnet`, viewer, { disabled: false, confirm: true })).status, 403);

  const key = (await call('POST', '/api/keys', root, { name: 'ops-key', role: 'operator' })).body.key;
  const asKey = (m, u, body) => http(srv.base, m, u, { headers: { 'X-API-Key': key }, body });
  assert.equal((await asKey('POST', `/api/devices/${d.id}/reboot`, { confirm: true })).status, 403, 'an API key rebooted a router');

  assert.equal((await call('POST', '/api/devices/999999/reboot', root, { confirm: true })).status, 404);
  assert.equal((await call('POST', `/api/devices/${d.id}/reboot`, root, { confirm: true, extra: 1 })).status, 400, 'strict input');
});

test('reboot: confirmation, activity log, the device comes back with a fresh uptime', { timeout: 30000 }, async () => {
  const d = pick((x) => usable(x) && x.name !== pick(usable).name) || pick(usable);
  assert.equal((await call('POST', `/api/devices/${d.id}/reboot`, root, {})).status, 400, 'no confirmation');
  const r = await call('POST', `/api/devices/${d.id}/reboot`, root, { confirm: true });
  assert.equal(r.status, 200, r.text);
  await waitFor(async () => /^\dm\d+s$/.test((await detail(d.id)).uptime || '') || null, 20000, 300);
  const log = (await call('GET', '/api/activity', root)).body;
  const entries = log.items || log;
  assert.ok(entries.some((e) => e.action === 'device-reboot' && e.target === d.name && e.detail === 'rebooting'), JSON.stringify(entries.slice(0, 3)));
});

test('a reboot is confirmed only by what the next poll sees: an uptime lower than before (REVIEW R14)', { timeout: 40000 }, async () => {
  const used = new Set([pick(usable).name, (pick((x) => usable(x) && x.name !== pick(usable).name) || {}).name]);
  const d = pick((x) => usable(x) && !used.has(x.name)) || pick(usable);
  const r = await call('POST', `/api/devices/${d.id}/reboot`, root, { confirm: true });
  assert.equal(r.status, 200, r.text);
  const entries = async () => { const log = (await call('GET', '/api/activity', root)).body; return (log.items || log).filter((e) => e.target === d.name); };
  const confirmed = await waitFor(async () => (await entries()).find((e) => e.action === 'device-reboot-confirmed') || null, 30000, 300);
  assert.match(confirmed.detail, /uptime/);
  assert.equal(confirmed.username, 'admin', 'the confirmation is logged for the one who rebooted');
});

test('a read-only stored account: the router refuses, a run-as account for this action only works', async () => {
  // created disabled (never polled at the placeholder address: the simulator's
  // serial number depends on the address), enabled at its final address
  const made = await call('POST', '/api/devices', root, { name: 'ro-router', host: '10.77.0.1', enabled: false, username: 'mayak-ro', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  await allowWrites(srv.base, root, made.body.id);
  let host = '10.77.0.1';
  for (let i = 1; seedOf(made.body.id, host) % 11 !== 0 || seedOf(made.body.id, host) % 17 === 0; i++) host = `10.77.${i >> 8}.${i & 255}`;
  assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name: 'ro-router', host, enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
  const d = await waitFor(async () => { const x = await detail(made.body.id); return x.status === 'online' && x.read_only ? x : null; }, 15000, 300);
  const refused = await call('POST', `/api/devices/${d.id}/reboot`, root, { confirm: true });
  assert.equal(refused.status, 422, refused.text);
  assert.match(refused.body.error, /not enough permissions/);
  const ok = await call('POST', `/api/devices/${d.id}/reboot`, root, { confirm: true, runAs: { username: 'ops', password: RUN_AS_PASSWORD } });
  assert.equal(ok.status, 200, ok.text);
  assert.equal((await call('POST', `/api/devices/${d.id}/reboot`, root, { confirm: true, runAs: { username: 'ops' } })).status, 400, 'run-as without a password');

  const log = (await call('GET', '/api/activity', root)).text;
  assert.match(log, /rebooting \(as ops\)/);
  assert.ok(!log.includes(RUN_AS_PASSWORD), 'run-as password in the activity log');
  assert.equal(await storedInClear(srv.dataDir, RUN_AS_PASSWORD), false, 'run-as password stored');
  assert.ok(!srv.output().includes(RUN_AS_PASSWORD), 'run-as password in the server log');
});

test('update check: the answer is shown and kept with the device', async () => {
  const d = pick(usable);
  const r = await call('POST', `/api/devices/${d.id}/check-updates`, root, {});
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.installed, d.routeros);
  assert.ok(r.body.latest && r.body.status, JSON.stringify(r.body));
  const after = await detail(d.id);
  assert.equal(after.update_latest, r.body.latest);
  assert.equal(after.update_status, r.body.status);
  assert.ok(after.update_checked_at);
});

test('IP services: switched with confirmation, read back from the router; the management service is protected', async () => {
  const d = pick(usable);
  const svc = async () => Object.fromEntries((await detail(d.id)).services.map((s) => [s.name, s]));
  assert.equal((await svc()).telnet.disabled, true);

  assert.equal((await call('PUT', `/api/devices/${d.id}/services/telnet`, root, { disabled: false })).status, 400, 'no confirmation');
  const on = await call('PUT', `/api/devices/${d.id}/services/telnet`, root, { disabled: false, confirm: true });
  assert.equal(on.status, 200, on.text);
  assert.equal(on.body.services.find((s) => s.name === 'telnet').disabled, false);
  assert.equal((await svc()).telnet.disabled, false, 'the device page shows the router answer at once');
  const off = await call('PUT', `/api/devices/${d.id}/services/telnet`, root, { disabled: true, confirm: true });
  assert.equal(off.status, 200, off.text);
  assert.equal((await svc()).telnet.disabled, true);

  const cut = await call('PUT', `/api/devices/${d.id}/services/ssh`, root, { disabled: true, confirm: true });
  assert.equal(cut.status, 409, 'disabling the management service');
  assert.match(cut.body.error, /cut the router off/);
  assert.equal((await call('PUT', `/api/devices/${d.id}/services/nosuch`, root, { disabled: true, confirm: true })).status, 404);
  assert.equal((await call('PUT', `/api/devices/${d.id}/services/Bad%20Name`, root, { disabled: true, confirm: true })).status, 400);

  const log = (await call('GET', '/api/activity', root)).text;
  assert.match(log, /service-enable/);
  assert.match(log, /service-disable/);
});

test('ssh stays on for every router: backups and the backup before an upgrade go over SSH, REST devices too (REVIEW R13)', async () => {
  const rest = pick((x) => x.status === 'online' && x.method === 'rest');
  assert.ok(rest, 'the demo fleet has a REST router online');
  const services = (await detail(rest.id)).services.map((s) => s.name);
  assert.ok(services.includes('ssh') && services.includes('www-ssl'), JSON.stringify(services));
  for (const name of ['ssh', 'www-ssl']) {
    const cut = await call('PUT', `/api/devices/${rest.id}/services/${name}`, root, { disabled: true, confirm: true });
    assert.equal(cut.status, 409, `disabling ${name} on a REST router: ${cut.text}`);
  }
  const ssh = await call('PUT', `/api/devices/${rest.id}/services/ssh`, root, { disabled: true, confirm: true });
  assert.match(ssh.body.error, /backup/);
  assert.equal((await detail(rest.id)).services.find((s) => s.name === 'ssh').disabled, false);
});

test('devices that cannot take commands', async () => {
  const snmp = devices['hq-cap-1'];
  assert.equal(snmp.method, 'snmp');
  assert.equal((await call('POST', `/api/devices/${snmp.id}/reboot`, root, { confirm: true })).status, 409);

  const off = pick((x) => x.status === 'offline');
  if (off) {
    const r = await call('POST', `/api/devices/${off.id}/check-updates`, root, {});
    assert.equal(r.status, 502, r.text);
  }

  const d = pick(usable);
  assert.equal((await call('PUT', `/api/devices/${d.id}`, root, { name: d.name, host: d.host, enabled: false })).status, 200);
  const r = await call('POST', `/api/devices/${d.id}/reboot`, root, { confirm: true });
  assert.equal(r.status, 409);
  assert.match(r.body.error, /disabled/);
  assert.equal((await call('PUT', `/api/devices/${d.id}`, root, { name: d.name, host: d.host, enabled: true })).status, 200);
});
