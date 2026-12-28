// Settings page (SPEC M14, REVIEW MNT-4): environment > database > default,
// changes validated all together, stored, applied at once without a restart,
// logged; values from the environment are read-only here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, tempDataDir, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

const setting = (body, key) => body.settings.find((s) => s.key === key);

test('who may change settings; env beats database beats default; persisted; logged', { timeout: 60000 }, async () => {
  const dataDir = tempDataDir();
  let srv = await startServer({ MONITOR_CONCURRENCY: '7' }, { dataDir }); // LOG_LEVEL comes from the test environment too
  try {
    const root = await adminToken(srv.base);
    createUser(srv, { username: 'op', password: 'Operator-Pass-1', role: 'operator' });
    createUser(srv, { username: 'scoped-admin', password: 'Scoped-Admin-1', role: 'admin', sites: ['HQ'] });
    for (const u of [['op', 'Operator-Pass-1'], ['scoped-admin', 'Scoped-Admin-1']]) {
      const t = (await login(srv.base, ...u)).accessToken;
      assert.equal((await http(srv.base, 'GET', '/api/settings', { token: t })).status, 403, `${u[0]} read settings`);
    }

    let view = (await http(srv.base, 'GET', '/api/settings', { token: root })).body;
    const disk = Object.fromEntries(view.storage.map((x) => [x.label, x])); // audit D21
    assert.ok(disk.Database.bytes > 100000 && disk.Database.files >= 1, JSON.stringify(view.storage));
    assert.equal(disk['Copies of the database made before an upgrade'].files, 0);
    assert.deepEqual(setting(view, 'monitor.concurrency'), { ...setting(view, 'monitor.concurrency'), value: '7', source: 'env' });
    assert.equal(setting(view, 'monitor.interval_ms').source, 'default');
    assert.ok(view.fixed.some((f) => f.env === 'DATA_DIR'), 'start-up values listed');

    // from the environment: not changeable here
    assert.equal((await http(srv.base, 'PUT', '/api/settings', { token: root, body: { values: { 'monitor.concurrency': 3 } } })).status, 409);
    // all or nothing: one bad value, nothing stored
    for (const values of [{ 'monitor.interval_ms': 10 }, { 'no.such.key': 1 }, { 'log.level': 'loud' }, { 'monitor.interval_ms': 30000, 'devices.default_ssh_port': 70000 }]) {
      assert.equal((await http(srv.base, 'PUT', '/api/settings', { token: root, body: { values } })).status, 400, JSON.stringify(values));
    }
    assert.equal(setting((await http(srv.base, 'GET', '/api/settings', { token: root })).body, 'monitor.interval_ms').value, '60000');

    const put = await http(srv.base, 'PUT', '/api/settings', { token: root, body: { values: { 'monitor.interval_ms': 30000, 'sessions.days': '2' } } });
    assert.equal(put.status, 200, put.text);
    assert.equal(setting(put.body, 'monitor.interval_ms').value, '30000');
    assert.equal(setting(put.body, 'monitor.interval_ms').source, 'db');
    const log = (await http(srv.base, 'GET', '/api/activity', { token: root })).body.find((a) => a.action === 'settings-change');
    assert.match(log.detail, /monitor\.interval_ms: 60000 -> 30000/);

    // kept across a restart
    await srv.stop({ keepData: true });
    srv = await startServer({}, { dataDir });
    const t2 = (await login(srv.base, 'admin', 'Test-Admin-Pass-1')).accessToken; // password set before the restart
    view = (await http(srv.base, 'GET', '/api/settings', { token: t2 })).body;
    assert.equal(setting(view, 'monitor.interval_ms').value, '30000');
    assert.equal(setting(view, 'monitor.concurrency').source, 'default', 'without the variable the default applies');

    // back to the default
    const reset = await http(srv.base, 'DELETE', '/api/settings/monitor.interval_ms', { token: t2 });
    assert.equal(reset.status, 200);
    assert.deepEqual([setting(reset.body, 'monitor.interval_ms').value, setting(reset.body, 'monitor.interval_ms').source], ['60000', 'default']);
  } finally {
    await srv.stop();
  }
});

test('changes apply at once: poll interval, default ports, session lifetime', { timeout: 60000 }, async () => {
  const srv = await startServer({ SEED_DEMO: 'false' }); // interval: the default, one minute
  try {
    const root = await adminToken(srv.base);
    const set = (values) => http(srv.base, 'PUT', '/api/settings', { token: root, body: { values } });

    // a new device is polled at once, then only after a minute...
    const d = (await http(srv.base, 'POST', '/api/devices', { token: root, body: { name: 'r1', host: '10.66.0.1' } })).body;
    const first = await waitFor(async () => (await http(srv.base, 'GET', `/api/devices/${d.id}`, { token: root })).body.last_check, 10000, 200);
    // ...unless the interval is shortened: the next poll comes without waiting out the old one
    assert.equal((await set({ 'monitor.interval_ms': 1000 })).status, 200);
    await waitFor(async () => (await http(srv.base, 'GET', `/api/devices/${d.id}`, { token: root })).body.last_check !== first, 10000, 250);

    assert.equal((await set({ 'devices.default_ssh_port': 2222, 'devices.default_api_port': 8443 })).status, 200);
    const d2 = (await http(srv.base, 'POST', '/api/devices', { token: root, body: { name: 'r2', host: '10.66.0.2' } })).body;
    assert.deepEqual([d2.ssh_port, d2.api_port], [2222, 8443]);

    assert.equal((await set({ 'sessions.access_minutes': 5 })).status, 200);
    const s = await login(srv.base, 'admin', 'Test-Admin-Pass-1');
    assert.ok(s.expiresIn > 280 && s.expiresIn <= 300, `access token lives ${s.expiresIn} s, want 5 minutes`);
  } finally {
    await srv.stop();
  }
});
