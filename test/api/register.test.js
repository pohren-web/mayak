// Fleet register (SPEC M16.13): a CSV of the devices the user sees. Without a
// CVE feed the CVE column says so instead of "none"; nothing secret is in it;
// cells from the network cannot start a formula. (The CVE ids: cves.test.js.)
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

let srv;
let root;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  await waitFor(async () => {
    const list = (await http(srv.base, 'GET', '/api/devices', { token: root })).body;
    return list.every((d) => d.last_check || !d.enabled) || null;
  }, 20000, 300);
});
after(() => srv.stop());

test('one line per device, the columns, no CVE claim without a feed, no secrets', async () => {
  const made = await http(srv.base, 'POST', '/api/devices', { token: root, body: { name: '=cmd|calc', host: '10.93.0.9', enabled: false, username: 'admin', password: 'Register-Secret-9917' } });
  assert.equal(made.status, 201, made.text);
  const r = await http(srv.base, 'GET', '/api/devices/register.csv', { token: root });
  assert.equal(r.status, 200, r.text);
  assert.match(r.headers.get('content-type'), /^text\/csv/);
  assert.match(r.headers.get('content-disposition'), /mayak-fleet-\d{4}-\d\d-\d\d\.csv/);
  const lines = r.text.trim().split(/\r?\n/);
  const list = (await http(srv.base, 'GET', '/api/devices', { token: root })).body;
  assert.equal(lines.length - 1, list.length);
  assert.equal(lines[0], 'serial,software_id,name,site,host,method,role,model,architecture,routeros,channel,update_channel,firmware,firmware_upgrade,status,read_only,device_mode,flagged,cve_status,cert_earliest_expiry_utc,last_seen_utc,tags');
  const online = list.find((d) => d.status === 'online' && d.serial);
  const row = lines.find((l) => l.includes(`,${online.name},`));
  assert.ok(row.startsWith(`${online.serial},`), row);
  assert.ok(row.includes(online.routeros) && row.includes('unknown (no CVE feed yet)'), row);
  assert.ok(lines.some((l) => l.includes(",'=cmd|calc,")), 'a name starting a formula is not defused');
  assert.ok(!r.text.includes('Register-Secret-9917'));
  assert.equal((await http(srv.base, 'GET', '/api/devices/register.csv')).status, 401);
  assert.equal((await http(srv.base, 'GET', '/api/devices/register.csv?x=1', { token: root })).status, 400, 'strict input');
});
