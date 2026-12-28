// The routers Mayak may write to (queue 138, SPEC M16.6, ADR-0005): a router
// no admin has marked takes no write, on any way there is to ask for one, and
// nothing reaches it. Marking is a signed-in admin's, for their own sites, with
// a confirmation; it works at once in both directions.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, login, adminToken, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

const PW = 'Write-Mark-Pass-1';
let srv;
let root;
let dev; // added by the admin: not marked
let snmp;
let operator;
let north; // an admin of another site
let key;
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const mark = (deviceIds, allowed, more = { confirm: true }, token = root) => call('POST', '/api/devices/writes', { deviceIds, allowed, ...more }, token);
const get = async (id = dev) => (await call('GET', `/api/devices/${id}`)).body;
const ran = async () => (await call('GET', '/api/activity')).body.filter((x) => /^(device-|service-|channel-|command-run|dhcp-lease|wireguard|upgrade-run)/.test(x.action) && x.target === 'mark-me').length;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const site = (await call('POST', '/api/sites', { name: 'MARK' })).body.id;
  await call('POST', '/api/sites', { name: 'OTHER' });
  dev = (await call('POST', '/api/devices', { name: 'mark-me', host: '10.77.0.1', username: 'mayak', password: 'x', writeUsername: 'writer', writePassword: 'y', siteId: site })).body.id;
  snmp = (await call('POST', '/api/devices', { name: 'mark-snmp', host: '10.77.0.2', method: 'snmp', snmpCommunity: 'c', siteId: site })).body.id;
  const user = async (username, role, sites) => {
    createUser(srv, { username, password: PW, role, sites });
    return (await login(srv.base, username, PW)).accessToken;
  };
  operator = await user('mark-op', 'operator', ['MARK']);
  north = await user('mark-north', 'admin', ['OTHER']);
  const k = await call('POST', '/api/keys', { name: 'mark-key', role: 'admin' });
  assert.equal(k.status, 201, k.text);
  key = k.body.key;
  await waitFor(async () => (await get()).status === 'online', 20000, 200);
});
after(() => srv.stop());

const ways = () => [
  ['reboot', 'POST', `/api/devices/${dev}/reboot`, { confirm: true }],
  ['reboot as another account', 'POST', `/api/devices/${dev}/reboot`, { confirm: true, runAs: { username: 'admin', password: 'Some-Run-As-1' } }],
  ['update check', 'POST', `/api/devices/${dev}/check-updates`, {}],
  ['IP service', 'PUT', `/api/devices/${dev}/services/telnet`, { disabled: true, confirm: true }],
  ['channel', 'PUT', `/api/devices/${dev}/channel`, { channel: 'long-term', confirm: true }],
  ['lease', 'POST', `/api/devices/${dev}/dhcp-leases`, { address: '192.168.88.77', mac: '02:00:5E:10:00:01', server: 'defconf', confirm: true }],
  ['command', 'POST', '/api/commands/runs', { command: '/system identity print', deviceIds: [dev], confirm: true }],
  ['command under a timer', 'POST', '/api/commands/runs', { command: '/ip dns set servers=1.1.1.1', undo: '/ip dns set servers=""', deviceIds: [dev], confirm: true }],
  ['blocking', 'POST', '/api/ids/routers', { deviceIds: [dev], block: true, confirm: true }],
];

test('a new router is not marked, and every write to it is refused before anything is sent', async () => {
  assert.equal((await get()).write_allowed, false);
  const before = await ran();
  for (const [what, method, url, body] of ways()) {
    const r = await call(method, url, body);
    assert.equal(r.status, 409, `${what}: ${r.status} ${r.text}`);
    assert.match(r.body.error, /Mayak may not write to this router/, what);
  }
  assert.equal(await ran(), before, 'something was logged as sent');
  const { devices } = (await call('GET', '/api/commands/targets?filter=mark-me')).body;
  const t = devices.find((d) => d.id === dev);
  assert.equal(t.eligible, false);
  assert.match(t.reason, /may not write/);
  const up = (await call('GET', '/api/upgrades')).body;
  assert.match(JSON.stringify(up), /Mayak may not write to this router/, 'the upgrades page does not say why');
});

test('who marks: a signed-in admin of its site, with a confirmation', async () => {
  assert.equal((await mark([dev], true, {})).status, 400, 'no confirmation');
  assert.equal((await mark([], true)).status, 400);
  assert.equal((await mark([dev], undefined)).status, 400);
  assert.equal((await mark([dev], true, { confirm: true }, operator)).status, 403, 'an operator');
  assert.equal((await mark([dev], true, { confirm: true }, north)).status, 404, 'an admin of another site');
  assert.equal((await http(srv.base, 'POST', '/api/devices/writes', { headers: { 'X-API-Key': key }, body: { deviceIds: [dev], allowed: true, confirm: true } })).status, 403, 'an API key');
  assert.equal((await mark([dev, snmp], true)).status, 409, 'SNMP only');
  assert.equal((await mark([dev, 99999], true)).status, 404);
  assert.equal((await get()).write_allowed, false, 'a refused request marked it all the same');
});

test('marked: it takes a command; the mark off: at once no more', { timeout: 60000 }, async () => {
  assert.equal((await mark([dev], true)).status, 200);
  assert.equal((await get()).write_allowed, true);
  const d = await get();
  const [to, back] = (d.update_channel || d.channel) === 'long-term' ? ['stable', 'long-term'] : ['long-term', 'stable'];
  const done = await call('PUT', `/api/devices/${dev}/channel`, { channel: to, confirm: true }, operator);
  assert.equal(done.status, 200, done.text);
  assert.equal((await mark([dev], false, {})).status, 200, 'taking it off needs no confirmation');
  const no = await call('PUT', `/api/devices/${dev}/channel`, { channel: back, confirm: true });
  assert.equal(no.status, 409);
  assert.match(no.body.error, /may not write/);
  const log = (await call('GET', '/api/activity')).body.map((x) => x.action);
  assert.ok(log.includes('write-allowed') && log.includes('write-forbidden'), log.join());
});

test('an API key that moves the device takes the mark off', async () => {
  await call('PUT', `/api/devices/${dev}`, { name: 'mark-me', host: '10.77.0.1', writeUsername: '' }); // a key may not touch the account for changes
  assert.equal((await mark([dev], true)).status, 200);
  const r = await http(srv.base, 'PUT', `/api/devices/${dev}`, { headers: { 'X-API-Key': key },
    body: { name: 'mark-me', host: '10.77.0.9', password: 'x' } });
  assert.equal(r.status, 200, r.text);
  assert.equal((await get()).write_allowed, false);
});

test('a read-only installation can mark beforehand and still writes nowhere', { timeout: 60000 }, async () => {
  const ro = await startServer({ READ_ONLY: 'true', MONITOR_INTERVAL_MS: '1000' });
  try {
    const token = await adminToken(ro.base);
    const id = (await http(ro.base, 'POST', '/api/devices', { token, body: { name: 'r', host: '10.77.1.1', username: 'm', password: 'x' } })).body.id;
    assert.equal((await http(ro.base, 'POST', '/api/devices/writes', { token, body: { deviceIds: [id], allowed: true, confirm: true } })).status, 200);
    const r = await http(ro.base, 'POST', `/api/devices/${id}/reboot`, { token, body: { confirm: true } });
    assert.equal(r.status, 403);
    assert.match(r.body.error, /read-only installation/);
  } finally { await ro.stop(); }
});
