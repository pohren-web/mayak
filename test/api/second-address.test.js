// Second address of a device (SPEC M17.8) on the simulator: polled at the
// second when the first stops answering, back when the first answers again,
// the second checked while on the first and an alert when it does not answer.
// sim-down-<address> makes one address of a simulated router silent.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;
let id;
let host;
const host2 = '10.96.200.1';

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const made = await call('POST', '/api/devices', { name: 'sa-gw', host: '10.96.0.1', enabled: false, username: 'mon', password: 'Poll-Pass-96' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  host = hostFor(id, 96, writable);
});
after(async () => { await srv.stop(); });

function call(method, url, body) { return http(srv.base, method, url, { token: root, body }); }
const put = (body) => call('PUT', `/api/devices/${id}`, { name: 'sa-gw', host, password: 'Poll-Pass-96', ...body });
const device = async () => (await call('GET', `/api/devices/${id}`)).body;
const until = (pred, ms = 20000) => waitFor(async () => { const d = await device(); return pred(d) ? d : null; }, ms, 250);

test('input: an address of its own, not for SNMP', async () => {
  assert.equal((await put({ host2: host })).status, 400, 'the first address again');
  assert.equal((await put({ host2: 'not an address!' })).status, 400);
  assert.equal((await put({ host2, method: 'snmp', snmpCommunity: 'c0mm' })).status, 400, 'SNMP');
});

test('the first stops answering: polled at the second; back when it answers', { timeout: 60000 }, async () => {
  assert.equal((await put({ host2, enabled: true })).status, 200);
  let d = await until((x) => x.status === 'online' && x.host2_ok === true);
  assert.equal(d.host2_active, false, 'on the first while it answers');
  assert.equal(d.host2, host2);

  assert.equal((await put({ tags: [`sim-down-${host}`] })).status, 200);
  d = await until((x) => x.host2_active);
  assert.equal(d.status, 'online', 'polled at the second');
  assert.match(d.host2_since, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);

  assert.equal((await put({ tags: [] })).status, 200);
  d = await until((x) => !x.host2_active && x.status === 'online');
  assert.equal(d.host2_ok, true);
});

test('the second does not answer: an alert; it ends when it answers again', { timeout: 60000 }, async () => {
  assert.equal((await put({ tags: [`sim-down-${host2}`] })).status, 200);
  const d = await until((x) => x.host2_ok === false);
  assert.match(d.host2_error, /no response at 10\.96\.200\.1/);
  assert.equal(d.host2_active, false);
  const alerts = (await call('GET', '/api/alerts')).body;
  assert.ok(alerts.some((a) => a.deviceId === id && a.metric === 'second-address'), JSON.stringify(alerts));

  assert.equal((await put({ tags: [] })).status, 200);
  await until((x) => x.host2_ok === true);
  assert.ok(!(await call('GET', '/api/alerts')).body.some((a) => a.deviceId === id && a.metric === 'second-address'));
});

test('a new second address starts unchecked; removing it ends its state', { timeout: 30000 }, async () => {
  const r = await put({ host2: '10.96.201.1', enabled: false });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual([r.body.host2, r.body.host2_ok, r.body.host2_active], ['10.96.201.1', null, false]);
  const gone = await put({ host2: '' });
  assert.equal(gone.body.host2, null);
});
