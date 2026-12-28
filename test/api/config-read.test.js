// Configuration read on demand (SPEC M17.1, M17.7) on the simulator: each
// area of the device page's tabs, operators and up, secrets never in the
// answer, interface lists with their members and the firewall rules that
// name them, an answer kept for 30 s unless asked fresh, what is refused.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;
let id;
let oper;
let viewer;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: 'cfg-gw', host: '10.94.0.1', enabled: false, siteId: hq, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  assert.equal((await call('PUT', `/api/devices/${id}`, root, { name: 'cfg-gw', host: hostFor(id, 94, writable), enabled: true, password: 'Stored-Pass-1' })).status, 200);
  await createUser(srv, { username: 'oleg', password: 'Oleg-Pass-12345', role: 'operator' });
  await createUser(srv, { username: 'vasya', password: 'Vasya-Pass-1234', role: 'viewer' });
  oper = (await login(srv.base, 'oleg', 'Oleg-Pass-12345')).accessToken;
  viewer = (await login(srv.base, 'vasya', 'Vasya-Pass-1234')).accessToken;
});
after(async () => { await srv.stop(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const read = (area, token = oper, qs = '') => call('GET', `/api/devices/${id}/config/${area}${qs}`, token);

test('M17.1: every area answers with its tables; secrets never reach the answer', { timeout: 30000 }, async () => {
  const areas = (await call('GET', '/api/config-areas', viewer)).body;
  assert.deepEqual(areas, ['dhcp', 'ipsec', 'wireguard', 'firewall', 'address-lists', 'routes', 'bridge', 'interface-lists']);
  const want = { dhcp: ['Leases', 'Servers', 'Pools'], ipsec: ['Peers', 'Active peers', 'Policies'], wireguard: ['Peers'],
    firewall: ['Filter', 'NAT', 'Mangle', 'Raw'], 'address-lists': ['Address lists'], routes: ['Routes', 'Routing tables', 'Static DNS'],
    bridge: ['Hosts', 'Ports'], 'interface-lists': ['Lists', 'Members', 'By interface'] };
  for (const area of areas) {
    const r = await read(area);
    assert.equal(r.status, 200, `${area}: ${r.text}`);
    assert.equal(r.body.area, area);
    assert.match(r.body.readAt, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);
    assert.deepEqual(r.body.tables.map((t) => t.name), want[area], area);
    assert.ok(!/preshared|private-key|never-shown/.test(r.text), `${area}: a secret in the answer`);
  }
  const fw = (await read('firewall')).body.tables.find((t) => t.name === 'Filter');
  assert.ok(fw.rows.some((x) => x.packets === '0') && fw.rows.some((x) => Number(x.bytes) > 0), 'counters');
  const wg = (await read('wireguard')).body.tables[0].rows[0];
  assert.ok(wg['public-key'] && wg['last-handshake'], JSON.stringify(wg));
  const lease = (await read('dhcp')).body.tables[0].rows.find((x) => x['host-name'] === 'printer');
  assert.equal(lease.comment, 'office printer; floor 2', 'a comment with ";" stays whole');
  const pool = (await read('dhcp')).body.tables.find((t) => t.name === 'Pools').rows[0];
  assert.deepEqual([pool.size, pool.used], ['100', '6 (6%)'], 'how full the pool is');
  const host = (await read('bridge')).body.tables[0].rows[0];
  assert.equal(host['dhcp-name'], 'printer', 'a bridge host named by its DHCP lease');
});

test('M17.7: interface lists with their members, the firewall rules that name them, and the lists of each interface', async () => {
  const lists = (await read('interface-lists')).body.tables[0].rows;
  const by = Object.fromEntries(lists.map((l) => [l.name, [l.members, l['firewall-rules']]]));
  assert.deepEqual(by, { WAN: ['ether1', '2'], LAN: ['bridge-local', '1'] });
  // and each interface with its lists, for the ports of the Interfaces block
  const per = (await read('interface-lists')).body.tables.find((t) => t.name === 'By interface').rows;
  assert.deepEqual(per, [{ interface: 'bridge-local', lists: 'LAN' }, { interface: 'ether1', lists: 'WAN' }]);
});

test('M17.1: an answer is kept for 30 s unless asked fresh; who may; what is refused', { timeout: 30000 }, async () => {
  const first = (await read('routes')).body.readAt;
  await new Promise((r) => setTimeout(r, 1100));
  assert.equal((await read('routes')).body.readAt, first, 'not kept');
  assert.notEqual((await read('routes', oper, '?fresh=1')).body.readAt, first, 'not read again when asked fresh');
  assert.equal((await read('firewall', viewer)).status, 403);
  assert.equal((await read('nonsense')).status, 404);
  assert.equal((await read('firewall', oper, '?x=1')).status, 400);
  assert.equal((await call('GET', '/api/devices/999999/config/firewall', oper)).status, 404);
  assert.equal((await call('POST', `/api/devices/${id}/pause`, root, { seconds: 3600 })).status, 200);
  assert.equal((await read('firewall', root, '?fresh=1')).status, 409, 'a paused device is not contacted');
  assert.equal((await call('POST', `/api/devices/${id}/resume`, root)).status, 200);
});

test('M17.1: a tab is offered only when the device has the area; FastTrack is pointed out', { timeout: 30000 }, async () => {
  const d = (await call('GET', `/api/devices/${id}`, oper)).body;
  const edit = (tags) => call('PUT', `/api/devices/${id}`, root, { name: d.name, host: d.host, tags });
  const areas = async (want) => waitFor(async () => {
    const got = (await call('GET', `/api/devices/${id}`, viewer)).body;
    return got.interfaces.length && got.configAreas.includes('wireguard') === want ? got.configAreas : null;
  }, 15000);
  assert.equal((await edit(['sim-no-wireguard'])).status, 200);
  assert.deepEqual(await areas(false), ['dhcp', 'ipsec', 'firewall', 'address-lists', 'routes', 'bridge', 'interface-lists'], 'no WireGuard interface');
  assert.equal((await edit(['sim-wireguard'])).status, 200);
  assert.deepEqual(await areas(true), ['dhcp', 'ipsec', 'wireguard', 'firewall', 'address-lists', 'routes', 'bridge', 'interface-lists']);
  assert.equal((await edit([])).status, 200);

  const fw = (await read('firewall', oper, '?fresh=1')).body.tables;
  assert.match(fw.find((t) => t.name === 'Filter').warning, /^FastTrack is on \(rule #3\): .*IPsec policies/);
  assert.equal(fw.find((t) => t.name === 'NAT').warning, undefined);
});

// SPEC M16.8: whether the firewall closes an open service, from the uplinks.
test('M16.8: open services judged against the input chain; operators only', { timeout: 30000 }, async () => {
  const r = await call('GET', `/api/devices/${id}/exposure`, oper);
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.body.uplinks, ['ether1'], 'the mock uplink');
  const ssh = r.body.services.find((x) => x.service === 'ssh');
  assert.ok(ssh, JSON.stringify(r.body));
  assert.equal(ssh.port, 22);
  assert.equal(ssh.verdict, 'closed', ssh.why);
  assert.equal(ssh.rule, 2, 'the mock filter drops the rest from WAN at #2');
  assert.ok(!r.body.services.some((x) => x.service === 'winbox'), 'winbox has "available from": not listed');
  assert.ok(r.body.services.every((x) => x.why), 'every verdict says why');
  assert.equal((await call('GET', `/api/devices/${id}/exposure`, viewer)).status, 403);
  assert.equal((await call('GET', `/api/devices/${id}/exposure?x=1`, oper)).status, 400);
  assert.equal((await call('GET', '/api/devices/999999/exposure', oper)).status, 404);
});
