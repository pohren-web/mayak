// Queue 127 (SPEC M4.4) on the simulator: the lease a client has made static,
// a new one added, and an address that is not free refused with who has it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, readOnly, writable } from '../helpers/mock.js';

let srv;
let root;
const id = {};
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const leases = async (dev) => (await call('GET', `/api/devices/${id[dev]}/config/dhcp`)).body.tables.find((x) => x.name === 'Leases').rows;
const add = (dev, body, token) => call('POST', `/api/devices/${id[dev]}/dhcp-leases`, { server: 'dhcp-lan', confirm: true, ...body }, token);
let lan;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  for (const [name, want] of [['lease-gw', writable], ['lease-ro', readOnly]]) {
    const made = await call('POST', '/api/devices', { name, host: '10.97.0.1', enabled: false, siteId: hq, username: 'admin', password: 'Stored-Pass-1' });
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 97, want);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200);
    id[name] = made.body.id;
  }
  await waitFor(async () => (await call('GET', `/api/devices/${id['lease-gw']}`)).body.status === 'online' || null, 20000, 300);
  lan = (await leases('lease-gw'))[0].address.split('.').slice(0, 3).join('.');
});
after(() => srv.stop());

test('the lease a client has is made static, with a comment; the table shows it at once', async () => {
  const phone = (await leases('lease-gw')).find((x) => x['host-name'] === 'phone');
  assert.equal(phone.dynamic, 'true');
  const body = { address: phone.address, mac: phone['mac-address'].toLowerCase().replaceAll(':', '-'), pin: true, comment: 'phone of the "shop" $1' };
  const r = await add('lease-gw', body);
  assert.equal(r.status, 200, r.text);
  const now = (await leases('lease-gw')).find((x) => x.address === phone.address);
  assert.deepEqual([now.dynamic, now.comment, now['mac-address']], ['false', body.comment, phone['mac-address']]);
  const again = await add('lease-gw', body);
  assert.equal(again.status, 409);
  assert.match(again.body.error, /no longer has this lease/);
  const log = (await call('GET', '/api/activity')).body.filter((x) => x.action === 'dhcp-lease');
  assert.ok(log.some((x) => x.target === 'lease-gw' && x.detail.includes(`${phone.address} for ${phone['mac-address']} on dhcp-lan: made static`)), JSON.stringify(log));
});

test('a new one; an address or a client that is not free is refused, and told whose it is', async () => {
  assert.equal((await add('lease-gw', { address: `${lan}.20`, mac: '02:00:5e:10:00:20', comment: 'camera' })).status, 200);
  assert.equal((await leases('lease-gw')).find((x) => x.address === `${lan}.20`).comment, 'camera');
  const laptop = (await leases('lease-gw')).find((x) => x['host-name'] === 'laptop-anna');
  for (const [body, says] of [
    [{ address: `${lan}.20`, mac: '02:00:5e:10:00:21' }, 'the address is leased to another client: 02:00:5E:10:00:20'],
    [{ address: laptop.address, mac: '02:00:5e:10:00:21' }, `the address is leased to another client: ${laptop['mac-address']}`],
    [{ address: `${lan}.21`, mac: '02:00:5e:10:00:20' }, `this client already has a static lease: ${lan}.20`],
    [{ address: '192.0.2.7', mac: '02:00:5e:10:00:21' }, 'the address is not in the network of this DHCP server'],
    [{ address: `${lan}.255`, mac: '02:00:5e:10:00:21' }, 'this is the address of the network itself or its broadcast address'],
    [{ address: `${lan}.1`, mac: '02:00:5e:10:00:21' }, 'this is an address of the router itself'],
    [{ address: `${lan}.250`, mac: '02:00:5e:10:00:21' }, 'somebody already uses the address without a lease: 02:00:5E:00:00:FA'],
    [{ address: `${lan}.22`, mac: '02:00:5e:10:00:21', server: 'nope' }, 'the router has no such DHCP server'],
  ]) {
    const r = await add('lease-gw', body);
    assert.deepEqual([r.status, r.body.error], [409, says]);
  }
});

test('who and what is refused before anything is sent', async () => {
  const good = { address: `${lan}.30`, mac: '02:00:5e:10:00:30' };
  for (const [body, says] of [[{ confirm: false }, /confirm/], [{ address: 'fe80::1' }, /IPv4/], [{ address: '224.0.0.1' }, /IPv4/], [{ address: '10.0.0.1; /system reboot' }, /IPv4/],
    [{ mac: 'ff:ff:ff:ff:ff:ff' }, /MAC/], [{ mac: '02:00' }, /MAC/], [{ server: '' }, /server/], [{ comment: 'a\nb' }, /comment/], [{ comment: 'x'.repeat(201) }, /comment/]]) {
    const r = await add('lease-gw', { ...good, ...body });
    assert.equal(r.status, 400, r.text);
    assert.match(r.body.error, says);
  }
  const ro = await add('lease-ro', { ...good, address: `${(await leases('lease-ro'))[0].address.split('.').slice(0, 3).join('.')}.30` });
  assert.equal(ro.status, 422);
  assert.match(ro.body.error, /not enough permissions/);
  createUser(srv, { username: 'lea-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  createUser(srv, { username: 'nils-north', password: 'North-Pass-12345', role: 'operator', sites: ['BRANCH-NORTH'] });
  assert.equal((await add('lease-gw', good, (await login(srv.base, 'lea-viewer', 'Viewer-Pass-1234')).accessToken)).status, 403);
  const north = await add('lease-gw', good, (await login(srv.base, 'nils-north', 'North-Pass-12345')).accessToken);
  assert.equal(north.status, 403, north.text); // as for every request to a device of another site
  const key = (await call('POST', '/api/keys', { name: 'lease-key', role: 'admin' })).body.key;
  assert.equal((await http(srv.base, 'POST', `/api/devices/${id['lease-gw']}/dhcp-leases`, { headers: { 'X-API-Key': key }, body: { ...good, server: 'dhcp-lan', confirm: true } })).status, 403);
  assert.ok(!(await leases('lease-gw')).some((x) => x.address === good.address));
});
