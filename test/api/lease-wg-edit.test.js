// Queue 139 (SPEC M4.4, M4.7) on the simulator: a static lease and a WireGuard
// client are switched off and on, changed and deleted; what carries Mayak
// itself is refused, and a change that cuts the router off is taken back.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, readOnly, writable } from '../helpers/mock.js';

let srv;
let root;
let lan;
const id = {};
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const table = async (dev, area, name) => (await call('GET', `/api/devices/${id[dev]}/config/${area}`)).body.tables.find((x) => x.name === name).rows;
const leases = (dev = 'ed-gw') => table(dev, 'dhcp', 'Leases');
const peers = (dev = 'ed-gw') => table(dev, 'wireguard', 'Peers');
const KEY = 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg='; // laptop-anna, 10.99.0.2
const PHONE = 'HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw='; // phone, 10.99.0.3
const lease = (body, dev = 'ed-gw', token = undefined) => call('POST', `/api/devices/${id[dev]}/dhcp-leases/edit`, { confirm: true, ...body }, token);
const client = (body, dev = 'ed-gw', token = undefined) => call('POST', `/api/devices/${id[dev]}/wireguard/clients/edit`, { interface: 'wg-home', publicKey: KEY, confirm: true, ...body }, token);
const said = (r, status, text) => { assert.equal(r.status, status, r.text); assert.match(r.body.error, text); };
const nas = async (dev = 'ed-gw') => (await leases(dev)).find((x) => x['host-name'] === 'nas'); // the static one

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  for (const [name, want, ...tags] of [['ed-gw', writable], ['ed-ro', readOnly], ['ed-way', writable, 'sim-wg-way', 'sim-lease-way'], ['ed-unknown', writable, 'sim-wg-unknown'], ['ed-cut', writable, 'sim-wg-cut'], ['ed-unmarked', writable]]) {
    const made = await call('POST', '/api/devices', { name, host: '10.79.0.1', enabled: false, siteId: hq, tags: ['sim-wireguard', ...tags], username: 'admin', password: 'Stored-Pass-1' });
    if (name !== 'ed-unmarked') await allowWrites(srv.base, root, made.body.id);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, { name, host: hostFor(made.body.id, 79, want), enabled: true, password: 'Stored-Pass-1' })).status, 200);
    id[name] = made.body.id;
  }
  await waitFor(async () => (await call('GET', '/api/devices')).body.filter((d) => d.name.startsWith('ed-')).every((d) => d.status === 'online') || null, 20000, 300);
  lan = (await leases())[0].address.split('.').slice(0, 3).join('.');
});
after(() => srv.stop());

test('a static lease: off, on, another address and comment, deleted', async () => {
  const l = await nas();
  const which = { address: l.address, mac: l['mac-address'] };
  assert.equal((await lease({ ...which, action: 'disable' })).status, 200);
  assert.equal((await nas()).disabled, 'true');
  assert.equal((await lease({ ...which, action: 'enable' })).status, 200);
  assert.equal((await nas()).disabled, 'false');
  assert.equal((await lease({ ...which, action: 'change', comment: 'касса "2" $1' })).status, 200);
  assert.deepEqual([(await nas()).comment, (await nas()).address], ['касса "2" $1', l.address]);

  // another address: free, of the network, nobody's
  said(await lease({ ...which, action: 'change', to: `${lan}.103`, comment: '' }), 409, /leased to another client: 02:/);
  said(await lease({ ...which, action: 'change', to: '10.1.1.1', comment: '' }), 409, /not in the network/);
  said(await lease({ ...which, action: 'change', to: `${lan}.250`, comment: '' }), 409, /somebody already uses/);
  assert.equal((await lease({ ...which, action: 'change', to: `${lan}.31`, comment: 'nas' })).status, 200);
  assert.equal((await nas()).address, `${lan}.31`);
  said(await lease({ ...which, action: 'delete' }), 409, /no longer has this static lease/); // the old address
  assert.equal((await lease({ ...which, address: `${lan}.31`, action: 'delete' })).status, 200);
  assert.equal(await nas(), undefined);
  // a dynamic one is not touched here
  const dyn = (await leases()).find((x) => x.dynamic === 'true');
  said(await lease({ address: dyn.address, mac: dyn['mac-address'], action: 'delete' }), 409, /no longer has this static lease/);

  const log = (await call('GET', '/api/activity')).body.filter((x) => x.action === 'dhcp-lease' && x.target === 'ed-gw').map((x) => x.detail);
  for (const s of ['disable: disabled', 'enable: enabled', `→ ${lan}.31, change: changed`, 'delete: deleted']) assert.ok(log.some((x) => x.includes(s)), `${s} not in ${log.join('\n')}`);
});

test('a WireGuard client: off, on, another name and address, deleted', async () => {
  const peer = async (key = KEY) => (await peers()).find((p) => p['public-key'] === key);
  assert.equal((await client({ action: 'disable' })).status, 200);
  assert.equal((await peer()).disabled, 'true');
  said(await client({ action: 'disable' }), 409, /switched off already/);
  assert.equal((await client({ action: 'enable' })).status, 200);
  assert.equal((await peer()).disabled, 'false');
  said(await client({ action: 'change', address4: '10.99.0.3' }), 409, /another client has this address: 10\.99\.0\.3/);
  said(await client({ action: 'change', name: 'PHONE' }), 409, /name is there already/);
  const r = await client({ action: 'change', name: 'Анна "дома" $1', address4: '10.99.0.12', address6: 'fd99::12' });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual([(await peer()).name, (await peer())['allowed-address']], ['Анна "дома" $1', '10.99.0.12/32,fd99::12/128']);
  assert.equal((await client({ action: 'delete' })).status, 200);
  assert.equal(await peer(), undefined);
  assert.ok(await peer(PHONE), 'the other one went, too');
  said(await client({ action: 'delete' }), 409, /no longer has this client/);
});

test('what carries Mayak itself is refused, and nothing changes', async () => {
  for (const action of ['disable', 'delete']) said(await client({ action }, 'ed-way'), 409, /Mayak itself reaches this router through/);
  said(await client({ action: 'change', address4: '10.99.0.44' }, 'ed-way'), 409, /Mayak itself/);
  assert.equal((await client({ action: 'change', name: 'my own' }, 'ed-way')).status, 200, 'its name cuts nothing off');
  const l = await nas('ed-way');
  for (const body of [{ action: 'disable' }, { action: 'delete' }, { action: 'change', to: l.address.replace(/\d+$/, '44'), comment: '' }]) {
    said(await lease({ address: l.address, mac: l['mac-address'], ...body }, 'ed-way'), 409, /signed in to the router, comes from this address/);
  }
  assert.equal((await lease({ address: l.address, mac: l['mac-address'], action: 'change', comment: 'admin PC' }, 'ed-way')).status, 200);
  assert.equal((await peers('ed-way')).find((p) => p['public-key'] === KEY).disabled, undefined);
});

test('the way of Mayak not known: under an undo timer, a deletion too', { timeout: 60000 }, async () => {
  const r = await client({ action: 'delete' }, 'ed-unknown');
  assert.equal(r.status, 200, r.text);
  assert.equal((await peers('ed-unknown')).some((p) => p['public-key'] === KEY), false);
  said(await client({ action: 'disable', publicKey: PHONE }, 'ed-ro'), 422, /not enough permissions/);
});

test('cut off all the same: the router takes it back by itself, and nothing is deleted', { timeout: 280000 }, async () => {
  const r = await client({ action: 'delete' }, 'ed-cut');
  assert.equal(r.status, 502, r.text);
  assert.match(r.body.error, /taken back, the router is as before/);
  const p = await waitFor(async () => (await peers('ed-cut').catch(() => null))?.find((x) => x['public-key'] === KEY) || null, 20000, 500);
  assert.equal(p.disabled, 'false');
});

test('who and how: a marked router, an operator of its site, confirmed, no API key', async () => {
  const l = await nas('ed-way');
  const which = { address: l.address, mac: l['mac-address'], action: 'change', comment: 'x' };
  said(await lease(which, 'ed-unmarked'), 409, /may not write to this router/);
  said(await client({ action: 'disable' }, 'ed-unmarked'), 409, /may not write to this router/);
  createUser(srv, { username: 'ed-viewer', password: 'Viewer-Pass-12', role: 'viewer', sites: ['HQ'] });
  createUser(srv, { username: 'ed-north', password: 'North-Pass-123', role: 'operator', sites: ['BRANCH-NORTH'] });
  const viewer = (await login(srv.base, 'ed-viewer', 'Viewer-Pass-12')).accessToken;
  const north = (await login(srv.base, 'ed-north', 'North-Pass-123')).accessToken;
  for (const f of [(t) => lease(which, 'ed-way', t), (t) => client({ action: 'disable' }, 'ed-way', t)]) {
    assert.equal((await f(viewer)).status, 403);
    assert.ok([403, 404].includes((await f(north)).status));
  }
  const { key } = (await call('POST', '/api/keys', { name: 'ed', role: 'admin' })).body;
  for (const url of ['dhcp-leases/edit', 'wireguard/clients/edit']) {
    const body = url.startsWith('dhcp') ? { ...which, confirm: true } : { interface: 'wg-home', publicKey: KEY, action: 'disable', confirm: true };
    assert.equal((await http(srv.base, 'POST', `/api/devices/${id['ed-way']}/${url}`, { headers: { 'X-API-Key': key }, body })).status, 403);
  }
  said(await lease({ ...which, confirm: false }, 'ed-way'), 400, /confirm/);
  said(await client({ action: 'enable', confirm: false }, 'ed-way'), 400, /confirm/);
  for (const [bad, why] of [[{ action: 'reboot' }, /action/], [{ action: 'disable', to: '10.0.0.1' }, /for the action change/], [{ action: 'change' }, /comment/], [{ mac: 'x' }, /mac/]]) said(await lease({ ...which, comment: undefined, ...bad }, 'ed-way'), 400, why);
  for (const [bad, why] of [[{ action: 'x' }, /action/], [{ publicKey: '"; /system reboot' }, /publicKey/], [{ action: 'disable', name: 'x' }, /for the action change/], [{ action: 'change' }, /a name or an address/], [{ action: 'change', address4: 'fd99::1' }, /address4/]]) said(await client(bad, 'ed-way'), 400, why);
});
