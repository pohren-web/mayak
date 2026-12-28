// Queue 139 (SPEC M4.4, M4.7) against a real RouterOS 7 CHR, over SSH and over
// REST: a static lease and a WireGuard peer are switched off and on, changed and
// deleted, and nothing else on the router changes. The lease of the address
// Mayak comes from is refused by the router's own list of connections.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const runAs = { username: 'mayak-rw', password: PASSWORD };
const WG = 'wg "ed" 1';
const made = [];
const ids = {};
let srv;
let token;

async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
async function put(path, body) { const x = await rest('PUT', path, body); made.unshift(`${path}/${x['.id']}`); return x; }
const leases = () => rest('GET', '/ip/dhcp-server/lease');
const peers = () => rest('GET', '/interface/wireguard/peers');
const post = (dev, path, body) => http(srv.base, 'POST', `/api/devices/${ids[dev]}/${path}/edit`, { token, body: { confirm: true, runAs, ...body } });
const ok = (r) => assert.equal(r.status, 200, r.text);
const no = (r, text) => { assert.equal(r.status, 409, r.text); assert.ok(r.body.error.includes(text), r.text); };

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await put('/ip/address', { address: '10.139.1.1/24', interface: 'ether2' });
  await put('/ip/dhcp-server', { name: 'ed lan', interface: 'ether2', disabled: 'false' });
  await put('/interface/wireguard', { name: WG, 'listen-port': '13298' });
  await put('/ip/address', { address: '10.139.0.1/24', interface: WG });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  for (const [n, how] of [['ssh', { method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222) }], ['rest', { method: 'rest', apiPort: Number(process.env.CHR_HTTPS_PORT || 8443) }]]) {
    const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name: `ed-${n}`, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(dev.status, 201, dev.text);
    ids[n] = dev.body.id;
    await allowWrites(srv.base, token, ids[n]);
  }
  await waitFor(async () => ((await http(srv.base, 'GET', '/api/devices', { token })).body.every((d) => d.status === 'online')) || null, 90000, 500);
});
after(async () => {
  await srv?.stop();
  for (const l of await leases()) await fetch(`${ADMIN_REST}/ip/dhcp-server/lease/${l['.id']}`, { method: 'DELETE', headers: admin });
  for (const p of await peers()) await fetch(`${ADMIN_REST}/interface/wireguard/peers/${p['.id']}`, { method: 'DELETE', headers: admin });
  for (const p of made) await fetch(`${ADMIN_REST}${p}`, { method: 'DELETE', headers: admin });
});

for (const [n, dev] of [[1, 'ssh'], [2, 'rest']]) {
  test(`queue 139: ${dev}: a static lease off, on, moved, deleted; its neighbour stays`, { timeout: 180000 }, async () => {
    const mac = `02:AA:00:01:39:0${n}`;
    const other = { address: `10.139.1.6${n}`, 'mac-address': `02:AA:00:01:39:F${n}`, server: 'ed lan', comment: 'neighbour' };
    await rest('PUT', '/ip/dhcp-server/lease', { address: `10.139.1.5${n}`, 'mac-address': mac, server: 'ed lan', comment: 'before' });
    await rest('PUT', '/ip/dhcp-server/lease', other);
    const mine = async () => (await leases()).find((l) => l['mac-address'] === mac);
    const which = { address: `10.139.1.5${n}`, mac };
    ok(await post(dev, 'dhcp-leases', { ...which, action: 'disable' }));
    assert.equal((await mine()).disabled, 'true');
    ok(await post(dev, 'dhcp-leases', { ...which, action: 'enable' }));
    assert.equal((await mine()).disabled, 'false');
    no(await post(dev, 'dhcp-leases', { ...which, action: 'change', to: other.address, comment: 'x' }), `leased to another client: ${other['mac-address']}`);
    no(await post(dev, 'dhcp-leases', { ...which, action: 'change', to: '10.140.1.5', comment: 'x' }), 'not in the network');
    no(await post(dev, 'dhcp-leases', { ...which, action: 'change', to: '10.139.1.1', comment: 'x' }), 'address of the router itself');
    assert.equal((await mine()).comment, 'before', 'a refused change left something');
    ok(await post(dev, 'dhcp-leases', { ...which, action: 'change', to: `10.139.1.7${n}`, comment: 'касса "2" $x' }));
    const now = (await http(srv.base, 'GET', `/api/devices/${ids[dev]}/config/dhcp`, { token })).body.tables.find((x) => x.name === 'Leases').rows.find((l) => l['mac-address'] === mac);
    assert.deepEqual([now.address, now.comment, now.dynamic], [`10.139.1.7${n}`, 'касса "2" $x', 'false']);
    ok(await post(dev, 'dhcp-leases', { ...which, address: now.address, action: 'change', comment: '' }));
    assert.equal((await mine()).comment ?? '', '');
    ok(await post(dev, 'dhcp-leases', { ...which, address: now.address, action: 'delete' }));
    assert.equal(await mine(), undefined);
    no(await post(dev, 'dhcp-leases', { ...which, address: now.address, action: 'delete' }), 'no longer has this static lease');
    const left = (await leases()).find((l) => l.address === other.address);
    assert.deepEqual([left.comment, left.disabled], ['neighbour', 'false']);
  });

  test(`queue 139: ${dev}: the lease of the address Mayak comes from is not taken away`, { timeout: 120000 }, async () => {
    const mac = `02:AA:00:01:39:A${n}`;
    const l = await rest('PUT', '/ip/dhcp-server/lease', { address: '10.0.2.2', 'mac-address': mac, server: 'ed lan' });
    for (const body of [{ action: 'disable' }, { action: 'delete' }, { action: 'change', to: '10.139.1.90', comment: '' }]) {
      no(await post(dev, 'dhcp-leases', { address: '10.0.2.2', mac, ...body }), 'signed in to the router, comes from this address');
    }
    ok(await post(dev, 'dhcp-leases', { address: '10.0.2.2', mac, action: 'change', comment: 'Mayak' }));
    assert.equal((await leases()).find((x) => x['mac-address'] === mac).disabled, 'false');
    await rest('DELETE', `/ip/dhcp-server/lease/${l['.id']}`);
  });

  test(`queue 139: ${dev}: a WireGuard client off, on, renamed and moved, deleted; its neighbour stays`, { timeout: 180000 }, async (t) => {
    const pub = () => crypto.generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');
    const [key, near] = [pub(), pub()];
    await rest('PUT', '/interface/wireguard/peers', { interface: WG, 'public-key': key, 'allowed-address': `10.139.0.5${n}/32`, name: `ed ${dev}`, comment: `ed ${dev}` });
    await rest('PUT', '/interface/wireguard/peers', { interface: WG, 'public-key': near, 'allowed-address': `10.139.0.6${n}/32,10.60.${n}.0/24`, comment: `near ${dev}` });
    const mine = async (k = key) => (await peers()).find((p) => p['public-key'] === k);
    const edit = (body) => post(dev, 'wireguard/clients', { interface: WG, publicKey: key, ...body });
    ok(await edit({ action: 'disable' }));
    assert.equal((await mine()).disabled, 'true');
    no(await edit({ action: 'disable' }), 'switched off already');
    ok(await edit({ action: 'enable' }));
    assert.equal((await mine()).disabled, 'false');
    no(await edit({ action: 'change', address4: `10.139.0.6${n}` }), 'another client has this address');
    ok(await edit({ action: 'change', name: `Анна "${n}" $1`, address4: `10.139.0.7${n}`, address6: '' }));
    t.diagnostic(JSON.stringify(await mine()));
    const shown = (await http(srv.base, 'GET', `/api/devices/${ids[dev]}/config/wireguard`, { token })).body.tables[0].rows.find((p) => p['public-key'] === key);
    assert.deepEqual([shown.name, shown.comment, shown['allowed-address']], [`Анна "${n}" $1`, `Анна "${n}" $1`, `10.139.0.7${n}/32`]);
    no(await post(dev, 'wireguard/clients', { interface: WG, publicKey: near, action: 'change', address4: '10.139.0.99' }), 'networks behind this client');
    ok(await edit({ action: 'delete' }));
    assert.equal(await mine(), undefined);
    no(await edit({ action: 'delete' }), 'no longer has this client');
    assert.deepEqual([(await mine(near)).disabled, (await mine(near)).comment], ['false', `near ${dev}`]);
    assert.equal((await rest('GET', '/system/scheduler')).filter((x) => x.name.startsWith('mayak-undo-')).length, 0, 'an undo timer was left');
  });
}
