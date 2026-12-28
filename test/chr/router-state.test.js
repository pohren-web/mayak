// The state of the router itself (queue 63-66) from a real RouterOS 7 CHR,
// over SSH and REST with the read-only account: flash memory, clock, NTP,
// accounts, DHCP pools, WireGuard and IPsec; both ways read the same; no
// error in the router's log (M16.5) and no secret in what is kept. The
// throw-away VM's admin adds the objects first and removes them after.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const made = [];
const line = (x) => `${x.time} ${x.topics} ${x.message}`;
let srv; let token; let publicKey;

async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
async function add(path, body) {
  const x = await rest('PUT', path, body);
  made.unshift(`${path}/${x['.id']}`); // removed in reverse order
  return x;
}

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  const bridge = 'mayak-st-br';
  await add('/interface/bridge', { name: bridge });
  await add('/ip/address', { address: '10.97.1.1/24', interface: bridge });
  await add('/ip/pool', { name: 'mayak-st-next', ranges: '10.97.1.20-10.97.1.29' });
  await add('/ip/pool', { name: 'mayak-st', ranges: '10.97.1.10-10.97.1.19', 'next-pool': 'mayak-st-next' });
  await add('/ip/dhcp-server', { name: 'mayak-st-dhcp', interface: bridge, 'address-pool': 'mayak-st' });
  // two WireGuard interfaces of the same router talk to each other: a real handshake
  const a = await add('/interface/wireguard', { name: 'mayak-st-wg1', 'listen-port': '13901' });
  const b = await add('/interface/wireguard', { name: 'mayak-st-wg2', 'listen-port': '13902' });
  publicKey = b['public-key'];
  await add('/interface/wireguard/peers', { interface: 'mayak-st-wg1', 'public-key': b['public-key'], 'endpoint-address': '127.0.0.1', 'endpoint-port': '13902', 'allowed-address': '10.97.2.0/24', 'persistent-keepalive': '5s', comment: 'to ; "the" lab' });
  await add('/interface/wireguard/peers', { interface: 'mayak-st-wg2', 'public-key': a['public-key'], 'allowed-address': '10.97.3.0/24' });
  await add('/interface/wireguard/peers', { interface: 'mayak-st-wg1', 'public-key': 'q83vASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4k=', 'allowed-address': '10.97.4.0/24', comment: 'never up' });
  await add('/ip/ipsec/peer', { name: 'mayak-st-ipsec', address: '192.0.2.99/32', passive: 'true' });
  await add('/ip/ipsec/identity', { peer: 'mayak-st-ipsec', secret: 'Throw-Away-Secret-77' });
  await add('/ip/ipsec/policy', { peer: 'mayak-st-ipsec', tunnel: 'true', 'src-address': '10.97.5.0/24', 'dst-address': '10.97.6.0/24', comment: 'lab policy' });
  await add('/user', { name: 'mayak-st-user', group: 'write', address: '10.0.0.0/8,192.0.2.7/32', password: 'Throw-Away-Pass-77', comment: 'state test' });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '3000' });
  token = await adminToken(srv.base);
}, { timeout: 120000 });
after(async () => {
  await srv?.stop();
  for (const path of made) await fetch(`${ADMIN_REST}${path}`, { method: 'DELETE', headers: admin });
});

const seen = {};
for (const [name, how] of [['chr-st', { method: 'ssh', sshPort: SSH_PORT }], ['chr-st-rest', { method: 'rest', apiPort: HTTPS_PORT }]]) {
  test(`${how.method}: flash memory, clock, accounts, pools and tunnels read; nothing in the router's log`, { timeout: 180000 }, async (t) => {
    const last = (await rest('GET', '/log')).at(-1);
    const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(dev.status, 201, dev.text);
    const url = `/api/devices/${dev.body.id}`;
    const state = async () => (await http(srv.base, 'GET', `${url}/state`, { token })).body;
    try {
      let s = await waitFor(async () => { const x = await state(); return x.tunnels && x.accounts ? x : null; }, 60000, 500);
      t.diagnostic(JSON.stringify(s));
      assert.ok(s.storage.total > 1e7 && s.storage.free > 0 && s.storage.free < s.storage.total, JSON.stringify(s.storage));
      assert.equal(s.storage.badBlocks, null, 'a CHR has no flash of its own');
      assert.ok(Math.abs(s.clock.offset) < 60, `the clock is off by ${s.clock.offset} s`);
      assert.equal(typeof s.clock.ntpEnabled, 'boolean');
      assert.deepEqual(s.pools.find((p) => p.name === 'mayak-st'), { name: 'mayak-st', servers: ['mayak-st-dhcp'], total: 20, used: 0 }, 'with the pool after it');
      const user = s.accounts.find((a) => a.name === 'mayak-st-user');
      assert.deepEqual([user.group, user.rights, user.addresses, user.disabled, user.comment], ['write', 'write', ['10.0.0.0/8', '192.0.2.7/32'], false, 'state test']);
      assert.equal(s.accounts.find((a) => a.name === 'admin').rights, 'full');
      assert.equal(s.accounts.find((a) => a.name === 'mayak-ro').rights, 'read');
      // recorded from the first SSH sign-in on; this one is the test before's
      if (how.method === 'rest') assert.match(s.accounts.find((x) => x.name === 'mayak-ro').lastLogin, /^\d{4}-\d\d-\d\d \d\d:/);
      const ipsec = s.tunnels.find((x) => x.name === 'lab policy');
      assert.deepEqual([ipsec.kind, ipsec.detail, ipsec.up], ['ipsec', '10.97.5.0/24 → 10.97.6.0/24', false]);
      assert.equal(s.tunnels.filter((x) => x.kind === 'ipsec').length, 1, 'not the template');
      const dead = s.tunnels.find((x) => x.name === 'never up');
      assert.deepEqual([dead.up, dead.handshakeS], [false, null]);
      const peer = s.tunnels.find((x) => x.name === 'to ; "the" lab');
      // watched: read at every poll, so the handshake is seen within seconds
      const put = await http(srv.base, 'PUT', `${url}/tunnels`, { token, body: { watch: [peer.id] } });
      assert.equal(put.status, 200, put.text);
      s = await waitFor(async () => { const x = await state(); const p = x.tunnels.find((y) => y.id === peer.id); return p?.up && p.handshakeS != null ? x : null; }, 60000, 500);
      const before = s.tunnelsAt;
      await waitFor(async () => (await state()).tunnelsAt > before, 20000, 500);
      assert.doesNotMatch(JSON.stringify(s), /private|preshared|Throw-Away/i);
      assert.ok(!JSON.stringify(s).includes(publicKey), 'not even the public key is kept');
      seen[how.method] = [s.accounts.map((a) => [a.name, a.rights, a.addresses]), s.tunnels.map((x) => [x.id, x.name]).sort(), s.pools, s.storage.total];
      const all = await rest('GET', '/log');
      const written = all.slice(all.findIndex((x) => x['.id'] === last['.id']) + 1);
      assert.deepEqual(written.filter((x) => /error|critical|warning/.test(x.topics)).map(line), [], "error or warning lines in the router's log");
    } finally {
      await http(srv.base, 'DELETE', url, { token });
    }
  });
}
test('SSH and REST read the same', () => { assert.ok(seen.ssh && seen.rest); assert.deepEqual(seen.rest, seen.ssh); });
