// Queue 127 (SPEC M4.4) against a real RouterOS 7 CHR, over SSH and over REST:
// a client gets a real lease (its DHCP frames go into ether2, see
// scripts/chr/ci-chr.sh), Mayak makes it static, adds another, and is refused
// where the address is not free.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const runAs = { username: 'mayak-rw', password: PASSWORD };
const made = [];
const ids = {};
let srv;
let token;
let cable;
let beat;

async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
async function put(path, body) { const x = await rest('PUT', path, body); made.unshift(`${path}/${x['.id']}`); return x; }
const leases = () => rest('GET', '/ip/dhcp-server/lease');

// ---- a DHCP client and a computer with an address of its own, as frames
const mac = (s) => Buffer.from(s.replaceAll(':', ''), 'hex');
const ip = (s) => Buffer.from(s.split('.').map(Number));
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
function sum(b) {
  let s = 0;
  for (let i = 0; i < b.length; i += 2) s += (b[i] << 8) | (b[i + 1] ?? 0);
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return ~s & 0xffff;
}
function dhcp(client, type, ...options) {
  const boot = Buffer.alloc(240);
  boot.set([1, 1, 6, 0, 0x12, 0x34, 0x56, client.at(-1)]);
  boot[10] = 0x80; // answer by broadcast
  boot.set(client, 28);
  boot.set([99, 130, 83, 99], 236);
  const data = Buffer.concat([boot, Buffer.from([53, 1, type]), ...options, Buffer.from([255]), Buffer.alloc(40)]);
  const udp = Buffer.concat([u16(68), u16(67), u16(8 + data.length), u16(0), data]);
  const head = Buffer.concat([Buffer.from([0x45, 0]), u16(20 + udp.length), Buffer.from([0, 0, 0, 0, 64, 17, 0, 0]), ip('0.0.0.0'), ip('255.255.255.255')]);
  head.writeUInt16BE(sum(head), 10);
  return Buffer.concat([mac('FF:FF:FF:FF:FF:FF'), client, u16(0x0800), head, udp]);
}
const arpReply = (from, addr, to, toAddr) => Buffer.concat([to, from, u16(0x0806), Buffer.from([0, 1, 8, 0, 6, 4, 0, 2]), from, ip(addr), to, ip(toAddr), Buffer.alloc(18)]);
const CLIENT = '02:AA:00:00:01:27';
const SQUATTER = '02:AA:00:00:01:28';
const SQUAT = '10.127.0.9';

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await put('/ip/address', { address: '10.127.0.1/24', interface: 'ether2' });
  await put('/ip/pool', { name: 'lease-pool', ranges: '10.127.0.100-10.127.0.109' });
  await put('/ip/dhcp-server/network', { address: '10.127.0.0/24', gateway: '10.127.0.1' });
  await put('/ip/dhcp-server', { name: 'lab lan', interface: 'ether2', 'address-pool': 'lease-pool', disabled: 'false' });
  cable = dgram.createSocket('udp4');
  await new Promise((resolve) => { cable.bind(19102, '127.0.0.1', () => resolve()); });
  const send = (frame) => cable.send(frame, 19002, '127.0.0.1');
  cable.on('message', (f) => {
    if (f.length >= 42 && f.readUInt16BE(12) === 0x0806 && f.readUInt16BE(20) === 1 && f.subarray(38, 42).equals(ip(SQUAT))) {
      send(arpReply(mac(SQUATTER), SQUAT, f.subarray(6, 12), [...f.subarray(28, 32)].join('.')));
    }
    if (f.length > 284 && f.readUInt16BE(12) === 0x0800 && f[23] === 17 && f.readUInt16BE(34) === 67 && f[284] === 2) { // an offer: take it
      const offered = [...f.subarray(58, 62)];
      send(dhcp(mac(CLIENT), 3, Buffer.from([50, 4, ...offered]), Buffer.from([54, 4, ...ip('10.127.0.1')])));
    }
  });
  beat = setInterval(() => send(dhcp(mac(CLIENT), 1)), 2000);
  await waitFor(async () => (await leases()).some((l) => l['mac-address'] === CLIENT && l.status === 'bound') || null, 60000, 500);
  clearInterval(beat);
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  for (const [n, how] of [['ssh', { method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222) }], ['rest', { method: 'rest', apiPort: Number(process.env.CHR_HTTPS_PORT || 8443) }]]) {
    const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name: `lease-${n}`, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(dev.status, 201, dev.text);
    ids[n] = dev.body.id;
    await allowWrites(srv.base, token, ids[n]);
  }
  await waitFor(async () => ((await http(srv.base, 'GET', '/api/devices', { token })).body.every((d) => d.status === 'online')) || null, 90000, 500);
});
after(async () => {
  clearInterval(beat);
  cable?.close();
  await srv?.stop();
  for (const l of await leases()) await fetch(`${ADMIN_REST}/ip/dhcp-server/lease/${l['.id']}`, { method: 'DELETE', headers: admin });
  for (const p of made) await fetch(`${ADMIN_REST}${p}`, { method: 'DELETE', headers: admin });
});

const add = (dev, body) => http(srv.base, 'POST', `/api/devices/${ids[dev]}/dhcp-leases`, { token, body: { server: 'lab lan', confirm: true, runAs, ...body } });

test('queue 127: the lease a client really has is made static and keeps its address', { timeout: 60000 }, async (t) => {
  const have = (await leases()).find((l) => l['mac-address'] === CLIENT);
  t.diagnostic(JSON.stringify(have));
  assert.equal(have.dynamic, 'true');
  const no = await add('ssh', { address: have.address, mac: CLIENT, pin: true, runAs: { username: 'mayak-ro', password: PASSWORD } });
  assert.equal(no.status, 422, no.text);
  assert.match(no.body.error, /not enough permissions/);
  const body = { address: have.address, mac: CLIENT, pin: true, comment: 'касса "2" $x' };
  const r = await add('ssh', body);
  assert.equal(r.status, 200, r.text);
  const now = (await leases()).filter((l) => l['mac-address'] === CLIENT);
  assert.equal(now.length, 1);
  assert.deepEqual([now[0].dynamic, now[0].address], ['false', have.address]);
  const again = await add('rest', body);
  assert.deepEqual([again.status, again.body.error], [409, 'the client no longer has this lease: read the table again']);
  // the tab shows the comment as it was typed
  const table = (await http(srv.base, 'GET', `/api/devices/${ids.ssh}/config/dhcp`, { token })).body.tables.find((x) => x.name === 'Leases');
  assert.equal(table.rows.find((l) => l['mac-address'] === CLIENT).comment, body.comment);
});

for (const [n, dev] of [[1, 'ssh'], [2, 'rest']]) {
  test(`queue 127: ${dev}: a new lease; what is not free is refused and nothing is added`, { timeout: 90000 }, async () => {
    const [mine, address] = [`02:AA:00:00:02:0${n}`, `10.127.0.2${n}`];
    const r = await add(dev, { address, mac: mine, comment: 'new' });
    assert.equal(r.status, 200, r.text);
    const count = (await leases()).length;
    assert.ok((await leases()).some((l) => l.address === address && l['mac-address'] === mine && l.server === 'lab lan' && l.comment === 'new' && l.dynamic === 'false'));
    const other = '02:AA:00:00:02:FF';
    const held = (await leases()).find((l) => l['mac-address'] === CLIENT).address;
    for (const [body, says] of [
      [{ address, mac: other }, `the address is leased to another client: ${mine}`],
      [{ address: held, mac: other }, `the address is leased to another client: ${CLIENT}`],
      [{ address: '10.127.0.30', mac: mine }, `this client already has a static lease: ${address}`],
      [{ address: '10.128.0.5', mac: other }, 'the address is not in the network of this DHCP server'],
      [{ address: '10.127.0.0', mac: other }, 'this is the address of the network itself or its broadcast address'],
      [{ address: '10.127.0.255', mac: other }, 'this is the address of the network itself or its broadcast address'],
      [{ address: '10.127.0.1', mac: other }, 'this is an address of the router itself'],
      [{ address: SQUAT, mac: other }, `somebody already uses the address without a lease: ${SQUATTER}`],
      [{ address: '10.127.0.31', mac: other, server: 'nope' }, 'the router has no such DHCP server'],
    ]) {
      const x = await add(dev, body);
      assert.deepEqual([x.status, x.body.error], [409, says]);
    }
    assert.equal((await leases()).length, count, 'a refused lease was added');
  });
}

test('queue 127: "add" for a client that has the very address as a dynamic lease: RouterOS makes that one static', { timeout: 90000 }, async (t) => {
  for (const l of (await leases()).filter((x) => x['mac-address'] === CLIENT)) await rest('DELETE', `/ip/dhcp-server/lease/${l['.id']}`);
  beat = setInterval(() => cable.send(dhcp(mac(CLIENT), 1), 19002, '127.0.0.1'), 2000);
  const have = await waitFor(async () => (await leases()).find((l) => l['mac-address'] === CLIENT && l.status === 'bound' && l.dynamic === 'true') || null, 60000, 500);
  clearInterval(beat);
  const r = await add('ssh', { address: have.address, mac: CLIENT, comment: 'over a dynamic one' });
  const now = (await leases()).filter((l) => l['mac-address'] === CLIENT);
  t.diagnostic(`${r.status} ${JSON.stringify(now.map((l) => [l.dynamic, l.address, l.status, l.comment]))}`);
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(now.map((l) => [l.dynamic, l.address, l.comment]), [['false', have.address, 'over a dynamic one']]);
});
