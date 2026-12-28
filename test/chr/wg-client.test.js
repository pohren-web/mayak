// Queue 128 (SPEC M4.7) against a real RouterOS 7 CHR, over SSH and over REST:
// the wizard adds a client, and the configuration it gives works: a second
// interface of the same CHR is set up from it word for word and the two shake
// hands.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const runAs = { username: 'mayak-rw', password: PASSWORD };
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
const line = (conf, key) => conf.match(new RegExp(`^${key} = (.*)$`, 'm'))?.[1];
const peers = () => rest('GET', '/interface/wireguard/peers');

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await put('/interface/wireguard', { name: 'wg "lab" 1', 'listen-port': '13231' });
  await put('/ip/address', { address: '10.128.0.1/24', interface: 'wg "lab" 1' });
  await put('/ipv6/address', { address: 'fd28::1/64', interface: 'wg "lab" 1', advertise: 'false' });
  await put('/interface/wireguard/peers', { interface: 'wg "lab" 1', 'public-key': 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=', 'allowed-address': '10.128.0.2/32,fd28::2/128,10.44.0.0/16', comment: 'old one' });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  for (const [n, how] of [['ssh', { method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222) }], ['rest', { method: 'rest', apiPort: Number(process.env.CHR_HTTPS_PORT || 8443) }]]) {
    const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name: `wg-${n}`, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(dev.status, 201, dev.text);
    ids[n] = dev.body.id;
    await allowWrites(srv.base, token, ids[n]);
  }
  await waitFor(async () => ((await http(srv.base, 'GET', '/api/devices', { token })).body.every((d) => d.status === 'online')) || null, 90000, 500);
});
after(async () => {
  await srv?.stop();
  for (const p of await peers()) await fetch(`${ADMIN_REST}/interface/wireguard/peers/${p['.id']}`, { method: 'DELETE', headers: admin });
  for (const p of made) await fetch(`${ADMIN_REST}${p}`, { method: 'DELETE', headers: admin });
});

for (const [n, dev] of [[3, 'ssh'], [4, 'rest']]) {
  test(`queue 128: ${dev}: the next free client is added and its configuration connects`, { timeout: 120000 }, async (t) => {
    const o = await http(srv.base, 'GET', `/api/devices/${ids[dev]}/wireguard/offer`, { token });
    assert.equal(o.status, 200, o.text);
    const i = o.body.interfaces.find((x) => x.name === 'wg "lab" 1');
    assert.deepEqual([i.port, i.address4, i.address6], [13231, `10.128.0.${n}`, `fd28::${n}`], o.text);
    const body = { interface: i.name, name: `Клиент ${dev} $1`, address4: i.address4, address6: i.address6, endpoint: '127.0.0.1:13231', networks: '10.128.0.0/24', keepalive: 5, confirm: true, runAs };
    const url = `/api/devices/${ids[dev]}/wireguard/clients`;
    const no = await http(srv.base, 'POST', url, { token, body: { ...body, runAs: undefined } });
    assert.equal(no.status, 422, no.text);
    const r = await http(srv.base, 'POST', url, { token, body });
    assert.equal(r.status, 200, r.text);
    const conf = r.body.config;
    const mine = (await peers()).find((p) => p['public-key'] === r.body.publicKey);
    assert.deepEqual([mine['allowed-address'].replaceAll(';', ','), mine.interface], [`10.128.0.${n}/32,fd28::${n}/128`, i.name]);
    t.diagnostic(JSON.stringify(mine));
    assert.ok(!JSON.stringify(await rest('GET', '/log')).includes(line(conf, 'PrivateKey')), 'the private key came to the router');
    // the same name, the same address: nothing more is added
    const same = await http(srv.base, 'POST', url, { token, body: { ...body, address4: `10.128.0.${n + 50}`, address6: '' } });
    assert.deepEqual([same.status, same.body.error], [409, 'a client with this name is there already']);
    const taken = await http(srv.base, 'POST', url, { token, body: { ...body, name: 'x', address6: '' } });
    assert.deepEqual([taken.status, taken.body.error], [409, `another client has this address: 10.128.0.${n}`]);

    // the client: from the configuration word for word; first with a key of its
    // own making, to see that a wrong one does not connect
    const [host, port] = line(conf, 'Endpoint').split(':');
    const client = await put('/interface/wireguard', { name: `wg-client-${dev}`, 'listen-port': String(14000 + n) });
    await rest('PUT', '/interface/wireguard/peers', { interface: client.name, 'public-key': line(conf, 'PublicKey'), 'allowed-address': '10.128.0.0/24', 'endpoint-address': host, 'endpoint-port': port,
      'persistent-keepalive': `${line(conf, 'PersistentKeepalive')}s` });
    const heard = async () => Number((await peers()).find((p) => p['public-key'] === r.body.publicKey).rx);
    await new Promise((res) => { setTimeout(res, 7000); });
    assert.equal(await heard(), 0, 'a client with another key got in');
    await rest('PATCH', `/interface/wireguard/${client['.id']}`, { 'private-key': line(conf, 'PrivateKey') });
    const bytes = await waitFor(async () => (await heard()) || null, 40000, 1000);
    t.diagnostic(`the router heard ${bytes} bytes from the client`);
  });
}
