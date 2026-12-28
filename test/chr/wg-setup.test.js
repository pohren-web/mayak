// Queue 190, 191 against a real RouterOS 7 CHR: a router without WireGuard is
// set up with the commands Mayak gives, pasted as they are by the throw-away
// VM's admin, then a client is made the same way: Mayak, with the read-only
// account on an installation that only reads, sends the router nothing. The
// configuration works: a second interface of the CHR made from it shakes hands.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/wg-setup.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
const paste = async (script) => { const said = (await rest('POST', '/execute', { script, 'as-string': 'yes' })).ret ?? ''; assert.equal(said.trim(), '', `${script}: ${said}`); };
const line = (conf, key) => conf.match(new RegExp(`^${key} = (.*)$`, 'm'))?.[1];
const input = async () => (await rest('GET', '/ip/firewall/filter')).filter((x) => x.chain === 'input' && x.dynamic !== 'true').map((x) => x.comment);
const clean = () => paste('/interface wireguard peers remove [find where interface~"wg-(people|lab-client)"]; /ip address remove [find where interface~"wg-(people|lab-client)"]; /interface wireguard remove [find where name~"wg-(people|lab-client)"]; /ip firewall filter remove [find where comment~"(WireGuard for people|wg-lab)"]');

let srv; let token; let id;
const call = (method, url, body) => http(srv.base, method, `/api/devices/${id}/wireguard/${url}`, { token, body });

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  srv = await startServer({ MAYAK_PROVIDER: 'live', READ_ONLY: 'true', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'wg-setup', host: '127.0.0.1', method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222), username: 'mayak-ro', password: PASSWORD } });
  assert.equal(dev.status, 201, dev.text);
  id = dev.body.id;
  await waitFor(async () => ((await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body.status === 'online') || null, 60000, 500);
});
after(async () => { await srv?.stop(); await clean(); });

test('from no WireGuard to a client that connects, by pasted commands only', { timeout: 180000 }, async (t) => {
  assert.deepEqual((await rest('GET', '/interface/wireguard')).map((x) => x.name), [], 'the CHR starts without WireGuard');
  const first = await call('GET', 'offer');
  assert.equal(first.status, 200, first.text);
  const { command, network, port } = first.body.setup;
  t.diagnostic(command);

  // a router without rules needs none; the lab has none in this chain
  assert.deepEqual(await input(), []);
  await paste(command);
  assert.deepEqual(await input(), []);
  await clean();
  // one with rules gets the opening above them
  await paste('/ip firewall filter add chain=input action=accept connection-state=established,related,untracked comment="wg-lab 1"; /ip firewall filter add chain=input action=drop protocol=udp dst-port=13231 comment="wg-lab 2"');
  await paste(command);
  assert.deepEqual(await input(), ['WireGuard for people', 'wg-lab 1', 'wg-lab 2']);

  const o = await call('GET', 'offer');
  assert.equal(o.body.setup, undefined, o.text);
  const [i] = o.body.interfaces;
  assert.deepEqual([i.name, i.port, i.address4], ['wg-people', port, network.replace(/0\/24$/, '2')]);
  const made = await call('POST', 'command', { interface: i.name, name: 'Клиент "1" $x', address4: i.address4, endpoint: `127.0.0.1:${port}`, networks: network, keepalive: 5 });
  assert.equal(made.status, 200, made.text);
  t.diagnostic(made.body.command);
  assert.deepEqual(await rest('GET', '/interface/wireguard/peers'), [], 'Mayak changed nothing');
  await paste(made.body.command);
  const mine = async () => (await rest('GET', '/interface/wireguard/peers')).find((p) => p['public-key'] === made.body.publicKey);
  assert.deepEqual([(await mine())['allowed-address'], (await mine()).interface], [`${i.address4}/32`, 'wg-people']);

  const client = await rest('PUT', '/interface/wireguard', { name: 'wg-lab-client', 'listen-port': '14099', 'private-key': line(made.body.config, 'PrivateKey') });
  const [host, at] = line(made.body.config, 'Endpoint').split(':');
  await rest('PUT', '/interface/wireguard/peers', { interface: client.name, 'public-key': line(made.body.config, 'PublicKey'), 'allowed-address': network, 'endpoint-address': host, 'endpoint-port': at, 'persistent-keepalive': '5s' });
  const heard = await waitFor(async () => Number((await mine()).rx) || null, 40000, 1000);
  t.diagnostic(`the router heard ${heard} bytes from the client`);
  // queue 200: beside the same name among the people of the old VPN it says that
  // the new way works (a new device is read at once, an old one every few minutes)
  const secret = await rest('PUT', '/ppp/secret', { name: 'Клиент "1" $x', password: 'Lab-Only-1', service: 'pptp' });
  try {
    const again = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'wg-setup-2', host: '127.0.0.1', method: 'rest', apiPort: Number(process.env.CHR_HTTPS_PORT || 8443), username: 'mayak-ro', password: PASSWORD } });
    assert.equal(again.status, 201, again.text);
    const users = await waitFor(async () => { const l = (await http(srv.base, 'GET', `/api/devices/${again.body.id}/vpn-users`, { token })).body.users; return l?.length ? l : null; }, 60000, 500);
    t.diagnostic(JSON.stringify(users));
    assert.ok(users[0].wireguard?.up && Date.now() - users[0].wireguard.seenAt < 300000, 'the client of that name is connected');
    await http(srv.base, 'DELETE', `/api/devices/${again.body.id}`, { token });
  } finally { await rest('DELETE', `/ppp/secret/${secret['.id']}`); }
  assert.equal((await call('GET', 'offer')).body.interfaces.find((x) => x.name === 'wg-people').address4, network.replace(/0\/24$/, '3'));
});

// queue 193: the commands the Security page gives for an account
test('an account is limited to networks, and switched off, by the commands given', { timeout: 60000 }, async () => {
  await paste('/user add name="lab-acc" group=read password="Lab-Only-1x"');
  const mine = async () => (await rest('GET', '/user')).find((x) => x.name === 'lab-acc');
  try {
    await paste('/user set [find name="lab-acc"] address=192.0.2.0/24,198.51.100.7');
    assert.match((await mine()).address, /^192\.0\.2\.0\/24[;,]198\.51\.100\.7(\/32)?$/);
    await paste('/user disable [find name="lab-acc"]');
    assert.equal((await mine()).disabled, 'true');
  } finally { await paste('/user remove [find name="lab-acc"]'); }
});
