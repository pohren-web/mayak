// The network map (SPEC M12) against a real RouterOS 7 CHR, over SSH and
// REST with the read-only account: frames of a computer, a phone and a
// neighbouring switch are sent into its ether2 and ether3 (UDP datagrams,
// scripts/chr/ci-chr.sh), and the map must show each in its port, with the
// lease's name, the neighbour's own port, and which line STP works with; the
// reading leaves no error in the router's log and no change on it.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const made = [];

let srv;
let token;
let site;
let cable;
let beat;

async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
async function put(path, body) { const x = await rest('PUT', path, body); made.unshift(`${path}/${x['.id']}`); return x; }
const call = (method, url, body) => http(srv.base, method, url, { token, body });

// ---- frames
const mac = (s) => Buffer.from(s.replaceAll(':', ''), 'hex');
const ip = (s) => Buffer.from(s.split('.').map(Number));
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const pad = (b) => (b.length < 60 ? Buffer.concat([b, Buffer.alloc(60 - b.length)]) : b);
const arp = (from, addr, asked) => pad(Buffer.concat([mac('FF:FF:FF:FF:FF:FF'), mac(from), u16(0x0806), Buffer.from([0, 1, 8, 0, 6, 4, 0, 1]), mac(from), ip(addr), Buffer.alloc(6), ip(asked)]));
function lldp(from, port, name, desc) {
  const tlv = (type, ...v) => { const b = Buffer.concat(v); return Buffer.concat([u16((type << 9) | b.length), b]); };
  return pad(Buffer.concat([mac('01:80:C2:00:00:0E'), mac(from), u16(0x88cc), tlv(1, Buffer.from([4]), mac(from)), tlv(2, Buffer.from([5]), Buffer.from(port)), tlv(3, u16(120)),
    tlv(5, Buffer.from(name)), tlv(6, Buffer.from(desc)), tlv(7, u16(0x14), u16(0x14)), u16(0)]));
}
const PC = '02:AA:00:00:00:50';
const TEL = '02:AA:00:00:00:51';
const SWITCH = '02:AA:00:00:00:01';
const send = () => {
  for (const [port, frame] of [[19002, lldp(SWITCH, 'ether22', 'lab-switch', 'MikroTik RouterOS 7.24.4 (stable) CRS326-24G-2S+')],
    [19003, arp(PC, '192.168.77.50', '192.168.77.1')], [19003, arp(TEL, '192.168.77.51', '192.168.77.1')]]) cable.send(frame, port, '127.0.0.1');
};

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await put('/interface/bridge', { name: 'br-map', 'protocol-mode': 'rstp' });
  await put('/interface/bridge/port', { bridge: 'br-map', interface: 'ether2' });
  await put('/interface/bridge/port', { bridge: 'br-map', interface: 'ether3' });
  await put('/ip/address', { address: '192.168.77.1/24', interface: 'br-map' });
  await put('/ip/dhcp-server/lease', { address: '192.168.77.50', 'mac-address': PC, comment: 'accounts pc' });
  await rest('POST', '/execute', { script: `/ip/dhcp-server/lease/set [find mac-address=${PC}] comment="accounts \\8F\\8A"`, 'as-string': '' });
  cable = dgram.createSocket('udp4');
  beat = setInterval(send, 1000);
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '3000' });
  token = await adminToken(srv.base);
  site = (await call('POST', '/api/sites', { name: 'CHR-MAP' })).body.id;
});
after(async () => {
  clearInterval(beat);
  cable?.close();
  await srv?.stop();
  for (const path of made) await fetch(`${ADMIN_REST}${path}`, { method: 'DELETE', headers: admin });
});

for (const [name, how] of [['chr-map', { method: 'ssh', sshPort: SSH_PORT }], ['chr-map-rest', { method: 'rest', apiPort: HTTPS_PORT }]]) {
  test(`${how.method}: what is in the ports, the neighbour with its own port, nothing changed`, { timeout: 120000 }, async (t) => {
    const last = (await rest('GET', '/log')).at(-1);
    const dev = await call('POST', '/api/devices', { name, host: '127.0.0.1', siteId: site, ...how, username: 'mayak-ro', password: PASSWORD });
    assert.equal(dev.status, 201, dev.text);
    const { id } = dev.body;
    try {
      await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online', 60000, 500);
      let seen;
      const port = await waitFor(async () => {
        await call('POST', `/api/topology/read?site=${site}`);
        seen = (await call('GET', `/api/topology/things?site=${site}`)).body.devices.find((d) => d.deviceId === id);
        const p = seen?.ports.find((x) => x.port === 'ether3');
        return p?.things.length === 2 && p.things.every((x) => x.addresses.length) ? p : null;
      }, 60000, 2000).catch((e) => { throw new Error(`${e.message}: ${JSON.stringify(seen)}`); });
      assert.equal(seen.error || '', '');
      const pc = port.things.find((x) => x.mac === PC);
      assert.deepEqual([pc.addresses, pc.comment, pc.online], [['192.168.77.50'], 'accounts ПК', true], 'a name in the code page 866 of Windows is readable');
      assert.deepEqual(port.things.find((x) => x.mac === TEL).addresses, ['192.168.77.51'], 'by the ARP table alone');
      assert.equal(port.role, 'designated-port', 'STP is read');
      const link = await waitFor(async () => {
        const top = (await call('GET', `/api/topology?site=${site}`)).body;
        const n = top.nodes.find((x) => x.name === 'lab-switch');
        return n && top.links.find((l) => [l.a, l.b].includes(n.key));
      }, 40000, 1000);
      const [p] = link.ports;
      assert.deepEqual([p.a, p.b].sort(), ['ether2', 'ether22'], 'the port here and the one the neighbour names');
      const log = await rest('GET', '/log');
      const added = log.slice(log.findIndex((x) => x['.id'] === last['.id']) + 1).map((x) => `${x.topics} ${x.message}`);
      t.diagnostic(`${added.length} log lines`);
      assert.deepEqual(added.filter((x) => /error|critical/.test(x) || /changed|added|removed/.test(x)), []);
    } finally {
      assert.ok((await call('DELETE', `/api/devices/${id}`)).status < 300);
    }
  });
}
