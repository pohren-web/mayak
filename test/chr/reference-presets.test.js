// The ready-made rules of the reference configuration (queue 70) against the
// export of a real RouterOS 7 CHR: as it comes out of the box the "must be
// there" ones differ and the "must not be there" ones do not; with each
// setting the other way round it is the reverse. So the text of each rule is
// what RouterOS really writes. The throw-away VM's admin changes the settings
// and puts them back; Mayak only reads, with the read-only account.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
async function rest(method, path, body) {
  const r = await fetch(`${REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
// preset -> menu, the setting that turns its verdict round. HTTP is left as it
// is: the test's own way to the router (its rule has the same form as Telnet's).
const TURN = {
  'telnet-off': ['/ip/service', { disabled: 'true' }, 'telnet'], 'ftp-off': ['/ip/service', { disabled: 'true' }, 'ftp'], 'api-off': ['/ip/service', { disabled: 'true' }, 'api'],
  'ntp-on': ['/system/ntp/client', { enabled: 'true' }], 'bandwidth-test-off': ['/tool/bandwidth-server', { enabled: 'false' }],
  'mac-telnet-limited': ['/tool/mac-server', { 'allowed-interface-list': 'none' }], 'ssh-strong-crypto': ['/ip/ssh', { 'strong-crypto': 'true' }],
  'upnp-off': ['/ip/upnp', { enabled: 'true' }], 'socks-off': ['/ip/socks', { enabled: 'true' }], 'proxy-off': ['/ip/proxy', { enabled: 'true' }],
};
const undo = [];
let srv; let token; let device;

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  const d = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'chr-ref', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: 'mayak-ro', password: PASSWORD } });
  assert.equal(d.status, 201, d.text);
  device = d.body.id;
  await waitFor(async () => (await http(srv.base, 'GET', `/api/devices/${device}`, { token })).body.status === 'online', 60000, 500);
}, { timeout: 120000 });
const restore = async () => { while (undo.length) { const [path, body] = undo.pop(); await rest('POST', path, body); } };
after(async () => { await srv?.stop(); await restore(); });

async function verdicts() {
  const b = await http(srv.base, 'POST', `/api/devices/${device}/backup`, { token });
  assert.ok(b.status < 300, b.text);
  const { presets } = (await http(srv.base, 'GET', '/api/config-rules', { token })).body;
  const out = {};
  for (const p of presets) {
    const r = await http(srv.base, 'POST', '/api/config-rules/try', { token, body: { name: p.id, pattern: p.pattern, must: p.must } });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.body.rule.checked, 1);
    out[p.id] = { must: p.must, differs: r.body.rule.deviations.length === 1 };
  }
  return out;
}

test('ready-made rules say what RouterOS exports', { timeout: 180000 }, async (t) => {
  const before_ = {};
  for (const [id, [menu, , name]] of Object.entries(TURN)) {
    const now = await rest('GET', menu);
    // a service can be listed more than once (a connection to it is a row too): the row of the setting
    const row = name ? now.find((x) => x.name === name && x.dynamic !== 'true') : now;
    assert.ok(row, `${id}: ${JSON.stringify(now)}`);
    before_[id] = row;
  }
  // out of the box, whatever the lab set up on this VM
  for (const [id, [menu, body, name]] of Object.entries(TURN)) {
    const key = Object.keys(body)[0];
    const was = before_[id][key];
    const plain = { enabled: ['ntp-on', 'upnp-off', 'socks-off', 'proxy-off'].includes(id) ? 'false' : 'true', disabled: 'false', 'strong-crypto': 'false', 'allowed-interface-list': 'all' }[key];
    const at = name ? { '.id': before_[id]['.id'] } : {};
    undo.push([`${menu}/set`, { ...at, [key]: was }]);
    await rest('POST', `${menu}/set`, { ...at, [key]: plain });
  }
  const plain = await verdicts();
  t.diagnostic(`out of the box: ${JSON.stringify(plain)}`);
  for (const id of Object.keys(TURN)) assert.equal(plain[id].differs, plain[id].must, `${id}, out of the box`);
  for (const [id, [menu, body, name]] of Object.entries(TURN)) await rest('POST', `${menu}/set`, { ...(name ? { '.id': before_[id]['.id'] } : {}), ...body });
  const turned = await verdicts();
  t.diagnostic(`turned round: ${JSON.stringify(turned)}`);
  for (const id of Object.keys(TURN)) assert.equal(turned[id].differs, !turned[id].must, `${id}, set`);
  assert.deepEqual(Object.keys(plain).filter((id) => !TURN[id]), ['http-off'], 'every other preset is checked here');
});
