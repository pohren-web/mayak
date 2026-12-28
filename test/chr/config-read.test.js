// Configuration read on demand (SPEC M17.1, M17.7) against a real RouterOS 7
// CHR, over SSH and over REST with the read-only account: every area
// answers, a comment with ";" stays whole, a WireGuard peer's preshared key
// never reaches the answer, an interface list counts the firewall rules
// that name it, and the reads leave no error or warning in the router's log
// (SPEC M16.5). The throw-away VM's admin adds a few objects first and
// removes them afterwards.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const COMMENT = 'mayak-cfg; with a semicolon';
const PSK = crypto.randomBytes(32).toString('base64');
const made = []; // [menu path, .id] to remove afterwards, newest first

let srv;
let token;

async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
async function add(path, body) {
  const x = await rest('PUT', path, body);
  made.unshift([path, x['.id']]);
  return x;
}
const routerLog = () => rest('GET', '/log');
const line = (x) => `${x.time} ${x.topics} ${x.message}`;

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await add('/interface/wireguard', { name: 'wg-cfg', 'listen-port': '13299' });
  await add('/interface/wireguard/peers', { interface: 'wg-cfg', 'public-key': crypto.randomBytes(32).toString('base64'),
    'preshared-key': PSK, 'allowed-address': '10.99.0.2/32', comment: 'peer-cfg' });
  await add('/interface/list', { name: 'MAYAK-CFG' });
  await add('/interface/list/member', { list: 'MAYAK-CFG', interface: 'ether1' });
  await add('/ip/firewall/filter', { chain: 'forward', action: 'passthrough', 'in-interface-list': 'MAYAK-CFG', comment: COMMENT });
  await add('/ip/firewall/address-list', { list: 'mayak-cfg', address: '203.0.113.9', timeout: '1d', comment: 'temporary' });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
});
after(async () => {
  await srv?.stop();
  for (const [path, id] of made) await fetch(`${ADMIN_REST}${path}/${id}`, { method: 'DELETE', headers: admin });
});

for (const [name, how] of [['chr-cfg', { method: 'ssh', sshPort: SSH_PORT }], ['chr-cfg-rest', { method: 'rest', apiPort: HTTPS_PORT }]]) {
  test(`${how.method}: every area is read; secrets left out; no error in the router's log`, { timeout: 180000 }, async (t) => {
    const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(dev.status, 201, dev.text);
    const id = dev.body.id;
    try {
      await waitFor(async () => ((await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body.status === 'online') || null, 60000, 500);
      const last = (await routerLog()).at(-1);
      const got = {};
      for (const area of (await http(srv.base, 'GET', '/api/config-areas', { token })).body) {
        const r = await http(srv.base, 'GET', `/api/devices/${id}/config/${area}`, { token });
        assert.equal(r.status, 200, `${area}: ${r.text}`);
        for (const tb of r.body.tables) assert.equal(tb.error, undefined, `${area} / ${tb.name}: ${tb.error}`);
        assert.ok(!r.text.includes(PSK), `${area}: the preshared key is in the answer`);
        got[area] = Object.fromEntries(r.body.tables.map((tb) => [tb.name, tb]));
      }
      t.diagnostic(JSON.stringify(Object.fromEntries(Object.entries(got).map(([a, tbs]) => [a, Object.fromEntries(Object.entries(tbs).map(([n, tb]) => [n, tb.rows.length]))]))));
      const rule = got.firewall.Filter.rows.find((x) => x.comment === COMMENT);
      assert.ok(rule, `the rule with "${COMMENT}" is not whole: ${JSON.stringify(got.firewall.Filter.rows.map((x) => x.comment))}`);
      assert.ok('bytes' in rule && 'packets' in rule, `no counters: ${JSON.stringify(rule)}`);
      assert.equal(rule['in-interface-list'], 'MAYAK-CFG', `no matchers: ${JSON.stringify(rule)}`); // "print stats" has none (2026-12-16)
      const peer = got.wireguard.Peers.rows.find((x) => x.comment === 'peer-cfg');
      assert.ok(peer && peer['public-key'] && !('preshared-key' in peer), JSON.stringify(peer));
      const list = got['interface-lists'].Lists.rows.find((x) => x.name === 'MAYAK-CFG');
      assert.deepEqual([list.members, list['firewall-rules']], ['ether1', '1']);
      const entry = got['address-lists']['Address lists'].rows.find((x) => x.list === 'mayak-cfg');
      assert.ok(entry && entry.timeout, JSON.stringify(entry)); // a dynamic entry with its timeout
      assert.ok(got.routes.Routes.rows.length >= 1 && got.routes['Routing tables'].rows.some((x) => x.name === 'main'), JSON.stringify(got.routes));

      const written = (await routerLog()).filter((x, i, all) => i > all.findIndex((y) => y['.id'] === last['.id']));
      t.diagnostic(`${written.length} line(s) in the router's log:\n${written.map(line).join('\n')}`);
      const bad = written.filter((x) => /error|critical|warning/.test(x.topics));
      assert.deepEqual(bad.map(line), [], "error or warning lines in the router's log");
    } finally {
      await http(srv.base, 'DELETE', `/api/devices/${id}`, { token });
    }
  });
}
