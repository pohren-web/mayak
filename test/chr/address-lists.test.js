// Address-list thresholds (SPEC M17.6) against a real RouterOS 7 CHR, over
// SSH and REST with the read-only account: a list with dynamic entries is
// judged by them, a list without by all its entries; at or above the limit
// it is an alert; the counting leaves no error in the router's log (M16.5).
// The throw-away VM's admin adds the entries first and removes them after.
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

let srv;
let token;

async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
const line = (x) => `${x.time} ${x.topics} ${x.message}`;

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  // three dynamic entries (a timeout) and one static in mayak-al; two static in mayak-al-static
  for (const [list, address, timeout] of [['mayak-al', '203.0.113.1', '1d'], ['mayak-al', '203.0.113.2', '1d'], ['mayak-al', '203.0.113.3', '1d'],
    ['mayak-al', '203.0.113.4', ''], ['mayak-al-static', '198.51.100.1', ''], ['mayak-al-static', '198.51.100.2', '']]) {
    const x = await rest('PUT', '/ip/firewall/address-list', { list, address, ...(timeout ? { timeout } : {}) });
    made.push(x['.id']);
  }
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '3000' });
  token = await adminToken(srv.base);
  const s = await http(srv.base, 'PUT', '/api/settings', { token, body: { values: { 'alerts.address_lists': 'mayak-al=3, mayak-al-static=2, mayak-al-none=1' } } });
  assert.equal(s.status, 200, s.text);
});
after(async () => {
  await srv?.stop();
  for (const id of made) await fetch(`${ADMIN_REST}/ip/firewall/address-list/${id}`, { method: 'DELETE', headers: admin });
});

for (const [name, how] of [['chr-al', { method: 'ssh', sshPort: SSH_PORT }], ['chr-al-rest', { method: 'rest', apiPort: HTTPS_PORT }]]) {
  test(`${how.method}: dynamic entries counted, a static list by its size; alerts; no error in the router's log`, { timeout: 120000 }, async (t) => {
    const last = (await rest('GET', '/log')).at(-1);
    const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(dev.status, 201, dev.text);
    const id = dev.body.id;
    try {
      const alerts = await waitFor(async () => {
        const list = (await http(srv.base, 'GET', `/api/alerts?device=${id}`, { token })).body;
        return list.length >= 2 ? list : null;
      }, 60000, 500);
      const by = Object.fromEntries(alerts.map((a) => [a.metric, [a.value, a.threshold]]));
      assert.deepEqual(by, { 'addrlist:mayak-al': [3, 3], 'addrlist:mayak-al-static': [2, 2] }, 'the dynamic entries of mayak-al, all of mayak-al-static; an empty list is no alert');
      const all = await rest('GET', '/log');
      const written = all.slice(all.findIndex((x) => x['.id'] === last['.id']) + 1);
      t.diagnostic(`${written.length} line(s) in the router's log:\n${written.map(line).join('\n')}`);
      assert.deepEqual(written.filter((x) => /error|critical|warning/.test(x.topics)).map(line), [], "error or warning lines in the router's log");
    } finally {
      await http(srv.base, 'DELETE', `/api/devices/${id}`, { token });
    }
  });
}
