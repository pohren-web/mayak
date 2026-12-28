// Routing (SPEC M4.11, M4.9) against a real RouterOS 7: the read-only
// account counts the routes of each protocol on the router (one command
// over SSH: `:len [find where <protocol>]`; over REST only the flags), and
// SSH and REST tell the same table. The CHR's own table: its connected
// network and the DHCP client's default route. No OSPF on the CHR: an
// empty list, read without an error. The router's log stays clean.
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
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` };

let srv;
let token;
const read = {};

async function routerLog() {
  const r = await fetch(`${ADMIN_REST}/log`, { headers: admin });
  assert.ok(r.ok, `router log: ${r.status}`);
  return r.json();
}

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '3000' });
  token = await adminToken(srv.base);
});
after(() => srv?.stop());

for (const [name, how] of [['chr-routing', { method: 'ssh', sshPort: SSH_PORT }], ['chr-routing-rest', { method: 'rest', apiPort: HTTPS_PORT }]]) {
  test(`${how.method}: route counts per protocol, OSPF neighbours; the log stays clean`, { timeout: 120000 }, async (t) => {
    const last = (await routerLog()).at(-1);
    const made = await http(srv.base, 'POST', '/api/devices', { token, body: { name, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(made.status, 201, made.text);
    let d;
    try {
      d = await waitFor(async () => {
        const x = (await http(srv.base, 'GET', `/api/devices/${made.body.id}`, { token })).body;
        return x.routing && x.routing.v4 ? x : null;
      }, 60000, 500);
    } finally {
      await http(srv.base, 'DELETE', `/api/devices/${made.body.id}`, { token });
    }
    t.diagnostic(`routing: ${JSON.stringify(d.routing)}`);
    const { v4, ospf } = d.routing;
    assert.ok(v4.by.connect >= 1, 'the connected network');
    assert.ok(v4.active >= 1 && v4.active <= v4.total);
    assert.equal(Object.values(v4.by).reduce((a, b) => a + b, 0), v4.total);
    assert.deepEqual(ospf, []);
    read[how.method] = d.routing;

    const i = (log) => log.findIndex((x) => x['.id'] === last?.['.id']);
    const log = await routerLog();
    const bad = log.slice(i(log) + 1).filter((x) => /error|critical|warning/.test(x.topics));
    assert.deepEqual(bad.map((x) => `${x.time} ${x.topics} ${x.message}`), []);
  });
}

test('SSH and REST tell the same table', () => {
  assert.ok(read.ssh && read.rest, 'both read');
  assert.deepEqual(read.rest.v4, read.ssh.v4);
  assert.deepEqual(read.rest.v6, read.ssh.v6);
});
