// Live traffic (SPEC M3.8) against a real RouterOS 7: the read-only account
// reads the interface counters every 2 s over SSH and over REST, the rates
// come from two reads, and the router's own log stays clean - no error or
// warning line, no login per read (the polling session is reused).
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`; // the throw-away VM's admin, empty password
const READS = 8;

let srv;
let token;

async function routerLog() {
  const r = await fetch(`${ADMIN_REST}/log`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } });
  assert.ok(r.ok, `router log: ${r.status}`);
  return r.json();
}
function since(log, last) {
  const i = last ? log.findIndex((x) => x['.id'] === last['.id']) : -1;
  return log.slice(i + 1);
}
const line = (x) => `${x.time} ${x.topics} ${x.message}`;

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  // the attack tests run before this file; after them the router refuses every
  // SSH login, the right password too, for some 15 s (ADR-0009, measured)
  await sleep(20000);
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '60000' });
  token = await adminToken(srv.base);
});
after(() => srv?.stop());

for (const [name, how] of [['chr-live', { method: 'ssh', sshPort: SSH_PORT }], ['chr-live-rest', { method: 'rest', apiPort: HTTPS_PORT }]]) {
  test(`${how.method}: ${READS} live reads give rates and leave the router's log clean`, { timeout: 120000 }, async (t) => {
    const made = await http(srv.base, 'POST', '/api/devices', { token, body: { name, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(made.status, 201, made.text);
    const id = made.body.id;
    try {
      await waitFor(async () => ((await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body.status === 'online') || null, 60000, 500);
      const last = (await routerLog()).at(-1);
      let answer;
      for (let i = 0; i < READS; i++) {
        const r = await http(srv.base, 'GET', `/api/traffic/${id}/live`, { token });
        assert.equal(r.status, 200, r.text);
        answer = r.body;
        await sleep(2000);
      }
      const e1 = answer.interfaces.find((x) => x.name === 'ether1');
      t.diagnostic(JSON.stringify(answer.interfaces));
      assert.ok(e1, 'ether1 listed');
      assert.ok(typeof e1.rx_bps === 'number' && e1.rx_bps >= 0 && typeof e1.tx_bps === 'number', JSON.stringify(e1));
      assert.ok(e1.rx_bps + e1.tx_bps > 0, 'the management traffic itself crosses ether1');
      const written = since(await routerLog(), last);
      t.diagnostic(`${written.length} line(s) in the router's log:\n${written.map(line).join('\n')}`);
      assert.deepEqual(written.filter((x) => /error|critical|warning/.test(x.topics)).map(line), [], 'error or warning lines');
      const logins = written.filter((x) => /mayak-ro logged in/.test(x.message));
      assert.ok(logins.length <= 3, `${logins.length} logins for ${READS} reads:\n${logins.map(line).join('\n')}`);
    } finally {
      await http(srv.base, 'DELETE', `/api/devices/${id}`, { token });
    }
  });
}
