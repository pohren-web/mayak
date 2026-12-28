// Uplink probe (SPEC M16.3) against a real RouterOS 7: the read-only lab
// account (group mayak-ro: ssh, read, test, api, rest-api, web) has the CHR
// ping out of ether1, over SSH ([/ping] in a script) and over REST (POST
// /rest/ping). QEMU's user network: 10.0.2.2 is its gateway, 10.0.2.15 the
// CHR itself; 10.0.2.99 is nobody, so the probe of it is silent. The delay
// and the jitter come with it (queue 92). The router's log stays free of
// errors (M16.5).
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`; // the throw-away VM's admin, empty password

let srv;
let token;

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '2000' });
  token = await adminToken(srv.base);
});
after(() => srv?.stop());

const call = (method, url, body) => http(srv.base, method, url, { token, body });
const routerLog = async () => {
  const r = await fetch(`${ADMIN_REST}/log`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } });
  return r.json();
};
const setTargets = async (v) => { const r = await call('PUT', '/api/settings', { values: { 'uplinks.probe_targets': v } }); assert.equal(r.status, 200, r.text); };

for (const [name, how] of [['chr-probe', { method: 'ssh', sshPort: SSH_PORT }], ['chr-probe-rest', { method: 'rest', apiPort: HTTPS_PORT }]]) {
  test(`${how.method}: the router pings out of the uplink with the read-only account`, { timeout: 120000 }, async (t) => {
    const last = (await routerLog()).at(-1);
    const made = await call('POST', '/api/devices', { name, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD });
    assert.equal(made.status, 201, made.text);
    const id = made.body.id;
    try {
      assert.equal((await call('PUT', `/api/devices/${id}/uplinks`, { interfaces: ['ether1'] })).status, 200);
      const probe = async () => (await call('GET', `/api/devices/${id}/uplinks`)).body.uplinks?.[0]?.probe ?? null;
      await setTargets('10.0.2.2, 10.0.2.15');
      const ok = await waitFor(async () => { const p = await probe(); return p && p.state !== 'silent' ? p : null; }, 60000, 500);
      t.diagnostic(`answers: ${JSON.stringify(ok)}`);
      assert.equal(ok.state, 'answers', ok.error || '');
      assert.ok(ok.sent === 10 && ok.received >= 1 && ok.received <= ok.sent);
      assert.ok(ok.rttMs > 0 && ok.rttMs < 500 && ok.jitterMs >= 0 && ok.jitterMs < 500, `delay ${ok.rttMs}, jitter ${ok.jitterMs}`);

      await setTargets('10.0.2.99');
      const silent = await waitFor(async () => { const p = await probe(); return p && p.target === '10.0.2.99' ? p : null; }, 60000, 500);
      t.diagnostic(`silent: ${JSON.stringify(silent)}`);
      assert.deepEqual([silent.state, silent.received, silent.sent], ['silent', 0, 3]);
      const [link] = (await call('GET', `/api/devices/${id}/uplinks`)).body.uplinks;
      assert.deepEqual([link.qualityDay.probes, link.qualityDay.silent], [2, 1]);
      const { points } = (await call('GET', `/api/devices/${id}/uplinks/quality?iface=ether1`)).body;
      assert.deepEqual(points.map((p) => p.rttMs != null), [true, false]);

      const i = last ? (await routerLog()).findIndex((x) => x['.id'] === last['.id']) : -1;
      const written = (await routerLog()).slice(i + 1);
      const bad = written.filter((x) => /error|critical|warning/.test(x.topics));
      assert.deepEqual(bad.map((x) => `${x.topics} ${x.message}`), [], 'the probe leaves no error in the router log');
    } finally {
      await setTargets('');
      await call('DELETE', `/api/devices/${id}`);
    }
  });
}
