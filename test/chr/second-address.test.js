// Second address of a device (SPEC M17.8) against a real RouterOS 7: the CHR
// reached through two TCP relays on 127.0.0.2 and 127.0.0.3 (two
// "providers"), each of which the test can cut. Live mode, read-only
// account, SSH and REST: the identity is pinned at the first address, the
// second is checked, polling moves there when the first is cut and back when
// it returns, a cut second address is an alert; the router's log gets no
// error or warning lines from any of it.
//
// Not part of `npm test` (it needs the VM; Linux: 127.0.0.2/3 are loopback):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`; // the throw-away VM's admin, empty password
const FIRST = '127.0.0.2';
const SECOND = '127.0.0.3';

let srv;
let token;

// relay: host:port → 127.0.0.1:target, cut and restored at will
function relay(host, port, target) {
  const conns = new Set();
  let server = null;
  const up = () => new Promise((resolve, reject) => {
    server = net.createServer((c) => {
      const r = net.connect(target, '127.0.0.1');
      conns.add(c); conns.add(r);
      c.pipe(r); r.pipe(c);
      const done = () => { c.destroy(); r.destroy(); conns.delete(c); conns.delete(r); };
      c.on('error', done); r.on('error', done); c.on('close', done); r.on('close', done);
    });
    server.once('error', reject);
    server.listen(port, host, () => resolve());
  });
  const down = () => new Promise((resolve) => {
    for (const c of conns) c.destroy();
    conns.clear();
    if (!server) return resolve();
    server.close(() => resolve());
    server = null;
  });
  return { up, down };
}

// a port free on both relay addresses
async function freePair() {
  for (let i = 0; i < 20; i++) {
    const port = 20000 + Math.floor(Math.random() * 20000);
    const a = relay(FIRST, port, 1);
    const b = relay(SECOND, port, 1);
    try {
      await a.up(); await b.up();
      await a.down(); await b.down();
      return port;
    } catch { await a.down(); await b.down(); }
  }
  throw new Error('no free port on 127.0.0.2/3');
}

async function routerLog() {
  const r = await fetch(`${ADMIN_REST}/log`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } });
  assert.ok(r.ok, `router log: ${r.status}`);
  return r.json();
}

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '2000' });
  token = await adminToken(srv.base);
});
after(() => srv?.stop());

const device = async (id) => (await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body;
const until = (id, pred, ms, what) => waitFor(async () => { const d = await device(id); return pred(d) ? d : null; }, ms, 500)
  .catch(async (e) => { throw new Error(`${what}: ${e.message}; device ${JSON.stringify(await device(id))}`); });

for (const [method, target] of [['ssh', SSH_PORT], ['rest', HTTPS_PORT]]) {
  test(`${method}: polled at the second address while the first is cut, back when it returns`, { timeout: 300000 }, async (t) => {
    const lastLine = (await routerLog()).at(-1);
    const port = await freePair();
    const first = relay(FIRST, port, target);
    const second = relay(SECOND, port, target);
    await first.up(); await second.up();
    const made = await http(srv.base, 'POST', '/api/devices', { token, body: {
      name: `chr-two-${method}`, host: FIRST, host2: SECOND, method, [method === 'ssh' ? 'sshPort' : 'apiPort']: port,
      username: 'mayak-ro', password: PASSWORD } });
    assert.equal(made.status, 201, made.text);
    const id = made.body.id;
    try {
      // pinned at the first, then the second checked: the same router there
      let d = await until(id, (x) => x.status === 'online' && x.host2_ok === true, 90000, 'second checked');
      assert.equal(d.host2_active, false);
      assert.ok(method === 'ssh' ? d.ssh_host_key : d.tls_fingerprint, 'pinned');

      await first.down(); // the first provider fails
      d = await until(id, (x) => x.host2_active, 60000, 'moved to the second');
      d = await until(id, (x) => x.host2_active && x.status === 'online' && x.last_check !== d.last_check, 30000, 'polled at the second');
      assert.match(d.routeros, /^7\./);

      await first.up(); // back within 5 polls (10 s) and a probe
      await until(id, (x) => !x.host2_active && x.status === 'online', 60000, 'back on the first');

      await second.down(); // the second provider fails: an alert, the device stays online
      d = await until(id, (x) => x.host2_ok === false, 60000, 'second found silent');
      assert.equal(d.status, 'online');
      const alerts = (await http(srv.base, 'GET', '/api/alerts', { token })).body;
      assert.ok(alerts.some((a) => a.deviceId === id && a.metric === 'second-address'), JSON.stringify(alerts));

      await second.up();
      await until(id, (x) => x.host2_ok === true, 60000, 'second answers again');
      assert.ok(!(await http(srv.base, 'GET', '/api/alerts', { token })).body.some((a) => a.deviceId === id && a.metric === 'second-address'));
    } finally {
      await http(srv.base, 'DELETE', `/api/devices/${id}`, { token });
      await first.down(); await second.down();
    }
    const log = await routerLog();
    const i = lastLine ? log.findIndex((x) => x['.id'] === lastLine['.id']) : -1;
    const written = log.slice(i + 1);
    t.diagnostic(`${written.length} line(s) in the router's log:\n${written.map((x) => `${x.time} ${x.topics} ${x.message}`).join('\n')}`);
    assert.deepEqual(written.filter((x) => /error|critical|warning/.test(x.topics)).map((x) => x.message), [], 'error or warning lines in the router\'s log');
  });
}
