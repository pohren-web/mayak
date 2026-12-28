// Queue 74 and 75 against a real RouterOS 7 CHR, over SSH and over REST:
// where a MAC is seen (the read-only account, a quiet log), and a command
// that runs longer than RouterOS lets a REST request take.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const MAC = '02:00:5E:10:00:74';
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
async function add(path, body) { made.unshift([path, (await rest('PUT', path, body))['.id']]); }

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await add('/interface/bridge', { name: 'br-find' });
  await add('/ip/arp', { address: '10.0.2.74', 'mac-address': MAC, interface: 'ether1', comment: 'find-arp' });
  await add('/ip/dhcp-server/lease', { address: '10.0.2.75', 'mac-address': MAC, comment: 'find; the printer' });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  for (const [name, how] of [['find-ssh', { method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222) }], ['find-rest', { method: 'rest', apiPort: Number(process.env.CHR_HTTPS_PORT || 8443) }]]) {
    const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(dev.status, 201, dev.text);
    ids[name] = dev.body.id;
    await allowWrites(srv.base, token, ids[name]);
  }
  await waitFor(async () => ((await http(srv.base, 'GET', '/api/devices', { token })).body.every((d) => d.status === 'online')) || null, 90000, 500);
});
after(async () => {
  await srv?.stop();
  for (const [path, id] of made) await fetch(`${ADMIN_REST}${path}/${id}`, { method: 'DELETE', headers: admin });
});

test('queue 74: a MAC is found over SSH and REST alike, and the router logs no error', { timeout: 120000 }, async (t) => {
  const last = (await rest('GET', '/log')).length;
  for (const q of [MAC, '10.0.2.74', 'the printer']) {
    const r = await http(srv.base, 'GET', `/api/find?q=${encodeURIComponent(q)}`, { token });
    assert.equal(r.status, 200, r.text);
    t.diagnostic(`${q}: ${r.text}`);
    assert.deepEqual([r.body.asked, r.body.partly, r.body.skipped, r.body.results.length], [2, [], [], 1], r.text);
    const x = r.body.results[0];
    assert.equal(x.mac, MAC);
    for (const name of ['find-ssh', 'find-rest']) {
      assert.deepEqual(x.seen.filter((s) => s.device === name).map((s) => [s.kind, s.address]).sort(), [['arp', '10.0.2.74'], ['lease', '10.0.2.75']], name);
    }
  }
  const bad = (await rest('GET', '/log')).slice(last).filter((l) => /error|warning/.test(l.topics));
  assert.deepEqual(bad.map((l) => `${l.topics} ${l.message}`), []);
});

test('queue 75: a REST command longer than a minute is "result unknown" and stops the run; it did run on the router', { timeout: 240000 }, async () => {
  const runAs = { username: 'mayak-rw', password: PASSWORD };
  const start = await http(srv.base, 'POST', '/api/commands/runs', { token, body: { command: '/log info mayak-long-begun\n:delay 70s\n/log info mayak-long-done', deviceIds: [ids['find-rest'], ids['find-ssh']],
    confirm: true, runAs, stopAfter: 100, checkReachable: false } });
  assert.equal(start.status, 201, start.text);
  // a write to the same router waits for its turn
  const reboot = await http(srv.base, 'POST', `/api/devices/${ids['find-rest']}/reboot`, { token, body: { confirm: true, runAs } });
  assert.equal(reboot.status, 409, reboot.text);
  const x = await waitFor(async () => {
    const r = (await http(srv.base, 'GET', `/api/commands/runs/${start.body.id}`, { token })).body;
    return r.run.status !== 'running' ? r : null;
  }, 150000, 1000);
  assert.equal(x.run.status, 'stopped', JSON.stringify(x));
  assert.match(x.run.stopReason, /cut off during the command/);
  assert.match(x.results[0].error, /60 seconds.*result is unknown/);
  assert.equal(x.results[1].status, 'held');
  // it began; whether it ends is up to RouterOS: 7.24.4 goes on, 7.25.3 stops it at 60 s
  const says = async (m) => (await rest('GET', '/log')).some((l) => l.message === m);
  await waitFor(async () => (await says('mayak-long-begun')) || null, 30000, 2000);
  const { version } = await rest('GET', '/system/resource');
  if (/^7\.24\./.test(version)) await waitFor(async () => (await says('mayak-long-done')) || null, 60000, 2000);
});
