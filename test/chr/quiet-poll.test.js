// No trace on the router (SPEC M16.5): routine polling of a real RouterOS 7
// over SSH and over REST with the read-only account leaves no error or
// warning lines in the router's own log, and does not fill it with logins —
// the log is the router admin's, not ours. The CHR twice, as two devices;
// the log is read as the throw-away VM's admin before and after.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const SNMP = { snmpPort: Number(process.env.CHR_SNMP_PORT || 1161), snmpCommunity: 'mayak-lab' }; // scripts/chr/ci-chr.sh
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`; // the throw-away VM's admin, empty password
const POLLS = 12; // polls of each device watched after its first one
const INTERVAL_MS = 2000;

let srv;
let token;

async function routerLog() {
  const r = await fetch(`${ADMIN_REST}/log`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } });
  assert.ok(r.ok, `router log: ${r.status}`);
  return r.json();
}
// the lines written after `last` (a line read before); all of them when the log has wrapped past it
function since(log, last) {
  const i = last ? log.findIndex((x) => x['.id'] === last['.id']) : -1;
  return log.slice(i + 1);
}
const line = (x) => `${x.time} ${x.topics} ${x.message}`;

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: String(INTERVAL_MS) });
  token = await adminToken(srv.base);
});
after(() => srv?.stop());

for (const [name, how] of [['chr-quiet', { method: 'ssh', sshPort: SSH_PORT }], ['chr-quiet-rest', { method: 'rest', apiPort: HTTPS_PORT }],
  ['chr-quiet-snmp', { method: 'snmp', ...SNMP }], ['chr-quiet-snmp-first', { method: 'ssh', sshPort: SSH_PORT, ...SNMP, tags: ['snmp-first'] }]]) { // queue 188
  test(`${how.tags ? 'snmp first' : how.method}: ${POLLS} polls leave no error or warning in the router's log, and no login per poll`, { timeout: 180000 }, async (t) => {
    const last = (await routerLog()).at(-1);
    const made = await http(srv.base, 'POST', '/api/devices', { token, body: { name, host: '127.0.0.1', ...how, ...(how.method === 'snmp' ? {} : { username: 'mayak-ro', password: PASSWORD }) } });
    assert.equal(made.status, 201, made.text);
    try {
      await waitFor(async () => ((await http(srv.base, 'GET', `/api/devices/${made.body.id}`, { token })).body.status === 'online') || null, 60000, 500);
      await sleep(POLLS * INTERVAL_MS);
      const d = (await http(srv.base, 'GET', `/api/devices/${made.body.id}`, { token })).body;
      assert.equal(d.status, 'online', d.last_error);
    } finally { // the next device is watched alone
      await http(srv.base, 'DELETE', `/api/devices/${made.body.id}`, { token });
    }
    const written = since(await routerLog(), last);
    t.diagnostic(`${written.length} line(s) in the router's log:\n${written.map(line).join('\n')}`);
    const bad = written.filter((x) => /error|critical|warning/.test(x.topics));
    assert.deepEqual(bad.map(line), [], 'error or warning lines in the router\'s log');
    const logins = written.filter((x) => /mayak-ro logged in/.test(x.message));
    if (how.method === 'snmp') assert.equal(logins.length, 0, 'SNMP signs in nowhere');
    assert.ok(logins.length <= 3, `${logins.length} logins for ${POLLS} polls:\n${logins.map(line).join('\n')}`);
  });
}

// SPEC M16.1: an address that now leads to another router (an overlapping
// address plan behind a VPN, a replaced device) presents another host key.
// The stored credentials are not sent to it: the router sees no login and no
// login failure, polling stops with "key changed", and so does every write.
// Last in this file: the CHR gets a new host key.
test('ssh: a router with another host key at the address gets no login attempt', { timeout: 180000 }, async () => {
  const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
  const made = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'chr-moved', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT,
    username: 'mayak-ro', password: PASSWORD, writeUsername: 'mayak-rw', writePassword: PASSWORD } });
  assert.equal(made.status, 201, made.text);
  const id = made.body.id;
  await allowWrites(srv.base, token, id); // refused because of the key, not for want of the mark
  const get = async () => (await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body;
  const pinned = (await waitFor(async () => { const d = await get(); return d.status === 'online' ? d : null; }, 60000, 500)).ssh_host_key;

  const r = await fetch(`${ADMIN_REST}/ip/ssh/regenerate-host-key`, { method: 'POST', headers: admin, body: '{}' });
  assert.ok(r.ok, `regenerate-host-key: ${r.status} ${await r.text()}`);
  const last = (await routerLog()).at(-1);
  // an edit ends the polling session: the next poll connects again
  const edited = await http(srv.base, 'PUT', `/api/devices/${id}`, { token, body: { name: 'chr-moved', host: '127.0.0.1', notes: 'moved' } });
  assert.equal(edited.status, 200, edited.text);

  const changed = await waitFor(async () => { const d = await get(); return d.status === 'key-changed' ? d : null; }, 90000, 500);
  assert.equal(changed.ssh_host_key, pinned, 'the pin is not replaced silently');
  assert.match(changed.pending_identity.sshHostKey, /^SHA256:/);
  assert.notEqual(changed.pending_identity.sshHostKey, pinned);
  // a write is refused before anything is sent
  const write = await http(srv.base, 'PUT', `/api/devices/${id}/services/telnet`, { token, body: { disabled: true, confirm: true } });
  assert.ok(write.status >= 400 && write.status < 500, `a write to a router whose identity is in question: ${write.status} ${write.text}`);
  await sleep(4 * INTERVAL_MS); // a few more polls against the other key

  const written = since(await routerLog(), last);
  const logins = written.filter((x) => /mayak-r[ow]/.test(x.message) && /logged in|login failure/.test(x.message));
  assert.deepEqual(logins.map(line), [], 'a login reached the router with another host key');
  await http(srv.base, 'DELETE', `/api/devices/${id}`, { token });
});
