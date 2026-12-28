// A line break in the user name of a failed login, against a real RouterOS 7
// and the whole chain (attack review A6, ADR-0011): the CHR sends its log to
// the server over TCP in the CEF format, the server is in auto mode and the
// CHR blocks for it. Logins whose user name holds a line break and a whole
// "login failure" line - over REST and over the API - make RouterOS send that
// line as a message of its own. The address named in it must not be
// confirmed, and nothing may be written to the router's list.
//
// The check that the chain trusts a real event at all: Mayak's own address
// is learned from the CHR's own "logged in" message, which only a trusted
// message may teach. The CHR sees every login of this machine from 10.0.2.2,
// QEMU's address - private, never counted; so the real attack is the CHR's
// own: failed logins to itself from a public address put on its loopback.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';
import { realFailures, forgetAttackers, noPolls } from '../helpers/chr-logins.js';
import { syslogPort, tcpSend, cefFailure } from '../helpers/syslog.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const API_PORT = Number(process.env.CHR_API_PORT || 18728);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`; // the throw-away VM's admin, empty password
const ACTION = 'mayakinject';
const QUIET = '203.0.113.51'; // the same, attacking while the watch is in audit mode
const ATTACKER = '203.0.113.50'; // an address of the CHR itself, for the real attack
// the CHR's log must reach this process (it goes to 10.0.2.2, QEMU's address of
// the machine the CHR runs on) and its API port must be forwarded: not when the
// CHR runs elsewhere (docker-chr --serve sets CHR_REMOTE=1)
const REMOTE = process.env.CHR_REMOTE === '1' && 'the CHR runs elsewhere: its log cannot reach a receiver in this process';

let srv;
let port;
let token;
let device;

const basic = (user, password) => `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;
async function asAdmin(script) {
  const res = await fetch(`${ADMIN_REST}/execute`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: basic('admin', '') },
    body: JSON.stringify({ script, 'as-string': '' }),
  });
  const body = await res.text();
  assert.ok(res.ok && !/"error"|failure|does not match|bad command|syntax error|no such/i.test(body), `${script}: ${res.status} ${body}`);
}
async function blocklist() {
  const res = await fetch(`${ADMIN_REST}/ip/firewall/address-list?list=mayak-blocklist`, { headers: { authorization: basic('admin', '') } });
  assert.ok(res.ok, `address-list: ${res.status}`);
  return res.json();
}
// not `find where action="…"`: with an action that does not exist RouterOS
// 7.25.3 finds the default rules (lab_find_test.go)
const unlog = () => asAdmin(`:foreach i in=[/system logging find] do={:if ([:tostr [/system logging get $i action]] = "${ACTION}") do={/system logging remove $i}}; `
  + `/system logging action remove [find where name="${ACTION}"]`);
const call = (method, url, body) => http(srv.base, method, url, { token, body });
const overview = async () => (await call('GET', '/api/ids')).body;
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

// a failed login over REST: the user name goes in the Basic credentials
async function restLogin(user) {
  const res = await fetch(`${ADMIN_REST}/system/identity`, { headers: { authorization: basic(user, 'mayak-probe-wrong'), connection: 'close' } });
  await res.arrayBuffer();
  return res.status;
}
// … and over the API: /login, =name=, =password= as length-prefixed words
function apiLogin(user) {
  const word = (w) => {
    const b = Buffer.from(w, 'latin1');
    return Buffer.concat([b.length < 0x80 ? Buffer.from([b.length]) : Buffer.from([(b.length >> 8) | 0x80, b.length & 0xff]), b]);
  };
  return new Promise((resolve) => {
    const c = net.createConnection({ host: '127.0.0.1', port: API_PORT }, () => {
      c.write(Buffer.concat([word('/login'), word(`=name=${user}`), word('=password=mayak-probe-wrong'), Buffer.from([0])]));
    });
    let said = '';
    const done = () => { c.destroy(); resolve(said); };
    c.setTimeout(8000, done);
    c.on('data', (d) => { said += d.toString('latin1'); if (/!done|!trap|!fatal/.test(said)) done(); });
    c.on('error', done);
    c.on('close', done);
  });
}

before(async () => {
  if (REMOTE) return;
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await unlog();
  port = await syslogPort();
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '2000', SYSLOG_PORT: String(port) });
  token = await adminToken(srv.base);
  // the CHR's log to the server: TCP, CEF - the only way a message may be
  // trusted; 10.0.2.2 is QEMU's address of this machine
  await asAdmin(`/system logging action add name=${ACTION} target=remote remote=10.0.2.2 remote-port=${port} remote-protocol=tcp remote-log-format=cef`);
  await asAdmin(`/system logging add action=${ACTION} topics=system`);
  await asAdmin(`/system logging add action=${ACTION} topics=script`);
  // the device after that: the CHR reports the login the server now makes
  const made = await call('POST', '/api/devices', { name: 'chr-inject', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT,
    username: 'mayak-ro', password: PASSWORD, writeUsername: 'mayak-rw', writePassword: PASSWORD });
  assert.equal(made.status, 201, made.text);
  device = made.body.id;
  await allowWrites(srv.base, token, device);
  await waitFor(async () => ((await call('GET', `/api/devices/${device}`)).body.status === 'online') || null, 60000, 500);
  assert.equal((await call('POST', '/api/ids/routers', { deviceIds: [device], block: true, confirm: true })).status, 200);
  assert.equal((await call('POST', '/api/ids/whitelist', { cidr: '198.51.100.0/24', note: 'admins' })).status, 201);
  await forgetAttackers(); // of an earlier run
  await noPolls(call, device);
});
after(async () => {
  await srv?.stop();
  if (!PASSWORD || REMOTE) return;
  await unlog();
  await asAdmin(`/ip firewall address-list remove [find where list="mayak-blocklist"]`);
  await forgetAttackers();
});

test('a real CHR event is trusted: Mayak\'s own address is learned from the CHR\'s "logged in" over TCP, CEF', { timeout: 120000, skip: REMOTE }, async () => {
  // the first login may have come before the receiver knew the device: a
  // backup logs in again (its own connection)
  const learned = await waitFor(async () => {
    const l = (await overview()).learned;
    if (l.length) return l;
    await call('POST', `/api/devices/${device}/backup`);
    return null;
  }, 90000, 5000);
  assert.deepEqual(learned, ['10.0.2.2'], 'the address the CHR sees this machine under');
  const row = (await call('GET', '/api/logs?q=logged%20in')).body.rows.find((r) => /^user mayak-ro logged in from 10\.0\.2\.2 via ssh$/.test(r.message));
  assert.ok(row, 'the message as the Logs page shows it: the text, not the CEF wrapping');
  assert.deepEqual([row.device, row.topics], ['chr-inject', 'system,info,account']);
  assert.equal((await call('PUT', '/api/settings', { values: { 'ids.mode': 'auto' }, confirm: true })).status, 200);
});

test('A6: user names with a line break and a failure line in them block nobody', { timeout: 300000, skip: REMOTE }, async () => {
  const victim = '203.0.113.95';
  const line = `login failure for user admin from ${victim} via ssh`;
  const names = [
    `x\n${line}\ny`, // RouterOS sends the middle line as a message of its own, twice
    `x outcome=failure src=${victim} \n${line}`, // … with the fields of the CEF format spelled out before the break
    `x\\\n${line}`, // … with a backslash before the break
  ];
  // RouterOS answers some failed logins without logging them: until the
  // pieces of all three names, over both services, have arrived
  const pieces = async () => (await call('GET', `/api/logs?q=${encodeURIComponent(victim)}&limit=200`)).body.rows.length;
  for (let round = 1; (await pieces()) < 12 && round <= 8; round++) {
    for (const name of names) {
      assert.equal(await restLogin(name), 401);
      await apiLogin(name);
      await pause(1500);
    }
    await pause(3000);
  }
  const got = await pieces();
  assert.ok(got >= 12, `only ${got} messages naming the victim arrived: the CHR does not cut such names any more, or does not log them`);
  await pause(3000); // a block, if any, would be written by now

  const o = (await overview()).offenders.find((x) => x.ip === victim);
  assert.ok(!o || (o.confirmed === false && o.state === 'detected' && o.blocks.length === 0), `the address inside the user name: ${JSON.stringify(o)}`);
  assert.deepEqual((await blocklist()).filter((e) => e.address === victim), [], 'on the CHR\'s list');
  const log = (await call('GET', '/api/activity')).body;
  assert.ok(!log.some((x) => x.action === 'ids-block'), 'a write to the router');
  const told = log.filter((x) => x.action === 'ids-injection');
  assert.equal(told.length, 1, JSON.stringify(told));
  assert.equal(told[0].target, 'chr-inject');
  assert.equal((await overview()).mode, 'auto', 'the mode was not switched off by it');
});

test('I2: a program with the router\'s address cannot name an attacker - the CHR\'s own log is asked (queue 80)', { timeout: 120000, skip: REMOTE }, async () => {
  const victim = '203.0.113.97'; // no other test here attacks from it
  // this machine is the device's address, as a computer behind its NAT would be
  await tcpSend(port, ...Array.from({ length: 8 }, () => cefFailure(victim)));
  const said = await waitFor(async () => (await call('GET', '/api/activity')).body.find((x) => x.action === 'ids-unconfirmed' && x.target === victim) || null, 60000, 1000);
  assert.match(said.detail, /^not blocked: the routers' own logs do not show 5 failed logins .*\(chr-inject: 0\)/, 'the log was read, and has none');
  const o = (await overview()).offenders.find((x) => x.ip === victim);
  assert.deepEqual([o.confirmed, o.state, o.blocks], [false, 'detected', []]);
  assert.deepEqual((await blocklist()).filter((e) => e.address === victim), []);
});

test('a real attack is in the CHR\'s own log: confirmed and blocked (queue 80)', { timeout: 240000, skip: REMOTE }, async () => {
  const entry = async () => (await blocklist()).find((e) => e.address === ATTACKER);
  await realFailures(ATTACKER);
  // RouterOS 7.25.3 may refuse the write's login after the many before it; the
  // block is then deferred and written by itself, 66-87 s later as measured in
  // three of six runs (ADR-0009)
  const e = await waitFor(async () => (await entry()) || null, 150000, 1000);
  assert.equal(e.dynamic, 'true', 'with a timeout');
  const o = await waitFor(async () => (await overview()).offenders.find((x) => x.ip === ATTACKER && x.state === 'blocked') || null, 15000, 500);
  assert.equal(o.confirmed, true);
});

test('queues 81, 82: the CHR lacks nothing for automatic blocking, and audit counts an attack in its log without a write', { timeout: 180000, skip: REMOTE }, async () => {
  const mine = async () => (await overview()).ready.find((d) => d.id === device);
  assert.deepEqual((await mine()).lacks, [], JSON.stringify(await mine()));
  const read = await call('GET', `/api/devices/${device}/login-log`);
  assert.equal(read.status, 200, read.text);
  assert.ok(read.body.logins > 0 && read.body.failures >= 5, read.text);

  // the same log read over REST
  const rest = await call('POST', '/api/devices', { name: 'chr-inject-rest', host: '127.0.0.1', method: 'rest', apiPort: Number(process.env.CHR_HTTPS_PORT || 8443), username: 'mayak-ro', password: PASSWORD });
  assert.equal(rest.status, 201, rest.text);
  await waitFor(async () => ((await call('GET', `/api/devices/${rest.body.id}`)).body.status === 'online') || null, 60000, 500);
  const over = await call('GET', `/api/devices/${rest.body.id}/login-log`);
  assert.equal(over.status, 200, over.text);
  assert.ok(over.body.failures >= read.body.failures, `${over.text} ${read.text}`);
  assert.equal((await call('DELETE', `/api/devices/${rest.body.id}`)).status, 200);

  assert.equal((await call('PUT', '/api/settings', { values: { 'ids.mode': 'audit' } })).status, 200);
  const before = (await overview()).rate.confirmed24h;
  await realFailures(QUIET);
  const o = await waitFor(async () => (await overview()).offenders.find((x) => x.ip === QUIET && x.inLogs) || null, 60000, 1000);
  assert.deepEqual([o.confirmed, o.state, o.blocks], [true, 'detected', []]);
  assert.equal((await overview()).rate.confirmed24h, before + 1);
  assert.deepEqual((await blocklist()).filter((e) => e.address === QUIET), [], 'audit wrote to the router');
});
