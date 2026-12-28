// The server against a real RouterOS 7: a CHR booted in QEMU by
// scripts/chr/ci-chr.sh (CI job `chr`). Live mode, read-only account:
// polling over SSH and over REST parses real output, pins the SSH host key
// and the REST certificate; a new certificate on the router makes the REST
// device key-changed until an admin accepts exactly that certificate.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD, allowWrites } from '../helpers/server.js';
import { bgpPeer } from '../helpers/bgp-peer.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
// ports of the CHR on 127.0.0.1: CI and docker-chr.mjs 2222/8080/8443; docker-chr.mjs --serve 12222/18080/18443
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`; // the throw-away VM's admin, empty password

let srv;
let token;
let syslogPort;

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
  });
}

// Certificate the router presents now, as RouterOS shows it (SHA-256, hex).
function presentedCert() {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host: '127.0.0.1', port: HTTPS_PORT, rejectUnauthorized: false }, () => {
      const fp = s.getPeerCertificate().fingerprint256.replaceAll(':', '').toLowerCase();
      s.end();
      resolve(fp);
    });
    s.on('error', reject);
  });
}

async function asAdmin(script) {
  const res = await fetch(`${ADMIN_REST}/execute`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Basic ${Buffer.from('admin:').toString('base64')}` },
    body: JSON.stringify({ script, 'as-string': '' }),
  });
  const body = await res.text();
  // RouterOS reports script errors inside "ret" ("failure: ...", "input does not match ...")
  assert.ok(res.ok && !/"error"|failure|does not match|bad command|syntax error|no such/i.test(body), `${script}: ${res.status} ${body}`);
}

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  syslogPort = await freePort();
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '2000', SYSLOG_PORT: String(syslogPort) });
  token = await adminToken(srv.base);
});
after(() => srv?.stop());

const device = async (id) => (await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body;
async function add(body) {
  const r = await http(srv.base, 'POST', '/api/devices', { token, body: { host: '127.0.0.1', username: 'mayak-ro', password: PASSWORD, ...body } });
  assert.equal(r.status, 201, r.text);
  if (body.method !== 'snmp') await allowWrites(srv.base, token, r.body.id);
  return r.body.id;
}
const online = (id) => waitFor(async () => { const d = await device(id); return d.status === 'online' ? d : null; }, 60000, 500);

// what the router itself calls itself, asked as admin (SPEC M3.4)
async function routerIdentity() {
  const res = await fetch(`${ADMIN_REST}/system/identity`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } });
  assert.ok(res.ok, `identity: ${res.status}`);
  return (await res.json()).name;
}

// queue 38: the rate the router itself gives ether1 (monitor once, as admin); null when none
async function routerRate() {
  const h = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` };
  const ports = await (await fetch(`${ADMIN_REST}/interface/ethernet`, { headers: h })).json();
  const e1 = ports.find((p) => p.name === 'ether1');
  const r = await fetch(`${ADMIN_REST}/interface/ethernet/monitor`, { method: 'POST', headers: { ...h, 'content-type': 'application/json' },
    body: JSON.stringify({ numbers: e1['.id'], once: '' }) });
  assert.ok(r.ok, `monitor: ${r.status}`);
  const [m] = await r.json();
  return /^[0-9.]+[MG]bps$/.test(m?.rate || '') ? m.rate : null;
}

async function assertRealValues(d, how) {
  assert.match(d.routeros, /^7\.\d+/, `${how}: version`);
  assert.match(d.board, /^CHR/, `${how}: board`);
  assert.equal(typeof d.cpu, 'number', `${how}: cpu`);
  assert.ok(d.memory > 0 && d.memory < 100, `${how}: memory ${d.memory}`);
  assert.ok(d.uptime, `${how}: uptime`);
  assert.ok(d.interfaces.some((i) => i.name === 'ether1' && i.running), `${how}: ether1 ${JSON.stringify(d.interfaces)}`);
  // queue 38: the port speed is what the router's own monitor says (a CHR's virtual port may say none)
  const rate = await routerRate();
  console.log(`# ${how}: ether1 rate on the router ${rate}, in Mayak ${d.interfaces.find((i) => i.name === 'ether1').speed}`);
  assert.equal(d.interfaces.find((i) => i.name === 'ether1').speed, rate, `${how}: ether1 speed`);
  // SPEC M3.4: /system identity as the router says it, and /system health
  // as read (a CHR may have no sensor at all)
  assert.equal(d.identity, await routerIdentity(), `${how}: identity`);
  assert.ok(Array.isArray(d.health), `${how}: health ${JSON.stringify(d.health)}`);
  for (const h of d.health) assert.ok(h.name && h.value, `${how}: sensor ${JSON.stringify(h)}`);
}

// SPEC M16.7: the certificate ci-chr.sh made (days-valid=3650) is read with its end
function assertCertificate(d, how) {
  const www = (d.certificates || []).find((c) => c.name === 'www');
  assert.ok(www, `${how}: certificates ${JSON.stringify(d.certificates)}`);
  assert.equal(www.commonName, 'chr.test', how);
  assert.ok(www.daysLeft >= 3640 && www.daysLeft <= 3650, `${how}: ${www.expires}, ${www.daysLeft} days left`);
  assert.equal(d.cert_days_left, www.daysLeft, how);
}

test('SSH: real output parsed, host key pinned, read-only account detected', { timeout: 120000 }, async () => {
  const id = await add({ name: 'chr-ssh', method: 'ssh', sshPort: SSH_PORT });
  const d = await online(id);
  await assertRealValues(d, 'ssh');
  assert.match(d.ssh_host_key, /^SHA256:/);
  assert.equal(d.read_only, true, 'the mayak-ro group has no write policy');
  assert.ok(d.software_id, 'the system-id of a CHR is its software-id (SPEC M2.6)');
  assertCertificate(d, 'ssh');
  assert.equal(d.device_flagged, false, 'device-mode flagged read over SSH (SPEC M9.3)');
  // device page (SPEC M4.3): the services of a real RouterOS, dynamic connection entries left out
  assert.ok(d.services.some((s) => s.name === 'ssh' && s.port === 22 && !s.disabled), JSON.stringify(d.services));
  assert.ok(d.services.every((s) => s.name && s.port), 'a connection entry was taken for a service');
});

test('REST: certificate pinned; a new one on the router stops polling until accepted', { timeout: 180000 }, async () => {
  const id = await add({ name: 'chr-rest', method: 'rest', apiPort: HTTPS_PORT });
  const d = await online(id);
  await assertRealValues(d, 'rest');
  const first = await presentedCert();
  assert.equal(d.tls_fingerprint, first);
  assert.ok(d.software_id, 'the system-id of a CHR over REST (SPEC M2.6)');
  assert.equal(d.read_only, true, 'the mayak-ro group has no write policy, read over REST too (SPEC M2.5)');
  assertCertificate(d, 'rest');
  assert.equal(d.device_flagged, false, 'device-mode flagged read over REST (SPEC M9.3)');

  // the router gets a new certificate (the lab VM only)
  await asAdmin('/certificate add name=www2 common-name=chr2.test days-valid=3650');
  // signing runs in the background on the router: under emulation it can
  // outlast the REST session ("Session closed"); its key is awaited below
  await asAdmin(':execute script="/certificate sign www2"');
  await waitFor(async () => {
    const r = await fetch(`${ADMIN_REST}/certificate?name=www2`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } });
    return (await r.text()).includes('"private-key":"true"');
  }, 60000, 1000);
  await asAdmin('/ip service set www-ssl certificate=www2');
  const second = await waitFor(async () => { const fp = await presentedCert(); return fp !== first ? fp : null; }, 30000, 1000);

  const changed = await waitFor(async () => { const x = await device(id); return x.status === 'key-changed' ? x : null; }, 90000, 500);
  assert.equal(changed.tls_fingerprint, first, 'the pin is not replaced silently');
  assert.deepEqual(changed.pending_identity, { tlsFingerprint: second });

  const accepted = await http(srv.base, 'POST', `/api/devices/${id}/accept-identity`, { token, body: changed.pending_identity });
  assert.equal(accepted.status, 200, accepted.text);
  const back = await online(id);
  assert.equal(back.tls_fingerprint, second);
  // it might be another router: an admin allows writing again (write-path audit A5)
  assert.equal(back.write_allowed, false, 'a new certificate kept the mark for writing');
  await allowWrites(srv.base, token, id);
});

test('syslog: the router sends its log here, recognised by its identity', { timeout: 120000 }, async () => {
  // chr-ssh and chr-rest both answer at 127.0.0.1 (QEMU user networking):
  // the router identity in the message decides (SPEC M8.2)
  await asAdmin('/system identity set name=chr-ssh');
  await asAdmin(`/system logging action add name=mayak target=remote remote=10.0.2.2 remote-port=${syslogPort} remote-log-format=syslog add-topics-string=yes`);
  await asAdmin('/system logging add action=mayak topics=info');
  const mark = `mayak-syslog-${Date.now()}`;
  await asAdmin(`:log info "${mark}"`);
  const row = await waitFor(async () => (await http(srv.base, 'GET', `/api/logs?q=${mark}`, { token })).body.rows[0], 30000, 500);
  assert.equal(row.device, 'chr-ssh', JSON.stringify(row));
  assert.equal(row.host, 'chr-ssh');
  assert.match(row.topics, /info/);
  assert.equal(row.severity, 6);
  assert.match(row.message, new RegExp(mark));
});

// A stop resets the routers' TCP connections (RouterOS ignores a FIN and
// writes on into the dead connection - on a real site, behind a
// firewall, for a quarter of an hour). Proof on a real RouterOS: the FIRST
// message after a restart arrives, over a new connection.
test('syslog over TCP: a stop resets the connection, the first message after the restart arrives', { timeout: 180000 }, async () => {
  const find = (m) => waitFor(async () => (await http(srv.base, 'GET', `/api/logs?q=${m}`, { token })).body.rows[0], 30000, 500);
  await asAdmin('/system logging set [find action=mayak] disabled=yes'); // the UDP rule above would carry the marks too
  await asAdmin(`/system logging action add name=mayaktcp target=remote remote=10.0.2.2 remote-port=${syslogPort} remote-protocol=tcp remote-log-format=cef`);
  await asAdmin('/system logging add action=mayaktcp topics=info');
  try {
    const before = `mayak-tcp-before-${Date.now()}`;
    await asAdmin(`:log info "${before}"`);
    assert.ok(await find(before), 'the TCP connection never carried a message');

    const dataDir = srv.dataDir;
    await srv.stop({ keepData: true });
    srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '2000', SYSLOG_PORT: String(syslogPort) }, { dataDir });
    token = (await login(srv.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken; // the same data: the password set at the start

    const after = `mayak-tcp-after-${Date.now()}`;
    await asAdmin(`:log info "${after}"`);
    const row = await find(after);
    assert.equal(row.device, 'chr-ssh', JSON.stringify(row));
    assert.match(row.message, new RegExp(after));
  } finally {
    await asAdmin('/system logging remove [find action=mayaktcp]');
    await asAdmin('/system logging action remove [find name=mayaktcp]');
    await asAdmin('/system logging set [find action=mayak] disabled=no');
  }
});

test('backup: /export over SSH with the read-only account — complete, no secrets', { timeout: 120000 }, async () => {
  const dev = (await http(srv.base, 'GET', '/api/devices', { token })).body.find((d) => d.name === 'chr-ssh');
  const r = await http(srv.base, 'POST', `/api/devices/${dev.id}/backup`, { token });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.complete, true, JSON.stringify(r.body));
  const b = (await http(srv.base, 'GET', `/api/backups/${r.body.backupId}`, { token })).body;
  assert.match(b.text, /^# .* by RouterOS 7\./);
  assert.match(b.backup.routeros, /^7\./);
  assert.doesNotMatch(b.text, /password=|secret=|private-key=/, 'secrets in an export taken without the sensitive policy');
  const again = await http(srv.base, 'POST', `/api/devices/${dev.id}/backup`, { token });
  let changed = '';
  if (again.body.stored) { // say what differed: the router's configuration, or our comparison
    const d = await http(srv.base, 'GET', `/api/backups/diff?a=${r.body.backupId}&b=${again.body.backupId}`, { token });
    changed = JSON.stringify((d.body.lines || []).filter((l) => l.op !== ' '));
  }
  assert.equal(again.body.stored, false, `an unchanged configuration was stored twice: ${changed}`);
});

// ---- writes (ADR-0005): the stored account is the read-only mayak-ro; the
// write tests give mayak-rw (write, reboot — no policy) for the action only.
// The reboot comes last: nothing runs after it.

const RW = () => ({ username: 'mayak-rw', password: PASSWORD });
const byName = async (name) => (await http(srv.base, 'GET', '/api/devices', { token })).body.find((d) => d.name === name);
// the router's own log (as its admin): what a failed write saw on the router
async function routerLog(n = 25) {
  try {
    const r = await fetch(`${ADMIN_REST}/log`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } });
    return (await r.json()).slice(-n).map((x) => `${x.time} ${x.topics} ${x.message}`).join('\n');
  } catch (e) { return `(router log not read: ${e.message})`; }
}
// a write answered: its status, else the router's log in the message
async function answered(res, status, what) {
  if (res.status !== status) assert.fail(`${what}: ${res.status} ${res.text}\n-- router log --\n${await routerLog()}`);
}
async function routerService(name) { // what the router itself says, read as its admin
  const r = await fetch(`${ADMIN_REST}/ip/service?name=${name}&dynamic=false`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } });
  const [row] = await r.json();
  return row;
}
function seconds(uptime) { // RouterOS "1w2d03:04:05", "4m12s", "00:00:31"
  let s = 0;
  const rest = String(uptime).replace(/(\d+)([wdhms])/g, (_, n, u) => { s += Number(n) * { w: 604800, d: 86400, h: 3600, m: 60, s: 1 }[u]; return ''; });
  const hms = /(\d+):(\d+):(\d+)/.exec(rest);
  if (hms) s += Number(hms[1]) * 3600 + Number(hms[2]) * 60 + Number(hms[3]);
  return s;
}

test('IP services over SSH and REST: switched on the router and read back; read-only account refused; management service protected', { timeout: 120000 }, async () => {
  for (const [name, mgmt] of [['chr-ssh', 'ssh'], ['chr-rest', 'www-ssl']]) {
    const dev = await byName(name);
    const put = (svc, body) => http(srv.base, 'PUT', `/api/devices/${dev.id}/services/${svc}`, { token, body });
    const refused = await put('telnet', { disabled: true, confirm: true });
    assert.equal(refused.status, 422, `${name}: ${refused.text}`);
    assert.match(refused.body.error, /not enough permissions/);

    const off = await put('telnet', { disabled: true, confirm: true, runAs: RW() });
    assert.equal(off.status, 200, `${name}: ${off.text}`);
    assert.equal(off.body.services.find((s) => s.name === 'telnet').disabled, true);
    assert.equal((await routerService('telnet')).disabled, 'true', `${name}: the router did not disable telnet`);
    const on = await put('telnet', { disabled: false, confirm: true, runAs: RW() });
    assert.equal(on.status, 200, `${name}: ${on.text}`);
    assert.equal((await routerService('telnet')).disabled, 'false');

    const cut = await put(mgmt, { disabled: true, confirm: true, runAs: RW() });
    assert.equal(cut.status, 409, `${name}: disabling ${mgmt}`);
    assert.equal((await routerService(mgmt)).disabled, 'false');
  }
});

test('update check: the router refuses an account without the policy permission, and says so', { timeout: 120000 }, async () => {
  const dev = await byName('chr-ssh');
  const r = await http(srv.base, 'POST', `/api/devices/${dev.id}/check-updates`, { token, body: { runAs: RW() } });
  assert.equal(r.status, 422, r.text);
  assert.match(r.body.error, /not enough permissions/);
});

test('bulk commands over SSH and REST: output per router, RouterOS errors caught, safety stop holds the rest', { timeout: 180000 }, async () => {
  const both = [(await byName('chr-ssh')).id, (await byName('chr-rest')).id];
  const start = async (body) => {
    const r = await http(srv.base, 'POST', '/api/commands/runs', { token, body: { confirm: true, deviceIds: both, ...body } });
    assert.equal(r.status, 201, r.text);
    return waitFor(async () => {
      const x = (await http(srv.base, 'GET', `/api/commands/runs/${r.body.id}`, { token })).body;
      return x.run.status !== 'running' ? x : null;
    }, 150000, 500);
  };

  // a change and a read in one script, as mayak-rw; each router still answers afterwards
  const ok = await start({ command: '/system identity set name=chr-bulk\n:put [/system identity get name]', runAs: RW(), checkReachable: true });
  assert.equal(ok.run.status, 'done', JSON.stringify(ok));
  assert.deepEqual(ok.results.map((x) => [x.status, (x.output || '').trim()]), [['ok', 'chr-bulk'], ['ok', 'chr-bulk']]);

  // RouterOS answers an error with exit status 0 / HTTP 200: still a failure; the rest is held
  const bad = await start({ command: '/ip address add address=bad interface=ether1', runAs: RW(), stopAfter: 1 });
  assert.equal(bad.run.status, 'stopped');
  assert.deepEqual(bad.results.map((x) => x.status), ['failed', 'held']);
  assert.match(bad.results[0].error, /invalid value for argument address/);

  // several lines are one script: an error in line 2 stops line 3, over SSH as over REST
  const mid = await start({ command: ':put "one"\n/ip address add address=bad interface=ether1\n/system identity set name=must-not-run', runAs: RW(), stopAfter: 0, stopPercent: 100, checkReachable: false });
  assert.deepEqual(mid.results.map((x) => x.status), ['failed', 'failed'], JSON.stringify(mid.results));
  assert.ok(mid.results.every((x) => /invalid value for argument address/.test(x.error) && /^one/.test(x.output || '')), JSON.stringify(mid.results));
  const ident = await (await fetch(`${ADMIN_REST}/system/identity`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } })).json();
  assert.notEqual(ident.name, 'must-not-run', 'line 3 ran after line 2 failed');
  // a block over several lines works
  const block = await start({ command: ':if (1 = 1) do={\n  :put "inside"\n}\n:put "after"', runAs: RW(), stopAfter: 0, stopPercent: 100, checkReachable: false });
  assert.deepEqual(block.results.map((x) => (x.output || '').replace(/\r/g, '').trim()), ['inside\nafter', 'inside\nafter'], JSON.stringify(block.results));

  // the stored read-only account: the router refuses, over REST too
  const ro = await start({ command: '/system identity set name=chr-ssh', stopAfter: 0, stopPercent: 100, checkReachable: false });
  assert.deepEqual(ro.results.map((x) => x.status), ['failed', 'failed']);
  assert.ok(ro.results.every((x) => /not enough permissions/.test(x.error)), JSON.stringify(ro.results));
  await asAdmin('/system identity set name=chr-ssh');
});

test('script template (SPEC M6.5): deployed over SSH and REST with the exact source, never overwritten unasked, replaced and run on request', { timeout: 180000 }, async () => {
  const both = [(await byName('chr-ssh')).id, (await byName('chr-rest')).id];
  const source = ':local a "x\\"y ?"\n# коментар ünï\ttab\n:put ("ran: " . $a)';
  const t = await http(srv.base, 'POST', '/api/templates', { token, body: { name: 'chr probe', kind: 'script', scriptName: 'mayak-chr', body: source } });
  assert.equal(t.status, 201, t.text);
  const deploy = async (opts) => {
    const cmd = (await http(srv.base, 'POST', `/api/templates/${t.body.id}/render`, { token, body: opts })).body.command;
    const r = await http(srv.base, 'POST', '/api/commands/runs', { token, body: { command: cmd, deviceIds: both, confirm: true, runAs: RW(), stopAfter: 0, stopPercent: 100, checkReachable: false } });
    assert.equal(r.status, 201, r.text);
    return waitFor(async () => { const x = (await http(srv.base, 'GET', `/api/commands/runs/${r.body.id}`, { token })).body; return x.run.status !== 'running' ? x : null; }, 150000, 500);
  };
  // chr-ssh and chr-rest are the same router: the first deploy adds, the second finds it there
  const first = await deploy({ replace: false, run: false });
  assert.deepEqual(first.results.map((x) => x.status), ['ok', 'failed'], JSON.stringify(first.results));
  assert.match(first.results[0].output, /script mayak-chr deployed/);
  assert.match(first.results[1].error, /already on this router/);

  const [stored] = await (await fetch(`${ADMIN_REST}/system/script?name=mayak-chr`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } })).json();
  assert.equal(stored.source, source.replace('\t', '    '), 'the router stored another source');

  const again = await deploy({ replace: true, run: true });
  assert.deepEqual(again.results.map((x) => x.status), ['ok', 'ok'], JSON.stringify(again.results));
  assert.ok(again.results.every((x) => /ran: x"y \?/.test(x.output) && /deployed/.test(x.output)), JSON.stringify(again.results));
  await asAdmin('/system script remove [find where name="mayak-chr"]');
});

test('update channel (SPEC M6.9): read by the poller, changed over SSH with mayak-rw and read back, refused for the read-only account, and back', { timeout: 120000 }, async () => {
  const dev = await byName('chr-ssh');
  assert.equal((await device(dev.id)).update_channel, 'stable', 'the poller reads the update channel');
  const put = (body) => http(srv.base, 'PUT', `/api/devices/${dev.id}/channel`, { token, body });
  const routerChannel = async () => (await (await fetch(`${ADMIN_REST}/system/package/update`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } })).json()).channel;

  const refused = await put({ channel: 'long-term', confirm: true });
  assert.equal(refused.status, 422, refused.text);
  assert.equal(await routerChannel(), 'stable');

  await answered(await put({ channel: 'long-term', confirm: true, runAs: RW() }), 200, 'to long-term as mayak-rw');
  assert.equal(await routerChannel(), 'long-term', 'the router did not change its channel');
  const d = await device(dev.id);
  assert.deepEqual([d.update_channel, d.previous_channel], ['long-term', 'stable']);

  await answered(await put({ channel: 'stable', confirm: true, runAs: RW() }), 200, 'back to stable as mayak-rw');
  assert.equal(await routerChannel(), 'stable');
});

test('the account for changes: writes without run-as; removed, the read-only account is refused again', { timeout: 120000 }, async () => {
  const dev = await device((await byName('chr-ssh')).id);
  const put = (body) => http(srv.base, 'PUT', `/api/devices/${dev.id}`, { token, body: { name: dev.name, host: dev.host, ...body } });
  const set = await put({ writeUsername: 'mayak-rw', writePassword: PASSWORD });
  assert.equal(set.status, 200, set.text);
  const toggle = (disabled) => http(srv.base, 'PUT', `/api/devices/${dev.id}/services/telnet`, { token, body: { disabled, confirm: true } });
  try {
    await answered(await toggle(true), 200, 'telnet off with the account for changes');
    assert.equal((await routerService('telnet')).disabled, 'true');
    await answered(await toggle(false), 200, 'telnet on with the account for changes');
    assert.equal((await routerService('telnet')).disabled, 'false');
  } finally { // the next tests expect the read-only account alone
    assert.equal((await put({ writeUsername: '' })).status, 200, 'removing the account for changes');
  }
  assert.equal((await device(dev.id)).hasWriteAccount, false);
  const ro = await toggle(true);
  assert.equal(ro.status, 422, `the read-only account: ${ro.text}`);
});

// BGP (SPEC M4.9, M10): the CHR peers with a minimal speaker in this test
// process (test/helpers/bgp-peer.js) at 10.0.2.2 — QEMU's address of the
// machine it runs on, so not when the CHR runs elsewhere (docker-chr --serve
// sets CHR_REMOTE=1). A high port: no root needed.
test('BGP: a real session read over SSH and REST; dropped and back, told as bgp.down and bgp.up', {
  timeout: 300000, skip: process.env.CHR_REMOTE === '1' && 'the CHR runs elsewhere: it cannot reach a BGP peer in this process',
}, async () => {
  const port = await freePort();
  const peer = bgpPeer({ port, as: 65001, holdTime: 9 });
  await peer.start();
  const got = [];
  const recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  const hook = await http(srv.base, 'POST', '/api/webhooks', { token, body: { name: 'bgp', format: 'json',
    url: `http://127.0.0.1:${recv.address().port}/bgp`, events: ['bgp.down', 'bgp.up'] } });
  assert.equal(hook.status, 201, hook.text);
  const told = (event, name) => got.filter((e) => e.event === event && e.device.name === name).length;
  const session = async (name) => ((await device((await byName(name)).id)).bgp || []).find((s) => s.name === 'mayak-peer-1');
  await asAdmin('/routing bgp instance add name=mayak-lab as=65000');
  await asAdmin(`/routing bgp connection add name=mayak-peer instance=mayak-lab remote.address=10.0.2.2 remote.port=${port} remote.as=65001 local.role=ebgp`);
  try {
    for (const name of ['chr-ssh', 'chr-rest']) { // read with the read-only account, over SSH and over REST
      const s = await waitFor(async () => { const x = await session(name); return x && x.established ? x : null; }, 90000, 1000);
      assert.deepEqual([s.remoteAddress, s.remoteAs, s.localAs, s.instance], ['10.0.2.2', '65001', '65000', 'mayak-lab'], name);
      assert.ok(s.uptime, `${name}: uptime`);
    }
    const ups = { 'chr-ssh': told('bgp.up', 'chr-ssh'), 'chr-rest': told('bgp.up', 'chr-rest') };

    await peer.stop(); // the TCP session drops: the router keeps it in its cache, not established
    for (const name of ['chr-ssh', 'chr-rest']) {
      await waitFor(() => told('bgp.down', name) || null, 90000, 500);
      assert.equal((await session(name)).established, false, `${name}: still listed, down`);
    }
    await peer.start();
    for (const name of ['chr-ssh', 'chr-rest']) {
      await waitFor(() => (told('bgp.up', name) > ups[name]) || null, 120000, 500);
    }
    const down = got.find((e) => e.event === 'bgp.down');
    assert.match(down.summary, /BGP session mayak-peer-1 \(10\.0\.2\.2, AS 65001\) is down$/);
  } finally {
    await peer.stop();
    recv.close();
    await asAdmin('/routing bgp connection remove [find name=mayak-peer]');
    await asAdmin('/routing bgp instance remove [find name=mayak-lab]');
    await http(srv.base, 'DELETE', `/api/webhooks/${hook.body.id}`, { token });
  }
});

test('reboot over SSH: refused for the read-only account; with mayak-rw the router restarts and is polled again', { timeout: 300000 }, async () => {
  const dev = await byName('chr-ssh');
  const refused = await http(srv.base, 'POST', `/api/devices/${dev.id}/reboot`, { token, body: { confirm: true } });
  assert.equal(refused.status, 422, refused.text);
  const before = seconds((await online(dev.id)).uptime);
  const r = await http(srv.base, 'POST', `/api/devices/${dev.id}/reboot`, { token, body: { confirm: true, runAs: RW() } });
  assert.equal(r.status, 200, r.text);
  const back = await waitFor(async () => {
    const d = await device(dev.id);
    return d.status === 'online' && d.uptime && seconds(d.uptime) < before ? d : null;
  }, 240000, 1000);
  assert.ok(seconds(back.uptime) < 240, `uptime after the reboot: ${back.uptime}`);
  const log = (await http(srv.base, 'GET', '/api/activity', { token })).text;
  assert.match(log, /rebooting \(as mayak-rw\)/);
  assert.ok(!log.includes(PASSWORD), 'run-as password in the activity log');
});
