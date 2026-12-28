// Login attacks, auto mode (SPEC M9.4, ADR-0008) against a real RouterOS 7:
// the server in live mode puts an offender onto the CHR's address-list
// mayak-blocklist (IPv4 and IPv6, with the timeout), renews an entry already
// there instead of adding a second one, and releases it by hand — over SSH
// and over REST (the CHR twice, as two devices). The failed logins are real
// ones, in the CHR's own log (chr-logins.js; without them nothing is blocked,
// queue 80); the messages of them are sent to the server's syslog receiver
// from 127.0.0.1, the CHR's address here, as CEF events with the identity
// chr-ids (what the CHR itself sends: ids-inject.test.js here).
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';
import { realFailures, forgetAttackers, noPolls } from '../helpers/chr-logins.js';
import { syslogPort, udpSend, tcpSend, cefFailure, cefLogin } from '../helpers/syslog.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`; // the throw-away VM's admin, empty password

let srv;
let token;
let port;
const chr = {};

async function asAdmin(method, path, body) {
  const res = await fetch(`${ADMIN_REST}${path}`, {
    method,
    headers: { 'content-type': 'application/json', authorization: `Basic ${Buffer.from('admin:').toString('base64')}` },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  assert.ok(res.ok, `${method} ${path}: ${res.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
// the router's list, as RouterOS shows it
const entries = async (v6 = false) => (await asAdmin('GET', `/${v6 ? 'ipv6' : 'ip'}/firewall/address-list?list=mayak-blocklist`)) || [];
async function cleanup() {
  for (const v6 of [false, true]) {
    for (const e of await entries(v6)) await asAdmin('DELETE', `/${v6 ? 'ipv6' : 'ip'}/firewall/address-list/${encodeURIComponent(e['.id'])}`);
  }
}
// RouterOS durations → seconds: REST writes 2d23h59m57s, the CLI 2d23:59:58
function seconds(d) {
  const m = /^(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/.exec(d || '') || /^(?:(\d+)w)?(?:(\d+)d)?(\d+):(\d+):(\d+)$/.exec(d || '');
  assert.ok(m && d, `timeout ${d}`);
  return (((Number(m[1] || 0) * 7 + Number(m[2] || 0)) * 24 + Number(m[3] || 0)) * 60 + Number(m[4] || 0)) * 60 + Number(m[5] || 0);
}

const call = (method, url, body) => http(srv.base, method, url, { token, body });
const listed = async (ip) => (await call('GET', '/api/ids')).body.offenders.find((o) => o.ip === ip);
// CEF events over TCP from the router's management address: only that may block (REVIEW S3, ADR-0011)
async function attack(ip) {
  await realFailures(ip);
  await tcpSend(port, ...Array.from({ length: 5 }, () => cefFailure(ip, { host: 'chr-ids' })));
  return waitFor(async () => { const o = await listed(ip); return o && o.state === 'blocked' && o.blocks.length === 2 ? o : null; }, 60000, 500);
}

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await cleanup();
  port = await syslogPort();
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '2000', SYSLOG_PORT: String(port) });
  token = await adminToken(srv.base);
  // polled read-only; mayak-rw is the account for changes (the list needs write)
  for (const [name, how] of [['chr-ids', { method: 'ssh', sshPort: SSH_PORT }], ['chr-ids-rest', { method: 'rest', apiPort: HTTPS_PORT }]]) {
    const made = await call('POST', '/api/devices', { name, host: '127.0.0.1', ...how,
      username: 'mayak-ro', password: PASSWORD, writeUsername: 'mayak-rw', writePassword: PASSWORD });
    assert.equal(made.status, 201, made.text);
    chr[name] = made.body.id;
    await allowWrites(srv.base, token, made.body.id);
    await waitFor(async () => ((await call('GET', `/api/devices/${made.body.id}`)).body.status === 'online') || null, 60000, 500);
  }
  const opt = await call('POST', '/api/ids/routers', { deviceIds: Object.values(chr), block: true, confirm: true });
  assert.equal(opt.status, 200, opt.text);
  // auto mode needs a whitelist and Mayak's own address (REVIEW R5): the
  // CHR's "logged in" line of the polling account, sent while that login is recent
  assert.equal((await call('POST', '/api/ids/whitelist', { cidr: '198.51.100.0/24', note: 'admins' })).status, 201);
  await waitFor(async () => {
    await tcpSend(port, cefLogin('mayak-ro', '10.0.2.2', { host: 'chr-ids' })); // as the CHR sees this machine
    return (await call('GET', '/api/ids')).body.learned.includes('10.0.2.2') || null;
  }, 30000, 1000);
  assert.equal((await call('PUT', '/api/settings', { values: { 'ids.mode': 'auto' }, confirm: true })).status, 200);
  await forgetAttackers(); // of an earlier run
  for (const id of Object.values(chr)) await noPolls(call, id);
});
after(async () => {
  await srv?.stop();
  if (PASSWORD) { await cleanup(); await forgetAttackers(); }
});

test('an offender lands on the CHR\'s list with the timeout; IPv6 as its /64 network, or /128 next to a whitelisted address; release removes them', { timeout: 300000 }, async () => {
  const o = await attack('203.0.113.90');
  assert.deepEqual(o.blocks.map((b) => [b.name, b.action, b.error]), [['chr-ids', 'block', ''], ['chr-ids-rest', 'block', '']], 'SSH adds, REST renews');
  assert.deepEqual(o.routers.map((d) => d.name), ['chr-ids'], 'the syslog came from chr-ids');
  const [e] = (await entries()).filter((x) => x.address === '203.0.113.90');
  assert.ok(e, JSON.stringify(await entries()));
  assert.equal(e.dynamic, 'true');
  assert.equal(e.comment, 'Mayak: login attacks');
  const left = seconds(e.timeout);
  assert.ok(left > 71 * 3600 && left <= 72 * 3600, `timeout ${e.timeout}`);

  // an IPv6 source is counted and blocked as its /64 (attack review A14):
  // five addresses of one network, one failure each
  for (let i = 1; i <= 5; i++) await realFailures(`2001:db8:0:90::${i}`, 1);
  await tcpSend(port, ...Array.from({ length: 5 }, (_, i) => cefFailure(`2001:db8:0:90::${i + 1}`, { host: 'chr-ids' })));
  const net = await waitFor(async () => { const x = await listed('2001:db8:0:90::'); return x && x.state === 'blocked' && x.blocks.length === 2 ? x : null; }, 60000, 500);
  assert.equal(net.net, '2001:db8:0:90::/64');
  assert.ok((await entries(true)).some((x) => x.address === '2001:db8:0:90::/64'), JSON.stringify(await entries(true)));
  // a network that holds a whitelisted address: its addresses one by one, as /128
  assert.equal((await call('POST', '/api/ids/whitelist', { cidr: '2001:db8:0:91::5', note: 'an admin' })).status, 201);
  await attack('2001:db8:0:91::90');
  assert.ok((await entries(true)).some((x) => x.address === '2001:db8:0:91::90/128'), JSON.stringify(await entries(true)));

  for (const ip of ['203.0.113.90', '2001:db8:0:90::', '2001:db8:0:91::90']) {
    const r = await call('POST', '/api/ids/release', { ip, confirm: true });
    assert.equal(r.status, 200, r.text);
    assert.deepEqual(r.body.routers.map((x) => [x.name, x.error]), [['chr-ids', ''], ['chr-ids-rest', '']]);
  }
  assert.deepEqual((await entries()).filter((x) => x.address === '203.0.113.90'), []);
  assert.deepEqual((await entries(true)).filter((x) => x.address.startsWith('2001:db8:0:9')), []);
});

test('an entry already on the list is renewed, not doubled', { timeout: 120000 }, async () => {
  await asAdmin('PUT', '/ip/firewall/address-list', { list: 'mayak-blocklist', address: '203.0.113.91', timeout: '1h' });
  await attack('203.0.113.91');
  const same = (await entries()).filter((x) => x.address === '203.0.113.91');
  assert.equal(same.length, 1, JSON.stringify(same));
  assert.ok(seconds(same[0].timeout) > 71 * 3600, `renewed: ${same[0].timeout}`);
});

// a way to the CHR that can be cut: the router behind it is "switched off"
async function relay(to) {
  const open = new Set();
  const make = () => net.createServer((c) => {
    const up = net.connect(to, '127.0.0.1');
    for (const x of [c, up]) { open.add(x); x.on('close', () => { open.delete(x); c.destroy(); up.destroy(); }); x.on('error', () => {}); }
    c.pipe(up).pipe(c);
  });
  let server = make();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port: at } = server.address();
  return {
    port: at,
    cut: () => new Promise((r) => { server.close(r); for (const x of open) x.destroy(); }),
    mend: () => { server = make(); return new Promise((r, no) => { server.once('error', no); server.listen(at, '127.0.0.1', r); }); },
  };
}

test('routers that are off do not keep the others from blocking; what waited is written in one script when they are back (audit D1)', { timeout: 420000 }, async () => {
  const ways = { ssh: await relay(SSH_PORT), rest: await relay(HTTPS_PORT) };
  const far = {};
  const status = async (id) => (await call('GET', `/api/devices/${id}`)).body.status;
  const ips = ['203.0.113.95', '203.0.113.96', '2001:db8:0:95::'];
  const left = async () => [...await entries(), ...await entries(true)].filter((e) => ips.some((ip) => e.address === ip || e.address === `${ip}/64`));
  const drop = async (list) => { for (const e of list) await asAdmin('DELETE', `/${e.address.includes(':') ? 'ipv6' : 'ip'}/firewall/address-list/${encodeURIComponent(e['.id'])}`); };
  const rows = async (name) => Promise.all(ips.map(async (ip) => (await listed(ip))?.blocks.find((b) => b.name === name)?.error));
  try {
    for (const [method, way] of Object.entries(ways)) {
      const made = await call('POST', '/api/devices', { name: `chr-far-${method}`, host: '127.0.0.1', method, [method === 'ssh' ? 'sshPort' : 'apiPort']: way.port,
        username: 'mayak-ro', password: PASSWORD, writeUsername: 'mayak-rw', writePassword: PASSWORD });
      assert.equal(made.status, 201, made.text);
      far[method] = made.body.id;
      await allowWrites(srv.base, token, made.body.id);
      await waitFor(async () => (await status(made.body.id)) === 'online' || null, 60000, 500);
    }
    assert.equal((await call('POST', '/api/ids/routers', { deviceIds: Object.values(far), block: true, confirm: true })).status, 200);
    await Promise.all(Object.values(ways).map((w) => w.cut()));
    for (const id of Object.values(far)) await waitFor(async () => (await status(id)) === 'offline' || null, 60000, 500);

    for (const ip of ips) await realFailures(ip.endsWith('::') ? `${ip}1` : ip);
    await tcpSend(port, ...ips.flatMap((ip) => Array.from({ length: 5 }, () => cefFailure(ip.endsWith('::') ? `${ip}1` : ip, { host: 'chr-ids' }))));
    for (const ip of ips) {
      const o = await waitFor(async () => { const x = await listed(ip); return x && x.state === 'blocked' && x.blocks.length === 4 ? x : null; }, 60000, 500);
      for (const b of o.blocks) {
        if (b.name.startsWith('chr-far-')) assert.match(b.error, /^deferred: offline/, b.name);
        else assert.equal(b.error, '', b.name);
      }
    }
    assert.equal((await left()).length, 3);

    // back over SSH: all three from one script
    await drop(await left());
    await ways.ssh.mend();
    await waitFor(async () => (await rows('chr-far-ssh')).every((e) => e === '') || null, 100000, 500);
    const added = await left();
    assert.equal(added.length, 3, JSON.stringify(added));
    for (const e of added) assert.ok(seconds(e.timeout) > 70 * 3600, `${e.address}: ${e.timeout}`);

    // over REST: one is gone and added again, the others are renewed, none doubled
    await drop(added.slice(0, 1));
    await ways.rest.mend();
    await waitFor(async () => (await rows('chr-far-rest')).every((e) => e === '') || null, 100000, 500);
    assert.equal((await left()).length, 3, JSON.stringify(await left()));
    // the three, and the one of the test before: blocked already when these
    // routers were chosen, so they get it, too (queue 85, V9)
    assert.match((await call('GET', '/api/activity')).text, /4 address\(es\) that waited for this router are on its list now/);
    assert.deepEqual((await listed('203.0.113.91')).blocks.map((b) => [b.name, b.error]).sort(), ['chr-far-rest', 'chr-far-ssh', 'chr-ids', 'chr-ids-rest'].map((n) => [n, '']));
  } finally {
    for (const id of Object.values(far)) await call('DELETE', `/api/devices/${id}`);
    await Promise.all(Object.values(ways).map((w) => w.cut()));
  }
});

test('an address of the router\'s own interface is never blocked, though its log shows the failures (queue 85, V2)', { timeout: 180000 }, async () => {
  const own = '203.0.113.99';
  try {
    await realFailures(own, 5, { keep: true });
    await noPolls(call, chr['chr-ids'], false);
    const known = async () => JSON.stringify((await call('GET', `/api/devices/${chr['chr-ids']}`)).body.interfaces).includes(own);
    await waitFor(async () => (await known()) || null, 60000, 1000);
    await call('POST', '/api/ids/whitelist', { cidr: '198.51.99.0/24', note: 'has the addresses read again now, not in a minute' });
    await tcpSend(port, ...Array.from({ length: 5 }, () => cefFailure(own, { host: 'chr-ids' })), ...Array.from({ length: 5 }, () => cefFailure('203.0.113.98', { host: 'chr-ids' })));
    await waitFor(() => listed('203.0.113.98').then((o) => o || null), 30000, 500); // a stranger, after it
    assert.equal(await listed(own), undefined);
    assert.deepEqual((await entries()).filter((e) => e.address === own), []);
  } finally {
    await forgetAttackers();
  }
});
