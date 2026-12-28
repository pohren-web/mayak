// Login attacks, auto mode (SPEC M9.4, ADR-0008): a new offender goes onto
// the address-list mayak-blocklist of the routers that opted in — through the
// path of every write (ADR-0005), on the simulator here (test/chr for a real
// RouterOS). The router safety list: admins only, routers they see and that
// take writes, a confirmation for switching on (routers and the mode), the
// activity log, the safety stop of new blocks per hour, release by hand.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { syslogPort, udpSend, tcpSend, cefFailure, cefLogin, watched } from '../helpers/syslog.js';
import { hostFor, writable, readOnly } from '../helpers/mock.js';

let srv;
let root;
let port;
let recv;
const got = [];
const lab = {};
let marks = 0;

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  for (let attempt = 1; ; attempt++) {
    port = await syslogPort();
    srv = await startServer({ SYSLOG_PORT: String(port), MONITOR_INTERVAL_MS: '1000' });
    root = await adminToken(srv.base);
    if ((await call('GET', '/api/logs/receiver', root)).body.status.udp === 'listening' || attempt === 3) break;
    await srv.stop();
  }
  const hook = await call('POST', '/api/webhooks', root, { name: 'blocks', format: 'json', url: `http://127.0.0.1:${recv.address().port}/ids`, events: ['ids.detected', 'ids.paused'] });
  assert.equal(hook.status, 201, hook.text);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  // the router whose syslog shows the attacks (attributed by the sender's address)
  const src = await call('POST', '/api/devices', root, { name: 'blk-src', host: '127.0.0.1', siteId: hq, username: 'mayak-watch', password: 'Stored-Pass-1' });
  assert.equal(src.status, 201, src.text);
  // routers that may block: one that takes writes, one whose account is read-only, one that never answers
  for (const [name, want] of [['blk-a', writable], ['blk-ro', readOnly], ['blk-dead', (s) => s % 17 === 0]]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.93.0.1', enabled: false, siteId: hq, username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host: hostFor(made.body.id, 93, want), enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
    await allowWrites(srv.base, root, made.body.id);
    lab[name] = made.body.id;
  }
  await waitFor(async () => ((await call('GET', `/api/devices/${lab['blk-ro']}`, root)).body.read_only === true) || null, 20000, 300);
  createUser(srv, { username: 'blk-op', password: 'Operator-Pass-12', role: 'operator', sites: [] });
  createUser(srv, { username: 'blk-north', password: 'North-Admin-Pass-1', role: 'admin', sites: ['BRANCH-NORTH'] });
});
after(async () => { await srv.stop(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const overview = async () => (await call('GET', '/api/ids', root)).body;
const listed = async (ip) => (await overview()).offenders.find((o) => o.ip === ip);
// the attack as the router reports it: CEF events over TCP from its management
// address (only that may block: REVIEW S3, ADR-0011); udp: the plain format over UDP
async function attack(ip, n = 5, { udp = false } = {}) {
  const lines = Array.from({ length: n }, () => (udp ? `<10>system,error,critical login failure for user admin from ${ip} via ssh` : cefFailure(ip)));
  const mark = `blk-mark-${++marks}`;
  if (udp) {
    for (const l of lines) await udpSend(port, l);
    await udpSend(port, `<30>system,info ${mark}`);
  } else {
    await tcpSend(port, ...lines, `<30>system,info ${mark}`);
  }
  await watched(port, mark, async (q) => (await call('GET', `/api/logs?q=${q}`, root)).body.rows.length || null);
}
const activity = async () => (await call('GET', '/api/activity', root)).text;
// the default safety stop (attack review A14): 2 new blocks an hour for every
// router Mayak logs in to, at least 20, at most 240
const autoLimit = async () => {
  const list = (await call('GET', '/api/devices', root)).body;
  return Math.min(240, Math.max(20, 2 * (list.devices || list.rows || list).filter((d) => d.method !== 'snmp').length));
};

test('choosing the routers that block: admins, routers they see, routers that take writes, confirmed', async () => {
  const op = (await login(srv.base, 'blk-op', 'Operator-Pass-12')).accessToken;
  const north = (await login(srv.base, 'blk-north', 'North-Admin-Pass-1')).accessToken;
  const ids = [lab['blk-a'], lab['blk-dead']];
  assert.equal((await call('POST', '/api/ids/routers', op, { deviceIds: ids, block: true, confirm: true })).status, 403, 'an operator');
  assert.equal((await call('POST', '/api/ids/routers', north, { deviceIds: ids, block: true, confirm: true })).status, 404, 'another site\'s admin: not found');
  assert.equal((await call('POST', '/api/ids/routers', root, { deviceIds: ids, block: true })).status, 400, 'no confirmation');
  assert.equal((await call('POST', '/api/ids/routers', root, { deviceIds: [], block: true, confirm: true })).status, 400);
  const ro = await call('POST', '/api/ids/routers', root, { deviceIds: [lab['blk-ro']], block: true, confirm: true });
  assert.equal(ro.status, 409, 'a read-only account cannot write the list');
  assert.match(ro.body.error, /read-only: give it an account for changes/);
  const ok = await call('POST', '/api/ids/routers', root, { deviceIds: ids, block: true, confirm: true });
  assert.equal(ok.status, 200, ok.text);
  const v = await overview();
  assert.deepEqual(v.blocking.map((d) => [d.name, d.why || '']), [['blk-a', ''], ['blk-dead', '']]);
  // the safety stop is worked out from the number of routers unless a number is set (attack review A14)
  assert.deepEqual([v.list, v.maxPerHour, v.maxPerHourAuto, v.canChooseRouters], ['mayak-blocklist', await autoLimit(), true, true]);
  assert.match(await activity(), /ids-block-on/);
});

test('an API key never steers blocking: not the routers, not the mode or its limits, not a release (REVIEW R3)', async () => {
  const key = (await call('POST', '/api/keys', root, { name: 'blk-key', role: 'admin' })).body.key;
  assert.ok(key);
  const withKey = (method, url, body) => http(srv.base, method, url, { headers: { 'X-API-Key': key }, body });
  assert.equal((await withKey('POST', '/api/ids/routers', { deviceIds: [lab['blk-a']], block: true, confirm: true })).status, 403, 'routers chosen with a key');
  assert.equal((await withKey('POST', '/api/ids/routers', { deviceIds: [lab['blk-a']], block: false })).status, 403, 'routers switched off with a key');
  assert.equal((await withKey('POST', '/api/ids/release', { ip: '203.0.113.79', confirm: true })).status, 403, 'released with a key');
  for (const values of [{ 'ids.mode': 'auto' }, { 'ids.max_per_hour': 1000 }, { 'ids.timeout': 720 }]) {
    const r = await withKey('PUT', '/api/settings', { values, confirm: true });
    assert.equal(r.status, 403, `${JSON.stringify(values)} with a key: ${r.text}`);
  }
  assert.notEqual((await overview()).mode, 'auto');
  // a setting that does not touch the routers still may be changed with a key
  assert.equal((await withKey('PUT', '/api/settings', { values: { 'alerts.samples': 3 } })).status, 200);
});

test('an API key never resets what steers the blocking either: DELETE is refused like PUT (attack review A12)', async () => {
  const key = (await call('POST', '/api/keys', root, { name: 'blk-reset-key', role: 'admin' })).body.key;
  assert.ok(key);
  const withKey = (method, url, body) => http(srv.base, method, url, { headers: { 'X-API-Key': key }, body });
  const tuned = { 'ids.threshold': 50, 'ids.max_per_hour': 3, 'ids.window': 30, 'ids.timeout': 24 };
  assert.equal((await call('PUT', '/api/settings', root, { values: tuned })).status, 200);
  try {
    for (const k of [...Object.keys(tuned), 'ids.mode', 'ids.denied']) {
      const r = await withKey('DELETE', `/api/settings/${k}`);
      assert.equal(r.status, 403, `${k} reset with a key`);
      assert.match(r.body.error, /API key/);
    }
    const v = await overview();
    assert.deepEqual([v.threshold, v.maxPerHour, v.windowMinutes, v.timeoutHours], [50, 3, 30, 24], 'a key reset the limits of the blocking');
    assert.doesNotMatch(await activity(), /ids\.(threshold|max_per_hour|window|timeout): \d+ -> \d+ \(default\)/);
    // a setting that does not touch the routers still may be reset with a key
    assert.equal((await withKey('DELETE', '/api/settings/alerts.samples')).status, 200);
  } finally {
    // signed in, the same reset is allowed: the next tests count with the defaults
    for (const k of Object.keys(tuned)) assert.equal((await call('DELETE', `/api/settings/${k}`, root)).status, 200);
  }
  const v = await overview();
  assert.deepEqual([v.threshold, v.maxPerHour, v.maxPerHourAuto], [5, await autoLimit(), true]);
});

test('auto mode needs a confirmation; then a new offender is blocked on the routers that opted in', { timeout: 60000 }, async () => {
  const no = await call('PUT', '/api/settings', root, { values: { 'ids.mode': 'auto' } });
  assert.equal(no.status, 400);
  assert.match(no.body.error, /needs a confirmation/);
  // REVIEW R5: never without a whitelist, never before Mayak's own address is known
  const empty = await call('PUT', '/api/settings', root, { values: { 'ids.mode': 'auto' }, confirm: true });
  assert.equal(empty.status, 409, empty.text);
  assert.match(empty.body.error, /whitelist/);
  const wl = await call('POST', '/api/ids/whitelist', root, { cidr: '198.51.100.0/24', note: 'office' });
  assert.equal(wl.status, 201, wl.text);
  const unknown = await call('PUT', '/api/settings', root, { values: { 'ids.mode': 'auto' }, confirm: true });
  assert.equal(unknown.status, 409, unknown.text);
  assert.match(unknown.body.error, /own address/);
  // the router logs Mayak's own login (it polls blk-src as mayak-watch over SSH)
  await tcpSend(port, cefLogin('mayak-watch', '192.0.2.200'));
  await waitFor(async () => ((await overview()).learned.includes('192.0.2.200')) || null, 15000, 300);
  assert.equal((await overview()).mode, 'audit');
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'ids.mode': 'auto' }, confirm: true })).status, 200);

  await attack('203.0.113.80');
  const o = await waitFor(async () => { const x = await listed('203.0.113.80'); return x && x.blocks.length === 2 ? x : null; }, 20000, 300);
  assert.deepEqual(o.blocks.map((b) => [b.name, b.action, b.error === '' ? 'done' : b.error]), [['blk-a', 'block', 'done'], ['blk-dead', 'block', 'deferred: offline at its last poll; written when it answers again']]);
  await waitFor(async () => ((await listed('203.0.113.80')).state === 'blocked') || null, 15000, 300);
  assert.match(await activity(), /ids-block.*203\.0\.113\.80|203\.0\.113\.80.*blocked on 1 of 2 routers/s);
});

test('auto mode: the same attack over UDP is listed, never blocked - a datagram\'s source can be forged (REVIEW S3)', { timeout: 60000 }, async () => {
  assert.equal((await overview()).mode, 'auto');
  await attack('203.0.113.90', 5, { udp: true });
  const o = await waitFor(async () => (await listed('203.0.113.90')) || null, 15000, 300);
  await new Promise((r) => setTimeout(r, 2000)); // a block, if any, would be queued by now
  const x = await listed('203.0.113.90');
  assert.equal(x.state, 'detected', JSON.stringify(x));
  assert.deepEqual(x.blocks, [], 'nothing written to the routers');
  assert.ok(o.failures >= 5);
});

test('release by hand: admins of all sites, confirmed; off the routers and off the list', async () => {
  const north = (await login(srv.base, 'blk-north', 'North-Admin-Pass-1')).accessToken;
  assert.equal((await call('POST', '/api/ids/release', north, { ip: '203.0.113.80', confirm: true })).status, 403);
  assert.equal((await call('POST', '/api/ids/release', root, { ip: '203.0.113.80' })).status, 400);
  assert.equal((await call('POST', '/api/ids/release', root, { ip: 'x', confirm: true })).status, 400);
  const r = await call('POST', '/api/ids/release', root, { ip: '203.0.113.80', confirm: true });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.body.routers.map((x) => [x.name, x.error]), [['blk-a', ''], ['blk-dead', 'deferred: offline at its last poll; written when it answers again']]);
  const o = await listed('203.0.113.80');
  assert.deepEqual([o.state, o.active], ['released', false]);
  assert.deepEqual(o.blocks.map((b) => [b.name, b.action]), [['blk-a', 'release'], ['blk-dead', 'release']]);
  assert.match(await activity(), /ids-release/);
});

test('the safety stop: more new blocks within an hour than allowed switch back to audit, and say so', { timeout: 60000 }, async () => {
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'ids.max_per_hour': 1 } })).status, 200);
  await attack('203.0.113.81'); // the second block this hour: one too many
  await waitFor(async () => ((await overview()).mode === 'audit') || null, 20000, 300);
  const o = await listed('203.0.113.81');
  assert.equal(o.state, 'detected', 'listed, not blocked');
  assert.deepEqual(o.blocks, []);
  await waitFor(() => got.some((g) => g.event === 'ids.paused') || null, 10000, 200);
  assert.match(got.find((g) => g.event === 'ids.paused').summary, /more than 1 new blocks within an hour/);
  assert.match(await activity(), /ids-paused/);

  // switched off for a router: no longer blocks
  assert.equal((await call('POST', '/api/ids/routers', root, { deviceIds: [lab['blk-dead']], block: false })).status, 200, 'switching off needs no confirmation');
  assert.deepEqual((await overview()).blocking.map((d) => d.name), ['blk-a']);
});

test('switching a router off, or pausing it, never leaves its blocks behind (REVIEW R4)', { timeout: 90000 }, async () => {
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'ids.max_per_hour': 20 } })).status, 200);
  const wl = await call('POST', '/api/ids/whitelist', root, { cidr: '198.51.100.0/24', note: 'office' }); // auto mode needs one (REVIEW R5)
  assert.ok([201, 409].includes(wl.status), wl.text);
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'ids.mode': 'auto' }, confirm: true })).status, 200);
  const on = (ip) => async () => {
    const o = await listed(ip);
    return o && o.blocks.some((b) => b.deviceId === lab['blk-a'] && b.action === 'block' && b.error === '') ? o : null;
  };
  const off = (ip) => async () => {
    const o = await listed(ip);
    return o && o.blocks.some((b) => b.deviceId === lab['blk-a'] && b.action === 'release' && b.error === '') ? o : null;
  };

  // switched off from blocking: what it blocked comes off it
  await attack('203.0.113.83');
  await waitFor(on('203.0.113.83'), 20000, 300);
  assert.equal((await call('POST', '/api/ids/routers', root, { deviceIds: [lab['blk-a']], block: false })).status, 200);
  await waitFor(off('203.0.113.83'), 20000, 300);
  assert.match(await activity(), /ids-release/);

  // a release by hand while it is paused: done as soon as the pause ends
  assert.equal((await call('POST', '/api/ids/routers', root, { deviceIds: [lab['blk-a']], block: true, confirm: true })).status, 200);
  await attack('203.0.113.84');
  await waitFor(on('203.0.113.84'), 20000, 300);
  assert.equal((await call('POST', `/api/devices/${lab['blk-a']}/pause`, root, { seconds: 0 })).status, 200);
  const r = await call('POST', '/api/ids/release', root, { ip: '203.0.113.84', confirm: true });
  assert.equal(r.status, 200, r.text);
  const a = r.body.routers.find((x) => x.deviceId === lab['blk-a']);
  assert.ok(a, 'the paused router that holds the block was left out of the release');
  assert.match(a.error, /skipped/);
  assert.equal((await call('POST', `/api/devices/${lab['blk-a']}/resume`, root)).status, 200);
  await waitFor(off('203.0.113.84'), 20000, 300);
});
