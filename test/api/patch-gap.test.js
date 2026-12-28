// The vendor patch gap (SPEC M9.2): the security fixes MikroTik released in a
// router's branch after its version, read from the release notes (here a
// local stand-in for MikroTik's upgrade server, so no test reaches the
// internet). The Security page lists the routers RouterOS flagged first, then
// the gap; the notes of the newer versions are fetched again at each check,
// so a changelog edited after release is noticed; the webhooks hear
// security.patch for what is news — not for what a branch's first walk finds.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

// the demo fleet runs 7.24.4, 7.24.1, 7.23.5 and 7.23.4 (text written for the test)
const changelog = {
  '7.24.2': '*) ssh - fixed a crash on a crafted packet (CVE-2026-41111);\n*) wifi - improved roaming;\n',
  '7.24.3': '!) bgp - sessions reset once after the upgrade;\n*) wifi - improved roaming;\n',
  '7.24.4': '*) winbox - faster tables;\n',
  '7.23.5': '*) system - fixed a vulnerability in the web server;\n*) dns - faster cache;\n',
};
const notes = (v) => `What's new in ${v} (2026-Sep-16 11:32):\n\n${changelog[v]}`;
const newest = { stable: '7.24.4 1789558341', 'long-term': '7.23.5 1789561155' };
const hits = [];
const got = [];
let feedSrv;
let recv;
let ENV;
let srv;
let root;
let ackedGap; // SPEC M17.3: acknowledged until a newer release

before(async () => {
  feedSrv = http_.createServer((req, res) => {
    hits.push(req.url);
    const m = /^\/routeros\/(?:NEWESTa7\.(.+)|(.+)\/CHANGELOG)$/.exec(req.url);
    if (m && m[1] && newest[m[1]]) { res.end(`${newest[m[1]]}\n`); return; }
    if (m && m[2] && changelog[m[2]]) { res.end(notes(m[2])); return; }
    res.statusCode = 404;
    res.end('not found');
  });
  await new Promise((r) => feedSrv.listen(0, '127.0.0.1', r));
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  ENV = { MONITOR_INTERVAL_MS: '1000', ROUTEROS_FEED: '', // default on; switchable in Settings
    ROUTEROS_FEED_URL: `http://127.0.0.1:${feedSrv.address().port}/routeros` };
  srv = await startServer(ENV);
  root = await adminToken(srv.base);
  const hook = await call('POST', '/api/webhooks', root, { name: 'patches', format: 'json', url: `http://127.0.0.1:${recv.address().port}/patches`, events: ['security.patch'] });
  assert.equal(hook.status, 201, hook.text);
  // a router RouterOS flagged, in HQ: first on the Security page
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: 'pg-flagged', host: '10.88.0.1', enabled: false, siteId: hq, tags: ['sim-flagged'], username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name: 'pg-flagged', host: hostFor(made.body.id, 88, writable), enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
  createUser(srv, { username: 'pg-north', password: 'North-View-Pass-1', role: 'viewer', sites: ['BRANCH-NORTH'] });
});
after(async () => { await srv.stop(); feedSrv.close(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const fleet = async () => (await call('GET', '/api/devices', root)).body.filter((d) => d.enabled && d.routeros);
const security = async (token = root) => {
  const r = await call('GET', '/api/security', token);
  assert.equal(r.status, 200, r.text);
  return r.body;
};
const fixesOf = (view, version) => {
  const rows = view.patchGap.filter((g) => g.installed === version);
  return rows.length ? rows[0].fixes.map((f) => f.version) : [];
};

test('the gap per router: security fixes of its branch only; flagged routers first; scoped', { timeout: 60000 }, async () => {
  await waitFor(async () => {
    const list = await fleet();
    return list.length >= 8 && list.some((d) => d.name === 'pg-flagged' && d.device_flagged === true) ? list : null;
  }, 20000, 300);
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 200);
  const view = await waitFor(async () => {
    const v = await security();
    return fixesOf(v, '7.24.1').length && fixesOf(v, '7.23.4').length ? v : null;
  }, 20000, 300);

  assert.deepEqual(fixesOf(view, '7.24.1'), ['7.24.2'], '7.24.3 has "!)" only, 7.24.4 nothing about security');
  assert.deepEqual(fixesOf(view, '7.23.4'), ['7.23.5'], 'the 7.23 branch: its own fixes, not 7.24\'s');
  assert.deepEqual(fixesOf(view, '7.24.4'), [], 'the newest of its branch');
  assert.deepEqual(fixesOf(view, '7.23.5'), []);
  const fix = view.patchGap.find((g) => g.installed === '7.24.1').fixes[0];
  assert.deepEqual([fix.date, fix.lines.length, fix.lines[0].component, fix.lines[0].cves], ['2026-Sep-16 11:32', 1, 'ssh', ['CVE-2026-41111']]);
  assert.equal(fix.editedAt, undefined, 'never edited');
  assert.ok(view.patchGap.every((g) => g.branch === g.installed.split('.').slice(0, 2).join('.')));
  const behind = (await fleet()).filter((d) => ['7.24.1', '7.23.4'].includes(d.routeros)).map((d) => d.name).sort();
  assert.deepEqual(view.patchGap.map((g) => g.name).sort(), behind, 'every router behind, no other');
  assert.deepEqual(view.flagged.map((d) => [d.name, d.site]), [['pg-flagged', 'HQ']]);

  // the Upgrades page counts the same fixes
  const rows = (await call('GET', '/api/upgrades', root)).body.devices;
  for (const d of rows.filter((x) => x.installed)) {
    assert.equal(d.securityFixes, ['7.24.1', '7.23.4'].includes(d.installed) ? 1 : 0, `${d.name} ${d.installed}`);
  }

  // a viewer of one site sees that site's routers only
  const north = (await login(srv.base, 'pg-north', 'North-View-Pass-1')).accessToken;
  const theirs = await security(north);
  assert.ok(theirs.patchGap.length > 0 && theirs.patchGap.every((g) => g.site === 'BRANCH-NORTH'), JSON.stringify(theirs.patchGap.map((g) => g.site)));
  assert.deepEqual(theirs.flagged, [], 'the flagged router is in HQ');
  assert.equal((await call('GET', '/api/security?x=1', root)).status, 400, 'strict query');
  assert.equal((await call('GET', '/api/security')).status, 401);

  await waitFor(async () => (await security()).feed.lastScan || null, 10000, 100);
  await new Promise((r) => setTimeout(r, 500)); // a delivery on its way
  assert.deepEqual(got, [], 'a first walk of a branch tells nothing: that is the gap above, not news');

  // acknowledged until a newer release (SPEC M17.3): gone until MikroTik ships another fix
  const one = view.patchGap.find((g) => g.installed === '7.24.1');
  const ackd = await call('POST', '/api/acks', root, { kind: 'patch-gap', deviceIds: [one.id], reason: 'waits for the window', untilRelease: true });
  assert.equal(ackd.status, 200, ackd.text);
  const a = ackd.body.find((x) => x.deviceId === one.id);
  assert.deepEqual([a.release, a.until], ['7.24.2', null]);
  assert.ok(!(await security()).patchGap.some((g) => g.id === one.id), 'an acknowledged gap is still listed');
  assert.ok((await security()).acknowledged.some((x) => x.kind === 'patch-gap' && x.deviceId === one.id));
  ackedGap = one.id;
});

test('an edited changelog and a new release: noticed at the next check, told to the webhooks once', { timeout: 60000 }, async () => {
  changelog['7.24.3'] += '*) dns - fixed a denial-of-service with long names;\n'; // MikroTik edits the published notes
  changelog['7.24.5'] = '*) ipsec - fixed a crash on a crafted proposal (CVE-2026-45555);\n';
  newest.stable = '7.24.5 1790000000';
  const before = hits.length;
  // a user's check waits a minute after the last one: a restart starts the count again
  await srv.stop({ keepData: true });
  srv = await startServer(ENV, { dataDir: srv.dataDir });
  root = (await login(srv.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
  await waitFor(async () => ((await fleet()).length >= 8) || null, 20000, 300);
  const scanned = (await security()).feed.lastScan;
  assert.ok(scanned, 'the last scan is remembered over a restart');
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 200);
  await waitFor(async () => (await security()).feed.lastScan !== scanned || null, 20000, 100);
  await waitFor(() => got.length >= 2 || null, 10000, 100);
  await new Promise((r) => setTimeout(r, 500)); // nothing more on its way

  const on = (await fleet()).reduce((m, d) => ({ ...m, [d.routeros]: (m[d.routeros] || 0) + 1 }), {});
  const told = got.map((b) => [b.event, b.data.version, b.data.branch, b.data.lines, b.data.routers]).sort();
  assert.deepEqual(told, [
    ['security.patch', '7.24.3', '7.24', 1, on['7.24.1']],
    ['security.patch', '7.24.5', '7.24', 1, on['7.24.1'] + on['7.24.4']],
  ], 'the edited version and the new one; nothing again for 7.24.2 or 7.23.5');
  assert.match(got.find((b) => b.data.version === '7.24.5').summary, /^RouterOS 7\.24\.5 has 1 security line\(s\) for branch 7\.24; \d+ router\(s\) run an older 7\.24$/);
  assert.ok(got.every((b) => !JSON.stringify(b).includes('"device"')), 'counts only: no router names');

  const view = await security();
  assert.ok(view.patchGap.some((g) => g.id === ackedGap), 'acknowledged until a newer release: 7.24.5 brings it back (M17.3)');
  assert.deepEqual(fixesOf(view, '7.24.1'), ['7.24.2', '7.24.3', '7.24.5']);
  assert.deepEqual(fixesOf(view, '7.24.4'), ['7.24.5']);
  const edited = view.patchGap.find((g) => g.installed === '7.24.1').fixes;
  assert.ok(edited.find((f) => f.version === '7.24.3').editedAt > 0, 'the edit is shown');
  // SPEC M17.9: the line that came with the edit is marked, with when the notes were first fetched
  const f243 = edited.find((f) => f.version === '7.24.3');
  assert.ok(f243.firstSeen > 0 && f243.firstSeen <= f243.editedAt, JSON.stringify(f243));
  assert.deepEqual(f243.lines.map((l) => [l.component, l.edited === true]), [['dns', true]]);
  assert.equal(f243.before, undefined, 'no security line of the first text changed');
  assert.ok(edited.find((f) => f.version === '7.24.2').lines.every((l) => !l.edited), 'an unedited version marks nothing');
  assert.equal(edited.find((f) => f.version === '7.24.2').editedAt, undefined, 'the same text again is no edit');
  const lines = { '7.24.1': 3, '7.24.4': 1, '7.24.5': 0, '7.23.4': 1, '7.23.5': 0 };
  for (const d of (await call('GET', '/api/upgrades', root)).body.devices.filter((x) => x.installed))
    assert.equal(d.securityFixes, lines[d.installed], `Upgrades counts the security lines: ${d.name} ${d.installed}`);
  for (const v of ['7.24.2', '7.24.3', '7.24.4', '7.23.5'])
    assert.ok(hits.slice(before).includes(`/routeros/${v}/CHANGELOG`), `${v} fetched again`);
  assert.ok(hits.slice(before).every((u) => /^\/routeros\/(NEWESTa7\.|[\d.a-z]+\/CHANGELOG)/.test(u)), `only versions and notes are asked: ${hits.slice(before)}`);
});

test('the feed switched off: the gap stays readable, nothing is asked', async () => {
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'updates.feed': 'off' } })).status, 200);
  const before = hits.length;
  const view = await security();
  assert.deepEqual(fixesOf(view, '7.24.1'), ['7.24.2', '7.24.3', '7.24.5']);
  assert.equal(view.feed.enabled, false);
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 409);
  assert.equal(hits.length, before, 'a request went out with the feed off');
});
