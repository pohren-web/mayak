// Known vulnerabilities (SPEC M9.1): the CVEs NVD lists for MikroTik RouterOS,
// matched by version range to the routers that run RouterOS 7. Here a local
// stand-in for the NVD API serves ten real records (test/fixtures/nvd), so
// no test reaches NVD. The Security page, the device's card, the "N CVE"
// badge, the High/Critical count; the refresh button; cve.new for a CVE
// first seen after the first pull.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD, ROOT } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

const page = JSON.parse(fs.readFileSync(`${ROOT}/test/fixtures/nvd/routeros-2026-10-01.json`, 'utf8'));
const records = [...page.vulnerabilities];
// a record written for the test, in NVD's layout
const made = (id, range, published = '2026-09-30T10:00:00.000') => ({ cve: {
  id, sourceIdentifier: 'test', published, lastModified: published, vulnStatus: 'Analyzed',
  descriptions: [{ lang: 'en', value: `A test vulnerability ${id}.` }],
  metrics: { cvssMetricV31: [{ source: 'nvd@nist.gov', type: 'Primary', cvssData: { version: '3.1', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', baseScore: 9.8, baseSeverity: 'CRITICAL' } }] },
  configurations: [{ nodes: [{ operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*', ...range }] }] }],
  references: [{ url: `https://example.org/${id}`, source: 'test' }],
} });
const asked = [];
const got = [];
let nvd;
let recv;
let ENV;
let srv;
let root;

before(async () => {
  nvd = http_.createServer((req, res) => {
    asked.push(req.url);
    const q = new URL(req.url, 'http://x').searchParams;
    if (q.get('virtualMatchString') !== 'cpe:2.3:o:mikrotik:routeros') { res.statusCode = 400; res.end(); return; }
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ ...page, resultsPerPage: records.length, totalResults: records.length, vulnerabilities: records }));
  });
  await new Promise((r) => nvd.listen(0, '127.0.0.1', r));
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  ENV = { MONITOR_INTERVAL_MS: '1000', NVD_FEED: '', // default on; switchable in Settings
    NVD_FEED_URL: `http://127.0.0.1:${nvd.address().port}/rest/json/cves/2.0` };
  srv = await startServer(ENV);
  root = await adminToken(srv.base);
  const hook = await call('POST', '/api/webhooks', root, { name: 'cves', format: 'json', url: `http://127.0.0.1:${recv.address().port}/cves`, events: ['cve.new'] });
  assert.equal(hook.status, 201, hook.text);
  createUser(srv, { username: 'cv-north', password: 'North-View-Pass-1', role: 'viewer', sites: ['BRANCH-NORTH'] });
  await waitFor(async () => ((await fleet()).length >= 8) || null, 20000, 300);
});
after(async () => { await srv.stop(); nvd.close(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const fleet = async () => (await call('GET', '/api/devices', root)).body.filter((d) => d.enabled && d.routeros);
const security = async (token = root, q = '') => {
  const r = await call('GET', `/api/security${q}`, token);
  assert.equal(r.status, 200, r.text);
  return r.body;
};
const on = (list, ...versions) => list.filter((d) => versions.includes(d.routeros)).map((d) => d.name).sort();

test('nothing before the first pull; the refresh asks NVD for RouterOS only — operators and up', async () => {
  const v = await security();
  assert.deepEqual(v.cves, []);
  assert.equal(v.cveFeed.enabled, true);
  assert.equal(v.cveFeed.lastSync, null);
  assert.deepEqual(asked, [], 'no pull at the start (the first comes two minutes later)');

  const viewer = (await login(srv.base, 'cv-north', 'North-View-Pass-1')).accessToken;
  assert.equal((await call('POST', '/api/security/refresh', viewer)).status, 403);
  const r = await call('POST', '/api/security/refresh', root);
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.body, { cves: 'checked', versions: 'off' });
  assert.equal(asked.length, 1);
  const q = new URL(asked[0], 'http://x').searchParams;
  assert.deepEqual([...q.keys()].sort(), ['resultsPerPage', 'startIndex', 'virtualMatchString'], 'only the product is asked: nothing about the routers');
  assert.equal((await call('POST', '/api/security/refresh', root)).body.cves, 'too soon');
  assert.match((await call('GET', '/api/activity', root)).text, /security-refresh/);
});

test('the CVEs of RouterOS 7, most severe first, each with the routers that run an affected version', async () => {
  const v = await security();
  assert.deepEqual(v.cves.map((c) => c.id), ['CVE-2026-67278', 'CVE-2026-67276', 'CVE-2025-6443', 'CVE-2022-45313', 'CVE-2020-11881', 'CVE-2024-54772'],
    'RouterOS 6 only, "all versions" and other products are left out');
  const c = v.cves[0];
  assert.deepEqual([c.severity, c.score, c.cvss, c.scoreBy], ['CRITICAL', 9.1, '3.1', 'nvd@nist.gov'], 'NVD\'s own score, not the reporter\'s 4.0');
  assert.deepEqual(c.rangeText, ['7.0 ≤ v < 7.23.6', '7.24 ≤ v < 7.24.3']);
  assert.ok(c.description.startsWith('MikroTik RouterOS accepts malformed RSA') && c.refs.length === 6);
  const list = await fleet();
  assert.deepEqual(c.devices.map((d) => d.name).sort(), on(list, '7.23.4', '7.23.5', '7.24.1'));
  assert.deepEqual(v.cves[1].devices.map((d) => d.name).sort(), on(list, '7.24.1'), '7.23.4 is past 7.9 ≤ v < 7.23.4');
  assert.ok(v.cves.slice(2).every((x) => x.devices.length === 0), 'older ranges: nobody');
  assert.equal(v.cveFeed.count, 6);
  assert.ok(v.cveFeed.lastSync);

  // the badge: in the lists, on the device, and the High/Critical count of the dashboard
  for (const d of list) {
    const want = { '7.24.1': [2, 'CRITICAL'], '7.23.4': [1, 'CRITICAL'], '7.23.5': [1, 'CRITICAL'], '7.24.4': [0, undefined] }[d.routeros];
    assert.deepEqual([d.cves, d.cve_max], want, `${d.name} ${d.routeros}`);
  }
  const dash = (await call('GET', '/api/dashboard', root)).body;
  assert.equal(dash.summary.cveHigh, on(list, '7.23.4', '7.23.5', '7.24.1').length);
  assert.equal(dash.grouped.flatMap((g) => g.devices).find((d) => d.routeros === '7.24.1').cves, 2);
  const one = list.find((d) => d.routeros === '7.24.1');
  assert.equal((await call('GET', `/api/devices/${one.id}`, root)).body.cves, 2);

  // the device's card: only its CVEs
  const card = await security(root, `?device=${one.id}`);
  assert.deepEqual(card.cves.map((x) => [x.id, x.devices.map((d) => d.id)]), [['CVE-2026-67278', [one.id]], ['CVE-2026-67276', [one.id]]]);
  assert.equal((await call('GET', '/api/security?device=x', root)).status, 400);
  assert.equal((await call('GET', '/api/security?device=999999', root)).status, 404);
});

// SPEC M16.13: the fleet register names the open CVEs by id, per device; a
// scoped user gets only their devices.
test('fleet register (CSV): open CVEs by id, "none open" with the version', async () => {
  const csv = await call('GET', '/api/devices/register.csv', root);
  assert.equal(csv.status, 200, csv.text);
  const rows = csv.text.trim().split(/\r?\n/).map((l) => l.split(','));
  const col = (name) => rows[0].indexOf(name);
  const list = await fleet();
  assert.equal(rows.length - 1, list.length);
  for (const d of list.filter((x) => x.routeros)) {
    const row = rows.find((r) => r[col('name')] === d.name);
    const want = { '7.24.1': 'open: CVE-2026-67276 CVE-2026-67278', '7.23.4': 'open: CVE-2026-67278', '7.23.5': 'open: CVE-2026-67278', '7.24.4': 'none open (7.24.4)' }[d.routeros];
    assert.equal(row[col('cve_status')], want, `${d.name} ${d.routeros}`);
    assert.equal(row[col('routeros')], d.routeros);
  }
  const viewer = (await login(srv.base, 'cv-north', 'North-View-Pass-1')).accessToken;
  const own = (await call('GET', '/api/devices/register.csv', viewer)).text.trim().split(/\r?\n/).slice(1);
  assert.ok(own.length > 0 && own.every((l) => l.includes('BRANCH-NORTH')), 'a scoped user got another site');
});

test('a viewer of one site: the same CVEs, only their routers; another site\'s router is not found', async () => {
  const viewer = (await login(srv.base, 'cv-north', 'North-View-Pass-1')).accessToken;
  const v = await security(viewer);
  assert.equal(v.cves.length, 6);
  assert.ok(v.cves.flatMap((c) => c.devices).every((d) => d.site === 'BRANCH-NORTH'));
  assert.ok(v.cves[0].devices.length > 0, 'BRANCH-NORTH runs 7.23.4');
  const other = (await fleet()).find((d) => d.site_id !== null && !v.cves[0].devices.some((x) => x.id === d.id) && d.routeros === '7.24.1');
  assert.equal((await call('GET', `/api/security?device=${other.id}`, viewer)).status, 404);
});

// SPEC M16.9: a MikroTik neighbour that is no device here is known only by
// the version its neighbour table entry reports; its CVEs are not lost.
test('routers that are no device here: their CVEs by the version they report, only those the user\'s routers see', { timeout: 30000 }, async () => {
  const want = { '7.24.1': ['CVE-2026-67278', 'CVE-2026-67276'], '7.23.4': ['CVE-2026-67278'], '7.23.5': ['CVE-2026-67278'] };
  const neighbours = await waitFor(async () => {
    const r = await call('GET', '/api/discovery/neighbours', root);
    assert.equal(r.status, 200, r.text);
    return r.body.neighbours.some((n) => want[(n.version || '').split(' ')[0]]) ? r.body.neighbours : null;
  }, 20000, 300);
  const v = await security();
  const ver = (n) => (n.version || '').split(' ')[0];
  const hit = neighbours.filter((n) => n.mikrotik && want[ver(n)]);
  assert.ok(hit.length > 0);
  // as RouterOS 7.24 announces itself on a real fleet: no platform, the build time after the channel
  const bare = neighbours.filter((n) => Number(n.identity.split('-')[1]) % 3 === 0);
  assert.ok(bare.length > 0 && bare.every((n) => n.platform === undefined && n.mikrotik && /^\d+\.\d+(\.\d+)?( \([a-z-]+\))?$/.test(n.version)), JSON.stringify(bare));
  assert.ok(bare.some((n) => !n.version.includes('(')), 'one without a channel (RouterOS 7.25)');
  assert.ok(bare.some((n) => want[ver(n)]), 'a neighbour without a platform is matched to its CVEs');
  assert.deepEqual(v.unmanaged.map((u) => u.key).sort(), hit.map((n) => n.key).sort(), 'every affected neighbour, no other');
  for (const u of v.unmanaged) {
    assert.deepEqual(u.cves.map((c) => c.id), want[u.installed], `${u.identity} ${u.installed}`);
    assert.equal(u.cves[0].severity, 'CRITICAL');
    for (const id of want[u.installed]) {
      assert.ok(v.cves.find((c) => c.id === id).neighbours.some((x) => x.key === u.key), `${id} names ${u.identity}`);
    }
  }
  for (const n of neighbours) { // the count on the Scan Network page
    assert.equal(n.cves, (want[ver(n)] || []).length, `${n.identity} ${n.version}`);
    if (n.cves) assert.equal(n.cveMax, 'CRITICAL');
  }
  assert.ok(v.cves.slice(2).every((c) => c.neighbours.length === 0), 'older ranges: none');
  const one = (await fleet())[0];
  assert.equal((await security(root, `?device=${one.id}`)).unmanaged.length, 0, 'not on a router\'s page');

  // a viewer of one site: only the neighbours their routers see
  const viewer = (await login(srv.base, 'cv-north', 'North-View-Pass-1')).accessToken;
  const mine = new Set((await call('GET', '/api/devices', viewer)).body.map((d) => d.name));
  const theirs = await security(viewer);
  assert.ok(theirs.unmanaged.length < v.unmanaged.length || v.unmanaged.every((u) => u.seenBy.some((d) => mine.has(d))));
  for (const u of theirs.unmanaged) assert.ok(u.seenBy.length && u.seenBy.every((d) => mine.has(d)), `${u.identity} seen by ${u.seenBy}`);
});

test('the next pull: a new CVE that hits routers is told once; one that hits none is not; a removed one goes', { timeout: 60000 }, async () => {
  assert.deepEqual(got, [], 'the first pull told nothing: everything was new');
  records.push(made('CVE-2026-99901', { versionStartIncluding: '7.24', versionEndExcluding: '7.24.5' }));
  records.push(made('CVE-2026-99902', { versionEndExcluding: '7.10' }));
  records.splice(records.findIndex((r) => r.cve.id === 'CVE-2020-11881'), 1);
  // a user's refresh waits a minute after the last one: a restart starts the count again
  await srv.stop({ keepData: true });
  srv = await startServer(ENV, { dataDir: srv.dataDir });
  root = (await login(srv.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
  await waitFor(async () => ((await fleet()).length >= 8) || null, 20000, 300);
  assert.ok((await security()).cveFeed.lastSync, 'the last pull is remembered over a restart');
  assert.equal((await call('POST', '/api/security/refresh', root)).body.cves, 'checked');
  await waitFor(() => got.length || null, 10000, 100);
  await new Promise((r) => setTimeout(r, 500)); // nothing more on its way

  const list = await fleet();
  const n = (v) => list.filter((d) => d.routeros === v).length;
  assert.equal(got.length, 1, JSON.stringify(got.map((g) => g.data.id)));
  assert.deepEqual([got[0].event, got[0].data.id, got[0].data.severity, got[0].data.score, got[0].data.routers, got[0].data.versions],
    ['cve.new', 'CVE-2026-99901', 'CRITICAL', 9.8, n('7.24.1') + n('7.24.4'), ['7.24.1', '7.24.4']]);
  assert.equal(got[0].summary, `CVE-2026-99901 (CRITICAL 9.8) affects ${n('7.24.1') + n('7.24.4')} router(s) running RouterOS 7.24.1, 7.24.4`);
  assert.ok(!JSON.stringify(got[0]).includes('"device"'), 'counts and versions only: no router names');

  const ids = (await security()).cves.map((c) => c.id);
  assert.ok(ids.includes('CVE-2026-99901') && ids.includes('CVE-2026-99902'));
  assert.ok(!ids.includes('CVE-2020-11881'), 'no longer listed by NVD: gone');
});

test('the feed switched off: no request; what was pulled stays shown', async () => {
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'security.nvd': 'off' } })).status, 200);
  const before = asked.length;
  const r = await call('POST', '/api/security/refresh', root);
  assert.deepEqual(r.body, { cves: 'off', versions: 'off' });
  const v = await security();
  assert.equal(v.cveFeed.enabled, false);
  assert.equal(v.cves.length, 7);
  assert.equal(asked.length, before, 'a request went out with the feed off');
});
