// Upgrades, read-only part (SPEC M6.6): the latest RouterOS of each channel
// from an upgrade server (here a local stand-in for MikroTik's, so no test
// ever reaches the internet), where each device stands, RouterBOARD firmware,
// release notes with important and CVE lines first and fetched once, the
// filter words that use them, and the switch that stops every request.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

// release notes in the upgrade server's layout (text written for the test)
const notes = (v) => `What's new in ${v} (2026-Sep-16 11:32):\n\n*) wifi - improved roaming in ${v};\n!) bgp - sessions reset once after the upgrade to ${v};\n` +
  `*) ssh - fixed a crash (CVE-2026-0${v.replace(/\D/g, '')});\n`;
const feed = { hits: [] };
let feedSrv;
let srv;
let root;

before(async () => {
  feedSrv = http_.createServer((req, res) => {
    feed.hits.push(req.url);
    const m = /^\/routeros\/(?:NEWESTa7\.(.+)|(.+)\/CHANGELOG)$/.exec(req.url);
    const newest = { stable: '7.24.4 1789558341', 'long-term': '7.23.5 1789561155', development: '7.25beta5 1789557101' };
    if (m && m[1] && newest[m[1]]) { res.end(`${newest[m[1]]}\n`); return; }
    if (m && m[2] && ['7.24.2', '7.24.3', '7.24.4', '7.23.5', '7.22.3'].includes(m[2])) { res.end(notes(m[2])); return; }
    res.statusCode = 404;
    res.end('not found');
  });
  await new Promise((r) => feedSrv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', ROUTEROS_FEED: '', ROUTEROS_FEED_URL: `http://127.0.0.1:${feedSrv.address().port}/routeros` });
  root = await adminToken(srv.base);
});
after(async () => { await srv.stop(); feedSrv.close(); });

const call = (method, url, token, body) => http(srv.base, method, url, { token, body });

test('check: channels from the upgrade server; operators only; once a minute', async () => {
  createUser(srv, { username: 'uli-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  const viewer = (await login(srv.base, 'uli-viewer', 'Viewer-Pass-1234')).accessToken;
  assert.equal((await call('POST', '/api/upgrades/check', viewer)).status, 403);

  const r = await call('POST', '/api/upgrades/check', root);
  assert.equal(r.status, 200, r.text);
  const ch = Object.fromEntries(r.body.channels.map((c) => [c.channel, c.version]));
  assert.deepEqual(ch, { stable: '7.24.4', 'long-term': '7.23.5', development: '7.25beta5' });
  assert.match(r.body.error, /testing/, 'a channel the server did not answer is reported');
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 429, 'a second check right away');
  // the check is followed by the patch gap's walk of the branches in use (SPEC M9.2, patch-gap.test.js):
  // over before the requests below are counted
  await waitFor(async () => (await call('GET', '/api/upgrades', root)).body.feed.lastScan || null, 10000, 100);
  assert.ok(feed.hits.every((u) => /^\/routeros\/(NEWESTa7\.|[\d.a-z]+\/CHANGELOG)/.test(u)), `only versions and notes are asked: ${feed.hits}`);
  assert.match((await call('GET', '/api/activity', root)).text, /releases-check/);
});

test('where each device stands: RouterOS against its channel, RouterBOARD firmware; the filter uses both', { timeout: 30000 }, async () => {
  const view = await waitFor(async () => {
    const v = (await call('GET', '/api/upgrades', root)).body;
    return v.devices.filter((d) => d.installed).length >= 8 ? v : null;
  }, 20000, 300);
  const latest = { stable: '7.24.4', 'long-term': '7.23.5' };
  for (const d of view.devices.filter((x) => x.installed)) {
    const want = d.installed === latest[d.channel] ? 'current' : 'behind';
    assert.equal(d.state, want, `${d.name} ${d.installed} (${d.channel}) → ${d.latest}`);
    assert.equal(d.firmwareBehind, d.firmwareCurrent !== d.firmwareUpgrade, d.name);
  }
  assert.ok(view.devices.some((d) => d.state === 'behind') && view.devices.some((d) => d.state === 'current'));
  assert.ok(view.devices.some((d) => d.firmwareBehind), 'the simulator has a board with old firmware');
  assert.equal(view.feed.enabled, true);

  const names = async (filter) => (await call('GET', `/api/commands/targets?filter=${encodeURIComponent(filter)}`, root)).body.devices.map((d) => d.name).sort();
  assert.deepEqual(await names('status:behind'), view.devices.filter((d) => d.state === 'behind').map((d) => d.name).sort());
  assert.deepEqual(await names('status:fw-behind'), view.devices.filter((d) => d.firmwareBehind).map((d) => d.name).sort());
  assert.deepEqual(await names('fw:7.15'), view.devices.filter((d) => d.firmwareCurrent === '7.15.2').map((d) => d.name).sort());

  // a viewer sees the same page, only for the devices they may see
  const viewer = (await login(srv.base, 'uli-viewer', 'Viewer-Pass-1234')).accessToken;
  assert.equal((await call('GET', '/api/upgrades', viewer)).status, 200);
  assert.equal((await call('GET', '/api/upgrades?x=1', root)).status, 400, 'strict query');
});

test('M17.3: a router behind its channel acknowledged until a newer version, or for days; a current one cannot be', { timeout: 30000 }, async () => {
  const view = (await call('GET', '/api/upgrades', root)).body;
  const [one, two] = view.devices.filter((d) => d.state === 'behind');
  const current = view.devices.find((d) => d.state === 'current');
  assert.ok(one && two && current, 'the simulator has two routers behind and one current');
  const ack = (body) => call('POST', '/api/acks', root, body);
  assert.equal((await ack({ kind: 'upgrade', deviceIds: [one.id], reason: 'March window', untilRelease: true })).status, 200);
  assert.equal((await ack({ kind: 'upgrade', deviceIds: [two.id], reason: 'spare router', days: 2 })).status, 200);
  assert.equal((await ack({ kind: 'upgrade', deviceIds: [current.id], reason: 'x', days: 2 })).status, 409, 'nothing to acknowledge');
  assert.equal((await ack({ kind: 'upgrade', deviceIds: [one.id], ref: 'x', reason: 'x', days: 2 })).status, 400, 'no ref');

  const rows = Object.fromEntries((await call('GET', '/api/upgrades', root)).body.devices.map((d) => [d.id, d]));
  assert.equal(rows[one.id].acked.release, one.latest, 'until a version newer than the latest of its channel');
  assert.equal(rows[one.id].acked.until, null);
  assert.equal(rows[one.id].state, 'behind', 'still behind, only acknowledged');
  assert.ok(rows[two.id].acked.until, 'for days');
  assert.equal(rows[current.id].acked, undefined);
  const acks = (await call('GET', '/api/acks', root)).body;
  assert.ok(acks.some((a) => a.kind === 'upgrade' && a.deviceId === one.id && a.reason === 'March window'), 'in the acknowledged list');
  assert.ok((await call('GET', '/api/activity', root)).body.some((x) => x.action === 'issue-ack' && x.detail.startsWith(`upgrade until a release newer than ${one.latest}`)));
  assert.equal((await call('DELETE', '/api/acks', root, { kind: 'upgrade', deviceId: one.id, ref: '' })).status, 200);
  assert.equal((await call('GET', '/api/upgrades', root)).body.devices.find((d) => d.id === one.id).acked, undefined, 'brought back');
});

test('release notes: important and CVE lines first; all versions of an upgrade; fetched once', async () => {
  const one = await call('GET', '/api/upgrades/notes?version=7.24.4', root);
  assert.equal(one.status, 200, one.text);
  assert.equal(one.body[0].version, '7.24.4');
  assert.deepEqual(one.body[0].entries.map((e) => e.component), ['bgp', 'ssh', 'wifi']);
  assert.deepEqual(one.body[0].entries[1].cves, ['CVE-2026-07244']);

  const hitsBefore = feed.hits.length;
  const range = await call('GET', '/api/upgrades/notes?from=7.24.1&to=7.24.4', root);
  assert.equal(range.status, 200, range.text);
  assert.deepEqual(range.body.map((n) => n.version), ['7.24.4', '7.24.3', '7.24.2'], 'newest first');
  assert.equal(feed.hits.filter((u) => u === '/routeros/7.24.4/CHANGELOG').length, 1, 'notes of 7.24.4 fetched again');
  assert.ok(feed.hits.length - hitsBefore <= 2, `fetched: ${feed.hits.slice(hitsBefore)}`);

  assert.equal((await call('GET', '/api/upgrades/notes?version=7.99.9', root)).status, 404);
  // a target nobody has (queue 132, F5): it was asked for version by version, for ever
  for (const to of ['7.2000000000', '7.9223372036854775807']) {
    const before = feed.hits.length;
    await call('GET', `/api/upgrades/notes?from=7.24.4&to=${to}`, root);
    assert.ok(feed.hits.length - before <= 81, `${to}: ${feed.hits.length - before} requests to the feed`);
  }
  for (const bad of ['version=../../etc', 'from=7.24.1', 'version=7.24.4&from=7.1&to=7.2', 'version=latest'])
    assert.equal((await call('GET', `/api/upgrades/notes?${bad}`, root)).status, 400, bad);
});

test('the feed switched off: no request at all; what was fetched stays readable', async () => {
  const set = await call('PUT', '/api/settings', root, { values: { 'updates.feed': 'off' } });
  assert.equal(set.status, 200, set.text);
  const hits = feed.hits.length;
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 409);
  assert.equal((await call('GET', '/api/upgrades/notes?version=7.22.3', root)).status, 409, 'not fetched before: not fetched now');
  assert.equal((await call('GET', '/api/upgrades/notes?version=7.24.4', root)).status, 200, 'kept notes stay readable');
  assert.equal(feed.hits.length, hits, 'a request went out with the feed off');
  assert.equal((await call('GET', '/api/upgrades', root)).body.feed.enabled, false);
});
