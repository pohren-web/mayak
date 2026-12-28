// Webhooks, second part (SPEC M10): the backup, upgrade-run and release
// events, and failed deliveries — tried again with backoff (the simulator's
// waits are 1, 2 and 3 s), kept as dead letters, sent again or cleared by
// hand. Against a local receiver and a local stand-in for MikroTik's feed.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable, behind } from '../helpers/mock.js';

let recv;
let recvBase;
const got = [];
const hits = {}; // path -> requests so far
let feedSrv;
const newest = { stable: '7.24.4 1789558341', 'long-term': '7.23.5 1789561155' };
let ENV;
let srv;
let root;
const lab = {};

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      hits[req.url] = (hits[req.url] || 0) + 1;
      got.push({ path: req.url, headers: req.headers, body });
      // /flaky: the first two attempts fail
      res.statusCode = req.url.startsWith('/fail') || (req.url.startsWith('/flaky') && hits[req.url] <= 2) ? 503 : 200;
      res.end();
    });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  recvBase = `http://127.0.0.1:${recv.address().port}`;
  feedSrv = http_.createServer((req, res) => {
    const m = /^\/routeros\/NEWESTa7\.(.+)$/.exec(req.url);
    if (m && newest[m[1]]) res.end(`${newest[m[1]]}\n`);
    else { res.statusCode = 404; res.end(); }
  });
  await new Promise((r) => feedSrv.listen(0, '127.0.0.1', r));
  ENV = { MONITOR_INTERVAL_MS: '1000', ROUTEROS_FEED: 'on', ROUTEROS_FEED_URL: `http://127.0.0.1:${feedSrv.address().port}/routeros` };
  srv = await startServer(ENV);
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  for (const [name, want] of [
    ['we-a', writable],
    ['we-up', (s) => writable(s) && behind(s)],
    ['we-dead', (s) => s % 17 === 0], // the simulator never answers it
  ]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.92.0.1', enabled: false, siteId: hq, tags: ['we'], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 92, want);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
    lab[name] = made.body.id;
  }
  await waitFor(async () => {
    const list = (await call('GET', '/api/devices', root)).body.filter((d) => d.tags.includes('we'));
    return list.every((d) => (d.name === 'we-dead' ? d.status === 'offline' : d.status === 'online' && d.update_channel)) || null;
  }, 20000, 300);
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 200);
});
after(async () => { await srv.stop(); recv.close(); feedSrv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
async function hook(body) {
  const r = await call('POST', '/api/webhooks', root, { format: 'json', ...body });
  assert.equal(r.status, 201, r.text);
  return r.body.id;
}
const at = (prefix) => got.filter((x) => x.path.startsWith(prefix));
const listed = async (id) => (await call('GET', '/api/webhooks', root)).body.webhooks.find((h) => h.id === id);
const failures = async (id, token = root) => call('GET', `/api/webhooks/${id}/failures`, token);
const backup = (name) => call('POST', `/api/devices/${lab[name]}/backup`, root);

test('backups: complete (stored, then unchanged) and failed, as device events', { timeout: 60000 }, async () => {
  const id = await hook({ name: 'backups', url: `${recvBase}/ok/backups`, events: ['backup.complete', 'backup.failed'], tags: ['we'] });
  assert.equal((await backup('we-a')).status, 200);
  assert.equal((await backup('we-a')).status, 200);
  assert.equal((await backup('we-dead')).status, 502);
  await waitFor(() => at('/ok/backups').length >= 3 || null, 15000, 200);
  const bodies = at('/ok/backups').map((x) => JSON.parse(x.body));
  // deliveries run in parallel (notify: up to four at once), so the two events
  // of we-a may arrive in either order: match them by content, not by arrival
  const a = bodies.filter((b) => b.device.name === 'we-a');
  assert.deepEqual(a.map((b) => [b.event, b.data.stored, b.data.trigger]).sort(), [['backup.complete', false, 'manual'], ['backup.complete', true, 'manual']]);
  const unchanged = a.find((b) => b.data.stored === false);
  assert.match(unchanged.summary, /unchanged since the last backup/);
  assert.doesNotMatch(a.find((b) => b.data.stored === true).summary, /unchanged since the last backup/);
  const dead = bodies.find((b) => b.device.name === 'we-dead');
  assert.equal(dead.event, 'backup.failed');
  assert.match(dead.summary, /^we-dead \(.+\): backup failed: /);
  await call('DELETE', `/api/webhooks/${id}`, root);
});

test('a failed delivery is tried again until it gets through; without retries it is a dead letter — sent again or cleared', { timeout: 60000 }, async () => {
  const flaky = await hook({ name: 'flaky', url: `${recvBase}/flaky/1`, events: ['backup.complete'], retry: true });
  const dead = await hook({ name: 'dead', url: `${recvBase}/fail/1`, events: ['backup.complete'] });
  assert.equal((await listed(flaky)).retry, true);
  assert.equal((await listed(dead)).retry, false);
  assert.equal((await backup('we-a')).status, 200);

  // 1st attempt fails, then after 1 s and 2 s — the third gets through
  await waitFor(() => (hits['/flaky/1'] >= 3) || null, 20000, 200);
  await waitFor(async () => ((await listed(flaky)).lastStatus === 'ok' && (await listed(flaky)).failures === 0) || null, 5000, 200);
  assert.equal(hits['/flaky/1'], 3, 'tried once more after it got through');

  const list = (await failures(dead)).body;
  assert.equal(list.length, 1);
  assert.deepEqual([list[0].event, list[0].attempts, list[0].nextAt], ['backup.complete', 1, null]);
  assert.match(list[0].lastError, /503/);
  assert.match(list[0].summary, /^we-a /);
  const before = hits['/fail/1'];
  const again = await call('POST', `/api/webhooks/${dead}/failures/${list[0].id}/resend`, root);
  assert.equal(again.body.ok, false);
  assert.equal(hits['/fail/1'], before + 1, 'sent again');
  assert.equal((await failures(dead)).body[0].attempts, 2);
  assert.equal((await listed(dead)).failures, 1);

  // an admin of another site sees none of it
  createUser(srv, { username: 'ida-admin', password: 'Ida-Admin-Pass-1234', role: 'admin', sites: ['BRANCH-NORTH'] });
  const ida = (await login(srv.base, 'ida-admin', 'Ida-Admin-Pass-1234')).accessToken;
  assert.equal((await failures(dead, ida)).status, 404);
  assert.equal((await call('DELETE', `/api/webhooks/${dead}/failures`, ida)).status, 404);

  assert.deepEqual((await call('DELETE', `/api/webhooks/${dead}/failures`, root)).body, { cleared: 1 });
  assert.deepEqual((await failures(dead)).body, []);
  const log = (await call('GET', '/api/activity', root)).text;
  for (const action of ['webhook-resend', 'webhook-failures-clear']) assert.ok(log.includes(action), action);
  for (const x of [flaky, dead]) await call('DELETE', `/api/webhooks/${x}`, root);
});

test('an upgrade run ends: upgrade.complete with the counts, never router names', { timeout: 90000 }, async () => {
  const id = await hook({ name: 'runs', url: `${recvBase}/ok/runs`, events: ['upgrade.complete'], siteIds: null });
  const run = await call('POST', '/api/upgrades/runs', root, { deviceIds: [lab['we-up']], confirm: true });
  assert.equal(run.status, 201, run.text);
  await waitFor(() => at('/ok/runs').length || null, 60000, 250);
  const body = JSON.parse(at('/ok/runs')[0].body);
  assert.equal(body.event, 'upgrade.complete');
  assert.deepEqual([body.data.runId, body.data.status, body.data.ok, body.data.failed, body.data.held, body.data.by], [run.body.id, 'done', 1, 0, 0, 'admin']);
  assert.equal(body.device, undefined);
  assert.ok(!at('/ok/runs')[0].body.includes('we-up'), 'a router name in an event every site hears');
  await call('DELETE', `/api/webhooks/${id}`, root);
});

test('MikroTik releases a new version: routeros.new-version — not on the first check, when nothing was known', { timeout: 60000 }, async () => {
  const id = await hook({ name: 'releases', url: `${recvBase}/ok/releases`, events: ['routeros.new-version'] });
  assert.deepEqual(at('/ok/releases'), [], 'the first check of this server told something');
  newest.stable = '7.24.5 1790000000';
  // a user's check waits a minute after the last one: a restart starts the count again
  await srv.stop({ keepData: true });
  srv = await startServer(ENV, { dataDir: srv.dataDir });
  root = (await login(srv.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 200);
  await waitFor(() => at('/ok/releases').length || null, 10000, 200);
  const body = JSON.parse(at('/ok/releases')[0].body);
  assert.deepEqual([body.event, body.data.channel, body.data.version, body.data.previous], ['routeros.new-version', 'stable', '7.24.5', '7.24.4']);
  assert.equal(body.summary, 'RouterOS 7.24.5 is out on stable (was 7.24.4)');
  assert.equal(at('/ok/releases').length, 1, 'long-term did not change');
  await call('DELETE', `/api/webhooks/${id}`, root);
});
