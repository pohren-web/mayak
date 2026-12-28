// New versions of Mayak (SPEC M0.8): the server reads its own release feed
// (the GitHub API's "latest release" form; here a local stand-in), sends
// nothing about the installation, tells those who run it, and is switched
// off by a setting. Tests run with it off unless they ask (helpers/server.js).
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, launchServer, http, adminToken, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

const servers = [];
after(async () => { for (const s of servers) await s.close(); });

// a release feed answering what reply() gives; every request kept
async function feed(reply) {
  const seen = [];
  const srv = http_.createServer((req, res) => {
    seen.push({ url: req.url, method: req.method, headers: req.headers });
    const [status, body] = reply();
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const close = async () => { await mayak?.stop(); await new Promise((r) => srv.close(r)); };
  let mayak;
  const start = async (env = {}) => {
    mayak = await startServer({ MAYAK_UPDATE_CHECK: 'on', MAYAK_UPDATE_URL: `http://127.0.0.1:${srv.address().port}/repos/x/mayak/releases/latest`, ...env });
    return mayak;
  };
  servers.push({ close });
  return { seen, start };
}
const release = (tag) => ({ tag_name: tag, html_url: `https://github.com/pohren-web/mayak/releases/tag/${tag}`, published_at: '2026-12-20T10:00:00Z', draft: false, prerelease: false, body: 'notes' });

test('a newer release: read when asked, nothing about the installation sent, told to those who run it', { timeout: 60000 }, async () => {
  const f = await feed(() => [200, release('v99.0.0')]);
  // not set in the environment: the default (on), changed on the Settings page below
  const srv = await f.start({ MAYAK_UPDATE_CHECK: '' });
  const root = await adminToken(srv.base);
  const call = (method, url, token = root) => http(srv.base, method, url, { token });
  const version = (await http(srv.base, 'GET', '/api/health')).body.version;

  const before = await call('GET', '/api/mayak/update');
  assert.equal(before.status, 200, before.text);
  assert.equal(before.body.enabled, true);
  assert.equal(before.body.current, version);
  assert.equal(before.body.latest, null, 'not read yet: the first scheduled check is minutes after the start');
  assert.equal(f.seen.length, 0);

  const r = await call('POST', '/api/mayak/update/check');
  assert.equal(r.status, 200, r.text);
  assert.deepEqual([r.body.latest.version, r.body.newer, r.body.error], ['99.0.0', true, '']);
  assert.equal(r.body.latest.url, 'https://github.com/pohren-web/mayak/releases/tag/v99.0.0');
  assert.ok(r.body.checked);

  // one plain GET: no version, no host name, no cookie
  assert.equal(f.seen.length, 1);
  const req = f.seen[0];
  assert.equal(req.method, 'GET');
  assert.equal(req.url, '/repos/x/mayak/releases/latest');
  assert.equal(req.headers['user-agent'], 'Mayak');
  const sent = JSON.stringify(req);
  assert.ok(!sent.includes(version.replace(/-dev$/, '')), `the running version was sent: ${sent}`);
  assert.equal(req.headers.cookie, undefined);
  assert.equal(req.headers.authorization, undefined);

  assert.equal((await call('POST', '/api/mayak/update/check')).status, 429, 'asked again within a minute');
  assert.equal(f.seen.length, 1);
  assert.match((await call('GET', '/api/activity')).text, /mayak-update-check/);
  assert.equal((await call('GET', '/api/mayak/update?x=1')).status, 400);
  assert.equal((await http(srv.base, 'GET', '/api/mayak/update')).status, 401);

  // only those who run the installation (as Settings): not a site's admin, not a viewer
  createUser(srv, { username: 'upd-north', password: 'North-Admin-Pass-1', role: 'admin', sites: ['BRANCH-NORTH'] });
  createUser(srv, { username: 'upd-viewer', password: 'Viewer-Pass-12', role: 'viewer' });
  for (const [u, p] of [['upd-north', 'North-Admin-Pass-1'], ['upd-viewer', 'Viewer-Pass-12']]) {
    const t = (await login(srv.base, u, p)).accessToken;
    assert.equal((await call('GET', '/api/mayak/update', t)).status, 403, u);
    assert.equal((await call('POST', '/api/mayak/update/check', t)).status, 403, u);
  }
  assert.equal(f.seen.length, 1);

  // switched off: no check, and the state says so
  assert.equal((await http(srv.base, 'PUT', '/api/settings', { token: root, body: { values: { 'updates.mayak': 'off' } } })).status, 200);
  const off = await call('GET', '/api/mayak/update');
  assert.equal(off.body.enabled, false);
  assert.equal(off.body.latest.version, '99.0.0', 'what was read stays shown');
  assert.equal(f.seen.length, 1);
});

test('the same version is not newer; a failing feed is shown and keeps nothing wrong', { timeout: 60000 }, async () => {
  let answer;
  const f = await feed(() => answer);
  const srv = await f.start();
  const root = await adminToken(srv.base);
  const version = (await http(srv.base, 'GET', '/api/health')).body.version.replace(/-dev$/, '');
  answer = [200, release(`v${version}`)];
  const r = await http(srv.base, 'POST', '/api/mayak/update/check', { token: root });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual([r.body.latest.version, r.body.newer], [version, false]);

  // a private repository answers 404: said so; no newer version made up
  const f2 = await feed(() => [404, { message: 'Not Found' }]);
  const srv2 = await f2.start();
  const root2 = await adminToken(srv2.base);
  const r2 = await http(srv2.base, 'POST', '/api/mayak/update/check', { token: root2 });
  assert.equal(r2.status, 200, r2.text);
  assert.equal(r2.body.latest, null);
  assert.equal(r2.body.newer, false);
  assert.match(r2.body.error, /404/);
});

test('off by MAYAK_UPDATE_CHECK=off: a check is refused, nothing is asked', { timeout: 60000 }, async () => {
  const f = await feed(() => [200, release('v99.0.0')]);
  const srv = await f.start({ MAYAK_UPDATE_CHECK: 'off' });
  const root = await adminToken(srv.base);
  const r = await http(srv.base, 'POST', '/api/mayak/update/check', { token: root });
  assert.equal(r.status, 409, r.text);
  assert.equal((await http(srv.base, 'GET', '/api/mayak/update', { token: root })).body.enabled, false);
  assert.equal(f.seen.length, 0);
});

test('a wrong MAYAK_UPDATE_CHECK or MAYAK_UPDATE_URL stops the start', { timeout: 60000 }, async () => {
  for (const [env, name] of [[{ MAYAK_UPDATE_CHECK: 'yes' }, /MAYAK_UPDATE_CHECK/], [{ MAYAK_UPDATE_URL: 'ftp://example.org/latest' }, /MAYAK_UPDATE_URL/]]) {
    const bad = await launchServer(env);
    if (bad.started) await bad.stop();
    assert.equal(bad.started, false, `started with ${JSON.stringify(env)}`);
    assert.match(bad.output(), name);
  }
});
