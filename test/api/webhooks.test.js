// Webhooks (SPEC M10) on the simulator, against a local receiver: admins
// only, an admin of some sites only for them; the address, the headers and
// the secret never shown or stored in clear; JSON / ntfy / Discord / custom
// requests, signed with HMAC-SHA256; the test button and the last delivery;
// a router's restart told as offline → online → rebooted, or — held back —
// only as the restart; site and tag filters; an upgrade told as upgraded.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, storedInClear, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable, behind } from '../helpers/mock.js';

const SECRET = 'Webhook-Signing-Secret-7731';
const URL_TOKEN = 'url-token-5580';
const HEADER_SECRET = 'Bearer header-secret-2294';
let feedSrv;
let recv;
let recvBase;
const got = []; // { path, method, headers, body }
let srv;
let root;
const lab = {};
let sites;

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      got.push({ path: req.url, method: req.method, headers: req.headers, body });
      res.statusCode = req.url.startsWith('/fail') ? 500 : 200;
      res.end();
    });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  recvBase = `http://127.0.0.1:${recv.address().port}`;
  feedSrv = http_.createServer((req, res) => {
    const m = /^\/routeros\/NEWESTa7\.(.+)$/.exec(req.url);
    const newest = { stable: '7.24.4 1789558341', 'long-term': '7.23.5 1789561155' };
    if (m && newest[m[1]]) res.end(`${newest[m[1]]}\n`);
    else { res.statusCode = 404; res.end(); }
  });
  await new Promise((r) => feedSrv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', ROUTEROS_FEED: 'on', ROUTEROS_FEED_URL: `http://127.0.0.1:${feedSrv.address().port}/routeros` });
  root = await adminToken(srv.base);
  sites = Object.fromEntries((await call('GET', '/api/sites', root)).body.map((s) => [s.name, s.id]));
  for (const [name, want, tags] of [
    ['wh-a', writable, ['wh', 'poe']],
    ['wh-up', (s) => writable(s) && behind(s), ['wh']],
  ]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.93.0.1', enabled: false, siteId: sites.HQ, tags, username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 93, want);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, root, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200); // a new host: the password again (A1)
    lab[name] = made.body.id;
  }
  await waitFor(async () => {
    const list = (await call('GET', '/api/devices', root)).body.filter((d) => d.tags.includes('wh'));
    return list.every((d) => d.status === 'online' && d.routeros && d.uptime && d.update_channel) || null;
  }, 20000, 300);
  assert.equal((await call('POST', '/api/upgrades/check', root)).status, 200);
});
after(async () => { await srv.stop(); recv.close(); feedSrv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
async function hook(body, token = root) {
  const r = await call('POST', '/api/webhooks', token, { format: 'json', events: ['device.offline'], ...body });
  assert.equal(r.status, 201, r.text);
  return r.body.id;
}
const at = (prefix) => got.filter((x) => x.path.startsWith(prefix));
const events = (prefix) => at(prefix).map((x) => x.headers['x-mayak-event']);
const listed = async (id, token = root) => (await call('GET', '/api/webhooks', token)).body.webhooks.find((h) => h.id === id);

test('who may; the address, the headers and the secret are never shown or stored in clear; what is refused', async () => {
  createUser(srv, { username: 'oleg-op', password: 'Oleg-Op-Pass-1234', role: 'operator' });
  const op = (await login(srv.base, 'oleg-op', 'Oleg-Op-Pass-1234')).accessToken;
  assert.equal((await call('GET', '/api/webhooks', op)).status, 403);
  assert.equal((await call('POST', '/api/webhooks', op, { name: 'x', format: 'json', url: `${recvBase}/ok`, events: ['device.offline'] })).status, 403);

  const id = await hook({ name: 'with a secret', url: `${recvBase}/ok/secret?token=${URL_TOKEN}`, secret: SECRET })
  const custom = await hook({ name: 'custom', format: 'custom', url: `${recvBase}/ok/custom`, method: 'PUT', headers: { Authorization: HEADER_SECRET, 'Content-Type': 'application/json' },
    bodyTemplate: '{"text":"{{summary}}"}' });
  const list = await call('GET', '/api/webhooks', root);
  for (const needle of [SECRET, URL_TOKEN, HEADER_SECRET]) {
    assert.ok(!list.text.includes(needle), `${needle} in the list`);
    assert.equal(await storedInClear(srv.dataDir, needle), false, `${needle} stored in clear`);
  }
  const h = list.body.webhooks.find((x) => x.id === id);
  assert.deepEqual([h.urlHint, h.hasSecret, h.siteIds], [`${recvBase}/…`, true, null]);
  assert.deepEqual(list.body.webhooks.find((x) => x.id === custom).headerNames, ['Authorization', 'Content-Type']);

  // a change without the address, headers or secret keeps them; "secret": null removes it
  assert.equal((await call('PUT', `/api/webhooks/${id}`, root, { name: 'renamed', format: 'json', events: ['device.online'] })).status, 200);
  assert.deepEqual([(await listed(id)).name, (await listed(id)).urlHint, (await listed(id)).hasSecret], ['renamed', `${recvBase}/…`, true]);
  assert.equal((await call('PUT', `/api/webhooks/${id}`, root, { name: 'renamed', format: 'json', events: ['device.online'], secret: null })).status, 200);
  assert.equal((await listed(id)).hasSecret, false);

  // audit D11: a new address gets the stored headers and the secret only when entered again
  const move = (over) => call('PUT', `/api/webhooks/${custom}`, root, { name: 'custom', format: 'custom', method: 'PUT', events: ['device.offline'], bodyTemplate: '{}', ...over });
  assert.equal((await move({ secret: SECRET })).status, 200);
  const refused = await move({ url: `${recvBase}/ok/moved` });
  assert.equal(refused.status, 400);
  assert.match(refused.body.error, /^new address: enter again or remove: headers, secret/);
  assert.match((await move({ url: `${recvBase}/ok/moved`, secret: null })).body.error, /remove: headers \(/);
  assert.equal((await move({ url: `${recvBase}/ok/moved`, format: 'json', method: 'POST', bodyTemplate: '' })).status, 400, 'nor by way of another format');
  await call('POST', `/api/webhooks/${custom}/test`, root);
  assert.deepEqual([at('/ok/moved').length, at('/ok/custom').at(-1).headers.authorization], [0, HEADER_SECRET], 'still the old address');
  assert.equal((await move({ url: `${recvBase}/ok/custom` })).status, 200, 'the same address typed again');
  assert.equal((await move({ url: `${recvBase}/ok/moved`, secret: null, headers: {} })).status, 200);
  await call('POST', `/api/webhooks/${custom}/test`, root);
  const moved = at('/ok/moved').at(-1).headers;
  assert.deepEqual([moved.authorization, moved['x-mayak-signature']], [undefined, undefined]);
  assert.match((await call('GET', '/api/activity', root)).text, /address changed: /);
  got.splice(0); // the next tests count what arrives

  const bad = async (body, status = 400) => {
    const r = await call('POST', '/api/webhooks', root, { name: 'bad', format: 'json', url: `${recvBase}/ok`, events: ['device.offline'], ...body });
    assert.equal(r.status, status, `${JSON.stringify(body)}: ${r.text}`);
    return r.body.error;
  };
  await bad({ format: 'xml' });
  await bad({ url: 'ftp://example.test/' });
  assert.match(await bad({ url: 'http://169.254.169.254/latest/meta-data' }), /link-local/);
  await bad({ url: undefined });
  await bad({ events: [] });
  await bad({ events: ['device.exploded'] });
  await bad({ events: ['device.offline', 'device.offline'] });
  await bad({ holdOfflineS: -1 });
  await bad({ remindOfflineH: -1 });
  await bad({ remindOfflineH: 169 });
  await bad({ excludeTags: [''] });
  await bad({ excludeTags: Array.from({ length: 21 }, (_, i) => `t${i}`) });
  { // SPEC M10: reminders while down, routers left out by tag
    const r = await call('POST', '/api/webhooks', root, { name: 'remind', format: 'json', url: `${recvBase}/ok/remind`, events: ['device.still-offline'], excludeTags: [' night-off '] });
    assert.equal(r.status, 201, r.text);
    const w = (await call('GET', '/api/webhooks', root)).body.webhooks.find((x) => x.id === r.body.id);
    assert.deepEqual([w.remindOfflineH, w.excludeTags], [24, ['night-off']], 'remind defaults to 24 h; tags trimmed');
    assert.equal((await call('PUT', `/api/webhooks/${r.body.id}`, root, { name: 'remind', format: 'json', events: ['device.still-offline'], remindOfflineH: 6 })).status, 200);
    const w2 = (await call('GET', '/api/webhooks', root)).body.webhooks.find((x) => x.id === r.body.id);
    assert.deepEqual([w2.remindOfflineH, w2.excludeTags], [6, []]);
    assert.equal((await call('DELETE', `/api/webhooks/${r.body.id}`, root)).status, 200);
  }
  await bad({ headers: { 'X-A': 'b' } }, 400); // headers belong to a custom webhook
  assert.match(await bad({ format: 'custom', bodyTemplate: '{{device.nmae}}' }), /device\.nmae/);
  await bad({ format: 'custom', headers: { Host: 'x' } });
  await bad({ format: 'custom', headers: { 'X-A': 'b\r\nX-B: c' } });
  await bad({ format: 'custom', method: 'DELETE' });
  await bad({ siteIds: [999999] });
  await bad({ surprise: 1 });

  // an admin of BRANCH-NORTH: only webhooks of her sites
  createUser(srv, { username: 'hana-admin', password: 'Hana-Admin-Pass-1', role: 'admin', sites: ['BRANCH-NORTH'] });
  const hana = (await login(srv.base, 'hana-admin', 'Hana-Admin-Pass-1')).accessToken;
  const mine = { name: 'north', format: 'json', url: `${recvBase}/ok/north`, events: ['device.offline'] };
  assert.equal((await call('POST', '/api/webhooks', hana, mine)).status, 403, 'every site');
  assert.equal((await call('POST', '/api/webhooks', hana, { ...mine, siteIds: [sites.HQ] })).status, 403, 'a site not hers');
  const north = await hook({ ...mine, siteIds: [sites['BRANCH-NORTH']] }, hana);
  const hers = (await call('GET', '/api/webhooks', hana)).body;
  assert.deepEqual(hers.webhooks.map((x) => x.id), [north]);
  assert.equal(hers.everySite, false);
  assert.equal((await call('PUT', `/api/webhooks/${id}`, hana, { name: 'x', format: 'json', events: ['device.offline'] })).status, 404);
  assert.equal((await call('DELETE', `/api/webhooks/${id}`, hana)).status, 404);
  assert.equal((await call('POST', `/api/webhooks/${id}/test`, hana)).status, 404);

  for (const x of [id, custom, north]) assert.equal((await call('DELETE', `/api/webhooks/${x}`, root)).status, 200);
  const log = (await call('GET', '/api/activity', root)).text;
  for (const action of ['webhook-create', 'webhook-update', 'webhook-delete']) assert.ok(log.includes(action), action);
});

test('the test button: delivered and signed; a failing receiver shows as failed, without the address token', async () => {
  const id = await hook({ name: 'signed', url: `${recvBase}/ok/test?token=${URL_TOKEN}`, secret: SECRET });
  const r = await call('POST', `/api/webhooks/${id}/test`, root);
  assert.deepEqual(r.body, { ok: true, error: '' });
  const req = at('/ok/test').at(-1);
  assert.equal(req.method, 'POST');
  assert.equal(req.headers['content-type'], 'application/json');
  assert.equal(req.headers['x-mayak-signature'], `sha256=${crypto.createHmac('sha256', SECRET).update(req.body).digest('hex')}`);
  const body = JSON.parse(req.body);
  assert.deepEqual([body.event, body.data.by], ['test', 'admin']);
  assert.equal((await listed(id)).lastStatus, 'ok');

  const failing = await hook({ name: 'failing', url: `${recvBase}/fail?token=${URL_TOKEN}` });
  const f = await call('POST', `/api/webhooks/${failing}/test`, root);
  assert.equal(f.body.ok, false);
  assert.match(f.body.error, /500/);
  const h = await listed(failing);
  assert.equal(h.lastStatus, 'failed');
  assert.ok(!JSON.stringify(h).includes(URL_TOKEN));

  for (const x of [id, failing]) await call('DELETE', `/api/webhooks/${x}`, root);
});

test('queue 40: an example of each event — shown without sending, sent only when asked; the address never shown', async () => {
  const id = await hook({ name: 'examples', format: 'ntfy', url: `${recvBase}/ex/ntfy?token=${URL_TOKEN}`, events: ['auth.failed', 'device.offline'] });
  const before = at('/ex').length;
  const r = await call('GET', `/api/webhooks/${id}/example?event=auth.failed`, root);
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.event, 'auth.failed');
  assert.match(r.body.summary, /^\[example\] Sign-in to Mayak failed 5 times in 15 min from 203\.0\.113\.7 \(UA\)/);
  assert.equal(r.body.method, 'POST');
  assert.ok(r.body.title, 'ntfy title');
  assert.match(r.body.body, /203\.0\.113\.7/);
  assert.ok(!r.text.includes(URL_TOKEN), 'the address stays write-only');
  const off = await call('GET', `/api/webhooks/${id}/example?event=device.offline`, root);
  assert.match(off.body.summary, /example-gw \(192\.0\.2\.1\) is offline/);
  assert.equal(at('/ex').length, before, 'an example is not sent');

  assert.equal((await call('GET', `/api/webhooks/${id}/example?event=no.such`, root)).status, 400);
  assert.equal((await call('GET', `/api/webhooks/${id}/example`, root)).status, 400, 'event is required');
  assert.equal((await call('GET', `/api/webhooks/${id}/example?event=auth.failed&x=1`, root)).status, 400, 'strict query');

  const sent = await call('POST', `/api/webhooks/${id}/test`, root, { event: 'auth.failed' });
  assert.deepEqual(sent.body, { ok: true, error: '' });
  const req = at('/ex/ntfy').at(-1);
  assert.match(req.body, /^\[example\] Sign-in to Mayak failed/);
  assert.equal((await call('POST', `/api/webhooks/${id}/test`, root, { event: 'no.such' })).status, 400);
  assert.equal((await call('POST', `/api/webhooks/${id}/test`, root, { what: 1 })).status, 400);
  assert.match((await call('GET', '/api/activity', root)).text, /example of auth\.failed: delivered/);
  await call('DELETE', `/api/webhooks/${id}`, root);
});

test('A11: a custom address with values filled in never shows its token when the request fails', async () => {
  // A port nobody listens on: the request fails before any answer, and the
  // transport error names the address that was sent — with {{summary}}
  // filled in, which is not the stored address.
  const closed = http_.createServer();
  await new Promise((r) => closed.listen(0, '127.0.0.1', r));
  const port = closed.address().port;
  await new Promise((r) => closed.close(r));
  const TOKEN = 'bot123456:SECRET-TOKEN-A11';
  const id = await hook({ name: 'telegram-like', format: 'custom', method: 'GET',
    url: `http://127.0.0.1:${port}/${TOKEN}/sendMessage?chat_id=42&text={{summary}}`, events: ['device.offline'] });
  const r = await call('POST', `/api/webhooks/${id}/test`, root);
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.ok, false);
  assert.ok(r.body.error, 'the cause is told');
  assert.ok(!r.text.includes('SECRET-TOKEN'), r.text);
  assert.ok(!JSON.stringify(await listed(id)).includes('SECRET-TOKEN'));
  const log = (await call('GET', '/api/activity', root)).text;
  assert.ok(!log.includes('SECRET-TOKEN'), 'activity log');
  const failures = await call('GET', `/api/webhooks/${id}/failures`, root);
  assert.equal(failures.status, 200, failures.text);
  assert.ok(!failures.text.includes('SECRET-TOKEN'), 'failed deliveries');
  await call('DELETE', `/api/webhooks/${id}`, root);
});

test('queue 52: the language of the texts per webhook; names of events and fields stay the same', async () => {
  const id = await hook({ name: 'по-русски', format: 'ntfy', url: `${recvBase}/lang/ntfy`, events: ['uplink.down'], lang: 'ru' });
  const plain = await hook({ name: 'no language named', url: `${recvBase}/lang/json`, events: ['uplink.down'] });
  assert.deepEqual([(await listed(id)).lang, (await listed(plain)).lang], ['ru', 'en']);
  assert.deepEqual((await call('GET', '/api/webhooks', root)).body.langs, ['en', 'ru', 'uk']);
  const ex = (await call('GET', `/api/webhooks/${id}/example?event=uplink.down`, root)).body;
  assert.equal(ex.summary, '[пример] example-gw (192.0.2.1): канал ether1 (ISP 1) не работает');
  assert.equal(ex.title, 'Маяк: Внешний канал не работает');
  assert.equal((await call('POST', `/api/webhooks/${id}/test`, root)).body.ok, true);
  const req = at('/lang/ntfy').at(-1);
  assert.equal(req.body, 'Проверка от Маяка: вебхук работает');
  assert.match(req.headers['x-title'], /^=\?utf-8\?b\?[A-Za-z0-9+/=]+\?=/, 'a header is ASCII: RFC 2047');
  assert.equal(req.headers['x-mayak-event'], 'test');

  // a change that does not name the language keeps it
  assert.equal((await call('PUT', `/api/webhooks/${id}`, root, { name: 'x', format: 'ntfy', events: ['uplink.down'] })).status, 200);
  assert.equal((await listed(id)).lang, 'ru');
  assert.equal((await call('PUT', `/api/webhooks/${id}`, root, { name: 'x', format: 'ntfy', events: ['uplink.down'], lang: 'uk' })).status, 200);
  assert.match((await call('GET', `/api/webhooks/${id}/example?event=uplink.down`, root)).body.summary, /^\[приклад\] .* не працює$/);
  assert.equal((await call('PUT', `/api/webhooks/${id}`, root, { name: 'x', format: 'ntfy', events: ['uplink.down'], lang: 'de' })).status, 400);
  for (const x of [id, plain]) await call('DELETE', `/api/webhooks/${x}`, root);
});

test("a router's restart: offline, online and rebooted; held back, only the restart; other sites and tags hear nothing", { timeout: 60000 }, async () => {
  const kinds = ['device.offline', 'device.online', 'device.rebooted'];
  const ids = [
    await hook({ name: 'told', url: `${recvBase}/ok/a`, events: kinds, tags: ['wh'] }),
    await hook({ name: 'held', format: 'ntfy', url: `${recvBase}/ok/b`, events: kinds, holdOfflineS: 60 }),
    await hook({ name: 'north only', url: `${recvBase}/ok/c`, events: kinds, siteIds: [sites['BRANCH-NORTH']] }),
    await hook({ name: 'core only', url: `${recvBase}/ok/d`, events: kinds, tags: ['core'] }),
    await hook({ name: 'custom', format: 'custom', url: `${recvBase}/ok/e/{{device.name}}`, method: 'PUT', events: ['device.rebooted'],
      headers: { 'Content-Type': 'application/json' }, bodyTemplate: '{"who":"{{device.name}}","site":"{{device.siteName}}","what":"{{summary}}"}' }),
  ];
  const r = await call('POST', `/api/devices/${lab['wh-a']}/reboot`, root, { confirm: true });
  assert.equal(r.status, 200, r.text);

  await waitFor(() => (events('/ok/a').includes('device.online') && events('/ok/a').includes('device.rebooted')) || null, 30000, 200)
    .catch((e) => { throw new Error(`${e.message}; received: ${JSON.stringify(got.map((x) => [x.path, x.headers['x-mayak-event']]))}`); });
  assert.deepEqual(events('/ok/a').slice(0, 1), ['device.offline']);
  const off = JSON.parse(at('/ok/a')[0].body);
  assert.deepEqual([off.device.name, off.device.site, off.data.from, off.data.to], ['wh-a', 'HQ', 'online', 'offline']);
  assert.match(off.summary, /^wh-a \(.+\) is offline$/);

  await waitFor(() => events('/ok/b').includes('device.rebooted') || null, 10000, 200);
  await new Promise((res) => setTimeout(res, 1500));
  assert.deepEqual(events('/ok/b'), ['device.rebooted'], 'held back: back within the hold time, neither offline nor online is told');
  assert.equal(at('/ok/b')[0].headers['x-title'], 'Mayak: A router restarted (its uptime went back)');
  assert.deepEqual(at('/ok/c'), [], 'another site');
  assert.deepEqual(at('/ok/d'), [], 'another tag');

  await waitFor(() => at('/ok/e').length || null, 10000, 200);
  const e = at('/ok/e')[0];
  assert.deepEqual([e.method, e.path], ['PUT', '/ok/e/wh-a']);
  assert.deepEqual(Object.keys(JSON.parse(e.body)), ['who', 'site', 'what']);
  assert.equal(JSON.parse(e.body).site, 'HQ');
  for (const x of ids) await call('DELETE', `/api/webhooks/${x}`, root);
});

test('an upgrade is told as device.upgraded, with both versions', { timeout: 90000 }, async () => {
  const id = await hook({ name: 'upgrades', url: `${recvBase}/ok/up`, events: ['device.upgraded'] });
  const before = (await call('GET', `/api/devices/${lab['wh-up']}`, root)).body.routeros;
  const run = await call('POST', '/api/upgrades/runs', root, { deviceIds: [lab['wh-up']], confirm: true });
  assert.equal(run.status, 201, run.text);
  await waitFor(() => at('/ok/up').length || null, 60000, 250);
  const body = JSON.parse(at('/ok/up')[0].body);
  assert.equal(body.event, 'device.upgraded');
  assert.equal(body.data.from, before);
  assert.notEqual(body.data.to, before);
  assert.match(body.summary, new RegExp(`wh-up .* runs RouterOS ${body.data.to.replace(/\./g, '\\.')} now \\(was ${before.replace(/\./g, '\\.')}\\)`));
  await call('DELETE', `/api/webhooks/${id}`, root);
});
