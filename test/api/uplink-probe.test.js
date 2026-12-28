// Uplink probe (SPEC M16.3) on the simulator: with targets set (Settings),
// every simulated router pings them out of each running uplink — answered,
// unless tagged sim-silent-uplink. The device page shows the last probe; a
// link that stops answering is told as uplink.silent, one that answers
// again as uplink.answers. Off while no target is set.
//
// Queue 92: the pings also tell how well the link carries - loss, delay and
// jitter with their history; over a limit it is an alert (metric.exceeded).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';
import { hostFor, writable } from '../helpers/mock.js';

let recv;
const got = [];
let srv;
let root;
let id;
let host;
const NAME = 'probe-gw';

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites', root)).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', root, { name: NAME, host: '10.92.0.1', enabled: false, siteId: hq, tags: [], username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  host = hostFor(id, 92, writable);
  assert.equal((await call('PUT', `/api/devices/${id}`, root, { name: NAME, host, enabled: true, password: 'Stored-Pass-1' })).status, 200);
  const hook = await call('POST', '/api/webhooks', root, { name: 'probe', format: 'json', url: `http://127.0.0.1:${recv.address().port}/p`,
    lang: 'ru', events: ['uplink.silent', 'uplink.answers', 'metric.exceeded', 'metric.recovered'] });
  assert.equal(hook.status, 201, hook.text);
});
after(async () => { await srv.stop(); recv.close(); });

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }
const uplink = async () => (await call('GET', `/api/devices/${id}/uplinks`, root)).body.uplinks?.[0];
const probe = async () => (await uplink())?.probe ?? null;
const quality = (q) => call('GET', `/api/devices/${id}/uplinks/quality${q}`, root);
const setTargets = async (v) => { const r = await call('PUT', '/api/settings', root, { values: { 'uplinks.probe_targets': v } }); assert.equal(r.status, 200, r.text); };
const setTags = async (tags) => { const r = await call('PUT', `/api/devices/${id}`, root, { name: NAME, host, tags }); assert.equal(r.status, 200, r.text); };

test('M16.3: off without targets; targets are addresses only', async () => {
  await waitFor(async () => (await call('GET', `/api/devices/${id}/uplinks`, root)).body.uplinks?.length === 1, 15000, 300);
  assert.equal(await probe(), null, 'no probe while no target is set');
  const u = await uplink();
  assert.deepEqual([u.qualityDay, u.qualityWeek, u.alerts], [null, null, []]);
  assert.deepEqual((await quality('?iface=ether1')).body, { iface: 'ether1', range: '24h', stepMs: 300000, points: [] });
  for (const bad of ['dns.google', '127.0.0.1', 'ff02::1', 'fe80::1', '0.0.0.0', '1.1.1.1, 2.2.2.2, 3.3.3.3, 4.4.4.4']) {
    const r = await call('PUT', '/api/settings', root, { values: { 'uplinks.probe_targets': bad } });
    assert.equal(r.status, 400, bad);
  }
  await setTargets(' 1.1.1.1 ,2606:4700:4700::1111, 1.1.1.1 ');
  const st = (await call('GET', '/api/settings', root)).body.settings.find((s) => s.key === 'uplinks.probe_targets');
  assert.equal(st.value, '1.1.1.1, 2606:4700:4700::1111');
});

test('M16.3: the last probe on the device page; silent and answering again are told', { timeout: 40000 }, async () => {
  const p = await waitFor(async () => { const x = await probe(); return x && x.state === 'answers' ? x : null; }, 15000, 300);
  assert.deepEqual([p.target, p.sent, p.received, p.error], ['1.1.1.1', 10, 10, null]);
  assert.ok(p.rttMs > 1 && p.rttMs < 60, `delay ${p.rttMs}`);
  assert.ok(p.jitterMs >= 0 && p.jitterMs < 5, `jitter ${p.jitterMs}`);
  assert.match(p.at, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);

  await setTags(['sim-silent-uplink']);
  await setTargets('1.1.1.1, 8.8.8.8'); // other targets: probed at the next poll
  const s = await waitFor(async () => { const x = await probe(); return x && x.state === 'silent' ? x : null; }, 15000, 300);
  assert.deepEqual([s.target, s.received, s.rttMs, s.jitterMs], ['8.8.8.8', 0, null, null]);
  const ev = await waitFor(() => got.find((e) => e.event === 'uplink.silent'), 10000, 200);
  assert.equal(ev.data.interface, 'ether1');
  assert.match(ev.summary, /канал ether1.*через него никто не отвечает \(пинг 8\.8\.8\.8\)/);

  await setTags([]);
  await setTargets('1.1.1.1');
  const back = await waitFor(() => got.find((e) => e.event === 'uplink.answers'), 15000, 200);
  assert.match(back.summary, /снова отвечает \(1\.1\.1\.1\)/);
  await setTargets('');
});

test('queue 92: loss, delay and jitter with their history', async () => {
  const u = await uplink();
  // answered, silent, answered: a silent check is told apart from the loss
  for (const q of [u.qualityDay, u.qualityWeek]) {
    assert.deepEqual([q.probes, q.silent, q.lossPct], [3, 1, 0]);
    assert.ok(q.rttMinMs <= q.rttMs && q.rttMs <= q.rttMaxMs && q.jitterMs >= 0, JSON.stringify(q));
  }
  const day = (await quality('?iface=ether1&range=24h')).body;
  assert.equal(day.stepMs, 300000);
  assert.deepEqual(day.points.map((p) => [p.probes, p.silent, p.lossPct]), [[1, 0, 0], [1, 1, null], [1, 0, 0]]);
  for (const [range, step] of [['7d', 3600000], ['30d', 3600000], ['1y', 86400000]]) {
    const r = (await quality(`?iface=ether1&range=${range}`)).body;
    assert.equal(r.stepMs, step, range);
    assert.equal(r.points.reduce((n, p) => n + p.probes, 0), 3, range);
    assert.match(r.points[0].ts, step === 86400000 ? / 00:00:00$/ : /:00:00$/);
  }
  assert.deepEqual((await quality('?iface=ether7')).body.points, []);
  for (const bad of ['', '?iface=ether1&range=2h', '?iface=ether1&days=3', '?iface=%00']) assert.equal((await quality(bad)).status, 400, bad);
  assert.equal((await call('GET', '/api/devices/999999/uplinks/quality?iface=ether1', root)).status, 404);
});

test('queue 92: a link that works badly is an alert, with the webhook, until it carries again', { timeout: 60000 }, async () => {
  const set = await call('PUT', '/api/settings', root, { values: { 'alerts.samples': 1, 'alerts.uplink_loss': 20, 'alerts.uplink_jitter': 0 } });
  assert.equal(set.status, 200, set.text);
  await setTags(['sim-lossy-uplink']);
  await setTargets('1.1.1.1, 8.8.4.4');
  const bad = await waitFor(async () => { const u = await uplink(); return u.alerts.length === 2 ? u : null; }, 15000, 300);
  assert.deepEqual([bad.probe.target, bad.probe.sent, bad.probe.received], ['1.1.1.1', 10, 7], 'the second target loses some, too: it is the link');
  const loss = bad.alerts.find((a) => a.metric === 'uplink-loss:ether1');
  const delay = bad.alerts.find((a) => a.metric === 'uplink-rtt:ether1');
  assert.deepEqual([loss.value, loss.threshold], [30, 20]);
  assert.ok(delay.value > 150 && delay.threshold === 150, JSON.stringify(delay));
  assert.equal(loss.comment, bad.comment);
  const listed = (await call('GET', `/api/alerts?device=${id}`, root)).body;
  assert.deepEqual(listed.map((a) => a.metric).sort(), ['uplink-loss:ether1', 'uplink-rtt:ether1']);

  const told = await waitFor(() => got.find((e) => e.event === 'metric.exceeded' && e.data.metric === 'uplink-loss:ether1'), 10000, 200);
  assert.deepEqual([told.data.value, told.data.threshold, told.data.samples, told.data.interface, told.data.comment], [30, 20, 1, 'ether1', bad.comment]);
  assert.ok(told.summary.endsWith(`канал ether1 (${bad.comment}): потери 30 % — предел 20 %, последних проверок: 1`), told.summary);

  // a device's own limits: 0 switches one off, the other is wider
  const own = (thresholds) => call('PUT', `/api/devices/${id}`, root, { name: NAME, host, thresholds });
  assert.equal((await own({ 'uplink-loss': 101 })).status, 400);
  assert.equal((await own({ 'uplink-rtt': 10001 })).status, 400);
  assert.equal((await own({ 'uplink-loss:ether1': 5 })).status, 400, 'for all uplinks of the device');
  assert.equal((await own({ 'uplink-rtt': 0, 'uplink-loss': 40 })).status, 200);
  await waitFor(async () => (await uplink()).alerts.length === 1, 15000, 300);
  const off = await waitFor(() => got.find((e) => e.event === 'metric.recovered' && e.data.metric === 'uplink-rtt:ether1'), 10000, 200);
  assert.match(off.summary, /задержка — тревога снята: порог выключен/);
  await setTargets('1.1.1.1, 8.8.8.8'); // the next check: 30 % is within 40 %
  await waitFor(async () => (await uplink()).alerts.length === 0, 15000, 300);
  const ok = await waitFor(() => got.find((e) => e.event === 'metric.recovered' && e.data.metric === 'uplink-loss:ether1'), 10000, 200);
  assert.match(ok.summary, /потери 30 % — снова в норме, предел 40 %/);

  // no targets any more: an open alert does not stay for ever
  assert.equal((await own({})).status, 200);
  await setTargets('9.9.9.9, 8.8.8.8');
  await waitFor(async () => (await uplink()).alerts.length === 2, 15000, 300);
  await setTargets('');
  await waitFor(async () => (await uplink()).alerts.length === 0, 15000, 300);
  const end = await waitFor(() => got.find((e) => e.event === 'metric.recovered' && e.data.reason === 'the uplinks are not pinged any more'), 10000, 200);
  assert.match(end.summary, /тревога снята: каналы больше не проверяются пингом/);
});
