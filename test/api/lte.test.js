// LTE (SPEC M4.8, the read part) on the simulator: the radio as last read on
// the device, the signal as history, the data moved this month; no
// subscriber identifier anywhere in the answer.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv;
let root;
let id;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const made = await call('POST', '/api/devices', { name: 'lte-gw', host: '10.96.0.1', enabled: false, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  const put = await call('PUT', `/api/devices/${id}`, { name: 'lte-gw', host: hostFor(id, 96, writable), enabled: true, password: 'Stored-Pass-1', tags: ['sim-lte'] });
  assert.equal(put.status, 200, put.text);
});
after(async () => { await srv.stop(); });

function call(method, url, body) { return http(srv.base, method, url, { token: root, body }); }

test('M4.8: the LTE radio on the device, its signal as history, this month\'s data', { timeout: 40000 }, async () => {
  const d = await waitFor(async () => {
    const x = (await call('GET', `/api/devices/${id}`)).body;
    return x.lte && x.lte.length === 1 ? x : null;
  }, 20000, 250);
  const [m] = d.lte;
  assert.equal(m.port, 'lte1');
  assert.equal(m.registration, 'registered');
  assert.ok(m.operator && m.cellId && m.band, JSON.stringify(m));
  assert.ok(m.rsrp < -80 && m.rsrp > -110 && typeof m.sinr === 'number' && m.rsrq < 0 && m.rssi < 0, JSON.stringify(m));
  for (const k of ['imsi', 'iccid', 'imei']) assert.ok(!(k in m), `${k} in the answer`);
  assert.ok(d.interfaces.some((i) => i.name === 'lte1' && i.type === 'lte'));

  const avail = (await call('GET', `/api/metrics/${id}/available`)).body;
  assert.ok(avail.includes('sensor:lte.lte1.rsrp') && avail.includes('sensor:lte.lte1.sinr'), String(avail));
  const r = await call('GET', `/api/metrics/${id}?metric=${encodeURIComponent('sensor:lte.lte1.rsrp')}&range=1h`);
  assert.equal(r.status, 200, r.text);
  assert.ok(r.body.points.length >= 1 && r.body.points[0].value < -80, JSON.stringify(r.body.points));

  const month = await waitFor(async () => {
    const x = await call('GET', `/api/traffic/${id}/month?iface=lte1`);
    return x.status === 200 && x.body.rxBytes > 0 ? x.body : null;
  }, 15000, 500);
  assert.match(month.month, /^\d{4}-\d\d$/);
  assert.match(month.from, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);
  assert.ok(month.txBytes > 0, JSON.stringify(month));
  assert.equal((await call('GET', `/api/traffic/${id}/month`)).status, 400, 'no interface');
  assert.equal((await call('GET', `/api/traffic/${id}/month?iface=lte1&x=1`)).status, 400);
  assert.equal((await call('GET', '/api/traffic/999999/month?iface=lte1')).status, 404);
});

test('M4.8: a router without LTE lists none', async () => {
  const list = (await call('GET', '/api/devices')).body;
  const plain = list.find((x) => x.id !== id && x.status === 'online');
  assert.ok(plain, 'an online router');
  assert.deepEqual(plain.lte, []);
});

test('M4.8: a monthly LTE limit, told once to the webhooks at the limit (lte.limit)', { timeout: 40000 }, async () => {
  const http_ = await import('node:http');
  const got = [];
  const recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  try {
    assert.ok((await call('GET', '/api/webhooks')).body.events.some((e) => e.name === 'lte.limit'), 'the event is offered');
    const hook = await call('POST', '/api/webhooks', { name: 'lte', format: 'json', url: `http://127.0.0.1:${recv.address().port}/l`, events: ['lte.limit'] });
    assert.equal(hook.status, 201, hook.text);
    const none = await call('GET', `/api/devices/${id}/lte`);
    assert.equal(none.status, 200, none.text);
    assert.equal(none.body.limitMb, null);
    assert.equal(none.body.warnPct, 80);
    assert.equal((await call('PUT', `/api/devices/${id}/lte`, { limitMb: 0 })).status, 400);
    assert.equal((await call('PUT', `/api/devices/${id}/lte`, { limitMb: 5, warnPct: 101 })).status, 400);
    assert.equal((await call('PUT', `/api/devices/${id}/lte`, { limitMb: 5, extra: 1 })).status, 400);
    assert.equal((await call('GET', `/api/devices/${id}/lte?x=1`)).status, 400);
    // the simulated modem has moved more than 1 MB by now
    await waitFor(async () => ((await call('GET', `/api/devices/${id}/lte`)).body.rxBytes > 1e6) || null, 15000, 300);
    const set = await call('PUT', `/api/devices/${id}/lte`, { limitMb: 1, warnPct: 50 });
    assert.equal(set.status, 200, set.text);
    assert.equal(set.body.limitMb, 1);
    assert.equal(set.body.warnPct, 50);
    const e = await waitFor(() => got.find((x) => x.event === 'lte.limit') || null, 15000, 200);
    assert.equal(e.device.name, 'lte-gw');
    assert.equal(e.data.stage, 'limit', 'past the limit at once: the limit, not the warning');
    assert.match(e.summary, /LTE data this month \d+ MB has reached the limit of 1 MB/);
    await new Promise((r) => setTimeout(r, 5000)); // two more looks
    assert.equal(got.length, 1, 'told once');
    const log = (await call('GET', '/api/activity?limit=50')).body.filter((a) => a.action === 'device-lte-limit');
    assert.ok(log.some((a) => a.detail === '1 MB a month, warn at 50%'), JSON.stringify(log));
    const off = await call('PUT', `/api/devices/${id}/lte`, { limitMb: null });
    assert.equal(off.status, 200, off.text);
    assert.equal(off.body.limitMb, null);
  } finally {
    recv.close();
  }
});
