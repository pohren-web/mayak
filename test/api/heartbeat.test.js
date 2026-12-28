// Heartbeat out (SPEC M16.4): a webhook that takes the "heartbeat" event
// gets a request every few seconds (a setting) while the polling works — the
// ping of a watchdog outside. A failed beat is not kept or tried again.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

let srv;
let root;
let recv;
const got = [];

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      got.push({ method: req.method, path: req.url, body, at: Date.now() });
      res.statusCode = req.url.startsWith('/fail') ? 503 : 200;
      res.end();
    });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
});
after(async () => { await srv.stop(); recv.close(); });

const call = (method, url, body) => http(srv.base, method, url, { token: root, body });
const hits = (p) => got.filter((g) => g.path === p);

test('beats arrive at the pace set; a plain GET for a watchdog, the counts in JSON; a failed one is not kept', { timeout: 90000 }, async () => {
  const base = `http://127.0.0.1:${recv.address().port}`;
  for (const body of [
    { name: 'watchdog', format: 'custom', method: 'GET', url: `${base}/ping`, events: ['heartbeat'] },
    { name: 'counts', format: 'json', url: `${base}/json`, events: ['heartbeat'], noAddresses: true },
    { name: 'down', format: 'json', url: `${base}/fail`, events: ['heartbeat'], retry: true },
  ]) {
    const r = await call('POST', '/api/webhooks', body);
    assert.equal(r.status, 201, r.text);
  }
  assert.ok((await call('GET', '/api/webhooks')).body.events.some((e) => e.name === 'heartbeat'), 'the event is offered');
  const set = await call('PUT', '/api/settings', { values: { 'heartbeat.seconds': 10 } });
  assert.equal(set.status, 200, set.text);
  assert.equal((await call('PUT', '/api/settings', { values: { 'heartbeat.seconds': 5 } })).status, 400, 'faster than every 10 s');

  await waitFor(() => (hits('/ping').length >= 2 && hits('/json').length >= 2 && hits('/fail').length >= 2) || null, 60000, 300);
  const [a, b] = hits('/ping');
  assert.equal(a.method, 'GET');
  // the pace is when the server sends a beat (the "time" of each event, to the
  // second); the arrival of the first may be late when the machine is busy, so
  // the gap between two arrivals is only checked from above
  const [j1, j2] = hits('/json').map((h) => Date.parse(JSON.parse(h.body).time));
  assert.ok(j2 - j1 >= 9000 && j2 - j1 <= 12000, `${j2 - j1} ms between two beats as sent`);
  assert.ok(b.at - a.at < 14000, `${b.at - a.at} ms between two beats as received`);
  const p = JSON.parse(hits('/json')[0].body);
  assert.equal(p.event, 'heartbeat');
  assert.equal(p.device, undefined);
  assert.ok(p.data.devices > 0 && p.data.polled > 0 && p.data.polled <= p.data.devices, JSON.stringify(p.data));
  assert.match(p.summary, /^Mayak is running: \d+ of \d+ devices polled lately$/);

  // the receiver that answers 503: marked as failing, nothing queued for a retry
  const down = (await call('GET', '/api/webhooks')).body.webhooks.find((h) => h.name === 'down');
  assert.match(down.lastError, /503/);
  assert.equal(down.failures, 0, 'a failed heartbeat was kept as a dead letter');
});
