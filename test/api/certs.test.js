// Certificates on the routers (SPEC M16.7): read with the poll, the earliest
// end shown per device, the ones ending within 30 days (or ended) listed on
// the Security page — for the devices the user sees — and in the register.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  await waitFor(async () => {
    const list = (await http(srv.base, 'GET', '/api/devices', { token: root })).body;
    return list.filter((d) => d.status === 'online').every((d) => d.cert_expires) || null;
  }, 20000, 300);
});
after(() => srv.stop());

const call = (method, url, token = root) => http(srv.base, method, url, { token });

test('per device: every certificate, the earliest end first; in the list and the register', async () => {
  const list = (await call('GET', '/api/devices')).body.filter((d) => d.status === 'online');
  assert.ok(list.length > 3);
  const csv = (await call('GET', '/api/devices/register.csv')).text.split(/\r?\n/);
  const col = csv[0].split(',').indexOf('cert_earliest_expiry_utc');
  for (const d of list) {
    const detail = (await call('GET', `/api/devices/${d.id}`)).body;
    assert.deepEqual(detail.certificates.map((c) => c.name), ['rest-cert', 'rest-ca'], d.name);
    const [first, ca] = detail.certificates;
    assert.match(first.expires, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);
    assert.equal(first.commonName, d.name);
    assert.ok(first.daysLeft < ca.daysLeft && ca.daysLeft > 2900);
    assert.deepEqual([d.cert_expires, d.cert_days_left], [first.expires, first.daysLeft], 'the list shows the earliest');
    assert.equal(Math.floor((Date.parse(first.expires.replace(' ', 'T') + 'Z') - Date.now()) / 86400000), first.daysLeft);
    assert.equal(csv.find((l) => l.includes(`,${d.name},`)).split(',')[col], first.expires);
  }
  assert.ok(!JSON.stringify(list).toLowerCase().includes('private'), 'nothing about keys');
});

test('Security: the ones ending within 30 days and the ended, the earliest first; scoped', async () => {
  const list = (await call('GET', '/api/devices')).body.filter((d) => d.status === 'online');
  const sec = (await call('GET', '/api/security')).body;
  assert.equal(sec.certWarnDays, 30);
  const want = list.filter((d) => d.cert_days_left <= 30).map((d) => d.name).sort();
  assert.ok(want.length > 0 && want.length < list.length, `the simulator: ${want.length} of ${list.length} end soon`);
  assert.deepEqual(sec.certificates.map((c) => c.device).sort(), want);
  assert.ok(sec.certificates.every((c) => c.name === 'rest-cert' && c.daysLeft <= 30 && c.id));
  assert.deepEqual(sec.certificates.map((c) => c.daysLeft), sec.certificates.map((c) => c.daysLeft).sort((a, b) => a - b));
  assert.ok(sec.certificates.some((c) => c.daysLeft < 0), 'an ended certificate is listed');

  createUser(srv, { username: 'ce-north', password: 'North-View-Pass-1', role: 'viewer', sites: ['BRANCH-NORTH'] });
  const viewer = (await login(srv.base, 'ce-north', 'North-View-Pass-1')).accessToken;
  // The poller runs every second, so the list can change between two calls:
  // compare the viewer's list with the admin's taken right after it, until a
  // pair is read without a poll in between.
  await waitFor(async () => {
    const own = (await call('GET', '/api/security', viewer)).body.certificates;
    assert.ok(own.every((c) => c.site === 'BRANCH-NORTH'), 'only the own site');
    const all = (await call('GET', '/api/security')).body.certificates;
    return own.length === all.filter((c) => c.site === 'BRANCH-NORTH').length;
  }, 10000, 100);
});

test('the days are a setting; a certificate that comes within them is told once to the webhooks (certificate.expiring)', { timeout: 60000 }, async () => {
  const http_ = await import('node:http');
  const got = [];
  const recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  const set = (days) => http(srv.base, 'PUT', '/api/settings', { token: root, body: { values: { 'certs.warn_days': days } } });
  try {
    assert.ok((await call('GET', '/api/webhooks')).body.events.some((e) => e.name === 'certificate.expiring'), 'the event is offered');
    const hook = await http(srv.base, 'POST', '/api/webhooks', { token: root, body: { name: 'certs', format: 'json', url: `http://127.0.0.1:${recv.address().port}/c`, events: ['certificate.expiring'] } });
    assert.equal(hook.status, 201, hook.text);
    assert.equal((await set(0)).status, 400, 'at least a day');
    assert.equal((await set(366)).status, 400, 'at most a year');
    // the ones within 30 days were told before this hook was made; within a
    // year, more come in: told now, each once
    assert.equal((await set(365)).status, 200);
    const sec = (await call('GET', '/api/security')).body;
    assert.equal(sec.certWarnDays, 365);
    const later = sec.certificates.filter((c) => c.daysLeft > 30);
    assert.ok(later.length > 0, 'the simulator has certificates ending in 31-365 days');
    const key = (e) => `${e.device.name}/${e.data.name}`;
    await waitFor(() => later.every((c) => got.some((e) => key(e) === `${c.device}/${c.name}`)) || null, 20000, 300);
    await new Promise((r) => setTimeout(r, 5000)); // two more looks
    const keys = got.map(key);
    assert.deepEqual(keys, [...new Set(keys)], 'a certificate told twice');
    const e = got.find((x) => x.data.daysLeft > 30);
    assert.equal(e.event, 'certificate.expiring');
    assert.equal(e.data.expired, false);
    assert.match(e.summary, /certificate rest-cert .* ends in \d+ day\(s\)/);
    assert.ok(got.every((x) => x.data.daysLeft <= 365));
  } finally {
    recv.close();
    await set(30);
  }
});
