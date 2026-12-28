// Queue 56: copies of Mayak's own database - made now by those who manage
// the installation, a checked database without the key file; the state of the
// nightly ones. Queue 53, 55 through the API: a changed configuration told
// with the numbers of lines, and the availability report with its CSV.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { startServer, http, adminToken, waitFor, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let recv; let srv; let root; let id; let site;
const got = [];
const call = (method, url, token, body) => http(srv.base, method, url, { token, body });
let dev; // the whole device: a PUT wants its name and address each time
const change = async (what) => {
  dev = { ...dev, ...what };
  const r = await call('PUT', `/api/devices/${id}`, root, dev);
  assert.equal(r.status, 200, r.text);
};

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(JSON.parse(body)); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  site = (await call('POST', '/api/sites', root, { name: '=Office' })).body.id;
  const made = await call('POST', '/api/devices', root, { name: 'av-gw', host: '10.92.0.1', enabled: false, siteId: site, tags: [], username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  await change({ name: 'av-gw', host: hostFor(id, 92, writable), enabled: true, password: 'Stored-Pass-1' });
});
after(async () => { await srv?.stop(); recv?.close(); });

test('queue 56: a copy made now is a whole database without the keys; who may', async () => {
  const st = await call('GET', '/api/system/db-copies', root);
  assert.equal(st.status, 200, st.text);
  assert.deepEqual([st.body.on, st.body.hour, st.body.keep, st.body.files, st.body.problem], [true, 3, 7, [], '']);
  const made = await call('POST', '/api/system/db-copies', root);
  assert.equal(made.status, 200, made.text);
  assert.match(made.body.name, /^mayak-\d{4}-\d\d-\d\d-\d{6}\.db$/);
  const dir = path.join(srv.dataDir, 'copies');
  assert.deepEqual(fs.readdirSync(dir), [made.body.name], 'only the database');
  const db = new DatabaseSync(path.join(dir, made.body.name), { readOnly: true });
  assert.equal(db.prepare('SELECT name FROM devices WHERE id=?').get(id).name, 'av-gw');
  db.close();
  const now = (await call('GET', '/api/system/db-copies', root)).body;
  assert.equal(now.files.length, 1);
  assert.ok(now.lastOk > 0);
  assert.match((await call('GET', '/api/activity', root)).text, /"db-copy"/);

  createUser(srv, { username: 'one-site', password: 'One-Site-Pass-1234', role: 'admin', sites: ['=Office'] });
  const scoped = (await login(srv.base, 'one-site', 'One-Site-Pass-1234')).accessToken;
  for (const m of ['GET', 'POST']) assert.equal((await call(m, '/api/system/db-copies', scoped)).status, 403);
});

test('queue 53: a changed configuration is told with numbers only', async () => {
  const hook = await call('POST', '/api/webhooks', root, { name: 'changes', format: 'json', url: `http://127.0.0.1:${recv.address().port}/`, events: ['backup.changed', 'backup.complete'], lang: 'ru' });
  assert.equal(hook.status, 201, hook.text);
  const backup = async () => { const r = await call('POST', `/api/devices/${id}/backup`, root); assert.equal(r.status, 200, r.text); return r.body; };
  const first = await backup();
  await backup(); // unchanged
  await change({ name: 'av-gw-2' }); // the simulator writes the name into its export
  const second = await backup();
  await waitFor(() => got.filter((x) => x.event === 'backup.complete').length >= 3 && got.some((x) => x.event === 'backup.changed'));
  const told = got.filter((x) => x.event === 'backup.changed');
  assert.equal(told.length, 1);
  assert.deepEqual([told[0].data.added, told[0].data.removed, told[0].data.backupId, told[0].data.previousId], [1, 1, second.backupId, first.backupId]);
  assert.deepEqual([told[0].data.logged, told[0].data.changedBy], [false, []], 'no log of the router: said, not guessed');
  assert.match(told[0].summary, /^av-gw-2 \(.*\): конфигурация изменилась с копии от .* строк добавлено: 1, убрано: 1; журнала роутера за это время нет$/);
  assert.ok(!JSON.stringify(told[0]).includes('/system identity'), 'no text of the configuration');
});

test('queue 55: availability of the month, its outages and CSV', { timeout: 60000 }, async () => {
  const rep = () => call('GET', '/api/availability', root).then((r) => { assert.equal(r.status, 200, r.text); return r.body; });
  await waitFor(async () => (await rep()).uplinks[0]?.upSeconds >= 2);
  await change({ tags: ['sim-uplink-down'] });
  await waitFor(async () => (await rep()).uplinks[0]?.downSeconds >= 1);
  await change({ tags: [`sim-down-${dev.host}`] });
  await waitFor(async () => (await rep()).routers[0]?.downSeconds >= 1);
  await change({ tags: [] });
  await waitFor(async () => (await rep()).outages.every((o) => !o.ongoing));
  const r = await rep();
  assert.deepEqual([r.routers[0].outages, r.uplinks[0].outages, r.uplinks[0].interface], [1, 1, 'ether1']);
  assert.ok(r.routers[0].percent > 0 && r.routers[0].percent < 100, JSON.stringify(r.routers[0]));
  assert.deepEqual(r.outages.map((o) => o.kind).sort(), ['down', 'offline']);
  assert.equal(r.sites[0].percent, r.routers[0].percent);

  const sum = await call('GET', `/api/availability.csv?month=${r.month}`, root);
  assert.match(sum.text, /^month,site,router,uplink,comment,percent,/);
  assert.match(sum.text, new RegExp(`${r.month},'=Office,av-gw-2,ether1,WAN uplink,`), 'a name that looks like a formula is quoted');
  const outs = await call('GET', `/api/availability.csv?month=${r.month}&what=outages`, root);
  assert.equal(outs.text.trim().split('\n').length, 3);
  for (const q of ['month=2026-13', 'month=x', 'what=all', 'x=1']) assert.equal((await call('GET', `/api/availability.csv?${q}`, root)).status, 400, q);
  assert.equal((await call('GET', '/api/availability?month=2020-01', root)).body.routers.length, 0);
});
