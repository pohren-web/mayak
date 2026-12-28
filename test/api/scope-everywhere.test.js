// Site scope everywhere (SPEC M1.4): an admin limited to one site reads every
// GET route of the API (as the OpenAPI description lists them, so a new route
// is swept too) and finds nothing of another site — no device, no site, no
// log line, backup, command result, alert or upgrade of a device outside it;
// and a device of another site answers 403/404 on every route that names it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { syslogPort, udpSend } from '../helpers/syslog.js';
import { startServer, http, adminToken, waitFor, login, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
let scoped;
let port;
let sites;
let mine;   // device ids of BRANCH-NORTH
let foreign; // device id -> name, every other site and none
const call = (method, path, token, body) => http(srv.base, method, path, { token, body });

before(async () => {
  for (let attempt = 1; ; attempt++) {
    port = await syslogPort();
    srv = await startServer({ SYSLOG_PORT: String(port), SYSLOG_SENDERS: 'any', MONITOR_INTERVAL_MS: '1000' });
    root = await adminToken(srv.base);
    if ((await call('GET', '/api/logs/receiver', root)).body.status.udp === 'listening' || attempt === 3) break;
    await srv.stop();
  }
  sites = Object.fromEntries((await call('GET', '/api/sites', root)).body.map((s) => [s.name, s.id]));
  // a device of another site at 127.0.0.1: the syslog test messages are its
  const local = await call('POST', '/api/devices', root, { name: 'south-local', host: '127.0.0.1', siteId: sites['BRANCH-SOUTH'], username: 'u', password: 'p' });
  assert.equal(local.status, 201, local.text);
  await allowWrites(srv.base, root, local.body.id);
  // a person, not an API key: keys never see commands
  createUser(srv, { username: 'north-admin', password: 'North-Admin-Pass-1', role: 'admin', sites: ['BRANCH-NORTH'] });
  scoped = (await login(srv.base, 'north-admin', 'North-Admin-Pass-1')).accessToken;

  const all = await waitFor(async () => {
    const d = (await call('GET', '/api/devices', root)).body;
    return d.filter((x) => x.status === 'online').length >= 8 ? d : null;
  }, 20000, 500);
  mine = new Set(all.filter((d) => d.site_id === sites['BRANCH-NORTH']).map((d) => d.id));
  foreign = new Map(all.filter((d) => d.site_id !== sites['BRANCH-NORTH']).map((d) => [d.id, d.name]));
  assert.ok(mine.size && foreign.size);

  // something in every kind of record: a log line of the foreign device, a
  // command run over every device, the alerts and backups of the simulator
  await udpSend(port, '<14>Dec 18 10:00:00 south-local system,info scope-sweep-mark');
  await waitFor(async () => (await call('GET', '/api/logs?q=scope-sweep-mark', root)).body.rows.length || null, 15000, 200);
  const run = await call('POST', '/api/commands/runs', root, { command: '/system identity print', deviceIds: all.filter((d) => d.status === 'online' && d.method !== 'snmp').map((d) => d.id), confirm: true });
  assert.equal(run.status, 201, run.text);
  await waitFor(async () => ((await call('GET', `/api/commands/runs/${run.body.id}`, root)).body.status !== 'running' ? true : null), 30000, 300);
});
after(() => srv?.stop());

// every object in an answer that names a device or a site outside the scope
function leaks(value, where = '$', out = []) {
  if (Array.isArray(value)) value.forEach((v, i) => leaks(v, `${where}[${i}]`, out));
  else if (value && typeof value === 'object') {
    for (const k of ['device_id', 'deviceId']) {
      if (typeof value[k] === 'number' && foreign.has(value[k])) out.push(`${where}.${k}=${value[k]} (${foreign.get(value[k])})`);
    }
    for (const k of ['site_id', 'siteId']) {
      if (typeof value[k] === 'number' && value[k] !== sites['BRANCH-NORTH']) out.push(`${where}.${k}=${value[k]}`);
    }
    if (Array.isArray(value.siteIds) && value.siteIds.some((s) => s !== sites['BRANCH-NORTH'])) out.push(`${where}.siteIds`);
    for (const [k, v] of Object.entries(value)) leaks(v, `${where}.${k}`, out);
  } else if (typeof value === 'string' && /scope-sweep-mark/.test(value)) out.push(`${where}: the foreign log line`);
  return out;
}

test('M1.4: no GET route shows a site-limited admin anything of another site', { timeout: 120000 }, async () => {
  const doc = (await call('GET', '/api/openapi.json', root)).body;
  const plain = Object.entries(doc.paths).filter(([p, ops]) => ops.get && !p.includes('{') && p.startsWith('/api/')).map(([p]) => p);
  assert.ok(plain.length > 30, `${plain.length} routes`);
  const answered = [];
  const found = [];
  for (const p of plain) {
    const r = await fetch(`${srv.base}${p}`, { headers: { authorization: `Bearer ${scoped}` } });
    const type = r.headers.get('content-type') || '';
    const body = await r.text();
    if (r.status !== 200) continue;
    answered.push(p);
    if (type.includes('json')) {
      for (const l of leaks(JSON.parse(body))) found.push(`${p} ${l}`);
    } else {
      // CSV, text, zip names: no foreign device by name
      for (const name of foreign.values()) if (new RegExp(`\\b${name}\\b`).test(body)) found.push(`${p}: ${name}`);
      if (body.includes('scope-sweep-mark')) found.push(`${p}: the foreign log line`);
    }
  }
  for (const must of ['/api/devices', '/api/logs', '/api/backups', '/api/commands/runs', '/api/alerts', '/api/security', '/api/dashboard', '/api/activity', '/api/topology'])
    assert.ok(answered.includes(must), `${must} did not answer the scoped admin`);
  assert.deepEqual(found, []);

  // the sweep sees a leak when there is one: the superadmin sees all of it
  const seen = [];
  for (const p of ['/api/devices', '/api/logs', '/api/commands/runs']) seen.push(...leaks((await call('GET', p, root)).body).map((l) => `${p} ${l}`));
  for (const p of ['/api/devices', '/api/logs']) assert.ok(seen.some((l) => l.startsWith(p)), `the sweep finds nothing in ${p} even for the superadmin`);
});

test('M1.4: a device of another site is refused on every route that names it', { timeout: 60000 }, async () => {
  const doc = (await call('GET', '/api/openapi.json', root)).body;
  const [other] = foreign.keys();
  const [own] = mine;
  const named = Object.entries(doc.paths).filter(([p, ops]) => ops.get && /^\/api\/(devices|metrics|traffic)\/\{id\}/.test(p)).map(([p]) => p);
  assert.ok(named.length >= 8, named.join(' '));
  const bad = [];
  for (const p of named) {
    const path = (id) => p.replace('{id}', id).replace('{area}', 'ipsec');
    const theirs = await fetch(`${srv.base}${path(other)}`, { headers: { authorization: `Bearer ${scoped}` } });
    if (theirs.status !== 403 && theirs.status !== 404) bad.push(`${p}: ${theirs.status}`);
    await theirs.body?.cancel();
  }
  assert.deepEqual(bad, []);
  assert.equal((await call('GET', `/api/devices/${own}`, scoped)).status, 200, 'its own site still answers');
  const runs = (await call('GET', '/api/commands/runs', scoped)).body;
  assert.ok(Array.isArray(runs.runs ?? runs), JSON.stringify(runs).slice(0, 200));
  for (const r of (runs.runs ?? runs)) {
    const full = (await call('GET', `/api/commands/runs/${r.id}`, scoped)).body;
    assert.deepEqual(leaks(full), [], `run ${r.id}`);
  }
});
