// Configuration backups (SPEC M7) with the simulator: backup now, no
// duplicates, diff, view/download, ZIP of the latest, schedules and their
// permissions, fleet health, scope, the file mirror.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startServer, http, adminToken, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, answers } from '../helpers/mock.js';

let srv;
let root;
let devices;
let sites;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '60000' }); // demo fleet, simulator
  root = await adminToken(srv.base);
  devices = Object.fromEntries((await http(srv.base, 'GET', '/api/devices', { token: root })).body.map((d) => [d.name, d]));
  sites = Object.fromEntries((await http(srv.base, 'GET', '/api/sites', { token: root })).body.map((s) => [s.name, s.id]));
});
after(() => srv.stop());

const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });

test('backup now, no duplicates, diff, view, download, ZIP', { timeout: 60000 }, async () => {
  const gw = devices['hq-switch'];
  const first = await call('POST', `/api/devices/${gw.id}/backup`);
  assert.equal(first.status, 200, first.text);
  assert.equal(first.body.stored, true);
  assert.equal(first.body.complete, true);
  const again = await call('POST', `/api/devices/${gw.id}/backup`);
  assert.deepEqual([again.body.stored, again.body.backupId], [false, first.body.backupId], 'an unchanged configuration was stored twice');

  // renaming changes the simulated export
  await call('PUT', `/api/devices/${gw.id}`, root, { name: 'hq-switch-2', host: gw.host });
  const second = await call('POST', `/api/devices/${gw.id}/backup`);
  assert.equal(second.body.stored, true);
  const list = (await call('GET', `/api/devices/${gw.id}/backups`)).body;
  assert.equal(list.length, 2);
  assert.ok(list[0].routeros && list[0].complete && list[0].sha256.length === 64);

  const diff = (await call('GET', `/api/backups/diff?a=${first.body.backupId}&b=${second.body.backupId}`)).body;
  assert.deepEqual(diff.lines.filter((l) => l.op !== ' ').map((l) => l.op + l.text), ['-set name=hq-switch', '+set name=hq-switch-2']);
  // queue 94: the same as one changed command, with its parameter
  assert.deepEqual(diff.commands.map(({ a, b, ...c }) => c), [{ op: '~', section: '/system identity', text: 'set name=hq-switch-2',
    params: [{ name: 'name', a: 'hq-switch', b: 'hq-switch-2' }] }]);
  assert.equal(diff.lines.find((l) => l.op === '-').a + 1, diff.commands[0].a, 'its line in the file; the comparison by line leaves the time line out');

  const view = (await call('GET', `/api/backups/${second.body.backupId}`)).body;
  assert.match(view.text, /^# .* by RouterOS 7\./);
  const dl = await call('GET', `/api/backups/${second.body.backupId}?download=1`);
  assert.match(dl.headers.get('content-disposition'), /attachment; filename="hq-switch-2_\d{4}-\d\d-\d\d_\d{4}\.rsc"/);
  await call('PUT', `/api/devices/${gw.id}`, root, { name: 'hq-switch', host: gw.host });

  const zip = await fetch(`${srv.base}/api/backups/latest.zip`, { headers: { Authorization: `Bearer ${root}` } });
  assert.equal(zip.status, 200);
  const bytes = Buffer.from(await zip.arrayBuffer());
  assert.equal(bytes.subarray(0, 2).toString(), 'PK');
  assert.ok(bytes.includes(Buffer.from('HQ/hq-switch_')), 'ZIP entry <site>/<device>_<date>.rsc missing (named after the device now)');
});

test('who may back up and see what', { timeout: 60000 }, async () => {
  createUser(srv, { username: 'viewer-b', password: 'Viewer-Pass-12', role: 'viewer' });
  createUser(srv, { username: 'north-op-b', password: 'North-Op-Pass-1', role: 'operator', sites: ['BRANCH-NORTH'] });
  const viewer = (await login(srv.base, 'viewer-b', 'Viewer-Pass-12')).accessToken;
  const op = (await login(srv.base, 'north-op-b', 'North-Op-Pass-1')).accessToken;
  const hq = devices['hq-gw'];
  const north = devices['north-gw'];
  assert.equal((await call('POST', `/api/devices/${hq.id}/backup`, viewer)).status, 403, 'a viewer started a backup');
  assert.equal((await call('POST', `/api/devices/${north.id}/backup`, op)).status, 200, 'an operator backs up a device of their site');
  const hqBackup = (await call('POST', `/api/devices/${hq.id}/backup`)).body.backupId;
  assert.equal((await call('POST', `/api/devices/${hq.id}/backup`, op)).status, 403, 'an operator backed up another site');
  createUser(srv, { username: 'north-adm-b', password: 'North-Adm-Pass-1', role: 'admin', sites: ['BRANCH-NORTH'] });
  const adm = (await login(srv.base, 'north-adm-b', 'North-Adm-Pass-1')).accessToken;
  assert.equal((await call('GET', `/api/backups/${hqBackup}`, adm)).status, 404, 'a backup of another site was shown');
  assert.equal((await call('GET', `/api/backups/${hqBackup}`, op)).status, 403, 'an operator read a backup');
  const health = (await call('GET', '/api/backups', op)).body;
  assert.ok(health.length > 0 && health.every((r) => r.siteId === sites['BRANCH-NORTH']), 'health lists other sites');
  const snmp = devices['hq-cap-1'];
  assert.equal((await call('POST', `/api/devices/${snmp.id}/backup`)).status, 409, 'an SNMP-only device has no export');
});

test('what a backup says is for admins only; the others see its state (audit D12)', { timeout: 60000 }, async () => {
  const north = devices['north-gw'];
  const id = (await call('POST', `/api/devices/${north.id}/backup`)).body.backupId;
  createUser(srv, { username: 'd12-viewer', password: 'D12-Viewer-Pass-1', role: 'viewer', sites: ['BRANCH-NORTH'] });
  createUser(srv, { username: 'd12-op', password: 'D12-Oper-Pass-12', role: 'operator', sites: ['BRANCH-NORTH'] });
  createUser(srv, { username: 'd12-admin', password: 'D12-Admin-Pass-1', role: 'admin', sites: ['BRANCH-NORTH'] });
  const key = async (role) => {
    const r = await call('POST', '/api/keys', root, { name: `d12-${role}`, role });
    assert.equal(r.status, 201, r.text);
    return r.body.key;
  };
  const text = [`/api/backups/${id}`, `/api/backups/${id}?download=1`, `/api/backups/diff?a=${id}&b=${id}`, '/api/backups/latest.zip', `/api/backups/${id}/restore`, `/api/backups/${id}/restore?download=1`];
  const who = {
    viewer: (await login(srv.base, 'd12-viewer', 'D12-Viewer-Pass-1')).accessToken,
    operator: (await login(srv.base, 'd12-op', 'D12-Oper-Pass-12')).accessToken,
    'viewer key': await key('viewer'),
    'operator key': await key('operator'),
  };
  for (const [name, token] of Object.entries(who)) {
    for (const url of [...text, '/api/backups/99999999']) {
      const r = await call('GET', url, token);
      assert.equal(r.status, 403, `${name}: ${url}`);
      assert.doesNotMatch(r.text, /RouterOS|set name=/, `${name}: ${url}`);
    }
    const list = await call('GET', `/api/devices/${north.id}/backups`, token);
    assert.ok(list.status === 200 && list.body.some((b) => b.id === id), `${name} sees when it was backed up`);
    assert.doesNotMatch(list.text, /set name=/);
    assert.equal((await call('GET', '/api/backups', token)).status, 200, name);
  }
  assert.equal((await call('POST', `/api/devices/${north.id}/backup`, who.operator)).status, 200, 'an operator still makes backups');
  const admin = (await login(srv.base, 'd12-admin', 'D12-Admin-Pass-1')).accessToken;
  for (const url of text) assert.equal((await call('GET', url, admin)).status, 200, `an admin of the site: ${url}`);
});

test('queue 155: what a copy does not hold, and the file to put the router back with', { timeout: 60000 }, async () => {
  const made = await call('POST', '/api/devices', root, { name: 'burnt-gw', host: '10.86.0.1', enabled: false, tags: ['sim-vpn'], username: 'a', password: 'b' });
  await call('PUT', `/api/devices/${made.body.id}`, root, { name: 'burnt-gw', host: hostFor(made.body.id, 86, answers), enabled: true, password: 'b' });
  const b = await call('POST', `/api/devices/${made.body.id}/backup`);
  assert.equal(b.status, 200, b.text);
  const plan = (await call('GET', `/api/backups/${b.body.backupId}/restore`)).body;
  assert.deepEqual(plan.missing.map(({ line, ...m }) => m), [
    { section: '/ip service', name: 'www', what: 'certificate', sure: true, off: false },
    { section: '/ppp secret', name: 'anna', what: 'password', sure: true, off: true }]);
  assert.match(plan.file, /^restore-burnt-gw_\d{4}-\d\d-\d\d_\d{4}\.rsc$/);
  assert.ok(Array.isArray(plan.accounts));
  const f = await call('GET', `/api/backups/${b.body.backupId}/restore?download=1`);
  assert.ok(f.headers.get('content-disposition').includes(plan.file));
  assert.ok(f.text.includes('[:parse "/ppp secret add name=anna profile=vpn service=l2tp disabled=yes"] } on-error='), f.text);
  assert.ok(f.text.includes('[:parse "/ip firewall filter add action=drop chain=input in-interface=ether1"]'));
  const log = (await call('GET', '/api/activity')).body;
  assert.ok(log.some((x) => x.action === 'backup-restore-file' && x.target === 'burnt-gw'), 'the download is not in the activity log');
  assert.equal((await call('GET', '/api/backups/99999999/restore')).status, 404);
});

test('queue 59: a search over the newest backups, admins only, within their sites', { timeout: 60000 }, async () => {
  const search = (q, token = root) => call('POST', '/api/backups/search', token, { q });
  for (const n of ['hq-gw', 'north-gw']) assert.equal((await call('POST', `/api/devices/${devices[n].id}/backup`)).status, 200);
  const r = await search('NAME=hq-gw');
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.body.found.map((d) => d.name), ['hq-gw']);
  assert.match(r.body.found[0].hits[0].text, /^set name=hq-gw$/);
  assert.equal(r.body.found[0].hits[0].section, '/system identity');
  assert.ok(r.body.notFound.some((d) => d.name === 'north-gw'));
  assert.ok(r.body.noBackup.some((d) => d.name === 'hq-cap-1'), 'a device without a backup is said, not passed over');
  assert.deepEqual((await search('/system identity set name=hq-gw')).body.found.map((d) => d.name), ['hq-gw']);
  for (const q of ['x', ' ', 'a'.repeat(201), 'two\nlines']) assert.equal((await search(q)).status, 400, JSON.stringify(q));

  createUser(srv, { username: 's59-op', password: 'S59-Oper-Pass-12', role: 'operator' });
  createUser(srv, { username: 's59-admin', password: 'S59-Admin-Pass-1', role: 'admin', sites: ['BRANCH-NORTH'] });
  assert.equal((await search('name=', (await login(srv.base, 's59-op', 'S59-Oper-Pass-12')).accessToken)).status, 403);
  const own = (await search('name=', (await login(srv.base, 's59-admin', 'S59-Admin-Pass-1')).accessToken)).body;
  const seen = [...own.found, ...own.notFound, ...own.noBackup].map((d) => d.name);
  assert.ok(seen.includes('north-gw') && !seen.includes('hq-gw'), seen.join());

  await search('Secret-Looked-For');
  const log = (await call('GET', '/api/activity')).text;
  assert.match(log, /backup-search/);
  assert.doesNotMatch(log, /Secret-Looked-For/, 'what was looked for is in the activity log');
});

test('schedules: permissions, validation, inheritance, health', { timeout: 60000 }, async () => {
  createUser(srv, { username: 'hq-admin', password: 'Hq-Admin-Pass-1', role: 'admin', sites: ['HQ'] });
  const hqAdmin = (await login(srv.base, 'hq-admin', 'Hq-Admin-Pass-1')).accessToken;
  const put = (body, token = root) => call('PUT', '/api/backups/schedules', token, body);
  assert.equal((await put({ scope: 'global', refId: 0, intervalHours: 24, startMinute: 180, keepCount: null, keepDays: 30 }, hqAdmin)).status, 403);
  assert.equal((await put({ scope: 'site', refId: sites['BRANCH-NORTH'], intervalHours: 24, startMinute: 0, keepCount: null, keepDays: null }, hqAdmin)).status, 403);
  assert.equal((await put({ scope: 'site', refId: sites.HQ, intervalHours: 24, startMinute: 0, keepCount: 10, keepDays: null }, hqAdmin)).status, 200);
  for (const bad of [{ intervalHours: 3 }, { startMinute: 1440 }, { keepCount: 0 }, { keepDays: 5000 }]) {
    const r = await put({ scope: 'global', refId: 0, intervalHours: 24, startMinute: 0, keepCount: null, keepDays: null, ...bad });
    assert.equal(r.status, 400, JSON.stringify(bad));
  }
  assert.equal((await put({ scope: 'global', refId: 0, intervalHours: 24, startMinute: 180, keepCount: null, keepDays: 30 })).status, 200);

  const health = Object.fromEntries((await call('GET', '/api/backups')).body.map((r) => [r.name, r]));
  assert.equal(health['hq-gw'].schedule.scope, 'site', 'HQ devices inherit the HQ schedule');
  assert.equal(health['north-ap-1'].schedule.scope, 'global');
  assert.equal(health['hq-gw'].state, 'ok', JSON.stringify(health['hq-gw']));
  assert.equal(health['south-gw'].state, 'none');
  assert.equal(health['hq-cap-1'].state, 'excluded', 'SNMP-only');

  // a device's own "none" overrides
  assert.equal((await put({ scope: 'device', refId: devices['hq-gw'].id, intervalHours: 0, startMinute: 0, keepCount: null, keepDays: null })).status, 200);
  const own = (await call('GET', '/api/backups')).body.find((r) => r.name === 'hq-gw');
  assert.equal(own.state, 'unscheduled');
  assert.equal((await call('DELETE', `/api/backups/schedules/device/${devices['hq-gw'].id}`)).status, 200);
  const log = (await call('GET', '/api/activity')).body.filter((a) => a.action === 'backup-schedule').map((a) => a.detail);
  assert.ok(log.some((d) => /every 24 h from 03:00 UTC, keep 30 days/.test(d)), JSON.stringify(log));
});

test('file mirror when switched on', { timeout: 60000 }, async () => {
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'backups.mirror': 'on' } })).status, 200);
  await call('POST', `/api/devices/${devices['north-switch'].id}/backup`);
  const file = path.join(srv.dataDir, 'exports', 'BRANCH-NORTH', 'north-switch.rsc');
  assert.ok(fs.existsSync(file), `no mirror file ${file}`);
  assert.match(fs.readFileSync(file, 'utf8'), /set name=north-switch/);
});
