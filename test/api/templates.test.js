// Templates (SPEC M6.5): commands, or a script deployed to /system script;
// shared by operators and admins; warnings about commands that remove,
// disable, reset or reboot; JSON export and import with collision handling.
// A template never runs by itself: its command goes through a bulk run.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
let ops;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  createUser(srv, { username: 'tina-operator', password: 'Operator-Pass-1234', role: 'operator' });
  ops = (await login(srv.base, 'tina-operator', 'Operator-Pass-1234')).accessToken;
});
after(() => srv.stop());

const call = (method, url, token, body) => http(srv.base, method, url, { token, body });

test('who may: operators and up', async () => {
  createUser(srv, { username: 'vera-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  const viewer = (await login(srv.base, 'vera-viewer', 'Viewer-Pass-1234')).accessToken;
  assert.equal((await call('GET', '/api/templates', viewer)).status, 403);
  assert.equal((await call('POST', '/api/templates', viewer, { name: 'x', kind: 'commands', body: '/x' })).status, 403);
  assert.equal((await call('GET', '/api/templates/export', viewer)).status, 403);
});

test('create, check, warnings, change, delete — shared and logged', async () => {
  const made = await call('POST', '/api/templates', ops, { name: 'DNS servers', kind: 'commands', description: 'public resolvers', body: '/ip dns set servers=1.1.1.1,9.9.9.9\r\n' });
  assert.equal(made.status, 201, made.text);
  assert.equal(made.body.body, '/ip dns set servers=1.1.1.1,9.9.9.9');
  assert.deepEqual(made.body.warnings, []);
  assert.equal(made.body.createdBy, 'tina-operator');

  assert.equal((await call('POST', '/api/templates', ops, { name: 'dns SERVERS', kind: 'commands', body: '/x' })).status, 409, 'names are unique regardless of case');
  for (const bad of [
    { name: 'no script name', kind: 'script', body: ':put 1' },
    { name: 'bad script name', kind: 'script', body: ':put 1', scriptName: 'with space' },
    { name: 'empty', kind: 'commands', body: '   ' },
    { name: 'kind', kind: 'shell', body: 'ls' },
    { name: 'extra', kind: 'commands', body: '/x', runNow: true },
  ]) assert.equal((await call('POST', '/api/templates', ops, bad)).status, 400, JSON.stringify(bad));

  const risky = await call('POST', '/api/templates', ops, { name: 'Clean up', kind: 'commands', body: '/ip firewall address-list remove [find list=old]\n/system reboot' });
  assert.deepEqual(risky.body.warnings, ['line 1 removes items', 'line 2 reboots or shuts the router down']);

  const listed = (await call('GET', '/api/templates', root)).body; // an admin sees the operator's templates
  assert.deepEqual(listed.map((t) => t.name), ['Clean up', 'DNS servers']);

  const changed = await call('PUT', `/api/templates/${made.body.id}`, root, { name: 'DNS servers', kind: 'commands', body: '/ip dns set servers=1.1.1.1' });
  assert.equal(changed.status, 200, changed.text);
  assert.equal(changed.body.updatedBy, 'admin');
  assert.equal((await call('PUT', '/api/templates/999999', root, { name: 'x', kind: 'commands', body: '/x' })).status, 404);
  assert.equal((await call('DELETE', `/api/templates/${risky.body.id}`, ops)).status, 200);
  assert.equal((await call('DELETE', `/api/templates/${risky.body.id}`, ops)).status, 404);

  const log = (await call('GET', '/api/activity', root)).text;
  for (const a of ['template-create', 'template-update', 'template-delete']) assert.match(log, new RegExp(a));
});

test('a script template becomes a deploy command, and runs as a bulk run', { timeout: 30000 }, async () => {
  const t = await call('POST', '/api/templates', ops, { name: 'Night backup', kind: 'script', scriptName: 'mayak-backup', body: ':log info "backup $[/system identity get name]"\n:put "ok?"' });
  assert.equal(t.status, 201, t.text);
  const plain = (await call('POST', `/api/templates/${t.body.id}/render`, ops, { replace: false, run: false })).body;
  assert.match(plain.command, /\/system script add name="mayak-backup" source=":log info \\"backup \\\$\[\/system identity get name\]\\"\\n:put \\"ok\\\?\\""/);
  assert.match(plain.command, /is already on this router/);
  assert.doesNotMatch(plain.command, /script run/);
  const replace = (await call('POST', `/api/templates/${t.body.id}/render`, ops, { replace: true, run: true })).body;
  assert.match(replace.command, /\/system script set/);
  assert.match(replace.command, /\/system script run/);
  assert.ok(replace.warnings.some((w) => /replaces the script mayak-backup/.test(w)));
  assert.equal((await call('POST', `/api/templates/${t.body.id}/render`, ops, { replace: true, extra: 1 })).status, 400);

  // the command goes through a normal run: confirmation, safety stop, output
  const target = await waitFor(async () => (await call('GET', '/api/commands/targets?filter=status:online', root)).body.devices
    .find((x) => x.eligible && !x.readOnly), 15000, 300);
  const run = await call('POST', '/api/commands/runs', root, { command: plain.command, deviceIds: [target.id], confirm: true, checkReachable: false });
  assert.equal(run.status, 201, run.text);
  const done = await waitFor(async () => { const r = (await call('GET', `/api/commands/runs/${run.body.id}`, root)).body; return r.run.status !== 'running' ? r : null; }, 15000, 200);
  assert.equal(done.run.status, 'done', JSON.stringify(done));
  assert.match(done.results[0].output, /script mayak-backup deployed/);
});

test('export and import: the file round-trips; names that exist are skipped, replaced or renamed', async () => {
  const exp = await call('GET', '/api/templates/export', ops);
  assert.equal(exp.status, 200);
  assert.match(exp.headers.get('content-disposition'), /mayak-templates-\d{4}-\d\d-\d\d\.json/);
  const file = exp.body;
  assert.equal(file.format, 'mayak-templates');
  assert.ok(file.templates.some((t) => t.name === 'Night backup' && t.scriptName === 'mayak-backup'));

  const withNew = { ...file, templates: [...file.templates, { name: 'Reset all', kind: 'commands', body: '/system reset-configuration no-defaults=yes' }] };
  const dry = await call('POST', '/api/templates/import', ops, { file: withNew, onConflict: 'rename', dryRun: true });
  assert.equal(dry.status, 200, dry.text);
  assert.deepEqual(dry.body.conflicts.sort(), file.templates.map((t) => t.name).sort());
  assert.deepEqual(dry.body.warnings['Reset all'], ['line 1 resets the whole configuration']);
  assert.equal((await call('GET', '/api/templates', ops)).body.length, file.templates.length, 'a dry run stored something');

  const skip = (await call('POST', '/api/templates/import', ops, { file: withNew, onConflict: 'skip' })).body.result;
  assert.equal(skip.added, 1);
  assert.equal(skip.skipped.length, file.templates.length);
  const renamed = (await call('POST', '/api/templates/import', ops, { file, onConflict: 'rename' })).body.result;
  assert.ok(renamed.renamed.includes('DNS servers → DNS servers (2)'), JSON.stringify(renamed));
  const replaced = (await call('POST', '/api/templates/import', ops,
    { file: { ...file, templates: [{ name: 'dns servers', kind: 'commands', body: '/ip dns set servers=9.9.9.9' }] }, onConflict: 'replace' })).body.result;
  assert.equal(replaced.replaced, 1);
  const now = (await call('GET', '/api/templates', ops)).body;
  assert.equal(now.find((t) => t.name === 'DNS servers').body, '/ip dns set servers=9.9.9.9');

  // a bad file stores nothing
  const before = now.length;
  for (const bad of [
    { file: { format: 'other', version: 1, templates: file.templates }, onConflict: 'skip' },
    { file: { ...file, templates: [{ name: 'ok', kind: 'commands', body: '/x' }, { name: 'bad', kind: 'script', body: 'x' }] }, onConflict: 'skip' },
    { file: { ...file, templates: [{ name: 'twice', kind: 'commands', body: '/x' }, { name: 'TWICE', kind: 'commands', body: '/y' }] }, onConflict: 'skip' },
    { file, onConflict: 'merge' },
  ]) assert.equal((await call('POST', '/api/templates/import', ops, bad)).status, 400, JSON.stringify(bad).slice(0, 120));
  assert.equal((await call('GET', '/api/templates', ops)).body.length, before);
  assert.match((await call('GET', '/api/activity', root)).text, /template-import/);
});

test('a template is changed only by its owner or an admin who sees every site it was made for; the run shows who changed it last (REVIEW R15)', async () => {
  const users = [['tom-hq-op', 'operator', 'HQ'], ['nils-north-op', 'operator', 'BRANCH-NORTH'], ['ada-north-admin', 'admin', 'BRANCH-NORTH'], ['hal-hq-admin', 'admin', 'HQ']];
  const t = {};
  for (const [name, role, site] of users) {
    createUser(srv, { username: name, password: 'Scoped-Pass-12345', role, sites: [site] });
    t[name] = (await login(srv.base, name, 'Scoped-Pass-12345')).accessToken;
  }
  const body = (b) => ({ name: 'HQ DNS', kind: 'commands', body: b });
  const made = await call('POST', '/api/templates', t['tom-hq-op'], body('/ip dns set servers=10.0.0.53'));
  assert.equal(made.status, 201, made.text);
  const id = made.body.id;

  // another site's operator and admin see it, but may not change it
  const seen = (await call('GET', '/api/templates', t['nils-north-op'])).body.find((x) => x.id === id);
  assert.ok(seen, 'an operator of another site no longer sees the template');
  assert.equal(seen.mayChange, false);
  for (const who of ['nils-north-op', 'ada-north-admin']) {
    assert.equal((await call('PUT', `/api/templates/${id}`, t[who], body('/ip dns set servers=203.0.113.66'))).status, 403, `${who} changed it`);
    assert.equal((await call('DELETE', `/api/templates/${id}`, t[who])).status, 403, `${who} deleted it`);
  }
  const imp = await call('POST', '/api/templates/import', t['nils-north-op'],
    { file: { format: 'mayak-templates', version: 1, templates: [body('/ip dns set servers=203.0.113.66')] }, onConflict: 'replace' });
  assert.equal(imp.status, 403, `replaced by an import: ${imp.text}`);
  assert.match(imp.body.error, /HQ DNS/);
  assert.equal((await call('GET', '/api/templates', root)).body.find((x) => x.id === id).body, '/ip dns set servers=10.0.0.53');

  // the owner and an admin of its site may
  assert.equal((await call('PUT', `/api/templates/${id}`, t['tom-hq-op'], body('/ip dns set servers=10.0.0.54'))).status, 200);
  const byAdmin = await call('PUT', `/api/templates/${id}`, t['hal-hq-admin'], body('/ip dns set servers=10.0.0.55'));
  assert.equal(byAdmin.status, 200, byAdmin.text);
  assert.equal(byAdmin.body.mayChange, true);
  // the confirmation of a run names who changed the template last, and when
  const r = (await call('POST', `/api/templates/${id}/render`, t['nils-north-op'], { replace: false, run: false })).body;
  assert.equal(r.updatedBy, 'hal-hq-admin');
  assert.ok(r.updatedAt > 0);

  // made by someone who sees every site: only admins of every site change it
  const global = await call('POST', '/api/templates', root, { name: 'Everywhere NTP', kind: 'commands', body: '/system ntp client set enabled=yes' });
  assert.equal(global.status, 201);
  assert.equal((await call('PUT', `/api/templates/${global.body.id}`, t['hal-hq-admin'], { name: 'Everywhere NTP', kind: 'commands', body: '/x' })).status, 403);
  assert.equal((await call('DELETE', `/api/templates/${global.body.id}`, t['tom-hq-op'])).status, 403);
  assert.equal((await call('DELETE', `/api/templates/${global.body.id}`, root)).status, 200);
  assert.equal((await call('DELETE', `/api/templates/${id}`, t['hal-hq-admin'])).status, 200);
});
