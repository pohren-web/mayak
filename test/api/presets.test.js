// Presets (SPEC M6.8): named filters in the filter language of M6.1, shared
// by operators and admins, to pick routers again on the Commands and
// Upgrades pages. A preset only selects; nothing runs without its own
// confirmation.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
let ops;

before(async () => {
  srv = await startServer({});
  root = await adminToken(srv.base);
  createUser(srv, { username: 'otto-op', password: 'Otto-Op-Pass-1234', role: 'operator' });
  ops = (await login(srv.base, 'otto-op', 'Otto-Op-Pass-1234')).accessToken;
});
after(() => srv.stop());

function call(method, url, token, body) { return http(srv.base, method, url, { token, body }); }

test('who may: operators and admins; not viewers', async () => {
  createUser(srv, { username: 'vic-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  const viewer = (await login(srv.base, 'vic-viewer', 'Viewer-Pass-1234')).accessToken;
  assert.equal((await call('GET', '/api/presets', viewer)).status, 403);
  assert.equal((await call('POST', '/api/presets', viewer, { name: 'x', filter: 'site:HQ' })).status, 403);
  assert.equal((await http(srv.base, 'GET', '/api/presets')).status, 401);
});

test('saved, listed by name, shared, changed, deleted — each in the activity log', async () => {
  const made = await call('POST', '/api/presets', ops, { name: '  Branch gateways ', filter: ' tag:gateway -site:HQ ' });
  assert.equal(made.status, 201, made.text);
  const b = await call('POST', '/api/presets', root, { name: 'all behind', filter: 'status:behind' });
  assert.equal(b.status, 201, b.text);

  const list = (await call('GET', '/api/presets', root)).body;
  assert.deepEqual(list.map((p) => [p.name, p.filter, p.createdBy]),
    [['all behind', 'status:behind', 'admin'], ['Branch gateways', 'tag:gateway -site:HQ', 'otto-op']], 'trimmed, by name, shared');

  // the filter a preset keeps is the one the Commands page takes
  const targets = await call('GET', `/api/commands/targets?filter=${encodeURIComponent(list[1].filter)}`, ops);
  assert.equal(targets.status, 200, targets.text);
  assert.ok(targets.body.devices.length > 0 && targets.body.devices.every((d) => d.site !== 'HQ'), JSON.stringify(targets.body.devices.map((d) => d.site)));

  const changed = await call('PUT', `/api/presets/${made.body.id}`, root, { name: 'Branch gateways', filter: 'tag:gateway' });
  assert.equal(changed.status, 200, changed.text);
  const after = (await call('GET', '/api/presets', ops)).body.find((p) => p.id === made.body.id);
  assert.deepEqual([after.filter, after.createdBy, after.updatedBy], ['tag:gateway', 'otto-op', 'admin']);

  // changed or deleted by its owner or an admin only (REVIEW R21): otto-op neither made it nor is an admin
  assert.equal((await call('DELETE', `/api/presets/${b.body.id}`, ops)).status, 403);
  assert.equal((await call('DELETE', `/api/presets/${b.body.id}`, root)).status, 200);
  assert.equal((await call('DELETE', `/api/presets/${b.body.id}`, root)).status, 404);
  assert.ok(!(await call('GET', '/api/presets', ops)).body.some((p) => p.id === b.body.id));

  const log = (await call('GET', '/api/activity', root)).text;
  for (const action of ['preset-create', 'preset-update', 'preset-delete']) assert.ok(log.includes(action), action);
});

test('refused: an empty or long name or filter, a filter that does not parse, a name taken in any case, unknown fields', async () => {
  const bad = async (body, status = 400) => {
    const r = await call('POST', '/api/presets', ops, body);
    assert.equal(r.status, status, `${JSON.stringify(body)}: ${r.text}`);
    return r.body.error;
  };
  await bad({ name: '', filter: 'site:HQ' });
  await bad({ name: 'x'.repeat(61), filter: 'site:HQ' });
  await bad({ name: 'empty', filter: '   ' });
  await bad({ name: 'long', filter: `name:${'x'.repeat(500)}` });
  assert.match(await bad({ name: 'typo', filter: 'sight:HQ' }), /unknown key "sight"/);
  assert.match(await bad({ name: 'regex', filter: 'name:/(/' }), /filter:/);
  await bad({ name: 'extra', filter: 'site:HQ', shared: true });

  assert.equal((await call('POST', '/api/presets', ops, { name: 'Core', filter: 'tag:core' })).status, 201);
  await bad({ name: 'core', filter: 'tag:x' }, 409);
  const other = await call('POST', '/api/presets', ops, { name: 'Edge', filter: 'tag:edge' });
  assert.equal((await call('PUT', `/api/presets/${other.body.id}`, ops, { name: 'CORE', filter: 'tag:edge' })).status, 409, 'renamed onto another');
  assert.equal((await call('PUT', '/api/presets/999999', ops, { name: 'Nope', filter: 'tag:x' })).status, 404);
});

test('a preset is seen only by who sees every site it was made for, and changed only by its owner or an admin of those sites (REVIEW R21)', async () => {
  const users = [['pia-hq-op', 'operator', 'HQ'], ['pit-hq-op', 'operator', 'HQ'], ['nina-north-op', 'operator', 'BRANCH-NORTH'], ['hugo-hq-admin', 'admin', 'HQ']];
  const t = {};
  for (const [name, role, site] of users) {
    createUser(srv, { username: name, password: 'Scoped-Pass-12345', role, sites: [site] });
    t[name] = (await login(srv.base, name, 'Scoped-Pass-12345')).accessToken;
  }
  const hq = await call('POST', '/api/presets', t['pia-hq-op'], { name: 'HQ core', filter: 'site:HQ tag:core' });
  assert.equal(hq.status, 201, hq.text);
  const all = await call('POST', '/api/presets', root, { name: 'Every branch', filter: 'site:"BRANCH-NORTH" tag:gateway' });
  assert.equal(all.status, 201, all.text);
  const names = async (who) => (await call('GET', '/api/presets', t[who])).body.map((p) => p.name);

  // made for every site (by the superadmin): it names other sites — no scoped user sees it
  for (const who of ['pia-hq-op', 'nina-north-op', 'hugo-hq-admin']) assert.ok(!(await names(who)).includes('Every branch'), `${who} sees it`);
  assert.ok(!(await names('nina-north-op')).includes('HQ core'), 'an operator of another site sees an HQ preset');
  assert.equal((await call('PUT', `/api/presets/${all.body.id}`, t['hugo-hq-admin'], { name: 'Every branch', filter: 'site:HQ' })).status, 404);
  assert.equal((await call('DELETE', `/api/presets/${hq.body.id}`, t['nina-north-op'])).status, 404);

  // the same site: seen by all of it, changed by the owner and the site's admin only
  const seen = (await call('GET', '/api/presets', t['pit-hq-op'])).body.find((p) => p.id === hq.body.id);
  assert.ok(seen, 'an operator of the same site does not see it');
  assert.equal(seen.mayChange, false);
  assert.equal((await call('PUT', `/api/presets/${hq.body.id}`, t['pit-hq-op'], { name: 'HQ core', filter: 'site:HQ' })).status, 403, 'another operator changed it');
  assert.equal((await call('DELETE', `/api/presets/${hq.body.id}`, t['pit-hq-op'])).status, 403, 'another operator deleted it');
  assert.equal((await call('PUT', `/api/presets/${hq.body.id}`, t['pia-hq-op'], { name: 'HQ core', filter: 'site:HQ tag:core2' })).status, 200);
  assert.equal((await call('PUT', `/api/presets/${hq.body.id}`, t['hugo-hq-admin'], { name: 'HQ core', filter: 'site:HQ tag:core3' })).status, 200);
  assert.equal((await call('DELETE', `/api/presets/${hq.body.id}`, t['hugo-hq-admin'])).status, 200);
  assert.equal((await call('DELETE', `/api/presets/${all.body.id}`, root)).status, 200);
});
