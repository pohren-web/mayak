// The reference configuration (SPEC M7.12, queue 67): rules compared with the
// newest complete backup; who sees and writes them; a rule tried before it is
// saved; a difference acknowledged until the rule changes; nothing is sent to
// a router.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, login } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv; let root; let scoped; let operator; let north; let devices;
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });
const rule = (more) => ({ name: 'r', pattern: '/ip dns', must: true, siteId: null, role: '', ...more });
const list = async (token = root) => (await call('GET', '/api/config-rules', token)).body;
const save = async (more) => { const r = await call('POST', '/api/config-rules', root, rule(more)); assert.equal(r.status, 201, r.text); return r.body; };

before(async () => {
  srv = await startServer({ SEED_DEMO: 'true' });
  root = await adminToken(srv.base);
  const sites = (await call('GET', '/api/sites')).body;
  north = sites.find((s) => s.name === 'BRANCH-NORTH').id;
  devices = (await call('GET', '/api/devices')).body;
  createUser(srv, { username: 'cr-north', password: 'North-Pass-1234', role: 'admin', sites: ['BRANCH-NORTH'] });
  createUser(srv, { username: 'cr-oper', password: 'Oper-Pass-12345', role: 'operator' });
  scoped = (await login(srv.base, 'cr-north', 'North-Pass-1234')).accessToken;
  operator = (await login(srv.base, 'cr-oper', 'Oper-Pass-12345')).accessToken;
});
after(() => srv.stop());

test('M7.12: no backup, nothing to compare: the devices are named', async () => {
  const r = await save({ name: 'dns' });
  const v = await list();
  assert.deepEqual([v.rules[0].checked, v.rules[0].deviations, v.noBackup.length, v.mayEdit], [0, [], devices.length, true]);
  assert.equal((await call('DELETE', `/api/config-rules/${r.id}`)).status, 200);
  for (const d of devices) await call('POST', `/api/devices/${d.id}/backup`);
});

test('M7.12: must and must not, by site and role; what stands there is shown', async () => {
  const some = (await call('POST', '/api/backups/search', root, { q: '/ip address add' })).body.found;
  assert.ok(some.length > 1, 'the simulator has addresses in its backups');
  const [first] = some;
  const words = first.hits[0].text.split(' ').slice(1, 3).reverse().join(' '); // another order, some of the words
  await save({ name: 'addresses', pattern: '/ip address add address=*' });
  await save({ name: 'no proxy', pattern: '/ip proxy set enabled=yes', must: false });
  await save({ name: 'proxy wanted', pattern: '/ip proxy set enabled=yes', siteId: north });
  await save({ name: 'this address nowhere', pattern: `/ip address add ${words}`, must: false });
  await save({ name: 'off', pattern: '/ip proxy', enabled: false });
  const by = Object.fromEntries((await list()).rules.map((r) => [r.name, r]));
  const withBackup = by.addresses.checked;
  assert.ok(withBackup > 1);
  assert.deepEqual([by.addresses.deviations.length, by['no proxy'].deviations.length, by.off.checked], [withBackup - some.length, 0, 0]);
  const wanted = by['proxy wanted'];
  assert.ok(wanted.checked > 0 && wanted.checked < withBackup, 'one site only');
  assert.equal(wanted.deviations.length, wanted.checked);
  assert.ok(wanted.deviations.every((d) => d.site === 'BRANCH-NORTH' && d.total === 0 && d.hits.length === 0));
  const there = by['this address nowhere'].deviations.find((d) => d.deviceId === first.deviceId);
  assert.ok(there.total >= 1 && there.hits[0].section === '/ip address', JSON.stringify(there));
  const roles = await Promise.all(['router', 'switch', 'ap'].map(async (role) => (await call('POST', '/api/config-rules/try', root, rule({ role }))).body.rule.checked));
  assert.equal(roles.reduce((a, b) => a + b, 0), withBackup, 'each device has one role');
  assert.ok(!(await list()).rules.some((r) => r.name === 'r'), 'a try is not kept');
});

test('M7.12: admins only; an admin of one site sees that site and writes nothing', async () => {
  for (const [method, url, body] of [['GET', '/api/config-rules'], ['POST', '/api/config-rules', rule()], ['POST', '/api/config-rules/try', rule()]]) {
    assert.equal((await call(method, url, operator, body)).status, 403, url);
  }
  const v = await list(scoped);
  assert.equal(v.mayEdit, false);
  assert.ok(v.rules.length > 0 && v.rules.every((r) => r.deviations.every((d) => d.site === 'BRANCH-NORTH' || d.site === null)));
  assert.equal((await call('POST', '/api/config-rules', scoped, rule())).status, 403);
  assert.equal((await call('DELETE', `/api/config-rules/${v.rules[0].id}`, scoped)).status, 403);
  assert.doesNotMatch((await call('GET', '/api/activity')).text, /ip proxy/, 'the text of a rule is not in the activity log');
});

test('M7.12: a difference is acknowledged with a reason, until the rule changes', async () => {
  const get = async () => (await list()).rules.find((r) => r.name === 'proxy wanted');
  const r = await get();
  const ack = { kind: 'config-rule', deviceIds: [r.deviations[0].deviceId], ref: r.name, reason: 'has none', days: 30 };
  assert.equal((await call('POST', '/api/acks', operator, ack)).status, 403);
  assert.equal((await call('POST', '/api/acks', root, ack)).status, 200);
  assert.deepEqual((await get()).deviations.filter((d) => d.acked).map((d) => d.deviceId), ack.deviceIds);
  assert.doesNotMatch((await call('GET', '/api/acks', operator)).text, /proxy wanted/);
  const put = (more) => call('PUT', `/api/config-rules/${r.id}`, root, rule({ name: r.name, pattern: r.pattern, siteId: north, ...more }));
  assert.equal((await put({ enabled: true })).status, 200);
  assert.equal((await get()).deviations.filter((d) => d.acked).length, 1, 'the same rule');
  assert.equal((await put({ pattern: '/ip proxy set port=3128' })).status, 200);
  assert.equal((await get()).deviations.filter((d) => d.acked).length, 0, 'another rule');
});

test('M7.12: a rule that cannot be right is refused', async () => {
  for (const bad of [{ name: '' }, { name: 'x'.repeat(101) }, { pattern: '' }, { pattern: 'ip dns' }, { pattern: '/ip dns set servers="1' }, { pattern: '/ip dns\n/user' },
    { pattern: `/${'x'.repeat(500)}` }, { role: 'toaster' }, { must: null }, { other: 1 }]) {
    assert.equal((await call('POST', '/api/config-rules', root, rule(bad))).status, 400, JSON.stringify(bad).slice(0, 80));
  }
  assert.equal((await call('POST', '/api/config-rules', root, rule({ siteId: 999999 }))).status, 404);
  assert.equal((await call('POST', '/api/config-rules', root, rule({ name: 'ADDRESSES' }))).status, 409);
  assert.equal((await call('PUT', '/api/config-rules/999999', root, rule())).status, 404);
  assert.equal((await call('GET', '/api/config-rules?x=1')).status, 400);
});

test('queue 70: ready-made rules are offered, each can be tried and saved as it is', async () => {
  const { presets } = await list();
  assert.ok(presets.length > 5);
  assert.equal(new Set(presets.map((p) => p.id)).size, presets.length);
  const page = fs.readFileSync(new URL('../../public/js/views/reference.js', import.meta.url), 'utf8');
  for (const { id, pattern, must } of presets) {
    assert.ok(page.includes(`'${id}': t(`), `${id} has no name on the page`);
    const r = await call('POST', '/api/config-rules/try', root, rule({ name: id, pattern, must }));
    assert.equal(r.status, 200, r.text);
    assert.ok(r.body.rule.checked > 1);
  }
});

test('queue 70: the morning summary tells how many rules, not which', async () => {
  const hook = await call('POST', '/api/webhooks', root, { name: 'cr', format: 'json', url: 'http://127.0.0.1:9/x', events: ['summary.daily'], enabled: false });
  assert.equal(hook.status, 201, hook.text);
  const example = (await call('GET', `/api/webhooks/${hook.body.id}/example?event=summary.daily`)).text;
  assert.match(example, /differsFromReference/);
  assert.match(example, /example-ap \(rules: 2\)/);
});
