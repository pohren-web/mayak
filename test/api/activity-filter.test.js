// Activity log filters and changes (queue 24): by user, action, site, period
// and text; an edit is logged as old → new, a password only as changed.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken } from '../helpers/server.js';

let srv;
let root;
before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '60000' });
  root = await adminToken(srv.base);
});
after(() => srv.stop());

const call = (method, url, body) => http(srv.base, method, url, { token: root, body });
const log = async (query) => {
  const r = await call('GET', '/api/activity?' + query);
  assert.equal(r.status, 200, r.text);
  return r.body;
};

test('queue 24: an edit says what changed; the filters narrow the log', { timeout: 30000 }, async () => {
  const sites = (await call('GET', '/api/sites')).body;
  const hq = sites.find((s) => s.name === 'HQ');
  const east = sites.find((s) => s.name === 'BRANCH-EAST');
  const d = (await call('GET', '/api/devices')).body.find((x) => x.site_id === hq.id);
  const r = await call('PUT', `/api/devices/${d.id}`, { name: d.name, host: d.host, siteId: east.id, notes: 'moved for the test', password: 'Never-Logged-9' });
  assert.equal(r.status, 200, r.text);
  assert.equal((await call('PUT', `/api/sites/${east.id}`, { name: east.name, location: 'Kharkiv' })).status, 200);

  const upd = (await log(`action=device-update&q=${encodeURIComponent('moved for the test')}`))[0];
  assert.ok(upd, 'found by action and text');
  assert.match(upd.detail, /site: HQ → BRANCH-EAST/);
  assert.match(upd.detail, /notes: – → moved for the test|notes: .* → moved for the test/);
  assert.match(upd.detail, /password changed/);
  assert.ok(!JSON.stringify(await log('limit=1000')).includes('Never-Logged-9'), 'a password is never logged');
  assert.deepEqual(upd.sites.sort(), [hq.id, east.id].sort(), 'about both sites');

  const site = await log('action=site-update');
  assert.ok(site.some((e) => e.target === east.name && /location: [^;]+ → Kharkiv/.test(e.detail || '')));

  // by site: the HQ entries include the move, those of a third site do not
  const north = sites.find((s) => s.name === 'BRANCH-NORTH');
  assert.ok((await log(`site=${hq.id}`)).some((e) => e.id === upd.id));
  assert.ok(!(await log(`site=${north.id}`)).some((e) => e.id === upd.id));
  // by user and action prefix
  assert.ok((await log('user=admin&action=device-')).every((e) => e.username === 'admin' && e.action.startsWith('device-')));
  assert.equal((await log('user=nobody')).length, 0);
  // by period: today has it, a past day does not; "to" is inclusive of the day
  const today = new Date().toISOString().slice(0, 10);
  assert.ok((await log(`from=${today}&to=${today}`)).some((e) => e.id === upd.id));
  assert.equal((await log('from=2000-01-01&to=2000-01-02')).length, 0);
  // LIKE wildcards are taken literally
  assert.equal((await log('q=%25')).filter((e) => !(e.detail || '').includes('%') && !(e.target || '').includes('%')).length, 0);

  for (const bad of ['from=yesterday', 'to=2026-13-01', 'site=-1', 'site=x', 'colour=red', `q=${'x'.repeat(201)}`]) {
    assert.equal((await call('GET', '/api/activity?' + bad)).status, 400, bad);
  }
});
