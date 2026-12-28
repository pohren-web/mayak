// Topology map (SPEC M12) on the simulator: links from the neighbours the
// polls stored (sim-link-<name> cables a simulated router to <name>), another
// site's router shown as outside, scope of the views, the layout saved per
// view by admins and reset.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, answers } from '../helpers/mock.js';

let srv;
let root;
const ids = {};
const sites = {};

async function call(method, url, body, token = root) { return http(srv.base, method, url, { token, body }); }

async function addDevice(name, site, tags = []) {
  const made = await call('POST', '/api/devices', { name, host: '10.88.0.1', siteId: site, enabled: false, username: 'mon', password: 'Topo-Pass-88' });
  assert.equal(made.status, 201, made.text);
  const id = made.body.id;
  const r = await call('PUT', `/api/devices/${id}`, { name, host: hostFor(id, 88, answers), password: 'Topo-Pass-88', tags, enabled: true });
  assert.equal(r.status, 200, r.text);
  return id;
}

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  sites.a = (await call('POST', '/api/sites', { name: 'TOPO-A' })).body.id;
  sites.b = (await call('POST', '/api/sites', { name: 'TOPO-B' })).body.id;
  ids.gw = await addDevice('topo-gw', sites.a);
  ids.sw = await addDevice('topo-sw', sites.a, ['sim-link-topo-gw']);
  ids.far = await addDevice('topo-far', sites.b, ['sim-link-topo-gw']);
  createUser(srv, { username: 'topo-b-admin', password: 'Topo-B-Admin-1', role: 'admin', sites: ['TOPO-B'] });
  createUser(srv, { username: 'topo-viewer', password: 'Topo-Viewer-Pass-1', role: 'viewer', sites: ['TOPO-A'] });
});
after(async () => { await srv.stop(); });

const linked = (top, a, b) => top.links.find((l) => (l.a === a && l.b === b) || (l.a === b && l.b === a));

test('a site: its devices, the links seen, another site\'s router outside', { timeout: 30000 }, async () => {
  const top = await waitFor(async () => {
    const t = (await call('GET', `/api/topology?site=${sites.a}`)).body;
    return linked(t, `d:${ids.gw}`, `d:${ids.sw}`) && linked(t, `d:${ids.gw}`, `d:${ids.far}`) ? t : null;
  }, 20000, 300).catch(async (e) => {
    const devs = await Promise.all(Object.values(ids).map(async (id) => (await call('GET', `/api/devices/${id}`)).body));
    throw new Error(`${e.message}: ${JSON.stringify(devs.map((d) => [d.id, d.name, d.status, d.site_id, d.tags, d.neighbors]))} ${JSON.stringify((await call('GET', `/api/topology?site=${sites.a}`)).body.links)}`);
  });
  const l = linked(top, `d:${ids.gw}`, `d:${ids.sw}`);
  assert.equal(l.cables, 1);
  assert.deepEqual(l.ports.map((p) => (l.a === `d:${ids.sw}` ? p.a : p.b)), ['ether2'], 'seen on the switch\'s second port');
  const far = top.nodes.find((n) => n.key === `d:${ids.far}`);
  assert.equal(far.outside, true);
  assert.ok(top.nodes.some((n) => !n.managed && n.key.startsWith('n:')), 'neighbours that are not devices here');
  assert.deepEqual(top.layout, {});
});

test('scope: a site not seen is refused; the layout by admins of the view', { timeout: 30000 }, async () => {
  const b = (await login(srv.base, 'topo-b-admin', 'Topo-B-Admin-1')).accessToken;
  assert.equal((await call('GET', `/api/topology?site=${sites.a}`, undefined, b)).status, 403);
  const mine = (await call('GET', `/api/topology?site=${sites.b}`, undefined, b)).body;
  assert.ok(mine.nodes.every((n) => n.key !== `d:${ids.sw}`), 'a device of a site not seen');
  assert.equal((await call('GET', '/api/topology?site=none', undefined, b)).status, 200);
  assert.equal((await call('PUT', '/api/topology/layout', { layout: {} }, b)).status, 403, 'all sites: admins of every site only');
  assert.equal((await call('PUT', `/api/topology/layout?site=${sites.b}`, { layout: { [`d:${ids.far}`]: { x: 5, y: 6 } } }, b)).status, 200);

  const v = (await login(srv.base, 'topo-viewer', 'Topo-Viewer-Pass-1')).accessToken;
  assert.equal((await call('GET', `/api/topology?site=${sites.a}`, undefined, v)).status, 200);
  assert.equal((await call('PUT', `/api/topology/layout?site=${sites.a}`, { layout: {} }, v)).status, 403);
  assert.equal((await call('GET', '/api/topology?site=none', undefined, v)).status, 403);

  assert.equal((await call('GET', '/api/topology?site=999999')).status, 404);
  assert.equal((await call('GET', '/api/topology?site=x')).status, 400);
  assert.equal((await call('GET', '/api/topology?view=1')).status, 400);
  assert.equal((await call('PUT', `/api/topology/layout?site=${sites.a}`, { layout: { bad: { x: 1, y: 1 } } })).status, 400);
  assert.equal((await call('PUT', `/api/topology/layout?site=${sites.a}`, { layout: {}, extra: 1 })).status, 400);
});

test('the layout of a view is kept for everyone, and reset', { timeout: 30000 }, async () => {
  const at = { [`d:${ids.gw}`]: { x: 100, y: 50 }, [`d:${ids.sw}`]: { x: 300, y: 200 } };
  assert.equal((await call('PUT', `/api/topology/layout?site=${sites.a}`, { layout: at })).status, 200);
  const v = (await login(srv.base, 'topo-viewer', 'Topo-Viewer-Pass-1')).accessToken;
  assert.deepEqual((await call('GET', `/api/topology?site=${sites.a}`, undefined, v)).body.layout, at);
  assert.deepEqual((await call('GET', '/api/topology')).body.layout, {}, 'another view keeps its own');
  const act = (await call('GET', '/api/activity')).body;
  assert.ok(JSON.stringify(act).includes('topology-layout'), 'logged');
  assert.equal((await call('DELETE', `/api/topology/layout?site=${sites.a}`)).status, 204);
  assert.deepEqual((await call('GET', `/api/topology?site=${sites.a}`)).body.layout, {});
});

test('queue 101: top-down and left-right keep layouts of their own; only right and down are directions', { timeout: 30000 }, async () => {
  const url = `/api/topology/layout?site=${sites.a}`;
  const view = async (dir) => (await call('GET', `/api/topology?site=${sites.a}${dir}`)).body.layout;
  const right = { [`d:${ids.gw}`]: { x: 1, y: 2 } }; const down = { [`d:${ids.gw}`]: { x: 30, y: 40 }, [`i:${ids.gw}:ether1`]: { x: 30, y: -70 } };
  assert.equal((await call('PUT', url, { layout: right })).status, 200);
  assert.equal((await call('PUT', `${url}&dir=down`, { layout: down })).status, 200);
  assert.deepEqual([await view(''), await view('&dir=right'), await view('&dir=down')], [right, right, down]);
  assert.equal((await call('DELETE', `${url}&dir=down`)).status, 204);
  assert.deepEqual([await view(''), await view('&dir=down')], [right, {}]);
  assert.equal((await call('DELETE', url)).status, 204);
  for (const [method, u, body] of [['GET', `/api/topology?site=${sites.a}&dir=up`], ['PUT', `${url}&dir=up`, { layout: {} }], ['DELETE', `${url}&dir=up`]]) {
    const r = await call(method, u, body);
    assert.equal(r.status, 400, `${method} ${u}: ${r.text}`);
  }
});

test('queue 101: the uplink of a router is a provider, that of a switch behind it is not', { timeout: 40000 }, async () => {
  const of = async () => (await call('GET', `/api/topology?site=${sites.a}`)).body.providers.filter((p) => p.device === `d:${ids.gw}`);
  const [p] = await waitFor(async () => { const l = await of(); return l.length ? l : null; }, 20000, 300);
  assert.deepEqual([p.key, p.port, p.state, p.name, p.comment, p.speed], [`i:${ids.gw}:ether1`, 'ether1', 'up', '', 'WAN uplink', '1G']);
  assert.ok(p.rxBps > 0);
  assert.ok(!(await call('GET', `/api/topology?site=${sites.a}`)).body.providers.some((x) => x.device === `d:${ids.far}`), 'a router of another site brings none');
  const d = (await call('GET', `/api/devices/${ids.gw}`)).body;
  assert.equal((await call('PUT', `/api/devices/${ids.gw}`, { name: d.name, host: d.host, enabled: true, role: 'router', tags: ['sim-uplink-down'] })).status, 200);
  const down = await waitFor(async () => { const [x] = await of(); return x?.state === 'down' ? x : null; }, 20000, 300);
  assert.ok(!('rxBps' in down) && !down.speed, JSON.stringify(down));
  assert.equal((await call('PUT', `/api/devices/${ids.gw}`, { name: d.name, host: d.host, enabled: true, role: 'switch', tags: ['sim-uplink-down'] })).status, 200);
  assert.deepEqual(await of(), [], 'a free port of a switch is no provider');
  assert.equal((await call('PUT', `/api/devices/${ids.gw}`, { name: d.name, host: d.host, enabled: true, role: 'router', tags: ['sim-uplink-down'] })).status, 200);
});

test('queue 103: what is hidden, folded and the main device are kept for everyone by an admin of the view', { timeout: 30000 }, async () => {
  const url = `/api/topology/shown?site=${sites.a}`; const all = { root: '', hidden: [], folded: [] };
  const seen = async (token) => (await call('GET', `/api/topology?site=${sites.a}`, undefined, token)).body.shown;
  assert.deepEqual(await seen(), all);
  const what = { root: `d:${ids.sw}`, hidden: [`i:${ids.gw}:ether1`], folded: [`d:${ids.gw}`] };
  const v = (await login(srv.base, 'topo-viewer', 'Topo-Viewer-Pass-1')).accessToken; const b = (await login(srv.base, 'topo-b-admin', 'Topo-B-Admin-1')).accessToken;
  assert.deepEqual([(await call('PUT', url, what, v)).status, (await call('PUT', url, what, b)).status, (await call('PUT', '/api/topology/shown', all, b)).status], [403, 403, 403]);
  assert.equal((await call('PUT', url, what)).status, 204);
  assert.deepEqual([await seen(), await seen(v)], [what, what]);
  assert.deepEqual((await call('GET', `/api/topology?site=${sites.a}&dir=down`)).body.shown, what, 'the same for both directions');
  assert.deepEqual((await call('GET', '/api/topology')).body.shown, all, 'another view keeps its own');
  // what is not there is not told, so that no id of an unseen device is
  assert.equal((await call('PUT', '/api/topology/shown', { root: `d:${ids.sw}`, hidden: [`d:${ids.sw}`, `d:${ids.far}`, 'd:999999'], folded: [] })).status, 204);
  assert.deepEqual((await call('GET', '/api/topology')).body.shown.hidden, [`d:${ids.sw}`, `d:${ids.far}`]);
  assert.deepEqual((await call('GET', '/api/topology', undefined, b)).body.shown.hidden.includes(`d:${ids.sw}`), false);
  for (const bad of [{ ...all, root: 'x' }, { ...all, hidden: ['bad'] }, { ...all, extra: 1 }, { ...all, hidden: 'd:1' }]) assert.equal((await call('PUT', url, bad)).status, 400, JSON.stringify(bad));
  assert.equal((await call('PUT', url, { ...all, hidden: Array.from({ length: 20001 }, (_, i) => `d:${i}`) })).status, 400);
  assert.ok(JSON.stringify((await call('GET', '/api/activity')).body).includes('topology-shown'), 'logged');
  assert.equal((await call('PUT', url, all)).status, 204);
  assert.equal((await call('PUT', '/api/topology/shown', all)).status, 204);
  assert.deepEqual(await seen(), all);
});

test('queue 104: the front panels only when asked for: Ethernet ports in their order, with their speed', { timeout: 30000 }, async () => {
  const plain = (await call('GET', `/api/topology?site=${sites.a}`)).body;
  assert.ok(plain.nodes.every((n) => !('ports' in n)));
  const top = (await call('GET', `/api/topology?site=${sites.a}&ports=1`)).body;
  const sw = top.nodes.find((n) => n.key === `d:${ids.sw}`);
  const names = sw.ports.map((p) => p.name).filter((n) => n.startsWith('ether'));
  assert.deepEqual(names, names.map((_, i) => `ether${i + 1}`));
  assert.ok(sw.ports.some((p) => p.up && p.mbps >= 100) && sw.ports.every((p) => p.up || !p.mbps), JSON.stringify(sw.ports));
  assert.ok(top.nodes.filter((n) => !n.managed).every((n) => !n.ports));
  assert.equal((await call('GET', `/api/topology?site=${sites.a}&ports=2`)).status, 400);
});

test('queue 208: captions and frames are kept for everyone, by admins of the view', { timeout: 30000 }, async () => {
  const b = (await login(srv.base, 'topo-b-admin', 'Topo-B-Admin-1')).accessToken; const v = (await login(srv.base, 'topo-viewer', 'Topo-Viewer-Pass-1')).accessToken;
  const url = `/api/topology/notes?site=${sites.a}&dir=down`; const at = { kind: 'text', text: 'Hall', x: 5, y: -6 };
  assert.equal((await call('PUT', url, { notes: [{ ...at, text: '  Hall 1 ' }, { kind: 'frame', text: '', x: 0, y: 0, w: 300, h: 200 }] })).status, 200);
  const seen = async (dir) => (await call('GET', `/api/topology?site=${sites.a}&dir=${dir}`, undefined, v)).body.notes;
  assert.deepEqual(await seen('down'), [{ kind: 'text', text: 'Hall 1', x: 5, y: -6 }, { kind: 'frame', text: '', x: 0, y: 0, w: 300, h: 200 }]);
  assert.deepEqual(await seen('right'), [], 'each way to draw has its own');
  assert.deepEqual([(await call('PUT', url, { notes: [] }, v)).status, (await call('PUT', url, { notes: [] }, b)).status, (await call('PUT', '/api/topology/notes', { notes: [] }, b)).status], [403, 403, 403]);
  for (const bad of [{ ...at, kind: 'x' }, { ...at, text: ' ' }, { ...at, text: 'a\nb' }, { ...at, text: 'x'.repeat(201) }, { ...at, x: 1e7 }, { kind: 'frame', text: '', x: 0, y: 0, w: 5, h: 50 }, { ...at, color: 'red' }]) assert.equal((await call('PUT', url, { notes: [bad] })).status, 400, JSON.stringify(bad));
  assert.equal((await call('PUT', url, { notes: Array(201).fill(at) })).status, 400);
  assert.equal((await seen('down')).length, 2, 'a refused one changes nothing');
  assert.equal((await call('PUT', url, { notes: [] })).status, 200);
  assert.deepEqual(await seen('down'), []);
  assert.ok(JSON.stringify((await call('GET', '/api/activity')).body).includes('map-notes'), 'logged');
});

test('queue 209: the arranged map of the sites is kept by admins of all of them', { timeout: 30000 }, async () => {
  const b = (await login(srv.base, 'topo-b-admin', 'Topo-B-Admin-1')).accessToken; const v = (await login(srv.base, 'topo-viewer', 'Topo-Viewer-Pass-1')).accessToken;
  const key = `site:${sites.a}`; const body = { layout: { [key]: { x: 10, y: 20 } }, root: key };
  assert.deepEqual([(await call('PUT', '/api/topology/sites', body, v)).status, (await call('PUT', '/api/topology/sites', body, b)).status], [403, 403]);
  assert.equal((await call('PUT', '/api/topology/sites?dir=down', body)).status, 204);
  const seen = async (dir, who) => { const r = (await call('GET', `/api/topology/sites?dir=${dir}`, undefined, who)).body; return [r.layout, r.root]; };
  assert.deepEqual(await seen('down', v), [body.layout, key]);
  assert.deepEqual(await seen('right', v), [{}, key]);
  assert.deepEqual(await seen('down', b), [{}, ''], 'nothing of a site that is not theirs');
  for (const bad of [{ layout: { 'd:1': { x: 1, y: 1 } }, root: '' }, { layout: { 'site:01': { x: 1, y: 1 } }, root: '' }, { layout: { [key]: { x: 1e7, y: 1 } }, root: '' }, { layout: {}, root: 'x' }, { layout: {}, root: '', hidden: [] }]) assert.equal((await call('PUT', '/api/topology/sites', bad)).status, 400, JSON.stringify(bad));
  assert.equal((await call('GET', '/api/topology/sites?dir=plan')).status, 400);
  assert.equal((await call('PUT', '/api/topology/sites?dir=down', { layout: {}, root: '' })).status, 204);
  assert.deepEqual(await seen('down'), [{}, '']);
});

test('queue 210: captions: of the map of all sites only for those who see all; an edit from an old list is refused', { timeout: 30000 }, async () => {
  const v = (await login(srv.base, 'topo-viewer', 'Topo-Viewer-Pass-1')).accessToken; const one = { kind: 'text', text: 'Safe room', x: 1, y: 2 };
  assert.equal((await call('PUT', '/api/topology/notes', { notes: [one], base: [] })).status, 200);
  assert.deepEqual((await call('GET', '/api/topology')).body.notes, [one]);
  assert.deepEqual((await call('GET', '/api/topology', undefined, v)).body.notes, [], 'it may tell of a site that is not theirs');
  const late = await call('PUT', '/api/topology/notes', { notes: [], base: [] });
  assert.equal(late.status, 409);
  assert.match(late.body.error, /meanwhile/);
  assert.deepEqual((await call('GET', '/api/topology')).body.notes, [one]);
  assert.equal((await call('PUT', '/api/topology/notes', { notes: [], base: [one] })).status, 200);
});
