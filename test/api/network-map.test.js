// The network map (SPEC M12) on the simulated network (internal/poller/
// mock_map.go): cables told from echoes, a standby line, an unmanaged switch
// between devices, what is in the ports, names given by hand, who sees what,
// and the switches that turn it off.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, answers } from '../helpers/mock.js';

let srv;
let root;
let site;
let other;
const ids = {};

const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });

async function addDevice(name, siteId, tags) {
  const made = await call('POST', '/api/devices', { name, host: '10.89.0.1', siteId, enabled: false, username: 'mon', password: 'Map-Pass-89' });
  assert.equal(made.status, 201, made.text);
  const id = made.body.id;
  const r = await call('PUT', `/api/devices/${id}`, { name, host: hostFor(id, 89, answers), password: 'Map-Pass-89', tags, enabled: true });
  assert.equal(r.status, 200, r.text);
  ids[name] = id;
}

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  site = (await call('POST', '/api/sites', { name: 'MAP-A' })).body.id;
  other = (await call('POST', '/api/sites', { name: 'MAP-B' })).body.id;
  await addDevice('map-gw', site, ['sim-map', 'sim-no-wireguard']);
  await addDevice('map-core', site, ['sim-map', 'switch', 'sim-link-map-gw', 'sim-spare']);
  await addDevice('map-sw', site, ['sim-map', 'switch', 'sim-link-map-core']);
  await addDevice('map-ap', site, ['sim-map', 'ap', 'sim-link-map-sw']);
  await addDevice('map-d1', site, ['sim-map', 'switch', 'sim-link-map-core', 'sim-dumb-20']);
  await addDevice('map-d2', site, ['sim-map', 'switch', 'sim-link-map-core', 'sim-dumb-20']);
  await addDevice('map-else', other, ['sim-map', 'switch']);
  createUser(srv, { username: 'map-viewer', password: 'Map-Viewer-Pass-1', role: 'viewer', sites: ['MAP-A'] });
  createUser(srv, { username: 'map-oper', password: 'Map-Oper-Pass-12', role: 'operator', sites: ['MAP-A'] });
  createUser(srv, { username: 'map-b-admin', password: 'Map-B-Admin-12', role: 'admin', sites: ['MAP-B'] });
});
after(async () => { await srv.stop(); });

const cables = (top) => {
  const name = (k) => top.nodes.find((n) => n.key === k)?.name || k;
  return top.links.filter((l) => !l.a.startsWith('n:') && !l.b.startsWith('n:'))
    .flatMap((l) => l.ports.map((p) => [`${name(l.a)}/${p.a}`, `${name(l.b)}/${p.b}`].sort().join(' = ') + (p.standby ? ' standby' : ''))).sort();
};
const things = async (token = root, q = `?site=${site}`) => (await call('GET', `/api/topology/things${q}`, undefined, token)).body;
const portOf = (list, device, port) => list.devices.find((d) => d.deviceId === ids[device])?.ports.find((p) => p.port === port);

test('the cables, the standby line and the switch that says nothing', { timeout: 60000 }, async () => {
  const wire = `s:${ids['map-core']}:ether20`;
  const want = [
    `map-core/ether2 = map-gw/ether3`,
    `map-core/ether3 = map-gw/ether4 standby`,
    `map-core/ether4 = map-sw/ether2`,
    `map-ap/ether2 = map-sw/ether3`,
    `map-core/ether20 = ${wire}/`,
    `map-d1/ether2 = ${wire}/`,
    `map-d2/ether2 = ${wire}/`,
  ].map((s) => { const [, l, r, tail] = /^(\S+) = (\S+)(.*)$/.exec(s); return [l, r].sort().join(' = ') + tail; }).sort();
  let last;
  await waitFor(async () => {
    last = cables((await call('GET', `/api/topology?site=${site}`)).body);
    return JSON.stringify(last) === JSON.stringify(want);
  }, 40000, 400).catch(() => assert.deepEqual(last, want));
});

test('what is in the ports, by name and type', { timeout: 60000 }, async () => {
  const list = await waitFor(async () => {
    const l = await things();
    return portOf(l, 'map-sw', 'ether4')?.things[0]?.name && portOf(l, 'map-ap', 'wifi1')?.things.length ? l : null;
  }, 40000, 400);
  assert.equal(list.minutes, 10);
  const [pc] = portOf(list, 'map-sw', 'ether4').things;
  assert.deepEqual([pc.name, pc.kind, pc.online, pc.addresses.length], ['map-sw-pc1', 'pc', true, 1]);
  assert.equal(portOf(list, 'map-sw', 'ether5').leads, 'phone', 'a phone with a computer behind it');
  assert.equal(portOf(list, 'map-sw', 'ether6').things[0].kind, 'printer');
  assert.deepEqual(portOf(list, 'map-sw', 'ether6').hints.map((h) => h.kind), ['other-address'], 'the label names another address');
  const desks = portOf(list, 'map-sw', 'ether7');
  assert.equal(desks.leads, 'switch');
  assert.equal(desks.things.length, 4);
  assert.deepEqual(desks.hints.map((h) => h.kind), ['no-label']);
  assert.equal(portOf(list, 'map-sw', 'ether8').leads, 'vms');
  assert.ok(portOf(list, 'map-ap', 'wifi1').things.every((x) => x.wifi && x.kind === 'mobile'));
  // each thing is in one place only
  const macs = list.devices.flatMap((d) => d.ports.flatMap((p) => p.things.map((x) => x.mac)));
  assert.equal(new Set(macs).size, macs.length);
  const top = (await call('GET', `/api/topology?site=${site}`)).body;
  assert.ok(top.nodes.find((n) => n.name === 'map-sw').clients >= 11);
});

test('a thing switched off is remembered with its port and time', { timeout: 60000 }, async () => {
  const p = await waitFor(async () => {
    const x = portOf(await things(), 'map-sw', 'ether10');
    return x?.things[0]?.online === false ? x : null;
  }, 45000, 500);
  assert.equal(p.things[0].name, 'map-sw-old-pc');
  assert.ok(p.things[0].lastSeen > Date.now() - 120000 && p.things[0].lastSeen >= p.things[0].firstSeen);
});

test('a name and a type by hand; what a port leads to by hand', { timeout: 30000 }, async () => {
  const [x] = portOf(await things(), 'map-sw', 'ether7').things;
  const put = (body, token) => call('PUT', '/api/topology/things', { deviceId: ids['map-sw'], mac: x.mac, name: 'Till 1', kind: 'other', ...body }, token);
  assert.equal((await put({ kind: 'spaceship' })).status, 400);
  assert.equal((await put({ name: 'x'.repeat(61) })).status, 400);
  assert.equal((await put({ mac: '02:00:00:00:00:99' })).status, 404);
  assert.equal((await put({ extra: 1 })).status, 400);
  assert.equal((await put({})).status, 204);
  const named = portOf(await things(), 'map-sw', 'ether7').things.find((y) => y.mac === x.mac);
  assert.deepEqual([named.name, named.kind, named.byHand], ['Till 1', 'other', true]);
  const port = (body) => call('PUT', '/api/topology/ports', { deviceId: ids['map-sw'], port: 'ether7', kind: 'one', ...body });
  assert.equal((await port({ kind: 'x' })).status, 400);
  assert.equal((await port({ port: 'ether99' })).status, 404);
  assert.equal((await port({})).status, 204);
  assert.deepEqual([portOf(await things(), 'map-sw', 'ether7').leads, portOf(await things(), 'map-sw', 'ether7').sure], ['one', true]);
  assert.equal((await port({ kind: '' })).status, 204);
  assert.equal((await put({ name: '', kind: '' })).status, 204);
  assert.equal(portOf(await things(), 'map-sw', 'ether7').leads, 'switch', 'guessed again');
  // an unmanaged switch: a guess is in the list only, one said by hand is on the map
  const wire = `s:${ids['map-sw']}:ether7`;
  const drawn = async () => { const top = (await call('GET', `/api/topology?site=${site}`)).body; return { node: top.nodes.find((n) => n.key === wire), link: top.links.find((l) => l.b === wire) }; };
  assert.equal((await drawn()).node, undefined);
  assert.equal((await port({ kind: 'switch' })).status, 204);
  assert.equal((await call('PUT', '/api/topology/name', { node: wire, name: 'Till desk' })).status, 204);
  const { node, link } = await drawn();
  assert.deepEqual([node.port, node.own, node.managed, node.clients], ['ether7', 'Till desk', false, portOf(await things(), 'map-sw', 'ether7').things.filter((y) => y.online).length]);
  assert.deepEqual([link.a, link.ports[0].a, link.cables], [`d:${ids['map-sw']}`, 'ether7', 1]);
  assert.equal((await port({ kind: '' })).status, 204);
  assert.equal((await drawn()).node, undefined);
  const act = JSON.stringify((await call('GET', '/api/activity')).body);
  assert.ok(act.includes('map-thing') && act.includes('map-port'), 'logged');
});

test('who sees it: operators of the site; a viewer only the numbers', { timeout: 30000 }, async () => {
  const viewer = (await login(srv.base, 'map-viewer', 'Map-Viewer-Pass-1')).accessToken;
  const oper = (await login(srv.base, 'map-oper', 'Map-Oper-Pass-12')).accessToken;
  const b = (await login(srv.base, 'map-b-admin', 'Map-B-Admin-12')).accessToken;
  assert.equal((await call('GET', `/api/topology/things?site=${site}`, undefined, viewer)).status, 403);
  const top = await call('GET', `/api/topology?site=${site}`, undefined, viewer);
  assert.equal(top.status, 200);
  assert.ok(!/00:1B:21/i.test(top.text), 'no computer of anybody on a viewer\'s map');
  assert.equal((await call('GET', `/api/topology/things?site=${site}`, undefined, oper)).status, 200);
  assert.equal((await call('PUT', '/api/topology/ports', { deviceId: ids['map-sw'], port: 'ether7', kind: 'one' }, oper)).status, 403);
  assert.equal((await call('GET', `/api/topology/things?site=${site}`, undefined, b)).status, 403);
  const all = await things(b, '');
  assert.deepEqual(all.devices.map((d) => d.deviceId), [ids['map-else']]);
  assert.ok([403, 404].includes((await call('PUT', '/api/topology/ports', { deviceId: ids['map-sw'], port: 'ether7', kind: 'one' }, b)).status));
  assert.equal((await call('POST', `/api/topology/read?site=${site}`, undefined, viewer)).status, 403);
  assert.equal((await call('POST', `/api/topology/read?site=${site}`, undefined, b)).status, 403);
  await waitFor(async () => (await call('POST', `/api/topology/read?site=${site}`, undefined, oper)).status === 202, 10000, 200);
  const sites = (await call('GET', '/api/topology/sites', undefined, b)).body;
  assert.deepEqual(sites.sites.map((s) => s.name), ['MAP-B']);
});

test('one device left out by its tag; all of it off by the setting', { timeout: 60000 }, async () => {
  const d = (await call('GET', `/api/devices/${ids['map-ap']}`)).body;
  assert.equal((await call('PUT', `/api/devices/${d.id}`, { name: d.name, host: d.host, tags: [...d.tags, 'no-map'] })).status, 200);
  const at = (await things()).devices.find((x) => x.deviceId === d.id).readAt;
  await waitFor(async () => (await things()).devices.find((x) => x.deviceId === ids['map-sw']).readAt > at + 6000, 30000, 500);
  assert.ok((await things()).devices.find((x) => x.deviceId === d.id).readAt <= at + 2500, 'not read any more');

  assert.equal((await call('PUT', '/api/settings', { values: { 'map.minutes': 0 } })).status, 200);
  await waitFor(async () => (await things()).devices.every((x) => x.readAt === null), 15000, 300);
  const list = await things();
  assert.equal(list.minutes, 0);
  assert.ok(portOf(list, 'map-sw', 'ether4').things.every((x) => !x.online), 'known, but not as connected now');
  assert.equal((await call('POST', `/api/topology/read?site=${site}`)).status, 409);
});
