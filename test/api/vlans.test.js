// Queue 140 (SPEC M5, ADR-0014) on the simulator: the VLANs of a router and what
// a change would come to. Only to look at: it works in a read-only installation
// and on a router nobody marked for writing, and nothing reaches the router.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, answers } from '../helpers/mock.js';

let srv;
let root;
const id = {};
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const vlans = async (dev = 'vl-gw') => { const r = await call('GET', `/api/devices/${id[dev]}/vlans`); assert.equal(r.status, 200, r.text); return r.body; };
// what the page sends: the bridge as it is, with changes
const wantOf = (b, change = () => {}) => {
  const w = { bridge: b.name, filtering: b.filtering, pvid: b.pvid, tagged: b.tagged, ports: Object.fromEntries(b.ports.map((p) => [p.name, { pvid: p.pvid, tagged: p.tagged }])) };
  change(w);
  return w;
};
const plan = async (dev, w, token) => call('POST', `/api/devices/${id[dev]}/vlans/plan`, w, token);

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', READ_ONLY: 'true' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  for (const [name, ...tags] of [['vl-gw'], ['vl-off', 'sim-vlan-off'], ['vl-chip', 'sim-vlan-chip'], ['vl-none', 'sim-vlan-none']]) {
    const made = await call('POST', '/api/devices', { name, host: '10.81.0.1', enabled: false, siteId: hq, tags, username: 'admin', password: 'Stored-Pass-1' });
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, { name, host: hostFor(made.body.id, 81, answers), enabled: true, password: 'Stored-Pass-1' })).status, 200);
    id[name] = made.body.id;
  }
  await waitFor(async () => (await call('GET', '/api/devices')).body.filter((d) => d.name.startsWith('vl-')).every((d) => d.status === 'online') || null, 20000, 300);
});
after(() => srv.stop());

test('what is set: the ports, the VLANs, and the way Mayak comes', async () => {
  const v = await vlans();
  const [b] = v.bridges;
  assert.deepEqual([v.bridges.length, b.name, b.filtering, b.pvid, b.tagged, b.problem], [1, 'bridge-local', true, 1, ['10', '20'], '']);
  assert.deepEqual(b.ports.map((p) => [p.name, p.pvid, p.tagged]), [['ether2', 1, ['10']], ['ether3', 10, []], ['ether4', 20, []], ['ether5', 0, ['10', '20']]]);
  assert.deepEqual(b.members.find((m) => m.vlan === 10), { vlan: 10, tagged: ['bridge-local', 'ether2', 'ether5'], untagged: ['ether3'] });
  assert.deepEqual(b.ways, [{ bridge: 'bridge-local', port: 'ether2', tagged: true, vlan: 10, interface: 'vlan10-mgmt' }]);
  assert.deepEqual((await vlans('vl-none')).bridges, []);
});

test('a change: the VLANs afterwards, the commands and what takes them back', async () => {
  const [b] = (await vlans()).bridges;
  const same = (await plan('vl-gw', wantOf(b))).body;
  assert.deepEqual([same.do, same.undo, same.refused], [[], [], []], 'the bridge as it is needs no command');
  const p = (await plan('vl-gw', wantOf(b, (w) => { w.ports.ether4 = { pvid: 10, tagged: [] }; w.ports.ether3.tagged = ['30-31']; }))).body;
  assert.deepEqual(p.refused, []);
  assert.ok(p.do.some((x) => /port set .*ether4.* pvid=10/.test(x)) && p.do.some((x) => /vlan add .*vlan-ids=30 /.test(x)), p.do.join('\n'));
  assert.ok(p.undo.some((x) => /port set .*ether4.* pvid=20/.test(x)) && p.undo.length >= 3, p.undo.join('\n'));
  assert.deepEqual(p.members.find((m) => m.vlan === 10).untagged, ['ether3', 'ether4']);
  assert.deepEqual(p.members.find((m) => m.vlan === 31).tagged, ['ether3']);
});

test('refused, with the reason: what cuts Mayak off, and what makes no sense', async () => {
  const [b] = (await vlans()).bridges;
  const cut = (await plan('vl-gw', wantOf(b, (w) => { w.ports.ether2.tagged = ['20']; }))).body;
  assert.deepEqual(cut.refused, ['Mayak comes in by ether2 in VLAN 10 with a tag: the port must be tagged in it']);
  assert.ok(cut.do.length > 0, 'the commands are shown all the same');
  for (const [change, why] of [
    [(w) => { w.tagged = ['20']; }, /the bridge itself must be tagged in VLAN 10/],
    [(w) => { w.ports.ether3 = { pvid: 10, tagged: ['10'] }; }, /ether3: VLAN 10 with and without a tag at once/],
    [(w) => { w.ports.ether3.pvid = 5000; }, /there is no VLAN 5000/],
    [(w) => { w.ports.ether3.tagged = ['x']; }, /no VLAN: "x"/],
    [(w) => { delete w.ports.ether3; }, /nothing is said about ether3/],
    [(w) => { w.ports.ether9 = { pvid: 1, tagged: [] }; }, /ether9 is no port of bridge-local/],
    [(w) => { w.bridge = 'other'; }, /has no bridge/],
  ]) {
    const r = await plan('vl-gw', wantOf(b, change));
    assert.equal(r.status, 200, r.text);
    assert.match(r.body.refused.join(), why);
  }
  // VLANs in the switch chip: said at once, before anybody types
  assert.match((await vlans('vl-chip')).bridges[0].problem, /in the switch chip/);
});

test('filtering switched on: refused until the VLANs of Mayak are right', async () => {
  const [b] = (await vlans('vl-off')).bridges;
  assert.equal(b.filtering, false);
  const bad = (await plan('vl-off', wantOf(b, (w) => { w.filtering = true; w.ports.ether2 = { pvid: 10, tagged: [] }; }))).body;
  assert.match(bad.refused.join(), /Mayak comes in by ether2 without a tag: its untagged VLAN must be 1/);
  const good = (await plan('vl-off', wantOf(b, (w) => { w.filtering = true; w.ports.ether3 = { pvid: 10, tagged: [] }; }))).body;
  assert.deepEqual(good.refused, []);
  assert.match(good.do.at(-1), /vlan-filtering=yes/, 'filtering comes last');
});

test('who: operators and up, their own routers; nothing is written and nothing is logged as sent', async () => {
  createUser(srv, { username: 'vl-viewer', password: 'Viewer-Pass-12', role: 'viewer', sites: ['HQ'] });
  createUser(srv, { username: 'vl-north', password: 'North-Pass-123', role: 'operator', sites: ['BRANCH-NORTH'] });
  createUser(srv, { username: 'vl-op', password: 'Operator-Pass-1', role: 'operator', sites: ['HQ'] });
  const as = async (u, p) => (await login(srv.base, u, p)).accessToken;
  const [b] = (await vlans()).bridges;
  for (const [who, pass, status] of [['vl-viewer', 'Viewer-Pass-12', 403], ['vl-north', 'North-Pass-123', 403], ['vl-op', 'Operator-Pass-1', 200]]) {
    const token = await as(who, pass);
    assert.equal((await call('GET', `/api/devices/${id['vl-gw']}/vlans`, undefined, token)).status, status, who);
    assert.equal((await plan('vl-gw', wantOf(b), token)).status, status, who);
  }
  assert.equal((await plan('vl-gw', { ...wantOf(b), confirm: true })).status, 400, 'nothing here can be confirmed');
  assert.deepEqual((await call('GET', '/api/activity')).body.filter((x) => x.target?.startsWith('vl-') && !/^(device|user)-/.test(x.action)).map((x) => x.action), []);
  assert.equal((await call('GET', `/api/devices/${id['vl-gw']}`)).body.write_allowed, false);
});

// write-path audit A7: another address may be another router
test('another address: what was read from the router before is not shown any more', async () => {
  const read = (await vlans('vl-off')).readAt;
  assert.equal((await vlans('vl-off')).readAt, read, 'kept for the next plan');
  const r = await call('PUT', `/api/devices/${id['vl-off']}`, { name: 'vl-off', host: hostFor(id['vl-off'], 82, answers), password: 'Stored-Pass-1' });
  assert.equal(r.status, 200, r.text);
  assert.notEqual((await vlans('vl-off')).readAt, read);
});
