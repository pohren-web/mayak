import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, storedInClear } from '../helpers/server.js';

let srv;
let token;
before(async () => {
  // fast polling so devices created by earlier tests get a status quickly
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  token = await adminToken(srv.base);
});
after(async () => { await srv.stop(); });

const RFC5737 = /^(192\.0\.2|198\.51\.100|203\.0\.113)\./;

test('demo fleet: 12 devices in 4 sites, tagged demo, documentation-only addresses', async () => {
  const r = await http(srv.base, 'GET', '/api/devices', { token });
  assert.equal(r.status, 200);
  assert.equal(r.body.length, 12);
  for (const d of r.body) {
    assert.ok(d.tags.includes('demo'), `${d.name} not tagged demo`);
    assert.match(d.host, RFC5737);
  }
  const sites = await http(srv.base, 'GET', '/api/sites', { token });
  assert.deepEqual(sites.body.map((s) => s.name).sort(), ['BRANCH-EAST', 'BRANCH-NORTH', 'BRANCH-SOUTH', 'HQ']);
});

test('device responses never contain credentials', async () => {
  const r = await http(srv.base, 'GET', '/api/devices/1', { token });
  assert.equal(r.status, 200);
  for (const k of ['password_enc', 'password', 'snmp_community']) assert.ok(!(k in r.body), `leaks ${k}`);
  assert.equal(r.body.hasCredentials, true);
});

test('router passwords are not stored in clear (AES-256-GCM at rest)', async () => {
  const password = `Pw-${Date.now().toString(36)}-q9`;
  const r = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'pw-at-rest', host: '192.0.2.210', username: 'u', password } });
  assert.equal(r.status, 201);
  assert.ok(!(await storedInClear(srv.dataDir, password)), 'router password found in the data dir');
});

test('create / read / update / duplicate / delete', async () => {
  const created = await http(srv.base, 'POST', '/api/devices', {
    token, body: { name: 'lab-1', host: '192.0.2.200', username: 'u', password: 'p', method: 'ssh', tags: ['lab'] },
  });
  assert.equal(created.status, 201);
  const id = created.body.id;
  assert.equal(created.body.hasCredentials, true);
  assert.ok(!('password_enc' in created.body));

  const upd = await http(srv.base, 'PUT', `/api/devices/${id}`, { token, body: { name: 'lab-1b', host: '192.0.2.200', tags: ['lab', 'x'] } });
  assert.equal(upd.status, 200);
  assert.equal(upd.body.name, 'lab-1b');
  assert.equal(upd.body.hasCredentials, true, 'password kept when not re-sent');

  // a new address needs the password again: it is never sent there unasked (attack review A1)
  const moved = await http(srv.base, 'PUT', `/api/devices/${id}`, { token, body: { name: 'lab-1b', host: '192.0.2.201' } });
  assert.equal(moved.status, 400);
  const movedWith = await http(srv.base, 'PUT', `/api/devices/${id}`, { token, body: { name: 'lab-1b', host: '192.0.2.201', password: 'p2' } });
  assert.equal(movedWith.status, 200);
  assert.equal(movedWith.body.host, '192.0.2.201');
  assert.equal(movedWith.body.hasCredentials, true);

  const dup = await http(srv.base, 'POST', `/api/devices/${id}/duplicate`, { token, body: { name: 'lab-2', host: '192.0.2.202' } });
  assert.equal(dup.status, 201);
  assert.equal(dup.body.hasCredentials, false, 'credentials never carried to the copy (attack review A1)');
  assert.equal(dup.body.username, 'u');

  assert.equal((await http(srv.base, 'DELETE', `/api/devices/${id}`, { token })).status, 200);
  assert.equal((await http(srv.base, 'GET', `/api/devices/${id}`, { token })).status, 404);
});

test('validation: name and host are required on create and update', async () => {
  assert.equal((await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'x' } })).status, 400);
  assert.equal((await http(srv.base, 'PUT', '/api/devices/1', { token, body: { host: '192.0.2.9' } })).status, 400);
});

test('filters: text search, site, status, tag', async () => {
  const q = await http(srv.base, 'GET', '/api/devices?q=north', { token });
  assert.equal(q.body.length, 4);
  const sites = (await http(srv.base, 'GET', '/api/sites', { token })).body;
  const hq = sites.find((s) => s.name === 'HQ');
  const bySite = await http(srv.base, 'GET', `/api/devices?site=${hq.id}`, { token });
  assert.equal(bySite.body.length, 3);
  const byTag = await http(srv.base, 'GET', '/api/devices?tag=switch', { token });
  assert.ok(byTag.body.length >= 1 && byTag.body.every((d) => d.tags.includes('switch')));
});

test('poller fills status, dashboard and metric history', async () => {
  await waitFor(async () => {
    const r = await http(srv.base, 'GET', '/api/dashboard', { token });
    return r.body.summary.unknown === 0;
  }, 15000);
  const dash = await http(srv.base, 'GET', '/api/dashboard', { token });
  const count = (await http(srv.base, 'GET', '/api/devices', { token })).body.length;
  assert.equal(dash.body.summary.total, count);
  assert.equal(dash.body.summary.online + dash.body.summary.offline, count);
  assert.ok(dash.body.grouped.some((g) => g.site === 'HQ'));
  const avail = await http(srv.base, 'GET', '/api/metrics/1/available', { token });
  assert.ok(avail.body.includes('cpu'));
  const cpu = await http(srv.base, 'GET', '/api/metrics/1?metric=cpu&range=1h', { token });
  assert.ok(cpu.body.points.length >= 1);
});

test('unknown API route returns JSON 404', async () => {
  const r = await http(srv.base, 'GET', '/api/nope', { token });
  assert.equal(r.status, 404);
  assert.equal(typeof r.body, 'object');
});

// SPEC M3.5: every numeric /system health sensor has its own history, asked
// for as metric "sensor:<name>"; states (psu1-state) are not history.
test('sensor history: listed with the metrics and read like them', { timeout: 30000 }, async () => {
  const withFans = await waitFor(async () => {
    const list = (await http(srv.base, 'GET', '/api/devices', { token })).body;
    return list.find((d) => d.health.some((h) => h.name === 'fan1-speed'));
  }, 15000, 250);
  const avail = await waitFor(async () => {
    const r = (await http(srv.base, 'GET', `/api/metrics/${withFans.id}/available`, { token })).body;
    return r.includes('sensor:fan1-speed') ? r : null;
  }, 15000, 250);
  assert.ok(!avail.some((m) => /state/.test(m)), `a state listed as history: ${avail}`);
  const r = await http(srv.base, 'GET', `/api/metrics/${withFans.id}?metric=${encodeURIComponent('sensor:fan1-speed')}&range=1h`, { token });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.metric, 'sensor:fan1-speed');
  assert.ok(r.body.points.length >= 1 && r.body.points[0].value > 1000, JSON.stringify(r.body.points));
  for (const bad of ['sensor:Fan1', 'sensor:', 'sensor:a;b']) {
    const x = await http(srv.base, 'GET', `/api/metrics/${withFans.id}?metric=${encodeURIComponent(bad)}&range=1h`, { token });
    assert.equal(x.status, 400, `${bad}: ${x.status}`);
  }
  const none = await http(srv.base, 'GET', `/api/metrics/${withFans.id}?metric=${encodeURIComponent('sensor:no-such')}&range=1h`, { token });
  assert.deepEqual(none.body.points, []);
});

// SPEC M3.5: SFP optics — the modules as last read on the device, their
// readings as history under "sensor:sfp.<default-name>.<reading>"; a cage
// without light has no receive reading; a device without cages has none.
test('SFP optics: last read on the device, history per reading', { timeout: 30000 }, async () => {
  const dev = await waitFor(async () => {
    const list = (await http(srv.base, 'GET', '/api/devices', { token })).body;
    return list.find((d) => d.sfp.length === 2);
  }, 15000, 250);
  const [lit, dark] = dev.sfp;
  assert.equal(lit.port, 'sfp-sfpplus1');
  assert.ok(lit.rxPower < 0 && lit.txPower < 0 && lit.temp > 0 && lit.voltage > 3 && lit.biasMa > 0, JSON.stringify(lit));
  assert.equal(lit.vendor, 'MikroTik');
  assert.equal(dark.rxLoss, true);
  assert.equal(dark.rxPower, null);
  const list = (await http(srv.base, 'GET', '/api/devices', { token })).body;
  assert.ok(list.some((d) => d.status === 'online' && Array.isArray(d.sfp) && d.sfp.length === 0), 'a device without cages lists none');
  const avail = (await http(srv.base, 'GET', `/api/metrics/${dev.id}/available`, { token })).body;
  assert.ok(avail.includes('sensor:sfp.sfp-sfpplus1.rx') && avail.includes('sensor:sfp.sfp-sfpplus2.tx'), String(avail));
  assert.ok(!avail.includes('sensor:sfp.sfp-sfpplus2.rx'), 'no light is no reading');
  const r = await http(srv.base, 'GET', `/api/metrics/${dev.id}?metric=${encodeURIComponent('sensor:sfp.sfp-sfpplus1.rx')}&range=1h`, { token });
  assert.equal(r.status, 200, r.text);
  assert.ok(r.body.points.length >= 1 && r.body.points[0].value < 0, JSON.stringify(r.body.points));
  for (const bad of ['sensor:sfp.ether1.rx', 'sensor:sfp.sfp1.power', 'sensor:sfp.sfp1"x.rx']) {
    const x = await http(srv.base, 'GET', `/api/metrics/${dev.id}?metric=${encodeURIComponent(bad)}&range=1h`, { token });
    assert.equal(x.status, 400, `${bad}: ${x.status}`);
  }
});

// SPEC M3.5: the traffic of every running interface, per minute and up.
test('traffic history: listed per device and read per interface', { timeout: 40000 }, async () => {
  const list = (await http(srv.base, 'GET', '/api/devices', { token })).body;
  const dev = list.find((d) => d.status === 'online') || list[0];
  const names = await waitFor(async () => {
    const r = (await http(srv.base, 'GET', `/api/traffic/${dev.id}/interfaces`, { token })).body;
    return Array.isArray(r) && r.length ? r : null;
  }, 20000, 250);
  const r = await http(srv.base, 'GET', `/api/traffic/${dev.id}?iface=${encodeURIComponent(names[0])}&range=1h`, { token });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.stepMs, 60000);
  assert.ok(r.body.points.length >= 1, JSON.stringify(r.body));
  const p = r.body.points[0];
  assert.deepEqual(Object.keys(p).sort(), ['rx', 'rxPeak', 'ts', 'tx', 'txPeak']);
  assert.ok(p.rx >= 0 && p.tx >= 0 && p.rxPeak === null, JSON.stringify(p));
  assert.equal((await http(srv.base, 'GET', `/api/traffic/${dev.id}?iface=${encodeURIComponent(names[0])}&range=24h`, { token })).body.stepMs, 300000);
  for (const [q, why] of [['range=1h', 'no iface'], [`iface=${encodeURIComponent(names[0])}&range=2h`, 'bad range'], [`iface=ether1&range=1h&x=1`, 'unknown parameter']]) {
    assert.equal((await http(srv.base, 'GET', `/api/traffic/${dev.id}?${q}`, { token })).status, 400, why);
  }
  assert.deepEqual((await http(srv.base, 'GET', `/api/traffic/${dev.id}?iface=no-such&range=1h`, { token })).body.points, []);
  assert.equal((await http(srv.base, 'GET', '/api/traffic/999999/interfaces', { token })).status, 404);

  // queue 36: the last hour of every physical port in one request, for the faceplate
  const detail = (await http(srv.base, 'GET', `/api/devices/${dev.id}`, { token })).body;
  const phys = detail.interfaces.filter((i) => ['ether', 'sfp', 'sfp-sfpplus', 'combo'].includes(i.type)).map((i) => i.name).sort();
  assert.ok(phys.length, 'the mock device has physical ports');
  const ports = await waitFor(async () => {
    const x = await http(srv.base, 'GET', `/api/traffic/${dev.id}/ports`, { token });
    assert.equal(x.status, 200, x.text);
    return Object.values(x.body.ports).some((pts) => pts.length) ? x.body : null;
  }, 20000, 250);
  assert.equal(ports.stepMs, 60000);
  assert.deepEqual(Object.keys(ports.ports).sort(), phys, 'physical ports only');
  assert.ok(!Object.keys(ports.ports).some((n) => /bridge|vlan|wg/.test(n)));
  assert.equal((await http(srv.base, 'GET', `/api/traffic/${dev.id}/ports?range=1h`, { token })).status, 400);
  assert.equal((await http(srv.base, 'GET', '/api/traffic/999999/ports', { token })).status, 404);
});

// SPEC M3.5: the holes in the poll history.
test('history gaps: report shape and strict input', async () => {
  const r = await http(srv.base, 'GET', '/api/history/gaps?range=24h&min=5', { token });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.range, '24h');
  assert.equal(r.body.minMinutes, 5);
  assert.ok(Array.isArray(r.body.mayak) && Array.isArray(r.body.devices), JSON.stringify(r.body));
  assert.equal(typeof r.body.devicesChecked, 'number');
  assert.equal((await http(srv.base, 'GET', '/api/history/gaps', { token })).body.range, '7d');
  for (const q of ['range=1h', 'min=4', 'min=1441', 'min=x', 'x=1']) {
    assert.equal((await http(srv.base, 'GET', `/api/history/gaps?${q}`, { token })).status, 400, q);
  }
  assert.equal((await http(srv.base, 'GET', '/api/history/gaps')).status, 401);
});
