// Routers whose own DNS answers the internet (queue 91, SPEC M16.8) on the
// simulator: judged from the last backup, so no router is asked; the button's
// live answer judges by the same rules.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv; let root; let hq;
const dev = {};
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });
const save = async (name, over) => {
  const r = await call('PUT', `/api/devices/${dev[name].id}`, root, { name, host: dev[name].host, ...over });
  assert.equal(r.status, 200, r.text);
};
const backUp = async (name) => { const r = await call('POST', `/api/devices/${dev[name].id}/backup`); assert.ok(r.body.complete, r.text); };
const security = async (token = root, q = '') => (await call('GET', `/api/security${q}`, token)).body;
const listed = async () => (await security()).openDNS.map((x) => `${x.name} ${x.verdict}`).sort();

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  const site = await call('POST', '/api/sites', root, { name: 'HQ' });
  assert.equal(site.status, 201, site.text);
  hq = site.body.id;
  // dns-open lets UDP 53 in from the internet, dns-shut drops what comes from
  // the uplink, dns-lan has no uplink anybody knows of
  for (const [name, tags] of [['dns-open', ['sim-open-dns']], ['dns-shut', []], ['dns-lan', ['sim-no-wan']], ['dns-new', []]]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.95.0.1', enabled: false, siteId: hq, tags: [], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    dev[name] = { id: made.body.id, host: hostFor(made.body.id, 95, writable) };
    await save(name, { enabled: true, tags, password: 'Stored-Pass-1' });
  }
  await waitFor(async () => (await call('GET', '/api/devices')).body.every((d) => d.last_check) || null, 20000, 200);
});
after(() => srv.stop());

test('queue 91: DNS judged from the last backup of each router', { timeout: 60000 }, async () => {
  let s = await security();
  assert.deepEqual([s.openDNS, s.dns], [[], { judged: 0, closed: 0, noBackup: 4 }], 'without a backup nothing is said');
  for (const name of ['dns-open', 'dns-shut', 'dns-lan']) await backUp(name);
  s = await security();
  assert.deepEqual(s.openDNS.map((x) => `${x.name} ${x.verdict}`).sort(), ['dns-lan unknown', 'dns-open open']);
  assert.deepEqual(s.dns, { judged: 3, closed: 1, noBackup: 1 });
  const x = s.openDNS.find((o) => o.name === 'dns-open');
  assert.match(x.why, /^UDP: from ether1: rule on line \d+ of the backup accepts it$/);
  assert.deepEqual([x.id, x.site, x.service, x.port, x.rule], [dev['dns-open'].id, 'HQ', 'dns', 53, undefined]);
  assert.ok(Date.now() - x.checkedAt < 60000, 'when the router still had this configuration');
  // the line said is the rule: an admin finds it in the backup
  const last = (await call('GET', `/api/devices/${x.id}/backups`)).body[0];
  const text = (await call('GET', `/api/backups/${last.id}`)).body.text.split('\n');
  assert.match(text[Number(/line (\d+)/.exec(x.why)[1]) - 1], /^add action=accept .*dst-port=53 protocol=udp/);
  assert.ok(!s.openServices.some((o) => o.service === 'dns'), 'IP services stay a list of their own');
  assert.deepEqual((await security(root, `?device=${dev['dns-shut'].id}`)).openDNS, []);
});

test('queue 174: the IP services are judged by the last backup at once; without one nothing is said', { timeout: 30000 }, async () => {
  const of = async (name, token) => (await security(token)).openServices.find((o) => o.name === name && o.service === 'ssh');
  const shut = await of('dns-shut');
  assert.equal(shut.verdict, 'closed');
  assert.match(shut.why, /^ether1: rule on line \d+ of the backup drops it$/);
  assert.ok(Date.now() - shut.checkedAt < 120000);
  assert.equal((await of('dns-lan')).verdict, 'unknown');
  const fresh = await of('dns-new');
  assert.deepEqual([fresh.verdict, fresh.why, fresh.checkedAt], [undefined, undefined, undefined]);
  const order = (await security()).openServices.map((o) => o.verdict || 'unknown');
  assert.ok(order.lastIndexOf('unknown') < order.indexOf('closed'), `the closed ones last: ${order}`);
  createUser(srv, { username: 'svc-view', password: 'View-Pass-1234', role: 'viewer', sites: ['HQ'] });
  const seen = await of('dns-shut', (await login(srv.base, 'svc-view', 'View-Pass-1234')).accessToken);
  assert.deepEqual([seen.verdict, seen.why], ['closed', undefined], 'a viewer sees no rule');
});

test('queue 91: the router itself is asked by the button; same rules', { timeout: 30000 }, async () => {
  const live = async (name) => (await call('GET', `/api/devices/${dev[name].id}/exposure`)).body.services.find((o) => o.service === 'dns');
  assert.deepEqual(await live('dns-open'), { service: 'dns', port: 53, verdict: 'open', why: 'UDP: from ether1: rule #0 accepts it', rule: 0 });
  assert.equal((await live('dns-shut')).verdict, 'closed');
  assert.equal((await live('dns-lan')).verdict, 'unknown');
});

test('queue 91: a viewer sees the verdict, not the rule; another site nothing', async () => {
  createUser(srv, { username: 'dns-view', password: 'View-Pass-1234', role: 'viewer' });
  assert.equal((await call('POST', '/api/sites', root, { name: 'NORTH' })).status, 201);
  createUser(srv, { username: 'dns-north', password: 'North-Pass-1234', role: 'admin', sites: ['NORTH'] });
  const seen = (await security((await login(srv.base, 'dns-view', 'View-Pass-1234')).accessToken)).openDNS.find((o) => o.name === 'dns-open');
  assert.deepEqual([seen.verdict, seen.why], ['open', '']);
  const north = await security((await login(srv.base, 'dns-north', 'North-Pass-1234')).accessToken);
  assert.deepEqual([north.openDNS, north.dns], [[], { judged: 0, closed: 0, noBackup: 0 }]);
});

test('queue 91: no uplink said by hand, an acknowledgement, and a new backup take a router off the list', { timeout: 30000 }, async () => {
  assert.equal((await call('PUT', `/api/devices/${dev['dns-lan'].id}/uplinks`, root, { interfaces: [] })).status, 200);
  // queue 187: a device inside is said to be inside, on its page too, and no router is asked
  const inner = (await call('GET', '/api/security', root)).body.openServices.filter((x) => x.id === dev['dns-lan'].id);
  assert.ok(inner.length, 'the simulator leaves services open');
  assert.deepEqual([...new Set(inner.map((x) => x.verdict))], ['inside']);
  const live = await call('GET', `/api/devices/${dev['dns-lan'].id}/exposure`, root);
  assert.equal(live.status, 200, live.text);
  assert.deepEqual([live.body.uplinks, [...new Set(live.body.services.map((x) => x.verdict))]], [[], ['inside']]);
  assert.deepEqual(await listed(), ['dns-open open'], 'nothing leads outside from a router with no uplink');
  const ack = await call('POST', '/api/acks', root, { kind: 'open-service', deviceIds: [dev['dns-open'].id], ref: 'dns', reason: 'a public resolver', days: 30 });
  assert.equal(ack.status, 200, ack.text);
  assert.deepEqual(await listed(), []);
  assert.equal((await call('DELETE', '/api/acks', root, { kind: 'open-service', deviceId: dev['dns-open'].id, ref: 'dns' })).status, 200);
  assert.deepEqual(await listed(), ['dns-open open']);
  await save('dns-open', { tags: [] }); // the rule is taken away on the router
  assert.deepEqual(await listed(), ['dns-open open'], 'the last backup still has it');
  await backUp('dns-open');
  assert.deepEqual(await listed(), []);
  assert.deepEqual((await security()).dns, { judged: 3, closed: 2, noBackup: 1 });
});

test('queue 125: a drop for all-ethernet closes a port of the router; one Mayak cannot decide is named', { timeout: 30000 }, async () => {
  await save('dns-shut', { tags: ['sim-odd-drops'] });
  const by = Object.fromEntries((await call('GET', `/api/devices/${dev['dns-shut'].id}/exposure?fresh=1`)).body.services.map((x) => [x.service, x]));
  assert.deepEqual([by.ssh.verdict, by.ssh.why, by.ssh.rule], ['closed', 'ether1: rule #1 drops it', 1]);
  assert.equal(by.dns.verdict, 'open');
  assert.equal(by.dns.why, 'from ether1: no input rule drops it (the chain accepts what is left); not counted: rule #0 may drop it (time=0s-8h,mon)');
});
