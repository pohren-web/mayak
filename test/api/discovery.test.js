// Discovery (SPEC M12, M2.8) on the simulator: the neighbours that are no
// device here, a scan of addresses (simulated: the mock provider contacts
// nothing), adding what was found, and who may do what. The live knock and
// the addresses it never contacts are in live-safety.test.js.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
const sites = {};

async function call(method, url, body, token = root) { return http(srv.base, method, url, { token, body }); }

async function scanned(token = root) {
  return waitFor(async () => {
    const st = (await call('GET', '/api/discovery/scan', undefined, token)).body;
    return st.state !== 'running' ? st : null;
  }, 20000, 100);
}

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  sites.a = (await call('POST', '/api/sites', { name: 'DISC-A' })).body.id;
  sites.b = (await call('POST', '/api/sites', { name: 'DISC-B' })).body.id;
  createUser(srv, { username: 'disc-site-admin', password: 'Disc-Site-Admin-1', role: 'admin', sites: ['DISC-A'] });
  createUser(srv, { username: 'disc-viewer', password: 'Disc-Viewer-Pass-1', role: 'viewer', sites: ['DISC-A'] });
});
after(async () => { await srv.stop(); });

test('neighbours that are no device here, with the devices that see them', { timeout: 30000 }, async () => {
  const list = await waitFor(async () => {
    const r = await call('GET', '/api/discovery/neighbours');
    assert.equal(r.status, 200, r.text);
    return r.body.neighbours.some((n) => n.address) ? r.body.neighbours : null;
  }, 20000, 300);
  const n = list.find((c) => c.address);
  assert.match(n.address, /^192\.0\.2\.1\d\d$/);
  assert.match(n.identity, /^neighbor-\d+$/);
  assert.equal(n.mikrotik, true);
  assert.ok(n.seenBy.length >= 1);
  // the simulator: every fourth neighbour reported no address and has it from the ARP table (SPEC M16.9)
  for (const c of list.filter((x) => x.address)) {
    assert.equal(c.fromArp === true, Number(c.identity.split('-')[1]) % 4 === 0, `${c.identity} fromArp`);
  }
  assert.ok(list.every((c) => c.cves === 0), 'the NVD feed is off here: no CVE counted');
  const names = (await call('GET', '/api/devices')).body.map((d) => d.name.toLowerCase());
  for (const c of list) assert.ok(!names.includes(c.identity.toLowerCase()), `${c.identity} is a device here`);
  assert.equal((await call('GET', '/api/discovery/neighbours?x=1')).status, 400);
});

test('a scan: what answers, the devices here among it, adding the rest', { timeout: 40000 }, async () => {
  const bad = [
    [{ ranges: '10.0.0.0/8' }, /at most 4096/],
    [{ ranges: 'router.lan' }, /DNS names/],
    [{ ranges: '224.0.0.1' }, /multicast/],
    [{ ranges: '192.0.2.1', ports: { ssh: 0, https: 0, http: 0 } }, /at least one port/],
    [{ ranges: '192.0.2.1', ports: { ssh: 70000, https: 0, http: 0 } }, /ports\.ssh/],
    [{ ranges: '192.0.2.1', extra: 1 }, /./],
  ];
  for (const [body, re] of bad) {
    const r = await call('POST', '/api/discovery/scan', body);
    assert.equal(r.status, 400, JSON.stringify(body));
    assert.match(r.body.error, re);
  }
  assert.equal((await call('DELETE', '/api/discovery/scan')).status, 409, 'nothing to stop');

  const started = await call('POST', '/api/discovery/scan', { ranges: '192.0.2.0/27, 192.0.2.248-249' });
  assert.equal(started.status, 202, started.text);
  assert.equal(started.body.total, 32);
  const st = await scanned();
  assert.equal(st.state, 'done');
  assert.equal(st.done, st.total);
  const at = (a) => st.results.find((r) => r.address === a);
  assert.equal(at('192.0.2.1').device.name, 'east-gw');
  assert.equal(at('192.0.2.1').routeros, true);
  assert.equal(at('192.0.2.1').services[0].detail, 'SSH-2.0-ROSSSH');
  assert.equal(at('192.0.2.10').device.name, 'hq-gw');
  const fresh = at('192.0.2.3');
  assert.ok(fresh && fresh.routeros && !fresh.device, JSON.stringify(fresh));
  assert.ok(st.results.every((r) => r.services.length > 0), 'only what answered is listed');

  // add two: one new, one already here; all disabled, into a site
  const added = await call('POST', '/api/discovery/add', {
    devices: [{ host: '192.0.2.3', name: 'found-3' }, { host: '192.0.2.1', name: 'again' }, { host: '192.0.2.3', name: 'twice' }],
    siteId: sites.a, method: 'ssh', username: 'mayak-ro', password: 'Found-Pass-3', tags: ['found'],
  });
  assert.equal(added.status, 200, added.text);
  assert.deepEqual(added.body.added.map((a) => a.name), ['found-3']);
  assert.deepEqual(added.body.skipped.map((s) => s.name).sort(), ['again', 'twice']);
  const dev = (await call('GET', `/api/devices/${added.body.added[0].id}`)).body;
  assert.equal(dev.host, '192.0.2.3');
  assert.equal(dev.enabled, false, 'added disabled unless asked');
  assert.equal(dev.site_id, sites.a);
  assert.deepEqual(dev.tags, ['found']);
  assert.equal(JSON.stringify(dev).includes('Found-Pass-3'), false);
  const again = await scanned();
  assert.equal(again.results.find((r) => r.address === '192.0.2.3').device.name, 'found-3', 'the result knows it now');

  const log = (await call('GET', '/api/activity?limit=50')).body;
  const items = log.items || log;
  assert.ok(items.some((e) => e.action === 'network-scan' && /192\.0\.2\.0\/27/.test(e.target)), 'the scan is in the activity log');
  assert.ok(items.some((e) => e.action === 'devices-discovered' && /found-3/.test(e.detail) && /added disabled/.test(e.detail)));
  assert.equal(JSON.stringify(items).includes('Found-Pass-3'), false);

  for (const body of [
    { devices: [], method: 'ssh', username: 'x' },
    { devices: [{ host: '192.0.2.4' }], method: 'snmp', username: 'x' },
    { devices: [{ host: '192.0.2.4' }], method: 'ssh', username: '' },
    { devices: [{ host: 'bad host!' }], method: 'ssh', username: 'x' },
    { devices: [{ host: '192.0.2.4', port: 1 }], method: 'ssh', username: 'x' },
  ]) {
    assert.equal((await call('POST', '/api/discovery/add', body)).status, 400, JSON.stringify(body));
  }
});

test('stopping a scan', { timeout: 30000 }, async () => {
  await scanned();
  const r = await call('POST', '/api/discovery/scan', { ranges: '10.40.0.0/20' });
  assert.equal(r.status, 202, r.text);
  assert.equal((await call('DELETE', '/api/discovery/scan')).status, 204);
  const st = await scanned();
  assert.equal(st.state, 'cancelled');
  assert.ok(st.done < st.total);
});

test('a scan once a day tells of a MikroTik that is no device here, each address once', { timeout: 60000 }, async () => {
  await scanned();
  const got = [];
  const recv = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push({ path: req.url, body: JSON.parse(body) }); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  try {
    const url = `http://127.0.0.1:${recv.address().port}`;
    for (const h of [{ name: 'every', url: `${url}/every` }, { name: 'one-site', url: `${url}/site`, siteIds: [sites.a] }]) {
      const r = await call('POST', '/api/webhooks', { format: 'json', events: ['scan.found'], ...h });
      assert.equal(r.status, 201, r.text);
    }
    assert.deepEqual((await call('GET', '/api/discovery/schedule')).body, { plan: null }, 'off until an admin saves it');
    assert.equal((await call('DELETE', '/api/discovery/schedule')).status, 404);
    for (const body of [{ ranges: '10.41.0.0/30' }, { ranges: '10.41.0.0/30', hour: 24 }, { ranges: '', hour: 3 }, { ranges: '10.0.0.0/8', hour: 3 }, { ranges: '10.41.0.1', hour: 3, ports: { ssh: 0, https: 0, http: 0 } }, { ranges: '10.41.0.1', hour: 3, password: 'x' }]) {
      assert.equal((await call('PUT', '/api/discovery/schedule', body)).status, 400, JSON.stringify(body));
    }

    // this hour has come: it runs at once. (The server's clock: a new hour
    // between the two would put it off until tomorrow, so ask again then.)
    const plan = async (ranges) => {
      const was = (await call('GET', '/api/discovery/schedule')).body.plan?.lastAt || 0;
      return waitFor(async () => {
        const r = await call('PUT', '/api/discovery/schedule', { ranges, hour: new Date().getHours() });
        assert.equal(r.status, 204, r.text);
        return waitFor(async () => { const { plan: p } = (await call('GET', '/api/discovery/schedule')).body; return p.lastAt > was ? p : null; }, 12000, 100).catch(() => null);
      }, 30000, 100);
    };
    const first = await plan('10.41.0.1-2');
    assert.deepEqual([first.ranges, first.ssh, first.by, first.lastFound, first.lastNew], ['10.41.0.1-2', 22, 'admin', 2, 2]);
    const told = await waitFor(() => got[0], 10000, 100);
    assert.equal(told.path, '/every');
    assert.deepEqual(told.body.data.found.map((f) => f.address), ['10.41.0.1', '10.41.0.2']);
    assert.match(told.body.summary, /10\.41\.0\.1/);

    const added = await call('POST', '/api/discovery/add', { devices: [{ host: '10.41.0.3', name: 'known-now' }], method: 'ssh', username: 'x' });
    assert.equal(added.status, 200, added.text);
    const second = await plan('10.41.0.1-4');
    assert.deepEqual([second.lastFound, second.lastNew], [3, 1], 'a device here is not found, one told is not new');
    const next = await waitFor(() => got[1], 10000, 100);
    assert.deepEqual(next.body.data.found.map((f) => f.address), ['10.41.0.4']);
    assert.ok(got.every((g) => g.path === '/every'), 'a webhook of one site is not told what is no site of its');

    const log = (await call('GET', '/api/activity?limit=50')).body;
    assert.ok(log.some((e) => e.action === 'scan-schedule' && /10\.41\.0\.1-4/.test(e.target)));
    assert.equal((await call('DELETE', '/api/discovery/schedule')).status, 204);
    assert.equal((await call('GET', '/api/discovery/schedule')).body.plan, null);
  } finally {
    recv.closeAllConnections();
    await new Promise((r) => recv.close(r));
  }
});

test('who: a scan by admins of every site; adding within what one sees', { timeout: 30000 }, async () => {
  const siteAdmin = (await login(srv.base, 'disc-site-admin', 'Disc-Site-Admin-1')).accessToken;
  const viewer = (await login(srv.base, 'disc-viewer', 'Disc-Viewer-Pass-1')).accessToken;
  assert.equal((await call('GET', '/api/discovery/neighbours', undefined, viewer)).status, 403);
  assert.equal((await call('GET', '/api/discovery/scan', undefined, viewer)).status, 403);
  assert.equal((await call('POST', '/api/discovery/add', { devices: [{ host: '192.0.2.4' }], method: 'ssh', username: 'x' }, viewer)).status, 403);

  assert.equal((await call('GET', '/api/discovery/neighbours', undefined, siteAdmin)).status, 200);
  const scan = await call('POST', '/api/discovery/scan', { ranges: '192.0.2.4' }, siteAdmin);
  assert.equal(scan.status, 403);
  assert.match(scan.body.error, /every site/);
  assert.equal((await call('GET', '/api/discovery/scan', undefined, siteAdmin)).status, 403);
  for (const who of [siteAdmin, viewer]) {
    assert.equal((await call('GET', '/api/discovery/schedule', undefined, who)).status, 403);
    assert.equal((await call('PUT', '/api/discovery/schedule', { ranges: '192.0.2.4', hour: 3 }, who)).status, 403);
    assert.equal((await call('DELETE', '/api/discovery/schedule', undefined, who)).status, 403);
  }

  const other = await call('POST', '/api/discovery/add', { devices: [{ host: '192.0.2.4' }], method: 'ssh', username: 'x', siteId: sites.b }, siteAdmin);
  assert.equal(other.status, 403, 'a site admin adds no device to another site');
  const own = await call('POST', '/api/discovery/add', { devices: [{ host: '192.0.2.4', name: 'site-found' }], method: 'rest', username: 'x', password: 'y', siteId: sites.a }, siteAdmin);
  assert.equal(own.status, 200, own.text);
  assert.equal(own.body.added[0].name, 'site-found');
});

test('S5: an admin of one site is not told the name of another site\'s device', async () => {
  const other = (await call('POST', '/api/sites', { name: 'S5 other' })).body.id;
  const own = (await call('POST', '/api/sites', { name: 'S5 own' })).body.id;
  assert.equal((await call('POST', '/api/devices', { name: 'hidden-gw', host: '10.99.0.1', siteId: other, enabled: false })).status, 201);
  createUser(srv, { username: 's5admin', password: 'S5-Admin-Pass-1', role: 'admin', sites: ['S5 own'] });
  const token = (await login(srv.base, 's5admin', 'S5-Admin-Pass-1')).accessToken;
  const add = (t) => http(srv.base, 'POST', '/api/discovery/add', { token: t, body: { devices: [{ host: '10.99.0.1', name: 'x' }], siteId: own, method: 'ssh', username: 'u' } });
  const r = await add(token);
  assert.deepEqual(r.body.skipped, [{ name: 'x', reason: 'already here, at a site you do not see' }], r.text);
  assert.deepEqual((await add(root)).body.skipped, [{ name: 'x', reason: 'already here as hidden-gw' }]);
});
