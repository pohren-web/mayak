// In live mode the server must never contact demo devices (tag `demo`, RFC 5737
// addresses), but must poll real ones. "Real" devices point at a local TCP
// listener on 127.0.0.1, so every connection attempt is observed directly and
// nothing outside this machine is ever contacted.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';

// Accepts and immediately drops connections; counts them.
function listener() {
  const l = { connections: 0 };
  l.server = net.createServer((sock) => { l.connections++; sock.destroy(); });
  return new Promise((resolve) => {
    l.server.listen(0, '127.0.0.1', () => { l.port = l.server.address().port; resolve(l); });
  });
}

let srv;
let token;
before(async () => {
  srv = await startServer({ MAYAK_PROVIDER: 'live', MONITOR_INTERVAL_MS: '1500' });
  token = await adminToken(srv.base);
});
after(async () => { await srv.stop(); });

async function addDevice(body) {
  const r = await http(srv.base, 'POST', '/api/devices', { token, body: { method: 'ssh', username: 'nobody', password: 'x', ...body } });
  assert.equal(r.status, 201);
  return r.body;
}

test('live mode: demo devices are never polled, real devices are', { timeout: 40000 }, async () => {
  const real = await listener();
  try {
    const created = await addDevice({ name: 'probe', host: '127.0.0.1', sshPort: real.port });
    const probe = await waitFor(async () => {
      const d = (await http(srv.base, 'GET', `/api/devices/${created.id}`, { token })).body;
      return d.last_check ? d : null;
    }, 30000, 250);
    assert.ok(real.connections >= 1, 'the real device was not contacted');
    assert.equal(probe.status, 'offline');

    const devices = (await http(srv.base, 'GET', '/api/devices?tag=demo', { token })).body;
    assert.equal(devices.length, 12);
    for (const d of devices) assert.equal(d.last_check, null, `demo device ${d.name} was contacted`);
  } finally {
    real.server.close();
  }
});

test('SEC-16a: Test Connection never contacts a demo device',
  { timeout: 20000 }, async () => {
    const fake = await listener();
    try {
      const d = await addDevice({ name: 'fake-demo', host: '127.0.0.1', sshPort: fake.port, enabled: false, tags: ['demo'] });
      const r = await http(srv.base, 'POST', `/api/devices/${d.id}/test`, { token });
      assert.equal(fake.connections, 0, 'demo device was contacted by Test Connection');
      assert.ok(r.status >= 400 && r.status < 500, `expected a 4xx refusal, got ${r.status}`);
    } finally {
      fake.server.close();
    }
  });

test('M17.1: a configuration read never contacts a demo device', { timeout: 20000 }, async () => {
  const fake = await listener();
  try {
    const d = await addDevice({ name: 'cfg-demo', host: '127.0.0.1', sshPort: fake.port, tags: ['demo'] });
    for (const area of ['firewall', 'routes']) {
      const r = await http(srv.base, 'GET', `/api/devices/${d.id}/config/${area}`, { token });
      assert.equal(r.status, 409, `${area}: ${r.status} ${r.text}`);
    }
    const doc = await addDevice({ name: 'cfg-doc', host: '198.51.100.7' });
    const t0 = Date.now();
    assert.equal((await http(srv.base, 'GET', `/api/devices/${doc.id}/config/dhcp`, { token })).status, 409);
    assert.ok(Date.now() - t0 < 2000, 'a documentation address was tried');
    assert.equal(fake.connections, 0, 'a demo device was contacted by a configuration read');
  } finally {
    fake.server.close();
  }
});

test('M3.8: live traffic never contacts a demo device', { timeout: 20000 }, async () => {
  const fake = await listener();
  try {
    const d = await addDevice({ name: 'live-demo', host: '127.0.0.1', sshPort: fake.port, tags: ['demo'] });
    assert.equal((await http(srv.base, 'GET', `/api/traffic/${d.id}/live`, { token })).status, 409);
    const doc = await addDevice({ name: 'live-doc', host: '198.51.100.8' });
    const t0 = Date.now();
    assert.equal((await http(srv.base, 'GET', `/api/traffic/${doc.id}/live`, { token })).status, 409);
    assert.ok(Date.now() - t0 < 2000, 'a documentation address was tried');
    assert.equal(fake.connections, 0, 'a demo device was contacted for live traffic');
  } finally {
    fake.server.close();
  }
});

test('SEC-16b: RFC 5737 addresses are treated as demo in live mode (never polled, never tested)',
  { timeout: 40000 }, async () => {
    const doc = await addDevice({ name: 'doc-addr', host: '192.0.2.99' });
    const real = await listener();
    try {
      // two full poll cycles: the local device must have been polled twice
      await addDevice({ name: 'cycle-marker', host: '127.0.0.1', sshPort: real.port });
      await waitFor(async () => real.connections >= 2, 30000, 250);
      const d = (await http(srv.base, 'GET', `/api/devices/${doc.id}`, { token })).body;
      assert.equal(d.last_check, null, 'a documentation address was polled');
      const t0 = Date.now();
      const r = await http(srv.base, 'POST', `/api/devices/${doc.id}/test`, { token });
      assert.ok(r.status >= 400 && r.status < 500, `expected a 4xx refusal, got ${r.status}`);
      assert.ok(Date.now() - t0 < 2000, 'Test Connection tried to reach a documentation address');
    } finally {
      real.server.close();
    }
  });

test('ADR-0005: writes never reach a demo device — device actions and bulk commands are refused before any connection',
  { timeout: 20000 }, async () => {
    const fake = await listener();
    try {
      // tagged demo, pointing at a local listener: any attempt would be counted
      const d = await addDevice({ name: 'write-demo', host: '127.0.0.1', sshPort: fake.port, tags: ['demo'] });
      await allowWrites(srv.base, token, d.id); // marked for writing: it is refused because it is a demo device
      const runAs = { username: 'ops', password: 'Run-As-Pass-1' };
      for (const [method, url, body] of [
        ['POST', `/api/devices/${d.id}/reboot`, { confirm: true, runAs }],
        ['POST', `/api/devices/${d.id}/check-updates`, { runAs }],
        ['PUT', `/api/devices/${d.id}/services/telnet`, { disabled: true, confirm: true, runAs }],
        ['POST', '/api/commands/runs', { command: ':put 1', deviceIds: [d.id], confirm: true, runAs }],
      ]) {
        const r = await http(srv.base, method, url, { token, body });
        assert.ok([404, 409].includes(r.status), `${method} ${url}: ${r.status} ${r.text}`);
      }
      const t = (await http(srv.base, 'GET', '/api/commands/targets?filter=tag:demo', { token })).body.devices;
      assert.ok(t.length > 0 && t.every((x) => !x.eligible), 'a demo device offered for commands');
      const reasons = [...new Set(t.map((x) => x.reason))];
      assert.ok(reasons.every((r) => /demo device|disabled|SNMP-only/.test(r)), JSON.stringify(reasons));
      assert.equal(t.find((x) => x.name === 'write-demo').reason, 'demo device: never contacted in live mode');
      assert.equal(fake.connections, 0, 'a demo device was contacted by a write');
    } finally {
      fake.server.close();
    }
  });

test('M12: a scan knocks without a word, and never at a demo or documentation address', { timeout: 40000 }, async () => {
  // a server of its own: the tests above tag 127.0.0.1 as a demo device's address
  const own = await startServer({ MAYAK_PROVIDER: 'live', MONITOR_INTERVAL_MS: '60000' });
  const ros = { connections: 0, received: 0 };
  ros.server = net.createServer((sock) => {
    ros.connections++;
    sock.on('data', (b) => { ros.received += b.length; });
    sock.on('error', () => {});
    sock.write('SSH-2.0-ROSSSH\r\n');
    setTimeout(() => sock.destroy(), 1500);
  });
  await new Promise((resolve) => ros.server.listen(0, '127.0.0.1', resolve));
  try {
    const t = await adminToken(own.base);
    const port = ros.server.address().port;
    const scan = async (ranges) => {
      const r = await http(own.base, 'POST', '/api/discovery/scan', { token: t, body: { ranges, ports: { ssh: port, https: 0, http: 0 } } });
      assert.equal(r.status, 202, r.text);
      return waitFor(async () => {
        const st = (await http(own.base, 'GET', '/api/discovery/scan', { token: t })).body;
        return st.state === 'done' ? st : null;
      }, 20000, 100);
    };
    let st = await scan('127.0.0.1');
    assert.equal(st.results.length, 1, JSON.stringify(st));
    assert.equal(st.results[0].routeros, true);
    assert.equal(st.results[0].services[0].detail, 'SSH-2.0-ROSSSH');
    assert.equal(ros.connections, 1);
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(ros.received, 0, 'the knock sent something to the SSH server');

    const demo = await http(own.base, 'POST', '/api/devices', { token: t, body: { name: 'scan-demo', host: '127.0.0.1', method: 'ssh', sshPort: port, username: 'n', password: 'x', enabled: false, tags: ['demo'] } });
    assert.equal(demo.status, 201, demo.text);
    const t0 = Date.now();
    st = await scan('127.0.0.1 192.0.2.0/29 198.51.100.9 203.0.113.0/30 2001:db8::1');
    assert.ok(Date.now() - t0 < 5000, 'a documentation address was tried');
    assert.equal(ros.connections, 1, 'the address of a demo device was contacted by a scan');
    assert.equal(st.results.length, st.total);
    assert.ok(st.results.every((r) => r.skipped && r.services.length === 0), JSON.stringify(st.results));
    assert.match(st.results[0].skipped, /demo device/);
    assert.match(st.results[1].skipped, /documentation/);
  } finally {
    ros.server.close();
    await own.stop();
  }
});
