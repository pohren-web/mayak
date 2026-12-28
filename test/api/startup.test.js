// Start-up safety: the server must refuse to start rather than run with a
// configuration or key material that would silently harm the fleet or the data.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { launchServer, startServer, tempDataDir, http, adminToken } from '../helpers/server.js';
import { syslogPort } from '../helpers/syslog.js';

async function expectRefusal(env, opts, what) {
  const srv = await launchServer(env, opts);
  if (srv.started) await srv.stop({ keepData: true });
  assert.equal(srv.started, false, `server started despite ${what}`);
  assert.notEqual(srv.exitCode, 0);
  return srv;
}

test('SEC-17: a corrupt .secrets.json stops the start and is never overwritten',
  { timeout: 30000 }, async () => {
    const dataDir = tempDataDir();
    try {
      const first = await startServer({}, { dataDir });
      await first.stop({ keepData: true });
      const file = path.join(dataDir, '.secrets.json');
      const corrupt = '{ "JWT_SECRET": "abc", "ENCRYPTION_KEY": "trunc';
      fs.writeFileSync(file, corrupt);
      const srv = await expectRefusal({}, { dataDir }, 'a corrupt .secrets.json');
      assert.match(srv.output(), /secrets/i, 'the reason is not reported');
      assert.equal(fs.readFileSync(file, 'utf8'), corrupt, '.secrets.json was overwritten');
    } finally {
      fs.rmSync(dataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    }
  });

test('BUG-13: invalid polling settings stop the start with a clear message',
  { timeout: 30000 }, async () => {
    for (const [name, value] of [['MONITOR_INTERVAL_MS', 'abc'], ['MONITOR_INTERVAL_MS', '0'], ['MONITOR_CONCURRENCY', '0']]) {
      const dataDir = tempDataDir();
      try {
        const srv = await expectRefusal({ [name]: value }, { dataDir }, `${name}=${value}`);
        assert.match(srv.output(), new RegExp(name), `${name}=${value}: variable not named in the error`);
      } finally {
        fs.rmSync(dataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
      }
    }
  });

test('M9.1: an invalid NVD feed setting or address stops the start with a clear message',
  { timeout: 30000 }, async () => {
    for (const [name, value] of [['NVD_FEED', 'maybe'], ['NVD_FEED_URL', 'ftp://nvd.example'], ['NVD_FEED_URL', 'https://nvd.example/cves?x=1']]) {
      const dataDir = tempDataDir();
      try {
        const srv = await expectRefusal({ [name]: value }, { dataDir }, `${name}=${value}`);
        assert.match(srv.output(), new RegExp(name), `${name}=${value}: variable not named in the error`);
      } finally {
        fs.rmSync(dataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
      }
    }
  });

// A2 (attack review 2026-11-12): the listen address must be settable on the
// command line, as a Windows service gets its settings - an upgrade re-creates
// the service and drops a HOST typed into its environment by hand, and the web
// UI then listens on every interface. Measured from outside: a connection to a
// non-loopback address of this machine.
function outsideAddress() {
  for (const list of Object.values(os.networkInterfaces())) {
    for (const a of list || []) {
      if (!a.internal && a.family === 'IPv4' && !a.address.startsWith('169.254.')) return a.address;
    }
  }
  return null;
}

// The syslog receiver opens its ports after the web server answers (it reads
// the routers' names first): on a busy machine a port checked right away is
// not open yet. Wait for it, a few seconds at most.
async function opens(host, port, ms = 10000) {
  for (const end = performance.now() + ms; ;) {
    if (await reachable(host, port)) return true;
    if (performance.now() > end) return false;
    await new Promise((r) => setTimeout(r, 200));
  }
}

function reachable(host, port) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port, timeout: 2000 });
    s.once('connect', () => { s.destroy(); resolve(true); });
    s.once('error', () => resolve(false));
    s.once('timeout', () => { s.destroy(); resolve(false); });
  });
}

test('A2: serve --host 127.0.0.1 listens on loopback only; without it every interface',
  { timeout: 30000 }, async (t) => {
    const outside = outsideAddress();
    if (!outside) { t.skip('no non-loopback IPv4 address on this machine'); return; }

    const wide = await startServer({ HOST: '' }, { args: ['serve'] });
    try {
      assert.equal(await reachable(outside, wide.port), true, `default: ${outside}:${wide.port} not reachable - the check itself does not work here`);
    } finally { await wide.stop(); }

    const srv = await launchServer({ HOST: '' }, { args: ['serve', '--host', '127.0.0.1'] });
    if (!srv.started) assert.fail(`serve --host refused (exit ${srv.exitCode}):\n${srv.output()}`);
    try {
      assert.equal(await reachable(outside, srv.port), false, `--host 127.0.0.1: still reachable on ${outside}`);
    } finally { await srv.stop(); }
  });

test('A2: serve --host refuses a value that is not an IP address', { timeout: 30000 }, async () => {
  for (const bad of ['', 'localhost', '127.0.0.1:3000', '300.1.1.1']) {
    const srv = await expectRefusal({ HOST: '' }, { args: ['serve', '--host', bad] }, `--host ${JSON.stringify(bad)}`);
    assert.match(srv.output(), /--host/, `--host ${JSON.stringify(bad)}: flag not named in the error`);
  }
});

// The owner's install: the web UI stays on this computer (127.0.0.1), the
// routers on the LAN send their syslog to it. The receiver gets an address of
// its own; without one it follows --host as before. Measured from outside.
test('M8.1: --syslog-host puts the syslog receiver on its own address; without it, it follows --host',
  { timeout: 30000 }, async (t) => {
    const outside = outsideAddress();
    if (!outside) { t.skip('no non-loopback IPv4 address on this machine'); return; }

    let p = await syslogPort('0.0.0.0'); // free on every address: it is checked on the outside one
    const split = await launchServer({ HOST: '', SYSLOG_HOST: '', SYSLOG_PORT: String(p) },
      { args: ['serve', '--host', '127.0.0.1', '--syslog-host', '0.0.0.0'] });
    if (!split.started) assert.fail(`serve --syslog-host refused (exit ${split.exitCode}):\n${split.output()}`);
    try {
      assert.equal(await reachable(outside, split.port), false, `--host 127.0.0.1: the web UI is reachable on ${outside}`);
      assert.equal(await opens(outside, p), true, `--syslog-host 0.0.0.0: syslog TCP ${p} not reachable on ${outside}`);
    } finally { await split.stop(); }

    p = await syslogPort('0.0.0.0'); // free on the outside address too, or "not reachable there" proves nothing
    const same = await launchServer({ HOST: '', SYSLOG_HOST: '', SYSLOG_PORT: String(p) },
      { args: ['serve', '--host', '127.0.0.1'] });
    if (!same.started) assert.fail(`serve --host refused (exit ${same.exitCode}):\n${same.output()}`);
    try {
      assert.equal(await opens('127.0.0.1', p), true, `syslog TCP ${p} not listening on loopback`);
      // open on loopback by now: "not reachable outside" is not just "not open yet"
      assert.equal(await reachable(outside, p), false, `no --syslog-host: syslog TCP ${p} reachable on ${outside}`);
    } finally { await same.stop(); }
  });

// The router setup dialog offers the addresses routers can send to: with the
// receiver on one address, that address only; on loopback, none. Settings
// shows where the receiver listens.
test('M8.5: the setup guide and Settings name the syslog listen address', { timeout: 30000 }, async () => {
  for (const [host, want] of [['127.0.0.1', []], ['192.0.2.10', ['192.0.2.10']]]) {
    const srv = await startServer({ SYSLOG_HOST: host, SYSLOG_PORT: '0' });
    try {
      const token = await adminToken(srv.base);
      const rcv = await http(srv.base, 'GET', '/api/logs/receiver', { token });
      assert.equal(rcv.status, 200, rcv.text);
      assert.equal(rcv.body.listen, host);
      assert.deepEqual(rcv.body.serverAddresses ?? [], want, `SYSLOG_HOST=${host}: addresses offered to routers`);
      const st = await http(srv.base, 'GET', '/api/settings', { token });
      const row = st.body.fixed.find((r) => r.env === 'SYSLOG_HOST');
      assert.equal(row?.value, host, 'Settings does not show SYSLOG_HOST');
    } finally { await srv.stop(); }
  }
});

test('M8.1: a --syslog-host or SYSLOG_HOST that is not an IP address stops the start', { timeout: 30000 }, async () => {
  for (const bad of ['', 'localhost', '127.0.0.1:5514']) {
    const srv = await expectRefusal({ SYSLOG_HOST: '' }, { args: ['serve', '--syslog-host', bad] }, `--syslog-host ${JSON.stringify(bad)}`);
    assert.match(srv.output(), /--syslog-host/, `--syslog-host ${JSON.stringify(bad)}: flag not named in the error`);
  }
  const srv = await expectRefusal({ SYSLOG_HOST: 'lan' }, {}, 'SYSLOG_HOST=lan');
  assert.match(srv.output(), /SYSLOG_HOST/, 'SYSLOG_HOST=lan: variable not named in the error');
});

test('A9: an --allowed-hosts or ALLOWED_HOSTS that is not a list of host names stops the start', { timeout: 30000 }, async () => {
  for (const bad of ['http://mayak', 'mayak:3000', '*,mayak']) {
    const srv = await expectRefusal({}, { args: ['serve', '--allowed-hosts', bad] }, `--allowed-hosts ${JSON.stringify(bad)}`);
    assert.match(srv.output(), /--allowed-hosts/, `--allowed-hosts ${JSON.stringify(bad)}: flag not named in the error`);
  }
  const srv = await expectRefusal({ ALLOWED_HOSTS: 'a b' }, {}, 'ALLOWED_HOSTS="a b"');
  assert.match(srv.output(), /ALLOWED_HOSTS/, 'ALLOWED_HOSTS: variable not named in the error');
});
