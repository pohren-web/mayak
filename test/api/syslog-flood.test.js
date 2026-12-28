// Attack review A7: whoever reaches the syslog port must not fill the disk
// or push the routers out of the receiver.
//  - by default only the addresses of devices are stored from; anything else
//    is counted (Logs → the receiver's status) and dropped;
//  - where every sender is accepted (SYSLOG_SENDERS=any), the row caps hold
//    while messages come in, not at the hourly pruning;
//  - TCP connections are limited per source, and addresses of no device have
//    a share of their own: they cannot take a router's place.
// The PoC of the review: 10 s of UDP from an address of no router stored
// 472 000 rows (119 → 597 MB); 256 open connections refused the 257th.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { syslogPort, udpSend, tcpSend } from '../helpers/syslog.js';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function withReceiver(env) {
  for (let attempt = 1; ; attempt++) { // a free port may be taken by another test server first
    const port = await syslogPort();
    const srv = await startServer({ SYSLOG_PORT: String(port), ...env });
    const root = await adminToken(srv.base);
    const st = (await http(srv.base, 'GET', '/api/logs/receiver', { token: root })).body;
    if ((st.status.udp === 'listening' && st.status.tcp === 'listening') || attempt === 3) return { srv, root, port };
    await srv.stop();
  }
}

const receiver = async (s) => (await http(s.srv.base, 'GET', '/api/logs/receiver', { token: s.root })).body.status;
// every stored row that matches, counted through the export (up to 100 000)
async function stored(s, qs) {
  const r = await http(s.srv.base, 'GET', `/api/logs/export?format=txt&${qs}`, { token: s.root });
  assert.equal(r.status, 200, r.text);
  return r.text.split('\n').filter((l) => l.trim() !== '').length;
}
// what is in it, the largest first: named when the folder grew too much
const largest = (dir) => fs.readdirSync(dir, { recursive: true }).map((f) => {
  try { return [String(f), fs.statSync(path.join(dir, String(f))).size]; } catch { return [String(f), 0]; }
}).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([f, n]) => `${f} ${(n / 1048576).toFixed(1)}`).join(', ');
function dirSize(dir) {
  let n = 0;
  for (const f of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, f.name);
    try { n += f.isDirectory() ? dirSize(p) : fs.statSync(p).size; } catch { /* a file that went meanwhile */ }
  }
  return n;
}
// UDP as fast as the socket takes it, for ms milliseconds; resolves with how many were sent.
function udpFlood(port, ms, text) {
  return new Promise((resolve) => {
    const s = dgram.createSocket('udp4');
    const until = performance.now() + ms;
    let sent = 0;
    const burst = () => {
      if (performance.now() >= until) { s.close(() => resolve(sent)); return; }
      let left = 200;
      for (let i = 0; i < 200; i++) {
        s.send(Buffer.from(`<30>system,info ${text} ${sent++} ${'x'.repeat(160)}`), port, '127.0.0.1', () => { if (--left === 0) setImmediate(burst); });
      }
    };
    burst();
  });
}
// n lines over one TCP connection
function tcpLines(port, n, text) {
  return new Promise((resolve, reject) => {
    const c = net.createConnection({ port, host: '127.0.0.1' });
    c.once('error', reject);
    c.once('close', () => resolve());
    c.once('connect', () => {
      let i = 0;
      const more = () => {
        while (i < n) {
          if (!c.write(`<30>system,info ${text} ${i++} ${'x'.repeat(160)}\n`)) { c.once('drain', more); return; }
        }
        c.end();
      };
      more();
    });
  });
}

let strict; // the default: addresses of devices only
let open; // SYSLOG_SENDERS=any, the smallest cap

before(async () => {
  [strict, open] = await Promise.all([
    withReceiver({ MONITOR_INTERVAL_MS: '1000' }),
    withReceiver({ MONITOR_INTERVAL_MS: '1000', SYSLOG_SENDERS: 'any', LOGS_MAX_PER_DEVICE: '1000' }),
  ]);
});
after(() => Promise.all([strict?.srv.stop(), open?.srv.stop()]));

test('A7: ten seconds of UDP from an address of no device store nothing and are counted', { timeout: 120000 }, async () => {
  const st0 = await receiver(strict);
  assert.equal(st0.senders, 'devices', 'the default: only the addresses of devices');
  const size0 = dirSize(strict.srv.dataDir);
  const sent = await udpFlood(strict.port, 10000, 'a7-stranger');
  assert.ok(sent > 10000, `the flood sent only ${sent} datagrams`);
  await sleep(1500); // the receiver writes in batches of 0.5 s
  const st = await receiver(strict);
  assert.ok(st.refused > 1000, `refused ${st.refused} of ${sent}: messages of an address of no device are counted`);
  assert.equal(await stored(strict, 'q=a7-stranger'), 0, 'messages of an address of no device were stored');
  const who = st.strangers.find((x) => x.addr === '127.0.0.1');
  assert.ok(who && who.messages > 1000, 'the status names the address that was refused, for the admin to see a router he forgot');
  const grown = dirSize(strict.srv.dataDir) - size0;
  assert.ok(grown < 8 << 20, `the data folder grew by ${(grown / 1048576).toFixed(1)} MB during the flood: ${largest(strict.srv.dataDir)}`);
});

test('A7: a device added a moment ago is stored from at once; the same address is refused again when it goes', { timeout: 60000 }, async () => {
  const hq = (await http(strict.srv.base, 'GET', '/api/sites', { token: strict.root })).body.find((x) => x.name === 'HQ').id;
  const dev = await http(strict.srv.base, 'POST', '/api/devices', { token: strict.root, body: { name: 'a7-gw', host: '127.0.0.1', siteId: hq } });
  assert.equal(dev.status, 201, dev.text);
  await udpSend(strict.port, '<30>system,info a7-known-1');
  await waitFor(async () => (await stored(strict, 'q=a7-known-1')) === 1 || null, 15000, 200);
  assert.equal((await http(strict.srv.base, 'DELETE', `/api/devices/${dev.body.id}`, { token: strict.root })).status, 200);
  const before0 = (await receiver(strict)).refused;
  await waitFor(async () => {
    await udpSend(strict.port, '<30>system,info a7-gone');
    return (await receiver(strict)).refused > before0 || null;
  }, 15000, 300);
  await sleep(1000);
  assert.equal(await stored(strict, 'q=a7-gone'), 0);
});

test('A7: the name of a router in a message from an address of no device stores nothing (by default)', { timeout: 60000 }, async () => {
  const hq = (await http(strict.srv.base, 'GET', '/api/sites', { token: strict.root })).body.find((x) => x.name === 'HQ').id;
  const dev = await http(strict.srv.base, 'POST', '/api/devices', { token: strict.root, body: { name: 'a7-named', host: '198.18.7.9', siteId: hq } });
  assert.equal(dev.status, 201, dev.text);
  const before0 = (await receiver(strict)).refused;
  await waitFor(async () => {
    await udpSend(strict.port, '<30>Oct 13 10:00:02 a7-named system,info claims to be a7-named a7-by-name');
    return (await receiver(strict)).refused >= before0 + 3 || null;
  }, 15000, 300);
  await sleep(1000);
  assert.equal(await stored(strict, 'q=a7-by-name'), 0, 'attributed by the host name and stored: anybody can write the name of a router');
});

test('A7: 300 connections of an address of no device do not take a router\'s place', { timeout: 120000 }, async (t) => {
  // the router lives at 127.0.0.2, the stranger at 127.0.0.1 (macOS has no
  // 127.0.0.2 without an alias: nothing to test there)
  const can = await new Promise((resolve) => {
    const s = net.createServer();
    s.once('error', () => resolve(false));
    s.listen(0, '127.0.0.2', () => s.close(() => resolve(true)));
  });
  if (!can) { t.skip('127.0.0.2 cannot be bound on this system'); return; }
  const hq = (await http(strict.srv.base, 'GET', '/api/sites', { token: strict.root })).body.find((x) => x.name === 'HQ').id;
  const dev = await http(strict.srv.base, 'POST', '/api/devices', { token: strict.root, body: { name: 'a7-tcp-gw', host: '127.0.0.2', siteId: hq } });
  assert.equal(dev.status, 201, dev.text);

  const conns = [];
  let closed = 0;
  try {
    for (let i = 0; i < 300; i++) {
      const c = net.createConnection({ port: strict.port, host: '127.0.0.1' });
      c.on('error', () => {});
      c.on('close', () => { closed++; });
      conns.push(c);
    }
    await sleep(1500);
    assert.ok(closed >= 300 - 64, `only ${closed} of 300 connections of one stranger were closed`);
    assert.ok((await receiver(strict)).connectionsRefused >= 300 - 64, 'refused connections are counted');
    // the router connects while the stranger holds what it was given
    await new Promise((resolve, reject) => {
      const c = net.createConnection({ port: strict.port, host: '127.0.0.1', localAddress: '127.0.0.2' }, () => c.end('<30>system,info a7-router-line\n'));
      c.once('error', reject);
      c.once('close', () => resolve());
    });
    const row = await waitFor(async () => {
      const r = await http(strict.srv.base, 'GET', '/api/logs?q=a7-router-line', { token: strict.root });
      return r.body.rows[0];
    }, 15000, 200);
    assert.equal(row.deviceId, dev.body.id, 'the router\'s message was not stored as its own');
    // and a router itself has a limit: one address cannot take every place
    const mine = [];
    let mineClosed = 0;
    for (let i = 0; i < 300; i++) {
      const c = net.createConnection({ port: strict.port, host: '127.0.0.1', localAddress: '127.0.0.2' });
      c.on('error', () => {});
      c.on('close', () => { mineClosed++; });
      mine.push(c);
    }
    await sleep(1500);
    mine.forEach((c) => c.destroy());
    assert.ok(mineClosed >= 250, `one device address held ${300 - mineClosed} connections`);
  } finally {
    conns.forEach((c) => c.destroy());
  }
});

// the flood is over when a message sent after it is stored (during it the
// queue is full and a message may be dropped: sent until one gets through)
const settled = (mark) => waitFor(async () => {
  await tcpSend(open.port, `<30>system,info ${mark}`);
  await sleep(700);
  return (await stored(open, `q=${mark}`)) >= 1 || null;
}, 60000, 100);

test('A7: with every sender accepted, the caps hold while the messages come in', { timeout: 120000 }, async () => {
  assert.equal((await receiver(open)).senders, 'any');
  // unrecognised senders share one cap (1000 here)
  await tcpLines(open.port, 30000, 'a7-quota-unknown');
  await settled('a7-quota-unknown-end');
  const unknown = await stored(open, 'unknown=1');
  assert.ok(unknown <= 3000, `${unknown} rows of unrecognised senders are stored with a cap of 1000`);
  assert.ok(unknown >= 1000, `${unknown} rows left: the newest 1000 are kept`);
  // a device's own cap: a datagram with a forged source is stored as the router's
  const hq = (await http(open.srv.base, 'GET', '/api/sites', { token: open.root })).body.find((x) => x.name === 'HQ').id;
  const dev = await http(open.srv.base, 'POST', '/api/devices', { token: open.root, body: { name: 'a7-noisy', host: '127.0.0.1', siteId: hq } });
  assert.equal(dev.status, 201, dev.text);
  await waitFor(async () => {
    await udpSend(open.port, '<30>system,info a7-quota-attributed');
    const r = await http(open.srv.base, 'GET', '/api/logs?q=a7-quota-attributed', { token: open.root });
    return r.body.rows.some((x) => x.deviceId === dev.body.id) || null;
  }, 15000, 300);
  await tcpLines(open.port, 30000, 'a7-quota-device');
  await settled('a7-quota-device-end');
  const own = await stored(open, `device=${dev.body.id}`);
  assert.ok(own <= 3000, `${own} rows of one device are stored with a cap of 1000`);
});
