// Audit D17: whoever can send UDP to the receiver can name any address. A
// flood of such messages must not fill the list, nor the owner's phone.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';
import { syslogPort, udpSend } from '../helpers/syslog.js';

let srv; let root; let port; let receiver;
const got = [];
const call = (method, url, body) => http(srv.base, method, url, { token: root, body });

before(async () => {
  receiver = createServer((req, res) => {
    let b = '';
    req.on('data', (c) => { b += c; }).on('end', () => { got.push(JSON.parse(b)); res.end('ok'); });
  });
  await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
  for (let attempt = 1; ; attempt++) { // a free port may be taken by another test server first
    port = await syslogPort();
    srv = await startServer({ SYSLOG_PORT: String(port), MONITOR_INTERVAL_MS: '60000' });
    root = await adminToken(srv.base);
    if ((await call('GET', '/api/logs/receiver')).body.status.udp === 'listening' || attempt === 3) break;
    await srv.stop();
  }
  assert.equal((await call('POST', '/api/devices', { name: 'src', host: '127.0.0.1', username: 'mayak-watch', password: 'Stored-Pass-1' })).status, 201);
  assert.equal((await call('POST', '/api/webhooks', { name: 'phone', format: 'json', url: `http://127.0.0.1:${receiver.address().port}/`, events: ['ids.detected'] })).status, 201);
});
after(async () => { await srv.stop(); receiver.close(); });

test('a flood of forged messages: 100 addresses listed, 20 told one by one, the rest counted', { timeout: 60000 }, async () => {
  for (let i = 0; i < 130; i++) {
    for (let n = 0; n < 5; n++) await udpSend(port, `<10>system,error,critical login failure for user admin from 203.0.113.${i + 1} via ssh`);
  }
  const v = await waitFor(async () => {
    const x = (await call('GET', '/api/ids')).body;
    return x.flood?.notListed >= 25 ? x : null; // UDP may lose a few
  }, 30000, 300);
  assert.equal(v.offenders.length, 100);
  assert.equal(v.flood.more, v.flood.notListed + 80);
  assert.ok(v.flood.until > Date.now() + 50 * 60000);
  await waitFor(async () => got.length >= 20 || null, 15000, 200);
  await new Promise((r) => setTimeout(r, 1500));
  assert.equal(got.length, 20);
  const log = (await call('GET', '/api/activity')).text;
  assert.equal(log.split('"ids-flood"').length - 1, 1, 'the activity log says it once');
});
