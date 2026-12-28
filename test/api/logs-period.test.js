// Logs page period (SPEC M8.4): the list and the export obey from / to
// (epoch ms; from included, to not); a bad value is a 400.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { syslogPort, udpSend } from '../helpers/syslog.js';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

let srv;
let root;
let port;

before(async () => {
  for (let attempt = 1; ; attempt++) {
    port = await syslogPort();
    srv = await startServer({ SYSLOG_PORT: String(port), SEED_DEMO: 'false', SYSLOG_SENDERS: 'any' });
    root = await adminToken(srv.base);
    const st = (await call('GET', '/api/logs/receiver')).body;
    if (st.status.udp === 'listening' || attempt === 3) break;
    await srv.stop();
  }
});
after(async () => { await srv.stop(); });

function call(method, url) { return http(srv.base, method, url, { token: root }); }
async function sendAndWait(mark) {
  await udpSend(port, `<14>Dec 18 10:00:00 gw system,info ${mark}`);
  return waitFor(async () => (await call('GET', `/api/logs?q=${mark}`)).body.rows[0] || null, 15000, 100);
}

test('M8.4: from / to cut the list and the export', { timeout: 60000 }, async () => {
  const a = await sendAndWait('period-mark-a');
  await sleep(50);
  const b = await sendAndWait('period-mark-b');
  assert.ok(b.ts > a.ts, `${a.ts} < ${b.ts}`);
  const marks = async (qs) => (await call('GET', `/api/logs?q=period-mark&${qs}`)).body.rows.map((r) => r.message.match(/period-mark-./)[0]).sort();
  assert.deepEqual(await marks(''), ['period-mark-a', 'period-mark-b']);
  assert.deepEqual(await marks(`from=${b.ts}`), ['period-mark-b']);
  assert.deepEqual(await marks(`to=${a.ts + 1}`), ['period-mark-a']);
  assert.deepEqual(await marks(`from=${a.ts}&to=${a.ts + 1}`), ['period-mark-a']);
  assert.deepEqual(await marks(`from=${b.ts + 1}`), []);

  const csv = await call('GET', `/api/logs/export?format=csv&q=period-mark&from=${b.ts}`);
  assert.equal(csv.status, 200, csv.text);
  assert.match(csv.text, /period-mark-b/);
  assert.doesNotMatch(csv.text, /period-mark-a/);

  for (const bad of ['from=-1', 'to=yesterday', 'from=1.5']) {
    assert.equal((await call('GET', `/api/logs?${bad}`)).status, 400, bad);
  }
});
