// Network scan (SPEC M12) against a real RouterOS 7: the CHR's SSH, HTTPS
// (www-ssl) and HTTP (www) ports as the VM forwards them to 127.0.0.1. Live
// mode. The knock must tell RouterOS by its SSH greeting and by its WebFig
// page, send no name or password (the router's log gets no login line, no
// error and no warning), and the address then shows as the device once it is
// added — disabled, so nothing signs in.
//
// Not part of `npm test` (it needs the VM):
//   node --test --test-concurrency=1 test/chr/scan.test.js
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const HTTP_PORT = Number(process.env.CHR_HTTP_PORT || 8080);
const ADMIN_REST = `http://127.0.0.1:${HTTP_PORT}/rest`; // the throw-away VM's admin, empty password

let srv;
let token;

async function routerLog() {
  const r = await fetch(`${ADMIN_REST}/log`, { headers: { authorization: `Basic ${Buffer.from('admin:').toString('base64')}` } });
  assert.ok(r.ok, `router log: ${r.status}`);
  return r.json();
}

before(async () => {
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '60000' });
  token = await adminToken(srv.base);
});
after(async () => { await srv?.stop(); });

async function scan(ports) {
  const r = await http(srv.base, 'POST', '/api/discovery/scan', { token, body: { ranges: '127.0.0.1', ports } });
  assert.equal(r.status, 202, r.text);
  return waitFor(async () => {
    const st = (await http(srv.base, 'GET', '/api/discovery/scan', { token })).body;
    return st.state === 'done' ? st : null;
  }, 30000, 200);
}

test('the CHR is told as RouterOS by each knock, and its log stays quiet', { timeout: 90000 }, async (t) => {
  const before = await routerLog();
  const lastLine = before[before.length - 1];

  const st = await scan({ ssh: SSH_PORT, https: HTTPS_PORT, http: HTTP_PORT });
  t.diagnostic(JSON.stringify(st.results));
  assert.equal(st.results.length, 1);
  const r = st.results[0];
  assert.equal(r.routeros, true);
  const by = Object.fromEntries(r.services.map((s) => [s.kind, s]));
  assert.match(by.ssh?.detail || '', /^SSH-2\.0-ROSSSH/, 'the SSH greeting');
  assert.equal(by.ssh.routeros, true);
  for (const kind of ['http', 'https']) {
    if (!by[kind]) { t.diagnostic(`${kind}: no answer (service off on this CHR)`); continue; }
    assert.equal(by[kind].routeros, true, `${kind}: ${by[kind].detail}`);
  }
  assert.ok(by.http || by.https, 'neither web port answered');

  // added disabled: the next scan knows it, and nothing signed in
  const add = await http(srv.base, 'POST', '/api/discovery/add', { token, body: {
    devices: [{ host: '127.0.0.1', name: 'chr-found' }], method: 'ssh', sshPort: SSH_PORT, username: 'mayak-ro', password: 'not-used-disabled' } });
  assert.equal(add.status, 200, add.text);
  const again = await scan({ ssh: SSH_PORT, https: 0, http: 0 });
  assert.equal(again.results[0].device?.name, 'chr-found');

  await new Promise((res) => setTimeout(res, 2000));
  const log = await routerLog();
  const i = lastLine ? log.findIndex((x) => x['.id'] === lastLine['.id']) : -1;
  const written = log.slice(i + 1);
  t.diagnostic(`${written.length} line(s) in the router's log:\n${written.map((x) => `${x.time} ${x.topics} ${x.message}`).join('\n')}`);
  assert.deepEqual(written.filter((x) => /error|critical|warning/.test(x.topics)).map((x) => x.message), [], 'error or warning lines');
  assert.deepEqual(written.filter((x) => /login|logged in/i.test(x.message) && !/admin/.test(x.message)).map((x) => x.message), [],
    'a sign-in by the scan (the admin lines are this test reading the log)');
});
