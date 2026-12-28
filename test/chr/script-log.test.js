// What a router writes into its own log about a change Mayak makes (write-path
// audit A8): whether the text of a script, or a password in a command, is
// there to be read. Measured on a real RouterOS 7 CHR with the account for
// changes; what is found is shown, and what Mayak promises about it is held.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/script-log.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const execute = (script) => fetch(`${ADMIN_REST}/execute`, { method: 'POST', headers: admin, body: JSON.stringify({ script, 'as-string': 'yes' }) }).then((r) => r.text());
const log = () => fetch(`${ADMIN_REST}/log`, { headers: admin }).then((r) => r.json());

let srv; let token; let id;
const call = (method, url, body) => http(srv.base, method, url, { token, body });

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '60000' });
  token = await adminToken(srv.base);
  const dev = await call('POST', '/api/devices', { name: 'chr-log', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: 'mayak-ro', password: PASSWORD });
  assert.equal(dev.status, 201, dev.text);
  id = dev.body.id;
  await allowWrites(srv.base, token, id);
  await waitFor(async () => ((await call('GET', `/api/devices/${id}`)).body.status === 'online') || null, 60000, 500);
});
after(async () => {
  await srv?.stop();
  await execute('/system script remove [find where name="mayak-a8"]; /ppp secret remove [find where name="mayak-a8"]');
});

test('A8: what of a change stands in the log of the router', { timeout: 180000 }, async (t) => {
  const from = (await log()).at(-1)?.['.id'];
  const lines = async () => { const all = await log(); return all.slice(all.findIndex((x) => x['.id'] === from) + 1); };
  const run = async (command) => {
    const r = await call('POST', '/api/commands/runs', { command, deviceIds: [id], confirm: true, runAs: { username: 'mayak-rw', password: PASSWORD }, stopAfter: 1 });
    assert.equal(r.status, 201, r.text);
    const x = await waitFor(async () => { const y = (await call('GET', `/api/commands/runs/${r.body.id}`)).body; return y.run.status !== 'running' ? y : null; }, 60000, 500);
    assert.equal(x.results[0].status, 'ok', JSON.stringify(x));
  };
  // the way of a script template, and a command with a password in it
  const made = await call('POST', '/api/templates', { name: 'a8', kind: 'script', scriptName: 'mayak-a8', body: ':local p "Marker-Source-7731"' });
  assert.equal(made.status, 201, made.text);
  await run((await call('POST', `/api/templates/${made.body.id}/render`, { replace: false, run: false })).body.command);
  await run('/ppp secret add name=mayak-a8 password=Marker-Password-7731 service=l2tp');
  await waitFor(async () => (await lines()).some((l) => /secret/.test(l.message)) || null, 20000, 500);
  const all = await lines();
  for (const l of all) if (/a8|Marker/.test(l.message)) t.diagnostic(`${l.topics} | ${l.message}`);
  const said = (x) => all.some((l) => l.message.includes(x));
  t.diagnostic(`source in the log: ${said('Marker-Source-7731')}; password in the log: ${said('Marker-Password-7731')}`);
  assert.ok(!said('Marker-Password-7731'), 'RouterOS wrote a password into its log');
  // the text of the script is there; Mayak does not keep it (internal/syslog/hide.go)
  const line = all.find((l) => l.message.includes('Marker-Source-7731'));
  assert.match(line.message, /\/system script add .*source=":local p /, 'the form hide.go looks for');
});
