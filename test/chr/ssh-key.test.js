// Signing in to a router with an SSH key instead of a password (queue 118),
// against a real RouterOS 7 CHR: Mayak makes the key, the throw-away VM's
// admin installs its public part the way the page says, and from then on the
// poll, the backup, the configuration and a command work with it - while the
// password stored before is never used (it is wrong here). Before the key is
// installed the router refuses it, as "auth-failed".
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const USER = 'mayak-key';

let srv;
let token;
const call = (method, url, body) => http(srv.base, method, url, { token, body });

async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
// a command as a person types it in the terminal
const typed = async (script) => (await rest('POST', '/execute', { script, 'as-string': 'yes' })).ret;
const removeUser = async () => {
  for (const u of (await rest('GET', '/user')).filter((x) => x.name === USER)) await rest('DELETE', `/user/${u['.id']}`);
};

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await removeUser();
  await rest('PUT', '/user', { name: USER, group: 'full', password: `${PASSWORD}-other` });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
});
after(async () => { await srv?.stop(); await removeUser(); });

test('a key instead of a password: poll, backup, configuration, a command', { timeout: 240000 }, async (t) => {
  const key = await call('POST', '/api/ssh-keys', { name: 'chr' });
  assert.equal(key.status, 201, key.text);
  const dev = await call('POST', '/api/devices', { name: 'chr-key', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: USER, password: 'wrong-on-purpose', enabled: false });
  assert.equal(dev.status, 201, dev.text);
  const id = dev.body.id;
  await allowWrites(srv.base, token, id);
  const device = async () => (await call('GET', `/api/devices/${id}`)).body;
  const edit = await call('PUT', `/api/devices/${id}`, { name: 'chr-key', host: '127.0.0.1', sshKeyId: key.body.id, enabled: true });
  assert.equal(edit.status, 200, edit.text);
  await waitFor(async () => (await device()).status === 'auth-failed' || null, 60000, 500);

  const out = await typed(`/user/ssh-keys/add user=${USER} key="${key.body.public}"`);
  t.diagnostic(`add: ${JSON.stringify(out)}`);
  t.diagnostic(`installed: ${JSON.stringify(await rest('GET', '/user/ssh-keys'))}`);
  t.diagnostic(`ssh: ${JSON.stringify(await rest('GET', '/ip/ssh'))}`);

  const up = await waitFor(async () => { const d = await device(); return d.status === 'online' ? d : null; }, 90000, 500);
  assert.equal(up.ssh_key_name, 'chr');
  assert.equal(up.read_only, false);

  // what docs/ROUTER-ACCOUNTS.md says: with a key there, the right password
  // of the same account is refused over SSH (yes-if-no-key)
  const byPassword = await call('POST', '/api/devices', { name: 'chr-pass', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: USER, password: `${PASSWORD}-other` });
  assert.equal(byPassword.status, 201, byPassword.text);
  await waitFor(async () => (await call('GET', `/api/devices/${byPassword.body.id}`)).body.status === 'auth-failed' || null, 60000, 500);
  assert.equal((await call('DELETE', `/api/devices/${byPassword.body.id}`)).status < 300, true);

  const cfg = await call('GET', `/api/devices/${id}/config/firewall`);
  assert.equal(cfg.status, 200, cfg.text);
  for (const tb of cfg.body.tables) assert.equal(tb.error, undefined, `${tb.name}: ${tb.error}`);

  const backup = await call('POST', `/api/devices/${id}/backup`);
  assert.equal(backup.status, 200, backup.text);
  t.diagnostic(`backup: ${backup.text.slice(0, 300)}`);

  // a write under the same account: with the key, too (ADR-0005)
  const run = await call('POST', '/api/commands/runs', { command: ':put "by key"', deviceIds: [id], confirm: true, stopAfter: 0, stopPercent: 100, checkReachable: false });
  assert.ok(run.status < 300, run.text);
  const ended = await waitFor(async () => { const x = (await call('GET', `/api/commands/runs/${run.body.id}`)).body; return x.run.status !== 'running' ? x : null; }, 90000, 500);
  assert.match(JSON.stringify(ended), /by key/);

  const failed = (await rest('GET', '/log')).filter((x) => /login failure/.test(x.message) && x.message.includes(USER));
  t.diagnostic(`refused before the key was installed: ${failed.length}, ${failed[0]?.message}`);
});
