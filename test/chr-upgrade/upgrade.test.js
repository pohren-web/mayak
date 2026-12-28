// A real RouterOS upgrade (SPEC M6.7, M6.8, ADR-0005) on a throw-away CHR
// that runs an older version (CHR_VERSION, e.g. 7.24.3): the server, in live
// mode with MikroTik's real version feed (the CHR asks the same server, so
// both see the same latest version), upgrades it to the latest of its
// channel — as a scheduled upgrade, with the accounts stored for changes.
// Needs the internet; not part of test/chr/ (CI job chr-upgrade):
// CHR_UPGRADE_OVER=rest: the REST device goes first, so the install itself is
// sent over REST (RouterOS cuts a REST command after 60 seconds).
//   CHR_VERSION=7.24.3 CHR_ZIP_SHA256=… CHR_TESTS="test/chr-upgrade/*.test.js" node scripts/chr/docker-chr.mjs
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const FROM = process.env.CHR_VERSION;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const OVER = process.env.CHR_UPGRADE_OVER === 'rest' ? 'rest' : 'ssh';
const RW = () => ({ username: 'mayak-rw', password: PASSWORD }); // write and reboot, no policy

let srv;
let token;
before(async () => {
  assert.ok(PASSWORD && FROM, 'MAYAK_LAB_PASSWORD and CHR_VERSION (the version the CHR runs) must be set');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000', ROUTEROS_FEED: 'on', ROUTEROS_FEED_URL: '' });
  token = await adminToken(srv.base);
});
after(() => srv?.stop());

const call = (method, url, body) => http(srv.base, method, url, { token, body });
const device = async (id) => (await call('GET', `/api/devices/${id}`)).body;
async function add(body) {
  const r = await call('POST', '/api/devices', { host: '127.0.0.1', username: 'mayak-ro', password: PASSWORD, ...body });
  assert.equal(r.status, 201, r.text);
  await allowWrites(srv.base, token, r.body.id);
  return waitFor(async () => { const d = await device(r.body.id); return d.status === 'online' ? d : null; }, 120000, 1000);
}
async function finished(id, ms) {
  return waitFor(async () => {
    const r = (await call('GET', `/api/commands/runs/${id}`)).body;
    return r.run.status !== 'running' ? r : null;
  }, ms, 2000);
}

test(`RouterOS ${FROM} → the latest of its channel over ${OVER}: refused without the policy permission; scheduled with the accounts for changes: backup, install, back running the new version; the pinned plan protects the rest`, { timeout: 45 * 60000 }, async () => {
  // polled read-only; the account for changes (policy) does the upgrade; the
  // backup an upgrade starts with goes over SSH (/export), REST devices too
  const ssh = await add({ name: 'chr-ssh', method: 'ssh', sshPort: SSH_PORT, writeUsername: 'mayak-up', writePassword: PASSWORD });
  const rest = await add({ name: 'chr-rest', method: 'rest', apiPort: HTTPS_PORT, sshPort: SSH_PORT, writeUsername: 'mayak-up', writePassword: PASSWORD });
  assert.equal(ssh.routeros, FROM);
  const order = OVER === 'rest' ? [rest.id, ssh.id] : [ssh.id, rest.id];

  const check = await call('POST', '/api/upgrades/check');
  assert.equal(check.status, 200, check.text);
  const row = (await call('GET', '/api/upgrades')).body.devices.find((d) => d.name === 'chr-ssh');
  assert.equal(row.state, 'behind', JSON.stringify(row));
  const to = row.latest;

  // mayak-rw may reboot but not check or install updates: RouterOS refuses, nothing installed
  const refused = await finished((await call('POST', '/api/upgrades/runs', { deviceIds: [ssh.id], confirm: true, runAs: RW() })).body.id, 5 * 60000);
  assert.equal(refused.results[0].status, 'failed');
  assert.match(refused.results[0].error, /not enough permissions/);
  assert.equal((await device(ssh.id)).routeros, FROM);

  // scheduled: one device first, then the same router the other way — which by
  // then runs `to`, not the version the plan pinned: refused before any install
  const s = await call('POST', '/api/upgrades/schedules', { deviceIds: order, runAt: Date.now() + 5000, confirm: true, stopAfter: 2, note: 'chr' }); // stopAfter 0 is refused for two routers (REVIEW R20); the second is the last anyway
  assert.equal(s.status, 201, s.text);
  const sched = await waitFor(async () => {
    const x = (await call('GET', '/api/upgrades/schedules')).body.schedules.find((y) => y.id === s.body.id);
    return x && !['pending', 'starting', 'running'].includes(x.status) ? x : null;
  }, 40 * 60000, 3000);
  const run = (await call('GET', `/api/commands/runs/${sched.runId}`)).body;
  const [first, second] = run.results;
  assert.equal(first.status, 'ok', `${first.error}\n${first.output}`);
  assert.match(first.output, /backup \d+ \(complete/);
  assert.match(first.output, new RegExp(`back after .*, running ${to.replace(/\./g, '\\.')}`));
  assert.equal(second.status, 'failed');
  assert.match(second.error, new RegExp(`the router runs ${to.replace(/\./g, '\\.')} now, not ${FROM.replace(/\./g, '\\.')}`));
  assert.equal(sched.status, 'stopped', 'a failure in a scheduled run');
  assert.match((await call('GET', '/api/upgrades/schedules')).body.paused, new RegExp(`scheduled upgrade #${s.body.id} stopped`));

  let seen;
  const after = await waitFor(async () => { const d = (seen = await device(ssh.id)); return d.status === 'online' && d.routeros === to ? d : null; }, 120000, 2000)
    .catch((e) => { throw new Error(`${e.message}: chr-ssh last seen ${JSON.stringify({ status: seen?.status, routeros: seen?.routeros, error: seen?.error, lastSeen: seen?.lastSeen })}`); });
  assert.equal(after.routeros, to);
  const backups = (await call('GET', `/api/devices/${order[0]}/backups`)).body;
  assert.ok((backups.items || backups).some((b) => b.trigger === 'upgrade'));
  const again = await call('POST', '/api/upgrades/runs', { deviceIds: [ssh.id], confirm: true });
  assert.equal(again.status, 409, 'upgraded twice');
});
