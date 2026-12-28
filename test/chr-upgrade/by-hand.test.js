// Queue 196: a real RouterOS upgrade made by hand, on a throw-away CHR that
// runs an older version (CHR_VERSION): Mayak, on an installation that only
// reads, names the router and the version; the VM's admin pastes the commands
// of the page "Upgrade by hand"; Mayak sees the router gone, then done.
// Needs the internet (the CHR asks MikroTik's server); it changes its CHR, so
// it runs alone:
//   CHR_VERSION=7.24.4 CHR_GO_RUN=NoSuchTest CHR_TESTS=test/chr-upgrade/by-hand.test.js bash scripts/chr/native-chr.sh
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const FROM = process.env.CHR_VERSION;
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const paste = async (script, wait) => (await (await fetch(`${ADMIN_REST}/execute`, { method: 'POST', headers: admin, body: JSON.stringify(wait ? { script, 'as-string': 'yes' } : { script }) })).json()).ret;

let srv; let token;
const call = (method, url, body) => http(srv.base, method, url, { token, body });
before(async () => {
  assert.ok(PASSWORD && FROM, 'MAYAK_LAB_PASSWORD and CHR_VERSION (the version the CHR runs) must be set');
  srv = await startServer({ MAYAK_PROVIDER: 'live', READ_ONLY: 'true', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000', ROUTEROS_FEED: 'on', ROUTEROS_FEED_URL: '' });
  token = await adminToken(srv.base);
});
after(() => srv?.stop());

test(`RouterOS ${FROM}: the commands of the page upgrade it, and Mayak says it is done`, { timeout: 20 * 60000 }, async (t) => {
  const dev = await call('POST', '/api/devices', { name: 'chr-hand', host: '127.0.0.1', method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222), username: 'mayak-ro', password: PASSWORD });
  assert.equal(dev.status, 201, dev.text);
  await call('POST', '/api/upgrades/check'); // or it was asked at the start
  const row = await waitFor(async () => (await call('GET', '/api/upgrades/by-hand')).body.routers[0] || null, 120000, 1000);
  assert.deepEqual([row.name, row.from, row.routerBoard, row.backupAt], ['chr-hand', FROM, false, null]);
  t.diagnostic(`${row.from} -> ${row.to} (${row.channel}), ${row.diskFree} bytes free`);
  assert.ok((await call('POST', `/api/devices/${dev.body.id}/backup`)).body.complete);
  assert.ok((await call('GET', '/api/upgrades/by-hand')).body.routers[0].backupAt > Date.now() - 120000);

  const offered = await paste('/system package update check-for-updates', true);
  t.diagnostic(offered);
  assert.match(offered, new RegExp(`latest-version: ${row.to.replace(/\./g, '\\.')}`));
  await paste('/system package update install');
  let gone = false;
  await waitFor(async () => {
    const d = (await call('GET', '/api/upgrades')).body.devices[0];
    if (d.status !== 'online') gone = true;
    return d.status === 'online' && d.installed === row.to ? d : null;
  }, 15 * 60000, 2000);
  t.diagnostic(gone ? 'seen away while it restarted' : 'back between two polls');
  assert.deepEqual((await call('GET', '/api/upgrades/by-hand')).body.routers, []);
});
