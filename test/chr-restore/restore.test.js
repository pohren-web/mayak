// "The router burnt down" (queue 155, SPEC M7.13, docs/RESTORE.md) against a
// throw-away CHR: a router of a branch (branch.rsc) is backed up by Mayak with its
// read-only account, wiped, and put back with the file Mayak makes of the copy.
// Everything the copy holds must be there again; what it does not hold must be
// what Mayak said. Alone on its router: it is reset twice.
//
//   CHR_GO_RUN=NONE CHR_TESTS="test/chr-restore/*.test.js" bash scripts/chr/native-chr.sh
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const ADMIN = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const headers = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
let srv, token, id, copy, plan, file;
const call = (method, url, body) => http(srv.base, method, url, { token, body });

async function run(script, ms = 90000) { // as the router's admin
  const r = await fetch(`${ADMIN}/execute`, { method: 'POST', headers, body: JSON.stringify({ script, 'as-string': '' }), signal: AbortSignal.timeout(ms) });
  const text = await r.text();
  assert.ok(r.ok, `${script.slice(0, 80)}: ${r.status} ${text}`);
  return JSON.parse(text).ret ?? '';
}
async function put(name, contents) { // a person drags it into WinBox
  await run(`:do {/file remove [find where name="${name}"]} on-error={}`);
  const r = await fetch(`${ADMIN}/file`, { method: 'PUT', headers, body: JSON.stringify({ name, contents }) });
  assert.ok(r.ok, await r.text());
}
async function up() {
  let good = 0;
  await waitFor(async () => {
    const r = await fetch(`${ADMIN}/system/resource`, { headers, signal: AbortSignal.timeout(3000) }).catch(() => null);
    good = r?.ok ? good + 1 : 0;
    return good > 2 || null;
  }, 180000, 1500);
}
async function wipe(more = '') {
  run(`/system reset-configuration no-defaults=yes skip-backup=yes ${more}`, 8000).catch(() => {}); // it goes down while it answers
  await sleep(12000);
  await up();
}
// the commands of an export, wrapped lines joined, without its header
function commands(text) {
  const out = []; let menu = '';
  for (const l of text.replace(/\r/g, '').replace(/\\\n\s*/g, '').split('\n')) {
    if (!l || l.startsWith('#')) continue;
    if (l.startsWith('/')) menu = l; else out.push(`${menu} ${l}`);
  }
  return out;
}
// the account Mayak polls with, as the form of the device gives it
const account = () => run(`:do {/user group add name=mayak-ro policy=ssh,read,test,api,rest-api,web} on-error={}; /user add name=mayak-ro group=mayak-ro password="${PASSWORD}"`);

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await wipe();
  await put('branch.rsc', fs.readFileSync(new URL('./branch.rsc', import.meta.url), 'utf8'));
  assert.match(await run('/import file-name=branch.rsc'), /executed successfully/);
  await waitFor(async () => (await run(':put [/certificate get vpn private-key]')).trim() === 'true' || null, 60000, 1000);
  await account();
  await run('/user group add name=office policy=read,winbox; /user add name=petro group=office password=Lab-user');
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
  const dev = await call('POST', '/api/devices', { name: 'branch-gw', host: '127.0.0.1', method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222), username: 'mayak-ro', password: PASSWORD });
  assert.equal(dev.status, 201, dev.text);
  id = dev.body.id;
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online' || null, 90000, 500);
}, { timeout: 400000 });
after(async () => { await srv?.stop(); });

test('the copy, and what Mayak says is not in it', { timeout: 120000 }, async () => {
  const b = await call('POST', `/api/devices/${id}/backup`);
  assert.equal(b.status, 200, b.text);
  assert.equal(b.body.complete, true);
  copy = (await call('GET', `/api/backups/${b.body.backupId}`)).body.text;
  assert.doesNotMatch(copy, /Lab-(?!snmp-ro)/, 'a secret in the copy'); // the name of an SNMP community is no hidden value for RouterOS
  // truth: the router itself, asked with and without show-sensitive
  const [hidden, open] = [commands(await run('/export')), commands(await run('/export show-sensitive'))];
  assert.equal(hidden.length, open.length);
  const names = (c) => [...c.replace(/"(?:[^"\\]|\\.)*"/g, '""').matchAll(/(?:^| )([\w.-]+)=/g)].map((m) => m[1]);
  const left = open.flatMap((c, i) => (c === hidden[i] ? [] : names(c).filter((n) => !names(hidden[i]).includes(n)))).sort();
  assert.ok(left.length >= 12, `only ${left}`);
  plan = (await call('GET', `/api/backups/${b.body.backupId}/restore`)).body;
  assert.deepEqual(plan.missing.filter((m) => m.what !== 'certificate').map((m) => m.what).filter((w) => left.includes(w)).sort(), left);
  assert.deepEqual(plan.missing.filter((m) => m.what !== 'certificate' && !left.includes(m.what)).filter((m) => m.sure), [], 'said for certain, and the router had none');
  const f = await call('GET', `/api/backups/${b.body.backupId}/restore?download=1`);
  assert.equal(f.status, 200, f.text);
  file = f.text;
});

test('wiped and put back: all the copy holds is there again, the firewall too', { timeout: 400000 }, async () => {
  await put(plan.file, file);
  await wipe(`run-after-reset=${plan.file}`);
  const report = await waitFor(async () => { const t = await run(':do {:put [/file get mayak-restore.txt contents]} on-error={}').catch(() => ''); return /not done: \d/.test(t) ? t : null; }, 120000, 2000);
  assert.doesNotMatch(report, /Lab-/);
  // refused: the DHCP client a CHR has by itself, and what RouterOS takes only
  // with its secret or certificate - each of those Mayak had named
  const refused = [...report.matchAll(/^line (\d+): (.*?)\r?$/gm)].map((m) => ({ line: Number(m[1]), what: m[2] }));
  assert.equal(refused.length, Number(/not done: (\d+)/.exec(report)[1]), report);
  const said = new Set(plan.missing.filter((m) => m.sure).map((m) => m.line));
  assert.deepEqual(refused.filter((x) => !said.has(x.line)).map((x) => x.what), ['/ip dhcp-client add'], report);
  const open = refused.map((x) => x.what.replace(/ (add|set)$/, ''));
  // RouterOS makes this entry itself, at some export or other: it is in one and
  // not in the next, and the file leaves it out (ownEntry in restore.go)
  const own = (c) => /^\/system keymat-provider add .*name=default /.test(c);
  const now = commands(await run('/export')).filter((c) => !own(c));
  const ours = /name=(anna|boris|guest)\b/; // brought back switched off
  const want = commands(copy).filter((c) => !own(c));
  assert.deepEqual(want.filter((c) => !now.includes(c) && !ours.test(c) && !open.some((m) => c.startsWith(`${m} `))), [], 'not put back');
  assert.deepEqual(now.filter((c) => !want.includes(c) && !ours.test(c)), [], 'there now, and not in the copy');
  assert.ok(now.some((c) => /firewall filter add action=drop chain=input/.test(c)), 'no firewall');
});

test('nobody comes in without a password: the VPN users are off until they have one', { timeout: 60000 }, async () => {
  assert.equal((await run(':put [/ip hotspot user get guest disabled]')).trim(), 'true');
  for (const name of ['anna', 'boris']) {
    assert.equal((await run(`:put [/ppp secret get ${name} disabled]`)).trim(), 'true', name);
    assert.equal((await run(`:put [:len [/ppp secret get ${name} password]]`)).trim(), '0', name);
  }
});

test('Mayak: another key, polling stops; the account made again and the key accepted, it is polled', { timeout: 240000 }, async () => {
  const d = await waitFor(async () => { const x = (await call('GET', `/api/devices/${id}`)).body; return x.status === 'key-changed' ? x : null; }, 120000, 1000);
  await account();
  assert.equal((await call('POST', `/api/devices/${id}/accept-identity`, d.pending_identity)).status, 200);
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online' || null, 120000, 1000);
  const again = await call('POST', `/api/devices/${id}/backup`);
  assert.equal(again.status, 200, again.text);
});
