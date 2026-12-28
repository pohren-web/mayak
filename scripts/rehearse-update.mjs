#!/usr/bin/env node
// A rehearsal of an update and of the way back (queue 143, SPEC M7.10, M0.2):
//   npm run build:dev && node scripts/rehearse-update.mjs --old path/to/older/mayak.exe [--new dist-go/mayak.exe]
//
// On test data (simulated routers, a folder of its own in dist-go/): an older
// released program in use, the new one started on its data, the older put back
// alone, with the copy made before the migration, and full copies brought up
// on clean folders; then the same for writing to routers: a read-only
// installation stays one, and allowing writes marks no router by itself. No service is installed and the installed Mayak is not
// touched. Ends with 1 when anything the owner would miss is not there.
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import { launchServer, startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD } from '../test/helpers/server.js';
import { cli, createUser } from '../test/helpers/users.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EXE = process.platform === 'win32' ? 'mayak.exe' : 'mayak';
const { values: opt } = parseArgs({ options: { old: { type: 'string' }, new: { type: 'string', default: path.join(ROOT, 'dist-go', EXE) } } });
if (!opt.old || !fs.existsSync(opt.old) || !fs.existsSync(opt.new)) {
  console.error('usage: node scripts/rehearse-update.mjs --old <mayak of the older release> [--new <mayak>]');
  process.exit(2);
}
const OLD = path.resolve(opt.old);
const NEW = path.resolve(opt.new);
const run = path.join(ROOT, 'dist-go', 'rehearsal');
fs.rmSync(run, { recursive: true, force: true });
const data = path.join(run, 'data');
fs.mkdirSync(data, { recursive: true });

const ROUTER_PASS = 'Router-Secret-143';
const COPY_PASS = 'copy password 1234';
const ENV = { MONITOR_INTERVAL_MS: '1000', LOG_LEVEL: 'info' };
let failed = 0;
const check = (what, ok, more = '') => {
  if (!ok) failed++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}${ok || !more ? '' : `\n     ${more}`}`);
};
const use = (exe) => { process.env.MAYAK_TEST_CMD = exe; };
const keep = (s) => s.stop({ keepData: true });
const schema = (file) => {
  const db = new DatabaseSync(file, { readOnly: true });
  try { return db.prepare('PRAGMA user_version').get().user_version; } finally { db.close(); }
};
// rows of every table: a migration that loses some shows here, whatever the page
function rows(file) {
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    const names = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND sql NOT LIKE 'CREATE VIRTUAL%'").all().map((t) => t.name);
    return Object.fromEntries(names.map((n) => [n, db.prepare(`SELECT count(*) AS n FROM "${n}"`).get().n]));
  } finally { db.close(); }
}
// the router's password as the key in the folder opens it
function routerPassword(dir) {
  const key = Buffer.from(JSON.parse(fs.readFileSync(path.join(dir, '.secrets.json'), 'utf8')).ENCRYPTION_KEY, 'hex');
  const db = new DatabaseSync(path.join(dir, 'mayak.db'), { readOnly: true });
  try {
    const [iv, tag, sealed] = db.prepare("SELECT password_enc AS e FROM devices WHERE name='up-gw'").get().e.split(':').map((x) => Buffer.from(x, 'hex'));
    const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(sealed), d.final()]).toString();
  } finally { db.close(); }
}
async function must(s, token, method, url, body) {
  const r = await http(s.base, method, url, { token, body });
  if (r.status >= 300) throw new Error(`${method} ${url}: ${r.status} ${r.text}`);
  return r.body;
}
// what the owner would miss, without what every poll changes
async function picture(s, token) {
  const get = (url) => must(s, token, 'GET', url);
  const settings = await get('/api/settings');
  return {
    devices: (await get('/api/devices')).map((d) => [d.id, d.name, d.host, d.site_id, d.enabled, d.method, d.username, d.tags, d.notes]),
    sites: (await get('/api/sites')).map((x) => [x.id, x.name]),
    users: (await get('/api/users')).map((u) => [u.id, u.username, u.role]),
    keys: (await get('/api/keys')).map((k) => [k.id, k.name, k.role]),
    webhooks: (await get('/api/webhooks')).webhooks.map((w) => [w.id, w.name, w.format, w.events, w.enabled]),
    settings: JSON.stringify(settings).match(/"key":"(integrations\.prometheus|backups\.self_keep)"[^}]*?"value":"?[^,"}]*/g),
  };
}
const differ = (a, b) => Object.keys(a).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k])).map((k) => `${k}: ${JSON.stringify(a[k])} is now ${JSON.stringify(b[k])}`).join('\n     ');
let before;
let apiKey;
async function whole(title, s, dir) {
  const token = (await login(s.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
  const lost = differ(before, await picture(s, token));
  check(`${title}: devices, sites, users, keys, webhooks and settings are there`, !lost, lost);
  check(`${title}: the API key works`, (await fetch(`${s.base}/metrics`, { headers: { authorization: `Bearer ${apiKey}` } })).status === 200);
  check(`${title}: the router password opens`, routerPassword(dir) === ROUTER_PASS);
  return token;
}
const health = async (s) => (await http(s.base, 'GET', '/api/health')).body.version;

// 1. the older release in use
use(OLD);
let s = await startServer(ENV, { dataDir: data });
let token = await adminToken(s.base);
const oldVersion = await health(s);
await must(s, token, 'POST', '/api/sites', { name: 'Kyiv-143' });
await must(s, token, 'POST', '/api/devices', { name: 'up-gw', host: '192.0.2.143', username: 'admin', password: ROUTER_PASS, tags: ['t143'], notes: 'до обновления' });
await must(s, token, 'PUT', '/api/settings', { values: { 'integrations.prometheus': 'on', 'backups.self_keep': '9' } });
apiKey = (await must(s, token, 'POST', '/api/keys', { name: 'zabbix', role: 'viewer' })).key;
await must(s, token, 'POST', '/api/webhooks', { name: 'phone', url: 'http://192.0.2.9/hook', format: 'json', events: ['device.offline'], enabled: false });
createUser(s, { username: 'oper', password: 'Oper-Pass-143x', role: 'operator' });
await waitFor(async () => (await must(s, token, 'GET', '/api/devices')).filter((d) => d.status === 'online').length > 3, 15000, 300);
before = await picture(s, token);
if (before.settings?.length !== 2) throw new Error('the settings are not read as expected');
const full = (name) => cli(s, ['backup', '--full', '--to', path.join(run, name), '--password-stdin'], { input: `${COPY_PASS}\n` }).status === 0;
check(`${oldVersion}: a full copy while it runs`, full('old.mayak'));
await keep(s);
const oldSchema = schema(path.join(data, 'mayak.db'));
const oldRows = rows(path.join(data, 'mayak.db'));

// 2. the update: the new program on the same folder
use(NEW);
const began = performance.now();
s = await startServer(ENV, { dataDir: data });
const ms = Math.round(performance.now() - began);
const newVersion = await health(s);
token = await whole(`updated to ${newVersion}`, s, data);
await must(s, token, 'POST', '/api/devices', { name: 'after-update', host: '192.0.2.144', username: 'a', password: 'b' });
check(`${newVersion}: a full copy while it runs`, full('new.mayak'));
await keep(s);
const newSchema = schema(path.join(data, 'mayak.db'));
const newRows = rows(path.join(data, 'mayak.db'));
const fewer = Object.keys(oldRows).filter((n) => !(newRows[n] >= oldRows[n])).map((n) => `${n}: ${oldRows[n]} -> ${newRows[n] ?? 'no such table'}`);
check(`no table lost a row (${Object.keys(oldRows).length} tables, ${Object.values(oldRows).reduce((a, b) => a + b)} rows)`, !fewer.length, fewer.join(', '));
const copy = fs.readdirSync(data).filter((f) => f.endsWith('.bak')).map((f) => path.join(data, f)).at(-1);
console.log(`     schema ${oldSchema} -> ${newSchema}, started in ${ms} ms`);

if (newSchema === oldSchema) {
  // no migration: the older program goes on with the same database
  use(OLD);
  s = await startServer(ENV, { dataDir: data });
  const names = (await must(s, (await login(s.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken, 'GET', '/api/devices')).map((d) => d.name);
  check(`back to ${oldVersion} without a copy: what was added since is there`, names.includes('after-update'));
  await keep(s);
} else {
  check('a copy was made before the migration, of the older schema', copy && schema(copy) === oldSchema);
  // 3. the older program alone refuses, and changes nothing
  use(OLD);
  const refused = await launchServer(ENV, { dataDir: data });
  check(`${oldVersion} refuses the newer database`, !refused.started && /newer than this program/.test(refused.output()), refused.output().slice(-300));
  if (refused.started) await keep(refused);
  // 4. the copy put back by the new program is lost for the older one: said so
  const trap = path.join(run, 'trap');
  fs.cpSync(data, trap, { recursive: true });
  use(NEW);
  const wrong = cli({ dataDir: trap }, ['restore', path.join(trap, path.basename(copy))]);
  check(`${newVersion} says that the copy it puts back is no longer for ${oldVersion}`, wrong.status === 0 && /older Mayak will not open it/.test(wrong.stdout), wrong.stdout + wrong.stderr);
  // 5. the way back: the copy put back by the older program
  use(OLD);
  const back = cli({ dataDir: data }, ['restore', copy]);
  check(`${oldVersion} puts the copy back`, back.status === 0, back.stderr);
  s = await startServer(ENV, { dataDir: data });
  await whole(`back to ${oldVersion}`, s, data);
  await keep(s);
  // 6. and the update once more
  use(NEW);
  s = await startServer(ENV, { dataDir: data });
  await whole(`updated again to ${newVersion}`, s, data);
  await keep(s);
}

// 7. full copies on clean folders, as on a new computer
const clean = (n) => { const dataDir = path.join(run, n); fs.mkdirSync(dataDir); return { dataDir }; };
const put = (to, file, pass) => cli(to, ['restore', path.join(run, file), '--password-stdin'], { input: `${pass}\n` });
for (const [n, exe, version] of [['full-by-new', NEW, newVersion], ['full-by-old', OLD, oldVersion]]) {
  use(exe);
  const to = clean(n);
  const r = put(to, 'old.mayak', COPY_PASS);
  check(`${version} puts a full copy of ${oldVersion} on a clean folder`, r.status === 0, r.stderr);
  s = await startServer(ENV, to);
  await whole(`${version} on it`, s, to.dataDir);
  await keep(s);
}
if (newSchema !== oldSchema) {
  const to = clean('newer-by-old');
  use(OLD);
  const r = put(to, 'new.mayak', COPY_PASS);
  check(`${oldVersion} refuses a full copy of ${newVersion} and leaves nothing`, r.status !== 0 && /newer Mayak/.test(r.stderr) && fs.readdirSync(to.dataDir).length === 0, r.stderr);
}
use(NEW);
const to = clean('wrong-password');
check('a wrong password of a full copy changes nothing', put(to, 'old.mayak', 'not the password').status !== 0 && fs.readdirSync(to.dataDir).length === 0);

// 8. writing to routers (queue 138): the older program watched only
const ro = clean('writes');
const at = (dir, readOnly) => startServer({ ...ENV, READ_ONLY: String(readOnly) }, dir);
const signIn = async (x) => (await login(x.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
const marked = async (x, t) => (await must(x, t, 'GET', '/api/devices')).filter((d) => d.write_allowed).map((d) => d.id);
const command = async (x, t, id) => {
  const r = await http(x.base, 'POST', '/api/commands/runs', { token: t, body: { command: '/system identity print', deviceIds: [id], confirm: true, checkReachable: false } });
  if (r.status < 300) await waitFor(async () => (await must(x, t, 'GET', `/api/commands/runs/${r.body.id}`)).run.status !== 'running', 15000);
  return r;
};
const refusal = (r, status, text) => [r.status === status && text.test(r.text), `${r.status} ${r.text}`];
const READ_ONLY = /read-only installation/;
use(OLD);
s = await at(ro, true);
token = await adminToken(s.base);
const online = async () => (await must(s, token, 'GET', '/api/devices')).filter((d) => d.status === 'online' && d.method !== 'snmp').map((d) => d.id);
await waitFor(async () => (await online()).length > 2, 15000, 300);
const [first, second] = await online();
// a version that knows the marks (0.7.76 on) marks its simulated fleet from the
// start: taken off here, so what is marked later was marked by the update
const atStart = await marked(s, token);
if (atStart.length) await must(s, token, 'POST', '/api/devices/writes', { deviceIds: atStart, allowed: false });
check(`${oldVersion}, read-only: a command is refused`, ...refusal(await command(s, token, first), 403, READ_ONLY));
check(`${oldVersion}, read-only: a full copy`, cli(s, ['backup', '--full', '--to', path.join(run, 'ro.mayak'), '--password-stdin'], { input: `${COPY_PASS}\n` }).status === 0);
await keep(s);
const jump = clean('writes-at-once');
fs.cpSync(ro.dataDir, jump.dataDir, { recursive: true });

use(NEW);
s = await at(ro, true);
token = await signIn(s);
const marks = (await must(s, token, 'GET', '/api/devices')).every((d) => typeof d.write_allowed === 'boolean');
check(`updated to ${newVersion}, still read-only: a command is refused`, ...refusal(await command(s, token, first), 403, READ_ONLY));
if (marks) check('and no router is marked', (await marked(s, token)).length === 0);
await keep(s);
if (!marks) console.log(`     ${newVersion} has no marked routers yet: the rest about writing is skipped`);
else {
  const mark = (id) => http(s.base, 'POST', '/api/devices/writes', { token, body: { deviceIds: [id], allowed: true, confirm: true } });
  const NOT_MARKED = /may not write to this router/;
  s = await at(ro, false);
  token = await signIn(s);
  check('writes allowed as a second step: no router is marked', (await marked(s, token)).length === 0);
  check('a command to a router that is not marked is refused', ...refusal(await command(s, token, first), 409, NOT_MARKED));
  await mark(first);
  check('one router marked: one and no other', String(await marked(s, token)) === String(first));
  const sent = await command(s, token, first);
  check('a command to it goes', sent.status < 300, sent.text);
  check('a command to another one is refused', ...refusal(await command(s, token, second), 409, NOT_MARKED));
  check('a full copy with the mark', cli(s, ['backup', '--full', '--to', path.join(run, 'marked.mayak'), '--password-stdin'], { input: `${COPY_PASS}\n` }).status === 0);
  await keep(s);
  s = await at(ro, true);
  token = await signIn(s);
  check('read-only again: a command to the marked router is refused too', ...refusal(await command(s, token, first), 403, READ_ONLY));
  await keep(s);

  s = await at(jump, false);
  token = await signIn(s);
  check('updated and allowed in one step: no router is marked', (await marked(s, token)).length === 0);
  await keep(s);

  for (const [n, file, title, want] of [['writes-full', 'ro.mayak', `a full copy of ${oldVersion} on a clean folder, writes allowed: no router is marked`, ''], ['writes-full-new', 'marked.mayak', 'a full copy with the mark, on a clean folder: the same one router', String(first)]]) {
    const dir = clean(n);
    const p = put(dir, file, COPY_PASS);
    if (p.status !== 0) { check(title, false, p.stderr); continue; }
    s = await at(dir, false);
    token = await signIn(s);
    const m = String(await marked(s, token));
    check(title, m === want, m);
    await keep(s);
  }
}
if (newSchema !== oldSchema) {
  use(OLD);
  const back = cli(ro, ['restore', path.join(ro.dataDir, fs.readdirSync(ro.dataDir).filter((f) => f.endsWith('.bak')).sort().at(-1))]);
  check(`${oldVersion} puts the copy of a read-only installation back`, back.status === 0, back.stderr);
  s = await at(ro, true);
  token = await signIn(s);
  check(`back to ${oldVersion} from the copy, read-only: a command is refused`, ...refusal(await command(s, token, first), 403, READ_ONLY));
  await keep(s);
  // an older program without marks, started with writes allowed, writes anywhere
  if (marks) {
    s = await at(ro, false);
    token = await signIn(s);
    if (!('write_allowed' in (await must(s, token, 'GET', '/api/devices'))[0]) && (await command(s, token, second)).status < 300) {
      console.log(`note ${oldVersion} knows no marked routers: with writes allowed it writes to every router. Go back to it read-only.`);
    }
    await keep(s);
  }
}

console.log(failed ? `\n${failed} failed; the data is in ${run}` : `\nall well: ${oldVersion} -> ${newVersion} -> ${oldVersion}`);
if (!failed) fs.rmSync(run, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
process.exit(failed ? 1 : 0);
