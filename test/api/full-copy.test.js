// Queue 93 (SPEC M7.10): the whole of Mayak in one file under a password -
// who may have it, what can be read in it, and Mayak brought up from it on a
// clean folder, from the page and by command, with the router passwords.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { startServer, http, adminToken, waitFor, login, tempDataDir, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { cli, createUser } from '../helpers/users.js';

const COPY_PASS = 'copy password 1234';
const ROUTER_PASS = 'Stored-Pass-93';
let srv; let root; let id; let full; // the bytes of a full copy of srv
let tmp;
const call = (method, url, body, token = root, s = srv) => http(s.base, method, url, { token, body });

function base32(s) {
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of s.replace(/=+$/, '')) bits += abc.indexOf(ch).toString(2).padStart(5, '0');
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
function totp(secret, stepOffset = 0) {
  const step = Math.floor(Date.now() / 30000) + stepOffset;
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', base32(secret)).update(msg).digest();
  const o = h[h.length - 1] & 0xf;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, '0');
}

// the body as it is, the answer as it is
async function bytes(s, method, url, token, body, type = 'application/octet-stream') {
  const r = await fetch(s.base + url, { method, body, headers: { 'Content-Type': type, Authorization: `Bearer ${token}` } });
  return { status: r.status, headers: r.headers, body: Buffer.from(await r.arrayBuffer()) };
}
const getFull = (s, token, body) => bytes(s, 'POST', '/api/system/full-copy', token, JSON.stringify(body), 'application/json');
const upload = async (s, token, data) => {
  const r = await bytes(s, 'POST', '/api/system/restore/upload', token, data);
  return { status: r.status, body: JSON.parse(r.body) };
};
// the password of the router as the installation in dir can read it
function stored(dir) {
  const key = Buffer.from(JSON.parse(fs.readFileSync(path.join(dir, '.secrets.json'), 'utf8')).ENCRYPTION_KEY, 'hex');
  const db = new DatabaseSync(path.join(dir, 'mayak.db'), { readOnly: true });
  try {
    const [iv, tag, data] = db.prepare("SELECT password_enc FROM devices WHERE name='full-gw'").get().password_enc.split(':').map((x) => Buffer.from(x, 'hex'));
    const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(data), d.final()]).toString();
  } finally { db.close(); }
}
const names = async (s, token) => (await call('GET', '/api/sites', undefined, token, s)).body.map((x) => x.name);
const started = async (s, token) => (await call('GET', '/api/system/restore', undefined, token, s)).body;

before(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mayak-full-'));
  srv = await startServer({ SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  assert.equal((await call('POST', '/api/sites', { name: 'Kyiv-93' })).status, 201);
  const made = await call('POST', '/api/devices', { name: 'full-gw', host: '10.93.0.1', enabled: false, tags: [], username: 'admin', password: ROUTER_PASS });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  const r = await getFull(srv, root, { copyPassword: COPY_PASS, password: TEST_ADMIN_PASSWORD, code: '' });
  assert.equal(r.status, 200, r.body.toString());
  assert.match(r.headers.get('content-disposition'), /filename="mayak-full-\d{4}-\d\d-\d\d-\d{4}\.mayak"/);
  full = r.body;
});
after(async () => { await srv?.stop(); fs.rmSync(tmp, { recursive: true, force: true }); });

test('a full copy: superadmins only, their own password again, and nothing to be read in the file', async () => {
  const key = JSON.parse(fs.readFileSync(path.join(srv.dataDir, '.secrets.json'), 'utf8')).ENCRYPTION_KEY;
  for (const plain of ['SQLite format 3', 'Kyiv-93', 'full-gw', ROUTER_PASS, key, COPY_PASS]) assert.ok(!full.includes(plain), `${plain} can be read`);
  assert.ok(!full.includes(Buffer.from(key, 'hex')));
  // the folder goes when the server is done with the answer: a moment after it is here
  await waitFor(() => !fs.readdirSync(srv.dataDir).some((f) => /full-copy/.test(f)) || null, 5000, 50);

  createUser(srv, { username: 'adm93', password: 'Admin-Pass-93-x', role: 'admin' });
  const adm = (await login(srv.base, 'adm93', 'Admin-Pass-93-x')).accessToken;
  const apiKey = await call('POST', '/api/keys', { name: 'k93', role: 'admin' });
  assert.equal(apiKey.status, 201, apiKey.text);
  const good = { copyPassword: COPY_PASS, password: TEST_ADMIN_PASSWORD, code: '' };
  const routes = [['POST', '/api/system/full-copy', good], ['PUT', '/api/system/full-copy/nightly', good], ['DELETE', '/api/system/full-copy/nightly'],
    ['GET', '/api/system/restore'], ['DELETE', '/api/system/restore'], ['POST', '/api/system/restore/upload', {}],
    ['POST', '/api/system/restore/check', { file: '', name: 'x', copyPassword: '' }], ['POST', '/api/system/restore/start', { token: 'x', password: '', code: '' }]];
  for (const [m, url, body] of routes) {
    assert.equal((await call(m, url, body, adm)).status, 403, `${m} ${url} by an admin`);
    assert.equal((await http(srv.base, m, url, { body })).status, 401, `${m} ${url} by nobody`);
    assert.equal((await http(srv.base, m, url, { body, headers: { 'X-API-Key': apiKey.body.key } })).status, 403, `${m} ${url} with an API key`);
  }
  for (const [body, status] of [[{ ...good, password: 'wrong' }, 403], [{ ...good, copyPassword: 'short' }, 400], [{ copyPassword: COPY_PASS }, 403]]) {
    assert.equal((await call('POST', '/api/system/full-copy', body)).status, status, JSON.stringify(body));
  }
  assert.match((await call('GET', '/api/activity')).text, /"full-copy"/);
});

test('with two-factor sign-in the code is asked again too', async () => {
  createUser(srv, { username: 'two93', password: 'Second-Pass-93-x', role: 'superadmin' });
  let t = (await login(srv.base, 'two93', 'Second-Pass-93-x')).accessToken;
  const { secret } = (await call('POST', '/api/auth/2fa/setup', { password: 'Second-Pass-93-x' }, t)).body;
  const on = await call('POST', '/api/auth/2fa/enable', { code: totp(secret) }, t);
  assert.equal(on.status, 200, on.text);
  const step = await call('POST', '/api/auth/login', { username: 'two93', password: 'Second-Pass-93-x' }, null);
  t = (await call('POST', '/api/auth/login/2fa', { challenge: step.body.challenge, code: on.body.backupCodes[0] }, null)).body.accessToken;
  const ask = (code) => getFull(srv, t, { copyPassword: COPY_PASS, password: 'Second-Pass-93-x', code });
  for (const code of ['', totp(secret) === '123456' ? '654321' : '123456']) {
    const r = await ask(code);
    assert.deepEqual([r.status, JSON.parse(r.body).error], [403, 'wrong or used code']);
  }
  assert.equal((await ask(totp(secret, 1))).status, 200);
});

test('nightly full copies: beside each copy, the password not stored', async () => {
  assert.equal((await call('PUT', '/api/system/full-copy/nightly', { copyPassword: COPY_PASS, password: TEST_ADMIN_PASSWORD, code: '' })).status, 200);
  assert.equal((await call('POST', '/api/system/db-copies')).status, 200);
  const st = (await call('GET', '/api/system/db-copies')).body;
  assert.equal(st.full, true);
  assert.deepEqual(st.files.map((f) => [path.extname(f.name), !!f.full]), [['.db', false], ['.mayak', true]]);
  assert.ok(!(await call('GET', '/api/settings')).text.includes('dbcopy'));
  const c = cli({ dataDir: tempDataDir(), port: 0 }, ['restore', path.join(srv.dataDir, 'copies', st.files[1].name), '--check', '--password-stdin'], { input: `${COPY_PASS}\n` });
  assert.equal(c.status, 0, c.stderr);
  assert.equal((await call('DELETE', '/api/system/full-copy/nightly')).status, 200);
  assert.equal((await call('GET', '/api/system/db-copies')).body.full, false);
});

test('restore by command on a clean folder: Mayak comes up with the router passwords', { timeout: 60000 }, async () => {
  const file = path.join(tmp, 'by-command.mayak');
  const short = cli(srv, ['backup', '--full', '--to', file, '--password-stdin'], { input: 'short\n' });
  assert.notEqual(short.status, 0);
  assert.ok(!fs.existsSync(file));
  const made = cli(srv, ['backup', '--full', '--to', file, '--password-stdin'], { input: `${COPY_PASS}\n` });
  assert.equal(made.status, 0, made.stderr);
  assert.equal(JSON.parse(made.stdout).bytes, fs.statSync(file).size);

  const dir = tempDataDir();
  const at = { dataDir: dir, port: 0 };
  const wrong = cli(at, ['restore', file, '--password-stdin'], { input: 'not the password\n' });
  assert.notEqual(wrong.status, 0);
  assert.match(wrong.stderr, /wrong password of the copy/);
  assert.notEqual(cli(at, ['restore', file]).status, 0, 'no password, no terminal');
  assert.deepEqual(fs.readdirSync(dir), [], 'a refused restore made something');
  const done = cli(at, ['restore', file, '--password-stdin'], { input: `${COPY_PASS}\n` });
  assert.equal(done.status, 0, done.stderr);
  assert.match(done.stdout, /opens (\d+) of \1 stored secrets/);
  assert.deepEqual(fs.readdirSync(dir).sort(), ['.secrets.json', 'mayak.db']);
  assert.equal(stored(dir), ROUTER_PASS);
  const again = await startServer({ SEED_DEMO: 'false' }, { dataDir: dir });
  try {
    const t = (await login(again.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
    assert.ok((await names(again, t)).includes('Kyiv-93'));
    assert.equal((await call('GET', `/api/devices/${id}`, undefined, t, again)).body.name, 'full-gw');
  } finally { await again.stop(); }
});

test('restore from the page: what is wrong changes nothing; the copy takes the place, everybody signs in again', { timeout: 90000 }, async () => {
  const other = await startServer({ SEED_DEMO: 'false' });
  try {
    const t = await adminToken(other.base);
    assert.equal((await call('POST', '/api/sites', { name: 'Lviv-93' }, t, other)).status, 201);
    const check = (body) => call('POST', '/api/system/restore/check', { file: '', name: 'full.mayak', copyPassword: COPY_PASS, ...body }, t, other);
    const start = (token, password = TEST_ADMIN_PASSWORD) => call('POST', '/api/system/restore/start', { token, password, code: '' }, t, other);
    const key = fs.readFileSync(path.join(other.dataDir, '.secrets.json'), 'utf8');

    const none = await check();
    assert.equal(none.status, 422, 'nothing sent');
    // by these words the page knows that it has to send the file again
    assert.ok(fs.readFileSync(new URL('../../public/js/views/fullcopy.js', import.meta.url), 'utf8').includes(`FORGOTTEN = '${none.body.error}'`), none.text);
    assert.equal((await check({ file: '../mayak.db' })).status, 404);
    // of another installation, a newer one, a damaged one
    const plain = path.join(tmp, 'plain.db');
    assert.equal(cli(srv, ['backup', '--to', plain]).status, 0);
    const newer = path.join(tmp, 'newer.db');
    fs.copyFileSync(plain, newer);
    const db = new DatabaseSync(newer); db.exec('PRAGMA user_version=9999'); db.close();
    for (const [data, say] of [[fs.readFileSync(plain), /not the one of this copy/], [fs.readFileSync(newer), /newer Mayak/],
      [full.subarray(0, full.length - 10), /wrong password|damaged/], [Buffer.from('hello'), /not a copy/]]) {
      assert.equal((await upload(other, t, data)).status, 200);
      const r = await check();
      assert.equal(r.status, 422, r.text);
      assert.match(r.body.error, say);
    }
    assert.equal((await upload(other, t, full)).status, 200);
    const wrong = await check({ copyPassword: 'something else 1' });
    assert.deepEqual([wrong.status, wrong.body.error], [422, 'wrong password of the copy (or the file is damaged)']);
    const ok = await check(); // the file needs no second sending
    assert.equal(ok.status, 200, ok.text);
    assert.deepEqual([ok.body.full, ok.body.devices, ok.body.secrets, ok.body.opened, ok.body.newKey, ok.body.admins], [true, 1, 1, 1, true, ['admin']]);
    assert.equal(ok.body.differs.find((d) => d.label === 'Web port (HTTP)').there, String(srv.port));
    assert.ok(!ok.text.includes(JSON.parse(fs.readFileSync(path.join(srv.dataDir, '.secrets.json'), 'utf8')).ENCRYPTION_KEY));

    assert.equal((await start('0'.repeat(64))).status, 409);
    assert.equal((await start(ok.body.token, 'wrong')).status, 403);
    assert.ok((await names(other, t)).includes('Lviv-93'), 'still what it was');
    assert.equal(fs.readFileSync(path.join(other.dataDir, '.secrets.json'), 'utf8'), key);

    // given up: nothing of it stays
    assert.equal((await call('DELETE', '/api/system/restore', undefined, t, other)).status, 200);
    assert.ok(!fs.existsSync(path.join(other.dataDir, 'restore.tmp')));
    assert.equal((await start(ok.body.token)).status, 409);

    assert.equal((await upload(other, t, full)).status, 200);
    const again = await check();
    assert.equal((await start(again.body.token)).status, 202);
    await waitFor(async () => (await call('GET', '/api/sites', undefined, t, other).catch(() => null))?.status === 401, 40000);
    const now = (await login(other.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
    const sites = await names(other, now);
    assert.ok(sites.includes('Kyiv-93') && !sites.includes('Lviv-93'), sites.join());
    assert.deepEqual((await started(other, now)).last, { name: 'full.mayak', by: 'admin', error: '' });
    assert.match((await call('GET', '/api/activity', undefined, now, other)).text, /"db-restore"/);
    assert.equal(stored(other.dataDir), ROUTER_PASS);
    const left = fs.readdirSync(other.dataDir);
    assert.ok(left.some((f) => /^mayak\.db\.before-restore-/.test(f)) && left.some((f) => /^\.secrets\.json\.before-restore-/.test(f)), left.join());
    assert.ok(!left.includes('restore.tmp'), left.join());

    // back again within the same process, from the folder: a plain copy with the key that is here
    const made = await call('POST', '/api/system/db-copies', undefined, now, other);
    assert.equal(made.status, 200, made.text);
    assert.equal((await call('POST', '/api/sites', { name: 'Later-93' }, now, other)).status, 201);
    const c = await call('POST', '/api/system/restore/check', { file: made.body.name, name: '', copyPassword: '' }, now, other);
    assert.deepEqual([c.status, c.body.full, c.body.newKey, c.body.opened], [200, false, false, 1], c.text);
    assert.equal((await call('POST', '/api/system/restore/start', { token: c.body.token, password: TEST_ADMIN_PASSWORD, code: '' }, now, other)).status, 202);
    await waitFor(async () => (await call('GET', '/api/sites', undefined, now, other).catch(() => null))?.status === 401, 40000);
    const third = (await login(other.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
    assert.ok(!(await names(other, third)).includes('Later-93'));
  } finally { await other.stop(); }
});
