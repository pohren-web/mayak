// `mayak user add` / `mayak user set-scope`: the accounts CLI the rest of the
// suite relies on (REVIEW MNT-7). Runs against the binary under test.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startServer, http, login, adminToken, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { cli, createUser } from '../helpers/users.js';

let srv;
let admin;
before(async () => {
  srv = await startServer();
  admin = await adminToken(srv.base);
});
after(async () => { await srv.stop(); });

const devicesOf = async (token) => (await http(srv.base, 'GET', '/api/devices', { token })).body;

test('user add: the account signs in with the given role and site scope', async () => {
  const id = createUser(srv, { username: 'cli-viewer', password: 'cli-pass-1', role: 'viewer', sites: ['HQ'] });
  assert.ok(Number.isInteger(id) && id > 0);
  const s = await login(srv.base, 'cli-viewer', 'cli-pass-1');
  assert.equal(s.user.role, 'viewer');
  const me = (await http(srv.base, 'GET', '/api/auth/me', { token: s.accessToken })).body;
  const hq = (await http(srv.base, 'GET', '/api/sites', { token: admin })).body.find((x) => x.name === 'HQ');
  assert.deepEqual(me.siteScope, [hq.id]);
  const list = await devicesOf(s.accessToken);
  assert.ok(list.length > 0 && list.every((d) => d.site_id === hq.id));
});

test('user add: prints the new account as one JSON line', () => {
  const r = cli(srv, ['user', 'add', 'cli-json', '--role', 'operator', '--site', 'HQ', '--site', 'BRANCH-EAST', '--password-stdin'], { input: 'cli-pass-2\n' });
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout.trim());
  assert.equal(out.username, 'cli-json');
  assert.equal(out.role, 'operator');
  assert.deepEqual(out.sites, ['BRANCH-EAST', 'HQ']);
});

test('user add: refuses bad input with a non-zero exit and a message', () => {
  const cases = [
    [['user', 'add', 'cli-viewer', '--role', 'viewer', '--password-stdin'], 'already exists'],
    [['user', 'add', 'x1', '--role', 'root', '--password-stdin'], '--role'],
    [['user', 'add', 'x2', '--role', 'viewer', '--site', 'NOPE', '--password-stdin'], 'no site'],
    [['user', 'add', 'x3', '--role', 'superadmin', '--site', 'HQ', '--password-stdin'], 'superadmin'],
    [['user', 'add', 'x4', '--role', 'viewer'], '--password-stdin'],
    [['user', 'add', 'x5', '--role', 'viewer', '--password', 'on-the-command-line'], 'password'],
  ];
  for (const [args, message] of cases) {
    const r = cli(srv, args, { input: 'long-enough-pass\n' });
    assert.notEqual(r.status, 0, `${args.join(' ')} succeeded`);
    assert.match(r.stderr, new RegExp(message.replace(/[-]/g, '\\-')), `${args.join(' ')}: ${r.stderr}`);
  }
  const short = cli(srv, ['user', 'add', 'x6', '--role', 'viewer', '--password-stdin'], { input: 'abc\n' });
  assert.notEqual(short.status, 0);
  assert.match(short.stderr, /at least/);
});

test('user set-scope: narrows and widens an existing account', async () => {
  createUser(srv, { username: 'cli-scope', password: 'cli-pass-3', role: 'viewer' });
  const t = (await login(srv.base, 'cli-scope', 'cli-pass-3')).accessToken;
  const all = (await devicesOf(t)).length;

  const narrowed = cli(srv, ['user', 'set-scope', 'cli-scope', '--site', 'BRANCH-SOUTH']);
  assert.equal(narrowed.status, 0, narrowed.stderr);
  assert.deepEqual(JSON.parse(narrowed.stdout).sites, ['BRANCH-SOUTH']);
  const south = await devicesOf(t);
  assert.ok(south.length > 0 && south.length < all);

  const widened = cli(srv, ['user', 'set-scope', 'cli-scope', '--all']);
  assert.equal(widened.status, 0, widened.stderr);
  assert.equal((await devicesOf(t)).length, all);

  assert.notEqual(cli(srv, ['user', 'set-scope', 'cli-scope']).status, 0, 'neither --site nor --all');
  assert.notEqual(cli(srv, ['user', 'set-scope', 'nobody', '--all']).status, 0, 'unknown user');
});

// Audit D19: a reset that lands in another database than the server's, or on
// another account than the one named, must not say it is done.
test('reset-admin: only the server\'s own database, only admin, and it says which', async () => {
  const own = await startServer({ SEED_DEMO: 'false' });
  const nowhere = fs.mkdtempSync(path.join(os.tmpdir(), 'mayak-nothing-'));
  try {
    await adminToken(own.base); // the default password is changed here
    const signIn = (password) => http(own.base, 'POST', '/api/auth/login', { body: { username: 'admin', password } });
    assert.equal((await signIn('admin')).status, 401);

    const other = cli(own, ['reset-admin', 'somebody']);
    assert.notEqual(other.status, 0, 'a name after reset-admin was ignored');
    assert.match(other.stderr, /unexpected "somebody"/);
    assert.notEqual(cli(own, ['reset-admin', '--user', 'somebody']).status, 0);
    assert.equal((await signIn('admin')).status, 401, 'reset by a refused command');

    // a folder without a database: refused by every command, nothing made in it
    for (const args of [['reset-admin'], ['seed-demo'], ['user', 'add', 'x', '--role', 'viewer', '--password-stdin'], ['backup', '--to', path.join(nowhere, 'copy.db')]]) {
      const r = cli({ dataDir: nowhere, port: 0 }, args, { input: 'long-enough-pass\n' });
      assert.notEqual(r.status, 0, `${args[0]} succeeded without a database: ${r.stdout}`);
      assert.ok(r.stderr.includes('there is no Mayak database in') && r.stderr.includes(nowhere) && r.stderr.includes('--data-dir'), r.stderr);
      assert.deepEqual(fs.readdirSync(nowhere), [], `${args[0]} made something`);
    }

    // --data-dir goes before DATA_DIR
    const r = cli({ dataDir: nowhere, port: 0 }, ['reset-admin', '--data-dir', own.dataDir]);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(r.stdout.includes(path.join(own.dataDir, 'mayak.db')), r.stdout);
    const s = await signIn('admin');
    assert.equal(s.status, 200, s.text);
    assert.equal(s.body.user.mustChangePassword, true);
  } finally {
    await own.stop();
    fs.rmSync(nowhere, { recursive: true, force: true });
  }
});

// M7.10: the nightly copy no longer stops the server - a stop cut the
// routers' syslog connections, and behind a firewall some routers needed a
// quarter of an hour to come back (owner's site, 2026-11-21).
test('backup: a checked copy of the database while the server runs; never over a file', async () => {
  const dst = path.join(os.tmpdir(), `mayak-backup-${process.pid}-${Date.now()}.db`);
  try {
    const r = cli(srv, ['backup', '--to', dst]);
    assert.equal(r.status, 0, r.stderr);
    const info = JSON.parse(r.stdout.trim());
    assert.equal(info.file, dst);
    assert.ok(info.bytes > 0 && info.schema > 0, r.stdout);
    assert.equal(fs.statSync(dst).size, info.bytes);
    // the server went on serving meanwhile
    const h = await http(srv.base, 'GET', '/api/health');
    assert.equal(h.status, 200);
    assert.ok((await devicesOf(admin)).length > 0);

    const again = cli(srv, ['backup', '--to', dst]);
    assert.notEqual(again.status, 0, 'a second copy over the first');
    assert.match(again.stderr, /exists/);
    assert.notEqual(cli(srv, ['backup']).status, 0, 'no --to');
  } finally {
    fs.rmSync(dst, { force: true });
  }
});

// Queue 62: a copy put back - checked with its key first, refused while the
// server runs, the database before kept, everybody signed out.
test('restore: checks the copy and the key, never under a running server, keeps the database before', { timeout: 60000 }, async () => {
  const own = await startServer({ SEED_DEMO: 'true' });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mayak-restore-'));
  const copy = path.join(tmp, 'copy.db');
  let again;
  const say = (args, dir = own.dataDir) => cli({ dataDir: dir, port: 0 }, ['restore', ...args]);
  try {
    const token = await adminToken(own.base);
    const n = (await http(own.base, 'GET', '/api/devices', { token })).body.length;
    assert.equal(cli(own, ['backup', '--to', copy]).status, 0);
    const before = fs.readFileSync(copy);
    assert.equal((await http(own.base, 'POST', '/api/sites', { token, body: { name: 'After the copy' } })).status, 201);

    const checked = say([copy, '--check']);
    assert.equal(checked.status, 0, checked.stderr);
    assert.match(checked.stdout, new RegExp(`whole; ${n} devices`));
    assert.match(checked.stdout, /opens (\d+) of \1 stored secrets/);
    const running = say([copy]);
    assert.notEqual(running.status, 0, 'restored under a running server');
    assert.match(running.stderr, /Mayak is running/);
    assert.equal((await http(own.base, 'GET', '/api/sites', { token })).status, 200, 'the server goes on');
    assert.ok(!fs.readdirSync(own.dataDir).some((f) => /restore/.test(f)), 'a refused restore left files');

    // what is not a copy, or not of this key
    const junk = path.join(tmp, 'junk.db');
    fs.writeFileSync(junk, 'not a database at all, but long enough to be read as one'.repeat(40));
    assert.notEqual(say([junk, '--check']).status, 0);
    const hurt = path.join(tmp, 'cut.db');
    fs.writeFileSync(hurt, before.subarray(0, Math.floor(before.length / 2)));
    assert.notEqual(say([hurt, '--check']).status, 0, 'half a copy passed');
    const other = path.join(tmp, 'other');
    fs.mkdirSync(other);
    assert.match(say([copy, '--check'], other).stderr, /there is no key/);
    fs.writeFileSync(path.join(other, '.secrets.json'), JSON.stringify({ ENCRYPTION_KEY: 'ab'.repeat(32) }));
    assert.match(say([copy], other).stderr, /not the one of this copy/);
    assert.deepEqual(fs.readdirSync(other), ['.secrets.json'], 'a refused restore made something');
    assert.notEqual(say([path.join(own.dataDir, 'mayak.db')]).status, 0, 'the database over itself');
    assert.notEqual(say([]).status, 0);

    await own.stop({ keepData: true });
    const done = say([copy]);
    assert.equal(done.status, 0, done.stderr);
    assert.match(done.stdout, /kept as .*before-restore-/);
    assert.ok(fs.readdirSync(own.dataDir).some((f) => /^mayak\.db\.before-restore-\d{8}T\d{6}Z$/.test(f)));
    assert.deepEqual(fs.readFileSync(copy), before, 'the copy itself is not touched');

    again = await startServer({ SEED_DEMO: 'false' }, { dataDir: own.dataDir });
    assert.equal((await http(again.base, 'GET', '/api/devices', { token })).status, 401, 'a sign-in from before the restore still works');
    const fresh = (await login(again.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
    const sites = (await http(again.base, 'GET', '/api/sites', { token: fresh })).body.map((s) => s.name);
    assert.ok(sites.includes('HQ') && !sites.includes('After the copy'), sites.join());
    assert.equal((await http(again.base, 'GET', '/api/devices', { token: fresh })).body.length, n);
  } finally {
    await again?.stop({ keepData: true });
    await own.stop();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
