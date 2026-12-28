// Starts a real server process on a free port with a throw-away data dir.
// Black-box on purpose: HTTP, WebSocket and the `mayak` CLI only — never the
// database. By default it runs dist-go/mayak (npm run build:dev); point
// MAYAK_TEST_CMD at any other build, e.g. a release package:
//
//   MAYAK_TEST_CMD="dist/Mayak-0.6.0-linux-amd64/mayak" npm run test:api
//
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

// Ports handed out to test servers, one file each, for every test process of
// this computer: the system may give a port just released to another test, and
// the one that starts later then finds the other's server answering in place
// of its own (2026-12-25: a test failed when that one was stopped).
const PORTS = path.join(os.tmpdir(), 'mayak-test-ports');
const mine = [];
process.once('exit', () => { for (const f of mine) try { fs.rmSync(f, { force: true }); } catch { /* the next one after ten minutes takes it */ } });
export function reserve(port) {
  fs.mkdirSync(PORTS, { recursive: true });
  const file = path.join(PORTS, String(port));
  for (let i = 0; i < 2; i++) {
    try { fs.writeFileSync(file, String(process.pid), { flag: 'wx' }); mine.push(file); return true; } catch (e) { if (e.code !== 'EEXIST') return true; }
    try { if (Date.now() - fs.statSync(file).mtimeMs < 600_000) return false; fs.rmSync(file, { force: true }); } catch { /* gone meanwhile */ }
  }
  return false;
}

function systemPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function freePort() {
  for (;;) {
    const port = await systemPort();
    if (reserve(port)) return port;
  }
}

export function appCommand() {
  const custom = process.env.MAYAK_TEST_CMD;
  if (custom) {
    // a path to a binary may contain spaces (C:\Program Files\...): use it whole
    if (fs.existsSync(custom)) return [custom, []];
    const parts = custom.split(' ').filter(Boolean);
    return [parts[0], parts.slice(1)];
  }
  // default: the binary built by `npm run build:dev` (npm test builds it first)
  const built = path.join(ROOT, 'dist-go', process.platform === 'win32' ? 'mayak.exe' : 'mayak');
  if (!fs.existsSync(built)) throw new Error(`${built} not found: run "npm run build:dev" first, or set MAYAK_TEST_CMD`);
  return [built, []];
}

// Throw-away data dir for startServer({ dataDir }) — lets a test restart the
// server on the same data (e.g. to corrupt a file between runs).
// Whatever a test leaves of its folders goes when its process ends (audit D57).
const dataDirs = new Set();
process.once('exit', () => {
  for (const d of dataDirs) try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* still held: a server that was not stopped */ }
});
export function tempDataDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mayak-test-'));
  dataDirs.add(dir);
  return dir;
}

function serverEnv(port, dataDir, env) {
  return {
    ...process.env,
    PORT: String(port),
    HOST: '127.0.0.1',
    DATA_DIR: dataDir,
    MAYAK_PROVIDER: 'mock',
    SEED_DEMO: 'true',
    LOG_LEVEL: process.env.TEST_SERVER_LOG_LEVEL || 'warn',
    SYSLOG_PORT: '0', // tests run in parallel: only the syslog test opens a receiver, on a free port
    ROUTEROS_FEED: 'off', // never MikroTik's server from a test; upgrades.test.js serves its own feed
    NVD_FEED: 'off', // nor NVD; cves.test.js serves its own
    MAYAK_UPDATE_CHECK: 'off', // nor GitHub; self-update.test.js serves its own
    GEOIP_FEED: 'off', // nor DB-IP; ids.test.js serves its own table
    ...env,
  };
}

// Starts the server; resolves once /api/health answers ({ started: true, ... })
// or once the process exits on its own ({ started: false, exitCode, output }).
// A refused start is a valid outcome for tests of fail-fast behaviour.
// `args`: extra command-line arguments (e.g. ['serve', '--read-only']), as a
// Windows service gets its settings.
export async function launchServer(env = {}, { dataDir = tempDataDir(), args: extra = [] } = {}) {
  // The web port is picked free, then released for the server to take; with
  // many test servers starting at once another one may take it first. Only
  // that start is tried again, on another port: every other refused start is
  // the test's to judge (fail-fast tests expect them).
  for (let attempt = 1; ; attempt++) {
    const port = await freePort();
    const srv = await launchOnce(port, env, dataDir, extra);
    const taken = !srv.started && new RegExp(`cannot listen on \\S*:${port} \\(`).test(srv.output());
    if (!taken || attempt === 3) return srv;
    process.stderr.write(`[test server: port ${port} was taken by then, trying another]\n`);
  }
}

async function launchOnce(port, env, dataDir, extra) {
  const [cmd, args] = appCommand();
  const child = spawn(cmd, [...args, ...extra], {
    cwd: ROOT,
    env: serverEnv(port, dataDir, env),
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  // a program that cannot be started at all (not found, or held by a virus
  // scanner right after a build) says so, instead of an unhandled error event
  let spawnError = null;
  child.once('error', (err) => { spawnError = err; });
  let output = '';
  let stopping = false;
  child.stdout.on('data', (d) => { output += d; });
  child.stderr.on('data', (d) => { output += d; });
  // CI keeps every server's output (TEST_SERVER_LOG_DIR) and uploads it when a
  // run fails: a failure on a slow runner that never shows locally needs it
  child.once('exit', () => {
    const dir = process.env.TEST_SERVER_LOG_DIR;
    if (!dir) return;
    fs.mkdirSync(dir, { recursive: true });
    const name = path.basename(process.argv[1] || 'test').replace(/\.test\.js$|\.js$/, '');
    fs.writeFileSync(path.join(dir, `${name}-${port}.log`), output);
  });
  // a server that dies in the middle of a test says why (tests then fail with
  // connection errors that would not show it)
  child.once('exit', (code, signal) => {
    if (!stopping && started) process.stderr.write(`
[server on ${port} exited unexpectedly: ${code ?? signal}]
${output.slice(-4000)}
`);
  });
  let started = false;

  const base = `http://127.0.0.1:${port}`;
  // Deadlines run on the monotonic clock (queue 43): in WSL the wall clock
  // jumps by 18 s and back (the Windows host and systemd-timesyncd both set
  // it), and a Date.now() deadline then runs out within milliseconds.
  const began = performance.now();
  const deadline = began + 15000;
  for (;;) {
    if (spawnError) throw new Error(`${cmd} could not be started: ${spawnError.message}`);
    if (child.exitCode !== null) {
      return { started: false, exitCode: child.exitCode, output: () => output, dataDir };
    }
    try {
      const r = await fetch(`${base}/api/health`);
      if (r.ok) break;
    } catch { /* not listening yet */ }
    if (performance.now() > deadline) { child.kill(); recordStart(began, false); throw new Error(`server did not start within 15 s:\n${output}`); }
    await sleep(100);
  }
  recordStart(began, true);

  started = true;
  return {
    started: true,
    base,
    port,
    pid: child.pid, // for resource measurements (scripts/load-test.mjs)
    dataDir,
    output: () => output,
    async stop({ keepData = false } = {}) {
      stopping = true;
      if (child.exitCode === null) {
        const exited = new Promise((r) => child.once('exit', r));
        child.kill('SIGINT');
        await Promise.race([exited, sleep(5000)]);
        if (child.exitCode === null) child.kill('SIGKILL');
      }
      if (!keepData) fs.rmSync(dataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
      // An error of the program that the server got over (internal/guard,
      // audit D6) would pass unseen: the page works, a poll or a rule did not.
      const at = output.indexOf('internal error, the server goes on');
      if (at >= 0) throw new Error(`the server got over an error of its own:\n${output.slice(Math.max(0, at - 200), at + 3000)}`);
    },
  };
}

// TEST_SERVER_START_LOG (queue 43): one JSON line per server start — the
// test file, how long until /api/health answered, whether it did — to
// measure starts under load (the CHR runs in WSL).
function recordStart(began, ok) {
  const file = process.env.TEST_SERVER_START_LOG;
  if (!file) return;
  const name = path.basename(process.argv[1] || 'test');
  fs.appendFileSync(file, `${JSON.stringify({ at: new Date().toISOString(), file: name, ms: Math.round(performance.now() - began), ok })}\n`);
}

export async function startServer(env = {}, opts = {}) {
  const srv = await launchServer(env, opts);
  if (!srv.started) throw new Error(`server exited early (code ${srv.exitCode}):\n${srv.output()}`);
  return srv;
}

// Small fetch wrapper: returns { status, headers, body } with JSON parsed when possible.
export async function http(base, method, url, { token, body, headers = {}, redirect = 'manual' } = {}) {
  const res = await fetch(base + url, {
    method,
    redirect,
    headers: {
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let parsed = text;
  try { parsed = JSON.parse(text); } catch { /* not JSON */ }
  return { status: res.status, headers: res.headers, body: parsed, text };
}

export async function login(base, username, password) {
  const r = await http(base, 'POST', '/api/auth/login', { body: { username, password } });
  if (r.status !== 200) throw new Error(`login ${username} failed: ${r.status} ${r.text}`);
  return r.body;
}

// Admin session that keeps working once the default password must be changed
// (REVIEW SEC-4): sign in with admin/admin, set a real password, sign in again.
export const TEST_ADMIN_PASSWORD = 'Test-Admin-Pass-1';
const adminTokens = new Map();
export async function adminToken(base) {
  if (adminTokens.has(base)) return adminTokens.get(base);
  const first = await login(base, 'admin', 'admin');
  const ch = await http(base, 'POST', '/api/auth/password', {
    token: first.accessToken, body: { currentPassword: 'admin', newPassword: TEST_ADMIN_PASSWORD },
  });
  if (ch.status !== 200) throw new Error(`admin password change failed: ${ch.status} ${ch.text}`);
  const token = (await login(base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
  adminTokens.set(base, token);
  return token;
}

// An admin marks the routers Mayak may write to (queue 138): none is by default,
// so a test that writes to a device it added says so.
export async function allowWrites(base, token, ...deviceIds) {
  const r = await http(base, 'POST', '/api/devices/writes', { token, body: { deviceIds, allowed: true, confirm: true } });
  if (r.status !== 200) throw new Error(`routers not marked for writing: ${r.status} ${r.text}`);
}

// Reads a file the running server may hold a byte-range lock on (Windows
// reports EBUSY for a locked region): retry briefly instead of failing.
async function readWhileServing(file) {
  for (let attempt = 0; ; attempt++) {
    try { return fs.readFileSync(file); } catch (err) {
      if (err.code !== 'EBUSY' || attempt >= 40) throw err;
      await sleep(50);
    }
  }
}

// True if `needle` occurs in any file of the data dir (DB, WAL, secrets, ...):
// a storage-format-independent check that a secret is not kept in clear.
// SQLite's -shm file is skipped: it only holds the WAL index (page numbers,
// no row data) and stays locked by the server on Windows.
export async function storedInClear(dataDir, needle) {
  const bytes = Buffer.from(needle, 'utf8');
  const files = fs.readdirSync(dataDir)
    .map((f) => path.join(dataDir, f))
    .filter((p) => !p.endsWith('-shm') && fs.statSync(p).isFile());
  for (const file of files) {
    if ((await readWhileServing(file)).includes(bytes)) return true;
  }
  return false;
}

// Waits until fn() returns a truthy value (polling), or throws after timeoutMs.
export async function waitFor(fn, timeoutMs = 10000, stepMs = 200) {
  const deadline = performance.now() + timeoutMs; // monotonic, see launchOnce
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (performance.now() > deadline) throw new Error('waitFor: timed out');
    await sleep(stepMs);
  }
}
