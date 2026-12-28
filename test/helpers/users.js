// Accounts for tests, created through the application's own CLI
// (`mayak user add`) against the running server's data dir — the same binary
// that is under test (MAYAK_TEST_CMD), so the suite never touches the database
// schema directly (REVIEW MNT-7).
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { appCommand, ROOT } from './server.js';

// Runs `mayak <args...>` on a server's data dir. Returns { status, stdout, stderr }.
export function cli(srv, args, { input = '' } = {}) {
  // without a data dir the CLI would open the default one: the real install's
  if (!srv || typeof srv.dataDir !== 'string' || !srv.dataDir) throw new Error('cli: pass the server object (with its dataDir), not its address');
  const [cmd, base] = appCommand();
  const r = spawnSync(cmd, [...base, ...args], {
    cwd: ROOT,
    input,
    encoding: 'utf8',
    env: { ...process.env, DATA_DIR: srv.dataDir, LOG_LEVEL: 'warn' },
    timeout: 30000,
  });
  if (r.error) throw r.error;
  // CI keeps the CLI's own log next to the servers' (TEST_SERVER_LOG_DIR): a
  // `mayak user add` that holds the database shows it only there
  const dir = process.env.TEST_SERVER_LOG_DIR;
  if (dir && r.stderr) {
    fs.mkdirSync(dir, { recursive: true });
    fs.appendFileSync(path.join(dir, `cli-${srv.port}.log`), `--- ${new Date().toISOString()} ${args.slice(0, 3).join(' ')} -> ${r.status}\n${r.stderr}`);
  }
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

export function createUser(srv, { username, password, role, sites = [] }) {
  const args = ['user', 'add', username, '--role', role, ...sites.flatMap((s) => ['--site', s]), '--password-stdin'];
  const r = cli(srv, args, { input: `${password}\n` });
  if (r.status !== 0) throw new Error(`mayak user add ${username} failed (${r.status}): ${r.stderr}`);
  return JSON.parse(r.stdout.trim().split('\n').pop()).id;
}
