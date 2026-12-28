// Rollout step 2 (docs/ROADMAP.md): the server in live mode against ONE real
// router with a READ-ONLY account, for a few minutes, from this machine.
// The router comes from test/lab/.env (git-ignored): MAYAK_LAB_ADDR (host:port
// of SSH), MAYAK_LAB_USER, MAYAK_LAB_PASSWORD, optional MAYAK_LAB_HOSTKEY. The
// password is passed to the server's API and never printed. Every command the
// live provider sends is a read.
//
//   node scripts/lab-live.mjs [--minutes 10]
//
// Prints the status of every poll, the last error, the metric history and
// whether the pinned host key matches MAYAK_LAB_HOSTKEY.
import fs from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { launchServer, http, adminToken, ROOT } from '../test/helpers/server.js';

const i = process.argv.indexOf('--minutes');
const MINUTES = i > 0 ? Number(process.argv[i + 1]) : 10;

const env = {};
for (const line of fs.readFileSync(path.join(ROOT, 'test', 'lab', '.env'), 'utf8').split(/\r?\n/)) {
  const m = /^\s*([A-Z_]+)\s*=\s*(.*?)\s*$/.exec(line);
  if (m) env[m[1]] = m[2];
}
for (const k of ['MAYAK_LAB_ADDR', 'MAYAK_LAB_USER', 'MAYAK_LAB_PASSWORD']) {
  if (!env[k]) throw new Error(`${k} missing in test/lab/.env`);
}
const addr = env.MAYAK_LAB_ADDR;
const sep = addr.lastIndexOf(':');
const host = sep > 0 && !addr.endsWith(']') ? addr.slice(0, sep) : addr;
const sshPort = sep > 0 && !addr.endsWith(']') ? Number(addr.slice(sep + 1)) : 22;

const srv = await launchServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '60000', LOG_LEVEL: 'info' });
if (!srv.started) throw new Error(`server did not start:\n${srv.output()}`);
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
try {
  const token = await adminToken(srv.base);
  const created = await http(srv.base, 'POST', '/api/devices', {
    token, body: { name: 'lab-router', host, sshPort, method: 'ssh', username: env.MAYAK_LAB_USER, password: env.MAYAK_LAB_PASSWORD },
  });
  if (created.status !== 201) throw new Error(`adding the router failed: ${created.status} ${created.text}`);
  const id = created.body.id;
  log(`router ${host}:${sshPort} as ${env.MAYAK_LAB_USER}, polled every 60 s for ${MINUTES} min`);

  let lastCheck = null;
  const statuses = {};
  const end = Date.now() + MINUTES * 60000;
  while (Date.now() < end) {
    const d = (await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body;
    if (d.last_check && d.last_check !== lastCheck) {
      lastCheck = d.last_check;
      statuses[d.status] = (statuses[d.status] || 0) + 1;
      log(`${d.status.padEnd(14)} cpu ${d.cpu ?? '-'}%  ram ${d.memory ?? '-'}%  temp ${d.temperature ?? '-'}  volt ${d.voltage ?? '-'}  uptime ${d.uptime ?? '-'}${d.last_error ? `  error: ${d.last_error}` : ''}`);
    }
    await sleep(5000);
  }

  const d = (await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body;
  const cpu = (await http(srv.base, 'GET', `/api/metrics/${id}?metric=cpu&range=1h`, { token })).body;
  const available = (await http(srv.base, 'GET', `/api/metrics/${id}/available`, { token })).body;
  console.log(JSON.stringify({
    polls: statuses,
    routeros: d.routeros, channel: d.channel, board: d.board, readOnlyAccount: d.read_only,
    interfaces: d.interfaces.length,
    interfacesWithTraffic: d.interfaces.filter((x) => x.rx_bps != null).length,
    vlanRoles: d.interfaces.filter((x) => x.vlan_role).length,
    services: d.services.map((x) => `${x.name}:${x.port}${x.disabled ? ' off' : ''}${x.allowed ? ' (limited)' : ''}`),
    neighbors: d.neighbors.length,
    hostKey: d.ssh_host_key,
    hostKeyMatches: env.MAYAK_LAB_HOSTKEY ? d.ssh_host_key === env.MAYAK_LAB_HOSTKEY : 'MAYAK_LAB_HOSTKEY not set',
    history: { metrics: available, cpuPoints1h: cpu.points.length, stepMs: cpu.stepMs },
    serverWarnings: srv.output().split('\n').filter((l) => /\b(WARN|ERROR)\b/.test(l)),
  }, null, 2));
} finally {
  await srv.stop();
}
