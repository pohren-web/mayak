// Load test (REVIEW PERF-5, ADR-0003 budget): the server with the built-in
// simulator and N devices, measured from outside — HTTP only, like the
// black-box suite. It checks that every device keeps being polled on time
// and measures CPU, memory, API latency and database growth.
//
//   node scripts/load-test.mjs [--devices 1000] [--minutes 10] [--interval 60000] [--check]
//                              [--logs 20] [--probes] [--days 90] [--history 5000] [--cores 2]
//
// --logs: so many syslog messages a second, from all devices in turn.
// --probes: every uplink is probed every 5 minutes (quality of the links).
// --days: the database is first filled with that many days of history (the
// metrics, the uplinks' quality, availability; --history messages a device in
// the log): the pages are then measured on a database that is no longer empty.
// --cores: the server may use so many cores only, the last ones of this
// computer: what a small server would do (Windows, and Linux with taskset).
// The binary is dist-go/mayak (npm run build:dev) or MAYAK_TEST_CMD. --check
// exits non-zero when a budget from ADR-0003 is exceeded (2 vCPU / 1 GB box):
// CPU < 15 % of two cores, RSS < 300 MB, dashboard p95 < 200 ms, the whole
// fleet polled within 1.5 intervals, metric history < 2.5 GB per 90 days.
// Besides: what the heavier pages ask for, one page kept open with live
// updates (PERF-3), and none of them slower than a second (--check).
import { execFileSync } from 'node:child_process';
import dgram from 'node:dgram';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { launchServer, http, adminToken, login, TEST_ADMIN_PASSWORD } from '../test/helpers/server.js';
import { syslogPort } from '../test/helpers/syslog.js';

const arg = (name, def) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? Number(process.argv[i + 1]) : def;
};
const N = arg('devices', 1000);
const MINUTES = arg('minutes', 10);
const INTERVAL = arg('interval', 60000);
const CHECK = process.argv.includes('--check');
const LOGS = arg('logs', 0);
const PROBES = process.argv.includes('--probes');
const DAYS = arg('days', 0);
const HISTORY = arg('history', 5000);
const CORES = arg('cores', 0);

// hold the server to the last CORES cores; the test itself keeps the others
function pin(pid) {
  if (!CORES) return;
  const all = os.cpus().length;
  if (process.platform === 'win32') {
    const mask = ((1n << BigInt(CORES)) - 1n) << BigInt(all - CORES);
    execFileSync('powershell', ['-NoProfile', '-Command', `(Get-Process -Id ${pid}).ProcessorAffinity = [IntPtr]${mask}`]);
  } else if (process.platform === 'linux') execFileSync('taskset', ['-acp', `${all - CORES}-${all - 1}`, String(pid)]);
  else throw new Error('--cores: Windows and Linux only');
}

// ---- process CPU time (s) and RSS (bytes), per OS ------------------------------
function usage(pid) {
  if (process.platform === 'linux') {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1].split(' ');
    const ticks = Number(stat[11]) + Number(stat[12]); // utime + stime
    const rss = Number(/VmRSS:\s+(\d+)/.exec(fs.readFileSync(`/proc/${pid}/status`, 'utf8'))[1]) * 1024;
    return { cpu: ticks / 100, rss }; // USER_HZ is 100 on Linux
  }
  if (process.platform === 'win32') {
    const out = execFileSync('powershell', ['-NoProfile', '-Command',
      `$p = Get-Process -Id ${pid}; "$($p.TotalProcessorTime.TotalSeconds) $($p.WorkingSet64)"`], { encoding: 'utf8' });
    const [cpu, rss] = out.trim().split(/\s+/).map(Number);
    return { cpu, rss };
  }
  const [rssKb, time] = execFileSync('ps', ['-o', 'rss=,time=', '-p', String(pid)], { encoding: 'utf8' }).trim().split(/\s+/);
  const secs = time.split(':').reverse().reduce((acc, v, i) => acc + Number(v) * 60 ** i, 0);
  return { cpu: secs, rss: Number(rssKb) * 1024 };
}

const dbBytes = (dir) => ['mayak.db', 'mayak.db-wal'].reduce((a, f) => {
  try { return a + fs.statSync(path.join(dir, f)).size; } catch { return a; }
}, 0);

function pct(list, p) {
  const s = [...list].sort((a, b) => a - b);
  return s.length ? s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))] : NaN;
}

async function timed(fn) {
  const t = performance.now();
  await fn();
  return performance.now() - t;
}

// ---- history: what so many days of work leave in the database -------------------
async function fill(file) {
  const { DatabaseSync } = await import('node:sqlite');
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = OFF; PRAGMA foreign_keys = OFF; PRAGMA cache_size = -200000');
  const cols = ['cpu', 'memory', 'temperature', 'voltage'].flatMap((m) => ['sum', 'n', 'min', 'max'].map((x) => `${m}_${x}`));
  const until = Date.now() - 3600e3;
  const metrics = (tier, step, days, n) => db.exec(`WITH RECURSIVE t(k) AS (SELECT 0 UNION ALL SELECT k + 1 FROM t WHERE k + 1 < ${Math.floor(days * 86400e3 / step)})
    INSERT OR IGNORE INTO metrics_${tier} (device_id, ts, ${cols}) SELECT d.id, (${Math.floor((until - days * 86400e3) / step)} + k) * ${step},
      ${[12, 40, 51, 24].map((v) => `${v}.5 * ${n}, ${n}, ${v - 3}.0, ${v + 9}.0`)} FROM devices d CROSS JOIN t ORDER BY d.id, k`);
  metrics('5m', 300e3, Math.min(DAYS, 90), 5);
  metrics('1h', 3600e3, DAYS, 60);
  metrics('1d', 86400e3, DAYS, 1440);
  // a server that has worked all these days has summed them up: without the
  // position it would do all 90 days again, minutes of work after the start
  for (const [tier, step] of [['1h', 3600e3], ['1d', 86400e3]]) {
    db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value').run(`metrics.rollup.metrics_${tier}`, String(Math.floor(until / step) * step));
  }
  const quality = (hourly, step, days) => db.exec(`WITH RECURSIVE t(k) AS (SELECT 0 UNION ALL SELECT k + 1 FROM t WHERE k + 1 < ${Math.floor(days * 86400e3 / step)})
    INSERT OR IGNORE INTO uplink_quality (device_id, iface, hourly, ts, probes, silent, sent, received, rtt_sum, rtt_n, rtt_min, rtt_max, jitter_sum, jitter_n)
    SELECT d.id, 'ether1', ${hourly}, (${Math.floor((until - days * 86400e3) / step)} + k) * ${step}, 1, 0, 10, 10, 123.5, 10, 8.1, 19.4, 21.5, 9 FROM devices d CROSS JOIN t ORDER BY d.id, k`);
  quality(0, 300e3, Math.min(DAYS, 7));
  quality(1, 3600e3, Math.min(DAYS, 90));
  db.exec(`WITH RECURSIVE t(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM t WHERE k < ${DAYS})
    INSERT OR IGNORE INTO availability (device_id, iface, day, up_ms, down_ms) SELECT d.id, i.x, date('now', '-' || k || ' days'), 86000000, 400000
    FROM devices d CROSS JOIN (SELECT '' AS x UNION SELECT 'ether1') i CROSS JOIN t`);
  // the log: in the order of time, the devices in turn (30 days: it is kept no longer)
  db.exec(`WITH RECURSIVE t(k) AS (SELECT 0 UNION ALL SELECT k + 1 FROM t WHERE k + 1 < ${N * HISTORY})
    INSERT INTO logs (ts, device_id, src, severity, facility, host, topics, message)
    SELECT CAST(${until - Math.min(DAYS, 29) * 86400e3} + k * ${Math.min(DAYS, 29) * 86400e3 / (N * HISTORY || 1)} AS INTEGER), (SELECT min(id) FROM devices) + k % ${N}, '10.0.0.1', 4 + k % 3, 3, 'load-' || (k % ${N} + 1),
      CASE k % 3 WHEN 0 THEN 'interface,info' WHEN 1 THEN 'dhcp,info' ELSE 'system,info,account' END,
      CASE k % 3 WHEN 0 THEN 'ether' || (k % 24 + 1) || ' link ' || CASE k % 2 WHEN 0 THEN 'up (speed 1G, full duplex)' ELSE 'down' END
        WHEN 1 THEN 'defconf assigned 192.168.88.' || (k % 250 + 2) || ' for 02:00:00:00:00:' || printf('%02X', k % 256) || ' pc-' || (k % 999)
        ELSE 'user admin logged in from 10.0.0.' || (k % 250) || ' via winbox' END FROM t`);
  const tables = db.prepare('SELECT name, SUM(pgsize) AS b FROM dbstat GROUP BY name ORDER BY b DESC LIMIT 8').all();
  db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  db.close();
  return Object.fromEntries(tables.map((t) => [t.name, +(t.b / 2 ** 20).toFixed(1)]));
}

// ---- run ------------------------------------------------------------------------
const logPort = LOGS ? await syslogPort() : 0;
const env = { MAYAK_PROVIDER: 'mock', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: String(INTERVAL), LOG_LEVEL: 'warn', SYSLOG_PORT: String(logPort), SYSLOG_SENDERS: 'any', ...(CORES ? { GOMAXPROCS: String(CORES) } : {}) };
let srv = await launchServer(env);
if (!srv.started) throw new Error(`server did not start:\n${srv.output()}`);
pin(srv.pid);
const result = { devices: N, minutes: MINUTES, intervalMs: INTERVAL, host: `${os.cpus().length} CPU, ${Math.round(os.totalmem() / 2 ** 30)} GB, ${process.platform}`, cores: CORES || 'all' };
try {
  let token = await adminToken(srv.base);
  if (PROBES) {
    const r = await http(srv.base, 'PUT', '/api/settings', { token, body: { values: { 'uplinks.probe_targets': '192.0.2.1' } } });
    if (r.status !== 200) throw new Error(`probe targets: ${r.status} ${r.text}`);
  }

  // 10 sites, N devices (addresses in 10.0.0.0/8: the simulator never contacts anything)
  const sites = [];
  for (let i = 1; i <= 10; i++) sites.push((await http(srv.base, 'POST', '/api/sites', { token, body: { name: `site-${i}` } })).body.id);
  const t0 = performance.now();
  for (let i = 0; i < N; i += 25) {
    await Promise.all(Array.from({ length: Math.min(25, N - i) }, (_, k) => {
      const n = i + k + 1;
      return http(srv.base, 'POST', '/api/devices', {
        token, body: { name: `load-${n}`, host: `10.${(n >> 16) & 255}.${(n >> 8) & 255}.${n & 255}`, siteId: sites[n % sites.length] },
      }).then((r) => { if (r.status !== 201) throw new Error(`device ${n}: ${r.status} ${r.text}`); });
    }));
  }
  result.createSeconds = +((performance.now() - t0) / 1000).toFixed(1);

  // every device polled once (added while running = polled at once)
  const t1 = performance.now();
  for (;;) {
    const s = (await http(srv.base, 'GET', '/api/dashboard', { token })).body.summary;
    if (s.unknown === 0) break;
    if (performance.now() - t1 > INTERVAL * 2) throw new Error(`still ${s.unknown} devices never polled after two intervals`);
    await sleep(500);
  }
  result.firstPollSeconds = +((performance.now() - t1) / 1000).toFixed(1);

  if (DAYS) {
    const at = performance.now();
    await srv.stop({ keepData: true });
    result.filledMB = await fill(path.join(srv.dataDir, 'mayak.db'));
    result.databaseMB = Math.round(dbBytes(srv.dataDir) / 2 ** 20);
    result.fillSeconds = Math.round((performance.now() - at) / 1000);
    const again = performance.now();
    srv = await launchServer(env, { dataDir: srv.dataDir });
    if (!srv.started) throw new Error(`the server did not start again:\n${srv.output()}`);
    pin(srv.pid);
    result.startSeconds = +((performance.now() - again) / 1000).toFixed(1);
    token = (await login(srv.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
    await sleep(INTERVAL); // the first round of polls and rollups is no steady state
  }

  // syslog: RouterOS's own form over UDP, known by the name of the router
  const log = { sent: 0 };
  const udp = dgram.createSocket('udp4');
  const since = performance.now();
  const sender = LOGS ? setInterval(() => {
    for (const due = LOGS * (performance.now() - since) / 1000; log.sent < due;) { // by the clock: a timer comes late on a busy computer
      const n = (log.sent++ % N) + 1;
      const text = ['interface,info ether3 link down', 'dhcp,info defconf assigned 192.168.88.77 for 02:00:00:00:00:4D pc-77', 'system,info,account user admin logged in from 10.0.0.9 via winbox'][log.sent % 3];
      udp.send(`<30>${new Date().toString().slice(4, 10)} ${new Date().toTimeString().slice(0, 8)} load-${n} ${text}`, logPort, '127.0.0.1');
    }
  }, 100) : null;

  // steady state
  const host = () => os.cpus().reduce((a, c) => { const x = Object.values(c.times).reduce((p, q) => p + q); return [a[0] + x - c.times.idle, a[1] + x]; }, [0, 0]);
  const busy = host();
  const start = { at: performance.now(), use: usage(srv.pid), db: dbBytes(srv.dataDir) };
  const rss = [];
  const lat = { dashboard: [], devices: [] };
  const PAGES = ['/api/topology', '/api/topology/sites', '/api/topology/things', '/api/topology/groups', '/api/topology/lost', '/api/security', '/api/ids', '/api/upgrades', '/api/upgrades/by-hand', '/api/hardening', '/api/backups/restore-ready',
    '/api/tunnels', '/api/availability', '/api/history/gaps', '/api/backups', '/api/config-areas', '/api/devices/port-speeds', '/api/devices/port-labels',
    '/api/activity', '/api/logs/digest', '/api/find?q=10.0.0.7', '/api/discovery/neighbours', '/api/logs?limit=200', '/api/logs?limit=200&q=pc-998', '/api/logs/sources', '/api/report'];
  const pages = Object.fromEntries(PAGES.map((p) => [p, []]));
  const first = (await http(srv.base, 'GET', '/api/devices', { token })).body[0].id;
  const live = { messages: 0, bytes: 0, states: 0 };
  const { ticket } = (await http(srv.base, 'POST', '/api/auth/ws-ticket', { token })).body;
  const socket = new WebSocket(`${srv.base.replace('http', 'ws')}/ws?ticket=${ticket}`);
  socket.onmessage = (m) => {
    const ev = JSON.parse(m.data);
    live.messages++; live.bytes += m.data.length;
    if (ev.type === 'device-statuses') live.states += ev.devices.length;
  };
  for (const p of ['', '/uplinks', '/uplinks/quality?iface=ether1&range=30d', '/state']) pages[`/api/devices/${first}${p}`] = [];
  for (const p of ['?metric=cpu&range=24h', '?metric=cpu&range=30d']) pages[`/api/metrics/${first}${p}`] = [];
  pages[`/api/logs?limit=200&device=${first}`] = [];
  const end = start.at + MINUTES * 60000;
  let turn = 0;
  while (performance.now() < end) {
    rss.push(usage(srv.pid).rss);
    for (let k = 0; k < 5; k++) {
      lat.dashboard.push(await timed(() => http(srv.base, 'GET', '/api/dashboard', { token })));
      lat.devices.push(await timed(() => http(srv.base, 'GET', '/api/devices', { token })));
    }
    // one page a turn: a person looks at one at a time
    const page = Object.keys(pages)[turn++ % Object.keys(pages).length];
    pages[page].push(await timed(async () => {
      const r = await http(srv.base, 'GET', page, { token });
      if (r.status !== 200) throw new Error(`${page}: ${r.status} ${r.text.slice(0, 200)}\n${srv.output().slice(-1000)}`);
    }));
    await sleep(5000);
  }
  const stop = { at: performance.now(), use: usage(srv.pid), db: dbBytes(srv.dataDir) };
  const wall = (stop.at - start.at) / 1000;
  const now = host();
  result.hostCpuPercent = +((now[0] - busy[0]) / (now[1] - busy[1]) * 100).toFixed(1); // of all cores: how much else the computer did
  socket.close();
  clearInterval(sender);
  udp.close();
  if (LOGS) {
    const r = (await http(srv.base, 'GET', '/api/logs/receiver', { token })).body;
    result.logs = { sent: log.sent, perSecond: +(log.sent / wall).toFixed(1), receiver: r };
  }
  result.live = { messagesPerMinute: +(live.messages / wall * 60).toFixed(1), kBPerMinute: +(live.bytes / 1024 / wall * 60).toFixed(1), statesPerDevicePerInterval: +(live.states / N / (wall * 1000 / INTERVAL)).toFixed(2) };
  result.pagesMaxMs = Object.fromEntries(Object.entries(pages).filter(([, l]) => l.length).map(([p, l]) => [p, Math.round(Math.max(...l))]).sort((a, b) => b[1] - a[1]));
  result.cpuPercentOfOneCore = +((100 * (stop.use.cpu - start.use.cpu)) / wall).toFixed(1);
  result.rssMaxMB = +(Math.max(...rss) / 2 ** 20).toFixed(1);
  result.dashboardMs = { p50: +pct(lat.dashboard, 50).toFixed(1), p95: +pct(lat.dashboard, 95).toFixed(1) };
  result.devicesListMs = { p50: +pct(lat.devices, 50).toFixed(1), p95: +pct(lat.devices, 95).toFixed(1) };
  result.dbGrowthMBPerHour = +(((stop.db - start.db) / 2 ** 20) * (3600 / wall)).toFixed(2);

  // is every device still polled on time?
  const list = (await http(srv.base, 'GET', '/api/devices', { token })).body;
  const nowMs = Date.now();
  const ages = list.map((d) => (nowMs - Date.parse(`${d.last_check.replace(' ', 'T')}Z`)) / 1000);
  result.lastCheckAgeMaxSeconds = +Math.max(...ages).toFixed(1);
  result.stale = list.filter((d) => d.status === 'stale').length;
} finally {
  await srv.stop();
}

// (the size of 90 days of metric history: go test -tags load -run StorageBudget -v ./internal/fleet)
console.log(JSON.stringify(result, null, 2));
if (CHECK) {
  const fails = [];
  if (result.cpuPercentOfOneCore > 30) fails.push(`CPU ${result.cpuPercentOfOneCore}% of one core > 30% (15% of two)`);
  if (result.rssMaxMB > 300) fails.push(`RSS ${result.rssMaxMB} MB > 300 MB`);
  if (result.dashboardMs.p95 > 200) fails.push(`dashboard p95 ${result.dashboardMs.p95} ms > 200 ms`);
  if (result.lastCheckAgeMaxSeconds > (1.5 * INTERVAL) / 1000) fails.push(`a device waited ${result.lastCheckAgeMaxSeconds} s for a poll`);
  for (const [page, ms] of Object.entries(result.pagesMaxMs)) if (ms > 1000) fails.push(`${page} took ${ms} ms > 1000 ms`);
  if (result.live.statesPerDevicePerInterval < 0.8) fails.push(`a page got ${result.live.statesPerDevicePerInterval} states a device and interval`);
  if (result.stale > 0) fails.push(`${result.stale} stale devices`);
  if (fails.length) {
    console.error(`budget exceeded:\n- ${fails.join('\n- ')}`);
    process.exit(1);
  }
  console.log('within budget');
}
