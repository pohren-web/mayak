// Queue 81: the Security page says of each router what it lacks for automatic
// blocking (internal/ids/ready.go). Queue 82: audit mode counts as confirmed
// only what the routers' own logs bear out, and writes nothing.
import fs from 'node:fs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { syslogPort, udpSend, tcpSend, cef, cefFailure, cefLogin } from '../helpers/syslog.js';
import { createUser } from '../helpers/users.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

let srv;
let root;
let port;
let id;
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const overview = async (token) => (await call('GET', '/api/ids', undefined, token)).body;
const mine = async () => (await overview()).ready.find((d) => d.id === id);
const lacks = (want) => waitFor(async () => { const d = await mine(); return JSON.stringify(d.lacks) === JSON.stringify(want) ? d : null; }, 15000, 200);
const retag = async (...tags) => assert.equal((await call('PUT', `/api/devices/${id}`, { name: 'ready-src', host: '127.0.0.1', tags })).status, 200);

before(async () => {
  for (let attempt = 1; ; attempt++) {
    port = await syslogPort();
    srv = await startServer({ SYSLOG_PORT: String(port), MONITOR_INTERVAL_MS: '1000' });
    root = await adminToken(srv.base);
    const st = (await call('GET', '/api/logs/receiver')).body.status;
    if ((st.udp === 'listening' && st.tcp === 'listening') || attempt === 3) break;
    await srv.stop();
  }
  const hq = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  const made = await call('POST', '/api/devices', { name: 'ready-src', host: '127.0.0.1', siteId: hq, username: 'mayak-watch', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  await waitFor(async () => ((await call('GET', `/api/devices/${id}`)).body.status === 'online') || null, 20000, 300);
});
after(() => srv?.stop());

test('queue 87: the measurement before auto mode has begun, and is not called enough', { timeout: 30000 }, async () => {
  const m = (await waitFor(async () => { const a = await overview(); return a.measure ? a : null; }, 15000, 200)).measure;
  assert.deepEqual([m.hours, m.need, m.done, m.holes, m.peak, m.peakAt, m.total], [0, 168, false, [], 0, null, 0]);
  assert.ok(Math.abs(m.since - Date.now()) < 120000 && m.readyAt - Date.now() > 167 * 3600000, JSON.stringify(m));
  assert.equal(m.limit, (await overview()).maxPerHour);
});

test('queue 160: the measurement names the routers it says nothing of', { timeout: 60000, skip: browserPath() ? false : 'no browser' }, async () => {
  const a = await overview();
  assert.ok(a.ready.length > 1 && a.ready.every((d) => d.measured === 0 && d.lacks.includes('no-syslog')), JSON.stringify(a.ready));
  const browser = await openBrowser();
  try {
    const tab = await browser.tab();
    await tab.send('Page.navigate', { url: `${srv.base}/` });
    await waitFor(async () => (await tab.run('document.readyState === "complete"')) || null, 15000, 200);
    await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
    await tab.run(`location.hash = '#/security'`);
    await tab.send('Page.reload');
    const text = await waitFor(async () => (await tab.run(`document.querySelector('#ids-measure .ids-blind')?.innerText`)) || null, 15000, 200);
    assert.ok(text.startsWith(`Замер охватывает 0 из ${a.ready.length} роутеров.`), text);
    assert.match(text, /ready-src/);
    // seven days are over, and one router was watched: that is not "enough"
    await tab.run(`(() => {
      const real = window.fetch;
      window.fetch = async (url, o) => {
        const r = await real(url, o);
        if (!String(url).endsWith('/api/ids')) return r;
        const a = await r.json();
        Object.assign(a.measure, { hours: 200, done: true, readyAt: null });
        Object.assign(a.ready[0], { lacks: [], measured: 200 });
        Object.assign(a.ready[1], { lacks: [], measured: 24 });
        return new Response(JSON.stringify(a), { status: 200, headers: { 'Content-Type': 'application/json' } });
      };
      location.hash = '#/'; setTimeout(() => { location.hash = '#/security'; }, 300);
    })()`);
    const said = await waitFor(async () => { const t = await tab.run(`document.querySelector('#ids-measure')?.innerText`); return /достаточно для/.test(t) ? t : null; }, 15000, 200);
    assert.match(said, new RegExp(`достаточно для 1 из ${a.ready.length} роутеров`));
    assert.match(said, new RegExp(`Замер охватывает 2 из ${a.ready.length} роутеров`));
    assert.match(said, /Под наблюдением меньше 7 суток: \S+ \(1 из 7 суток\)/);
    assert.doesNotMatch(said, /измерено достаточно/);
    if (process.env.MAYAK_SHOTS) {
      await tab.run(`document.querySelector('#ids-measure').scrollIntoView({ block: 'center' })`);
      fs.writeFileSync(`${process.env.MAYAK_SHOTS}/measure.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64'));
    }
  } finally { await browser.close(); }
});

test('queue 81: a router gets ready step by step, and the page names what is left', { timeout: 60000 }, async () => {
  let d = await lacks(['no-syslog', 'log-not-asked']);
  assert.deepEqual([d.heardAt, d.trustedAt, d.loginAt, d.logAt], [null, null, null, null]);
  await udpSend(port, '<30>system,info over udp');
  await lacks(['not-trusted', 'log-not-asked']);
  await tcpSend(port, cef('script,info', 'over tcp in cef'));
  await lacks(['no-login', 'log-not-asked']);
  await tcpSend(port, cefFailure('203.0.113.80'));
  await lacks(['log-not-asked']);

  await retag('sim-no-log');
  const refused = await call('GET', `/api/devices/${id}/login-log`);
  assert.equal(refused.status, 502, refused.text);
  d = await lacks(['log-unread']);
  assert.match(d.logError, /not enough permissions/);
  await retag();
  const read = await call('GET', `/api/devices/${id}/login-log`);
  assert.deepEqual([read.status, read.body], [200, { logins: 0, failures: 1 }]);
  // queue 85: its log shows no login of Mayak itself, so nobody knows under
  // which address it sees Mayak
  await lacks(['own-unknown']);
  await waitFor(async () => { await tcpSend(port, cefLogin('mayak-watch', '192.0.2.200')); return (await mine()).ownIp || null; }, 20000, 500);
  d = await lacks([]);
  assert.equal(d.ownIp, '192.0.2.200');
  assert.ok(d.logAt && d.trustedAt && d.loginAt && !d.logError);
});

test('queue 81: only operators have a router asked, everybody sees their own sites', { timeout: 30000 }, async () => {
  const user = async (username, role, sites) => {
    createUser(srv, { username, password: 'Ready-Test-Pass-1', role, ...(sites ? { sites } : {}) });
    return (await login(srv.base, username, 'Ready-Test-Pass-1')).accessToken;
  };
  const viewer = await user('ready-viewer', 'viewer');
  assert.equal((await call('GET', `/api/devices/${id}/login-log`, undefined, viewer)).status, 403);
  assert.equal((await overview(viewer)).canAskLogs, false);
  const scoped = await user('ready-north', 'operator', ['BRANCH-NORTH']);
  assert.equal((await call('GET', `/api/devices/${id}/login-log`, undefined, scoped)).status, 403);
  const seen = await overview(scoped);
  assert.ok(seen.ready.length > 0 && seen.ready.every((d) => d.site === 'BRANCH-NORTH'), JSON.stringify(seen.ready.map((d) => d.site)));
  const snmp = (await overview()).ready.filter((d) => d.lacks.includes('snmp'));
  for (const d of snmp) assert.equal((await call('GET', `/api/devices/${d.id}/login-log`)).status, 409);
});

test('queue 82: audit counts what the router has in its own log, once an address', { timeout: 60000 }, async () => {
  assert.equal((await overview()).mode, 'audit');
  const attack = (ip) => tcpSend(port, ...Array.from({ length: 5 }, () => cefFailure(ip)));
  await attack('203.0.113.81');
  const o = await waitFor(async () => (await overview()).offenders.find((x) => x.ip === '203.0.113.81' && x.inLogs) || null, 15000, 200);
  assert.deepEqual([o.confirmed, o.state, o.blocks], [true, 'detected', []]);

  await retag('sim-empty-log'); // somebody behind the router sends in its name
  await attack('203.0.113.82');
  await waitFor(async () => (await call('GET', '/api/activity')).body.find((x) => x.action === 'ids-unconfirmed' && x.target === '203.0.113.82' && /^not counted as confirmed: /.test(x.detail)) || null, 15000, 200);
  const v = await overview();
  const forged = v.offenders.find((x) => x.ip === '203.0.113.82');
  assert.deepEqual([forged.confirmed, forged.inLogs, forged.state], [false, false, 'detected']);
  assert.deepEqual([v.rate.confirmed24h, v.rate.reported24h, v.rate.confirmedPeakHour, v.rate.unchecked7d], [1, 2, 1, 0]);
  await retag();
});
