// What to improve on the routers (queue 166, SPEC M7.16) on the simulator, by
// the last backup: the list, whose it is, what is acknowledged, the pages.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

let srv; let root; const dev = {};
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });
const list = async (token, q = '') => (await call('GET', `/api/hardening${q}`, token)).body;
const ids = (row) => row.items.filter((x) => !x.acked).map((x) => x.id);

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  const site = (await call('POST', '/api/sites', root, { name: 'HQ' })).body.id;
  await call('POST', '/api/sites', root, { name: 'North' });
  for (const name of ['hd-a', 'hd-new']) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.98.0.1', enabled: false, siteId: site, tags: [], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    dev[name] = made.body.id;
    const put = await call('PUT', `/api/devices/${made.body.id}`, root, { name, host: hostFor(made.body.id, 98, writable), enabled: true, tags: [], password: 'Stored-Pass-1' });
    assert.equal(put.status, 200, put.text);
  }
  await waitFor(async () => (await call('GET', '/api/devices')).body.every((d) => d.last_check) || null, 20000, 200);
  assert.ok((await call('POST', `/api/devices/${dev['hd-a']}/backup`)).body.complete);
});
after(() => srv?.stop());

test('queue 166: what to improve, with the command; nothing is said without a backup', { timeout: 60000 }, async () => {
  const rows = await list();
  const [a, none] = [rows.find((r) => r.deviceId === dev['hd-a']), rows.find((r) => r.deviceId === dev['hd-new'])];
  assert.deepEqual([none.checkedAt, none.items], [null, []]);
  assert.deepEqual([a.device, a.site], ['hd-a', 'HQ']);
  assert.deepEqual(ids(a), ['service-telnet', 'service-ftp', 'service-www', 'service-api', 'bandwidth-server', 'ssh-crypto']);
  assert.equal(a.items[0].command, '/ip service set telnet disabled=yes');
  assert.deepEqual((await list(root, `?device=${dev['hd-new']}`)).map((r) => r.deviceId), [dev['hd-new']]);
});

test('queue 166: admins of the site only; what is wanted so is acknowledged', { timeout: 30000 }, async () => {
  createUser(srv, { username: 'hd-oper', password: 'View-Pass-1234', role: 'operator', sites: ['HQ'] });
  createUser(srv, { username: 'hd-north', password: 'View-Pass-1234', role: 'admin', sites: ['North'] });
  const as = async (name) => (await login(srv.base, name, 'View-Pass-1234')).accessToken;
  const oper = await as('hd-oper');
  assert.equal((await call('GET', '/api/hardening', oper)).status, 403);
  assert.deepEqual(await list(await as('hd-north')), []);
  const body = { kind: 'hardening', deviceIds: [dev['hd-a']], ref: 'service-api', reason: 'the billing uses it', days: 30 };
  assert.equal((await call('POST', '/api/acks', oper, body)).status, 403);
  assert.ok((await call('POST', '/api/acks', root, body)).status < 300);
  const [a] = await list(root, `?device=${dev['hd-a']}`);
  assert.ok(!ids(a).includes('service-api') && a.items.some((x) => x.id === 'service-api' && x.acked));
});

test('queue 166: on the page of the router and over the fleet', { timeout: 60000, skip: browserPath() ? false : 'no browser' }, async () => {
  const browser = await openBrowser();
  try {
    const tab = await browser.tab();
    await tab.send('Emulation.setDeviceMetricsOverride', { width: 375, height: 812, deviceScaleFactor: 2, mobile: true });
    await tab.send('Page.navigate', { url: `${srv.base}/` });
    await waitFor(async () => (await tab.run('document.readyState === "complete"')) || null, 15000, 200);
    await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
    await tab.run(`location.hash = '#/reference'`);
    await tab.send('Page.reload');
    const text = await waitFor(async () => (await tab.run(`document.querySelector('#hardening')?.innerText`)) || null, 15000, 200);
    assert.match(text, /Включён Telnet · роутеров: 1/);
    await tab.run(`document.querySelector('[data-advice="service-telnet"] summary').click()`);
    assert.match(await tab.run(`document.querySelector('[data-advice="service-telnet"]').innerText`), /\/ip service set telnet disabled=yes[\s\S]*hd-a/);
    if (process.env.MAYAK_SHOTS) {
      await tab.run(`document.querySelector('#hardening').scrollIntoView()`);
      fs.writeFileSync(`${process.env.MAYAK_SHOTS}/hardening.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64'));
    }
    await tab.run(`location.hash = '#/devices/${dev['hd-a']}'`);
    const one = `document.querySelector('.hardening')`;
    await waitFor(async () => (await tab.run(`!!${one}`)) || null, 15000, 200);
    assert.match(await tab.run(`${one}.textContent`), /Что улучшить на этом роутере[\s\S]*Он передаёт пароль открытым текстом[\s\S]*принято к сведению: 1/);
    assert.ok(await tab.run(`document.scrollingElement.scrollWidth <= innerWidth + 1`), 'wider than the phone');
  } finally { await browser.close(); }
});
