// Queue 127 in a real browser: on the DHCP tab of a device a lease is made
// static and another added. Skipped where there is no Edge or Chrome.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD, allowWrites } from '../helpers/server.js';
import { browserPath, openBrowser } from '../helpers/browser.js';
import { hostFor, writable } from '../helpers/mock.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
let srv;
let browser;
let root;
let id;
const call = (method, url, body) => http(srv.base, method, url, { token: root, body });
before(async () => {
  if (skip) return;
  [srv, browser] = await Promise.all([startServer({ MONITOR_INTERVAL_MS: '1000' }), openBrowser()]);
  root = await adminToken(srv.base);
  id = (await call('POST', '/api/devices', { name: 'page-gw', host: '10.96.0.1', enabled: false, username: 'admin', password: 'Stored-Pass-1' })).body.id;
  await allowWrites(srv.base, root, id);
  await call('PUT', `/api/devices/${id}`, { name: 'page-gw', host: hostFor(id, 96, writable), enabled: true, password: 'Stored-Pass-1' });
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online' || null, 20000, 300);
});
after(async () => { await browser?.close(); await srv?.stop(); });

test('queue 127: a lease is made static and one is added from the page', { skip, timeout: 90000 }, async () => {
  const leases = async () => (await call('GET', `/api/devices/${id}/config/dhcp?fresh=1`)).body.tables.find((x) => x.name === 'Leases').rows;
  const tab = await browser.tab();
  const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000);
  const press = (text, where = '') => tab.run(`[...document.querySelectorAll('${where} button')].find((b) => b.textContent === ${JSON.stringify(text)}).click()`);
  const has = (text, where = '') => shows(`[...document.querySelectorAll('${where} button')].some((b) => b.textContent === ${JSON.stringify(text)})`);
  const shot = async (name) => { if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/${name}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); };
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await shows('document.readyState === "complete"');
  await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
  await tab.run(`location.hash = '#/devices/${id}?s=config'`); // a tab of its own in a narrow window (queue 148)
  await tab.send('Page.reload');
  await shows(`!!document.querySelector('[data-area=dhcp]')`);
  await tab.run(`document.querySelector('[data-area=dhcp]').click()`);
  await has('Закрепить…');
  await tab.run(`document.querySelector('[data-area=dhcp]').scrollIntoView()`);
  await shot('lease-table');
  const before = (await leases()).filter((x) => x.dynamic === 'false').length;
  await press('Закрепить…');
  await shows(`!!document.querySelector('.modal.dialog input')`);
  await tab.run(`document.querySelector('.modal.dialog input').value = 'касса'`);
  await press('Продолжить', '.modal');
  await shows(`(document.querySelector('.modal .cmd-preview')?.textContent || '').includes('make-static')`);
  await shot('lease-confirm');
  await press('Закрепить', '.modal');
  await shows(`!document.querySelector('.modal')`);
  await waitFor(async () => (await leases()).filter((x) => x.dynamic === 'false').length === before + 1 || null, 10000, 200);
  assert.ok((await leases()).some((x) => x.dynamic === 'false' && x.comment === 'касса'));

  // a taken address: the page says whose it is, in its language
  await has('Добавить постоянную аренду…');
  await press('Добавить постоянную аренду…');
  await shows(`document.querySelectorAll('.modal.dialog input').length === 4`);
  const taken = (await leases())[0];
  await tab.run(`(() => { const f = document.querySelectorAll('.modal.dialog input'); f[0].value = ${JSON.stringify(taken.address)}; f[1].value = '02:00:5e:10:00:99'; return f[2].value; })()`)
    .then((server) => assert.equal(server, 'dhcp-lan', 'the server is filled in'));
  await press('Продолжить', '.modal');
  await has('Добавить', '.modal');
  await press('Добавить', '.modal');
  await shows(`document.querySelector('.modal .err').textContent === ${JSON.stringify(`адрес занят другим клиентом: ${taken['mac-address']}`)}`);
  await shot('lease-taken');
});
