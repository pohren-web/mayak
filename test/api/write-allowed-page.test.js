// Queue 138 in a real browser: the page of a router that is not marked says so
// and has no button that changes it; an admin marks it in the list by sites.
// Skipped where there is no Edge or Chrome.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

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
  const site = (await call('POST', '/api/sites', { name: 'Склад' })).body.id;
  id = (await call('POST', '/api/devices', { name: 'mark-page', host: '10.78.0.1', username: 'admin', password: 'Stored-Pass-1', siteId: site })).body.id;
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.last_check || null, 20000, 300);
});
after(async () => { await browser?.close(); await srv?.stop(); });

test('queue 138: marked from the list of devices, taken off on its page', { skip, timeout: 90000 }, async () => {
  const allowed = async () => (await call('GET', `/api/devices/${id}`)).body.write_allowed;
  const tab = await browser.tab();
  const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000);
  const button = (text, where) => `[...document.querySelectorAll('${where} button')].find((b) => b.textContent === ${JSON.stringify(text)})`;
  const press = async (text, where = '') => { await shows(`!!${button(text, where)}`); await tab.run(`${button(text, where)}.click()`); };
  const shot = async (name) => { if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/${name}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); };
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await shows('document.readyState === "complete"');
  await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
  await tab.run(`location.hash = '#/devices/${id}'`);
  await tab.send('Page.reload');
  await shows(`document.body.innerText.includes('Маяк только читает этот роутер')`);
  assert.equal(await tab.run(`!!${button('Перезагрузить…', '')}`), false, 'a button the server would refuse');
  await shot('write-card');

  await tab.run(`location.hash = '#/devices'`);
  await press('Запись на роутеры');
  await shows(`document.querySelector('.modal')?.innerText.includes('Склад')`);
  await shot('write-list');
  // the box of the site takes its routers along; the demo fleet stays as it is
  await tab.run(`[...document.querySelectorAll('.modal label')].find((l) => l.textContent.trim() === 'Склад').querySelector('input').click()`);
  await press('Сохранить', '.modal');
  await shows(`document.querySelector('.modal.dialog')?.innerText.includes('mark-page')`);
  await shot('write-confirm');
  assert.equal(await allowed(), false, 'marked before the confirmation');
  await press('Разрешить', '.modal.dialog');
  await shows(`!document.querySelector('.modal')`);
  assert.equal(await allowed(), true);

  await tab.run(`location.hash = '#/devices/${id}'`);
  await shows(`!!${button('Перезагрузить…', '')}`);
  await press('Запретить');
  await press('Запретить', '.modal.dialog');
  await shows(`document.body.innerText.includes('Маяк только читает этот роутер')`);
  assert.equal(await allowed(), false);
});
