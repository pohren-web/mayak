// Queue 139 in a real browser: a static lease and a WireGuard client changed and
// deleted from the tabs of a device; the confirmation names what is lost.
// Skipped where there is no Edge or Chrome.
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
  id = (await call('POST', '/api/devices', { name: 'edit-gw', host: '10.80.0.1', enabled: false, tags: ['sim-wireguard'], username: 'admin', password: 'Stored-Pass-1' })).body.id;
  await allowWrites(srv.base, root, id);
  await call('PUT', `/api/devices/${id}`, { name: 'edit-gw', host: hostFor(id, 80, writable), enabled: true, password: 'Stored-Pass-1' });
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online' || null, 20000, 300);
});
after(async () => { await browser?.close(); await srv?.stop(); });

test('queue 139: a lease and a client are changed and deleted from the page', { skip, timeout: 90000 }, async () => {
  const rows = async (area, name) => (await call('GET', `/api/devices/${id}/config/${area}?fresh=1`)).body.tables.find((x) => x.name === name).rows;
  const nas = async () => (await rows('dhcp', 'Leases')).find((x) => x['host-name'] === 'nas');
  const peers = async () => (await rows('wireguard', 'Peers')).map((x) => x.name);
  const old = (await nas()).address;
  // Mayak itself polls a device at the address of the lease: the page warns
  await call('POST', '/api/devices', { name: 'nas-switch', host: old, enabled: false });
  const tab = await browser.tab();
  const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000);
  const button = (text, where) => `[...document.querySelectorAll('${where} button')].find((b) => b.textContent === ${JSON.stringify(text)})`;
  const press = async (text, where = '.modal') => { await shows(`!!${button(text, where)}`); await tab.run(`${button(text, where)}.click()`); };
  const inRow = (text) => tab.run(`[...document.querySelectorAll('tr')].find((r) => r.textContent.includes(${JSON.stringify(text)})).querySelector('button').click()`);
  const type = (n, value) => tab.run(`document.querySelectorAll('.modal input')[${n}].value = ${JSON.stringify(value)}`);
  const says = (text) => shows(`(document.querySelector('.modal')?.innerText || '').includes(${JSON.stringify(text)})`);
  const shot = async (name) => { if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/${name}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); };
  const closed = () => shows(`!document.querySelector('.modal') && !document.querySelector('.spinner')`);
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await shows('document.readyState === "complete"');
  await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
  await tab.run(`location.hash = '#/devices/${id}?s=config'`); // a tab of its own in a narrow window (queue 148)
  await tab.send('Page.reload');
  await shows(`!!document.querySelector('[data-area=dhcp]')`);
  await tab.run(`document.querySelector('[data-area=dhcp]').click()`);
  await shows(`document.body.innerText.includes(${JSON.stringify(old)})`);

  const to = old.replace(/\d+$/, '33');
  await inRow(old);
  await says(`Постоянная аренда ${old}`);
  await shot('edit-lease');
  await type(0, to);
  await type(1, 'полка 2');
  await press('Продолжить');
  await says('nas-switch'); // what is lost, the device of Mayak included
  await says(`address=${to} comment="полка 2"`);
  await shot('edit-lease-confirm');
  await press('Изменить');
  await closed();
  assert.deepEqual([(await nas()).address, (await nas()).comment], [to, 'полка 2']);
  await shows(`document.body.innerText.includes('полка 2')`);
  await inRow('полка 2');
  await press('Удалить…');
  await says('теряет закреплённый адрес');
  await press('Удалить');
  await closed();
  assert.equal(await nas(), undefined);

  await tab.run(`document.querySelector('[data-area=wireguard]').click()`);
  await shows(`document.body.innerText.includes('laptop-anna')`);
  await inRow('laptop-anna');
  await type(0, 'Анна');
  await press('Продолжить');
  await says('Меняется только имя.');
  await press('Изменить');
  await closed();
  assert.deepEqual(await peers(), ['Анна', 'phone']);
  await shows(`document.body.innerText.includes('Анна')`);
  await inRow('Анна');
  await press('Удалить…');
  await says('закрытый ключ нигде не хранится');
  await says('1 мин 12 с'); // in the page's language (queue 153)
  await shot('edit-client-delete');
  await press('Удалить');
  await closed();
  assert.deepEqual(await peers(), ['phone']);
});
