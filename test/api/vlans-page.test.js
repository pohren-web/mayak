// Queue 140 in a real browser: the page of a router's VLANs shows what is set and
// what a change comes to, refuses what would cut Mayak off, and has no button
// that sends anything. Skipped where there is no Edge or Chrome.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { browserPath, openBrowser } from '../helpers/browser.js';
import { hostFor, answers } from '../helpers/mock.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
let srv;
let browser;
let id;
before(async () => {
  if (skip) return;
  [srv, browser] = await Promise.all([startServer({ MONITOR_INTERVAL_MS: '1000' }), openBrowser()]);
  const token = await adminToken(srv.base);
  const call = (method, url, body) => http(srv.base, method, url, { token, body });
  id = (await call('POST', '/api/devices', { name: 'vlan-page', host: '10.82.0.1', enabled: false, username: 'admin', password: 'Stored-Pass-1' })).body.id;
  await call('PUT', `/api/devices/${id}`, { name: 'vlan-page', host: hostFor(id, 82, answers), enabled: true, password: 'Stored-Pass-1' });
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online' || null, 20000, 300);
});
after(async () => { await browser?.close(); await srv?.stop(); });

test('queue 140: what is set, a change, a refusal, and no way to send it', { skip, timeout: 60000 }, async () => {
  const tab = await browser.tab();
  const sent = [];
  tab.on(({ method, params: p }) => { if (method === 'Network.requestWillBeSent' && p.request.method !== 'GET') sent.push(`${p.request.method} ${new URL(p.request.url).pathname}`); });
  await tab.send('Emulation.setDeviceMetricsOverride', { width: 1200, height: 1500, deviceScaleFactor: 1, mobile: false });
  const shows = (text) => waitFor(() => tab.run(`document.querySelector('main').innerText.includes(${JSON.stringify(text)})`).catch(() => false), 20000);
  const type = (label, value) => tab.run(`document.querySelector('input[aria-label=${JSON.stringify(label)}]').value = ${JSON.stringify(value)}`);
  const press = (text) => tab.run(`[...document.querySelectorAll('main button')].find((b) => b.textContent === ${JSON.stringify(text)}).click()`);
  const shot = async (name) => { if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/${name}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); };
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await waitFor(() => tab.run('document.readyState === "complete"').catch(() => false), 20000);
  await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
  await tab.run(`location.hash = '#/vlans/${id}'`);
  await tab.send('Page.reload');
  await shows('Маяк приходит через ether2, VLAN 10, с тегом');
  await shows('Только посмотреть');
  sent.length = 0;
  await type('ether4: VLAN без тега', '10');
  await press('Показать, что получится');
  await shows('Какие команды для этого нужны');
  await shows('+ether4');
  await shot('vlans-plan');
  await type('ether2: VLAN с тегом', '20');
  await press('Показать, что получится');
  await shows('План отклонён');
  await shows('Маяк приходит через ether2 в VLAN 10 с тегом: порт должен остаться в ней с тегом');
  await shot('vlans-refused');
  assert.deepEqual([...new Set(sent)], [`POST /api/devices/${id}/vlans/plan`], 'the page asked for something else');
  const buttons = await tab.run(`[...document.querySelectorAll('main button')].map((b) => b.textContent)`);
  assert.ok(!buttons.some((b) => /примен|отправ|выполн/i.test(b)), buttons.join());
});
