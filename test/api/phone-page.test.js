// A phone (375 and 360 px wide) in a real browser: what the look at the pages
// of 2026-12-24 found (the review of 2026-12-24, T4, T7, T8,
// T10; T1-T3 are in phone-log.test.js) and the words of a run that was taken back. Skipped without a browser.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD, allowWrites } from '../helpers/server.js';
import { browserPath, openBrowser } from '../helpers/browser.js';
import { hostFor, writable } from '../helpers/mock.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
let srv, browser, root, id, tab;
const call = (method, url, body) => http(srv.base, method, url, { token: root, body });
const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000);
const width = (w) => tab.send('Emulation.setDeviceMetricsOverride', { width: w, height: 812, deviceScaleFactor: 1, mobile: true });
const shot = async (name) => { if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/${name}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); };

before(async () => {
  if (skip) return;
  browser = await openBrowser();
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  id = (await call('POST', '/api/devices', { name: 'phone-gw', host: '10.81.0.1', enabled: false, username: 'admin', password: 'Stored-Pass-1' })).body.id;
  await allowWrites(srv.base, root, id);
  await call('PUT', `/api/devices/${id}`, { name: 'phone-gw', host: hostFor(id, 81, writable), enabled: true, password: 'Stored-Pass-1' });
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online' || null, 20000, 300);
  tab = await browser.tab();
  await width(375);
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await shows('document.readyState === "complete"');
  await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
  await tab.run(`location.hash = '#/devices'`);
  await tab.send('Page.reload');
});
after(async () => { await browser?.close(); await srv?.stop(); });

test('T8, T10: the bottom bar and the role in the menu', { skip, timeout: 60000 }, async () => {
  await shows(`document.querySelectorAll('.bottom-bar a').length >= 5`);
  for (const w of [375, 360]) {
    await width(w);
    const cut = await tab.run(`[...document.querySelectorAll('.bottom-bar a span:last-child')].filter((s) => s.scrollWidth > s.clientWidth).map((s) => s.textContent)`);
    assert.deepEqual(cut, [], `cut off at ${w} px`);
  }
  await width(375);
  await tab.run(`document.querySelector('.bottom-bar a[href="#menu"]').click()`);
  assert.match(await tab.run(`document.querySelector('.sidebar-footer .user').innerText`), /Суперадмин/);
  await shot('phone-menu');
  await tab.run(`document.querySelector('.scrim').click()`);
});

test('T4: what can be done with a lease is on the screen without going sideways', { skip, timeout: 60000 }, async () => {
  await tab.run(`location.hash = '#/devices/${id}?s=config'`);
  await shows(`!!document.querySelector('[data-area=dhcp]')`);
  await tab.run(`document.querySelector('[data-area=dhcp]').click()`);
  await shows(`!!document.querySelector('td.row-act button')`);
  const b = await tab.run(`(() => { const e = document.querySelector('td.row-act button'); e.scrollIntoView({ block: 'center', inline: 'nearest' }); const r = e.getBoundingClientRect(); const c = e.closest('.card'); return { left: r.left, right: r.right, moved: c.scrollLeft, wide: c.scrollWidth > c.clientWidth }; })()`);
  assert.ok(b.wide, 'the table fits: the test shows nothing');
  assert.equal(b.moved, 0);
  assert.ok(b.left >= 0 && b.right <= 375, JSON.stringify(b));
  await shot('phone-leases');
});

test('a run that was taken back says so in the language of the page', { skip, timeout: 60000 }, async () => {
  const run = await call('POST', '/api/commands/runs', { deviceIds: [id], command: '/ip firewall address-list add list=mayak-proba address=192.0.2.1\n:error "proba"',
    undo: '/ip firewall address-list remove [find where list=mayak-proba]', undoAfter: 120, stopAfter: 1, confirm: true });
  assert.equal(run.status, 201, run.text);
  await waitFor(async () => (await call('GET', `/api/commands/runs/${run.body.id}`)).body.run.status !== 'running' || null, 30000, 200);
  await tab.run(`location.hash = '#/commands?run=${run.body.id}'`);
  await shows(`document.querySelector('main').innerText.includes('изменение отменено, роутер в прежнем состоянии')`);
  assert.match(await tab.run(`document.querySelector('main').innerText`), new RegExp(`Запуск ${run.body.id}\\b`));
  // the error is read without going sideways (queue 153)
  const text = await tab.run(`(() => { const e = document.querySelector('.run-lines .run-text'); const r = e.getBoundingClientRect(), c = e.closest('.card'); return { left: r.left, right: r.right, wide: c.scrollWidth - c.clientWidth }; })()`);
  assert.ok(text.left >= 0 && text.right <= 375 && text.wide <= 1, JSON.stringify(text));
  await shot('phone-run');
});

test('T7: the buttons of the map stand in one row on a computer', { skip, timeout: 60000 }, async () => {
  await tab.send('Emulation.setDeviceMetricsOverride', { width: 1366, height: 768, deviceScaleFactor: 1, mobile: false });
  await tab.run(`location.hash = '#/topology'`);
  const row = `[...document.querySelectorAll('.page-head .btn-row > *')].filter((e) => e.getClientRects().length)`;
  await shows(`${row}.length >= 2 && !!document.querySelector('.page-head select')`);
  assert.equal(await tab.run(`new Set(${row}.map((e) => Math.round(e.getBoundingClientRect().top))).size`), 1);
});
