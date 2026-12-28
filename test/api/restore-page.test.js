// Queue 155 in a real browser: the window that says what a copy does not hold and
// how the router is put back; on a phone too. Skipped where there is no browser.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { browserPath, openBrowser } from '../helpers/browser.js';
import { hostFor, answers } from '../helpers/mock.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
let srv, browser, id;
before(async () => {
  if (skip) return;
  [srv, browser] = await Promise.all([startServer({ MONITOR_INTERVAL_MS: '1000' }), openBrowser()]);
  const token = await adminToken(srv.base);
  const call = (method, url, body) => http(srv.base, method, url, { token, body });
  id = (await call('POST', '/api/devices', { name: 'burnt-gw', host: '10.87.0.1', enabled: false, tags: ['sim-vpn'], username: 'a', password: 'b' })).body.id;
  await call('PUT', `/api/devices/${id}`, { name: 'burnt-gw', host: hostFor(id, 87, answers), enabled: true, password: 'b' });
  assert.equal((await call('POST', `/api/devices/${id}/backup`)).status, 200);
});
after(async () => { await browser?.close(); await srv?.stop(); });

for (const [lang, size, put, said] of [
  ['ru', { width: 375, height: 812, deviceScaleFactor: 2, mobile: true }, 'Восстановить…', [/\/ppp secret anna — пароль · вернётся выключенным/, /www — сертификат/, /run-after-reset=restore-burnt-gw_/, /Учётные записи: в копии нет ни одной/]],
  ['uk', { width: 1366, height: 900, deviceScaleFactor: 1, mobile: false }, 'Відновити…', [/\/ppp secret anna — пароль · повернеться вимкненим/, /Облікові записи: у копії немає жодного/]]]) {
  test(`the window, ${lang}, ${size.width} px`, { skip, timeout: 60000 }, async () => {
    const tab = await browser.tab();
    const shows = (x) => waitFor(() => tab.run(x).catch(() => false), 20000);
    await tab.send('Emulation.setDeviceMetricsOverride', size);
    await tab.send('Page.navigate', { url: `${srv.base}/` });
    await shows('document.readyState === "complete"');
    await tab.run(`localStorage.setItem('mayak.lang', '${lang}'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
    await tab.run(`location.hash = '#/devices/${id}?s=backups'`);
    await tab.send('Page.reload');
    const button = `[...document.querySelectorAll('main button')].find((b) => b.textContent === ${JSON.stringify(put)})`;
    await shows(`!!${button}`);
    await tab.run(`${button}.click()`);
    await shows(`!!document.querySelector('.modal .restore-list')`);
    const text = await tab.run(`document.querySelector('.modal').innerText`);
    for (const x of said) assert.match(text, x);
    assert.doesNotMatch(text, /undefined|\{[a-z]+\}/);
    assert.ok(await tab.run(`(() => { const m = document.querySelector('.modal'); return m.getBoundingClientRect().right <= innerWidth + 1 && document.scrollingElement.scrollWidth <= innerWidth + 1; })()`), 'wider than the screen');
    if (lang === 'ru') { // where the window sends for the account of Mayak: in the form of the device
      await tab.run(`document.querySelector('.modal .btn.ghost').click()`);
      const press = async (text) => { const b = `[...document.querySelectorAll('button, summary')].find((x) => x.textContent === ${JSON.stringify(text)})`; await shows(`!!${b}`); await tab.run(`${b}.click()`); };
      await press('Изменить');
      await press('Роутер сброшен и учётки на нём нет? Команды для новой');
      const pass = `[...document.querySelectorAll('.modal input[type=password]')][0].value`;
      await shows(`${pass}.length > 10`);
      assert.match(await tab.run(`document.querySelector('.modal textarea[readonly]').value`), /\/user add name="a" group=mayak-ro address=/);
      await press('Роутер сброшен и учётки на нём нет? Команды для новой'); // thought better of it
      await shows(`${pass} === ''`);
    }
    if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/restore-${lang}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64'));
  });
}
