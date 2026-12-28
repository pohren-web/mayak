// Queue 129 in a real browser: the Commands page offers a ready-made template
// that sends the log of the chosen routers here; "show what would change" is a
// run that only reads. Skipped where there is no Edge or Chrome. What the
// commands do on a router: test/chr/ids-commands.test.js.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD, allowWrites } from '../helpers/server.js';
import { syslogPort } from '../helpers/syslog.js';
import { browserPath, openBrowser } from '../helpers/browser.js';
import { hostFor, writable } from '../helpers/mock.js';
import { cefCommands, cefLook } from '../../public/js/syslog-setup.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
let srv;
let browser;
let root;
let port;
const call = (method, url, body) => http(srv.base, method, url, { token: root, body });
before(async () => {
  if (skip) return;
  port = await syslogPort();
  [srv, browser] = await Promise.all([startServer({ MONITOR_INTERVAL_MS: '1000', SYSLOG_PORT: String(port), SYSLOG_HOST: '0.0.0.0' }), openBrowser()]);
  root = await adminToken(srv.base);
  const id = (await call('POST', '/api/devices', { name: 'log-gw', host: '10.94.0.1', enabled: false, username: 'admin', password: 'Stored-Pass-1' })).body.id;
  await allowWrites(srv.base, root, id);
  await call('PUT', `/api/devices/${id}`, { name: 'log-gw', host: hostFor(id, 94, writable), enabled: true, password: 'Stored-Pass-1' });
});
after(async () => { await browser?.close(); await srv?.stop(); });

test('queue 129: the ready-made template: a look first, then the commands', { skip, timeout: 90000 }, async (t) => {
  const addrs = (await call('GET', '/api/logs/receiver')).body.serverAddresses;
  if (!addrs?.length) { t.skip('this computer has no address a router could reach'); return; }
  const tab = await browser.tab();
  const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000).catch(() => { throw new Error(`the page never came to: ${what.slice(0, 160)}`); });
  const press = async (text, where = '') => {
    await shows(`[...document.querySelectorAll('${where} button')].some((b) => b.textContent === ${JSON.stringify(text)} && !b.disabled)`);
    await tab.run(`[...document.querySelectorAll('${where} button')].find((b) => b.textContent === ${JSON.stringify(text)}).click()`);
  };
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await shows('document.readyState === "complete"');
  await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
  await tab.run(`location.hash = '#/commands'`);
  await tab.send('Page.reload');
  await shows(`!!document.querySelector('option[value=log]')`);
  await tab.run(`(() => { const f = [...document.querySelectorAll('input')].find((i) => i.placeholder.includes('site:HQ')); f.value = 'name:log-gw'; f.dispatchEvent(new Event('input')); })()`);
  await shows(`document.querySelectorAll('tbody input[type=checkbox]').length === 1`);
  await tab.run(`(() => { const c = document.querySelector('tbody input[type=checkbox]'); if (!c.checked) c.click(); })()`);
  await tab.run(`(() => { const s = document.querySelector('option[value=log]').parentElement; s.value = 'log'; s.dispatchEvent(new Event('change')); })()`);
  await shows(`document.querySelector('textarea').value === ${JSON.stringify(cefCommands(addrs[0], port))}`);
  await press('Показать, что изменится…');
  await shows(`document.querySelector('.modal .cmd-preview')?.textContent === ${JSON.stringify(cefLook(addrs[0], port))}`);
  if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/log-look.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64'));
  await press('Посмотреть', '.modal');
  await shows(`!document.querySelector('.modal')`);
  const runs = await waitFor(async () => { const r = (await call('GET', '/api/commands/runs')).body; return r.length ? r : null; }, 10000, 200);
  assert.equal(runs[0].command, cefLook(addrs[0], port));
  assert.equal(await tab.run(`document.querySelector('textarea').value`), cefCommands(addrs[0], port), 'the commands are still there after the look');
  // a look has no command that writes
  assert.ok(!/\b(add|set|remove|enable|disable)\b(?! (id|named|n|rules|to|port) )/.test(cefLook(addrs[0], port).replaceAll(':set ', '')), 'the look writes something');
});
