// Queue 158 (SPEC M7.14): is everything written down for the day a router has to
// be put back? What each newest backup lacks, a note of who wrote it down, and a
// new password that appears later. The page too, where there is a browser.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { browserPath, openBrowser } from '../helpers/browser.js';
import { hostFor, answers } from '../helpers/mock.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
let srv, root, gw, plain, browser;
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const ready = async (token) => (await call('GET', '/api/backups/restore-ready', undefined, token)).body;
const row = async (name) => (await ready()).find((r) => r.name === name);
const backup = async (id) => { const r = await call('POST', `/api/devices/${id}/backup`); assert.equal(r.status, 200, r.text); return r.body.backupId; };
const put = (id, name, tags) => call('PUT', `/api/devices/${id}`, { name, host: hostFor(id, 88, answers), enabled: true, password: 'b', tags });

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '60000' });
  root = await adminToken(srv.base);
  const site = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  const add = async (name, tags) => {
    const id = (await call('POST', '/api/devices', { name, host: '10.88.0.1', enabled: false, siteId: site, tags, username: 'a', password: 'b' })).body.id;
    assert.equal((await put(id, name, tags)).status, 200);
    return id;
  };
  [gw, plain] = [await add('ready-gw', []), await add('ready-plain', [])];
});
after(async () => { await browser?.close(); await srv.stop(); });

test('from no backup to written down, and something new', { timeout: 60000 }, async () => {
  assert.equal((await row('ready-gw')).state, 'no-backup');
  await backup(plain);
  assert.deepEqual([(await row('ready-plain')).state, (await row('ready-plain')).missing], ['nothing', []]);
  await put(gw, 'ready-gw', ['sim-vpn']);
  const id = await backup(gw);
  let r = await row('ready-gw');
  assert.deepEqual([r.state, r.note, r.missing.map((m) => m.what)], ['open', null, ['certificate', 'password']]);
  assert.equal((await call('PUT', `/api/backups/${id}/noted`, {})).status, 400);
  assert.equal((await call('PUT', `/api/backups/${id}/noted`, { noted: true })).status, 200);
  r = await row('ready-gw');
  assert.deepEqual([r.state, r.note.by, r.new], ['noted', 'admin', []]);
  // a VPN user more: said, and only that one
  await put(gw, 'ready-gw', ['sim-vpn', 'sim-vpn2']);
  const later = await backup(gw);
  r = await row('ready-gw');
  assert.deepEqual([r.state, r.new.map((m) => m.name)], ['changed', ['boris']]);
  assert.equal((await call('PUT', `/api/backups/${later}/noted`, { noted: true })).status, 200);
  assert.equal((await row('ready-gw')).state, 'noted');
  assert.equal((await call('PUT', `/api/backups/${later}/noted`, { noted: false })).status, 200);
  assert.equal((await row('ready-gw')).state, 'open');
  const log = (await call('GET', '/api/activity')).body.map((x) => x.action);
  assert.ok(log.includes('restore-noted') && log.includes('restore-note-removed'));
});

test('who: signed-in admins, for their own sites', { timeout: 60000 }, async () => {
  const user = async (username, role, sites) => { createUser(srv, { username, password: 'Ready-Pass-1234', role, sites }); return (await login(srv.base, username, 'Ready-Pass-1234')).accessToken; };
  const id = (await row('ready-gw')).backupId;
  assert.equal((await call('GET', '/api/backups/restore-ready', undefined, await user('rdy-op', 'operator', ['HQ']))).status, 403);
  const north = await user('rdy-north', 'admin', ['BRANCH-NORTH']);
  assert.ok(!(await ready(north)).some((r) => r.name.startsWith('ready-')));
  assert.equal((await call('PUT', `/api/backups/${id}/noted`, { noted: true }, north)).status, 404);
  const key = (await call('POST', '/api/keys', { name: 'rdy', role: 'admin' })).body.key;
  assert.equal((await http(srv.base, 'PUT', `/api/backups/${id}/noted`, { headers: { 'X-API-Key': key }, body: { noted: true } })).status, 403);
  assert.equal((await row('ready-gw')).state, 'open');
});

test('the page on a phone: the list, and a tick after a question', { skip, timeout: 60000 }, async () => {
  browser = await openBrowser();
  const tab = await browser.tab();
  const shows = (x) => waitFor(() => tab.run(x).catch(() => false), 20000);
  await tab.send('Emulation.setDeviceMetricsOverride', { width: 375, height: 812, deviceScaleFactor: 2, mobile: true });
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await shows('document.readyState === "complete"');
  await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
  await tab.run(`location.hash = '#/backups'`);
  await tab.send('Page.reload');
  await shows(`/готово: \\d+ из \\d+/.test(document.querySelector('.ready-card summary')?.textContent)`);
  await tab.run(`document.querySelector('.ready-card summary').click()`);
  const line = `[...document.querySelectorAll('.ready-lines tr')].find((x) => x.textContent.includes('ready-gw'))`;
  await shows(`!!${line}`);
  assert.match(await tab.run(`${line}.innerText`), /Не записано[\s\S]*anna: пароль/);
  assert.ok(await tab.run(`(() => { const t = document.querySelector('.ready-lines').getBoundingClientRect(); return t.right <= innerWidth && document.scrollingElement.scrollWidth <= innerWidth + 1; })()`), 'wider than the phone');
  await tab.run(`${line}.scrollIntoView({ block: 'center' })`);
  if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/ready.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64'));
  await tab.run(`[...${line}.querySelectorAll('button')].find((b) => b.textContent === 'Записано').click()`);
  await shows(`/не в Маяке\\?[\\s\\S]*anna — пароль/.test(document.querySelector('.modal')?.innerText)`);
  await tab.run(`[...document.querySelectorAll('.modal button')].find((b) => b.textContent === 'Записано').click()`);
  await shows(`/Записано[\\s\\S]*admin/.test(${line}?.innerText)`);
  assert.equal((await row('ready-gw')).state, 'noted');
});
