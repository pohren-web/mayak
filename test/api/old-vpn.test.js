// Routers people dial in to over PPTP or L2TP without required IPsec (queue
// 161, SPEC M16.8), on the simulator: judged from the last backup, so no
// router is asked.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

let srv; let root; let gw;
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });
const list = async (token) => (await call('GET', '/api/security', token)).body.oldVPN;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  const site = (await call('POST', '/api/sites', root, { name: 'HQ' })).body.id;
  await call('POST', '/api/sites', root, { name: 'North' });
  for (const [name, tags] of [['vpn-gw', ['sim-pptp', 'sim-no-wan']], ['plain', []]]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.96.0.1', enabled: false, siteId: site, tags: [], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    const id = made.body.id;
    const put = await call('PUT', `/api/devices/${id}`, root, { name, host: hostFor(id, 96, writable), enabled: true, tags, password: 'Stored-Pass-1' });
    assert.equal(put.status, 200, put.text);
    if (name === 'vpn-gw') gw = id;
  }
  await waitFor(async () => (await call('GET', '/api/devices')).body.every((d) => d.last_check) || null, 20000, 200);
});
after(() => srv?.stop());

test('queue 161: the old VPN servers of a router, from its last backup', { timeout: 60000 }, async () => {
  assert.deepEqual(await list(), [], 'without a backup nothing is said');
  for (const d of (await call('GET', '/api/devices')).body) assert.ok((await call('POST', `/api/devices/${d.id}/backup`)).body.complete);
  const got = await list();
  assert.deepEqual(got.map((x) => [x.id, x.name, x.site, x.service, x.port, x.problem, x.users, x.verdict]), [
    [gw, 'vpn-gw', 'HQ', 'vpn-pptp', 1723, 'pptp', 2, 'unknown'], [gw, 'vpn-gw', 'HQ', 'vpn-l2tp', 1701, 'ipsec-optional', 2, 'unknown']]);
  assert.ok(got.every((x) => Date.now() - x.checkedAt < 60000 && x.why), JSON.stringify(got));
  assert.doesNotMatch(JSON.stringify(got), /vera|gleb/, 'a number, not the names');
});

test('queue 183: who still uses it, for admins only', { timeout: 60000 }, async () => {
  assert.deepEqual((await list()).map((x) => [x.service, x.users, x.recent]), [['vpn-pptp', 2, 1], ['vpn-l2tp', 2, 1]]);
  const got = await call('GET', `/api/devices/${gw}/vpn-users`);
  assert.equal(got.status, 200, got.text);
  assert.equal(got.body.recentDays, 30);
  assert.deepEqual(got.body.users.map((x) => [x.name, x.service, x.disabled, x.via, x.now]).sort(), [
    ['gleb', 'any', false, '', false], ['lev', 'l2tp', false, 'l2tp', true], ['old', 'pptp', true, '', false], ['vera', 'pptp', false, '', false]]);
  createUser(srv, { username: 'vpn-op', password: 'View-Pass-1234', role: 'operator' });
  createUser(srv, { username: 'vpn-far', password: 'View-Pass-1234', role: 'admin', sites: ['North'] });
  const as = async (name) => (await login(srv.base, name, 'View-Pass-1234')).accessToken;
  assert.equal((await call('GET', `/api/devices/${gw}/vpn-users`, await as('vpn-op'))).status, 403);
  assert.equal((await call('GET', `/api/devices/${gw}/vpn-users`, await as('vpn-far'))).status, 403);
  assert.equal((await call('GET', `/api/devices/${gw}/vpn-users?x=1`)).status, 400);

  // queue 185: the list of whom to move
  const put = (body, token) => call('PUT', `/api/devices/${gw}/vpn-users`, token, body);
  const counts = async () => (await list()).map((x) => [x.service, x.recent, x.moved, x.left]);
  assert.deepEqual(await counts(), [['vpn-pptp', 1, 0, 1], ['vpn-l2tp', 1, 0, 1]]);
  assert.equal((await put({ name: 'vera', moved: true }, await as('vpn-op'))).status, 403);
  assert.equal((await put({ name: 'vera', moved: true }, await as('vpn-far'))).status, 403);
  assert.equal((await put({ name: 'nobody', moved: true })).status, 404);
  assert.equal((await put({ name: 'vera' })).status, 400);
  const done = await put({ name: 'vera', moved: true });
  assert.equal(done.status, 200, done.text);
  assert.equal(done.body.users.find((x) => x.name === 'vera').movedBy, 'admin');
  assert.deepEqual(await counts(), [['vpn-pptp', 1, 1, 0], ['vpn-l2tp', 1, 0, 1]], 'nobody is left on PPTP');
  const log = (await call('GET', '/api/activity')).body.find((x) => x.action === 'vpn-moved');
  assert.equal(log.target, 'vpn-gw');
  assert.doesNotMatch(JSON.stringify(log), /vera/, 'operators read the activity log too');
  assert.equal((await put({ name: 'vera', moved: false })).status, 200);
  assert.deepEqual((await counts())[0], ['vpn-pptp', 1, 0, 1]);
});

test('queue 186: with a RADIUS server nobody can say it is unused', { timeout: 60000 }, async () => {
  const tags = async (...t) => {
    assert.equal((await call('PUT', `/api/devices/${gw}`, root, { name: 'vpn-gw', host: hostFor(gw, 96, writable), enabled: true, tags: ['sim-pptp', 'sim-no-wan', ...t], password: 'Stored-Pass-1' })).status, 200);
    assert.ok((await call('POST', `/api/devices/${gw}/backup`)).body.complete);
  };
  const row = async () => { const x = (await list()).find((v) => v.service === 'vpn-pptp'); return [x.left, x.radius, x.off, Date.now() - x.readAt < 600000]; };
  const mark = (moved) => call('PUT', `/api/devices/${gw}/vpn-users`, root, { name: 'vera', moved });
  assert.equal((await mark(true)).status, 200);
  assert.deepEqual(await row(), [0, false, true, true]);
  await tags('sim-radius');
  assert.deepEqual(await row(), [0, true, false, true]);
  await tags('sim-wg-people');
  // queue 200: whether the new way works for each of them
  const wg = await waitFor(async () => { const l = (await call('GET', `/api/devices/${gw}/vpn-users`)).body.users; return l.some((x) => x.wireguard) ? Object.fromEntries(l.map((x) => [x.name, x.wireguard])) : null; }, 20000, 300);
  assert.ok(wg.vera.up && Date.now() - wg.vera.seenAt < 120000, JSON.stringify(wg));
  assert.deepEqual([wg.gleb, wg.lev], [{ up: false, seenAt: null }, null]);
  await tags();
  await mark(false);
});

test('queue 161: a viewer sees no firewall rule, another site nothing', { timeout: 30000 }, async () => {
  createUser(srv, { username: 'vpn-view', password: 'View-Pass-1234', role: 'viewer' });
  createUser(srv, { username: 'vpn-north', password: 'View-Pass-1234', role: 'admin', sites: ['North'] });
  const as = async (name) => (await login(srv.base, name, 'View-Pass-1234')).accessToken;
  const seen = await list(await as('vpn-view'));
  assert.deepEqual(seen.map((x) => [x.service, x.why]), [['vpn-pptp', ''], ['vpn-l2tp', '']]);
  assert.deepEqual(await list(await as('vpn-north')), []);
});

test('queue 161: the Security page says it, and what was looked at goes away', { timeout: 60000, skip: browserPath() ? false : 'no browser' }, async () => {
  const browser = await openBrowser();
  try {
    const tab = await browser.tab();
    await tab.send('Page.navigate', { url: `${srv.base}/` });
    await waitFor(async () => (await tab.run('document.readyState === "complete"')) || null, 15000, 200);
    await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
    await tab.run(`location.hash = '#/security'`);
    await tab.send('Page.reload');
    const text = await waitFor(async () => (await tab.run(`document.querySelector('#old-vpn')?.innerText`)) || null, 15000, 200);
    assert.match(text, /vpn-gw[\s\S]*PPTP[\s\S]*шифрование давно взломано[\s\S]*L2TP[\s\S]*не обязателен/);
    assert.match(text, /за 30 дней пользовались: 1/);
    await tab.run(`[...document.querySelectorAll('#old-vpn button')].find((b) => b.innerText === 'Кто…').click()`);
    const who = await waitFor(async () => (await tab.run(`document.querySelector('.modal')?.innerText`)) || null, 15000, 200);
    assert.match(who, /переводите их первыми \(1\)[\s\S]*vera[\s\S]*Не было 30 дней или никогда \(1\)[\s\S]*gleb/);
    assert.doesNotMatch(who, /old|lev/, 'not one who cannot come in over it');
    if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/vpn-users.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64'));
    await tab.run(`[...document.querySelectorAll('.modal tr button')].find((b) => b.innerText === 'Переведён').click()`);
    const moved = await waitFor(async () => (await tab.run(`/Переведены на новый VPN \\(1\\)[\\s\\S]*vera/.test(document.querySelector('.modal').innerText) && document.querySelector('.modal').innerText`)) || null, 15000, 200);
    assert.match(moved, /старый VPN на роутере можно выключать[\s\S]*\/interface pptp-server server set enabled=no/);
    if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/vpn-moved.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64'));
    await tab.run(`[...document.querySelectorAll('.modal button')].find((b) => b.innerText === 'Закрыть').click()`);
    await waitFor(async () => (await tab.run(`/переведено: 1[\\s\\S]*можно выключать/.test(document.querySelector('#old-vpn')?.innerText || '')`)) || null, 15000, 200);
    if (process.env.MAYAK_SHOTS) {
      await tab.run(`document.querySelector('#old-vpn').previousSibling.scrollIntoView()`);
      fs.writeFileSync(`${process.env.MAYAK_SHOTS}/old-vpn.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64'));
    }
  } finally { await browser.close(); }
  const ack = await call('POST', '/api/acks', root, { kind: 'open-service', deviceIds: [gw], ref: 'vpn-pptp', reason: 'moving to WireGuard', days: 30 });
  assert.ok(ack.status < 300, ack.text);
  assert.deepEqual((await list()).map((x) => x.service), ['vpn-l2tp']);
});
