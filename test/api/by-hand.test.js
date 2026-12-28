// Queue 195-197 on the simulator, an installation that only reads: the uplinks
// picked in one press, the upgrades made by hand in their order, and the sheet
// for the passwords.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

let srv; let root; let feed;
const id = {};
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });

before(async () => {
  // MikroTik's upgrade server, played here: a version nobody has
  feed = http_.createServer((req, res) => { res.end(/NEWEST/.test(req.url) ? '7.99.1 1790000000' : ''); });
  await new Promise((r) => { feed.listen(0, '127.0.0.1', r); });
  srv = await startServer({ READ_ONLY: 'true', MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false', ROUTEROS_FEED: 'on', ROUTEROS_FEED_URL: `http://127.0.0.1:${feed.address().port}` });
  root = await adminToken(srv.base);
  const site = (await call('POST', '/api/sites', { name: 'HQ' })).body.id;
  for (const [name, tags] of [['a-gate', ['sim-second-isp', 'sim-vpn']], ['z-switch', ['sim-no-wan']], ['open-in', ['sim-open-dns']]]) {
    const made = await call('POST', '/api/devices', { name, host: '10.92.0.1', enabled: false, siteId: site, tags: [], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    id[name] = made.body.id;
    assert.equal((await call('PUT', `/api/devices/${id[name]}`, { name, host: hostFor(id[name], 92, writable), enabled: true, tags, password: 'Stored-Pass-1' })).status, 200);
  }
  await waitFor(async () => (await call('GET', '/api/devices')).body.every((d) => d.status === 'online') || null, 20000, 200);
  const asked = await call('POST', '/api/upgrades/check');
  assert.ok(asked.status === 200 || asked.status === 429, asked.text);
  await waitFor(async () => (await call('GET', '/api/upgrades')).body.channels.length || null, 20000, 200);
  assert.ok((await call('POST', `/api/devices/${id['a-gate']}/backup`)).body.complete);
});
after(async () => { await srv?.stop(); feed?.close(); });

test('queue 196: the order, what is known of each, and who may ask', async () => {
  const r = await call('GET', '/api/upgrades/by-hand');
  assert.equal(r.status, 200, r.text);
  const list = r.body.routers;
  assert.equal(list[0].name, 'z-switch', 'the one inside goes first');
  const [one, two] = list.slice(1); // then the ways out, the one fewer depend on first
  assert.ok(one.gateway && two.gateway && one.depend <= two.depend && two.depend > 0, r.text);
  assert.ok(list.every((x) => x.to === '7.99.1' && x.from && x.site === 'HQ' && x.diskFree > 0), r.text);
  assert.ok(list.find((x) => x.name === 'a-gate').backupAt > Date.now() - 600000);
  assert.equal(list[0].backupAt, null);
  assert.ok(r.body.checkedAt > Date.now() - 600000);
  createUser(srv, { username: 'bh-view', password: 'View-Pass-1234', role: 'viewer' });
  assert.equal((await call('GET', '/api/upgrades/by-hand', undefined, (await login(srv.base, 'bh-view', 'View-Pass-1234')).accessToken)).status, 403);
  // an upgrade put off is not in the list
  assert.equal((await call('POST', '/api/acks', { kind: 'upgrade', deviceIds: [id['open-in']], reason: 'later', untilRelease: true })).status, 200);
  assert.deepEqual((await call('GET', '/api/upgrades/by-hand')).body.routers.map((x) => x.name), ['z-switch', 'a-gate']);
});

test('queue 195-197: the pages', { skip: browserPath() ? false : 'no browser', timeout: 90000 }, async () => {
  assert.ok((await call('POST', `/api/devices/${id['open-in']}/backup`)).body.complete);
  const browser = await openBrowser();
  try {
    const tab = await browser.tab();
    const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000);
    const press = async (text, where) => { const find = `[...document.querySelectorAll('${where} button')].find((b) => b.textContent === ${JSON.stringify(text)})`; await shows(`!!${find}`); await tab.run(`${find}.click()`); };
    const shot = async (name) => { if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/${name}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); };
    await tab.send('Page.navigate', { url: `${srv.base}/` });
    await shows('document.readyState === "complete"');
    await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
    await tab.run(`location.hash = '#/security'`);
    await tab.send('Page.reload');

    // both uplinks: the one known stays
    await press('Это внешние каналы…', '#missed-uplinks');
    await shows(`/теперь: ether1, ether2/.test([...document.querySelectorAll('.modal')].at(-1)?.innerText || '')`);
    await press('Это внешние каналы', '.modal');
    await shows(`!document.querySelector('#missed-uplinks')`);
    assert.deepEqual((await call('GET', `/api/devices/${id['a-gate']}/uplinks`)).body.uplinks.map((u) => u.name).sort(), ['ether1', 'ether2']);
    // a device inside
    const row = `[...document.querySelectorAll('tr')].find((r) => r.cells[0]?.innerText.startsWith('open-in') && /Оно внутри/.test(r.innerText))`;
    await shows(`!!${row}`);
    await tab.run(`${row}.querySelector('button').click()`);
    await press('Да, внутри сети', '.modal');
    await shows(`!${row} && [...document.querySelectorAll('tr')].some((r) => r.cells[0]?.innerText.startsWith('open-in') && /Снаружи не видно/.test(r.innerText))`);

    await tab.run(`location.hash = '#/upgrades/by-hand'`);
    await shows(`document.querySelectorAll('[data-hand]').length === 2`);
    const text = await tab.run(`document.querySelector('.main').innerText`);
    assert.match(text, /1\.\s*z-switch[\s\S]*→ 7\.99\.1[\s\S]*Предстоит[\s\S]*Копии нет[\s\S]*package update check-for-updates[\s\S]*2\.\s*a-gate[\s\S]*Через него идёт интернет[\s\S]*Копия от/);
    await shot('by-hand');
    await press('Снять копию', '[data-hand=z-switch]');
    await shows(`/Копия от/.test(document.querySelector('[data-hand=z-switch]').innerText)`);

    await tab.run(`location.hash = '#/backups/sheet'`);
    await shows(`document.querySelectorAll('[data-sheet]').length > 0`);
    assert.match(await tab.run(`document.querySelector('.main').innerText`), /Лист для паролей роутеров[\s\S]*Учётная запись на роутере и её пароль/);
    await shot('sheet');
  } finally { await browser.close(); }
});
