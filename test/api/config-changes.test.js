// Changes that matter for the protection of a router (queue 165) on the
// simulator: found between two backups and among the accounts a poll reads,
// on the dashboard until an admin has seen them, told as config.notable.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http_ from 'node:http';
import { startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

let srv; let root; let id; let host; let recv;
const got = [];
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });
const changes = async (token, q = '') => (await call('GET', `/api/config-changes${q}`, token)).body;
const retag = async (...tags) => { const r = await call('PUT', `/api/devices/${id}`, root, { name: 'cc-gw', host, enabled: true, tags, password: 'Stored-Pass-1' }); assert.equal(r.status, 200, r.text); };
const backup = async () => { const r = await call('POST', `/api/devices/${id}/backup`); assert.ok(r.body.complete, r.text); return r.body.backupId; };

before(async () => {
  recv = http_.createServer((req, res) => { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => { got.push(JSON.parse(b)); res.end(); }); });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  const site = (await call('POST', '/api/sites', root, { name: 'HQ' })).body.id;
  await call('POST', '/api/sites', root, { name: 'North' });
  const made = await call('POST', '/api/devices', root, { name: 'cc-gw', host: '10.97.0.1', enabled: false, siteId: site, tags: [], username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id; host = hostFor(id, 97, writable);
  const hook = await call('POST', '/api/webhooks', root, { name: 'n', format: 'json', url: `http://127.0.0.1:${recv.address().port}/`, events: ['config.notable'] });
  assert.equal(hook.status, 201, hook.text);
  await retag();
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online', 20000, 200);
});
after(async () => { await srv?.stop(); recv.close(); });

test('queue 165: a VPN switched on is said in words, with the copies to compare', { timeout: 60000 }, async () => {
  const a = await backup();
  assert.deepEqual(await changes(), [], 'the first copy is no change');
  await retag('sim-pptp');
  const b = await backup();
  const [c] = await changes();
  assert.deepEqual([c.deviceId, c.device, c.site, c.previousId, c.backupId, c.seenAt], [id, 'cc-gw', 'HQ', a, b, null]);
  assert.deepEqual(c.items.map((x) => `${x.kind} ${x.name}`), ['vpn-on pptp', 'vpn-on l2tp', 'vpn-user vera', 'vpn-user gleb', 'vpn-user lev']);
  const text = (await call('GET', `/api/backups/${b}`)).body.text.split('\n');
  assert.match(text[c.items[2].line - 1], /name=vera/);
  assert.deepEqual((await call('GET', `/api/backups/diff?a=${a}&b=${b}`)).body.notable, c.items);
  const told = await waitFor(() => got[0], 15000, 100);
  assert.deepEqual([told.event, told.data.changes, told.data.accounts], ['config.notable', [{ kind: 'vpn-on', count: 2 }, { kind: 'vpn-user', count: 3 }], []]);
  assert.doesNotMatch(JSON.stringify(told), /vera|gleb/, 'the names of VPN users are not sent');
});

test('queue 165: a new account is noticed by the poll, one that is off is not', { timeout: 60000 }, async () => {
  await retag('sim-pptp', 'sim-accounts');
  const c = await waitFor(async () => (await changes()).find((x) => x.items[0].kind === 'account-new'), 20000, 300);
  assert.equal(c.backupId, null, 'no copies to compare');
  assert.deepEqual(c.items.filter((x) => x.name !== 'admin'), [{ kind: 'account-new', name: 'contractor', line: 0 }]); // admin is Mayak's own account here
  const told = await waitFor(() => got[1], 15000, 100);
  assert.ok(told.data.accounts.includes('contractor') && !told.data.accounts.includes('old-admin'), JSON.stringify(told.data));
  await new Promise((r) => setTimeout(r, 2500)); // two polls more
  assert.equal((await changes()).length, 2, 'once');
});

test('queue 165: admins of the site only; a person has seen it, not a key', { timeout: 30000 }, async () => {
  createUser(srv, { username: 'cc-oper', password: 'View-Pass-1234', role: 'operator', sites: ['HQ'] });
  createUser(srv, { username: 'cc-north', password: 'View-Pass-1234', role: 'admin', sites: ['North'] });
  const as = async (name) => (await login(srv.base, name, 'View-Pass-1234')).accessToken;
  const [oper, north] = [await as('cc-oper'), await as('cc-north')];
  assert.equal((await call('GET', '/api/config-changes', oper)).status, 403);
  assert.deepEqual(await changes(north), []);
  const [c] = await changes();
  assert.equal((await call('PUT', `/api/config-changes/${c.id}/seen`, north, {})).status, 404);
  const key = (await call('POST', '/api/keys', root, { name: 'k', role: 'admin' })).body.key;
  assert.equal((await http(srv.base, 'PUT', `/api/config-changes/${c.id}/seen`, { headers: { 'X-API-Key': key }, body: {} })).status, 403);
  assert.equal((await changes()).length, 2);
});

test('queue 165: the dashboard says it until it is seen', { timeout: 60000, skip: browserPath() ? false : 'no browser' }, async () => {
  const browser = await openBrowser();
  try {
    const tab = await browser.tab();
    await tab.send('Page.navigate', { url: `${srv.base}/` });
    await waitFor(async () => (await tab.run('document.readyState === "complete"')) || null, 15000, 200);
    await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
    await tab.send('Page.reload');
    const card = `document.querySelector('#config-changes')`;
    const text = await waitFor(async () => (await tab.run(`${card}?.innerText`)) || null, 15000, 200);
    assert.match(text, /Важных изменений настроек: 2[\s\S]*новая учётная запись на роутере: [\s\S]*contractor[\s\S]*включён сервер VPN: pptp/);
    if (process.env.MAYAK_SHOTS) await tab.run(`${card}.scrollIntoView({ block: 'center' })`);
    if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/changes.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64'));
    await tab.run(`[...${card}.querySelectorAll('button')].find((b) => b.textContent === 'Сравнить копии').click()`);
    await waitFor(async () => (await tab.run(`/Важно для защиты:[\\s\\S]*vera/.test(document.querySelector('.modal .notable')?.innerText)`)) || null, 10000, 200);
    await tab.run(`document.querySelector('.overlay').remove()`);
    for (let left = 1; left >= 0; left--) {
      await tab.run(`[...${card}.querySelectorAll('button')].find((b) => b.textContent === 'Видел').click()`);
      await waitFor(async () => (await changes()).length === left, 10000, 200);
      await waitFor(async () => (await tab.run(left ? `/настроек: 1/.test(${card}?.innerText)` : `!${card}`)) || null, 10000, 200);
    }
  } finally { await browser.close(); }
  const all = await changes(root, '?all=1');
  assert.deepEqual(all.map((c) => c.seenBy), ['admin', 'admin']);
});
