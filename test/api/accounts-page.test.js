// Queue 193 on the simulator: the same account with the same trouble on many
// routers is one row, accepted at once, with the commands an admin may paste.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { hostFor, writable } from '../helpers/mock.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

let srv; let root;
const call = (method, url, body) => http(srv.base, method, url, { token: root, body });
const accounts = async () => (await call('GET', '/api/security')).body.accounts;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  for (const name of ['acc-1', 'acc-2', 'acc-3']) {
    const made = await call('POST', '/api/devices', { name, host: '10.94.0.1', enabled: false, tags: [], username: 'mayak-ro', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, { name, host: hostFor(made.body.id, 94, writable), enabled: true, tags: ['sim-accounts'], password: 'Stored-Pass-1' })).status, 200);
  }
  await waitFor(async () => (await accounts()).length === 3 || null, 30000, 300);
});
after(() => srv.stop());

test('queue 193: one row for three routers, and one press accepts it', { timeout: 60000, skip: browserPath() ? false : 'no browser' }, async () => {
  const browser = await openBrowser();
  try {
    const tab = await browser.tab();
    const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000);
    await tab.send('Page.navigate', { url: `${srv.base}/` });
    await shows('document.readyState === "complete"');
    await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
    await tab.run(`location.hash = '#/security'`);
    await tab.send('Page.reload');
    await shows(`document.querySelectorAll('#router-accounts tbody tr').length === 1`);
    await tab.run(`document.querySelector('#router-accounts details').open = true`);
    const text = await tab.run(`document.querySelector('#router-accounts tbody').innerText`);
    assert.match(text, /^admin[\s\S]*Что сделать[\s\S]*Сначала создайте другую[\s\S]*\/user disable \[find name="admin"\][\s\S]*\/user set \[find name="admin"\] address=<YOUR-NETWORKS>[\s\S]*3 acc-1, acc-2, acc-3/);
    if (process.env.MAYAK_SHOTS) { await tab.run(`document.querySelector('#router-accounts').scrollIntoView()`); fs.writeFileSync(`${process.env.MAYAK_SHOTS}/accounts.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); }
    await tab.run(`[...document.querySelectorAll('#router-accounts button')].find((b) => b.innerText === 'Принять…').click()`);
    await shows(`!!document.querySelector('.modal textarea')`);
    await tab.run(`document.querySelector('.modal textarea').value = 'known'; [...document.querySelectorAll('.modal button')].at(-1).click()`);
    await shows(`!document.querySelector('#router-accounts')`);
  } finally { await browser.close(); }
  assert.deepEqual(await accounts(), []);
});
