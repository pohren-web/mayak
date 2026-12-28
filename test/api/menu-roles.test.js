// Queue 144: the menu offers a role exactly the pages the server opens to it.
// Each page is asked of the server by what it reads first; what it refuses with
// 403 is not in the menu, everything else is. In a browser: an operator's menu
// and quick jump, on a computer and a phone, in Russian and Ukrainian.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startServer, http, adminToken, login, waitFor, ROOT } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { browserPath, openBrowser } from '../helpers/browser.js';
import { mayOpen } from '../../public/js/access.js';

const PW = 'Menu-Roles-Pass-1';
// a page of the menu -> what it cannot do without
const READS = { dashboard: '/api/dashboard', todo: '/api/dashboard', devices: '/api/devices', sites: '/api/sites', find: '/api/find?q=02:00:00:00:00:01', tunnels: '/api/tunnels', availability: '/api/availability',
  gaps: '/api/history/gaps', commands: '/api/commands/runs', templates: '/api/templates', upgrades: '/api/upgrades', scan: '/api/discovery/neighbours', topology: '/api/topology', backups: '/api/backups',
  reference: '/api/config-rules', logs: '/api/logs?limit=1', security: '/api/security', activity: '/api/activity', webhooks: '/api/webhooks', users: '/api/users', apikeys: '/api/keys', settings: '/api/settings' };
let srv;
let root;
const who = [];
before(async () => {
  srv = await startServer({});
  root = await adminToken(srv.base);
  who.push(['superadmin', root]);
  for (const [name, role, sites] of [['menu-admin', 'admin', []], ['menu-admin-hq', 'admin', ['HQ']], ['menu-op', 'operator', []], ['menu-op-hq', 'operator', ['HQ']], ['menu-viewer', 'viewer', []], ['menu-viewer-hq', 'viewer', ['HQ']]]) {
    createUser(srv, { username: name, password: PW, role, sites });
    who.push([name, (await login(srv.base, name, PW)).accessToken]);
  }
});
after(() => srv.stop());

test('every page of the menu, every role: offered when the server opens it', async () => {
  const app = fs.readFileSync(path.join(ROOT, 'public/js/app.js'), 'utf8');
  const menu = [...app.slice(app.indexOf('const NAV = ['), app.indexOf('const root =')).matchAll(/\{ id: '([a-z]+)'/g)].map((m) => m[1]);
  assert.deepEqual([...menu].sort(), Object.keys(READS).sort(), 'a page of the menu without what it reads here');
  const wrong = [];
  for (const [name, token] of who) {
    const user = (await http(srv.base, 'GET', '/api/auth/me', { token })).body;
    for (const id of menu) {
      const { status } = await http(srv.base, 'GET', READS[id], { token });
      assert.ok([200, 403].includes(status), `${READS[id]}: ${status}`);
      if (mayOpen(id, user.user || user) !== (status === 200)) wrong.push(`${name}: ${id} answers ${status}`);
    }
  }
  assert.deepEqual(wrong, []);
});

test('an operator in a browser: no closed page in the menu or the quick jump; by its address it says no', { skip: browserPath() ? false : 'no Edge or Chrome on this computer', timeout: 90000 }, async () => {
  const browser = await openBrowser();
  try {
    for (const [lang, size, words] of [['ru', { width: 1366, height: 768, deviceScaleFactor: 1, mobile: false }, ['Устройства', 'Команды', 'Настройки', 'Пользователи', 'Система']],
      ['uk', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true }, ['Пристрої', 'Команди', 'Налаштування', 'Користувачі', 'Система']]]) {
      const tab = await browser.tab();
      await tab.send('Emulation.setDeviceMetricsOverride', size);
      const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000);
      await tab.send('Page.navigate', { url: `${srv.base}/` });
      await shows('document.readyState === "complete"');
      await tab.run(`localStorage.setItem('mayak.lang', '${lang}'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'menu-op', password: '${PW}', session: 'cookie' }) }).then((r) => r.status)`);
      await tab.send('Page.reload');
      await shows(`document.querySelectorAll('.nav-item').length > 5`);
      const menu = await tab.run(`[...document.querySelectorAll('.nav-item')].map((a) => a.lastChild.textContent)`);
      const groups = await tab.run(`[...document.querySelectorAll('.nav-group h4')].map((h) => h.textContent)`);
      assert.ok(menu.includes(words[0]) && menu.includes(words[1]), menu.join());
      assert.ok(!menu.includes(words[2]) && !menu.includes(words[3]), menu.join());
      assert.ok(!groups.includes(words[4]), 'a heading over nothing');
      await tab.run(`document.querySelector('.jump-btn').click()`);
      await shows(`!!document.querySelector('.palette')`);
      assert.ok(!(await tab.run(`document.querySelector('.palette').innerText`)).includes(words[2]), 'the quick jump offers it');
      await tab.run(`document.querySelector('.overlay')?.click(); location.hash = '#/settings'`);
      await shows(`!!document.querySelector('main .err, main .card') && location.hash === '#/settings'`);
      assert.ok((await tab.run(`document.querySelector('main').innerText`)).length > 10, 'the page says nothing');
    }
  } finally { await browser.close(); }
});
