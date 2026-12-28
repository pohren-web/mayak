// The list of what is to be done (queue 173, SPEC M3.9): the most pressing
// first, nothing that is acknowledged, a part that is refused left out; and
// the page as an admin and as a viewer see it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { todoOf, longOffline } from '../../public/js/todo.js';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

test('queue 173: what goes into the list, and in which order', () => {
  assert.deepEqual(todoOf({}), []);
  const gw = { id: 1, name: 'gw' };
  const list = todoOf({
    dashboard: { attentionDevices: [], silentLogs: [{ deviceId: 2, device: 'sw' }], slowUplinks: [] },
    security: { flagged: [], openIPv6: [{ ...gw, verdict: 'unclear' }], openDNS: [{ ...gw, verdict: 'open', noLink: true }, { id: 3, name: 'ap', verdict: 'open' }],
      certificates: [{ id: 1, device: 'gw', daysLeft: -2 }, { id: 1, device: 'gw', daysLeft: 9 }, { id: 2, device: 'sw', daysLeft: 0 }],
      patchGap: [], oldVPN: [{ ...gw, service: 'vpn-pptp' }, { ...gw, service: 'vpn-l2tp', left: 3 }, { id: 2, name: 'sw', service: 'vpn-pptp', left: 0, off: true }, { ...gw, service: 'vpn-pptp', left: 0 }], missedUplinks: [], accounts: null,
      openServices: [{ ...gw, service: 'ssh', verdict: 'open' }, { ...gw, service: 'www', verdict: 'closed' }, { id: 2, name: 'sw', service: 'ssh', verdict: 'open', noLink: true }, { id: 3, name: 'ap', service: 'ssh' }, { id: 4, name: 'inner', service: 'ssh', verdict: 'inside' }] },
    ids: { offenders: [{ active: true, confirmed: false, state: 'listed', routers: [gw] }, { active: true, confirmed: true, state: 'blocked', routers: [gw] }], vpn: [{ ...gw, names: 1 }] },
    backups: [{ deviceId: 1, name: 'gw', state: 'ok' }, { deviceId: 2, name: 'sw', state: 'overdue' }, { deviceId: 3, name: 'ap', state: 'unscheduled' }],
    ready: [{ deviceId: 1, name: 'gw', state: 'noted' }, { deviceId: 2, name: 'sw', state: 'changed' }],
    changes: null,
    hardening: [{ deviceId: 1, device: 'gw', items: [{ id: 'ntp', acked: true }] }, { deviceId: 2, device: 'sw', items: [{ id: 'ntp', acked: true }, { id: 'upnp', acked: false }] }],
    upgrades: { devices: [{ ...gw, state: 'behind', acked: true }, { id: 2, name: 'sw', state: 'behind' }] },
  });
  assert.deepEqual(list.map((x) => `${x.level} ${x.id} ${x.n} ${x.routers.map((r) => r.name)}`), [
    '1 open-dns 1 ap', '1 services-reached 1 gw', '1 certs-ended 1 gw', '1 backups 1 sw',
    '2 old-vpn 3 gw', '2 old-vpn-off 1 sw', '2 open-services 2 sw,ap', '2 silent-logs 1 sw', '2 certs-soon 2 gw,sw', '2 restore 1 sw',
    '3 improve 1 sw', '3 upgrades 1 sw']);
});

test('queue 203: a router that has not answered for more than three days is in the list', () => {
  const at = Date.parse('2026-12-26T12:00:00Z');
  const devices = [{ id: 1, name: 'gone', status: 'offline', last_seen: '2026-12-11 13:45:04' }, { id: 2, name: 'weekend', status: 'offline', last_seen: '2026-12-24 16:00:00' },
    { id: 3, name: 'fine', status: 'online', last_seen: '2026-12-11 13:45:04' }, { id: 4, name: 'never', status: 'offline', last_seen: null }];
  const dashboard = { grouped: [{ devices: devices.slice(0, 2) }, { devices: devices.slice(2) }] };
  assert.deepEqual(longOffline(dashboard, at).map((d) => d.name), ['gone']);
  assert.deepEqual(longOffline(null, at), []);
  assert.deepEqual(todoOf({ dashboard: { longOffline: longOffline(dashboard, at) } }), [{ level: 2, id: 'offline', n: 1, routers: [{ id: 1, name: 'gone' }] }]);
});

let srv; let root;
before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  const call = (method, url, body) => http(srv.base, method, url, { token: root, body });
  const site = (await call('POST', '/api/sites', { name: 'HQ' })).body.id;
  const made = await call('POST', '/api/devices', { name: 'todo-gw', host: '10.92.0.1', enabled: false, siteId: site, tags: [], username: 'admin', password: 'Stored-Pass-1' });
  const id = made.body.id;
  assert.equal((await call('PUT', `/api/devices/${id}`, { name: 'todo-gw', host: hostFor(id, 92, writable), enabled: true, tags: ['sim-open-dns', 'sim-pptp', 'sim-second-isp'], password: 'Stored-Pass-1' })).status, 200);
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online', 20000, 200);
  assert.ok((await call('POST', `/api/devices/${id}/backup`)).body.complete);
  // a router Mayak never saved (queue 201): the list looked for a field the server does not send
  const bare = (await call('POST', '/api/devices', { name: 'todo-new', host: '10.92.0.2', enabled: false, siteId: site, tags: [], username: 'mayak-ro', password: 'Stored-Pass-1' })).body.id;
  assert.equal((await call('PUT', `/api/devices/${bare}`, { name: 'todo-new', host: hostFor(bare, 92, writable), enabled: true, tags: ['sim-flagged', 'sim-accounts'], password: 'Stored-Pass-1' })).status, 200);
  await waitFor(async () => (await call('GET', `/api/devices/${bare}`)).body.status === 'online', 20000, 200);
  await waitFor(async () => (await call('GET', '/api/security')).body.accounts.length > 0 || null, 20000, 200);
  createUser(srv, { username: 'todo-view', password: 'View-Pass-1234', role: 'viewer' });
});
after(() => srv?.stop());

test('queue 173: the page, for an admin on a phone and for a viewer', { timeout: 90000, skip: browserPath() ? false : 'no browser' }, async () => {
  const browser = await openBrowser();
  try {
    const open = async (username, password) => {
      const tab = await browser.tab();
      await tab.send('Emulation.setDeviceMetricsOverride', { width: 375, height: 812, deviceScaleFactor: 2, mobile: true });
      await tab.send('Page.navigate', { url: `${srv.base}/` });
      await waitFor(async () => (await tab.run('document.readyState === "complete"')) || null, 15000, 200);
      await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: ${JSON.stringify(username)}, password: ${JSON.stringify(password)}, session: 'cookie' }) }).then((r) => r.status)`);
      await tab.run(`location.hash = '#/todo'`);
      await tab.send('Page.reload');
      await waitFor(async () => (await tab.run(`!!document.querySelector('[data-todo]')`)) || null, 20000, 200);
      return { tab, ids: await tab.run(`[...document.querySelectorAll('[data-todo]')].map((x) => x.dataset.todo)`) };
    };
    const admin = await open('admin', TEST_ADMIN_PASSWORD);
    assert.equal(admin.ids[0], 'flagged');
    // from what the server really sends, not from a made-up answer
    for (const x of ['flagged', 'open-dns', 'backups', 'certs-ended', 'missed-uplinks', 'accounts', 'restore', 'improve']) assert.ok(admin.ids.includes(x), `${x} in ${admin.ids}`);
    assert.match(await admin.tab.run(`document.querySelector('[data-level="1"]').innerText`), /DNS роутера отвечает интернету[\s\S]*todo-gw/);
    assert.match(await admin.tab.run(`document.querySelector('[data-todo=backups]').innerText`), /Нет свежей копии[\s\S]*1[\s\S]*todo-new/);
    assert.equal(await admin.tab.run(`document.querySelectorAll('#app .err').length`), 0);
    assert.ok(await admin.tab.run(`document.scrollingElement.scrollWidth <= innerWidth + 1`), 'wider than the phone');
    // each line leads to its place, not to the top of a long page (queue 177)
    const links = await admin.tab.run(`[...document.querySelectorAll('[data-todo]')].map((x) => [x.dataset.todo, x.querySelector('a').getAttribute('href')])`);
    for (const [id, href] of links.filter(([, h]) => h.split('/').length > 2)) {
      await admin.tab.run(`location.hash = ${JSON.stringify(href)}`);
      const part = href.split('/').at(-1);
      const at = await waitFor(async () => admin.tab.run(`(() => { const x = document.querySelector('#${part}, [data-part="${part}"]'); if (!x) return null; const r = x.getBoundingClientRect(); return r.top < innerHeight && r.bottom > 0 && x.open !== false; })()`), 15000, 200).catch(() => false);
      assert.ok(at, `${id}: ${href} is not brought up`);
    }
    assert.ok(links.some(([, h]) => h === '#/reference/hardening') && links.some(([, h]) => h === '#/backups/restore'));
    if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/todo.png`, Buffer.from((await admin.tab.send('Page.captureScreenshot')).data, 'base64'));
    const viewer = await open('todo-view', 'View-Pass-1234');
    assert.ok(viewer.ids.includes('certs-ended') && !viewer.ids.includes('improve') && !viewer.ids.includes('restore'), String(viewer.ids));
    assert.equal(await viewer.tab.run(`document.querySelectorAll('#app .err').length`), 0, 'what a role may not see is not an error');
  } finally { await browser.close(); }
});
