// Queue 145-148 in a real browser: on a phone the log has its filters behind a
// button, the dashboard shows cards and the page of a device has tabs; the map
// has one button for how it is drawn, everywhere. A computer keeps what it had.
// In Russian and Ukrainian. Skipped where there is no Edge or Chrome.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
const PHONE = { width: 390, height: 844, deviceScaleFactor: 2, mobile: true };
const WIDE = { width: 1366, height: 768, deviceScaleFactor: 1, mobile: false };
let srv;
let browser;
let online;
let offline;
before(async () => {
  if (skip) return;
  [srv, browser] = await Promise.all([startServer({ MONITOR_INTERVAL_MS: '2000' }), openBrowser()]);
  const token = await adminToken(srv.base);
  const call = (method, url, body) => http(srv.base, method, url, { token, body });
  const made = await call('POST', '/api/devices', { name: 'gone-gw', host: '10.83.0.1', username: 'a', password: 'b', tags: ['sim-down-10.83.0.1'] });
  offline = made.body.id;
  const all = await waitFor(async () => { const l = (await call('GET', '/api/devices')).body; return l.every((d) => d.last_check || !d.enabled) ? l : null; }, 30000);
  online = all.find((d) => d.status === 'online' && d.name.includes('gw')).id;
});
after(async () => { await browser?.close(); await srv?.stop(); });

async function open(size, lang) {
  const tab = await browser.tab();
  await tab.send('Emulation.setDeviceMetricsOverride', size);
  const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000);
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await shows('document.readyState === "complete"');
  await tab.run(`localStorage.clear(); localStorage.setItem('mayak.lang', '${lang}'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
  await tab.send('Page.reload');
  await shows(`!!document.querySelector('main h1')`);
  return { tab, shows, run: (x) => tab.run(x), size,
    go: async (hash, ready) => { await tab.run(`location.hash = ${JSON.stringify(hash)}`); await shows(ready); },
    shot: async (name) => { if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/${name}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); } };
}
const seen = (sel) => `[...document.querySelectorAll(${JSON.stringify(sel)})].filter((x) => x.checkVisibility()).length`;
const fits = 'document.scrollingElement.scrollWidth <= innerWidth + 1';

for (const [lang, filters, how] of [['ru', 'Фильтры', 'Вид'], ['uk', 'Фільтри', 'Вигляд']]) {
  test(`${lang}: the log, the dashboard and the map on a phone and on a computer`, { skip, timeout: 120000 }, async () => {
    const [phone, wide] = await Promise.all([open(PHONE, lang), open(WIDE, lang)]);
    // 145
    for (const p of [phone, wide]) await p.go('#/logs', `!!document.querySelector('.log-filters')`);
    assert.equal(await phone.run(seen('.log-filters select, .log-filters input, .log-filters label')), 1, 'only the search');
    assert.equal(await phone.run(`document.querySelector('.filters-btn').textContent`), filters);
    await phone.shot(`logs-${lang}`);
    await phone.run(`document.querySelector('.filters-btn').click()`);
    assert.ok(await phone.run(seen('.log-filters select')) >= 4, 'the filters open');
    await phone.run(`(() => { const s = document.querySelectorAll('.log-filters select'); for (const x of [s[0], s[2]]) { x.selectedIndex = 1; x.dispatchEvent(new Event('change', { bubbles: true })); } })()`);
    assert.equal(await phone.run(`document.querySelector('.filters-btn').textContent`), `${filters}: 2`);
    await phone.shot(`logs-open-${lang}`);
    await phone.run(`document.querySelector('.filters-btn').click()`);
    assert.equal(await phone.run(seen('.log-filters select')), 0);
    assert.ok(await phone.run(fits), 'wider than the phone');
    assert.equal(await wide.run(seen('.filters-btn')), 0, 'the button is for the phone');
    assert.ok(await wide.run(seen('.log-filters select')) >= 4);

    // 147
    for (const p of [phone, wide]) await p.go('#/', `document.querySelectorAll('.device-list tr[data-id]').length > 5`);
    assert.equal(await phone.run(seen('.device-list thead')), 0);
    assert.equal(await wide.run(seen('.device-list thead')), 1);
    assert.ok(await phone.run(`(() => { const t = document.querySelector('.device-list'); return t.scrollWidth <= innerWidth && ${fits}; })()`), 'it still runs sideways');
    assert.ok(await phone.run(seen('.device-list tr.site-row')) >= 3, 'the sites above their devices');
    assert.equal(await phone.run(`getComputedStyle(document.querySelector('.device-list tr[data-id="${offline}"]')).borderLeftColor === getComputedStyle(document.querySelector('.device-list tr[data-id="${online}"]')).borderLeftColor`), false, 'the edge tells the status');
    await phone.run(`document.querySelector('.device-list').scrollIntoView()`);
    await phone.shot(`dashboard-${lang}`);

    // 146
    for (const p of [phone, wide]) {
      const at = p.size.mobile ? 'phone' : 'wide';
      await p.go('#/topology?site=all&view=map', `!!document.querySelector('.topo-view summary')`);
      assert.match(await p.run(`document.querySelector('.topo-view summary').textContent`), new RegExp(`^${how}`));
      assert.equal(await p.run(seen('.topo-looks')), 0, `${at}: the switches are behind the button`);
      await p.run(`document.querySelector('.topo-view summary').click()`);
      assert.equal(await p.run(seen('.topo-looks')), 1);
      const box = await p.run(`(() => { const r = document.querySelector('.topo-view-in').getBoundingClientRect(); return [r.left >= 0, r.right <= innerWidth + 1]; })()`);
      assert.deepEqual(box, [true, true], `${at}: off the screen`);
      await p.run(`document.querySelectorAll('.topo-looks .seg')[0].querySelectorAll('button')[1].click()`);
      assert.equal(await p.run(`JSON.parse(localStorage.getItem('mayak.map')).look`), 'icon', 'what is chosen is kept');
      await p.shot(`map-view-${at}-${lang}`);
      await p.run(`document.querySelector('main h1').dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))`);
      assert.equal(await p.run(seen('.topo-looks')), 0, 'a touch beside it closes it');
    }
    // a link to the wall screen, as it is kept in a bookmark
    await wide.go('#/topology?site=all&wall=1&view=map', `!!document.querySelector('.topo-stage.wall')`);
    assert.equal(await wide.run(`JSON.parse(localStorage.getItem('mayak.map')).look`), 'icon');
  });
}

test('148: the page of a device has tabs on a phone; its state on each; a link and the way back open the tab', { skip, timeout: 120000 }, async () => {
  const [phone, wide] = await Promise.all([open(PHONE, 'ru'), open(WIDE, 'ru')]);
  // as painted: a block that comes late is put into its tab in the frame that would
  // show it. A ResizeObserver is told after every requestAnimationFrame of a frame
  // and before the paint; asked at another moment, the page is caught halfway
  const sections = `new Promise((r) => { requestAnimationFrame(() => { const o = new ResizeObserver(() => { o.disconnect(); r([...document.querySelectorAll('main h2[data-sec]')].filter((x) => x.getClientRects().length).map((x) => x.dataset.sec)); }); o.observe(document.body); }); })`;
  const active = `document.querySelector('.secnav a.active')?.dataset.to`;
  await phone.go(`#/devices/${online}`, `document.querySelectorAll('.secnav a').length > 5`);
  await new Promise((r) => { setTimeout(r, 1500); }); // the blocks that load later
  assert.deepEqual(await phone.run(sections), [], 'the overview shows no other section');
  assert.equal(await phone.run(seen('.metric-cards')), 1);
  await phone.shot('device-overview');
  await phone.run(`document.querySelector('.secnav a[data-to=interfaces]').click()`);
  assert.deepEqual(await phone.run(sections), ['interfaces']);
  assert.equal(await phone.run(active), 'interfaces');
  assert.equal(await phone.run(seen('.metric-cards')), 0);
  assert.ok((await phone.run('location.hash')).endsWith('?s=interfaces'));
  assert.ok(await phone.run(fits));
  await phone.shot('device-interfaces');
  // every tab has something in it
  const names = await phone.run(`[...document.querySelectorAll('.secnav a')].map((a) => a.dataset.to)`);
  assert.deepEqual(names, await wideTabs(wide), 'a tab is missing, or one too many');
  for (const n of names) {
    await phone.run(`document.querySelector('.secnav a[data-to="${n}"]').click()`);
    assert.deepEqual(await phone.run(sections), n ? [n] : [], n);
    assert.ok(await phone.run(`document.querySelector('main').innerText.length`) > 150, `${n}: empty`);
  }
  // away and back: the tab that was open
  await phone.run(`document.querySelector('.secnav a[data-to=services]').click()`);
  await phone.go('#/sites', `!document.querySelector('.secnav')`);
  await phone.run('history.back()');
  await phone.shows(`${active} === 'services'`);
  assert.deepEqual(await phone.run(sections), ['services']);
  // a link to a section that loads late
  await phone.go('#/sites', `!document.querySelector('.secnav')`);
  await phone.go(`#/devices/${online}?s=logs`, `${active} === 'logs'`);
  assert.deepEqual(await phone.run(sections), ['logs']);

  // a device that is offline says so, and why, on each tab
  await phone.go(`#/devices/${offline}`, `document.querySelectorAll('.secnav a').length > 1 && document.querySelector('main').innerText.includes('Не в сети')`);
  await phone.shows(`!!document.querySelector('[data-always] .card')`);
  for (const n of await phone.run(`[...document.querySelectorAll('.secnav a')].map((a) => a.dataset.to)`)) {
    await phone.run(`document.querySelector('.secnav a[data-to="${n}"]').click()`);
    assert.equal(await phone.run(seen('.page-head .badge.offline')), 1, n);
    assert.equal(await phone.run(seen('[data-always] .card')), 1, n);
  }
  await phone.shot('device-offline');
  // turned on its side, wide enough: the whole page again
  await phone.tab.send('Emulation.setDeviceMetricsOverride', { ...PHONE, width: 1000, height: 390 });
  await phone.shows(`${sections}.then((x) => x.length > 3)`);
});

async function wideTabs(wide) { // on a computer the page is whole
  await wide.go(`#/devices/${online}`, `document.querySelectorAll('.secnav a').length > 5`);
  await new Promise((r) => { setTimeout(r, 1500); });
  const names = await wide.run(`[...document.querySelectorAll('.secnav a')].map((a) => a.dataset.to)`);
  assert.equal(await wide.run(seen('main h2[data-sec]')), names.length - 1, 'a section is hidden on a computer');
  await wide.run(`document.querySelector('.secnav a[data-to=interfaces]').click()`);
  assert.equal(await wide.run(seen('main h2[data-sec]')), names.length - 1);
  return names;
}
