// The rest of the look at the pages on a phone (the review of 2026-12-24,
// queue 152: T5, T6, T9, T11-T14), in a real browser. Skipped where there is none.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { browserPath, openBrowser } from '../helpers/browser.js';
import { createUser } from '../helpers/users.js';
import { hostFor, answers } from '../helpers/mock.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
const PHONE = { width: 375, height: 812, deviceScaleFactor: 2, mobile: true };
const WIDE = { width: 1366, height: 768, deviceScaleFactor: 1, mobile: false };
const OPERATOR = 'Phone-Rest-Pass-1';
let srv, browser, root, id, site;
const call = (method, url, body) => http(srv.base, method, url, { token: root, body });

before(async () => {
  if (skip) return;
  [srv, browser] = await Promise.all([startServer({ MONITOR_INTERVAL_MS: '1000' }), openBrowser()]);
  root = await adminToken(srv.base);
  site = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  id = (await call('POST', '/api/devices', { name: 'rest-gw', host: '10.84.0.1', enabled: false, siteId: site, username: 'admin', password: 'Stored-Pass-1' })).body.id;
  await call('PUT', `/api/devices/${id}`, { name: 'rest-gw', host: hostFor(id, 84, answers), enabled: true, password: 'Stored-Pass-1' });
  createUser(srv, { username: 'rest-viewer', password: OPERATOR, role: 'viewer', sites: ['HQ'] });
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online' || null, 20000, 300);
});
after(async () => { await browser?.close(); await srv?.stop(); });

async function open(size, lang = 'ru', username = 'admin', password = TEST_ADMIN_PASSWORD) {
  const tab = await browser.tab();
  const run = (x) => tab.run(x);
  const shows = (what) => waitFor(() => run(what).catch(() => false), 20000);
  await tab.send('Emulation.setDeviceMetricsOverride', size);
  await tab.send('Emulation.setTimezoneOverride', { timezoneId: 'Asia/Tokyo' }); // far from UTC, and no summer time
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await shows('document.readyState === "complete"');
  await run(`localStorage.clear(); localStorage.setItem('mayak.lang', '${lang}'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: '${username}', password: ${JSON.stringify(password)}, session: 'cookie' }) }).then((r) => r.status)`);
  await tab.send('Page.reload');
  await shows(`!!document.querySelector('main h1')`);
  return { run, shows, size, go: async (hash, ready) => { await run(`location.hash = ${JSON.stringify(hash)}`); await shows(ready); },
    resize: (s) => tab.send('Emulation.setDeviceMetricsOverride', s),
    shot: async (name) => { if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/${name}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); } };
}
const texts = (sel) => `[...document.querySelectorAll(${JSON.stringify(sel)})].filter((x) => x.checkVisibility()).map((x) => (x.innerText || x.value).trim())`;
const small = (sel, least) => `[...document.querySelectorAll(${JSON.stringify(sel)})].filter((x) => x.checkVisibility()).map((x) => { const r = x.getBoundingClientRect(); return [(x.innerText || x.type || x.tagName).trim(), Math.round(r.width), Math.round(r.height)]; }).filter(([, w, h]) => h < ${least} || w < ${least})`;

test('T5, T13: one button of a device on a phone, the rest behind "More"; a computer has them all', { skip, timeout: 90000 }, async () => {
  const [phone, wide, viewer] = await Promise.all([open(PHONE), open(WIDE), open(PHONE, 'ru', 'rest-viewer', OPERATOR)]);
  for (const p of [phone, wide, viewer]) await p.go(`#/devices/${id}`, `document.querySelectorAll('.secnav a').length > 1`);
  const row = '.page-head .folded > button';
  assert.deepEqual(await phone.run(texts(row)), ['Проверить подключение', 'Ещё']);
  const high = await phone.run(`document.querySelector('.page-head .folded').offsetHeight`);
  assert.ok(high <= 48, `the buttons take ${high} px`);
  await phone.shot('t5-closed');
  await phone.run(`document.querySelector('.folded .more').click()`);
  const all = await phone.run(texts(row));
  for (const b of ['Изменить', 'Создать похожее', 'Удалить']) assert.ok(all.includes(b), `${b}: ${all}`);
  assert.equal(await phone.run(`document.querySelector('.folded .more').getAttribute('aria-expanded')`), 'true');
  assert.ok(await phone.run('document.scrollingElement.scrollWidth <= innerWidth + 1'));
  await phone.shot('t5-open');
  await phone.run(`document.querySelector('.folded .more').click()`);
  assert.equal((await phone.run(texts(row))).length, 2);
  const there = await wide.run(texts(row));
  assert.ok(there.includes('Удалить') && there.includes('Создать похожее') && !there.includes('Ещё'), there.join());
  assert.deepEqual(await viewer.run(texts('.page-head .folded > *')), [], 'a viewer has nothing to open');
});

test('T6: on a phone the map begins high; its buttons are in "View", and work there', { skip, timeout: 120000 }, async () => {
  const [phone, wide] = await Promise.all([open(PHONE), open(WIDE)]);
  const map = `#/topology?site=${site}&view=map`;
  for (const p of [phone, wide]) await p.go(map, `!!document.querySelector('.topo-wrap svg.topology .topo-node')`);
  const top = await phone.run(`Math.round(document.querySelector('.topo-wrap').getBoundingClientRect().top + scrollY - (document.querySelector('.demo-strip')?.offsetHeight || 0))`);
  await phone.shot('t6-closed');
  assert.ok(top < 400, `the map begins at ${top} of 812`);
  const read = `[...document.querySelectorAll('.topo-more .btn')].find((b) => b.textContent === 'Прочитать сейчас')`;
  assert.equal(await phone.run(`${read}.checkVisibility()`), false);
  await phone.run(`document.querySelector('.topo-view summary').click()`);
  assert.equal(await phone.run(`${read}.checkVisibility()`), true);
  assert.ok((await phone.run(texts('.topo-more .btn'))).includes('Печать'));
  const box = await phone.run(`(() => { const r = document.querySelector('.topo-view-in').getBoundingClientRect(); return [r.left >= 0, r.right <= innerWidth + 1]; })()`);
  assert.deepEqual(box, [true, true]);
  await phone.shot('t6-open');
  await phone.run(`document.querySelector('.topo-more .btn').click()`); // everything connected
  await phone.shows(`!document.querySelector('.topo-view').open`);
  // as a list, there is nothing about the drawing: the buttons are still there
  await phone.go(`#/topology?site=${site}&view=list`, `!!document.querySelector('.topo-dev')`);
  assert.equal(await phone.run(`document.querySelector('.topo-view').checkVisibility()`), true);
  // a computer: beside the search and in the head of the page, as before; the same after a turn
  const before = await wide.run(texts('.topo-tools .btn, .page-head .btn'));
  assert.ok(before.includes('Прочитать сейчас') && before.includes('Печать'), before.join());
  await wide.resize(PHONE);
  await wide.shows(`!${read}.checkVisibility()`);
  await wide.resize(WIDE);
  await wide.shows(`${read}.checkVisibility()`);
  assert.deepEqual(await wide.run(texts('.topo-tools .btn, .page-head .btn')), before);
  await wide.shot('t6-wide');
  await phone.go('#/topology?site=sites', `!!document.querySelector('.topo-wrap svg.topology')`);
  await phone.run(`document.querySelector('.topo-view summary').click()`);
  assert.deepEqual(await phone.run(texts('.topo-more .btn')), ['На стену', 'Печать']);
});

test('T9: tabs, ranges and ticks are big enough for a finger', { skip, timeout: 90000 }, async () => {
  const phone = await open(PHONE);
  const old = (await call('GET', '/api/devices')).body.find((d) => d.status === 'online' && d.name === 'hq-gw').id; // with a history
  await phone.go(`#/devices/${old}`, `document.querySelectorAll('.secnav a').length > 5`);
  await phone.shows(`document.querySelectorAll('.secnav a[data-to=metrics]').length === 1`);
  assert.deepEqual(await phone.run(small('.secnav a, .page-head .btn', 40)), []);
  await phone.run(`document.querySelector('.secnav a[data-to=metrics]').click()`);
  assert.deepEqual(await phone.run(small('.chart-tabs button', 36)), []);
  await phone.shot('t9-metrics');
  await phone.go('#/logs', `!!document.querySelector('.filters-btn')`);
  await phone.run(`document.querySelector('.filters-btn').click()`);
  assert.deepEqual(await phone.run(small('input[type=checkbox]', 22)), []);
  await phone.shot('t9-logs');
  await phone.go('#/devices', `document.querySelectorAll('.device-list tbody tr').length > 3`);
  assert.deepEqual(await phone.run(small('input[type=checkbox]', 22)), []);
  await phone.shot('t9-devices');
});

test('T11: times are the reader\'s own, on every page that had UTC', { skip, timeout: 120000 }, async () => {
  const until = await call('POST', `/api/devices/${id}/pause`, { seconds: 3600 });
  assert.equal(until.status, 200, until.text);
  const wide = await open(WIDE);
  const utc = (await call('GET', `/api/devices/${id}`)).body.paused_until;
  const local = await wide.run(`new Date(${JSON.stringify(utc.replace(' ', 'T'))} + 'Z').toLocaleString()`);
  await wide.go(`#/devices/${id}`, `!!document.querySelector('.page-head .badge')`);
  assert.equal(await wide.run(`document.querySelector('.page-head .badge').title`), `На паузе до ${local}`);
  await call('POST', `/api/devices/${id}/resume`);
  await waitFor(async () => (await call('GET', `/api/devices/${id}`)).body.status === 'online' || null, 20000, 300);
  await wide.go(`#/vlans/${id}`, `/прочитано/.test(document.querySelector('main').innerText)`);
  const read = await wide.run(`document.querySelector('.page-head').innerText.match(/прочитано (.*)/)[1]`);
  const hour = await wide.run(`new Date().toLocaleString()`);
  assert.equal(read.split(':')[0], hour.split(':')[0], `${read}; now it is ${hour}`);
  for (const page of [`#/devices/${id}`, `#/vlans/${id}`, '#/security', '#/settings', '#/sites', '#/upgrades', '#/activity']) {
    await wide.go('#/find', `document.querySelector('main h1')`);
    await wide.go(page, `document.querySelector('main').innerText.length > 200 && !document.querySelector('main > .spinner')`);
    assert.doesNotMatch(await wide.run(`[document.querySelector('main').innerText, ...[...document.querySelectorAll('main [title]')].map((x) => x.title)].join('\\n').replace(/[^\\n]*(00:00 UTC|cron)[^\\n]*/g, '')`), /\d UTC/, page);
  }
  // the day of the filter is the reader's: what just happened is "today" there
  const today = await wide.run(`(() => { const d = new Date(); return [d.getFullYear(), String(d.getMonth() + 1).padStart(2, '0'), String(d.getDate()).padStart(2, '0')].join('-'); })()`);
  await wide.run(`(() => { const [from, to] = document.querySelectorAll('main input[type=date]'); from.value = to.value = '${today}'; to.dispatchEvent(new Event('change')); })()`);
  await wide.shows(`document.querySelector('main table').innerText.includes('device-resume')`);
});

for (const [lang, size] of [['ru', PHONE], ['uk', PHONE], ['ru', WIDE], ['uk', WIDE]]) {
  test(`T12: the hint in a field fits it: ${lang}, ${size.width} px`, { skip, timeout: 90000 }, async () => {
    const p = await open(size, lang);
    const cut = [];
    const look = async (where) => {
      cut.push(...(await p.run(`[...document.querySelectorAll('main input[placeholder]')].filter((x) => x.checkVisibility() && x.placeholder).map((x) => { const s = getComputedStyle(x), c = document.createElement('canvas').getContext('2d'); c.font = s.font; return [x.placeholder, Math.ceil(c.measureText(x.placeholder).width), Math.floor(x.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight))]; }).filter(([, need, has]) => need > has)`)).map((x) => [where, ...x]));
    };
    await p.go('#/logs', `!!document.querySelector('.log-filters')`);
    await p.run(`document.querySelector('.filters-btn').click()`);
    await look('logs');
    await p.go('#/devices', `!!document.querySelector('.device-list')`);
    await look('devices');
    await p.go('#/activity', `!!document.querySelector('main table')`);
    await look('activity');
    await p.go('#/topology?site=all&view=map', `!!document.querySelector('.topo-search')`);
    await look('map');
    const poe = (await call('GET', '/api/devices')).body;
    for (const d of poe) if ((await call('GET', `/api/devices/${d.id}`)).body.poe) { await p.go(`#/devices/${d.id}`, `!!document.querySelector('main input[type=number]')`); await look('poe'); break; }
    assert.deepEqual(cut, []);
  });
}

test('T14: the axis of small values has five different marks', { skip, timeout: 60000 }, async () => {
  const p = await open(WIDE);
  const marks = (values) => p.run(`import('/js/chart.js').then(({ lineChart }) => new Promise((done) => {
    const box = document.createElement('div'); box.style.width = '600px'; document.body.append(box);
    box.append(lineChart(${JSON.stringify(values)}.map((value, i) => ({ ts: '2026-12-24 1' + i + ':00:00', value })), { unit: '%', gapMs: 1e8 }));
    setTimeout(() => { done([...box.querySelectorAll('text')].map((x) => x.textContent)); box.remove(); }, 300);
  }))`);
  assert.deepEqual(await marks([0.2, 0.4, 0.3]), ['0.0%', '0.3%', '0.5%', '0.8%', '1.0%']);
  assert.deepEqual(await marks([2, 3]), ['0.0%', '0.8%', '1.5%', '2.3%', '3.0%']);
  assert.deepEqual(await marks([10, 40]), ['0%', '10%', '20%', '30%', '40%']);
});
