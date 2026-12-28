// The network map in a real browser (queue 204, 205): it can be read when it is
// large, the sites have frames, a line tells about itself. Skipped where there
// is no Edge or Chrome.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, adminToken, http, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
let srv; let token; let browser; let tab; const wrong = [];
const run = (x) => tab.run(x);
const shows = (x) => waitFor(() => run(x).catch(() => false), 20000);
const shot = async (name) => { if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/${name}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); };
const size = (width, height, mobile = false) => tab.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile });
const mouse = (type, x, y, more = {}) => tab.send('Input.dispatchMouseEvent', { type, x, y, pointerType: 'mouse', ...more });

before(async () => {
  if (skip) return;
  [srv, browser] = await Promise.all([startServer({ MONITOR_INTERVAL_MS: '2000' }), openBrowser()]);
  token = await adminToken(srv.base);
  tab = await browser.tab();
  await tab.send('Page.enable');
  tab.on(({ method, params }) => { if (method === 'Page.javascriptDialogOpening' && params.type === 'beforeunload') { left++; tab.send('Page.handleJavaScriptDialog', { accept: true }); } });
  tab.on(({ method, params: p }) => { if (method === 'Runtime.exceptionThrown') wrong.push(p.exceptionDetails.exception?.description || p.exceptionDetails.text); });
  await size(1600, 950);
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await shows('document.readyState === "complete"');
  assert.equal(await run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`), 200);
  await tab.send('Page.reload');
  await shows(`!!document.querySelector('main h1')`);
  await run(`location.hash = '#/topology?site=all&view=map'`);
  await shows(`document.querySelectorAll('.topo-node').length > 5`);
});
after(async () => { await browser?.close(); await srv?.stop(); });

// the smallest name on the screen, in px, and how much of the map is used
const LOOK = `(() => { const svg = document.querySelector('.topo-node').ownerSVGElement; const far = svg.classList.contains('far'); const r = svg.getBoundingClientRect();
  const names = [...svg.querySelectorAll(far ? '.topo-far text:not(.sub)' : '.topo-title')].filter((x) => x.checkVisibility()); const b = [...svg.querySelectorAll('.topo-node .box')].map((x) => x.getBoundingClientRect());
  const span = (a, z) => Math.max(...b.map((x) => x[z])) - Math.min(...b.map((x) => x[a]));
  const under = [...svg.querySelectorAll('.topo-mid .sub')]; const size = (x) => parseFloat(getComputedStyle(x).fontSize) * x.getScreenCTM().a; const told = new Set(under.map((x) => x.closest('.topo-node').dataset.key)).size;
  const boxOf = (x) => x.closest('.topo-node').querySelector('.box').getBoundingClientRect(); const out = under.filter((x) => { const r = x.getBoundingClientRect(), q = boxOf(x); return r.right > q.right + 1 || r.bottom > q.bottom + 2 || r.top < q.top - 1; }).map((x) => x.textContent);
  return { told, sub: under.length ? Math.min(...under.map(size)) : null, out, labels: [...svg.querySelectorAll('.topo-label')].filter((x) => x.checkVisibility()).length, names: new Set(names.map((x) => x.closest('.topo-node').dataset.key)).size, px: Math.min(...names.map((x) => parseFloat(getComputedStyle(x).fontSize) * x.getScreenCTM().a)), used: Math.max(span('left', 'right') / r.width, span('top', 'bottom') / r.height) }; })()`;
// a map of n devices drawn by the same code, on a page of its own
const drawn = (n, look, down) => `(async () => { const m = await import('/js/mapdraw.js'); const keys = ['gw']; const links = []; const names = { gw: 'plant-gateway-main' };
  for (let i = 1; i < ${n}; i++) { const k = 'd' + i; keys.push(k); names[k] = 'plant-sw-hall-' + i; links.push({ a: i < 7 ? 'gw' : 'd' + (1 + i % 6), b: k }); }
  document.body.innerHTML = ''; const d = document.createElement('div'); d.className = 'topo-wrap'; d.style.cssText = 'width:' + (innerWidth - 20) + 'px;height:' + (innerHeight - 20) + 'px'; document.body.append(d);
  const map = m.createMap(d, { onPick() {}, onOpen() {}, onMove: null }); const tree = m.treeOf(keys, links); const how = { down: ${down}, look: '${look}', curve: false, ports: true };
  map.draw({ nodes: keys.map((k) => ({ key: k, title: names[k], lines: ['CRS', '192.0.2.1'], icon: 'switch', color: 'green' })), links: links.map((l) => ({ ...l, lines: [{ color: 'green', width: 2, tip: 'x' }] })) }, m.layoutTree(tree, { ...how, aspect: map.aspect() }), tree.parent, how);
  return ${LOOK}; })()`;

test('queue 204: the map of all sites: names that can be read, a frame round each site', { skip, timeout: 60000 }, async () => {
  for (const dir of [1, 0]) for (const look of [2, 1, 0]) {
    await run(`(() => { const seg = document.querySelectorAll('.topo-looks .seg'); seg[0].querySelectorAll('button')[${look}].click(); seg[1].querySelectorAll('button')[${dir}].click(); })()`);
    await new Promise((r) => setTimeout(r, 400));
    const x = await run(LOOK);
    assert.ok(x.px >= 10.95, `look ${look}, dir ${dir}: ${x.px} px`);
    assert.ok(x.used >= 0.6, `look ${look}, dir ${dir}: ${x.used} of the window`);
  }
  await shot('map-all');
  const frames = await run(`[...document.querySelectorAll('.topo-frame text')].map((x) => x.textContent)`);
  assert.ok(frames.length >= 3, frames.join());
  assert.ok(frames.some((x) => /на связи \d+ из \d+/.test(x)), frames.join());
});

test('queue 205: a line tells of itself beside the mouse and opens a panel; the panel of a device opens it too', { skip, timeout: 60000 }, async () => {
  const line = await run(`(() => { const all = [...document.querySelectorAll('.topo-link .hit[data-link]')].filter((x) => !x.dataset.end);
    for (const p of all) for (let i = 1; i < 20; i++) { const q = p.getPointAtLength(p.getTotalLength() * i / 20).matrixTransform(p.getScreenCTM()); if (document.elementFromPoint(q.x, q.y) === p) return { x: q.x, y: q.y, link: p.dataset.link }; } })()`);
  assert.ok(line, 'no line can be reached with the mouse');
  await mouse('mouseMoved', line.x, line.y); await mouse('mouseMoved', line.x, line.y + 0.4);
  await shows(`document.querySelector('.topo-tip:not([hidden])')?.textContent.includes('↔')`);
  await shot('map-tip');
  await mouse('mousePressed', line.x, line.y, { button: 'left', buttons: 1, clickCount: 1 });
  assert.equal(await run(`document.querySelector('.topo-tip').hidden`), true, 'a press hides the card');
  await mouse('mouseReleased', line.x, line.y, { button: 'left', clickCount: 1 });
  await shows(`document.querySelector('.topo-panel:not(.empty)')?.textContent.includes('Что с ней было')`);
  await shows(`/Обрывов с \\d|Не пропадала с \\d|Не работает; когда|не помнит/.test(document.querySelector('.topo-panel').textContent)`);
  assert.ok(await run(`document.querySelectorAll('.topo-panel .chart-tabs button').length`) >= 2, 'a day and a week');
  await run(`document.querySelectorAll('.topo-panel .chart-tabs button')[1].click()`);
  await shot('map-line');
  // from a device, with the keyboard: Enter on its box, then the button of a cable
  await run(`document.querySelector('.topo-node[data-key="' + ${JSON.stringify(line.link)}.split(' ')[0] + '"]').focus()`);
  await tab.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter' });
  await shows(`[...document.querySelectorAll('.topo-panel button')].some((b) => b.textContent === 'Трафик и история линии')`);
  await run(`[...document.querySelectorAll('.topo-panel button')].find((b) => b.textContent === 'Трафик и история линии').click()`);
  await shows(`document.querySelector('.topo-panel').textContent.includes('Что с ней было')`);
});

test('queue 204: the legend speaks of what is shown and stays closed once closed', { skip, timeout: 60000 }, async () => {
  const text = () => run(`document.querySelector('.topo-legend').textContent`);
  assert.doesNotMatch(await text(), /10–50%/);
  await run(`document.querySelectorAll('.topo-layers button')[1].click()`);
  await shows(`document.querySelector('.topo-legend').textContent.includes('10–50%')`);
  assert.doesNotMatch(await text(), /100M/);
  await run(`document.querySelector('.topo-legend summary').click()`);
  await shows(`JSON.parse(localStorage.getItem('mayak.map')).legend === false`);
  await run(`document.querySelectorAll('.topo-layers button')[0].click()`);
  assert.equal(await run(`document.querySelector('.topo-legend').open`), false);
});

test('queue 206: the layers and "only this" on the page', { skip, timeout: 60000 }, async () => {
  await size(1600, 950);
  await run(`window.old = true; localStorage.removeItem('mayak.map'); location.reload()`);
  await shows(`!window.old && document.querySelectorAll('.topo-node').length > 5`);
  const layer = (i) => run(`document.querySelectorAll('.topo-layers button')[${i}].click()`);
  const words = () => run(`[...document.querySelectorAll('.topo-node .topo-sub, .topo-legend')].map((x) => x.textContent).join('|')`);
  await layer(3);
  await shows(`[...document.querySelectorAll('.topo-layers select')][0].checkVisibility() && document.querySelector('.topo-legend').textContent.includes('VLAN обрывается')`);
  assert.match(await words(), /порты: ether/);
  await shot('map-vlan');
  await layer(4);
  await shows(`document.querySelector('.topo-legend').textContent.includes('dBm')`);
  assert.match(await words(), /клиентов: \d/);
  await shot('map-wifi');
  await layer(5);
  await shows(`document.querySelector('.topo-legend').textContent.includes('старая RouterOS')`);
  assert.match(await words(), /°C|RouterOS|всё в порядке/);
  await shot('map-health');
  await layer(0);
  const all = await run(`document.querySelectorAll('.topo-node').length`);
  const only = (v) => run(`(() => { const s = [...document.querySelectorAll('.topo-layers select')][1]; s.value = '${v}'; s.dispatchEvent(new Event('change')); return s.value; })()`);
  assert.equal(await only('role:ap'), 'role:ap');
  await shows(`document.querySelectorAll('.topo-node').length < ${all}`);
  assert.ok(await run(`[...document.querySelectorAll('.topo-node')].some((x) => x.textContent.includes('-gw'))`), 'the router before the access points stays');
  assert.ok(await run(`![...document.querySelectorAll('.topo-node')].some((x) => x.textContent.includes('-switch'))`));
  await only('');
  await shows(`document.querySelectorAll('.topo-node').length === ${all}`);
  assert.deepEqual(wrong, []);
});

// a page loaded anew: the old one must not answer for it
// how often the browser asked before leaving what is not saved
let left = 0;
const again = async (first = '') => { await run(`window.old = true; ${first}; location.reload()`); await shows(`!window.old && document.querySelectorAll('.topo-node').length > 5`); };
const press = (text) => run(`[...document.querySelectorAll('button, [role=menuitem]')].find((b) => b.checkVisibility() && b.textContent === '${text}').click()`);
const centre = (name) => run(`(() => { const r = [...document.querySelectorAll('.topo-node')].find((n) => n.textContent.includes('${name}')).querySelector('.box').getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
// the mouse reaches only what is in the window
const intoView = () => run(`document.querySelector('.topo-wrap').scrollIntoView({ block: 'end' })`);
async function pull(a, b) {
  await mouse('mousePressed', a.x, a.y, { button: 'left', buttons: 1, clickCount: 1 });
  for (const s of [0.3, 0.7, 1]) await mouse('mouseMoved', a.x + (b.x - a.x) * s, a.y + (b.y - a.y) * s, { button: 'left', buttons: 1 });
  await mouse('mouseReleased', b.x, b.y, { button: 'left', clickCount: 1 });
}

test('queue 207: boxes are chosen together, moved, put back and saved; captions too', { skip, timeout: 60000 }, async () => {
  await again(`localStorage.removeItem('mayak.map'); location.hash = '#/topology?site=all&view=map'`);
  await press('Расставить');
  await shows(`document.querySelector('.topo-arrange').checkVisibility()`);
  await intoView();
  const [a, b] = [await centre('south-ap-1'), await centre('south-ap-2')];
  await pull({ x: Math.min(a.x, b.x) - 92, y: Math.min(a.y, b.y) - 44 }, { x: Math.max(a.x, b.x) + 20, y: Math.max(a.y, b.y) + 20 });
  const chosen = await run(`document.querySelectorAll('.topo-node.chosen').length`);
  assert.ok(chosen >= 2, `chosen: ${chosen}`);
  await pull(a, { x: a.x + 60, y: a.y + 40 });
  const [a2, b2] = [await centre('south-ap-1'), await centre('south-ap-2')];
  assert.ok(a2.x - a.x > 20 && Math.abs((a2.x - a.x) - (b2.x - b.x)) < 1 && Math.abs((a2.y - a.y) - (b2.y - b.y)) < 1, 'both moved alike');
  await tab.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'z', code: 'KeyZ', modifiers: 2 });
  await new Promise((r) => setTimeout(r, 100));
  assert.ok(Math.abs((await centre('south-ap-1')).x - a.x) < 1, 'Ctrl+Z puts them back');
  await tab.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'y', code: 'KeyY', modifiers: 2 });
  await new Promise((r) => setTimeout(r, 100));
  assert.ok(Math.abs((await centre('south-ap-1')).x - a2.x) < 1, 'Ctrl+Y moves them again');
  await press('+ Подпись');
  await shows(`!!document.querySelector('dialog input, .modal input')`);
  await run(`(() => { const i = document.querySelector('dialog input, .modal input'); i.value = 'Цех 1'; i.form.requestSubmit(); })()`);
  await shows(`document.querySelector('.topo-note text')?.textContent === 'Цех 1'`);
  assert.ok(await run(`document.querySelector('.topo-arrange').getBoundingClientRect().height < 120`), 'the buttons stand in rows');
  assert.ok(await run(`(() => { const r = document.querySelector('.topo-note text').getBoundingClientRect(); return [...document.querySelectorAll('.topo-node .box')].every((b) => { const q = b.getBoundingClientRect(); return q.right <= r.left || q.left >= r.right || q.bottom <= r.top || q.top >= r.bottom; }); })()`), 'the caption is not under a box');
  await shot('map-arrange');
  await press('Сохранить для всех');
  await shows(`document.body.textContent.includes('Сохранено')`);
  await press('Готово');
  await again();
  await shows(`document.querySelector('.topo-note text')?.textContent === 'Цех 1'`);
});

test('queue 207: the map as a file: without addresses unless asked for', { skip, timeout: 60000 }, async () => {
  await run(`window.saved = []; URL.createObjectURL = (b) => { window.saved.push(b); return 'data:,'; }; HTMLAnchorElement.prototype.click = function () { window.savedAs = this.download; }; document.querySelector('.topo-view summary').click()`);
  const save = async (kind) => { const n = await run('window.saved.length'); await press(kind); await shows(`window.saved.length > ${n}`); return run(`window.saved.at(-1).text()`); };
  const svg = await save('SVG');
  assert.match(svg, /^<svg[^>]+viewBox=/);
  assert.ok(svg.includes('hq-gw') && svg.includes('Цех 1') && svg.includes('RB5009'), 'the names and the captions');
  assert.doesNotMatch(svg, /\b\d+\.\d+\.\d+\.\d+\b|aria-label|data-key|class="/, 'no address, nothing hidden in it');
  assert.match(await run('window.savedAs'), /^mayak-.*\.svg$/);
  const drawio = await save('draw.io');
  assert.ok(drawio.includes('<mxfile') && drawio.includes('hq-gw'));
  assert.doesNotMatch(drawio, /\b\d+\.\d+\.\d+\.\d+\b/);
  await press('PNG').then(() => shows(`window.saved.at(-1).type === 'image/png' && window.saved.at(-1).size > 20000`));
  if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/export.png`, Buffer.from(await run(`window.saved.at(-1).arrayBuffer().then((b) => btoa(new Uint8Array(b).reduce((s, x) => s + String.fromCharCode(x), '')))`), 'base64'));
  await run(`[...document.querySelectorAll('.topo-view-in label')].find((l) => l.textContent.includes('с адресами')).querySelector('input').click()`);
  assert.match(await save('SVG'), /\b\d+\.\d+\.\d+\.\d+\b/);
  await run(`document.querySelector('.topo-view').open = false`);
});

test('queue 208: the menu of the right button and the small map', { skip, timeout: 60000 }, async () => {
  await intoView();
  const at = await centre('hq-switch');
  await mouse('mousePressed', at.x, at.y, { button: 'right', buttons: 2, clickCount: 1 }); await mouse('mouseReleased', at.x, at.y, { button: 'right', clickCount: 1 });
  await shows(`!!document.querySelector('.topo-menu')`);
  const items = await run(`[...document.querySelectorAll('.topo-menu > *')].map((x) => x.textContent)`);
  for (const x of ['Открыть устройство', 'Открыть WebFig', 'Скопировать адрес', 'Скопировать команду для WinBox', 'Скрыть с карты']) assert.ok(items.includes(x), `${x}: ${items.join()}`);
  assert.match(await run(`[...document.querySelectorAll('.topo-menu a')].find((x) => x.textContent === 'Открыть WebFig').outerHTML`), /href="https:\/\/[\d.]+\/"[^>]*noopener/);
  await shot('map-menu');
  await tab.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape' });
  assert.equal(await run(`!!document.querySelector('.topo-menu')`), false);
  assert.equal(await run(`document.querySelector('.topo-mini')?.checkVisibility() || false`), false, 'the whole map is seen: no small one');
  await run(`[...Array(4)].forEach(() => document.querySelector('.topo-zoom button').click())`);
  await shows(`document.querySelector('.topo-mini').checkVisibility()`);
  assert.ok(await run(`document.querySelectorAll('.topo-mini .b').length`) > 10);
  const before = await run(`document.querySelector('svg.topology').getAttribute('viewBox')`);
  const r = await run(`(() => { const r = document.querySelector('.topo-mini').getBoundingClientRect(); return { x: r.x + 12, y: r.y + 12 }; })()`);
  await mouse('mousePressed', r.x, r.y, { button: 'left', buttons: 1, clickCount: 1 }); await mouse('mouseReleased', r.x, r.y, { button: 'left', clickCount: 1 });
  assert.notEqual(await run(`document.querySelector('svg.topology').getAttribute('viewBox')`), before);
  await shot('map-mini');
  assert.deepEqual(wrong, []);
});

test('queue 209: the map of the sites: a tunnel tells of itself, the main site, places by hand, zooming in opens a site', { skip, timeout: 60000 }, async () => {
  await run(`location.hash = '#/topology?site=sites'`);
  await shows(`document.querySelectorAll('.topo-node').length >= 3 && document.querySelectorAll('.hit').length >= 1 && !!document.querySelector('.topo-main select')`);
  await run(`document.querySelector('.hit').dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, pointerId: 1, clientX: 5, clientY: 5 }))`);
  await run(`document.querySelector('svg.topology').dispatchEvent(new PointerEvent('pointerup', { bubbles: true, pointerId: 1, clientX: 5, clientY: 5 }))`);
  await shows(`document.querySelector('.topo-panel:not(.empty)')?.textContent.includes('↔')`);
  assert.match(await run(`document.querySelector('.topo-panel').textContent`), /30 дней|не сообщает/);
  assert.doesNotMatch(await run(`document.querySelector('.topo-panel').textContent`), /Не пропадала ни разу/, 'remembered for a minute only: no word of 30 days');
  await shot('map-sites');
  await run(`document.querySelector('.topo-panel button[aria-label], .topo-panel .close')?.click()`);
  const names = await run(`[...document.querySelectorAll('.topo-main option')].slice(1).map((x) => x.value)`);
  await run(`(() => { const s = document.querySelector('.topo-main select'); s.value = '${names.at(-1)}'; s.dispatchEvent(new Event('change')); })()`);
  const top = await run(`[...document.querySelectorAll('.topo-node')].map((x) => [x.dataset.key, x.getBoundingClientRect().top]).sort((a, b) => a[1] - b[1])[0][0]`);
  assert.equal(top, names.at(-1), 'the main site is at the top');
  await press('Сохранить для всех');
  await shows(`document.body.textContent.includes('Сохранено')`);
  const box = await run(`(() => { document.querySelector('.topo-wrap').scrollIntoView({ block: 'end' }); const r = document.querySelector('.topo-node[data-key="${names.at(-1)}"] .box').getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
  for (let i = 0; i < 12 && await run(`location.hash.includes('site=sites')`); i++) { await mouse('mouseWheel', box.x, box.y, { deltaX: 0, deltaY: -120 }); await new Promise((r) => setTimeout(r, 60)); }
  await shows(`location.hash.includes('site=${names.at(-1).slice(5)}')`);
  assert.deepEqual(wrong, []);
});

test('queue 210: what the independent check found', { skip, timeout: 60000 }, async () => {
  // the map is read every 30 s; here every second
  const { identifier } = await tab.send('Page.addScriptToEvaluateOnNewDocument', { source: 'const every = window.setInterval; window.setInterval = (f, ms, ...a) => every(f, ms === 30000 ? 1000 : ms, ...a);' });
  await again(`localStorage.removeItem('mayak.map'); location.hash = '#/topology?site=all&view=map'`);
  await tab.send('Page.removeScriptToEvaluateOnNewDocument', { identifier });
  // 1: with a line open and another time chosen the map goes on being read
  await run(`(() => { const h = [...document.querySelectorAll('.hit')].find((x) => !x.dataset.end); const o = { bubbles: true, pointerId: 1, clientX: 5, clientY: 5 }; h.dispatchEvent(new PointerEvent('pointerdown', o)); h.ownerSVGElement.dispatchEvent(new PointerEvent('pointerup', o)); })()`);
  await shows(`document.querySelectorAll('.topo-panel .chart-tabs button').length >= 3`);
  await run(`document.querySelectorAll('.topo-panel .chart-tabs button')[2].click()`);
  await run(`window.asked = 0; window.fetch = ((f) => (u, ...a) => { if (/api\\/topology(\\?|$)/.test(String(u))) window.asked++; return f(u, ...a); })(window.fetch)`);
  await shows(`window.asked >= 2`);
  assert.equal(await run(`document.querySelectorAll('.topo-panel .chart-tabs button')[2].getAttribute('aria-pressed')`), 'true', 'the chosen time stays');
  // 11: what was moved is not thrown away unasked
  await intoView();
  const a = await centre('hq-cap-1');
  await pull(a, { x: a.x + 40, y: a.y + 30 });
  await run(`document.querySelectorAll('.topo-looks .seg')[1].querySelectorAll('button')[1].click()`);
  await shows(`document.body.textContent.includes('не сохранены')`);
  await press('Отмена');
  await run(`document.querySelector('.sidebar a[href="#/"]')?.click()`);
  await shows(`document.body.textContent.includes('не сохранены')`);
  await press('Отмена');
  assert.match(await run('location.hash'), /topology/);
  // 7: with a part of the map shown nothing is placed
  await run(`(() => { const s = document.querySelector('select[aria-label="Показать только это"]'); s.value = [...s.options].map((o) => o.value).find((v) => v.startsWith('role:')); s.dispatchEvent(new Event('change')); })()`);
  await shows(`![...document.querySelectorAll('button')].some((b) => b.textContent === 'Расставить' && b.checkVisibility())`);
  // 3: whose ports were not read is not told to be well
  await run(`window.fetch = ((f) => async (u, ...a) => { const r = await f(u, ...a); return /topology.things/.test(String(u)) ? new Response(JSON.stringify({ devices: [], groups: [], minutes: 10, keepDays: 30 }), { headers: { 'Content-Type': 'application/json' } }) : r; })(window.fetch)`);
  await press('Здоровье');
  await shows(`document.querySelector('.topo-legend').textContent.includes('порты не проверены') && !!document.querySelector('.topo-node') && ![...document.querySelectorAll('.topo-node')].some((n) => n.textContent.includes('всё в порядке'))`);
  await shot('map-health-unread');
  // a reload: the browser asks
  const asked = left;
  await again();
  assert.equal(left, asked + 1);
  // 13: a chosen box is hidden, then the arrow keys
  await press('Расставить');
  await intoView();
  const p1 = await centre('hq-cap-1'); const p2 = await centre('hq-switch');
  await pull({ x: Math.min(p1.x, p2.x) - 100, y: Math.min(p1.y, p2.y) - 44 }, { x: p1.x + 10, y: p1.y + 10 });
  const many = await run(`document.querySelectorAll('.topo-node.chosen').length`);
  assert.ok(many >= 2, `chosen: ${many}`);
  await run(`(() => { const h = document.querySelector('.topo-node.chosen [data-act="hide"]'); const o = { bubbles: true, pointerId: 1, clientX: 5, clientY: 5 }; h.dispatchEvent(new PointerEvent('pointerdown', o)); h.ownerSVGElement.dispatchEvent(new PointerEvent('pointerup', o)); })()`);
  await shows(`document.querySelectorAll('.topo-node.chosen').length < ${many}`);
  await run(`document.querySelector('.topo-wrap svg').focus()`);
  await tab.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'ArrowRight', code: 'ArrowRight' });
  await again();
  // 6: captions are saved with the places of all boxes
  const layout = async () => (await http(srv.base, 'GET', '/api/topology?dir=down', { token })).body;
  await http(srv.base, 'DELETE', '/api/topology/layout?dir=down', { token });
  await again(`localStorage.clear(); localStorage.setItem('mayak.lang', 'ru')`);
  assert.deepEqual((await layout()).layout, {});
  await press('Расставить');
  await press('+ Подпись');
  await shows(`!!document.querySelector('dialog input, .modal input')`);
  await run(`(() => { const i = document.querySelector('dialog input, .modal input'); i.value = 'Склад'; i.form.requestSubmit(); })()`);
  await shows(`[...document.querySelectorAll('.topo-note text')].some((n) => n.textContent === 'Склад')`);
  await press('Сохранить для всех');
  await shows(`document.body.textContent.includes('Сохранено')`);
  const kept = await layout();
  assert.ok(kept.notes.some((n) => n.text === 'Склад') && kept.nodes.every((n) => kept.layout[n.key]), JSON.stringify(kept.layout));
  // back to the automatic places: the captions go too
  await press('Готово');
  await press('Сбросить раскладку');
  await shows(`document.body.textContent.includes('вместе с подписями')`);
  await press('Забыть');
  await shows(`!document.querySelector('.topo-note text')`);
  assert.deepEqual([(await layout()).layout, (await layout()).notes], [{}, []]);
  assert.deepEqual(wrong, []);
});

test('queue 208: on a phone the map is at the top and its buttons in one row under it', { skip, timeout: 60000 }, async () => {
  await size(375, 812, true);
  await again(`location.hash = '#/topology?site=all&view=map'`);
  const at = await run(`(() => { const r = (s) => { const b = document.querySelector(s).getBoundingClientRect(); return { top: b.top, bottom: b.bottom, height: b.height }; }; return { map: r('.topo-wrap'), bar: r('.topo-stage .topo-bar'), nav: r('.bottom-bar'), demo: r('.main').top, wide: document.documentElement.scrollWidth }; })()`);
  assert.ok(at.map.top < 240, `the map begins at ${at.map.top} px`); // it was 519 px
  assert.ok(at.map.height > 400, `${at.map.height} px high`);
  assert.ok(at.bar.top >= at.map.bottom && at.bar.height < 60 && at.bar.bottom <= at.nav.top, JSON.stringify(at));
  assert.equal(at.wide, 375, 'nothing runs off the side');
  const clash = await run(`(() => { const z = [...document.querySelectorAll('.topo-zoom button')].map((x) => x.getBoundingClientRect()); return [...document.querySelectorAll('.topo-node .box')].filter((x) => { const b = x.getBoundingClientRect(); return z.some((q) => q.left < b.right && b.left < q.right && q.top < b.bottom && b.top < q.bottom); }).length; })()`);
  assert.equal(clash, 0, 'the buttons of the zoom cover a device');
  await shot('map-phone');
  await size(1600, 950);
  await again();
  assert.deepEqual(wrong, []);
});

// the owner's laptop, 2026-12-27: with all 17 devices in sight there were only
// their names, and the rest came back when half of the map was out of sight
// (the map has so much of a laptop's screen: 1207 x 550 px)
test('the whole map on a laptop tells the model and the address too, not only the names', { skip, timeout: 60000 }, async () => {
  for (const [w, h, lines] of [[1230, 560, 2], [1000, 440, 1]]) {
    await size(w, h);
    for (const [look, down] of [['card', true], ['face', true], ['card', false]]) {
      const x = await run(drawn(17, look, down)); const said = `${look} ${down ? 'down' : 'right'} ${w}: ${JSON.stringify(x)}`;
      assert.ok(x.names === 17 && x.px >= 10.95 && x.used >= 0.6, said);
      if (look !== 'card' || !down) continue;
      assert.ok(x.told === 17 && x.sub >= 9.9, said);
      assert.deepEqual(x.out, [], said);
      const shown = await run(`Math.min(...[...document.querySelectorAll('.topo-node')].map((n) => n.querySelectorAll('.topo-mid .sub').length))`);
      assert.ok(shown >= lines, `${lines} lines under each name: ${shown}, ${said}`);
    }
  }
  await size(1600, 950);
});

test('queue 204: 30 and 60 devices can be read too', { skip, timeout: 60000 }, async () => {
  assert.deepEqual(wrong, [], 'errors on the page of the map');
  for (const [w, h, mobile] of [[1600, 950, false], [375, 812, true]]) {
    await size(w, h, mobile);
    for (const n of [30, 60]) for (const look of ['card', 'icon', 'face']) for (const down of [true, false]) {
      const x = await run(drawn(n, look, down)); const said = `${n} ${look} ${down ? 'down' : 'right'} ${w}: ${JSON.stringify(x)}`;
      assert.equal(x.names, n, said);
      assert.ok(x.px >= 10.95 && x.used >= 0.6, said);
    }
  }
});
