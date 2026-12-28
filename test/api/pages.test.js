// Every page in a real browser (queue 120): opened in Russian, at the size of
// a desktop and of a phone, with the demo fleet. It draws without an error in
// the console or from the server, says nothing in English that has a Russian
// text, shows no "undefined", and does not run off the side of the screen.
// Nothing is put on a page as the word "null", and the button that checks the
// firewalls is pressed, too (its answers are drawn later than the page).
// Skipped where there is no Edge or Chrome (MAYAK_BROWSER names another one).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { startServer, http, adminToken, waitFor, ROOT, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
// the addresses of the pages, as the program knows them: a new page without
// an example here is a failure, not a page nobody opens
const EXAMPLES = { '/backups/sheet': () => ['#/backups/sheet'], '/upgrades/by-hand': () => ['#/upgrades/by-hand'], '/vlans/(\\d+)': (id) => [`#/vlans/${id}`], '/devices/(\\d+)(?:\\?s=([a-z]+))?': (id) => [`#/devices/${id}`], '(?:/(\\d{4}-\\d\\d)?)?': () => ['#/report'] };
const app = fs.readFileSync(path.join(ROOT, 'public/js/app.js'), 'utf8');
const pagesOf = (id) => [...app.slice(app.indexOf('const routes = ['), app.indexOf('// Pull to refresh')).matchAll(/\{ re: \/\^(.+?)\$(?:\|.*?)?\/, id/g)]
  .map((m) => m[1].replaceAll('\\/', '/'))
  .flatMap((re) => {
    const special = Object.keys(EXAMPLES).find((k) => re.includes(k.replaceAll('\\/', '/')));
    if (special) return EXAMPLES[special](id);
    const plain = re.replace(/\(\?:.*\)\?$/, '');
    assert.match(plain, /^#\/[a-z-]*$/, `no example of the page ${re}`);
    return [plain];
  });

let srv;
let browser;
let device;
before(async () => {
  if (skip) return;
  [srv, browser] = await Promise.all([startServer({ MONITOR_INTERVAL_MS: '5000' }), openBrowser()]);
  const token = await adminToken(srv.base);
  const list = await waitFor(async () => {
    const all = (await http(srv.base, 'GET', '/api/devices', { token })).body;
    return all.every((d) => d.status !== 'unknown' || !d.enabled) ? all : null;
  }, 60000);
  device = list.find((d) => d.status === 'online' && d.role === 'gateway') || list.find((d) => d.status === 'online');
});
after(async () => { await browser?.close(); await srv?.stop(); });

// what is wrong with the words on the page; runs in the browser
async function words() {
  const { DICT } = await import('/js/i18n.js');
  const bad = [];
  const data = 'pre, code, .mono, option, script, style, svg title';
  const names = ['switch', 'full']; // a tag of the demo fleet, a group of RouterOS: not Mayak's words
  const look = (text, where) => {
    const s = text.trim();
    if (!s) return;
    if (/\b(undefined|NaN|\[object \w+\])|^null$/.test(s)) bad.push(`${where}: "${s}"`);
    if (Object.hasOwn(DICT, s) && DICT[s][0] !== s && !names.includes(s)) bad.push(`${where}: "${s}" is in English`);
    else if (/^[A-Z][a-z]+(?:[ ,]+[a-z]+){3,}/.test(s) && !/[а-яё]/i.test(s)) bad.push(`${where}: "${s.slice(0, 100)}" is in English`);
  };
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const p = walk.currentNode.parentElement;
    if (p && !p.closest(data) && p.getClientRects().length) look(walk.currentNode.nodeValue || '', p.tagName.toLowerCase());
  }
  for (const e of document.body.querySelectorAll('[title], [placeholder], [aria-label]')) {
    for (const a of ['title', 'placeholder', 'aria-label']) look(e.getAttribute(a) || '', `${e.tagName.toLowerCase()} ${a}`);
  }
  return [...new Set(bad)];
}

async function openPages(size) {
  const tab = await browser.tab();
  await tab.send('Emulation.setDeviceMetricsOverride', size);
  if (size.mobile) await tab.send('Emulation.setTouchEmulationEnabled', { enabled: true });
  const open = new Set();
  let quiet = performance.now();
  let wrong = [];
  tab.on(({ method, params: p }) => {
    if (method === 'Network.requestWillBeSent') open.add(p.requestId);
    if (method === 'Network.loadingFinished' || method === 'Network.loadingFailed') open.delete(p.requestId);
    if (method.startsWith('Network.')) quiet = performance.now();
    if (method === 'Network.responseReceived' && p.response.status >= 400) wrong.push(`${p.response.status} from ${p.response.url.replace(srv.base, '')}`);
    if (method === 'Runtime.exceptionThrown') wrong.push(`error: ${p.exceptionDetails.exception?.description || p.exceptionDetails.text}`);
    if (method === 'Runtime.consoleAPICalled' && ['error', 'warning', 'assert'].includes(p.type)) wrong.push(`console: ${p.args.map((a) => a.value ?? a.description).join(' ')}`);
    if (method === 'Log.entryAdded' && p.entry.level === 'error' && p.entry.source !== 'network') wrong.push(`log: ${p.entry.text}`);
  });
  const settle = async () => {
    const until = performance.now() + 20000;
    quiet = performance.now();
    while (performance.now() - quiet < 300 || open.size) {
      if (performance.now() > until) { wrong.push('still loading after 20 s'); return; }
      await sleep(50);
    }
  };
  await tab.send('Page.addScriptToEvaluateOnNewDocument', { source: `for (const k of ['append', 'prepend', 'before', 'after', 'replaceChildren', 'replaceWith']) {
    const was = Element.prototype[k];
    Element.prototype[k] = function (...a) { if (a.some((x) => x == null)) console.error('nothing given to ' + k + ', drawn as a word', new Error().stack); return was.apply(this, a); };
  }` });
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await settle();
  wrong = []; // not signed in yet: the refusal of the session is as it should be
  const status = await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then(async (r) => { await r.text(); return r.status; })`);
  assert.equal(status, 200);
  open.clear();
  await tab.send('Page.reload');
  await settle();
  const report = [];
  for (const page of pagesOf(device.id)) {
    wrong = [];
    await tab.run(`location.hash = ${JSON.stringify(page)}`);
    await settle();
    const seen = await tab.run(`({ text: (document.querySelector('main')?.innerText || '').length, wide: document.scrollingElement.scrollWidth - innerWidth, hash: location.hash })`);
    if (seen.hash !== page) wrong.push(`went to ${seen.hash}`);
    if (seen.text < 20) wrong.push('nothing on it');
    if (seen.wide > 1) wrong.push(`${seen.wide} px wider than the screen`);
    if (page === '#/security') {
      const pressed = await tab.run(`(() => { const b = [...document.querySelectorAll('button')].find((x) => x.textContent === 'Проверить файрволы'); b?.click(); return !!b; })()`);
      await settle();
      wrong = wrong.filter((w) => !/^409 from .*\/exposure$/.test(w)); // an SNMP-only device of the demo fleet: the page says so
      if (!pressed || !await tab.run(`/правило №\\d+ отбрасывает/.test(document.body.innerText)`)) wrong.push('the firewalls are not checked');
    }
    report.push(...[...wrong, ...await tab.run(`(${words})()`)].map((w) => `${page}  ${w}`));
  }
  return report;
}

test('queue 120: every page opens in Russian, whole and without an error', { skip, timeout: 180000, concurrency: true }, async (t) => {
  assert.ok(pagesOf(1).length >= 26, `the pages are not found in app.js: ${pagesOf(1)}`);
  await Promise.all([['desktop', { width: 1366, height: 768, deviceScaleFactor: 1, mobile: false }], ['phone', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true }]]
    .map(([name, size]) => t.test(name, async () => assert.deepEqual(await openPages(size), []))));
});
