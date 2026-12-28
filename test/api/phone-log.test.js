// The log on a phone (phone-pages review T1, T3): the text of a line is what one
// opens the page for, so it has the full width under the time, the device and the
// severity; nothing runs off the side. The two buttons at the foot of the menu are
// big enough for a finger. In a real browser; skipped where there is none.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { syslogPort, udpSend } from '../helpers/syslog.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
const LONG = `login failure for user phone-log from 198.51.100.77 via ssh, ${'said at length so that it takes more than one line '.repeat(3)}END`;
let srv;
let browser;
before(async () => {
  if (skip) return;
  const port = await syslogPort();
  [srv, browser] = await Promise.all([startServer({ SYSLOG_PORT: String(port), SYSLOG_SENDERS: 'any' }), openBrowser()]);
  const token = await adminToken(srv.base);
  await waitFor(async () => {
    await udpSend(port, `<28>Dec 24 12:00:00 gw-phone system,error,critical ${LONG}`);
    return (await http(srv.base, 'GET', '/api/logs?q=phone-log', { token })).body.rows?.length || null;
  }, 20000, 300);
});
after(async () => { await browser?.close(); await srv?.stop(); });

for (const [what, size] of [['a phone', { width: 375, height: 812, deviceScaleFactor: 2, mobile: true }], ['a computer', { width: 1366, height: 768, deviceScaleFactor: 1, mobile: false }]]) {
  test(`the text of a log line on ${what}`, { skip, timeout: 60000 }, async () => {
    const tab = await browser.tab();
    const run = (x) => tab.run(x);
    const shows = (x) => waitFor(() => run(x).catch(() => false), 20000);
    await tab.send('Emulation.setDeviceMetricsOverride', size);
    await tab.send('Page.navigate', { url: `${srv.base}/` });
    await shows('document.readyState === "complete"');
    await run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
    await tab.send('Page.reload');
    await shows(`!!document.querySelector('main h1')`);
    await run(`location.hash = '#/logs?q=phone-log'`);
    await shows(`!!document.querySelector('.log-lines .log-text')`);
    const line = await run(`(() => { const td = [...document.querySelectorAll('.log-text')].find((x) => x.textContent.includes('phone-log')); const r = td.getBoundingClientRect(), tr = td.parentElement.getBoundingClientRect(), time = td.parentElement.firstElementChild.getBoundingClientRect();
      return { text: td.textContent, left: r.left, right: r.right, width: r.width, row: tr.width, under: r.top >= time.bottom - 1, page: document.scrollingElement.scrollWidth, card: td.closest('.card').scrollWidth - td.closest('.card').clientWidth }; })()`);
    if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/log-${size.width}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64'));
    assert.match(line.text, /END$/);
    assert.ok(line.left >= 0 && line.right <= size.width && line.page <= size.width + 1 && line.card <= 1, JSON.stringify(line));
    assert.equal(line.under, size.mobile, 'under the rest on a phone, beside it on a computer');
    if (!size.mobile) return;
    assert.ok(line.width > line.row * 0.9, `the text has ${line.width} of ${line.row}`);
    await run(`document.body.classList.add('menu-open')`);
    await new Promise((r) => setTimeout(r, 300)); // the menu slides in; on its way a button may measure 39.99999
    const feet = await run(`[...document.querySelectorAll('.foot-act')].map((b) => { const r = b.getBoundingClientRect(); return [b.tagName, r.width, r.height]; })`);
    assert.equal(feet.length, 2);
    for (const [tag, w, h] of feet) assert.ok(tag === 'BUTTON' && w >= 40 && h >= 40, `${tag} ${w}x${h}`);
    if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/menu-${size.width}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64'));
  });
}
