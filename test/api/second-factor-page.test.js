// Account security in a real browser: two-factor sign-in is turned on with
// the password asked first (security check 2026-12-24, S1). Skipped where
// there is no Edge or Chrome.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startServer, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
let srv;
let browser;
before(async () => { if (!skip) [srv, browser] = await Promise.all([startServer(), openBrowser()]); });
after(async () => { await browser?.close(); await srv?.stop(); });

function totp(secret) {
  let bits = '';
  for (const c of secret) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0');
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = crypto.createHmac('sha1', Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))).update(msg).digest();
  return String((h.readUInt32BE(h[h.length - 1] & 0xf) & 0x7fffffff) % 1000000).padStart(6, '0');
}

test('S1: the page asks for the password, then shows the code to scan', { skip, timeout: 90000 }, async () => {
  createUser(srv, { username: 'page2fa', password: 'Page-Pass-1234', role: 'viewer' });
  const tab = await browser.tab();
  const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000);
  const click = (text) => tab.run(`[...document.querySelectorAll('.modal button')].find((b) => b.textContent === ${JSON.stringify(text)}).click()`);
  const type = (selector, value) => tab.run(`document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)}`);
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await shows('document.readyState === "complete"');
  await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'page2fa', password: 'Page-Pass-1234', session: 'cookie' }) }).then((r) => r.status)`);
  await tab.send('Page.reload');
  await shows(`!!document.querySelector('.avatar')`);
  await tab.run(`document.querySelector('.avatar').click()`);
  await shows(`[...document.querySelectorAll('.modal button')].some((b) => b.textContent === 'Включить…')`);
  await click('Включить…');
  await shows(`!!document.querySelector('.modal input[type=password]')`);
  assert.equal(await tab.run(`!!document.querySelector('.modal img')`), false, 'a code to scan before the password');
  await type('.modal input[type=password]', 'wrong');
  await click('Продолжить');
  await shows(`document.querySelector('.modal .err').textContent !== ''`);
  await type('.modal input[type=password]', 'Page-Pass-1234');
  await click('Продолжить');
  await shows(`!!document.querySelector('.modal img')`);
  const secret = (await tab.run(`document.querySelector('.modal .mono').textContent`)).replaceAll(' ', '');
  await type('.modal input[inputmode=numeric]', totp(secret));
  await click('Включить');
  await shows(`document.querySelectorAll('.modal pre').length === 1`);
  assert.equal((await tab.run(`document.querySelector('.modal pre').textContent`)).split('\n').length, 8, 'eight backup codes');
});
