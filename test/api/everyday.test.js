// Everyday tasks of an admin who is no programmer (queue 141): why a device is
// red is said in words, and an empty installation says where to begin. The
// pages are gone through in a real browser, as in pages.test.js.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { startServer, http, adminToken, ROOT, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

globalThis.document ??= { documentElement: {} };
globalThis.localStorage ??= { getItem: () => null, setItem() {} };
const { setLang } = await import(new URL('../../public/js/i18n.js', import.meta.url));
const { whyNot, whyText } = await import(new URL('../../public/js/why.js', import.meta.url));

const ssh = { method: 'ssh', host: '192.0.2.7', ssh_port: 22, api_port: 443, snmp_port: 161, username: 'mayak-ro' };
const rest = { ...ssh, method: 'rest' };
const snmp = { ...ssh, method: 'snmp' };

test('queue 141: the errors of a poll are told in words, with what to look at', () => {
  // as Go says them on Windows and on Linux
  const cases = [
    [ssh, 'offline', 'dial tcp 192.0.2.7:22: connectex: No connection could be made because the target machine actively refused it.', /port 22 is closed/],
    [ssh, 'offline', 'dial tcp 192.0.2.7:22: connect: connection refused', /port 22 is closed/],
    [ssh, 'offline', 'dial tcp 192.0.2.7:22: i/o timeout', /^No answer from 192\.0\.2\.7, port 22/],
    [ssh, 'offline', 'dial tcp 192.0.2.7:22: connectex: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond.', /^No answer/],
    [ssh, 'offline', 'timeout', /^No answer/],
    [ssh, 'offline', 'dial tcp 192.0.2.7:22: connect: no route to host', /no way to 192\.0\.2\.7/],
    [ssh, 'offline', 'dial tcp 192.0.2.7:22: connectex: A socket operation was attempted to an unreachable network.', /no way to/],
    [{ ...ssh, host: 'gw.example' }, 'offline', 'dial tcp: lookup gw.example: no such host', /name gw\.example is not found/],
    [ssh, 'offline', 'ssh: handshake failed: read tcp 127.0.0.1:54215->192.0.2.7:22: i/o timeout', /breaks off before the sign-in/],
    [ssh, 'offline', 'ssh: handshake failed: EOF', /breaks off before the sign-in/],
    [rest, 'offline', 'Get "https://192.0.2.7:443/rest/system/resource": http: server gave HTTP response to HTTPS client', /port 443, but it is not the REST service/],
    [snmp, 'offline', 'no SNMP answer: request timeout (after 1 retries)', /over SNMP.*wrong community/],
    [ssh, 'auth-failed', 'authentication failed', /does not let this account in/],
    [ssh, 'credentials-unreadable', 'the stored password cannot be decrypted (was the encryption key changed?)', /key file of Mayak/],
    [ssh, 'not-accessible', 'unexpected /system resource output: resource as-value: 0 items', /not as a router with RouterOS 7/],
    [ssh, 'unknown', 'demo device: never contacted in live mode', /demo device/i],
  ];
  for (const [d, status, error, what] of cases) {
    const why = whyNot({ ...d, status, last_error: error });
    assert.match(why?.what || '', what, error);
    assert.ok(why.todo.length > 0, error);
  }
  // the address tried is the one named, also when it is the second one
  assert.match(whyNot({ ...ssh, status: 'offline', last_error: 'dial tcp 198.51.100.9:2222: i/o timeout' }).what, /198\.51\.100\.9, port 2222/);
  // nothing known: the error itself is what is said, never a guess
  assert.equal(whyNot({ ...ssh, status: 'offline', last_error: 'something new' }), null);
  assert.equal(whyText({ ...ssh, status: 'offline' }, 'something new', 'offline'), 'Failed: something new');
  assert.equal(whyNot({ ...ssh, status: 'online', last_error: 'dial tcp 192.0.2.7:22: i/o timeout' }), null);
  setLang('ru');
  try {
    const text = whyText({ ...ssh, status: 'offline' }, 'dial tcp 192.0.2.7:22: connect: connection refused', 'offline');
    assert.match(text, /^По адресу 192\.0\.2\.7 устройство есть, но порт 22 на нём закрыт\.\n\n1\. /);
    assert.match(text, /Дословно: dial tcp/);
  } finally { setLang('en'); }
});

test('queue 141: the commands in the device form are those of docs/ROUTER-ACCOUNTS.md, tested on a CHR', () => {
  const page = fs.readFileSync(path.join(ROOT, 'public/js/views/devices.js'), 'utf8');
  const group = /\/user group add name=mayak-ro policy=[\w,-]+/.exec(page)?.[0];
  assert.ok(group, 'the group in the form');
  assert.ok(fs.readFileSync(path.join(ROOT, 'docs/ROUTER-ACCOUNTS.md'), 'utf8').includes(`${group}\n`.trim()), group);
  assert.doesNotMatch(group, /write|sensitive|policy=.*\bpolicy\b/);
});

const skip = browserPath() ? false : 'no Edge or Chrome on this computer';
let srv;
let browser;
let closed; // a port of this computer where nothing listens
before(async () => {
  if (skip) return;
  const probe = net.createServer();
  await new Promise((r) => { probe.listen(0, '127.0.0.1', r); });
  closed = probe.address().port;
  await new Promise((r) => { probe.close(r); });
  [srv, browser] = await Promise.all([startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '10000' }), openBrowser()]);
});
after(async () => { await browser?.close(); await srv?.stop(); });

test('queue 141: from an empty installation to a router that does not answer', { skip, timeout: 90000 }, async () => {
  const token = await adminToken(srv.base);
  const tab = await browser.tab();
  await tab.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  const see = async (re, what) => {
    const until = performance.now() + 20000;
    let text = '';
    while (performance.now() < until) {
      text = await tab.run('document.body?.innerText || ""').catch(() => '');
      if (re.test(text)) return text;
      await sleep(100);
    }
    throw new Error(`${what}: ${re} is not on the page:\n${text}`);
  };
  const press = (label) => tab.run(`(() => { const all = [...([...document.querySelectorAll('.overlay')].at(-1) || document.querySelector('main')).querySelectorAll('button, a, summary')];
    const b = all.find((x) => x.textContent.trim() === ${JSON.stringify(label)}); if (!b) throw new Error('no button ' + ${JSON.stringify(label)}); b.click(); })()`);
  const fill = (label, value) => tab.run(`(() => { const f = [...document.querySelectorAll('.overlay .field')].find((x) => x.querySelector('label').textContent === ${JSON.stringify(label)}).querySelector('input, select');
    f.value = ${JSON.stringify(value)}; f.dispatchEvent(new Event('input')); f.dispatchEvent(new Event('change')); return f.value; })()`);

  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await see(/Mayak/, 'the sign-in page');
  await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.text())`);
  await tab.send('Page.reload');
  await see(/С чего начать/, 'the dashboard');
  await tab.run(`location.hash = '#/devices'`);
  await see(/Устройства[\s\S]*С чего начать/, 'the list');

  await press('Добавить устройство');
  await see(/На роутере ещё нет учётки/, 'the form');
  await press('Сохранить');
  await see(/нужны имя и адрес/, 'the refusal, in Russian');
  // the commands fill the account in, with a password of their own
  await press('На роутере ещё нет учётки? Команды для неё');
  await sleep(500);
  const made = await tab.run(`(() => { const m = [...document.querySelectorAll('.overlay')].at(-1); return { code: m.querySelector('textarea').value, pass: m.querySelector('input[type=password]').value }; })()`);
  assert.match(made.pass, /^[A-Za-z0-9]{16}$/);
  assert.ok(made.code.includes(`name="mayak-ro" group=mayak-ro address=`) && made.code.includes(`password="${made.pass}"`), made.code);
  await fill('Имя', 'Склад');
  await fill('Адрес / IP', '127.0.0.1');
  await fill('Порт', String(closed));
  await press('Сохранить');

  // its own page, and why it is red
  await see(new RegExp(`Склад[\\s\\S]*порт ${closed} на нём закрыт[\\s\\S]*служба ssh включена`), 'the page of the device');
  assert.match(await tab.run('location.hash'), /^#\/devices\/\d+$/);
  await press('Проверить подключение');
  await see(/Дословно: dial tcp/, 'the connection test');
  const [d] = (await http(srv.base, 'GET', '/api/devices', { token })).body;
  assert.equal(d.ssh_port, closed, 'the port of the form');

  // the number of the dashboard leads to the devices behind it
  await tab.run(`location.hash = '#/'`);
  await see(/Не в сети/, 'the dashboard with a device');
  await tab.run(`[...document.querySelectorAll('a.stat')].find((x) => x.textContent.includes('Не в сети')).click()`);
  await see(/Склад/, 'the list of what is offline');
  assert.equal(await tab.run('location.hash'), '#/devices?status=offline');
});
