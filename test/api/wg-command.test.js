// Queue 190, 191 on the simulator: an installation that only reads gives a new
// WireGuard client as a command to paste: nothing goes to the router, the
// private key is in the answer and nowhere else; a router without WireGuard
// gets the commands to begin with; and the way there from the old VPN.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, login, waitFor, storedInClear, TEST_ADMIN_PASSWORD } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

let srv; let root;
const id = {};
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const offer = async (dev) => (await call('GET', `/api/devices/${id[dev]}/wireguard/offer`)).body;
const good = { interface: 'wg-home', name: 'Anna "phone" $1', address4: '10.99.0.4', address6: '', endpoint: 'vpn.example.com:13231', networks: '10.0.0.0/8' };
const ask = (body, token, dev = 'wg-gw') => call('POST', `/api/devices/${id[dev]}/wireguard/command`, { ...good, ...body }, token);

before(async () => {
  srv = await startServer({ READ_ONLY: 'true', MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  for (const [name, tags] of [['wg-gw', ['sim-wireguard']], ['wg-none', ['sim-no-wireguard', 'sim-pptp', 'sim-no-wan']]]) {
    const made = await call('POST', '/api/devices', { name, host: '10.95.0.1', enabled: false, siteId: hq, tags, username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    id[name] = made.body.id;
    assert.equal((await call('PUT', `/api/devices/${id[name]}`, { name, host: hostFor(id[name], 95, writable), enabled: true, tags, password: 'Stored-Pass-1' })).status, 200);
  }
  await waitFor(async () => (await call('GET', '/api/devices')).body.filter((d) => d.name.startsWith('wg-')).every((d) => d.status === 'online') || null, 20000, 300);
});
after(() => srv.stop());

test('queue 190: the client as a command; the router is not touched', async () => {
  const rows = async () => (await call('GET', `/api/devices/${id['wg-gw']}/config/wireguard?fresh=1`)).body.tables[0].rows;
  const were = JSON.stringify(await rows());
  assert.equal((await call('POST', `/api/devices/${id['wg-gw']}/wireguard/clients`, { ...good, confirm: true })).status, 403, 'the writing way stays shut');
  const r = await ask({});
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.command, `/interface wireguard peers add interface="wg-home" public-key="${r.body.publicKey}" allowed-address=10.99.0.4/32 comment="Anna \\"phone\\" \\$1"`);
  assert.match(r.body.config, /^\[Interface\]\nPrivateKey = \S{44}\nAddress = 10\.99\.0\.4\/32\n/);
  assert.match(r.body.qr, /^data:image\/png;base64,/);
  assert.equal(r.headers.get('cache-control'), 'no-store');
  const key = /PrivateKey = (\S+)/.exec(r.body.config)[1];
  assert.ok(!r.body.command.includes(key));
  assert.equal(JSON.stringify(await rows()), were, 'the peers of the router');
  // the address given out is not offered to the next person, pasted or not
  assert.equal((await offer('wg-gw')).interfaces[0].address4, '10.99.0.5');
  const log = await call('GET', '/api/activity');
  assert.ok(log.body.some((x) => x.action === 'wireguard-client' && x.target === 'wg-gw' && /nothing was sent to the router$/.test(x.detail)), log.text);
  for (const text of [log.text, srv.output(), JSON.stringify(await offer('wg-gw'))]) assert.ok(!text.includes(key), 'the private key is somewhere else too');
  assert.equal(await storedInClear(srv.dataDir, key), false, 'the private key is on the disk');
});

test('queue 190: refusals, and who may', async () => {
  for (const [body, status] of [[{ address4: '10.99.0.2' }, 409], [{ interface: 'nope' }, 409], [{ name: '' }, 400], [{ confirm: 'x' }, 400], [{ runAs: { username: 'a', password: 'b' } }, 400]]) {
    const r = await ask(body);
    assert.equal(r.status, status, r.text);
    assert.equal(r.body.config, undefined);
  }
  createUser(srv, { username: 'wgc-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  createUser(srv, { username: 'wgc-north', password: 'North-Pass-12345', role: 'operator', sites: ['BRANCH-NORTH'] });
  for (const [name, pass] of [['wgc-viewer', 'Viewer-Pass-1234'], ['wgc-north', 'North-Pass-12345']]) {
    assert.equal((await ask({}, (await login(srv.base, name, pass)).accessToken)).status, 403, name);
  }
  const key = (await call('POST', '/api/keys', { name: 'wgc-key', role: 'admin' })).body.key;
  assert.equal((await http(srv.base, 'POST', `/api/devices/${id['wg-gw']}/wireguard/command`, { headers: { 'X-API-Key': key }, body: good })).status, 403);
});

test('queue 191: a router without WireGuard: a network no router has, and the commands', async () => {
  assert.equal((await offer('wg-gw')).setup, undefined);
  const o = await offer('wg-none');
  assert.deepEqual(o.interfaces, []);
  const used = (await Promise.all((await call('GET', '/api/devices')).body.map(async (d) => (await call('GET', `/api/devices/${d.id}`)).body.interfaces || []))).flat().flatMap((i) => i.addresses || []);
  assert.ok(used.includes('10.99.0.1/24'), 'the simulated WireGuard has the first one');
  assert.equal(o.setup.network, '10.99.1.0/24');
  assert.match(o.setup.command, /^\/interface wireguard add name=wg-people listen-port=13231 [^\n]*\n\/ip address add address=10\.99\.1\.1\/24 interface=wg-people\n:if /);
});

test('queue 190: from a person on the old VPN to the command', { skip: browserPath() ? false : 'no Edge or Chrome on this computer', timeout: 90000 }, async () => {
  assert.ok((await call('POST', `/api/devices/${id['wg-none']}/backup`)).body.complete);
  const browser = await openBrowser();
  try {
    const tab = await browser.tab();
    const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000);
    const press = async (text, where) => { const find = `[...document.querySelectorAll('${where} button')].find((b) => b.textContent === ${JSON.stringify(text)})`; await shows(`!!${find}`); await tab.run(`${find}.click()`); };
    const shot = async (name) => { if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/${name}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); };
    await tab.send('Page.navigate', { url: `${srv.base}/` });
    await shows('document.readyState === "complete"');
    await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
    await tab.run(`location.hash = '#/security'`);
    await tab.send('Page.reload');
    await press('Кто…', '#old-vpn');
    await press('WireGuard…', '.modal');
    await shows(`/ещё не настроен WireGuard[\\s\\S]*wg-people/.test([...document.querySelectorAll('.modal')].at(-1).innerText)`);
    await shot('wg-setup');
    await tab.run(`location.hash = '#/devices/${id['wg-gw']}'`);
    await tab.send('Page.reload');
    await shows(`!!document.querySelector('[data-area=wireguard]')`);
    await tab.run(`document.querySelector('[data-area=wireguard]').click()`);
    await press('Добавить клиента…', 'body');
    await shows(`!!document.querySelector('form.modal input')`);
    await tab.run(`document.querySelector('form.modal input').value = 'Кассир'`);
    await press('Продолжить', '.modal');
    await shows(`!!document.querySelector('.modal img')?.naturalWidth`);
    const text = await tab.run(`document.querySelector('.modal').innerText`);
    assert.match(text, /Клиент Кассир готов[\s\S]*Вставьте это в терминал[\s\S]*peers add interface="wg-home"[\s\S]*Маяк роутер не менял[\s\S]*Передайте настройку человеку/);
    await shot('wg-command');
  } finally { await browser.close(); }
});
