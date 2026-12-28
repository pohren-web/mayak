// Queue 128 (SPEC M4.7) on the simulator: a new WireGuard client gets the next
// free addresses, its keys match, the router gets the public key only, and the
// private one is in the answer and nowhere else.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { startServer, http, adminToken, login, waitFor, storedInClear, TEST_ADMIN_PASSWORD, allowWrites } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, readOnly, writable } from '../helpers/mock.js';
import { browserPath, openBrowser } from '../helpers/browser.js';

let srv;
let root;
const id = {};
const call = (method, url, body, token = root) => http(srv.base, method, url, { token, body });
const offer = async (dev = 'wg-gw') => (await call('GET', `/api/devices/${id[dev]}/wireguard/offer`)).body;
const peers = async (dev = 'wg-gw') => (await call('GET', `/api/devices/${id[dev]}/config/wireguard?fresh=1`)).body.tables[0].rows;
const good = { interface: 'wg-home', name: 'Anna phone', address4: '10.99.0.4', address6: 'fd99::2', endpoint: 'vpn.example.com:13231', dns: '10.99.0.1', networks: '10.0.0.0/8, fd99::/64', confirm: true };
const add = (body, token, dev = 'wg-gw') => call('POST', `/api/devices/${id[dev]}/wireguard/clients`, { ...good, ...body }, token);
const line = (conf, key) => conf.match(new RegExp(`^${key} = (.*)$`, 'm'))?.[1];

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const hq = (await call('GET', '/api/sites')).body.find((s) => s.name === 'HQ').id;
  for (const [name, want] of [['wg-gw', writable], ['wg-ro', readOnly], ['wg-page', writable]]) {
    const made = await call('POST', '/api/devices', { name, host: '10.95.0.1', enabled: false, siteId: hq, tags: ['sim-wireguard'], username: 'admin', password: 'Stored-Pass-1' });
    await allowWrites(srv.base, root, made.body.id);
    const host = hostFor(made.body.id, 95, want);
    assert.equal((await call('PUT', `/api/devices/${made.body.id}`, { name, host, enabled: true, password: 'Stored-Pass-1' })).status, 200);
    id[name] = made.body.id;
  }
  await waitFor(async () => (await call('GET', '/api/devices')).body.filter((d) => d.name.startsWith('wg-')).every((d) => d.status === 'online') || null, 20000, 300);
});
after(() => srv.stop());

test('the offer: the next free addresses, the networks of the router, no private key', async () => {
  const r = await call('GET', `/api/devices/${id['wg-gw']}/wireguard/offer`);
  assert.equal(r.status, 200, r.text);
  const [i] = r.body.interfaces;
  assert.deepEqual([i.name, i.port, i.address4, i.address6, i.addresses], ['wg-home', 13231, '10.99.0.4', 'fd99::2', ['10.99.0.1/24', 'fd99::1/64']]);
  assert.ok(r.body.networks.includes('10.99.0.0/24') && r.body.networks.includes('fd99::/64') && !r.body.networks.some((n) => n.startsWith('198.')), r.text);
  assert.ok(!r.text.includes('never-shown'), 'a key of the router');
  assert.equal((await call('GET', `/api/devices/${id['wg-gw']}/config/wg-client`)).status, 404, 'no tab of its own');
});

test('a client is added; its private key is in this one answer and nowhere else', { timeout: 30000 }, async () => {
  const r = await add({});
  assert.equal(r.status, 200, r.text);
  const { config, qr, publicKey, fileName } = r.body;
  const key = line(config, 'PrivateKey');
  // the pair matches: the public key made from the private one
  const der = Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), Buffer.from(key, 'base64')]);
  const pub = crypto.createPublicKey(crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })).export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');
  assert.equal(pub, publicKey);
  assert.deepEqual(['Address', 'DNS', 'PublicKey', 'AllowedIPs', 'Endpoint', 'PersistentKeepalive'].map((k) => line(config, k)),
    ['10.99.0.4/32, fd99::2/128', '10.99.0.1', 'jfMJYG1rM8yai++Vc7abUN8bLSExdXvNJHteQZYyDnc=', '10.0.0.0/8, fd99::/64', 'vpn.example.com:13231', '25']);
  assert.match(qr, /^data:image\/png;base64,iVBORw0KGgo/);
  assert.equal(fileName, 'Anna-phone.conf');
  const mine = (await peers()).find((p) => p['public-key'] === publicKey);
  assert.deepEqual([mine['allowed-address'], mine.comment, mine.interface], ['10.99.0.4/32,fd99::2/128', 'Anna phone', 'wg-home']);
  // nowhere else
  const log = await call('GET', '/api/activity');
  assert.ok(log.body.some((x) => x.action === 'wireguard-client' && x.target === 'wg-gw' && x.detail === 'Anna phone on wg-home: added'), log.text);
  for (const [what, text] of [['the activity log', log.text], ['the server log', srv.output()], ['the peers', JSON.stringify(await peers())], ['the next offer', JSON.stringify(await offer())]]) {
    assert.ok(!text.includes(key), `the private key is in ${what}`);
  }
  assert.equal(await storedInClear(srv.dataDir, key), false, 'the private key is on the disk');
  // the next one gets the next address
  const [next] = (await offer()).interfaces;
  assert.deepEqual([next.address4, next.address6], ['10.99.0.5', 'fd99::3']);
  const second = await add({ name: 'Ноутбук бухгалтерии на втором этаже, для работы из дома'.padEnd(60, '.'), address4: next.address4, address6: '' });
  assert.equal(second.status, 200, second.text);
  assert.equal(line(second.body.config, 'Address'), '10.99.0.5/32');
  assert.notEqual(line(second.body.config, 'PrivateKey'), key);
});

test('what is not free or not right is refused, and nothing is added', async () => {
  const n = (await peers()).length;
  for (const [body, status, says] of [
    [{ name: 'x', address4: '10.99.0.2', address6: '' }, 409, 'another client has this address: 10.99.0.2'],
    [{ name: 'x', address4: '10.99.0.1', address6: '' }, 409, 'this is an address of the router itself: 10.99.0.1'],
    [{ name: 'x', address4: '10.99.0.255', address6: '' }, 409, 'this is the address of the network itself or its broadcast address: 10.99.0.255'],
    [{ name: 'x', address4: '10.98.0.9', address6: '' }, 409, 'the address is not in a network of this WireGuard interface: 10.98.0.9'],
    [{ name: 'PHONE', address4: '10.99.0.77' }, 409, 'a client with this name is there already'],
    [{ interface: 'nope' }, 409, 'the router has no such WireGuard interface'],
    [{ confirm: false, name: 'x' }, 400, /confirm/], [{ name: '' }, 400, /^name/], [{ name: 'a\nb' }, 400, /^name/], [{ name: 'я'.repeat(61) }, 400, /^name/], [{ address4: '', address6: '' }, 400, /needs an address/],
    [{ address4: 'fd99::9' }, 400, /IPv4/], [{ address6: '10.99.0.9' }, 400, /IPv6/], [{ endpoint: 'vpn' }, 400, /^endpoint/], [{ endpoint: 'a:1\nPostUp = calc' }, 400, /^endpoint/],
    [{ dns: 'one' }, 400, /^dns/], [{ networks: '' }, 400, /^networks/], [{ networks: '10.0.0.0/8\nPostUp = calc' }, 400, /^networks/], [{ keepalive: -1 }, 400, /^keepalive/],
  ]) {
    const r = await add(body);
    assert.equal(r.status, status, `${JSON.stringify(body)}: ${r.text}`);
    if (typeof says === 'string') assert.equal(r.body.error, says); else assert.match(r.body.error, says);
    assert.equal(r.body.config, undefined);
  }
  const ro = await add({ name: 'x', address4: '10.99.0.9' }, root, 'wg-ro');
  assert.equal(ro.status, 422, ro.text);
  assert.equal((await peers()).length, n);
});

test('who may: operators of the site, signed in', async () => {
  createUser(srv, { username: 'wg-viewer', password: 'Viewer-Pass-1234', role: 'viewer' });
  createUser(srv, { username: 'wg-north', password: 'North-Pass-12345', role: 'operator', sites: ['BRANCH-NORTH'] });
  for (const [name, pass] of [['wg-viewer', 'Viewer-Pass-1234'], ['wg-north', 'North-Pass-12345']]) {
    const token = (await login(srv.base, name, pass)).accessToken;
    assert.equal((await add({ name: 'x' }, token)).status, 403, name);
    assert.equal((await call('GET', `/api/devices/${id['wg-gw']}/wireguard/offer`, undefined, token)).status, 403, name);
  }
  const key = (await call('POST', '/api/keys', { name: 'wg-key', role: 'admin' })).body.key;
  assert.equal((await http(srv.base, 'POST', `/api/devices/${id['wg-gw']}/wireguard/clients`, { headers: { 'X-API-Key': key }, body: good })).status, 403);
});

test('the page: from the button to the code to scan', { skip: browserPath() ? false : 'no Edge or Chrome on this computer', timeout: 90000 }, async () => {
  const browser = await openBrowser();
  try {
    const tab = await browser.tab();
    const shows = (what) => waitFor(() => tab.run(what).catch(() => false), 20000);
    const has = (text, where = '') => shows(`[...document.querySelectorAll('${where} button')].some((b) => b.textContent === ${JSON.stringify(text)})`);
    const press = async (text, where = '') => { await has(text, where); await tab.run(`[...document.querySelectorAll('${where} button')].find((b) => b.textContent === ${JSON.stringify(text)}).click()`); };
    const shot = async (name) => { if (process.env.MAYAK_SHOTS) fs.writeFileSync(`${process.env.MAYAK_SHOTS}/${name}.png`, Buffer.from((await tab.send('Page.captureScreenshot')).data, 'base64')); };
    await tab.send('Page.navigate', { url: `${srv.base}/` });
    await shows('document.readyState === "complete"');
    await tab.run(`localStorage.setItem('mayak.lang', 'ru'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: ${JSON.stringify(TEST_ADMIN_PASSWORD)}, session: 'cookie' }) }).then((r) => r.status)`);
    await tab.run(`location.hash = '#/devices/${id['wg-page']}'`);
    await tab.send('Page.reload');
    await shows(`!!document.querySelector('[data-area=wireguard]')`);
    await tab.run(`document.querySelector('[data-area=wireguard]').click()`);
    await press('Добавить клиента…');
    await shows(`!!document.querySelector('form.modal input')`);
    await tab.run(`document.querySelector('form.modal input').value = 'Кассир'`);
    await shot('wg-form');
    await press('Продолжить', '.modal');
    await shows(`(document.querySelector('.modal .cmd-preview')?.textContent || '').includes('allowed-address=10.99.0.4/32,fd99::2/128')`);
    await press('Добавить', '.modal');
    await shows(`!!document.querySelector('.modal img')?.naturalWidth`);
    await shot('wg-qr');
    const conf = await tab.run(`document.querySelector('.modal .wg-config').textContent`);
    assert.equal(line(conf, 'Address'), '10.99.0.4/32, fd99::2/128');
    assert.equal(await tab.run(`document.querySelector('.modal a[download]').download`), 'wireguard.conf');
    await press('Готово, сохранено', '.modal');
    await shows(`!document.querySelector('.modal')`);
    assert.equal(await tab.run(`document.documentElement.innerHTML.includes(${JSON.stringify(line(conf, 'PrivateKey'))})`), false, 'the key stays on the page');
    await shows(`document.body.textContent.includes('Кассир')`);
  } finally { await browser.close(); }
});
