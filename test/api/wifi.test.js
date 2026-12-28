// Wi-Fi (SPEC M4.5, the read part) on the simulator: radios with their SSIDs,
// clients with signal and address, a CAPsMAN's access points linked to the
// devices here, the number of clients as history — and never a passphrase.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';
import { hostFor, writable } from '../helpers/mock.js';
import { radioState, lteWorks } from '../../public/js/wifistate.js';

let srv;
let root;
let id;
let capId;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  const made = await call('POST', '/api/devices', { name: 'wifi-gw', host: '10.97.0.1', enabled: false, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(made.status, 201, made.text);
  id = made.body.id;
  const put = await call('PUT', `/api/devices/${id}`, { name: 'wifi-gw', host: hostFor(id, 97, writable), enabled: true, password: 'Stored-Pass-1', tags: ['sim-wifi', 'sim-capsman'] });
  assert.equal(put.status, 200, put.text);
  // the access point cap-hall of the simulated CAPsMAN, added here (not polled)
  const cap = await call('POST', '/api/devices', { name: 'cap-hall', host: '192.0.2.201', enabled: false, username: 'admin', password: 'Stored-Pass-1' });
  assert.equal(cap.status, 201, cap.text);
  capId = cap.body.id;
});
after(async () => { await srv.stop(); });

function call(method, url, body) { return http(srv.base, method, url, { token: root, body }); }

test('M4.5: radios, clients, a CAPsMAN\'s access points; no passphrase anywhere', { timeout: 40000 }, async () => {
  const res = await waitFor(async () => {
    const x = await call('GET', `/api/devices/${id}`);
    return x.body.wifi && x.body.wifi.clients.length ? x : null;
  }, 20000, 250);
  assert.doesNotMatch(res.text, /sim-secret|passphrase|pre-shared/i, 'a Wi-Fi key in the answer');
  const w = res.body.wifi;
  const by = Object.fromEntries(w.interfaces.map((i) => [i.name, i]));
  assert.equal(by.wifi1.ssid, 'Mayak-Home', 'the SSID of its configuration profile');
  assert.equal(by.guest.ssid, 'Mayak-Guest');
  assert.equal(by.guest.master, 'wifi2');
  assert.equal(by.wifi1.band, '5ghz-ax');
  const onRadios = w.interfaces.reduce((n, i) => n + i.clients, 0);
  assert.equal(onRadios + w.clients.filter((c) => c.capsman).length, w.clients.length);
  assert.equal(res.body.wifiClients, w.clients.length);
  for (const c of w.clients) {
    assert.match(c.mac, /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/);
    assert.ok(c.signal < 0 && c.signal > -100 && c.ssid, JSON.stringify(c));
  }
  assert.ok(w.clients.some((c) => c.ip && c.host), 'an address and a name from the DHCP leases');
  assert.deepEqual(w.profiles.filter((p) => p.kind === 'security').map((p) => p.auth), ['wpa2-psk,wpa3-psk', 'wpa2-psk']);

  const hall = w.caps.find((c) => c.identity === 'cap-hall');
  const yard = w.caps.find((c) => c.identity === 'cap-yard');
  assert.equal(hall.address, '192.0.2.201');
  assert.equal(hall.deviceId, capId, 'linked to the device at its address');
  assert.equal(yard.deviceId, null, 'joined over layer 2: no device');

  const list = (await call('GET', '/api/devices')).body;
  const inList = list.find((x) => x.id === id);
  assert.equal(inList.wifi, null, 'the list carries the number only');
  assert.equal(typeof inList.wifiClients, 'number');
  assert.equal(list.find((x) => x.id === capId).wifiClients, null);

  const avail = await waitFor(async () => {
    const a = (await call('GET', `/api/metrics/${id}/available`)).body;
    return a.includes('sensor:wifi.clients') ? a : null;
  }, 10000, 250);
  assert.ok(avail);
  const r = await call('GET', `/api/metrics/${id}?metric=${encodeURIComponent('sensor:wifi.clients')}&range=1h`);
  assert.equal(r.status, 200, r.text);
  assert.ok(r.body.points.length >= 1 && r.body.points[0].value >= 1, JSON.stringify(r.body.points));
});

test('M4.5: a router without Wi-Fi shows none', async () => {
  const list = (await call('GET', '/api/devices')).body;
  const plain = list.find((x) => x.id !== id && x.status === 'online' && x.role === 'router');
  assert.ok(plain, 'an online router');
  assert.equal(plain.wifi, null);
  assert.equal(plain.wifiClients, null);
  const d = (await call('GET', `/api/devices/${plain.id}`)).body;
  assert.equal(d.wifi, null);
});

test('queue 203: a radio with clients works, one without any is no fault', () => {
  const s = (x) => radioState({ mode: 'ap', running: false, disabled: false, clients: 0, ...x });
  assert.deepEqual([s({ running: true }), s({ clients: 2 }), s({}), s({ mode: '' }), s({ mode: 'station-bridge' }), s({ disabled: true, clients: 1 })],
    ['works', 'works', 'idle', 'idle', 'down', 'off']);
});

test('queue 203: which words of a modem mean that it works', () => {
  assert.deepEqual(['registered', 'running', 'connected', 'not registered', 'searching', 'no SIM', '', null].map(lteWorks), [true, true, true, false, false, false, false, false]);
});
