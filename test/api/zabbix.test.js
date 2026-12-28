// The Zabbix template (SPEC M11, packaging/zabbix): built by
// scripts/zabbix-template.mjs and committed as built; every script in it is
// run here on a real /api/devices answer, read as Zabbix reads it (an API key
// in X-API-Key), with the macros put in as Zabbix would.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';
import { build, text, OUT, TEMPLATE } from '../../scripts/zabbix-template.mjs';

let srv;
let raw;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  const root = await adminToken(srv.base);
  const key = (await http(srv.base, 'POST', '/api/keys', { token: root, body: { name: 'zabbix', role: 'viewer' } })).body.key;
  raw = await waitFor(async () => {
    const r = await fetch(`${srv.base}/api/devices`, { headers: { 'X-API-Key': key } });
    const body = await r.text();
    const list = JSON.parse(body);
    return r.status === 200 && list.some((d) => d.status === 'online' && d.cpu !== null && d.health?.length) ? body : null;
  }, 20000, 500);
});
after(() => srv?.stop());

// a Zabbix JavaScript step: the body gets `value`; a throw discards the value
const run = (script, macros = {}) => {
  let s = script;
  for (const [k, v] of Object.entries(macros)) s = s.split(k).join(v);
  return new Function('value', s)(raw);
};
const rules = () => build().zabbix_export.templates[0].discovery_rules;

test('M11 Zabbix: the committed template is what the script builds', () => {
  assert.equal(readFileSync(OUT, 'utf8'), text(), 'run node scripts/zabbix-template.mjs');
  const t = build().zabbix_export.templates[0];
  assert.equal(t.items[0].url, '{$MAYAK.URL}/api/devices');
  const keys = new Set([...t.items.map((i) => i.key), ...rules().flatMap((r) => r.item_prototypes.map((p) => p.key))]);
  for (const tr of [...t.items.flatMap((i) => i.triggers || []), ...rules().flatMap((r) => r.trigger_prototypes || [])]) {
    const key = tr.expression.match(new RegExp(`/${TEMPLATE}/([^,)]+(?:\\[[^\\]]*\\])?)`))[1];
    assert.ok(keys.has(key), `trigger on ${key}, not a prototype`);
  }
  const uuids = JSON.stringify(build()).match(/"uuid":"[^"]+"/g);
  assert.equal(new Set(uuids).size, uuids.length, 'uuids unique');
  for (const u of uuids) assert.match(u, /"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}"$/, 'UUIDv4 form');
});

test('M11 Zabbix: discovery and every item script work on the real answer', () => {
  const devices = JSON.parse(run(rules()[0].preprocessing[0].parameters[0]));
  const list = JSON.parse(raw);
  assert.equal(devices.length, list.filter((d) => d.enabled).length);
  const d = list.find((x) => x.status === 'online' && x.cpu !== null && x.health?.length);
  const m = devices.find((x) => x['{#ID}'] === String(d.id));
  assert.equal(m['{#NAME}'], d.name);
  assert.equal(m['{#HOST}'], d.host);
  const item = (k) => rules()[0].item_prototypes.find((p) => p.key === `mayak.device.${k}[{#ID}]`).preprocessing[0].parameters[0];
  const id = { '{#ID}': String(d.id) };
  assert.equal(run(item('online'), id), 1);
  assert.equal(run(item('status'), id), 'online');
  assert.equal(run(item('cpu'), id), d.cpu);
  assert.equal(run(item('memory'), id), d.memory);
  const up = run(item('uptime'), id);
  assert.ok(Number.isInteger(up) && up > 0, `uptime ${d.uptime} -> ${up}`);
  assert.throws(() => run(item('cpu'), { '{#ID}': '999999' }), 'a device gone is discarded, never 0');

  const sensors = JSON.parse(run(rules()[1].preprocessing[0].parameters[0]));
  const s = sensors.find((x) => x['{#ID}'] === String(d.id));
  assert.ok(s, 'the device has a sensor discovered');
  const want = d.health.find((h) => h.name === s['{#SENSOR}']);
  assert.equal(run(rules()[1].item_prototypes[0].preprocessing[0].parameters[0], { '{#ID}': String(d.id), '{#SENSOR}': s['{#SENSOR}'] }), parseFloat(want.value));
});

test('M11 Zabbix: the uptime forms RouterOS and the simulator give', () => {
  const script = rules()[0].item_prototypes.find((p) => p.key === 'mayak.device.uptime[{#ID}]').preprocessing[0].parameters[0];
  for (const [u, secs] of [['1w9h15m28s', 7 * 86400 + 9 * 3600 + 15 * 60 + 28], ['8d 1h 37m', 8 * 86400 + 3600 + 37 * 60], ['3d02:01:00', 3 * 86400 + 7260], ['45s500ms', 45]]) {
    const one = JSON.stringify([{ id: 1, enabled: true, uptime: u }]);
    assert.equal(new Function('value', script.split('{#ID}').join('1'))(one), secs, u);
  }
});

test('M11 Zabbix: a paused device is 2, never "not online", and gives no old values', () => {
  const online = JSON.parse(raw).find((x) => x.status === 'online' && x.cpu !== null && x.health?.length);
  const id = { '{#ID}': String(online.id), '{#SENSOR}': online.health[0].name };
  const answer = (change) => JSON.stringify(JSON.parse(raw).map((x) => (x.id === online.id ? { ...x, ...change } : x)));
  const on = (script, body) => new Function('value', Object.entries(id).reduce((s, [k, v]) => s.split(k).join(v), script))(body);
  const item = (k) => rules()[0].item_prototypes.find((p) => p.key === `mayak.device.${k}[{#ID}]`).preprocessing[0].parameters[0];
  const paused = answer({ enabled: false });
  assert.equal(on(item('online'), paused), 2);
  assert.equal(on(item('status'), paused), 'paused');
  for (const k of ['cpu', 'memory', 'uptime']) assert.throws(() => on(item(k), paused), /paused/, k);
  assert.throws(() => on(rules()[1].item_prototypes[0].preprocessing[0].parameters[0], paused), /paused/);
  const down = answer({ status: 'offline' });
  assert.equal(on(item('online'), down), 0);
  assert.throws(() => on(rules()[1].item_prototypes[0].preprocessing[0].parameters[0], down), /not online/, 'no old temperature of a router that is down');
  const map = build().zabbix_export.templates[0].valuemaps[0];
  assert.equal(rules()[0].item_prototypes[0].valuemap.name, map.name);
  assert.deepEqual(map.mappings.map((m) => m.value), ['0', '1', '2']);
});

test('M11 Zabbix: an answer always counts its devices, so silence means Mayak', () => {
  const count = build().zabbix_export.templates[0].items.find((i) => i.key === 'mayak.devices.count');
  const script = count.preprocessing[0].parameters[0];
  assert.equal(run(script), JSON.parse(raw).length);
  assert.equal(new Function('value', script)('[]'), 0, 'an empty fleet is an answer too');
  assert.match(count.triggers[0].expression, /^nodata\(/);
});
