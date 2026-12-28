#!/usr/bin/env node
// Builds the Zabbix template that reads the fleet from Mayak's API (SPEC M11):
//   node scripts/zabbix-template.mjs            writes packaging/zabbix/mayak_fleet_template.json
//   node scripts/zabbix-template.mjs --check    fails if the committed file differs
//
// One HTTP request a minute (GET /api/devices with an API key) feeds every
// item: devices and their sensors are discovered from it (LLD) and each value
// is taken from it by a dependent item, so Zabbix adds no load on Mayak per
// device and none at all on the routers. Format: Zabbix 6.0 (imports into
// 6.0 and every later version). The JavaScript runs in Zabbix's Duktape
// (ES5): no arrow functions, no Array.prototype.find.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const TEMPLATE = 'Mayak fleet by HTTP';
const ONLINE = 'Mayak device online';
const here = dirname(fileURLToPath(import.meta.url));
export const OUT = join(here, '..', 'packaging', 'zabbix', 'mayak_fleet_template.json');

// a stable UUIDv4 per element (Zabbix wants v4 form), so a re-import updates
function uuid(name) {
  const h = createHash('md5').update(`mayak-zabbix:${name}`).digest('hex').split('');
  h[12] = '4';
  h[16] = '89ab'[parseInt(h[16], 16) % 4];
  return h.join('');
}

// device(value, id): the device with this id in the /api/devices answer
const DEVICE = `function device(value, id) {
  var list = JSON.parse(value);
  for (var i = 0; i < list.length; i++) if (String(list[i].id) === id) return list[i];
  throw 'device ' + id + ' is not in the answer';
}`;

// the scripts; {#ID} and {#SENSOR} are put in by Zabbix for each discovered one
export const SCRIPTS = {
  devices: `var list = JSON.parse(value), out = [];
for (var i = 0; i < list.length; i++) {
  var d = list[i];
  if (!d.enabled) continue;
  out.push({ '{#ID}': String(d.id), '{#NAME}': d.name, '{#HOST}': d.host, '{#SITEID}': d.site_id === null ? '' : String(d.site_id), '{#METHOD}': d.method });
}
return JSON.stringify(out);`,
  sensors: `var list = JSON.parse(value), out = [], units = { C: '°C', V: 'V', A: 'A', W: 'W', RPM: 'rpm' };
for (var i = 0; i < list.length; i++) {
  var d = list[i];
  if (!d.enabled || !d.health) continue;
  for (var j = 0; j < d.health.length; j++) {
    var s = d.health[j];
    if (!units[s.type] || !/^[A-Za-z0-9._-]+$/.test(s.name)) continue;
    out.push({ '{#ID}': String(d.id), '{#NAME}': d.name, '{#SENSOR}': s.name, '{#UNIT}': units[s.type] });
  }
}
return JSON.stringify(out);`,
  // 2 = paused in Mayak: the "not online" trigger must neither fire nor stay on
  online: `${DEVICE}
var d = device(value, '{#ID}');
return !d.enabled ? 2 : d.status === 'online' ? 1 : 0;`,
  status: `${DEVICE}
var d = device(value, '{#ID}');
return d.enabled ? d.status : 'paused';`,
  count: 'return JSON.parse(value).length;',
  number: (field) => `${DEVICE}
var d = device(value, '{#ID}'), v = d.${field};
if (!d.enabled) throw 'paused';
if (v === null || v === undefined) throw 'not read';
return v;`,
  uptime: `${DEVICE}
var d = device(value, '{#ID}'), u = d.uptime;
if (!d.enabled) throw 'paused';
if (!u) throw 'not read';
u = u.replace(/ /g, '');
var secs = { w: 604800, d: 86400, h: 3600, m: 60, s: 1 }, total = 0, m, re = /(\\d+)(ms|w|d|h|m|s)/g, any = false;
while ((m = re.exec(u)) !== null) { any = true; if (m[2] !== 'ms') total += parseInt(m[1], 10) * secs[m[2]]; }
var c = /(\\d+):(\\d+):(\\d+)$/.exec(u);
if (c) { any = true; total += parseInt(c[1], 10) * 3600 + parseInt(c[2], 10) * 60 + parseInt(c[3], 10); }
if (!any) throw 'uptime ' + u;
return total;`,
  sensor: `${DEVICE}
var d = device(value, '{#ID}'), h = d.health || [];
if (!d.enabled) throw 'paused';
if (d.status !== 'online') throw 'not online'; // the sensors kept are of the last good poll
for (var i = 0; i < h.length; i++) if (h[i].name === '{#SENSOR}') return parseFloat(h[i].value);
throw 'sensor not read';`,
};

const js = (script) => ({ type: 'JAVASCRIPT', parameters: [script], error_handler: 'DISCARD_VALUE' });
const dependent = (key, name, extra) => ({
  uuid: uuid(key), name, type: 'DEPENDENT', key, delay: '0', ...extra, master_item: { key: 'mayak.devices' },
});

export function build() {
  const master = {
    uuid: uuid('mayak.devices'), name: 'Mayak: devices (raw)', type: 'HTTP_AGENT', key: 'mayak.devices', delay: '{$MAYAK.INTERVAL}',
    history: '0', trends: '0', value_type: 'TEXT', url: '{$MAYAK.URL}/api/devices', timeout: '15s',
    headers: [{ name: 'X-API-Key', value: '{$MAYAK.API.KEY}' }],
    description: 'Every device the API key may see, as the last polls left them. Every other item is taken from this one.',
    tags: [{ tag: 'component', value: 'raw' }],
  };
  // the one item that is always there: no value in it means no answer at all
  // (Mayak is down, the address is wrong, the key is revoked); every other
  // item only falls silent then
  const count = dependent('mayak.devices.count', 'Mayak: devices the key sees', {
    value_type: 'UNSIGNED', preprocessing: [js(SCRIPTS.count)], tags: [{ tag: 'component', value: 'mayak' }],
    description: 'How many devices the last answer held.',
    triggers: [{
      uuid: uuid('trigger.silent'), expression: `nodata(/${TEMPLATE}/mayak.devices.count,{$MAYAK.NODATA})=1`,
      name: 'Mayak does not answer', priority: 'HIGH',
      description: 'No answer from {$MAYAK.URL} for {$MAYAK.NODATA}: nothing is known about any device. The error of the item "Mayak: devices (raw)" says why: 401 - the API key, 421 - the host name (use the IP address or ALLOWED_HOSTS), no connection - Mayak or the network.',
    }],
  });
  const per = (key, name, script, extra = {}) => dependent(`mayak.device.${key}[{#ID}]`, `{#NAME}: ${name}`, {
    preprocessing: [js(script)], tags: [{ tag: 'device', value: '{#NAME}' }, { tag: 'component', value: key }], ...extra,
  });
  const onlineKey = 'mayak.device.online[{#ID}]';
  return {
    zabbix_export: {
      version: '6.0',
      // the uuid Zabbix's own templates give this group: another would rename theirs
      groups: [{ uuid: '36bff6c29af64692839d077febfc7079', name: 'Templates/Network devices' }],
      templates: [{
        uuid: uuid('template'), template: TEMPLATE, name: TEMPLATE,
        description: 'MikroTik routers as Mayak sees them, read from Mayak\'s API with an API key (role viewer is enough). Never connects to a router. Set {$MAYAK.URL} and {$MAYAK.API.KEY}. See docs/ZABBIX.md.',
        groups: [{ name: 'Templates/Network devices' }],
        items: [master, count],
        discovery_rules: [
          {
            uuid: uuid('lld.devices'), name: 'Devices', type: 'DEPENDENT', key: 'mayak.devices.discovery', delay: '0', lifetime: '7d',
            master_item: { key: 'mayak.devices' }, preprocessing: [js(SCRIPTS.devices)],
            description: 'Enabled devices the key may see.',
            item_prototypes: [
              per('online', 'online', SCRIPTS.online, {
                value_type: 'UNSIGNED', valuemap: { name: ONLINE }, description: '1 when Mayak\'s last poll found the device online, 0 when not, 2 when the device is paused in Mayak.',
              }),
              per('status', 'status', SCRIPTS.status, { value_type: 'CHAR', history: '7d', trends: '0' }),
              per('cpu', 'CPU load', SCRIPTS.number('cpu'), { value_type: 'FLOAT', units: '%' }),
              per('memory', 'RAM used', SCRIPTS.number('memory'), { value_type: 'FLOAT', units: '%' }),
              per('temperature', 'temperature', SCRIPTS.number('temperature'), { value_type: 'FLOAT', units: '°C' }),
              per('voltage', 'voltage', SCRIPTS.number('voltage'), { value_type: 'FLOAT', units: 'V' }),
              per('uptime', 'uptime', SCRIPTS.uptime, { value_type: 'UNSIGNED', units: 'uptime' }),
            ],
            trigger_prototypes: [
              {
                uuid: uuid('trigger.offline'), name: '{#NAME} ({#HOST}) is not online',
                expression: `max(/${TEMPLATE}/${onlineKey},{$MAYAK.OFFLINE.TIME})=0`, priority: 'HIGH',
                description: 'Mayak has not found the device online for {$MAYAK.OFFLINE.TIME}. Its status item says why (offline, auth-failed, key-changed…).',
              },
              {
                uuid: uuid('trigger.cpu'), name: '{#NAME}: CPU over {$MAYAK.CPU.MAX}% for 15 minutes',
                expression: `min(/${TEMPLATE}/mayak.device.cpu[{#ID}],15m)>{$MAYAK.CPU.MAX}`, priority: 'WARNING',
              },
              {
                uuid: uuid('trigger.restart'), name: '{#NAME} has restarted',
                expression: `last(/${TEMPLATE}/mayak.device.uptime[{#ID}])<600`, priority: 'INFO', manual_close: 'YES',
              },
            ],
          },
          {
            uuid: uuid('lld.sensors'), name: 'Sensors', type: 'DEPENDENT', key: 'mayak.sensors.discovery', delay: '0', lifetime: '7d',
            master_item: { key: 'mayak.devices' }, preprocessing: [js(SCRIPTS.sensors)],
            description: 'Every health sensor with a number (temperature, voltage, current, power, fan speed) of every device.',
            item_prototypes: [dependent('mayak.sensor[{#ID},{#SENSOR}]', '{#NAME}: {#SENSOR}', {
              value_type: 'FLOAT', units: '{#UNIT}', preprocessing: [js(SCRIPTS.sensor)],
              tags: [{ tag: 'device', value: '{#NAME}' }, { tag: 'component', value: 'sensor' }],
            })],
          },
        ],
        macros: [
          { macro: '{$MAYAK.URL}', value: 'http://127.0.0.1:3000', description: 'Mayak\'s address, as Zabbix reaches it (no slash at the end).' },
          { macro: '{$MAYAK.API.KEY}', type: 'SECRET_TEXT', value: '', description: 'An API key from Mayak (API Keys page), role viewer.' },
          { macro: '{$MAYAK.INTERVAL}', value: '1m', description: 'How often Zabbix reads Mayak. More often than Mayak polls gives nothing new.' },
          { macro: '{$MAYAK.OFFLINE.TIME}', value: '5m', description: 'How long a device may be not online before the trigger fires.' },
          { macro: '{$MAYAK.NODATA}', value: '10m', description: 'How long Mayak may not answer before the trigger fires.' },
          { macro: '{$MAYAK.CPU.MAX}', value: '90', description: 'CPU load, %, for the CPU trigger.' },
        ],
        valuemaps: [{
          uuid: uuid('valuemap.online'), name: ONLINE,
          mappings: [{ value: '0', newvalue: 'not online' }, { value: '1', newvalue: 'online' }, { value: '2', newvalue: 'paused' }],
        }],
      }],
    },
  };
}

export const text = () => `${JSON.stringify(build(), null, 2)}\n`;

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  if (process.argv.includes('--check')) {
    if (readFileSync(OUT, 'utf8') !== text()) {
      console.error(`${OUT} is not what scripts/zabbix-template.mjs builds: run it`);
      process.exit(1);
    }
  } else {
    mkdirSync(dirname(OUT), { recursive: true });
    writeFileSync(OUT, text());
    console.log(`wrote ${OUT}`);
  }
}
