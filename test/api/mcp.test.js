// The MCP endpoint (SPEC M11): off by default, always authenticated, read-only
// tools that answer with the caller's own role and site scope.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

let srv;
let root;
let key;
let sites;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
  sites = Object.fromEntries((await http(srv.base, 'GET', '/api/sites', { token: root })).body.map((s) => [s.name, s.id]));
  key = (await http(srv.base, 'POST', '/api/keys', { token: root, body: { name: 'claude', role: 'viewer', allSites: false, siteIds: [sites['BRANCH-NORTH']] } })).body.key;
});
after(() => srv?.stop());

let n = 0;
async function rpc(method, params, { auth = key, headers = {}, id = ++n } = {}) {
  const r = await fetch(`${srv.base}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...(auth ? { authorization: `Bearer ${auth}` } : {}), ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', ...(id === null ? {} : { id }), method, ...(params ? { params } : {}) }),
  });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
}
const call = async (name, args = {}) => (await rpc('tools/call', { name, arguments: args })).body.result;

test('M11 MCP: off by default, never without authentication', async () => {
  assert.equal((await rpc('initialize', {}, { auth: null })).status, 401);
  assert.equal((await rpc('initialize', {})).status, 404);
  assert.equal((await http(srv.base, 'PUT', '/api/settings', { token: root, body: { values: { 'integrations.mcp': 'on' } } })).status, 200);
  assert.equal((await rpc('initialize', {}, { auth: null })).status, 401);
});

test('M11 MCP: initialize, notifications, tools/list — every tool read-only', async () => {
  const init = await rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  assert.equal(init.status, 200);
  assert.equal(init.body.result.protocolVersion, '2025-03-26');
  assert.equal(init.body.result.serverInfo.name, 'Mayak');
  assert.ok(init.body.result.capabilities.tools);
  assert.equal((await rpc('initialize', { protocolVersion: '1999-01-01' })).body.result.protocolVersion, '2025-06-18');
  assert.equal((await rpc('notifications/initialized', null, { id: null })).status, 202);
  const tools = (await rpc('tools/list')).body.result.tools;
  assert.ok(tools.length >= 6);
  for (const t of tools) {
    assert.equal(t.annotations.readOnlyHint, true, t.name);
    assert.equal(t.inputSchema.type, 'object');
  }
  assert.equal((await rpc('nope')).body.error.code, -32601);
  assert.equal((await fetch(`${srv.base}/mcp`, { headers: { authorization: `Bearer ${key}` } })).status, 405);
  const evil = await rpc('ping', null, { headers: { origin: 'http://attacker.example' } });
  assert.equal(evil.status, 403);
});

test('M11 MCP: tools answer within the key\'s sites, with strict arguments', { timeout: 20000 }, async () => {
  const list = await waitFor(async () => {
    const r = await call('list_devices');
    const d = JSON.parse(r.content[0].text);
    return d.length && d.every((x) => x.status !== 'unknown') ? d : null;
  }, 15000, 500);
  assert.ok(list.length > 0);
  for (const d of list) assert.equal(d.site_id, sites['BRANCH-NORTH'], `${d.name} outside the key's site`);
  const one = await call('get_device', { id: list[0].id });
  assert.equal(one.isError, false);
  assert.equal(JSON.parse(one.content[0].text).name, list[0].name);

  const all = (await http(srv.base, 'GET', '/api/devices', { token: root })).body;
  const other = all.find((d) => d.site_id !== sites['BRANCH-NORTH']);
  const hidden = await call('get_device', { id: other.id });
  assert.equal(hidden.isError, true, 'a device of another site is not shown');

  const online = await call('list_devices', { status: 'online' });
  assert.equal(online.isError, false);
  assert.equal((await call('list_devices', { password: 'x' })).isError, true, 'unknown argument');
  assert.equal((await call('get_device', {})).isError, true, 'missing id');
  assert.equal((await call('list_alerts')).isError, false);
  assert.equal((await call('security_issues')).isError, false);
  assert.equal((await call('search_logs', { limit: 5 })).isError, false);
  const av = await call('available_metrics', { id: list[0].id });
  assert.equal(av.isError, false);
  assert.ok(JSON.parse(av.content[0].text).includes('cpu'));
  const cpu = await call('device_metrics', { id: list[0].id, metric: 'cpu', range: '1h' });
  assert.equal(cpu.isError, false, cpu.content[0].text);
  assert.doesNotMatch(JSON.stringify(await call('get_device', { id: list[0].id })), /password_enc|snmp_community/);

  // queue 83: the same rights as the API gives the key
  const tunnels = await call('list_tunnels');
  assert.equal(tunnels.isError, false, tunnels.content[0].text);
  const counted = await waitFor(async () => { // empty until the first polls are counted
    const report = await call('month_report');
    assert.equal(report.isError, false, report.content[0].text);
    const { sites: list } = JSON.parse(report.content[0].text);
    return list.length ? list : null;
  }, 15000, 500);
  assert.deepEqual(counted.map((s) => s.site), ['BRANCH-NORTH']);
  assert.equal((await call('month_report', { month: 'July' })).isError, true);
  const find = await call('find_in_network', { q: 'printer' });
  assert.deepEqual([find.isError, /operators and up/.test(find.content[0].text)], [true, true], 'a viewer key asks no router');
  const ref = await call('reference_differences');
  assert.deepEqual([ref.isError, /only admins/.test(ref.content[0].text)], [true, true]);
});

test('queue 83: a key with more rights finds a device in the network and reads the reference', { timeout: 40000 }, async () => {
  const mk = async (role) => (await http(srv.base, 'POST', '/api/keys', { token: root, body: { name: `mcp-${role}`, role, allSites: false, siteIds: [sites['BRANCH-NORTH']] } })).body.key;
  const as = async (auth, name, args = {}) => (await rpc('tools/call', { name, arguments: args }, { auth })).body.result;
  const operator = await mk('operator');
  const found = await as(operator, 'find_in_network', { q: 'laptop-anna' }); // every simulated router has one
  assert.equal(found.isError, false, found.content[0].text);
  const answer = JSON.parse(found.content[0].text);
  assert.ok(answer.asked > 0 && answer.results.length > 0, found.content[0].text);
  const names = new Set(JSON.parse((await as(operator, 'list_devices')).content[0].text).map((d) => d.name));
  const seen = answer.results.flatMap((r) => r.seen);
  assert.ok(seen.length > 0, found.content[0].text);
  for (const x of [...seen, ...answer.partly, ...answer.skipped]) assert.ok(names.has(x.device), `${x.device} is outside the key's site`);
  assert.equal((await as(operator, 'find_in_network')).isError, true, 'q is required');
  const ref = await as(await mk('admin'), 'reference_differences');
  assert.equal(ref.isError, false, ref.content[0].text);
  assert.ok(Array.isArray(JSON.parse(ref.content[0].text).rules));
});
