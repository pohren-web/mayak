// Uplinks Mayak may have missed (queue 171, SPEC M17.2) on the simulator: said
// on the Security page until somebody picks the uplinks by hand; and the new
// questions of MCP (queue 172).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';
import { hostFor, writable } from '../helpers/mock.js';

let srv; let root; let id;
const call = (method, url, token = root, body) => http(srv.base, method, url, { token, body });
const missed = async (token) => (await call('GET', '/api/security', token)).body.missedUplinks;

before(async () => {
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000', SEED_DEMO: 'false' });
  root = await adminToken(srv.base);
  const site = (await call('POST', '/api/sites', root, { name: 'HQ' })).body.id;
  await call('POST', '/api/sites', root, { name: 'North' });
  for (const [name, tags] of [['mu-two', ['sim-second-isp']], ['mu-one', []], ['mu-switch', ['sim-second-isp', 'sim-no-wan']]]) {
    const made = await call('POST', '/api/devices', root, { name, host: '10.93.0.1', enabled: false, siteId: site, tags: [], username: 'admin', password: 'Stored-Pass-1' });
    assert.equal(made.status, 201, made.text);
    if (name === 'mu-two') id = made.body.id;
    const put = await call('PUT', `/api/devices/${made.body.id}`, root, { name, host: hostFor(made.body.id, 93, writable), enabled: true, tags, password: 'Stored-Pass-1' });
    assert.equal(put.status, 200, put.text);
  }
  await waitFor(async () => (await call('GET', '/api/devices')).body.every((d) => d.status === 'online') || null, 20000, 200);
  for (const d of (await call('GET', '/api/devices')).body) assert.ok((await call('POST', `/api/devices/${d.id}/backup`)).body.complete);
});
after(() => srv?.stop());

test('queue 171: a second provider without a word in its comment is said, until the uplinks are picked', { timeout: 60000 }, async () => {
  const list = await missed();
  assert.deepEqual(list.map((x) => [x.id, x.name, x.site, x.interfaces.map((i) => `${i.name} ${i.why}`)]), [[id, 'mu-two', 'HQ', ['ether2 dhcp']]]);
  createUser(srv, { username: 'mu-north', password: 'View-Pass-1234', role: 'admin', sites: ['North'] });
  assert.deepEqual(await missed((await login(srv.base, 'mu-north', 'View-Pass-1234')).accessToken), []);
  const picked = await call('PUT', `/api/devices/${id}/uplinks`, root, { interfaces: ['ether1', 'ether2'] });
  assert.equal(picked.status, 200, picked.text);
  assert.deepEqual(await missed(), []);
});

test('queue 172: MCP answers what to improve, what changed and who tried to log in', { timeout: 30000 }, async () => {
  assert.equal((await call('PUT', '/api/settings', root, { values: { 'integrations.mcp': 'on' } })).status, 200);
  const ask = async (token, name, args = {}) => (await call('POST', '/mcp', token, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } })).body.result;
  const said = await ask(root, 'what_to_improve', { device: id });
  assert.ok(!said.isError && /ip service set telnet disabled=yes/.test(said.content[0].text), JSON.stringify(said).slice(0, 300));
  assert.equal((await ask(root, 'important_changes')).content[0].text.trim(), '[]');
  assert.match((await ask(root, 'login_attacks')).content[0].text, /"vpn":/);
  createUser(srv, { username: 'mu-oper', password: 'View-Pass-1234', role: 'operator', sites: ['HQ'] });
  const oper = (await login(srv.base, 'mu-oper', 'View-Pass-1234')).accessToken;
  for (const name of ['what_to_improve', 'important_changes']) assert.equal((await ask(oper, name)).isError, true, name);
});
