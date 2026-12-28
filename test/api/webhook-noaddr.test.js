// A webhook that leaves addresses out (SPEC M16.11): the same event, sent to
// two receivers — one gets the router's host, the other only its name.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

let srv;
let root;
let recv;
const got = [];

before(async () => {
  recv = http_.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push({ path: req.url, body }); res.end(); });
  });
  await new Promise((r) => recv.listen(0, '127.0.0.1', r));
  srv = await startServer({ MONITOR_INTERVAL_MS: '1000' });
  root = await adminToken(srv.base);
});
after(async () => { await srv.stop(); recv.close(); });

const call = (method, url, body) => http(srv.base, method, url, { token: root, body });

test('a restart told with and without the address', { timeout: 60000 }, async () => {
  const base = `http://127.0.0.1:${recv.address().port}`;
  const mk = async (name, extra) => {
    const r = await call('POST', '/api/webhooks', { name, url: `${base}/${name}`, events: ['device.offline'], ...extra });
    assert.equal(r.status, 201, r.text);
    return r.body;
  };
  const open = await mk('open', { format: 'json' });
  const quiet = await mk('quiet', { format: 'json', noAddresses: true });
  await mk('quiet-ntfy', { format: 'ntfy', noAddresses: true });
  const hooks = (await call('GET', '/api/webhooks')).body.webhooks;
  assert.deepEqual([open.id, quiet.id].map((id) => hooks.find((h) => h.id === id).noAddresses), [false, true]);

  const d = await waitFor(async () => (await call('GET', '/api/devices')).body.find((x) => x.status === 'online' && x.method === 'ssh' && !x.read_only), 20000, 300);
  assert.equal((await call('POST', `/api/devices/${d.id}/reboot`, { confirm: true })).status, 200);
  await waitFor(() => (['/open', '/quiet', '/quiet-ntfy'].every((p) => got.some((g) => g.path === p)) || null), 30000, 200);

  const at = (p) => got.find((g) => g.path === p).body;
  const told = JSON.parse(at('/open'));
  assert.equal(told.device.host, d.host);
  assert.equal(told.summary, `${d.name} (${d.host}) is offline`);
  const hidden = JSON.parse(at('/quiet'));
  assert.equal(hidden.device.name, d.name);
  assert.equal(hidden.device.host, '');
  assert.equal(hidden.summary, `${d.name} is offline`);
  assert.ok(!at('/quiet').includes(d.host) && !at('/quiet-ntfy').includes(d.host), 'the address reached a receiver that asked for none');
  assert.equal(at('/quiet-ntfy'), `${d.name} is offline`);
});
