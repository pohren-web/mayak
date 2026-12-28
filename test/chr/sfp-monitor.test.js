// SFP optics (SPEC M3.5): the read-only account may run the one REST POST
// the poller makes — `/interface/ethernet/monitor` with "once" — and the
// answer names each port (the poller matches modules by "name"). A CHR has
// no cage, so ether1 stands in: the form of the answer, not the optics.
// The router's log gets no error or warning from it.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test } from 'node:test';
import assert from 'node:assert/strict';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const auth = (user, pass) => ({ authorization: `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}` });

async function routerLog() {
  const r = await fetch(`${REST}/log`, { headers: auth('admin', '') });
  assert.ok(r.ok, `router log: ${r.status}`);
  return r.json();
}

test('rest: the read-only account runs ethernet monitor once; the answer names the port; the log stays clean', { timeout: 60000 }, async (t) => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  const ro = auth('mayak-ro', PASSWORD);
  const last = (await routerLog()).at(-1);

  const eth = await fetch(`${REST}/interface/ethernet`, { headers: ro });
  assert.ok(eth.ok, `GET /interface/ethernet: ${eth.status}`);
  const ports = await eth.json();
  const ether1 = ports.find((p) => p['default-name'] === 'ether1');
  assert.ok(ether1 && ether1['.id'], JSON.stringify(ports));
  assert.ok(!ports.some((p) => /^(sfp|qsfp|combo)/.test(p['default-name'] || '')), 'a CHR has no cage');

  const r = await fetch(`${REST}/interface/ethernet/monitor`, { method: 'POST', headers: { ...ro, 'content-type': 'application/json' },
    body: JSON.stringify({ numbers: ether1['.id'], once: '' }) });
  const text = await r.text();
  assert.equal(r.status, 200, text);
  const answer = JSON.parse(text);
  t.diagnostic(`monitor answer: ${text}`);
  assert.ok(Array.isArray(answer) && answer.length === 1, text);
  assert.equal(answer[0].name, ether1.name, 'the answer names the port');

  const log = await routerLog();
  const i = log.findIndex((x) => x['.id'] === last?.['.id']);
  const bad = log.slice(i + 1).filter((x) => /error|critical|warning/.test(x.topics));
  assert.deepEqual(bad.map((x) => `${x.time} ${x.topics} ${x.message}`), []);
});
