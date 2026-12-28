// Queue 84: the commands the Security page gives for the routers whose log
// does not come in the way automatic blocking needs, run on a real RouterOS 7
// as an admin would run them - the very text of the page. A router without
// any action, one that sends over UDP under another name with rules of its
// own, one whose action points to an old server; and pasted twice.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, waitFor, allowWrites } from '../helpers/server.js';
import { syslogPort } from '../helpers/syslog.js';
import { cefCommands, cefLook } from '../../public/js/syslog-setup.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`; // the throw-away VM's admin, empty password
const HOST = '10.0.2.2'; // QEMU's address of this machine
const REMOTE = process.env.CHR_REMOTE === '1' && 'the CHR runs elsewhere: its log cannot reach a receiver in this process';
const headers = { 'content-type': 'application/json', authorization: `Basic ${Buffer.from('admin:').toString('base64')}` };

let srv, port, token, device;
const call = (method, url, body) => http(srv.base, method, url, { token, body });
async function asAdmin(script) {
  const res = await fetch(`${ADMIN_REST}/execute`, { method: 'POST', headers, body: JSON.stringify({ script, 'as-string': '' }) });
  const body = await res.text();
  assert.ok(res.ok && !/"error"|failure|does not match|bad command|syntax error|expected|no such/i.test(body), `${script}: ${res.status} ${body}`);
  return JSON.parse(body).ret ?? '';
}
const rows = async (path) => (await fetch(`${ADMIN_REST}${path}`, { headers })).json();
const actions = async () => (await rows('/system/logging/action')).filter((a) => a.name.startsWith('mayak'));
const others = async () => JSON.stringify((await rows('/system/logging/action')).filter((a) => !a.name.startsWith('mayak')))
  + JSON.stringify((await rows('/system/logging')).filter((r) => !r.action.startsWith('mayak')));
const rules = async (action) => (await rows('/system/logging')).filter((r) => r.action === action).map((r) => [r.topics, r.disabled]);
const clean = () => asAdmin(':foreach i in=[/system logging find] do={:if ([:tostr [/system logging get $i action]] ~ "^mayak") do={/system logging remove $i}}; '
  + ':foreach i in=[/system logging action find] do={:if ([/system logging action get $i name] ~ "^mayak") do={/system logging action remove $i}}');
const lacks = async () => (await call('GET', '/api/ids')).body.ready.find((d) => d.id === device).lacks;
const say = (text) => asAdmin(`:log info "${text}"`);
const ALL = [['info', 'false'], ['warning', 'false'], ['error', 'false'], ['critical', 'false']];
let untouched;

before(async () => {
  if (REMOTE) return;
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  await clean();
  untouched = await others();
  port = await syslogPort();
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '2000', SYSLOG_PORT: String(port) });
  token = await adminToken(srv.base);
  const made = await call('POST', '/api/devices', { name: 'chr-commands', host: '127.0.0.1', method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222), username: 'mayak-ro', password: PASSWORD });
  assert.equal(made.status, 201, made.text);
  device = made.body.id;
  await allowWrites(srv.base, token, device);
  await waitFor(async () => ((await call('GET', `/api/devices/${device}`)).body.status === 'online') || null, 60000, 500);
});
after(async () => {
  await srv?.stop();
  if (PASSWORD && !REMOTE) await clean();
});

test('queue 84: a router that sends over UDP, by its own action and rules, is switched to TCP and CEF; its rules stay', { timeout: 120000, skip: REMOTE }, async () => {
  assert.ok((await lacks()).includes('no-syslog'), String(await lacks()));
  await asAdmin(`/system logging action add name=mayakown target=remote remote=${HOST} remote-port=${port}; /system logging add action=mayakown topics=script; /system logging add action=mayakown topics=account disabled=yes`);
  await waitFor(async () => { await say('mayak by udp'); return (await lacks()).includes('not-trusted') || null; }, 30000, 1000);

  const said = await asAdmin(cefCommands(HOST, port));
  assert.match(said, new RegExp(`Mayak: action mayakown sends to 10\\.0\\.2\\.2:${port} over TCP in CEF, topics: script`), said);
  const [a, ...more] = await actions();
  assert.deepEqual([a.name, a['remote-protocol'], a['remote-log-format'], more], ['mayakown', 'tcp', 'cef', []]);
  assert.deepEqual(await rules('mayakown'), [['script', 'false'], ['account', 'true']]);
  await waitFor(async () => { await say('mayak by tcp'); return !(await lacks()).some((l) => l === 'no-syslog' || l === 'not-trusted') || null; }, 30000, 1000);
  assert.equal(await others(), untouched, 'only what sends to this server may change');
});

test('queue 84: a router without an action gets one with four rules; pasted twice, nothing is doubled', { timeout: 120000, skip: REMOTE }, async () => {
  await clean();
  for (let i = 0; i < 2; i++) {
    assert.match(await asAdmin(cefCommands(HOST, port)), /action mayak sends to .* topics: info warning error critical/);
    const list = await actions();
    assert.deepEqual(list.map((a) => [a.name, a.remote, a['remote-port'], a['remote-protocol'], a['remote-log-format']]), [['mayak', HOST, String(port), 'tcp', 'cef']]);
    assert.deepEqual(await rules('mayak'), ALL);
  }
  await say('mayak after two pastes');
  const got = await waitFor(async () => {
    const r = (await call('GET', '/api/logs?q=mayak%20after%20two%20pastes')).body.rows.filter((x) => x.message === 'mayak after two pastes');
    return r.length ? r : null;
  }, 30000, 500);
  assert.equal(got.length, 1, JSON.stringify(got));
  assert.equal(await others(), untouched);
});

// Queue 129: the ready-made template of the Commands page, run through Mayak
// over SSH and REST: first a look that changes nothing, under the account that
// only reads, then the change, then nothing more to change.
test('queue 129: the template tells what it would change, changes it, and then has nothing to change', { timeout: 120000, skip: REMOTE }, async (t) => {
  await clean();
  const made = await call('POST', '/api/devices', { name: 'chr-commands-rest', host: '127.0.0.1', method: 'rest', apiPort: Number(process.env.CHR_HTTPS_PORT || 8443), username: 'mayak-ro', password: PASSWORD });
  assert.equal(made.status, 201, made.text);
  await allowWrites(srv.base, token, made.body.id);
  await waitFor(async () => ((await call('GET', `/api/devices/${made.body.id}`)).body.status === 'online') || null, 60000, 500);
  const run = async (id, command, runAs) => {
    const r = await call('POST', '/api/commands/runs', { command, deviceIds: [id], confirm: true, runAs, checkReachable: false });
    assert.equal(r.status, 201, r.text);
    const x = await waitFor(async () => { const v = (await call('GET', `/api/commands/runs/${r.body.id}`)).body; return v.run.status !== 'running' ? v : null; }, 60000, 300);
    assert.equal(x.results[0].status, 'ok', x.results[0].error);
    return x.results[0].output.trim().split(/\r?\n/);
  };
  const all = async () => JSON.stringify([await rows('/system/logging/action'), await rows('/system/logging')]);
  const rw = { username: 'mayak-rw', password: PASSWORD };
  for (const id of [device, made.body.id]) {
    await clean();
    // nothing there: an action and four rules
    let was = await all();
    let said = await run(id, cefLook(HOST, port));
    t.diagnostic(said.join(' | '));
    assert.deepEqual(said, [`+ action mayak: remote=${HOST} remote-port=${port} remote-protocol=tcp remote-log-format=cef`,
      ...['info', 'warning', 'error', 'critical'].map((x) => `+ rule topics=${x} action=mayak`), 'Mayak: 5 change(s), none made yet']);
    assert.equal(await all(), was, 'a look changed something');
    // one that sends over UDP by an action and a rule of its own
    await asAdmin(`/system logging action add name=mayakown target=remote remote=${HOST} remote-port=${port}; /system logging add action=mayakown topics=script`);
    was = await all();
    said = await run(id, cefLook(HOST, port));
    t.diagnostic(said.join(' | '));
    assert.equal(said.length, 4, said.join('|'));
    assert.ok(said.includes('~ action mayakown: remote-protocol udp -> tcp') && said.some((l) => /^~ action mayakown: remote-log-format \S+ -> cef$/.test(l)), said.join('|'));
    assert.deepEqual(said.slice(2), ['= 1 rule(s) of action mayakown stay as they are', 'Mayak: 2 change(s), none made yet']);
    assert.equal(await all(), was, 'a look changed something');
    // the template itself, twice; then there is nothing to change
    await run(id, cefCommands(HOST, port), rw);
    was = await all();
    await run(id, cefCommands(HOST, port), rw);
    assert.equal(await all(), was, 'the second run changed something');
    assert.deepEqual(await run(id, cefLook(HOST, port)), ['= 1 rule(s) of action mayakown stay as they are', 'Mayak: nothing to change']);
  }
  await call('DELETE', `/api/devices/${made.body.id}`);
  assert.equal(await others(), untouched);
});

test('queue 84: an action named mayak that points to an old server is turned to this one', { timeout: 60000, skip: REMOTE }, async () => {
  await clean();
  await asAdmin('/system logging action add name=mayak target=remote remote=192.0.2.77 remote-port=5514; /system logging add action=mayak topics=info');
  // another program's syslog on the same machine, another port: not ours
  await asAdmin(`/system logging action add name=mayakother target=remote remote=${HOST} remote-port=${port - 1}`);
  await asAdmin(cefCommands(HOST, port));
  const list = await actions();
  assert.deepEqual(list.map((a) => [a.name, a.remote, a['remote-port'], a['remote-protocol']]), [['mayak', HOST, String(port), 'tcp'], ['mayakother', HOST, String(port - 1), 'udp']]);
  assert.deepEqual(await rules('mayak'), [['info', 'false']]);
  assert.equal(await others(), untouched);
});
