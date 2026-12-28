// Queue 141 against a real RouterOS 7 CHR: the two commands the form of a new
// device shows (public/js/views/devices.js, accountHelp) are pasted as they
// stand, and Mayak gets in with the account they make, which may only read.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
const paste = async (script) => (await rest('POST', '/execute', { script, 'as-string': '' })).ret;
const drop = () => paste('/user remove [find where group=form-ro]; /user group remove [find where name=form-ro]');
let srv;
before(async () => { await drop(); srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' }); });
after(async () => { await srv?.stop(); await drop(); });

test('queue 141: the commands of the form make an account Mayak gets in with, and it only reads', { timeout: 120000 }, async (t) => {
  // the text of the form itself, its values filled in as the page does it
  const src = fs.readFileSync(new URL('../../public/js/views/devices.js', import.meta.url), 'utf8');
  const quoted = /const quoted = (\(x\) => .*?);/.exec(src);
  const text = /code\.value = (`.*`);/.exec(src);
  assert.ok(quoted && text, 'the form is written in another way: read it anew');
  const [user, password] = ['form.user', 'Pa"s$w\\ord-1x']; // a password that has to be quoted; RouterOS takes no space in a name
  const made = new Function('username', 'password', 'server', `const quoted = ${quoted[1]}; return ${text[1]};`)({ value: user }, { value: password }, { value: '10.0.2.2' });
  t.diagnostic(made);
  // the group of the CHR has the name already: another, or the first line would say so
  for (const line of made.replaceAll('mayak-ro', 'form-ro').split('\n')) assert.equal((await paste(line)).trim(), '', line);
  const token = await adminToken(srv.base);
  const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'form', host: '127.0.0.1', method: 'ssh', sshPort: Number(process.env.CHR_SSH_PORT || 2222), username: user, password } });
  assert.equal(dev.status, 201, dev.text);
  const d = await waitFor(async () => { const x = (await http(srv.base, 'GET', `/api/devices/${dev.body.id}`, { token })).body; return ['online', 'auth-failed'].includes(x.status) ? x : null; }, 90000, 500);
  assert.deepEqual([d.status, d.read_only], ['online', true], d.last_error);
});
