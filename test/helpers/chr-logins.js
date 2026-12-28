// Real failed logins on the throw-away CHR from chosen public addresses
// (queue 80: what the messages say is asked of the router's own log). The CHR
// sees this machine as 10.0.2.2, a private address that is never counted, so
// it attacks itself: the address is put on its loopback interface and a
// fetch from there signs in to its own REST service with a wrong password.
//
// An address of the router's own interface is never counted (queue 85, V2).
// So that this one plays a stranger, Mayak must not read it from the CHR: it
// is there only while realFailures runs, and the tests do not poll the CHR
// meanwhile (noPolls).
import assert from 'node:assert/strict';

const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`; // the throw-away VM's admin, empty password
const auth = `Basic ${Buffer.from('admin:').toString('base64')}`;
const COMMENT = 'mayak-test-attacker';

async function run(script) {
  const res = await fetch(`${ADMIN_REST}/execute`, {
    method: 'POST', headers: { 'content-type': 'application/json', authorization: auth }, body: JSON.stringify({ script, 'as-string': '' }),
  });
  const body = await res.text();
  assert.ok(res.ok && !/"error"|bad command|syntax error|expected|invalid value/i.test(body), `${script}: ${res.status} ${body}`);
}

// how many failed logins from ip the CHR has written down itself
export async function loggedFailures(ip) {
  const res = await fetch(`${ADMIN_REST}/log`, { headers: { authorization: auth } });
  assert.ok(res.ok, `log: ${res.status}`);
  return (await res.json()).filter((e) => (e['extra-info'] || '').includes(` outcome=failure src=${ip} `)).length;
}

const menu = (ip) => (ip.includes(':') ? '/ipv6 address' : '/ip address');

// n failed logins from ip in the CHR's log. RouterOS does not log every one
// of those that follow each other quickly: until they are there.
export async function realFailures(ip, n = 5, { keep = false } = {}) {
  const v6 = ip.includes(':');
  await run(`:if ([:len [${menu(ip)} find where address="${ip}/${v6 ? 128 : 32}"]] = 0) do={${menu(ip)} add address=${ip}/${v6 ? 128 : 32} interface=lo comment=${COMMENT}${v6 ? ' advertise=no' : ''}}`);
  const before = await loggedFailures(ip);
  try {
    for (let i = 0; i < 4 * n; i++) {
      await run(`:do {/tool fetch url="http://${v6 ? `[${ip}]` : ip}/rest/system/identity" user=nobody password=mayak-probe-wrong src-address=${ip} output=none} on-error={}`);
      if (await loggedFailures(ip) - before >= n) return;
      await new Promise((r) => setTimeout(r, 1000));
    }
  } finally {
    if (!keep) await run(`${menu(ip)} remove [find where address="${ip}/${v6 ? 128 : 32}"]`);
  }
  assert.fail(`the CHR logged only ${await loggedFailures(ip) - before} of ${n} failed logins from ${ip}`);
}

// noPolls: the device is polled once a day from now on, so an attacker's
// address is never read as one of the router's own. call: the test's request.
export async function noPolls(call, id, on = true) {
  const { name, host } = (await call('GET', `/api/devices/${id}`)).body;
  const r = await call('PUT', `/api/devices/${id}`, { name, host, pollIntervalMs: on ? 86400000 : null });
  assert.equal(r.status, 200, r.text);
  if (on) await new Promise((done) => setTimeout(done, 8000)); // a poll that is under way ends
}

export async function forgetAttackers() {
  await run(`/ip address remove [find where comment="${COMMENT}"]; /ipv6 address remove [find where comment="${COMMENT}"]`);
}
