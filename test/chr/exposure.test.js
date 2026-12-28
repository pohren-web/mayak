// Is an open service closed by the firewall? (SPEC M16.8) against a real
// RouterOS 7 CHR, over SSH and over REST with the read-only account. The
// throw-away VM's admin adds an interface list and two input rules first and
// removes them afterwards:
//   #a accept telnet only from an address list (some sources: not open to all)
//   #b drop ftp arriving on ether1 (the uplink picked in Mayak)
// So ftp is closed by #b; telnet, with no rule for every stranger, is open
// unless the CHR's own rules close it. ether1 is the uplink because it is in
// the interface list MAYAK-WAN (no comment names a provider; SPEC M17.2). Above all: the filter must reach the
// judge with its matchers - the "stats" print of the Firewall tab has none
// (a real router, 2026-12-16), and a rule without them would look like
// "drop everything".
//
// The router's own DNS (queue 91) answers others for the time of the test: a
// drop of UDP 53 in the filter leaves TCP open, one of TCP 53 in raw closes
// it, and the router's backup says the same as the router.
//
// Which interfaces RouterOS counts to all-ethernet, all-ppp and all-vlan
// (queue 125) is measured, not read somewhere: pings leave through a port, a
// bridge, a VLAN and a real PPPoE session (ether2 and ether3 joined by a cable
// of this test), and rules count them.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/*.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const HTTPS_PORT = Number(process.env.CHR_HTTPS_PORT || 8443);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const made = []; // [menu path, .id] to remove afterwards, newest first

let srv;
let token;

async function rest(method, path, body) {
  const r = await fetch(`${ADMIN_REST}${path}`, { method, headers: admin, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  assert.ok(r.ok, `${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}
async function add(path, body) {
  const x = await rest('PUT', path, body);
  made.unshift([path, x['.id']]);
  return x;
}

let services;
let dnsWas;
before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  services = await rest('GET', '/ip/service');
  dnsWas = (await rest('GET', '/ip/dns'))['allow-remote-requests'];
  await rest('POST', '/ip/dns/set', { 'allow-remote-requests': 'yes' });
  await add('/interface/list', { name: 'MAYAK-WAN' });
  await add('/interface/list/member', { list: 'MAYAK-WAN', interface: 'ether1' });
  await add('/ip/firewall/filter', { chain: 'input', action: 'accept', protocol: 'tcp', 'dst-port': '23', 'src-address-list': 'mayak-exp-nobody', comment: 'mayak-exp a' });
  await add('/ip/firewall/filter', { chain: 'input', action: 'drop', protocol: 'tcp', 'dst-port': '21', 'in-interface': 'ether1', comment: 'mayak-exp b' });
  await add('/ip/firewall/filter', { chain: 'input', action: 'drop', protocol: 'udp', 'dst-port': '53', 'in-interface-list': 'MAYAK-WAN', comment: 'mayak-exp c, "quoted"' });
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' });
  token = await adminToken(srv.base);
});
after(async () => {
  await srv?.stop();
  for (const [path, id] of made) await fetch(`${ADMIN_REST}${path}/${id}`, { method: 'DELETE', headers: admin });
  if (dnsWas !== undefined) await rest('POST', '/ip/dns/set', { 'allow-remote-requests': dnsWas });
});

for (const [name, how] of [['chr-exp', { method: 'ssh', sshPort: SSH_PORT }], ['chr-exp-rest', { method: 'rest', apiPort: HTTPS_PORT }]]) {
  test(`${how.method}: open services judged against the real input chain`, { timeout: 180000 }, async (t) => {
    const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name, host: '127.0.0.1', ...how, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(dev.status, 201, dev.text);
    const id = dev.body.id;
    try {
      await waitFor(async () => ((await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body.status === 'online') || null, 60000, 500);
      const up = await waitFor(async () => {
        const x = await http(srv.base, 'GET', `/api/devices/${id}/uplinks`, { token });
        return x.body.uplinks?.length ? x : null;
      }, 60000, 1000);
      assert.deepEqual([up.body.picked, up.body.uplinks.map((u) => u.name)], [null, ['ether1']], 'the uplink by its interface list');
      const r = await waitFor(async () => {
        const x = await http(srv.base, 'GET', `/api/devices/${id}/exposure?fresh=1`, { token });
        return x.status === 200 && x.body.uplinks.includes('ether1') && x.body.services.length ? x : null;
      }, 60000, 1000);
      t.diagnostic(JSON.stringify(r.body.services));
      const filter = await rest('GET', '/ip/firewall/filter');
      const at = (comment) => filter.findIndex((x) => x.comment === comment);
      const by = Object.fromEntries(r.body.services.map((x) => [x.service, x]));
      const dns = by.dns; // the router's own, no IP service
      delete by.dns;
      // as the poller keeps them: dynamic entries (connections in use, btest, discover, ...) left out
      const open = services.filter((s) => s.dynamic !== 'true' && s.disabled !== 'true' && !s.address && !s['available-from']).map((s) => s.name);
      assert.deepEqual(Object.keys(by).sort(), open.sort(), 'exactly the services enabled with no "available from"');
      if (by.ftp) {
        assert.equal(by.ftp.verdict, 'closed', by.ftp.why);
        assert.equal(by.ftp.rule, at('mayak-exp b'), 'closed by our drop, numbered as RouterOS numbers the filter');
      }
      if (by.telnet) {
        assert.notEqual(by.telnet.rule, at('mayak-exp a'), 'an accept from a list opens it only for that list');
        assert.notEqual(by.telnet.verdict, 'closed', `no rule closes telnet for a stranger: ${by.telnet.why}`);
      }
      assert.ok(by.ftp || by.telnet, `neither ftp nor telnet is open on the CHR: ${JSON.stringify(open)}`);

      // queue 91: UDP is dropped, TCP forgotten; then TCP is dropped in raw
      assert.deepEqual([dns.verdict, dns.port], ['open', 53], dns.why);
      assert.match(dns.why, /^TCP: from ether1: /);
      const drop = await add('/ip/firewall/raw', { chain: 'prerouting', action: 'drop', protocol: 'tcp', 'dst-port': '53', 'in-interface': 'ether1', comment: 'mayak-exp d' });
      try {
        const now = (await http(srv.base, 'GET', `/api/devices/${id}/exposure?fresh=1`, { token })).body.services.find((x) => x.service === 'dns');
        assert.equal(now.verdict, 'closed', now.why);
        assert.match(now.why, /^UDP: ether1: rule #\d+ drops it; TCP: ether1: rule #\d+ in raw drops it$/);
        if (how.method === 'ssh') {
          const saved = await http(srv.base, 'POST', `/api/devices/${id}/backup`, { token });
          assert.equal(saved.body.complete, true, saved.text);
          const s = (await http(srv.base, 'GET', `/api/security?device=${id}`, { token })).body;
          assert.deepEqual([s.openDNS, s.dns], [[], { judged: 1, closed: 1, noBackup: 0 }], 'the backup says what the router says');
        }
      } finally {
        await rest('DELETE', `/ip/firewall/raw/${drop['.id']}`);
        made.splice(made.findIndex(([, x]) => x === drop['.id']), 1);
      }
      if (how.method === 'ssh') {
        await http(srv.base, 'POST', `/api/devices/${id}/backup`, { token });
        const [row] = (await http(srv.base, 'GET', `/api/security?device=${id}`, { token })).body.openDNS;
        assert.equal(row?.verdict, 'open', JSON.stringify(row));
        assert.match(row.why, /^TCP: from ether1: /);
      }
    } finally {
      await http(srv.base, 'DELETE', `/api/devices/${id}`, { token });
    }
  });
}

test('queue 125: what all-ethernet, all-ppp and all-vlan take is what the judge believes', { timeout: 120000 }, async (t) => {
  // a frame leaving ether2 comes in on ether3, and back (scripts/chr/ci-chr.sh)
  const ends = [];
  for (const [from, to] of [[19102, 19003], [19103, 19002]]) {
    const s = dgram.createSocket('udp4');
    await new Promise((ok, no) => { s.once('error', no); s.bind(from, '127.0.0.1', ok); });
    ends.push([s, to]);
  }
  ends.forEach(([s, to], i) => s.on('message', (m) => ends[1 - i][0].send(m, to, '127.0.0.1')));
  const mine = made.length;
  const kinds = { ether3: 'ether', 'exp-br': 'bridge', 'exp-vlan': 'vlan', 'exp-pppoe': 'pppoe-out' };
  const groups = ['all-ethernet', 'all-ppp', 'all-vlan'];
  try {
    await add('/interface/bridge', { name: 'exp-br', 'protocol-mode': 'none' });
    await add('/interface/vlan', { name: 'exp-vlan', interface: 'ether3', 'vlan-id': '77' });
    await add('/ppp/secret', { name: 'exp-u', password: 'exp-p', service: 'pppoe', 'local-address': '10.77.5.1', 'remote-address': '10.77.5.2' });
    await add('/interface/pppoe-server/server', { 'service-name': 'exp', interface: 'ether2', disabled: 'no' });
    await add('/interface/pppoe-client', { name: 'exp-pppoe', interface: 'ether3', user: 'exp-u', password: 'exp-p', disabled: 'no' });
    let net = 20;
    const target = { 'exp-pppoe': '10.77.5.1' };
    for (const name of ['ether3', 'exp-br', 'exp-vlan']) {
      await add('/ip/address', { address: `10.77.${++net}.1/24`, interface: name });
      target[name] = `10.77.${net}.9`;
      await add('/ip/arp', { address: target[name], 'mac-address': '02:00:00:00:00:09', interface: name });
    }
    const rule = (what, more) => add('/ip/firewall/filter', { chain: 'output', action: 'passthrough', protocol: 'icmp', comment: `mayak-exp ${what}`, ...more });
    for (const name of Object.keys(kinds)) {
      await rule(`${name} itself`, { 'out-interface': name });
      for (const g of groups) await rule(`${name} ${g}`, { 'out-interface': g, 'dst-address': target[name] });
    }
    await waitFor(async () => (await rest('GET', '/interface')).find((x) => x.name === 'exp-pppoe')?.running === 'true' || null, 30000, 500);
    for (const x of await rest('GET', '/interface')) if (kinds[x.name]) assert.equal(x.type, kinds[x.name], x.name);
    const ping = (name, count) => rest('POST', '/ping', { address: target[name], count: String(count), interval: '50ms', interface: name });
    const packets = async () => Object.fromEntries((await rest('POST', '/ip/firewall/filter/print', { stats: '' })).filter((x) => /^mayak-exp /.test(x.comment || '')).map((x) => [x.comment.slice(10), Number(x.packets)]));
    // RouterOS answers "added" about a second before a rule works, and rules
    // start one after the other (measured 2026-12-24: pings sent at once were
    // counted by some of them): once the last one counts, all do
    await rule('works', { 'dst-address': target.ether3 });
    await waitFor(async () => { await ping('ether3', 1); return (await packets()).works > 0 || null; }, 20000, 500);
    const was = await packets();
    for (const name of Object.keys(kinds)) await ping(name, 10);
    const now = await packets();
    const counted = Object.fromEntries(Object.keys(now).map((k) => [k, now[k] - was[k]]));
    t.diagnostic(JSON.stringify(counted));
    const src = fs.readFileSync(new URL('../../internal/poller/exposure.go', import.meta.url), 'utf8');
    const believed = Object.fromEntries([.../var groups = map\[string\]string\{(.*)\}/.exec(src)[1].matchAll(/"([^"]+)": "([^"]*)"/g)].map((m) => [m[1], m[2]]));
    assert.deepEqual(Object.keys(believed).sort(), Object.values(kinds).sort(), 'every type the judge decides is counted here');
    for (const [name, kind] of Object.entries(kinds)) {
      assert.equal(counted[`${name} itself`], 10, `the pings left through ${name}`);
      for (const g of groups) assert.equal(counted[`${name} ${g}`], believed[kind] === g ? 10 : 0, `${kind} in ${g}`);
    }

    // and a real drop for all-ethernet closes a service on ether1
    const drop = await add('/ip/firewall/filter', { chain: 'input', action: 'drop', protocol: 'udp', 'dst-port': '53', 'in-interface': 'all-ethernet', comment: 'mayak-exp e' });
    const drop2 = await add('/ip/firewall/raw', { chain: 'prerouting', action: 'drop', protocol: 'tcp', 'dst-port': '53', 'in-interface': 'all-ethernet', comment: 'mayak-exp f' });
    assert.ok(drop['.id'] && drop2['.id']);
    const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'chr-exp-groups', host: '127.0.0.1', method: 'rest', apiPort: HTTPS_PORT, username: 'mayak-ro', password: PASSWORD } });
    assert.equal(dev.status, 201, dev.text);
    try {
      const dns = await waitFor(async () => {
        const x = await http(srv.base, 'GET', `/api/devices/${dev.body.id}/exposure?fresh=1`, { token });
        return x.status === 200 && x.body.uplinks.includes('ether1') ? x.body.services.find((o) => o.service === 'dns') : null;
      }, 60000, 1000);
      assert.equal(dns.verdict, 'closed', dns.why);
      assert.match(dns.why, /TCP: ether1: rule #\d+ in raw drops it$/);
    } finally { await http(srv.base, 'DELETE', `/api/devices/${dev.body.id}`, { token }); }
  } finally {
    for (const [path, id] of made.splice(0, made.length - mine)) await fetch(`${ADMIN_REST}${path}/${id}`, { method: 'DELETE', headers: admin });
    ends.forEach(([s]) => s.close());
  }
});
