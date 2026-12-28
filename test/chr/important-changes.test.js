// Important changes (queue 165) and missed uplinks (queue 171) against a real
// RouterOS 7 CHR: the throw-away VM's admin makes one change after the other,
// Mayak takes a backup after each and has to say exactly that change, in its
// words. The exports in the Go tests are written by hand; what RouterOS makes
// of a change is seen only here. Everything is taken back afterwards.
//
// Not part of `npm test` (it needs the VM):
//   MAYAK_LAB_PASSWORD=... node --test --test-concurrency=1 "test/chr/important-changes.test.js"
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, http, adminToken, login, waitFor, TEST_ADMIN_PASSWORD } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const execute = async (script) => {
  const r = await fetch(`${ADMIN_REST}/execute`, { method: 'POST', headers: admin, body: JSON.stringify({ script, 'as-string': 'yes' }) });
  const said = (await r.json()).ret ?? '';
  assert.equal(said.trim(), '', `${script}: ${said}`);
};
const START = [
  '/interface list add name=ic-WAN; /interface list member add list=ic-WAN interface=ether1',
  '/ip service set telnet disabled=yes; /ip service set winbox address=192.0.2.0/24',
  '/ip firewall filter add chain=input action=drop in-interface-list=ic-WAN protocol=tcp dst-port=9 comment="ic wall"; /ip firewall filter add chain=forward action=drop connection-state=invalid comment="ic second"',
  '/ipv6 firewall filter add chain=input action=drop in-interface-list=ic-WAN protocol=tcp dst-port=9 comment="ic six"',
  '/system logging action add name=icremote target=remote remote=192.0.2.8; /system logging add action=icremote topics=info',
  '/ppp secret add name=ic-old password=Lab-Only-1 service=l2tp disabled=yes',
];
const END = '/user remove [find name=ic-eve]; /system scheduler remove [find name~"^ic"]; /system script remove [find name~"^ic"]; /system logging remove [find action=icremote]; /system logging action remove [find name=icremote]; '
  + '/ppp secret remove [find name~"^ic"]; /ip firewall nat remove [find comment~"^ic"]; /ip firewall filter remove [find comment~"^ic"]; /ipv6 firewall filter remove [find comment~"^ic"]; '
  + '/interface wireguard peers remove [find interface=ic-wg]; /interface wireguard remove [find name=ic-wg]; /interface pptp-server server set enabled=no; /interface l2tp-server server set enabled=no use-ipsec=no; /interface sstp-server server set enabled=no port=443; '
  + '/ip socks set enabled=no; /ip proxy set enabled=no; /ip dns set allow-remote-requests=no; /ip service set telnet disabled=no; /ip service set winbox address=""; '
  + '/ip dhcp-client remove [find interface=ether2]; /interface pppoe-client remove [find name~"^ic"]; /ip route remove [find comment~"^ic"]; /interface list member remove [find list=ic-WAN]; /interface list remove [find name=ic-WAN]';

// [what is done, what has to be said]; '' = nothing: no more is let in than before
const STEPS = [
  ['/ip service set telnet disabled=no', 'service-on telnet'],
  ['/ip service set winbox address=192.0.2.0/24,198.51.100.7/32', 'service-wider winbox'],
  ['/ip service set winbox address=192.0.2.8/32', ''],
  ['/ip service set winbox address=""', 'service-wider winbox'],
  ['/ip firewall filter set [find comment="ic wall"] log=yes', ''],
  ['/ip firewall filter set [find comment="ic wall"] dst-port=10', 'drop-changed ic wall'],
  ['/ip firewall filter disable [find comment="ic wall"]', 'drop-removed ic wall'],
  ['/ip firewall filter enable [find comment="ic wall"]', ''],
  ['/ip firewall filter move [find comment="ic second"] destination=[find comment="ic wall"]', ''],
  ['/ip firewall filter remove [find comment="ic second"]', 'drop-removed ic second'],
  ['/ip firewall filter add chain=input action=accept protocol=tcp dst-port=8291 comment="ic everybody"', 'accept-added ic everybody'],
  ['/ip firewall filter add chain=input action=accept protocol=tcp dst-port=8291 src-address=192.0.2.0/24 comment="ic office"', ''],
  ['/ipv6 firewall filter remove [find comment="ic six"]', 'drop-removed ic six'],
  ['/ip firewall nat add chain=dstnat action=dst-nat protocol=tcp dst-port=8000 to-addresses=192.0.2.9 to-ports=80 comment="ic camera"', 'port-forward ic camera'],
  ['/ip firewall nat add chain=srcnat action=masquerade out-interface-list=ic-WAN comment="ic nat"', ''],
  ['/interface pptp-server server set enabled=yes', 'vpn-on pptp'],
  ['/interface l2tp-server server set enabled=yes', 'vpn-on l2tp'],
  ['/interface sstp-server server set enabled=yes port=14443', 'vpn-on sstp'],
  ['/ppp secret add name=ic-anna password=Lab-Only-1', 'vpn-user ic-anna'],
  ['/ppp secret enable [find name=ic-old]', 'vpn-user ic-old'],
  ['/interface wireguard add name=ic-wg listen-port=13998', ''],
  ['/interface wireguard peers add interface=ic-wg public-key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=" allowed-address=192.0.2.50/32 name=ic-peer', 'vpn-user ic-peer'],
  ['/ip dns set allow-remote-requests=yes', 'dns-on dns'],
  ['/ip proxy set enabled=yes', 'proxy-on web-proxy'],
  ['/ip socks set enabled=yes', 'proxy-on socks'],
  ['/system scheduler add name=ic-daily interval=1d on-event=":log info ic"', 'scheduler-added ic-daily'],
  ['/system script add name=ic-script source=":log info ic"', 'script-added ic-script'],
  ['/system logging disable [find action=icremote]', 'logging-removed icremote'],
];

const ENV = { MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '5000' };
let srv; let token; let id;
const call = (method, url, body) => http(srv.base, method, url, { token, body });
const backup = async () => { const b = await call('POST', `/api/devices/${id}/backup`); assert.ok(b.body.complete, b.text); return b.body.backupId; };

before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  for (const s of START) await execute(s);
  srv = await startServer(ENV);
  token = await adminToken(srv.base);
  const dev = await call('POST', '/api/devices', { name: 'chr-changes', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: 'mayak-ro', password: PASSWORD });
  assert.equal(dev.status, 201, dev.text);
  id = dev.body.id;
  await waitFor(async () => ((await call('GET', `/api/devices/${id}`)).body.status === 'online') || null, 60000, 500);
});
after(async () => {
  await srv?.stop();
  for (const s of END.split('; ')) await execute(s).catch((e) => process.stderr.write(`${e.message}\n`));
});

test('one change after the other, each said as what it is', { timeout: 600000 }, async (t) => {
  let last = await backup();
  const wrong = [];
  for (const [script, want] of STEPS) {
    await execute(script);
    const now = await backup();
    const said = now === last ? '' : (await call('GET', `/api/backups/diff?a=${last}&b=${now}`)).body.notable.map((x) => `${x.kind} ${x.name}`).join('; ');
    if (now === last && !/ move /.test(script)) t.diagnostic(`no difference in the export: ${script}`);
    if (said !== want) wrong.push({ script, want, said });
    last = now;
  }
  assert.deepEqual(wrong, []);
  const listed = (await call('GET', '/api/config-changes')).body.flatMap((c) => c.items.map((x) => `${x.kind} ${x.name}`)).reverse();
  assert.deepEqual(listed.sort(), STEPS.map(([, w]) => w).filter(Boolean).sort(), 'the dashboard has each of them once');
});

// Accounts are not in an export: the poll reads them, at once after a start and
// then every few minutes.
test('a new account on the router and full rights for it, noticed by the poll', { timeout: 300000 }, async () => {
  const accounts = async () => ((await call('GET', `/api/devices/${id}/state`)).body.accounts || []).map((a) => a.name);
  const notable = async (want) => (await call('GET', '/api/config-changes')).body.some((c) => c.items.some((x) => `${x.kind} ${x.name}` === want)) || null;
  const again = async () => {
    await srv.stop({ keepData: true });
    srv = await startServer(ENV, { dataDir: srv.dataDir });
    token = (await login(srv.base, 'admin', TEST_ADMIN_PASSWORD)).accessToken;
  };
  await waitFor(async () => (await accounts()).includes('mayak-ro') || null, 90000, 1000);
  await execute('/user add name=ic-eve group=read password=Lab-Only-Pass-1');
  await again();
  await waitFor(() => notable('account-new ic-eve'), 90000, 1000);
  await execute('/user set [find name=ic-eve] group=full');
  await again();
  await waitFor(() => notable('account-rights ic-eve'), 90000, 1000);
  const all = (await call('GET', '/api/config-changes')).body.flatMap((c) => c.items).filter((x) => x.kind.startsWith('account-'));
  assert.deepEqual(all.map((x) => x.name), ['ic-eve', 'ic-eve'], 'the accounts that were there are not new');
});

test('interfaces that look like uplinks, by the export and the addresses of a real router', { timeout: 240000 }, async () => {
  const missed = async () => { await backup(); return ((await call('GET', '/api/security')).body.missedUplinks[0]?.interfaces || []).map((i) => `${i.name} ${i.why}`).sort(); };
  await waitFor(async () => ((await call('GET', `/api/devices/${id}/uplinks`)).body.uplinks?.some((u) => u.name === 'ether1')) || null, 90000, 1000);
  assert.deepEqual(await missed(), []);
  await execute('/ip dhcp-client add interface=ether2 disabled=no');
  await execute('/interface pppoe-client add name=ic-pppoe interface=ether3 user=x password=Lab-Only-1 add-default-route=yes disabled=no');
  const want = ['ether2 dhcp', 'ic-pppoe pppoe'];
  await waitFor(async () => JSON.stringify(await missed()) === JSON.stringify(want), 120000, 5000).catch(async () => assert.deepEqual(await missed(), want));
  await execute('/ip dhcp-client set [find interface=ether2] add-default-route=no');
  assert.deepEqual(await missed(), ['ic-pppoe pppoe']);
  await execute('/ip route add dst-address=0.0.0.0/0 gateway=ether2 distance=200 comment="ic route"');
  assert.deepEqual(await missed(), ['ether2 route', 'ic-pppoe pppoe']);
});
