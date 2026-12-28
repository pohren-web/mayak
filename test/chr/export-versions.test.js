// The same settings, exported by one RouterOS and by the next: what Mayak
// calls an important change (queue 165) must not come from the version alone,
// or an upgrade of the fleet would raise it for every router (queue 175). The
// throw-away VM gets a router's usual settings; its backup, taken by Mayak, is
// kept under MAYAK_EXPORT_OUT when that is set, for the fixtures of
// internal/backup/versions_test.go.
//
//   CHR_VERSION=7.25.3 MAYAK_EXPORT_OUT=/some/dir CHR_TESTS=test/chr/export-versions.test.js bash scripts/chr/native-chr.sh
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startServer, http, adminToken, waitFor } from '../helpers/server.js';

const PASSWORD = process.env.MAYAK_LAB_PASSWORD;
const SSH_PORT = Number(process.env.CHR_SSH_PORT || 2222);
const ADMIN_REST = `http://127.0.0.1:${process.env.CHR_HTTP_PORT || 8080}/rest`;
const admin = { authorization: `Basic ${Buffer.from('admin:').toString('base64')}`, 'content-type': 'application/json' };
const execute = async (script) => {
  const r = await fetch(`${ADMIN_REST}/execute`, { method: 'POST', headers: admin, body: JSON.stringify({ script, 'as-string': 'yes' }) });
  const said = (await r.json()).ret ?? '';
  assert.equal(said.trim(), '', `${script}: ${said}`);
};
// [what sets it, what takes it back]
const SETTINGS = [
  ['/interface list add name=mvWAN; /interface list add name=mvLAN; /interface list member add list=mvWAN interface=ether1', '/interface list member remove [find list=mvWAN]; /interface list remove [find name~"^mv"]'],
  ['/ip service set telnet,ftp,api disabled=yes; /ip service set winbox address=192.0.2.0/24,198.51.100.7/32; /ip service set ssh address=0.0.0.0/0', '/ip service set telnet,ftp,api disabled=no; /ip service set winbox,ssh address=""'],
  ['/ip firewall filter add chain=input action=accept connection-state=established,related,untracked comment="mv one"; /ip firewall filter add chain=input action=drop in-interface-list=mvLAN protocol=tcp dst-port=9 comment="mv two"; /ip firewall filter add chain=forward action=drop connection-state=invalid comment="mv three"', '/ip firewall filter remove [find comment~"^mv "]'],
  ['/ipv6 firewall filter add chain=input action=accept protocol=icmpv6 comment="mv six"; /ipv6 firewall filter add chain=input action=drop in-interface-list=mvLAN comment="mv seven"', '/ipv6 firewall filter remove [find comment~"^mv "]'],
  ['/ip firewall nat add chain=dstnat action=dst-nat protocol=tcp dst-port=8000 in-interface-list=mvWAN to-addresses=192.0.2.9 to-ports=80 comment="mv camera"', '/ip firewall nat remove [find comment="mv camera"]'],
  ['/ppp secret add name=mv-anna password=Lab-Only-1 service=l2tp; /ppp secret add name=mv-off password=Lab-Only-1 disabled=yes', '/ppp secret remove [find name~"^mv-"]'],
  ['/interface l2tp-server server set enabled=yes use-ipsec=required ipsec-secret=Lab-Only-Secret-1; /interface pptp-server server set enabled=yes; /interface sstp-server server set enabled=yes port=14443', '/interface l2tp-server server set enabled=no use-ipsec=no; /interface pptp-server server set enabled=no; /interface sstp-server server set enabled=no port=443'],
  ['/interface wireguard add name=mv-wg listen-port=13999; /interface wireguard peers add interface=mv-wg public-key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=" allowed-address=192.0.2.50/32 comment="mv peer"', '/interface wireguard peers remove [find interface=mv-wg]; /interface wireguard remove [find name=mv-wg]'],
  ['/ip dns set allow-remote-requests=yes servers=192.0.2.1; /snmp set enabled=yes; /ip proxy set enabled=yes; /ip socks set enabled=yes', '/ip dns set allow-remote-requests=no servers=""; /ip proxy set enabled=no; /ip socks set enabled=no'],
  ['/system scheduler add name=mv-daily interval=1d on-event=":log info mv"; /system script add name=mv-script source=":log info mv"', '/system scheduler remove [find name=mv-daily]; /system script remove [find name=mv-script]'],
  ['/system logging action add name=mvremote target=remote remote=192.0.2.8; /system logging add action=mvremote topics=info', '/system logging remove [find action=mvremote]; /system logging action remove [find name=mvremote]'],
];

let srv; let token; let id;
before(async () => {
  assert.ok(PASSWORD, 'MAYAK_LAB_PASSWORD not set: boot the CHR with scripts/chr/ci-chr.sh first');
  for (const [set] of SETTINGS) await execute(set);
  srv = await startServer({ MAYAK_PROVIDER: 'live', SEED_DEMO: 'false', MONITOR_INTERVAL_MS: '60000' });
  token = await adminToken(srv.base);
  const dev = await http(srv.base, 'POST', '/api/devices', { token, body: { name: 'chr-export', host: '127.0.0.1', method: 'ssh', sshPort: SSH_PORT, username: 'mayak-ro', password: PASSWORD } });
  assert.equal(dev.status, 201, dev.text);
  id = dev.body.id;
  await waitFor(async () => ((await http(srv.base, 'GET', `/api/devices/${id}`, { token })).body.status === 'online') || null, 60000, 500);
});
after(async () => {
  await srv?.stop();
  for (const [, undo] of SETTINGS.toReversed()) await execute(undo).catch((e) => process.stderr.write(`${e.message}\n`));
});

test('the settings are in the export, as this RouterOS writes them', { timeout: 120000 }, async (t) => {
  const b = await http(srv.base, 'POST', `/api/devices/${id}/backup`, { token });
  assert.ok(b.body.complete, b.text);
  const { text } = (await http(srv.base, 'GET', `/api/backups/${b.body.backupId}`, { token })).body;
  for (const mark of ['mv two', 'mv seven', 'mv camera', 'mv-anna', 'mv-wg', 'mvremote', 'mv-daily']) assert.ok(text.includes(mark), mark);
  const version = /by RouterOS (\S+)/.exec(text)[1];
  t.diagnostic(`RouterOS ${version}, ${text.split('\n').length} lines`);
  if (process.env.MAYAK_EXPORT_OUT) fs.writeFileSync(`${process.env.MAYAK_EXPORT_OUT}/export-${version}.rsc`, text);
});
