// Syslog in tests: a port the receiver can take, and sending to it.
import dgram from 'node:dgram';
import net from 'node:net';
import { waitFor, reserve } from './server.js';

// A port the receiver can take for TCP and UDP both. The system hands out
// ephemeral ports (49152–65535 on Windows) one after another, and Windows
// keeps whole ranges of them for itself (Hyper-V, WSL, Docker: `netsh int
// ipv4 show excludedportrange protocol=tcp|udp`) — for TCP and for UDP
// apart. With many test servers starting at once, the next ephemeral port
// of one protocol sat in a range of the other again and again. A random
// port below the ephemeral range is handed out to nobody; both are checked.
function bindable(p, host) {
  const udp = new Promise((resolve) => {
    const s = dgram.createSocket('udp4');
    s.once('error', () => { s.close(); resolve(false); });
    s.bind(p, host, () => s.close(() => resolve(true)));
  });
  const tcp = new Promise((resolve) => {
    const s = net.createServer();
    s.once('error', () => resolve(false));
    s.listen(p, host, () => s.close(() => resolve(true)));
  });
  return Promise.all([udp, tcp]).then(([u, t]) => u && t);
}

// host: where the receiver will listen - '0.0.0.0' for a test that puts it on
// every address, so a port some other program holds on one of them is not picked.
export async function syslogPort(host = '127.0.0.1') {
  for (let i = 0; i < 100; i++) {
    const p = 20000 + Math.floor(Math.random() * 29000);
    if (await bindable(p, host) && reserve(p)) return p;
  }
  throw new Error('no port free for both TCP and UDP');
}

// One message over UDP to 127.0.0.1:port.
export function udpSend(port, msg) {
  return new Promise((resolve, reject) => {
    const s = dgram.createSocket('udp4');
    s.send(Buffer.from(msg), port, '127.0.0.1', (err) => { s.close(); err ? reject(err) : resolve(); });
  });
}

// Messages over one TCP connection to 127.0.0.1:port, a line each, in order.
// Only syslog over TCP may lead to an automatic block (REVIEW S3).
export function tcpSend(port, ...msgs) {
  return new Promise((resolve, reject) => {
    const c = net.createConnection({ port, host: '127.0.0.1' }, () => {
      c.end(msgs.map((m) => m + '\n').join(''));
    });
    c.once('error', reject);
    c.once('close', () => resolve());
  });
}

// A RouterOS 7.24.4 event in the CEF format (remote-log-format=cef), byte for
// byte as a CHR sent it (test/fixtures/routeros/7.24.4/chr-syslog-line-breaks):
// no priority, the router's identity, the topics in the header, the text in
// msg= with "=" and "\" escaped, then the fields RouterOS adds itself. The
// event ends with CR LF: tcpSend adds the LF.
export const cef = (topics, rest, host = 'CHR') =>
  `Nov 13 18:53:18 ${host} CEF:0|MikroTik|CHR QEMU Standard PC (Q35 + ICH9, 2009)|7.24.4 (stable)|10|${topics}|${topics.includes('error') ? 'High' : 'Low'}|dvchost=${host} dvc=10.0.2.15 msg=${rest}\r`;
// a failed login: RouterOS's own fields say who, how and from where
export const cefFailure = (ip, { user = 'admin', via = 'ssh', host } = {}) =>
  cef('system,error,critical', `login failure for user ${user} from ${ip} via ${via} app=${via} duser=${user} outcome=failure src=${ip} `, host);
export const cefLogin = (user, ip, { via = 'ssh', host } = {}) =>
  cef('system,info,account', `user ${user} logged in from ${ip} via ${via} app=${via} duser=${user} outcome=success src=${ip} `, host);
// What RouterOS makes of ONE failed login from `real` whose user name is
// "x", a line break, a whole failure line naming `victim`, a line break, "y":
// five events - the record of its log is cut at the line breaks, the fields
// (extra-info) too. None of the pieces has outcome= and src= (attack review A6).
export const cefSplit = (victim, real, via = 'ssh') => [
  'login failure for user x',
  `login failure for user admin from ${victim} via ssh`,
  `y from ${real} via ${via} app=${via} duser=x`,
  `login failure for user admin from ${victim} via ssh`,
  `y outcome\\=failure src\\=${real} `,
].map((rest) => cef('system,error,critical', rest));
// The same with the fields spelled out in the name - "x outcome=failure
// src=<victim> ", a line break, the failure line: RouterOS escapes every "="
// of the name, in the text and in duser alike.
export const cefSplitFields = (victim, real, via = 'ssh') => [
  `login failure for user x outcome\\=failure src\\=${victim} `,
  `login failure for user admin from ${victim} via ssh from ${real} via ${via} app=${via} duser=x outcome\\=failure src\\=${victim} `,
  `login failure for user admin from ${victim} via ssh outcome\\=failure src\\=${real} `,
].map((rest) => cef('system,error,critical', rest));

// Waits until everything sent before marker `mark` has been read by the
// login watch (IDS), not only stored. The receiver stores a batch and then
// hands its rows to the watch, so a stored marker says nothing about the
// rows before it in the same batch. Batches are written one after another
// by one loop: a second marker, sent once the first is stored, lands in a
// later batch, and when it is stored the batch with the first was read.
// stored(text): resolves truthy once a log row with that text is stored.
export async function watched(port, mark, stored) {
  await waitFor(() => stored(mark), 15000, 200);
  const next = `${mark}-next`;
  await udpSend(port, `<30>system,info ${next}`);
  await waitFor(() => stored(next), 15000, 200);
}
