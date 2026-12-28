// Turns raw RouterOS output recorded from a real device (test/lab/recorded/,
// git-ignored) into committable parser fixtures (test/fixtures/routeros/):
// MAC addresses, serial numbers / software ids, public IPv4 addresses and
// IP-Cloud DDNS names are replaced consistently across all files; everything
// else — including CRLF line endings and column padding — is kept byte for
// byte, because that is what the parsers must handle.
//
//   node scripts/mask-routeros-fixture.mjs <recorded-dir> <fixture-dir>
//
// Replacements keep the original length (a documentation address of the same
// length is chosen), so column alignment in `print` tables stays intact.
import fs from 'node:fs';
import path from 'node:path';

const [src, dst] = process.argv.slice(2);
if (!src || !dst) {
  console.error('usage: node scripts/mask-routeros-fixture.mjs <recorded-dir> <fixture-dir>');
  process.exit(2);
}

const maps = { mac: new Map(), ip: new Map(), serial: new Map() };
const usedIps = new Set();

// An unused RFC 5737 address with the same number of characters as `len`.
function docIp(len) {
  for (const prefix of ['192.0.2.', '203.0.113.', '198.51.100.']) {
    const digits = len - prefix.length;
    if (digits < 1 || digits > 3) continue;
    const [lo, hi] = [[1, 9], [10, 99], [100, 254]][digits - 1];
    for (let x = lo; x <= hi; x++) {
      if (!usedIps.has(prefix + x)) { usedIps.add(prefix + x); return prefix + x; }
    }
  }
  for (let x = 1; x <= 254; x++) { // no same-length address left: length changes
    if (!usedIps.has(`203.0.113.${x}`)) { usedIps.add(`203.0.113.${x}`); return `203.0.113.${x}`; }
  }
  throw new Error('out of documentation addresses');
}

function isPublic(ip) {
  const [a, b] = ip.split('.').map(Number);
  if (a === 10 || a === 127 || a === 0 || a >= 224) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 169 && b === 254) return false;
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
  if ((a === 192 && b === 0) || (a === 198 && b === 51) || (a === 203 && b === 0)) return false; // already documentation
  return true;
}

function mask(text) {
  return text
    .replace(/\b([0-9A-F]{2}:){5}[0-9A-F]{2}\b/gi, (m) => {
      if (!maps.mac.has(m)) maps.mac.set(m, `02:00:00:00:00:${String(maps.mac.size + 1).padStart(2, '0')}`);
      return maps.mac.get(m);
    })
    .replace(/(serial-number|software-id)([:=]\s*)([A-Za-z0-9-]+)/g, (_m, k, sep, v) => {
      if (!maps.serial.has(v)) maps.serial.set(v, `SN${String(maps.serial.size + 1).padStart(v.length - 2, '0')}`.slice(0, Math.max(v.length, 4)));
      return k + sep + maps.serial.get(v);
    })
    // an address, not a piece of a longer dotted number such as an SNMP OID
    .replace(/(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d]|\.\d)/g, (m) => {
      if (!isPublic(m)) return m;
      if (!maps.ip.has(m)) maps.ip.set(m, docIp(m.length));
      return maps.ip.get(m);
    })
    .replace(/\b[a-z0-9]+\.sn\.mynetname\.net\b/gi, 'example0000.sn.mynetname.net');
}

fs.mkdirSync(dst, { recursive: true });
const files = fs.readdirSync(src).filter((f) => fs.statSync(path.join(src, f)).isFile()).sort();
for (const f of files) {
  const raw = fs.readFileSync(path.join(src, f), 'latin1'); // byte-preserving
  fs.writeFileSync(path.join(dst, f), mask(raw), 'latin1');
}
console.log(`${files.length} files -> ${dst}`);
console.log(`masked: ${maps.mac.size} MAC, ${maps.serial.size} serial/software-id, ${maps.ip.size} public IPv4`);
