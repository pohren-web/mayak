// A zip archive of one directory, written here - not by `zip`, `tar` or
// PowerShell - so a release built on Windows is the same as one built on
// Linux. Windows has no file modes: the system tar packed the Linux and macOS
// binaries as rw-rw-rw-, and `mayak` unpacked there would not start. The
// caller says each file's mode; it is stored the way Info-ZIP does (made by
// Unix, the mode in the upper half of the external attributes), which is what
// unzip, bsdtar and macOS's Archive Utility read back.
//
//   zipDir(dir, zipFile, (relPath) => 0o755 | 0o644)
//
// Entries are named <basename of dir>/..., sorted, with forward slashes;
// directories are entries of their own (0755). Deflate, or stored when that is
// not smaller. No zip64: a file or an archive of 4 GiB is an error.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const MADE_BY_UNIX = (3 << 8) | 20; // host system 3 = Unix, format 2.0
const UTF8_NAMES = 0x0800;
const LIMIT = 0xffffffff;

// The files and directories under dir, each directory before what is in it.
function walk(dir, rel = '') {
  const out = [];
  for (const name of fs.readdirSync(path.join(dir, rel)).sort()) {
    const r = rel ? `${rel}/${name}` : name;
    const st = fs.statSync(path.join(dir, r));
    if (st.isDirectory()) out.push({ rel: `${r}/`, dir: true, mtime: st.mtime }, ...walk(dir, r));
    else if (st.isFile()) out.push({ rel: r, dir: false, mtime: st.mtime });
    else throw new Error(`${path.join(dir, r)}: neither a file nor a directory`);
  }
  return out;
}

// MS-DOS date and time (local, 2 s steps; 1980 at the earliest).
function dosTime(d) {
  const year = Math.max(d.getFullYear(), 1980);
  return {
    time: (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1),
    date: ((year - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate(),
  };
}

export function zipDir(dir, zipFile, modeOf) {
  const base = path.basename(dir);
  const entries = [{ rel: '', dir: true, mtime: fs.statSync(dir).mtime }, ...walk(dir)];
  const chunks = [];
  const central = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(`${base}/${e.rel}`, 'utf8');
    const data = e.dir ? Buffer.alloc(0) : fs.readFileSync(path.join(dir, e.rel));
    const deflated = e.dir || data.length === 0 ? data : zlib.deflateRawSync(data, { level: 9 });
    const stored = deflated.length >= data.length;
    const body = stored ? data : deflated;
    if (data.length >= LIMIT || offset + body.length >= LIMIT) throw new Error(`${zipFile}: too large for a zip without zip64`);
    const perm = e.dir ? 0o755 : modeOf(e.rel) & 0o777;
    const { time, date } = dosTime(e.mtime);
    const crc = zlib.crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(UTF8_NAMES, 6);
    local.writeUInt16LE(stored ? 0 : 8, 8);
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(date, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    chunks.push(local, name, body);

    const head = Buffer.alloc(46);
    head.writeUInt32LE(0x02014b50, 0);
    head.writeUInt16LE(MADE_BY_UNIX, 4);
    head.writeUInt16LE(20, 6);
    head.writeUInt16LE(UTF8_NAMES, 8);
    head.writeUInt16LE(stored ? 0 : 8, 10);
    head.writeUInt16LE(time, 12);
    head.writeUInt16LE(date, 14);
    head.writeUInt32LE(crc, 16);
    head.writeUInt32LE(body.length, 20);
    head.writeUInt32LE(data.length, 24);
    head.writeUInt16LE(name.length, 28);
    // Unix: file type and permissions; the low byte keeps the DOS "directory" bit
    head.writeUInt32LE(((((e.dir ? 0o040000 : 0o100000) | perm) << 16) | (e.dir ? 0x10 : 0)) >>> 0, 38);
    head.writeUInt32LE(offset, 42);
    central.push(head, name);
    offset += local.length + name.length + body.length;
  }
  const dirSize = central.reduce((n, b) => n + b.length, 0);
  if (entries.length > 0xffff || offset + dirSize >= LIMIT) throw new Error(`${zipFile}: too large for a zip without zip64`);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(dirSize, 12);
  end.writeUInt32LE(offset, 16);
  fs.writeFileSync(zipFile, Buffer.concat([...chunks, ...central, end]));
  return zipFile;
}
