// The release archives (scripts/build.mjs -> scripts/zip.mjs). A build on
// Windows packed the Linux and macOS binaries with the system tar, which
// wrote `mayak` as rw-rw-rw-: unpacked on Linux it would not start
// ("permission denied"). The archives are written by the build itself now,
// the same on every system, and say what each entry's mode is.
// Read back here with a tool that is not ours: the system's bsdtar on Windows
// (it lists the modes an archive holds), unzip elsewhere (it sets them).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const win = process.platform === 'win32';
const bsdtar = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe');

// a package as the build lays it out: the binary, a notice in a folder, a script
function packageDir(name) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mayak-zip-'));
  const dir = path.join(tmp, name);
  fs.mkdirSync(path.join(dir, 'LICENSES'), { recursive: true });
  const files = {
    mayak: crypto.randomBytes(300000), // does not compress: stored
    'LICENSES/THIRD-PARTY-NOTICES.txt': Buffer.from('MIT License\n'.repeat(5000)), // compresses well
    'install.cmd': Buffer.from('@echo off\r\n'),
    'empty.txt': Buffer.alloc(0),
  };
  for (const [f, data] of Object.entries(files)) fs.writeFileSync(path.join(dir, f), data);
  return { tmp, dir, files };
}

test('a release archive: every file comes back byte for byte, and `mayak` is executable', async () => {
  const { zipDir } = await import(pathToFileURL(path.join(ROOT, 'scripts', 'zip.mjs')).href);
  const name = 'Mayak-9.9.9-linux-amd64';
  const { tmp, dir, files } = packageDir(name);
  try {
    const zip = path.join(tmp, `${name}.zip`);
    zipDir(dir, zip, (rel) => (rel === 'mayak' ? 0o755 : 0o644));
    assert.deepEqual([...fs.readFileSync(zip).subarray(0, 4)], [0x50, 0x4b, 0x03, 0x04], 'a zip archive');

    // unpacked by a tool that is not ours
    const out = path.join(tmp, 'out');
    fs.mkdirSync(out);
    if (win) execFileSync(bsdtar, ['-x', '-f', zip, '-C', out]);
    else execFileSync('unzip', ['-q', zip, '-d', out]);
    for (const [f, data] of Object.entries(files)) {
      assert.ok(fs.readFileSync(path.join(out, name, f)).equals(data), `${f} came back changed`);
    }
    assert.deepEqual(fs.readdirSync(path.join(out, name)).sort(), ['LICENSES', 'empty.txt', 'install.cmd', 'mayak']);

    // the modes: Windows has none on disk, so there the archive's listing is read
    if (win) {
      const list = execFileSync(bsdtar, ['-t', '-v', '-f', zip], { encoding: 'utf8' }).split(/\r?\n/).filter(Boolean);
      const mode = (f) => (list.find((l) => l.endsWith(` ${name}/${f}`)) || '').split(' ')[0];
      assert.equal(mode('mayak'), '-rwxr-xr-x', list.join('\n'));
      assert.equal(mode('install.cmd'), '-rw-r--r--');
      assert.equal(mode('LICENSES/THIRD-PARTY-NOTICES.txt'), '-rw-r--r--');
      assert.equal(mode('LICENSES/'), 'drwxr-xr-x');
      assert.equal(mode(''), 'drwxr-xr-x');
    } else {
      const mode = (f) => fs.statSync(path.join(out, name, f)).mode & 0o777;
      assert.equal(mode('mayak'), 0o755);
      assert.equal(mode('install.cmd'), 0o644);
      assert.equal(mode('LICENSES/THIRD-PARTY-NOTICES.txt'), 0o644);
      assert.equal(mode('LICENSES'), 0o755);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('the build packs with it: `mayak` 0755 in every archive, whatever system builds', () => {
  const src = fs.readFileSync(path.join(ROOT, 'scripts', 'build.mjs'), 'utf8');
  assert.match(src, /from '\.\/zip\.mjs'/, 'build.mjs does not use scripts/zip.mjs');
  assert.doesNotMatch(src, /execFileSync\((tar|'zip'|'bsdtar')/, 'build.mjs still packs with a system tool');
});
