// Builds Mayak (Go backend, UI embedded).
//
//   node scripts/build.mjs          all six targets -> dist/Mayak-<ver>-<os>-<arch>/ + .zip + .sbom.cdx.json + SHA256SUMS.txt
//   node scripts/build.mjs --dev    this machine only -> dist-go/mayak[.exe] (what `npm test` runs)
//
// Pure-Go build (CGO_ENABLED=0): every target is cross-compiled from one
// machine. The version comes from package.json.
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { zipDir } from './zip.mjs';
import { sbom } from './sbom.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { version } = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const GO = process.env.GO || 'go';
const TARGETS = [['windows', 'amd64'], ['windows', 'arm64'], ['linux', 'amd64'], ['linux', 'arm64'], ['darwin', 'amd64'], ['darwin', 'arm64']];

function goBuild(goos, goarch, out, ver = version) {
  execFileSync(GO, ['build', '-trimpath', '-ldflags', `-s -w -X mayak/internal/config.Version=${ver}`, '-o', out, './cmd/mayak'], {
    cwd: ROOT, stdio: 'inherit', env: { ...process.env, CGO_ENABLED: '0', GOOS: goos, GOARCH: goarch },
  });
}

if (process.argv.includes('--dev')) {
  const goos = { win32: 'windows', darwin: 'darwin', linux: 'linux' }[process.platform];
  const goarch = { x64: 'amd64', arm64: 'arm64' }[process.arch];
  if (!goos || !goarch) throw new Error(`unsupported host ${process.platform}/${process.arch}`);
  const out = path.join(ROOT, 'dist-go', goos === 'windows' ? 'mayak.exe' : 'mayak');
  goBuild(goos, goarch, out, `${version}-dev`);
  console.log(`built ${path.relative(ROOT, out)}`);
  process.exit(0);
}

// Licence texts of the Go modules linked into the binary.
function thirdPartyNotices() {
  const lines = execFileSync(GO, ['list', '-deps', '-f', '{{with .Module}}{{if not .Main}}{{.Path}}|{{.Version}}|{{.Dir}}{{end}}{{end}}', './cmd/mayak'],
    { cwd: ROOT, encoding: 'utf8', env: { ...process.env, CGO_ENABLED: '0' } }).split('\n').filter(Boolean);
  const goLicence = path.join(execFileSync(GO, ['env', 'GOROOT'], { cwd: ROOT, encoding: 'utf8' }).trim(), 'LICENSE');
  if (!fs.existsSync(goLicence)) throw new Error(`Go's own licence is not at ${goLicence}`);
  const parts = [`${'='.repeat(78)}\nThe Go standard library and runtime\n${'='.repeat(78)}\n${fs.readFileSync(goLicence, 'utf8').trim()}\n`];
  for (const line of [...new Set(lines)].sort()) {
    const [mod, ver, dir] = line.split('|');
    const lic = dir && fs.existsSync(dir) ? fs.readdirSync(dir).find((f) => /^(licen[cs]e|copying)(\.|$)/i.test(f)) : null;
    const text = lic ? fs.readFileSync(path.join(dir, lic), 'utf8').trim() : '(licence file not found in the module)';
    parts.push(`${'='.repeat(78)}\n${mod} ${ver}\n${'='.repeat(78)}\n${text}\n`);
  }
  return `Third-party software linked into Mayak ${version}\n\n${parts.join('\n')}`;
}

// The archive is written by scripts/zip.mjs, the same on every system: the
// binary 0755, the rest 0644. A system tool would take the modes from the
// file system, and Windows has none - its tar packed `mayak` as rw-rw-rw-.
const modeOf = (rel) => (rel === 'mayak' || rel === 'mayak.exe' ? 0o755 : 0o644);

const dist = path.join(ROOT, 'dist');
fs.rmSync(dist, { recursive: true, force: true });
fs.mkdirSync(dist, { recursive: true });
const notices = thirdPartyNotices();
const sums = [];
for (const [goos, goarch] of TARGETS) {
  const name = `Mayak-${version}-${goos}-${goarch}`;
  const dir = path.join(dist, name);
  fs.mkdirSync(path.join(dir, 'LICENSES'), { recursive: true });
  const exe = path.join(dir, goos === 'windows' ? 'mayak.exe' : 'mayak');
  goBuild(goos, goarch, exe);
  fs.copyFileSync(path.join(ROOT, 'LICENSE'), path.join(dir, 'LICENSE')); // Mayak's own: AGPL-3.0
  fs.writeFileSync(path.join(dir, 'LICENSES', 'THIRD-PARTY-NOTICES.txt'), notices);
  if (goos === 'windows') {
    for (const f of fs.readdirSync(path.join(ROOT, 'packaging', 'windows'))) {
      fs.copyFileSync(path.join(ROOT, 'packaging', 'windows', f), path.join(dir, f));
    }
  } else { // how to install it, in English and Russian, for who has only the archive
    for (const f of ['INSTALL.en.md', 'INSTALL.md']) fs.copyFileSync(path.join(ROOT, 'docs', f), path.join(dir, f));
  }
  // what is linked into this binary (SPEC M0.7): CycloneDX, in the archive and next to it
  const bom = `${JSON.stringify(sbom(exe, { version, goos, goarch }), null, 2)}\n`;
  fs.writeFileSync(path.join(dir, 'sbom.cdx.json'), bom);
  fs.writeFileSync(path.join(dist, `${name}.sbom.cdx.json`), bom);
  sums.push(`${crypto.createHash('sha256').update(bom).digest('hex')}  ${name}.sbom.cdx.json`);
  // the Zabbix template (SPEC M11, docs/ZABBIX.md) in every archive
  fs.mkdirSync(path.join(dir, 'zabbix'));
  fs.copyFileSync(path.join(ROOT, 'packaging', 'zabbix', 'mayak_fleet_template.json'), path.join(dir, 'zabbix', 'mayak_fleet_template.json'));
  const zip = zipDir(dir, path.join(dist, `${name}.zip`), modeOf);
  const sha = crypto.createHash('sha256').update(fs.readFileSync(zip)).digest('hex');
  sums.push(`${sha}  ${path.basename(zip)}`);
  console.log(`${path.basename(zip)}  ${(fs.statSync(exe).size / 1048576).toFixed(1)} MB binary`);
}
fs.writeFileSync(path.join(dist, 'SHA256SUMS.txt'), sums.join('\n') + '\n');
console.log('dist/SHA256SUMS.txt written');
