// Known vulnerabilities of what is linked into the binary (audit D5): the
// standard library of the Go that builds it, and every module. Asked from OSV
// (api.osv.dev), which holds the Go vulnerability database; only names and
// versions of public packages are sent.
//
//   node scripts/vulncheck.mjs        exit code 1: something found, or OSV did not answer
//
// A record counts when a package it names is linked for one of our systems:
// golang.org/x/crypto has a record about openpgp, which Mayak does not use.
// A step of every release (docs/DEVELOPING.md) and of CI.
import { execFile } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const GO = process.env.GO || 'go';
const OSV = 'https://api.osv.dev/v1';
const run = promisify(execFile);

// linkedOf: the packages and modules of `go list -deps` lines "import path|module|version".
export function linkedOf(text) {
  const packages = new Set();
  const modules = new Map();
  for (const line of text.split(/\r?\n/).filter(Boolean)) {
    const [pkg, mod, version] = line.split('|');
    packages.add(pkg);
    if (mod && version) modules.set(mod, version.replace(/^v/, ''));
  }
  return { packages, modules };
}

// concerns: the record is about something linked. One that names no packages
// counts (nobody said it does not); "toolchain" is what builds the program.
export function concerns(record, name, packages) {
  if (record.withdrawn) return false;
  const mine = (record.affected ?? []).filter((a) => a.package?.name === name);
  const paths = mine.flatMap((a) => (a.ecosystem_specific?.imports ?? []).map((i) => i.path));
  return name === 'toolchain' || !paths.length || paths.some((p) => packages.has(p));
}

export function fixedIn(record, name) {
  const all = (record.affected ?? []).filter((a) => a.package?.name === name)
    .flatMap((a) => (a.ranges ?? []).flatMap((r) => (r.events ?? []).map((e) => e.fixed).filter(Boolean)));
  return [...new Set(all)];
}

async function ask(url, body) {
  const res = await fetch(url, { signal: AbortSignal.timeout(30000), ...(body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {}) });
  if (!res.ok) throw new Error(`OSV: HTTP ${res.status} for ${url}`);
  return res.json();
}

async function main() {
  const list = (GOOS) => run(GO, ['list', '-deps', '-f', '{{.ImportPath}}|{{with .Module}}{{if not .Main}}{{.Path}}|{{.Version}}{{end}}{{end}}', './cmd/mayak'],
    { cwd: ROOT, maxBuffer: 16 << 20, env: { ...process.env, CGO_ENABLED: '0', GOOS, GOARCH: 'amd64' } }).then((r) => r.stdout);
  const [version, ...texts] = await Promise.all([
    run(GO, ['env', 'GOVERSION'], { cwd: ROOT }).then((r) => r.stdout.trim().replace(/^go/, '')), ...['windows', 'linux', 'darwin'].map(list)]);
  const { packages, modules } = linkedOf(texts.join('\n'));
  const asked = [['stdlib', version], ['toolchain', version], ...[...modules].sort()];
  const { results } = await ask(`${OSV}/querybatch`, { queries: asked.map(([name, v]) => ({ package: { ecosystem: 'Go', name }, version: v })) });
  const found = [];
  await Promise.all(asked.flatMap(([name, v], i) => (results[i].vulns ?? []).map(async ({ id }) => {
    const rec = await ask(`${OSV}/vulns/${encodeURIComponent(id)}`);
    if (concerns(rec, name, packages)) found.push(`${name} ${v}: ${id} ${(rec.aliases ?? []).join(' ')} - ${(rec.summary ?? '').trim()} (fixed in ${fixedIn(rec, name).join(', ') || 'nothing yet'})`);
  })));
  found.sort().forEach((f) => console.log(f));
  console.log(`Go ${version} and ${modules.size} modules (${packages.size} packages linked): ${found.length ? `${found.length} known vulnerabilities` : 'no known vulnerabilities'}`);
  if (found.length) process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => { console.error(`vulnerabilities not checked: ${e.message}`); process.exitCode = 1; });
}
