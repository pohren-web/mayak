// SBOM of one built binary (SPEC M0.7): CycloneDX 1.5 JSON from the module
// list Go writes into the binary itself (`go version -m`), so it names exactly
// what is linked in — no more, no less — with the Go version that built it.
//   node scripts/sbom.mjs <binary>     prints it
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const GO = process.env.GO || 'go';

// buildInfo: { go, path, deps: [{ path, version, sum }], settings: {k: v} }
export function buildInfo(binary) {
  const out = execFileSync(GO, ['version', '-m', binary], { encoding: 'utf8' });
  const info = { go: '', path: '', deps: [], settings: {} };
  for (const line of out.split(/\r?\n/)) {
    const f = line.split('\t');
    if (f.length === 1 && line.includes(': go')) info.go = line.split(': ').pop().trim();
    else if (f[1] === 'path') info.path = f[2];
    else if (f[1] === 'dep') info.deps.push({ path: f[2], version: f[3], sum: f[4] || '' });
    else if (f[1] === '=>' && info.deps.length) Object.assign(info.deps[info.deps.length - 1], { path: f[2], version: f[3], sum: f[4] || '' }); // a replacement
    else if (f[1] === 'build') {
      const [k, ...v] = f[2].split('=');
      info.settings[k] = v.join('=');
    }
  }
  if (!info.go || !info.deps.length) throw new Error(`${binary}: no Go build information`);
  return info;
}

export function sbom(binary, { version, goos, goarch, timestamp = new Date().toISOString() }) {
  const info = buildInfo(binary);
  const purl = (p, v) => `pkg:golang/${p.split('/').map(encodeURIComponent).join('/')}@${encodeURIComponent(v)}`;
  const components = [
    { type: 'library', 'bom-ref': `go-stdlib@${info.go}`, name: 'stdlib', version: info.go, purl: purl('stdlib', info.go), description: 'Go standard library' },
    ...info.deps.map((d) => ({
      type: 'library', 'bom-ref': `${d.path}@${d.version}`, name: d.path, version: d.version, purl: purl(d.path, d.version),
      ...(d.sum ? { properties: [{ name: 'go:module:sum', value: d.sum }] } : {}),
    })),
  ];
  const body = {
    bomFormat: 'CycloneDX', specVersion: '1.5', version: 1,
    metadata: {
      timestamp,
      tools: { components: [{ type: 'application', name: 'mayak scripts/sbom.mjs' }] },
      component: {
        type: 'application', 'bom-ref': 'mayak', name: 'Mayak', version, licenses: [{ license: { id: 'AGPL-3.0-only' } }],
        properties: [{ name: 'go:os', value: goos }, { name: 'go:arch', value: goarch }, { name: 'go:version', value: info.go },
          ...Object.entries(info.settings).filter(([k]) => ['CGO_ENABLED', '-trimpath', 'vcs.revision'].includes(k)).map(([k, v]) => ({ name: `go:build:${k}`, value: v }))],
      },
    },
    components,
    dependencies: [{ ref: 'mayak', dependsOn: components.map((c) => c['bom-ref']) }],
  };
  // the serial number follows the content: the same binary, the same id
  const h = crypto.createHash('sha256').update(JSON.stringify({ ...body, metadata: { ...body.metadata, timestamp: '' } })).digest('hex');
  const serial = `urn:uuid:${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${'89ab'[parseInt(h[16], 16) % 4]}${h.slice(17, 20)}-${h.slice(20, 32)}`;
  return { bomFormat: body.bomFormat, specVersion: body.specVersion, serialNumber: serial, ...body };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const bin = process.argv[2];
  if (!bin) { console.error('usage: node scripts/sbom.mjs <binary>'); process.exit(2); }
  console.log(JSON.stringify(sbom(bin, { version: 'unknown', goos: '', goarch: '' }), null, 2));
}
