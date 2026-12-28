// SBOM (SPEC M0.7): built from the module list the binary under test carries,
// so it names exactly what is linked in.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { appCommand } from '../helpers/server.js';
import { sbom } from '../../scripts/sbom.mjs';

test('M0.7: CycloneDX SBOM of the binary under test', () => {
  const [bin] = appCommand();
  const doc = sbom(bin, { version: '9.9.9', goos: 'x', goarch: 'y', timestamp: '2026-12-18T00:00:00Z' });
  assert.equal(doc.bomFormat, 'CycloneDX');
  assert.equal(doc.specVersion, '1.5');
  assert.match(doc.serialNumber, /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(doc.metadata.component.name, 'Mayak');
  const names = doc.components.map((c) => c.name);
  for (const m of ['stdlib', 'modernc.org/sqlite', 'golang.org/x/crypto', 'github.com/gosnmp/gosnmp']) assert.ok(names.includes(m), `${m} missing`);
  for (const c of doc.components) assert.match(c.purl, /^pkg:golang\/.+@.+/);
  // exactly the modules `go version -m` names
  const deps = execFileSync(process.env.GO || 'go', ['version', '-m', bin], { encoding: 'utf8' }).split(/\r?\n/).filter((l) => l.startsWith('\tdep\t')).length;
  assert.equal(doc.components.length, deps + 1);
  assert.deepEqual(doc.dependencies[0].dependsOn.length, doc.components.length);
  assert.equal(sbom(bin, { version: '9.9.9', goos: 'x', goarch: 'y', timestamp: 'other' }).serialNumber, doc.serialNumber, 'same binary, same id');
});
