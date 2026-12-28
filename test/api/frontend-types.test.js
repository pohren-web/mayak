// The pages are checked before a release, not in the browser (queue 73,
// REVIEW MNT-2): a name that is not there, a wrong call, an import of nothing
// and what is never used. TypeScript reads the plain JavaScript; it is a
// dependency of the tests only and nothing of it is shipped.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const check = (config) => {
  const r = spawnSync(process.execPath, [path.join(ROOT, 'node_modules/typescript/bin/tsc'), '-p', config, '--pretty', 'false'], { cwd: ROOT, encoding: 'utf8' });
  assert.ifError(r.error);
  return { code: r.status, out: r.stdout + r.stderr };
};

test('MNT-2: the code of the pages has no type error and nothing unused', () => {
  const r = check(path.join(ROOT, 'tsconfig.json'));
  assert.equal(r.code, 0, r.out);
});

test('MNT-2: the check finds what it is for', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mayak-types-'));
  try {
    fs.writeFileSync(path.join(dir, 'a.js'), 'export function twice(n) { return n * 2; }\n');
    fs.writeFileSync(path.join(dir, 'b.js'), "import { twice, thrice } from './a.js';\nconst unused = 1;\nexport const x = twice(1, 2) + missing;\nexport const y = [1].lenght;\n");
    fs.writeFileSync(path.join(dir, 'tsconfig.json'), JSON.stringify({ extends: path.join(ROOT, 'tsconfig.json').replaceAll('\\', '/'), include: [`${dir.replaceAll('\\', '/')}/*.js`] }));
    const { code, out } = check(path.join(dir, 'tsconfig.json'));
    assert.notEqual(code, 0);
    for (const what of [/no exported member.*thrice/, /'unused' is declared/, /Expected 0-1 arguments/, /Cannot find name 'missing'/, /'lenght' does not exist/]) assert.match(out, what);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
