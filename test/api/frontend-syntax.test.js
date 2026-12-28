// The front-end has no build step, so nothing parses it before a browser
// does: one syntax error in a view leaves the whole page blank. Every script
// under public/js must parse.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from '../helpers/server.js';

test('every script of the UI parses', () => {
  const dir = path.join(ROOT, 'public', 'js');
  const files = fs.readdirSync(dir, { recursive: true }).filter((f) => f.endsWith('.js')).map((f) => path.join(dir, f));
  assert.ok(files.length > 10, `only ${files.length} scripts found`);
  for (const f of files) {
    const r = spawnSync(process.execPath, ['--check', f], { encoding: 'utf8' });
    assert.equal(r.status, 0, `${path.relative(ROOT, f)}\n${r.stderr}`);
  }
});
