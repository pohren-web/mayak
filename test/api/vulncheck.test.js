// Audit D5: the Go that builds Mayak is pinned to one exact version in every
// place, and the vulnerability check of a release tells what concerns us.
// Nothing is asked over the network here.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { concerns, fixedIn, linkedOf } from '../../scripts/vulncheck.mjs';
import { ROOT } from '../helpers/server.js';

const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');

test('one exact Go version: go.mod, the Docker image and the CHR image', () => {
  const go = /^go (\d+\.\d+\.\d+)$/m.exec(read('go.mod'));
  assert.ok(go, 'go.mod names an exact version (1.27.5, not 1.27)');
  const [major, minor, patch] = go[1].split('.').map(Number);
  assert.ok(major > 1 || minor > 27 || (minor === 27 && patch >= 5), `Go ${go[1]}: 1.27.0-1.27.4 have known holes in net/http and encoding/json`);
  assert.match(read('Dockerfile'), new RegExp(`^FROM --platform=\\$BUILDPLATFORM golang:${go[1].replaceAll('.', '\\.')}-alpine`, 'm'));
  assert.match(read('scripts/chr/Dockerfile'), new RegExp(`^FROM golang:${go[1].replaceAll('.', '\\.')}-`, 'm'));
});

test('the check counts a record only when a package it names is linked', () => {
  const { packages, modules } = linkedOf('golang.org/x/crypto/ssh|golang.org/x/crypto|v0.42.0\r\nnet/http|\nmayak/internal/api|\n');
  assert.deepEqual([...modules], [['golang.org/x/crypto', '0.42.0']]);
  assert.ok(packages.has('net/http'));
  const rec = (name, imports, fixed) => ({ affected: [{ package: { name }, ranges: [{ events: [{ introduced: '0' }, { fixed }] }], ecosystem_specific: imports ? { imports: imports.map((p) => ({ path: p })) } : undefined }] });
  assert.equal(concerns(rec('golang.org/x/crypto', ['golang.org/x/crypto/openpgp'], '1.0.0'), 'golang.org/x/crypto', packages), false, 'openpgp is not linked');
  assert.equal(concerns(rec('golang.org/x/crypto', ['golang.org/x/crypto/ssh'], '0.43.0'), 'golang.org/x/crypto', packages), true);
  assert.equal(concerns(rec('stdlib', ['net/http'], '1.27.2'), 'stdlib', packages), true);
  assert.equal(concerns(rec('stdlib', ['archive/tar'], '1.27.2'), 'stdlib', packages), false);
  assert.equal(concerns(rec('stdlib', null, '1.27.2'), 'stdlib', packages), true, 'no packages named: counts');
  assert.equal(concerns(rec('toolchain', ['cmd/go'], '1.27.2'), 'toolchain', packages), true, 'what builds the program counts');
  assert.equal(concerns({ ...rec('stdlib', ['net/http'], '1.27.2'), withdrawn: '2026-01-01T00:00:00Z' }, 'stdlib', packages), false);
  assert.deepEqual(fixedIn(rec('stdlib', ['net/http'], '1.27.2'), 'stdlib'), ['1.27.2']);
});
