// The quick jump and the contents of the device page (SPEC M13, queues 112
// and 113): what a typed text finds, and that every section of the page has
// a name of its own a link can lead to.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { hits, lookable, asLatin } from '../../public/js/search.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');
const names = (text, items, most) => hits(text, items, most).map((x) => x.name);

const ITEMS = [
  { kind: 'device', name: 'branch-hq', more: ['192.0.2.7', 'CCR2004'] },
  { kind: 'device', name: 'hq-gw', more: ['192.0.2.1', null, 'RB5009', 'office'] },
  { kind: 'device', name: 'oldhq', more: ['192.0.2.9'] },
  { kind: 'device', name: 'sw-10', more: ['192.0.2.10', 'hq'] },
  { kind: 'device', name: 'sw-2', more: ['192.0.2.2'] },
  { kind: 'site', name: 'HQ' },
  { kind: 'page', name: 'Настройки' },
];

test('queue 112: the name first, then its words, then the rest of the device', () => {
  assert.deepEqual(names('hq', ITEMS), ['hq-gw', 'HQ', 'branch-hq', 'oldhq', 'sw-10']);
  assert.deepEqual(names('sw', ITEMS), ['sw-2', 'sw-10'], 'numbers in order');
  assert.deepEqual(names('192.0.2.1', ITEMS), ['hq-gw', 'sw-10'], 'by address');
  assert.deepEqual(names('office hq', ITEMS), ['hq-gw'], 'every word must fit');
  assert.deepEqual(names('настр', ITEMS), ['Настройки']);
  assert.deepEqual(names('рй-пц', ITEMS), ['hq-gw'], 'typed with the other keyboard layout');
  assert.deepEqual(names('   ', ITEMS), []);
  assert.deepEqual(names('zzz', ITEMS), []);
  assert.equal(names('s', Array.from({ length: 50 }, (_, i) => ({ kind: 'device', name: `s${i}` }))).length, 12);
  assert.equal(asLatin('РЙ'), 'hq');
  assert.ok(lookable('48:A9:8A:00:00:01') && !lookable('ab') && !lookable('x'.repeat(65)));
});

test('queue 112: the network is asked only from the field, never from a link', () => {
  const app = read('public/js/app.js');
  assert.match(app, /e\.code === 'KeyK'/, 'the key works with any keyboard layout');
  assert.match(app, /re: \/\^#\\\/find\$\//, 'the page of "Where is it" takes no text from its address');
});

test('queue 113: every section of the device page has a name of its own', () => {
  const keys = [];
  const page = read('public/js/views/device-detail.js');
  const files = ['device-detail', 'backups', 'config', 'digest', 'lte', 'router-state', 'sfp', 'traffic', 'uplinks', 'wifi'];
  for (const f of files) {
    const text = read(`public/js/views/${f}.js`);
    for (const m of text.matchAll(/'data-sec': '([^']*)'/g)) keys.push(m[1]);
    if (f === 'device-detail') assert.equal((text.match(/class: 'section'/g) || []).length, (text.match(/'data-sec'/g) || []).length, 'a section without a name');
  }
  assert.equal(new Set(keys).size, keys.length, `twice: ${keys}`);
  assert.ok(keys.length >= 17, String(keys));
  const route = new RegExp(read('public/js/app.js').match(/re: \/(\^#\\\/devices\\\/.*?\$)\/, id/)[1]);
  for (const k of keys) assert.equal(`#/devices/12?s=${k}`.match(route)?.[2], k, k);
  assert.match(page, /sectionBar\(root, `#\/devices\/\$\{id\}`\)/);
});
