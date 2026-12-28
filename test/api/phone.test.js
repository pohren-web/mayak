// Phone (SPEC M13, queue 21): the device list as cards, confirmations as
// bottom sheets, pull to refresh. The look is checked in a browser; this
// keeps the pieces from being lost: the rules sit in the phone block of the
// stylesheet, the list labels its cells, the app listens for the pull.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');

// the bodies of every @media (max-width: 900px) block
const phoneBlocks = (css) => {
  const out = [];
  for (const m of css.matchAll(/@media \(max-width: 900px\) \{/g)) {
    let d = 1, i = m.index + m[0].length;
    for (; i < css.length && d; i++) { if (css[i] === '{') d++; else if (css[i] === '}') d--; }
    out.push(css.slice(m.index + m[0].length, i - 1));
  }
  return out.join('\n');
};

test('M13: device cards, bottom sheets and pull to refresh on a phone', () => {
  const phone = phoneBlocks(read('public/css/styles.css'));
  assert.match(phone, /\.device-list thead \{ display: none; \}/, 'the header row hides');
  assert.match(phone, /\.device-list td\[data-label\]::before \{ content: attr\(data-label\)/, 'each cell says what it is');
  assert.match(phone, /\.device-list tr\.st-online \{ border-left-color: var\(--green\)/, 'the status is the card edge');
  assert.match(phone, /\.overlay \{ place-items: end center; \}/, 'dialogs rise from the bottom');
  assert.match(phone, /\.overlay > \.modal\.danger \{ border-top: 3px solid var\(--red\)/, 'a dangerous one is marked');
  assert.match(phone, /\.chart-tabs \{ flex-wrap: wrap; \}/, 'no page wider than the phone');
  const devices = read('public/js/views/devices.js');
  assert.match(devices, /'data-label': t\(label\)/);
  assert.match(devices, /class: 'device-list'/);
  assert.match(read('public/js/views/runas.js'), /modal\$\{danger \? ' danger' : ''\}/);
  const app = read('public/js/app.js');
  for (const ev of ['touchstart', 'touchmove', 'touchend']) assert.ok(app.includes(`addEventListener('${ev}'`), ev);
  assert.match(app, /if \(ready\) route\(\);/, 'a full pull renders the page again');
});
