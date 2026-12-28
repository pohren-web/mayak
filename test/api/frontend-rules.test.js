// Two mistakes the page makes only in front of somebody (audit D39, D41): the
// scripts are read here for the patterns that cause them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from '../helpers/server.js';

const dir = path.join(ROOT, 'public', 'js');
const scripts = fs.readdirSync(dir, { recursive: true }).filter((f) => f.endsWith('.js'))
  .map((f) => ({ name: f, text: fs.readFileSync(path.join(dir, f), 'utf8') }));

// The end of a string, template or comment that starts at i; -1: none starts there.
function skip(s, i) {
  const q = s[i];
  if (q === "'" || q === '"') { for (i++; i < s.length && s[i] !== q; i++) if (s[i] === '\\') i++; return i; }
  if (q === '`') {
    for (i++; i < s.length && s[i] !== '`'; i++) {
      if (s[i] === '\\') i++;
      else if (s[i] === '$' && s[i + 1] === '{') {
        let depth = 1;
        for (i += 2; i < s.length; i++) {
          const j = skip(s, i);
          if (j >= 0) { i = j; continue; }
          if (s[i] === '{') depth++;
          if (s[i] === '}' && --depth === 0) break;
        }
      }
    }
    return i;
  }
  if (s.startsWith('//', i)) { const e = s.indexOf('\n', i); return e < 0 ? s.length : e; }
  if (s.startsWith('/*', i)) return s.indexOf('*/', i) + 1;
  return -1;
}

// The arguments of the call whose "(" is at i, each without what is inside
// brackets and strings: `a ? el('b') : null` reads as "a ? el() : null".
function argumentsAt(s, i) {
  const out = [];
  let depth = 0, cur = '';
  for (; i < s.length; i++) {
    const j = skip(s, i);
    if (j >= 0) { if (depth === 1) cur += '""'; i = j; continue; }
    if ('([{'.includes(s[i])) { if (depth++ === 1) cur += s[i]; continue; }
    if (')]}'.includes(s[i])) {
      if (--depth === 0) return [...out, cur.trim()];
      if (depth === 1) cur += s[i];
      continue;
    }
    if (depth !== 1) continue;
    if (s[i] === ',') { out.push(cur.trim()); cur = ''; } else cur += s[i];
  }
  throw new Error('an unclosed call');
}

// queue 88: a page opens at its top, and back where it was left; the
// browser's own parts (scroll bars, lists, date fields) follow the theme.
test('a page opens at its top, and the browser\'s own parts follow the theme', () => {
  const app = scripts.find((s) => s.name === 'app.js').text;
  assert.match(app, /history\.scrollRestoration = 'manual'/);
  assert.match(app, /route\(seen \? leftAt\.get\(to\) \|\| 0 : 0\)/, 'the hashchange handler says where the page opens');
  assert.doesNotMatch(app, /addEventListener\('hashchange', route\)/);
  const css = fs.readFileSync(path.join(ROOT, 'public', 'css', 'styles.css'), 'utf8').replace(/\r\n/g, '\n');
  const scheme = (from) => /color-scheme: (\w+)/.exec(css.slice(css.indexOf(from)))?.[1];
  assert.equal(scheme(':root {'), 'dark');
  assert.equal(scheme(':root[data-theme="light"] {'), 'light');
  assert.equal(scheme(':root, :root[data-theme] {'), 'light', 'on paper');
});

// el() leaves a null child out; the DOM's own append() writes the word "null"
// on the page.
test('nothing that may be null is given to append() and its like', () => {
  const bad = [];
  let calls = 0;
  for (const { name, text } of scripts) {
    for (const m of text.matchAll(/\.(?:append|prepend|replaceChildren|replaceWith|before|after)\(/g)) {
      calls++;
      for (const a of argumentsAt(text, m.index + m[0].length - 1)) {
        if (/(^|[:?]\s*)(null|undefined|false)\s*($|:)/.test(a) || (/&&/.test(a) && !a.startsWith('...'))) bad.push(`${name}:${text.slice(0, m.index).split('\n').length}: ${a}`);
      }
    }
  }
  assert.ok(calls > 200, `only ${calls} calls found: the scan is broken`);
  assert.deepEqual(bad, []);
});

// An error's .message is in the language of the page, the server's own words
// are in .raw: a comparison of .message works in English only.
test('no page tells errors apart by their translated text', () => {
  const bad = [];
  for (const { name, text } of scripts) {
    text.split('\n').forEach((line, i) => {
      if (/\.(test|exec)\(\s*(e|ex|err|error)\.message|\b(e|ex|err|error)\.message\s*([!=]==?|\.(includes|startsWith|endsWith|match|indexOf|search)\()/.test(line)) bad.push(`${name}:${i + 1}: ${line.trim()}`);
    });
  }
  assert.deepEqual(bad, []);
});

test('an error of the server keeps its own words in every language', async () => {
  globalThis.document ??= { documentElement: {} };
  globalThis.localStorage ??= { getItem: () => null, setItem() {} };
  const { setLang } = await import(new URL('../../public/js/i18n.js', import.meta.url));
  const { api } = await import(new URL('../../public/js/api.js', import.meta.url));
  const before = globalThis.fetch;
  const answer = (status, body) => { globalThis.fetch = async () => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }); };
  const thrown = async (call) => { try { await call(); } catch (e) { return e; } throw new Error('no error'); };
  setLang('ru');
  try {
    for (const [status, body, call, raw, shown] of [
      [429, { error: 'too many failed sign-ins; try again later' }, () => api.login('a', 'b'), 'too many failed sign-ins; try again later', /слишком много неудачных входов/],
      [429, { error: 'too many failed sign-ins; try again later' }, () => api.loginCode('c', '1'), 'too many failed sign-ins; try again later', /слишком много неудачных входов/],
      [401, { error: 'sign in again: the code was not entered in time' }, () => api.loginCode('c', '1'), 'sign in again: the code was not entered in time', /войдите снова/],
      [429, { error: 'too many passkey prompts open; try again in a minute' }, () => api.loginPasskey(), 'too many passkey prompts open; try again in a minute', /запросов ключа доступа/],
      [500, {}, () => api.login('a', 'b'), 'sign-in failed', /вход не удался/],
      [502, { error: 'the router did not answer: timeout' }, () => api.get('/api/traffic/1/live'), 'the router did not answer: timeout', /^роутер не ответил: timeout/],
      [401, {}, () => api.get('/api/devices'), 'signed out', /выполнен выход/],
    ]) {
      answer(status, body);
      const e = await thrown(call);
      assert.equal(e.raw, raw);
      assert.match(e.message, shown);
    }
  } finally {
    globalThis.fetch = before;
    setLang('en');
  }
});

// SPEC M16.6 (queue 46): what a read-only installation refuses is not offered.
// Each call below writes to routers (the server's refusals: read-only.test.js);
// the script that makes it must look at server.readOnly.
test('M16.6: a script that sends a change to a router asks whether the installation is read-only', () => {
  const writes = /api\.(?:post|put)\([`']\/api\/(?:commands\/runs[`']|upgrades\/(?:plan|runs|schedules)|ids\/(?:routers|release)|devices\/\$\{id\}\/(?:reboot|check-updates|services|channel))/;
  const found = scripts.filter((s) => writes.test(s.text));
  assert.deepEqual(found.map((s) => path.basename(s.name)).sort(), ['commands.js', 'device-detail.js', 'fleet-security.js', 'upgrades.js']);
  assert.deepEqual(found.filter((s) => !s.text.includes('server.readOnly')).map((s) => s.name), []);
});

test('BUG-10: no window of the browser itself: dialog.js asks and tells', () => {
  const found = scripts.flatMap(({ name, text }) => text.split('\n').map((l) => l.replace(/^\s*\/\/.*|\/\/ .*$/, ''))
    .flatMap((l, i) => (/(^|[^\w.$'"`])(window\.|globalThis\.)?(alert|confirm|prompt)\(/.test(l) ? [`${name}:${i + 1}`] : [])));
  assert.deepEqual(found, []);
  // a question whose answer is not waited for is always "yes"
  const loose = scripts.flatMap(({ name, text }) => [...text.matchAll(/(.{0,9})(?<![\w.$])(ask|askText)\(/g)]
    .filter((m) => !m[1].endsWith('await ') && !m[1].endsWith('function ')).map((m) => `${name}: ${m[0]}`));
  assert.deepEqual(loose, []);
});
