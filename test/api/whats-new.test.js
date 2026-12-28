// "What's new" (queue 111): the changes of the last versions, from the
// changelog built into the program, for anybody signed in.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { startServer, http, adminToken } from '../helpers/server.js';

let srv;
before(async () => { srv = await startServer({}); });
after(() => srv.stop());

test('queue 111: the last versions, the newest first, each with its changes; not without signing in', async () => {
  assert.equal((await http(srv.base, 'GET', '/api/mayak/changes')).status, 401);
  const token = await adminToken(srv.base);
  const r = await http(srv.base, 'GET', '/api/mayak/changes', { token });
  assert.equal(r.status, 200, r.text);
  const heads = [...readFileSync(new URL('../../CHANGELOG.md', import.meta.url), 'utf8').matchAll(/^## (\d+\.\d+\.\d+) — (\S+)/gm)].map((m) => [m[1], m[2]]);
  assert.deepEqual(r.body.map((n) => [n.version, n.date]), heads.slice(0, r.body.length));
  assert.equal(r.body.length, 30);
  const map = r.body.find((n) => n.version === '0.7.66');
  assert.match(map.items[0], /^\*\*Отделы\.\*\* Компьютеры, телефоны и принтеры по отделам/);
  assert.ok(map.items.every((x) => !/\n-|^- /.test(x)));
  assert.match(map.intro.join(' '), /Миграция 0089/);
});

test('queue 111: versions are compared as numbers, the text becomes elements and never HTML', async () => {
  globalThis.localStorage ??= /** @type {any} */ ({ getItem: () => null, setItem: () => {} });
  globalThis.document ??= /** @type {any} */ ({ documentElement: {}, createElement: (tag) => ({ tag, children: [], append(...c) { this.children.push(...c); }, setAttribute() {}, addEventListener() {} }), createTextNode: (x) => x });
  const { newerThan, rich } = await import('../../public/js/views/whatsnew.js');
  assert.deepEqual([newerThan('0.7.100', '0.7.66'), newerThan('0.7.66', '0.7.66'), newerThan('0.8.0', '0.7.99'), newerThan('0.7.9', '0.7.10'), newerThan('0.1.0', '')], [true, false, true, false, true]);
  const parts = rich('**Карта.** Файл `a<b>.md` и <img src=x>');
  assert.deepEqual(parts.map((p) => (typeof p === 'string' ? p : p.tag)), ['b', ' Файл ', 'code', ' и <img src=x>']);
});
