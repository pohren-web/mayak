// Installable app (SPEC M13): the manifest and the service worker are served
// with their types, and the worker never answers or stores API data.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { startServer } from '../helpers/server.js';

test('M13: manifest, icons and worker are served', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const m = await fetch(`${srv.base}/manifest.webmanifest`);
  assert.equal(m.status, 200);
  assert.match(m.headers.get('content-type'), /^application\/manifest\+json/);
  const man = await m.json();
  assert.equal(man.start_url, '/');
  assert.equal(man.display, 'standalone');
  for (const i of man.icons) {
    const r = await fetch(`${srv.base}${i.src}`);
    assert.equal(r.status, 200, i.src);
  }
  const sw = await fetch(`${srv.base}/sw.js`);
  assert.equal(sw.status, 200);
  assert.match(sw.headers.get('content-type'), /^text\/javascript/);
});

test('M13: the worker leaves API, WebSocket, metrics, MCP and credentialed requests alone', () => {
  const handlers = {};
  const ctx = {
    self: { addEventListener: (ev, fn) => { handlers[ev] = fn; }, location: { origin: 'https://m.example' }, skipWaiting() {}, clients: { claim() {} } },
    URL, caches: { match: async () => undefined, open: async () => ({ put() {} }) }, fetch: () => Promise.reject(new Error('no network in the test')), Response,
  };
  vm.runInNewContext(fs.readFileSync(new URL('../../public/sw.js', import.meta.url), 'utf8'), ctx);
  const answered = (url, { method = 'GET', headers = {}, mode = 'cors' } = {}) => {
    let used = false;
    handlers.fetch({ request: { url, method, mode, headers: new Headers(headers) }, respondWith: () => { used = true; } });
    return used;
  };
  for (const p of ['/api/devices', '/api', '/ws', '/metrics', '/mcp', '/api/auth/refresh']) assert.equal(answered(`https://m.example${p}`), false, p);
  assert.equal(answered('https://m.example/js/app.js', { headers: { Authorization: 'Bearer x' } }), false);
  assert.equal(answered('https://m.example/js/app.js', { headers: { 'X-API-Key': 'x' } }), false);
  assert.equal(answered('https://m.example/js/app.js', { method: 'POST' }), false);
  assert.equal(answered('https://other.example/x.js'), false);
  assert.equal(answered('https://m.example/js/app.js'), true);
  assert.equal(answered('https://m.example/', { mode: 'navigate' }), true);
});
