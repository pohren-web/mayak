import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import nodeHttp from 'node:http';
import { startServer, http } from '../helpers/server.js';

// fetch() normalises "..", "%2e%2e" per the URL standard before sending, so
// traversal probes go through node:http, which sends the path byte-for-byte.
function rawGet(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = nodeHttp.request({ host: '127.0.0.1', port, path: rawPath, method: 'GET' }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { body += c; });
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

let srv;
before(async () => { srv = await startServer(); });
after(async () => { await srv.stop(); });

test('front-end is served, SPA routes fall back to index.html', async () => {
  const index = await http(srv.base, 'GET', '/');
  assert.equal(index.status, 200);
  assert.match(index.headers.get('content-type'), /text\/html/);
  const js = await http(srv.base, 'GET', '/js/app.js');
  assert.equal(js.status, 200);
  assert.match(js.headers.get('content-type'), /javascript/);
  const spa = await http(srv.base, 'GET', '/devices/5');
  assert.equal(spa.status, 200);
  assert.match(spa.headers.get('content-type'), /text\/html/);
  assert.equal((await http(srv.base, 'GET', '/js/missing.js')).status, 404);
});

test('favicon.ico redirects to the SVG icon', async () => {
  const r = await http(srv.base, 'GET', '/favicon.ico');
  assert.equal(r.status, 301);
  assert.equal(r.headers.get('location'), '/favicon.svg');
});

test('security headers are present', async () => {
  const r = await http(srv.base, 'GET', '/');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  assert.equal(r.headers.get('x-powered-by'), null);
});

// Encoded and raw traversal attempts must never reach files outside public/.
const TRAVERSALS = [
  '/../src/config.js',
  '/..%2fsrc%2fconfig.js',
  '/..%5csrc%5cconfig.js',
  '/js/..%2f..%2fsrc%2fconfig.js',
  '/..%2f..%2fdata%2f.secrets.json',
  '/%2e%2e/%2e%2e/src/db/schema.sql',
  '/js/%2e%2e%5c%2e%2e%5cpackage.json',
];
for (const url of TRAVERSALS) {
  test(`traversal blocked: ${url}`, async () => {
    const res = await rawGet(srv.port, url);
    assert.ok(!/ENCRYPTION_KEY|JWT_SECRET|defaultDataDir|CREATE TABLE|"dependencies"/.test(res.body), 'file contents leaked');
    assert.ok(res.status === 404 || /<div id="app">/.test(res.body), `unexpected ${res.status}`);
  });
}
