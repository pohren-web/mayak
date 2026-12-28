// A9 (attack review 2026-11-12): the server answered any Host header, so a
// page that rebinds its own DNS name to 127.0.0.1 used the API as its own
// origin. Now: IP addresses, localhost, this computer's name, the
// certificate's names and ALLOWED_HOSTS; anything else is 421 before any
// handler. Every answer carries a Content-Security-Policy.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http_ from 'node:http';
import os from 'node:os';
import { startServer, http, adminToken } from '../helpers/server.js';

let srv;
before(async () => { srv = await startServer({ SEED_DEMO: 'false', ALLOWED_HOSTS: 'mayak.example.test,.corp.example.test' }); });
after(async () => { await srv.stop(); });

// fetch() may not set Host; node:http does.
function asHost(host, method, path, body) {
  const data = body ? JSON.stringify(body) : undefined;
  return new Promise((resolve, reject) => {
    const req = http_.request({ host: '127.0.0.1', port: srv.port, method, path,
      headers: { Host: host, Origin: `http://${host}`, ...(data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {}) } }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
    });
    req.on('error', reject);
    req.end(data);
  });
}

test('A9: a host name the server does not serve gets 421, before sign-in or anything else', async () => {
  for (const host of [`attacker.example:${srv.port}`, 'mayak.example.test.attacker.example', `localhost.attacker.example:${srv.port}`]) {
    for (const [method, path, body] of [['GET', '/api/health'], ['POST', '/api/auth/login', { username: 'admin', password: 'admin' }], ['GET', '/'], ['GET', '/ws']]) {
      const r = await asHost(host, method, path, body);
      assert.equal(r.status, 421, `${host} ${method} ${path}: ${r.status}`);
      assert.match(r.text, /ALLOWED_HOSTS/);
      if (path.startsWith('/api/')) assert.ok(JSON.parse(r.text).error);
    }
  }
});

test('A9: addresses, localhost, this computer and listed names are answered; the policy is sent', async () => {
  const hosts = [`127.0.0.1:${srv.port}`, `localhost:${srv.port}`, `[::1]:${srv.port}`, '192.0.2.10:3000',
    `mayak.example.test:${srv.port}`, 'nms.corp.example.test', 'MAYAK.EXAMPLE.TEST.'];
  if (os.hostname()) hosts.push(`${os.hostname()}:${srv.port}`);
  for (const host of hosts) {
    const r = await asHost(host, 'GET', '/api/health');
    assert.equal(r.status, 200, `${host}: ${r.status} ${r.text}`);
  }
  const page = await asHost(`127.0.0.1:${srv.port}`, 'GET', '/');
  assert.equal(page.status, 200);
  const csp = page.headers['content-security-policy'];
  assert.ok(csp, 'no Content-Security-Policy');
  for (const part of ["default-src 'self'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'", "object-src 'none'"]) {
    assert.ok(csp.includes(part), `${part} missing: ${csp}`);
  }
  assert.ok(!/unsafe-inline|unsafe-eval/.test(csp), csp);
});

test('A9: Settings shows which host names are answered', async () => {
  const token = await adminToken(srv.base);
  const st = await http(srv.base, 'GET', '/api/settings', { token });
  const row = st.body.fixed.find((r) => r.env === 'ALLOWED_HOSTS');
  assert.ok(row?.value.includes('mayak.example.test'), JSON.stringify(row));
});
