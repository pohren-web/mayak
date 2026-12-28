// Built-in HTTPS (REVIEW SEC-8, SPEC M15): a second listener next to HTTP,
// with a self-signed certificate made once and kept, or your own from
// DATA_DIR/tls; Secure cookies and WSS over it; optional HSTS and HTTP->HTTPS
// redirect; bad settings stop the start.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import WebSocket from 'ws';
import { startServer, launchServer, tempDataDir, http, adminToken, ROOT } from '../helpers/server.js';

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
  });
}

// GET over HTTPS without verifying the chain; returns status, headers, body
// and the certificate the server presented.
function get(port, url, { body, method = 'GET', headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    // agent: false — one connection per request, nothing kept open after the test
    const req = https.request({ host: '127.0.0.1', port, path: url, method, rejectUnauthorized: false, agent: false,
      headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...headers } }, (res) => {
      const cert = res.socket.getPeerCertificate(); // before the socket is released
      let data = '';
      res.on('data', (d) => { data += d; });
      res.on('end', () => {
        let parsed = data;
        try { parsed = JSON.parse(data); } catch { /* not JSON */ }
        resolve({ status: res.statusCode, headers: res.headers, body: parsed, cert });
      });
    });
    req.on('error', reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

function presented(port) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host: '127.0.0.1', port, rejectUnauthorized: false }, () => {
      const c = s.getPeerCertificate();
      s.end();
      resolve(c);
    });
    s.on('error', reject);
  });
}

const fixture = (name) => fs.readFileSync(path.join(ROOT, 'test', 'fixtures', 'tls', name));

test('self-signed HTTPS next to HTTP: kept across restarts, Secure cookie, WSS', { timeout: 60000 }, async () => {
  const httpsPort = await freePort();
  const dataDir = tempDataDir();
  // plain HTTP served next to HTTPS needs HTTP_REDIRECT=false since REVIEW R16 (the redirect is the default)
  let srv = await startServer({ HTTPS_PORT: String(httpsPort), HTTP_REDIRECT: 'false' }, { dataDir });
  try {
    const health = await get(httpsPort, '/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.body.https.selfSigned, true);
    assert.equal(health.body.https.sha256, health.cert.fingerprint256, 'health shows the fingerprint the browser shows');
    assert.equal(health.headers['strict-transport-security'], undefined, 'no HSTS with a self-signed certificate');
    assert.equal((await http(srv.base, 'GET', '/api/health')).status, 200, 'plain HTTP still served');

    // the refresh cookie is Secure over HTTPS only
    const token = await adminToken(srv.base);
    const cookieOf = (res) => [].concat(res.headers['set-cookie'] || res.headers.get?.('set-cookie') || []).join(';');
    const overTLS = await get(httpsPort, '/api/auth/login', { method: 'POST', body: { username: 'admin', password: 'Test-Admin-Pass-1', session: 'cookie' } });
    assert.equal(overTLS.status, 200);
    assert.match(cookieOf(overTLS), /mayak_refresh=.*Secure/i);
    const overHTTP = await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'admin', password: 'Test-Admin-Pass-1', session: 'cookie' } });
    assert.doesNotMatch(overHTTP.headers.get('set-cookie') || '', /Secure/i);

    // live updates over WSS
    const ticket = (await get(httpsPort, '/api/auth/ws-ticket', { method: 'POST', headers: { authorization: `Bearer ${token}` } })).body.ticket;
    const ws = new WebSocket(`wss://127.0.0.1:${httpsPort}/ws?ticket=${encodeURIComponent(ticket)}`, { rejectUnauthorized: false });
    await new Promise((resolve, reject) => { ws.once('open', resolve); ws.once('error', reject); ws.once('close', (c) => reject(new Error(`closed ${c}`))); });
    ws.close();

    const first = (await presented(httpsPort)).fingerprint256;
    await srv.stop({ keepData: true });
    srv = await startServer({ HTTPS_PORT: String(httpsPort), HTTP_REDIRECT: 'false' }, { dataDir });
    assert.equal((await presented(httpsPort)).fingerprint256, first, 'a restart must not make a new certificate');
  } finally {
    await srv.stop();
  }
});

test('own certificate from DATA_DIR/tls, HSTS and HTTP->HTTPS redirect when asked', { timeout: 60000 }, async () => {
  const httpsPort = await freePort();
  const dataDir = tempDataDir();
  fs.mkdirSync(path.join(dataDir, 'tls'), { recursive: true });
  fs.writeFileSync(path.join(dataDir, 'tls', 'server.crt'), fixture('router-a.crt'));
  fs.writeFileSync(path.join(dataDir, 'tls', 'server.key'), fixture('router-a.key'));
  const srv = await startServer({ HTTPS_PORT: String(httpsPort), HTTPS_HSTS: 'true', HTTP_REDIRECT: 'true' }, { dataDir });
  try {
    const want = new crypto.X509Certificate(fixture('router-a.crt')).fingerprint256;
    const health = await get(httpsPort, '/api/health');
    assert.equal(health.cert.fingerprint256, want);
    assert.equal(health.body.https.selfSigned, false);
    assert.match(health.headers['strict-transport-security'], /max-age=\d+/);

    const plain = await http(srv.base, 'GET', '/devices?x=1');
    assert.equal(plain.status, 308);
    assert.equal(plain.headers.get('location'), `https://127.0.0.1:${httpsPort}/devices?x=1`);
    assert.equal((await http(srv.base, 'GET', '/api/health')).status, 200, 'health stays on HTTP for local checks');
  } finally {
    await srv.stop();
  }
});

test('with HTTPS on, plain HTTP redirects to it by default — except /api/health; HTTP_REDIRECT=false keeps HTTP (REVIEW R16)', { timeout: 60000 }, async () => {
  const httpsPort = await freePort();
  let srv = await startServer({ HTTPS_PORT: String(httpsPort) });
  try {
    for (const url of ['/', '/devices?x=1', '/api/devices']) {
      const plain = await http(srv.base, 'GET', url);
      assert.equal(plain.status, 308, `${url} over plain HTTP`);
      assert.equal(plain.headers.get('location'), `https://127.0.0.1:${httpsPort}${url}`);
    }
    const login = await http(srv.base, 'POST', '/api/auth/login', { body: { username: 'admin', password: 'Test-Admin-Pass-1' } });
    assert.equal(login.status, 308, 'a password was taken over plain HTTP');
    assert.equal((await http(srv.base, 'GET', '/api/health')).status, 200, 'health stays on HTTP for local checks');
    assert.equal((await get(httpsPort, '/api/health')).status, 200);
  } finally {
    await srv.stop();
  }
  srv = await startServer({ HTTPS_PORT: String(httpsPort), HTTP_REDIRECT: 'false' });
  try {
    assert.equal((await http(srv.base, 'GET', '/devices')).status, 200, 'switched off, HTTP is served');
  } finally {
    await srv.stop();
  }
});

test('bad HTTPS settings stop the start with a message', { timeout: 60000 }, async () => {
  const port = String(await freePort());
  for (const [env, expected] of [
    [{ PORT: port, HTTPS_PORT: port }, /HTTPS_PORT.*differ from PORT/],
    [{ HTTPS_PORT: '3443', TLS_CERT_FILE: 'x.crt' }, /TLS_CERT_FILE and TLS_KEY_FILE/],
    [{ HTTPS_HSTS: 'true' }, /need HTTPS_PORT/],
    [{ HTTP_REDIRECT: 'true' }, /need HTTPS_PORT/],
    [{ HTTPS_PORT: '3443', HTTP_REDIRECT: 'yes' }, /HTTP_REDIRECT.*true or false/],
  ]) {
    const r = await launchServer(env);
    if (r.started) await r.stop(); // never left running when the check fails
    assert.equal(r.started, false, `started with ${JSON.stringify(env)}`);
    assert.match(r.output(), expected);
  }
});

// HTTP sends browsers to HTTPS, and whoever sees /api/health takes the server
// for ready (this test's own helper, the installer): the HTTPS port is opened
// first. Found on a Mac: the first request over HTTPS was refused.
test('HTTP does not answer before the HTTPS port is open', { timeout: 60000 }, async () => {
  const other = net.createServer();
  await new Promise((resolve) => { other.listen(0, '127.0.0.1', resolve); });
  try {
    const r = await launchServer({ HTTPS_PORT: String(other.address().port), LOG_LEVEL: 'info' });
    if (r.started) await r.stop();
    assert.equal(r.started, false, 'started without its HTTPS port');
    assert.match(r.output(), /cannot listen on .* for HTTPS \(set HTTPS_PORT\)/);
    assert.doesNotMatch(r.output(), /Mayak \S+ listening/, 'HTTP was served before the HTTPS port was tried');
  } finally {
    await new Promise((resolve) => { other.close(resolve); });
  }
});
