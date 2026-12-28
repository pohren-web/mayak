// Passkeys (SPEC M1.8, queue 23), with a software authenticator (P-256,
// "none" attestation): added after the password at a host name (never at
// an address), a sign-in without a password that needs user verification,
// the second step after a password, one use of a prompt, the origin
// checked, a counter that goes back refuses the passkey for good, removal
// with the password, a superadmin's reset; no key material in the API.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import nodeHttp from 'node:http';
import { startServer, adminToken } from '../helpers/server.js';
import { createUser } from '../helpers/users.js';

let srv;
let root;
let port;

before(async () => {
  srv = await startServer();
  root = await adminToken(srv.base);
  port = new URL(srv.base).port;
});
after(() => srv.stop());

// a request with the Host header of our choice (fetch cannot set it)
function call(method, url, { token, body, host = `localhost:${port}` } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
    const req = nodeHttp.request({
      host: '127.0.0.1', port, path: url, method,
      headers: {
        Host: host,
        ...(data ? { 'Content-Type': 'application/json', 'Content-Length': data.length } : {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        let parsed = text;
        try { parsed = JSON.parse(text); } catch { /* not JSON */ }
        resolve({ status: res.statusCode, body: parsed, text });
      });
    });
    req.on('error', reject);
    req.end(data);
  });
}

// --- a software authenticator -------------------------------------------
const b64u = (b) => Buffer.from(b).toString('base64url');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();

function cbor(v) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([major << 5 | n]);
    if (n < 256) return Buffer.from([major << 5 | 24, n]);
    const b = Buffer.alloc(3); b[0] = major << 5 | 25; b.writeUInt16BE(n, 1); return b;
  };
  if (Number.isInteger(v)) return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (typeof v === 'string') { const b = Buffer.from(v); return Buffer.concat([head(3, b.length), b]); }
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
  throw new Error('cbor: ' + typeof v);
}

class Authenticator {
  constructor() { this.keys = new Map(); }

  create(options, { origin = `http://localhost:${port}`, uv = true } = {}) {
    const pk = options.publicKey;
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = publicKey.export({ format: 'jwk' });
    const id = crypto.randomBytes(16);
    const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]]));
    const len = Buffer.alloc(2); len.writeUInt16BE(id.length);
    const authData = Buffer.concat([sha256(pk.rp.id), Buffer.from([0x41 | (uv ? 0x04 : 0)]), Buffer.alloc(4), Buffer.alloc(16), len, id, cose]);
    const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: pk.challenge, origin, crossOrigin: false }));
    this.keys.set(b64u(id), { privateKey, rpId: pk.rp.id, handle: Buffer.from(pk.user.id, 'base64url'), count: 0 });
    return {
      id: b64u(id), rawId: b64u(id), type: 'public-key', authenticatorAttachment: 'platform', clientExtensionResults: {},
      response: { clientDataJSON: b64u(clientData), attestationObject: b64u(cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]))), transports: ['internal'] },
    };
  }

  get(options, id, { origin = `http://localhost:${port}`, uv = true, count } = {}) {
    const k = this.keys.get(id);
    k.count = count ?? k.count + 1;
    const c = Buffer.alloc(4); c.writeUInt32BE(k.count);
    const authData = Buffer.concat([sha256(k.rpId), Buffer.from([0x01 | (uv ? 0x04 : 0)]), c]);
    const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: options.publicKey.challenge, origin, crossOrigin: false }));
    const signature = crypto.sign('sha256', Buffer.concat([authData, sha256(clientData)]), k.privateKey);
    return {
      id, rawId: id, type: 'public-key', authenticatorAttachment: 'platform', clientExtensionResults: {},
      response: { clientDataJSON: b64u(clientData), authenticatorData: b64u(authData), signature: b64u(signature), userHandle: b64u(k.handle) },
    };
  }
}

const PASS = 'Passkey-Test-Pass-1';
const signIn = async (host) => call('POST', '/api/auth/login', { body: { username: 'pk-user', password: PASS }, host });
const tokenOf = async () => {
  const r = await signIn();
  assert.equal(r.status, 200, r.text);
  assert.ok(r.body.accessToken, 'a password alone signs in: ' + r.text);
  return r.body.accessToken;
};

async function add(authn, token, name, opts) {
  const begin = await call('POST', '/api/auth/passkeys/begin', { token, body: { password: PASS, name } });
  assert.equal(begin.status, 200, begin.text);
  const cred = authn.create(begin.body.options, opts);
  const fin = await call('POST', '/api/auth/passkeys/finish', { token, body: { ceremony: begin.body.ceremony, credential: cred } });
  return { fin, id: cred.id, options: begin.body.options };
}

async function passwordless(authn, id, opts) {
  const begin = await call('POST', '/api/auth/passkey/begin', { body: {} });
  assert.equal(begin.status, 200, begin.text);
  const cred = authn.get(begin.body.options, id, opts);
  const fin = await call('POST', '/api/auth/passkey/finish', { body: { ceremony: begin.body.ceremony, credential: cred } });
  return { fin, begin, cred };
}

test('M1.8: passkeys — add, sign in without a password, second step, counter, removal, reset', { timeout: 60000 }, async () => {
  const user = { id: createUser(srv, { username: 'pk-user', password: PASS, role: 'operator' }) };
  const authn = new Authenticator();
  let token = await tokenOf();

  // never at an address: a passkey belongs to a host name
  const atIP = await call('GET', '/api/auth/passkeys', { token, host: `127.0.0.1:${port}` });
  assert.equal(atIP.status, 200);
  assert.match(atIP.body.why, /host name, not an address/);
  assert.equal((await call('POST', '/api/auth/passkeys/begin', { token, body: { password: PASS, name: 'x' }, host: `127.0.0.1:${port}` })).status, 400);
  // (plain HTTP at another name: relyingParty in passkeys_test.go)

  // adding needs the password and a sensible name; strict body
  assert.equal((await call('POST', '/api/auth/passkeys/begin', { token, body: { password: 'wrong', name: 'Laptop' } })).status, 403);
  assert.equal((await call('POST', '/api/auth/passkeys/begin', { token, body: { password: PASS, name: '' } })).status, 400);
  assert.equal((await call('POST', '/api/auth/passkeys/begin', { token, body: { password: PASS, name: 'x', extra: 1 } })).status, 400);

  const laptop = await add(authn, token, 'Laptop');
  assert.equal(laptop.fin.status, 200, laptop.fin.text);
  const o = laptop.options.publicKey;
  assert.equal(o.rp.id, 'localhost');
  assert.equal(o.authenticatorSelection.userVerification, 'required');
  assert.equal(o.authenticatorSelection.residentKey, 'required');
  assert.notEqual(Buffer.from(o.user.id, 'base64url').toString(), String(user.id), 'the user handle is not the row id');
  assert.equal((await call('GET', '/api/auth/me', { token })).status, 401, 'other sessions end when a passkey is added');
  token = laptop.fin.body.accessToken || await tokenOf().catch(() => null);

  // the list: name, host, times; never the key
  const list = await call('GET', '/api/users', { token: root });
  assert.equal(list.body.find((u) => u.username === 'pk-user').twoFactor, true, 'a passkey counts as two-factor sign-in');

  // sign in without a password
  const ok = await passwordless(authn, laptop.id);
  assert.equal(ok.fin.status, 200, ok.fin.text);
  assert.equal(ok.fin.body.user.username, 'pk-user');
  token = ok.fin.body.accessToken;
  const mine = await call('GET', '/api/auth/passkeys', { token });
  assert.equal(mine.body.here, 'localhost');
  assert.equal(mine.body.passkeys.length, 1);
  const pk = mine.body.passkeys[0];
  assert.equal(pk.name, 'Laptop');
  assert.equal(pk.rpId, 'localhost');
  assert.ok(pk.lastUsedAt > 0);
  assert.ok(!/publicKey|credential/i.test(JSON.stringify(mine.body)), 'no key material in the API');
  const act = await call('GET', '/api/activity?action=login&user=pk-user', { token: root });
  assert.ok(act.body.some((e) => /\(passkey\)/.test(e.detail || '')), 'the sign-in is logged as a passkey one');
  assert.ok((await call('GET', '/api/activity?action=passkey-add', { token: root })).body.some((e) => e.target === 'pk-user' && /Laptop at localhost/.test(e.detail)));

  // a prompt is answered once; the origin is checked; user verification is required
  assert.equal((await call('POST', '/api/auth/passkey/finish', { body: { ceremony: ok.begin.body.ceremony, credential: ok.cred } })).status, 401, 'no second use');
  assert.equal((await passwordless(authn, laptop.id, { origin: `http://evil.localhost:${port}` })).fin.status, 401, 'another origin');
  assert.equal((await passwordless(authn, laptop.id, { uv: false })).fin.status, 401, 'without user verification');
  const stranger = new Authenticator();
  stranger.keys.set('AAAAAAAAAAAAAAAAAAAAAA', { ...authn.keys.get(laptop.id), privateKey: crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey });
  assert.equal((await passwordless(stranger, 'AAAAAAAAAAAAAAAAAAAAAA')).fin.status, 401, 'an unknown passkey');
  // at an address the sign-in is not even offered
  assert.equal((await call('POST', '/api/auth/passkey/begin', { body: {}, host: `127.0.0.1:${port}` })).status, 400);

  // the password is now only the first step
  const first = await signIn();
  assert.equal(first.status, 200);
  assert.equal(first.body.twoFactor, true);
  assert.equal(first.body.passkey, true);
  assert.equal(first.body.totp, false);
  assert.ok(!first.body.accessToken);
  assert.equal((await call('POST', '/api/auth/login/2fa/passkey', { body: { challenge: first.body.challenge }, host: `127.0.0.1:${port}` })).status, 400, 'no passkey works at an address');
  const opts = await call('POST', '/api/auth/login/2fa/passkey', { body: { challenge: first.body.challenge } });
  assert.equal(opts.status, 200, opts.text);
  assert.deepEqual(opts.body.options.publicKey.allowCredentials.map((c) => c.id), [laptop.id]);
  const second = await call('POST', '/api/auth/login/2fa', { body: { challenge: first.body.challenge, passkey: authn.get(opts.body.options, laptop.id) } });
  assert.equal(second.status, 200, second.text);
  assert.ok(second.body.accessToken);
  token = second.body.accessToken;

  // a counter that goes back: refused, and the passkey stays refused
  const desk = await add(authn, token, 'Desk key');
  assert.equal(desk.fin.status, 200, desk.fin.text);
  token = desk.fin.body.accessToken || token;
  assert.equal((await passwordless(authn, desk.id, { count: 10 })).fin.status, 200);
  const cloned = await passwordless(authn, desk.id, { count: 4 });
  assert.equal(cloned.fin.status, 401);
  assert.match(cloned.fin.body.error, /counter went back/);
  assert.equal((await passwordless(authn, desk.id, { count: 50 })).fin.status, 401, 'refused from then on');
  token = (await passwordless(authn, laptop.id)).fin.body.accessToken;
  const after = (await call('GET', '/api/auth/passkeys', { token })).body.passkeys;
  assert.equal(after.find((p) => p.name === 'Desk key').cloneWarning, true);
  assert.ok((await call('GET', '/api/activity?action=passkey-clone', { token: root })).body.some((e) => e.target === 'pk-user'));

  // removal needs the password; with none left the password signs in alone
  // (each removal ends the other sessions: an API client signs in again)
  const deskId = after.find((p) => p.name === 'Desk key').id;
  const laptopId = after.find((p) => p.name === 'Laptop').id;
  assert.equal((await call('POST', `/api/auth/passkeys/${deskId}/delete`, { token, body: { password: 'wrong' } })).status, 403);
  assert.equal((await call('POST', `/api/auth/passkeys/${deskId}/delete`, { token, body: { password: PASS } })).status, 200);
  assert.equal((await call('GET', '/api/auth/me', { token })).status, 401);
  token = (await passwordless(authn, laptop.id)).fin.body.accessToken;
  assert.equal((await call('POST', `/api/auth/passkeys/${laptopId}/delete`, { token, body: { password: PASS } })).status, 200);
  assert.equal((await call('POST', `/api/auth/passkeys/${laptopId}/delete`, { token: await tokenOf(), body: { password: PASS } })).status, 404);

  // a superadmin's reset removes them too
  token = await tokenOf();
  assert.equal((await add(authn, token, 'Phone')).fin.status, 200);
  assert.equal((await signIn()).body.twoFactor, true);
  assert.equal((await call('POST', `/api/users/${user.id}/2fa/reset`, { token: root })).status, 200);
  await tokenOf();
});

test('a full copy asks a superadmin whose second factor is a passkey for it again', { timeout: 60000 }, async () => {
  const [username, password] = ['pk-super', 'Passkey-Super-Pass-1'];
  createUser(srv, { username, password, role: 'superadmin' });
  const authn = new Authenticator();
  const enter = await call('POST', '/api/auth/login', { body: { username, password } });
  const begin = await call('POST', '/api/auth/passkeys/begin', { token: enter.body.accessToken, body: { password, name: 'Laptop' } });
  const cred = authn.create(begin.body.options);
  assert.equal((await call('POST', '/api/auth/passkeys/finish', { token: enter.body.accessToken, body: { ceremony: begin.body.ceremony, credential: cred } })).status, 200);
  const token = (await passwordless(authn, cred.id)).fin.body.accessToken;
  assert.equal((await call('GET', '/api/auth/me', { token })).body.passkey, true);

  const copy = (passkey) => call('POST', '/api/system/full-copy', { token, body: { copyPassword: 'copy password 1234', password, code: '', ...(passkey ? { passkey } : {}) } });
  const prompt = async (opts) => {
    const c = await call('POST', '/api/auth/passkeys/confirm', { token, body: {} });
    assert.equal(c.status, 200, c.text);
    assert.equal(c.body.options.publicKey.userVerification, 'required');
    return { ceremony: c.body.ceremony, credential: authn.get(c.body.options, cred.id, opts) };
  };
  const none = await copy();
  assert.deepEqual([none.status, none.body.error], [403, 'confirm with your passkey: it was not used, or not accepted']);
  assert.equal((await copy(await prompt({ uv: false }))).status, 403, 'without fingerprint or PIN');
  const signin = await call('POST', '/api/auth/passkey/begin', { body: {} });
  assert.equal((await copy({ ceremony: signin.body.ceremony, credential: authn.get(signin.body.options, cred.id) })).status, 403, 'the prompt of a sign-in is another one');
  const good = await prompt();
  assert.equal((await copy(good)).status, 200);
  assert.equal((await copy(good)).status, 403, 'an answer counts once');
});
