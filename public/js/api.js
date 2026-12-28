import { t, te, tf } from './i18n.js';
import { getPasskey } from './passkey.js';

// fail: an Error in the chosen language that keeps the server's own words in
// .raw. A page that tells messages apart reads .raw, never .message: that one
// is translated (queue 27, audit D39).
function fail(msg, text = te(msg)) {
  return Object.assign(new Error(text), { raw: msg });
}
// answered: the error of an answer; one of the server itself comes with the
// number of its line in the server's log (MNT-5)
const answered = (j) => fail(j.error, j.request ? `${te(j.error)} (${tf('request {id}', { id: j.request })})` : te(j.error));
// signInError: a step of the sign-in was refused, j is the server's answer.
const signInError = (j) => (j.error ? answered(j) : fail('sign-in failed', t('sign-in failed')));

// API client for the browser (REVIEW SEC-2): the access token lives in memory
// only; the refresh token is an HttpOnly cookie this page cannot read. A page
// reload resumes the session through the cookie.
let access = null;
let user = null;
let refreshing = null; // one refresh at a time, however many requests got 401 (REVIEW BUG-10)
const listeners = new Set();

// refresh: true - a new access token; false - the session is over. The server
// in trouble or not reached is neither: it throws, and the page stays signed
// in (audit D25).
// Events: 'signed-out', 'password-change-required'.
export function onAuthEvent(fn) { listeners.add(fn); return () => listeners.delete(fn); }
function emit(ev) { for (const fn of listeners) { try { fn(ev); } catch { /* */ } } }

function refresh() {
  if (!refreshing) {
    refreshing = fetch('/api/auth/refresh', { method: 'POST', credentials: 'same-origin' })
      .catch(() => { throw fail('the server does not answer', t('the server does not answer')); })
      .then(async (res) => {
        if (res.status >= 500 || res.status === 429) throw fail(`HTTP ${res.status}`, t('the server does not answer'));
        if (!res.ok) return false;
        const j = await res.json();
        access = j.accessToken;
        if (j.user) user = j.user;
        return true;
      })
      .finally(() => { refreshing = null; });
  }
  return refreshing;
}

// body: a File goes as it is, anything else as JSON
async function raw(method, url, body, retry = true) {
  const file = body instanceof Blob;
  const res = await fetch(url, {
    method,
    credentials: 'same-origin',
    headers: {
      ...(body !== undefined ? { 'Content-Type': file ? 'application/octet-stream' : 'application/json' } : {}),
      ...(access ? { Authorization: `Bearer ${access}` } : {}),
    },
    body: file || body === undefined ? body : JSON.stringify(body),
  });
  if (res.status === 401 && retry) {
    if (await refresh()) return raw(method, url, body, false);
    access = null; user = null;
    emit('signed-out');
    throw fail('signed out', t('signed out'));
  }
  if (!res.ok) {
    let j = {};
    try { j = await res.json(); } catch { /* */ }
    const msg = j.error || `HTTP ${res.status}`;
    if (res.status === 403 && msg === 'password_change_required') emit('password-change-required');
    if (res.status === 403 && msg === 'second_factor_required') emit('second-factor-required');
    throw Object.assign(answered({ ...j, error: msg }), { status: res.status });
  }
  const ct = res.headers.get('content-type') || '';
  return ct.includes('json') ? res.json() : ct.startsWith('image/') ? res.blob() : res.text();
}

// a POST of the sign-in steps (no access token yet)
async function authPost(url, body) {
  const res = await fetch(url, {
    method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  const j = await res.json().catch(() => ({}));
  if (!res.ok) throw signInError(j);
  return j;
}

export const api = {
  get: (u) => raw('GET', u),
  post: (u, b) => raw('POST', u, b),
  put: (u, b) => raw('PUT', u, b),
  del: (u, b) => raw('DELETE', u, b),

  async login(username, password) {
    const j = await authPost('/api/auth/login', { username, password, session: 'cookie' });
    if (j.twoFactor) return { twoFactor: true, challenge: j.challenge, totp: j.totp, passkey: j.passkey }; // second step: loginCode / loginPasskeyStep
    access = j.accessToken; user = j.user;
    return user;
  },

  // Second step of a sign-in with two-factor authentication (SPEC M1.7).
  async loginCode(challenge, code) {
    const j = await authPost('/api/auth/login/2fa', { challenge, code });
    access = j.accessToken; user = j.user;
    return user;
  },

  // A sign-in with a passkey instead of the password (SPEC M1.8).
  async loginPasskey() {
    const begin = await authPost('/api/auth/passkey/begin', { session: 'cookie' });
    const credential = await getPasskey(begin.options);
    const j = await authPost('/api/auth/passkey/finish', { ceremony: begin.ceremony, credential });
    access = j.accessToken; user = j.user;
    return user;
  },

  // The second step with a passkey after the password (SPEC M1.8).
  async loginPasskeyStep(challenge) {
    const o = await authPost('/api/auth/login/2fa/passkey', { challenge });
    const passkey = await getPasskey(o.options);
    const j = await authPost('/api/auth/login/2fa', { challenge, passkey });
    access = j.accessToken; user = j.user;
    return user;
  },

  // After 2FA changes the server ends every session and gives this browser a new one.
  adopt(token) { if (token) access = token; },

  async whoAmI() { user = await raw('GET', '/api/auth/me'); },

  // Page load: continue the session held by the refresh cookie, if any.
  async resume() {
    try { if (!(await refresh())) return false; } catch { return false; }
    try { user = await raw('GET', '/api/auth/me'); } catch { return false; }
    return true;
  },

  async changePassword(currentPassword, newPassword) {
    const r = await raw('POST', '/api/auth/password', { currentPassword, newPassword });
    if (r.accessToken) access = r.accessToken; // the server gave this browser a fresh session
    user = await raw('GET', '/api/auth/me');
  },

  async wsTicket() { return (await raw('POST', '/api/auth/ws-ticket')).ticket; },

  // A file download with the in-memory token: fetch, then save the blob.
  // body: asked for with a POST that carries it.
  async download(url, body) {
    const ask = () => fetch(url, { credentials: 'same-origin', method: body ? 'POST' : 'GET', body: body && JSON.stringify(body),
      headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...(access ? { Authorization: `Bearer ${access}` } : {}) } });
    let res = await ask();
    if (res.status === 401 && await refresh()) res = await ask();
    if (!res.ok) {
      let j = {};
      try { j = await res.json(); } catch { /* */ }
      throw answered({ ...j, error: j.error || `HTTP ${res.status}` });
    }
    const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') || '')?.[1] || 'download';
    const href = URL.createObjectURL(await res.blob());
    const a = Object.assign(document.createElement('a'), { href, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(href), 10000);
  },

  async logout() {
    try {
      await fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin', headers: access ? { Authorization: `Bearer ${access}` } : {} });
    } catch { /* offline: the cookie expires on its own */ }
    access = null; user = null;
  },

  user: () => user,
  isAuthed: () => !!access,
};

export async function logout() {
  await api.logout();
  location.hash = '#/login';
  location.reload();
}
