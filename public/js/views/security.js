import { t, tf } from '../i18n.js';
// Account security (SPEC M1.5, M1.7, M1.8): own password, two-factor
// sign-in and passkeys.
import { api } from '../api.js';
import { el, clear, copyText } from '../util.js';
import { createPasskey, passkeysHere } from '../passkey.js';
import { openPasswordModal } from './password.js';

export async function openSecurityModal() {
  const body = el('div', {});
  const box = el('div', { class: 'modal', style: 'max-width:560px' }, el('h3', {}, t('Account security')), body);
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  document.body.append(overlay);
  await accountSecurity(body, () => overlay.remove());
}

// The second factor is required here and this account has none (queue 117):
// nothing else opens until there is one.
export async function renderForcedSecond(root, onDone) {
  const body = el('div', {});
  clear(root).append(el('div', { class: 'login-wrap second-due' },
    el('div', { class: 'login-card', style: 'max-width:560px;width:100%' },
      el('h1', {}, el('span', { class: 'logo' }, '◆'), 'Mayak'),
      el('p', {}, t('This Mayak asks for a second factor, and your account has none yet. Set one up to continue: a code from an app on your phone, or a passkey.')),
      body,
      el('div', { class: 'btn-row', style: 'margin-top:12px' }, el('button', { class: 'btn ghost sm', onclick: () => api.logout() }, t('Sign out'))))));
  try { await accountSecurity(body, null, onDone); } catch (e) { clear(body).append(el('div', { class: 'err' }, e.message)); }
}

// onDone: only the ways to set a second factor up, called once there is one.
async function accountSecurity(body, close, onDone) {

  async function draw() {
    const [st, pk] = await Promise.all([api.get('/api/auth/2fa'), api.get('/api/auth/passkeys')]);
    if (onDone && (st.enabled || pk.passkeys.length)) { onDone(); return; }
    const when = (ms) => (ms ? new Date(ms).toLocaleString() : '–');
    clear(body).append(
      ...(onDone ? [] : [el('div', { class: 'setting-row' },
        el('div', {}, el('div', { style: 'font-weight:600' }, t('Password')),
          el('div', { class: 'muted', style: 'font-size:12px' }, t('Changing it signs out your other sessions.'))),
        el('button', { class: 'btn ghost sm', onclick: () => { close(); openPasswordModal(); } }, t('Change…')))]),
      el('div', { class: 'setting-row' },
        el('div', {}, el('div', { style: 'font-weight:600' }, t('Two-factor sign-in '),
          st.enabled ? el('span', { class: 'badge online' }, t('on')) : el('span', { class: 'pill' }, t('off'))),
        el('div', { class: 'muted', style: 'font-size:12px' }, st.enabled
          ? tf('A code from your authenticator app is asked at every sign-in. Backup codes left: {n}.', { n: st.backupCodesLeft })
          : t('Ask for a code from an authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, …) after the password.'))),
        st.enabled ? el('button', { class: 'btn ghost sm', onclick: disable }, t('Turn off…'))
          : el('button', { class: 'btn sm', onclick: enable }, t('Turn on…'))),
      el('div', { class: 'setting-row' },
        el('div', {}, el('div', { style: 'font-weight:600' }, t('Passkeys'), ' ',
          pk.passkeys.length ? el('span', { class: 'badge online' }, String(pk.passkeys.length)) : el('span', { class: 'pill' }, t('none'))),
        el('div', { class: 'muted', style: 'font-size:12px' }, pk.why ? t(pk.why)
          : t('Sign in with the phone, the computer or a security key (fingerprint, face or PIN) instead of the password. With a passkey, the password alone no longer signs in: a passkey or a code is asked after it. A passkey works only at the address it was added at.'))),
        !pk.why && passkeysHere() ? el('button', { class: 'btn sm', onclick: addPasskey }, t('Add…')) : null),
      ...pk.passkeys.map((p) => el('div', { class: 'setting-row', style: 'padding-left:14px' },
        el('div', {}, el('div', {}, p.name, ' ', p.cloneWarning ? el('span', { class: 'badge offline', title: t('Its sign counter went back once: a copy of the key may exist. It is refused; remove it and add a new one.') }, t('refused')) : null),
          el('div', { class: 'muted', style: 'font-size:12px' }, tf('{host} · added {added} · last used {used}', { host: p.rpId, added: when(p.createdAt), used: when(p.lastUsedAt) }))),
        el('button', { class: 'btn ghost sm', onclick: () => removePasskey(p) }, t('Remove…')))),
      ...(onDone ? [] : [el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:12px' }, el('button', { class: 'btn ghost', onclick: close }, t('Close')))]));
  }

  function enable() {
    const pass = el('input', { type: 'password', autocomplete: 'current-password' });
    const err = el('div', { class: 'err' });
    const go = async () => {
      err.textContent = '';
      try { scan(await api.post('/api/auth/2fa/setup', { password: pass.value })); } catch (e) { err.textContent = e.message; }
    };
    clear(body).append(
      el('p', {}, t('Turning two-factor sign-in on signs out your other sessions.')),
      el('div', { class: 'field' }, el('label', {}, t('Current password')), pass),
      err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
        el('button', { class: 'btn ghost', onclick: draw }, t('Cancel')),
        el('button', { class: 'btn', onclick: go }, t('Continue'))));
    setTimeout(() => pass.focus(), 0);
  }

  function scan(s) {
    const code = el('input', { inputmode: 'numeric', autocomplete: 'one-time-code', placeholder: '123 456', style: 'max-width:160px' });
    const err = el('div', { class: 'err' });
    const confirm = async () => {
      err.textContent = '';
      try {
        const r = await api.post('/api/auth/2fa/enable', { code: code.value });
        api.adopt(r.accessToken);
        clear(body).append(
          el('p', {}, t('Two-factor sign-in is on. Your other sessions were signed out.')),
          el('p', { style: 'font-weight:600' }, t('Backup codes — each works once if the phone is lost. Keep them somewhere safe; they are not shown again:')),
          el('pre', { class: 'mono', style: 'background:var(--bg-elev);padding:12px;border-radius:8px;columns:2' }, r.backupCodes.join('\n')),
          el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
            el('button', { class: 'btn ghost', onclick: (e) => copyText(r.backupCodes.join('\n'), e.currentTarget) }, t('Copy')),
            el('button', { class: 'btn', onclick: draw }, t('Done'))));
      } catch (e) { err.textContent = e.message; }
    };
    clear(body).append(
      el('p', {}, t('1. Scan the code with the authenticator app, or type the key into it.')),
      el('div', { style: 'display:flex;gap:16px;align-items:center;flex-wrap:wrap' },
        el('img', { src: s.qr, alt: t('QR code'), style: 'width:180px;height:180px;background:#fff;border-radius:8px;padding:6px' }),
        el('div', {}, el('div', { class: 'muted', style: 'font-size:12px' }, t('Key')),
          el('div', { class: 'mono', style: 'word-break:break-all;font-size:13px' }, s.secret.replace(/(.{4})/g, '$1 ').trim()))),
      el('p', { style: 'margin-top:14px' }, t('2. Enter the code the app shows:')),
      el('div', { class: 'btn-row' }, code, el('button', { class: 'btn', onclick: confirm }, t('Turn on'))),
      err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end' }, el('button', { class: 'btn ghost', onclick: draw }, t('Cancel'))));
    setTimeout(() => code.focus(), 0);
  }

  function disable() {
    const pass = el('input', { type: 'password', autocomplete: 'current-password' });
    const code = el('input', { inputmode: 'numeric', autocomplete: 'one-time-code', placeholder: t('app code or backup code') });
    const err = el('div', { class: 'err' });
    const go = async () => {
      err.textContent = '';
      try {
        const r = await api.post('/api/auth/2fa/disable', { password: pass.value, code: code.value });
        api.adopt(r.accessToken);
        draw();
      } catch (e) { err.textContent = e.message; }
    };
    clear(body).append(
      el('p', {}, t('Turning two-factor sign-in off signs out your other sessions.')),
      el('div', { class: 'field' }, el('label', {}, t('Current password')), pass),
      el('div', { class: 'field' }, el('label', {}, t('Code')), code),
      err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
        el('button', { class: 'btn ghost', onclick: draw }, t('Cancel')),
        el('button', { class: 'btn danger', onclick: go }, t('Turn off'))));
  }

  function addPasskey() {
    const name = el('input', { maxlength: 64, placeholder: t('e.g. Work laptop') });
    const pass = el('input', { type: 'password', autocomplete: 'current-password' });
    const err = el('div', { class: 'err' });
    const go = async () => {
      err.textContent = '';
      try {
        const begin = await api.post('/api/auth/passkeys/begin', { password: pass.value, name: name.value });
        const credential = await createPasskey(begin.options);
        const r = await api.post('/api/auth/passkeys/finish', { ceremony: begin.ceremony, credential });
        api.adopt(r.accessToken);
        draw();
      } catch (e) { err.textContent = e.name === 'NotAllowedError' ? t('Cancelled, or the time ran out.') : e.message; }
    };
    clear(body).append(
      el('p', {}, t('Adding a passkey signs out your other sessions. The browser then asks for the fingerprint, face or PIN of the device or key.')),
      el('div', { class: 'field' }, el('label', {}, t('Name')), name),
      el('div', { class: 'field' }, el('label', {}, t('Current password')), pass),
      err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
        el('button', { class: 'btn ghost', onclick: draw }, t('Cancel')),
        el('button', { class: 'btn', onclick: go }, t('Add'))));
    setTimeout(() => name.focus(), 0);
  }

  function removePasskey(p) {
    const pass = el('input', { type: 'password', autocomplete: 'current-password' });
    const err = el('div', { class: 'err' });
    const go = async () => {
      err.textContent = '';
      try {
        const r = await api.post(`/api/auth/passkeys/${p.id}/delete`, { password: pass.value });
        api.adopt(r.accessToken);
        draw();
      } catch (e) { err.textContent = e.message; }
    };
    clear(body).append(
      el('p', {}, tf('Remove the passkey "{name}"? Removing it signs out your other sessions.', { name: p.name })),
      el('div', { class: 'field' }, el('label', {}, t('Current password')), pass),
      err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
        el('button', { class: 'btn ghost', onclick: draw }, t('Cancel')),
        el('button', { class: 'btn danger', onclick: go }, t('Remove'))));
    setTimeout(() => pass.focus(), 0);
  }

  await draw();
}
