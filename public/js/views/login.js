import { t, LANGS, getLang, setLang } from '../i18n.js';
import { api } from '../api.js';
import { el, clear } from '../util.js';
import { passkeysHere } from '../passkey.js';

export function renderLogin(root, onDone) {
  clear(root);
  const err = el('div', { class: 'err' });
  const u = el('input', { placeholder: 'admin', autofocus: true });
  const p = el('input', { type: 'password', placeholder: '••••••••' });
  const submit = async (e) => {
    e && e.preventDefault();
    err.textContent = '';
    try {
      const r = await api.login(u.value.trim(), p.value);
      if (r && r.twoFactor) { codeStep(r); return; }
      onDone();
    } catch (ex) { err.textContent = ex.message; }
  };
  // two-factor sign-in (SPEC M1.7, M1.8): a code from the app or a backup
  // code, or a passkey of the account
  const codeStep = ({ challenge, totp = true, passkey = false }) => {
    const code = el('input', { inputmode: 'numeric', autocomplete: 'one-time-code', placeholder: '123 456' });
    const err2 = el('div', { class: 'err' });
    const failed = (ex) => {
      err2.textContent = ex.message;
      if (/^(sign in again|too many failed)/.test(ex.raw)) setTimeout(() => renderLogin(root, onDone), 2500);
    };
    const send = async (e) => {
      e.preventDefault();
      err2.textContent = '';
      try { await api.loginCode(challenge, code.value); onDone(); } catch (ex) { failed(ex); }
    };
    const usePasskey = async () => {
      err2.textContent = '';
      try { await api.loginPasskeyStep(challenge); onDone(); } catch (ex) { failed(ex); }
    };
    const withPasskey = passkey && passkeysHere();
    form.replaceWith(el('form', { onsubmit: send },
      totp ? el('div', { class: 'field' }, el('label', {}, t('Code from the authenticator app (or a backup code)')), code) : null,
      totp ? el('button', { class: 'btn', style: 'width:100%', type: 'submit' }, t('Verify')) : null,
      withPasskey ? el('button', { class: totp ? 'btn ghost' : 'btn', type: 'button', style: 'width:100%;margin-top:8px', onclick: usePasskey }, t('Use a passkey')) : null,
      passkey && !withPasskey && !totp ? el('p', { class: 'muted' }, t('This account confirms the sign-in with a passkey. Open Mayak at the address the passkey was added at (HTTPS, or localhost on that computer).')) : null,
      err2));
    if (totp) setTimeout(() => code.focus(), 0);
    else if (withPasskey) usePasskey();
  };
  const withPasskey = async () => {
    err.textContent = '';
    try { await api.loginPasskey(); onDone(); } catch (ex) { if (ex.name !== 'NotAllowedError') err.textContent = ex.message; }
  };
  const form = el('form', { onsubmit: submit },
    el('div', { class: 'field' }, el('label', {}, t('Username')), u),
    el('div', { class: 'field' }, el('label', {}, t('Password')), p),
    el('button', { class: 'btn', style: 'width:100%', type: 'submit' }, t('Sign in')),
    passkeysHere() ? el('button', { class: 'btn ghost', type: 'button', style: 'width:100%;margin-top:8px', onclick: withPasskey }, t('Sign in with a passkey')) : null,
    err,
  );
  root.append(el('div', { class: 'login-wrap' },
    el('div', { class: 'login-card' },
      el('h1', {}, el('span', { class: 'logo' }, '◆'), 'Mayak'),
      el('p', {}, t('MikroTik fleet manager — sign in')), el('div', { style: 'text-align:right;margin-top:-6px' }, langPicker()),
      form,
    ),
  ));
  setTimeout(() => u.focus(), 0);
}

// the language can be chosen before signing in (SPEC M13)
function langPicker() {
  return el('select', { class: 'lang-pick', 'aria-label': t('Language'), onchange: (e) => { setLang(e.target.value); location.reload(); } },
    ...LANGS.map(([code, name]) => el('option', { value: code, selected: code === getLang() ? 'selected' : null }, name)));
}
