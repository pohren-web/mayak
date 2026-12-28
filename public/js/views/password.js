import { t, tf } from '../i18n.js';
// Own password change (SPEC M1.5) and the forced change of the default
// admin/admin password before anything else (SPEC M1.6, REVIEW SEC-4).
import { api } from '../api.js';
import { el, clear } from '../util.js';

const MIN = 10;

function passwordForm({ submitLabel, onDone, onCancel = null }) {
  const current = el('input', { type: 'password', autocomplete: 'current-password' });
  const next = el('input', { type: 'password', autocomplete: 'new-password' });
  const repeat = el('input', { type: 'password', autocomplete: 'new-password' });
  const err = el('div', { class: 'err' });
  const submit = async (e) => {
    e.preventDefault();
    err.textContent = '';
    if (next.value.length < MIN) { err.textContent = tf('The new password must be at least {min} characters.', { min: MIN }); return; }
    if (next.value !== repeat.value) { err.textContent = t('The new passwords do not match.'); return; }
    try {
      await api.changePassword(current.value, next.value);
      onDone();
    } catch (ex) { err.textContent = ex.raw === 'current password incorrect' ? t('The current password is incorrect.') : ex.message; }
  };
  const form = el('form', { onsubmit: submit },
    el('div', { class: 'field' }, el('label', {}, t('Current password')), current),
    el('div', { class: 'field' }, el('label', {}, tf('New password (at least {min} characters)', { min: MIN })), next),
    el('div', { class: 'field' }, el('label', {}, t('Repeat the new password')), repeat),
    err,
    el('div', { class: 'btn-row right' },
      onCancel ? el('button', { class: 'btn ghost', type: 'button', onclick: onCancel }, t('Cancel')) : null,
      el('button', { class: 'btn', type: 'submit' }, submitLabel)));
  setTimeout(() => current.focus(), 0);
  return form;
}

// Full-page screen: nothing else is reachable until the password is replaced.
export function renderForcedChange(root, onDone) {
  clear(root);
  root.append(el('div', { class: 'login-wrap' },
    el('div', { class: 'login-card' },
      el('h1', {}, el('span', { class: 'logo' }, '◆'), 'Mayak'),
      el('p', {}, t('This account has a default or temporary password. Choose your own to continue — it protects the stored router credentials.')),
      passwordForm({ submitLabel: t('Change password'), onDone }))));
}

export function openPasswordModal() {
  const close = () => overlay.remove();
  const modal = el('div', { class: 'modal' },
    el('h3', {}, t('Change password')),
    el('p', { class: 'muted' }, t('Other signed-in sessions of this account will be signed out.')),
    passwordForm({ submitLabel: t('Change password'), onDone: close, onCancel: close }));
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) close(); } }, modal);
  document.body.append(overlay);
}
