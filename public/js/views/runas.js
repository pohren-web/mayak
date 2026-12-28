import { t, tn } from '../i18n.js';
// Confirmation of an action that goes to routers (ADR-0005): what will be
// sent, to which devices, and optionally a run-as account for this action
// only (SPEC M6.4) — its password stays in this dialog and the one request.
import { el } from '../util.js';

// confirmAction({ title, text, command, devices, readOnly, danger, submit, run })
//   run(runAs) → result (throws on failure); resolves with the result, or
//   null when cancelled.
export function confirmAction({ title, text, command, notes = [], devices = [], readOnly = false, danger = false, submit = t('Run'), run }) {
  return new Promise((resolve) => {
    const user = el('input', { autocomplete: 'off', placeholder: t('stored account'), spellcheck: 'false' });
    const pass = el('input', { type: 'password', autocomplete: 'new-password', placeholder: '' });
    const err = el('div', { class: 'err' });
    const close = (v) => { overlay.remove(); resolve(v); };
    const go = async () => {
      err.textContent = '';
      const runAs = user.value.trim() ? { username: user.value.trim(), password: pass.value } : undefined;
      if (runAs && !runAs.password) { err.textContent = t('Give the password of that account.'); return; }
      btn.disabled = true;
      btn.textContent = t('Working…');
      try {
        const res = await run(runAs);
        pass.value = '';
        close(res);
      } catch (e) {
        err.textContent = e.message;
        btn.disabled = false;
        btn.textContent = submit;
      }
    };
    const btn = el('button', { class: `btn ${danger ? 'danger' : ''}`, onclick: go }, submit);
    const box = el('div', { class: `modal${danger ? ' danger' : ''}`, style: 'width:520px' },
      el('h3', {}, title),
      text ? el('p', { style: 'margin-top:0' }, text) : null,
      devices.length ? el('div', { class: 'muted', style: 'font-size:12px;margin-bottom:6px' },
        `${tn(devices.length, 'device', 'devices')}: ${devices.slice(0, 8).join(', ')}${devices.length > 8 ? ', …' : ''}`) : null,
      command ? el('pre', { class: 'cmd-preview' }, command) : null,
      notes.length ? poeNotes(notes) : null,
      el('details', { open: readOnly ? '' : null, style: 'margin-top:10px' },
        el('summary', { class: 'muted', style: 'cursor:pointer;font-size:13px' },
          readOnly ? t('The stored account is read-only: run as another account') : t('Run as another account (optional)')),
        el('div', { class: 'row2', style: 'margin-top:8px' },
          el('div', { class: 'field' }, el('label', {}, t('User')), user),
          el('div', { class: 'field' }, el('label', {}, t('Password')), pass)),
        el('div', { class: 'muted', style: 'font-size:12px' }, t('Used for this action only: never stored or logged; the user name goes to the activity log.'))),
      err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:6px' },
        el('button', { class: 'btn ghost', onclick: () => close(null) }, t('Cancel')), btn));
    const overlay = el('div', { class: 'overlay' }, box);
    overlay.addEventListener('keydown', (e) => { if (e.key === 'Escape') close(null); });
    document.body.append(overlay);
    setTimeout(() => (readOnly ? user : btn).focus(), 0);
  });
}


// The PoE order explained (SPEC M6.8), under the plan it changed.
export function poeNotes(notes) {
  return el('div', { class: 'card', style: 'padding:8px 12px;margin-top:8px;border-color:var(--amber);font-size:12px' },
    el('div', { style: 'color:var(--amber);font-weight:600;margin-bottom:2px' }, t('Order by PoE')),
    ...notes.map((n) => el('div', {}, n)));
}
