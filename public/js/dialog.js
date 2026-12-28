// Mayak's own dialogs (queue 68, REVIEW BUG-10) in place of the browser's
// alert, confirm and prompt: in the page's language, with the button named
// after what it does, and never switched off by the browser ("prevent this
// page from creating additional dialogs" made every deletion do nothing).
import { t } from './i18n.js';
import { el, copyText } from './util.js';

// One dialog; resolves with the value given to close(), dismissed (Escape, a
// click beside it, another page) with `none`. sticky: only its buttons close
// it (a password shown once must not be lost to a click beside it).
function dialog(danger, none, content, sticky = false) {
  return new Promise((resolve) => {
    const back = /** @type {HTMLElement} */ (document.activeElement);
    const close = (value) => {
      if (!overlay.isConnected) return;
      overlay.remove();
      window.removeEventListener('hashchange', away);
      if (back?.isConnected) back.focus?.();
      resolve(value);
    };
    const away = () => close(none);
    const { nodes, focus } = content(close);
    const box = el('div', { class: `modal dialog${danger ? ' danger' : ''}` }, ...nodes);
    const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay && !sticky) close(none); } }, box);
    // Tab stays inside: what is under the dialog waits for the answer
    overlay.addEventListener('keydown', (e) => {
      if (e.key !== 'Tab') return;
      const stops = [...box.querySelectorAll('input, button')].filter((x) => !x.disabled);
      const i = stops.indexOf(document.activeElement) + (e.shiftKey ? -1 : 1);
      e.preventDefault();
      stops[(i + stops.length) % stops.length].focus();
    });
    window.addEventListener('hashchange', away);
    document.body.append(overlay);
    focus.focus();
    focus.select?.();
  });
}
const words = (text) => el('p', { class: 'dialog-text' }, text);
const row = (...buttons) => el('div', { class: 'btn-row', style: 'justify-content:flex-end' }, ...buttons);

// say tells something and waits until it is read; copy: a text with a button
// that copies it (a temporary password).
export function say(text, { copy = '' } = {}) {
  return dialog(false, undefined, (close) => {
    const ok = el('button', { class: 'btn', onclick: () => close() }, 'OK');
    const cp = copy ? el('button', { class: 'btn ghost', onclick: () => copyText(copy, cp) }, t('Copy')) : null;
    return { nodes: [words(text), row(cp, ok)], focus: ok };
  }, !!copy);
}

// ask resolves true only on the button that says what is done (yes). One that
// destroys or stops something (danger) starts on Cancel: Enter alone does nothing.
export function ask(text, { yes, danger = false }) {
  return dialog(danger, false, (close) => {
    const no = el('button', { class: 'btn ghost', onclick: () => close(false) }, t('Cancel'));
    const go = el('button', { class: `btn${danger ? ' danger' : ''}`, onclick: () => close(true) }, yes);
    return { nodes: [words(text), row(no, go)], focus: danger ? no : go };
  });
}

// askText: one field or several ([{ label, value }]); resolves the trimmed
// texts, or null. An empty field is not accepted, unless it is optional.
export function askText(text, fields, { yes }) {
  return dialog(false, null, (close) => {
    const inputs = fields.map((f) => el('input', { value: f.value || '', maxlength: f.max || 200, required: !f.optional, autocomplete: 'off' }));
    const form = el('form', { onsubmit: (e) => {
      e.preventDefault();
      const empty = inputs.find((x) => x.required && !x.value.trim());
      if (empty) { empty.focus(); return; }
      close(inputs.map((x) => x.value.trim()));
    } }, text ? words(text) : null,
    ...fields.map((f, i) => el('div', { class: 'field' }, el('label', {}, f.label), inputs[i])),
    row(el('button', { class: 'btn ghost', type: 'button', onclick: () => close(null) }, t('Cancel')), el('button', { class: 'btn', type: 'submit' }, yes)));
    return { nodes: [form], focus: inputs[0] };
  });
}
