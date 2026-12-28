import { t, tf } from '../i18n.js';
import { el, clear } from '../util.js';

// Nav items that are on the roadmap (docs/ROADMAP.md) but not built yet.
export function renderPlaceholder(root, label) {
  clear(root);
  root.append(el('div', { class: 'page-head' }, el('h1', {}, label)));
  root.append(el('div', { class: 'card', style: 'padding:40px;text-align:center' },
    el('div', { style: 'font-size:40px;opacity:.4' }, '🚧'),
    el('h3', {}, tf('{label} — not in this build', { label })),
    el('p', { class: 'muted', style: 'max-width:460px;margin:8px auto' },
      t('This page is on the roadmap and has not been implemented in this build yet.'))));
}
