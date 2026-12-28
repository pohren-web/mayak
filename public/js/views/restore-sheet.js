import { t, tf } from '../i18n.js';
// A sheet to print and fill in by hand (queue 197): what no backup of each
// router holds. Names only: Mayak does not know the passwords, and what is
// written on the paper is never typed here.
import { api } from '../api.js';
import { el, clear } from '../util.js';
import { whatText } from './backups.js';

export async function renderRestoreSheet(root) {
  clear(root);
  const rows = (await api.get('/api/backups/restore-ready')).filter((r) => r.missing.length);
  const all = el('input', { type: 'checkbox' });
  const body = el('div');
  const line = () => el('td', { style: 'width:45%;border-bottom:1px solid var(--text-faint);height:26px' });
  const draw = () => {
    const shown = rows.filter((r) => all.checked || r.state !== 'noted');
    clear(body).append(...(shown.length ? shown.map((r) => el('div', { class: 'card', 'data-sheet': r.name, style: 'padding:12px 16px;margin-top:12px' },
      el('b', {}, r.name), r.site ? el('span', { class: 'muted' }, ` · ${r.site}`) : null, el('span', { class: 'muted' }, ` · ${tf('by the backup of {t}', { t: new Date(r.takenAt).toLocaleDateString() })}`),
      el('table', { style: 'margin-top:6px' }, el('tbody', {},
        ...r.missing.map((m) => el('tr', {}, el('td', { style: 'font-size:13px' }, el('b', {}, m.name || m.section), el('div', { class: 'muted', style: 'font-size:11px' }, `${m.name ? `${m.section} — ` : ''}${whatText(m)}${m.sure ? '' : ` (${t('if it was set')})`}`)), line())),
        ...[1, 2].map(() => el('tr', {}, el('td', { class: 'muted', style: 'font-size:12px' }, t('Account on the router and its password')), line()))))))
      : [el('div', { class: 'card muted', style: 'padding:14px;margin-top:12px' }, t('Everything is written down.'))]));
  };
  all.addEventListener('change', draw);
  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Sheet for the passwords of the routers')),
    el('div', { class: 'btn-row no-print' }, el('label', { style: 'font-size:13px' }, all, ' ', t('also those already written down')), el('a', { class: 'btn ghost sm', href: '#/backups/restore' }, t('Back')), el('button', { class: 'btn sm', onclick: () => window.print() }, t('Print')))),
  el('p', { class: 'muted no-print', style: 'font-size:13px' }, t('Print it, fill it in by hand and put it into a safe. The passwords are not in Mayak and are not to be typed here. Then press "Written down" for each router on the page "Backups".')), body);
  draw();
}
