// What's new (queue 111): the changes of the last versions of Mayak, from the
// changelog built into the program. A version not looked at yet is marked in
// the menu's footer; what was looked at is kept in this browser.
import { t, tf } from '../i18n.js';
import { api } from '../api.js';
import { el, clear } from '../util.js';

const KEY = 'mayak.seen-version';
export const seenVersion = () => { try { return localStorage.getItem(KEY) || ''; } catch { return ''; } };
const markSeen = (v) => { try { localStorage.setItem(KEY, v); } catch { /* private mode: marked again next time */ } };

// newerThan: is version a later than b ('' is before all)
export function newerThan(a, b) {
  const x = a.split('.').map(Number), y = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0);
  return false;
}

// rich: the two marks the changelog uses, **bold** and `code`, as elements
export function rich(text) {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/).filter(Boolean).map((s) => (s.startsWith('**') ? el('b', {}, s.slice(2, -2))
    : s.startsWith('`') ? el('code', {}, s.slice(1, -1)) : s));
}

const section = (n, fresh, open) => el('details', { class: 'card', style: 'padding:12px 16px;margin-bottom:10px', open: open ? '' : null },
  el('summary', { style: 'cursor:pointer' }, el('b', {}, n.version), el('span', { class: 'muted', style: 'margin-left:8px;font-size:13px' }, n.date),
    fresh ? el('span', { class: 'pill info', style: 'margin-left:8px' }, t('new')) : null),
  n.items.length ? el('ul', { style: 'margin:10px 0 0;padding-left:20px;line-height:1.5' }, ...n.items.map((x) => el('li', { style: 'margin-bottom:6px' },
    ...x.split('\n').map((p, i) => (i ? el('p', { style: 'margin:4px 0 0' }, ...rich(p)) : el('span', {}, ...rich(p))))))) : null,
  n.intro.length ? el('details', { class: 'muted', style: 'font-size:12px;margin-top:8px' }, el('summary', { style: 'cursor:pointer' }, t('How it was checked, and the way back')),
    ...n.intro.map((p) => el('p', { style: 'margin:6px 0 0' }, ...rich(p)))) : null);

export async function renderWhatsNew(content) {
  const list = await api.get('/api/mayak/changes');
  const before = seenVersion();
  clear(content).append(
    el('h1', {}, t('What’s new')),
    el('p', { class: 'muted' }, before && list.length && newerThan(list[0].version, before)
      ? tf('Changes since version {v}, which you saw last. The descriptions are in Russian.', { v: before })
      : t('The last versions of Mayak. The descriptions are in Russian.')),
    ...list.map((n, i) => { const fresh = before !== '' && newerThan(n.version, before); return section(n, fresh, i === 0 || fresh); }));
  if (list.length) markSeen(list[0].version);
  document.querySelector('.whats-new')?.classList.remove('fresh');
}
