import { t } from '../i18n.js';
import { api } from '../api.js';
import { el, clear, fmtDate } from '../util.js';

// Activity log (SPEC M14, queue 24): filters by user, action, site, period
// and text; an edit shows what was → what became.
export async function renderActivity(root) {
  clear(root);
  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Activity'))));
  const holder = el('div', {}, el('div', { class: 'spinner' }, t('Loading…')));
  const sites = await api.get('/api/sites').catch(() => []);
  const siteName = Object.fromEntries(sites.map((s) => [s.id, s.name]));
  siteName[0] = t('No site');

  const user = el('input', { type: 'text', placeholder: t('user'), list: 'activity-users', style: 'max-width:150px' });
  const action = el('input', { type: 'text', placeholder: t('action, e.g. device-'), list: 'activity-actions', style: 'max-width:180px' });
  const site = el('select', {}, el('option', { value: '' }, t('every site')),
    ...sites.map((s) => el('option', { value: String(s.id) }, s.name)), el('option', { value: '0' }, t('No site')));
  const from = el('input', { type: 'date', title: t('From') });
  const to = el('input', { type: 'date', title: t('To, inclusive') });
  const q = el('input', { type: 'search', placeholder: t('Search target, detail or address'), style: 'max-width:200px' });
  const users = el('datalist', { id: 'activity-users' });
  const actions = el('datalist', { id: 'activity-actions' });
  const reset = el('button', { class: 'btn ghost sm', onclick: () => { for (const i of [user, action, from, to, q]) i.value = ''; site.value = ''; load(); } }, t('Reset'));
  // queue 32: the failed sign-ins to Mayak itself, with the reason, address and browser
  const failed = el('button', { class: 'btn ghost sm', onclick: () => { action.value = 'login-'; load(); } }, t('Failed sign-ins'));
  for (const i of [user, action, q]) i.addEventListener('keydown', (e) => { if (e.key === 'Enter') load(); });
  for (const i of [site, from, to]) i.addEventListener('change', load);
  root.append(el('div', { class: 'btn-row', style: 'flex-wrap:wrap;gap:6px;margin-bottom:10px;align-items:center' },
    user, action, site, from, '–', to, q, el('button', { class: 'btn sm', onclick: load }, t('Apply')), reset, failed, users, actions), holder);

  // SPEC M1.4: an admin of some sites sees the entries about those sites and their own
  const me = await api.get('/api/auth/me').catch(() => null);
  const scopeNote = me && Array.isArray(me.siteScope)
    ? el('div', { class: 'muted', style: 'margin-bottom:8px' },
      t('Only the entries about your sites (and devices without a site) and your own actions are shown; changes to the whole installation are seen by admins of every site.'))
    : null;

  const known = { users: new Set(), actions: new Set() };
  async function load() {
    const p = new URLSearchParams({ limit: '500' });
    if (user.value.trim()) p.set('user', user.value.trim());
    if (action.value.trim()) p.set('action', action.value.trim());
    if (site.value) p.set('site', site.value);
    if (from.value) p.set('from', utc(`${from.value}T00:00:00`));
    if (to.value) p.set('to', utc(`${to.value}T23:59:59`));
    if (q.value.trim()) p.set('q', q.value.trim());
    let rows;
    try { rows = await api.get('/api/activity?' + p.toString()); }
    catch (e) { clear(holder).append(el('div', { class: 'err' }, e.raw === 'forbidden' ? t('Admin access required.') : e.message)); return; }
    for (const r of rows) { if (r.username) known.users.add(r.username); known.actions.add(r.action); }
    clear(users).append(...[...known.users].sort().map((v) => el('option', { value: v })));
    clear(actions).append(...[...known.actions].sort().map((v) => el('option', { value: v })));
    clear(holder);
    if (scopeNote) holder.append(scopeNote);
    if (!rows.length) { holder.append(el('div', { class: 'spinner' }, p.size > 1 ? t('Nothing matches the filters.') : t('No activity yet.'))); return; }
    if (rows.length === 500) holder.append(el('div', { class: 'muted', style: 'margin-bottom:6px;font-size:12px' }, t('The newest 500 are shown: narrow the filters to see older ones.')));
    holder.append(el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Time'), t('User'), t('Action'), t('Target'), t('Site'), t('Detail'), t('Address')].map((h) => el('th', {}, h)))),
      el('tbody', {}, ...rows.map((r) => el('tr', {},
        el('td', { class: 'muted mono', style: 'white-space:nowrap' }, fmtDate(r.ts)),
        el('td', {}, r.username || '–'),
        el('td', {}, el('span', { class: 'pill' }, r.action)),
        el('td', {}, ownTime(r.target) || '–'),
        el('td', { class: 'muted' }, (r.sites || []).map((id) => siteName[id] ?? `#${id}`).join(', ') || '–'),
        el('td', { class: 'muted', style: 'font-size:12px' }, r.action.startsWith('login-') && r.detail ? t(r.detail) : detail(ownTime(r.detail))),
        el('td', { class: 'muted mono', style: 'font-size:12px;white-space:nowrap', title: r.userAgent || '' },
          r.ip || '–', r.userAgent ? el('div', { style: 'font-family:inherit;opacity:.8' }, browser(r.userAgent)) : null)))))));
  }
  await load();
}

// a time inside the text of an entry was written there in UTC
const ownTime = (text) => (text || '').replace(/(\d{4}-\d\d-\d\d \d\d:\d\d(?::\d\d)?) UTC/g, (_, at) => fmtDate(at));

// the days are the reader's, as the times in the table; the server takes UTC
const utc = (local) => new Date(local).toISOString().slice(0, 19).replace('T', ' ');

// "a: x → y; b: …" as one line each, so a change reads at a glance
function detail(text) {
  if (!text) return '–';
  const parts = text.split('; ');
  if (parts.length < 2 || !text.includes(' → ')) return text;
  return parts.map((p) => el('div', {}, p));
}

// browser: a short name for a user agent (the whole one is in the title).
function browser(ua) {
  const m = /(Edg|OPR|Firefox|Chrome|Version)\/(\d+)/.exec(ua);
  const name = !m ? '' : m[1] === 'Edg' ? 'Edge' : m[1] === 'OPR' ? 'Opera' : m[1] === 'Version' ? 'Safari' : m[1];
  const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS'
    : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
  const short = [name && `${name} ${m[2]}`, os].filter(Boolean).join(' · ');
  return short || (ua.length > 40 ? ua.slice(0, 40) + '…' : ua);
}
