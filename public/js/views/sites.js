import { t, tf, tn } from '../i18n.js';
import { api } from '../api.js';
import { say } from '../dialog.js';
import { el, clear, roleName, fmtDate } from '../util.js';

// as the server allows it (audit D40): the sites themselves - a superadmin or
// an admin of every site; pausing one - any admin
const isAdmin = () => ['admin', 'superadmin'].includes((api.user() || {}).role);
const managesSites = () => isAdmin() && ((api.user() || {}).role === 'superadmin' || !Array.isArray(api.user().siteScope));

export async function renderSites(root) {
  clear(root);
  root.append(el('div', { class: 'page-head' },
    el('h1', {}, t('Sites')),
    managesSites() ? el('button', { class: 'btn', onclick: () => openSiteModal(root) }, t('+ Add Site')) : null));
  const holder = el('div', {}); root.append(holder);
  await load(holder, root);
}

async function load(holder, root) {
  clear(holder).append(el('div', { class: 'spinner' }, t('Loading…')));
  const sites = await api.get('/api/sites');
  clear(holder);
  if (!sites.length) { holder.append(el('div', { class: 'spinner' }, t('No sites yet.'))); return; }
  holder.append(el('div', { class: 'card' }, el('table', {},
    el('thead', {}, el('tr', {}, ...[t('Name'), t('Location'), t('Description'), t('Devices'), ''].map((h) => el('th', {}, t(h))))),
    el('tbody', {}, ...sites.map((s) => el('tr', {},
      el('td', { class: 'name' }, s.name),
      el('td', {}, s.location || '–'),
      el('td', { class: 'muted' }, s.description || '–'),
      el('td', {}, el('span', { class: 'chip' }, String(s.deviceCount)),
        s.pausedCount ? el('span', { class: 'chip', style: 'margin-left:6px', title: t('Not polled, no alerts') }, tf('{n} paused', { n: s.pausedCount })) : null,
        s.paused ? el('span', { class: 'chip', style: 'margin-left:6px', title: t('A device added to this site or moved into it is paused too') },
          s.paused_until ? tf('site paused until {t}', { t: fmtDate(s.paused_until) }) : t('site paused until resumed')) : null),
      el('td', { class: 'right' },
        isAdmin() && (s.pausedCount || s.paused) ? el('button', { class: 'btn ghost sm', onclick: () => pause(root, s, null) }, t('Resume')) : null,
        isAdmin() ? pauseMenu(root, s) : null,
        managesSites() ? el('button', { class: 'btn ghost sm', onclick: () => openSiteModal(root, s) }, t('Edit')) : null)))))));
}

// Pause a site (SPEC M16.2): its devices are not polled and raise no alerts —
// while working on the site, or while its addresses lead elsewhere (a VPN).
function pauseMenu(root, site) {
  const sel = el('select', { class: 'sm', style: 'width:auto;display:inline-block;margin:0 6px', title: t('Stop polling the devices of this site; no alerts meanwhile') },
    el('option', { value: '' }, t('Pause…')),
    ...[[t('1 hour'), 3600], [t('4 hours'), 14400], [t('8 hours'), 28800], [t('24 hours'), 86400], [t('until resumed'), 0]].map(([label, s]) => el('option', { value: String(s) }, label)));
  sel.addEventListener('change', () => { if (sel.value !== '') pause(root, site, Number(sel.value)); });
  return sel;
}

async function pause(root, site, seconds) {
  try {
    if (seconds === null) await api.post(`/api/sites/${site.id}/resume`);
    else await api.post(`/api/sites/${site.id}/pause`, { seconds });
  } catch (ex) { say(ex.message); }
  renderSites(root);
}

function openSiteModal(root, site = null) {
  const name = el('input', { value: site?.name || '' });
  const locationInp = el('input', { value: site?.location || '' });
  const description = el('textarea', { rows: 3 }, site?.description || '');
  const err = el('div', { class: 'err' });
  // access (SPEC M1.3): a superadmin grants this site to the accounts limited
  // to some sites, here as on the user form; each change is a user update
  // (activity log, their live updates closed)
  const access = el('div', {});
  let scoped = [];
  if ((api.user() || {}).role === 'superadmin') {
    api.get('/api/users').then((users) => {
      scoped = users.filter((u) => u.role !== 'superadmin' && !u.allSites)
        .map((u) => ({ u, box: el('input', { type: 'checkbox', checked: !!site && (u.siteIds || []).includes(site.id) }) }));
      const all = users.filter((u) => u.role === 'superadmin' || u.allSites).length;
      clear(access).append(el('div', { class: 'field' }, el('label', {}, t('Access')),
        scoped.length
          ? el('div', { style: 'display:flex;flex-direction:column;gap:4px;max-height:180px;overflow:auto' },
            ...scoped.map(({ u, box }) => el('label', { class: 'check-inline' }, box, ` ${u.username}`, el('span', { class: 'muted', style: 'font-size:12px' }, ` · ${roleName(u.role)}`))))
          : el('div', { class: 'muted', style: 'font-size:13px' }, t('No account is limited to some sites.')),
        el('div', { class: 'muted', style: 'font-size:12px;margin-top:4px' }, tf('{accounts} see every site anyway.', { accounts: tn(all, 'account', 'accounts') }))));
    }).catch(() => {});
  }
  const grant = async (siteId) => {
    for (const { u, box } of scoped) {
      const had = (u.siteIds || []).includes(siteId);
      if (box.checked === had) continue;
      const siteIds = box.checked ? [...(u.siteIds || []), siteId] : (u.siteIds || []).filter((x) => x !== siteId);
      await api.put(`/api/users/${u.id}`, { siteIds });
    }
  };
  const save = async () => {
    err.textContent = '';
    const body = { name: name.value.trim(), location: locationInp.value.trim(), description: description.value.trim() };
    try {
      const saved = site ? await api.put(`/api/sites/${site.id}`, body) : await api.post('/api/sites', body);
      await grant(site ? site.id : saved.id);
      overlay.remove(); renderSites(root);
    } catch (ex) { err.textContent = ex.message; }
  };
  const modal = el('div', { class: 'modal' }, el('h3', {}, site ? t('Edit Site') : t('Add Site')),
    el('div', { class: 'field' }, el('label', {}, t('Name')), name),
    el('div', { class: 'field' }, el('label', {}, t('Location')), locationInp),
    el('div', { class: 'field' }, el('label', {}, t('Description')), description),
    access,
    err,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
      el('button', { class: 'btn', onclick: save }, t('Save'))));
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, modal);
  document.body.append(overlay);
}
