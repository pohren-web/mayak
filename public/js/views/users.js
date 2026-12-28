import { t, tf } from '../i18n.js';
// Users (superadmin; SPEC M1.1, M1.3, M1.5, M14): accounts, roles, site
// scope, temporary passwords, sign-out, delete.
import { api } from '../api.js';
import { ask, say } from '../dialog.js';
import { el, clear, ago, roleName } from '../util.js';

const ROLES = ['viewer', 'operator', 'admin', 'superadmin'];

// A temporary password the user replaces at the first sign-in.
export function tempPassword() {
  const abc = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b, (x) => abc[x % abc.length]).join('');
}

export function scopeLabel(item, siteName) {
  if (item.allSites) return t('All sites');
  if (!item.siteIds.length) return t('No site');
  return item.siteIds.map((id) => siteName[id] || `#${id}`).join(', ');
}

// Site scope editor shared with the API key form: "all sites" or a list.
export function scopeField(sites, item) {
  const all = el('input', { type: 'checkbox', checked: item ? item.allSites : true });
  const boxes = sites.map((s) => el('label', { class: 'check' },
    el('input', { type: 'checkbox', value: s.id, checked: item ? item.siteIds.includes(s.id) : false }), ` ${s.name}`));
  const list = el('div', { class: 'check-list' }, ...boxes);
  const sync = () => { list.style.display = all.checked ? 'none' : ''; };
  all.addEventListener('change', sync);
  sync();
  return {
    node: el('div', { class: 'field' }, el('label', {}, t('Sites')),
      el('label', { class: 'check' }, all, t(' All sites (also devices without a site)')), list),
    value: () => ({ allSites: all.checked, siteIds: all.checked ? [] : boxes.map((b) => b.firstChild).filter((c) => c.checked).map((c) => Number(c.value)) }),
  };
}

function modal(title, ...children) {
  const box = el('div', { class: 'modal' }, el('h3', {}, title), ...children);
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  document.body.append(overlay);
  return overlay;
}

export async function renderUsers(root) {
  clear(root);
  const me = api.user() || {};
  if (me.role !== 'superadmin') {
    root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Users'))),
      el('div', { class: 'card', style: 'padding:16px' }, t('Only a superadmin manages users.')));
    return;
  }
  root.append(el('div', { class: 'page-head' },
    el('h1', {}, t('Users')),
    el('button', { class: 'btn', onclick: () => openUserModal(root) }, t('+ Add User'))));
  const holder = el('div', {}, el('div', { class: 'spinner' }, t('Loading…')));
  root.append(holder);
  const [users, sites] = await Promise.all([api.get('/api/users'), api.get('/api/sites')]);
  const siteName = Object.fromEntries(sites.map((s) => [s.id, s.name]));
  clear(holder).append(el('div', { class: 'card' }, el('table', {},
    el('thead', {}, el('tr', {}, ...[t('User'), t('Role'), t('Sites'), t('Last seen'), t('Sessions'), ''].map((h) => el('th', {}, t(h))))),
    el('tbody', {}, ...users.map((u) => el('tr', {},
      el('td', { class: 'name' }, u.username, u.fullName ? el('div', { class: 'muted', style: 'font-weight:400;font-size:12px' }, u.fullName) : null,
        u.mustChangePassword ? el('span', { class: 'pill ro', style: 'margin-left:6px' }, t('temporary password')) : null,
        u.id === me.id ? el('span', { class: 'pill', style: 'margin-left:6px' }, t('you')) : null,
        u.twoFactor ? el('span', { class: 'pill tag', style: 'margin-left:6px', title: t('Two-factor sign-in is on') }, '2FA') : null,
        u.kiosk ? el('span', { class: 'pill tag', style: 'margin-left:6px', title: t('A screen on the wall: long sessions, each bound to the address it signed in from (Settings → Sign-in)') }, t('Kiosk')) : null),
      el('td', {}, roleName(u.role)),
      el('td', { class: 'muted' }, scopeLabel(u, siteName)),
      el('td', {}, u.lastSeen ? ago(new Date(u.lastSeen).toISOString()) : '–'),
      el('td', {}, el('span', { class: 'chip' }, String(u.sessions))),
      el('td', { class: 'right', style: 'white-space:nowrap' },
        el('button', { class: 'btn ghost sm', onclick: () => openUserModal(root, u) }, t('Edit')), ' ',
        u.id !== me.id ? el('button', { class: 'btn ghost sm', onclick: () => resetPassword(root, u) }, t('Reset password')) : null, ' ',
        u.id !== me.id && u.sessions ? el('button', { class: 'btn ghost sm', onclick: () => signOut(root, u) }, t('Sign out')) : null, ' ',
        u.id !== me.id && u.twoFactor ? el('button', { class: 'btn ghost sm', onclick: () => reset2fa(root, u) }, t('Reset 2FA')) : null, ' ',
        u.id !== me.id ? el('button', { class: 'btn danger sm', onclick: () => remove(root, u) }, t('Delete')) : null)))),
  )));

  async function signOut(r, u) {
    if (!(await ask(tf('Sign "{name}" out of all sessions ({n})? They have to sign in again.', { name: u.username, n: u.sessions }), { yes: t('Sign out'), danger: true }))) return;
    try { await api.post(`/api/users/${u.id}/sign-out`); } catch (e) { say(e.message); }
    renderUsers(r);
  }
  async function reset2fa(r, u) {
    if (!(await ask(tf('Remove two-factor sign-in and passkeys of "{name}" (lost phone or key)? Their sessions end; they sign in with the password alone and can set them up again.', { name: u.username }), { yes: t('Remove'), danger: true }))) return;
    try { await api.post(`/api/users/${u.id}/2fa/reset`); } catch (e) { say(e.message); }
    renderUsers(r);
  }
  async function remove(r, u) {
    // the keys they issued go with the account (audit D28): name them first
    const theirs = await keysOf(u);
    if (!theirs) { say(t('the server does not answer')); return; }
    const more = theirs.length ? `\n\n${tf('API keys issued by this account are revoked with it, and whatever uses them stops: {keys}.', { keys: theirs.join(', ') })}` : '';
    if (!(await ask(tf('Delete the account "{name}"? Their sessions end at once. This cannot be undone.', { name: u.username }) + more, { yes: t('Delete'), danger: true }))) return;
    try { await api.del(`/api/users/${u.id}`); } catch (e) { say(e.message); }
    renderUsers(r);
  }
}

// The names of the API keys an account issued; null: not read.
async function keysOf(u) {
  const keys = await api.get('/api/keys').catch(() => null);
  return keys && keys.filter((k) => (k.createdBy || '').toLowerCase() === u.username.toLowerCase()).map((k) => k.name);
}

async function openUserModal(root, user = null) {
  const sites = await api.get('/api/sites');
  const username = el('input', { value: user?.username || '', disabled: !!user, autocomplete: 'off' });
  const fullName = el('input', { value: user?.fullName || '' });
  const role = el('select', {}, ...ROLES.map((r) => el('option', { value: r, selected: (user?.role || 'viewer') === r }, roleName(r))));
  const scope = scopeField(sites, user);
  // a screen on the wall (SPEC M16.10): viewers only
  const kiosk = el('input', { type: 'checkbox', checked: !!user?.kiosk });
  const kioskRow = el('div', { class: 'field' }, el('label', {}, t('Kiosk')), el('label', { class: 'check' }, kiosk, t(' A screen on the wall')),
  el('div', { class: 'muted', style: 'font-size:12px;margin-top:4px' },
    t('Stays signed in for the kiosk days of Settings → Sign-in (365 by default) instead of the usual ones; each session holds only from the address it signed in from, and a request from anywhere else ends it. Switching this ends the account\'s sessions.')));
  const kioskShown = () => { kioskRow.style.display = role.value === 'viewer' ? '' : 'none'; if (role.value !== 'viewer') kiosk.checked = false; };
  role.addEventListener('change', kioskShown);
  kioskShown();
  const pass = el('input', { value: user ? '' : tempPassword(), autocomplete: 'off', class: 'mono' });
  const err = el('div', { class: 'err' });
  const save = async () => {
    err.textContent = '';
    const body = { fullName: fullName.value.trim(), role: role.value, ...scope.value(), kiosk: kiosk.checked };
    if (!body.allSites && !body.siteIds.length // queue 141: they would sign in to an empty Mayak
      && !(await ask(t('No site is ticked: this account will see no device at all. Save it so?'), { yes: t('Save') }))) return;
    if (user?.role === 'superadmin' && role.value !== 'superadmin') { // they lose the keys they issued (S3)
      const theirs = await keysOf(user);
      if (!theirs) { err.textContent = t('the server does not answer'); return; }
      if (theirs.length && !(await ask(tf('API keys issued by this account are revoked with the role, and whatever uses them stops: {keys}.', { keys: theirs.join(', ') }), { yes: t('Save'), danger: true }))) return;
    }
    try {
      if (user) await api.put(`/api/users/${user.id}`, body);
      else await api.post('/api/users', { ...body, username: username.value.trim(), password: pass.value });
      overlay.remove();
      if (!user) say(tf('Account "{name}" created.\n\nTemporary password: {pass}\n\nGive it to the user; they choose their own at the first sign-in.', { name: username.value.trim(), pass: pass.value }), { copy: pass.value });
      renderUsers(root);
    } catch (e) { err.textContent = e.message; }
  };
  const overlay = modal(user ? tf('Edit {name}', { name: user.username }) : t('Add User'),
    el('div', { class: 'row2' },
      el('div', { class: 'field' }, el('label', {}, t('Username')), username),
      el('div', { class: 'field' }, el('label', {}, t('Full name')), fullName)),
    el('div', { class: 'field' }, el('label', {}, t('Role')), role,
      el('div', { class: 'muted', style: 'font-size:12px;margin-top:4px' },
        t('viewer: read only · operator: + commands, making backups · admin: + devices, sites, settings, reading backups · superadmin: + users and API keys'))),
    scope.node,
    kioskRow,
    user ? null : el('div', { class: 'field' }, el('label', {}, t('Temporary password')), pass),
    err,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
      el('button', { class: 'btn', onclick: save }, t('Save'))));
}

async function resetPassword(root, u) {
  const pass = tempPassword();
  if (!(await ask(tf('Give "{name}" a new temporary password?\n\nTheir sessions end at once and they choose their own password at the next sign-in.', { name: u.username }), { yes: t('Give a new password'), danger: true }))) return;
  try {
    await api.post(`/api/users/${u.id}/password`, { password: pass });
    say(tf('Temporary password for "{name}":\n\n{pass}', { name: u.username, pass }), { copy: pass });
  } catch (e) { say(e.message); }
  renderUsers(root);
}
