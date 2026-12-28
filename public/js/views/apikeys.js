import { t, tf } from '../i18n.js';
// API keys (superadmin; SPEC M1.9): issued with a role (at most admin), a
// site scope and an optional expiry; the key is shown once.
import { api } from '../api.js';
import { ask, say } from '../dialog.js';
import { el, clear, ago, copyText, roleName } from '../util.js';
import { scopeField, scopeLabel } from './users.js';

export async function renderApiKeys(root) {
  clear(root);
  if ((api.user() || {}).role !== 'superadmin') {
    root.append(el('div', { class: 'page-head' }, el('h1', {}, t('API Keys'))),
      el('div', { class: 'card', style: 'padding:16px' }, t('Only a superadmin manages API keys.')));
    return;
  }
  root.append(el('div', { class: 'page-head' },
    el('h1', {}, t('API Keys')),
    el('button', { class: 'btn', onclick: () => openKeyModal(root) }, t('+ New Key'))));
  root.append(el('p', { class: 'muted' },
    t('Send the key as the header '), el('span', { class: 'mono' }, 'X-API-Key: mkk_…'), t(' or '),
    el('span', { class: 'mono' }, 'Authorization: Bearer mkk_…'), t('. It acts with its own role and sites.')));
  const holder = el('div', {}, el('div', { class: 'spinner' }, t('Loading…')));
  root.append(holder);
  const [keys, sites] = await Promise.all([api.get('/api/keys'), api.get('/api/sites')]);
  const siteName = Object.fromEntries(sites.map((s) => [s.id, s.name]));
  clear(holder);
  if (!keys.length) { holder.append(el('div', { class: 'spinner' }, t('No API keys yet.'))); return; }
  const date = (ms) => new Date(ms).toLocaleDateString();
  holder.append(el('div', { class: 'card' }, el('table', {},
    el('thead', {}, el('tr', {}, ...[t('Name'), t('Key'), t('Role'), t('Sites'), t('Expires'), t('Last used'), t('Created'), ''].map((h) => el('th', {}, t(h))))),
    el('tbody', {}, ...keys.map((k) => {
      const expired = k.expiresAt && k.expiresAt <= Date.now();
      return el('tr', {},
        el('td', { class: 'name' }, k.name),
        el('td', { class: 'mono' }, `${k.prefix}…`),
        el('td', {}, roleName(k.role)),
        el('td', { class: 'muted' }, scopeLabel(k, siteName)),
        el('td', {}, k.expiresAt ? el('span', { class: expired ? 'pill ro' : '' }, expired ? tf('expired {date}', { date: date(k.expiresAt) }) : date(k.expiresAt)) : t('never')),
        el('td', {}, k.lastUsedAt ? `${ago(new Date(k.lastUsedAt).toISOString())}${k.lastUsedIp ? ` · ${k.lastUsedIp}` : ''}` : t('never')),
        el('td', { class: 'muted' }, `${date(k.createdAt)}${k.createdBy ? ` · ${k.createdBy}` : ''}`,
          k.creatorGone ? el('span', { class: 'pill ro', style: 'margin-left:6px', title: t('The account that issued this key was deleted. Revoke the key if nobody answers for it.') }, t('account deleted')) : null),
        el('td', { class: 'right' }, el('button', { class: 'btn danger sm', onclick: () => revoke(k) }, t('Revoke'))));
    })))));

  async function revoke(k) {
    if (!(await ask(tf('Revoke the key "{name}"? Everything that uses it stops working at once.', { name: k.name }), { yes: t('Revoke'), danger: true }))) return;
    try { await api.del(`/api/keys/${k.id}`); } catch (e) { say(e.message); }
    renderApiKeys(root);
  }
}

async function openKeyModal(root) {
  const sites = await api.get('/api/sites');
  const name = el('input', { placeholder: t('e.g. grafana, ansible') });
  const role = el('select', {}, ...['viewer', 'operator', 'admin'].map((r) => el('option', { value: r }, roleName(r))));
  const scope = scopeField(sites, null);
  const days = el('input', { type: 'number', min: 1, max: 3650, placeholder: t('never') });
  const err = el('div', { class: 'err' });
  const body = el('div', {},
    el('div', { class: 'row2' },
      el('div', { class: 'field' }, el('label', {}, t('Name')), name),
      el('div', { class: 'field' }, el('label', {}, t('Role')), role)),
    scope.node,
    el('div', { class: 'field' }, el('label', {}, t('Expires after (days, empty = never)')), days),
    err);
  const create = async () => {
    err.textContent = '';
    try {
      const r = await api.post('/api/keys', { name: name.value.trim(), role: role.value, ...scope.value(),
        expiresInDays: days.value ? Number(days.value) : null });
      const keyBox = el('input', { value: r.key, readonly: true, class: 'mono', style: 'width:100%' });
      clear(body).append(
        el('p', {}, t('Copy the key now — it is not shown again (only its hash is stored).')),
        keyBox,
        el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:10px' },
          el('button', { class: 'btn ghost', onclick: (e) => copyText(r.key, e.currentTarget) }, t('Copy'))));
      clear(buttons).append(el('button', { class: 'btn', onclick: () => { overlay.remove(); renderApiKeys(root); } }, t('Done')));
      keyBox.select();
    } catch (e) { err.textContent = e.message; }
  };
  const buttons = el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
    el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
    el('button', { class: 'btn', onclick: create }, t('Create key')));
  const box = el('div', { class: 'modal' }, el('h3', {}, t('New API key')), body, buttons);
  const overlay = el('div', { class: 'overlay' }, box);
  document.body.append(overlay);
  setTimeout(() => name.focus(), 0);
}
