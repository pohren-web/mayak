import { t, tf, tn } from '../i18n.js';
// SSH keys Mayak signs in to routers with (queue 118), on the Settings page.
// Mayak makes the pair and shows the public part; it never installs it.
import { api } from '../api.js';
import { el, clear, copyText } from '../util.js';
import { ask, say } from '../dialog.js';

// what an admin pastes into the router's terminal
export const installCommand = (key, user) => `/user/ssh-keys/add user=${user} key="${key.public}"`;

export function sshKeysCard() {
  const list = el('div', {});
  const name = el('input', { maxlength: 40, placeholder: t('e.g. Mayak 2026'), style: 'max-width:220px' });
  const err = el('div', { class: 'err' });

  const draw = async (fresh) => {
    const { keys } = await api.get('/api/ssh-keys');
    clear(list);
    if (!keys.length) list.append(el('div', { class: 'muted', style: 'padding:8px 0' }, t('No key yet: Mayak signs in to every router with a password.')));
    for (const k of keys) list.append(row(k, k.id === fresh));
  };
  const row = (k, open) => {
    const user = el('input', { value: 'mayak-ro', style: 'max-width:160px' });
    const cmd = el('pre', { class: 'mono', style: 'white-space:pre-wrap;word-break:break-all;background:var(--bg-elev);padding:10px;border-radius:8px;font-size:12px' });
    const show = () => { cmd.textContent = installCommand(k, user.value.trim() || 'mayak-ro'); };
    user.addEventListener('input', show); show();
    return el('details', { open: open ? '' : null, style: 'padding:8px 0;border-bottom:1px solid var(--border)' },
      el('summary', { style: 'cursor:pointer' }, el('strong', {}, k.name), ' ',
        el('span', { class: 'muted', style: 'font-size:12px' }, `${k.devices ? tn(k.devices, 'device', 'devices') : t('not used')} · ${new Date(k.createdAt).toLocaleDateString()} · ${k.fingerprint}`)),
      el('ol', { style: 'font-size:13px;padding-left:20px' },
        el('li', {}, t('Put the public key on the router: paste this into its terminal (RouterOS 7.12 or newer). User on the router:'), ' ', user, cmd,
          el('button', { class: 'btn ghost sm', onclick: (e) => copyText(cmd.textContent, e.currentTarget) }, t('Copy'))),
        el('li', { style: 'margin-top:8px' }, t('Then choose the key in the device: Edit, “Sign in with”. For many devices at once: tick them on the Devices page, Edit connection.'))),
      el('p', { class: 'muted', style: 'font-size:12px' }, t('From then on RouterOS refuses this user’s password over SSH, unless its SSH settings allow both. Mayak does not install the key and never shows the private part.')),
      el('button', { class: 'btn ghost sm', disabled: k.devices > 0, title: k.devices ? t('Devices sign in with it') : '', onclick: () => remove(k) }, t('Delete')));
  };
  const remove = async (k) => {
    if (!(await ask(tf('Delete the SSH key "{name}"? Its public part stays on the routers until you remove it there.', { name: k.name }), { yes: t('Delete'), danger: true }))) return;
    try { await api.del(`/api/ssh-keys/${k.id}`); await draw(); } catch (e) { say(e.message); }
  };
  const create = async () => {
    err.textContent = '';
    try { const k = await api.post('/api/ssh-keys', { name: name.value }); name.value = ''; await draw(k.id); } catch (e) { err.textContent = e.message; }
  };
  draw().catch((e) => { err.textContent = e.message; });
  return el('div', { class: 'card', style: 'padding:12px 16px' },
    el('p', { class: 'muted', style: 'font-size:13px;margin-top:0' }, t('Mayak can sign in to a router with a key instead of a password: then no password crosses the network, and there is none to guess. Only for devices read over SSH.')),
    list, el('div', { class: 'btn-row', style: 'margin-top:10px' }, name, el('button', { class: 'btn', onclick: create }, t('Make a key'))), err);
}

// The choice in a device's form. keys: null = this user does not manage them.
export function signInChoice(keys, current, unchanged) {
  if (!keys || (!keys.length && !current)) return null;
  return el('select', {}, unchanged ? el('option', { value: '' }, t('Unchanged')) : null,
    el('option', { value: 'password' }, t('Password')),
    ...keys.map((k) => el('option', { value: String(k.id), selected: k.id === current }, tf('SSH key {name}', { name: k.name }))));
}
export const loadKeys = () => api.get('/api/ssh-keys').then((r) => r.keys, () => null);
