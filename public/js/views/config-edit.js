import { t, tf } from '../i18n.js';
// Changing what is there (SPEC M4.4, M4.7, queue 139): a static DHCP lease and
// a WireGuard client - off, on, changed, deleted. Before anything is sent the
// confirmation names what is lost; the server refuses what carries Mayak itself.
import { api } from '../api.js';
import { el, duration } from '../util.js';
import { confirmAction } from './runas.js';

const quote = (s) => `"${s.replace(/[\\"$?]/g, '\\$&')}"`;

// what is to be done: { action, values } or null. fields: [{ label, value, hint }]
function choose(title, fields, off) {
  return new Promise((resolve) => {
    const inputs = fields.map((f) => el('input', { value: f.value || '', maxlength: 200, autocomplete: 'off' }));
    const close = (action) => { overlay.remove(); resolve(action && { action, values: inputs.map((i) => i.value.trim()) }); };
    const box = el('div', { class: 'modal', style: 'width:520px' }, el('h3', {}, title),
      ...fields.map((f, i) => el('div', { class: 'field' }, el('label', {}, f.label), inputs[i], f.hint ? el('div', { class: 'muted', style: 'font-size:12px;margin-top:3px' }, f.hint) : null)),
      el('div', { class: 'btn-row', style: 'justify-content:space-between;margin-top:10px;flex-wrap:wrap' },
        el('div', { class: 'btn-row' },
          el('button', { class: 'btn danger', onclick: () => close('delete') }, t('Delete…')),
          el('button', { class: 'btn ghost', onclick: () => close(off ? 'enable' : 'disable') }, off ? t('Enable…') : t('Disable…'))),
        el('div', { class: 'btn-row' },
          el('button', { class: 'btn ghost', onclick: () => close(null) }, t('Cancel')),
          el('button', { class: 'btn', onclick: () => close('change') }, t('Continue')))));
    const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) close(null); } }, box);
    overlay.addEventListener('keydown', (e) => { if (e.key === 'Escape') close(null); });
    document.body.append(overlay);
    inputs[0].focus();
  });
}

const submitText = (action) => ({ delete: t('Delete'), disable: t('Disable'), enable: t('Enable'), change: t('Change') })[action];

export async function editLease(d, r, done) {
  const { address, 'mac-address': mac } = r;
  const who = r['host-name'] || r.comment || mac;
  const asked = await choose(tf('Static lease {address}', { address }), [{ label: t('Address'), value: address }, { label: t('Comment (optional)'), value: r.comment || '' }], r.disabled === 'true');
  if (!asked) return;
  const { action, values: [to, comment] } = asked;
  const moves = action === 'change' && to !== address;
  const find = `[find where address=${address} and mac-address="${mac}" and !dynamic]`;
  const text = [
    action === 'delete' ? tf('{who} loses its fixed address {address}: at its next request it gets any free one. The entry goes with its comment.', { who, address }) : null,
    action === 'disable' ? tf('{who} has no fixed address until the lease is enabled again: at its next request it gets any free one.', { who }) : null,
    action === 'enable' ? tf('{who} gets {address} again the next time it asks.', { who, address }) : null,
    moves ? tf('{who} gets {to} the next time it asks, and is no longer at {address}: whatever is set to the old address (printers, cameras, rules) has to be changed, too.', { who, to, address }) : null,
    action === 'change' && !moves ? t('Only the comment changes.') : null,
  ];
  if (action !== 'enable' && (moves || action !== 'change')) { // a device Mayak itself polls at this address
    const mine = (await api.get('/api/devices').catch(() => [])).filter((x) => x.host === address || x.host2 === address);
    if (mine.length) text.push(tf('Attention: Mayak reaches {name} at this address and loses it when the address changes.', { name: mine.map((x) => x.name).join(', ') }));
  }
  const ok = await confirmAction({
    title: { delete: tf('Delete the static lease {address}?', { address }), disable: tf('Disable the static lease {address}?', { address }), enable: tf('Enable the static lease {address}?', { address }), change: tf('Change the static lease {address}?', { address }) }[action],
    text: text.filter(Boolean).join(' '), danger: action === 'delete' || action === 'disable', submit: submitText(action), readOnly: d.read_only && !d.hasWriteAccount,
    command: `/ip dhcp-server lease ${{ delete: `remove ${find}`, disable: `set ${find} disabled=yes`, enable: `set ${find} disabled=no`, change: `set ${find}${moves ? ` address=${to}` : ''} comment=${quote(comment)}` }[action]}`,
    run: (runAs) => api.post(`/api/devices/${d.id}/dhcp-leases/edit`, { address, mac, action, ...(action === 'change' ? { comment, ...(moves ? { to } : {}) } : {}), confirm: true, runAs }),
  });
  if (ok) done();
}

const single = (p) => /^[\d.]+(\/32)?$|^[0-9a-f:]+(\/128)?$/i.test(p);

export async function editPeer(d, r, done) {
  const has = (r['allowed-address'] || '').split(/[,;]/).filter(Boolean);
  const nets = has.filter((p) => !single(p));
  const auto = /^peer\d+$/.test(r.name || '');
  const name = (r.name && !(auto && r.comment) ? r.name : r.comment) || '';
  const v4 = has.filter((p) => !p.includes(':')).map((p) => p.replace(/\/32$/, ''));
  const v6 = has.filter((p) => p.includes(':')).map((p) => p.replace(/\/128$/, ''));
  // the addresses of a tunnel to other networks are changed on the router itself
  const plain = !nets.length && v4.length < 2 && v6.length < 2;
  const who = name || has.join(', ');
  const asked = await choose(tf('WireGuard client {name}', { name: who }), [{ label: t('Name'), value: name },
    ...(plain ? [{ label: 'IPv4', value: v4[0] }, { label: 'IPv6', value: v6[0], hint: t('Empty: none of this kind.') }] : [])], r.disabled === 'true');
  if (!asked) return;
  const { action, values: [newName, a4, a6] } = asked;
  const change = {};
  if (action === 'change') {
    if (newName !== name) change.name = newName;
    if (plain && a4 !== (v4[0] || '')) change.address4 = a4;
    if (plain && a6 !== (v6[0] || '')) change.address6 = a6;
    if (!Object.keys(change).length) return;
  }
  const moves = 'address4' in change || 'address6' in change;
  const find = `[find where public-key="${r['public-key']}"]`;
  const allowed = moves ? [a4, a6].filter(Boolean).join(',') : '';
  const text = [
    action === 'delete' ? tf('{who} ({addresses}) can no longer connect. Its file and its QR code never work again: the private key is kept nowhere, so it can only come back as a new client.', { who, addresses: has.join(', ') }) : null,
    action === 'disable' ? tf('{who} ({addresses}) cannot connect until it is enabled again. Its file and its key stay valid.', { who, addresses: has.join(', ') }) : null,
    action === 'enable' ? tf('{who} can connect again with the file it has.', { who }) : null,
    ['delete', 'disable'].includes(action) && nets.length ? tf('The networks behind it are cut off: {nets}.', { nets: nets.join(', ') }) : null,
    ['delete', 'disable'].includes(action) && r['last-handshake'] ? tf('It was last connected {t} ago.', { t: duration(r['last-handshake']) }) : null,
    moves ? t('The same address has to be set in the client\'s own configuration (Address): until then it does not get through.') : null,
    action === 'change' && !moves ? t('Only the name changes.') : null,
    action !== 'change' || moves ? t('If Mayak may come through a tunnel, the router takes the change back by itself when Mayak cannot sign in after it; that takes a minute or two.') : null,
  ];
  const ok = await confirmAction({
    title: { delete: tf('Delete the client {name}?', { name: who }), disable: tf('Disable the client {name}?', { name: who }), enable: tf('Enable the client {name}?', { name: who }), change: tf('Change the client {name}?', { name: who }) }[action],
    text: text.filter(Boolean).join(' '), danger: action === 'delete' || action === 'disable', submit: submitText(action), readOnly: d.read_only && !d.hasWriteAccount,
    command: `/interface wireguard peers ${{ delete: `remove ${find}`, disable: `set ${find} disabled=yes`, enable: `set ${find} disabled=no`, change: `set ${find}${'name' in change ? ` name=${quote(newName)}` : ''}${moves ? ` allowed-address=${allowed}` : ''}` }[action]}`,
    run: (runAs) => api.post(`/api/devices/${d.id}/wireguard/clients/edit`, { interface: r.interface, publicKey: r['public-key'], action, ...change, confirm: true, runAs }),
  });
  if (ok) done();
}
