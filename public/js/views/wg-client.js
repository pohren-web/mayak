import { t, tf } from '../i18n.js';
// The wizard for a new WireGuard client (SPEC M4.7, queue 128): the router's
// next free addresses, the confirmation, then the configuration with its QR
// code - once: the private key is in this page only and goes with it.
import { api } from '../api.js';
import { el, copyText } from '../util.js';
import { say } from '../dialog.js';
import { commandBox } from './hardening.js';
import { confirmAction } from './runas.js';

const field = (label, input, hint = '') => el('div', { class: 'field' }, el('label', {}, label), input, hint ? el('div', { class: 'muted', style: 'font-size:12px;margin-top:3px' }, hint) : null);

// addWGClient asks, adds and shows; done() after a client was added. by.command:
// Mayak may not change this router: the admin gets the command to paste (queue
// 190). by.name: whose it is, when known.
export async function addWGClient(d, done, by = {}) {
  let offer;
  try { offer = await api.get(`/api/devices/${d.id}/wireguard/offer`); } catch (e) { say(e.message); return; }
  const usable = offer.interfaces.filter((i) => i.address4 || i.address6);
  if (offer.setup) { setup(d, offer.setup); return; }
  if (!usable.length) { say(t('No WireGuard interface of this router has a network with a free address. Give the interface an address first, like 10.99.0.1/24.')); return; }
  const asked = await form(d, offer, usable, by.name);
  if (!asked) return;
  if (by.command) {
    try { await show(await api.post(`/api/devices/${d.id}/wireguard/command`, asked)); } catch (e) { say(e.message); return; }
    done();
    return;
  }
  const quote = (s) => `"${s.replace(/[\\"$?]/g, '\\$&')}"`;
  const allowed = [asked.address4 && `${asked.address4}/32`, asked.address6 && `${asked.address6}/128`].filter(Boolean).join(',');
  const made = await confirmAction({
    title: tf('Add the client {client} on {name}?', { client: asked.name, name: d.name }), submit: t('Add'), readOnly: d.read_only && !d.hasWriteAccount,
    command: `/interface wireguard peers add interface=${quote(asked.interface)} comment=${quote(asked.name)} allowed-address=${allowed} public-key=${t('(made now)')}`,
    text: t('Mayak makes the keys now. The router gets only the public one. The next window shows the configuration once: it is not kept anywhere.'),
    run: (runAs) => api.post(`/api/devices/${d.id}/wireguard/clients`, { ...asked, confirm: true, runAs }),
  });
  if (!made) return;
  await show(made);
  done();
}

// setup: the router has no WireGuard yet (queue 191)
function setup(d, s) {
  const close = () => overlay.remove();
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) close(); } }, el('div', { class: 'modal', style: 'width:640px' },
    el('h3', {}, tf('WireGuard for people is not set up on {name} yet', { name: d.name })),
    el('p', { style: 'margin-top:0' }, tf('Paste these commands into the terminal of the router. They make a WireGuard interface with the network {net}, which no router here has, and let UDP port {port} in. Nothing else changes.', { net: s.network, port: s.port })),
    commandBox(s.command),
    el('p', { class: 'muted', style: 'font-size:12px' }, t('Mayak runs none of this. Best in Safe Mode (Ctrl+X). Behind another router the same UDP port has to be forwarded there. Then open this window again.')),
    el('div', { class: 'btn-row', style: 'justify-content:flex-end' }, el('button', { class: 'btn', onclick: close }, t('Close')))));
  document.body.append(overlay);
}

function form(d, offer, usable, whose = '') {
  return new Promise((resolve) => {
    const name = el('input', { maxlength: 60, autocomplete: 'off', placeholder: t('e.g. Anna, phone'), value: whose });
    const iface = el('select', {}, ...usable.map((i) => el('option', { value: i.name }, `${i.name} (${i.addresses.join(', ')})`)));
    const a4 = el('input', { autocomplete: 'off' });
    const a6 = el('input', { autocomplete: 'off' });
    const endpoint = el('input', { autocomplete: 'off' });
    const dns = el('input', { autocomplete: 'off', placeholder: t('empty: as the client has it') });
    const what = el('select', {}, el('option', { value: 'networks' }, t('Only the networks of the router')), el('option', { value: 'all' }, t('Everything, the internet too')));
    const networks = el('input', { autocomplete: 'off', value: offer.networks.join(', ') });
    const err = el('div', { class: 'err' });
    const fill = () => {
      const i = usable.find((x) => x.name === iface.value);
      a4.value = i.address4; a6.value = i.address6;
      endpoint.value = `${offer.host.includes(':') ? `[${offer.host}]` : offer.host}:${i.port}`;
    };
    fill();
    iface.addEventListener('change', fill);
    const nat = el('div', { class: 'muted', style: 'font-size:12px;margin-top:3px;display:none' }, t('For the internet through the tunnel the router needs a masquerade rule for this network and a firewall that lets it through; Mayak does not add them.'));
    what.addEventListener('change', () => { nat.style.display = what.value === 'all' ? '' : 'none'; networks.value = what.value === 'all' ? '0.0.0.0/0, ::/0' : offer.networks.join(', '); });
    const close = (v) => { overlay.remove(); window.removeEventListener('hashchange', away); resolve(v); };
    const away = () => close(null);
    const box = el('form', { class: 'modal', style: 'width:520px', onsubmit: (e) => {
      e.preventDefault();
      if (!name.value.trim()) { err.textContent = t('Give the client a name.'); name.focus(); return; }
      close({ interface: iface.value, name: name.value.trim(), address4: a4.value.trim(), address6: a6.value.trim(), endpoint: endpoint.value.trim(), dns: dns.value.trim(), networks: networks.value.trim() });
    } },
    el('h3', {}, tf('A new WireGuard client of {name}', { name: d.name })),
    field(t('Whose it is'), name), field(t('Interface'), iface),
    el('div', { class: 'row2' }, field('IPv4', a4), field('IPv6', a6)),
    field(t('Where the client connects'), endpoint, t('The address of the router as seen from outside, and the port. The firewall must let UDP to this port in; Mayak does not change it.')),
    field(t('What goes through the tunnel'), el('div', {}, what, nat)), field(t('Networks'), networks), field('DNS', dns), err,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
      el('button', { class: 'btn ghost', type: 'button', onclick: () => close(null) }, t('Cancel')), el('button', { class: 'btn', type: 'submit' }, t('Continue'))));
    const overlay = el('div', { class: 'overlay' }, box);
    overlay.addEventListener('keydown', (e) => { if (e.key === 'Escape') close(null); });
    window.addEventListener('hashchange', away);
    document.body.append(overlay);
    name.focus();
  });
}

// show: closed only by its button: a click beside it must not lose the key.
function show(made) {
  return new Promise((resolve) => {
    const url = URL.createObjectURL(new Blob([made.config], { type: 'text/plain' }));
    const close = () => { overlay.remove(); URL.revokeObjectURL(url); resolve(undefined); };
    const copy = el('button', { class: 'btn ghost', onclick: () => copyText(made.config, copy) }, t('Copy'));
    const ok = el('button', { class: 'btn', onclick: close }, t('Done, it is saved'));
    const overlay = el('div', { class: 'overlay' }, el('div', { class: 'modal', style: 'width:520px' },
      el('h3', {}, made.command ? tf('The client {client} is ready', { client: made.name }) : tf('The client {client} is added', { client: made.name })),
      made.command ? el('div', { 'data-wg-command': '', style: 'margin-bottom:12px' }, el('b', { style: 'font-size:13px' }, t('1. Paste this into the terminal of the router')), commandBox(made.command),
        el('div', { class: 'muted', style: 'font-size:12px' }, t('Mayak did not change the router: without this command the client does not connect.'))) : null,
      made.command ? el('b', { style: 'font-size:13px' }, t('2. Give the configuration to the client')) : null,
      el('p', { style: 'margin-top:0' }, t('Scan the code with the WireGuard app, or save the file. It is shown only now: Mayak keeps no copy. Lost? Delete the client on the router and add it again.')),
      el('div', { style: 'text-align:center' }, el('img', { src: made.qr, alt: t('QR code of the configuration'), style: 'width:260px;max-width:100%;image-rendering:pixelated;background:#fff;padding:8px;border-radius:8px' })),
      el('details', { style: 'margin-top:10px' }, el('summary', { class: 'muted', style: 'cursor:pointer;font-size:13px' }, t('The configuration as text')), el('pre', { class: 'cmd-preview wg-config' }, made.config)),
      el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:12px' }, copy, el('a', { class: 'btn ghost', href: url, download: made.fileName }, t('Save the file')), ok)));
    document.body.append(overlay);
    ok.focus();
  });
}
