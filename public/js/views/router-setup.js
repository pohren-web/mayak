// M8.5: the dialog with the commands that send a router's log here. Mayak
// does not change routers: the admin pastes them.
import { t, tf } from '../i18n.js';
import { el, copyText } from '../util.js';
import { cefCommands, udpCommands } from '../syslog-setup.js';

// rcv: GET /api/logs/receiver; cef: start with the way automatic blocking
// needs; routers: the names of the ones the commands are for (queue 84)
export function setupGuide(rcv, { cef = false, routers = [] } = {}) {
  const addrs = rcv?.serverAddresses?.length ? rcv.serverAddresses : [t('<server address>')];
  const server = el('select', {}, ...addrs.map((a) => el('option', { value: a }, a)));
  // the format decides what a message may do: only a CEF event over TCP can
  // lead to a block on the routers (ADR-0011, docs/AUTOBLOCK.md)
  const how = el('select', {},
    el('option', { value: 'udp' }, t('UDP, syslog format — for the Logs page')),
    el('option', { value: 'cef' }, t('TCP, CEF format — also for automatic blocking (RouterOS 7.18+)')));
  if (cef) how.value = 'cef';
  const code = el('textarea', { rows: 7, readonly: true, class: 'mono', style: 'width:100%;font-size:12px' });
  const note = el('p', { class: 'muted', style: 'font-size:12px' });
  const again = el('p', { class: 'muted', style: 'font-size:12px' });
  const fill = () => {
    const port = rcv?.port || 5514;
    const tcp = how.value === 'cef';
    code.value = (tcp ? cefCommands : udpCommands)(server.value, port);
    code.rows = tcp ? 14 : 7;
    note.textContent = tcp
      ? tf('Allow TCP {port} to this server in its firewall (the Windows installer does it). Only CEF events over TCP are trusted by the login-attack watch: they alone carry RouterOS\'s own fields. Over TCP no other format works: RouterOS does not separate its messages there.', { port })
      : tf('Allow UDP {port} to this server in its firewall (the Windows installer does it). Without "remote-log-format=syslog" routers send the plain format; it works too, without the router name. Messages sent this way are listed by the login-attack watch but never cause a block.', { port });
    again.textContent = tcp
      ? t('Paste it whole. It can be pasted again: a router that already sends its log here is switched to TCP and CEF, its own rules stay. If the router is still said to send it another way, it sends from another of its addresses: add src-address= with the address Mayak polls to the action.')
      : '';
  };
  server.addEventListener('change', fill);
  how.addEventListener('change', fill);
  fill();
  const box = el('div', { class: 'modal', style: 'max-width:760px' },
    el('h3', {}, t('Send router logs here')),
    routers.length
      ? el('p', { class: 'muted' }, t('Paste into the terminal of each router, under an account with write rights. Mayak runs nothing itself.'))
      : el('p', { class: 'muted' }, t('Paste into the router terminal (an account with write rights). Messages are then attributed by the address they come from — any address of the router counts — or, if several devices share it, by the router identity.')),
    routers.length ? el('p', { style: 'font-size:13px' }, el('b', {}, t('The same commands for: ')), routers.join(', ')) : null,
    !routers.length && rcv?.status?.senders === 'devices'
      ? el('p', { class: 'muted' }, t('Only messages from the addresses of your devices are stored (Settings → Logs): add the router as a device first. What comes from other addresses is counted next to the receiver status on this page.'))
      : null,
    el('div', { class: 'field' }, el('label', {}, t('Address of this server as the router reaches it')), server),
    el('div', { class: 'field' }, el('label', {}, t('Transport and format')), how),
    code,
    note,
    again,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
      el('button', { class: 'btn ghost', onclick: (e) => copyText(code.value, e.currentTarget) }, t('Copy')),
      el('button', { class: 'btn', onclick: () => overlay.remove() }, t('Close'))));
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  document.body.append(overlay);
}
