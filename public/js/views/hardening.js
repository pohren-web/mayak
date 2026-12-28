import { t, tf } from '../i18n.js';
// What to improve on the routers (queue 166, SPEC M7.16), by their last
// backups (internal/backup/hardening.go): what, why and the command to copy.
// Mayak runs none of them. Admins only: it is the text of configurations.
import { api } from '../api.js';
import { el, clear, copyText } from '../util.js';
import { ackButton } from './acks.js';

export const PLACE = '<YOUR-NETWORKS>';

const ADVICE = {
  'service-telnet': [t('Telnet is on'), t('It sends the password as plain text. SSH does the same work safely.')],
  'service-ftp': [t('FTP is on'), t('It sends the password as plain text. Files go over SSH (SFTP) or Winbox as well.')],
  'service-www': [t('The web page without encryption (HTTP) is on'), t('It sends the password as plain text. Leave www-ssl or Winbox instead.')],
  'service-api': [t('The API without encryption is on'), t('Some programs use it: if yours do, limit it to their addresses instead of switching it off.')],
  'services-any': [t('Services answer any address'), t('Say from which networks the router is managed. The address of Mayak must be among them, or Mayak loses the router.')],
  'mac-server': [t('MAC Telnet answers on every port'), t('Also on the port of the provider. Leave it to the local network.')],
  'mac-winbox': [t('Winbox by MAC address answers on every port'), t('Also on the port of the provider. Leave it to the local network.')],
  neighbors: [t('The router tells about itself on every port'), t('Its name, model and version are seen in the provider\'s network too. Leave it to the local network.')],
  'bandwidth-server': [t('The bandwidth test server is on'), t('It is needed only while a speed is measured; a stranger can load the router with it.')],
  'ssh-crypto': [t('SSH takes weak encryption too'), t('Strong encryption only: programs of the last ten years can do it, Mayak as well.')],
  ntp: [t('The clock is not set by itself'), t('With a wrong clock certificates, VPN and the times in the log fail.')],
  upnp: [t('UPnP is on'), t('Any program inside may open a port to the internet.')],
  socks: [t('The SOCKS proxy is on'), t('Seldom wanted, often left behind by a break-in: look who switched it on.')],
  proxy: [t('The web proxy is on'), t('Seldom wanted, often left behind by a break-in: look who switched it on.')],
  'snmp-public': [t('SNMP answers everybody who says "public"'), t('Say from which addresses it may be asked: those of your monitoring.')],
};

export function commandBox(command) {
  if (!command) return null;
  const copy = el('button', { class: 'btn ghost sm', onclick: () => copyText(command, copy) }, t('Copy'));
  return el('div', { style: 'display:flex;gap:8px;align-items:flex-start;margin-top:4px;flex-wrap:wrap' },
    el('pre', { class: 'mono', style: 'font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere;margin:0;flex:1 1 240px' }, command), copy,
    command.includes(PLACE) ? el('div', { style: 'flex-basis:100%;font-size:12px;color:var(--amber)' }, tf('Put your networks in place of {x}, for example 192.0.2.0/24,198.51.100.7.', { x: PLACE })) : null);
}

const title = (id) => (ADVICE[id] || [id])[0];
const reason = (id) => (ADVICE[id] || ['', ''])[1];
const advised = () => el('p', { class: 'muted', style: 'font-size:12px;margin:10px 0 0' },
  t('Mayak runs none of this: copy a command and paste it into the terminal of the router, best in Safe Mode (Ctrl+X). The list changes after the next backup.'));

// deviceHardening: the list of one router, on its page
export async function deviceHardening(id) {
  const box = el('div');
  const draw = async () => {
    const [row] = await api.get(`/api/hardening?device=${id}`).catch(() => []);
    clear(box);
    if (!row || row.checkedAt === null) return;
    const open = row.items.filter((x) => !x.acked);
    if (!row.items.length) return;
    box.append(el('details', { class: 'card hardening', style: 'padding:12px 16px;margin-bottom:12px' },
      el('summary', { style: 'cursor:pointer' }, el('b', {}, t('What to improve on this router')), el('span', { class: 'muted', style: 'margin-left:8px;font-size:13px' }, open.length ? String(open.length) : t('nothing left'))),
      ...open.map((x) => el('div', { style: 'border-top:1px solid var(--border);padding:8px 0' },
        el('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center' }, el('b', { style: 'font-size:13px' }, title(x.id)), x.names ? el('span', { class: 'mono muted', style: 'font-size:12px' }, x.names.join(', ')) : null,
          ackButton({ kind: 'hardening', deviceIds: [id], ref: x.id, what: `${row.device}: ${title(x.id)}` }, draw)),
        el('div', { style: 'font-size:13px' }, reason(x.id)), commandBox(x.command))),
      row.items.length > open.length ? el('div', { class: 'muted', style: 'font-size:12px' }, tf('acknowledged: {n}', { n: row.items.length - open.length })) : null,
      advised()));
  };
  await draw();
  return box;
}

// fleetHardening: by what is to improve, for the page of the reference
// settings: a fleet mostly needs the same thing
export async function fleetHardening() {
  const box = el('div');
  const list = await api.get('/api/hardening').catch(() => []);
  const by = new Map();
  for (const d of list) for (const x of d.items) if (!x.acked) by.set(x.id, [...(by.get(x.id) || []), { ...d, command: x.command }]);
  const judged = list.filter((d) => d.checkedAt !== null).length;
  if (!judged) return box;
  box.append(el('h2', { class: 'section' }, t('What to improve')),
    el('div', { class: 'card', id: 'hardening', style: 'padding:12px 16px' },
      el('div', { class: 'muted', style: 'font-size:13px' }, by.size ? tf('Advice that fits nearly every network, by the last backup of each router ({n}).', { n: judged }) : tf('Nothing to improve by the last backups of the routers ({n}).', { n: judged })),
      ...[...by].sort((a, b) => b[1].length - a[1].length).map(([id, devices]) => {
        const same = devices.every((d) => d.command === devices[0].command);
        return el('details', { style: 'border-top:1px solid var(--border);padding:8px 0', 'data-advice': id },
          el('summary', { style: 'cursor:pointer;font-size:13px' }, el('b', {}, title(id)), el('span', { class: 'muted' }, ` · ${tf('routers: {n}', { n: devices.length })}`)),
          el('div', { style: 'font-size:13px;margin-top:4px' }, reason(id)), same ? commandBox(devices[0].command) : el('div', { class: 'muted', style: 'font-size:12px' }, t('The commands differ: open the router, "Backups".')),
          el('div', { style: 'font-size:13px;margin-top:6px' }, ...devices.flatMap((d, i) => [i ? ', ' : '', el('a', { href: `#/devices/${d.deviceId}`, title: d.site || '' }, d.device)])));
      }),
      by.size ? advised() : null));
  return box;
}
