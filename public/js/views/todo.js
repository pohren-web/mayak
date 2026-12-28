import { t, tf } from '../i18n.js';
// The list of what is to be done (queue 173, SPEC M3.9): one page for
// somebody who has half an hour for the routers and asks where to begin.
import { api } from '../api.js';
import { el, clear } from '../util.js';
import { todoOf, longOffline } from '../todo.js';

// what it is, what to do, and where
const WORK = {
  flagged: [t('RouterOS marked a router as suspicious'), t('Its configuration looked like a break-in. Look at it first.'), '#/security/flagged'],
  attention: [t('Routers that cannot be read'), t('They answer, but Mayak is not let in: the account, the key or another device at the address.'), '#/devices'],
  changes: [t('Important changes nobody has looked at'), t('If it was you, press "I have seen it" on the dashboard.'), '#/'],
  attackers: [t('Somebody is guessing passwords'), t('See which routers, and close the service to strangers.'), '#/security/attacks'],
  'open-ipv6': [t('Open to the internet over IPv6'), t('IPv6 has a firewall of its own: add rules, or switch IPv6 off.'), '#/security/open-ipv6'],
  'services-reached': [t('The router can be managed from the internet'), t('No firewall rule stops strangers at SSH, Winbox or the web page. Close it, or allow your addresses only.'), '#/security/services'],
  'open-dns': [t('The DNS of a router answers the internet'), t('Others use such routers for attacks. Drop port 53 on the uplinks.'), '#/security/services'],
  'certs-ended': [t('Certificates that have ended'), t('What uses them does not work, or soon will not.'), '#/security/certificates'],
  backups: [t('No fresh backup'), t('If such a router breaks, there is nothing to put it back from.'), '#/backups'],
  patches: [t('Security fixes not installed'), t('MikroTik released them for the branch these routers run.'), '#/upgrades'],
  'old-vpn': [t('Old VPN'), t('PPTP and L2TP without IPsec can be listened in on. Move the people to WireGuard or IKEv2.'), '#/security/old-vpn'],
  'old-vpn-off': [t('An old VPN nobody uses any more'), t('Nobody came in for 30 days but those already moved. Switch it off on the router.'), '#/security/old-vpn'],
  'missed-uplinks': [t('Uplinks Mayak may not know of'), t('Until they are picked, the firewall is not judged from their side.'), '#/security/missed-uplinks'],
  'open-services': [t('Services without a list of allowed addresses'), t('Press "Check the firewalls" to see which are really open.'), '#/security/services'],
  accounts: [t('Accounts on the routers worth a look'), t('The name "admin", unexpected ones, full rights from any address.'), '#/security/accounts'],
  'vpn-refused': [t('Many different names refused by a VPN'), t('Somebody may be guessing the passwords of the VPN.'), '#/security/vpn-failed'],
  offline: [t('Routers that have not answered for days'), t('Longer than three days: see whether it has power and a line, or switch its polling off if it is no more.'), '#/devices'],
  alerts: [t('Alerts'), t('Something on a router is over its limit: see which on the dashboard.'), '#/'],
  'silent-logs': [t('Routers that stopped sending their log'), t('Attacks and changes on them are not seen.'), '#/logs'],
  'slow-uplinks': [t('Uplinks below their usual speed'), t('Often a cable or the port of the provider.'), '#/port-speeds'],
  'certs-soon': [t('Certificates that end soon'), t('Renew them on the router before they do.'), '#/security/certificates'],
  restore: [t('Passwords of routers not written down'), t('A backup does not hold them. Write them down while the router works.'), '#/backups/restore'],
  improve: [t('What to improve'), t('A list with the reason and the command for each.'), '#/reference/hardening'],
  upgrades: [t('RouterOS updates'), t('Newer versions are out in their channels.'), '#/upgrades'],
};
const LEVELS = [[1, t('Now'), '--red'], [2, t('Soon'), '--amber'], [3, t('When there is time'), '--accent']];

export async function renderTodo(root) {
  clear(root).append(el('div', { class: 'spinner' }, t('Loading…')));
  const failed = [];
  const get = (url) => api.get(url).catch((e) => { failed.push(e.message); return null; });
  const [dashboard, security, ids, backups, upgrades, alerts, acks] = await Promise.all(['/api/dashboard', '/api/security', '/api/ids', '/api/backups', '/api/upgrades', '/api/alerts', '/api/acks'].map(get));
  // the text of configurations: for admins only, so not even asked for by others
  const [ready, changes, hardening] = ['admin', 'superadmin'].includes((api.user() || {}).role)
    ? await Promise.all(['/api/backups/restore-ready', '/api/config-changes', '/api/hardening'].map(get)) : [null, null, null];
  if (dashboard) {
    dashboard.longOffline = longOffline(dashboard, Date.now());
    const all = (dashboard.grouped || []).flatMap((g) => g.devices);
    dashboard.attentionDevices = all.filter((d) => ['auth-failed', 'key-changed', 'other-device', 'not-accessible', 'credentials-unreadable'].includes(d.status) 
      && !(acks || []).some((a) => a.kind === 'status' && a.deviceId === d.id && a.ref === d.status));
  }
  const list = todoOf({ dashboard, security, ids, backups, ready, changes, hardening, upgrades, alerts });
  clear(root).append(
    el('div', { class: 'page-head' }, el('h1', {}, t('To do'))),
    el('p', { class: 'muted', style: 'font-size:13px' }, t('Everything the other pages found, the most pressing first. What you acknowledged is not here. Mayak corrects nothing by itself.')),
    failed.length ? el('div', { class: 'err' }, tf('Not everything could be read: {err}', { err: [...new Set(failed)].join('; ') })) : '',
    list.length ? '' : el('div', { class: 'card muted', style: 'padding:16px' }, t('Nothing to do: the pages found nothing that needs you.')),
    ...LEVELS.flatMap(([level, name, color]) => {
      const mine = list.filter((x) => x.level === level);
      if (!mine.length) return [];
      return [el('h2', { class: 'section' }, name, ' ', el('span', { class: 'chip' }, String(mine.length))),
        el('div', { class: 'card', 'data-level': String(level), style: `border-left:3px solid var(${color})` }, ...mine.map((x, i) => {
          const [title, what, route] = WORK[x.id];
          return el('div', { 'data-todo': x.id, style: `padding:10px 16px;${i ? 'border-top:1px solid var(--border)' : ''}` },
            el('div', { style: 'display:flex;flex-wrap:wrap;gap:4px 10px;align-items:baseline' }, el('a', { href: route, style: 'font-weight:600' }, title), el('span', { class: 'muted' }, String(x.n))),
            el('div', { style: 'font-size:13px' }, what),
            x.routers.length ? el('div', { class: 'muted', style: 'font-size:12px;margin-top:2px' }, ...x.routers.slice(0, 8).flatMap((r, k) => [k ? ', ' : '', el('a', { href: `#/devices/${r.id}` }, r.name)]),
              x.routers.length > 8 ? tf(' and {n} more', { n: x.routers.length - 8 }) : '') : null);
        }))];
    }));
}
