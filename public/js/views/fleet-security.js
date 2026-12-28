import { te, t, tf, tn, getLang } from '../i18n.js';
// Security page (SPEC M9): the routers RouterOS flagged (device-mode, M9.3)
// first, then the addresses attacking the routers' logins (syslog, M9.4),
// the known vulnerabilities (CVEs from NVD matched by version, M9.1), then
// the vendor patch gap (M9.2): security fixes MikroTik released in a
// router's branch after the version it runs. Nothing here goes to a router.
import { api } from '../api.js';
import { ask, say } from '../dialog.js';
import { commandBox, PLACE } from './hardening.js';
import { addWGClient } from './wg-client.js';
import { el, clear, server, fmtDate } from '../util.js';
import { severityPill } from './dashboard.js';
import { ackButton, acksSection } from './acks.js';
import { RIGHTS } from './router-state.js';
import { setupGuide } from './router-setup.js';

const when = (t) => (t ? new Date(t).toLocaleString() : '');
const nvdLink = (id, attrs = {}) => el('a', { href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`, target: '_blank', rel: 'noopener noreferrer', ...attrs }, id);
const filter = { severity: 'all', site: '', mine: true, q: '' }; // kept while the page is reopened

// IP services enabled without "available from" (SPEC M16.8), by router, as
// the routers said last, and routers whose own DNS answers strangers (queue
// 91), as their last backups say. "Check the firewalls" reads each router's
// IPv4 firewall and interface lists (operators and up; one read a router,
// kept 30 s) and says whether a rule closes the service from the uplinks.
const VERDICT = {
  closed: [t('Closed'), 'var(--green)'],
  open: [t('Open from outside'), 'var(--red)'],
  unclear: [t('Unclear'), 'var(--amber)'],
  unknown: [t('Not judged'), 'var(--text-dim)'],
  inside: [t('Not from outside'), 'var(--text-dim)'],
};

function verdictCell(e) {
  const [label, color] = VERDICT[e.verdict] || [e.verdict, ''];
  return [el('span', { style: `color:${e.noLink ? 'var(--amber)' : color};font-weight:600` }, e.rule != null ? `${label} · ${tf('rule #{n}', { n: e.rule })}` : label),
    e.why ? el('div', { class: 'muted', style: 'font-size:12px' }, te(e.why)) : null,
    e.noLink ? el('div', { style: 'font-size:12px' }, t('Nothing is plugged into that port now. If it is no uplink at all, pick the uplinks on the page of the device.')) : null,
    e.checkedAt ? el('div', { class: 'muted', style: 'font-size:12px' }, tf('by the backup of {t}', { t: when(e.checkedAt) })) : null].filter(Boolean);
}

function openServicesSection(services, openDNS, dns, canRead, reload) {
  const list = [...services, ...openDNS];
  if (!list.length) return [];
  const routers = [...new Set(list.map((o) => o.id))];
  const cells = new Map(list.map((o) => [`${o.id}/${o.service}`, el('td', { style: 'max-width:420px' },
    ...(o.verdict ? verdictCell(o) : [el('span', { class: 'muted' }, t('not checked'))]))]));
  const check = el('button', { class: 'btn sm', onclick: async () => {
    check.disabled = true;
    let next = 0;
    const worker = async () => {
      while (next < routers.length) {
        const id = routers[next++];
        const mine = list.filter((o) => o.id === id);
        mine.forEach((o) => clear(cells.get(`${o.id}/${o.service}`)).append(el('span', { class: 'muted' }, t('reading…'))));
        try {
          const r = await api.get(`/api/devices/${id}/exposure`);
          for (const o of mine) {
            const e = r.services.find((x) => x.service === o.service);
            clear(cells.get(`${o.id}/${o.service}`)).append(...(e ? verdictCell(e) : [el('span', { class: 'muted' }, t('no longer open'))]));
          }
        } catch (err) {
          mine.forEach((o) => clear(cells.get(`${o.id}/${o.service}`)).append(el('span', { class: 'muted' }, tf('not read: {err}', { err: err.message }))));
        }
      }
    };
    await Promise.all([worker(), worker(), worker()]);
    check.disabled = false;
  } }, t('Check the firewalls'));
  return [el('div', { style: 'display:flex;align-items:center;gap:12px' },
    el('h2', { class: 'section', 'data-part': 'services' }, tf('Services open to any address (routers: {n})', { n: routers.length })), canRead ? check : null),
    el('div', { class: 'card' },
      el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, t('Router')), el('th', {}, t('Site')), el('th', {}, t('Service')), el('th', {}, t('IPv4 firewall, from the uplinks')), el('th', {}, ''))),
        el('tbody', {}, ...list.map((o) => el('tr', {},
          el('td', { class: 'name' }, el('a', { href: `#/devices/${o.id}` }, o.name),
            isAdmin() && ['open', 'unclear', 'unknown'].includes(o.verdict) && list.find((x) => x.id === o.id && ['open', 'unclear', 'unknown'].includes(x.verdict)) === o ? el('div', {}, insideButton(o, reload)) : null),
          el('td', {}, o.site || '–'),
          el('td', {}, el('span', { class: 'chip' }, `${o.service}${o.port ? ` (${o.port})` : ''}`)),
          cells.get(`${o.id}/${o.service}`),
          el('td', { class: 'right' }, ackButton({ kind: 'open-service', deviceIds: [o.id], ref: o.service, what: tf('{id} on {where}', { id: o.service, where: o.name }) }, reload)))))),
      el('p', { class: 'muted', style: 'font-size:12px;margin:10px 14px' },
        t('These services accept connections from every address the router can be reached at, unless its firewall stops them. '),
        t('Judged by the last backup of each router; "Check the firewalls" asks the routers themselves. '),
        t('The IPv4 firewall is walked as a new connection from a stranger on each uplink would: "Closed" names the rule that drops it; '),
        t('"Unclear" means a rule there cannot be decided (a jump, a matcher like a time or a rate) — it is never guessed. IPv6 is judged apart, by the backups. '),
        t('"Not counted" beside "Open from outside" names a rule that drops, but on a condition Mayak does not understand: look at that rule yourself, it may close the service. '),
        t('Give each service an "available from" list, or disable the ones not used (on the router\'s page).')),
      el('p', { class: 'muted', style: 'font-size:12px;margin:10px 14px' },
        t('DNS (53) is here when the router answers the requests of others (allow-remote-requests) and its firewall lets strangers in: such a router is used to flood other networks. Drop UDP and TCP port 53 arriving on the uplinks. '),
        tf('Judged by the last backup of each router: {n}; closed by the firewall: {c}; without a backup: {m}.', { n: dns.judged, c: dns.closed, m: dns.noBackup })))];
}

// Uplinks that may have been missed (queue 171): the firewall is judged only
// from the ones that are known
const isAdmin = () => ['admin', 'superadmin'].includes((api.user() || {}).role) && !(api.user() || {}).apiKey;

// queue 195: picked here, in one press: a setting of Mayak, nothing goes to
// the router. The uplinks known already stay.
function pickMissed(x, reload) {
  const boxes = x.interfaces.map((i) => [i.name, el('input', { type: 'checkbox', checked: true })]);
  return el('span', {}, ...boxes.map(([name, box]) => el('label', { style: 'margin-left:10px;white-space:nowrap;cursor:pointer' }, box, ` ${name}`)),
    el('button', { class: 'btn ghost sm', style: 'margin-left:10px', onclick: async () => {
      const more = boxes.filter(([, box]) => box.checked).map(([name]) => name);
      if (!more.length) return;
      try {
        const known = (await api.get(`/api/devices/${x.id}/uplinks`)).uplinks.map((u) => u.name);
        const all = [...new Set([...known, ...more])];
        if (!(await ask(tf('The uplinks of {name} from now on: {list}.\n\nMayak watches them and judges the firewall from their side. Nothing changes on the router.', { name: x.name, list: all.join(', ') }), { yes: t('These are the uplinks') }))) return;
        await api.put(`/api/devices/${x.id}/uplinks`, { interfaces: all });
        reload();
      } catch (e) { say(e.message); }
    } }, t('These are uplinks…')));
}

// insideButton: a switch or an access point whose port only looks like an uplink
function insideButton(o, reload) {
  return el('button', { class: 'btn ghost sm', style: 'margin-top:4px', title: t('A switch or an access point of the local network: no provider is plugged into it'), onclick: async () => {
    if (!(await ask(tf('Is {name} a device inside your network, with no provider plugged into it?\n\nMayak will no longer look for uplinks on it and will not call its services open from outside. If a provider is plugged in, do not confirm: a real hole would no longer be shown.\n\nNothing changes on the router. Taken back on its page: Uplinks → "Choose…".', { name: o.name }), { yes: t('Yes, it is inside'), danger: true }))) return;
    try { await api.put(`/api/devices/${o.id}/uplinks`, { interfaces: [] }); reload(); } catch (e) { say(e.message); }
  } }, t('It is inside…'));
}

function missedSection(list, reload) {
  if (!list.length) return [];
  const WHY = { public: t('has a public address'), dhcp: t('gets the way to the internet by DHCP'), pppoe: t('PPPoE to a provider'), route: t('the default route goes there') };
  return [el('h2', { class: 'section' }, tf('Uplinks Mayak may not know of (routers: {n})', { n: list.length })),
    el('div', { class: 'card', id: 'missed-uplinks', style: 'padding:12px 16px' },
      el('div', { style: 'font-size:13px;margin-bottom:6px' }, t('The firewall is judged only from the uplinks that are known. Look whether these are uplinks too: an administrator ticks them here. Then they are watched as well.')),
      ...list.map((x) => el('div', { style: 'font-size:13px;margin-top:6px' }, el('a', { href: `#/devices/${x.id}` }, x.name), ': ',
        x.interfaces.map((i) => `${i.name}${i.comment ? ` (${i.comment})` : ''} — ${WHY[i.why] || i.why}`).join('; '), isAdmin() ? pickMissed(x, reload) : null)))];
}

// Open over IPv6 (queue 167): by the last backup, of routers with a public IPv6 address
function open6Section(list, reload) {
  if (!list.length) return [];
  return [el('h2', { class: 'section' }, tf('Open over IPv6 (routers: {n})', { n: list.length })),
    el('div', { class: 'card', id: 'open-ipv6' },
      el('table', {}, el('thead', {}, el('tr', {}, ...[t('Router'), t('Site'), t('Services'), t('IPv6 firewall, from the uplinks'), ''].map((h) => el('th', {}, h)))),
        el('tbody', {}, ...list.map((x) => el('tr', {},
          el('td', { class: 'name' }, el('a', { href: `#/devices/${x.id}` }, x.name)),
          el('td', {}, x.site || '–'),
          el('td', { style: 'max-width:320px' }, ...x.services.map((s) => el('span', { class: 'chip', style: 'margin:0 4px 4px 0' }, s))),
          el('td', { style: 'max-width:420px' }, ...verdictCell(x)),
          el('td', { class: 'right' }, ackButton({ kind: 'open-service', deviceIds: [x.id], ref: 'ipv6', what: tf('{id} on {where}', { id: 'IPv6', where: x.name }) }, reload)))))),
      el('p', { class: 'muted', style: 'font-size:12px;margin:10px 14px' },
        t('IPv6 has a firewall of its own: a router closed over IPv4 may be open here, and so may the computers behind it. These routers have a public IPv6 address. '),
        t('Add rules to /ipv6 firewall filter, or switch IPv6 off if nobody uses it (/ipv6 settings set disable-ipv6=yes). By the last backup of each router; no router was asked.')))];
}

// Old VPN servers (queue 161), judged from the last backup of each router
const OLD_VPN = {
  pptp: ['PPTP', t('its encryption has long been broken: who can listen in on the line can read it')],
  'no-ipsec': ['L2TP', t('without IPsec: nothing is encrypted')],
  'ipsec-optional': ['L2TP', t('IPsec is on but not required: a client without it is let in, unencrypted')],
};

// who still uses it (queue 183): whom to move before it is switched off; who
// was moved is marked here (queue 185), a note of Mayak alone
async function vpnUsersModal(x, name, reload) {
  const service = x.service.replace('vpn-', '');
  const url = `/api/devices/${x.id}/vpn-users`;
  let marked = false;
  const body = el('div', { style: 'max-height:60vh;overflow:auto' });
  const close = () => { overlay.remove(); if (marked) reload(); };
  const mark = async (u, moved) => { try { draw(await api.put(url, { name: u.name, moved })); marked = true; } catch (e) { say(e.message); } };
  const draw = ({ users, recentDays }) => {
    const list = users.filter((u) => !u.disabled && (u.service === 'any' || u.service === service));
    const recent = (u) => u.usedAt && Date.now() - u.usedAt < recentDays * 86400000;
    const other = (u) => u.via && u.via !== service;
    const back = (u) => u.movedAt && recent(u) && !other(u) && u.usedAt > u.movedAt + 3600000; // an hour to hang up, as the server counts
    const kind = (u) => (u.movedAt && !back(u) ? 'moved' : !recent(u) ? 'gone' : other(u) ? 'other' : 'left');
    const wg = (w) => el('div', { style: `font-size:12px;font-family:inherit;color:var(--${w.up ? 'green' : w.seenAt ? 'text-dim' : 'amber'})` },
      w.up ? t('WireGuard: connected') : w.seenAt ? tf('WireGuard: last seen {date}', { date: when(w.seenAt) }) : t('WireGuard: the client is there but has not connected yet'));
    const row = (u) => el('tr', {}, el('td', { class: 'mono', style: 'overflow-wrap:anywhere' }, u.name, u.wireguard ? wg(u.wireguard) : null,
      back(u) ? el('div', { style: 'font-size:12px;color:var(--amber)' }, tf('marked as moved on {date}, came in again since', { date: when(u.movedAt) })) : null),
    el('td', { style: 'font-size:13px' }, u.now ? el('b', { style: 'color:var(--green)' }, t('connected')) : u.usedAt ? when(u.usedAt) : t('never seen')),
    el('td', { class: 'muted', style: 'font-size:13px' }, u.via ? u.via.toUpperCase() : ''),
    el('td', { class: 'right', style: 'white-space:nowrap' }, u.movedAt && !back(u) ? null : el('button', { class: 'btn ghost sm', style: 'margin-right:6px', title: t('A WireGuard client for this person: the command for the router and the QR code'), onclick: () => addWGClient(x, () => {}, { name: u.name, command: true }) }, 'WireGuard…'),
      u.movedAt && !back(u) ? el('button', { class: 'btn ghost sm', title: `${u.movedBy}, ${when(u.movedAt)}`, onclick: () => mark(u, false) }, t('Take the mark back'))
      : el('button', { class: 'btn ghost sm', onclick: () => mark(u, true) }, t('Moved'))));
    const groups = [['left', t('Still use it: move them first')], ['other', t('Come in another way already')], ['gone', tf('Not seen for {n} days or never', { n: recentDays })], ['moved', t('Moved to a new VPN')]]
      .map(([k, title]) => [title, list.filter((u) => kind(u) === k)]).filter(([, l]) => l.length);
    body.replaceChildren(...groups.map(([title, l]) => el('div', { 'data-vpn-group': '', style: 'margin-bottom:12px' }, el('b', { style: 'font-size:13px' }, `${title} (${l.length})`),
      el('table', {}, el('tbody', {}, ...l.map(row))))),
    Date.now() - (users[0]?.readAt || 0) > 86400000 ? el('p', { style: 'font-size:13px;color:var(--amber)' }, tf('Read on {date}: who came in since is not known.', { date: when(users[0]?.readAt || 0) }))
      : list.some((u) => kind(u) === 'left') ? '' : x.radius ? ''
        : el('div', { 'data-vpn-off': '' }, el('p', { style: 'font-size:13px;color:var(--green);margin:0' }, tf('Nobody else came in for {n} days: the old VPN can be switched off on the router.', { n: recentDays })),
          commandBox(`/interface ${service}-server server set enabled=no`),
          el('p', { class: 'muted', style: 'font-size:12px;margin:4px 0 0' }, t('Mayak does not run it: paste it into the terminal of the router. The same with enabled=yes brings the VPN back.'))),
    x.radius ? el('p', { style: 'font-size:13px;color:var(--amber)' }, t('A RADIUS server lets people in here too. They are not in this list: look on that server before you switch the VPN off.')) : '');
  };
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) close(); } }, el('div', { class: 'modal', style: 'width:640px' },
    el('h3', {}, tf('{vpn} on {name}: who uses it', { vpn: name, name: x.name })), body,
    el('p', { class: 'muted', style: 'font-size:12px' }, t('The router says when each hung up last, but not over which VPN; that is known only of those a check found connected (every few minutes).'), ' ',
      t('"Moved" is a note in Mayak: nothing changes on the router.')),
    el('div', { class: 'btn-row', style: 'justify-content:flex-end' }, el('button', { class: 'btn', onclick: close }, t('Close')))));
  draw(await api.get(url));
  document.body.append(overlay);
}

function oldVPNSection(list, reload) {
  if (!list.length) return [];
  return [el('h2', { class: 'section' }, tf('Old VPN on the routers ({n})', { n: new Set(list.map((x) => x.id)).size })),
    el('div', { class: 'card', id: 'old-vpn' },
      el('table', {}, el('thead', {}, el('tr', {}, ...[t('Router'), t('Site'), 'VPN', t('Users'), t('IPv4 firewall, from the uplinks'), ''].map((h) => el('th', {}, h)))),
        el('tbody', {}, ...list.map((x) => { const [name, what] = OLD_VPN[x.problem] || [x.service, x.problem]; return el('tr', {},
          el('td', { class: 'name' }, el('a', { href: `#/devices/${x.id}` }, x.name)),
          el('td', {}, x.site || '–'),
          el('td', { style: 'max-width:320px' }, el('span', { class: 'chip' }, name), el('div', { style: 'font-size:13px' }, what)),
          el('td', { style: 'font-size:13px' }, String(x.users), x.recent == null ? null : el('div', { class: 'muted' }, tf('used within 30 days: {n}', { n: x.recent })),
            x.moved ? el('div', { class: 'muted' }, tf('moved: {n}', { n: x.moved })) : null,
            x.readAt != null && x.recent == null ? el('div', { style: 'color:var(--amber)' }, tf('not read since {date}', { date: when(x.readAt) })) : null,
            x.radius ? el('div', { style: 'color:var(--amber)' }, t('and those a RADIUS server knows')) : null,
            x.off ? el('div', { style: 'color:var(--green)' }, t('can be switched off')) : x.left && x.moved ? el('div', {}, tf('left to move: {n}', { n: x.left })) : null,
            ['admin', 'superadmin'].includes((api.user() || {}).role) && x.readAt != null ? el('button', { class: 'btn ghost sm', style: 'margin-top:4px', onclick: () => vpnUsersModal(x, name, reload).catch((e) => say(e.message)) }, t('Who…')) : null),
          el('td', { style: 'max-width:420px' }, ...verdictCell(x)),
          el('td', { class: 'right' }, ackButton({ kind: 'open-service', deviceIds: [x.id], ref: x.service, what: tf('{id} on {where}', { id: name, where: x.name }) }, reload))); }))),
      el('p', { class: 'muted', style: 'font-size:12px;margin:10px 14px' },
        t('By the last backup of each router; no router was asked. Users: enabled entries of /ppp secret that may use it; those a RADIUS server knows are not counted. '),
        t('Move the people to WireGuard or IKEv2 first, then switch the old server off on the router. '),
        t('Guessing of VPN passwords is shown apart, in "Refused VPN logins", for routers that send their log here.')))];
}

// Accounts on the routers worth a look (queue 64); the server gives them to
// admins only.
const ACCOUNT_PROBLEM = {
  'default-name': t('"admin" is the name every attack tries first'),
  unexpected: t('not in the list of expected accounts'),
  unlimited: t('full rights, from any address'),
};

// what an admin may paste for each of them (queue 193); Mayak runs none of it
function accountCommands(name, problems) {
  const find = `[find name="${name.replace(/[\\"$?]/g, '\\$&')}"]`;
  const out = [];
  if (problems.includes('default-name')) out.push([t('First make another account with full rights and sign in with it, then switch this one off:'), `/user disable ${find}`]);
  else if (problems.includes('unexpected')) out.push([t('If nobody knows whose it is, switch it off:'), `/user disable ${find}`]);
  if (problems.includes('unlimited')) out.push([t('Where the account stays, let it in from your networks only (and from the address of Mayak, if Mayak uses it):'), `/user set ${find} address=${PLACE}`]);
  return out;
}

function accountsSection(list, expected, reload) {
  if (!list || !list.length) return [];
  const groups = new Map(); // the same account with the same trouble on many routers is one thing to do
  for (const x of list) { if (!groups.has(x.ackRef)) groups.set(x.ackRef, []); groups.get(x.ackRef).push(x); }
  const rows = [...groups.values()].sort((a, b) => b.length - a.length || a[0].account.name.localeCompare(b[0].account.name));
  return [el('h2', { class: 'section', 'data-part': 'accounts' }, tf('Accounts on the routers worth a look ({n})', { n: list.length })),
    el('div', { class: 'card', id: 'router-accounts' },
      el('table', {}, el('thead', {}, el('tr', {}, ...[t('Account'), t('Rights'), t('What is wrong'), t('Routers'), ''].map((h) => el('th', {}, h)))),
        el('tbody', {}, ...rows.map((same) => { const { account, problems, ackRef } = same[0]; return el('tr', {},
          el('td', {}, el('span', { class: 'mono' }, account.name), account.comment ? el('div', { class: 'muted', style: 'font-size:12px' }, account.comment) : null),
          el('td', {}, RIGHTS[account.rights] ?? account.rights),
          el('td', { style: 'font-size:13px;max-width:460px' }, ...problems.map((p) => el('div', {}, ACCOUNT_PROBLEM[p] || p)),
            el('details', {}, el('summary', { class: 'muted', style: 'cursor:pointer' }, t('What to do')),
              ...accountCommands(account.name, problems).map(([why, command]) => el('div', { style: 'margin-top:6px' }, el('div', {}, why), commandBox(command))))),
          el('td', { style: 'font-size:13px;max-width:320px' }, el('b', {}, String(same.length)), ' ', ...same.flatMap((x, k) => [k ? ', ' : '', el('a', { href: `#/devices/${x.id}`, title: x.site || '' }, x.name)])),
          el('td', { class: 'right' }, ackButton({ kind: 'router-account', deviceIds: same.map((x) => x.id), ref: ackRef, what: `${account.name} — ${same.map((x) => x.name).join(', ')}` }, reload))); }))),
      el('p', { class: 'muted', style: 'font-size:12px;margin:10px 14px' },
        t('Enabled accounts as the routers said within the last minutes; passwords are never read. An account is changed on the router itself. '),
        expected ? t('Names are compared with Settings → Security → Accounts expected on routers.')
          : t('Names are not checked: list the expected ones in Settings → Security → Accounts expected on routers.')))];
}

// How long a certificate has left, in words.
export function certLeft(c) {
  if (c.daysLeft < 0) return tf('expired {days} ago', { days: tn(-c.daysLeft, 'day', 'days') });
  if (c.daysLeft === 0) return t('ends today');
  return tf('{days} left', { days: tn(c.daysLeft, 'day', 'days') });
}

// Certificates on the routers that end soon or have ended (SPEC M16.7): a REST
// or VPN certificate that runs out stops the service using it.
function certSection(list, days, reload) {
  if (!list.length) return [];
  const expired = list.some((c) => c.daysLeft < 0);
  return [el('h2', { class: 'section', 'data-part': 'certificates', style: expired ? 'color:var(--red)' : '' }, tf('Certificates ending within {d} days ({n})', { d: days, n: list.length })),
    el('div', { class: 'card' },
      el('table', {}, el('thead', {}, el('tr', {}, ...[t('Router'), t('Site'), t('Certificate'), t('Common name'), t('Valid until'), '', ''].map((h) => el('th', {}, t(h))))),
        el('tbody', {}, ...list.map((c) => el('tr', {},
          el('td', { class: 'name' }, el('a', { href: `#/devices/${c.id}` }, c.device)),
          el('td', {}, c.site || '–'),
          el('td', { class: 'mono' }, c.name),
          el('td', {}, c.commonName || '–'),
          el('td', { class: 'mono' }, fmtDate(c.expires)),
          el('td', { style: c.daysLeft < 0 ? 'color:var(--red)' : '' }, certLeft(c)),
          el('td', { class: 'right' }, ackButton({ kind: 'certificate', deviceIds: [c.id], ref: c.name, what: tf('{id} on {where}', { id: c.name, where: c.device }) }, reload)))))),
      el('p', { class: 'muted', style: 'font-size:12px;margin:10px 14px' },
        t('As the routers said at their last poll. A certificate is renewed on the router itself; what uses it (www-ssl, IPsec, CAPsMAN, …) stops accepting connections when it ends.')))];
}

export async function renderSecurity(root) {
  clear(root);
  const me = api.user() || {};
  const canRefresh = ['operator', 'admin', 'superadmin'].includes(me.role);
  const [v, attacks] = await Promise.all([api.get('/api/security'), api.get('/api/ids')]);
  const reload = () => renderSecurity(root);
  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Security')),
    el('div', { class: 'btn-row' }, canRefresh && (v.feed.enabled || v.cveFeed.enabled)
      ? el('button', { class: 'btn ghost sm', onclick: refresh, title: t('Ask NVD and MikroTik now') }, t('Refresh feeds')) : null)));

  // flagged by RouterOS: the most urgent
  if (v.flagged.length) {
    root.append(el('h2', { class: 'section', 'data-part': 'flagged', style: 'color:var(--red)' }, tf('⚠ Flagged by RouterOS ({n})', { n: v.flagged.length })),
      el('div', { class: 'card', style: 'border-color:var(--red)' },
        el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, t('Router')), el('th', {}, t('Site')), el('th', {}, ''))),
          el('tbody', {}, ...v.flagged.map((d) => el('tr', {},
            el('td', { class: 'name' }, el('a', { href: `#/devices/${d.id}` }, d.name)),
            el('td', {}, d.site || '–'),
            el('td', { class: 'right' }, ackButton({ kind: 'flagged', deviceIds: [d.id], what: d.name }, reload)))))),
        el('p', { class: 'muted', style: 'font-size:12px;margin:10px 14px' },
          t('RouterOS found the configuration of these routers suspicious (device-mode) and limits some features. Check them for changes nobody made — users, scheduler, scripts, files, firewall. '),
          t('Clearing the flag is a device-mode change on the router itself, with physical access.'))));
  }

  root.append(...attackSection(attacks, reload));
  if (attacks.vpn?.length) root.append(vpnCard(attacks.vpn));
  if (attacks.signIns) root.append(signInCard(attacks));
  root.append(...certSection(v.certificates || [], v.certWarnDays, reload));
  root.append(...missedSection(v.missedUplinks || [], reload));
  root.append(...open6Section(v.openIPv6 || [], reload));
  root.append(...oldVPNSection(v.oldVPN || [], reload));
  root.append(...openServicesSection(v.openServices || [], v.openDNS || [], v.dns, canRefresh, reload));
  root.append(...accountsSection(v.accounts, v.accountsExpected, reload));
  root.append(...cveSection(v, reload));
  root.append(...unmanagedSection(v.unmanaged || [], ['admin', 'superadmin'].includes(me.role)));
  root.append(...gapSection(v, reload));
  root.append(...acksSection(v.acknowledged, reload)); // SPEC M17.3

  async function refresh(e) {
    e.target.disabled = true;
    try {
      const r = await api.post('/api/security/refresh');
      const failed = Object.entries(r).filter(([, x]) => !['checked', 'off'].includes(x));
      if (r.versions === 'checked') { // the branch walk follows the version check
        for (let i = 0; i < 40; i++) {
          await new Promise((ok) => setTimeout(ok, 500));
          if ((await api.get('/api/security')).feed.lastScan !== v.feed.lastScan) break;
        }
      }
      if (failed.length) say(failed.map(([k, x]) => `${k === 'cves' ? 'NVD' : 'MikroTik'}: ${x}`).join('\n'));
    } catch (err) { say(err.message); }
    renderSecurity(root);
  }
}

// ---- login attacks from syslog (M9.4) -----------------------------------------------

const DROP_RULES = [
  '/ip firewall raw add chain=prerouting src-address-list=mayak-blocklist action=drop comment="Mayak blocklist"',
  '/ipv6 firewall raw add chain=prerouting src-address-list=mayak-blocklist action=drop comment="Mayak blocklist"',
];

function attackSection(a, reload) {
  const active = a.offenders.filter((o) => o.active);
  const mode = {
    off: 'off', audit: t('audit — listed, nothing blocked'),
    auto: tf('auto — blocked on {routers}', { routers: tn(a.blocking.length, 'router', 'routers') }),
  }[a.mode] || a.mode;
  const out = [el('h2', { class: 'section', 'data-part': 'attacks', style: active.length ? 'color:var(--red)' : '' },
    active.length ? tf('⚠ Login attacks ({n})', { n: active.length }) : t('Login attacks'),
    el('span', { class: 'muted', style: 'font-size:12px;font-weight:400;margin-left:10px' },
      tf('watch: {mode} · {n} failures in {m} min, listed for {h} h · ', { mode, n: a.threshold, m: a.windowMinutes, h: a.timeoutHours }),
      el('a', { href: '#/settings' }, t('Settings → Security'))))];
  // Attack review A14: what the safety stop is measured against - the
  // confirmed offenders an hour (each is a block in auto mode) next to the limit
  if (a.resumeAt) {
    out.push(el('div', { class: 'card', style: 'padding:12px 16px;border-color:var(--red)' },
      tf('The safety stop switched the watch back to audit: more than {n} new blocks within an hour. Auto mode comes back by itself at {t} and blocks what was confirmed meanwhile. ', { n: a.maxPerHour, t: when(a.resumeAt) }),
      t('To keep it in audit, set the mode by hand or "Back to auto after" to 0 ('),
      el('a', { href: '#/settings' }, t('Settings → Security')), ').'));
  }
  if (a.syslog && a.mode !== 'off' && a.rate) {
    const r = a.rate;
    out.push(el('p', { class: 'muted', style: 'font-size:12px;margin:0 0 10px' },
      tf('Confirmed offenders (each is one block in auto mode): {d} in the last 24 h, {w} in 7 days; ', { d: r.confirmed24h, w: r.confirmed7d }),
      r.confirmedPeakHour ? tf('busiest hour {n} ({t}). ', { n: r.confirmedPeakHour, t: when(r.confirmedPeakAt) }) : t('none yet. '),
      r.unchecked7d ? tf('{n} of them were counted before version 0.7.53, from messages alone. ', { n: r.unchecked7d }) : null,
      r.reported7d > r.confirmed7d ? tf('{n} more were reported in 7 days, but the routers’ own logs do not show them or could not be read: auto mode would not block them. ', { n: r.reported7d - r.confirmed7d }) : null,
      tf('Listed in all: {d} in 24 h, {w} in 7 days. ', { d: r.listed24h, w: r.listed7d }),
      (a.maxPerHourAuto ? tf('Safety stop: {n} new blocks an hour (from the number of routers)', { n: a.maxPerHour }) : tf('Safety stop: {n} new blocks an hour (set by hand)', { n: a.maxPerHour })),
      r.confirmedPeakHour * 2 > a.maxPerHour ? t(' — the busiest hour is more than half of it: auto mode would stop itself; raise the limit or look at who is listed first.') : '.'));
  }
  if (a.measure && a.mode === 'audit') out.push(measureCard(a));
  if (a.flood) { // audit D17
    out.push(el('div', { class: 'card', style: 'padding:12px 16px;border-color:var(--amber);margin-bottom:10px' },
      tf('Too many unconfirmed addresses within an hour, perhaps a flood of forged syslog messages: {n} more are not reported one by one, {d} of them are not in this list. Confirmed addresses are listed and reported as always. One message with the number follows at {t}.',
        { n: a.flood.more, d: a.flood.notListed, t: when(a.flood.until) })));
  }
  if (!a.syslog) {
    out.push(el('div', { class: 'card muted', style: 'padding:16px' }, t("The syslog receiver is off (SYSLOG_PORT=0): the routers' failed logins cannot be seen.")));
  } else if (!a.offenders.length) {
    out.push(el('div', { class: 'card muted', style: 'padding:16px' }, a.mode === 'off'
      ? t('The watch is off (Settings → Security).')
      : t('No address failed to log in too often in the last 7 days — as far as the routers that send their syslog here tell (Logs → set up a router).')));
  } else {
    const anyBlocks = a.offenders.some((o) => o.blocks.length);
    // queue 33: how many offenders each country has; a click shows only those
    const byCountry = new Map();
    for (const o of a.offenders) if (o.country) byCountry.set(o.country, (byCountry.get(o.country) || 0) + 1);
    const holder = el('div', {});
    let only = '';
    const chips = el('div', { class: 'btn-row', style: 'flex-wrap:wrap;gap:6px;margin-bottom:8px;align-items:center;font-size:12px' });
    const drawChips = () => clear(chips).append(el('span', { class: 'muted' }, t('By country:')),
      ...[...byCountry].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0])).map(([cc, n]) =>
        el('button', { class: only === cc ? 'btn sm' : 'btn ghost sm', title: cc, onclick: () => { only = only === cc ? '' : cc; drawChips(); drawTable(); } }, `${countryName(cc)} · ${n}`)),
      ...(only ? [el('button', { class: 'btn ghost sm', onclick: () => { only = ''; drawChips(); drawTable(); } }, t('All countries'))] : []));
    const drawTable = () => clear(holder).append(offenderTable(a, anyBlocks, only ? a.offenders.filter((o) => o.country === only) : a.offenders, reload));
    if (byCountry.size) { drawChips(); out.push(chips); }
    drawTable();
    out.push(holder);
  }
  if (a.syslog && a.ready.length) out.push(readyCard(a, reload));
  out.push(blockingCard(a, reload));
  if (a.canManage) out.push(whitelistCard(a, reload));
  if (a.geoip?.month && a.countries?.length) out.push(geoListCard(a));
  out.push(el('p', { class: 'muted', style: 'font-size:12px;margin-top:10px' },
    t('From the routers\' syslog: "login failure for user … from … via …" (SSH, Winbox, WebFig, API, REST), counted per address over all routers together. '),
    t('Never counted: private and loopback addresses (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7, link-local), the whitelist, the routers\' own addresses, Mayak\'s address as the routers see it, and Mayak\'s own logins (its account on a router over the way it logs in there). '),
    t('Audit mode writes nothing to a router. Auto mode puts a new address on the list of the routers below, with the timeout, so RouterOS takes it off by itself; a reboot of a router clears its list. '),
    t('An IPv6 address is counted, listed and blocked as its /64 network. '),
    t('Webhook events: ids.detected, ids.paused, ids.resumed.'),
    a.geoip?.month ? el('span', {}, ' ', t('Countries: '), el('a', { href: a.geoip.sourceUrl, target: '_blank', rel: 'noopener noreferrer' }, a.geoip.source),
      ` (CC BY 4.0, ${a.geoip.month}).`) : null));
  return out;
}

// queue 87: how far the measurement before automatic blocking is, what it
// missed, and - when it is enough - what it says (internal/ids/measure.go)
function measureCard(a) {
  const m = a.measure;
  const DAY = 24;
  const days = (h) => (Math.floor(h / DAY * 10) / 10).toLocaleString(getLang());
  const ready = a.ready.filter((d) => !d.lacks.length).length;
  const share = Math.min(100, Math.round(100 * m.hours / m.need));
  // queue 160: an hour counts when any router sent its log, so the days alone
  // say nothing of a router whose log does not come
  const blind = a.ready.filter((d) => d.lacks.some((l) => l !== 'offline'));
  const seen = a.ready.length - blind.length;
  const full = a.ready.filter((d) => d.measured >= m.need).length;
  const enough = m.done && a.ready.length > 0 && full === a.ready.length;
  const late = m.done ? a.ready.filter((d) => !blind.includes(d) && d.measured < m.need) : [];
  const names = (list, text) => list.slice(0, 20).flatMap((d, i) => [i ? ', ' : '', el('a', { href: `#/devices/${d.id}`, title: d.site || '' }, d.name), text ? text(d) : null])
    .concat(list.length > 20 ? tf(' and {n} more', { n: list.length - 20 }) : '');
  const say1 = [
    m.total ? tf('An hour with the most attackers had {n} of them, {t}; in all there were {all}.', { n: m.peak, t: when(m.peakAt), all: m.total })
      : t('No attacker was confirmed so far.'),
    m.suggest ? tf('The safety stop of {n} new blocks an hour is too low for that: set it to {s} (Settings → Security), or auto mode would stop itself.', { n: m.limit, s: m.suggest })
      : tf('The safety stop of {n} new blocks an hour is enough: twice the busiest hour fits.', { n: m.limit }),
  ];
  const next = [
    a.readOnly ? t('this installation is read-only: before auto mode writing to the routers has to be allowed') : null,
    ready < a.ready.length ? tf('{n} of {m} routers are ready, what the others lack is below', { n: ready, m: a.ready.length }) : null,
    a.blocking.length ? null : t('no router is chosen to block'),
  ].filter(Boolean);
  return el('div', { class: 'card', id: 'ids-measure', style: 'padding:12px 16px;margin-bottom:10px' },
    el('b', {}, t('Measurement before automatic blocking')),
    el('span', { style: `font-size:13px;margin-left:8px;color:var(${enough ? '--green' : '--amber'})` },
      enough ? t('enough is measured') : m.done ? tf('enough for {n} of {m} routers', { n: full, m: a.ready.length }) : tf('{n} of {m} days', { n: days(m.hours), m: m.need / DAY })),
    el('div', { style: 'height:6px;border-radius:3px;background:var(--border);margin:8px 0;overflow:hidden', role: 'progressbar', 'aria-valuenow': String(share), 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-label': t('Measurement before automatic blocking') },
      el('div', { style: `height:100%;width:${share}%;background:var(${enough ? '--green' : '--amber'})` })),
    el('div', { style: 'font-size:13px' }, tf('Counted since {t}. ', { t: when(m.since) }),
      m.done ? null : tf('Enough on {t}, if nothing stops it. ', { t: when(m.readyAt) }), ...say1.map((x) => `${x} `)),
    blind.length ? el('div', { class: 'ids-blind', style: 'font-size:13px;margin-top:6px' },
      el('b', { style: 'color:var(--amber)' }, tf('It covers {n} of {m} routers. ', { n: seen, m: a.ready.length })),
      t('It says nothing of the others: an attack on them would not be counted. What they lack is below: '), ...names(blind), '.') : null,
    late.length ? el('div', { style: 'font-size:13px;margin-top:6px' }, t('Watched for less than 7 days: '),
      ...names(late, (d) => ` (${tf('{n} of {m} days', { n: days(d.measured), m: m.need / DAY })})`), '.') : null,
    m.holes.length ? el('details', { style: 'font-size:13px;margin-top:6px' }, el('summary', {}, tf('Not measured: {n} h', { n: m.holes.reduce((n, h) => n + Math.round((h.to - h.from) / 3600000), 0) })),
      ...m.holes.slice(-20).reverse().map((h) => el('div', { class: 'muted' }, `${when(h.from)} – ${when(h.to)}: `,
        h.why === 'silent' ? t('no router sent its log') : t('Mayak was not watching')))) : null,
    m.done ? el('div', { style: 'font-size:13px;margin-top:6px' }, next.length ? tf('Left before auto mode: {list}.', { list: next.join('; ') }) : t('Auto mode can be switched on in Settings → Security. Nobody but you does that.')) : null);
}

// audit D1: an address may wait for a router that is off - said, not hidden
function stateText(o) {
  const on = o.blocks.filter((b) => b.action === 'block');
  const n = on.filter((b) => !b.error).length;
  if (o.state === 'blocked' && n < on.length) return tf('blocked on {n} of {m} until {t}', { n, m: on.length, t: when(o.until) });
  return o.state === 'blocked' ? tf('blocked until {t}', { t: when(o.until) }) : tf('listed until {t}', { t: when(o.until) });
}

function offenderTable(a, anyBlocks, list, reload) {
  return el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Address'), t('Failures'), t('Routers'), t('Tried'), t('Via'), t('Seen'), t('Listed'), anyBlocks ? t('On the routers\' lists') : null, a.canManage ? '' : null]
        .filter((h) => h !== null).map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...list.map((o) => el('tr', { class: o.active ? '' : 'muted' },
        el('td', { class: 'mono', title: o.net ? t('An IPv6 source is counted under its /64: the whole network is one offender') : '' }, o.net || o.ip,
          o.country ? el('div', { class: 'muted', style: 'font-family:inherit;font-size:12px', title: o.country }, countryName(o.country)) : null),
        el('td', {}, String(o.failures)),
        el('td', { style: 'font-size:13px' }, ...o.routers.slice(0, 5).flatMap((d, i) => [i ? ', ' : '', el('a', { href: `#/devices/${d.id}` }, d.name)]),
          o.routers.length > 5 ? tf(' and {n} more', { n: o.routers.length - 5 }) : ''),
        el('td', { class: 'mono', style: 'font-size:12px' }, o.users.length ? o.users.join(', ') : '–'),
        el('td', { style: 'font-size:12px' }, o.vias.join(', ')),
        el('td', { style: 'font-size:12px;white-space:nowrap' }, when(o.firstSeen), o.lastSeen > o.firstSeen ? el('div', { class: 'muted' }, tf('last {t}', { t: when(o.lastSeen) })) : null),
        el('td', { style: 'font-size:12px;white-space:nowrap' }, o.active ? stateText(o) : o.state === 'released' ? t('released') : t('expired'),
          // ADR-0008 "Trust": the threshold was not reached in trusted messages
          o.active && o.state !== 'blocked' && !o.confirmed ? el('div', { class: 'muted', title: t('Counted from messages whose sender can be forged (syslog over UDP, or not from the management address of the router), or not found in the routers’ own logs. Shown for you to look at; auto mode blocks only what a router reports over TCP and has in its own log.') }, t('not confirmed')) : null),
        anyBlocks ? el('td', { style: 'font-size:12px' }, ...o.blocks.map((b) => el('div', { style: !b.error ? '' : b.error.startsWith('deferred:') ? 'color:var(--amber)' : 'color:var(--red)' },
          b.error ? `${b.error.startsWith('deferred:') ? '…' : '✗'} ${b.name}: ${te(b.error)}` : `✓ ${b.name}${b.action === 'release' ? t(' (released)') : ''}`))) : null,
        a.canManage ? el('td', {}, o.active ? el('button', { class: 'btn ghost sm', onclick: () => release(o, reload) }, o.state === 'blocked' && !server.readOnly ? t('Release') : t('Forget')) : null) : null)))));
}

// queue 164: VPN logins the routers refused, as their logs say
function vpnCard(list) {
  return el('div', { class: 'card', id: 'vpn-failed', style: 'padding:12px 16px;margin-top:10px' },
    el('div', { style: 'font-weight:600;margin-bottom:6px' }, t('Refused VPN logins')),
    el('table', {}, el('thead', {}, el('tr', {}, ...[t('Router'), t('24 hours'), t('7 days'), t('Accounts tried'), t('Address'), t('Last')].map((h) => el('th', {}, h)))),
      el('tbody', {}, ...list.map((x) => el('tr', {},
        el('td', { class: 'name' }, el('a', { href: `#/devices/${x.id}` }, x.name)),
        el('td', {}, String(x.day)), el('td', {}, String(x.week)),
        el('td', {}, String(x.names), x.tried.length ? el('div', { class: 'mono muted', style: 'font-size:12px;overflow-wrap:anywhere' }, x.tried.join(', ')) : null),
        el('td', { style: 'font-size:12px' }, ...(x.from.length ? x.from.map((f) => el('div', {}, el('span', { class: 'mono' }, f.ip), f.country ? ` ${countryName(f.country)}` : '', ` ×${f.n}`)) : ['–'])),
        el('td', { style: 'font-size:12px;white-space:nowrap' }, when(x.lastAt)))))),
    el('p', { class: 'muted', style: 'font-size:12px;margin:8px 0 0' },
      t('Only shown, never blocked. One account with many refusals is mostly a device with an old password; many accounts are somebody guessing. '),
      t('Only of routers that send their log here. RouterOS does not say the address in the refusal: it is the one that had just connected, when there was only one.')));
}

// queue 35: failed sign-ins to Mayak itself over the last 24 hours (from the
// activity log) and when the webhooks hear of them
function signInCard(a) {
  const f = a.signIns;
  return el('div', { class: 'card', style: 'padding:12px 16px;margin-top:10px' },
    el('div', { style: 'font-weight:600;margin-bottom:6px' }, t('Sign-ins to Mayak')),
    el('div', { style: 'font-size:13px' }, f.count
      ? tf('{n} failed in the last 24 h, addresses: {m}.', { n: f.count, m: f.addresses })
      : t('No failed sign-in in the last 24 h.')),
    f.top.length ? el('table', { style: 'margin-top:6px' }, el('tbody', {}, ...f.top.map((x) => el('tr', {},
      el('td', { class: 'mono' }, x.ip, x.country ? el('span', { class: 'muted', style: 'font-family:inherit;margin-left:8px' }, countryName(x.country)) : null),
      el('td', {}, String(x.count)),
      el('td', { class: 'muted', style: 'font-size:12px' }, tf('last {t}', { t: fmtDate(x.last) })))))) : null,
    el('div', { class: 'muted', style: 'font-size:12px;margin-top:6px' },
      a.signInAlert ? tf('Webhook event auth.failed after {n} failures from one address within 15 minutes. ', { n: a.signInAlert }) : t('Webhook event auth.failed is off. '),
      el('a', { href: '#/settings' }, t('Settings → Sign-in')), ' · ', el('a', { href: '#/activity' }, t('Activity log'))));
}

// queue 34 (SPEC M9.5): a RouterOS script that fills one address-list with
// the networks of the countries chosen, from the same local table. Only a
// file to read and import by hand: Mayak sends it to no router.
function geoListCard(a) {
  const names = el('datalist', { id: 'geo-countries' }, ...a.countries.map((c) => el('option', { value: c }, countryName(c))));
  const codes = el('input', { type: 'text', placeholder: t('codes, e.g. CN, KP'), list: 'geo-countries', style: 'max-width:220px' });
  const list = el('input', { type: 'text', value: 'mayak-countries', style: 'max-width:180px', title: t('Address-list name') });
  const family = el('select', { style: 'max-width:160px' }, el('option', { value: 'ipv4' }, 'IPv4'), el('option', { value: 'ipv6' }, 'IPv6'), el('option', { value: 'both' }, 'IPv4 + IPv6'));
  const msg = el('span', { class: 'muted', style: 'font-size:12px' });
  const go = async () => {
    const p = new URLSearchParams({ countries: codes.value, list: list.value.trim(), family: family.value });
    msg.textContent = '';
    try { await api.download(`/api/ids/countries.rsc?${p}`); } catch (e) { msg.textContent = e.message; msg.style.color = 'var(--red)'; }
  };
  return el('div', { class: 'card', style: 'padding:12px 16px;margin-top:10px' },
    el('div', { style: 'font-weight:600;margin-bottom:6px' }, t('Country lists for RouterOS')),
    el('div', { class: 'muted', style: 'font-size:12px;margin-bottom:8px' },
      t('A script that fills one address-list with the networks of the countries chosen, from the same table. Mayak sends it to no router: read it, then import it yourself (/import). The list blocks nothing until a firewall rule uses it.')),
    el('div', { class: 'btn-row', style: 'flex-wrap:wrap;gap:6px;align-items:center' },
      codes, list, family, el('button', { class: 'btn sm', onclick: go }, t('Download script (.rsc)')), msg, names));
}

async function release(o, reload) {
  const text = server.readOnly
    ? tf('Forget {ip}? It is taken off the list here. The routers are not changed (read-only installation): an entry there ends by its timeout.', { ip: o.net || o.ip })
    : o.state === 'blocked'
    ? tf('Release {ip}? It is taken off the address-list mayak-blocklist of every router that blocks, and off the list here.', { ip: o.net || o.ip })
    : tf('Forget {ip}? It is taken off the list here (and off the routers\' lists, if it is on one).', { ip: o.net || o.ip });
  if (!(await ask(text, { yes: !server.readOnly && o.state === 'blocked' ? t('Release') : t('Forget') }))) return;
  try {
    const r = await api.post('/api/ids/release', { ip: o.ip, confirm: true });
    const bad = r.routers.filter((x) => x.error);
    if (bad.length) say(tf('Not released on {list}', { list: bad.map((x) => `${x.name}: ${x.error}`).join('; ') }));
  } catch (e) { say(e.message); }
  reload();
}

// queue 81: whose messages are enough for a block, and what the others lack
// (internal/ids/ready.go names them)
function lackText(d, lack) {
  return {
    snmp: t('polled over SNMP: its log cannot be read — poll it over SSH or REST'),
    offline: t('did not answer its last poll'),
    'no-syslog': d.heardAt ? tf('no syslog from it since {t}', { t: when(d.heardAt) }) : t('its syslog does not come here'),
    'not-trusted': t('its syslog does not come over TCP in the CEF format from the address Mayak polls'),
    'old-routeros': tf('RouterOS {v} cannot send its log in CEF: update it to 7.18 or later first', { v: d.installed }),
    'no-login': t('no login message from it yet: check that it sends the topics system, account and critical'),
    'log-unread': tf('its own log was not read: {err}', { err: te(d.logError || '') }),
    'log-not-asked': d.logAt ? tf('nobody has read its own log since {t}', { t: when(d.logAt) }) : t('nobody has read its own log yet'),
    'own-unknown': t('its log shows no login of Mayak itself for 30 days: under which address it sees Mayak is not known, and that one must never be blocked'),
    'not-a-source': t('added or pointed at another address by an admin of some sites or with an API key: an admin of all sites has to allow its messages to block'),
  }[lack] || lack;
}

function readyCard(a, reload) {
  const good = a.ready.filter((d) => !d.lacks.length);
  const rest = a.ready.filter((d) => d.lacks.length);
  // by what is missing: a fleet mostly lacks the same thing
  const missing = new Map();
  for (const d of rest) for (const l of d.lacks) missing.set(lackText(d, l), [...(missing.get(lackText(d, l)) || []), d]);
  const fleet = [
    a.readOnly ? t('this installation is read-only: it writes to no router') : null,
    a.canManage && !(a.whitelist || []).length ? t('the whitelist is empty') : null,
    a.canManage && !(a.learned || []).length ? t('Mayak’s own address, as the routers see it, is not known yet') : null,
    a.blocking.length ? null : t('no router is chosen to block'),
  ].filter(Boolean);
  const said = el('span', { class: 'muted', style: 'font-size:12px;margin-left:10px' });
  // the ones that can be asked: over SSH or REST, and online
  const ask1 = a.ready.filter((d) => !d.lacks.includes('snmp') && !d.lacks.includes('offline'));
  const check = a.canAskLogs && ask1.length ? el('button', { class: 'btn ghost sm', onclick: async () => {
    check.disabled = true;
    const queue = [...ask1];
    let done = 0;
    const worker = async () => {
      while (queue.length) {
        const d = queue.shift();
        // a failure is kept by the server and shown with the router
        try { await api.get(`/api/devices/${d.id}/login-log`); } catch { /* shown after the reload */ }
        said.textContent = tf('{n} of {m}', { n: ++done, m: ask1.length });
      }
    };
    await Promise.all([worker(), worker(), worker(), worker()]);
    reload();
  } }, t('Read the routers’ logs')) : null;
  // queue 84: the commands for the ones whose log does not come, or comes
  // another way; Mayak runs none of them itself
  const toSet = rest.filter((d) => !d.lacks.includes('old-routeros') && d.lacks.some((l) => l === 'no-syslog' || l === 'not-trusted'));
  const setup = a.canChooseRouters && toSet.length ? el('button', { class: 'btn ghost sm', onclick: async () => {
    try { setupGuide(await api.get('/api/logs/receiver'), { cef: true, routers: toSet.map((d) => d.name) }); } catch (e) { say(e.message); }
  } }, t('Commands for the routers…')) : null;
  // queue 85: whose word an admin of all sites has not allowed yet
  const strangers = rest.filter((d) => d.lacks.includes('not-a-source'));
  const allow = a.canManage && strangers.length ? el('button', { class: 'btn ghost sm', onclick: async () => {
    if (!(await ask(tf('May what {routers} report block an address on the routers of every site?\n\nAllow it for devices you know: whoever runs one can name any address.', { routers: strangers.map((d) => d.name).join(', ') }), { yes: t('Allow'), danger: true }))) return;
    try { await api.post('/api/ids/sources', { deviceIds: strangers.map((d) => d.id), source: true, confirm: true }); reload(); } catch (e) { say(e.message); }
  } }, t('Allow their messages to block…')) : null;
  return el('div', { class: 'card', style: 'padding:12px 16px;margin-top:10px' },
    el('b', {}, t('Ready for automatic blocking')),
    el('span', { style: `font-size:13px;margin-left:8px;color:var(${rest.length ? '--amber' : '--green'})` }, tf('{n} of {m} routers', { n: good.length, m: a.ready.length })),
    el('div', { class: 'muted', style: 'font-size:12px;margin:4px 0 8px' },
      t('A block follows only from what a router reports over TCP in the CEF format and has in its own log. From the messages of a router that lacks something attackers are listed, not blocked. Nothing here switches automatic blocking on.')),
    fleet.length ? el('div', { style: 'font-size:13px;margin-bottom:8px' }, t('Mayak as a whole: '), fleet.join('; '), '.') : null,
    ...[...missing].map(([what, list]) => el('div', { style: 'font-size:13px;margin-top:8px' },
      el('div', {}, el('b', {}, `${list.length} · `), what),
      el('div', {}, ...list.flatMap((d, i) => [i ? ', ' : '', el('a', { href: `#/devices/${d.id}`, title: d.site || '' }, d.name)])))),
    good.length ? el('div', { style: 'font-size:13px;margin-top:8px' }, el('span', { class: 'muted' }, t('Ready: ')),
      ...good.flatMap((d, i) => [i ? ', ' : '', el('a', { href: `#/devices/${d.id}`, title: d.logAt ? tf('its log was read at {t}', { t: when(d.logAt) }) : '' }, d.name)])) : null,
    setup || check || allow ? el('div', { class: 'btn-row', style: 'margin-top:8px;flex-wrap:wrap;gap:6px;align-items:center' }, setup, check, allow, said) : null);
}

function blockingCard(a, reload) {
  const card = el('div', { class: 'card', style: 'padding:12px 16px;margin-top:10px' },
    el('b', {}, t('Routers that block')),
    el('span', { class: 'muted', style: 'font-size:12px;margin-left:8px' }, tf('auto mode adds new addresses to their address-list {list}', { list: a.list })),
    a.blocking.length
      ? el('div', { style: 'margin-top:6px;font-size:13px' }, ...a.blocking.map((d) => el('div', {},
        el('a', { href: `#/devices/${d.id}` }, d.name), d.site ? el('span', { class: 'muted' }, ` · ${d.site}`) : null,
        d.why ? el('span', { style: 'color:var(--amber)' }, tf(' — cannot now: {why}', { why: te(d.why) })) : null)))
      : el('div', { class: 'muted', style: 'font-size:13px;margin:6px 0' }, t('None: auto mode would block nowhere.')),
    a.canChooseRouters && (!server.readOnly || a.blocking.length) ? el('div', { style: 'margin-top:8px' }, el('button', { class: 'btn ghost sm', onclick: () => chooseRouters(a, reload) }, t('Choose routers…'))) : null,
    el('div', { class: 'muted', style: 'font-size:12px;margin-top:8px' },
      t('Mayak never adds a firewall rule. For the list to drop anything, add a rule on each of these routers yourself, e.g.:')),
    el('pre', { class: 'mono', style: 'font-size:12px;white-space:pre-wrap;margin:4px 0 0' }, DROP_RULES.join('\n')));
  return card;
}

async function chooseRouters(a, reload) {
  const devices = await api.get('/api/devices');
  const now = new Set(a.blocking.map((d) => d.id));
  const why = (d) => {
    if (server.readOnly) return t('read-only installation'); // SPEC M16.6: a router can only be taken off
    if (!d.enabled) return 'disabled';
    if (d.method === 'snmp') return 'SNMP-only';
    if (['key-changed', 'other-device'].includes(d.status) || d.pending_identity) return t('identity in question');
    if (!d.write_allowed) return t('Mayak may not write to it (Devices → Writing to routers)');
    if (d.read_only && !d.hasWriteAccount) return t('read-only account: give it an account for changes');
    return '';
  };
  const boxes = devices.map((d) => ({ d, box: el('input', { type: 'checkbox', checked: now.has(d.id), disabled: !now.has(d.id) && why(d) !== '' }) }));
  const err = el('div', { class: 'err' });
  const box = el('div', { class: 'modal', style: 'width:620px' }, el('h3', {}, t('Routers that block login attackers')),
    el('p', { class: 'muted', style: 'font-size:13px' }, tf('In auto mode, a new offender is added to the address-list {list} of these routers, with a timeout of {h} h, by their account for changes (or the polling account if it may write).', { list: a.list, h: a.timeoutHours })),
    el('div', { style: 'max-height:360px;overflow:auto' }, ...boxes.map(({ d, box: b }) => el('label', { style: 'display:block;font-size:13px;margin:3px 0' }, b, ' ', d.name,
      why(d) && !now.has(d.id) ? el('span', { class: 'muted' }, ` — ${why(d)}`) : null))),
    err,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:10px' },
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
      el('button', { class: 'btn', onclick: save }, t('Save'))));
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  document.body.append(overlay);

  async function save() {
    const on = boxes.filter(({ d, box: b }) => b.checked && !now.has(d.id)).map(({ d }) => d);
    const off = boxes.filter(({ d, box: b }) => !b.checked && now.has(d.id)).map(({ d }) => d);
    if (!on.length && !off.length) { overlay.remove(); return; }
    if (on.length && !(await ask(tf('Let Mayak write to the address-list {list} of {routers} by itself (auto mode)?\n\nIt never adds a firewall rule: the drop rule is yours.', { list: a.list, routers: on.map((d) => d.name).join(', ') }), { yes: t('Allow'), danger: true }))) return;
    try {
      if (on.length) await api.post('/api/ids/routers', { deviceIds: on.map((d) => d.id), block: true, confirm: true });
      if (off.length) await api.post('/api/ids/routers', { deviceIds: off.map((d) => d.id), block: false });
      overlay.remove();
      reload();
    } catch (e) { err.textContent = e.message; }
  }
}

function whitelistCard(a, reload) {
  const cidr = el('input', { placeholder: t('203.0.113.0/24 or 2001:db8::1'), style: 'width:220px' });
  const note = el('input', { placeholder: t('note (optional)'), style: 'width:220px' });
  const add = async () => {
    try {
      await api.post('/api/ids/whitelist', { cidr: cidr.value, note: note.value });
      reload();
    } catch (e) { say(e.message); }
  };
  const remove = async (e) => {
    if (!(await ask(tf('Remove {cidr} from the whitelist? Failures from it are counted again.', { cidr: e.cidr }), { yes: t('Remove'), danger: true }))) return;
    try {
      await api.del(`/api/ids/whitelist/${e.id}`);
      reload();
    } catch (err) { say(err.message); }
  };
  return el('div', { class: 'card', style: 'padding:12px 16px;margin-top:10px' },
    el('b', {}, t('Whitelist')), el('span', { class: 'muted', style: 'font-size:12px;margin-left:8px' }, t('never counted, on every router')),
    a.whitelist.length
      ? el('table', { style: 'margin-top:6px' }, el('tbody', {}, ...a.whitelist.map((e) => el('tr', {},
        el('td', { class: 'mono' }, e.cidr), el('td', { class: 'muted' }, e.note || ''),
        el('td', {}, el('button', { class: 'btn ghost sm', onclick: () => remove(e) }, t('Remove')))))))
      : el('div', { class: 'muted', style: 'font-size:13px;margin:6px 0' }, t('Empty.')),
    el('div', { class: 'btn-row', style: 'margin-top:8px;gap:8px;flex-wrap:wrap' }, cidr, note, el('button', { class: 'btn sm', onclick: add }, t('Add'))),
    a.learned && a.learned.length ? el('div', { class: 'muted', style: 'font-size:12px;margin-top:8px' },
      tf('Mayak as the routers see it (from its own logins, never counted): {list}', { list: a.learned.join(', ') })) : null);
}

// ---- known vulnerabilities (M9.1) ---------------------------------------------------

function cveSection(v, reload) {
  const hit = v.cves.filter((c) => c.devices.length);
  const head = el('h2', { class: 'section' }, t('Known vulnerabilities (CVE) '),
    v.cves.length ? el('span', { class: 'chip' }, tf('Your routers affected: {n}', { n: hit.length })) : null,
    el('span', { class: 'muted', style: 'font-size:12px;font-weight:400;margin-left:10px' }, cveFeedLine(v.cveFeed)));
  if (!v.cves.length) {
    return [head, el('div', { class: 'card muted', style: 'padding:16px' },
      v.cveFeed.lastSync ? t('NVD lists no CVE for RouterOS 7 with known versions.')
        : v.cveFeed.enabled ? t('Not fetched yet: the first pull from NVD runs two minutes after the start (or now, with "Refresh feeds").')
          : t('The NVD feed is off (Settings → Security): the known vulnerabilities are not fetched.'))];
  }
  const sites = [...new Set(v.cves.flatMap((c) => c.devices.map((d) => d.site)).filter(Boolean))].sort();
  const sev = el('select', { onchange: (e) => { filter.severity = e.target.value; draw(); } },
    ...[['all', t('Every severity')], ['high', t('Critical and High')], ['CRITICAL', t('Critical')], ['HIGH', t('High')], ['MEDIUM', t('Medium')], ['LOW', t('Low and unscored')]]
      .map(([k, label]) => el('option', { value: k, selected: filter.severity === k }, label)));
  const site = el('select', { onchange: (e) => { filter.site = e.target.value; draw(); } },
    el('option', { value: '' }, t('Every site')), ...sites.map((s) => el('option', { value: s, selected: filter.site === s }, s)));
  const mine = el('input', { type: 'checkbox', checked: filter.mine, onchange: (e) => { filter.mine = e.target.checked; draw(); } });
  const q = el('input', { type: 'search', placeholder: t('CVE id or word'), value: filter.q, style: 'width:180px', oninput: (e) => { filter.q = e.target.value.trim().toLowerCase(); draw(); } });
  const tbody = el('tbody');
  const open = new Set();
  const draw = () => {
    const pick = v.cves.filter((c) => {
      const devices = c.devices.filter((d) => !filter.site || d.site === filter.site);
      if (filter.site && !devices.length) return false; // a site: what affects its routers
      if (filter.mine && !devices.length && !c.neighbours.length) return false; // those not in Mayak are yours too
      if (filter.severity === 'high' && !['CRITICAL', 'HIGH'].includes(c.severity)) return false;
      if (filter.severity === 'LOW' && !['LOW', 'NONE', ''].includes(c.severity)) return false;
      if (!['all', 'high', 'LOW'].includes(filter.severity) && c.severity !== filter.severity) return false;
      return !filter.q || c.id.toLowerCase().includes(filter.q) || c.description.toLowerCase().includes(filter.q);
    });
    clear(tbody).append(...(pick.length ? pick.flatMap((c) => {
      const devices = c.devices.filter((d) => !filter.site || d.site === filter.site);
      const row = el('tr', {},
        el('td', { class: 'mono', style: 'white-space:nowrap' }, nvdLink(c.id)),
        el('td', {}, severityPill(c.severity, c.score)),
        el('td', { style: 'font-size:13px' }, devices.length
          ? devices.slice(0, 6).flatMap((d, i) => [i ? ', ' : '', el('a', { href: `#/devices/${d.id}` }, d.name)]).concat(devices.length > 6 ? [tf(' and {n} more', { n: devices.length - 6 })] : [])
          : c.neighbours.length ? null : el('span', { class: 'muted' }, t('none of yours')),
          !filter.site && c.neighbours.length
            ? el('span', { class: 'muted', style: 'font-size:12px', title: c.neighbours.map((n) => n.identity || n.address).join(', ') },
              `${devices.length ? ' + ' : ''}${tf('{n} not in Mayak', { n: c.neighbours.length })}`) : null),
        el('td', { class: 'mono', style: 'font-size:12px' }, c.rangeText.join('; ')),
        el('td', { style: 'font-size:12px;white-space:nowrap' }, (c.published || '').slice(0, 10)),
        el('td', { style: 'white-space:nowrap' }, el('button', { class: 'btn ghost sm', onclick: () => { open.has(c.id) ? open.delete(c.id) : open.add(c.id); draw(); } }, open.has(c.id) ? t('Hide') : t('Details')),
          devices.length ? [' ', ackButton({ kind: 'cve', deviceIds: devices.map((d) => d.id), ref: c.id, what: tf('{id} on {where}', { id: c.id, where: devices.length === 1 ? devices[0].name : tn(devices.length, 'router', 'routers') }) }, reload)] : null));
      if (!open.has(c.id)) return [row];
      return [row, el('tr', {}, el('td', { colspan: 6, style: 'background:var(--bg-hover);font-size:13px' },
        el('div', { style: 'white-space:pre-line' }, c.description),
        el('div', { class: 'muted', style: 'font-size:12px;margin-top:6px' },
          c.cvss ? `CVSS ${c.cvss} ${c.vector} — ${c.scoreBy === 'nvd@nist.gov' ? t('scored by NVD') : tf('scored by the reporter ({by}); NVD has not scored it', { by: c.scoreBy })}` : t('Not scored yet.'),
          ` · ${tf('modified {t}', { t: (c.modified || '').slice(0, 10) })}`),
        devices.length > 6 ? el('div', { style: 'margin-top:6px' }, t('Routers: '), ...devices.flatMap((d, i) => [i ? ', ' : '', el('a', { href: `#/devices/${d.id}` }, d.name), ` (${d.installed})`])) : null,
        c.refs.length ? el('div', { style: 'margin-top:6px' }, ...c.refs.map((u) => el('div', { class: 'mono', style: 'font-size:12px' },
          el('a', { href: u, target: '_blank', rel: 'noopener noreferrer' }, u)))) : null))];
    }) : [el('tr', {}, el('td', { colspan: 6, class: 'muted' }, filter.mine ? t('No CVE of this kind affects your routers.') : t('No CVE of this kind.')))]));
  };
  draw();
  return [head,
    el('div', { class: 'btn-row', style: 'margin-bottom:8px;gap:12px;flex-wrap:wrap;align-items:center' },
      sev, site, el('label', { style: 'font-size:13px' }, mine, t(' only those affecting my routers')), q),
    el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...['CVE', t('Severity'), t('Routers'), t('Affected RouterOS versions'), t('Published'), ''].map((h) => el('th', {}, t(h))))), tbody)),
    el('p', { class: 'muted', style: 'font-size:12px;margin-top:10px' },
      t('From NVD (nvd.nist.gov), once a day: the CVEs listed for MikroTik RouterOS, matched to the RouterOS 7 version each router runs. '),
      t('The severity is NVD\'s own CVSS score (3.1, else 3.0, else 2.0); without one, the reporter\'s. '),
      t('A CVE whose versions NVD does not state is not matched, and RouterOS 6 is not supported. For information only: an upgrade past the affected ranges is the fix. '),
      t('The webhook event cve.new tells of a new one that affects your routers.'))];
}

// Routers that are no device here but neighbours of yours (SPEC M16.9): the
// version their neighbour table entry reports is all that is known of them,
// so it is matched to the CVEs too — or their state would be lost.
function unmanagedSection(list, canAdd) {
  if (!list.length) return [];
  return [el('h2', { class: 'section' }, tf('Routers not in Mayak with known CVEs ({n})', { n: list.length })),
    el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Router'), t('Address'), t('RouterOS'), t('Worst'), 'CVEs', t('Seen by')].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...list.map((u) => el('tr', {},
        el('td', { class: 'name' }, u.identity || '–', u.board ? el('span', { class: 'muted', style: 'font-size:12px;margin-left:6px' }, u.board) : null),
        el('td', { class: 'mono' }, u.address || '–',
          u.fromArp ? el('span', { class: 'muted', style: 'font-size:11px;margin-left:6px', title: t('From the ARP table of the router that sees it') }, 'ARP') : null),
        el('td', {}, u.installed),
        el('td', {}, severityPill(u.cves[0].severity, u.cves[0].score)),
        el('td', { style: 'font-size:12px' }, ...u.cves.flatMap((c, i) => [i ? ', ' : '', nvdLink(c.id)])),
        el('td', { style: 'font-size:13px' }, u.seenBy.join(', '))))))),
    el('p', { class: 'muted', style: 'font-size:12px;margin-top:10px' },
      t('MikroTik neighbours (MNDP, CDP, LLDP) of your routers that are no device here, by the RouterOS version they report about themselves. '),
      t('Nothing is asked of them; the version is what they announce, and it is matched like that of your routers. '),
      canAdd ? [t('Add them on '), el('a', { href: '#/scan' }, t('Scan Network')), t(' to watch them.')] : t('An admin can add them on Scan Network.'))];
}

function cveFeedLine(f) {
  const last = f.lastSync ? tf('fetched {t}', { t: when(f.lastSync) }) : t('not fetched yet');
  if (!f.enabled) return `${t('NVD feed off')}${f.lastSync ? `; ${tf('last {t}', { t: last })}` : ''}`;
  return `${last}${f.error ? ` · ${tf('last try: {err}', { err: f.error })}` : ''}`;
}

// ---- the vendor patch gap (M9.2) ----------------------------------------------------

function gapSection(v, reload) {
  const out = [el('h2', { class: 'section' }, t('Security fixes not installed'),
    el('span', { class: 'muted', style: 'font-size:12px;font-weight:400;margin-left:10px' }, feedLine(v.feed)))];
  if (!v.patchGap.length) {
    out.push(el('div', { class: 'card muted', style: 'padding:16px' },
      v.feed.lastScan
        ? t('No router misses a security fix released in its branch — as far as the release notes fetched so far tell.')
        : v.feed.enabled
          ? t("Not checked yet: the release notes of the branches in use are read with the first check of MikroTik's versions, a minute after the start.")
          : t('The MikroTik version feed is off (Settings → Updates): no release notes are fetched, so the gap is unknown.')));
  } else {
    const open = new Set();
    const tbody = el('tbody');
    const draw = () => {
      clear(tbody).append(...v.patchGap.flatMap((g) => {
        const lines = g.fixes.reduce((s, f) => s + f.lines.length, 0);
        const row = el('tr', {},
          el('td', { class: 'name' }, el('a', { href: `#/devices/${g.id}` }, g.name)),
          el('td', {}, g.site || '–'),
          el('td', { class: 'mono' }, g.installed),
          el('td', {}, ...g.fixes.map((f) => el('span', { class: 'pill', style: 'background:rgba(210,153,34,.14);color:var(--amber)', title: `${tf('{n} security line(s)', { n: f.lines.length })}${f.editedAt ? t(' · notes edited after release') : ''}` },
            f.version, f.editedAt ? ' ✎' : ''))),
          el('td', { style: 'white-space:nowrap' }, el('button', { class: 'btn ghost sm', onclick: () => { open.has(g.id) ? open.delete(g.id) : open.add(g.id); draw(); } },
            open.has(g.id) ? t('Hide') : tn(lines, 'line', 'lines')), ' ',
            ackButton({ kind: 'patch-gap', deviceIds: [g.id], what: tf('{name} runs {v}', { name: g.name, v: g.installed }), release: true }, reload)));
        if (!open.has(g.id)) return [row];
        return [row, el('tr', {}, el('td', { colspan: 5, style: 'background:var(--bg-hover)' }, ...g.fixes.map(fixBlock)))];
      }));
    };
    draw();
    out.push(el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Router'), t('Site'), t('Runs'), t('Newer in its branch, with security fixes'), ''].map((h) => el('th', {}, t(h))))), tbody)));
  }
  out.push(el('p', { class: 'muted', style: 'font-size:12px;margin-top:10px' },
    t('A security fix: a line of MikroTik\'s release notes with a CVE id or a security word (vulnerability, exploit, denial of service, privilege escalation, …), or such a notice above the list. '),
    t('Only the router\'s own branch counts: a fix in 7.24 says nothing about 7.23, which may get its own. '),
    t('The notes of the newer versions are fetched again at every check (every 6 hours), so a changelog edited after release is noticed — marked ✎. '),
    t('The webhook event security.patch tells of a new one.')));
  return out;
}

function feedLine(feed) {
  if (!feed.enabled) return feed.lastScan ? tf('version feed off; last checked {t}', { t: when(feed.lastScan) }) : t('version feed off');
  return `${feed.lastScan ? tf('checked {t}', { t: when(feed.lastScan) }) : t('not checked yet')}${feed.error ? ` · ${tf('last check: {err}', { err: feed.error })}` : ''}`;
}

// fixBlock: one version's security lines; when MikroTik edited its notes
// after they were first fetched, the lines that are new or changed since are
// marked and the first text's lines that changed are shown under it (M17.9).
function fixBlock(f) {
  const line = (l, old) => el('li', { style: old ? 'color:var(--text-dim);text-decoration:line-through' : '' },
    el('span', { class: 'mono', style: 'color:var(--text-dim)' }, l.component === 'notice' ? t('notice') : l.component), ' — ', l.text,
    ...l.cves.map((c) => nvdLink(c, { class: 'pill', style: 'margin-left:6px' })),
    !old && l.edited ? el('span', { class: 'pill', style: 'margin-left:6px;background:rgba(210,153,34,.14);color:var(--amber)', title: tf('Not in the notes as first fetched {t}', { t: when(f.firstSeen) }) }, tf('✎ since {t}', { t: when(f.editedAt) })) : null);
  return el('div', { style: 'margin:6px 0 10px' },
    el('div', {}, el('b', { class: 'mono' }, f.version), el('span', { class: 'muted', style: 'margin-left:8px;font-size:12px' }, f.date || ''),
      f.editedAt ? el('span', { class: 'pill', style: 'margin-left:8px', title: t('MikroTik changed these notes after they were first fetched') }, tf('✎ notes edited {t}', { t: when(f.editedAt) })) : null),
    el('ul', { style: 'margin:4px 0 0 18px;font-size:13px' }, ...f.lines.map((l) => line(l, false))),
    f.before && f.before.length ? el('div', { style: 'margin:6px 0 0 18px;font-size:12px' },
      el('div', { class: 'muted' }, tf('As first fetched {t}, since changed or removed:', { t: when(f.firstSeen) })),
      el('ul', { style: 'margin:2px 0 0 18px;font-size:13px' }, ...f.before.map((l) => line(l, true)))) : null);
}

// countryName: "Ukraine" / "Украина" for "UA", in the page's language (the
// browser knows the names); the code itself when it does not.
function countryName(code) {
  try { return `${new Intl.DisplayNames([getLang()], { type: 'region' }).of(code)} (${code})`; } catch { return code; }
}
