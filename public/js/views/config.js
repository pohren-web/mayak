import { t, te, tf } from '../i18n.js';
// Configuration of a device, read on demand (SPEC M17.1, M17.7): one tab per
// area; a tab asks the router when it is opened (answered again from memory
// for 30 s, "Read again" asks now). Only reads; secrets never reach here.
import { api } from '../api.js';
import { el, clear, fmtDate, duration } from '../util.js';
import { confirmAction } from './runas.js';
import { askText } from '../dialog.js';
import { bytes } from './uplinks.js';
import { addWGClient } from './wg-client.js';
import { editLease, editPeer } from './config-edit.js';

const AREAS = {
  dhcp: 'DHCP', ipsec: 'IPsec', wireguard: 'WireGuard', firewall: t('Firewall'), 'address-lists': t('Address lists'),
  routes: t('Routes & DNS'), bridge: t('Bridge'), 'interface-lists': t('Interface lists'),
};

// the columns each table shows first, in order; the rest stay searchable
const COLUMNS = {
  Leases: ['address', 'mac-address', 'host-name', 'comment', 'server', 'status', 'dynamic', 'expires-after'],
  Servers: ['name', 'interface', 'address-pool', 'lease-time', 'disabled'],
  Pools: ['name', 'ranges', 'used', 'size', 'next-pool'],
  Peers: ['name', 'interface', 'address', 'endpoint-address', 'endpoint-port', 'allowed-address', 'last-handshake', 'rx', 'tx', 'exchange-mode', 'profile', 'public-key', 'disabled', 'comment'],
  'Active peers': ['remote-address', 'state', 'uptime', 'rx-bytes', 'tx-bytes'],
  Policies: ['peer', 'src-address', 'dst-address', 'tunnel', 'action', 'ph2-state', 'disabled', 'comment'],
  Filter: ['chain', 'action', 'protocol', 'src-address', 'dst-address', 'src-address-list', 'dst-address-list', 'in-interface', 'in-interface-list', 'out-interface-list', 'dst-port', 'connection-state', 'bytes', 'packets', 'disabled', 'comment'],
  NAT: ['chain', 'action', 'protocol', 'src-address', 'dst-address', 'dst-port', 'in-interface', 'out-interface', 'out-interface-list', 'to-addresses', 'to-ports', 'bytes', 'packets', 'disabled', 'comment'],
  Mangle: ['chain', 'action', 'protocol', 'src-address', 'dst-address', 'new-routing-mark', 'new-connection-mark', 'passthrough', 'bytes', 'packets', 'disabled', 'comment'],
  Raw: ['chain', 'action', 'protocol', 'src-address', 'src-address-list', 'dst-address', 'in-interface', 'bytes', 'packets', 'disabled', 'comment'],
  'Address lists': ['list', 'address', 'dynamic', 'timeout', 'creation-time', 'disabled', 'comment'],
  Routes: ['dst-address', 'gateway', 'distance', 'routing-table', 'active', 'static', 'connect', 'disabled', 'comment'],
  'Routing tables': ['name', 'fib', 'comment'],
  'Static DNS': ['name', 'regexp', 'address', 'cname', 'type', 'ttl', 'disabled', 'comment'],
  Hosts: ['mac-address', 'on-interface', 'bridge', 'vid', 'local', 'dhcp-name'],
  Ports: ['interface', 'bridge', 'role', 'status', 'pvid', 'edge', 'disabled', 'comment'],
  Lists: ['name', 'members', 'include', 'exclude', 'firewall-rules', 'comment'],
  Members: ['list', 'interface', 'disabled', 'comment'],
  'By interface': ['interface', 'lists'],
};
const BYTES = new Set(['bytes', 'rx', 'tx', 'rx-bytes', 'tx-bytes']);

function cell(k, v) {
  if (v === undefined || v === '') return '';
  if (BYTES.has(k) && /^\d+$/.test(v)) return bytes(Number(v));
  return v;
}

function table(tb, extra, opts) {
  const head = el('h3', { class: 'muted', style: 'margin:14px 0 6px;font-size:13px' }, `${t(tb.name)} (${tb.total >= 0 ? tb.total : tb.rows.length})`,
    tb.note ? el('span', { style: 'font-weight:400;margin-left:8px' }, `· ${te(tb.note)}`) : null);
  if (tb.error) return [head, el('div', { class: 'card muted', style: 'padding:10px 14px' }, tf('Not read: {err}', { err: te(tb.error) }))];
  const warn = tb.warning ? el('div', { class: 'card', style: 'padding:10px 14px;margin-bottom:6px;border-left:3px solid var(--amber)' }, '⚠ ', te(tb.warning)) : null;
  let rows = tb.rows;
  if (opts.q) rows = rows.filter((r) => Object.values(r).some((v) => String(v).toLowerCase().includes(opts.q)));
  if (opts.hits && ['Filter', 'NAT', 'Mangle', 'Raw'].includes(tb.name)) rows = rows.filter((r) => r.packets !== '0');
  if (!rows.length) return [head, warn, el('div', { class: 'card muted', style: 'padding:10px 14px' }, tb.rows.length ? t('None matches.') : t('None.'))];
  const present = new Set(rows.flatMap((r) => Object.keys(r)));
  const cols = (COLUMNS[tb.name] || [...present].filter((k) => k !== '.id')).filter((c) => present.has(c));
  return [head, warn, el('div', { class: 'card', style: 'overflow:auto' }, el('table', {},
    el('thead', {}, el('tr', {}, ...(extra ? [el('th', {}, t('#'))] : []), ...cols.map((c) => el('th', {}, c)), ...(opts.row?.[tb.name] ? [el('th', { class: 'row-act' })] : []))),
    el('tbody', {}, ...rows.map((r) => el('tr', { style: r.disabled === 'true' ? 'opacity:.5' : '' },
      ...(extra ? [el('td', { class: 'muted' }, String(tb.rows.indexOf(r)))] : []),
      ...cols.map((c) => el('td', { class: ['comment', 'host-name', 'name'].includes(c) ? '' : 'mono', style: 'font-size:12px' }, cell(c, r[c]))),
      ...(opts.row?.[tb.name] ? [el('td', { class: 'row-act' }, opts.row[tb.name](r))] : []))))))];
}

// Static leases (queue 127): pin the one a client has, or add one. The router
// looks itself whether the address is free, in the same script that writes.
async function staticLease(d, { address, mac, server, comment }, pin, done) {
  const quote = (s) => `"${s.replace(/[\\"$?]/g, '\\$&')}"`;
  const ok = await confirmAction({
    title: pin ? tf('Make the lease of {address} static?', { address }) : tf('Add a static lease on {name}?', { name: d.name }),
    submit: pin ? t('Make static') : t('Add'), readOnly: d.read_only && !d.hasWriteAccount,
    command: pin ? `/ip dhcp-server lease make-static [find where address=${address} and mac-address="${mac}"]${comment ? `\n/ip dhcp-server lease set [find where address=${address}] comment=${quote(comment)}` : ''}`
      : `/ip dhcp-server lease add address=${address} mac-address=${mac} server=${quote(server)}${comment ? ` comment=${quote(comment)}` : ''}`,
    text: pin ? tf('{mac} then always gets {address}.', { mac, address })
      : tf('{mac} gets {address} the next time it asks. Before that the router checks that the address is of this server\'s network and that nobody else has it, and pings it.', { mac, address }),
    run: (runAs) => api.post(`/api/devices/${d.id}/dhcp-leases`, { address, mac, server, comment, pin, confirm: true, runAs }),
  });
  if (ok) done();
}

// ipsecTree (SPEC M4.6): each peer with the state of its phase 1 (the
// active peer at its address) and its policies, "N of M established"; the
// policies of no known peer last. Built from the three tables as read.
function ipsecTree(tables) {
  const by = Object.fromEntries(tables.map((t) => [t.name, t.error ? null : t.rows]));
  const peers = by.Peers; const active = by[t('Active peers')] || []; const policies = by.Policies;
  if (!peers || !policies || (!peers.length && !policies.length)) return [];
  const host = (a) => (a || '').split('/')[0];
  const ok = (p) => p['ph2-state'] === 'established';
  const badge = (good, text) => el('span', { class: `badge ${good ? 'online' : 'offline'}` }, el('span', { class: 'dot' }), text);
  const names = new Set(peers.map((p) => p.name));
  const groups = peers.map((p) => {
    const a = active.find((x) => (x.peer && x.peer === p.name) || (host(x['remote-address']) && host(x['remote-address']) === host(p.address)));
    return { title: p.name || host(p.address), sub: [p.address, p['exchange-mode']].filter(Boolean).join(' · '), disabled: p.disabled === 'true',
      phase1: a ? badge(a.state === 'established', `${tf('phase 1 {state}', { state: a.state || t('unknown') })}${a.uptime ? ` · ${duration(a.uptime)}` : ''}`) : badge(false, t('not connected')),
      pols: policies.filter((x) => x.peer === p.name) };
  });
  const orphans = policies.filter((x) => !names.has(x.peer) && x.dynamic !== 'true' && x.template !== 'true');
  if (orphans.length) groups.push({ title: t('Without a known peer'), sub: '', phase1: null, pols: orphans });
  return [el('h3', { class: 'muted', style: 'margin:14px 0 6px;font-size:13px' }, t('Tunnels: peer → policies')),
    el('div', { class: 'card', style: 'padding:6px 14px' }, ...groups.map((g) => {
      const n = g.pols.filter(ok).length;
      return el('div', { style: `padding:8px 0;border-bottom:1px solid var(--border);${g.disabled ? 'opacity:.5' : ''}` },
        el('div', { style: 'display:flex;gap:10px;align-items:center;flex-wrap:wrap' },
          el('b', {}, g.title), g.sub ? el('span', { class: 'muted mono', style: 'font-size:12px' }, g.sub) : null, g.phase1,
          g.pols.length ? el('span', { style: `margin-left:auto;font-size:13px;color:${n === g.pols.length ? 'var(--green)' : n ? 'var(--amber)' : 'var(--red)'}` },
            tf('{n} of {m} established', { n, m: g.pols.length })) : el('span', { class: 'muted', style: 'margin-left:auto;font-size:13px' }, t('no policies'))),
        ...g.pols.map((x) => el('div', { class: 'mono', style: `font-size:12px;margin:4px 0 0 18px;${x.disabled === 'true' ? 'opacity:.5' : ''}` },
          '└ ', `${x['src-address'] || '?'} → ${x['dst-address'] || '?'}`, ' ',
          el('span', { style: `color:${ok(x) ? 'var(--green)' : 'var(--red)'}` }, x['ph2-state'] || (x.action === 'encrypt' ? t('no state') : x.action || '')))));
    }))];
}

// configSection: the tabs; it reads nothing until a tab is opened. Only the
// areas the device has (d.configAreas: WireGuard and Bridge need an
// interface of their own); a tab read empty is dimmed and says "none".
export function configSection(d, canCommand = false) {
  const canAsk = ['operator', 'admin', 'superadmin'].includes((api.user() || {}).role) && !(api.user() || {}).apiKey && d.enabled && d.method !== 'snmp'; // a command to paste changes nothing
  const holder = el('div', {});
  const tabs = el('div', { class: 'chart-tabs' });
  const body = el('div', {});
  const opts = { area: '', q: '', hits: false, row: null };
  if (canCommand) {
    const change = (go) => el('button', { class: 'btn ghost sm', onclick: go }, t('Change…'));
    opts.row = {
      Leases: (r) => (!r['mac-address'] || !/^[\d.]+$/.test(r.address || '') ? null // a lease by a client id or from a pool is not for here
        : r.dynamic === 'true' ? el('button', { class: 'btn ghost sm', onclick: () => pinLease(r) }, t('Make static…')) : change(() => editLease(d, r, () => open('dhcp', true)))),
      Peers: (r) => (r['public-key'] && r.dynamic !== 'true' ? change(() => editPeer(d, r, () => open('wireguard', true))) : null), // IPsec peers have no public key
    };
  }
  let last = null;
  const search = el('input', { type: 'search', placeholder: t('Search'), style: 'width:200px', oninput: (e) => { opts.q = e.target.value.trim().toLowerCase(); draw(); } });
  const hits = el('label', { class: 'check-inline', style: 'display:none' }, el('input', { type: 'checkbox', onchange: (e) => { opts.hits = e.target.checked; draw(); } }), t('hide rules without hits'));
  const again = el('button', { class: 'btn ghost sm', style: 'display:none', onclick: () => open(opts.area, true) }, t('Read again'));
  const when = el('span', { class: 'muted', style: 'font-size:12px' });
  const pinLease = async (r) => {
    const v = await askText(tf('{address} for {name}', { address: r.address, name: r['host-name'] || r['mac-address'] }), [{ optional: true, label: t('Comment (optional)'), value: r.comment || '' }], { yes: t('Continue') });
    if (v) staticLease(d, { address: r.address, mac: r['mac-address'], server: r.server, comment: v[0] }, true, () => open('dhcp', true));
  };
  const addLease = async () => {
    const servers = last.tables.find((x) => x.name === 'Servers')?.rows || [];
    const v = await askText(tf('A static lease on {name}', { name: d.name }), [{ label: t('Address') }, { label: 'MAC' },
      { label: t('DHCP server'), value: servers.find((x) => x.disabled !== 'true')?.name || '' }, { optional: true, label: t('Comment (optional)') }], { yes: t('Continue') });
    if (v) staticLease(d, { address: v[0].trim(), mac: v[1].trim(), server: v[2].trim(), comment: v[3].trim() }, false, () => open('dhcp', true));
  };
  const draw = () => {
    if (!last) return;
    clear(body).append(...(opts.area === 'dhcp' && canCommand ? [el('button', { class: 'btn ghost sm', style: 'margin-top:10px', onclick: addLease }, t('Add a static lease…'))] : []),
      ...(opts.area === 'wireguard' && canAsk ? [el('button', { class: 'btn ghost sm', style: 'margin-top:10px', onclick: () => addWGClient(d, () => open('wireguard', true), { command: !canCommand }) }, t('Add a client…'))] : []),
      ...(opts.area === 'bridge' ? [el('a', { class: 'btn ghost sm', style: 'margin-top:10px;display:inline-block', href: `#/vlans/${d.id}`, title: t('What VLANs the bridges have, and what a change would come to; only to look at') }, t('VLANs…'))] : []),
      ...(opts.area === 'ipsec' && !opts.q ? ipsecTree(last.tables) : []),
      ...last.tables.flatMap((t) => table(t, opts.area === 'firewall', opts)).filter(Boolean)); // no "null" for a table without a warning
  };
  const open = async (area, fresh = false) => {
    opts.area = area;
    [...tabs.children].forEach((b) => b.classList.toggle('active', b.dataset.area === area));
    hits.style.display = area === 'firewall' ? '' : 'none';
    again.style.display = '';
    clear(body).append(el('div', { class: 'spinner', style: 'padding:16px' }, t('Asking the router…')));
    try {
      last = await api.get(`/api/devices/${d.id}/config/${area}${fresh ? '?fresh=1' : ''}`);
      when.textContent = tf('read {t}', { t: fmtDate(last.readAt) });
      const empty = last.tables.every((t) => !t.error && (t.total >= 0 ? t.total : t.rows.length) === 0);
      const tab = [...tabs.children].find((b) => b.dataset.area === area);
      tab.style.opacity = empty ? '.55' : '';
      tab.title = empty ? t('Read: none on this device') : '';
      draw();
    } catch (e) { last = null; when.textContent = ''; clear(body).append(el('div', { class: 'card err', style: 'padding:12px' }, e.message)); }
  };
  const shown = d.configAreas || Object.keys(AREAS);
  tabs.append(...Object.entries(AREAS).filter(([k]) => shown.includes(k)).map(([k, label]) => el('button', { 'data-area': k, onclick: () => open(k) }, label)));
  holder.append(el('h2', { class: 'section', 'data-sec': 'config' }, t('Configuration'),
    el('span', { class: 'muted', style: 'font-size:12px;font-weight:400;margin-left:10px' }, t('read from the router when a tab is opened'))),
  el('div', { style: 'display:flex;gap:10px;flex-wrap:wrap;align-items:center' }, tabs, search, hits, again, when), body);
  return holder;
}
