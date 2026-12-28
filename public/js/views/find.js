import { t, te, tf } from '../i18n.js';
// Where is it (queue 74): a MAC address, an address or a name looked for over
// the routers the user sees. The server reads the routers' tables and
// compares; the likeliest place comes first.
import { api } from '../api.js';
import { el, clear } from '../util.js';

const OPERATORS = ['operator', 'admin', 'superadmin'];

const at = (s) => el('a', { href: `#/devices/${s.deviceId}` }, s.device);
const behind = (b) => (b.deviceId ? el('a', { href: `#/devices/${b.deviceId}` }, b.name) : b.name);

// one sighting in words
function place(s) {
  const site = s.site ? el('span', { class: 'muted' }, ` · ${s.site}`) : '';
  const vlans = s.vlans?.length ? `, VLAN ${s.vlans.join(', ')}` : '';
  switch (s.kind) {
    case 'wifi': return [t('Wi-Fi'), ' ', el('span', { class: 'mono' }, s.interface), s.ssid ? ` («${s.ssid}»)` : '', ' · ', at(s), site,
      s.signal == null ? '' : el('span', { class: 'muted' }, ` · ${s.signal} dBm`)];
    case 'port': return [t('port'), ' ', el('span', { class: 'mono' }, s.interface), ' · ', at(s), site, vlans,
      ...(s.behind ? [el('span', { class: 'muted' }, ' · ', t('behind'), ' '), behind(s.behind)] : []),
      s.others > 0 ? el('span', { class: 'muted' }, ` · ${tf('other devices on this port: {n}', { n: s.others })}`) : ''];
    case 'neighbor': return [t('neighbour on'), ' ', el('span', { class: 'mono' }, s.interface), ' · ', at(s), site];
    case 'arp': return ['ARP ', el('span', { class: 'mono' }, `${s.address} (${s.interface})`), ' · ', at(s), site, s.status ? el('span', { class: 'muted' }, ` · ${s.status}`) : ''];
    default: return [t('DHCP lease'), ' ', el('span', { class: 'mono' }, s.address || ''), ' · ', at(s), site, s.status ? el('span', { class: 'muted' }, ` · ${s.status}`) : '',
      s.comment ? el('span', { class: 'muted' }, ` · ${s.comment}`) : ''];
  }
}

function card(r) {
  const rest = r.found ? r.seen.slice(1) : r.seen;
  return el('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:12px' },
    el('div', { style: 'display:flex;flex-wrap:wrap;gap:4px 14px;align-items:baseline' },
      el('b', {}, r.names.join(', ') || r.addresses[0] || r.mac), el('span', { class: 'mono' }, r.mac),
      r.addresses.length ? el('span', { class: 'mono muted' }, r.addresses.join(', ')) : null,
      r.own ? el('span', {}, t('this is the router itself: '), behind(r.own)) : null),
    r.found ? el('div', { style: 'margin-top:8px;font-size:15px' }, '📍 ', ...place(r.seen[0]))
      : el('div', { style: 'margin-top:8px;color:var(--amber)' }, r.seen.some((s) => s.kind === 'port' || s.kind === 'arp') ? t('The place itself is not known, only the way to it:') : t('Named by a lease or a neighbour, but not seen anywhere now.')),
    rest.length ? el('details', { open: r.found ? null : '', style: 'margin-top:8px;font-size:13px' },
      el('summary', { class: 'muted' }, r.found ? tf('Seen in more places: {n}', { n: rest.length }) : tf('Seen in places: {n}', { n: rest.length })),
      ...rest.map((s) => el('div', { style: 'margin:4px 0 0 14px' }, ...place(s)))) : null);
}

const skipped = (title, list) => (list.length ? el('details', { style: 'margin-top:6px;font-size:13px' },
  el('summary', { class: 'muted' }, `${title}: ${list.length}`),
  ...list.map((s) => el('div', { style: 'margin:3px 0 0 14px' }, el('a', { href: `#/devices/${s.deviceId}` }, s.device), el('span', { class: 'muted' }, ` · ${te(s.why)}`)))) : null);

// lookFor: the page opens with this text and asks at once (the quick jump,
// queue 112). Not from the address of the page: a link must not make every
// router be asked.
let wanted = '';
export const lookFor = (text) => { wanted = text; };

export async function renderFind(root) {
  const first = wanted;
  wanted = '';
  clear(root).append(el('div', { class: 'page-head' }, el('h1', {}, t('Where is it'))),
    el('div', { class: 'muted', style: 'margin-bottom:12px' },
      t('A phone, a printer, a computer: type its MAC address (or a part of it), its address or its name. Mayak asks every router for its DHCP leases, ARP and bridge tables, only reads, and shows the port or the access point. Nothing is kept.')));
  if (!OPERATORS.includes((api.user() || {}).role)) {
    root.append(el('div', { class: 'card muted', style: 'padding:14px' }, t('Operators and up search the network: each search is a request to every router.')));
    return;
  }
  const sites = await api.get('/api/sites').catch(() => []);
  const text = el('input', { placeholder: t('00:11:22:33:44:55, 192.168.1.20 or a name'), maxlength: '64', style: 'max-width:340px', 'aria-label': t('What to look for'), autofocus: '' });
  const site = el('select', { 'aria-label': t('Site'), style: 'max-width:220px' }, el('option', { value: '' }, t('Every site')), ...sites.map((s) => el('option', { value: String(s.id) }, s.name)));
  const go = el('button', { class: 'btn', type: 'submit' }, t('Find'));
  const holder = el('div');
  const search = async (e) => {
    e.preventDefault();
    if (text.value.trim().length < 3) { clear(holder).append(el('div', { class: 'err' }, t('At least 3 characters.'))); return; }
    go.disabled = true;
    clear(holder).append(el('div', { class: 'spinner' }, t('Asking the routers…')));
    try {
      const r = await api.get(`/api/find?${new URLSearchParams({ q: text.value.trim(), ...(site.value ? { site: site.value } : {}) })}`);
      clear(holder).append(...(r.results.length ? r.results.map(card) : [el('div', { class: 'card', style: 'padding:14px' }, t('Not seen on any router that answered.'))]));
      const notes = [r.more ? el('div', { style: 'color:var(--amber)' }, t('Too many matches: only the first 50 are shown. Type more of it.')) : null,
        el('div', { class: 'muted', style: 'font-size:13px' }, tf('Routers asked: {n}. Wi-Fi clients and neighbours are as of the last poll.', { n: r.asked })),
        skipped(t('Read only in part'), r.partly), skipped(t('Not asked'), r.skipped)];
      holder.append(...notes.filter((x) => x !== null));
    } catch (err) { clear(holder).append(el('div', { class: 'err' }, err.message)); }
    go.disabled = false;
  };
  const form = el('form', { class: 'toolbar', onsubmit: search }, text, site, go);
  root.append(form, holder);
  text.focus();
  if (first) { text.value = first; form.requestSubmit(); }
}
