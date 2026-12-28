import { t, tf } from '../i18n.js';
// The WireGuard and IPsec tunnels of the whole fleet (queue 71, SPEC M4.6,
// M4.7): what works, since when, when each last went down; which are watched
// is chosen for several at once (a setting of Mayak, nothing on a router).
import { api } from '../api.js';
import { el, clear } from '../util.js';
import { tunnelState } from './router-state.js';

const when = (ms) => new Date(ms).toLocaleString();
const key = (x) => `${x.deviceId} ${x.id}`;

export async function renderTunnels(root) {
  clear(root).append(el('div', { class: 'spinner' }, t('Loading…')));
  let rows = await api.get('/api/tunnels');
  const canPick = ['admin', 'superadmin'].includes((api.user() || {}).role);
  const picked = new Set();
  const err = el('div', { class: 'err' });
  const holder = el('div', {});

  const sites = new Map(rows.map((r) => [String(r.siteId ?? 0), r.site ?? t('No site')]));
  const search = el('input', { placeholder: t('Search router, tunnel, network…'), style: 'max-width:260px', oninput: () => draw() });
  const pick = (label, options) => el('select', { 'aria-label': label, style: 'max-width:200px', onchange: () => draw() }, ...options.map(([v, text]) => el('option', { value: v }, text)));
  const site = pick(t('Site'), [['', t('Every site')], ...[...sites].sort((a, b) => a[1].localeCompare(b[1]))]);
  const show = pick(t('State'), [['', t('Every tunnel')], ['down', t('Down')], ['up', t('Up')], ['watched', t('Watched')], ['unwatched', t('Not watched')]]);
  const kind = pick(t('Kind'), [['', t('Every kind')], ['wireguard', 'WireGuard'], ['ipsec', 'IPsec']]);

  const shown = () => {
    const q = search.value.trim().toLowerCase();
    return rows.filter((r) => (!site.value || String(r.siteId ?? 0) === site.value) && (!kind.value || r.kind === kind.value)
      && ({ '': true, down: !r.up && !r.gone, up: r.up, watched: r.watched, unwatched: !r.watched })[show.value]
      && (!q || `${r.device} ${r.name} ${r.detail}`.toLowerCase().includes(q)))
      // what is watched and down first, then the other watched ones
      .sort((a, b) => Number(b.watched && !b.up) - Number(a.watched && !a.up) || Number(b.watched) - Number(a.watched) || a.device.localeCompare(b.device) || a.name.localeCompare(b.name));
  };
  const watch = async (on) => {
    err.textContent = '';
    try {
      rows = await api.post('/api/tunnels/watch', { watch: on, tunnels: rows.filter((r) => picked.has(key(r)) && r.watched !== on).map((r) => ({ deviceId: r.deviceId, id: r.id })) });
      picked.clear(); draw();
    } catch (e) { err.textContent = e.message; }
  };
  const start = el('button', { class: 'btn', onclick: () => watch(true) }, t('Watch'));
  const stop = el('button', { class: 'btn ghost', onclick: () => watch(false) }, t('Stop watching'));
  const count = el('span', { class: 'muted', style: 'font-size:13px' });
  const buttons = () => {
    const list = rows.filter((r) => picked.has(key(r)));
    start.disabled = !list.some((r) => !r.watched);
    stop.disabled = !list.some((r) => r.watched);
    count.textContent = list.length ? tf('ticked: {n}', { n: list.length }) : '';
  };

  function draw() {
    const list = shown();
    for (const k of picked) if (!list.some((r) => key(r) === k)) picked.delete(k); // what is not seen is not acted on
    clear(holder);
    if (!list.length) {
      holder.append(el('div', { class: 'card muted', style: 'padding:12px 14px' }, rows.length ? t('No tunnel matches.') : t('No WireGuard peers and no IPsec policies on the routers read so far.')));
      buttons(); return;
    }
    const boxes = [];
    const all = el('input', { type: 'checkbox', 'aria-label': t('Tick every tunnel shown'), onchange: () => {
      for (const [box, k] of boxes) { box.checked = all.checked; if (all.checked) picked.add(k); else picked.delete(k); }
      buttons();
    } });
    const tick = (r) => {
      const box = el('input', { type: 'checkbox', checked: picked.has(key(r)), 'aria-label': `${r.device}: ${r.name}`, onchange: () => { if (box.checked) picked.add(key(r)); else picked.delete(key(r)); buttons(); } });
      boxes.push([box, key(r)]);
      return box;
    };
    holder.append(el('div', { class: 'card', style: 'padding:0;overflow-x:auto' }, el('table', {},
      el('thead', {}, el('tr', {}, canPick ? el('th', { style: 'width:36px' }, all) : null, ...[t('Device'), t('Tunnel'), t('Kind'), t('State'), t('Last went down'), t('Watched')].map((h) => el('th', {}, h)))),
      el('tbody', {}, ...list.map((r) => el('tr', {},
        canPick ? el('td', {}, tick(r)) : null,
        el('td', {}, el('a', { href: `#/devices/${r.deviceId}` }, r.device), el('div', { class: 'muted', style: 'font-size:12px' }, r.site ?? '–')),
        el('td', {}, r.name, r.detail ? el('div', { class: 'muted mono', style: 'font-size:12px' }, r.detail) : null),
        el('td', {}, r.kind === 'ipsec' ? 'IPsec' : r.kind === 'wireguard' ? 'WireGuard' : '–'),
        r.gone ? el('td', { class: 'muted' }, t('not on the router')) : el('td', {}, ...tunnelState(r),
          r.since ? el('div', { class: 'muted', style: 'font-size:12px' }, tf('since {t}', { t: when(r.since) })) : null,
          r.status !== 'online' ? el('div', { style: 'font-size:12px;color:var(--amber)' }, tf('the router does not answer; as of {t}', { t: when(r.readAt) })) : null),
        el('td', { style: 'font-size:13px' }, r.lastDown ? when(r.lastDown) : el('span', { class: 'muted' }, t('not seen'))),
        el('td', {}, r.watched ? t('yes') : el('span', { class: 'muted' }, t('no')))))))));
    buttons();
  }

  clear(root).append(
    el('div', { class: 'page-head' }, el('h1', {}, t('Tunnels'))),
    el('p', { class: 'muted', style: 'font-size:13px' },
      t('WireGuard peers and IPsec policies of every router, as last read: watched ones at every poll, the others every 5 minutes. "Last went down" is what Mayak itself saw, from version 0.7.49 on. '),
      t('A watched tunnel is read at every poll; the webhooks that take tunnel.down and tunnel.up are told when it stops and works again. '),
      t('WireGuard has no "connected": it counts as up while the last handshake is under 5 minutes old. Watch only tunnels with a persistent keepalive — a phone that sleeps looks down.')),
    el('div', { class: 'toolbar' }, search, site, show, kind),
    canPick ? el('div', { class: 'btn-row', style: 'align-items:center;margin-bottom:10px' }, start, stop, count) : '',
    err, holder);
  draw();
}
