import { t, tf } from '../i18n.js';
// Port speeds over the fleet (queue 41, SPEC M4.1): running ports that
// negotiated 10 or 100 Mbit/s, and uplinks below their usual speed (the
// highest one lately). Read-only, from what the polls stored.
import { api } from '../api.js';
import { el, clear } from '../util.js';

export async function renderPortSpeeds(root) {
  clear(root);
  root.append(el('div', { class: 'page-head' },
    el('h1', {}, t('Port speeds')),
    el('div', { class: 'btn-row' }, el('a', { class: 'btn ghost', href: '#/devices' }, t('← Devices')))));
  root.append(el('p', { class: 'muted' },
    t('Running ports of online routers that negotiated 10 or 100 Mbit/s (an old device, a bad cable, a port set so), and uplinks running below their usual speed — the highest one they ran at in the last 30 days. '),
    t('A computer that is off or asleep keeps its port at 10 Mbit/s: that is no fault. '),
    t('The speed is read every 5 minutes; nothing is changed on the routers.')));
  const holder = el('div', {}, el('div', { class: 'spinner' }, t('Loading…')));
  root.append(holder);
  let v;
  try { v = await api.get('/api/devices/port-speeds'); } catch (e) { clear(holder).append(el('div', { class: 'err' }, e.message)); return; }
  const sites = new Map();
  for (const r of v.rows) sites.set(r.siteId ?? 0, r.site ?? t('No site'));
  let site = '';
  const pick = el('select', { onchange: (e) => { site = e.target.value; draw(); } },
    el('option', { value: '' }, t('Every site')),
    ...[...sites].sort((a, b) => a[1].localeCompare(b[1])).map(([id, name]) => el('option', { value: String(id) }, name)));
  function draw() {
    clear(holder);
    const rows = v.rows.filter((r) => site === '' || String(r.siteId ?? 0) === site);
    if (sites.size > 1) holder.append(el('div', { style: 'margin-bottom:10px' }, pick));
    if (!rows.length) {
      holder.append(el('div', { class: 'card muted', style: 'padding:12px 14px' }, t('No port runs at 10 or 100 Mbit/s, and every uplink runs at its usual speed.')));
      return;
    }
    holder.append(el('div', { class: 'card', style: 'padding:0;overflow-x:auto' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Device'), t('Site'), t('Port'), t('Comment'), t('Speed'), t('Why')].map((h) => el('th', {}, h)))),
      el('tbody', {}, ...rows.map((r) => el('tr', {},
        el('td', {}, el('a', { href: `#/devices/${r.deviceId}` }, r.device)),
        el('td', {}, r.site ?? '–'),
        el('td', { class: 'mono' }, r.port, r.uplink ? el('span', { class: 'chip', style: 'margin-left:6px' }, t('Uplink')) : null),
        el('td', {}, r.comment ?? ''),
        el('td', { class: 'mono', style: r.mbps <= 10 ? 'color:var(--red)' : 'color:var(--amber)' }, r.speed),
        el('td', {}, r.usual
          ? tf('below its usual {speed}', { speed: r.usual })
          : (r.mbps <= 10 ? t('10 Mbit/s') : t('100 Mbit/s')))))))));
  }
  draw();
}
