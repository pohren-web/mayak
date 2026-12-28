import { t } from '../i18n.js';
// Port labels against neighbours (SPEC M16.12): ports whose comment names a
// device while the neighbours seen on them are others — a cable moved or a
// label never changed. Read-only, from what the polls stored.
import { api } from '../api.js';
import { el, clear } from '../util.js';

export async function renderPortLabels(root) {
  clear(root);
  root.append(el('div', { class: 'page-head' },
    el('h1', {}, t('Port labels')),
    el('div', { class: 'btn-row' }, el('a', { class: 'btn ghost', href: '#/devices' }, t('← Devices')))));
  root.append(el('p', { class: 'muted' },
    t('Ports whose comment names a device while a different neighbour is seen on them (MikroTik discovery, read with every poll). '),
    t('A device is named when its name in Mayak, or the identity a neighbour reports, appears in the comment as a whole word; names shorter than 3 characters are not looked for. '),
    t('A port with no neighbour seen is not listed. Nothing is changed on the routers.')));
  const holder = el('div', {}, el('div', { class: 'spinner' }, t('Loading…')));
  root.append(holder);
  let v;
  try { v = await api.get('/api/devices/port-labels'); } catch (e) { clear(holder).append(el('div', { class: 'err' }, e.message)); return; }
  clear(holder);
  if (!v.rows.length) {
    holder.append(el('div', { class: 'card muted', style: 'padding:12px 14px' }, t('Every labelled port names what is seen on it.')));
    return;
  }
  holder.append(el('div', { class: 'card' }, el('table', {},
    el('thead', {}, el('tr', {}, el('th', {}, t('Device')), el('th', {}, t('Port')), el('th', {}, t('Comment')), el('th', {}, t('Names')), el('th', {}, t('Seen on the port')))),
    el('tbody', {}, ...v.rows.map((r) => el('tr', {},
      el('td', {}, el('a', { href: `#/devices/${r.deviceId}` }, r.device)),
      el('td', { class: 'mono' }, r.port),
      el('td', {}, r.comment),
      el('td', {}, r.named.join(', ')),
      el('td', {}, r.neighbors.join(', '))))))));
}
