import { t, tf, tn } from '../i18n.js';
// SPEC M3.5: holes in the poll history — which device was not polled when,
// and when Mayak itself polled nothing.
import { api } from '../api.js';
import { el, clear, fmtDate, rangeLabel } from '../util.js';

const RANGES = ['24h', '7d', '30d'];
const MINS = [5, 15, 60, 240];

export function durMin(m) {
  if (m < 60) return tf('{m} min', { m });
  const h = Math.floor(m / 60); const r = m % 60;
  if (h < 48) return r ? tf('{h} h {m} min', { h, m: r }) : tf('{h} h', { h });
  const d = Math.floor(h / 24);
  return h % 24 ? tf('{d} d {h} h', { d, h: h % 24 }) : tf('{d} d', { d });
}
const dur = durMin;

function gapRow(g) {
  return el('tr', {},
    el('td', { class: 'mono' }, fmtDate(g.from)),
    el('td', { class: 'mono' }, fmtDate(g.to)),
    el('td', {}, dur(g.minutes), g.cause === 'device' && g.deviceMinutes < g.minutes
      ? el('span', { class: 'muted', title: t('The rest of it Mayak itself was not polling') }, ` (${tf('{d} its own', { d: dur(g.deviceMinutes) })})`) : null),
    el('td', {}, g.cause === 'mayak'
      ? el('span', { class: 'pill', title: t('No device has history then: Mayak was not polling') }, t('Mayak not polling'))
      : el('span', { class: 'pill', style: 'color:var(--amber)', title: t('Other devices were polled then') }, t('Device not answering'))));
}

export async function renderGaps(root) {
  clear(root);
  let range = '7d'; let min = 15;
  const tabs = (list, cur, label, set) => {
    const box = el('div', { class: 'chart-tabs' }, ...list.map((v) => el('button', {
      class: v === cur ? 'active' : '',
      onclick: (e) => { set(v); [...box.children].forEach((b) => b.classList.remove('active')); e.target.classList.add('active'); load(); },
    }, label(v))));
    return box;
  };
  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('History gaps')),
    el('div', { style: 'display:flex;gap:12px;margin-left:auto;align-items:center' },
      el('span', { class: 'muted' }, t('at least')), tabs(MINS, min, dur, (v) => { min = v; }),
      tabs(RANGES, range, rangeLabel, (v) => { range = v; }))));
  root.append(el('div', { class: 'muted', style: 'margin-bottom:12px' },
    t('Five-minute stretches with no poll result, from when each device was added. "Mayak not polling": no device has history then (the service was stopped or the computer asleep). Disabled devices are not judged.')));
  const holder = el('div', {});
  root.append(holder);

  async function load() {
    clear(holder).append(el('div', { class: 'spinner' }, t('Loading…')));
    let r;
    try { r = await api.get(`/api/history/gaps?range=${range}&min=${min}`); }
    catch (e) { clear(holder).append(el('div', { class: 'err' }, e.message)); return; }
    clear(holder);
    holder.append(el('div', { class: 'muted', style: 'margin-bottom:8px' },
      `${fmtDate(r.from)} — ${fmtDate(r.to)} · ${tf('devices checked: {n}', { n: r.devicesChecked })}`));
    const table = (rows) => el('div', { class: 'card', style: 'margin-bottom:16px' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('From'), t('To'), t('Length'), t('Why')].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...rows.map(gapRow))));
    if (r.mayak.length) {
      holder.append(el('h2', {}, tf('Mayak not polling ({n})', { n: r.mayak.length })), table(r.mayak));
    }
    // Mayak's own gaps are listed once above, not under every device
    const devs = r.devices.map((d) => ({ ...d, own: d.gaps.filter((g) => g.cause === 'device') }))
      .filter((d) => d.own.length)
      .map((d) => ({ ...d, ownMinutes: d.own.reduce((s, g) => s + g.deviceMinutes, 0) }))
      .sort((a, b) => b.ownMinutes - a.ownMinutes);
    if (!devs.length) {
      holder.append(el('div', { class: 'spinner' }, r.devicesChecked ? t('No device has a gap of its own this long.') : t('No devices to check yet.')));
      return;
    }
    holder.append(el('h2', {}, tf('Devices not answering ({n})', { n: devs.length })));
    for (const d of devs) {
      const pct = d.checkedMinutes ? Math.round((d.ownMinutes / d.checkedMinutes) * 1000) / 10 : 0;
      holder.append(el('h3', {},
        el('a', { href: `#/devices/${d.id}` }, d.name), ' ',
        el('span', { class: 'muted', style: 'font-size:13px;font-weight:normal' },
          `${tf('{d} missing ({p}% of the time checked)', { d: dur(d.ownMinutes), p: pct })} · ${tn(d.own.length, 'gap', 'gaps')}`)),
      table(d.own));
    }
  }
  load();
}
