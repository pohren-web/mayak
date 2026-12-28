import { t, tf, getLang } from '../i18n.js';
// Queue 55: how much of a month each site, router and uplink was up, and its
// outages - for a talk with the provider. Time Mayak was not polling is not
// counted, as up or as down.
import { api } from '../api.js';
import { say } from '../dialog.js';
import { el, clear, fmtDate } from '../util.js';
import { durMin } from './gaps.js';

export const KIND = { offline: t('Router does not answer'), down: t('Link down'), silent: t('Provider silent') };
export const dur = (s) => (s && s < 60 ? t('under a minute') : durMin(Math.round(s / 60)));
export const monthName = (m) => new Date(`${m}-01T00:00:00`).toLocaleDateString(getLang(), { month: 'long', year: 'numeric' });

export function monthsBack(since) {
  const now = new Date(); const out = [];
  for (let i = 0; i < 14; i++) {
    const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
    const m = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
    if (i > 0 && (!since || m < since.slice(0, 7))) break;
    out.push(m);
  }
  return out;
}

export const percent = (a) => (a.percent === null ? '–' : el('span', { style: a.percent < 99 ? 'color:var(--red);font-weight:600' : a.percent < 99.9 ? 'color:var(--amber);font-weight:600' : '' }, `${a.percent} %`));

export async function renderAvailability(root) {
  clear(root);
  let month = ''; let rep = null;
  const pick = el('select', { style: 'width:auto', 'aria-label': t('Month') });
  const csv = (what, label) => el('button', { class: 'btn ghost sm', onclick: () => api.download(`/api/availability.csv?month=${rep.month}&what=${what}`).catch((e) => say(e.message)) }, label);
  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Availability')),
    el('div', { class: 'btn-row', style: 'margin-left:auto;align-items:center' }, pick, el('button', { class: 'btn sm', onclick: () => { location.hash = `#/report/${rep ? rep.month : ''}`; } }, t('Report to print')), csv('summary', t('Summary (CSV)')), csv('outages', t('Outages (CSV)')))),
  el('div', { class: 'muted', style: 'margin-bottom:12px' },
    t('Counted poll by poll. Not counted, as up or as down: time Mayak itself was not running, paused routers, and an uplink while its router does not answer. An outage shorter than the time between two polls may be missed.')));
  const holder = el('div');
  root.append(holder);

  const table = (heads, rows) => el('div', { class: 'card', style: 'margin-bottom:16px' }, el('table', {},
    el('thead', {}, el('tr', {}, ...heads.map((h) => el('th', {}, h)))), el('tbody', {}, ...rows)));
  const numbers = (a) => [el('td', {}, percent(a)), el('td', {}, a.downSeconds ? dur(a.downSeconds) : '–'), el('td', {}, String(a.outages)),
    el('td', {}, a.longestSeconds ? dur(a.longestSeconds) : '–'), el('td', { class: 'muted' }, dur(a.upSeconds + a.downSeconds))];
  const heads = [t('Available'), t('Down for'), t('Outages'), t('Longest'), t('Time counted')];
  const site = (a) => a.site || t('No site');

  async function load() {
    clear(holder).append(el('div', { class: 'spinner' }, t('Loading…')));
    try { rep = await api.get(`/api/availability${month ? `?month=${month}` : ''}`); }
    catch (e) { clear(holder).append(el('div', { class: 'err' }, e.message)); return; }
    clear(holder);
    if (!pick.options.length) pick.append(...monthsBack(rep.since).map((m) => el('option', { value: m, selected: m === rep.month ? 'selected' : null }, monthName(m))));
    if (!rep.routers.length && !rep.outages.length) {
      holder.append(el('div', { class: 'card muted', style: 'padding:16px' }, t('Nothing counted for this month yet.')));
      return;
    }
    if (rep.since && rep.since.slice(0, 7) === rep.month && !rep.since.endsWith('-01')) {
      holder.append(el('p', { class: 'muted' }, tf('Counted from {d}: earlier days of this month are not in it.', { d: rep.since })));
    }
    if (rep.sites.length > 1) holder.append(el('h2', { class: 'section' }, t('Sites')), table([t('Site'), ...heads], rep.sites.map((a) => el('tr', {}, el('td', { class: 'name' }, site(a)), ...numbers(a)))));
    if (rep.uplinks.length) {
      holder.append(el('h2', { class: 'section' }, t('Uplinks')), table([t('Uplink'), t('Router'), t('Site'), ...heads], rep.uplinks.map((a) => el('tr', {},
        el('td', { class: 'name' }, a.interface, a.comment ? el('div', { class: 'muted', style: 'font-size:12px;font-weight:400' }, a.comment) : null),
        el('td', {}, el('a', { href: `#/devices/${a.deviceId}` }, a.device)), el('td', {}, site(a)), ...numbers(a)))));
    }
    holder.append(el('h2', { class: 'section' }, t('Routers')), table([t('Router'), t('Site'), ...heads], rep.routers.map((a) => el('tr', {},
      el('td', { class: 'name' }, el('a', { href: `#/devices/${a.deviceId}` }, a.device)), el('td', {}, site(a)), ...numbers(a)))));
    if (!rep.outages.length) return;
    const shown = rep.outages.slice(0, 200);
    holder.append(el('h2', { class: 'section' }, t('Outages')), table([t('From'), t('To'), t('Down for'), t('Router'), t('Uplink'), t('What')], shown.map((o) => el('tr', {},
      el('td', { class: 'mono' }, fmtDate(o.from)), el('td', { class: 'mono' }, o.ongoing ? t('still going on') : fmtDate(o.to)), el('td', {}, dur(o.seconds)),
      el('td', {}, el('a', { href: `#/devices/${o.deviceId}` }, o.device)), el('td', {}, o.interface || '–'), el('td', {}, KIND[o.kind] || o.kind)))));
    if (rep.outages.length > shown.length || rep.more) holder.append(el('p', { class: 'muted' }, t('Only the newest 200 are shown; the CSV has more.')));
  }
  pick.addEventListener('change', () => { month = pick.value; load(); });
  load();
}
