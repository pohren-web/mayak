import { t, tf, tn } from '../i18n.js';
// The report of a month (queue 76): one page to print or to save as a PDF
// (the browser's own printing; nothing is sent anywhere).
import { api } from '../api.js';
import { el, clear, fmtDate, STATUS_LABELS } from '../util.js';
import { KIND, dur, monthName, monthsBack, percent } from './availability.js';
import { alertText } from './dashboard.js';

const ATTENTION = ['auth-failed', 'key-changed', 'other-device', 'not-accessible', 'credentials-unreadable'];
const day = (ms) => new Date(ms).toLocaleDateString();

export async function renderReport(root, wanted) {
  clear(root).append(el('div', { class: 'spinner' }, t('Loading…')));
  const admin = ['admin', 'superadmin'].includes((api.user() || {}).role);
  const [r, now, alerts, reference, acks] = await Promise.all([api.get(`/api/report${wanted ? `?month=${wanted}` : ''}`), api.get('/api/dashboard'),
    api.get('/api/alerts').catch(() => []), admin ? api.get('/api/config-rules').catch(() => null) : null, api.get('/api/acks').catch(() => [])]);
  const pick = el('select', { style: 'width:auto', 'aria-label': t('Month'), onchange: () => { location.hash = `#/report/${pick.value}`; } },
    ...monthsBack(r.since).map((m) => el('option', { value: m, selected: m === r.month ? 'selected' : null }, monthName(m))));
  clear(root).append(el('div', { class: 'page-head' }, el('h1', {}, tf('Routers in {month}', { month: monthName(r.month) })),
    el('div', { class: 'btn-row no-print', style: 'margin-left:auto;align-items:center' }, pick, el('button', { class: 'btn', onclick: () => window.print() }, t('Print or save as PDF')))),
  el('div', { class: 'muted', style: 'margin-bottom:14px' }, tf('Made by Mayak on {t}.', { t: new Date().toLocaleString() }),
    r.since && r.since.slice(0, 7) === r.month && !r.since.endsWith('-01') ? ` ${tf('Counted from {d}: earlier days of this month are not in it.', { d: r.since })}` : ''));

  const stat = (v, label) => el('div', { class: 'stat' }, el('div', { class: 'num' }, v), el('div', { class: 'lbl' }, label));
  root.append(el('div', { class: 'stats' }, stat(r.percent === null ? '–' : `${r.percent} %`, t('Available')), stat(String(r.outagesAll), t('Outages')),
    stat(String(r.configs.length), t('Routers whose configuration changed')), stat(String(r.versions.length), t('RouterOS upgrades'))));

  const section = (title, note, heads, rows, none) => root.append(el('h2', { class: 'section' }, title),
    note ? el('p', { class: 'muted', style: 'font-size:13px;margin:0 0 8px' }, note) : '',
    el('div', { class: 'card', style: 'margin-bottom:16px' }, rows.length
      ? el('table', {}, el('thead', {}, el('tr', {}, ...heads.map((h) => el('th', {}, h)))), el('tbody', {}, ...rows.map((c) => el('tr', {}, ...c.map((x) => el('td', {}, x ?? '–'))))))
      : el('div', { class: 'muted', style: 'padding:12px 14px' }, none)));
  const router = (x) => el('a', { href: `#/devices/${x.deviceId}` }, x.device);
  const site = (x) => x.site || t('No site');
  const numbers = (a) => [percent(a), a.downSeconds ? dur(a.downSeconds) : '–', String(a.outages), a.longestSeconds ? dur(a.longestSeconds) : '–'];
  const heads = [t('Available'), t('Down for'), t('Outages'), t('Longest')];

  if (r.sites.length > 1) section(t('Sites'), '', [t('Site'), ...heads], r.sites.map((a) => [site(a), ...numbers(a)]), '');
  section(t('Routers with outages'), tf('{n} of {all}; the others answered all the time.', { n: r.routers.length, all: r.routersAll }),
    [t('Router'), t('Site'), ...heads], r.routers.map((a) => [router(a), site(a), ...numbers(a)]), r.routersAll ? t('None: every router answered all the time.') : t('Nothing counted for this month yet.'));
  if (r.uplinksAll) {
    section(t('Uplinks with outages'), tf('{n} of {all}. An uplink is not judged while its router does not answer.', { n: r.uplinks.length, all: r.uplinksAll }),
      [t('Uplink'), t('Router'), t('Site'), ...heads], r.uplinks.map((a) => [`${a.interface}${a.comment ? ` (${a.comment})` : ''}`, router(a), site(a), ...numbers(a)]), t('None.'));
  }
  section(t('Longest outages'), t('A minute and longer, at most 20.'), [t('From'), t('To'), t('Down for'), t('Router'), t('Uplink'), t('What')],
    r.outages.map((o) => [fmtDate(o.from), o.ongoing ? t('still going on') : fmtDate(o.to), dur(o.seconds), router(o), o.interface || '–', KIND[o.kind] || o.kind]), t('None.'));
  section(t('Changed configurations'), t('As the backups found them: several changes between two backups count as one, and copies removed since are not counted.'),
    [t('Router'), t('Site'), t('Times changed'), t('Last')], r.configs.map((c) => [router(c), site(c), String(c.times), day(c.lastAt)]), t('None.'));
  section(t('RouterOS upgrades'), t('Recorded from version 0.7.50 of Mayak on, whoever did the upgrade.'),
    [t('Date'), t('Router'), t('Site'), t('RouterOS')], r.versions.map((v) => [day(v.at), router(v), site(v), `${v.from} → ${v.to}`]), t('None.'));

  // what is left: the state of now, whatever the month
  const devices = now.grouped.flatMap((g) => g.devices);
  const left = [];
  const put = (what, list) => { if (list.length) left.push([what, String(list.length), list.join(', ')]); };
  put(t('Do not answer'), devices.filter((d) => d.status === 'offline').map((d) => d.name));
  put(t('Need attention'), devices.filter((d) => ATTENTION.includes(d.status) && !acks.some((a) => a.kind === 'status' && a.deviceId === d.id && a.ref === d.status)).map((d) => `${d.name} (${STATUS_LABELS[d.status] || d.status})`));
  put(t('Above a limit'), alerts.map((a) => `${a.deviceName}: ${alertText(a)}`));
  put(t('High or Critical CVEs of their RouterOS'), devices.filter((d) => d.cve_raised).map((d) => d.name));
  put(t('Uplinks below their usual speed'), (now.slowUplinks || []).map((p) => `${p.device} ${p.port}: ${p.speed}`));
  put(t('Stopped sending their log'), (now.silentLogs || []).map((x) => x.device));
  if (reference) put(t('Differ from the reference settings'), [...new Set(reference.rules.flatMap((x) => x.deviations).filter((d) => !d.acked).map((d) => d.name))]);
  section(tf('Left to do, as of {d}', { d: new Date().toLocaleDateString() }), tf('The state now, not of the month: {routers} in all.', { routers: tn(devices.length, 'router', 'routers') }),
    [t('What'), t('Number'), t('Which')], left, t('Nothing.'));
}
