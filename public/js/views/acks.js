import { t, tf } from '../i18n.js';
// Acknowledged issues (SPEC M17.3): an item of the dashboard or the Security
// page is acknowledged with a reason, for 1–30 days or — the patch gap —
// until a newer release; it moves to the "acknowledged" list and comes back
// by itself. Operators and up.
import { api } from '../api.js';
import { say } from '../dialog.js';
import { el, fmtDate } from '../util.js';

export const canAck = () => ['operator', 'admin', 'superadmin'].includes((api.user() || {}).role);

const KIND_LABEL = {
  flagged: t('Flagged by RouterOS'), cve: 'CVE', 'patch-gap': t('Security fixes not installed'),
  'open-service': t('Service open to any address'), certificate: t('Certificate ending'), alert: t('Metric alert'), digest: t('Log digest'),
  upgrade: t('Update available'), status: t('Needs attention'), 'uplink-speed': t('Uplink below its usual speed'), 'log-silent': t('Router stopped sending its log'),
  'router-account': t('Account on a router'), 'config-rule': t('Differs from the reference settings'), hardening: t('What to improve'),
};

// what "until a newer release" means for a kind
const RELEASE_LABEL = { 'patch-gap': t('until MikroTik releases a newer fix'), upgrade: t('until a newer version in its channel') };

// ackButton: a small button that opens the dialog; done() after a change.
export function ackButton({ kind, deviceIds, ref = '', what, release = false }, done) {
  if (!canAck()) return null;
  return el('button', { class: 'btn ghost sm', title: t('Known and accepted for now: hide it for a while'), onclick: () => ackDialog({ kind, deviceIds, ref, what, release }, done) }, t('Acknowledge…'));
}

function ackDialog({ kind, deviceIds, ref, what, release }, done) {
  const reason = el('textarea', { rows: 3, maxlength: 500, placeholder: t('Why it is fine for now — e.g. "upgrade planned in the March window"') });
  const choices = [[1, t('1 day')], [3, t('3 days')], [7, t('7 days')], [14, t('14 days')], [30, t('30 days')]];
  const span = el('select', {},
    ...(release ? [el('option', { value: 'release', selected: true }, RELEASE_LABEL[kind] || t('until a newer release'))] : []),
    ...choices.map(([d, label]) => el('option', { value: String(d), selected: !release && d === 7 }, label)));
  const err = el('div', { class: 'err' });
  const save = async () => {
    err.textContent = '';
    const body = { kind, deviceIds, ref, reason: reason.value };
    if (span.value === 'release') body.untilRelease = true; else body.days = Number(span.value);
    try { await api.post('/api/acks', body); overlay.remove(); done(); } catch (e) { err.textContent = e.message; }
  };
  const box = el('div', { class: 'modal' }, el('h3', {}, t('Acknowledge')),
    el('p', { style: 'font-size:13px' }, `${KIND_LABEL[kind] || kind}: ${what}`),
    el('div', { class: 'field' }, el('label', {}, t('Reason')), reason),
    el('div', { class: 'field' }, el('label', {}, t('For')), span),
    el('p', { class: 'muted', style: 'font-size:12px' }, t('It leaves its list for the "Acknowledged" one on the Security page, with your name and the reason, and comes back by itself. Nothing is changed on the router.')),
    err,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
      el('button', { class: 'btn', onclick: save }, t('Acknowledge'))));
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  document.body.append(overlay);
  reason.focus();
}

// acksSection: the "Acknowledged" list, with a way to bring an item back.
export function acksSection(list, done) {
  if (!list || !list.length) return [];
  const tbody = el('tbody', {}, ...list.map((a) => el('tr', {},
    el('td', {}, KIND_LABEL[a.kind] || a.kind, a.ref ? el('span', { class: 'mono', style: 'margin-left:6px;font-size:12px' }, a.ref) : null),
    el('td', { class: 'name' }, el('a', { href: `#/devices/${a.deviceId}` }, a.deviceName)),
    el('td', { style: 'font-size:13px;white-space:pre-line' }, a.reason),
    el('td', { style: 'font-size:12px' }, a.by, el('div', { class: 'muted' }, fmtDate(a.at))),
    el('td', { style: 'font-size:12px' }, a.until ? fmtDate(a.until) : tf('a release newer than {v}', { v: a.release })),
    el('td', {}, canAck() ? el('button', { class: 'btn ghost sm', onclick: async () => {
      try { await api.del('/api/acks', { kind: a.kind, deviceId: a.deviceId, ref: a.ref }); done(); } catch (e) { say(e.message); }
    } }, t('Bring back')) : null))));
  return [el('h2', { class: 'section' }, tf('Acknowledged ({n})', { n: list.length })),
    el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Issue'), t('Router'), t('Why'), t('By'), t('Until'), ''].map((h) => el('th', {}, t(h))))), tbody))];
}

