// DOM + formatting helpers.
import { getLang, t, tf } from './i18n.js';
import { whyNot } from './why.js';

// what a role is called on the page
export const roleName = (role) => ({ viewer: t('Viewer'), operator: t('Operator'), admin: t('Admin'), superadmin: t('Superadmin') })[role] || role || '';

// Tied to the keyboard and to screen readers (audit D43): what can be clicked
// can be reached with Tab and pressed with Enter or Space, and the caption of
// a .field belongs to the control beside it.
const NATIVE = new Set(['a', 'button', 'input', 'select', 'textarea', 'label', 'summary', 'option', 'td', 'th']);
let ids = 0;
function reachable(node, tag, cls) {
  if (NATIVE.has(tag) || /\b(overlay|scrim)\b/.test(cls)) return;
  if (!node.hasAttribute('tabindex')) node.tabIndex = 0;
  if (tag !== 'tr' && !node.hasAttribute('role')) node.setAttribute('role', 'button');
  node.addEventListener('keydown', (e) => {
    if (e.target !== node || (e.key !== 'Enter' && e.key !== ' ')) return;
    e.preventDefault();
    node.click();
  });
}
function captioned(field) {
  const label = field.querySelector(':scope > label');
  if (!label || label.htmlFor || label.control) return;
  const control = field.querySelector('input:not([type=hidden]), select, textarea');
  if (!control) return;
  if (!control.id) control.id = `f${++ids}`;
  label.htmlFor = control.id;
}

export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') node.className = v;
    // through the CSSOM: the Content-Security-Policy refuses style attributes (A9)
    else if (k === 'style' && typeof v === 'string') node.style.cssText = v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) node.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    node.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  const cls = (attrs && attrs.class) || '';
  if (attrs && typeof attrs.onclick === 'function') reachable(node, tag, cls);
  if (/\bfield\b/.test(cls)) captioned(node);
  if (/\bmodal\b/.test(cls) && !node.hasAttribute('role')) { node.setAttribute('role', 'dialog'); node.setAttribute('aria-modal', 'true'); }
  return node;
}
// The clipboard API exists only over HTTPS and on localhost; over http:// and
// an IP address the old way is left (audit D46). The button says what happened.
export async function copyText(text, btn) {
  let ok = false;
  try { await navigator.clipboard.writeText(text); ok = true; } catch { /* not there, or refused */ }
  if (!ok) {
    const box = document.createElement('textarea');
    box.value = text;
    box.style.cssText = 'position:fixed;top:0;left:0;opacity:0';
    (btn?.closest('.modal') || document.body).append(box);
    box.select();
    try { ok = document.execCommand('copy'); } catch { /* */ }
    box.remove();
    btn?.focus();
  }
  if (!btn) return ok;
  const was = btn.textContent;
  btn.textContent = ok ? t('Copied') : t('Not copied: select the text and press Ctrl+C');
  setTimeout(() => { btn.textContent = was; }, 2500);
  return ok;
}
export const clear = (n) => { while (n.firstChild) n.removeChild(n.firstChild); return n; };

// What the server said about itself (/api/health): readOnly — started with
// READ_ONLY=true, it refuses every change to a router (SPEC M16.6).
export const server = { readOnly: false };

// SPEC M16.9: told from the model unless set by hand
export const ROLE_LABELS = { router: t('Router'), switch: t('Switch'), ap: t('Access point') };

export const STATUS_LABELS = {
  online: t('Online'), offline: t('Offline'), unknown: t('Unknown'), stale: t('Stale'), disabled: t('Disabled'),
  'not-accessible': t('Not accessible'), 'auth-failed': t('Auth failed'), 'key-changed': t('Key changed'),
  'other-device': t('Other device'), 'credentials-unreadable': t('Credentials unreadable'),
};
export function statusBadge(status, device = null) {
  // paused (SPEC M16.2): a disabled device that remembers it; with a time it resumes by itself
  if (device?.paused) {
    return el('span', { class: 'badge disabled', title: device.paused_until ? tf('Paused until {t}', { t: fmtDate(device.paused_until) }) : t('Paused until resumed') }, el('span', { class: 'dot' }), t('Paused'));
  }
  const s = status || 'unknown';
  const why = device?.last_error ? whyNot(device) : null; // queue 141
  return el('span', { class: `badge ${s}`, title: why?.what }, el('span', { class: 'dot' }), t(STATUS_LABELS[s] || cap(s)));
}
export const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);
export const pct = (v) => (v == null ? '–' : `${Math.round(v)}%`);
export const deg = (v) => (v == null ? '–' : `${Math.round(v)}°C`);
export const volts = (v) => (v == null ? '–' : `${v}V`);
export function bps(v) {
  if (v == null) return '–';
  const u = ['bps', 'Kbps', 'Mbps', 'Gbps']; let i = 0; let n = v;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return `${n.toFixed(n < 10 && i > 0 ? 1 : 0)} ${u[i]}`;
}
// duration: a length of time as RouterOS or the server writes it ("27d 14h 26m",
// "1m12s"), with the units of the page's language.
const UNIT = { ms: () => t('ms'), w: () => t('wk'), d: () => t('d'), h: () => t('h'), m: () => t('min'), s: () => t('s') };
export const duration = (text) => (getLang() === 'en' || !text ? text || '' : String(text).replace(/(\d+)(ms|w|d|h|m|s)(?![a-z])\s*/g, (_, n, u) => `${n} ${UNIT[u]()} `).trim());
// rangeLabel: the ranges of the charts, '1h' to '1y', on their buttons
export const rangeLabel = (r) => duration(r);
export function ago(iso) {
  if (!iso) return '–';
  const then = new Date(iso.replace(' ', 'T') + (iso.includes('Z') ? '' : 'Z'));
  const s = Math.floor((Date.now() - then.getTime()) / 1000);
  if (s < 60) return tf('{n}s ago', { n: Math.max(0, s) });
  if (s < 3600) return tf('{n}m ago', { n: Math.floor(s / 60) });
  if (s < 86400) return tf('{n}h ago', { n: Math.floor(s / 3600) });
  return tf('{n}d ago', { n: Math.floor(s / 86400) });
}
// fmtDate: a time of the server, which says them in UTC, in the reader's own
// time zone. No page shows a UTC time beside a local one (queue 152, T11).
export function fmtDate(iso) {
  if (!iso) return '–';
  const d = new Date(iso.replace(' ', 'T') + (iso.includes('Z') ? '' : 'Z'));
  return d.toLocaleString();
}
export function barColor(v, warn = 75, crit = 90) {
  if (v == null) return 'var(--text-faint)';
  if (v >= crit) return 'var(--red)';
  if (v >= warn) return 'var(--amber)';
  return 'var(--green)';
}
