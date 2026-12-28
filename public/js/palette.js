// The quick jump (queue 112): Ctrl+K, or the search button, opens one field
// that finds a device, a site or a page; Enter goes there. What is no device
// here - a phone's MAC address, a printer's name - goes on to "Where is it".
// Only what the user may see comes from the server, so only that is found.
import { t, tf } from './i18n.js';
import { api } from './api.js';
import { el, clear, statusBadge } from './util.js';
import { hits, lookable } from './search.js';
import { lookFor } from './views/find.js';

let kept = null; // { at, items }: the devices and sites, for half a minute
async function items() {
  if (kept && Date.now() - kept.at < 30000) return kept.items;
  const [devices, sites] = await Promise.all([api.get('/api/devices'), api.get('/api/sites')]);
  const siteOf = Object.fromEntries(sites.map((s) => [s.id, s.name]));
  kept = { at: Date.now(), items: [
    ...devices.map((d) => ({ kind: 'device', name: d.name, href: `#/devices/${d.id}`, device: d, note: [d.host, siteOf[d.site_id], d.board].filter(Boolean).join(' · '),
      more: [d.host, d.host2, d.identity, d.board, d.serial, siteOf[d.site_id], ...(d.tags || [])] })),
    ...sites.map((s) => ({ kind: 'site', name: s.name, href: `#/devices?site=${s.id}`, note: t('Site') })),
  ] };
  return kept.items;
}
export const forgetPalette = () => { kept = null; };

// pages: [{ name, href }] the user's menu; go(href) opens one
export function openPalette(pages, go) {
  if (document.querySelector('.overlay')) return;
  const back = /** @type {HTMLElement} */ (document.activeElement);
  const operator = ['operator', 'admin', 'superadmin'].includes((api.user() || {}).role);
  let all = pages.map((p) => ({ kind: 'page', note: t('Page'), ...p }));
  let shown = [];
  let at = 0;
  const field = el('input', { type: 'search', placeholder: t('Device, address, site or page…'), 'aria-label': t('Quick jump'), role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'palette-list', autocomplete: 'off', spellcheck: 'false', maxlength: '64' });
  const list = el('div', { id: 'palette-list', class: 'palette-list', role: 'listbox', 'aria-label': t('Found') });
  const note = el('div', { class: 'muted palette-note' });
  const close = () => { overlay.remove(); window.removeEventListener('hashchange', close); if (back?.isConnected) back.focus?.(); };
  const choose = (x) => {
    close();
    if (x.look) lookFor(x.look);
    go(x.href);
  };
  const mark = () => [...list.children].forEach((n, i) => {
    n.classList.toggle('on', i === at);
    n.setAttribute('aria-selected', String(i === at));
    if (i === at) { field.setAttribute('aria-activedescendant', n.id); n.scrollIntoView({ block: 'nearest' }); }
  });
  const draw = () => {
    const text = field.value;
    shown = text.trim() ? hits(text, all) : all.filter((x) => x.kind === 'page').slice(0, 8);
    if (operator && lookable(text)) shown.push({ kind: 'look', name: tf('Where is it: “{text}”', { text: text.trim() }), note: t('asks every router, only reads'), href: '#/find', look: text.trim() });
    at = 0;
    clear(list).append(...shown.map((x, i) => el('div', { class: 'palette-row', id: `palette-${i}`, role: 'option', tabindex: '-1', onclick: () => choose(x), onpointermove: () => { if (at !== i) { at = i; mark(); } } },
      el('span', { class: 'palette-name' }, x.name), el('span', { class: 'muted palette-sub' }, x.note), x.device ? statusBadge(x.device.status, x.device) : null)));
    if (!shown.length) list.append(el('div', { class: 'muted', style: 'padding:12px 14px' }, t('Nothing found.')));
    else mark();
  };
  field.addEventListener('input', draw);
  field.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (shown.length) { at = (at + (e.key === 'ArrowDown' ? 1 : -1) + shown.length) % shown.length; mark(); }
    } else if (e.key === 'Enter' && !e.isComposing) { e.preventDefault(); if (shown[at]) choose(shown[at]); } else if (e.key === 'Tab') e.preventDefault();
  });
  const overlay = el('div', { class: 'overlay palette-over', onclick: (e) => { if (e.target === overlay) close(); } },
    el('div', { class: 'modal palette', 'aria-label': t('Quick jump') }, field, list, note));
  window.addEventListener('hashchange', close);
  document.body.append(overlay);
  draw();
  field.focus();
  items().then((more) => { if (overlay.isConnected) { all = [...more, ...all]; draw(); } }).catch((e) => { note.textContent = e.message; });
}
