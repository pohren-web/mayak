// The contents of a long page (queue 113): a bar that stays at the top with
// one link for each section, the one being read marked. A section is a
// heading with data-sec; those that come later (a block still loading) get
// their link when they come. The link names the section: #/devices/12?s=ports.
import { t } from './i18n.js';
import { el, clear } from './util.js';

// On a phone the sections are tabs (queue 148): one is shown, the others are
// marked data-tab-off, which the stylesheet hides there only - on a wide screen
// and on paper the page is whole. The address names the tab (?s=ports), so a
// link, a page drawn again and the way back open it. What must be seen on every
// tab (the head of the page, why the device is offline) has data-always.
const tabs = matchMedia('screen and (max-width: 900px)');
const askedTab = () => new URLSearchParams(location.hash.split('?')[1] || '').get('s') || '';

const heads = (root) => /** @type {HTMLElement[]} */ ([...root.querySelectorAll('h2[data-sec]')]).filter((h) => isThere(h, root));
// shown, were it not for the tab it is in
function isThere(h, root) {
  if (h.offsetParent !== null) return true;
  for (let n = h; n && n !== root; n = n.parentElement) {
    if (!n.hasAttribute('data-tab-off') && getComputedStyle(n).display === 'none') return false;
    if (n.style.display === 'none' || n.hidden) return false;
  }
  return !!h.closest('[data-tab-off]');
}
// markTabs gives every block of the page to the heading before it and marks
// those of other tabs. A wrapper that holds headings is looked into.
function markTabs(root, bar, asked) {
  const list = heads(root);
  const now = list.some((h) => h.dataset.sec === asked) ? asked : ''; // not there (yet): the overview
  let at = '';
  let begun = false; // the head of the page stands above the bar
  const walk = (box) => {
    for (const n of /** @type {HTMLElement[]} */ ([...box.children])) {
      if (n === bar) { begun = true; continue; }
      if (!begun || n.hasAttribute('data-always')) continue;
      if (n.dataset.sec && n.tagName === 'H2') { if (list.includes(n)) at = n.dataset.sec; } // one with nothing under it is not there
      else if (n.querySelector('h2[data-sec]')) { n.removeAttribute('data-tab-off'); walk(n); continue; }
      n.toggleAttribute('data-tab-off', at !== now);
    }
  };
  walk(root);
  return now;
}
// the heading's own words, without its chips and links
const nameOf = (h) => [...h.childNodes].find((n) => n.nodeType === 3 && n.textContent.trim())?.textContent.trim() || h.dataset.sec;

export function sectionBar(root, base) {
  const bar = el('nav', { class: 'secnav', 'aria-label': t('Sections of the page') });
  let keys = '';
  const link = (key, name, onclick) => el('a', { href: key ? `${base}?s=${key}` : base, 'data-to': key, onclick: (e) => {
    if (e.ctrlKey || e.metaKey || e.shiftKey || e.button) return;
    e.preventDefault();
    history.replaceState({ seen: true }, '', key ? `${base}?s=${key}` : base);
    if (tabs.matches) { draw(); toTabs(); } else onclick();
  } }, name);
  // a tab opens at its top, the bar in sight
  const toTabs = () => {
    const strip = parseInt(root.style.getPropertyValue('--strip'), 10) || 0;
    const top = (bar.previousElementSibling?.getBoundingClientRect().bottom || 0) + window.scrollY - strip;
    if (window.scrollY > top) window.scrollTo(0, Math.max(0, top));
  };
  let tab = '';
  const mark = () => {
    const strip = /** @type {HTMLElement} */ (document.querySelector('.demo-strip'));
    const high = strip && getComputedStyle(strip).position === 'sticky' ? strip.offsetHeight : 0;
    root.style.setProperty('--strip', `${high}px`);
    const line = bar.getBoundingClientRect().bottom + 24;
    const list = heads(root);
    let now = '';
    for (const h of list) if (h.getBoundingClientRect().top <= line) now = h.dataset.sec;
    if (list.length && window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4) now = list.at(-1).dataset.sec;
    if (tabs.matches) now = tab;
    for (const a of /** @type {HTMLElement[]} */ ([...bar.children])) {
      const on = a.dataset.to === now;
      if (on && !a.classList.contains('active')) bar.scrollTo({ left: a.offsetLeft - bar.clientWidth / 2 + a.offsetWidth / 2 });
      a.classList.toggle('active', on);
      if (on) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current');
    }
  };
  const draw = () => {
    tab = markTabs(root, bar, askedTab());
    const list = heads(root);
    const next = list.map((h) => `${h.dataset.sec}=${nameOf(h)}`).join('|');
    if (next !== keys) {
      keys = next;
      clear(bar).append(link('', t('Overview'), () => window.scrollTo(0, 0)), ...list.map((h) => link(h.dataset.sec, nameOf(h), () => showSection(root, h.dataset.sec))));
    }
    mark();
  };
  let waiting = 0;
  const later = () => { waiting ||= requestAnimationFrame(() => { waiting = 0; if (bar.isConnected) draw(); else stop(); }); };
  const seen = new MutationObserver((list) => { if (list.some((m) => !bar.contains(m.target))) later(); });
  const stop = () => { seen.disconnect(); tabs.removeEventListener('change', later); window.removeEventListener('scroll', later); window.removeEventListener('resize', later); };
  seen.observe(root, { childList: true, subtree: true });
  window.addEventListener('scroll', later, { passive: true });
  window.addEventListener('resize', later);
  tabs.addEventListener('change', later);
  later();
  return bar;
}

// showSection brings a section to the top and keeps it there while the blocks
// above it are still loading - until the reader moves the page.
export function showSection(root, key) {
  if (tabs.matches) return; // the bar opens the tab the address names
  const go = () => heads(root).find((h) => h.dataset.sec === key)?.scrollIntoView({ block: 'start' });
  go();
  const grown = new ResizeObserver(go);
  const stop = () => { grown.disconnect(); clearTimeout(timer); for (const k of ['wheel', 'touchstart', 'keydown', 'pointerdown', 'hashchange']) window.removeEventListener(k, stop, true); };
  const timer = setTimeout(stop, 4000);
  grown.observe(root);
  for (const k of ['wheel', 'touchstart', 'keydown', 'pointerdown', 'hashchange']) window.addEventListener(k, stop, { capture: true, passive: true });
}
