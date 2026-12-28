import { api, logout, onAuthEvent } from './api.js';
import { connectWs, onWs, wsState } from './ws.js';
import { startTasks, stopTasks } from './tasks.js';
import { openPalette, forgetPalette } from './palette.js';
import { showSection } from './sections.js';
import { el, clear, server, roleName } from './util.js';
import { mayOpen } from './access.js';
import { t, LANGS, getLang, setLang, tf } from './i18n.js';
import { renderLogin } from './views/login.js';
import { renderDashboard } from './views/dashboard.js';
import { renderDevices } from './views/devices.js';
import { renderPortLabels } from './views/port-labels.js';
import { renderPortSpeeds } from './views/port-speeds.js';
import { renderDeviceDetail } from './views/device-detail.js';
import { renderVlans } from './views/vlans.js';
import { renderSites } from './views/sites.js';
import { renderActivity } from './views/activity.js';
import { renderUsers } from './views/users.js';
import { renderApiKeys } from './views/apikeys.js';
import { renderSettings } from './views/settings.js';
import { renderLogs } from './views/logs.js';
import { renderBackups } from './views/backups.js';
import { renderReference } from './views/reference.js';
import { renderTunnels } from './views/tunnels.js';
import { renderCommands } from './views/commands.js';
import { renderTemplates } from './views/templates.js';
import { renderUpgrades } from './views/upgrades.js';
import { renderUpgradeByHand } from './views/upgrade-by-hand.js';
import { renderRestoreSheet } from './views/restore-sheet.js';
import { renderWebhooks } from './views/webhooks.js';
import { renderSecurity } from './views/fleet-security.js';
import { renderTodo } from './views/todo.js';
import { renderPlaceholder } from './views/placeholder.js';
import { renderTopology } from './views/topology.js';
import { renderScan } from './views/scan.js';
import { renderGaps } from './views/gaps.js';
import { renderAvailability } from './views/availability.js';
import { renderReport } from './views/report.js';
import { renderFind } from './views/find.js';
import { renderWhatsNew, seenVersion, newerThan } from './views/whatsnew.js';
import { renderForcedChange } from './views/password.js';
import { openSecurityModal, renderForcedSecond } from './views/security.js';

const NAV = [
  { group: t('Overview'), items: [
    { id: 'dashboard', label: t('Dashboard'), ico: '▦', route: '#/' },
    { id: 'todo', label: t('To do'), ico: '☑', route: '#/todo' }, // queue 173
    { id: 'devices', label: t('Devices'), ico: '🖥', route: '#/devices' },
    { id: 'sites', label: t('Sites'), ico: '⚲', route: '#/sites' },
    { id: 'find', label: t('Where is it'), ico: '⌖', route: '#/find' }, // queue 74
    { id: 'tunnels', label: t('Tunnels'), ico: '⇌', route: '#/tunnels' }, // queue 71
    { id: 'availability', label: t('Availability'), ico: '◷', route: '#/availability' },
    { id: 'gaps', label: t('History gaps'), ico: '⋯', route: '#/gaps' },
  ]},
  { group: t('Actions'), items: [
    { id: 'commands', label: t('Commands'), ico: '›', route: '#/commands' },
    { id: 'templates', label: t('Templates'), ico: '❏', route: '#/templates' },
    { id: 'upgrades', label: t('Upgrades'), ico: '↑', route: '#/upgrades' },
    { id: 'scan', label: t('Scan Network'), ico: '◎', route: '#/scan' },
    { id: 'topology', label: t('Topology'), ico: '⤢', route: '#/topology' },
    { id: 'backups', label: t('Backups'), ico: '❐', route: '#/backups' },
    { id: 'reference', label: t('Reference settings'), ico: '≡', route: '#/reference' }, // queue 67
    { id: 'logs', label: t('Logs'), ico: '☰', route: '#/logs' },
    { id: 'security', label: t('Security'), ico: '⛨', route: '#/security' },
  ]},
  { group: t('System'), items: [
    { id: 'activity', label: t('Activity'), ico: '⟳', route: '#/activity' },
    { id: 'webhooks', label: t('Webhooks'), ico: '⚭', route: '#/webhooks' },
    { id: 'users', label: t('Users'), ico: '☺', route: '#/users' },
    { id: 'apikeys', label: t('API Keys'), ico: '⚿', route: '#/apikeys' },
    { id: 'settings', label: t('Settings'), ico: '⚙', route: '#/settings' },
  ]},
];

const root = document.getElementById('app');
let contentEl = null;
let version = '';
// AGPL-3.0, section 13: whoever works with Mayak over a network is offered its source.
// Changed Mayak? Then this leads to your source (internal/config: Repository).
const SOURCE = 'https://github.com/pohren-web/mayak';
let readOnly = false; // READ_ONLY=true at start: this installation never changes a router (SPEC M16.6)
const readOnlyNote = () => el('div', { class: 'ver readonly-note', title: t('Started with READ_ONLY=true: commands, upgrades and every other change to routers are refused by the server') }, t('Read-only: routers are never changed'));

// the phone's bottom bar (SPEC M13): the four pages used most, and the whole menu
const BOTTOM = ['dashboard', 'devices', 'logs', 'security'];
const navById = (id) => NAV.flatMap((g) => g.items).find((it) => it.id === id);
const langPicker = () => el('select', {
  class: 'lang-pick', title: t('Language'), 'aria-label': t('Language'),
  onchange: (e) => { setLang(e.target.value); location.reload(); }, // texts made at load time too
}, ...LANGS.map(([code, name]) => el('option', { value: code, selected: code === getLang() ? 'selected' : null }, name)));
// The simulator (provider mock) must not pass for the real fleet: an upgrade
// once put it over a real database, and no page said so (audit D4). Outside
// #app: it stays on every page, the sign-in page included.
const demoStrip = () => el('div', { class: 'demo-strip', role: 'status' },
  t('Demo mode: the routers and numbers here are made up by the simulator, no real router is contacted. For your own routers start Mayak in live mode (Windows installer: -Mode live).'));
// The version is told to those signed in only (audit D29): read again by boot().
const onHealth = (h) => {
  if (h.version) version = h.version;
  if (h.provider === 'mock' && !document.querySelector('.demo-strip')) document.body.prepend(demoStrip());
  readOnly = h.readOnly === true;
  server.readOnly = readOnly;
  if (readOnly && api.isAuthed()) route(); // the page drawn before the answer shows the buttons
  const foot = document.querySelector('.sidebar .ver');
  if (readOnly && foot && !document.querySelector('.readonly-note')) foot.after(readOnlyNote());
  document.querySelector('.whats-new')?.replaceWith(versionLink());
};
// the version leads to what changed in it; marked until that was looked at (queue 111)
const versionLink = () => el('a', { href: '#/whatsnew', class: `whats-new${version && newerThan(version, seenVersion()) ? ' fresh' : ''}`, title: t('What’s new') },
  version ? `v${version}` : '', el('span', { class: 'fresh-note' }, t('what’s new')));
fetch('/api/health').then((r) => r.json()).then(onHealth).catch(() => {});

// the quick jump (queue 112): the pages of the user's menu and the ones only
// linked from others
function jump() {
  if (!api.isAuthed() || (api.user() || {}).mustChangePassword || (api.user() || {}).secondFactorDue) return;
  document.body.classList.remove('menu-open');
  openPalette([...NAV.flatMap((g) => g.items).filter((it) => mayOpen(it.id, api.user())).map((it) => ({ name: it.label, href: it.route })),
    { name: t('Month report'), href: '#/report' }, { name: t('Port labels'), href: '#/port-labels' }, { name: t('Port speeds'), href: '#/port-speeds' }, { name: t('What’s new'), href: '#/whatsnew' }],
  (href) => { if ((location.hash || '#/') === href) route(0); else location.hash = href; });
}
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.code === 'KeyK') { e.preventDefault(); jump(); } // the key, whatever the keyboard's language
});

// Escape closes the topmost dialog, as a click beside it does (audit D43)
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !e.defaultPrevented) /** @type {HTMLElement} */ ([...document.querySelectorAll('.overlay')].at(-1))?.click();
});

function toggleTheme() {
  const cur = document.documentElement.getAttribute('data-theme');
  const next = cur === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem('mayak_theme', next);
}
document.documentElement.setAttribute('data-theme', localStorage.getItem('mayak_theme') || 'dark');

// a newer Mayak (SPEC M0.8): read once a session, for those who run the
// installation (as Settings); Mayak never updates itself
let newer; // undefined: not asked yet; null: nothing newer
function newerNote(user) {
  const runs = user.role === 'superadmin' || (user.role === 'admin' && !Array.isArray(user.siteScope));
  if (!runs || newer === null) return null;
  const holder = el('div', { class: 'ver newer-note' });
  const fill = () => {
    if (!newer) return;
    const label = tf('Mayak {v} is out', { v: newer.version });
    holder.append(newer.url ? el('a', { href: newer.url, target: '_blank', rel: 'noopener noreferrer' }, label) : label);
  };
  if (newer) fill();
  else {
    newer = null; // one request a session, whatever it answers
    api.get('/api/mayak/update').then((st) => {
      if (st.newer && st.latest) { newer = st.latest; fill(); }
    }).catch(() => {});
  }
  return holder;
}

let activePage = null; // the page shown (for the swipe)
function renderShell(activeId) {
  activePage = activeId;
  clear(root);
  const user = api.user() || {};
  const wsDot = el('span', { class: `ws-state ${wsState() ? 'on' : ''}`, id: 'ws-state' },
    el('span', { class: 'dot' }), wsState() ? t('WS connected') : t('WS offline'));
  const closeMenu = () => document.body.classList.remove('menu-open');

  const sidebar = el('aside', { class: 'sidebar' },
    el('div', { class: 'brand' }, el('span', { class: 'logo' }, '◆'), 'Mayak'),
    el('button', { class: 'jump-btn', onclick: jump }, el('span', { 'aria-hidden': 'true' }, '⌕'), t('Search'), el('kbd', {})), // its keys: styles.css
    ...NAV.map((g) => ({ group: g.group, items: g.items.filter((it) => mayOpen(it.id, user)) })).filter((g) => g.items.length).map((g) => el('div', { class: 'nav-group' }, // queue 144
      el('h4', {}, t(g.group)),
      ...g.items.map((it) => el('a', {
        class: `nav-item ${it.id === activeId ? 'active' : ''}`, href: it.route, 'aria-current': it.id === activeId ? 'page' : null, onclick: closeMenu,
      }, el('span', { class: 'ico', 'aria-hidden': 'true' }, it.ico), t(it.label))),
    )),
    el('div', { class: 'sidebar-footer' },
      el('div', { class: 'user' },
        el('span', { class: 'avatar', style: 'cursor:pointer', tabindex: -1, 'aria-hidden': 'true', title: t('Password and two-factor sign-in'), onclick: openSecurityModal }, (user.username || '?')[0].toUpperCase()),
        el('div', { style: 'cursor:pointer', title: t('Password and two-factor sign-in'), onclick: openSecurityModal }, el('div', {}, user.fullName || user.username || ''),
          el('div', { class: 'muted', style: 'font-size:11px' }, roleName(user.role))),
        el('button', { type: 'button', class: 'foot-act', style: 'margin-left:auto', title: t('Toggle theme'), 'aria-label': t('Toggle theme'), onclick: toggleTheme }, '◐'),
        el('button', { type: 'button', class: 'foot-act', title: t('Logout'), 'aria-label': t('Logout'), onclick: logout }, '⎋'),
      ),
      langPicker(),
      el('div', { class: 'ver' }, versionLink(), el('br'), wsDot, el('br'),
        el('a', { class: 'source-link', href: SOURCE, target: '_blank', rel: 'noopener noreferrer', title: t('Free software under the GNU AGPL, version 3') }, t('Source code'))),
      readOnly ? readOnlyNote() : null,
      newerNote(user),
    ),
  );

  contentEl = el('main', { class: 'main' });
  // phone (SPEC M13): the sidebar becomes a drawer behind the bottom bar's "Menu"
  const bottom = el('nav', { class: 'bottom-bar' },
    ...BOTTOM.map(navById).map((it) => el('a', { href: it.route, class: it.id === activeId ? 'active' : '', onclick: closeMenu },
      el('span', { class: 'ico' }, it.ico), el('span', {}, t(it.label)))),
    el('a', { href: '#search', onclick: (e) => { e.preventDefault(); jump(); } }, el('span', { class: 'ico' }, '⌕'), el('span', {}, t('Search'))),
    el('a', { href: '#menu', onclick: (e) => { e.preventDefault(); document.body.classList.toggle('menu-open'); },
      class: BOTTOM.includes(activeId) ? '' : 'active' }, el('span', { class: 'ico' }, '☰'), el('span', {}, t('Menu'))));
  const scrim = el('div', { class: 'scrim', onclick: closeMenu });
  closeMenu();
  root.append(el('div', { class: 'shell' }, sidebar, scrim, contentEl, bottom));
  return contentEl;
}

const routes = [
  { re: /^#\/$|^#?$/, id: 'dashboard', view: renderDashboard },
  { re: /^#\/devices(?:\?((?:site=\d+|status=[a-z-]+)))?$/, id: 'devices', view: renderDevices },
  { re: /^#\/port-labels$/, id: 'devices', view: renderPortLabels },
  { re: /^#\/port-speeds$/, id: 'devices', view: renderPortSpeeds }, // queue 41
  { re: /^#\/topology(?:\?.*)?$/, id: 'topology', view: renderTopology }, // SPEC M12
  { re: /^#\/scan$/, id: 'scan', view: renderScan }, // SPEC M12, M2.8
  { re: /^#\/devices\/(\d+)(?:\?s=([a-z]+))?$/, id: 'devices', view: renderDeviceDetail }, // s: the section (queue 113)
  { re: /^#\/vlans\/(\d+)$/, id: 'devices', view: renderVlans }, // queue 140
  { re: /^#\/sites$/, id: 'sites', view: renderSites },
  { re: /^#\/availability$/, id: 'availability', view: renderAvailability }, // queue 55
  { re: /^#\/gaps$/, id: 'gaps', view: renderGaps }, // SPEC M3.5
  { re: /^#\/activity$/, id: 'activity', view: renderActivity },
  { re: /^#\/users$/, id: 'users', view: renderUsers },
  { re: /^#\/apikeys$/, id: 'apikeys', view: renderApiKeys },
  { re: /^#\/settings$/, id: 'settings', view: renderSettings },
  { re: /^#\/logs(?:\?.*)?$/, id: 'logs', view: renderLogs },
  { re: /^#\/backups\/sheet$/, id: 'backups', view: renderRestoreSheet }, // queue 197
  { re: /^#\/backups(?:\/([a-z0-9-]+))?$/, id: 'backups', view: (root) => renderBackups(root), part: true }, // part: a place on the page (queue 177)
  { re: /^#\/find$/, id: 'find', view: renderFind },
  { re: /^#\/report(?:\/(\d{4}-\d\d)?)?$/, id: 'availability', view: renderReport }, // queue 76
  { re: /^#\/tunnels$/, id: 'tunnels', view: renderTunnels },
  { re: /^#\/todo$/, id: 'todo', view: renderTodo },
  { re: /^#\/reference(?:\/([a-z0-9-]+))?$/, id: 'reference', view: (root) => renderReference(root), part: true },
  { re: /^#\/commands(?:\?.*)?$/, id: 'commands', view: renderCommands },
  { re: /^#\/templates$/, id: 'templates', view: renderTemplates },
  { re: /^#\/upgrades\/by-hand$/, id: 'upgrades', view: renderUpgradeByHand }, // queue 196
  { re: /^#\/upgrades$/, id: 'upgrades', view: renderUpgrades },
  { re: /^#\/webhooks$/, id: 'webhooks', view: renderWebhooks },
  { re: /^#\/security(?:\/([a-z0-9-]+))?$/, id: 'security', view: (root) => renderSecurity(root), part: true },
  { re: /^#\/whatsnew$/, id: 'whatsnew', view: renderWhatsNew }, // queue 111
];

// Pull to refresh (SPEC M13): on a phone, a pull down from the top of the
// page renders the current page again (no reload, no API cache to clear).
const PULL = 70;
let pullFrom = null;
let pullHint = null;
const phone = () => matchMedia('(max-width: 900px)').matches;
document.addEventListener('touchstart', (e) => {
  pullFrom = phone() && window.scrollY <= 0 && e.touches.length === 1 && !document.querySelector('.overlay') && !document.body.classList.contains('menu-open')
    && !(/** @type {Element} */ (e.target).closest('input, textarea, select, svg.topology')) ? e.touches[0].clientY : null;
}, { passive: true });
document.addEventListener('touchmove', (e) => {
  if (pullFrom === null) return;
  const dy = e.touches[0].clientY - pullFrom;
  if (dy <= 10) { pullHint?.remove(); pullHint = null; return; }
  pullHint ??= document.body.appendChild(el('div', { class: 'pull-hint' }));
  pullHint.textContent = dy > PULL ? t('Release to refresh') : t('Pull to refresh');
  pullHint.classList.toggle('ready', dy > PULL);
}, { passive: true });
document.addEventListener('touchend', () => {
  const ready = pullHint?.classList.contains('ready');
  pullHint?.remove(); pullHint = null; pullFrom = null;
  if (ready) route();
});

// Swipe between tabs (SPEC M13): on a phone, a sideways swipe over the page
// opens the next or the previous page of the bottom bar. Not over anything
// that scrolls sideways itself (wide tables), a field, a chart or the map,
// nor while a sheet or the menu is open; a mostly vertical move is a scroll.
const SWIPE = 80;
let swipe = null;
function scrollsSideways(node) {
  for (let n = node; n && n !== document.body; n = n.parentElement) {
    if (n.scrollWidth > n.clientWidth + 2 && /auto|scroll/.test(getComputedStyle(n).overflowX)) return true;
  }
  return false;
}
document.addEventListener('touchstart', (e) => {
  const tgt = /** @type {Element} */ (e.target);
  swipe = phone() && e.touches.length === 1 && !document.querySelector('.overlay') && !document.body.classList.contains('menu-open')
    && tgt.closest && tgt.closest('main.main') && !tgt.closest('input, textarea, select, svg, canvas, .chart-tabs')
    && !scrollsSideways(tgt) ? { x: e.touches[0].clientX, y: e.touches[0].clientY, t: Date.now() } : null;
}, { passive: true });
document.addEventListener('touchend', (e) => {
  if (!swipe) return;
  const p = e.changedTouches[0];
  const dx = p.clientX - swipe.x;
  const dy = p.clientY - swipe.y;
  const quick = Date.now() - swipe.t < 700;
  swipe = null;
  if (!quick || Math.abs(dx) < SWIPE || Math.abs(dy) > Math.abs(dx) / 2) return;
  const cur = BOTTOM.indexOf(activePage);
  if (cur < 0 || (location.hash || '#/') !== navById(activePage).route) return; // a page of the menu, or a device page: no neighbours
  const next = BOTTOM[cur + (dx < 0 ? 1 : -1)];
  if (next) location.hash = navById(next).route;
}, { passive: true });

// y: how far down the page opens; null: the same page drawn again, left where it is
// showPart: a link into a long page (queue 177) - its place is brought up and,
// when it is folded, opened
function showPart(content, part) {
  const at = content.querySelector(`#${CSS.escape(part)}, [data-part="${part}"]`);
  if (!at) return; // nothing of the kind any more
  if (at instanceof HTMLDetailsElement) at.open = true;
  const head = at.previousElementSibling;
  (head?.matches('h2') ? head : at).scrollIntoView();
}

async function route(y = null) {
  const hash = location.hash || '#/';
  if (!api.isAuthed()) { clear(root); renderLogin(root, boot); return; }
  if (hash === '#/login') { location.hash = '#/'; return; }

  let matched = routes.find((r) => r.re.test(hash));
  const [, param = null, section = null] = (matched && hash.match(matched.re)) || [];
  if (!matched) {
    // known-but-unbuilt nav items render a placeholder
    const navItem = NAV.flatMap((g) => g.items).find((it) => it.route === hash);
    const content = renderShell(navItem ? navItem.id : 'dashboard');
    renderPlaceholder(content, navItem ? t(navItem.label) : t('Not found'));
    return;
  }
  const content = renderShell(matched.id);
  if (y !== null) window.scrollTo(0, 0);
  try {
    await matched.view(content, param);
    if (matched.part && param && !y && content === contentEl) showPart(content, param);
    if (y && content === contentEl) window.scrollTo(0, y); // unless another page was opened meanwhile
    else if (section && y !== null && content === contentEl) showSection(content, section);
    if (server.readOnly && matched.view !== renderUpgradeByHand && ['commands', 'templates', 'upgrades'].includes(matched.id)) {
      content.prepend(el('div', { class: 'err', style: 'margin-bottom:12px' },
        t('Read-only installation (READ_ONLY=true): nothing on this page is sent to a router — runs and upgrades are refused by the server.')));
    }
  } catch (e) {
    clear(content).append(el('div', { class: 'err' }, tf('Error: {err}', { err: e.message })));
  }
}

// live WS badge update without full re-render
onWs((ev) => {
  if (ev.type === 'ws-open' || ev.type === 'ws-close') {
    const badge = document.getElementById('ws-state');
    if (badge) {
      badge.className = `ws-state ${wsState() ? 'on' : ''}`;
      badge.lastChild.textContent = wsState() ? t('WS connected') : t('WS offline');
    }
  }
});

// after a forced step: who the user is now, then the pages
async function reboot() { await api.whoAmI(); boot(); }

async function boot() {
  if (!api.isAuthed()) await api.resume(); // page reload: continue via the refresh cookie
  if (api.isAuthed() && (api.user() || {}).mustChangePassword) {
    renderForcedChange(root, reboot);
    return;
  }
  if (api.isAuthed() && (api.user() || {}).secondFactorDue) { renderForcedSecond(root, reboot); return; }
  if (api.isAuthed()) {
    connectWs(); startTasks();
    if (!version) api.get('/api/health').then(onHealth).catch(() => {});
  }
  route();
}

onAuthEvent((ev) => {
  if (ev === 'signed-out') { forgetPalette(); stopTasks(); clear(root); renderLogin(root, boot); }
  if (ev === 'password-change-required') renderForcedChange(root, reboot);
  if (ev === 'second-factor-required' && !root.querySelector('.second-due')) { // asked for since the page was opened
    stopTasks(); for (const o of document.querySelectorAll('.overlay')) o.remove();
    renderForcedSecond(root, reboot);
  }
});

// another page: a form left open over the last one goes with it (dialog.js
// closes its own, with an answer)
window.addEventListener('hashchange', () => {
  for (const o of document.querySelectorAll('.overlay')) if (!o.querySelector(':scope > .dialog')) o.remove();
});
// A page opens at its top, not as far down as the one before was read. Back
// and forward, and a list opened from one of its own pages (#/devices from
// #/devices/12), open where they were left.
history.scrollRestoration = 'manual';
const leftAt = new Map(); // page → how far down it was left
window.addEventListener('hashchange', (e) => {
  const from = new URL(e.oldURL).hash || '#/';
  const to = location.hash || '#/';
  leftAt.set(from, window.scrollY);
  const seen = history.state !== null || from.startsWith(`${to}/`);
  history.replaceState({ seen: true }, '');
  route(seen ? leftAt.get(to) || 0 : 0);
});
boot();

// installable app (SPEC M13): the service worker keeps only the page's own
// files for an offline start, never API data (public/sw.js)
if ('serviceWorker' in navigator && window.isSecureContext) {
  navigator.serviceWorker.register('/sw.js').catch(() => {});
}
