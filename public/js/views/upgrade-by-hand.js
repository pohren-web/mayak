import { t, te, tf } from '../i18n.js';
// RouterOS upgrades made by hand (queue 196): the order, what to look at
// first, the commands to paste, and what became of each router while the page
// is open. Mayak sends the routers nothing but its usual polls.
import { api } from '../api.js';
import { el, clear } from '../util.js';
import { say } from '../dialog.js';
import { commandBox } from './hardening.js';

const DAY = 86400000;
const when = (ms) => new Date(ms).toLocaleString();
const mb = (n) => `${(n / 1048576).toFixed(1)} MB`;

export async function renderUpgradeByHand(root) {
  clear(root);
  const { routers, notes, checkedAt } = await api.get('/api/upgrades/by-hand');
  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Upgrade by hand')),
    el('div', { class: 'btn-row no-print' }, el('a', { class: 'btn ghost sm', href: '#/upgrades' }, t('All versions')), el('button', { class: 'btn ghost sm', onclick: () => window.print() }, t('Print')))));
  if (!routers.length) { root.append(el('div', { class: 'card muted', style: 'padding:14px' }, t('Every router runs the latest version of its channel.'))); return; }
  root.append(el('div', { class: 'card', style: 'padding:12px 16px;font-size:13px' },
    Date.now() - checkedAt > 2 * DAY ? el('p', { style: 'margin-top:0;color:var(--amber)' }, tf('The versions were last checked on {date}: look on the page "Upgrades" first.', { date: checkedAt ? when(checkedAt) : '–' })) : null,
    el('ol', { style: 'margin:0;padding-left:20px' },
      el('li', {}, t('One router at a time, at a quiet hour: each is away for 2 to 5 minutes. The list begins with those the fewest depend on; take first one that is easy to reach.')),
      el('li', {}, t('A fresh backup first. Never switch the power off while the router installs.')),
      el('li', {}, t('Go on only when Mayak shows "Done" and what people use works. If a router does not come back in 15 minutes, stop: it has to be looked at on the spot.')))),
  notes.length ? el('div', { class: 'card', style: 'padding:12px 16px;font-size:13px;margin-top:10px;color:var(--amber)' }, ...notes.map((n) => el('div', {}, te(n)))) : '');
  const states = new Map();
  const list = el('div');
  root.append(list);
  routers.forEach((r, i) => {
    const state = el('span', { class: 'badge unknown' });
    const saved = el('div', { style: 'font-size:13px;margin-top:4px' });
    const fresh = (at) => at && Date.now() - at < DAY;
    const savedText = (at) => (fresh(at) ? tf('Backup of {date}', { date: when(at) }) : at ? tf('The last backup is of {date}.', { date: when(at) }) : t('There is no backup.'));
    const showSaved = (at) => clear(saved).append(el('span', { style: `color:var(--${fresh(at) ? 'green' : 'amber'})` }, savedText(at)), ' ',
    el('button', { class: 'btn ghost sm no-print', onclick: async (e) => {
      e.target.disabled = true;
      try { const b = await api.post(`/api/devices/${r.id}/backup`); if (!b.complete) throw new Error(t('the backup is not complete: see the page of the router')); showSaved(Date.now()); } catch (err) { say(err.message); e.target.disabled = false; }
    } }, t('Back up now')));
    showSaved(r.backupAt);
    states.set(r.id, { state, r });
    list.append(el('div', { class: 'card', 'data-hand': r.name, style: 'padding:12px 16px;margin-top:10px' },
      el('div', { style: 'display:flex;flex-wrap:wrap;gap:10px;align-items:center' }, el('b', {}, `${i + 1}.`), el('a', { href: `#/devices/${r.id}` }, el('b', {}, r.name)),
        el('span', { class: 'muted' }, [r.site, r.board].filter(Boolean).join(' · ')), el('span', { class: 'mono' }, `${r.from} → ${r.to}`), state),
      r.gateway ? el('div', { style: 'font-size:13px;margin-top:4px' }, t('The internet of its site goes through it: while it restarts, the site is offline.')) : null,
      r.depend ? el('div', { class: 'muted', style: 'font-size:13px;margin-top:4px' }, tf('Connected through it: about {n}.', { n: r.depend })) : null,
      r.diskFree != null && r.diskTotal <= 20 * 1048576 && r.diskFree < 1048576 ? el('div', { style: 'font-size:13px;margin-top:4px;color:var(--amber)' }, tf('Little room: {n} free. Remove what is not needed from Files first, or the installation fails.', { n: mb(r.diskFree) })) : null,
      saved,
      el('div', { style: 'font-size:13px;margin-top:8px' }, tf('1. Look what the router offers; it must be {v}:', { v: r.to })), commandBox('/system package update check-for-updates'),
      el('div', { style: 'font-size:13px;margin-top:8px' }, t('2. Install; the router restarts by itself:')), commandBox('/system package update install'),
      r.routerBoard ? el('div', { style: 'font-size:13px;margin-top:8px' }, t('3. When it is back, its own firmware. Two commands, one after the other; answer "y" to each. It restarts once more:')) : null,
      r.routerBoard ? commandBox('/system routerboard upgrade') : null, r.routerBoard ? commandBox('/system reboot') : null));
  });
  const draw = (now) => {
    for (const [id, { state, r }] of states) {
      const d = now.get(id);
      const [cls, text] = !d ? ['unknown', '–'] : d.installed === r.to || d.state !== 'behind' && d.status === 'online' ? ['online', tf('Done: {v}', { v: d.installed })]
        : d.status !== 'online' ? ['offline', t('Does not answer')] : ['stale', t('Still to do')];
      state.className = `badge ${cls}`;
      clear(state).append(el('span', { class: 'dot' }), text);
    }
  };
  draw(new Map(routers.map((r) => [r.id, { installed: r.from, state: 'behind', status: r.status }])));
  const timer = setInterval(async () => {
    if (!list.isConnected) { clearInterval(timer); return; }
    try { draw(new Map((await api.get('/api/upgrades')).devices.map((d) => [d.id, d]))); } catch { /* the next time */ }
  }, 15000);
}
