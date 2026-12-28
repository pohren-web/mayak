import { t, tf, tn } from './i18n.js';
// Active tasks tray (SPEC M6.10): the runs going on and the upgrades due,
// on every page. Nothing is kept in the browser: after a reload, and after
// each "tasks" nudge on the WebSocket, it asks GET /api/tasks again.
import { api } from './api.js';
import { ask, say } from './dialog.js';
import { onWs } from './ws.js';
import { el, clear, duration } from './util.js';

const host = el('div', { class: 'tasks-tray', hidden: true });
let state = null;
let open = false;
let again = null;
let ticker = null;
try { open = sessionStorage.getItem('mayak_tasks_open') === '1'; } catch { /* storage blocked */ }

export function startTasks() {
  if (!host.isConnected) document.body.append(host);
  refresh();
}

export function stopTasks() {
  state = null;
  clearTimeout(again);
  clearInterval(ticker);
  ticker = null;
  host.remove();
}

onWs((ev) => {
  if (!host.isConnected) return;
  if (ev.type === 'tasks' || ev.type === 'ws-open') {
    clearTimeout(again); // a run nudges once per router: one read for a burst
    again = setTimeout(refresh, 250);
  }
});

async function refresh() {
  try {
    state = await api.get('/api/tasks');
  } catch {
    return; // signed out or offline: keep what is shown
  }
  draw();
}

const since = (ms) => {
  if (!ms) return '';
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  return duration(s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m` : `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`);
};

function draw() {
  if (!host.isConnected || !state) return;
  const { runs, schedules, schedulesPaused: paused } = state;
  const busy = runs.length > 0;
  host.hidden = !busy && !schedules.length && !paused;
  clearInterval(ticker);
  ticker = busy ? setInterval(draw, 15000) : null; // "now at … for 3m"
  if (host.hidden) { clear(host); return; }

  const parts = [];
  if (runs.length) parts.push(tf('{n} running', { n: runs.length }));
  if (schedules.length) parts.push(tf('{n} scheduled', { n: schedules.length }));
  if (paused) parts.push(t('schedules paused'));
  const pill = el('button', {
    class: `tasks-pill ${paused ? 'warn' : ''} ${busy ? 'busy' : ''}`, 'aria-expanded': String(open),
    title: open ? t('Hide the active tasks') : t('Show the active tasks'),
    onclick: () => { open = !open; try { sessionStorage.setItem('mayak_tasks_open', open ? '1' : '0'); } catch { /* */ } draw(); },
  }, el('span', { class: 'tasks-ico' }, paused ? '⏸' : busy ? '⟳' : '⏲'), parts.join(' · '));

  const items = [];
  for (const r of runs) {
    const what = r.kind === 'upgrade' ? t('Upgrade') : t('Commands');
    const title = r.own ? what : tf('{what} by {user}', { what, user: r.username });
    const body = [
      el('div', { class: 'tasks-title' }, title,
        el('span', { class: 'tasks-count' }, `${r.ok + r.failed}/${r.total}`),
        r.failed ? el('span', { class: 'tasks-failed' }, tf('{n} failed', { n: r.failed })) : null),
      r.command ? el('div', { class: 'tasks-sub mono' }, r.command) : null,
      el('div', { class: 'tasks-sub' }, r.current ? `${tf('now: {what}', { what: r.current })}${r.currentSince ? ` · ${since(r.currentSince)}` : ''}` : tf('started {t} ago', { t: since(r.startedAt) })),
    ];
    if (r.canStop) {
      // the owner's stop, or an emergency stop of somebody else's run (REVIEW R6)
      body.push(el('button', { class: 'btn sm danger', style: 'margin-top:6px', onclick: async (e) => {
        e.preventDefault(); e.stopPropagation();
        if (!(await ask(tf('Stop {what} (run {id})? The router it is at finishes; the rest is held.', { what: title.toLowerCase(), id: r.id }), { yes: t('Stop'), danger: true }))) return;
        await api.post(`/api/commands/runs/${r.id}/stop`).catch((err) => say(err.message));
        refresh();
      } }, t('Stop')));
    }
    items.push(r.own ? el('a', { class: 'tasks-item', href: `#/commands?run=${r.id}` }, ...body) : el('div', { class: 'tasks-item' }, ...body));
  }
  for (const x of schedules) {
    items.push(el('a', { class: 'tasks-item', href: '#/upgrades' },
      el('div', { class: 'tasks-title' }, x.status === 'running' ? t('Scheduled upgrade running') : t('Scheduled upgrade'),
        el('span', { class: 'tasks-count' }, tn(x.routers, 'router', 'routers'))),
      el('div', { class: 'tasks-sub' }, new Date(x.runAt).toLocaleString(), x.note ? ` · ${x.note}` : '')));
  }
  if (paused) {
    items.push(el('a', { class: 'tasks-item warn', href: '#/upgrades' },
      el('div', { class: 'tasks-title' }, t('Scheduled upgrades are paused')),
      el('div', { class: 'tasks-sub' }, paused)));
  }
  clear(host);
  if (open) host.append(el('div', { class: 'tasks-panel' }, ...items));
  host.append(pill);
}
