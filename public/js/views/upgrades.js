import { t, te, tf, tn } from '../i18n.js';
// Upgrades, read-only part (SPEC M6.6): the latest RouterOS of every channel,
// where each router stands, its RouterBOARD firmware, and release notes with
// the important and CVE lines first. Installing comes later, with its own
// confirmation and safety stop.
import { api } from '../api.js';
import { ask, say } from '../dialog.js';
import { el, clear, server, fmtDate } from '../util.js';
import { confirmAction, poeNotes } from './runas.js';
import { ackButton } from './acks.js';

const STATE = { current: ['online', t('Current')], behind: ['stale', t('Update available')], newer: ['unknown', t('Newer than its channel')], unknown: ['disabled', t('Unknown')] };
const badge = ([cls, label]) => el('span', { class: `badge ${cls}` }, el('span', { class: 'dot' }), label);
const day = (ms) => (ms ? new Date(ms).toLocaleDateString() : '–');

export async function renderUpgrades(root) {
  clear(root);
  const me = api.user() || {};
  const canCheck = ['operator', 'admin', 'superadmin'].includes(me.role);
  const canUpgrade = canCheck && !me.apiKey && !server.readOnly; // SPEC M16.6: nothing to press that would be refused
  const picked = new Set();
  const [v, presets] = await Promise.all([api.get('/api/upgrades'), canUpgrade ? api.get('/api/presets').catch(() => []) : []]);
  const ch = Object.fromEntries(v.channels.map((c) => [c.channel, c]));
  const checkedAt = Math.max(0, ...v.channels.map((c) => c.checkedAt));

  const feedChip = v.feed.enabled
    ? el('span', { class: 'chip', title: t('Versions come from MikroTik\'s upgrade server (Settings → Updates)') },
      checkedAt ? tf('checked {t}', { t: new Date(checkedAt).toLocaleString() }) : t('not checked yet'))
    : el('span', { class: 'chip', style: 'color:var(--amber)' }, t('version feed off (Settings → Updates)'));
  const err = el('div', { class: 'err' }, v.feed.error ? tf('Last check: {err}', { err: v.feed.error }) : '');
  root.append(el('div', { class: 'page-head' },
    el('div', { style: 'display:flex;align-items:center;gap:12px' }, el('h1', {}, t('Upgrades')), feedChip),
    el('div', { class: 'btn-row' }, canCheck && v.devices.some((d) => d.state === 'behind' && !d.acked) ? el('a', { class: 'btn ghost sm', href: '#/upgrades/by-hand' }, t('Upgrade by hand…')) : null, canCheck && v.feed.enabled ? el('button', { class: 'btn ghost sm', onclick: check }, t('Check now')) : null)), err);

  // channels
  root.append(el('div', { class: 'metric-cards' }, ...['stable', 'long-term', 'testing', 'development'].map((c) => el('div', { class: 'metric-card' },
    el('div', { class: 'k' }, c),
    el('div', { class: 'v', style: 'font-size:22px' }, ch[c]?.version || '–'),
    el('div', { class: 'muted', style: 'font-size:12px;margin-top:4px' }, ch[c] ? `${tf('released {t}', { t: day(ch[c].released) })} · ` : '',
      ch[c] ? el('a', { href: '#', onclick: (e) => { e.preventDefault(); showNotes(`version=${ch[c].version}`, `RouterOS ${ch[c].version}`); } }, t('release notes')) : null)))));

  // the fleet
  const rows = v.devices;
  const counts = {
    all: rows.length,
    behind: rows.filter((d) => d.state === 'behind' && !d.acked).length,
    acked: rows.filter((d) => d.acked).length,
    fw: rows.filter((d) => d.firmwareBehind).length,
    unknown: rows.filter((d) => d.state === 'unknown').length,
  };
  const show = el('select', { style: 'max-width:260px' },
    el('option', { value: 'all' }, tf('All routers ({n})', { n: counts.all })),
    el('option', { value: 'behind' }, tf('Update available ({n})', { n: counts.behind })),
    el('option', { value: 'fw' }, tf('Firmware behind ({n})', { n: counts.fw })),
    counts.acked ? el('option', { value: 'acked' }, tf('Acknowledged ({n})', { n: counts.acked })) : null,
    el('option', { value: 'unknown' }, tf('Unknown ({n})', { n: counts.unknown })));
  const tbody = el('tbody');
  const upBtn = el('button', { class: 'btn sm', onclick: upgradeSelected, disabled: true }, t('Upgrade selected…'));
  const schedBtn = el('button', { class: 'btn ghost sm', onclick: scheduleSelected, disabled: true }, t('Schedule…'));
  // a preset (SPEC M6.8) selects its routers that are behind; nothing runs before a confirmation
  const presetSel = el('select', { style: 'max-width:200px', title: t('Presets are saved filters (Commands page)'), onchange: async () => {
    const p = presets.find((x) => String(x.id) === presetSel.value);
    presetSel.value = '';
    if (!p) return;
    try {
      const r = await api.get(`/api/commands/targets?filter=${encodeURIComponent(p.filter)}`);
      const match = new Set(r.devices.map((t) => t.id));
      const pick = rows.filter((d) => match.has(d.id) && d.state === 'behind' && !d.acked && d.canTakeCommands);
      picked.clear();
      pick.forEach((d) => picked.add(d.id));
      if (!pick.length) say(tf('No router of the preset "{name}" needs an upgrade now ({n} match its filter).', { name: p.name, n: match.size }));
      draw();
    } catch (e) { say(e.message); }
  } }, el('option', { value: '' }, t('Select by preset…')), ...presets.map((p) => el('option', { value: p.id, title: p.filter }, p.name)));
  const draw = () => {
    const pick = { all: () => true, behind: (d) => d.state === 'behind' && !d.acked, fw: (d) => d.firmwareBehind, unknown: (d) => d.state === 'unknown', acked: (d) => d.acked }[show.value];
    clear(tbody).append(...rows.filter(pick).map((d) => el('tr', {},
      canUpgrade ? el('td', {}, d.state === 'behind' && d.canTakeCommands
        ? el('input', { type: 'checkbox', checked: picked.has(d.id), onchange: (e) => { e.target.checked ? picked.add(d.id) : picked.delete(d.id); draw(); } })
        : (d.state === 'behind' ? el('span', { class: 'muted', title: te(d.why) }, '—') : null)) : null,
      el('td', { class: 'name' }, el('a', { href: `#/devices/${d.id}` }, d.name)),
      el('td', {}, d.site || '–'),
      el('td', {}, d.channel || '–'),
      el('td', { class: 'mono' }, d.installed || '–'),
      el('td', { class: 'mono' }, d.latest || '–'),
      el('td', {}, badge(STATE[d.state] || STATE.unknown),
        d.securityFixes ? el('a', { class: 'pill', href: '#/security', style: 'margin-left:6px;background:rgba(210,153,34,.14);color:var(--amber)', title: t('Newer versions of its branch fix security issues (Security page)') },
          tf('⛨ Security fixes: {n}', { n: d.securityFixes })) : null,
        d.acked ? el('span', { class: 'pill', style: 'margin-left:6px', title: `${d.acked.reason} — ${d.acked.by}, ${d.acked.until ? tf('until {t}', { t: fmtDate(d.acked.until) }) : tf('until a version newer than {v}', { v: d.acked.release })} ${t('(Security page → Acknowledged)')}` }, t('acknowledged'))
          : (d.state === 'behind' ? el('span', { style: 'margin-left:6px' }, ackButton({ kind: 'upgrade', deviceIds: [d.id], what: `${d.name}: ${d.installed} → ${d.latest}`, release: true }, () => renderUpgrades(root))) : null)),
      el('td', { class: 'mono', style: d.firmwareBehind ? 'color:var(--amber)' : '' },
        d.firmwareCurrent ? `${d.firmwareCurrent}${d.firmwareBehind ? ` → ${d.firmwareUpgrade}` : ''}` : '–'),
      el('td', {}, d.state === 'behind'
        ? el('button', { class: 'btn ghost sm', onclick: () => showNotes(`from=${d.installed}&to=${d.latest}`, `${d.name}: ${d.installed} → ${d.latest}`) }, t('What\'s new'))
        : null))));
    upBtn.textContent = picked.size ? tf('Upgrade {routers}…', { routers: tn(picked.size, 'router', 'routers') }) : t('Upgrade selected…');
    upBtn.disabled = !picked.size;
    schedBtn.disabled = !picked.size;
  };
  show.addEventListener('change', draw);
  root.append(el('h2', { class: 'section' }, t('Routers '), show,
    canUpgrade && counts.behind ? el('span', { style: 'margin-left:12px' },
      el('button', { class: 'btn ghost sm', onclick: () => { rows.filter((d) => d.state === 'behind' && !d.acked && d.canTakeCommands).forEach((d) => picked.add(d.id)); draw(); } }, t('Select all behind')), ' ',
      presets.length ? presetSel : null, ' ', upBtn, ' ', schedBtn) : null),
    el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[canUpgrade ? '' : null, 'Router', 'Site', 'Channel', 'Installed', 'Latest in channel', '', 'Firmware', ''].filter((h) => h !== null).map((h) => el('th', {}, t(h))))), tbody)),
    el('p', { class: 'muted', style: 'font-size:12px;margin-top:10px' },
      t('Firmware "a → b": the RouterBOARD firmware is older than the one the installed RouterOS brings. '),
      t('Filter words for Commands: status:behind, status:fw-behind, ros:<7.24, fw:<7.24. '),
      t('Upgrades run one router after another: backup, install, reboot, back with the new version — never a downgrade. '),
      t('RouterBOARD firmware is not upgraded from here yet.')));
  draw();

  // scheduled upgrades (SPEC M6.8)
  const sched = await api.get('/api/upgrades/schedules').catch(() => ({ schedules: [], paused: '' }));
  const STATUS = { pending: ['unknown', t('Pending')], starting: ['unknown', t('Starting')], running: ['unknown', t('Running')], done: ['online', t('Done')], stopped: ['offline', t('Stopped')], failed: ['offline', t('Failed')], cancelled: ['disabled', t('Cancelled')] };
  root.append(el('div', {}, el('h2', { class: 'section' }, t('Scheduled upgrades')),
    sched.paused ? el('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:12px;border-color:var(--amber)' },
      el('b', { style: 'color:var(--amber)' }, t('⏸ Scheduled upgrades are paused')),
      el('div', { class: 'muted', style: 'margin:4px 0 8px' }, sched.paused),
      canUpgrade ? el('button', { class: 'btn sm', onclick: async () => {
        if (!(await ask(t('Resume scheduled upgrades? Pending schedules whose time has come start at once.'), { yes: t('Resume'), danger: true }))) return;
        await api.post('/api/upgrades/schedules/resume', { confirm: true }).catch((e) => say(e.message));
        renderUpgrades(root);
      } }, t('Resume')) : null) : null,
    sched.schedules.length ? el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('When'), t('Routers'), t('By'), t('Result'), ''].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...sched.schedules.map((x) => el('tr', {},
        el('td', { style: 'white-space:nowrap' }, new Date(x.runAt).toLocaleString(), x.note ? el('div', { class: 'muted', style: 'font-size:12px' }, x.note) : null),
        el('td', { style: 'font-size:12px' }, ...x.plan.map((p) => el('div', {}, `${p.name}: ${p.from} → ${p.to}`))),
        el('td', {}, x.username),
        el('td', {}, el('span', { class: `badge ${(STATUS[x.status] || STATUS.pending)[0]}` }, el('span', { class: 'dot' }), (STATUS[x.status] || STATUS.pending)[1]),
          x.reason ? el('div', { class: 'muted', style: 'font-size:12px;max-width:360px' }, x.reason) : null),
        el('td', { style: 'white-space:nowrap' },
          x.runId && !server.readOnly ? el('a', { class: 'btn ghost sm', href: `#/commands?run=${x.runId}` }, t('Run')) : null,
          x.status === 'pending' && canUpgrade ? el('button', { class: 'btn ghost sm', onclick: async () => {
            if (!(await ask(t('Cancel this scheduled upgrade? The routers stay on the version they have.'), { yes: t('Cancel the upgrade'), danger: true }))) return;
            await api.del(`/api/upgrades/schedules/${x.id}`).catch((e) => say(e.message));
            renderUpgrades(root);
          } }, t('Cancel')) : null))))))
      : el('div', { class: 'card muted', style: 'padding:14px' }, t('No scheduled upgrades.'))));

  // what the server would run, in its order (PoE-aware), before confirming
  async function planOf(schedule) {
    try {
      const plan = await api.post('/api/upgrades/plan', { deviceIds: rows.filter((d) => picked.has(d.id)).map((d) => d.id), schedule });
      if (!plan.refused.length) return plan;
      say((schedule ? tf('These routers cannot be upgraded by a schedule:\n\n{list}', { list: plan.refused.join('\n') }) : tf('These routers cannot be upgraded now:\n\n{list}', { list: plan.refused.join('\n') })));
    } catch (e) { say(e.message); }
    return null;
  }
  // the versions being confirmed: the server refuses when others came out meanwhile
  const shown = (plan) => Object.fromEntries(plan.items.map((x) => [x.deviceId, x.to]));
  const planLines = (plan) => plan.items.map((x, i) => `${i + 1}. ${x.name}: ${x.from} → ${x.to} (${x.channel})`).join('\n');

  async function scheduleSelected() {
    const plan = await planOf(true);
    if (!plan) return;
    const next = new Date();
    next.setDate(next.getDate() + (next.getHours() >= 3 ? 1 : 0));
    next.setHours(3, 0, 0, 0);
    const pad = (n) => String(n).padStart(2, '0');
    const when = el('input', { type: 'datetime-local', value: `${next.getFullYear()}-${pad(next.getMonth() + 1)}-${pad(next.getDate())}T03:00` });
    const note = el('input', { placeholder: t('e.g. maintenance window'), maxlength: 200 });
    const err = el('div', { class: 'err' });
    const go = async () => {
      err.textContent = '';
      const runAt = new Date(when.value).getTime();
      if (!runAt) { err.textContent = t('Pick a date and time.'); return; }
      try {
        await api.post('/api/upgrades/schedules', { deviceIds: plan.items.map((x) => x.deviceId), versions: shown(plan), runAt, note: note.value, confirm: true });
        overlay.remove();
        renderUpgrades(root);
      } catch (e) { err.textContent = e.message; }
    };
    const box = el('div', { class: 'modal', style: 'width:560px' },
      el('h3', {}, tf('Schedule the upgrade of {routers}', { routers: tn(plan.items.length, 'router', 'routers') })),
      el('pre', { class: 'cmd-preview' }, planLines(plan)),
      plan.notes.length ? poeNotes(plan.notes) : null,
      el('div', { class: 'row2', style: 'margin-top:10px' },
        el('div', { class: 'field' }, el('label', {}, t('When (your local time)')), when),
        el('div', { class: 'field' }, el('label', {}, t('Note')), note)),
      el('p', { class: 'muted', style: 'font-size:12px' },
        t('The versions above are pinned now: at that time a router is upgraded only if it still runs its version and its channel still offers exactly the one above. '),
        t('It runs with each router\'s account for changes (device settings) — nobody will be there to give one; a router without it and with a read-only account is refused now. '),
        t('Anything that fails, or a router that does not come back, stops the run and pauses all schedules until someone resumes them.')),
      err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
        el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
        el('button', { class: 'btn danger', onclick: go }, t('Schedule'))));
    const overlay = el('div', { class: 'overlay' }, box);
    document.body.append(overlay);
  }

  async function upgradeSelected() {
    const plan = await planOf(false);
    if (!plan) return;
    const res = await confirmAction({
      title: tf('Upgrade RouterOS on {routers}?', { routers: tn(plan.items.length, 'router', 'routers') }), danger: true, submit: t('Upgrade'), readOnly: true,
      command: planLines(plan), notes: plan.notes,
      text: t('One router after another: a configuration backup (none, no upgrade), then the router downloads the new version and reboots, and must come back running it (up to 15 minutes). The first failure stops the run and holds the rest; a router that does not come back stops it at once. Never a downgrade. RouterOS allows installing only to an account with the "policy" permission — give one for this run if the stored account lacks it.'),
      run: (runAs) => api.post('/api/upgrades/runs', { deviceIds: plan.items.map((x) => x.deviceId), versions: shown(plan), confirm: true, runAs }),
    });
    if (res) location.hash = `#/commands?run=${res.id}`;
  }

  async function check() {
    err.textContent = '';
    try {
      const r = await api.post('/api/upgrades/check');
      if (r.error) say(tf('Some channels did not answer: {err}', { err: r.error }));
      renderUpgrades(root);
    } catch (e) { err.textContent = e.message; }
  }
}

// Release notes of one version or of every version an upgrade brings.
export async function showNotes(query, title) {
  const body = el('div', { class: 'spinner' }, t('Loading release notes…'));
  const box = el('div', { class: 'modal', style: 'width:760px' }, el('h3', {}, title), body,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:10px' }, el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Close'))));
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
  document.body.append(overlay);
  try {
    const list = await api.get(`/api/upgrades/notes?${query}`);
    const important = list.flatMap((n) => n.entries.filter((e) => e.important || e.cves.length).map((e) => ({ ...e, version: n.version })));
    clear(body).className = '';
    if (list.length > 1 && important.length) {
      body.append(el('div', { class: 'card', style: 'padding:10px 12px;border-color:var(--amber);margin-bottom:12px' },
        el('div', { style: 'color:var(--amber);font-weight:600;margin-bottom:4px' }, tf('Read first ({n})', { n: important.length })),
        ...important.map((e) => entry(e, true))));
    }
    for (const n of list) {
      body.append(el('h4', { style: 'margin:14px 0 6px' }, `${n.version}`, el('span', { class: 'muted', style: 'font-weight:400;font-size:12px;margin-left:8px' }, n.date || '')),
        ...n.entries.map((e) => entry(e, false)),
        ...n.other.map((p) => el('p', { class: 'muted', style: 'font-size:12px;margin:6px 0' }, p)));
    }
    if (!list.length) body.append(el('p', { class: 'muted' }, t('No release notes.')));
  } catch (e) {
    clear(body).className = 'err';
    body.textContent = e.message;
  }
}

function entry(e, withVersion) {
  return el('div', { style: 'font-size:13px;margin:3px 0;display:flex;gap:6px;align-items:baseline' },
    e.important ? el('span', { class: 'pill', style: 'background:rgba(248,81,73,.15);color:var(--red)' }, '!') : null,
    ...e.cves.map((c) => el('span', { class: 'pill', style: 'background:rgba(248,81,73,.15);color:var(--red)' }, c)),
    withVersion ? el('span', { class: 'pill' }, e.version) : null,
    e.component ? el('span', { class: 'pill tag' }, e.component) : null,
    el('span', {}, e.text));
}
