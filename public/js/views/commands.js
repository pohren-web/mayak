import { t, te, tf, tn, t as tr, warningText } from '../i18n.js';
// Bulk commands (SPEC M6.1–M6.4, ADR-0005): pick the routers with the filter
// language, site and tag chips, and ticks; write the command; confirm it
// with the exact list; watch it run one router after another with the
// safety stop; the history of your own runs.
import { api } from '../api.js';
import { ask, askText, say } from '../dialog.js';
import { onWs } from '../ws.js';
import { el, clear, server } from '../util.js';
import { cefCommands, cefLook } from '../syslog-setup.js';
import { confirmAction } from './runas.js';

const RESULT = { pending: ['disabled', t('Pending')], running: ['unknown', t('Running…')], ok: ['online', 'OK'], failed: ['offline', t('Failed')], held: ['stale', t('Held')] };
const RUN = { running: ['unknown', t('Running')], done: ['online', t('Done')], stopped: ['stale', t('Stopped')], interrupted: ['offline', t('Interrupted')] };
const badge = (map, s) => { const [cls, label] = map[s] || ['unknown', s]; return el('span', { class: `badge ${cls}` }, el('span', { class: 'dot' }), label); };
const when = (ms) => (ms ? new Date(ms).toLocaleString() : '–');

export async function renderCommands(root) {
  clear(root);
  const me = api.user() || {};
  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Commands'))));
  if (!['operator', 'admin', 'superadmin'].includes(me.role) || me.apiKey) {
    root.append(el('div', { class: 'card muted', style: 'padding:16px' }, t('Commands are for operators and admins.')));
    return;
  }
  if (server.readOnly) return; // SPEC M16.6: the note on top says why; the server refuses the whole page
  const [sites, tags, templates] = await Promise.all([api.get('/api/sites'), api.get('/api/devices/meta/tags'), api.get('/api/templates').catch(() => [])]);
  const receiver = await api.get('/api/logs/receiver').catch(() => null);
  const hashParams = new URLSearchParams(location.hash.split('?')[1] || '');
  const wantTemplate = hashParams.get('template');

  // ---- targets ----
  const filter = el('input', { placeholder: t('e.g.') + '  site:HQ tag:core -status:offline   ros:<7.24   name:/^sw-/', spellcheck: 'false', style: 'flex:1;min-width:260px' });
  const chips = el('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;margin-top:8px' },
    ...sites.map((s) => chip(`site:${quote(s.name)}`, `⚲ ${s.name}`)),
    ...tags.map((t) => chip(`tag:${quote(t)}`, `# ${t}`)));
  // presets (SPEC M6.8): named filters, shared with who sees every site a
  // preset was made for; changed by its owner or an admin of those sites (REVIEW R21)
  const presetsBox = el('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:8px' });
  let presets = [];
  const help = el('details', { style: 'margin-top:8px' }, el('summary', { class: 'muted', style: 'cursor:pointer;font-size:12px' }, t('Filter language')),
    el('div', { class: 'muted', style: 'font-size:12px;line-height:1.7;margin-top:6px' },
      t('Words: '), el('code', {}, 'name: host: site: model: channel:'), t(' (contains, or '), el('code', {}, '/regex/'), '), ',
      el('code', {}, 'tag:'), t(' (exact), '), el('code', {}, 'ros:7.24  ros:>=7.23  ros:<7.24.4'), ', ',
      el('code', {}, 'status:online|offline|stale|behind|current|unchecked'), ', ', el('code', {}, 'role:router|switch|ap'), '. ',
      el('code', {}, '-key:value'), t(' excludes; plain text matches name or host. The same key twice = either; different keys = all. '),
      t('behind / current come from the last update check. Disabled and SNMP-only routers never take commands.')));
  const count = el('span', { class: 'muted', style: 'font-size:13px' });
  const tbody = el('tbody');
  const filterErr = el('div', { class: 'err' });
  let targets = [];
  const picked = new Set();

  root.append(el('div', { class: 'card', style: 'padding:16px 18px;margin-bottom:16px' },
    el('h3', { style: 'margin:0 0 10px' }, t('1. Routers')),
    el('div', { class: 'toolbar', style: 'margin-bottom:0' }, filter,
      el('button', { class: 'btn ghost sm', onclick: () => { targets.filter((t) => t.eligible).forEach((t) => picked.add(t.id)); draw(); } }, t('Select all')),
      el('button', { class: 'btn ghost sm', onclick: () => { picked.clear(); draw(); } }, t('Select none'))),
    chips, presetsBox, help, filterErr,
    el('div', { style: 'max-height:340px;overflow:auto;margin-top:10px' }, el('table', {},
      el('thead', {}, el('tr', {}, ...['', 'Router', 'Site', 'Status', 'RouterOS', 'Model', ''].map((h) => el('th', {}, t(h))))), tbody)),
    el('div', { style: 'margin-top:8px' }, count)));

  async function loadPresets() {
    presets = await api.get('/api/presets').catch(() => []);
    clear(presetsBox).append(el('span', { class: 'muted', style: 'font-size:12px' }, presets.length ? t('Presets:') : t('No presets yet.')),
      ...presets.map((p) => el('span', { class: 'pill', style: 'display:inline-flex;gap:6px;align-items:center' },
        el('a', { href: '#', title: p.filter, onclick: (e) => { e.preventDefault(); filter.value = p.filter; picked.clear(); targets = []; load(); } }, p.name),
        p.mayChange ? el('span', { style: 'cursor:pointer', title: tf('Delete the preset {name}', { name: p.name }), onclick: async () => {
          if (!(await ask(tf('Delete the preset "{name}"? Routers are not touched.\n\n{filter}', { name: p.name, filter: p.filter }), { yes: t('Delete'), danger: true }))) return;
          await api.del(`/api/presets/${p.id}`).catch((e) => say(e.message));
          loadPresets();
        } }, '×') : null)),
      el('button', { class: 'btn ghost sm', onclick: savePreset, title: t('Keep the filter above under a name, for Commands and Upgrades') }, t('Save filter as preset…')));
  }
  async function savePreset() {
    const f = filter.value.trim();
    if (!f) { say(t('Type a filter first.')); return; }
    const [name] = await askText(f, [{ label: t('Name of the preset') }], { yes: t('Save') }) || [];
    if (!name) return;
    const same = presets.find((p) => p.name.toLowerCase() === name.toLowerCase());
    try {
      if (same && !same.mayChange) { say(tf('The preset "{name}" is somebody else\'s: only its owner or an admin changes it. Pick another name.', { name: same.name })); return; }
      if (same) {
        if (!(await ask(tf('Replace the filter of "{name}"?\n\n{old}\n→\n{new}', { name: same.name, old: same.filter, new: f }), { yes: t('Replace') }))) return;
        await api.put(`/api/presets/${same.id}`, { name, filter: f });
      } else {
        await api.post('/api/presets', { name, filter: f });
      }
    } catch (e) { say(e.message); }
    loadPresets();
  }
  loadPresets();

  function chip(token, label) {
    return el('button', { class: 'pill tag', style: 'border:0;cursor:pointer', onclick: () => {
      const words = filter.value.trim() ? filter.value.trim().split(/\s+(?=(?:[^"]*"[^"]*")*[^"]*$)/) : [];
      const i = words.indexOf(token);
      if (i >= 0) words.splice(i, 1); else words.push(token);
      filter.value = words.join(' ');
      load();
    } }, label);
  }
  function draw() {
    clear(tbody).append(...targets.map((x) => el('tr', { class: x.eligible ? '' : 'muted' },
      el('td', {}, el('input', { type: 'checkbox', disabled: !x.eligible, checked: picked.has(x.id), onchange: (e) => { e.target.checked ? picked.add(x.id) : picked.delete(x.id); draw(); } })),
      el('td', { class: 'name' }, el('a', { href: `#/devices/${x.id}` }, x.name)),
      el('td', {}, x.site || '–'),
      el('td', {}, badge({ online: ['online', t('Online')], offline: ['offline', t('Offline')] }, x.status)),
      el('td', {}, x.routeros || '–'),
      el('td', {}, x.board || '–'),
      el('td', { class: 'muted', style: 'font-size:12px' }, x.eligible ? (x.readOnly ? t('read-only account: needs run-as') : '') : te(x.reason)))));
    const n = targets.filter((t) => picked.has(t.id)).length;
    count.textContent = tf('{n} selected of {m} that match the filter', { n, m: targets.length });
    runBtn.textContent = n ? tf('Run on {routers}…', { routers: tn(n, 'router', 'routers') }) : t('Run…');
    runBtn.disabled = !n;
  }
  let timer;
  async function load() {
    filterErr.textContent = '';
    try {
      const r = await api.get(`/api/commands/targets?filter=${encodeURIComponent(filter.value)}`);
      const fresh = !targets.length;
      targets = r.devices;
      // what left the filter is unselected; new matches are not selected silently
      const shown = new Set(targets.map((t) => t.id));
      for (const id of [...picked]) if (!shown.has(id)) picked.delete(id);
      if (fresh && filter.value.trim()) targets.filter((t) => t.eligible).forEach((t) => picked.add(t.id));
    } catch (e) { filterErr.textContent = e.message; }
    draw();
  }
  filter.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(load, 300); });

  // ---- command ----
  const command = el('textarea', { rows: 6, spellcheck: 'false', placeholder: '/system identity print\n' + t('(one or more RouterOS commands; the router stops at the first error)'),
    style: 'width:100%;font-family:ui-monospace,Consolas,monospace;font-size:13px' });
  const stopAfter = el('input', { type: 'number', min: 0, max: 1000, value: 1, style: 'width:70px' });
  const stopPercent = el('input', { type: 'number', min: 0, max: 100, value: 0, style: 'width:70px' });
  const reach = el('input', { type: 'checkbox', checked: true });
  const runBtn = el('button', { class: 'btn', disabled: true, onclick: () => start() }, t('Run…'));
  // an undo timer on each router (ADR-0013): the router takes the command back
  // by itself unless Mayak gets in again after it and confirms
  const undo = el('textarea', { rows: 3, spellcheck: 'false', placeholder: '/system identity set name=old-name',
    style: 'width:100%;font-family:ui-monospace,Consolas,monospace;font-size:13px' });
  const undoAfter = el('select', {}, ...[[120, t('2 minutes')], [300, t('5 minutes')], [600, t('10 minutes')]].map(([v, label]) => el('option', { value: v }, label)));
  const undoBox = el('details', { style: 'margin-top:10px' },
    el('summary', { style: 'cursor:pointer;font-size:13px' }, t('Take it back by itself if the router is cut off')),
    el('div', { class: 'muted', style: 'font-size:12px;margin:6px 0' },
      t('Write the commands that undo the ones above. Each router gets them as a timer before the command. Mayak then signs in anew: if that works, the timer goes; if not, the router undoes the command by itself, also after a reboot. They may run twice, so write them so that this does no harm. No passwords here: the router writes these commands into its log.')),
    undo,
    el('label', { class: 'check-inline', style: 'margin-top:6px' }, t('Wait for the confirmation'), undoAfter));
  // a template fills the command (SPEC M6.5); a script template becomes its deploy command
  let warnings = [];
  let fromTemplate = null; // { name, updatedBy, updatedAt }: the confirmation names who changed it last (REVIEW R15)
  const warnBox = el('div', { style: 'color:var(--amber);font-size:12px;margin-top:6px' });
  const showWarnings = () => { warnBox.textContent = warnings.length ? `⚠ ${warnings.map(warningText).join('; ')}` : ''; };
  const replace = el('input', { type: 'checkbox' });
  const runOnce = el('input', { type: 'checkbox' });
  const scriptOpts = el('span', { style: 'display:none' },
    el('label', { class: 'check-inline' }, replace, t('replace the script where the router has one')), ' ',
    el('label', { class: 'check-inline' }, runOnce, t('run it once after deploying')));
  // the ready-made one (queue 129): the router's log to this Mayak; first a run
  // that only tells what would change, then the commands themselves
  const canLog = !!receiver?.port && !!receiver.serverAddresses?.length;
  const logTo = el('select', { title: t('Address of this server as the router reaches it') }, ...(receiver?.serverAddresses || []).map((a) => el('option', { value: a }, a)));
  const logOpts = el('span', { style: 'display:none' }, el('label', { class: 'check-inline' }, t('Send to'), logTo), ' ',
    el('button', { class: 'btn ghost sm', onclick: () => start(true) }, t('Show what would change…')));
  const picker = el('select', { style: 'max-width:320px' }, el('option', { value: '' }, t('From a template…')),
    canLog ? el('option', { value: 'log' }, t('Ready-made: send the log to Mayak (TCP, CEF)')) : null,
    ...templates.map((t) => el('option', { value: t.id }, `${t.name}${t.kind === 'script' ? ` ${tr('(script)')}` : ''}${t.warnings.length ? ' ⚠' : ''}`)));
  async function useTemplate() {
    const t = templates.find((x) => String(x.id) === picker.value);
    scriptOpts.style.display = t && t.kind === 'script' ? '' : 'none';
    logOpts.style.display = picker.value === 'log' ? '' : 'none';
    if (picker.value === 'log') { command.value = cefCommands(logTo.value, receiver.port); warnings = []; fromTemplate = null; showWarnings(); draw(); return; }
    if (!t) { warnings = []; fromTemplate = null; showWarnings(); return; }
    const r = await api.post(`/api/templates/${t.id}/render`, { replace: replace.checked, run: runOnce.checked });
    command.value = r.command;
    warnings = r.warnings;
    fromTemplate = { name: r.name, updatedBy: r.updatedBy, updatedAt: r.updatedAt };
    showWarnings();
  }
  picker.addEventListener('change', useTemplate);
  logTo.addEventListener('change', useTemplate);
  replace.addEventListener('change', useTemplate);
  runOnce.addEventListener('change', useTemplate);
  command.addEventListener('input', () => { if (picker.value) { picker.value = ''; scriptOpts.style.display = 'none'; logOpts.style.display = 'none'; }
    if (warnings.length || fromTemplate) { warnings = []; fromTemplate = null; showWarnings(); } });
  root.append(el('div', { class: 'card', style: 'padding:16px 18px;margin-bottom:16px' },
    el('div', { style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px' },
      el('h3', { style: 'margin:0' }, t('2. Command')), picker, scriptOpts, logOpts),
    command, warnBox,
    el('div', { class: 'toolbar', style: 'margin:10px 0 0' },
      el('label', { class: 'check-inline' }, t('Stop after'), stopAfter, t('failure(s)')),
      el('label', { class: 'check-inline' }, t('or'), stopPercent, t('% of the run fail (0 = off)')),
      el('label', { class: 'check-inline' }, reach, t('After each router, check it still answers (a fresh login); no answer stops the run')),
      el('span', { style: 'flex:1' }), runBtn),
    undoBox,
    el('div', { class: 'muted', style: 'font-size:12px;margin-top:6px' },
      t('Routers run one after another in the order shown. A limit by count or by % is required; a router that cannot be reached or is cut off during the command stops the run at once. After a stop, the rest is held — nothing runs later without a new confirmation.'))));

  // look: the ready-made template only tells what it would change
  async function start(look = false) {
    const chosen = targets.filter((t) => picked.has(t.id));
    if (look) {
      if (!chosen.length) { say(t('Pick the routers above first.')); return; }
      const res = await confirmAction({
        title: tf('Look at {routers}: what would change?', { routers: tn(chosen.length, 'router', 'routers') }), submit: t('Look now'), command: cefLook(logTo.value, receiver.port), devices: chosen.map((t) => t.name),
        text: t('This run only reads the logging settings and prints what the template would change. The answer is under "Output" of each router.'),
        run: (runAs) => api.post('/api/commands/runs', { command: cefLook(logTo.value, receiver.port), deviceIds: chosen.map((t) => t.id), confirm: true, runAs, stopAfter: 0, stopPercent: 100, checkReachable: false }),
      });
      if (res) { showRun(res.id); history(); }
      return;
    }
    const text = command.value.trim();
    const takeBack = undo.value.trim();
    if (!text) { command.focus(); return; }
    // a bulk run always has a limit (REVIEW R7): the server refuses 0 and 0 too
    if (!(Number(stopAfter.value) >= 1) && !(Number(stopPercent.value) >= 1)) { stopAfter.value = 1; stopAfter.focus(); return; }
    // a typed command is read for dangers as a template is (queue 75)
    if (!fromTemplate) {
      try { warnings = (await api.post('/api/commands/check', { command: text })).warnings; } catch (e) { say(e.message); return; }
      showWarnings();
    }
    // what takes it back runs on the router too: its dangers are told as well
    let undoWarnings = [];
    if (takeBack) {
      try { undoWarnings = (await api.post('/api/commands/check', { command: takeBack })).warnings; } catch (e) { say(e.message); return; }
    }
    const res = await confirmAction({
      title: tf('Run on {routers}?', { routers: tn(chosen.length, 'router', 'routers') }), danger: true, submit: t('Run'), command: takeBack ? `${text}\n\n# ${t('taken back with:')}\n${takeBack}` : text,
      devices: chosen.map((t) => t.name), readOnly: chosen.some((t) => t.readOnly),
      text: `${fromTemplate ? tf('Template "{name}", last changed by {who} on {when}. ', { name: fromTemplate.name, who: fromTemplate.updatedBy, when: when(fromTemplate.updatedAt) }) : ''}${warnings.length ? `⚠ ${warnings.map(warningText).join('; ')}. ` : ''}${undoWarnings.length ? `⚠ ${tf('in the undo: {warnings}', { warnings: undoWarnings.map(warningText).join('; ') })}. ` : ''}${t('Safety stop: ')}${Number(stopAfter.value) ? tf('after {n} failure(s)', { n: stopAfter.value }) : t('no limit by count')}${Number(stopPercent.value) ? tf(' or {p} %', { p: stopPercent.value }) : ''}${takeBack ? tf('; each router undoes it by itself unless it answers again within {time}', { time: undoAfter.selectedOptions[0].textContent }) : reach.checked ? t('; each router must still answer afterwards') : ''}.`,
      run: (runAs) => api.post('/api/commands/runs', { command: text, deviceIds: chosen.map((t) => t.id), confirm: true, runAs,
        stopAfter: Number(stopAfter.value) || 0, stopPercent: Number(stopPercent.value) || 0, checkReachable: reach.checked,
        ...(takeBack ? { undo: takeBack, undoAfter: Number(undoAfter.value) } : {}) }),
    });
    if (res) { showRun(res.id); history(); }
  }

  // ---- a run ----
  const runBox = el('div');
  const histBox = el('div');
  root.append(runBox, el('h2', { class: 'section' }, t('Your runs')), histBox);
  let current = null;

  async function showRun(id) {
    current = id;
    const { run, results } = await api.get(`/api/commands/runs/${id}`);
    const rows = results.map((r) => {
      const out = el('pre', { class: 'cmd-preview', style: 'display:none' }, [r.output, te(r.error)].filter(Boolean).join('\n') || t('(no output)'));
      return el('tr', {},
        el('td', { class: 'muted' }, String(r.seq + 1)),
        el('td', { class: 'name' }, r.deviceId ? el('a', { href: `#/devices/${r.deviceId}` }, r.deviceName) : r.deviceName),
        el('td', {}, badge(RESULT, r.status)),
        el('td', { class: 'run-text', style: 'max-width:520px' }, r.error ? el('div', { style: 'color:var(--red);font-size:12px' }, te(r.error)) : null,
          (r.output || r.error) ? el('button', { class: 'btn ghost sm', onclick: () => { out.style.display = out.style.display ? '' : 'none'; } }, t('Output')) : null, out));
    });
    const held = results.filter((r) => r.status === 'held' && r.deviceId);
    clear(runBox).append(el('div', { class: 'card', style: 'padding:16px 18px;margin-bottom:16px' },
      el('div', { style: 'display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:8px' },
        el('h3', { style: 'margin:0' }, run.kind === 'upgrade' ? tf('Upgrade {n}', { n: run.id }) : tf('Run {n}', { n: run.id })), badge(RUN, run.status),
        el('span', { class: 'muted', style: 'font-size:13px' }, `${tf('{ok} ok · {failed} failed · {held} held · {total} total', { ok: run.ok, failed: run.failed, held: run.held, total: run.total })}${run.runAs ? ` · ${tf('as {user}', { user: run.runAs })}` : ''} · ${when(run.startedAt)}`),
        el('span', { style: 'flex:1' }),
        run.status === 'running' ? el('button', { class: 'btn danger sm', onclick: () => api.post(`/api/commands/runs/${id}/stop`).catch((e) => say(e.message)) }, t('Stop — hold the rest')) : null,
        held.length && run.status !== 'running' && run.kind === 'upgrade' ? el('a', { class: 'btn ghost sm', href: '#/upgrades' }, tf('Upgrades page ({n} held)', { n: held.length })) : null,
        held.length && run.status !== 'running' && run.kind !== 'upgrade' ? el('button', { class: 'btn ghost sm', onclick: () => {
          command.value = run.command; undo.value = run.undo; undoBox.open = !!run.undo; if (run.undoAfter) undoAfter.value = run.undoAfter; picked.clear(); held.forEach((r) => picked.add(r.deviceId));
          filter.value = ''; load().then(() => { held.forEach((r) => picked.add(r.deviceId)); draw(); window.scrollTo(0, 0); });
        } }, tf('Prepare a run on the {n} held', { n: held.length })) : null),
      run.stopReason ? el('div', { style: 'color:var(--amber);font-size:13px;margin-bottom:8px' }, te(run.stopReason)) : null,
      el('pre', { class: 'cmd-preview', style: 'margin:0 0 10px' }, run.undo ? `${run.command}\n\n# ${t('taken back with:')}\n${run.undo}` : run.command),
      el('table', { class: 'run-lines' }, el('thead', {}, el('tr', {}, ...['#', 'Router', 'Result', ''].map((h) => el('th', {}, t(h))))), el('tbody', {}, ...rows))));
  }

  async function history() {
    const runs = await api.get('/api/commands/runs');
    clear(histBox).append(runs.length ? el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Started'), t('Command'), t('Routers'), t('Result'), ''].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...runs.map((r) => el('tr', {},
        el('td', { style: 'white-space:nowrap' }, when(r.startedAt)),
        el('td', { class: 'mono', style: 'max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap' }, r.command.split('\n')[0]),
        el('td', {}, tf('{ok} ok · {failed} failed · {held} held', { ok: r.ok, failed: r.failed, held: r.held })),
        el('td', {}, badge(RUN, r.status)),
        el('td', {}, el('button', { class: 'btn ghost sm', onclick: () => { showRun(r.id); runBox.scrollIntoView(); } }, t('Open'))))))))
      : el('div', { class: 'card muted', style: 'padding:14px' }, t('No runs yet.')));
  }

  const off = onWs((ev) => {
    if ((ev.type === 'command-result' || ev.type === 'command-run') && ev.runId === current) showRun(current);
    if (ev.type === 'command-run') history();
  });
  window.addEventListener('hashchange', off, { once: true });

  await load();
  await history();
  if (hashParams.get('run')) {
    await showRun(Number(hashParams.get('run'))).catch(() => {});
    runBox.scrollIntoView();
  }
  if (wantTemplate && templates.some((t) => String(t.id) === wantTemplate)) {
    picker.value = wantTemplate;
    await useTemplate();
  }
}

function quote(s) { return /\s/.test(s) ? `"${s}"` : s; }
