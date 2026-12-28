import { t, tf, tn, warningText } from '../i18n.js';
// Templates (SPEC M6.5): commands, or a script deployed to /system script;
// warnings about commands that remove, disable, reset or reboot; JSON export
// and import. "Use" opens the Commands page with the template loaded.
import { api } from '../api.js';
import { ask, say } from '../dialog.js';
import { el, clear, server } from '../util.js';

const when = (ms) => (ms ? new Date(ms).toLocaleString() : '–');

export async function renderTemplates(root) {
  clear(root);
  const me = api.user() || {};
  if (!['operator', 'admin', 'superadmin'].includes(me.role)) {
    root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Templates'))),
      el('div', { class: 'card muted', style: 'padding:16px' }, t('Templates are for operators and admins.')));
    return;
  }
  const list = await api.get('/api/templates');
  const fileInput = el('input', { type: 'file', accept: '.json,application/json', style: 'display:none', onchange: (e) => importFile(e.target.files[0]) });
  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Templates')),
    el('div', { class: 'btn-row' },
      el('button', { class: 'btn ghost sm', onclick: exportAll, disabled: !list.length }, t('Export')),
      el('button', { class: 'btn ghost sm', onclick: () => fileInput.click() }, t('Import…')),
      el('button', { class: 'btn sm', onclick: () => edit(null) }, t('+ New template')))), fileInput);

  root.append(list.length ? el('div', { class: 'card' }, el('table', {},
    el('thead', {}, el('tr', {}, ...[t('Template'), t('Kind'), t('Description'), '', 'Changed', ''].map((h) => el('th', {}, t(h))))),
    el('tbody', {}, ...list.map((tp) => el('tr', {},
      el('td', { class: 'name' }, tp.name),
      el('td', {}, el('span', { class: 'pill' }, tp.kind === 'script' ? tf('script: {name}', { name: tp.scriptName }) : t('commands'))),
      el('td', { class: 'muted' }, tp.description || '–'),
      el('td', {}, tp.warnings.length ? el('span', { class: 'warn-dot', title: tp.warnings.map(warningText).join('\n') }, `⚠ ${tp.warnings.length}`) : null),
      el('td', { class: 'muted', style: 'font-size:12px;white-space:nowrap' }, `${when(tp.updatedAt)} · ${tp.updatedBy}`),
      el('td', { style: 'white-space:nowrap' },
        server.readOnly ? null : el('button', { class: 'btn sm', onclick: () => { location.hash = `#/commands?template=${tp.id}`; } }, t('Use')), ' ',
        // changed only by its owner or an admin who sees every site it was made for (REVIEW R15)
        tp.mayChange ? el('button', { class: 'btn ghost sm', onclick: () => edit(tp) }, t('Edit')) : null, ' ',
        tp.mayChange ? el('button', { class: 'btn ghost sm', onclick: () => remove(tp) }, t('Delete')) : null))))))
    : el('div', { class: 'card muted', style: 'padding:16px' }, t('No templates yet. A template is a set of commands, or a script that is put into /system script on the routers you choose.')));
  root.append(el('p', { class: 'muted', style: 'font-size:12px;margin-top:10px' },
    t('Templates are seen by every operator and admin; one is changed only by whoever made it, or by an admin who sees every site it was made for. Do not put passwords or keys in them: they are stored and exported as plain text.')));

  function edit(tp) {
    const name = el('input', { value: tp?.name || '', maxlength: 64 });
    const kind = el('select', {}, el('option', { value: 'commands' }, t('Commands')), el('option', { value: 'script' }, t('Script for /system script')));
    kind.value = tp?.kind || 'commands';
    const scriptName = el('input', { value: tp?.scriptName || '', placeholder: t('e.g.') + ' mayak-backup', spellcheck: 'false' });
    const scriptRow = el('div', { class: 'field' }, el('label', {}, t('Script name on the router')), scriptName);
    const desc = el('input', { value: tp?.description || '', maxlength: 500 });
    const body = el('textarea', { rows: 12, spellcheck: 'false', style: 'width:100%;font-family:ui-monospace,Consolas,monospace;font-size:13px' });
    body.value = tp?.body || '';
    const hint = el('div', { class: 'muted', style: 'font-size:12px' });
    const err = el('div', { class: 'err' });
    const sync = () => {
      scriptRow.style.display = kind.value === 'script' ? '' : 'none';
      hint.textContent = kind.value === 'script'
        ? t('The text is the script source. Deploying adds it to /system script (or replaces it, when allowed), checks what the router stored, and can run it once. Tabs become 4 spaces, as RouterOS stores them.')
          + ' ' + t('No passwords or keys in it: the router writes the whole text into its own log. Mayak does not keep that text, but others who read the log of the router see it.')
        : t('One or more RouterOS commands. Several lines run as one script: the router stops at the first error.');
    };
    kind.addEventListener('change', sync);
    sync();
    const save = async () => {
      err.textContent = '';
      try {
        const payload = { name: name.value, kind: kind.value, description: desc.value, body: body.value, scriptName: kind.value === 'script' ? scriptName.value : '' };
        const saved = tp ? await api.put(`/api/templates/${tp.id}`, payload) : await api.post('/api/templates', payload);
        overlay.remove();
        if (saved.warnings.length) say(tf('Saved. Take care — this template:\n• {list}', { list: saved.warnings.map(warningText).join('\n• ') }));
        renderTemplates(root);
      } catch (e) { err.textContent = e.message; }
    };
    const box = el('div', { class: 'modal', style: 'width:720px' },
      el('h3', {}, tp ? tf('Template {name}', { name: tp.name }) : t('New template')),
      el('div', { class: 'row2' }, el('div', { class: 'field' }, el('label', {}, t('Name')), name), el('div', { class: 'field' }, el('label', {}, t('Kind')), kind)),
      scriptRow,
      el('div', { class: 'field' }, el('label', {}, t('Description')), desc),
      el('div', { class: 'field' }, el('label', {}, t('Text')), body), hint, err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:10px' },
        el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
        el('button', { class: 'btn', onclick: save }, t('Save'))));
    const overlay = el('div', { class: 'overlay' }, box);
    document.body.append(overlay);
    setTimeout(() => name.focus(), 0);
  }

  async function remove(tp) {
    if (!(await ask(tf('Delete the template "{name}"? Routers are not touched.', { name: tp.name }), { yes: t('Delete'), danger: true }))) return;
    try { await api.del(`/api/templates/${tp.id}`); } catch (e) { say(e.message); }
    renderTemplates(root);
  }

  async function exportAll() {
    const file = await api.get('/api/templates/export');
    const url = URL.createObjectURL(new Blob([JSON.stringify(file, null, 2)], { type: 'application/json' }));
    const a = el('a', { href: url, download: `mayak-templates-${new Date().toISOString().slice(0, 10)}.json` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function importFile(f) {
    fileInput.value = '';
    if (!f) return;
    let file;
    try { file = JSON.parse(await f.text()); } catch { say(t('This is not a JSON file.')); return; }
    let check;
    try { check = await api.post('/api/templates/import', { file, onConflict: 'rename', dryRun: true }); } catch (e) { say(tf('Not imported: {err}', { err: e.message })); return; }
    const mode = el('select', {}, el('option', { value: 'rename' }, t('keep both: import under a new name')),
      el('option', { value: 'skip' }, t('keep ours: skip them')), el('option', { value: 'replace' }, t('take theirs: replace ours')));
    const warned = Object.entries(check.warnings);
    const err = el('div', { class: 'err' });
    const go = async () => {
      try {
        const r = (await api.post('/api/templates/import', { file, onConflict: mode.value })).result;
        overlay.remove();
        say(tf('Imported: {a} added, {r} replaced, {n} renamed, {s} skipped.', { a: r.added, r: r.replaced, n: r.renamed.length, s: r.skipped.length }));
        renderTemplates(root);
      } catch (e) { err.textContent = e.message; }
    };
    const box = el('div', { class: 'modal', style: 'width:620px' },
      el('h3', {}, tf('Import {templates}', { templates: tn(check.count, 'template', 'templates') })),
      check.conflicts.length ? el('div', {}, el('p', { style: 'margin:0 0 6px' }, tf('Already here ({n}): {list}', { n: check.conflicts.length, list: check.conflicts.join(', ') })),
        el('div', { class: 'field' }, el('label', {}, t('For those')), mode)) : el('p', { class: 'muted' }, t('No name is taken here.')),
      warned.length ? el('div', { class: 'card', style: 'padding:10px 12px;border-color:var(--amber);margin:8px 0' },
        el('div', { style: 'color:var(--amber);font-weight:600;margin-bottom:4px' }, t('⚠ Check these before you use them')),
        ...warned.map(([n, ws]) => el('div', { style: 'font-size:12px' }, el('b', {}, n), `: ${ws.map(warningText).join('; ')}`))) : null,
      err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:10px' },
        el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
        el('button', { class: 'btn', onclick: go }, t('Import'))));
    const overlay = el('div', { class: 'overlay' }, box);
    document.body.append(overlay);
  }
}
