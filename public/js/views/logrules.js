import { t, tf, tn, t as tr } from '../i18n.js';
// Log rules (SPEC M17.4): a text or a regular expression, a topic, a
// severity and a scope; fired when N lines arrive within M minutes from one
// device, then quiet for that device for a while. A rule can be tried on the
// last 24 hours before it is saved. Admins edit; everyone who sees the logs
// sees the rules and what they fired on.
import { api } from '../api.js';
import { ask } from '../dialog.js';
import { el, clear } from '../util.js';

const SEVERITIES = ['emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug'];
const when = (t) => new Date(t.replace(' ', 'T') + 'Z').toLocaleString();

export function logRulesSection(isAdmin, sites, devices) {
  const holder = el('div', {});
  const draw = async () => {
    let v;
    try { v = await api.get('/api/log-rules'); } catch (e) { clear(holder).append(el('div', { class: 'err' }, e.message)); return; }
    clear(holder);
    holder.append(el('h2', { class: 'section' }, t('Rules '), el('span', { class: 'chip' }, String(v.rules.length)),
      el('span', { class: 'muted', style: 'font-size:12px;font-weight:400;margin-left:10px' }, t('fired when N matching lines arrive within M minutes from one device; webhook event log.rule')),
      isAdmin ? el('button', { class: 'btn ghost sm', style: 'margin-left:10px', onclick: () => edit(null) }, t('+ Rule')) : null));
    if (v.rules.length) {
      holder.append(el('div', { class: 'card' }, el('table', {},
        el('thead', {}, el('tr', {}, ...[t('Rule'), t('Looks for'), t('Scope'), t('Fires on'), t('Quiet'), t('Last fired'), ''].map((h) => el('th', {}, t(h))))),
        el('tbody', {}, ...v.rules.map((r) => el('tr', { style: r.enabled ? '' : 'opacity:.55' },
          el('td', {}, r.name, r.enabled ? null : el('span', { class: 'pill', style: 'margin-left:6px' }, t('off'))),
          el('td', { class: 'mono', style: 'font-size:12px' }, r.regex ? `/${r.pattern}/` : `"${r.pattern}"`, r.topic ? ` · ${tf('topic {topic}', { topic: r.topic })}` : '', r.severity < 7 ? ` · ${tf('{level} or worse', { level: SEVERITIES[r.severity] })}` : ''),
          el('td', { style: 'font-size:12px' }, scopeText(r, sites, devices)),
          el('td', { style: 'font-size:12px' }, tf('{lines} in {m} min', { lines: tn(r.count, 'line', 'lines'), m: r.minutes })),
          el('td', { style: 'font-size:12px' }, r.quietMinutes ? tf('{m} min', { m: r.quietMinutes }) : '–'),
          el('td', { style: 'font-size:12px' }, r.lastFired ? `${when(r.lastFired)}` : '–'),
          el('td', { class: 'right' }, isAdmin ? el('button', { class: 'btn ghost sm', onclick: () => edit(r) }, t('Edit')) : null)))))));
    }
    if (v.fired.length) {
      holder.append(el('h3', { class: 'muted', style: 'margin:14px 0 6px;font-size:13px' }, tf('Fired lately ({n})', { n: v.fired.length })),
        el('div', { class: 'card' }, el('table', {}, el('tbody', {}, ...v.fired.map((f) => el('tr', {},
          el('td', { style: 'font-size:12px;white-space:nowrap' }, when(f.at)),
          el('td', {}, f.ruleName),
          el('td', {}, el('a', { href: `#/devices/${f.deviceId}` }, f.deviceName)),
          el('td', { style: 'font-size:12px' }, tn(f.lines, 'line', 'lines')),
          el('td', { class: 'mono', style: 'font-size:12px;white-space:pre-line' }, f.sample)))))));
    }
  };

  function edit(r) {
    const cur = r || { name: '', pattern: '', regex: false, topic: '', severity: 7, siteId: null, tag: '', deviceId: null, count: 5, minutes: 10, quietMinutes: 60, enabled: true };
    const f = {
      name: el('input', { value: cur.name, maxlength: 100 }),
      pattern: el('input', { value: cur.pattern, maxlength: 500, placeholder: t('login failure, or a regular expression') }),
      regex: el('input', { type: 'checkbox', checked: cur.regex }),
      topic: el('input', { value: cur.topic, placeholder: t('any (e.g. account, interface)') }),
      severity: el('select', {}, ...SEVERITIES.map((s, i) => el('option', { value: i, selected: i === cur.severity }, i === 7 ? tr('any') : tf('{s} or worse', { s })))),
      site: el('select', {}, el('option', { value: '' }, t('every site')), ...sites.map((s) => el('option', { value: s.id, selected: s.id === cur.siteId }, s.name))),
      device: el('select', {}, el('option', { value: '' }, t('every device')), ...devices.map((d) => el('option', { value: d.id, selected: d.id === cur.deviceId }, d.name))),
      tag: el('input', { value: cur.tag, placeholder: tr('any') }),
      count: el('input', { type: 'number', min: 1, max: 10000, value: cur.count }),
      minutes: el('input', { type: 'number', min: 1, max: 1440, value: cur.minutes }),
      quiet: el('input', { type: 'number', min: 0, max: 10080, value: cur.quietMinutes }),
      enabled: el('input', { type: 'checkbox', checked: cur.enabled }),
    };
    const body = () => ({ name: f.name.value, pattern: f.pattern.value, regex: f.regex.checked, topic: f.topic.value, severity: Number(f.severity.value),
      siteId: f.site.value ? Number(f.site.value) : null, deviceId: f.device.value ? Number(f.device.value) : null, tag: f.tag.value,
      count: Number(f.count.value), minutes: Number(f.minutes.value), quietMinutes: Number(f.quiet.value), enabled: f.enabled.checked });
    const err = el('div', { class: 'err' });
    const tried = el('div', { style: 'font-size:12px;margin-top:8px' });
    const field = (label, input) => el('div', { class: 'field' }, el('label', {}, label), input);
    const tryIt = async () => {
      err.textContent = ''; clear(tried).append(tr('Trying on the last 24 hours…'));
      try {
        const t = await api.post('/api/log-rules/try', body());
        clear(tried).append(el('div', {}, `${tf('{fires} in the last 24 hours ({lines} looked at', { fires: tn(t.fires.length, 'firing', 'firings'), lines: tn(t.scanned, 'line', 'lines') })}${t.truncated ? tr(', the newest ones only') : ''})`),
          ...t.fires.slice(0, 20).map((x) => el('div', { class: 'mono', style: 'margin-top:4px' }, `${when(x.at)} · ${x.deviceName} · ${tn(x.lines, 'line', 'lines')} · ${x.sample.at(-1) || ''}`)));
      } catch (e) { clear(tried); err.textContent = e.message; }
    };
    const save = async () => {
      err.textContent = '';
      try {
        if (r) await api.put(`/api/log-rules/${r.id}`, body()); else await api.post('/api/log-rules', body());
        overlay.remove(); draw();
      } catch (e) { err.textContent = e.message; }
    };
    const remove = async () => {
      if (!(await ask(tf('Delete the rule "{name}"? The list of what it fired on is deleted with it.', { name: r.name }), { yes: t('Delete'), danger: true }))) return;
      try { await api.del(`/api/log-rules/${r.id}`); overlay.remove(); draw(); } catch (e) { err.textContent = e.message; }
    };
    const box = el('div', { class: 'modal', style: 'width:620px' }, el('h3', {}, r ? tf('Rule "{name}"', { name: r.name }) : t('New log rule')),
      field(t('Name'), f.name), field(t('Looks for'), f.pattern),
      el('label', { class: 'check-inline', style: 'margin:-6px 0 10px' }, f.regex, t('a regular expression (any case)')),
      el('div', { class: 'row2' }, field(t('Topic'), f.topic), field(t('Severity'), f.severity)),
      el('div', { class: 'row2' }, field(t('Site'), f.site), field(t('Device'), f.device)),
      field(t('Tag'), f.tag),
      el('div', { class: 'row2' }, field(t('Lines'), f.count), field(t('Within (minutes)'), f.minutes)),
      field(t('Then quiet for that device (minutes)'), f.quiet),
      el('label', { class: 'check-inline' }, f.enabled, t('on')),
      tried, err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:12px' },
        r ? el('button', { class: 'btn ghost danger', style: 'margin-right:auto', onclick: remove }, t('Delete')) : null,
        el('button', { class: 'btn ghost', onclick: tryIt }, t('Try on the last 24 h')),
        el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
        el('button', { class: 'btn', onclick: save }, t('Save'))));
    const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
    document.body.append(overlay);
  }

  draw();
  return holder;
}

function scopeText(r, sites, devices) {
  const parts = [];
  if (r.deviceId) parts.push((devices.find((d) => d.id === r.deviceId) || {}).name || tf('device {name}', { name: r.deviceId }));
  if (r.siteId) parts.push(tf('site {name}', { name: (sites.find((s) => s.id === r.siteId) || {}).name || r.siteId }));
  if (r.tag) parts.push(tf('tag {name}', { name: r.tag }));
  return parts.length ? parts.join(' · ') : t('every device');
}
